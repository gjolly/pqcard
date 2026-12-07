#!/usr/bin/env python3
"""End-to-end CCID A/B OTA validation matrix in headless ESP32-S2 QEMU.

Exercises the full OTA-08 (#16) matrix against real compiled ESP32-S2 firmware
over Linux KVM USB/IP + pcscd + libccid + unmodified pqcard host modules:
  1. Initial OTA status (slot 0, version 0.4.0, unprovisioned key)
  2. PW3-gated ML-DSA-87 update key provisioning & GET_KEY verification
  3. Wrong ML-DSA-87 manifest rejected at BEGIN before erasing ota_1
  4. Altered image bytes under valid manifest rejected at END
  5. Corrupt image under valid manifest rejected by esp_ota_end() at END
  6. Hard power loss mid-DATA leaves slot 0 bootable and session idle
  7. Valid dual-signed update switches slot 0 -> slot 1 (0.4.0 -> 0.4.1) and confirms
  8. Validly signed crashing image (PQCARD_TEST_CRASH_ON_BOOT=1) rolls back to slot 1
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys

# Allow importing pqcard from host/src on the host side.
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "host" / "src"))

from pqcard import keys, update  # noqa: E402
from vm_harness import S2TestSession  # noqa: E402

GUEST_PYTHON = r'''
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

from pqcard import keys, update
from pqcard.transport import CardStatus, apdu, apdu_extended, connect_card, stream_update_chunks

WORK = Path("/work")
META = json.loads((WORK / "ota-meta.json").read_text())


def ctl(cmd: str) -> str:
    return subprocess.check_output(
        ["sh", "-c", f"printf '%s\\n' {cmd!r} | nc 10.0.2.2 \"$CTL_PORT\""],
        text=True,
    ).strip()


PCSCD_PROC = None


def stop_pcscd() -> None:
    global PCSCD_PROC
    if PCSCD_PROC is not None:
        PCSCD_PROC.terminate()
        try:
            PCSCD_PROC.wait(timeout=3)
        except Exception:
            PCSCD_PROC.kill()
            PCSCD_PROC.wait()
        PCSCD_PROC = None
    subprocess.run(["sh", "-c", "rm -f /run/pcscd/pcscd.comm /run/pcscd/pcscd.pid"], check=False)


def wait_usb_gone() -> None:
    for _ in range(40):
        out = subprocess.run(["lsusb"], capture_output=True, text=True).stdout
        if "2e8a:10ff" not in out.lower():
            return
        time.sleep(0.25)


def attach_usbip_and_connect() -> tuple[object, str]:
    global PCSCD_PROC
    stop_pcscd()
    for _ in range(80):
        out = subprocess.run(
            ["sh", "-c", 'usbip --tcp-port "$USBIP_PORT" list -r 10.0.2.2 2>/dev/null'],
            capture_output=True,
            text=True,
        ).stdout
        if "1-1" in out:
            break
        time.sleep(0.25)
    subprocess.run(
        ["sh", "-c", 'usbip --tcp-port "$USBIP_PORT" attach -r 10.0.2.2 -b 1-1'],
        check=True,
    )
    for _ in range(40):
        out = subprocess.run(["lsusb"], capture_output=True, text=True).stdout
        if "2e8a:10ff" in out.lower():
            break
        time.sleep(0.25)
    PCSCD_PROC = subprocess.Popen(
        ["sh", "-c", "exec pcscd --foreground --debug >> /work/pcscd.log 2>&1"]
    )
    time.sleep(1.0)
    for _ in range(30):
        try:
            conn = connect_card()
            return conn, "connected"
        except Exception:
            time.sleep(0.5)
    raise RuntimeError("failed to connect to CCID card via pcscd")


def relaunch_and_reconnect(pre_delay: float = 0.0) -> object:
    stop_pcscd()
    if pre_delay > 0:
        time.sleep(pre_delay)
    assert ctl("RELAUNCH") == "OK"
    wait_usb_gone()
    conn, _ = attach_usbip_and_connect()
    return conn


def verify_pw3(conn) -> None:
    apdu(conn, 0x20, 0x00, 0x83, b"12345678")


conn, _ = attach_usbip_and_connect()

# 1. Initial status
st = update.get_ota_status(conn)
print(f"STEP1 status: slot={st.running_slot} boot={st.boot_state_name} ver={st.app_version!r} key={st.key_provisioned}")
assert st.running_slot == 0, f"expected slot 0, got {st.running_slot}"
assert st.app_version == META["v1_version"], f"expected {META['v1_version']}, got {st.app_version}"
assert not st.key_provisioned
print("PASS_STEP1: initial OTA status verified")

# 2. Provision owner ML-DSA-87 update key (requires PW3)
owner_bundle = keys.load_key_bundle(WORK / "owner-keys")
verify_pw3(conn)
fp = update.provision_update_key(conn, owner_bundle)
key_info = update.get_update_key_info(conn)
assert key_info.provisioned and key_info.public_key_sha256 == fp
print(f"PASS_STEP2: provisioned ML-DSA-87 update key sha256={fp[:16]}...")

# 3. Wrong ML-DSA-87 key rejected at BEGIN before erasing ota_1
wrong_manifest = (WORK / "v2.wrong-ml.manifest.bin").read_bytes()
wrong_sig = (WORK / "v2.wrong-ml.sig.bin").read_bytes()
try:
    apdu_extended(
        conn,
        update.PQC_INS_UPDATE,
        update.PQC_UPDATE_BEGIN,
        0x00,
        wrong_manifest + wrong_sig,
        response_size=7,
    )
    raise AssertionError("wrong ML-DSA key was unexpectedly accepted")
except CardStatus as err:
    assert err.status == 0x6982, f"expected 0x6982, got 0x{err.status:04X}"
print("PASS_STEP3: wrong ML-DSA-87 key rejected with 0x6982 before slot erase")

# 4. Altered image bytes under valid owner manifest rejected at END
v2_manifest = (WORK / "v2.manifest.bin").read_bytes()
v2_sig = (WORK / "v2.sig.bin").read_bytes()
v2_tampered = (WORK / "v2.tampered.bin").read_bytes()
apdu_extended(
    conn,
    update.PQC_INS_UPDATE,
    update.PQC_UPDATE_BEGIN,
    0x00,
    v2_manifest + v2_sig,
    response_size=7,
)
stream_update_chunks(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_DATA, 0x00, v2_tampered)
try:
    apdu(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_END, 0x00, response_size=32)
    raise AssertionError("altered image was unexpectedly accepted at END")
except CardStatus as err:
    assert err.status == 0x6A80, f"expected 0x6A80, got 0x{err.status:04X}"
st = update.get_ota_status(conn)
assert st.running_slot == 0 and st.session_state == 0
print("PASS_STEP4: altered image rejected at END (0x6A80), slot unchanged")

# 5. Corrupt image under valid owner manifest rejected by esp_ota_end() at END
corrupt_img = (WORK / "corrupt.bin").read_bytes()
corrupt_manifest = (WORK / "corrupt.manifest.bin").read_bytes()
corrupt_sig = (WORK / "corrupt.sig.bin").read_bytes()
apdu_extended(
    conn,
    update.PQC_INS_UPDATE,
    update.PQC_UPDATE_BEGIN,
    0x00,
    corrupt_manifest + corrupt_sig,
    response_size=7,
)
stream_update_chunks(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_DATA, 0x00, corrupt_img)
try:
    apdu(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_END, 0x00, response_size=32)
    raise AssertionError("corrupt image was unexpectedly accepted by esp_ota_end")
except CardStatus as err:
    assert err.status == 0x6A80, f"expected 0x6A80, got 0x{err.status:04X}"
st = update.get_ota_status(conn)
assert st.running_slot == 0 and st.session_state == 0
print("PASS_STEP5: corrupt image rejected by esp_ota_end() (0x6A80), slot unchanged")

# 6. Hard power loss mid-DATA leaves slot 0 bootable
v2_signed = (WORK / "v2.signed.bin").read_bytes()
apdu_extended(
    conn,
    update.PQC_INS_UPDATE,
    update.PQC_UPDATE_BEGIN,
    0x00,
    v2_manifest + v2_sig,
    response_size=7,
)
# Write only first 2 chunks (8 KB) then yank power via QEMU RELAUNCH
apdu_extended(
    conn,
    update.PQC_INS_UPDATE,
    update.PQC_UPDATE_DATA,
    0x00,
    (0).to_bytes(4, "big") + v2_signed[:4096],
    response_size=4,
)
apdu_extended(
    conn,
    update.PQC_INS_UPDATE,
    update.PQC_UPDATE_DATA,
    0x00,
    (4096).to_bytes(4, "big") + v2_signed[4096:8192],
    response_size=4,
)
conn.disconnect()
conn = relaunch_and_reconnect()
st = update.get_ota_status(conn)
assert st.running_slot == 0 and st.app_version == META["v1_version"] and st.session_state == 0
print("PASS_STEP6: mid-write power loss recovered cleanly to slot 0")

# 7. Valid dual-signed update 0.4.0 -> 0.4.1 (slot 0 -> slot 1)
verify_pw3(conn)
t0 = time.monotonic()
apdu_extended(
    conn,
    update.PQC_INS_UPDATE,
    update.PQC_UPDATE_BEGIN,
    0x00,
    v2_manifest + v2_sig,
    response_size=7,
)
stream_update_chunks(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_DATA, 0x00, v2_signed)
digest = apdu(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_END, 0x00, response_size=32)
assert digest == hashlib.sha256(v2_signed).digest()
apdu(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_ACTIVATE, 0x00)
elapsed = time.monotonic() - t0
conn.disconnect()
conn = relaunch_and_reconnect(pre_delay=1.0)
st = update.get_ota_status(conn)
print(f"STEP7 after update: slot={st.running_slot} boot={st.boot_state_name} ver={st.app_version!r} transfer={elapsed:.2f}s")
assert st.running_slot == 1, f"expected slot 1, got {st.running_slot}"
assert st.app_version == META["v2_version"], f"expected {META['v2_version']}, got {st.app_version}"
assert st.boot_state == 0, f"expected confirmed boot_state, got {st.boot_state}"
print(f"PASS_STEP7: dual-signed update succeeded (slot 0 -> 1, {len(v2_signed)} B in {elapsed:.2f}s)")

# 8. Validly signed crashing image (PQCARD_TEST_CRASH_ON_BOOT=1) rolls back to slot 1
crash_signed = (WORK / "crash.signed.bin").read_bytes()
crash_manifest = (WORK / "crash.manifest.bin").read_bytes()
crash_sig = (WORK / "crash.sig.bin").read_bytes()
verify_pw3(conn)
apdu_extended(
    conn,
    update.PQC_INS_UPDATE,
    update.PQC_UPDATE_BEGIN,
    0x00,
    crash_manifest + crash_sig,
    response_size=7,
)
stream_update_chunks(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_DATA, 0x00, crash_signed)
digest = apdu(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_END, 0x00, response_size=32)
assert digest == hashlib.sha256(crash_signed).digest()
apdu(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_ACTIVATE, 0x00)
conn.disconnect()
# 1st RELAUNCH: bootloader transitions 0.4.2-crash (ota_0) NEW -> PENDING_VERIFY
# and boots it; 0.4.2-crash reboots without confirming.
# 2nd RELAUNCH: bootloader sees unconfirmed PENDING_VERIFY and rolls back to slot 1 (0.4.1)!
stop_pcscd()
time.sleep(0.5)
assert ctl("RELAUNCH") == "OK"
time.sleep(2.0)
conn = relaunch_and_reconnect()
st = update.get_ota_status(conn)
print(f"STEP8 after rollback: slot={st.running_slot} boot={st.boot_state_name} ver={st.app_version!r}")
assert st.running_slot == 1, f"expected rollback to slot 1, got {st.running_slot}"
assert st.app_version == META["v2_version"], f"expected rollback to {META['v2_version']}, got {st.app_version}"
assert st.boot_state == 0
conn.disconnect()
print("PASS_STEP8: crashing image automatically rolled back to slot 1 (0.4.1)")
print("ALL_OTA_MATRIX_PASS")
'''

GUEST_SCRIPT = r"""
PYTHONPATH=/work/pylib python3 /work/run_ota_matrix.py
"""


def _prepare_test_artifacts(
    out_dir: Path,
    v1_version: str,
    v2_app: Path,
    crash_app: Path,
) -> None:
    owner_bundle = keys.init_key_bundle(out_dir / "owner-keys", serial="QEMU-S2-01")
    attacker_bundle = keys.init_key_bundle(out_dir / "attacker-keys", serial="QEMU-S2-01")

    # v2 dual-signed by owner
    v2_signed, v2_manifest, v2_sig, v2_ver, _ = update.prepare_dual_signed_image(
        v2_app, owner_bundle, rsa_sign=True
    )
    (out_dir / "v2.signed.bin").write_bytes(v2_signed)
    (out_dir / "v2.manifest.bin").write_bytes(v2_manifest)
    (out_dir / "v2.sig.bin").write_bytes(v2_sig)

    # Wrong ML-DSA key over exact same owner-RSA-signed v2 bytes
    wrong_manifest, wrong_sig, _, _ = update.sign_and_verify_manifest(
        attacker_bundle, v2_signed, app_version=v2_ver
    )
    (out_dir / "v2.wrong-ml.manifest.bin").write_bytes(wrong_manifest)
    (out_dir / "v2.wrong-ml.sig.bin").write_bytes(wrong_sig)

    # Altered image bytes under valid owner manifest
    tampered = bytearray(v2_signed)
    tampered[len(tampered) // 2] ^= 0xFF
    (out_dir / "v2.tampered.bin").write_bytes(bytes(tampered))

    # Corrupt image: valid owner ML-DSA manifest over a corrupted ESP-IDF image
    # (passes magic-byte check in esp_ota_write, fails ESP-IDF hash check in esp_ota_end).
    corrupt_buf = bytearray(v2_signed)
    corrupt_buf[0x200] ^= 0x55
    corrupt_img = bytes(corrupt_buf)
    corrupt_manifest, corrupt_sig, _, _ = update.sign_and_verify_manifest(
        owner_bundle, corrupt_img, app_version="0.4.9-corrupt"
    )
    (out_dir / "corrupt.bin").write_bytes(corrupt_img)
    (out_dir / "corrupt.manifest.bin").write_bytes(corrupt_manifest)
    (out_dir / "corrupt.sig.bin").write_bytes(corrupt_sig)

    # Dual-signed crashing image (PQCARD_TEST_CRASH_ON_BOOT=1)
    crash_signed, crash_manifest, crash_sig, crash_ver, _ = (
        update.prepare_dual_signed_image(crash_app, owner_bundle, rsa_sign=True)
    )
    (out_dir / "crash.signed.bin").write_bytes(crash_signed)
    (out_dir / "crash.manifest.bin").write_bytes(crash_manifest)
    (out_dir / "crash.sig.bin").write_bytes(crash_sig)

    (out_dir / "ota-meta.json").write_text(
        json.dumps(
            {
                "v1_version": v1_version,
                "v2_version": v2_ver,
                "crash_version": crash_ver,
            },
            indent=2,
        )
    )
    shutil.copytree(ROOT / "host" / "src" / "pqcard", out_dir / "pylib" / "pqcard")
    (out_dir / "run_ota_matrix.py").write_text(GUEST_PYTHON)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="fresh output directory")
    parser.add_argument("--flash", type=Path, required=True, help="4MB merged v1 flash image")
    parser.add_argument("--v1-version", required=True, help="v1 app version string")
    parser.add_argument("--v2-app", type=Path, required=True, help="v2 pico_openpgp.bin")
    parser.add_argument("--crash-app", type=Path, required=True, help="crash-on-boot pico_openpgp.bin")
    parser.add_argument("--qemu-build", type=Path, required=True, help="QEMU build directory")
    parser.add_argument("--timeout", type=float, default=300.0)
    args = parser.parse_args()

    session = S2TestSession(
        args.out,
        args.flash,
        args.qemu_build,
        snapshot=False,
        boot_button_initial=False,
    )
    mutable_flash = session.out / "flash-mutable.bin"
    shutil.copyfile(args.flash, mutable_flash)
    session.flash = mutable_flash

    _prepare_test_artifacts(session.out, args.v1_version, args.v2_app, args.crash_app)

    try:
        session.start_s2(boot_button=False)
        session.start_ctl()
        rc = session.run_vm(GUEST_SCRIPT, timeout=args.timeout)
    finally:
        session.close()

    console = (session.out / "vm-console.log").read_text(errors="replace")
    uart = session.uart_log.read_text(errors="replace") if session.uart_log.is_file() else ""
    for line in console.splitlines():
        if any(tag in line for tag in ("PASS_", "STEP", "ALL_OTA_MATRIX_PASS", "FAIL", "AssertionError", "Traceback")):
            print(line)

    if rc != 0 or "ALL_OTA_MATRIX_PASS" not in console:
        print(f"FAIL: OTA matrix exited rc={rc}; logs: {session.out}", file=sys.stderr)
        print("--- VM console tail ---", file=sys.stderr)
        print("\n".join(console.splitlines()[-50:]), file=sys.stderr)
        print("--- ESP32-S2 UART tail ---", file=sys.stderr)
        print("\n".join(uart.splitlines()[-50:]), file=sys.stderr)
        return 1

    print(f"PASS: Full CCID A/B OTA validation matrix passed in QEMU; logs: {session.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
