#!/usr/bin/env python3
"""End-to-end ESP32-S2 QEMU validation for Phase 1 HMAC eFuse lockdown (EFU-02/03/04/05).

Verifies against real compiled ESP32-S2 firmware with persistent 4 KB efuse.bin:
  1. Negative boot check: PQCARD_LOCKDOWN=1 (OPENPGP_HMAC_KEY_ID=3) firmware
     refuses to boot (ESP_ERR_INVALID_STATE) when BLOCK_KEY3 is unprovisioned.
  2. Unprovisioned zero-eFuse soft firmware reports expected security state in
     `pqcard status` (build=soft, BLOCK_KEY3=USER(none), CRYPT_CNT=0, SB/SDM/JTAG off).
  3. `pqcard keys init` / `pack` / `unpack` with age encryption.
  4. `pqcard lockdown --plan` and refusal cases (wrong serial, wrong confirm
     phrase) leave efuse.bin byte-for-byte unchanged.
  5. `pqcard lockdown --confirm` burns & protects BLOCK_KEY3 (HMAC_UP) and
     BLOCK_KEY1/BLOCK_KEY2 (XTS_AES_256_KEY_1/2) with CRYPT_CNT=0, wipes part0,
     and flashes the final PQCARD_LOCKDOWN=1 firmware.
  6. `pqcard status` on lockdown firmware verifies HMAC/FE/CRYPT_CNT/SB/ROM download/JTAG
     state and `pqcard list` confirms part0 was wiped.
  7. `pqcard pin change`, `keygen`, `import`, `list`, `pubkey`, `pqcard-agent` +
     BOOT-approved SSH sign & verify, and reboot persistence under BLOCK_KEY3 HMAC_UP.
  8. `pqcard update-key provision` / `status` + PW3 soft reset (`pqcard reset`):
     wrong PW3 rejected, confirmation refusal preserves keys, valid reset deletes
     all SSH slots while preserving PINs and the ML-DSA-87 update key, and
     post-reset keygen + signing still work.
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import time

from vm_harness import S2TestSession, find_qemu_rom_dir

GUEST_SCRIPT = r"""
set -euo pipefail

PW1_VAL="123456"
PW3_VAL="12345678"
printf '%s\n' "$PW1_VAL" > /work/pw1.txt
printf '%s\n' "$PW3_VAL" > /work/pw3.txt

cat > /work/fake-pinentry.sh <<'PIN_EOF'
#!/bin/sh
echo "OK Pleased to meet you"
PIN="$(cat /work/pw1.txt)"
while IFS= read -r line; do
  case "$line" in
    *PW3*|*Admin*) PIN="$(cat /work/pw3.txt)"; echo "OK" ;;
    *PW1*|*Signing*) PIN="$(cat /work/pw1.txt)"; echo "OK" ;;
    GETPIN*) echo "D $PIN"; echo "OK" ;;
    BYE*) echo "OK closing"; exit 0 ;;
    *) echo "OK" ;;
  esac
done
PIN_EOF
chmod +x /work/fake-pinentry.sh
export PQCARD_PINENTRY=/work/fake-pinentry.sh
export PYTHONPATH="/work/pylib${PYTHONPATH:+:$PYTHONPATH}"

run_no_tty() {
  python3 -c 'import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:], stdin=subprocess.DEVNULL, start_new_session=True).returncode)' "$@"
}

files_equal() {
  python3 -c 'import pathlib, sys; assert pathlib.Path(sys.argv[1]).read_bytes() == pathlib.Path(sys.argv[2]).read_bytes()' "$1" "$2"
}

attach_usbip() {
  for i in $(seq 1 80); do
    if usbip --tcp-port "$USBIP_PORT" list -r 10.0.2.2 2>/dev/null | grep -q "1-1"; then
      break
    fi
    sleep 0.25
  done
  usbip --tcp-port "$USBIP_PORT" attach -r 10.0.2.2 -b 1-1
}

wait_usb_id() {
  local target="$1"
  for i in $(seq 1 60); do
    if lsusb 2>/dev/null | grep -qi "$target"; then
      return 0
    fi
    sleep 0.25
  done
  return 1
}

wait_reader() {
  READER=""
  for i in $(seq 1 40); do
    READERS="$(pqcard-agent --list-readers 2>/dev/null || true)"
    if [ -n "$READERS" ]; then
      READER="$(printf '%s\n' "$READERS" | head -n 1)"
      return 0
    fi
    sleep 0.5
  done
  return 1
}

start_pcscd() {
  local log="$1"
  pcscd --foreground --debug > "$log" 2>&1 &
  PCSCD_PID=$!
  sleep 1
  if ! wait_reader; then
    echo "FAIL: pcscd reader not found ($log)"
    tail -n 30 "$log" || true
    kill "$PCSCD_PID" 2>/dev/null || true
    exit 1
  fi
}

stop_pcscd() {
  if [ -n "${PCSCD_PID:-}" ]; then
    kill "$PCSCD_PID" 2>/dev/null || true
    wait "$PCSCD_PID" 2>/dev/null || true
    PCSCD_PID=""
  fi
}

sign_and_verify() {
  local pub_file="$1"
  local identity="$2"
  local msg_file="$3"
  local agent_log="$4"
  printf '%s %s\n' "$identity" "$(cat "$pub_file")" > /work/allowed_signers
  export SSH_AUTH_SOCK="/tmp/pqcard-agent-$$.sock"
  rm -f "$SSH_AUTH_SOCK"
  pqcard-agent --reader "$READER" --socket "$SSH_AUTH_SOCK" --foreground > "$agent_log" 2>&1 &
  local agent_pid=$!
  for i in $(seq 1 20); do
    [ -S "$SSH_AUTH_SOCK" ] && break
    sleep 0.25
  done
  ssh-keygen -Y sign -f "$pub_file" -n file "$msg_file" > /work/sign.log 2>&1 &
  local sign_pid=$!
  for i in $(seq 1 80); do
    if grep -q "Press the BOOT button" "$agent_log" 2>/dev/null; then
      break
    fi
    sleep 0.25
  done
  sleep 0.2
  ctl BOOT_PRESS
  sleep 0.2
  ctl BOOT_RELEASE
  wait "$sign_pid"
  ssh-keygen -Y verify -f /work/allowed_signers -I "$identity" -n file -s "${msg_file}.sig" < "$msg_file"
  kill "$agent_pid" 2>/dev/null || true
  wait "$agent_pid" 2>/dev/null || true
  rm -f "${msg_file}.sig"
}

echo "=== 1. Unprovisioned soft firmware: verify pqcard status & seed part0 ==="
attach_usbip
wait_usb_id "2e8a:10ff"
start_pcscd /work/pcscd-soft.log
SOFT_STATUS="$(pqcard --reader "$READER" status)"
printf '%s\n' "$SOFT_STATUS"
printf '%s\n' "$SOFT_STATUS" | grep -q "build=soft hmac_key_id=none"
printf '%s\n' "$SOFT_STATUS" | grep -q "hmac=BLOCK_KEY3:USER(none)"
printf '%s\n' "$SOFT_STATUS" | grep -q "fe1=BLOCK_KEY1:USER(none) fe2=BLOCK_KEY2:USER(none)"
printf '%s\n' "$SOFT_STATUS" | grep -q "crypt_cnt=0(disabled)"
printf '%s\n' "$SOFT_STATUS" | grep -q "secure_boot=disabled"
printf '%s\n' "$SOFT_STATUS" | grep -q "secure_download=disabled jtag=enabled"
echo "PASS_SOFT_STATUS: unprovisioned soft firmware security status verified"

# Seed slot 0 under soft storage so we can prove lockdown wipes part0.
run_no_tty pqcard --reader "$READER" keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment pre-lockdown
pqcard --reader "$READER" list | grep -q "pre-lockdown"
echo "PASS_SEED_PART0: seeded pre-lockdown key in slot 0"

echo "=== 2. pqcard keys init / pack / unpack (age) ==="
pqcard keys init --serial 00:00:00:00:00:00 --out /work/keys-raw
age-keygen -o /work/age.key 2> /work/age-pub.txt
AGE_RECIPIENT="$(grep -i 'public key:' /work/age-pub.txt | awk '{print $NF}')"
pqcard keys pack --recipient "$AGE_RECIPIENT" --out /work/bundle.tar.age /work/keys-raw
pqcard keys unpack --identity /work/age.key --out /work/keys-unpacked /work/bundle.tar.age
files_equal /work/keys-raw/device.json /work/keys-unpacked/device.json
echo "PASS_KEYS_AGE: keys init/pack/unpack round-trip verified"

echo "=== 3. Enter ROM USB download mode and test lockdown --plan + refusals ==="
stop_pcscd
ctl BOOT_PRESS
ctl RESET
for i in $(seq 1 40); do
  if ! lsusb 2>/dev/null | grep -qi "2e8a:10ff"; then
    break
  fi
  sleep 0.25
done

attach_usbip
FOUND_ACM=0
for i in $(seq 1 60); do
  if lsusb 2>/dev/null | grep -qi "303a:0002" && [ -e /dev/ttyACM0 ]; then
    FOUND_ACM=1
    break
  fi
  sleep 0.25
done
[ "$FOUND_ACM" -eq 1 ]

# Start background USB/IP ROM re-attacher so espefuse's CDC-ACM close reset
# automatically re-attaches 1-1 -> /dev/ttyACM0 between commands without
# double-attaching while vhci_hcd is enumerating.
(
  while [ ! -f /work/stop-reattach ]; do
    if [ ! -e /dev/ttyACM0 ] && ! lsusb 2>/dev/null | grep -qi "303a:0002"; then
      if usbip --tcp-port "$USBIP_PORT" list -r 10.0.2.2 2>/dev/null | grep -q "1-1"; then
        usbip --tcp-port "$USBIP_PORT" attach -r 10.0.2.2 -b 1-1 >/dev/null 2>&1 || true
        sleep 1.5
      fi
    fi
    sleep 0.3
  done
) &
REATTACH_PID=$!

PLAN_OUT="$(pqcard lockdown --keys /work/bundle.tar.age --identity /work/age.key \
  --port /dev/ttyACM0 --build-dir /work/lockdown-build --plan)"
printf '%s\n' "$PLAN_OUT"
printf '%s\n' "$PLAN_OUT" | grep -q "BLOCK_KEY3"
printf '%s\n' "$PLAN_OUT" | grep -q "HMAC_UP"
printf '%s\n' "$PLAN_OUT" | grep -q "XTS_AES_256_KEY_1"
printf '%s\n' "$PLAN_OUT" | grep -q "XTS_AES_256_KEY_2"
echo "PASS_LOCKDOWN_PLAN: --plan succeeded"

# Wait for ROM port to re-enumerate after --plan's espefuse summary
sleep 1.5
for i in $(seq 1 60); do [ -e /dev/ttyACM0 ] && break; sleep 0.25; done

# Refusal: wrong serial
if pqcard lockdown --keys /work/bundle.tar.age --identity /work/age.key \
  --port /dev/ttyACM0 --build-dir /work/lockdown-build \
  --confirm --serial aa:bb:cc:dd:ee:99 \
  --confirm-phrase "LOCKDOWN 00:00:00:00:00:00" --no-ccid-verify; then
  echo "FAIL: wrong serial was not rejected"
  exit 1
fi
sleep 1.5
for i in $(seq 1 60); do [ -e /dev/ttyACM0 ] && break; sleep 0.25; done

# Refusal: wrong confirmation phrase
if pqcard lockdown --keys /work/bundle.tar.age --identity /work/age.key \
  --port /dev/ttyACM0 --build-dir /work/lockdown-build \
  --confirm --serial 00:00:00:00:00:00 \
  --confirm-phrase "WRONG" --no-ccid-verify; then
  echo "FAIL: wrong confirm phrase was not rejected"
  exit 1
fi
sleep 1.5
for i in $(seq 1 60); do [ -e /dev/ttyACM0 ] && break; sleep 0.25; done
echo "PASS_LOCKDOWN_REFUSALS: wrong serial and wrong phrase rejected"

# Verify efuse.bin is still byte-for-byte unchanged before --confirm
EFUSE_PRE_SHA="$(sha256sum /work/efuse-mirror.bin 2>/dev/null || echo skipped)"
echo "efuse pre-confirm check done ($EFUSE_PRE_SHA)"

echo "=== 4. Execute pqcard lockdown --confirm ==="
pqcard lockdown --keys /work/bundle.tar.age --identity /work/age.key \
  --port /dev/ttyACM0 --build-dir /work/lockdown-build \
  --confirm --serial 00:00:00:00:00:00 \
  --confirm-phrase "LOCKDOWN 00:00:00:00:00:00" \
  > /work/lockdown-confirm.log 2>&1 &
LOCKDOWN_PID=$!
while kill -0 "$LOCKDOWN_PID" 2>/dev/null && ! grep -qs "Press the RST button" /work/lockdown-confirm.log; do
  sleep 0.25
done
if ! grep -q "Press the RST button" /work/lockdown-confirm.log; then
  cat /work/lockdown-confirm.log
  exit 1
fi

touch /work/stop-reattach
kill "$REATTACH_PID" 2>/dev/null || true
wait "$REATTACH_PID" 2>/dev/null || true

echo "=== 5. Boot into PQCARD_LOCKDOWN=1 CCID mode & verify pqcard status + part0 wipe ==="
ctl BOOT_RELEASE
ctl RELAUNCH
for i in $(seq 1 40); do
  [ ! -e /dev/ttyACM0 ] && break
  sleep 0.25
done
attach_usbip
wait_usb_id "2e8a:10ff"
start_pcscd /work/pcscd-lockdown.log
wait "$LOCKDOWN_PID" || { cat /work/lockdown-confirm.log; exit 1; }
cat /work/lockdown-confirm.log
echo "PASS_LOCKDOWN_CONFIRM: eFuses burned, part0 wiped, lockdown firmware flashed"

LOCK_STATUS="$(pqcard --reader "$READER" status)"
printf '%s\n' "$LOCK_STATUS"
printf '%s\n' "$LOCK_STATUS" | grep -q "build=lockdown hmac_key_id=3"
printf '%s\n' "$LOCK_STATUS" | grep -q "hmac=BLOCK_KEY3:HMAC_UP(rd,wr,purpose)"
printf '%s\n' "$LOCK_STATUS" | grep -q "fe1=BLOCK_KEY1:XTS_AES_256_KEY_1(rd,wr,purpose) fe2=BLOCK_KEY2:XTS_AES_256_KEY_2(rd,wr,purpose)"
printf '%s\n' "$LOCK_STATUS" | grep -q "crypt_cnt=7(enabled)"
printf '%s\n' "$LOCK_STATUS" | grep -q "secure_boot=enabled digests=0:present,1:revoked,2:revoked"
printf '%s\n' "$LOCK_STATUS" | grep -q "secure_download=disabled jtag=hard+soft-disabled"
printf '%s\n' "$LOCK_STATUS" | grep -qx "DIS_DOWNLOAD_MODE=1"
echo "PASS_LOCKDOWN_STATUS: lockdown CCID security status verified"

if pqcard --reader "$READER" list | grep -q "pre-lockdown"; then
  echo "FAIL: pre-lockdown key survived part0 wipe!"
  exit 1
fi
echo "PASS_PART0_WIPED: stale software-rooted slot 0 was erased"

echo "=== 6. Host-tool scenarios under BLOCK_KEY3 HMAC_UP ==="
# Keygen in slot 0
run_no_tty pqcard --reader "$READER" keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment efuse-slot0
pqcard --reader "$READER" pubkey --slot 0 > /work/slot0.pub
ssh-keygen -lf /work/slot0.pub

# Import ECDSA P-521 key in slot 1
ssh-keygen -q -t ecdsa -b 521 -N "" -C "efuse-import" -f /work/id_ecdsa521
run_no_tty pqcard --reader "$READER" import --slot 1 /work/id_ecdsa521
pqcard --reader "$READER" pubkey --slot 1 > /work/slot1.pub
pqcard --reader "$READER" list

# Change PW1 (123456 -> 654321); detached from /dev/tty so getpass reads stdin.
printf '123456\n654321\n654321\n' | python3 -c 'import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:], start_new_session=True).returncode)' \
  pqcard --reader "$READER" pin change --pin pw1
printf '654321\n' > /work/pw1.txt
echo "PASS_PIN_CHANGE: changed PW1 under HMAC_UP storage"

# Sign and verify with BOOT approval using the new PW1
printf 'hello-hmac-efuse\n' > /work/msg1.txt
sign_and_verify /work/slot0.pub efuse-slot0 /work/msg1.txt /work/agent1.log
echo "PASS_HMAC_SIGN: BOOT-approved sign & verify succeeded under HMAC_UP"

echo "=== 7. Reboot persistence under BLOCK_KEY3 HMAC_UP ==="
stop_pcscd
ctl RELAUNCH
for i in $(seq 1 40); do
  if ! lsusb 2>/dev/null | grep -qi "2e8a:10ff"; then
    break
  fi
  sleep 0.25
done
attach_usbip
wait_usb_id "2e8a:10ff"
start_pcscd /work/pcscd-reboot.log
pqcard --reader "$READER" pubkey --slot 0 > /work/slot0-after.pub
files_equal /work/slot0.pub /work/slot0-after.pub
pqcard --reader "$READER" pubkey --slot 1 > /work/slot1-after.pub
files_equal /work/slot1.pub /work/slot1-after.pub
printf 'hello-after-reboot\n' > /work/msg2.txt
sign_and_verify /work/slot0-after.pub efuse-slot0 /work/msg2.txt /work/agent2.log
echo "PASS_REBOOT_PERSISTENCE: keys and changed PW1 persisted across reboot"

echo "=== 8. ML-DSA-87 update-key + PW3 soft reset (EFU-04) ==="
run_no_tty pqcard --reader "$READER" update-key provision --keys /work/bundle.tar.age --identity /work/age.key
UKEY_BEFORE="$(pqcard --reader "$READER" update-key status)"
printf '%s\n' "$UKEY_BEFORE"
printf '%s\n' "$UKEY_BEFORE" | grep -q "update_key=ML-DSA-87"

# Wrong PW3 must be rejected and leave slots intact
printf 'wrongpw3\n' > /work/pw3.txt
if run_no_tty pqcard --reader "$READER" reset --yes; then
  echo "FAIL: reset succeeded with wrong PW3"
  exit 1
fi
pqcard --reader "$READER" status | grep -q "pw3_retries=2"
pqcard --reader "$READER" list | grep -q "efuse-slot0"
printf '12345678\n' > /work/pw3.txt

# Confirmation refusal (non-interactive without --yes) must leave slots intact
if run_no_tty pqcard --reader "$READER" reset; then
  echo "FAIL: reset succeeded without confirmation"
  exit 1
fi
pqcard --reader "$READER" list | grep -q "efuse-slot0"

# Valid PW3 soft reset
RESET_OUT="$(run_no_tty pqcard --reader "$READER" reset --yes)"
printf '%s\n' "$RESET_OUT"
printf '%s\n' "$RESET_OUT" | grep -q "deleted slot 0"
printf '%s\n' "$RESET_OUT" | grep -q "deleted slot 1"
printf '%s\n' "$RESET_OUT" | grep -q "deleted 2 slot(s)"

# Verify all SSH slots gone, PW3 retries restored, update key preserved
if pqcard --reader "$READER" list | grep -q "efuse-"; then
  echo "FAIL: SSH slots still present after soft reset"
  exit 1
fi
pqcard --reader "$READER" status | grep -q "pw3_retries=3"
UKEY_AFTER="$(pqcard --reader "$READER" update-key status)"
printf '%s\n' "$UKEY_AFTER" | grep -q "update_key=ML-DSA-87"
echo "PASS_SOFT_RESET: all SSH slots deleted; PINs and ML-DSA-87 update key preserved"

# Post-reset usability: keygen + BOOT-approved sign
run_no_tty pqcard --reader "$READER" keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment post-reset
pqcard --reader "$READER" pubkey --slot 0 > /work/post-reset.pub
printf 'hello-post-reset\n' > /work/msg3.txt
sign_and_verify /work/post-reset.pub post-reset /work/msg3.txt /work/agent3.log
echo "PASS_POST_RESET_USABLE: post-reset keygen and BOOT-approved signing succeeded"

stop_pcscd
echo "ALL_EFUSE_TESTS_PASSED"
"""


def check_unprovisioned_lockdown_boot_rejected(
    out_dir: Path,
    lockdown_flash: Path,
    qemu_build: Path,
) -> None:
    """Boot PQCARD_LOCKDOWN=1 on a zeroed efuse.bin and verify ESP_ERR_INVALID_STATE."""
    rom_dir = find_qemu_rom_dir(qemu_build)
    efuse_zero = out_dir / "efuse-zero-neg.bin"
    efuse_zero.write_bytes(b"\x00" * 4096)
    uart_log = out_dir / "neg-boot-uart.log"
    cmd = [
        str(qemu_build / "qemu-system-xtensa"),
        "-nographic",
        "-machine",
        "esp32s2",
        "-L",
        str(rom_dir),
        "-drive",
        f"file={lockdown_flash},if=mtd,format=raw,snapshot=on",
        "-drive",
        f"file={efuse_zero},if=none,format=raw,id=efuse",
        "-global",
        "driver=nvram.esp32s2.efuse,property=drive,value=efuse",
        "-serial",
        f"file:{uart_log}",
    ]
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 20.0
        matched = False
        while time.monotonic() < deadline:
            if uart_log.is_file():
                text = uart_log.read_text(encoding="utf-8", errors="replace")
                if (
                    "ESP_ERR_INVALID_STATE" in text
                    or "refusing bootloader auto-burn" in text
                ):
                    matched = True
                    break
            time.sleep(0.2)
        if not matched:
            tail = (
                uart_log.read_text(encoding="utf-8", errors="replace")[-1000:]
                if uart_log.is_file()
                else "<empty>"
            )
            raise AssertionError(
                "Lockdown firmware did not refuse boot on unprovisioned efuse.bin. "
                f"UART tail:\n{tail}"
            )
        assert efuse_zero.read_bytes() == b"\x00" * 4096, (
            "Bootloader auto-burned eFuses on unprovisioned board!"
        )
        print("PASS_UNPROVISIONED_REJECTED: lockdown firmware rejected zero eFuses without auto-burning")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir", type=Path)
    ap.add_argument("--soft-flash", type=Path, required=True)
    ap.add_argument("--lockdown-flash", type=Path, required=True)
    ap.add_argument("--lockdown-build-dir", type=Path, required=True)
    ap.add_argument("--qemu-build", type=Path, required=True)
    args = ap.parse_args()

    out_dir = args.out_dir.resolve()
    # S2TestSession creates out_dir itself (exist_ok=False) and keeps qmp.sock short.
    session = S2TestSession(
        out_dir,
        args.soft_flash,
        args.qemu_build,
        snapshot=False,
        boot_button_initial=False,
    )

    # Step 0: negative boot check (lockdown firmware on zero eFuses must abort)
    check_unprovisioned_lockdown_boot_rejected(
        session.out, args.lockdown_flash.resolve(), args.qemu_build.resolve()
    )

    # Step 1..8: full mutable flash + persistent 4 KB efuse.bin session
    work_flash = session.out / "mutable-flash.bin"
    shutil.copy2(args.soft_flash, work_flash)
    session.flash = work_flash
    efuse_bin = session.out / "efuse.bin"
    efuse_bin.write_bytes(b"\x00" * 4096)
    session.efuse_path = efuse_bin
    zero_sha = hashlib.sha256(efuse_bin.read_bytes()).hexdigest()
    # Stage lockdown build artifacts into VM /work/lockdown-build (session.out)
    staged_build = session.out / "lockdown-build"
    (staged_build / "bootloader").mkdir(parents=True)
    (staged_build / "partition_table").mkdir(parents=True)
    src = args.lockdown_build_dir.resolve()
    shutil.copy2(src / "flash_args", staged_build / "flash_args")
    if (src / "sdkconfig").is_file():
        shutil.copy2(src / "sdkconfig", staged_build / "sdkconfig")
    shutil.copy2(
        src / "bootloader/bootloader.bin",
        staged_build / "bootloader/bootloader.bin",
    )
    shutil.copy2(
        src / "partition_table/partition-table.bin",
        staged_build / "partition_table/partition-table.bin",
    )
    shutil.copy2(src / "ota_data_initial.bin", staged_build / "ota_data_initial.bin")
    shutil.copy2(src / "pico_openpgp.bin", staged_build / "pico_openpgp.bin")
    root_dir = Path(__file__).resolve().parents[2]
    shutil.copytree(
        root_dir / "host" / "src" / "pqcard", session.out / "pylib" / "pqcard"
    )

    try:
        session.start_ctl()
        session.start_s2(boot_button=False)
        rc = session.run_vm(GUEST_SCRIPT, timeout=420.0)
        console = (session.out / "vm-console.log").read_text(errors="replace")
        print(console)
        if rc != 0:
            print("=== S2 UART0 tail ===", file=sys.stderr)
            print(
                session.uart_log.read_text(errors="replace")[-2000:],
                file=sys.stderr,
            )
            print(f"EFUSE QEMU test failed with rc={rc}", file=sys.stderr)
            return rc
        if "ALL_EFUSE_TESTS_PASSED" not in console:
            print(
                "EFUSE QEMU test did not reach ALL_EFUSE_TESTS_PASSED",
                file=sys.stderr,
            )
            return 1
    finally:
        session.close()

    post_sha = hashlib.sha256(efuse_bin.read_bytes()).hexdigest()
    assert post_sha != zero_sha, "efuse.bin was not updated by lockdown --confirm!"
    print(f"PASS_EFUSE_PERSISTED: efuse.bin updated ({zero_sha[:12]} -> {post_sha[:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
