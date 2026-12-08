#!/usr/bin/env python3
"""End-to-end ESP32-S2 QEMU validation for Secure Boot v2 (SB-03/04/05).

Exercises the complete Secure Boot v2 lifecycle against real compiled
PQCARD_LOCKDOWN=1 (CONFIG_SECURE_BOOT_V2_ENABLED=y) ESP32-S2 firmware,
real ESP32-S2 ROM, persistent 4 KB efuse.bin, and Linux KVM USB/IP CCID:

  1. Phase 1 lockdown (`pqcard lockdown --stage phase1 --confirm`): burns
     BLOCK_KEY3 (HMAC_UP) + BLOCK_KEY1/2 (XTS_AES_256_KEY_1/2), auto-signs
     and flashes lockdown v1 (0.5.0), verifies `secure_boot=disabled`,
     `digests=0:absent,1:absent,2:absent`, `crypt_cnt=0(disabled)`.
  2. Seeds an SSH key (slot 0), provisions the ML-DSA-87 update key, and
     verifies BOOT-approved SSH signing under BLOCK_KEY3 HMAC_UP.
  3. Stage 2a lockdown (`pqcard lockdown --stage 2a --plan/--confirm`) on the
     already-Phase-1-locked board: burns BLOCK_KEY0 (SECURE_BOOT_DIGEST0) and
     revokes slots 1 & 2 while keeping SECURE_BOOT_EN=0 and preserving part0.
     Verifies `pqcard status` (`secure_boot=disabled`,
     `digests=0:present,1:revoked,2:revoked`) and slot 0 key survival.
  4. Stage 2a pre-gate negative checks:
     - Unsigned v2 app (with valid ML-DSA-87 manifest) rejected by esp_ota_end().
     - Wrong-RSA-key v2 app (with valid ML-DSA-87 manifest) rejected by esp_ota_end().
  5. Stage 2b lockdown (`pqcard lockdown --stage 2b --plan/--confirm`): burns
     DIS_BOOT_REMAP, DIS_LEGACY_SPI_BOOT, HARD_DIS_JTAG, SOFT_DIS_JTAG,
     ENABLE_SECURITY_DOWNLOAD, SECURE_BOOT_EN, and write-protects RD_DIS in
     one atomic batch (never burning DIS_DOWNLOAD_MODE or CRYPT_CNT).
     Reboots into signed normal mode and verifies `pqcard status`
     (`secure_boot=enabled`, `digests=0:present,1:revoked,2:revoked`,
     `secure_download=enabled`, `jtag=hard-disabled`, `crypt_cnt=0(disabled)`).
  6. Post-SECURE_BOOT_EN=1 negative CCID update checks:
     - Unsigned v2 app (valid ML-DSA-87 manifest) rejected by esp_ota_end().
     - Wrong-RSA-key v2 app (valid ML-DSA-87 manifest) rejected by esp_ota_end().
     - Wrong-ML-DSA-87-key v2 app (valid RSA-3072 signature) rejected at BEGIN
       with 0x6982 before erasing the inactive OTA slot.
  7. Post-SECURE_BOOT_EN=1 dual-signed CCID A/B OTA (`0.5.0 -> 0.5.1`) across
     ota_0 -> ota_1, verifying version, slot switch, and SSH signing survival.
  8. Post-SECURE_BOOT_EN=1 crash rollback (`0.5.1 -> 0.5.2-crash -> 0.5.1`)
     and post-rollback SSH signing verification.
  9. Host-side QEMU UART0 negative boot checks with the post-Stage-2b efuse.bin:
     - Second-stage SBv2 bootloader rejects a wrong-RSA-key app image on reboot.
     - ESP32-S2 ROM rejects a wrong-RSA-key bootloader image on reboot.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "host" / "src"))

from pqcard import keys, update  # noqa: E402
from vm_harness import S2TestSession, find_qemu_rom_dir  # noqa: E402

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

wait_usb_gone() {
  local target="$1"
  for i in $(seq 1 40); do
    if ! lsusb 2>/dev/null | grep -qi "$target"; then
      return 0
    fi
    sleep 0.25
  done
  return 0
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
  rm -f /run/pcscd/pcscd.comm /run/pcscd/pcscd.pid
}

enter_rom_mode() {
  stop_pcscd
  ctl BOOT_PRESS
  ctl RESET
  wait_usb_gone "2e8a:10ff"
  attach_usbip
  local found=0
  for i in $(seq 1 60); do
    if lsusb 2>/dev/null | grep -qi "303a:0002" && [ -e /dev/ttyACM0 ]; then
      found=1
      break
    fi
    sleep 0.25
  done
  [ "$found" -eq 1 ]
  rm -f /work/stop-reattach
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
}

exit_rom_to_ccid() {
  local log="$1"
  touch /work/stop-reattach
  kill "$REATTACH_PID" 2>/dev/null || true
  wait "$REATTACH_PID" 2>/dev/null || true
  ctl BOOT_RELEASE
  ctl RELAUNCH
  wait_usb_gone "303a:0002"
  attach_usbip
  wait_usb_id "2e8a:10ff"
  start_pcscd "$log"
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

send_raw_ota_expect_reject() {
  local image_path="$1"
  local manifest_path="$2"
  local sig_path="$3"
  local expect_stage="$4"
  local expect_sw="$5"
  python3 - "$image_path" "$manifest_path" "$sig_path" "$expect_stage" "$expect_sw" <<'PYEOF'
import sys
from pathlib import Path
from pqcard import update
from pqcard.transport import CardStatus, apdu, apdu_extended, connect_card, stream_update_chunks

image = Path(sys.argv[1]).read_bytes()
manifest = Path(sys.argv[2]).read_bytes()
sig = Path(sys.argv[3]).read_bytes()
expect_stage = sys.argv[4]
expect_sw = int(sys.argv[5], 16)

conn = connect_card()
try:
    apdu(conn, 0x20, 0x00, 0x83, b"12345678")
    try:
        apdu_extended(
            conn,
            update.PQC_INS_UPDATE,
            update.PQC_UPDATE_BEGIN,
            0x00,
            manifest + sig,
            response_size=7,
        )
    except CardStatus as err:
        if expect_stage == "begin":
            assert err.status == expect_sw, f"BEGIN expected 0x{expect_sw:04X}, got 0x{err.status:04X}"
            print(f"REJECTED_AT_BEGIN: 0x{err.status:04X}")
            sys.exit(0)
        raise
    assert expect_stage != "begin", "expected rejection at BEGIN, but BEGIN succeeded"
    stream_update_chunks(
        conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_DATA, 0x00, image
    )
    try:
        apdu(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_END, 0x00, b"", response_size=32)
    except CardStatus as err:
        assert err.status == expect_sw, f"END expected 0x{expect_sw:04X}, got 0x{err.status:04X}"
        print(f"REJECTED_AT_END: 0x{err.status:04X}")
        sys.exit(0)
    raise AssertionError("expected rejection at END, but END succeeded")
finally:
    conn.disconnect()
PYEOF
}

echo "=== 1. Phase 1 lockdown (HMAC + FE keys) with SBv2 lockdown v1 (0.5.0) ==="
enter_rom_mode
pqcard lockdown --keys /work/owner-keys --port /dev/ttyACM0 --build-dir /work/sb-v1-build \
  --stage phase1 --confirm --serial 00:00:00:00:00:00 \
  --confirm-phrase "LOCKDOWN 00:00:00:00:00:00" --no-ccid-verify
exit_rom_to_ccid /work/pcscd-p1.log

P1_STATUS="$(pqcard --reader "$READER" status)"
printf '%s\n' "$P1_STATUS"
printf '%s\n' "$P1_STATUS" | grep -q "build=lockdown hmac_key_id=3"
printf '%s\n' "$P1_STATUS" | grep -q "hmac=BLOCK_KEY3:HMAC_UP(rd,wr,purpose)"
printf '%s\n' "$P1_STATUS" | grep -q "crypt_cnt=0(disabled)"
printf '%s\n' "$P1_STATUS" | grep -q "secure_boot=disabled"
printf '%s\n' "$P1_STATUS" | grep -q "digests=0:absent,1:absent,2:absent"
echo "PASS_STAGE_P1: Phase 1 lockdown + signed SBv2 image booted without auto-burning SB eFuses"

echo "=== 2. Seed SSH key (slot 0), provision ML-DSA-87 update key, sign ==="
run_no_tty pqcard --reader "$READER" keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment sb-persist-key
pqcard --reader "$READER" pubkey --slot 0 > /work/slot0.pub
printf 'sb persistence test\n' > /work/msg.txt
sign_and_verify /work/slot0.pub sb@test /work/msg.txt /work/agent-p1.log
run_no_tty pqcard --reader "$READER" update-key provision --keys /work/owner-keys
echo "PASS_P1_KEY_AND_UPDATE_KEY: slot 0 keygen/sign + ML-DSA-87 update key provisioned"

echo "=== 3. Stage 2a lockdown (--plan and --confirm) on already-Phase-1-locked board ==="
enter_rom_mode
PLAN_2A="$(pqcard lockdown --keys /work/owner-keys --port /dev/ttyACM0 --build-dir /work/sb-v1-build --stage 2a --plan)"
printf '%s\n' "$PLAN_2A"
printf '%s\n' "$PLAN_2A" | grep -q "BLOCK_KEY0"
printf '%s\n' "$PLAN_2A" | grep -q "SECURE_BOOT_DIGEST0"
printf '%s\n' "$PLAN_2A" | grep -q "SECURE_BOOT_KEY_REVOKE1=1"
printf '%s\n' "$PLAN_2A" | grep -q "already locked; untouched"
sleep 1.5
for i in $(seq 1 60); do [ -e /dev/ttyACM0 ] && break; sleep 0.25; done

pqcard lockdown --keys /work/owner-keys --port /dev/ttyACM0 --build-dir /work/sb-v1-build \
  --stage 2a --confirm --serial 00:00:00:00:00:00 \
  --confirm-phrase "LOCKDOWN-2A 00:00:00:00:00:00" --no-ccid-verify
exit_rom_to_ccid /work/pcscd-2a.log

S2A_STATUS="$(pqcard --reader "$READER" status)"
printf '%s\n' "$S2A_STATUS"
printf '%s\n' "$S2A_STATUS" | grep -q "build=lockdown hmac_key_id=3"
printf '%s\n' "$S2A_STATUS" | grep -q "crypt_cnt=0(disabled)"
printf '%s\n' "$S2A_STATUS" | grep -q "secure_boot=disabled"
printf '%s\n' "$S2A_STATUS" | grep -q "digests=0:present,1:revoked,2:revoked"
printf '%s\n' "$S2A_STATUS" | grep -q "secure_download=disabled jtag=enabled"
pqcard --reader "$READER" list | grep -q "sb-persist-key"
echo "PASS_STAGE_2A: BLOCK_KEY0 burned, slots 1 & 2 revoked, SECURE_BOOT_EN=0, part0 preserved"

echo "=== 4. Stage 2a pre-gate negative checks (esp_ota_end RSA-3072 verification) ==="
send_raw_ota_expect_reject /work/v2.unsigned.bin /work/v2.unsigned.manifest.bin /work/v2.unsigned.sig.bin end 6A80
echo "PASS_2A_REJECT_UNSIGNED: unsigned image rejected at END (0x6A80) during Stage 2a"

send_raw_ota_expect_reject /work/v2.wrong-rsa.bin /work/v2.wrong-rsa.manifest.bin /work/v2.wrong-rsa.sig.bin end 6A80
echo "PASS_2A_REJECT_WRONG_RSA: wrong-RSA-key image (valid ML-DSA-87) rejected at END (0x6A80) during Stage 2a"

echo "=== 5. Stage 2b lockdown (--plan and --confirm: SECURE_BOOT_EN=1, SDM, JTAG disable) ==="
enter_rom_mode
PLAN_2B="$(pqcard lockdown --keys /work/owner-keys --port /dev/ttyACM0 --stage 2b --plan)"
printf '%s\n' "$PLAN_2B"
printf '%s\n' "$PLAN_2B" | grep -q "SECURE_BOOT_EN=1"
printf '%s\n' "$PLAN_2B" | grep -q "ENABLE_SECURITY_DOWNLOAD=1"
printf '%s\n' "$PLAN_2B" | grep -q "HARD_DIS_JTAG=1"
printf '%s\n' "$PLAN_2B" | grep -q "DIS_DOWNLOAD_MODE is NOT burned"
sleep 1.5
for i in $(seq 1 60); do [ -e /dev/ttyACM0 ] && break; sleep 0.25; done

pqcard lockdown --keys /work/owner-keys --port /dev/ttyACM0 \
  --stage 2b --confirm --serial 00:00:00:00:00:00 \
  --confirm-phrase "LOCKDOWN-2B 00:00:00:00:00:00" --no-ccid-verify
exit_rom_to_ccid /work/pcscd-2b.log

S2B_STATUS="$(pqcard --reader "$READER" status)"
printf '%s\n' "$S2B_STATUS"
printf '%s\n' "$S2B_STATUS" | grep -q "build=lockdown hmac_key_id=3"
printf '%s\n' "$S2B_STATUS" | grep -q "crypt_cnt=0(disabled)"
printf '%s\n' "$S2B_STATUS" | grep -q "secure_boot=enabled"
printf '%s\n' "$S2B_STATUS" | grep -q "digests=0:present,1:revoked,2:revoked"
printf '%s\n' "$S2B_STATUS" | grep -q "secure_download=enabled jtag=hard+soft-disabled"
sign_and_verify /work/slot0.pub sb@test /work/msg.txt /work/agent-2b.log
echo "PASS_STAGE_2B: SECURE_BOOT_EN=1 signed boot, status, and SSH signing verified"

echo "=== 6. Post-SECURE_BOOT_EN=1 negative CCID OTA checks ==="
send_raw_ota_expect_reject /work/v2.unsigned.bin /work/v2.unsigned.manifest.bin /work/v2.unsigned.sig.bin end 6A80
echo "PASS_2B_REJECT_UNSIGNED: unsigned image rejected at END (0x6A80) under SECURE_BOOT_EN=1"

send_raw_ota_expect_reject /work/v2.wrong-rsa.bin /work/v2.wrong-rsa.manifest.bin /work/v2.wrong-rsa.sig.bin end 6A80
echo "PASS_2B_REJECT_WRONG_RSA: wrong-RSA-key image (valid ML-DSA-87) rejected at END (0x6A80) under SECURE_BOOT_EN=1"

send_raw_ota_expect_reject /work/v2.valid-rsa.bin /work/v2.wrong-ml.manifest.bin /work/v2.wrong-ml.sig.bin begin 6982
echo "PASS_2B_REJECT_WRONG_MLDSA: wrong-ML-DSA-87 image (valid RSA-3072) rejected at BEGIN (0x6982) under SECURE_BOOT_EN=1"

echo "=== 7. Post-SECURE_BOOT_EN=1 dual-signed CCID A/B OTA (0.5.0 -> 0.5.1) ==="
python3 - <<'PYEOF'
import json
from pathlib import Path
from pqcard import update
from pqcard.transport import apdu, apdu_extended, connect_card, stream_update_chunks

WORK = Path("/work")
META = json.loads((WORK / "sb-meta.json").read_text())

conn = connect_card()
try:
    st0 = update.get_ota_status(conn)
    assert st0.running_slot == 0 and st0.app_version == META["v1_version"], st0
    apdu(conn, 0x20, 0x00, 0x83, b"12345678")
    image = (WORK / "v2.valid-rsa.bin").read_bytes()
    manifest = (WORK / "v2.valid.manifest.bin").read_bytes()
    sig = (WORK / "v2.valid.sig.bin").read_bytes()
    apdu_extended(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_BEGIN, 0x00, manifest + sig, response_size=7)
    stream_update_chunks(
        conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_DATA, 0x00, image
    )
    apdu(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_END, 0x00, b"", response_size=32)
    apdu(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_ACTIVATE, 0x00, b"")
finally:
    conn.disconnect()
PYEOF

stop_pcscd
sleep 1.0
ctl RELAUNCH
wait_usb_gone "2e8a:10ff"
attach_usbip
wait_usb_id "2e8a:10ff"
start_pcscd /work/pcscd-ota-v2.log

python3 - <<'PYEOF'
import json
from pathlib import Path
from pqcard import update
from pqcard.transport import connect_card

META = json.loads((Path("/work") / "sb-meta.json").read_text())
conn = connect_card()
try:
    st1 = update.get_ota_status(conn)
    print(f"Post-OTA status: slot={st1.running_slot} boot={st1.boot_state_name} ver={st1.app_version!r}")
    assert st1.running_slot == 1, f"expected slot 1, got {st1.running_slot}"
    assert st1.app_version == META["v2_version"], f"expected {META['v2_version']}, got {st1.app_version}"
    assert st1.boot_state_name == "confirmed", f"expected confirmed, got {st1.boot_state_name}"
finally:
    conn.disconnect()
PYEOF
pqcard --reader "$READER" status | grep -q "secure_boot=enabled"
sign_and_verify /work/slot0.pub sb@test /work/msg.txt /work/agent-v2.log
echo "PASS_2B_OTA_SWITCH: dual-signed CCID OTA 0.5.0 -> 0.5.1 + SSH signing verified under SECURE_BOOT_EN=1"

echo "=== 8. Post-SECURE_BOOT_EN=1 crash rollback (0.5.1 -> 0.5.2-crash -> 0.5.1) ==="
python3 - <<'PYEOF'
from pathlib import Path
from pqcard import update
from pqcard.transport import apdu, apdu_extended, connect_card, stream_update_chunks

WORK = Path("/work")
conn = connect_card()
try:
    apdu(conn, 0x20, 0x00, 0x83, b"12345678")
    image = (WORK / "crash.valid-rsa.bin").read_bytes()
    manifest = (WORK / "crash.valid.manifest.bin").read_bytes()
    sig = (WORK / "crash.valid.sig.bin").read_bytes()
    apdu_extended(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_BEGIN, 0x00, manifest + sig, response_size=7)
    stream_update_chunks(
        conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_DATA, 0x00, image
    )
    apdu(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_END, 0x00, b"", response_size=32)
    apdu(conn, update.PQC_INS_UPDATE, update.PQC_UPDATE_ACTIVATE, 0x00, b"")
finally:
    conn.disconnect()
PYEOF

stop_pcscd
sleep 1.0
ctl RELAUNCH
wait_usb_gone "2e8a:10ff"
# Crash image reboots once automatically, then bootloader rolls back to slot 1 (0.5.1).
sleep 3.0
attach_usbip
wait_usb_id "2e8a:10ff"
start_pcscd /work/pcscd-rollback.log

python3 - <<'PYEOF'
import json
from pathlib import Path
from pqcard import update
from pqcard.transport import connect_card

META = json.loads((Path("/work") / "sb-meta.json").read_text())
conn = connect_card()
try:
    st2 = update.get_ota_status(conn)
    print(f"Post-rollback status: slot={st2.running_slot} boot={st2.boot_state_name} ver={st2.app_version!r}")
    assert st2.running_slot == 1, f"expected rollback to slot 1, got {st2.running_slot}"
    assert st2.app_version == META["v2_version"], f"expected {META['v2_version']}, got {st2.app_version}"
finally:
    conn.disconnect()
PYEOF
sign_and_verify /work/slot0.pub sb@test /work/msg.txt /work/agent-rollback.log
echo "PASS_2B_CRASH_ROLLBACK: automatic rollback to 0.5.1 + SSH signing verified under SECURE_BOOT_EN=1"

stop_pcscd
echo "ALL_SB_TESTS_PASSED"
"""


def check_qemu_uart_boot_rejected(
    out_dir: Path,
    flash_img: Path,
    efuse_bin: Path,
    qemu_build: Path,
    *,
    label: str,
    expected_substrings: tuple[str, ...],
) -> None:
    """Boot QEMU headless with persistent efuse.bin and assert UART logs a rejection."""
    uart_log = out_dir / f"uart-{label}.log"
    efuse_copy = out_dir / f"efuse-{label}.bin"
    shutil.copy2(efuse_bin, efuse_copy)
    rom_dir = find_qemu_rom_dir(qemu_build)
    cmd = [
        str(qemu_build / "qemu-system-xtensa"),
        "-M",
        "esp32s2,boot-button=off",
        "-L",
        str(rom_dir),
        "-drive",
        f"file={flash_img},if=mtd,format=raw,snapshot=on",
        "-drive",
        f"file={efuse_copy},if=none,format=raw,id=efuse",
        "-global",
        "driver=nvram.esp32s2.efuse,property=drive,value=efuse",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        f"file:{uart_log}",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 20.0
        matched = ""
        while time.monotonic() < deadline:
            if uart_log.is_file():
                text = uart_log.read_text(encoding="utf-8", errors="replace")
                for needle in expected_substrings:
                    if needle in text:
                        matched = needle
                        break
                if matched:
                    break
            time.sleep(0.2)
        if not matched:
            tail = (
                uart_log.read_text(encoding="utf-8", errors="replace")[-1200:]
                if uart_log.is_file()
                else "<empty>"
            )
            raise AssertionError(
                f"{label}: expected one of {expected_substrings!r} in UART0 log. "
                f"UART tail:\n{tail}"
            )
        print(f"PASS_{label.upper()}: rejected with {matched!r}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def _prepare_signed_artifacts(
    work: Path,
    owner_bundle: keys.KeyBundle,
    wrong_bundle: keys.KeyBundle,
    v2_app: Path,
    crash_app: Path,
    v1_build_dir: Path,
) -> tuple[Path, Path]:
    """Pre-sign all valid & invalid test payloads on the host before launching VM."""
    # 1. Unsigned v2 app with valid ML-DSA-87 manifest
    v2_unsigned = work / "v2.unsigned.bin"
    shutil.copy2(v2_app, v2_unsigned)
    m, s, _, _ = update.sign_and_verify_manifest(owner_bundle, v2_unsigned.read_bytes())
    (work / "v2.unsigned.manifest.bin").write_bytes(m)
    (work / "v2.unsigned.sig.bin").write_bytes(s)

    # 2. Wrong-RSA-key v2 app with valid ML-DSA-87 manifest
    v2_wrong_rsa = work / "v2.wrong-rsa.bin"
    update.sign_rsa_secure_boot_v2(v2_app, wrong_bundle.secure_boot_key, v2_wrong_rsa)
    m, s, _, _ = update.sign_and_verify_manifest(
        owner_bundle, v2_wrong_rsa.read_bytes()
    )
    (work / "v2.wrong-rsa.manifest.bin").write_bytes(m)
    (work / "v2.wrong-rsa.sig.bin").write_bytes(s)

    # 3. Valid-RSA-key v2 app with valid ML-DSA-87 manifest AND wrong ML-DSA-87 manifest
    v2_valid_rsa = work / "v2.valid-rsa.bin"
    update.sign_rsa_secure_boot_v2(v2_app, owner_bundle.secure_boot_key, v2_valid_rsa)
    m, s, _, _ = update.sign_and_verify_manifest(
        owner_bundle, v2_valid_rsa.read_bytes()
    )
    (work / "v2.valid.manifest.bin").write_bytes(m)
    (work / "v2.valid.sig.bin").write_bytes(s)
    wm, ws, _, _ = update.sign_and_verify_manifest(
        wrong_bundle, v2_valid_rsa.read_bytes()
    )
    (work / "v2.wrong-ml.manifest.bin").write_bytes(wm)
    (work / "v2.wrong-ml.sig.bin").write_bytes(ws)

    # 4. Valid dual-signed crash image
    crash_valid_rsa = work / "crash.valid-rsa.bin"
    update.sign_rsa_secure_boot_v2(
        crash_app, owner_bundle.secure_boot_key, crash_valid_rsa
    )
    cm, cs, _, _ = update.sign_and_verify_manifest(
        owner_bundle, crash_valid_rsa.read_bytes()
    )
    (work / "crash.valid.manifest.bin").write_bytes(cm)
    (work / "crash.valid.sig.bin").write_bytes(cs)

    # 5. Wrong-RSA-key bootloader (for ROM rejection check)
    bl_wrong_rsa = work / "bootloader.wrong-rsa.bin"
    update.sign_rsa_secure_boot_v2(
        v1_build_dir / "bootloader/bootloader.bin",
        wrong_bundle.secure_boot_key,
        bl_wrong_rsa,
    )
    return v2_wrong_rsa, bl_wrong_rsa


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("out_dir", type=Path)
    ap.add_argument("--soft-flash", type=Path, required=True)
    ap.add_argument("--v1-build-dir", type=Path, required=True)
    ap.add_argument("--v1-version", required=True)
    ap.add_argument("--v2-app", type=Path, required=True)
    ap.add_argument("--v2-version", required=True)
    ap.add_argument("--crash-app", type=Path, required=True)
    ap.add_argument("--qemu-build", type=Path, required=True)
    args = ap.parse_args()

    session = S2TestSession(
        args.out_dir.resolve(),
        args.soft_flash,
        args.qemu_build,
        snapshot=False,
        boot_button_initial=False,
    )

    work_flash = session.out / "mutable-flash.bin"
    shutil.copy2(args.soft_flash, work_flash)
    session.flash = work_flash
    efuse_bin = session.out / "efuse.bin"
    efuse_bin.write_bytes(b"\x00" * 4096)
    session.efuse_path = efuse_bin

    # Generate owner and wrong key bundles on the host
    owner_bundle = keys.init_key_bundle(
        session.out / "owner-keys", serial="00:00:00:00:00:00"
    )
    wrong_bundle = keys.init_key_bundle(
        session.out / "wrong-keys", serial="00:00:00:00:00:00"
    )

    # Stage v1 lockdown build directory into /work/sb-v1-build
    staged_v1 = session.out / "sb-v1-build"
    (staged_v1 / "bootloader").mkdir(parents=True)
    (staged_v1 / "partition_table").mkdir(parents=True)
    src = args.v1_build_dir.resolve()
    for rel in (
        "flash_args",
        "sdkconfig",
        "bootloader/bootloader.bin",
        "partition_table/partition-table.bin",
        "ota_data_initial.bin",
        "pico_openpgp.bin",
    ):
        shutil.copy2(src / rel, staged_v1 / rel)

    v2_wrong_rsa, bl_wrong_rsa = _prepare_signed_artifacts(
        session.out,
        owner_bundle,
        wrong_bundle,
        args.v2_app.resolve(),
        args.crash_app.resolve(),
        src,
    )

    (session.out / "sb-meta.json").write_text(
        json.dumps({"v1_version": args.v1_version, "v2_version": args.v2_version}),
        encoding="utf-8",
    )
    shutil.copytree(ROOT / "host" / "src" / "pqcard", session.out / "pylib" / "pqcard")

    try:
        session.start_ctl()
        session.start_s2(boot_button=False)
        rc = session.run_vm(GUEST_SCRIPT, timeout=480.0)
        console = (session.out / "vm-console.log").read_text(errors="replace")
        print(console)
        if rc != 0:
            print("=== S2 UART0 tail ===", file=sys.stderr)
            print(
                session.uart_log.read_text(errors="replace")[-2500:],
                file=sys.stderr,
            )
            print(f"SB QEMU test failed with rc={rc}", file=sys.stderr)
            return rc
        if "ALL_SB_TESTS_PASSED" not in console:
            print("SB QEMU test did not reach ALL_SB_TESTS_PASSED", file=sys.stderr)
            return 1
    finally:
        session.close()

    # Step 9a: Bootloader rejection of wrong-RSA-key app image on reboot (SB-04)
    bad_app_flash = session.out / "bad-app-flash.bin"
    raw = bytearray(work_flash.read_bytes())
    wrong_app_bytes = v2_wrong_rsa.read_bytes()
    # Overwrite both ota_0 (0x20000) and ota_1 (0x300000) with wrong-RSA-key app
    raw[0x20000 : 0x20000 + len(wrong_app_bytes)] = wrong_app_bytes
    raw[0x300000 : 0x300000 + len(wrong_app_bytes)] = wrong_app_bytes
    bad_app_flash.write_bytes(raw)
    check_qemu_uart_boot_rejected(
        session.out,
        bad_app_flash,
        efuse_bin,
        args.qemu_build.resolve(),
        label="bootloader_reject_wrong_rsa_app",
        expected_substrings=(
            "Secure Boot V2 verification failed",
            "No bootable app partitions",
        ),
    )

    # Step 9b: ESP32-S2 ROM rejection of wrong-RSA-key bootloader on reboot (SB-04)
    bad_bl_flash = session.out / "bad-bl-flash.bin"
    raw_bl = bytearray(work_flash.read_bytes())
    wrong_bl_bytes = bl_wrong_rsa.read_bytes()
    raw_bl[0x1000 : 0x1000 + len(wrong_bl_bytes)] = wrong_bl_bytes
    bad_bl_flash.write_bytes(raw_bl)
    check_qemu_uart_boot_rejected(
        session.out,
        bad_bl_flash,
        efuse_bin,
        args.qemu_build.resolve(),
        label="rom_reject_wrong_rsa_bootloader",
        expected_substrings=(
            "Secure boot verification failed",
            "secure boot",
            "Signature verification failed",
            "invalid header",
        ),
    )

    efuse_sha = hashlib.sha256(efuse_bin.read_bytes()).hexdigest()
    print(f"PASS_SB_FULL_MATRIX: all Secure Boot v2 QEMU tests passed (efuse sha256={efuse_sha[:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
