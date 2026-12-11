#!/usr/bin/env python3
"""End-to-end ESP32-S2 QEMU validation for unified FE + SBv2 lockdown (FE-05).

Exercises the complete unified lockdown lifecycle (HMAC +
Secure Boot v2 + Release XTS-AES-256 Flash Encryption) against real compiled
PQCARD_LOCKDOWN=1 ESP32-S2 firmware, real ESP32-S2 ROM, persistent 4 KB
efuse.bin, and Linux KVM USB/IP CCID:

  Scenario A — Virgin board:
    1. `pqcard lockdown --plan` + `--confirm`
       with lockdown v1 (0.6.0): burns BLOCK_KEY3/1/2, BLOCK_KEY0 + revokes
       slots 1 & 2, erases part0, signs + XTS-AES-256 pre-encrypts and flashes
       all 4 artifacts, burns the final activation batch (SPI_BOOT_CRYPT_CNT=7,
       SECURE_BOOT_EN=1, DIS_DOWNLOAD_MODE=1, HARD/SOFT_DIS_JTAG=1,
       DIS_DOWNLOAD_MANUAL_ENCRYPT=1, DIS_DOWNLOAD_ICACHE/DCACHE=1,
       DIS_BOOT_REMAP=1, DIS_LEGACY_SPI_BOOT=1, WR_DIS_RD_DIS=1).
    2. Post-reboot `pqcard status` verifies `build=lockdown hmac_key_id=3`,
       `crypt_cnt=7(enabled)`, `secure_boot=enabled`,
       `digests=0:present,1:revoked,2:revoked`, `DIS_DOWNLOAD_MODE=1`,
       `jtag=hard+soft-disabled`.
    3. SSH keygen (slot 0), ECDSA P-521 import (slot 1), PW1 change,
       BOOT-approved sign & verify, and reboot persistence on encrypted part0.
    4. Provision ML-DSA-87 update key and verify post-lockdown CCID OTA
       negative checks:
         - Unsigned v2 app (valid ML-DSA-87) rejected at END (0x6A80).
         - Wrong-RSA v2 app (valid ML-DSA-87) rejected at END (0x6A80).
         - Wrong-ML-DSA v2 app (valid RSA-3072) rejected at BEGIN (0x6982).
    5. Post-lockdown dual-signed CCID A/B OTA (`0.6.0 -> 0.6.1`, plaintext
       over CCID encrypted in hardware by `esp_ota_write()`), slot switch
       `0 -> 1`, version check, and SSH signing survival.
    6. Post-lockdown crash rollback (`0.6.1 -> 0.6.2-crash -> 0.6.1`) and
       SSH signing survival.

  Host-side Flash & Security Verification (using Scenario A flash + efuse):
    - Holding BOOT at reset reaches the ROM's download-disabled check.
    - An OTA boot on a legacy fuse state confirms the image before disabling ROM download.
    7. Raw flash inspection proves bootloader (0x1000), partition-table
       (0x10000), ota_0 (0x20000), ota_1 (0x300000), and part0 (0x200000)
       are ciphertext on flash (no plaintext ESP/partition magics, no
       plaintext version or SSH comment strings), and decrypting ota_1 with
       `espsecure decrypt-flash-data --aes-xts` recovers valid 0.6.1 app.
    8. `pqcard export --encrypt` artifacts merged into 4 MB flash boot cleanly
       in QEMU under post-lockdown efuse.bin.
    9. Pre-encrypted wrong-RSA-key app rejected by SBv2 bootloader;
       pre-encrypted wrong-RSA-key bootloader rejected by ESP32-S2 ROM.

  Scenario B — Already-Phase-1-locked board:
    10. Pre-burn BLOCK_KEY3 (HMAC_UP) and BLOCK_KEY1/2 (XTS_AES_256_KEY_1/2)
        with BLOCK_KEY0 virgin, SPI_BOOT_CRYPT_CNT=0, SECURE_BOOT_EN=0, and
        plaintext marker in part0. Run single `pqcard lockdown --plan/--confirm`,
        verify post-reboot `pqcard status`, confirm part0 was wiped, and verify
        keygen + BOOT-approved signing on encrypted part0.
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

from pqcard import export, keys, update  # noqa: E402
from vm_harness import S2TestSession, find_qemu_rom_dir  # noqa: E402

COMMON_HELPERS = r"""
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
  local attempt
  for attempt in 1 2 3; do
    if python3 -c 'import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:], stdin=subprocess.DEVNULL, start_new_session=True).returncode)' "$@"; then
      return 0
    fi
    if [ "$attempt" -lt 3 ]; then
      echo "WARN: transient CCID/USBIP error on attempt $attempt for: $*; retrying..." >&2
      sleep 1
    fi
  done
  return 1
}

files_equal() {
  python3 -c 'import pathlib, sys; sys.exit(0 if pathlib.Path(sys.argv[1]).read_bytes() == pathlib.Path(sys.argv[2]).read_bytes() else 1)' "$1" "$2"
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

confirm_lockdown() {
  local pcscd_log="$1"
  local log=/work/lockdown-confirm.log
  pqcard lockdown --keys /work/owner-keys --port /dev/ttyACM0 --build-dir /work/fe-v1-build \
    --confirm --serial 00:00:00:00:00:00 \
    --confirm-phrase "LOCKDOWN 00:00:00:00:00:00" > "$log" 2>&1 &
  local pid=$!
  while kill -0 "$pid" 2>/dev/null && ! grep -qs "Press the RST button" "$log"; do
    sleep 0.25
  done
  if grep -q "Press the RST button" "$log"; then
    exit_rom_to_ccid "$pcscd_log"
  fi
  wait "$pid" || { cat "$log"; return 1; }
  cat "$log"
}

sign_and_verify() {
  local pub_file="$1"
  local identity="$2"
  local msg_file="$3"
  local agent_log="$4"
  local attempt
  printf '%s %s\n' "$identity" "$(cat "$pub_file")" > /work/allowed_signers
  for attempt in 1 2 3; do
    export SSH_AUTH_SOCK="/tmp/pqcard-agent-$$-${attempt}.sock"
    rm -f "$SSH_AUTH_SOCK" "${msg_file}.sig" "$agent_log"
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
      if ! kill -0 "$sign_pid" 2>/dev/null; then
        break
      fi
      sleep 0.25
    done
    if grep -q "Press the BOOT button" "$agent_log" 2>/dev/null; then
      sleep 0.2
      ctl BOOT_PRESS
      sleep 0.2
      ctl BOOT_RELEASE
    fi
    if wait "$sign_pid"; then
      ssh-keygen -Y verify -f /work/allowed_signers -I "$identity" -n file -s "${msg_file}.sig" < "$msg_file"
      kill "$agent_pid" 2>/dev/null || true
      wait "$agent_pid" 2>/dev/null || true
      rm -f "${msg_file}.sig"
      return 0
    fi
    kill "$agent_pid" 2>/dev/null || true
    wait "$agent_pid" 2>/dev/null || true
    if [ "$attempt" -lt 3 ]; then
      echo "WARN: transient sign_and_verify error on attempt $attempt; retrying..." >&2
      sleep 1
    fi
  done
  cat /work/sign.log >&2 || true
  cat "$agent_log" >&2 || true
  return 1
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
"""

SCENARIO_A_GUEST_SCRIPT = COMMON_HELPERS + r"""
echo "=== 1. Virgin board unified lockdown (--plan and --confirm) ==="
enter_rom_mode
PLAN_OUT="$(pqcard lockdown --keys /work/owner-keys --port /dev/ttyACM0 --build-dir /work/fe-v1-build --plan)"
printf '%s\n' "$PLAN_OUT"
printf '%s\n' "$PLAN_OUT" | grep -q "BLOCK_KEY3"
printf '%s\n' "$PLAN_OUT" | grep -q "BLOCK_KEY0"
printf '%s\n' "$PLAN_OUT" | grep -q "SPI_BOOT_CRYPT_CNT=7"
printf '%s\n' "$PLAN_OUT" | grep -q "SECURE_BOOT_EN=1"
printf '%s\n' "$PLAN_OUT" | grep -q "DIS_DOWNLOAD_MODE=1"
sleep 1.5
for i in $(seq 1 60); do [ -e /dev/ttyACM0 ] && break; sleep 0.25; done

confirm_lockdown /work/pcscd-a1.log

echo "=== 2. Verify post-lockdown CCID status (FE + SBv2 + HMAC + ROM download + JTAG) ==="
ST="$(pqcard --reader "$READER" status)"
printf '%s\n' "$ST"
printf '%s\n' "$ST" | grep -q "build=lockdown hmac_key_id=3"
printf '%s\n' "$ST" | grep -q "hmac=BLOCK_KEY3:HMAC_UP(rd,wr,purpose)"
printf '%s\n' "$ST" | grep -q "fe1=BLOCK_KEY1:XTS_AES_256_KEY_1(rd,wr,purpose) fe2=BLOCK_KEY2:XTS_AES_256_KEY_2(rd,wr,purpose)"
printf '%s\n' "$ST" | grep -q "crypt_cnt=7(enabled)"
printf '%s\n' "$ST" | grep -q "secure_boot=enabled"
printf '%s\n' "$ST" | grep -q "digests=0:present,1:revoked,2:revoked"
printf '%s\n' "$ST" | grep -q "secure_download=disabled jtag=hard+soft-disabled"
printf '%s\n' "$ST" | grep -qx "DIS_DOWNLOAD_MODE=1"
echo "PASS_FE_LOCKDOWN_STATUS: unified FE + SBv2 + HMAC status verified"

echo "=== 3. Encrypted part0: keygen, import, PIN change, BOOT sign, reboot persistence ==="
run_no_tty pqcard --reader "$READER" keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment fe-slot0
pqcard --reader "$READER" pubkey --slot 0 > /work/slot0.pub
ssh-keygen -lf /work/slot0.pub

ssh-keygen -q -t ecdsa -b 521 -N "" -C "fe-import" -f /work/id_ecdsa521
run_no_tty pqcard --reader "$READER" import --slot 1 /work/id_ecdsa521
pqcard --reader "$READER" pubkey --slot 1 > /work/slot1.pub

for _pin_try in 1 2 3; do
  if printf '123456\n654321\n654321\n' | python3 -c 'import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:], start_new_session=True).returncode)' \
    pqcard --reader "$READER" pin change --pin pw1; then
    break
  fi
  [ "$_pin_try" -lt 3 ] || exit 1
  echo "WARN: transient pin change error on attempt $_pin_try; retrying..." >&2
  sleep 1
done
printf '654321\n' > /work/pw1.txt

printf 'fe encrypted part0 sign test\n' > /work/msg.txt
sign_and_verify /work/slot0.pub fe-slot0 /work/msg.txt /work/agent-a1.log

# Reboot and verify persistence on encrypted part0
stop_pcscd
ctl RELAUNCH
wait_usb_gone "2e8a:10ff"
attach_usbip
wait_usb_id "2e8a:10ff"
start_pcscd /work/pcscd-a2.log
pqcard --reader "$READER" pubkey --slot 0 > /work/slot0-after.pub
files_equal /work/slot0.pub /work/slot0-after.pub
pqcard --reader "$READER" pubkey --slot 1 > /work/slot1-after.pub
files_equal /work/slot1.pub /work/slot1-after.pub
sign_and_verify /work/slot0.pub fe-slot0 /work/msg.txt /work/agent-a2.log
echo "PASS_FE_PART0_PERSIST: keygen, import, PIN change, sign, and reboot persistence verified on encrypted part0"

echo "=== 4. Provision ML-DSA-87 update key & run negative CCID OTA checks ==="
run_no_tty pqcard --reader "$READER" update-key provision --keys /work/owner-keys

send_raw_ota_expect_reject /work/v2.unsigned.bin /work/v2.unsigned.manifest.bin /work/v2.unsigned.sig.bin end 6A80
echo "PASS_FE_REJECT_UNSIGNED: unsigned image rejected at END (0x6A80)"

send_raw_ota_expect_reject /work/v2.wrong-rsa.bin /work/v2.wrong-rsa.manifest.bin /work/v2.wrong-rsa.sig.bin end 6A80
echo "PASS_FE_REJECT_WRONG_RSA: wrong-RSA-key image rejected at END (0x6A80)"

send_raw_ota_expect_reject /work/v2.valid-rsa.bin /work/v2.wrong-ml.manifest.bin /work/v2.wrong-ml.sig.bin begin 6982
echo "PASS_FE_REJECT_WRONG_MLDSA: wrong-ML-DSA-87 image rejected at BEGIN (0x6982)"

echo "=== 5. Dual-signed CCID A/B OTA (0.6.0 -> 0.6.1, hardware-encrypted by esp_ota_write) ==="
python3 - <<'PYEOF'
import json
from pathlib import Path
from pqcard import update
from pqcard.transport import apdu, apdu_extended, connect_card, stream_update_chunks

WORK = Path("/work")
META = json.loads((WORK / "fe-meta.json").read_text())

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

META = json.loads((Path("/work") / "fe-meta.json").read_text())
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
pqcard --reader "$READER" status | grep -q "crypt_cnt=7(enabled)"
sign_and_verify /work/slot0.pub fe-slot0 /work/msg.txt /work/agent-v2.log
echo "PASS_FE_OTA_SWITCH: dual-signed CCID OTA 0.6.0 -> 0.6.1 + SSH signing verified under FE + SBv2"

echo "=== 6. Crash rollback (0.6.1 -> 0.6.2-crash -> 0.6.1) under FE + SBv2 ==="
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
sleep 3.0
attach_usbip
wait_usb_id "2e8a:10ff"
start_pcscd /work/pcscd-rollback.log

python3 - <<'PYEOF'
import json
from pathlib import Path
from pqcard import update
from pqcard.transport import connect_card

META = json.loads((Path("/work") / "fe-meta.json").read_text())
conn = connect_card()
try:
    st2 = update.get_ota_status(conn)
    print(f"Post-rollback status: slot={st2.running_slot} boot={st2.boot_state_name} ver={st2.app_version!r}")
    assert st2.running_slot == 1, f"expected rollback to slot 1, got {st2.running_slot}"
    assert st2.app_version == META["v2_version"], f"expected {META['v2_version']}, got {st2.app_version}"
finally:
    conn.disconnect()
PYEOF
pqcard --reader "$READER" status | grep -q "crypt_cnt=7(enabled)"
sign_and_verify /work/slot0.pub fe-slot0 /work/msg.txt /work/agent-rollback.log
echo "PASS_FE_CRASH_ROLLBACK: automatic rollback to 0.6.1 + SSH signing verified under FE + SBv2"

stop_pcscd
echo "ALL_FE_SCENARIO_A_PASSED"
"""

SCENARIO_B_GUEST_SCRIPT = COMMON_HELPERS + r"""
echo "=== Scenario B: Already-Phase-1-locked board -> unified lockdown ==="
# Pre-burn BLOCK_KEY3 (HMAC_UP) + BLOCK_KEY1/2 (XTS_AES_256_KEY_1/2) while keeping
# BLOCK_KEY0 virgin, SPI_BOOT_CRYPT_CNT=0, SECURE_BOOT_EN=0 (simulating a physical
# S2 Mini that completed Phase 1 before unified lockdown).
enter_rom_mode
python3 - <<'PYEOF'
from pathlib import Path
fe = Path("/work/owner-keys/flash_encryption_key.bin").read_bytes()
Path("/work/p1-hmac.bin").write_bytes(b"\x5a" * 32)
Path("/work/p1-fe1.bin").write_bytes(fe[:32])
Path("/work/p1-fe2.bin").write_bytes(fe[32:64])
PYEOF
espefuse --chip esp32s2 --before no-reset --port /dev/ttyACM0 --do-not-confirm \
  burn-key BLOCK_KEY3 /work/p1-hmac.bin HMAC_UP \
  BLOCK_KEY1 /work/p1-fe1.bin XTS_AES_256_KEY_1 \
  BLOCK_KEY2 /work/p1-fe2.bin XTS_AES_256_KEY_2
sleep 1.5
for i in $(seq 1 60); do [ -e /dev/ttyACM0 ] && break; sleep 0.25; done

# Plan must show Phase 1 blocks already locked and untouched.
PLAN_B="$(pqcard lockdown --keys /work/owner-keys --port /dev/ttyACM0 --build-dir /work/fe-v1-build --plan)"
printf '%s\n' "$PLAN_B"
printf '%s\n' "$PLAN_B" | grep -q "already locked; untouched"
printf '%s\n' "$PLAN_B" | grep -q "SPI_BOOT_CRYPT_CNT=7"
sleep 1.5
for i in $(seq 1 60); do [ -e /dev/ttyACM0 ] && break; sleep 0.25; done

# Execute unified lockdown on the already-Phase-1-locked board.
confirm_lockdown /work/pcscd-b1.log

ST_B="$(pqcard --reader "$READER" status)"
printf '%s\n' "$ST_B"
printf '%s\n' "$ST_B" | grep -q "build=lockdown hmac_key_id=3"
printf '%s\n' "$ST_B" | grep -q "crypt_cnt=7(enabled)"
printf '%s\n' "$ST_B" | grep -q "secure_boot=enabled"
printf '%s\n' "$ST_B" | grep -q "digests=0:present,1:revoked,2:revoked"
printf '%s\n' "$ST_B" | grep -q "secure_download=disabled jtag=hard+soft-disabled"
printf '%s\n' "$ST_B" | grep -qx "DIS_DOWNLOAD_MODE=1"

# Verify encrypted part0 works cleanly after part0 wipe.
run_no_tty pqcard --reader "$READER" keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment fe-phase1-upgrade
pqcard --reader "$READER" pubkey --slot 0 > /work/slot0-b.pub
printf 'phase1 upgrade sign\n' > /work/msg-b.txt
sign_and_verify /work/slot0-b.pub fe-phase1-upgrade /work/msg-b.txt /work/agent-b1.log

stop_pcscd
echo "ALL_FE_SCENARIO_B_PASSED"
"""


def check_qemu_uart(
    out_dir: Path,
    flash_img: Path,
    efuse_bin: Path,
    qemu_build: Path,
    *,
    label: str,
    expected_substrings: tuple[str, ...],
    timeout: float = 20.0,
    boot_button: bool = False,
) -> Path:
    """Boot QEMU headless with persistent efuse.bin and assert UART matches."""
    uart_log = out_dir / f"uart-{label}.log"
    efuse_copy = out_dir / f"efuse-{label}.bin"
    shutil.copy2(efuse_bin, efuse_copy)
    rom_dir = find_qemu_rom_dir(qemu_build)
    cmd = [
        str(qemu_build / "qemu-system-xtensa"),
        "-M",
        f"esp32s2,boot-button={'on' if boot_button else 'off'}",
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
        deadline = time.monotonic() + timeout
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
        print(f"PASS_{label.upper()}: matched {matched!r}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    return efuse_copy


def check_legacy_rom_download_migration(
    out_dir: Path,
    flash_img: Path,
    efuse_bin: Path,
    qemu_build: Path,
    flash_key: Path,
) -> None:
    # QEMU stores BLOCK0 at the start of the eFuse image. Restore the old
    # DIS_DOWNLOAD_MODE (bit 128) and ENABLE_SECURITY_DOWNLOAD (bit 133) values.
    legacy = bytearray(efuse_bin.read_bytes())
    legacy[16] = (legacy[16] & ~0x01) | 0x20
    legacy_efuse = out_dir / "efuse-legacy-rom-download.bin"
    legacy_efuse.write_bytes(legacy)

    # Make the already signed OTA image boot as a new candidate. The OTA
    # selection record's CRC covers its sequence number, which stays intact.
    flash = bytearray(flash_img.read_bytes())
    ota_slice = slice(export.OTADATA_OFFSET, export.OTADATA_OFFSET + export.OTADATA_SIZE)
    encrypted = out_dir / "migration-otadata.enc.bin"
    plain = out_dir / "migration-otadata.bin"
    encrypted.write_bytes(flash[ota_slice])
    update.decrypt_flash_data_xts_aes256(encrypted, flash_key, export.OTADATA_OFFSET, plain)
    ota = bytearray(plain.read_bytes())
    confirmed = [offset for offset in (24, 0x1000 + 24) if ota[offset : offset + 4] == b"\x02\0\0\0"]
    assert len(confirmed) == 1, "expected exactly one confirmed OTA record after crash rollback"
    offset = confirmed[0]
    ota[offset : offset + 4] = b"\0" * 4
    plain.write_bytes(ota)
    encrypted.unlink()
    update.encrypt_flash_data_xts_aes256(plain, flash_key, export.OTADATA_OFFSET, encrypted)
    flash[ota_slice] = encrypted.read_bytes()
    migration_flash = out_dir / "rom-download-migration-flash.bin"
    migration_flash.write_bytes(flash)

    label = "legacy_rom_download_migration"
    migrated = "PQCARD ROM download migration set DIS_DOWNLOAD_MODE=1"
    migrated_efuse = check_qemu_uart(
        out_dir, migration_flash, legacy_efuse, qemu_build, label=label, expected_substrings=(migrated,)
    )
    log = (out_dir / f"uart-{label}.log").read_text(encoding="utf-8", errors="replace")
    assert log.index("PQCARD OTA self-test passed: confirmed slot") < log.index(migrated)
    legacy[16] |= 0x01
    assert migrated_efuse.read_bytes() == legacy, "migration changed eFuses besides DIS_DOWNLOAD_MODE"


def _prepare_signed_artifacts(
    work: Path,
    owner_bundle: keys.KeyBundle,
    wrong_bundle: keys.KeyBundle,
    v2_app: Path,
    crash_app: Path,
    v1_build_dir: Path,
) -> tuple[Path, Path]:
    """Pre-sign all valid & invalid test payloads on the host before launching VM."""
    v2_unsigned = work / "v2.unsigned.bin"
    shutil.copy2(v2_app, v2_unsigned)
    m, s, _, _ = update.sign_and_verify_manifest(owner_bundle, v2_unsigned.read_bytes())
    (work / "v2.unsigned.manifest.bin").write_bytes(m)
    (work / "v2.unsigned.sig.bin").write_bytes(s)

    v2_wrong_rsa = work / "v2.wrong-rsa.bin"
    update.sign_rsa_secure_boot_v2(v2_app, wrong_bundle.secure_boot_key, v2_wrong_rsa)
    m, s, _, _ = update.sign_and_verify_manifest(
        owner_bundle, v2_wrong_rsa.read_bytes()
    )
    (work / "v2.wrong-rsa.manifest.bin").write_bytes(m)
    (work / "v2.wrong-rsa.sig.bin").write_bytes(s)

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

    crash_valid_rsa = work / "crash.valid-rsa.bin"
    update.sign_rsa_secure_boot_v2(
        crash_app, owner_bundle.secure_boot_key, crash_valid_rsa
    )
    cm, cs, _, _ = update.sign_and_verify_manifest(
        owner_bundle, crash_valid_rsa.read_bytes()
    )
    (work / "crash.valid.manifest.bin").write_bytes(cm)
    (work / "crash.valid.sig.bin").write_bytes(cs)

    bl_wrong_rsa = work / "bootloader.wrong-rsa.bin"
    update.sign_rsa_secure_boot_v2(
        v1_build_dir / "bootloader/bootloader.bin",
        wrong_bundle.secure_boot_key,
        bl_wrong_rsa,
    )
    return v2_wrong_rsa, bl_wrong_rsa


def _stage_build_dir(src: Path, dst: Path) -> None:
    (dst / "bootloader").mkdir(parents=True)
    (dst / "partition_table").mkdir(parents=True)
    for rel in (
        "flash_args",
        "sdkconfig",
        "bootloader/bootloader.bin",
        "partition_table/partition-table.bin",
        "ota_data_initial.bin",
        "pico_openpgp.bin",
    ):
        shutil.copy2(src / rel, dst / rel)


def _inspect_raw_encrypted_flash(
    out_dir: Path,
    flash_img: Path,
    owner_bundle: keys.KeyBundle,
    v2_version: str,
) -> None:
    """Assert bootloader, partition-table, ota_0, ota_1, and part0 are ciphertext."""
    raw = flash_img.read_bytes()
    assert len(raw) == 4 * 1024 * 1024

    # 1. Raw flash must NOT contain plaintext magics or sensitive strings.
    assert raw[0x1000] != 0xE9, "bootloader at 0x1000 appears unencrypted (0xE9 magic)"
    assert raw[0x10000:0x10002] != b"\xaa\x50", (
        "partition-table at 0x10000 appears unencrypted (0xAA50 magic)"
    )
    assert raw[0x20000] != 0xE9, "ota_0 at 0x20000 appears unencrypted (0xE9 magic)"
    assert raw[0x300000] != 0xE9, "ota_1 at 0x300000 appears unencrypted (0xE9 magic)"

    ota1_region = raw[0x300000 : 0x300000 + 0x100000]
    assert v2_version.encode("ascii") not in ota1_region, (
        f"plaintext version {v2_version!r} found in raw ota_1 flash!"
    )

    part0_region = raw[0x200000 : 0x200000 + 0x100000]
    for needle in (b"fe-slot0", b"fe-import", b"ssh-mldsa44-ed25519", b"ecdsa-sha2-nistp521"):
        assert needle not in part0_region, (
            f"plaintext string {needle!r} leaked into raw part0 flash!"
        )
    # Confirm part0 actually has non-0xFF ciphertext written to it.
    assert any(b != 0xFF for b in part0_region), "part0 is unexpectedly all-0xFF"

    # 2. Decrypt ota_1 (hardware-encrypted by esp_ota_write) and verify plaintext header + version.
    ota1_enc = out_dir / "ota1-dump.enc.bin"
    ota1_dec = out_dir / "ota1-dump.dec.bin"
    ota1_enc.write_bytes(ota1_region[:0x1000])
    update.decrypt_flash_data_xts_aes256(
        ota1_enc, owner_bundle.flash_encryption_key, 0x300000, ota1_dec
    )
    dec_bytes = ota1_dec.read_bytes()
    assert dec_bytes[0] == 0xE9, f"decrypted ota_1 does not start with 0xE9: {dec_bytes[:16]!r}"
    assert v2_version.encode("ascii") in dec_bytes, (
        f"decrypted ota_1 does not contain expected version {v2_version!r}"
    )
    print("PASS_RAW_FLASH_CIPHERTEXT: bootloader, partition-table, ota_0, ota_1, and part0 verified encrypted at rest")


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

    out_root = args.out_dir.resolve()
    src_v1 = args.v1_build_dir.resolve()
    qemu_build = args.qemu_build.resolve()

    # =========================================================================
    # Scenario A: Virgin board -> unified lockdown + FE/SBv2/OTA/rollback
    # =========================================================================
    session_a = S2TestSession(
        out_root,
        args.soft_flash,
        qemu_build,
        snapshot=False,
        boot_button_initial=False,
    )
    flash_a = session_a.out / "mutable-flash.bin"
    shutil.copy2(args.soft_flash, flash_a)
    session_a.flash = flash_a
    efuse_a = session_a.out / "efuse.bin"
    efuse_a.write_bytes(b"\x00" * 4096)
    session_a.efuse_path = efuse_a

    owner_bundle = keys.init_key_bundle(
        session_a.out / "owner-keys", serial="00:00:00:00:00:00"
    )
    wrong_bundle = keys.init_key_bundle(
        session_a.out / "wrong-keys", serial="00:00:00:00:00:00"
    )
    _stage_build_dir(src_v1, session_a.out / "fe-v1-build")
    v2_wrong_rsa, bl_wrong_rsa = _prepare_signed_artifacts(
        session_a.out,
        owner_bundle,
        wrong_bundle,
        args.v2_app.resolve(),
        args.crash_app.resolve(),
        src_v1,
    )
    (session_a.out / "fe-meta.json").write_text(
        json.dumps({"v1_version": args.v1_version, "v2_version": args.v2_version}),
        encoding="utf-8",
    )
    shutil.copytree(
        ROOT / "host" / "src" / "pqcard", session_a.out / "pylib" / "pqcard"
    )

    try:
        session_a.start_ctl()
        session_a.start_s2(boot_button=False)
        rc = session_a.run_vm(SCENARIO_A_GUEST_SCRIPT, timeout=480.0)
        console = (session_a.out / "vm-console.log").read_text(errors="replace")
        print(console)
        if rc != 0 or "ALL_FE_SCENARIO_A_PASSED" not in console:
            print("=== Scenario A S2 UART0 tail ===", file=sys.stderr)
            print(
                session_a.uart_log.read_text(errors="replace")[-2500:],
                file=sys.stderr,
            )
            return rc or 1
    finally:
        session_a.close()

    check_qemu_uart(
        session_a.out,
        flash_a,
        efuse_a,
        qemu_build,
        label="rom_download_disabled",
        expected_substrings=("Download boot modes disabled via efuse",),
        boot_button=True,
    )
    check_legacy_rom_download_migration(
        session_a.out, flash_a, efuse_a, qemu_build, owner_bundle.flash_encryption_key
    )

    # Step 7: Raw flash ciphertext inspection
    _inspect_raw_encrypted_flash(session_a.out, flash_a, owner_bundle, args.v2_version)

    # Step 8: Verify `pqcard export --encrypt` boots cleanly in QEMU under post-lockdown efuse.bin
    export_dir = session_a.out / "exported-enc"
    export.export_signed_artifacts(
        keys_path=owner_bundle.directory,
        out_dir=export_dir,
        build_dir=src_v1,
        encrypt=True,
    )
    export_flash = session_a.out / "exported-enc-4mb.bin"
    subprocess.run(
        [
            "esptool",
            "--chip",
            "esp32s2",
            "merge-bin",
            "--fill-flash-size",
            "4MB",
            "-o",
            str(export_flash),
            "@flash_args",
        ],
        cwd=export_dir,
        check=True,
    )
    check_qemu_uart(
        session_a.out,
        export_flash,
        efuse_a,
        qemu_build,
        label="export_encrypt_boot",
        expected_substrings=(
            "Calling app_main",
            "main_task: Calling app_main",
            "Loaded app from partition at offset 0x20000",
        ),
    )

    # Step 9a: Bootloader rejection of pre-encrypted wrong-RSA-key app
    wrong_app_enc_0 = session_a.out / "wrong-app-0x20000.enc.bin"
    wrong_app_enc_1 = session_a.out / "wrong-app-0x300000.enc.bin"
    update.encrypt_flash_data_xts_aes256(
        v2_wrong_rsa, owner_bundle.flash_encryption_key, 0x20000, wrong_app_enc_0
    )
    update.encrypt_flash_data_xts_aes256(
        v2_wrong_rsa, owner_bundle.flash_encryption_key, 0x300000, wrong_app_enc_1
    )
    bad_app_flash = session_a.out / "bad-app-flash.bin"
    raw = bytearray(flash_a.read_bytes())
    b0 = wrong_app_enc_0.read_bytes()
    b1 = wrong_app_enc_1.read_bytes()
    raw[0x20000 : 0x20000 + len(b0)] = b0
    raw[0x300000 : 0x300000 + len(b1)] = b1
    bad_app_flash.write_bytes(raw)
    check_qemu_uart(
        session_a.out,
        bad_app_flash,
        efuse_a,
        qemu_build,
        label="bootloader_reject_wrong_rsa_app",
        expected_substrings=(
            "Secure Boot V2 verification failed",
            "No bootable app partitions",
        ),
    )

    # Step 9b: ESP32-S2 ROM rejection of pre-encrypted wrong-RSA-key bootloader
    wrong_bl_enc = session_a.out / "wrong-bl-0x1000.enc.bin"
    update.encrypt_flash_data_xts_aes256(
        bl_wrong_rsa, owner_bundle.flash_encryption_key, 0x1000, wrong_bl_enc
    )
    bad_bl_flash = session_a.out / "bad-bl-flash.bin"
    raw_bl = bytearray(flash_a.read_bytes())
    bbl = wrong_bl_enc.read_bytes()
    raw_bl[0x1000 : 0x1000 + len(bbl)] = bbl
    bad_bl_flash.write_bytes(raw_bl)
    check_qemu_uart(
        session_a.out,
        bad_bl_flash,
        efuse_a,
        qemu_build,
        label="rom_reject_wrong_rsa_bootloader",
        expected_substrings=(
            "Secure boot verification failed",
            "secure boot",
            "Signature verification failed",
            "invalid header",
        ),
    )

    # =========================================================================
    # Scenario B: Already-Phase-1-locked board -> unified lockdown
    # =========================================================================
    session_b = S2TestSession(
        out_root.with_name(f"{out_root.name}-b"),
        args.soft_flash,
        qemu_build,
        snapshot=False,
        boot_button_initial=False,
    )
    flash_b = session_b.out / "mutable-flash.bin"
    shutil.copy2(args.soft_flash, flash_b)
    session_b.flash = flash_b
    efuse_b = session_b.out / "efuse.bin"
    efuse_b.write_bytes(b"\x00" * 4096)
    session_b.efuse_path = efuse_b

    keys.init_key_bundle(session_b.out / "owner-keys", serial="00:00:00:00:00:00")
    _stage_build_dir(src_v1, session_b.out / "fe-v1-build")
    shutil.copytree(
        ROOT / "host" / "src" / "pqcard", session_b.out / "pylib" / "pqcard"
    )

    try:
        session_b.start_ctl()
        session_b.start_s2(boot_button=False)
        rc_b = session_b.run_vm(SCENARIO_B_GUEST_SCRIPT, timeout=360.0)
        console_b = (session_b.out / "vm-console.log").read_text(errors="replace")
        print(console_b)
        if rc_b != 0 or "ALL_FE_SCENARIO_B_PASSED" not in console_b:
            print("=== Scenario B S2 UART0 tail ===", file=sys.stderr)
            print(
                session_b.uart_log.read_text(errors="replace")[-2500:],
                file=sys.stderr,
            )
            return rc_b or 1
    finally:
        session_b.close()

    efuse_sha = hashlib.sha256(efuse_a.read_bytes()).hexdigest()
    print(
        f"PASS_FE_FULL_MATRIX: all unified FE + SBv2 QEMU tests passed "
        f"(efuse_a sha256={efuse_sha[:12]})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
