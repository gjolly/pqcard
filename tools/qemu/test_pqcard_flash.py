#!/usr/bin/env python3
"""ROM USB flashing (`esptool write-flash`) and return to CCID mode with persistence.

Verifies:
  1. Boot PQCARD in normal CCID mode (2e8a:10ff) on a mutable 4MB flash image
  2. Provision a disposable ssh-mldsa44-ed25519 key in slot 0 and record pubkey
  3. Hold BOOT + reset into ROM USB download mode (303a:0002 / /dev/ttyACM0)
  4. Flash bootloader (0x1000), partition table (0x8000), and app (0x20000) via
     documented `esptool --chip esp32s2 --port /dev/ttyACM0 --before no-reset
     --after no-reset write-flash @flash_args` (preserving part0 at 0x200000)
  5. Release BOOT + reset back into normal CCID mode (2e8a:10ff)
  6. Verify pcscd rediscovers the reader, slot-0 pubkey matches byte-for-byte,
     and signing via pqcard-agent + virtual BOOT approval verifies on host
"""
import argparse
from pathlib import Path
import shutil
import sys

from vm_harness import S2TestSession

GUEST_SCRIPT = r"""
cat > /work/fake-pinentry.sh <<'PIN_EOF'
#!/bin/sh
echo "OK Pleased to meet you"
PIN="123456"
while IFS= read -r line; do
  case "$line" in
    *PW3*|*Admin*) PIN="12345678"; echo "OK" ;;
    *PW1*|*Signing*) PIN="123456"; echo "OK" ;;
    GETPIN*) echo "D $PIN"; echo "OK" ;;
    BYE*) echo "OK closing"; exit 0 ;;
    *) echo "OK" ;;
  esac
done
PIN_EOF
chmod +x /work/fake-pinentry.sh
export PQCARD_PINENTRY=/work/fake-pinentry.sh

run_no_tty() {
  python3 -c 'import subprocess, sys; sys.exit(subprocess.run(sys.argv[1:], start_new_session=True).returncode)' "$@"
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

echo "=== 1. Normal CCID mode: attach 2e8a:10ff and provision key in slot 0 ==="
attach_usbip
if ! wait_usb_id "2e8a:10ff"; then
  echo "FAIL: initial 2e8a:10ff not enumerated"
  lsusb || true
  exit 1
fi
lsusb || true

pcscd --foreground --debug > /work/pcscd.log 2>&1 &
PCSCD_PID=$!
sleep 1

if ! wait_reader; then
  echo "FAIL: initial pqcard-agent --list-readers found no readers"
  tail -n 30 /work/pcscd.log || true
  kill "$PCSCD_PID" 2>/dev/null || true
  exit 1
fi
echo "PASS_INITIAL_READER: $READER"

printf '12345678\n' | run_no_tty pqcard --reader "$READER" keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment pre-flash
pqcard --reader "$READER" pubkey --slot 0 > /work/id_pre.pub
ssh-keygen -lf /work/id_pre.pub
echo "PASS_PRE_KEYGEN: provisioned slot 0 before ROM USB flash"

echo "=== 2. Entering ROM USB download mode (BOOT hold + reset) ==="
kill "$PCSCD_PID" 2>/dev/null || true
wait "$PCSCD_PID" 2>/dev/null || true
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
lsusb || true
if [ "$FOUND_ACM" -ne 1 ]; then
  echo "FAIL: ROM 303a:0002 / /dev/ttyACM0 did not enumerate"
  dmesg | tail -n 30
  kill "$PCSCD_PID" 2>/dev/null || true
  exit 1
fi
echo "PASS_ROM_ENUM: enumerated 303a:0002 on /dev/ttyACM0"

echo "=== 3. Flashing firmware over ROM USB via documented esptool write-flash ==="
(cd /work/flash-payload && esptool --chip esp32s2 --port /dev/ttyACM0 \
  --before no-reset --after no-reset write-flash @flash_args)
echo "PASS_FLASH: esptool write-flash succeeded over ROM USB CDC-ACM"

echo "=== 4. Returning to normal CCID mode (BOOT release + reset) ==="
ctl BOOT_RELEASE
ctl RESET
for i in $(seq 1 40); do
  if [ ! -e /dev/ttyACM0 ]; then
    break
  fi
  sleep 0.25
done

attach_usbip
if ! wait_usb_id "2e8a:10ff"; then
  echo "FAIL: 2e8a:10ff did not re-enumerate after ROM USB flash"
  lsusb || true
  dmesg | tail -n 30
  kill "$PCSCD_PID" 2>/dev/null || true
  exit 1
fi
lsusb || true
echo "PASS_REENUM_CCID: re-enumerated 2e8a:10ff after flash"

pcscd --foreground --debug > /work/pcscd-post.log 2>&1 &
PCSCD_PID=$!
sleep 1

if ! wait_reader; then
  echo "FAIL: pqcard-agent --list-readers found no readers after flash"
  tail -n 30 /work/pcscd.log || true
  kill "$PCSCD_PID" 2>/dev/null || true
  exit 1
fi
echo "PASS_POST_READER: $READER"

echo "=== 5. Verifying slot-0 key persistence and BOOT-approved signing after flash ==="
pqcard --reader "$READER" list
pqcard --reader "$READER" pubkey --slot 0 > /work/id_post.pub
if [ "$(cat /work/id_pre.pub)" != "$(cat /work/id_post.pub)" ]; then
  echo "FAIL: slot-0 public key changed after ROM USB flash!"
  exit 1
fi
echo "PASS_PERSISTENCE: slot-0 key survived ROM USB flash byte-for-byte"

printf 'hello-after-rom-usb-flash\n' > /work/msg.txt
printf 'pre-flash %s\n' "$(cat /work/id_pre.pub)" > /work/allowed_signers

export SSH_AUTH_SOCK=/tmp/pqcard-agent.sock
pqcard-agent --reader "$READER" --socket "$SSH_AUTH_SOCK" --foreground > /work/agent.log 2>&1 &
AGENT_PID=$!
for i in $(seq 1 20); do
  [ -S "$SSH_AUTH_SOCK" ] && break
  sleep 0.25
done
ssh-add -l

ssh-keygen -Y sign -f /work/id_pre.pub -n file /work/msg.txt > /work/sign.log 2>&1 &
SIGN_PID=$!
for i in $(seq 1 80); do
  if grep -q "Press the BOOT button" /work/agent.log 2>/dev/null; then
    break
  fi
  sleep 0.25
done
sleep 0.2
ctl BOOT_PRESS
sleep 0.2
ctl BOOT_RELEASE

wait "$SIGN_PID"
cat /work/sign.log
ssh-keygen -Y verify -f /work/allowed_signers -I pre-flash -n file -s /work/msg.txt.sig < /work/msg.txt
echo "PASS_POST_FLASH_SIGN: persisted key signed and verified after ROM USB flash"

kill "$AGENT_PID" 2>/dev/null || true
wait "$AGENT_PID" 2>/dev/null || true
kill "$PCSCD_PID" 2>/dev/null || true
"""


def _extract_trimmed(data: bytes, start: int, max_len: int) -> bytes:
    chunk = data[start : start + max_len]
    end = len(chunk)
    while end > 0 and chunk[end - 1] == 0xFF:
        end -= 1
    # Round up to 16-byte boundary (at least 16 bytes)
    end = max(16, (end + 15) & ~15)
    return chunk[:end]


def _prepare_flash_payload(flash_img: Path, payload_dir: Path) -> None:
    """Extract bootloader, partition table, and ota_0 app into a flash_args dir."""
    payload_dir.mkdir(parents=True, exist_ok=True)
    raw = flash_img.read_bytes()
    (payload_dir / "bootloader.bin").write_bytes(_extract_trimmed(raw, 0x1000, 0xF000))
    (payload_dir / "partition-table.bin").write_bytes(_extract_trimmed(raw, 0x10000, 0x1000))
    (payload_dir / "pico_openpgp.bin").write_bytes(_extract_trimmed(raw, 0x20000, 0x100000))
    (payload_dir / "flash_args").write_text(
        "--flash-mode dio --flash-freq 80m --flash-size 4MB\n"
        "0x1000 bootloader.bin\n"
        "0x10000 partition-table.bin\n"
        "0x20000 pico_openpgp.bin\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="fresh output directory")
    parser.add_argument("--flash", type=Path, required=True, help="4MB merged PQCARD flash image")
    parser.add_argument("--qemu-build", type=Path, required=True, help="QEMU build directory")
    parser.add_argument("--timeout", type=float, default=180.0)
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
    _prepare_flash_payload(args.flash, session.out / "flash-payload")
    try:
        session.start_ctl()
        session.start_s2(boot_button=False)
        rc = session.run_vm(GUEST_SCRIPT, timeout=args.timeout)
        console = (session.out / "vm-console.log").read_text(errors="replace")
        print(console)
        if rc != 0:
            print("=== S2 UART0 tail ===", file=sys.stderr)
            print(session.uart_log.read_text(errors="replace")[-2000:], file=sys.stderr)
            print(f"FAIL: guest test exited {rc}; logs: {session.out}", file=sys.stderr)
            return rc
        print(f"PASS: ROM USB flashing, return to CCID, and key persistence verified; logs: {session.out}")
        return 0
    finally:
        session.close()


if __name__ == "__main__":
    raise SystemExit(main())
