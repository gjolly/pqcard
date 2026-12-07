#!/usr/bin/env python3
"""Verify ROM USB CDC-ACM (303a:0002) enumeration, esptool transfers, and
disconnect/reconnect in a disposable Linux KVM VM against pinned ESP32-S2 QEMU.
"""
import argparse
from pathlib import Path
import sys
import time

from vm_harness import S2TestSession

GUEST_SCRIPT = r"""
echo "=== Waiting for ESP32-S2 ROM USB/IP device ==="
for i in $(seq 1 40); do
  if usbip --tcp-port "$USBIP_PORT" list -r 10.0.2.2 2>/dev/null | grep -q "1-1"; then
    break
  fi
  sleep 0.25
done
usbip --tcp-port "$USBIP_PORT" list -r 10.0.2.2

echo "=== Attaching 1-1 via vhci-hcd ==="
usbip --tcp-port "$USBIP_PORT" attach -r 10.0.2.2 -b 1-1

echo "=== Waiting for Linux to enumerate 303a:0002 and bind /dev/ttyACM* ==="
ACM=""
for i in $(seq 1 40); do
  for tty in /sys/class/tty/ttyACM*; do
    [ -e "$tty" ] || continue
    devdir="$(readlink -f "$tty/device/..")"
    if [ -f "$devdir/idVendor" ] && [ "$(cat "$devdir/idVendor")" = "303a" ] && [ "$(cat "$devdir/idProduct")" = "0002" ]; then
      ACM="/dev/$(basename "$tty")"
      break 2
    fi
  done
  sleep 0.25
done
lsusb || true
if [ -z "$ACM" ]; then
  echo "FAIL: 303a:0002 /dev/ttyACM* not found"
  dmesg | tail -n 40
  exit 1
fi
echo "PASS_ENUM: discovered $ACM (303a:0002)"

echo "=== Testing endpoint transfers with esptool chip-id ==="
esptool --chip esp32s2 --port "$ACM" --before no-reset --after no-reset chip-id
echo "PASS_XFER: esptool chip-id succeeded over ROM USB CDC-ACM"

echo "=== Testing disconnect on BOOT release + reset ==="
ctl BOOT_RELEASE
ctl RESET
for i in $(seq 1 40); do
  [ ! -e "$ACM" ] && break
  sleep 0.25
done
if [ -e "$ACM" ]; then
  echo "FAIL: $ACM did not disconnect after reset"
  exit 1
fi
echo "PASS_DISCONNECT: $ACM disappeared after reset"

echo "=== Testing reconnect on BOOT hold + reset ==="
ctl BOOT_PRESS
ctl RESET
for i in $(seq 1 40); do
  if usbip --tcp-port "$USBIP_PORT" list -r 10.0.2.2 2>/dev/null | grep -q "1-1"; then
    break
  fi
  sleep 0.25
done
usbip --tcp-port "$USBIP_PORT" attach -r 10.0.2.2 -b 1-1
ACM2=""
for i in $(seq 1 40); do
  for tty in /sys/class/tty/ttyACM*; do
    [ -e "$tty" ] || continue
    devdir="$(readlink -f "$tty/device/..")"
    if [ -f "$devdir/idVendor" ] && [ "$(cat "$devdir/idVendor")" = "303a" ] && [ "$(cat "$devdir/idProduct")" = "0002" ]; then
      ACM2="/dev/$(basename "$tty")"
      break 2
    fi
  done
  sleep 0.25
done
if [ -z "$ACM2" ]; then
  echo "FAIL: 303a:0002 did not re-enumerate"
  dmesg | tail -n 40
  exit 1
fi
esptool --chip esp32s2 --port "$ACM2" --before no-reset --after no-reset chip-id
echo "PASS_RECONNECT: re-enumerated $ACM2 and completed esptool chip-id"
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="fresh output directory")
    parser.add_argument("--flash", type=Path, required=True, help="4MB merged PQCARD flash image")
    parser.add_argument("--qemu-build", type=Path, required=True, help="QEMU build directory")
    parser.add_argument("--timeout", type=float, default=90.0)
    args = parser.parse_args()

    session = S2TestSession(
        args.out,
        args.flash,
        args.qemu_build,
        snapshot=True,
        boot_button_initial=True,
    )
    try:
        session.start_ctl()
        session.start_s2(boot_button=True)
        time.sleep(0.5)
        rc = session.run_vm(GUEST_SCRIPT, timeout=args.timeout)
        console = (session.out / "vm-console.log").read_text(errors="replace")
        print(console)
        if rc != 0:
            print(f"FAIL: guest test exited {rc}; logs: {session.out}", file=sys.stderr)
            return rc
        print(f"PASS: Linux USB/IP ROM enumeration, transfers, and disconnect/reconnect verified; logs: {session.out}")
        return 0
    finally:
        session.close()


if __name__ == "__main__":
    raise SystemExit(main())
