#!/usr/bin/env python3
"""Unmodified pqcard host-tool integration test in normal CCID mode (2e8a:10ff).

Verifies:
  1. Linux USB/IP enumeration of guest-produced 2e8a:10ff CCID descriptors
  2. pcscd + libccid discovery via `pqcard-agent --list-readers`
  3. Exact `--reader` selection + read-only `pqcard status` and `pqcard list`
  4. Disposable keygen (`ssh-mldsa44-ed25519`, button approval enabled)
  5. Signing via unmodified `pqcard-agent` + `ssh-keygen -Y sign`, approved by
     virtual BOOT press/release, and cryptographic verification via `ssh-keygen -Y verify`
  6. Signing without pressing BOOT fails with the documented `0x6600` timeout
"""
import argparse
from pathlib import Path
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

echo "=== 1. Waiting for ESP32-S2 PQCARD USB/IP device ==="
for i in $(seq 1 80); do
  if usbip --tcp-port "$USBIP_PORT" list -r 10.0.2.2 2>/dev/null | grep -q "1-1"; then
    break
  fi
  sleep 0.25
done
usbip --tcp-port "$USBIP_PORT" attach -r 10.0.2.2 -b 1-1

echo "=== 2. Waiting for Linux to enumerate 2e8a:10ff ==="
FOUND_USB=0
for i in $(seq 1 40); do
  if lsusb 2>/dev/null | grep -qi "2e8a:10ff"; then
    FOUND_USB=1
    break
  fi
  sleep 0.25
done
lsusb || true
if [ "$FOUND_USB" -ne 1 ]; then
  echo "FAIL: 2e8a:10ff not enumerated"
  dmesg | tail -n 40
  exit 1
fi
echo "PASS_ENUM: Linux enumerated 2e8a:10ff"

echo "=== 3. Starting pcscd with libccid ==="
pcscd --foreground --debug > /work/pcscd.log 2>&1 &
PCSCD_PID=$!
sleep 1

echo "=== 4. Discovering reader via pqcard-agent --list-readers ==="
READER=""
for i in $(seq 1 20); do
  READERS="$(pqcard-agent --list-readers || true)"
  if [ -n "$READERS" ]; then
    READER="$(printf '%s\n' "$READERS" | head -n 1)"
    break
  fi
  sleep 0.5
done
echo "Discovered readers:"
printf '%s\n' "$READERS"
if [ -z "$READER" ]; then
  echo "FAIL: pqcard-agent --list-readers found no readers"
  tail -n 40 /work/pcscd.log || true
  kill "$PCSCD_PID" 2>/dev/null || true
  exit 1
fi
echo "PASS_READER: $READER"

echo "=== 5. Read-only card operations (status & list) ==="
pqcard --reader "$READER" status
pqcard --reader "$READER" list
echo "PASS_READONLY: status and list succeeded"

echo "=== 6. Provisioning disposable ssh-mldsa44-ed25519 key in slot 0 ==="
printf '12345678\n' | run_no_tty pqcard --reader "$READER" keygen --slot 0 --alg ssh-mldsa44-ed25519 --comment ci-test
pqcard --reader "$READER" list
pqcard --reader "$READER" pubkey --slot 0 > /work/id_test.pub
cat /work/id_test.pub
ssh-keygen -lf /work/id_test.pub
echo "PASS_KEYGEN: disposable key provisioned in slot 0"

echo "=== 7. Signing via pqcard-agent + ssh-keygen -Y sign with BOOT approval ==="
printf 'hello-esp32s2-pqcard-ci\n' > /work/msg.txt
printf 'ci-test %s\n' "$(cat /work/id_test.pub)" > /work/allowed_signers

export SSH_AUTH_SOCK=/tmp/pqcard-agent.sock
pqcard-agent --reader "$READER" --socket "$SSH_AUTH_SOCK" --foreground > /work/agent.log 2>&1 &
AGENT_PID=$!
for i in $(seq 1 20); do
  [ -S "$SSH_AUTH_SOCK" ] && break
  sleep 0.25
done
ssh-add -l

ssh-keygen -Y sign -f /work/id_test.pub -n file /work/msg.txt > /work/sign.log 2>&1 &
SIGN_PID=$!

echo "Waiting for pqcard-agent to request BOOT approval..."
for i in $(seq 1 80); do
  if grep -q "Press the BOOT button" /work/agent.log 2>/dev/null; then
    break
  fi
  sleep 0.25
done
sleep 0.2
echo "Pressing and releasing virtual BOOT button..."
ctl BOOT_PRESS
sleep 0.2
ctl BOOT_RELEASE

wait "$SIGN_PID"
cat /work/sign.log
ssh-keygen -Y verify -f /work/allowed_signers -I ci-test -n file -s /work/msg.txt.sig < /work/msg.txt
echo "PASS_SIGN_VERIFY: ML-DSA-44+Ed25519 signature verified on host"

kill "$AGENT_PID" 2>/dev/null || true
wait "$AGENT_PID" 2>/dev/null || true

echo "=== 8. Repeating signing WITHOUT pressing BOOT -> expecting 0x6600 timeout ==="
set +e
printf '123456\n' | run_no_tty pqcard --reader "$READER" sign --slot 0 --message /work/msg.txt --output /work/timeout.sig > /work/timeout.log 2>&1
SIGN_RC=$?
set -e
cat /work/timeout.log
if [ "$SIGN_RC" -eq 0 ]; then
  echo "FAIL: signing unexpectedly succeeded without BOOT press"
  kill "$PCSCD_PID" 2>/dev/null || true
  exit 1
fi
if ! grep -qi "6600" /work/timeout.log; then
  echo "FAIL: expected 0x6600 timeout error"
  kill "$PCSCD_PID" 2>/dev/null || true
  exit 1
fi
echo "PASS_TIMEOUT_6600: signing without BOOT press returned 0x6600"

kill "$PCSCD_PID" 2>/dev/null || true
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="fresh output directory")
    parser.add_argument("--flash", type=Path, required=True, help="4MB merged PQCARD flash image")
    parser.add_argument("--qemu-build", type=Path, required=True, help="QEMU build directory")
    parser.add_argument("--timeout", type=float, default=120.0)
    args = parser.parse_args()

    session = S2TestSession(
        args.out,
        args.flash,
        args.qemu_build,
        snapshot=True,
        boot_button_initial=False,
    )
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
        print(f"PASS: PQCARD normal-mode CCID + BOOT approval + 0x6600 timeout verified; logs: {session.out}")
        return 0
    finally:
        session.close()


if __name__ == "__main__":
    raise SystemExit(main())
