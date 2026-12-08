#!/usr/bin/env python3
"""Strict UART0 boot & BOOT-button acceptance against real PQCARD firmware.

Verifies on the pinned ESP32-S2 QEMU emulator:
  1. Normal boot with BOOT released reaches real PQCARD firmware startup:
     boot:0x8 (SPI_FAST_FLASH_BOOT) -> QIO flash -> Project name: pico_openpgp ->
     USB VID:PID 0x2e8a:0x10ff -> TinyUSB Driver installed.
  2. Holding BOOT across QMP system_reset enters ROM download mode:
     boot:0x0 (DOWNLOAD(USB/UART0/1/SPI)) + waiting for download.
  3. Releasing BOOT and resetting returns to normal PQCARD boot.
"""
import argparse
import os
from pathlib import Path
import time

from vm_harness import S2TestSession


def wait_for_uart(uart_path: Path, offset: int, marker: bytes, timeout: float) -> tuple[bool, int, bytes]:
    deadline = time.monotonic() + timeout
    buf = b""
    with uart_path.open("rb") as f:
        f.seek(offset)
        while time.monotonic() < deadline:
            chunk = f.read(4096)
            if chunk:
                buf += chunk
                if marker in buf:
                    return True, offset + len(buf), buf
            else:
                time.sleep(0.05)
    return False, offset + len(buf), buf


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="fresh output directory")
    parser.add_argument("--flash", type=Path, required=True, help="4MB merged PQCARD flash image")
    parser.add_argument("--qemu-build", type=Path, required=True, help="QEMU build directory")
    parser.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args()

    session = S2TestSession(
        args.out,
        args.flash,
        args.qemu_build,
        snapshot=True,
        boot_button_initial=False,
    )
    try:
        session.start_s2(boot_button=False)

        # 1. Normal PQCARD boot with BOOT released
        ok, off, buf = wait_for_uart(session.uart_log, 0, b"TinyUSB Driver installed", args.timeout)
        required = (
            b"boot:0x8 (SPI_FAST_FLASH_BOOT)",
            b"SPI Mode       : QIO",
            b"Project name:     pico_openpgp",
            b"0x2e8a",
            b"0x10ff",
            b"TinyUSB Driver installed",
        )
        missing = [m for m in required if m not in buf]
        if not ok or missing:
            raise AssertionError(f"Step 1 (PQCARD boot) failed; missing={missing!r}; tail={buf[-400:]!r}")
        print("PASS step 1: PQCARD firmware booted through QIO flash and TinyUSB (2e8a:10ff) init")

        # 2. Hold BOOT across reset -> ROM download mode
        session._qmp.set_boot_button(True)
        session._qmp.system_reset()
        ok, off, buf = wait_for_uart(session.uart_log, off, b"waiting for download", args.timeout)
        if not ok or b"boot:0x0 (DOWNLOAD(USB/UART0/1/SPI))" not in buf:
            raise AssertionError(f"Step 2 (ROM download mode) failed; tail={buf[-400:]!r}")
        print("PASS step 2: BOOT held across reset -> boot:0x0 (DOWNLOAD(USB/UART0/1/SPI)) + waiting for download")

        # 3. Release BOOT and reset -> normal PQCARD boot again
        session._qmp.set_boot_button(False)
        session._qmp.system_reset()
        ok, off, buf = wait_for_uart(session.uart_log, off, b"TinyUSB Driver installed", args.timeout)
        if not ok or b"boot:0x8 (SPI_FAST_FLASH_BOOT)" not in buf:
            raise AssertionError(f"Step 3 (return to PQCARD boot) failed; tail={buf[-400:]!r}")
        print("PASS step 3: BOOT released + reset -> PQCARD firmware booted again")
    finally:
        session.close()

    print(f"PASS: PQCARD UART0 boot and BOOT-button control verified; logs: {session.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
