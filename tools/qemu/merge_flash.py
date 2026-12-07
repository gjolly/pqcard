#!/usr/bin/env python3
"""Merge the ESP32-S2 test firmware into a 4MB flash image for QEMU.

Reads test-firmware/build/flash_args (written by ESP-IDF: bootloader at
0x1000, partition table at 0x8000, application at 0x10000) and produces a
4MiB image.

The second-stage bootloader image header carries the flash mode/size/freq in
its header bytes (ESP-IDF bootloader_common_get_flash_mode/size). The ROM reads
that header and rejects spi_mode > 10, so the merge only normalises the
flash-size nibble (byte 3, high nibble) to 4MB and leaves spi_mode and the
segment count exactly as the built bootloader has them.

Usage: merge_flash.py [-o OUT] [BUILD_DIR]
"""
import argparse
import os
import struct

# ESP-IDF image header (esp_image_header_t): magic, segment_count, spi_mode,
# then spi_speed:4 | spi_size:4 in the fourth byte. DIO = 2, 4MB = 2 in
# esp_image_flash_size_t (0=1MB, 1=2MB, 2=4MB). The ROM rejects spi_mode > 10.
FLASH_MODE_DIO = 2
FLASH_SIZE_4MB = 2


def read_flash_args(build):
    entries = []
    with open(os.path.join(build, "flash_args")) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("--"):
                continue
            off, name = line.split()
            entries.append((int(off, 16), name))
    if not entries:
        raise SystemExit("no offsets in flash_args")
    return entries


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("build", nargs="?", default=os.path.join(here, "build"))
    ap.add_argument("-o", "--out", default=os.path.join(here, "esp32s2-boot-4mb.bin"))
    ap.add_argument("--size", type=lambda x: int(x, 0), default=4 << 20)
    args = ap.parse_args()

    image = bytearray(b"\xff" * args.size)
    for off, name in read_flash_args(args.build):
        with open(os.path.join(args.build, name), "rb") as f:
            blob = f.read()
        image[off:off + len(blob)] = blob
        print("  %-40s @ %#07x  %d bytes" % (name, off, len(blob)))

    # Fix the header's flash-size nibble only. The bootloader.bin already sets
    # spi_mode (byte 2) and spi_speed (low nibble of byte 3); an older version
    # of this script wrote the mode into byte 2 as a high nibble and the size
    # into byte 1, corrupting the segment count (0x03 -> 0x04) and spi_mode
    # (0x02 -> 0x22). The ROM's ets_config_flash_by_image_hdr rejects
    # spi_mode > 10 and hangs ("ets_loader.c 124").
    hdr = 0x1000
    if image[hdr] != 0xe9:
        raise SystemExit("expected an ESP image header (0xe9) at 0x1000")
    image[hdr + 3] = (image[hdr + 3] & 0x0f) | (FLASH_SIZE_4MB << 4)

    with open(args.out, "wb") as f:
        f.write(image)
    print("%s: %d bytes (4MB, DIO)" % (args.out, len(image)))


if __name__ == "__main__":
    main()
