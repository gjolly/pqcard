#!/usr/bin/env python3
"""Flatten an ESP32-S2 ROM ELF into the flat pc-bios image.

The ESP32-S2 QEMU machine loads a flat binary into its ROM window at
0x40000000, exactly like the ESP32-S3 machine loads
pc-bios/esp32s3_rev0_rom.bin. This script produces the matching
pc-bios/esp32s2_rev0_rom.bin from espressif/esp-rom-elfs
(esp32s2_rev0_rom.elf):

  1. every PT_LOAD segment whose physical address falls inside the ROM
     window [0x40000000, 0x40020000) is copied at (paddr - base);
  2. the ROM initialises its RAM-resident data from ROM addresses named by
     the reset copy table (the pair of words at 0x40000420/0x40000424 in the
     ROM image: table start and end). Each nonempty entry is
     {dst, end, src, flags}; the Rev0 ELF keeps the matching bytes in
     non-ALLOC (SHF_WRITE only) `.data_*` sections whose sh_addr equals dst.
     Those bytes are copied to (src - base), where the reset code reads them
     from. Without this step the flat image leaves the ROM copy's source
     range zero-filled and the reset handler copies NULL initialisers into
     DRAM (verified: flashchip at 0x3ffffd38 stays 0 and SPI_read_status
     faults on a NULL argument);
  3. gaps between segments are zero-filled, matching esp32s3_rev0_rom.bin;
  4. segments outside the window are skipped;
  5. the output stops at the last byte written, like the S3 blob.

Conversion is deterministic: it depends only on the input ELF's file order of
program/section headers and the copy table found in the ROM window. Every
placement is validated (window range, destination range, destination overlaps
between entries, and no clobbering of PT_LOAD bytes).

`--check` runs the reconstruction and verifies the six known Rev0 data
initialisers are present at their copy sources, byte for byte, without writing
an output image. It is the focused regression check for the omitted `.data_*`
bytes.

Verified: running the PT_LOAD part on esp32s3_rev0_rom.elf reproduces the
committed pc-bios/esp32s3_rev0_rom.bin byte for byte up to the start of the S3
ROM's data table (see README).

Usage: tools_elf2rom.py ROM.elf OUT.bin [--base 0x40000000] [--size 0x20000]
       tools_elf2rom.py ROM.elf --check
"""
import argparse
import struct
import sys

# Copy-table pointer words in the ROM window (reset parameter table entry).
# These are read from the flat window, not the ELF, so the table location
# never needs updating if it moves between revisions.
PARAM_TABLE_PTR = 0x40000420

PT_LOAD = 1
SHT_PROGBITS = 1
SHF_ALLOC = 0x2
SHF_WRITE = 0x1

WINDOW = 0x20000


class RomError(Exception):
    pass


def _read_elf(data):
    if data[:4] != b"\x7fELF" or data[4] != 1:
        raise RomError("expected an ELF32 file")
    e_phoff, = struct.unpack_from("<I", data, 28)
    e_shoff, = struct.unpack_from("<I", data, 32)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)
    return e_phoff, e_phnum, e_phentsize, e_shoff, e_shnum, e_shentsize, e_shstrndx


def _parse_program_headers(data, base, size):
    e_phoff, e_phnum, e_phentsize = _read_elf(data)[:3]
    loads = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, _vaddr, p_paddr, p_filesz, _memsz, _flags, _align = \
            struct.unpack_from("<8I", data, off)
        if p_type != PT_LOAD or p_filesz == 0:
            continue
        if not (base <= p_paddr < base + size):
            continue
        if p_offset + p_filesz > len(data):
            raise RomError("PT_LOAD[%d] file range past EOF" % i)
        loads.append((p_paddr, data[p_offset:p_offset + p_filesz]))
    return loads


def _parse_sections(data):
    (_phoff, _phnum, _phentsize, shoff, shnum, shentsize,
     shstrndx) = _read_elf(data)
    hdrs = [struct.unpack_from("<10I", data, shoff + i * shentsize)
            for i in range(shnum)]
    shstr = hdrs[shstrndx]
    names = data[shstr[4]:shstr[4] + shstr[5]]
    sections = []
    for h in hdrs:
        name = names[h[0]:].split(b"\0", 1)[0].decode()
        sh_type, sh_flags, sh_addr, sh_offset, sh_size = h[1], h[2], h[3], h[4], h[5]
        sections.append({
            "name": name,
            "type": sh_type,
            "flags": sh_flags,
            "addr": sh_addr,
            "offset": sh_offset,
            "size": sh_size,
            "data": data[sh_offset:sh_offset + sh_size],
        })
    return sections


def _reset_copy_table(blank_image, base):
    """Return the (dst, end, src, flags) reset copy entries.

    The table location is taken from the flat ROM window already written from
    the ELF, so this reads the same word the reset code loads. The table is a
    run of 16-byte entries terminated by the end pointer.
    """
    ptr_off = PARAM_TABLE_PTR - base
    if ptr_off + 8 > len(blank_image):
        raise RomError("reset parameter table %#x outside the ROM window"
                       % PARAM_TABLE_PTR)
    start, end = struct.unpack_from("<II", blank_image, ptr_off)
    if not (base <= start <= end <= base + len(blank_image)):
        raise RomError("reset copy table %#x..%#x outside the ROM window"
                       % (start, end))
    if (end - start) % 16:
        raise RomError("reset copy table size %#x is not a multiple of 16"
                       % (end - start))
    entries = []
    off = start - base
    while off < end - base:
        entries.append(struct.unpack_from("<4I", blank_image, off))
        off += 16
    return entries


def _find_data_section(sections, dst):
    """Pick the non-ALLOC writable `.data_*` initialiser for a destination."""
    candidates = [
        s for s in sections
        if s["type"] == SHT_PROGBITS
        and s["flags"] & SHF_WRITE
        and not s["flags"] & SHF_ALLOC
        and s["addr"] == dst
        and s["size"] > 0
    ]
    if len(candidates) > 1:
        # Identical-address sections are the normal ELF layout (empty aliases
        # share an address); a real duplicate would be ambiguous.
        raise RomError("ambiguous initialisers for %#x: %s"
                       % (dst, [c["name"] for c in candidates]))
    return candidates[0] if candidates else None


def convert(data, base, size):
    """Return (image, placements) where placements are (name, dst, src, data)."""
    loads = _parse_program_headers(data, base, size)
    sections = _parse_sections(data)

    image = bytearray(size)
    occupied = bytearray(size)  # 1 where PT_LOAD bytes live
    end = 0
    for paddr, blob in loads:
        rel = paddr - base
        if rel + len(blob) > size:
            raise RomError("segment at %#x overflows the ROM window" % paddr)
        image[rel:rel + len(blob)] = blob
        occupied[rel:rel + len(blob)] = b"\1" * len(blob)
        end = max(end, rel + len(blob))

    entries = _reset_copy_table(image, base)

    seen_dst = {}
    placements = []
    for dst, entry_end, src, _flags in entries:
        length = entry_end - dst
        if length == 0:
            continue
        section = _find_data_section(sections, dst)
        if section is None:
            raise RomError("copy table entry dst=%#x len=%#x has no .data_* "
                           "initialiser in the ELF" % (dst, length))
        if section["size"] != length:
            raise RomError("%s size %#x != copy length %#x"
                           % (section["name"], section["size"], length))
        if dst in seen_dst:
            raise RomError("duplicate destination %#x (%s, %s)"
                           % (dst, seen_dst[dst], section["name"]))
        seen_dst[dst] = section["name"]

        if not (base <= src < base + size) or src + length > base + size:
            raise RomError("%s source %#x..%#x outside the ROM window"
                           % (section["name"], src, src + length))
        rel = src - base
        if any(occupied[rel:rel + length]):
            raise RomError("%s source %#x overlaps PT_LOAD bytes"
                           % (section["name"], src))
        image[rel:rel + length] = section["data"]
        occupied[rel:rel + length] = b"\1" * length
        end = max(end, rel + length)
        placements.append((section["name"], dst, src, section["data"]))

    # Copy destinations are RAM ranges the reset code writes; overlapping
    # destinations would make the flat image order-dependent. Check them in
    # DRAM so a bad table fails here rather than in the guest.
    spans = sorted((dst, dst + (entry_end - dst))
                   for dst, entry_end, _src, _f in entries if entry_end != dst)
    for (a0, a1), (b0, b1) in zip(spans, spans[1:]):
        if b0 < a1:
            raise RomError("overlapping copy destinations %#x..%#x and %#x..%#x"
                           % (a0, a1, b0, b1))

    return image, placements, end


def check(data, base, size):
    """Verify the six Rev0 data initialisers are placed; return failures."""
    image, placements, _end = convert(data, base, size)
    expected = {
        ".data_xtos": (0x3fffeb70, 0x4001bed4, 0x418),
        ".data_usbdev": (0x3ffffa10, 0x4001c2ec, 0x5c),
        ".data_spi_flash": (0x3ffffd38, 0x4001c348, 0x1c),
        ".data_ets_delay": (0x3ffffd70, 0x4001c364, 0x4),
        ".data_c": (0x3ffffd7c, 0x4001c368, 0x4),
        ".data_phyrom": (0x3ffffd90, 0x4001c36c, 0x208),
    }
    by_name = {name: (dst, src, blob) for name, dst, src, blob in placements}
    failures = []
    for name, (dst, src, length) in expected.items():
        got = by_name.get(name)
        if got is None:
            failures.append("%s missing from copy table placements" % name)
            continue
        if got[0] != dst or got[1] != src or len(got[2]) != length:
            failures.append("%s placed at dst=%#x src=%#x len=%#x, expected "
                            "dst=%#x src=%#x len=%#x"
                            % (name, got[0], got[1], len(got[2]), dst, src, length))
            continue
        # The load-time bytes must equal the ELF section, not zeros.
        rel = src - base
        if image[rel:rel + length] != got[2]:
            failures.append("%s image bytes at %#x differ from the ELF section"
                            % (name, src))
        if not any(image[rel:rel + length]):
            failures.append("%s source %#x is all zero" % (name, src))
    # flashchip must point at 0x3ffffd3c, the word after it.
    flash_rel = 0x4001c348 - base
    pointer, = struct.unpack_from("<I", image, flash_rel)
    if pointer != 0x3ffffd3c:
        failures.append("flashchip initialiser is %#x, expected 0x3ffffd3c"
                        % pointer)
    return failure_list(failures, placements, expected)


def failure_list(failures, placements, expected):
    if failures:
        for f in failures:
            print("check: FAIL: %s" % f, file=sys.stderr)
        return 1
    for name in expected:
        print("check: ok %s" % name)
    print("check: %d data initialisers placed" % len(expected))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("elf")
    ap.add_argument("out", nargs="?")
    ap.add_argument("--base", type=lambda x: int(x, 0), default=0x40000000)
    ap.add_argument("--size", type=lambda x: int(x, 0), default=WINDOW)
    ap.add_argument("--check", action="store_true",
                    help="verify the Rev0 data initialisers, do not write")
    args = ap.parse_args()

    try:
        data = open(args.elf, "rb").read()
        if args.check:
            return check(data, args.base, args.size)
        if not args.out:
            ap.error("an output path is required unless --check is given")
        image, placements, end = convert(data, args.base, args.size)
        with open(args.out, "wb") as f:
            f.write(image[:end])
    except RomError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1

    for name, dst, src, blob in placements:
        print("%s: %#x -> %#x, %#x bytes" % (name, src, dst, len(blob)))
    print("%s: %d bytes of the %#x window used" % (args.out, end, args.size))
    return 0


if __name__ == "__main__":
    sys.exit(main())
