#!/usr/bin/env python3
"""Package and validate a PQCARD ESP32-S2 A/B OTA firmware release archive.

Produces ``pqcard-firmware-<tag>.zip`` (with archive-root paths matching
``docs/ONBOARDING.md``, ``pqcard export``, and ``esptool write-flash @flash_args``)
and a top-level ``SHA256SUMS`` file covering the archive.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import zipfile
from pathlib import Path

ESP_APP_DESC_MAGIC = 0xABCD5432
APP_VERSION_MAX_LEN = 31

# Expected A/B OTA flash layout (ADR-001 / docs/CCID-OTA-PROTOCOL.md).
EXPECTED_FLASH_MAP: dict[int, str] = {
    0x1000: "bootloader/bootloader.bin",
    0x10000: "partition_table/partition-table.bin",
    0x18000: "ota_data_initial.bin",
    0x20000: "pico_openpgp.bin",
}

ARCHIVE_FILES: tuple[str, ...] = (
    "bootloader/bootloader.bin",
    "flash_args",
    "ota_data_initial.bin",
    "partition_table/partition-table.bin",
    "pico_openpgp.bin",
)

# Fixed timestamp for deterministic zip packaging.
ZIP_EPOCH: tuple[int, int, int, int, int, int] = (2026, 1, 1, 0, 0, 0)

TAG_RE = re.compile(r"^v[A-Za-z0-9][A-Za-z0-9._+-]*$")


class PackageError(ValueError):
    """Raised when release inputs fail validation."""


def validate_tag(tag: str) -> str:
    """Validate a ``v*`` release tag and return the embedded ``esp_app_desc_t.version``."""
    if not TAG_RE.match(tag) or ".." in tag:
        raise PackageError(
            f"invalid release tag {tag!r}: must start with 'v' and contain only "
            "[A-Za-z0-9._+-] without '..'"
        )
    app_version = tag[1:]
    raw = app_version.encode("ascii")
    if not (1 <= len(raw) <= APP_VERSION_MAX_LEN) or any(
        b < 0x20 or b > 0x7E for b in raw
    ):
        raise PackageError(
            f"derived app version {app_version!r} must be 1..{APP_VERSION_MAX_LEN} "
            "printable ASCII bytes"
        )
    return app_version


def extract_app_version(image_bytes: bytes) -> str:
    """Extract ``esp_app_desc_t.version`` from an ESP-IDF application binary."""
    if len(image_bytes) < 0x70:
        raise PackageError("pico_openpgp.bin is too small to contain esp_app_desc_t")
    magic = int.from_bytes(image_bytes[0x20:0x24], "little")
    if magic != ESP_APP_DESC_MAGIC:
        raise PackageError(
            f"invalid esp_app_desc_t magic 0x{magic:08x} "
            f"(expected 0x{ESP_APP_DESC_MAGIC:08x})"
        )
    raw_ver = image_bytes[0x30:0x50].split(b"\x00", 1)[0]
    try:
        version = raw_ver.decode("ascii", "strict")
    except UnicodeDecodeError as error:
        raise PackageError("non-ASCII app version in esp_app_desc_t") from error
    if not version:
        raise PackageError("empty app version in esp_app_desc_t")
    return version


def parse_flash_args(flash_args_text: str) -> dict[int, str]:
    """Parse ``<offset> <path>`` pairs from ESP-IDF's ``flash_args`` file."""
    entries: dict[int, str] = {}
    for line_no, raw_line in enumerate(flash_args_text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("-"):
            continue
        parts = line.split()
        if len(parts) != 2:
            raise PackageError(f"unexpected flash_args line {line_no}: {raw_line!r}")
        offset_str, rel_path = parts
        try:
            offset = int(offset_str, 0)
        except ValueError as error:
            raise PackageError(
                f"invalid offset {offset_str!r} on flash_args line {line_no}"
            ) from error
        if offset in entries:
            raise PackageError(f"duplicate offset 0x{offset:x} in flash_args")
        entries[offset] = rel_path
    return entries


def validate_build_dir(build_dir: Path, expected_version: str | None) -> str:
    """Validate that ``build_dir`` contains the expected A/B OTA artifacts."""
    if not build_dir.is_dir():
        raise PackageError(f"build directory not found: {build_dir}")

    for rel_path in ARCHIVE_FILES:
        file_path = build_dir / rel_path
        if not file_path.is_file():
            raise PackageError(f"missing required build artifact: {file_path}")
        if file_path.stat().st_size == 0:
            raise PackageError(f"build artifact is empty: {file_path}")

    flash_args_text = (build_dir / "flash_args").read_text(encoding="utf-8")
    actual_map = parse_flash_args(flash_args_text)
    if actual_map != EXPECTED_FLASH_MAP:
        raise PackageError(
            "flash_args layout mismatch: "
            f"got { {hex(k): v for k, v in sorted(actual_map.items())} }, "
            f"expected { {hex(k): v for k, v in sorted(EXPECTED_FLASH_MAP.items())} }"
        )

    app_bytes = (build_dir / "pico_openpgp.bin").read_bytes()
    actual_version = extract_app_version(app_bytes)
    if expected_version is not None and actual_version != expected_version:
        raise PackageError(
            f"pico_openpgp.bin embedded version {actual_version!r} does not match "
            f"expected release version {expected_version!r} "
            "(build with PQCARD_APP_VERSION set)"
        )
    return actual_version


def package_firmware(
    *,
    tag: str,
    build_dir: Path,
    out_dir: Path,
    check_version: bool = True,
) -> tuple[Path, Path, str, str]:
    """Create ``pqcard-firmware-<tag>.zip`` and ``SHA256SUMS`` in ``out_dir``.

    Returns ``(zip_path, sums_path, zip_sha256, app_version)``.
    """
    expected_version = validate_tag(tag)
    app_version = validate_build_dir(
        build_dir, expected_version if check_version else None
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    zip_name = f"pqcard-firmware-{tag}.zip"
    zip_path = out_dir / zip_name
    sums_path = out_dir / "SHA256SUMS"

    with zipfile.ZipFile(
        zip_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as archive:
        for rel_path in ARCHIVE_FILES:
            data = (build_dir / rel_path).read_bytes()
            info = zipfile.ZipInfo(filename=rel_path, date_time=ZIP_EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)

    zip_sha256 = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sums_path.write_text(f"{zip_sha256}  {zip_name}\n", encoding="utf-8")
    return zip_path, sums_path, zip_sha256, app_version


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--tag",
        required=True,
        help="Git release tag (e.g. v0.4.0); leading 'v' is stripped for app version check",
    )
    parser.add_argument(
        "--build-dir",
        type=Path,
        required=True,
        help="ESP-IDF firmware build directory containing bootloader/, partition_table/, ota_data_initial.bin, pico_openpgp.bin, and flash_args",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Output directory for pqcard-firmware-<tag>.zip and SHA256SUMS",
    )
    parser.add_argument(
        "--skip-version-check",
        action="store_true",
        help="Do not fail if esp_app_desc_t.version differs from the tag",
    )
    args = parser.parse_args(argv)

    try:
        zip_path, sums_path, zip_sha256, app_version = package_firmware(
            tag=args.tag,
            build_dir=args.build_dir,
            out_dir=args.out_dir,
            check_version=not args.skip_version_check,
        )
    except PackageError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    print(f"Packaged {zip_path.name} (app_version={app_version})")
    print(f"  archive : {zip_path} ({zip_path.stat().st_size} bytes)")
    print(f"  sha256  : {zip_sha256}")
    print(f"  sums    : {sums_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
