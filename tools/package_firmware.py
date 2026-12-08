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

LOCKDOWN_ARCHIVE_FILES: tuple[str, ...] = (
    "bootloader/bootloader.bin",
    "flash_args",
    "ota_data_initial.bin",
    "partition_table/partition-table.bin",
    "pico_openpgp.bin",
    "sdkconfig",
)

VALID_FLAVORS: tuple[str, ...] = ("soft", "lockdown")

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


def archive_files_for_flavor(flavor: str) -> tuple[str, ...]:
    if flavor == "soft":
        return ARCHIVE_FILES
    if flavor == "lockdown":
        return LOCKDOWN_ARCHIVE_FILES
    raise PackageError(
        f"invalid firmware flavor {flavor!r} (expected one of {VALID_FLAVORS})"
    )


def archive_name_for_flavor(tag: str, flavor: str) -> str:
    if flavor == "soft":
        return f"pqcard-firmware-{tag}.zip"
    if flavor == "lockdown":
        return f"pqcard-firmware-lockdown-{tag}.zip"
    raise PackageError(
        f"invalid firmware flavor {flavor!r} (expected one of {VALID_FLAVORS})"
    )


def validate_build_dir(
    build_dir: Path, expected_version: str | None, *, flavor: str = "soft"
) -> str:
    """Validate that ``build_dir`` contains the expected A/B OTA artifacts."""
    if not build_dir.is_dir():
        raise PackageError(f"build directory not found: {build_dir}")

    required_files = archive_files_for_flavor(flavor)
    for rel_path in required_files:
        file_path = build_dir / rel_path
        if not file_path.is_file():
            raise PackageError(f"missing required build artifact: {file_path}")
        if file_path.stat().st_size == 0:
            raise PackageError(f"build artifact is empty: {file_path}")

    if flavor == "lockdown":
        sdkconfig_lines = set(
            (build_dir / "sdkconfig").read_text(encoding="utf-8").splitlines()
        )
        for required_cfg in (
            "CONFIG_SECURE_BOOT=y",
            "CONFIG_SECURE_BOOT_V2_ENABLED=y",
            "# CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES is not set",
            "CONFIG_SECURE_FLASH_ENC_ENABLED=y",
            "CONFIG_SECURE_FLASH_ENCRYPTION_AES256=y",
            "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y",
        ):
            if required_cfg not in sdkconfig_lines:
                raise PackageError(
                    f"lockdown build sdkconfig missing required setting: {required_cfg}"
                )
        if "CONFIG_SECURE_BOOT_ALLOW_ROM_BASIC=y" in sdkconfig_lines:
            raise PackageError(
                "lockdown build sdkconfig must not enable CONFIG_SECURE_BOOT_ALLOW_ROM_BASIC"
            )
    elif (build_dir / "sdkconfig").is_file():
        sdkconfig_lines = set(
            (build_dir / "sdkconfig").read_text(encoding="utf-8").splitlines()
        )
        if "CONFIG_SECURE_BOOT=y" in sdkconfig_lines:
            raise PackageError(
                "soft release build must not enable CONFIG_SECURE_BOOT (use --flavor lockdown)"
            )
        if "CONFIG_SECURE_FLASH_ENC_ENABLED=y" in sdkconfig_lines:
            raise PackageError(
                "soft release build must not enable CONFIG_SECURE_FLASH_ENC_ENABLED "
                "(use --flavor lockdown)"
            )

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


def _update_sha256sums(sums_path: Path, zip_name: str, zip_sha256: str) -> None:
    entries: dict[str, str] = {}
    if sums_path.is_file():
        for line in sums_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            parts = stripped.split(None, 1)
            if len(parts) == 2:
                entries[parts[1].lstrip("*")] = parts[0]
    entries[zip_name] = zip_sha256
    rendered = "".join(f"{entries[name]}  {name}\n" for name in sorted(entries))
    sums_path.write_text(rendered, encoding="utf-8")


def package_firmware(
    *,
    tag: str,
    build_dir: Path,
    out_dir: Path,
    flavor: str = "soft",
    check_version: bool = True,
) -> tuple[Path, Path, str, str]:
    """Create the release zip archive and update ``SHA256SUMS`` in ``out_dir``.

    Returns ``(zip_path, sums_path, zip_sha256, app_version)``.
    """
    expected_version = validate_tag(tag)
    app_version = validate_build_dir(
        build_dir, expected_version if check_version else None, flavor=flavor
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    zip_name = archive_name_for_flavor(tag, flavor)
    zip_path = out_dir / zip_name
    sums_path = out_dir / "SHA256SUMS"

    with zipfile.ZipFile(
        zip_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as archive:
        for rel_path in archive_files_for_flavor(flavor):
            data = (build_dir / rel_path).read_bytes()
            info = zipfile.ZipInfo(filename=rel_path, date_time=ZIP_EPOCH)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)

    zip_sha256 = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    _update_sha256sums(sums_path, zip_name, zip_sha256)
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
        help="Output directory for firmware archive(s) and SHA256SUMS",
    )
    parser.add_argument(
        "--flavor",
        choices=VALID_FLAVORS,
        default="soft",
        help="Firmware flavor: 'soft' (zero-eFuse fallback, default) or 'lockdown' (HMAC BLOCK_KEY3 + Secure Boot v2)",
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
            flavor=args.flavor,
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
