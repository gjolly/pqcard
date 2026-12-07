"""Offline export of signed standard ``esptool`` flash artifacts (``pqcard export``).

Produces a self-contained directory containing RSA-3072 signed bootloader and app
images, the partition table, initial ``otadata``, a ready-to-use ``flash_args``
file, and a ``README.txt`` with exact ``esptool`` and ``espsecure`` commands.
No device interaction is required. Flash encryption is not applied in this
milestone (a hook is reserved for Phase 3).
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import keys, update

if TYPE_CHECKING:
    from pathlib import Path

BOOTLOADER_OFFSET = 0x1000
PARTITION_TABLE_OFFSET = 0x10000
OTADATA_OFFSET = 0x18000
OTADATA_SIZE = 0x2000
APP_OTA0_OFFSET = 0x20000

MAX_SIGNED_BOOTLOADER_SIZE = PARTITION_TABLE_OFFSET - BOOTLOADER_OFFSET
MAX_SIGNED_APP_SIZE = 0x100000


@dataclass(frozen=True)
class ExportedArtifacts:
    """Paths to the exported signed ``esptool`` bundle."""

    out_dir: Path
    bootloader_signed: Path
    partition_table: Path
    ota_data_initial: Path
    app_signed: Path
    flash_args: Path
    readme: Path


def _export_readme(bundle: keys.KeyBundle) -> str:
    return (
        "PQCARD Signed Firmware Export (Standard esptool Artifacts)\n"
        "==========================================================\n\n"
        f"Device chip   : {bundle.chip}\n"
        f"Device serial : {bundle.serial}\n"
        f"RSA pub SHA256: {bundle.metadata['secure_boot']['public_key_sha256']}\n"
        "Flash encrypt : OFF (plaintext signed images; FE deferred to Phase 3)\n\n"
        "Verify Signatures\n"
        "-----------------\n"
        "  espsecure verify_signature --version 2 --keyfile secure_boot_signing_key.pem "
        "bootloader.signed.bin\n"
        "  espsecure verify_signature --version 2 --keyfile secure_boot_signing_key.pem "
        "pico_openpgp.signed.bin\n\n"
        "Flash Over UART0 (Secure Download Mode / --no-stub)\n"
        "---------------------------------------------------\n"
        "  esptool --chip esp32s2 --port /dev/ttyUSB0 --no-stub "
        "write-flash @flash_args\n\n"
        "Flash Over USB ROM Download (Before SECURE_BOOT_EN)\n"
        "---------------------------------------------------\n"
        "  esptool --chip esp32s2 --port /dev/ttyACM0 write-flash @flash_args\n\n"
        "Note: part0 (0x200000, 1 MB) is untouched by @flash_args, preserving\n"
        "existing OpenPGP and PQCARD keys.\n"
    )


def export_signed_artifacts(
    *,
    keys_path: Path,
    out_dir: Path,
    build_dir: Path | None = None,
    bootloader_bin: Path | None = None,
    partition_table_bin: Path | None = None,
    app_bin: Path | None = None,
    ota_data_bin: Path | None = None,
    identity: Path | None = None,
    encrypt: bool = False,
    force: bool = False,
) -> ExportedArtifacts:
    """Sign, verify, and export standard ``esptool`` artifacts into ``out_dir``."""
    if encrypt:
        raise ValueError(
            "flash-encrypted export is not implemented yet (reserved for Phase 3)"
        )

    if build_dir is not None:
        bootloader_bin = bootloader_bin or (build_dir / "bootloader" / "bootloader.bin")
        partition_table_bin = partition_table_bin or (
            build_dir / "partition_table" / "partition-table.bin"
        )
        app_bin = app_bin or (build_dir / "pico_openpgp.bin")
        candidate_otadata = build_dir / "ota_data_initial.bin"
        if ota_data_bin is None and candidate_otadata.is_file():
            ota_data_bin = candidate_otadata

    if bootloader_bin is None or not bootloader_bin.is_file():
        raise ValueError(f"bootloader binary not found: {bootloader_bin}")
    if partition_table_bin is None or not partition_table_bin.is_file():
        raise ValueError(f"partition table binary not found: {partition_table_bin}")
    if app_bin is None or not app_bin.is_file():
        raise ValueError(f"app binary not found: {app_bin}")

    if out_dir.exists():
        if not out_dir.is_dir():
            raise ValueError(f"{out_dir} exists and is not a directory")
        if any(out_dir.iterdir()) and not force:
            raise ValueError(
                f"{out_dir} already exists and is not empty; pass --force to overwrite"
            )
    else:
        out_dir.mkdir(parents=True)

    bl_signed = out_dir / "bootloader.signed.bin"
    pt_out = out_dir / "partition-table.bin"
    ota_out = out_dir / "ota_data_initial.bin"
    app_signed = out_dir / "pico_openpgp.signed.bin"
    flash_args_path = out_dir / "flash_args"
    readme_path = out_dir / "README.txt"

    with keys.open_key_bundle(keys_path, identity=identity) as bundle:
        update.sign_rsa_secure_boot_v2(
            bootloader_bin, bundle.secure_boot_key, bl_signed
        )
        update.verify_rsa_secure_boot_v2(bl_signed, bundle.secure_boot_key)
        bl_size = bl_signed.stat().st_size
        if bl_size > MAX_SIGNED_BOOTLOADER_SIZE:
            raise ValueError(
                f"signed bootloader ({bl_size} B) exceeds "
                f"{MAX_SIGNED_BOOTLOADER_SIZE} B budget before 0x{PARTITION_TABLE_OFFSET:x}"
            )

        update.sign_rsa_secure_boot_v2(app_bin, bundle.secure_boot_key, app_signed)
        update.verify_rsa_secure_boot_v2(app_signed, bundle.secure_boot_key)
        app_size = app_signed.stat().st_size
        if app_size > MAX_SIGNED_APP_SIZE:
            raise ValueError(
                f"signed app ({app_size} B) exceeds {MAX_SIGNED_APP_SIZE} B OTA slot"
            )

        shutil.copyfile(partition_table_bin, pt_out)
        if ota_data_bin is not None and ota_data_bin.is_file():
            shutil.copyfile(ota_data_bin, ota_out)
        else:
            ota_out.write_bytes(b"\xff" * OTADATA_SIZE)

        flash_args_path.write_text(
            "--flash-mode dio --flash-freq 80m --flash-size 4MB\n"
            f"0x{BOOTLOADER_OFFSET:x} bootloader.signed.bin\n"
            f"0x{PARTITION_TABLE_OFFSET:x} partition-table.bin\n"
            f"0x{OTADATA_OFFSET:x} ota_data_initial.bin\n"
            f"0x{APP_OTA0_OFFSET:x} pico_openpgp.signed.bin\n",
            encoding="utf-8",
        )
        readme_path.write_text(_export_readme(bundle), encoding="utf-8")

    return ExportedArtifacts(
        out_dir=out_dir,
        bootloader_signed=bl_signed,
        partition_table=pt_out,
        ota_data_initial=ota_out,
        app_signed=app_signed,
        flash_args=flash_args_path,
        readme=readme_path,
    )
