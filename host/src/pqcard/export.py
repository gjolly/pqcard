"""Offline export of signed standard ``esptool`` flash artifacts (``pqcard export``).

Produces a self-contained directory containing RSA-3072 signed bootloader and app
images, the partition table, initial ``otadata``, a ready-to-use ``flash_args``
file, and a ``README.txt`` with exact ``esptool`` and ``espsecure`` commands.
When ``--encrypt`` is set, all four flash artifacts are also pre-encrypted with
the bundle's 64-byte XTS-AES-256 ``flash_encryption_key.bin`` and verified via
round-trip decryption for offline UART0 Secure Download Mode recovery.
No device interaction is required.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import keys, update

BOOTLOADER_OFFSET = 0x1000
PARTITION_TABLE_OFFSET = 0x10000
OTADATA_OFFSET = 0x18000
OTADATA_SIZE = 0x2000
APP_OTA0_OFFSET = 0x20000

MAX_SIGNED_BOOTLOADER_SIZE = PARTITION_TABLE_OFFSET - BOOTLOADER_OFFSET
MAX_SIGNED_APP_SIZE = 0x100000


@dataclass(frozen=True)
class ExportedArtifacts:
    """Paths to the exported signed (and optionally encrypted) ``esptool`` bundle."""

    out_dir: Path
    bootloader_signed: Path
    partition_table: Path
    ota_data_initial: Path
    app_signed: Path
    flash_args: Path
    readme: Path
    encrypted: bool = False


def _export_readme(bundle: keys.KeyBundle, *, encrypted: bool) -> str:
    if encrypted:
        fe_line = (
            "Flash encrypt : ON (XTS-AES-256 pre-encrypted with "
            f"flash_encryption_key.bin; sha256={bundle.metadata['flash_encryption']['key_sha256']})\n\n"
        )
        verify_section = (
            "Verify Pre-Encrypted Artifacts\n"
            "------------------------------\n"
            "  All four artifacts were RSA-3072 signed, verified, XTS-AES-256\n"
            "  pre-encrypted at their target offsets, and round-trip verified.\n"
            "  To re-verify offline:\n"
            "    espsecure decrypt-flash-data --aes-xts --keyfile flash_encryption_key.bin "
            "--address 0x1000 --output /tmp/bl.bin bootloader.signed.enc.bin\n"
            "    espsecure verify-signature --version 2 --keyfile secure_boot_signing_key.pem "
            "/tmp/bl.bin\n"
            "    espsecure decrypt-flash-data --aes-xts --keyfile flash_encryption_key.bin "
            "--address 0x20000 --output /tmp/app.bin pico_openpgp.signed.enc.bin\n"
            "    espsecure verify-signature --version 2 --keyfile secure_boot_signing_key.pem "
            "/tmp/app.bin\n\n"
        )
        usb_section = (
            "Note: These artifacts are pre-encrypted for a locked-down device with\n"
            "SPI_BOOT_CRYPT_CNT=7 and SECURE_BOOT_EN=1. Flash only over UART0\n"
            "Secure Download Mode (--no-stub) or onto a device with the matching\n"
            "XTS-AES-256 key burned in BLOCK_KEY1/BLOCK_KEY2.\n\n"
        )
    else:
        fe_line = "Flash encrypt : OFF (plaintext signed images; pass --encrypt for XTS-AES-256)\n\n"
        verify_section = (
            "Verify Signatures\n"
            "-----------------\n"
            "  espsecure verify_signature --version 2 --keyfile secure_boot_signing_key.pem "
            "bootloader.signed.bin\n"
            "  espsecure verify_signature --version 2 --keyfile secure_boot_signing_key.pem "
            "pico_openpgp.signed.bin\n\n"
        )
        usb_section = (
            "Flash Over USB ROM Download (Before SECURE_BOOT_EN)\n"
            "---------------------------------------------------\n"
            "  esptool --chip esp32s2 --port /dev/ttyACM0 write-flash @flash_args\n\n"
        )

    return (
        "PQCARD Signed Firmware Export (Standard esptool Artifacts)\n"
        "==========================================================\n\n"
        f"Device chip   : {bundle.chip}\n"
        f"Device serial : {bundle.serial}\n"
        f"RSA pub SHA256: {bundle.metadata['secure_boot']['public_key_sha256']}\n"
        f"{fe_line}"
        f"{verify_section}"
        "Flash Over UART0 (Secure Download Mode / --no-stub)\n"
        "---------------------------------------------------\n"
        "  esptool --chip esp32s2 --port /dev/ttyUSB0 --no-stub "
        "write-flash @flash_args\n\n"
        f"{usb_section}"
        "Note: part0 (0x200000, 1 MB) is untouched by @flash_args, preserving\n"
        "existing OpenPGP and PQCARD keys.\n"
    )


def _pad_to_16(data: bytes) -> bytes:
    rem = len(data) % 16
    if rem == 0:
        return data
    return data + (b"\xff" * (16 - rem))


def _encrypt_and_verify(
    *,
    plaintext_path: Path,
    fe_key_path: Path,
    address: int,
    output_path: Path,
    tmp_dir: Path,
) -> None:
    raw = plaintext_path.read_bytes()
    padded = _pad_to_16(raw)
    if len(padded) != len(raw):
        src_path = tmp_dir / f"padded-0x{address:x}-{plaintext_path.name}"
        src_path.write_bytes(padded)
    else:
        src_path = plaintext_path

    update.encrypt_flash_data_xts_aes256(src_path, fe_key_path, address, output_path)
    dec_path = tmp_dir / f"verify-0x{address:x}-{plaintext_path.name}"
    update.decrypt_flash_data_xts_aes256(output_path, fe_key_path, address, dec_path)
    if dec_path.read_bytes() != padded:
        raise ValueError(
            f"XTS-AES-256 round-trip verification failed for {plaintext_path.name} "
            f"at 0x{address:x}"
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

    flash_args_path = out_dir / "flash_args"
    readme_path = out_dir / "README.txt"

    with keys.open_key_bundle(keys_path, identity=identity) as bundle:
        if encrypt:
            fe_key_bytes = bundle.flash_encryption_key.read_bytes()
            if len(fe_key_bytes) != keys.FE_KEY_SIZE:
                raise ValueError(
                    f"invalid flash_encryption_key.bin length {len(fe_key_bytes)} "
                    f"(expected {keys.FE_KEY_SIZE})"
                )
            bl_out = out_dir / "bootloader.signed.enc.bin"
            pt_out = out_dir / "partition-table.enc.bin"
            ota_out = out_dir / "ota_data_initial.enc.bin"
            app_out = out_dir / "pico_openpgp.signed.enc.bin"
            with tempfile.TemporaryDirectory(prefix="pqcard-export-enc-") as tmp:
                os.chmod(tmp, 0o700)
                tmp_dir = Path(tmp)
                bl_plain = tmp_dir / "bootloader.signed.bin"
                pt_plain = tmp_dir / "partition-table.bin"
                ota_plain = tmp_dir / "ota_data_initial.bin"
                app_plain = tmp_dir / "pico_openpgp.signed.bin"

                update.sign_rsa_secure_boot_v2(
                    bootloader_bin, bundle.secure_boot_key, bl_plain
                )
                update.verify_rsa_secure_boot_v2(bl_plain, bundle.secure_boot_key)
                bl_size = bl_plain.stat().st_size
                if bl_size > MAX_SIGNED_BOOTLOADER_SIZE:
                    raise ValueError(
                        f"signed bootloader ({bl_size} B) exceeds "
                        f"{MAX_SIGNED_BOOTLOADER_SIZE} B budget before 0x{PARTITION_TABLE_OFFSET:x}"
                    )

                update.sign_rsa_secure_boot_v2(
                    app_bin, bundle.secure_boot_key, app_plain
                )
                update.verify_rsa_secure_boot_v2(app_plain, bundle.secure_boot_key)
                app_size = app_plain.stat().st_size
                if app_size > MAX_SIGNED_APP_SIZE:
                    raise ValueError(
                        f"signed app ({app_size} B) exceeds {MAX_SIGNED_APP_SIZE} B OTA slot"
                    )

                shutil.copyfile(partition_table_bin, pt_plain)
                if ota_data_bin is not None and ota_data_bin.is_file():
                    shutil.copyfile(ota_data_bin, ota_plain)
                else:
                    ota_plain.write_bytes(b"\xff" * OTADATA_SIZE)

                for plain_p, offset, enc_p in (
                    (bl_plain, BOOTLOADER_OFFSET, bl_out),
                    (pt_plain, PARTITION_TABLE_OFFSET, pt_out),
                    (ota_plain, OTADATA_OFFSET, ota_out),
                    (app_plain, APP_OTA0_OFFSET, app_out),
                ):
                    _encrypt_and_verify(
                        plaintext_path=plain_p,
                        fe_key_path=bundle.flash_encryption_key,
                        address=offset,
                        output_path=enc_p,
                        tmp_dir=tmp_dir,
                    )
        else:
            bl_out = out_dir / "bootloader.signed.bin"
            pt_out = out_dir / "partition-table.bin"
            ota_out = out_dir / "ota_data_initial.bin"
            app_out = out_dir / "pico_openpgp.signed.bin"

            update.sign_rsa_secure_boot_v2(
                bootloader_bin, bundle.secure_boot_key, bl_out
            )
            update.verify_rsa_secure_boot_v2(bl_out, bundle.secure_boot_key)
            bl_size = bl_out.stat().st_size
            if bl_size > MAX_SIGNED_BOOTLOADER_SIZE:
                raise ValueError(
                    f"signed bootloader ({bl_size} B) exceeds "
                    f"{MAX_SIGNED_BOOTLOADER_SIZE} B budget before 0x{PARTITION_TABLE_OFFSET:x}"
                )

            update.sign_rsa_secure_boot_v2(app_bin, bundle.secure_boot_key, app_out)
            update.verify_rsa_secure_boot_v2(app_out, bundle.secure_boot_key)
            app_size = app_out.stat().st_size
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
            f"0x{BOOTLOADER_OFFSET:x} {bl_out.name}\n"
            f"0x{PARTITION_TABLE_OFFSET:x} {pt_out.name}\n"
            f"0x{OTADATA_OFFSET:x} {ota_out.name}\n"
            f"0x{APP_OTA0_OFFSET:x} {app_out.name}\n",
            encoding="utf-8",
        )
        readme_path.write_text(
            _export_readme(bundle, encrypted=encrypt), encoding="utf-8"
        )

    return ExportedArtifacts(
        out_dir=out_dir,
        bootloader_signed=bl_out,
        partition_table=pt_out,
        ota_data_initial=ota_out,
        app_signed=app_out,
        flash_args=flash_args_path,
        readme=readme_path,
        encrypted=encrypt,
    )
