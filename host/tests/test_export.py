"""Tests for offline signed ``esptool`` artifact export (``pqcard export``)."""

from __future__ import annotations

import contextlib
import io
import tempfile
from pathlib import Path

from pqcard import bringup, export, keys, update

from .support import TypedTestCase


class ExportArtifactsTests(TypedTestCase):
    def test_export_from_build_dir_and_verify_signatures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial="EXP-001")

            build_dir = root / "build"
            (build_dir / "bootloader").mkdir(parents=True)
            (build_dir / "partition_table").mkdir(parents=True)
            (build_dir / "bootloader" / "bootloader.bin").write_bytes(
                b"\xe9" + b"\x11" * 8191
            )
            (build_dir / "partition_table" / "partition-table.bin").write_bytes(
                b"\xaa\x50" * 160
            )
            (build_dir / "pico_openpgp.bin").write_bytes(b"\xe9" + b"\x22" * 16383)

            out_dir = root / "out"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = bringup.main(
                    [
                        "export",
                        "--keys",
                        str(bundle.directory),
                        "--build-dir",
                        str(build_dir),
                        "--out",
                        str(out_dir),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn("Exported signed esptool artifacts", stdout.getvalue())

            bl_signed = out_dir / "bootloader.signed.bin"
            app_signed = out_dir / "pico_openpgp.signed.bin"
            pt_bin = out_dir / "partition-table.bin"
            ota_bin = out_dir / "ota_data_initial.bin"
            flash_args = out_dir / "flash_args"
            readme = out_dir / "README.txt"

            for artifact in (
                bl_signed,
                app_signed,
                pt_bin,
                ota_bin,
                flash_args,
                readme,
            ):
                self.assertTrue(artifact.is_file())

            update.verify_rsa_secure_boot_v2(bl_signed, bundle.secure_boot_key)
            update.verify_rsa_secure_boot_v2(app_signed, bundle.secure_boot_key)
            self.assertEqual(ota_bin.read_bytes(), b"\xff" * export.OTADATA_SIZE)

            args_text = flash_args.read_text(encoding="utf-8")
            self.assertIn("0x1000 bootloader.signed.bin", args_text)
            self.assertIn("0x10000 partition-table.bin", args_text)
            self.assertIn("0x18000 ota_data_initial.bin", args_text)
            self.assertIn("0x20000 pico_openpgp.signed.bin", args_text)

            readme_text = readme.read_text(encoding="utf-8")
            self.assertIn("esptool --chip esp32s2", readme_text)
            self.assertIn("--no-stub write-flash @flash_args", readme_text)
            self.assertIn("espsecure verify_signature", readme_text)

    def test_export_encrypt_and_roundtrip_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial="EXP-002")

            build_dir = root / "build"
            (build_dir / "bootloader").mkdir(parents=True)
            (build_dir / "partition_table").mkdir(parents=True)
            bl_raw = b"\xe9" + b"\x11" * 8191
            pt_raw = b"\xaa\x50" * 160
            app_raw = b"\xe9" + b"\x22" * 16383
            (build_dir / "bootloader" / "bootloader.bin").write_bytes(bl_raw)
            (build_dir / "partition_table" / "partition-table.bin").write_bytes(pt_raw)
            (build_dir / "pico_openpgp.bin").write_bytes(app_raw)

            out_dir = root / "enc-out"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = bringup.main(
                    [
                        "export",
                        "--keys",
                        str(bundle.directory),
                        "--build-dir",
                        str(build_dir),
                        "--out",
                        str(out_dir),
                        "--encrypt",
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertIn(
                "Exported signed + XTS-AES-256 pre-encrypted esptool artifacts",
                stdout.getvalue(),
            )

            bl_enc = out_dir / "bootloader.signed.enc.bin"
            pt_enc = out_dir / "partition-table.enc.bin"
            ota_enc = out_dir / "ota_data_initial.enc.bin"
            app_enc = out_dir / "pico_openpgp.signed.enc.bin"
            flash_args = out_dir / "flash_args"
            readme = out_dir / "README.txt"

            for artifact in (bl_enc, pt_enc, ota_enc, app_enc, flash_args, readme):
                self.assertTrue(artifact.is_file())

            # Ciphertext must not contain plaintext magic/patterns.
            self.assertNotEqual(pt_enc.read_bytes(), pt_raw)
            self.assertNotEqual(ota_enc.read_bytes(), b"\xff" * export.OTADATA_SIZE)

            # Decrypt and verify RSA-3072 signatures on bootloader and app.
            bl_dec = root / "bl.dec.bin"
            app_dec = root / "app.dec.bin"
            pt_dec = root / "pt.dec.bin"
            ota_dec = root / "ota.dec.bin"
            update.decrypt_flash_data_xts_aes256(
                bl_enc, bundle.flash_encryption_key, export.BOOTLOADER_OFFSET, bl_dec
            )
            update.decrypt_flash_data_xts_aes256(
                app_enc, bundle.flash_encryption_key, export.APP_OTA0_OFFSET, app_dec
            )
            update.decrypt_flash_data_xts_aes256(
                pt_enc,
                bundle.flash_encryption_key,
                export.PARTITION_TABLE_OFFSET,
                pt_dec,
            )
            update.decrypt_flash_data_xts_aes256(
                ota_enc, bundle.flash_encryption_key, export.OTADATA_OFFSET, ota_dec
            )
            update.verify_rsa_secure_boot_v2(bl_dec, bundle.secure_boot_key)
            update.verify_rsa_secure_boot_v2(app_dec, bundle.secure_boot_key)
            self.assertEqual(pt_dec.read_bytes(), pt_raw)
            self.assertEqual(ota_dec.read_bytes(), b"\xff" * export.OTADATA_SIZE)

            args_text = flash_args.read_text(encoding="utf-8")
            self.assertIn("0x1000 bootloader.signed.enc.bin", args_text)
            self.assertIn("0x10000 partition-table.enc.bin", args_text)
            self.assertIn("0x18000 ota_data_initial.enc.bin", args_text)
            self.assertIn("0x20000 pico_openpgp.signed.enc.bin", args_text)

            readme_text = readme.read_text(encoding="utf-8")
            self.assertIn("XTS-AES-256 pre-encrypted", readme_text)
            self.assertIn("SPI_BOOT_CRYPT_CNT=7", readme_text)

    def test_export_rejects_nonempty_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial="EXP-003")
            bl = root / "bootloader.bin"
            pt = root / "partition-table.bin"
            app = root / "pico_openpgp.bin"
            bl.write_bytes(b"\xe9" + b"\x00" * 4095)
            pt.write_bytes(b"\xaa\x50" * 80)
            app.write_bytes(b"\xe9" + b"\x00" * 4095)

            out_dir = root / "existing"
            out_dir.mkdir()
            (out_dir / "keep.txt").write_text("hi", encoding="utf-8")
            with self.assertRaises(ValueError):
                export.export_signed_artifacts(
                    keys_path=bundle.directory,
                    out_dir=out_dir,
                    bootloader_bin=bl,
                    partition_table_bin=pt,
                    app_bin=app,
                    force=False,
                )
