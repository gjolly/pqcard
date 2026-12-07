"""Tests for per-device key bundle management (``pqcard keys``)."""

from __future__ import annotations

import contextlib
import io
import stat
import subprocess
import tempfile
from pathlib import Path

from pqcard import bringup, keys

from .support import TypedTestCase


class KeyBundleTests(TypedTestCase):
    def test_init_load_permissions_and_overwrite_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle_dir = Path(tmp) / "keys"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = bringup.main(
                    ["keys", "init", "--serial", "A1B2C3D4", "--out", str(bundle_dir)]
                )
            self.assertEqual(rc, 0)
            output = stdout.getvalue()
            self.assertIn("serial=A1B2C3D4", output)
            self.assertNotIn("PRIVATE KEY", output)

            loaded = keys.load_key_bundle(bundle_dir)
            self.assertEqual(loaded.serial, "A1B2C3D4")
            self.assertEqual(loaded.chip, "esp32s2")
            self.assertEqual(
                len(loaded.read_update_public_key_raw()), keys.MLDSA87_PUBLIC_KEY_SIZE
            )
            self.assertEqual(
                len(loaded.flash_encryption_key.read_bytes()), keys.FE_KEY_SIZE
            )
            self.assertNotIn(loaded.flash_encryption_key.read_bytes().hex(), output)
            self.assertEqual(stat.S_IMODE(bundle_dir.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(loaded.secure_boot_key.stat().st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(loaded.update_signing_key.stat().st_mode), 0o600
            )
            self.assertEqual(
                stat.S_IMODE(loaded.flash_encryption_key.stat().st_mode), 0o600
            )
            readme_text = loaded.readme.read_text(encoding="utf-8")
            self.assertIn("Lost RSA-3072 Secure Boot key", readme_text)
            self.assertIn("Lost ML-DSA-87 update key", readme_text)
            self.assertIn("Lost Flash Encryption key", readme_text)

            with self.assertRaises(ValueError):
                keys.init_key_bundle(bundle_dir, serial="A1B2C3D4", force=False)

    def test_device_mismatch_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = keys.init_key_bundle(Path(tmp) / "keys", serial="DEV-001")
            keys.verify_bundle_matches_device(bundle, serial="DEV-001", chip="esp32s2")
            with self.assertRaises(ValueError):
                keys.verify_bundle_matches_device(
                    bundle, serial="DEV-999", chip="esp32s2"
                )
            with self.assertRaises(ValueError):
                keys.verify_bundle_matches_device(
                    bundle, serial="DEV-001", chip="esp32s3"
                )

    def test_pack_unpack_and_open_bundle_archive_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            id_file = root / "age.key"
            gen = subprocess.run(
                ["age-keygen", "-o", str(id_file)],
                capture_output=True,
                text=True,
                check=True,
            )
            recipient = ""
            for line in (gen.stdout + gen.stderr).splitlines():
                if line.startswith("Public key: "):
                    recipient = line.split("Public key: ", 1)[1].strip()
            self.assertTrue(recipient.startswith("age1"))

            src_dir = root / "keys"
            original = keys.init_key_bundle(src_dir, serial="SERIAL-42")
            archive = root / "pqcard-keys-SERIAL-42.tar.age"
            keys.pack_key_bundle(src_dir, archive, recipient=recipient)
            self.assertTrue(archive.is_file())

            restored_dir = root / "restored"
            restored = keys.unpack_key_bundle(archive, restored_dir, identity=id_file)
            self.assertEqual(restored.metadata, original.metadata)
            self.assertEqual(
                restored.read_update_public_key_raw(),
                original.read_update_public_key_raw(),
            )
            self.assertEqual(stat.S_IMODE(restored_dir.stat().st_mode), 0o700)

            with keys.open_key_bundle(src_dir) as from_dir:
                self.assertEqual(from_dir.serial, "SERIAL-42")

            extracted_tmp: Path | None = None
            with keys.open_key_bundle(archive, identity=id_file) as from_archive:
                extracted_tmp = from_archive.directory
                self.assertEqual(from_archive.serial, "SERIAL-42")
                self.assertTrue(extracted_tmp.is_dir())
            self.assertIsNotNone(extracted_tmp)
            if extracted_tmp is not None:
                self.assertFalse(extracted_tmp.exists())

    def test_mldsa87_sign_verify_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = keys.init_key_bundle(Path(tmp) / "keys", serial="SIG-01")
            pk = bundle.read_update_public_key_raw()
            msg = b"canonical-manifest-bytes"
            sig = keys.sign_mldsa87(
                bundle.update_signing_key, msg, "pqcard-ota-manifest-v1"
            )
            self.assertEqual(len(sig), keys.MLDSA87_SIGNATURE_SIZE)
            keys.verify_mldsa87(pk, msg, sig, "pqcard-ota-manifest-v1")

            with self.assertRaises(ValueError):
                keys.verify_mldsa87(pk, msg + b"!", sig, "pqcard-ota-manifest-v1")
            with self.assertRaises(ValueError):
                keys.verify_mldsa87(pk, msg, sig, "wrong-context")
