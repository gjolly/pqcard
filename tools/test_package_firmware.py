"""Unit tests for ``tools/package_firmware.py``."""

from __future__ import annotations

import hashlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import package_firmware as pkg  # noqa: E402


def _make_fake_app(version: str) -> bytes:
    """Construct a minimal ESP-IDF app binary with a valid ``esp_app_desc_t``."""
    header = bytearray(0x100)
    header[0] = 0xE9  # ESP image magic
    struct.pack_into("<I", header, 0x20, pkg.ESP_APP_DESC_MAGIC)
    ver_bytes = version.encode("ascii")
    header[0x30 : 0x30 + len(ver_bytes)] = ver_bytes
    return bytes(header) + b"\x22" * 8192


def _populate_build_dir(build_dir: Path, version: str = "0.4.0") -> None:
    (build_dir / "bootloader").mkdir(parents=True, exist_ok=True)
    (build_dir / "partition_table").mkdir(parents=True, exist_ok=True)
    (build_dir / "bootloader" / "bootloader.bin").write_bytes(b"\xe9" + b"\x11" * 4095)
    (build_dir / "partition_table" / "partition-table.bin").write_bytes(
        b"\xaa\x50" * 160
    )
    (build_dir / "ota_data_initial.bin").write_bytes(b"\xff" * 0x2000)
    (build_dir / "pico_openpgp.bin").write_bytes(_make_fake_app(version))
    (build_dir / "flash_args").write_text(
        "--flash_mode dio --flash_freq 80m --flash_size 4MB\n"
        "0x1000 bootloader/bootloader.bin\n"
        "0x20000 pico_openpgp.bin\n"
        "0x10000 partition_table/partition-table.bin\n"
        "0x18000 ota_data_initial.bin\n",
        encoding="utf-8",
    )


class PackageFirmwareTests(unittest.TestCase):
    def test_package_produces_expected_archive_layout_and_checksums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_dir = root / "build"
            out_a = root / "out-a"
            out_b = root / "out-b"
            _populate_build_dir(build_dir, version="0.4.0")

            zip_a, sums_a, sha_a, app_ver = pkg.package_firmware(
                tag="v0.4.0", build_dir=build_dir, out_dir=out_a
            )
            zip_b, _sums_b, sha_b, _ = pkg.package_firmware(
                tag="v0.4.0", build_dir=build_dir, out_dir=out_b
            )

            self.assertEqual(app_ver, "0.4.0")
            self.assertEqual(zip_a.name, "pqcard-firmware-v0.4.0.zip")
            self.assertEqual(sha_a, sha_b)
            self.assertEqual(zip_a.read_bytes(), zip_b.read_bytes())

            computed = hashlib.sha256(zip_a.read_bytes()).hexdigest()
            self.assertEqual(sha_a, computed)
            self.assertEqual(
                sums_a.read_text(encoding="utf-8"),
                f"{computed}  pqcard-firmware-v0.4.0.zip\n",
            )

            with zipfile.ZipFile(zip_a) as archive:
                self.assertEqual(tuple(archive.namelist()), pkg.ARCHIVE_FILES)
                self.assertEqual(
                    archive.read("ota_data_initial.bin"),
                    (build_dir / "ota_data_initial.bin").read_bytes(),
                )

    def test_rejects_missing_otadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_dir = root / "build"
            _populate_build_dir(build_dir, version="0.4.0")
            (build_dir / "ota_data_initial.bin").unlink()

            with self.assertRaises(pkg.PackageError):
                pkg.package_firmware(
                    tag="v0.4.0", build_dir=build_dir, out_dir=root / "out"
                )

    def test_rejects_version_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_dir = root / "build"
            _populate_build_dir(build_dir, version="nightly-main-dirty")

            with self.assertRaises(pkg.PackageError):
                pkg.package_firmware(
                    tag="v0.4.0", build_dir=build_dir, out_dir=root / "out"
                )

    def test_rejects_unexpected_flash_args_offset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_dir = root / "build"
            _populate_build_dir(build_dir, version="0.4.0")
            # Legacy pre-OTA offset 0x8000 must fail validation.
            (build_dir / "flash_args").write_text(
                "--flash_mode dio --flash_freq 80m --flash_size 4MB\n"
                "0x1000 bootloader/bootloader.bin\n"
                "0x20000 pico_openpgp.bin\n"
                "0x8000 partition_table/partition-table.bin\n",
                encoding="utf-8",
            )

            with self.assertRaises(pkg.PackageError):
                pkg.package_firmware(
                    tag="v0.4.0", build_dir=build_dir, out_dir=root / "out"
                )

    def test_rejects_invalid_tags(self) -> None:
        for bad_tag in ("0.4.0", "v", "v../evil", "v0.4.0/foo", "v" + "1" * 32):
            with self.assertRaises(pkg.PackageError):
                pkg.validate_tag(bad_tag)

    def test_package_lockdown_flavor_includes_sdkconfig_and_merges_sums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            soft_dir = root / "build-soft"
            lock_dir = root / "build-lockdown"
            out_dir = root / "dist"
            _populate_build_dir(soft_dir, version="0.5.0")
            _populate_build_dir(lock_dir, version="0.5.0")
            (lock_dir / "sdkconfig").write_text(
                "CONFIG_SECURE_BOOT=y\n"
                "CONFIG_SECURE_BOOT_V2_ENABLED=y\n"
                "# CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES is not set\n"
                "CONFIG_SECURE_FLASH_ENC_ENABLED=y\n"
                "CONFIG_SECURE_FLASH_ENCRYPTION_AES256=y\n"
                "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y\n",
                encoding="utf-8",
            )

            soft_zip, _, soft_sha, _ = pkg.package_firmware(
                tag="v0.5.0", build_dir=soft_dir, out_dir=out_dir, flavor="soft"
            )
            lock_zip, sums_path, lock_sha, app_ver = pkg.package_firmware(
                tag="v0.5.0", build_dir=lock_dir, out_dir=out_dir, flavor="lockdown"
            )

            self.assertEqual(app_ver, "0.5.0")
            self.assertEqual(soft_zip.name, "pqcard-firmware-v0.5.0.zip")
            self.assertEqual(lock_zip.name, "pqcard-firmware-lockdown-v0.5.0.zip")
            with zipfile.ZipFile(lock_zip) as archive:
                self.assertEqual(tuple(archive.namelist()), pkg.LOCKDOWN_ARCHIVE_FILES)
                self.assertIn(
                    "CONFIG_SECURE_BOOT_V2_ENABLED=y",
                    archive.read("sdkconfig").decode("utf-8"),
                )
            self.assertEqual(
                sums_path.read_text(encoding="utf-8"),
                f"{lock_sha}  pqcard-firmware-lockdown-v0.5.0.zip\n"
                f"{soft_sha}  pqcard-firmware-v0.5.0.zip\n",
            )

    def test_lockdown_rejects_missing_or_invalid_sdkconfig(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_dir = root / "build-lockdown"
            _populate_build_dir(lock_dir, version="0.5.0")

            with self.assertRaises(pkg.PackageError):
                pkg.package_firmware(
                    tag="v0.5.0",
                    build_dir=lock_dir,
                    out_dir=root / "dist",
                    flavor="lockdown",
                )

            (lock_dir / "sdkconfig").write_text(
                "CONFIG_SECURE_BOOT=y\n", encoding="utf-8"
            )
            with self.assertRaises(pkg.PackageError):
                pkg.package_firmware(
                    tag="v0.5.0",
                    build_dir=lock_dir,
                    out_dir=root / "dist",
                    flavor="lockdown",
                )


if __name__ == "__main__":
    unittest.main()
