"""Host unit tests for unified all-or-nothing ``pqcard lockdown`` (FE-04) without hardware."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING

from pqcard import bringup, export, keys, lockdown, update

from .support import TypedTestCase

if TYPE_CHECKING:
    from collections.abc import Sequence


def _make_espefuse_json(
    *,
    mac: str = "aa:bb:cc:dd:ee:01",
    crypt_cnt: int = 0,
    sb_en: bool = False,
    sdm_en: bool = False,
    download_mode_writeable: bool = True,
    sb_revoke: tuple[bool, bool, bool] = (False, False, False),
    block_overrides: dict[int, dict[str, object]] | None = None,
) -> dict[str, object]:
    overrides = block_overrides or {}
    raw_mac = "0x" + mac.replace(":", "")
    data: dict[str, object] = {
        "MAC": {
            "value": f"{mac} (OK)",
            "raw_value": raw_mac,
            "readable": True,
            "writeable": True,
        },
        "SPI_BOOT_CRYPT_CNT": {
            "value": "Disable" if crypt_cnt % 2 == 0 else "Enable",
            "raw_value": hex(crypt_cnt),
            "readable": True,
            "writeable": True,
        },
        "SECURE_BOOT_EN": {"value": sb_en, "raw_value": "0x1" if sb_en else "0x0"},
        "ENABLE_SECURITY_DOWNLOAD": {
            "value": sdm_en,
            "raw_value": "0x1" if sdm_en else "0x0",
        },
        "DIS_DOWNLOAD_MODE": {"raw_value": "0x0", "writeable": download_mode_writeable},
        "HARD_DIS_JTAG": {"value": False, "raw_value": "0x0"},
        "SOFT_DIS_JTAG": {"value": False, "raw_value": "0x0"},
        "SECURE_BOOT_KEY_REVOKE0": {
            "value": sb_revoke[0],
            "raw_value": "0x1" if sb_revoke[0] else "0x0",
        },
        "SECURE_BOOT_KEY_REVOKE1": {
            "value": sb_revoke[1],
            "raw_value": "0x1" if sb_revoke[1] else "0x0",
        },
        "SECURE_BOOT_KEY_REVOKE2": {
            "value": sb_revoke[2],
            "raw_value": "0x1" if sb_revoke[2] else "0x0",
        },
    }
    for idx in range(6):
        ov = overrides.get(idx, {})
        purpose = str(ov.get("purpose", "USER"))
        readable = bool(ov.get("readable", True))
        writeable = bool(ov.get("writeable", True))
        purpose_writeable = bool(ov.get("purpose_writeable", True))
        raw_val = str(ov.get("raw_value", "0x" + "00" * 32))
        data[f"KEY_PURPOSE_{idx}"] = {
            "value": purpose,
            "raw_value": "0x0",
            "readable": True,
            "writeable": purpose_writeable,
        }
        data[f"BLOCK_KEY{idx}"] = {
            "value": "00 " * 32 if raw_val == "0x" + "00" * 32 else "?? " * 32,
            "raw_value": raw_val,
            "readable": readable,
            "writeable": writeable,
        }
    return data


def _phase1_locked_overrides() -> dict[int, dict[str, object]]:
    return {
        1: {
            "purpose": "XTS_AES_256_KEY_1",
            "readable": False,
            "writeable": False,
            "purpose_writeable": False,
            "raw_value": "0x" + "00" * 32,
        },
        2: {
            "purpose": "XTS_AES_256_KEY_2",
            "readable": False,
            "writeable": False,
            "purpose_writeable": False,
            "raw_value": "0x" + "00" * 32,
        },
        3: {
            "purpose": "HMAC_UP",
            "readable": False,
            "writeable": False,
            "purpose_writeable": False,
            "raw_value": "0x" + "00" * 32,
        },
    }


def _post_digest_summary(mac: str) -> dict[str, object]:
    overrides = _phase1_locked_overrides()
    overrides[0] = {
        "purpose": "SECURE_BOOT_DIGEST0",
        "readable": True,
        "writeable": False,
        "purpose_writeable": False,
        "raw_value": "0x" + "ab" * 32,
    }
    return _make_espefuse_json(
        mac=mac,
        crypt_cnt=0,
        sb_en=False,
        sdm_en=False,
        sb_revoke=(False, True, True),
        block_overrides=overrides,
    )


class _FakeRunner:
    """Mock subprocess runner recording espefuse/esptool invocations and flashed bytes."""

    def __init__(
        self,
        pre_summary: dict[str, object],
        post_summary: dict[str, object] | None = None,
    ) -> None:
        self.pre_summary = pre_summary
        self.post_summary = post_summary
        self.calls: list[list[str]] = []
        self.burned_keys: dict[str, tuple[bytes, str]] = {}
        self.flashed_bytes: dict[int, bytes] = {}
        self.burned = False
        self.lose_rom_during_activation = False

    def __call__(self, cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
        argv = list(cmd)
        self.calls.append(argv)
        if argv[0] == "espefuse" and "summary" in argv:
            file_idx = argv.index("--file") + 1
            out_path = Path(argv[file_idx])
            payload = (
                self.post_summary
                if self.burned and self.post_summary is not None
                else self.pre_summary
            )
            out_path.write_text(json.dumps(payload), encoding="utf-8")
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
        if argv[0] == "espefuse" and "burn-key" in argv:
            idx = argv.index("burn-key") + 1
            while idx + 2 < len(argv):
                blk, key_file, purpose = argv[idx], argv[idx + 1], argv[idx + 2]
                self.burned_keys[blk] = (Path(key_file).read_bytes(), purpose)
                idx += 3
            self.burned = True
            return subprocess.CompletedProcess(
                argv, 0, stdout="Successful.\n", stderr=""
            )
        if argv[0] == "espefuse" and (
            "burn-key-digest" in argv or "burn-efuse" in argv
        ):
            self.burned = True
            if self.lose_rom_during_activation and "DIS_DOWNLOAD_MODE" in argv:
                error = subprocess.CalledProcessError(
                    1,
                    argv,
                    output="DIS_DOWNLOAD_MODE -> 1\nBurn postponed eFuses from BLOCK0.\n",
                    stderr="in reconnect_chip\nTimeoutError: Connection timed out\n",
                )
                raise ValueError("espefuse failed during readback") from error
            return subprocess.CompletedProcess(
                argv, 0, stdout="Successful.\n", stderr=""
            )
        if argv[0] == "esptool":
            if "write-flash" in argv:
                idx = argv.index("write-flash") + 1
                while idx < len(argv):
                    tok = argv[idx]
                    if tok.startswith("--"):
                        idx += 2
                    elif tok.startswith("0x") and idx + 1 < len(argv):
                        self.flashed_bytes[int(tok, 16)] = Path(
                            argv[idx + 1]
                        ).read_bytes()
                        idx += 2
                    else:
                        idx += 1
            return subprocess.CompletedProcess(argv, 0, stdout="OK\n", stderr="")
        raise AssertionError(f"unexpected command: {argv}")


def _noop_wait(port: str) -> None:
    del port


def _fake_locked_ccid_status(
    *, crypt_cnt: int = 7, sec_flags: int = 0x3D
) -> bringup.StatusInfo:
    raw = bytes(
        [
            1,
            8,
            3,
            3,
            3,
            44,
            65,
            87,
            bringup.PQC_STATUS_SECURITY_VERSION,
            bringup.PQC_STATUS_SECURITY_PAYLOAD_LEN,
            0x03,  # lockdown + hmac build
            3,  # hmac block 3
            8,  # HMAC_UP
            0x07,  # rd+wr+purpose
            2,  # XTS_AES_256_KEY_1
            0x07,
            3,  # XTS_AES_256_KEY_2
            0x07,
            crypt_cnt,  # SPI_BOOT_CRYPT_CNT=7
            0x61,  # digest0 present (0x01), revoke1 (0x20), revoke2 (0x40)
            sec_flags,
            0,
        ]
    )
    return bringup.parse_status(raw)


def _create_fake_build_dir(base: Path, *, with_lockdown_sdkconfig: bool = True) -> Path:
    build_dir = base / "build-lockdown"
    (build_dir / "bootloader").mkdir(parents=True)
    (build_dir / "partition_table").mkdir(parents=True)
    (build_dir / "bootloader/bootloader.bin").write_bytes(b"\xe9" + b"\x11" * 4095)
    (build_dir / "partition_table/partition-table.bin").write_bytes(b"\xaa\x50" * 160)
    (build_dir / "ota_data_initial.bin").write_bytes(b"\xff" * 0x2000)
    app = bytearray(b"\xe9" + b"\x22" * 8191)
    descriptor = b"PQCARD DIS_DOWNLOAD_MODE status\0"
    app[288 : 288 + len(descriptor)] = descriptor
    (build_dir / "pico_openpgp.bin").write_bytes(app)
    (build_dir / "flash_args").write_text(
        "--flash_mode dio --flash_size 4MB --flash_freq 80m\n"
        "0x1000 bootloader/bootloader.bin\n"
        "0x10000 partition_table/partition-table.bin\n"
        "0x18000 ota_data_initial.bin\n"
        "0x20000 pico_openpgp.bin\n",
        encoding="utf-8",
    )
    if with_lockdown_sdkconfig:
        (build_dir / "sdkconfig").write_text(
            "CONFIG_SECURE_BOOT=y\n"
            "CONFIG_SECURE_BOOT_V2_ENABLED=y\n"
            "# CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES is not set\n"
            "CONFIG_SECURE_FLASH_ENC_ENABLED=y\n"
            "CONFIG_SECURE_FLASH_ENCRYPTION_AES256=y\n"
            "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y\n",
            encoding="utf-8",
        )
    return build_dir


class LockdownTests(TypedTestCase):
    def test_plan_is_strictly_read_only(self) -> None:
        mac = "aa:bb:cc:dd:ee:01"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)
            build_dir = _create_fake_build_dir(root)
            runner = _FakeRunner(_make_espefuse_json(mac=mac))

            result = lockdown.execute_lockdown(
                keys_path=bundle.directory,
                port="/dev/ttyACM0",
                confirm=False,
                build_dir=build_dir,
                runner=runner,
                wait_port_fn=_noop_wait,
            )
            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(runner.calls[0][0], "espefuse")
            self.assertIn("summary", runner.calls[0])
            self.assertFalse(runner.burned)
            self.assertIsNone(result.post_summary)
            self.assertIsNone(result.ccid_status)
            plan_text = lockdown.format_lockdown_plan(result.plan)
            self.assertIn("BLOCK_KEY3", plan_text)
            self.assertIn("HMAC_UP", plan_text)
            self.assertIn("XTS_AES_256_KEY_1", plan_text)
            self.assertIn("XTS_AES_256_KEY_2", plan_text)
            self.assertIn("SECURE_BOOT_DIGEST0", plan_text)
            self.assertIn("SPI_BOOT_CRYPT_CNT=7", plan_text)
            self.assertIn("SECURE_BOOT_EN=1", plan_text)
            self.assertIn("0x200000", plan_text)
            self.assertIn("DIS_DOWNLOAD_MODE=1", plan_text)

    def test_confirm_requires_serial_and_typed_phrase(self) -> None:
        mac = "aa:bb:cc:dd:ee:02"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)
            build_dir = _create_fake_build_dir(root)
            runner = _FakeRunner(_make_espefuse_json(mac=mac))

            with self.assertRaises(ValueError):
                lockdown.execute_lockdown(
                    keys_path=bundle.directory,
                    port="/dev/ttyACM0",
                    confirm=True,
                    build_dir=build_dir,
                    serial=None,
                    confirm_phrase=f"LOCKDOWN {mac}",
                    runner=runner,
                    wait_port_fn=_noop_wait,
                )
            self.assertEqual(runner.calls, [])

            with self.assertRaises(ValueError):
                lockdown.execute_lockdown(
                    keys_path=bundle.directory,
                    port="/dev/ttyACM0",
                    confirm=True,
                    build_dir=build_dir,
                    serial="aa:bb:cc:dd:ee:99",
                    confirm_phrase=f"LOCKDOWN {mac}",
                    runner=runner,
                    wait_port_fn=_noop_wait,
                )
            self.assertFalse(runner.burned)

            with self.assertRaises(ValueError):
                lockdown.execute_lockdown(
                    keys_path=bundle.directory,
                    port="/dev/ttyACM0",
                    confirm=True,
                    build_dir=build_dir,
                    serial=mac,
                    confirm_phrase="WRONG PHRASE",
                    runner=runner,
                    wait_port_fn=_noop_wait,
                )
            self.assertFalse(runner.burned)

    def test_virgin_board_unified_lockdown_full_flow(self) -> None:
        mac = "aa:bb:cc:dd:ee:03"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)
            build_dir = _create_fake_build_dir(root)
            runner = _FakeRunner(
                _make_espefuse_json(mac=mac),
                post_summary=_post_digest_summary(mac),
            )
            runner.lose_rom_during_activation = True

            result = lockdown.execute_lockdown(
                keys_path=bundle.directory,
                port="/dev/ttyACM0",
                confirm=True,
                build_dir=build_dir,
                serial=mac,
                confirm_phrase=f"LOCKDOWN {mac}",
                runner=runner,
                wait_port_fn=_noop_wait,
                ccid_status_fn=_fake_locked_ccid_status,
            )
            self.assertTrue(result.plan.burn_phase1_keys)
            self.assertTrue(result.plan.erase_part0)
            self.assertIsNotNone(result.post_summary)
            self.assertIsNotNone(result.ccid_status)

            # Verify burned Phase 1 keys match bundle FE key + 32-byte random HMAC.
            fe_bytes = bundle.flash_encryption_key.read_bytes()
            self.assertEqual(
                runner.burned_keys["BLOCK_KEY1"], (fe_bytes[:32], "XTS_AES_256_KEY_1")
            )
            self.assertEqual(
                runner.burned_keys["BLOCK_KEY2"], (fe_bytes[32:64], "XTS_AES_256_KEY_2")
            )
            hmac_bytes, hmac_purpose = runner.burned_keys["BLOCK_KEY3"]
            self.assertEqual(len(hmac_bytes), 32)
            self.assertEqual(hmac_purpose, "HMAC_UP")

            # Verify command sequence:
            # summary -> burn-key -> burn-key-digest -> summary -> erase-region -> write-flash -> atomic burn-efuse
            cmds = [
                (c[0], [t for t in c[1:] if not t.startswith("/")])
                for c in runner.calls
            ]
            self.assertEqual(cmds[0][0], "espefuse")
            self.assertIn("summary", cmds[0][1])
            self.assertIn("burn-key", cmds[1][1])
            self.assertIn("burn-key-digest", cmds[2][1])
            self.assertIn("SECURE_BOOT_KEY_REVOKE1", cmds[2][1])
            self.assertIn("SECURE_BOOT_KEY_REVOKE2", cmds[2][1])
            self.assertIn("summary", cmds[3][1])
            self.assertEqual(cmds[4][0], "esptool")
            self.assertIn("erase-region", cmds[4][1])
            self.assertIn("0x200000", cmds[4][1])
            self.assertEqual(cmds[5][0], "esptool")
            self.assertIn("write-flash", cmds[5][1])
            self.assertIn("no-reset", cmds[5][1])

            # Verify that ROM download is disabled only in the final batch.
            final_cmd = runner.calls[6]
            self.assertEqual(final_cmd[0], "espefuse")
            for required_fuse in (
                "DIS_BOOT_REMAP",
                "DIS_LEGACY_SPI_BOOT",
                "DIS_DOWNLOAD_ICACHE",
                "DIS_DOWNLOAD_DCACHE",
                "DIS_DOWNLOAD_MANUAL_ENCRYPT",
                "HARD_DIS_JTAG",
                "SOFT_DIS_JTAG",
                "DIS_DOWNLOAD_MODE",
                "SPI_BOOT_CRYPT_CNT",
                "7",
                "SECURE_BOOT_EN",
                "write-protect-efuse",
                "RD_DIS",
            ):
                self.assertIn(required_fuse, final_cmd)
            self.assertEqual(final_cmd[final_cmd.index("DIS_DOWNLOAD_MODE") + 1], "1")
            self.assertNotIn("ENABLE_SECURITY_DOWNLOAD", final_cmd)
            self.assertTrue(
                all("DIS_DOWNLOAD_MODE" not in cmd for cmd in runner.calls[:6])
            )

            # Verify all 4 flashed images are pre-encrypted and decrypt to valid signed/expected images.
            self.assertEqual(
                set(runner.flashed_bytes.keys()),
                {
                    export.BOOTLOADER_OFFSET,
                    export.PARTITION_TABLE_OFFSET,
                    export.OTADATA_OFFSET,
                    export.APP_OTA0_OFFSET,
                },
            )
            bl_enc = root / "flashed-bl.enc.bin"
            bl_dec = root / "flashed-bl.dec.bin"
            bl_enc.write_bytes(runner.flashed_bytes[export.BOOTLOADER_OFFSET])
            update.decrypt_flash_data_xts_aes256(
                bl_enc, bundle.flash_encryption_key, export.BOOTLOADER_OFFSET, bl_dec
            )
            update.verify_rsa_secure_boot_v2(bl_dec, bundle.secure_boot_key)

            app_enc = root / "flashed-app.enc.bin"
            app_dec = root / "flashed-app.dec.bin"
            app_enc.write_bytes(runner.flashed_bytes[export.APP_OTA0_OFFSET])
            update.decrypt_flash_data_xts_aes256(
                app_enc, bundle.flash_encryption_key, export.APP_OTA0_OFFSET, app_dec
            )
            update.verify_rsa_secure_boot_v2(app_dec, bundle.secure_boot_key)

    def test_phase1_locked_board_skips_phase1_burn_but_still_erases_part0(self) -> None:
        mac = "aa:bb:cc:dd:ee:04"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)
            build_dir = _create_fake_build_dir(root)
            pre = _make_espefuse_json(
                mac=mac, block_overrides=_phase1_locked_overrides()
            )
            runner = _FakeRunner(pre, post_summary=_post_digest_summary(mac))

            result = lockdown.execute_lockdown(
                keys_path=bundle.directory,
                port="/dev/ttyACM0",
                confirm=True,
                build_dir=build_dir,
                serial=mac,
                confirm_phrase=f"LOCKDOWN {mac}",
                runner=runner,
                wait_port_fn=_noop_wait,
                ccid_status_fn=_fake_locked_ccid_status,
            )
            self.assertFalse(result.plan.burn_phase1_keys)
            self.assertTrue(result.plan.erase_part0)
            self.assertEqual(runner.burned_keys, {})
            # Must NOT call burn-key, MUST still call erase-region on part0!
            self.assertFalse(any("burn-key" in c for c in runner.calls))
            self.assertTrue(
                any("erase-region" in c and "0x200000" in c for c in runner.calls)
            )
            self.assertTrue(any("SPI_BOOT_CRYPT_CNT" in c for c in runner.calls))

    def test_precondition_rejections(self) -> None:
        mac = "aa:bb:cc:dd:ee:05"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)
            build_dir = _create_fake_build_dir(root)

            bad_cases = [
                _make_espefuse_json(mac=mac, crypt_cnt=1),
                _make_espefuse_json(mac=mac, crypt_cnt=7),
                _make_espefuse_json(mac=mac, sb_en=True),
                _make_espefuse_json(mac=mac, sdm_en=True),
                _make_espefuse_json(mac=mac, sb_revoke=(True, False, False)),
                _make_espefuse_json(
                    mac=mac,
                    block_overrides={
                        0: {
                            "purpose": "SECURE_BOOT_DIGEST0",
                            "readable": True,
                            "writeable": False,
                            "purpose_writeable": False,
                            "raw_value": "0x" + "11" * 32,
                        }
                    },
                ),
                # Partially provisioned Phase 1 (only BLOCK_KEY3 burned)
                _make_espefuse_json(
                    mac=mac,
                    block_overrides={
                        3: {
                            "purpose": "HMAC_UP",
                            "readable": False,
                            "writeable": False,
                            "purpose_writeable": False,
                            "raw_value": "0x" + "00" * 32,
                        }
                    },
                ),
            ]
            bad_cases.append(
                _make_espefuse_json(mac=mac, download_mode_writeable=False)
            )
            for summary_json in bad_cases:
                runner = _FakeRunner(summary_json)
                with self.assertRaises(ValueError):
                    lockdown.execute_lockdown(
                        keys_path=bundle.directory,
                        port="/dev/ttyACM0",
                        confirm=False,
                        build_dir=build_dir,
                        runner=runner,
                        wait_port_fn=_noop_wait,
                    )

    def test_rejects_non_lockdown_sdkconfig(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_dir = _create_fake_build_dir(root, with_lockdown_sdkconfig=False)
            (build_dir / "sdkconfig").write_text(
                "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_V2_ENABLED=y\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                lockdown.resolve_flash_spec(build_dir=build_dir)

    def test_post_ccid_status_verification_rejects_disabled_fe(self) -> None:
        bad_status = _fake_locked_ccid_status(crypt_cnt=0)
        with self.assertRaises(ValueError):
            lockdown.verify_post_lockdown_ccid_status(bad_status)

    def test_rejects_firmware_without_rom_download_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            build_dir = _create_fake_build_dir(Path(tmp))
            (build_dir / "pico_openpgp.bin").write_bytes(b"\xe9" + b"\x22" * 8191)
            with self.assertRaisesRegex(ValueError, "must report DIS_DOWNLOAD_MODE"):
                lockdown.resolve_flash_spec(build_dir=build_dir)

    def test_post_ccid_status_verification_checks_rom_download(self) -> None:
        status = _fake_locked_ccid_status(sec_flags=0x2D)
        self.assertIn("DIS_DOWNLOAD_MODE=0", bringup.format_status(status))
        with self.assertRaisesRegex(ValueError, "expected DIS_DOWNLOAD_MODE=1"):
            lockdown.verify_post_lockdown_ccid_status(status)

        status = _fake_locked_ccid_status()
        self.assertIn("DIS_DOWNLOAD_MODE=1", bringup.format_status(status))
        lockdown.verify_post_lockdown_ccid_status(status)

        legacy = _fake_locked_ccid_status(sec_flags=0x0D)
        self.assertNotIn("DIS_DOWNLOAD_MODE=", bringup.format_status(legacy))
        with self.assertRaisesRegex(ValueError, "expected DIS_DOWNLOAD_MODE=1"):
            lockdown.verify_post_lockdown_ccid_status(legacy)


if __name__ == "__main__":
    unittest.main()
