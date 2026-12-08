"""Host unit tests for ``pqcard lockdown`` (EFU-02) without hardware."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import TYPE_CHECKING

from pqcard import bringup, keys, lockdown

from .support import TypedTestCase

if TYPE_CHECKING:
    from collections.abc import Sequence


def _make_espefuse_json(
    *,
    mac: str = "aa:bb:cc:dd:ee:01",
    crypt_cnt: int = 0,
    sb_en: bool = False,
    sdm_en: bool = False,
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


class _FakeRunner:
    """Mock subprocess runner recording espefuse/esptool invocations."""

    def __init__(
        self,
        pre_summary: dict[str, object],
        post_summary: dict[str, object] | None = None,
    ) -> None:
        self.pre_summary = pre_summary
        self.post_summary = post_summary
        self.calls: list[list[str]] = []
        self.burned_keys: dict[str, tuple[bytes, str]] = {}
        self.burned = False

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
            return subprocess.CompletedProcess(
                argv, 0, stdout="Successful.\n", stderr=""
            )
        if argv[0] == "esptool":
            return subprocess.CompletedProcess(argv, 0, stdout="OK\n", stderr="")
        raise AssertionError(f"unexpected command: {argv}")


def _noop_wait(port: str) -> None:
    del port


def _fake_ccid_status() -> bringup.StatusInfo:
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
            0x03,
            3,
            8,
            0x07,
            2,
            0x07,
            3,
            0x07,
            0,
            0,
            0,
            0,
        ]
    )
    return bringup.parse_status(raw)


def _create_fake_build_dir(base: Path) -> Path:
    build_dir = base / "build-lockdown"
    (build_dir / "bootloader").mkdir(parents=True)
    (build_dir / "partition_table").mkdir(parents=True)
    (build_dir / "bootloader/bootloader.bin").write_bytes(b"\xe9" * 16)
    (build_dir / "partition_table/partition-table.bin").write_bytes(b"\xaa" * 16)
    (build_dir / "ota_data_initial.bin").write_bytes(b"\xff" * 16)
    (build_dir / "pico_openpgp.bin").write_bytes(b"\xe9" * 32)
    (build_dir / "flash_args").write_text(
        "--flash_mode dio --flash_size 4MB --flash_freq 80m\n"
        "0x1000 bootloader/bootloader.bin\n"
        "0x10000 partition_table/partition-table.bin\n"
        "0x18000 ota_data_initial.bin\n"
        "0x20000 pico_openpgp.bin\n",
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
            self.assertIn("0x200000", plan_text)

    def test_confirm_requires_serial_and_typed_phrase(self) -> None:
        mac = "aa:bb:cc:dd:ee:02"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)
            runner = _FakeRunner(_make_espefuse_json(mac=mac))

            with self.assertRaises(ValueError):
                lockdown.execute_lockdown(
                    keys_path=bundle.directory,
                    port="/dev/ttyACM0",
                    confirm=True,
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
                    serial=mac,
                    confirm_phrase="WRONG PHRASE",
                    runner=runner,
                    wait_port_fn=_noop_wait,
                )
            self.assertFalse(runner.burned)

    def test_refuses_odd_crypt_cnt_and_unexpected_block_state(self) -> None:
        mac = "aa:bb:cc:dd:ee:03"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)

            # Odd CRYPT_CNT (FE enabled)
            runner_fe = _FakeRunner(_make_espefuse_json(mac=mac, crypt_cnt=1))
            with self.assertRaises(ValueError):
                lockdown.execute_lockdown(
                    keys_path=bundle.directory,
                    port="/dev/ttyACM0",
                    confirm=False,
                    runner=runner_fe,
                    wait_port_fn=_noop_wait,
                )

            # Pre-burned BLOCK_KEY3 with unexpected purpose
            runner_hmac = _FakeRunner(
                _make_espefuse_json(
                    mac=mac,
                    block_overrides={
                        3: {
                            "purpose": "HMAC_UP",
                            "readable": False,
                            "writeable": False,
                            "purpose_writeable": False,
                        }
                    },
                )
            )
            with self.assertRaises(ValueError):
                lockdown.execute_lockdown(
                    keys_path=bundle.directory,
                    port="/dev/ttyACM0",
                    confirm=False,
                    runner=runner_hmac,
                    wait_port_fn=_noop_wait,
                )

            # Pre-enabled SECURE_BOOT_EN
            runner_sb = _FakeRunner(_make_espefuse_json(mac=mac, sb_en=True))
            with self.assertRaises(ValueError):
                lockdown.execute_lockdown(
                    keys_path=bundle.directory,
                    port="/dev/ttyACM0",
                    confirm=False,
                    runner=runner_sb,
                    wait_port_fn=_noop_wait,
                )

    def test_confirm_command_ordering_and_tar_age_bundle(self) -> None:
        mac = "aa:bb:cc:dd:ee:04"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)
            fe_bytes = bundle.flash_encryption_key.read_bytes()

            # Pack into an age-encrypted .tar.age archive
            identity = root / "age.key"
            keygen = subprocess.run(
                ["age-keygen", "-o", str(identity)],
                check=True,
                capture_output=True,
                text=True,
            )
            recipient = ""
            for line in (keygen.stderr + "\n" + keygen.stdout).splitlines():
                if "public key:" in line.lower():
                    recipient = line.split(":", 1)[1].strip()
            assert recipient.startswith("age1")
            archive = root / "bundle.tar.age"
            keys.pack_key_bundle(bundle.directory, archive, recipient=recipient)

            build_dir = _create_fake_build_dir(root)
            post_json = _make_espefuse_json(
                mac=mac,
                crypt_cnt=0,
                block_overrides={
                    1: {
                        "purpose": "XTS_AES_256_KEY_1",
                        "readable": False,
                        "writeable": False,
                        "purpose_writeable": False,
                    },
                    2: {
                        "purpose": "XTS_AES_256_KEY_2",
                        "readable": False,
                        "writeable": False,
                        "purpose_writeable": False,
                    },
                    3: {
                        "purpose": "HMAC_UP",
                        "readable": False,
                        "writeable": False,
                        "purpose_writeable": False,
                    },
                },
            )
            runner = _FakeRunner(_make_espefuse_json(mac=mac), post_summary=post_json)

            result = lockdown.execute_lockdown(
                keys_path=archive,
                identity=identity,
                port="/dev/ttyACM0",
                confirm=True,
                serial=mac.upper(),
                confirm_phrase=f"LOCKDOWN {mac}",
                build_dir=build_dir,
                runner=runner,
                wait_port_fn=_noop_wait,
                ccid_status_fn=_fake_ccid_status,
            )

            # Verify exact command ordering:
            # 0: espefuse summary (pre)
            # 1: espefuse burn-key (HMAC + FE1 + FE2 in single batch)
            # 2: espefuse summary (post)
            # 3: esptool erase-region 0x200000 0x100000
            # 4: esptool write-flash ...
            self.assertEqual(len(runner.calls), 5)
            self.assertEqual(runner.calls[0][0], "espefuse")
            self.assertIn("summary", runner.calls[0])
            self.assertEqual(runner.calls[1][0], "espefuse")
            self.assertIn("burn-key", runner.calls[1])
            self.assertEqual(runner.calls[2][0], "espefuse")
            self.assertIn("summary", runner.calls[2])
            self.assertEqual(runner.calls[3][0], "esptool")
            self.assertIn("erase-region", runner.calls[3])
            self.assertIn("0x200000", runner.calls[3])
            self.assertIn("0x100000", runner.calls[3])
            self.assertEqual(runner.calls[4][0], "esptool")
            self.assertIn("write-flash", runner.calls[4])

            # Verify burned key material and purposes
            self.assertEqual(runner.burned_keys["BLOCK_KEY3"][1], "HMAC_UP")
            self.assertEqual(len(runner.burned_keys["BLOCK_KEY3"][0]), 32)
            self.assertEqual(
                runner.burned_keys["BLOCK_KEY1"], (fe_bytes[:32], "XTS_AES_256_KEY_1")
            )
            self.assertEqual(
                runner.burned_keys["BLOCK_KEY2"], (fe_bytes[32:64], "XTS_AES_256_KEY_2")
            )
            assert result.post_summary is not None
            self.assertEqual(result.post_summary.crypt_cnt, 0)
            assert result.ccid_status is not None
            assert result.ccid_status.security is not None
            self.assertEqual(result.ccid_status.security.hmac.purpose_name, "HMAC_UP")

    def test_stage_2a_on_phase1_locked_board(self) -> None:
        mac = "aa:bb:cc:dd:ee:02"
        phase1_blocks: dict[int, dict[str, object]] = {
            1: {
                "purpose": "XTS_AES_256_KEY_1",
                "readable": False,
                "writeable": False,
                "purpose_writeable": False,
            },
            2: {
                "purpose": "XTS_AES_256_KEY_2",
                "readable": False,
                "writeable": False,
                "purpose_writeable": False,
            },
            3: {
                "purpose": "HMAC_UP",
                "readable": False,
                "writeable": False,
                "purpose_writeable": False,
            },
        }
        stage2a_blocks = dict(phase1_blocks)
        stage2a_blocks[0] = {
            "purpose": "SECURE_BOOT_DIGEST0",
            "readable": True,
            "writeable": False,
            "purpose_writeable": False,
            "raw_value": "0x" + "ab" * 32,
        }
        pre_json = _make_espefuse_json(mac=mac, block_overrides=phase1_blocks)
        post_json = _make_espefuse_json(
            mac=mac,
            sb_revoke=(False, True, True),
            block_overrides=stage2a_blocks,
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)
            build_dir = _create_fake_build_dir(root)
            (build_dir / "sdkconfig").write_text(
                "CONFIG_SECURE_BOOT=y\nCONFIG_SECURE_BOOT_V2_ENABLED=y\n",
                encoding="utf-8",
            )
            runner = _FakeRunner(pre_json, post_summary=post_json)

            result = lockdown.execute_lockdown(
                keys_path=bundle.directory,
                port="/dev/ttyACM0",
                stage="2a",
                confirm=True,
                serial=mac,
                confirm_phrase=f"LOCKDOWN-2A {mac}",
                build_dir=build_dir,
                runner=runner,
                wait_port_fn=_noop_wait,
                ccid_status_fn=_fake_ccid_status,
            )

            self.assertFalse(result.plan.burn_phase1_keys)
            self.assertFalse(result.plan.erase_part0)
            self.assertTrue(result.plan.burn_secure_boot_digest)
            self.assertTrue(result.plan.revoke_unused_sb_digests)
            # 0: pre summary, 1: burn-key-digest + revoke1/2, 2: post summary, 3: write-flash
            self.assertEqual(len(runner.calls), 4)
            self.assertIn("burn-key-digest", runner.calls[1])
            self.assertIn("BLOCK_KEY0", runner.calls[1])
            self.assertIn("SECURE_BOOT_DIGEST0", runner.calls[1])
            self.assertIn("SECURE_BOOT_KEY_REVOKE1", runner.calls[1])
            self.assertIn("SECURE_BOOT_KEY_REVOKE2", runner.calls[1])
            self.assertNotIn("SECURE_BOOT_EN", runner.calls[1])
            # No part0 erase on already-Phase-1-locked board
            self.assertFalse(any("erase-region" in c for c in runner.calls))
            self.assertIn("write-flash", runner.calls[3])

    def test_stage_2a_on_virgin_board_burns_phase1_and_2a(self) -> None:
        mac = "aa:bb:cc:dd:ee:03"
        post_json = _make_espefuse_json(
            mac=mac,
            sb_revoke=(False, True, True),
            block_overrides={
                0: {
                    "purpose": "SECURE_BOOT_DIGEST0",
                    "readable": True,
                    "writeable": False,
                    "purpose_writeable": False,
                    "raw_value": "0x" + "cd" * 32,
                },
                1: {
                    "purpose": "XTS_AES_256_KEY_1",
                    "readable": False,
                    "writeable": False,
                    "purpose_writeable": False,
                },
                2: {
                    "purpose": "XTS_AES_256_KEY_2",
                    "readable": False,
                    "writeable": False,
                    "purpose_writeable": False,
                },
                3: {
                    "purpose": "HMAC_UP",
                    "readable": False,
                    "writeable": False,
                    "purpose_writeable": False,
                },
            },
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)
            build_dir = _create_fake_build_dir(root)
            runner = _FakeRunner(_make_espefuse_json(mac=mac), post_summary=post_json)

            result = lockdown.execute_lockdown(
                keys_path=bundle.directory,
                port="/dev/ttyACM0",
                stage="2a",
                confirm=True,
                serial=mac,
                confirm_phrase=f"LOCKDOWN-2A {mac}",
                build_dir=build_dir,
                runner=runner,
                wait_port_fn=_noop_wait,
                ccid_status_fn=_fake_ccid_status,
            )

            self.assertTrue(result.plan.burn_phase1_keys)
            self.assertTrue(result.plan.erase_part0)
            # 0: pre summary, 1: burn-key (P1), 2: burn-key-digest+revoke (2a),
            # 3: post summary, 4: erase-region part0, 5: write-flash
            self.assertEqual(len(runner.calls), 6)
            self.assertIn("burn-key", runner.calls[1])
            self.assertIn("burn-key-digest", runner.calls[2])
            self.assertIn("erase-region", runner.calls[4])
            self.assertIn("write-flash", runner.calls[5])

    def test_stage_2b_burns_single_atomic_batch_and_never_dis_download_mode(
        self,
    ) -> None:
        mac = "aa:bb:cc:dd:ee:04"
        pre_json = _make_espefuse_json(
            mac=mac,
            sb_revoke=(False, True, True),
            block_overrides={
                0: {
                    "purpose": "SECURE_BOOT_DIGEST0",
                    "readable": True,
                    "writeable": False,
                    "purpose_writeable": False,
                    "raw_value": "0x" + "ef" * 32,
                },
                1: {
                    "purpose": "XTS_AES_256_KEY_1",
                    "readable": False,
                    "writeable": False,
                    "purpose_writeable": False,
                },
                2: {
                    "purpose": "XTS_AES_256_KEY_2",
                    "readable": False,
                    "writeable": False,
                    "purpose_writeable": False,
                },
                3: {
                    "purpose": "HMAC_UP",
                    "readable": False,
                    "writeable": False,
                    "purpose_writeable": False,
                },
            },
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)
            runner = _FakeRunner(pre_json)

            result = lockdown.execute_lockdown(
                keys_path=bundle.directory,
                port="/dev/ttyACM0",
                stage="2b",
                confirm=True,
                serial=mac,
                confirm_phrase=f"LOCKDOWN-2B {mac}",
                runner=runner,
                wait_port_fn=_noop_wait,
                ccid_status_fn=_fake_ccid_status,
            )

            # 0: pre summary, 1: single atomic burn-efuse + write-protect-efuse RD_DIS
            self.assertEqual(len(runner.calls), 2)
            burn_cmd = runner.calls[1]
            for field in (
                "DIS_BOOT_REMAP",
                "DIS_LEGACY_SPI_BOOT",
                "HARD_DIS_JTAG",
                "SOFT_DIS_JTAG",
                "ENABLE_SECURITY_DOWNLOAD",
                "SECURE_BOOT_EN",
                "write-protect-efuse",
                "RD_DIS",
            ):
                self.assertIn(field, burn_cmd)
            self.assertNotIn("DIS_DOWNLOAD_MODE", burn_cmd)
            self.assertNotIn("SPI_BOOT_CRYPT_CNT", burn_cmd)
            self.assertIsNone(result.post_summary)
            self.assertIsNotNone(result.ccid_status)

    def test_stage_2b_refuses_when_stage_2a_not_completed(self) -> None:
        mac = "aa:bb:cc:dd:ee:05"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "keys", serial=mac)
            runner = _FakeRunner(_make_espefuse_json(mac=mac))
            with self.assertRaisesRegex(ValueError, "run Stage 2a first"):
                lockdown.execute_lockdown(
                    keys_path=bundle.directory,
                    port="/dev/ttyACM0",
                    stage="2b",
                    confirm=False,
                    runner=runner,
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
