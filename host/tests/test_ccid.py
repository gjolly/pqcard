"""Regression tests for libccid setup without changing the host configuration."""

from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pqcard import agent, bringup, ccid

PLIST = """<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<!-- Keep local driver settings. -->
	<key>ifdVendorID</key>
	<array>
		<string>0x2E8A</string>
		<string>0x1234</string>
	</array>
	<key>ifdProductID</key>
	<array>
		<string>0x5678</string>
		<string>0x10FF</string>
	</array>
	<key>ifdFriendlyName</key>
	<array>
		<string>Existing reader 1</string>
		<string>Existing reader 2</string>
	</array>
</dict>
</plist>
"""


class SetupCcidTests(unittest.TestCase):
    def setUp(self) -> None:
        if sys.platform != "linux":
            self.skipTest("libccid setup targets Linux")
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "libccid_Info.plist"
        self.path.write_bytes(PLIST.encode("utf-8"))
        self.path.chmod(0o640)
        self.bundle_link = self.path.with_name("Info.plist")
        self.bundle_link.symlink_to(self.path)
        paths = mock.patch.object(ccid, "PLIST_PATHS", (self.bundle_link,))
        self.addCleanup(paths.stop)
        paths.start()

    def run_setup(self, *args: str) -> tuple[int, str, str]:
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = bringup.main(["setup-ccid", *args])
        return code, output.getvalue(), errors.getvalue()

    def test_preview_apply_and_repeat(self) -> None:
        code, diff, errors = self.run_setup("--diff")
        self.assertEqual((code, errors), (0, ""))
        self.assertIn("+\t\t<string>0x2E8A</string>", diff)
        self.assertIn("+\t\t<string>0x10FF</string>", diff)
        self.assertIn("+\t\t<string>Pol Henarejos Pico OpenPGP</string>", diff)
        self.assertEqual(self.path.read_bytes(), PLIST.encode("utf-8"))
        self.assertIsNone(next(self.path.parent.glob("*.bak.*"), None))

        code, expected, errors = self.run_setup("--print")
        self.assertEqual((code, errors), (0, ""))
        self.assertIn("<!-- Keep local driver settings. -->", expected)

        code, output, errors = self.run_setup()
        self.assertEqual((code, errors), (0, ""))
        (backup,) = self.path.parent.glob("*.bak.*")
        self.assertIn(str(backup), output)
        self.assertIn("sudo systemctl restart pcscd", output)
        self.assertEqual(backup.read_bytes(), PLIST.encode("utf-8"))
        self.assertEqual(self.path.read_bytes(), expected.encode("utf-8"))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)
        self.assertTrue(self.bundle_link.is_symlink())

        code, output, errors = self.run_setup()
        self.assertEqual((code, errors), (0, ""))
        self.assertIn("already registered", output)
        (only_backup,) = self.path.parent.glob("*.bak.*")
        self.assertEqual(only_backup, backup)
        self.assertEqual(self.run_setup("--print"), (0, expected, ""))

    def test_invalid_arrays_leave_the_original_in_place(self) -> None:
        invalid = PLIST.replace("<string>0x10FF</string>", "")
        self.path.write_bytes(invalid.encode("utf-8"))

        code, output, errors = self.run_setup()
        self.assertEqual((code, output), (1, ""))
        self.assertIn("equal lengths", errors)
        self.assertEqual(self.path.read_bytes(), invalid.encode("utf-8"))
        self.assertIsNone(next(self.path.parent.glob("*.bak.*"), None))

    def test_failed_replace_leaves_the_original_and_a_backup(self) -> None:
        with mock.patch.object(Path, "replace", side_effect=OSError("rename failed")):
            code, output, errors = self.run_setup()

        self.assertEqual((code, output), (1, ""))
        self.assertIn("rename failed", errors)
        self.assertEqual(self.path.read_bytes(), PLIST.encode("utf-8"))
        (backup,) = self.path.parent.glob("*.bak.*")
        self.assertEqual(backup.read_bytes(), self.path.read_bytes())
        self.assertIsNone(next(self.path.parent.glob("*.tmp.*"), None))

    def test_agent_lists_ccid_hint_only_for_attached_unregistered_device(self) -> None:
        usb_root = self.path.parent / "usb"
        device = usb_root / "1-1"
        device.mkdir(parents=True)
        (device / "idVendor").write_text("2e8a\n", encoding="ascii")
        (device / "idProduct").write_text("10ff\n", encoding="ascii")

        output = io.StringIO()
        no_readers: list[str] = []
        with (
            mock.patch.object(ccid, "USB_DEVICES", usb_root),
            mock.patch.object(agent, "reader_names", return_value=no_readers),
            contextlib.redirect_stderr(output),
        ):
            self.assertEqual(agent.main(["--list-readers"]), 1)
            self.assertIn("pqcard setup-ccid --diff", output.getvalue())

            self.assertEqual(self.run_setup()[0], 0)
            output.seek(0)
            output.truncate()
            self.assertEqual(agent.main(["--list-readers"]), 1)
            self.assertEqual(output.getvalue(), "no PC/SC readers found\n")
