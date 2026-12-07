"""Unit tests for the pqcard management CLI without PC/SC hardware."""

from __future__ import annotations

import argparse
import base64
import contextlib
import io
import pathlib
import tempfile
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from pqcard import bringup, keyfile
from pqcard import encoding as pqc
from pqcard.transport import CardStatus

from .support import TypedTestCase
from .test_agent import FakeConnection, list_record, public_response
from .test_keyfile import ed25519_import_key, private_key_file

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pqcard.transport import CardConnection


def make_record(
    key: keyfile.ImportKey, comment: bytes = b"laptop", slot: int = 0
) -> bytes:
    return list_record(
        slot,
        key.algorithm.level,
        pqc.CLASSICAL_IDS[key.algorithm.classical],
        1,
        key.algorithm.label,
        comment,
    )


def no_verify(connection: CardConnection, reference: int) -> None:
    del connection, reference


class DescriptorTests(TypedTestCase):
    def test_canonical_label(self) -> None:
        payload = bringup.descriptor("ssh-mldsa44-ed25519", "laptop", button=True)
        self.assertEqual(
            payload[:4],
            bytes(
                [
                    44,
                    pqc.CLASSICAL_IDS["ed25519"],
                    1,
                    30,
                ]
            ),
        )
        self.assertIn(pqc.ALGORITHMS["ssh-mldsa44-ed25519"].label, payload)

    def test_non_canonical_label_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            bringup.descriptor(
                "ssh-mldsa44-ed25519",
                "laptop",
                button=True,
                label="COMPSIG-SOMETHING-ELSE",
            )


class ImportCommandTests(TypedTestCase):
    def run_import(
        self,
        key: keyfile.ImportKey,
        import_public_data: bytes,
        args: argparse.Namespace,
    ) -> tuple[FakeConnection, str]:
        text = private_key_file(key, comment=b"from file")
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "id_pq"
            path.write_text(text, encoding="ascii")
            args.key = path
            connection = FakeConnection(
                b"",
                b"",
                pin=b"12345678",
                import_public_data=import_public_data,
            )
            output = io.StringIO()
            with (
                mock.patch.object(bringup, "verify_pin", no_verify),
                contextlib.redirect_stdout(output),
            ):
                bringup.command_import(connection, args)
            return connection, output.getvalue()

    def test_import_prints_public_key_and_sends_slim_payload(self) -> None:
        key = ed25519_import_key()
        args = argparse.Namespace(slot=0, comment=None, yes=False)
        connection, output = self.run_import(
            key,
            public_response(key.mldsa_public, key.classical_public),
            args,
        )
        fields = output.strip().split()
        self.assertEqual(fields[0], "ssh-mldsa44-ed25519")
        blob = base64.b64decode(fields[1])
        self.assertEqual(blob, key.public_blob)
        self.assertEqual(" ".join(fields[2:]), "from file")
        self.assertEqual(len(connection.import_payloads), 1)
        self.assertEqual(
            connection.import_payloads[0],
            keyfile.build_import_payload(key, b"from file"),
        )

    def test_import_rejects_public_mismatch(self) -> None:
        key = ed25519_import_key()
        args = argparse.Namespace(slot=0, comment=None, yes=False)
        with self.assertRaises(ValueError):
            self.run_import(
                key,
                public_response(b"\x00" * 1312, b"\x00" * 32),
                args,
            )

    def test_import_replaces_occupied_slot_only_with_yes(self) -> None:
        key = ed25519_import_key()
        text = private_key_file(key)
        existing = list_record(
            0,
            44,
            pqc.CLASSICAL_IDS["ed25519"],
            1,
            key.algorithm.label,
            b"old",
        )
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "id_pq"
            path.write_text(text, encoding="ascii")
            connection = FakeConnection(
                existing,
                public_response(key.mldsa_public, key.classical_public),
                pin=b"12345678",
                import_public_data=public_response(
                    key.mldsa_public, key.classical_public
                ),
            )
            args = argparse.Namespace(key=path, slot=0, comment=None, yes=True)
            with (
                mock.patch.object(bringup, "verify_pin", no_verify),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                bringup.command_import(connection, args)
        self.assertEqual(len(connection.import_payloads), 1)


class PubkeyCommandTests(TypedTestCase):
    def test_pubkey_uses_record_algorithm(self) -> None:
        key = ed25519_import_key()
        connection = FakeConnection(
            make_record(key),
            public_response(key.mldsa_public, key.classical_public),
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            bringup.command_pubkey(connection, argparse.Namespace(slot=0, alg=None))
        fields = output.getvalue().strip().split()
        self.assertEqual(fields[0], "ssh-mldsa44-ed25519")
        self.assertEqual(base64.b64decode(fields[1]), key.public_blob)

    def test_pubkey_rejects_wrong_alg(self) -> None:
        key = ed25519_import_key()
        connection = FakeConnection(
            make_record(key),
            public_response(key.mldsa_public, key.classical_public),
        )
        with self.assertRaises(ValueError):
            bringup.command_pubkey(
                connection,
                argparse.Namespace(slot=0, alg="ssh-mldsa87-p384"),
            )


class StatusParsingTests(TypedTestCase):
    @staticmethod
    def _build_status_bytes(
        *,
        build_flags: int = 0,
        hmac_block: int = 3,
        hmac_purpose: int = 0,
        hmac_prot: int = 0,
        fe1_purpose: int = 0,
        fe1_prot: int = 0,
        fe2_purpose: int = 0,
        fe2_prot: int = 0,
        crypt_cnt: int = 0,
        sb_digest_mask: int = 0,
        sec_flags: int = 0,
    ) -> bytes:
        header = bytes([1, 8, 3, 3, 3, 44, 65, 87])
        ext = bytes(
            [
                bringup.PQC_STATUS_SECURITY_VERSION,
                bringup.PQC_STATUS_SECURITY_PAYLOAD_LEN,
                build_flags,
                hmac_block,
                hmac_purpose,
                hmac_prot,
                fe1_purpose,
                fe1_prot,
                fe2_purpose,
                fe2_prot,
                crypt_cnt,
                sb_digest_mask,
                sec_flags,
                0,
            ]
        )
        return header + ext

    def test_legacy_status_backwards_compatible(self) -> None:
        raw = bytes([1, 8, 3, 3, 3, 44, 65, 87])
        status = bringup.parse_status(raw)
        self.assertEqual(status.version, 1)
        self.assertEqual(status.slots, 8)
        self.assertEqual(status.levels, (44, 65, 87))
        self.assertIsNone(status.security)
        formatted = bringup.format_status(status)
        self.assertEqual(
            formatted,
            "version=1 slots=8 pw1_retries=3 pw3_retries=3\nlevels=44,65,87",
        )

    def test_unprovisioned_soft_status(self) -> None:
        raw = self._build_status_bytes()
        status = bringup.parse_status(raw)
        assert status.security is not None
        self.assertEqual(status.security.build_flavor, "soft")
        self.assertFalse(status.security.flash_encryption_enabled)
        self.assertFalse(status.security.secure_boot_enabled)
        formatted = bringup.format_status(status)
        self.assertIn("build=soft hmac_key_id=none", formatted)
        self.assertIn("hmac=BLOCK_KEY3:USER(none)", formatted)
        self.assertIn("fe1=BLOCK_KEY1:USER(none) fe2=BLOCK_KEY2:USER(none)", formatted)
        self.assertIn("crypt_cnt=0(disabled)", formatted)
        self.assertIn(
            "secure_boot=disabled digests=0:absent,1:absent,2:absent", formatted
        )
        self.assertIn("secure_download=disabled jtag=enabled", formatted)

    def test_lockdown_hmac_fe_provisioned_status(self) -> None:
        raw = self._build_status_bytes(
            build_flags=0x03,
            hmac_block=3,
            hmac_purpose=8,
            hmac_prot=0x07,
            fe1_purpose=2,
            fe1_prot=0x07,
            fe2_purpose=3,
            fe2_prot=0x07,
            crypt_cnt=0,
        )
        status = bringup.parse_status(raw)
        assert status.security is not None
        self.assertEqual(status.security.build_flavor, "lockdown")
        self.assertTrue(status.security.hmac_build)
        self.assertFalse(status.security.flash_encryption_enabled)
        formatted = bringup.format_status(status)
        self.assertIn("build=lockdown hmac_key_id=3", formatted)
        self.assertIn("hmac=BLOCK_KEY3:HMAC_UP(rd,wr,purpose)", formatted)
        self.assertIn(
            "fe1=BLOCK_KEY1:XTS_AES_256_KEY_1(rd,wr,purpose) "
            "fe2=BLOCK_KEY2:XTS_AES_256_KEY_2(rd,wr,purpose)",
            formatted,
        )
        self.assertIn("crypt_cnt=0(disabled)", formatted)

    def test_secure_boot_sdm_jtag_and_odd_crypt_cnt(self) -> None:
        raw = self._build_status_bytes(
            build_flags=0x03,
            hmac_block=3,
            hmac_purpose=8,
            hmac_prot=0x07,
            fe1_purpose=2,
            fe1_prot=0x07,
            fe2_purpose=3,
            fe2_prot=0x07,
            crypt_cnt=1,
            sb_digest_mask=0x61,  # slot 0 present, slots 1 and 2 revoked
            sec_flags=0x0F,  # sb + sdm + hard/soft jtag
        )
        status = bringup.parse_status(raw)
        assert status.security is not None
        self.assertTrue(status.security.flash_encryption_enabled)
        self.assertTrue(status.security.secure_boot_enabled)
        self.assertTrue(status.security.security_download_enabled)
        self.assertEqual(status.security.jtag_state, "hard+soft-disabled")
        formatted = bringup.format_status(status)
        self.assertIn("crypt_cnt=1(enabled)", formatted)
        self.assertIn(
            "secure_boot=enabled digests=0:present,1:revoked,2:revoked", formatted
        )
        self.assertIn("secure_download=enabled jtag=hard+soft-disabled", formatted)

    def test_malformed_and_truncated_status_rejected(self) -> None:
        with self.assertRaises(ValueError):
            bringup.parse_status(b"\x01\x08\x03")
        with self.assertRaises(ValueError):
            bringup.parse_status(bytes([1, 8, 3, 3, 3, 44, 65, 87, 1]))
        with self.assertRaises(ValueError):
            bringup.parse_status(
                bytes([1, 8, 3, 3, 3, 44, 65, 87, 2, 12]) + b"\x00" * 12
            )
        with self.assertRaises(ValueError):
            bringup.parse_status(
                bytes([1, 8, 3, 3, 3, 44, 65, 87, 1, 12]) + b"\x00" * 5
            )
        with self.assertRaises(ValueError):
            bringup.parse_status(self._build_status_bytes(hmac_block=6))


class _MultiSlotCard:
    """Minimal CardConnection fake supporting multiple slots and PW3 delete."""

    def __init__(
        self,
        slots: dict[int, tuple[bytes, bytes]],
        *,
        pw3: bytes = b"12345678",
    ) -> None:
        self.slots = dict(slots)  # slot -> (list_record_bytes, public_response_bytes)
        self.pw3 = pw3
        self.pw3_verified = False
        self.deleted_slots: list[int] = []

    def transmit(self, command: Sequence[int], /) -> tuple[list[int], int, int]:
        ins, p1, p2 = command[1], command[2], command[3]
        if ins == bringup.PQC_INS_LIST:
            payload = b"".join(self.slots[s][0] for s in sorted(self.slots))
            return list(payload), 0x90, 0x00
        if ins == bringup.PQC_INS_KEY and p1 == bringup.PQC_KEY_GET_PUBLIC:
            if p2 not in self.slots:
                return [], 0x6A, 0x88
            return list(self.slots[p2][1]), 0x90, 0x00
        if ins == 0x20 and p2 == bringup.PW3:
            lc = command[4]
            pin = bytes(command[5 : 5 + lc])
            if pin != self.pw3:
                return [], 0x63, 0xC2
            self.pw3_verified = True
            return [], 0x90, 0x00
        if ins == bringup.PQC_INS_KEY and p1 == bringup.PQC_KEY_DELETE:
            if not self.pw3_verified:
                return [], 0x69, 0x82
            if p2 not in self.slots:
                return [], 0x6A, 0x88
            del self.slots[p2]
            self.deleted_slots.append(p2)
            return [], 0x90, 0x00
        return [], 0x6D, 0x00

    def disconnect(self) -> None:
        return None


class _TtyStdin:
    def isatty(self) -> bool:
        return True


def _verify_good_pw3(connection: CardConnection, reference: int) -> None:
    bringup.apdu(connection, 0x20, 0, reference, b"12345678")


def _verify_bad_pw3(connection: CardConnection, reference: int) -> None:
    bringup.apdu(connection, 0x20, 0, reference, b"wrongpin")


class SoftResetCommandTests(TypedTestCase):
    def _make_card_with_two_slots(self) -> tuple[_MultiSlotCard, str]:
        key = ed25519_import_key()
        pub = public_response(key.mldsa_public, key.classical_public)
        fp = pqc.fingerprint(key.public_blob)
        card = _MultiSlotCard(
            {
                0: (make_record(key, comment=b"work", slot=0), pub),
                3: (make_record(key, comment=b"backup", slot=3), pub),
            }
        )
        return card, fp

    def test_reset_deletes_all_occupied_slots_and_reports_details(self) -> None:
        card, fp = self._make_card_with_two_slots()
        output = io.StringIO()
        with (
            mock.patch.object(bringup, "verify_pin", _verify_good_pw3),
            contextlib.redirect_stdout(output),
        ):
            bringup.command_reset(card, argparse.Namespace(yes=True))
        self.assertEqual(card.deleted_slots, [0, 3])
        self.assertEqual(card.slots, {})
        text = output.getvalue()
        self.assertIn(f"deleted slot 0 ({fp}) work", text)
        self.assertIn(f"deleted slot 3 ({fp}) backup", text)
        self.assertIn("deleted 2 slot(s)", text)

    def test_delete_all_delegates_to_soft_reset(self) -> None:
        card, _ = self._make_card_with_two_slots()
        output = io.StringIO()
        with (
            mock.patch.object(bringup, "verify_pin", _verify_good_pw3),
            contextlib.redirect_stdout(output),
        ):
            bringup.command_delete(
                card, argparse.Namespace(slot=None, all=True, yes=True)
            )
        self.assertEqual(card.deleted_slots, [0, 3])

    def test_reset_empty_card_is_clean_noop(self) -> None:
        card = _MultiSlotCard({})
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            bringup.command_reset(card, argparse.Namespace(yes=False))
        self.assertEqual(card.deleted_slots, [])
        self.assertIn("nothing to delete", output.getvalue())

    def test_reset_wrong_pw3_deletes_nothing(self) -> None:
        card, _ = self._make_card_with_two_slots()
        caught: CardStatus | None = None
        try:
            with mock.patch.object(bringup, "verify_pin", _verify_bad_pw3):
                bringup.command_reset(card, argparse.Namespace(yes=True))
        except CardStatus as exc:
            caught = exc
        assert caught is not None
        self.assertEqual(caught.status, 0x63C2)
        self.assertEqual(card.deleted_slots, [])
        self.assertEqual(sorted(card.slots), [0, 3])

    def test_reset_confirmation_refusal_deletes_nothing(self) -> None:
        card, _ = self._make_card_with_two_slots()
        with (
            mock.patch.object(bringup.sys, "stdin", _TtyStdin()),
            mock.patch("builtins.input", return_value="n"),
            self.assertRaises(ValueError),
        ):
            bringup.command_reset(card, argparse.Namespace(yes=False))
        self.assertEqual(card.deleted_slots, [])
        self.assertEqual(sorted(card.slots), [0, 3])


class EnvCommandTests(TypedTestCase):
    def test_env_prints_export(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            bringup.main(["env"])
        self.assertTrue(output.getvalue().startswith("export SSH_AUTH_SOCK="))


if __name__ == "__main__":
    unittest.main(verbosity=2)
