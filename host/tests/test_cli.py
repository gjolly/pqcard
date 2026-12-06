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

from .support import TypedTestCase
from .test_agent import FakeConnection, list_record, public_response
from .test_keyfile import ed25519_import_key, private_key_file

if TYPE_CHECKING:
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


class EnvCommandTests(TypedTestCase):
    def test_env_prints_export(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            bringup.main(["env"])
        self.assertTrue(output.getvalue().startswith("export SSH_AUTH_SOCK="))


if __name__ == "__main__":
    unittest.main(verbosity=2)
