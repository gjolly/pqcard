"""Unit tests for OpenSSH private-key and ADD_IDENTITY parsing."""

from __future__ import annotations

import base64
import pathlib
import shutil
import subprocess
import tempfile
import unittest

from pqcard import encoding as pqc
from pqcard import keyfile

from .support import TypedTestCase, skip_unless


def ssh_string(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def ed25519_import_key() -> keyfile.ImportKey:
    ml_public = bytes((index * 7) & 0xFF for index in range(1312))
    classical_public = bytes((index * 3) & 0xFF for index in range(32))
    return keyfile.ImportKey(
        algorithm=pqc.ALGORITHMS["ssh-mldsa44-ed25519"],
        mldsa_public=ml_public,
        classical_public=classical_public,
        mldsa_seed=b"\x11" * 32,
        classical_private=b"\x22" * 32,
    )


def p384_import_key() -> keyfile.ImportKey:
    ml_public = bytes((index * 5) & 0xFF for index in range(2592))
    q = b"\x04" + bytes((index * 11) & 0xFF for index in range(96))
    return keyfile.ImportKey(
        algorithm=pqc.ALGORITHMS["ssh-mldsa87-p384"],
        mldsa_public=ml_public,
        classical_public=q,
        mldsa_seed=b"\x33" * 32,
        classical_private=b"\x01" * 48,
    )


def p521_import_key() -> keyfile.ImportKey:
    q = b"\x04" + bytes((index * 13) & 0xFF for index in range(132))
    return keyfile.ImportKey(
        algorithm=pqc.ALGORITHMS["ecdsa-sha2-nistp521"],
        mldsa_public=b"",
        classical_public=q,
        mldsa_seed=b"",
        classical_private=b"\x02" * 66,
    )


def add_identity_body(
    key: keyfile.ImportKey,
    comment: bytes = b"imported",
    constraints: bytes = b"",
) -> bytes:
    if key.algorithm.name == "ssh-mldsa44-ed25519":
        public = key.mldsa_public + key.classical_public
        private = key.mldsa_seed + key.classical_private
        fields = ssh_string(public) + ssh_string(private)
    elif key.algorithm.name == "ssh-mldsa87-p384":
        public = key.mldsa_public + ssh_string(key.classical_public)
        private = key.mldsa_seed + ssh_string(key.classical_private)
        fields = ssh_string(public) + ssh_string(private)
    elif key.algorithm.name == "ecdsa-sha2-nistp521":
        fields = (
            ssh_string(b"nistp521")
            + ssh_string(key.classical_public)
            + ssh_string(key.classical_private)
        )
    else:
        raise AssertionError("unsupported test key")
    return (
        ssh_string(key.algorithm.name.encode("ascii"))
        + fields
        + ssh_string(comment)
        + constraints
    )


def private_key_file(
    key: keyfile.ImportKey,
    comment: bytes = b"file comment",
    cipher: bytes = b"none",
    kdf: bytes = b"none",
) -> str:
    public_blob = key.public_blob
    if key.algorithm.name == "ssh-mldsa44-ed25519":
        public = key.mldsa_public + key.classical_public
        private = key.mldsa_seed + key.classical_private
        fields = ssh_string(public) + ssh_string(private)
    elif key.algorithm.name == "ssh-mldsa87-p384":
        public = key.mldsa_public + ssh_string(key.classical_public)
        private = key.mldsa_seed + ssh_string(key.classical_private)
        fields = ssh_string(public) + ssh_string(private)
    elif key.algorithm.name == "ecdsa-sha2-nistp521":
        fields = (
            ssh_string(b"nistp521")
            + ssh_string(key.classical_public)
            + ssh_string(key.classical_private)
        )
    else:
        raise AssertionError("unsupported test key")

    section = (
        b"\x00\x00\x00\x01\x00\x00\x00\x01"
        + ssh_string(key.algorithm.name.encode("ascii"))
        + fields
        + ssh_string(comment)
        + bytes(range(1, 6))
    )
    raw = (
        keyfile.OPENSSH_MAGIC
        + ssh_string(cipher)
        + ssh_string(kdf)
        + ssh_string(b"")
        + (1).to_bytes(4, "big")
        + ssh_string(public_blob)
        + ssh_string(section)
    )
    encoded = base64.b64encode(raw).decode("ascii")
    lines = [encoded[index : index + 70] for index in range(0, len(encoded), 70)]
    return (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + "\n".join(lines)
        + "\n-----END OPENSSH PRIVATE KEY-----\n"
    )


class AddIdentityTests(TypedTestCase):
    def test_ed25519_layout(self) -> None:
        key = ed25519_import_key()
        request = keyfile.parse_add_identity(add_identity_body(key, b"laptop"))
        self.assertEqual(request.key, key)
        self.assertEqual(request.comment, b"laptop")
        self.assertIsNone(request.lifetime)
        self.assertFalse(request.confirm)

    def test_p384_layout_normalizes_mpint(self) -> None:
        key = p384_import_key()
        # A real OpenSSH key may carry a leading zero mpint byte.
        body = add_identity_body(key, b"backup")
        request = keyfile.parse_add_identity(body)
        self.assertEqual(request.key.algorithm.name, "ssh-mldsa87-p384")
        self.assertEqual(request.key.classical_private, b"\x01" * 48)
        self.assertEqual(request.comment, b"backup")

    def test_p521_layout(self) -> None:
        key = p521_import_key()
        request = keyfile.parse_add_identity(add_identity_body(key, b"github"))
        self.assertEqual(request.key.algorithm.name, "ecdsa-sha2-nistp521")
        self.assertEqual(request.key.classical_public, key.classical_public)
        self.assertEqual(request.key.classical_private, b"\x02" * 66)

    def test_constraints(self) -> None:
        key = ed25519_import_key()
        constraints = b"\x01" + (300).to_bytes(4, "big") + b"\x02"
        request = keyfile.parse_add_identity(
            add_identity_body(key, b"temp", constraints)
        )
        self.assertEqual(request.lifetime, 300)
        self.assertTrue(request.confirm)

    def test_rejects_unknown_or_extension_constraint(self) -> None:
        key = ed25519_import_key()
        with self.assertRaises(keyfile.KeyFileError):
            keyfile.parse_add_identity(add_identity_body(key, b"x", b"\x99"))
        extension = (
            b"\xff"
            + ssh_string(b"restrict-destination-v00@openssh.com")
            + ssh_string(b"")
        )
        with self.assertRaises(keyfile.KeyFileError):
            keyfile.parse_add_identity(add_identity_body(key, b"x", extension))

    def test_rejects_unsupported_and_truncated_keys(self) -> None:
        with self.assertRaises(keyfile.KeyFileError):
            keyfile.parse_add_identity(
                ssh_string(b"ssh-ed25519") + ssh_string(b"\x00" * 32)
            )
        with self.assertRaises(keyfile.KeyFileError):
            keyfile.parse_add_identity(ssh_string(b"ssh-mldsa44-ed25519"))


class ImportPayloadTests(TypedTestCase):
    def test_ed25519_payload(self) -> None:
        key = ed25519_import_key()
        payload = keyfile.build_import_payload(key, b"laptop")
        label = key.algorithm.label
        expected = (
            bytes([44, pqc.CLASSICAL_IDS["ed25519"], 1, len(label)])
            + label
            + bytes([len(b"laptop")])
            + b"laptop"
            + key.mldsa_seed
            + bytes([len(key.classical_private)])
            + key.classical_private
        )
        self.assertEqual(payload, expected)
        self.assertLessEqual(len(payload), 255)

    def test_p384_payload_with_maximum_comment_fits_short_apdu(self) -> None:
        key = p384_import_key()
        payload = keyfile.build_import_payload(key, b"c" * 128)
        self.assertLessEqual(len(payload), 255)
        self.assertIn(key.mldsa_seed, payload)
        self.assertTrue(
            payload.startswith(bytes([87, pqc.CLASSICAL_IDS["p384"], 1, 33]))
        )

    def test_standalone_payload_has_no_seed(self) -> None:
        key = p521_import_key()
        payload = keyfile.build_import_payload(key, b"github")
        label = key.algorithm.label
        self.assertTrue(
            payload.startswith(
                bytes([0, pqc.CLASSICAL_IDS["p521"], 1, len(label)]) + label
            )
        )
        self.assertEqual(payload[-67:], bytes([66]) + key.classical_private)
        self.assertLessEqual(len(payload), 255)

    def test_default_comment_is_algorithm_name(self) -> None:
        key = ed25519_import_key()
        payload = keyfile.build_import_payload(key)
        self.assertIn(key.algorithm.name.encode("ascii"), payload)


class PrivateKeyFileTests(TypedTestCase):
    def test_parses_unencrypted_key_file(self) -> None:
        key = p384_import_key()
        text = private_key_file(key, b"file comment")
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "id_pq"
            path.write_text(text, encoding="ascii")
            request = keyfile.parse_private_key_file(path)
        self.assertEqual(request.key, key)
        self.assertEqual(request.comment, b"file comment")

    def test_rejects_encrypted_key_file(self) -> None:
        key = ed25519_import_key()
        text = private_key_file(key, cipher=b"aes256-ctr", kdf=b"bcrypt")
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "id_pq"
            path.write_text(text, encoding="ascii")
            with self.assertRaises(keyfile.KeyFileError):
                keyfile.parse_private_key_file(path)

    @skip_unless(shutil.which("ssh-keygen"), "ssh-keygen is not available")
    def test_parses_a_real_openssh_p521_key(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "id_p521"
            result = subprocess.run(
                [
                    "ssh-keygen",
                    "-t",
                    "ecdsa",
                    "-b",
                    "521",
                    "-N",
                    "",
                    "-C",
                    "p521 test",
                    "-f",
                    str(path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode != 0:
                self.skipTest(f"ssh-keygen cannot create P-521 keys: {result.stderr}")
            request = keyfile.parse_private_key_file(path)
        self.assertEqual(request.key.algorithm.name, "ecdsa-sha2-nistp521")
        self.assertEqual(request.comment, b"p521 test")
        self.assertEqual(len(request.key.classical_public), 133)
        self.assertEqual(len(request.key.classical_private), 66)


if __name__ == "__main__":
    unittest.main(verbosity=2)
