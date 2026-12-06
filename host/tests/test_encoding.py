"""Unit tests for the PQCARD SSH composite encoders."""

from __future__ import annotations

import base64
import pathlib
import shutil
import subprocess
import tempfile
import unittest

from pqcard import bringup
from pqcard import encoding as pqc

from .support import TypedTestCase, skip_unless


def parse_string(blob: bytes, offset: int = 0) -> tuple[bytes, int]:
    length = int.from_bytes(blob[offset : offset + 4], "big")
    start = offset + 4
    end = start + length
    if end > len(blob):
        raise AssertionError("truncated SSH string")
    return blob[start:end], end


class CompositeMessageTests(TypedTestCase):
    def test_prefix_and_layout(self) -> None:
        self.assertEqual(len(pqc.COMPOSITE_PREFIX), 32)
        digest = bytes(range(64))
        label = b"COMPSIG-MLDSA44-Ed25519-SHA512"
        message = pqc.composite_message(label, digest)
        self.assertEqual(message[:32], pqc.COMPOSITE_PREFIX)
        self.assertEqual(message[32 : 32 + len(label)], label)
        self.assertEqual(message[32 + len(label)], 0x00)
        self.assertEqual(message[33 + len(label) :], digest)
        self.assertEqual(len(message), 32 + len(label) + 1 + 64)

    def test_sha512_abc_vector(self) -> None:
        digest = pqc.message_digest(b"abc")
        self.assertEqual(
            digest.hex(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        )
        message = pqc.composite_message(b"COMPSIG-MLDSA44-Ed25519-SHA512", digest)
        self.assertEqual(
            message.hex(),
            "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
            "434f4d505349472d4d4c44534134342d456432353531392d534841353132"
            "00"
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
            "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        )

    def test_algorithm_labels_match_spec(self) -> None:
        self.assertEqual(
            pqc.ALGORITHMS["ssh-mldsa44-ed25519"].label,
            b"COMPSIG-MLDSA44-Ed25519-SHA512",
        )
        self.assertEqual(
            pqc.ALGORITHMS["ssh-mldsa87-p384"].label,
            b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        )
        self.assertEqual(
            pqc.ALGORITHMS["ecdsa-sha2-nistp521"].label, b"ecdsa-sha2-nistp521"
        )
        self.assertEqual(pqc.ALGORITHMS["ssh-mldsa44-ed25519"].level, 44)
        self.assertEqual(pqc.ALGORITHMS["ssh-mldsa87-p384"].level, 87)
        self.assertEqual(pqc.ALGORITHMS["ecdsa-sha2-nistp521"].level, 0)

    def test_rejects_bad_digest_and_label(self) -> None:
        with self.assertRaises(ValueError):
            pqc.composite_message(b"label", b"\x00" * 63)
        with self.assertRaises(ValueError):
            pqc.composite_message(b"", b"\x00" * 64)
        with self.assertRaises(ValueError):
            pqc.composite_message(b"x" * 65, b"\x00" * 64)


class SshEncodingTests(TypedTestCase):
    def test_string_roundtrip(self) -> None:
        encoded = pqc.ssh_string(b"abc")
        self.assertEqual(encoded, b"\x00\x00\x00\x03abc")
        value, end = parse_string(encoded)
        self.assertEqual(value, b"abc")
        self.assertEqual(end, len(encoded))

    def test_mpint(self) -> None:
        self.assertEqual(pqc.ssh_mpint(0), b"\x00\x00\x00\x00")
        self.assertEqual(pqc.ssh_mpint(1), b"\x00\x00\x00\x01\x01")
        self.assertEqual(pqc.ssh_mpint(0x7F), b"\x00\x00\x00\x01\x7f")
        self.assertEqual(pqc.ssh_mpint(0x80), b"\x00\x00\x00\x02\x00\x80")
        self.assertEqual(pqc.ssh_mpint(b"\x00\x00\x01"), b"\x00\x00\x00\x01\x01")
        self.assertEqual(pqc.ssh_mpint(b"\x00\x80"), b"\x00\x00\x00\x02\x00\x80")

    def test_public_key_ed25519(self) -> None:
        ml = bytes((i * 7) & 0xFF for i in range(1312))
        ed = bytes((i * 3) & 0xFF for i in range(32))
        blob = pqc.encode_public_key("ssh-mldsa44-ed25519", ml, ed)
        name, offset = parse_string(blob)
        body, end = parse_string(blob, offset)
        self.assertEqual(name, b"ssh-mldsa44-ed25519")
        self.assertEqual(body, ml + ed)
        self.assertEqual(end, len(blob))

    def test_public_key_p384(self) -> None:
        ml = bytes((i * 5) & 0xFF for i in range(2592))
        q = b"\x04" + bytes((i * 11) & 0xFF for i in range(96))
        blob = pqc.encode_public_key("ssh-mldsa87-p384", ml, q)
        name, offset = parse_string(blob)
        body, end = parse_string(blob, offset)
        self.assertEqual(name, b"ssh-mldsa87-p384")
        self.assertEqual(body[:2592], ml)
        encoded_q, q_end = parse_string(body, 2592)
        self.assertEqual(encoded_q, q)
        self.assertEqual(q_end, len(body))
        self.assertEqual(end, len(blob))

    def test_public_key_standalone_p521(self) -> None:
        q = b"\x04" + bytes((i * 11) & 0xFF for i in range(132))
        blob = pqc.encode_public_key("ecdsa-sha2-nistp521", b"", q)
        name, offset = parse_string(blob)
        curve, offset = parse_string(blob, offset)
        encoded_q, end = parse_string(blob, offset)
        self.assertEqual(name, b"ecdsa-sha2-nistp521")
        self.assertEqual(curve, b"nistp521")
        self.assertEqual(encoded_q, q)
        self.assertEqual(end, len(blob))

    def test_signature_ed25519(self) -> None:
        ml = bytes((i * 13) & 0xFF for i in range(2420))
        ed = bytes((i * 17) & 0xFF for i in range(64))
        blob = pqc.encode_signature("ssh-mldsa44-ed25519", ml, ed)
        name, offset = parse_string(blob)
        body, end = parse_string(blob, offset)
        self.assertEqual(name, b"ssh-mldsa44-ed25519")
        self.assertEqual(body, ml + ed)
        self.assertEqual(end, len(blob))

    def test_signature_p384_fixed_width_mpint(self) -> None:
        ml = bytes((i * 19) & 0xFF for i in range(4627))
        r = b"\x80" + bytes(range(47))
        s = bytes(47) + b"\x01"
        classical = r + s
        blob = pqc.encode_signature("ssh-mldsa87-p384", ml, classical)
        name, offset = parse_string(blob)
        body, end = parse_string(blob, offset)
        self.assertEqual(name, b"ssh-mldsa87-p384")
        self.assertEqual(body[:4627], ml)
        encoded_r, offset = parse_string(body, 4627)
        encoded_s, offset = parse_string(body, offset)
        self.assertEqual(encoded_r, b"\x00" + r)  # high bit needs a zero
        self.assertEqual(encoded_s, b"\x01")
        self.assertEqual(offset, len(body))
        self.assertEqual(end, len(blob))

    def test_signature_standalone_p521_fixed_width_mpint(self) -> None:
        r = b"\x80" + bytes(range(65))
        s = bytes(65) + b"\x01"
        blob = pqc.encode_signature("ecdsa-sha2-nistp521", b"", r + s)
        name, offset = parse_string(blob)
        inner, end = parse_string(blob, offset)
        self.assertEqual(name, b"ecdsa-sha2-nistp521")
        encoded_r, offset = parse_string(inner, 0)
        encoded_s, offset = parse_string(inner, offset)
        self.assertEqual(encoded_r, b"\x00" + r)
        self.assertEqual(encoded_s, b"\x01")
        self.assertEqual(offset, len(inner))
        self.assertEqual(end, len(blob))

    def test_rejects_wrong_component_sizes(self) -> None:
        with self.assertRaises(ValueError):
            pqc.encode_public_key("ssh-mldsa44-ed25519", b"\x00" * 1311, b"\x00" * 32)
        with self.assertRaises(ValueError):
            pqc.encode_public_key("ssh-mldsa87-p384", b"\x00" * 2592, b"\x00" * 96)
        with self.assertRaises(ValueError):
            pqc.encode_signature("ssh-mldsa44-ed25519", b"\x00" * 2420, b"\x00" * 63)
        with self.assertRaises(ValueError):
            pqc.encode_public_key(
                "ecdsa-sha2-nistp521", b"\x00", b"\x04" + b"\x00" * 132
            )
        with self.assertRaises(ValueError):
            pqc.encode_public_key("ecdsa-sha2-nistp521", b"", b"\x04" + b"\x00" * 131)
        with self.assertRaises(ValueError):
            pqc.encode_signature("ecdsa-sha2-nistp521", b"\x00", b"\x00" * 132)

    def test_fingerprint_shape(self) -> None:
        blob = pqc.encode_public_key(
            "ssh-mldsa44-ed25519", b"\x01" * 1312, b"\x02" * 32
        )
        fingerprint = pqc.fingerprint(blob)
        self.assertTrue(fingerprint.startswith("SHA256:"))
        self.assertNotIn("=", fingerprint)


class PublicKeyLineTests(TypedTestCase):
    @staticmethod
    def public_response(algorithm: str) -> tuple[bytes, bytes, bytes]:
        alg = pqc.ALGORITHMS[algorithm]
        ml = bytes(
            (i * 7) & 0xFF for i in range(pqc.MLDSA_PUBLIC_SIZES.get(alg.level, 0))
        )
        classical = bytes(
            (i * 3) & 0xFF for i in range(pqc.CLASSICAL_PUBLIC_SIZES[alg.classical])
        )
        if alg.classical.startswith("p"):
            classical = b"\x04" + classical[1:]
        return (
            (
                len(ml).to_bytes(2, "big")
                + ml
                + len(classical).to_bytes(2, "big")
                + classical
            ),
            ml,
            classical,
        )

    def test_line_is_base64_ssh_public_key(self) -> None:
        algorithm = "ssh-mldsa44-ed25519"
        response, ml, classical = self.public_response(algorithm)
        line = bringup.public_key_line(algorithm, response, "work key")
        fields = line.split(" ")
        self.assertEqual(fields[0], algorithm)
        self.assertEqual(" ".join(fields[2:]), "work key")
        blob = base64.b64decode(fields[1], validate=True)
        self.assertEqual(blob, pqc.encode_public_key(algorithm, ml, classical))
        self.assertNotEqual(fields[1], blob.hex())

    def test_standalone_p521_line_is_standard_ssh_key(self) -> None:
        algorithm = "ecdsa-sha2-nistp521"
        response, ml, classical = self.public_response(algorithm)
        self.assertEqual(ml, b"")
        line = bringup.public_key_line(algorithm, response, "github")
        fields = line.split(" ")
        self.assertEqual(fields[0], "ecdsa-sha2-nistp521")
        blob = base64.b64decode(fields[1], validate=True)
        self.assertEqual(blob, pqc.encode_public_key(algorithm, b"", classical))
        name, offset = parse_string(blob)
        curve, offset = parse_string(blob, offset)
        encoded_q, offset = parse_string(blob, offset)
        self.assertEqual(name, b"ecdsa-sha2-nistp521")
        self.assertEqual(curve, b"nistp521")
        self.assertEqual(encoded_q, classical)
        self.assertEqual(offset, len(blob))

    def test_line_omits_empty_comment(self) -> None:
        algorithm = "ssh-mldsa44-ed25519"
        response, _, _ = self.public_response(algorithm)
        line = bringup.public_key_line(algorithm, response)
        self.assertEqual(len(line.split(" ")), 2)

    @skip_unless(shutil.which("ssh-keygen"), "ssh-keygen is not available")
    def test_line_parses_with_ssh_keygen(self) -> None:
        algorithm = "ssh-mldsa44-ed25519"
        response, _, _ = self.public_response(algorithm)
        line = bringup.public_key_line(algorithm, response, "test")
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "id_pqc.pub"
            path.write_text(line + "\n", encoding="ascii")
            result = subprocess.run(
                ["ssh-keygen", "-lf", str(path)],
                capture_output=True,
                text=True,
                check=False,
            )
        if result.returncode != 0 and (
            "unknown key type" in result.stderr or "not a public key" in result.stderr
        ):
            self.skipTest("ssh-keygen does not support ssh-mldsa44-ed25519")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("MLDSA44-ED25519", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
