"""Pure encoders for the PQCARD SSH composite-key path.

Nothing in this module touches a card.  It implements the wire rules from
SPEC-PQCARD.md so both the host tests and the (later) SSH agent can share the
same code.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from typing import TypedDict

COMPOSITE_PREFIX = b"CompositeAlgorithmSignatures2025"
COMPOSITE_CONTEXT = b"\x00"
MESSAGE_DIGEST_SIZE = 64
PQC_SLOT_COUNT = 8

MLDSA_PUBLIC_SIZES = {44: 1312, 65: 1952, 87: 2592}
MLDSA_SIGNATURE_SIZES = {44: 2420, 65: 3309, 87: 4627}


class ListRecord(TypedDict):
    """One compact record returned by ``PQC_LIST``."""

    slot: int
    level: int
    classical: int
    flags: int
    label: str
    comment: str


@dataclass(frozen=True)
class Algorithm:
    name: str
    level: int
    classical: str
    label: bytes
    public_key_size: int
    signature_size: int


ALGORITHMS = {
    "ssh-mldsa44-ed25519": Algorithm(
        name="ssh-mldsa44-ed25519",
        level=44,
        classical="ed25519",
        label=b"COMPSIG-MLDSA44-Ed25519-SHA512",
        public_key_size=32,
        signature_size=64,
    ),
    "ssh-mldsa87-p384": Algorithm(
        name="ssh-mldsa87-p384",
        level=87,
        classical="p384",
        label=b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        public_key_size=97,
        signature_size=96,
    ),
    # Transitional classical-only key.  This is a standard SSH key type that
    # GitHub accepts today; it is not a post-quantum composite key.
    "ecdsa-sha2-nistp521": Algorithm(
        name="ecdsa-sha2-nistp521",
        level=0,
        classical="p521",
        label=b"ecdsa-sha2-nistp521",
        public_key_size=133,
        signature_size=132,
    ),
}
CLASSICAL_SSH_CURVES = {
    "p256": b"nistp256",
    "p384": b"nistp384",
    "p521": b"nistp521",
}

CLASSICAL_IDS = {
    "ed25519": 1,
    "ed448": 2,
    "p256": 3,
    "p384": 4,
    "p521": 5,
}
CLASSICAL_PUBLIC_SIZES = {
    "ed25519": 32,
    "ed448": 57,
    "p256": 65,
    "p384": 97,
    "p521": 133,
}
CLASSICAL_SIGNATURE_SIZES = {
    "ed25519": 64,
    "ed448": 114,
    "p256": 64,
    "p384": 96,
    "p521": 132,
}
CURVE_COORDINATE_SIZES = {
    "p256": 32,
    "p384": 48,
    "p521": 66,
}

# Card record components -> SSH algorithm name.
ALGORITHM_BY_COMPONENTS = {
    (algorithm.level, CLASSICAL_IDS[algorithm.classical]): name
    for name, algorithm in ALGORITHMS.items()
}


def algorithm_for_record(record: ListRecord) -> Algorithm | None:
    """Return the SSH algorithm for a ``PQC_LIST`` record, or ``None``."""
    name = ALGORITHM_BY_COMPONENTS.get((record["level"], record["classical"]))
    if name is None:
        return None
    algorithm = ALGORITHMS[name]
    if record["label"] != algorithm.label.decode("ascii"):
        return None
    return algorithm


def _as_bytes(value: bytes | bytearray | memoryview | str) -> bytes:
    if isinstance(value, str):
        return value.encode("ascii")
    return bytes(value)


def message_digest(data: bytes) -> bytes:
    """SHA-512(data), the last field of the composite message representative."""
    return hashlib.sha512(data).digest()


def composite_message(label: bytes | str, digest: bytes) -> bytes:
    """Build m' = prefix || label || 0x00 || SHA-512(data)."""
    label = _as_bytes(label)
    if not label or len(label) > 64:
        raise ValueError("label must contain 1..64 bytes")
    if len(digest) != MESSAGE_DIGEST_SIZE:
        raise ValueError("composite digest must be exactly 64 bytes")
    return COMPOSITE_PREFIX + label + COMPOSITE_CONTEXT + digest


def composite_message_for_data(label: bytes | str, data: bytes) -> bytes:
    return composite_message(label, message_digest(data))


def ssh_string(value: bytes | bytearray | memoryview | str) -> bytes:
    value = _as_bytes(value)
    if len(value) > 0xFFFFFFFF:
        raise ValueError("SSH string is too long")
    return len(value).to_bytes(4, "big") + value


def ssh_mpint(value: int | bytes | bytearray | memoryview) -> bytes:
    """Encode an SSH mpint, including the required high-bit zero."""
    if isinstance(value, int):
        if value < 0:
            raise ValueError("negative mpint is not supported")
        if value == 0:
            raw = b""
        else:
            raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    else:
        raw = bytes(value).lstrip(b"\x00")
    if raw and raw[0] & 0x80:
        raw = b"\x00" + raw
    return ssh_string(raw)


def _algorithm(algorithm: str | Algorithm) -> Algorithm:
    return ALGORITHMS[algorithm] if isinstance(algorithm, str) else algorithm


def encode_public_key(
    algorithm: str | Algorithm, mldsa_public: bytes, classical_public: bytes
) -> bytes:
    """Encode the SSH public-key blob for a supported algorithm."""
    alg = _algorithm(algorithm)
    mldsa_public = bytes(mldsa_public)
    classical_public = bytes(classical_public)
    if len(classical_public) != CLASSICAL_PUBLIC_SIZES[alg.classical]:
        raise ValueError(
            f"{alg.classical} public key must be {CLASSICAL_PUBLIC_SIZES[alg.classical]} bytes"
        )
    if len(classical_public) != alg.public_key_size:
        raise ValueError("algorithm/classical public-key size mismatch")

    if alg.level == 0:
        if mldsa_public:
            raise ValueError("standalone ECDSA has no ML-DSA public key")
        return (
            ssh_string(alg.name)
            + ssh_string(CLASSICAL_SSH_CURVES[alg.classical])
            + ssh_string(classical_public)
        )

    if len(mldsa_public) != MLDSA_PUBLIC_SIZES[alg.level]:
        raise ValueError(
            f"ML-DSA-{alg.level} public key must be {MLDSA_PUBLIC_SIZES[alg.level]} bytes"
        )
    if alg.classical == "ed25519":
        inner = mldsa_public + classical_public
    else:
        # Q is carried as a nested SSH string for the ECDSA algorithms.
        inner = mldsa_public + ssh_string(classical_public)
    return ssh_string(alg.name) + ssh_string(inner)


def encode_signature(
    algorithm: str | Algorithm, mldsa_signature: bytes, classical_signature: bytes
) -> bytes:
    """Encode the SSH signature blob, ML-DSA first for composite keys."""
    alg = _algorithm(algorithm)
    mldsa_signature = bytes(mldsa_signature)
    classical_signature = bytes(classical_signature)
    if len(classical_signature) != CLASSICAL_SIGNATURE_SIZES[alg.classical]:
        raise ValueError(
            f"{alg.classical} signature must be {CLASSICAL_SIGNATURE_SIZES[alg.classical]} bytes"
        )

    if alg.classical.startswith("p"):
        coordinate = CURVE_COORDINATE_SIZES[alg.classical]
        if len(classical_signature) != 2 * coordinate:
            raise ValueError("ECDSA signature must be fixed-width r || s")
        r = classical_signature[:coordinate]
        s = classical_signature[coordinate:]
        classical = ssh_mpint(r) + ssh_mpint(s)
    else:
        classical = classical_signature

    if alg.level == 0:
        if mldsa_signature:
            raise ValueError("standalone ECDSA has no ML-DSA signature")
        return ssh_string(alg.name) + ssh_string(classical)

    if len(mldsa_signature) != MLDSA_SIGNATURE_SIZES[alg.level]:
        raise ValueError(
            f"ML-DSA-{alg.level} signature must be {MLDSA_SIGNATURE_SIZES[alg.level]} bytes"
        )
    return ssh_string(alg.name) + ssh_string(mldsa_signature + classical)


def fingerprint(public_key_blob: bytes) -> str:
    """OpenSSH-style SHA256:base64 fingerprint."""
    digest = hashlib.sha256(public_key_blob).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")
