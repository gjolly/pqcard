"""OpenSSH private-key parsing and PQCARD import requests.

Standard ``ssh-add`` sends an ``SSH_AGENTC_ADD_IDENTITY`` request whose body is
the OpenSSH private-key serialization (the same fields an ``openssh-key-v1``
file uses), followed by a comment and optional constraints.  ``pqcard import``
reads the same private-key file directly.  Both paths share the parser and the
slim ``PQC_KEY`` request builder in this module.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from pathlib import Path

from . import encoding as pqc

OPENSSH_MAGIC = b"openssh-key-v1\0"
MAX_APDU_DATA = 255
MAX_COMMENT = 128

SSH_AGENT_CONSTRAIN_LIFETIME = 1
SSH_AGENT_CONSTRAIN_CONFIRM = 2
SSH_AGENT_CONSTRAIN_EXTENSION = 255


class KeyFileError(ValueError):
    """An OpenSSH private key or agent import request is not usable."""


@dataclass(frozen=True)
class ImportKey:
    """The private material needed by the card, plus its expected public key."""

    algorithm: pqc.Algorithm
    mldsa_public: bytes
    classical_public: bytes
    mldsa_seed: bytes
    classical_private: bytes

    @property
    def public_blob(self) -> bytes:
        return pqc.encode_public_key(
            self.algorithm, self.mldsa_public, self.classical_public
        )


@dataclass(frozen=True)
class AddIdentity:
    """A parsed ADD_IDENTITY/ADD_ID_CONSTRAINED request."""

    key: ImportKey
    comment: bytes = b""
    lifetime: int | None = None
    confirm: bool = False


def read_u32(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 4 > len(data):
        raise KeyFileError("truncated uint32")
    return int.from_bytes(data[offset : offset + 4], "big"), offset + 4


def read_string(data: bytes, offset: int) -> tuple[bytes, int]:
    length, offset = read_u32(data, offset)
    end = offset + length
    if end > len(data):
        raise KeyFileError("truncated SSH string")
    return data[offset:end], end


def _read_mpint(data: bytes, offset: int, name: str) -> tuple[bytes, int]:
    value, offset = read_string(data, offset)
    raw = value.lstrip(b"\x00")
    if not raw:
        raise KeyFileError(f"{name} is zero")
    return raw, offset


def _normalize_scalar(value: bytes, size: int, name: str) -> bytes:
    if not value or len(value) > size:
        raise KeyFileError(f"{name} must be 1..{size} bytes")
    return value.rjust(size, b"\x00")


def parse_key_material(
    key_type: bytes, data: bytes, offset: int = 0
) -> tuple[ImportKey, int]:
    """Parse the key-specific fields of an OpenSSH private key.

    ``offset`` points just after the key-type string.  The returned offset
    points just after the key-specific fields, at the comment or padding.
    """
    if key_type == b"ssh-mldsa44-ed25519":
        public, offset = read_string(data, offset)
        private, offset = read_string(data, offset)
        if len(public) != pqc.MLDSA_PUBLIC_SIZES[44] + 32:
            raise KeyFileError("invalid ssh-mldsa44-ed25519 public key length")
        if len(private) != 64:
            raise KeyFileError("invalid ssh-mldsa44-ed25519 private key length")
        return ImportKey(
            algorithm=pqc.ALGORITHMS["ssh-mldsa44-ed25519"],
            mldsa_public=public[: pqc.MLDSA_PUBLIC_SIZES[44]],
            classical_public=public[pqc.MLDSA_PUBLIC_SIZES[44] :],
            mldsa_seed=private[:32],
            classical_private=private[32:],
        ), offset

    if key_type == b"ssh-mldsa87-p384":
        public, offset = read_string(data, offset)
        private, offset = read_string(data, offset)
        ml_size = pqc.MLDSA_PUBLIC_SIZES[87]
        if len(public) < ml_size:
            raise KeyFileError("truncated ssh-mldsa87-p384 public key")
        mldsa_public = public[:ml_size]
        classical_public, end = read_string(public, ml_size)
        if end != len(public):
            raise KeyFileError("trailing data in ssh-mldsa87-p384 public key")
        if len(classical_public) != 97 or not classical_public.startswith(b"\x04"):
            raise KeyFileError("invalid P-384 public point")
        if len(private) < 32:
            raise KeyFileError("truncated ssh-mldsa87-p384 private key")
        mldsa_seed = private[:32]
        scalar, end = _read_mpint(private, 32, "P-384 private scalar")
        if end != len(private):
            raise KeyFileError("trailing data in ssh-mldsa87-p384 private key")
        return ImportKey(
            algorithm=pqc.ALGORITHMS["ssh-mldsa87-p384"],
            mldsa_public=mldsa_public,
            classical_public=classical_public,
            mldsa_seed=mldsa_seed,
            classical_private=_normalize_scalar(scalar, 48, "P-384 private scalar"),
        ), offset

    if key_type == b"ecdsa-sha2-nistp521":
        curve, offset = read_string(data, offset)
        if curve != b"nistp521":
            raise KeyFileError(f"unsupported ECDSA curve {curve!r}")
        classical_public, offset = read_string(data, offset)
        if len(classical_public) != 133 or not classical_public.startswith(b"\x04"):
            raise KeyFileError("invalid P-521 public point")
        scalar, offset = _read_mpint(data, offset, "P-521 private scalar")
        return ImportKey(
            algorithm=pqc.ALGORITHMS["ecdsa-sha2-nistp521"],
            mldsa_public=b"",
            classical_public=classical_public,
            mldsa_seed=b"",
            classical_private=_normalize_scalar(scalar, 66, "P-521 private scalar"),
        ), offset

    raise KeyFileError(f"unsupported key type {key_type.decode('ascii', 'replace')!r}")


def parse_add_identity(data: bytes) -> AddIdentity:
    """Parse an ADD_IDENTITY or ADD_ID_CONSTRAINED request body."""
    key_type, offset = read_string(data, 0)
    key, offset = parse_key_material(key_type, data, offset)
    comment, offset = read_string(data, offset)

    lifetime = None
    confirm = False
    while offset < len(data):
        constraint = data[offset]
        offset += 1
        if constraint == SSH_AGENT_CONSTRAIN_LIFETIME:
            if lifetime is not None:
                raise KeyFileError("lifetime constraint specified twice")
            lifetime, offset = read_u32(data, offset)
        elif constraint == SSH_AGENT_CONSTRAIN_CONFIRM:
            if confirm:
                raise KeyFileError("confirm constraint specified twice")
            confirm = True
        elif constraint == SSH_AGENT_CONSTRAIN_EXTENSION:
            name, offset = read_string(data, offset)
            _, offset = read_string(data, offset)
            raise KeyFileError(
                f"unsupported key constraint {name.decode('ascii', 'replace')!r}"
            )
        else:
            raise KeyFileError(f"unknown key constraint {constraint}")

    if offset != len(data):
        raise KeyFileError("trailing data in add-identity request")
    return AddIdentity(key=key, comment=comment, lifetime=lifetime, confirm=confirm)


def build_import_payload(
    key: ImportKey, comment: bytes = b"", require_button: bool = True
) -> bytes:
    """Build the slim short-APDU ``PQC_KEY import`` payload."""
    algorithm = key.algorithm
    comment = bytes(comment or algorithm.name.encode("utf-8"))[:MAX_COMMENT]
    if not comment:
        comment = algorithm.name.encode("utf-8")

    label = algorithm.label
    flags = 0x01 if require_button else 0x00
    payload = (
        bytes(
            [
                algorithm.level,
                pqc.CLASSICAL_IDS[algorithm.classical],
                flags,
                len(label),
            ]
        )
        + label
        + bytes([len(comment)])
        + comment
    )

    if algorithm.level == 0:
        if key.mldsa_seed or key.mldsa_public:
            raise KeyFileError("standalone ECDSA has no ML-DSA material")
    else:
        if len(key.mldsa_seed) != 32:
            raise KeyFileError("ML-DSA seed must be 32 bytes")
        payload += key.mldsa_seed

    private = bytes(key.classical_private)
    if not private or len(private) > 66:
        raise KeyFileError("classical private key must be 1..66 bytes")
    payload += bytes([len(private)]) + private

    if len(payload) > MAX_APDU_DATA:
        raise KeyFileError("import request exceeds one short APDU")
    return payload


def parse_private_key_file(path: str | Path) -> AddIdentity:
    """Read an unencrypted ``openssh-key-v1`` private-key file."""
    try:
        text = Path(path).read_text(encoding="ascii")
    except (OSError, UnicodeError) as error:
        raise KeyFileError(f"cannot read {path}: {error}") from error

    if "BEGIN OPENSSH PRIVATE KEY" not in text:
        raise KeyFileError(
            "not an OpenSSH private key (expected BEGIN OPENSSH PRIVATE KEY)"
        )
    encoded = "".join(
        line for line in text.splitlines() if not line.startswith("-----")
    )
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (ValueError, binascii.Error) as error:
        raise KeyFileError("invalid base64 in OpenSSH private key") from error
    return parse_private_key_blob(raw)


def parse_private_key_blob(raw: bytes) -> AddIdentity:
    """Parse the decoded body of an ``openssh-key-v1`` private-key file."""
    if not raw.startswith(OPENSSH_MAGIC):
        raise KeyFileError("not an openssh-key-v1 private key")

    offset = len(OPENSSH_MAGIC)
    cipher, offset = read_string(raw, offset)
    kdf, offset = read_string(raw, offset)
    kdf_options, offset = read_string(raw, offset)
    keys, offset = read_u32(raw, offset)
    if keys != 1:
        raise KeyFileError("only single-key private-key files are supported")
    public_blob, offset = read_string(raw, offset)
    private_section, offset = read_string(raw, offset)
    if offset != len(raw):
        raise KeyFileError("trailing data in private-key file")

    if cipher != b"none" or kdf != b"none":
        raise KeyFileError(
            "encrypted private keys are not supported by pqcard import; "
            "use ssh-add to decrypt and import through the agent, or run "
            "ssh-keygen -p -N '' on the file first"
        )
    del kdf_options, public_blob

    check1, offset = read_u32(private_section, 0)
    check2, offset = read_u32(private_section, offset)
    if check1 != check2:
        raise KeyFileError("private-key checkints do not match")

    key_type, offset = read_string(private_section, offset)
    key, offset = parse_key_material(key_type, private_section, offset)
    comment, offset = read_string(private_section, offset)
    padding = private_section[offset:]
    if padding != bytes(range(1, len(padding) + 1)):
        raise KeyFileError("invalid private-key padding")
    return AddIdentity(key=key, comment=comment)
