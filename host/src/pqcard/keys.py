"""Per-device security key bundle management (``pqcard keys``).

Manages the owner's offline key bundle for a single PQCARD device:

* ``secure_boot_signing_key.pem`` — RSA-3072 Secure Boot v2 signing key
* ``update_signing_key.pem`` — dedicated ML-DSA-87 CCID update manifest key
* ``update_signing_key.pub.bin`` — raw 2592-byte ML-DSA-87 public key
* ``flash_encryption_key.bin`` — 64-byte per-device XTS-AES-256 FE key (reserved)
* ``device.json`` — chip, serial/MAC, eFuse block map, and SHA-256 fingerprints
* ``README.txt`` — backup, loss, handover, and rotation instructions

Private key material is never printed to stdout or stderr.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import shutil
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, TypedDict, cast

from . import __version__

if TYPE_CHECKING:
    from collections.abc import Iterator

# OpenSSL 3.6 SubjectPublicKeyInfo DER header for ML-DSA-87 (OID 2.16.840.1.101.3.4.3.19)
# followed by 2592 raw public-key bytes (total 2614 bytes).
MLDSA87_SPKI_PREFIX = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
MLDSA87_PUBLIC_KEY_SIZE = 2592
MLDSA87_SIGNATURE_SIZE = 4627
FE_KEY_SIZE = 64

DEFAULT_BLOCK_MAP = {
    "secure_boot_digest": 0,
    "flash_encryption_key_1": 1,
    "flash_encryption_key_2": 2,
    "hmac_up": 3,
}


class SecureBootMeta(TypedDict):
    scheme: str
    public_key_sha256: str


class UpdateSigningMeta(TypedDict):
    scheme: str
    public_key_sha256: str


class FlashEncryptionMeta(TypedDict):
    scheme: str
    key_size_bytes: int
    key_sha256: str
    enabled: bool


class BlockMapMeta(TypedDict):
    secure_boot_digest: int
    flash_encryption_key_1: int
    flash_encryption_key_2: int
    hmac_up: int


class DeviceMetadata(TypedDict):
    bundle_version: int
    chip: str
    serial: str
    block_map: BlockMapMeta
    secure_boot: SecureBootMeta
    update_signing: UpdateSigningMeta
    flash_encryption: FlashEncryptionMeta
    crypt_cnt: int
    tool_version: str
    created_at: str


@dataclass(frozen=True)
class KeyBundle:
    """Validated on-disk PQCARD owner key bundle."""

    directory: Path
    metadata: DeviceMetadata
    secure_boot_key: Path
    update_signing_key: Path
    update_public_key: Path
    flash_encryption_key: Path
    readme: Path

    @property
    def serial(self) -> str:
        return self.metadata["serial"]

    @property
    def chip(self) -> str:
        return self.metadata["chip"]

    def read_update_public_key_raw(self) -> bytes:
        raw = self.update_public_key.read_bytes()
        if len(raw) != MLDSA87_PUBLIC_KEY_SIZE:
            raise ValueError(
                f"invalid ML-DSA-87 public key length {len(raw)} "
                f"(expected {MLDSA87_PUBLIC_KEY_SIZE})"
            )
        return raw


def _run_tool(args: list[str], *, input_bytes: bytes | None = None) -> bytes:
    try:
        completed = subprocess.run(
            args,
            input=input_bytes,
            capture_output=True,
            check=True,
        )
    except FileNotFoundError as error:
        raise ValueError(f"required tool not found: {args[0]}") from error
    except subprocess.CalledProcessError as error:
        stderr_raw = cast("bytes | None", error.stderr)
        detail = stderr_raw.decode("utf-8", "replace").strip() if stderr_raw else ""
        raise ValueError(f"{args[0]} failed: {detail or error.returncode}") from error
    return completed.stdout


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _chmod_private(path: Path, mode: int) -> None:
    os.chmod(path, mode)


def extract_mldsa87_public_key_raw(private_key_pem: Path) -> bytes:
    """Derive the raw 2592-byte ML-DSA-87 public key from a PEM private key."""
    der = _run_tool(
        ["openssl", "pkey", "-in", str(private_key_pem), "-pubout", "-outform", "DER"]
    )
    if len(der) != len(
        MLDSA87_SPKI_PREFIX
    ) + MLDSA87_PUBLIC_KEY_SIZE or not der.startswith(MLDSA87_SPKI_PREFIX):
        raise ValueError("unexpected OpenSSL ML-DSA-87 SPKI DER structure")
    return der[len(MLDSA87_SPKI_PREFIX) :]


def mldsa87_raw_public_to_spki_der(raw_pk: bytes) -> bytes:
    """Wrap a raw 2592-byte ML-DSA-87 public key in SubjectPublicKeyInfo DER."""
    if len(raw_pk) != MLDSA87_PUBLIC_KEY_SIZE:
        raise ValueError(
            f"expected {MLDSA87_PUBLIC_KEY_SIZE}-byte ML-DSA-87 public key, "
            f"got {len(raw_pk)}"
        )
    return MLDSA87_SPKI_PREFIX + raw_pk


def sign_mldsa87(private_key_pem: Path, message: bytes, context: str) -> bytes:
    """Produce a pure FIPS 204 ML-DSA-87 signature with context string."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        msg_path = tmp_dir / "msg.bin"
        sig_path = tmp_dir / "sig.bin"
        msg_path.write_bytes(message)
        _run_tool(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(private_key_pem),
                "-rawin",
                "-in",
                str(msg_path),
                "-out",
                str(sig_path),
                "-pkeyopt",
                f"context-string:{context}",
            ]
        )
        sig = sig_path.read_bytes()
    if len(sig) != MLDSA87_SIGNATURE_SIZE:
        raise ValueError(
            f"unexpected ML-DSA-87 signature length {len(sig)} "
            f"(expected {MLDSA87_SIGNATURE_SIZE})"
        )
    return sig


def verify_mldsa87(
    raw_public_key: bytes, message: bytes, signature: bytes, context: str
) -> None:
    """Verify a pure FIPS 204 ML-DSA-87 signature with context string."""
    if len(signature) != MLDSA87_SIGNATURE_SIZE:
        raise ValueError(
            f"invalid ML-DSA-87 signature length {len(signature)} "
            f"(expected {MLDSA87_SIGNATURE_SIZE})"
        )
    spki_der = mldsa87_raw_public_to_spki_der(raw_public_key)
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        pub_path = tmp_dir / "pub.der"
        msg_path = tmp_dir / "msg.bin"
        sig_path = tmp_dir / "sig.bin"
        pub_path.write_bytes(spki_der)
        msg_path.write_bytes(message)
        sig_path.write_bytes(signature)
        _run_tool(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                str(pub_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-sigfile",
                str(sig_path),
                "-pkeyopt",
                f"context-string:{context}",
            ]
        )


def _bundle_readme(metadata: DeviceMetadata) -> str:
    return (
        "PQCARD Per-Device Security Key Bundle\n"
        "=====================================\n\n"
        f"Device chip   : {metadata['chip']}\n"
        f"Device serial : {metadata['serial']}\n"
        f"Created (UTC) : {metadata['created_at']}\n"
        f"Tool version  : {metadata['tool_version']}\n\n"
        "Contents\n"
        "--------\n"
        "- secure_boot_signing_key.pem : Owner RSA-3072 Secure Boot v2 key\n"
        "- update_signing_key.pem      : Owner ML-DSA-87 CCID update manifest key\n"
        "- update_signing_key.pub.bin  : Raw 2592-byte ML-DSA-87 update public key\n"
        "- flash_encryption_key.bin    : 64-byte XTS-AES-256 FE key (reserved; FE off)\n"
        "- device.json                 : Chip, serial, eFuse block map, fingerprints\n\n"
        "Backup & Custody\n"
        "----------------\n"
        "Store at least two offline encrypted backups (`pqcard keys pack`) in\n"
        "separate physical locations and rehearse `pqcard keys unpack` before\n"
        "burning any eFuses.\n\n"
        "Loss Consequences\n"
        "-----------------\n"
        "- Lost RSA-3072 Secure Boot key: the device continues running its current\n"
        "  firmware and signing SSH keys, but no new firmware can ever be signed.\n"
        "- Lost ML-DSA-87 update key: the device continues running its current\n"
        "  firmware and signing SSH keys, but no new CCID updates or update-key\n"
        "  rotations can be authorized.\n"
        "- Lost Flash Encryption key: the device remains usable with flash\n"
        "  encryption off, but flash encryption can never be enabled on it.\n"
        "- Lost PIN: SSH keys on the card are not recoverable; delete slots with\n"
        "  PW3 before handover.\n\n"
        "Key Rotation\n"
        "------------\n"
        "The ML-DSA-87 update key can be rotated on-device using `pqcard update-key\n"
        "rotate` with PW3 and an authorization signature from the current update key.\n"
        "The RSA-3072 Secure Boot digest in eFuse is immutable once locked down.\n"
    )


def init_key_bundle(
    out_dir: Path,
    *,
    serial: str,
    chip: str = "esp32s2",
    force: bool = False,
) -> KeyBundle:
    """Create a fresh per-device key bundle directory."""
    clean_serial = serial.strip()
    if not clean_serial:
        raise ValueError("device serial must not be empty")
    if chip != "esp32s2":
        raise ValueError(f"unsupported chip {chip!r} (expected 'esp32s2')")

    if out_dir.exists():
        if not out_dir.is_dir():
            raise ValueError(f"{out_dir} exists and is not a directory")
        if any(out_dir.iterdir()) and not force:
            raise ValueError(
                f"{out_dir} already exists and is not empty; pass --force to overwrite"
            )
    else:
        out_dir.mkdir(parents=True, mode=0o700)
    _chmod_private(out_dir, 0o700)

    sb_key = out_dir / "secure_boot_signing_key.pem"
    ml_key = out_dir / "update_signing_key.pem"
    ml_pub = out_dir / "update_signing_key.pub.bin"
    fe_key = out_dir / "flash_encryption_key.bin"
    meta_path = out_dir / "device.json"
    readme_path = out_dir / "README.txt"

    _run_tool(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:3072",
            "-out",
            str(sb_key),
        ]
    )
    _chmod_private(sb_key, 0o600)
    sb_pub_der = _run_tool(
        ["openssl", "pkey", "-in", str(sb_key), "-pubout", "-outform", "DER"]
    )

    _run_tool(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "ML-DSA-87",
            "-out",
            str(ml_key),
        ]
    )
    _chmod_private(ml_key, 0o600)
    ml_pub_raw = extract_mldsa87_public_key_raw(ml_key)
    ml_pub.write_bytes(ml_pub_raw)
    _chmod_private(ml_pub, 0o644)

    fe_bytes = secrets.token_bytes(FE_KEY_SIZE)
    fe_key.write_bytes(fe_bytes)
    _chmod_private(fe_key, 0o600)

    metadata: DeviceMetadata = {
        "bundle_version": 1,
        "chip": chip,
        "serial": clean_serial,
        "block_map": {
            "secure_boot_digest": DEFAULT_BLOCK_MAP["secure_boot_digest"],
            "flash_encryption_key_1": DEFAULT_BLOCK_MAP["flash_encryption_key_1"],
            "flash_encryption_key_2": DEFAULT_BLOCK_MAP["flash_encryption_key_2"],
            "hmac_up": DEFAULT_BLOCK_MAP["hmac_up"],
        },
        "secure_boot": {
            "scheme": "rsa-3072",
            "public_key_sha256": _sha256_hex(sb_pub_der),
        },
        "update_signing": {
            "scheme": "ml-dsa-87",
            "public_key_sha256": _sha256_hex(ml_pub_raw),
        },
        "flash_encryption": {
            "scheme": "xts-aes-256",
            "key_size_bytes": FE_KEY_SIZE,
            "key_sha256": _sha256_hex(fe_bytes),
            "enabled": False,
        },
        "crypt_cnt": 0,
        "tool_version": __version__,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    meta_path.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    readme_path.write_text(_bundle_readme(metadata), encoding="utf-8")

    return KeyBundle(
        directory=out_dir,
        metadata=metadata,
        secure_boot_key=sb_key,
        update_signing_key=ml_key,
        update_public_key=ml_pub,
        flash_encryption_key=fe_key,
        readme=readme_path,
    )


def load_key_bundle(directory: Path) -> KeyBundle:
    """Load and verify integrity of an unpacked key bundle directory."""
    if not directory.is_dir():
        raise ValueError(f"key bundle directory not found: {directory}")
    meta_path = directory / "device.json"
    if not meta_path.is_file():
        raise ValueError(f"missing device.json in {directory}")

    raw_meta = cast("object", json.loads(meta_path.read_text(encoding="utf-8")))
    if not isinstance(raw_meta, dict):
        raise TypeError("device.json must be a JSON object")
    metadata = cast("DeviceMetadata", raw_meta)
    if metadata.get("bundle_version") != 1:
        raise ValueError("unsupported key bundle version")

    sb_key = directory / "secure_boot_signing_key.pem"
    ml_key = directory / "update_signing_key.pem"
    ml_pub = directory / "update_signing_key.pub.bin"
    fe_key = directory / "flash_encryption_key.bin"
    readme = directory / "README.txt"
    for required in (sb_key, ml_key, ml_pub, fe_key, readme):
        if not required.is_file():
            raise ValueError(f"missing {required.name} in key bundle {directory}")

    fe_bytes = fe_key.read_bytes()
    if len(fe_bytes) != FE_KEY_SIZE:
        raise ValueError(f"invalid flash encryption key length {len(fe_bytes)}")
    if _sha256_hex(fe_bytes) != metadata["flash_encryption"]["key_sha256"]:
        raise ValueError("flash_encryption_key.bin fingerprint mismatch vs device.json")

    ml_pub_raw = ml_pub.read_bytes()
    if len(ml_pub_raw) != MLDSA87_PUBLIC_KEY_SIZE:
        raise ValueError("invalid update_signing_key.pub.bin length")
    if _sha256_hex(ml_pub_raw) != metadata["update_signing"]["public_key_sha256"]:
        raise ValueError(
            "update_signing_key.pub.bin fingerprint mismatch vs device.json"
        )

    derived_ml_pub = extract_mldsa87_public_key_raw(ml_key)
    if derived_ml_pub != ml_pub_raw:
        raise ValueError(
            "update_signing_key.pem does not match update_signing_key.pub.bin"
        )

    sb_pub_der = _run_tool(
        ["openssl", "pkey", "-in", str(sb_key), "-pubout", "-outform", "DER"]
    )
    if _sha256_hex(sb_pub_der) != metadata["secure_boot"]["public_key_sha256"]:
        raise ValueError(
            "secure_boot_signing_key.pem fingerprint mismatch vs device.json"
        )

    return KeyBundle(
        directory=directory,
        metadata=metadata,
        secure_boot_key=sb_key,
        update_signing_key=ml_key,
        update_public_key=ml_pub,
        flash_encryption_key=fe_key,
        readme=readme,
    )


def verify_bundle_matches_device(
    bundle: KeyBundle, *, serial: str, chip: str = "esp32s2"
) -> None:
    """Refuse to use a key bundle that does not match the connected device."""
    if bundle.chip != chip:
        raise ValueError(
            f"key bundle chip mismatch: bundle is for {bundle.chip!r}, "
            f"device is {chip!r}"
        )
    if bundle.serial != serial:
        raise ValueError(
            f"key bundle serial mismatch: bundle is for {bundle.serial!r}, "
            f"device is {serial!r}"
        )


def pack_key_bundle(
    bundle_dir: Path,
    out_path: Path,
    *,
    recipient: str | None = None,
    force: bool = False,
) -> Path:
    """Pack a validated key bundle directory into an ``age``-encrypted tar archive."""
    load_key_bundle(bundle_dir)
    if out_path.exists() and not force:
        raise ValueError(
            f"output archive {out_path} already exists; pass --force to overwrite"
        )

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as archive:
        for name in (
            "secure_boot_signing_key.pem",
            "update_signing_key.pem",
            "update_signing_key.pub.bin",
            "flash_encryption_key.bin",
            "device.json",
            "README.txt",
        ):
            archive.add(bundle_dir / name, arcname=name)
    tar_bytes = tar_buf.getvalue()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    age_cmd = ["age", "-e"]
    if recipient is not None:
        age_cmd += ["-r", recipient]
    else:
        age_cmd.append("-p")
    age_cmd += ["-o", str(out_path)]
    _run_tool(age_cmd, input_bytes=tar_bytes)
    _chmod_private(out_path, 0o600)
    return out_path


def _safe_extract_tar(tar_bytes: bytes, dest_dir: Path) -> None:
    dest_resolved = dest_dir.resolve()
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                raise ValueError(f"refusing non-regular tar entry: {member.name!r}")
            target = (dest_dir / member.name).resolve()
            if dest_resolved not in target.parents:
                raise ValueError(f"refusing unsafe tar path: {member.name!r}")
            extracted = archive.extractfile(member)
            if extracted is None:
                raise ValueError(f"cannot read tar entry: {member.name!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(extracted.read())


def unpack_key_bundle(
    archive_path: Path,
    out_dir: Path,
    *,
    identity: Path | None = None,
    force: bool = False,
) -> KeyBundle:
    """Decrypt and extract an ``age``-encrypted key bundle into a ``0700`` directory."""
    if not archive_path.is_file():
        raise ValueError(f"key bundle archive not found: {archive_path}")
    if out_dir.exists():
        if not out_dir.is_dir():
            raise ValueError(f"{out_dir} exists and is not a directory")
        if any(out_dir.iterdir()) and not force:
            raise ValueError(
                f"{out_dir} already exists and is not empty; pass --force to overwrite"
            )
    else:
        out_dir.mkdir(parents=True, mode=0o700)
    _chmod_private(out_dir, 0o700)

    age_cmd = ["age", "-d"]
    if identity is not None:
        age_cmd += ["-i", str(identity)]
    age_cmd.append(str(archive_path))
    tar_bytes = _run_tool(age_cmd)
    _safe_extract_tar(tar_bytes, out_dir)

    for secret_name in (
        "secure_boot_signing_key.pem",
        "update_signing_key.pem",
        "flash_encryption_key.bin",
    ):
        secret_path = out_dir / secret_name
        if secret_path.is_file():
            _chmod_private(secret_path, 0o600)

    return load_key_bundle(out_dir)


@contextmanager
def open_key_bundle(path: Path, *, identity: Path | None = None) -> Iterator[KeyBundle]:
    """Open either an unpacked key directory or a packed ``.tar.age`` archive.

    Packed archives are extracted into a ``0700`` temporary directory and
    removed when the context exits.
    """
    if path.is_dir():
        yield load_key_bundle(path)
        return
    if not path.is_file():
        raise ValueError(f"key bundle not found: {path}")

    tmp_dir = Path(tempfile.mkdtemp(prefix="pqcard-keys-"))
    try:
        _chmod_private(tmp_dir, 0o700)
        yield unpack_key_bundle(path, tmp_dir, identity=identity, force=True)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
