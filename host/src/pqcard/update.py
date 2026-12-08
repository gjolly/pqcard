"""Dual-signature CCID A/B firmware update protocol (``pqcard update``).

Implements the host side of ADR-001:

1. RSA-3072 Secure Boot v2 signing and verification via ``espsecure``.
2. Canonical v1 ML-DSA-87 manifest construction, signing, and host verification.
3. PW3-gated ``INS_PQC_UPDATE`` (``0x74``) streaming over extended CCID APDUs.
4. Reboot, automatic CCID reconnect, slot/version verification, and distinct
   error reporting for manifest, image, transfer, rollback, and timeout errors.
"""

from __future__ import annotations

import hashlib
import secrets
import shutil
import subprocess
import tempfile
import time
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, cast

from . import keys
from .transport import (
    MAX_UPDATE_CHUNK_SIZE,
    CardConnection,
    CardStatus,
    CardUnavailable,
    TransferTimeout,
    apdu,
    apdu_extended,
    connect_card,
    stream_update_chunks,
)

if TYPE_CHECKING:
    from collections.abc import Callable

PQC_INS_UPDATE = 0x74

PQC_UPDATE_BEGIN = 0x01
PQC_UPDATE_DATA = 0x02
PQC_UPDATE_END = 0x03
PQC_UPDATE_ACTIVATE = 0x04
PQC_UPDATE_ABORT = 0x05
PQC_UPDATE_STATUS = 0x06
PQC_UPDATE_SET_KEY = 0x07
PQC_UPDATE_GET_KEY = 0x08

MANIFEST_MAGIC = b"PQCOTA01"
MANIFEST_VERSION = 1
MLDSA_LEVEL_87 = 87
TARGET_ID = b"esp32s2-pqcard"
TARGET_ID_SIZE = 16
APP_VERSION_SIZE = 32
NONCE_SIZE = 16
MANIFEST_SIZE = 120
MANIFEST_CONTEXT = "pqcard-ota-manifest-v1"

ROTATE_MAGIC = b"PQCOTAROT01"
ROTATE_CONTEXT = "pqcard-ota-rotate-v1"

ESP_APP_DESC_MAGIC = 0xABCD5432
STATUS_RESPONSE_SIZE = 51

# Distinct CLI exit codes for update failure classes.
EXIT_MANIFEST_ERROR = 2
EXIT_IMAGE_ERROR = 3
EXIT_TRANSFER_ERROR = 4
EXIT_ROLLBACK_DETECTED = 5
EXIT_RECONNECT_TIMEOUT = 6


class UpdateError(Exception):
    """Base error for CCID firmware updates with a dedicated CLI exit code."""

    exit_code: int = 1


class ManifestAuthError(UpdateError):
    """ML-DSA-87 manifest, key, or PW3 authorization rejected before slot erase."""

    exit_code = EXIT_MANIFEST_ERROR


class ImageVerifyError(UpdateError):
    """Streamed image digest or ESP-IDF/RSA verification failed at END."""

    exit_code = EXIT_IMAGE_ERROR


class TransferError(UpdateError):
    """Chunk streaming, timeout, or card transport error."""

    exit_code = EXIT_TRANSFER_ERROR


class RollbackDetectedError(UpdateError):
    """Device rebooted back to the previous OTA slot instead of the new image."""

    exit_code = EXIT_ROLLBACK_DETECTED


class ReconnectTimeoutError(UpdateError):
    """Device did not re-enumerate over CCID after reboot within the timeout."""

    exit_code = EXIT_RECONNECT_TIMEOUT


@dataclass(frozen=True)
class OtaStatus:
    """Parsed ``PQC_UPDATE STATUS`` response."""

    protocol_version: int
    running_slot: int
    boot_state: int
    session_state: int
    key_provisioned: bool
    last_error: int
    bytes_written: int
    expected_size: int
    running_security_version: int
    app_version: str

    @property
    def boot_state_name(self) -> str:
        return {0: "confirmed", 1: "pending-verify", 2: "unknown"}.get(
            self.boot_state, f"unknown({self.boot_state})"
        )

    @property
    def session_state_name(self) -> str:
        return {0: "idle", 1: "receiving", 2: "verified"}.get(
            self.session_state, f"unknown({self.session_state})"
        )


@dataclass(frozen=True)
class UpdateKeyInfo:
    """Parsed ``PQC_UPDATE GET_KEY (P2=0x00)`` response."""

    provisioned: bool
    level: int
    public_key_sha256: str


@dataclass(frozen=True)
class UpdateResult:
    """Outcome of a completed ``pqcard update`` operation."""

    old_slot: int
    new_slot: int
    old_version: str
    new_version: str
    boot_state: str
    image_size: int
    image_sha256: str
    duration_seconds: float


def _find_espsecure() -> str:
    for candidate in ("espsecure", "espsecure.py"):
        found = shutil.which(candidate)
        if found is not None:
            return found
    raise ValueError(
        "espsecure tool not found on PATH; run inside `nix develop` or install esptool"
    )


def _run_espsecure(args: list[str]) -> None:
    exe = _find_espsecure()
    try:
        subprocess.run([exe, *args], capture_output=True, check=True)
    except subprocess.CalledProcessError as error:
        stderr_raw = cast("bytes | None", error.stderr)
        detail = stderr_raw.decode("utf-8", "replace").strip() if stderr_raw else ""
        raise ValueError(f"espsecure failed: {detail or error.returncode}") from error


def sign_rsa_secure_boot_v2(
    input_bin: Path, signing_key_pem: Path, output_bin: Path
) -> Path:
    """Sign an ESP32-S2 firmware binary with RSA-3072 Secure Boot v2."""
    _run_espsecure(
        [
            "sign_data",
            "--version",
            "2",
            "--keyfile",
            str(signing_key_pem),
            "--output",
            str(output_bin),
            str(input_bin),
        ]
    )
    return output_bin


def verify_rsa_secure_boot_v2(signed_bin: Path, signing_key_pem: Path) -> None:
    """Verify an RSA-3072 Secure Boot v2 signature block host-side."""
    _run_espsecure(
        [
            "verify_signature",
            "--version",
            "2",
            "--keyfile",
            str(signing_key_pem),
            str(signed_bin),
        ]
    )


def encrypt_flash_data_xts_aes256(
    input_bin: Path,
    fe_key_path: Path,
    address: int,
    output_bin: Path,
) -> Path:
    """Pre-encrypt a flash image with XTS-AES-256 for ESP32-S2 Flash Encryption."""
    if address < 0 or address % 16 != 0:
        raise ValueError(
            f"flash address must be a non-negative multiple of 16: {address:#x}"
        )
    _run_espsecure(
        [
            "encrypt-flash-data",
            "--aes-xts",
            "--keyfile",
            str(fe_key_path),
            "--address",
            f"0x{address:x}",
            "--output",
            str(output_bin),
            str(input_bin),
        ]
    )
    return output_bin


def decrypt_flash_data_xts_aes256(
    input_bin: Path,
    fe_key_path: Path,
    address: int,
    output_bin: Path,
) -> Path:
    """Decrypt an XTS-AES-256 pre-encrypted ESP32-S2 flash image for verification."""
    if address < 0 or address % 16 != 0:
        raise ValueError(
            f"flash address must be a non-negative multiple of 16: {address:#x}"
        )
    _run_espsecure(
        [
            "decrypt-flash-data",
            "--aes-xts",
            "--keyfile",
            str(fe_key_path),
            "--address",
            f"0x{address:x}",
            "--output",
            str(output_bin),
            str(input_bin),
        ]
    )
    return output_bin


def extract_app_version(image_bytes: bytes) -> str:
    """Extract ``esp_app_desc_t.version`` from an ESP-IDF app binary."""
    if len(image_bytes) < 0x70:
        raise ValueError("firmware image too small to contain esp_app_desc_t")
    magic = int.from_bytes(image_bytes[0x20:0x24], "little")
    if magic != ESP_APP_DESC_MAGIC:
        raise ValueError(
            f"invalid esp_app_desc_t magic 0x{magic:08x} "
            f"(expected 0x{ESP_APP_DESC_MAGIC:08x})"
        )
    raw_ver = image_bytes[0x30:0x50].split(b"\x00", 1)[0]
    version = raw_ver.decode("ascii", "strict")
    if not version:
        raise ValueError("empty app version in esp_app_desc_t")
    return version


def build_canonical_manifest(
    *,
    app_version: str,
    image_size: int,
    image_sha256: bytes,
    security_version: int = 1,
    nonce: bytes | None = None,
) -> bytes:
    """Encode the 120-byte canonical v1 OTA manifest (ADR-001)."""
    ver_bytes = app_version.encode("ascii")
    if not ver_bytes or len(ver_bytes) >= APP_VERSION_SIZE:
        raise ValueError("app_version must be 1..31 printable ASCII bytes")
    if any(b < 0x20 or b > 0x7E for b in ver_bytes):
        raise ValueError("app_version must contain only printable ASCII")
    if image_size <= 0 or image_size > 0xFFFFFFFF:
        raise ValueError("image_size out of uint32 range")
    if len(image_sha256) != 32:
        raise ValueError("image_sha256 must be 32 bytes")
    if security_version < 0 or security_version > 0xFFFFFFFF:
        raise ValueError("security_version out of uint32 range")
    nonce_bytes = secrets.token_bytes(NONCE_SIZE) if nonce is None else nonce
    if len(nonce_bytes) != NONCE_SIZE:
        raise ValueError(f"nonce must be {NONCE_SIZE} bytes")

    target_padded = TARGET_ID.ljust(TARGET_ID_SIZE, b"\x00")
    ver_padded = ver_bytes.ljust(APP_VERSION_SIZE, b"\x00")

    manifest = (
        MANIFEST_MAGIC
        + bytes([MANIFEST_VERSION, MLDSA_LEVEL_87, 0, 0])
        + target_padded
        + ver_padded
        + security_version.to_bytes(4, "big")
        + image_size.to_bytes(4, "big")
        + image_sha256
        + (0).to_bytes(4, "big")
        + nonce_bytes
    )
    if len(manifest) != MANIFEST_SIZE:
        raise ValueError(f"internal manifest size mismatch: {len(manifest)}")
    return manifest


def sign_and_verify_manifest(
    bundle: keys.KeyBundle,
    signed_image: bytes,
    *,
    app_version: str | None = None,
    security_version: int = 1,
    nonce: bytes | None = None,
) -> tuple[bytes, bytes, str, bytes]:
    """Build, ML-DSA-87 sign, and host-verify the canonical manifest.

    Returns ``(manifest, signature, app_version, image_sha256)``.
    """
    resolved_version = (
        app_version if app_version is not None else extract_app_version(signed_image)
    )
    digest = hashlib.sha256(signed_image).digest()
    manifest = build_canonical_manifest(
        app_version=resolved_version,
        image_size=len(signed_image),
        image_sha256=digest,
        security_version=security_version,
        nonce=nonce,
    )
    sig = keys.sign_mldsa87(bundle.update_signing_key, manifest, MANIFEST_CONTEXT)
    keys.verify_mldsa87(
        bundle.read_update_public_key_raw(), manifest, sig, MANIFEST_CONTEXT
    )
    return manifest, sig, resolved_version, digest


def parse_ota_status(data: bytes) -> OtaStatus:
    """Parse the 51-byte ``PQC_UPDATE STATUS`` response."""
    if len(data) != STATUS_RESPONSE_SIZE:
        raise ValueError(
            f"invalid PQC_UPDATE STATUS length {len(data)} "
            f"(expected {STATUS_RESPONSE_SIZE})"
        )
    ver_len = data[18]
    if ver_len > APP_VERSION_SIZE:
        raise ValueError("invalid app_version_len in PQC_UPDATE STATUS")
    version = data[19 : 19 + ver_len].decode("ascii", "replace")
    return OtaStatus(
        protocol_version=data[0],
        running_slot=data[1],
        boot_state=data[2],
        session_state=data[3],
        key_provisioned=bool(data[4]),
        last_error=data[5],
        bytes_written=int.from_bytes(data[6:10], "big"),
        expected_size=int.from_bytes(data[10:14], "big"),
        running_security_version=int.from_bytes(data[14:18], "big"),
        app_version=version,
    )


def get_ota_status(connection: CardConnection) -> OtaStatus:
    """Query ``PQC_UPDATE STATUS`` from the card."""
    raw = apdu(
        connection,
        PQC_INS_UPDATE,
        PQC_UPDATE_STATUS,
        0x00,
        response_size=STATUS_RESPONSE_SIZE,
    )
    return parse_ota_status(raw)


def get_update_key_info(connection: CardConnection) -> UpdateKeyInfo:
    """Query the provisioned ML-DSA-87 update public key fingerprint."""
    raw = apdu(
        connection,
        PQC_INS_UPDATE,
        PQC_UPDATE_GET_KEY,
        0x00,
        response_size=34,
    )
    if len(raw) != 34:
        raise ValueError(f"invalid PQC_UPDATE GET_KEY response length {len(raw)}")
    return UpdateKeyInfo(
        provisioned=bool(raw[0]),
        level=raw[1],
        public_key_sha256=raw[2:34].hex(),
    )


def abort_update(connection: CardConnection) -> None:
    """Send ``PQC_UPDATE ABORT`` to clear any active OTA session."""
    apdu(connection, PQC_INS_UPDATE, PQC_UPDATE_ABORT, 0x00)


def provision_update_key(connection: CardConnection, bundle: keys.KeyBundle) -> str:
    """Provision the initial ML-DSA-87 update public key (requires PW3)."""
    pk = bundle.read_update_public_key_raw()
    payload = bytes([MLDSA_LEVEL_87]) + pk
    digest = apdu_extended(
        connection,
        PQC_INS_UPDATE,
        PQC_UPDATE_SET_KEY,
        0x00,
        payload,
        response_size=32,
    )
    expected = hashlib.sha256(pk).digest()
    if digest != expected:
        raise ValueError("card returned unexpected update key fingerprint")
    return digest.hex()


def rotate_update_key(
    connection: CardConnection,
    old_bundle: keys.KeyBundle,
    new_bundle: keys.KeyBundle,
) -> str:
    """Rotate the provisioned ML-DSA-87 update key using a 2-step signed flow."""
    new_pk = new_bundle.read_update_public_key_raw()
    new_digest = hashlib.sha256(new_pk).digest()
    stage_reply = apdu_extended(
        connection,
        PQC_INS_UPDATE,
        PQC_UPDATE_SET_KEY,
        0x00,
        bytes([MLDSA_LEVEL_87]) + new_pk,
        response_size=32,
    )
    if stage_reply != new_digest:
        raise ValueError("card returned unexpected staged key fingerprint")

    rot_msg = ROTATE_MAGIC + bytes([MLDSA_LEVEL_87]) + new_digest
    rot_sig = keys.sign_mldsa87(old_bundle.update_signing_key, rot_msg, ROTATE_CONTEXT)
    keys.verify_mldsa87(
        old_bundle.read_update_public_key_raw(), rot_msg, rot_sig, ROTATE_CONTEXT
    )

    commit_reply = apdu_extended(
        connection,
        PQC_INS_UPDATE,
        PQC_UPDATE_SET_KEY,
        0x01,
        rot_sig,
        response_size=32,
    )
    if commit_reply != new_digest:
        raise ValueError("card returned unexpected rotated key fingerprint")
    return commit_reply.hex()


def prepare_dual_signed_image(
    firmware_bin: Path,
    bundle: keys.KeyBundle,
    *,
    rsa_sign: bool = True,
    app_version: str | None = None,
    security_version: int = 1,
) -> tuple[bytes, bytes, bytes, str, bytes]:
    """Produce RSA-signed image + ML-DSA-87-signed manifest and verify both host-side.

    Returns ``(signed_image, manifest, manifest_sig, resolved_version, digest)``.
    """
    if not firmware_bin.is_file():
        raise ValueError(f"firmware image not found: {firmware_bin}")

    if rsa_sign:
        with tempfile.TemporaryDirectory() as tmp:
            signed_path = Path(tmp) / "app.signed.bin"
            sign_rsa_secure_boot_v2(firmware_bin, bundle.secure_boot_key, signed_path)
            verify_rsa_secure_boot_v2(signed_path, bundle.secure_boot_key)
            signed_image = signed_path.read_bytes()
    else:
        signed_image = firmware_bin.read_bytes()

    manifest, sig, resolved_version, digest = sign_and_verify_manifest(
        bundle,
        signed_image,
        app_version=app_version,
        security_version=security_version,
    )
    return signed_image, manifest, sig, resolved_version, digest


def _try_connect(
    connect_fn: Callable[[str | None], CardConnection],
    reader_name: str | None,
) -> tuple[CardConnection | None, Exception | None]:
    try:
        return connect_fn(reader_name), None
    except Exception as error:
        return None, error


def wait_for_reconnect(
    *,
    reader_name: str | None = None,
    timeout_seconds: float = 30.0,
    poll_interval: float = 0.5,
    connect_fn: Callable[[str | None], CardConnection] = connect_card,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> CardConnection:
    """Poll until the rebooted PQCARD re-enumerates over CCID."""
    deadline = clock() + timeout_seconds
    last_error: Exception | None = None
    while clock() <= deadline:
        conn, error = _try_connect(connect_fn, reader_name)
        if conn is not None:
            return conn
        last_error = error
        sleep_fn(poll_interval)
    raise ReconnectTimeoutError(
        f"device did not reconnect within {timeout_seconds:.1f}s"
        + (f" ({last_error})" if last_error is not None else "")
    )


def perform_ccid_update(
    connection: CardConnection,
    *,
    signed_image: bytes,
    manifest: bytes,
    manifest_sig: bytes,
    expected_version: str,
    verify_pw3_fn: Callable[[CardConnection], None],
    reader_name: str | None = None,
    chunk_size: int = MAX_UPDATE_CHUNK_SIZE,
    transfer_timeout: float = 120.0,
    reconnect_timeout: float = 60.0,
    initial_reboot_delay: float = 1.0,
    connect_fn: Callable[[str | None], CardConnection] = connect_card,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    progress_fn: Callable[[int, int], None] | None = None,
) -> UpdateResult:
    """Execute the full CCID A/B update, reboot, reconnect, and rollback check."""
    started = clock()
    before = get_ota_status(connection)
    expected_digest = hashlib.sha256(signed_image).digest()

    verify_pw3_fn(connection)

    # 1. BEGIN: card verifies ML-DSA-87 manifest BEFORE erasing inactive slot.
    try:
        begin_reply = apdu_extended(
            connection,
            PQC_INS_UPDATE,
            PQC_UPDATE_BEGIN,
            0x00,
            manifest + manifest_sig,
            response_size=7,
        )
    except CardStatus as error:
        raise ManifestAuthError(
            f"manifest authorization rejected by card ({error})"
        ) from error

    if len(begin_reply) != 7:
        raise ManifestAuthError(f"unexpected BEGIN reply length {len(begin_reply)}")
    card_max_chunk = int.from_bytes(begin_reply[1:3], "big")
    effective_chunk = min(chunk_size, card_max_chunk or MAX_UPDATE_CHUNK_SIZE)

    # 2. DATA: stream signed image in chunks with abort-on-error.
    try:
        stream_update_chunks(
            connection,
            PQC_INS_UPDATE,
            PQC_UPDATE_DATA,
            0x00,
            signed_image,
            chunk_size=effective_chunk,
            timeout_seconds=transfer_timeout,
            abort_fn=lambda: abort_update(connection),
            progress_fn=progress_fn,
            clock=clock,
        )
    except (CardStatus, TransferTimeout, CardUnavailable, ValueError, OSError) as error:
        raise TransferError(f"firmware transfer failed: {error}") from error

    # 3. END: card verifies SHA-256 against manifest and runs esp_ota_end().
    try:
        card_digest = apdu(
            connection,
            PQC_INS_UPDATE,
            PQC_UPDATE_END,
            0x00,
            response_size=32,
        )
    except CardStatus as error:
        raise ImageVerifyError(
            f"image verification rejected by card at END ({error})"
        ) from error

    if card_digest != expected_digest:
        with suppress(Exception):
            abort_update(connection)
        raise ImageVerifyError("card returned unexpected image SHA-256 at END")

    # 4. ACTIVATE: switch boot partition and trigger delayed reboot.
    try:
        apdu(connection, PQC_INS_UPDATE, PQC_UPDATE_ACTIVATE, 0x00)
    except CardStatus as error:
        raise TransferError(f"activation failed ({error})") from error

    with suppress(Exception):
        connection.disconnect()

    # 5. Reconnect and verify slot switch / version / rollback.
    if initial_reboot_delay > 0:
        sleep_fn(initial_reboot_delay)

    reconnected = wait_for_reconnect(
        reader_name=reader_name,
        timeout_seconds=reconnect_timeout,
        connect_fn=connect_fn,
        sleep_fn=sleep_fn,
        clock=clock,
    )
    try:
        after = get_ota_status(reconnected)
    finally:
        with suppress(Exception):
            reconnected.disconnect()

    if after.running_slot == before.running_slot:
        raise RollbackDetectedError(
            f"update rolled back: card rebooted into previous slot "
            f"{after.running_slot} (version={after.app_version!r}, "
            f"expected {expected_version!r})"
        )
    if after.app_version != expected_version:
        raise RollbackDetectedError(
            f"unexpected version after reboot: got {after.app_version!r}, "
            f"expected {expected_version!r} (slot {after.running_slot})"
        )

    return UpdateResult(
        old_slot=before.running_slot,
        new_slot=after.running_slot,
        old_version=before.app_version,
        new_version=after.app_version,
        boot_state=after.boot_state_name,
        image_size=len(signed_image),
        image_sha256=expected_digest.hex(),
        duration_seconds=max(0.0, clock() - started),
    )
