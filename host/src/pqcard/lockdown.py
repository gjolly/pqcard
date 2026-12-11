"""Unified eFuse provisioning and lockdown (``pqcard lockdown``).

Inspects the target ESP32-S2 via ``espefuse``, validates the owner's per-device
:class:`~pqcard.keys.KeyBundle`, prints an explicit plan (``--plan``), and—only
after ``--confirm``, device serial verification, and a typed confirmation
phrase—executes the full lockdown in a single ROM download
session (supporting both virgin boards and already-Phase-1-locked boards):

1. Signs (or verifies) ``bootloader.bin`` and ``pico_openpgp.bin`` with the
   bundle's RSA-3072 Secure Boot v2 key, checks size budgets, and pre-encrypts
   all four flash artifacts (``0x1000``, ``0x10000``, ``0x18000``, ``0x20000``)
   with the bundle's 64-byte XTS-AES-256 ``flash_encryption_key.bin`` (with
   round-trip verification) *before* burning any eFuses.
2. Burns any unprovisioned Phase 1 keys: ``BLOCK_KEY3`` (fresh random 32-byte
   ``HMAC_UP``) and ``BLOCK_KEY1``/``BLOCK_KEY2`` (``XTS_AES_256_KEY_1/2``),
   all read/write/purpose protected.
3. Burns ``BLOCK_KEY0`` (``SECURE_BOOT_DIGEST0``, write/purpose protected,
   readable) and revokes unused digest slots 1 and 2
   (``SECURE_BOOT_KEY_REVOKE1=1``, ``SECURE_BOOT_KEY_REVOKE2=1``).
4. Erases ``part0`` (``0x200000``, 1 MiB) — required even on already-Phase-1-
   locked boards so old plaintext ``part0`` sectors are not read as garbage
   ciphertext once Flash Encryption is active.
5. Flashes the four signed + pre-encrypted artifacts with ``esptool write-flash``
   (keeping the board in ROM download mode via ``--after no-reset``).
6. Burns the security activation eFuses in a final ``espefuse`` batch:
   ``DIS_BOOT_REMAP=1``, ``DIS_LEGACY_SPI_BOOT=1``, ``DIS_DOWNLOAD_ICACHE=1``,
   ``DIS_DOWNLOAD_DCACHE=1``, ``DIS_DOWNLOAD_MANUAL_ENCRYPT=1``,
   ``HARD_DIS_JTAG=1``, ``SOFT_DIS_JTAG=1``, ``DIS_DOWNLOAD_MODE=1``,
   ``SPI_BOOT_CRYPT_CNT=7`` (permanent Release Flash Encryption ON),
   ``SECURE_BOOT_EN=1``, and ``write-protect-efuse RD_DIS``. This permanently
   disables ROM download on USB and UART0.
7. Prompts for ``RST`` and verifies post-lockdown state over CCID
   (``pqcard status``).
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, TextIO, cast

from . import bringup, export, keys, update
from .transport import CardUnavailable, open_card

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

PART0_OFFSET = 0x200000
PART0_SIZE = 0x100000
CONFIRM_PHRASE_PREFIX = "LOCKDOWN"

_SBV2_SIGNED_OFFSETS = frozenset({export.BOOTLOADER_OFFSET, export.APP_OTA0_OFFSET})
_REQUIRED_FLASH_OFFSETS = frozenset(
    {
        export.BOOTLOADER_OFFSET,
        export.PARTITION_TABLE_OFFSET,
        export.OTADATA_OFFSET,
        export.APP_OTA0_OFFSET,
    }
)
_REQUIRED_LOCKDOWN_SDKCONFIG = (
    "CONFIG_SECURE_BOOT=y",
    "CONFIG_SECURE_BOOT_V2_ENABLED=y",
    "CONFIG_SECURE_FLASH_ENC_ENABLED=y",
    "CONFIG_SECURE_FLASH_ENCRYPTION_AES256=y",
    "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y",
)
_SBV2_SIG_SECTOR_SIZE = 4096
_SBV2_SIG_MAGIC = 0xE7
_SBV2_SIG_VERSION = 0x02
# ESP32-S2 image header (24 bytes), segment header (8), and app descriptor (256).
_CUSTOM_APP_DESC_OFFSET = 24 + 8 + 256
_DOWNLOAD_STATUS_DESC = b"PQCARD DIS_DOWNLOAD_MODE status\0"

_HEX_MAC_RE = re.compile(r"^[0-9a-f]{12}$")


@dataclass(frozen=True)
class EfuseKeyBlockState:
    block_index: int
    purpose: str
    readable: bool
    writeable: bool
    purpose_writeable: bool
    is_zero: bool

    @property
    def name(self) -> str:
        return f"BLOCK_KEY{self.block_index}"

    @property
    def is_virgin(self) -> bool:
        return (
            self.purpose == "USER"
            and self.readable
            and self.writeable
            and self.purpose_writeable
            and self.is_zero
        )

    def is_locked_secret(self, expected_purpose: str) -> bool:
        return (
            self.purpose == expected_purpose
            and not self.readable
            and not self.writeable
            and not self.purpose_writeable
        )

    def is_locked_digest(self, expected_purpose: str) -> bool:
        return (
            self.purpose == expected_purpose
            and self.readable
            and not self.writeable
            and not self.purpose_writeable
            and not self.is_zero
        )


@dataclass(frozen=True)
class EfuseSummary:
    mac: str
    crypt_cnt: int
    secure_boot_enabled: bool
    security_download_enabled: bool
    download_mode_writeable: bool
    hard_dis_jtag: bool
    soft_dis_jtag: bool
    blocks: dict[int, EfuseKeyBlockState]
    sb_key_revoke: tuple[bool, bool, bool] = (False, False, False)

    @property
    def flash_encryption_enabled(self) -> bool:
        return (self.crypt_cnt & 0x07).bit_count() % 2 == 1


@dataclass(frozen=True)
class FlashSpec:
    """Firmware artifacts to sign, pre-encrypt, and flash during lockdown."""

    flash_pairs: tuple[tuple[str, Path], ...]
    flash_mode: str = "dio"
    flash_size: str = "4MB"
    flash_freq: str = "80m"


@dataclass(frozen=True)
class LockdownPlan:
    chip: str
    device_mac: str
    bundle_serial: str
    block_map: keys.BlockMapMeta
    summary: EfuseSummary
    flash_spec: FlashSpec
    burn_phase1_keys: bool = True
    erase_part0: bool = True


@dataclass(frozen=True)
class LockdownResult:
    plan: LockdownPlan
    post_summary: EfuseSummary | None
    ccid_status: bringup.StatusInfo | None


def normalize_serial(value: str) -> str:
    """Normalize a MAC/serial string for case- and separator-insensitive checks."""
    stripped = value.strip()
    if not stripped:
        raise ValueError("serial must not be empty")
    compact = re.sub(r"[:\-\s]", "", stripped).lower()
    if _HEX_MAC_RE.match(compact):
        return ":".join(compact[i : i + 2] for i in range(0, 12, 2))
    return stripped


def serials_match(left: str, right: str) -> bool:
    return normalize_serial(left) == normalize_serial(right)


def _extract_mac(raw_mac_entry: dict[str, object]) -> str:
    value = str(raw_mac_entry.get("value", "")).strip()
    token = value.split()[0] if value else ""
    if token:
        return normalize_serial(token)
    raw_val = str(raw_mac_entry.get("raw_value", "")).strip().lower()
    if raw_val.startswith("0x") and len(raw_val) == 14:
        return normalize_serial(raw_val[2:])
    raise ValueError(f"unable to parse MAC address from espefuse summary: {value!r}")


def _parse_int_field(entry: dict[str, object], name: str) -> int:
    raw = entry.get("raw_value")
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        return int(raw, 16) if raw.lower().startswith("0x") else int(raw)
    raise ValueError(f"missing integer raw_value for eFuse field {name}")


def _is_zero_key_block(entry: dict[str, object]) -> bool:
    raw = str(entry.get("raw_value", "")).strip().lower()
    if raw.startswith("0x"):
        digits = raw[2:]
        return bool(digits) and all(ch == "0" for ch in digits)
    value = str(entry.get("value", "")).strip()
    return bool(value) and all(ch in "0 " for ch in value)


def _as_entry_dict(value: object, name: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise TypeError(f"expected object for eFuse field {name}")
    return cast("dict[str, object]", value)


def parse_espefuse_summary(data: dict[str, object]) -> EfuseSummary:
    """Parse ``espefuse summary --format json`` output into :class:`EfuseSummary`."""
    if "MAC" not in data or "SPI_BOOT_CRYPT_CNT" not in data:
        raise ValueError("espefuse summary JSON is missing required ESP32-S2 fields")
    mac = _extract_mac(_as_entry_dict(data["MAC"], "MAC"))
    crypt_cnt = _parse_int_field(
        _as_entry_dict(data["SPI_BOOT_CRYPT_CNT"], "SPI_BOOT_CRYPT_CNT"),
        "SPI_BOOT_CRYPT_CNT",
    )
    sb_en = bool(
        _as_entry_dict(data.get("SECURE_BOOT_EN", {}), "SECURE_BOOT_EN").get("value")
    )
    sdm_en = bool(
        _as_entry_dict(
            data.get("ENABLE_SECURITY_DOWNLOAD", {}), "ENABLE_SECURITY_DOWNLOAD"
        ).get("value")
    )
    download_mode = _as_entry_dict(
        data.get("DIS_DOWNLOAD_MODE", {}), "DIS_DOWNLOAD_MODE"
    )
    hard_jtag = bool(
        _as_entry_dict(data.get("HARD_DIS_JTAG", {}), "HARD_DIS_JTAG").get("value")
    )
    soft_jtag = bool(
        _as_entry_dict(data.get("SOFT_DIS_JTAG", {}), "SOFT_DIS_JTAG").get("value")
    )
    revoke_0 = bool(
        _as_entry_dict(
            data.get("SECURE_BOOT_KEY_REVOKE0", {}), "SECURE_BOOT_KEY_REVOKE0"
        ).get("value")
    )
    revoke_1 = bool(
        _as_entry_dict(
            data.get("SECURE_BOOT_KEY_REVOKE1", {}), "SECURE_BOOT_KEY_REVOKE1"
        ).get("value")
    )
    revoke_2 = bool(
        _as_entry_dict(
            data.get("SECURE_BOOT_KEY_REVOKE2", {}), "SECURE_BOOT_KEY_REVOKE2"
        ).get("value")
    )

    blocks: dict[int, EfuseKeyBlockState] = {}
    for idx in range(6):
        blk_key = f"BLOCK_KEY{idx}"
        purp_key = f"KEY_PURPOSE_{idx}"
        if blk_key not in data or purp_key not in data:
            raise ValueError(
                f"espefuse summary JSON is missing {blk_key} or {purp_key}"
            )
        blk_entry = _as_entry_dict(data[blk_key], blk_key)
        purp_entry = _as_entry_dict(data[purp_key], purp_key)
        blocks[idx] = EfuseKeyBlockState(
            block_index=idx,
            purpose=str(purp_entry.get("value", "")),
            readable=bool(blk_entry.get("readable", False)),
            writeable=bool(blk_entry.get("writeable", False)),
            purpose_writeable=bool(purp_entry.get("writeable", False)),
            is_zero=_is_zero_key_block(blk_entry),
        )

    return EfuseSummary(
        mac=mac,
        crypt_cnt=crypt_cnt,
        secure_boot_enabled=sb_en,
        security_download_enabled=sdm_en,
        download_mode_writeable=bool(download_mode.get("writeable")),
        hard_dis_jtag=hard_jtag,
        soft_dis_jtag=soft_jtag,
        blocks=blocks,
        sb_key_revoke=(revoke_0, revoke_1, revoke_2),
    )


def resolve_flash_spec(*, build_dir: Path) -> FlashSpec:
    """Resolve and validate ``PQCARD_LOCKDOWN=1`` firmware images from ``build_dir``."""
    resolved_dir = build_dir.resolve()
    flash_args_path = resolved_dir / "flash_args"
    if not flash_args_path.is_file():
        raise ValueError(f"flash_args not found in build directory: {resolved_dir}")

    tokens = shlex.split(flash_args_path.read_text(encoding="utf-8"))
    flash_mode = "dio"
    flash_size = "4MB"
    flash_freq = "80m"
    pairs: list[tuple[str, Path]] = []
    seen_offsets: set[int] = set()
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in {"--flash_mode", "--flash-mode"} and i + 1 < len(tokens):
            flash_mode = tokens[i + 1]
            i += 2
        elif tok in {"--flash_size", "--flash-size"} and i + 1 < len(tokens):
            flash_size = tokens[i + 1]
            i += 2
        elif tok in {"--flash_freq", "--flash-freq"} and i + 1 < len(tokens):
            flash_freq = tokens[i + 1]
            i += 2
        elif tok.startswith("0x") and i + 1 < len(tokens):
            img_path = (resolved_dir / tokens[i + 1]).resolve()
            if not img_path.is_file():
                raise ValueError(
                    f"firmware image referenced by flash_args missing: {img_path}"
                )
            seen_offsets.add(int(tok, 16))
            pairs.append((tok, img_path))
            i += 2
        else:
            i += 1

    if not pairs:
        raise ValueError(f"no flash offset/file pairs found in {flash_args_path}")
    missing_offsets = sorted(_REQUIRED_FLASH_OFFSETS - seen_offsets)
    if missing_offsets:
        missing_str = ", ".join(f"0x{off:x}" for off in missing_offsets)
        raise ValueError(
            f"flash_args in {resolved_dir} is missing required lockdown offsets: "
            f"{missing_str}"
        )

    sdkconfig_path = resolved_dir / "sdkconfig"
    if sdkconfig_path.is_file():
        sdkconfig_lines = set(sdkconfig_path.read_text(encoding="utf-8").splitlines())
        for req in _REQUIRED_LOCKDOWN_SDKCONFIG:
            if req not in sdkconfig_lines:
                raise ValueError(
                    f"refusing lockdown with non-lockdown firmware in {resolved_dir}: "
                    f"sdkconfig missing {req}"
                )

    app_path = next(
        path for offset, path in pairs if int(offset, 16) == export.APP_OTA0_OFFSET
    )
    with app_path.open("rb") as app:
        app.seek(_CUSTOM_APP_DESC_OFFSET)
        if app.read(len(_DOWNLOAD_STATUS_DESC)) != _DOWNLOAD_STATUS_DESC:
            raise ValueError(
                "lockdown firmware must report DIS_DOWNLOAD_MODE over CCID; "
                "use a current lockdown firmware build"
            )

    return FlashSpec(
        flash_pairs=tuple(pairs),
        flash_mode=flash_mode,
        flash_size=flash_size,
        flash_freq=flash_freq,
    )


def _has_sbv2_signature_block(image_path: Path) -> bool:
    size = image_path.stat().st_size
    if size < _SBV2_SIG_SECTOR_SIZE or size % _SBV2_SIG_SECTOR_SIZE != 0:
        return False
    with image_path.open("rb") as fh:
        fh.seek(size - _SBV2_SIG_SECTOR_SIZE)
        header = fh.read(2)
    return (
        len(header) == 2
        and header[0] == _SBV2_SIG_MAGIC
        and header[1] == _SBV2_SIG_VERSION
    )


def _pad_to_16(data: bytes) -> bytes:
    rem = len(data) % 16
    if rem == 0:
        return data
    return data + (b"\xff" * (16 - rem))


def _prepare_signed_and_encrypted_flash_spec(
    flash_spec: FlashSpec,
    bundle: keys.KeyBundle,
    tmp_dir: Path,
) -> FlashSpec:
    """RSA-3072 sign/verify and XTS-AES-256 pre-encrypt all images in ``flash_spec``."""
    encrypted_pairs: list[tuple[str, Path]] = []
    for offset_str, img_path in flash_spec.flash_pairs:
        offset_val = int(offset_str, 16)
        plain_path = img_path
        if offset_val in _SBV2_SIGNED_OFFSETS:
            if _has_sbv2_signature_block(img_path):
                update.verify_rsa_secure_boot_v2(img_path, bundle.secure_boot_key)
                plain_path = img_path
            else:
                signed_out = tmp_dir / f"{offset_str}-{img_path.stem}-signed.bin"
                update.sign_rsa_secure_boot_v2(
                    img_path, bundle.secure_boot_key, signed_out
                )
                update.verify_rsa_secure_boot_v2(signed_out, bundle.secure_boot_key)
                plain_path = signed_out

            signed_size = plain_path.stat().st_size
            if (
                offset_val == export.BOOTLOADER_OFFSET
                and signed_size > export.MAX_SIGNED_BOOTLOADER_SIZE
            ):
                raise ValueError(
                    f"signed bootloader ({signed_size} B) exceeds "
                    f"{export.MAX_SIGNED_BOOTLOADER_SIZE} B budget before 0x10000"
                )
            if (
                offset_val == export.APP_OTA0_OFFSET
                and signed_size > export.MAX_SIGNED_APP_SIZE
            ):
                raise ValueError(
                    f"signed app ({signed_size} B) exceeds "
                    f"{export.MAX_SIGNED_APP_SIZE} B OTA slot"
                )

        raw = plain_path.read_bytes()
        padded = _pad_to_16(raw)
        if len(padded) != len(raw):
            padded_path = tmp_dir / f"{offset_str}-{plain_path.stem}-padded.bin"
            padded_path.write_bytes(padded)
            src_path = padded_path
        else:
            src_path = plain_path

        enc_out = tmp_dir / f"{offset_str}-{plain_path.stem}.enc.bin"
        update.encrypt_flash_data_xts_aes256(
            src_path, bundle.flash_encryption_key, offset_val, enc_out
        )
        verify_out = tmp_dir / f"{offset_str}-{plain_path.stem}.verify.bin"
        update.decrypt_flash_data_xts_aes256(
            enc_out, bundle.flash_encryption_key, offset_val, verify_out
        )
        if verify_out.read_bytes() != padded:
            raise ValueError(
                f"XTS-AES-256 round-trip verification failed for {plain_path.name} "
                f"at {offset_str}"
            )
        encrypted_pairs.append((offset_str, enc_out))

    return FlashSpec(
        flash_pairs=tuple(encrypted_pairs),
        flash_mode=flash_spec.flash_mode,
        flash_size=flash_spec.flash_size,
        flash_freq=flash_spec.flash_freq,
    )


def _phase1_blocks_state(
    summary: EfuseSummary, block_map: keys.BlockMapMeta
) -> tuple[bool, bool]:
    """Return ``(all_virgin, all_locked)`` for the Phase 1 HMAC + FE key blocks."""
    specs = (
        ("HMAC_UP", block_map["hmac_up"]),
        ("XTS_AES_256_KEY_1", block_map["flash_encryption_key_1"]),
        ("XTS_AES_256_KEY_2", block_map["flash_encryption_key_2"]),
    )
    all_virgin = True
    all_locked = True
    for role, idx in specs:
        blk = summary.blocks.get(idx)
        if blk is None:
            raise ValueError(f"missing eFuse block state for BLOCK_KEY{idx}")
        if not blk.is_virgin:
            all_virgin = False
        if not blk.is_locked_secret(role):
            all_locked = False
    return all_virgin, all_locked


def validate_lockdown_preconditions(
    bundle: keys.KeyBundle,
    summary: EfuseSummary,
    *,
    expected_serial: str | None = None,
) -> bool:
    """Validate device eFuse state and key bundle before burning anything.

    Returns ``True`` when Phase 1 HMAC + FE eFuses should be burned (virgin
    board), or ``False`` when Phase 1 eFuses are already locked
    (already-Phase-1-locked board upgrading to unified SBv2 + FE lockdown).
    """
    if bundle.chip != "esp32s2":
        raise ValueError(
            f"unsupported chip in key bundle: {bundle.chip!r} (expected 'esp32s2')"
        )
    block_map = bundle.metadata["block_map"]
    if dict(block_map) != keys.DEFAULT_BLOCK_MAP:
        raise ValueError(
            f"unexpected eFuse block map in device.json: {block_map!r} "
            f"(expected {keys.DEFAULT_BLOCK_MAP!r})"
        )
    if not serials_match(bundle.serial, summary.mac):
        raise ValueError(
            f"key bundle serial mismatch: bundle is for {bundle.serial!r}, "
            f"connected device MAC is {summary.mac!r}"
        )
    if expected_serial is not None and not serials_match(expected_serial, summary.mac):
        raise ValueError(
            f"--serial mismatch: got {expected_serial!r}, "
            f"connected device MAC is {summary.mac!r}"
        )
    if summary.crypt_cnt != 0:
        state = "odd/enabled" if summary.flash_encryption_enabled else "non-zero"
        raise ValueError(
            f"refusing lockdown: SPI_BOOT_CRYPT_CNT is {summary.crypt_cnt} ({state}); "
            "expected 0 (device must not already have flash encryption enabled)"
        )
    if summary.secure_boot_enabled:
        raise ValueError(
            "refusing lockdown: SECURE_BOOT_EN is already 1; "
            "secure boot is already permanently enabled"
        )
    if summary.security_download_enabled:
        raise ValueError(
            "refusing lockdown: ENABLE_SECURITY_DOWNLOAD is already 1; "
            "espefuse cannot burn keys in secure download mode"
        )
    if not summary.download_mode_writeable:
        raise ValueError("refusing lockdown: DIS_DOWNLOAD_MODE must be writable")

    fe_key = bundle.flash_encryption_key.read_bytes()
    if len(fe_key) != keys.FE_KEY_SIZE:
        raise ValueError(
            f"invalid flash_encryption_key.bin length {len(fe_key)} "
            f"(expected {keys.FE_KEY_SIZE})"
        )
    if not bundle.secure_boot_key.is_file():
        raise ValueError(
            f"secure boot signing key missing from bundle: {bundle.secure_boot_key}"
        )

    sb_idx = block_map["secure_boot_digest"]
    sb_blk = summary.blocks.get(sb_idx)
    if sb_blk is None:
        raise ValueError(f"missing eFuse block state for BLOCK_KEY{sb_idx}")
    if not sb_blk.is_virgin:
        raise ValueError(
            f"refusing lockdown: {sb_blk.name} (target for SECURE_BOOT_DIGEST0) "
            f"is not virgin (purpose={sb_blk.purpose}, readable={sb_blk.readable}, "
            f"writeable={sb_blk.writeable}, purpose_writeable={sb_blk.purpose_writeable}, "
            f"is_zero={sb_blk.is_zero})"
        )
    if summary.sb_key_revoke[0]:
        raise ValueError("refusing lockdown: SECURE_BOOT_KEY_REVOKE0 is already 1")

    all_virgin, all_locked = _phase1_blocks_state(summary, block_map)
    if not (all_virgin or all_locked):
        raise ValueError(
            "refusing lockdown: Phase 1 blocks (BLOCK_KEY1..3) are partially "
            "provisioned; expected either all virgin or all locked"
        )
    return all_virgin


def format_lockdown_plan(plan: LockdownPlan) -> str:
    bm = plan.block_map
    title = (
        "PQCARD Unified Lockdown Plan "
        "(HMAC + Secure Boot v2 + Release XTS-AES-256 Flash Encryption)"
    )
    board_state = (
        "virgin" if plan.burn_phase1_keys else "Phase-1-locked (BLOCK_KEY1..3 locked)"
    )
    lines = [
        title,
        "=" * len(title),
        f"Chip          : {plan.chip}",
        f"Device MAC    : {plan.device_mac}",
        f"Bundle serial : {plan.bundle_serial}",
        f"Board state   : {board_state}",
        f"CRYPT_CNT     : {plan.summary.crypt_cnt} -> 7 (Release XTS-AES-256 FE enabled)",
        f"SECURE_BOOT   : {'enabled' if plan.summary.secure_boot_enabled else 'disabled'} -> enabled (RSA-3072 v2)",
        "",
        "Provisioning sequence",
        "  1. Sign and verify bootloader & app (RSA-3072), then pre-encrypt and verify all 4 images (XTS-AES-256)",
    ]
    step = 2
    if plan.burn_phase1_keys:
        lines.extend(
            [
                f"  {step}. BLOCK_KEY{bm['hmac_up']} <- fresh random 32-byte key (HMAC_UP, rd/wr/purpose protected)",
                f"  {step + 1}. BLOCK_KEY{bm['flash_encryption_key_1']} <- flash_encryption_key.bin[0:32] (XTS_AES_256_KEY_1, rd/wr/purpose protected)",
                f"  {step + 2}. BLOCK_KEY{bm['flash_encryption_key_2']} <- flash_encryption_key.bin[32:64] (XTS_AES_256_KEY_2, rd/wr/purpose protected)",
            ]
        )
        step += 3
    else:
        lines.append(
            f"  (Phase 1 blocks BLOCK_KEY{bm['flash_encryption_key_1']}/"
            f"BLOCK_KEY{bm['flash_encryption_key_2']}/BLOCK_KEY{bm['hmac_up']} "
            "already locked; untouched)"
        )

    lines.extend(
        [
            f"  {step}. BLOCK_KEY{bm['secure_boot_digest']} <- RSA-3072 public-key digest (SECURE_BOOT_DIGEST0, wr/purpose protected, readable)",
            f"  {step + 1}. SECURE_BOOT_KEY_REVOKE1=1, SECURE_BOOT_KEY_REVOKE2=1 (revoke unused digest slots 1 & 2)",
        ]
    )
    step += 2

    lines.append(
        f"  {step}. Verify the key blocks and digest revocations via espefuse summary"
    )
    step += 1
    lines.append(
        f"  {step}. esptool erase-region 0x{PART0_OFFSET:x} 0x{PART0_SIZE:x} (wipe part0 so no plaintext sectors remain under FE)"
    )
    step += 1
    offsets = ", ".join(
        f"{off}={path.name}" for off, path in plan.flash_spec.flash_pairs
    )
    lines.append(
        f"  {step}. Flash and verify the images with esptool write-flash ({offsets}) [--after no-reset]"
    )
    step += 1
    lines.extend(
        [
            (
                f"  {step}. Final security activation batch: DIS_BOOT_REMAP=1, DIS_LEGACY_SPI_BOOT=1, "
                "DIS_DOWNLOAD_ICACHE=1, DIS_DOWNLOAD_DCACHE=1, DIS_DOWNLOAD_MANUAL_ENCRYPT=1, "
                "HARD_DIS_JTAG=1, SOFT_DIS_JTAG=1, DIS_DOWNLOAD_MODE=1, "
                "SPI_BOOT_CRYPT_CNT=7, SECURE_BOOT_EN=1, write-protect RD_DIS"
            ),
            "  WARNING: DIS_DOWNLOAD_MODE=1 permanently disables USB and UART0 ROM flashing and recovery!",
            "           SPI_BOOT_CRYPT_CNT=7 permanently enables Release XTS-AES-256 Flash Encryption!",
            "           CCID `pqcard update` is the only remaining firmware update path.",
        ]
    )
    step += 1
    lines.append(
        f"  {step}. Prompt for RST and verify post-lockdown state over CCID (pqcard status)"
    )
    return "\n".join(lines)


def _run_subprocess(cmd: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            list(cmd),
            check=True,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as error:
        raise ValueError(f"required tool not found: {cmd[0]}") from error
    except subprocess.CalledProcessError as error:
        stderr_str = cast("str | None", error.stderr) or ""
        stdout_str = cast("str | None", error.stdout) or ""
        detail = (stderr_str or stdout_str).strip()
        raise ValueError(
            f"{cmd[0]} failed (exit {error.returncode}): {detail}"
        ) from error


def _lost_rom_during_final_burn(error: ValueError) -> bool:
    cause = error.__cause__
    if not isinstance(cause, subprocess.CalledProcessError):
        return False
    stdout = cast("str | None", cause.stdout) or ""
    stderr = cast("str | None", cause.stderr) or ""
    return (
        "DIS_DOWNLOAD_MODE -> 1" in stdout
        and "Burn postponed eFuses from BLOCK0." in stdout
        and "in reconnect_chip" in stderr
    )


def wait_for_serial_port(
    port: str,
    *,
    timeout: float = 15.0,
    settle_seconds: float = 0.8,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Wait for an ESP32-S2 ROM USB CDC-ACM port to re-enumerate after reset."""
    if settle_seconds > 0:
        sleep_fn(settle_seconds)
    deadline = clock() + timeout
    while not Path(port).exists():
        if clock() >= deadline:
            raise ValueError(
                f"serial port {port} did not re-enumerate within {timeout:.1f}s "
                "after ROM USB reset"
            )
        sleep_fn(0.2)


def read_efuse_summary(
    port: str,
    *,
    runner: Callable[
        [Sequence[str]], subprocess.CompletedProcess[str]
    ] = _run_subprocess,
) -> EfuseSummary:
    with tempfile.TemporaryDirectory(prefix="pqcard-efuse-") as tmp:
        json_path = Path(tmp) / "summary.json"
        runner(
            [
                "espefuse",
                "--chip",
                "esp32s2",
                "--before",
                "no-reset",
                "--port",
                port,
                "summary",
                "--format",
                "json",
                "--file",
                str(json_path),
            ]
        )
        raw: object = json.loads(json_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise TypeError("unexpected espefuse JSON summary format")
    return parse_espefuse_summary(cast("dict[str, object]", raw))


def expected_confirm_phrase(device_mac: str) -> str:
    return f"{CONFIRM_PHRASE_PREFIX} {device_mac}"


def require_typed_confirmation(
    device_mac: str,
    *,
    confirm_phrase: str | None = None,
    input_fn: Callable[[str], str] = input,
) -> None:
    expected = expected_confirm_phrase(device_mac)
    if confirm_phrase is not None:
        if confirm_phrase.strip() != expected:
            raise ValueError(f"confirmation phrase mismatch: expected {expected!r}")
        return
    if not cast("TextIO", sys.stdin).isatty():
        raise ValueError(
            f"refusing irreversible eFuse burn in non-interactive session; "
            f"pass --confirm-phrase {expected!r}"
        )
    typed = input_fn(
        "WARNING: This will IRREVERSIBLY enable HMAC, Secure Boot v2 "
        "(SECURE_BOOT_EN=1), and Release XTS-AES-256 Flash Encryption "
        "(SPI_BOOT_CRYPT_CNT=7) on "
        f"{device_mac}, wiping part0 and permanently disabling USB and UART0 ROM flashing and recovery!\n"
        f"Type {expected!r} to continue: "
    )
    if typed.strip() != expected:
        raise ValueError("lockdown cancelled (confirmation phrase did not match)")


def _try_query_ccid_status(
    reader_name: str | None,
) -> tuple[bringup.StatusInfo | None, Exception | None]:
    try:
        with open_card(reader_name) as connection:
            return bringup.query_status(connection), None
    except (CardUnavailable, ValueError, OSError) as exc:
        return None, exc


def _wait_for_ccid_status(
    *,
    reader_name: str | None = None,
    timeout: float = 30.0,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> bringup.StatusInfo:
    deadline = clock() + timeout
    last_error: Exception | None = None
    while clock() < deadline:
        status, err = _try_query_ccid_status(reader_name)
        if status is not None:
            return status
        last_error = err
        sleep_fn(0.5)
    raise ValueError(f"timed out waiting for CCID status after lockdown ({last_error})")


def verify_post_lockdown_ccid_status(status: bringup.StatusInfo) -> None:
    """Assert that post-reboot CCID status confirms full SBv2 + FE lockdown."""
    sec = status.security
    if sec is None:
        raise ValueError("post-lockdown CCID status missing security extension")
    if not sec.lockdown_build:
        raise ValueError(
            f"expected lockdown build after lockdown, got build={sec.build_flavor}"
        )
    if sec.crypt_cnt != 7 or not sec.flash_encryption_enabled:
        raise ValueError(
            f"expected SPI_BOOT_CRYPT_CNT=7 (enabled), got crypt_cnt={sec.crypt_cnt}"
        )
    if not sec.secure_boot_enabled:
        raise ValueError("expected secure_boot=enabled after lockdown")
    if sec.sb_digest_present != (True, False, False) or sec.sb_digest_revoked != (
        False,
        True,
        True,
    ):
        raise ValueError(
            "unexpected Secure Boot digest state after lockdown: "
            f"present={sec.sb_digest_present}, revoked={sec.sb_digest_revoked}"
        )
    if sec.download_mode_disabled is not True:
        raise ValueError("expected DIS_DOWNLOAD_MODE=1 after lockdown")
    if not (sec.hard_dis_jtag and sec.soft_dis_jtag):
        raise ValueError(
            f"expected jtag=hard+soft-disabled after lockdown, got {sec.jtag_state}"
        )


def execute_lockdown(
    *,
    keys_path: Path,
    port: str,
    confirm: bool,
    build_dir: Path,
    serial: str | None = None,
    confirm_phrase: str | None = None,
    identity: Path | None = None,
    verify_ccid: bool = True,
    reader_name: str | None = None,
    port_timeout: float = 15.0,
    reconnect_timeout: float = 60.0,
    runner: Callable[
        [Sequence[str]], subprocess.CompletedProcess[str]
    ] = _run_subprocess,
    wait_port_fn: Callable[[str], None] | None = None,
    input_fn: Callable[[str], str] = input,
    ccid_status_fn: Callable[[], bringup.StatusInfo] | None = None,
    progress_fn: Callable[[str], None] | None = None,
) -> LockdownResult:
    """Inspect, validate, plan, and (when ``confirm=True``) execute unified lockdown."""
    flash_spec = resolve_flash_spec(build_dir=build_dir)
    if confirm and serial is None:
        raise ValueError("--confirm requires --serial <DEVICE_MAC>")

    def _emit(message: str) -> None:
        if progress_fn is not None:
            progress_fn(message)

    def _default_port_wait(dev: str) -> None:
        wait_for_serial_port(dev, timeout=port_timeout)

    port_wait: Callable[[str], None] = (
        wait_port_fn if wait_port_fn is not None else _default_port_wait
    )

    with keys.open_key_bundle(keys_path, identity=identity) as bundle:
        summary = read_efuse_summary(port, runner=runner)
        burn_phase1 = validate_lockdown_preconditions(
            bundle, summary, expected_serial=serial
        )
        plan = LockdownPlan(
            chip=bundle.chip,
            device_mac=summary.mac,
            bundle_serial=bundle.serial,
            block_map=bundle.metadata["block_map"],
            summary=summary,
            flash_spec=flash_spec,
            burn_phase1_keys=burn_phase1,
            erase_part0=True,
        )
        if not confirm:
            return LockdownResult(plan=plan, post_summary=None, ccid_status=None)

        require_typed_confirmation(
            summary.mac,
            confirm_phrase=confirm_phrase,
            input_fn=input_fn,
        )

        bm = plan.block_map
        post_summary: EfuseSummary | None = None

        with tempfile.TemporaryDirectory(prefix="pqcard-lockdown-") as tmp:
            os.chmod(tmp, 0o700)
            tmp_dir = Path(tmp)

            _emit(
                "Signing/verifying firmware (RSA-3072) and pre-encrypting "
                "all 4 images (XTS-AES-256) before burning any eFuses..."
            )
            encrypted_spec = _prepare_signed_and_encrypted_flash_spec(
                flash_spec, bundle, tmp_dir
            )

            # Wait for ESP32-S2 ROM USB CDC-ACM re-enumeration after summary closed port.
            port_wait(port)

            if plan.burn_phase1_keys:
                fe_key = bundle.flash_encryption_key.read_bytes()
                _emit(
                    f"Burning HMAC + FE key eFuses: BLOCK_KEY{bm['hmac_up']} (HMAC_UP), "
                    f"BLOCK_KEY{bm['flash_encryption_key_1']}/"
                    f"BLOCK_KEY{bm['flash_encryption_key_2']} (XTS_AES_256_KEY_1/2)..."
                )
                hmac_path = tmp_dir / "hmac_up.bin"
                fe1_path = tmp_dir / "fe_key_1.bin"
                fe2_path = tmp_dir / "fe_key_2.bin"
                hmac_path.write_bytes(secrets.token_bytes(32))
                fe1_path.write_bytes(fe_key[:32])
                fe2_path.write_bytes(fe_key[32:64])
                for p in (hmac_path, fe1_path, fe2_path):
                    os.chmod(p, 0o600)

                runner(
                    [
                        "espefuse",
                        "--chip",
                        "esp32s2",
                        "--before",
                        "no-reset",
                        "--port",
                        port,
                        "--do-not-confirm",
                        "burn-key",
                        f"BLOCK_KEY{bm['hmac_up']}",
                        str(hmac_path),
                        "HMAC_UP",
                        f"BLOCK_KEY{bm['flash_encryption_key_1']}",
                        str(fe1_path),
                        "XTS_AES_256_KEY_1",
                        f"BLOCK_KEY{bm['flash_encryption_key_2']}",
                        str(fe2_path),
                        "XTS_AES_256_KEY_2",
                    ]
                )
                port_wait(port)

            _emit(
                f"Burning Secure Boot digest BLOCK_KEY{bm['secure_boot_digest']} "
                "(SECURE_BOOT_DIGEST0) and revoking unused digest slots 1 & 2..."
            )
            runner(
                [
                    "espefuse",
                    "--chip",
                    "esp32s2",
                    "--before",
                    "no-reset",
                    "--port",
                    port,
                    "--do-not-confirm",
                    "burn-key-digest",
                    f"BLOCK_KEY{bm['secure_boot_digest']}",
                    str(bundle.secure_boot_key),
                    "SECURE_BOOT_DIGEST0",
                    "burn-efuse",
                    "SECURE_BOOT_KEY_REVOKE1",
                    "1",
                    "SECURE_BOOT_KEY_REVOKE2",
                    "1",
                ]
            )
            port_wait(port)

            _emit("Verifying key blocks via espefuse summary before flashing...")
            post_summary = read_efuse_summary(port, runner=runner)
            if post_summary.crypt_cnt != 0:
                raise ValueError(
                    f"unexpected pre-activation SPI_BOOT_CRYPT_CNT={post_summary.crypt_cnt}"
                )
            if post_summary.secure_boot_enabled:
                raise ValueError("unexpected pre-activation SECURE_BOOT_EN=1")
            _, phase1_locked = _phase1_blocks_state(post_summary, bm)
            if not phase1_locked:
                raise ValueError(
                    "post-burn Phase 1 blocks (BLOCK_KEY1..3) are not locked"
                )
            sb_post = post_summary.blocks[bm["secure_boot_digest"]]
            if not sb_post.is_locked_digest("SECURE_BOOT_DIGEST0"):
                raise ValueError(
                    f"post-burn {sb_post.name} is not a locked SECURE_BOOT_DIGEST0"
                )
            if post_summary.sb_key_revoke != (False, True, True):
                raise ValueError(
                    "unexpected post-burn SECURE_BOOT_KEY_REVOKE state: "
                    f"{post_summary.sb_key_revoke}"
                )

            _emit(f"Erasing part0 (0x{PART0_OFFSET:x}, 0x{PART0_SIZE:x} bytes)...")
            port_wait(port)
            runner(
                [
                    "esptool",
                    "--chip",
                    "esp32s2",
                    "--port",
                    port,
                    "--before",
                    "no-reset",
                    "--after",
                    "no-reset",
                    "erase-region",
                    f"0x{PART0_OFFSET:x}",
                    f"0x{PART0_SIZE:x}",
                ]
            )

            _emit(
                "Flashing signed + XTS-AES-256 pre-encrypted PQCARD_LOCKDOWN=1 "
                "firmware..."
            )
            flash_cmd: list[str] = [
                "esptool",
                "--chip",
                "esp32s2",
                "--port",
                port,
                "--before",
                "no-reset",
                "--after",
                "no-reset",
                "write-flash",
                "--flash-mode",
                encrypted_spec.flash_mode,
                "--flash-size",
                encrypted_spec.flash_size,
                "--flash-freq",
                encrypted_spec.flash_freq,
            ]
            for offset, img_path in encrypted_spec.flash_pairs:
                flash_cmd.extend([offset, str(img_path)])
            runner(flash_cmd)

            _emit(
                "Burning final security activation batch (DIS_BOOT_REMAP, "
                "DIS_LEGACY_SPI_BOOT, DIS_DOWNLOAD_ICACHE, DIS_DOWNLOAD_DCACHE, "
                "DIS_DOWNLOAD_MANUAL_ENCRYPT, HARD_DIS_JTAG, SOFT_DIS_JTAG, "
                "DIS_DOWNLOAD_MODE=1, SPI_BOOT_CRYPT_CNT=7, SECURE_BOOT_EN=1, "
                "write-protect RD_DIS)..."
            )
            activation_cmd = [
                "espefuse",
                "--chip",
                "esp32s2",
                "--before",
                "no-reset",
                "--port",
                port,
                "--do-not-confirm",
                "burn-efuse",
                "DIS_BOOT_REMAP",
                "1",
                "DIS_LEGACY_SPI_BOOT",
                "1",
                "DIS_DOWNLOAD_ICACHE",
                "1",
                "DIS_DOWNLOAD_DCACHE",
                "1",
                "DIS_DOWNLOAD_MANUAL_ENCRYPT",
                "1",
                "HARD_DIS_JTAG",
                "1",
                "SOFT_DIS_JTAG",
                "1",
                "DIS_DOWNLOAD_MODE",
                "1",
                "SPI_BOOT_CRYPT_CNT",
                "7",
                "SECURE_BOOT_EN",
                "1",
                "write-protect-efuse",
                "RD_DIS",
            ]
            try:
                runner(activation_cmd)
            except ValueError as error:
                # The ROM can close before espefuse reads back its last write.
                if not verify_ccid or not _lost_rom_during_final_burn(error):
                    raise
                _emit(
                    "ROM disconnected during final eFuse readback. Verifying over CCID."
                )

    ccid_status: bringup.StatusInfo | None = None
    if verify_ccid:
        _emit(
            "Press the RST button (or unplug/replug USB) to exit ROM download "
            f"mode and boot the encrypted firmware (waiting up to "
            f"{reconnect_timeout:.0f}s for CCID)..."
        )
        if ccid_status_fn is not None:
            ccid_status = ccid_status_fn()
        else:
            ccid_status = _wait_for_ccid_status(
                reader_name=reader_name,
                timeout=reconnect_timeout,
            )
        verify_post_lockdown_ccid_status(ccid_status)

    return LockdownResult(
        plan=plan,
        post_summary=post_summary,
        ccid_status=ccid_status,
    )
