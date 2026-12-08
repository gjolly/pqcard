"""Phase 1 and Phase 2 eFuse provisioning and lockdown workflow (``pqcard lockdown``).

Inspects the target ESP32-S2 via ``espefuse``, validates the owner's per-device
:class:`~pqcard.keys.KeyBundle`, prints an explicit plan (``--plan``), and—only
after ``--confirm``, device serial verification, and a typed confirmation
phrase—executes one of three staged provisioning steps (``--stage``):

* ``phase1`` (default): burns ``BLOCK_KEY3`` (fresh random 32-byte ``HMAC_UP``,
  rd/wr/purpose protected) and ``BLOCK_KEY1``/``BLOCK_KEY2`` (the bundle's
  64-byte XTS-AES-256 FE key, rd/wr/purpose protected, keeping
  ``SPI_BOOT_CRYPT_CNT == 0``), wipes ``part0``, and flashes the lockdown
  firmware.
* ``2a`` (Phase 2a — Secure Boot digest + signed firmware rehearsal): supports
  both already-Phase-1-locked boards and virgin boards. Burns ``BLOCK_KEY0``
  (``SECURE_BOOT_DIGEST0``, write-protected, readable) from the bundle's
  RSA-3072 signing key, revokes unused digest slots 1 and 2
  (``SECURE_BOOT_KEY_REVOKE1=1``, ``SECURE_BOOT_KEY_REVOKE2=1``), and flashes
  the RSA-3072-signed ``PQCARD_LOCKDOWN=1`` firmware while keeping
  ``SECURE_BOOT_EN == 0`` and ``SPI_BOOT_CRYPT_CNT == 0`` so the pre-gate can
  be verified before locking out USB ROM download.
* ``2b`` (Phase 2b — irreversible Secure Boot enablement): requires Stage 2a to
  be complete, then burns ``DIS_BOOT_REMAP``, ``DIS_LEGACY_SPI_BOOT``,
  ``HARD_DIS_JTAG``, ``SOFT_DIS_JTAG``, ``ENABLE_SECURITY_DOWNLOAD``,
  ``SECURE_BOOT_EN``, and write-protects ``RD_DIS`` in a single atomic
  ``espefuse`` batch (never burning ``DIS_DOWNLOAD_MODE`` or enabling Flash
  Encryption), and verifies the booted device over CCID via ``pqcard status``.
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
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Literal, TextIO, cast

from . import bringup, keys, update
from .transport import CardUnavailable, open_card

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

PART0_OFFSET = 0x200000
PART0_SIZE = 0x100000
CONFIRM_PHRASE_PREFIX = "LOCKDOWN"
LockdownStage = Literal["phase1", "2a", "2b"]
VALID_STAGES: tuple[LockdownStage, ...] = ("phase1", "2a", "2b")

_STAGE_CONFIRM_PREFIX: dict[LockdownStage, str] = {
    "phase1": "LOCKDOWN",
    "2a": "LOCKDOWN-2A",
    "2b": "LOCKDOWN-2B",
}

_SBV2_SIGNED_OFFSETS = frozenset({0x1000, 0x20000, 0x300000})
_SBV2_SIG_SECTOR_SIZE = 4096
_SBV2_SIG_MAGIC = 0xE7
_SBV2_SIG_VERSION = 0x02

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
    hard_dis_jtag: bool
    soft_dis_jtag: bool
    blocks: dict[int, EfuseKeyBlockState]
    sb_key_revoke: tuple[bool, bool, bool] = (False, False, False)

    @property
    def flash_encryption_enabled(self) -> bool:
        return (self.crypt_cnt & 0x07).bit_count() % 2 == 1


@dataclass(frozen=True)
class FlashSpec:
    """Firmware artifacts to flash after burning eFuses."""

    flash_pairs: tuple[tuple[str, Path], ...]
    flash_mode: str = "dio"
    flash_size: str = "4MB"
    flash_freq: str = "80m"
    requires_sb_signing: bool = False


@dataclass(frozen=True)
class LockdownPlan:
    chip: str
    device_mac: str
    bundle_serial: str
    block_map: keys.BlockMapMeta
    summary: EfuseSummary
    flash_spec: FlashSpec | None
    stage: LockdownStage = "phase1"
    burn_phase1_keys: bool = True
    erase_part0: bool = True
    burn_secure_boot_digest: bool = False
    revoke_unused_sb_digests: bool = False
    enable_secure_boot: bool = False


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
        hard_dis_jtag=hard_jtag,
        soft_dis_jtag=soft_jtag,
        blocks=blocks,
        sb_key_revoke=(revoke_0, revoke_1, revoke_2),
    )


def resolve_flash_spec(
    *,
    build_dir: Path | None = None,
    flash_image: Path | None = None,
) -> FlashSpec | None:
    """Resolve firmware images to flash from ``--build-dir`` or ``--flash-image``."""
    if build_dir is not None and flash_image is not None:
        raise ValueError("specify at most one of --build-dir or --flash-image")
    if flash_image is not None:
        resolved = flash_image.resolve()
        if not resolved.is_file():
            raise ValueError(f"flash image not found: {resolved}")
        return FlashSpec(flash_pairs=(("0x0", resolved),))
    if build_dir is None:
        return None

    resolved_dir = build_dir.resolve()
    flash_args_path = resolved_dir / "flash_args"
    if not flash_args_path.is_file():
        raise ValueError(f"flash_args not found in build directory: {resolved_dir}")

    tokens = shlex.split(flash_args_path.read_text(encoding="utf-8"))
    flash_mode = "dio"
    flash_size = "4MB"
    flash_freq = "80m"
    pairs: list[tuple[str, Path]] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--flash_mode" and i + 1 < len(tokens):
            flash_mode = tokens[i + 1]
            i += 2
        elif tok == "--flash_size" and i + 1 < len(tokens):
            flash_size = tokens[i + 1]
            i += 2
        elif tok == "--flash_freq" and i + 1 < len(tokens):
            flash_freq = tokens[i + 1]
            i += 2
        elif tok.startswith("0x") and i + 1 < len(tokens):
            img_path = (resolved_dir / tokens[i + 1]).resolve()
            if not img_path.is_file():
                raise ValueError(
                    f"firmware image referenced by flash_args missing: {img_path}"
                )
            pairs.append((tok, img_path))
            i += 2
        else:
            i += 1
    if not pairs:
        raise ValueError(f"no flash offset/file pairs found in {flash_args_path}")
    sdkconfig_path = resolved_dir / "sdkconfig"
    requires_sb_signing = False
    if sdkconfig_path.is_file():
        sdkconfig_lines = sdkconfig_path.read_text(encoding="utf-8").splitlines()
        requires_sb_signing = "CONFIG_SECURE_BOOT_V2_ENABLED=y" in sdkconfig_lines
    return FlashSpec(
        flash_pairs=tuple(pairs),
        flash_mode=flash_mode,
        flash_size=flash_size,
        flash_freq=flash_freq,
        requires_sb_signing=requires_sb_signing,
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


def _prepare_signed_flash_spec(
    flash_spec: FlashSpec,
    bundle: keys.KeyBundle,
    tmp_dir: Path,
    *,
    force_sign: bool = False,
) -> FlashSpec:
    """Sign (or verify) bootloader/app images in ``flash_spec`` for Secure Boot v2."""
    if not (flash_spec.requires_sb_signing or force_sign):
        return flash_spec
    signed_pairs: list[tuple[str, Path]] = []
    for offset_str, img_path in flash_spec.flash_pairs:
        offset_val = int(offset_str, 16)
        if offset_val in _SBV2_SIGNED_OFFSETS:
            if _has_sbv2_signature_block(img_path):
                update.verify_rsa_secure_boot_v2(img_path, bundle.secure_boot_key)
                signed_pairs.append((offset_str, img_path))
            else:
                signed_out = tmp_dir / f"{offset_str}-{img_path.stem}-signed.bin"
                update.sign_rsa_secure_boot_v2(
                    img_path, bundle.secure_boot_key, signed_out
                )
                update.verify_rsa_secure_boot_v2(signed_out, bundle.secure_boot_key)
                signed_pairs.append((offset_str, signed_out))
        else:
            signed_pairs.append((offset_str, img_path))
    return FlashSpec(
        flash_pairs=tuple(signed_pairs),
        flash_mode=flash_spec.flash_mode,
        flash_size=flash_spec.flash_size,
        flash_freq=flash_spec.flash_freq,
        requires_sb_signing=flash_spec.requires_sb_signing,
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
    stage: LockdownStage = "phase1",
) -> bool:
    """Validate device eFuse state and key bundle before burning anything.

    Returns ``True`` when Phase 1 HMAC + FE eFuses should be burned (virgin
    board), or ``False`` when Phase 1 eFuses are already locked (Stage 2a/2b on
    an already-Phase-1-locked board).
    """
    if stage not in VALID_STAGES:
        raise ValueError(f"unsupported lockdown stage: {stage!r}")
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
            "expected 0 (flash encryption must remain disabled)"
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

    fe_key = bundle.flash_encryption_key.read_bytes()
    if len(fe_key) != keys.FE_KEY_SIZE:
        raise ValueError(
            f"invalid flash_encryption_key.bin length {len(fe_key)} "
            f"(expected {keys.FE_KEY_SIZE})"
        )

    sb_idx = block_map["secure_boot_digest"]
    sb_blk = summary.blocks.get(sb_idx)
    if sb_blk is None:
        raise ValueError(f"missing eFuse block state for BLOCK_KEY{sb_idx}")

    all_virgin, all_locked = _phase1_blocks_state(summary, block_map)

    if stage == "phase1":
        if not all_virgin:
            for role, idx in (
                ("HMAC_UP", block_map["hmac_up"]),
                ("XTS_AES_256_KEY_1", block_map["flash_encryption_key_1"]),
                ("XTS_AES_256_KEY_2", block_map["flash_encryption_key_2"]),
            ):
                blk = summary.blocks[idx]
                if not blk.is_virgin:
                    raise ValueError(
                        f"refusing lockdown: {blk.name} (target for {role}) is not virgin "
                        f"(purpose={blk.purpose}, readable={blk.readable}, "
                        f"writeable={blk.writeable}, purpose_writeable={blk.purpose_writeable}, "
                        f"is_zero={blk.is_zero})"
                    )
        return True

    if not bundle.secure_boot_key.is_file():
        raise ValueError(
            f"secure boot signing key missing from bundle: {bundle.secure_boot_key}"
        )

    if stage == "2a":
        if not (all_virgin or all_locked):
            raise ValueError(
                "refusing Stage 2a lockdown: Phase 1 blocks (BLOCK_KEY1..3) are "
                "partially provisioned; expected either all virgin or all locked"
            )
        if not sb_blk.is_virgin:
            raise ValueError(
                f"refusing Stage 2a lockdown: {sb_blk.name} (target for SECURE_BOOT_DIGEST0) "
                f"is not virgin (purpose={sb_blk.purpose}, readable={sb_blk.readable}, "
                f"writeable={sb_blk.writeable}, purpose_writeable={sb_blk.purpose_writeable}, "
                f"is_zero={sb_blk.is_zero})"
            )
        if summary.sb_key_revoke[0]:
            raise ValueError(
                "refusing Stage 2a lockdown: SECURE_BOOT_KEY_REVOKE0 is already 1"
            )
        return all_virgin

    # Stage 2b requires Stage 2a to be complete.
    if not all_locked:
        raise ValueError(
            "refusing Stage 2b lockdown: Phase 1 HMAC_UP / FE eFuses are not locked; "
            "run Stage 2a first"
        )
    if not sb_blk.is_locked_digest("SECURE_BOOT_DIGEST0"):
        raise ValueError(
            f"refusing Stage 2b lockdown: {sb_blk.name} is not a locked "
            f"SECURE_BOOT_DIGEST0 (purpose={sb_blk.purpose}, readable={sb_blk.readable}, "
            f"writeable={sb_blk.writeable}, purpose_writeable={sb_blk.purpose_writeable}); "
            "run Stage 2a first"
        )
    if summary.sb_key_revoke != (False, True, True):
        raise ValueError(
            "refusing Stage 2b lockdown: expected SECURE_BOOT_KEY_REVOKE0=0 and "
            "SECURE_BOOT_KEY_REVOKE1=1, SECURE_BOOT_KEY_REVOKE2=1 "
            f"(got {summary.sb_key_revoke}); run Stage 2a first"
        )
    return False


def format_lockdown_plan(plan: LockdownPlan) -> str:
    bm = plan.block_map
    if plan.stage == "phase1":
        title = "PQCARD Phase 1 Lockdown Plan (HMAC eFuse root + reserved FE key)"
    elif plan.stage == "2a":
        title = (
            "PQCARD Phase 2a Lockdown Plan (Secure Boot v2 digest + signed rehearsal)"
        )
    else:
        title = "PQCARD Phase 2b Lockdown Plan (IRREVERSIBLE Secure Boot v2 enablement)"
    lines = [
        title,
        "=" * len(title),
        f"Stage         : {plan.stage}",
        f"Chip          : {plan.chip}",
        f"Device MAC    : {plan.device_mac}",
        f"Bundle serial : {plan.bundle_serial}",
        f"CRYPT_CNT     : {plan.summary.crypt_cnt} (flash encryption stays DISABLED)",
        f"SECURE_BOOT   : {'enabled' if plan.summary.secure_boot_enabled else 'disabled'}",
        "",
        "Planned irreversible eFuse burns:",
    ]
    step = 1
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

    if plan.stage == "phase1":
        lines.append(
            f"  {step}. BLOCK_KEY{bm['secure_boot_digest']} <- untouched (reserved for SECURE_BOOT_DIGEST0 in Stage 2a)"
        )
        step += 1
    elif plan.stage == "2a":
        lines.extend(
            [
                f"  {step}. BLOCK_KEY{bm['secure_boot_digest']} <- RSA-3072 public-key digest (SECURE_BOOT_DIGEST0, wr/purpose protected, readable)",
                f"  {step + 1}. SECURE_BOOT_KEY_REVOKE1=1, SECURE_BOOT_KEY_REVOKE2=1 (revoke unused digest slots 1 & 2)",
                "  (SECURE_BOOT_EN stays 0 so pre-gate verification can run before disabling ROM USB download)",
            ]
        )
        step += 2
    else:
        lines.extend(
            [
                f"  {step}. DIS_BOOT_REMAP=1, DIS_LEGACY_SPI_BOOT=1, HARD_DIS_JTAG=1, SOFT_DIS_JTAG=1",
                f"  {step + 1}. ENABLE_SECURITY_DOWNLOAD=1, SECURE_BOOT_EN=1, write-protect RD_DIS (single atomic batch)",
                "  WARNING: SECURE_BOOT_EN=1 permanently disables ESP32-S2 ROM USB download!",
                "           On LOLIN S2 Mini (no exposed UART0), CCID `pqcard update` is the only remaining update path.",
                "           DIS_DOWNLOAD_MODE is NOT burned; SPI_BOOT_CRYPT_CNT remains 0.",
            ]
        )
        step += 2

    lines.append("")
    lines.append("Planned flash / verification operations:")
    if plan.erase_part0:
        lines.append(
            f"  {step}. esptool erase-region 0x{PART0_OFFSET:x} 0x{PART0_SIZE:x} (wipe part0 software-rooted storage)"
        )
        step += 1
    if plan.flash_spec is not None:
        offsets = ", ".join(
            f"{off}={path.name}" for off, path in plan.flash_spec.flash_pairs
        )
        sign_note = (
            " (auto-signed with bundle RSA-3072 key)"
            if (plan.flash_spec.requires_sb_signing or plan.stage == "2a")
            else ""
        )
        lines.append(
            f"  {step}. esptool write-flash ({offsets}){sign_note} + hard-reset"
        )
        step += 1
    elif plan.stage != "2b":
        lines.append(
            f"  {step}. (no firmware image specified; skipping esptool write-flash)"
        )
        step += 1
    lines.append(f"  {step}. Verify post-lockdown state over CCID (pqcard status)")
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


def expected_confirm_phrase(device_mac: str, *, stage: LockdownStage = "phase1") -> str:
    prefix = _STAGE_CONFIRM_PREFIX[stage]
    return f"{prefix} {device_mac}"


def require_typed_confirmation(
    device_mac: str,
    *,
    stage: LockdownStage = "phase1",
    confirm_phrase: str | None = None,
    input_fn: Callable[[str], str] = input,
) -> None:
    expected = expected_confirm_phrase(device_mac, stage=stage)
    if confirm_phrase is not None:
        if confirm_phrase.strip() != expected:
            raise ValueError(f"confirmation phrase mismatch: expected {expected!r}")
        return
    if not cast("TextIO", sys.stdin).isatty():
        raise ValueError(
            f"refusing irreversible eFuse burn in non-interactive session; "
            f"pass --confirm-phrase {expected!r}"
        )
    extra_warning = ""
    if stage == "2b":
        extra_warning = "WARNING: SECURE_BOOT_EN=1 permanently disables ESP32-S2 USB ROM download!\n"
    typed = input_fn(
        f"{extra_warning}"
        f"This will IRREVERSIBLY burn eFuses on {device_mac} (stage={stage}).\n"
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


def execute_lockdown(
    *,
    keys_path: Path,
    port: str,
    confirm: bool,
    stage: LockdownStage = "phase1",
    serial: str | None = None,
    confirm_phrase: str | None = None,
    identity: Path | None = None,
    build_dir: Path | None = None,
    flash_image: Path | None = None,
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
    """Inspect, validate, plan, and (when ``confirm=True``) execute lockdown."""
    if stage not in VALID_STAGES:
        raise ValueError(f"unsupported lockdown stage: {stage!r}")
    flash_spec = resolve_flash_spec(build_dir=build_dir, flash_image=flash_image)
    if stage == "2b" and flash_spec is not None:
        raise ValueError(
            "Stage 2b does not flash firmware; flash and rehearse the signed "
            "image in Stage 2a first"
        )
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
            bundle, summary, expected_serial=serial, stage=stage
        )
        plan = LockdownPlan(
            chip=bundle.chip,
            device_mac=summary.mac,
            bundle_serial=bundle.serial,
            block_map=bundle.metadata["block_map"],
            summary=summary,
            flash_spec=flash_spec,
            stage=stage,
            burn_phase1_keys=burn_phase1,
            erase_part0=burn_phase1,
            burn_secure_boot_digest=(stage == "2a"),
            revoke_unused_sb_digests=(stage == "2a"),
            enable_secure_boot=(stage == "2b"),
        )
        if not confirm:
            return LockdownResult(plan=plan, post_summary=None, ccid_status=None)

        require_typed_confirmation(
            summary.mac,
            stage=stage,
            confirm_phrase=confirm_phrase,
            input_fn=input_fn,
        )

        # Wait for ESP32-S2 ROM USB CDC-ACM re-enumeration after summary closed port.
        port_wait(port)

        bm = plan.block_map
        post_summary: EfuseSummary | None = None

        if plan.burn_phase1_keys:
            fe_key = bundle.flash_encryption_key.read_bytes()
            _emit(
                f"Burning Phase 1 eFuses: BLOCK_KEY{bm['hmac_up']} (HMAC_UP), "
                f"BLOCK_KEY{bm['flash_encryption_key_1']}/"
                f"BLOCK_KEY{bm['flash_encryption_key_2']} (XTS_AES_256_KEY_1/2)..."
            )
            with tempfile.TemporaryDirectory(prefix="pqcard-burn-") as tmp:
                os.chmod(tmp, 0o700)
                tmp_dir = Path(tmp)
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

        if stage == "2a":
            _emit(
                f"Burning Stage 2a eFuses: BLOCK_KEY{bm['secure_boot_digest']} "
                "(SECURE_BOOT_DIGEST0) and revoking digest slots 1 & 2 "
                "(keeping SECURE_BOOT_EN=0)..."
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

        if stage in {"phase1", "2a"}:
            _emit("eFuse burn succeeded; verifying post-burn espefuse summary...")
            post_summary = read_efuse_summary(port, runner=runner)
            if post_summary.crypt_cnt != 0:
                raise ValueError(
                    f"unexpected post-burn SPI_BOOT_CRYPT_CNT={post_summary.crypt_cnt}"
                )
            if post_summary.secure_boot_enabled:
                raise ValueError(
                    "unexpected post-burn SECURE_BOOT_EN=1 in pre-enablement stage"
                )
            if stage == "2a":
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

            if plan.erase_part0:
                _emit(f"Wiping part0 (0x{PART0_OFFSET:x}, 0x{PART0_SIZE:x} bytes)...")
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
                        "no-reset" if flash_spec is not None else "hard-reset",
                        "erase-region",
                        f"0x{PART0_OFFSET:x}",
                        f"0x{PART0_SIZE:x}",
                    ]
                )

            if flash_spec is not None:
                if not plan.erase_part0:
                    port_wait(port)
                with ExitStack() as stack:
                    effective_spec = flash_spec
                    if flash_spec.requires_sb_signing or (
                        stage == "2a" and build_dir is not None
                    ):
                        tmp_sign = stack.enter_context(
                            tempfile.TemporaryDirectory(prefix="pqcard-sign-")
                        )
                        os.chmod(tmp_sign, 0o700)
                        _emit(
                            "Signing/verifying firmware binaries with bundle RSA-3072 key..."
                        )
                        effective_spec = _prepare_signed_flash_spec(
                            flash_spec,
                            bundle,
                            Path(tmp_sign),
                            force_sign=(stage == "2a"),
                        )
                    _emit("Flashing PQCARD_LOCKDOWN=1 firmware...")
                    flash_cmd: list[str] = [
                        "esptool",
                        "--chip",
                        "esp32s2",
                        "--port",
                        port,
                        "--before",
                        "no-reset",
                        "--after",
                        "hard-reset",
                        "write-flash",
                        "--flash-mode",
                        effective_spec.flash_mode,
                        "--flash-size",
                        effective_spec.flash_size,
                        "--flash-freq",
                        effective_spec.flash_freq,
                    ]
                    for offset, img_path in effective_spec.flash_pairs:
                        flash_cmd.extend([offset, str(img_path)])
                    runner(flash_cmd)
        else:
            _emit(
                "Burning Stage 2b eFuses (DIS_BOOT_REMAP, DIS_LEGACY_SPI_BOOT, "
                "HARD_DIS_JTAG, SOFT_DIS_JTAG, ENABLE_SECURITY_DOWNLOAD, "
                "SECURE_BOOT_EN, write-protect RD_DIS) in a single atomic batch..."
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
                    "burn-efuse",
                    "DIS_BOOT_REMAP",
                    "1",
                    "DIS_LEGACY_SPI_BOOT",
                    "1",
                    "HARD_DIS_JTAG",
                    "1",
                    "SOFT_DIS_JTAG",
                    "1",
                    "ENABLE_SECURITY_DOWNLOAD",
                    "1",
                    "SECURE_BOOT_EN",
                    "1",
                    "write-protect-efuse",
                    "RD_DIS",
                ]
            )

    ccid_status: bringup.StatusInfo | None = None
    should_verify_ccid = verify_ccid and (stage == "2b" or flash_spec is not None)
    if should_verify_ccid:
        _emit(
            "eFuse burn complete. "
            "Press the RST button (or unplug/replug USB) to exit ROM download "
            f"mode and boot the firmware (waiting up to {reconnect_timeout:.0f}s "
            "for CCID)..."
        )
        if ccid_status_fn is not None:
            ccid_status = ccid_status_fn()
        else:
            ccid_status = _wait_for_ccid_status(
                reader_name=reader_name,
                timeout=reconnect_timeout,
            )

    return LockdownResult(
        plan=plan,
        post_summary=post_summary,
        ccid_status=ccid_status,
    )
