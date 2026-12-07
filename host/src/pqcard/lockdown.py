"""Phase 1 eFuse provisioning and lockdown workflow (``pqcard lockdown``).

Inspects the target ESP32-S2 via ``espefuse``, validates the owner's per-device
:class:`~pqcard.keys.KeyBundle`, prints an explicit plan (``--plan``), and—only
after ``--confirm``, device serial verification, and a typed confirmation
phrase—irreversibly burns:

* ``BLOCK_KEY3`` — fresh per-chip random 32-byte key with purpose ``HMAC_UP``
  and read/write/purpose protection;
* ``BLOCK_KEY1`` / ``BLOCK_KEY2`` — the bundle's 64-byte XTS-AES-256 flash
  encryption key (``XTS_AES_256_KEY_1`` and ``XTS_AES_256_KEY_2``) with
  read/write/purpose protection, keeping ``SPI_BOOT_CRYPT_CNT == 0`` (flash
  encryption stays **disabled**).

After burning, it wipes ``part0`` (``0x200000``, 1 MiB) so stale
software-rooted storage cannot persist, flashes the ``PQCARD_LOCKDOWN=1``
(``OPENPGP_HMAC_KEY_ID=3``) A/B firmware, and optionally verifies the booted
device over CCID via ``PQC_STATUS``.

``BLOCK_KEY0`` (``SECURE_BOOT_DIGEST0``) and unused digest slot revocation are
intentionally left unburned in Phase 1 and cleanly extensible for SB-03.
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

from . import bringup, keys
from .transport import CardUnavailable, open_card

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

PART0_OFFSET = 0x200000
PART0_SIZE = 0x100000
CONFIRM_PHRASE_PREFIX = "LOCKDOWN"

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


@dataclass(frozen=True)
class EfuseSummary:
    mac: str
    crypt_cnt: int
    secure_boot_enabled: bool
    security_download_enabled: bool
    hard_dis_jtag: bool
    soft_dis_jtag: bool
    blocks: dict[int, EfuseKeyBlockState]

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


@dataclass(frozen=True)
class LockdownPlan:
    chip: str
    device_mac: str
    bundle_serial: str
    block_map: keys.BlockMapMeta
    summary: EfuseSummary
    flash_spec: FlashSpec | None
    erase_part0: bool = True
    # Extension hooks reserved for SB-03 (#25):
    burn_secure_boot_digest: bool = False
    revoke_unused_sb_digests: bool = False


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
    return FlashSpec(
        flash_pairs=tuple(pairs),
        flash_mode=flash_mode,
        flash_size=flash_size,
        flash_freq=flash_freq,
    )


def validate_lockdown_preconditions(
    bundle: keys.KeyBundle,
    summary: EfuseSummary,
    *,
    expected_serial: str | None = None,
) -> None:
    """Validate device eFuse state and key bundle before burning anything."""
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
            "read-protected keys must be burned before enabling secure boot"
        )
    if summary.security_download_enabled:
        raise ValueError(
            "refusing lockdown: ENABLE_SECURITY_DOWNLOAD is already 1; "
            "espefuse cannot burn keys in secure download mode"
        )

    for role, idx in (
        ("HMAC_UP", block_map["hmac_up"]),
        ("XTS_AES_256_KEY_1", block_map["flash_encryption_key_1"]),
        ("XTS_AES_256_KEY_2", block_map["flash_encryption_key_2"]),
    ):
        blk = summary.blocks.get(idx)
        if blk is None:
            raise ValueError(f"missing eFuse block state for BLOCK_KEY{idx}")
        if not blk.is_virgin:
            raise ValueError(
                f"refusing lockdown: {blk.name} (target for {role}) is not virgin "
                f"(purpose={blk.purpose}, readable={blk.readable}, "
                f"writeable={blk.writeable}, purpose_writeable={blk.purpose_writeable}, "
                f"is_zero={blk.is_zero})"
            )

    fe_key = bundle.flash_encryption_key.read_bytes()
    if len(fe_key) != keys.FE_KEY_SIZE:
        raise ValueError(
            f"invalid flash_encryption_key.bin length {len(fe_key)} "
            f"(expected {keys.FE_KEY_SIZE})"
        )


def format_lockdown_plan(plan: LockdownPlan) -> str:
    bm = plan.block_map
    lines = [
        "PQCARD Phase 1 Lockdown Plan (HMAC eFuse root + reserved FE key)",
        "================================================================",
        f"Chip          : {plan.chip}",
        f"Device MAC    : {plan.device_mac}",
        f"Bundle serial : {plan.bundle_serial}",
        f"CRYPT_CNT     : {plan.summary.crypt_cnt} (flash encryption stays DISABLED)",
        f"SECURE_BOOT   : {'enabled' if plan.summary.secure_boot_enabled else 'disabled'} (unchanged in Phase 1)",
        "",
        "Planned irreversible eFuse burns (single espefuse burn-key batch):",
        f"  1. BLOCK_KEY{bm['hmac_up']} <- fresh random 32-byte key (HMAC_UP, rd/wr/purpose protected)",
        f"  2. BLOCK_KEY{bm['flash_encryption_key_1']} <- flash_encryption_key.bin[0:32] (XTS_AES_256_KEY_1, rd/wr/purpose protected)",
        f"  3. BLOCK_KEY{bm['flash_encryption_key_2']} <- flash_encryption_key.bin[32:64] (XTS_AES_256_KEY_2, rd/wr/purpose protected)",
        f"  4. BLOCK_KEY{bm['secure_boot_digest']} <- untouched (reserved for SECURE_BOOT_DIGEST0 in SB-03)",
        "",
        "Planned flash operations:",
    ]
    if plan.erase_part0:
        lines.append(
            f"  5. esptool erase-region 0x{PART0_OFFSET:x} 0x{PART0_SIZE:x} (wipe part0 software-rooted storage)"
        )
    if plan.flash_spec is not None:
        offsets = ", ".join(
            f"{off}={path.name}" for off, path in plan.flash_spec.flash_pairs
        )
        lines.append(f"  6. esptool write-flash ({offsets}) + hard-reset")
    else:
        lines.append("  6. (no firmware image specified; skipping esptool write-flash)")
    lines.append("  7. Verify post-lockdown state over CCID (pqcard status)")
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


def require_typed_confirmation(
    device_mac: str,
    *,
    confirm_phrase: str | None = None,
    input_fn: Callable[[str], str] = input,
) -> None:
    expected = f"{CONFIRM_PHRASE_PREFIX} {device_mac}"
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
        f"This will IRREVERSIBLY burn eFuses on {device_mac}.\n"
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
    """Inspect, validate, plan, and (when ``confirm=True``) execute Phase 1 lockdown."""
    flash_spec = resolve_flash_spec(build_dir=build_dir, flash_image=flash_image)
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
        validate_lockdown_preconditions(bundle, summary, expected_serial=serial)
        plan = LockdownPlan(
            chip=bundle.chip,
            device_mac=summary.mac,
            bundle_serial=bundle.serial,
            block_map=bundle.metadata["block_map"],
            summary=summary,
            flash_spec=flash_spec,
        )
        if not confirm:
            return LockdownResult(plan=plan, post_summary=None, ccid_status=None)

        require_typed_confirmation(
            summary.mac,
            confirm_phrase=confirm_phrase,
            input_fn=input_fn,
        )

        # Wait for ESP32-S2 ROM USB CDC-ACM re-enumeration after summary closed port.
        port_wait(port)

        fe_key = bundle.flash_encryption_key.read_bytes()
        bm = plan.block_map
        _emit(
            f"Burning eFuses: BLOCK_KEY{bm['hmac_up']} (HMAC_UP), "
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

        # Wait for ROM USB CDC-ACM re-enumeration after espefuse burn-key.
        _emit("eFuse burn succeeded; verifying post-burn espefuse summary...")
        port_wait(port)
        post_summary = read_efuse_summary(port, runner=runner)
        if post_summary.crypt_cnt != 0:
            raise ValueError(
                f"unexpected post-burn SPI_BOOT_CRYPT_CNT={post_summary.crypt_cnt}"
            )

        # Wait for ROM USB CDC-ACM re-enumeration before esptool operations.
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
                flash_spec.flash_mode,
                "--flash-size",
                flash_spec.flash_size,
                "--flash-freq",
                flash_spec.flash_freq,
            ]
            for offset, img_path in flash_spec.flash_pairs:
                flash_cmd.extend([offset, str(img_path)])
            runner(flash_cmd)

    ccid_status: bringup.StatusInfo | None = None
    if verify_ccid and flash_spec is not None:
        _emit(
            "eFuse burn and firmware flash complete. "
            "Press the RST button (or unplug/replug USB) to exit ROM download "
            f"mode and boot the new firmware (waiting up to {reconnect_timeout:.0f}s "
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
