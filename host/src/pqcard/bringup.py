"""PQCARD management CLI.

This is the user-facing ``pqcard`` command.  It owns the card for one command
at a time: generate, import, list, read public keys, delete a slot, change a
PIN, or launch the SSH agent.  Private keys never leave the card; ``import``
only sends the private material needed for the card to derive and store the
key.
"""

from __future__ import annotations

import argparse
import base64
import difflib
import getpass
import hashlib
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TextIO, cast

from . import __version__, ccid, export, keyfile, keys, update
from . import encoding as pqc
from .transport import (
    CardConnection,
    CardStatus,
    CardUnavailable,
    apdu,
    open_card,
    parse_list_records,
    parse_public_response,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

PQC_INS_STATUS = 0x70
PQC_INS_LIST = 0x71
PQC_INS_KEY = 0x72
PQC_INS_SIGN = 0x73
PQC_INS_CHANGE_PIN = 0x24

PQC_KEY_GENERATE = 0x01
PQC_KEY_IMPORT = 0x02
PQC_KEY_DELETE = 0x03
PQC_KEY_GET_PUBLIC = 0x04

PW1 = 0x81
PW3 = 0x83
SLOT_COUNT = pqc.PQC_SLOT_COUNT


class KeygenArgs(Protocol):
    slot: int | None
    alg: str
    label: str | None
    comment: str
    unsafe_no_button: bool


class ImportArgs(Protocol):
    slot: int | None
    comment: str | None
    yes: bool
    key: Path


class SlotArgs(Protocol):
    slot: int
    alg: str | None


class DeleteArgs(Protocol):
    slot: int | None
    all: bool
    yes: bool


class ResetArgs(Protocol):
    yes: bool


class PinChangeArgs(Protocol):
    pin: str


class SignArgs(Protocol):
    slot: int
    alg: str | None
    message: Path
    output: Path


class AgentArgs(Protocol):
    reader: str | None
    agent_reader: str | None
    socket: Path | None
    pin_timeout: float
    foreground: bool
    list_readers: bool
    verbose: int


class KeysBaseArgs(Protocol):
    keys_command: str


class KeysInitArgs(Protocol):
    keys_command: str
    out: Path
    serial: str
    chip: str
    force: bool


class KeysPackArgs(Protocol):
    keys_command: str
    bundle: Path
    out: Path
    recipient: str | None
    force: bool


class KeysUnpackArgs(Protocol):
    keys_command: str
    archive: Path
    out: Path
    identity: Path | None
    force: bool


class UpdateArgs(Protocol):
    keys_path: Path
    identity: Path | None
    firmware: Path
    version: str | None
    security_version: int
    no_rsa_sign: bool
    timeout: float
    reconnect_timeout: float
    reader: str | None


class UpdateKeyBaseArgs(Protocol):
    update_key_command: str


class UpdateKeyProvisionArgs(Protocol):
    update_key_command: str
    keys_path: Path
    identity: Path | None


class UpdateKeyRotateArgs(Protocol):
    update_key_command: str
    old_keys: Path
    old_identity: Path | None
    new_keys: Path
    new_identity: Path | None


class ExportArgs(Protocol):
    keys_path: Path
    identity: Path | None
    build_dir: Path | None
    bootloader: Path | None
    partition_table: Path | None
    app: Path | None
    out: Path
    encrypt: bool
    force: bool


class LockdownArgs(Protocol):
    keys_path: Path
    identity: Path | None
    port: str
    plan: bool
    confirm: bool
    serial: str | None
    confirm_phrase: str | None
    build_dir: Path
    no_ccid_verify: bool
    port_timeout: float
    reconnect_timeout: float
    reader: str | None


class SetupCcidArgs(Protocol):
    diff: bool
    print_plist: bool


class MainArgs(Protocol):
    command: str
    func: Callable[[CardConnection, object], None]
    reader: str | None


def verify_pin(connection: CardConnection, reference: int) -> None:
    label = "Admin PIN" if reference == PW3 else "Signing PIN"
    if cast("TextIO", sys.stdin).isatty():
        pin = getpass.getpass(f"{label}: ").encode("utf-8")
        if not pin or len(pin) > 64:
            raise ValueError("PIN must contain 1–64 bytes")
    else:
        # Non-interactive invocation (for example from a script): use the
        # same pinentry/systemd-ask-password fallback as the agent.
        from .agent import PinPrompter

        pin = PinPrompter(allow_terminal=False)(reference)
    apdu(connection, 0x20, 0, reference, pin)


def public_key_line(
    algorithm: str | pqc.Algorithm,
    public_response: bytes,
    comment: str = "",
) -> str:
    alg = pqc.ALGORITHMS[algorithm] if isinstance(algorithm, str) else algorithm
    ml, classical = parse_public_response(public_response)
    blob = pqc.encode_public_key(alg, ml, classical)
    line = f"{alg.name} {base64.b64encode(blob).decode('ascii')}"
    return f"{line} {comment}".rstrip()


def descriptor(
    algorithm: str,
    comment: str,
    button: bool,
    label: str | bytes | None = None,
) -> bytes:
    alg = pqc.ALGORITHMS[algorithm]
    label = label.encode("ascii") if isinstance(label, str) else label
    if label is None:
        label = alg.label
    if label != alg.label:
        raise ValueError(f"label must be {alg.label.decode('ascii')!r} for {alg.name}")
    comment_bytes = comment.encode("utf-8")
    if not comment_bytes or len(comment_bytes) > 128:
        raise ValueError("comment must contain 1–128 bytes")
    return (
        bytes(
            [
                alg.level,
                pqc.CLASSICAL_IDS[alg.classical],
                0x01 if button else 0x00,
                len(label),
            ]
        )
        + label
        + bytes([len(comment_bytes)])
        + comment_bytes
    )


def read_records(connection: CardConnection) -> list[pqc.ListRecord]:
    return parse_list_records(apdu(connection, PQC_INS_LIST, 0, 0, response_size=4096))


def find_record(records: Sequence[pqc.ListRecord], slot: int) -> pqc.ListRecord | None:
    for record in records:
        if record["slot"] == slot:
            return record
    return None


def free_slot(records: Sequence[pqc.ListRecord]) -> int:
    occupied = {record["slot"] for record in records}
    for slot in range(SLOT_COUNT):
        if slot not in occupied:
            return slot
    raise ValueError(
        f"all {SLOT_COUNT} card slots are occupied; delete one first "
        "with `pqcard delete --slot N`"
    )


def select_slot(records: Sequence[pqc.ListRecord], requested: int | None) -> int:
    if requested is None:
        return free_slot(records)
    if not 0 <= requested < SLOT_COUNT:
        raise ValueError(f"slot must be in 0..{SLOT_COUNT - 1}")
    return requested


def slot_key_line(
    connection: CardConnection, record: pqc.ListRecord
) -> tuple[pqc.Algorithm, str]:
    algorithm = pqc.algorithm_for_record(record)
    if algorithm is None:
        raise ValueError(
            f"slot {record['slot']} has an unsupported or mismatched key "
            f"(level={record['level']} classical={record['classical']} "
            f"label={record['label']!r})"
        )
    response = apdu(
        connection,
        PQC_INS_KEY,
        PQC_KEY_GET_PUBLIC,
        record["slot"],
        response_size=4096,
    )
    return algorithm, public_key_line(algorithm, response, record["comment"])


def confirm_action(message: str, assume_yes: bool = False) -> None:
    if assume_yes:
        return
    if not cast("TextIO", sys.stdin).isatty():
        raise ValueError(
            f"{message} Pass --yes to confirm in a non-interactive session."
        )
    answer = input(f"{message} [y/N] ")
    if answer.strip().lower() not in ("y", "yes"):
        raise ValueError("cancelled")


PQC_STATUS_SECURITY_VERSION = 1
PQC_STATUS_SECURITY_PAYLOAD_LEN = 12

EFUSE_KEY_PURPOSES: dict[int, str] = {
    0: "USER",
    1: "RESERVED",
    2: "XTS_AES_256_KEY_1",
    3: "XTS_AES_256_KEY_2",
    4: "XTS_AES_128_KEY",
    5: "HMAC_DOWN_ALL",
    6: "HMAC_DOWN_JTAG",
    7: "HMAC_DOWN_DIGITAL_SIGNATURE",
    8: "HMAC_UP",
    9: "SECURE_BOOT_DIGEST0",
    10: "SECURE_BOOT_DIGEST1",
    11: "SECURE_BOOT_DIGEST2",
}


@dataclass(frozen=True)
class KeyBlockSecurity:
    block_index: int
    purpose: int
    rd_dis: bool
    wr_dis: bool
    purpose_wr_dis: bool

    @property
    def purpose_name(self) -> str:
        return EFUSE_KEY_PURPOSES.get(self.purpose, f"UNKNOWN({self.purpose})")

    @property
    def protection_summary(self) -> str:
        parts: list[str] = []
        if self.rd_dis:
            parts.append("rd")
        if self.wr_dis:
            parts.append("wr")
        if self.purpose_wr_dis:
            parts.append("purpose")
        return ",".join(parts) if parts else "none"


@dataclass(frozen=True)
class SecurityStatus:
    lockdown_build: bool
    hmac_build: bool
    hmac: KeyBlockSecurity
    fe1: KeyBlockSecurity
    fe2: KeyBlockSecurity
    crypt_cnt: int
    sb_digest_present: tuple[bool, bool, bool]
    sb_digest_revoked: tuple[bool, bool, bool]
    secure_boot_enabled: bool
    security_download_enabled: bool
    hard_dis_jtag: bool
    soft_dis_jtag: bool
    download_mode_disabled: bool | None = None

    @property
    def flash_encryption_enabled(self) -> bool:
        return (self.crypt_cnt & 0x07).bit_count() % 2 == 1

    @property
    def build_flavor(self) -> str:
        if self.lockdown_build:
            return "lockdown"
        if self.hmac_build:
            return "efuse"
        return "soft"

    @property
    def jtag_state(self) -> str:
        if self.hard_dis_jtag and self.soft_dis_jtag:
            return "hard+soft-disabled"
        if self.hard_dis_jtag:
            return "hard-disabled"
        if self.soft_dis_jtag:
            return "soft-disabled"
        return "enabled"


@dataclass(frozen=True)
class StatusInfo:
    version: int
    slots: int
    pw1_retries: int
    pw3_retries: int
    levels: tuple[int, ...]
    security: SecurityStatus | None


def _parse_key_block_security(
    block_index: int, purpose: int, prot: int
) -> KeyBlockSecurity:
    return KeyBlockSecurity(
        block_index=block_index,
        purpose=purpose,
        rd_dis=bool(prot & 0x01),
        wr_dis=bool(prot & 0x02),
        purpose_wr_dis=bool(prot & 0x04),
    )


def parse_status(data: bytes) -> StatusInfo:
    if len(data) < 5 or data[4] > len(data) - 5:
        raise ValueError("invalid PQC_STATUS response")
    level_count = data[4]
    levels = tuple(data[5 : 5 + level_count])
    offset = 5 + level_count
    security: SecurityStatus | None = None
    if offset < len(data):
        if len(data) - offset < 2:
            raise ValueError("truncated PQC_STATUS security extension header")
        ext_version = data[offset]
        ext_len = data[offset + 1]
        if ext_version != PQC_STATUS_SECURITY_VERSION:
            raise ValueError(f"unsupported PQC_STATUS security version {ext_version}")
        if ext_len < PQC_STATUS_SECURITY_PAYLOAD_LEN or (
            offset + 2 + ext_len > len(data)
        ):
            raise ValueError("truncated PQC_STATUS security extension payload")
        payload = data[offset + 2 : offset + 2 + ext_len]
        build_flags = payload[0]
        hmac_block = payload[1]
        if hmac_block > 5:
            raise ValueError(f"invalid HMAC block index {hmac_block}")
        sb_mask = payload[9]
        sec_flags = payload[10]
        fe1_block = keys.DEFAULT_BLOCK_MAP["flash_encryption_key_1"]
        fe2_block = keys.DEFAULT_BLOCK_MAP["flash_encryption_key_2"]
        security = SecurityStatus(
            lockdown_build=bool(build_flags & 0x01),
            hmac_build=bool(build_flags & 0x02),
            hmac=_parse_key_block_security(hmac_block, payload[2], payload[3]),
            fe1=_parse_key_block_security(fe1_block, payload[4], payload[5]),
            fe2=_parse_key_block_security(fe2_block, payload[6], payload[7]),
            crypt_cnt=payload[8] & 0x07,
            sb_digest_present=(
                bool(sb_mask & 0x01),
                bool(sb_mask & 0x02),
                bool(sb_mask & 0x04),
            ),
            sb_digest_revoked=(
                bool(sb_mask & 0x10),
                bool(sb_mask & 0x20),
                bool(sb_mask & 0x40),
            ),
            secure_boot_enabled=bool(sec_flags & 0x01),
            security_download_enabled=bool(sec_flags & 0x02),
            hard_dis_jtag=bool(sec_flags & 0x04),
            soft_dis_jtag=bool(sec_flags & 0x08),
            download_mode_disabled=bool(sec_flags & 0x10) if sec_flags & 0x20 else None,
        )
    return StatusInfo(
        version=data[0],
        slots=data[1],
        pw1_retries=data[2],
        pw3_retries=data[3],
        levels=levels,
        security=security,
    )


def format_status(status: StatusInfo) -> str:
    lines = [
        (
            f"version={status.version} slots={status.slots} "
            f"pw1_retries={status.pw1_retries} pw3_retries={status.pw3_retries}"
        ),
        "levels=" + ",".join(str(level) for level in status.levels),
    ]
    sec = status.security
    if sec is not None:
        hmac_key_str = str(sec.hmac.block_index) if sec.hmac_build else "none"
        lines.append(f"build={sec.build_flavor} hmac_key_id={hmac_key_str}")
        lines.append(
            f"hmac=BLOCK_KEY{sec.hmac.block_index}:{sec.hmac.purpose_name}"
            f"({sec.hmac.protection_summary})"
        )
        lines.append(
            f"fe1=BLOCK_KEY{sec.fe1.block_index}:{sec.fe1.purpose_name}"
            f"({sec.fe1.protection_summary}) "
            f"fe2=BLOCK_KEY{sec.fe2.block_index}:{sec.fe2.purpose_name}"
            f"({sec.fe2.protection_summary})"
        )
        fe_state = "enabled" if sec.flash_encryption_enabled else "disabled"
        lines.append(f"crypt_cnt={sec.crypt_cnt}({fe_state})")
        digests: list[str] = []
        for idx in range(3):
            present = sec.sb_digest_present[idx]
            revoked = sec.sb_digest_revoked[idx]
            if present and revoked:
                state = "present+revoked"
            elif present:
                state = "present"
            elif revoked:
                state = "revoked"
            else:
                state = "absent"
            digests.append(f"{idx}:{state}")
        sb_state = "enabled" if sec.secure_boot_enabled else "disabled"
        lines.append(f"secure_boot={sb_state} digests={','.join(digests)}")
        sdm_state = "enabled" if sec.security_download_enabled else "disabled"
        lines.append(f"secure_download={sdm_state} jtag={sec.jtag_state}")
        if sec.download_mode_disabled is not None:
            lines.append(f"DIS_DOWNLOAD_MODE={int(sec.download_mode_disabled)}")
    return "\n".join(lines)


def query_status(connection: CardConnection) -> StatusInfo:
    return parse_status(apdu(connection, PQC_INS_STATUS, 0, 0, response_size=64))


def print_status(data: bytes) -> None:
    print(format_status(parse_status(data)))


def command_status(connection: CardConnection, args: object) -> None:
    del args
    print_status(apdu(connection, PQC_INS_STATUS, 0, 0, response_size=64))


def command_list(connection: CardConnection, args: object) -> None:
    del args
    records = read_records(connection)
    rows = []
    for record in records:
        algorithm = pqc.algorithm_for_record(record)
        if algorithm is None:
            name = "unsupported"
            fingerprint = "-"
        else:
            name = algorithm.name
            try:
                _, line = slot_key_line(connection, record)
                blob = base64.b64decode(line.split()[1])
                fingerprint = pqc.fingerprint(blob)
            except (CardStatus, ValueError):
                fingerprint = "unavailable"
        rows.append(
            (
                str(record["slot"]),
                name,
                fingerprint,
                record["comment"],
            )
        )

    headers = ("SLOT", "ALGORITHM", "FINGERPRINT", "COMMENT")
    widths = [
        max(len(headers[index]), *(len(row[index]) for row in rows))
        if rows
        else len(headers[index])
        for index in range(len(headers))
    ]
    print(
        "  ".join(headers[index].ljust(widths[index]) for index in range(len(headers)))
    )
    for row in rows:
        print(
            "  ".join(row[index].ljust(widths[index]) for index in range(len(headers)))
        )


def command_keygen(connection: CardConnection, raw_args: object) -> None:
    args = cast("KeygenArgs", raw_args)
    records = read_records(connection)
    slot = select_slot(records, args.slot)
    if find_record(records, slot) is not None:
        raise ValueError(
            f"slot {slot} is occupied; use `pqcard delete --slot {slot}` "
            "before generating a new key"
        )
    if args.unsafe_no_button:
        print(
            "warning: --unsafe-no-button stores a key that signs without user presence",
            file=sys.stderr,
        )
    payload = descriptor(args.alg, args.comment, not args.unsafe_no_button, args.label)
    verify_pin(connection, PW3)
    response = apdu(
        connection,
        PQC_INS_KEY,
        PQC_KEY_GENERATE,
        slot,
        payload,
        response_size=4096,
    )
    print(public_key_line(args.alg, response, args.comment))


def command_import(connection: CardConnection, raw_args: object) -> None:
    args = cast("ImportArgs", raw_args)
    request = keyfile.parse_private_key_file(args.key)
    comment = (
        args.comment.encode("utf-8") if args.comment is not None else request.comment
    )[: keyfile.MAX_COMMENT]
    records = read_records(connection)
    slot = select_slot(records, args.slot)
    existing = find_record(records, slot)
    if existing is not None:
        _, line = slot_key_line(connection, existing)
        blob = base64.b64decode(line.split()[1])
        confirm_action(
            f"Slot {slot} already contains {pqc.fingerprint(blob)}. Replace it?",
            args.yes,
        )

    verify_pin(connection, PW3)
    payload = keyfile.build_import_payload(request.key, comment)
    response = apdu(
        connection,
        PQC_INS_KEY,
        PQC_KEY_IMPORT,
        slot,
        payload,
        response_size=4096,
    )
    mldsa_public, classical_public = parse_public_response(response)
    if (mldsa_public, classical_public) != (
        request.key.mldsa_public,
        request.key.classical_public,
    ):
        raise ValueError(
            "the card-derived public key does not match the imported private key"
        )
    print(
        public_key_line(
            request.key.algorithm, response, comment.decode("utf-8", "replace")
        )
    )


def command_pubkey(connection: CardConnection, raw_args: object) -> None:
    args = cast("SlotArgs", raw_args)
    records = read_records(connection)
    record = find_record(records, args.slot)
    if record is None:
        raise ValueError(f"slot {args.slot} is empty")
    algorithm, line = slot_key_line(connection, record)
    if args.alg is not None and args.alg != algorithm.name:
        raise ValueError(f"slot {args.slot} contains {algorithm.name}, not {args.alg}")
    print(line)


def _slot_fingerprint(connection: CardConnection, record: pqc.ListRecord) -> str:
    try:
        _, line = slot_key_line(connection, record)
        blob = base64.b64decode(line.split()[1])
        return pqc.fingerprint(blob)
    except (CardStatus, ValueError):
        return "unavailable"


def _record_slot(record: pqc.ListRecord) -> int:
    return record["slot"]


def delete_all_keys(connection: CardConnection, *, assume_yes: bool = False) -> int:
    records = sorted(read_records(connection), key=_record_slot)
    if not records:
        print("no SSH key slots occupied; nothing to delete")
        return 0
    targets = [
        (rec["slot"], _slot_fingerprint(connection, rec), rec["comment"])
        for rec in records
    ]
    slot_list = ", ".join(str(slot) for slot, _, _ in targets)
    confirm_action(
        f"Delete all {len(targets)} occupied SSH key slot(s) ({slot_list})? "
        "PINs and update key are preserved. This cannot be undone.",
        assume_yes,
    )
    verify_pin(connection, PW3)
    for slot, fingerprint, comment in targets:
        apdu(connection, PQC_INS_KEY, PQC_KEY_DELETE, slot)
        detail = f"deleted slot {slot} ({fingerprint})"
        if comment:
            detail = f"{detail} {comment}"
        print(detail)
    print(
        f"soft reset complete: deleted {len(targets)} slot(s); "
        "PINs and update key preserved"
    )
    return len(targets)


def command_delete(connection: CardConnection, raw_args: object) -> None:
    args = cast("DeleteArgs", raw_args)
    if args.all:
        delete_all_keys(connection, assume_yes=args.yes)
        return
    if args.slot is None:
        raise ValueError("specify --slot N or --all")
    records = read_records(connection)
    record = find_record(records, args.slot)
    if record is None:
        raise ValueError(f"slot {args.slot} is empty")
    _, line = slot_key_line(connection, record)
    blob = base64.b64decode(line.split()[1])
    confirm_action(
        f"Delete slot {args.slot} ({pqc.fingerprint(blob)})? This cannot be undone.",
        args.yes,
    )
    verify_pin(connection, PW3)
    apdu(connection, PQC_INS_KEY, PQC_KEY_DELETE, args.slot)
    print(f"deleted slot {args.slot}")


def command_reset(connection: CardConnection, raw_args: object) -> None:
    args = cast("ResetArgs", raw_args)
    delete_all_keys(connection, assume_yes=args.yes)


def command_pin_change(connection: CardConnection, raw_args: object) -> None:
    args = cast("PinChangeArgs", raw_args)
    reference = PW1 if args.pin == "pw1" else PW3
    label = "signing PIN" if reference == PW1 else "admin PIN"
    minimum = 6 if reference == PW1 else 8
    current = getpass.getpass(f"Current {label}: ").encode("utf-8")
    new = getpass.getpass(f"New {label}: ").encode("utf-8")
    again = getpass.getpass(f"Repeat new {label}: ").encode("utf-8")
    if not current or len(current) > 64:
        raise ValueError(f"the current {label} must contain 1–64 bytes")
    if new != again:
        raise ValueError("the new PINs do not match")
    if not minimum <= len(new) <= 64:
        raise ValueError(f"the new {label} must contain {minimum}–64 bytes")
    apdu(connection, PQC_INS_CHANGE_PIN, 0, reference, current + new)
    print(f"changed the {label}")


def command_sign(connection: CardConnection, raw_args: object) -> None:
    args = cast("SignArgs", raw_args)
    records = read_records(connection)
    record = find_record(records, args.slot)
    if record is None:
        raise ValueError(f"slot {args.slot} is empty")
    algorithm = pqc.algorithm_for_record(record)
    if algorithm is None:
        raise ValueError(f"slot {args.slot} has an unsupported key")
    if args.alg is not None and args.alg != algorithm.name:
        raise ValueError(f"slot {args.slot} contains {algorithm.name}, not {args.alg}")
    digest = hashlib.sha512(args.message.read_bytes()).digest()
    verify_pin(connection, PW1)
    signature = apdu(
        connection, PQC_INS_SIGN, 0x9E, args.slot, digest, response_size=8192
    )
    ml_len = pqc.MLDSA_SIGNATURE_SIZES.get(algorithm.level, 0)
    classical_len = pqc.CLASSICAL_SIGNATURE_SIZES[algorithm.classical]
    if len(signature) != ml_len + classical_len:
        raise ValueError(f"unexpected signature length {len(signature)}")
    blob = pqc.encode_signature(algorithm, signature[:ml_len], signature[ml_len:])
    with args.output.open("xb") as output:
        output.write(blob)
    print(f"wrote SSH signature blob ({len(blob)} bytes) to {args.output}")


def command_agent(raw_args: object) -> int:
    args = cast("AgentArgs", raw_args)
    from . import agent

    argv: list[str] = []
    reader = args.agent_reader if args.agent_reader is not None else args.reader
    if reader:
        argv += ["--reader", reader]
    if args.socket is not None:
        argv += ["--socket", str(args.socket)]
    argv += ["--pin-timeout", str(args.pin_timeout)]
    if args.foreground:
        argv.append("--foreground")
    if args.list_readers:
        argv.append("--list-readers")
    for _ in range(args.verbose):
        argv.append("-v")
    return agent.main(argv)


def command_env(args: object) -> None:
    del args
    from . import agent

    print(f"export SSH_AUTH_SOCK={shlex.quote(str(agent.default_socket_path()))}")


def command_setup_ccid(args: SetupCcidArgs) -> int:
    path = ccid.locate_plist()
    if args.diff or args.print_plist:
        original = path.read_bytes().decode("utf-8")
        updated = ccid.updated_plist(original)
        if args.print_plist:
            sys.stdout.write(updated)
        elif updated != original:
            sys.stdout.writelines(
                difflib.unified_diff(
                    original.splitlines(keepends=True),
                    updated.splitlines(keepends=True),
                    fromfile=str(path),
                    tofile=str(path) + " (updated)",
                )
            )
        else:
            print(f"PQCARD is already registered in {path}.", file=sys.stderr)
        return 0

    backup = ccid.register(path)
    if backup is None:
        print(f"PQCARD is already registered in {path}.")
    else:
        print(f"Registered PQCARD in {path}. Backup: {backup}")
        print("Run sudo systemctl restart pcscd to load the updated configuration.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"pqcard {__version__}")
    parser.add_argument("--reader", help="exact PC/SC reader name")
    commands = parser.add_subparsers(dest="command", required=True)

    status = commands.add_parser("status", help="read PQC_STATUS")
    status.set_defaults(func=command_status)

    setup_ccid = commands.add_parser(
        "setup-ccid", help="register PQCARD with the Linux libccid driver"
    )
    ccid_output = setup_ccid.add_mutually_exclusive_group()
    ccid_output.add_argument("--diff", action="store_true", help="preview the changes")
    ccid_output.add_argument(
        "--print",
        dest="print_plist",
        action="store_true",
        help="print the complete plist",
    )

    list_command = commands.add_parser("list", help="list occupied slots")
    list_command.set_defaults(func=command_list)

    keygen = commands.add_parser("keygen", help="generate a key on the card")
    keygen.add_argument(
        "--slot",
        type=int,
        help="slot to use (default: first free slot)",
    )
    keygen.add_argument("--alg", choices=pqc.ALGORITHMS, required=True)
    keygen.add_argument("--label", help="composite label (must match --alg)")
    keygen.add_argument("--comment", default="pqcard")
    keygen.add_argument(
        "--unsafe-no-button",
        action="store_true",
        help="store a key that signs without button approval (development only)",
    )
    keygen.set_defaults(func=command_keygen)

    import_command = commands.add_parser(
        "import", help="import an unencrypted OpenSSH private key"
    )
    import_command.add_argument(
        "--slot",
        type=int,
        help="slot to use (default: first free slot)",
    )
    import_command.add_argument(
        "--comment",
        help="card comment (default: the private key's comment)",
    )
    import_command.add_argument(
        "--yes",
        action="store_true",
        help="replace an occupied slot without asking",
    )
    import_command.add_argument("key", type=Path, help="OpenSSH private-key file")
    import_command.set_defaults(func=command_import)

    pubkey = commands.add_parser("pubkey", help="print the SSH public key in a slot")
    pubkey.add_argument("--slot", type=int, required=True)
    pubkey.add_argument("--alg", choices=pqc.ALGORITHMS)
    pubkey.set_defaults(func=command_pubkey)

    get = commands.add_parser("get", help="alias for pubkey")
    get.add_argument("--slot", type=int, required=True)
    get.add_argument("--alg", choices=pqc.ALGORITHMS)
    get.set_defaults(func=command_pubkey)

    delete = commands.add_parser("delete", help="erase one or all SSH key slots")
    delete_target = delete.add_mutually_exclusive_group(required=True)
    delete_target.add_argument("--slot", type=int, help="slot index to delete (0..7)")
    delete_target.add_argument(
        "--all",
        action="store_true",
        help="delete all occupied SSH key slots (preserves PINs and update key)",
    )
    delete.add_argument(
        "--yes",
        action="store_true",
        help="confirm deletion without asking",
    )
    delete.set_defaults(func=command_delete)

    reset = commands.add_parser(
        "reset",
        help="soft reset: delete all occupied SSH key slots (preserves PINs and update key)",
    )
    reset.add_argument(
        "--yes",
        action="store_true",
        help="confirm deletion without asking",
    )
    reset.set_defaults(func=command_reset)

    pin = commands.add_parser("pin", help="change a card PIN")
    pin_commands = pin.add_subparsers(dest="pin_command", required=True)
    pin_change = pin_commands.add_parser("change", help="change PW1 or PW3")
    pin_change.add_argument(
        "--pin",
        choices=("pw1", "pw3"),
        default="pw3",
        help="PIN to change (default: admin PIN / PW3)",
    )
    pin_change.set_defaults(func=command_pin_change)

    agent_command = commands.add_parser("agent", help="run the PQCARD OpenSSH agent")
    agent_command.add_argument(
        "--reader",
        dest="agent_reader",
        help="exact PC/SC reader name",
    )
    agent_command.add_argument("--socket", type=Path)
    agent_command.add_argument("--pin-timeout", type=float, default=300.0)
    agent_command.add_argument("--foreground", action="store_true")
    agent_command.add_argument("--list-readers", action="store_true")
    agent_command.add_argument("-v", "--verbose", action="count", default=0)
    agent_command.set_defaults(func=command_agent)

    env = commands.add_parser("env", help="print the SSH_AUTH_SOCK export")
    env.set_defaults(func=command_env)

    sign = commands.add_parser(
        "sign", help="sign a file directly with a card key (debug)"
    )
    sign.add_argument("--slot", type=int, required=True)
    sign.add_argument("--alg", choices=pqc.ALGORITHMS)
    sign.add_argument("--message", type=Path, required=True)
    sign.add_argument("--output", type=Path, required=True)
    sign.set_defaults(func=command_sign)

    keys_cmd = commands.add_parser(
        "keys", help="manage per-device Secure Boot, ML-DSA update, and FE key bundles"
    )
    keys_sub = keys_cmd.add_subparsers(dest="keys_command", required=True)

    keys_init = keys_sub.add_parser("init", help="generate a per-device key bundle")
    keys_init.add_argument(
        "--serial", required=True, help="device serial or MAC address"
    )
    keys_init.add_argument("--chip", default="esp32s2", help="target chip (esp32s2)")
    keys_init.add_argument(
        "--out", type=Path, default=Path("keys"), help="output directory"
    )
    keys_init.add_argument(
        "--force", action="store_true", help="overwrite an existing non-empty directory"
    )

    keys_pack = keys_sub.add_parser(
        "pack", help="encrypt a key bundle directory into an age-encrypted tarball"
    )
    keys_pack.add_argument("--out", type=Path, required=True, help="output .tar.age")
    keys_pack.add_argument(
        "--recipient", help="age recipient public key (default: interactive passphrase)"
    )
    keys_pack.add_argument("--force", action="store_true")
    keys_pack.add_argument("bundle", type=Path, help="key bundle directory")

    keys_unpack = keys_sub.add_parser(
        "unpack", help="decrypt an age-encrypted key bundle into a 0700 directory"
    )
    keys_unpack.add_argument("--out", type=Path, required=True, help="output directory")
    keys_unpack.add_argument(
        "--identity", type=Path, help="age identity file (default: prompt passphrase)"
    )
    keys_unpack.add_argument("--force", action="store_true")
    keys_unpack.add_argument("archive", type=Path, help="encrypted .tar.age archive")

    upd = commands.add_parser(
        "update",
        help="sign, verify, stream a firmware update over CCID, reboot, and verify",
    )
    upd.add_argument(
        "--keys",
        dest="keys_path",
        type=Path,
        required=True,
        help="key bundle directory or .tar.age archive",
    )
    upd.add_argument("--identity", type=Path, help="age identity file for .tar.age")
    upd.add_argument("--version", help="override expected app version string")
    upd.add_argument(
        "--security-version",
        type=int,
        default=1,
        help="software security version recorded in the manifest (default: 1)",
    )
    upd.add_argument(
        "--no-rsa-sign",
        action="store_true",
        help="send image as-is without running espsecure RSA-3072 signing",
    )
    upd.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="transfer timeout in seconds (default: 120)",
    )
    upd.add_argument(
        "--reconnect-timeout",
        type=float,
        default=60.0,
        help="post-reboot CCID reconnect timeout in seconds (default: 60)",
    )
    upd.add_argument("firmware", type=Path, help="firmware .bin image")
    upd.set_defaults(func=command_update)

    ukey = commands.add_parser(
        "update-key", help="inspect, provision, or rotate the ML-DSA-87 OTA update key"
    )
    ukey_sub = ukey.add_subparsers(dest="update_key_command", required=True)
    ukey_status = ukey_sub.add_parser("status", help="print OTA slot and update key")
    ukey_status.set_defaults(func=command_update_key)

    ukey_prov = ukey_sub.add_parser(
        "provision", help="provision the initial ML-DSA-87 update public key"
    )
    ukey_prov.add_argument("--keys", dest="keys_path", type=Path, required=True)
    ukey_prov.add_argument("--identity", type=Path)
    ukey_prov.set_defaults(func=command_update_key)

    ukey_rot = ukey_sub.add_parser(
        "rotate", help="rotate the ML-DSA-87 update public key (signed by current key)"
    )
    ukey_rot.add_argument("--old-keys", type=Path, required=True)
    ukey_rot.add_argument("--old-identity", type=Path)
    ukey_rot.add_argument("--new-keys", type=Path, required=True)
    ukey_rot.add_argument("--new-identity", type=Path)
    ukey_rot.set_defaults(func=command_update_key)

    exp = commands.add_parser(
        "export",
        help="export signed bootloader, partition table, app, and flash_args for esptool",
    )
    exp.add_argument(
        "--keys",
        dest="keys_path",
        type=Path,
        required=True,
        help="key bundle directory or .tar.age archive",
    )
    exp.add_argument("--identity", type=Path, help="age identity file for .tar.age")
    exp.add_argument(
        "--build-dir",
        type=Path,
        help="ESP-IDF build directory containing bootloader/partition-table/app",
    )
    exp.add_argument("--bootloader", type=Path, help="bootloader.bin path")
    exp.add_argument("--partition-table", type=Path, help="partition-table.bin path")
    exp.add_argument("--app", type=Path, help="pico_openpgp.bin path")
    exp.add_argument("--out", type=Path, required=True, help="output directory")
    exp.add_argument(
        "--encrypt",
        action="store_true",
        help="also pre-encrypt all four artifacts with XTS-AES-256 flash_encryption_key.bin for offline provisioning",
    )
    exp.add_argument("--force", action="store_true")

    lock = commands.add_parser(
        "lockdown",
        help="plan or execute hardware lockdown (HMAC + Secure Boot v2 + Release Flash Encryption)",
    )
    lock.add_argument(
        "--keys",
        dest="keys_path",
        type=Path,
        required=True,
        help="key bundle directory or .tar.age archive",
    )
    lock.add_argument("--identity", type=Path, help="age identity file for .tar.age")
    lock.add_argument(
        "--port",
        required=True,
        help="ESP32-S2 ROM download serial port (e.g. /dev/ttyACM0)",
    )
    lock_mode = lock.add_mutually_exclusive_group(required=True)
    lock_mode.add_argument(
        "--plan",
        action="store_true",
        help="inspect device and print the lockdown plan without burning anything",
    )
    lock_mode.add_argument(
        "--confirm",
        action="store_true",
        help="wipe part0, flash pre-encrypted firmware, and permanently enable lockdown and disable ROM flashing",
    )
    lock.add_argument(
        "--serial",
        help="expected device MAC/serial (required with --confirm)",
    )
    lock.add_argument(
        "--confirm-phrase",
        help="typed confirmation phrase ('LOCKDOWN <mac>') for non-interactive runs",
    )
    lock.add_argument(
        "--build-dir",
        type=Path,
        required=True,
        help="ESP-IDF PQCARD_LOCKDOWN=1 build directory containing flash_args",
    )
    lock.add_argument(
        "--no-ccid-verify",
        action="store_true",
        help="skip waiting for post-flash CCID status verification",
    )
    lock.add_argument(
        "--port-timeout",
        type=float,
        default=15.0,
        help="timeout waiting for ROM USB port re-enumeration (default: 15s)",
    )
    lock.add_argument(
        "--reconnect-timeout",
        type=float,
        default=60.0,
        help="timeout waiting for post-flash CCID enumeration (default: 60s)",
    )

    return parser


def command_update(connection: CardConnection, raw_args: object) -> None:
    args = cast("UpdateArgs", raw_args)
    with keys.open_key_bundle(args.keys_path, identity=args.identity) as bundle:
        signed_image, manifest, manifest_sig, resolved_version, _ = (
            update.prepare_dual_signed_image(
                args.firmware,
                bundle,
                rsa_sign=not args.no_rsa_sign,
                app_version=args.version,
                security_version=args.security_version,
            )
        )
    result = update.perform_ccid_update(
        connection,
        signed_image=signed_image,
        manifest=manifest,
        manifest_sig=manifest_sig,
        expected_version=resolved_version,
        verify_pw3_fn=lambda conn: verify_pin(conn, PW3),
        reader_name=args.reader,
        transfer_timeout=args.timeout,
        reconnect_timeout=args.reconnect_timeout,
    )
    print(
        f"Updated slot {result.old_slot} -> {result.new_slot} "
        f"({result.old_version} -> {result.new_version}, "
        f"boot={result.boot_state}, {result.image_size} bytes "
        f"in {result.duration_seconds:.1f}s)"
    )


def command_update_key(connection: CardConnection, raw_args: object) -> None:
    sub = cast("UpdateKeyBaseArgs", raw_args).update_key_command
    if sub == "status":
        ota = update.get_ota_status(connection)
        key_info = update.get_update_key_info(connection)
        print(
            f"slot={ota.running_slot} boot={ota.boot_state_name} "
            f"session={ota.session_state_name} version={ota.app_version} "
            f"security_version={ota.running_security_version}"
        )
        if key_info.provisioned:
            print(
                f"update_key=ML-DSA-{key_info.level} "
                f"sha256={key_info.public_key_sha256}"
            )
        else:
            print("update_key=unprovisioned")
        return
    if sub == "provision":
        prov_args = cast("UpdateKeyProvisionArgs", raw_args)
        with keys.open_key_bundle(
            prov_args.keys_path, identity=prov_args.identity
        ) as bundle:
            verify_pin(connection, PW3)
            digest = update.provision_update_key(connection, bundle)
        print(f"Provisioned ML-DSA-87 update key sha256={digest}")
        return
    if sub == "rotate":
        rot_args = cast("UpdateKeyRotateArgs", raw_args)
        with (
            keys.open_key_bundle(
                rot_args.old_keys, identity=rot_args.old_identity
            ) as old_bundle,
            keys.open_key_bundle(
                rot_args.new_keys, identity=rot_args.new_identity
            ) as new_bundle,
        ):
            verify_pin(connection, PW3)
            digest = update.rotate_update_key(connection, old_bundle, new_bundle)
        print(f"Rotated ML-DSA-87 update key sha256={digest}")
        return
    raise ValueError(f"unknown update-key subcommand: {sub!r}")


def command_export(raw_args: object) -> int:
    args = cast("ExportArgs", raw_args)
    artifacts = export.export_signed_artifacts(
        keys_path=args.keys_path,
        out_dir=args.out,
        build_dir=args.build_dir,
        bootloader_bin=args.bootloader,
        partition_table_bin=args.partition_table,
        app_bin=args.app,
        identity=args.identity,
        encrypt=args.encrypt,
        force=args.force,
    )
    mode = "signed + XTS-AES-256 pre-encrypted" if artifacts.encrypted else "signed"
    print(f"Exported {mode} esptool artifacts to {artifacts.out_dir}")
    print(f"  bootloader : {artifacts.bootloader_signed.name}")
    print(f"  part table : {artifacts.partition_table.name}")
    print(f"  otadata    : {artifacts.ota_data_initial.name}")
    print(f"  app        : {artifacts.app_signed.name}")
    print(f"  flash_args : {artifacts.flash_args.name}")
    return 0


def command_keys(raw_args: object) -> int:
    sub = cast("KeysBaseArgs", raw_args).keys_command
    if sub == "init":
        args = cast("KeysInitArgs", raw_args)
        bundle = keys.init_key_bundle(
            args.out,
            serial=args.serial,
            chip=args.chip,
            force=args.force,
        )
        print(f"Created key bundle in {bundle.directory}")
        print(f"  chip={bundle.chip} serial={bundle.serial}")
        print(
            f"  secure_boot_sha256={bundle.metadata['secure_boot']['public_key_sha256']}"
        )
        print(
            f"  update_signing_sha256="
            f"{bundle.metadata['update_signing']['public_key_sha256']}"
        )
        print(
            f"  flash_encryption_sha256="
            f"{bundle.metadata['flash_encryption']['key_sha256']}"
        )
        return 0
    if sub == "pack":
        pack_args = cast("KeysPackArgs", raw_args)
        out = keys.pack_key_bundle(
            pack_args.bundle,
            pack_args.out,
            recipient=pack_args.recipient,
            force=pack_args.force,
        )
        print(f"Packed encrypted key bundle to {out}")
        return 0
    if sub == "unpack":
        unpack_args = cast("KeysUnpackArgs", raw_args)
        bundle = keys.unpack_key_bundle(
            unpack_args.archive,
            unpack_args.out,
            identity=unpack_args.identity,
            force=unpack_args.force,
        )
        print(f"Unpacked key bundle for serial={bundle.serial} to {bundle.directory}")
        return 0
    raise ValueError(f"unknown keys subcommand: {sub!r}")


def _print_lockdown_progress(message: str) -> None:
    print(message, flush=True)


def command_lockdown(raw_args: object) -> int:
    from . import lockdown

    args = cast("LockdownArgs", raw_args)
    result = lockdown.execute_lockdown(
        keys_path=args.keys_path,
        port=args.port,
        confirm=args.confirm,
        build_dir=args.build_dir,
        serial=args.serial,
        confirm_phrase=args.confirm_phrase,
        identity=args.identity,
        verify_ccid=not args.no_ccid_verify,
        reader_name=args.reader,
        port_timeout=args.port_timeout,
        reconnect_timeout=args.reconnect_timeout,
        progress_fn=_print_lockdown_progress,
    )
    print(lockdown.format_lockdown_plan(result.plan))
    if not args.confirm:
        print(
            "\nDry-run only (--plan): no eFuses were burned and flash was not modified."
        )
        return 0
    if result.post_summary is not None:
        ps = result.post_summary
        bm = result.plan.block_map
        print("\nPre-activation key block summary (verified before flashing):")
        for label, idx in (
            ("SB0", bm["secure_boot_digest"]),
            ("HMAC", bm["hmac_up"]),
            ("FE1", bm["flash_encryption_key_1"]),
            ("FE2", bm["flash_encryption_key_2"]),
        ):
            blk = ps.blocks[idx]
            print(
                f"  {label} ({blk.name}): purpose={blk.purpose} "
                f"rd_dis={not blk.readable} wr_dis={not blk.writeable} "
                f"purpose_wr_dis={not blk.purpose_writeable}"
            )
        print(f"  REVOKE={tuple(int(v) for v in ps.sb_key_revoke)}")
    if result.ccid_status is not None:
        print("\nPost-reboot CCID status:")
        print(format_status(result.ccid_status))
    else:
        print(
            "\nActivation command completed. Post-reboot CCID verification was skipped."
        )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = cast("MainArgs", build_parser().parse_args(argv))
    if args.command in {"agent", "env", "keys", "export", "lockdown", "setup-ccid"}:
        try:
            if args.command == "env":
                command_env(args)
                return 0
            if args.command == "keys":
                return command_keys(args)
            if args.command == "export":
                return command_export(args)
            if args.command == "lockdown":
                return command_lockdown(args)
            if args.command == "setup-ccid":
                return command_setup_ccid(cast("SetupCcidArgs", args))
            return command_agent(args)
        except (CardStatus, OSError, ValueError) as error:
            print(error, file=sys.stderr)
            return 1

    try:
        from smartcard.Exceptions import SmartcardException
        from smartcard.pcsc.PCSCExceptions import BaseSCardException
    except ModuleNotFoundError as error:
        if error.name != "smartcard":
            raise
        print(
            "pyscard is missing; install pqcard with its runtime dependencies.",
            file=sys.stderr,
        )
        return 1

    try:
        with open_card(args.reader) as connection:
            args.func(connection, args)
    except update.UpdateError as error:
        print(error, file=sys.stderr)
        return error.exit_code
    except (
        CardStatus,
        CardUnavailable,
        SmartcardException,
        BaseSCardException,
        OSError,
        ValueError,
    ) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
