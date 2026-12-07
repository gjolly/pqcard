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
import getpass
import hashlib
import shlex
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Protocol, TextIO, cast

from . import __version__, keyfile, keys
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
    slot: int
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


def print_status(data: bytes) -> None:
    if len(data) < 5 or data[4] > len(data) - 5:
        raise ValueError("invalid PQC_STATUS response")
    print(
        f"version={data[0]} slots={data[1]} pw1_retries={data[2]} pw3_retries={data[3]}"
    )
    print("levels=" + ",".join(str(level) for level in data[5 : 5 + data[4]]))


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


def command_delete(connection: CardConnection, raw_args: object) -> None:
    args = cast("DeleteArgs", raw_args)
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"pqcard {__version__}")
    parser.add_argument("--reader", help="exact PC/SC reader name")
    commands = parser.add_subparsers(dest="command", required=True)

    status = commands.add_parser("status", help="read PQC_STATUS")
    status.set_defaults(func=command_status)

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

    delete = commands.add_parser("delete", help="erase a slot")
    delete.add_argument("--slot", type=int, required=True)
    delete.add_argument(
        "--yes",
        action="store_true",
        help="confirm deletion without asking",
    )
    delete.set_defaults(func=command_delete)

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

    return parser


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


def main(argv: Sequence[str] | None = None) -> int:
    args = cast("MainArgs", build_parser().parse_args(argv))
    if args.command in {"agent", "env", "keys"}:
        try:
            if args.command == "env":
                command_env(args)
                return 0
            if args.command == "keys":
                return command_keys(args)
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
