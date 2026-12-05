#!/usr/bin/env python3
"""Exercise the PQCARD vendor APDUs over PC/SC.

This is a firmware bring-up tool, not the SSH agent.  It can generate, list,
read, delete, and sign with the SSH composite slots.  Import is not implemented
here; the SSH agent milestone (M3) performs it.  The slim PQC_KEY import request
fits a short APDU, so no extended-APDU support is required.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import sys
from pathlib import Path

from . import encoding as pqc
from .transport import (
    CardStatus,
    apdu,
    open_card,
    parse_list_records,
    parse_public_response,
)

CLASSICAL_IDS = pqc.CLASSICAL_IDS

PQC_INS_STATUS = 0x70
PQC_INS_LIST = 0x71
PQC_INS_KEY = 0x72
PQC_INS_SIGN = 0x73

PQC_KEY_GENERATE = 0x01
PQC_KEY_DELETE = 0x03
PQC_KEY_GET_PUBLIC = 0x04


def verify_pin(connection, reference):
    label = "Admin PIN" if reference == 0x83 else "Signing PIN"
    pin = getpass.getpass(f"{label}: ").encode("utf-8")
    if not pin or len(pin) > 64:
        raise ValueError("PIN must contain 1–64 bytes")
    apdu(connection, 0x20, 0, reference, pin)


def public_key_line(algorithm, public_response, comment=""):
    alg = pqc.ALGORITHMS[algorithm]
    ml, classical = parse_public_response(public_response)
    blob = pqc.encode_public_key(alg, ml, classical)
    line = f"{algorithm} {base64.b64encode(blob).decode('ascii')}"
    return f"{line} {comment}".rstrip()


def descriptor(algorithm, comment, button):
    alg = pqc.ALGORITHMS[algorithm]
    label = alg.label
    comment = comment.encode("utf-8")
    if not comment or len(comment) > 128:
        raise ValueError("comment must contain 1–128 bytes")
    return bytes([
        alg.level,
        CLASSICAL_IDS[alg.classical],
        0x01 if button else 0x00,
        len(label),
    ]) + label + bytes([len(comment)]) + comment


def print_status(data):
    if len(data) < 5 or data[4] > len(data) - 5:
        raise ValueError("invalid PQC_STATUS response")
    print(f"version={data[0]} slots={data[1]} pw1_retries={data[2]} pw3_retries={data[3]}")
    print("levels=" + ",".join(str(level) for level in data[5:5 + data[4]]))


def print_list(data):
    for record in parse_list_records(data):
        print(f"slot={record['slot']} level={record['level']} "
              f"classical={record['classical']} flags={record['flags']:#04x} "
              f"label={record['label']} comment={record['comment']}")


def command_keygen(connection, args):
    if not 0 <= args.slot < 8:
        raise ValueError("slot must be in 0..7")
    if args.unsafe_no_button:
        print("warning: --unsafe-no-button stores a key that signs without user presence",
              file=sys.stderr)
    verify_pin(connection, 0x83)
    public_response = apdu(connection, PQC_INS_KEY, PQC_KEY_GENERATE, args.slot,
                           descriptor(args.alg, args.comment, not args.unsafe_no_button),
                           response_size=4096)
    print(public_key_line(args.alg, public_response, args.comment))


def command_list(connection, args):
    del args
    print_list(apdu(connection, PQC_INS_LIST, 0, 0, response_size=2048))


def command_get(connection, args):
    if not 0 <= args.slot < 8:
        raise ValueError("slot must be in 0..7")
    public_response = apdu(connection, PQC_INS_KEY, PQC_KEY_GET_PUBLIC, args.slot,
                           response_size=4096)
    comment = ""
    for record in parse_list_records(
            apdu(connection, PQC_INS_LIST, 0, 0, response_size=2048)):
        if record["slot"] == args.slot:
            comment = record["comment"]
            break
    print(public_key_line(args.alg, public_response, comment))


def command_delete(connection, args):
    if not 0 <= args.slot < 8:
        raise ValueError("slot must be in 0..7")
    verify_pin(connection, 0x83)
    apdu(connection, PQC_INS_KEY, PQC_KEY_DELETE, args.slot)
    print(f"deleted slot {args.slot}")


def command_sign(connection, args):
    if not 0 <= args.slot < 8:
        raise ValueError("slot must be in 0..7")
    alg = pqc.ALGORITHMS[args.alg]
    digest = hashlib.sha512(args.message.read_bytes()).digest()
    verify_pin(connection, 0x81)
    signature = apdu(connection, PQC_INS_SIGN, 0x9E, args.slot, digest,
                     response_size=8192)
    ml_len = pqc.MLDSA_SIGNATURE_SIZES.get(alg.level, 0)
    classical_len = pqc.CLASSICAL_SIGNATURE_SIZES[alg.classical]
    if len(signature) != ml_len + classical_len:
        raise ValueError(f"unexpected signature length {len(signature)}")
    blob = pqc.encode_signature(alg, signature[:ml_len], signature[ml_len:])
    with args.output.open("xb") as output:
        output.write(blob)
    print(f"wrote SSH signature blob ({len(blob)} bytes) to {args.output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", help="exact PC/SC reader name")
    commands = parser.add_subparsers(dest="command", required=True)

    status = commands.add_parser("status", help="read PQC_STATUS")
    status.set_defaults(func=lambda connection, args: print_status(
        apdu(connection, PQC_INS_STATUS, 0, 0, response_size=64)))

    list_command = commands.add_parser("list", help="list occupied slots")
    list_command.set_defaults(func=command_list)

    keygen = commands.add_parser("keygen", help="generate a key in a free slot")
    keygen.add_argument("--slot", type=int, required=True)
    keygen.add_argument("--alg", choices=pqc.ALGORITHMS, required=True)
    keygen.add_argument("--comment", default="pqcard")
    keygen.add_argument("--unsafe-no-button", action="store_true",
                        help="store a key that signs without button approval (development only)")
    keygen.set_defaults(func=command_keygen)

    get = commands.add_parser("get", help="print an SSH public key line")
    get.add_argument("--slot", type=int, required=True)
    get.add_argument("--alg", choices=pqc.ALGORITHMS, required=True)
    get.set_defaults(func=command_get)

    delete = commands.add_parser("delete", help="erase a slot")
    delete.add_argument("--slot", type=int, required=True)
    delete.set_defaults(func=command_delete)

    sign = commands.add_parser("sign", help="sign a file and write an SSH signature blob")
    sign.add_argument("--slot", type=int, required=True)
    sign.add_argument("--alg", choices=pqc.ALGORITHMS, required=True)
    sign.add_argument("--message", type=Path, required=True)
    sign.add_argument("--output", type=Path, required=True)
    sign.set_defaults(func=command_sign)

    args = parser.parse_args()
    try:
        from smartcard.Exceptions import SmartcardException
        from smartcard.pcsc.PCSCExceptions import BaseSCardException
    except ModuleNotFoundError as error:
        if error.name != "smartcard":
            raise
        sys.exit("pyscard is missing; install pqcard with its runtime dependencies.")

    try:
        with open_card(args.reader) as connection:
            args.func(connection, args)
    except (CardStatus, SmartcardException, BaseSCardException, OSError, ValueError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
