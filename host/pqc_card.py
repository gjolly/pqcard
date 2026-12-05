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
from contextlib import contextmanager
import getpass
import hashlib
import sys
from pathlib import Path

import pqc_encoding as pqc

AID = bytes.fromhex("d27600012401")

CLASSICAL_IDS = {
    "ed25519": 1,
    "ed448": 2,
    "p256": 3,
    "p384": 4,
    "p521": 5,
}

PQC_INS_STATUS = 0x70
PQC_INS_LIST = 0x71
PQC_INS_KEY = 0x72
PQC_INS_SIGN = 0x73

PQC_KEY_GENERATE = 0x01
PQC_KEY_DELETE = 0x03
PQC_KEY_GET_PUBLIC = 0x04


class CardStatus(Exception):
    def __init__(self, status):
        super().__init__(f"Card returned {status:04X}")
        self.status = status


def apdu(connection, ins, p1, p2, data=b"", response_size=0):
    command = [0, ins, p1, p2]
    if data:
        if len(data) > 255:
            raise ValueError("this bring-up tool only sends short APDUs")
        command += [len(data), *data]
    if response_size:
        command.append(min(response_size, 256) % 256)
    output = bytearray()
    while True:
        response, sw1, sw2 = connection.transmit(command)
        output.extend(response)
        if len(output) > response_size:
            raise ValueError("unexpected APDU response length")
        if (sw1, sw2) == (0x90, 0):
            return bytes(output)
        if sw1 != 0x61:
            raise CardStatus(sw1 << 8 | sw2)
        remaining = response_size - len(output)
        if remaining <= 0 or not response:
            raise ValueError("invalid APDU continuation")
        command = [0, 0xC0, 0, 0, min(remaining, sw2 or 256) % 256]


def verify_pin(connection, reference):
    label = "Admin PIN" if reference == 0x83 else "Signing PIN"
    pin = getpass.getpass(f"{label}: ").encode("utf-8")
    if not pin or len(pin) > 64:
        raise ValueError("PIN must contain 1–64 bytes")
    apdu(connection, 0x20, 0, reference, pin)


@contextmanager
def open_card(reader_name):
    from smartcard.System import readers
    from smartcard.scard import SCARD_SHARE_EXCLUSIVE

    available = readers()
    selected = [reader for reader in available if reader_name is None or str(reader) == reader_name]
    if len(selected) != 1:
        names = ", ".join(map(str, available)) or "(none)"
        raise ValueError(f"Select exactly one reader with --reader. Readers: {names}")
    connection = selected[0].createConnection()
    connection.connect(mode=SCARD_SHARE_EXCLUSIVE)
    try:
        apdu(connection, 0xA4, 4, 0, AID, response_size=256)
        yield connection
    finally:
        connection.disconnect()


def parse_public_response(data):
    if len(data) < 4:
        raise ValueError("truncated public response")
    ml_len = int.from_bytes(data[:2], "big")
    ml = data[2:2 + ml_len]
    offset = 2 + ml_len
    if len(data) < offset + 2:
        raise ValueError("truncated classical public length")
    classical_len = int.from_bytes(data[offset:offset + 2], "big")
    classical = data[offset + 2:offset + 2 + classical_len]
    if len(classical) != classical_len or offset + 2 + classical_len != len(data):
        raise ValueError("invalid public response")
    return ml, classical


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


def parse_list_records(data):
    records = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < 5:
            raise ValueError("truncated PQC_LIST record")
        slot, level, classical, flags, label_len = data[offset:offset + 5]
        offset += 5
        if len(data) - offset < label_len + 1:
            raise ValueError("truncated PQC_LIST label")
        label = data[offset:offset + label_len]
        offset += label_len
        comment_len = data[offset]
        offset += 1
        if len(data) - offset < comment_len:
            raise ValueError("truncated PQC_LIST comment")
        comment = data[offset:offset + comment_len]
        offset += comment_len
        records.append({
            "slot": slot,
            "level": level,
            "classical": classical,
            "flags": flags,
            "label": label.decode("ascii"),
            "comment": comment.decode("utf-8", "replace"),
        })
    return records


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
    ml_len = pqc.MLDSA_SIGNATURE_SIZES[alg.level]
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
        sys.exit("pyscard is missing. Run nix-shell in the project directory and retry.")

    try:
        with open_card(args.reader) as connection:
            args.func(connection, args)
    except (CardStatus, SmartcardException, BaseSCardException, OSError, ValueError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
