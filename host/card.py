#!/usr/bin/env python3
"""Provision and use the Pico OpenPGP composite signing slots over PC/SC."""

import argparse
from contextlib import contextmanager
import getpass
import hashlib
import secrets
import sys
import time
from pathlib import Path

SUITES = {
    # EdDSA public bytes, ML-DSA public bytes, EdDSA signature, ML-DSA signature
    30: (32, 1952, 64, 3309),
    31: (57, 2592, 114, 4627),
}

AID = bytes.fromhex("d27600012401")


class CardStatus(Exception):
    def __init__(self, status):
        super().__init__(f"Card returned {status:04X}")
        self.status = status


def u32(value):
    return value.to_bytes(4, "big")


def packet(tag, body):
    # A five-octet length is legal for every new-format packet.
    return bytes([0xC0 | tag, 0xFF]) + u32(len(body)) + body


def key_frame(body):
    return b"\x9b" + u32(len(body)) + body


def fingerprint(body):
    return hashlib.sha256(key_frame(body)).digest()


def subpacket(tag, data):
    return bytes([len(data) + 1, tag]) + data


def make_signature(body, signature_type, chunks, signer):
    """Hash RFC 9580 v6 binary or direct-key input, then call the card."""
    algorithm = body[5]
    hashed = subpacket(2, u32(int(time.time()))) + subpacket(33, b"\x06" + fingerprint(body))
    if signature_type == 0x1F:
        hashed += subpacket(27, b"\x03")  # certify and sign
    salt = secrets.token_bytes(32)  # v6 salt length for SHA-512
    header = bytes([6, signature_type, algorithm, 10]) + u32(len(hashed)) + hashed
    digest = hashlib.sha512(salt)
    for chunk in chunks:
        digest.update(chunk)
    digest.update(header + b"\x06\xff" + u32(len(header)))
    value = digest.digest()
    signature = signer(value)
    if len(signature) != sum(SUITES[algorithm][2:]):
        raise ValueError("Unexpected composite signature length")
    return packet(2, header + u32(0) + value[:2] + bytes([len(salt)]) + salt + signature)


def apdu(connection, ins, p1, p2, data=b"", response_size=0):
    command = [0, ins, p1, p2]
    if data:
        if len(data) > 255:
            raise ValueError("Short APDU data is limited to 255 bytes")
        command += [len(data), *data]
    if response_size:
        command.append(min(response_size, 256) % 256)
    output = bytearray()
    while True:
        response, sw1, sw2 = connection.transmit(command)
        output.extend(response)
        if len(output) > response_size:
            raise ValueError("Unexpected APDU response length")
        if (sw1, sw2) == (0x90, 0):
            return bytes(output)
        if sw1 != 0x61:
            raise CardStatus(sw1 << 8 | sw2)
        remaining = response_size - len(output)
        if remaining <= 0 or not response:
            raise ValueError("Invalid APDU continuation")
        command = [0, 0xC0, 0, 0, min(remaining, sw2 or 256) % 256]


def verify_pin(connection, reference):
    kdf = apdu(connection, 0xCA, 0, 0xF9, response_size=128)
    if kdf not in (b"\x81\x01\x00", b"\xf9\x03\x81\x01\x00"):
        raise ValueError("This host requires the card's KDF data object to be disabled")
    label = "Admin PIN" if reference == 0x83 else "Signing PIN"
    pin = getpass.getpass(f"{label}: ").encode("utf-8")
    if not pin or len(pin) > 64:
        raise ValueError("PIN must contain 1–64 bytes")
    apdu(connection, 0x20, 0, reference, pin)


def public_key(connection, algorithm, create=False):
    key_size = sum(SUITES[algorithm][:2])
    try:
        body = apdu(connection, 0x47, 0x81, algorithm, b"\xb6\x00", 10 + key_size)
    except CardStatus as error:
        if not create or error.status != 0x6A88:
            raise
        verify_pin(connection, 0x83)
        params = b"\xb6\x00" + u32(int(time.time()))
        body = apdu(connection, 0x47, 0x80, algorithm, params, 10 + key_size)
    if (len(body) != 10 + key_size or body[0] != 6 or body[5] != algorithm
            or body[6:10] != u32(key_size)):
        raise ValueError("Invalid v6 public key body from card")
    return body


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


def card_signer(connection, algorithm):
    def sign(digest):
        verify_pin(connection, 0x81)
        return apdu(connection, 0x2A, 0x9E, algorithm, digest, sum(SUITES[algorithm][2:]))
    return sign


def file_chunks(path):
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            yield chunk


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", help="exact PC/SC reader name")
    parser.add_argument("--suite", choices=SUITES, type=int, default=30)
    commands = parser.add_subparsers(dest="command", required=True)
    provision = commands.add_parser("provision", help="create the slot if empty and write its public certificate")
    provision.add_argument("output", type=Path)
    sign = commands.add_parser("sign", help="create a binary detached signature")
    sign.add_argument("certificate", type=Path, help="public certificate previously written by provision")
    sign.add_argument("message", type=Path)
    sign.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        parser.error(f"Output already exists: {args.output}")

    try:
        from smartcard.Exceptions import SmartcardException
        from smartcard.pcsc.PCSCExceptions import BaseSCardException
    except ModuleNotFoundError as error:
        if error.name != "smartcard":
            raise
        sys.exit("pyscard is missing. From a fresh terminal, run nix-shell in the project directory and retry.")

    try:
        with open_card(args.reader) as connection:
            body = public_key(connection, args.suite, args.command == "provision")
            signer = card_signer(connection, args.suite)
            if args.command == "provision":
                result = packet(6, body) + make_signature(body, 0x1F, [key_frame(body)], signer)
            else:
                expected_key = packet(6, body)
                with args.certificate.open("rb") as cert:
                    if cert.read(len(expected_key)) != expected_key:
                        raise ValueError("The card key does not match the provisioned certificate")
                result = make_signature(body, 0, file_chunks(args.message), signer)
        with args.output.open("xb") as output:
            output.write(result)
        print(f"Signer {fingerprint(body).hex().upper()}")
    except (CardStatus, SmartcardException, BaseSCardException, OSError, ValueError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
