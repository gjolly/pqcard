#!/usr/bin/env python3
"""pqcard-agent: an OpenSSH agent backed by the PQCARD composite key slots.

The agent owns the PC/SC connection, enumerates the card slots, and speaks the
standard SSH agent protocol on a Unix socket.  Private key material never leaves
the card: a sign request is reduced to SHA-512(data), the card builds the
composite message representative from its stored label, and the agent only sees
the component signature.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import hashlib
import hmac
import logging
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO, TYPE_CHECKING, Literal, Protocol, TextIO, cast

from . import __version__
from . import encoding as pqc
from .ccid import no_readers_message
from .keyfile import AddIdentity, build_import_payload, parse_add_identity
from .transport import (
    CardConnection,
    CardStatus,
    CardUnavailable,
    apdu,
    connect_card,
    parse_list_records,
    parse_public_response,
    reader_names,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence
    from types import FrameType

LOG = logging.getLogger("pqcard-agent")

# SSH agent protocol message numbers (PROTOCOL.agent).
SSH2_AGENT_FAILURE = 5
SSH2_AGENT_SUCCESS = 6
SSH_AGENTC_REQUEST_IDENTITIES = 11
SSH2_AGENT_IDENTITIES_ANSWER = 12
SSH_AGENTC_SIGN_REQUEST = 13
SSH2_AGENT_SIGN_RESPONSE = 14
SSH_AGENTC_ADD_IDENTITY = 17
SSH_AGENTC_REMOVE_IDENTITY = 18
SSH_AGENTC_REMOVE_ALL_IDENTITIES = 19
SSH_AGENTC_LOCK = 22
SSH_AGENTC_UNLOCK = 23
SSH_AGENTC_ADD_ID_CONSTRAINED = 25
SSH_AGENTC_EXTENSION = 27
SSH_AGENT_EXTENSION_FAILURE = 28

PQC_INS_VERIFY = 0x20
PQC_INS_LIST = 0x71
PQC_INS_KEY = 0x72
PQC_INS_SIGN = 0x73
PQC_KEY_IMPORT = 0x02
PQC_KEY_GET_PUBLIC = 0x04
PQC_P1_SIGN = 0x9E

PW1 = 0x81
PW3 = 0x83
PQC_FLAG_REQUIRE_BUTTON = 0x01

MAX_MESSAGE_SIZE = 16 * 1024 * 1024
DEFAULT_PIN_TIMEOUT = 300.0


class AgentError(Exception):
    """An expected failure that should become SSH2_AGENT_FAILURE."""


class ProtocolError(AgentError):
    """The client sent a malformed agent request."""


class PinError(AgentError):
    """PIN entry failed or the card rejected the PIN."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class ButtonTimeout(AgentError):
    """The card's BOOT-button approval window expired."""


class KeyNotFound(AgentError):
    """The requested SSH key is not present on the card."""


class CardLocked(AgentError):
    """The agent is locked."""


@dataclass(frozen=True)
class AgentKey:
    slot: int
    algorithm: pqc.Algorithm
    key_blob: bytes
    comment: bytes
    flags: int = 0


class AgentBackend(Protocol):
    """The operations the agent needs from a card backend."""

    def identities(self) -> list[AgentKey]: ...

    def import_key(self, request: AddIdentity) -> AgentKey: ...

    def sign(self, key: AgentKey, data: bytes) -> bytes: ...

    def clear_pins(self) -> None: ...


PinStatus = Literal["ok", "cancelled", "unavailable"]


def describe_status(status: int) -> str:
    """Translate a card status word into a message suitable for a log/prompt."""
    if status & 0xFFF0 == 0x63C0:
        return f"wrong PIN ({status & 0x0F} retries left)"
    messages = {
        0x6600: "button approval timed out",
        0x6400: "card execution error",
        0x6581: "card memory failure",
        0x6700: "wrong data length",
        0x6982: "PIN not verified",
        0x6983: "PIN locked",
        0x6985: "card condition not satisfied",
        0x6A86: "invalid slot or operation",
        0x6A88: "no key in slot",
    }
    return messages.get(status, f"card error {status:04X}")


def read_u32(data: bytes, offset: int) -> tuple[int, int]:
    if offset + 4 > len(data):
        raise ProtocolError("truncated uint32")
    return int.from_bytes(data[offset : offset + 4], "big"), offset + 4


def read_string(data: bytes, offset: int) -> tuple[bytes, int]:
    length, offset = read_u32(data, offset)
    end = offset + length
    if end > len(data):
        raise ProtocolError("truncated SSH string")
    return data[offset:end], end


class PinCache:
    """In-memory PIN cache with an expiry, cleared on lock/card reset."""

    def __init__(self, timeout: float = DEFAULT_PIN_TIMEOUT):
        self.timeout = max(0.0, float(timeout))
        self._entries: dict[int, tuple[bytes, float]] = {}
        self._lock = threading.Lock()

    def get(self, reference: int) -> bytes | None:
        with self._lock:
            entry = self._entries.get(reference)
            if entry is None:
                return None
            pin, expires = entry
            if expires <= time.monotonic():
                self._entries.pop(reference, None)
                return None
            return pin

    def put(self, reference: int, pin: bytes) -> None:
        if self.timeout <= 0:
            return
        with self._lock:
            self._entries[reference] = (bytes(pin), time.monotonic() + self.timeout)

    def discard(self, reference: int) -> None:
        with self._lock:
            self._entries.pop(reference, None)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def _assuan_escape(value: str) -> str:
    return "".join(
        character if character not in "%\r\n" else f"%{ord(character):02X}"
        for character in value
    )


def _assuan_unescape(value: str) -> str:
    output = bytearray()
    index = 0
    while index < len(value):
        if value[index] == "%" and index + 2 < len(value):
            try:
                output.append(int(value[index + 1 : index + 3], 16))
                index += 3
                continue
            except ValueError:
                pass
        output.extend(value[index].encode("utf-8"))
        index += 1
    return output.decode("utf-8", "replace")


def _pinentry_prompt(
    program: str, description: str, prompt: str
) -> tuple[PinStatus, bytes | None]:
    """Run pinentry and return ``(status, pin)`` with status ok/cancelled/unavailable."""
    process: subprocess.Popen[str]
    try:
        process = subprocess.Popen(
            [program],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
    except OSError:
        return "unavailable", None

    stdin = cast("IO[str]", process.stdin)
    stdout = cast("IO[str]", process.stdout)

    def send(line: str) -> None:
        stdin.write(line + "\n")
        stdin.flush()

    try:
        try:
            tty = os.ttyname(cast("TextIO", sys.stdin).fileno())
        except (OSError, ValueError):
            tty = None
        if tty:
            send(f"OPTION ttyname={tty}")
        send("SETTITLE PQCARD")
        send(f"SETDESC {_assuan_escape(description)}")
        send(f"SETPROMPT {_assuan_escape(prompt)}")
        send("GETPIN")

        pin: str | None = None
        while True:
            line = stdout.readline()
            if not line:
                return "unavailable", None
            line = line.rstrip("\r\n")
            if line.startswith("D "):
                pin = _assuan_unescape(line[2:])
            elif line.startswith("ERR"):
                return "cancelled", None
            elif line.startswith("OK") and pin is not None:
                return "ok", pin.encode("utf-8")
            # The first "OK Pleased to meet you" greeting and the command
            # acknowledgements are not the GETPIN result.  Keep reading until
            # a PIN or an error arrives.
    except (BrokenPipeError, OSError):
        return "unavailable", None
    finally:
        with contextlib.suppress(OSError):
            stdin.close()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()


def _systemd_ask_password(description: str) -> tuple[PinStatus, bytes | None]:
    executable = shutil.which("systemd-ask-password")
    if executable is None:
        return "unavailable", None
    try:
        result = subprocess.run(
            [executable, "--", description],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return "unavailable", None
    if result.returncode != 0:
        return "cancelled", None
    return "ok", result.stdout.rstrip("\r\n").encode("utf-8")


class PinPrompter:
    """Prompt for a PIN via pinentry, systemd-ask-password, or the terminal."""

    def __init__(
        self, pinentry_program: str | None = None, allow_terminal: bool = True
    ):
        self.pinentry_program = (
            pinentry_program
            if pinentry_program is not None
            else os.environ.get("PQCARD_PINENTRY") or shutil.which("pinentry")
        )
        self.allow_terminal = allow_terminal

    def __call__(self, reference: int) -> bytes:
        label = "Admin PIN" if reference == PW3 else "Signing PIN"
        description = (
            "Enter the PQCARD admin PIN (PW3)"
            if reference == PW3
            else "Enter the PQCARD signing PIN (PW1)"
        )

        if self.pinentry_program:
            status, pin = _pinentry_prompt(
                self.pinentry_program, description, f"{label}:"
            )
            if status == "ok" and pin is not None:
                return self._validate(reference, pin)
            if status == "cancelled":
                raise PinError("PIN entry cancelled")

        status, pin = _systemd_ask_password(description)
        if status == "ok" and pin is not None:
            return self._validate(reference, pin)
        if status == "cancelled":
            raise PinError("PIN entry cancelled")

        if self.allow_terminal and cast("TextIO", sys.stdin).isatty():
            try:
                pin = getpass.getpass(f"{label}: ").encode("utf-8")
            except (EOFError, KeyboardInterrupt) as error:
                raise PinError("PIN entry cancelled") from error
            return self._validate(reference, pin)

        raise PinError(
            "no PIN prompt available; install pinentry or systemd-ask-password, "
            "or run the agent with --foreground in a terminal"
        )

    @staticmethod
    def _validate(reference: int, pin: bytes) -> bytes:
        minimum = 8 if reference == PW3 else 6
        if len(pin) < minimum or len(pin) > 127:
            label = "Admin PIN" if reference == PW3 else "Signing PIN"
            raise PinError(f"{label} must contain at least {minimum} bytes")
        return pin


def notify_button_wait() -> None:
    """Tell the user that the card is waiting for BOOT."""
    message = "Press the BOOT button on the card"
    executable = shutil.which("notify-send")
    if executable is not None and (
        os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
    ):
        try:
            subprocess.Popen(
                [executable, "-a", "pqcard-agent", "-t", "5000", "PQCARD", message],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return
        except OSError:
            pass
    LOG.warning(message)
    print(message, file=sys.stderr, flush=True)


class CardSession:
    """A lazily connected, exclusive PC/SC session for one PQCARD."""

    def __init__(
        self,
        reader: str | None = None,
        on_reset: Callable[[], None] | None = None,
    ):
        self.reader = reader
        self.on_reset = on_reset
        self.connection: CardConnection | None = None
        self.verified_references: set[int] = set()
        self._lock = threading.RLock()

    def close(self) -> None:
        with self._lock:
            connection = self.connection
            self.connection = None
            self.verified_references.clear()
            if connection is not None:
                with contextlib.suppress(Exception):
                    connection.disconnect()

    def _drop(self) -> None:
        self.close()
        if self.on_reset is not None:
            self.on_reset()

    def _ensure_connected(self) -> None:
        if self.connection is None:
            self.connection = connect_card(self.reader)
            self.verified_references.clear()

    def transmit(
        self,
        ins: int,
        p1: int,
        p2: int,
        data: bytes = b"",
        response_size: int = 0,
    ) -> bytes:
        with self._lock:
            try:
                self._ensure_connected()
                if self.connection is None:  # pragma: no cover - _ensure_connected
                    raise CardUnavailable("card connection was not established")
                return apdu(
                    self.connection,
                    ins,
                    p1,
                    p2,
                    data,
                    response_size=response_size,
                )
            except CardStatus:
                raise
            except CardUnavailable:
                self._drop()
                raise
            except Exception as error:
                self._drop()
                raise CardUnavailable(str(error)) from error

    def is_verified(self, reference: int) -> bool:
        with self._lock:
            return reference in self.verified_references

    def invalidate_verified(self, reference: int | None = None) -> None:
        with self._lock:
            if reference is None:
                self.verified_references.clear()
            else:
                self.verified_references.discard(reference)

    def verify_pin(self, reference: int, pin: bytes) -> None:
        with self._lock:
            try:
                self.transmit(PQC_INS_VERIFY, 0, reference, pin)
            except CardStatus:
                self.verified_references.discard(reference)
                raise
            self.verified_references.add(reference)

    def list_records(self) -> list[pqc.ListRecord]:
        return parse_list_records(self.transmit(PQC_INS_LIST, 0, 0, response_size=4096))

    def get_public(self, slot: int) -> tuple[bytes, bytes]:
        return parse_public_response(
            self.transmit(PQC_INS_KEY, PQC_KEY_GET_PUBLIC, slot, response_size=4096)
        )

    def import_key(self, slot: int, payload: bytes) -> tuple[bytes, bytes]:
        return parse_public_response(
            self.transmit(
                PQC_INS_KEY, PQC_KEY_IMPORT, slot, payload, response_size=4096
            )
        )

    def sign(self, slot: int, digest: bytes) -> bytes:
        return self.transmit(
            PQC_INS_SIGN, PQC_P1_SIGN, slot, digest, response_size=8192
        )


class PqcCardBackend:
    """Card-backed identities and signing for the agent."""

    def __init__(
        self,
        reader: str | None = None,
        pin_timeout: float = DEFAULT_PIN_TIMEOUT,
        prompter: Callable[[int], bytes] | None = None,
        notifier: Callable[[], None] | None = None,
        session: CardSession | None = None,
    ):
        self.pin_cache = PinCache(pin_timeout)
        self.prompter = prompter or PinPrompter()
        self.notifier = notifier or notify_button_wait
        self.session = session or CardSession(
            reader=reader, on_reset=self.pin_cache.clear
        )
        if session is not None:
            session.on_reset = self.pin_cache.clear
        self._lock = threading.RLock()

    def close(self) -> None:
        self.session.close()

    def clear_pins(self) -> None:
        self.pin_cache.clear()
        # Forget the card's "verified" bit too, so the next signature after an
        # unlock prompts for the PIN again instead of silently reusing it.
        self.session.invalidate_verified()

    def identities(self) -> list[AgentKey]:
        with self._lock:
            keys = []
            for record in self.session.list_records():
                algorithm = algorithm_for_record(record)
                if algorithm is None:
                    LOG.warning(
                        "slot %d: unsupported or mismatched algorithm "
                        "(level=%d classical=%d label=%r)",
                        record["slot"],
                        record["level"],
                        record["classical"],
                        record["label"],
                    )
                    continue
                try:
                    mldsa_public, classical_public = self.session.get_public(
                        record["slot"]
                    )
                    key_blob = pqc.encode_public_key(
                        algorithm, mldsa_public, classical_public
                    )
                except CardStatus as error:
                    LOG.warning(
                        "slot %d: cannot read public key: %s",
                        record["slot"],
                        describe_status(error.status),
                    )
                    continue
                except ValueError as error:
                    LOG.warning(
                        "slot %d: invalid public key: %s", record["slot"], error
                    )
                    continue
                comment = record["comment"] or algorithm.name
                keys.append(
                    AgentKey(
                        slot=record["slot"],
                        algorithm=algorithm,
                        key_blob=key_blob,
                        comment=comment.encode("utf-8"),
                        flags=record["flags"],
                    )
                )
            keys.sort(key=lambda key: key.slot)
            return keys

    def import_key(self, request: AddIdentity) -> AgentKey:
        """Import a parsed ADD_IDENTITY key into the first free card slot."""
        key = request.key
        comment = (request.comment or key.algorithm.name.encode("utf-8"))[:128]
        with self._lock:
            records = self.session.list_records()
            occupied = {record["slot"] for record in records}
            slot = next(
                (
                    candidate
                    for candidate in range(pqc.PQC_SLOT_COUNT)
                    if candidate not in occupied
                ),
                None,
            )
            if slot is None:
                raise AgentError(
                    "all PQCARD key slots are occupied; "
                    "use pqcard delete --slot N to free one"
                )

            self._ensure_pin(PW3)
            payload = build_import_payload(key, comment)
            try:
                response = self.session.import_key(slot, payload)
            except CardStatus as error:
                raise AgentError(describe_status(error.status)) from error
            mldsa_public, classical_public = response
            if (mldsa_public, classical_public) != (
                key.mldsa_public,
                key.classical_public,
            ):
                raise AgentError(
                    "the card-derived public key does not match the imported "
                    "private key"
                )
            key_blob = pqc.encode_public_key(
                key.algorithm, mldsa_public, classical_public
            )
            return AgentKey(
                slot, key.algorithm, key_blob, comment, PQC_FLAG_REQUIRE_BUTTON
            )

    def sign(self, key: AgentKey, data: bytes) -> bytes:
        with self._lock:
            self._ensure_pin(PW1)
            digest = pqc.message_digest(data)
            try:
                signature = self._sign_once(key, digest)
            except CardStatus as error:
                if error.status != 0x6982:
                    raise AgentError(describe_status(error.status)) from error
                # The card was reset behind the agent's back.  Re-verify the
                # cached PIN and try once more.
                self.session.invalidate_verified(PW1)
                self._ensure_pin(PW1, force=True)
                try:
                    signature = self._sign_once(key, digest)
                except CardStatus as retry_error:
                    raise AgentError(
                        describe_status(retry_error.status)
                    ) from retry_error

            classical_length = pqc.CLASSICAL_SIGNATURE_SIZES[key.algorithm.classical]
            mldsa_length = pqc.MLDSA_SIGNATURE_SIZES.get(key.algorithm.level, 0)
            if len(signature) != mldsa_length + classical_length:
                raise AgentError(
                    f"card returned {len(signature)} signature bytes, expected "
                    f"{mldsa_length + classical_length}"
                )
            return pqc.encode_signature(
                key.algorithm,
                signature[:mldsa_length],
                signature[mldsa_length:],
            )

    def _sign_once(self, key: AgentKey, digest: bytes) -> bytes:
        if key.flags & PQC_FLAG_REQUIRE_BUTTON:
            self.notifier()
        try:
            return self.session.sign(key.slot, digest)
        except CardStatus as error:
            if error.status == 0x6600:
                raise ButtonTimeout(
                    "button approval timed out; press the card's BOOT button "
                    "when it blinks"
                ) from error
            raise

    def _ensure_pin(self, reference: int, force: bool = False) -> None:
        if not force and self.session.is_verified(reference):
            return
        pin = self.pin_cache.get(reference)
        if pin is None:
            pin = self.prompter(reference)
        try:
            self.session.verify_pin(reference, pin)
        except CardStatus as error:
            self.pin_cache.discard(reference)
            raise PinError(describe_status(error.status), error.status) from error
        self.pin_cache.put(reference, pin)


def algorithm_for_record(record: pqc.ListRecord) -> pqc.Algorithm | None:
    return pqc.algorithm_for_record(record)


class Agent:
    """Transport-independent SSH agent request handler."""

    def __init__(self, backend: AgentBackend) -> None:
        self.backend = backend
        self.lock = threading.RLock()
        self.locked = False
        self._lock_digest: bytes | None = None
        self.hidden_keys: set[bytes] = set()
        self.expiries: dict[bytes, float] = {}
        self.card_keys: list[AgentKey] = []
        self.keys: list[AgentKey] = []
        self.by_blob: dict[bytes, AgentKey] = {}

    def handle(self, payload: bytes) -> bytes:
        if not payload:
            return bytes([SSH2_AGENT_FAILURE])
        request, body = payload[0], payload[1:]
        try:
            if request == SSH_AGENTC_REQUEST_IDENTITIES:
                if body:
                    raise ProtocolError("unexpected data in identity request")
                return self._identities()
            if request == SSH_AGENTC_SIGN_REQUEST:
                return self._sign(body)
            if request == SSH_AGENTC_LOCK:
                return self._lock_agent(body)
            if request == SSH_AGENTC_UNLOCK:
                return self._unlock_agent(body)
            if request == SSH_AGENTC_REMOVE_IDENTITY:
                return self._remove_identity(body)
            if request == SSH_AGENTC_REMOVE_ALL_IDENTITIES:
                return self._remove_all_identities(body)
            if request in (SSH_AGENTC_ADD_IDENTITY, SSH_AGENTC_ADD_ID_CONSTRAINED):
                return self._add_identity(body)
            if request == SSH_AGENTC_EXTENSION:
                return bytes([SSH_AGENT_EXTENSION_FAILURE])
            LOG.warning("unsupported agent request %d", request)
            return bytes([SSH2_AGENT_FAILURE])
        except CardStatus as error:
            LOG.warning("%s", describe_status(error.status))
            return bytes([SSH2_AGENT_FAILURE])
        except (AgentError, CardUnavailable, ValueError) as error:
            LOG.warning("%s", error)
            return bytes([SSH2_AGENT_FAILURE])
        except Exception:
            LOG.exception("unexpected agent failure")
            return bytes([SSH2_AGENT_FAILURE])

    def _refresh(self) -> None:
        try:
            keys = self.backend.identities()
        except CardUnavailable as error:
            LOG.warning("card unavailable: %s", error)
            keys = []
        except CardStatus as error:
            LOG.warning(
                "cannot enumerate card identities: %s", describe_status(error.status)
            )
            keys = []
        except Exception:
            LOG.exception("cannot enumerate card identities")
            keys = []

        self.card_keys = keys
        now = time.monotonic()
        for blob, expiry in list(self.expiries.items()):
            if expiry <= now:
                self.expiries.pop(blob, None)
                self.hidden_keys.add(blob)
        self.keys = [
            key
            for key in keys
            if key.key_blob not in self.hidden_keys
            and (key.key_blob not in self.expiries or self.expiries[key.key_blob] > now)
        ]
        self.by_blob = {key.key_blob: key for key in self.keys}

    def _identities(self) -> bytes:
        with self.lock:
            self._refresh()
            encoded = [
                pqc.ssh_string(key.key_blob) + pqc.ssh_string(key.comment)
                for key in self.keys
            ]
        return (
            bytes([SSH2_AGENT_IDENTITIES_ANSWER])
            + len(encoded).to_bytes(4, "big")
            + b"".join(encoded)
        )

    def _sign(self, body: bytes) -> bytes:
        key_blob, offset = read_string(body, 0)
        data, offset = read_string(body, offset)
        if offset + 4 <= len(body):
            flags, offset = read_u32(body, offset)
        else:
            flags = 0
        if offset != len(body):
            raise ProtocolError("trailing data in sign request")
        del flags

        with self.lock:
            if self.locked:
                raise CardLocked("agent is locked")
            key = self.by_blob.get(key_blob)
            if key is None:
                self._refresh()
                key = self.by_blob.get(key_blob)
            if key is None:
                raise KeyNotFound("requested key is not present on the card")
            signature = self.backend.sign(key, data)
        return bytes([SSH2_AGENT_SIGN_RESPONSE]) + pqc.ssh_string(signature)

    def _lock_agent(self, body: bytes) -> bytes:
        passphrase, offset = read_string(body, 0)
        if offset != len(body):
            raise ProtocolError("trailing data in lock request")
        with self.lock:
            if self.locked:
                return bytes([SSH2_AGENT_FAILURE])
            self.locked = True
            self._lock_digest = hashlib.sha256(passphrase).digest()
            self._clear_pins()
        return bytes([SSH2_AGENT_SUCCESS])

    def _unlock_agent(self, body: bytes) -> bytes:
        passphrase, offset = read_string(body, 0)
        if offset != len(body):
            raise ProtocolError("trailing data in unlock request")
        with self.lock:
            if not self.locked or self._lock_digest is None:
                return bytes([SSH2_AGENT_FAILURE])
            if not hmac.compare_digest(
                self._lock_digest, hashlib.sha256(passphrase).digest()
            ):
                return bytes([SSH2_AGENT_FAILURE])
            self.locked = False
            self._lock_digest = None
        return bytes([SSH2_AGENT_SUCCESS])

    def _add_identity(self, body: bytes) -> bytes:
        request = parse_add_identity(body)
        key_blob = request.key.public_blob
        with self.lock:
            if self.locked:
                raise CardLocked("agent is locked")
            self._refresh()
            if not any(card_key.key_blob == key_blob for card_key in self.card_keys):
                imported = self.backend.import_key(request)
                key_blob = imported.key_blob
            else:
                LOG.info("key is already present on the card; not re-importing")
            self.hidden_keys.discard(key_blob)
            if request.lifetime is not None:
                self.expiries[key_blob] = time.monotonic() + request.lifetime
            self._refresh()
        return bytes([SSH2_AGENT_SUCCESS])

    def _remove_identity(self, body: bytes) -> bytes:
        key_blob, offset = read_string(body, 0)
        if offset != len(body):
            raise ProtocolError("trailing data in remove request")
        with self.lock:
            self.hidden_keys.add(key_blob)
            self.expiries.pop(key_blob, None)
            self.by_blob.pop(key_blob, None)
            self.keys = [key for key in self.keys if key.key_blob != key_blob]
        return bytes([SSH2_AGENT_SUCCESS])

    def _remove_all_identities(self, body: bytes) -> bytes:
        if body:
            raise ProtocolError("unexpected data in remove-all request")
        with self.lock:
            # Hide what we already know before refreshing, then hide anything
            # the refresh finds.  This also works before the first
            # REQUEST_IDENTITIES, as ssh-add -D can do.
            self.hidden_keys.update(self.by_blob)
            self._refresh()
            self.hidden_keys.update(self.by_blob)
            self.expiries.clear()
            self.keys = []
            self.by_blob = {}
        return bytes([SSH2_AGENT_SUCCESS])

    def _clear_pins(self) -> None:
        self.backend.clear_pins()


def recv_exact(connection: socket.socket, size: int) -> bytes | None:
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            return None
        data.extend(chunk)
    return bytes(data)


class AgentServer:
    """Threaded Unix-socket server for an :class:`Agent`."""

    def __init__(self, socket_path: Path, agent: Agent):
        self.socket_path = Path(socket_path)
        self.agent = agent
        self._socket: socket.socket | None = None
        self._stop = threading.Event()
        self._clients: set[socket.socket] = set()
        self._clients_lock = threading.Lock()
        self._accept_thread: threading.Thread | None = None

    def prepare_socket(self) -> None:
        parent = self.socket_path.parent
        # mkdir applies 0700 when it creates the directory.  Do not chmod an
        # existing parent: --socket may point at a shared directory such as
        # /tmp, and the socket itself is already mode 0600.
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.socket_path.exists() or self.socket_path.is_symlink():
            try:
                mode = os.lstat(self.socket_path).st_mode
            except OSError:
                mode = 0
            if not stat.S_ISSOCK(mode):
                raise AgentError(f"{self.socket_path} exists and is not a socket")
            if self._socket_is_live():
                raise AgentError(f"another agent is listening on {self.socket_path}")
            self.socket_path.unlink()

    def _socket_is_live(self) -> bool:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(0.2)
        try:
            probe.connect(str(self.socket_path))
            return True
        except OSError:
            return False
        finally:
            probe.close()

    def start(self) -> None:
        self.prepare_socket()
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(str(self.socket_path))
            os.chmod(self.socket_path, 0o600)
            server.listen(64)
            server.settimeout(1.0)
        except Exception:
            server.close()
            raise
        self._socket = server
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="pqcard-agent-accept", daemon=True
        )
        self._accept_thread.start()

    def _accept_loop(self) -> None:
        server = self._socket
        if server is None:
            return
        while not self._stop.is_set():
            try:
                connection, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            thread = threading.Thread(
                target=self._serve_connection,
                args=(connection,),
                name="pqcard-agent-client",
                daemon=True,
            )
            thread.start()

    def _serve_connection(self, connection: socket.socket) -> None:
        with self._clients_lock:
            self._clients.add(connection)
        try:
            with connection:
                while not self._stop.is_set():
                    header = recv_exact(connection, 4)
                    if header is None:
                        return
                    length = int.from_bytes(header, "big")
                    if length > MAX_MESSAGE_SIZE:
                        LOG.warning(
                            "client sent oversized agent message (%d bytes)", length
                        )
                        return
                    payload = recv_exact(connection, length)
                    if payload is None:
                        return
                    response = self.agent.handle(payload)
                    connection.sendall(len(response).to_bytes(4, "big") + response)
        except OSError:
            pass
        finally:
            with self._clients_lock:
                self._clients.discard(connection)

    def request_stop(self) -> None:
        self._stop.set()

    def wait_stopped(self, timeout: float) -> bool:
        """Wait up to ``timeout`` seconds for a stop request."""
        return self._stop.wait(timeout)

    def stop(self) -> None:
        self._stop.set()
        if self._socket is not None:
            with contextlib.suppress(OSError):
                self._socket.close()
            self._socket = None
        with self._clients_lock:
            clients = list(self._clients)
            self._clients.clear()
        for client in clients:
            with contextlib.suppress(OSError):
                client.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                client.close()
        try:
            if self.socket_path.is_socket():
                self.socket_path.unlink()
        except OSError:
            pass

    def serve_forever(self) -> None:
        self.start()
        try:
            while not self._stop.wait(0.5):
                pass
        finally:
            self.stop()


def default_socket_path() -> Path:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if runtime:
        return Path(runtime) / "pqcard" / "agent.sock"
    return Path(tempfile.gettempdir()) / f"pqcard-{os.getuid()}" / "agent.sock"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="OpenSSH agent for PQCARD composite ML-DSA keys",
    )
    parser.add_argument("--reader", help="exact PC/SC reader name")
    parser.add_argument(
        "--socket",
        type=Path,
        help="Unix socket path (default: $XDG_RUNTIME_DIR/pqcard/agent.sock)",
    )
    parser.add_argument(
        "--pin-timeout",
        type=float,
        default=DEFAULT_PIN_TIMEOUT,
        help=f"PIN cache lifetime in seconds (default: {DEFAULT_PIN_TIMEOUT:g})",
    )
    parser.add_argument(
        "--foreground",
        action="store_true",
        help="run in the foreground (the current default)",
    )
    parser.add_argument(
        "--list-readers",
        action="store_true",
        help="print PC/SC reader names and exit",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="increase log verbosity",
    )
    parser.add_argument(
        "--version", action="version", version=f"pqcard-agent {__version__}"
    )
    return parser


class AgentArgs(Protocol):
    reader: str | None
    socket: Path | None
    pin_timeout: float
    foreground: bool
    list_readers: bool
    verbose: int


def main(argv: Sequence[str] | None = None) -> int:
    args = cast("AgentArgs", build_parser().parse_args(argv))
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    if args.list_readers:
        names = reader_names()
        if not names:
            print(no_readers_message(), file=sys.stderr)
            return 1
        for name in names:
            print(name)
        return 0

    socket_path = args.socket or default_socket_path()
    backend = PqcCardBackend(
        reader=args.reader,
        pin_timeout=args.pin_timeout,
    )
    agent = Agent(backend)
    server = AgentServer(socket_path, agent)

    def handle_signal(signum: int, frame: FrameType | None) -> None:
        del signum, frame
        server.request_stop()

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, handle_signal)

    try:
        server.start()
        LOG.info("listening on %s", socket_path)
        while not server.wait_stopped(0.5):
            pass
    except AgentError:
        LOG.exception("agent startup failed")
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        backend.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
