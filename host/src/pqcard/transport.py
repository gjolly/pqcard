"""PC/SC transport helpers shared by the PQCARD host tools.

The module deliberately imports :mod:`smartcard` lazily so the pure protocol
tests and the SSH agent's request handling can be exercised without pyscard.
"""

from __future__ import annotations

import time
from contextlib import contextmanager, suppress
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from .ccid import no_readers_message
from .encoding import ListRecord

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator, Sequence

    from smartcard.pcsc.PCSCReader import Connection

AID = bytes.fromhex("d27600012401")

# Firmware CCID framing limits (ADR-001: USB_BUFFER_SIZE=5120, CCID header=10).
USB_BUFFER_SIZE = 5120
CCID_HEADER_SIZE = 10
MAX_CCID_APDU_SIZE = USB_BUFFER_SIZE - CCID_HEADER_SIZE
# 4-byte header + 3-byte extended Lc + 2-byte extended Le = 9 bytes overhead.
MAX_EXTENDED_APDU_DATA = MAX_CCID_APDU_SIZE - 9
MAX_UPDATE_CHUNK_SIZE = 4096


@runtime_checkable
class CardConnection(Protocol):
    """The subset of a pyScard/pyscard connection used by PQCARD.

    Both the real pyscard connection and the fake connection used by the host
    tests implement this protocol. Keeping it explicit makes the card boundary
    type-checkable without importing pyscard at module import time.
    """

    def transmit(self, command: Sequence[int], /) -> tuple[list[int], int, int]:
        """Send one APDU, returning ``(data, sw1, sw2)``."""
        ...

    def disconnect(self) -> None:
        """Release the PC/SC connection."""
        ...


class CardStatus(Exception):
    """A non-0x9000 status word returned by the card."""

    def __init__(self, status: int):
        self.status = status
        super().__init__(f"Card returned {status:04X}")

    @property
    def retries(self) -> int | None:
        """Remaining PIN retries for a 0x63Cx response, otherwise ``None``."""
        if self.status & 0xFFF0 == 0x63C0:
            return self.status & 0x0F
        return None


class CardUnavailable(Exception):
    """The reader, card, or card application is not reachable."""


class TransferTimeout(CardUnavailable):
    """A multi-APDU transfer exceeded its wall-clock deadline."""


def _transmit_and_chain(
    connection: CardConnection,
    command: list[int],
    response_size: int,
) -> bytes:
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


def apdu(
    connection: CardConnection,
    ins: int,
    p1: int,
    p2: int,
    data: bytes = b"",
    response_size: int = 0,
) -> bytes:
    """Send a short APDU and collect a chained response."""
    command = [0, ins, p1, p2]
    if data:
        if len(data) > 255:
            raise ValueError("this host tool only sends short APDUs")
        command += [len(data), *data]
    if response_size:
        command.append(min(response_size, 256) % 256)
    return _transmit_and_chain(connection, command, response_size)


def apdu_extended(
    connection: CardConnection,
    ins: int,
    p1: int,
    p2: int,
    data: bytes = b"",
    response_size: int = 0,
) -> bytes:
    """Send a short or ISO 7816-4 extended APDU within CCID buffer limits."""
    if len(data) <= 255 and response_size <= 256:
        return apdu(connection, ins, p1, p2, data, response_size)
    if len(data) > MAX_EXTENDED_APDU_DATA:
        raise ValueError(
            f"extended APDU payload {len(data)} exceeds CCID limit "
            f"{MAX_EXTENDED_APDU_DATA}"
        )
    if response_size < 0 or response_size > 65536:
        raise ValueError("response_size must be in 0..65536")

    command = [0, ins, p1, p2]
    if data:
        command += [0x00, (len(data) >> 8) & 0xFF, len(data) & 0xFF, *data]
        if response_size:
            le = 0 if response_size == 65536 else response_size
            command += [(le >> 8) & 0xFF, le & 0xFF]
    elif response_size:
        le = 0 if response_size == 65536 else response_size
        command += [0x00, (le >> 8) & 0xFF, le & 0xFF]

    if len(command) > MAX_CCID_APDU_SIZE:
        raise ValueError(
            f"APDU length {len(command)} exceeds CCID limit {MAX_CCID_APDU_SIZE}"
        )
    return _transmit_and_chain(connection, command, response_size)


def stream_update_chunks(
    connection: CardConnection,
    ins: int,
    p1: int,
    p2: int,
    image: bytes,
    *,
    chunk_size: int = MAX_UPDATE_CHUNK_SIZE,
    timeout_seconds: float = 120.0,
    max_retries: int = 2,
    abort_fn: Callable[[], None] | None = None,
    progress_fn: Callable[[int, int], None] | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    """Stream ``image`` as offset-prefixed extended APDUs with timeout and abort."""
    if not image:
        raise ValueError("update image must not be empty")
    if chunk_size <= 0 or chunk_size > MAX_UPDATE_CHUNK_SIZE:
        raise ValueError(f"chunk_size must be in 1..{MAX_UPDATE_CHUNK_SIZE}")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    if max_retries < 0:
        raise ValueError("max_retries must be non-negative")

    deadline = clock() + timeout_seconds
    total = len(image)
    offset = 0

    def _safe_abort() -> None:
        if abort_fn is not None:
            with suppress(Exception):
                abort_fn()

    while offset < total:
        if clock() > deadline:
            _safe_abort()
            raise TransferTimeout(
                f"update transfer timed out at {offset}/{total} bytes"
            )
        chunk = image[offset : offset + chunk_size]
        payload = offset.to_bytes(4, "big") + chunk
        expected_next = offset + len(chunk)

        attempt = 0
        while True:
            try:
                reply = apdu_extended(
                    connection,
                    ins,
                    p1,
                    p2,
                    payload,
                    response_size=4,
                )
                break
            except CardStatus:
                _safe_abort()
                raise
            except Exception:
                attempt += 1
                if attempt > max_retries or clock() > deadline:
                    _safe_abort()
                    raise

        if len(reply) != 4:
            _safe_abort()
            raise ValueError(f"unexpected DATA response length {len(reply)}")
        card_next = int.from_bytes(reply, "big")
        if card_next != expected_next:
            _safe_abort()
            raise ValueError(
                f"card reported offset {card_next}, expected {expected_next}"
            )
        offset = expected_next
        if progress_fn is not None:
            progress_fn(offset, total)

    return offset


def reader_names() -> list[str]:
    """Return the PC/SC reader names, or an empty list without pyscard."""
    try:
        from smartcard.System import readers
    except ModuleNotFoundError:
        return []
    try:
        return [str(reader) for reader in readers()]
    except Exception:
        return []


def connect_card(reader_name: str | None = None) -> CardConnection:
    """Open an exclusive connection to the first PQCARD-compatible reader.

    ``reader_name`` selects an exact PC/SC reader.  Without it, readers are
    tried in order and the first one answering the OpenPGP AID is used.
    """
    try:
        from smartcard.scard import SCARD_SHARE_EXCLUSIVE
        from smartcard.System import readers
    except ModuleNotFoundError as error:
        if error.name == "smartcard":
            raise CardUnavailable(
                "pyscard is missing; install pqcard with its runtime dependencies"
            ) from error
        raise

    try:
        available = readers()
    except Exception as error:
        raise CardUnavailable(f"cannot enumerate PC/SC readers: {error}") from error
    if not available:
        raise CardUnavailable(no_readers_message())

    names = [str(reader) for reader in available]
    if reader_name is not None:
        selected = [reader for reader in available if str(reader) == reader_name]
        if not selected:
            raise CardUnavailable(
                f"reader {reader_name!r} not found; readers: {', '.join(names)}"
            )
    else:
        selected = list(available)

    errors: list[str] = []
    for reader in selected:
        connection: Connection | None = None
        try:
            connection = reader.createConnection()
            connection.connect(mode=SCARD_SHARE_EXCLUSIVE)
            apdu(connection, 0xA4, 4, 0, AID, response_size=256)
            return connection
        except CardStatus as error:
            errors.append(f"{reader}: {error}")
            if connection is not None:
                _safe_disconnect(connection)
        except Exception as error:
            errors.append(f"{reader}: {error}")
            if connection is not None:
                _safe_disconnect(connection)

    raise CardUnavailable(
        "no PQCARD reader available" + (f" ({'; '.join(errors)})" if errors else "")
    )


def _safe_disconnect(connection: CardConnection) -> None:
    with suppress(Exception):
        connection.disconnect()


@contextmanager
def open_card(reader_name: str | None = None) -> Iterator[CardConnection]:
    """Context manager around :func:`connect_card`."""
    connection = connect_card(reader_name)
    try:
        yield connection
    finally:
        _safe_disconnect(connection)


def parse_public_response(data: bytes) -> tuple[bytes, bytes]:
    """Split ``PQC_KEY get-public`` into the ML-DSA and classical keys."""
    if len(data) < 4:
        raise ValueError("truncated public response")
    ml_len = int.from_bytes(data[:2], "big")
    ml = data[2 : 2 + ml_len]
    offset = 2 + ml_len
    if len(data) < offset + 2:
        raise ValueError("truncated classical public length")
    classical_len = int.from_bytes(data[offset : offset + 2], "big")
    classical = data[offset + 2 : offset + 2 + classical_len]
    if len(classical) != classical_len or offset + 2 + classical_len != len(data):
        raise ValueError("invalid public response")
    return ml, classical


def parse_list_records(data: bytes) -> list[ListRecord]:
    """Parse the compact records returned by ``PQC_LIST``."""
    records: list[ListRecord] = []
    offset = 0
    while offset < len(data):
        if len(data) - offset < 5:
            raise ValueError("truncated PQC_LIST record")
        slot, level, classical, flags, label_len = data[offset : offset + 5]
        offset += 5
        if len(data) - offset < label_len + 1:
            raise ValueError("truncated PQC_LIST label")
        label = data[offset : offset + label_len]
        offset += label_len
        comment_len = data[offset]
        offset += 1
        if len(data) - offset < comment_len:
            raise ValueError("truncated PQC_LIST comment")
        comment = data[offset : offset + comment_len]
        offset += comment_len
        records.append(
            ListRecord(
                slot=slot,
                level=level,
                classical=classical,
                flags=flags,
                label=label.decode("ascii", "replace"),
                comment=comment.decode("utf-8", "replace"),
            )
        )
    return records
