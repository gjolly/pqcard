"""PC/SC transport helpers shared by the PQCARD host tools.

The module deliberately imports :mod:`smartcard` lazily so the pure protocol
tests and the SSH agent's request handling can be exercised without pyscard.
"""

from __future__ import annotations

from contextlib import contextmanager, suppress
from typing import TYPE_CHECKING, Protocol, runtime_checkable

from .encoding import ListRecord

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

    from smartcard.pcsc.PCSCReader import Connection

AID = bytes.fromhex("d27600012401")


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
        raise CardUnavailable("no PC/SC readers found")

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
