"""Tests for extended APDU framing and chunked OTA transport."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

from pqcard.transport import (
    MAX_CCID_APDU_SIZE,
    MAX_EXTENDED_APDU_DATA,
    MAX_UPDATE_CHUNK_SIZE,
    CardStatus,
    TransferTimeout,
    apdu,
    apdu_extended,
    stream_update_chunks,
)

from .support import TypedTestCase

if TYPE_CHECKING:
    from collections.abc import Sequence


class _FakeUpdateCard:
    def __init__(
        self, *, fail_once_at: int | None = None, fail_status: int | None = None
    ) -> None:
        self.received = bytearray()
        self.max_apdu_seen = 0
        self.command_count = 0
        self.fail_once_at = fail_once_at
        self.fail_status = fail_status
        self.failed_once = False

    def transmit(self, command: Sequence[int], /) -> tuple[list[int], int, int]:
        raw = bytes(command)
        self.command_count += 1
        self.max_apdu_seen = max(self.max_apdu_seen, len(raw))
        if len(raw) > MAX_CCID_APDU_SIZE:
            return [], 0x6F, 0x00
        if self.fail_status is not None:
            return [], (self.fail_status >> 8) & 0xFF, self.fail_status & 0xFF
        if len(raw) >= 7 and raw[4] == 0x00:
            lc = int.from_bytes(raw[5:7], "big")
            payload = raw[7 : 7 + lc]
        else:
            lc = raw[4]
            payload = raw[5 : 5 + lc]
        offset = int.from_bytes(payload[:4], "big")
        if (
            self.fail_once_at is not None
            and offset == self.fail_once_at
            and not self.failed_once
        ):
            self.failed_once = True
            raise RuntimeError("transient USB glitch")
        if offset != len(self.received):
            return [], 0x6A, 0x80
        self.received.extend(payload[4:])
        return list(len(self.received).to_bytes(4, "big")), 0x90, 0x00

    def disconnect(self) -> None:
        return None


class ExtendedTransportTests(TypedTestCase):
    def test_short_apdu_still_rejects_over_255(self) -> None:
        card = _FakeUpdateCard()
        with self.assertRaises(ValueError):
            apdu(card, 0x74, 0x02, 0x00, b"\x00" * 256)

    def test_extended_apdu_rejects_over_ccid_limit(self) -> None:
        card = _FakeUpdateCard()
        with self.assertRaises(ValueError):
            apdu_extended(
                card, 0x74, 0x01, 0x00, b"\x00" * (MAX_EXTENDED_APDU_DATA + 1)
            )

    def test_stream_600kb_image_within_ccid_limits(self) -> None:
        image = bytes((i * 31 + 7) & 0xFF for i in range(600 * 1024 + 137))
        card = _FakeUpdateCard()
        progress: list[tuple[int, int]] = []

        sent = stream_update_chunks(
            card,
            0x74,
            0x02,
            0x00,
            image,
            chunk_size=MAX_UPDATE_CHUNK_SIZE,
            progress_fn=lambda done, total: progress.append((done, total)),
        )

        self.assertEqual(sent, len(image))
        self.assertEqual(
            hashlib.sha256(card.received).digest(), hashlib.sha256(image).digest()
        )
        self.assertLessEqual(card.max_apdu_seen, MAX_CCID_APDU_SIZE)
        self.assertEqual(progress[-1], (len(image), len(image)))
        self.assertEqual(
            card.command_count,
            (len(image) + MAX_UPDATE_CHUNK_SIZE - 1) // MAX_UPDATE_CHUNK_SIZE,
        )

    def test_stream_retries_transient_error_and_succeeds(self) -> None:
        image = b"A" * 10000
        card = _FakeUpdateCard(fail_once_at=4096)
        aborted = False

        def on_abort() -> None:
            nonlocal aborted
            aborted = True

        sent = stream_update_chunks(
            card,
            0x74,
            0x02,
            0x00,
            image,
            max_retries=1,
            abort_fn=on_abort,
        )

        self.assertEqual(sent, len(image))
        self.assertFalse(aborted)
        self.assertEqual(bytes(card.received), image)

    def test_stream_timeout_aborts_and_raises(self) -> None:
        image = b"B" * 16384
        card = _FakeUpdateCard()
        ticks = iter([0.0, 0.5, 5.0, 15.0])
        aborted = False

        def on_abort() -> None:
            nonlocal aborted
            aborted = True

        with self.assertRaises(TransferTimeout):
            stream_update_chunks(
                card,
                0x74,
                0x02,
                0x00,
                image,
                timeout_seconds=2.0,
                abort_fn=on_abort,
                clock=lambda: next(ticks),
            )
        self.assertTrue(aborted)

    def test_stream_card_status_aborts_immediately(self) -> None:
        image = b"C" * 8192
        card = _FakeUpdateCard(fail_status=0x6982)
        aborted = False

        def on_abort() -> None:
            nonlocal aborted
            aborted = True

        with self.assertRaises(CardStatus) as raised:
            stream_update_chunks(card, 0x74, 0x02, 0x00, image, abort_fn=on_abort)

        self.assertTrue(aborted)
        self.assertEqual(getattr(raised.exception, "status", 0), 0x6982)
