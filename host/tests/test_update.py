"""Tests for dual-signature CCID A/B firmware updates (``pqcard update``)."""

from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from pqcard import keys, update
from pqcard.transport import MAX_CCID_APDU_SIZE

from .support import TypedTestCase

if TYPE_CHECKING:
    from collections.abc import Sequence


def _fake_esp_app_image(version: str = "0.4.1", body_size: int = 12288) -> bytes:
    """Create a minimal synthetic image containing a valid ``esp_app_desc_t``."""
    header = bytearray(0x70)
    header[0x20:0x24] = update.ESP_APP_DESC_MAGIC.to_bytes(4, "little")
    ver_bytes = version.encode("ascii")
    header[0x30 : 0x30 + len(ver_bytes)] = ver_bytes
    body = bytes((i * 17 + 3) & 0xFF for i in range(body_size))
    return bytes(header) + body


class _FakeOtaCard:
    """In-memory model of the firmware's ``INS_PQC_UPDATE`` state machine."""

    def __init__(
        self,
        *,
        running_slot: int = 0,
        app_version: str = "0.4.0",
        simulate_rollback: bool = False,
        fail_ota_end: bool = False,
        fail_data_at: int | None = None,
    ) -> None:
        self.running_slot = running_slot
        self.app_version = app_version
        self.simulate_rollback = simulate_rollback
        self.fail_ota_end = fail_ota_end
        self.fail_data_at = fail_data_at

        self.pw3_verified = False
        self.provisioned_pk: bytes | None = None
        self.staged_pk: bytes | None = None
        self.session_state = 0
        self.expected_size = 0
        self.expected_sha256 = b""
        self.pending_version = ""
        self.received = bytearray()
        self.erased_inactive_slot = False
        self.aborted_count = 0
        self.activated = False

    def _decode_apdu(self, command: Sequence[int]) -> tuple[int, int, int, bytes]:
        raw = bytes(command)
        assert len(raw) <= MAX_CCID_APDU_SIZE
        ins, p1, p2 = raw[1], raw[2], raw[3]
        if len(raw) <= 5:
            return ins, p1, p2, b""
        if raw[4] == 0x00 and len(raw) >= 7:
            lc = int.from_bytes(raw[5:7], "big")
            return ins, p1, p2, raw[7 : 7 + lc]
        lc = raw[4]
        return ins, p1, p2, raw[5 : 5 + lc]

    def _status_bytes(self) -> list[int]:
        ver = self.app_version.encode("ascii")
        ver_padded = ver.ljust(update.APP_VERSION_SIZE, b"\x00")
        out = (
            bytes(
                [
                    1,
                    self.running_slot,
                    0,
                    self.session_state,
                    1 if self.provisioned_pk is not None else 0,
                    0,
                ]
            )
            + len(self.received).to_bytes(4, "big")
            + self.expected_size.to_bytes(4, "big")
            + (1).to_bytes(4, "big")
            + bytes([len(ver)])
            + ver_padded
        )
        return list(out)

    def transmit(self, command: Sequence[int], /) -> tuple[list[int], int, int]:
        ins, p1, p2, data = self._decode_apdu(command)
        if ins == 0x20 and p2 == 0x83:
            self.pw3_verified = True
            return [], 0x90, 0x00
        if ins != update.PQC_INS_UPDATE:
            return [], 0x6D, 0x00

        if p1 == update.PQC_UPDATE_STATUS:
            return self._status_bytes(), 0x90, 0x00

        if p1 == update.PQC_UPDATE_GET_KEY:
            if p2 == 0x00:
                if self.provisioned_pk is None:
                    return [0] * 34, 0x90, 0x00
                digest = hashlib.sha256(self.provisioned_pk).digest()
                return list(bytes([1, 87]) + digest), 0x90, 0x00
            return [], 0x6A, 0x86

        if not self.pw3_verified:
            return [], 0x69, 0x82

        if p1 == update.PQC_UPDATE_SET_KEY:
            if p2 == 0x00:
                if len(data) != 1 + keys.MLDSA87_PUBLIC_KEY_SIZE or data[0] != 87:
                    return [], 0x6A, 0x80
                pk = data[1:]
                digest = hashlib.sha256(pk).digest()
                if self.provisioned_pk is None:
                    self.provisioned_pk = pk
                else:
                    self.staged_pk = pk
                return list(digest), 0x90, 0x00
            if p2 == 0x01:
                if self.provisioned_pk is None or self.staged_pk is None:
                    return [], 0x69, 0x85
                new_digest = hashlib.sha256(self.staged_pk).digest()
                rot_msg = update.ROTATE_MAGIC + bytes([87]) + new_digest
                try:
                    keys.verify_mldsa87(
                        self.provisioned_pk, rot_msg, data, update.ROTATE_CONTEXT
                    )
                except ValueError:
                    self.staged_pk = None
                    return [], 0x69, 0x82
                self.provisioned_pk = self.staged_pk
                self.staged_pk = None
                return list(new_digest), 0x90, 0x00
            return [], 0x6A, 0x86

        if p1 == update.PQC_UPDATE_BEGIN:
            if self.provisioned_pk is None or self.session_state != 0:
                return [], 0x69, 0x85
            if len(data) != update.MANIFEST_SIZE + keys.MLDSA87_SIGNATURE_SIZE:
                return [], 0x67, 0x00
            manifest = data[: update.MANIFEST_SIZE]
            sig = data[update.MANIFEST_SIZE :]
            try:
                keys.verify_mldsa87(
                    self.provisioned_pk, manifest, sig, update.MANIFEST_CONTEXT
                )
            except ValueError:
                return [], 0x69, 0x82
            self.erased_inactive_slot = True
            self.session_state = 1
            self.pending_version = manifest[28:60].split(b"\x00", 1)[0].decode("ascii")
            self.expected_size = int.from_bytes(manifest[64:68], "big")
            self.expected_sha256 = manifest[68:100]
            self.received = bytearray()
            target_slot = 1 - self.running_slot
            reply = (
                bytes([target_slot])
                + (4096).to_bytes(2, "big")
                + (0x100000).to_bytes(4, "big")
            )
            return list(reply), 0x90, 0x00

        if p1 == update.PQC_UPDATE_DATA:
            if self.session_state != 1:
                return [], 0x69, 0x85
            offset = int.from_bytes(data[:4], "big")
            if self.fail_data_at is not None and offset == self.fail_data_at:
                self.session_state = 0
                return [], 0x6F, 0x00
            if offset != len(self.received):
                self.session_state = 0
                return [], 0x6A, 0x80
            self.received.extend(data[4:])
            return list(len(self.received).to_bytes(4, "big")), 0x90, 0x00

        if p1 == update.PQC_UPDATE_END:
            if self.session_state != 1:
                return [], 0x69, 0x85
            actual = hashlib.sha256(self.received).digest()
            if actual != self.expected_sha256 or self.fail_ota_end:
                self.session_state = 0
                return [], 0x6A, 0x80
            self.session_state = 2
            return list(actual), 0x90, 0x00

        if p1 == update.PQC_UPDATE_ACTIVATE:
            if self.session_state != 2:
                return [], 0x69, 0x85
            self.activated = True
            self.session_state = 0
            if not self.simulate_rollback:
                self.running_slot = 1 - self.running_slot
                self.app_version = self.pending_version
            return [], 0x90, 0x00

        if p1 == update.PQC_UPDATE_ABORT:
            self.aborted_count += 1
            self.session_state = 0
            self.received = bytearray()
            return [], 0x90, 0x00

        return [], 0x6A, 0x86

    def disconnect(self) -> None:
        return None


class DualSignatureUpdateTests(TypedTestCase):
    def _verify_pw3(self, conn: _FakeOtaCard) -> None:
        conn.pw3_verified = True

    def test_update_end_to_end_success_and_key_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle1 = keys.init_key_bundle(root / "k1", serial="DEV-1")
            bundle2 = keys.init_key_bundle(root / "k2", serial="DEV-1")
            card = _FakeOtaCard(running_slot=0, app_version="0.4.0")
            card.pw3_verified = True

            # Provision initial ML-DSA-87 key, then rotate to bundle2.
            fp1 = update.provision_update_key(card, bundle1)
            self.assertEqual(
                fp1, bundle1.metadata["update_signing"]["public_key_sha256"]
            )
            fp2 = update.rotate_update_key(card, bundle1, bundle2)
            self.assertEqual(
                fp2, bundle2.metadata["update_signing"]["public_key_sha256"]
            )
            info = update.get_update_key_info(card)
            self.assertTrue(info.provisioned)
            self.assertEqual(info.public_key_sha256, fp2)

            fw = root / "app.bin"
            fw.write_bytes(_fake_esp_app_image("0.4.1"))
            signed_img, manifest, sig, ver, _ = update.prepare_dual_signed_image(
                fw, bundle2, rsa_sign=False
            )

            result = update.perform_ccid_update(
                card,
                signed_image=signed_img,
                manifest=manifest,
                manifest_sig=sig,
                expected_version=ver,
                verify_pw3_fn=lambda c: self._verify_pw3(card),
                initial_reboot_delay=0.0,
                connect_fn=lambda _r: card,
                sleep_fn=lambda _s: None,
            )
            self.assertEqual(result.old_slot, 0)
            self.assertEqual(result.new_slot, 1)
            self.assertEqual(result.new_version, "0.4.1")
            self.assertEqual(result.boot_state, "confirmed")

    def test_wrong_mldsa_key_rejected_before_slot_erase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            owner_bundle = keys.init_key_bundle(root / "owner", serial="DEV-1")
            attacker_bundle = keys.init_key_bundle(root / "attacker", serial="DEV-1")
            card = _FakeOtaCard(running_slot=0, app_version="0.4.0")
            card.pw3_verified = True
            update.provision_update_key(card, owner_bundle)

            fw = root / "app.bin"
            fw.write_bytes(_fake_esp_app_image("0.4.1"))
            signed_img, manifest, sig, ver, _ = update.prepare_dual_signed_image(
                fw, attacker_bundle, rsa_sign=False
            )

            with self.assertRaises(update.ManifestAuthError) as raised:
                update.perform_ccid_update(
                    card,
                    signed_image=signed_img,
                    manifest=manifest,
                    manifest_sig=sig,
                    expected_version=ver,
                    verify_pw3_fn=lambda c: self._verify_pw3(card),
                    initial_reboot_delay=0.0,
                    connect_fn=lambda _r: card,
                    sleep_fn=lambda _s: None,
                )
            self.assertEqual(
                getattr(raised.exception, "exit_code", 0), update.EXIT_MANIFEST_ERROR
            )
            self.assertFalse(card.erased_inactive_slot)
            self.assertEqual(card.running_slot, 0)

    def test_altered_image_and_ota_end_failure_rejected_without_activation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "k", serial="DEV-1")
            fw = root / "app.bin"
            fw.write_bytes(_fake_esp_app_image("0.4.1"))
            signed_img, manifest, sig, ver, _ = update.prepare_dual_signed_image(
                fw, bundle, rsa_sign=False
            )

            # Case A: altered image bytes under valid manifest.
            card_a = _FakeOtaCard(running_slot=0, app_version="0.4.0")
            card_a.pw3_verified = True
            update.provision_update_key(card_a, bundle)
            tampered = bytearray(signed_img)
            tampered[-1] ^= 0xFF
            with self.assertRaises(update.ImageVerifyError) as raised_a:
                update.perform_ccid_update(
                    card_a,
                    signed_image=bytes(tampered),
                    manifest=manifest,
                    manifest_sig=sig,
                    expected_version=ver,
                    verify_pw3_fn=lambda c: self._verify_pw3(card_a),
                    initial_reboot_delay=0.0,
                    connect_fn=lambda _r: card_a,
                    sleep_fn=lambda _s: None,
                )
            self.assertEqual(
                getattr(raised_a.exception, "exit_code", 0), update.EXIT_IMAGE_ERROR
            )
            self.assertFalse(card_a.activated)

            # Case B: ML-DSA-authorized image with invalid RSA / esp_ota_end failure.
            card_b = _FakeOtaCard(
                running_slot=0, app_version="0.4.0", fail_ota_end=True
            )
            card_b.pw3_verified = True
            update.provision_update_key(card_b, bundle)
            with self.assertRaises(update.ImageVerifyError):
                update.perform_ccid_update(
                    card_b,
                    signed_image=signed_img,
                    manifest=manifest,
                    manifest_sig=sig,
                    expected_version=ver,
                    verify_pw3_fn=lambda c: self._verify_pw3(card_b),
                    initial_reboot_delay=0.0,
                    connect_fn=lambda _r: card_b,
                    sleep_fn=lambda _s: None,
                )
            self.assertFalse(card_b.activated)

    def test_rollback_detected_and_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "k", serial="DEV-1")
            card = _FakeOtaCard(
                running_slot=0, app_version="0.4.0", simulate_rollback=True
            )
            card.pw3_verified = True
            update.provision_update_key(card, bundle)

            fw = root / "app.bin"
            fw.write_bytes(_fake_esp_app_image("0.4.1"))
            signed_img, manifest, sig, ver, _ = update.prepare_dual_signed_image(
                fw, bundle, rsa_sign=False
            )

            with self.assertRaises(update.RollbackDetectedError) as raised:
                update.perform_ccid_update(
                    card,
                    signed_image=signed_img,
                    manifest=manifest,
                    manifest_sig=sig,
                    expected_version=ver,
                    verify_pw3_fn=lambda c: self._verify_pw3(card),
                    initial_reboot_delay=0.0,
                    connect_fn=lambda _r: card,
                    sleep_fn=lambda _s: None,
                )
            self.assertEqual(
                getattr(raised.exception, "exit_code", 0), update.EXIT_ROLLBACK_DETECTED
            )

    def test_transfer_error_triggers_abort(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "k", serial="DEV-1")
            card = _FakeOtaCard(running_slot=0, app_version="0.4.0", fail_data_at=4096)
            card.pw3_verified = True
            update.provision_update_key(card, bundle)

            fw = root / "app.bin"
            fw.write_bytes(_fake_esp_app_image("0.4.1"))
            signed_img, manifest, sig, ver, _ = update.prepare_dual_signed_image(
                fw, bundle, rsa_sign=False
            )

            with self.assertRaises(update.TransferError) as raised:
                update.perform_ccid_update(
                    card,
                    signed_image=signed_img,
                    manifest=manifest,
                    manifest_sig=sig,
                    expected_version=ver,
                    verify_pw3_fn=lambda c: self._verify_pw3(card),
                    initial_reboot_delay=0.0,
                    connect_fn=lambda _r: card,
                    sleep_fn=lambda _s: None,
                )
            self.assertEqual(
                getattr(raised.exception, "exit_code", 0), update.EXIT_TRANSFER_ERROR
            )
            self.assertGreaterEqual(card.aborted_count, 1)

    def test_rsa_sign_and_verify_with_espsecure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = keys.init_key_bundle(root / "k", serial="DEV-1")
            fw = root / "app.bin"
            fw.write_bytes(_fake_esp_app_image("0.4.1"))
            signed = root / "app.signed.bin"
            update.sign_rsa_secure_boot_v2(fw, bundle.secure_boot_key, signed)
            update.verify_rsa_secure_boot_v2(signed, bundle.secure_boot_key)
            padded = ((fw.stat().st_size + 4095) // 4096) * 4096
            self.assertEqual(signed.stat().st_size, padded + 4096)
