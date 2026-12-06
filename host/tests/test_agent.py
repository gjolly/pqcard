"""Unit tests for pqcard-agent, without PC/SC hardware."""

from __future__ import annotations

import hashlib
import pathlib
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING

from pqcard import agent, keyfile
from pqcard import encoding as pqc
from pqcard.transport import CardConnection, CardUnavailable

from .support import TypedTestCase

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

# A valid uncompressed P-384 point.  ssh-add validates EC points while Ed25519
# accepts arbitrary 32-byte public keys, so use a real point for the P-384 test
# key to keep the integration test representative.
P384_PUBLIC = bytes.fromhex(
    "04a698b4b1e18749926bfae69047d6712f24c83211004320555b80a402c45c4995"
    "480d359c4ec72cab4739ee54fa338a3094e9c5eb5ae2f168f011debd3205af6f"
    "e8f56ecbe01955d18d08751056f9ae2caaf6ffe8f2286f094c12aa5f8320a3ed"
)
P521_PUBLIC = bytes.fromhex(
    "040004688660b8d0c0be2bed8183e2c4fce8d017aa6ddca98f4d1e1f0e640d05e6"
    "d75552442c7a3ae26dc25a9d1b6584010a1a6fc04668a304118baf58f0f4a7e87d"
    "4600ee2b500c868bc92ed9d7da6e925ce2d5647840c86a8312161d04500e74dce2"
    "570ebbbb0b8d0571f31d5cb382324a489ece366d24f5b4786b443796a44e620129"
    "88"
)
PUBLIC_POINTS = {"p384": P384_PUBLIC, "p521": P521_PUBLIC}


def make_agent_key(
    name: str = "ssh-mldsa44-ed25519",
    slot: int = 0,
    comment: bytes = b"test key",
    flags: int = agent.PQC_FLAG_REQUIRE_BUTTON,
) -> agent.AgentKey:
    algorithm = pqc.ALGORITHMS[name]
    mldsa_public = bytes(
        (index * 7) & 0xFF
        for index in range(pqc.MLDSA_PUBLIC_SIZES.get(algorithm.level, 0))
    )
    size = pqc.CLASSICAL_PUBLIC_SIZES[algorithm.classical]
    if algorithm.classical in PUBLIC_POINTS:
        classical_public = PUBLIC_POINTS[algorithm.classical]
    else:
        classical_public = bytes((index * 3) & 0xFF for index in range(size))
        if algorithm.classical.startswith("p"):
            classical_public = b"\x04" + classical_public[1:]
    key_blob = pqc.encode_public_key(algorithm, mldsa_public, classical_public)
    return agent.AgentKey(slot, algorithm, key_blob, comment, flags)


def fake_signature(algorithm: pqc.Algorithm) -> bytes:
    mldsa = b"\xa1" * pqc.MLDSA_SIGNATURE_SIZES.get(algorithm.level, 0)
    classical = b"\xb2" * pqc.CLASSICAL_SIGNATURE_SIZES[algorithm.classical]
    return pqc.encode_signature(algorithm, mldsa, classical)


class FakeBackend:
    def __init__(self, keys: Sequence[agent.AgentKey]) -> None:
        self.keys: list[agent.AgentKey] = list(keys)
        self.available: bool = True
        self.signed: list[tuple[agent.AgentKey, bytes]] = []
        self.imported: list[keyfile.AddIdentity] = []
        self.clear_count: int = 0
        self.error: Exception | None = None
        self.import_error: Exception | None = None

    def identities(self) -> list[agent.AgentKey]:
        if not self.available:
            raise CardUnavailable("card removed")
        return list(self.keys)

    def import_key(self, request: keyfile.AddIdentity) -> agent.AgentKey:
        if not self.available:
            raise CardUnavailable("card removed")
        if self.import_error is not None:
            raise self.import_error
        self.imported.append(request)
        slot = max((key.slot for key in self.keys), default=-1) + 1
        comment = request.comment or request.key.algorithm.name.encode()
        key = agent.AgentKey(
            slot,
            request.key.algorithm,
            request.key.public_blob,
            comment,
            agent.PQC_FLAG_REQUIRE_BUTTON,
        )
        self.keys.append(key)
        return key

    def sign(self, key: agent.AgentKey, data: bytes) -> bytes:
        if not self.available:
            raise CardUnavailable("card removed")
        if self.error is not None:
            raise self.error
        self.signed.append((key, data))
        return fake_signature(key.algorithm)

    def clear_pins(self) -> None:
        self.clear_count += 1


def parse_identities(response: bytes) -> list[tuple[bytes, bytes]]:
    assert response[0] == agent.SSH2_AGENT_IDENTITIES_ANSWER
    count = int.from_bytes(response[1:5], "big")
    offset = 5
    identities = []
    for _ in range(count):
        key_blob, offset = agent.read_string(response, offset)
        comment, offset = agent.read_string(response, offset)
        identities.append((key_blob, comment))
    assert offset == len(response)
    return identities


def sign_request(key_blob: bytes, data: bytes, flags: int = 0) -> bytes:
    return (
        bytes([agent.SSH_AGENTC_SIGN_REQUEST])
        + pqc.ssh_string(key_blob)
        + pqc.ssh_string(data)
        + flags.to_bytes(4, "big")
    )


def make_import_key(name: str = "ssh-mldsa44-ed25519") -> keyfile.ImportKey:
    algorithm = pqc.ALGORITHMS[name]
    mldsa_public = bytes(
        (index * 7 + 1) & 0xFF
        for index in range(pqc.MLDSA_PUBLIC_SIZES.get(algorithm.level, 0))
    )
    size = pqc.CLASSICAL_PUBLIC_SIZES[algorithm.classical]
    if algorithm.classical in PUBLIC_POINTS:
        classical_public = PUBLIC_POINTS[algorithm.classical]
    else:
        classical_public = bytes((index * 3) & 0xFF for index in range(size))
    private_size = pqc.CURVE_COORDINATE_SIZES.get(algorithm.classical, size)
    return keyfile.ImportKey(
        algorithm=algorithm,
        mldsa_public=mldsa_public,
        classical_public=classical_public,
        mldsa_seed=b"\x55" * 32 if algorithm.level else b"",
        classical_private=b"\x66" * private_size,
    )


def add_identity_request(
    key: keyfile.ImportKey,
    comment: bytes = b"imported",
    constrained: bool = False,
    constraints: bytes = b"",
) -> bytes:
    if key.algorithm.name == "ssh-mldsa44-ed25519":
        fields = pqc.ssh_string(
            key.mldsa_public + key.classical_public
        ) + pqc.ssh_string(key.mldsa_seed + key.classical_private)
    elif key.algorithm.name == "ssh-mldsa87-p384":
        fields = pqc.ssh_string(
            key.mldsa_public + pqc.ssh_string(key.classical_public)
        ) + pqc.ssh_string(key.mldsa_seed + pqc.ssh_string(key.classical_private))
    elif key.algorithm.name == "ecdsa-sha2-nistp521":
        fields = (
            pqc.ssh_string(b"nistp521")
            + pqc.ssh_string(key.classical_public)
            + pqc.ssh_string(key.classical_private)
        )
    else:
        raise AssertionError("unsupported test key")
    request = (
        agent.SSH_AGENTC_ADD_ID_CONSTRAINED
        if constrained
        else agent.SSH_AGENTC_ADD_IDENTITY
    )
    return (
        bytes([request])
        + pqc.ssh_string(key.algorithm.name)
        + fields
        + pqc.ssh_string(comment)
        + constraints
    )


class AgentProtocolTests(TypedTestCase):
    def setUp(self) -> None:
        self.key: agent.AgentKey = make_agent_key()
        self.backend: FakeBackend = FakeBackend([self.key])
        self.agent: agent.Agent = agent.Agent(self.backend)

    def test_request_identities(self) -> None:
        response = self.agent.handle(bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES]))
        self.assertEqual(parse_identities(response), [(self.key.key_blob, b"test key")])

    def test_identities_empty_when_card_is_missing(self) -> None:
        self.backend.available = False
        response = self.agent.handle(bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES]))
        self.assertEqual(parse_identities(response), [])

    def test_identities_recover_after_reconnect(self) -> None:
        self.backend.available = False
        self.assertEqual(
            parse_identities(
                self.agent.handle(bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES]))
            ),
            [],
        )
        self.backend.available = True
        self.assertEqual(
            parse_identities(
                self.agent.handle(bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES]))
            ),
            [(self.key.key_blob, b"test key")],
        )

    def test_sign_request(self) -> None:
        response = self.agent.handle(sign_request(self.key.key_blob, b"hello"))
        self.assertEqual(response[0], agent.SSH2_AGENT_SIGN_RESPONSE)
        signature, offset = agent.read_string(response, 1)
        self.assertEqual(offset, len(response))
        self.assertEqual(signature, fake_signature(self.key.algorithm))
        self.assertEqual(self.backend.signed, [(self.key, b"hello")])

    def test_sign_request_without_flags(self) -> None:
        payload = (
            bytes([agent.SSH_AGENTC_SIGN_REQUEST])
            + pqc.ssh_string(self.key.key_blob)
            + pqc.ssh_string(b"hello")
        )
        self.assertEqual(self.agent.handle(payload)[0], agent.SSH2_AGENT_SIGN_RESPONSE)

    def test_sign_unknown_key_fails(self) -> None:
        response = self.agent.handle(sign_request(b"unknown", b"hello"))
        self.assertEqual(response, bytes([agent.SSH2_AGENT_FAILURE]))
        self.assertEqual(self.backend.signed, [])

    def test_malformed_requests_fail(self) -> None:
        self.assertEqual(
            self.agent.handle(bytes([agent.SSH_AGENTC_SIGN_REQUEST])),
            bytes([agent.SSH2_AGENT_FAILURE]),
        )
        self.assertEqual(self.agent.handle(b""), bytes([agent.SSH2_AGENT_FAILURE]))
        self.assertEqual(
            self.agent.handle(bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES, 0])),
            bytes([agent.SSH2_AGENT_FAILURE]),
        )

    def test_lock_blocks_signing_and_clears_pins(self) -> None:
        lock = bytes([agent.SSH_AGENTC_LOCK]) + pqc.ssh_string(b"agent passphrase")
        self.assertEqual(self.agent.handle(lock), bytes([agent.SSH2_AGENT_SUCCESS]))
        self.assertEqual(self.backend.clear_count, 1)
        self.assertEqual(
            self.agent.handle(sign_request(self.key.key_blob, b"hello")),
            bytes([agent.SSH2_AGENT_FAILURE]),
        )
        wrong = bytes([agent.SSH_AGENTC_UNLOCK]) + pqc.ssh_string(b"wrong passphrase")
        self.assertEqual(self.agent.handle(wrong), bytes([agent.SSH2_AGENT_FAILURE]))
        right = bytes([agent.SSH_AGENTC_UNLOCK]) + pqc.ssh_string(b"agent passphrase")
        self.assertEqual(self.agent.handle(right), bytes([agent.SSH2_AGENT_SUCCESS]))
        self.assertEqual(
            self.agent.handle(sign_request(self.key.key_blob, b"hello"))[0],
            agent.SSH2_AGENT_SIGN_RESPONSE,
        )

    def test_double_lock_and_unlocked_unlock_fail(self) -> None:
        lock = bytes([agent.SSH_AGENTC_LOCK]) + pqc.ssh_string(b"x")
        unlock = bytes([agent.SSH_AGENTC_UNLOCK]) + pqc.ssh_string(b"x")
        self.assertEqual(self.agent.handle(unlock), bytes([agent.SSH2_AGENT_FAILURE]))
        self.assertEqual(self.agent.handle(lock), bytes([agent.SSH2_AGENT_SUCCESS]))
        self.assertEqual(self.agent.handle(lock), bytes([agent.SSH2_AGENT_FAILURE]))

    def test_remove_identity_is_session_only(self) -> None:
        remove = bytes([agent.SSH_AGENTC_REMOVE_IDENTITY]) + pqc.ssh_string(
            self.key.key_blob
        )
        self.assertEqual(self.agent.handle(remove), bytes([agent.SSH2_AGENT_SUCCESS]))
        response = self.agent.handle(bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES]))
        self.assertEqual(parse_identities(response), [])
        self.assertEqual(
            self.agent.handle(sign_request(self.key.key_blob, b"hello")),
            bytes([agent.SSH2_AGENT_FAILURE]),
        )
        # The card still has the key; a restart of the agent would show it again.
        self.assertEqual(len(self.backend.keys), 1)

    def test_remove_all_identities(self) -> None:
        response = self.agent.handle(bytes([agent.SSH_AGENTC_REMOVE_ALL_IDENTITIES]))
        self.assertEqual(response, bytes([agent.SSH2_AGENT_SUCCESS]))
        response = self.agent.handle(bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES]))
        self.assertEqual(parse_identities(response), [])

    def test_add_identity_imports_to_a_free_slot(self) -> None:
        key = make_import_key()
        response = self.agent.handle(add_identity_request(key, b"laptop"))
        self.assertEqual(response, bytes([agent.SSH2_AGENT_SUCCESS]))
        self.assertEqual(len(self.backend.imported), 1)
        self.assertEqual(self.backend.imported[0].comment, b"laptop")
        identities = parse_identities(
            self.agent.handle(bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES]))
        )
        self.assertIn(key.public_blob, [blob for blob, _ in identities])

    def test_add_id_constrained_is_accepted(self) -> None:
        key = make_import_key()
        constraints = b"\x01" + (60).to_bytes(4, "big") + b"\x02"
        response = self.agent.handle(
            add_identity_request(
                key, b"temporary", constrained=True, constraints=constraints
            )
        )
        self.assertEqual(response, bytes([agent.SSH2_AGENT_SUCCESS]))
        self.assertEqual(len(self.backend.imported), 1)
        self.assertIn(key.public_blob, self.agent.expiries)

    def test_add_identity_does_not_reimport_an_existing_key(self) -> None:
        key = make_import_key()
        request = add_identity_request(key, b"laptop")
        self.assertEqual(self.agent.handle(request), bytes([agent.SSH2_AGENT_SUCCESS]))
        self.assertEqual(self.agent.handle(request), bytes([agent.SSH2_AGENT_SUCCESS]))
        self.assertEqual(len(self.backend.imported), 1)

    def test_add_identity_with_unsupported_key_fails(self) -> None:
        response = self.agent.handle(
            bytes([agent.SSH_AGENTC_ADD_IDENTITY])
            + pqc.ssh_string(b"ssh-ed25519")
            + pqc.ssh_string(b"\x00" * 32)
        )
        self.assertEqual(response, bytes([agent.SSH2_AGENT_FAILURE]))

    def test_add_identity_when_locked_fails(self) -> None:
        lock = bytes([agent.SSH_AGENTC_LOCK]) + pqc.ssh_string(b"passphrase")
        self.assertEqual(self.agent.handle(lock), bytes([agent.SSH2_AGENT_SUCCESS]))
        response = self.agent.handle(add_identity_request(make_import_key()))
        self.assertEqual(response, bytes([agent.SSH2_AGENT_FAILURE]))
        self.assertEqual(self.backend.imported, [])

    def test_expired_lifetime_hides_the_import_from_this_session(self) -> None:
        key = make_import_key()
        backend = FakeBackend([])
        agent_instance = agent.Agent(backend)
        constraints = b"\x01" + (0).to_bytes(4, "big")
        self.assertEqual(
            agent_instance.handle(
                add_identity_request(
                    key, b"one-shot", constrained=True, constraints=constraints
                )
            ),
            bytes([agent.SSH2_AGENT_SUCCESS]),
        )
        identities = parse_identities(
            agent_instance.handle(bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES]))
        )
        self.assertEqual(identities, [])

    def test_extension_failure(self) -> None:
        response = self.agent.handle(bytes([agent.SSH_AGENTC_EXTENSION]))
        self.assertEqual(response, bytes([agent.SSH_AGENT_EXTENSION_FAILURE]))

    def test_key_created_after_start_is_discovered(self) -> None:
        new_key = make_agent_key(name="ssh-mldsa87-p384", slot=1)
        self.backend.keys.append(new_key)
        response = self.agent.handle(sign_request(new_key.key_blob, b"hello"))
        self.assertEqual(response[0], agent.SSH2_AGENT_SIGN_RESPONSE)

    def test_standalone_p521_key_signs_without_mldsa(self) -> None:
        key = make_agent_key(name="ecdsa-sha2-nistp521", slot=2)
        backend = FakeBackend([key])
        agent_instance = agent.Agent(backend)
        response = agent_instance.handle(sign_request(key.key_blob, b"hello"))
        self.assertEqual(response[0], agent.SSH2_AGENT_SIGN_RESPONSE)
        signature, offset = agent.read_string(response, 1)
        self.assertEqual(offset, len(response))
        self.assertEqual(signature, fake_signature(key.algorithm))
        name, inner_offset = agent.read_string(signature, 0)
        inner, inner_end = agent.read_string(signature, inner_offset)
        self.assertEqual(name, b"ecdsa-sha2-nistp521")
        self.assertEqual(inner_end, len(signature))
        self.assertEqual(len(inner), 2 * (4 + 67))


class FakeConnection:
    """Minimal PC/SC connection that answers the M1 vendor APDUs."""

    def __init__(
        self,
        list_data: bytes = b"",
        public_data: bytes = b"",
        pin: bytes = b"123456",
        signature: bytes = b"",
        verify_status: int = 0x9000,
        sign_statuses: Sequence[int] = (0x9000,),
        fail_on_transmit: bool = False,
        import_public_data: bytes = b"",
        import_status: int = 0x9000,
    ) -> None:
        self.list_data = list_data
        self.public_data = public_data
        self.pin = pin
        self.signature = signature
        self.verify_status = verify_status
        self.sign_statuses = list(sign_statuses)
        self.fail_on_transmit = fail_on_transmit
        self.import_public_data = import_public_data
        self.import_status = import_status
        self.verify_count = 0
        self.sign_digests: list[bytes] = []
        self.get_public_count = 0
        self.import_payloads: list[bytes] = []
        self.disconnected = False

    def transmit(self, command: Sequence[int]) -> tuple[list[int], int, int]:
        if self.fail_on_transmit:
            raise RuntimeError("card removed")
        if command[0] == 0xA4:
            return [], 0x90, 0
        instruction = command[1]
        if instruction == agent.PQC_INS_LIST:
            return list(self.list_data), 0x90, 0
        if instruction == agent.PQC_INS_KEY:
            if command[2] == agent.PQC_KEY_IMPORT:
                length = command[4]
                self.import_payloads.append(bytes(command[5 : 5 + length]))
                if self.import_status != 0x9000:
                    return [], self.import_status >> 8, self.import_status & 0xFF
                return list(self.import_public_data), 0x90, 0
            self.get_public_count += 1
            return list(self.public_data), 0x90, 0
        if instruction == agent.PQC_INS_VERIFY:
            self.verify_count += 1
            if self.verify_status != 0x9000:
                return [], self.verify_status >> 8, self.verify_status & 0xFF
            length = command[4]
            supplied = bytes(command[5 : 5 + length])
            if supplied != self.pin:
                return [], 0x63, 0xC2
            return [], 0x90, 0
        if instruction == agent.PQC_INS_SIGN:
            length = command[4]
            self.sign_digests.append(bytes(command[5 : 5 + length]))
            status = self.sign_statuses.pop(0) if self.sign_statuses else 0x9000
            if status != 0x9000:
                return [], status >> 8, status & 0xFF
            return list(self.signature), 0x90, 0
        raise AssertionError(f"unexpected APDU {command!r}")

    def disconnect(self) -> None:
        self.disconnected = True


def list_record(
    slot: int,
    level: int,
    classical: int,
    flags: int,
    label: bytes,
    comment: bytes,
) -> bytes:
    return (
        bytes([slot, level, classical, flags, len(label)])
        + label
        + bytes([len(comment)])
        + comment
    )


def public_response(mldsa: bytes, classical: bytes) -> bytes:
    return (
        len(mldsa).to_bytes(2, "big")
        + mldsa
        + len(classical).to_bytes(2, "big")
        + classical
    )


def record_prompt(prompts: list[int], reference: int, pin: bytes) -> bytes:
    """Record a PIN prompt and return ``pin`` (keeps mypy happy in lambdas)."""
    prompts.append(reference)
    return pin


class CardBackendTests(TypedTestCase):
    def setUp(self) -> None:
        self.original_connect_card: Callable[[str | None], CardConnection] = (
            agent.connect_card
        )
        self.algorithm: pqc.Algorithm = pqc.ALGORITHMS["ssh-mldsa44-ed25519"]
        self.mldsa_public: bytes = b"\x11" * pqc.MLDSA_PUBLIC_SIZES[44]
        self.classical_public: bytes = b"\x22" * 32
        self.list_data: bytes = list_record(
            0,
            44,
            pqc.CLASSICAL_IDS["ed25519"],
            1,
            self.algorithm.label,
            b"card key",
        )
        self.public_data: bytes = public_response(
            self.mldsa_public, self.classical_public
        )
        self.signature: bytes = (
            b"\x33" * pqc.MLDSA_SIGNATURE_SIZES[44]
            + b"\x44" * pqc.CLASSICAL_SIGNATURE_SIZES["ed25519"]
        )

    def tearDown(self) -> None:
        agent.connect_card = self.original_connect_card  # type: ignore[assignment]  # restore module function

    def backend(
        self,
        connection: FakeConnection,
        prompter: Callable[[int], bytes] | None = None,
        notifier: Callable[[], None] | None = None,
    ) -> agent.PqcCardBackend:
        def fake_connect(reader: str | None) -> CardConnection:
            del reader
            return connection

        agent.connect_card = fake_connect  # type: ignore[assignment]  # test monkeypatch
        session = agent.CardSession(reader=None)
        return agent.PqcCardBackend(
            prompter=prompter,
            notifier=notifier or (lambda: None),
            session=session,
        )

    def agent_key(self) -> agent.AgentKey:
        blob = pqc.encode_public_key(
            self.algorithm, self.mldsa_public, self.classical_public
        )
        return agent.AgentKey(0, self.algorithm, blob, b"card key", 1)

    def test_identities_builds_ssh_public_blob(self) -> None:
        connection = FakeConnection(self.list_data, self.public_data)
        backend = self.backend(connection)
        keys = backend.identities()
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0].slot, 0)
        self.assertEqual(keys[0].comment, b"card key")
        self.assertEqual(
            keys[0].key_blob,
            pqc.encode_public_key(
                self.algorithm, self.mldsa_public, self.classical_public
            ),
        )

    def test_standalone_p521_record_is_a_standard_ssh_key(self) -> None:
        algorithm = pqc.ALGORITHMS["ecdsa-sha2-nistp521"]
        record = list_record(
            0,
            0,
            pqc.CLASSICAL_IDS["p521"],
            1,
            algorithm.label,
            b"github key",
        )
        signature = b"\xb2" * pqc.CLASSICAL_SIGNATURE_SIZES["p521"]
        connection = FakeConnection(
            record, public_response(b"", P521_PUBLIC), signature=signature
        )
        backend = self.backend(connection, prompter=lambda reference: b"123456")

        keys = backend.identities()
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys[0].algorithm.name, "ecdsa-sha2-nistp521")
        self.assertEqual(
            keys[0].key_blob,
            pqc.encode_public_key(algorithm, b"", P521_PUBLIC),
        )

        blob = backend.sign(keys[0], b"hello")
        self.assertEqual(connection.sign_digests, [hashlib.sha512(b"hello").digest()])
        self.assertEqual(blob, pqc.encode_signature(algorithm, b"", signature))

    def test_unsupported_record_is_skipped(self) -> None:
        record = list_record(0, 65, 1, 1, b"COMPSIG-MLDSA65-Ed25519-SHA512", b"x")
        connection = FakeConnection(record, self.public_data)
        backend = self.backend(connection)
        self.assertEqual(backend.identities(), [])
        self.assertEqual(connection.get_public_count, 0)

    def test_mismatched_label_is_skipped(self) -> None:
        record = list_record(
            0,
            44,
            pqc.CLASSICAL_IDS["ed25519"],
            1,
            b"COMPSIG-WRONG",
            b"x",
        )
        connection = FakeConnection(record, self.public_data)
        backend = self.backend(connection)
        self.assertEqual(backend.identities(), [])

    def test_import_uses_first_free_slot_and_slim_payload(self) -> None:
        key = make_import_key()
        connection = FakeConnection(
            self.list_data,
            self.public_data,
            pin=b"12345678",
            import_public_data=public_response(key.mldsa_public, key.classical_public),
        )
        prompts: list[int] = []
        backend = self.backend(
            connection,
            prompter=lambda reference: record_prompt(prompts, reference, b"12345678"),
        )
        imported = backend.import_key(keyfile.AddIdentity(key=key, comment=b"laptop"))
        self.assertEqual(imported.slot, 1)
        self.assertEqual(imported.comment, b"laptop")
        self.assertEqual(prompts, [agent.PW3])
        self.assertEqual(len(connection.import_payloads), 1)
        payload = connection.import_payloads[0]
        self.assertEqual(payload, keyfile.build_import_payload(key, b"laptop"))
        self.assertLessEqual(len(payload), 255)

    def test_import_rejects_a_public_key_mismatch(self) -> None:
        key = make_import_key()
        connection = FakeConnection(
            self.list_data,
            self.public_data,
            pin=b"12345678",
            import_public_data=public_response(b"\x00" * 1312, b"\x00" * 32),
        )
        backend = self.backend(connection, prompter=lambda reference: b"12345678")
        with self.assertRaises(agent.AgentError):
            backend.import_key(keyfile.AddIdentity(key=key))

    def test_import_fails_when_all_slots_are_occupied(self) -> None:
        records = b"".join(
            list_record(
                slot,
                44,
                pqc.CLASSICAL_IDS["ed25519"],
                1,
                pqc.ALGORITHMS["ssh-mldsa44-ed25519"].label,
                b"x",
            )
            for slot in range(pqc.PQC_SLOT_COUNT)
        )
        connection = FakeConnection(records, self.public_data)
        backend = self.backend(connection, prompter=lambda reference: b"12345678")
        with self.assertRaises(agent.AgentError):
            backend.import_key(keyfile.AddIdentity(key=make_import_key()))
        self.assertEqual(connection.import_payloads, [])

    def test_import_reports_card_errors(self) -> None:
        key = make_import_key()
        connection = FakeConnection(
            self.list_data,
            self.public_data,
            pin=b"12345678",
            import_public_data=public_response(key.mldsa_public, key.classical_public),
            import_status=0x6982,
        )
        backend = self.backend(connection, prompter=lambda reference: b"12345678")
        with self.assertRaises(agent.AgentError) as raised:
            backend.import_key(keyfile.AddIdentity(key=key))
        self.assertIn("PIN not verified", str(raised.exception))

    def test_sign_sends_sha512_and_encodes_signature(self) -> None:
        connection = FakeConnection(
            self.list_data, self.public_data, signature=self.signature
        )
        backend = self.backend(connection, prompter=lambda reference: b"123456")
        key = self.agent_key()
        blob = backend.sign(key, b"hello")
        self.assertEqual(connection.sign_digests, [hashlib.sha512(b"hello").digest()])
        expected = pqc.encode_signature(
            self.algorithm,
            self.signature[: pqc.MLDSA_SIGNATURE_SIZES[44]],
            self.signature[pqc.MLDSA_SIGNATURE_SIZES[44] :],
        )
        self.assertEqual(blob, expected)

    def test_pin_is_cached_and_verified_once(self) -> None:
        connection = FakeConnection(
            self.list_data, self.public_data, signature=self.signature
        )
        prompts: list[int] = []

        def prompter(reference: int) -> bytes:
            prompts.append(reference)
            return b"123456"

        backend = self.backend(connection, prompter=prompter)
        key = self.agent_key()
        backend.sign(key, b"one")
        backend.sign(key, b"two")
        self.assertEqual(connection.verify_count, 1)
        self.assertEqual(prompts, [agent.PW1])

    def test_clear_pins_forces_reverification(self) -> None:
        connection = FakeConnection(
            self.list_data, self.public_data, signature=self.signature
        )
        prompts: list[int] = []
        backend = self.backend(
            connection,
            prompter=lambda reference: record_prompt(prompts, reference, b"123456"),
        )
        key = self.agent_key()
        backend.sign(key, b"one")
        backend.clear_pins()
        backend.sign(key, b"two")
        self.assertEqual(connection.verify_count, 2)
        self.assertEqual(prompts, [agent.PW1, agent.PW1])

    def test_reverifies_after_card_reset(self) -> None:
        connection = FakeConnection(
            self.list_data,
            self.public_data,
            signature=self.signature,
            sign_statuses=(0x6982, 0x9000),
        )
        prompts: list[int] = []
        backend = self.backend(
            connection,
            prompter=lambda reference: record_prompt(prompts, reference, b"123456"),
        )
        backend.sign(self.agent_key(), b"hello")
        self.assertEqual(connection.verify_count, 2)
        self.assertEqual(prompts, [agent.PW1])

    def test_button_timeout_is_reported(self) -> None:
        connection = FakeConnection(
            self.list_data,
            self.public_data,
            sign_statuses=(0x6600,),
        )
        notifications = []
        backend = self.backend(
            connection,
            prompter=lambda reference: b"123456",
            notifier=lambda: notifications.append(True),
        )
        with self.assertRaises(agent.ButtonTimeout):
            backend.sign(self.agent_key(), b"hello")
        self.assertEqual(notifications, [True])

    def test_no_button_flag_skips_notification(self) -> None:
        connection = FakeConnection(
            self.list_data, self.public_data, signature=self.signature
        )
        notifications = []
        backend = self.backend(
            connection,
            prompter=lambda reference: b"123456",
            notifier=lambda: notifications.append(True),
        )
        key = agent.AgentKey(
            self.agent_key().slot,
            self.algorithm,
            self.agent_key().key_blob,
            b"card key",
            0,
        )
        backend.sign(key, b"hello")
        self.assertEqual(notifications, [])

    def test_wrong_pin_reports_retries(self) -> None:
        connection = FakeConnection(
            self.list_data,
            self.public_data,
            verify_status=0x63C2,
        )
        backend = self.backend(connection, prompter=lambda reference: b"000000")
        with self.assertRaises(agent.PinError) as raised:
            backend.sign(self.agent_key(), b"hello")
        self.assertIn("2 retries left", str(raised.exception))

    def test_card_reconnect_after_removal(self) -> None:
        missing = FakeConnection(fail_on_transmit=True)
        working = FakeConnection(self.list_data, self.public_data)
        connections = iter([missing, working])

        def next_connect(reader: str | None) -> CardConnection:
            del reader
            return next(connections)

        agent.connect_card = next_connect  # type: ignore[assignment]  # test monkeypatch
        session = agent.CardSession(reader=None)
        backend = agent.PqcCardBackend(session=session)
        with self.assertRaises(CardUnavailable):
            backend.identities()
        keys = backend.identities()
        self.assertEqual(len(keys), 1)
        self.assertTrue(missing.disconnected)

    def test_pin_cache_expiry(self) -> None:
        cache = agent.PinCache(timeout=0)
        cache.put(agent.PW1, b"123456")
        self.assertIsNone(cache.get(agent.PW1))
        cache = agent.PinCache(timeout=60)
        cache.put(agent.PW1, b"123456")
        self.assertEqual(cache.get(agent.PW1), b"123456")
        cache.clear()
        self.assertIsNone(cache.get(agent.PW1))

    def test_pin_prompter_without_backend_fails(self) -> None:
        original = agent._systemd_ask_password
        agent._systemd_ask_password = lambda description: ("unavailable", None)
        try:
            prompter = agent.PinPrompter(
                pinentry_program="/nonexistent", allow_terminal=False
            )
            with self.assertRaises(agent.PinError):
                prompter(agent.PW1)
        finally:
            agent._systemd_ask_password = original

    def test_pinentry_protocol_ignores_greeting(self) -> None:
        script = f"""#!{sys.executable}
import sys
print("OK Pleased to meet you", flush=True)
for line in sys.stdin:
    line = line.strip()
    if line.startswith("GETPIN"):
        print("D 123456", flush=True)
        print("OK", flush=True)
        break
    if line.startswith("OPTION") or line.startswith("SET"):
        print("OK", flush=True)
"""
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "fake-pinentry"
            path.write_text(script, encoding="utf-8")
            path.chmod(0o755)
            status, pin = agent._pinentry_prompt(str(path), "test description", "PIN:")
        self.assertEqual(status, "ok")
        self.assertEqual(pin, b"123456")

    def test_pinentry_cancellation(self) -> None:
        script = f"""#!{sys.executable}
import sys
print("OK Pleased to meet you", flush=True)
for line in sys.stdin:
    line = line.strip()
    if line.startswith("GETPIN"):
        print("ERR 83886179 Operation cancelled", flush=True)
        break
    if line.startswith("OPTION") or line.startswith("SET"):
        print("OK", flush=True)
"""
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "fake-pinentry"
            path.write_text(script, encoding="utf-8")
            path.chmod(0o755)
            status, pin = agent._pinentry_prompt(str(path), "test description", "PIN:")
        self.assertEqual(status, "cancelled")
        self.assertIsNone(pin)

    def test_pin_prompter_rejects_short_pin(self) -> None:
        self.assertEqual(agent.PinPrompter._validate(agent.PW1, b"123456"), b"123456")
        with self.assertRaises(agent.PinError):
            agent.PinPrompter._validate(agent.PW1, b"12345")
        with self.assertRaises(agent.PinError):
            agent.PinPrompter._validate(agent.PW3, b"1234567")


class StatusTests(TypedTestCase):
    def test_status_messages(self) -> None:
        self.assertIn("2 retries", agent.describe_status(0x63C2))
        self.assertIn("button", agent.describe_status(0x6600))
        self.assertIn("locked", agent.describe_status(0x6983))
        self.assertIn("no key", agent.describe_status(0x6A88))
        self.assertIn("1234", agent.describe_status(0x1234))


if __name__ == "__main__":
    unittest.main(verbosity=2)
