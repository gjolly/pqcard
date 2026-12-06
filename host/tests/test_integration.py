"""Host integration tests for pqcard-agent.

The tests run the real Unix-socket server and, when available, the stock
``ssh-add`` client against a fake card backend.  They need no PC/SC reader or
OpenSSH private key, so they are safe to run in CI.  Hardware validation is
done separately by running the agent with a real card.
"""

from __future__ import annotations

import base64
import os
import pathlib
import shutil
import socket
import stat
import subprocess
import tempfile
import unittest

from pqcard import agent
from pqcard import encoding as pqc

from .support import TypedTestCase, skip_unless
from .test_agent import FakeBackend, make_agent_key


def agent_request(socket_path: pathlib.Path, payload: bytes) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.connect(str(socket_path))
        connection.sendall(len(payload).to_bytes(4, "big") + payload)
        header = agent.recv_exact(connection, 4)
        if header is None:
            raise AssertionError("agent closed the connection")
        length = int.from_bytes(header, "big")
        response = agent.recv_exact(connection, length)
        if response is None:
            raise AssertionError("agent closed the connection mid-response")
        return response


def ssh_supports(algorithm: str) -> bool:
    executable = shutil.which("ssh")
    if executable is None:
        return False
    result = subprocess.run(
        [executable, "-Q", "key"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    return result.returncode == 0 and algorithm in result.stdout.split()


class AgentIntegrationTests(TypedTestCase):
    def setUp(self) -> None:
        self.temporary: tempfile.TemporaryDirectory[str] = tempfile.TemporaryDirectory()
        self.socket_path: pathlib.Path = (
            pathlib.Path(self.temporary.name) / "agent.sock"
        )
        self.key: agent.AgentKey = make_agent_key()
        self.backend: FakeBackend = FakeBackend([self.key])
        self.agent: agent.Agent = agent.Agent(self.backend)
        self.server: agent.AgentServer = agent.AgentServer(self.socket_path, self.agent)
        self.server.start()

    def tearDown(self) -> None:
        self.server.stop()
        self.temporary.cleanup()

    def _ssh_add(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        environment = os.environ.copy()
        environment["SSH_AUTH_SOCK"] = str(self.socket_path)
        environment.pop("SSH_AGENT_PID", None)
        environment["LC_ALL"] = "C"
        return subprocess.run(
            ["ssh-add", *arguments],
            capture_output=True,
            text=True,
            env=environment,
            timeout=20,
            check=False,
        )

    def test_socket_is_private(self) -> None:
        mode = stat.S_IMODE(os.stat(self.socket_path).st_mode)
        self.assertEqual(mode, 0o600)
        parent_mode = stat.S_IMODE(os.stat(self.socket_path.parent).st_mode)
        self.assertEqual(parent_mode, 0o700)

    @skip_unless(shutil.which("ssh-add"), "ssh-add is not available")
    @skip_unless(
        ssh_supports("ssh-mldsa44-ed25519"),
        "this ssh-add does not support ssh-mldsa44-ed25519",
    )
    def test_ssh_add_lists_card_identity(self) -> None:
        listed = self._ssh_add("-l")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertIn(pqc.fingerprint(self.key.key_blob), listed.stdout)
        self.assertIn("test key", listed.stdout)

        public = self._ssh_add("-L")
        self.assertEqual(public.returncode, 0, public.stderr)
        fields = public.stdout.strip().split()
        self.assertEqual(fields[0], "ssh-mldsa44-ed25519")
        self.assertEqual(base64.b64decode(fields[1]), self.key.key_blob)

    @skip_unless(shutil.which("ssh-add"), "ssh-add is not available")
    @skip_unless(
        ssh_supports("ssh-mldsa87-p384"),
        "this ssh-add does not support ssh-mldsa87-p384",
    )
    def test_ssh_add_lists_both_composite_algorithms(self) -> None:
        p384_key = make_agent_key(name="ssh-mldsa87-p384", slot=1)
        self.server.stop()
        self.agent = agent.Agent(FakeBackend([self.key, p384_key]))
        self.server = agent.AgentServer(self.socket_path, self.agent)
        self.server.start()

        listed = self._ssh_add("-l")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertIn("MLDSA44-ED25519", listed.stdout)
        self.assertIn("MLDSA87-P384", listed.stdout)

        public = self._ssh_add("-L")
        self.assertEqual(public.returncode, 0, public.stderr)
        algorithms = [line.split()[0] for line in public.stdout.splitlines() if line]
        self.assertEqual(algorithms, ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384"])

    @skip_unless(shutil.which("ssh-add"), "ssh-add is not available")
    @skip_unless(
        ssh_supports("ecdsa-sha2-nistp521"),
        "this ssh-add does not support ecdsa-sha2-nistp521",
    )
    def test_ssh_add_lists_standalone_p521(self) -> None:
        p521_key = make_agent_key(name="ecdsa-sha2-nistp521", slot=2)
        self.server.stop()
        self.agent = agent.Agent(FakeBackend([self.key, p521_key]))
        self.server = agent.AgentServer(self.socket_path, self.agent)
        self.server.start()

        listed = self._ssh_add("-l")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertIn(pqc.fingerprint(p521_key.key_blob), listed.stdout)

        public = self._ssh_add("-L")
        self.assertEqual(public.returncode, 0, public.stderr)
        lines = {
            line.split()[0]: line.split()[1]
            for line in public.stdout.splitlines()
            if line
        }
        self.assertEqual(
            base64.b64decode(lines["ecdsa-sha2-nistp521"]),
            p521_key.key_blob,
        )

    def test_raw_signature_response(self) -> None:
        request = (
            bytes([agent.SSH_AGENTC_SIGN_REQUEST])
            + pqc.ssh_string(self.key.key_blob)
            + pqc.ssh_string(b"integration data")
            + (0).to_bytes(4, "big")
        )
        response = agent_request(self.socket_path, request)
        self.assertEqual(response[0], agent.SSH2_AGENT_SIGN_RESPONSE)
        signature, offset = agent.read_string(response, 1)
        self.assertEqual(offset, len(response))
        self.assertEqual(
            signature,
            pqc.encode_signature(
                self.key.algorithm,
                b"\xa1" * pqc.MLDSA_SIGNATURE_SIZES[self.key.algorithm.level],
                b"\xb2" * pqc.CLASSICAL_SIGNATURE_SIZES[self.key.algorithm.classical],
            ),
        )
        self.assertEqual(self.backend.signed[0][1], b"integration data")

    def test_lock_unlock_over_socket(self) -> None:
        lock = bytes([agent.SSH_AGENTC_LOCK]) + pqc.ssh_string(b"passphrase")
        self.assertEqual(
            agent_request(self.socket_path, lock), bytes([agent.SSH2_AGENT_SUCCESS])
        )
        sign = (
            bytes([agent.SSH_AGENTC_SIGN_REQUEST])
            + pqc.ssh_string(self.key.key_blob)
            + pqc.ssh_string(b"data")
            + (0).to_bytes(4, "big")
        )
        self.assertEqual(
            agent_request(self.socket_path, sign), bytes([agent.SSH2_AGENT_FAILURE])
        )
        unlock = bytes([agent.SSH_AGENTC_UNLOCK]) + pqc.ssh_string(b"passphrase")
        self.assertEqual(
            agent_request(self.socket_path, unlock), bytes([agent.SSH2_AGENT_SUCCESS])
        )
        self.assertEqual(
            agent_request(self.socket_path, sign)[0],
            agent.SSH2_AGENT_SIGN_RESPONSE,
        )

    @skip_unless(shutil.which("ssh-add"), "ssh-add is not available")
    @skip_unless(shutil.which("ssh-keygen"), "ssh-keygen is not available")
    @skip_unless(
        ssh_supports("ssh-mldsa44-ed25519"),
        "this ssh-add does not support ssh-mldsa44-ed25519",
    )
    def test_ssh_add_imports_a_new_private_key(self) -> None:
        key_path = pathlib.Path(self.temporary.name) / "id_import"
        generated = subprocess.run(
            [
                "ssh-keygen",
                "-t",
                "mldsa44-ed25519",
                "-N",
                "",
                "-C",
                "imported test",
                "-f",
                str(key_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if generated.returncode != 0:
            self.skipTest(f"ssh-keygen cannot create mldsa44 keys: {generated.stderr}")

        self.server.stop()
        backend = FakeBackend([])
        self.agent = agent.Agent(backend)
        self.server = agent.AgentServer(self.socket_path, self.agent)
        self.server.start()

        added = self._ssh_add(str(key_path))
        self.assertEqual(added.returncode, 0, added.stderr)
        self.assertEqual(len(backend.imported), 1)
        self.assertEqual(backend.imported[0].comment, b"imported test")

        public = self._ssh_add("-L")
        self.assertEqual(public.returncode, 0, public.stderr)
        fields = public.stdout.strip().split()
        self.assertEqual(fields[0], "ssh-mldsa44-ed25519")
        self.assertEqual(
            base64.b64decode(fields[1]),
            backend.keys[0].key_blob,
        )

    @skip_unless(shutil.which("ssh-add"), "ssh-add is not available")
    @skip_unless(
        ssh_supports("ssh-mldsa44-ed25519"),
        "this ssh-add does not support ssh-mldsa44-ed25519",
    )
    def test_ssh_add_remove_is_session_only(self) -> None:
        public_path = pathlib.Path(self.temporary.name) / "id_pqc.pub"
        public_path.write_bytes(
            b"ssh-mldsa44-ed25519 "
            + base64.b64encode(self.key.key_blob)
            + b" test key\n"
        )
        removed = self._ssh_add("-d", str(public_path))
        self.assertEqual(removed.returncode, 0, removed.stderr)
        listed = self._ssh_add("-l")
        self.assertEqual(listed.returncode, 1, listed.stdout)
        self.assertIn("no identities", listed.stdout.lower())
        # The card key still exists; only the agent session hides it.
        self.assertEqual(len(self.backend.keys), 1)

    def test_agent_restart(self) -> None:
        self.server.stop()
        restarted = agent.Agent(self.backend)
        self.server = agent.AgentServer(self.socket_path, restarted)
        self.server.start()
        request = bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES])
        response = agent_request(self.socket_path, request)
        self.assertEqual(response[0], agent.SSH2_AGENT_IDENTITIES_ANSWER)
        self.assertEqual(int.from_bytes(response[1:5], "big"), 1)

    def test_stale_socket_is_replaced(self) -> None:
        self.server.stop()
        stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stale.bind(str(self.socket_path))
        stale.close()
        self.server = agent.AgentServer(self.socket_path, agent.Agent(self.backend))
        self.server.start()
        response = agent_request(
            self.socket_path, bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES])
        )
        self.assertEqual(response[0], agent.SSH2_AGENT_IDENTITIES_ANSWER)

    def test_get_public_failure_is_skipped_not_fatal(self) -> None:
        class BrokenBackend(FakeBackend):
            def identities(self) -> list[agent.AgentKey]:
                raise agent.CardUnavailable("no card")

        self.server.stop()
        self.server = agent.AgentServer(
            self.socket_path, agent.Agent(BrokenBackend([]))
        )
        self.server.start()
        response = agent_request(
            self.socket_path, bytes([agent.SSH_AGENTC_REQUEST_IDENTITIES])
        )
        self.assertEqual(int.from_bytes(response[1:5], "big"), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
