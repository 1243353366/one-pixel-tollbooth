"""Tests for the mirror. Each one asserts a property of the record or the line."""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import mirror  # noqa: E402


class MirrorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.tmp.name, "mirror.jsonl")
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.tmp.cleanup()

    def start(self, service: str, window: float = 0.6) -> int:
        server = mirror.Mirror(("127.0.0.1", 0), mirror.Ledger(self.log),
                               service, window)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.servers.append(server)
        return server.server_address[1]

    def wait_records(self, count: int = 1, timeout: float = 3.0) -> list[dict]:
        """The handler records when the connection ends, so poll rather than sleep."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            found = self.records()
            if len(found) >= count:
                return found
            time.sleep(0.05)
        return self.records()

    def records(self) -> list[dict]:
        if not os.path.exists(self.log):
            return []
        with open(self.log, encoding="utf-8") as fh:
            return [json.loads(line) for line in fh if line.strip()]

    # -- what it captures ------------------------------------------------

    def test_a_scripted_ssh_client_names_itself(self):
        port = self.start("ssh")
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
            sock.recv(128)  # the server banner
            sock.sendall(b"SSH-2.0-libssh2_1.11.0\r\n")
            time.sleep(0.3)
        record = self.wait_records()[-1]
        self.assertEqual(record["banner"], "SSH-2.0-libssh2_1.11.0")
        self.assertEqual(record["tool"], "scripted SSH client (libssh2)")
        self.assertEqual(record["service"], "ssh")

    def test_openssh_is_not_called_a_scanner(self):
        """libssh2 and OpenSSH share a prefix, so the order of the rules matters."""
        port = self.start("ssh")
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
            sock.recv(128)
            sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            time.sleep(0.3)
        self.assertEqual(self.wait_records()[-1]["tool"], "OpenSSH client")

    def test_an_http_scanner_is_caught_by_its_user_agent(self):
        port = self.start("http")
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
            sock.sendall(b"GET /admin HTTP/1.1\r\nHost: x\r\nUser-Agent: zgrab/0.x\r\n\r\n")
            sock.recv(512)
            time.sleep(0.3)
        record = self.wait_records()[-1]
        self.assertEqual(record["tool"], "zgrab, the Censys scanner")
        self.assertIn("GET /admin", record["preview"])

    def test_a_silent_connection_is_still_recorded(self):
        """Most scanners connect and say nothing. That is a record too."""
        port = self.start("rdp")
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
            sock.recv(64)
            time.sleep(0.4)
        record = self.wait_records()[-1]
        self.assertEqual(record["service"], "rdp")
        self.assertEqual(record["tool"], "unrecognised")

    # -- the line --------------------------------------------------------

    def test_it_never_answers_a_command(self):
        """The whole point: no shell. A command gets a closed socket, not output."""
        port = self.start("ssh")
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
            sock.recv(128)
            sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\nid\n")
            sock.settimeout(2)
            self.assertEqual(sock.recv(256), b"", "the mirror answered a command")

    def test_the_record_holds_nothing_it_was_not_given(self):
        port = self.start("ssh")
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
            sock.recv(128)
            sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            time.sleep(0.3)
        keys = set(self.records()[-1])
        self.assertEqual(
            keys,
            {"ts", "peer", "port", "service", "bytes", "banner", "tool",
             "preview", "first_hex", "n", "prev", "hash"},
        )

    # -- the chain -------------------------------------------------------

    def test_the_chain_verifies(self):
        port = self.start("ssh")
        for _ in range(3):
            with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
                sock.recv(128)
                sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
                time.sleep(0.2)
        ok, problems = mirror.verify(self.log)
        self.assertTrue(ok, problems)

    def test_editing_a_record_breaks_the_chain(self):
        """The log is evidence, so tampering has to be visible."""
        port = self.start("ssh")
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
            sock.recv(128)
            sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            time.sleep(0.3)

        with open(self.log, encoding="utf-8") as fh:
            lines = fh.readlines()
        record = json.loads(lines[0])
        record["tool"] = "OpenSSH client"  # a convenient edit
        record["peer"] = "10.0.0.1"        # a more interesting one
        lines[0] = json.dumps(record, sort_keys=True) + "\n"
        with open(self.log, "w", encoding="utf-8") as fh:
            fh.writelines(lines)

        ok, problems = mirror.verify(self.log)
        self.assertFalse(ok)
        self.assertTrue(any("hash mismatch" in p for p in problems), problems)

    def test_the_chain_survives_a_restart(self):
        """A honeypot that restarts must not orphan yesterday's records."""
        port = self.start("ssh")
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
            sock.recv(128)
            sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            time.sleep(0.3)
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.servers.clear()

        port = self.start("ssh")  # a new Ledger over the same file
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
            sock.recv(128)
            sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            time.sleep(0.3)

        records = self.wait_records(2)
        ok, problems = mirror.verify(self.log)
        self.assertTrue(ok, problems)
        self.assertEqual([r["n"] for r in records], [1, 2])


if __name__ == "__main__":
    unittest.main(verbosity=2)
