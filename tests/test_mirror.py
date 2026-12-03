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
        keys = set(self.wait_records(1)[-1])
        self.assertEqual(
            keys,
            {"ts", "peer", "port", "service", "bytes", "banner", "tool",
             "preview", "first_hex", "n", "prev", "hash",
             # 0.13.0: what the connection itself did at this endpoint —
             # how long it was held, how it left, the arrival pacing of
             # what it sent, and the OS it declared. All observed here;
             # nothing from anywhere else.
             "held_s", "exit", "held", "arrival_gaps_s", "os_hint",
             # 0.17.0: boundary inspection — the complete payload under
             # its cap (truncation flagged, never silent), and the
             # egress side: what we sent back, and why we closed.
             "payload_hex", "payload_bytes", "payload_truncated",
             "egress_bytes", "egress_hex", "close_reason"},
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

        self.wait_records(1)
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


class HoldExitTests(unittest.TestCase):
    """The bounded hold on our endpoint, and the exit it records (0.13.0).

    The sleep executes on this server only. Nothing is sent to the
    client but a slower answer, and the client can leave at any time —
    how it leaves is the signal.
    """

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
        deadline = time.time() + timeout
        while time.time() < deadline:
            if os.path.exists(self.log):
                with open(self.log, encoding="utf-8") as fh:
                    found = [json.loads(line) for line in fh if line.strip()]
                if len(found) >= count:
                    return found
            time.sleep(0.05)
        raise AssertionError(f"only {count} record(s) never arrived")

    def test_the_window_is_capped_however_it_is_started(self):
        server = mirror.Mirror(("127.0.0.1", 0), mirror.Ledger(self.log),
                               "ssh", 9999.0)
        try:
            self.assertEqual(server.window, mirror.MAX_WINDOW_S)
        finally:
            server.server_close()

    def test_a_client_that_stays_is_held_the_full_window(self):
        port = self.start("ssh", window=0.8)
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            sock.recv(128)
            sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            time.sleep(1.2)  # stay past the window; the server lets go
        record = self.wait_records(1)[0]
        self.assertEqual(record["exit"], "held_full_window")
        self.assertGreaterEqual(record["held_s"], 0.7)

    def test_a_client_that_leaves_early_is_a_clean_drop(self):
        port = self.start("ssh", window=5.0)
        sock = socket.create_connection(("127.0.0.1", port), timeout=3)
        sock.recv(128)
        sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        sock.close()  # clean FIN, long before the window ends
        record = self.wait_records(1)[0]
        self.assertEqual(record["exit"], "dropped_clean")
        self.assertLess(record["held_s"], 2.0)

    def test_a_reset_is_recorded_as_a_reset(self):
        port = self.start("ssh", window=5.0)
        sock = socket.create_connection(("127.0.0.1", port), timeout=3)
        sock.recv(128)
        sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        # SO_LINGER with a zero timeout closes with RST, not FIN.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                        b"\x01\x00\x00\x00\x00\x00\x00\x00")
        sock.close()
        record = self.wait_records(1)[0]
        self.assertEqual(record["exit"], "dropped_rst")

    def test_arrival_pacing_at_our_prompt_is_recorded(self):
        """Bytes typed at the mirror's own prompt arrive with a pacing.

        Only that pacing — of traffic sent to this endpoint — is kept.
        """
        port = self.start("telnet", window=3.0)
        sock = socket.create_connection(("127.0.0.1", port), timeout=3)
        for ch in b"abc":
            sock.sendall(bytes([ch]))
            time.sleep(0.15)
        sock.close()
        record = self.wait_records(1)[0]
        self.assertEqual(len(record["arrival_gaps_s"]), 2)
        for gap in record["arrival_gaps_s"]:
            self.assertGreater(gap, 0.05)

    def test_a_full_house_is_not_held_and_not_queued(self):
        port = self.start("ssh", window=5.0)
        server = self.servers[-1]
        for _ in range(mirror.MAX_CONCURRENT_HOLDS):
            self.assertTrue(server.hold_slots.acquire(blocking=False))
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=3)
            sock.recv(128)
            sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            record = self.wait_records(1)[0]
            sock.close()
        finally:
            for _ in range(mirror.MAX_CONCURRENT_HOLDS):
                server.hold_slots.release()
        self.assertFalse(record["held"])
        self.assertLess(record["held_s"], 2.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
