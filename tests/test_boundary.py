"""Boundary inspection: both directions at our side of the wire (0.17.0).

A sentinel connection's record now covers the complete inbound payload
(under a named cap, truncation flagged, never silent) and the egress
side — what we sent back and why the connection closed. This is
inspection of traffic addressed to us, on our machine. It is not, and
does not become, inspection of a remote machine's processes: a process
list is not in this traffic.
"""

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
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import mirror  # noqa: E402
import watcher  # noqa: E402


class BoundaryTests(unittest.TestCase):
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

    def wait_records(self, count: int = 1, timeout: float = 4.0) -> list[dict]:
        deadline = time.time() + timeout
        while time.time() < deadline:
            if os.path.exists(self.log):
                with open(self.log, encoding="utf-8") as fh:
                    found = [json.loads(line) for line in fh if line.strip()]
                if len(found) >= count:
                    return found
            time.sleep(0.05)
        raise AssertionError("record never arrived")

    def test_the_complete_payload_is_recorded_not_just_first_bytes(self):
        port = self.start("ssh")
        payload = b"SSH-2.0-OpenSSH_9.6\r\n" + b"X" * 500
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            sock.recv(128)
            sock.sendall(payload)
        record = self.wait_records(1)[0]
        self.assertEqual(record["payload_bytes"], len(payload))
        self.assertEqual(bytes.fromhex(record["payload_hex"]), payload)
        self.assertFalse(record["payload_truncated"])
        self.assertGreater(record["payload_bytes"], 48)  # beyond first_hex

    def test_truncation_is_flagged_never_silent(self):
        port = self.start("telnet", window=3.0)
        sock = socket.create_connection(("127.0.0.1", port), timeout=3)
        sock.recv(128)
        sock.sendall(b"A" * (mirror.MAX_RECORD_BYTES + 1000))
        sock.close()
        record = self.wait_records(1)[0]
        self.assertTrue(record["payload_truncated"])
        self.assertEqual(record["payload_bytes"], mirror.MAX_RECORD_BYTES)
        self.assertGreater(record["bytes"], mirror.MAX_RECORD_BYTES)

    def test_the_egress_side_is_recorded(self):
        port = self.start("ssh")
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            greeting = sock.recv(128)
            sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        record = self.wait_records(1)[0]
        self.assertEqual(record["egress_bytes"], len(greeting))
        self.assertEqual(bytes.fromhex(record["egress_hex"]), greeting)
        self.assertEqual(record["close_reason"], record["exit"])

    def test_the_http_response_is_part_of_the_egress(self):
        port = self.start("http", window=1.5)
        with socket.create_connection(("127.0.0.1", port), timeout=4) as sock:
            sock.sendall(b"GET /admin HTTP/1.1\r\nHost: x\r\n\r\n")
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
        record = self.wait_records(1)[0]
        self.assertIn(b"401", response)
        self.assertEqual(record["egress_bytes"], len(response))

    def test_the_watcher_names_an_over_cap_payload(self):
        w = watcher.Watcher()
        w.process_mirror_record({
            "ts": "2026-12-03T10:00:00.000+00:00", "peer": "10.0.0.1",
            "port": 22, "service": "ssh", "bytes": 99999, "banner": None,
            "tool": "x", "preview": "", "first_hex": "aa",
            "exit": "dropped_clean", "payload_truncated": True,
            "os_hint": None})
        names = {p["name"] for p in w.report()["patterns"]}
        self.assertIn("payload_over_cap", names)

    def test_the_chain_still_verifies_with_boundary_records(self):
        port = self.start("ssh")
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            sock.recv(128)
            sock.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        self.wait_records(1)
        ok, problems = mirror.verify(self.log)
        self.assertTrue(ok, problems)


if __name__ == "__main__":
    unittest.main()
