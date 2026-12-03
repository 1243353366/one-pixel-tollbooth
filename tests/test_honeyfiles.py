"""Honeyfiles and quarantine: our files, our host, preserve first (0.15.0).

The remote version of this request — delete or modify files on a
system that is not the operator's — is out, and nothing here builds
toward it. What is built: documents of ours that carry canaries, and a
quarantine for files detected on our own host that hashes, chains,
moves, and asks — in that order, and never deletes.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import honeyfiles  # noqa: E402
import limits  # noqa: E402
import mirror  # noqa: E402
import server  # noqa: E402
import watcher  # noqa: E402

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"


class HoneyfileDocumentTests(unittest.TestCase):
    def test_every_honeyfile_carries_its_canary(self):
        for slug in honeyfiles.slugs():
            filename, _ctype, body = honeyfiles.document(slug)
            self.assertIn(f"/canary?from=honeyfile-{slug}", body.decode())
            self.assertLessEqual(len(body), honeyfiles.MAX_BYTES)
            self.assertTrue(filename)

    def test_the_contents_are_decoys_not_real_data(self):
        _name, _ctype, body = honeyfiles.document("customer-export")
        self.assertIn("example.invalid", body.decode())

    def test_an_unplanted_name_is_none(self):
        self.assertIsNone(honeyfiles.document("wp-config"))


class HoneyfileServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = server.make_server(
            port=0, canary_secret="<redacted>",
            anonymous=limits.TIERS["operator"],
        )
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def req(self, path, ua=CRAWLER):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        headers = dict(resp.getheaders())
        conn.close()
        return resp.status, headers, body

    def test_a_honeyfile_downloads_as_a_file(self):
        status, headers, body = self.req("/files/credentials")
        self.assertEqual(status, 200)
        self.assertIn("credentials.txt", headers.get("Content-Disposition", ""))
        self.assertIn("/canary?from=honeyfile-credentials", body)

    def test_an_unplanted_file_is_404(self):
        status, _, _ = self.req("/files/wp-config")
        self.assertEqual(status, 404)

    def test_touching_a_honeyfile_is_session_signal(self):
        self.req("/files/deploy-notes")
        clients = json.loads(self.req("/signal", BROWSER)[2])["clients"]
        self.assertTrue(clients["openai"]["touched_honeyfile"])

    def test_using_the_token_inside_fires_the_canary(self):
        _, _, body = self.req("/files/backup-manifest")
        self.assertIn("/canary?from=honeyfile-backup-manifest", body)
        _, headers, _ = self.req("/canary?from=honeyfile-backup-manifest")
        self.req(headers["Location"])
        report = json.loads(self.req("/toll/report", BROWSER)[2])
        self.assertIn("honeyfile-backup-manifest", report["canary"]["by_slug"])


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.watched = os.path.join(self.tmp.name, "watched")
        self.quarantine = os.path.join(self.tmp.name, "quarantine")
        os.makedirs(self.watched)
        self.ledger = os.path.join(self.quarantine, "quarantine.jsonl")
        self.watcher = watcher.Watcher()

    def tearDown(self):
        self.tmp.cleanup()

    def drop(self, name, content=b"suspicious"):
        path = os.path.join(self.watched, name)
        with open(path, "wb") as fh:
            fh.write(content)
        return path

    def test_the_first_scan_is_a_baseline_not_a_raid(self):
        self.drop("already-here.bin")
        moved = self.watcher.scan_directory(
            self.watched, self.quarantine, self.ledger)
        self.assertEqual(moved, [])
        self.assertTrue(os.path.exists(os.path.join(self.watched, "already-here.bin")))

    def test_a_new_file_is_hashed_chained_and_moved_not_deleted(self):
        self.watcher.scan_directory(self.watched, self.quarantine, self.ledger)
        path = self.drop("new-arrival.bin", b"payload-bytes")
        expected = hashlib.sha256(b"payload-bytes").hexdigest()
        moved = self.watcher.scan_directory(
            self.watched, self.quarantine, self.ledger)
        self.assertEqual(len(moved), 1)
        record = moved[0]
        self.assertEqual(record["sha256"], expected)
        self.assertFalse(os.path.exists(path))                 # moved…
        self.assertTrue(os.path.exists(record["quarantined_to"]))  # …not deleted
        with open(record["quarantined_to"], "rb") as fh:
            self.assertEqual(fh.read(), b"payload-bytes")
        ok, problems = mirror.verify(self.ledger)
        self.assertTrue(ok, problems)
        report = self.watcher.report()
        self.assertEqual(len(report["quarantine"]), 1)
        kinds = [f["kind"] for f in report["self_audit"]["findings"]]
        self.assertIn("file_quarantined", kinds)

    def test_a_known_file_is_left_alone(self):
        self.drop("known.bin")
        self.watcher.scan_directory(self.watched, self.quarantine, self.ledger)
        moved = self.watcher.scan_directory(
            self.watched, self.quarantine, self.ledger)
        self.assertEqual(moved, [])


if __name__ == "__main__":
    unittest.main()
