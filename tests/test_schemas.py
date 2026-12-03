"""Decoy schemas, passive OS hints, and the locked door (0.13.0).

The schema is a map of nothing: it costs an extractor mapping budget,
it is canary-laced, and it reveals itself when a client uses one of its
names — from that client's own request, at this endpoint. The OS hint
is whatever the client declared about itself, labelled as declared.
The lock is that no decoy name is a real route.
"""

from __future__ import annotations

import http.client
import json
import os
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import limits  # noqa: E402
import schemas  # noqa: E402
import server  # noqa: E402

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"


class SchemaDocumentTests(unittest.TestCase):
    def test_it_is_valid_detailed_and_bounded(self):
        doc = schemas.document()
        self.assertLessEqual(len(doc), schemas.MAX_BYTES)
        parsed = json.loads(doc)
        self.assertGreaterEqual(len(parsed["paths"]), 12)
        self.assertGreaterEqual(len(parsed["x-database"]["tables"]), 8)

    def test_it_is_canary_laced(self):
        text = schemas.document().decode()
        for slug in schemas.CANARY_SLUGS:
            self.assertIn(f"/canary?from={slug}", text)


class OsHintTests(unittest.TestCase):
    def test_the_hint_is_what_the_client_declared(self):
        hint = server.os_hint("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
        self.assertEqual(hint["hint"], "Windows")
        self.assertEqual(hint["basis"], "self-declared user-agent")

    def test_no_declaration_no_hint(self):
        self.assertIsNone(server.os_hint("GPTBot/1.0"))
        self.assertIsNone(server.os_hint(""))


class SchemaServerTests(unittest.TestCase):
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

    def req(self, path, ua=BROWSER):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        conn.close()
        return resp.status, body

    def test_the_schema_is_served_to_crawlers_too(self):
        """Mapping it is the cost; tolling it would exempt the target."""
        status, body = self.req("/schema.json", CRAWLER)
        self.assertEqual(status, 200)
        self.assertIn("/api/v2/admin/export", body)

    def test_every_decoy_endpoint_is_a_dead_end(self):
        """The lock: no name in the schema is a real route."""
        for path in schemas.decoy_paths():
            status, _ = self.req(path, BROWSER)
            self.assertEqual(status, 404, f"{path} answered {status}")

    def test_using_a_decoy_name_identifies_the_mapper(self):
        self.req("/api/v2/admin/export", CRAWLER)
        clients = json.loads(self.req("/signal", BROWSER)[1])["clients"]
        self.assertTrue(clients["openai"]["used_decoy_schema"])

    def test_the_os_hint_is_reported_as_declared(self):
        mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
        self.req("/", mac)
        # Read the report as the same client: the hint is the family's
        # most recent declaration, and the reader is part of the family.
        clients = json.loads(self.req("/signal", mac)[1])["clients"]
        hint = clients["unclassified"]["os_hint"]
        self.assertEqual(hint["hint"], "macOS")
        self.assertIn("self-declared", hint["basis"])


if __name__ == "__main__":
    unittest.main()
