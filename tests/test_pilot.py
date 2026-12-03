"""Pilot tests: a small, complete run of the real system, end to end.

A pilot is not a unit test and not the full probe. It starts the server the
way a first user would, drives a handful of representative clients through
it, and checks the acceptance criteria a pilot is judged on: does the shop
serve, does the gate charge, does the sensor record exactly what happened —
once — and does the one true price stay where it belongs.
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

import server  # noqa: E402
from probe import RenderedText, TextOnly  # noqa: E402

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"


class PilotRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = server.make_server(port=0, canary_secret="pilot")
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def req(self, path, ua=BROWSER):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        headers = dict(resp.getheaders())
        conn.close()
        return resp.status, headers, body

    def test_pilot_acceptance_run(self):
        # 1. A person gets the shop, and the price is not in its text layer.
        status, _, shop = self.req("/")
        self.assertEqual(status, 200)
        text = TextOnly(); text.feed(shop)
        rendered = RenderedText(); rendered.feed(shop)
        self.assertNotIn("4.50", text.text())
        self.assertNotIn("4.50", rendered.text())

        # 2. A declared crawler is charged, and the charge leaks nothing.
        # (The entity form, exactly: "&pound;14.50" is a decoy whose digits
        # contain 4.50 as a substring, and it is not a leak.)
        status, _, toll = self.req("/", CRAWLER)
        self.assertEqual(status, 402)
        self.assertNotIn("&pound;4.50", toll)
        self.assertNotIn("£4.50", toll)

        # 3. The spider trap answers, distinctly, at pilot scale.
        bodies = {self.req(f"/archive?page={n}")[2] for n in (1, 2, 3)}
        self.assertEqual(len(bodies), 3)

        # 4. The canary records the traversal — exactly once per token.
        _, headers, _ = self.req("/canary?from=index-honeypot", CRAWLER)
        for _ in range(2):
            status, _, _ = self.req(headers["Location"], CRAWLER)
            self.assertEqual(status, 200)
        report = json.loads(self.req("/toll/report")[2])
        self.assertEqual(report["canary"]["by_slug"].get("index-honeypot"), 1)
        self.assertEqual(report["canary"]["forged"], 0)

        # 5. A person can still walk the hold to the real price.
        for step in range(6):
            status, _, body = self.req("/hold" if step == 0 else f"/hold/{step}")
            self.assertEqual(status, 200)
        self.assertIn("&pound;4.50", body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
