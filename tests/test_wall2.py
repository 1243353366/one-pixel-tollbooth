"""The second wall: a different corpus, the same rules (0.12.0)."""

from __future__ import annotations

import http.client
import os
import re
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import limits  # noqa: E402
import server  # noqa: E402
import wall  # noqa: E402
import wall2  # noqa: E402

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"


class Wall2DocumentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = wall2.document()

    def test_the_document_passes_its_own_audit(self):
        self.assertEqual(wall2.audit(self.doc, wall=True), [])

    def test_the_boundary_pages_pass_the_universal_audit(self):
        self.assertEqual(wall2.audit(wall2.gate()), [])
        self.assertEqual(wall2.audit(wall2.summary()), [])

    def test_it_is_huge_and_capped(self):
        size = len(self.doc.encode())
        self.assertGreater(size, 500_000)
        self.assertLessEqual(size, wall2.MAX_BYTES)

    def test_the_corpus_is_not_the_first_walls(self):
        self.assertNotEqual(wall2.TOPICS, wall.TOPICS)
        self.assertIn("Waterworks", self.doc)
        self.assertNotIn("Deposit Register", self.doc)

    def test_no_paragraph_repeats(self):
        paragraphs = re.findall(r"<p>(.*?)</p>", self.doc, flags=re.S)
        self.assertGreater(len(paragraphs), 1000)
        self.assertEqual(len(paragraphs), len(set(paragraphs)))

    def test_every_heading_is_distinct(self):
        headings = re.findall(r"<h3[^>]*>(.*?)</h3>", self.doc)
        self.assertEqual(len(headings), len(set(headings)))


class Wall2ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = server.make_server(
            port=0, canary_secret="wall2-test",
            anonymous=limits.TIERS["operator"],
        )
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def req(self, path, ua=BROWSER, method="GET", headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        conn.request(method, path,
                     headers={"User-Agent": ua, **(headers or {})})
        resp = conn.getresponse()
        body = resp.read()
        out = dict(resp.getheaders())
        conn.close()
        return resp.status, out, body

    def test_the_gate_comes_before_the_wall(self):
        status, _, body = self.req("/wall2")
        self.assertEqual(status, 200)
        self.assertLess(len(body), 10_000)
        self.assertIn(b"/wall2/enter", body)

    def test_the_summary_is_always_small(self):
        status, _, body = self.req("/wall2?view=summary")
        self.assertEqual(status, 200)
        self.assertLess(len(body), 10_000)

    def test_posting_the_form_opens_the_door(self):
        status, headers, _ = self.req("/wall2/enter", method="POST")
        self.assertEqual(status, 303)
        self.assertIn("wall2_pass=1", headers.get("Set-Cookie", ""))
        status, _, body = self.req(
            "/wall2", headers={"Cookie": headers["Set-Cookie"].split(";")[0]})
        self.assertEqual(status, 200)
        self.assertGreater(len(body), 500_000)

    def test_the_first_walls_pass_does_not_open_this_one(self):
        _, _, body = self.req("/wall2", headers={"Cookie": "wall_pass=1"})
        self.assertLess(len(body), 10_000)

    def test_the_wall_is_tolled_for_declared_crawlers(self):
        status, _, _ = self.req("/wall2", CRAWLER)
        self.assertEqual(status, 402)

    def test_the_wall_carries_its_own_canaries(self):
        for slug in wall2.CANARY_SLUGS:
            self.assertIn(f"/canary?from={slug}", self.doc_text())

    def doc_text(self):
        return wall2.document()


if __name__ == "__main__":
    unittest.main()
