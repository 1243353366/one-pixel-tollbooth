"""The wall claims four things: perfect, huge, gated, and instrumented."""

from __future__ import annotations

import http.client
import os
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import limits
import server  # noqa: E402
import wall  # noqa: E402
from probe import TextOnly  # noqa: E402

BROWSER = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"


class WallDocumentTests(unittest.TestCase):
    def test_the_document_passes_its_own_audit(self):
        self.assertEqual(wall.audit(wall.document(), wall=True), [])

    def test_the_boundary_pages_pass_the_universal_audit(self):
        self.assertEqual(wall.audit(wall.gate()), [])
        self.assertEqual(wall.audit(wall.summary()), [])

    def test_it_is_needlessly_huge(self):
        self.assertGreater(len(wall.document().encode()), 500_000)

    def test_no_paragraph_repeats(self):
        """A wall of the same sentence is deduped in one line. That is not friction."""
        import re
        paragraphs = re.findall(r"<p>(.*?)</p>", wall.document(), flags=re.S)
        self.assertGreater(len(paragraphs), 1500)
        self.assertEqual(len(paragraphs), len(set(paragraphs)))

    def test_every_heading_is_distinct(self):
        import re
        headings = re.findall(r"<h3[^>]*>(.*?)</h3>", wall.document(), flags=re.S)
        self.assertEqual(len(headings), len(set(headings)))

    def test_an_extractor_really_does_pay(self):
        """The claim is that reading it costs, so measure what a reader receives."""
        text = TextOnly()
        text.feed(wall.document())
        self.assertGreater(len(text.text()), 400_000)

    def test_the_gate_is_small_and_asks(self):
        page = wall.gate()
        self.assertLess(len(page.encode()), 2_000)
        self.assertIn('action="/wall/enter"', page)
        self.assertIn('method="post"', page)


class WallRouteTests(unittest.TestCase):
    def setUp(self):
        self.srv = server.make_server(
            port=0, canary_secret="wall-test", anonymous=limits.TIERS["operator"]
        )
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def request(self, method, path, ua=BROWSER, body=None, cookie=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"User-Agent": ua}
        if cookie:
            headers["Cookie"] = cookie
        if body is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        payload = resp.read()
        result = (resp.status, dict(resp.getheaders()), payload)
        conn.close()
        return result

    def test_the_gate_comes_before_the_wall(self):
        status, _, body = self.request("GET", "/wall")
        self.assertEqual(status, 200)
        self.assertLess(len(body), 2_000)
        self.assertIn(b"open the full register", body.lower())

    def test_the_summary_is_always_small(self):
        status, _, body = self.request("GET", "/wall?view=summary")
        self.assertEqual(status, 200)
        self.assertLess(len(body), 4_000)

    def test_posting_the_form_opens_the_door(self):
        status, headers, _ = self.request("POST", "/wall/enter", body="confirm=1")
        self.assertEqual(status, 303)
        self.assertEqual(headers.get("Location"), "/wall")
        self.assertIn("wall_pass=1", headers.get("Set-Cookie", ""))

    def test_with_the_pass_the_wall_is_served(self):
        status, _, body = self.request("GET", "/wall", cookie="wall_pass=1")
        self.assertEqual(status, 200)
        self.assertGreater(len(body), 500_000)

    def test_the_wall_is_tolled_for_declared_crawlers(self):
        """The boundary is a door, not a disguise: a crawler that announces itself pays."""
        status, _, _ = self.request("GET", "/wall", ua=CRAWLER)
        self.assertEqual(status, 402)

    def test_the_wall_carries_canaries(self):
        _, _, body = self.request("GET", "/wall", cookie="wall_pass=1")
        for slug in wall.CANARY_SLUGS:
            self.assertIn(f"/canary?from={slug}".encode(), body)


if __name__ == "__main__":
    unittest.main()
