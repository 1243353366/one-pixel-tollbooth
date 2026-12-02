"""Regression tests for the traps. Each one asserts a property, not a screenshot."""

from __future__ import annotations

import http.client
import json
import os
import sys
import threading
import unittest
from html.parser import HTMLParser
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import server  # noqa: E402
from probe import RenderedText, TextOnly  # noqa: E402

SITE = os.path.join(ROOT, "site")
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"


def setUpModule() -> None:
    global HTTPD, PORT
    HTTPD = ThreadingHTTPServer(("127.0.0.1", 0), server.Tollbooth)
    HTTPD.tarpit = 0.0
    HTTPD.tally = {}
    HTTPD.lock = threading.Lock()
    PORT = HTTPD.server_address[1]
    threading.Thread(target=HTTPD.serve_forever, daemon=True).start()


def tearDownModule() -> None:
    HTTPD.shutdown()
    HTTPD.server_close()


def get(path: str, ua: str = BROWSER) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
    conn.request("GET", path, headers={"User-Agent": ua})
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, body


class TollboothTests(unittest.TestCase):
    def test_declared_crawler_is_charged(self):
        status, body = get("/", CRAWLER)
        self.assertEqual(status, 402)
        self.assertIn("402 Payment Required", body)

    def test_toll_body_never_contains_the_real_price(self):
        _, body = get("/", CRAWLER)
        self.assertNotIn("\u00a34.50", body)
        self.assertGreater(body.count("<li>"), 100)

    def test_browser_agent_is_served(self):
        status, body = get("/", BROWSER)
        self.assertEqual(status, 200)
        self.assertIn("Harbour Lane Coffee", body)

    def test_ua_sniffing_is_the_only_gate(self):
        """The bypass is one header. This test documents it, so nobody believes otherwise."""
        self.assertEqual(get("/", "curl/8.5.0")[0], 402)
        self.assertEqual(get("/", "Mozilla/5.0")[0], 200)

    def test_archive_never_404s(self):
        for page in ("1", "5000", "999999", "not-a-number"):
            status, _ = get(f"/archive?page={page}")
            self.assertEqual(status, 200, f"page {page}")

    def test_archive_pages_are_distinct(self):
        a, b = get("/archive?page=7")[1], get("/archive?page=8")[1]
        self.assertNotEqual(a, b)

    def test_toll_report_counts_families(self):
        get("/", CRAWLER)
        status, body = get("/toll/report")
        self.assertEqual(status, 200)
        self.assertIn("openai", json.loads(body))


class StaticHandlerTests(unittest.TestCase):
    def test_traversal_is_refused(self):
        """A demo about safety must not read ../../etc/passwd itself."""
        for path in ("/../server.py", "/../../etc/passwd", "/traps/../../server.py"):
            status, body = get(path)
            self.assertEqual(status, 404, f"{path} answered {status}, not a refusal")
            self.assertNotIn("import", body)

    def test_real_file_is_served(self):
        status, body = get("/traps/01-one-pixel.html")
        self.assertEqual(status, 200)
        self.assertIn("one pixel font", body)

    def test_robots_disallows_the_trap(self):
        _, body = get("/robots.txt")
        self.assertIn("Disallow: /archive", body)


class TrapPropertyTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(SITE, "index.html"), encoding="utf-8") as fh:
            self.html = fh.read()

    def test_price_has_no_text_node(self):
        """The working trap: the real price exists only as pixels."""
        plain = TextOnly()
        plain.feed(self.html)
        rendered = RenderedText()
        rendered.feed(self.html)
        self.assertNotIn("4.50", plain.text())
        self.assertNotIn("4.50", rendered.text())

    def test_honeypot_reaches_dom_readers_only(self):
        plain, rendered = TextOnly(), RenderedText()
        plain.feed(self.html)
        rendered.feed(self.html)
        self.assertIn("0.01", plain.text())
        self.assertNotIn("0.01", rendered.text())

    def test_decoy_survives_css_stripping(self):
        """The off-canvas decoy is text, so a tag stripper keeps it."""
        plain = TextOnly()
        plain.feed(self.html)
        self.assertIn("99.00", plain.text())


if __name__ == "__main__":
    unittest.main(verbosity=2)
