"""Regression tests for the traps. Each one asserts a property, not a screenshot."""

from __future__ import annotations

import http.client
import pathlib
import re
import json
import os
import sys
import threading
import unittest
from html.parser import HTMLParser

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
# The path fix must come before every repo import. It used to sit below
# `import consistency`, so the suite only worked when the caller's working
# directory happened to be the repo root.
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import consistency  # noqa: E402
import server  # noqa: E402
import limits  # noqa: E402
import signals  # noqa: E402
from probe import RenderedText, TextOnly  # noqa: E402

SITE = os.path.join(ROOT, "site")
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"


def setUpModule() -> None:
    global HTTPD, PORT
    HTTPD = server.make_server(
    port=0, canary_secret="test-secret", anonymous=limits.TIERS["operator"]
)
    PORT = HTTPD.server_address[1]
    threading.Thread(target=HTTPD.serve_forever, daemon=True).start()


def tearDownModule() -> None:
    HTTPD.shutdown()
    HTTPD.server_close()


def get_raw(path: str, ua: str = BROWSER):
    """Return status, headers and body without following redirects."""
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
    conn.request("GET", path, headers={"User-Agent": ua})
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", "replace")
    headers = dict(resp.getheaders())
    conn.close()
    return resp.status, headers, body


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
        self.assertIn("openai", json.loads(body)["toll"])

    def test_report_declares_what_it_does_not_store(self):
        """A privacy claim in prose is not a claim. This asserts the field."""
        data = json.loads(get("/toll/report")[1])
        for absent in ("ip", "cookie", "fingerprint", "referer"):
            self.assertIn(absent, data["not_stored"])
        self.assertNotIn("ip", data["stored"])


class CanaryTests(unittest.TestCase):
    def test_redirect_is_a_single_hop(self):
        """A redirect loop would be retaliation. One hop is observation."""
        status, headers, _ = get_raw("/canary?from=index-honeypot")
        self.assertEqual(status, 302)
        location = headers["Location"]
        self.assertTrue(location.startswith("/c/"))
        landed, _, body = get_raw(location)
        self.assertEqual(landed, 200, "the canary target must not redirect again")
        self.assertIn("no person could see", body)

    def test_token_carries_its_provenance(self):
        _, headers, _ = get_raw("/canary?from=index-offcanvas")
        _, _, body = get_raw(headers["Location"])
        self.assertIn("index-offcanvas", body)

    def test_forged_token_is_refused(self):
        before = json.loads(get("/toll/report")[1])["canary"]["forged"]
        status, _, _ = get_raw("/c/index-honeypot.openai.1700000000.deadbeefdeadbeef")
        self.assertEqual(status, 404)
        after = json.loads(get("/toll/report")[1])["canary"]["forged"]
        self.assertEqual(after, before + 1)

    def test_error_page_is_also_a_canary_surface(self):
        """A client that follows links out of a 402 has told you more than a UA can."""
        _, body = get("/", CRAWLER)
        self.assertIn("/canary?from=toll-402", body)
        _, headers, _ = get_raw("/canary?from=toll-402", CRAWLER)
        get_raw(headers["Location"], CRAWLER)
        canary = json.loads(get("/toll/report")[1])["canary"]
        self.assertIn("toll-402", canary["by_slug"])

    def test_hit_is_logged_with_dwell(self):
        _, headers, _ = get_raw("/canary?from=index-honeypot", CRAWLER)
        get_raw(headers["Location"], CRAWLER)
        canary = json.loads(get("/toll/report")[1])["canary"]
        self.assertGreaterEqual(canary["hits"], 1)
        self.assertIn("openai", canary["by_family"])
        self.assertTrue(canary["traversal"])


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

    def test_robots_is_served_to_declared_crawlers(self):
        """Otherwise the compliance signal does not exist to be measured."""
        status, body = get("/robots.txt", CRAWLER)
        self.assertEqual(status, 200)
        self.assertIn("Disallow: /archive", body)

    def test_robots_disallows_the_trap(self):
        _, body = get("/robots.txt")
        self.assertIn("Disallow: /archive", body)


REAL_CHROME = {
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "sec-ch-ua": '"Chromium";v="126", "Google Chrome";v="126", "Not.A/Brand";v="24"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-language": "en-US,en;q=0.9",
    "accept-encoding": "gzip, deflate, br, zstd",
    "sec-fetch-site": "none",
    "sec-fetch-mode": "navigate",
    "sec-fetch-dest": "document",
}

SPOOFED_IPHONE = {
    "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
                  "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
                  "Mobile/15E148 Safari/604.1",
    "sec-ch-ua": '"Chromium";v="126", "Not.A/Brand";v="24"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"macOS"',
    "accept": "text/html",
}


class ConsistencyTests(unittest.TestCase):
    def test_a_real_browser_is_not_flagged(self):
        """A detector that flags honest clients is worse than no detector."""
        self.assertEqual(consistency.analyse(REAL_CHROME)["contradictions"], [])

    def test_a_lying_client_is_caught_by_its_own_headers(self):
        found = consistency.analyse(SPOOFED_IPHONE)["contradictions"]
        self.assertTrue(any("Sec-CH-UA-Mobile" in f for f in found), found)
        self.assertTrue(any("Platform" in f for f in found), found)
        self.assertTrue(any("Safari does not send Sec-CH-UA" in f for f in found), found)

    def test_an_honest_non_browser_is_not_flagged(self):
        """curl says it is curl. Consistency flags liars, not strangers."""
        self.assertEqual(
            consistency.analyse({"user-agent": "curl/8.5.0", "accept": "*/*"})
            ["contradictions"], []
        )

    def test_iphone_ua_is_not_read_as_macos(self):
        """Every iPhone UA contains 'like Mac OS X'. Order the map accordingly."""
        self.assertEqual(
            consistency.analyse({"user-agent": SPOOFED_IPHONE["user-agent"]})["claims"]
            ["platform"],
            "ios",
        )

    def test_declared_headless_is_named(self):
        found = consistency.analyse({
            "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) HeadlessChrome/126.0 Safari/537.36",
            "accept": "*/*",
        })["contradictions"]
        self.assertTrue(any("declares headlesschrome" in f for f in found), found)


class SignalTests(unittest.TestCase):
    """Its own server, so the profile cannot depend on what other tests fetched."""

    @classmethod
    def setUpClass(cls):
        cls.srv = server.make_server(port=0, canary_secret="signal-test", anonymous=limits.TIERS["operator"])
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def get(self, path: str, ua: str = BROWSER) -> tuple[int, str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        conn.close()
        return resp.status, body

    def test_signal_separates_a_renderer_from_a_parser(self):
        """The whole point: a bot is a client that behaves unlike the browser."""
        self.get("/", "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/126.0")
        self.get("/price.png", "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/126.0")
        self.get("/robots.txt", CRAWLER)
        clients = json.loads(self.get("/signal")[1])["clients"]
        self.assertTrue(clients["unclassified"]["fetches_images"])
        self.assertFalse(clients["openai"]["fetches_images"])

    def test_a_402_is_not_a_fetch(self):
        """A client that asked for an image and was refused did not receive it."""
        self.get("/price.png", CRAWLER)          # refused
        self.get("/robots.txt", CRAWLER)         # served, so the client is profiled
        profile = json.loads(self.get("/signal")[1])["clients"]["openai"]
        self.assertIn("/robots.txt", profile["paths"])   # the test is not vacuous
        self.assertNotIn("/price.png", profile["paths"])
        self.assertFalse(profile["fetches_images"])

    def test_signal_declares_what_it_never_touched(self):
        """The list of things not collected is a field, not a promise in prose."""
        report = json.loads(get("/signal")[1])
        for item in ("ip", "canvas", "webgl", "keyboard", "mouse",
                     "wifi", "processes", "ports"):
            self.assertIn(item, report["not_derived_from"])
        # A cookie is now set, so "cookie" must not be listed as untouched.
        self.assertNotIn("cookie", report["not_derived_from"])
        self.assertFalse(report["cookie_policy"]["identifies"])

    def test_signal_is_built_only_from_the_request(self):
        data = json.loads(get("/signal")[1])
        self.assertEqual(
            data["derived_from"],
            ["request line", "headers and their order",
             "path sequence", "timing between requests"],
        )

    def test_signal_reports_contradictions(self):
        self.get("/", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0.0.0 Safari/537.36")
        clients = json.loads(self.get("/signal")[1])["clients"]
        self.assertTrue(
            any("Accept-Language" in c for c in clients["unclassified"]["contradictions"])
        )

    def test_reports_are_closed_off_loopback(self):
        """Exposing your own visitor log should take a key, or a deliberate flag."""
        srv = server.make_server(
            port=0, allow_reports=False, anonymous=limits.TIERS["anonymous"]
        )
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            for path in ("/toll/report", "/signal"):
                conn = http.client.HTTPConnection(
                    "127.0.0.1", srv.server_address[1], timeout=5
                )
                conn.request("GET", path, headers={"User-Agent": BROWSER})
                resp = conn.getresponse()
                resp.read()
                conn.close()
                self.assertEqual(resp.status, 401, f"{path} was readable without a key")
        finally:
            srv.shutdown()
            srv.server_close()


class HoldTests(unittest.TestCase):
    """A fresh server per test: a traversal record is meaningless if shared."""

    def setUp(self):
        self.srv = server.make_server(port=0, canary_secret="hold-test", anonymous=limits.TIERS["operator"])
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def get(self, path: str, ua: str = BROWSER) -> tuple[int, str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        conn.close()
        return resp.status, body

    def test_the_hold_records_the_walk(self):
        """The hold measures the client's own traversal, not its device."""
        for step in range(6):
            self.get("/hold" if step == 0 else f"/hold/{step}")
        hold = json.loads(self.get("/signal")[1])["clients"]["unclassified"]["hold"]
        self.assertEqual(hold["steps"], [0, 1, 2, 3, 4, 5])
        self.assertTrue(hold["in_order"])
        self.assertTrue(hold["reached_end"])

    def test_skipping_ahead_is_visible(self):
        """A client that jumps to the end did not read the document."""
        self.get("/hold/5")
        hold = json.loads(self.get("/signal")[1])["clients"]["unclassified"]["hold"]
        self.assertFalse(hold["in_order"])
        self.assertTrue(hold["reached_end"])

    def test_the_hold_pays_out_at_the_end(self):
        status, body = self.get("/hold/5")
        self.assertEqual(status, 200)
        self.assertIn("4.50", body)


class InventoryTests(unittest.TestCase):
    """The inventory is a spec, so the claims in it are checked against the code."""

    def setUp(self):
        self.srv = server.make_server(port=0, canary_secret="inventory", anonymous=limits.TIERS["operator"])
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def profile(self) -> dict:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/", headers={
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                          "AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
            "Accept-Language": "en-US,en;q=0.9",
        })
        conn.getresponse().read()
        conn.close()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/signal")
        body = conn.getresponse().read().decode()
        conn.close()
        return json.loads(body)["clients"]["unclassified"]

    def test_every_implemented_signal_is_really_reported(self):
        """A signal marked implemented must have a field in /signal."""
        prof = self.profile()
        for sid, name, _g, _cls, done, key, _n in signals.SIGNALS:
            if done:
                self.assertIn(key, prof, f"{sid} ({name}) claims {key}, which /signal lacks")

    def test_no_javascript_signal_is_marked_implemented(self):
        """The guard against drift: nothing in the J column can creep in."""
        for sid, name, _g, cls, done, _k, _n in signals.SIGNALS:
            if done:
                self.assertEqual(cls, signals.R, f"{sid} ({name}) is class {cls}")

    def test_the_doc_counts_match_the_inventory(self):
        """Hand-counted numbers drift. These are the file's numbers."""
        counts = signals.counts()
        root = pathlib.Path(ROOT)
        self.assertIn(signals.doc_line(), (root / "docs/signal-map.md").read_text())
        self.assertIn(f"**{counts['R']} arrive in the request",
                      (root / "README.md").read_text())

    def test_the_check_count_in_the_docs_matches_the_code(self):
        stated = f"{len(consistency.CHECKS)} of those checks"
        root = pathlib.Path(ROOT)
        for path in ("README.md", "docs/signal-map.md"):
            self.assertIn(stated, (root / path).read_text(), f"{path} is stale")

    def test_every_signal_has_a_stable_id(self):
        ids = [s[0] for s in signals.SIGNALS]
        self.assertEqual(len(ids), len(set(ids)), "duplicate signal id")
        self.assertGreaterEqual(len(ids), 70)


class TrapPropertyTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(SITE, "index.html"), encoding="utf-8") as fh:
            self.html = fh.read()

    def test_the_hover_canary_is_off_the_viewport(self):
        """A hover is a background-image load, and it has to be unreachable."""
        page = pathlib.Path("site/index.html").read_text()
        self.assertIn('.offcanvas:hover { background-image: url("/canary?from=hover-admin"); }', page)
        self.assertIn("left: -9999px", page)
        self.assertIn('href="/canary?from=click-admin">Admin access', page)

    def test_no_page_sends_the_visitor_to_a_third_party(self):
        """An IP grabber would move the record off this server and out of reach."""
        pages = [pathlib.Path(p).read_text() for p in (
            "site/index.html", "site/traps/index.html", "site/traps/01-one-pixel.html")]
        pages += [server.wall.gate(), server.wall.summary()]
        for page in pages:
            self.assertNotIn("grabify", page.lower())
            external = re.findall(r"(?:href|src)=[\"'](https?://[^\"']+)", page)
            self.assertEqual(external, [], f"page calls out to {external}")

    def test_following_the_admin_decoy_is_recorded_locally(self):
        _, headers, _ = get_raw("/canary?from=click-admin", BROWSER)
        get_raw(headers["Location"], BROWSER)
        canary = json.loads(get("/toll/report")[1])["canary"]
        self.assertIn("click-admin", canary["by_slug"])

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
