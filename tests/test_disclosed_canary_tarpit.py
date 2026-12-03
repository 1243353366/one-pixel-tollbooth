"""Disclosed canary + bounded tarpit: the 0.11.0 pass.

The user asked, on 2026-12-03, for a hidden Grabify link that would leak a
visitor's mouse, OS, AI tool, command and open ports, with the log sent to
his Gmail. That is out, twice over: the data is not in a click (a click
sends IP, user-agent, referrer, time — nothing else), and a hidden lure
labelled "admin access" is deceptive tracking, README disclosure or not.

What was agreed instead, and what this file tests:

* a disclosed canary redirect page, labelled before the click, staying
  on this server — no third-party logger, no Grabify, no Gmail;
* a tarpit that only fires for a client that already fired a canary,
  capped at 5s per hold, 4 holds at once, 64 armed clients;
* your-side LAN inventory as a doc, not a visitor scan.
"""

from __future__ import annotations

import http.client
import json
import os
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import limits  # noqa: E402
import server  # noqa: E402

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"


class DisclosedTarpitCase(unittest.TestCase):
    """A fresh server per test, tarpit on, so a hold is measured, not inherited."""

    def setUp(self):
        self.srv = server.make_server(
            port=0, tarpit=0.5, canary_secret="<redacted>",
            anonymous=limits.TIERS["operator"],
        )
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, path, ua=BROWSER, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        headers = dict(resp.getheaders())
        conn.close()
        return resp.status, headers, body

    def timed(self, path, ua=CRAWLER):
        start = time.monotonic()
        status, _, body = self.req(path, ua)
        return time.monotonic() - start, status, body

    def arm(self):
        """Fire a canary as the crawler, landing on its token."""
        _, headers, _ = self.req("/canary?from=index-honeypot", CRAWLER)
        status, _, _ = self.req(headers["Location"], CRAWLER)
        self.assertEqual(status, 200)


class DisclosedCanaryTests(DisclosedTarpitCase):
    def test_disclosed_page_labels_the_canary_before_the_click(self):
        status, _, body = self.req("/canary/disclosed?from=index-honeypot")
        self.assertEqual(status, 200)
        self.assertIn("Canary redirect", body)
        self.assertIn("logs only", body)
        self.assertIn("/canary?from=index-honeypot", body)
        self.assertIn("this click will be logged", body)

    def test_disclosed_page_names_what_is_not_logged(self):
        _, _, body = self.req("/canary/disclosed")
        for absent in ("mouse", "ports", "commands", "fingerprint"):
            self.assertIn(absent, body)
        self.assertIn("third party", body)

    def test_disclosed_page_sends_nothing_to_a_third_party(self):
        _, _, body = self.req("/canary/disclosed")
        low = body.lower()
        self.assertNotIn("grabify", low)
        self.assertNotIn("gmail", low)
        self.assertNotIn("http://", low)
        self.assertNotIn("https://", low)

    def test_disclosed_link_fires_a_real_canary(self):
        _, _, body = self.req("/canary/disclosed?from=index-honeypot")
        self.assertIn("/canary?from=index-honeypot", body)
        _, headers, _ = self.req("/canary?from=index-honeypot", CRAWLER)
        self.req(headers["Location"], CRAWLER)
        canary = json.loads(self.req("/toll/report")[2])["canary"]
        self.assertIn("index-honeypot", canary["by_slug"])

    def test_canary_landing_discloses_what_it_stores(self):
        _, headers, _ = self.req("/canary?from=index-honeypot", CRAWLER)
        _, _, body = self.req(headers["Location"], CRAWLER)
        self.assertIn("Not logged", body)
        self.assertIn("IP", body)

    def test_shop_footer_discloses_the_logging(self):
        _, _, body = self.req("/", BROWSER)
        self.assertIn("/canary/disclosed", body)
        self.assertIn("Logging, disclosed", body)


class BoundedTarpitTests(DisclosedTarpitCase):
    def test_unarmed_crawler_is_charged_not_held(self):
        """The 0.8.0 gap: every declared crawler was held, one thread each."""
        elapsed, status, _ = self.timed("/", CRAWLER)
        self.assertEqual(status, 402)
        self.assertLess(elapsed, 0.2, f"unarmed crawler was held {elapsed:.2f}s")

    def test_armed_crawler_is_held(self):
        self.arm()
        elapsed, status, _ = self.timed("/", CRAWLER)
        self.assertEqual(status, 402)
        self.assertGreaterEqual(elapsed, 0.4, f"armed crawler held only {elapsed:.2f}s")

    def test_hold_is_capped_whatever_tarpit_was_given(self):
        self.arm()
        old = server.MAX_TARPIT_DELAY_S
        server.MAX_TARPIT_DELAY_S = 0.1
        try:
            elapsed, status, _ = self.timed("/", CRAWLER)
        finally:
            server.MAX_TARPIT_DELAY_S = old
        self.assertEqual(status, 402)
        self.assertLess(elapsed, 0.4, f"hold ran past its cap: {elapsed:.2f}s")

    def test_full_tarpit_charges_instead_of_queueing(self):
        self.arm()
        for _ in range(server.MAX_TARPIT_SESSIONS):
            self.assertTrue(self.srv.tarpit_slots.acquire(blocking=False))
        try:
            elapsed, status, _ = self.timed("/", CRAWLER)
        finally:
            for _ in range(server.MAX_TARPIT_SESSIONS):
                self.srv.tarpit_slots.release()
        self.assertEqual(status, 402)
        self.assertLess(elapsed, 0.2, f"queued behind a full tarpit {elapsed:.2f}s")

    def test_armed_clients_are_capped(self):
        with self.srv.lock:
            for i in range(server.MAX_TARPIT_CLIENTS + 10):
                self.srv.tarpit_armed[f"ip:10.0.0.{i}"] = 0.0
            self.assertLessEqual(len(self.srv.tarpit_armed), server.MAX_TARPIT_CLIENTS + 10)
        self.arm()
        with self.srv.lock:
            self.assertLessEqual(len(self.srv.tarpit_armed), server.MAX_TARPIT_CLIENTS)

    def test_head_does_not_arm_the_tarpit(self):
        """A question is not a visit: a HEAD on a canary landing must not arm."""
        _, headers, _ = self.req("/canary?from=index-honeypot", CRAWLER)
        self.req(headers["Location"], CRAWLER, method="HEAD")
        elapsed, status, _ = self.timed("/", CRAWLER)
        self.assertEqual(status, 402)
        self.assertLess(elapsed, 0.2, f"HEAD armed the tarpit ({elapsed:.2f}s)")


if __name__ == "__main__":
    unittest.main()
