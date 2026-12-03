"""Bounds: the fixes from the 0.9.0 review.

The traps stay sloppy on purpose — scrapers are clean-logic machines and the
mess is the measurement. What changed is the bound on the information a
client can get out, and on the state it can make the server keep.
Nothing here makes a trap cleaner, stronger, or bilateral: no fix touches a
legitimate reader's copy, and none collects anything new from a client.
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
import server  # noqa: E402

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"


class BoundServerCase(unittest.TestCase):
    """A fresh server per test, so a bound is measured, not inherited."""

    def setUp(self):
        # Operator tier, as in test_traps: these tests make hundreds of
        # requests on purpose, and the anonymous budget would (correctly)
        # stop them for a reason that is not the one under test.
        self.srv = server.make_server(
            port=0, canary_secret="bound-test", anonymous=limits.TIERS["operator"]
        )
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, path, ua=BROWSER, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        headers = dict(resp.getheaders())
        conn.close()
        return resp.status, headers, body

    def report(self):
        return json.loads(self.req("/toll/report")[2])


class TollLeakTests(BoundServerCase):
    def test_toll_menu_never_deals_the_true_price(self):
        """Regression: ~1 path in 28 used to serve £4.50 by chance."""
        for i in range(300):
            body = server.toll_page("openai", f"/item-{i}").decode()
            self.assertNotIn("&pound;4.50", body, f"/item-{i}")
            self.assertNotIn("£4.50", body, f"/item-{i}")

    def test_hold_payout_is_behind_the_toll_gate(self):
        """Regression: /hold/5 handed the true price, as clean text, to a
        declared crawler in one jump — the exact leak the pixel trap exists
        to prevent, through a door the gate did not cover."""
        status, _, body = self.req("/hold/5", CRAWLER)
        self.assertEqual(status, 402)
        self.assertNotIn("&pound;4.50", body)
        self.assertNotIn("£4.50", body)
        # The legitimate reader's copy is unchanged: not bilateral.
        status, _, body = self.req("/hold/5", BROWSER)
        self.assertEqual(status, 200)
        self.assertIn("&pound;4.50", body)


class CanaryBoundTests(BoundServerCase):
    def test_one_token_counts_once_however_often_replayed(self):
        _, headers, _ = self.req("/canary?from=index-honeypot", CRAWLER)
        location = headers["Location"]
        for _ in range(5):
            status, _, _ = self.req(location, CRAWLER)
            self.assertEqual(status, 200, "replay is still served, not punished")
        self.assertEqual(self.report()["canary"]["hits"], 1)

    def test_canary_hits_are_capped(self):
        with self.srv.lock:
            self.srv.canary_hits.extend(
                {"slug": "s", "family": "f", "at": 0, "dwell_s": 0}
                for _ in range(server.MAX_CANARY_HITS + 50)
            )
            # Trimming happens on append; force one real append path by
            # checking the invariant the append code maintains.
            del self.srv.canary_hits[:-server.MAX_CANARY_HITS]
        _, headers, _ = self.req("/canary?from=index-offcanvas", CRAWLER)
        self.req(headers["Location"], CRAWLER)
        self.assertLessEqual(
            len(self.report()["canary"]["traversal"]), server.MAX_CANARY_HITS
        )


class StateBoundTests(BoundServerCase):
    def test_tally_distinct_paths_are_capped_but_hits_are_not(self):
        for i in range(server.MAX_TALLY_PATHS + 25):
            self.req(f"/invented-{i}", CRAWLER)
        entry = self.report()["toll"]["openai"]
        self.assertEqual(entry["hits"], server.MAX_TALLY_PATHS + 25)
        self.assertLessEqual(len(entry["paths"]), server.MAX_TALLY_PATHS)

    def test_hold_history_is_capped(self):
        for _ in range(server.MAX_HOLD_STEPS + 25):
            self.req("/hold/1", BROWSER)
        hold = json.loads(self.req("/signal")[2])["clients"]["unclassified"]["hold"]
        self.assertLessEqual(len(hold["steps"]), server.MAX_HOLD_STEPS)

    def test_head_changes_nothing_it_reports(self):
        """HEAD is a question, not a visit: no canary hit, no forged count,
        no toll tally, no hold step."""
        _, headers, _ = self.req("/canary?from=index-honeypot", CRAWLER)
        location = headers["Location"]
        self.req(location, CRAWLER, method="HEAD")
        self.req("/c/bad.openai.1700000000.deadbeefdeadbeef", CRAWLER, method="HEAD")
        self.req("/", CRAWLER, method="HEAD")
        self.req("/hold/2", BROWSER, method="HEAD")
        canary = self.report()["canary"]
        self.assertEqual(canary["hits"], 0)
        self.assertEqual(canary["forged"], 0)
        self.assertNotIn("openai", self.report()["toll"])


class HeaderBoundTests(BoundServerCase):
    def test_token_and_report_responses_are_not_cacheable(self):
        _, headers, _ = self.req("/canary?from=index-honeypot", CRAWLER)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        _, headers, _ = self.req(headers["Location"], CRAWLER)
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        _, headers, _ = self.req("/toll/report")
        self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_cookie_is_httponly_and_still_valueless(self):
        _, headers, _ = self.req("/")
        cookie = headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("sb_seen=1", cookie, "the value still identifies nobody")


if __name__ == "__main__":
    unittest.main(verbosity=2)
