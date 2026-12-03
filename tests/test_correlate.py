"""Correlation has to stay aggregate. These tests hold that line."""

from __future__ import annotations

import http.client
import json
import os
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import correlate  # noqa: E402
import limits  # noqa: E402
import server  # noqa: E402

BROWSER = "Mozilla/5.0 (Macintosh) AppleWebKit/537.36 Chrome/126.0"


class SignatureTests(unittest.TestCase):
    def test_a_tool_is_one_cluster_across_households(self):
        """Language cut to the primary tag groups software, not people."""
        a = {"User-Agent": "x", "Accept": "*/*", "Sec-CH-UA-Platform": '"Windows"',
             "Accept-Language": "en-GB,en;q=0.9"}
        b = dict(a, **{"Accept-Language": "en-US,en;q=0.9"})
        self.assertEqual(correlate.signature(a), correlate.signature(b))

    def test_a_different_header_order_is_a_different_cluster(self):
        a = {"User-Agent": "x", "Accept": "*/*"}
        b = {"Accept": "*/*", "User-Agent": "x"}
        self.assertNotEqual(correlate.signature(a), correlate.signature(b))

    def test_a_full_locale_is_not_used(self):
        """en-GB would start grouping a household, so it is cut to en."""
        sig = correlate.signature({"Accept-Language": "en-GB,en;q=0.9"})
        self.assertTrue(sig.endswith("|en"), sig)


class ClustererTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.c = correlate.Clusterer(window_s=60.0, clock=lambda: self.now)

    def test_counts_accumulate_on_one_signature(self):
        for _ in range(7):
            self.c.add("sig", "openai")
        rows = self.c.report()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["count"], 7)

    def test_the_window_drops_the_cluster(self):
        """Nothing survives the window, so nothing can be linked across visits."""
        self.c.add("sig", "openai")
        self.now += 61
        self.assertEqual(self.c.report(), [])

    def test_the_report_carries_no_per_client_field(self):
        self.c.add("sig", "openai")
        row = self.c.report()[0]
        self.assertEqual(
            set(row), {"signature", "count", "families", "age_s", "verdict"}
        )
        for forbidden in ("path", "ip", "cookie", "id", "first", "last"):
            self.assertNotIn(forbidden, row)

    def test_verdicts_scale(self):
        for _ in range(20):
            self.c.add("sig", "openai")
        self.assertIn("population", self.c.report()[0]["verdict"])
        small = correlate.Clusterer(clock=lambda: self.now)
        for _ in range(5):
            small.add("sig2", "openai")
        self.assertIn("cluster", small.report()[0]["verdict"])

    def test_it_declares_that_linkage_is_not_built(self):
        self.assertIn("not built", correlate.DECLARATION["linkage_across_visits"])
        self.assertIn("ip", correlate.DECLARATION["not_retained"])


class ReportTests(unittest.TestCase):
    def setUp(self):
        server.Tollbooth.log_message = lambda *a, **k: None
        self.srv = server.make_server(port=0, anonymous=limits.TIERS["operator"])
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def get(self, path, ua=BROWSER):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read().decode()
        conn.close()
        return resp.status, body

    def test_signal_reports_clusters_and_the_declaration(self):
        for _ in range(3):
            self.get("/traps/index.html")
        data = json.loads(self.get("/signal")[1])
        self.assertIn("clusters", data)
        self.assertTrue(data["clusters"], "no cluster formed")
        self.assertIn("linkage_across_visits", data["correlation"])
        self.assertNotIn("/traps/index.html", json.dumps(data["clusters"]))


if __name__ == "__main__":
    unittest.main()
