"""Cost in both directions: what the client pays, and what the operator must cap."""

from __future__ import annotations

import http.client
import json
import os
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import limits  # noqa: E402
import server  # noqa: E402

server.Tollbooth.log_message = lambda *a, **k: None

BROWSER = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0"


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class LimiterTests(unittest.TestCase):
    def test_the_request_budget_runs_out(self):
        clock = FakeClock()
        lim = limits.Limiter(clock=clock)
        tier = limits.TIERS["anonymous"]
        for i in range(tier.requests):
            self.assertTrue(lim.take("a", tier)[0], f"refused early at {i}")
        allowed, retry, left, _ = lim.take("a", tier)
        self.assertFalse(allowed)
        self.assertEqual(left, 0)
        self.assertGreater(retry, 0)

    def test_the_window_resets(self):
        clock = FakeClock()
        lim = limits.Limiter(clock=clock)
        tier = limits.TIERS["anonymous"]
        for _ in range(tier.requests):
            lim.take("a", tier)
        self.assertFalse(lim.take("a", tier)[0])
        clock.now += tier.window_s + 1
        self.assertTrue(lim.take("a", tier)[0])

    def test_the_byte_budget_is_what_protects_a_large_document(self):
        lim = limits.Limiter(clock=FakeClock())
        tier = limits.TIERS["anonymous"]
        wall = 547_242
        served = 0
        while lim.take("a", tier, wall)[0]:
            served += 1
            self.assertLess(served, 100, "byte budget never tripped")
        self.assertEqual(served, tier.nbytes // wall)

    def test_clients_do_not_share_a_budget(self):
        lim = limits.Limiter(clock=FakeClock())
        tier = limits.TIERS["anonymous"]
        for _ in range(tier.requests):
            lim.take("a", tier)
        self.assertFalse(lim.take("a", tier)[0])
        self.assertTrue(lim.take("b", tier)[0])


class KeyringTests(unittest.TestCase):
    def test_a_minted_key_carries_its_tier(self):
        ring = limits.Keyring(operator_key="op")
        paid = ring.mint("paid")
        self.assertEqual(ring.lookup(paid).name, "paid")
        self.assertEqual(ring.lookup("op").name, "operator")

    def test_unknown_and_revoked_keys_are_nobody(self):
        ring = limits.Keyring()
        self.assertIsNone(ring.lookup("nope"))
        self.assertIsNone(ring.lookup(None))
        key = ring.mint("paid")
        self.assertTrue(ring.revoke(key))
        self.assertIsNone(ring.lookup(key))


class LiveTests(unittest.TestCase):
    def start(self, **kwargs):
        srv = server.make_server(port=0, canary_secret="limits", **kwargs)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv

    def call(self, srv, path, key=None, cookie=None, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=15)
        headers = {"User-Agent": BROWSER}
        if key:
            headers["X-Api-Key"] = key
        if cookie:
            headers["Cookie"] = cookie
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        out = (resp.status, dict(resp.getheaders()), body)
        conn.close()
        return out

    def test_an_anonymous_client_is_eventually_refused(self):
        srv = self.start()
        tier = srv.anonymous
        for _ in range(tier.requests):
            status, _, _ = self.call(srv, "/robots.txt")
            self.assertEqual(status, 200)
        status, headers, _ = self.call(srv, "/robots.txt")
        self.assertEqual(status, 429)
        self.assertIn("Retry-After", headers)
        self.assertEqual(headers["X-RateLimit-Remaining"], "0")

    def test_a_key_buys_a_bigger_budget(self):
        srv = self.start()
        key = srv.keyring.mint("paid")
        for _ in range(srv.anonymous.requests + 5):
            status, _, _ = self.call(srv, "/robots.txt", key=key)
            self.assertEqual(status, 200, "a paid key was refused at the anonymous limit")

    def test_the_wall_quota_protects_the_operator(self):
        srv = self.start()
        fetches = 0
        while True:
            status, _, body = self.call(srv, "/wall", cookie="wall_pass=1")
            if status == 429:
                break
            fetches += 1
            self.assertLess(fetches, 50, "the wall was served without a byte limit")
            self.assertGreater(len(body), 500_000, "the wall was not the wall")
        # 2 MB budget / 547 KB document: three fits, the fourth does not.
        self.assertEqual(fetches, limits.TIERS["anonymous"].nbytes // 547_242)
        # The boundary still works for a person who only wants the summary.
        status, _, _ = self.call(srv, "/wall?view=summary", key=srv.keyring.mint("operator"))
        self.assertEqual(status, 200)

    def test_reports_need_a_key_off_loopback(self):
        srv = self.start(allow_reports=False)
        status, _, _ = self.call(srv, "/signal")
        self.assertEqual(status, 401)
        status, _, body = self.call(srv, "/signal", key=srv.keyring.mint("operator"))
        self.assertEqual(status, 200)
        self.assertIn("clients", json.loads(body))


if __name__ == "__main__":
    unittest.main()
