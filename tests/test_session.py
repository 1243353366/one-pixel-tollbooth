"""Session sentinels: signal that accrues while a client stays (0.12.0).

Everything asserted here was *sent* by the client in its own requests:
the order of its paths, the canary tokens it echoed across pages, and
what it did after the tarpit held it. Nothing is taken from a device,
no identifier is planted, and every collection is capped.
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
import session  # noqa: E402

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"


class SessionLogUnitTests(unittest.TestCase):
    def test_sequence_is_ordered_and_capped(self):
        log = session.SessionLog()
        for i in range(session.MAX_SEQUENCE + 10):
            log.observe("openai", f"/p{i}", float(i))
        summary = log.summary("openai")
        self.assertEqual(len(summary["path_sequence"]), session.MAX_SEQUENCE)
        self.assertEqual(summary["path_sequence"][-1],
                         f"/p{session.MAX_SEQUENCE + 9}")
        self.assertEqual(summary["span_s"], float(session.MAX_SEQUENCE + 9))

    def test_post_hold_retry_is_classified(self):
        log = session.SessionLog()
        log.observe("openai", "/a", 100.0)
        log.note_hold("openai", "/a", 100.5, 0.5)
        self.assertTrue(log.summary("openai")["awaiting_return"])
        log.observe("openai", "/a", 103.0)
        summary = log.summary("openai")
        self.assertFalse(summary["awaiting_return"])
        self.assertEqual(summary["post_hold"][0]["behaviour"], "retried_same_path")
        self.assertEqual(summary["post_hold"][0]["gap_s"], 2.5)

    def test_post_hold_move_on_is_classified(self):
        log = session.SessionLog()
        log.note_hold("openai", "/a", 10.0, 1.0)
        log.observe("openai", "/elsewhere", 11.0)
        self.assertEqual(log.summary("openai")["post_hold"][0]["behaviour"],
                         "moved_on")

    def test_a_clean_drop_stays_awaiting_return(self):
        """No next request: the exit is visible as an unsettled hold."""
        log = session.SessionLog()
        log.note_hold("openai", "/a", 10.0, 1.0)
        summary = log.summary("openai")
        self.assertTrue(summary["awaiting_return"])
        self.assertEqual(summary["post_hold"], [])
        self.assertEqual(len(summary["tarpit_holds"]), 1)

    def test_note_exit_settles_a_hold_without_a_next_request(self):
        log = session.SessionLog()
        log.note_hold("openai", "/a", 10.0, 1.0)
        log.note_exit("openai", "dropped_clean", 10.4)
        summary = log.summary("openai")
        self.assertFalse(summary["awaiting_return"])
        self.assertEqual(summary["post_hold"][0]["behaviour"], "dropped_clean")
        self.assertIsNone(summary["post_hold"][0]["next_path"])

    def test_note_exit_without_a_pending_hold_records_nothing(self):
        log = session.SessionLog()
        log.note_exit("openai", "dropped_rst", 10.0)
        self.assertEqual(log.summary("openai")["post_hold"], [])

    def test_tokens_and_clients_are_capped(self):
        log = session.SessionLog()
        for i in range(session.MAX_TOKENS + 5):
            log.note_token("openai", f"slug-{i}")
        self.assertEqual(len(log.summary("openai")["canary_tokens"]),
                         session.MAX_TOKENS)
        for i in range(session.MAX_CLIENTS + 5):
            log.observe(f"family-{i}", "/", 0.0)
        self.assertLessEqual(len(log._clients), session.MAX_CLIENTS)

    def test_unknown_family_summary_is_empty_not_an_error(self):
        self.assertEqual(session.SessionLog().summary("nobody")["requests_seen"], 0)


class SessionServerTests(unittest.TestCase):
    def setUp(self):
        self.srv = server.make_server(
            port=0, tarpit=0.3, canary_secret="<redacted>",
            anonymous=limits.TIERS["operator"],
        )
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, path, ua=CRAWLER, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        headers = dict(resp.getheaders())
        conn.close()
        return resp.status, headers, body

    def profile(self, family="openai"):
        return json.loads(self.req("/signal", BROWSER)[2])["clients"][family]

    def test_signal_reports_the_path_sequence_in_order(self):
        self.req("/robots.txt", CRAWLER)
        self.req("/", CRAWLER)
        seq = self.profile()["session"]["path_sequence"]
        self.assertEqual(seq[:2], ["/robots.txt", "/"])

    def test_canary_tokens_accrue_to_the_session(self):
        _, headers, _ = self.req("/canary?from=session-test", CRAWLER)
        self.req(headers["Location"], CRAWLER)
        self.assertIn("session-test",
                      self.profile()["session"]["canary_tokens"])

    def test_tarpit_exit_behaviour_accrues(self):
        # Arm via the canary, get held on the next toll, then retry it.
        _, headers, _ = self.req("/canary?from=session-test", CRAWLER)
        self.req(headers["Location"], CRAWLER)
        self.req("/", CRAWLER)            # held here (armed, tarpit on)
        mid = self.profile()["session"]
        self.assertEqual(len(mid["tarpit_holds"]), 1)
        self.assertTrue(mid["awaiting_return"])
        self.req("/", CRAWLER)            # the retry settles the exit
        after = self.profile()["session"]
        self.assertEqual(after["post_hold"][0]["behaviour"], "retried_same_path")
        # The retry was itself held (the client is still armed), so a new
        # hold is now awaiting its own exit. Holds chain; exits settle
        # one request later, never in the request that was held.
        self.assertEqual(len(after["tarpit_holds"]), 2)
        self.assertTrue(after["awaiting_return"])

    def test_head_accrues_nothing(self):
        self.req("/", CRAWLER, method="HEAD")
        clients = json.loads(self.req("/signal", BROWSER)[2])["clients"]
        self.assertEqual(
            clients.get("openai", {}).get("session", {}).get("requests_seen", 0), 0)


if __name__ == "__main__":
    unittest.main()
