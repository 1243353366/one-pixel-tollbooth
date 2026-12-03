"""Golden-baseline regression tests.

These lock the behaviour the README publishes, with exact expected values
recorded once and checked forever. If a change is deliberate, the baseline
changes in the same commit and the changelog says why. If it is not
deliberate, this file is the alarm.
"""

from __future__ import annotations

import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import consistency  # noqa: E402
import server  # noqa: E402
import signals  # noqa: E402

SECRET = b"baseline-secret"


class GoldenBaselineTests(unittest.TestCase):
    def test_inventory_counts_are_the_published_counts(self):
        self.assertEqual(len(signals.SIGNALS), 76)
        self.assertEqual(signals.counts(), {"R": 23, "J": 49, "X": 4})
        self.assertEqual(signals.doc_line(), "**23 are R, 49 are J, 4 are X**")

    def test_consistency_check_roster_is_stable(self):
        self.assertEqual(
            [name for name, _ in consistency.CHECKS],
            [
                "mobile-claim", "architecture-claim", "platform-claim",
                "browser-version-claim", "firefox-client-hints",
                "safari-client-hints", "hints-without-browser",
                "language-present", "accepts-html", "sec-fetch-present",
                "accepts-brotli", "declares-automation",
            ],
        )

    def test_classification_table_is_stable(self):
        golden = {
            "GPTBot/1.0": "openai",
            "ClaudeBot/1.0 anthropic": "anthropic",
            "Googlebot/2.1": "google",
            "curl/8.5.0": "library",
            "python-requests/2.32": "library",
            "HeadlessChrome/126.0": "headless",
            "Mozilla/5.0 (X11; Linux x86_64) Chrome/126.0": None,
            "": None,
        }
        for ua, family in golden.items():
            self.assertEqual(server.classify(ua), family, ua)

    def test_clean_slug_golden(self):
        self.assertEqual(server.clean_slug("Index-Honeypot!!"), "index-honeypot")
        self.assertEqual(server.clean_slug(""), "unknown")
        self.assertEqual(server.clean_slug("a" * 100), "a" * 40)
        self.assertEqual(server.clean_slug("../../etc"), "etc")

    def test_token_shape_and_roundtrip_are_stable(self):
        token = server.issue_token("index-honeypot", "openai", SECRET, now=1700000000)
        slug, family, ts, sig = token.split(".")
        self.assertEqual((slug, family, ts), ("index-honeypot", "openai", "1700000000"))
        self.assertEqual(len(sig), 16)
        self.assertEqual(
            server.verify_token(token, SECRET),
            {"slug": "index-honeypot", "family": "openai", "issued": 1700000000},
        )
        self.assertIsNone(server.verify_token(token, b"other-secret"))

    def test_decoy_menu_is_deterministic_across_processes(self):
        """crc32, not hash(): the same path must deal the same menu after a
        restart, or the README's determinism claim is false again."""
        a = server.decoy_menu(seed=1234)
        b = server.decoy_menu(seed=1234)
        self.assertEqual(a, b)
        self.assertEqual(len(a), 400)
        self.assertNotEqual(a, server.decoy_menu(seed=4321))

    def test_spoofed_iphone_still_contradicts_itself_in_the_same_ways(self):
        found = consistency.analyse({
            "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
                          "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
                          "Mobile/15E148 Safari/604.1",
            "sec-ch-ua": '"Chromium";v="126", "Not.A/Brand";v="24"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"macOS"',
            "accept": "text/html",
            "accept-language": "en-US,en;q=0.9",
        })["contradictions"]
        self.assertEqual(len(found), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
