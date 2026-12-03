"""Oracle tests: properties that must hold for inputs nobody hand-picked.

Where the golden tests pin exact values for known inputs, these use seeded
random inputs and an independent oracle — a property stated from the design,
not from the code — and check the code against it. A mutation oracle is
included for the canary token: every single-character corruption of a valid
token must be rejected, with no exceptions list.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import random
import string
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import server  # noqa: E402

SECRET = b"oracle-secret"
rng = random.Random(20261203)


def independent_token(slug: str, family: str, ts: int) -> str:
    """The token format, re-derived from docs (trap 10) — not from server.py."""
    body = f"{slug}.{family}.{ts}"
    sig = hmac.new(SECRET, body.encode(), hashlib.sha256).hexdigest()[:16]
    return f"{body}.{sig}"


class TokenOracleTests(unittest.TestCase):
    def test_server_tokens_match_the_independent_oracle(self):
        for _ in range(50):
            slug = "".join(rng.choices(string.ascii_lowercase + "-", k=rng.randint(1, 20)))
            family = rng.choice(["openai", "google", "human", "anthropic"])
            ts = rng.randint(1_600_000_000, 1_900_000_000)
            self.assertEqual(
                server.issue_token(slug, family, SECRET, now=ts),
                independent_token(slug, family, ts),
            )

    def test_every_single_character_mutation_is_rejected(self):
        token = server.issue_token("index-honeypot", "openai", SECRET, now=1700000000)
        checked = 0
        for i, ch in enumerate(token):
            for replacement in "abz09.":
                if replacement == ch:
                    continue
                mutated = token[:i] + replacement + token[i + 1:]
                self.assertIsNone(
                    server.verify_token(mutated, SECRET),
                    f"mutation at {i} accepted: {mutated}",
                )
                checked += 1
        self.assertGreater(checked, 100, "the mutation sweep must not be vacuous")

    def test_garbage_is_never_a_token(self):
        for _ in range(200):
            junk = "".join(rng.choices(string.printable, k=rng.randint(0, 60))).strip()
            self.assertIsNone(server.verify_token(junk, SECRET))


class DecoyOracleTests(unittest.TestCase):
    def test_decoy_properties_hold_for_random_paths(self):
        """Oracle, from the design: 400 rows, menu vocabulary only, prices in
        range and parseable — and never the one true price."""
        for _ in range(100):
            path = "/" + "".join(rng.choices(string.ascii_lowercase, k=12))
            rows = server.decoy_menu(seed=__import__("zlib").crc32(path.encode()))
            self.assertEqual(len(rows), 400)
            for name, price in rows:
                adjective, _, noun = name.partition(" ")
                self.assertIn(adjective.lower(), server.ADJECTIVES)
                self.assertIn(noun.lower(), server.NOUNS)
                pounds, _, pence = price.partition(".")
                self.assertTrue(1 <= int(pounds) <= 90)
                self.assertEqual(len(pence), 2)
                self.assertNotEqual(price, server.TRUE_PRICE)


class SlugOracleTests(unittest.TestCase):
    def test_clean_slug_output_is_always_url_safe_and_bounded(self):
        alphabet = string.printable + "é£\x00"
        for _ in range(500):
            raw = "".join(rng.choices(alphabet, k=rng.randint(0, 80)))
            out = server.clean_slug(raw)
            self.assertLessEqual(len(out), 40)
            self.assertTrue(all(c in string.ascii_lowercase + string.digits + "-" for c in out))
            self.assertTrue(out, "a slug is never empty")


if __name__ == "__main__":
    unittest.main(verbosity=2)
