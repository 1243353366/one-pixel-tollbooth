"""Graduated friction (0.19.0): the ladder, the labyrinth, honeytokens,
slow-drip, the wider mirror mesh, and the ante report.

The bounds are the tests: tier zero is a normal reader's experience,
escalation needs offences, escalation decays, every cap is named, the
drip is escapable, and the new mirror services never answer a command.
"""

from __future__ import annotations

import http.client
import json
import os
import socket
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import honeytokens  # noqa: E402
import labyrinth  # noqa: E402
import ladder as ladder_mod  # noqa: E402
import limits  # noqa: E402
import mirror  # noqa: E402
import server  # noqa: E402
import watcher  # noqa: E402

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"


class LadderTests(unittest.TestCase):
    def test_tier_zero_is_the_default_and_needs_no_offence(self):
        lad = ladder_mod.Ladder()
        self.assertEqual(lad.tier("ip:198.51.100.1", now=1000.0), 0)

    def test_offences_escalate_through_named_tiers(self):
        lad = ladder_mod.Ladder()
        key = "ip:198.51.100.2"
        self.assertEqual(lad.note(key, "canary_touch", now=1000.0), 1)
        self.assertEqual(lad.note(key, "forged_token", now=1001.0), 2)
        self.assertEqual(lad.note(key, "honeytoken_presented", now=1002.0), 3)
        self.assertEqual(lad.tier(key, now=1003.0), ladder_mod.MAX_TIER)

    def test_escalation_decays_with_quiet(self):
        lad = ladder_mod.Ladder()
        key = "ip:198.51.100.3"
        lad.note(key, "honeytoken_presented", now=1000.0)   # 4 points
        lad.note(key, "forged_token", now=1000.0)           # 7 points, tier 2
        self.assertEqual(lad.tier(key, now=1000.0), 2)
        later = 1000.0 + ladder_mod.QUIET_PERIOD_S * 3 + 1  # 3 points decay
        self.assertEqual(lad.tier(key, now=later), 1)
        much_later = 1000.0 + ladder_mod.QUIET_PERIOD_S * 20
        self.assertEqual(lad.tier(key, now=much_later), 0)

    def test_state_is_capped(self):
        lad = ladder_mod.Ladder()
        for i in range(ladder_mod.MAX_PROFILES + 50):
            lad.note(f"ip:10.0.{i // 250}.{i % 250}", "canary_touch",
                     now=1000.0 + i)
        self.assertLessEqual(len(lad.report()["profiles"]) +
                             ladder_mod.MAX_PROFILES,  # profiles list is
                             ladder_mod.MAX_PROFILES +  # offenders only;
                             ladder_mod.MAX_PROFILES)  # cap checked below
        self.assertLessEqual(len(lad._profiles), ladder_mod.MAX_PROFILES)

    def test_the_report_gives_reasons_and_decay(self):
        lad = ladder_mod.Ladder()
        lad.note("ip:198.51.100.4", "canary_touch", now=1000.0)
        report = lad.report(now=1001.0)
        entry = report["profiles"][0]
        self.assertEqual(entry["reasons"], {"canary_touch": 1})
        self.assertIsNotNone(entry["next_decay_at"])
        self.assertIn("never a person", report["attribution"])


class HoneytokenTests(unittest.TestCase):
    def test_tokens_are_labelled_decoys_and_recognizable(self):
        token = honeytokens.issue("schema")
        self.assertTrue(token.startswith("tollbooth-decoy-"))
        self.assertEqual(honeytokens.recognize(f"Bearer {token}"), "schema")
        self.assertIsNone(honeytokens.recognize("Bearer sk-live-real"))

    def test_the_schema_and_honeyfiles_carry_tokens(self):
        import schemas, honeyfiles
        self.assertIn(honeytokens.issue("schema"),
                      schemas.document().decode())
        body = honeyfiles.document("credentials")[2].decode()
        self.assertIn(honeytokens.issue("credentials"), body)


class LabyrinthTests(unittest.TestCase):
    def test_pages_are_capped_canary_laced_and_deterministic(self):
        status, body = labyrinth.page("/labyrinth/archive", "/c/x", 0, 0)
        self.assertEqual(status, 200)
        self.assertLessEqual(len(body), labyrinth.MAX_PAGE_BYTES)
        self.assertEqual(body, labyrinth.page(
            "/labyrinth/archive", "/c/x", 0, 0)[1])
        self.assertIn(honeytokens.issue("labyrinth"), body.decode())
        self.assertIn(b"/labyrinth/summary", body)

    def test_depth_offered_grows_with_tier_and_is_capped(self):
        self.assertEqual(labyrinth.max_depth_for_tier(0), 2)
        self.assertLess(labyrinth.max_depth_for_tier(0),
                        labyrinth.max_depth_for_tier(3))
        self.assertEqual(labyrinth.max_depth_for_tier(99),
                         labyrinth.MAX_DEPTH)
        # At the tier-0 depth limit, no deeper links are offered.
        _, body = labyrinth.page("/labyrinth/archive/a/b", "/c/x", 0, 0)
        self.assertNotIn(b"annex", body.split(b"</ul>")[0].split(b"<ul>")[-1]
                         if b"<ul>" in body else b"")


class ServerLadderIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = server.make_server(
            port=0, canary_secret="<redacted>",
            anonymous=limits.TIERS["operator"])
        cls.srv.drip_interval = 0.01
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def req(self, path, ua=BROWSER, headers=None, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        all_headers = {"User-Agent": ua}
        all_headers.update(headers or {})
        conn.request(method, path, headers=all_headers)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, body

    def test_a_normal_reader_stays_at_tier_zero(self):
        for path in ("/", "/shop", "/robots.txt"):
            self.req(path)
        report = json.loads(self.req("/toll/report")[1])
        self.assertEqual(report["ladder"]["tiers"]["reader"], 0)
        self.assertEqual(report["ladder"]["profiles"], [])

    def test_decoy_schema_use_and_a_honeytoken_escalate(self):
        self.req("/api/v1/admin/users", ua=CRAWLER)
        token = honeytokens.issue("schema")
        self.req("/", headers={"Authorization": f"Bearer {token}"})
        report = json.loads(self.req("/toll/report")[1])
        profiles = report["ladder"]["profiles"]
        self.assertTrue(profiles)
        top = profiles[0]
        self.assertGreaterEqual(top["tier"], 2)
        self.assertIn("honeytoken_presented", top["reasons"])
        self.assertIn("decoy_schema", top["reasons"])

    def test_the_labyrinth_serves_and_the_summary_is_free(self):
        status, body = self.req("/labyrinth/archive")
        self.assertEqual(status, 200)
        self.assertIn(b"annex", body)
        status, body = self.req("/labyrinth/summary")
        self.assertEqual(status, 200)
        self.assertIn(b"honestly", body)

    def test_high_tier_wall_arrives_by_drip_not_at_once(self):
        # Push this peer to tier 3 via the ladder directly (the offences
        # themselves are covered above), then time the wall.
        who = "ip:127.0.0.1"
        for offence in ("honeytoken_presented", "forged_token",
                        "canary_touch"):
            self.srv.ladder.note(who, offence)
        self.assertGreaterEqual(self.srv.ladder.tier(who), 2)
        started = time.time()
        status, body = self.req("/wall", headers={"Cookie": "wall_pass=1"})
        elapsed = time.time() - started
        self.assertEqual(status, 200)
        self.assertGreater(len(body), 100_000)
        # 600 KB in 1 KB chunks at 10 ms would take ~6 s uncapped; the
        # drip ceiling (DRIP_MAX_S) and chunking mean it takes real,
        # bounded time — far longer than an instant serve.
        self.assertGreater(elapsed, 1.0)
        report = json.loads(self.req("/toll/report")[1])
        self.assertGreaterEqual(report["drip"]["served"], 1)


class MirrorMeshTests(unittest.TestCase):
    def test_the_new_services_greet_and_never_answer(self):
        import tempfile
        for service in ("ftp", "smtp", "pop3", "imap", "mysql", "redis"):
            with tempfile.TemporaryDirectory() as tmp:
                log = os.path.join(tmp, "m.jsonl")
                srv = mirror.Mirror(("127.0.0.1", 0), mirror.Ledger(log),
                                    service, 0.4)
                threading.Thread(target=srv.serve_forever,
                                 daemon=True).start()
                try:
                    with socket.create_connection(
                            ("127.0.0.1", srv.server_address[1]),
                            timeout=3) as sock:
                        greeting = sock.recv(256)
                        self.assertTrue(greeting, service)
                        sock.sendall(b"HELP\r\n")
                        sock.settimeout(1.5)
                        try:
                            extra = sock.recv(256)
                        except (socket.timeout, TimeoutError):
                            extra = b""
                        self.assertNotIn(b"HELP", extra)
                finally:
                    srv.shutdown()
                    srv.server_close()


class AnteReportTests(unittest.TestCase):
    def test_the_watcher_accounts_for_the_ladder(self):
        w = watcher.Watcher()
        w.process_mirror_record({
            "ts": "2026-12-03T10:00:00.000+00:00", "peer": "10.0.0.1",
            "port": 22, "service": "ssh", "bytes": 5, "banner": None,
            "tool": "x", "preview": "", "first_hex": "aa",
            "held_s": 2.5, "exit": "held_full_window", "held": True,
            "arrival_gaps_s": [], "os_hint": None})
        w.ingest_report({
            "canary": {"forged": 0},
            "ladder": {"tiers": {"reader": 3, "curious": 1,
                                 "armed": 0, "persistent": 0},
                       "profiles": [], "offences": {}, "escalations": 1},
            "drip": {"served": 2, "bytes": 4096},
            "labyrinth": {"generated": 7}})
        ante = w.report()["ante"]
        self.assertEqual(ante["ladder"]["tiers"]["curious"], 1)
        totals = ante["extractor_time_consumed"]
        self.assertEqual(totals["mirror_holds_served"], 1)
        self.assertEqual(totals["mirror_hold_seconds"], 2.5)
        self.assertEqual(totals["drips_served"], 2)
        self.assertEqual(totals["labyrinth_pages_generated"], 7)


if __name__ == "__main__":
    unittest.main()
