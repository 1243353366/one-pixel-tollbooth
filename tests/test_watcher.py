"""The watcher: our own logs, analysed, pointed at both sides (0.14.0).

No new collection anywhere in this file's subject: the watcher reads
logs the repo already keeps, verifies the mirror's chain before
trusting it, and reports leads — about tooling, and about us.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import mirror  # noqa: E402
import session  # noqa: E402
import watcher  # noqa: E402


def rec(peer="10.0.0.1", tool="masscan", banner="SSH-2.0-libssh2",
        ts="2026-12-03T10:00:00.000+00:00", port=22, bytes_=24,
        exit_kind="held_full_window", first_hex="5353482d"):
    return {"ts": ts, "peer": peer, "port": port, "service": "ssh",
            "bytes": bytes_, "banner": banner, "tool": tool,
            "preview": "", "first_hex": first_hex, "held_s": 2.0,
            "exit": exit_kind, "held": True, "arrival_gaps_s": [],
            "os_hint": {"hint": "Linux", "basis": "self-declared banner"}}


class JitterTests(unittest.TestCase):
    def test_metronomic_gaps_have_near_zero_jitter(self):
        profile = session.jitter_profile([1.0, 1.0, 1.0, 1.0, 1.0])
        self.assertEqual(profile["pacing"], "metronomic")
        self.assertEqual(profile["jitter_s"], 0.0)

    def test_irregular_gaps_are_irregular(self):
        profile = session.jitter_profile([0.2, 1.7, 0.4, 2.3, 0.9, 1.2])
        self.assertEqual(profile["pacing"], "irregular")
        self.assertGreater(profile["jitter_s"], 0.5)

    def test_a_profile_change_mid_session_is_flagged(self):
        gaps = [0.1] * 5 + [2.0] * 5
        self.assertTrue(session.jitter_profile(gaps)["changed_mid_session"])

    def test_too_few_gaps_is_insufficient_data(self):
        self.assertEqual(session.jitter_profile([1.0])["pacing"],
                         "insufficient_data")

    def test_session_summary_carries_the_jitter_profile(self):
        log = session.SessionLog()
        for i in range(5):
            log.observe("openai", f"/p{i}", float(i))
        jitter = log.summary("openai")["jitter"]
        self.assertEqual(jitter["gaps_seen"], 4)
        self.assertEqual(jitter["pacing"], "metronomic")


class ClusterTests(unittest.TestCase):
    def test_a_returning_identical_profile_is_recurring(self):
        w = watcher.Watcher()
        for i in range(4):
            w.process_mirror_record(rec(ts=f"2026-12-03T1{i}:00:00.000+00:00"))
        report = w.report()
        self.assertEqual(len(report["recurring_automation"]), 1)
        cluster = report["recurring_automation"][0]
        self.assertEqual(cluster["count"], 4)
        self.assertIn("not a person", report["attribution"])

    def test_a_regular_cadence_is_on_schedule(self):
        w = watcher.Watcher()
        for i in range(5):
            w.process_mirror_record(
                rec(ts=f"2026-12-03T10:0{i}:00.000+00:00"))
        cluster = w.report()["recurring_automation"][0]
        self.assertTrue(cluster["returns_on_schedule"])

    def test_a_tooling_change_is_flagged_with_before_and_after(self):
        w = watcher.Watcher()
        w.process_mirror_record(rec())
        w.process_mirror_record(rec(tool="zgrab", banner="SSH-2.0-OpenSSH_9.6",
                                    ts="2026-12-03T11:00:00.000+00:00"))
        changes = w.report()["tooling_changes"]
        self.assertEqual(len(changes), 1)
        self.assertEqual(changes[0]["before"]["tool"], "masscan")
        self.assertEqual(changes[0]["after"]["tool"], "zgrab")

    def test_patterns_are_named_and_counted(self):
        w = watcher.Watcher()
        w.process_mirror_record(rec(bytes_=0, exit_kind="dropped_rst"))
        w.process_mirror_record(rec(bytes_=0, exit_kind="dropped_rst",
                                    ts="2026-12-03T10:05:00.000+00:00"))
        names = {p["name"]: p["count"] for p in w.report()["patterns"]}
        self.assertEqual(names["silent_probe"], 2)
        self.assertEqual(names["rst_drop"], 2)

    def test_state_is_capped(self):
        w = watcher.Watcher()
        for i in range(watcher.MAX_PEERS + 20):
            w.process_mirror_record(rec(peer=f"10.0.{i // 250}.{i % 250}"))
        self.assertLessEqual(len(w._peers), watcher.MAX_PEERS + 1)


class SelfAuditTests(unittest.TestCase):
    def test_the_true_price_in_a_snapshot_is_a_finding(self):
        w = watcher.Watcher()
        w.ingest_signal({"clients": {}, "note": "price is 4.50"})
        kinds = [f["kind"] for f in w.report()["self_audit"]["findings"]]
        self.assertIn("true_price_in_signal", kinds)

    def test_forged_canaries_are_a_finding_and_a_pattern(self):
        w = watcher.Watcher()
        w.ingest_report({"canary": {"forged": 3, "hits": 0}})
        report = w.report()
        kinds = [f["kind"] for f in report["self_audit"]["findings"]]
        self.assertIn("forged_canary_attempts", kinds)
        names = {p["name"] for p in report["patterns"]}
        self.assertIn("forged_canary_attempts", names)

    def test_a_served_hold_end_is_a_finding(self):
        w = watcher.Watcher()
        w.process_access_line(
            '127.0.0.1 - - [03/Dec/2026 10:00:00] "GET /hold/5 HTTP/1.1" 200 -')
        kinds = [f["kind"] for f in w.report()["self_audit"]["findings"]]
        self.assertIn("hold_end_served", kinds)

    def test_a_broken_chain_is_refused_not_analysed(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "mirror.jsonl")
            ledger = mirror.Ledger(log)
            ledger.append({"ts": "2026-12-03T10:00:00.000+00:00",
                           "peer": "10.0.0.1", "port": 22, "service": "ssh",
                           "bytes": 1, "banner": None, "tool": "x",
                           "preview": "", "first_hex": "aa"})
            with open(log, encoding="utf-8") as fh:
                lines = fh.readlines()
            record = json.loads(lines[0])
            record["tool"] = "edited"
            lines[0] = json.dumps(record, sort_keys=True) + "\n"
            with open(log, "w", encoding="utf-8") as fh:
                fh.writelines(lines)
            w = watcher.load_watcher(log, None, None, None)
            report = w.report()
            self.assertTrue(report["self_audit"]["chain_breaks"])
            self.assertEqual(report["clusters"], [])

    def test_tailing_is_incremental(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "access.log")
            line = ('127.0.0.1 - - [03/Dec/2026 10:00:00] '
                    '"GET /robots.txt HTTP/1.1" 200 -\n')
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(line)
            w = watcher.Watcher()
            self.assertEqual(w.tail(path, "access"), 1)
            self.assertEqual(w.tail(path, "access"), 0)
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(line)
            self.assertEqual(w.tail(path, "access"), 1)


if __name__ == "__main__":
    unittest.main()
