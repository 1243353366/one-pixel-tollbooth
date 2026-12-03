"""The assistant's suggested additions, approved by the operator (0.18.0).

Three of them, tested: the line-checker that scans this repo's own
code for the forbidden side of the line; named, enforced log
retention; and shareable redacted reports. (The fourth suggestion,
boundary inspection, landed as 0.17.0 and is tested in
tests/test_boundary.py.)
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import linecheck  # noqa: E402
import watcher  # noqa: E402


class LineCheckTests(unittest.TestCase):
    def test_the_repo_passes_its_own_line_check(self):
        violations = []
        for rel in linecheck.ANALYSED:
            path = os.path.join(ROOT, rel)
            if os.path.exists(path):
                found, _ = linecheck.check_file(path, rel)
                violations += found
        violations += linecheck.check_decoy_wiring(ROOT)
        self.assertEqual([str(v) for v in violations], [])

    def _check_snippet(self, source: str, rel: str = "server.py"):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".py", delete=False) as fh:
            fh.write(source)
            path = fh.name
        try:
            found, _ = linecheck.check_file(path, rel)
            return found
        finally:
            os.unlink(path)

    def test_an_external_url_in_code_is_a_violation(self):
        found = self._check_snippet(
            'LOGGER = "https://grabify.link/track"\n')
        self.assertTrue(any(f.kind == "external-url" for f in found))

    def test_an_outbound_call_is_a_violation(self):
        found = self._check_snippet(
            "import urllib.request\n"
            "urllib.request.urlopen('http://127.0.0.1/x')\n")
        self.assertTrue(any(f.kind == "outbound-call" for f in found))

    def test_execution_constructs_are_violations(self):
        for source in ("eval('1+1')\n", "import subprocess\n",
                       "import os\nos.system('ls')\n"):
            found = self._check_snippet(source)
            self.assertTrue(any(f.kind == "execution" for f in found),
                            source)

    def test_a_large_hardcoded_sleep_is_a_violation(self):
        found = self._check_snippet("import time\ntime.sleep(3600)\n")
        self.assertTrue(any(f.kind == "unbounded-delay" for f in found))
        found = self._check_snippet("import time\ntime.sleep(0.5)\n")
        self.assertEqual(found, [])

    def test_untested_functions_are_flagged_not_failed(self):
        missing = linecheck.untested_functions(ROOT)
        self.assertIsInstance(missing, list)  # a report, not a verdict


class RetentionTests(unittest.TestCase):
    def test_the_window_is_named_and_finite(self):
        self.assertGreater(watcher.RETENTION_DAYS, 0)
        self.assertLessEqual(watcher.RETENTION_DAYS, 90)

    def test_pruning_drops_lapsed_mirror_lines_only(self):
        now = datetime(2026, 12, 3, tzinfo=timezone.utc)
        old = (now - timedelta(days=40)).isoformat()
        new = (now - timedelta(days=1)).isoformat()
        lines = [json.dumps({"ts": old}) + "\n",
                 json.dumps({"ts": new}) + "\n",
                 "an undated line\n"]
        kept, removed = watcher.prune_lines(lines, 30, now=now)
        self.assertEqual(removed, 1)
        self.assertEqual(len(kept), 2)  # new line + undated line survive

    def test_pruning_reads_the_access_log_format(self):
        now = datetime(2026, 12, 3, tzinfo=timezone.utc)
        lines = ['[23/Oct/2026:10:00:00 +0000] "GET / HTTP/1.1" 200\n',
                 '[02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200\n']
        kept, removed = watcher.prune_lines(lines, 30, now=now)
        self.assertEqual((len(kept), removed), (1, 1))

    def test_the_report_states_its_retention_window(self):
        report = watcher.Watcher().report()
        self.assertEqual(report["retention"]["days"],
                         watcher.RETENTION_DAYS)


class RedactionTests(unittest.TestCase):
    def _watcher_with_peer(self) -> watcher.Watcher:
        w = watcher.Watcher()
        w.process_mirror_record({
            "ts": "2026-12-03T10:00:00.000+00:00", "peer": "203.0.113.7",
            "port": 22, "service": "ssh", "bytes": 99999, "banner": None,
            "tool": "x", "preview": "", "first_hex": "aa",
            "exit": "dropped_clean", "payload_truncated": True,
            "os_hint": None})
        return w

    def test_the_local_report_keeps_the_address(self):
        text = json.dumps(self._watcher_with_peer().report())
        self.assertIn("203.0.113.7", text)

    def test_the_redacted_report_has_no_address_but_keeps_the_caveat(self):
        report = self._watcher_with_peer().report(redact=True)
        text = json.dumps(report)
        self.assertNotIn("203.0.113.7", text)
        self.assertIn(watcher.redact_peer("203.0.113.7"), text)
        self.assertTrue(report["redacted"])
        self.assertIn("not a person", report["attribution"])

    def test_redaction_labels_are_stable(self):
        self.assertEqual(watcher.redact_peer("203.0.113.7"),
                         watcher.redact_peer("203.0.113.7"))
        self.assertNotEqual(watcher.redact_peer("203.0.113.7"),
                            watcher.redact_peer("203.0.113.8"))


if __name__ == "__main__":
    unittest.main()
