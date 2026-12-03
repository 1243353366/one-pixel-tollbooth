"""The seven operating constraints, enforced where they are testable (0.16.0).

docs/constraints.md records them in the operator's framing. This file
is the part that can fail: attribution caveats that travel with the
reports, callbacks that stay on our own endpoint, delays with named
bounds, a synthetic surface wired to nothing, and the only redirect
in the system staying local.
"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import honeyfiles  # noqa: E402
import limits  # noqa: E402
import mirror  # noqa: E402
import schemas  # noqa: E402
import server  # noqa: E402
import wall  # noqa: E402
import wall2  # noqa: E402
import watcher  # noqa: E402

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
CRAWLER = "GPTBot/1.0"
CAVEAT_WORDS = ("shared", "VPN", "CGNAT", "never a person")


class ConstraintDocsTests(unittest.TestCase):
    def test_the_constraints_are_recorded(self):
        text = (os.path.join(ROOT, "docs", "constraints.md"))
        with open(text, encoding="utf-8") as fh:
            doc = fh.read()
        for phrase in ("Shared IPs, VPNs, proxies and CGNAT",
                       "authorized systems", "isolated and non-executable",
                       "external callbacks", "bound duration",
                       "never connect them to real administrative functions",
                       "third-party communications"):
            self.assertIn(phrase, doc)


class AttributionCaveatTests(unittest.TestCase):
    """Constraint 1: the caveat travels with every report."""

    @classmethod
    def setUpClass(cls):
        cls.srv = server.make_server(
            port=0, canary_secret="<redacted>",
            anonymous=limits.TIERS["operator"])
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def req(self, path, ua=BROWSER):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        headers = dict(resp.getheaders())
        conn.close()
        return resp.status, headers, body

    def test_signal_carries_the_caveat(self):
        _, _, body = self.req("/signal")
        attribution = json.loads(body)["attribution"]
        for word in ("shared", "VPN", "CGNAT"):
            self.assertIn(word, attribution)
        self.assertIn("never identify a person", attribution)

    def test_watcher_report_carries_the_caveat(self):
        attribution = watcher.Watcher().report()["attribution"]
        for word in ("shared", "VPN", "CGNAT", "not a person"):
            self.assertIn(word, attribution)

    def test_mirror_report_prints_the_caveat(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "mirror.jsonl")
            mirror.Ledger(log).append({
                "ts": "2026-12-03T10:00:00.000+00:00", "peer": "10.0.0.1",
                "port": 22, "service": "ssh", "bytes": 1, "banner": None,
                "tool": "x", "preview": "", "first_hex": "aa",
                "held_s": 0.1, "exit": "no_activity", "held": True,
                "arrival_gaps_s": [], "os_hint": None})
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                mirror.report(log)
            text = out.getvalue()
            for word in ("shared IP", "VPN exit", "CGNAT"):
                self.assertIn(word, text)


class CallbackLocalityTests(unittest.TestCase):
    """Constraint 4 + 7: callbacks and the one redirect stay on-server."""

    def test_no_generated_document_references_an_external_host(self):
        docs = [wall.document(), wall2.document(),
                schemas.document().decode(),
                wall.summary(), wall2.summary()]
        docs += [honeyfiles.document(slug)[2].decode()
                 for slug in honeyfiles.slugs()]
        for doc in docs:
            self.assertNotIn("http://", doc)
            self.assertNotIn("https://", doc)

    def test_the_only_redirect_is_a_local_path(self):
        srv = server.make_server(port=0, canary_secret="<redacted>",
                                 anonymous=limits.TIERS["operator"])
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            conn = http.client.HTTPConnection(
                "127.0.0.1", srv.server_address[1], timeout=10)
            conn.request("GET", "/canary?from=constraints",
                         headers={"User-Agent": CRAWLER})
            resp = conn.getresponse()
            resp.read()
            location = resp.getheader("Location")
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(resp.status, 302)
        self.assertTrue(location.startswith("/c/"), location)
        self.assertNotIn("://", location)


class DelayBoundsTests(unittest.TestCase):
    """Constraint 5: every delay has a named, finite bound."""

    def test_the_bounds_exist_and_are_finite(self):
        self.assertGreater(server.MAX_TARPIT_DELAY_S, 0)
        self.assertLessEqual(server.MAX_TARPIT_DELAY_S, 5)
        self.assertLessEqual(server.MAX_TARPIT_SESSIONS, 16)
        self.assertLessEqual(server.MAX_TARPIT_CLIENTS, 256)
        self.assertGreater(mirror.MAX_WINDOW_S, 0)
        self.assertLessEqual(mirror.MAX_WINDOW_S, 30)
        self.assertLessEqual(mirror.MAX_CONCURRENT_HOLDS, 32)

    def test_the_tarpit_defaults_to_off(self):
        srv = server.make_server(port=0, canary_secret="c")
        try:
            self.assertEqual(srv.tarpit, 0)
        finally:
            srv.server_close()


class SyntheticSurfaceTests(unittest.TestCase):
    """Constraint 6: the synthetic admin surface is wired to nothing,
    and the real operator routes are not part of it."""

    @classmethod
    def setUpClass(cls):
        # The off-loopback posture: reports not opted in, an anonymous
        # client, no operator key. (On loopback the operator may opt in
        # by default; that is a different, deliberate posture.)
        cls.srv = server.make_server(port=0, canary_secret="<redacted>",
                                     allow_reports=False)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def req(self, path, ua=BROWSER):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request("GET", path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        return resp.status

    def test_operator_routes_refuse_an_anonymous_client(self):
        self.assertEqual(self.req("/signal"), 401)
        self.assertEqual(self.req("/toll/report"), 401)

    def test_every_synthetic_admin_path_is_a_dead_end(self):
        for path in schemas.decoy_paths():
            self.assertEqual(self.req(path), 404, path)


if __name__ == "__main__":
    unittest.main()
