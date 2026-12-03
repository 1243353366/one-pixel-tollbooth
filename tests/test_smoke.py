"""Smoke tests: does it start, does it answer, is anything obviously on fire.

Deliberately shallow and fast. Smoke answers 'is this build worth testing
at all', in seconds, with no assertions about trap semantics — those live
in the other suites. tests/smoke_run.py is the same idea as a script.
"""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import server  # noqa: E402

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"


class SmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = server.make_server(port=0, canary_secret="smoke")
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def get(self, path, ua=BROWSER):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp.status, body

    def test_every_public_route_answers(self):
        expected = {
            "/": 200,
            "/robots.txt": 200,
            "/price.png": 200,
            "/traps/": 200,
            "/archive?page=1": 200,
            "/hold": 200,
            "/signal": 200,
            "/toll/report": 200,
            "/definitely-not-here": 404,
        }
        for path, status in expected.items():
            self.assertEqual(self.get(path)[0], status, path)

    def test_json_routes_are_json(self):
        for path in ("/signal", "/toll/report"):
            json.loads(self.get(path)[1])

    def test_cli_tools_start(self):
        out = subprocess.run(
            [sys.executable, os.path.join(ROOT, "signals.py"), "--json"],
            capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout)["total"], 76)


if __name__ == "__main__":
    unittest.main(verbosity=2)
