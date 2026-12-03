#!/usr/bin/env python3
"""Standalone smoke run: start the server as a user would, poke it, stop it.

    python3 tests/smoke_run.py     # or: make smoke

Exits non-zero on the first route that does not answer as expected.
"""

from __future__ import annotations

import http.client
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import server  # noqa: E402

BROWSER = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
EXPECTED = {"/": 200, "/robots.txt": 200, "/signal": 200,
            "/toll/report": 200, "/archive?page=1": 200, "/nope": 404}


def main() -> int:
    srv = server.make_server(port=0, canary_secret="smoke-run")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        for path, want in EXPECTED.items():
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", path, headers={"User-Agent": BROWSER})
            resp = conn.getresponse()
            resp.read()
            conn.close()
            mark = "ok" if resp.status == want else "FAIL"
            print(f"{mark:4} {path:18} -> {resp.status} (want {want})")
            if resp.status != want:
                return 1
        print("smoke: all routes answered")
        return 0
    finally:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
