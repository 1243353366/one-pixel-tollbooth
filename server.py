#!/usr/bin/env python3
"""
one pixel tollbooth - a local demonstration of extraction friction.

Every trap in here runs on your own machine against your own content. The point
is not to win an arms race. The point is to measure which tricks actually cost
an extractor something, and which ones only cost your own users something.

usage:
    python3 server.py                 # http://127.0.0.1:8080
    python3 server.py --tarpit 5      # hold declared crawlers for 5s
    python3 server.py --port 9000
    python3 server.py --host 0.0.0.0  # read the warning in the README first
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import os
import random
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
SITE = os.path.join(HERE, "site")

# Ordered: specific tokens first, the generic browser token last, because every
# headless browser also claims to be Mozilla.
CRAWLERS: tuple[tuple[str, str], ...] = (
    ("googlebot", "google"),
    ("bingbot", "bing"),
    ("yandex", "yandex"),
    ("baiduspider", "baidu"),
    ("duckduckbot", "duckduckgo"),
    ("applebot", "apple"),
    ("ahrefs", "ahrefs"),
    ("semrush", "semrush"),
    ("mj12", "majestic"),
    ("ccbot", "commoncrawl"),
    ("gptbot", "openai"),
    ("chatgpt-user", "openai"),
    ("claude-web", "anthropic"),
    ("anthropic", "anthropic"),
    ("perplexity", "perplexity"),
    ("bytespider", "bytedance"),
    ("amazonbot", "amazon"),
    ("facebookexternalhit", "meta"),
    ("headlesschrome", "headless"),
    ("playwright", "headless"),
    ("puppeteer", "headless"),
    ("selenium", "headless"),
    ("scrapy", "scrapy"),
    ("python-requests", "library"),
    ("python-urllib", "library"),
    ("aiohttp", "library"),
    ("httpx", "library"),
    ("go-http-client", "library"),
    ("node-fetch", "library"),
    ("axios", "library"),
    ("okhttp", "library"),
    ("curl/", "library"),
    ("wget/", "library"),
)

ADJECTIVES = ("quiet", "harbour", "morning", "salt", "iron", "paper", "slow", "north")
NOUNS = ("filter", "roast", "cup", "kettle", "burr", "crema", "press", "drip")


def classify(ua: str) -> str | None:
    """Return the crawler family that claimed this user agent, or None."""
    low = ua.lower()
    for token, family in CRAWLERS:
        if token in low:
            return family
    return None


def decoy_menu(seed: int, count: int = 400) -> list[tuple[str, str]]:
    """Deterministic nonsense menu. One of these is the real answer."""
    rng = random.Random(seed)
    rows = []
    for _ in range(count):
        name = f"{rng.choice(ADJECTIVES).title()} {rng.choice(NOUNS)}"
        price = f"{rng.randint(1, 90)}.{rng.randint(0, 99):02d}"
        rows.append((name, price))
    return rows


def toll_page(family: str, path: str) -> bytes:
    """402 body: technically the data, practically worthless."""
    rows = decoy_menu(seed=zlib.crc32(path.encode()))
    items = "\n".join(
        f'      <li><span class="n">{n}</span> <span class="p">&pound;{p}</span></li>'
        for n, p in rows
    )
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>402 Payment Required</title></head>
<body>
  <h1>402 Payment Required</h1>
  <p>This resource is billed at &pound;0.02 per automated request.
     Your client identified as <code>{family}</code> and did not present a token.
     You have been charged in parse time rather than money.</p>
  <p>Everything below is a menu item. Exactly one of them is on the real menu.</p>
  <ul>
{items}
  </ul>
</body>
</html>
""".encode()


class Tollbooth(BaseHTTPRequestHandler):
    server_version = "OnePixelTollbooth/1.0"

    # -- routing ---------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        ua = self.headers.get("User-Agent", "")
        family = classify(ua)

        if family and not path.startswith("/static/"):
            self.count(family, path)
            if self.server.tarpit:  # type: ignore[attr-defined]
                time.sleep(self.server.tarpit)  # type: ignore[attr-defined]
            self.send_response(402)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Toll-Amount", "0.02 GBP")
            self.send_header("X-Toll-Reason", "automated-access")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(toll_page(family, path))
            return

        if path == "/archive":
            page = parse_qs(parsed.query).get("page", ["1"])[0]
            self.serve_bytes(self.endless(page))
            return

        if path == "/toll/report":
            body = json.dumps(self.server.tally, indent=2).encode()  # type: ignore[attr-defined]
            self.serve_bytes(body, "application/json")
            return

        self.serve_static(path)

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    # -- helpers ---------------------------------------------------------

    def count(self, family: str, path: str) -> None:
        with self.server.lock:  # type: ignore[attr-defined]
            tally = self.server.tally  # type: ignore[attr-defined]
            entry = tally.setdefault(family, {"hits": 0, "paths": {}})
            entry["hits"] += 1
            entry["paths"][path] = entry["paths"].get(path, 0) + 1

    def endless(self, page: str) -> bytes:
        """The spider trap. Page N always exists. There is no page 1 of anything."""
        try:
            n = max(1, int(page))
        except ValueError:
            n = 1
        links = "\n".join(
            f'      <li><a href="/archive?page={n * 10 + i}">archive entry {n}.{i}</a></li>'
            for i in range(10)
        )
        return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>archive {n}</title></head>
<body>
  <h1>Archive, page {n}</h1>
  <ul>
{links}
  </ul>
  <p><a href="/archive?page={n + 1}">next page</a></p>
</body></html>
""".encode()

    def serve_bytes(
        self,
        body: bytes,
        ctype: str = "text/html; charset=utf-8",
        status: int = 200,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def serve_static(self, path: str) -> None:
        if path == "/":
            path = "/index.html"
        # Resolve, then prove containment. A demo server that reads ../../etc/passwd
        # would be a worse lesson than the one it is trying to teach.
        target = os.path.realpath(os.path.join(SITE, path.lstrip("/")))
        if os.path.commonpath([target, SITE]) != SITE or not os.path.isfile(target):
            # 404, not 200 with a polite body: a refusal has to look like a refusal.
            self.serve_bytes(b"not found\n", "text/plain; charset=utf-8", status=404)
            return
        ctype = mimetypes.guess_type(target)[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype == "application/javascript":
            ctype += "; charset=utf-8"
        with open(target, "rb") as fh:
            self.serve_bytes(fh.read(), ctype)

    def log_message(self, fmt: str, *args) -> None:
        print(fmt % args)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--tarpit", type=float, default=0.0,
                    help="seconds to hold each declared crawler (0 disables)")
    args = ap.parse_args()

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("warning: a public tarpit is a self-inflicted denial of service.")
        print("         it holds one thread per crawler for --tarpit seconds.\n")

    httpd = ThreadingHTTPServer((args.host, args.port), Tollbooth)
    httpd.tarpit = args.tarpit  # type: ignore[attr-defined]
    httpd.tally = {}  # type: ignore[attr-defined]
    httpd.lock = threading.Lock()  # type: ignore[attr-defined]
    print(f"tollbooth on http://{args.host}:{args.port}  (tarpit {args.tarpit}s)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nclosing the booth")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
