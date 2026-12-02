#!/usr/bin/env python3
"""
Measure what each extractor class actually gets out of the traps.

This is the honest half of the repo. The traps are opinions until something
tries to extract through them, so this script starts the server, plays five
kinds of extractor against it, and prints what each one received.

    python3 probe.py

The extractor classes here are simulations, not real products. They are
deliberately simple so that their assumptions are visible and arguable:

  A  text_only      every text node, no CSS, no geometry   (BeautifulSoup .get_text())
  B  rendered_text  drops display:none subtrees            (innerText, approximated)
  C  price_regex    a regex over the raw HTML              (the cheapest monitor)
  D  jsonld         schema.org, trusted over the page      (product feeds)
  E  vision         the trap pages rendered as pixels      (not runnable here)
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from html.parser import HTMLParser

PORT = 8099
BASE = f"http://127.0.0.1:{PORT}"
HERE = os.path.dirname(os.path.abspath(__file__))
TRUE_PRICE = "4.50"
DECOYS = ("0.00", "0.01", "99.00")

BROWSER_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36"
CRAWLER_UA = "GPTBot/1.0 (+https://openai.com/gptbot)"

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr"}


def fetch(path: str, ua: str = BROWSER_UA) -> tuple[int, str]:
    req = urllib.request.Request(BASE + path, headers={"User-Agent": ua})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


class TextOnly(HTMLParser):
    """Class A: every text node. Script and style are not text."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.chunks: list[str] = []
        self._mute = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._mute += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._mute = max(0, self._mute - 1)

    def handle_data(self, data):
        if not self._mute:
            self.chunks.append(data)

    def text(self) -> str:
        return " ".join(" ".join(self.chunks).split())


class RenderedText(TextOnly):
    """Class B: what a rendered page shows. display:none subtrees are gone."""

    HIDDEN_STYLE = ("display:none", "display: none")
    HIDDEN_CLASS = ("honeypot",)

    def __init__(self) -> None:
        super().__init__()
        self._stack: list[tuple[str, bool]] = []

    def handle_starttag(self, tag, attrs):
        super().handle_starttag(tag, attrs)
        if tag in VOID:
            return
        a = dict(attrs)
        style = (a.get("style") or "").replace(" ", "").lower()
        cls = a.get("class") or ""
        hidden = "display:none" in style or any(c in cls for c in self.HIDDEN_CLASS)
        self._stack.append((tag, hidden))

    def handle_endtag(self, tag):
        super().handle_endtag(tag)
        while self._stack:
            open_tag, _ = self._stack.pop()
            if open_tag == tag:
                break

    def handle_data(self, data):
        if any(hidden for _, hidden in self._stack):
            return
        super().handle_data(data)


def jsonld_price(html: str) -> str:
    for block in re.findall(
        r'<script[^>]*type="application/ld\+json"[^>]*>(.*?)</script>', html, re.S
    ):
        try:
            data = json.loads(block)
        except json.JSONDecodeError:
            continue
        offers = data.get("offers") or {}
        if isinstance(offers, dict) and offers.get("price"):
            return str(offers["price"])
    return "-"


def wait_ready(timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            fetch("/robots.txt")
            return
        except Exception:
            time.sleep(0.1)
    raise SystemExit("server did not start")


def main() -> int:
    proc = subprocess.Popen(
        [sys.executable, os.path.join(HERE, "server.py"), "--port", str(PORT)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_ready()
        status, html = fetch("/")

        plain = TextOnly()
        plain.feed(html)
        a_text = plain.text()

        rendered = RenderedText()
        rendered.feed(html)
        b_text = rendered.text()

        regex_hits = re.findall(r"&pound;?\s*(\d+\.\d{2})", html)
        ld_price = jsonld_price(html)

        crawler_status, _ = fetch("/", CRAWLER_UA)
        browser_status, _ = fetch("/", BROWSER_UA)

        pages = {}
        for n in (1, 5000, 999_999):
            st, body = fetch(f"/archive?page={n}")
            pages[n] = (st, len(body))

        print()
        print("one pixel tollbooth - probe")
        print("=" * 72)
        print(f"true price on the page: {TRUE_PRICE}")
        print()
        print("what each extractor class receives")
        print("-" * 72)
        print(f"A  text_only     {len(a_text):5d} chars   "
              f"true price: {TRUE_PRICE in a_text!s:5}   "
              f"decoys: {[d for d in DECOYS if d in a_text]}")
        print(f"B  rendered_text {len(b_text):5d} chars   "
              f"true price: {TRUE_PRICE in b_text!s:5}   "
              f"decoys: {[d for d in DECOYS if d in b_text]}")
        print(f"C  price_regex   {len(regex_hits):5d} hits    "
              f"true price: {TRUE_PRICE in regex_hits!s:5}   "
              f"decoys: {sorted(set(regex_hits) & set(DECOYS))}")
        print(f"D  jsonld        price={ld_price:>5}      "
              f"true price: {ld_price == TRUE_PRICE!s:5}   "
              f"decoys: {[ld_price] if ld_price in DECOYS else []}")
        print(f"E  vision        not run   "
              f"true price: unmeasured here (OCR would read the PNG)")
        print()
        print("the tollbooth")
        print("-" * 72)
        print(f"GET / as {CRAWLER_UA.split('/')[0]:12} -> {crawler_status} "
              f"{'(payment required)' if crawler_status == 402 else ''}")
        print(f"GET / as Mozilla/5.0          -> {browser_status} "
              f"{'(the entire bypass, one line)' if browser_status == 200 else ''}")
        print()
        print("the spider trap")
        print("-" * 72)
        for n, (st, size) in pages.items():
            print(f"GET /archive?page={n:<7} -> {st}  {size} bytes")
        print(f"distinct bodies across 3 pages: {len({v[1] for v in pages.values()})}")
        print(f"any 404: {any(v[0] == 404 for v in pages.values())}")
        print()
        print("=" * 72)
        print("Read that table as the answer to the original idea: font size is")
        print("presentation, so A, C and D ignore it completely. Only B and E")
        print("ever cared about what the page looked like, and E is the class")
        print("that wins.")
        return 0
    finally:
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
