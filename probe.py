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

import http.client
import json
import os
import re
import consistency
import subprocess
import sys
import threading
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


class Anchors(HTMLParser):
    """Every anchor on the page, tagged with whether a person could click it."""

    HIDDEN_STYLE = ("display:none", "left:-9999px")
    HIDDEN_CLASS = ("honeypot", "offcanvas")

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._stack: list[bool] = []
        self.links: list[tuple[str, bool]] = []  # (href, clickable)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        style = (a.get("style") or "").replace(" ", "").lower()
        cls = a.get("class") or ""
        hidden = (
            any(self._stack)
            or any(h in style for h in self.HIDDEN_STYLE)
            or any(c in cls for c in self.HIDDEN_CLASS)
        )
        if tag == "a" and a.get("href"):
            self.links.append((a["href"], not hidden))
        if tag not in VOID:
            self._stack.append(hidden)

    def handle_endtag(self, tag):
        if self._stack:
            self._stack.pop()

    def visible(self) -> list[str]:
        return [href for href, clickable in self.links if clickable]

    def all_links(self) -> list[str]:
        return [href for href, _ in self.links]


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


def get_raw(path: str, ua: str = BROWSER_UA):
    """Fetch without following redirects.

    urllib follows 302 by default, which made the first version of this probe
    report the canary landing as a 200 and claim the redirect never happened.
    A measurement tool that follows the thing it is measuring is not measuring.
    """
    conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    conn.request("GET", path, headers={"User-Agent": ua})
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", "replace")
    headers = dict(resp.getheaders())
    conn.close()
    return resp.status, headers, body


REAL_CHROME_HEADERS = {
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "sec-ch-ua": '"Chromium";v="126", "Google Chrome";v="126", "Not.A/Brand";v="24"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "accept-language": "en-US,en;q=0.9",
    "accept-encoding": "gzip, deflate, br, zstd",
    "sec-fetch-site": "none",
}

SPOOFED_HEADERS = {
    "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
                  "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 "
                  "Mobile/15E148 Safari/604.1",
    "sec-ch-ua": '"Chromium";v="126", "Not.A/Brand";v="24"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"macOS"',
    "accept": "text/html",
}

BROWSERISH = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")
FIREFOXISH = "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0"


def signal_section() -> None:
    """Two clients against a clean server, so the baseline is really a browser."""
    import server as tollbooth

    tollbooth.Tollbooth.log_message = lambda *a, **k: None
    srv = tollbooth.make_server(port=0, canary_secret="probe")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]

    def hit(path: str, ua: str):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", path, headers={"User-Agent": ua})
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", "replace")
        headers = dict(resp.getheaders())
        conn.close()
        return resp.status, headers, body

    try:
        # a person: reads the page and fetches the image it references
        hit("/", BROWSERISH)
        hit("/price.png", BROWSERISH)

        # a headless browser wearing a normal browser user agent: renders the
        # page, fetches the image, then follows what it finds in the DOM
        _, _, page = hit("/", FIREFOXISH)
        hit("/price.png", FIREFOXISH)
        for link in re.findall(r'href="(/canary\?from=[^"]+)"', page):
            _, headers, _ = hit(link, FIREFOXISH)
            if headers.get("Location"):
                hit(headers["Location"], FIREFOXISH)

        # a text-only crawler: asks for robots.txt, never fetches an image
        hit("/robots.txt", CRAWLER_UA)
        hit("/", CRAWLER_UA)

        report = json.loads(hit("/signal", BROWSERISH)[2])
    finally:
        srv.shutdown()
        srv.server_close()

    print()
    print("the signal report (request only, nothing taken from the client)")
    print("-" * 72)
    for fam in ("unclassified", "openai"):
        prof = report["clients"].get(fam)
        if not prof:
            continue
        print(f"{fam:13} images={str(prof['fetches_images']):5} "
              f"robots={str(prof['asked_for_robots']):5} "
              f"canary={str(prof['followed_hidden_link']):5} "
              f"gap={prof['median_gap_s']}s")
        print(f"              {prof['verdict']}")
        cookies = prof["cookie_echo"]
        print(f"              cookies {cookies['returned']}/{cookies['offered']} returned"
              f"  conditional {prof['conditional_requests']}"
              f"  lang {prof['language']}"
              f"  {prof['http_version']}")
    print(f"not derived from: {', '.join(report['not_derived_from'])}")
    print()
    print("cross-signal consistency (headers only, nothing measured on the client)")
    print("-" * 72)
    for name, headers in (
        ("real Chrome", REAL_CHROME_HEADERS),
        ("spoofed iPhone", SPOOFED_HEADERS),
        ("curl", {"user-agent": "curl/8.5.0", "accept": "*/*"}),
    ):
        verdict = consistency.analyse(headers)
        print(f"{name:16} {verdict['verdict']}")
        for line in verdict["contradictions"][:3]:
            print(f"                 - {line}")

    print()
    print("The person and the headless client share a row, because their user")
    print("agents are identical and the profile is keyed by declared family.")
    print("That merge is the finding: the canary is the only signal that")
    print("separated them, and the row reports it rather than hiding it.")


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
        # The canary: what a DOM reader follows, and what a person never sees.
        anchors = Anchors()
        anchors.feed(html)
        clickable = anchors.visible()
        planted = [h for h in anchors.all_links() if h not in clickable]

        followed = []
        for link in planted:
            status, headers, _ = get_raw(link, CRAWLER_UA)
            location = headers.get("Location", "")
            if location:
                landed, _, _ = get_raw(location, CRAWLER_UA)
            else:
                landed = None
            followed.append((link, status, location, landed))

        canary = json.loads(fetch("/toll/report")[1])["canary"]

        print()
        print("the canary")
        print("-" * 72)
        print(f"links a person can click:    {len(clickable)}")
        print(f"links in the raw HTML:       {len(anchors.all_links())}")
        print(f"planted where nobody looks:  {planted}")
        for link, status, location, landed in followed:
            print(f"  {link} -> {status} -> {location[:44]} -> {landed}")
        print(f"report: hits={canary['hits']} forged={canary['forged']} "
              f"by_family={canary['by_family']}")
        print(f"traversal: {canary['traversal']}")
        signal_section()
        print()
        print("=" * 72)
        print("Read that table as the answer to the original idea: font size is")
        print("presentation, so A, C and D ignore it completely. Only B and E")
        print("ever cared about what the page looked like, and E is the class")
        print("that wins.")
        print()
        print("And read the canary as the answer to the second idea: the tarpit and")
        print("the tollbooth try to make extraction expensive, which is retaliation")
        print("with a smaller budget. The canary makes it visible instead, costs the")
        print("other side nothing, and is the only one of the ten that produces")
        print("something you can act on.")
        return 0
    finally:
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
