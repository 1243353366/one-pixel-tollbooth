#!/usr/bin/env python3
"""
one pixel tollbooth - a local demonstration of extraction friction.

Every trap in here runs on your own machine against your own content. The point
is not to win an arms race. The point is to measure which tricks actually cost
an extractor something, and which ones only cost your own users something.

Two categories live here, and they are not interchangeable:

  denial    the tarpit, the endless archive, the 402. Costs the extractor
            something. Also costs you something, and edges toward retaliation.
  detection the canary. Costs the extractor nothing. Tells you what it did,
            which is the only thing you can act on without touching them.

usage:
    python3 server.py                 # http://127.0.0.1:8080
    python3 server.py --tarpit 5      # hold canary-armed crawlers, max 5s each
    python3 server.py --port 9000
    python3 server.py --host 0.0.0.0  # read the warning in the README first
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import mimetypes
import os
import random
import re
import secrets
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import consistency
import correlate
import honeyfiles
import honeytokens
import labyrinth
import ladder as ladder_mod
import limits
import schemas
import session
import wall
import wall2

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

SLUG_RE = re.compile(r"[^a-z0-9-]")

# The one price that must never leak. It lives only in site/price.png and in
# the last page of the hold, for a client the toll gate has let through.
TRUE_PRICE = "4.50"

# Bounds. A sensor that remembers everything is a liability in the same way a
# tarpit is: unbounded state is a denial of service you built yourself. Every
# collection a request can grow is capped, and the cap is a named constant so
# a reader can see the bound without reading the mutation code. (limits.py
# bounds what a client can *spend*; these bound what it can make us *keep*.)
MAX_CANARY_HITS = 500        # report keeps the most recent hits only
MAX_CANARY_TOKENS = 1000     # distinct tokens remembered for replay dedupe
MAX_TALLY_PATHS = 200        # distinct 402 paths kept per family
MAX_HOLD_STEPS = 200         # hold steps kept per client profile
MAX_TARPIT_DELAY_S = 5.0     # one held request never costs more than this

# Slow-drip streaming for canary-armed, high-tier clients (0.19.0):
# the wall arrives in small chunks over a bounded total duration.
# The time is spent on our side of the connection; the client may
# disconnect at any moment, and where it stops is session signal.
DRIP_CHUNK_BYTES = 1024
DRIP_INTERVAL_S = 0.25
DRIP_MAX_S = 10.0
DRIP_MIN_TIER = 2
MAX_TARPIT_SESSIONS = 4      # held connections at once; the 5th is not held
MAX_TARPIT_CLIENTS = 64      # distinct clients remembered as canary-armed


def classify(ua: str) -> str | None:
    """Return the crawler family that claimed this user agent, or None."""
    low = ua.lower()
    for token, family in CRAWLERS:
        if token in low:
            return family
    return None


_OS_HINTS = (
    ("windows", "Windows"), ("android", "Android"), ("iphone", "iOS"),
    ("ipad", "iOS"), ("mac os", "macOS"), ("macintosh", "macOS"),
    ("linux", "Linux"), ("freebsd", "FreeBSD"), ("openbsd", "OpenBSD"),
)


def os_hint(ua: str) -> dict | None:
    """The OS a client *says* it runs, from its own user agent.

    A self-declared hint, never a verified fact: the string is the
    client's own text, it can be spoofed by changing one header, and
    the report labels it as declared. No active OS detection is done
    or attempted — no probing, no timing tricks, no stack fingerprint.
    """
    low = ua.lower()
    for token, name in _OS_HINTS:
        if token in low:
            return {"hint": name, "basis": "self-declared user-agent"}
    return None


def clean_slug(raw: str) -> str:
    return SLUG_RE.sub("", raw.lower())[:40] or "unknown"


def issue_token(slug: str, family: str, secret: bytes, now: float | None = None) -> str:
    """Mint a canary token that carries its own provenance, so no store is needed."""
    ts = int(now if now is not None else time.time())
    body = f"{slug}.{family}.{ts}"
    sig = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()[:16]
    return f"{body}.{sig}"


def verify_token(token: str, secret: bytes) -> dict | None:
    """Constant-time check. A forged canary hit is worse than no canary."""
    parts = token.split(".")
    if len(parts) != 4:
        return None
    slug, family, ts, sig = parts
    body = f"{slug}.{family}.{ts}"
    want = hmac.new(secret, body.encode(), hashlib.sha256).hexdigest()[:16]
    if not hmac.compare_digest(want, sig):
        return None
    try:
        issued = int(ts)
    except ValueError:
        return None
    return {"slug": slug, "family": family, "issued": issued}


def decoy_menu(seed: int, count: int = 400) -> list[tuple[str, str]]:
    """Deterministic nonsense menu. One of these is the real answer."""
    rng = random.Random(seed)
    rows = []
    for _ in range(count):
        name = f"{rng.choice(ADJECTIVES).title()} {rng.choice(NOUNS)}"
        price = f"{rng.randint(1, 90)}.{rng.randint(0, 99):02d}"
        # The decoy menu is a lie, but a lie that occasionally tells the
        # truth is a leak: with 400 draws, the true price turned up by
        # chance on roughly 1 path in 28. Exclude it, deterministically.
        while price == TRUE_PRICE:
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
  <p><a href="/canary?from=toll-402">appeal this charge</a></p>
  <ul>
{items}
  </ul>
</body>
</html>
""".encode()


def canary_landing(info: dict, dwell: float) -> bytes:
    """The landing page for a token that no person could have seen."""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>canary</title></head>
<body>
  <h1>You followed a link that no person could see.</h1>
  <p>It was hidden in the page. Its only audience was a machine.</p>
  <dl>
    <dt>issued on</dt><dd>{info['slug']}</dd>
    <dt>client claimed</dt><dd>{info['family']}</dd>
    <dt>dwell</dt><dd>{dwell:.0f}s after first contact</dd>
  </dl>
  <p>Logged, and only this: where the link was planted, what the client
     claimed to be, the timestamp, and the dwell. Not logged: IP, cookie,
     referer, fingerprint, mouse, keyboard, ports, commands, processes,
     or anything on the visitor's network. Nothing has been done to you.
     Nothing will be. This is a log line.</p>
</body></html>
""".encode()


def disclosed_canary_page(slug: str) -> bytes:
    """The labelled canary redirect.

    This is the disclosed version of trap 10, and it is a different page
    from the hidden canary links: it says, before the click, that the
    link is a canary and exactly what following it logs. The destination
    is this server's own landing page — no third-party logger, no
    Grabify-style callback, no Gmail. A redirect to a third party would
    still only carry what the click sends (IP, user-agent, referrer,
    time); it cannot carry a mouse, a command, or an open port, and
    hiding that destination would still be a hidden lure, README note
    or not. So the disclosed redirect stays in-house.
    """
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>canary redirect — disclosed</title></head>
<body>
  <h1>Canary redirect — disclosed</h1>
  <p>This link is a canary. It is labelled as one, here, before you click it.</p>
  <p>Following it logs only: where the link was planted ({slug}), what your
     client claimed to be, the timestamp, and how long after first contact
     you followed it. It does not log your IP, cookie, referer, fingerprint,
     mouse, keyboard, ports, commands, child processes, or anything on your
     network. It sends nothing to a third party. The destination is this
     server's own canary landing page.</p>
  <p><a href="/canary?from={slug}">Continue to the canary landing page — this click will be logged as above</a></p>
  <p><a href="/">Back to the shop</a></p>
</body></html>
""".encode()


def blank_signal() -> dict:
    """One client record. Defined once because three call sites create it."""
    return {
        "paths": set(),
        "headers": {},
        "times": [],
        "contradictions": set(),
        "hold": [],
        "cookies": {"offered": 0, "returned": 0},
        "conditional": 0,
        "honeytoken": None,
        "meta": {},
    }


class Tollbooth(BaseHTTPRequestHandler):
    server_version = "OnePixelTollbooth/1.1"

    # -- routing ---------------------------------------------------------

    @property
    def tier(self) -> limits.Tier:
        return getattr(self, "_tier", None) or self.server.anonymous  # type: ignore[attr-defined]

    @property
    def who(self) -> str:
        return getattr(self, "_who", "ip:" + str(self.client_address[0]))

    def do_GET(self) -> None:  # noqa: N802
        if not self.server.slots.acquire(blocking=False):  # type: ignore[attr-defined]
            self.serve_bytes(b"busy\n", "text/plain; charset=utf-8", status=503)
            return
        try:
            self._route()
        finally:
            self.server.slots.release()  # type: ignore[attr-defined]

    def _route(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        ua = self.headers.get("User-Agent", "")
        family = classify(ua)

        self.family = family or "unclassified"
        self.extra_headers = {}
        # HEAD asks what a GET would return; it must not change what the
        # sensor remembers. Every sensor mutation in this handler is GET-only
        # (the limiter in serve_bytes still charges for the request itself).
        mutating = self.command != "HEAD"

        # The session sentinel: the longer a client stays, the more
        # request-side signal accrues — path order, dwell, tarpit exits.
        # It observes this request before anything is served, so a request
        # that follows a tarpit hold settles that hold's exit behaviour.
        # The operator's own report reads are not session signal.
        if mutating and path not in ("/toll/report", "/signal"):
            self.server.sessions.observe(self.family, path, time.time())  # type: ignore[attr-defined]

        # Who is paying. A key names a client; without one, the peer address
        # names it for the length of the window and nothing else.
        presented = self.headers.get("X-Api-Key") or (
            parse_qs(parsed.query).get("key", [None])[0]
        )
        keyed = self.server.keyring.lookup(presented)  # type: ignore[attr-defined]
        self._tier = keyed or self.server.anonymous  # type: ignore[attr-defined]
        self._who = presented if keyed else "ip:" + str(self.client_address[0])

        # Honeytoken check: did this request present a credential we
        # issued inside our own decoy material? It is valid nowhere
        # else, so presenting it here is a high-confidence signal —
        # and checking it is reading what the client sent us.
        if mutating:
            presented_text = " ".join((
                self.path,
                self.headers.get("Authorization", ""),
                self.headers.get("X-Api-Key", ""),
            ))
            label = honeytokens.recognize(presented_text)
            if label is not None:
                self.server.ladder.note(  # type: ignore[attr-defined]
                    self._who, "honeytoken_presented")
                with self.server.lock:  # type: ignore[attr-defined]
                    sig = self.server.signals.setdefault(  # type: ignore[attr-defined]
                        self.family, blank_signal())
                    sig["honeytoken"] = label
        with self.server.lock:  # type: ignore[attr-defined]
            sig = self.server.signals.setdefault(  # type: ignore[attr-defined]
                self.family, blank_signal()
            )
            sig["meta"]["language"] = self.headers.get("Accept-Language")
            sig["meta"]["user_agent"] = ua
            sig["meta"]["http_version"] = self.request_version
            # Cookie echo: did it return what it was given? A browser does.
            if "sb_seen=" in self.headers.get("Cookie", ""):
                if mutating:
                    sig["cookies"]["returned"] += 1
            else:
                if mutating:
                    sig["cookies"]["offered"] += 1
                self.extra_headers["Set-Cookie"] = (
                    "sb_seen=1; Path=/; SameSite=Lax; HttpOnly"
                )
            if self.headers.get("If-None-Match") and mutating:
                sig["conditional"] += 1

        # Aggregate correlation only: which stacks appear together, never which
        # request belongs to which earlier one.
        if not path.startswith(("/toll/report", "/signal")):
            self.server.clusters.add(  # type: ignore[attr-defined]
                correlate.signature(self.headers), self.family
            )

        # Operator routes are governed by gate_reports() alone. Putting them
        # behind the UA gate meant a non-browser client got a 402 when reading
        # your own log, which is the wrong control in the wrong place.
        if path == "/toll/report":
            if self.gate_reports():
                self.serve_bytes(json.dumps(self.report(), indent=2).encode(),
                                 "application/json")
            return

        if path == "/signal":
            if self.gate_reports():
                self.serve_bytes(json.dumps(self.signals(), indent=2).encode(),
                                 "application/json")
            return

        # Honeyfiles: our documents, on our server, carrying canaries.
        # Downloading one is a request and is logged as one; using the
        # token inside it is the louder signal. Nothing here touches a
        # file that is not ours — see honeyfiles.py for the boundary.
        if path.startswith("/files/"):
            found = honeyfiles.document(path[len("/files/"):])
            if found is None:
                self.serve_bytes(b"not found\n", "text/plain; charset=utf-8",
                                 status=404)
                return
            filename, ctype, body = found
            if mutating:
                self.server.ladder.note(  # type: ignore[attr-defined]
                    self._who, "honeyfile_download")
            self.extra_headers["Content-Disposition"] = (
                f'attachment; filename="{filename}"')
            self.serve_bytes(body, ctype)
            return

        # The decoy schema: a detailed map of a system that does not
        # exist, served to anyone who asks, crawlers included — mapping
        # it is the cost, and using one of its names is the tell. Its
        # endpoints are handled below and answer 404: the lock on the
        # honeypot door is that no route leads anywhere real.
        if path == "/schema.json":
            self.serve_bytes(schemas.document(), "application/json")
            return
        if path.startswith("/api/"):
            if self.command != "HEAD":
                self.note(self.family, path)
                self.server.ladder.note(  # type: ignore[attr-defined]
                    self._who, "decoy_schema")
            self.serve_bytes(b"not found\n", "text/plain; charset=utf-8",
                             status=404)
            return

        # The disclosed canary is a labelled page, not a hidden link: it
        # states the logging before the click, so it is handled before the
        # 402 gate like the canary itself.
        if path == "/canary/disclosed":
            slug = clean_slug(parse_qs(parsed.query).get("from", ["index-honeypot"])[0])
            self.serve_bytes(disclosed_canary_page(slug))
            return

        # The canary must be reachable by crawlers, so it is handled before the
        # 402 gate. A canary behind the tollbooth only ever fires for humans.
        if path == "/canary":
            self.serve_canary(parsed.query, family)
            return
        if path.startswith("/c/"):
            self.serve_landing(path[3:], family)
            return

        # robots.txt is served to everyone, crawlers included. Tolling it would
        # delete the compliance signal that traps 7 and 10 depend on: you cannot
        # catch a robot ignoring a rule it was never allowed to read.
        if family and path != "/robots.txt" and not path.startswith("/static/"):
            self.count(family, path)
            # Bounded tarpit, and only for a client that already fired a
            # canary. An unarmed crawler is charged (402) and not held:
            # holding every declared crawler was the self-DoS in 0.8.0,
            # one thread per crawler with no cap per client. Arming is
            # per limiter identity (key, or peer address held in memory
            # for the window) — the same name the limiter already uses.
            self.hold_in_tarpit()
            self.send_response(402)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Toll-Amount", "0.02 GBP")
            self.send_header("X-Toll-Reason", "automated-access")
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(toll_page(family, path))
                except ConnectionResetError:
                    # Gone, rudely, during or after the hold: the exit is
                    # session signal, recorded from this side only.
                    self.server.sessions.note_exit(  # type: ignore[attr-defined]
                        self.family, "dropped_rst", time.time())
                except BrokenPipeError:
                    self.server.sessions.note_exit(  # type: ignore[attr-defined]
                        self.family, "dropped_clean", time.time())
            return

        # The hold sits *behind* the toll gate, unlike the canary. Its last
        # page prints the true price as clean text, so serving it before the
        # gate gave every declared crawler the one thing the pixel trap
        # exists to withhold, in a single jump to /hold/5. A person turns
        # pages; a machine that has declared itself is charged first.
        if path == "/hold" or path.startswith("/hold/"):
            self.serve_hold(path)
            return

        # The wall. Perfect HTML, needlessly huge, and behind a boundary so the
        # people who fund the site never have to read it. A person is told the
        # size first and can take the summary; a client that just follows links
        # pays the whole 547 KB whether or not it wanted the clause it found.
        if path == "/wall":
            if parse_qs(parsed.query).get("view", [""])[0] == "summary":
                self.serve_bytes(wall.summary().encode())
                return
            if "wall_pass=1" in self.headers.get("Cookie", ""):
                body = wall.document().encode()
                if self.server.ladder.tier(self._who) >= DRIP_MIN_TIER:  # type: ignore[attr-defined]
                    self.serve_drip(body)
                else:
                    self.serve_bytes(body)
                return
            self.serve_bytes(wall.gate().encode())
            return

        # The labyrinth: generated decoy structure, canary-laced,
        # depth offered according to the visitor's ladder tier. The
        # summary is the way out and stays free, like the walls'.
        if path == "/labyrinth/summary":
            self.serve_bytes(labyrinth.summary())
            return
        if path.startswith("/labyrinth/"):
            with self.server.lock:  # type: ignore[attr-defined]
                generated = self.server.labyrinth_generated  # type: ignore[attr-defined]
                if mutating:
                    self.server.labyrinth_generated = generated + 1  # type: ignore[attr-defined]
            token = issue_token("labyrinth", self.family,
                                self.server.canary_secret)  # type: ignore[attr-defined]
            status, body = labyrinth.page(
                path, f"/c/{token}",
                self.server.ladder.tier(self._who), generated)  # type: ignore[attr-defined]
            if self.server.ladder.tier(self._who) >= DRIP_MIN_TIER:  # type: ignore[attr-defined]
                self.serve_drip(body, status=status)
            else:
                self.serve_bytes(body, status=status)
            return

        # The second wall. A different corpus (the waterworks code, not
        # the deposit register), the same rules: boundary first, summary
        # free, size capped in wall2.MAX_BYTES, and a pass of its own so
        # consenting to one wall does not open the other.
        if path == "/wall2":
            if parse_qs(parsed.query).get("view", [""])[0] == "summary":
                self.serve_bytes(wall2.summary().encode())
                return
            if "wall2_pass=1" in self.headers.get("Cookie", ""):
                body = wall2.document().encode()
                if self.server.ladder.tier(self._who) >= DRIP_MIN_TIER:  # type: ignore[attr-defined]
                    self.serve_drip(body)
                else:
                    self.serve_bytes(body)
                return
            self.serve_bytes(wall2.gate().encode())
            return

        if path == "/archive":
            page = parse_qs(parsed.query).get("page", ["1"])[0]
            self.serve_bytes(self.endless(page))
            return

        self.serve_static(path)

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def too_many(self, retry: float) -> None:
        payload = b"slow down\n"
        self.send_response(429)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Retry-After", str(int(retry) + 1))
        self.send_header("X-RateLimit-Limit", str(self.tier.requests))
        self.send_header("X-RateLimit-Remaining", "0")
        self.send_header("X-Quota-Bytes-Remaining", "0")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_POST(self) -> None:  # noqa: N802
        """The one POST in the repo, and it only opens a door."""
        if not self.server.slots.acquire(blocking=False):  # type: ignore[attr-defined]
            self.serve_bytes(b"busy\n", "text/plain; charset=utf-8", status=503)
            return
        try:
            allowed, retry, _, _ = self.server.limiter.take(  # type: ignore[attr-defined]
                self.who, self.tier, 0
            )
            if not allowed:
                self.too_many(retry)
                return
            self._route_post()
        finally:
            self.server.slots.release()  # type: ignore[attr-defined]

    def _route_post(self) -> None:
        post_path = urlparse(self.path).path
        if post_path not in ("/wall/enter", "/wall2/enter"):
            self.serve_bytes(b"not found\n", "text/plain; charset=utf-8", status=404)
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(min(length, 4096))  # drained, never parsed
        second = post_path.startswith("/wall2")
        self.send_response(303)
        self.send_header("Location", "/wall2" if second else "/wall")
        self.send_header(
            "Set-Cookie",
            "wall2_pass=1; Path=/wall2; SameSite=Lax; Max-Age=600" if second
            else "wall_pass=1; Path=/wall; SameSite=Lax; Max-Age=600",
        )
        self.send_header("Content-Length", "0")
        self.end_headers()

    # -- canary ----------------------------------------------------------

    def hold_in_tarpit(self) -> bool:
        """Hold this request, bounded, or not at all. Returns True if held.

        Three bounds, all visible: only a canary-armed client is held, one
        hold is at most MAX_TARPIT_DELAY_S no matter what --tarpit was
        given, and at most MAX_TARPIT_SESSIONS holds run at once — a
        client arriving while the tarpit is full is charged, not queued.
        """
        # The ladder lengthens the hold for worse profiles — still
        # under the same named ceiling. Tier 0 is never held longer
        # than the base delay, and the base delay is the operator's.
        tier_now = self.server.ladder.tier(self._who)  # type: ignore[attr-defined]
        delay = min(MAX_TARPIT_DELAY_S,
                    self.server.tarpit + tier_now)  # type: ignore[attr-defined]
        if not delay:
            return False
        with self.server.lock:  # type: ignore[attr-defined]
            if self._who not in self.server.tarpit_armed:  # type: ignore[attr-defined]
                return False
            holds = self.server.tarpit_holds  # type: ignore[attr-defined]
            holds[self._who] = holds.get(self._who, 0) + 1
            repeat = holds[self._who] > 1
        if repeat:
            self.server.ladder.note(self._who, "tarpit_retry")  # type: ignore[attr-defined]
        if not self.server.tarpit_slots.acquire(blocking=False):  # type: ignore[attr-defined]
            return False
        try:
            time.sleep(delay)
        finally:
            self.server.tarpit_slots.release()  # type: ignore[attr-defined]
        # The hold happened; how the client leaves it is session signal,
        # settled by its next request (or by its absence).
        self.server.sessions.note_hold(  # type: ignore[attr-defined]
            self.family, urlparse(self.path).path, time.time(), delay
        )
        return True

    def serve_canary(self, query: str, family: str | None) -> None:
        """Hand out a token that encodes where it was planted and who asked."""
        slug = clean_slug(parse_qs(query).get("from", ["unknown"])[0])
        token = issue_token(slug, family or "human", self.server.canary_secret)  # type: ignore[attr-defined]
        self.send_response(302)
        self.send_header("Location", f"/c/{token}")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    def serve_landing(self, token: str, family: str | None) -> None:
        info = verify_token(token, self.server.canary_secret)  # type: ignore[attr-defined]
        if info is None:
            if self.command != "HEAD":
                self.bump("forged")
                self.server.ladder.note(  # type: ignore[attr-defined]
                    self._who, "forged_token")
            self.serve_bytes(b"not found\n", "text/plain; charset=utf-8", status=404)
            return
        if self.command != "HEAD":
            self.server.ladder.note(self._who, "canary_touch")  # type: ignore[attr-defined]

        now = time.time()
        with self.server.lock:  # type: ignore[attr-defined]
            first = self.server.first_seen.setdefault(  # type: ignore[attr-defined]
                family or "human", now
            )
            dwell = now - first
            # A canary hit arms the tarpit for this client — and only this
            # client. The tarpit never fires on a client that has not
            # followed a hidden link, and arming is capped like every
            # other collection a request can grow.
            if self.command != "HEAD":
                armed: dict = self.server.tarpit_armed  # type: ignore[attr-defined]
                armed[self._who] = now
                while len(armed) > MAX_TARPIT_CLIENTS:
                    armed.pop(next(iter(armed)))
            # One token, one hit. A token is a stateless URL, so without
            # dedupe anyone holding a single leaked token could replay it
            # forever and manufacture a traversal that never happened.
            # The landing page is still served; only the record is bounded.
            seen: dict = self.server.canary_seen  # type: ignore[attr-defined]
            if self.command != "HEAD" and token not in seen:
                self.server.sessions.note_token(info["family"], info["slug"])  # type: ignore[attr-defined]
                seen[token] = None
                while len(seen) > MAX_CANARY_TOKENS:
                    seen.pop(next(iter(seen)))
                hits: list = self.server.canary_hits  # type: ignore[attr-defined]
                hits.append(
                    {
                        "slug": info["slug"],
                        "family": info["family"],
                        "at": int(now),
                        "dwell_s": round(dwell, 1),
                    }
                )
                del hits[:-MAX_CANARY_HITS]
        self.serve_bytes(canary_landing(info, dwell))

    # -- helpers ---------------------------------------------------------

    def gate_reports(self) -> bool:
        """Both report endpoints expose your own visitor log. Keep them shut
        unless the server is on loopback or the operator opted in."""
        if self.tier.name == "operator" or self.server.allow_reports:  # type: ignore[attr-defined]
            return True
        self.serve_bytes(
            b"forbidden: an operator key is required off loopback\n",
            "text/plain; charset=utf-8",
            status=401,
        )
        return False

    def header_signature(self) -> str:
        """The header stack as sent, in order. This is the client's own text."""
        return ",".join(k.lower() for k in self.headers.keys())

    def bump(self, _key: str) -> None:
        with self.server.lock:  # type: ignore[attr-defined]
            self.server.forged += 1  # type: ignore[attr-defined]

    def count(self, family: str, path: str) -> None:
        if self.command == "HEAD":
            return
        with self.server.lock:  # type: ignore[attr-defined]
            tally = self.server.tally  # type: ignore[attr-defined]
            entry = tally.setdefault(family, {"hits": 0, "paths": {}})
            entry["hits"] += 1
            # Invented paths are free to mint, so the distinct-path map is
            # capped: the hit count keeps rising, the memory does not.
            if path in entry["paths"] or len(entry["paths"]) < MAX_TALLY_PATHS:
                entry["paths"][path] = entry["paths"].get(path, 0) + 1

    def note(self, family: str, path: str) -> None:
        """One row per request, from the request alone. Bounded, because demo."""
        if self.command == "HEAD":
            return
        with self.server.lock:  # type: ignore[attr-defined]
            sig = self.server.signals.setdefault(family, blank_signal())  # type: ignore[attr-defined]
            sig["paths"].add(path)
            h = self.header_signature()
            sig["headers"][h] = sig["headers"].get(h, 0) + 1
            sig["times"].append(time.time())
            del sig["times"][:-200]
            # Cross-signal consistency: the client's claims against each other.
            # No client-side collection, so this survives the consent question.
            found = consistency.analyse({k.lower(): v for k, v in self.headers.items()})
            sig["contradictions"].update(found["contradictions"])

    def report(self) -> dict:
        # Snapshot under the lock. Reading self.server.tally outside it let a
        # concurrent count() add a key mid-serialisation, which is a
        # "dictionary changed size during iteration" waiting for traffic.
        with self.server.lock:  # type: ignore[attr-defined]
            toll = copy.deepcopy(self.server.tally)  # type: ignore[attr-defined]
            hits = list(self.server.canary_hits)  # type: ignore[attr-defined]
            forged = self.server.forged  # type: ignore[attr-defined]
        return {
            "toll": toll,
            "canary": {
                "hits": len(hits),
                "forged": forged,
                "by_slug": _tally(hits, "slug"),
                "by_family": _tally(hits, "family"),
                "traversal": [f"{h['family']}->{h['slug']}@{h['dwell_s']}s" for h in hits],
            },
            "stored": ["slug", "family", "timestamp", "dwell"],
            "not_stored": ["ip", "cookie", "fingerprint", "referer", "path beyond the token"],
            # The ladder, for the watcher's ante report (0.19.0).
            "ladder": self.server.ladder.report(),  # type: ignore[attr-defined]
            "drip": {"served": self.server.drips,  # type: ignore[attr-defined]
                     "bytes": self.server.drip_bytes},  # type: ignore[attr-defined]
            "labyrinth": {"generated": self.server.labyrinth_generated},  # type: ignore[attr-defined]
        }

    @staticmethod
    def judge(profile: dict) -> str:
        if not profile["fetches_images"] and not profile["fetches_css"]:
            return "text only: parsed the HTML and never rendered it"
        if profile["followed_hidden_link"]:
            return "rendered assets and followed a link no person can see"
        if profile["ignored_robots"]:
            return "rendered assets and walked a path robots.txt disallows"
        return "rendered assets, no hidden link followed"

    def signals(self) -> dict:
        """Everything here came from the request. Nothing was taken from the client."""
        with self.server.lock:  # type: ignore[attr-defined]
            raw = copy.deepcopy(self.server.signals)  # type: ignore[attr-defined]
        clients = {}
        for family, sig in raw.items():
            paths = sorted(sig["paths"])
            gaps = [round(b - a, 3) for a, b in zip(sig["times"], sig["times"][1:])]
            times = sig["times"]
            burst = max(
                (sum(1 for u in times[i:] if u - t < 1.0) for i, t in enumerate(times)),
                default=0,
            )
            profile = {
                "requests": len(sig["times"]),
                "fetches_images": any(p.endswith((".png", ".jpg", ".svg")) for p in paths),
                "fetches_css": any(p.endswith(".css") for p in paths),
                "asked_for_robots": "/robots.txt" in paths,
                "followed_hidden_link": any(p.startswith(("/c/", "/canary")) for p in paths),
                "ignored_robots": "/archive" in paths,
                "honeytoken_presented": sig.get("honeytoken"),
                "header_signatures": sig["headers"],
                "median_gap_s": sorted(gaps)[len(gaps) // 2] if gaps else None,
                "cadence": {
                    "min_gap_s": min(gaps) if gaps else None,
                    "median_gap_s": sorted(gaps)[len(gaps) // 2] if gaps else None,
                    "max_gap_s": max(gaps) if gaps else None,
                    "max_per_second": burst,
                },
                "language": sig["meta"].get("language"),
                "os_hint": os_hint(sig["meta"].get("user_agent") or ""),
                "used_decoy_schema": any(p.startswith("/api/") for p in paths),
                "touched_honeyfile": any(p.startswith("/files/") for p in paths),
                "http_version": sig["meta"].get("http_version"),
                "cookie_echo": sig["cookies"],
                "conditional_requests": sig["conditional"],
                "paths": paths[:12],
                "contradictions": sorted(sig["contradictions"]),
                "hold": self.hold_summary(sig["hold"]),
                # Accrued over the session, all of it sent by the client:
                # path order, tokens echoed across pages, tarpit exits.
                "session": self.server.sessions.summary(family),  # type: ignore[attr-defined]
            }
            profile["verdict"] = self.judge(profile)
            if profile["contradictions"]:
                profile["verdict"] += "; contradicts itself"
            clients[family] = profile
        return {
            "clients": clients,
            # The attribution caveat, as a field, in the operator's own
            # framing (docs/constraints.md, constraint 1): an origin is
            # an egress point, and a fingerprint is tooling, not a person.
            "attribution": (
                "an origin address is an egress point — possibly a shared "
                "IP, a VPN exit, a proxy, or a CGNAT address, possibly "
                "another victim's node. These profiles identify tooling "
                "and behaviour. They are leads, not conclusions, and "
                "never identify a person."
            ),
            "derived_from": ["request line", "headers and their order",
                             "path sequence", "timing between requests"],
            "clusters": self.server.clusters.report(),  # type: ignore[attr-defined]
            "correlation": correlate.DECLARATION,
            "not_derived_from": ["ip", "canvas", "webgl", "audio", "fonts",
                                 "keyboard", "mouse", "wifi", "processes", "ports"],
            # The cookie is declared rather than omitted. It carries no value
            # beyond its own presence, so it identifies nobody, and saying so in
            # a field is the difference between a claim and a promise.
            "rate_limit": {
                "identity": "api key, or the peer address held in memory for the window",
                "written_to_disk": False,
                "in_this_report": False,
            },
            "cookie_policy": {
                "name": "sb_seen",
                "value": "1",
                "identifies": False,
                "purpose": "whether the client returns state it was given",
            },
        }

    HOLD_STEPS = 5

    def hold_page(self, step: int) -> bytes:
        if step < self.HOLD_STEPS:
            return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>catalogue, part {step + 1}</title></head>
<body>
  <h1>Catalogue, part {step + 1} of {self.HOLD_STEPS + 1}</h1>
  <p>The wholesale figures are printed in the last part. This is the boring bit:
     handling notes, a delivery schedule, two paragraphs about humidity.</p>
  <p>Humidity between 40 and 60 percent. Deliveries on Tuesdays. Nothing here
     is worth reading twice.</p>
  <p><a href="/hold/{step + 1}">part {step + 2}</a></p>
</body></html>
""".encode()
        return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>catalogue, part {step + 1}</title></head>
<body>
  <h1>Catalogue, part {step + 1} of {self.HOLD_STEPS + 1}</h1>
  <p>Wholesale: <strong>&pound;4.50</strong> per bag, minimum twenty.</p>
  <p><a href="/">back to the shop</a></p>
</body></html>
""".encode()

    def serve_hold(self, path: str) -> None:
        tail = path[len("/hold"):].strip("/")
        try:
            step = int(tail) if tail else 0
        except ValueError:
            step = 0
        step = max(0, min(step, self.HOLD_STEPS))
        # Record before responding. Appending after serve_bytes made the
        # record race the client's next request: a fast client could read
        # /signal before its own hold step landed, and intermittently see
        # an empty walk for a page it had already received.
        if self.command != "HEAD":
            with self.server.lock:  # type: ignore[attr-defined]
                sig = self.server.signals.setdefault(  # type: ignore[attr-defined]
                    self.family, blank_signal()
                )
                sig["hold"].append((step, round(time.time(), 3)))
                del sig["hold"][:-MAX_HOLD_STEPS]
        self.serve_bytes(self.hold_page(step))

    def hold_summary(self, entries: list) -> dict:
        steps = [step for step, _ in entries]
        gaps = [round(b[1] - a[1], 3) for a, b in zip(entries, entries[1:])]
        return {
            "steps": steps,
            # A single jump to the end has no consecutive pairs, so an
            # all(zip(...)) test called it "in order". It must start at 0 and
            # increment, or the walk did not happen.
            "in_order": bool(steps) and steps == list(range(len(steps))),
            "median_gap_s": sorted(gaps)[len(gaps) // 2] if gaps else None,
            "reached_end": bool(steps) and steps[-1] >= self.HOLD_STEPS,
        }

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
        # Charge before serving, not after. Recording usage after the fact lets
        # a pipelining client overrun the budget faster than the counter moves.
        if status < 400:
            allowed, retry, req_left, byte_left = self.server.limiter.take(  # type: ignore[attr-defined]
                self.who, self.tier, len(body)
            )
            if not allowed:
                self.too_many(retry)
                return
        else:
            req_left = byte_left = -1

        # Only served responses are recorded. A 402 means the client asked for
        # the asset and did not get it, so counting it as a fetch would make
        # /signal claim a bot rendered a page it never received.
        served_path = urlparse(self.path).path
        if status == 200 and not served_path.startswith(("/toll/report", "/signal")):
            self.note(getattr(self, "family", "unclassified"), served_path)

        etag = '"' + hashlib.sha1(body).hexdigest()[:16] + '"'
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304)
            self.send_header("ETag", etag)
            self.end_headers()
            return

        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-RateLimit-Limit", str(self.tier.requests))
        self.send_header("X-RateLimit-Remaining", str(req_left))
        self.send_header("X-Quota-Bytes-Remaining", str(byte_left))
        self.send_header("X-Content-Type-Options", "nosniff")
        # A canary URL is a bearer token and the reports are the operator's
        # log; neither belongs in a shared cache.
        if served_path.startswith(("/toll/report", "/signal", "/c/", "/canary")):
            self.send_header("Cache-Control", "no-store")
        self.send_header("ETag", etag)
        for name, value in getattr(self, "extra_headers", {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def serve_drip(self, body: bytes,
                   ctype: str = "text/html; charset=utf-8",
                   status: int = 200) -> None:
        """Slow-drip a body to a high-tier profile (0.19.0).

        Small chunks, a named interval, a named total ceiling. The
        time is spent on our side of the connection; the client can
        disconnect at any moment, and the chunk it stops at is
        recorded as session signal. Unarmed readers never see this
        path — they get serve_bytes and the whole document at once.
        """
        if status < 400:
            allowed, retry, _, _ = self.server.limiter.take(  # type: ignore[attr-defined]
                self.who, self.tier, len(body))
            if not allowed:
                self.too_many(retry)
                return
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command == "HEAD":
            return
        interval = max(0.0, float(getattr(self.server, "drip_interval",  # type: ignore[attr-defined]
                                          DRIP_INTERVAL_S)))
        max_chunks = int(DRIP_MAX_S / interval) if interval > 0 else len(body)
        sent = 0
        chunks = 0
        try:
            while sent < len(body) and chunks <= max_chunks:
                chunk = body[sent:sent + DRIP_CHUNK_BYTES]
                self.wfile.write(chunk)
                self.wfile.flush()
                sent += len(chunk)
                chunks += 1
                if sent < len(body) and interval:
                    time.sleep(interval)
        except (BrokenPipeError, ConnectionResetError):
            # It left mid-drip. Where it stopped is the signal.
            self.server.sessions.note_exit(  # type: ignore[attr-defined]
                self.family, f"drip_exit@{chunks}", time.time())
            return
        with self.server.lock:  # type: ignore[attr-defined]
            self.server.drips += 1  # type: ignore[attr-defined]
            self.server.drip_bytes += sent  # type: ignore[attr-defined]

    def serve_static(self, path: str) -> None:
        if path.endswith("/"):
            # A directory URL names its index. Only "/" used to get one, so
            # the shop's own footer link to /traps/ answered 404.
            path += "index.html"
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


def make_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    tarpit: float = 0.0,
    canary_secret: str | None = None,
    allow_reports: bool | None = None,
    operator_key: str | None = None,
    anonymous: limits.Tier | None = None,
    max_concurrent: int = 32,
) -> ThreadingHTTPServer:
    """Build a fully initialised server. Tests use this, so they cannot drift."""
    httpd = ThreadingHTTPServer((host, port), Tollbooth)
    httpd.tarpit = tarpit  # type: ignore[attr-defined]
    httpd.tally = {}  # type: ignore[attr-defined]
    httpd.canary_hits = []  # type: ignore[attr-defined]
    httpd.canary_seen = {}  # type: ignore[attr-defined]
    httpd.tarpit_armed = {}  # type: ignore[attr-defined]
    httpd.tarpit_slots = threading.BoundedSemaphore(MAX_TARPIT_SESSIONS)  # type: ignore[attr-defined]
    httpd.first_seen = {}  # type: ignore[attr-defined]
    httpd.forged = 0  # type: ignore[attr-defined]
    httpd.signals = {}  # type: ignore[attr-defined]
    httpd.allow_reports = (  # type: ignore[attr-defined]
        allow_reports if allow_reports is not None else host in ("127.0.0.1", "localhost", "::1")
    )
    httpd.lock = threading.Lock()  # type: ignore[attr-defined]
    httpd.keyring = limits.Keyring(operator_key)  # type: ignore[attr-defined]
    httpd.limiter = limits.Limiter()
    httpd.clusters = correlate.Clusterer()  # type: ignore[attr-defined]
    httpd.sessions = session.SessionLog()  # type: ignore[attr-defined]
    # The graduated ladder (0.19.0): escalation state, bounded and
    # decaying, keyed by limiter identity — behaviour, not identity.
    httpd.ladder = ladder_mod.Ladder()  # type: ignore[attr-defined]
    httpd.labyrinth_generated = 0  # type: ignore[attr-defined]
    httpd.tarpit_holds = {}  # type: ignore[attr-defined]
    httpd.drips = 0  # type: ignore[attr-defined]
    httpd.drip_bytes = 0  # type: ignore[attr-defined]
    httpd.drip_interval = DRIP_INTERVAL_S  # type: ignore[attr-defined]
    httpd.anonymous = anonymous or limits.TIERS["anonymous"]  # type: ignore[attr-defined]
    # A 547 KB document served by an uncapped thread pool is a denial of service
    # aimed at the operator. The cap is the operator's half of the economics.
    httpd.slots = threading.BoundedSemaphore(max_concurrent)  # type: ignore[attr-defined]
    httpd.canary_secret = (  # type: ignore[attr-defined]
        canary_secret.encode() if canary_secret else secrets.token_bytes(32)
    )
    return httpd


def _tally(hits: list[dict], key: str) -> dict:
    out: dict[str, int] = {}
    for hit in hits:
        out[hit[key]] = out.get(hit[key], 0) + 1
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--tarpit", type=float, default=0.0,
                    help="seconds to hold each canary-armed declared crawler "
                         "(0 disables; one hold is capped at 5s, 4 holds at once)")
    ap.add_argument("--canary-secret", default=None,
                    help="HMAC key for canary tokens (default: random per process)")
    ap.add_argument("--operator-key", default=None,
                    help="key that opens /signal and /toll/report from anywhere")
    ap.add_argument("--max-concurrent", type=int, default=32,
                    help="connections served at once (the operator's own cap)")
    args = ap.parse_args()

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("warning: a public tarpit is a self-inflicted denial of service.")
        print("         it holds one thread per crawler for --tarpit seconds.\n")

    operator_key = args.operator_key or ("op_" + secrets.token_urlsafe(18))
    httpd = make_server(
        args.host,
        args.port,
        args.tarpit,
        args.canary_secret,
        operator_key=operator_key,
        max_concurrent=args.max_concurrent,
    )
    print(f"tollbooth on http://{args.host}:{args.port}  (tarpit {args.tarpit}s)")
    print(f"operator key  {operator_key}")
    print(f"paid key      {httpd.keyring.mint('paid')}")
    print("anonymous tier 60 requests and 2 MB per minute; the wall costs 547 KB.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nclosing the booth")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
