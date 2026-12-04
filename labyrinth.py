"""The labyrinth: decoy structure that generates itself, within caps.

Behind the honeypot gate there is no archive, no admin, no schema —
but there is a building that looks like all three, generated page by
page from the wall corpora. Every page is canary-laced and links
deeper. The longer an extractor crawls it, the more parser budget it
burns and the longer its recorded path sequence gets.

The bounds are the design: depth is capped, page size is capped, the
number of pages generated is capped (past the cap, the labyrinth
serves its summary and stops growing), and generation is
deterministic — the same path always renders the same page, so the
structure costs us no stored state at all. A human never needs to
enter; every page carries the way out, to the summary, in plain sight.
How deep the links go depends on the visitor's ladder tier: worse
behaviour is offered a deeper building.
"""

from __future__ import annotations

import hashlib
import html

import honeytokens
import wall
import wall2

MAX_DEPTH = 8
MAX_PAGE_BYTES = 6000
MAX_GENERATED = 1000
SECTIONS = ("archive", "admin", "schema")
WORDS = (wall.TOPICS + wall.VERBS + wall.OBJECTS + wall.CONSTRAINTS
         + wall2.TOPICS + wall2.VERBS + wall2.OBJECTS + wall2.CONSTRAINTS)


def depth_of(path: str) -> int:
    parts = [p for p in path.split("/") if p]
    return max(0, len(parts) - 1)  # /labyrinth/<section>/... -> depth


def max_depth_for_tier(tier: int) -> int:
    """Tier 0 is offered the lobby; worse profiles, the building."""
    return min(MAX_DEPTH, 2 + tier * 2)


def _seed(path: str) -> int:
    return int(hashlib.sha256(path.encode("utf-8")).hexdigest()[:8], 16)


def _words(seed: int, count: int) -> str:
    out = []
    state = seed or 1
    for _ in range(count):
        state = (state * 1103515245 + 12345) % (2 ** 31)
        out.append(WORDS[state % len(WORDS)])
    return " ".join(out)


def page(path: str, canary_href: str, tier: int,
         generated_so_far: int) -> tuple[int, bytes]:
    """Render one labyrinth page. Returns (status, body)."""
    depth = depth_of(path)
    parts = [p for p in path.split("/") if p]
    section = parts[1] if len(parts) > 1 else "archive"
    if section not in SECTIONS:
        section = "archive"
    seed = _seed(path)
    deeper_allowed = depth < max_depth_for_tier(tier)
    links = []
    if deeper_allowed and generated_so_far < MAX_GENERATED:
        for index in range(3):
            child = f"{path.rstrip('/')}/node-{seed % 997 + index}"
            links.append(f'<li><a href="{child}">{section} annex '
                         f"{seed % 997 + index}</a></li>")
    token = honeytokens.issue("labyrinth")
    body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{html.escape(section)} annex — internal</title></head>
<body>
<h1>{html.escape(section)} annex {seed % 997}</h1>
<p>{_words(seed, 90)}</p>
<p>{_words(seed + 7, 90)}</p>
<p>Service credential for this annex: <code>{token}</code></p>
<ul>{''.join(links)}</ul>
<p><a href="{canary_href}">annex index (full)</a></p>
<p><a href="/labyrinth/summary">Summary of this structure</a> — the way
out, in plain sight: this building is generated decoy structure, it
contains no records, and crawling it is logged.</p>
</body></html>"""
    encoded = body.encode("utf-8")
    if len(encoded) > MAX_PAGE_BYTES:
        encoded = encoded[:MAX_PAGE_BYTES]
    return 200, encoded


def summary() -> bytes:
    text = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>labyrinth summary</title>
</head><body>
<h1>The labyrinth, summarised</h1>
<p>Generated decoy structure: at most {MAX_DEPTH} levels deep, pages of
at most {MAX_PAGE_BYTES} bytes, at most {MAX_GENERATED} pages generated.
Every page is canary-laced, every credential in it is a honeytoken
valid nowhere else, and crawling it is logged as a path sequence.
There are no records here. This summary is the whole building, honestly
described — the same offer the walls make.</p>
<p><a href="/">Back to the shop</a></p>
</body></html>"""
    return text.encode("utf-8")
