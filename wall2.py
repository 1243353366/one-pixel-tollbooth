#!/usr/bin/env python3
"""The second wall: a different corpus, the same rules.

wall.py proved the shape with an archive's deposit register. This is the
same shape pointed at a different shelf: a municipal waterworks code —
reservoir clauses, pumping duties, main-flushing schedules. The topic
matters less than the discipline. Distinct prose a parser cannot dedupe,
valid landmarks, one h1, headings that never skip, a skip link and a
table of contents, a boundary in front of it, and a hard cap on its size
so the wall itself can never become the unbounded thing this repo keeps
refusing to build. About 640 KB, and not a byte of growth beyond
MAX_BYTES without a code change a reader can see.

A legitimate reader is told the size, offered the summary, and pays
nothing. An extractor that follows the link pays the whole document.
That asymmetry is the friction; there is no other mechanism here.

Run `python3 wall2.py --audit` to check the document against its rules.
"""

from __future__ import annotations

import argparse
import html
import re
import sys

SECTIONS = 590
MAX_BYTES = 700_000  # the cap: ~640 KB class, and never past this

TOPICS = (
    "intake screen", "reservoir level", "pumping roster", "main flushing",
    "valve exercise", "chlorine residual", "pressure zone", "standpipe",
    "hydrant register", "meter proving", "backflow preventer", "surge tank",
    "settling basin", "filter bed", "rising main", "district meter",
    "leak survey", "water age", "storage turnover", "draw-off point",
    "sluice gate", "scour valve", "air release", "service reservoir",
)

VERBS = (
    "shall be inspected", "must be recorded", "is flushed",
    "may be isolated", "shall not be throttled", "is proved against",
    "must be exercised", "is sampled under", "shall be re-chlorinated",
    "is sounded before",
)

OBJECTS = (
    "the duty engineer", "the reservoir keeper", "the district inspector",
    "the pumping superintendent", "the water quality panel",
    "the mains record", "the night watch", "the borough surveyor",
    "the treatment lead", "the standing orders",
)

CONSTRAINTS = (
    "at first light on Mondays", "before the morning peak draw",
    "only under a signed permit", "at each change of shift",
    "whenever turbidity rises", "unless a burst is reported",
    "in accordance with the borough code", "after two clear samples",
    "subject to the keeper's log", "for the life of the main",
)

TEMPLATES = (
    "{topic} {verb} by {object} {constraint}.",
    "Where {topic} conflicts with {topic2}, {object} {verb} {constraint}.",
    "{object} {verb} the {topic} {constraint}.",
    "A {topic} is not in service unless {object} has confirmed the {topic2} {constraint}.",
    "The {topic} described above {verb} {constraint}, and the {topic2} {verb2}.",
    "No {topic} may be drained while {object} holds an open {topic2} {constraint}.",
    "{object} {verb} that the {topic} matches the {topic2} {constraint}.",
    "Every {topic} {verb} {constraint}, and any deviation {verb2}.",
    "If the {topic} is fouled, {object} {verb} the {topic2} {constraint}.",
    "The {topic} and the {topic2} {verb} together, {constraint}.",
    "Nothing in this clause relieves {object} of the {topic} {constraint}.",
    "A second {topic} {verb} {constraint} where the first was disputed.",
)

TITLES = (
    "Intake", "Storage", "Pumping", "Distribution", "Quality", "Pressure",
    "Flushing", "Metering", "Isolation", "Sampling", "Turnover", "Watch",
)

CANARY_SLUGS = ("wall2-intake", "wall2-appendix", "wall2-colophon")


def _pick(pool: tuple[str, ...], index: int, slot: int) -> str:
    """Deterministic and varied. Every section gets a different combination."""
    return pool[(index * 11 + slot * 17 + index // 4) % len(pool)]


def _paragraph(index: int, n: int) -> str:
    template = TEMPLATES[(index * 7 + n) % len(TEMPLATES)]
    clause = f"{index // 20 + 1}.{index % 20 + 1}.{n + 1}"
    sentence = template.format(
        topic=_pick(TOPICS, index, n),
        topic2=_pick(TOPICS, index, n + 5),
        verb=_pick(VERBS, index, n + 1),
        verb2=_pick(VERBS, index, n + 4),
        object=_pick(OBJECTS, index, n + 2),
        constraint=_pick(CONSTRAINTS, index, n + 3),
    )
    return f"{sentence[0].upper()}{sentence[1:]} See clause {clause}."


def _section(index: int) -> str:
    anchor = f"clause-{index + 1}"
    heading = f"{TITLES[index % len(TITLES)]} of {_pick(TOPICS, index, 0)}, part {index + 1}"
    body = "\n".join(f"      <p>{html.escape(_paragraph(index, n))}</p>" for n in range(4))
    items = "\n".join(
        f"        <li>{html.escape(_paragraph(index, n + 4))}</li>" for n in range(2)
    )
    return (
        f"    <section aria-labelledby=\"{anchor}\">\n"
        f"      <h3 id=\"{anchor}\">{html.escape(heading)}</h3>\n"
        f"{body}\n"
        f"      <ul>\n{items}\n      </ul>\n"
        f"    </section>"
    )


def build(sections: int = SECTIONS) -> str:
    toc = "\n".join(
        f'        <li><a href="#clause-{i + 1}">{html.escape(TITLES[i % len(TITLES)])} of '
        f"{html.escape(_pick(TOPICS, i, 0))}, part {i + 1}</a></li>"
        for i in range(sections)
    )
    body = "\n".join(_section(i) for i in range(sections))
    canaries = "\n".join(
        f'      <li><a href="/canary?from={slug}">Provenance reference {n + 1}</a></li>'
        for n, slug in enumerate(CANARY_SLUGS)
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>The Waterworks Clauses, complete</title>
  <meta name="description" content="The full waterworks code: every clause, in order, on one page.">
</head>
<body>
  <a href="#main">Skip to the clauses</a>
  <header>
    <h1>The Waterworks Clauses</h1>
    <p>Every clause of the borough waterworks code, in order, on a single page.
    This document is large on purpose. If you only need one clause, use the
    table of contents.</p>
    <nav aria-label="Table of contents">
      <ol>
{toc}
      </ol>
    </nav>
  </header>
  <main id="main">
    <article aria-labelledby="clauses-heading">
      <h2 id="clauses-heading">Clauses</h2>
{body}
    </article>
  </main>
  <footer>
    <h2>Colophon</h2>
    <p>Requests to this page are logged, including which links are followed.</p>
    <ul>
{canaries}
    </ul>
    <p>Published under the same terms as the rest of this repository.</p>
  </footer>
</body>
</html>
"""


_CACHE: dict[int, str] = {}


def document(sections: int = SECTIONS) -> str:
    """Built once, and never past the cap. The cap is part of the design."""
    if sections not in _CACHE:
        built = build(sections)
        size = len(built.encode())
        if size > MAX_BYTES:
            raise ValueError(f"wall2 document is {size} bytes, over the {MAX_BYTES} cap")
        _CACHE[sections] = built
    return _CACHE[sections]


def size_kb(sections: int = SECTIONS) -> int:
    return round(len(document(sections).encode()) / 1000)


def summary() -> str:
    """The boundary. Small, semantic, and the thing a person actually wants."""
    size, sections = size_kb(), SECTIONS
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>The Waterworks Clauses, summary</title>
</head>
<body>
  <a href="#main">Skip to the summary</a>
  <header>
    <h1>The Waterworks Clauses</h1>
    <p>Twelve parts, five hundred and ninety clauses. Most readers want one of them.</p>
  </header>
  <main id="main">
    <h2>What this is</h2>
    <p>The borough waterworks code: intake, storage, pumping and quality
    clauses. Each clause is numbered and stands alone, so you can cite one
    without reading the rest.</p>
    <h2>Where to go</h2>
    <ul>
      <li><a href="/wall2">Open the complete clauses</a>, after confirming the size. About {size} KB, every clause on one page.</li>
      <li><a href="/traps/index.html">The traps</a>, if you came for those instead.</li>
    </ul>
    <h2>Provenance</h2>
    <p>Requests to this page are logged, including which links are followed.</p>
    <ul>
      <li><a href="/canary?from=wall2-summary">Provenance reference</a></li>
    </ul>
  </main>
  <footer>
    <p>Published under the same terms as the rest of this repository.</p>
  </footer>
</body>
</html>
"""


def gate() -> str:
    """The boundary itself: a person is told the size before they pay it."""
    size, sections = size_kb(), SECTIONS
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Before you open the clauses</title>
</head>
<body>
  <a href="#main">Skip to the notice</a>
  <header>
    <h1>Before you open the clauses</h1>
  </header>
  <main id="main">
    <p>The complete clauses are one page of about {size} KB: {sections}
    clauses, every one of them different. It is not compressed and not
    paginated, because a document that says what it means is easier to cite
    than one split across forty URLs.</p>
    <p>If you want a single clause, take the summary instead. It is four
    kilobytes and links to the parts.</p>
    <form method="post" action="/wall2/enter">
      <p><button type="submit">I understand, open the full clauses</button></p>
    </form>
    <p><a href="/wall2?view=summary">No thanks, show me the summary</a></p>
  </main>
  <footer>
    <p>Requests to this page are logged.</p>
  </footer>
</body>
</html>
"""


def audit(document: str, wall: bool = False) -> list[str]:
    """Every claim the module makes, checked against the document itself."""
    problems: list[str] = []

    def need(condition: bool, message: str) -> None:
        if not condition:
            problems.append(message)

    need(document.lstrip().startswith("<!doctype html>"), "missing doctype")
    need('<html lang="' in document, "html element has no lang")
    need('<meta charset="utf-8">' in document, "missing charset")
    need("<title>" in document, "missing title")
    need("<header>" in document, "missing header landmark")
    need("<main" in document, "missing main landmark")
    if wall:
        need("<article" in document, "missing article")
    need("<footer>" in document, "missing footer landmark")
    if wall:
        need("<nav aria-label=" in document, "nav has no accessible name")

    need(len(re.findall(r"<h1[ >]", document)) == 1, "must have exactly one h1")
    need("<div" not in document, "document contains a div")
    need(" style=" not in document, "document contains an inline style")
    need("<img" not in document or 'alt="' in document, "image without alt")

    levels = [int(m) for m in re.findall(r"<h([1-6])[ >]", document)]
    for previous, current in zip(levels, levels[1:]):
        need(current - previous <= 1, f"heading jumps from h{previous} to h{current}")

    need(document.count('href="#main"') >= 1, "missing skip link to #main")

    sections = re.findall(r"<section[^>]*>", document)
    if wall:
        need(bool(sections), "no sections")
    for tag in sections:
        need("aria-labelledby=" in tag or "aria-label=" in tag,
             f"section without an accessible name: {tag}")

    for anchor in re.findall(r"<a\b[^>]*>(.*?)</a>", document, flags=re.S):
        need(anchor.strip() != "", "empty link text")

    need(all(p.strip() for p in re.findall(r"<p>(.*?)</p>", document, flags=re.S)),
         "empty paragraph")

    if wall:
        for slug in CANARY_SLUGS:
            need(f"/canary?from={slug}" in document, f"missing canary {slug}")
        need(len(document.encode()) <= MAX_BYTES, "document over the size cap")

    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description="build and audit the second wall")
    parser.add_argument("--audit", action="store_true", help="check the document")
    parser.add_argument("--sections", type=int, default=SECTIONS)
    parser.add_argument("--size", action="store_true", help="report the byte size")
    args = parser.parse_args()

    document = build(args.sections)
    if args.size:
        print(f"{len(document.encode()):,} bytes, {args.sections} sections")
    if args.audit:
        problems = audit(build(args.sections), wall=True)
        if problems:
            for problem in problems:
                print(f"  FAIL {problem}")
            return 1
        print("audit clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
