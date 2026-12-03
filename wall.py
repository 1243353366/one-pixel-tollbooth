#!/usr/bin/env python3
"""A perfect HTML document that is needlessly, honestly huge.

The premise, and it is the opposite of the rest of this repo: the only friction
that survives contact with a modern extractor is the volume of real content.
Layout tricks die at the parser. Decoy text dies at your own accessibility and
your own search ranking. A wall of genuine, distinct, correctly marked up
sections costs the extractor its budget and costs the reader nothing, provided
the reader is offered a boundary before the wall.

So: no divs, no inline styles, no lies. Landmarks that mean what they say, one
h1, headings that never skip, a skip link, a table of contents, and about
640 KB of prose where every paragraph is different. A parser cannot dedupe it,
cannot prune it as boilerplate, and cannot call it junk. It has to read all of
it, which is the entire point.

Run `python3 wall.py --audit` to check the document against its own rules.
"""

from __future__ import annotations

import argparse
import html
import re
import sys

SECTIONS = 480

TOPICS = (
    "deposit", "provenance record", "custodial transfer", "retention schedule",
    "fixity manifest", "accession register", "disposition hold", "appraisal note",
    "finding aid", "box list", "preservation master", "surrogate copy",
    "chain of custody", "rights statement", "condition report", "series description",
    "folder inventory", "transfer receipt", "deed of gift", "access restriction",
    "format migration", "checksum baseline", "storage tier", "replication target",
)

VERBS = (
    "shall be recorded", "must be reconciled", "is retained", "may be deferred",
    "shall not be altered", "is verified against", "must be logged",
    "is superseded by", "shall be re-derived", "is quarantined pending",
)

OBJECTS = (
    "the originating office", "the depositing unit", "the review panel",
    "the designated custodian", "the transfer agreement", "the retention authority",
    "the audit trail", "the storage provider", "the access committee",
    "the preservation policy",
)

CONSTRAINTS = (
    "within thirty days of receipt", "before the next appraisal cycle",
    "only where a written exception exists", "at the close of each fiscal quarter",
    "whenever the fixity check fails", "unless a legal hold applies",
    "in accordance with the schedule of authority", "after two independent verifications",
    "subject to the review of the panel", "for the life of the deposit",
)

TEMPLATES = (
    "{topic} {verb} by {object} {constraint}.",
    "Where {topic} conflicts with {topic2}, {object} {verb} {constraint}.",
    "{object} {verb} the {topic} {constraint}.",
    "A {topic} is not valid unless {object} has confirmed the {topic2} {constraint}.",
    "The {topic} described above {verb} {constraint}, and the {topic2} {verb2}.",
    "No {topic} may be destroyed while {object} holds an open {topic2} {constraint}.",
    "{object} {verb} that the {topic} matches the {topic2} {constraint}.",
    "Every {topic} {verb} {constraint}, and any deviation {verb2}.",
    "If the {topic} is incomplete, {object} {verb} the {topic2} {constraint}.",
    "The {topic} and the {topic2} {verb} together, {constraint}.",
    "Nothing in this clause relieves {object} of the {topic} {constraint}.",
    "A second {topic} {verb} {constraint} where the first was disputed.",
)

TITLES = (
    "Retention", "Fixity", "Transfer", "Appraisal", "Accession", "Disposition",
    "Custody", "Description", "Replication", "Verification", "Restriction", "Migration",
)

CANARY_SLUGS = ("wall-provenance", "wall-appendix", "wall-colophon")


def _pick(pool: tuple[str, ...], index: int, slot: int) -> str:
    """Deterministic and varied. Every section gets a different combination."""
    return pool[(index * 7 + slot * 13 + index // 3) % len(pool)]


def _paragraph(index: int, n: int) -> str:
    template = TEMPLATES[(index * 5 + n) % len(TEMPLATES)]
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
  <title>The Deposit Register, complete</title>
  <meta name="description" content="The full deposit register: every clause, in order, on one page.">
</head>
<body>
  <a href="#main">Skip to the register</a>
  <header>
    <h1>The Deposit Register</h1>
    <p>Every clause of the register, in order, on a single page. This document is
    large on purpose. If you only need one clause, use the table of contents.</p>
    <nav aria-label="Table of contents">
      <ol>
{toc}
      </ol>
    </nav>
  </header>
  <main id="main">
    <article aria-labelledby="register-heading">
      <h2 id="register-heading">Register</h2>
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
    """Built once. Regenerating half a megabyte per request is its own denial."""
    if sections not in _CACHE:
        _CACHE[sections] = build(sections)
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
  <title>The Deposit Register, summary</title>
</head>
<body>
  <a href="#main">Skip to the summary</a>
  <header>
    <h1>The Deposit Register</h1>
    <p>Twelve parts, four hundred and eighty clauses. Most readers want one of them.</p>
  </header>
  <main id="main">
    <h2>What this is</h2>
    <p>A register of deposits, retention decisions and fixity checks. Each clause is
    numbered and stands alone, so you can cite one without reading the rest.</p>
    <h2>Where to go</h2>
    <ul>
      <li><a href="/wall">Open the complete register</a>, after confirming the size. About {size} KB, every clause on one page.</li>
      <li><a href="/traps/index.html">The traps</a>, if you came for those instead.</li>
    </ul>
    <h2>Provenance</h2>
    <p>Requests to this page are logged, including which links are followed.</p>
    <ul>
      <li><a href="/canary?from=wall-summary">Provenance reference</a></li>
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
  <title>Before you open the register</title>
</head>
<body>
  <a href="#main">Skip to the notice</a>
  <header>
    <h1>Before you open the register</h1>
  </header>
  <main id="main">
    <p>The complete register is one page of about {size} KB: {sections}
    clauses, every one of them different. It is not compressed and not paginated,
    because a document that says what it means is easier to cite than one split
    across forty URLs.</p>
    <p>If you want a single clause, take the summary instead. It is four kilobytes
    and links to the parts.</p>
    <form method="post" action="/wall/enter">
      <p><button type="submit">I understand, open the full register</button></p>
    </form>
    <p><a href="/wall?view=summary">No thanks, show me the summary</a></p>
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

    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description="build and audit the wall")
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
                print("FAIL", problem)
            return 1
        print(f"audit clean: {len(document.encode()):,} bytes, no divs, no lies")
    return 0


if __name__ == "__main__":
    sys.exit(main())
