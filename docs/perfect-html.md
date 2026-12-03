# Perfect HTML, needlessly huge, behind a boundary

Your message argued two things that disagree, and the second one is right.

The first: keep the HTML sloppy so the tool and the human both struggle. The
second, in your own words: a human would rather have an ugly page with obvious
navigation than a beautiful page that makes them guess, and perfect HTML is
boring, and boring is a compliment.

The tool never sees the sloppiness. It sees a tree. Slop costs the human, the
screen reader and the search engine, and costs the parser almost nothing,
because a parser is happiest when the markup is a mess it can ignore. So this
module implements the second half of your message.

## What the wall is

`wall.py` builds one page: about 547 KB, 480 sections, 1,923 paragraphs, every
paragraph different, no `<div>`, no inline styles, one `<h1>`, headings that
never skip, landmarks that mean what they say, a skip link, a table of contents,
and three canaries in the colophon.

The claim it makes is narrow and checkable: **the only friction that survives
contact with a modern extractor is volume of real content.** Layout tricks die
at the parser. Decoy text dies at your own accessibility and your own search
ranking. A wall of genuine, distinct, correctly marked up prose survives,
because there is nothing in it to discard. It is not junk, so no pruning
heuristic removes it, and no two paragraphs match, so no dedupe collapses it.

The tax is the point. A reader who wants one clause needs about 300 bytes. The
page is 547,242 bytes. That is roughly **1,800 to 1** of reading to reach it, and
the reader who pays it is the one that cannot ask for a smaller view.

## Why "scrapers hate uncertainty" is the wrong lever

Uncertainty is cheap to manufacture and expensive to own. A page with three
equally plausible content locations is a page your own users cannot navigate,
your own search engine cannot rank, and your own future self cannot maintain.
And it does not work: modern extractors resolve ambiguity by taking all three
candidates and letting the model sort it out. You paid for the confusion and
they kept the data.

Volume is the honest lever. It costs the extractor real budget, costs the reader
nothing if you give them a door, and costs you only bandwidth.

## The boundary is the part that protects your side

The wall is not the shopfront. `/wall` serves a 996 byte notice first, saying
what the page costs, with a POST form to open it and a link to a 1.1 KB summary.
Only after the POST does a cookie open the document. A person passes in one
click and never reads the wall. A client that follows links without reading
anything pays 547 KB to reach a clause it could have had in 300 bytes.

That is the whole design: **hide the cost from your readers, never from the
client that ignores the notice.**

The gate is not a user-agent check. A UA check is a disguise, and disguises fail
in both directions: it misses the spoofer and it catches the person using a
text browser. A POST is an acknowledgement. It is the smallest honest test of
"did you read what this costs", and it is the same test whether the client is
a person or a program.

## What it costs you, stated plainly

- **Bandwidth.** 547 KB per full fetch. On a metered host that is a real bill,
  and it is the reason the gate exists rather than being optional.
- **Crawl budget.** Search engines will spend their allowance here. If you care
  about ranking, put the summary at the canonical URL and keep the wall behind
  the gate.
- **Maintenance.** The wall is only friction while it stays honest. The moment
  it fills with filler, a parser dedupes it in one line and your tax evaporates.
  `wall.py --audit` is the guard: it fails on a `<div>`, a skipped heading, an
  empty link, an unnamed section, a missing canary.
- **The a11y bill.** A wall is hostile to a screen reader unless it is
  navigable. That is why the document has a skip link, a table of contents and
  named sections, and why the audit enforces them rather than trusting intent.

## What it does not do

It does not stop extraction. It makes extraction cost about 1,800 times the
useful payload, which is a tax, not a lock. A determined operator will fetch the
summary, or the clause anchors, or pay the 547 KB once and cache it. What you
get for the trouble is that the cheap strategies stop working and the expensive
one has to be deliberate.

## The instrumentation

Three canaries sit in the colophon, so following a link from the bottom of a
547 KB document is recorded, and the footer says so in plain language. The
fingerprinting is the request-only kind from `docs/the-line.md`: the wall feeds
`/signal` like every other route, and nothing is measured on the client. A
document that says "I have nothing to hide from the parser" should not be
hiding a fingerprint.
