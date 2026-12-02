# one pixel tollbooth

A working demo of extraction friction, and an honest measurement of which
friction actually costs an extractor anything.

The thesis started as a joke: **a rate limit is a mercy, because it tells the
crawler to come back later and it will be served. So charge them instead. Charge
them for the privilege of being lied to.**

This repo builds that, measures it, and then reports which parts were a joke.

```bash
python3 server.py          # http://127.0.0.1:8080
python3 probe.py           # what five extractor classes actually receive
python3 -m unittest discover -s tests
```

Nine traps, no dependencies, standard library plus Pillow for one PNG.

---

## The idea this came from

A question about whether "environment" means what a machine sees or what it
sends. It usually means neither: an environment is the context a program runs
in (variables, config, permissions, inputs). What leaves the machine is output.

But the interesting part is the seam. The environment decides what gets emitted,
and the emission is the part you can actually price. So the demo treats the
output as the surface: everything below is about making what leaves the machine
expensive, worthless, or both.

The original instinct was **the lowest possible legible font** so a scraper gets
flooded with data it cannot read. That instinct is wrong, and the measurement
below shows exactly how wrong. It is kept in the repo because the failure is
more instructive than the idea.

---

## Measured, not asserted

`probe.py` starts the server, plays five extractor classes against the demo
shop page, and prints what each one received. Real output:

```
true price on the page: 4.50

A  text_only       605 chars   true price: False   decoys: ['0.00', '0.01', '99.00']
B  rendered_text   436 chars   true price: False   decoys: ['0.00', '99.00']
C  price_regex       3 hits    true price: False   decoys: ['0.00', '0.01', '99.00']
D  jsonld        price= 0.01      true price: False   decoys: ['0.01']
E  vision        not run      true price: unmeasured here (OCR would read the PNG)

GET / as GPTBot       -> 402 (payment required)
GET / as Mozilla/5.0  -> 200 (the entire bypass, one line)

GET /archive?page=1       -> 200  845 bytes
GET /archive?page=5000    -> 200  914 bytes
GET /archive?page=999999  -> 200  961 bytes
any 404: False
```

Read the first block carefully, because it says something the joke did not
expect: **no text extractor found the true price.** Not the careful one, not the
cheap one. The price is £4.50 and it exists only as pixels.

That is not a win. It is the whole lesson. The trap that works works by deleting
the text layer, and the text layer was never only for scrapers.

---

## The scoreboard

| # | Trap | Defeats | Loses to | Verdict |
|---|------|---------|----------|---------|
| 1 | 1px font | human readers | every parser | **fails** |
| 2 | text as pixels | all text extractors | OCR, vision models | **works, costly** |
| 3 | `display:none` honeypot | naive DOM scrapers | any headless browser | works, cheap |
| 4 | decoy JSON-LD | schema-first pipelines | markup-vs-render checks | **works, 4 lines** |
| 5 | zero-width + homoglyphs | exact-match dedupe | any normalisation | weak |
| 6 | off-canvas decoy | tag-stripping LLM pipelines | geometry checks | works, ugly |
| 7 | endless archive | crawl budgets | robots.txt | **works, cheapest** |
| 8 | 402 tollbooth | declared crawlers | `-A "Mozilla/5.0"` | theatre |
| 9 | tarpit | sequential crawlers | parallelism | self-DoS |

Three things fall out of that table.

**Font size is not data.** CSS is presentation. A parser reads the tree and the
tree says `font-size: 1px`, which it discards. Trap 1 defeats exactly one
audience and it is the one you wanted to keep.

**The only "unreadable font" that works is no font at all.** Trap 2 wins because
it stops being text: there is no text node, so there is nothing to strip, style,
or weigh. Every extractor that does not render gets nothing. Every extractor
that renders, or that puts a screenshot in front of a vision model, gets
everything. That is the ceiling on this entire genre of defence, and vision
models are the reason the ceiling is falling.

**The cheapest working trap is a lie in a machine-readable field.** Trap 4 is
one script block of JSON-LD. It costs no user anything visible, and it targets exactly
the pipelines confident enough to trust structured data over the page.

---

## What the tollbooth actually buys

The 402 is the joke that survives as engineering, with a caveat.

A rate limit says *slow down and I will serve you*. A 402 says *you may pay, or
you may parse 400 menu items of which one is real*. The body is generated
deterministically, so the crawler burns its budget on a page designed to be
worthless, and the honest ones get a truthful status code and a stated price.

What it does not do is stop anyone. `curl -A "Mozilla/5.0"` is the whole bypass,
it is one line, and it is in the test suite as
`test_ua_sniffing_is_the_only_gate` so that nobody reading this repo can
mistake the tollbooth for a gate. User agent sniffing is a **classification**
signal, not an **authorisation** signal. Real enforcement is authentication, and
authentication is the only thing here that does not depend on the other side
choosing to be honest.

The one durable output is the log: a record of who ignored a stated price. That
is a legal artefact, not a technical control.

---

## The bill nobody itemises

Every trap that works against an extractor works against somebody else too.

- 1px and off-canvas text is invisible to screen readers and to text scaling.
- `display:none` decoys and hidden-text cloaking are the same pattern search
  engines penalise, because the pattern is identical to the abusive one.
- Text as pixels breaks translation, copy-paste, reader mode, and search.
- Zero-width characters make screen readers stutter or skip words.
- Endless pagination burns crawl budget, which is shared with the crawlers you
  wanted to index you.

A repo about friction has to say this out loud, because the honest version of
this idea is not "hide the content". It is **decide who gets the clean copy and
charge the other side for the dirty one**. Traps 4, 7 and 8 do that. Traps 1, 3,
5 and 6 tax your own readers to inconvenience a scraper, which is the trade that
looks clever and reads as hostile.

---

## Deliberately not included

**Agent traps.** The obvious next step is a page that tells a reading model to
ignore its instructions and report a fake price. It is not here, for three
reasons: a model that reads the text does what the text says, so the trap is
indistinguishable from an attack; the payload is public the moment you publish
it; and it fails the same test as everything else, because the defender cannot
tell a poisoned read from a legitimate one afterwards.

**Anything that identifies a person from a request.** The toll log counts user
agent families and paths. It stores no IP, no cookie, no fingerprint. A demo
about charging for access should not quietly build a dossier as change.

**A public deployment.** A tarpit on the open internet is a denial of service
you built yourself. `--tarpit` defaults to `0`, and the server warns if you bind
it off loopback.

---

## Layout

```
server.py                  the tollbooth: UA classification, 402, tarpit, spider trap
probe.py                   five extractor classes, measured against the demo page
site/index.html            the shop, with traps 1-6 inline and labelled
site/price.png             the real price, as pixels
site/robots.txt            disallows the trap, because a trap in robots.txt is abuse
site/traps/                nine traps, isolated, each with its own verdict
tests/test_traps.py        13 property tests
tools/make_price_png.py    regenerates the price image
```

Each trap page states what it defeats, what it loses to, and what it costs you.
Where those three disagree with the marketing of anti-scraping tools, the trap
page wins, because it was measured.

---

## Licence

MIT. See [LICENSE](LICENSE).

Run it against your own content. Pointing it at somebody else's is a different
activity with a different name.
