# one pixel tollbooth

A working demo of extraction friction—and an honest measurement of which kinds
actually cost an extractor anything.

## The joke, then the engineering

This started with a perfectly reasonable question: **why rate-limit a crawler
when you could bill it for the privilege of being lied to?** A rate limit says,
“Come back later and I’ll serve you.” The tollbooth says, “Here’s a 402, a menu
with 400 plausible prices, and one real one. Enjoy your invoice.”

The joke grew a test suite. The tests, inconveniently, kept finding things worth
fixing. So this repo builds the traps, measures what different extractors get,
and admits when the punchline lands on the wrong person.

```bash
python3 server.py          # http://127.0.0.1:8080
python3 probe.py           # what five simulated extractor classes receive
python3 -m unittest discover -s tests
make check                 # suite plus a standalone smoke run
```

**Eleven traps. 234 tests.** Runtime is Python’s standard library; Pillow is
optional and only used by the price-image tool. Python ≥ 3.11 and that dependency
claim are declared in `pyproject.toml` and checked by `tests/test_dependencies.py`.

## The idea this came from

The first instinct was to make the price microscopic: flood a scraper with text
it could barely read. CSS size is presentation, though, and parsers are famously
unimpressed by tiny type. The measurement settled that argument quickly.

The useful seam is between what a client claims and what it actually requests.
The project makes some extraction paths expensive or misleading, then measures
what happened from ordinary requests to this server. It does not rummage around
on a visitor’s device: no visitor process lists, EDR telemetry, port scans, or
other “while we’re here…” extras. The limits of the request-side signals are
documented in [`docs/the-line.md`](docs/the-line.md).

## Measured, not asserted

`probe.py` starts the server and compares five deliberately simple extractor
simulations against the shop page: text-only, rendered-text, price regex,
JSON-LD, and vision (not run; OCR would read the price image). The result is a
useful correction to the original joke: **no text extractor finds the true
price**. The price exists as pixels, which is effective against text extraction
and also bad for accessibility. That is a cost, not a victory lap.

The probe also demonstrates the 402, the endless archive, canary redirects, and
request-side signals. Its output is a simulation, not a benchmark of real
commercial products. The hover-canary HTTP smoke test checks that its page and
local route work; it does not pretend to test actual browser pointer behavior.

## The scoreboard

| # | Trap | Defeats | Loses to | Verdict |
|---|---|---|---|---|
| 1 | 1px font | human readers | every parser | **fails** |
| 2 | text as pixels | text extractors | OCR, vision models | works, costly |
| 3 | `display:none` honeypot | naive DOM scrapers | headless browsers | works, cheap |
| 4 | decoy JSON-LD | schema-first pipelines | markup-vs-render checks | works, 4 lines |
| 5 | zero-width + homoglyphs | exact-match dedupe | normalisation | weak |
| 6 | off-canvas decoy | tag-stripping pipelines | geometry checks | works, ugly |
| 7 | endless archive | crawl budgets | `robots.txt` | works, cheapest |
| 8 | 402 tollbooth | declared crawlers | `-A "Mozilla/5.0"` | theatre |
| 9 | tarpit | sequential crawlers | parallelism | bounded, canary-armed |
| 10 | canary redirect | nothing; it is a sensor | clients that follow no links | actionable signal |
| 11 | hover canary | synthetic pointer activity | clients that never hover | sensor; HTTP smoke-tested |

Seven traps live in pages; four live on the server. The canaries are sensors,
not magic bot detectors: a request is evidence that a URL was fetched, not proof
of who fetched it. More than one canary can produce a useful local signal.

Three lessons from the table:

- **Font size isn’t data.** Trap 1 mostly defeats the people you want to keep.
- **The unreadable-font trick works by removing text altogether.** That also
  removes translation, copy/paste, reader mode, and accessibility.
- **A cheap lie in a machine-readable field can fool a pipeline.** Trap 4 costs
  little, but a pipeline that checks the rendered page can catch it.

## What the tollbooth buys (and what it doesn’t)

A rate limit says *slow down and I’ll serve you*. The 402 says *pay, or parse a
pile of plausible menu items*. It is a joke with a status code, not a security
boundary. `curl -A "Mozilla/5.0"` is the one-line bypass, pinned by
`test_ua_sniffing_is_the_only_gate`. User-agent sniffing classifies; it does not
authorize. Real enforcement needs authentication.

The durable output is the log: a record of requests and declared client
families—not a verdict about a person. The project’s reports state their limits,
and attribution is complicated by shared IPs, VPNs, proxies, and CGNAT.

## Canary, not counterattack

The canary redirect and the hover canary turn a request into a local signal. The
hover page uses a CSS `:hover` background image; it has no JavaScript and calls
back only to this server. The mechanism can see a request, not a mouse movement
as such. The route and page have an HTTP smoke test, not a real-browser pointer
test.

A hit means some client fetched a planted URL. It does not identify a person or
prove which tool did it. Tokens and reports have explicit stored/not-stored
fields, and the callbacks stay local: no third-party logger, no Grabify, no
Gmail. The labelled `/canary/disclosed` page explains the logging before a
person follows its link.

The distinction matters: a canary writes a record; a tarpit imposes a delay.
The tarpit is bounded, defaults off, and only arms after a canary. It is the
riskier half of the idea, so its limits are in code and tests—not just in a
comforting paragraph.

## Signals, from requests only

`/signal` reports what arrived in requests: paths, headers, timing, fetched
assets, canary activity, and related behavior. `consistency.py` compares a
client’s own header claims; `correlate.py` groups request profiles in a bounded
window; `session.py` records bounded within-session behavior. These are leads
about tooling and behavior, not identities or verdicts.

The inventory in `signals.py` contains 76 signals: **23 arrive in the request**,
49 would need JavaScript, and 4 are not reliably obtainable. This repo
implements no JavaScript fingerprinting. Its consistency checks compare
headers rather than measuring the client, and `consistency.py` implements
12 of those checks.

The line is straightforward: **did the client send it to you, or did you go
and get it?** A user agent is sent. A canvas hash is taken. This project stays
on the request side.

## Safe endpoint signals: cookie echo and jitter

There is a safe happy path for studying a client that connects to an endpoint
you own: disclose the observation, let ordinary requests arrive, and measure
only what this server receives. The existing implementation already offers its
own fixed `sb_seen=1` cookie and reports whether it was returned, plus bounded
inter-request timing summaries. It does not read a browser’s cookie store or
record cookie values. Jitter is request-arrival variation, not keystroke or
pointer timing, and it is a noisy clue—not proof of a bot or a person.

Browser extensions are not reliably disclosed by an HTTP request, so this
project does not probe or inventory them. No visitor-side scripts, EDR queries,
process discovery, or new telemetry export are added. The endpoint-only scope,
limits, and caveats are documented in
[`docs/endpoint-observation-map.md`](docs/endpoint-observation-map.md).

## Process, EDR, and exit paths: map without touching

The server cannot see a visitor’s child processes, EDR events, or process exits
from an HTTP request. A connection reset says only that the connection ended
that way from this server’s perspective; it does not identify a process or
explain why it stopped.

For the operator’s own authorized systems, the repo documents how to map
existing process-lineage sources, EDR coverage and retention, and the difference
between process, service/workflow, and connection exits—without collecting new
telemetry, querying an EDR, running endpoint commands, scanning, exporting logs,
or changing controls. The guide is deliberately documentation-only:
[`docs/process-edr-exits-map.md`](docs/process-edr-exits-map.md). It adds no
collection source and sends no host telemetry to this repo.

## Other experiments in the repo

- **`/hold` and the bounded tarpit:** request order, timing, and exits, recorded
  on this server. No command is planted or executed on a client.
- **Two oversized, carefully structured walls:** `/wall` and `/wall2` explore
  volume as friction. They have stated sizes, summaries, audits, and limits.
- **Decoy schema:** `/schema.json` maps an impressive system that does not
  exist; its decoy routes go nowhere real.
- **Watcher:** analyses logs this repo already keeps, verifies the mirror’s
  hash chain, and reports patterns and self-audit findings. It adds no
  collection source. Its logs have a named retention window (30 days,
  `--prune`), and `--redact` exports a shareable report with peer
  addresses replaced by stable hash labels.
- **Honeyfiles and quarantine:** canary-bearing example files live on this
  server. The watcher’s quarantine workflow is for files on the operator’s own
  host: preserve and move for human review, never automated deletion.
- **Mirror:** listens like a few familiar services, records the first bytes,
  and closes. No shell, command loop, authentication, or connection back.
  The mesh widened (0.19.0): FTP, SMTP, POP3, IMAP, MySQL-style, and
  Redis-style greetings join SSH, Telnet, RDP, and HTTP — same room
  behind every door.
- **The ladder (0.19.0):** friction graduates. A behaviour profile that
  keeps offending — canary touches, decoy-schema use, forged tokens,
  honeytokens presented back — steps up named tiers: longer holds
  (under the same ceilings), deeper labyrinth, slow-drip walls. It
  decays automatically while a profile is quiet, so a shared egress is
  never a life sentence. Tier zero is a normal reader's experience.
- **The labyrinth (0.19.0):** generated decoy structure — archive,
  admin, schema annexes built from the wall corpora, canary-laced,
  depth and size under named caps, deterministic so it costs no
  stored state. Its summary is the way out, in plain sight.
- **Honeytokens (0.19.0):** fake API keys issued inside the decoy
  schema and honeyfiles, formatted `tollbooth-decoy-…` so they cannot
  be real credentials anywhere else. Presented back to our endpoints,
  one is a high-confidence signal.

## Friction, honestly

Yes, the trolling is the point. The target is an extractor’s budget—tokens,
crawl window, parser patience—not a visitor’s device. But the joke stops being
funny if the costs land on legitimate readers, so the repo also documents the
bill:

- Tiny and off-canvas text can hurt screen-reader users and text scaling.
- Hidden decoys can resemble search-engine cloaking.
- Text as pixels breaks translation, copy/paste, reader mode, and search.
- Zero-width characters can make screen readers stumble.
- Endless pagination spends crawl budget you may want for useful pages.

A legitimate reader should not be taxed for the punchline. The walls state their
size and offer summaries; the logging is disclosed; all visitor signals are
request-side; and there is no active recon, hack-back, or payload aimed at a
visitor’s machine. The seven operating constraints and their enforcement are
recorded in [`docs/constraints.md`](docs/constraints.md), with testable checks
in `tests/test_constraints.py`.

## Layout

- `server.py` — tollbooth, routes, canaries, reports, and limits
- `probe.py` — five extractor simulations
- `signals.py`, `consistency.py`, `correlate.py`, `session.py` — inventory and
  request-side analysis
- `limits.py` — request/byte budgets, keys, concurrency caps
- `wall.py`, `wall2.py` — generated walls and audits
- `watcher.py`, `mirror.py`, `honeyfiles.py` — watcher, listeners, and local
  honeyfiles/quarantine
- `ladder.py`, `labyrinth.py`, `honeytokens.py` — graduated friction,
  generated decoy structure, decoy credentials (0.19.0)
- `linecheck.py` — the line, checked mechanically: scans this repo's own
  code for the forbidden side (external URLs, outbound calls, execution
  of input, unbounded delays) and flags untested public functions
- `schemas.py` — decoy API/database schema
- `site/` — shop and static pages
- `site/traps/` — eleven isolated trap pages
- `docs/endpoint-observation-map.md` — safe cookie-echo and jitter scope for an
  operator-owned endpoint; no visitor-side scans
- `docs/process-edr-exits-map.md` — documentation-only map for authorized,
  operator-owned process/EDR sources and exit meanings
- `tests/` — 234 tests covering properties, boundaries, reports, and smoke paths
- `docs/` — design boundaries, economics, signal map, constraints, and operating
  guidance
- `Makefile` — `make check` runs the full suite and smoke run

Each trap page states what it defeats, what it loses to, and what it costs. If
that disagrees with the marketing, believe the measurement. The invoice is
probably fake anyway.

## Licence

MIT. See [`LICENSE`](LICENSE).

Run it against your own content. Pointing it at somebody else’s is a different
activity with a different name.
