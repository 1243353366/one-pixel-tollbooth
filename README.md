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
make check                 # the full suite, plus a standalone smoke run
```

Eleven traps, no dependencies, standard library plus Pillow for one PNG.
That claim is declared in `pyproject.toml` (Python ≥ 3.11, Pillow confined
to an optional `tools` extra) and enforced by `tests/test_dependencies.py`,
which scans the imports — it used to be a sentence, and sentences drift.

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

what each extractor class receives
------------------------------------------------------------------------
A  text_only       665 chars   true price: False   decoys: ['0.00', '0.01', '99.00']
B  rendered_text   476 chars   true price: False   decoys: ['0.00', '99.00']
C  price_regex       3 hits    true price: False   decoys: ['0.00', '0.01', '99.00']
D  jsonld        price= 0.01      true price: False   decoys: ['0.01']
E  vision        not run   true price: unmeasured here (OCR would read the PNG)

the tollbooth
------------------------------------------------------------------------
GET / as GPTBot       -> 402 (payment required)
GET / as Mozilla/5.0          -> 200 (the entire bypass, one line)

the spider trap
------------------------------------------------------------------------
GET /archive?page=1       -> 200  845 bytes
GET /archive?page=5000    -> 200  914 bytes
GET /archive?page=999999  -> 200  961 bytes
distinct bodies across 3 pages: 3
any 404: False

the canary
------------------------------------------------------------------------
links a person can click:    3
links in the raw HTML:       6
planted where nobody looks:  ['/canary?from=index-honeypot', '/canary?from=index-offcanvas', '/canary?from=click-admin']
  /canary?from=index-honeypot -> 302 -> /c/index-honeypot.openai.1796321721.f3e472f4 -> 200
  /canary?from=index-offcanvas -> 302 -> /c/index-offcanvas.openai.1796321721.d42284c -> 200
  /canary?from=click-admin -> 302 -> /c/click-admin.openai.1796321721.788f9f334e8 -> 200
report: hits=3 forged=0 by_family={'openai': 3}
traversal: ['openai->index-honeypot@0.0s', 'openai->index-offcanvas@0.0s', 'openai->click-admin@0.0s']

the signal report (request only, nothing taken from the client)
------------------------------------------------------------------------
unclassified  images=True  robots=False canary=True  gap=0.002s
              rendered assets and followed a link no person can see; contradicts itself
              cookies 0/11 returned  conditional 0  lang None  HTTP/1.1
openai        images=False robots=True  canary=False gap=Nones
              text only: parsed the HTML and never rendered it
              cookies 0/2 returned  conditional 0  lang None  HTTP/1.1
not derived from: ip, canvas, webgl, audio, fonts, keyboard, mouse, wifi, processes, ports

cross-signal consistency (headers only, nothing measured on the client)
------------------------------------------------------------------------
real Chrome      internally consistent
spoofed iPhone   contradicts itself
                 - UA claims a mobile device, Sec-CH-UA-Mobile says ?0
                 - UA claims ios, Sec-CH-UA-Platform says macos
                 - claims Safari, but Safari does not send Sec-CH-UA
curl             internally consistent

The person and the headless client share a row, because their user
agents are identical and the profile is keyed by declared family.
That merge is the finding: the canary is the only signal that
separated them, and the row reports it rather than hiding it.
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
| 9 | tarpit | sequential crawlers | parallelism | bounded, canary-armed (0.11.0) |
| 10 | canary redirect | nothing, it is a sensor | clients that follow no links | **the only one you can act on** |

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

## The sensor that is not a trap

The idea that produced trap 10 was better than the traps above it, and it is
worth separating from them properly: instead of holding the crawler, redirect it
to a canary token. The longer it stays confused, the more it tells you. Same
practical result as an active response, without the hack-back risk.

The second half of that is right, and it is the part that matters. The first
half is not quite right: this is not the same practical thing at a lower price.
It is a different category.

| | tarpit, 402, endless archive | canary |
|---|---|---|
| costs the other side | time, budget, parse capacity | nothing |
| costs you | threads, users, search ranking | one 302 |
| is it an adverse effect | yes, and that is the liability | no, there is nothing to point at |
| produces | a delay | a record |

A tarpit is a denial of service you aimed at somebody. That is why it reads as
retaliation even when it is a response to a request they made. A canary answers
with a redirect, which is the most ordinary thing an HTTP server does, and then
writes a log line. There is no adverse effect to litigate, no held connection,
no loop. It is the version that survives review.

**What it actually buys.** The token is signed rather than stored, so it carries
its own provenance:

```
/c/index-honeypot.openai.1796232600.1bb3ea16
   \___________/ \____/ \________/
     where planted  claim   issued
```

Which means the interesting output is not a single hit, it is the sequence:

```
"traversal": ["openai->index-honeypot@0.0s", "openai->index-offcanvas@0.0s"]
```

Traversal order is a better identifier than a user agent string, because a user
agent is a field the client writes and traversal order is not. It is the
difference between asking someone their name and watching which doors they try.

**Where it stops being honest.** Attribution is weaker than it looks. A hit
proves *some* client fetched a URL you planted; it does not prove which, because
user agents are self-declared and serious crawlers rotate egress. The one thing
a canary proves reliably is **leakage**: if a token that was never published gets
fetched, something read a page it should not have.

And the token in the URL is a tracking identifier, which has its own regime,
GDPR and ePrivacy included. So this server stores slug, family, timestamp and
dwell, and `/toll/report` declares that in a `stored` / `not_stored` field rather
than a paragraph of good intentions, with a test asserting it.

**Disclosed, in 0.11.0.** The hidden canary is bait, and hiding the bait is
fine — hiding the logging is not. `/canary/disclosed` is a labelled page
that says, before the click, that the link is a canary and exactly what
following it logs, and the shop's footer says the same. The landing page
says it again. The destination stays on this server: no third-party
logger, no Grabify-style callback, no Gmail. A redirect to a third party
would still only carry what a click sends — IP, user-agent, referrer,
time — it cannot carry a mouse, a command, or an open port, and hiding
that destination would still be a hidden lure, whatever a README said
about it. The disclosed redirect is the version of the idea that
survives that test.

**Bounded tarpit, in 0.11.0.** The tarpit now only holds a client that
has already fired a canary, at most 5 seconds per request no matter what
`--tarpit` is given, at most 4 holds at once, and at most 64 clients
remembered as armed. A client arriving while the tarpit is full is
charged (402) and not queued. It still defaults to 0. The 0.8.0 known
gap — one thread per declared crawler, no cap per client — is closed,
and [docs/your-lan.md](docs/your-lan.md) covers the other half of that
request: inventory *your own* LAN and segment the honeypot off it,
instead of mapping a visitor's network, which stays out.

**The part that does not survive contact.** "The longer they are confused, the
more recon you get" only holds if something is keeping them confused, and that
something is the tarpit. So the honest pairing is trap-to-hold, canary-to-watch,
and the trap is the risky half. If the goal is genuinely lower risk, drop the
trap and accept that a canary only fires for clients that follow hidden links,
which is a small and shrinking population.

## The signal map

The full list of browser fingerprinting signals, sorted by where each one
actually comes from: [docs/signal-map.md](docs/signal-map.md). Of 76
signals, **23 arrive in the request you already receive, 49 need JavaScript on
your page, and 4 are not reliably obtainable at all.**

The 49 are the half everyone writes about. The 23 are the half that catches
scrapers, because they are the client's own claims, and a client cannot stop
contradicting itself without becoming, functionally, a browser.

`consistency.py` implements 12 of those checks and `/signal` reports them:

```
real Chrome      internally consistent
spoofed iPhone   contradicts itself
                 - UA claims a mobile device, Sec-CH-UA-Mobile says ?0
                 - UA claims ios, Sec-CH-UA-Platform says macos
                 - claims Safari, but Safari does not send Sec-CH-UA
curl             internally consistent
```

That last line matters as much as the second. Consistency finds liars, not
strangers, so an honest non-browser is never punished for being honest. If the
job is to reject everything that is not a browser, that is the UA gate and it is
already there. This is for the client that claims to be one.

The numbers above are not counted by hand. `signals.py` holds all 76 entries, and
`signals.py --json` dumps them; a test fails if the prose and the inventory
disagree, and another fails if a signal is marked implemented while `/signal` has
no field for it. That second test is the one that matters: an inventory that
claims coverage it does not have is worse than no inventory.

## Holding them there

The other half of the idea: hold the client long enough to learn something. You
cannot hold it long enough to collect its device, but you can hold it across
requests, which is where the useful behavioural signal already lives.

`/hold` is a paginated document, five parts and a price at the end. A person
turns pages. A machine walks the chain, and the walk is recorded: which steps, in
what order, how fast.

```
"hold": { "steps": [0,1,2,3,4,5], "in_order": true, "median_gap_s": 0.002, "reached_end": true }
```

Note the probe's own row: `cookies 0/9 returned`. The probe is a script and does
not keep state, so it drops every cookie it is offered. That is the signal
working on the measurement tool itself, which is the only honest way to ship a
detector.

Jumping straight to the last page is visible (`in_order: false`), and so is a
walk at metronome speed. Nothing is measured on the client. Only the order and
timing of its own requests, which is the same data your access log already holds.

One caveat in the demo itself: gating content behind a chain of pages costs your
readers. Only paginate the bait.

## Recon, and where the line is

The obvious next step from a canary is to learn more. Ports, child processes,
mouse, keyboard, BSSID, hardware. Each step is technically interesting and each
one moves the target from the thing scraping you to the person visiting you.

None of that is in this repo, and [docs/the-line.md](docs/the-line.md) says why
per signal, with what it would actually take and where the legal line sits. The
short version is one test: **did the client send it to you, or did you go and get
it?** A user agent is sent. A canvas hash is taken.

What is here is `/signal`, which reports only what the request carried:

```
unclassified  images=True  robots=False canary=True  gap=0.002s
              rendered assets and followed a link no person can see
openai        images=False robots=True  canary=False gap=Nones
              text only: parsed the HTML and never rendered it
```

That comparison is the whole argument, including the part that is not flattering.
The person and the headless client share the `unclassified` row, because their
user agents are identical and the profile is keyed by declared family. The
canary is the only signal that separated them, and the row says so rather than
reporting a clean baseline it does not have.

A bot is not identifiable by its machine,
it is identifiable by behaving unlike the browser next to it: it skips the
stylesheet, skips the image, follows links no person can see, and moves at
metronome speed. All of it is ordinary server logging. None of it touches the
visitor's device, and it separates machines from people more reliably than a
fingerprint does, because a fingerprint answers "which device" and this answers
"does this thing behave like a browser", which is the actual question.

On hiding it in a boring environment: the instinct is right and the object is
wrong. A boring page is a good honeypot because it has no tells. Hide the bait,
disclose the logging.

## Cost, in both directions

`limits.py` puts a request budget and a byte budget on every client, plus a
concurrency cap on the server. Anonymous is 60 requests and 2 MB a minute, and
`/wall` is 547 KB, so three fetches fit and the fourth gets a 429 with
`Retry-After`. A minted key buys a larger budget; `/signal` and `/toll/report`
take an operator key off loopback.

The byte budget is the part that matters. Everyone caps the client and almost
nobody caps the document, which made this repo's own trap the most efficient way
to make it serve half a megabyte. Three fits, the fourth does not, and the
summary is still free. [docs/the-economics.md](docs/the-economics.md) has the
numbers and the gaps. The tarpit, the one control that was still pointed at
the operator in 0.8.0, is now bounded in 0.11.0: canary-armed clients only,
5 seconds per hold, 4 holds at once.

## Correlation, and the line inside it

Fifty weak signals plus correlation is the real fingerprint, and it names two
techniques. `consistency.py` catches one request contradicting itself.
`correlate.py` reports that a stream of requests shares one header stack, in
memory, for a window, then drops it. What neither does is decide that this visit
is the same person as the last one, because that is a persistent identifier made
of weak signals and it is the part that does the harm.
[docs/the-line.md](docs/the-line.md) has the table.

## Perfect HTML, needlessly huge

An earlier version of this project made the markup ugly on purpose. That was the
wrong lever, and the essay that arrived with it said so: the tool never sees the
layout, so slop costs your readers, your screen readers and your search ranking,
and costs the parser almost nothing.

`/wall` is the version that works. 547,242 bytes of perfectly ordinary,
correctly marked up prose: 480 sections, 1,923 paragraphs and not one of them
repeated, no `div`, one `h1`, headings that never skip, named sections, a skip
link, a table of contents. A text extractor receives 431,074 characters from it.
The clause a reader wanted is about 300 bytes. That is roughly 1,800 to 1.

Behind a 996 byte notice that states the price, with a POST to open it and a
1.1 KB summary for anyone who declines. The boundary is not a user-agent check,
because a disguise fails both ways: it misses the spoofer and catches the person
on a text browser. A POST is an acknowledgement, and it is the same test for a
person and a program.

`wall.py --audit` fails on a `div`, a skipped heading, an empty link, an unnamed
section or a missing canary, so the document cannot quietly decay into the slop
it replaced. [docs/perfect-html.md](docs/perfect-html.md) has the reasoning and
what the gate does not protect you from.

`/wall2` is the second wall, on the same rules and a different shelf: the
borough waterworks code instead of the deposit register, 590 clauses, about
632 KB, capped in code at `wall2.MAX_BYTES` so the wall itself can never
become the unbounded thing. It has its own gate and its own pass; consenting
to one wall does not open the other.

## Friction, honestly: the trolling is the point, and it is aimed

Call this what it is. Decoy menus, a tarpit, canaries, two walls of
needlessly perfect prose: this is friction and annoyance aimed at automated
extractors, and the annoyance is deliberate. A scraper's budget — its
tokens, its crawl window, its parser's patience — is the target, and
wasting it is the mechanism, not a side effect. Trolling the scraper is
the point.

It is a gray area, and it stays gray rather than black *because of the
bounds*, not because of the intention:

- **The logging is disclosed.** The bait is hidden; the logging is not.
  The shop footer says what is recorded, `/canary/disclosed` labels the
  canary before the click, and the landing page repeats what was stored.
- **A legitimate reader is never taxed.** Nothing here is bilateral: a
  person gets the summary free, the size stated before the wall, and the
  same copy a crawler is offered. Annoying a human reader is a failure
  of this design, not a goal of it.
- **Nothing is taken from a visitor's device.** Every signal in the
  report was sent in the client's own requests. No mouse, no typing
  cadence, no processes, no ports, no LAN.
- **No active recon, no hack-back, no payloads.** Nothing here connects
  back, plants a command for a visitor's agent to execute, or aims
  resource exhaustion at client hardware. The costs land on a budget
  the client chose to spend, reading pages it chose to fetch, and a
  client can always close the connection.

That is also what the session sentinels in `session.py` obey (0.12.0):
the longer a client stays, the more *request-side* signal accrues — the
order of its paths, the dwell between them, the canary tokens it echoes
across pages, and how it leaves a tarpit hold (a retry, a move-on, or a
clean drop that settles nothing). All of it is reported in `/signal`,
all of it is capped, and none of it follows anyone across visits.

The hold itself deserves the same honesty (0.13.0). When a sentinel port
or a canary-armed path detects activity, the sleep executes **on this
server, on our side of the connection** — a delay before answering,
capped per connection, capped in concurrency, capped in who is armed.
Nothing is transmitted to the client except a slower response, and no
command is planted for their agent or software to execute. It defeats
their software by wasting its time budget on our endpoint; it is not an
action on their machine. A client can disconnect at any moment, and how
it leaves — held the full window, dropped clean, reset, retried — is
recorded as session signal, because the exit is also something it sent.

The rest of the 0.13.0 shape follows the same rule. The happy path is
real: an easy, attractive way in — baited links, a labelled canary, a
schema at `/schema.json` describing an impressive internal API in
detail. The lock on the door is equally real, and it is ours, not
theirs: every name in that schema answers 404, no route leads from the
honeypot to anything real, and the segmentation is written down in
[docs/your-lan.md](docs/your-lan.md). "Flood" means volume served from
this endpoint — walls and decoys under the byte and request budgets in
`limits.py` — never packets aimed at a client. The OS in the reports is
the one the client *declared* in its own user agent or banner, labelled
self-declared, because that is all it is. And the only typing cadence
measured anywhere here is the arrival pacing of bytes a client sends to
our own ports and prompts — pacing that classifies a bot's even rhythm
against a person's irregular one, at our endpoint, and nowhere else.

Watching it accumulate is `watcher.py` (0.14.0), and it collects
nothing at all: it tails logs this repo already keeps — the mirror's
hash-chained JSONL, verified before it is trusted, the server's access
log, and operator snapshots of `/signal` and `/toll/report` — and it
runs constantly in the background on stdlib Python, offline, with
capped state. From arrival times it computes **jitter**: metronomic
pacing is an automation lead, irregular pacing is human-like, and a
jitter profile that changes mid-session is a client adapting or
switching tools. It clusters sessions by the profile already collected
and reports a cluster that returns on a schedule as recurring
automation; it flags tooling changes with before and after values; and
it names the repeated operational patterns — canary-touch order,
retries, tarpit exits — with counts and first/last seen. Every one of
those is a lead about origin and tooling, not an identity and not a
verdict.

The watcher's second section points the other way. The **self-audit**
lists weaknesses in the tollbooth itself: our most-probed endpoints,
any place the true price appeared or nearly did (a 200 on the last hold
page gets flagged for the operator's eye), forged-canary and traversal
attempts, state caps being approached, and any break in the mirror's
chain — in which case the log's records are refused, not analysed. It
is the checker idea applied to this repo: the findings are ours to fix,
and they are the part of the report that matters most.

The fingerprinting runs under seven operating constraints, supplied
by the operator and recorded in full in
[docs/constraints.md](docs/constraints.md): attribution is complicated
by shared IPs, VPNs, proxies and CGNAT, so a fingerprint identifies
tooling and behaviour, never a person, and every report carries that
caveat as a field or a printed line; scanning is limited to authorized
systems (this repo's only mapping is the operator's own LAN); honeypots
stay isolated and non-executable; canary tokens avoid external
callbacks — every callback lands on this server's own endpoint; delays
are bounded in duration and resource consumption, by named constants;
synthetic admin interfaces are never connected to real administrative
functions (every decoy path answers 404, and the real operator routes
are key-gated and not part of the synthetic surface); and third-party
communications are never redirected or interfered with — the only
redirect in the system is the canary's, and it stays on-server. The
testable constraints are tested (`tests/test_constraints.py`), so the
caveats cannot quietly drop out of a refactor. Fingerprint, just
carefully — that is the operating instruction, and it is written down.

Two more pieces follow from the same machinery, and their boundary is
the whole point (0.15.0). **Honeyfiles** (`/files/…`) are documents of
ours, planted on our own server — a credentials list, a backup
manifest, an export — each carrying a canary token in its text.
Downloading one is logged as a request; using the token inside it
fires the canary. That is the canary mechanism extended from pages to
files, and it stops there: deleting or modifying files on a system
that is not the operator's is destructive hack-back and tampering, it
is not built, and nothing in this repo detects "remote files" to act
on — there is no such capability and none is implied. And when the
watcher detects a suspicious file on **our own host**, in a directory
the operator told it to watch, the workflow is **quarantine, never
deletion**: hash the file, record it in the hash-chained ledger, move
it to a quarantine area, and surface it in the operator report for a
human decision. The first scan of a directory is a baseline, not a
raid — existing files are known, not seized. Preserve first, delete
second, and the deleting, if it ever happens, is a person acting on
their own files with the evidence record in hand. That is the
preservation principle this operator already works by elsewhere,
applied here.

## The mirror: the reverse of a reverse shell

The traps above are aimed at scrapers. A different adversary connects to a
service looking for a way in, and that one is worth inverting too.

A reverse shell is a victim connecting back to an attacker. `mirror.py` flips the
direction of *description*, not of access: they connect expecting a victim, and
the connection makes them describe themselves. Four listeners greet like SSH,
telnet, RDP and an admin panel, capture the first bytes, and close.

```
$ python3 mirror.py --report
127.0.0.1  4 connection(s)
  17:41:51.362  :2222  ssh   scripted SSH client (libssh2)  SSH-2.0-libssh2_1.11.0
  17:41:51.513  :2222  ssh   OpenSSH client                 SSH-2.0-OpenSSH_9.6
  17:41:51.664  :8080  http  zgrab, the Censys scanner      GET /admin HTTP/1.1..
  17:41:51.965  :2222  ssh   unrecognised                   (said nothing)
chain intact
```

Four connections in 600 milliseconds is the second finding: no person sweeps three
ports while announcing three different clients. Timestamps are millisecond
resolution for that reason.

Nobody gets a shell on anybody. There is no command loop, no authentication, and
no connection back, and `test_it_never_answers_a_command` asserts it: send `id`
and the socket returns nothing, because there is nothing on the other side to
answer. A "reverse reverse shell" that actually returned a shell would be a
counterattack, which is a crime rather than a technique.

The log is a hash chain, so editing a record breaks it and the file stays
evidence rather than notes. [docs/the-mirror.md](docs/the-mirror.md) has the
ceiling: you learn their client software, tooling, timing and origin, and you
cannot learn their host, because that needs access this deliberately does not
have.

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
signals.py                 the inventory: every signal on the list, its class, and
                           whether this repo implements it
server.py                  the tollbooth: UA classification, 402, tarpit, spider trap,
                           signed canary tokens at /canary and /c/<token>, and
                           /signal, which reports only what the request carried
probe.py                   five extractor classes, measured against the demo page
site/index.html            the shop, with traps 1-6 inline and labelled
site/price.png             the real price, as pixels
site/robots.txt            disallows the trap, because a trap in robots.txt is abuse
docs/the-line.md           the boundary between anti-scraping and recon, per signal
docs/your-lan.md           inventory your own LAN; segment the honeypot off it (0.11.0)
docs/constraints.md        the seven operating constraints, in the operator's
                           framing, each with what enforces it (0.16.0)
docs/signal-map.md         every fingerprinting signal, sorted by provenance
docs/the-mirror.md         the reverse shell inversion, and where it stops
docs/the-economics.md      what the client pays, and what you must cap
correlate.py               aggregate clustering over a window, and no linkage
limits.py                  tiers, byte budgets, keys, the concurrency cap
docs/perfect-html.md       volume as friction, and the boundary that pays for it
site/traps/                eleven traps, isolated, each with its own verdict
mirror.py                  the reverse of a reverse shell: listeners that make an
                           intruder describe itself, with a hash-chained log
tests/test_traps.py        property tests for the traps and the signals
tests/test_mirror.py       property tests for the mirror and its chain
tests/test_limits.py       budgets, keys, and the operator's own caps
tests/test_correlate.py    clustering stays aggregate, and the window expires
tests/test_wall.py         the wall is perfect, huge, gated and instrumented
tests/test_bounds.py       what a client can get out, and what state it can
                           make the server keep (0.9.0)
tests/test_disclosed_canary_tarpit.py
                           the disclosed canary redirect and the bounded,
                           canary-armed tarpit (0.11.0)
tests/test_regression.py   golden baselines for the published behaviour
tests/test_oracle.py       seeded random inputs against design properties,
                           plus a canary-token mutation sweep
tests/test_pilot.py        one small, complete run, judged on acceptance
tests/test_smoke.py        does it start, does it answer (also smoke_run.py)
tests/test_dependencies.py the no-dependencies claim, scanned not asserted
tests/test_session.py      signal that accrues while a client stays (0.12.0)
tests/test_wall2.py        the second wall: different corpus, same rules (0.12.0)
tests/test_schemas.py      the decoy schema, the declared OS hint, and the
                           locked door: no decoy name is a real route (0.13.0)
wall.py                    the perfect document, its boundary and its audit
wall2.py                   the second wall: the waterworks code, capped at
                           700,000 bytes in code, its own gate and pass
session.py                 session sentinels: path order, tokens echoed and
                           tarpit exits, accrued per declared family, capped
schemas.py                 a decoy API/DB schema: a detailed map of a system
                           that does not exist, canary-laced, capped
watcher.py                 tails our own logs (chain verified first) and
                           reports recurring automation, tooling changes,
                           named patterns — and a self-audit of the
                           tollbooth's own weaknesses (0.14.0)
tests/test_watcher.py      the watcher: clusters, changes, patterns, and
                           the self-audit pointed at us
honeyfiles.py              our documents, carrying canaries: credentials,
                           a backup manifest, an export, deploy notes (0.15.0)
tests/test_honeyfiles.py   honeyfiles, and quarantine on our own host:
                           hash, chain, move, ask — never delete
tests/test_constraints.py  the seven constraints, enforced where testable:
                           caveats, local callbacks, bounded delays, a
                           synthetic surface wired to nothing
tests/test_boundary.py     boundary inspection: the full payload at our
                           side of the wire, both directions, capped (0.17.0)
pyproject.toml             Python >= 3.11, no runtime dependencies, Pillow
                           as an optional tools extra
Makefile                   make check runs the suite and the smoke run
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
