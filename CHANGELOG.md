# Changelog

## 0.10.0 - 2026-12-03

**Trap 11: the hover canary.** A CSS `:hover` rule on an off-viewport box loads
a background image from `/canary?from=hover-admin`, so a hover becomes a request
the server can see, with no JavaScript. Beside it, a decoy labelled "Admin
access" pointing at a local canary.

The requested version of this was a third-party IP-grabber link. Not used: it
moves the visitor's address off this server and into someone else's retention,
which would make the repo's own "no address stored" declaration false, and a
public decoy collects whoever clicks rather than whoever was meant.

- `test_no_page_sends_the_visitor_to_a_third_party` asserts no page references an
  external host, so the handoff cannot be reintroduced quietly.
- `test_the_hover_canary_is_off_the_viewport` pins the CSS rule and the
  `left: -9999px` placement together.
- Trap count corrected from ten to eleven in the README, the index, and
  docs/the-mirror.md.

Found while doing it: the first version of the hover assertion was missing the
semicolon before the closing brace and failed against correct CSS.

## 0.9.0 - 2026-12-03

**correlate.py**: aggregate correlation over a window, reported in `/signal` as
`clusters` with a `correlation` declaration. Clusters are keyed on header order
and declared platform, with language cut to its primary tag. They live in memory
for the window and are dropped when it closes. Linkage across visits is not
built, and the report says so as a field rather than as a promise in prose.

Findings fixed in this pass:

- `signature()` looked up lowercase header names in whatever mapping it was
  handed, so a plain dict produced an empty platform and language and every
  client collapsed into one cluster. It now normalises first.
- The signature originally used the full `Accept-Language`, which grouped a
  household rather than a tool. Cut to the primary tag, with a test.

Deliberately not done: no per-client identifier is retained, so the clusterer
cannot answer "is this the same visitor". That is the intended limit, not a
missing feature.

## 0.8.0 - 2026-12-03

**Cost in both directions.** `limits.py` adds request and byte budgets per
client, minted keys with tiers, and a concurrency cap. `/signal` and
`/toll/report` now take an operator key off loopback.

The finding that motivated it: `/wall` served 547 KB per fetch with no cap and
no concurrency limit, so the repo's own trap was the cheapest way to make it
serve half a megabyte. Anonymous now gets 2 MB a minute, which is three wall
fetches; the fourth is a 429 with `Retry-After`, and the summary stays free.

Also fixed in this pass: the 429 writer was duplicated between the GET and POST
paths and would have drifted, so both now share `too_many()`; the POST path had
no concurrency cap at all; and `not_derived_from` still claimed the peer address
was unused while the limiter keyed on it. It is now declared as a field
(`rate_limit`) that says exactly what happens to it.

Known gap, declared rather than fixed: the tarpit holds one thread per declared
crawler and is not capped per client. It defaults to zero and should stay there
on a public bind.

## 0.7.0 - 2026-12-03

**The wall.** `wall.py` builds a 547 KB document of perfect HTML: 480 sections,
1,923 distinct paragraphs, no divs, no inline styles, one h1, no skipped
headings, named sections, skip link, table of contents, three canaries in the
colophon. `/wall` serves a 996 byte notice first, opens on a POST and a cookie,
and always offers a 1.1 KB summary. The point is measured, not asserted: a text
extractor receives 431,074 characters to find a 300 byte clause.

The audit is the guard. `wall.py --audit` fails on a div, a skipped heading, an
empty link, an unnamed section or a missing canary, so the document cannot decay
into the slop it was built to replace.

Fixed before push:

- `gate()` and `summary()` hard-coded "about 640 KB" for a 547 KB document. The
  copy now formats the real size, so the notice cannot lie about the price.
- The audit required `<article>`, named sections and canaries, which only the
  wall has, so the summary and the gate could not be audited at all. Wall-only
  checks moved behind a flag and both boundary pages now audit clean.
- The summary linked to `/wall?view=full`, a route that does not exist, so the
  link promised the document and delivered the gate. It now points at `/wall`
  and says you will be asked to confirm.
- `view=full` was silently ignored; the summary is now the only query the wall
  route honours.


## 0.6.0 - 2026-12-03

**mirror.py**: the reverse of a reverse shell.

An intruder connects to a service that is not real, and the connection makes the
intruder describe itself. Four listeners greet like SSH, telnet, RDP and an admin
panel, capture the first bytes, and close. The SSH client banner alone names the
tooling family, which is the payoff: `libssh2` is a script, `Go` is a library,
`zgrab` is a scanner with a name.

The inversion is in the direction of description, not of access. No command loop,
no authentication, no connection back. The record is hash-chained, so editing a
line breaks it and the file is evidence rather than notes.

Findings from the pre-push review, fixed in the same pass:

- **Behaviour was keyed to the port number, not the service.** Running SSH on
  2222, which is what a honeypot actually does, sent no greeting and captured
  nothing, and reported every connection as unrecognised. The live smoke test
  caught it; the unit tests could not, because they used the default ports. The
  service is now declared separately, as `--ports 2222:ssh`.
- **The unit tests all used default ports**, which is why the bug above survived
  them. They now start a mirror by service on an ephemeral port.
- **Tests read the log immediately after closing a socket**, which raced the
  handler that writes the record. They poll now.

Deliberately not built: any response beyond a greeting, and any connection back.
A mirror that touched the other side would be a counterattack, and
docs/the-mirror.md says so in a table rather than a paragraph.

## 0.5.0 - 2026-12-02

**signals.py**, and the last of the request-side signals implemented.

The list became the spec. `signals.py` holds all 76 signals with a class
(request-side, JavaScript, unobtainable), a mechanism, and whether this repo
actually reports it. `signals.py --json` dumps the inventory. The counts in the
README and in docs/signal-map.md are now the file's counts, and a test fails if
the prose drifts away from them.

Four request-side signals that were documented but not built are now built:
cookie echo (does the client return state it was given), conditional requests
(If-None-Match, with ETags and 304s), Accept-Language, and request cadence
(minimum, median, maximum gap, and the largest burst inside one second).

Findings from the pre-push review, fixed in the same pass:

- **`not_derived_from` still listed `cookie`** after the server started setting
  one. The privacy declaration had become false in the same commit that made it
  convenient. `cookie` is removed from that list and the cookie is declared
  instead in a `cookie_policy` field that states its value carries no identifier.
- **The docs claimed twelve consistency checks while the code had eleven.** The
  rule set is now an enumerable `CHECKS` list, so the count is a fact about the
  code, and a test asserts both documents quote the real number.
- **`platform-architecture` was marked implemented with no rule behind it.** Added
  an architecture check: x86 alongside a phone user agent is a contradiction.
- **Three call sites built the client record by hand**, so adding a field meant
  remembering all three. Replaced with `blank_signal()`.

39 tests.

## 0.4.0 - 2026-12-02

**docs/signal-map.md**, **consistency.py**, and **/hold**.

The signal map takes the full fingerprinting list, roughly 75 entries, and sorts
every one by where it actually comes from: 22 arrive in the request you already
receive, 45 need JavaScript on your page, 4 are not reliably obtainable at all.
Each row says how it is obtained, whether it is spoofable, and what it is worth
for bot detection.

`consistency.py` is the constructive half: twelve checks that compare the
client's own claims against each other, headers only, nothing measured on the
client. A real Chrome produces no findings. curl produces no findings, because
curl never claims to be a browser. A spoofed iPhone produces three, and one of
them is that Safari does not send client hints at all.

`/hold` is the other idea made honest: a paginated document whose traversal is
recorded, so order and cadence become the signal. A client that jumps to the last
page is visible, and so is a walk at machine speed. No device data is touched.

Findings from the pre-push review, fixed in the same pass:

- **`hold_summary` was a staticmethod that referenced `self.HOLD_STEPS`.** The
  report raised `NameError`, the handler died, and the client got a closed
  connection with no response at all. A `500` would have been kinder.
- **`in_order` was `all(zip(...))`, which is `True` for a single entry.** A client
  that jumped straight to the last page was recorded as having walked the whole
  chain in order. Now the steps must equal `range(len(steps))`.
- **Every iPhone user agent was classified as macOS**, because the mobile
  platforms were tested after the desktop one and every iPhone UA contains "like
  Mac OS X". The map is ordered mobile-first, with a test.
- **Two tests read state shared with other tests**, so the hold assertions
  depended on execution order. `HoldTests` now gets a fresh server per test.

Deliberately not built: the 45 JavaScript signals, including canvas, WebGL,
audio, fonts, storage enumeration, and the six behavioural ones that need event
listeners. The map gives the reason per row.

## 0.3.0 - 2026-12-02

**`/signal`**, and [docs/the-line.md](docs/the-line.md).

The line document draws the boundary that this project sits on: observing a
request versus interrogating a client, with each proposed signal (ports, child
processes, keyboard, mouse, BSSID, fingerprint, hardware) given its actual
implementation cost and its reason for being out. The test it settles on is one
sentence: did the client send it to you, or did you go and get it.

`/signal` is the constructive half. It reports only what the request carried:
whether the client fetched the stylesheet, fetched the image, asked for
robots.txt and then walked a disallowed path, followed a link no person can see,
what the header stack looks like, and the median gap between requests. No client
side collection at all, and the report declares that in a `not_derived_from`
field with a test asserting it.

Findings from the pre-push review, fixed in the same pass:

- **Signals were only recorded for clients that declared themselves crawlers.**
  That removed the baseline, which is the entire comparison: the argument is
  that a bot behaves unlike the browser next to it, and you cannot show that if
  you only profile the bots. Now recorded for every client.
- **The report endpoints sat behind the UA gate**, so any non-browser client got
  a `402` when reading the operator's own log. Moved above the gate; they are
  governed by the bind address instead.
- **Exposing the visitor log took no deliberate act.** `/toll/report` and
  `/signal` are now `403` unless the server is on loopback or the operator passes
  `--expose-reports`, with `test_reports_are_closed_off_loopback`.

Deliberately not built: port scanning, process enumeration, keystroke or mouse
capture, BSSID collection, and canvas or audio fingerprinting. Some are easy.
The difficulty is not the constraint, the target is.

## 0.2.0 - 2026-12-02

Trap 10: **the canary redirect**. Instead of holding a crawler, redirect it to a
signed token planted in blocks no person can see. The token carries its own
provenance (where it was planted, what the client claimed, when it was issued),
so no store is needed to interpret a hit, and the sequence of hits is a
traversal fingerprint. Also planted in the 402 body: a client that follows links
out of an error page has said more than a user agent can.

This is filed as a different category from the other nine, not a milder version
of them. The tarpit imposes a cost and is therefore an adverse effect with a
liability attached. The canary answers a request the client chose to make, with
the most ordinary response an HTTP server has, and writes a log line.

Findings from the pre-push review, fixed in the same pass:

- **The probe followed the redirect it was measuring.** `urllib` follows 302 by
  default, so the first version reported the canary landing as a `200` and
  claimed the redirect never happened. Now `http.client` with no redirect
  handling, and `test_redirect_is_a_single_hop` asserts exactly one hop.
- **Server state was built in `main()`.** Any other caller, including the test
  suite, got a half-initialised server and `/toll/report` raised. Replaced with
  `make_server()`, which both callers now use.
- **A test passed for the wrong reason.** `test_toll_report_counts_families`
  checked for `openai` at the top level of the report; the key had moved under
  `toll`, and the assertion would have kept passing if the shape drifted again.
  It now checks the shape and the `stored` / `not_stored` declaration.
- **A privacy claim lived only in prose.** The README says no IP is stored. The
  report now declares `stored` and `not_stored` as fields, with a test that fails
  if `ip` ever appears in the first list.

- **`/toll/report` read the tally outside the lock.** `count()` mutates that dict
  from request threads, so serialising it unlocked could raise "dictionary
  changed size during iteration" under load. Now a deep copy taken under the
  lock. Fixed without a regression test: the window is timing-dependent, a test
  for it would pass before the fix and prove nothing. Verified instead with 1,920
  concurrent requests across 8 threads, zero unexpected statuses.

Deliberately unchanged: user agent classification is still a classification
signal, not an authorisation one, and `test_ua_sniffing_is_the_only_gate` keeps
saying so.

## 0.1.0 - 2026-12-02

First cut. Nine traps, a probe that measures five extractor classes, and a
13-test regression suite.

Findings from the pre-push review, fixed in the same pass:

- **Refused paths answered `200`.** `serve_static` sent a polite `not found`
  body with a success status, so a traversal attempt looked like a hit in any
  log or monitor reading only status codes. Now `404`, with
  `test_traversal_is_refused` asserting the status rather than the body text.
- **The price had no text node, and the README claimed that as a win.** It is
  not. `probe.py` showed no text extractor recovered the real price, including
  the honest ones, so the working trap is documented as a cost as well as a
  control.

- **The decoy body was not deterministic.** The README says the toll page is
  generated deterministically, but the seed came from `hash(path)`, which Python
  salts per process. Now `zlib.crc32`, so the same path yields the same 400
  items across restarts and across machines.
- **`HEAD` on the toll path wrote a body.** Status and headers said 402 with no
  content; the socket said otherwise. Guarded the same way as `serve_bytes`.
- **The console log printed the peer address** while the README claimed no IP is
  kept. The address is gone from the log line; the claim now holds.

Deliberately unchanged: the user agent check stays a classification signal, not
an authorisation one. `test_ua_sniffing_is_the_only_gate` pins that down.
