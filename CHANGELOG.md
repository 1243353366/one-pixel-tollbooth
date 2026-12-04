# Changelog

## 0.19.0 - 2026-12-03

**Graduated friction: the ante, upped — within the stated bounds.**

"Up the ante. More aggressive. Still within scope." The aggression
here is escalation with accounting: every step up is earned by
behaviour, capped by a named constant, and reversed by quiet.

- **The ladder (`ladder.py`).** A behaviour profile — egress point
  plus declared tooling, never an identity — that offends steps up
  four named tiers (reader, curious, armed, persistent) on weighted,
  request-side offences: canary touch 2, decoy-schema use 2, forged
  token 3, honeytoken presented 4, honeyfile download 2, tarpit
  retry 1. Higher tiers get longer tarpit holds (still under
  `MAX_TARPIT_DELAY_S`), deeper labyrinth, and slow-drip walls.
  **Escalation decays**: a point evaporates per 15 quiet minutes, so
  a shared egress (guardrail 1) never permanently punishes later
  unrelated readers. Tier zero — no offences — is exactly a normal
  reader's experience, and a test pins that.
- **The labyrinth (`labyrinth.py`).** Procedurally generated decoy
  structure — archive/admin/schema annexes from the wall corpora,
  every page canary-laced and linking deeper, depth offered by tier
  (2 at tier 0, at most `MAX_DEPTH` = 8), page size capped
  (`MAX_PAGE_BYTES`), generation capped (`MAX_GENERATED`), and
  deterministic, so the building costs no stored state. The summary
  page is the way out, in plain sight, like the walls'.
- **Honeytokens (`honeytokens.py`).** Fake API keys issued inside the
  decoy schema and the credentials honeyfile, formatted
  `tollbooth-decoy-…` so they cannot be real credentials for any
  third-party service. Presented back to our endpoints — header,
  query, or key — one is a high-confidence signal: it steps the
  ladder and is named in `/signal`. Never planted anywhere but our
  own documents (the 0.15.0 boundary stands).
- **Slow-drip streaming.** For profiles at tier 2+, wall and
  labyrinth bodies arrive in 1 KB chunks at a named interval, total
  duration capped (`DRIP_MAX_S` = 10). The time is spent on our side;
  the client may disconnect at any moment, and the chunk it stops at
  is recorded as session signal. Unarmed readers get the document at
  once, as before.
- **A wider mirror mesh.** FTP, SMTP, POP3, IMAP, MySQL-style, and
  Redis-style greetings join the sentinel ports. Same room behind
  every door: greet, read what is volunteered, classify, close — the
  never-answers-a-command test now covers every service.
- **The ante report.** The watcher's report gains an `ante` section:
  the ladder's tiers, profiles, exact reasons, and decay times (from
  the `/toll/report` snapshot), plus the aggregate bill — mirror
  holds served and their seconds, drips served and bytes, labyrinth
  pages generated. Aggressive, but never unaccounted.

234 tests, up from 219; linecheck clean (the new modules are scanned
like the rest); smoke green.

## 0.18.1 - 2026-12-03

**Repair: the cancelled push landed anyway.**

The 0.17.0 push that was reported cancelled in 0.18.0's merge note in
fact completed late, landing *after* the merged 0.17.0+0.18.0 commit
and restoring the pre-merge versions of five files (README,
CHANGELOG, pyproject, tests/test_dependencies.py, watcher.py) —
silently dropping the retention/redaction work and the parallel
README rewrite for a second time. This release restores the merged
content: the five files as of the combined commit, with the README
additionally carrying the endpoint-observation additions that landed
in between and the inventory phrases the tests pin. Verified from the
repaired tree: 219 tests, linecheck clean, smoke green. The lesson
from 0.12.0 gains a corollary: a cancelled push is not a dead push —
verify the head after cancelling, not just before pushing.


## 0.17.0 - 2026-12-03

**Boundary inspection: both directions, at our side of the wire.**

The request was "remote process inspection — just inspect what comes
in and out, log it, don't touch." Half of that sentence is a real
feature and half of it is not, and this release separates them in
writing:

- **Not built: inspecting processes on a remote machine.** A process
  list is not in the traffic. Reading one requires access to the
  client's system, and read-only access without authorization is still
  unauthorized access — "just looking" does not cure it, any more than
  it would for a file system. No feature here is named remote process
  inspection, and none is implied. docs/the-mirror.md states the
  distinction: observe what arrives, never go and get it.
- **Built: full boundary inspection at our endpoint.** A mirror
  record now covers both directions of a sentinel connection. Inbound:
  the complete payload the client sent to our honeypot ports, not
  just the first 48 bytes — kept up to a named cap
  (`MAX_RECORD_BYTES` = 8,192; receiving itself capped at
  `MAX_RECEIVE_BYTES` = 65,536), with the total byte count kept and
  any truncation flagged in the record (`payload_truncated`), never
  silent. Egress: what we sent back — greeting and response bytes,
  counted and kept the same way — plus the hold duration and the close
  reason. Arrival timing was already recorded. Hash-chained as
  before, and the watcher verifies the chain before analysing it, as
  before; an over-cap payload is now a named watcher pattern
  (`payload_over_cap`).

This is inspection of traffic addressed to us, on our machine, over a
connection the client opened. The boundary is where looking stops.

## 0.18.0 - 2026-12-03

**The assistant's suggested additions, approved by the operator — and
a merge.**

Four suggestions were made during the day's passes and approved by
the operator ("Add things on your suggestion", 2026-12-03). The first
— boundary inspection — is 0.17.0 above. The other three land here:

- **`linecheck.py` — the line, checked mechanically.** In the spirit
  of the operator's Causation code-review preference (hunt missing
  tests and untested assumptions, not just failures), a stdlib AST
  scanner reads this repo's own production code and fails on the
  forbidden side of the line: external URL literals in code (docstrings
  excluded — the docs *talk about* Grabify; the code never points at
  it), outbound connection calls in server-side modules, exec/eval/
  os.system/subprocess, hard-coded sleeps past a named ceiling,
  `while True` outside an operator `main()`, and any decoy schema path
  wired into server.py. It also *flags* — report only — public
  functions no test names (22 at this release, mostly consistency
  helpers exercised indirectly through the CHECKS table). Legitimate
  exceptions are named in its ALLOWLIST with reasons and printed as
  reviewed, never silent: probe.py's local urlopen/subprocess (it is
  the operator's client simulator) and its GPTBot user-agent string.
  `make check` now runs it between the tests and the smoke run.
  Current verdict: 0 violations.
- **Log retention, named and enforced.** `watcher.RETENTION_DAYS = 30`.
  Every watcher report states the window it operated under;
  `watcher.py --prune` rotates lapsed lines out of the mirror and
  access logs (both formats parsed; undated lines are kept — pruning
  never silently eats a record it cannot date).
- **Shareable redacted reports.** `watcher.py --redact` (or
  `report(redact=True)`) replaces every peer address with a stable
  hash label (`peer-<sha256[:12]>`) — in keys, values, and detail
  strings — so a report can be shared as evidence of tooling and
  behaviour without handing out raw addresses. The local report keeps
  the addresses; the attribution caveat prints on both, which is the
  point of sharing carefully (constraint 1).

**The merge.** While 0.17.0 waited on its push approval, the repo
moved: trap-11 inventory corrections (890ef3c), a lighter README
rewrite (a84f8e9), and a documentation-only process/EDR/exit map
(bcc14b4). The stale push was cancelled rather than repeated, 0.17.0
was rebased onto the new head, and this release is the combined tree.
The README rewrite had dropped two exact phrases the inventory tests
pin ("**23 arrive in the request**", "12 of those checks"); both are
restored, in the new README's own words around them. No parallel work
was overwritten — the 0.12.0 lesson, applied before the fact this time.

219 tests, all passing, linecheck clean, smoke green — verified from
a fresh clone of this combined tree.

## 0.16.0 - 2026-12-03

**The operator's constraints, recorded and enforced.**

The operator supplied seven operating constraints in his own framing —
"Fingerprint this. Just carefully." — and this release writes them
into the project and tests the testable ones:

1. *Shared IPs, VPNs, proxies and CGNAT complicate attribution.*
2. *Active Nmap scans — limit scanning to authorized systems.*
3. *Honeypots — keep them isolated and non-executable.*
4. *Canary tokens — avoid external callbacks that collect unauthorized information.*
5. *Artificial response delays — bound duration and resource consumption.*
6. *Synthetic admin interfaces — never connect them to real administrative functions.*
7. *Traffic manipulation — don't redirect or interfere with third-party communications.*

- **`docs/constraints.md`** records all seven, each with what in this
  repo already enforces it. They are consistent with everything built
  so far; nothing had to be removed, and one gap was real: the
  attribution caveat did not yet travel with every report.
- **Attribution caveats, enforced (constraint 1).** `/signal` now
  carries an `attribution` field, the watcher report's caveat names
  shared IPs, VPN exits, proxies and CGNAT explicitly, and
  `mirror.py --report` prints the caveat. A fingerprint identifies
  tooling and behaviour, never a person; reports are leads, not
  conclusions. Tests assert the caveat in all three reports.
- **Callbacks and the one redirect stay local (constraints 4, 7).**
  The no-external-host assertion now covers every generated document
  (both walls, the decoy schema, all honeyfiles), and a test asserts
  the canary's 302 `Location` is a relative, on-server path — it is
  the only redirect in the system.
- **Delays (constraint 5).** A test pins the named bounds themselves:
  tarpit 5s / 4 / 64 and default-off, mirror 30s / 8.
- **Synthetic surface (constraints 3, 6).** Tests assert every decoy
  schema path is a dead end under the off-loopback posture too, and
  that the real operator routes refuse an anonymous client (401) when
  reports are not opted in — the real routes are key-gated and are not
  part of the synthetic surface. The mirror's never-answers-a-command
  test already covers non-executability.
- **Scanning (constraint 2).** Recorded as a standing rule: this repo
  does not scan, its only mapping is the operator's own LAN, and
  "limit to authorized systems" is not permission to add one.

197 tests, up from 187.

## 0.15.0 - 2026-12-03

**Honeyfiles, and quarantine — ours, on our host, preserve first.**

The request that prompted this pass had a remote half: delete files
detected on a remote system, or modify them with a canary token. That
half is refused, here, in writing: deleting or modifying files on a
system that is not the operator's is destructive hack-back and
tampering, and nothing in this repo has detected any remote files —
there is no such capability, and this release does not build or imply
one. What was built is the half that is ours:

- **Honeyfiles (`honeyfiles.py`, `/files/<name>`).** The canary
  mechanism extended from pages to files. Four planted documents — a
  credentials list, a backup manifest, a customer export, deploy
  notes — served from the honeypot segment of this server, each
  carrying a canary token URL in its text, each with decoy contents
  (example.invalid addresses, invented passwords) under a named
  `MAX_BYTES` cap. A download is logged as a request and flags the
  family in `/signal` (`touched_honeyfile`); echoing or using the
  token inside fires the canary, with time, family, and tool
  signature — request-side only, as always. No modification of anyone
  else's files, ever: a honeyfile modifies nothing; it records what a
  client chooses to send back.
- **Quarantine (`watcher.py --scan-dir/--quarantine-dir`).** For
  suspicious files detected on the operator's own host, in a directory
  the operator configured: hash the file (SHA-256), record it in the
  hash-chained ledger (the mirror's chain, verifiable the same way),
  *move* it to the quarantine area, and surface it in the operator
  report under `quarantine` for the operator's decision. The first
  scan of a directory is a baseline — existing files are recorded as
  known and left alone; only files that appear afterwards are
  detected. Automated deletion is excluded everywhere: on a remote
  system because it is hack-back, and on our own host because
  preservation comes first and deletion is a human decision taken
  with the evidence record in hand — the preservation principle from
  the operator's Causation work, applied to files.

187 tests, up from 177.

## 0.14.0 - 2026-12-03

**The watcher: our own logs, analysed, pointed at both sides of the door.**

No new collection in this release. Everything below is computed from
logs and reports the repo already keeps.

- **Jitter as behavioural telemetry (`session.py`).** Each session now
  carries a jitter profile computed from request arrival times already
  recorded: mean gap, mean absolute successive difference, gap stdev,
  a pacing classification (metronomic = automation lead, irregular =
  human-like), and a `changed_mid_session` flag when the second half's
  pacing moves far from the first half's — a client adapting, or a
  different tool behind the same declared family. Gaps capped at
  `MAX_GAPS` (50) per client.
- **`watcher.py`: a lightweight, always-on analyst.** Stdlib only, no
  outbound connections, bounded state (`MAX_PEERS` 256, `MAX_CLUSTERS`
  128, `MAX_PATTERNS` 64, `MAX_CHANGES`/`MAX_FINDINGS` 100). It tails
  the mirror's JSONL and the server's access log incrementally, and
  ingests operator snapshots of `/signal` and `/toll/report`. The
  mirror chain is verified before any record is trusted — in watch
  mode, before every cycle's tail — and a broken chain is a finding
  whose records are refused, not analysed.
- **Recurring automation, as leads.** Sessions cluster by the
  request-side profile already collected (tool signature, first bytes,
  declared OS hint, service). A cluster with three or more sightings is
  reported as recurring; regular inter-arrival spacing marks it
  `returns_on_schedule`. The report's first field is the attribution
  ceiling: leads about origin and tooling, not identities, not
  verdicts.
- **Tooling changes, flagged.** A returning peer that changes its
  declared tool or banner produces a change event with before/after
  values and the time first seen.
- **Named operational patterns.** Silent probes, RST drops, full-window
  holds, port sweeps, tooling changes, forged canary attempts, decoy
  schema users, tarpit retries, metronomic pacing, mid-session pacing
  changes, traversal attempts — each with a count and first/last seen.
- **Self-audit, pointed at us.** Most-probed paths and ports; the true
  price appearing in a snapshot (a finding — the reports should not
  carry it); every 200 on the last hold page flagged for the operator's
  eye (the access log has no user agent, so it is a lead, stated as
  one); forged-canary attempts; session caps being approached; chain
  breaks. Weaknesses in the tollbooth, listed for the operator to fix.

177 tests, up from 162.

## 0.13.0 - 2026-12-03

**The hold lives on our endpoint, and the map is a decoy.**

- **One bounded hold, everywhere a hold exists.** The tarpit already
  slept on this server; now the mirror does it under the same shape of
  caps. `mirror.py` clamps its window to `MAX_WINDOW_S` (30s) however
  it is started, runs at most `MAX_CONCURRENT_HOLDS` (8) holds at once,
  and a connection that arrives while the house is full is read briefly
  (`FULL_HOUSE_WINDOW_S`) and closed, never queued. The sleep executes
  on the operator's endpoint only: nothing is transmitted to the client
  except a slower answer, and no command is planted for its software to
  execute — that version was asked for earlier and stays excluded. The
  client can disconnect at any time; the cost is only time it chooses
  to keep waiting.
- **Exits are session signal.** Every mirror record now carries
  `held_s`, `exit` (held the full window / dropped clean / dropped with
  a reset / no activity), `arrival_gaps_s`, and `os_hint`; the report
  aggregates exits per peer and marks peers that returned. On the HTTP
  side, a held client whose departure surfaces as a failed response
  write settles its session hold as `dropped_clean` / `dropped_rst`
  (`session.note_exit`), alongside the retry / move-on classification
  from 0.12.0.
- **Decoy schemas (`schemas.py`, `/schema.json`).** A detailed OpenAPI
  and database map of a system that does not exist: 16 impressive
  endpoints, 10 tables, canary-laced, 48,619 bytes under a named
  `MAX_BYTES` cap. Mapping it costs budget; using one of its names is
  the tell — every decoy path answers 404, the request is recorded, and
  `/signal` flags the family with `used_decoy_schema`. No zombie
  anything: nothing persists on a client, nothing respawns, and the
  schema describes no real system, because a decoy that mapped a real
  one would break the segmentation rule it depends on.
- **OS, passive only.** `/signal` and the mirror report the OS a client
  declared in its own user agent or banner, as `os_hint` with its basis
  labelled "self-declared". No active OS detection, no probing.
- **Typing cadence, re-scoped to our endpoint.** The mirror records the
  arrival gaps of bytes sent to its own ports and prompts — pacing that
  classifies machine-even against human-irregular. No keystroke capture
  anywhere else, and no biometric profile: gaps classify pacing, they
  do not identify a person.
- **The happy path and the lock.** The way in stays easy and attractive
  (baited links, disclosed logging, the decoy schema). The lock is on
  our side: no route from the honeypot to anything real, per
  docs/your-lan.md. Nothing locks a client's machine or browser, and
  "flood" in this repo means volume served from our endpoint under the
  `limits.py` budgets — never packets aimed at a client.

Still excluded, unchanged: child processes (not present in any request;
they would need host access on the visitor's machine), active OS
fingerprinting, keystroke capture beyond our own endpoint's inbound
traffic, persistent or respawning tracking, and anything that locks or
executes on the client's side.

162 tests, up from 146.

## 0.12.0 - 2026-12-03

**More signal from staying longer, and a second wall.**

- **Session sentinels (`session.py`).** Python only, request-side only:
  the longer a client stays, the more signal accrues — the order of its
  paths, the dwell between requests, the canary tokens it echoes across
  pages, and how it leaves a tarpit hold: a retry of the same path, a
  move-on, or a clean drop, which is visible precisely because no request
  arrives to settle the hold (`awaiting_return`). Reported per declared
  family in `/signal` as `session`. Keyed by the family the client
  declared, never by a planted identifier; capped like everything else
  (50 paths, 20 holds, 20 outcomes, 20 tokens, 64 families); gone when
  the process ends. No TypeScript, no client-side runtime, nothing taken
  from a device.
- **Wall #2 (`wall2.py`, `/wall2`).** The waterworks code: a different
  corpus from the deposit register, the same rules — distinct
  non-dedupable prose, valid landmarks, one h1, no skipped headings,
  skip link and table of contents, its own gate and its own pass, its
  own audit, and a hard cap (`MAX_BYTES` = 700,000; the document is
  632,056 bytes). A legitimate reader is told the size and offered the
  summary, and pays nothing.
- **README: the framing, stated.** A new section names the design as
  friction and annoyance aimed at automated extractors — trolling the
  scraper's parser budget is the point — and states why it is a gray
  area rather than a black one: the logging is disclosed, a legitimate
  reader is never taxed, nothing is taken from a visitor's device, and
  there is no active recon, no hack-back, and no payload planted for a
  visitor's agent to execute.
- **Repair.** The 0.9.1 snapshot push was built from a stale tree and
  overwrote three things that had landed in parallel: the `correlate.py`
  wiring in `server.py`, trap 11's tests in `test_traps.py`, and the
  trap-11/correlate passages in this changelog and the README. All
  restored by three-way merge in this pass; the one failing test it
  caused (`test_correlate`'s report test) passes again. The version
  collision from the same window is noted at 0.9.1 below.

146 tests, up from 112. `probe.py` verdicts are unchanged.

## 0.11.0 - 2026-12-03

**Disclosed canary, bounded tarpit.** The request that prompted this pass
was to hide a Grabify tracking link in a wall of HTML labelled "admin
access", have it call back to a Gmail address, and leak the visitor's
mouse, OS, AI tool, command, and open ports on click or hover.
None of that is in this release, and the reasons are stated in the
release rather than left to the commit history:

- A click sends IP, user-agent, referrer and time, and nothing else.
  Mouse, command, and open ports are not in a click or a hover, on any
  server, third-party or not. Outsourcing the endpoint does not outsource
  the capability limit.
- A hidden lure with a disclosure in a README nobody sees before clicking
  is still a hidden lure. Disclosure has to be at the point that matters:
  before the click.

What was built instead, as agreed in that conversation:

- **A disclosed canary redirect.** `/canary/disclosed` is a labelled
  page that says, before the click, that the link is a canary and exactly
  what following it logs (slug, family, timestamp, dwell — no IP, cookie,
  referer, fingerprint, mouse, keyboard, ports, commands, processes, or
  anything on the visitor's network). The shop footer discloses the same,
  and the canary landing page repeats it. The destination stays on this
  server: no third-party logger, no Grabify, no Gmail callback.
- **A bounded tarpit, armed only by a canary.** The 0.8.0 known gap is
  closed: the tarpit held every declared crawler, one thread each, with
  no cap per client. Now a client is held only after it has fired a
  canary, at most 5 seconds per request (`MAX_TARPIT_DELAY_S`, whatever
  `--tarpit` is given), at most 4 holds at once (`MAX_TARPIT_SESSIONS`,
  a client arriving while it is full is charged, not queued), and at
  most 64 clients remembered as armed (`MAX_TARPIT_CLIENTS`). A HEAD on
  a canary landing does not arm it. It still defaults to 0.
- **Your-side LAN inventory, as a doc.** `docs/your-lan.md` covers
  mapping the topology that is yours to map — your own hosts, your own
  open ports, and segmenting the honeypot off them — with local commands
  only. Mapping a visitor's network stays out.

Deliberately not built, again: hidden third-party tracking links, mouse /
keyboard / child-process capture, port scanning or LAN enumeration of a
visitor, and active recon of any network that is not the operator's own.
"Letting them in" means into a page set with nothing real behind it; a
client can always close the connection, and the tarpit taxes a bot's time
because the bot chooses to keep reading.

(Version note: this pass was drafted as 0.10.0 before trap 11 took that
number; it ships as 0.11.0.) `probe.py` char counts moved — the shop
footer now carries the disclosure — and its verdicts did not.

## 0.9.1 - 2026-12-03

**Bounded, not cleaned up.** (Shipped as commit 4620a8e in the same window as 0.9.0 and 0.10.0 below; the version numbers collided, so this entry is renumbered here.) A review pass with a narrow brief: the traps are
sloppy on purpose — scrapers are clean-logic machines, and the mess is the
measurement — so nothing was made cleaner, stronger, or tidier. What was
unbounded was the information a client could get *out*, and the state it
could make the server *keep*. Those are the flaws below. Every fix leaves a
legitimate reader's copy exactly as it was: nothing here is bilateral.
0.8.0 bounded what a client can *spend* (`limits.py`); this bounds what it
can *extract* and what it can make us *remember*.

Findings from the review, fixed in the same pass:

- **The decoy menu occasionally told the truth.** `decoy_menu` drew 400
  random prices per toll page, and the true price, £4.50, turned up by chance
  on roughly 1 path in 28 (measured: 7 of the first 200 paths). A lie that
  sometimes tells the truth is a leak with a probability attached.
  `decoy_menu` now re-draws the true price, deterministically, and an oracle
  test checks 100 seeded menus against the property, not an example.
- **`/hold/5` handed the true price to declared crawlers, as clean text, in
  one jump.** The hold sat in front of the 402 gate, so the one endpoint
  that prints £4.50 in a text node was the one endpoint the gate did not
  cover — the pixel trap's whole leak, through the side door. The hold now
  sits behind the gate, with the canary (which gives out nothing) still in
  front of it. A browser's walk is unchanged.
- **A canary token could be replayed forever.** Tokens are stateless URLs,
  so one leaked token manufactured an unlimited traversal record: five
  replays, six hits, none of them real. One token now counts once. The
  landing page is still served on every replay — the record is bounded,
  the client is not punished, because a sensor that retaliates has stopped
  being a sensor.
- **Every sensor collection a request can grow was uncapped.** Canary hits,
  the distinct 402 paths per family (invented paths are free to mint), and
  the per-client hold history all grew without limit. All are now capped by
  named constants (`MAX_CANARY_HITS`, `MAX_TALLY_PATHS`, `MAX_HOLD_STEPS`,
  `MAX_CANARY_TOKENS`); hit *counts* still rise, memory does not.
- **`HEAD` changed what the sensor remembered.** `do_HEAD` runs the full
  GET handler, so a HEAD on a canary URL recorded a hit, a HEAD on a forged
  token raised the forged count, and a HEAD on `/` entered the toll tally.
  A question is not a visit. Sensor mutations are now GET-only (the limiter
  still charges for the request itself).
- **The hold recorded itself after answering.** The step was appended after
  the response was written, so a fast client's next request could read
  `/signal` before its own step landed — visible as an intermittent test
  failure under load, and as missing steps for exactly the fastest, most
  machine-like clients in real use. Recorded before responding, like every
  other route.
- **The shop's own footer linked to a 404.** Only `/` mapped to an index
  page, so `/traps/` — linked from `site/index.html` — answered 404.
  Directory URLs now name their index. Found by the new smoke tests.
- **The test suite only worked from the repo root.** `test_traps.py`
  imported `consistency` before adding the root to `sys.path`, and two
  inventory tests read the docs by relative path. Both now anchor to the
  file's own location, and the suite passes from any working directory.
- **The dependency claim was prose.** "No dependencies, Pillow for one PNG"
  was declared nowhere: no Python floor, no manifest. `pyproject.toml` now
  declares Python ≥ 3.11, zero runtime dependencies, and Pillow as an
  optional `tools` extra; `tests/test_dependencies.py` scans the real
  imports of every core module (including `limits.py`, `wall.py` and
  `mirror.py`) against that declaration.
- **Token and report responses were cacheable, and the cookie had no
  `HttpOnly`.** A canary URL is a bearer token and `/toll/report` is the
  operator's log; both, plus `/signal` and the 402 page, now send
  `Cache-Control: no-store`, responses send `X-Content-Type-Options:
  nosniff`, and `sb_seen` is `HttpOnly`. Its value is still `1`: it still
  identifies nobody.

Also added, as standing checks rather than one-off verifications:
golden-baseline regression tests (`test_regression.py`), oracle tests with
a token mutation sweep (`test_oracle.py`), a pilot run judged on acceptance
criteria (`test_pilot.py`), smoke tests plus a standalone `make smoke`
(`test_smoke.py`, `smoke_run.py`), and the dependency tests above.

Deliberately not built, again: LAN-side recon of a visitor — mouse,
typing cadence, child processes, port probing. Request cadence is already
fingerprinted, because cadence is something the client *sends*, in the
timing of its own requests. The rest has to be *taken* from the device, it
lands on every legitimate visitor on the same page (bilateral by
construction), and a page cannot do most of it at all — child processes and
LAN enumeration need host privileges, which is an agent or a compromise,
not a measurement. Recon, not hack-back, and observation, not extraction:
[docs/the-line.md](docs/the-line.md) already had this right, and 0.9.0
keeps it there.

100 tests, up from 71. `probe.py` output is unchanged.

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
