# Operating constraints

Seven constraints, supplied by the operator on 2026-12-03, in his
framing. They are recorded here because a constraint that lives only in
a conversation gets lost; a constraint that lives in the docs can be
tested against. Each one states the rule, and then what in this repo
already enforces it — they are consistent with everything built so
far, and the fingerprinting work (sessions, jitter, recurrence,
watcher) proceeds *inside* them. That is what "just carefully" means
here.

## 1. Shared IPs, VPNs, proxies and CGNAT complicate attribution

An origin address is an egress point: possibly a shared IP, a VPN
exit, a proxy, or a CGNAT address — possibly another victim's node
being used as a relay. So a fingerprint identifies **tooling and
behaviour, never a person**, and every report is a lead, not a
conclusion. Enforced as text that travels with the data: `/signal`
carries an `attribution` field, the watcher's report carries the same
caveat as its first field, and `mirror.py --report` prints it. Tests
assert the caveat is present in all three, so it cannot quietly drop
out of a refactor.

## 2. Active Nmap scans — limit scanning to authorized systems

This repo does not scan. The only network mapping anywhere in it is
the inventory of the operator's own LAN, in
[your-lan.md](your-lan.md), with local commands, for segmentation. No
code here probes a visitor's ports, network, or systems — active
recon of anyone else's systems is out, and there is no scanner to
limit in the first place. The constraint is recorded so that "limit
it to authorized systems" is never read as permission to add one.

## 3. Honeypots — keep them isolated and non-executable

The honeypot segment has no route to anything real (segmentation, in
[your-lan.md](your-lan.md)), its documents contain decoy data only,
and nothing in it executes: the mirror never answers a command (it
records and closes — a test asserts a command gets a closed socket,
not output), the walls and schemas are inert documents, and the
honeyfiles are text. A honeypot that can be made to run something has
stopped being a sensor.

## 4. Canary tokens — avoid external callbacks that collect unauthorized information

Every canary in this repo calls back to this server's own endpoint,
and only there. No third-party loggers, no Grabify-style services, no
external callbacks of any kind: a callback to a third party would hand
that party the visitor's data under *their* retention policy, and
collect from whoever clicks rather than from a client that declared
itself. The disclosed-canary pass (0.11.0) made this a test — no page
references an external host — and 0.16.0 extends the assertion to
every generated document (walls, schema, honeyfiles).

## 5. Artificial response delays — bound duration and resource consumption

Every delay here has a named cap, and the caps are the design:

- tarpit: `MAX_TARPIT_DELAY_S` = 5s per hold, `MAX_TARPIT_SESSIONS` =
  4 holds at once, `MAX_TARPIT_CLIENTS` = 64 armed clients; defaults
  to off (`--tarpit 0`)
- mirror: `MAX_WINDOW_S` = 30s per connection, `MAX_CONCURRENT_HOLDS`
  = 8, a full house is read briefly and closed, never queued
- everything else a client can make us keep is capped too (0.9.0), and
  what a client can spend is budgeted in `limits.py`

A client can disconnect at any moment; a delay costs it only the time
it chooses to keep waiting.

## 6. Synthetic admin interfaces — never connect them to real administrative functions

The synthetic surface — the decoy schema's impressive endpoints, the
labelled "admin access" bait, the honeyfiles — is wired to nothing.
Every decoy path answers 404 (a test walks all of them), and the
schema describes no real system. The *real* operator routes,
`/signal` and `/toll/report`, are not part of the synthetic surface:
they require an operator key off loopback, and a test asserts an
anonymous client is refused. Confusing the two surfaces — a decoy
that reaches a real function — is the failure this constraint exists
to prevent.

## 7. Traffic manipulation — don't redirect or interfere with third-party communications

The only redirect in this system is the canary's, and it stays on this
server (`/canary` → `/c/<token>`, a local path — a test asserts the
`Location` is relative). Nothing here redirects, intercepts, or
interferes with any communication between a client and a third party.
Friction applies to traffic a client sends *to us*, on our endpoint,
and to nothing in transit anywhere else.
