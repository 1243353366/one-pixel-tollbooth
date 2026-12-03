# Where this stops

A note on the boundary between anti-scraping and reconnaissance, written because
the line is easy to cross one plausible step at a time.

The sequence goes like this. You start with a page that logs requests. Then you
notice you could learn more. Ports, child processes, mouse, keyboard, BSSID,
hardware. Each step is technically interesting, and each one moves the target
from **the thing scraping you** to **the person visiting you**.

The two activities look adjacent and are not.

| | observing a request | interrogating a client |
|---|---|---|
| target | the client that asked | the device behind it |
| what you get | what they chose to send | what you extracted from them |
| who else is affected | nobody | every real visitor on the same page |
| consent | not required, it is your log | required, and usually absent |
| if it goes wrong | you have a bad log line | you have built spyware |

The test that settles most cases: **did the client send it to you, or did you go
and get it?** A user agent is sent. A canvas hash is taken.

---

## The specific list

Everything below was proposed, in roughly this order. None of it is collected
from visitors by this repo.

| Signal | What it would actually take | Verdict |
|---|---|---|
| Port scan | A page cannot scan a LAN. Attempts to infer private services through browser timing are still probing a visitor’s network. | Out. No visitor-network probing. |
| Child processes | A web request does not reveal process lineage. Seeing parent/child processes requires an authorized local OS record or endpoint sensor on that machine. | Out for visitors. Operator-owned process/EDR documentation is separate, passive, and documented in [process-edr-exits-map.md](process-edr-exits-map.md). |
| Keyboard activity | JavaScript sees events on your own page only. Anything beyond your own form fields is keystroke capture. | Out. That is keylogging with a stylesheet. |
| Mouse movement | Feasible on your page, and the least harmful item on the list. Also the least useful: it is a weak bot signal and a strong privacy one. | Out as visitor telemetry. A CSS canary can observe a local resource request, not the pointer itself. |
| BSSID / SSID | Not exposed to JavaScript in ordinary web pages. BSSID collection has historically meant war-driving or native privilege. | Out. |
| Browser fingerprint | Canvas, WebGL, audio and font enumeration can create identifying signals. | Out as client-side collection. This project’s request-side checks do not render or inspect the client. |
| Cookies | A server can set a cookie and observe whether that same service cookie returns on a later request. | In this narrow form only: fixed service cookie, presence/count only; no cookie-store scan or value logging. |
| Browser extensions | Ordinary requests do not reliably disclose installed extensions. | Out. No extension probing or fingerprinting. |
| Request jitter | A server can compare arrival times of requests it receives. | In, as a bounded and noisy endpoint-side behavioral hint, never a reliable identity or automation verdict. |
| Hardware characteristics | Requires device-side measurement or privileged access and can be highly identifying. | Out. |

Note what the table is not saying. It is not saying these are hard. Several are
easy in an authorized endpoint-management environment. It is saying that a
visitor’s request does not authorize inspecting their device, and a server-side
project must not pretend otherwise.

---

## What you can have instead, and it is most of what you wanted

The reason the list above feels necessary is a wrong assumption: that a bot is
identifiable by its machine. It is not. A bot can sometimes be distinguished by
**inconsistency** in what it sends you.

Everything below is derived only from the request line, the headers and their
order, the sequence of paths, and the timing. `/signal` reports request-side
observations and their limits.

| Observation | What it may indicate |
|---|---|
| Did it fetch the stylesheet? | A renderer often does; an HTML parser may not. |
| Did it fetch the image? | A text extractor may never request it. |
| Did it follow a link no person can see? | A client may have read the DOM and followed its URL. |
| Did it ask for `robots.txt` and then walk a disallowed path? | A crawler may have ignored the published preference. |
| What is the gap between requests, and the concurrency? | A request pattern; not proof of a person or a bot. |
| Does the header stack fit the declared client? | A contradiction in self-declared headers. |
| Did it request a canary URL? | That URL was fetched; it does not prove which tool or person fetched it. |
| Did it return this service’s fixed cookie? | A cookie echo; not access to the browser’s cookie jar. |
| How variable are request arrival gaps? | Endpoint-side jitter, affected by network and scheduling noise. |

None of that requires inspecting the visitor’s machine. These are server-side
observations, not identity claims. Their usefulness and attribution are limited
by shared egress, spoofable headers, caching, prefetching, network conditions,
and other clients that may fetch a URL.

---

## On hiding it in a boring environment

The instinct is right and the object is wrong.

A boring page can be an effective honeypot precisely because it has no tells.
What must not be hidden is that you are collecting. Concealing the canaries is a
design choice. Concealing the logging is the thing that turns a sensor into
something else.

The split, in one line: **hide the bait, disclose the logging.**

---

## Process trees, EDR, and exits

A server cannot see a visitor’s child processes, EDR events, or endpoint exits
from an HTTP request. A connection reset tells you only that the connection
ended that way from this server’s perspective. It does not reveal the remote
process, explain why it stopped, or show its next destination.

For the operator’s own systems, documentation can map existing process lineage,
EDR coverage, retention, and process/service/connection exit definitions without
collecting new telemetry or changing controls. The map in
[`process-edr-exits-map.md`](process-edr-exits-map.md) is deliberately a
read-only documentation boundary: no endpoint commands, EDR queries, exports,
scans, configuration changes, or ingestion into this repo. Any operational
monitoring would require a separately authorized and reviewed change.

---

## Cookie echo, jitter, and a disclosed endpoint happy path

For an endpoint the operator owns or is authorized to run, the safe experiment is
simple: disclose what the endpoint observes, accept ordinary requests, and
summarize only the limited signals visible there. The server can set its own
fixed `sb_seen=1` cookie and count whether it is returned. It does not inspect a
browser’s cookie store or retain the cookie value. It can also summarize
inter-request gaps (the session keeps at most `session.MAX_GAPS` gaps per declared
family). This is request-arrival jitter, not keystroke or pointer timing, and it
is noisy: network delay, retries, caching, and scheduling all affect it.

Browser extensions are not reliably disclosed by HTTP, so this repo does not
probe or enumerate them. It does not add visitor-side scripts, EDR queries,
process discovery, or a telemetry export. See
[`endpoint-observation-map.md`](endpoint-observation-map.md) for the documented
happy path, scope, and explicit non-goals.

---

## If you actually want device data

Then ask for it. A permission prompt, a stated purpose, a retention period, a
delete path. That is a product decision with a consent flow attached, and it is a
different kind of project from this one. It is not a trap.

The repo stays on the observation side of the line. That is not a limitation of
the technique. It is the technique.

---

## Correlation: two techniques wearing one sentence

“The strongest fingerprints are fifty weak signals plus correlation” is true,
and it describes two different things.

| Technique | What it produces | Status |
|---|---|---|
| Contradiction within one request | an inconsistency in the client’s claims | built, `consistency.py` |
| Aggregate across a window | requests sharing a coarse profile | built, `correlate.py` |
| Linkage across visits | a claim that this is the same person later | not built |

The first two are statements about a request or a population. Neither needs a
persistent identifier. Linkage across visits would create one from weak signals,
which is why it is not built.

`correlate.py` keeps clusters in memory for a window and drops them when the
window closes. Its signature is deliberately coarse. A fuller locale, screen
size, or rendered canvas would say more about a household than is needed here.

---

## Collectors you do not run

A decoy that sends the visitor to a third-party link shortener is a handoff. The
address and other request metadata leave your machine and land in someone else’s
retention policy.

Two consequences, both practical:

- You cannot verify what the collector keeps or who else reads it.
- A public decoy collects whoever clicks it, not necessarily the client you
  meant. A trap that cannot distinguish a bot from a curious reader can be a net
  negative.

The hover canary is therefore a CSS `background-image` request to a local
endpoint. A server cannot observe a hover; it can observe a resource fetch. The
record stays local, and the page makes no claim to read a pointer event.

---

## Addendum, 2026-12-03 (0.11.0): the disclosed canary and bounded tarpit

The request was to hide a third-party tracking link, label it “admin access,”
and have it leak a visitor’s mouse, AI tool, command, and open ports. The
redirect is technically easy; those data do not arrive in a click, and a README
note is not disclosure at the point that matters.

What shipped: `/canary/disclosed`, a labelled page that states the logging
before the click and keeps the destination on this server; a tarpit that only
holds a client that has already fired a canary, under named bounds; and
`docs/your-lan.md`, which covers the operator’s own LAN for segmentation. What
did not ship: hidden third-party loggers, mouse/keyboard/process capture, visitor
port scans, or visitor LAN enumeration.

---

## Addendum, 2026-12-03 (0.16.0): the operator’s constraints

The operator supplied seven operating constraints: attribution is complicated
by shared IPs, VPNs, proxies and CGNAT; scanning is limited to authorized
systems; honeypots stay isolated and non-executable; canary tokens avoid
external callbacks; delays are bounded; synthetic admin interfaces are never
wired to real functions; and third-party communications are not redirected or
interfered with. They are recorded in [constraints.md](constraints.md), with
testable checks in `tests/test_constraints.py`. These constraints bind the
fingerprinting work: carefully, on our side, with caveats travelling with the
data.
