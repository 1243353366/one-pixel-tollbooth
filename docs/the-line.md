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

Everything below was proposed, in roughly this order. None of it is in the repo.

| Signal | What it would actually take | Verdict |
|---|---|---|
| Port scan | A page cannot scan a LAN. It needs WebRTC or WebSocket timing against private address ranges to enumerate a visitor's router and devices. That is a known attack primitive, not a measurement. | Out. Active recon of a third party's network. |
| Child processes | No web API exists. It requires code running with host privileges, which means either a compromised machine or an installed agent. | Out. This is the rootkit question wearing a demo's clothes. |
| Keyboard activity | JavaScript sees events on your own page only. Anything beyond your own form fields is keystroke capture. | Out. That is keylogging with a stylesheet. |
| Mouse movement | Feasible on your page, and the least harmful item on the list. Also the least useful: it is a weak bot signal and a strong privacy one. | Out. The trade is bad in both directions. |
| BSSID / SSID | Not exposed to JavaScript at all. The Geolocation API returns coordinates, not Wi-Fi identifiers. BSSID collection has historically meant war-driving or native privilege, and it is regulated in most jurisdictions for good reason. | Out, and technically impossible from a page. |
| Browser fingerprint | Canvas, WebGL, audio and font enumeration all work. This is exactly what GDPR, ePrivacy and CCPA treat as personal data collection requiring disclosure and consent. | Out unless disclosed, consented, and genuinely necessary. |
| Hardware characteristics | Same as fingerprinting, with more entropy and less justification. | Out. |

Note what the table is not saying. It is not saying these are hard. Several are
easy. It is saying the difficulty is not the constraint, the target is.

---

## What you can have instead, and it is most of what you wanted

The reason the list above feels necessary is a wrong assumption: that a bot is
identifiable by its machine. It is not. A bot is identifiable by **inconsistency**,
and the inconsistency is in what it sends you.

Everything below is derived only from the request line, the headers and their
order, the sequence of paths, and the timing. `/signal` reports exactly this and
nothing else.

| Observation | What it catches |
|---|---|
| Did it fetch the stylesheet? | A renderer does. An HTML parser does not. |
| Did it fetch the image? | The price is a PNG. A text extractor never asks for it. |
| Did it follow a link no person can see? | Anything that reads the DOM and then acts on it. |
| Did it ask for `robots.txt` and then walk a disallowed path? | Crawlers that perform compliance as a formality. |
| What is the gap between requests, and the concurrency? | A person reads at human speed. A scraper is a metronome. |
| Does the header stack match the claimed client? | `User-Agent: iPhone` with no `Accept-Language`, no `Accept` for images, and headers in `curl` order. |
| Does it echo state it was never given? | A cookie it invented, a token from another session, a `Referer` for a page that does not link there. |

None of that touches the visitor's machine. All of it is admissible as ordinary
server logging. And it separates machines from people more reliably than a canvas
hash does, because a fingerprint answers "which device" and these answer "does
this thing behave like a browser", which is the actual question.

---

## On hiding it in a boring environment

The instinct is right and the object is wrong.

A boring page is an excellent honeypot precisely because it has no tells. Nothing
about it is interesting, so nothing about it attracts a person, and the only
traffic that reaches the hidden blocks is traffic that reads the DOM. Keep that.

What must not be hidden is that you are collecting. Concealing the canaries is a
design choice. Concealing the collection is the thing that turns a sensor into
spyware, and it is also the thing that converts a defensible log into a
disclosure obligation you have already breached.

The split, in one line: **hide the bait, disclose the logging.**

---

## If you actually want device data

Then ask for it. A permission prompt, a stated purpose, a retention period, a
delete path. That is a product decision with a consent flow attached, and it is a
different kind of project from this one. It is not a trap, and it should not be
built as one, because the moment collection is covert the consent is void and
what is left is the liability without the permission.

The repo stays on the observation side of the line. That is not a limitation of
the technique. It is the technique.

---

## Correlation: two techniques wearing one sentence

"The strongest fingerprints are fifty weak signals plus correlation" is true,
and it describes two different things.

| Technique | What it produces | Status |
|---|---|---|
| Contradiction within one request | this client is lying about being a phone | built, `consistency.py` |
| Aggregate across a window | these forty requests share one stack | built, `correlate.py` |
| Linkage across visits | this is the same person as last Tuesday | not built |

The first two are statements about a request or about a population. Neither
needs an identifier. The third is a persistent identifier assembled out of weak
signals, which is what makes fingerprinting harmful and what the law treats as
personal data.

`correlate.py` keeps clusters in memory for a window and drops them when the
window closes. A cluster carries a signature, a count, a family tally, an age
and a verdict. No path, no address, no cookie, no per-client identifier, and a
test pins that key set so it cannot quietly grow.

The detail that decides which side of the line you are on is the signature. It
uses header order and declared platform, cut coarse on purpose, and the language
is truncated to its primary tag. The moment the signature includes a full
locale, a screen size, or a rendered canvas, it stops describing software and
starts describing a household.

---

## Collectors you do not run

A decoy that sends the visitor to a third-party link shortener is not a trap on
your server. It is a handoff. The address, the user agent and the timing leave
your machine and land in someone else's retention policy, and any declaration
that you store no address becomes false the moment the link is pasted in.

Two consequences, and both are engineering rather than moral:

- You cannot verify what the collector keeps or who else reads it.
- The decoy sits on a public page, so it collects whoever clicks it, not whoever
  you meant. A trap that cannot separate a bot from a curious reader is a net
  negative, and it is the exact failure this repo keeps finding: the target is
  the visitor.

The hover canary is therefore a CSS `background-image` load to a local endpoint.
A server cannot observe a hover. It can observe a resource fetch, so the hover is
written as one. Same signal, record stays local, and because the box sits at
`left: -9999px` only a synthetic pointer can reach it.

---

## Addendum, 2026-12-03 (0.11.0): the disclosed canary and the bounded tarpit

The request was to hide a third-party tracking link, label it "admin access",
and have it leak a visitor's mouse, AI tool, command and open ports. The
answer in the conversation was: the redirect is doable, the data is not in a
click, and a README note is not disclosure at the point that matters.

What shipped: `/canary/disclosed`, a labelled page that states the logging
before the click, with the destination kept on this server; a tarpit that
only holds a client that has already fired a canary, capped at 5 seconds a
hold, 4 holds at once, 64 armed clients; and `docs/your-lan.md`, which maps
the topology that is yours — your own LAN — instead of a visitor's. What
did not ship, and still does not: hidden third-party loggers, mouse /
keyboard / process capture, port scans, and LAN enumeration of a visitor.
"Your LAN is your business" stops at the edge of it.

---

## Addendum, 2026-12-03 (0.16.0): the operator's constraints

The operator supplied seven operating constraints in his own framing —
attribution is complicated by shared IPs, VPNs, proxies and CGNAT;
scanning is limited to authorized systems; honeypots stay isolated and
non-executable; canary tokens avoid external callbacks; delays are
bounded in duration and resource use; synthetic admin interfaces are
never wired to real functions; third-party communications are not
redirected or interfered with. They are recorded in full in
[constraints.md](constraints.md), each with what enforces it, and the
testable ones are tested in `tests/test_constraints.py`. They do not
move the line in this document. They describe, from the operator's
side, exactly where this repo already stands relative to it — and they
bind the fingerprinting work the way the line binds everything else:
carefully, on our side, with the caveats travelling with the data.
