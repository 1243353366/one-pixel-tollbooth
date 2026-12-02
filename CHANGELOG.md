# Changelog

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
