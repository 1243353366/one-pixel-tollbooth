# The economics, in both directions

A trap that only charges the client is half a trap. The other half is what the
trap costs you, and almost nobody counts that side.

## What the client pays

The ladder is anonymous, then a key, then the operator.

- Anonymous: 60 requests and 2 MB per minute.
- A minted `paid` key: 600 requests and 200 MB per minute.
- An `operator` key: 6,000 requests and 2 GB per minute, and the only way into
  `/signal` or `/toll/report` from off loopback.

Every response carries `X-RateLimit-Limit`, `X-RateLimit-Remaining` and
`X-Quota-Bytes-Remaining`. A refusal is `429` with `Retry-After`. The 402
tollbooth still sits in front of declared crawlers with its own price header, so
a bot has two ways to be told no.

Keys are minted by `Keyring.mint()`. There is no payment processor here, and
pretending otherwise would be the kind of lie this repo is about. `mint()` is
the till: you decide who gets a key, and the code does not pretend to decide for
you.

## Why the byte budget is the one that matters

A request budget is trivially satisfied with a large body. The unit that costs
you is the byte. Sixty requests of two hundred bytes is nothing. Three requests
of 547 KB is a small host's monthly egress.

Measured, on the demo server:

```
wall 1 -> 200  547242 bytes
wall 2 -> 200  547242 bytes
wall 3 -> 200  547242 bytes
wall 4 -> 429  10 bytes      Retry-After: 60
summary -> 200
```

Three fits, the fourth does not, and the person who only wants the summary is
unaffected. That last line is the design constraint: a limit that catches your
own readers is a worse bug than the scraping it prevents.

## What you must cap on your own side

- **Bytes per window.** Above.
- **Concurrency.** 32 connections at once. A 547 KB endpoint served by an
  unbounded thread-per-connection pool is a denial of service that you host
  yourself, and it needs no attacker with skill, only one with a loop.
- **The tarpit.** Default is zero seconds, and it should stay zero on a public
  bind. Since 0.11.0 it holds only a client that has already fired a canary,
  at most 5 seconds per hold, at most 4 holds at once, and at most 64 armed
  clients — a client arriving while the tarpit is full is charged, not
  queued. Before that it held one thread per declared crawler for the whole
  delay, with the connection cap as the only backstop and no per-client cap.

## The asymmetry that catches people

Everyone caps the client. Almost nobody caps the document. So the trap becomes
the most efficient way to make you serve half a megabyte, and the better the
trap works, the better the attack on you works.

The rule that follows: **every control that costs the client something needs a
matching cap on your side, or the control is a lever pointed at yourself.**

## What this does not do

- **It is not authentication of a person.** A key is a bearer token. Whoever
  holds it, is it. Revocation is manual.
- **It does not stop a distributed client.** Per-client windows do nothing
  against ten thousand addresses. That is an upstream job, at a CDN or a WAF,
  and it is out of scope here.
- **It does not price honestly.** A flat 2p toll is theatre. Real pricing would
  be per byte, because bytes are what you actually spend. The header exists to
  make the claim visible, not to be correct.
- **It still has to name the client.** No IP is stored, but a rate limit needs
  some stable name, so the peer address is held in memory for the length of the
  window and never written to disk or to `/signal`. That is declared as a field
  in the report rather than left as a footnote in a doc nobody reads.
