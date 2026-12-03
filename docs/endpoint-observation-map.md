# Endpoint-only cookie and timing signals

This is the safe, server-side version of the proposed experiment. It is for an
endpoint the operator owns or is authorized to run. The server accepts ordinary
requests and records only bounded observations already present at that endpoint.
It does not inspect a visitor's device, run client-side JavaScript, query an EDR,
scan a network, or install software.

## Happy path

1. **Make the service and its logging clear.** Use the disclosed canary page and
   state that requests, the service's own cookie echo, and request timing may be
   observed. Do not disguise this as an administrative login or imply that a
   signal identifies a person.
2. **Let a client connect to the operator's endpoint.** The server handles the
   HTTP request and measures what arrives there. Keep the service isolated from
   production systems and use the existing request, byte, concurrency, and state
   bounds.
3. **Observe only endpoint-side signals.** The implementation already records
   whether the client returns this service's `sb_seen=1` cookie and summarizes
   inter-request timing. It does not need to inspect a browser or its local
   storage.
4. **Read the local operator report and interpret it cautiously.** Cookie echo
   and timing are behavioral clues, not identity, intent, or proof of automation.
   Shared egress, caching, prefetching, network delay, and other clients can
   affect what the endpoint sees.
5. **Stop when the test is over.** The request/session summaries are bounded
   in-memory state; do not export them into a new telemetry store as part of this
   experiment. Follow the service's existing access and retention policy for any
   separately configured logs.

## What the endpoint can observe

| Signal | Safe endpoint-side meaning | Limit |
|---|---|---|
| Cookie echo | Whether a request returned the fixed `sb_seen=1` cookie this server previously offered; the report contains offered/returned counts | Not a scan of the browser cookie jar. Do not log cookie values or infer a person from the result. |
| Request jitter | Variation in arrival gaps between requests received by this server; session summaries retain at most `session.MAX_GAPS` gaps per declared family | Network conditions, scheduling, retries, and aggregation affect it. It is not a reliable human/bot test. |
| Connection exit | Completion, disconnect, write failure, or reset visible to this server | Does not reveal a remote process exit, the reason for disconnect, or the client's next destination. |
| Browser extensions | Nothing useful is reliably disclosed by an ordinary HTTP request | No extension probing, fingerprinting, or inventory is performed. |

The existing cookie value is a service-issued constant, not a user identifier.
The report describes its purpose in `cookie_policy` and does not include cookie
contents. Timing is calculated from requests this endpoint receives; it is not
keystroke timing, pointer tracking, or activity measured elsewhere on the host.

## Explicit non-goals

- Reading, enumerating, or testing a visitor's cookie store.
- Detecting installed browser extensions or extension behavior.
- Inferring child processes, EDR events, host exits, or network activity from a
  web request.
- Adding client-side scripts, external callbacks, persistent cross-visit
  identifiers, or a new telemetry export path.
- Treating a cookie miss, jitter score, or connection exit as attribution or a
  verdict.

The implementation points are `server.py` for the fixed cookie echo and report,
`session.py` for bounded request-gap summaries, and `tests/test_session.py` for
regression coverage. This document describes the existing behavior; it adds no
collection or runtime feature.
