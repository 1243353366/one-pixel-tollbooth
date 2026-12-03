#!/usr/bin/env python3
"""Session sentinels: what accrues while a client stays, from requests alone.

A single request says little. A session says more, and everything it says
was *sent*: the order of the paths, the dwell between requests, which
canary tokens the client echoed back across pages, and what it did after
the tarpit held it — dropped, retried the same path, or moved on. The
longer a client stays, the more of this accrues, and that is the point:
signal that costs a short visit nothing and a long extraction its shape.

These are sentinels, not trackers. They are keyed by the family a client
*declared* in its own user agent — the same key /signal already uses —
never by an identifier planted on the client. They observe the server's
own events (a request arrived, a hold was served, a token was presented).
They do not run on the client, take nothing from its device, and follow
nobody across visits: when the process ends, the sessions end.

Every collection is capped, like everything else a request can grow:
MAX_SEQUENCE paths in order, MAX_HOLDS tarpit holds, MAX_OUTCOMES
post-hold outcomes, MAX_TOKENS canary slugs, MAX_CLIENTS families.
"""

from __future__ import annotations

import threading

MAX_SEQUENCE = 50      # paths kept, in the order they were requested
MAX_HOLDS = 20         # tarpit holds kept per client
MAX_OUTCOMES = 20      # post-hold outcomes kept per client
MAX_TOKENS = 20        # canary slugs echoed, kept per client
MAX_CLIENTS = 64       # families remembered at once


class SessionLog:
    """Bounded, per-family session records. Thread-safe; stdlib only."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._clients: dict[str, dict] = {}

    def _client(self, family: str) -> dict:
        client = self._clients.setdefault(family, {
            "sequence": [], "holds": [], "outcomes": [], "tokens": [],
            "pending_hold": None, "first": None, "last": None,
        })
        while len(self._clients) > MAX_CLIENTS:
            self._clients.pop(next(iter(self._clients)))
        return client

    def observe(self, family: str, path: str, at: float) -> None:
        """Record one request, and settle any hold it follows.

        The first request after a tarpit hold classifies the exit: the
        same path again is a retry, a different path is a move-on, and
        no request at all leaves the hold 'awaiting return' in the
        summary — a clean drop is visible precisely because nothing
        arrives to settle it.
        """
        with self._lock:
            client = self._client(family)
            pending = client["pending_hold"]
            if pending is not None:
                client["outcomes"].append({
                    "after_path": pending["path"],
                    "gap_s": round(at - pending["at"], 3),
                    "behaviour": (
                        "retried_same_path" if path == pending["path"]
                        else "moved_on"
                    ),
                    "next_path": path,
                })
                del client["outcomes"][:-MAX_OUTCOMES]
                client["pending_hold"] = None
            client["sequence"].append(path)
            del client["sequence"][:-MAX_SEQUENCE]
            if client["first"] is None:
                client["first"] = at
            client["last"] = at

    def note_hold(self, family: str, path: str, at: float, delay: float) -> None:
        """A tarpit hold was served to this client. Its exit is unsettled."""
        with self._lock:
            client = self._client(family)
            hold = {"path": path, "at": round(at, 3), "delay_s": delay}
            client["holds"].append(hold)
            del client["holds"][:-MAX_HOLDS]
            client["pending_hold"] = hold

    def note_exit(self, family: str, behaviour: str, at: float) -> None:
        """Settle a pending hold with an exit the server observed itself.

        Used when the held client's departure is visible without a next
        request: the response write failed because it had already gone
        (a clean drop, or a reset). The next-request classification in
        observe() covers the clients that come back; this covers the
        ones that do not.
        """
        with self._lock:
            client = self._client(family)
            pending = client["pending_hold"]
            if pending is None:
                return
            client["outcomes"].append({
                "after_path": pending["path"],
                "gap_s": round(at - pending["at"], 3),
                "behaviour": behaviour,
                "next_path": None,
            })
            del client["outcomes"][:-MAX_OUTCOMES]
            client["pending_hold"] = None

    def note_token(self, family: str, slug: str) -> None:
        """A canary token this client presented, echoed from another page."""
        with self._lock:
            client = self._client(family)
            client["tokens"].append(slug)
            del client["tokens"][:-MAX_TOKENS]

    def summary(self, family: str) -> dict:
        """The accrued session, as /signal reports it. Copies, not views."""
        with self._lock:
            client = self._clients.get(family)
            if client is None:
                return {"requests_seen": 0, "span_s": None,
                        "path_sequence": [], "canary_tokens": [],
                        "tarpit_holds": [], "post_hold": [],
                        "awaiting_return": False}
            return {
                "requests_seen": len(client["sequence"]),
                "span_s": (
                    round(client["last"] - client["first"], 3)
                    if client["first"] is not None and client["last"] is not None
                    else None
                ),
                "path_sequence": list(client["sequence"]),
                "canary_tokens": list(client["tokens"]),
                "tarpit_holds": [dict(h) for h in client["holds"]],
                "post_hold": [dict(o) for o in client["outcomes"]],
                "awaiting_return": client["pending_hold"] is not None,
            }
