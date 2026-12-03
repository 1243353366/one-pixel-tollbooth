"""Two directions of cost, because only one of them is usually counted.

The tollbooth makes a request expensive for the client. A listener that charges
nobody and caps nothing makes requests expensive for you: one 547 KB document
fetched in a loop is your bandwidth, your threads, and your log.

So cost is applied symmetrically. Every tier carries a request budget and a byte
budget over a window. A byte budget matters more than a request budget here,
because the expensive thing in this repo is not the request count, it is
`/wall` at half a megabyte a fetch.

The identity used for limiting is the API key if one is presented, and otherwise
the peer address. That address is held in memory for the length of the window
and is never written to the log or to `/signal`. A rate limit needs *some*
stable name for a client; this is the least of them, and it is declared rather
than hidden.
"""

from __future__ import annotations

import hmac
import secrets
import threading
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class Tier:
    name: str
    requests: int
    nbytes: int
    window_s: float


TIERS = {
    # A person reading the summary, the traps and the docs never comes close.
    "anonymous": Tier("anonymous", requests=60, nbytes=2_000_000, window_s=60.0),
    # A paying client. Still finite, because payment is not a licence to loop.
    "paid": Tier("paid", requests=600, nbytes=200_000_000, window_s=60.0),
    # You, reading your own logs.
    "operator": Tier("operator", requests=6_000, nbytes=2_000_000_000, window_s=60.0),
}


@dataclass
class Window:
    started: float
    requests: int = 0
    nbytes: int = 0


class Limiter:
    """Fixed windows per client. Boring on purpose: a sliding log is a memory leak."""

    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._windows: dict[str, Window] = {}

    def take(self, who: str, tier: Tier, nbytes: int = 0) -> tuple[bool, float, int, int]:
        """Reserve one request and `nbytes`.

        Returns (allowed, retry_after_s, requests_left, bytes_left). Reserving
        rather than recording after the fact means a client cannot overrun the
        budget by pipelining requests faster than the counter updates.
        """
        now = self._clock()
        with self._lock:
            window = self._windows.get(who)
            if window is None or now - window.started >= tier.window_s:
                window = Window(started=now)
                self._windows[who] = window

            elapsed = now - window.started
            retry = max(0.0, tier.window_s - elapsed)

            if window.requests + 1 > tier.requests:
                return False, retry, 0, max(0, tier.nbytes - window.nbytes)
            if window.nbytes + nbytes > tier.nbytes:
                return (
                    False,
                    retry,
                    tier.requests - window.requests,
                    0,
                )

            window.requests += 1
            window.nbytes += nbytes
            return True, 0.0, tier.requests - window.requests, tier.nbytes - window.nbytes

    def reset(self) -> None:
        with self._lock:
            self._windows.clear()


class Keyring:
    """Keys are minted by the operator. There is no payment processor here, and
    pretending otherwise would be a lie: `mint()` is the till."""

    def __init__(self, operator_key: str | None = None):
        self._lock = threading.Lock()
        self._keys: dict[str, Tier] = {}
        if operator_key:
            self._keys[operator_key] = TIERS["operator"]

    def mint(self, tier: str = "paid") -> str:
        if tier not in TIERS:
            raise ValueError(f"unknown tier: {tier}")
        key = "sb_" + secrets.token_urlsafe(24)
        with self._lock:
            self._keys[key] = TIERS[tier]
        return key

    def revoke(self, key: str) -> bool:
        with self._lock:
            return self._keys.pop(key, None) is not None

    def lookup(self, key: str | None) -> Tier | None:
        if not key:
            return None
        with self._lock:
            for candidate, tier in self._keys.items():
                if hmac.compare_digest(candidate, key):
                    return tier
        return None
