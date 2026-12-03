"""Correlation without linkage.

The power in fingerprinting is not one strong identifier. It is many weak ones
added together. That sentence names two different techniques and only one of
them belongs here.

Aggregate: this request stream contains a cluster sharing a header stack, a
platform claim and a cadence. That is a statement about a population. It needs
no identifier and it survives no window.

Linkage: this request is the same person as the one last Tuesday. That is a
persistent identifier assembled out of weak signals, and it is the part of
fingerprinting that does the harm. Not built, and the report says so.
"""

from __future__ import annotations

import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Mapping


def signature(headers: Mapping[str, str]) -> str:
    """A cluster key, deliberately coarse.

    Header order and the declared platform are properties of the client
    software, not of the person. Language is cut to its primary tag for the
    same reason: "en" groups a tool, "en-GB" starts to group a household.
    """
    norm = {k.lower(): v for k, v in headers.items()}  # order preserved
    order = ",".join(norm.keys())
    platform = (norm.get("sec-ch-ua-platform") or "").strip('"').lower()
    lang = (norm.get("accept-language") or "").split(",")[0]
    lang = lang.split(";")[0].strip().lower().split("-")[0]
    return f"{order}|{platform or '-'}|{lang or '-'}"


@dataclass
class Cluster:
    signature: str
    first: float
    last: float
    count: int = 0
    families: Counter = field(default_factory=Counter)


class Clusterer:
    """A window, and nothing that outlives it."""

    def __init__(self, window_s: float = 300.0, clock=time.monotonic):
        self.window_s = window_s
        self._clock = clock
        self._lock = threading.Lock()
        self._clusters: dict[str, Cluster] = {}

    def _prune(self, now: float) -> None:
        for key in [k for k, c in self._clusters.items() if now - c.last > self.window_s]:
            del self._clusters[key]

    def add(self, sig: str, family: str) -> None:
        now = self._clock()
        with self._lock:
            self._prune(now)
            cluster = self._clusters.get(sig)
            if cluster is None:
                cluster = Cluster(signature=sig, first=now, last=now)
                self._clusters[sig] = cluster
            cluster.last = now
            cluster.count += 1
            cluster.families[family] += 1

    @staticmethod
    def _verdict(count: int, families: Counter) -> str:
        named = [f for f in families if f not in ("unclassified", "human")]
        if count >= 20:
            return "a population: many clients, one stack"
        if count >= 5 and named:
            return f"a cluster: {len(named)} named tool famil{'y' if len(named) == 1 else 'ies'}"
        if count >= 5:
            return "a cluster: consistent stack, no declared family"
        return "too few to say"

    def report(self) -> list[dict]:
        now = self._clock()
        with self._lock:
            self._prune(now)
            rows = [
                {
                    "signature": c.signature,
                    "count": c.count,
                    "families": dict(c.families),
                    "age_s": round(now - c.first, 1),
                    "verdict": self._verdict(c.count, c.families),
                }
                for c in self._clusters.values()
            ]
        return sorted(rows, key=lambda r: -r["count"])


DECLARATION = {
    "retained": "clusters in memory for the window only",
    "not_retained": ["path", "ip", "cookie", "any per-client identifier"],
    "linkage_across_visits": "not built: that is a persistent identifier made of weak signals",
}
