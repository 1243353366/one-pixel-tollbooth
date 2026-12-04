"""The graduated response ladder: friction that escalates, and decays.

Aggression, accounted. A *profile* — a request-side shape keyed by
egress point plus declared tooling, never an identity — that keeps
offending steps up named tiers. Each tier buys the extractor a worse
experience on our endpoint only: longer holds (still under the
existing MAX caps), smaller budgets, deeper decoy structure, and
slow-drip responses. A profile that never offends never leaves tier
zero, which is exactly the experience of a normal reader.

Escalation decays. Points evaporate at a named rate while a profile
is quiet, so a shared egress — CGNAT, a VPN exit, a corporate NAT
(guardrail 1: attribution is an egress point, not a person) — never
permanently punishes the unrelated readers who later arrive through
the same address. The ladder is a state machine over behaviour, and
every transition is recorded with its reason, for the operator's
ante report.
"""

from __future__ import annotations

import time

MAX_TIER = 3
TIER_NAMES = ("reader", "curious", "armed", "persistent")
# Points at which each tier begins. Tier 0 is the default human.
TIER_THRESHOLDS = (0, 2, 5, 9)
# Offence weights: what a client *sent* that steps it up.
OFFENCES = {
    "canary_touch": 2,
    "decoy_schema": 2,
    "forged_token": 3,
    "honeytoken_presented": 4,
    "honeyfile_download": 2,
    "tarpit_retry": 1,
    "metronomic_crawl": 1,
}
# Decay: one point evaporates per quiet period, down to zero. A
# profile at the top tier needs sustained quiet to come back down —
# and it always can come back down.
DECAY_POINTS_PER_PERIOD = 1
QUIET_PERIOD_S = 900.0
MAX_PROFILES = 512
MAX_REASONS_PER_PROFILE = 16


def tier_for(points: float) -> int:
    tier = 0
    for index, threshold in enumerate(TIER_THRESHOLDS):
        if points >= threshold:
            tier = index
    return min(tier, MAX_TIER)


class Ladder:
    """Bounded per-profile escalation state."""

    def __init__(self):
        self._profiles: dict[str, dict] = {}
        self.totals: dict[str, int] = {name: 0 for name in OFFENCES}
        self.escalations = 0

    def _profile(self, key: str, now: float) -> dict:
        profile = self._profiles.get(key)
        if profile is None:
            if len(self._profiles) >= MAX_PROFILES:
                oldest = min(self._profiles,
                             key=lambda k: self._profiles[k]["last_seen"])
                del self._profiles[oldest]
            profile = {"points": 0.0, "last_offence": None,
                       "last_seen": now, "reasons": {}}
            self._profiles[key] = profile
        return profile

    def _decayed_points(self, profile: dict, now: float) -> float:
        if profile["last_offence"] is None:
            return profile["points"]
        quiet = now - profile["last_offence"]
        periods = int(quiet // QUIET_PERIOD_S)
        return max(0.0, profile["points"]
                   - periods * DECAY_POINTS_PER_PERIOD)

    def note(self, key: str, offence: str, now: float | None = None) -> int:
        """Record an offence; returns the profile's new tier."""
        now = time.time() if now is None else now
        if offence not in OFFENCES:
            return self.tier(key, now)
        profile = self._profile(key, now)
        before = tier_for(self._decayed_points(profile, now))
        profile["points"] = self._decayed_points(profile, now) \
            + OFFENCES[offence]
        profile["last_offence"] = now
        profile["last_seen"] = now
        reasons = profile["reasons"]
        if offence not in reasons and len(reasons) < MAX_REASONS_PER_PROFILE:
            reasons[offence] = 0
        if offence in reasons:
            reasons[offence] += 1
        self.totals[offence] += 1
        after = tier_for(profile["points"])
        if after > before:
            self.escalations += 1
        return after

    def tier(self, key: str, now: float | None = None) -> int:
        now = time.time() if now is None else now
        profile = self._profiles.get(key)
        if profile is None:
            return 0
        profile["last_seen"] = now
        return tier_for(self._decayed_points(profile, now))

    def points(self, key: str, now: float | None = None) -> float:
        now = time.time() if now is None else now
        profile = self._profiles.get(key)
        if profile is None:
            return 0.0
        return self._decayed_points(profile, now)

    def next_decay_at(self, key: str, now: float | None = None) -> float | None:
        """When this profile's next point evaporates, if it has any."""
        now = time.time() if now is None else now
        profile = self._profiles.get(key)
        if profile is None or profile["last_offence"] is None:
            return None
        if self._decayed_points(profile, now) <= 0:
            return None
        elapsed = now - profile["last_offence"]
        into_period = elapsed % QUIET_PERIOD_S
        return now + (QUIET_PERIOD_S - into_period)

    def report(self, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        profiles = []
        by_tier = {name: 0 for name in TIER_NAMES}
        for key, profile in self._profiles.items():
            points = self._decayed_points(profile, now)
            tier = tier_for(points)
            by_tier[TIER_NAMES[tier]] += 1
            if tier > 0 or points > 0:
                profiles.append({
                    "profile": key,
                    "tier": tier,
                    "tier_name": TIER_NAMES[tier],
                    "points": points,
                    "reasons": dict(profile["reasons"]),
                    "next_decay_at": self.next_decay_at(key, now),
                })
        profiles.sort(key=lambda p: (-p["tier"], -p["points"]))
        return {
            "tiers": by_tier,
            "profiles": profiles,
            "offences": dict(self.totals),
            "escalations": self.escalations,
            "decay": {"points_per_period": DECAY_POINTS_PER_PERIOD,
                      "quiet_period_s": QUIET_PERIOD_S},
            "attribution": "a profile is an egress point plus declared "
                           "tooling — behaviour, never a person; tiers "
                           "decay so a shared address is not a life "
                           "sentence",
        }
