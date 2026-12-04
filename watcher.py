#!/usr/bin/env python3
"""The watcher: analysis of our own logs, pointed at both sides of the door.

Everything this reads already exists: the mirror's hash-chained JSONL,
the server's access log, and operator snapshots of /signal and
/toll/report. It collects nothing new, connects nowhere, and runs on
stdlib Python like the rest of the repo. Its memory is capped the same
way the server's is: named constants, visible below.

It produces three kinds of lead, and calls them leads:

* **Recurring automation.** Sessions clustered by the request-side
  profile already collected — tool signature, first bytes, declared OS
  hint, cadence and jitter. A cluster that returns on a schedule, or
  with an identical profile, is recurring automation. That is a claim
  about origin and tooling, never about a person: the attribution
  ceiling from docs/the-mirror.md applies to every line of the report.
* **Tooling changes.** When a returning peer or cluster changes what it
  declares — banner, tool, header order, jitter profile — the change is
  flagged with before/after values and the time it was first seen.
* **Self-audit.** The same machinery pointed at us: which of our
  endpoints are probed most, any place the true price appeared or
  nearly did, bypass and replay attempts, caps being approached, and
  any break in the mirror's hash chain. These are weaknesses in the
  tollbooth, listed for the operator to fix — a checker for this repo
  the way Causation has one for evidence.

The mirror log is verified before it is trusted: a broken chain means
the log is evidence of tampering, not of traffic, and its records are
refused until the operator deals with it.

    python3 watcher.py --mirror mirror.jsonl --access server.log
    python3 watcher.py --mirror mirror.jsonl --watch 60 --out report.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time
from datetime import datetime, timezone

import mirror as mirror_mod

MAX_PEERS = 256        # peers remembered at once
MAX_CLUSTERS = 128     # profile clusters remembered at once
MAX_PATTERNS = 64      # named patterns remembered at once
MAX_CHANGES = 100      # tooling-change events kept
MAX_FINDINGS = 100     # self-audit findings kept
MAX_ARRIVALS = 64      # arrival times kept per cluster (schedule check)
MAX_PROBED = 200       # distinct paths/ports counted
MAX_KNOWN_FILES = 512  # files baselined in a watched directory
MAX_QUARANTINED = 100  # quarantine events kept in the report

# Log retention (0.18.0): named, finite, and stated in every report.
# --prune rotates lines older than the window out of a log file; the
# window is short on purpose — the watcher needs recent behaviour,
# not an archive of visitors.
RETENTION_DAYS = 30

ATTRIBUTION = (
    "leads about origin and tooling, not identities and not verdicts: "
    "a cluster is a shape in our own logs, and a shape is not a person. "
    "An origin address is an egress point — possibly a shared IP, a VPN "
    "exit, a proxy, or a CGNAT address, possibly another victim's node"
)

_ACCESS_RE = re.compile(r'"(GET|HEAD|POST) ([^ ]+) [^"]*" (\d{3}) ')


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def quarantine_file(path: str, quarantine_dir: str, ledger_path: str) -> dict:
    """Preserve first: hash, chain the record, then move — never delete.

    The evidence record exists before the file moves, and it stays
    verifiable in the same hash chain the mirror uses. What happens to
    the quarantined copy afterwards is the operator's call.
    """
    os.makedirs(quarantine_dir, exist_ok=True)
    digest = _sha256(path)
    size = os.path.getsize(path)
    at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    stamp = at.replace(":", "").replace("-", "").replace(".", "")
    target = os.path.join(quarantine_dir, f"{stamp}-{os.path.basename(path)}")
    record = {
        "kind": "quarantine",
        "ts": at, "at": at,
        "original": os.path.abspath(path),
        "quarantined_to": os.path.abspath(target),
        "sha256": digest,
        "bytes": size,
    }
    mirror_mod.Ledger(ledger_path).append(record)
    shutil.move(path, target)
    return record


def _epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def redact_peer(peer: str) -> str:
    """A stable, shareable label for a peer: same peer, same label in
    every report, with no address in it."""
    digest = hashlib.sha256(peer.encode("utf-8")).hexdigest()[:12]
    return f"peer-{digest}"


def prune_lines(lines: list[str], retention_days: int,
                now: datetime | None = None) -> tuple[list[str], int]:
    """Drop timestamped log lines older than the retention window.

    Understands the two formats this repo writes: mirror JSONL (an ISO
    ``ts`` field) and the server's access log (``[dd/Mon/yyyy:...]``).
    Lines with no readable timestamp are kept — pruning never silently
    eats a record it cannot date.
    """
    now = now or datetime.now(timezone.utc)
    cutoff = now.timestamp() - retention_days * 86400
    kept: list[str] = []
    removed = 0
    for line in lines:
        stamp: float | None = None
        text = line.strip()
        if text.startswith("{"):
            try:
                stamp = datetime.fromisoformat(
                    json.loads(text)["ts"]).timestamp()
            except (ValueError, KeyError, TypeError):
                stamp = None
        elif text.startswith("["):
            try:
                stamp = datetime.strptime(
                    text[1:27], "%d/%b/%Y:%H:%M:%S %z").timestamp()
            except ValueError:
                stamp = None
        if stamp is not None and stamp < cutoff:
            removed += 1
        else:
            kept.append(line)
    return kept, removed


def prune_file(path: str, retention_days: int = RETENTION_DAYS) -> int:
    """Rotate a log file in place; returns how many lines lapsed."""
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        lines = fh.readlines()
    kept, removed = prune_lines(lines, retention_days)
    if removed:
        with open(path, "w", encoding="utf-8") as fh:
            fh.writelines(kept)
    return removed


class Watcher:
    """Bounded, incremental, and offline. Feed it lines; ask for a report."""

    def __init__(self) -> None:
        self._peers: dict[str, dict] = {}
        self._clusters: dict[tuple, dict] = {}
        self._patterns: dict[str, dict] = {}
        self._changes: list[dict] = []
        self._findings: list[dict] = []
        self._path_counts: dict[str, int] = {}
        self._port_counts: dict[int, int] = {}
        self._offsets: dict[str, int] = {}
        self.chain_breaks: list[str] = []
        self._known_files: dict[str, str] = {}
        self._baselined: set[str] = set()
        self._quarantined: list[dict] = []
        self.retention_days = RETENTION_DAYS
        self._ladder_snapshot: dict | None = None
        self._drip_totals: dict = {}
        self._labyrinth_total = 0
        self._holds_served = 0
        self._hold_seconds = 0.0

    # -- internal helpers -------------------------------------------------

    def _pattern(self, name: str, at: str | None, detail: str = "") -> None:
        entry = self._patterns.setdefault(
            name, {"name": name, "count": 0, "first_seen": at,
                   "last_seen": at, "detail": detail})
        entry["count"] += 1
        entry["last_seen"] = at or entry["last_seen"]
        if len(self._patterns) > MAX_PATTERNS:
            self._patterns.pop(next(iter(self._patterns)))

    def _finding(self, kind: str, detail: str) -> None:
        self._findings.append({"kind": kind, "detail": detail})
        del self._findings[:-MAX_FINDINGS]

    def _count(self, table: dict, key, ) -> None:
        table[key] = table.get(key, 0) + 1
        if len(table) > MAX_PROBED:
            table.pop(next(iter(table)))

    # -- mirror records ---------------------------------------------------

    def process_mirror_record(self, rec: dict) -> None:
        peer = rec.get("peer", "unknown")
        at = rec.get("ts")
        if rec.get("held"):
            self._holds_served += 1
            self._hold_seconds += float(rec.get("held_s") or 0)
        tool = rec.get("tool", "unknown")
        banner = rec.get("banner") or rec.get("preview") or ""
        os_hint = (rec.get("os_hint") or {}).get("hint")
        self._count(self._port_counts, rec.get("port"))

        state = self._peers.setdefault(peer, {
            "count": 0, "tool": tool, "banner": banner, "ports": set(),
            "exits": {},
        })
        if len(self._peers) > MAX_PEERS:
            self._peers.pop(next(iter(self._peers)))
            state = self._peers.setdefault(peer, {
                "count": 0, "tool": tool, "banner": banner, "ports": set(),
                "exits": {},
            })
        # Tooling change: same origin, new declaration.
        if state["count"] and (tool != state["tool"] or banner != state["banner"]):
            self._changes.append({
                "peer": peer, "at": at,
                "before": {"tool": state["tool"], "banner": state["banner"]},
                "after": {"tool": tool, "banner": banner},
            })
            del self._changes[:-MAX_CHANGES]
            self._pattern("tooling_change", at, peer)
        state["count"] += 1
        state["tool"], state["banner"] = tool, banner
        state["ports"].add(rec.get("port"))
        exit_kind = rec.get("exit", "unrecorded")
        state["exits"][exit_kind] = state["exits"].get(exit_kind, 0) + 1

        if rec.get("bytes", 0) == 0:
            self._pattern("silent_probe", at, peer)
        if rec.get("payload_truncated"):
            self._pattern("payload_over_cap", at,
                          f"{peer} sent more than the record cap")
        if exit_kind == "dropped_rst":
            self._pattern("rst_drop", at, peer)
        if exit_kind == "held_full_window":
            self._pattern("held_full_window", at, peer)
        if len(state["ports"]) >= 3:
            self._pattern("port_sweep", at,
                          f"{peer} on {len(state['ports'])} ports")

        key = (tool, rec.get("service"), os_hint, rec.get("first_hex", "")[:8])
        cluster = self._clusters.setdefault(key, {
            "signature": {"tool": tool, "service": rec.get("service"),
                          "os_hint": os_hint,
                          "first_bytes": rec.get("first_hex", "")[:8]},
            "count": 0, "peers": set(), "first_seen": at, "last_seen": at,
            "arrivals": [],
        })
        if len(self._clusters) > MAX_CLUSTERS:
            self._clusters.pop(next(iter(self._clusters)))
        cluster["count"] += 1
        cluster["peers"].add(peer)
        cluster["last_seen"] = at or cluster["last_seen"]
        ts = _epoch(at)
        if ts is not None:
            cluster["arrivals"].append(ts)
            del cluster["arrivals"][:-MAX_ARRIVALS]

    # -- server access log --------------------------------------------------

    def process_access_line(self, line: str) -> None:
        match = _ACCESS_RE.search(line)
        if not match:
            return
        _method, path, status = match.group(1), match.group(2), int(match.group(3))
        self._count(self._path_counts, path)
        if ".." in path:
            self._pattern("traversal_attempt", None, path)
        if path.startswith("/hold/") and status == 200:
            # The access log carries no user agent, so this is a lead,
            # not an accusation: the last hold page prints the true
            # price, and every 200 there deserves the operator's eye.
            self._finding(
                "hold_end_served",
                f"{path} answered 200; if any of these was a declared "
                "crawler, the toll gate failed there")

    # -- operator snapshots -------------------------------------------------

    def ingest_signal(self, signal: dict) -> None:
        if "4.50" in json.dumps(signal):
            self._finding("true_price_in_signal",
                          "the true price appears in a /signal snapshot; "
                          "the report is operator-only, but it should not "
                          "carry the price at all")
        for family, profile in signal.get("clients", {}).items():
            for path in profile.get("paths", []):
                self._count(self._path_counts, path)
            session = profile.get("session", {})
            if profile.get("used_decoy_schema"):
                self._pattern("decoy_schema_user", None, family)
            for outcome in session.get("post_hold", []):
                if outcome.get("behaviour") == "retried_same_path":
                    self._pattern("tarpit_retry", None, family)
            jitter = session.get("jitter", {})
            if jitter.get("pacing") == "metronomic":
                self._pattern("metronomic_pacing", None, family)
            if jitter.get("changed_mid_session"):
                self._pattern("pacing_changed_mid_session", None, family)
            if session.get("requests_seen", 0) >= 50:
                self._finding(
                    "session_cap_approached",
                    f"{family}: session sequence at its cap; the client "
                    "is generating more state than the bound keeps")

    def ingest_report(self, report: dict) -> None:
        if "4.50" in json.dumps(report):
            self._finding("true_price_in_report",
                          "the true price appears in a /toll/report snapshot")
        canary = report.get("canary", {})
        if canary.get("forged", 0):
            self._pattern("forged_canary_attempts", None,
                          f"{canary['forged']} forged token(s)")
            self._finding("forged_canary_attempts",
                          f"{canary['forged']} forged canary token(s) were "
                          "presented; the checker rejected them, and the "
                          "attempts are the signal")
        # The ante inputs (0.19.0): the ladder's own account of itself,
        # plus what the drip and the labyrinth cost extractors.
        if isinstance(report.get("ladder"), dict):
            self._ladder_snapshot = report["ladder"]
        if isinstance(report.get("drip"), dict):
            self._drip_totals = report["drip"]
        if isinstance(report.get("labyrinth"), dict):
            self._labyrinth_total = report["labyrinth"].get("generated", 0)

    # -- incremental file tailing ------------------------------------------

    def tail(self, path: str, kind: str) -> int:
        """Process only what is new since the last tail of this file."""
        if not os.path.exists(path):
            return 0
        size = os.path.getsize(path)
        start = self._offsets.get(path, 0)
        if size < start:
            start = 0  # rotated or truncated: begin again
        processed = 0
        with open(path, encoding="utf-8", errors="replace") as fh:
            fh.seek(start)
            for line in fh:
                if kind == "mirror":
                    try:
                        self.process_mirror_record(json.loads(line))
                    except json.JSONDecodeError:
                        continue
                else:
                    self.process_access_line(line)
                processed += 1
            self._offsets[path] = fh.tell()
        return processed

    # -- quarantine: our host, our files, preserve first --------------------

    def scan_directory(self, directory: str, quarantine_dir: str,
                       ledger_path: str) -> list[dict]:
        """Quarantine files that are new in a directory on *our* host.

        The first scan of a directory is a baseline: what is already
        there is recorded as known and left alone, because a watcher
        that quarantines the operator's existing files on first sight
        is a hazard, not a control. Files that appear afterwards are
        detected: hashed, recorded in the hash-chained ledger, and
        *moved* to the quarantine area — never deleted, here or
        anywhere else. Deletion is the operator's decision, taken with
        the evidence record in hand; the report surfaces every
        quarantined file for exactly that decision. Nothing in this
        function touches any other machine.
        """
        moved: list[dict] = []
        if not os.path.isdir(directory):
            return moved
        ledger_abs = os.path.abspath(ledger_path)
        quarantine_abs = os.path.abspath(quarantine_dir)
        first_scan = directory not in self._baselined
        for name in sorted(os.listdir(directory)):
            path = os.path.join(directory, name)
            absolute = os.path.abspath(path)
            if (not os.path.isfile(path) or os.path.islink(path)
                    or absolute == ledger_abs
                    or absolute.startswith(quarantine_abs + os.sep)):
                continue
            digest = _sha256(path)
            if absolute in self._known_files:
                continue
            self._known_files[absolute] = digest
            if len(self._known_files) > MAX_KNOWN_FILES:
                self._known_files.pop(next(iter(self._known_files)))
            if first_scan:
                continue
            record = quarantine_file(path, quarantine_dir, ledger_path)
            self._quarantined.append(record)
            del self._quarantined[:-MAX_QUARANTINED]
            self._pattern("file_quarantined", record["at"], absolute)
            self._finding(
                "file_quarantined",
                f"{absolute} (sha256 {digest[:12]}…) moved to "
                f"{record['quarantined_to']} for the operator's decision")
            moved.append(record)
        self._baselined.add(directory)
        return moved

    # -- the report ---------------------------------------------------------

    def report(self, redact: bool = False) -> dict:
        data = self._report()
        if redact:
            data = self._redacted(data)
        return data

    def _redacted(self, data: dict) -> dict:
        """The shareable version: every peer address replaced by its
        stable hash label, everywhere it appears — keys, values, and
        inside detail strings. The attribution caveat stays; it is
        the point of sharing carefully."""
        peers = sorted(self._peers, key=len, reverse=True)

        def walk(obj):
            if isinstance(obj, dict):
                return {walk(k): walk(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [walk(v) for v in obj]
            if isinstance(obj, str):
                for peer in peers:
                    obj = obj.replace(peer, redact_peer(peer))
                return obj
            return obj

        out = walk(data)
        out["redacted"] = True
        return out

    def _report(self) -> dict:
        clusters = []
        for cluster in self._clusters.values():
            arrivals = cluster["arrivals"]
            on_schedule = False
            if len(arrivals) >= 4:
                gaps = [b - a for a, b in zip(arrivals, arrivals[1:])]
                mean = sum(gaps) / len(gaps)
                if mean > 0:
                    variance = sum((g - mean) ** 2 for g in gaps) / len(gaps)
                    on_schedule = (variance ** 0.5) / mean < 0.25
            clusters.append({
                "signature": cluster["signature"],
                "count": cluster["count"],
                "peers": len(cluster["peers"]),
                "first_seen": cluster["first_seen"],
                "last_seen": cluster["last_seen"],
                "recurring": cluster["count"] >= 3,
                "returns_on_schedule": on_schedule,
            })
        clusters.sort(key=lambda c: -c["count"])
        return {
            "attribution": ATTRIBUTION,
            "recurring_automation": [c for c in clusters if c["recurring"]],
            "clusters": clusters,
            "tooling_changes": list(self._changes),
            "patterns": sorted(self._patterns.values(),
                               key=lambda p: -p["count"]),
            "self_audit": {
                "most_probed_paths": sorted(
                    self._path_counts.items(), key=lambda kv: -kv[1])[:10],
                "most_probed_ports": sorted(
                    ((str(k), v) for k, v in self._port_counts.items()),
                    key=lambda kv: -kv[1])[:10],
                "findings": list(self._findings),
                "chain_breaks": list(self.chain_breaks),
            },
            "quarantine": list(self._quarantined),
            "ante": {
                "note": "the graduated ladder, accounted: who is at "
                        "which tier, for exactly which behaviours, "
                        "when it decays, and what the friction cost "
                        "extractors in aggregate",
                "ladder": self._ladder_snapshot,
                "extractor_time_consumed": {
                    "mirror_holds_served": self._holds_served,
                    "mirror_hold_seconds": round(self._hold_seconds, 1),
                    "drips_served": self._drip_totals.get("served", 0),
                    "drip_bytes": self._drip_totals.get("bytes", 0),
                    "labyrinth_pages_generated": self._labyrinth_total,
                },
            },
            "retention": {
                "days": self.retention_days,
                "note": "logs older than the window are the operator's "
                        "to delete; watcher.py --prune rotates them out",
            },
        }


def load_watcher(mirror_path: str | None, access_path: str | None,
                 signal_path: str | None, report_path: str | None) -> Watcher:
    watcher = Watcher()
    if mirror_path and os.path.exists(mirror_path):
        # Verify before trusting: a broken chain is a finding, and its
        # records are refused, not analysed.
        ok, problems = mirror_mod.verify(mirror_path)
        if not ok:
            watcher.chain_breaks.extend(problems)
            watcher._finding("log_chain_break",
                             "; ".join(problems[:3]))
        else:
            watcher.tail(mirror_path, "mirror")
    if access_path:
        watcher.tail(access_path, "access")
    if signal_path and os.path.exists(signal_path):
        with open(signal_path, encoding="utf-8") as fh:
            watcher.ingest_signal(json.load(fh))
    if report_path and os.path.exists(report_path):
        with open(report_path, encoding="utf-8") as fh:
            watcher.ingest_report(json.load(fh))
    return watcher


def main() -> int:
    parser = argparse.ArgumentParser(description="watch our own logs")
    parser.add_argument("--mirror", help="mirror JSONL log (chain-verified)")
    parser.add_argument("--access", help="server access log to tail")
    parser.add_argument("--signal", help="/signal snapshot JSON")
    parser.add_argument("--report", help="/toll/report snapshot JSON")
    parser.add_argument("--out", help="write the report here (default: stdout)")
    parser.add_argument("--watch", type=float, default=0,
                        help="seconds between reports; 0 runs once")
    parser.add_argument("--scan-dir",
                        help="directory on this host to watch for new files")
    parser.add_argument("--quarantine-dir",
                        help="where detected files are moved (never deleted)")
    parser.add_argument("--redact", action="store_true",
                        help="shareable report: peer addresses replaced "
                             "by stable hash labels")
    parser.add_argument("--prune", action="store_true",
                        help="rotate --mirror/--access lines older than "
                             "the retention window before reporting")
    args = parser.parse_args()
    if args.prune:
        for path in (args.mirror, args.access):
            if path:
                removed = prune_file(path)
                print(f"pruned {removed} lapsed line(s) from {path}",
                      file=sys.stderr)

    ledger_path = None
    if args.scan_dir:
        if not args.quarantine_dir:
            parser.error("--scan-dir requires --quarantine-dir")
        ledger_path = os.path.join(args.quarantine_dir, "quarantine.jsonl")

    watcher = load_watcher(args.mirror, args.access, args.signal, args.report)
    if args.scan_dir:
        # Baseline first, in one-shot mode too: existing files are
        # known, not detected. Detection starts with the next scan.
        watcher.scan_directory(args.scan_dir, args.quarantine_dir, ledger_path)
    while True:
        if args.watch:
            if args.scan_dir:
                watcher.scan_directory(args.scan_dir, args.quarantine_dir,
                                       ledger_path)
            if args.mirror and os.path.exists(args.mirror):
                # Re-verify before trusting new lines. The check is
                # linear in the log; that is the price of the chain,
                # and it is paid by us, locally, on purpose.
                ok, problems = mirror_mod.verify(args.mirror)
                if not ok:
                    if problems != watcher.chain_breaks:
                        watcher.chain_breaks = problems
                        watcher._finding("log_chain_break",
                                         "; ".join(problems[:3]))
                else:
                    watcher.tail(args.mirror, "mirror")
            if args.access:
                watcher.tail(args.access, "access")
        text = json.dumps(watcher.report(redact=args.redact), indent=2)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                fh.write(text + "\n")
        else:
            print(text)
        if not args.watch:
            return 0
        time.sleep(args.watch)


if __name__ == "__main__":
    sys.exit(main())
