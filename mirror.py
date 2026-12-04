#!/usr/bin/env python3
"""
mirror - the reverse of a reverse shell.

A reverse shell is a victim connecting back out to an attacker. This is the
other direction. An intruder connects to a service that is not real, and the
connection makes the intruder describe itself: its client software, its tooling,
its timing, its payload. Nothing is sent back except a greeting. Nothing is
executed, nothing is authenticated, nothing is connected to.

The rule is the same one that governs /signal, and here it is easier to state:
everything in the record was sent to this port by whoever chose to connect. The
mirror never goes and gets anything. The moment it did, it would stop being a
mirror and start being a counterattack, which is a different activity with a
different legal name.

The log is a hash chain. A record that has been edited breaks the chain, so the
file is evidence rather than notes.

    python3 mirror.py                    # 127.0.0.1, ports 22 23 3389 8080
    python3 mirror.py --window 5         # hold each connection 5s
    python3 mirror.py --report           # what they exposed about themselves
    python3 mirror.py --verify           # check the chain

Read docs/the-mirror.md before binding this anywhere but loopback.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import socketserver
import sys
import threading
import time
from datetime import datetime, timezone

DEFAULT_PORTS = (22, 23, 3389, 8080)

# The hold, bounded like the tarpit's. The sleep executes here, on the
# operator's own endpoint: nothing is transmitted to the client except a
# slower answer, and no command is planted for its software to run. The
# client can disconnect at any moment; the only cost is time it chooses
# to keep waiting. Named caps, so the bound is visible without reading
# the handler: one connection is held at most MAX_WINDOW_S, at most
# MAX_CONCURRENT_HOLDS holds run at once, and a connection that arrives
# while the house is full is read briefly and closed, never queued.
MAX_WINDOW_S = 30.0
MAX_CONCURRENT_HOLDS = 8
FULL_HOUSE_WINDOW_S = 0.5

# Boundary inspection caps (0.17.0). A record may carry the complete
# inbound payload — up to MAX_RECORD_BYTES of it. Past the cap the
# record keeps counting (bytes_received) and flags the truncation;
# it never silently pretends the payload was smaller than it was.
# Receiving itself is capped too, so one connection cannot make the
# mirror buffer without bound.
MAX_RECORD_BYTES = 8192
MAX_RECEIVE_BYTES = 65536

# A honeypot rarely runs on the default port, so the service is separate from
# the port it listens on. Keying behaviour off the number meant SSH on 2222
# sent no banner and captured nothing, which is a quiet way to learn nothing.
SERVICE_BY_PORT = {22: "ssh", 23: "telnet", 3389: "rdp", 8080: "http", 80: "http",
                   443: "http", 2222: "ssh", 2323: "telnet",
                   # The wider mesh (0.19.0): more doors, same room —
                   # greet, read what is volunteered, classify, close.
                   21: "ftp", 25: "smtp", 110: "pop3", 143: "imap",
                   3306: "mysql", 6379: "redis"}

# Sent immediately on connect, because that is what the real service does.
# The SSH greeting is deliberately generic; a distinctive one is a tell.
GREETINGS = {
    "ssh": b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n",
    "telnet": b"\r\nUbuntu 24.04 LTS\r\nlogin: ",
    "rdp": bytes.fromhex("0300001300d00000123400021f080002000000"),
    "http": b"",
    "ftp": b"220 (vsFTPd 3.0.5)\r\n",
    "smtp": b"220 mail.example ESMTP Postfix (Ubuntu)\r\n",
    "pop3": b"+OK Dovecot ready.\r\n",
    "imap": b"* OK [CAPABILITY IMAP4rev1 SASL-IR] Dovecot ready.\r\n",
    # A MySQL handshake packet (protocol 10, server 5.7.36), truncated
    # the way a real one begins; the mirror never completes it.
    "mysql": bytes.fromhex("4a0000010a352e372e333600"),
    "redis": b"-NOAUTH Authentication required.\r\n",
}

# Their client software names itself in the first bytes. These are the tells.
# Order matters: libssh2 is also "SSH-2.0", so it must be tested before OpenSSH.
TOOL_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("libssh2", "scripted SSH client (libssh2)"),
    ("paramiko", "Paramiko, Python SSH library"),
    ("asyncssh", "AsyncSSH, Python"),
    ("golang", "Go SSH library"),
    ("go/", "Go SSH library"),
    ("zgrab", "zgrab, the Censys scanner"),
    ("masscan", "masscan"),
    ("nmap", "Nmap"),
    ("nse", "Nmap scripting engine"),
    ("hydra", "Hydra"),
    ("medusa", "Medusa"),
    ("putty", "PuTTY"),
    ("openssh", "OpenSSH client"),
    ("dropbear", "Dropbear"),
    ("curl/", "curl"),
    ("python-requests", "python-requests"),
    ("go-http-client", "Go HTTP client"),
    ("axios", "axios, Node"),
    ("zgrab", "zgrab"),
    ("nikto", "Nikto"),
    ("gobuster", "gobuster"),
    ("sqlmap", "sqlmap"),
)

# Services whose first bytes are ASCII text worth quoting in a report.
TEXT_SERVICES = ("ssh", "telnet", "http", "ftp", "smtp", "pop3", "imap",
                 "redis")


def classify(text: str) -> str:
    low = text.lower()
    for token, name in TOOL_SIGNATURES:
        if token in low:
            return name
    return "unrecognised"


def ssh_client_banner(raw: bytes) -> str | None:
    """The client's own identification string, per RFC 4253 section 4.2."""
    for line in raw.split(b"\r\n"):
        if line.startswith(b"SSH-"):
            return line.decode("utf-8", "replace")[:120]
    return None


def printable(raw: bytes, limit: int = 120) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:limit])


class Ledger:
    """Append-only, hash-chained JSONL. Editing a line breaks the chain."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.lock = threading.Lock()
        self.prev, self.n = self._tail()

    def _tail(self) -> tuple[str, int]:
        if not os.path.exists(self.path):
            return "0" * 64, 0
        last = None
        count = 0
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last = line
                    count += 1
        if last is None:
            return "0" * 64, 0
        try:
            return json.loads(last)["hash"], count
        except (json.JSONDecodeError, KeyError):
            return "0" * 64, count

    @staticmethod
    def _digest(record: dict) -> str:
        payload = {k: v for k, v in record.items() if k != "hash"}
        blob = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(blob.encode()).hexdigest()

    def append(self, record: dict) -> dict:
        with self.lock:
            record["n"] = self.n + 1
            record["prev"] = self.prev
            record["hash"] = self._digest(record)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, sort_keys=True) + "\n")
            self.prev, self.n = record["hash"], self.n + 1
            return record


def verify(path: str) -> tuple[bool, list[str]]:
    """Recompute every hash and check every link. Returns ok, problems."""
    problems: list[str] = []
    prev = "0" * 64
    if not os.path.exists(path):
        return False, [f"{path} does not exist"]
    with open(path, encoding="utf-8") as fh:
        for i, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                problems.append(f"line {i}: not JSON")
                continue
            claimed = record.get("hash")
            actual = Ledger._digest(record)
            if claimed != actual:
                problems.append(f"line {i}: record edited (hash mismatch)")
            if record.get("prev") != prev:
                problems.append(f"line {i}: chain broken at prev")
            prev = claimed or ""
    return not problems, problems


class MirrorHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sock: socket.socket = self.request
        service = self.server.service  # type: ignore[attr-defined]
        # Bounded hold: a slot, or a brief read and out. Never a queue.
        held_slot = self.server.hold_slots.acquire(blocking=False)  # type: ignore[attr-defined]
        window = self.server.window if held_slot else FULL_HOUSE_WINDOW_S  # type: ignore[attr-defined]
        started = time.time()
        try:
            self._handle(sock, service, window, started, held_slot)
        finally:
            if held_slot:
                self.server.hold_slots.release()  # type: ignore[attr-defined]

    def _handle(self, sock, service, window, started, held_slot) -> None:
        sock.settimeout(window)

        sent = b""
        greeting = GREETINGS.get(service, b"")
        if greeting:
            try:
                sock.sendall(greeting)
                sent += greeting
            except OSError:
                return

        # Read what the client sends, for the whole window. The window is
        # the hold: activity on a sentinel port is answered with time, on
        # this side of the connection. How the client leaves the window
        # is the exit signal, and it is recorded with the connection.
        # So is the arrival timing of what it sends — bytes typed at the
        # telnet prompt arrive with a pacing, and that pacing, of traffic
        # sent to *this* endpoint, is the only typing cadence measured
        # here. Nothing is captured anywhere else, and the gaps classify
        # pacing (machine-even vs human-irregular); they are not a
        # biometric and identify no person.
        # Boundary inspection: both directions at our side of the wire.
        # Inbound — the complete payload addressed to us, under the cap.
        # Egress — what we sent back, counted the same way. Nothing is
        # fetched from the client's system; a process list is not in
        # this traffic, and inspecting one would mean access to their
        # machine, which read-only framing does not authorize.
        raw = b""
        arrivals: list[float] = []
        exit_kind = "held_full_window"
        deadline = started + window
        while len(raw) < MAX_RECEIVE_BYTES:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                chunk = sock.recv(512)
            except ConnectionResetError:
                exit_kind = "dropped_rst"
                break
            except (TimeoutError, OSError):
                break
            if not chunk:
                exit_kind = "dropped_clean"
                break
            arrivals.append(time.time())
            raw += chunk
            if service == "http" and b"\r\n\r\n" in raw:
                # A complete request is activity answered, not a drop:
                # keep holding for what is left of the window unless the
                # client leaves first.
                continue
            if service == "ssh" and b"\n" in raw:
                continue

        if not raw:
            exit_kind = "no_activity"
        held_s = round(time.time() - started, 3)
        gaps = [round(b - a, 3) for a, b in zip(arrivals, arrivals[1:])][:16]
        os_hint = None
        haystack = raw.lower()
        for token, name in (("windows", "Windows"), ("ubuntu", "Ubuntu"),
                            ("debian", "Debian"), ("freebsd", "FreeBSD"),
                            ("macos", "macOS"), ("android", "Android"),
                            ("linux", "Linux")):
            if token.encode() in haystack:
                os_hint = {"hint": name, "basis": "self-declared banner"}
                break

        text = printable(raw) if service in TEXT_SERVICES else ""
        banner = ssh_client_banner(raw) if service == "ssh" else None
        peer = self.client_address[0]
        kept = raw[:MAX_RECORD_BYTES]

        response = b""
        if service == "http" and raw:
            response = (
                b"HTTP/1.1 401 Unauthorized\r\n"
                b"Server: nginx\r\n"
                b"WWW-Authenticate: Basic realm=\"admin\"\r\n"
                b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            )
            try:
                sock.sendall(response)
                sent += response
            except OSError:
                pass

        record = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "peer": peer,
            "port": self.server.port,  # type: ignore[attr-defined]
            "service": service,
            "bytes": len(raw),
            "banner": banner,
            "tool": classify(banner or text),
            "preview": text,
            "first_hex": raw[:48].hex(),
            "held_s": held_s,
            "exit": exit_kind,
            "held": bool(held_slot),
            "arrival_gaps_s": gaps,
            "os_hint": os_hint,
            # The boundary, both directions, under the named cap.
            "payload_hex": kept.hex(),
            "payload_bytes": len(kept),
            "payload_truncated": len(raw) > len(kept),
            "egress_bytes": len(sent),
            "egress_hex": sent[:MAX_RECORD_BYTES].hex(),
            "close_reason": exit_kind,
        }
        self.server.ledger.append(record)  # type: ignore[attr-defined]
        # No command loop. No shell. The connection ends here, by design.


class Mirror(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, ledger: Ledger, service: str, window: float):
        super().__init__(address, MirrorHandler)
        self.ledger = ledger
        self.service = service
        self.port = address[1]
        # The cap applies however the mirror is started, CLI or not.
        self.window = max(0.0, min(window, MAX_WINDOW_S))
        self.hold_slots = threading.BoundedSemaphore(MAX_CONCURRENT_HOLDS)


def report(path: str) -> int:
    if not os.path.exists(path):
        print(f"no log at {path}")
        return 1
    by_peer: dict[str, list[dict]] = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                record = json.loads(line)
                by_peer.setdefault(record["peer"], []).append(record)

    print(f"{len(by_peer)} peers, {sum(len(v) for v in by_peer.values())} connections")
    # Constraint 1 (docs/constraints.md): a peer address is an egress
    # point, not a person. The caveat prints with every report.
    print("attribution: a peer address is an egress point — possibly a "
          "shared IP, a VPN exit, a proxy, or a CGNAT address, possibly "
          "another victim's node. These records identify tooling and "
          "behaviour; they are leads, not conclusions.\n")
    for peer, records in sorted(by_peer.items(), key=lambda kv: -len(kv[1])):
        # Retry is a property of the peer, not of one connection: it is
        # visible here, in the aggregate, as a second connection.
        exits: dict[str, int] = {}
        for r in records:
            exits[r.get("exit", "unrecorded")] = exits.get(r.get("exit", "unrecorded"), 0) + 1
        exit_text = ", ".join(f"{k} x{v}" for k, v in sorted(exits.items()))
        print(f"{peer}  {len(records)} connection(s)"
              f"{'  returned: yes' if len(records) > 1 else ''}")
        print(f"  exits: {exit_text}")
        for r in records:
            said = r["banner"] or r["preview"] or "(said nothing)"
            print(f"  {r['ts']}  :{r['port']:<5} {r['service']:<7} "
                  f"{r['tool']:<32} {said}")
        print()

    ok, problems = verify(path)
    print("chain intact" if ok else "CHAIN BROKEN")
    for p in problems:
        print("  ", p)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--ports", default=",".join(str(p) for p in DEFAULT_PORTS))
    ap.add_argument("--log", default="mirror.jsonl")
    ap.add_argument("--window", type=float, default=2.0,
                    help="seconds to hold a connection open (default 2)")
    ap.add_argument("--report", action="store_true")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()

    if args.report:
        return report(args.log)
    if args.verify:
        ok, problems = verify(args.log)
        print("chain intact" if ok else "CHAIN BROKEN")
        for p in problems:
            print("  ", p)
        return 0 if ok else 1

    wanted: list[tuple[int, str]] = []
    for item in args.ports.split(","):
        item = item.strip()
        if not item:
            continue
        port_text, _, service = item.partition(":")
        try:
            port = int(port_text)
        except ValueError:
            print(f"not a port: {item}")
            continue
        service = service or SERVICE_BY_PORT.get(port, "unknown")
        if service not in GREETINGS:
            # Same failure as the port/service bug: it would listen, capture
            # nothing, and look like it was working.
            print(f"warning: {port} has no known service; it will greet like "
                  f"nothing and capture only raw bytes")
        wanted.append((port, service))
    if args.bind not in ("127.0.0.1", "localhost", "::1"):
        print("warning: this is a honeypot on a routable address.")
        print("         it will be found. before you run it:")
        print("         - put the logging and the retention period in the banner,")
        print("           so the record is a disclosed record")
        print("         - check you are allowed to keep what it collects, and for")
        print("           how long, in the jurisdiction the host sits in")
        print("         - keep it off any network with other people's devices on it\n")

    ledger = Ledger(args.log)
    servers = []
    for port, service in wanted:
        try:
            servers.append(Mirror((args.bind, port), ledger, service, args.window))
        except OSError as exc:
            print(f"cannot listen on {args.bind}:{port} ({exc}); skipping")

    if not servers:
        print("nothing to listen on")
        return 1

    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    listening = ",".join(f"{port}/{service}" for port, service in wanted)
    print(f"mirror on {args.bind}:{listening}  -> {args.log}")
    print("nothing is executed, authenticated, or connected back. ctrl-c to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nclosing")
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
