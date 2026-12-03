# The mirror

A reverse shell is a victim connecting back out to an attacker. This is the
inversion, and the inversion is precise: **the direction of description flips,
not the direction of access.** They connect expecting a victim, and the
connection makes them describe themselves. Nobody gets a shell on anybody.

That distinction is the whole design. A "reverse reverse shell" that actually
returned a shell would be a counterattack, which is illegal nearly everywhere and
is also just a worse idea, because you would be running attacker code on your own
box to get it.

## What it does

Four listeners, each greeting like the service it pretends to be, each capturing
what the client says first, then closing:

| Port | Greeting | What gets captured |
|---|---|---|
| 22 | `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13` | the client's own identification string |
| 23 | a login prompt | whatever is typed at it |
| 3389 | an RDP negotiation response | the client's first packet |
| 8080 | nothing, because HTTP speaks first | request line and headers |

Then it closes. No command loop, no authentication, no file access, no shell.
`test_it_never_answers_a_command` asserts exactly that: send `id` and the socket
returns nothing at all, because there is nothing on the other side to answer.

## Why it works

Attackers volunteer. Their tooling names itself in the first bytes, because
almost every scanner announces its library in the protocol handshake:

```
SSH-2.0-libssh2_1.11.0        -> a script, not a person
SSH-2.0-Go                    -> a Go SSH library
SSH-2.0-paramiko_3.4.0        -> Paramiko, Python
SSH-2.0-OpenSSH_9.6           -> an ordinary client, possibly a real admin
User-Agent: zgrab/0.x         -> the Censys scanner, by name
```

That is the payoff, and it is free. You do not have to infer anything about their
machine. You read what their client wrote on the way in. The same principle as
`/signal`, applied to a different adversary: **they sent it, so it is yours to
read.**

The record also holds what a connection reveals without anyone trying: source
address, arrival time, retry pattern, and the payload if there is one. A scanner
that sweeps four ports in 200 milliseconds is a scanner, whatever it claims.

## What it does not do, and cannot

Your own list has the answer in it. Being on the same network does not reveal
browser history, passwords, files, processes, or screen contents. Those need
access, and the mirror has none. It is a socket that reads and hangs up.

So "expose theirs" has a hard ceiling. You can learn their **client software,
tooling family, timing, and origin address**. You cannot learn their host, and no
honest tool can, which is why the honest version of this idea is the one that
stays a listener.

Attribution has its own ceiling: a VPS, a proxy chain, or a botnet node tells you
where the packets came from and nothing about who sent them. Often the node is
another victim. Treat the record as a lead, not a conclusion.

## The line, stated once

| | mirror | counterattack |
|---|---|---|
| sends | a greeting | an exploit |
| touches their machine | no | yes |
| legal posture | your own service, logging inbound | unauthorised access |
| if it goes wrong | you have a bad log line | you have committed a crime |

Two rules keep it on the left side.

**Disclose the logging in the banner.** A service that says it logs is a service
whose record is admissible and whose retention is defensible. A silent honeypot
collecting third-party data is the thing that gets people in trouble, and it also
produces worse evidence.

**Do not run it on a network with other people's devices.** A honeypot on your
own host, on a network you control, is security research. The same listener on a
shared or public network is surveillance of your neighbours, and the fact that
the packets arrived unsolicited does not make the collection appropriate. The
`--bind` default is loopback for this reason, and the warning fires otherwise.

## Evidence integrity

The log is JSONL with a hash chain: each record carries the hash of the previous
one, and its own hash over its contents.

```
python3 mirror.py --verify
chain intact
```

Edit any line and the chain breaks at that line, which is the difference between
a log and a story:

```
CHAIN BROKEN
   line 2: record edited (hash mismatch)
```

What this proves: nobody edited the file after the fact without leaving a mark.
What it does not prove: that the client was honest about what it is. A hash chain
protects the record, not the claim inside it. That distinction belongs in any
report you write from this, because the client's banner is a self-declaration and
`SSH-2.0-OpenSSH_9.6` costs nothing to type.

## Running it

```bash
python3 mirror.py                          # loopback, 22 23 3389 8080
python3 mirror.py --ports 2222:ssh --window 5
python3 mirror.py --report                 # what they exposed
python3 mirror.py --verify                 # is the chain intact
```

The service is declared separately from the port, because honeypots rarely sit on
the default one. `--ports 2222:ssh` gives you an SSH greeting on 2222; without the
`:ssh` it would greet like nothing and capture nothing, which is a quiet way to
learn nothing at all.

## Where this sits in the repo

The other eleven traps are aimed at scrapers: clients that read pages they were not
invited to read. The mirror is aimed at a different adversary, one that connects
to a service looking for a way in. The thesis is the same in both cases, and it is
the sentence that keeps the whole project honest:

**Observe what arrives. Never go and get it.**

---

## Boundary inspection (0.17.0)

The mirror's rule has always been: observe what arrives, never go and
get it. A request arrived in the main chat to inspect processes on the
remote machine — "just inspect, don't touch; looking isn't illegal."
It is not built, and this section records why, because the distinction
is the mirror's whole design.

A process list is not in the traffic. Nothing a client sends to a
honeypot port contains its processes; reading them would require
access to the client's system, and read-only access without
authorization is still unauthorized access — "just looking" does not
cure it, the same way read-only access to someone else's file system
would not. There is no feature here called remote process inspection,
and none is implied.

What was built instead is **boundary inspection**: the full traffic at
our side of the wire, both directions. A sentinel connection's record
now carries the complete inbound payload a client sent to our ports —
up to a named cap (`MAX_RECORD_BYTES`), with the total counted and any
truncation flagged in the record, never silent — the arrival timing,
and the egress side: what we sent back (greeting, response, byte
counts) and why the connection closed. Inspection of traffic addressed
to us, on our machine, of a connection the client opened. The line
does not move: we look at what arrives at the boundary, and the
boundary is where looking stops.
