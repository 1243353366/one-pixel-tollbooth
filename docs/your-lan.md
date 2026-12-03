# Your LAN, inventoried — not theirs

The request in December 2026 was to "map network topology". The topology
that is yours to map is the one on your side of the connection: your own
LAN, your own devices, your own open ports. Mapping a visitor's network —
port scans, WebRTC/WebSocket LAN enumeration, topology behind their
browser — is active recon of a third party, and it is out, for the reasons
in [the-line.md](the-line.md). This note is the in-bounds half: how to
know what you own, so the honeypot can be segmented off it.

## Inventory only what you own

Run these on your own host, against your own network, with permission
for that network. They read local state; they do not probe a visitor.

```
# What is listening on this host, and on which ports?
ss -tlnp

# Which devices is this host currently seeing on its own LAN?
ip neigh

# Which of your own hosts answer, and what do they expose?
# Only inside a network you administer, and only hosts you own.
nmap -sn 192.168.1.0/24        # discovery, your subnet, your hosts
nmap -sV --top-ports 20 <your-own-host>
```

If a host in the list is not yours, stop: that is someone else's device,
and inventorying it is not your inventory.

## Segment the honeypot off the rest

- Put the tollbooth on its own segment (a VLAN, a container network, or
  a separate interface) with no route to your real services, your files,
  or your other devices. "Letting them in" means into a page set with
  nothing real behind it — never into your LAN.
- The honeypot needs one outbound path (to serve its pages) and no
  inbound path to anything else. If a canary-armed client could reach
  your printer, your NAS, or your laptop from the tollbooth, the
  segmentation has failed, and the tarpit is the least of it.
- Keep the operator routes (`/signal`, `/toll/report`) behind the
  operator key off loopback, as `limits.py` already does. Your own log
  is the thing most worth protecting on this box.

## What this does not buy

- It does not identify a visitor. Your LAN inventory says what *you*
  expose; it says nothing about who is knocking.
- It does not replace the canary. A client that fires a canary has
  told you it reads hidden links; your port list has told you nothing
  about it.
- It is a snapshot, not a control. Re-run it when a device joins or
  leaves, and treat any open port you did not expect as a finding about
  your own host, not about a visitor.

The test, as ever: **did the client send it to you, or did you go and
get it?** Your own `ss` output was never sent by a visitor, and it was
never taken from one either. It was yours all along.
