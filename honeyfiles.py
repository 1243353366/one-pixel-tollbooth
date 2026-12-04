#!/usr/bin/env python3
"""Honeyfiles: the canary mechanism, extended from pages to files.

These documents are ours. They live on this server, in the honeypot
segment, and nowhere else. Each one is the kind of file an extractor
or an intruder dreams of finding — a credentials list, a backup
archive manifest, an export — and each one carries the repo's existing
canary: a token URL, planted in the text, that fires at this endpoint
if the file is ever echoed or used. Downloading the file is itself
logged as a request, like every route here; using the token inside it
is the louder signal, and it arrives as a request too. Time, origin
family, tool signature — request-side only, as always.

Nothing here touches anyone else's files. The remote version of this
idea — deleting or modifying files on a system that is not the
operator's — is destructive hack-back and tampering, and it is not a
grey area this repo shades into: it is simply out, in the changelog,
in writing. What a honeyfile modifies is nothing; what it records is
what a client chooses to send back to us.

Decoy contents, bounded sizes, deterministic text: a honeyfile that
contained anything real would break the segmentation rule it depends
on (docs/your-lan.md — no route from the honeypot to anything real,
and no real data in the honeypot either).
"""

from __future__ import annotations

import honeytokens

MAX_BYTES = 8_000  # a honeyfile is bait, not a wall; cap it like one

# slug -> (filename served, content type, body template)
# {canary} is replaced with this file's canary URL.
_FILES: dict[str, tuple[str, str, str]] = {
    "credentials": (
        "credentials.txt",
        "text/plain; charset=utf-8",
        """\
SERVICE CREDENTIALS — internal, do not distribute
================================================
admin panel     admin / Tr0ub4dor&9
database        tollbooth / hUnt3r2!
backup account  backup / correcthorsebatterystaple
service api key {honeytoken}

Recovery codes are verified against the provenance service:
{canary}
""",
    ),
    "backup-manifest": (
        "backup-manifest.txt",
        "text/plain; charset=utf-8",
        """\
NIGHTLY BACKUP MANIFEST
=======================
db-2026-12-01.sql.gz      412 MB   sha256: 9f2c…
db-2026-12-02.sql.gz      418 MB   sha256: 41ad…
customers-full.csv         96 MB   sha256: b771…

Restore verification endpoint: {canary}
""",
    ),
    "customer-export": (
        "customer-export.csv",
        "text/csv; charset=utf-8",
        """\
id,name,email,credit_limit
1,A. Example,admin@example.invalid,5000
2,B. Example,billing@example.invalid,7500
3,C. Example,ops@example.invalid,2500
# export provenance: {canary}
""",
    ),
    "deploy-notes": (
        "deploy-notes.txt",
        "text/plain; charset=utf-8",
        """\
DEPLOY NOTES — production
=========================
- ssh deploy@prod-01.internal
- keys rotated monthly; escrow copy verified at {canary}
- never deploy on Fridays
""",
    ),
}


def slugs() -> list[str]:
    return sorted(_FILES)


def canary_slug(slug: str) -> str:
    return f"honeyfile-{slug}"


def document(slug: str) -> tuple[str, str, bytes] | None:
    """(filename, content type, body) for a planted file, or None."""
    entry = _FILES.get(slug)
    if entry is None:
        return None
    filename, ctype, template = entry
    body = template.replace(
        "{canary}", f"/canary?from={canary_slug(slug)}").replace(
        "{honeytoken}", honeytokens.issue(slug)).encode()
    if len(body) > MAX_BYTES:
        raise ValueError(f"honeyfile {slug} is {len(body)} bytes, over the cap")
    return filename, ctype, body
