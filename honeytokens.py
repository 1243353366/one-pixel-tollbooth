"""Honeytokens: decoy credentials that are valid nowhere but here.

A honeytoken is a fake API key issued inside our own decoy material —
the decoy schema, the honeyfiles, the labyrinth. Its format is the
safety property: the prefix says what it is (`tollbooth-decoy-`), so
it cannot be mistaken for, or used as, a real credential for any
third-party service. It is never planted in anyone else's system or
files; it lives only in documents this server serves.

If a token we issued is ever presented back to our endpoints — in a
header, a query, a path — that is a high-confidence signal: the bearer
read our decoy material and tried to use it. Deterministic derivation
from a label means recognition needs no stored registry: recompute
and compare. Recognition is a check on what a client *sent us*,
nothing more.
"""

from __future__ import annotations

import hashlib
import re

PREFIX = "tollbooth-decoy-"
MAX_LABELS = 64
_TOKEN_RE = re.compile(r"tollbooth-decoy-[0-9a-f]{24}")

# The labels this server issues tokens for. Bounded, and every one of
# them names a piece of our own decoy material.
LABELS = ("schema", "labyrinth",
          "credentials", "backup-manifest",
          "customer-export", "deploy-notes")


def issue(label: str) -> str:
    """The token for a label. Deterministic: same label, same token."""
    digest = hashlib.sha256(
        f"honeytoken:{label}".encode("utf-8")).hexdigest()[:24]
    return f"{PREFIX}{digest}"


def issued() -> dict[str, str]:
    return {label: issue(label) for label in LABELS}


def recognize(text: str) -> str | None:
    """If the text presents one of our tokens, name its label."""
    if not text:
        return None
    match = _TOKEN_RE.search(text)
    if not match:
        return None
    token = match.group(0)
    for label, known in issued().items():
        if token == known:
            return label
    return "unknown-decoy-format"  # shaped like ours, never issued


def looks_like_ours(text: str) -> bool:
    return bool(text and _TOKEN_RE.search(text))
