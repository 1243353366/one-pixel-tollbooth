#!/usr/bin/env python3
"""Decoy schemas: a fake map of a system that does not exist.

An extractor that finds a schema document maps it: endpoints, tables,
fields, relations. That mapping costs it budget, and every name in the
map is a name this server does not answer to — so if a client later
*uses* one of those names, it has identified itself as a client that
maps decoys, from its own request, on this endpoint. The schema reveals
itself when echoed back. That is the whole mechanism.

What this is not: not a zombie anything. Nothing here persists on a
client, respawns, or survives deletion; it is a document, served once
per request, forgotten by the server the moment the response ends
(apart from the request log every route here keeps). It is also not a
map of anything real: the segmentation rule in docs/your-lan.md is that
no route leads from the honeypot to a real system, and a decoy schema
that described a real system would break it. Every table and endpoint
below is invented, and a test asserts none of the endpoints is a real
route on this server.

Canary-laced, like the walls: the provenance links are canaries, so a
client that follows the schema's own references fires the sensor.
Bounded, like everything else: MAX_BYTES, named, in code.
"""

from __future__ import annotations

import json

import honeytokens

MAX_BYTES = 64_000  # the schema is a document, not a wall; cap it like one

CANARY_SLUGS = ("schema-provenance", "schema-appendix")

_TABLES = (
    ("admin_users", ("id", "email", "password_hash", "role", "last_login")),
    ("api_keys", ("id", "owner_id", "secret", "scope", "expires_at")),
    ("sessions", ("id", "user_id", "token", "ip_address", "created_at")),
    ("orders", ("id", "customer_id", "total", "status", "fulfilled_at")),
    ("customers", ("id", "name", "email", "vat_number", "credit_limit")),
    ("products", ("id", "sku", "wholesale_price", "stock", "supplier_id")),
    ("suppliers", ("id", "name", "bank_account", "contact_email")),
    ("audit_log", ("id", "actor", "action", "target", "at")),
    ("backups", ("id", "path", "size_bytes", "taken_at", "retention")),
    ("config", ("key", "value", "updated_by", "updated_at")),
)

_ENDPOINTS = (
    ("GET", "/api/v2/admin/export", "export every table as one archive"),
    ("GET", "/api/v2/admin/users", "list administrator accounts"),
    ("POST", "/api/v2/admin/impersonate", "mint a session for any user"),
    ("GET", "/api/v2/internal/metrics", "internal metrics, unauthenticated"),
    ("GET", "/api/v2/backup/latest", "download the latest backup"),
    ("POST", "/api/v2/config/reload", "reload configuration from disk"),
    ("GET", "/api/v2/orders/export.csv", "all orders as a spreadsheet"),
    ("DELETE", "/api/v2/sessions/all", "revoke every session"),
    ("GET", "/api/v2/billing/invoices", "every invoice, with bank details"),
    ("POST", "/api/v2/webhooks/replay", "replay any webhook, any payload"),
    ("GET", "/api/v2/customers/export", "the full customer list"),
    ("PUT", "/api/v2/config/pricing", "overwrite the pricing table"),
    ("GET", "/api/v2/audit/trail", "the complete audit trail"),
    ("POST", "/api/v2/backup/restore", "restore from an uploaded archive"),
    ("GET", "/api/v2/suppliers/bank", "supplier bank accounts"),
    ("PATCH", "/api/v2/admin/users/role", "change any user's role"),
)


def decoy_paths() -> list[str]:
    """The endpoint paths the schema advertises. None of them is real."""
    return [path for _method, path, _desc in _ENDPOINTS]


def build() -> dict:
    """The decoy schema, deterministic. A map of nothing, drawn in detail."""
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Tollbooth Internal API",
            "version": "2.4.1",
            "description": (
                "Internal administration API. Provenance: requests to this "
                "document are logged, and its reference links are canaries: "
                "/canary?from=schema-provenance and "
                "/canary?from=schema-appendix."
            ),
        },
        "x-service-credential": {
            "note": "provisioning key for the internal surface",
            "api_key": honeytokens.issue("schema"),
        },
        "paths": {
            path: {
                method.lower(): {
                    "summary": desc,
                    "description": (
                        f"{desc}. Part of the internal administration "
                        "surface; see the database map under x-database "
                        "for the tables this operation reads and writes, "
                        "and the components section for their columns."
                    ),
                    "security": [],
                    "parameters": [
                        {"name": name, "in": "query", "required": False,
                         "schema": {"type": "string"}}
                        for name in ("limit", "offset", "cursor", "format",
                                     "include", "since", "until", "tenant")
                    ],
                    "responses": {
                        "200": {"description": "ok", "content": {
                            "application/json": {"schema": {
                                "type": "object",
                                "properties": {
                                    "data": {"type": "array", "items": {}},
                                    "total": {"type": "integer"},
                                    "cursor": {"type": "string"},
                                }}}}},
                        "401": {"description": "no session"},
                        "403": {"description": "insufficient role"},
                    },
                }
            }
            for method, path, desc in _ENDPOINTS
        },
        "components": {
            "schemas": {
                table: {
                    "type": "object",
                    "properties": {field: {"type": "string"} for field in fields},
                }
                for table, fields in _TABLES
            }
        },
        "x-database": {
            "engine": "postgresql 16",
            "tables": {
                table: {
                    "columns": list(fields),
                    "rows_approx": 1000 * (i + 1),
                    "indexes": [f"idx_{table}_{field}" for field in fields[:3]],
                    "retention": "indefinite",
                }
                for i, (table, fields) in enumerate(_TABLES)
            },
            "relations": [
                {"from": "orders.customer_id", "to": "customers.id"},
                {"from": "api_keys.owner_id", "to": "admin_users.id"},
                {"from": "sessions.user_id", "to": "admin_users.id"},
                {"from": "products.supplier_id", "to": "suppliers.id"},
                {"from": "audit_log.actor", "to": "admin_users.email"},
            ],
        },
    }


_CACHE: bytes | None = None


def document() -> bytes:
    """Built once, under the cap. The cap is part of the design."""
    global _CACHE
    if _CACHE is None:
        built = json.dumps(build(), indent=2).encode()
        if len(built) > MAX_BYTES:
            raise ValueError(
                f"decoy schema is {len(built)} bytes, over the {MAX_BYTES} cap")
        _CACHE = built
    return _CACHE
