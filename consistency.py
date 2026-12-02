#!/usr/bin/env python3
"""
Cross-signal consistency, using only what the client sent.

Every rule here compares two things the client volunteered against each other.
Nothing is measured on the client, nothing is stored about its device, and no
JavaScript is involved. That is the point: a client that lies about being a
browser has to lie consistently, and consistency is hard.

This is the useful half of the fingerprinting literature. The other half, the
half that reads canvas pixels and audio output, answers "which device" and can
be spoofed by anyone motivated enough to try. This answers "does this thing
contradict itself", which is the question bot detection actually asks.

Rules live in CHECKS as (name, predicate) pairs, so the count is a fact about the
code rather than a sentence in a document. Each predicate takes the normalised
header dict and returns a finding, or None.
"""

from __future__ import annotations

import re
from typing import Callable, Mapping

MOBILE_TOKENS = ("iphone", "ipad", "ipod", "android", "mobile", "windows phone")

# Chrome's UA-CH brands are the only client hints a browser sends; anything
# claiming to be Firefox or Safari and sending them is not what it says.
CH_BROWSERS = ("chrome", "chromium", "edge", "edg/", "opera", "opr/")

# Order matters. An iPhone user agent contains "like Mac OS X", so the mobile
# platforms must be tested before the desktop one or every iPhone reads as macOS.
PLATFORM_TOKENS = {
    "ios": ("iphone", "ipad", "ipod"),
    "android": ("android",),
    "chromeos": ("cros",),
    "windows": ("windows",),
    "macos": ("macintosh", "mac os x"),
    "linux": ("x11", "linux"),
}

Automation = ("headlesschrome", "phantomjs", "puppeteer", "playwright", "electron")

Finding = str | None
Predicate = Callable[[dict, dict], Finding]


def _platform_from_ua(ua: str) -> str | None:
    low = ua.lower()
    for name, tokens in PLATFORM_TOKENS.items():
        if any(t in low for t in tokens):
            return name
    return None


def _major(ua: str, product: str) -> str | None:
    m = re.search(rf"{product}/(\d+)", ua.lower())
    return m.group(1) if m else None


def _normalise(headers: Mapping[str, str]) -> dict:
    """One dict of lowercased names, plus the derived claims the rules share."""
    h = {k.lower(): v for k, v in headers.items()}
    ua = h.get("user-agent", "")
    low = ua.lower()
    claims_chromish = any(t in low for t in CH_BROWSERS)
    h["_ua_low"] = low
    h["_ua_mobile"] = any(t in low for t in MOBILE_TOKENS)
    h["_ua_platform"] = _platform_from_ua(ua)
    h["_claims_browser"] = "mozilla/" in low
    h["_claims_chromish"] = claims_chromish
    h["_claims_firefox"] = "firefox/" in low
    h["_claims_safari"] = "safari/" in low and not claims_chromish
    h["_ch_present"] = "sec-ch-ua" in h
    h["_ch_platform"] = h.get("sec-ch-ua-platform", "").strip('"').lower()
    h["_ch_arch"] = h.get("sec-ch-ua-arch", "").strip('"').lower()
    return h


# --- the rules ---------------------------------------------------------


def mobile_claim(h: dict, _raw: dict) -> Finding:
    ch_mobile = h.get("sec-ch-ua-mobile", "")
    if h["_ua_mobile"] and ch_mobile == "?0":
        return "UA claims a mobile device, Sec-CH-UA-Mobile says ?0"
    if ch_mobile == "?1" and not h["_ua_mobile"]:
        return "Sec-CH-UA-Mobile says ?1, UA claims a desktop"
    return None


def architecture_claim(h: dict, _raw: dict) -> Finding:
    if h["_ch_arch"] in ("x86", "x64") and h["_ua_mobile"]:
        return f"UA claims a mobile device, Sec-CH-UA-Arch says {h['_ch_arch']}"
    return None


def platform_claim(h: dict, _raw: dict) -> Finding:
    if h["_ch_platform"] and h["_ua_platform"] and h["_ch_platform"] != h["_ua_platform"]:
        return f"UA claims {h['_ua_platform']}, Sec-CH-UA-Platform says {h['_ch_platform']}"
    return None


def browser_version_claim(h: dict, _raw: dict) -> Finding:
    if not (h["_claims_chromish"] and h["_ch_present"]):
        return None
    ch_ua = h.get("sec-ch-ua", "")
    major = _major(h.get("user-agent", ""), "chrome") or _major(h.get("user-agent", ""), "edg")
    if major and f'v="{major}' not in ch_ua and f'"{major}.' not in ch_ua:
        return f"UA claims major {major}, Sec-CH-UA brands disagree: {ch_ua[:60]}"
    return None


def firefox_hints(h: dict, _raw: dict) -> Finding:
    if h["_ch_present"] and h["_claims_firefox"]:
        return "claims Firefox, but Firefox does not send Sec-CH-UA"
    return None


def safari_hints(h: dict, _raw: dict) -> Finding:
    if h["_ch_present"] and h["_claims_safari"]:
        return "claims Safari, but Safari does not send Sec-CH-UA"
    return None


def hints_without_browser(h: dict, _raw: dict) -> Finding:
    if h["_ch_present"] and not h["_claims_browser"]:
        return "sends Sec-CH-UA with no browser in the UA"
    return None


def language_present(h: dict, _raw: dict) -> Finding:
    if h["_claims_browser"] and not h.get("accept-language"):
        return "claims a browser and sends no Accept-Language"
    return None


def accepts_html(h: dict, _raw: dict) -> Finding:
    accept = h.get("accept", "")
    if h["_claims_browser"] and accept and "text/html" not in accept:
        return f"claims a browser and does not accept text/html: {accept[:40]}"
    return None


def sec_fetch_present(h: dict, _raw: dict) -> Finding:
    # Weak: Safari only gained Sec-Fetch-* in 16.4, so absence is a hint.
    if h["_claims_chromish"] and not any(k.startswith("sec-fetch-") for k in h):
        return "claims a Chromium browser and sends no Sec-Fetch-* (weak)"
    return None


def accepts_brotli(h: dict, _raw: dict) -> Finding:
    enc = h.get("accept-encoding", "")
    if h["_claims_chromish"] and enc and "br" not in enc:
        return f"claims a Chromium browser without brotli: {enc[:40]} (weak)"
    return None


def declares_automation(h: dict, _raw: dict) -> Finding:
    for token in Automation:
        if token in h["_ua_low"]:
            return f"UA declares {token}"
    return None


CHECKS: list[tuple[str, Predicate]] = [
    ("mobile-claim", mobile_claim),
    ("architecture-claim", architecture_claim),
    ("platform-claim", platform_claim),
    ("browser-version-claim", browser_version_claim),
    ("firefox-client-hints", firefox_hints),
    ("safari-client-hints", safari_hints),
    ("hints-without-browser", hints_without_browser),
    ("language-present", language_present),
    ("accepts-html", accepts_html),
    ("sec-fetch-present", sec_fetch_present),
    ("accepts-brotli", accepts_brotli),
    ("declares-automation", declares_automation),
]


def analyse(headers: Mapping[str, str]) -> dict:
    """Compare the client's own claims against each other.

    Returns contradictions, not a score: a finding is a sentence a human can
    check, because a number would hide which two claims disagreed.
    """
    h = _normalise(headers)
    findings = [f for _, rule in CHECKS if (f := rule(h, dict(headers)))]
    browser = (
        "chromium" if h["_claims_chromish"]
        else "firefox" if h["_claims_firefox"]
        else "safari" if h["_claims_safari"]
        else ("unknown" if h["_claims_browser"] else None)
    )
    return {
        "contradictions": findings,
        "checks": [name for name, _ in CHECKS],
        "claims": {
            "browser": browser,
            "platform": h["_ua_platform"],
            "mobile": h["_ua_mobile"],
        },
        "verdict": "contradicts itself" if findings else "internally consistent",
        "basis": "headers only; nothing measured on the client",
    }
