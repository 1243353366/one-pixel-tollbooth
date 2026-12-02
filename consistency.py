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
"""

from __future__ import annotations

import re
from typing import Mapping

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


def _platform_from_ua(ua: str) -> str | None:
    low = ua.lower()
    for name, tokens in PLATFORM_TOKENS.items():
        if any(t in low for t in tokens):
            return name
    return None


def _major(ua: str, product: str) -> str | None:
    m = re.search(rf"{product}/(\d+)", ua.lower())
    return m.group(1) if m else None


def analyse(headers: Mapping[str, str]) -> dict:
    """Compare the client's own claims against each other.

    headers must be lowercase keys. Returns contradictions, not a score: a
    finding is a sentence a human can check, because a number would hide which
    two claims disagreed.
    """
    h = {k.lower(): v for k, v in headers.items()}
    ua = h.get("user-agent", "")
    low = ua.lower()
    out: list[str] = []

    ch_present = "sec-ch-ua" in h
    ch_ua = h.get("sec-ch-ua", "")
    ch_mobile = h.get("sec-ch-ua-mobile", "")
    ch_platform = h.get("sec-ch-ua-platform", "").strip('"').lower()
    accept = h.get("accept", "")
    accept_enc = h.get("accept-encoding", "")
    accept_lang = h.get("accept-language", "")
    fetch = [k for k in h if k.startswith("sec-fetch-")]

    ua_mobile = any(t in low for t in MOBILE_TOKENS)
    ua_platform = _platform_from_ua(ua)
    claims_browser = "mozilla/" in low
    claims_chromish = any(t in low for t in CH_BROWSERS)
    claims_firefox = "firefox/" in low
    claims_safari = "safari/" in low and not claims_chromish

    # 1. Mobile claim, stated twice, disagreeing.
    if ua_mobile and ch_mobile == "?0":
        out.append("UA claims a mobile device, Sec-CH-UA-Mobile says ?0")
    if ch_mobile == "?1" and not ua_mobile:
        out.append("Sec-CH-UA-Mobile says ?1, UA claims a desktop")

    # 2. Platform claim, stated twice, disagreeing.
    if ch_platform and ua_platform and ch_platform != ua_platform:
        out.append(f"UA claims {ua_platform}, Sec-CH-UA-Platform says {ch_platform}")

    # 3. Browser version claim, stated twice, disagreeing.
    if claims_chromish and ch_present:
        major = _major(ua, "chrome") or _major(ua, "edg")
        if major and f'v="{major}' not in ch_ua and f'"{major}.' not in ch_ua:
            out.append(f"UA claims major {major}, Sec-CH-UA brands disagree: {ch_ua[:60]}")

    # 4. Client hints from a browser that does not send them.
    if ch_present and claims_firefox:
        out.append("claims Firefox, but Firefox does not send Sec-CH-UA")
    if ch_present and claims_safari:
        out.append("claims Safari, but Safari does not send Sec-CH-UA")

    # 5. Hints without a browser UA at all.
    if ch_present and not claims_browser:
        out.append("sends Sec-CH-UA with no browser in the UA")

    # 6. A browser sends a language preference on every request.
    if claims_browser and not accept_lang:
        out.append("claims a browser and sends no Accept-Language")

    # 7. A browser asks for HTML on a document request.
    if claims_browser and accept and "text/html" not in accept:
        out.append(f"claims a browser and does not accept text/html: {accept[:40]}")

    # 8. Chrome-family clients send Sec-Fetch-* on navigations. Weak: Safari
    #    only gained them in 16.4, so absence is a hint, not a proof.
    if claims_chromish and not fetch:
        out.append("claims a Chromium browser and sends no Sec-Fetch-* (weak)")

    # 9. Chrome-family clients accept brotli.
    if claims_chromish and accept_enc and "br" not in accept_enc:
        out.append(f"claims a Chromium browser without brotli: {accept_enc[:40]} (weak)")

    # 10. Declared automation.
    for token in ("headlesschrome", "phantomjs", "puppeteer", "playwright", "electron"):
        if token in low:
            out.append(f"UA declares {token}")

    return {
        "contradictions": out,
        "claims": {
            "browser": claims_chromish and "chromium" or claims_firefox and "firefox"
            or claims_safari and "safari" or ("unknown" if claims_browser else None),
            "platform": ua_platform,
            "mobile": ua_mobile,
        },
        "verdict": (
            "contradicts itself" if out else "internally consistent"
        ),
        "basis": "headers only; nothing measured on the client",
    }
