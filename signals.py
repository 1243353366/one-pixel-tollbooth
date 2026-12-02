#!/usr/bin/env python3
"""
The inventory: every signal from the list, as data.

The point of this file is that the numbers in the docs are computed rather than
counted by hand. `docs/signal-map.md` states how many signals are request-side,
how many need JavaScript, and how many are not obtainable; a test asserts those
figures match this table, so the prose cannot drift away from the inventory.

Fields:
  id           stable identifier
  name         as written in the source list
  group        the list's own heading
  cls          R = in the request you receive, J = needs JavaScript, X = not
               reliably obtainable in a browser
  implemented  this repo actually reports it
  report_key   the field in /signal that carries it, when implemented
  note         how it is obtained, or why it is not

A signal can be class R and still not implemented here (TLS fingerprint needs a
terminator; ASN needs a lookup service). Class and implementation are separate
claims, and conflating them is how inventories start lying.
"""

from __future__ import annotations

import json
import sys

R, J, X = "R", "J", "X"

SIGNALS: list[tuple[str, str, str, str, bool, str | None, str]] = [
    # --- Browser and OS -------------------------------------------------
    ("user-agent", "User-Agent", "Browser and OS", R, True, "header_signatures",
     "sent on every request"),
    ("client-hints", "Client Hints", "Browser and OS", R, True, "header_signatures",
     "needs Accept-CH; high entropy hints need delegation"),
    ("browser-version", "Browser version", "Browser and OS", R, True, "contradictions",
     "checked against the Sec-CH-UA brands"),
    ("os-version", "OS version", "Browser and OS", R, True, "contradictions",
     "checked against Sec-CH-UA-Platform"),
    ("platform-architecture", "Platform architecture", "Browser and OS", R, True,
     "contradictions", "x86 alongside a phone user agent is a contradiction"),
    ("installed-browser-features", "Installed browser features", "Browser and OS", J,
     False, None, "feature detection, and patched trivially"),
    ("supported-apis", "Supported APIs", "Browser and OS", J, False, None,
     "feature detection"),
    ("extension-side-effects", "Extension side effects", "Browser and OS", X, False,
     None, "unreliable; anti-fingerprinting browsers suppress it"),
    # --- Display --------------------------------------------------------
    ("screen-resolution", "Screen resolution", "Display", J, False, None, "screen.width"),
    ("available-screen-size", "Available screen size", "Display", J, False, None,
     "screen.availWidth"),
    ("viewport-dimensions", "Viewport dimensions", "Display", R, False, None,
     "Sec-CH-Viewport-Width, needs Accept-CH"),
    ("device-pixel-ratio", "Device pixel ratio", "Display", J, False, None,
     "window.devicePixelRatio"),
    ("color-depth", "Color depth", "Display", J, False, None, "screen.colorDepth"),
    ("hdr-support", "HDR support", "Display", J, False, None,
     "matchMedia dynamic-range"),
    ("multi-monitor", "Multi-monitor setup", "Display", X, False, None,
     "screen.isExtended only, and coarse"),
    ("window-position", "Window size and position", "Display", X, False, None,
     "screenX and screenY are deliberately vague"),
    # --- Locale and environment -----------------------------------------
    ("time-zone", "Time zone", "Locale and Environment", J, False, None,
     "Intl resolvedOptions, so it costs a consent question"),
    ("language-settings", "Language settings", "Locale and Environment", R, True,
     "language", "Accept-Language, free and usually present"),
    ("date-time-formatting", "Date/time formatting", "Locale and Environment", J, False,
     None, "Intl, fingerprint only"),
    ("keyboard-layout", "Keyboard layout indicators", "Locale and Environment", J, False,
     None, "requires keystroke capture; out of scope by design"),
    ("regional-settings", "Regional settings", "Locale and Environment", R, True,
     "language", "the region subtag of Accept-Language"),
    ("currency-formatting", "Currency formatting", "Locale and Environment", J, False,
     None, "Intl.NumberFormat, fingerprint only"),
    # --- Hardware -------------------------------------------------------
    ("cpu-cores", "CPU core count", "Hardware", J, False, None, "hardwareConcurrency"),
    ("device-memory", "Device memory", "Hardware", R, False, None,
     "Sec-CH-Device-Memory, needs Accept-CH"),
    ("touch-support", "Touch support", "Hardware", R, True, "contradictions",
     "checked against Sec-CH-UA-Mobile"),
    ("pointer-capabilities", "Pointer capabilities", "Hardware", J, False, None,
     "matchMedia pointer"),
    ("hover-capabilities", "Hover capabilities", "Hardware", J, False, None,
     "matchMedia hover"),
    ("battery", "Battery characteristics", "Hardware", X, False, None,
     "removed or restricted on purpose"),
    ("sensor-availability", "Sensor availability", "Hardware", J, False, None,
     "permission gated, so not covert"),
    # --- Graphics -------------------------------------------------------
    ("canvas-rendering", "Canvas rendering output", "Graphics", J, False, None,
     "draw and hash; the canonical covert tracking vector"),
    ("webgl-rendering", "WebGL rendering output", "Graphics", J, False, None,
     "draw and hash"),
    ("gpu-vendor", "GPU vendor", "Graphics", J, False, None, "WEBGL_debug_renderer_info"),
    ("gpu-renderer", "GPU renderer", "Graphics", J, False, None,
     "WEBGL_debug_renderer_info, being restricted"),
    ("shader-behavior", "Shader behavior", "Graphics", J, False, None, "compile probes"),
    ("webgpu-information", "WebGPU information", "Graphics", J, False, None,
     "adapter info"),
    ("font-rasterization", "Font rasterization differences", "Graphics", J, False, None,
     "draw and compare"),
    # --- Fonts ----------------------------------------------------------
    ("installed-fonts", "Installed fonts", "Fonts", J, False, None,
     "measurement against fallbacks; restricted and noisy"),
    ("font-metrics", "Font rendering metrics", "Fonts", J, False, None, "canvas measureText"),
    ("character-width", "Character width measurements", "Fonts", J, False, None,
     "canvas measureText"),
    ("unicode-rendering", "Unicode rendering behavior", "Fonts", J, False, None,
     "canvas measureText"),
    # --- Audio ----------------------------------------------------------
    ("audiocontext-output", "AudioContext output", "Audio", J, False, None,
     "oscillator and hash"),
    ("audio-processing-quirks", "Audio processing quirks", "Audio", J, False, None,
     "the same signal, read differently"),
    ("codec-support", "Codec support", "Audio", J, False, None, "canPlayType"),
    ("audio-device-characteristics", "Audio device characteristics", "Audio", J, False,
     None, "enumerateDevices; labels need permission"),
    # --- Media ----------------------------------------------------------
    ("camera-availability", "Camera availability", "Media", J, False, None,
     "getUserMedia, behind a visible prompt"),
    ("microphone-availability", "Microphone availability", "Media", J, False, None,
     "getUserMedia, behind a visible prompt"),
    ("media-device-counts", "Media device counts", "Media", J, False, None,
     "enumerateDevices"),
    ("supported-codecs", "Supported codecs", "Media", J, False, None, "isTypeSupported"),
    ("drm-modules", "DRM modules", "Media", J, False, None,
     "requestMediaKeySystemAccess"),
    ("speech-synthesis-voices", "Speech synthesis voices", "Media", J, False, None,
     "high entropy, well known vector"),
    # --- Network --------------------------------------------------------
    ("ip-address", "IP address", "Network", R, False, None,
     "available, deliberately not stored"),
    ("asn-provider", "ASN/provider", "Network", R, False, None, "needs an ASN lookup"),
    ("tls-fingerprint", "TLS fingerprint", "Network", R, False, None,
     "JA3/JA4 at the terminator; http.server cannot see it"),
    ("http-headers", "HTTP headers", "Network", R, True, "header_signatures",
     "as sent, in order"),
    ("connection-characteristics", "Connection characteristics", "Network", R, True,
     "cadence", "HTTP version, and the rhythm of requests"),
    ("proxy-vpn-indicators", "Proxy/VPN indicators", "Network", R, False, None,
     "ASN reputation"),
    # --- Behavioral -----------------------------------------------------
    ("mouse-movement", "Mouse movement patterns", "Behavioral", J, False, None,
     "mousemove; covert and weak"),
    ("typing-cadence", "Typing cadence", "Behavioral", J, False, None,
     "keydown timing; the keylogging door"),
    ("scroll-behavior", "Scroll behavior", "Behavioral", J, False, None, "scroll events"),
    ("click-timing", "Click timing", "Behavioral", J, False, None, "click events"),
    ("focus-blur", "Focus/blur events", "Behavioral", J, False, None,
     "visibilitychange"),
    ("touch-gestures", "Touch gestures", "Behavioral", J, False, None, "touch events"),
    ("navigation-patterns", "Navigation patterns", "Behavioral", R, True, "paths",
     "the request stream you already log"),
    ("request-cadence", "Request cadence", "Behavioral", R, True, "cadence",
     "timestamps you already have"),
    # --- Storage and state ----------------------------------------------
    ("cookies-enabled", "Cookies enabled/disabled", "Storage & State", R, True,
     "cookie_echo", "does it return what it was given"),
    ("localstorage", "LocalStorage", "Storage & State", J, False, None, "storage APIs"),
    ("sessionstorage", "SessionStorage", "Storage & State", J, False, None,
     "storage APIs"),
    ("indexeddb", "IndexedDB", "Storage & State", J, False, None, "storage APIs"),
    ("cache-behavior", "Cache behavior", "Storage & State", R, True,
     "conditional_requests", "If-None-Match; a browser caches, a script usually does not"),
    ("permission-states", "Permission states", "Storage & State", J, False, None,
     "Permissions API"),
    ("cross-request-state", "Cross-request state", "Storage & State", R, True,
     "cookie_echo", "invented or dropped state is a tell"),
    # --- Cross-signal consistency ---------------------------------------
    ("timezone-vs-ip", "Time zone vs IP location", "Cross-Signal Consistency", J, False,
     None, "needs the JavaScript half"),
    ("gpu-vs-render", "GPU claim vs render output", "Cross-Signal Consistency", J, False,
     None, "needs the JavaScript half"),
    ("mobile-vs-screen", "Mobile claim vs screen metrics", "Cross-Signal Consistency", J,
     False, None, "the header half alone catches most of it"),
    ("language-vs-region", "Language vs region", "Cross-Signal Consistency", R, True,
     "contradictions", "Accept-Language alone, no JavaScript"),
    ("browser-vs-features", "Browser claim vs supported features",
     "Cross-Signal Consistency", R, True, "contradictions",
     "highest value per line of code"),
]


def counts() -> dict[str, int]:
    out = {R: 0, J: 0, X: 0}
    for _, _, _, cls, _, _, _ in SIGNALS:
        out[cls] += 1
    return out


def implemented_keys() -> set[str]:
    return {key for _, _, _, _, done, key, _ in SIGNALS if done and key}


def doc_line() -> str:
    c = counts()
    return f"**{c[R]} are R, {c[J]} are J, {c[X]} are X**"


def as_json() -> str:
    return json.dumps(
        {
            "counts": counts(),
            "total": len(SIGNALS),
            "signals": [
                {
                    "id": i,
                    "name": n,
                    "group": g,
                    "class": c,
                    "implemented": d,
                    "report_key": k,
                    "note": note,
                }
                for i, n, g, c, d, k, note in SIGNALS
            ],
        },
        indent=2,
    )


def main() -> int:
    if "--json" in sys.argv:
        print(as_json())
        return 0
    if "--doc-line" in sys.argv:
        print(doc_line())
        return 0
    group = None
    for _, name, g, cls, done, key, note in SIGNALS:
        if g != group:
            print(f"\n{g}")
            group = g
        flag = f"-> {key}" if done else "   not implemented"
        print(f"  {cls}  {name:38} {flag:22} {note}")
    c = counts()
    print(f"\n{len(SIGNALS)} signals: {c[R]} request-side, {c[J]} need JavaScript, {c[X]} unobtainable")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
