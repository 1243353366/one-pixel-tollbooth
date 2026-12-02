# The signal map

Every signal from the list, sorted by where it actually comes from.

Three labels, and the middle one is the whole argument:

- **R** - already in the request you receive. Server side, no collection, no
  consent question, works today.
- **J** - needs JavaScript running on your page. Covert by default, spoofable by
  anyone who cares, and a disclosure obligation in most jurisdictions.
- **X** - not reliably obtainable in a browser at all, whatever the folklore says.

Of the roughly 75 signals on the list: **22 are R, 45 are J, 4 are X.**

The 45 are the half everyone writes about. The 22 are the half that catches
scrapers, because a bot cannot stop being a bot in the request stream without
becoming, functionally, a browser.

---

## Browser and OS

| Signal | How | Class | Spoofable | Worth |
|---|---|---|---|---|
| User-Agent | request header | R | yes | weak alone, useful only against other claims |
| Client Hints | `Accept-CH` response, then `Sec-CH-UA*` | R | yes | structured, so contradictions are machine-checkable |
| Browser version | UA + `Sec-CH-UA` | R | yes | consistency only |
| OS version | UA + `Sec-CH-UA-Platform-Version` | R | yes | consistency only |
| Architecture | `Sec-CH-UA-Arch`, `Sec-CH-UA-Bitness` | R | yes | low; Chromium only |
| Installed browser features | feature detection | J | yes | low, and patched trivially |
| Supported APIs | feature detection | J | yes | low |
| Extension side effects | injected DOM nodes, resource probes | X | n/a | unreliable, and anti-fingerprinting browsers suppress it |

## Display

| Signal | How | Class | Spoofable | Worth |
|---|---|---|---|---|
| Screen resolution | `screen.width` | J | yes | low |
| Available screen size | `screen.availWidth` | J | yes | low |
| Viewport dimensions | `Sec-CH-Viewport-Width`, `innerWidth` | R / J | yes | low |
| Device pixel ratio | `devicePixelRatio` | J | yes | low |
| Color depth | `screen.colorDepth` | J | yes | low |
| HDR support | `matchMedia('(dynamic-range: high)')` | J | yes | low |
| Multi-monitor setup | `screen.isExtended` | X | yes | coarse, Chromium only, not worth it |
| Window size and position | `screenX`, `screenY` | X | n/a | worthless, and browsers are deliberately vague |

## Locale and environment

| Signal | How | Class | Spoofable | Worth |
|---|---|---|---|---|
| Time zone | `Intl.DateTimeFormat().resolvedOptions().timeZone` | J | yes | the classic check against IP, and it costs you a consent question |
| Language settings | `Accept-Language` | R | yes | free, and usually present |
| Date and time formatting | `Intl` | J | yes | fingerprint only |
| Keyboard layout indicators | `KeyboardEvent.code` on focus | J | yes | this is the keylogging door. Out. |
| Regional settings | `Accept-Language` | R | yes | same as language |
| Currency formatting | `Intl.NumberFormat` | J | yes | fingerprint only |

## Hardware

| Signal | How | Class | Spoofable | Worth |
|---|---|---|---|---|
| CPU core count | `hardwareConcurrency` | J | yes | coarse |
| Device memory | `Sec-CH-Device-Memory`, `deviceMemory` | R / J | yes | coarse |
| Touch support | `Sec-CH-UA-Mobile`, `maxTouchPoints` | R / J | yes | low |
| Pointer capabilities | `matchMedia('(pointer: fine)')` | J | yes | low |
| Hover capabilities | `matchMedia('(hover: hover)')` | J | yes | low |
| Battery characteristics | `navigator.getBattery` | X | n/a | removed or restricted on purpose, for exactly this reason |
| Sensor availability | `DeviceOrientation` and friends | J | yes | permission gated, so not covert |

## Graphics, fonts, audio

| Signal | How | Class | Spoofable | Worth |
|---|---|---|---|---|
| Canvas rendering output | draw and hash | J | yes | high entropy, and the canonical covert tracking vector |
| WebGL rendering output | draw and hash | J | yes | same |
| GPU vendor and renderer | `WEBGL_debug_renderer_info` | J | yes | being restricted; and spoofable anyway |
| Shader behaviour | compile probes | J | yes | fingerprint only |
| WebGPU information | adapter info | J | yes | fingerprint only |
| Font rasterisation | draw and compare | J | yes | fingerprint only |
| Installed fonts | measurement against fallbacks | J | yes | restricted in Chrome and Firefox, noisy, false positives |
| Font metrics, character width, Unicode rendering | canvas `measureText` | J | yes | same |
| AudioContext output | oscillator and hash | J | yes | the audio fingerprint, covert by construction |
| Audio processing quirks | same | J | yes | same |
| Codec support | `canPlayType` | J | yes | low |
| Audio device characteristics | `enumerateDevices` | J | yes | labels need permission |

## Media

| Signal | How | Class | Spoofable | Worth |
|---|---|---|---|---|
| Camera availability | `getUserMedia` | J | yes | the prompt is visible, so it is not covert |
| Microphone availability | `getUserMedia` | J | yes | same |
| Media device counts | `enumerateDevices` | J | yes | coarse, labels gated |
| Supported codecs | `canPlayType`, `isTypeSupported` | J | yes | low |
| DRM modules | `requestMediaKeySystemAccess` | J | yes | fingerprint only |
| Speech synthesis voices | `speechSynthesis.getVoices()` | J | yes | high entropy, well-known vector |

## Network

| Signal | How | Class | Spoofable | Worth |
|---|---|---|---|---|
| IP address | the connection itself | R | via proxy | real, but it is their egress, not their device |
| ASN and provider | IP to ASN lookup | R | via proxy | genuinely useful: a datacentre ASN is a bot |
| TLS fingerprint | JA3 / JA4 at the terminator | R | with effort | strong, and worth it. Not available from `http.server`; needs the proxy |
| HTTP headers | the request | R | yes | the free half |
| Connection characteristics | HTTP/2, keepalive, RTT | R | partly | useful for cadence |
| Proxy and VPN indicators | ASN plus headers | R | yes | useful |

## Behavioural

This is the class that works, and it splits cleanly in two.

| Signal | How | Class | Spoofable | Worth |
|---|---|---|---|---|
| Mouse movement | `mousemove` | J | yes | covert, and weak |
| Typing cadence | `keydown` timing | J | yes | keylogging door. Out. |
| Scroll behaviour | `scroll` | J | yes | covert |
| Click timing | `click` | J | yes | covert |
| Focus and blur | `visibilitychange` | J | yes | covert |
| Touch gestures | touch events | J | yes | covert |
| **Navigation patterns** | **the request stream you already log** | **R** | n/a | **strongest and cheapest signal on this list** |
| **Request cadence** | **timestamps you already have** | **R** | n/a | **a person reads; a scraper is a metronome** |

## Storage and state

| Signal | How | Class | Spoofable | Worth |
|---|---|---|---|---|
| Cookies enabled | does it echo what you set | R | yes | useful: naive bots drop state |
| Cache behaviour | `If-None-Match`, `If-Modified-Since` | R | n/a | useful: a browser caches, a script usually does not |
| Cross-request state | does it keep the token it was given | R | n/a | useful: invented or dropped state is a tell |
| LocalStorage, SessionStorage, IndexedDB | storage APIs | J | yes | covert, and a tracking vector in its own right |
| Permission states | Permissions API | J | yes | covert |

## Cross-signal consistency

| Signal | How | Class | Spoofable | Worth |
|---|---|---|---|---|
| Time zone vs IP location | JS TZ against server-side IP | J + R | yes | the check people cite most, and it needs the JS half |
| GPU claim vs render output | JS only | J | yes | needs both halves |
| Mobile claim vs screen metrics | UA-CH against JS metrics | R + J | yes | the header half alone already catches most of it |
| Language vs region | `Accept-Language` alone | R | yes | free, no JS |
| Browser claim vs supported features | UA-CH against `Sec-Fetch-*`, encoding, `Accept` | R | yes | **free, no JS, and the highest value per line of code** |

---

## What this means in practice

The consistency column is the answer to the whole list. You do not need to know
what the device is. You need to know whether the client's claims agree with each
other, and those claims are already in your logs.

A client that says `iPhone` in the user agent and `?0` in `Sec-CH-UA-Mobile` has
told you more than a canvas hash ever would, because a canvas hash is a number
you have to interpret and a contradiction is a sentence you can read. It is also
free, lawful, and requires nothing of the visitor.

`consistency.py` implements twelve of those checks and `/signal` reports them.
It flags nothing on a real Chrome, flags nothing on `curl`, and catches a spoofed
iPhone in three lines. That last part is the point: consistency finds liars, not
strangers, so an honest non-browser is never punished for being honest.

The 45 JavaScript signals are not in this repo. Not because they are hard, and
not because they do not work. Because they are covert collection from people who
did not agree to it, they are spoofable by the clients worth catching, and the
22 signals above already answer the question they were meant to answer.
