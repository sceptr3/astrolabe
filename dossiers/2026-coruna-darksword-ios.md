---
id: astrolabe-2026-003
title: "Coruna & DarkSword: Hunting iOS Exploit Kit Pages via VT URL Scanning 2.0"
date: 2026-12-21
authors: ["Joseliyo Sánchez"]
source_type: boutique-or-author-driven
source_url: "https://blog.virustotal.com/2026/12/CorunaDarkSwordiOSDec26_0733860851.html"
platforms: ["virustotal"]
threat_domains: ["mobile-exploit", "watering-hole", "infostealer"]
tactics: ["Initial Access", "Execution", "Exfiltration"]
query_files:
  - "queries/virustotal/coruna-darksword-vti.txt"
  - "queries/virustotal/coruna-darksword-livehunt.yar"
---

# Coruna & DarkSword: Hunting iOS Exploit Kit Pages

- **Source:** [Hunting Coruna and DarkSword iOS exploit pages by what they leave in the browser](https://blog.virustotal.com/2026/12/CorunaDarkSwordiOSDec26_0733860851.html) — **Joseliyo Sánchez** (VirusTotal, Dec 21, 2026)
- **Why it matters:** Turns a single 1/93-detection URL into **871 exploit-delivery URLs** (189 completely undetected) by querying runtime JavaScript globals and browser console output captured by VirusTotal URL Scanning 2.0.

## Verbatim Hunting Queries

```text
# VTI — Cluster Coruna / DarkSword pages by leaked runtime JS globals (871 URLs)
entity:url (javascript_variable:__LAB_DEVICE_UUID__ OR javascript_variable:__LAB_EXFIL_DOMAIN__ OR javascript_variable:__CORUNA_CHANNEL__)

# VTI — Surface zero-detection pages missed by security engines
entity:url (javascript_variable:launchExploitChain OR javascript_variable:__exfilBoot OR javascript_variable:isGhostWaveIos) p:0

# VTI — Pivot on specific exfil host embedded in a JS variable value
entity:url javascript_variable:ai2.0neclaw.com

# VTI — Identify hacked sites loading shared exploit-kit routers
entity:url outgoing_link:*rce_loader.js*
entity:url outgoing_link:*lp-router2.js*

# VTI — File-level kit artifacts
entity:file engines:darksword
entity:file engines:coruna
```

See also the verbatim Livehunt URL YARA rule in `queries/virustotal/coruna-darksword-livehunt.yar`.

## Pivot Chain

```mermaid
flowchart LR
    A["Low-Detection Lure (1/93)"] --> B["VT URL Scanning 2.0 JS Globals & Console"]
    B --> C["javascript_variable: Pivot -> 871 URLs"]
    C --> D["outgoing_link: Pivot -> 43 + 169 Hacked Sites"]
    D --> E["Livehunt URL YARA Monitoring"]
```

1. **Seed:** Inspect a freshly registered, 1/93-detection lure (`carrieronboardpack[.]com`) in VT Details to uncover leaked runtime globals (`__LAB_EXFIL_DOMAIN__ = ai2.0neclaw[.]com`, `__LAB_BUILD_ID__`) and console boot logs (`chain_boot: ...`).
2. **Pivot:** Query `javascript_variable:` across VT URL reports to surface 871 URLs (189 with `p:0`). Pivot on `outgoing_link:solidgatedomain.com` (43 compromised US sites) and `outgoing_link:land.k8n8.shop` (169 compromised sites operated by a distinct actor using `lp-router2.js`).
3. **Validation:** Compare desktop-UA scans (which abort with full config printed to console) against iPhone-UA scans (which log `[Frame] Chain selected: darksword`) and exclude operator debug/tunnel hosts (`ngrok`, `trycloudflare`).

## Malware / Kit Analysis Summary

- **Delivery Architecture:** Leaked Coruna and DarkSword iOS exploit kits are deployed across compromised legitimate websites (via injected tags pointing to `rce_loader.js?site=<tag>` or `lp-router2.js`), Chinese gambling mirrors (`feedbuzzly[.]com`), and bare-IP `"Verify"` pages.
- **Client-Side Profiling:** Scripts check User-Agent/iOS version and query `ipwho.is` before selecting an exploit chain (`darksword`, `coruna`, `ghostwave`, or `C10`).
- **Operational Leaks:** Careless deployments leave debug console logging and global configuration objects exposed in browser memory, enabling continuous Livehunt alerting even when loader domains rotate.

## Capability Abstraction Breakdown

- **Primary Tactics:** Initial Access (Compromised Website Injection), Execution (Browser-Based Exploit Chain Selection), Exfiltration (Staged Mobile Credential & Wallet Theft).
- **Core Capabilities:** Client-side OS/UA profiling, dynamic exploit-kit routing, and runtime global configuration exposure.
