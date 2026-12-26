---
id: astrolabe-2026-003
title: "Coruna & DarkSword: Hunting iOS Exploit Kit Pages via VT URL Scanning 2.0"
date: 2026-12-21
authors: ["Joseliyo Sánchez"]
source_type: boutique-or-author-driven
source_url: "https://blog.virustotal.com/2026/12/CorunaDarkSwordiOSDec26_0733860851.html"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-coruna-darksword-ios.md"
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

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| VirusTotal (VTI) | VTI Search Queries | URL Scanning 2.0 runtime JS global, outgoing-link, and file-level kit queries | [queries/virustotal/coruna-darksword-vti.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/virustotal/coruna-darksword-vti.txt) |
| VirusTotal (Livehunt) | YARA Rule | Livehunt URL YARA rule monitoring Coruna & DarkSword loader links | [queries/virustotal/coruna-darksword-livehunt.yar](https://github.com/sceptr3/astrolabe/blob/main/queries/virustotal/coruna-darksword-livehunt.yar) |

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

## Update (2026-12-26)

- **Source:** [Field Intelligence #6: iOS exploit kits delivered by ads, FizzCore's Black Friday and Brand Impersonation campaigns](https://blog.confiant.com/p/field-intelligence-6-ios-exploits-forced-redirects-and-fizzcore-black-friday) — **Confiant Threat Intelligence** (Dec 23, 2026)
- **Material Developments:**
  - **Programmatic Malvertising Vector (MoldyRoost):** Confiant documented large-scale programmatic ad delivery of the Coruna and DarkSword exploit chains (alongside newer variant branches termed SilkPath and GhostWave), covering over 480 ad domains across 47+ countries (concentrated in Hong Kong, Japan, and Singapore).
  - **Zero-Click Off-Screen Delivery:** The attack chain requires zero clicks post-landing; an invisible off-screen iframe (0px wide) profiles the visitor's iOS version, fetches the matching exploit chain, and executes while an 18-second progress bar or fake Cloudflare verification check keeps the victim engaged before 302-redirecting to legitimate decoys (e.g., Agoda).
  - **Exposed Affiliate Infrastructure:** An operational server (`ab124[.]live`) exposed its source repository with commit messages in Simplified Chinese, detailing an affiliate distribution model where separate payloads are built for distinct sales channels to credit stolen cryptocurrency wallet seed phrases and credentials to specific traffic brokers.
  - **Network & Delivery IOCs:** Exploit frame host `hg0-q-nuu0fy8vm5a[.]lol`, injector `iyegjb[.]cc`, SDK host `trc006[.]com`, fake verification check `hhtagg[.]cn`, routers `feiyang[.]my` and `zhcnn[.]com`, ad domains `agodahk[.]top`, `airbnbhk[.]top`, `bookinghk[.]top`, `veloris[.]cyou`, `luxurycitadel[.]com`, `realbotxes[.]com`, `81by[.]top`, and `blockstermediacoin[.]live`.

