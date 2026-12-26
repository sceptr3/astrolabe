---
id: astrolabe-2026-010
title: "MCH & Caishen: Supply-Chain Web Poisoning Pushing Skimmers and iOS Exploits"
date: 2026-11-17
authors: ["Aidan Holland", "Andrew Northern", "Silas Cutler"]
source_type: boutique-or-author-driven
source_url: "https://censys.com/blog/mch-and-caishen-supply-chain-poisoning-pushes-ios-exploits/"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-mch-caishen-supply-chain.md"
platforms: ["censys", "urlscan.io"]
threat_domains: ["supply-chain", "mobile-exploit", "c2", "skimmer"]
tactics: ["Initial Access", "Execution", "Command and Control"]
query_files:
  - "queries/censys/spyware-and-c2.cenql"
  - "queries/athar/mch-caishen-c2.yml"
  - "queries/urlscan/tds-clickfix-aitm.txt"
---

# MCH & Caishen: Supply-Chain Web Poisoning Pushing Skimmers and iOS Exploits

- **Source:** [MCH and Caishen: supply chain poisoning pushes iOS exploits](https://censys.com/blog/mch-and-caishen-supply-chain-poisoning-pushes-ios-exploits/) — **Aidan Holland, Andrew Northern, Silas Cutler** (Censys ARC, Nov 17, 2026)
- **Why it matters:** Documents a multi-tier cybercrime operation that compromised third-party web dependencies (Optimizely, Kissmetrics, StorifyMe, minute-ly) to deliver a 29 KB polymorphic loader (`track.js`) executing card skimming, crypto clipping (8 chains), and conditional iOS exploit delivery (Caishen backend, Coruna/DarkSword) managed via `MCH 管控平台` control panels across 140+ web properties.

## Verbatim Hunting Queries

```text
# CenQL — MCH Control Platform panels across deployments
web.endpoints.http.html_title="MCH 管控平台"

# CenQL — Caishen iOS exploit backend consoles (Vben Admin)
web.endpoints.http.html_title="财神iOS漏洞后台"

# CenQL — Cryptocurrency "energy rental" storefronts linked to cluster
web.endpoints.http.html_title="能量租赁 – 24小时无人值守极速到账"

# CenQL — Shared certificate fingerprints (first staging and delivery domain)
host.services.cert.fingerprint_sha256: "5698e9c039ab875e195b0b39ed57b9c10d200b341ab98f6bc489407cf03f8eca"
host.services.cert.fingerprint_sha256: "2feaff817ad1214f0de69b6b25595e2a92320c77325eecdeed0ad87a675e71a7"

# CenQL — Generator markers and default channel code
web.endpoints.http.body: "patch_domains" or web.endpoints.http.body: "引流配置"
web.endpoints.http.body: "02111110"

# CenQL — Multi-service host clustering on adjacent ports (MCH + Caishen)
(host.services.port: 8080 and web.endpoints.http.html_title="MCH 管控平台") or (host.services.port: 8081 and web.endpoints.http.html_title="财神iOS漏洞后台")

# urlscan.io — Hunting panels, delivery scripts, and boot stages
page.title:("MCH 管控平台" OR "财神iOS漏洞后台")
filename:"track.js" AND domain:"1688360.cc"
filename:"boot.js" AND domain:"5vobauua3ojpklx.icu"
```

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| Censys (CenQL) | CenQL Queries | Service title, certificate SHA-256, and generator body queries | [queries/censys/spyware-and-c2.cenql](https://github.com/sceptr3/astrolabe/blob/main/queries/censys/spyware-and-c2.cenql) |
| Athar | Athar YAML | Portable HTTP title fingerprint rule for MCH and Caishen panels | [queries/athar/mch-caishen-c2.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/mch-caishen-c2.yml) |
| urlscan.io | urlscan Queries | Web scanning queries for tracking MCH panels, track.js, and boot.js | [queries/urlscan/tds-clickfix-aitm.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/urlscan/tds-clickfix-aitm.txt) |

## Pivot Chain

```mermaid
flowchart LR
    A["Compromised Vendor CDN (Optimizely / track.js)"] --> B["Delivery Domain (1688360[.]cc) & Payload Cert"]
    B --> C["CenQL Title: MCH 管控平台 (142 hosts)"]
    C --> D["AS979 Service Host: Adjacent Ports (8080-8090)"]
    D --> E["Caishen iOS Exploit Backend (财神) & Energy Storefronts"]
```

1. **Seed:** Injected script tag on high-traffic sites (Zoom, BBC, CNN) loading `track.js` from `1688360[.]cc` (Cert SHA-256 `2feaff817ad1214f0de69b6b25595e2a92320c77325eecdeed0ad87a675e71a7`), with second loader vector via `webshell[.]lol/get.js` referencing `5vobauua3ojpklx[.]icu/boot.js`.
2. **Pivot:** Certificate pivoting on staging server `34.96.213[.]201` (Cert SHA-256 `5698e9c039ab875e195b0b39ed57b9c10d200b341ab98f6bc489407cf03f8eca`) uncovered `je4ft3gn8vxudum[.]icu/admin/` with title `MCH 管控平台`. CenQL title query revealed 142 web properties sharing the panel build `mch-v5-5.7.0-prod`. Kit configuration hash and default channel code `02111110` (from `patch_domains.py`) tied the cluster to service host `64.83.19[.]114` (AS979).
3. **Validation:** Port mapping confirmed full operational stack exposed concurrently on `64.83.19[.]114`: port 8080 (`MCH 管控平台`), port 8081 (`财神iOS漏洞后台` on Vben Admin 5.8.0), ports 8082/8090 (TRX energy-rental storefronts), and port 8083 (Base64 module-map stage loader). Corroborated on second deployment `8.208.35[.]123` (London).

## Malware / Kit Analysis Summary

- **Delivery / Staging:** Compromised third-party JavaScript libraries (Optimizely Experimentation vulnerability, Kissmetrics, StorifyMe, minute-ly). Injected snippets load a 29 KB script (`track.js`) from `1688360[.]cc` or a 400-byte loader from `webshell[.]lol/get.js` (attributed to vendor BIBILZERODAY), which sets hardcoded channel code `02111110`.
- **Execution / Unpacking:** `track.js` executes multi-path routing: on desktop browsers, it runs an in-memory card skimmer (monitoring form submissions and validating numbers via Luhn algorithm), replaces clipboard addresses with attacker-controlled cryptocurrency wallets across 8 blockchains (ETH, BTC, LTC, BCH, TRX, TON, SOL, DOGE), and exfiltrates cookies, URLs, and rendered browser screenshots to `/hit.php`. On mobile/iOS devices (<= 18.6), it embeds a hidden iframe loading `eil786npto9u5bq[.]icu` or fetches `boot.js` to dispatch Caishen iOS exploit chains (Coruna/DarkSword).
- **C2 / Protocol:** HTTP/HTTPS administration via custom management panels titled `MCH 管控平台` (version `mch-v5-5.7.0-prod`) and `财神iOS漏洞后台` (Vben Admin 5.8.0). Exfiltration endpoints `/card.php` and `/hit.php` answer with HTTP 204. Financial proceeds swept via Tron (USDT) and Ethereum (USDC) into commercial aggregators within hours of execution.
- **Notable Capabilities:** Rapid operational resilience: following initial public disclosure on Nov 16–17, 2026, infrastructure teardown occurred within 3.5 hours, and within 24 hours the operators redeployed 5 fresh MCH panel instances (build `DRYPnrzh`) on NETSEC-HK (AS45753), while DarkSword-27.1 packages were re-listed on GitHub.

## Capability Abstraction Breakdown

- **Primary Tactics:** Initial Access (Supply Chain Compromise), Execution (Client-Side Script & Browser Exploitation), Command and Control (Web Service Management & Multi-Tier Panels).
- **Core Capabilities:** Third-party CDN script injection, dynamic client-side environment fingerprinting, dual-branch payload routing (desktop skimmer/clipper vs mobile iOS exploit staging), and automated cryptocurrency proceeds sweeping.
