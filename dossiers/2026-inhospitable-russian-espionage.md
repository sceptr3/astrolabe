---
id: astrolabe-2026-007
title: "Inhospitable: Russian Cyber Espionage Infrastructure (UNC6293, UNC7005, UNC5976)"
date: 2026-08-26
authors: ["Kenneth Kinion"]
source_type: author-driven
source_url: "https://www.validin.com/blog/inhospitable_russian_cyber_espionage_clusters/"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-inhospitable-russian-espionage.md"
platforms: ["validin"]
threat_domains: ["apt", "espionage", "aitm", "c2"]
tactics: ["Initial Access", "Credential Access", "Defense Evasion"]
query_files:
  - "queries/validin/scattered-spider-and-pdns-pivots.md"
  - "queries/athar/unc5976-gdrive-lure.yml"
---

# Inhospitable: Russian Cyber Espionage Infrastructure (UNC6293, UNC7005, UNC5976)

- **Source:** [Inhospitable: Tracking Russian Cyber Espionage Infrastructure](https://www.validin.com/blog/inhospitable_russian_cyber_espionage_clusters/) — **Kenneth Kinion** (Validin, Aug 26, 2026) [Quiet-Day Backfill]
- **Why it matters:** Expands on Google Threat Intelligence Group (GTIG) reporting of Russian state-sponsored cyber espionage clusters targeting academia, think tanks, and policy organizations across Europe and the US by uncovering shared registrant email personas, structural CSS class hashes, HTTP header hashes, and custom Google Drive OAuth phishing infrastructure.

## Verbatim Hunting Queries

```text
# Validin — Search for Council on Foreign Relations fb:app_id meta tag across host responses (UNC6293 lure proxy/copy)
::"fb:app_id"::"1202896923085736"

# Validin — CSS class hash pivot matching structural layout of dosportal.app decoy
css_class_hash: 6971626bf83b92c4ceef538c8919ca17

# Validin — HTTP Header Hash filter for "My Drive - Google Drive" OAuth phishing lure stack (UNC5976)
header_hash: e4c0a20a5e50632867cd

# Validin — Favicon MD5 hash pivot for UNC5976 Google Drive phishing lures
favicon_md5: c66f20f2e39eb2f6a0a4cdbe0d955e5f

# Validin — WHOIS Registrant Email pivot for UNC6293 lure registration cluster
registrant_email: given956@2200freefonts[.]com
```

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| Validin | Pivot Recipe (Markdown) | Recipe 3: Russian espionage multi-hop WHOIS, CSS hash, and OAuth lure attribution | [queries/validin/scattered-spider-and-pdns-pivots.md](https://github.com/sceptr3/astrolabe/blob/main/queries/validin/scattered-spider-and-pdns-pivots.md) |
| Athar | YAML Service Fingerprint | Portable HTTP fingerprint for UNC5976 Google Drive OAuth phishing lures | [queries/athar/unc5976-gdrive-lure.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/unc5976-gdrive-lure.yml) |

## Pivot Chain

```mermaid
flowchart LR
    A["GTIG Seed Lure (foreignrelations[.]us / dosportal[.]app)"] --> B["Validin WHOIS Pivot (given956[@]2200freefonts[.]com)"]
    B --> C["Net-New Lures (internationalaffairsportal[.]us, stateaffairs[.]us)"]
    C --> D["CSS Hash (6971626b...) & Header Hash (e4c0a20a...)"]
    D --> E["Origin IPs (151.236.15[.]213, 185.158.250[.]155) & Drive Lures"]
```

1. **Seed:** Google Threat Intelligence Group (GTIG) disclosed Russian espionage lures including `foreignrelations[.]us`, `dosportal[.]app` (UNC6293), `my-invite[.]org` (UNC7005), and `drive[.]google[.]verify-drive[.]com` (UNC5976).
2. **Pivot:** Validin historical WHOIS records for `foreignrelations[.]us` revealed the registrant email `given956[@]2200freefonts[.]com`, linking directly to `internationalaffairsportal[.]us` and `stateaffairs[.]us`. A CSS class hash pivot (`6971626bf83b92c4ceef538c8919ca17`) on `dosportal[.]app` exposed two Cloudflare origin IPs (`151.236.15[.]213` in M247 and `185.158.250[.]155` in servinga-UK). For UNC5976, combining page title `"My Drive - Google Drive"` with header hash `e4c0a20a5e50632867cd` and favicon MD5 `c66f20f2e39eb2f6a0a4cdbe0d955e5f` identified 26 related hosting nodes and 8 net-new decoy domains.
3. **Validation:** Filtered candidate IPs by examining the `Server` response header progression (e.g., distinguishing operator `nginx/1.18.0` from subsequent `Apache` reallocation on `93.127.160[.]28`) and verified Evilginx proxy redirection targets against legitimate US Department of State and Council on Foreign Relations endpoints.

## Malware / Kit Analysis Summary

- **Delivery / Staging:** Deploys device code phishing lures targeting Microsoft and WhatsApp accounts (UNC7005 via `my-invite[.]org` resolving to `104.194.159[.]150`), alongside fake conference invitations (GLOBSEC Forum 2026, Prague) and OAuth authorization lures disguised as Google Drive file shares (`verify-drive[.]com`, `sharefolders[.]org`, `formshare[.]cloud`).
- **Execution / Unpacking:** Employs Evilginx reverse-proxy architectures on lookalike domains (`stateaffairs[.]us`, `the-washington-ballet[.]com`) that intercept session tokens while redirecting non-targeted visitors to authentic government and cultural institution portals.
- **C2 / Protocol:** Cloudflare-fronted reverse proxies routing back to unmasked European VPS providers (M247 Europe AS9009, servinga-UK AS212228, TTM-23 GmbH AS47447).
- **Notable Capabilities:** Highly authentic web mirroring using cloned Council on Foreign Relations HTML artifacts (retaining authentic `fb:app_id` metadata) and custom-rendered Google Drive favicons (`c66f20f2e39eb2f6a0a4cdbe0d955e5f`) coupled with short-lived DNS lifecycles.

## Capability Abstraction Breakdown

- **Primary Tactics:** Initial Access (OAuth Phishing & Evilginx AiTM), Credential Access (Device Code Interception & Session Token Theft), Defense Evasion (Cloudflare Fronting & Benign Content Proxying).
- **Core Capabilities:** Multi-engine passive DNS/WHOIS correlation, structural CSS and HTTP header hashing, and adversary infrastructure origin IP unmasking.
