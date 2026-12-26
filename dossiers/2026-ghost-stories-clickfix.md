---
id: astrolabe-2026-004
title: "Ghost Stories: Indicator-Independent ClickFix C2 Discovery (CVE-2026-26980)"
date: 2026-06-23
authors: ["Claudio Bono"]
source_type: boutique-or-author-driven
source_url: "https://blog.sicuranext.com/ghost-stories-investigating-an-undocumented-clickfix-c2-in-ghost-cms/"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-ghost-stories-clickfix.md"
platforms: ["censys", "shodan", "virustotal"]
threat_domains: ["clickfix", "web-compromise", "c2"]
tactics: ["Initial Access", "Persistence", "Defense Evasion"]
query_files:
  - "queries/athar/ghost-clickfix-loader.yml"
  - "queries/censys/spyware-and-c2.cenql"
---

# Ghost Stories: Undocumented ClickFix C2 in Ghost CMS

- **Source:** [Ghost Stories: investigating an undocumented ClickFix C2 in Ghost CMS](https://blog.sicuranext.com/ghost-stories-investigating-an-undocumented-clickfix-c2-in-ghost-cms/) — **Claudio Bono** (SicuraNext, June 23, 2026)
- **Why it matters:** Demonstrates indicator-independent C2 discovery via read-only scanning and automated in-page `atob(...)` decoding—surfacing the campaign's dominant C2 (`restrictes[.]com`) **8 days before** it hit public feeds.

## Verbatim Hunting Queries

```text
# Shodan (original discovery seed)
http.component:"Ghost"

# Censys Platform (CenQL equivalent)
host.services.software.product = "Ghost"

# Read-only verification against article HTML (injections appear in posts, not homepages)
curl -s -A '<research-ua>' 'https://<victim>/<article>/' | grep -o 'ghost_once_footer_[a-f0-9]*'
```

See also the portable Athar rule in `queries/athar/ghost-clickfix-loader.yml`.

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| Athar | YAML Service Fingerprint | Portable HTTP fingerprint for Ghost CMS CVE-2026-26980 ClickFix loader | [queries/athar/ghost-clickfix-loader.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/ghost-clickfix-loader.yml) |
| Censys | CenQL | Censys Platform CenQL enumeration queries (including Ghost CMS baseline) | [queries/censys/spyware-and-c2.cenql](https://github.com/sceptr3/astrolabe/blob/main/queries/censys/spyware-and-c2.cenql) |

## Pivot Chain

```mermaid
flowchart LR
    A["Shodan / Censys: Ghost CMS Hosts (3,153)"] --> B["Sample Sitemap / RSS Article HTML"]
    B --> C["Decode In-Page atob(...) Literals"]
    C --> D["Match Stable Path /11z77u3.php + Loader Shape"]
    D --> E["Undocumented Live C2: restrictes[.]com (284 Hits)"]
```

1. **Seed:** Enumerate internet-exposed Ghost CMS hosts (`http.component:"Ghost"` / CenQL `host.services.software.product = "Ghost"`), expanding to 3,153 hostnames.
2. **Pivot:** Sample article pages (not homepages) via read-only GET requests, decode `atob(...)` strings inline, and match the stable path `/11z77u3.php` alongside `atob -> createElement("script") -> appendChild`.
3. **Validation:** Re-fetch all 287 compromised pages in an independent pass (97.9% reconfirmed) and verify RDAP/registrar clustering (Cnobin/WebNic + Cloudflare NS) across rotated C2 domains.

## Malware / Kit Analysis Summary

- **Two-Stage Web Compromise:** Exploits **CVE-2026-26980** (unauthenticated SQLi in Ghost Content API) to exfiltrate the Admin API key, then uses the Admin API to inject a JS loader directly into stored post records. **Patching Ghost alone does not remediate infected sites** (17 patched-but-compromised blogs confirmed); operators must patch, clean posts, and rotate API keys.
- **Browser Loader Mechanics:** Enforces a single-execution `localStorage` gate (`ghost_once_footer_<hex>`) to hide from manual page reloads, tags the injected `<script>` `id` with `btoa(location.origin)` for per-victim telemetry, and fetches second-stage ClickFix/FakeCAPTCHA code from a Base64-encoded C2 URL (`restrictes[.]com/11z77u3.php`).

## Capability Abstraction Breakdown

- **Primary Tactics:** Initial Access (Public Web API Exploitation), Persistence (Database-Stored Script Injection), Defense Evasion (One-Time Browser Execution Gate & Base64 Obfuscation).
- **Core Capabilities:** API credential theft, stored post injection, victim origin fingerprinting, and domain-agile C2 path reuse.
