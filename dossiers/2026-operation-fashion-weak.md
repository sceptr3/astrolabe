---
id: astrolabe-2026-016
title: "Operation Fashion Weak: Mass-Produced Lookalike E-Commerce Shops & Contested Server Infrastructure"
date: 2026-10-15
authors: ["Claudio Bono"]
source_type: author-driven
source_url: "https://blog.sicuranext.com/operation-fashion-weak/"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-operation-fashion-weak.md"
platforms: ["censys", "urlscan.io", "virustotal"]
threat_domains: ["phishing", "skimmer", "webshell", "e-commerce", "lookalike"]
tactics: ["Initial Access", "Persistence", "Credential Access", "Collection"]
query_files:
  - "queries/censys/spyware-and-c2.cenql"
  - "queries/urlscan/tds-clickfix-aitm.txt"
  - "queries/virustotal/operation-fashion-weak-vti.txt"
  - "queries/athar/operation-fashion-weak.yml"
---

# Operation Fashion Weak: Mass-Produced Lookalike E-Commerce Shops & Contested Server Infrastructure

- **Source:** [Operation Fashion Weak](https://blog.sicuranext.com/operation-fashion-weak/) — **Claudio Bono** (Sicuranext, Oct 15, 2026)
- **Why it matters:** Documents an automated fraud factory that mass-produced over 1,000 WordPress/WooCommerce lookalike shops impersonating 71 global brands (346 beauty/skincare brands across `.shop`, `.us`, `.store`), harvesting ~10,000 credit cards via DeepSeek-generated custom plugins, while simultaneously serving as a battleground for rival criminal gangs deploying competing web shells.

## Verbatim Hunting Queries

```text
# Censys (2026 CenQL) — Lookalike checkout hostnames, custom plugins, queue paths, and rival shell markers
web.endpoints.http.response.body: "Nexus Cart Bridge" or web.endpoints.http.response.body: "peng_queue"
web.endpoints.http.response.body: "www.Woocommer" and web.endpoints.http.response.body: "Home › Payment"
web.endpoints.http.response.body: "BiaoJiOk" and web.endpoints.http.response.body: "so_dui_shou"
web.hostname: /^checkout\.[a-z0-9\-]+\.(shop|us|store|sale|it\.com)$/ and web.endpoints.http.response.body: "mode=cart"

# urlscan.io — Hunting for lookalike cart redirection URLs, titles, and staged shell filenames
page.url: /checkout\.[a-z0-9\-]+\.(shop|us|store|sale|it\.com)\/\?mode=cart/
page.title:"Payment" AND page.url:"checkout." AND page.url:"mode=cart"
filename:("Nexus Cart Bridge" OR "peng_queue" OR "filefuns.php" OR "term.php" OR "gyrhawnd.php")

# VirusTotal (VTI) — Search for lookalike cart URLs, exfiltration paths, and staged web shells
entity:url (url:"checkout." AND (url:".shop" OR url:".us" OR url:".sale" OR url:".store") AND url:"mode=cart")
entity:url (url:"/api/gateway" AND (url:".shop" OR url:".us" OR url:".sale" OR url:".store"))
entity:url (url:"peng_queue" AND url:".json")
entity:file (name:"filefuns.php" OR name:"term.php" OR name:"gyrhawnd.php" OR name:"bootstrap.inc.php" OR name:"t00x.php")
entity:file content:"Nexus Cart Bridge"
entity:file content:"www.Woocommer.com"
entity:file (content:"BiaoJiOk" AND content:"so_dui_shou")
entity:file (content:"Berhasil dipaste" AND content:"Gagal")
```

See also the portable Athar service fingerprint in `queries/athar/operation-fashion-weak.yml`.

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| `Censys` | `CenQL` | CenQL queries for lookalike checkout hostnames, custom plugins, queue paths, and rival shell markers | [queries/censys/spyware-and-c2.cenql](https://github.com/sceptr3/astrolabe/blob/main/queries/censys/spyware-and-c2.cenql) |
| `urlscan.io` | `urlscan Query` | urlscan hunting for lookalike cart redirection URLs, titles, and staged shell filenames | [queries/urlscan/tds-clickfix-aitm.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/urlscan/tds-clickfix-aitm.txt) |
| `VirusTotal` | `VTI Search Queries` | VTI search queries for cart bridge URLs, staged shell filenames, and distinctive code strings | [queries/virustotal/operation-fashion-weak-vti.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/virustotal/operation-fashion-weak-vti.txt) |
| `Athar` | `YAML Service Fingerprint` | Portable HTTP detection for Fashion Weak lookalike checkout panels and cart bridge indicators | [queries/athar/operation-fashion-weak.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/operation-fashion-weak.yml) |

## Pivot Chain

```mermaid
flowchart LR
    A["Phishing Lure Email (Spoofed Brand Domain)"] --> B["Lookalike Storefront (.shop / .us / .store)"]
    B --> C["Cart Bridge Redirect (checkout.* /?mode=cart)"]
    C --> D["Fake Woo commerce Payment Plugin (Data Exfil to /api/gateway)"]
    D --> E["CT Logs & Fast-Flux Cert Issuance Discovery"]
    E --> F["Open WP Installer / Gang War Shells (term.php, filefuns.php, WSO)"]
```

1. **Seed:** Phishing email delivering lookalike brand lure with misspelled domain (e.g. `c` for `o`, `l` for `i`) on `.shop`, `.us`, `.store`.
2. **Pivot:** Shopping cart parameter redirection from storefront clone to dedicated `checkout.<lookalike-domain>/?mode=cart&cart=[...]` staging endpoint, certificate transparency (CT) log issuance for `checkout.*` subdomains, and unauthenticated web shells dropped by automated scanner bots (`term.php`, `filefuns.php`, `wp-config.php`).
3. **Validation:** Correlating 556+ hostnames across 71 impersonated brands sharing the identical 3 custom components (`Nexus Cart Bridge` plugin by `Studio`, fake `Woo commerce` plugin exfiltrating to `/api/gateway` and queueing to `wp-content/peng_queue/`, and `Home › Payment` theme breadcrumbs).

## Malware / Kit Analysis Summary

- **Delivery / Staging:** Lure emails drive traffic to cloned WordPress storefronts. When the user checks out, the storefront passes the full cart payload via JSON array in URL parameters (`/?mode=cart&cart=[...]`) to a dedicated payment backend hosted under a `checkout.` prefix. Over 556 hostnames across 71 brands (346 beauty/skincare) were deployed from an automated factory using master archives.
- **Execution / Unpacking:** The checkout site runs WordPress/WooCommerce with three AI-generated (DeepSeek) lightweight components:
  1. `Nexus Cart Bridge`: Author `Studio`; intercepts `mode=cart`, empties cart, dynamically instantiates invisible cart items on the fly with arbitrary parameters, and forwards to payment without session authentication.
  2. Custom cosmetic theme: Enforces redirection back to storefront when accessed without parameters, strips default headers, and inserts a `Home › Payment` breadcrumb.
  3. Fake payment gateway plugin: Disguised as `Woo commerce` by `Woo` (`Plugin URI: https://www.Woocommer[.]com/`); captures credit card number, expiration, CVV, billing name, address, and client IP; exfiltrates payload to `https://[collector]/api/gateway`; deliberately marks order as failed (`$order->update_status('failed')`) with error prompts ("Payment failed. Please try another card.") to induce repeated card submissions (averaging >2 submissions per victim); queues failed transmissions to `wp-content/peng_queue/order_<id>_<timestamp>_<random>.json`.
- **C2 / Protocol:** HTTP/S JSON POST exfiltration to remote collector endpoint `/api/gateway` with TLS verification disabled. Offline queue written to server disk when collector is unreachable. Stolen cards distributed across Telegram channels.
- **Notable Capabilities:**
  - Automated deployment cycle: New sites provisioned in <15 minutes with Let's Encrypt certificates before database initialization.
  - Multi-gang contested server: Due to exposure of unconfigured `wp-admin/install.php` during certificate provisioning, external attackers seized sub-sites within minutes:
    - Intruder A dropped `cp.php` copying Indonesian `term.php` (ZEDD web shell) across all `/www/wwwroot/*/term.php` paths.
    - Intruder B deployed `filefuns.php` (?ARRAY= loader, marker `BiaoJiOk`, commands `kill-9-1`, `so_dui_shou` / "search for rivals").
    - Intruder C wiped security plugins via `gyrhawnd.php` and dropped Laravel-disguised `bootstrap.inc.php` (`TEAM-17`).
    - Intruder D overwrote `wp-config.php` across 190 sites with an unauthenticated WSO webshell panel, neutralizing WordPress runtime and broadcasting links to Telegram.

## Capability Abstraction Breakdown

- **Primary Tactics:** Initial Access, Credential Access, Collection, Defense Evasion
- **Core Capabilities:**
  - Automated Lookalike Brand E-Commerce Cloning
  - Cross-Domain Shopping Cart Serialization & Decoupled Checkout Staging
  - Fake Payment Gateway Interception & Induced Multiple Card Re-Submission
  - Local Disk Exfiltration Spooling (`peng_queue`)
  - Automated CMS Deployment Exploitation & Intra-Server Web Shell Gang Warfare
