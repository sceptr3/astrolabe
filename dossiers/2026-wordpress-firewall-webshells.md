---
id: astrolabe-2026-009
title: "OPNsense University Firewall: Mass WordPress Exploitation & Webshell Deployment"
date: 2026-12-23
authors: ["Andrew Northern", "Mark Ellzey"]
source_type: boutique-or-author-driven
source_url: "https://censys.com/blog/operator-mass-exploits-wordpress-file-upload-plugins-university-firewall/"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-wordpress-firewall-webshells.md"
platforms: ["censys", "virustotal", "urlscan.io"]
threat_domains: ["webshell", "initial-access", "c2", "offensive-ai"]
tactics: ["Initial Access", "Persistence", "Command and Control"]
query_files:
  - "queries/censys/spyware-and-c2.cenql"
  - "queries/athar/better-call-saul-webshell.yml"
  - "queries/virustotal/wordpress-firewall-webshells-vti.txt"
  - "queries/urlscan/tds-clickfix-aitm.txt"
---

# OPNsense University Firewall: Mass WordPress Exploitation & Webshell Deployment

- **Source:** [Operator mass-exploits WordPress file-upload plugins from a university firewall](https://censys.com/blog/operator-mass-exploits-wordpress-file-upload-plugins-university-firewall/) — **Andrew Northern, Mark Ellzey** (Censys ARC, Dec 23, 2026)
- **Why it matters:** Documents a high-volume WordPress scanning and exploitation operation staged from an Indonesian university's OPNsense firewall (`103.69.197[.]43`, `103.69.197[.]44`), deploying an OpenCode AI-assisted toolkit across 350,000+ sites to install Alfa Team webshells behind "Better Call Saul" login panels via 14 file-upload CVEs.

## Verbatim Hunting Queries

```text
# Censys (2026 CenQL) — Deployed Alfa Team Better Call Saul webshell panels
web.endpoints.http.response.body: "Better Call Saul" and web.endpoints.http.response.body: "gabimaru.live/rs/sg.jpg"

# Censys (2026 CenQL) — Firewall staging services by HTML title and body hashes
host.services: (port: (8080 or 8090) and web.endpoints.http.response.title: "Cookie Controller")
host.services: (port: 8080 and web.endpoints.http.response.body_hash_sha256: "4210a5d138b66df95aafbc7cb71122dec6c5cee5c2b95d872b1421390f474a6e")
host.services: (port: 8089 and web.endpoints.http.response.body_hash_sha256: "9601f4ef900cb4fe5d50ef385d48befdba4923f0f4c8739661bdc5b549ab834c")

# urlscan.io — Hunting for deployed webshell title, remote asset link, and staged filenames
page.title:"Better Call Saul" AND "gabimaru.live"
filename:("2mg_pad.php" OR "gifshell.php" OR "2mg_mut.php")

# VirusTotal (VTI) — Search for Alfa Team webshell variants by SHA-256 hash
entity:file (fb251ca7542ef8bd657cf4e4ce0051c6d8125b35bd2bb1530bd2e655bc357ced OR 4489ee578d0c0237f1602a614a9b345d3183ccb38cecd73484e16f4fda35dfba OR 7afac77ddaab72b419f98b14c541f5a8a81a1b2defb74624ebe68730f3f811a9 OR 5dfc8ddcee15a0375f2eded0b5afc61d5eb54cc644c4cc389e6bb920a73201b1 OR e51420b2123f8ad0c15678630eac4e8052573844dd4a25a926a1628bf34fc73a OR 5005e2ce793b50d3f57b1e8ad32450b2485c2c041ea6f68a41fc7bd70bfa3f0c)

# VirusTotal (VTI) — Identify staging paths on compromised WordPress targets
entity:url (url:"/wp-content/uploads/ninja-forms/tmp/" AND (url:".PHTML" OR url:".phar"))
entity:url (url:"/wp-content/uploads/wp_dndcf7_uploads/wpcf7-files/" AND url:".php")
```

See also the portable Athar service fingerprint in `queries/athar/better-call-saul-webshell.yml`.

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| `Censys` | `CenQL` | CenQL queries for deployed "Better Call Saul" webshells and firewall staging listeners | [queries/censys/spyware-and-c2.cenql](https://github.com/sceptr3/astrolabe/blob/main/queries/censys/spyware-and-c2.cenql) |
| `Athar` | `YAML Service Fingerprint` | Portable HTTP detection for Alfa Team Better Call Saul webshell panel | [queries/athar/better-call-saul-webshell.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/better-call-saul-webshell.yml) |
| `VirusTotal` | `VTI Search Queries` | VTI file-level hashes, staging paths, and outgoing link queries | [queries/virustotal/wordpress-firewall-webshells-vti.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/virustotal/wordpress-firewall-webshells-vti.txt) |
| `urlscan.io` | `urlscan Query` | Hunting query for webshell title, image reference, and staged filenames | [queries/urlscan/tds-clickfix-aitm.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/urlscan/tds-clickfix-aitm.txt) |

## Pivot Chain

```mermaid
flowchart LR
    A["Compromised OPNsense Firewall (103.69.197[.]43/.44)"] --> B["Exposed Toolkit on Port 8089 (1,103 files / OpenCode)"]
    B --> C["Automated Multi-CVE Probing (350k+ WordPress Targets)"]
    C --> D["Alfa Team Webshell Deployed with Dynamic Hash Mutator"]
    D --> E["Better Call Saul Gate Detection (CenQL, Athar, VT, urlscan)"]
```

1. **Seed:** Censys internet scanners surfaced open directory listeners on ports 8080, 8089, and 8090 on `103.69.197[.]43` and `103.69.197[.]44` (AS58375, an Indonesian university network running OPNsense on FreeBSD), exposing an attack repository of 1,103 files including 424 Python sweepers and 15 compiled Go tools generated by OpenCode AI.
2. **Pivot:** The attack scripts automated reconnaissance across 351,366 domains, targeting 14 file-upload vulnerabilities across 13 WordPress plugins (notably Ninja Forms CVE-2026-0740, Contact Form 7 Drag and Drop Uploads CVE-2026-5718, and Podlove Podcast Publisher CVE-2026-13001).
3. **Validation:** Confirmed webshell deployments across six live targets using an automated two-pass verification check (30 seconds apart) alerting to Telegram. Compromised sites were detected via distinctive login strings (`"Better Call Saul"`, cookie `ErenFName`, and external image `hxxps://gabimaru[.]live/rs/sg.jpg`).

## Malware / Kit Analysis Summary

- **Delivery / Staging:** Attack scripts were staged directly on the compromised OPNsense firewall across dedicated ports: 8080 (serving webshell disguised with a GIF header), 8087 (serving hash-mutated PHP payloads), 8089 (open directory of `/tmp/wpa`), and 8091 (callback listener).
- **Execution / Unpacking:** The deployed payload is the Alfa Team webshell v4.1 (510 KB). The operator bypassed file extension restrictions using `.PHTML`, `.phar`, `.php7`, and trailing dot `.php.` combined with uploaded `.htaccess` files that override server directives to enable PHP execution. Antivirus hash detection was systematically bypassed by injecting random marker comments (`/*m...* /`) after the opening `<?php` tag on each exploitation attempt.
- **C2 / Protocol:** Access to the webshell is gated behind a styled login form displaying `"Better Call Saul"`, requiring the password for user `saul` and issuing session cookie `ErenFName`. The login interface retrieves a background graphic from `hxxps://gabimaru[.]live/rs/sg.jpg`. The operator's reporting script confirms successful deployment via two consecutive HTTP GET requests and immediately dispatches Tranco rank, host, URL, and payload size to an encrypted Telegram chat.
- **Notable Capabilities:** Demonstrates automated exploitation workflows accelerated by local AI coding assistants (embedding build artifacts from `/tmp/opencode/`). Includes automated directory hopping that copies newly landed webshells from ephemeral temporary folders (`/wp-content/uploads/ninja-forms/tmp/`) into persistent locations (`/wp-content/`) to outlive plugin cleanup timers.

## Capability Abstraction Breakdown

- **Primary Tactics:** Initial Access (Public Web Application Vulnerability Exploitation), Persistence (Webshell Staging & Directory Hopping), Defense Evasion (Polymorphic Comment Insertion & Polyglot GIF Headers).
- **Core Capabilities:** Automated AI-agent vulnerability exploitation, custom web server staging, dynamic comment hash evasion, polyglot image/PHP smuggling, and encrypted Telegram notification.
