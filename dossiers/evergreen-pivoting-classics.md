---
id: astrolabe-evergreen-001
title: "Evergreen Pivoting Classics: Modern CenQL, Athar, Validin Crimeware pDNS & AiTM"
date: 2026-11-26
authors: ["Orion Labs", "Florian Roth", "Matthew (Embee Research)", "Jeremy Fernandez", "drb_ra"]
source_type: independent
source_url: "https://orion-labs.tech/research/hunting-nation-state-spyware-censys"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/evergreen-pivoting-classics.md"
platforms: ["censys", "validin", "urlscan.io", "virustotal"]
threat_domains: ["spyware", "c2", "crimeware", "aitm", "offensive-ai"]
tactics: ["Resource Development", "Command and Control", "Credential Access"]
query_files:
  - "queries/censys/spyware-and-c2.cenql"
  - "queries/athar/artex-offensive-ai.yml"
  - "queries/athar/remcos-empty-cert-ja4s.yml"
  - "queries/urlscan/tds-clickfix-aitm.txt"
  - "queries/validin/scattered-spider-and-pdns-pivots.md"
---

# Evergreen Pivoting Classics: CenQL, Athar, pDNS & AiTM Baselines

- **Sources:**
  - [Hunting Nation-State Spyware Infrastructure with Censys — Part 1](https://orion-labs.tech/research/hunting-nation-state-spyware-censys) — **Orion Labs** (Feb 26, 2026)
  - [Athar: a standard for service fingerprints](https://cyb3rops.medium.com/athar-a-standard-for-service-fingerprints-448abd5d5b2a) — **Florian Roth (`@cyb3rops`) & Gameel Ali** (Nov 26, 2026)
  - [Introduction to Malware Infrastructure Analysis with Passive DNS](https://www.embeeresearch.io/infrastructure-analysis-with-dns-pivoting/) — **Matthew (`Embee Research`)** (Mar 2024; evergreen)
  - [Let's Hunt for C2 Servers using Censys](https://jeremy-fernandez.medium.com/lets-hunt-for-c2-servers-using-censys-7ac4e525369f) — **Jeremy Fernandez** & **`drb_ra`** Remcos JA4S hunt
- **Why it matters:** Anchors Astrolabe's durable multi-platform methodology—pairing **2026 CenQL** and portable **Athar** rules with proven crimeware pDNS, empty-cert JA4S, and AiTM pivoting baselines.

## Verbatim Hunting Queries

```text
# Censys Platform (2026 CenQL) — Nested X.509 randomized issuer fields (Orion Labs)
host.services: (
  cert.parsed.issuer.organization =~ "^[a-z0-9]{8}$" and
  cert.parsed.issuer.locality =~ "^[a-z0-9]{8}$" and
  cert.parsed.issuer.common_name =~ "^[a-z0-9]{8}$"
)

# Censys Platform (2026 CenQL) — ARTEX agentic offensive framework console (Florian Roth / Gameel Ali)
host.services.endpoints.http.html_title=~".*自主渗透测试控制台"

# Censys Platform (2026 CenQL) — Typosquat & JARM/threat-label pivots
web.hostname: twist("targetdomain.com") and not web.hostname = "targetdomain.com"
host.services: (jarm.fingerprint = "<known-jarm>")
host.services.threats.type = "C2_SERVER"

# Censys (Legacy syntax — migrate to host.services.* in CenQL) — drb_ra zero-VT Remcos C2
same_service(
  services.banner_hashes="sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" and
  services.tls.certificates.leaf_data.signature.self_signed=`true` and
  not services.tls.certificate.parsed.subject_dn:?* and
  not services.tls.certificate.parsed.issuer_dn:?* and
  services.tls.ja4s: t130200_1301_234ea6891581
)

# urlscan.io — Classic Tycoon 2FA AiTM heuristics (Sekoia / Obsidian Security)
filename:("pages-godaddy.css" AND "pages-okta.css")
filename:("code.jquery.com/jquery-3.6.0.min.js" AND "challenges.cloudflare.com/turnstile/v0/api.js")
```

Full query collections live in `queries/censys/spyware-and-c2.cenql`, `queries/athar/`, `queries/urlscan/tds-clickfix-aitm.txt`, and `queries/validin/scattered-spider-and-pdns-pivots.md`.

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| Censys | CenQL / Legacy | Spyware randomized-cert, ARTEX, JARM, and legacy Remcos C2 queries | [queries/censys/spyware-and-c2.cenql](https://github.com/sceptr3/astrolabe/blob/main/queries/censys/spyware-and-c2.cenql) |
| Athar | YAML Service Fingerprint | Portable HTTP fingerprint for ARTEX agentic offensive framework consoles | [queries/athar/artex-offensive-ai.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/artex-offensive-ai.yml) |
| Athar | YAML Service Fingerprint | Portable TLS fingerprint for Remcos RAT C2 empty self-signed certs & JA4S | [queries/athar/remcos-empty-cert-ja4s.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/remcos-empty-cert-ja4s.yml) |
| urlscan.io | urlscan Queries | Tycoon 2FA AiTM static resource and Turnstile hunting heuristics | [queries/urlscan/tds-clickfix-aitm.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/urlscan/tds-clickfix-aitm.txt) |
| Validin | Pivot Recipe (Markdown) | Recipe 2: Crimeware pDNS and `/24` CIDR DDNS pivoting baseline | [queries/validin/scattered-spider-and-pdns-pivots.md](https://github.com/sceptr3/astrolabe/blob/main/queries/validin/scattered-spider-and-pdns-pivots.md) |

## Pivot Chain

```mermaid
flowchart LR
    A["Single Seed (Cert / JA4S / ThreatFox Domain)"] --> B["CenQL Nested Service / Validin CIDR Expansion"]
    B --> C["Multi-Engine Verification (VT / urlscan / Athar)"]
    C --> D["Prospective Collection Alerting"]
```

1. **Prospective Spyware/C2 Hunting (CenQL + Athar):** Pair nested certificate regex, SHA-256 favicons (`web.endpoints.http.favicons.hash_sha256`), and JARM/JA4S/TLSH fingerprints with Censys Collections to detect nodes before first exploitation. Encode reusable service fingerprints in Athar YAML to avoid engine syntax drift.
2. **Crimeware pDNS & CIDR Pivoting (`Embee Research`):** Pivot from ThreatFox domains (`sempersim[.]su` LokiBot; `marxrwo9090.duckdns[.]org` XWorm) -> hosting IP -> Validin lookalike search or `/24` CIDR (`194.147.140.0/24`) filtered to `duckdns.org` -> validate against VirusTotal communicating files (surfacing live Remcos C2 `elastolut.duckdns[.]org`).

## Malware / Kit Analysis Summary

- **Offensive AI & C2 Overlap:** Censys ARC tracked 1,465 exposed `ARTEX` agentic pentest consoles (Nov 2026); 10.6% co-hosted additional threats (Cobalt Strike, Vshell, Adaptix C2) and 32 leaked open directories exposing stagers and implants.
- **Crimeware & AiTM Evolution:** Commodity RATs (Remcos, XWorm) rely on empty self-signed TLS certs and DDNS clusters on bulletproof `/24` blocks, while AiTM kits (Tycoon 2FA) evolved from static CSS/JS includes to Turnstile gates and invisible Hangul-Filler Unicode JS encoding.

## Capability Abstraction Breakdown

- **Primary Tactics:** Resource Development (Automated TLS & DDNS Provisioning), Command and Control (Custom/Commodity C2 & Agentic Web Consoles), Credential Access (Reverse-Proxy MFA Bypass).
- **Core Capabilities:** Randomized/empty TLS fingerprinting, multi-engine query translation, and obfuscated browser credential relay.
