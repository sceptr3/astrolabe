---
id: astrolabe-2026-011
title: "Gophish & Evilgophish: Multi-Continent Phishing Infrastructure & Reused Admin Certificates"
date: 2026-12-18
authors: ["Jonas Gyllenhammar"]
source_type: boutique-or-author-driven
source_url: "https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign/"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-gophish-scale-censys.md"
platforms: ["censys"]
threat_domains: ["aitm", "phishing", "c2"]
tactics: ["Initial Access", "Credential Access", "Command and Control"]
query_files:
  - "queries/censys/spyware-and-c2.cenql"
  - "queries/athar/gophish-shared-cert.yml"
---

# Gophish & Evilgophish: Multi-Continent Phishing Infrastructure & Reused Admin Certificates

- **Source:** [Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign](https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign/) — **Jonas Gyllenhammar** (Censys ARC, Dec 18, 2026)
- **Why it matters:** Details how threat actors deploying Evilgophish (adversary-in-the-middle / AiTM reverse proxy) replicated identical self-signed administrative TLS certificates (`31fa1963c1ce96b987713a353953c7d23dce3d9b3c06c1ae7bceb552471791c8`) across multi-continent infrastructure, exposing distributed phishing campaigns targeting Spanish enterprise and educational institutions (Office 365 / BeeHacker lures) as well as Russian financial institutions (VTB bank lures) alongside pentest decoys. Selected under the quiet-day backfill rule for December 28, 2026 SGT.

## Verbatim Hunting Queries

```text
# Censys (2026 CenQL) — Global Gophish / Evilgophish admin panel TLS certificate SHA-256
host.services.cert.fingerprint_sha256: "31fa1963c1ce96b987713a353953c7d23dce3d9b3c06c1ae7bceb552471791c8"

# Censys (2026 CenQL) — Public Key Subject Public Key Info (SPKI) SHA-256 fingerprint
cert.parsed.subject_key_info.fingerprint_sha256: "779e71ea58df0dca652264f7ff3044d28b8fbf42b70cbf6f6d1e256a16cc7a9e"

# Censys (2026 CenQL) — Censys automated threat detection label for Evilgophish instances
host.services.threats.name: "Evilgophish"

# Censys (2026 CenQL) — Discovered campaign domain certificates (Office 365, BeeHacker, VTB lures)
cert.names: "office365-soporte.es" or cert.names: "beehacker.es" or cert.names: "vtb.news"
```

See also the portable Athar service fingerprint in `queries/athar/gophish-shared-cert.yml`.

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| `Censys` | `CenQL` | 2026 CenQL queries for reused admin TLS cert, SPKI hash, Evilgophish threat label, and lure certificates | [queries/censys/spyware-and-c2.cenql](https://github.com/sceptr3/astrolabe/blob/main/queries/censys/spyware-and-c2.cenql) |
| `Athar` | `YAML Service Fingerprint` | Portable TLS certificate fingerprint for Gophish and Evilgophish administrative listeners | [queries/athar/gophish-shared-cert.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/gophish-shared-cert.yml) |

## Pivot Chain

```mermaid
flowchart LR
    A["Seed: Spanish Office 365 Lure (45.56.69[.]210)"] --> B["Admin TLS Cert (31fa1963...71791c8)"]
    B --> C["8 Global Hosts Reusing Same Admin Cert"]
    C --> D["Pivot to SPKI Hash & Evilgophish Threat Label"]
    D --> E["Cluster Expansion: Spanish Academic Lures, ClawPentest Decoys & Russian Bank Lures (195.133.74[.]82)"]
```

1. **Seed:** Initial investigation of an active Spanish phishing host (`45.56.69[.]210`) hosting an Office 365 technical support credential lure (`office365-soporte[.]es`) paired with an exposed Gophish management portal.
2. **Pivot:** Extracted the leaf TLS certificate SHA-256 fingerprint (`31fa1963c1ce96b987713a353953c7d23dce3d9b3c06c1ae7bceb552471791c8`) and Subject Public Key Info (SPKI) SHA-256 fingerprint (`779e71ea58df0dca652264f7ff3044d28b8fbf42b70cbf6f6d1e256a16cc7a9e`), pivoting via Censys CenQL.
3. **Validation:** Uncovered a global cluster of 8 IP addresses across multiple Autonomous Systems and continents that share the exact same administrative certificate. Correlated against Censys threat classifications (`Evilgophish`), uncovering secondary lure branches including Spanish educational cybersecurity platforms (`beehacker[.]es`), pentesting management decoys (ClawPentest on port 8787, IIS decoy on port 8080), and Russian financial brand abuse (`vtb[.]news` on `195.133.74[.]82`).

## Malware / Kit Analysis Summary

- **Delivery / Staging:** Phishing campaigns orchestrated via Evilgophish, an advanced adversary-in-the-middle (AiTM) framework derived from Gophish. Attackers deploy automated reverse-proxy templates mimicking target authentication portals (e.g. Microsoft Office 365, Spanish educational platforms, Russian retail banking) to intercept session cookies, passwords, and MFA tokens in real time.
- **Execution / Unpacking:** Kits run as standalone Go binaries on Linux VPS servers. Configuration templates and SSL certificates are rapidly spun up using pre-packaged Docker containers or automation scripts; operators repeatedly reuse default configuration files and generated admin TLS certificates across multiple engagements without regenerating the cryptographic keypairs.
- **C2 / Protocol:** Administrative control interfaces are served over custom or standard HTTPS ports (typically port 3333, 8080, 8787, or 8443). Phishing endpoints proxy victim web sessions to legitimate upstream Identity Providers (IDPs), logging intercepted credentials and session tokens to internal SQLite/MySQL databases managed through the Gophish web UI.
- **Notable Capabilities:** Bypasses conventional FIDO2-less MFA via dynamic session token harvesting. Multiple servers in the cluster featured simultaneous decoy services—such as ClawPentest panels, default IIS test pages on port 8080, and self-hosted DNS services—designed to disguise the malicious infrastructure as legitimate penetration testing engagements or staging servers.

## Capability Abstraction Breakdown

- **Primary Tactics:** Initial Access, Credential Access, Command and Control
- **Core Capabilities:**
  - Adversary-in-the-Middle (AiTM) Reverse Proxying
  - Real-Time Session Cookie and MFA Token Interception
  - Multi-Tenant Campaign Management via Shared C2/Admin Panels
  - Decoy Service Hosting for Defense Evasion
