---
id: astrolabe-2026-005
title: "LegionRelay: Uncovering Russia-Aligned C2 Servers via Team Cymru Scout"
date: 2026-10-14
authors: ["Will Thomas"]
source_type: boutique-or-author-driven
source_url: "https://www.team-cymru.com/post/threat-hunting-legionrelay-c2-servers-ukraine"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-legionrelay-scout.md"
platforms: ["team-cymru-scout"]
threat_domains: ["apt", "c2", "rat"]
tactics: ["Initial Access", "Command and Control"]
query_files:
  - "queries/team-cymru-scout/apt-c2-hunts.txt"
  - "queries/athar/legionrelay-c2.yml"
---

# LegionRelay: Uncovering Russia-Aligned C2 Servers via Scout

- **Source:** [Threat Hunting LegionRelay C2 Servers Targeting Ukraine](https://www.team-cymru.com/post/threat-hunting-legionrelay-c2-servers-ukraine) — **Will Thomas (`@BushidoToken`)** (Team Cymru, Oct 14, 2026)
- **Why it matters:** Shows how combining overlapping IOCs from two independent reports (`GREYVIBE` and CERT-UA `UAC-0247`) into a single three-attribute **Team Cymru Scout** fingerprint uncovered five previously unreported live C2 servers.

## Verbatim Hunting Queries

```text
# Team Cymru Scout — Isolate LegionRelay C2 cluster on AS26383
openports.banner = "France Education" asn = "26383" openports.port = "8000"
```

See also `queries/team-cymru-scout/apt-c2-hunts.txt` and `queries/athar/legionrelay-c2.yml`.

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| Team Cymru Scout | Scout Queries | LegionRelay C2 three-attribute Scout pivot query (AS26383 + TCP/8000 + banner) | [queries/team-cymru-scout/apt-c2-hunts.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/team-cymru-scout/apt-c2-hunts.txt) |
| Athar | YAML Service Fingerprint | Portable HTTP fingerprint for LegionRelay C2 servers (GREYVIBE / UAC-0247) | [queries/athar/legionrelay-c2.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/legionrelay-c2.yml) |

## Pivot Chain

```mermaid
flowchart LR
    A["WithSecure GREYVIBE + CERT-UA UAC-0247 IOCs"] --> B["Abstract Shared Triad (AS26383 + TCP/8000 + Banner)"]
    B --> C["Team Cymru Scout Pivot Query"]
    C --> D["5 Unreported C2 IPs Confirmed via Live Login Page"]
```

1. **Seed:** Cross-reference published LegionRelay IPs (`89.125.189[.]118:8000`, `194.87.108[.]110:8000`) shared across WithSecure and CERT-UA advisories.
2. **Pivot:** Extract three consistent server traits—hosted on `AS26383`, listening on `TCP/8000` (Uvicorn ASGI), presenting `"France Education"` banner—and query Scout.
3. **Validation:** Inspect active responses on the five newly surfaced IPs (`91.149.221[.]118`, `91.149.221[.]123`, `166.88.239[.]54`, `194.87.108[.]12`, `194.87.108[.]217`) to confirm the identical LegionRelay C2 login page.

## Malware / Kit Analysis Summary

- **Delivery & Targeting:** Spear-phishing emails impersonating humanitarian-aid proposals targeting Ukrainian municipal healthcare institutions, local government bodies, and defense personnel (active since at least August 2025).
- **Implant Architecture:** `LegionRelay` is a PowerShell-based RAT (assessed as likely developed with LLM assistance) that communicates with a Python/Uvicorn ASGI C2 backend over REST API methods.

## Capability Abstraction Breakdown

- **Primary Tactics:** Initial Access (Themed Spear-Phishing Links), Command and Control (REST-Based Scripted Remote Access).
- **Core Capabilities:** Standardized ASGI C2 deployment, PowerShell remote tasking, and HTTP-banner-reusing server rotation.
