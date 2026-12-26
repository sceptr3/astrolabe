---
id: astrolabe-2026-006
title: "GRIMBOLT (UNC6201): Pivoting From One C2 IP via X.509 NetBIOS Templates"
date: 2026-03-05
authors: ["Will Thomas"]
source_type: boutique-or-author-driven
source_url: "https://www.team-cymru.com/post/grimbolt-c2-infrastructure-mapping-and-reconnaisssance"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-grimbolt-unc6201-scout.md"
platforms: ["team-cymru-scout"]
threat_domains: ["apt", "c2", "zero-day", "backdoor"]
tactics: ["Resource Development", "Initial Access", "Command and Control"]
query_files:
  - "queries/team-cymru-scout/apt-c2-hunts.txt"
---

# GRIMBOLT (UNC6201): Pivoting via X.509 NetBIOS Fingerprints

- **Source:** [GRIMBOLT C2 Infrastructure Recon: Pivoting From One IP to a Mapped Cluster](https://www.team-cymru.com/post/grimbolt-c2-infrastructure-mapping-and-reconnaisssance) — **Will Thomas (`@BushidoToken`)** (Team Cymru, Mar 5, 2026)
- **Why it matters:** Demonstrates how a single disclosed APT IP (`149.248.11[.]71`) expands into an active C2 cluster when operators clone Windows VPS images without sysprepping their self-signed RDP/WinRM X.509 certificates.

## Verbatim Hunting Queries

```text
# Team Cymru Scout — Pivot on cloned Windows NetBIOS Subject CN from UNC6201 C2
x509.subject = "CN=WIN-DO6FVJH67FN"
```

See also `queries/team-cymru-scout/apt-c2-hunts.txt`.

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| Team Cymru Scout | Scout Queries | GRIMBOLT / UNC6201 X.509 NetBIOS certificate CN pivot query | [queries/team-cymru-scout/apt-c2-hunts.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/team-cymru-scout/apt-c2-hunts.txt) |

## Pivot Chain

```mermaid
flowchart LR
    A["Single Seed IP (149.248.11[.]71)"] --> B["Scout IP Profile (AS20473, RDP/WinRM, X.509)"]
    B --> C["x509.subject = CN=WIN-DO6FVJH67FN"]
    C --> D["2 Unreported IPs Sharing Identical Cert SHA-256"]
```

1. **Seed:** Start from Google's disclosed UNC6201 / GRIMBOLT C2 IP `149.248.11[.]71` (AS20473; pDNS `149[.]248[.]11[.]71[.]sslip[.]io`; ports 3389/5357/5985).
2. **Pivot:** Query Team Cymru Scout for `x509.subject = "CN=WIN-DO6FVJH67FN"`—the non-randomized NetBIOS hostname baked into the self-signed RDP/WinRM TLS certificate.
3. **Validation:** Confirm two previously unreported AS20473 IPs (`140.82.18[.]134`, `66.42.111[.]219`) presenting the **exact same X.509 certificate SHA-256** (`8521f42ce73b1646ccf6d85d876e40662fd0560aeded05ce62b94e5e30233cbe`) and identical validity dates (`2026-01-14` to `2026-07-16`).

## Malware / Kit Analysis Summary

- **Campaign Context:** PRC-nexus cluster `UNC6201` (overlapping with `UNC5221` / Silk Typhoon) exploited **CVE-2026-22769**, a critical zero-day in Dell RecoverPoint for Virtual Machines, during a nearly two-year espionage campaign.
- **Implant Evolution:** Operators transitioned from older `BRICKSTORM` implants to **GRIMBOLT**, a C#-based persistent backdoor, staged across cloned Windows VPS nodes.

## Capability Abstraction Breakdown

- **Primary Tactics:** Resource Development (Cloned Windows VPS Provisioning), Initial Access (Edge/Virtualization Appliance Zero-Day Exploitation), Command and Control (Long-Term Persistent Backdoor).
- **Core Capabilities:** Un-sysprepped VM image reuse, managed-code implant replacement, and persistent appliance access.
