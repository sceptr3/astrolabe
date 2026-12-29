---
id: astrolabe-2026-013
title: "Tracking C2 Infrastructure When Fingerprints Change (Ligolo-ng, VShell, Sliver)"
date: 2026-12-30
authors: ["Will Thomas"]
source_type: boutique-or-author-driven
source_url: "https://www.team-cymru.com/post/c2-tracking-changing-fingerprints"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-c2-tracking-changing-fingerprints.md"
platforms: ["team-cymru-scout", "censys"]
threat_domains: ["c2", "apt", "ransomware"]
tactics: ["Command and Control", "Defense Evasion", "Initial Access"]
query_files:
  - "queries/team-cymru-scout/apt-c2-hunts.txt"
  - "queries/censys/spyware-and-c2.cenql"
  - "queries/athar/ligolo-ng-c2.yml"
---

# Tracking C2 Infrastructure When Fingerprints Change (Ligolo-ng, VShell, Sliver)

- **Source:** [Tracking C2 Infrastructure When Fingerprints Change](https://www.team-cymru.com/post/c2-tracking-changing-fingerprints) — **Will Thomas (`@BushidoToken`)** (Dec 9, 2026 / Backfill 2026-12-30)
- **Why it matters:** Backfilled under the quiet-day backfill rule for 2026-12-30 SGT (zero 48–72h articles met the technical quality bar). Demonstrates how pairing external NetFlow traffic analysis with static service fingerprinting circumvents LLM-accelerated polymorphic X.509 certificate and banner rotation across Ligolo-ng, VShell, and Sliver C2 infrastructure.

## Verbatim Hunting Queries

```text
# Team Cymru Scout — Ligolo-ng C2 reverse TCP/TLS listener and outbound FortiGate VPN probing
openports.port = "4443" and x509.issuer = "O=ligolo"
comms.port = "8443" and comms.ip = "31.169.126.32"

# Team Cymru Scout — VShell C2 persistent TCP beaconing listener
openports.port = "8084"
asn = "399629" and openports.port = "8084"

# Team Cymru Scout — Sliver WireGuard C2 UDP beaconing listener
openports.port = "51820" and openports.protocol = "udp"
tag = "sliver" and comms.port = "51820"

# Censys CenQL (2026) — Ligolo-ng self-signed TLS cert on port 4443
host.services: (port: 4443 and cert.parsed.issuer.organization: "ligolo")

# Censys CenQL (2026) — VShell default listener port
host.services.port: 8084

# Censys CenQL (2026) — Target FortiGate SSL VPN endpoints on port 8443
host.services: (port: 8443 and web.endpoints.http.response.title: "FortiGate")
```

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| `Team Cymru Scout` | `Scout Queries` | Scout NetFlow and port-hunting queries for Ligolo-ng, VShell, and Sliver | [queries/team-cymru-scout/apt-c2-hunts.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/team-cymru-scout/apt-c2-hunts.txt) |
| `Censys (CenQL)` | `CenQL Queries` | 2026 CenQL queries for Ligolo-ng X.509 issuer, VShell port 8084, and FortiGate targets | [queries/censys/spyware-and-c2.cenql](https://github.com/sceptr3/astrolabe/blob/main/queries/censys/spyware-and-c2.cenql) |
| `Athar` | `YAML Service Fingerprint` | Portable TLS service fingerprint rule matching Ligolo-ng self-signed certificates | [queries/athar/ligolo-ng-c2.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/ligolo-ng-c2.yml) |

## Pivot Chain

```mermaid
flowchart LR
    A["Initial Fingerprint Seed<br/>(X.509 Cert / Banner / Port)"] --> B["External NetFlow Telemetry<br/>(Sustained IP-to-IP Flows)"]
    B --> C["Behavioral Pattern Correlation<br/>(Multi-Week FortiGate / VShell Sessions)"]
    C --> D["Target System / Victim Profiling<br/>(Persistent C2 Beyond Cosmetic Rotation)"]
```

1. **Seed:** Observed C2 listeners exhibiting specific initial fingerprints: Ligolo-ng proxy on TCP port 4443 with self-signed certificate `O=ligolo` (`31.169.126[.]32`, AS41745, PL), VShell backdoor on non-standard TCP port 8084 (`168.100.8[.]179`, AS399629, NL), and Sliver C2 with WireGuard transport on UDP port 51820 (`178.128.63[.]20`, AS14061, SG).
2. **Pivot:** Rather than relying solely on ephemeral banners or certificates that adversaries rotate dynamically, query external NetFlow telemetry to inspect outbound and inbound connection patterns, session durations, and peer counts.
3. **Validation:** NetFlow analysis isolated sustained data-bearing communications over multiple weeks: the Ligolo-ng server initiated sustained sessions to port 8443 on multiple Fortinet FortiGate VPN appliances (`94.154.x[.]x`), the VShell server sustained communications with target hosts for over 4 weeks, and the Sliver WireGuard listener maintained continuous communication for up to 2 weeks, verifying operational compromises despite potential surface attribute changes.

## Malware / Kit Analysis Summary

- **Delivery / Staging:** Adversaries utilize external network intrusion vectors, including exploitation of perimeter devices (Fortinet FortiGate VPNs, F5 BIG-IP, ConnectWise ScreenConnect) and compromised credentials, staging modular post-exploitation frameworks and tunneling utilities.
- **Execution / Unpacking:**
  - `Ligolo-ng`: Written in Go, establishes reverse TCP/TLS encrypted tunnels without requiring traditional SOCKS proxies; uses `-selfcert` to emit ephemeral self-signed certificates with `O=ligolo`.
  - `VShell`: Cross-platform backdoor (Windows, Linux, macOS) originally developed in Chinese-speaking underground channels, featuring remote command execution, file manipulation, screen capture, and persistence via scheduled tasks.
  - `Sliver`: Golang cross-platform adversary emulation and C2 framework supporting multiple transport mechanisms, including raw WireGuard over UDP 51820.
- **C2 / Protocol:** Reverse TLS tunnels on TCP 4443 (Ligolo-ng), dedicated TCP beaconing on port 8084 (VShell), and native WireGuard VPN protocol traffic over UDP port 51820 (Sliver).
- **Notable Capabilities:** Ability to bypass static detection rules through rapid certificate and banner rotation; sustained low-and-slow communications surviving cosmetic server reconfigurations.

## Capability Abstraction Breakdown

- **Primary Tactics:** Command and Control, Defense Evasion, Initial Access
- **Core Capabilities:**
  - Reverse TLS tunneling and interface-level network pivoting (Ligolo-ng)
  - Dedicated non-standard port beaconing and remote shell management (VShell)
  - Encrypted WireGuard protocol encapsulation for C2 evasion (Sliver)
  - Multi-week persistence across network edge infrastructure and VPN appliances
