---
id: astrolabe-2026-012
title: "BianLian — Regex TLS Certificate & Empty Banner C2 Fingerprinting"
date: 2026-12-29
authors: ["Matthew (Embee Research)"]
source_type: independent
source_url: "https://www.embeeresearch.io/building-advanced-censys-queries-utilising-regex-bianlian/"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-bianlian-c2-tls-regex.md"
platforms: ["censys", "virustotal"]
threat_domains: ["c2", "loader", "ransomware"]
tactics: ["Command and Control", "Defense Evasion"]
query_files:
  - "queries/censys/spyware-and-c2.cenql"
  - "queries/athar/bianlian-c2-tls-regex.yml"
  - "queries/virustotal/bianlian-c2-vti.txt"
---

# BianLian — Regex TLS Certificate & Empty Banner C2 Fingerprinting

- **Source:** [How To Build Advanced Threat Intelligence Queries Utilising Regex and TLS Certificates - (BianLian)](https://www.embeeresearch.io/building-advanced-censys-queries-utilising-regex-bianlian/) — **Matthew (Embee Research)** (Nov 27, 2023 / Backfill 2026-12-29)
- **Why it matters:** Backfilled under the quiet-day backfill rule for 2026-12-29 SGT (zero 48–72h articles met the technical quality bar). Demonstrates advanced Censys regex and wildcard pivoting on randomized 16-character TLS certificate subject DN fields combined with an empty banner SHA-256 hash (`e3b0c442...`), expanding a single ThreatFox seed IOC (`185.248.100[.]118`) into 53 verified BianLian Go trojan C2 servers across global hosting providers.

## Verbatim Hunting Queries

```text
# CenQL (2026) — BianLian Go Trojan C2 Randomized 16-Char TLS Subject DN & Empty Banner
host.services: (banner.sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" and cert.parsed.subject_dn =~ "^C=[a-zA-Z0-9]{16}, O=[a-zA-Z0-9]{16}, OU=[a-zA-Z0-9]{16}$")

# Legacy Censys (Regex) — Pre-CenQL Regex Syntax for Leaf Subject DN
services.banner_hashes="sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" and services.tls.certificates.leaf_data.subject_dn:/C=.{16}, O=.{16}, OU=.{16}/

# Legacy Censys (Free Wildcard) — Community Edition Wildcard Alternative
services.banner_hashes="sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" and services.tls.certificates.leaf_data.subject_dn:"C=????????????????, O=????????????????, OU=????????????????"

# VirusTotal Intelligence (VTI) — Discovered BianLian C2 Cluster IP Search
entity:ip (185.248.100.118 OR 149.154.158.34 OR 149.154.158.199 OR 103.57.250.152 OR 94.131.98.34 OR 45.86.163.224 OR 43.139.241.58 OR 13.215.227.78 OR 2.58.14.41)

# VirusTotal Intelligence (VTI) — Communicating BianLian Malware Binaries
entity:file (engines:bianlian OR tag:bianlian) AND (crowdsourced_yara:bianlian)
```

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| Censys (CenQL) | CenQL Queries | 2026 CenQL and legacy regex queries for randomized TLS certs and empty banners | [queries/censys/spyware-and-c2.cenql](https://github.com/sceptr3/astrolabe/blob/main/queries/censys/spyware-and-c2.cenql) |
| Athar | Athar YAML | Portable TLS service fingerprint rule matching BianLian certificate DN regex | [queries/athar/bianlian-c2-tls-regex.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/bianlian-c2-tls-regex.yml) |
| VirusTotal | VTI Queries | VTI queries for tracking discovered C2 IPs and communicating Go trojans | [queries/virustotal/bianlian-c2-vti.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/virustotal/bianlian-c2-vti.txt) |

## Pivot Chain

```mermaid
flowchart LR
    A["Seed IOC<br/>185.248.100[.]118:1883<br/>(ThreatFox BianLian tag)"] --> B["Banner & TLS Inspection<br/>Empty Banner (e3b0c442...)<br/>Subject: C=16char, O=16char, OU=16char"]
    B --> C["Censys Regex Query<br/>Leaf Subject DN: /C=.{16}, O=.{16}, OU=.{16}/"]
    C --> D["Cluster Expansion<br/>53 Validated BianLian C2 Nodes<br/>(DigitalOcean, AWS, Hetzner)"]
```

1. **Seed:** ThreatFox entry for `185.248.100[.]118:1883` associated with BianLian ransomware/Go trojan operations.
2. **Pivot:** Censys service inspection identified port 1883 with an empty banner SHA-256 (`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`) and a self-signed TLS certificate where Country (`C`), Organization (`O`), and Organizational Unit (`OU`) each contain exactly 16 randomized alphanumeric characters (e.g. `C=ID5hgJb31CGtxS3R, O=NgOiQK7LZP5nKyTE, OU=fcr8shEwbsebOGQc`).
3. **Validation:** Executing the regex query on Censys isolated 53 unique hosts without benign false positives. High-frequency ASNs included DigitalOcean (AS14061), Amazon AWS (AS16509), and Hetzner (AS24940), with discovered nodes confirmed as BianLian C2 listeners (`149.154.158[.]34`, `149.154.158[.]199`, `103.57.250[.]152`, `94.131.98[.]34`, `45.86.163[.]224`, `43.139.241[.]58`, `13.215.227[.]78`, `2[.]58[.]14[.]41`).

## Malware / Kit Analysis Summary

- **Delivery / Staging:** BianLian operators typically gain initial access via compromised remote desktop protocols (RDP), valid credentials, or public-facing application exploits (e.g. Microsoft Exchange ProxyShell), subsequently deploying custom Go-based loaders and backdoors.
- **Execution / Unpacking:** The BianLian backdoor is compiled in Go, implementing multi-threaded execution, anti-debugging checks, and dynamic string decryption. It establishes persistence via scheduled tasks and Windows registry run keys.
- **C2 / Protocol:** Command and control communication uses custom encrypted TLS tunnels over non-standard ports (e.g. 1883, 8080, 443). The server listeners present self-signed certificates generated on-the-fly with 16-byte random pseudorandom string parameters across standard X.509 fields.
- **Notable Capabilities:** Includes reverse shell interaction, arbitrary process injection, credential harvesting, network scanning, and staged exfiltration before deployment of their double-extortion ransomware payload.

## Capability Abstraction Breakdown

- **Primary Tactics:** Command and Control, Defense Evasion
- **Core Capabilities:**
  - Automated ephemeral TLS certificate generation with pseudorandom 16-character DN fields
  - Silent/empty banner TCP socket listeners designed to evade standard application scanners
  - Go-based cross-platform backdoor execution with built-in remote shell and data exfiltration
