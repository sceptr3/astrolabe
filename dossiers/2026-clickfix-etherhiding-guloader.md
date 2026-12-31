---
id: astrolabe-2026-015
title: "One Paste to Rule Them All: ClickFix, EtherHiding & GULoader UNC Execution"
date: 2026-06-15
authors: ["Claudio Bono", "Simone Fasolis"]
source_type: boutique-or-author-driven
source_url: "https://blog.sicuranext.com/one-paste-to-rule-them-all-inside-a-clickfix-etherhiding-guloader-intrusion/"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-clickfix-etherhiding-guloader.md"
platforms: ["urlscan.io", "censys", "virustotal"]
threat_domains: ["clickfix", "loader", "web-compromise", "c2"]
tactics: ["Initial Access", "Defense Evasion", "Execution"]
query_files:
  - "queries/athar/errtraffic-clickfix-etherhiding.yml"
  - "queries/censys/spyware-and-c2.cenql"
  - "queries/urlscan/tds-clickfix-aitm.txt"
  - "queries/virustotal/clickfix-etherhiding-guloader-vti.txt"
---

# One Paste to Rule Them All: ClickFix, EtherHiding & GULoader UNC Execution

- **Source:** [One Paste to Rule Them All: Inside a ClickFix → EtherHiding → GULoader Intrusion](https://blog.sicuranext.com/one-paste-to-rule-them-all-inside-a-clickfix-etherhiding-guloader-intrusion/) — **Claudio Bono, Simone Fasolis** (SicuraNext, June 15, 2026)
- **Why it matters:** *[Quiet-day backfill for 2027-01-01 SGT]* Reconstructs an end-to-end multi-stage intrusion chain coupling compromised WordPress infrastructure (`mu-plugins` ErrTraffic v3 backdoor), immutable payload retrieval from BNB Smart Chain Testnet smart contracts (EtherHiding via `eth_call`), ClickFix clipboard hijacking via `navigator.clipboard.writeText()`, and LOLBin execution through `rundll32.exe` targeting a remote UNC WebDAV share (`.google` extension with ordinal `#1` invocation) to bypass SmartScreen and disk inspection before being terminated by behavioral EDR in under 300ms.

## Verbatim Hunting Queries

```text
# Censys (CenQL) — ErrTraffic v3 EtherHiding & C2 Domain Hunter
web.endpoints.http.response.body: "bsc-testnet.drpc.org" and web.endpoints.http.response.body: "eth_call"
web.endpoints.http.response.body: "data-seed-prebsc-1-s1.bnbchain.org"
web.endpoints.http.response.body: "autum-path.vo8xalon.in.net"

# urlscan.io — EtherHiding BSC Testnet RPC & ClickFix Clipboard Lures
page.domain:"bsc-testnet.drpc.org" OR page.domain:"data-seed-prebsc-1-s1.bnbchain.org"
page.raw:"bsc-testnet.drpc.org" AND page.raw:"eth_call"
page.raw:"navigator.clipboard.writeText" AND page.raw:"rundll32.exe"

# VirusTotal (VTI) — Remote UNC rundll32 Ordinal Execution & GULoader Host
behaviour:"rundll32.exe \\\\*" AND behaviour:"*,#1"
itw:"autum-path.vo8xalon.in.net"
tag:guloader AND (tag:clickfix OR tag:etherhiding)

# EQL (Elastic) — RunDLL32 Execution with Unusual Ordinal Arguments
process where event.action == "start" and process.name : "rundll32.exe" and process.command_line : ("* #*", "*,#*")

# EQL (Elastic) — Suspicious Browser Outbound Connection to Ethereum JSON-RPC (Port 8545)
network where event.type == "start" and process.name : ("chrome.exe", "firefox.exe", "msedge.exe", "brave.exe", "opera.exe") and destination.port == 8545 and not cidr_match(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128")
```

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| Athar | YAML Service Fingerprint | Portable HTTP fingerprint detecting ErrTraffic EtherHiding and ClickFix injection | [queries/athar/errtraffic-clickfix-etherhiding.yml](https://github.com/sceptr3/astrolabe/blob/main/queries/athar/errtraffic-clickfix-etherhiding.yml) |
| Censys | CenQL | Censys Platform queries for BSC Testnet RPC references and C2 endpoints | [queries/censys/spyware-and-c2.cenql](https://github.com/sceptr3/astrolabe/blob/main/queries/censys/spyware-and-c2.cenql) |
| urlscan.io | urlscan Queries | Queries hunting for BSC RPC endpoints and ClickFix clipboard manipulation | [queries/urlscan/tds-clickfix-aitm.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/urlscan/tds-clickfix-aitm.txt) |
| VirusTotal | VTI Search Queries | VTI queries matching UNC rundll32 ordinal execution and GULoader tags | [queries/virustotal/clickfix-etherhiding-guloader-vti.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/virustotal/clickfix-etherhiding-guloader-vti.txt) |

## Pivot Chain

```mermaid
flowchart LR
    A["Compromised WordPress<br/>ErrTraffic v3 (mu-plugins)"] --> B["Traffic Direction System<br/>Windows Desktop Filter"]
    B --> C["EtherHiding RPC<br/>BSC Testnet (Chain 97)"]
    C --> D["ClickFix reCAPTCHA Lure<br/>Clipboard writeText()"]
    D --> E["Run Dialog Execution<br/>rundll32.exe UNC WebDAV"]
    E --> F["GULoader C2<br/>autum-path.vo8xalon[.]in[.]net"]
```

1. **Seed:** Compromised WooCommerce store on WordPress 6.9.4 infected via ErrTraffic v3 backdoor placed in `mu-plugins`, hooking `template_redirect` and `wp_footer` to inject tracking beacons and payload decoders.
2. **Pivot:** Injected JavaScript queries BNB Smart Chain (BSC) Testnet public RPC endpoints (`bsc-testnet[.]drpc[.]org` via HTTPS POST and `data-seed-prebsc-1-s1[.]bnbchain[.]org` via JSON-RPC port 8545) to retrieve immutable smart contract data containing the fake reCAPTCHA lure template and payload instructions.
3. **Validation:** ClickFix overlay renders fake reCAPTCHA prompt while silently copying `rundll32.exe \\autum-path.vo8xalon[.]in[.]net\...\ck-*.google,#1` to clipboard. When executed via Windows Run dialog, Microsoft Defender SmartScreen evaluates and permits execution (signed LOLBin, no MotW on UNC path), but EDR behavioral monitoring detects rundll32 execution with ordinal `#1` over UNC network share, terminating the process in under 300ms before GULoader initialization completes.

## Malware / Kit Analysis Summary

- **Delivery / Staging:** ErrTraffic v3 backdoor deployed into WordPress `mu-plugins` with self-healing persistence (hidden admin account, secondary reinstalation plugin, admin password overwrites). Implements platform-based Traffic Direction System (TDS) serving payloads strictly to desktop Windows visitors while serving clean content to mobile devices and search crawlers.
- **Execution / Unpacking:** Two seconds post-load, JavaScript decodes Base64 data with static XOR key, queries BSC Testnet smart contracts via `eth_call`, and triggers `navigator.clipboard.writeText()` behind a fake CAPTCHA overlay. Victim pastes into Win+R Run dialog, invoking signed `rundll32.exe`.
- **C2 / Protocol:** Remote DLL served from UNC path over SMB/WebDAV (`autum-path[.]vo8xalon[.]in[.]net` resolving to Cloudflare reverse proxies `188[.]114[.]96[.]7` and `188[.]114[.]97[.]7`). Blockchain queries routed through legitimate CDN endpoints (`bsc-testnet[.]drpc[.]org`) and direct JSON-RPC on port 8545. Analytics telemetry sent to Yandex Metrika (`mc[.]yandex[.]ru`).
- **Notable Capabilities:** Blockchain-hosted immutable payload distribution (EtherHiding), LOLBin abuse via remote UNC share with non-standard file extension (`.google`) to bypass static file extension scanners, export execution by ordinal (`#1`) to evade named-export logging, and complete avoidance of disk writes.

## Capability Abstraction Breakdown

- **Primary Tactics:** Initial Access, Defense Evasion, Execution
- **Core Capabilities:** Smart-Contract Payload Hosting (EtherHiding), Clipboard Hijacking (ClickFix), Remote LOLBin Invocation (rundll32 via UNC/WebDAV), Ordinal Function Export Execution
