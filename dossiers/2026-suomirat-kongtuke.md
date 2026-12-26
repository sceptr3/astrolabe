---
id: astrolabe-2026-002
title: "SUOMIRAT: Rust Backdoor via KongTuke TDS with Worm & Rival-Implant Hooking"
date: 2026-12-18
authors: ["Daniel Stepanic", "Jia Yu Chan"]
source_type: boutique-or-author-driven
source_url: "https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-suomirat-kongtuke.md"
platforms: ["urlscan.io", "virustotal"]
threat_domains: ["tds", "clickfix", "backdoor", "loader", "worm"]
tactics: ["Defense Evasion", "Command and Control", "Lateral Movement"]
query_files:
  - "queries/urlscan/tds-clickfix-aitm.txt"
---

# SUOMIRAT: Rust Backdoor via KongTuke TDS

- **Source:** [SUOMIRAT: Meet the Rust backdoor distributed via KongTuke with worm capabilities](https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke) — **Daniel Stepanic & Jia Yu Chan** (Elastic Security Labs, Dec 18, 2026; extending independent research by **K.K. Bourdakos** and **Ohey**)
- **Why it matters:** Pairs a clean `urlscan.io` TDS pivot with deep reverse engineering of a Rust backdoor featuring Speck128/LZSS manual PE mapping, browser-hosted execution, SMB worming, and active hooking of rival Node.js implants.

## Verbatim Hunting Queries

```text
# urlscan.io — Discover compromised websites proxying the KongTuke ClickFix loader
filename:"/asset-cache/fjs"
```

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| urlscan.io | urlscan Queries | KongTuke TDS / SUOMIRAT first-party proxied loader query (`/asset-cache/fjs`) | [queries/urlscan/tds-clickfix-aitm.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/urlscan/tds-clickfix-aitm.txt) |

## Pivot Chain

```mermaid
flowchart LR
    A["urlscan.io: filename:/asset-cache/fjs"] --> B["KongTuke JS & Controller (glegchner[.]com/ads.php)"]
    B --> C["Simulated API Handshake -> Clipboard Command"]
    C --> D["/ue/{c,x,b}/<id> -> SUOMIRAT Loader & BPL"]
    D --> E["2-Day DGA Sinkholing -> 170 Victim IPs"]
```

1. **Seed:** Search `urlscan.io` for `filename:"/asset-cache/fjs"` to locate compromised websites proxying KongTuke JavaScript loaders.
2. **Pivot:** Trace controller `glegchner[.]com/ads.php` and replay its session/nonce verification flow to decode ClickFix commands retrieving `/ue/c/<id>` (bootstrap), `/ue/x/<id>` (`vclreg.exe`), and `/ue/b/<id>` (`vclx370.bpl`/`vclx370.dat`).
3. **Validation:** Reverse the 2-day time-window DGA (25 prefix x 25 suffix cloud/SaaS wordlists + 4 digits + `.com`/`.net`) and sinkhole future windows (`stattoken7426[.]com`, `corecrypt2705[.]net`, `basebyte4241[.]com`) to confirm active beacon telemetry across 10 countries.

## Malware / Kit Analysis Summary

- **Loader & Unpacking:** Abuses a legitimately signed Embarcadero host executable (`vclreg.exe -q`) that strips Mark-of-the-Web ADS, reads C2/token from sidecar file `t` or `SUOMI_*` environment variables, reconstructs ciphertext across 303 LCG+XOR routines, decrypts via **Speck128/128-CTR**, decompresses with custom **LZSS**, and manually maps the Rust PE (`NtCreateSection` / `NtMapViewOfSection`).
- **Browser-Hosted Execution (`SUOMI_BROWSER=1`):** PowerShell launchers recovered from VirusTotal spawn a suspended headless browser, patch its entry point with shellcode, and manually map SUOMIRAT into browser memory.
- **C2 Protocol:** WinHTTP HTTPS (`/agent/v2/handshake`, `/beacon`, `/result-chunk/*`) using ephemeral **X25519**, **HKDF-SHA256** directional keys, and **ChaCha20-Poly1305** over protobuf tasking (supporting BOF/COFF execution and Ekko/Foliage-style sleep obfuscation).
- **Worm & Rival-Implant Surveillance:** Includes an operator-triggered SMB/AD worm (port 445 sweep, writable share staging, injecting launch blocks into `.ps1`/`.bat`/`.js`/`.vbs` scripts) and a `node.exe` hook targeting `NodeSnake` and `InterlockRAT` scripts/buffers.

## Capability Abstraction Breakdown

- **Primary Tactics:** Defense Evasion (Manual PE Mapping & Browser Process Hosting), Command and Control (Authenticated AEAD Protocol & Deterministic DGA), Lateral Movement (SMB Share Discovery & Script Infection).
- **Core Capabilities:** In-memory custom unpacking, modular BOF/shell tasking, and cross-malware Node.js instrumentation.
