---
id: astrolabe-2026-001
title: "UNK_DeadDrop: ClickFix Clipboard Hijacking & Signed Stager Chain"
date: 2026-10-25
authors: ["Ilja Krasnjanski"]
source_type: independent
source_url: "https://krasforge.github.io/UNK_DeadDrop/articles/01-clickfix-clipboard-manipulation/"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2026-unk-deaddrop-clickfix.md"
platforms: ["urlscan.io", "pdns", "ct-logs"]
threat_domains: ["clickfix", "initial-access", "infostealer", "dead-drop"]
tactics: ["Initial Access", "Defense Evasion", "Command and Control"]
query_files:
  - "queries/urlscan/tds-clickfix-aitm.txt"
---

# UNK_DeadDrop: ClickFix Clipboard Hijacking & Signed Stager Chain

- **Source:** [Anatomy of a Developer Lure: ClickFix Clipboard Manipulation (Part 01 of 24)](https://krasforge.github.io/UNK_DeadDrop/articles/01-clickfix-clipboard-manipulation/) — **Ilja Krasnjanski** (Independent Researcher, Berlin; Oct–Nov 2026)
- **Why it matters:** Dissects a cross-platform (Windows/macOS/Linux) fake-recruitment ClickFix operation that evades AI browsing agents and headless scanners while hiding first-stage downloads behind origin-relative URLs.

## Verbatim Hunting & Pivoting Signals

```text
# Shared kit funnel routes & telemetry markers observed in URLScan response bodies
/refcode/unlock
/refcode/consume
/refcode/cmd-copy
/track-activity
cmdline_copied
cn_ip_restricted
alb_verify

# Staging & serving infrastructure pivots (Oct–Nov 2026)
# Coolify staging server -> serving IPs (all Namecheap nameservers, same-minute LE certs)
staging:  23.137.104[.]77
serving:  208.84.100[.]64 | 65.110.40[.]18 | 193.160.32[.]243 | 170.205.28[.]251
```

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| urlscan.io | urlscan Queries | UNK_DeadDrop ClickFix funnel route and response-body triage markers | [queries/urlscan/tds-clickfix-aitm.txt](https://github.com/sceptr3/astrolabe/blob/main/queries/urlscan/tds-clickfix-aitm.txt) |

## Pivot Chain

```mermaid
flowchart LR
    A["Phishing Lure & JS Bundle"] --> B["URLScan Response-Body Recovery"]
    B --> C["Coolify Staging Host (23.137.104[.]77)"]
    C --> D["pDNS & Namecheap Burst / LE Cert Timing"]
    D --> E["142 Operator Domains (54 Live)"]
```

1. **Seed:** Recruitment lure JS bundles captured from `d2saitrade[.]ink` and `joincategory[.]xyz`; URLScan response-body recovery expanded coverage across retired and live domains.
2. **Pivot:** Domain name templates collide with domain speculators. Durable pivots are the **Coolify staging host** (`23.137.104[.]77`), **serving-IP passive DNS** (surfacing 142 operator-named hostnames), **Namecheap registration bursts + same-minute Let's Encrypt issuance**, and shared funnel endpoints (`/refcode/cmd-copy`, `/track-activity`).
3. **Validation:** Cross-check candidate host IPs to exclude sinkholes (e.g., DNSFilter `45.54.28[.]15`) and verify kit markers inside recovered JS bundles rather than relying on non-JS HTTP fetches.

## Malware / Kit Analysis Summary

- **Clipboard Substitution:** Hooks the DOM `copy` event (`e.preventDefault()`, `e.clipboardData.setData(...)`) to swap a benign terminal command for an OS-specific background downloader that still prints the expected `VERIFY-` code (serving as a proof-of-execution gate).
- **Origin-Relative Staging:** Computes first-stage URLs from `window.location.origin` (`/verify_m`, `/verify_w`, `/check_3d_m`), leaving no hardcoded C2 domains in frontend bundles. Binary size scales by +4 bytes per hostname character; launcher SHA-256 (`465cd1a445782c72cbb30e82e57ebbae38f1535f248bf821b11bc4897d90180e`) outlives rotating filenames.
- **Scanner & AI Cloaking:** Returns a 565-byte `"Coming Soon"` shell without JS and serves `"device-blocked"` to AI browsing agents (ChatGPT, Perplexity, OpenAI crawlers).
- **Signed Stager (`botchk.js`):** November 2026 Windows builds retrieve a 47.8 KB stager from a GitLab dead-drop resolver that posts to `/botchk/fetch` with `X-Bc-*` headers and an **HMAC-SHA256** signature over its own file hash, gating downstream payloads.

## Capability Abstraction Breakdown

- **Primary Tactics:** Initial Access (User-Executed Clipboard Lure), Defense Evasion (Scanner/Agent Cloaking & Request Signing), Command and Control (Dead-Drop Configuration Resolver).
- **Core Capabilities:** Dynamic clipboard replacement, cross-platform script staging, cryptographic stager authentication, and developer credential/wallet harvesting.
