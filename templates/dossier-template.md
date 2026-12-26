---
id: astrolabe-YYYY-NNN
title: "<Campaign or Malware Family Title>"
date: YYYY-MM-DD
authors: ["<Author Name or Handle>"]
source_type: independent # independent | boutique-or-author-driven | community
source_url: "https://example.com/research-post"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/<YYYY>-<slug>.md"
platforms: ["censys", "virustotal", "urlscan.io", "validin", "team-cymru-scout"]
threat_domains: ["c2", "loader", "infostealer", "apt", "clickfix", "tds", "aitm"]
tactics: ["Initial Access", "Defense Evasion", "Command and Control"]
query_files:
  - "queries/<platform>/<file>"
---

# <Campaign or Malware Family Title>

- **Source:** [<Article Title>](https://example.com/research-post) — **<Author>** (<Date>)
- **Why it matters:** <1–2 sentence summary of why the pivoting method, malware finding, or infrastructure discovery is actionable.>

## Verbatim Hunting Queries

```text
# <Platform> — <Brief purpose of query>
<verbatim runnable query>
```

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| `<Platform>` | `<Format>` | `<Brief description of query file>` | [queries/<platform>/<file>](https://github.com/sceptr3/astrolabe/blob/main/queries/<platform>/<file>) |

## Pivot Chain

```mermaid
flowchart LR
    A["Initial Seed"] --> B["Primary Pivot"]
    B --> C["Cluster Expansion"]
    C --> D["Validation / New Infra"]
```

1. **Seed:** <Starting IOC, sample, or artifact.>
2. **Pivot:** <Exact attribute or relationship pivoted on.>
3. **Validation:** <How false positives were filtered and new nodes confirmed.>

## Malware / Kit Analysis Summary

- **Delivery / Staging:** <How the payload or kit is delivered and staged.>
- **Execution / Unpacking:** <Key loader, obfuscation, or in-memory execution mechanics.>
- **C2 / Protocol:** <Network transport, crypto, endpoints, or DGA.>
- **Notable Capabilities:** <Standout modules or operator tradecraft.>

## Capability Abstraction Breakdown

- **Primary Tactics:** <2–3 high-level tactics/parent categories.>
- **Core Capabilities:** <Concise list of abstracted technical capabilities.>
