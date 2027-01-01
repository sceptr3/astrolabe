# Astrolabe

> Threat Intelligence effort tracking adversary infrastructure, malware internals, and repeatable hunting pivots.

**Astrolabe** is a curated threat intelligence research repository focused on discovering new attack infrastructure, analyzing malware and delivery kits, and abstracting adversary capabilities. It prioritizes independent researchers and author-driven investigations with actionable hunting queries across **Censys (CenQL)**, **VirusTotal (VTI & Livehunt)**, **urlscan.io**, **Validin**, and **Team Cymru Scout**, alongside portable **Athar**-format YAML service fingerprints.

---

## Repository Structure

```text
astrolabe/
├── dossiers/          # Structured analyst dossiers with YAML frontmatter
├── queries/
│   ├── athar/         # Portable, testable Athar-format YAML service fingerprints
│   ├── censys/        # Modern CenQL queries + annotated legacy baselines
│   ├── virustotal/    # VTI search queries and Livehunt YARA rules
│   ├── urlscan/       # urlscan.io hunting queries
│   ├── validin/       # Multi-hop Validin pivot recipes
│   └── team-cymru-scout/ # Pure Signal Scout queries
├── sources/
│   └── researchers.yaml  # Curated independent researcher & community feed registry
└── templates/         # Standard dossier and Athar rule templates
```

---

## Dossier Index

| ID | Dossier | Author(s) | Date | Platforms | Threat Domain |
|---|---|---|---|---|---|
| `astrolabe-2026-001` | [UNK_DeadDrop — ClickFix Clipboard Lures](dossiers/2026-unk-deaddrop-clickfix.md) | Ilja Krasnjanski | 2026-10-25 | `urlscan.io`, pDNS, CT | Initial Access / Stealer |
| `astrolabe-2026-002` | [SUOMIRAT — Rust Backdoor & KongTuke TDS](dossiers/2026-suomirat-kongtuke.md) | D. Stepanic, J. Y. Chan | 2026-12-18 | `urlscan.io`, `VirusTotal` | TDS / Loader / Backdoor |
| `astrolabe-2026-003` | [Coruna & DarkSword — iOS Exploit Kits](dossiers/2026-coruna-darksword-ios.md) | Joseliyo Sánchez | 2026-12-21 | `VirusTotal` (VTI & Livehunt) | Mobile Exploit Delivery |
| `astrolabe-2026-004` | [Ghost Stories — CVE-2026-26980 ClickFix C2](dossiers/2026-ghost-stories-clickfix.md) | Claudio Bono | 2026-06-23 | Shodan, `Censys`, HTML | Web Compromise / ClickFix |
| `astrolabe-2026-005` | [LegionRelay — Russia-Aligned C2 Cluster](dossiers/2026-legionrelay-scout.md) | Will Thomas | 2026-10-14 | `Team Cymru Scout` | APT / Espionage C2 |
| `astrolabe-2026-006` | [GRIMBOLT (UNC6201) — X.509 NetBIOS Pivot](dossiers/2026-grimbolt-unc6201-scout.md) | Will Thomas | 2026-03-05 | `Team Cymru Scout` | APT / Espionage C2 |
| `astrolabe-2026-007` | [Inhospitable — Russian Cyber Espionage](dossiers/2026-inhospitable-russian-espionage.md) | Kenneth Kinion | 2026-08-26 | `Validin` | APT / Espionage / AiTM |
| `astrolabe-2026-008` | [Agentic Offensive Framework — Game Download Malware](dossiers/2026-agentic-offensive-game-malware.md) | Andrew Northern, Mark Ellzey | 2026-12-22 | `Censys`, `VirusTotal` | Offensive AI / Supply Chain / C2 |
| `astrolabe-2026-009` | [OPNsense Firewall — Mass WordPress Webshells](dossiers/2026-wordpress-firewall-webshells.md) | Andrew Northern, Mark Ellzey | 2026-12-23 | `Censys`, `VirusTotal`, `urlscan.io` | Web Compromise / Webshell |
| `astrolabe-2026-010` | [MCH & Caishen — Supply Chain Skimmer & iOS Exploits](dossiers/2026-mch-caishen-supply-chain.md) | Aidan Holland, Andrew Northern, Silas Cutler | 2026-11-17 | `Censys`, `urlscan.io` | Supply Chain / Mobile Exploit / C2 |
| `astrolabe-2026-011` | [Gophish & Evilgophish — Multi-Continent Reused Admin Cert](dossiers/2026-gophish-scale-censys.md) | Jonas Gyllenhammar | 2026-12-18 | `Censys` | AiTM / Phishing / C2 |
| `astrolabe-2026-012` | [BianLian — Regex TLS Certificate & Empty Banner C2](dossiers/2026-bianlian-c2-tls-regex.md) | Matthew (Embee Research) | 2026-12-29 | `Censys`, `VirusTotal` | C2 / Loader / Ransomware |
| `astrolabe-2026-013` | [Tracking C2 Infrastructure When Fingerprints Change](dossiers/2026-c2-tracking-changing-fingerprints.md) | Will Thomas | 2026-12-30 | `Team Cymru Scout`, `Censys` | C2 / NetFlow / APT |
| `astrolabe-2026-014` | [GHOST STADIUM — Mass World Cup Phishing](dossiers/2026-ghost-stadium-fifa-phishing.md) | Elliot Roe, Sreekar Madabushi | 2026-12-31 | `Validin`, `Censys`, `urlscan.io`, `VirusTotal` | Phishing / AiTM / Lookalike |
| `astrolabe-2026-015` | [ClickFix & EtherHiding — GULoader UNC Execution](dossiers/2026-clickfix-etherhiding-guloader.md) | Claudio Bono, Simone Fasolis | 2026-06-15 | `urlscan.io`, `Censys`, `VirusTotal` | ClickFix / Loader / C2 |
| `astrolabe-2026-016` | [Operation Fashion Weak — Lookalike E-Commerce Factory](dossiers/2026-operation-fashion-weak.md) | Claudio Bono | 2026-10-15 | `Censys`, `urlscan.io`, `VirusTotal` | Phishing / Skimmer / Webshell |
| `astrolabe-2025-001` | [Scattered Spider — Troy Hunt AiTM Phish](dossiers/2025-scattered-spider-validin.md) | Kenneth Kinion | 2025-03-28 | `Validin` | AiTM / Phishing |
| `astrolabe-evergreen-001` | [Evergreen Pivoting Classics (pDNS & C2)](dossiers/evergreen-pivoting-classics.md) | Matthew, J. Fernandez, `drb_ra` | Evergreen | `Validin`, `Censys`, `urlscan.io` | Crimeware / C2 / AiTM |

---

## Platform Syntax Notes

- **Censys:** Legacy Search syntax was deprecated in **September 2026**. New queries in `queries/censys/` use **CenQL** (`host.services.*`, `web.endpoints.*`, `cert.*`) and SHA-256 favicon hashes (`web.endpoints.http.favicons.hash_sha256`). Legacy queries preserved from earlier research are explicitly labeled.
- **Athar Rules:** Service fingerprints under `queries/athar/` follow the draft [Athar](https://github.com/Athar-HQ/Athar) YAML convention so a single rule can compile to Censys, urlscan.io, Shodan, FOFA, Nuclei, and Nmap NSE without manual drift.
- **Defanging:** All live malicious domains, URLs, and IPs in dossiers are defanged (`[.]`, `hxxps://`). Remove brackets only when pasting into a hunting platform.

---

## Adding New Research

1. Copy `templates/dossier-template.md` into `dossiers/<YYYY>-<slug>.md`.
2. Extract runnable platform queries into `queries/<platform>/` and, where applicable, add a portable YAML rule in `queries/athar/` using `templates/athar-rule-template.yml`.
3. Add newly discovered independent researchers to `sources/researchers.yaml`.
4. Update the Dossier Index table above.
5. Validate and publish changes via `scripts/publish-research.sh "<TODAY_SGT>" "<summary>"` (or the Branch + PR auto-merge workflow) to satisfy GitHub default branch protections.
