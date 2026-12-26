---
id: astrolabe-2025-001
title: "Scattered Spider AiTM: Multi-Layer Validin Pivoting From One Phish Domain"
date: 2025-03-28
authors: ["Kenneth Kinion"]
source_type: boutique-or-author-driven
source_url: "https://www.validin.com/blog/pulling_threads_on_phishing_campaign/"
dossier_url: "https://github.com/sceptr3/astrolabe/blob/main/dossiers/2025-scattered-spider-validin.md"
platforms: ["validin"]
threat_domains: ["aitm", "phishing", "saas-compromise"]
tactics: ["Credential Access", "Defense Evasion", "Collection"]
query_files:
  - "queries/validin/scattered-spider-and-pdns-pivots.md"
---

# Scattered Spider AiTM: Multi-Layer Validin Pivoting

- **Source:** [Pulling the Threads on the Phish of Troy Hunt](https://www.validin.com/blog/pulling_threads_on_phishing_campaign/) — **Kenneth Kinion** (Validin, Mar 28, 2025; companion APT guide: [Hunting Laundry Bear](https://www.validin.com/blog/laundry_bear_infrastructure_analysis/), Jul 25, 2025)
- **Why it matters:** A textbook Validin workflow chaining passive DNS, HTTP host-response fingerprints, and bogus WHOIS registration artifacts to expand one disclosed domain (`mailchimp-sso[.]com`) into 200+ Scattered Spider / `0ktapus` phishing domains.

## Pivot Artifacts & Validin Recipes

```text
# Seed domain
mailchimp-sso[.]com  (origin IP exposure: 159.100.6[.]244 on AS44066 / DE-FIRSTCOLO)

# Host-Response pivots (Validin Host Connections — low-prevalence markers)
favicon_md5: 2df5eb19ccad19134585f8d52e98ee40
favicon_md5: b636601725429ecab7622d147f928229
favicon_md5: da369a25b7d91b6533c4576aa529fe9e
html_title:  "Cloudflare Captcha"

# WHOIS Registration pivot (Validin Enterprise)
registrant_state: "123123" + registrar: "NICENIC INTERNATIONAL GROUP" + registered >= 2025-01
```

See full step-by-step recipe in `queries/validin/scattered-spider-and-pdns-pivots.md`.

## Query Resources

| Platform | Format | Description | GitHub Resource |
|---|---|---|---|
| Validin | Pivot Recipe (Markdown) | Recipe 1: Scattered Spider AiTM multi-layer pDNS, host-response, and WHOIS cluster expansion | [queries/validin/scattered-spider-and-pdns-pivots.md](https://github.com/sceptr3/astrolabe/blob/main/queries/validin/scattered-spider-and-pdns-pivots.md) |

## Pivot Chain

```mermaid
flowchart LR
    A["Seed: mailchimp-sso[.]com"] --> B["pDNS -> Brief Origin IP 159.100.6[.]244"]
    B --> C["Host Response: Favicon MD5 & 'Cloudflare Captcha' Title"]
    C --> D["37+ New SSO / Crypto Domains & Dedicated IPs"]
    D --> E["WHOIS State '123123' + NICENIC -> 200+ Cluster Domains"]
```

1. **Seed:** Enrich `mailchimp-sso[.]com` in Validin—flagging 2022 `0ktapus` history, 3 nameserver swaps in 24 hours, self-named SOA, and brief non-Cloudflare hosting on `159.100.6[.]244` before parking on `127.0.0[.]127`.
2. **Pivot:** Pivot on low-prevalence host features (favicon MD5 `2df5eb19ccad19134585f8d52e98ee40` and `"Cloudflare Captcha"` title served off-Cloudflare) to surface SendGrid, Mailgun, HubSpot, and crypto phishing domains plus dedicated origin IPs (`176.65.141[.]197`, `159.100.20[.]154`, `31.172.83[.]147`).
3. **Validation:** Pivot on bogus Registrant State `"123123"` filtered by `NICENIC` and `2025-01+` registration dates (`server12-mchimp[.]com`, `mail-chimpservices[.]com`, `server9-hubspot[.]com`), while verifying secondary-registrar outliers (Tucows, NameSilo) via matching HTTP response fingerprints.

## Malware / Kit Analysis Summary

- **Fake Turnstile + AiTM Proxy:** Serves a counterfeit Cloudflare Turnstile gate from dedicated non-Cloudflare VPS infrastructure ahead of a reverse-proxy SSO login page.
- **Automated Post-Phish Abuse:** Captures both password and OTP, then automatically mints a new Mailchimp API key and exports the victim's mailing list in under 60 seconds.

## Capability Abstraction Breakdown

- **Primary Tactics:** Credential Access (Adversary-in-the-Middle MFA Relay), Defense Evasion (Fake CAPTCHA Gate & Rapid DNS Rotation), Collection (Automated SaaS API Key Creation & Export).
- **Core Capabilities:** Real-time session/OTP interception, automated SaaS account monetization, and multi-registrar lookalike domain cycling.
