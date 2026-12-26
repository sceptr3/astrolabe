# Validin Infrastructure Pivoting Recipes

Curated, repeatable multi-hop **Validin** workflows extracted from author-driven investigations.

---

## Recipe 1: Scattered Spider AiTM Cluster Expansion (Kenneth Kinion, Mar 2025)

**Reference:** [Pulling the Threads on the Phish of Troy Hunt](https://www.validin.com/blog/pulling_threads_on_phishing_campaign/)

1. **Seed Domain History:** Search `mailchimp-sso[.]com` -> inspect DNS history for prior reactivations, rapid nameserver swaps, self-named SOA records, and brief non-Cloudflare origin IP exposure (`159.100.6[.]244`, AS44066).
2. **Host-Response Pivots (Low-Prevalence Features):**
   - Pivot on primary favicon MD5: `2df5eb19ccad19134585f8d52e98ee40`
   - Pivot on secondary favicon MD5s: `b636601725429ecab7622d147f928229`, `da369a25b7d91b6533c4576aa529fe9e`
   - Pivot on HTML title tag `"Cloudflare Captcha"` served off-Cloudflare -> filter to recent observation window -> extract dedicated origin IPs and SSO/crypto domains.
3. **WHOIS Registration Pivot (Enterprise):**
   - Pivot on bogus Registrant State `"123123"`
   - Filter by Registrar = `NICENIC INTERNATIONAL GROUP` and Registered Date `>= 2025-01`
   - Cross-check outlier registrars (Tucows, NameSilo) against matching host responses.

---

## Recipe 2: Crimeware DDNS & `/24` CIDR Expansion (Embee Research, Evergreen)

**Reference:** [Introduction to Malware Infrastructure Analysis with Passive DNS](https://www.embeeresearch.io/infrastructure-analysis-with-dns-pivoting/)

1. **Seed & IP History:** Take a ThreatFox-reported crimeware domain (e.g., LokiBot `sempersim[.]su` or XWorm `marxrwo9090.duckdns[.]org`) -> review Validin IP resolution timeline.
2. **Co-Hosted & Lookalike Expansion:**
   - Pivot from the resolved IP (`104.237.252[.]28`) to co-hosted recent domains -> run Validin **Lookalike Domains** on brand-impersonating hits (`lcloud.com[.]de`).
   - For DDNS-heavy clusters (`194.147.140[.]138`), expand to the enclosing `/24` CIDR (`194.147.140.0/24`) and filter results to dynamic DNS roots (`duckdns.org`, `ddns.net`).
3. **Validation:** Check newly surfaced recent DDNS hostnames against VirusTotal communicating files to confirm active RAT/stealer C2 usage (e.g., Remcos `elastolut.duckdns[.]org`).
