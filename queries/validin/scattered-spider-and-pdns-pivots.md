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

---

## Recipe 3: Russian Espionage Multi-Hop Infrastructure Attribution (Kenneth Kinion, Aug 2026)

**Reference:** [Inhospitable: Tracking Russian Cyber Espionage Infrastructure](https://www.validin.com/blog/inhospitable_russian_cyber_espionage_clusters/)

1. **Seed & WHOIS Personas (UNC6293):**
   - Query `foreignrelations[.]us` -> retrieve historical WHOIS registrant `given956[@]2200freefonts[.]com`
   - Pivot on registrant email across Dynadot registrations -> surface `internationalaffairsportal[.]us` and `stateaffairs[.]us`
2. **Host Response & Structural Pivots:**
   - Meta tag query: `::"fb:app_id"::"1202896923085736"` -> detect cloned Council on Foreign Relations pages
   - CSS Class Hash: `6971626bf83b92c4ceef538c8919ca17` -> unmask Cloudflare origin IPs (`151.236.15[.]213`, `185.158.250[.]155`)
3. **OAuth Lure Fingerprinting (UNC5976):**
   - Title + Header Hash conjunction: `My Drive - Google Drive` with header hash `e4c0a20a5e50632867cd` -> filter 26 active infrastructure nodes
   - Favicon MD5 Pivot: `c66f20f2e39eb2f6a0a4cdbe0d955e5f` -> isolate net-new domains (`fileshareapp[.]org`, `sharefolders[.]org`, `formshare[.]cloud`)

---

## Recipe 4: Lookalike Regex & Phishing Kit Response Path Pivots (Elliot Roe & Sreekar Madabushi, June 2026)

**Reference:** [Offside and Online: GHOST STADIUM Phishing Targeting World Cup Fans](https://www.validin.com/blog/ghost_stadium/)

1. **Seed & Lookalike Regex:**
   - Execute lookalike regular expression against new domain registrations:
     `^([a-z0-9-]+[.-])*f[i1l]fa([a-z0-9]+|-[a-z0-9-]+)?\.[a-z]{2,}$`
   - Filter to recently active domains and review resolved hosting infrastructure.
2. **Host Response & Path Pivoting:**
   - In Validin Host History / Response logs, search for cloned path indicators:
     `/en/tournaments/mens/worldcup/canadamexicousa2026` or `/en/tournaments/mens/worldcup/canadamexicousa2026.html`
   - Search for kit title fingerprint: `"FIFA World Cup 2026™ Tickets | Host Cities, Dates, Teams, Tickets"`
3. **Clustering & Script Analysis:**
   - Query response body for kit author artifact: `"2026TOfficial"` or untranslated comments (`<!-- 翻译说明： -->`)
   - Pivot across shared hosting IPs and DNS SOA email contacts to map out operator kit distribution campaigns.

