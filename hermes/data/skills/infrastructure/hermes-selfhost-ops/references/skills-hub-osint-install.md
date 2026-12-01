# Skills Hub: real install transcript — osint-investigation (2026-08)

## Result
Installed `official/research/osint-investigation` → `/opt/data/skills/research/osint-investigation/` (~220K, 29 files), registered in `/opt/data/skills/.hub/lock.json`.

## Files installed (illustrates a skill bundle)
- `SKILL.md` — the methodology payload
- `scripts/` — 16 Python fetch scripts: `fetch_opencorporates.py`, `fetch_courtlistener.py`, `fetch_senate_ld.py`, `fetch_wayback.py`, `fetch_sec_edgar.py`, `fetch_usaspending.py`, `fetch_wikipedia.py`, `fetch_ofac_sdn.py`, `fetch_nyc_acris.py`, `fetch_gdelt.py`, `fetch_icij_offshore.py`, plus helpers `_http.py`, `_normalize.py`, `entity_resolution.py`, `timing_analysis.py`, `build_findings.py`
- `references/sources/*.md` — 10 source guides (opencorporates, courtlistener, sec-edgar, ofac-sdn, gdelt, wayback, icij-offshore, senate-ld, nyc-acris, usaspending, wikipedia)
- `templates/source-template.md`

## Scan output (skills-guard-v1)
- Verdict: **DANGEROUS** — 6 findings in `exfiltration` (3 CRITICAL + 3 HIGH)
- Trigger: `python_environ_get_secret` / `python_os_environ` rules
- Matches (all the same benign pattern):
  ```python
  p.add_argument("--token", default=os.environ.get("OPENCORPORATES_API_TOKEN"))
  p.add_argument("--token", default=os.environ.get("COURTLISTENER_TOKEN"))
  p.add_argument("--token", default=os.environ.get("SENATE_LDA_TOKEN"))
  ```
- Decision: **ALLOWED** — "Allowed (builtin source, dangerous verdict)". Scanner version `skills-guard-v1`, hash `sha256:591887adeda7c3ae94a600bd1bba1f1de673a7c5f3633d0e6429ab8402d9a6a9`.

## Commands used
```bash
hermes skills browse                                    # list registry (90k+ skills, 4.5k pages, official + community)
hermes skills search osint                              # find by keyword
hermes skills inspect "<app>/<org>/<name>"              # preview SKILL.md + trust level BEFORE install
hermes skills install "official/research/osint-investigation" --category research --yes
```

## Key takeaway
Trusted/official skills can legitimately carry a DANGEROUS scan verdict from env-token-read patterns; the scan ALLOWS official/builtin sources anyway. Treat installed `scripts/*.py` as read-before-run. The skill's value is methodology + source references; the pick of `osint-investigation` = passive OSINT, zero-install (Python stdlib), good fit for public-records / counterparty diligence work.

## Inspection comparison (this session)
- `osint-investigation` (official): passive OSINT "follow the money" via public records; zero-dep; recommended pick.
- `recon-and-methodology` (community, skills.sh/yaklang): active bug-bounty recon playbook (subdomain enum, fingerprints, endpooints). Useful, but overlaps existing MCP-scanner tools (subfinder/nmap/httpx) — more a "how to apply" than new tooling. Inspect community before install.