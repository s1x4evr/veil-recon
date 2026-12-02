# IntelX public data-dump relations (saverudata)

Class rules for public data dumps (worked example: `data.intelx.io/saverudata/` + `saverudata.info`).

## What `data.intelx.io/saverudata/` actually is

- `data.intelx.io` is the official **data-subdomain** of IntelX (main domain `intelx.io`, Dynadot registrar, registered 2018-01-08, NS Constellix; VT clean; multi-tenant GTM on the UI).
- `<path>/saverudata/` is a **publicizer for the SaveRU Data breach dataset** — a large leak of Russian loan borrowers' personal data, distributed by IntelX as static files.
- Data files live on **`saverudata.info`** (external IntelX host): `map/geohash.csv`, `db2/dbgeo/`, `db2/dbln/`, `db2/dbpkb/`, `db2/dbe/`.
- The UI is a **client-side SPA**: `papaparse.min.js` parses CSV in the browser. There is **no server-side search API** on `data.intelx.io` (no `fetch()` calls, no `?q=`/`?email=` query search), so "searching the dump" = client-side filtering of files you downloaded.

## Interaction rules (do / do not)

- ✅ **OK:** enumerate the file tree (`saverudata.info/...`), verify TLS/cert, headers/HSTS, note the download mechanism.
- ✅ **OK (self-check):** query ONLY your own addresses (e.g. `ops@example.org`) against downloaded files or the public catalog, to see whether your organisation's addresses appear in a public leak.
- ✅ **OK (infrastructure pivoting via Censys):** when IntelX API search is unavailable, pivot on exposed dump-mirror TLS certificates, hostnames, or favicon hashes via `api_limits(args=[])` → `censys_search(query="services.tls.certificates.leaf.subject.common_name:saverudata.info")` (1 credit; cached responses with `"cached": true` are `HISTORICAL`).
- ✅ **OK (with key):** IntelX API search (`/intel/search?term=email@domain`) — requires a paid **IntelX subscription key**, which this deployment has no access to. Without a key, API querying is unavailable.
- ❌ **Forbidden:** mass-downloading a dump and re-distributing or extracting third-party personal records (borrower PII; 152-ФЗ exposure risk); targeted extraction of individuals' records for verification.

## Verdict framing

- A public data dump is an **incident artifact**, not an audit target. Presence in the dump is not a full finding: cite the source release that published it.
- Where lists are paywalled, keep results **`PARTIAL` / paywall-blocked**, never claim a full list.
- Recall the aggregator artefact rule (`recon-triage/SKILL.md` §2.4): `breached: true` with an empty `breaches` list is an aggregator artefact — it does not, by itself, claim a password compromise.
