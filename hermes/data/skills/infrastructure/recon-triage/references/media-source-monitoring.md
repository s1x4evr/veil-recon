# media-source-monitoring

Compact reference for the **external media / information-source coverage research** class (see `recon-triage` Scenario G). One entry per source.

## Entry shape (one line per outlet, machine-parseable)

```text
outlet | canonical rss / endpoint | lang | status | verified_by | last_checked | notes
```

- `status`: `live` (XML fetched), `fragile` (HTTP 403/404/HTML to non-browser clients; slower / less reliable), `dead` (resolved NXDOMAIN or permanent 410), `redirect` (only works via explicit redirect; record the target URL).
- `verified_by`: which probe returned the live XML — e.g. `browser_fetch(xml) + curl(xml)`.
- `last_checked`: date (YYYY-MM-DD, UTC).

## Probe-selection decision table

| Symptom when probing a candidate | Action |
|---|---|
| Both `browser_fetch` and `curl` return well-formed XML | `live`; record both probe outputs |
| `browser_fetch` returns XML, `curl` returns HTML/Redirect | Subsystem discrepancy — record both; RSS readers usually handle the canonical URL fine; mark status `live` but note the discrepancy |
| SPA / JS-rendered front page hides `<link rel="alternate" ...rss+xml">` or feed links until DOM hydration | Call `browser_fetch(url="https://<outlet>", wait_selector="link[type*='rss'], a[href*='rss'], main")` so Chromium waits for rendered DOM before extracting canonical feed URLs |
| Both return a challenge page (Antibot, Cloudflare, captcha) | No clean fetch path; mark `fragile` / `challenge`; do not claim `dead` |
| `curl`/`browser_fetch` return 404/HTML on guessed paths but HTML of the front page contains `<link rel="alternate" ...rss+xml">` | The real path is in the page's markup — use the extracted link, verify it with two probes |
| Section URL returns HTML while archive/region-neutral returns XML | Keep the stable general feed in the catalog; mark the section `fragile` |
| URL resolves `NXDOMAIN` | `dead`; record only if you believe the source is retired — verify twice before final |

## Notes on tool egress

- `browser_exec` (browser MCP) and `browser_fetch` (scanner) can egress through **different** exit points (observed: direct VPS IP vs Cloudflare WARP anycast). Record which subsystem a probe used when a discrepancy matters.
- When two subsystems disagree, do not average into a single unverifiable claim; state the discrepancy as a finding.

## Grooming rules

- One canonical URL per outlet; aliases (section/region variants) go in `notes`, not as separate catalog rows.
- Remove stale entries on re-check; `last_checked` must update or the entry is stale.
- No PII in catalog; no duplicate rows for the same outlet.
