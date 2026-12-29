# Argument Contracts, Async Readback & Pitfalls (`scanner v1.30.0`)

Load before calling unfamiliar wrappers or diagnosing non-target errors.

## 1. Argument Shape Matrix (Live `tools/list` = 76 Tools; 70 в `tools/registry.py`)

| Category | Tools | Invocation Contract |
|---|---|---|
| **Zero-argument (`0` params)** | `scanner_health`, `gateway_status`, `gateway_profiles`, `gateway_check` | Call with empty `{}` / no arguments. `scanner_health()` checks internal API health (`GET /health`) and does not report execution lock status. |
| **Named-only (no `args` fallback)** | `nmap`, `nmap_status`, `job_status`, `jarm`, `speedtest`, `browser_fetch`, `web_search`, `otx`, `bulk_dns`, `bulk_ip`, `asset_manage`, `asset_snapshot`, `asset_diff`, `get_runbook`, `gateway_switch`, `gateway_rotate` | Pass explicit named keys from `inputSchema` (e.g., `nmap(profile="services", target="...", ports="80,443")`). `gateway_switch(profile="<no-WARP profile resolved via gateway_profiles()>", confirm_token="CNF-XXXXXXXX")` takes only `profile` + optional `confirm_token` (`server.py:342-357`); `gateway_rotate(confirm_token=None)` takes only the optional token (`:361-372`) — neither accepts `args`. |
| **Named + `args` fallback** | `network`, `dns`, `dnsx`, `doh_dns`, `whois`, `rdap`, `curl`, `httpx`, `html_artifacts`, `favicon_hash`, `katana`, `crtsh`, `rapiddns`, `bgpview`, `robtex_ip`, `hackertarget_reverse`, `shodan_ip`, `shodan_cve`, `shodan_ctl`, `cve_enrich`, `abuseipdb_check`, `abuse_ch`, `virustotal`, `urlscan`, `censys_view`, `censys_search`, `theharvester`, `email_harvest`, `email_breach_check`, `service_fingerprint`, `wafw00f`, `exiftool`, `gitleaks`, `enrich_ip`, `enrich_domain`, `enrich_cve`, `testssl`, `ffuf`, `wayback_osint` (Batch 13A: `domain`, `limit`, `fetch_snapshots`, `match_prefix`), `exploit_search` (Batch 13A: `query`, `cve`, `platform`, `exploit_type`, `limit`), `pcap_triage` (Batch 13A: `capture_path`), `enrich_ip` / `enrich_domain` (Batch 15: `save_snapshot: bool = False` — `enrich_ip(ip, save_snapshot=False)`, `enrich_domain(domain, save_snapshot=False)`; CLI-флаг `--save-snapshot`) | Prefer named keys (`target=`, `url=`, `domain=`, `ip=`, `cve_id=`, `email=`). Legacy `args=[...]` works as fallback. `gateway_switch` and `gateway_rotate` are NOT in this group — their signatures have no `args` parameter. |
| **`usql` — hybrid dispatch** | `usql` | Named path activates **only** when `driver` **and** `host` **and** `port` **and** `user` are all provided (`server.py:955`); `password`, `database`, and `query` are optional. Otherwise falls back to `args`, where `args[0]` is split on whitespace (`server.py:934-967`) — never pass a query containing spaces inside `args[0]`. |
| **Positional `args=[...]` only** | `naabu`, `naabu_status`, `subfinder`, `subfinder_status`, `nuclei_audit`, `nuclei_status`, `gobuster`, `gobuster_status`, `testssl_status`, `ffuf_status`, `api_limits` | Pass `args=[...]` list. Example: `naabu(args=["example.com", "web"])`, `naabu_status(args=["<uuid>"])`. |

## 2. Async Job Polling Rules (`7` Background Scanners)

1. **Launch:** `naabu`, `nmap`, `subfinder`, `nuclei_audit`, `testssl`, `ffuf`, `gobuster` return a 36-char `job_id`.
2. **Poll dedicated `*_status`:**
   - `nmap_status(job_id="<uuid>")` — top-level `job_id`.
   - `naabu_status(args=["<uuid>"])`, `subfinder_status(args=["<uuid>"])`, `nuclei_status(args=["<uuid>"])`, `testssl_status(args=["<uuid>"])`, `ffuf_status(args=["<uuid>"])`, `gobuster_status(args=["<uuid>"])` — `job_id` inside `args`.
   - `job_status(job_id="<uuid>")` works as a raw JSON fallback for `/opt/data/scanner/jobs/<uuid>.json`, but dedicated `*_status` pollers parse findings and recover partial results on worker exit.
3. **Grace Window:** While `worker_pid` is initializing, `*_status` returns `"running"` (or `"queued"` in `gobuster_status`) up to the tool's `max_timeout` budget before marking `"error"`.

## 3. Scanner Profile Namespaces (Distinct — Never Swap)

### `naabu` Profiles (`args=[host, profile_or_ports]`)
- `quick` (default perimeter TCP + probed UDP), `standard` (Nmap Top-1000 TCP), `extended`, `web`, `databases`, `infra_k8s`, `network_mgmt`, `full` (`1-65535`).
- Custom ports/ranges: `"80,443,8000-8010,u:53,u:161"`.
- **Deprecated:** `top-100` / `top-1000` fail validation (`Invalid port specification format`) — use `standard` or `full`.
- **WARP Trap:** Running `naabu` over Cloudflare WARP produces dozens of phantom `open_ports` (`>50` triggers an automatic `warning` in `naabu_status`). Always switch to the no-WARP profile first.

### `nmap` Profiles (`nmap(profile=..., target=..., ports=..., mode=..., confirm_token=...)`)
- **Non-gated:** `quick` (no ports), `services`, `default`, `safe`, `http`, `mail`, `ftp` (require comma-separated `ports`, max 100 ports without gate).
- **Gated (`CNF-...` token required):** `os` (no ports), `full-ports` (no ports), `aggressive`, `vuln`, `vulners`, `ids-audit` (requires `ports` + `mode` in `connect|syn|fin|null|xmas|all`).
- **Constraints:** All profiles include `-Pn`. Port ranges (`80-90`) are rejected by `nmap` — use comma-separated lists or discover ranges with `naabu` first.
- **Confirmation Flow:** Ask operator consent **before** calling a gated profile → first call returns `confirmation_required` with `CNF-XXXXXXXX` → immediately re-call with `confirm_token="CNF-XXXXXXXX"` (tokens are single-use and short-lived).

## 4. Key Tool Pitfalls & Diagnostics

- **Single execution slot (`locks/execution.lock`):** Active tools (`nmap`, `httpx`, `curl`, `dns`, `naabu`, `gobuster`, `ffuf`, `nuclei_audit`, `testssl`, `subfinder`, etc.) acquire a single global non-blocking lock (`MAX_CONCURRENT_PROCESSES = 1`, `wrappers/limits.py:21-24`). Firing a second active call while a scan holds the slot fails immediately with `Another scanner process is already running` (no retry loop or fixed 50–60s server cooldown; stale locks with dead PIDs or expired `ttl = effective_timeout + 15.0` are broken automatically by `_check_and_break_stale_lock`, `:53-89`). **25 записей обходят слот исполнения** (`wrappers/executor.py: NO_SLOT_TOOLS`, Batch 13B сверка): `nmap_status`, `naabu_status`, `subfinder_status`, `nuclei_status`, `testssl_status`, `ffuf_status`, `gobuster_status`, `asset_manage`, `asset_snapshot`, `asset_diff`, `get_runbook`, `enrich_ip`, `enrich_domain`, `enrich_cve`, `cve_enrich`, `bulk_ip`, `bulk_dns`, `api_limits`, `speedtest`, `web_search`, `exploit_search` (Batch 13A) и внутренний модуль `vpn_ctl` (итого 25 записей = 24 MCP-инструмента + `vpn_ctl`). They are callable while a long **background** job holds the lock; against a **foreground** call the queue is shared and they wait. `gateway_*` в `NO_SLOT_TOOLS` напрямую не входит, но диспетчеризуется в `vpn_ctl` (`server.py: execute_tool("vpn_ctl", [...])`), поэтому фактически слот не занимает (live check: `vpn_ctl status` during a foreground `whois` returned in 0.03 s).
- **`dns` vs `doh_dns`:** `dns(target, record_type)` accepts one type per call (`A|AAAA|MX|TXT|NS|CNAME|SOA|PTR`) and filters private IPs **only for `A`/`AAAA` answers** (`tools/dns.py:88-98`); every other record type — including `CNAME`, `MX`, and `PTR` hostnames — is returned verbatim (`:99-100`). `doh_dns(domain, record_type)` supports `A|AAAA|MX|TXT|NS|SOA|CNAME` over Cloudflare DoH without private-IP filtering — always trust raw `records` over derived `notes`, and re-verify internal IPs via `dns` (`A`/`AAAA`) or `dnsx`.
- **`httpx` & `curl`:** `httpx` accepts **one** target per call (comma-separated hosts are rejected) and supports `headers=["Host: ..."]` and `ports="80,443,8443"`. `curl` supports `head_only=True` (`-I`) and up to 10 headers via `headers=[...]` / `-H` (max 1024 bytes each; `proxy-*` headers are disallowed).
- **`bulk_ip(ips=[...])`:** Max 50 IPs; does **not** accept `with_vt` and always sets `"vt_checked": false` (to avoid holding the single-threaded lock for 12+ minutes on VT's 15s rate limit). Re-verify suspicious IPs individually with `virustotal(target=...)`.
- **`usql`:** Supports `mysql`, `mariadb`, `postgres`, `postgresql`, `mssql`, `sqlserver`, `clickhouse`, `oracle`. Passwords are masked in errors; requires the no-WARP profile if Cloudflare WARP blocks direct DB ports.
- **`email_harvest`:** takes `url`; crawls over the scheme you give it. If the host serves no TLS (`443` closed), `https://` fails with `_ssl.c:983: handshake operation timed out` (WARP) or `Connection refused` (no-WARP) — that is target state, not a tool fault: retry with `http://<host>` and record 0 hits as a real result, not `NOT TESTABLE`.
- **`email_breach_check`:** treat `breaches` as evidence only for a real address from the target. Reserved/placeholder mailboxes return large generic lists (e.g. `nobody@example.com` → 65 "breaches"), so a non-empty list alone must never be reported as `CONFIRMED` exposure.
- **`exiftool` & `gitleaks`:** Execute inside the `scanner` container with strict realpath allowlists (`wrappers/validation.py:411-436`): `exiftool` allows `/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools` (`tools/exiftool.py:14`); `gitleaks` allows `/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner` (`tools/gitleaks.py:15`). Symlinks are rejected (`Symbolic links are not allowed`), and `/tmp` or `/opt/data/audit/...` are **NOT** allowed (`Path escapes allowed directories`).
- **Error-Class Decoding:**
  - `Usage:` / `Invalid ...` / `Field required` → argument contract mismatch (check `inputSchema`, do not blame target).
  - `Non-public IP` / `SSRF` / `Path escapes allowed directories` → wrapper security gate working as intended.
  - `Network is unreachable` / `Errno 101` → outbound VPN tunnel down (`references/egress-and-vpn-ops.md`).
  - `3×` identical upstream timeout/error on one target → record **`NOT TESTABLE`** and move on.
- **`asset_manage` & `asset_snapshot` Type Drift:** When performing multiple `asset_snapshot` operations for the same target asset, explicitly specify `asset_type` in *each* `asset_snapshot` call. Failure to do so can let the type from the *last* snapshot win in the EASM row, causing inventory inconsistency. Always include `asset_type='domain'`, `asset_type='dns_record'`, etc. in every `asset_snapshot` call.
- **Batch 14 / PR-3 + Batch 18 / PR-7 — `asset_manage(action="maintain")`:** принудительный запуск обслуживания `assets.db` И `fact_graph.db` (`force=True`, минуя 24-часовой троттлинг авто-обслуживания, которое `record_snapshot`/`upsert_graph` вызывают best-effort сами). Опции (плоские MCP-параметры `keep_snapshots`/`ack_retention_days`/`keep_runs`/`observation_retention_days`/`include_graph` либо ключи в `options` — dict/JSON-строка; плоский аргумент приоритетнее; неизвестный ключ → `ValidationError`): `keep_snapshots` (int, default **30**) — ротация последних N снапшотов на пару `(asset_id, source_tool)`; `ack_retention_days` (int, default **90**) — удаление только `acknowledged=1`-событий старше retention (неподтверждённые не удаляются никогда); `keep_runs` (int, default **100**) — сколько последних `scan_runs` в `fact_graph.db` сохранять; `observation_retention_days` (int, default **90**) — наблюдения, привязанные к прогнам старше N дней, и осиротевшие после них рёбра/узлы графа удаляются (свежие и ручные `graph_upsert`-факты не затираются); `include_graph` (bool, default **True**) — `False` пропускает обслуживание графа (в ответе `graph.status="skipped"`). Оптимизация: `PRAGMA optimize` + `incremental_vacuum` (при `auto_vacuum=INCREMENTAL`) либо `wal_checkpoint(TRUNCATE)`. Ответ: `snapshots_deleted`, `events_deleted`, `cache_entries_deleted` (Batch 18: purge просроченного `api_cache`), `optimized`, `skipped` + вложенный блок `graph` (`runs_deleted`, `observations_deleted`, `edges_deleted`, `nodes_deleted`, `optimized` или `status`/`error` при недоступной БД графа).
- **Batch 15 / PR-4 — `asset_manage(action="export", target=...)`:** сводный отчёт по активу (карточка + последний снапшот на каждый `source_tool` + журнал `events`) для аудита/разбора инцидента. `target` обязателен (точный target или numeric `asset_id`). Опции (плоские MCP-параметры `format`/`events_limit`/`include_acknowledged` либо ключи в `options` — dict/JSON-строка; плоский аргумент приоритетнее; неизвестный ключ → `ValidationError`; точные дефолты из `tools/asset_manage.py`): `format` ∈ `markdown|json` (default `markdown`; Markdown-версия проходит redaction секретов), `events_limit` (int, default **50**, клампится в **1..200**), `include_acknowledged` (bool, default **True**). Неверный `format` → `ValidationError`; `events_limit` не-integer → `ValidationError`.
- **Batch 15 / PR-2 — `enrich_domain(domain, save_snapshot=False)` / `enrich_ip(ip, save_snapshot=False)`:** при `save_snapshot=True` (CLI — `--save-snapshot`) агрегатор best-effort пишет нормализованный снапшот в `assets.db` (`source_tool='enrich_domain'|'enrich_ip'`, `preserve_existing=True`). Ответы со `status="error"` не записываются (`snapshot_skipped_reason`); сбой SQLite не роняет обогащение (`snapshot_saved=False` + `snapshot_error`). Поля ответа: `snapshot_saved`, `snapshot`, `snapshot_error`, `snapshot_skipped_reason`.
- **Batch 13A contracts:**
  - **`wayback_osint(domain, limit=50, fetch_snapshots=0, match_prefix=True)`:** VPN обязателен — SSRF-гейт `check_target` до первого запроса. Цепочка CDX: `https`+`collapse=urlkey` (12s) → пауза 4s → `http` без `collapse` (22s) → пауза 5s → повтор; журнал `cdx_attempts`, флаг `cdx_fallback_no_collapse`. `503`/`429`/таймаут апстрима → честный `status: "error"` — **`NOT TESTABLE`**, а не «архив пуст».
  - **`exploit_search(query, cve=None, platform=None, exploit_type=None, limit=20)`:** офлайн-CSV Exploit-DB, `limit` 1..50, NO_SLOT, без сети; результат — `POTENTIAL`/`HISTORICAL`-приоритизация, не доказательство эксплуатируемости.
  - **`pcap_triage(capture_path=...)`:** только `/opt/data/uploads` (общий volume `osint-uploads`), без симлинков, `.pcap`/`.pcapng`/`.cap`, ≤50 МБ; ошибки каждой `tshark`-стадии несут поле `stage`; секреты маскируются `wrappers/redaction.py`; сбой стадии → `status: error` (`NOT TESTABLE`).

## Scanner tool invocation contract

1. **`gateway_switch` / `gateway_rotate` require `token`** — the first call returns `confirmation_required` with `CNF-XXXXXXXX`; retry immediately with `confirm_token="CNF-XXXXXXXX"` (single-use).
2. **`nmap` gated profiles** (`full-ports`, `os`, `aggressive`, `vuln`, `vulners`, `ids-audit`) require the same confirmation token flow.
3. **`naabu` profile names are not `nmap` profile names** — `naabu` takes `quick|standard|extended|web|databases|infra_k8s|network_mgmt|full` as `args[1]`; `nmap` takes its own set via the `profile=` parameter.
4. **`httpx` accepts a single target** — loop over hosts yourself; the execution lock serializes them anyway.
5. **`*_status` tools take the `job_id`** returned by the launching tool; never re-launch the scan to "check progress".
6. **`get_runbook(name=...)`** список ранбуков строится динамически из реестра `configs/runbooks/*.yaml`: `domain-baseline`, `delta-watch` (v1.2: `degraded_policy`, `l3_window`, `negative_answer_rule`), `ip-triage`, `quick-triage`, `perimeter`, `deep-dfir`; без `name` — список всех контрактов реестра.

## Проверка целостности контура (health-check)

Быстрая проверка, что весь стек (`vpn-gateway`, `scanner`, `searxng`, `browser`) поднят,
сети корректны и MCP-контур отвечает. Все команды — с хоста ВМ.

### 1. Контейнеры

```bash
docker ps --format '{{.Names}}\t{{.Status}}' | grep -E 'vpn-gateway|scanner|searxng|browser'
```

Ожидаются 4 контейнера в состоянии `Up`. `searxng` и `browser` не имеют healthcheck —
проверяется только `Up`.

### 2. Сети Docker

```bash
docker network inspect vpn-gate_vpn-internal --format '{{.Name}} internal={{.Internal}}' \
  && docker network inspect hermes-scanner --format '{{.Name}} internal={{.Internal}}'
```

Ожидание: `vpn-gate_vpn-internal internal=true`, `hermes-scanner internal=true`
(внутренние сети без исходящего трафика — инвариант X-01 в `AGENTS.md`).

### 3. VPN-маршрут внутри `scanner`

```bash
docker exec scanner cat /proc/net/route | awk '$2=="00000000"{print $1,$8}'
```

Ожидание: маршрут по умолчанию указывает на интерфейс туннеля (`wg0` либо `tun0` —
точное имя зависит от конфигурации AmneziaWG в контейнере `vpn-gateway`).

### 4. MCP-эндпоинт

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18081/mcp
```

Ожидание: `406` (MCP streamable-http отвечает `406 Not Acceptable` на GET без
`Accept: text/event-stream`) — эндпоинт жив. Порт `18080` (REST API) на хосте
намеренно не публикуется (debug-only, закомментировано в `scanner/docker-compose.yml`).

### 5. Быстрая проверка инструментов через MCP

После подключения к MCP (`http://127.0.0.1:18081/mcp`):

- `gateway_check()` → `{ok: true, iface: <туннельный интерфейс>, via: "route"}`
- `api_limits()` → список сервисов с остатками квот
- `dns_lookup("example.com")` → непустые A-записи

### 6. Если что-то не так

| Симптом | Действие |
|---|---|
| `scanner` в состоянии unhealthy | `docker logs scanner --tail 50` — проверить, что `/proc/net/route` содержит маршрут через туннель (`EXPECTED_VPN_GATEWAY`) |
| Нет маршрута по умолчанию в `scanner` | Проверить `vpn-gateway`: `docker exec vpn-gateway wg show`; затем `docker restart scanner` |
| MCP недоступен (`curl` ≠ 406) | `docker logs scanner --tail 30` — MCP-процесс мог упасть; `docker restart scanner` |
| Сеть не `internal` | Пересоздать сети: `bash bootstrap-networks.sh --recreate` (идемпотентно, на хосте ВМ) |
| Профиль шлюза не переключается | `docker exec vpn-gateway vpnctl status`; `gateway_rotate()` через MCP (или `gateway_switch()` с авто-rollback) |
