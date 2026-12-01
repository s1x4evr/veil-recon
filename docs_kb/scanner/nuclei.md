# nuclei v3.11.1 — флаги (снято с `nuclei -h` в образе scanner)

Бинарник: `/opt/tools/bin/nuclei`. `nuclei -version` → `Nuclei Engine Version: v3.11.1`.

## Шаблоны в образе (состояние после Batch 3A — было критично)

**Снимок 2026-11-30 (до фикса):** `/root/nuclei-templates` и `/opt/tools/data/nuclei-templates`
отсутствовали, `/root/.config/nuclei` отсутствовал — скан не находил шаблонов и при первом запуске
пытался скачать их из GitHub.

**Актуально (образ от 2026-12-01, проверено в контейнере):**

| Пункт | Факт |
| --- | --- |
| Каталог шаблонов | `/opt/tools/nuclei-templates` — **13510** `.yaml` (дерево `http/`, `cves/`, `cnvd/`, `credential-stuffing/`, …) |
| Пин версии | `ARG NUCLEI_TEMPLATES_VERSION=v10.4.7` в `scanner/Dockerfile` |
| Путь в обёртке | `NUCLEI_TEMPLATES_DIR = "/opt/tools/nuclei-templates"` (`scanner/tools/nuclei_audit.py`) |
| Обновление из сети | обёртка всегда передаёт `-duc` — шаблоны из интернета не подтягиваются |
| `-project-path` | обёртка задаёт явно (дефолт nuclei — `/tmp`, запрещён политиками allowlist) |

## TARGET

`-target` (в примерах: `-target example.com`) · `-list hosts.txt` · `-sa, -scan-all-ips` · `-iv, -ip-version string[]` (default 4) · `-resume <file>` · `-no-stdin`

## TEMPLATES

| Флаг | Значение |
| --- | --- |
| `-t` | директории/файлы шаблонов (`-t http/cves/ -t ssl`) |
| `-tl` | список шаблонов под текущие фильтры |
| `-tgl` | список тегов |
| `-td, -template-display` | показать содержимое шаблона |
| `-validate` | валидация шаблонов |
| `-nss, -no-strict-syntax` | отключить строгий синтаксис |
| `-sign` / `-dut, -disable-unsigned-templates` | подпись (env `NUCLEI_SIGNATURE_PRIVATE_KEY`) / запрет неподписанных |
| `-code` | code-протокольные шаблоны |
| `-esc` / `-egm` / `-file` | self-contained / global matchers / file-шаблоны |
| `-ai, -prompt string` | сгенерировать шаблон AI-промптом |

## FILTERING

`-a, -author` · `-tags` · `-etags` · `-itags` · `-id, -template-id` (wildcard разрешён) · `-eid` · `-it` · `-et` · `-em` ·
`-s, -severity` (`info,low,medium,high,critical,unknown`) · `-es` · `-pt, -type` (`dns,file,http,headless,tcp,workflow,ssl,websocket,whois,code,javascript`) · `-ept` · `-tc, -template-condition`

## OUTPUT

`-o` · `-j, -jsonl` · `-silent` · `-nc` · `-nm, -no-meta` · `-sresp` / `-srd <dir>` · `-or, -omit-raw` · `-irr` (**DEPRECATED** → `-or`) · `-ot, -omit-template` · `-rdb, -report-db` · `-ms, -matcher-status` · `-me, -markdown-export <dir>` · `-se, -sarif-export <file>` · `-je, -json-export <file>` · `-jle, -jsonl-export <file>` · `-pe, -pdf-export <file>` · `-rd, -redact string[]`

## CONFIGURATIONS

`-config` · `-fr` / `-fhr` / `-mr` (default **10**) · `-rc` · `-H, -header string[]` · `-V, -var k=v` · `-r, -resolvers` · `-sr, -system-resolvers` · `-passive` · `-fh2, -force-http2` · `-ev, -env-vars` · `-cc`/`-ck`/`-ca` (mTLS) · `-sml` · `-ztls` (**Deprecated**) · `-sni` · `-i, -interface` · `-at, -attack-type` (`batteringram,pitchfork,clusterbomb`) · `-sip, -source-ip` · `-rsr` / `-rss` (default **1048576**) · `-reset` · `-hae, -http-api-endpoint`

## INTERACTSH

`-iserver` (default `oast.pro,oast.live,oast.site,oast.online,oast.fun,oast.me`) · `-itoken` · `-interactions-cache-size` (5000) · `-interactions-eviction` (60) · `-interactions-poll-duration` (5) · `-interactions-cooldown-period` (5) · `-ni, -no-interactsh` (отключить OAST и исключить OAST-шаблоны)

## FUZZING / DAST

`-ft` (`replace,prefix,postfix,infix`) · `-fm` (`multiple,single`) · `-fuzz` (**DEPRECATED** → `-dast`) · `-fuzz-param-frequency` (10) · `-fa, -fuzz-aggression` (`low` default, `medium`, `high`) · `-cs, -fuzz-scope` · `-cos, -fuzz-out-scope`

## RATE-LIMIT

`-rl, -rate-limit` (default **150**) · `-rld, -rate-limit-duration` (default 1s) · `-per-host-rate-limit` (глобальный лимит становится безлимитным!) · `-rlm` (**DEPRECATED**) · `-bs, -bulk-size` (25) · `-c, -concurrency` (25) · `-hbs, -headless-bulk-size` (10) · `-headc, -headless-concurrency` (10) · `-jsc, -js-concurrency` (120) · `-pc, -payload-concurrency` (25) · `-prc, -probe-concurrency` (50)

## OPTIMIZATIONS

`-retries` (1) · `-mhe, -max-host-error` (30) · `-nmhe, -no-mhe` · `-project` / `-project-path` (default **`/tmp`** — в контуре `/tmp` запрещён политиками allowlist) · `-spm, -stop-at-first-match` · `-stream` · `-ss, -scan-strategy` (`auto` default, `host-spray`, `template-spray`) · `-irt` (default 3m0s) · `-nh, -no-httpx` · `-preflight-portscan` (выключен по умолчанию)

## HEADLESS

`-headless` (⚠️ root в Linux отключает sandbox) · `-page-timeout` (20) · `-sb` · `-ho, -headless-options` · `-sc, -system-chrome` · `-cdpe, -cdp-endpoint` ← **единственный рабочий путь в этом образе** (браузера локально нет)

## DEBUG / STATISTICS / UPDATE / CLOUD / AUTH

- Debug: `-debug` · `-p, -proxy string[]` · `-pi, -proxy-internal` · `-timeout int` (default **10**) · `-version`
- Stats: `-stats` · `-sj` · `-si` (5) · `-mp, -metrics-port` (9092) · `-hps`
- Update: `-up` · `-ut` · `-ud, -update-template-dir <dir>` · `-duc, -disable-update-check`
- Honeypot: `-hpd` · `-hpt` (default **15**) · `-shp`
- Cloud: `-auth` · `-tid` · `-cup` (**DEPRECATED** → `-pd`) · `-sid` · `-sname` · `-pd, -dashboard` · `-pdu`
- Auth: `-sf, -secret-file string[]` · `-ps, -prefetch-secrets`

## Факты / риски для ревью

- Всегда передавать `-duc`, иначе nuclei проверяет обновления шаблонов в сети.
- `-irr` по умолчанию `true` → в JSON/JSONL уезают req/resp; для экономии и hygiene — `-or`.
- `-rd/--redact` — штатный механизм вырезания ключей из вывода.
- `-project-path` default `/tmp` конфликтует с `validate_path_within` (запрет `/tmp`) — задавать явно.
