# katana v1.8.0 — флаги (снято с `katana -h` в образе scanner)

Бинарник: `/opt/tools/bin/katana`. Веб-краулер.

## TARGET

`-u, -list string[]` (URL или список) · `-resume <file>` · `-e, -exclude string[]` (`cdn`, `private-ips`, CIDR, IP, regex)

## SCOPE

| Флаг | Значение |
| --- | --- |
| `-cs, -crawl-scope string[]` | in-scope regex |
| `-cos, -crawl-out-scope string[]` | out-of-scope regex |
| `-fs, -field-scope` | `dn`,`rdn`,`fqdn` или свой regex (default **rdn**) |
| `-ns, -no-scope` | выключить scope по хосту |
| `-do, -display-out-scope` | показывать внешние эндпоинты |

## CRAWL

| Флаг | Значение |
| --- | --- |
| `-d, -depth int` | default **3** |
| `-jc, -js-crawl` | парсить JS-файлы |
| `-jsl, -jsluice` | jsluice-парсинг JS (много памяти) |
| `-ct, -crawl-duration value` | макс. время краула (s/m/h/d) |
| `-kf, -known-files value` | `all`,`robotstxt`,`sitemapxml` (для `all` нужен depth ≥ 3) |
| `-mrs, -max-response-size int` | default **4194304** |
| `-timeout int` | сек, default **10** |
| `-time-stable int` | ожидание стабильности страницы, сек (default **1**) |
| `-aff, -automatic-form-fill` | автозаполнение форм (experimental) |
| `-fx, -form-extraction` | формы/инпуты в jsonl |
| `-retry int` | default **1** |
| `-proxy string` | http/socks5 |
| `-td, -tech-detect` | детект технологий |
| `-H, -headers string[]` | заголовки (**только файл**, не CLI-CSV) |
| `-s, -strategy` | `depth-first` (default) / `breadth-first` |
| `-iqp, -ignore-query-params` | не краулить тот же путь с другими query |
| `-fsu, -filter-similar` / `-fst <int>` | фильтр похожих URL (default порог 10) |
| `-tlsi, -tls-impersonate` | JA3-рандомизация |
| `-dr, -disable-redirects` | не ходить по редиректам |
| `-pc, -path-climb` | автоподъём к родительским путям |
| `-kb`, `-kb-secrets`, `-kb-validate-secrets`, `-kb-endpoints` | knowledge base; ⚠️ `-kb-validate-secrets` делает **живые API-вызовы** провайдеров |
| `-mdp, -max-domain-pages int` | лимит страниц на домен |

## HEADLESS (experimental)

`-hl, -headless` · `-hh, -hybrid` · `-sc, -system-chrome` · `-sb, -show-browser` · `-ho, -headless-options` · `-nos, -no-sandbox` · `-cdd, -chrome-data-dir` · `-scp, -system-chrome-path` · `-noi, -no-incognito` · `-cwu, -chrome-ws-url` · `-xhr, -xhr-extraction` · `-mfc, -max-failure-count int` (default **10**) · `-ed, -enable-diagnostics` · `-pls, -page-load-strategy` (`heuristic` default, `load`, `domcontentloaded`, `networkidle`, `none`) · `-dwt int` (default **5**) · `-csp`/`-csk` (captcha-solver) · `-al, -auto-login user:pass` · `-rf, -recorded-flow <json>`

⚠️ Браузера в образе scanner нет → headless-режим katana работает **только** через `-cwu`/`-scp` на внешний Chrome (например CDP контейнера `browser`).

## FILTER

`-mr`/`-fr` (regex match/filter) · `-f, -field` (**Deprecated** → `-output-template`) · `-sf, -store-field` · `-em`/`-ef` (по расширениям) · `-ndef, -no-default-ext-filter` · `-mdc`/`-fdc` (DSL) · `-duf, -disable-unique-filter` · `-pcs`/`-sdd` (+ `-pcsm simhash|tfidf|bm25`, `-pcsd`, `-pcst`, `-pcsn`) · `-fpt <error,captcha,parked>`

## RATE

`-c, -concurrency` (default **10**) · `-p, -parallelism` (default **10**) · `-rd, -delay` (сек) · `-rl, -rate-limit` (default **150**) · `-rlm` · `-hrl, -host-rate-limit` · `-hrlm, -host-rate-limit-minute`

## OUTPUT

`-o` · `-ot, -output-template` · `-sr`/`-srd` (сохранить req/resp) · `-ncb, -no-clobber` · `-sfd, -store-field-dir` · `-or, -omit-raw` · `-ob, -omit-body` · `-lof, -list-output-fields` · `-eof, -exclude-output-fields` · `-j, -jsonl` · `-nc` · `-silent` · `-v` · `-debug` · `-version` · `-up`/`-duc`

## DEBUG

`-hc, -health-check` · `-elog, -error-log <file>` · `-pprof-server`

## Факты

- Вывод по умолчанию — URL-лист на stdout (plain), не JSON; для парсинга нужен `-jsonl`.
- `-H` принимает **только файл** — в отличие от httpx/nuclei, где CSV прямо из CLI.
