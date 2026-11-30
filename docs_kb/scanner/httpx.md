# httpx v1.12.0 — флаги (снято с `httpx -h` в образе scanner)

Бинарник: `/opt/tools/bin/httpx`. HTTP-пробы/разведка.

## INPUT

`-l, -list <file>` · `-u, -target string[]` · `-rr, -request <file>` (raw-запрос) · `-im, -input-mode string` (режим `burp`)

## PROBES (что показывать)

| Флаг | Вывод |
| --- | --- |
| `-sc` `-cl` `-ct` `-location` | status / content-length / content-type / redirect location |
| `-favicon` | mmh3-хэш `/favicon.ico` |
| `-hash <md5,mmh3,simhash,sha1,sha256,sha512>` | хэш тела |
| `-jarm` | JARM-хэш |
| `-rt` | время ответа |
| `-lc` `-wc` | число строк / слов в теле |
| `-title` | `<title>` |
| `-bp` | первые N символов тела (default **100**) |
| `-server, -web-server` | Server-заголовок |
| `-td, -tech-detect` | технологии (wappalyzer-датасет); `-cff` — свой fingerprint-файл |
| `-cpe` | CPE по awesome-search-queries |
| `-wp` | WordPress-плагины/темы |
| `-kb` | knowledge-base классификация |
| `-method` `-ws` `-ip` `-cname` `-asn` `-cdn` `-probe` | метод / websocket / IP / CNAME / ASN / CDN-WAF / probe-статус |
| `-extract-fqdn, -efqdn` | домены из тела+заголовков (jsonl/csv) |

## HEADLESS (скриншоты)

`-ss, -screenshot` · `-system-chrome` · `-ho, -headless-options` · `-esb` (не бить байты скрина в JSON) · `-ehb` · `-no-screenshot-full-page` · `-st <dur>` (default **10s**) · `-sid <dur>` (default **1s**) · `-jsc, -javascript-code string[]`

⚠️ В образе scanner браузеров Playwright/Chromium **нет** → headless-режим httpx нерабочий (см. `runtime.md` §2).

## MATCHERS / FILTERS

- Match: `-mc` `-ml` `-mlc` `-mwc` `-mfc` `-ms` `-mr` `-mcdn` `-mrt` `-mdc` (DSL-условие)
- Filter: `-fc` `-fpt <login,captcha,parked>` `-fd` (near-duplicate) `-fl` `-flc` `-fwc` `-ffc` `-fs` `-fe` `-fcdn` `-frt` `-fdc`
- `-strip` (html/xml), `-lof, -list-output-fields`, `-eof, -exclude-output-fields string[]`
- ⚠️ `-fep` **DEPRECATED** → `-fpt`.

## MISCELLANEOUS

`-pa, -probe-all-ips` · `-p, -ports string[]` (nmap-синтаксис: `http:1,2-10,https:80`) · `-path <csv|file>` · `-tls-probe` · `-csp-probe` · `-tls-grab` · `-pipeline` · `-http2` · `-vhost` · `-ldv`

## OUTPUT

`-o` · `-oa` (все форматы) · `-sr`/`-srd` (сохранить ответы) · `-ob` (без тела) · `-csv` · `-csvo` · `-j` (JSONL) · `-md` · `-irh` `-irr` `-irrb` (ответ/тело в JSON) · `-include-chain` `-store-chain` · `-svrc` · `-pr <unknown,http11,http2,http3>` · `-fepp` · `-rdb*` (Mongo/Postgres/MySQL — в контуре не используется)

## CONFIGURATIONS / HTTP / RATE

| Флаг | Значение |
| --- | --- |
| `-config` | default `$HOME/.config/httpx/config.yaml` |
| `-r, -resolvers string[]` | свои резолверы |
| `-allow` / `-deny string[]` | allow/deny списки IP/CIDR |
| `-sni, -sni-name` | свой SNI |
| `-random-agent` | default **true** |
| `-H, -header string[]` | заголовки |
| `-http-proxy, -proxy` | http/socks прокси; фолбэк на `HTTP_PROXY/HTTPS_PROXY/NO_PROXY` |
| `-unsafe` | raw-запросы без нормализации Go |
| `-resume` | продолжить по `resume.cfg` |
| `-fr` / `-fhr` | редиректы / только в пределах хоста |
| `-vhost-input` | вход как список vhost |
| `-tlsi, -tls-impersonate` | JA3-имперсонация (experimental) |
| `-no-stdin` | не читать stdin |
| `-t, -threads` | default **50** |
| `-rl, -rate-limit` | default **150** rps |
| `-rlm` | rps-лимит в минуту |
| `-retries` | ретраи |
| `-timeout int` | секунды, default **10** |
| `-delay <dur>` | пауза между запросами (default `-1ns` = выкл) |

## DEBUG

`-silent` · `-v, -verbose` · `-nc, -no-color` · `-stats` · `-version` · `-debug` `-debug-req` `-debug-resp` · `-duc`

## Проверено в образе

```sh
echo http://127.0.0.1:8099 | httpx -sc -title -server -ct -silent
# http://127.0.0.1:8099 [200] [text/html] [Directory listing for /] [SimpleHTTP/0.6 Python/3.12.3]

```
⚠️ ANSI-коды в выводе (`\e[32m200\e[0m`) — при парсинге из Python передавать `-nc` или резать regex'ом.
