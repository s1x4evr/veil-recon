# findomain 10.0.1 — флаги (снято с `findomain --help` в образе scanner)

Бинарник: `/opt/tools/bin/findomain`. Перебор поддоменов + резолв + опциональный bruteforce.

## Основные

| Флаг | Значение |
| --- | --- |
| `-t, --target <TARGET>` | целевой хост |
| `-r, --resolved` | только разрешённые поддомены |
| `-i, --ip` | IP разрешённых поддоменов |
| `-f, --file <FILES>` | список поддоменов из файла как вход |
| `-o, --output` | запись в автоименованный файл (`target.txt`) |
| `-u, --unique-output <NAME>` | запись в заданный файл |
| `-m, --monitoring-flag` | режим мониторинга |
| `-q, --quiet` | без информативных сообщений |
| `-w, --wordlist <WORDLISTS>` | bruteforce по словарю (включает bruteforce-режим) |
| `-x, --as-resolver` | использовать findomain как резолвер для списка доменов |
| `--no-wildcards` | отключить wildcard-детект |
| `--filter <STRING_FILTER>` | фильтр по подстроке |

## Postgres (встроенная БД)

`--postgres-user`, `--postgres-password`, `--postgres-host`, `--postgres-port`, `--postgres-database`,
`--query-database` (запрос к уже собранной базе), `--import-subdomains <FILES>`.

⚠️ В образе Postgres **нет** — эти флаги нерабочи без внешнего сервера; `--query-database` без БД бесполезен.

## Потоки / резолв

| Флаг | Default |
| --- | --- |
| `--lightweight-threads <N>` | 50 (IP-дискавери, HTTP-чеки) |
| `--threads <N>` | **Deprecated**, то же, что `--lightweight-threads` |
| `--screenshots-threads <N>` | 10 |
| `--parallel-ip-ports-scan <N>` | 10 |
| `--tcp-connect-threads <N>` | 500 (аналог nmap `--min-rate`) |
| `--resolvers <FILE>` | без флага: Google / Cloudflare / Quad9 |
| `--enable-dot` | DNS over TLS при резолве |
| `--ipv6-only` | только IPv6-запросы |
| `-aempty` | слать алерт в вебхук даже без новых поддоменов |

## Факты из рантайм-проверки

- Версия только через `findomain --version` (→ `findomain 10.0.1`); `-version` **невалиден** (`error: unexpected argument '-e' found`).
- Дефолтные резолверы — внешние публичные DNS; в контуре со strict-egress их надо переопределять через `--resolvers`, иначе запросы уйдут мимо VPN-шлюза.
- Вывод по умолчанию — на stdout; для парсинга использовать `-q` + `-u <file>`.
