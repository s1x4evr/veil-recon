# scanner — вспомогательные CLI (версии и поведение, проверено в образе)

## Версии

| Бинарник | Факт |
| --- | --- |
| `curl` | `curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3 brotli/1.1.0 zstd/1.5.5 libidn2/2.3.7 libpsl/0.21.2 libssh/0.10.6 nghttp2/1.59.0 librtmp/2.3 OpenLDAP/2.6.10` — патч-релиз `8.5.0-2ubuntu10.16` |
| `openssl` | `OpenSSL 3.0.13 30 Jan 2024` (built `2026-09-16`) |
| `dig` | `DiG 9.18.39-0ubuntu0.24.04.9-Ubuntu` |
| `whois` | `5.5.22` (опция `-v` **не** существует: `whois: option requires an argument -- 'v'`) |
| `nc` | **OpenBSD netcat** `1.226-1ubuntu2` (`/usr/bin/nc` → `nc.openbsd`) — не GNU/netcat-traditional |
| `jq` | `jq-1.7` |
| CA-бандл | `/etc/ssl/certs/ca-certificates.crt` присутствует |
| Python `sqlite3` | модуль, SQLite **3.45.1** (CLI `sqlite3` в образе **нет**) |

## Что из этого следует для кода

- `curl` собран с **nghttp2** → `--http2` доступен; с **libpsl** → есть защита PSL-доменов.
- `nc` — OpenBSD-ветка: фламы `-z -v -w` работают, но нет `-q`/`-e` из GNU-варианта; парсить вывод
  `nc -z` надо под OpenBSD-формулировки.
- `whois -v` невалиден — версий через него не снимать; версия только из `dpkg -l whois`.
- Локальные `.db` (`assets.db`, `confirm.db`) читаются только через Python `sqlite3`
  (SQLite 3.45.1) — CLI-утилиты в образе нет, `usql` требует DSN-стиль.
- TLS-стек один (`OpenSSL 3.0.13`) для `curl`, `openssl`, `python ssl` — расхождений в версиях
  протоколов между инструментами нет.

## Проверки привилегий (для SYN-пути)

| Проверка | Результат |
| --- | --- |
| `setpriv --inh-caps=+net_raw --ambient-caps=+net_raw` под `uid=1001` | `CapEff=0x2000` (только `CAP_NET_RAW`) |
| `naabu -s syn` | ✅ работает |
| `nmap -sS` | ❌ требует `--privileged` (см. `nmap.md`) |
| `tcpdump` | ❌ в образе отсутствует |
