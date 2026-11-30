# dnsx v1.3.1 — флаги (снято с `dnsx -h` в образе scanner)

Бинарник: `/opt/tools/bin/dnsx`. DNS-запросы/брутфорс/проверки.

## INPUT

| Флаг | Значение |
| --- | --- |
| `-l, -list string` | список sub(domain)/host (файл, CSV или stdin) |
| `-d, -domain string` | домены для брутфорса |
| `-w, -wordlist string` | словарь для брутфорса |

## QUERY (типы записей)

`-a` (A, default) · `-aaaa` · `-cname` · `-ns` · `-txt` · `-srv` · `-ptr` · `-mx` · `-soa` · `-any` · `-axfr` · `-caa`
· `-all, -recon` (все типы) · `-e, -exclude-type value` (исключить типы)

## FILTER / PROBE

| Флаг | Значение |
| --- | --- |
| `-re, -resp` | показывать DNS-ответ |
| `-ro, -resp-only` | только ответ |
| `-rc, -rcode string` | фильтр по коду (`noerror,servfail,refused`) |
| `-rtf, -response-type-filter string` | вернуть записи без записей указанных типов |
| `-cdn` | имя CDN |
| `-asn` | ASN хоста |

## RATE / OPTIMIZATION / CONFIG

| Флаг | Значение |
| --- | --- |
| `-t, -threads int` | default **100** |
| `-rl, -rate-limit int` | DNS-запросов/с, default **-1** (выключено) |
| `-retry int` | default **2** |
| `-timeout value` | default **3s** |
| `-hf, -hostsfile` | системный `/etc/hosts` |
| `-trace` / `-trace-max-recursion int` (default 255) | трассировка DNS |
| `-resume`, `-stream` | возобновление / stream-режим (отключает wordlist, wildcard, stats, stop/resume) |
| `-r, -resolver string` | резолверы (файл или CSV) |
| `-wt, -wildcard-threshold int` | default **5** |
| `-auto-wildcard` | авто-детект wildcard |
| `-wd, -wildcard-domain string` | ручной wildcard-фильтр (эксклюзив с `-auto-wildcard`; остальные флаги игнорируются, рекомендован JSON-вывод) |
| `-proxy string` | прокси (`socks5://127.0.0.1:1080`) |

## OUTPUT / DEBUG

`-o` · `-j, -json` (JSONL) · `-omit-raw, -or` · `-ot, -output-template string` (напр. `'{{host}} {{a}}'`)
· `-hc, -health-check` · `-silent` · `-v, -verbose` · `-raw, -debug` · `-stats` · `-version` · `-nc` · `-up` · `-duc`

## Факты

- Дефолт — **только A-записи**; для CNAME/TXT/AXFR нужны явные флаги.
- `-wd` взаимно исключает почти всё остальное — не комбинировать с `-j`-фильтрами без проверки.
- В контуре DNS идёт на `172.30.0.2` (dnsmasq на vpn-gateway); без `-r` dnsx использует свои дефолтные резолверы → проверять, что egress действительно через VPN.
