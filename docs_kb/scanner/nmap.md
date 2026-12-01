# nmap 7.94SVN — флаги + поведение привилегий (образ scanner)

Бинарник: `/usr/bin/nmap` (apt `7.94+git20230807.3be01efb1+dfsg-3build2`).
Данные: `/usr/share/nmap/scripts` — **605** NSE-скриптов, `nmap-service-probes`, `nmap-mac-prefixes` присутствуют.

## Target / discovery

`-iL <file>` · `-iR <n>` · `--exclude` · `--excludefile` · `-sL` · `-sn` · `-Pn` · `-PS/PA/PU/PY<ports>` · `-PE/PP/PM` · `-PO` · `-n/-R` · `--dns-servers` · `--system-dns` · `--traceroute`

## Scan techniques

`-sS` (SYN) · `-sT` (connect) · `-sA` `-sW` `-sM` · `-sU` · `-sN` `-sF` `-sX` · `--scanflags` · `-sI` (idle) · `-sY` `-sZ` (SCTP) · `-sO` · `-b` (FTP bounce)

## Ports

`-p <ranges>` (`-p U:53,T:21-25`) · `--exclude-ports` · `-F` · `-r` · `--top-ports <n>` · `--port-ratio <ratio>`

## Version / scripts / OS

`-sV` · `--version-intensity <0-9>` · `--version-light` · `--version-all` · `--version-trace`
`-sC` (= `--script=default`) · `--script=<lua>` · `--script-args=<k=v>` · `--script-args-file` · `--script-trace` · `--script-updatedb` · `--script-help=<lua>`
`-O` · `--osscan-limit` · `--osscan-guess` · `-A` (OS+version+scripts+traceroute)

## Timing / performance

`-T<0-5>` · `--min-hostgroup`/`--max-hostgroup` · `--min-parallelism`/`--max-parallelism` · `--min-rtt-timeout`/`--max-rtt-timeout`/`--initial-rtt-timeout` · `--max-retries` · `--host-timeout` · `--scan-delay`/`--max-scan-delay` · `--min-rate` · `--max-rate`

## Spoofing / raw

`-f` `--mtu` · `-D <decoys>` · `-S <IP>` · `-e <iface>` · `-g/--source-port` · `--proxies <urls>` · `--data` `--data-string` `--data-length` · `--ip-options` · `--ttl` · `--spoof-mac` · `--badsum`

## Output

`-oN` `-oX` `-oS` `-oG` · `-oA <basename>` · `-v`/`-vv` · `-d` · `--reason` · `--open` · `--packet-trace` · `--iflist` · `--append-output` · `--resume` · `--noninteractive` · `--stylesheet` `--webxml` `--no-stylesheet`

## Misc

`-6` · `--datadir` · `--send-eth`/`--send-ip` · `--privileged` · `--unprivileged` · `-V` · `-h`

## Привилегии: что реально работает (проверено в образе)

Запуск контейнера: `cap_add: [NET_RAW, NET_ADMIN, SETUID, SETGID]`, `no-new-privileges:true`,
рантайм-юзер `uid=1001(scanner)` после `setpriv --inh-caps=+net_raw --ambient-caps=+net_raw` (`CapEff=0x2000`).

| Команда | Результат |
| --- | --- |
| `nmap -Pn -sT -p <port> --open --noninteractive 127.0.0.1` | ✅ exit 0 |
| `nmap -Pn -sS -p <port> 127.0.0.1` (uid 1001, CAP_NET_RAW есть) | ❌ `You requested a scan type which requires root privileges.` |
| `nmap -Pn -sS --privileged -p <port> --open 127.0.0.1` (uid 1001) | ✅ exit 0 |
| `nmap -Pn -sS` от root | ✅ exit 0 |

**Вывод для ревью:** nmap выбирает raw-режим по `euid`, а не по capabilities. Для SYN-скана под
uid=1001 обязателен флаг `--privileged` (или `-sT`). `-sU`, `-sO`, `-O`, idle-скан попадают в тот же путь.

## Скрипты: чего в образе нет (проверено в образе от 2026-12-01)

| Скрипт | Факт |
| --- | --- |
| `vulscan` | ❌ **отсутствует**: это не NSE-скрипт, а отдельный пакет (`ncrack`-словари + `vulscan/` каталог), в образ его не кладут. `/usr/share/nmap/scripts/vulscan` → `No such file or directory` |
| `vulners` | ✅ есть: `nmap --script-help vulners` → `Categories: vuln safe external` (требует сетевой доступ к api.vulners.com) |
| Каталог NSE | `/usr/share/nmap/scripts` (apt-сборка), **605** файлов `.nse`; каталога `/opt/tools/nmap/scripts` в образе нет |

**Вывод для ревью (SC-09):** обёртка `nmap_scan` в профиле `vulners` передаёт `--script vulners`
(реально существующий скрипт), а не `vulscan` — иначе nmap падает на стадии загрузки скриптов.
Профиль `vulners` требует подтверждения (`requires_confirmation=True`) и порта.

## Прочие факты

- `-oJ` (JSON) в этой сборке **нет** — только N/X/S/G/A.
- Версия печатается как `Nmap version 7.94SVN` (SVN-сборка Ubuntu, не релизный номер).
- `--noninteractive` стоит передавать всегда: иначе nmap слушает клавиатуру и может зависнуть в не-TTY.
