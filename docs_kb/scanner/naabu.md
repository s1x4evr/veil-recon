# naabu v2.7.0 — флаги (снято с `naabu -h` в образе scanner)

Бинарник: `/opt/tools/bin/naabu`. Портовый сканер.

## INPUT

`-host string[]` · `-list, -l <file>` · `-exclude-hosts, -eh` · `-exclude-file, -ef <file>`

## PORT

| Флаг | Значение |
| --- | --- |
| `-port, -p string` | `80,443,100-200` |
| `-top-ports, -tp string` | `full,100,1000` (default 100) |
| `-exclude-ports, -ep string[]` | исключить порты |
| `-ports-file, -pf string[]` | список портов (файл/CSV) |
| `-port-threshold, -pts int` | пропустить хост при большем числе портов |
| `-exclude-cdn, -ec` | для CDN/WAF только 80,443 |
| `-display-cdn, -cdn` | показать используемый CDN |

## RATE

`-c int` (worker threads, default **25**) · `-rate int` (пакетов/с, default **1000**) · `-tw, -tx-workers int` (параллельные SYN-отправители, default **1**)

## CONFIGURATION

| Флаг | Значение |
| --- | --- |
| `-config` | default `$HOME/.config/naabu/config.yaml` |
| `-scan-type, -s string` | **`c`** (CONNECT) по умолчанию; SYN — `-s syn` |
| `-scan-all-ips, -sa` | все IP из DNS-записи |
| `-ip-version, -iv string[]` | default `["4","6"]` |
| `-source-ip string` | `x.x.x.x:yyy` |
| `-connect-payload, -cp string` | payload для CONNECT-скана |
| `-interface-list, -il` / `-interface, -i string` | интерфейсы |
| `-nmap` | **Deprecated** |
| `-nmap-cli string` | команда nmap по найденным (`-nmap-cli 'nmap -sV'`) |
| `-r string` | резолверы · `-sr, -system-resolver` · `-dns-order string` (`p/l/lp/pl`, default `l`) |
| `-proxy string` / `-proxy-auth string` | socks5 |
| `-resume` / `-stream` | resume / stream (отключает resume, nmap, verify, retries, shuffling) |
| `-passive` | пассивные порты через Shodan InternetDB (включает stream) |
| `-irt, -input-read-timeout value` | default **3m0s** |
| `-no-stdin` | не читать stdin |

## HOST DISCOVERY

`-sn, -host-discovery` (только discovery) · `-show-dead` · `-Pn, -skip-host-discovery` · `-wn, -with-host-discovery`
`-ps`/`-pa` (TCP SYN/ACK ping) · `-pe`/`-pp`/`-pm` (ICMP) · `-arp, -arp-ping` · `-nd, -nd-ping` · `-rev-ptr`

## SERVICE DISCOVERY

`-sD, -service-discovery` · `-sV, -service-version` · `-sV-fast` · `-sV-timeout value` (default **5s**) · `-sV-workers int` (default **25**) · `-sV-probes string` (свой `nmap-service-probes`; пусто → автоиз локального nmap) · `-uP, -udp-probes`

## TIMING / OPTIMIZATION

`-retries int` (default **3**) · `-timeout value` (default **1s**; голое число = мс) · `-warm-up-time int` (default **2**) · `-T, -timing int` 0–5 (default **3**) · `-ping` · `-verify` · `-ss, -smart-scan` (несовместимо со stream) · `-pt, -prediction-threshold int` (default **20**) · `-npp, -no-port-priority` · `-shard string` (`1/4`) · `-seed int`

## OUTPUT

`-o` · `-j` (JSON lines) · `-csv` · `-oX, -xml-output <file|->` (nmap-совместимый XML) · `-oG, -grep-output` · `-oA, -output-all <basename>` (json+xml+gnmap) · `-lof, -list-output-fields` · `-eof, -exclude-output-fields string[]`

## DEBUG

`-hc, -health-check` · `-debug` · `-v, -verbose` · `-nc, -no-color` · `-silent` · `-version` · `-stats` (deprecated) · `-si` (deprecated) · `-up` · `-duc`

## Проверено в образе (uid=1001 + CAP_NET_RAW)

```sh
naabu -host 127.0.0.1 -p 8099 -s syn     -nc -silent   # ✅ 127.0.0.1:8099, exit=0
naabu -host 127.0.0.1 -p 8099 -s connect -nc -silent   # ✅ exit=0
naabu -host 127.0.0.1 -p 9 -sS                          # ❌ flag provided but not defined: -sS
```
⚠️ Дефолт `-s c` (CONNECT): если обёртка ожидает SYN — нужен явный `-s syn`, иначе SYN-пути не используются.
