# scanner — фактический состав образа (runtime probe)

**Источник:** `docker compose -f scanner/docker-compose.yml build --pull` (успех, 2026-11-30) +
`docker run --rm --entrypoint /bin/sh scanner-scanner:latest -c '…'`.
**Пересборка после фиксов Batch 3A/4: 2026-12-01** — образ `scanner-scanner:latest`, тесты
внутри образа: `63 passed` (`/opt/scanner/tests/test_security_gates.py`).
**Образ:** `scanner-scanner:latest`, база `ubuntu:24.04` (`Ubuntu 24.04.5 LTS`).
**Dockerfile:** `scanner/Dockerfile` — версии бинарников заданы `ARG` и **подтверждены в рантайме**.

## 1. Версии: pinned (Dockerfile) vs фактические в образе

| Инструмент | ARG в Dockerfile | Факт в образе (команда проверки) |
| --- | --- | --- |
| findomain | `10.0.1` | `findomain --version` → `findomain 10.0.1` |
| subfinder | `v2.17.0` | `subfinder -version` → `Current Version: v2.17.0` |
| httpx | `v1.12.0` | `httpx -version` → `Current Version: v1.12.0` |
| dnsx | `v1.3.1` | `dnsx -version` → `Current Version: 1.3.1` |
| naabu | `v2.7.0` | `naabu -version` → `Current Version: 2.7.0` |
| katana | `v1.8.0` | `katana -version` → `Current version: v1.8.0` |
| nuclei | `v3.11.1` | `nuclei -version` → `Nuclei Engine Version: v3.11.1` |
| gobuster | `v3.8.2` | `gobuster --version` → `gobuster version 3.8.2` (Revision `e8410cad…`, 2025-09-04) |
| ffuf | `2.3.0` | `ffuf -V` → `ffuf version: 2.3.0` |
| gitleaks | `8.30.1` | `gitleaks version` → `8.30.1` |
| usql | `0.21.6` | `usql --version` → `usql 0.21.6` |
| jarm-go | `0.0.7` | `/opt/tools/bin/jarmscan` (symlink `jarm` → `jarmscan`), help: `Usage of jarm:` |
| theHarvester | git tag `4.11.1` | баннер `theHarvester 4.11.1`; pip: `theHarvester @ file:///opt/tools/theHarvester` |
| wafw00f | pip (unpinned) | `pip freeze` → `wafw00f==2.4.2` (`-V` ничего не печатает) |
| testssl.sh | **git-коммит `ARG TESTSSL_REF`** (пин добавлен в Batch 3A) | `declare -r VERSION="3.3dev"`, commit `f14f6610b86fa76735ec935a9b9d165e1eec51ee` (2026-11-25); сборка сверяет `git rev-parse HEAD` с рефом |
| nmap | apt | `nmap --version` → `Nmap version 7.94SVN ( https://nmap.org )`, пакет `7.94+git20230807.3be01efb1+dfsg-3build2` |
| exiftool | apt `libimage-exiftool-perl` | `exiftool -ver` → `12.76` |

✅ Все зависимости образа запиннены. testssl.sh больше не плавающий (`ARG TESTSSL_REF` + `checkout --detach`
+ сверка `rev-parse`), сам бинарник работает (`testssl --help` → rc=0): см. `testssl.md`.

| Данные | ARG | Факт в образе |
| --- | --- | --- |
| nuclei-templates | `NUCLEI_TEMPLATES_VERSION=v10.4.7` | `/opt/tools/nuclei-templates` — **13510** `.yaml` |
| SecLists | sparse-checkout | `/opt/tools/wordlists/seclists` (`.git` удалён из слоя) |

## 2. Python-стек

- Системный `python3` = **3.12.3**; рабочий — venv `/opt/venv` (`PATH=/opt/venv/bin:/opt/tools/bin:…`).
- Ключевые пакеты (`/opt/venv/bin/pip freeze`):

```text
mcp==1.30.0          fastapi==0.136.3     uvicorn==0.48.0      starlette==1.10.0
pydantic==2.14.4     httpx==0.28.1        aiohttp==3.14.0      aiodns==4.0.4
pytest==9.2.0        slowapi==0.1.9       limits==5.8.0        aiosqlite==0.22.1
beautifulsoup4==4.14.3  lxml==6.1.1       tldextract==5.4.0    mmh3==5.3.1
censys==2.2.19       shodan==1.31.0       playwright==1.60.0   cryptography==50.0.2
dnspython==2.8.0     netaddr==1.3.0       PySocks==1.7.1       ujson==5.12.1
```

- ⚠️ `playwright` установлен как Python-пакет, но **браузеров в образе нет** (`~/.cache/ms-playwright` отсутствует) → любой код, зовущий `playwright.sync_api`, упадёт. Реальный браузер живёт в контейнере `browser`.
- ⚠️ `pydantic` в scanner — **v2**, в `vpn-gateway` — **v1** (см. `docs_kb/vpn-gateway/runtime.md`). Общий код между сервисами на моделях не переносить.

## 3. apt-бинарники (подтверждено `dpkg -l` / `command -v`)

| Бинарник | Путь | Версия пакета |
| --- | --- | --- |
| `nmap` | `/usr/bin/nmap` | `7.94+git20230807…` |
| `exiftool` | `/usr/bin/exiftool` | `12.76+dfsg-1` |
| `dig`/`nslookup` | `/usr/bin/dig` | `dnsutils 1:9.18.39-0ubuntu0.24.04.9` |
| `whois` | `/usr/bin/whois` | `5.5.22` |
| `jq` | `/usr/bin/jq` | `1.7.1-3ubuntu0.24.04.2` |
| `curl` | `/usr/bin/curl` | `8.5.0-2ubuntu10.16` |
| `ip` | `/usr/sbin/ip` | `iproute2 6.1.0-1ubuntu6.4` |
| `ss` | `/usr/sbin/ss` | там же |
| `nc` | `/usr/bin/nc` | `netcat-openbsd 1.226-1ubuntu2` |
| `ps`/`sysctl` | `/usr/bin`, `/usr/sbin` | `procps 2:4.0.4-4ubuntu3.3` |
| `hexdump` | `/usr/bin/hexdump` | `bsdextrautils 2.39.3-9ubuntu6.6` — добавлен в Batch 3A (SC-01), нужен `testssl.sh` |
| `openssl` (CLI) | `/usr/bin/openssl` | `openssl 3.0.13-0ubuntu3.16` |
| `git`, `file`, `ping`, `od`, `wget`, `unzip` | есть | — |

**Отсутствует (важно):** `sqlite3` (CLI; SQLite доступен только через Python `sqlite3`), `tcpdump`, `tshark`.

> ✅ `hexdump` теперь есть → `testssl.sh` стартует нормально (см. `testssl.md`).

## 4. Пути и привилегии

```text
/opt/tools/bin      бинарники инструментов (в PATH)
/opt/tools/config   конфиги
/opt/tools/data     пусто
/opt/tools/nuclei-templates   шаблоны nuclei (v10.4.7, 13510 .yaml)
/opt/tools/wordlists/seclists   SecLists, sparse-checkout: Discovery/Web-Content + Discovery/DNS
/opt/tools/testssl  testssl.sh (git clone)
/opt/tools/theHarvester
/opt/scanner        код (COPY api configs wrappers tools tests scanner_mcp)
/opt/venv           Python venv
PYTHONPATH=/opt/scanner
WORKDIR=/opt/scanner
HEALTHCHECK: curl -fsS http://127.0.0.1:8080/health
```

- Владелец `/opt/scanner`, `/opt/venv`, `/opt/tools` — **root**, права `u+w, go-w, a+rX` → рантайм-пользователь код не перезапишет.
- Runtim-юзер: `scanner` **uid=1001 gid=1001** (создан `useradd --create-home`).
- `start-scanner.sh` (строки 95–101) роняет привилегии так:

```sh
exec setpriv --reuid=$SCANNER_UID --regid=$SCANNER_GID --init-groups \
     --inh-caps=+net_raw --ambient-caps=+net_raw /bin/bash -c '…'
```

Проверено в контейнере с `cap_add: [NET_RAW, NET_ADMIN, SETUID, SETGID]`, `no-new-privileges:true`:
после `setpriv` `CapEff=0x2000` (CAP_NET_RAW есть), `id` → `uid=1001(scanner)`.

## 5. SYN-сканирование: что реально работает (проверено)

| Сценарий (uid=1001 + CAP_NET_RAW) | Результат |
| --- | --- |
| `nmap -Pn -sT` (connect) | ✅ работает |
| `nmap -Pn -sS` | ❌ `You requested a scan type which requires root privileges.` |
| `nmap -Pn -sS --privileged` | ✅ работает (nmap смотрит на euid, а не на capabilities) |
| `nmap -Pn -sS` от root | ✅ работает |
| `naabu -s syn` | ✅ работает (Go-raw-socket уважает CAP_NET_RAW) |
| `naabu -s connect` | ✅ работает |
| `naabu -sS` | ❌ `flag provided but not defined: -sS` (правильно: `-s syn` / `-s connect`) |

Данные nmap на месте: `/usr/share/nmap/scripts` — **605** NSE-скриптов (в т.ч. `vulners.nse`; `vulscan` нет),
`nmap-service-probes`, `nmap-mac-prefixes`.

## 6. Wordlists (для gobuster/ffuf)

```text
/opt/tools/wordlists/seclists/Discovery/Web-Content/{big.txt,common.txt,common_directories.txt,raft-*.txt,common-api-endpoints-mazen160.txt}
/opt/tools/wordlists/seclists/Discovery/DNS/{bitquark-subdomains-top100000.txt,…}
```
`/usr/share/wordlists` — **нет**. Любой дефолт вида `rockyou.txt` нерабочий.

## 7. Смоук-тесты, выполненные в образе

```sh
# локальный http-сервер + httpx/naabu от uid=1001

python3 -m http.server 8099 &
echo http://127.0.0.1:8099 | httpx -sc -title -server -ct -silent
#   → http://127.0.0.1:8099 [200] [text/html] [Directory listing for /] [SimpleHTTP/0.6 Python/3.12.3]

naabu -host 127.0.0.1 -p 8099 -s syn -nc -silent      # → 127.0.0.1:8099, exit=0
subfinder -d example.com -silent -timeout 5           # → работает без API-ключей (crtsh и др.), exit=0
```

## 8. См. также

- `docs_kb/scanner/*.md` — поинструментные шпаргалки по флагам (снято с `--help` самого образа).
- `reports/TOOLS_INVENTORY.md`, `reports/ENV_READY.md`.
