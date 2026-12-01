# FIX_LOG — Batch 1 (инфраструктура: сети, vpn-gateway, searxng, browser, hermes)

Дата: 2026-12-01. Ветка: `main` (репозиторий `~/scanner/work`).
Основание: `reports/CODE_REVIEW_INFRA.md` (VG-01…VG-10, SX-01…SX-06, BR-01…BR-09, HM-01…HM-10, NET-01…NET-03, DOC-01).

## 1. Итог

Сделан Batch 1 целиком. Batch 2 (scanner) и Batch 3 (хост/WARP/наблюдаемость) — не начинались.

| Область | Файлы | Статус |
|---|---|---|
| Сети/volumes | `bootstrap-networks.sh` (новый, исполняемый) | готово, применено к живому Docker |
| vpn-gateway | `docker-compose.yml`, `scripts/entrypoint.sh`, `app/vpn_daemon.py`, `.env.example` | готово, образ пересобран, контейнер запущен |
| searxng | `docker-compose.yml`, `searxng/settings.yml`, `.env.example` (новый) | готово, контейнер запущен, `/healthz` = OK |
| browser | `docker-compose.yml`, `entrypoint.sh` | готово, образ пересобран, контейнер запущен |
| hermes | `docker-compose.yml`, `data/config.yaml`, `data/.env.example` (новый), `.gitignore` + `data/.gitignore` (новые) | готово, `compose config` OK, старт с `cap_drop: ALL` проверен на изолированном data-каталоге |
| Документация | `docs_kb/vpn-gateway/runtime.md` §6, `readme_vpn_gateway.md` | готово |

## 2. Что изменено по существу

### 2.1 `bootstrap-networks.sh` (NET-01…NET-03)
Идемпотентный бутстрап четырёх сетей + volume `osint-uploads`. Режимы `--check` / `--recreate` / `--dry-run`.
Значения по умолчанию: `hermes-scanner` `172.18.0.0/16` internal, `hermes_default` `172.19.0.0/16` не-internal,
`vpn-gate_vpn-internal` `172.30.0.0/24` internal, `vpn-gate_vpn-egress` `172.31.0.0/24` не-internal.
Поддерживает `--subnet-<имя>=` и `--internal-<имя>=<true|false>`; CIDR валидируется (`ipaddress.ip_network(strict=True)`).
Пересоздание только при расхождении `internal`/подсети, только при отсутствии прикреплённых контейнеров.

### 2.2 `vpn-gateway/docker-compose.yml` (VG-01, VG-02, VG-03, VG-09)
- Блок `sysctls:`: `net.ipv4.ip_forward=1`, `net.ipv4.conf.all.src_valid_mark=1`,
  `net.ipv6.conf.all.disable_ipv6=1`, `net.ipv6.conf.default.disable_ipv6=1`.
- `cap_drop: ALL` + `cap_add: NET_ADMIN, NET_RAW, NET_BIND_SERVICE, SETUID, SETGID`
  (SETUID/SETGID — для `user=`/`group=` у dnsmasq; `MODULE`/`SYS_MODULE` не добавлялись:
  `amneziawg-go` работает в userspace). Проверено в рантайме: `CapEff=0x34c0` =
  `setgid,setuid,net_bind_service,net_admin,net_raw` — `cap_module` отсутствует.
- `VPN_API_TOKEN: "${VPN_API_TOKEN:?…}"` — fail-closed на уровне compose.
- `VPN_SERVICE_HOSTS` (VG-08), `mem_limit: 256m`, `cpus: 1.0`, `pids_limit: 128`.

### 2.3 `vpn-gateway/scripts/entrypoint.sh` (VG-01, VG-04, VG-05, VG-06, VG-07, VG-09, VG-10)
- `sysctl -w` заменён проверками: `ip_forward`/`src_valid_mark` ≠ 1 → `die` (fail-fast), IPv6 → WARN.
- Роли интерфейсов определяются по подсети (`VPN_INTERNAL_SUBNET` / `VPN_EGRESS_SUBNET`), а не по «второй интерфейс»
  и не по дефолтному маршруту. В логах подтверждено: при `eth0`=internal и при `eth1`=internal определение корректно.
- `iptables -t nat … --interface "$EGRESS_IF"` — убран стартовый error `Chain POSTROUTING doesn't contain …`.
- `FORWARD`: `-i eth0 -o wg0 ACCEPT`, явно `-o "$EGRESS_IF" -j DROP` (изоляция egress-сегмента, VG-09).
- `OUTPUT` по egress-интерфейсу: DROP `udp/53`, `tcp/53`, `tcp/853`, `tcp/443` (DoH, VG-10).
  **`udp/443` не блокируется** — на этом порту работает userspace-фолбэк AmneziaWG.
- dnsmasq: `user=`/`group=` (VG-07), `--interface` + `--bind-interfaces` + `--listen-address` (VG-05),
  `stop-dns-rebind`, `rebind-localhost-ok`, `bogus-priv`, `localise-queries`, `expand-hosts`,
  `/etc/hosts`-записи сервисов (VG-08), `except-interface=lo` убран (ломал healthcheck на 127.0.0.1).
  Fail-fast: `pgrep -x dnsmasq` после старта, иначе `die`.
- `wg-quick down` → `die` вместо `|| true` (VG-04).

### 2.4 `vpn-gateway/app/vpn_daemon.py` (VG-03)
- Пустой `VPN_API_TOKEN` → `SystemExit` (fail-closed), токен читается один раз в `__init__`.
- Сравнение через `hmac.compare_digest`; разбор `Authorization: Bearer …` устойчив к лишним пробелам.
- `TLS_VERIFY` (по умолчанию `1`) — проверка сертификатов exit-детектора; `0` только для отладки.

### 2.5 `searxng/*` (SX-01, SX-02, SX-03, SX-04, SX-06)
- `secret_key` удалён из `settings.yml`, подаётся только через `SEARXNG_SECRET` (`${SEARXNG_SECRET:?…}`).
- `UWSGI_*` → `GRANIAN_*` (в образе `searxng:2026.11.30` UWSGI нет; предупреждения
  `unsupported environment variable UWSGI_*` исчезли — 0 совпадений в логах).
- `SEARXNG_ADMINserver` → `SEARXNG_ADMIN_SERVER` (имя из образа, `grep -rl ADMIN_SERVER /usr/local/lib/searxng`).
- `base_url` из `settings.yml` убран, единственный источник — `SEARXNG_BASE_URL`.
- `limiter: false` **оставлен осознанно** (SX-04): сеть `hermes-scanner` становится `internal: true`,
  а limiter отдаёт 429 вместо JSON сканеру. Обоснование — комментарием в `settings.yml`.
- Новый `searxng/.env.example`.

### 2.6 `browser/*` (BR-01, BR-02, BR-03, BR-09)
- `DEFAULT_CONCURRENT`/`DEFAULT_QUEUED`/`DEFAULT_TIMEOUT` удалены (в 1.7.0 deprecated и игнорируются).
  Проверено в рантайме: `/config` → `"concurrent": 2, "queued": 5, "timeout": 30000`,
  в логах `Concurrency: 2 queue: 5 timeout: 30000ms`, предупреждений `deprecated` — 0.
- `security_opt: no-new-privileges:true`.
- `su -s /bin/bash blessuser -c "…"` → `exec setpriv --reuid … --regid … --init-groups -- /usr/bin/dumb-init -- node build/index.js`.
  Проверено: PID 1 и `node` работают с `Uid: 999`, группы `29 44 999`, `PATH` сохранён, `node -v` = v26.13.1.

### 2.7 `hermes/*` (HM-02, HM-03, HM-05, HM-07, HM-08)
- Новый `hermes/data/.env.example` (только ключи: `OPENROUTER_API_KEY`, `ANYMODEL_API_KEY`,
  `TELEGRAM_BOT_TOKEN`, `TELEGRAM_HOME_CHANNEL(_NAME)`, `GATEWAY_ALLOWED_USERS`).
- `docker-compose.yml`: `env_file: ./data/.env`, `cap_drop: ALL` + `cap_add: CHOWN, SETUID, SETGID, FOWNER, DAC_OVERRIDE`,
  `no-new-privileges`, `mem_limit: 2g`, `cpus: 2.0`, `pids_limit: 512`, healthcheck, volume `osint-uploads:/opt/data/uploads`.
- `data/config.yaml`: убраны упоминания `/tmp` и отсутствующих в образе `tshark`/`tcpdump`;
  описаны реальные allowlist'ы `exiftool` (`/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools`) и
  `gitleaks` (`/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner`) — сверено с `scanner/wrappers/validation.py`;
  плейсхолдеры `home_channel` (`'chat_id'`, `name`, `'user_id'`) заменены на пустые значения с комментарием;
  добавлена пометка, что `tirith` в образе отсутствует.
- `hermes/.gitignore` и `hermes/data/.gitignore` созданы (в HEAD/индексе/рабочем дереве их не было).

### 2.8 Документация (DOC-01)
`docs_kb/vpn-gateway/runtime.md` §6 и `readme_vpn_gateway.md`: исправлено утверждение о «не-namespaced» sysctl'ах.

## 3. Отклонения от плана (с доказательной базой)

| # | План | Факт | Обоснование |
|---|---|---|---|
| 1 | `bootstrap-networks.sh --force` | флаг называется `--recreate` | `--force` в скрипте отсутствует; смысл тот же |
| 2 | `--check` → exit 2 | `--check` → `0` (совпадает) / `1` (расхождение); `2` — ошибка пересоздания | exit 2 зарезервирован под аварийный выход; иначе `--check` и фатальная ошибка неразличимы |
| 3 | «`internal` читается из `Options`» | `docker network inspect -f '{{index .Options "internal"}}'` всегда пусто | корректное поле — `{{.Internal}}`; с `Options` проверка всегда давала бы ложный drift |
| 4 | DOC-01: `ip_forward`/`src_valid_mark` нельзя задать через compose | **можно** | проба: `docker run --sysctl net.ipv4.ip_forward=1 …` → `1`; то же для `src_valid_mark` и `net.ipv6.conf.*.disable_ipv6`. Не задаётся только не-namespaced `net.netfilter.nf_conntrack_max` → `permission denied` |
| 5 | `SEARXNG_ADMINserver` | `SEARXNG_ADMIN_SERVER` | в образе `searxng:2026.11.30` встречается только `ADMIN_SERVER` |
| 6 | `limiter: true` | оставлен `false` | см. 2.5 |
| 7 | `browser/Dockerfile`: `USER blessuser` | `USER root` оставлен | entrypoint меняет маршруты (`ip route`) — нужен `NET_ADMIN`; понижение происходит в рантайме через `setpriv` (проверено: uid 999) |
| 8 | `browser`: добавить `--init` | не добавлено | PID 1 уже `dumb-init`, второй init-процесс избыточен |
| 9 | `browser`: `DEFAULT_*` → `CONCURRENT/QUEUED/TIMEOUT` | переменные удалены совсем | в 1.7.0 `DEFAULT_*` deprecated и игнорируются; дефолты 2/5/30000 совпадают с нужными, явные `CONCURRENT/QUEUED/TIMEOUT` заданы |
| 10 | `user=dnsmasq` в dnsmasq.conf | нужен и `group=`, взятый из `id -gn` | в Ubuntu 24.04 пользователь `dnsmasq` есть (uid 999), группы `dnsmasq` **нет** (основная `nogroup`) → `dnsmasq: unknown user or group: dnsmasq`, контейнер в restart-loop. Обнаружено на сборке, исправлено |
| 11 | healthcheck hermes | паттерн `pgrep -f 'gateway run'` непригоден | `hermes gateway status` возвращает `rc=0` и когда gateway не запущен; наивный паттерн совпадает с собственной командной строкой healthcheck (`sh -c pgrep … gateway run`) → вечно «healthy». Итог: `pgrep -f 'hermes_cl[i].main'` (скобка против само-совпадения), матчит ровно один процесс |
| 12 | `cap_drop: ALL` для hermes | + `cap_add: CHOWN, SETUID, SETGID, FOWNER, DAC_OVERRIDE` | s6-overlay `stage2-hook.sh` делает UID/GID-ремап и `chown /opt/data`; с полным `cap_drop` загрузка не проходит. Проверено запуском: `[stage2] Fixing ownership of /opt/data (targeted) to hermes (10000)` |
| 13 | — | восстановлен `vpn-gateway/.env.example` | файл был обрезан до 11 строк (обрыв на середине фразы «…и с VPN_GATEWAY_TOKEN в hermes/.env»); восстановлен и дополнен новыми переменными |
| 14 | — | `chmod +x bootstrap-networks.sh` | файл был создан с mode 644 и не запускался |

## 4. Проверки (все выполнены)

| Проверка | Команда | Результат |
|---|---|---|
| YAML | `yamllint -c .yamllint <4 compose + settings.yml>` | `rc=0`, 0 warning |
| Shell | `shellcheck bootstrap-networks.sh vpn-gateway/scripts/entrypoint.sh browser/entrypoint.sh searxng/start-searxng.sh` | `rc=0` |
| Python | `python3 -m py_compile vpn-gateway/app/vpn_daemon.py` | OK |
| Compose | `docker compose -p <p> -f <p>/docker-compose.yml config -q` × 4 | OK |
| Fail-closed compose | `env -u VPN_API_TOKEN docker compose … config` / `env -u SEARXNG_SECRET …` | `rc=1`, `required variable VPN_API_TOKEN is missing a value` |
| Сети | `docker network inspect -f '{{.Name}} {{.Internal}}'` | `vpn-gate_vpn-internal true`, `vpn-gate_vpn-egress false`, `hermes-scanner true`, `hermes_default false` |
| Volume | `docker run -v osint-uploads:/m … ls -ld /m` | `drwxrwxrwt` (1777) |
| Сборка browser | `docker compose build` | `browser-browser` собран |
| Рантайм browser | `docker logs`, `/config`, `Uid` процессов | uid 999, `concurrent 2 / queued 5 / timeout 30000`, 0 deprecated |
| Сборка vpn-gateway | `docker compose build` | `vpn-gateway-vpn-gateway` собран |
| Рантайм vpn-gateway | `sysctl -n …` | `1 1 1 1` (все четыре из compose) |
| | `iptables -t nat -S POSTROUTING` | `-A POSTROUTING -o wg0 -j MASQUERADE` |
| | `iptables -S FORWARD` | `-P FORWARD DROP`, `-i eth0 -o wg0 ACCEPT`, `-o eth1 -j DROP` |
| | `iptables -S OUTPUT` | DROP `udp/53`, `tcp/53`, `tcp/853`, `tcp/443` на egress; `udp/443` отсутствует |
| | `ss -H -lnu -4` | `127.0.0.1:53`, `172.30.0.2:53` |
| | `dig scanner/searxng/browser @172.30.0.2` | `172.30.0.3`, `172.30.0.4`, `172.30.0.10` |
| | DNS вверх при упавшем туннеле | пустой ответ (fail-closed) |
| | прямой egress из `vpn-gate_vpn-internal` | недоступен (`internal=true`) |
| API auth | `curl /health`, `/status` без/с плохим/с хорошим токеном | `503` (туннель лежит), `401`, `403`, `200`; `GET /switch` → `405` |
| searxng | `docker logs`, `/healthz` | 0 упоминаний `UWSGI`, `GRANIAN_WORKERS=4`, `OK` |
| hermes caps | `docker run --cap-drop ALL --cap-add … gateway run` | старт OK, `[stage2] Fixing ownership of /opt/data` |
| hermes healthcheck | `pgrep -af 'hermes_cl[i].main'` | ровно 1 совпадение (реальный процесс), само-совпадений нет |
| hermes compose | `docker compose -p hermes … config` | OK (с временным `data/.env`, удалён) |
| .gitignore | `git check-ignore -v` | `.env` во всех сервисах и `**/data/profiles/*.conf` игнорируются; `*.env.example` — нет |

## 5. Что осталось нерабочим после Batch 1 (осознанно)

1. **Профиль AmneziaWG — плейсхолдер.** `vpn-gateway/data/profiles/01_awg_fr.conf` содержит литерал `PrivateKey`
   → `Key is not the correct length or format: 'PrivateKey'`. Туннель не поднимается, `/health` = `503`,
   kill-switch держит сеть закрытой. Это корректное fail-closed поведение; настоящий профиль не коммитится
   (`.gitignore: **/data/profiles/*.conf`). До его возврата **весь внешний egress недоступен** — это ожидаемо.
2. **`net.netfilter.nf_conntrack_max`** (X-07) настраивается только на хосте — Batch 3.
3. **Rebind-защита DNS** проверена только на уровне конфигурации (`stop-dns-rebind` в конфиге):
   при нерабочем туннеле upstream не отвечает, поэтому «заблокировано» и «нет upstream» неразличимы.
   Повторить после возврата реального профиля.
4. `hermes/data/config.yaml` — длинные строки в `persona` дают warnings у yamllint (стиль, не ошибка).
5. `readme_vpn_gateway.md` — предсуществующие markdownlint-замечания (MD012/MD022/MD032/MD047), в Batch 1 не правились.
6. Тесты сканера (`tests/test_security_gates.py`) не запускались: файлы `scanner/` в Batch 1 не менялись.

## 6. Состояние хоста после Batch 1

Созданы: сети `vpn-gate_vpn-internal` (internal), `vpn-gate_vpn-egress`, `hermes-scanner` (internal), `hermes_default`;
volume `osint-uploads` (1777). Пересобраны образы `browser-browser`, `vpn-gateway-vpn-gateway`.
Тестовые контейнеры (`hermes-captest`, `hermes-hctest`) удалены, временные каталоги в `/tmp` удалены,
временные `.env` (с dummy-значениями) удалены. Проверочные `vpn-gateway`, `searxng`, `browser`
остановлены (`docker compose … stop`) — состояние хоста как до работ: контейнеры не запущены,
т.к. без реального профиля шлюз держит сеть закрытой.

Порядок запуска после возврата реального профиля:

```bash
cd ~/scanner/work
./bootstrap-networks.sh --check
docker compose -p vpn-gateway -f vpn-gateway/docker-compose.yml up -d   # нужен vpn-gateway/.env
docker compose -p browser   -f browser/docker-compose.yml up -d
docker compose -p searxng   -f searxng/docker-compose.yml up -d         # нужен searxng/.env
docker compose -p hermes    -f hermes/docker-compose.yml up -d          # нужен hermes/data/.env
```

## 7. Следующий батч

Batch 2 — `scanner/` (по `reports/CODE_REVIEW_SCANNER.md`): **выполнен, см. вторую часть этого файла.**

---

# FIX_LOG — Batch 2 (scanner: Dockerfile, compose, entrypoint, policy)

Дата: 2026-12-01. Ветка: `main` (репозиторий `~/scanner/work`).
Основание: `reports/CODE_REVIEW_SCANNER.md` (SC-01…SC-19, X-01…X-06, HM-05).
Диапазон: только слой сборки/запуска (`scanner/Dockerfile`, `scanner/docker-compose.yml`,
`scanner/start-scanner.sh`, `scanner/configs/policy.yaml`, новые `scanner/requirements.txt`,
`scanner/.env.example`) + микро-проверка `vpn-gateway/docker-compose.yml`.
Python-код (`api/`, `wrappers/`, `tools/`, `tests/`) **не изменялся** — это Batch 3/4.

## 1. Итог

| Область | Файлы | Статус |
|---|---|---|
| Сборка | `scanner/Dockerfile`, `scanner/requirements.txt` (новый) | готово, образ пересобран (`scanner-scanner:latest`, 3.05 ГБ), build-verify зелёный |
| Запуск | `scanner/docker-compose.yml`, `scanner/start-scanner.sh` | готово, контейнер поднимался, `/health` = 200, healthcheck OK |
| Конфиг | `scanner/configs/policy.yaml` | готово: `vpn_required: true` у 49 инструментов, `false` только у 15 локальных |
| Секреты | `scanner/.env.example` (новый) | готово, fail-closed на `VPN_API_TOKEN` |
| Гигиена | `.gitignore` (+ `scanner/data/`) | готово |
| vpn-gateway | `vpn-gateway/docker-compose.yml` | **правок не потребовалось** — файл уже в целевом состоянии (см. §3.1) |

Инвариант синхронизации контракт: сигнатуры `@mcp.tool()` не менялись — счётчик инструментов
по-прежнему **70** (`ast`-проверка из `AGENTS.md`), поэтому `scanner-tool-catalog.md` и
`ORCHESTRATION-MAP.md` правки не требуют.

## 2. Что изменено по существу

### 2.1 `scanner/Dockerfile` (SC-01, SC-02, SC-18, SC-19)
- **`bsdextrautils` в apt** → `/usr/bin/hexdump` (util-linux 2.39.3). Без него `testssl.sh` умирал
  на старте: `Fatal error: You need to install hexdump for this program to work`.
- **`testssl.sh` запинен коммитом**: `ARG TESTSSL_REF=f14f6610b86fa76735ec935a9b9d165e1eec51ee`.
  Клон через `git init` + `git fetch --depth 1 origin <SHA>` + `git checkout --detach <SHA>` с
  само-проверкой `test "$(git rev-parse HEAD)" = "$TESTSSL_REF"`.
- **Добавлен слой nuclei-templates**: `ARG NUCLEI_TEMPLATES_VERSION=v10.4.7`,
  `git clone --depth 1 --branch …` → `/opt/tools/nuclei-templates`, `.git` удалён, права `a+rX,go-w`.
  Раньше бинарник `nuclei` был, шаблонов не было → `[FTL] Could not run nuclei: no templates provided for scan`.
- **Python-зависимости вынесены в `requirements.txt`** и зафиксированы; `pip`/`setuptools`/`wheel`
  тоже запинены (`26.3` / `84.2.1` / `0.48.0`). Порядок слоёв: сначала `requirements.txt`, затем
  `theHarvester` — поэтому транзитивные зависимости theHarvester не перебивают наши пины
  (в логах сборки: `Requirement already satisfied: beautifulsoup4 …`).
- **Усилен build-verify** (`set -euo pipefail`, `SHELL ["/bin/bash", …]` только на этом слое,
  затем возврат к `/bin/sh`): наличие и запуск `hexdump`, реальный `testssl --help`,
  `find /opt/tools/nuclei-templates -name '*.yaml' | wc -l > 1000`, импорт
  `bs4 lxml mcp mmh3 pytest yaml wafw00f`. Любой провал → сборка падает.
- `HEALTHCHECK` помечен `hadolint ignore=DL3025` (shell-форма нужна из-за `|| exit 1`).

### 2.2 `scanner/requirements.txt` (новый)
Прямые зависимости с версиями, снятыми с рабочего образа (`pip list`), — на них 51 тест зелёный:
`mcp[cli]==1.30.0`, `PyYAML==6.0.3`, `mmh3==5.3.1`, `pytest==9.2.0`, `wafw00f==2.4.2`,
`beautifulsoup4==4.14.3`, `lxml==6.1.1`. Все 10 пинов (включая `pip/setuptools/wheel`) проверены
на существование в PyPI: `curl https://pypi.org/pypi/<pkg>/<ver>/json` → `HTTP 200`.

### 2.3 `scanner/docker-compose.yml` (SC-08, SC-10, SC-12, SC-26, HM-05, X-01/X-06)
- `SCANNER_API_HOST: "127.0.0.1"` (было `0.0.0.0`) + явный `SCANNER_API_URL: http://127.0.0.1:8080`.
  `/execute` без аутентификации больше не доступен всему `vpn-gate_vpn-internal`; MCP (`:8081`) наружу.
- `VPN_API_TOKEN: "${VPN_API_TOKEN:?VPN_API_TOKEN is required (see scanner/.env.example)}"` — fail-closed.
- `SEARXNG_URL: "${SEARXNG_URL:-http://searxng:8080/search}"`,
  `BROWSER_API_URL: "${BROWSER_API_URL:-http://browser:3000}"`.
- `cap_add: + CHOWN` — без него `start-scanner.sh` не может отдать каталоги uid 1001.
  Комментарий у `NET_RAW` исправлен: ambient-возможность **не** делает `nmap` привилегированным
  (nmap проверяет `euid == 0`).
- Volume `osint-uploads:/opt/data/uploads` + верхнеуровневый блок `volumes: osint-uploads: external: true`.
- Файл теперь заканчивается переводом строки (устранён `yamllint new-line-at-end-of-file`).

### 2.4 `scanner/.env.example` (новый)
Только ключи, без значений: обязательный `VPN_API_TOKEN` (+ `openssl rand -hex 32`), шесть
threat-intel ключей, опциональные `SEARXNG_URL`/`BROWSER_API_URL`, и явное предупреждение о
байпасах `SKIP_VPN_ROUTE_CHECK` / `SKIP_VPN_TOKEN_CHECK` (в продовом контуре не задаются).

### 2.5 `scanner/start-scanner.sh` (SC-08, HM-05)
- Каталоги создаются **до** сброса привилегий (от root) и отдаютcя uid/gid `scanner`
  (`chown -R`, с WARN если CAP_CHOWN нет): `jobs`, `locks`, `logs`, `emails`, **`repos`**
  (целевой корень `gitleaks` из allowlist), `home`.
- `/opt/data/uploads`: `chmod 1777` (сохранение sticky-режима общего volume, ужесточения нет) +
  лог `stat -c '%a %u:%g'`; если volume не примонтирован — WARN, не падение.
- Комментарий о `CAP_NET_RAW` переписан честно: под uid 1001 недоступны `os` (`-O`) и
  `ids-audit` в режимах `syn/fin/null/xmas` (`-sS/-sF/-sN/-sX`) — нужен `euid=0`.
- `shellcheck disable=SC2016` для `bash -c '…'` (одинарные кавычки намеренны).

### 2.6 `scanner/configs/policy.yaml` (SC-11)
`vpn_required: false → true` для 13 инструментов с внешним egress: `curl`, `network`, `subfinder`,
`crtsh`, `virustotal`, `email_breach_check`, `abuse_ch`, `rdap`, `enrich_ip`, `enrich_domain`,
`enrich_cve`, `html_artifacts`, `speedtest`. Итог: **49 `true` / 15 `false`**.
`false` остались только локальные: 7 `*_status`, `api_limits`, `exiftool`, `gitleaks`, `vpn_ctl`,
`asset_manage`, `asset_snapshot`, `asset_diff`, `get_runbook`. В начале блока — комментарий с
критерием (внешний egress → обязателен VPN).

### 2.7 `.gitignore`
Добавлен `scanner/data/` — рантайм-состояние контейнера (`jobs/locks/logs/quotas.json.lock`,
`scanner/logs/audit.jsonl`), которое после пробного запуска попадало в `git status` как untracked.

## 3. Отклонения от плана (с доказательной базой)

| # | План | Факт | Обоснование |
|---|---|---|---|
| 1 | vpn-gateway: убрать `MODULE`/`SYS_MODULE`, поднять до `256m`/`1.0` | **в HEAD (`038c175`) уже так**; `git status` по файлу пуст | `cap_add: NET_ADMIN, NET_RAW, NET_BIND_SERVICE, SETUID, SETGID` (без `MODULE`), `mem_limit: 256m`, `cpus: 1.0`. Проверено рантаймом: `CapEff=0x34c0` без `cap_module`, `dnsmasq started … as dnsmasq:nogroup`. В §2.2 этого файла были устаревшие значения (`MODULE`, `128m`/`0.5`) — исправлено |
| 2 | запинить testssl.sh тегом | **тегов в upstream нет вообще**: `git ls-remote --tags https://github.com/drwetter/testssl.sh.git` → пусто | пин полным коммитом `f14f6610b86fa76735ec935a9b9d165e1eec51ee` (ветка `3.3dev`, 2026-11-25). Придумывать несуществующий тег `v3.2.x` не стали |
| 3 | взять свежие nuclei-templates | взят **`v10.4.7`** (2026-08-03), а не latest `v10.5.3` (2026-11-27) | совместимость с запиненным `nuclei v3.11.1` (2026-08-08): шаблоны должны грузиться тем же рантаймом. Проверено: `nuclei -templates … -tl` → **13101** шаблонов без ошибок |
| 4 | SC-12: закрыть `0.0.0.0` | закрыто **только на уровне compose**; дефолт `0.0.0.0` в `api/server.py` не тронут | Python-код вне диапазона Batch 2. Риск остаётся при запуске без compose → §5.1 |
| 5 | «в образе нет `vulners.nse`» | **`vulners.nse` в образе есть**: `/usr/share/nmap/scripts/vulners.nse`, 7077 байт, `nmap --script-help vulners` грузит его (`Categories: vuln safe external`) | отсутствует только **`vulscan`** (сторонний NSE, в Ubuntu не поставляется): `ls /usr/share/nmap/scripts/vulscan` → No such file. Значит в Batch 3 удалять надо `vulscan`, а `vulners` оставлять |
| 6 | SC-26: вынести URL searxng/browser из кода | заданы как env в compose; хардкод-дефолты в `tools/web_search.py`/`tools/browser.py` остались | правка Python — Batch 3/4; env уже переопределяет значения, проверено `compose config` |
| 7 | fail-closed `VPN_API_TOKEN` | ломает не только `up`, но и `stop`/`down`/`exec` без токена | ожидаемо и безопасно; штатное решение — `scanner/.env` (compose подхватывает его из каталога файла: проверка `config -q` без переменной окружения → `rc=0`). Временный `.env` с dummy-значением удалён |
| 8 | зафиксировать версии apt-пакетов | не сделано, `DL3008` подавлен комментарием | 60+ пакетов, пиннинг требует зеркального репозитория; зафиксированы pip, бинарники, testssl, шаблоны nuclei. Зафиксировано в §5 |
| 9 | — | добавлен `cap_add: CHOWN` | без него `chown` в entrypoint даёт `Operation not permitted`, каталоги остаются root-owned и API/worker не могут писать |
| 10 | — | `SHELL ["/bin/bash", "-o", "pipefail", "-c"]` только на слое проверки, затем `SHELL ["/bin/sh", "-c"]` | `pipefail` недоступен в POSIX `sh` (hadolint DL4006/SC3040); возврат к `/bin/sh` сохраняет поведение `HEALTHCHECK`/`CMD` |

## 4. Проверки (все выполнены)

| Проверка | Команда | Результат |
|---|---|---|
| Dockerfile | `hadolint scanner/Dockerfile` | `rc=0`, 0 замечаний |
| YAML | `yamllint -c .yamllint scanner/docker-compose.yml scanner/configs/policy.yaml vpn-gateway/docker-compose.yml` | `rc=0` |
| Shell | `shellcheck scanner/start-scanner.sh` | `rc=0` |
| Compose | `VPN_API_TOKEN=dummy docker compose -p scanner -f scanner/docker-compose.yml config -q` | `rc=0` |
| Fail-closed | `env -u VPN_API_TOKEN docker compose … config -q` | `rc=1`, `required variable VPN_API_TOKEN is missing a value: VPN_API_TOKEN is required (see scanner/.env.example)` |
| Автозагрузка `.env` | `scanner/.env` c dummy + `env -u VPN_API_TOKEN … config -q` | `rc=0` |
| PyPI-пины | `curl -4 …/pypi.org/pypi/<pkg>/<ver>/json` × 10 | все `HTTP 200` |
| Сборка | `docker compose -p scanner -f scanner/docker-compose.yml build` | `Image scanner-scanner Built`, 22 шага, `3.05GB` |
| Build-verify | слой `[18/22]` | `[OK] hexdump: hexdump from util-linux 2.39.3`, `[OK] testssl --help`, `[OK] nuclei-templates: 13510 yaml templates`, `[OK] python deps: bs4 lxml mcp mmh3 pytest yaml wafw00f`, 18× `[OK] Tool found` |
| Рантайм: hexdump | `command -v hexdump` | `/usr/bin/hexdump` |
| Рантайм: testssl | `testssl --help; echo rc` | `rc=0`; `git -C /opt/tools/testssl rev-parse HEAD` = `f14f6610b86fa76735ec935a9b9d165e1eec51ee` |
| Рантайм: nuclei | `nuclei -templates /opt/tools/nuclei-templates -tl \| grep -c '^/opt'` | `13101` |
| Рантайм: pip | `python3 -c importlib.metadata` | `mcp 1.30.0, PyYAML 6.0.3, mmh3 5.3.1, pytest 9.2.0, wafw00f 2.4.2, beautifulsoup4 4.14.3, lxml 6.1.1` |
| Тесты | `docker run --rm --entrypoint /opt/venv/bin/python3 scanner-scanner:latest -m pytest /opt/scanner/tests/test_security_gates.py -q` | **51 passed in 1.35s** |
| Entrypoint: каталоги | `stat -c '%n %a %u:%g' /opt/data/scanner/{jobs,locks,logs,emails,repos,home}` | все `755 1001:1001` |
| Entrypoint: uploads | `stat -c '%n %a %u:%g' /opt/data/uploads` | `1777 0:0` (sticky сохранён) |
| Bind API | `ss -Htlnp` в контейнере | `127.0.0.1:8080`, `0.0.0.0:8081` |
| SC-12 извне | `docker run --network vpn-gate_vpn-internal … curl http://172.30.0.3:8080/health` | `rc=7` — `Couldn't connect to server` |
| MCP доступен | `curl http://172.30.0.3:8081/health` из соседнего контейнера | `mcp_http=404` (соединение установлено, пути нет) |
| REST loopback | `POST 127.0.0.1:8080/execute {"tool":"api_limits","args":[]}` | `{"status":"success", … budgets: censys/virustotal/abuseipdb …}` |
| Healthcheck | `docker ps` | `Up … (healthy)` |
| Policy в контейнере | `python3 -c yaml.safe_load(/opt/scanner/configs/policy.yaml)` | `curl True, subfinder True, exiftool False, vpn_ctl False`; `true: 49, false: 15` |
| Контракты MCP | `ast`-подсчёт `@mcp.tool()` (команда из `AGENTS.md`) | `70` |
| vpn-gateway caps | `docker exec vpn-gateway grep CapEff /proc/1/status` | `0x34c0` = `setgid,setuid,net_bind_service,net_admin,net_raw` (без `module`); лог: `dnsmasq started … as dnsmasq:nogroup` |

## 5. Что осталось нерабочим после Batch 2 (осознанно)

1. **Дефолт `SCANNER_API_HOST=0.0.0.0` в `api/server.py`** — compose задаёт `127.0.0.1`, но прямой
   запуск (`docker run` без env) снова откроет `:8080` на весь контур. Смена дефолта в коде — Batch 3.
2. **`nmap` raw-профили недоступны под uid 1001**: `os` (`-O`) и `ids-audit` (`syn/fin/null/xmas`).
   `NET_RAW` не помогает — нужен `euid=0`, а `no-new-privileges:true` запрещает `setcap`/`setuid`.
   Решение (отдельный привилегированный worker либо вывод профилей из каталога) — Batch 3.
3. **Профиль `vulscan` нерабочий**: `vulscan/vulscan.nse` в образе отсутствует. `vulners` — рабочий
   (см. §3.5). Удаление `vulscan` из `tools/nmap.py` + синхронизация каталога — Batch 3.
4. **Хардкод URL searxng/browser в `tools/*.py`** — env из compose их переопределяет, но дефолты в коде остаются.
5. **Версии apt-пакетов не зафиксированы** (`DL3008`), `theHarvester`/`SecLists` запинены,
   но `pip install /opt/tools/theHarvester` тянет транзитивные зависимости без lock-файла.
6. **Байпасы `SKIP_VPN_ROUTE_CHECK` / `SKIP_VPN_TOKEN_CHECK`** не удалены (SC-16) — только
   задокументированы в `.env.example`. Удаление — Batch 3/4 (правка Python).
7. **Egress-зависимые проверки не выполнялись**: туннель лежит (плейсхолдер профиля из Batch 1),
   поэтому `curl`/`subfinder`/`virustotal` не прогонялись сквозь `vpn_required`. Косвенно закрытость
   подтверждена отказом DNS: `POST /execute {"tool":"curl","args":["http://example.com"]}` →
   `Unable to resolve host: example.com` (dnsmasq шлюза остановлен). Декларативно `vpn_required: true`
   проверен загрузкой policy в контейнере (§4).
8. `hermes/data/config.yaml` и `readme_vpn_gateway.md` — предсуществующие замечания линтеров,
   вне диапазона Batch 2.

## 6. Состояние хоста после Batch 2

Пересобран образ `scanner-scanner:latest` (3.05 ГБ). Сети и volume не менялись
(`bootstrap-networks.sh --check` из Batch 1 остаётся валидным). Пробные контейнеры (`scanner`,
`vpn-gateway`) остановлены, временный `scanner/.env` с dummy-токеном удалён —
запущенных контейнеров нет (`docker ps` пуст), как и до работ.
На хосте появился каталог `scanner/data/` (рантайм-состояние, добавлен в `.gitignore`).

Запуск после возврата реального профиля AmneziaWG:

```bash
cd ~/scanner/work
cp scanner/.env.example scanner/.env && chmod 600 scanner/.env   # VPN_API_TOKEN = тот же, что в vpn-gateway/.env
./bootstrap-networks.sh --check
docker compose -p vpn-gateway -f vpn-gateway/docker-compose.yml up -d
docker compose -p scanner   -f scanner/docker-compose.yml up -d
```

## 7. Следующий батч

Batch 3 — `scanner/` Python-слой и хост: дефолт `SCANNER_API_HOST`, привилегированный worker для
`nmap`-профилей, удаление `vulscan`, вынос URL searxng/browser из кода, удаление `SKIP_*`-байпасов,
`nf_conntrack_max` на хосте (X-07).

---

# FIX_LOG — Batch 3A (scanner: API/jobs/storage + gitleaks, browser v2, nmap)

Дата: 2026-12-01. Ветка: `main` (репозиторий `~/scanner/work`).
Основание: `reports/CODE_REVIEW_SCANNER.md` (SC-03, SC-04, SC-08, SC-09, SC-12, SC-13, SC-17, SC-23, SC-24, SC-25, SC-28, SC-29, SC-31).

## 1. Итог

Закрыты пункты Batch 3A. Batch 3B (Dockerfile/apt lock, `SKIP_*`-байпасы, egress/policy-слой, хостовые
sysctl) — не начинался.

| Пункт | Файлы | Статус |
|---|---|---|
| SC-12, SC-25 | `scanner/api/server.py` | готово, проверено живым запуском API |
| SC-23 | `scanner/api/jobs.py` | готово, проверено на файлах с mtime 2.5 ч |
| SC-17 | `scanner/wrappers/storage.py` | готово (`pyright` 0 ошибок) |
| SC-29 | `scanner/wrappers/validation.py` | готово (`parse_literal`/`is_public`/`resolve_all`) |
| SC-03 | `scanner/tools/gitleaks.py` | готово, живые пробы `dir`/`git` |
| SC-04, SC-13 | `scanner/tools/browser.py` | готово, живые пробы через Browserless v2 |
| SC-08, SC-09 | `scanner/tools/nmap.py` | готово, живые raw-пробы под uid 1001 |
| SC-28 | `scanner/scanner_mcp/server.py` | готово (`bulk_dns`), счётчик `@mcp.tool()` = 70 |
| SC-24 | `tools/{curl,dns,dnsx,exiftool,httpx,usql,wafw00f,whois,jarm,katana,theharvester}.py` | готово (`ruff` чисто) |
| SC-31 | 9 файлов `hermes/data/skills/infrastructure/**`, `docs_kb/hermes/config.md`, `readme_scanner.md` | готово (контракт синхронизирован) |
| дополнительно | `tools/{html_artifacts,service_fingerprint,registry,favicon_hash,email_harvest,nuclei_status}.py` | готово (остаточные `pyright`-ошибки) |

## 2. Что изменено по существу

### 2.1 `api/server.py` (SC-12, SC-25)
- `HOST = os.environ.get("SCANNER_API_HOST", "127.0.0.1")` — loopback-дефолт в коде; compose-переменная
  больше не единственный барьер (раньше при прямом `docker run` без env `:8080` открывался всему контуру).
- Новый `_log_internal_error(where, exc)`: трейсбек идёт в `stderr` сервера, в ответе —
  `{"status": "error", "error": "Internal server error"}`. Раньше `str(exc)` уходил клиенту и мог
  содержать пути, строки подключения и токены.
- В `/execute` и `/jobs` разведены ветки: `OverflowError` → 413, `ValueError`/`ValidationError` → 400,
  прочее → 500 без деталей.

### 2.2 `api/jobs.py` (SC-23)
- Константы `ACTIVE_JOB_STATUSES = ("queued", "starting", "running")` и
  `TERMINAL_JOB_STATUSES = ("finished", "partial", "error")`.
- `_sweep_finished_jobs()`: файловые джобы в активном статусе **не удаляются независимо от `mtime`**
  (воркер `nmap`/`naabu` живёт дольше окна retention 3600 с — файл джобы перезаписывается воркером, и
  досрочное удаление теряло результат). Для терминальных добавлена проверка `end_time < cutoff`;
  `*.out` удаляется только как сирота без парного `*.json`.
- `B904`: `raise RuntimeError(...) from exc`.

### 2.3 `wrappers/storage.py`, `wrappers/validation.py` (SC-17, SC-29)
- `normalize_payload`: `data`/`tls_info` явно типизируются `dict[str, Any]` с `isinstance`-проверками —
  исчезли 6 `reportOptionalMemberAccess`. `norm_target` в `acknowledge_events` инициализируется до использования.
- `validation.py`: `_IANA_SPECIAL_IPV4_DENY`/`_IANA_SPECIAL_IPV6_DENY` типизированы как
  `tuple[IPv4Network, ...]`/`tuple[IPv6Network, ...]`; `is_public`, `parse_literal`, `resolve_all`
  возвращают `IPv4Address | IPv6Address` вместо `_BaseAddress` (ветки `.packed`/`.compressed` теперь типобезопасны).
  Логика SSRF-блока и IP-пиннинга не менялась.

### 2.4 `tools/gitleaks.py` (SC-03)
- Режим выбирается по цели: `_is_git_repo()` → `gitleaks git <path>`, иначе `gitleaks dir <path>`
  (в 8.30.1 `detect --source` удалён, а `detect` на не-git цели падал с `not a git repository`).
- `returncode == 1` («находки есть») — штатный успех; `not in (0, 1)` → `status: error` с текстом stderr.
  Отдельная ошибка, если rc=1, но JSON-отчёт пуст.
- `_load_findings()` вырезает поле `Secret` и принудительно ставит `Match = "REDACTED"`, если `--redact`
  не сработал; сырые секреты в ответ не попадают.
- Fallback: если git-режим молча провалился (`dubious ownership`, `not a git repository`) — пересчёт
  рабочего дерева в `dir`-режиме с полем `fallback_reason` (иначе получался ложный «секретов нет»).

### 2.5 `tools/browser.py` (SC-04, SC-13)
- Удалены `setExtraHTTPHeaders` (Chromium → `net::ERR_INVALID_ARGUMENT` → Browserless 500) и
  deprecated `?ignoreHTTPSErrors`.
- Пиннинг через аргумент запуска: `--host-resolver-rules=MAP <host> <ip>` (несколько записей для всех
  валидированных A/AAAA), URL в `payload.url` остаётся исходным → SNI и `Host` сохраняются.
- Всё через поддерживаемый `?launch={...}`: `args` (`--no-sandbox`, `--disable-setuid-sandbox`,
  `--disable-dev-shm-usage`, `--disable-gpu`, rules), `acceptInsecureCerts: true`, `protocolTimeout`;
  `waitForSelector` — объект `{"selector": ..., "timeout": ...}` (схема v2, `additionalProperties: false`).
- `BROWSER_API_URL` читается из окружения (дефолт `http://browser:3000`).
- В ответ добавлены `pinning_applied`, `host_resolver_rules`, `tls_verification`.

### 2.6 `tools/nmap.py`, `scanner_mcp/server.py` (SC-08, SC-09, SC-28)
- `BASE_NMAP_FLAGS = ("--privileged", "--noninteractive")` подставлен во все билдеры
  (`_build_command`, `_build_ids_command`), плюс в `tools/service_fingerprint.py`.
  `--privileged` — ключевой: у процесса API uid 1001 только **ambient** `CAP_NET_RAW`, поэтому без флага
  nmap обрывается на `You requested a scan type which requires root privileges`.
- Профиль `vulscan` удалён из `PROFILE_NAMES`/`PROFILES` (NSE-набора `scripts/vulscan` в образе нет,
  профиль всегда падал; `vulners`/`vuln` остаются).
- `bulk_dns` в MCP: `domains` передаётся как `list(domains)`, а не `[domains]`
  (иначе `bulk_dns` получал список-в-списке и валидация отклоняла вызов).
- `os.makedirs(JOBS_DIR, ...)` обёрнут в `try/except OSError` → структурированная ошибка вместо трейсбека.

### 2.7 Документация (SC-31, hard invariant №1)
`vulscan` убран из списков гейтированных профилей в 9 файлах:
`hermes/data/skills/infrastructure/{ORCHESTRATION-MAP.md, mcp-server-interaction/SKILL.md,
mcp-server-interaction/references/scanner-nmap.md, network-surface-recon/references/{scanner-tool-catalog.md,
argument-contracts-and-pitfalls.md, mcp-tool-boundary-audit.md}, recon-triage/references/scan-profile-selection.md}`,
`docs_kb/hermes/config.md`, `readme_scanner.md`. В `scanner-nmap.md` добавлен абзац про
`BASE_NMAP_FLAGS` и причину удаления `vulscan`.

## 3. Проверки (Definition of Done)

| Проверка | Команда | Результат |
|---|---|---|
| Линтер | `ruff check .` в `scanner/` | **All checks passed!** |
| Типы | `pyright` в `scanner/` | **0 errors** (было 13) |
| Тесты | `docker run -v $PWD/scanner:/opt/scanner … pytest tests/test_security_gates.py -q` | **51 passed in 1.22s** |
| Контракт MCP | `ast`-подсчёт `@mcp.tool()` | **70** |
| Синтаксис | `python3 -m py_compile` по всем изменённым `.py` | OK |
| nmap: контроль без флага | `setpriv --reuid=1001 --ambient-caps=+net_raw nmap -sS -Pn -p 80 <scanme>` | `You requested a scan type which requires root privileges. QUITTING!` |
| nmap: `-sS --privileged` | те же caps, `--privileged --noninteractive -sS -Pn -p 80,443` | `80/tcp open http`, `443/tcp filtered https` |
| nmap: `-O --privileged` | `-O -Pn --host-timeout 25s` | `Aggressive OS guesses: … (94%)`, `OS detection performed` |
| nmap: `-sF/-sN/-sX --privileged` | по одному порту | `80/tcp open\|filtered http` во всех трёх |
| nmap: сквозной путь | `nmap ids-audit scanme.nmap.org 80,443 syn` + `CNF-…` токен, воркер под uid 1001 | `status: finished`, `rc=0`, команда = `nmap --privileged --noninteractive -sS -Pn -p 80,443 <ip>` |
| gitleaks: не-git цель | `gitleaks.execute(["/opt/data/uploads/b3probe/plain"])` | `scan_mode: dir`, `returncode: 1` → `status: success`, `findings_count: 3` (`aws-access-token`, `github-pat`, `generic-api-key`) |
| gitleaks: маскирование | поиск посадочных секретов в JSON ответа | `Match: "REDACTED"`, поля `Secret` нет, сырых значений в ответе нет |
| gitleaks: git-режим | репозиторий от другого uid | `fallback_reason: git-mode scan failed … dir-mode`, `findings_count: 3` |
| gitleaks: allowlist | `/tmp`, `/opt/data/uploads/…/../../../etc` | `Path escapes allowed directories` |
| browser: пиннинг | `browser.execute(["http://example.com/"])` и `https://…` | `status: success`, `pinning_applied: true`, `host_resolver_rules: "MAP example.com 104.20.23.154 MAP …"`, `title: "Example Domain"` |
| browser: контроль пиннинга | валидация подменена на чёрную дыру `192.0.2.1` | `status: error` (Chromium не резолвит name-подстановкой) → правило `--host-resolver-rules` действительно применяется, DNS-rebinding закрыт |
| jobs: retention | файлы джоб со `mtime = now-9000`, статусы `queued/starting/running/finished/error/partial` | выжили `act-queued.json`, `act-starting.json`, `act-running.json` + парный `act-running.out`; `dropped: 4` (3 терминальных + сирота `orphan.out`) |
| API: bind | `ss -ltn` в контейнере | `127.0.0.1:18080` (наружу — `code=000`, соединение не установлено) |
| API: 500 без утечек | `POST /execute` с инструментом, бросающим `RuntimeError("… password=<dummy> …")` | тело `{"status":"error","error":"Internal server error"}`; трейсбек с секретом — только в stderr сервера |
| API: 400 | `POST /jobs {"tool":"nope"}` | `400 {"status":"error","error":"Unknown tool: nope"}` |

## 4. Что осталось на Batch 3B

1. **SC-05/SC-06/SC-07** (CRITICAL): `katana`, `wafw00f`, `httpx` — в Batch 3A тронуты только
   линтер-правки (`check=False`, `raise … from exc`); логика флагов/парсинга не менялась.
2. **SC-16**: байпасы `SKIP_VPN_ROUTE_CHECK` / `SKIP_VPN_TOKEN_CHECK` сохранены — на них держатся
   `tests/test_security_gates.py`; удаление требует тестового стенда со стоящим `vpn-gateway`.
3. **SC-10, SC-11, SC-14…SC-15, SC-18…SC-22, SC-26, SC-27, SC-30, SC-32** — вне Batch 3A.
4. **`browser_fetch` не отдаёт HTTP-статус цели**: Browserless `/content` возвращает только тело,
   поэтому `404`/`500` на цели выглядят как `status: success` (в ответе есть `html_length`, но нет кода).
   Отдельный пункт для Batch 3B.
5. **`nmap` raw-профили теперь рабочие, но требуют `CAP_NET_RAW` в ambient-массиве**
   (`start-scanner.sh: --inh-caps=+net_raw --ambient-caps=+net_raw`). Контейнер, запущенный через
   `docker run --user 1001 --cap-add NET_RAW`, их **не** получает (`CapEff=0`) — проверено;
   production-путь через `setpriv` работает.

## 5. Состояние хоста после Batch 3A

Образы не пересобирались (изменения в `scanner/` монтируются как `./data`/`/opt/scanner` только в
пробных контейнерах). Сети и `osint-uploads` не менялись. Все пробные контейнеры
(`b3probe-scan`, `b3probe-nmap*`, `b3probe-e2e`, `b3probe-browser`, `b3probe-web`) удалены,
`docker ps` пуст — как и до работ. Посадочные секреты и тестовые репозитории существовали только
внутри пробных контейнеров (`/opt/data/uploads/b3probe` на ephemeral-слое) и в `reports/` не попали.


---

# FIX_LOG — Batch 3B (scanner: флаги инструментов, SNI/пиннинг, «пусто ≠ чисто», квоты)

Дата: 2026-12-01. Основание: `reports/CODE_REVIEW_SCANNER.md` (SC-02, SC-05, SC-07, SC-13, SC-14,
SC-15, SC-19, SC-20, SC-21, SC-22, SC-26, SC-27) + хвосты Batch 3A (§4 п.1, п.4).

## 1. Итог

Batch 3B закрыт по всем пунктам плана. Изменено 18 файлов (16 в `scanner/`, `browser/entrypoint.sh`,
плюс синхронизация каталога инструментов и `ORCHESTRATION-MAP.md`). Байпасы `SKIP_VPN_ROUTE_CHECK` /
`SKIP_VPN_TOKEN_CHECK` сохранены (SC-16 — вне батча, как согласовано).

| Область | Файлы | Статус |
|---|---|---|
| SNI + пиннинг веб-зондов | `tools/httpx.py`, `tools/katana.py`, `tools/wafw00f.py`, `tools/ffuf.py` | готово, проверено живыми пробами |
| Флаги и лимиты сканеров | `tools/naabu.py`, `tools/nuclei_audit.py`, `tools/nuclei_status.py`, `tools/subfinder.py`, `tools/dnsx.py`, `tools/testssl.py`, `tools/curl.py` | готово |
| «Пустой вывод ≠ чисто» | `tools/httpx.py`, `tools/katana.py`, `tools/wafw00f.py`, `tools/web_search.py` | готово |
| Квоты для внешних API | `tools/abuse_ch.py`, `tools/email_breach_check.py`, `wrappers/quotas.py` | готово |
| Контракт `browser_fetch` | `tools/browser.py`, `browser/entrypoint.sh` | готово, проверено на живом `browser` |
| Конфиг | `hermes/data/config.yaml` (`vulscan` из списка гейтированных) | готово |
| Документация (invariant №1) | `scanner-tool-catalog.md`, `ORCHESTRATION-MAP.md` | готово |
| Тесты | `tests/test_security_gates.py` | 55 passed (было 51) |

## 2. Что изменено по существу

### 2.1 SNI и пиннинг (SC-05, SC-07, SC-21)
- **`httpx`** (`tools/httpx.py`): `validate()` возвращает 5-й элемент `sni_host`; при https-цели,
  прилепленной к IP, `execute()` добавляет `-sni <hostname>`. Без этого TLS ServerName терялся,
  SNI-зависимый origin ронял handshake, а httpx отдавал пустой список пробсов.
- **`katana`** (`tools/katana.py`): у katana **нет** `-sni`, поэтому https-цель больше не переписывается
  на IP-литерал (остаётся имя хоста, валидация SSRF выполняется до запуска); IP-подстановка + `-H Host:`
  применяются только к `http`. Добавлен `-e private-ips` — краулер не обходит приватных соседей
  (закрывает разрыв на непиннуемом https-пути).
- **`wafw00f`** (`tools/wafw00f.py`): та же логика — https остаётся по имени хоста. Ключевая находка:
  `wafw00f/lib/evillib.py` делает `if head: self.headers = head`, то есть `-H <file>` **заменяет**
  встроенный набор заголовков, а не дополняет. Поэтому во временный файл теперь пишется полный
  дефолтный набор (+ `Host:`), иначе пиннованный проб уходил с python-requests дефолтами и WAF не
  детектировался.
- **`ffuf`** (`tools/ffuf.py`): `-sni` добавляется только если `FUZZ` не в имени хоста (иначе ffuf
  отказывается: `-sni ... does not support FUZZ keyword`).

### 2.2 Пустой результат против ошибки зонда (SC-20)
- **`httpx`**: `_classify_empty_result(returncode, probe_errors, stderr)`; ошибки берутся из поля `error`
  JSONL-записей. При пустом выводе и объяснимой причине ответ — `status: error` + `errors[]`,
  а не «веб-сервисов не найдено».
- **`katana`**: JSONL-записи с полем `error` собираются в `errors[]`; при ноль эндпоинтов и наличии
  ошибок → `status: error` с текстом первой ошибки.
- **`wafw00f`**: разбор stderr, строка `Site … appears to be down` → `status: error` (раньше — «WAF не
  обнаружен», что читалось как «WAF нет»).
- **`web_search`**: пустая выдача при отвалившихся движках SearXNG → `status: partial` +
  `unresponsive_engines` (раньше — `success`, `count: 0`).

### 2.3 Флаги, шаблоны, лимиты (SC-02, SC-14, SC-19, SC-22)
- **`nuclei_audit` / `nuclei_status`**: `-t /opt/tools/nuclei-templates` (в образе шаблонов нет —
  каждый прогон падал с `[FTL] Could not run nuclei: no templates provided for scan`), `-duc`, `-ni`,
  изолированный `-project-path`; preflight-проверка каталога шаблонов до запуска воркера →
  `status: error` вместо мёртвого задания.
- **`naabu`**: единый `base_cmd` для всех режимов (TCP/UDP/кастомные порты), ограничитель скорости
  `-rate` (по умолчанию TCP `500` pps, UDP `200`, потолок `1000`) — апстрим-дефолт `1000` pps
  сажал общий VPN-egress; `-duc`.
- **`curl`**: `--config /dev/null` (исключает `~/.curlrc`), `--proto =http,https`,
  `--proto-redir =http,https`, `--max-filesize 2 MiB` + вторичное ограничение на чтении stdout с
  флагом `truncated`.
- **`subfinder`, `dnsx`**: `-duc` — никаких сетевых проверок обновлений на каждый вызов.
- **`testssl`**: preflight-проверка наличия `hexdump` (без него testssl.sh молча обрывается на
  середине отчёта) → `status: error` до запуска воркера.

### 2.4 Квоты внешних API (SC-15)
- `wrappers/quotas.py`: добавлены `abuse_ch` (`200/сут`, мин. интервал `0.5 с`) и `hibp`
  (`100/сут`, `1.0 с`).
- `tools/abuse_ch.py`: `check_and_deduct()` до запроса и `refund()` при ошибке апстрима (один индикатор
  — до трёх обращений к ThreatFox/URLhaus/MalwareBazaar).
- `tools/email_breach_check.py`: то же для XposedOrNot (`hibp`).
- Следствие: `api_limits` теперь показывает остаток по этим двум сервисам.

### 2.5 `browser_fetch` (BR-03, SC-13 + хвост Batch 3A §4 п.4)
- Пиннинг через `--host-resolver-rules=MAP <host> <ip>` (заголовок `Host` через
  `setExtraHTTPHeaders` в Chromium запрещён), плюс `--force-webrtc-ip-handling-policy=
  default_public_interface_only` и `--disable-features=AsyncDns` — иначе Chromium резолвит цель в обход
  правил и DNS-rebinding возвращается.
- `stealth` передаётся внутри `launch` (v2-контракт `content.post.query.json`), `blockAds=true` —
  query-параметром; deprecated top-level шимы убраны.
- Реальный код ответа цели берётся из заголовка Browserless `X-Response-Code` → поле `http_status`;
  `4xx/5xx` → `status: error` (закрывает «404 выглядит как success»).
- `browser/entrypoint.sh`: явный `HOME=/home/blessuser` перед `setpriv` — без этого Chromium умирал на
  crashpad/`--user-data-dir`, так как `setpriv` не обновляет `HOME` (остался `/root`).

### 2.6 Прочее (SC-26, найденный баг)
- `tools/web_search.py`: `SEARXNG_URL` из окружения (в compose уже задан `http://searxng:8080/search`),
  литерал остался только фолбэком.
- **Попутный баг:** `web_search.execute()` брал `args[1]` сырым, и при вызове через REST со строковым
  `max_results` падал на срезе (`slice indices must be integers`). Теперь `execute()` нормализует
  аргументы через `validate()`.

### 2.7 Документация (hard invariant №1)
- `scanner-tool-catalog.md`: обновлены 15 строк (`httpx`, `katana`, `wafw00f`, `browser_fetch`, `curl`,
  `ffuf`, `naabu`, `nuclei_audit`, `testssl`, `subfinder`, `dnsx`, `web_search`, `abuse_ch`,
  `email_breach_check`, `api_limits`) — новые флаги, `errors`/`status: partial`, `http_status`, квоты.
- `ORCHESTRATION-MAP.md` §5.2: добавлены два контракта — «пусто ≠ чисто» (какие инструменты отдают
  `error`/`partial` и когда вывод трактуется как `UNVERIFIED`) и «пиннинг и SNI» (чем отличаются
  `httpx`/`ffuf`/`nuclei_audit` от `katana`/`wafw00f`/`browser_fetch`).

## 3. Проверки (Definition of Done)

| Проверка | Команда | Результат |
|---|---|---|
| Линтер | `ruff check scanner/` | **All checks passed!** |
| Типы | `pyright tools wrappers scanner_mcp api` (pyright 1.1.414) | **0 errors** |
| Shell | `shellcheck -S style scanner/start-scanner.sh browser/entrypoint.sh bootstrap-networks.sh` | чисто |
| YAML | `yamllint -c .yamllint scanner/configs/ hermes/data/config.yaml */docker-compose.yml` | 0 errors; 9 `line-length` в `hermes/data/config.yaml` — столько же в HEAD (new: 0) |
| Тесты | `docker exec scanner /opt/venv/bin/python3 -m pytest /opt/scanner/tests/test_security_gates.py -q` | **55 passed in 1.00s** (было 51) |
| Самодостаточность коммита | `git worktree add /tmp/b3bcheck HEAD` + только файлы Batch 3B → `pytest` в контейнере | **55 passed**, `ruff` OK, `pyright` 0 errors |
| Контракт MCP | `ast`-подсчёт `@mcp.tool()` | **70** |
| httpx: ошибка зонда | `httpx.execute(validate(["http://127.0.0.1:8098/"]))` (закрытый порт) | `status: error`, `error: httpx probe failed: 8098 chain="connection refused"`, `errors: ["8098 chain=\"connection refused\""]` |
| httpx: рабочий зонд | тот же путь на `:8099` | `status: success`, `errors: []` |
| katana: ошибка зонда | `:8098` | `status: error`, `errors: ["Get \"http://127.0.0.1:8098/\": cause=\"port closed or filtered\" …"]` |
| katana: рабочий краулинг | `:8099`, depth 1 | `status: success`, `count: 1`, `errors: []` |
| wafw00f | `:8099` | `status: success`, `wafs: [{"detected": false, "firewall": "None", …}]` (полный набор заголовков из temp-файла принят) |
| curl | `:8099` | `status: success`, `truncated: false` |
| browser_fetch: пиннинг + статус | `browser.execute(["http://searxng.local:8080/"])` (валидация подменена, `MAP searxng.local 172.30.0.4`) | `status: success`, `pinning_applied: true`, `host_resolver_rules: "MAP searxng.local 172.30.0.4"`, `http_status: 200`, `title: "Hermes SearXNG"` |
| browser_fetch: 404 цели | `…/does-not-exist-3b` | `status: error`, `http_status: 404`, `error: "Target responded HTTP 404"` |
| browser_fetch: контракт launch | `stealth` в `launch`, `?blockAds=true` | нет `400 Couldn't parse JSON body` (дефолтный вызов проходил) |
| web_search | `web_search.execute(["example domain", "3"])` | `status: partial`, `count: 0`, `unresponsive_engines: [["bing", …], ["google cse", …]]` (внешний интернет не поднят — движки в таймауте, JSON-эндпоинт SearXNG отвечает `200`) |
| health контейнеров | `docker ps` | `scanner`, `browser` — healthy |

## 4. Отклонения и замечания

1. **`katana`/`wafw00f` не пиннят https IP-литералом** — в отличие от плана. Причина: у обоих нет
   `-sni`, переписывание хоста на IP ломает TLS ServerName и даёт пустой результат. Пиннинг остаётся
   для `http`, для `https` работают дотайл-валидация, `-e private-ips` (katana) и полный набор
   заголовков (wafw00f).
2. **`wafw00f -H` заменяет заголовки, а не добавляет** — проверено по исходникам
   (`wafw00f/lib/evillib.py`: `if head: self.headers = head`). Без записи полного дефолтного набора
   пиннованный проб становился «чистым» ложно.
3. **`web_search.execute` падал на строковом `max_results`** — не было в списке находок, исправлено.
4. **`browser` контейнер** требовал `HOME` в `entrypoint.sh` (см. §2.5) — иначе `browser_fetch` в
   production-пути нерабочий; образ пересобран и перезапущен, `browser` healthy.
5. **SC-16 (`SKIP_VPN_ROUTE_CHECK` / `SKIP_VPN_TOKEN_CHECK`) не тронуты** по согласованию.

## 5. Что осталось на Batch 4

1. **SC-16**: удаление `SKIP_*`-байпасов — нужен стенд с поднятым `vpn-gateway` (тесты держатся на них).
2. **SC-09/SC-17 и прочие точечные** находки `CODE_REVIEW_SCANNER.md`, не входящие в Batch 3B.
3. **Внешний интернет не поднят**: живые пробы `web_search`, `nuclei` (сетевые шаблоны), `naabu`/`nmap`
   через WARP невозможны; проверка выполнена на локальных мишенях и моках.
4. **Незакоммиченные изменения чужой работы**: в рабочем дереве остались 16 файлов с mtime `08:44`
   (`api/jobs.py`, `api/server.py`, `scanner_mcp/server.py`, `wrappers/storage.py`,
   `wrappers/validation.py`, `tools/{dns,email_harvest,exiftool,favicon_hash,gitleaks,html_artifacts,
   nmap,registry,service_fingerprint,usql,whois}.py`) — они изменены после коммита `c29d600` не этим
   батчем и в коммит Batch 3B **не включены**; их тесты и линтеры проходят вместе с Batch 3B.
5. **Пересбор образа `scanner`** — код Batch 3B в образ ещё не попал (см. §6): нужен
   `docker compose build scanner` + перезапуск, иначе production-контейнер работает на коде Batch 3A.

## 6. Состояние хоста после Batch 3B

Образ `browser-browser:latest` пересобран (правка `browser/entrypoint.sh`), контейнер `browser`
перезапущен — `healthy`. Образ `scanner-scanner:latest` **не пересобран** (создан ~3 часа назад, до
Batch 3B): в контейнере `scanner` смонтирован только `./scanner/data -> /opt/data`, а код попадает в
образ через `COPY tools/wrappers/api/configs/tests/scanner_mcp` (`Dockerfile:304-309`). Поэтому живые
пробы Batch 3B выполнялись после `docker cp` изменённых файлов в работающий контейнер; при перезапуске
`scanner` без пересборки `/opt/scanner` откатится к коду образа Batch 3A. Контейнеры `scanner`,
`searxng`, `browser` — `healthy`. Пробная мишень (`python3 /tmp/srv.py` на `127.0.0.1:8099`) и её
артефакты в `/tmp` контейнера `scanner` удалены, процесс остановлен. Временный worktree `/tmp/b3bcheck`
удалён (`git worktree list` — только основной). Сети и volumes не менялись.

---

# FIX_LOG — Batch 4 (квоты/браузер/регрессия + синхронизация документации, пересбор образа)

Дата: 2026-12-01 (UTC). Диапазон: `wrappers/quotas.py`, `tools/{email_breach_check,browser,gitleaks}.py`,
`scanner/Dockerfile`, `tests/test_security_gates.py`, `AGENTS.md`, `readme_*.md`, `docs_kb/`,
`data/skills/infrastructure/*/references/`.

## 1. Итог

| Пункт | Результат |
| --- | --- |
| Код | 4 файла: ключ квоты `hibp` → `xposedornot`, политика WebRTC в Chromium, сохранение диагностики на 4xx/5xx, уточнение docstring gitleaks |
| Регрессия | **+8 тестов** (`55 → 63`), все проходят внутри образа |
| Документация | `AGENTS.md`, 5 `readme_*.md`, 2 reference-а скиллов, 10 файлов `docs_kb/` + `INDEX.md` |
| Образ | `scanner-scanner:latest` пересобран (`fe39de0fa2f3`, 3.05 GB), тесты внутри образа — `63 passed` |
| MCP-контракт | `@mcp.tool()` — **70** (без изменений signatures) |
| Линтеры | `ruff` — чисто; `pyright` (изменённые файлы) — 0 errors; `yamllint` (compose+policy) — чисто; `shellcheck` (5 core-скриптов) — чисто; `hadolint scanner/Dockerfile` — чисто |

## 2. Что изменено по существу

### 2.1. Ключ квоты назван по реальному бэкенду (SC-15, продолжение)

`wrappers/quotas.py`: `"hibp"` → `"xposedornot"` (`limit 100/day`, `min_interval 1.0`);
`tools/email_breach_check.py`: `QUOTA_SERVICE = "xposedornot"`.

Причина: `email_breach_check` ходит в `api.xposedornot.com`, а не в `api.haveibeenpwned.com`;
`hibp` — род операций, а не бэкенд. Имя сервиса попадает в вывод `api_limits`, поэтому
«чистый» ответ по ключу `hibp` вводил в заблуждение при планировании бюджета. Список квот:
`censys`, `virustotal`, `abuseipdb`, `urlscan`, `otx`, `circl`, `abuse_ch`, `xposedornot`.

### 2.2. Chromium: более строгая политика WebRTC (SC-13)

`tools/browser.py`: `--force-webrtc-ip-handling-policy=default_public_interface_only` →
`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`.

`default_public_interface_only` всё ещё допускает `local`/`private` ICE-кандидаты (т.е. адреса
`172.30.0.x`/`172.31.0.x` наружу при прямом UDP мимо прокси). `disable_non_proxied_udp` запрещает
UDP-кандидаты вне прокси — утечка реального адреса контейнера через WebRTC исключается. Флаг
принимается browserless 2.64.4 (проверено живым `POST /content?launch=…` при поднятом
`vpn-gateway`: ответ цели пришёл, `X-Response-Code` корректный, ошибок запуска Chromium в логе
`browser` нет).

### 2.3. `browser_fetch`: диагностика на страницах блокировок (BR-03, продолжение)

`tools/browser.py`: константа `MAX_ERROR_HTML_CHARS = 4000`; при `overall != "success"` в ответ
добавляются `html_preview` (первые 4000 символов сырого HTML) и `html_preview_truncated`.

Раньше при 403/404/500 вырезались `http_status`+`title`+HTML целиком и оставалась только
текстовая выжимка: в ней нет `cf-ray`, `data-captcha`, классов WAF — отличить «цель жива, но
закрыта антиботом» от «цель мертва» было нельзя. Статус обёртки (`success`/`error`/`blocked`) и
`error = "Target responded HTTP <code>"` сохранены как раньше.

### 2.4. gitleaks: уточнение формулировки о `detect`

`tools/gitleaks.py` (docstring `_build_command`): убрана неточная формулировка «`detect --source`
удалён». Замер в образе: `detect` **не удалён**, а скрыт из `gitleaks -h`; на не-git цели он даёт
`0 commits scanned / no leaks found` при **rc=0** — ложный негатив. Режим в обёртке выбирается по
наличию `.git` (`git`/`dir`), с откатом на `dir` при сбое git-режима — поведение не менялось.

### 2.5. `scanner/Dockerfile`: конфиг-контракт внутри образа

Добавлены `COPY docker-compose.yml` и `COPY .env.example` в `/opt/scanner`. Нужно, чтобы
регрессионный гейт конфигурации (SC-10/SC-12/SC-16: `SCANNER_API_HOST=127.0.0.1`, отсутствие
`SKIP_VPN_*` в манифесте, fail-closed `VPN_API_TOKEN`) проверялся **в образе**, а не только на хосте.
В файлах только `${VAR}`-плейсхолдеры — секретов нет (инвариант №5).

### 2.6. Регрессионные тесты (`scanner/tests/test_security_gates.py`, +8)

| Тест | Что держит |
| --- | --- |
| `test_batch4_gitleaks_dir_mode_on_non_git_tree_strips_raw_secret` | реальным бинарником: не-git цель → `scan_mode == "dir"`, секрет найден и замаскирован |
| `test_batch4_policy_requires_vpn_for_every_network_tool` | `configs/policy.yaml`: у каждого сетевого инструмента требуется VPN-гейт |
| `test_batch4_compose_binds_api_to_loopback_and_keeps_vpn_gates` | compose: `SCANNER_API_HOST=127.0.0.1`, `VPN_API_TOKEN` без дефолта, нет `SKIP_VPN_*` |
| `test_batch4_httpx_restores_sni_and_reports_probe_errors` | `httpx`: `-sni` возвращается, ошибки пробов не молчат |
| `test_batch4_ffuf_adds_sni_only_when_fuzz_absent_from_hostname` | `ffuf`: `-sni` только когда подстановка не ломает fuzz-хост |
| `test_batch4_jobs_retention_keeps_active_jobs_with_old_mtime` | retention `api/jobs.py` не выкидывает активные задачи с древним mtime |
| `test_batch4_quota_key_matches_real_breach_backend` | ключ квоты `xposedornot` и в `SERVICE_CONFIGS`, и в `QUOTA_SERVICE` |
| `test_batch4_browser_keeps_diagnostics_on_waf_and_error_pages` | `http_status`/`title`/`html_preview` сохраняются на 4xx/5xx |

## 3. Проверки (Definition of Done)

```text
# внутри пересобранного образа (без volume-монтирования кода)
$ docker run --rm --entrypoint /opt/venv/bin/python3 scanner-scanner:latest \
    -m pytest /opt/scanner/tests/test_security_gates.py -q
63 passed in 1.71s

# то же в работающем контейнере (код через docker cp) — 63 passed

$ ruff check scanner/                      → All checks passed!
$ pyright <5 изменённых .py>               → 0 errors, 0 warnings
$ yamllint -c .yamllint <все *.yml/*.yaml> → чисто для compose/policy/runbooks Batch 4
$ shellcheck bootstrap-networks.sh browser/entrypoint.sh scanner/start-scanner.sh
             searxng/start-searxng.sh vpn-gateway/scripts/entrypoint.sh   → чисто
$ hadolint scanner/Dockerfile              → чисто
$ python3 -c '…@mcp.tool()…'               → 70
$ docker compose build                     → Image scanner-scanner Built (fe39de0fa2f3)
```

## 4. Отклонения и замечания

1. **`SKIP_VPN_ROUTE_CHECK` / `SKIP_VPN_TOKEN_CHECK` оставлены в коде** (по согласованию): на них
   держатся тесты, не требующие поднятого шлюза. Ограничение зафиксировано документально
   (`AGENTS.md`, `readme_scanner.md`) и машинно: тест запрещает появление этих переменных в
   `scanner/docker-compose.yml`.
2. **Формулировка про gitleaks `detect` в коде была неточной** — исправлена (см. §2.4); поведение
   обёртки не менялось.
3. **`yamllint` — 3 предсуществующие ошибки** (`new-line-at-end-of-file`) в
   `scanner/configs/runbooks/{delta-watch,domain-baseline,ip-triage}.yaml`: файлы не входили в
   Batch 4, не трогал.
4. **`shellcheck` — warnings только в скилловых скриптах**
   (`…/scripts/bench_all.sh`: SC2034/SC2129, `setup-warp-split.sh`: SC1090/SC2153) — вне объёма батча.
5. **`hermes` не поднимается без секретов**: `docker compose config` в `hermes/` падает на
   отсутствующем `hermes/data/.env` (в репозитории только `.env.example`). Раскладка `Data/` vs
   `./data` из старого замера `docs_kb` исправлена — запись про неё обновлена.
6. **`vpn-gateway` не запущен** (`Exited (0) 4 hours ago`) — живые внешние пробы в конце батча
   недоступны (`POST /content` → 500 от browserless). Все пробы флагов Chromium и `X-Response-Code`
   выполнены ранее, пока шлюз был поднят; остальное закрыто моками и локальными мишенями.
7. **Работающий контейнер `scanner` остался на старом образе** (`e71d444e278e`), новый — `fe39de0fa2f3`.
   Пересоздание контейнера требует `VPN_API_TOKEN` (в `scanner/.env` его нет; сборка выполнялась с
   одноразовым плейсхолдером для интерполяции compose, в образ он не попадает). Действие требует
   подтверждения: при другом токене авторизация `scanner → vpn-gateway` разъедется.

## 5. Состояние хоста после Batch 4

Образ `scanner-scanner:latest` пересобран (`fe39de0fa2f3`, 3.05 GB, 2026-12-01), в него попали код
Batch 3B/4 и конфиг-манифесты (`/opt/scanner/docker-compose.yml`, `/opt/scanner/.env.example`).
Контейнеры `scanner`, `searxng`, `browser` — `healthy` (в `docker ps`), `vpn-gateway` — остановлен
оператором. Сети и volumes не менялись; `bootstrap-networks.sh` не запускался. Временные файлы
проб — в `/tmp` хоста (`b4_browser_flag.py`, `b4_build.log`, `head_tests.py`), артефактов внутри
контейнеров не осталось. Незакоммиченными до Batch 4 оставались только файлы этого батча
(25 файлов, `git status` перед коммитом).
