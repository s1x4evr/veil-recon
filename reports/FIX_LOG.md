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
- `cap_drop: ALL` + `cap_add: NET_ADMIN, NET_RAW, MODULE, SETUID, SETGID` (последние две — для `user=` у dnsmasq).
- `VPN_API_TOKEN: "${VPN_API_TOKEN:?…}"` — fail-closed на уровне compose.
- `VPN_SERVICE_HOSTS` (VG-08), `mem_limit: 128m`, `cpus: 0.5`, `pids_limit: 128`.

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

Batch 2 — `scanner/` (по `reports/CODE_REVIEW_INFRA.md`): не запускался.
