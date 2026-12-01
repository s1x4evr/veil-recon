# DOCKER_VERIFY — живая E2E-верификация контура (Stage 5)

Дата: 2026-12-01, 11:30–12:15 UTC. Хост: Ubuntu 24.04, Docker Compose.
Все проверки выполнены в живую на пересозданных контейнерах, без заглушек.

## 0. Итог

| Область | Результат |
|---|---|
| Секреты в Git | ✅ `.env`, `*.conf` (AmneziaWG), `confirm.db` — ignored, в истории нет |
| Линты | ✅ ruff, yamllint, shellcheck, hadolint (только стилистические DL-warnings) |
| Регрессия безопасности | ✅ 63/63 (`test_security_gates.py` в контейнере) |
| MCP-контракт | ✅ 70 инструментов, порт 8081; 8080 наружу закрыт (SC-12) |
| E2E через WARP | ✅ curl/browser_fetch/httpx/katana/wafw00f/web_search/dns/dnsx/whois/crtsh |
| Переключение профилей | ✅ `awg_swe_no_WARP.conf` (warp=off) → L3 (naabu/nmap) → возврат WARP |
| Найденные баги | 3, все исправлены и закоммичены (см. §5) |

## 1. Предварительные проверки

- `git check-ignore` подтверждает: `scanner/.env`, `vpn-gateway/.env`, `vpn-gateway/data/gateway_profiles/*.conf`, `*.db` не трекаются; `git log --all` по этим путям пуст.
- YAML-линт ранбуков: добавлены завершающие переводы строк в `scanner/configs/runbooks/*.yaml` — коммит `bb5c3f8`.
- `bootstrap-networks.sh --check`: все 4 сети и volume соответствуют спецификации
  (`vpn-gate_vpn-internal 172.30.0.0/24 internal=true`, `vpn-gate_vpn-egress 172.31.0.0/24`, `hermes-scanner 172.18.0.0/16 internal=true`, `hermes_default 172.19.0.0/16`).

## 2. Пересоздание стека

`docker compose up -d --build` после `down`; порядок: сети → vpn-gateway → scanner → searxng → browser.

| Контейнер | Статус | Image ID |
|---|---|---|
| vpn-gateway | healthy | `3dada52c0bb4` |
| scanner | healthy | `fe39de0fa2f3` (эталонный ID подтверждён) |
| searxng | healthy | `7d1e975e820c` |
| browser | healthy | `a6bdee1e3eab` |

## 3. Сеть и безопасность

- **DNS контура:** из `scanner` имена `scanner/searxng/browser` → `172.30.0.3/.4/.10` (resolv `172.30.0.2`).
- **Kill-switch DNS:** `dig 127.0.0.1.nip.io` через dnsmasq — пустой ответ (`stop-dns-rebind`); через обёртку `dns` — `records: []`.
- **SC-12:** с хоста `172.30.0.3:8080` — connection refused/timeout (не публикуется), `:8081` — MCP `tools/list` = **70 инструментов**.
- **Внутренние healthchecks:** `searxng:8080/healthz` 200, `browser:3000/json/version` 200.
- **Регрессия:** `docker exec scanner /opt/venv/bin/python3 -m pytest /opt/scanner/tests/test_security_gates.py` → **63 passed**.

## 4. Живой E2E (через REST `/execute`, профиль `awg_swe_WARP.conf`)

| Инструмент | Цель | Результат |
|---|---|---|
| `vpn_ctl status/list` | — | active=`awg_swe_WARP.conf`, tunnel up, 2 профиля |
| `curl` | `https://1.1.1.1/cdn-cgi/trace` | `warp=on`, `ip=104.28.225.221`, `colo=ARN` |
| `browser_fetch` | trace | HTTP 200, текст: `warp=on`, `ip=104.28.225.221`; ошибок запуска Chromium нет (флаг `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` в логе browser подтверждён) |
| `browser_fetch` | `https://example.com` | 200, `pinning_applied=true`, `pinned_ip=104.20.23.154`, title «Example Domain» |
| `browser_fetch` | `…/nonexistent-verify-404` | `http_status=404`, `html_preview` 1990 байт (не пустой) |
| `httpx` | `https://example.com` | `status_code=200`, TLS1.3, `sni=example.com`, соединение на pinned IP; `mismatched=true` — ожидаемый артефакт IP-pinning (сертификат CN=example.com к URL-хосту-IP) |
| `katana` (depth 1) | example.com | 2 endpoint, все 200, TLS-ошибок нет, pinning применён |
| `wafw00f` | example.com | Cloudflare (Cloudflare Inc.), rc=0 |
| `web_search` | «example domain» | 10 результатов; `google cse` активен и отдаёт (проверено `engines=google cse` — 20 результатов); `yandex` деградировал: `parsing error / Document is empty` (yandex отдаёт пустой ответ из-под WARP); `duckduckgo` — CAPTCHA |
| `dns` | `127.0.0.1.nip.io` / `example.com` | `[]` / `172.66.147.243, 104.20.23.154` |
| `dnsx` | example.com | A/AAAA/MX/SOA через внешние резолверы (1.0.0.1, 8.8.8.8, …) через туннель |
| `whois` | example.com | registrar/abuse_email/events присутствуют |
| `crtsh` | example.com | count=9 (провайдер `certspotter`, crt.sh — фолбэк по дизайну `tools/crtsh.py`) |
| `ffuf_status` | невалидный job_id | `Invalid job_id format.` — валидация работает |

## 5. Найденные баги и фиксы

### BUG-1: `vpn-gateway` не читал профили (Permission denied)
Профилы на хосте принадлежали `ubuntu:ubuntu 0600`; в контейнере root без `CAP_DAC_OVERRIDE`
(`cap_drop: ALL`) не мог их открыть. Фикс хоста: `chown root:root *.conf` (файлы git-ignored,
в репозиторий не попадают). Операторская заметка: при переносе профилей на другой хост — тот же `chown`.

### BUG-2: туннель не поднимался (`awg-quick` abort)
`net.ipv6.conf.all.disable_ipv6=1` в sysctls конфликтовал с `AllowedIPs = ::/0` в профилях:
`ip -6 route add ::/0 dev wg0` падал с «IPv6 is disabled on this device».
Фикс: `disable_ipv6=0` в `vpn-gateway/docker-compose.yml`, fail-fast проверка в `entrypoint.sh`.
Коммит `41a8315`. Защита от IPv6-утечек не пострадала: `::/0` маршрутизируется только через `wg0`.

### BUG-3: egress клиентов резался на хосте (DOCKER-INTERNAL)
Симптом: контейнеры healthy, туннель up, но любой внешний запрос из `scanner` — таймаут;
FORWARD-счётчики шлюза нулевые. Причина: для `internal: true` сети Docker добавляет хостовые
правила `! -d 172.30.0.0/24 -i BR -j DROP` и парное `! -s 172.30.0.0/24 -o BR -j DROP` —
bridged-кадры до veth шлюза не доходили. Фикс: `bootstrap-networks.sh` идемпотентно управляет
цепочкой `DOCKER-USER` (имена `br-*` выводятся от ID сети, устаревшие правила вычищаются;
`--check` валидирует, exit 1 при отсутствии). Правила строго внутримостовые
(`-i BR -o BR -s SUBNET ! -d SUBNET` и `-i BR -o BR ! -s SUBNET -d SUBNET`) — см. §5.1.
Коммит `e546a96`. X-01 сохраняется: единственный путь наружу — сам `vpn-gateway`.

### 5.1. Уточнение к BUG-3: scope правил DOCKER-USER (follow-up)

Первая версия (e546a96) была слишком широкой: `-i BR ! -d SUBNET -j ACCEPT` без `-o BR`
принимала трафик с внутреннего моста на любые интерфейсы хоста (в т.ч. форвардинг на мосты
`vpn-gate_vpn-egress` и `hermes_default` в обход `DOCKER-ISOLATION`), а парное правило на
возврат (`-o BR --ctstate RELATED,ESTABLISHED`) не ограничивало вход. Исправлено на строго
внутримостовую пару:

```text
-A DOCKER-USER -i BR -o BR -s 172.30.0.0/24 ! -d 172.30.0.0/24 -j ACCEPT
-A DOCKER-USER -i BR -o BR ! -s 172.30.0.0/24 -d 172.30.0.0/24 -j ACCEPT
```

Скрипт явно удаляет legacy-пару (с `--ctstate` / без `-o BR`) перед установкой новой.
Проверено в живую: `warp=on` сохраняется (счётчики правил растут), доступ из `scanner`
к `172.19.0.1` и `172.31.0.1` — таймаут (rc=28); изоляцию держат и kill-switch шлюза
(default-route клиентов — `172.30.0.2`), и новый scope: правила физически не могут
сматчить `out != BR`, межмостовый форвардинг через хост исключён структурно.

## 6. Переключение профилей и L3

1. `vpn_ctl switch awg_swe_no_WARP.conf` без токена → `confirmation_required`, выдан одноразовый `CNF-…` (TTL 300 с).
2. Повтор с `--confirm-token` → success, healthy, `exit_ip=193.148.59.163`.
3. `curl trace` → **`warp=off`**, `ip=193.148.59.163` (чистый AmneziaWG-выход).
4. `naabu scanme.nmap.org web` (job `8bf59e96…`, `egress_requirement: no_WARP`) → finished, `open_ports=[80]`, 2.97 с.
5. `nmap services scanme.nmap.org 80,443` (job `105e6277…`) → finished: `80/tcp open http Apache httpd 2.4.7`, `443/tcp closed`.
6. Gate-проверка: `nmap os …` без токена → `confirmation_required` (агрессивные профили гейтируются).
7. Возврат на `awg_swe_WARP.conf` (token-flow) → `warp=on`, `ip=104.28.225.221`; все контейнеры healthy.

## 7. Сверка с эталоном `~/scanner/2026_11_30`

- Readme-файлы в `work/` умышленно обнованы относительно эталпа (новые env-переменные VG-09/VG-14, `VPN_SERVICE_HOSTS`, детали compose) — расхождения ожидаемые.
- Актуализировано по итогам живых фиксов: `readme_vpn_gateway.md` (IPv6 включён + обоснование) и `readme_all.md` (требование `DOCKER-USER` для internal-сети с роутер-контейнером).
- `scanner` image `fe39de0fa2f3` совпадает с ожидаемым из сборочного отчёта.

## 8. Остаточные наблюдения (не блокеры)

- `yandex` в SearXNG стабильно деградирует из-под WARP («Document is empty») — движок можно отключить в следующей итерации.
- `duckduckgo` — CAPTCHA через WARP-IP (ожидаемо для shared-egress).
- `browser_fetch` сообщает `tls_verification: disabled` (browserless запускается с `acceptInsecureCerts: true`) — зафиксировано как есть, отдельного требования не было.
- `httpx` при IP-pinning помечает сертификат `mismatched=true` (URL-хост = IP); SNI корректен.
