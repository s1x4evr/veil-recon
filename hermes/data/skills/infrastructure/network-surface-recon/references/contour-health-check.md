# Pitfalls контура `scanner` (`v1.30.0` / `fix×8`)

## 1. Актуальные сигнатуры вызова
- `naabu`, `naabu_status`, `nuclei_audit`, `nuclei_status`, `subfinder`, `subfinder_status`, `gobuster`, `gobuster_status`, `ffuf_status`, `testssl_status` — принимают `args=[...]`.
- `nuclei_audit` — позиционно: `args=[target_url, "tech,ssl,headers"]` (без CLI-флагов `-tags`).
- `nmap` — именованные `profile`, `target`, опционально `ports`, `mode`, `confirm_token`; опрос через `nmap_status(job_id="...")`.
- `service_fingerprint` — именованные `host` и `ports` (через запятую).
- `dnsx` — именованный `domain`; `doh_dns` — `domain` и `record_type` (`A|AAAA|MX|TXT|NS|CNAME|SOA`, возвращает raw-ответ Cloudflare DoH без фильтрации приватных IP).
- `gateway_switch(profile, confirm_token=None)` и `gateway_rotate(confirm_token=None)` — только именованные параметры (без `args`).

## 2. Питфолл: сканирование портов и сырой TCP через Cloudflare WARP
Профили с выходом через WARP (`warp=on`, выход в `104.28.x.x`) терминально принимают TCP `SYN` на пограничном PoP и отвечают ранним `SYN-ACK`, а также блокируют не-HTTP порты (`25`, `445`, прямые порты СУБД):
- `naabu` через WARP возвращает десятки фантомных открытых портов (при `>50` портах `naabu_status` добавляет предупреждение `warning`).
- **Порядок переключения окна:**
  1. Вызвать `gateway_profiles()` (получить актуальный список профилей и их статус, не полагаясь на захардкоженные имена).
  2. Переключить шлюз на чистый L3-профиль **без WARP** (имя — из `gateway_profiles()`, не хардкодить) через `gateway_switch(profile="<имя no-WARP-профиля из gateway_profiles()>", confirm_token="CNF-...")`.
  3. Сразу после переключения выполнить `gateway_check()` и `speedtest()` (внеслоевой инструмент): зафиксировать пару `exit_ip` + `Mbps` как подтверждение работоспособности чистого L3-канала перед запуском `naabu`, `nmap`, `usql` или не-HTTP проверок в `service_fingerprint` / `network(action="check")`.
  4. После завершения активной фазы вернуть базовый WARP-профиль и повторно выполнить `gateway_check()` + `speedtest()` для подтверждения восстановления WARP-канала.

## 3. Прочие особенности контура
- **Каталог артефактов `/opt/data/uploads`:** домашняя директория сканера (`/opt/data/scanner/home`) и рабочие каталоги лежат в смонтированном томе `./data` → `/opt/data`. Файлы с хоста для `exiftool` и `gitleaks` нужно помещать строго в `./data/uploads/...` (`/opt/data/uploads/...`): разрешённые корни в коде — `/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools` (`exiftool`) и `/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner` (`gitleaks`); `/tmp` и любые иные подкаталоги `/opt/data/...` отклоняются с `Path escapes allowed directories`.
- **`nuclei_audit`:** при IP-пиннинге передаёт и `-H Host: <domain>`, и `-sni <domain>` (для корректного виртуального хостинга по HTTPS). При достижении `worker_timeout` фиксирует статус `"partial"` и сохраняет уже собранные находки.
- **Жизненный цикл контура (после `docker compose down`):** все четыре сети объявлены `external: true` — `vpn-gate_vpn-internal` (`172.30.0.0/24`, `internal`), `vpn-gate_vpn-egress` (`172.31.0.0/24`), `hermes-scanner` (`172.18.0.0/16`, `internal`), `hermes_default` (`172.19.0.0/16`). Их создаёт `bash bootstrap-networks.sh` (идемпотентен, флаги `--check` / `--recreate`, вывод `PLAN` / `APPLIED` / `VERIFY`). Порядок запуска: `bootstrap-networks.sh` → `cd vpn-gateway && docker compose up -d` → `cd scanner && docker compose up -d --build` → `cd searxng && docker compose up -d` → `cd browser && docker compose up -d`. Ручной `docker network connect` не требуется и только маскирует отсутствие сети; `vpn-gate_vpn-internal` и `hermes-scanner` обязаны оставаться `internal: true`, иначе контейнеры получают прямой egress в обход шлюза.
- **Доступ к REST API `scanner`:** контейнерный REST API слушает `127.0.0.1:8080` (`SCANNER_API_HOST`); наружу из контейнера торчит только MCP `:8081`. Хостовый проброс `127.0.0.1:18080:8080` в `scanner/docker-compose.yml` закомментирован — раскрывать только для локальной отладки.
- **VPN-гард и токен шлюза:** `VPN_API_TOKEN` обязателен в `scanner/.env` и `vpn-gateway/.env` (compose с `:?` отказывается стартовать без него); `EXPECTED_VPN_GATEWAY` задаёт ожидаемый адрес туннельного интерфейса, `VPN_GATEWAY_IP` — адрес API шлюза во внутренней сети. Байпасы `SKIP_VPN_ROUTE_CHECK` / `SKIP_VPN_TOKEN_CHECK` существуют **только** для регрессионных тестов: в `scanner/docker-compose.yml` и `scanner/.env` их быть не должно, иначе падение туннеля остаётся незамеченным (см. `AGENTS.md`).
- **Лаг индекса клиента после пересборки контейнера:** если в `tools/list` (`http://scanner:8081/mcp`) все **70** инструментов на месте, а в сессии Hermes часть недоступна — вызывай их напрямую через JSON-RPC (`mcp-server-interaction`) или перезапусти контейнер `hermes`.
- **`asset_snapshot` и `asset_diff`:** `asset_snapshot` отклоняет запись снимка **только** при `status == "error"`; снимок со `status == "rejected"` (отказ в валидации цели/аргументов) проходит в baseline и отравляет дельту. Поэтому перед вызовом проверять, что `status == "success"`, а при `rejected`/`partial`/`blocked_nonpublic` снимок не сохранять. `asset_diff(target=None, include_acknowledged=False, limit=50)` фильтрует `target` по точному совпадению строки (`https://host` ≠ `host`), поэтому для полной сводки событий вызывай `asset_diff()` без `target`, а обработанные события подтверждай через `asset_manage(action="ack", target=..., event_ids=[...])`.

## 4. Снимок контура и команды проверки (2026-12-01)

Снимок — на момент проверки; перед выводом перечитывать команды ниже.

| Контейнер | Образ | Состояние | Примечание |
|---|---|---|---|
| `scanner` | `scanner-scanner:latest` | healthy | `uid=1001`, `CapEff=CapAmb=0x2000` (только `CAP_NET_RAW`), `no-new-privileges:true` |
| `vpn-gateway` | `vpn-gateway-vpn-gateway` | healthy | два профиля: `awg_swe_WARP.conf`, `awg_swe_no_WARP.conf` |
| `searxng` | `searxng/searxng:latest` | healthy | внутренний `:8080` |
| `browser` | `browser-browser` | healthy | Browserless v2, внутренний `:3000` |
| `hermes` | `nousresearch/hermes-agent:latest` | **отсутствует** (`docker ps -a` его не показывает) | агент поднимается отдельно; `HERMES_UID/HERMES_GID=10000` |

Сети (`docker network inspect … --format '{{.Name}} internal={{.Internal}}'`):
`vpn-gate_vpn-internal` `internal=true` `172.30.0.0/24`; `hermes-scanner` `internal=true` `172.18.0.0/16`; `vpn-gate_vpn-egress` `internal=false` `172.31.0.0/24`; `hermes_default` `internal=false` `172.19.0.0/16` (документированное исключение HM-07).

**Правила `DOCKER-USER` (Stage 5).** Точечные исключения для трафика внутри одного моста `vpn-gate_vpn-internal` — иначе `internal: true`-сеть не пропускает боковое движение между контейнерами, и `scanner → searxng/browser` ломается:

```
ACCEPT  all  --  br-<vpn-internal> br-<vpn-internal> !172.30.0.0/24 172.30.0.0/24
ACCEPT  all  --  br-<vpn-internal> br-<vpn-internal>  172.30.0.0/24 !172.30.0.0/24
```

Имя моста (`br-…`) меняется при пересоздании сети — проверять `docker network inspect vpn-gate_vpn-internal -f '{{.Id}}'`, а не запоминать. Правила не должны открывать произвольный transiting-трафик: источник и приёмник ограничены одной сетью.

**Быстрая проверка контура:**

```
docker ps --format '{{.Names}}\t{{.Status}}'
docker network inspect vpn-gate_vpn-internal hermes-scanner hermes_default vpn-gate_vpn-egress \
  --format '{{.Name}} internal={{.Internal}} {{range .IPAM.Config}}{{.Subnet}}{{end}}'
sudo iptables -L DOCKER-USER -n -v --line-numbers
docker exec scanner id -u && docker exec scanner grep -E 'CapEff|CapAmb' /proc/1/status
docker exec scanner /opt/venv/bin/python3 -c 'import ast;t=ast.parse(open("/opt/scanner/scanner_mcp/server.py").read());print(sum(1 for n in ast.walk(t) if isinstance(n,ast.FunctionDef) and any("tool" in ast.dump(d) for d in n.decorator_list)))'
bash bootstrap-networks.sh --check
```

Ожидаемое число инструментов — **70**. Если `bootstrap-networks.sh --check` показывает отсутствующую сеть, поднимать контур только после `bash bootstrap-networks.sh`: compose-файлы объявляют сети `external: true`, и `docker compose up` без них падает.
