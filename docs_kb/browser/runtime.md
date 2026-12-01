# browser — фактический состав образа (runtime probe)

**Источник:** сборка `browser-browser:latest` из `browser/Dockerfile` + живой запуск в
`vpn-gate_vpn-internal` (IP `172.30.0.10`) с теми же caps, что в compose + HTTP-пробы.

## 1. База и версии

| Пункт | Факт |
| --- | --- |
| Базовый образ | `ghcr.io/browserless/chromium:latest` |
| Наш слой | `apt-get install iproute2`, `COPY entrypoint.sh`, `ENTRYPOINT ["/entrypoint.sh"]` |
| Node | **v26.13.1** (`node -v` = `v26.13.1`; env `NODE_VERSION=v26.13.1`, `NVM_DIR=/usr/src/.nvm`) |
| Пакет | `@browserless.io/browserless` **2.64.4**, лицензия **SSPL**, `type: module`, `bin/browserless.js` |
| Chromium | **159.0.8154.6** (из `/json/version`: `Browser: Chrome/159.0.8154.6`) |
| V8 / WebKit | `V8-Version: 15.9.128.1`, `WebKit-Version: 537.36 (@98a2592026af8d673b9fa83b626ac68bdf4ae78a)` |
| CDP | `Protocol-Version: 1.3`, `webSocketDebuggerUrl: ws://0.0.0.0:3000/` |
| User-Agent по умолчанию | `Mozilla/5.0 (X11; Linux x86_64) ... HeadlessChrome/159.0.0.0 Safari/537.36` |
| Playwright-бинарники | `PLAYWRIGHT_BROWSERS_PATH=/usr/local/bin/playwright-browsers` → `chromium-1255`, `chromium_headless_shell-1255`, `ffmpeg-1011`, `ffmpeg-1013` |
| `PUPPETEER_SKIP_DOWNLOAD` | `true` (env образа) |
| Отдельного `chromium` в PATH | ❌ нет (`command -v chromium` пусто) — только playwright-дерево |
| `python3` | ❌ нет |
| `curl`, `wget` | ✅ есть (healthcheck использует `curl -fsS http://127.0.0.1:3000/json/version`) |
| `dumb-init` | `/usr/bin/dumb-init` (PID 1 обёртка) |
| Runtimes-юзер | `blessuser` **uid=999** (groups `audio`, `video`), запуск через `su -s /bin/bash blessuser -c "… dumb-init -- node build/index.js"` |
| Workdir / host / port | `/usr/src/app`, `HOST=0.0.0.0`, `PORT=3000`, `NODE_ENV=production`, `TZ=America/Los_Angeles` |

## 2. Entrypoint (`browser/entrypoint.sh`)

```bash
VPN_GATEWAY="172.30.0.2"
VPN_INTERFACE="$(ip route get "$VPN_GATEWAY" | awk '…dev…')"
[ -z "$VPN_INTERFACE" ] && { echo "ERROR: Cannot reach $VPN_GATEWAY!"; exit 1; }
ip route replace default via "$VPN_GATEWAY" dev "$VPN_INTERFACE"
cat > /etc/resolv.conf <<EOF
nameserver 172.30.0.2
options ndots:0
EOF
export PATH="/usr/local/bin:/usr/src/app/node_modules/.bin:$PATH"
exec su -s /bin/bash blessuser -c "export PATH='$PATH'; exec /usr/bin/dumb-init -- node build/index.js"
```

⚠️ Без `NET_ADMIN` и без достижимого `172.30.0.2` контейнер **не стартует** (`exit 1` /
`RTNETLINK answers: Operation not permitted`) — это ожидаемое поведение при запуске вне сети
`vpn-gate_vpn-internal`.

## 3. compose-конфиг (`browser/docker-compose.yml`)

| Пункт | Значение |
| --- | --- |
| `container_name` | `browser` |
| `dns` | `172.30.0.2` |
| `cap_drop: ALL` + `cap_add` | `NET_ADMIN, SETUID, SETGID` |
| `security_opt` | `no-new-privileges:true` (добавлено в Batch 3B, BR-05) |
| `shm_size` / `mem_limit` | `512mb` / `1280m` |
| `ports` | не заданы (доступ только из `vpn-gate_vpn-internal`) |
| healthcheck | `curl -fsS http://127.0.0.1:3000/json/version`, 30s/5s/3, `start_period: 15s` |
| network | `vpn-internal` (external `vpn-gate_vpn-internal`), `172.30.0.10` |

## 4. Мёртвые переменные окружения (закрыто в Batch 3B, BR-04)

Изначально (состояние до фикса) проверено подменой значений и чтением `GET /config?token=…`:

| Env в compose (было) | Эффект (было) |
| --- | --- |
| `MAX_CONCURRENT_SESSIONS=2` | ✅ применялся → `"concurrent": 2` (при `=3` → `3`) |
| `CONNECTION_TIMEOUT=30000` | ✅ применялся → `"timeout": 12345` при проверке другим значением |
| `MAX_QUEUE_LENGTH=5` | ❌ **не применялся**: `"queued"` оставалось **10** (в browserless v2 имя — `QUEUED`) |
| `REJECT_UNAUTHORIZED`, `ENABLE_DEBUGGER`, `DEFAULT_BLOCK_ADS`, `DEFAULT_STEALTH`, `DEFAULT_LAUNCH_ARGS` | ❌ не отражались в `/config` (имена времён browserless v1) |

**Что сделано:** `MAX_CONCURRENT_SESSIONS`→`CONCURRENT`, `MAX_QUEUE_LENGTH`→`QUEUED`,
`CONNECTION_TIMEOUT`→`TIMEOUT`; удалены `REJECT_UNAUTHORIZED`, `ENABLE_DEBUGGER`,
`DEFAULT_BLOCK_ADS`, `DEFAULT_STEALTH`, `DEFAULT_LAUNCH_ARGS` (набор флагов задаётся
per-request в `launch.args` из `scanner/tools/browser.py`).

**Замер после пересборки (2026-12-01, живой `GET /config`):** `"concurrent": 2`, `"queued": 5`,
`"timeout": 30000` — переменные применяются.

Дефолты browserless 2.64.4 из `/config`: `allowCORS: false`, `allowFileProtocol: false`,
`allowGetCalls: false`, `concurrent: 10`, `queued: 10`, `timeout: 30000`, `retries: 5`,
`maxCPU: 99`, `maxMemory: 99`, `data: /tmp/browserless-data-dirs`,
`metricsJSONPath: /tmp/browserless-metrics.json`, `token: null`, `debug: "browserless*,-**:verbose"`.

## 5. См. также

`docs_kb/browser/api.md` — маршруты и проверенные коды ответов browserless.
