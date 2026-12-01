#!/bin/bash
# bootstrap-networks.sh — детерминированная подготовка сетей и volumes контура scanner/work.
#
# Все compose-файлы объявляют эти сети как `external: true`, поэтому `docker compose up`
# без предварительного запуска этого скрипта падает (fail-closed), а не создаёт сеть
# со случайным поднетом.
#
#   sudo ./bootstrap-networks.sh             # создать / привести к ожидаемому состоянию
#   sudo ./bootstrap-networks.sh --check     # только проверка (exit 1 при расхождении)
#   sudo ./bootstrap-networks.sh --recreate  # пересоздать сети с неверными параметрами
#                                            #   сначала остановить контейнеры: docker compose down
#                                            #   (--force — совместимый алиас)
#
# Требования: docker CLI, root (или доступ к docker.sock).
set -euo pipefail

MODE="apply"
case "${1:-}" in
    --check) MODE="check" ;;
    --recreate|--force) MODE="recreate" ;;
    "") ;;
    *) echo "usage: $0 [--check|--recreate]" >&2; exit 2 ;;
esac

# name|subnet|gateway|internal
NETWORKS=(
    # VPN-магистраль: клиенты (scanner/searxng/browser) и шлюз. Обязана быть internal —
    # иначе любой контейнер сети получает прямой egress в обход vpn-gateway (X-01).
    "vpn-gate_vpn-internal|172.30.0.0/24|172.30.0.1|true"
    # Собственный egress шлюза к пиру AmneziaWG. Единственная НЕ-internal сеть шлюза.
    "vpn-gate_vpn-egress|172.31.0.0/24|172.31.0.1|false"
    # Hermes <-> scanner/searxng. Обязана быть internal: иначе default via 172.18.0.1 (X-01).
    "hermes-scanner|172.18.0.0/16|172.18.0.1|true"
    # Сеть агента Hermes. Осознанно НЕ internal: Hermes штатно ходит напрямую в LLM-API
    # и Telegram (документированное исключение, HM-07).
    "hermes_default|172.19.0.0/16|172.19.0.1|false"
)

# name|mount|mode
VOLUMES=(
    # Общий каталог обмена Hermes <-> scanner (монтируется в /opt/data/uploads у обоих).
    # mode 1777: uid в контейнерах разные (hermes 10000, scanner 1001).
    "osint-uploads|/mnt|1777"
)

log()  { echo "[bootstrap] $*"; }
warn() { echo "[bootstrap] WARN: $*" >&2; }
die()  { echo "[bootstrap] FATAL: $*" >&2; exit 1; }

docker info >/dev/null 2>&1 || die "docker daemon недоступен (нужен root или docker.sock)"

net_exists()   { docker network inspect "$1" >/dev/null 2>&1; }
net_subnet()   { docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$1"; }
net_gateway()  { docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' "$1"; }
# `internal` — поле Inspect, а не элемент Options: {{index .Options "internal"}} всегда пусто.
net_internal() { docker network inspect -f '{{.Internal}}' "$1"; }

create_network() {
    local name="$1" subnet="$2" gw="$3" internal="$4"
    local args=(docker network create --driver bridge --subnet "$subnet" --gateway "$gw")
    [ "$internal" = "true" ] && args+=(--internal)
    args+=("$name")
    "${args[@]}" >/dev/null
    log "created network $name ($subnet, internal=$internal)"
}

recreate_network() {
    local name="$1" subnet="$2" gw="$3" internal="$4"
    local attached
    attached="$(docker network inspect -f '{{range $k, $v := .Containers}}{{$v.Name}} {{end}}' "$name")"
    if [ -n "${attached// /}" ]; then
        die "к сети $name подключены контейнеры ($attached); сначала выполни 'docker compose down' в их проектах"
    fi
    docker network rm "$name" >/dev/null
    create_network "$name" "$subnet" "$gw" "$internal"
}

ensure_network() {
    local spec="$1"
    IFS='|' read -r name subnet gw internal <<< "$spec"

    if ! net_exists "$name"; then
        if [ "$MODE" = "check" ]; then
            warn "network $name отсутствует"
            return 1
        fi
        create_network "$name" "$subnet" "$gw" "$internal"
        return 0
    fi

    local cur_subnet cur_gw cur_internal rc=0
    cur_subnet="$(net_subnet "$name")"
    cur_gw="$(net_gateway "$name")"
    cur_internal="$(net_internal "$name")"

    if [ "$cur_subnet" != "$subnet" ]; then
        warn "network $name: subnet=$cur_subnet, ожидалось $subnet"
        rc=1
    fi
    if [ -n "$cur_gw" ] && [ "$cur_gw" != "$gw" ]; then
        warn "network $name: gateway=$cur_gw, ожидалось $gw"
        rc=1
    fi
    if [ "$cur_internal" != "$internal" ]; then
        warn "network $name: internal=$cur_internal, ожидалось $internal"
        rc=1
    fi

    if [ "$rc" -eq 0 ]; then
        log "ok: $name ($subnet, internal=$internal)"
        return 0
    fi

    case "$MODE" in
        check) return 1 ;;
        apply) die "network $name не соответствует спецификации; перезапусти с --recreate (после 'docker compose down')" ;;
        recreate) recreate_network "$name" "$subnet" "$gw" "$internal" ;;
    esac
}

ensure_volume() {
    local spec="$1"
    IFS='|' read -r name mount mode <<< "$spec"

    if ! docker volume inspect "$name" >/dev/null 2>&1; then
        if [ "$MODE" = "check" ]; then
            warn "volume $name отсутствует"
            return 1
        fi
        docker volume create "$name" >/dev/null
        log "created volume $name"
    fi

    if [ "$MODE" = "check" ]; then
        log "ok: volume $name"
        return 0
    fi

    # Права 1777 нужны из-за разных UID в контейнерах (hermes 10000, scanner 1001).
    docker run --rm -v "$name:$mount" ubuntu:24.04 \
        sh -c "chmod $mode '$mount' && ls -ld '$mount'" >/dev/null
    log "ok: volume $name (mode $mode)"
}

rc=0
for spec in "${NETWORKS[@]}"; do
    ensure_network "$spec" || rc=1
done
for spec in "${VOLUMES[@]}"; do
    ensure_volume "$spec" || rc=1
done

if [ "$rc" -ne 0 ]; then
    echo "[bootstrap] расхождения найдены (mode=$MODE)" >&2
    exit 1
fi

log "все сети и volumes соответствуют спецификации"
docker network inspect -f '{{.Name}}: {{range .IPAM.Config}}{{.Subnet}}{{end}} internal={{.Internal}}' \
    "${NETWORKS[@]%%|*}"
