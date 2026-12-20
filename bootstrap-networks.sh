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
    # Hermes <-> scanner. Обязана быть internal: иначе default via 172.18.0.1 (X-01).
    # С Batch 12 сеть связывает только hermes и scanner (searxng из неё исключён,
    # а прямой egress у hermes закрыт — см. hermes-egress).
    "hermes-scanner|172.18.0.0/16|172.18.0.1|true"
    # scanner <-> searxng (Batch 12). Заменила совместное нахождение searxng и
    # scanner в hermes-scanner: hermes больше не видит searxng:8080, а scanner
    # продолжает достукиваться до web_search-бэкенда. Обязана быть internal.
    "scanner-searxng|172.21.0.0/16|172.21.0.1|true"
    # Hermes <-> hermes-egress-proxy (Batch 12). Internal: у hermes нет шлюза
    # наружу, единственный путь в интернет — CONNECT-прокси hermes-egress-proxy:3128
    # с allowlist доменов (hermes/egress-proxy). Прямой выход через эту сеть невозможен.
    "hermes-egress|172.22.0.0/16|172.22.0.1|true"
    # Сеть hermes_default УДАЛЕНА спецификацией (Batch 12): она была не-internal и
    # давала hermes прямой нефильтрованный egress (находка self-containment аудита).
    # При выкатке: docker network rm hermes_default, если сеть ещё существует.
)

# Internal-сети, внутри которых живёт роутер-контейнер (vpn-gateway).
# Для них Docker (internal=true) добавляет хостовые правила DOCKER-INTERNAL,
# которые режут BRIDGED кадры за пределы подсети в обе стороны:
#   ! -d SUBNET -i BR -j DROP   (исходящие к роутеру)
#   ! -s SUBNET -o BR -j DROP   (возвратные от роутера)
# Без исключений в DOCKER-USER схема scanner/searxng/browser -> vpn-gateway -> wg0
# не работает: кадры не доходят до veth шлюза. Исключения ЗАПЕРЕНЫ на внутримостовую
# коммутацию (-i BR -o BR): они не должны принимать трафик с моста на другие
# интерфейсы хоста, иначе обходятся DOCKER-ISOLATION и vpn-gateway (прямой доступ
# клиентов в vpn-gate_vpn-egress). Правила идемпотентны; имена br-*
# пересчитываются от ID сети, устаревшие (после --recreate) вычищаются; прежняя
# широкая пара (без -o BR / с --ctstate) удаляется явно.
ROUTED_INTERNALS=("vpn-gate_vpn-internal")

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

# --- DOCKER-USER: исключения для internal-сети с роутер-контейнером ---
IPT=(iptables)
if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
        IPT=(sudo iptables)
    else
        IPT=()
    fi
fi

bridge_of() { echo "br-$(docker network inspect -f '{{.Id}}' "$1" | cut -c1-12)"; }

subnet_of() {
    local spec
    for spec in "${NETWORKS[@]}"; do
        [ "${spec%%|*}" = "$1" ] && { IFS='|' read -r _ subnet _ _ <<< "$spec"; echo "$subnet"; return 0; }
    done
    return 1
}

prune_stale_docker_user() {
    local line br del
    while IFS= read -r line; do
        br="$(grep -oE 'br-[0-9a-f]{12}' <<< "$line" | head -1 || true)"
        [ -z "$br" ] && continue
        ip link show "$br" >/dev/null 2>&1 && continue
        del="${line/-A /-D }"
        # shellcheck disable=SC2086
        read -ra argv <<< "$del"
        if "${IPT[@]}" "${argv[@]}" 2>/dev/null; then
            log "DOCKER-USER: удалено устаревшее правило ($br)"
        fi
    done < <("${IPT[@]}" -S DOCKER-USER 2>/dev/null)
}

# Прежняя (e546a96) пара правил была слишком широкой: без -o BR она принимала
# трафик с внутреннего моста на ЛЮБЫЕ интерфейсы хоста (в т.ч. на мосты
# vpn-gate_vpn-egress и hermes_default в обход DOCKER-ISOLATION) и любой
# established-трафик на внутренний мост. Удаляем её явно перед установкой новой.
remove_legacy_docker_user() {
    local subnet="$1" br="$2"
    "${IPT[@]}" -C DOCKER-USER -i "$br" '!' -d "$subnet" -j ACCEPT 2>/dev/null && {
        "${IPT[@]}" -D DOCKER-USER -i "$br" '!' -d "$subnet" -j ACCEPT &&
            log "DOCKER-USER: удалено legacy-правило egress ($br ! -d $subnet, без -o $br)"
    }
    "${IPT[@]}" -C DOCKER-USER -o "$br" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null && {
        "${IPT[@]}" -D DOCKER-USER -o "$br" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT &&
            log "DOCKER-USER: удалено legacy-правило return ($br established, без -i $br)"
    }
    return 0
}

ensure_docker_user() {
    local name="$1"
    local subnet br
    subnet="$(subnet_of "$name")" || { warn "нет спецификации подсети для $name"; return 1; }
    br="$(bridge_of "$name")"

    if [ "${#IPT[@]}" -eq 0 ]; then
        warn "DOCKER-USER ($name): нет доступа к iptables (нужен root/sudo) — правила не проверены"
        return 0
    fi

    if [ "$MODE" != "check" ]; then
        remove_legacy_docker_user "$subnet" "$br"
    fi

    # Обе пары строго внутримостовые: -i BR -o BR.
    local rc=0
    if ! "${IPT[@]}" -C DOCKER-USER -i "$br" -o "$br" -s "$subnet" '!' -d "$subnet" -j ACCEPT 2>/dev/null; then
        if [ "$MODE" = "check" ]; then
            warn "DOCKER-USER: нет правила egress ($br -i/-o $br, $subnet -> вне подсети) — egress через vpn-gateway будет резаться"
            rc=1
        else
            "${IPT[@]}" -A DOCKER-USER -i "$br" -o "$br" -s "$subnet" '!' -d "$subnet" -j ACCEPT
            log "DOCKER-USER: добавлено правило egress ($br -> $br, src $subnet)"
        fi
    fi
    if ! "${IPT[@]}" -C DOCKER-USER -i "$br" -o "$br" '!' -s "$subnet" -d "$subnet" -j ACCEPT 2>/dev/null; then
        if [ "$MODE" = "check" ]; then
            warn "DOCKER-USER: нет правила return ($br -i/-o $br, извне -> $subnet) — ответы через vpn-gateway будут резаться"
            rc=1
        else
            "${IPT[@]}" -A DOCKER-USER -i "$br" -o "$br" '!' -s "$subnet" -d "$subnet" -j ACCEPT
            log "DOCKER-USER: добавлено правило return ($br -> $br, dst $subnet)"
        fi
    fi
    if [ "$rc" -eq 0 ] && [ "$MODE" != "check" ]; then
        log "ok: DOCKER-USER для $name ($br, intra-bridge)"
    fi
    return $rc
}

rc=0
for spec in "${NETWORKS[@]}"; do
    ensure_network "$spec" || rc=1
done
if [ "${#IPT[@]}" -ne 0 ] && [ "$MODE" != "check" ]; then
    prune_stale_docker_user
fi
for name in "${ROUTED_INTERNALS[@]}"; do
    if net_exists "$name"; then
        ensure_docker_user "$name" || rc=1
    elif [ "$MODE" = "check" ]; then
        warn "network $name отсутствует"
        rc=1
    fi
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
