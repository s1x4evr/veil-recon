#!/usr/bin/env bash
# install.sh — единый идемпотентный инсталлятор контура scanner/work.
#
# Режимы:
#   ./install.sh | --init    установка зависимостей (Docker), preparation .env, сети
#   ./install.sh --up        pre-flight + build/up всего стека + smoke-test
#   ./install.sh --check     только проверка готовности (read-only, ничего не меняет)
#   ./install.sh --down      остановка всех compose-стеков в обратном порядке
#   ./install.sh --help      справка
#
# Идемпотентность: повторный запуск любого режима безопасен — существующие .env
# не перезаписываются, секреты не перегенерируются, bootstrap-networks.sh сам
# приводит сети к ожидаемому состоянию.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

# Порядок поднятия (зависимости: scanner/searxng/browser → vpn-gateway; hermes → scanner)
UP_ORDER=(vpn-gateway scanner searxng browser hermes)

# Сервисы с .env.example: "<каталог>|<путь к example>"
ENV_SERVICES=(
    "vpn-gateway|vpn-gateway/.env.example"
    "scanner|scanner/.env.example"
    "searxng|searxng/.env.example"
    "hermes|hermes/data/.env.example"
)
if [ ! -f hermes/egress-proxy/allowlist ]; then
  cp hermes/egress-proxy/allowlist.example hermes/egress-proxy/allowlist
fi
# --- вывод -------------------------------------------------------------------
if [ -t 1 ]; then
    C_RED=$'\033[31m'; C_GRN=$'\033[32m'; C_YEL=$'\033[33m'
    C_CYN=$'\033[36m'; C_BLD=$'\033[1m'; C_RST=$'\033[0m'
else
    C_RED=""; C_GRN=""; C_YEL=""; C_CYN=""; C_BLD=""; C_RST=""
fi
info() { echo "${C_CYN}[install]${C_RST} $*"; }
ok()   { echo "${C_GRN}  ✔${C_RST} $*"; }
warn() { echo "${C_YEL}  ⚠${C_RST} $*"; }
err()  { echo "${C_RED}[install] FATAL:${C_RST} $*" >&2; }
die()  { err "$*"; exit 1; }

# --- sudo ---------------------------------------------------------------------
if [ "$(id -u)" -eq 0 ]; then
    SUDO=()
elif command -v sudo >/dev/null 2>&1; then
    SUDO=(sudo)
else
    SUDO=()
fi
have_sudo() { [ "$(id -u)" -eq 0 ] || command -v sudo >/dev/null 2>&1; }

compose() { # compose <каталог> <аргументы...>
    local dir="$1"; shift
    (cd "$REPO_ROOT/$dir" && docker compose "$@")
}

container_health() { # container_health <имя> -> running|healthy|starting|exited|...
    docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$1" 2>/dev/null || echo "missing"
}

# --- .env helpers --------------------------------------------------------------
env_file_for() { # <каталог сервиса> -> путь к .env
    case "$1" in
        hermes) echo "$REPO_ROOT/hermes/data/.env" ;;
        *)      echo "$REPO_ROOT/$1/.env" ;;
    esac
}

get_env_val() { # <файл> <ключ> -> значение (пусто, если нет)
    local file="$1" key="$2"
    [ -f "$file" ] || return 0
    grep -E "^${key}=" "$file" | tail -1 | cut -d= -f2- | sed 's/^["'']//; s/["'']$//' || true
}

is_placeholder() { # <значение> -> 0 если пустое или плейсхолдер
    local v="${1//[$' \t\r\n']/}"
    [ -z "$v" ] && return 0
    shopt -s nocasematch
    [[ "$v" == changeme* || "$v" == *changeme* ]]
    local rc=$?
    shopt -u nocasematch
    return $rc
}

set_env_val() { # <файл> <ключ> <значение> — идемпотентная запись в .env (chmod 600)
    local file="$1" key="$2" val="$3"
    touch "$file"
    chmod 600 "$file"
    if grep -qE "^${key}=" "$file"; then
        # escape `|` и `&` не нужен для hex-токенов, но на всякий случай заменяем только |
        val="${val//|/}"
        sed -i "s|^${key}=.*|${key}=${val}|" "$file"
    else
        echo "${key}=${val}" >> "$file"
    fi
}

# --- проверки окружения --------------------------------------------------------
check_docker_installed() {
    command -v docker >/dev/null 2>&1 || { err "docker не установлен"; return 1; }
    docker compose version >/dev/null 2>&1 || { err "плагин docker compose недоступен"; return 1; }
}

check_profiles() { # >=1 *.conf в vpn-gateway/data/profiles/
    local n
    n=$(find "$REPO_ROOT/vpn-gateway/data/profiles" -maxdepth 1 -name '*.conf' 2>/dev/null | wc -l)
    [ "$n" -ge 1 ]
}

check_required_env() { # без записи на диск; печатает причины
    local rc=0 val_a val_b
    local f_vg f_sc f_sx f_hm
    f_vg="$(env_file_for vpn-gateway)"
    f_sc="$(env_file_for scanner)"
    f_sx="$(env_file_for searxng)"
    f_hm="$(env_file_for hermes)"

    if [ ! -f "$f_vg" ]; then warn "нет $f_vg (запусти ./install.sh --init)"; rc=1;
    elif is_placeholder "$(get_env_val "$f_vg" VPN_API_TOKEN)"; then
        warn "vpn-gateway/.env: VPN_API_TOKEN пуст/плейсхолдер"; rc=1; fi

    if [ ! -f "$f_sc" ]; then warn "нет $f_sc (запусти ./install.sh --init)"; rc=1;
    elif is_placeholder "$(get_env_val "$f_sc" VPN_API_TOKEN)"; then
        warn "scanner/.env: VPN_API_TOKEN пуст/плейсхолдер"; rc=1; fi

    if [ -f "$f_vg" ] && [ -f "$f_sc" ]; then
        val_a="$(get_env_val "$f_vg" VPN_API_TOKEN)"
        val_b="$(get_env_val "$f_sc" VPN_API_TOKEN)"
        if [ -n "$val_a" ] && [ "$val_a" != "$val_b" ]; then
            warn "VPN_API_TOKEN в vpn-gateway/.env и scanner/.env не совпадает"; rc=1
        fi
    fi

    if [ ! -f "$f_sx" ]; then warn "нет $f_sx (запусти ./install.sh --init)"; rc=1;
    elif is_placeholder "$(get_env_val "$f_sx" SEARXNG_SECRET)"; then
        warn "searxng/.env: SEARXNG_SECRET пуст/плейсхолдер"; rc=1; fi

    # hermes: env_file обязателен для `docker compose config`; ключи могут быть пустыми
    if [ -f "$REPO_ROOT/hermes/docker-compose.yml" ] && [ ! -f "$f_hm" ]; then
        warn "нет $f_hm (запусти ./install.sh --init)"; rc=1
    fi
    return $rc
}

check_networks() { # read-only проверка сетей через bootstrap-networks.sh --check
    [ -x "$REPO_ROOT/bootstrap-networks.sh" ] || [ -f "$REPO_ROOT/bootstrap-networks.sh" ] || {
        warn "bootstrap-networks.sh отсутствует — пропускаю проверку сетей"; return 0; }
    if ! check_docker_installed; then
        warn "docker недоступен — проверку сетей пропускаю"; return 0
    fi
    if ! docker info >/dev/null 2>&1; then
        warn "docker daemon недоступен — проверку сетей пропускаю (нужен root/docker-группа)"; return 0
    fi
    if ! "${SUDO[@]}" "$REPO_ROOT/bootstrap-networks.sh" --check >/dev/null 2>&1; then
        warn "bootstrap-networks.sh --check: сети не соответствуют спецификации"; return 1
    fi
    return 0
}

# --- режимы --------------------------------------------------------------------
cmd_help() {
    cat <<'EOF'
install.sh — инсталлятор контура scanner/work (vpn-gateway, scanner, searxng, browser, hermes)

Использование:
  ./install.sh            то же, что --init
  ./install.sh --init     установка Docker + зависимостей, подготовка .env и сетей
  ./install.sh --up       pre-flight проверки, сборка и запуск стека, smoke-test
  ./install.sh --check    проверка готовности (read-only: Docker, сети, .env, профили)
  ./install.sh --down     остановка всех compose-стеков (обратный порядок)
  ./install.sh --help     эта справка

Порядок первого запуска:
  1. ./install.sh --init
  2. положить AmneziaWG *.conf в vpn-gateway/data/profiles/
  3. заполнить hermes/data/.env (ключи LLM/Telegram) — опционально
  4. ./install.sh --up
EOF
}

cmd_check() {
    info "проверка готовности (read-only)"
    local rc=0

    if check_docker_installed; then ok "docker + compose plugin установлены"
    else err "docker/compose не установлены — запусти --init"; rc=1; fi

    if docker info >/dev/null 2>&1; then ok "docker daemon доступен"
    else warn "docker daemon недоступен"; rc=1; fi

    if check_networks; then ok "docker-сети соответствуют спецификации"
    else rc=1; fi

    if [ -f "$REPO_ROOT/bootstrap-networks.sh" ]; then
        ok "bootstrap-networks.sh на месте"
    else
        warn "bootstrap-networks.sh не найден"; rc=1
    fi

    if check_required_env; then ok ".env и обязательные переменные заполнены"
    else rc=1; fi

    if check_profiles; then ok "в vpn-gateway/data/profiles/ есть *.conf"
    else
        warn "в vpn-gateway/data/profiles/ нет ни одного *.conf — положи профиль AmneziaWG"; rc=1
    fi

    echo
    if [ "$rc" -eq 0 ]; then
        echo "${C_GRN}${C_BLD}Всё готово: можно запускать ./install.sh --up${C_RST}"
    else
        echo "${C_RED}${C_BLD}Есть незакрытые пункты (см. выше)${C_RST}"
    fi
    return $rc
}

cmd_init() {
    info "режим --init: зависимости и окружение"

    # 1. базовые утилиты
    local missing_pkgs=()
    for c in curl openssl git; do
        command -v "$c" >/dev/null 2>&1 || missing_pkgs+=("$c")
    done
    if [ "${#missing_pkgs[@]}" -gt 0 ]; then
        have_sudo || die "нужен sudo для установки: ${missing_pkgs[*]}"
        info "устанавливаю пакеты: ${missing_pkgs[*]}"
        "${SUDO[@]}" apt-get update -qq
        DEBIAN_FRONTEND=noninteractive "${SUDO[@]}" apt-get install -y -qq "${missing_pkgs[@]}"
    fi
    ok "curl / openssl / git"

    # 2. Docker Engine + compose plugin
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        ok "docker уже установлен"
    else
        have_sudo || die "нужен sudo для установки Docker"
        info "устанавливаю Docker Engine (get.docker.com)"
        curl -fsSL https://get.docker.com | "${SUDO[@]}" sh
        "${SUDO[@]}" systemctl enable --now docker.service
        ok "docker.service включён и запущен"
    fi

    # группа docker → текущий пользователь
    if ! id -nG "$USER" 2>/dev/null | tr ' ' '\n' | grep -qx docker; then
        if have_sudo; then
            "${SUDO[@]}" usermod -aG docker "$USER"
            warn "пользователь $USER добавлен в группу docker — нужен re-login (или 'newgrp docker')"
        else
            warn "добавь себя в группу docker вручную: sudo usermod -aG docker $USER"
        fi
    else
        ok "пользователь $USER в группе docker"
    fi

    # 3. bootstrap-сети
    if [ -f "$REPO_ROOT/bootstrap-networks.sh" ]; then
        chmod +x "$REPO_ROOT/bootstrap-networks.sh"
        if docker info >/dev/null 2>&1 || have_sudo; then
            info "создаю docker-сети и volumes (bootstrap-networks.sh)"
            "${SUDO[@]}" "$REPO_ROOT/bootstrap-networks.sh"
            ok "сети готовы"
        else
            warn "docker daemon недоступен — запусти bootstrap-networks.sh после входа в группу docker"
        fi
    else
        warn "bootstrap-networks.sh не найден — пропускаю"
    fi

    # 4. .env из .env.example (существующие НЕ трогаем)
    local entry dir example target
    for entry in "${ENV_SERVICES[@]}"; do
        dir="${entry%%|*}"; example="$REPO_ROOT/${entry##*|}"
        target="$(env_file_for "$dir")"
        [ -f "$example" ] || { warn "нет $example — пропускаю $dir"; continue; }
        if [ -f "$target" ]; then
            ok "$target уже существует — не перезаписываю"
        else
            mkdir -p "$(dirname "$target")"
            install -m 600 /dev/null "$target"
            cp "$example" "$target"
            chmod 600 "$target"
            ok "создан $target (600) из ${entry##*|}"
        fi
    done

    # 5. автогенерация секретов (только для пустых/плейсхолдерных значений)
    local f_vg f_sc f_sx tok
    f_vg="$(env_file_for vpn-gateway)"
    f_sc="$(env_file_for scanner)"
    f_sx="$(env_file_for searxng)"

    if is_placeholder "$(get_env_val "$f_vg" VPN_API_TOKEN)" \
        || is_placeholder "$(get_env_val "$f_sc" VPN_API_TOKEN)"; then
        tok="$(openssl rand -hex 32)"
        set_env_val "$f_vg" VPN_API_TOKEN "$tok"
        set_env_val "$f_sc" VPN_API_TOKEN "$tok"
        ok "сгенерирован общий VPN_API_TOKEN → vpn-gateway/.env + scanner/.env"
    else
        ok "VPN_API_TOKEN уже задан — не трогаю"
    fi

    if is_placeholder "$(get_env_val "$f_sx" SEARXNG_SECRET)"; then
        set_env_val "$f_sx" SEARXNG_SECRET "$(openssl rand -hex 32)"
        ok "сгенерирован SEARXNG_SECRET → searxng/.env"
    else
        ok "SEARXNG_SECRET уже задан — не трогаю"
    fi

    # 6. каталог профилей
    mkdir -p "$REPO_ROOT/vpn-gateway/data/profiles"
    chmod 700 "$REPO_ROOT/vpn-gateway/data/profiles"
    ok "vpn-gateway/data/profiles/ готов"

    # 7. чек-лист ручных действий
    echo
    echo "${C_BLD}${C_CYN}═══ Что осталось сделать вручную ═══${C_RST}"
    echo " ${C_YEL}1.${C_RST} Положить AmneziaWG-профили (*.conf) в: ${C_BLD}vpn-gateway/data/profiles/${C_RST}"
    echo " ${C_YEL}2.${C_RST} Заполнить ключи провайдеров/Telegram в: ${C_BLD}hermes/data/.env${C_RST}"
    echo "    (OPENROUTER_API_KEY, TELEGRAM_BOT_TOKEN, TELEGRAM_OWNER_ID, ...)"
    echo " ${C_YEL}3.${C_RST} Опционально: OSINT-ключи в ${C_BLD}scanner/.env${C_RST}"
    echo "    (VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, OTX_API_KEY, ...)"
    echo
    echo "${C_GRN}${C_BLD}Затем запусти:${C_RST} ./install.sh --up"
}

wait_healthy() { # wait_healthy <контейнер> <секунды>
    local name="$1" timeout="${2:-60}" waited=0
    info "ожидание healthy: $name (до ${timeout}s)"
    while [ "$waited" -lt "$timeout" ]; do
        local st
        st="$(container_health "$name")"
        case "$st" in
            healthy) ok "$name: healthy"; return 0 ;;
            running) # контейнер без healthcheck — считаем готовым
                if ! docker inspect -f '{{if .State.Health}}yes{{end}}' "$name" 2>/dev/null | grep -q yes; then
                    ok "$name: running (без healthcheck)"; return 0
                fi ;;
            exited|dead|missing)
                err "$name: статус '$st' — стек не поднялся. Логи: (cd $name && docker compose logs)"; return 1 ;;
        esac
        sleep 3; waited=$((waited + 3))
    done
    err "$name: не стал healthy за ${timeout}s (последний статус: $(container_health "$name"))"
    return 1
}

cmd_up() {
    info "режим --up: pre-flight"

    check_docker_installed || die "docker/compose недоступны — запусти ./install.sh --init"
    docker info >/dev/null 2>&1 || die "docker daemon недоступен (нужна группа docker / re-login)"

    local rc=0
    check_profiles || { err "нет ни одного *.conf в vpn-gateway/data/profiles/"; rc=1; }
    check_required_env || rc=1
    check_networks || rc=1
    [ "$rc" -eq 0 ] || die "pre-flight не пройден — исправь пункты выше и повтори --up"
    ok "pre-flight пройден"

    local dir
    for dir in "${UP_ORDER[@]}"; do
        [ -f "$REPO_ROOT/$dir/docker-compose.yml" ] || { warn "$dir: docker-compose.yml не найден — пропускаю"; continue; }
        info "поднимаю $dir ..."
        compose "$dir" up -d --build
        # vpn-gateway — критичен для всего контура: остальные сервисы стартуют
        # только после того, как шлюз стал healthy (иначе scanner/browser не
        # достучатся до DNS/маршрута шлюза).
        if [ "$dir" = "vpn-gateway" ]; then
            wait_healthy vpn-gateway 60 || die "vpn-gateway не healthy — дальнейший запуск бессмыслен"
        fi
    done

    # smoke-test: дожидаемся готовности контейнеров с HEALTHCHECK (сразу после
    # up -d у них статус starting — мгновенная проверка дала бы ложный failed)
    echo
    echo "${C_BLD}${C_CYN}═══ Smoke-test ═══${C_RST}"
    local failed=0
    for dir in "${UP_ORDER[@]}"; do
        [ -f "$REPO_ROOT/$dir/docker-compose.yml" ] || continue
        if [ "$dir" = "vpn-gateway" ]; then
            # уже проверен wait_healthy при старте — только констатируем статус
            local st
            st="$(container_health "$dir")"
            if [ "$st" = "healthy" ] || [ "$st" = "running" ]; then
                ok "$dir: $st"
            else
                err "$dir: $st"; failed=1
            fi
        else
            wait_healthy "$dir" 45 || failed=1
        fi
    done

    if [ "$failed" -eq 0 ] && [ -f "$REPO_ROOT/vpn-gateway/docker-compose.yml" ]; then
        local health_json exit_ip
        health_json="$(docker exec vpn-gateway curl -fsS http://127.0.0.1:8085/health 2>/dev/null || true)"
        exit_ip="$(echo "$health_json" | sed -n 's/.*"exit_ip":"\([^"]*\)".*/\1/p')"
        if [ -n "$exit_ip" ]; then
            ok "vpn-gateway exit-IP: ${C_BLD}${exit_ip}${C_RST}"
        else
            warn "vpn-gateway /health без exit_ip (туннель ещё поднимается? проверь: docker exec vpn-gateway curl -s http://127.0.0.1:8085/health)"
        fi
    fi

    echo
    if [ "$failed" -eq 0 ]; then
        echo "${C_GRN}${C_BLD}Стек поднят.${C_RST}"
    else
        echo "${C_RED}${C_BLD}Стек поднят не полностью — смотри вывод выше и 'docker compose logs'.${C_RST}"
        return 1
    fi
}

cmd_down() {
    info "режим --down: остановка стеков (обратный порядок)"
    if ! check_docker_installed; then
        warn "docker недоступен — нечего останавливать"; return 0
    fi
    local dir i
    for ((i = ${#UP_ORDER[@]} - 1; i >= 0; i--)); do
        dir="${UP_ORDER[$i]}"
        if [ -f "$REPO_ROOT/$dir/docker-compose.yml" ]; then
            info "останавливаю $dir ..."
            compose "$dir" down || warn "$dir: down вернул ошибку (возможно, уже остановлен)"
        fi
    done
    ok "все стеки остановлены"
}

# --- entrypoint ----------------------------------------------------------------
case "${1:---init}" in
    --init)   cmd_init ;;
    --up)     cmd_up ;;
    --check)  cmd_check ;;
    --down)   cmd_down ;;
    --help|-h) cmd_help ;;
    "")       cmd_init ;;
    *)        err "неизвестный режим: $1"; cmd_help; exit 2 ;;
esac
