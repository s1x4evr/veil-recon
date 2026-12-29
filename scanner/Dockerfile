FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# ------------------------------------------------------------
# Versions
# ------------------------------------------------------------

ARG FINDOMAIN_VERSION=10.0.1
ARG SUBFINDER_VERSION=v2.17.0
ARG HTTPX_VERSION=v1.13.1
ARG DNSX_VERSION=v1.3.1
ARG NAABU_VERSION=v2.8.0
ARG KATANA_VERSION=v1.9.0
ARG GOBUSTER_VERSION=v3.8.2
ARG NUCLEI_VERSION=v3.11.1
ARG USQL_VERSION=0.21.6
ARG JARM_GO_VERSION=0.0.7
ARG FFUF_VERSION=2.3.0
ARG GITLEAKS_VERSION=8.30.1

# SC-18: testssl.sh в upstream НЕ имеет ни одного тега (проверено
# `git ls-remote --tags https://github.com/drwetter/testssl.sh.git` — пусто).
# Есть только ветки `3.2` и `3.3dev`; HEAD `3.3dev` на момент пиннинга:
#   f14f6610b86fa76735ec935a9b9d165e1eec51ee (2026-11-25, PR #3234).
# Пиннинг — полным коммитом, клонирование `--depth 1` по SHA (тега нет).
ARG TESTSSL_REF=f14f6610b86fa76735ec935a9b9d165e1eec51ee

# SC-02: шаблоны nuclei. Тег проверен через `git ls-remote --tags` и список релизов:
# v10.4.7 опубликован 2026-08-03 — ближайший релиз до nuclei v3.11.1 (2026-08-08),
# т.е. совместим с бинарником NUCLEI_VERSION, собранным ниже.
ARG NUCLEI_TEMPLATES_VERSION=v10.5.4

# r3-fix: коммит сборки для scanner_health (/health → build_commit читает
# SCANNER_BUILD_COMMIT из окружения, см. api/server.py). Передаётся через
#   docker compose build --build-arg BUILD_COMMIT=$(git rev-parse --short HEAD)
# Дефолт "dev" — сборка из рабочего дерева без git-контекста.


# ------------------------------------------------------------
# Base system (bzip2 added for usql tar.bz2 extraction)
# ------------------------------------------------------------

# SC-01: bsdextrautils даёт /usr/bin/hexdump — без него testssl.sh падает на старте
#   ("Fatal error: You need to install hexdump for this program to work").
# DL3008: версии apt-пакетов намеренно не зафиксированы (см. reports/FIX_LOG.md,
# раздел Batch 2, «осталось»): base image ubuntu:24.04 + пиннинги pip/бинарников.
# hadolint ignore=DL3008
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    ca-certificates \
    bsdextrautils \
    curl \
    wget \
    git \
    unzip \
    tar \
    bzip2 \
    jq \
    file \
    procps \
    iproute2 \
    iputils-ping \
    dnsutils \
    whois \
    nmap \
    netcat-openbsd \
    libpcap-dev \
    pkg-config \
    tshark \
    build-essential \
    libssl-dev \
    libimage-exiftool-perl \
    python3 \
    python3-pip \
    python3-venv \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*


# ------------------------------------------------------------
# Directory structure
# ------------------------------------------------------------

RUN mkdir -p \
    /opt/tools/bin \
    /opt/tools/config \
    /opt/tools/data \
    /opt/tools/wordlists \
    /opt/tools/logs \
    /opt/scanner

ENV PATH="/opt/tools/bin:${PATH}"


# ------------------------------------------------------------
# Python virtual environment & Python tools
# ------------------------------------------------------------

RUN python3 -m venv /opt/venv

ENV PATH="/opt/venv/bin:${PATH}"

# SC-18 / SC-19: прямые Python-зависимости вынесены в requirements.txt и зафиксированы
# точными версиями, снятыми с рабочего образа scanner-scanner:latest (`pip list`).
# `beautifulsoup4` и `lxml` объявлены явно: раньше bs4 попадал в образ только как
# транзитивная зависимость theHarvester, из-за чего обновление theHarvester ломало
# tools/html_artifacts.py.
COPY requirements.txt /opt/scanner/requirements.txt

RUN /opt/venv/bin/pip install --no-cache-dir --upgrade \
      pip==26.3 \
      setuptools==84.2.1 \
      wheel==0.48.0 && \
    /opt/venv/bin/pip install --no-cache-dir \
      --requirement /opt/scanner/requirements.txt && \
    ln -sf /opt/venv/bin/wafw00f /opt/tools/bin/wafw00f


# ------------------------------------------------------------
# testssl.sh
# ------------------------------------------------------------

# SC-18: клонирование по зафиксированному коммиту (тегов в репозитории нет).
RUN set -eux; \
    git init /opt/tools/testssl; \
    git -C /opt/tools/testssl remote add origin https://github.com/drwetter/testssl.sh.git; \
    git -C /opt/tools/testssl fetch --depth 1 origin "${TESTSSL_REF}"; \
    git -C /opt/tools/testssl checkout --quiet --detach "${TESTSSL_REF}"; \
    test "$(git -C /opt/tools/testssl rev-parse HEAD)" = "${TESTSSL_REF}"; \
    chmod -R 755 /opt/tools/testssl && \
    printf '#!/usr/bin/env bash\nexec /opt/tools/testssl/testssl.sh "$@"\n' > /opt/tools/bin/testssl && \
    chmod 755 /opt/tools/bin/testssl && \
    ln -sf /opt/tools/bin/testssl /opt/tools/bin/testssl.sh


# ------------------------------------------------------------
# theHarvester
# ------------------------------------------------------------

RUN git clone \
    --depth 1 \
    --branch 4.11.1 \
    https://github.com/laramies/theHarvester.git \
    /opt/tools/theHarvester && \
    pip install --no-cache-dir \
    /opt/tools/theHarvester && \
    ln -sf \
    /opt/venv/bin/theHarvester \
    /opt/tools/bin/theHarvester


# ------------------------------------------------------------
# Tools Binary Installation (Findomain, PD tools, Gobuster, usql, jarm-go, ffuf, gitleaks)
# ------------------------------------------------------------

RUN set -eux; \
    dl() { curl -4 -fsSL --retry 5 --retry-delay 2 --connect-timeout 15 --max-time 90 "$1" -o "$2"; }; \
    ARCH="$(dpkg --print-architecture)"; \
    case "${ARCH}" in \
        amd64) \
            PD_ARCH="amd64"; \
            GB_ARCH="x86_64"; \
            FD_ARCH="linux"; \
            USQL_ARCH="amd64"; \
            JARM_ARCH="x86_64"; \
            FFUF_ARCH="amd64"; \
            GL_ARCH="x64" ;; \
        arm64) \
            PD_ARCH="arm64"; \
            GB_ARCH="arm64"; \
            FD_ARCH="armv7"; \
            USQL_ARCH="arm64"; \
            JARM_ARCH="arm64"; \
            FFUF_ARCH="arm64"; \
            GL_ARCH="arm64" ;; \
        *) \
            echo "Unsupported architecture: ${ARCH}"; exit 1 ;; \
    esac; \
    \
    # findomain \
    dl "https://github.com/Findomain/Findomain/releases/download/${FINDOMAIN_VERSION}/findomain-${FD_ARCH}.zip" /tmp/findomain.zip && \
    unzip -q /tmp/findomain.zip -d /tmp/findomain && \
    cp /tmp/findomain/findomain /opt/tools/bin/findomain && \
    \
    # subfinder \
    dl "https://github.com/projectdiscovery/subfinder/releases/download/${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION#v}_linux_${PD_ARCH}.zip" /tmp/subfinder.zip && \
    unzip -q /tmp/subfinder.zip -d /tmp/subfinder && \
    cp /tmp/subfinder/subfinder /opt/tools/bin/subfinder && \
    \
    # httpx \
    dl "https://github.com/projectdiscovery/httpx/releases/download/${HTTPX_VERSION}/httpx_${HTTPX_VERSION#v}_linux_${PD_ARCH}.zip" /tmp/httpx.zip && \
    unzip -q /tmp/httpx.zip -d /tmp/httpx && \
    cp /tmp/httpx/httpx /opt/tools/bin/httpx && \
    \
    # dnsx \
    dl "https://github.com/projectdiscovery/dnsx/releases/download/${DNSX_VERSION}/dnsx_${DNSX_VERSION#v}_linux_${PD_ARCH}.zip" /tmp/dnsx.zip && \
    unzip -q /tmp/dnsx.zip -d /tmp/dnsx && \
    cp /tmp/dnsx/dnsx /opt/tools/bin/dnsx && \
    \
    # naabu \
    dl "https://github.com/projectdiscovery/naabu/releases/download/${NAABU_VERSION}/naabu_${NAABU_VERSION#v}_linux_${PD_ARCH}.zip" /tmp/naabu.zip && \
    unzip -q /tmp/naabu.zip -d /tmp/naabu && \
    cp /tmp/naabu/naabu /opt/tools/bin/naabu && \
    \
    # katana \
    dl "https://github.com/projectdiscovery/katana/releases/download/${KATANA_VERSION}/katana_${KATANA_VERSION#v}_linux_${PD_ARCH}.zip" /tmp/katana.zip && \
    unzip -q /tmp/katana.zip -d /tmp/katana && \
    cp /tmp/katana/katana /opt/tools/bin/katana && \
    \
    # nuclei \
    dl "https://github.com/projectdiscovery/nuclei/releases/download/${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION#v}_linux_${PD_ARCH}.zip" /tmp/nuclei.zip && \
    unzip -q /tmp/nuclei.zip -d /tmp/nuclei && \
    cp /tmp/nuclei/nuclei /opt/tools/bin/nuclei && \
    \
    # gobuster \
    dl "https://github.com/OJ/gobuster/releases/download/${GOBUSTER_VERSION}/gobuster_Linux_${GB_ARCH}.tar.gz" /tmp/gobuster.tar.gz && \
    tar -xzf /tmp/gobuster.tar.gz -C /tmp && \
    cp /tmp/gobuster /opt/tools/bin/gobuster && \
    \
    # ffuf \
    dl "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${FFUF_ARCH}.tar.gz" /tmp/ffuf.tar.gz && \
    tar -xzf /tmp/ffuf.tar.gz -C /tmp && \
    cp /tmp/ffuf /opt/tools/bin/ffuf && \
    \
    # gitleaks \
    dl "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" /tmp/gitleaks.tar.gz && \
    tar -xzf /tmp/gitleaks.tar.gz -C /tmp && \
    cp /tmp/gitleaks /opt/tools/bin/gitleaks && \
    \
    # usql \
    dl "https://github.com/xo/usql/releases/download/v${USQL_VERSION}/usql-${USQL_VERSION}-linux-${USQL_ARCH}.tar.bz2" /tmp/usql.tar.bz2 && \
    tar -xjf /tmp/usql.tar.bz2 -C /tmp && \
    cp /tmp/usql /opt/tools/bin/usql && \
    \
    # jarm-go (jarmscan) \
    dl "https://github.com/hdm/jarm-go/releases/download/v${JARM_GO_VERSION}/jarm-go_${JARM_GO_VERSION}_Linux_${JARM_ARCH}.tar.gz" /tmp/jarm-go.tar.gz && \
    tar -xzf /tmp/jarm-go.tar.gz -C /tmp && \
    cp /tmp/jarmscan /opt/tools/bin/jarmscan && \
    ln -sf /opt/tools/bin/jarmscan /opt/tools/bin/jarm && \
    \
    chmod +x \
    /opt/tools/bin/findomain \
    /opt/tools/bin/subfinder \
    /opt/tools/bin/httpx \
    /opt/tools/bin/dnsx \
    /opt/tools/bin/naabu \
    /opt/tools/bin/katana \
    /opt/tools/bin/nuclei \
    /opt/tools/bin/gobuster \
    /opt/tools/bin/ffuf \
    /opt/tools/bin/gitleaks \
    /opt/tools/bin/usql \
    /opt/tools/bin/jarmscan \
    /opt/tools/bin/jarm && \
    \
    rm -rf \
    /tmp/findomain* \
    /tmp/subfinder* \
    /tmp/httpx* \
    /tmp/dnsx* \
    /tmp/naabu* \
    /tmp/katana* \
    /tmp/nuclei* \
    /tmp/gobuster* \
    /tmp/ffuf* \
    /tmp/gitleaks* \
    /tmp/usql* \
    /tmp/jarm-go* \
    /tmp/jarmscan


# ------------------------------------------------------------
# SecLists wordlists (built-in safe lists for gobuster/ffuf)
# ------------------------------------------------------------

RUN git clone \
    --depth 1 \
    --filter=blob:none \
    --sparse \
    https://github.com/danielmiessler/SecLists.git \
    /opt/tools/wordlists/seclists && \
    git -C /opt/tools/wordlists/seclists sparse-checkout set \
    Discovery/Web-Content Discovery/DNS && \
    rm -rf /opt/tools/wordlists/seclists/.git


# ------------------------------------------------------------
# nuclei templates (SC-02): бинарник nuclei был в образе, а шаблонов не было —
# любая команда давала `[FTL] Could not run nuclei: no templates provided for scan`.
# Шаблоны офлайн: tools/* передают -duc, обновления из сети не требуются.
# .git удаляется — экономия ~25 МБ на слой.
# ------------------------------------------------------------

RUN set -eux; \
    git clone \
      --depth 1 \
      --branch "${NUCLEI_TEMPLATES_VERSION}" \
      https://github.com/projectdiscovery/nuclei-templates.git \
      /opt/tools/nuclei-templates; \
    rm -rf /opt/tools/nuclei-templates/.git; \
    chmod -R a+rX,go-w /opt/tools/nuclei-templates; \
    test -n "$(ls -A /opt/tools/nuclei-templates)"


# ------------------------------------------------------------
# Exploit-DB CSV index (batch 13A: exploit_search, offline)
# ------------------------------------------------------------

# Скачивается один раз при build; рантайм к GitLab не нужен. Проверка
# «id," в заголовке + непустой файл — fail-fast, чтобы образ не уехал
# без индекса (иначе exploit_search падал бы в рантайме).
# Проверка заголовка — строчным префикс-сравнением без пайплайна (нет
# риска SIGPIPE от `head | grep -q`), поэтому достаточно /bin/sh + set -e.
RUN set -eu; \
    mkdir -p /opt/tools/exploitdb; \
    curl -4 -fsSL --retry 5 --retry-delay 2 --max-time 300 \
        "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv" \
        -o /opt/tools/exploitdb/files_exploits.csv; \
    [ -s /opt/tools/exploitdb/files_exploits.csv ]; \
    first_line=$(head -n 1 /opt/tools/exploitdb/files_exploits.csv); \
    case "$first_line" in \
        "id,"*) ;; \
        *) echo "ERROR: unexpected CSV header: $first_line"; exit 1 ;; \
    esac; \
    chmod 644 /opt/tools/exploitdb/files_exploits.csv


# ------------------------------------------------------------
# Copy scanner framework
# ------------------------------------------------------------

COPY api /opt/scanner/api
COPY configs /opt/scanner/configs
COPY storage /opt/scanner/storage
COPY wrappers /opt/scanner/wrappers
COPY tools /opt/scanner/tools
COPY tests /opt/scanner/tests
COPY scanner_mcp /opt/scanner/scanner_mcp

# Batch 4: манифест compose и шаблон .env нужны регрессионному гейту
# tests/test_security_gates.py (SC-10/SC-12/SC-16): контракт конфигурации —
# SCANNER_API_HOST=127.0.0.1, отсутствие SKIP_VPN_* байпасов, fail-closed
# VPN_API_TOKEN — проверяется внутри образа, а не только на хосте.
# Значения в файле — только `${VAR}`-плейсхолдеры, секретов нет (инвариант №5).
COPY docker-compose.yml /opt/scanner/docker-compose.yml
COPY .env.example /opt/scanner/.env.example

# v1.2.6 (D-0): релизная метка для /health и MCP scanner_health.
# Единый источник правды о версии — файл VERSION в корне scanner/.
COPY VERSION /opt/scanner/VERSION


# ------------------------------------------------------------
# Bulletproof Tool verification
# ------------------------------------------------------------

# Проверка сборки закрывает SC-01 (hexdump + реальный запуск testssl), SC-02
# (непустой каталог шаблонов nuclei) и SC-19 (прямые Python-зависимости импортируются).
# pipefail требует bash (DL4006/SC3040) — SHELL возвращается к /bin/sh сразу после слоя,
# чтобы HEALTHCHECK/CMD работали ровно так же, как до правки.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN set -euo pipefail; \
    echo "=== Checking Installed Tools ==="; \
    TOOLS="theHarvester findomain subfinder httpx dnsx naabu katana gobuster nuclei nmap usql jarm jarmscan ffuf gitleaks wafw00f testssl exiftool tshark"; \
    for tool in $TOOLS; do \
        if command -v "$tool" >/dev/null 2>&1 || [ -x "/opt/tools/bin/$tool" ]; then \
            echo "[OK] Tool found: $tool"; \
        else \
            echo "[FAIL] Missing executable for: $tool"; \
            exit 1; \
        fi; \
    done; \
    command -v hexdump >/dev/null 2>&1 || { echo "[FAIL] hexdump is missing (bsdextrautils not installed)"; exit 1; }; \
    hexdump -V >/dev/null; \
    echo "[OK] hexdump: $(hexdump -V 2>&1 | head -n 1)"; \
    /opt/tools/bin/testssl --help >/dev/null 2>&1 \
      || { echo "[FAIL] testssl --help exited non-zero (testssl.sh is broken)"; exit 1; }; \
    echo "[OK] testssl --help"; \
    test -s /opt/tools/exploitdb/files_exploits.csv \
      || { echo "[FAIL] /opt/tools/exploitdb/files_exploits.csv is missing (batch 13A exploit_search)"; exit 1; }; \
    echo "[OK] exploitdb CSV: $(wc -l < /opt/tools/exploitdb/files_exploits.csv) lines"; \
    test -d /opt/tools/nuclei-templates \
      || { echo "[FAIL] /opt/tools/nuclei-templates is missing"; exit 1; }; \
    NUCLEI_TPL_COUNT="$(find /opt/tools/nuclei-templates -type f -name '*.yaml' | wc -l)"; \
    [ "${NUCLEI_TPL_COUNT}" -gt 1000 ] \
      || { echo "[FAIL] nuclei-templates looks empty: ${NUCLEI_TPL_COUNT} yaml files"; exit 1; }; \
    echo "[OK] nuclei-templates: ${NUCLEI_TPL_COUNT} yaml templates"; \
    python3 -c 'import bs4, lxml, mcp, mmh3, pytest, yaml; import wafw00f' >/dev/null || \
      { echo "[FAIL] required python packages are not importable"; exit 1; }; \
    echo "[OK] python deps: bs4 lxml mcp mmh3 pytest yaml wafw00f"; \
    echo "=== ALL TOOLS VERIFIED SUCCESSFULLY ==="


SHELL ["/bin/sh", "-c"]


# ------------------------------------------------------------
# Non-root user & read-only code/policy ownership
# ------------------------------------------------------------

RUN useradd \
    --create-home \
    --shell /bin/bash \
    scanner && \
    chown -R root:root /opt/scanner /opt/venv /opt/tools && \
    chmod -R u+w,go-w,a+rX /opt/scanner /opt/venv /opt/tools && \
    chown -R scanner:scanner /home/scanner


# ------------------------------------------------------------
# Scanner environment
# ------------------------------------------------------------

ENV PYTHONPATH="/opt/scanner:${PYTHONPATH}"

# r3-fix: api/server.py:/health отдаёт os.environ["SCANNER_BUILD_COMMIT"] как
# build_commit; без этой связки поле всегда было пустым.
ARG BUILD_COMMIT=dev
ENV SCANNER_BUILD_COMMIT=${BUILD_COMMIT}

COPY start-scanner.sh /usr/local/bin/start-scanner.sh

RUN chmod 755 /usr/local/bin/start-scanner.sh

WORKDIR /opt/scanner

# DL3025: shell-форма нужна из-за `|| exit 1` — в JSON-форме shebang не нужен,
# но без шелла не работает условие отбоя.
# hadolint ignore=DL3025
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health >/dev/null || exit 1

CMD ["/usr/local/bin/start-scanner.sh"]
