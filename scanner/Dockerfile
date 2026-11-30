FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# ------------------------------------------------------------
# Versions
# ------------------------------------------------------------

ARG FINDOMAIN_VERSION=10.0.1
ARG SUBFINDER_VERSION=v2.17.0
ARG HTTPX_VERSION=v1.12.0
ARG DNSX_VERSION=v1.3.1
ARG NAABU_VERSION=v2.7.0
ARG KATANA_VERSION=v1.8.0
ARG GOBUSTER_VERSION=v3.8.2
ARG NUCLEI_VERSION=v3.11.1
ARG USQL_VERSION=0.21.6
ARG JARM_GO_VERSION=0.0.7
ARG FFUF_VERSION=2.3.0
ARG GITLEAKS_VERSION=8.30.1


# ------------------------------------------------------------
# Base system (bzip2 added for usql tar.bz2 extraction)
# ------------------------------------------------------------

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    ca-certificates \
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

RUN /opt/venv/bin/pip install --no-cache-dir "mcp[cli]>=1.28,<2"

RUN pip install --no-cache-dir --upgrade \
    pip \
    setuptools \
    wheel \
    pyyaml \
    mmh3 \
    pytest \
    wafw00f && \
    ln -sf /opt/venv/bin/wafw00f /opt/tools/bin/wafw00f


# ------------------------------------------------------------
# testssl.sh
# ------------------------------------------------------------

RUN git clone \
    --depth 1 \
    https://github.com/drwetter/testssl.sh.git \
    /opt/tools/testssl && \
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
# Copy scanner framework
# ------------------------------------------------------------

COPY api /opt/scanner/api
COPY configs /opt/scanner/configs
COPY wrappers /opt/scanner/wrappers
COPY tools /opt/scanner/tools
COPY tests /opt/scanner/tests
COPY scanner_mcp /opt/scanner/scanner_mcp


# ------------------------------------------------------------
# Bulletproof Tool verification
# ------------------------------------------------------------

RUN set -u; \
    echo "=== Checking Installed Tools ==="; \
    TOOLS="theHarvester findomain subfinder httpx dnsx naabu katana gobuster nuclei nmap usql jarm jarmscan ffuf gitleaks wafw00f testssl exiftool"; \
    for tool in $TOOLS; do \
        if command -v "$tool" >/dev/null 2>&1 || [ -x "/opt/tools/bin/$tool" ]; then \
            echo "[OK] Tool found: $tool"; \
        else \
            echo "[FAIL] Missing executable for: $tool"; \
            exit 1; \
        fi; \
    done; \
    echo "=== ALL TOOLS VERIFIED SUCCESSFULLY ==="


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

COPY start-scanner.sh /usr/local/bin/start-scanner.sh

RUN chmod 755 /usr/local/bin/start-scanner.sh

WORKDIR /opt/scanner

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/health >/dev/null || exit 1

CMD ["/usr/local/bin/start-scanner.sh"]