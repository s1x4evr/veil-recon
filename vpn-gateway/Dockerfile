# --- Stage 1: Build AmneziaWG (userspace daemon & tools) ---
FROM golang:bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    make \
    gcc \
    libc6-dev \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-go.git /tmp/amneziawg-go \
    && cd /tmp/amneziawg-go \
    && make \
    && install -m 755 amneziawg-go /usr/local/bin/amneziawg-go

RUN git clone --depth 1 https://github.com/amnezia-vpn/amneziawg-tools.git /tmp/amneziawg-tools \
    && cd /tmp/amneziawg-tools/src \
    && make \
    && make install

# --- Stage 2: Minimal Runtime Image ---
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    WG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-go

RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 \
    iptables \
    nftables \
    dnsmasq \
    iputils-ping \
    curl \
    tcpdump \
    ca-certificates \
    python3 \
    python3-fastapi \
    python3-uvicorn \
    python3-httpx \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /usr/local/bin/amneziawg-go /usr/local/bin/amneziawg-go
COPY --from=builder /usr/bin/awg /usr/bin/awg
COPY --from=builder /usr/bin/awg-quick /usr/bin/awg-quick

RUN mkdir -p /etc/amnezia/profiles /var/lib/amnezia /run/amnezia /app

COPY scripts/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY app/vpn_daemon.py /app/vpn_daemon.py
COPY app/vpnctl.py /app/vpnctl.py

RUN chmod +x /usr/local/bin/entrypoint.sh /app/vpnctl.py \
    && ln -s /app/vpnctl.py /usr/local/bin/vpnctl

HEALTHCHECK --interval=20s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${VPN_API_PORT:-8085}/health || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]