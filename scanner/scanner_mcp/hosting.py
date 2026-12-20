#!/usr/bin/env python3
"""P0.2: авто-резолв bind-адреса MCP (:8081) по подсети сети `hermes-scanner`.

MCP (:8081) должен слушать ТОЛЬКО выделенную сеть hermes-scanner
(172.18.0.0/16 в проде): vpn-internal (172.30.0.0/24) — доверенный, но не
needed-контур (browser/searxng оттуда MCP не вызывают), и бинд 0.0.0.0
открывал бы /mcp без аутентификации всему vpn-internal.

IP не хардкодим: `ipv4_address:` в docker-compose.yml ломает старт, если
сеть `hermes-scanner` когда-нибудь создана без явного `--subnet`. Вместо
этого start-scanner.sh вызывает :func:`resolve_mcp_host` и экспортирует
результат в SCANNER_MCP_HOST перед запуском scanner_mcp.server.

Модуль НАМЕРЕННО не импортирует mcp (тот есть только в контейнерном venv):
его должен мочь импортировать start-scanner.sh до setpriv и тесты на хосте.
"""

from __future__ import annotations

import ipaddress
import os
import subprocess
import sys

DEFAULT_BIND_SUBNET = "172.18.0.0/16"
FALLBACK_HOST = "0.0.0.0"


def _warn(message: str) -> None:
    # Диагностика — ТОЛЬКО в stderr: stdout зарезервирован под результат
    # resolve_mcp_host() (start-scanner.sh перехватывает его через $()).
    print(f"[scanner-init] WARN: {message}", file=sys.stderr)


def _ipv4_interfaces(addr_output: str) -> list[ipaddress.IPv4Interface]:
    """Разбор вывода `ip -4 -o addr show` в список IPv4-интерфейсов."""
    interfaces: list[ipaddress.IPv4Interface] = []
    for line in addr_output.splitlines():
        parts = line.split()
        for idx, token in enumerate(parts):
            if token != "inet" or idx + 1 >= len(parts):
                continue
            try:
                interface = ipaddress.ip_interface(parts[idx + 1])
            except ValueError:
                continue
            if isinstance(interface, ipaddress.IPv4Interface):
                interfaces.append(interface)
    return interfaces


def resolve_mcp_host(bind_subnet: str = DEFAULT_BIND_SUBNET, addr_output: str | None = None) -> str:
    """IPv4 контейнера из `bind_subnet` либо безопасный fallback 0.0.0.0.

    * `addr_output` — готовый вывод `ip -4 -o addr show` (для тестов);
      None — выполнить `ip -4 -o addr show` через subprocess.
    * При любой ошибке (нет интерфейса в подсети, недоступен `ip`, мусор в
      SCANNER_MCP_BIND_SUBNET) — fallback на 0.0.0.0 с явным WARN в stderr:
      контейнер не должен падать на нестандартной топологии, но открытие
      MCP на все интерфейсы всегда loudly видно в логах.
    """
    try:
        network = ipaddress.ip_network(str(bind_subnet).strip(), strict=False)
    except ValueError:
        _warn(f"invalid SCANNER_MCP_BIND_SUBNET {bind_subnet!r}; falling back to {FALLBACK_HOST}")
        return FALLBACK_HOST

    if addr_output is None:
        try:
            completed = subprocess.run(
                ["ip", "-4", "-o", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            addr_output = completed.stdout or ""
        except Exception as exc:  # noqa: BLE001 — fallback важнее причины
            _warn(f"cannot read interface addresses ({exc}); falling back to {FALLBACK_HOST}")
            return FALLBACK_HOST

    for interface in _ipv4_interfaces(addr_output):
        if interface.ip.version != 4 or interface.ip.is_loopback:
            continue
        if interface.ip in network:
            print(f"[scanner-init] MCP bind host: {interface.ip} (subnet {network})", file=sys.stderr)
            return str(interface.ip)

    _warn(f"no local IPv4 in {network}; falling back to {FALLBACK_HOST} (MCP :8081 stays open on all interfaces)")
    return FALLBACK_HOST


if __name__ == "__main__":
    # CLI-точка входа для start-scanner.sh: `python3 -m scanner_mcp.hosting`.
    # Никаких `python3 -c "..."` с вложенными кавычками — они рвали внешний
    # одинарно-кавыченный `bash -c '...'` блок setpriv (Batch 20B live-деплой).
    print(resolve_mcp_host(os.environ.get("SCANNER_MCP_BIND_SUBNET", DEFAULT_BIND_SUBNET)))
