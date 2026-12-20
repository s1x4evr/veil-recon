#!/usr/bin/env python3
"""Batch 10: best-effort авто-ингест результатов dnsx / naabu / httpx в SQLite-граф.

Единая точка входа — :func:`ingest_tool_result` (вызывается из
``wrappers/executor.py`` и ``tools/naabu_status.py``). Маппинг идёт строго
через ``storage.fact_graph.upsert_graph`` — то есть автоматически действуют
allowlist ``ALLOWED_KINDS`` / ``ALLOWED_REL_TYPES``, нормализация регистра
(strip+lowercase) и ``wrappers.redaction.redact_obj`` для meta.

Гарантии:
* всё под ``SCANNER_GRAPH_AUTO_INGEST`` (по умолчанию включено; ``"0"`` → no-op);
* **строго best-effort**: любая ошибка SQLite/валидации логируется как warning и
  не ломает основной ответ инструмента (возврат ``None``);
* без ``run_id`` пишутся только ``entities`` и ``relations`` — фиктивные
  ``scan_runs`` не создаются, чтобы не засорять историю ``graph_diff``
  (осознанные delta-watch прогоны);
* формат значения порта — строка ``"<host>:<port>"`` (Batch 20B P2.1:
  раньше был голый ``"443"``; общий узел порта без привязки к хосту
  склеивал exposes_port/runs_service/serves_cert разных доменов в один
  супер-узел, и graph_query(depth=2) смешивал чужие сервисы и сертификаты).
"""

from __future__ import annotations

import ipaddress
import logging
import os
from typing import Any
from urllib.parse import urlsplit

from storage.fact_graph import MAX_BATCH_ENTITIES, MAX_BATCH_RELATIONS, upsert_graph

logger = logging.getLogger(__name__)

AUTO_INGEST_ENV = "SCANNER_GRAPH_AUTO_INGEST"

SUPPORTED_TOOLS = frozenset({"dnsx", "naabu", "httpx"})


def _enabled() -> bool:
    return os.environ.get(AUTO_INGEST_ENV, "1").strip().lower() not in {"0", "false", "no", "off"}


def _is_ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(str(value).strip().strip("[]"))
        return True
    except ValueError:
        return False


def _host_kind(value: str) -> str:
    return "ip" if _is_ip(value) else "domain"


def _result_target(tool_name: str, result: dict) -> str:
    """Цель прогона (для опционального run_id): domain/target из результата."""
    for key in ("domain", "target"):
        value = result.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().lower()
    return ""


def _result_root_host(tool_name: str, result: dict) -> str:
    if tool_name == "httpx":
        target = str(result.get("target") or "").strip()
        if target.startswith(("http://", "https://")):
            return (urlsplit(target).hostname or "").strip().lower()
        return target.strip().lower()
    return _result_target(tool_name, result)


# ============================================================
# Маппинг по инструментам
# ============================================================


def _map_dnsx(result: dict) -> tuple[list, list]:
    """host + IP из A/AAAA → ``domain``/``subdomain`` ``resolves_to`` ``ip``."""
    domain = str(result.get("domain") or "").strip().lower()
    entities: list[dict] = []
    relations: list[dict] = []

    if domain:
        entities.append({"kind": "domain", "value": domain})

    records = result.get("records")
    if not isinstance(records, list):
        return entities, relations

    for record in records:
        if not isinstance(record, dict):
            continue
        host = str(record.get("host") or record.get("subdomain") or domain).strip().lower()
        if not host:
            continue
        if host == domain:
            kind = "domain"
        elif domain and host.endswith(f".{domain}"):
            kind = "subdomain"
        else:
            kind = "domain"
        if host != domain:
            entities.append({"kind": kind, "value": host})

        for key in ("a", "aaaa"):
            addresses = record.get(key)
            if not isinstance(addresses, list):
                continue
            for raw_ip in addresses:
                ip_value = str(raw_ip).strip()
                if not ip_value:
                    continue
                entities.append({"kind": "ip", "value": ip_value})
                relations.append(
                    {
                        "src_kind": kind,
                        "src_value": host,
                        "rel_type": "resolves_to",
                        "dst_kind": "ip",
                        "dst_value": ip_value,
                        "source_tool": "dnsx",
                        "confidence": "confirmed",
                    }
                )

    return entities, relations


def _map_naabu(result: dict) -> tuple[list, list]:
    """Открытые порты → ``ip``/``domain`` ``exposes_port`` ``port`` (значение — строка)."""
    target = _result_root_host("naabu", result)
    entities: list[dict] = []
    relations: list[dict] = []
    if not target:
        return entities, relations

    kind = _host_kind(target)
    entities.append({"kind": kind, "value": target})

    ports = result.get("open_ports")
    if not isinstance(ports, list):
        ports = result.get("ports")
    # Batch 21.6: ответ СТАРТА naabu-джобы содержит только job_id/target
    # (open_ports ещё нет), и раньше это давало холостую запись хоста
    # {"entities": 1, "relations": 0} до завершения скана. Пустой/отсутствующий
    # список портов — нечего ингестить, пишем ровно ничего.
    if not isinstance(ports, list) or not ports:
        return [], []

    seen: set[str] = set()
    for raw_port in ports:
        try:
            port_number = str(int(str(raw_port).strip()))
        except (TypeError, ValueError):
            continue
        if port_number in seen:
            continue
        seen.add(port_number)
        # Batch 20B (P2.1): узел порта привязан к хосту — "<host>:<port>".
        port_value = f"{target}:{port_number}"
        entities.append({"kind": "port", "value": port_value})
        relations.append(
            {
                "src_kind": kind,
                "src_value": target,
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": port_value,
                "source_tool": "naabu",
                "confidence": "confirmed",
            }
        )

    return entities, relations


def _cert_identity(tls: Any) -> str | None:
    """Извлекает компактный идентификат сертификата (CN|issuer|not_after)."""
    if not isinstance(tls, dict):
        return None
    candidates = [tls]
    for key in ("certificate", "cert", "leaf", "tls_grab"):
        nested = tls.get(key)
        if isinstance(nested, dict):
            candidates.append(nested)

    cn: str | None = None
    issuer: str | None = None
    not_after: str | None = None
    for candidate in candidates:
        if cn is None:
            cn = candidate.get("cn") or candidate.get("common_name") or candidate.get("commonName")
        if issuer is None:
            raw_issuer = candidate.get("issuer")
            if isinstance(raw_issuer, dict):
                issuer = (
                    raw_issuer.get("organizationName")
                    or raw_issuer.get("O")
                    or raw_issuer.get("commonName")
                    or raw_issuer.get("cn")
                )
            elif isinstance(raw_issuer, str):
                issuer = raw_issuer
        if not_after is None:
            not_after = (
                candidate.get("not_after")
                or candidate.get("notAfter")
                or candidate.get("expiration")
                or candidate.get("expiry")
            )

    parts = [str(part).strip() for part in (cn, issuer, not_after) if part]
    if not parts:
        return None
    return "|".join(parts)[:200]


def _probe_host(probe: dict, fallback: str) -> str:
    host = probe.get("host") or probe.get("input") or fallback
    host = str(host).strip()
    if host.startswith(("http://", "https://")):
        return (urlsplit(host).hostname or "").strip().lower()
    # projectdiscovery может класть в input "host:port" или URL.
    host = host.split("/")[0]
    if ":" in host and not _is_ip(host):
        host = host.rsplit(":", 1)[0]
    return host.strip("[]").strip().lower()


def _map_httpx(result: dict) -> tuple[list, list]:
    """Живые ответы: hosts_url / runs_service / redirects_to / serves_cert."""
    fallback_target = str(result.get("target") or "").strip()
    entities: list[dict] = []
    relations: list[dict] = []

    probes = result.get("probes")
    if not isinstance(probes, list):
        return entities, relations

    for probe in probes:
        if not isinstance(probe, dict):
            continue
        url = str(probe.get("url") or "").strip()
        if not url:
            continue
        host = _probe_host(probe, fallback_target)
        if not host:
            continue
        root_kind = _host_kind(host)

        entities.append({"kind": root_kind, "value": host})
        entities.append({"kind": "url", "value": url})

        meta: dict[str, Any] = {}
        for key in ("status_code", "title", "webserver", "scheme"):
            value = probe.get(key)
            if value is not None:
                meta[key] = value
        relations.append(
            {
                "src_kind": root_kind,
                "src_value": host,
                "rel_type": "hosts_url",
                "dst_kind": "url",
                "dst_value": url,
                "source_tool": "httpx",
                "confidence": "confirmed",
                "meta": meta,
            }
        )

        port_raw = probe.get("port")
        port_value: str | None = None
        try:
            if port_raw not in (None, ""):
                port_value = str(int(str(port_raw).strip()))
        except (TypeError, ValueError):
            port_value = None
        webserver = probe.get("webserver")
        # Batch 20B (P2.1): узел порта привязан к хосту — "<host>:<port>".
        bound_port_value = f"{host}:{port_value}" if port_value else None
        if bound_port_value and isinstance(webserver, str) and webserver.strip():
            service = webserver.strip()
            entities.append({"kind": "port", "value": bound_port_value})
            entities.append({"kind": "service", "value": service})
            relations.append(
                {
                    "src_kind": "port",
                    "src_value": bound_port_value,
                    "rel_type": "runs_service",
                    "dst_kind": "service",
                    "dst_value": service,
                    "source_tool": "httpx",
                    "confidence": "confirmed",
                }
            )

        final_url = probe.get("final_url")
        if isinstance(final_url, str) and final_url.strip() and final_url.strip() != url:
            entities.append({"kind": "url", "value": final_url.strip()})
            relations.append(
                {
                    "src_kind": "url",
                    "src_value": url,
                    "rel_type": "redirects_to",
                    "dst_kind": "url",
                    "dst_value": final_url.strip(),
                    "source_tool": "httpx",
                    "confidence": "confirmed",
                }
            )

        tls = probe.get("tls_grab") or probe.get("tls")
        cert = _cert_identity(tls)
        if cert:
            cert_src_kind = "port" if bound_port_value else root_kind
            cert_src_value = bound_port_value if bound_port_value else host
            entities.append({"kind": "cert", "value": cert})
            relations.append(
                {
                    "src_kind": cert_src_kind,
                    "src_value": cert_src_value,
                    "rel_type": "serves_cert",
                    "dst_kind": "cert",
                    "dst_value": cert,
                    "source_tool": "httpx",
                    "confidence": "confirmed",
                }
            )

    return entities, relations


_MAPPERS = {
    "dnsx": _map_dnsx,
    "naabu": _map_naabu,
    "httpx": _map_httpx,
}


# ============================================================
# Единая точка входа
# ============================================================


def ingest_tool_result(tool_name: str, result: dict, *, run_id: str | None = None) -> dict | None:
    """Best-effort ингест результата инструмента в граф фактов.

    Возвращает ``{"entities": N, "relations": M}`` при реально сработавшем
    ингесте и ``None`` во всех остальных случаях (выключено, неподдерживаемый
    инструмент, нечего писать, ошибка БД). Никогда не бросает исключений.
    """
    if not _enabled():
        return None
    if tool_name not in SUPPORTED_TOOLS or not isinstance(result, dict):
        return None
    # Пустые/ошибочные прогоны не ингестим: только подтверждённые факты.
    status = result.get("status")
    if status in {"error", "confirmation_required"}:
        return None
    returncode = result.get("returncode")
    if returncode not in (None, 0):
        return None

    try:
        entities, relations = _MAPPERS[tool_name](result)
        if not entities and not relations:
            return None

        entities = entities[:MAX_BATCH_ENTITIES]
        relations = relations[:MAX_BATCH_RELATIONS]

        kwargs: dict[str, Any] = {}
        if run_id:
            # upsert_graph требует target/runbook при run_id — цель берём из
            # результата инструмента; если её нет, run_id отбрасываем (важнее
            # не засорять scan_runs, чем привязать к пустой цели).
            target = _result_target(tool_name, result)
            if target:
                kwargs = {"run_id": str(run_id), "target": target}

        summary = upsert_graph(entities=entities, relations=relations, **kwargs)
        return {
            "entities": summary["entities_upserted"],
            "relations": summary["relations_upserted"],
        }
    except Exception as exc:  # noqa: BLE001 — best-effort by contract
        logger.warning("graph auto-ingest failed for tool '%s': %s", tool_name, exc)
        return None
