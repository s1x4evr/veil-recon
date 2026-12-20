#!/usr/bin/env python3
"""Multi-source domain intelligence aggregator with explicit history audit."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import logging

from wrappers.executor import execute_nested
from wrappers.validation import ValidationError, is_public, resolve_all, validate_dns_name

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 35

_CLOUDFLARE_IPV4_NETS = (
    ipaddress.ip_network("173.245.48.0/20"),
    ipaddress.ip_network("103.21.244.0/22"),
    ipaddress.ip_network("103.22.200.0/22"),
    ipaddress.ip_network("103.31.4.0/22"),
    ipaddress.ip_network("141.101.64.0/18"),
    ipaddress.ip_network("108.162.192.0/18"),
    ipaddress.ip_network("190.93.240.0/20"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("197.234.240.0/22"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("104.16.0.0/13"),
    ipaddress.ip_network("104.24.0.0/14"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("131.0.72.0/22"),
)

_CLOUDFLARE_IPV6_NETS = (
    ipaddress.ip_network("2606:4700::/32"),
    ipaddress.ip_network("2803:f800::/32"),
    ipaddress.ip_network("2405:b500::/32"),
    ipaddress.ip_network("2400:3200::/32"),
    ipaddress.ip_network("2a06:98c0::/29"),
    ipaddress.ip_network("2c0f:f248::/32"),
)


def _is_cloudflare_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.version == 4:
            return any(addr in net for net in _CLOUDFLARE_IPV4_NETS)
        if addr.version == 6:
            return any(addr in net for net in _CLOUDFLARE_IPV6_NETS)
    except ValueError:
        return False
    return False


def _parse_save_snapshot(args: list) -> tuple[list, bool]:
    """Batch 15 / PR-2: вынуть флаг --save-snapshot из аргументов вызова."""
    save_snapshot = False
    cleaned = []
    for item in args:
        if str(item).strip().lower() in {"--save-snapshot", "save_snapshot", "save-snapshot"}:
            save_snapshot = True
            continue
        cleaned.append(item)
    return cleaned, save_snapshot


def _maybe_save_snapshot(result: dict, save_snapshot: bool) -> dict:
    """Best-effort запись снапшота обогащения в assets.db (PR-2).

    - status == "error": снапшот не записываем (snapshot_skipped_reason).
    - preserve_existing=True: never zатирает ownership="verified"/asset_type
      существующего актива.
    - Сбой SQLite не роняет ответ агрегатора: snapshot_saved=False +
      snapshot_error + logger.warning (аналогия с graph_ingest_error).
    """
    if not save_snapshot:
        return result

    if result.get("status") == "error":
        result["snapshot_saved"] = False
        result["snapshot_skipped_reason"] = "enrichment failed (status=error); nothing to record"
        return result

    from wrappers import storage

    try:
        rec = storage.record_snapshot(
            target=result["domain"],
            source_tool="enrich_domain",
            raw_payload=result,
            db_path=storage.DB_PATH,
            preserve_existing=True,
        )
        result["snapshot_saved"] = True
        result["snapshot"] = {
            "asset_id": rec["asset"]["id"],
            "snapshot_id": rec["snapshot_id"],
            "events_created": len(rec.get("events") or []),
        }
    except Exception as exc:  # noqa: BLE001 — запись снапшота строго best-effort
        logger.warning("enrich_domain snapshot save failed (best-effort): %s", exc)
        result["snapshot_saved"] = False
        result["snapshot_error"] = str(exc)[:200]
    return result


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) < 1:
        raise ValidationError("Usage: enrich_domain <domain_name> [--save-snapshot]")

    args, save_snapshot = _parse_save_snapshot(args)
    if not args:
        raise ValidationError("Usage: enrich_domain <domain_name> [--save-snapshot]")

    raw_domain = str(args[0]).strip().lower()
    raw_domain = raw_domain.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    domain = validate_dns_name(raw_domain)
    return [domain, save_snapshot]


def execute(args: list | tuple, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if isinstance(args, tuple):
        domain, save_snapshot = args
    else:
        domain = args[0]
        save_snapshot = bool(args[1]) if len(args) > 1 else False

    tld = domain.split(".")[-1]

    use_whois_fallback = tld in ("ru", "su", "рф")
    child_budget = max(8, min(15, int(timeout) - 5))

    def _fetch_reg():
        if use_whois_fallback:
            return execute_nested("whois", [domain], timeout=child_budget, parent_tool="enrich_domain")
        r_rdap = execute_nested("rdap", [domain], timeout=child_budget, parent_tool="enrich_domain")
        if r_rdap.get("status") == "success":
            return r_rdap
        # Fallback: TLD без RDAP-зоны (напр. .sh отдаёт HTTP 404) — пробуем whois.
        r_whois = execute_nested("whois", [domain], timeout=max(5, child_budget // 2), parent_tool="enrich_domain")
        if r_whois.get("status") == "success":
            return r_whois
        # Оба источника упали: возвращаем ответ whois (более свежая попытка),
        # но если и он пуст — исходную ошибку rdap.
        if r_whois.get("error"):
            r_rdap.setdefault("error", r_whois.get("error"))
            return r_rdap
        return r_whois

    tasks = {
        "reg_info": _fetch_reg,
        "crtsh": lambda: execute_nested("crtsh", [domain], timeout=child_budget, parent_tool="enrich_domain"),
        "rapiddns": lambda: execute_nested("rapiddns", [domain], timeout=child_budget, parent_tool="enrich_domain"),
        "theharvester": lambda: execute_nested(
            "theharvester",
            [domain, "duckduckgo,hackertarget", "50"],
            timeout=max(10, min(20, int(timeout) - 3)),
            parent_tool="enrich_domain",
        ),
        "otx": lambda: execute_nested("otx", [domain], timeout=min(12, child_budget), parent_tool="enrich_domain"),
    }

    current_ip = None
    public_ips: list[str] = []
    try:
        resolved = resolve_all(domain)
        public_ips = [addr.compressed for addr in resolved if is_public(addr)]
        if public_ips:
            current_ip = public_ips[0]
    except Exception:
        pass

    results = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        future_map = {executor.submit(fn): name for name, fn in tasks.items()}
        for future in concurrent.futures.as_completed(future_map):
            name = future_map[future]
            try:
                results[name] = future.result()
            except Exception as exc:
                results[name] = {"status": "error", "error": str(exc)}

    sources_summary = {}
    ok_count = 0
    for src in ["reg_info", "crtsh", "rapiddns", "theharvester", "otx"]:
        r = results.get(src, {})
        if r.get("status") == "success":
            sources_summary[src] = "ok"
            ok_count += 1
        else:
            err = str(r.get("error", "unavailable"))
            sources_summary[src] = "timeout" if "timeout" in err.lower() else f"failed: {err[:30]}"

    # Batch 10 (ED-02): явный degraded-флаг — агент не должен принимать пустой
    # registration за «данных нет», если источник упал (404/таймаут/ошибка).
    degraded_reasons = [f"{src}: {state}" for src, state in sources_summary.items() if state != "ok"]
    degraded = bool(degraded_reasons)

    if ok_count == 0:
        return _maybe_save_snapshot(
            {
                "status": "error",
                "domain": domain,
                "sources_status": sources_summary,
                "degraded": True,
                "degraded_reasons": degraded_reasons,
                "error": "All domain intelligence sources failed or timed out",
            },
            save_snapshot,
        )

    r_reg = results.get("reg_info", {})
    reg_details = {
        "source": r_reg.get("protocol") or ("whois_tcinet" if use_whois_fallback else "rdap"),
        "registrar": r_reg.get("registrar"),
        "created_date": r_reg.get("created_date"),
        "expiration_date": r_reg.get("expiration_date"),
        "nameservers": r_reg.get("nameservers", []),
        "abuse_email": r_reg.get("abuse_email"),
    }

    discovered_subdomains = set()

    r_crtsh = results.get("crtsh", {})
    if r_crtsh.get("status") in ("success", "partial"):
        crt_items = r_crtsh.get("names") or r_crtsh.get("subdomains") or []
        for sub in crt_items:
            clean_sub = str(sub).strip().lower().lstrip("*.")
            if clean_sub and "." in clean_sub:
                discovered_subdomains.add(clean_sub)

    r_rapid = results.get("rapiddns", {})
    if r_rapid.get("status") in ("success", "partial"):
        for d in r_rapid.get("domains", []):
            clean_d = str(d).strip().lower()
            if clean_d and "." in clean_d:
                discovered_subdomains.add(clean_d)

    r_harv = results.get("theharvester", {})
    if r_harv.get("status") in ("success", "partial"):
        for host in r_harv.get("hosts", []):
            h_name = str(host.get("hostname", "")).strip().lower()
            if h_name and "." in h_name and not h_name.startswith("."):
                discovered_subdomains.add(h_name)

    all_hosts = sorted(list(discovered_subdomains))
    suspicious_patterns = [
        h
        for h in all_hosts
        if any(
            kw in h
            for kw in (
                "sitemap",
                "data",
                "api",
                "admin",
                "panel",
                "auth",
                "login",
            )
        )
    ]

    r_otx = results.get("otx", {})
    otx_status = sources_summary.get("otx", "unknown")
    historical_ips = []
    historical_ns = []

    if otx_status == "ok":
        for item in r_otx.get("passive_dns", []):
            addr = item.get("address", "")
            first = item.get("first", "")
            last = item.get("last", "")
            if any(c.isalpha() for c in addr):
                historical_ns.append({"host": addr, "first": first, "last": last})
            else:
                historical_ips.append({"ip": addr, "first": first, "last": last})

    history_state = "ok" if (historical_ips or historical_ns) else "empty"
    if otx_status != "ok":
        history_state = f"source_error: {otx_status}"

    is_behind_cdn = any(_is_cloudflare_ip(ip) for ip in public_ips)

    overall_status = "success" if ok_count == 5 else "partial"

    if overall_status != "success" and not degraded:
        degraded = True
        degraded_reasons.append("status: partial")

    result = {
        "status": overall_status,
        "domain": domain,
        "current_ip": current_ip,
        "public_ips": public_ips,
        "is_behind_cdn": is_behind_cdn,
        "sources_status": sources_summary,
        "degraded": degraded,
        "degraded_reasons": degraded_reasons,
        "registration": reg_details,
        "subdomain_summary": {
            "total_count": len(all_hosts),
            "suspicious_patterns": suspicious_patterns[:15],
            "hosts_sample": all_hosts[:30],
        },
        "history": {
            "status": history_state,
            "historical_ips": historical_ips[:10],
            "historical_ns": historical_ns[:10],
        },
    }

    return _maybe_save_snapshot(result, save_snapshot)
