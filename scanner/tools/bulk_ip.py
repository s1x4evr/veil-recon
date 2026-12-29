#!/usr/bin/env python3
"""High-speed batch IP triage and passive intelligence aggregator."""

from __future__ import annotations

import concurrent.futures

from wrappers.executor import execute_nested
from wrappers.validation import ValidationError, validate_ip_literal

DEFAULT_TIMEOUT = 30
MAX_BATCH_SIZE = 50


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) == 0:
        raise ValidationError("Usage: bulk_ip <ip1> [ip2 ... ipN]")

    cleaned_args = []
    for a in args:
        val = str(a).strip()
        if val.lower() in {"--with-vt", "with-vt", "-vt"}:
            continue
        cleaned_args.append(val)

    raw_targets = []
    for a in cleaned_args:
        for item in a.replace(",", " ").split():
            clean = item.strip().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
            if clean:
                raw_targets.append(clean)

    validated_ips = []
    seen = set()
    for ip_str in raw_targets:
        norm_ip = validate_ip_literal(ip_str)
        if norm_ip not in seen:
            seen.add(norm_ip)
            validated_ips.append(norm_ip)

    if not validated_ips:
        raise ValidationError("No valid public IP addresses provided")

    if len(validated_ips) > MAX_BATCH_SIZE:
        raise ValidationError(f"Batch size {len(validated_ips)} exceeds maximum allowed ({MAX_BATCH_SIZE})")

    return [validated_ips, False]


def _normalize_asn(value) -> int | None:
    """v1.2.7 (P2, аудит 40 §2.6): нормализация ASN из любого формата bgpview.

    RIPE Stat и BGPView API отдают `asn` то числом, то строкой ("212913" /
    "AS212913"); принимаем и `as_number` как альтернативное имя поля.
    Невалидные/нулевые значения → None (не 0 — это не ASN).
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value > 0 else None
    text = str(value).strip().upper()
    if text.startswith("AS"):
        text = text[2:].strip()
    if text.isdigit() and int(text) > 0:
        return int(text)
    return None


def _extract_bgpview_asn(r_bgp: dict) -> int | None:
    """v1.2.7 (P2): ASN из успешного ответа bgpview во всех возможных формах.

    Покрываем: плоский `asn` (число/строка), `as_number`, а также defensively
    вложенные формы сырых апстримов — `asns[]` (RIPE Stat) и `prefixes[].asn`
    (сырой BGPView API: объект или число). раньше `asn: null` при живом
    bgpview означал тихую потерю ASN в агрегаторе.
    """
    asn = _normalize_asn(r_bgp.get("asn"))
    if asn is not None:
        return asn
    asn = _normalize_asn(r_bgp.get("as_number"))
    if asn is not None:
        return asn

    asns = r_bgp.get("asns")
    if isinstance(asns, list):
        for entry in asns:
            if isinstance(entry, dict):
                asn = _normalize_asn(entry.get("asn")) or _normalize_asn(entry.get("as_number"))
                if asn is not None:
                    return asn

    prefixes = r_bgp.get("prefixes")
    if isinstance(prefixes, list) and prefixes and isinstance(prefixes[0], dict):
        inner = prefixes[0].get("asn")
        if isinstance(inner, dict):
            return _normalize_asn(inner.get("asn")) or _normalize_asn(inner.get("as_number"))
        return _normalize_asn(inner)
    return None


def _triage_single_ip(ip: str, per_source_timeout: int = 5) -> dict:
    summary = {
        "ip": ip,
        "country": "XX",
        "asn": None,
        "as_name": "Unknown",
        "threat_level": "CLEAN",
        "abuse_score": None,
        "vt_checked": False,
        "vt_malicious": None,
        "c2_family": None,
        "sources_failed": [],
        "sources_errors": {},
    }

    ex = concurrent.futures.ThreadPoolExecutor(max_workers=3)
    try:
        f_bgp = ex.submit(execute_nested, "bgpview", [ip], per_source_timeout, "bulk_ip")
        f_abuse = ex.submit(execute_nested, "abuseipdb_check", [ip], per_source_timeout, "bulk_ip")
        f_ach = ex.submit(execute_nested, "abuse_ch", [ip], per_source_timeout, "bulk_ip")

        r_bgp = f_bgp.result()
        r_abuse = f_abuse.result()
        r_ach = f_ach.result()
    finally:
        ex.shutdown(wait=False, cancel_futures=True)

    if r_bgp.get("status") == "success":
        summary["country"] = r_bgp.get("as_country") or r_bgp.get("country_code") or "XX"
        summary["asn"] = _extract_bgpview_asn(r_bgp)
        summary["as_name"] = r_bgp.get("as_name") or r_bgp.get("as_description") or "Unknown"
        if summary["asn"] is None:
            # v1.2.7 (P2, аудит 40 §2.6): status=success без parseable ASN —
            # не тихий asn: null, а явная отметка в sources_errors; источник
            # считается не закрывшим свой контракт и уходит в sources_failed
            # (это автоматически понижает CLEAN → NO_SIGNAL).
            summary["sources_failed"].append("bgpview")
            summary["sources_errors"]["bgpview"] = (
                "asn_missing: bgpview returned status=success without a parseable asn"
            )
    else:
        summary["sources_failed"].append("bgpview")
        summary["sources_errors"]["bgpview"] = str(r_bgp.get("error") or r_bgp.get("status") or "unknown")[:160]

    abuse_ok = r_abuse.get("status") == "success"
    abuse_score = 0
    if abuse_ok:
        abuse_score = r_abuse.get("abuse_score", 0)
        summary["abuse_score"] = abuse_score
        # Fallback страны: RIPE Stat bgpview часто отдаёт as_country=null,
        # тогда как AbuseIPDB уже содержит код страны.
        if summary["country"] in (None, "", "XX"):
            abuse_country = str(r_abuse.get("country") or "").strip()
            if abuse_country and abuse_country.upper() != "XX":
                summary["country"] = abuse_country.upper()
    else:
        summary["sources_failed"].append("abuseipdb")
        summary["sources_errors"]["abuseipdb"] = str(r_abuse.get("error") or r_abuse.get("status") or "unknown")[:160]

    ach_ok = r_ach.get("status") in ("success", "partial")
    malware = []
    is_malicious_ach = False
    if ach_ok:
        malware = r_ach.get("malware_families", [])
        is_malicious_ach = bool(r_ach.get("is_malicious"))
        if malware:
            summary["c2_family"] = malware[0]
        elif is_malicious_ach:
            summary["c2_family"] = "abuse_ch_ioc"
        if r_ach.get("status") == "partial":
            summary["sources_failed"].append("abuse_ch_partial")
            summary["sources_errors"]["abuse_ch"] = str(r_ach.get("error") or r_ach.get("status") or "unknown")[:160]
    else:
        summary["sources_failed"].append("abuse_ch")
        summary["sources_errors"]["abuse_ch"] = str(r_ach.get("error") or r_ach.get("status") or "unknown")[:160]

    if malware or is_malicious_ach:
        summary["threat_level"] = "CRITICAL_C2"
    elif abuse_score >= 50:
        summary["threat_level"] = "MALICIOUS"
    elif abuse_score > 0:
        summary["threat_level"] = "SUSPICIOUS"
    elif not abuse_ok:
        summary["threat_level"] = "UNVERIFIED"
    else:
        # v1.2.5 (P2): CLEAN — только когда все источники проверены и чисты.
        # Если VT не проверялся ИЛИ часть источников упала, а детектов нет —
        # это «нет сигнала», а не «чисто»: раньше агрегатор выдавал ложный
        # CLEAN при vt_checked=False / источниках в sources_failed.
        unverified = []
        if not summary["vt_checked"]:
            unverified.append("virustotal_not_checked")
        if summary["sources_failed"]:
            unverified.append("sources_failed: " + ",".join(summary["sources_failed"]))
        if unverified:
            summary["threat_level"] = "NO_SIGNAL"
            summary["partial"] = True
            summary["threat_level_note"] = (
                "No positive detection, but not all sources verified ("
                + "; ".join(unverified)
                + ") — CLEAN is not warranted; treat as NO_SIGNAL."
            )

    return summary


def execute(args: list | tuple, timeout: int = DEFAULT_TIMEOUT) -> dict:
    target_ips = args[0] if isinstance(args[0], list) else list(args)
    items = []
    processed_ips = set()
    batch_deadline = max(5.0, float(timeout) - 2.0)
    per_source_timeout = max(5, min(10, int(batch_deadline) // 2))

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=min(20, len(target_ips)))
    try:
        future_to_ip = {executor.submit(_triage_single_ip, ip, per_source_timeout): ip for ip in target_ips}
        try:
            for future in concurrent.futures.as_completed(future_to_ip, timeout=batch_deadline):
                ip = future_to_ip[future]
                processed_ips.add(ip)
                try:
                    items.append(future.result())
                except Exception as exc:
                    items.append(
                        {
                            "ip": ip,
                            "threat_level": "ERROR",
                            "error": str(exc)[:60],
                        }
                    )
        except concurrent.futures.TimeoutError:
            for future, ip in future_to_ip.items():
                if ip not in processed_ips:
                    future.cancel()
                    items.append(
                        {
                            "ip": ip,
                            "threat_level": "UNVERIFIED",
                            "sources_failed": ["batch_timeout"],
                        }
                    )
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    level_priority = {
        "CRITICAL_C2": 0,
        "MALICIOUS": 1,
        "SUSPICIOUS": 2,
        "UNVERIFIED": 3,
        "NO_SIGNAL": 4,
        "CLEAN": 5,
        "ERROR": 6,
    }
    sorted_items = sorted(items, key=lambda x: level_priority.get(x.get("threat_level"), 99))

    malicious_count = sum(1 for i in sorted_items if i.get("threat_level") in {"CRITICAL_C2", "MALICIOUS"})
    suspicious_count = sum(1 for i in sorted_items if i.get("threat_level") == "SUSPICIOUS")
    degraded = any(i.get("sources_failed") or i.get("threat_level") in {"UNVERIFIED", "ERROR"} for i in sorted_items)

    return {
        "status": "partial" if degraded else "success",
        "total_scanned": len(sorted_items),
        "malicious_count": malicious_count,
        "suspicious_count": suspicious_count,
        "results": sorted_items,
    }
