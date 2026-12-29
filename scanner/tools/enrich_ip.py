#!/usr/bin/env python3
"""Multi-source IP intelligence aggregator with explicit source transparency."""

from __future__ import annotations

import concurrent.futures
import logging

from wrappers.executor import execute_nested
from wrappers.validation import ValidationError, validate_ip_literal

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 25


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
    - preserve_existing=True: never затирает ownership="verified"/asset_type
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
            target=result["ip"],
            source_tool="enrich_ip",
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
        logger.warning("enrich_ip snapshot save failed (best-effort): %s", exc)
        result["snapshot_saved"] = False
        result["snapshot_error"] = str(exc)[:200]
    return result


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) < 1:
        raise ValidationError("Usage: enrich_ip <ip_address> [--save-snapshot]")

    args, save_snapshot = _parse_save_snapshot(args)
    if not args:
        raise ValidationError("Usage: enrich_ip <ip_address> [--save-snapshot]")

    raw_ip = str(args[0]).strip().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    norm_ip = validate_ip_literal(raw_ip)
    return [norm_ip, save_snapshot]


def execute(args: list | tuple, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if isinstance(args, tuple):
        target_ip, save_snapshot = args
    else:
        target_ip = args[0]
        save_snapshot = bool(args[1]) if len(args) > 1 else False

    deadline = max(5.0, float(timeout) - 2.0)
    child_budget = max(5, min(15, int(deadline) // 2))

    tasks = {
        "rdap": lambda: execute_nested("rdap", [target_ip], timeout=child_budget, parent_tool="enrich_ip"),
        "shodan": lambda: execute_nested(
            "shodan_ip", [target_ip], timeout=min(10, child_budget), parent_tool="enrich_ip"
        ),
        "abuseipdb": lambda: execute_nested(
            "abuseipdb_check", [target_ip], timeout=min(10, child_budget), parent_tool="enrich_ip"
        ),
        "abuse_ch": lambda: execute_nested(
            "abuse_ch", [target_ip], timeout=min(10, child_budget), parent_tool="enrich_ip"
        ),
        "virustotal": lambda: execute_nested("virustotal", [target_ip], timeout=child_budget, parent_tool="enrich_ip"),
    }

    results = {}
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=5)
    try:
        future_map = {executor.submit(fn): name for name, fn in tasks.items()}
        try:
            for future in concurrent.futures.as_completed(future_map, timeout=deadline):
                name = future_map[future]
                try:
                    results[name] = future.result()
                except Exception as exc:
                    results[name] = {"status": "error", "error": str(exc)}
        except concurrent.futures.TimeoutError:
            for future, name in future_map.items():
                if name not in results:
                    future.cancel()
                    results[name] = {"status": "error", "error": "timeout"}
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    sources_summary = {}
    ok_count = 0
    for src in ["rdap", "shodan", "abuseipdb", "abuse_ch", "virustotal"]:
        res = results.get(src, {})
        st = res.get("status")
        if st == "success":
            sources_summary[src] = "ok"
            ok_count += 1
        elif st == "partial":
            sources_summary[src] = "partial"
            ok_count += 1
        else:
            err = str(res.get("error", "unavailable"))
            sources_summary[src] = "timeout" if "timeout" in err.lower() else f"failed: {err[:40]}"

    if ok_count == 0:
        return _maybe_save_snapshot(
            {
                "status": "error",
                "ip": target_ip,
                "sources_status": sources_summary,
                "error": "All OSINT intelligence sources failed or timed out",
            },
            save_snapshot,
        )

    r_rdap = results.get("rdap", {})
    start_addr = r_rdap.get("start_address")
    end_addr = r_rdap.get("end_address")
    ip_range = r_rdap.get("inetnum") or (f"{start_addr} - {end_addr}" if start_addr and end_addr else None)
    network_info = {
        "netname": r_rdap.get("network_name") or r_rdap.get("handle"),
        "range": ip_range,
        "country": r_rdap.get("country"),
        "abuse_email": r_rdap.get("abuse_email"),
    }

    r_shodan = results.get("shodan", {})
    shodan_ok = r_shodan.get("status") == "success"
    ports = list(r_shodan.get("open_ports") or r_shodan.get("data", {}).get("ports") or []) if shodan_ok else []
    cves = list(r_shodan.get("vulns") or r_shodan.get("data", {}).get("vulns") or []) if shodan_ok else []
    hostnames = list(r_shodan.get("hostnames") or r_shodan.get("data", {}).get("hostnames") or []) if shodan_ok else []

    r_abuse = results.get("abuseipdb", {})
    abuse_score = r_abuse.get("abuse_score", 0) if r_abuse.get("status") == "success" else None
    total_reports = r_abuse.get("total_reports", 0) if r_abuse.get("status") == "success" else 0

    r_ach = results.get("abuse_ch", {})
    is_c2 = False
    malware_families = []
    if r_ach.get("status") in ("success", "partial"):
        malware_families = r_ach.get("malware_families", [])
        if r_ach.get("is_malicious"):
            is_c2 = True
        tf = r_ach.get("threatfox", {})
        if isinstance(tf, dict) and tf.get("found"):
            is_c2 = True

    r_vt = results.get("virustotal", {})
    vt_ok = r_vt.get("status") == "success"
    vt_malicious = 0
    vt_suspicious = 0
    vt_priority = {}

    if vt_ok:
        stats = (
            r_vt.get("stats")
            or r_vt.get("last_analysis_stats")
            or r_vt.get("data", {}).get("attributes", {}).get("last_analysis_stats")
            or {}
        )
        vt_malicious = stats.get("malicious", 0)
        vt_suspicious = stats.get("suspicious", 0)
        vt_priority = r_vt.get("priority_detections", {})

    threat_level = "CLEAN"
    reasons = []

    if is_c2 or len(malware_families) > 0:
        threat_level = "CRITICAL / BOTNET C2"
        reasons.append(f"Active malware C2 detected ({', '.join(malware_families) or 'abuse.ch'})")
    elif vt_malicious >= 3 or (abuse_score is not None and abuse_score >= 50):
        threat_level = "MALICIOUS"
        reasons.append(f"High abuse score: {abuse_score}% | VT detections: {vt_malicious}")
    elif vt_malicious > 0 or vt_suspicious > 0 or (abuse_score is not None and abuse_score > 0):
        # D-2 (v1.2.6): SUSPICIOUS — только при реальном взвешенном сигнале
        # (детекты VT / abuse_score > 0). Абсолютное число исторических жалоб
        # (total_reports > 0) больше НЕ повышает threat_level: крупные
        # anycast-узлы (например 1.1.1.1: Reports: 382 при AbuseScore 0% и
        # VT 0) больше не получают ложный SUSPICIOUS.
        threat_level = "SUSPICIOUS"
        vt_detail = f"VT: {vt_malicious}"
        if vt_priority:
            vendors_str = ", ".join(f"{k}: {v}" for k, v in vt_priority.items())
            vt_detail += f" ({vendors_str})"
        reasons.append(f"Reports: {total_reports} | AbuseScore: {abuse_score}% | {vt_detail}")
    else:
        if total_reports > 0:
            # D-2: количество жалоб сохраняется как информационное поле,
            # без повышения threat_level.
            reasons.append(f"Informational: {total_reports} historical abuse report(s) on record (no weighted signal)")
        if not vt_ok or abuse_score is None:
            threat_level = "UNVERIFIED (PARTIAL)"
            failed_srcs = [s for s in ["virustotal", "abuseipdb"] if sources_summary.get(s) != "ok"]
            reasons.append(
                f"Core reputation sources unavailable: {', '.join(failed_srcs)}. IP requires direct manual check."
            )
        else:
            threat_level = "CLEAN"
            reasons.append("No detections across verified sources (VT, AbuseIPDB, C2)")

    reputation_data = {
        "abuseipdb_score": abuse_score if abuse_score is not None else "failed",
        "total_reports_90d": total_reports,
        "reports_note": (
            f"{total_reports} historical report(s); informational only — "
            "does not affect threat_level without a weighted signal (D-2)"
        ),
        "virustotal_malicious": vt_malicious if vt_ok else "unverified",
        "virustotal_status": "ok" if vt_ok else sources_summary.get("virustotal"),
        "botnet_families": malware_families,
    }
    if vt_priority:
        reputation_data["virustotal_priority"] = vt_priority

    all_clean = all(v == "ok" for v in sources_summary.values())
    overall_status = "success" if all_clean else "partial"

    result = {
        "status": overall_status,
        "ip": target_ip,
        "threat_level": threat_level,
        "threat_reasons": reasons,
        "sources_status": sources_summary,
        "network": network_info,
        "ports": sorted(ports),
        "hostnames": hostnames[:10],
        "cves": cves[:15],
        "reputation": reputation_data,
    }

    return _maybe_save_snapshot(result, save_snapshot)
