#!/usr/bin/env python3
"""Passive Attack Surface & Subdomain Mapping via theHarvester."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile

from wrappers.validation import ValidationError, validate_dns_name

DEFAULT_TIMEOUT = 120
MAX_REPORT_BYTES = 2 * 1024 * 1024  # 2 MB
MAX_RETURNED_HOSTS = 100
MAX_RETURNED_EMAILS = 30
HARVESTER_BIN = shutil.which("theHarvester") or "/opt/tools/bin/theHarvester"

PROFILES = {
    "passive_surface": "duckduckgo,bing,yahoo,hackertarget,dnsdumpster",
    "full_passive": "duckduckgo,bing,yahoo,crtsh,certspotter,hackertarget,dnsdumpster,otx",
    "search_only": "duckduckgo,bing,yahoo",
}


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) < 1:
        raise ValidationError("Usage: theharvester <domain> [profile|sources] [limit] [--takeover]")

    domain = validate_dns_name(args[0])

    sources = PROFILES["passive_surface"]
    takeover = False
    limit = 300

    if len(args) >= 2 and str(args[1]).strip():
        arg_sources = str(args[1]).strip().lower()
        if arg_sources in PROFILES:
            sources = PROFILES[arg_sources]
        elif all(part.isalnum() or part == "_" for part in arg_sources.split(",")):
            sources = arg_sources

    if len(args) >= 3 and str(args[2]).strip():
        try:
            limit = int(args[2])
            if not (50 <= limit <= 1000):
                raise ValidationError("Limit must be between 50 and 1000")
        except ValueError as exc:
            raise ValidationError("Limit must be an integer") from exc

    if "--takeover" in args or "-t" in args:
        takeover = True

    return [domain, sources, str(limit), str(takeover).lower()]


def _parse_harvester_json(json_file: str) -> tuple[bool, list[dict], list[str], list[str]]:
    discovered_hosts: list[dict] = []
    external_emails: list[str] = []
    takeover_risks: list[str] = []

    if not os.path.isfile(json_file) or os.path.getsize(json_file) == 0:
        return False, discovered_hosts, external_emails, takeover_risks

    if os.path.getsize(json_file) > MAX_REPORT_BYTES:
        raise ValueError("theHarvester JSON report exceeded maximum size limit")

    try:
        with open(json_file, "r", encoding="utf-8") as f:
            raw_data = json.load(f)
    except json.JSONDecodeError:
        return False, discovered_hosts, external_emails, takeover_risks

    external_emails = sorted(list({
        e.strip().lower() for e in raw_data.get("emails", [])
        if isinstance(e, str) and e.strip() and not e.endswith((".png", ".jpg", ".gif"))
    }))

    for h in raw_data.get("hosts", []):
        if isinstance(h, str):
            parts = h.split(":")
            discovered_hosts.append({
                "hostname": parts[0].strip().lower(),
                "ip": parts[1].strip() if len(parts) > 1 else None,
            })
        elif isinstance(h, dict):
            discovered_hosts.append({
                "hostname": (h.get("host") or h.get("hostname") or "").strip().lower(),
                "ip": h.get("ip"),
            })

    takeover_risks = list(raw_data.get("takeover", []))
    return True, discovered_hosts, external_emails, takeover_risks


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    domain, sources, limit_str, takeover_str = args[0], args[1], args[2], args[3]
    takeover = takeover_str == "true"

    bin_path = shutil.which("theHarvester") or (HARVESTER_BIN if os.path.isfile(HARVESTER_BIN) else None)
    if not bin_path:
        return {
            "status": "error",
            "target": domain,
            "error": f"theHarvester binary not found at '{HARVESTER_BIN}'",
        }

    with tempfile.TemporaryDirectory() as tmpdir:
        output_base = os.path.join(tmpdir, "harvest_out")
        json_file = f"{output_base}.json"

        cmd = [
            bin_path,
            "-d", domain,
            "-b", sources,
            "-l", limit_str,
            "-f", output_base,
        ]

        if takeover:
            cmd.append("--take-over")

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )

            json_loaded, discovered_hosts, external_emails, takeover_risks = _parse_harvester_json(json_file)

            if takeover and "Takeover" in proc.stdout:
                for line in proc.stdout.splitlines():
                    if "takeover" in line.lower() or "cname" in line.lower():
                        takeover_risks.append(line.strip())

            unique_hosts = {h["hostname"]: h for h in discovered_hosts if h.get("hostname")}
            hosts_list = list(unique_hosts.values())
            hosts_returned = hosts_list[:MAX_RETURNED_HOSTS]
            emails_returned = external_emails[:MAX_RETURNED_EMAILS]
            truncated = len(hosts_list) > MAX_RETURNED_HOSTS or len(external_emails) > MAX_RETURNED_EMAILS

            if proc.returncode != 0 and not json_loaded:
                err_tail = (proc.stderr or proc.stdout or "").strip()[-300:]
                return {
                    "status": "error",
                    "target": domain,
                    "returncode": proc.returncode,
                    "error": err_tail or f"theHarvester exited with code {proc.returncode}",
                }

            status = "success" if (proc.returncode == 0 and json_loaded) else "partial"

            return {
                "status": status,
                "target_domain": domain,
                "profile_or_sources": sources,
                "hosts_count": len(hosts_list),
                "hosts_returned": len(hosts_returned),
                "truncated": truncated,
                "hosts": hosts_returned,
                "osint_emails_found": emails_returned,
                "takeover_vulnerabilities": takeover_risks,
                "returncode": proc.returncode,
                "source": "theHarvester",
            }

        except subprocess.TimeoutExpired:
            try:
                json_loaded, discovered_hosts, external_emails, takeover_risks = _parse_harvester_json(json_file)
            except Exception:
                json_loaded, discovered_hosts, external_emails, takeover_risks = False, [], [], []

            unique_hosts = {h["hostname"]: h for h in discovered_hosts if h.get("hostname")}
            hosts_list = list(unique_hosts.values())
            hosts_returned = hosts_list[:MAX_RETURNED_HOSTS]
            emails_returned = external_emails[:MAX_RETURNED_EMAILS]
            truncated = len(hosts_list) > MAX_RETURNED_HOSTS or len(external_emails) > MAX_RETURNED_EMAILS

            if json_loaded or hosts_list or external_emails:
                return {
                    "status": "partial",
                    "target_domain": domain,
                    "profile_or_sources": sources,
                    "hosts_count": len(hosts_list),
                    "hosts_returned": len(hosts_returned),
                    "truncated": truncated,
                    "hosts": hosts_returned,
                    "osint_emails_found": emails_returned,
                    "takeover_vulnerabilities": takeover_risks,
                    "warning": f"theHarvester timed out after {timeout}s; returning partial results",
                    "source": "theHarvester",
                }
            return {
                "status": "error",
                "target": domain,
                "error": f"theHarvester timed out after {timeout}s",
            }
        except Exception as exc:
            return {
                "status": "error",
                "target": domain,
                "error": f"{type(exc).__name__}: {exc}",
            }