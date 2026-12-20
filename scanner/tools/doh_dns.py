#!/usr/bin/env python3
"""Passive DNS-over-HTTPS reconnaissance via Cloudflare DoH API."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.validation import ValidationError, validate_dns_name

DEFAULT_TIMEOUT = 10
DOH_URL = "https://cloudflare-dns.com/dns-query?name={name}&type={type}"
USER_AGENT = "Defensive-Audit-Framework/1.0"
ALLOWED_TYPES = {"A", "AAAA", "MX", "TXT", "NS", "SOA", "CNAME"}


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) not in {1, 2}:
        raise ValidationError("Usage: doh_dns <domain> [record_type: TXT, MX, A, NS, SOA]")

    domain = validate_dns_name(args[0])
    rec_type = "TXT"
    if len(args) == 2:
        rec_type = str(args[1]).strip().upper()
        if rec_type not in ALLOWED_TYPES:
            raise ValidationError(f"Unsupported record type: {rec_type}. Allowed: {sorted(list(ALLOWED_TYPES))}")

    return [domain, rec_type]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    domain, rec_type = args
    req_url = DOH_URL.format(name=urllib.parse.quote(domain, safe=""), type=rec_type)
    req = urllib.request.Request(
        req_url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/dns-json"},
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            http_status = getattr(resp, "status", 200)
            if http_status != 200:
                return {"status": "error", "error": f"DoH returned HTTP {http_status}"}
            data = json.loads(read_limited_response(resp).decode("utf-8"))

            status_code = data.get("Status", 0)
            if status_code == 3:
                # NXDOMAIN — валидный отрицательный ответ DNS, НЕ деградация скана.
                return {
                    "status": "success",
                    "domain": domain,
                    "type": rec_type,
                    "records": [],
                    "count": 0,
                    "dns_status": "NXDOMAIN",
                    "notes": [
                        f"DNS NXDOMAIN: {rec_type} name {domain} does not exist "
                        "(definitive negative answer, not a scan degradation)"
                    ],
                    "source": "cloudflare_doh",
                }
            if status_code != 0:
                # SERVFAIL и прочие коды — не достоверный ответ: реальная деградация.
                return {
                    "status": "error",
                    "error": f"DNS query failed with Status code {status_code}",
                    "domain": domain,
                    "type": rec_type,
                }

            answers = []
            for item in data.get("Answer", []):
                val = item.get("data", "").strip('"').replace('" "', "")
                if val:
                    answers.append(val)

            dns_status = "NOERROR" if answers else "NODATA"
            triage_notes = []
            if not answers:
                # NODATA — валидный отрицательный ответ DNS, НЕ деградация скана.
                triage_notes.append(
                    f"DNS NODATA: no {rec_type} records for {domain} "
                    "(definitive negative answer, not a scan degradation)"
                )
            elif rec_type == "TXT":
                has_spf = any("v=spf1" in val for val in answers)
                if not has_spf and not domain.startswith("_dmarc."):
                    triage_notes.append("No SPF record found on root domain")

                if domain.startswith("_dmarc."):
                    dmarc_entry = next((val for val in answers if "v=DMARC1" in val), None)
                    if dmarc_entry:
                        tags = {}
                        for part in dmarc_entry.split(";"):
                            part = part.strip()
                            if "=" in part:
                                k, v = part.split("=", 1)
                                tags[k.strip().lower()] = v.strip().lower()

                        main_policy = tags.get("p")
                        sub_policy = tags.get("sp")

                        if main_policy == "none":
                            triage_notes.append("DMARC policy is set to p=none (monitoring only, spoofing possible)")
                        elif main_policy in {"quarantine", "reject"}:
                            triage_notes.append(f"DMARC policy is enforced (p={main_policy})")

                        if sub_policy == "none":
                            triage_notes.append("DMARC subdomain policy is sp=none (subdomains are not protected)")
                        elif sub_policy in {"quarantine", "reject"}:
                            triage_notes.append(f"DMARC subdomain policy is enforced (sp={sub_policy})")

            return {
                "status": "success",
                "domain": domain,
                "type": rec_type,
                "records": answers,
                "count": len(answers),
                "dns_status": dns_status,
                "notes": triage_notes,
                "source": "cloudflare_doh",
            }

    except urllib.error.HTTPError as exc:
        return {"status": "error", "error": f"HTTP {exc.code}: {exc.reason}"}
    except Exception as exc:
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
