#!/usr/bin/env python3
"""VirusTotal v3 recon helper for OSINT.

Usage:
    python3 vt_recon.py [<VT_API_KEY>] <target> [<target> ...]

target = an IP address (v4/v6) or a domain name. For each target prints a
compact digest: ownership/AS/country/network, IPv4-series `last_analysis_stats`,
detection verdicts (non-clean engines), reputation, tags. For a DOMAIN it ALSO
dumps historical DNS records + earlier resolutions (attribute->ip mapping) so you
can spot a hosting-migration chain across ASes/countries (phishing infra pattern).

Notes:
  - The key is a 64-char hex string. Preferred: export it once (`export
    VT_API_KEY=...`) and omit the argv slot — a key passed as argv leaks into
    shell history and `ps`. It may still be given as the first argument when the
    env var is unset. In `python3 - <<'PY'` heredocs only EXPORTED env vars are
    inherited — plain shell vars are not.
  - Never paste the key into reports or skill files.
  - Free tier ~4 req/min. Keep per-batch calls under that; sleep between batches.
  - Uses stdlib urllib only — no pip deps.
  - VT's /gui HTML pages do NOT return data to scripts; use api/v3 with a key.
  - A domain scanner key-format detections live under `last_analysis_results`
    filtered to verdicts not in (None,"clean","unrated").
"""
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request


def vt_get(url, key) -> dict:
    req = urllib.request.Request(url)
    req.add_header("x-apikey", key)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode())  # VT returns {"error": {...}} bodies
        except (OSError, ValueError):
            return {"error": {"code": e.code, "message": e.reason}}
    except (urllib.error.URLError, OSError, ValueError) as e:
        return {"error": {"code": "transport", "message": str(e)}}

def ip_ipinfo(a):
    return {
        "asn_owner": a.get("as_owner"), "asn": a.get("asn"),
        "country": a.get("country"), "network": a.get("network"),
        "regional": a.get("regional_internet_registry"),
        "last_analysis_stats": a.get("last_analysis_stats"),
        "reputation": a.get("reputation"), "tags": a.get("tags"),
    }

def ip_detections(a):
    out = []
    for e, r in (a.get("last_analysis_results") or {}).items():
        res = r.get("result")
        if res not in (None, "clean", "unrated"):
            out.append({"engine": e.split(":")[-1], "result": res})
    return out

def ident(target):
    # simple v4/v6/domain discriminator
    if ":" in target: return target, "ip_addresses"
    try:
        b = target.split(".")[-1]
        int(b)  # last label numeric => looks like a v4 IP
        return target, "ip_addresses"
    except ValueError:
        return target, "domains"

def main():
    if len(sys.argv) < 2:
        print(__doc__); return 1
    argv = sys.argv[1:]
    if re.fullmatch(r"[0-9a-fA-F]{64}", argv[0]):
        key, targets = argv[0], argv[1:]
    else:
        key, targets = os.environ.get("VT_API_KEY", ""), argv
    if not key:
        print("No key: export VT_API_KEY or pass the 64-hex VT API key as the first argument.")
        return 1
    for t in targets:
        print("#" * 62)
        idv, kind = ident(t)
        if kind == "ip_addresses":
            print("## IP:", idv)
            d = vt_get(f"https://www.virustotal.com/api/v3/ip_addresses/{idv}", key)
            if "error" in d: print("ERR", d.get("error")); continue
            a = d["data"]["attributes"]
            print(json.dumps(ip_ipinfo(a), ensure_ascii=False, indent=2))
            det = ip_detections(a)
            print("\nDETECTIONS (non-clean):", json.dumps(det, ensure_ascii=False, indent=2) if det else "none")
        else:
            print("## DOMAIN:", idv)
            d = vt_get(f"https://www.virustotal.com/api/v3/domains/{idv}", key)
            if "error" in d: print("ERR", d.get("error")); continue
            a = d["data"]["attributes"]
            print(json.dumps({
                "id": d["data"]["id"],
                "registrar": a.get("registrar"),
                "creation": a.get("creation_date"),
                "expiry": a.get("expiration_date"),
                "last_analysis_stats": a.get("last_analysis_stats"),
                "registrant": (a.get("registrant_country"), a.get("registrant_name")),
                "last_dns_records": a.get("last_dns_records"),
            }, ensure_ascii=False, indent=2))
            # historical resolutions => migration-chain detection
            rd = vt_get(f"https://www.virustotal.com/api/v3/domains/{idv}/resolutions", key)
            print("\nHISTORICAL RESOLUTIONS (ip@date):")
            if "data" in rd:
                for x in rd["data"]:
                    print("  ", x["attributes"].get("ip_address"), x["attributes"].get("date"))
            sd = vt_get(f"https://www.virustotal.com/api/v3/domains/{idv}/subdomains", key)
            print("SUBDOMAINS:", [x["id"] for x in sd.get("data", [])] if "data" in sd else "n/a")
        time.sleep(2)  # respect ~4 req/min free limit
    return 0

if __name__ == "__main__":
    sys.exit(main())