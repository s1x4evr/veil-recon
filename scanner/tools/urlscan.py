#!/usr/bin/env python3
"""URLScan.io wrapper for passive search and active page triage."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import urllib.error
import urllib.request
from urllib.parse import quote, urlparse

from wrappers.common import read_limited_response
from wrappers.policy import get_tool_cache_ttl
from wrappers.quotas import check_and_deduct, refund
from wrappers.storage import get_cached_response, set_cached_response
from wrappers.validation import ValidationError, check_target, validate_url

DEFAULT_TIMEOUT = 25
SUBMIT_TIMEOUT = 45
BASE_URL = "https://urlscan.io/api/v1"
USER_AGENT = "ScannerSecurityResearch/2.0"
COST_PER_QUERY = 1
DEFAULT_CACHE_TTL = 86400  # 24h — только для подкоманды search


def _extract_no_cache(args: list) -> bool:
    return any(str(item).strip().lower() in {"--no-cache", "no-cache", "nocache"} for item in args)


UUID_RE = re.compile(
    r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$",
    re.IGNORECASE,
)


def get_api_key() -> str:
    """Retrieve URLScan.io API key from environment."""
    api_key = os.getenv("URLSCAN_API_KEY", "").strip()
    if not api_key:
        raise ValidationError("URLScan API key missing. Set URLSCAN_API_KEY in environment.")
    return api_key


# D-6 (v1.2.6): поля структурированного фильтра URLScan search API. Bare-
# домены обёртываются в `domain:<host>` в _build_search_query, поэтому
# «сырой» полнотекстовый поиск по тексту страницы (главная причина мусорных
# и ложных 0-результатов в live-аудите v1.2.5) больше не используется.
_EXPLICIT_FILTER_RE = re.compile(
    r"^(domain|task\.domain|page\.domain|ip|net|asn|country|server|page\.[a-z]+"
    r"|filename|title|hash|sha256|sha1|md5|url|portal|cert\.issuer|_searchbox|_query)\s*[:=]",
    re.IGNORECASE,
)


def _build_search_query(target: str) -> str:
    """D-6 (v1.2.6): структурированный фильтр для search-подкоманды.

    * IPv4/IPv6 literal → ``ip:<addr>`` (URLScan поддерживает ip-фильтр);
    * bare hostname → ``domain:<host>`` (точное доменное совпадение вместо
      полнотекстового поиска);
    * запрос, уже содержащий оператор/логику/пробелы (сложный запрос) →
      передаётся как есть — поведение прежних вызовов не ломается.
    """
    raw = str(target).strip()
    if not raw:
        return raw
    if _EXPLICIT_FILTER_RE.match(raw):
        return raw
    if re.search(r"\s|\"|'|\bor\b|\band\b|\bnot\b|\*", raw, re.IGNORECASE):
        return raw
    try:
        ipaddress.ip_address(raw)
        return f"ip:{raw}"
    except ValueError:
        pass
    return f"domain:{raw}"


def validate(args: list) -> list:
    """Validate urlscan arguments."""
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: urlscan [search|submit] <target> [--no-cache]")

    no_cache = _extract_no_cache(args)
    clean_args = [
        str(item).strip()
        for item in args
        if str(item).strip() and str(item).strip().lower() not in {"--no-cache", "no-cache", "nocache"}
    ]
    if len(clean_args) not in {1, 2}:
        raise ValidationError("Usage: urlscan [search|submit] <target> [--no-cache]")

    get_api_key()

    if len(clean_args) == 2:
        action = clean_args[0].lower()
        target = clean_args[1]
    else:
        target = clean_args[0]
        action = "submit" if target.startswith(("http://", "https://")) else "search"

    if not target:
        raise ValidationError("Target cannot be empty")

    if action not in {"search", "submit"}:
        raise ValidationError("Action must be either 'search' or 'submit'")

    if action == "submit":
        if not target.startswith(("http://", "https://")):
            target = f"https://{target}"
        parsed = urlparse(target)
        if not parsed.hostname:
            raise ValidationError("Invalid URL for submission")
        ok, _, error = check_target(parsed.hostname)
        if not ok:
            raise ValidationError(f"Target validation failed: {error}")

    return [action, target, no_cache]


def _search(query: str, timeout: int) -> dict:
    api_key = get_api_key()

    allowed, quota_info = check_and_deduct("urlscan", cost=COST_PER_QUERY)
    if not allowed:
        return {
            "status": "rejected",
            "action": "search",
            "query": query,
            "error": "URLScan daily budget exhausted (1000 queries/day).",
            "quota_info": quota_info,
        }

    encoded_q = quote(query, safe="")
    url = f"{BASE_URL}/search/?q={encoded_q}&size=10"

    req = urllib.request.Request(
        url,
        headers={
            "API-Key": api_key,
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(read_limited_response(resp).decode("utf-8"))
            results = []
            for item in data.get("results", []):
                page = item.get("page", {})
                task = item.get("task", {})
                results.append(
                    {
                        "url": page.get("url"),
                        "domain": page.get("domain"),
                        "ip": page.get("ip"),
                        "asn": page.get("asnname"),
                        "country": page.get("country"),
                        "server": page.get("server"),
                        "time": task.get("time"),
                        "result_url": item.get("result"),
                        "screenshot": item.get("screenshot"),
                    }
                )

            return {
                "status": "success",
                "action": "search",
                "query": query,
                "total": data.get("total", 0),
                "results": results,
                "quota_info": quota_info,
            }
    except Exception:
        refund("urlscan", cost=COST_PER_QUERY)
        raise


def _submit(target_url: str, timeout: int) -> dict:
    api_key = get_api_key()

    allowed, quota_info = check_and_deduct("urlscan", cost=COST_PER_QUERY)
    if not allowed:
        return {
            "status": "rejected",
            "action": "submit",
            "url": target_url,
            "error": "URLScan daily budget exhausted (1000 queries/day).",
            "quota_info": quota_info,
        }

    url = f"{BASE_URL}/scan/"
    payload = json.dumps(
        {
            "url": target_url,
            "visibility": "unlisted",
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=payload,
        headers={
            "API-Key": api_key,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
        method="POST",
    )

    submit_req_timeout = max(5, min(SUBMIT_TIMEOUT, int(timeout) - 10))
    poll_sleep = max(1, min(6, int(timeout) // 5))
    poll_req_timeout = max(4, min(10, int(timeout) - submit_req_timeout - poll_sleep))

    try:
        with urllib.request.urlopen(req, timeout=submit_req_timeout) as resp:
            sub_resp = json.loads(read_limited_response(resp).decode("utf-8"))
    except Exception:
        refund("urlscan", cost=COST_PER_QUERY)
        raise

    scan_uuid = str(sub_resp.get("uuid", "")).strip()
    if not UUID_RE.fullmatch(scan_uuid):
        refund("urlscan", cost=COST_PER_QUERY)
        return {
            "status": "error",
            "action": "submit",
            "url": target_url,
            "error": "URLScan did not return a valid scan UUID",
        }

    safe_result_page = f"https://urlscan.io/result/{scan_uuid}/"
    safe_api_result_url = validate_url(f"{BASE_URL}/result/{scan_uuid}/")

    time.sleep(poll_sleep)
    try:
        poll_req = urllib.request.Request(
            safe_api_result_url,
            headers={"API-Key": api_key, "User-Agent": USER_AGENT},
        )
        with urllib.request.urlopen(poll_req, timeout=poll_req_timeout) as p_resp:
            full_res = json.loads(read_limited_response(p_resp).decode("utf-8"))
            page_data = full_res.get("page", {})
            lists = full_res.get("lists", {})
            return {
                "status": "success",
                "action": "submit",
                "url": target_url,
                "scan_uuid": scan_uuid,
                "result_page": safe_result_page,
                "ip": page_data.get("ip"),
                "asn": page_data.get("asnname"),
                "ips_contacted": lists.get("ips", [])[:15],
                "domains_contacted": lists.get("domains", [])[:15],
                "screenshot": full_res.get("task", {}).get("screenshotURL"),
                "quota_info": quota_info,
            }
    except Exception:
        return {
            "status": "partial",
            "result_ready": False,
            "action": "submit",
            "url": target_url,
            "scan_uuid": scan_uuid,
            "message": "Scan submitted to URLScan sandbox; result is still processing.",
            "result_page": safe_result_page,
            "quota_info": quota_info,
        }


def execute(args: list | tuple, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Execute URLScan operation.

    Batch 14 / PR-1: TTL-кэш подключён строго для подкоманды `search`.
    `submit` не кэшируется ни на чтение, ни на запись — каждый вызов обязан
    создавать свежий скан, иначе повторный вызов вернул бы старый UUID и
    подача нового скана молча ломалась.
    """
    action, target = args[0], args[1]
    no_cache = bool(args[2]) if len(args) > 2 else False

    try:
        if action == "search":
            # D-6 (v1.2.6): нормализация ДО кэш-ключа — bare-домен и его
            # структурированный эквивалент дают один и тот же ключ.
            search_query = _build_search_query(target)
            cache_ttl = get_tool_cache_ttl("urlscan", DEFAULT_CACHE_TTL)
            cache_key = f"search:{search_query.strip().lower()}"

            if not no_cache and cache_ttl > 0:
                cached = get_cached_response("urlscan", cache_key)
                if cached is not None:
                    return cached

            search_res = _search(search_query, timeout)
            # В api_cache только успешные ответы: ошибки апстрима (status=error)
            # и "rejected" (квота) не кэшируются.
            if cache_ttl > 0 and search_res.get("status") == "success":
                set_cached_response("urlscan", cache_key, target, search_res, cache_ttl)
            return search_res
        return _submit(target, timeout)
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            return {"status": "error", "error": "HTTP 429: URLScan rate limit reached"}
        if exc.code == 400:
            return {"status": "error", "error": "HTTP 400: Invalid query syntax or submission rejected"}
        if exc.code == 401:
            return {"status": "error", "error": "HTTP 401: Unauthorized URLScan API key"}
        return {"status": "error", "error": f"HTTP {exc.code}: {exc.reason}"}
    except Exception as exc:
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
