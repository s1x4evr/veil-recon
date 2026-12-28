"""Scope Firewall & Per-Target Rate Limiter (PR-9).

Enforces strict separation between passive recon domains and authorized active
scan targets, with explicit exclusions always taking precedence over wildcards.
"""

from __future__ import annotations

import ipaddress
import os
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from wrappers.validation import ValidationError


class ScopeViolationError(ValidationError):
    """Raised when a target is outside the authorized scope or explicitly excluded."""

    def __init__(self, message: str, *, tool: str = "", target: str = "", reason: str = ""):
        super().__init__(message)
        self.tool = tool
        self.target = target
        self.reason = reason


class RateLimitError(ValidationError):
    """Raised when a per-target rate limit is exceeded."""

    def __init__(self, message: str, *, target: str = "", retry_after: float = 1.0):
        super().__init__(message)
        self.target = target
        self.retry_after = retry_after


# Служебные, локальные и status-инструменты — не требуют проверки сетевого скоупа.
LOCAL_TOOLS: frozenset[str] = frozenset(
    {
        "api_limits",
        "vpn_ctl",
        "speedtest",
        "asset_manage",
        "asset_snapshot",
        "asset_diff",
        "graph_upsert",
        "graph_query",
        "graph_diff",
        "get_runbook",
        "workflow_list",
        "workflow_status",
        "exploit_search",
        "exiftool",
        "gitleaks",
        "pcap_triage",
        "nmap_status",
        "subfinder_status",
        "naabu_status",
        "nuclei_status",
        "gobuster_status",
        "testssl_status",
        "ffuf_status",
        "cve_enrich",
        "enrich_cve",
        "shodan_cve",
        "web_search",
    }
)

# Пассивная разведка и сторонние TI/OSINT API.
PASSIVE_TOOLS: frozenset[str] = frozenset(
    {
        "dns",
        "whois",
        "subfinder",
        "dnsx",
        "crtsh",
        "virustotal",
        "email_harvest",
        "email_breach_check",
        "shodan_ip",
        "shodan_ctl",
        "bgpview",
        "hackertarget_reverse",
        "robtex_ip",
        "doh_dns",
        "censys_view",
        "censys_search",
        "abuseipdb_check",
        "otx",
        "urlscan",
        "rapiddns",
        "theharvester",
        "abuse_ch",
        "rdap",
        "enrich_ip",
        "enrich_domain",
        "wayback_osint",
        "bulk_dns",
        "bulk_ip",
    }
)

# Активные инструменты, отправляющие пакеты напрямую на цель.
ACTIVE_TOOLS: frozenset[str] = frozenset(
    {
        "curl",
        "network",
        "nmap",
        "httpx",
        "browser_fetch",
        "naabu",
        "service_fingerprint",
        "nuclei_audit",
        "usql",
        "favicon_hash",
        "katana",
        "gobuster",
        "html_artifacts",
        "jarm",
        "wafw00f",
        "testssl",
        "ffuf",
        "workflow_run",
    }
)

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


@dataclass
class ScopeRuleSet:
    """Compiled IP/CIDR, exact domain, and wildcard domain matchers."""

    domains: set[str] = field(default_factory=set)
    wildcards: set[str] = field(default_factory=set)  # stored without "*."
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)

    @classmethod
    def from_entries(cls, entries: list[str] | None) -> "ScopeRuleSet":
        ruleset = cls()
        for raw in entries or []:
            item = str(raw).strip().lower()
            if not item:
                continue
            if item.startswith("*."):
                suffix = item[2:].rstrip(".")
                if suffix:
                    ruleset.wildcards.add(suffix)
                continue
            try:
                net = ipaddress.ip_network(item, strict=False)
                ruleset.networks.append(net)
                continue
            except ValueError:
                pass
            ruleset.domains.add(item.rstrip("."))
        return ruleset

    def matches(self, target: str) -> bool:
        norm = target.strip().lower().rstrip(".")
        if not norm:
            return False
        # 1. IP / CIDR check
        try:
            addr = ipaddress.ip_address(norm)
            return any(addr in net for net in self.networks)
        except ValueError:
            pass
        try:
            target_net = ipaddress.ip_network(norm, strict=False)
        except ValueError:
            pass
        else:
            # Narrow by isinstance so subnet_of() gets concrete classes (pyright).
            if isinstance(target_net, ipaddress.IPv4Network):
                return any(
                    isinstance(net, ipaddress.IPv4Network) and target_net.subnet_of(net) for net in self.networks
                )
            if isinstance(target_net, ipaddress.IPv6Network):
                return any(
                    isinstance(net, ipaddress.IPv6Network) and target_net.subnet_of(net) for net in self.networks
                )
        # 2. Exact domain check
        if norm in self.domains:
            return True
        # 3. Wildcard domain check (*.example.com matches a.example.com, NOT example.com or badexample.com)
        for suffix in self.wildcards:
            if norm.endswith("." + suffix):
                return True
        return False


@dataclass
class ScopeProfile:
    """Loaded scope firewall profile."""

    name: str = "default"
    enabled: bool = False
    passive: ScopeRuleSet = field(default_factory=ScopeRuleSet)
    active: ScopeRuleSet = field(default_factory=ScopeRuleSet)
    excluded: ScopeRuleSet = field(default_factory=ScopeRuleSet)
    rps: float = 0.0
    burst: int = 1

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "ScopeProfile":
        if not data:
            return cls(enabled=False)
        rl = data.get("rate_limit") or {}
        rps = float(rl.get("rps") or 0.0)
        burst = max(1, int(rl.get("burst") or max(1, int(rps) if rps >= 1 else 1)))
        return cls(
            name=str(data.get("name") or "default"),
            enabled=bool(data.get("enabled", True)),
            passive=ScopeRuleSet.from_entries(data.get("passive_domains")),
            active=ScopeRuleSet.from_entries(data.get("active_targets")),
            excluded=ScopeRuleSet.from_entries(data.get("excluded")),
            rps=rps,
            burst=burst,
        )

    @classmethod
    def from_file(cls, path: str | Path) -> "ScopeProfile":
        p = Path(path)
        if not p.is_file():
            raise FileNotFoundError(f"Scope file not found: {p}")
        with p.open("r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        if not isinstance(data, dict):
            raise ValueError(f"Invalid scope YAML structure in {p}")
        return cls.from_dict(data)


class PerTargetRateLimiter:
    """Thread-safe token-bucket rate limiter per target."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}  # target -> (tokens, last_ts)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def check(self, target: str, rps: float, burst: int) -> None:
        if rps <= 0:
            return
        now = time.monotonic()
        key = target.strip().lower()
        with self._lock:
            tokens, last_ts = self._buckets.get(key, (float(burst), now))
            elapsed = max(0.0, now - last_ts)
            tokens = min(float(burst), tokens + elapsed * rps)
            if tokens < 1.0:
                retry_after = round((1.0 - tokens) / rps, 2)
                self._buckets[key] = (tokens, now)
                raise RateLimitError(
                    f"Per-target rate limit exceeded for {key} ({rps} rps). Retry in {retry_after}s",
                    target=key,
                    retry_after=retry_after,
                )
            self._buckets[key] = (tokens - 1.0, now)


_RATE_LIMITER = PerTargetRateLimiter()


def load_active_scope() -> ScopeProfile:
    """Load scope profile from SCANNER_SCOPE_FILE env var if configured."""
    scope_path = os.environ.get("SCANNER_SCOPE_FILE", "").strip()
    if not scope_path:
        return ScopeProfile(enabled=False)
    return ScopeProfile.from_file(scope_path)


def _rule_count(ruleset: ScopeRuleSet) -> int:
    return len(ruleset.domains) + len(ruleset.wildcards) + len(ruleset.networks)


def scope_summary(profile: ScopeProfile | None = None) -> dict[str, Any]:
    """Компактная read-only сводка активного scope-профиля (PR-9, этап 2).

    Если SCANNER_SCOPE_FILE задан, но файл отсутствует/битый — не падает,
    а возвращает {"enabled": False, "error": ...} (health не должен деградировать
    из-за конфигурации скоупа).
    """
    if profile is None:
        try:
            profile = load_active_scope()
        except Exception as exc:  # noqa: BLE001 — summary обязан деградировать мягко
            return {"enabled": False, "error": str(exc)}
    return {
        "enabled": profile.enabled,
        "name": profile.name,
        "passive_rules": _rule_count(profile.passive),
        "active_rules": _rule_count(profile.active),
        "excluded_rules": _rule_count(profile.excluded),
        "rps": profile.rps,
        "burst": profile.burst,
    }


def _tool_mode(tool: str) -> str:
    if tool in LOCAL_TOOLS:
        return "local"
    if tool in PASSIVE_TOOLS:
        return "passive"
    return "active"


def dry_run_scope(
    tool: str,
    args: list[str] | tuple[str, ...] | None,
    *,
    profile: ScopeProfile | None = None,
) -> dict[str, Any]:
    """Предпросмотр решения Scope Firewall для (tool, args).

    Та же логика, что у enforce_scope(), но без исключений, без расхода токенов
    rate limiter и без сетевых вызовов. Возвращает dict с решением и причиной.
    """
    mode = _tool_mode(tool)
    targets = extract_targets(args)

    if mode == "local":
        return {"allowed": True, "tool": tool, "targets": targets, "mode": "local", "reason": "ok"}

    if profile is None:
        try:
            profile = load_active_scope()
        except Exception as exc:  # noqa: BLE001 — dry-run не должен падать на битом конфиге
            return {
                "allowed": False,
                "tool": tool,
                "targets": targets,
                "blocked_target": None,
                "reason": "scope_load_error",
                "error": str(exc),
            }

    if not profile.enabled:
        return {"allowed": True, "tool": tool, "targets": targets, "mode": mode, "reason": "scope_disabled"}

    is_passive = tool in PASSIVE_TOOLS
    for target in targets:
        # 1. Exclusions always win
        if profile.excluded.matches(target):
            return {
                "allowed": False,
                "tool": tool,
                "targets": targets,
                "blocked_target": target,
                "mode": mode,
                "reason": "excluded",
                "error": f"Target '{target}' is explicitly excluded by scope profile '{profile.name}'",
            }
        # 2. Passive vs Active firewall
        if is_passive:
            if not (profile.passive.matches(target) or profile.active.matches(target)):
                return {
                    "allowed": False,
                    "tool": tool,
                    "targets": targets,
                    "blocked_target": target,
                    "mode": mode,
                    "reason": "out_of_scope_passive",
                    "error": f"Target '{target}' is outside passive/active scope '{profile.name}' for tool '{tool}'",
                }
        else:
            if not profile.active.matches(target):
                hint = (
                    " (present only in passive_domains; active scanning blocked)"
                    if profile.passive.matches(target)
                    else ""
                )
                return {
                    "allowed": False,
                    "tool": tool,
                    "targets": targets,
                    "blocked_target": target,
                    "mode": mode,
                    "reason": "out_of_scope_active",
                    "error": f"Target '{target}' is outside active_targets in scope '{profile.name}' for tool '{tool}'{hint}",
                }
        # Rate limit в dry-run НЕ расходуется намеренно.

    return {"allowed": True, "tool": tool, "targets": targets, "mode": mode, "reason": "ok"}


def _normalize_candidate(token: str) -> str | None:
    """Extract normalized host/IP/CIDR from a raw CLI token, or None if not a target."""
    s = token.strip()
    if not s or s.startswith("-"):
        return None
    # URL with scheme
    if "://" in s:
        parsed = urlparse(s)
        host = parsed.hostname
        return host.lower().rstrip(".") if host else None
    # Strip path if present (e.g. example.com/admin)
    if "/" in s:
        # Could be CIDR like 198.51.100.0/24
        try:
            ipaddress.ip_network(s, strict=False)
            return s.lower()
        except ValueError:
            s = s.split("/", 1)[0]
    # Strip :port for host:port (avoid breaking IPv6)
    if s.count(":") == 1:
        host_part, port_part = s.rsplit(":", 1)
        if port_part.isdigit():
            s = host_part
    # Bare IP
    try:
        return str(ipaddress.ip_address(s.strip("[]"))).lower()
    except ValueError:
        pass
    # Bare domain
    low = s.lower().rstrip(".")
    if _DOMAIN_RE.match(low):
        return low
    return None


def extract_targets(args: list[str] | tuple[str, ...] | None) -> list[str]:
    """Extract unique target hosts/IPs/CIDRs from tool CLI arguments."""
    if not args:
        return []
    seen: list[str] = []
    skip_next = False
    value_flags = {
        "-p",
        "--ports",
        "--port",
        "--timeout",
        "--profile",
        "--mode",
        "--confirm-token",
        "--format",
        "--limit",
        "--wordlist",
        "--tags",
        "--severity",
        "--header",
        "-H",
        "--user-agent",
        "--depth",
        "--type",
        "--record-type",
        "--action",
        "--workflow",
    }
    for raw in args:
        token = str(raw)
        if skip_next:
            skip_next = False
            continue
        if token in value_flags:
            skip_next = True
            continue
        if token.startswith("--") and "=" in token:
            flag, val = token.split("=", 1)
            if flag in {"--target", "--url", "--host", "--domain", "--ip"}:
                cand = _normalize_candidate(val)
                if cand and cand not in seen:
                    seen.append(cand)
            continue
        cand = _normalize_candidate(token)
        if cand and cand not in seen:
            seen.append(cand)
    return seen


def enforce_scope(
    tool: str,
    args: list[str] | tuple[str, ...] | None,
    *,
    profile: ScopeProfile | None = None,
    rate_limiter: PerTargetRateLimiter | None = None,
) -> None:
    """Validate tool targets against the active ScopeProfile and rate limits."""
    if tool in LOCAL_TOOLS:
        return

    scope = profile if profile is not None else load_active_scope()
    if not scope.enabled:
        return

    targets = extract_targets(args)
    if not targets:
        return

    is_passive = tool in PASSIVE_TOOLS
    limiter = rate_limiter if rate_limiter is not None else _RATE_LIMITER

    for target in targets:
        # 1. Exclusions always win
        if scope.excluded.matches(target):
            raise ScopeViolationError(
                f"Target '{target}' is explicitly excluded by scope profile '{scope.name}'",
                tool=tool,
                target=target,
                reason="excluded",
            )

        # 2. Passive vs Active firewall
        if is_passive:
            if not (scope.passive.matches(target) or scope.active.matches(target)):
                raise ScopeViolationError(
                    f"Target '{target}' is outside passive/active scope '{scope.name}' for tool '{tool}'",
                    tool=tool,
                    target=target,
                    reason="out_of_scope_passive",
                )
        else:
            # Active (or unknown) tools require explicit active_targets match
            if not scope.active.matches(target):
                hint = (
                    " (present only in passive_domains; active scanning blocked)"
                    if scope.passive.matches(target)
                    else ""
                )
                raise ScopeViolationError(
                    f"Target '{target}' is outside active_targets in scope '{scope.name}' for tool '{tool}'{hint}",
                    tool=tool,
                    target=target,
                    reason="out_of_scope_active",
                )
            # 3. Per-target rate limit applies to active tools
            limiter.check(target, scope.rps, scope.burst)
