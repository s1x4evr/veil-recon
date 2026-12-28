"""Tests for PR-9: Scope Firewall & Per-Target Rate Limiter."""

from __future__ import annotations

import pytest

from wrappers.scope import (
    PerTargetRateLimiter,
    RateLimitError,
    ScopeProfile,
    ScopeRuleSet,
    ScopeViolationError,
    enforce_scope,
    extract_targets,
)


def _sample_profile(rps: float = 0.0, burst: int = 2) -> ScopeProfile:
    return ScopeProfile.from_dict(
        {
            "name": "acme-test",
            "enabled": True,
            "passive_domains": ["example.com", "*.example.com"],
            "active_targets": ["app.example.com", "93.184.216.34", "198.51.100.0/24"],
            "excluded": ["status.example.com", "198.51.100.10"],
            "rate_limit": {"rps": rps, "burst": burst},
        }
    )


def test_ruleset_domain_wildcard_and_cidr_matching():
    rs = ScopeRuleSet.from_entries(["example.com", "*.sub.example.com", "198.51.100.0/24"])
    assert rs.matches("example.com") is True
    assert rs.matches("EXAMPLE.COM.") is True
    assert rs.matches("a.sub.example.com") is True
    assert rs.matches("sub.example.com") is False
    assert rs.matches("badexample.com") is False
    assert rs.matches("198.51.100.42") is True
    assert rs.matches("198.51.101.1") is False


def test_extract_targets_handles_urls_hosts_ips_and_flags():
    args = [
        "-p", "80,443",
        "--timeout", "30",
        "https://app.example.com:8443/login",
        "93.184.216.34",
        "--target=198.51.100.20",
    ]
    assert extract_targets(args) == ["app.example.com", "93.184.216.34", "198.51.100.20"]


def test_passive_vs_active_firewall_separation():
    profile = _sample_profile()

    # Пассивный инструмент на passive_domains — разрешён
    enforce_scope("subfinder", ["dev.example.com"], profile=profile)
    enforce_scope("doh_dns", ["example.com", "A"], profile=profile)

    # Активный инструмент на passive-only домене — ЗАБЛОКИРОВАН
    with pytest.raises(ScopeViolationError) as exc_info:
        enforce_scope("naabu", ["dev.example.com"], profile=profile)
    assert exc_info.value.reason == "out_of_scope_active"
    assert "passive_domains" in str(exc_info.value)

    # Активный инструмент на active_targets — разрешён
    enforce_scope("httpx", ["https://app.example.com/"], profile=profile)
    enforce_scope("nmap", ["198.51.100.55"], profile=profile)


def test_excluded_always_overrides_wildcard_and_cidr():
    profile = _sample_profile()

    with pytest.raises(ScopeViolationError) as exc_info:
        enforce_scope("subfinder", ["status.example.com"], profile=profile)
    assert exc_info.value.reason == "excluded"

    with pytest.raises(ScopeViolationError) as exc_info:
        enforce_scope("nmap", ["198.51.100.10"], profile=profile)
    assert exc_info.value.reason == "excluded"


def test_local_tools_bypass_scope_firewall():
    profile = _sample_profile()
    enforce_scope("asset_manage", ["get", "anything.evil.tld"], profile=profile)
    enforce_scope("exploit_search", ["nginx"], profile=profile)


def test_disabled_scope_is_backward_compatible():
    profile = ScopeProfile(enabled=False)
    enforce_scope("nmap", ["45.33.32.156"], profile=profile)


def test_per_target_rate_limiter_blocks_burst_overflow():
    profile = _sample_profile(rps=1.0, burst=2)
    limiter = PerTargetRateLimiter()

    enforce_scope("httpx", ["https://app.example.com/1"], profile=profile, rate_limiter=limiter)
    enforce_scope("httpx", ["https://app.example.com/2"], profile=profile, rate_limiter=limiter)

    with pytest.raises(RateLimitError) as exc_info:
        enforce_scope("httpx", ["https://app.example.com/3"], profile=profile, rate_limiter=limiter)
    assert exc_info.value.target == "app.example.com"
    assert exc_info.value.retry_after > 0

    # Другая цель из active_targets имеет свой независимый лимит
    enforce_scope("httpx", ["https://93.184.216.34/"], profile=profile, rate_limiter=limiter)


def test_scope_profile_from_yaml_file(tmp_path):
    cfg = tmp_path / "scope.yaml"
    cfg.write_text(
        "name: file-test\n"
        "enabled: true\n"
        "passive_domains:\n  - example.com\n"
        "active_targets:\n  - 93.184.216.34\n"
        "excluded:\n  - blocked.example.com\n",
        encoding="utf-8",
    )
    loaded = ScopeProfile.from_file(cfg)
    assert loaded.name == "file-test"
    assert loaded.enabled is True
    enforce_scope("httpx", ["93.184.216.34"], profile=loaded)
    with pytest.raises(ScopeViolationError):
        enforce_scope("httpx", ["example.com"], profile=loaded)


def test_executor_blocks_out_of_scope_with_403_and_audit(tmp_path, monkeypatch):
    from wrappers import executor

    cfg = tmp_path / "scope.yaml"
    cfg.write_text(
        "name: exec-test\n"
        "enabled: true\n"
        "passive_domains:\n  - example.com\n"
        "active_targets:\n  - app.example.com\n"
        "excluded:\n  - status.example.com\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SCANNER_SCOPE_FILE", str(cfg))
    monkeypatch.setattr(executor, "_assert_vpn_route", lambda: None)

    audit_events = []
    monkeypatch.setattr(executor, "audit", lambda ev: audit_events.append(ev))

    res = executor.execute("httpx", ["https://example.com/"])
    assert res["status"] == "error"
    assert res["code"] == "scope_violation"
    assert res["http_status"] == 403
    assert res["reason"] == "out_of_scope_active"
    assert any(e.get("event") == "tool_scope_violation" for e in audit_events)


def test_executor_returns_429_on_rate_limit(tmp_path, monkeypatch):
    from wrappers import executor
    from wrappers.scope import _RATE_LIMITER

    _RATE_LIMITER.reset()
    cfg = tmp_path / "scope_rl.yaml"
    cfg.write_text(
        "name: rl-test\n"
        "enabled: true\n"
        "active_targets:\n  - app.example.com\n"
        "rate_limit:\n  rps: 0.1\n  burst: 1\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SCANNER_SCOPE_FILE", str(cfg))
    monkeypatch.setattr(executor, "_assert_vpn_route", lambda: None)

    # Первый вызов расходует burst=1 (валидация/исполнение нам не важны, но scope пройдёт)
    monkeypatch.setattr(
        executor,
        "get_tool",
        lambda name: type(
            "Dummy", (), {"validate": staticmethod(lambda a: a), "execute": staticmethod(lambda a: {"status": "success"})}
        )(),
    )
    first = executor.execute("httpx", ["https://app.example.com/"])
    assert first.get("code") not in ("scope_violation", "rate_limited")

    # Второй вызов сразу после него должен упереться в 429 rate_limited
    second = executor.execute("httpx", ["https://app.example.com/"])
    assert second["status"] == "error"
    assert second["code"] == "rate_limited"
    assert second["http_status"] == 429
    assert second["retry_after"] > 0
    _RATE_LIMITER.reset()
