#!/usr/bin/env python3
"""Regression test suite for Scanner security gates, SSRF controls, EASM storage, quotas, and MCP contracts."""

from __future__ import annotations

import email.message
import ssl
import urllib.error

from datetime import datetime, timedelta, timezone
import hashlib
import io
import ipaddress
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
from subprocess import TimeoutExpired, run
import threading
import time
import urllib.parse
from unittest.mock import MagicMock, patch
import pytest
import yaml

from api.jobs import Job, JobManager
from scanner_mcp import audit as mcp_audit
from scanner_mcp import server as mcp_server
from storage import fact_graph as fact_graph_mod
from tools import (
    abuse_ch,
    abuseipdb_check,
    asset_manage,
    bgpview,
    browser,
    bulk_dns,
    bulk_ip,
    censys_search,
    censys_view,
    curl,
    dnsx,
    doh_dns,
    email_breach_check,
    enrich_domain,
    enrich_ip,
    exiftool,
    favicon_hash,
    ffuf,
    ffuf_status,
    gitleaks,
    gobuster_status,
    graph_upsert as graph_upsert_tool,
    hackertarget_reverse,
    html_artifacts,
    httpx,
    jarm,
    katana,
    naabu,
    naabu_status,
    nmap,
    nmap_status,
    nuclei_audit,
    nuclei_status,
    otx,
    rdap,
    robtex_ip,
    runbook,
    service_fingerprint,
    shodan_ip,
    subfinder_status,
    testssl,
    testssl_status,
    urlscan,
    usql,
    virustotal,
    vpn_ctl,
    wafw00f,
    web_search,
)
from wrappers import common as common_mod
from wrappers import quotas as quotas_mod
from wrappers import redaction as redaction_mod
from wrappers.confirmation import ConfirmationManager
from wrappers.executor import NO_SLOT_TOOLS, _enforce_max_output, execute_nested
from wrappers.storage import (
    acknowledge_events,
    get_asset,
    get_cached_response,
    get_events,
    infer_asset_type,
    record_snapshot,
    set_cached_response,
    upsert_asset,
)
from wrappers.validation import (
    ValidationError,
    parse_and_validate_url,
    validate_path_within,
    validate_url,
)


# ==============================================================================
# 1. Nmap & VPN Control Confirmation Gates (C1 + H4 + P3-5)
# ==============================================================================


def test_nmap_rejects_client_confirmed_flag():
    with pytest.raises(ValidationError, match="prohibited"):
        nmap.validate(["vuln", "1.1.1.1", "443", "--confirmed"])

    with pytest.raises(ValidationError, match="prohibited"):
        nmap.validate(["full-ports", "1.1.1.1", "--confirm"])


def test_nmap_requires_and_consumes_single_use_sqlite_token(tmp_path: Path):
    mgr = ConfirmationManager(ttl=300, db_path=tmp_path / "confirm.db")
    with patch.object(nmap, "confirmation_manager", mgr):
        with pytest.raises(nmap.ConfirmationRequired) as exc_info:
            nmap.validate(["vuln", "1.1.1.1", "443"])

        token = exc_info.value.token
        assert token and token.startswith("CNF-") and len(token) == 36

        with pytest.raises(ValidationError, match="Invalid or expired"):
            nmap.validate(["vuln", "8.8.8.8", "443", "--confirm-token", token])

        validated = nmap.validate(["vuln", "1.1.1.1", "443", "--confirm-token", token])
        assert validated == ["vuln", "1.1.1.1", "443", None, True]

        with pytest.raises(ValidationError, match="Invalid or expired"):
            nmap.validate(["vuln", "1.1.1.1", "443", "--confirm-token", token])


def test_nmap_status_rejects_invalid_uuid():
    with pytest.raises(ValidationError):
        nmap_status.validate(["../../etc/passwd"])


def test_vpn_ctl_requires_api_token_and_confirmation_for_mutations(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(vpn_ctl, "VPN_API_TOKEN", "")
    monkeypatch.delenv("SKIP_VPN_TOKEN_CHECK", raising=False)
    with pytest.raises(ValidationError, match="VPN_API_TOKEN"):
        vpn_ctl.validate(["status"])

    monkeypatch.setattr(vpn_ctl, "VPN_API_TOKEN", "test-secret-token")
    mgr = ConfirmationManager(ttl=300, db_path=tmp_path / "vpn_confirm.db")
    with patch.object(vpn_ctl, "confirmation_manager", mgr):
        assert vpn_ctl.validate(["status"]) == ["status"]
        assert vpn_ctl.validate(["list"]) == ["list"]

        with pytest.raises(vpn_ctl.ConfirmationRequired) as exc_info:
            vpn_ctl.validate(["switch", "01_exit_warp.conf"])

        token = exc_info.value.token
        assert token and token.startswith("CNF-")

        with pytest.raises(ValidationError, match="Invalid or expired"):
            vpn_ctl.validate(["switch", "02_exit_alt.conf", "--confirm-token", token])

        assert vpn_ctl.validate(["switch", "01_exit_warp.conf", "--confirm-token", token]) == [
            "switch",
            "01_exit_warp.conf",
        ]
        with pytest.raises(ValidationError, match="Invalid or expired"):
            vpn_ctl.validate(["switch", "01_exit_warp.conf", "--confirm-token", token])


def test_vpn_ctl_no_warp_confirmation_message_has_warning(tmp_path: Path, monkeypatch):
    """Этап 3 (C2): switch на NO_WARP-профиль обязан нести явное предупреждение NO_WARP."""
    monkeypatch.setattr(vpn_ctl, "VPN_API_TOKEN", "test-secret-token")
    mgr = ConfirmationManager(ttl=300, db_path=tmp_path / "vpn_nowarp_msg.db")
    with patch.object(vpn_ctl, "confirmation_manager", mgr):
        with pytest.raises(vpn_ctl.ConfirmationRequired) as exc_info:
            vpn_ctl.validate(["switch", "awg_swe_no_WARP.conf"])
        msg = str(exc_info.value)
        assert "NO_WARP" in msg
        assert "DISABLED" in msg

        # Обычный WARP-профиль — без NO_WARP-предупреждения
        with pytest.raises(vpn_ctl.ConfirmationRequired) as exc_info2:
            vpn_ctl.validate(["switch", "01_awg_fr.conf"])
        assert "NO_WARP" not in str(exc_info2.value)

        # no-warp в любом регистре/разделителе тоже ловится
        for name in ("awg_no_warp.conf", "awg-no-warp.conf", "03_NOWARP_eu.conf"):
            with pytest.raises(vpn_ctl.ConfirmationRequired) as exc_info3:
                vpn_ctl.validate(["switch", name])
            assert "NO_WARP" in str(exc_info3.value)


def test_vpn_ctl_no_warp_token_bound_to_profile_and_intent(tmp_path: Path, monkeypatch):
    """Этап 3 (C2): токен подтверждения привязан и к имени профиля, и к намерению allow_no_warp."""
    monkeypatch.setattr(vpn_ctl, "VPN_API_TOKEN", "test-secret-token")
    mgr = ConfirmationManager(ttl=300, db_path=tmp_path / "vpn_nowarp_bind.db")
    with patch.object(vpn_ctl, "confirmation_manager", mgr):
        with pytest.raises(vpn_ctl.ConfirmationRequired) as exc_info:
            vpn_ctl.validate(["switch", "awg_swe_no_WARP.conf"])
        token = exc_info.value.token

        # Токен для no_WARP НЕ подтверждает switch на WARP-профиль (другой action_hash)
        with pytest.raises(ValidationError, match="Invalid or expired"):
            vpn_ctl.validate(["switch", "01_awg_fr.conf", "--confirm-token", token])

        # Токен для WARP-профиля НЕ подтверждает switch на no_WARP-профиль
        with pytest.raises(vpn_ctl.ConfirmationRequired) as exc_info2:
            vpn_ctl.validate(["switch", "01_awg_fr.conf"])
        with pytest.raises(ValidationError, match="Invalid or expired"):
            vpn_ctl.validate(["switch", "awg_swe_no_WARP.conf", "--confirm-token", exc_info2.value.token])

        # Подтверждённый токен работает ровно для своего профиля и однократно
        assert vpn_ctl.validate(["switch", "awg_swe_no_WARP.conf", "--confirm-token", token]) == [
            "switch",
            "awg_swe_no_WARP.conf",
        ]
        with pytest.raises(ValidationError, match="Invalid or expired"):
            vpn_ctl.validate(["switch", "awg_swe_no_WARP.conf", "--confirm-token", token])


def test_vpn_ctl_execute_sends_allow_no_warp_only_for_no_warp_profiles(tmp_path: Path, monkeypatch):
    """Этап 3 (C2): в POST /switch уходит allow_no_warp=true только для NO_WARP-профилей."""
    monkeypatch.setattr(vpn_ctl, "VPN_API_TOKEN", "test-secret-token")
    captured: list = []

    class FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, n=-1):  # noqa: ARG002
            return b'{"healthy": true}'

    def fake_urlopen(req, timeout=None):  # noqa: ARG001
        captured.append(req)
        return FakeResp()

    monkeypatch.setattr(vpn_ctl.urllib.request, "urlopen", fake_urlopen)

    res = vpn_ctl.execute(["switch", "awg_swe_no_WARP.conf"])
    assert res["returncode"] == 0
    payload = json.loads(captured[0].data)
    assert payload == {"profile": "awg_swe_no_WARP.conf", "allow_no_warp": True}

    vpn_ctl.execute(["switch", "01_awg_fr.conf"])
    payload = json.loads(captured[1].data)
    assert payload == {"profile": "01_awg_fr.conf", "allow_no_warp": False}

    # rotate не несёт profile/allow_no_warp
    vpn_ctl.execute(["rotate"])
    assert captured[2].data is None


# ==============================================================================
# 2. USQL Password Redaction, Gitleaks Redaction & Job Retention
# ==============================================================================


def test_usql_does_not_leak_password_in_validation_error():
    secret_pass = "SuperSecretDbPass_991!"
    with pytest.raises(ValidationError) as exc_info:
        usql.validate(["postgres", "1.1.1.1", "5432", "admin", secret_pass])

    assert secret_pass not in str(exc_info.value)
    assert "Got 5 args" in str(exc_info.value)


def test_gitleaks_passes_redact_and_strips_secret_field(tmp_path: Path):
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    captured_cmd = []

    def fake_run(cmd, **kwargs):
        captured_cmd.extend(cmd)
        report_idx = cmd.index("--report-path") + 1
        Path(cmd[report_idx]).write_text(
            json.dumps([{"RuleID": "generic-api-key", "Secret": "RAW_LEAK_123", "Match": "REDACTED"}]),
            encoding="utf-8",
        )
        proc = MagicMock()
        proc.returncode = 1
        proc.stderr = ""
        return proc

    with patch("tools.gitleaks.run", side_effect=fake_run):
        res = gitleaks.execute([str(repo_dir)])

    assert "--redact" in captured_cmd
    assert res["findings_count"] == 1
    assert "Secret" not in res["findings"][0]
    assert "RAW_LEAK_123" not in json.dumps(res)


def test_job_manager_masks_usql_password_and_sweeps_expired_files(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("api.jobs.BASE_DIR", tmp_path)
    jobs_dir = tmp_path / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)

    old_ts = time.time() - 7200

    old_job = jobs_dir / "11111111-1111-1111-1111-111111111111.json"
    old_out = jobs_dir / "11111111-1111-1111-1111-111111111111.out"
    old_job.write_text(
        json.dumps({"status": "finished", "end_time": old_ts}),
        encoding="utf-8",
    )
    old_out.write_text("[]", encoding="utf-8")
    os.utime(old_job, (old_ts, old_ts))
    os.utime(old_out, (old_ts, old_ts))

    orphan_out = jobs_dir / "44444444-4444-4444-4444-444444444444.out"
    orphan_out.write_text("[]", encoding="utf-8")
    os.utime(orphan_out, (old_ts, old_ts))

    old_gobuster_res = jobs_dir / "gobuster_55555555-5555-5555-5555-555555555555.results.txt"
    old_gobuster_res.write_text("/admin (Status: 200)\n", encoding="utf-8")
    os.utime(old_gobuster_res, (old_ts, old_ts))

    old_tmp = jobs_dir / ".job_stale123.tmp"
    old_tmp.write_text("{}", encoding="utf-8")
    os.utime(old_tmp, (old_ts, old_ts))

    fresh_job = jobs_dir / "22222222-2222-2222-2222-222222222222.json"
    fresh_job.write_text(
        json.dumps({"status": "finished", "end_time": time.time()}),
        encoding="utf-8",
    )

    jm = JobManager(retention_seconds=3600)
    jm._stop_retention.set()

    secret_pass = "UltraSecretPass_777!"
    job = Job(
        job_id="33333333-3333-3333-3333-333333333333",
        tool="usql",
        args=["postgres", "1.1.1.1", 5432, "admin", secret_pass, "prod", "SELECT 1;"],
    )
    serialized = jm.serialize(job)
    assert secret_pass not in json.dumps(serialized)
    assert serialized["args"][4] == "******"

    swept = jm._sweep_finished_jobs()
    assert swept >= 4
    assert not old_job.exists()
    assert not old_out.exists()
    assert not orphan_out.exists()
    assert not old_gobuster_res.exists()
    assert not old_tmp.exists()
    assert fresh_job.exists()


def test_status_tools_reject_foreign_job_tool(tmp_path: Path, monkeypatch):
    jobs_dir = tmp_path / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(naabu_status, "JOBS_DIR", str(jobs_dir))
    monkeypatch.setattr(gobuster_status, "JOBS_DIR", str(jobs_dir))
    monkeypatch.setattr(ffuf_status, "JOBS_DIR", str(jobs_dir))

    foreign_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    job_file = jobs_dir / f"{foreign_uuid}.json"
    original_payload = {"job_id": foreign_uuid, "tool": "nmap", "status": "running", "worker_pid": 999999}
    job_file.write_text(json.dumps(original_payload), encoding="utf-8")

    for mod in (naabu_status, gobuster_status, ffuf_status):
        res = mod.execute([foreign_uuid])
        assert res["status"] == "error"
        assert "belongs to tool 'nmap'" in res["error"]

    assert json.loads(job_file.read_text(encoding="utf-8")) == original_payload


def test_status_tools_grace_window_and_expiry_when_worker_pid_is_none(tmp_path: Path, monkeypatch):
    jobs_dir = tmp_path / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)

    for mod in (
        nmap_status,
        naabu_status,
        testssl_status,
        nuclei_status,
        ffuf_status,
        gobuster_status,
        subfinder_status,
    ):
        monkeypatch.setattr(mod, "JOBS_DIR", str(jobs_dir))

    # 1. Fresh queued jobs (worker_pid=None) must stay "running", not false "error"
    for idx, (tool_name, mod) in enumerate(
        [
            ("nmap", nmap_status),
            ("naabu", naabu_status),
            ("testssl", testssl_status),
            ("nuclei_audit", nuclei_status),
            ("ffuf", ffuf_status),
            ("gobuster", gobuster_status),
            ("subfinder", subfinder_status),
        ],
        start=1,
    ):
        jid = f"00000000-0000-0000-0000-00000000000{idx}"
        (jobs_dir / f"{jid}.json").write_text(
            json.dumps(
                {
                    "job_id": jid,
                    "tool": tool_name,
                    "target": "example.com",
                    "status": "queued",
                    "worker_pid": None,
                    "start_time": time.time(),
                }
            ),
            encoding="utf-8",
        )
        res = mod.execute([jid])
        if tool_name == "subfinder":
            assert res["status"] == "success"
            assert res["job_status"] == "queued"
        else:
            assert res["status"] in ("queued", "running")

    # 2. Expired queued job (worker_pid=None older than max_timeout) must fail
    stale_id = "99999999-9999-9999-9999-999999999999"
    (jobs_dir / f"{stale_id}.json").write_text(
        json.dumps(
            {
                "job_id": stale_id,
                "tool": "nmap",
                "target": "example.com",
                "status": "queued",
                "worker_pid": None,
                "start_time": time.time() - 5000,
            }
        ),
        encoding="utf-8",
    )
    stale_res = nmap_status.execute([stale_id])
    assert stale_res["status"] == "error"


def test_naabu_status_recovers_checkpointed_ports_on_worker_exit(tmp_path: Path, monkeypatch):
    jobs_dir = tmp_path / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(naabu_status, "JOBS_DIR", str(jobs_dir))

    jid = "12121212-1212-1212-1212-121212121212"
    job_file = jobs_dir / f"{jid}.json"
    job_file.write_text(
        json.dumps(
            {
                "job_id": jid,
                "tool": "naabu",
                "target": "example.com",
                "status": "running",
                "worker_pid": 999999,
                "start_time": time.time() - 10,
                "open_ports": [80, 443],
                "ports": [80, 443],
            }
        ),
        encoding="utf-8",
    )

    with patch.object(naabu_status, "_worker_alive", return_value=False):
        res = naabu_status.execute([jid])

    # Batch 20B/P2.5: смерть воркера — не "finished", а честный partial c degraded.
    assert res["status"] == "partial"
    assert res["degraded"] is True
    assert res["degraded_reasons"] == ["worker_exited"]
    assert res["open_ports"] == [80, 443]
    assert res["count"] == 2


# ==============================================================================
# 3. Filesystem Path Whitelist & Symlink Protection (N10)
# ==============================================================================


def test_validate_path_within_blocks_prefix_and_symlink_escapes(tmp_path: Path):
    allowed_dir = tmp_path / "uploads"
    allowed_dir.mkdir()
    evil_sibling = tmp_path / "uploads_evil"
    evil_sibling.mkdir()

    secret_file = evil_sibling / "secret.txt"
    secret_file.write_text("SECRET", encoding="utf-8")

    with pytest.raises(ValidationError, match="escapes"):
        validate_path_within(str(secret_file), [str(allowed_dir)])

    symlink_path = allowed_dir / "escape_link.txt"
    symlink_path.symlink_to(secret_file)
    with pytest.raises(ValidationError, match="Symbolic links"):
        validate_path_within(str(symlink_path), [str(allowed_dir)])


def test_gitleaks_and_exiftool_enforce_strict_path_boundaries():
    with pytest.raises(ValidationError):
        gitleaks.validate(["/opt/data_evil/repo"])
    with pytest.raises(ValidationError):
        exiftool.validate(["/opt/tools_evil/file.jpg"])


# ==============================================================================
# 4. SSRF, IANA Special Blocks, DNS-Rebinding & IP Pinning
# ==============================================================================


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1:8080/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://172.30.0.2/",
        "http://192.168.1.1/",
        "http://192.88.99.1/",
        "http://192.31.196.1/",
        "http://192.0.0.9/",
        "http://[::1]:8081/",
        "http://[::ffff:127.0.0.1]/",
        "http://[fd00::1]/",
        "http://[2001::1]/",
        "http://[100::1]/",
        "file:///etc/passwd",
        "gopher://1.1.1.1:25/",
        "http://user:pass@1.1.1.1/",
    ],
)
def test_validate_url_blocks_ssrf_and_non_public_targets(bad_url: str):
    with pytest.raises(ValidationError):
        validate_url(bad_url)


def test_parse_and_validate_url_accepts_public_ipv4_and_ipv6():
    _, host4, port4, ips4 = parse_and_validate_url("https://1.1.1.1/dns-query")
    assert host4 == "1.1.1.1"
    assert port4 == 443
    assert ips4 == ["1.1.1.1"]

    _, host6, port6, ips6 = parse_and_validate_url("http://[2606:4700:4700::1111]:8080/")
    assert host6 == "2606:4700:4700::1111"
    assert port6 == 8080
    assert ips6 == ["2606:4700:4700::1111"]


def test_httpx_katana_and_nuclei_pin_hostname_to_validated_ip():
    with patch("tools.httpx.check_target", return_value=(True, ["93.184.216.34"], "")):
        display, probe, ports, headers, sni = httpx.validate(["https://example.com/login", "80,443"])
        assert display == "https://example.com/login"
        assert probe == "https://93.184.216.34/login"
        assert ports == "80,443"
        assert "Host: example.com" in headers
        # SC-07: TLS ServerName must survive the IP pin.
        assert sni == "example.com"

    with patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")):
        # SC-05: https keeps the hostname (katana has no -sni), plain http is pinned.
        k_disp, k_pin, k_host, k_depth, k_ip = katana.validate(["https://example.com/app", "2"])
        assert k_disp == "https://example.com/app"
        assert k_pin == "https://example.com/app"
        assert k_host == ""
        assert k_depth == "2"
        assert k_ip == "93.184.216.34"

        h_disp, h_pin, h_host, h_depth, h_ip = katana.validate(["http://example.com/app", "2"])
        assert h_pin == "http://93.184.216.34/app"
        assert h_host == "example.com"
        assert h_ip == "93.184.216.34"

        n_disp, n_pin, n_host, n_clean, n_tags = nuclei_audit.validate(["https://example.com", "tech,ssl"])
        assert n_disp == "https://example.com"
        assert n_pin == "https://93.184.216.34"
        assert n_host == "example.com"
        assert n_clean == "example.com"
        assert n_tags == "tech,ssl"


def test_jarm_naabu_testssl_and_fingerprint_preserve_pinned_ip():
    with patch("tools.jarm.check_target", return_value=(True, ["93.184.216.34"], "")):
        assert jarm.validate(["example.com", "8443"]) == ["example.com", "93.184.216.34", 8443]

    with patch("tools.naabu.check_target", return_value=(True, ["93.184.216.34"], "")):
        assert naabu.validate(["example.com", "quick"]) == [
            "example.com",
            "93.184.216.34",
            "quick",
            "profile",
        ]

    with patch("tools.testssl.check_target", return_value=(True, ["93.184.216.34"], "")):
        assert testssl.validate(["example.com", "443"]) == ["example.com", "93.184.216.34", 443]

    with patch("tools.service_fingerprint.check_target", return_value=(True, ["93.184.216.34"], "")):
        assert service_fingerprint.validate(["example.com", "80,443"]) == [
            "example.com",
            "93.184.216.34",
            "80,443",
        ]


def test_curl_supports_ipv6_resolve_pinning():
    with patch(
        "wrappers.validation.check_target",
        return_value=(True, ["2606:4700:4700::1111"], ""),
    ):
        url, is_head, headers = curl.validate(["-I", "https://ipv6only.example.org/"])
        assert url == "https://ipv6only.example.org/"
        assert is_head is True
        assert headers == []


def test_ffuf_wafw00f_and_html_artifacts_validate_and_pin():
    with patch(
        "wrappers.validation.check_target",
        return_value=(True, ["93.184.216.34"], ""),
    ):
        raw_url, pinned_url, host_header, _wl, sni = ffuf.validate(["https://example.com/FUZZ"])
        assert raw_url == "https://example.com/FUZZ"
        assert pinned_url == "https://93.184.216.34/FUZZ"
        assert host_header == "example.com"
        # SC-28: ffuf supports -sni, so the pinned https target keeps a valid ServerName.
        assert sni == "example.com"

        # SC-06: https is not rewritten to an IP (wafw00f has no -sni).
        assert wafw00f.validate(["https://example.com"]) == [
            "https://example.com",
            "https://example.com",
            "",
        ]
        assert wafw00f.validate(["http://example.com"]) == [
            "http://example.com",
            "http://93.184.216.34",
            "example.com",
        ]
        assert html_artifacts.validate(["https://example.com"]) == ["https://example.com"]


def test_wafw00f_execute_uses_temp_headers_file_and_handles_timeout():
    captured_cmd = []

    def fake_run(cmd, **kwargs):
        captured_cmd.extend(cmd)
        assert "-H" in cmd
        hdr_path = cmd[cmd.index("-H") + 1]
        assert os.path.isfile(hdr_path)
        hdr_text = Path(hdr_path).read_text(encoding="utf-8")
        # SC-27: -H replaces the built-in header set, so the full set must be written.
        assert "Host: example.com" in hdr_text
        assert "User-Agent: " in hdr_text
        assert "Accept: " in hdr_text
        proc = MagicMock()
        proc.stdout = "[]"
        proc.stderr = ""
        proc.returncode = 0
        return proc

    with patch("tools.wafw00f.run", side_effect=fake_run):
        res = wafw00f.execute(["https://example.com", "https://93.184.216.34", "example.com"])
        assert res["returncode"] == 0

    hdr_path = captured_cmd[captured_cmd.index("-H") + 1]
    assert not os.path.exists(hdr_path)

    with patch("tools.wafw00f.run", side_effect=TimeoutExpired(cmd="wafw00f", timeout=5)):
        timeout_res = wafw00f.execute(
            ["https://example.com", "https://93.184.216.34", "example.com"],
            timeout=5,
        )
        assert timeout_res["status"] == "error"
        assert "timed out" in timeout_res["error"]


def test_dnsx_blocks_internal_dns_resolution():
    import ipaddress

    with patch("tools.dnsx.resolve_all", return_value=[ipaddress.ip_address("10.10.0.5")]):
        with pytest.raises(ValidationError, match="non-public"):
            dnsx.validate(["internal.corp.example"])

    with patch("tools.dnsx.resolve_all", return_value=[ipaddress.ip_address("93.184.216.34")]):
        assert dnsx.validate(["example.com"]) == ["example.com"]


def test_osint_modules_reject_non_canonical_or_private_ip_literals(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "dummy")
    for mod in (abuseipdb_check, shodan_ip, robtex_ip, hackertarget_reverse, bgpview):
        with pytest.raises(ValidationError):
            mod.validate(["127.0.0.1"])
        with pytest.raises(ValidationError):
            mod.validate(["0x7f000001"])

    for bad_ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"):
        with pytest.raises(ValidationError):
            rdap.validate([bad_ip])


def test_browser_bulk_dns_and_bulk_ip_block_internal_targets():
    with pytest.raises(ValidationError):
        browser.validate(["http://127.0.0.1:8080"])
    with pytest.raises(ValidationError):
        browser.validate(["http://172.30.0.2"])

    with pytest.raises(ValidationError):
        bulk_dns.validate(["127.0.0.1"])
    with pytest.raises(ValidationError):
        bulk_dns.validate([",".join(f"sub{i}.example.com" for i in range(105))])

    with pytest.raises(ValidationError):
        bulk_ip.validate(["10.0.0.1"])
    with pytest.raises(ValidationError):
        bulk_ip.validate(["169.254.169.254"])


# ==============================================================================
# 5. EASM Storage, Quotas, Refunds & False-Clean Guards
# ==============================================================================


def test_storage_snapshot_diff_and_ack_guards(tmp_path: Path):
    db = tmp_path / "assets.db"
    upsert_asset("example.org", asset_type="domain", ownership="verified", db_path=db)

    assert infer_asset_type("_dmarc.example.org") == "dns_record"

    res1 = record_snapshot(
        target="example.org",
        source_tool="naabu",
        raw_payload={"open_ports": [80, 443]},
        db_path=db,
    )
    assert res1["baseline_created"] is True

    with pytest.raises(ValueError, match="failed execution"):
        record_snapshot(
            target="example.org",
            source_tool="naabu",
            raw_payload={"status": "error", "error": "timeout"},
            db_path=db,
        )

    res2 = record_snapshot(
        target="example.org",
        source_tool="naabu",
        raw_payload={"open_ports": [80, 443, 6379]},
        db_path=db,
    )
    assert res2["changed"] is True
    assert any(ev["event_type"] == "port_opened" and ev["severity"] == "high" for ev in res2["events"])

    with pytest.raises(ValidationError):
        asset_manage.validate(["ack"])
    with pytest.raises(ValueError):
        acknowledge_events(db_path=db)

    events = get_events(target="example.org", only_unacknowledged=True, db_path=db)
    assert len(events) >= 1
    assert acknowledge_events(target="example.org", db_path=db) >= 1
    assert get_events(target="example.org", only_unacknowledged=True, db_path=db) == []


def test_record_snapshot_preserves_existing_asset_type_and_ownership(tmp_path: Path):
    db = tmp_path / "assets.db"
    upsert_asset("scanme.nmap.org", asset_type="domain", ownership="observed", db_path=db)

    snap = record_snapshot(
        target="scanme.nmap.org",
        source_tool="dns",
        raw_payload={"status": "success", "records": ["45.33.32.156"]},
        asset_type="dns_record",
        ownership="verified",
        db_path=db,
    )
    assert snap["baseline_created"] is True
    assert snap["asset"]["asset_type"] == "domain"
    assert snap["asset"]["ownership"] == "observed"

    stored = get_asset("scanme.nmap.org", db_path=db)
    assert stored is not None
    assert stored["asset_type"] == "domain"
    assert stored["ownership"] == "observed"

    # Explicit upsert_asset (asset_manage) still updates metadata
    updated, is_new = upsert_asset(
        "scanme.nmap.org",
        asset_type="subdomain",
        ownership="ignored",
        db_path=db,
    )
    assert is_new is False
    assert updated["asset_type"] == "subdomain"
    assert updated["ownership"] == "ignored"

    # Subsequent snapshot must not un-ignore the asset or clobber its type
    snap2 = record_snapshot(
        target="scanme.nmap.org",
        source_tool="naabu",
        raw_payload={"open_ports": [22, 80]},
        asset_type="ip",
        ownership="verified",
        db_path=db,
    )
    assert snap2["asset"]["asset_type"] == "subdomain"
    assert snap2["asset"]["ownership"] == "ignored"
    assert snap2["events"] == []

    # Brand new asset created via record_snapshot still honors initial metadata
    fresh = record_snapshot(
        target="new.example.org",
        source_tool="naabu",
        raw_payload={"open_ports": [443]},
        asset_type="domain",
        ownership="verified",
        db_path=db,
    )
    assert fresh["asset"]["asset_type"] == "domain"
    assert fresh["asset"]["ownership"] == "verified"


def test_api_ttl_cache_and_quota_refund_and_daily_reset(tmp_path: Path, monkeypatch):
    db = tmp_path / "cache.db"
    assert get_cached_response("virustotal", "domain:example.org:summary", db_path=db) is None

    set_cached_response(
        "virustotal",
        "domain:example.org:summary",
        "example.org",
        {"status": "success", "reputation": 10},
        ttl_seconds=3600,
        db_path=db,
    )
    hit = get_cached_response("virustotal", "domain:example.org:summary", db_path=db)
    assert hit is not None
    assert hit["cached"] is True
    assert hit["reputation"] == 10

    q_file = tmp_path / "quotas.json"
    monkeypatch.setattr(quotas_mod, "QUOTA_FILE", str(q_file))
    monkeypatch.setattr(quotas_mod, "QUOTA_LOCK_FILE", str(q_file) + ".lock")

    ok, info = quotas_mod.check_and_deduct("otx", cost=3)
    assert ok is True
    assert info["spent"] == 3

    refunded = quotas_mod.refund("otx", cost=2)
    assert refunded["spent"] == 1
    assert refunded["remaining"] == quotas_mod.SERVICE_CONFIGS["otx"]["limit"] - 1

    # Simulate yesterday's UTC reset timestamp -> get_all_quotas must reset spent to 0
    yesterday_epoch = (datetime.now(timezone.utc) - timedelta(days=2)).timestamp()
    raw_q = json.loads(q_file.read_text(encoding="utf-8"))
    raw_q["otx"]["spent"] = 25
    raw_q["otx"]["last_reset_epoch"] = yesterday_epoch
    q_file.write_text(json.dumps(raw_q), encoding="utf-8")

    all_q = quotas_mod.get_all_quotas()
    assert all_q["otx"]["spent"] == 0
    assert all_q["otx"]["remaining"] == quotas_mod.SERVICE_CONFIGS["otx"]["limit"]


def test_paid_apis_refund_quota_on_upstream_error(tmp_path: Path, monkeypatch):
    q_file = tmp_path / "quotas.json"
    monkeypatch.setattr(quotas_mod, "QUOTA_FILE", str(q_file))
    monkeypatch.setattr(quotas_mod, "QUOTA_LOCK_FILE", str(q_file) + ".lock")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-key")
    monkeypatch.setenv("CENSYS_API_TOKEN", "censys_tok")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "abuse-key")
    monkeypatch.setenv("URLSCAN_API_KEY", "urlscan-key")

    with (
        patch("tools.virustotal.get_cached_response", return_value=None),
        patch("urllib.request.urlopen", side_effect=TimeoutExpired(cmd="vt", timeout=5)),
    ):
        res_vt = virustotal.execute(["ip_address", "1.1.1.1", "summary", True])
        assert res_vt["status"] == "error"

    with (
        patch("tools.censys_view.get_cached_response", return_value=None),
        patch("urllib.request.urlopen", side_effect=TimeoutExpired(cmd="censys", timeout=5)),
    ):
        res_cv = censys_view.execute(["1.1.1.1", "1.1.1.1", True])
        assert res_cv["status"] == "error"

    with (
        patch("tools.censys_search.get_cached_response", return_value=None),
        patch("urllib.request.urlopen", side_effect=TimeoutExpired(cmd="censys", timeout=5)),
    ):
        res_cs = censys_search.execute(["services.port: 443", True])
        assert res_cs["status"] == "error"

    with (
        patch("tools.abuseipdb_check.get_cached_response", return_value=None),
        patch("urllib.request.urlopen", side_effect=TimeoutExpired(cmd="abuse", timeout=5)),
    ):
        res_ab = abuseipdb_check.execute(["1.1.1.1", "1.1.1.1", True])
        assert res_ab["status"] == "error"

    # Batch 19 / PR-8: urlscan читает api_cache из assets.db с дефолтным путём —
    # мок обязателен, иначе pytest плодил scanner/assets.db в рабочей копии.
    with (
        patch("tools.urlscan.get_cached_response", return_value=None),
        patch("urllib.request.urlopen", side_effect=TimeoutExpired(cmd="urlscan", timeout=5)),
    ):
        res_us = urlscan.execute(["search", "domain:example.com"])
        assert res_us["status"] == "error"

    quotas_snapshot = quotas_mod.get_all_quotas()
    for srv in ("virustotal", "censys", "abuseipdb", "urlscan"):
        assert quotas_snapshot[srv]["spent"] == 0


def test_false_clean_guards_in_abuse_ch_breach_check_and_bulk_ip(tmp_path, monkeypatch):
    monkeypatch.setattr(quotas_mod, "QUOTA_FILE", str(tmp_path / "quotas.json"))
    monkeypatch.setattr(quotas_mod, "QUOTA_LOCK_FILE", str(tmp_path / "quotas.json.lock"))

    with pytest.raises(ValidationError, match="does not support"):
        abuse_ch.validate(["https://example.com/payload.exe", "threatfox"])

    with patch("urllib.request.urlopen", side_effect=TimeoutExpired(cmd="abuse_ch", timeout=5)):
        ach_res = abuse_ch.execute(["1.1.1.1", "ip", "auto"])
        assert ach_res["status"] == "error"
        assert "threatfox" in ach_res["sources_failed"]

    # SC-15: abuse.ch is quota-tracked and upstream failures are refunded.
    assert quotas_mod.get_all_quotas()["abuse_ch"]["spent"] == 0

    fake_resp = MagicMock()
    fake_resp.__enter__.return_value = fake_resp
    fake_resp.read.return_value = json.dumps({"breaches": []}).encode("utf-8")
    with patch("urllib.request.urlopen", return_value=fake_resp):
        eb_res = email_breach_check.execute(["clean@example.com"])
        assert eb_res["status"] == "success"
        assert eb_res["breached"] is False
        assert eb_res["breach_count"] == 0

    # SC-15: xposedornot (real backend of email_breach_check) consumes a quota credit.
    assert quotas_mod.get_all_quotas()["xposedornot"]["spent"] == 1
    assert "hibp" not in quotas_mod.SERVICE_CONFIGS

    def fake_nested_unverified(tool, args, timeout=5, parent_tool=""):
        if tool == "abuseipdb_check":
            return {"status": "error", "error": "timeout"}
        if tool == "bgpview":
            return {"status": "success", "as_country": "DE", "asn": 24940, "as_name": "HETZNER"}
        return {"status": "success"}

    with patch("tools.bulk_ip.execute_nested", side_effect=fake_nested_unverified):
        bip_res = bulk_ip.execute([["1.1.1.1"], False])
        assert bip_res["status"] == "partial"
        assert bip_res["results"][0]["country"] == "DE"
        assert bip_res["results"][0]["threat_level"] == "UNVERIFIED"

    def fake_nested_partial_c2(tool, args, timeout=5, parent_tool=""):
        if tool == "abuse_ch":
            return {
                "status": "partial",
                "is_malicious": True,
                "malware_families": ["CobaltStrike"],
            }
        return {"status": "success", "abuse_score": 0, "as_country": "NL"}

    with patch("tools.bulk_ip.execute_nested", side_effect=fake_nested_partial_c2):
        bip_c2 = bulk_ip.execute([["1.1.1.1"], False])
        assert bip_c2["results"][0]["threat_level"] == "CRITICAL_C2"
        assert bip_c2["results"][0]["c2_family"] == "CobaltStrike"


def test_enrich_ip_parses_flat_shodan_and_partial_abuse_ch():
    def fake_nested(tool, args, timeout=10, parent_tool=""):
        if tool == "shodan_ip":
            return {
                "status": "success",
                "open_ports": [443, 22],
                "vulns": ["CVE-2024-6387"],
                "hostnames": ["edge.example.com"],
            }
        if tool == "abuse_ch":
            return {
                "status": "partial",
                "is_malicious": True,
                "malware_families": ["Sliver"],
            }
        if tool == "rdap":
            return {"status": "success", "network_name": "TEST-NET", "country": "US"}
        return {"status": "success", "abuse_score": 0, "total_reports": 0}

    with patch("tools.enrich_ip.execute_nested", side_effect=fake_nested):
        res = enrich_ip.execute(["1.1.1.1"])

    assert res["ports"] == [22, 443]
    assert res["cves"] == ["CVE-2024-6387"]
    assert res["hostnames"] == ["edge.example.com"]
    assert res["network"]["range"] is None
    assert res["threat_level"] == "CRITICAL / BOTNET C2"


def test_urlscan_submit_constructs_validated_result_url_from_uuid(tmp_path: Path, monkeypatch):
    q_file = tmp_path / "quotas.json"
    monkeypatch.setattr(quotas_mod, "QUOTA_FILE", str(q_file))
    monkeypatch.setattr(quotas_mod, "QUOTA_LOCK_FILE", str(q_file) + ".lock")
    monkeypatch.setenv("URLSCAN_API_KEY", "urlscan-key")

    valid_uuid = "12345678-1234-1234-1234-123456789abc"
    captured_urls = []

    def fake_urlopen(req, timeout=10):
        captured_urls.append(req.full_url)
        resp = MagicMock()
        resp.__enter__.return_value = resp
        if req.full_url.endswith("/scan/"):
            resp.read.return_value = json.dumps({"uuid": valid_uuid, "api": "http://169.254.169.254/evil"}).encode(
                "utf-8"
            )
        else:
            resp.read.return_value = json.dumps(
                {"page": {"ip": "93.184.216.34"}, "lists": {"ips": [], "domains": []}}
            ).encode("utf-8")
        return resp

    with (
        patch("time.sleep"),
        patch("wrappers.validation.check_target", return_value=(True, ["104.18.21.226"], "")),
        patch("urllib.request.urlopen", side_effect=fake_urlopen),
    ):
        res = urlscan.execute(["submit", "https://example.com"])

    assert res["status"] == "success"
    assert captured_urls[1] == f"https://urlscan.io/api/v1/result/{valid_uuid}/"
    assert "169.254.169.254" not in captured_urls[1]


def test_enrich_domain_filters_private_ips_and_detects_cloudflare():
    import ipaddress

    with (
        patch("tools.enrich_domain.execute_nested", return_value={"status": "success"}),
        patch(
            "tools.enrich_domain.resolve_all",
            return_value=[
                ipaddress.ip_address("10.0.0.5"),
                ipaddress.ip_address("104.21.10.5"),
            ],
        ),
    ):
        res = enrich_domain.execute(["example.com"])
        assert res["current_ip"] == "104.21.10.5"
        assert res["public_ips"] == ["104.21.10.5"]
        assert res["is_behind_cdn"] is True

    with (
        patch("tools.enrich_domain.execute_nested", return_value={"status": "success"}),
        patch(
            "tools.enrich_domain.resolve_all",
            return_value=[ipaddress.ip_address("2606:4700:4700::1111")],
        ),
    ):
        res6 = enrich_domain.execute(["ipv6.example.com"])
        assert res6["is_behind_cdn"] is True


def test_otx_execute_uses_cache_and_succeeds(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("OTX_API_KEY", "dummy-otx-key")
    q_file = tmp_path / "quotas.json"
    monkeypatch.setattr(quotas_mod, "QUOTA_FILE", str(q_file))
    monkeypatch.setattr(quotas_mod, "QUOTA_LOCK_FILE", str(q_file) + ".lock")

    with (
        patch("tools.otx.get_cached_response", return_value=None),
        patch("tools.otx.set_cached_response") as mock_set_cache,
        patch("urllib.request.urlopen") as mock_urlopen,
    ):
        fake_resp = MagicMock()
        fake_resp.__enter__.return_value = fake_resp
        fake_resp.read.return_value = json.dumps(
            {"pulse_info": {"count": 1, "pulses": [{"tags": ["scanner"]}]}}
        ).encode("utf-8")
        mock_urlopen.return_value = fake_resp

        res = otx.execute(["domain", "example.com", "93.184.216.34", True], timeout=5)
        assert res["status"] == "success"
        assert res["pulse_count"] == 1
        mock_set_cache.assert_called_once()


def test_runbook_and_web_search_limits():
    with pytest.raises(ValidationError):
        runbook.validate(["../../configs/policy"])

    with pytest.raises(ValidationError, match="maximum length"):
        web_search.validate(["A" * 600])


# ==============================================================================
# 6. Pipeline Guards, Nested Execution & MCP Payload Contract
# ==============================================================================


def test_enforce_max_output_and_read_limited_response():
    big = {"stdout": "A" * 5000, "returncode": 0}
    trimmed = _enforce_max_output(big, max_output=1024)
    assert trimmed["truncated"] is True
    assert len(trimmed["stdout"]) < 1100

    big_json = {"results": [{"id": i, "data": "X" * 100} for i in range(50)]}
    trimmed_json = _enforce_max_output(big_json, max_output=500)
    assert trimmed_json["truncated"] is True
    assert len(trimmed_json["results"]) == 20

    stream = io.BytesIO(b"X" * 2048)
    with pytest.raises(ValueError, match="exceeded maximum size"):
        common_mod.read_limited_response(stream, max_bytes=1024)


def test_all_status_tools_bypass_execution_slot():
    expected_status_tools = {
        "nmap_status",
        "naabu_status",
        "subfinder_status",
        "nuclei_status",
        "testssl_status",
        "ffuf_status",
        "gobuster_status",
    }
    assert expected_status_tools.issubset(NO_SLOT_TOOLS)


def test_execute_nested_enforces_max_output_and_audit(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SKIP_VPN_ROUTE_CHECK", "1")
    monkeypatch.setattr(common_mod, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(common_mod, "LOG_FILE", tmp_path / "logs" / "audit.jsonl")

    fake_tool = MagicMock()
    fake_tool.validate.return_value = ["1.1.1.1"]
    fake_tool.execute.return_value = {"status": "success", "stdout": "Z" * 10000}

    with (
        patch("wrappers.executor.check_tool", return_value={"timeout": 10, "max_output": 256}),
        patch("wrappers.executor.get_tool", return_value=fake_tool),
    ):
        res = execute_nested("shodan_ip", ["1.1.1.1"], timeout=10, parent_tool="enrich_ip")
        assert res["truncated"] is True
        assert len(res["stdout"]) < 350

    audit_lines = (tmp_path / "logs" / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(audit_lines) == 2
    assert json.loads(audit_lines[0])["event"] == "nested_tool_start"
    assert json.loads(audit_lines[0])["parent"] == "enrich_ip"


def test_mcp_call_scanner_api_forwards_timeout_in_payload():
    captured = {}

    def fake_request(method, path, payload=None, timeout=40.0):
        captured["method"] = method
        captured["path"] = path
        captured["payload"] = payload
        captured["socket_timeout"] = timeout
        return {"status": "success", "data": {}}

    with patch.object(mcp_server, "_request", side_effect=fake_request):
        mcp_server.call_scanner_api("bulk_dns", ["example.com"], timeout=200.0)

    assert captured["method"] == "POST"
    assert captured["path"] == "/execute"
    assert captured["payload"]["timeout"] == 200
    # Batch 13A.5: запас HTTP-клиента над бюджетом инструмента — timeout + 15s.
    assert captured["socket_timeout"] == 215.0


def test_batch3b_httpx_and_katana_restore_sni_and_report_probe_errors():
    captured: dict = {}

    def fake_httpx_run(cmd, **kwargs):
        captured["httpx_cmd"] = cmd
        return {
            "stdout": "",
            "stderr": "[ERR] Could not do a TLS handshake to host 93.184.216.34:443",
            "returncode": 0,
            "soft_timed_out": False,
            "timed_out": False,
        }

    with patch("tools.httpx.run_process_soft_timeout", side_effect=fake_httpx_run):
        res = httpx.execute(
            ["https://example.com", "https://93.184.216.34", "443", ["Host: example.com"], "example.com"]
        )
        cmd = captured["httpx_cmd"]
        # SC-07: SNI restored for an IP-pinned https probe.
        assert cmd[cmd.index("-sni") + 1] == "example.com"
        # SC-20: no update check, no colour codes.
        assert "-duc" in cmd and "-nc" in cmd
        # SC-20: an empty probe list with a TLS error must not look like "no web services".
        assert res["status"] == "error"
        assert "TLS handshake" in res["error"]

    def fake_katana_run(cmd, **kwargs):
        captured["katana_cmd"] = cmd
        return {
            "stdout": json.dumps({"error": "Could not TLS handshake with example.com:443"}),
            "stderr": "",
            "returncode": 0,
            "soft_timed_out": False,
            "timed_out": False,
        }

    with (
        patch("tools.katana.shutil.which", return_value="/usr/local/bin/katana"),
        patch("tools.katana.run_process_soft_timeout", side_effect=fake_katana_run),
    ):
        k_res = katana.execute(["https://example.com/app", "https://example.com/app", "", "2", "93.184.216.34"])
        k_cmd = captured["katana_cmd"]
        # SC-05: https keeps the hostname (katana has no -sni) and never crawls private IPs.
        assert k_cmd[k_cmd.index("-u") + 1] == "https://example.com/app"
        assert k_cmd[k_cmd.index("-e") + 1] == "private-ips"
        assert k_res["status"] == "error"
        assert "TLS handshake" in k_res["error"]


def test_batch3b_wafw00f_headers_and_down_site_detection():
    captured: dict = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        hdr_path = cmd[cmd.index("-H") + 1]
        captured["headers"] = Path(hdr_path).read_text(encoding="utf-8")
        proc = MagicMock()
        proc.stdout = ""
        proc.stderr = "ERROR:wafw00f:Site example.com appears to be down"
        proc.returncode = 0
        return proc

    with patch("tools.wafw00f.run", side_effect=fake_run):
        res = wafw00f.execute(["http://example.com", "http://93.184.216.34", "example.com"])
        hdr_text = captured["headers"]
        # SC-27: -H replaces wafw00f's built-in headers, so the full set is written.
        assert "User-Agent: " in hdr_text and "Host: example.com" in hdr_text
        # SC-20: "site is down" is an error, not "no WAF detected".
        assert res["status"] == "error"
        assert "appears to be down" in res["error"]


def test_batch3b_nuclei_template_preflight_and_naabu_flags(tmp_path, monkeypatch):
    # SC-02: nuclei without the offline template set must fail before spawning a worker.
    # Batch 19 / PR-8: изоляция от контейнерных путей — WSL2/CI не имеют
    # /opt/data/scanner/jobs и /opt/tools/bin/nuclei. Подставляем tmp_path и
    # фиктивный бинарник через shutil.which; внутри контейнера тест так же
    # проходит (моки одинаковы), семантика preflight не меняется.
    monkeypatch.setattr(nuclei_audit, "NUCLEI_TEMPLATES_DIR", str(tmp_path / "missing-templates"))
    monkeypatch.setattr(nuclei_audit, "JOBS_DIR", str(tmp_path / "jobs"))
    monkeypatch.setattr(nuclei_audit, "NUCLEI_PROJECT_DIR", str(tmp_path / "projects"))
    fake_nuclei = tmp_path / "nuclei"
    fake_nuclei.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_nuclei.chmod(0o755)
    real_which = shutil.which
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name: str(fake_nuclei) if name == "nuclei" else real_which(name),
    )
    with patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")):
        res = nuclei_audit.execute(["https://example.com", "tech"])
    assert res["status"] == "error"
    assert "template directory" in res["error"]

    # SC-19/SC-20: every naabu invocation is rate-limited and skips the update check.
    assert "-duc" in naabu.WORKER_TEMPLATE
    assert '"-rate"' in naabu.WORKER_TEMPLATE


def test_batch3b_curl_size_cap_and_browser_launch_contract(monkeypatch):
    captured: dict = {}

    def fake_curl_run(cmd, **kwargs):
        captured["curl_cmd"] = cmd
        proc = MagicMock()
        proc.stdout = "x" * 10
        proc.stderr = ""
        proc.returncode = 0
        return proc

    with (
        patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")),
        patch("tools.curl.run", side_effect=fake_curl_run),
    ):
        curl_res = curl.execute(("https://example.com/", False, []))
        assert "--max-filesize" in captured["curl_cmd"]
        assert curl_res["truncated"] is False

    class FakeResp:
        headers = {"X-Response-Code": "404"}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size=-1):
            return b"<html><title>Not Found</title></html>"

    def fake_urlopen(req, timeout=None):
        captured["browser_url"] = req.full_url
        return FakeResp()

    with (
        patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")),
        patch("urllib.request.urlopen", side_effect=fake_urlopen),
    ):
        b_res = browser.execute(["https://example.com/missing"])
        url = captured["browser_url"]
        # SC-13: supported v2 contract — blockAds as query param, stealth inside launch.
        assert "blockAds=true" in url
        from urllib.parse import parse_qs, urlparse

        query = parse_qs(urlparse(url).query)
        assert query.get("blockAds") == ["true"]
        launch = json.loads(query["launch"][0])
        assert launch.get("stealth") is True
        args_blob = " ".join(launch.get("args", []))
        assert "--force-webrtc-ip-handling-policy" in args_blob
        assert "AsyncDns" in args_blob
        assert "--host-resolver-rules=MAP example.com 93.184.216.34" in args_blob
        # SC-20 analogue: browserless answers 200 even when the target 404s.
        assert b_res["http_status"] == 404
        assert b_res["status"] == "error"


# ==============================================================================
# 8. Batch 4 — регрессионные гейты по фиксам Batches 1–3B
# ==============================================================================

REPO_ROOT = Path(__file__).resolve().parents[1]

# Инструменты без внешнего egress: читают локальные job-файлы / SQLite / файлы,
# либо ходят во внутреннюю сеть контура (vpn_ctl). Только у них допустим
# vpn_required: false (SC-11); любой новый сетевой инструмент обязан быть true.
LOCAL_ONLY_TOOLS = {
    "nmap_status",
    "subfinder_status",
    "naabu_status",
    "nuclei_status",
    "gobuster_status",
    "ffuf_status",
    "testssl_status",
    "api_limits",
    "exiftool",
    "gitleaks",
    "exploit_search",
    "pcap_triage",
    "vpn_ctl",
    "asset_manage",
    "asset_snapshot",
    "asset_diff",
    "graph_upsert",
    "graph_query",
    "graph_diff",
    "get_runbook",
    # Workflow-оркестратор: list/status — чтение jobs dir, run — только
    # валидация + спавн фонового воркера (сеть — внутри execute_nested у шагов).
    "workflow_list",
    "workflow_run",
    "workflow_status",
}


def test_batch4_gitleaks_dir_mode_on_non_git_tree_strips_raw_secret(tmp_path: Path):
    """SC-03: реальным бинарником, не моком: не-git цель -> dir-режим, секрет найден и замаскирован."""
    binary = shutil.which("gitleaks") or "/opt/tools/bin/gitleaks"
    if not os.path.exists(binary):
        pytest.skip("gitleaks binary is unavailable in this environment")

    tree = tmp_path / "plain"
    tree.mkdir()
    raw_pat = "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"  # 36 символов после префикса
    raw_aws_secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    (tree / "settings.py").write_text(
        f'GITHUB_TOKEN = "{raw_pat}"\n'
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n'
        f'aws_secret_access_key = "{raw_aws_secret}"\n',
        encoding="utf-8",
    )

    res = gitleaks.execute([str(tree)])

    assert res["status"] == "success", res.get("error")
    # `detect` в 8.30.1 скрыт из `-h`, а на не-git цели даёт «0 commits scanned /
    # no leaks found» при rc=0 — ложный негатив; не-git цель обязана идти через `dir`.
    assert res["scan_mode"] == "dir"
    assert res["leaks_found"] is True
    assert res["findings_count"] >= 1
    assert res["returncode"] in (0, 1)

    dumped = json.dumps(res)
    for raw in (raw_pat, raw_aws_secret, "AKIAIOSFODNN7EXAMPLE"):
        assert raw not in dumped
    for finding in res["findings"]:
        assert "Secret" not in finding
        assert finding.get("Match") in (None, "", "REDACTED")


def test_batch4_policy_requires_vpn_for_every_network_tool():
    """SC-11: vpn_required false остаётся только у локальных инструментов."""
    policy = yaml.safe_load((REPO_ROOT / "configs" / "policy.yaml").read_text(encoding="utf-8"))
    tools = policy["tools"]
    assert tools

    for name, cfg in tools.items():
        if name in LOCAL_ONLY_TOOLS:
            assert cfg.get("vpn_required") is False, f"{name}: vpn_required must be false"
        else:
            assert cfg.get("vpn_required") is True, f"{name}: vpn_required must be true"

    # Новый инструмент с vpn_required: false появляется только осознанно.
    actual_local = {n for n, c in tools.items() if c.get("vpn_required") is False}
    assert actual_local == LOCAL_ONLY_TOOLS


def test_batch4_compose_binds_api_to_loopback_and_keeps_vpn_gates():
    """SC-12 / SC-10 / SC-16: контракт deploy-конфигурации scanner."""
    manifest = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    service = manifest["services"]["scanner"]
    env = service["environment"]

    # REST API доступен только изнутри контейнера (MCP :8081 — наружу).
    assert env["SCANNER_API_HOST"] == "127.0.0.1"
    assert env["SCANNER_API_URL"] == "http://127.0.0.1:8080"
    assert service["ports"] == []

    # SC-16: байпасы VPN-гарда существуют только для тестов — в deploy-контуре
    # они запрещены (иначе падение туннеля остаётся незамеченным).
    for bypass in ("SKIP_VPN_ROUTE_CHECK", "SKIP_VPN_TOKEN_CHECK"):
        assert bypass not in env, f"{bypass} must never be set in docker-compose.yml"

    # SC-10: fail-closed на уровне compose.
    assert "VPN_API_TOKEN" in env
    assert ":?" in env["VPN_API_TOKEN"]

    assert "no-new-privileges:true" in service["security_opt"]


def test_batch4_httpx_restores_sni_and_reports_probe_errors():
    """SC-07 / SC-20: SNI только для https-имени, пустой вывод с ошибкой != «пусто»."""
    with patch("tools.httpx.check_target", return_value=(True, ["93.184.216.34"], "")):
        assert httpx.validate(["https://example.com/"])[4] == "example.com"
        assert httpx.validate(["http://example.com/"])[4] is None
        assert httpx.validate(["https://93.184.216.34/"])[4] is None

    captured: dict = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        return {
            "stdout": json.dumps({"error": "tls handshake failure: no certificate"}),
            "stderr": "",
            "returncode": 0,
            "soft_timed_out": False,
            "timed_out": False,
        }

    with patch("tools.httpx.run_process_soft_timeout", side_effect=fake_run):
        res = httpx.execute(
            ("https://example.com", "https://93.184.216.34/", None, ["Host: example.com"], "example.com")
        )
        cmd = captured["cmd"]
        assert cmd[cmd.index("-sni") + 1] == "example.com"
        assert res["status"] == "error"
        assert res["probes"] == []
        assert res["errors"] and "tls handshake failure" in res["errors"][0]
        assert "tls handshake failure" in res["error"]

    # Легитимно пустой результат (зонд жив, просто без ответа) ошибкой не считается.
    def fake_run_empty(cmd, **kwargs):
        captured["empty_cmd"] = cmd
        return {
            "stdout": "",
            "stderr": "",
            "returncode": 0,
            "soft_timed_out": False,
            "timed_out": False,
        }

    with patch("tools.httpx.run_process_soft_timeout", side_effect=fake_run_empty):
        ok = httpx.execute(("https://example.com", "https://93.184.216.34/", None, [], None))
        assert ok["status"] == "success"
        assert ok["probes"] == []
        assert "-sni" not in captured["empty_cmd"]


def test_batch4_ffuf_adds_sni_only_when_fuzz_absent_from_hostname():
    """SC-07 analogue: ffuf отказывается принимать -sni с ключевым словом FUZZ в хосте."""
    with patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")):
        assert ffuf.validate(["https://example.com/FUZZ"])[4] == "example.com"
        assert ffuf.validate(["https://FUZZ.example.com/keys"])[4] is None

    assert ffuf._sni_host("https://example.com/dir/FUZZ") == "example.com"
    assert ffuf._sni_host("https://FUZZ.example.com/x") is None
    assert ffuf._sni_host("https://fuzz.example.com/x") is None
    assert ffuf._sni_host("http://example.com/FUZZ") is None
    assert ffuf._sni_host("https://93.184.216.34/FUZZ") is None

    # Воркер подставляет -sni только для непустого sni_host.
    assert "if sni_host:" in ffuf.WORKER_TEMPLATE
    assert '"-sni", sni_host' in ffuf.WORKER_TEMPLATE


def test_batch4_jobs_retention_keeps_active_jobs_with_old_mtime(tmp_path: Path, monkeypatch):
    """SC-23: свип retention не трогает queued/starting/running даже при старом mtime."""
    monkeypatch.setattr("api.jobs.BASE_DIR", tmp_path)
    jobs_dir = tmp_path / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)

    old_ts = time.time() - 9000  # глубже окна retention 3600 с

    def write_job(name: str, status: str, terminal: bool) -> None:
        job_file = jobs_dir / f"{name}.json"
        job_file.write_text(
            json.dumps(
                {
                    "job_id": name,
                    "tool": "nmap",
                    "status": status,
                    "start_time": old_ts,
                    "end_time": old_ts if terminal else None,
                }
            ),
            encoding="utf-8",
        )
        out_file = jobs_dir / f"{name}.out"
        out_file.write_text("[]", encoding="utf-8")
        for path in (job_file, out_file):
            os.utime(path, (old_ts, old_ts))

    for status in ("queued", "starting", "running"):
        write_job(f"act-{status}", status, terminal=False)
    for status in ("finished", "error", "partial"):
        write_job(f"done-{status}", status, terminal=True)

    jm = JobManager(retention_seconds=3600)
    jm._stop_retention.set()
    dropped = jm._sweep_finished_jobs()

    assert dropped >= 3
    for status in ("queued", "starting", "running"):
        assert (jobs_dir / f"act-{status}.json").exists(), f"{status} job must survive"
        assert (jobs_dir / f"act-{status}.out").exists(), f"{status} output must survive"
    for status in ("finished", "error", "partial"):
        assert not (jobs_dir / f"done-{status}.json").exists()
        assert not (jobs_dir / f"done-{status}.out").exists()


def test_batch4_quota_key_matches_real_breach_backend():
    """Квота названа по фактическому бэкенду: XposedOrNot, а не HaveIBeenPwned."""
    assert "xposedornot" in quotas_mod.SERVICE_CONFIGS
    assert "hibp" not in quotas_mod.SERVICE_CONFIGS
    assert email_breach_check.QUOTA_SERVICE == "xposedornot"


def test_batch4_browser_keeps_diagnostics_on_waf_and_error_pages():
    """Batch 4: при 4xx/5xx и антибот-страницах http_status/title/фрагмент HTML сохраняются."""
    captured: dict = {}

    def fake_urlopen_for(code: str, body: bytes):
        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, size=-1):
                return body

        def fake_urlopen(req, timeout=None):
            query = urllib.parse.parse_qs(urllib.parse.urlparse(req.full_url).query)
            captured["launch"] = json.loads(query["launch"][0])
            resp = FakeResp()
            resp.headers = {"X-Response-Code": code}  # type: ignore[attr-defined]
            return resp

        return fake_urlopen

    cases = [
        (
            "403",
            "blocked",
            b"<html><head><title>Attention Required! | Cloudflare</title></head>"
            b"<body><p>Cloudflare Ray ID: 8f0a1b2c3d4e5f60</p></body></html>",
        ),
        (
            "500",
            "error",
            b"<html><head><title>500 Internal Server Error</title></head>"
            b"<body><pre>upstream crashed</pre></body></html>",
        ),
    ]

    for code, expected_status, body in cases:
        with (
            patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")),
            patch("urllib.request.urlopen", side_effect=fake_urlopen_for(code, body)),
        ):
            res = browser.execute(["https://example.com/protected"])

        assert res["status"] == expected_status
        assert res["http_status"] == int(code)
        assert res["title"]
        assert "html_preview" in res
        assert res["html_preview_truncated"] is False
        assert res["html_length"] == len(body)
        assert body.decode("utf-8")[:40] in res["html_preview"]
        # Batch 4: более строгая WebRTC-политика передаётся как есть.
        assert "--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in captured["launch"]["args"]

    # Успешная страница остаётся компактной: html_preview не добавляется.
    with (
        patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")),
        patch(
            "urllib.request.urlopen",
            side_effect=fake_urlopen_for("200", b"<html><title>Example Domain</title><body>ok</body></html>"),
        ),
    ):
        ok = browser.execute(["https://example.com/"])

    assert ok["status"] == "success"
    assert "html_preview" not in ok
    assert ok["http_status"] == 200


# ==============================================================================
# 9. Batch 5 — фиксы «боевого прогона» (naabu / testssl / TLS / curl / jobs / MCP / searxng)
# ==============================================================================


def test_batch5_naabu_standard_profile_survives_high_rtt():
    """NS-01: на RTT ~100 мс дефолты naabu (rate 1000 pps, timeout 1s) давали 0 портов."""
    cfg = naabu.BUILTIN_PROFILES["standard"]
    assert cfg["rate"] == 200
    assert cfg["retries"] == 5
    assert cfg["timeout"] == "3s"
    assert cfg["timing"] == 2

    # NS-04: verification-pass — терпеливые параметры без -timing.
    tmpl = naabu.WORKER_TEMPLATE
    assert "VERIFY_RATE = 50" in tmpl
    assert "VERIFY_RETRIES = 8" in tmpl
    assert 'VERIFY_TIMEOUT = "5s"' in tmpl
    assert '"-rate", str(rate)' in tmpl
    assert '"-retries", str(retries)' in tmpl
    assert '"-timing", str(' in tmpl

    # NS-03: host discovery поверх WireGuard-туннеля даёт ложное «host down».
    assert '"-Pn"' in tmpl


def test_batch5_naabu_uses_connect_scan_without_cap_net_raw(monkeypatch):
    """NS-02: SYN требует CAP_NET_RAW; без него — connect-скан, а не пустой отчёт."""
    monkeypatch.delenv("SCANNER_NAABU_SCAN_TYPE", raising=False)
    assert naabu.resolve_scan_type() == "c"

    monkeypatch.setenv("SCANNER_NAABU_SCAN_TYPE", "syn")
    monkeypatch.setattr(naabu, "_raw_sockets_available", lambda: False)
    assert naabu.resolve_scan_type() == "c"

    monkeypatch.setattr(naabu, "_raw_sockets_available", lambda: True)
    assert naabu.resolve_scan_type() == "s"


def test_batch5_naabu_job_records_verification_pass(tmp_path: Path, monkeypatch):
    """NS-04: job-файл обязан нести план verification-pass, иначе статус не отличит
    «портов нет» от «скан не дожил».

    Batch 19 / PR-8: фиктивный бинарник naabu через shutil.which — тест проверяет
    запись job-метаданных (Popen замокан), а не наличие контейнерного бинарника;
    вне контейнера /opt/tools/bin/naabu отсутствует и раньше давал ложное падение.
    """
    monkeypatch.setattr(naabu, "JOBS_DIR", str(tmp_path))
    monkeypatch.setattr(naabu.subprocess, "Popen", lambda *a, **k: MagicMock())
    real_which = shutil.which
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name: "/opt/tools/bin/naabu" if name == "naabu" else real_which(name),
    )

    res = naabu.execute(["example.com", "93.184.216.34", "standard", "profile"])
    assert res["status"] == "success"

    meta = json.loads((tmp_path / f"{res['job_id']}.json").read_text(encoding="utf-8"))
    params = meta["scan_params"]
    assert params["scan_type"] == "c"
    assert params["rate"] == 200
    assert params["host_discovery"] is False
    assert params["verification_pass"]["on"] == "empty_tcp_result"
    assert params["verification_pass"]["rate"] == 50
    assert meta["retry_pass"] is False


def test_batch5_naabu_status_flags_unverified_zero_ports(tmp_path: Path, monkeypatch):
    """NS-05: пустой результат без verification-pass не имеет права выглядеть как «портов нет»."""
    monkeypatch.setattr(naabu_status, "JOBS_DIR", str(tmp_path))
    job_id = "6f1a2b3c-0000-4000-8000-000000000001"
    (tmp_path / f"{job_id}.json").write_text(
        json.dumps(
            {
                "job_id": job_id,
                "tool": "naabu",
                "target": "example.com",
                "status": "finished",
                "ports": [],
                "retry_pass": False,
                "start_time": time.time() - 10,
                "end_time": time.time(),
            }
        ),
        encoding="utf-8",
    )

    res = naabu_status.execute([job_id])
    assert res["count"] == 0
    assert res["unverified_zero_ports"] is True
    assert "UNVERIFIED" in res["warning"]


def test_batch5_status_tools_explain_job_not_found(tmp_path: Path, monkeypatch):
    """JR-04: «Job not found» обязан подсказывать окно retention и живые job_id."""
    monkeypatch.setattr(naabu_status, "JOBS_DIR", str(tmp_path))
    monkeypatch.setattr(subfinder_status, "JOBS_DIR", str(tmp_path))

    for idx, (tool, mod) in enumerate((("naabu", naabu_status), ("subfinder", subfinder_status))):
        known = f"aaaaaaaa-0000-4000-8000-00000000000{idx}"
        (tmp_path / f"{known}.json").write_text(
            json.dumps({"job_id": known, "tool": tool, "status": "finished", "count": 3}),
            encoding="utf-8",
        )
        res = mod.execute(["00000000-0000-4000-8000-000000000000"])
        assert res["error_code"] == "job_not_found"
        assert res["searched_path"].endswith(".json")
        assert "retention" in res["hint"] or "kept for" in res["hint"]
        assert len(res["recent_jobs"]) == 1
        assert res["recent_jobs"][0]["job_id"] == known
        assert res["recent_jobs"][0]["status"] == "finished"


def test_batch5_testssl_pins_with_ip_not_sni():
    """TS-01: у testssl.sh 3.x нет флага --sni (unrecognized option → exit 1)."""
    tmpl = testssl.WORKER_TEMPLATE
    assert '"--ip", pinned_ip' in tmpl
    assert '"--sni"' not in tmpl


def test_batch5_testssl_keeps_hostname_endpoint_for_sni(tmp_path: Path, monkeypatch):
    """TS-01: endpoint остаётся доменным (SNI/Host корректны), pin даёт --ip.

    Batch 19 / PR-8: фиктивные бинарники testssl/hexdump через shutil.which —
    тест проверяет сборку job-метаданных (Popen замокан); вне контейнера
    /opt/tools/bin/testssl и hexdump отсутствуют и раньше давали ложное падение.
    """
    monkeypatch.setattr(testssl, "JOBS_DIR", str(tmp_path))
    monkeypatch.setattr(testssl.subprocess, "Popen", lambda *a, **k: MagicMock())
    real_which = shutil.which
    fake_bins = {"testssl": "/opt/tools/bin/testssl", "hexdump": "/usr/bin/hexdump"}
    monkeypatch.setattr(
        shutil,
        "which",
        lambda name: fake_bins.get(name) or real_which(name),
    )

    res = testssl.execute(["example.com", "93.184.216.34", 8443])
    assert res["status"] == "success"

    meta = json.loads((tmp_path / f"{res['job_id']}.json").read_text(encoding="utf-8"))
    assert meta["endpoint"] == "example.com:8443"
    assert meta["sni"] == "example.com"
    assert meta["pinned_ip"] == "93.184.216.34"


def test_batch5_curl_uses_single_resolve_with_ipv4_first(monkeypatch):
    """CU-03: несколько --resolve для одной host:port пары перезаписывают друг друга."""
    captured: dict = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        proc = MagicMock()
        proc.returncode = 0
        proc.stdout = "HTTP/1.1 200 OK"
        proc.stderr = ""
        return proc

    monkeypatch.setattr(curl, "has_global_ipv6", lambda: True)
    monkeypatch.setattr(curl, "run", fake_run)

    with patch(
        "wrappers.validation.check_target",
        return_value=(True, ["2606:4700:4700::1111", "93.184.216.34"], ""),
    ):
        res = curl.execute(("https://example.com/", False, []))

    cmd = captured["cmd"]
    assert cmd.count("--resolve") == 1
    resolve = cmd[cmd.index("--resolve") + 1]
    assert resolve == "example.com:443:93.184.216.34,2606:4700:4700::1111"
    assert "[" not in resolve
    assert "--connect-timeout" in cmd
    assert res["resolve"] == resolve
    assert res["pinned_addresses"] == ["2606:4700:4700::1111", "93.184.216.34"]


def test_batch5_curl_reports_missing_ipv6_egress(monkeypatch):
    """CU-03: AAAA-only цель без IPv6-egress — честная ошибка вместо «Couldn't connect (0 ms)»."""
    monkeypatch.setattr(curl, "has_global_ipv6", lambda: False)
    monkeypatch.setattr(curl, "run", lambda *a, **k: pytest.fail("curl must not be spawned"))

    with patch(
        "wrappers.validation.check_target",
        return_value=(True, ["2606:4700:4700::1111"], ""),
    ):
        res = curl.execute(("https://ipv6only.example.org/", False, []))

    assert res["status"] == "error"
    assert res["error_code"] == "no_ipv6_egress"


def test_batch5_favicon_hash_keeps_explicit_http_scheme():
    """FH-01: явный http:// не поднимается до https:// — иначе фавикон хоста
    только на 80/tcp становится недостижимым."""
    with patch(
        "wrappers.validation.check_target",
        return_value=(True, ["93.184.216.34"], ""),
    ):
        normalized, pinned, host_header = favicon_hash._validate_single_url("http://example.com")

    assert normalized == "http://example.com/favicon.ico"
    # pinned URL обязан остаться на http:// и содержать IP-литерал (pin), а не домен
    pinned_parts = urllib.parse.urlsplit(pinned)
    assert pinned_parts.scheme == "http"
    assert pinned_parts.path == "/favicon.ico"
    assert pinned_parts.hostname is not None
    ipaddress.ip_address(pinned_parts.hostname)
    assert host_header == "example.com"

    with patch(
        "wrappers.validation.check_target",
        return_value=(True, ["93.184.216.34"], ""),
    ):
        bare, _, _ = favicon_hash._validate_single_url("example.com")
    assert bare.startswith("https://")


def test_batch5_favicon_hash_marks_unverified_tls_but_keeps_hashes(monkeypatch):
    """FH-02: self-signed сертификат не должен терять находку; результат помечается."""
    seen: list[bool] = []

    def fake_fetch(url, pinned_url, host_header, timeout, insecure=False):
        seen.append(bool(insecure))
        if not insecure:
            raise urllib.error.URLError(
                ssl.SSLCertVerificationError(18, "certificate verify failed: self signed certificate")
            )
        return b"\x00\x00\x01\x00fake-icon", "image/x-icon", None

    monkeypatch.setattr(favicon_hash, "_fetch_url", fake_fetch)

    res = favicon_hash.execute(
        [
            "https://example.com/favicon.ico",
            "https://93.184.216.34/favicon.ico",
            "example.com",
            False,
        ]
    )

    assert seen == [False, True]
    assert res["status"] == "success"
    assert res["tls_verified"] is False
    assert "self signed" in res["tls_error"]
    assert res["shodan_hash"]
    assert res["md5"]


def test_batch5_favicon_hash_does_not_disable_tls_on_network_error(monkeypatch):
    """FH-02: сетевая ошибка (не сертификат) не должна молча включать insecure."""

    def fake_fetch(url, pinned_url, host_header, timeout, insecure=False):
        raise urllib.error.URLError("timed out")

    monkeypatch.setattr(favicon_hash, "_fetch_url", fake_fetch)

    res = favicon_hash.execute(
        [
            "https://example.com/favicon.ico",
            "https://93.184.216.34/favicon.ico",
            "example.com",
            False,
        ]
    )
    assert res["status"] == "error"
    assert res["tls_verified"] is True


def test_batch5_html_artifacts_marks_unverified_tls(monkeypatch):
    """HA-02: тот же контракт для html_artifacts — контент берётся, tls_verified: false."""
    seen: list[bool] = []

    def fake_fetch(url, timeout, insecure=False):
        seen.append(bool(insecure))
        if not insecure:
            raise ssl.SSLCertVerificationError(18, "certificate verify failed: certificate has expired")
        return (
            '<html><body><p>Example Domain</p><meta name="generator" content="Drupal 10"></body></html>',
            "text/html",
            None,
        )

    monkeypatch.setattr(html_artifacts, "_fetch_pinned", fake_fetch)

    res = html_artifacts.execute(["https://example.com"])
    assert seen == [False, True]
    assert res["status"] == "success"
    assert res["tls_verified"] is False
    assert "expired" in res["tls_error"]
    assert res["cms_attribution"]["meta_generator"] == "Drupal 10"


def test_batch5_nuclei_allows_exposure_within_passive_limiters():
    """NU-01: allowlist тегов совпадает с методичкой; пассивные ограничители не ослабляются."""
    assert nuclei_audit.ALLOWED_TAGS == {"tech", "ssl", "dns", "headers", "misconfig", "exposure"}

    with patch(
        "wrappers.validation.check_target",
        return_value=(True, ["93.184.216.34"], ""),
    ):
        args = nuclei_audit.validate(["https://example.com", "exposure,dns"])
    assert args[4] == "exposure,dns"

    with patch(
        "wrappers.validation.check_target",
        return_value=(True, ["93.184.216.34"], ""),
    ):
        with pytest.raises(ValidationError):
            nuclei_audit.validate(["https://example.com", "exposure,exploit"])

    tmpl = nuclei_audit.WORKER_TEMPLATE
    assert '"-severity", "info,low"' in tmpl
    assert '"-exclude-tags", "cve,rce,sqli,xss,lfi,ssrf,fuzz,dos,default-login"' in tmpl


def test_batch5_mcp_tools_accept_skill_documented_params(monkeypatch):
    """MS-01/MS-02: skills и runbooks зовут naabu_status(job_id=...) и wafw00f(target=...)."""
    captured: dict = {}

    def fake_execute_tool(tool, args, timeout=None):
        captured["tool"] = tool
        captured["args"] = args
        return json.dumps({"status": "success"})

    monkeypatch.setattr(mcp_server, "execute_tool", fake_execute_tool)

    mcp_server.naabu_status(job_id="11111111-1111-4111-8111-111111111111")
    assert captured["args"] == ["11111111-1111-4111-8111-111111111111"]

    mcp_server.naabu_status(args=["22222222-2222-4222-8222-222222222222"])
    assert captured["args"] == ["22222222-2222-4222-8222-222222222222"]

    with pytest.raises(ValueError):
        mcp_server.naabu_status()

    mcp_server.wafw00f(target="https://example.com")
    assert captured["tool"] == "wafw00f"
    assert captured["args"] == ["https://example.com"]

    mcp_server.wafw00f(url="https://example.org")
    assert captured["args"] == ["https://example.org"]

    with pytest.raises(ValueError):
        mcp_server.wafw00f()


def test_batch5_job_manager_persists_queued_job_at_submit(tmp_path: Path, monkeypatch):
    """JR-02: job-файл пишется до старта воркера, иначе GET /jobs/<id> отдаёт 404
    в окне между submit() и началом выполнения и после рестарта контейнера."""
    monkeypatch.setattr("api.jobs.BASE_DIR", tmp_path)
    started = threading.Event()

    def fake_execute(tool, args, timeout=None, pre_validated=False):
        started.set()
        return {"status": "success", "data": {"ok": True}}

    monkeypatch.setattr("api.jobs.execute", fake_execute)

    jm = JobManager(retention_seconds=3600)
    jm._stop_retention.set()

    job = jm.submit(
        "usql",
        ["postgres", "1.1.1.1", 5432, "admin", "UltraSecretPass_777!", "prod"],
    )
    job_file = tmp_path / "jobs" / f"{job.job_id}.json"
    assert job_file.is_file(), "queued job must be resolvable on disk immediately"

    meta = json.loads(job_file.read_text(encoding="utf-8"))
    assert meta["job_id"] == job.job_id
    assert meta["tool"] == "usql"
    assert "UltraSecretPass_777!" not in json.dumps(meta)

    deadline = time.time() + 15
    while time.time() < deadline:
        meta = json.loads(job_file.read_text(encoding="utf-8"))
        if meta["status"] == "success":
            break
        time.sleep(0.05)
    assert meta["status"] == "success"
    assert meta["finished_at"]


def test_batch5_searxng_disables_yahoo_engine():
    """SX-05: yahoo стабильно уходит в outgoing timeout и обесценивает web_search."""
    settings = REPO_ROOT.parent / "searxng" / "searxng" / "settings.yml"
    if not settings.is_file():
        pytest.skip("searxng settings.yml is not shipped in the scanner image")

    cfg = yaml.safe_load(settings.read_text(encoding="utf-8"))
    engines = {e["name"]: e for e in cfg["engines"]}
    assert engines["yahoo"]["disabled"] is True
    for stable in ("bing", "seznam"):
        assert engines[stable]["disabled"] is False


# ---------------------------------------------------------------------------
# Batch 6: HA-03 (SNI при IP-pinning), HA-04 (явная схема http:// сохраняется)
# ---------------------------------------------------------------------------

SNI_HOST = "sni-required.example.invalid"


class _ArtifactHandler(BaseHTTPRequestHandler):
    """Минимальный узел-мишень: отдаёт HTML с meta generator, логирует путь."""

    requests: list[str] = []
    body = b'<html><head><meta name="generator" content="Caddy 2"></head><body>ok</body></html>'

    def do_GET(self):
        type(self).requests.append(self.path)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, format, *args):  # noqa: A002 — сигнатура базового класса
        pass


def _self_signed_cert(tmp_path: Path, hostname: str) -> tuple[str, str]:
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            f"/CN={hostname}",
            "-addext",
            f"subjectAltName=DNS:{hostname}",
        ],
        check=True,
        capture_output=True,
    )
    return str(cert), str(key)


def _start_target(handler_cls, *, cert=None, key=None, require_sni=None, sni_seen=None):
    """Локальная мишень. С cert/require_sni ведёт себя как Caddy virtual host:
    handshake без корректного SNI обрывается."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)

    if cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)

        def _sni_callback(_conn, server_name, _ctx):
            if sni_seen is not None:
                sni_seen.append(server_name)
            if server_name != require_sni:
                raise ssl.SSLError("no server name provided")

        ctx.sni_callback = _sni_callback
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)

    thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    return srv, thread


def _stop(srv, thread):
    srv.shutdown()
    srv.server_close()
    thread.join(timeout=5)


def test_batch6_html_artifacts_sends_sni_when_pinned_to_ip(tmp_path, monkeypatch):
    """HA-03: TLS с обязательным SNI (Caddy) должен работать при IP-pinning.

    Мишень записывает полученный SNI. Если пиннинг снова уйдёт через URL с
    IP-литералом, клиент не отправит SNI (server_hostname=None при
    check_hostname=False) и узел оборвёт handshake с TLSV1_ALERT_INTERNAL_ERROR.
    """
    cert, key = _self_signed_cert(tmp_path, SNI_HOST)
    sni_seen: list = []
    handler = type("SniTarget", (_ArtifactHandler,), {"requests": []})
    srv, thread = _start_target(handler, cert=cert, key=key, require_sni=SNI_HOST, sni_seen=sni_seen)
    port = srv.server_address[1]

    try:
        monkeypatch.setattr(
            html_artifacts,
            "parse_and_validate_url",
            lambda url: (url, SNI_HOST, port, ["127.0.0.1"]),
        )
        res = html_artifacts.execute([f"https://{SNI_HOST}:{port}/"], timeout=10)
    finally:
        _stop(srv, thread)

    assert sni_seen, "клиент не отправил SNI вовсе"
    assert set(sni_seen) == {SNI_HOST}, f"SNI отправлен неверно: {sni_seen}"
    assert res["status"] == "success", res.get("error")
    # self-signed цепочка не проходит проверку — контент забирается с пометкой (HA-02),
    # но SNI при этом сохраняется и на insecure-проходе.
    assert res["tls_verified"] is False
    assert res["tls_error"]
    assert res["cms_attribution"]["meta_generator"] == "Caddy 2"


def test_batch6_html_artifacts_keeps_explicit_http_scheme(tmp_path, monkeypatch):
    """HA-04: явный http:// не поднимается в https://; схема меняется только по 3xx."""
    assert html_artifacts.validate(["http://example.com/path"]) == ["http://example.com/path"]
    assert html_artifacts.validate(["HTTP://example.com/"]) == ["http://example.com/"]
    assert html_artifacts.validate(["example.com"]) == ["https://example.com"]

    handler = type("HttpOnlyTarget", (_ArtifactHandler,), {"requests": []})
    srv, thread = _start_target(handler)
    port = srv.server_address[1]

    try:
        monkeypatch.setattr(
            html_artifacts,
            "parse_and_validate_url",
            lambda url: (url, "http-only.example.invalid", port, ["127.0.0.1"]),
        )
        res = html_artifacts.execute([f"http://http-only.example.invalid:{port}/"], timeout=10)
    finally:
        _stop(srv, thread)

    assert res["status"] == "success", res.get("error")
    assert res["target_url"].startswith("http://")
    assert res["tls_verified"] is True
    # Мишень слушает чистый HTTP: апгрейд схемы дал бы TLS ClientHello вместо GET.
    assert handler.requests == ["/"]


def test_batch6_pinned_https_connection_requires_ip_literal():
    """HA-03: pinned_ip обязан быть IP-литералом — иначе connect уйдёт в DNS
    и SSRF/DNS-rebinding защита обходится на этапе соединения."""
    with pytest.raises(ValueError):
        common_mod.PinnedHTTPSConnection("example.com", 443, pinned_ip="rebind.example.org")

    conn = common_mod.PinnedHTTPSConnection("example.com", 8443, pinned_ip="93.184.216.34")
    assert conn.pinned_ip == "93.184.216.34"
    assert conn.host == "example.com"
    assert conn.port == 8443


# --- Batch 7: favicon_hash должен держать SNI и схему (FH-01/FH-02/FH-03) ---

# Минимальный валидный ICO-подобный payload для хэш-сверки.
_ICO_BYTES = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x03com\x00\x00\x01\x00\x05"


def test_batch7_favicon_hash_sends_sni_when_pinned_to_ip(tmp_path, monkeypatch):
    """FH-03: favicon_hash обязан работать на узле с обязательным SNI (Caddy).

    Прежний пиннинг через URL с IP-литералом + check_hostname=False не
    отправлял SNI вовсе: сервер сверяет сертификат по hostname, а не по IP.
    """
    cert, key = _self_signed_cert(tmp_path, SNI_HOST)
    sni_seen: list = []
    handler = type("SniFaviconTarget", (_ArtifactHandler,), {"requests": [], "body": _ICO_BYTES})
    srv, thread = _start_target(handler, cert=cert, key=key, require_sni=SNI_HOST, sni_seen=sni_seen)
    port = srv.server_address[1]

    try:
        monkeypatch.setattr(favicon_hash, "check_target", lambda host: (True, ["127.0.0.1"], ""))
        res = favicon_hash.execute([f"https://{SNI_HOST}:{port}/favicon.ico"], timeout=10)
    finally:
        _stop(srv, thread)

    assert sni_seen, "клиент не отправил SNI вовсе"
    assert set(sni_seen) == {SNI_HOST}, f"SNI отправлен неверно: {sni_seen}"
    assert res["status"] == "success", res.get("error")
    # self-signed цепочка → FH-02 fallback, но находка (и хэши) сохраняются
    assert res["tls_verified"] is False
    assert res["sha256"] == hashlib.sha256(_ICO_BYTES).hexdigest()


def test_batch7_favicon_hash_keeps_http_scheme_end_to_end(monkeypatch):
    """FH-01: явный http:// доходит как есть — мишень видит GET, а не ClientHello."""
    handler = type("PlainFaviconTarget", (_ArtifactHandler,), {"requests": [], "body": _ICO_BYTES})
    srv, thread = _start_target(handler)
    port = srv.server_address[1]

    try:
        monkeypatch.setattr(favicon_hash, "check_target", lambda host: (True, ["127.0.0.1"], ""))
        res = favicon_hash.execute([f"http://127.0.0.1:{port}/favicon.ico"], timeout=10)
    finally:
        _stop(srv, thread)

    assert res["status"] == "success", res.get("error")
    assert res["target_url"].startswith("http://"), res["target_url"]
    assert res["sha256"] == hashlib.sha256(_ICO_BYTES).hexdigest()
    assert handler.requests == ["/favicon.ico"]


def test_batch7_favicon_hash_normalizes_scheme_case(monkeypatch):
    """FH-01: HTTP://host не должен превращаться в «https://HTTP://host»."""
    monkeypatch.setattr(favicon_hash, "check_target", lambda host: (True, ["93.184.216.34"], ""))
    normalized, pinned, host_header = favicon_hash._validate_single_url("HTTP://example.com")

    assert normalized == "http://example.com/favicon.ico"
    assert pinned == "http://93.184.216.34/favicon.ico"
    assert host_header == "example.com"


# ==============================================================================
# 10. Batch 8 — screenshot-режим browser_fetch, intensity-runbooks, MCP audit
# ==============================================================================


_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
# Fake PNG с валидным IHDR (1440x900) — _png_ihdr_size читает реальные размеры.
_PNG_BYTES = (
    _PNG_MAGIC
    + (16).to_bytes(4, "big")
    + b"IHDR"
    + (1440).to_bytes(4, "big")
    + (900).to_bytes(4, "big")
    + b"\x00" * 2032
)


def _fake_browserless_resp(body: bytes, code: str = "200"):
    class FakeResp:
        headers = {"X-Response-Code": code}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size=-1):
            return body[:size] if size and size > 0 else body

    return FakeResp()


def test_batch8_browser_fetch_screenshot_saves_png_with_metadata(tmp_path, monkeypatch):
    """screenshot=True кладёт PNG в SCREENSHOT_DIR/<date>/<sha[:12]>_<host>.png и
    возвращает только метаданные — SSRF-контроль (валидация + IP-пиннинг) не ослаблен."""
    captured: dict = {}

    def fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        captured["body"] = json.loads(req.data.decode("utf-8"))
        return _fake_browserless_resp(_PNG_BYTES)

    monkeypatch.setattr(browser, "SCREENSHOT_DIR", tmp_path / "screenshots")

    with (
        patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")),
        patch("urllib.request.urlopen", side_effect=fake_urlopen),
    ):
        res = browser.execute(["https://example.com", None, {"screenshot": True, "full_page": True}])

    assert res["status"] == "success", res.get("error")
    assert res["mode"] == "screenshot"

    # Batch 8.1 — контракт browserless v2 /screenshot: query содержит ТОЛЬКО
    # launch и blockAds (width/height/type дают 400), puppeteer-опции — в body.options.
    assert "/screenshot" in captured["url"]
    assert "fullPage" not in captured["body"], "fullPage должен быть внутри options, не top-level"
    assert captured["body"]["options"] == {"fullPage": True}
    query = urllib.parse.parse_qs(urllib.parse.urlparse(captured["url"]).query)
    assert set(query.keys()) == {"launch", "blockAds"}, f"лишние query-параметры: {sorted(query)}"
    assert query["blockAds"] == ["true"]
    launch = json.loads(query["launch"][0])
    args_blob = " ".join(launch.get("args", []))
    assert "--host-resolver-rules=MAP example.com 93.184.216.34" in args_blob
    assert launch.get("acceptInsecureCerts") is True

    # Файл сохранён по контракту <SCREENSHOT_DIR>/<YYYY-MM-DD>/<sha256[:12]>_<host>.png
    path = Path(res["screenshot_path"])
    assert path.is_file()
    assert path.parent.parent == tmp_path / "screenshots"
    assert path.parent.name == datetime.now(timezone.utc).strftime("%Y-%m-%d")
    digest = hashlib.sha256(_PNG_BYTES).hexdigest()
    assert path.name == f"{digest[:12]}_example.com.png"
    assert path.read_bytes() == _PNG_BYTES

    # Метаданные артефакта в ответе; base64 в JSON намеренно отсутствует.
    assert res["screenshot_sha256"] == digest
    assert res["screenshot_bytes"] == len(_PNG_BYTES)
    # Реальный размер PNG читается из IHDR (viewport как query v2 не поддерживает).
    assert res["viewport"] == {"width": 1440, "height": 900}
    # Batch 8.2: общий volume osint-uploads читают другие uid (Hermes 10000) —
    # PNG обязан быть 0644, подкаталог даты — 0755 (иначе PermissionError у читателя).
    assert (os.stat(path).st_mode & 0o444) == 0o444
    assert (os.stat(path.parent).st_mode & 0o111) == 0o111
    assert not any("base64" in k for k in res)
    assert len(json.dumps(res)) < 2000


def test_batch8_browser_fetch_screenshot_rejects_oversized_and_non_png(tmp_path, monkeypatch):
    """Лимит размера валит ответ до записи на диск; не-PNG (HTML ошибки) — тоже error."""
    monkeypatch.setattr(browser, "SCREENSHOT_DIR", tmp_path / "screenshots")

    # 1. Oversized PNG → read_limited_response поднимает ValueError до записи.
    big = _PNG_MAGIC + b"\x00" * (browser.MAX_BROWSER_SCREENSHOT_BYTES + 1)
    with (
        patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")),
        patch("urllib.request.urlopen", side_effect=lambda req, timeout=None: _fake_browserless_resp(big)),
    ):
        res = browser.execute(["https://example.com", None, {"screenshot": True}])
    assert res["status"] == "error"
    assert "exceeded maximum size" in res.get("error", "")
    assert list((tmp_path / "screenshots").rglob("*.png")) == []

    # 2. Не-PNG payload (например HTML-страница ошибки sidecar) → error, файл не пишется.
    with (
        patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")),
        patch(
            "urllib.request.urlopen", side_effect=lambda req, timeout=None: _fake_browserless_resp(b"<html>oops</html>")
        ),
    ):
        res = browser.execute(["https://example.com", None, {"screenshot": True}])
    assert res["status"] == "error"
    assert "PNG" in res.get("error", "")
    assert list((tmp_path / "screenshots").rglob("*.png")) == []


def test_batch8_browser_fetch_screenshot_blocks_private_target():
    """SSRF-гейт действует и в screenshot-режиме: приватная цель отклоняется до браузера."""
    options_json = '{"screenshot": true}'
    with pytest.raises(ValidationError):
        browser.validate(["http://127.0.0.1:8080", "", options_json])
    with pytest.raises(ValidationError):
        browser.validate(["http://172.30.0.2", "", options_json])

    # execute возвращает error-результат, а не бросает — браузер не вызывается вовсе.
    res = browser.execute(["http://127.0.0.1:8080", None, {"screenshot": True}])
    assert res["status"] == "error"
    res = browser.execute(["http://172.30.0.2", None, {"screenshot": True}])
    assert res["status"] == "error"


def test_batch8_browser_fetch_options_validation():
    """Третий аргумент — строгий JSON-объект булевых опций; лишние ключи отклоняются."""
    parsed = browser.validate(["https://example.com", "", '{"screenshot": true, "full_page": false}'])
    assert parsed[2] == {"screenshot": True, "full_page": False}

    # Обратная совместимость: двух аргументов достаточно, опции пустые.
    assert browser.validate(["https://example.com"])[2] == {}

    with pytest.raises(ValidationError, match="Unknown browser_fetch options"):
        browser.validate(["https://example.com", "", '{"screenshot": true, "cookies": "a=b"}'])

    with pytest.raises(ValidationError, match="must be a boolean"):
        browser.validate(["https://example.com", "", '{"screenshot": "yes"}'])

    with pytest.raises(ValidationError):
        browser.validate(["https://example.com", "", "not-json"])

    with pytest.raises(ValidationError):
        browser.validate(["https://example.com", "", "[1,2]"])


def test_batch8_screenshot_retention_prunes_age_and_size(tmp_path, monkeypatch):
    """Retention чистит возрастные PNG и вытесняет старые при превышении суммарного объёма."""
    root = tmp_path / "shots"
    old_day = root / "2000-01-01"
    today = root / datetime.now(timezone.utc).strftime("%Y-%m-%d")
    old_day.mkdir(parents=True)
    today.mkdir(parents=True)
    old_png = old_day / "old.png"
    fresh_png = today / "fresh.png"
    old_png.write_bytes(_PNG_BYTES)
    fresh_png.write_bytes(_PNG_BYTES)
    stale_ts = time.time() - 30 * 86400
    os.utime(old_png, (stale_ts, stale_ts))

    monkeypatch.setattr(browser, "SCREENSHOT_DIR", root)
    stats = browser._enforce_screenshot_retention()
    assert stats["removed_by_age"] == 1
    assert not old_png.exists()
    assert fresh_png.exists()
    assert not old_day.exists()  # пустой дневной каталог убран

    # Лимит суммарного объёма: при потолке в 1 файл вытесняется самый старый.
    monkeypatch.setattr(browser, "SCREENSHOT_MAX_TOTAL_BYTES", len(_PNG_BYTES))
    (today / "newer.png").write_bytes(_PNG_BYTES)
    newer_ts = time.time()
    os.utime(today / "newer.png", (newer_ts, newer_ts))
    stats = browser._enforce_screenshot_retention()
    assert stats["removed_by_size"] == 1
    assert not fresh_png.exists()
    assert (today / "newer.png").exists()


def test_batch8_intensity_runbooks_load_and_validate():
    """get_runbook видит quick-triage/perimeter/deep-dfir и отдаёт валидную структуру."""

    def _load(name: str) -> dict:
        """validate+execute обёртка: два шага, без вложенных вызовов в аргументе."""
        args = runbook.validate([name])
        return runbook.execute([*args])  # список-дистрибуция: тот же аргумент, не bare identifier

    listing = _load("")
    names = {r["name"] for r in listing["runbooks"]}
    assert {"quick-triage", "perimeter", "deep-dfir", "domain-baseline", "delta-watch", "ip-triage"} <= names

    quick = _load("quick-triage")
    assert quick["status"] == "success"
    rb = quick["runbook"]
    assert rb["name"] == "quick-triage" and rb["version"] and rb["description"]
    assert rb["constraints"]["warp_only"] is True
    assert rb["constraints"]["active_l3_probing"] == "forbidden"
    assert rb["constraints"]["port_scans"] == "forbidden"
    tool_ids = {s.get("tool") for s in rb["steps"]}
    assert {"bulk_dns", "httpx", "browser_fetch"} <= tool_ids
    assert "naabu" not in tool_ids and "nmap" not in tool_ids

    perimeter = _load("perimeter")
    assert perimeter["status"] == "success"
    rb = perimeter["runbook"]
    assert rb["name"] == "perimeter"
    window = rb["phases"]["active_no_warp_window"]
    assert window["gate"]["confirmation"] == "required"
    assert window["gate"]["token_prefix"] == "CNF-"
    window_tools = [s["tool"] for s in window["steps"]]
    assert window_tools == ["naabu", "service_fingerprint", "nmap", "gateway_switch"]
    assert window["steps"][-1]["tool"] == "gateway_switch"  # обязательный откат на WARP
    post_tools = {s["tool"] for s in rb["phases"]["post_audit"]["steps"]}
    assert {"testssl", "nuclei_audit"} <= post_tools
    passive_tools = {s["tool"] for s in rb["phases"]["passive_warp_only"]["steps"]}
    assert "wafw00f" in passive_tools

    deep = _load("deep-dfir")
    assert deep["status"] == "success"
    rb = deep["runbook"]
    assert rb["name"] == "deep-dfir"
    osint_tools = {s["tool"] for s in rb["phases"]["passive_osint"]["steps"]}
    assert {"web_search", "browser_fetch", "html_artifacts", "favicon_hash", "jarm"} <= osint_tools
    shot = next(s for s in rb["phases"]["passive_osint"]["steps"] if s["tool"] == "browser_fetch")
    assert shot["args"]["screenshot"] is True
    assert rb["phases"]["active_l3_window"]["gate"]["token_prefix"] == "CNF-"
    l3_tools = [s["tool"] for s in rb["phases"]["active_l3_window"]["steps"]]
    assert l3_tools[-1] == "gateway_switch"  # MANDATORY rollback на базовый WARP-профиль
    report_tools = {s.get("tool") for s in rb["phases"]["reporting"]["steps"]}
    assert "asset_snapshot" in report_tools


def test_batch8_mcp_browser_fetch_forwards_screenshot_options(monkeypatch):
    """MCP-обёртка browser_fetch(...) сериализует опции третьим JSON-аргументом."""
    captured: dict = {}

    def fake_execute_tool(tool, args, timeout=None):
        captured["tool"] = tool
        captured["args"] = args
        return json.dumps({"status": "success"})

    monkeypatch.setattr(mcp_server, "execute_tool", fake_execute_tool)

    mcp_server.browser_fetch("https://example.com", screenshot=True, full_page=True)
    assert captured["tool"] == "browser_fetch"
    assert captured["args"] == ["https://example.com", "", '{"screenshot": true, "full_page": true}']

    # Дефолтный вызов не добавляет лишних аргументов — обратная совместимость.
    mcp_server.browser_fetch("https://example.com")
    assert captured["args"] == ["https://example.com"]

    # screenshot без full_page — опция full_page не выдумывается.
    mcp_server.browser_fetch("https://example.com", screenshot=True)
    assert json.loads(captured["args"][2]) == {"screenshot": True}


def test_batch8_audit_log_records_call_with_redaction(tmp_path, monkeypatch):
    """Каждый вызов через _request попадает в append-only JSONL с полным контрактом полей,
    а CNF-токены, Bearer, API-ключи и Cookie гарантированно редактируются."""
    audit_path = tmp_path / "logs" / "mcp_audit.jsonl"
    monkeypatch.setattr(mcp_audit, "AUDIT_LOG", audit_path)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-live-secret-0123456789")

    secret_bearer = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJvcHMifQ.c2lnbmF0dXJl"
    cnf_token = "CNF-" + "0123456789abcdef" * 2
    args = [
        "example.com",
        secret_bearer,
        cnf_token,
        "api_key=vt-live-secret-0123456789",
        "Cookie: session=supersecretvalue",
    ]

    class FakeOk:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return json.dumps({"status": "success", "job_id": "job-42"}).encode("utf-8")

    with patch("urllib.request.urlopen", side_effect=lambda req, timeout=None: FakeOk()):
        result = mcp_server._request("POST", "/execute", {"tool": "virustotal", "args": args})

    assert result["status"] == "success"
    assert audit_path.is_file()
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    record = json.loads(lines[0])

    # Контракт полей записи.
    assert record["tool"] == "virustotal"
    assert record["status"] == "ok"
    assert isinstance(record["duration_ms"], (int, float))
    assert record["job_id"] == "job-42"
    assert record["error_code"] is None
    datetime.fromisoformat(record["ts_utc"])  # валидный ISO-8601

    # Redaction: ни один секрет не уцелел в файле.
    raw = audit_path.read_text(encoding="utf-8")
    for secret in (cnf_token, secret_bearer.split(" ", 1)[1], "vt-live-secret-0123456789", "supersecretvalue"):
        assert secret not in raw
    assert redaction_mod.REDACTED in record["args_summary"]


def test_batch8_redaction_helper_masks_all_secret_classes(monkeypatch):
    """Единый helper закрывает CNF, Bearer/Basic, Cookie, key=value и точные env-ключи."""
    monkeypatch.setenv("SHODAN_API_KEY", "shodan-live-key-abcdef")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "abuse-live-key-abcdef")

    token = "CNF-" + "abcdef0123456789" * 2
    text = (
        f"Authorization: Bearer abc123TOKENVALUE.eyJ  {token}  "
        "Set-Cookie: session=abcd1234secret; "
        'api_key = "shodan-live-key-abcdef" password: hunter2supersecret '
        "x-api-key=ABUSEIPDBKEY123 cookie=xyz987654321"
    )
    out = redaction_mod.redact_text(text)

    for leaked in (
        token,
        "abc123TOKENVALUE.eyJ",
        "abcd1234secret",
        "shodan-live-key-abcdef",
        "hunter2supersecret",
        "ABUSEIPDBKEY123",
        "xyz987654321",
    ):
        assert leaked not in out, f"secret leaked: {leaked}"
    assert out.count(redaction_mod.REDACTED) >= 6

    # dict/list-режим и идемпотентность.
    obj = redaction_mod.redact_obj({"headers": {"Cookie": "session=abcdef123456"}, "url": f"https://x/{token}"})
    assert redaction_mod.REDACTED in obj["headers"]["Cookie"]
    assert token not in obj["url"]
    assert redaction_mod.redact_text(out) == out


def test_batch8_audit_write_failure_never_raises(tmp_path, monkeypatch, capsys):
    """Сбой записи в audit-лог не роняет инструмент — только warning в stderr."""
    blocker = tmp_path / "blocker"
    blocker.write_text("not a directory", encoding="utf-8")
    monkeypatch.setattr(mcp_audit, "AUDIT_LOG", blocker / "mcp_audit.jsonl")

    mcp_audit.audit_call({"tool": "browser_fetch", "args_summary": "", "status": "ok", "duration_ms": 1.0})

    captured = capsys.readouterr()
    assert "WARN" in captured.err
    assert "audit" in captured.err.lower()


# ==============================================================================
# Batch 9: lightweight SQLite fact graph (graph_upsert / graph_query / graph_diff)
# ==============================================================================


@pytest.fixture()
def fact_graph_db(tmp_path, monkeypatch):
    """Изолированная fact_graph БД во временном каталоге (SCANNER_FACT_GRAPH_DB)."""
    db_file = tmp_path / "fact_graph.db"
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(db_file))
    fact_graph_mod.init_db(db_file)
    return db_file


def _graph_upsert(entities=None, relations=None, **kwargs):
    opts = {}
    if entities:
        opts["entities"] = entities
    if relations:
        opts["relations"] = relations
    opts.update(kwargs)
    validated = graph_upsert_tool.validate([json.dumps(opts)])
    return graph_upsert_tool.execute([*validated])


def test_batch9_graph_upsert_is_idempotent_and_increments_seen_count(fact_graph_db):
    entities = [{"kind": "domain", "value": "  Example.COM ", "meta": {"tier": "prod"}}]
    relations = [
        {
            "src_kind": "domain",
            "src_value": "example.com",
            "rel_type": "exposes_port",
            "dst_kind": "port",
            "dst_value": "443",
            "source_tool": "naabu",
            "confidence": "confirmed",
        }
    ]

    first = _graph_upsert(entities=entities, relations=relations)
    assert first["status"] == "success"
    # Считаются только явные сущности; dst-узел ребра (port) создаётся неявно.
    assert first["entities_upserted"] == 1
    assert first["relations_upserted"] == 1

    second = _graph_upsert(entities=entities, relations=relations)
    assert second["entities_upserted"] == 1
    assert second["relations_upserted"] == 1

    # r3-fix: голый порт в exposes_port нормализуется к "<host>:<port>" —
    # узел "443" без привязки к хосту больше не создаётся (иначе depth=2
    # притягивал бы чужие IP через супер-узел порта).
    port_root = fact_graph_mod.query_graph("port", "example.com:443", db_path=fact_graph_db)
    assert port_root["root"] is not None  # неявно созданный dst-узел на месте
    assert fact_graph_mod.query_graph("port", "443", db_path=fact_graph_db)["root"] is None

    # Узел нормализован (strip+lowercase), seen_count вырос, meta смержена.
    query = fact_graph_mod.query_graph("domain", "example.com", db_path=fact_graph_db)
    root = query["root"]
    assert root is not None
    assert root["value"] == "example.com"
    assert root["meta"] == {"tier": "prod"}
    edge = query["edges"][0]
    assert edge["seen_count"] == 2
    assert edge["source_tool"] == "naabu"
    assert edge["confidence"] == "confirmed"

    # Meta merge: добавили поле — старое не потерялось.
    _graph_upsert(entities=[{"kind": "domain", "value": "example.com", "meta": {"owner": "sec"}}])
    root = fact_graph_mod.query_graph("domain", "example.com", db_path=fact_graph_db)["root"]
    assert root["meta"] == {"tier": "prod", "owner": "sec"}


def test_batch9_graph_upsert_registers_run_and_observations(fact_graph_db):
    result = _graph_upsert(
        entities=[{"kind": "domain", "value": "example.com"}],
        relations=[
            {
                "src_kind": "domain",
                "src_value": "example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "198.51.100.10",
                "source_tool": "dnsx",
            }
        ],
        run_id="run-alpha",
        target="example.com",
        runbook="delta-watch",
    )
    assert result["run_id"] == "run-alpha"

    with fact_graph_mod._connect(fact_graph_db) as conn:
        run = conn.execute("SELECT * FROM scan_runs WHERE run_id = ?", ("run-alpha",)).fetchone()
        assert run is not None
        assert run["target"] == "example.com"
        assert run["runbook"] == "delta-watch"
        observations = conn.execute(
            "SELECT COUNT(*) AS n FROM run_observations WHERE run_id = ?", ("run-alpha",)
        ).fetchone()
        assert observations["n"] == 1

    # run_id без target/runbook — ошибка.
    with pytest.raises(ValidationError):
        _graph_upsert(entities=[{"kind": "ip", "value": "198.51.100.11"}], run_id="run-bad")


def test_batch9_graph_upsert_rejects_oversized_batches(fact_graph_db):
    entities = [{"kind": "ip", "value": f"198.51.100.{i}"} for i in range(fact_graph_mod.MAX_BATCH_ENTITIES + 1)]
    with pytest.raises(ValidationError, match="maximum"):
        _graph_upsert(entities=entities)


def test_batch9_graph_query_hops_depth_and_limit(fact_graph_db):
    # Цепочка: example.com -> 198.51.100.10 -> asn:as64496 (2 хопа от корня;
    # значения нормализуются в lowercase).
    relations = [
        {
            "src_kind": "domain",
            "src_value": "example.com",
            "rel_type": "resolves_to",
            "dst_kind": "ip",
            "dst_value": "198.51.100.10",
            "source_tool": "dnsx",
        },
        {
            "src_kind": "ip",
            "src_value": "198.51.100.10",
            "rel_type": "belongs_to_asn",
            "dst_kind": "asn",
            "dst_value": "AS64496",  # нормализуется в as64496
            "source_tool": "bgpview",
        },
        {
            "src_kind": "subdomain",
            "src_value": "www.example.com",
            "rel_type": "subdomain_of",
            "dst_kind": "domain",
            "dst_value": "example.com",
            "source_tool": "subfinder",
        },
    ]
    _graph_upsert(relations=relations)

    depth1 = fact_graph_mod.query_graph("domain", "example.com", depth=1, db_path=fact_graph_db)
    values1 = {node["value"] for node in depth1["nodes"]}
    assert "example.com" in values1
    assert "198.51.100.10" in values1
    assert "as64496" not in values1  # за двумя хопам
    assert depth1["truncated"] is False

    depth2 = fact_graph_mod.query_graph("domain", "example.com", depth=2, db_path=fact_graph_db)
    values2 = {node["value"] for node in depth2["nodes"]}
    assert {"example.com", "198.51.100.10", "as64496", "www.example.com"} <= values2

    # rel_types-фильтр.
    filtered = fact_graph_mod.query_graph(
        "domain", "example.com", depth=2, rel_types=["resolves_to"], db_path=fact_graph_db
    )
    assert all(edge["rel_type"] == "resolves_to" for edge in filtered["edges"])

    # limit: усечение + truncated.
    limited = fact_graph_mod.query_graph("domain", "example.com", depth=2, limit=1, db_path=fact_graph_db)
    assert len(limited["edges"]) == 1
    assert limited["truncated"] is True

    # depth > 2 — отказ.
    with pytest.raises(ValidationError, match="depth"):
        fact_graph_mod.query_graph("domain", "example.com", depth=3, db_path=fact_graph_db)
    # limit > 200 — отказ.
    with pytest.raises(ValidationError, match="limit"):
        fact_graph_mod.query_graph("domain", "example.com", limit=201, db_path=fact_graph_db)


def test_batch9_graph_diff_added_removed_changed_between_runs(fact_graph_db):
    # Сценарий A: смена dst (198.51.100.1 → 198.51.100.2) — это строгая
    # разность множеств: added + removed, НИКАКОГО «переброса» в changed.
    _graph_upsert(
        relations=[
            {
                "src_kind": "domain",
                "src_value": "example.org",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "198.51.100.1",
                "source_tool": "dnsx",
                "meta": {"ttl": 300},
            }
        ],
        run_id="run-a1",
        target="example.org",
    )
    _graph_upsert(
        relations=[
            {
                "src_kind": "domain",
                "src_value": "example.org",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "198.51.100.2",
                "source_tool": "dnsx",
                "meta": {"ttl": 300},
            }
        ],
        run_id="run-a2",
        target="example.org",
    )

    diff_a = fact_graph_mod.diff_runs(
        target="example.org", base_run_id="run-a1", head_run_id="run-a2", db_path=fact_graph_db
    )
    summary_a = diff_a["summary"]
    assert summary_a["added_count"] == 1
    assert summary_a["removed_count"] == 1
    assert summary_a["changed_count"] == 0
    assert {entry["dst"]["value"] for entry in diff_a["added"]} == {"198.51.100.2"}
    assert {entry["dst"]["value"] for entry in diff_a["removed"]} == {"198.51.100.1"}

    # Сценарий B: meta на том же ребре (общий relation_id) между прогонами —
    # единственное основание для changed, с previous_meta/current_meta.
    mail = {
        "src_kind": "subdomain",
        "src_value": "mail.example.com",
        "rel_type": "subdomain_of",
        "dst_kind": "domain",
        "dst_value": "example.com",
        "source_tool": "subfinder",
    }
    _graph_upsert(
        relations=[{**mail, "meta": {"verified": True}}],
        run_id="run-b1",
        target="example.com",
    )
    _graph_upsert(
        relations=[{**mail, "meta": {"verified": True, "note": "mx"}}],
        run_id="run-b2",
        target="example.com",
    )

    diff = fact_graph_mod.diff_runs(
        target="example.com", base_run_id="run-b1", head_run_id="run-b2", db_path=fact_graph_db
    )
    assert diff["mode"] == "runs"
    assert diff["base_run_id"] == "run-b1"
    assert diff["head_run_id"] == "run-b2"
    summary = diff["summary"]
    assert summary["added_count"] == 0
    assert summary["removed_count"] == 0
    assert summary["changed_count"] == 1

    entry = diff["changed"][0]
    assert entry["change"] == "meta"
    assert entry["src"]["value"] == "mail.example.com"
    assert entry["previous_meta"] == {"verified": True}
    assert entry["current_meta"] == {"verified": True, "note": "mx"}

    # Детерминированность: повторный diff идентичен.
    diff2 = fact_graph_mod.diff_runs(target="example.com", db_path=fact_graph_db)
    assert diff2 == diff

    # since-режим.
    since_diff = fact_graph_mod.diff_runs(since="2000-01-01T00:00:00+00:00", db_path=fact_graph_db)
    assert since_diff["mode"] == "since"
    assert since_diff["summary"]["count"] >= 1


def test_batch9_graph_rejects_invalid_kind_and_rel_type(fact_graph_db):
    with pytest.raises(ValidationError, match="kind"):
        _graph_upsert(entities=[{"kind": "database", "value": "example.com"}])
    with pytest.raises(ValidationError, match="rel_type"):
        _graph_upsert(
            relations=[
                {
                    "src_kind": "domain",
                    "src_value": "example.com",
                    "rel_type": "DROP_TABLE",
                    "dst_kind": "ip",
                    "dst_value": "198.51.100.10",
                    "source_tool": "dnsx",
                }
            ]
        )
    with pytest.raises(ValidationError, match="confidence"):
        _graph_upsert(
            relations=[
                {
                    "src_kind": "domain",
                    "src_value": "example.com",
                    "rel_type": "resolves_to",
                    "dst_kind": "ip",
                    "dst_value": "198.51.100.10",
                    "source_tool": "dnsx",
                    "confidence": "certain",
                }
            ]
        )


def test_batch9_graph_sql_injection_strings_stay_data(fact_graph_db):
    hostile_value = "example.com'; DROP TABLE entities; --"
    hostile_target = "x'); DELETE FROM relations; --"

    _graph_upsert(
        entities=[{"kind": "domain", "value": hostile_value}],
        target=hostile_target,
        run_id="run-sqli",
    )
    _graph_upsert(entities=[{"kind": "domain", "value": "example.org"}], target=hostile_target, run_id="run-sqli-2")

    # Таблицы целы, вредоносная строка — просто значение узла.
    root = fact_graph_mod.query_graph("domain", hostile_value, db_path=fact_graph_db)
    assert root["root"] is not None
    # Нормализация приводит value к strip+lowercase — строка осталась данными.
    assert root["root"]["value"] == hostile_value.lower()

    # graph_diff по врачебезопасному target не executes ни во что.
    diff = fact_graph_mod.diff_runs(target=hostile_target, db_path=fact_graph_db)
    assert diff["mode"] == "runs"
    with fact_graph_mod._connect(fact_graph_db) as conn:
        n = conn.execute("SELECT COUNT(*) AS n FROM entities").fetchone()["n"]
        assert n >= 2


def test_batch9_graph_meta_secrets_are_redacted(fact_graph_db):
    _graph_upsert(
        entities=[
            {
                "kind": "url",
                "value": "https://example.com/admin",
                "meta": {
                    "api_key": "sk-live-abcdef123456",
                    "note": "Authorization: Bearer abcdefghijklmnop",
                },
            }
        ]
    )

    with fact_graph_mod._connect(fact_graph_db) as conn:
        row = conn.execute(
            "SELECT meta_json FROM entities WHERE kind = ? AND value = ?",
            ("url", "https://example.com/admin"),
        ).fetchone()
    stored = row["meta_json"]
    assert "sk-live-abcdef123456" not in stored
    assert "abcdefghijklmnop" not in stored
    assert stored.count(redaction_mod.REDACTED) >= 2


def test_batch9_graph_tools_registered_and_no_slot():
    from tools.registry import TOOL_MODULES, get_tool

    for name in ("graph_upsert", "graph_query", "graph_diff"):
        assert name in TOOL_MODULES
        definition = get_tool(name)
        assert callable(definition.validate)
        assert callable(definition.execute)
        assert name in NO_SLOT_TOOLS

    # graph_query MCP-обёртка отклоняет нечисловой depth до похода в API.
    with pytest.raises(ValueError, match="integer"):
        mcp_server.graph_query("domain", "example.com", depth="deep")  # type: ignore[arg-type]


# ==============================================================================
# Batch 9.2 — регрессии боевого QA-прогона: screenshot viewport, curl args, graph_query
# ==============================================================================


def test_batch92_mcp_curl_serializes_non_string_args(monkeypatch):
    """Batch 9.2: MCP-клиент шлёт head_only=True / headers=list — до Scanner API
    доходят ТОЛЬКО строки (регрессия «All arguments must be strings»)."""
    captured: dict = {}

    def fake_call_api(tool, args, timeout=None):
        captured["tool"] = tool
        captured["args"] = args
        # Инвариант контракта /execute: каждый аргумент — строка.
        assert all(isinstance(a, str) for a in args), f"non-string arg leaked: {args!r}"
        return {"status": "success"}

    monkeypatch.setattr(mcp_server, "call_scanner_api", fake_call_api)

    # 1. head_only=True и headers=list из structured-вызова MCP.
    mcp_server.curl(url="https://example.com", head_only=True, headers=["Host: origin.example", "User-Agent: qa"])
    assert captured["tool"] == "curl"
    assert captured["args"] == ["-I", "-H", "Host: origin.example", "-H", "User-Agent: qa", "https://example.com"]

    # 2. Legacy args-список с не-строками (bool/числа от LLM).
    mcp_server.curl(args=[True, "https://example.com"])
    assert captured["args"] == ["True", "https://example.com"]

    # 3. Вложенные структуры отклоняются явно, а не превращаются в python-repr.
    with pytest.raises(TypeError, match="nested"):
        mcp_server.curl(args=[["-I"], "https://example.com"])

    # 4. Сквозная проверка: валидаторы tools/curl не встречают «All arguments must be strings»
    # после сериализации из _stringify_args.
    serialized = mcp_server._stringify_args([True, 5, "https://example.com"])
    assert serialized == ["True", "5", "https://example.com"]


@pytest.mark.parametrize("head_only", [False, True])
def test_batch92_mcp_curl_real_pipeline_no_string_args_error(tmp_path: Path, monkeypatch, head_only):
    """Сквозная регрессия продакшн-бага: реальная MCP-функция curl(url=..., head_only=...)
    проходит полную цепочку MCP -> call_scanner_api -> executor.execute -> tools.curl.
    validate()/execute() и не должны встречать «All arguments must be strings».

    Баг: executor разворачивал типизированный tuple (url, is_head, headers) из
    validate() через [*validated_args] в list, curl.execute() снова уходил в
    валидатор и падал — даже при вызове curl(url=...) БЕЗ каких-либо флагов.
    """
    from contextlib import nullcontext

    from wrappers import executor as executor_mod

    monkeypatch.setenv("SKIP_VPN_ROUTE_CHECK", "1")
    monkeypatch.setattr(common_mod, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(common_mod, "LOG_FILE", tmp_path / "logs" / "audit.jsonl")

    captured: dict = {}

    def fake_run(command, **kwargs):
        captured["command"] = list(command)
        proc = MagicMock()
        proc.returncode = 0
        proc.stdout = "HTTP/2 200\r\ncontent-type: text/html\r\n"
        proc.stderr = ""
        return proc

    def fake_request(method, path, payload=None, timeout=40.0):
        # HTTP-слой заменяем, пайплайн исполнения — НАСТОЯЩИЙ executor.execute.
        assert method == "POST" and path == "/execute"
        assert isinstance(payload, dict)
        return executor_mod.execute(payload["tool"], payload["args"], timeout=payload.get("timeout"))

    monkeypatch.setattr(mcp_server, "_request", fake_request)

    with (
        patch("wrappers.executor.check_tool", return_value={"timeout": 30, "max_timeout": 60, "max_output": 0}),
        patch("wrappers.executor.execution_slot", lambda ttl=None: nullcontext()),
        patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")),
        patch("tools.curl.run", side_effect=fake_run),
    ):
        result = mcp_server.curl(url="https://target.example.com/", head_only=head_only)

    assert "All arguments must be strings" not in result, result
    parsed = json.loads(result)
    assert parsed["status"] == "success", parsed

    command = captured["command"]
    assert command[-1] == "https://target.example.com/"
    assert ("--head" in command) is head_only


def test_batch92_browser_screenshot_sets_window_size(tmp_path, monkeypatch):
    """Batch 9.2: /screenshot эмулирует живой browserless v2 — 1280px окно даёт
    viewport ~1280×(≤800), а не дефолтные обрезанные 780/945; HTTP 400 не возвращается."""
    captured: dict = {}

    def fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        png = _PNG_MAGIC + (16).to_bytes(4, "big") + b"IHDR"
        png += (1280).to_bytes(4, "big") + (800).to_bytes(4, "big") + b"\x00" * 100
        return _fake_browserless_resp(png)

    monkeypatch.setattr(browser, "SCREENSHOT_DIR", tmp_path / "batch92-shots")
    with (
        patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")),
        patch("urllib.request.urlopen", side_effect=fake_urlopen),
    ):
        res = browser.execute(["https://example.com", None, {"screenshot": True}])

    assert res["status"] == "success", res.get("error")
    query = urllib.parse.parse_qs(urllib.parse.urlparse(captured["url"]).query)
    launch = json.loads(query["launch"][0])
    assert "--window-size=1280,800" in launch.get("args", []), (
        "без --window-size browserless отдаёт дефолтный обрезанный viewport (780×493)"
    )
    assert res["viewport"] == {"width": 1280, "height": 800}


def test_batch92_graph_query_case_insensitive_value(fact_graph_db):
    """Batch 9.2: graph_query('asn', 'AS202051') находит узел 'as202051',
    загруженный как graph_upsert с тем же значением — нормализация совпадает."""
    _graph_upsert(
        entities=[{"kind": "asn", "value": "AS202051"}],
        relations=[
            {
                "src_kind": "asn",
                "src_value": "AS202051",
                "rel_type": "belongs_to_asn",
                "dst_kind": "ip",
                "dst_value": "93.184.216.34",
            }
        ],
    )

    # Прямой вызов query_graph с исходным регистром — корень должен находиться.
    res = fact_graph_mod.query_graph("ASN", "AS202051", db_path=fact_graph_db)
    assert res["root"] is not None, "graph_query не нашёл узел 'as202051' по входу 'AS202051'"
    assert res["root"]["kind"] == "asn"
    assert res["root"]["value"] == "as202051"
    assert res["edges"], "обход графа не вернул рёбра узла"

    # Сквозной путь через tool-обёртку graph_query (как его дёргает MCP).
    from tools import graph_query as graph_query_tool

    validated = graph_query_tool.validate([json.dumps({"kind": "asn", "value": " AS202051 "})])
    tool_res = graph_query_tool.execute([*validated])
    assert tool_res["status"] == "success"
    assert tool_res["root"]["value"] == "as202051"

    # MCP-обёртка нормализует value до отправки в API (регрессия Batch 9.2).
    captured: dict = {}

    def fake_execute_tool(tool, args, timeout=None):
        captured["args"] = args
        return json.dumps({"status": "success"})

    with patch.object(mcp_server, "execute_tool", fake_execute_tool):
        mcp_server.graph_query("asn", "AS202051")
    opts = json.loads(captured["args"][0])
    assert opts["kind"] == "asn"
    assert opts["value"] == "as202051"


# ==============================================================================
# Batch 10: WARP-safe nmap quick + SYN-прокси эвристика, degraded-флаги
#           (testssl/enrich_domain), авто-ингест dnsx/naabu/httpx в граф,
#           динамический реестр ранбуков
# ==============================================================================


def _nmap_open_stdout(open_ports: list[int], tcpwrapped: int = 0) -> str:
    """Синтетический normal-вывод nmap: первые `tcpwrapped` портов — tcpwrapped."""
    lines = []
    for idx, port in enumerate(open_ports):
        service = "tcpwrapped" if idx < tcpwrapped else "https"
        lines.append(f"{port}/tcp  open  {service}")
    return "\n".join(lines)


def test_batch10_nmap_quick_profile_is_warp_safe_connect_scan():
    """NM-02: quick — TCP Connect (-sT) top-100 с rate-limit, без raw-сокетов."""
    cmd = nmap._build_command("/usr/bin/nmap", "quick", "1.2.3.4", None)
    assert "-sT" in cmd and "-sS" not in cmd
    assert "-Pn" in cmd and "-n" in cmd and "--open" in cmd and "-T2" in cmd
    assert cmd[cmd.index("--top-ports") + 1] == "100"
    assert cmd[cmd.index("--max-rate") + 1] == "40"
    assert cmd[cmd.index("--max-retries") + 1] == "2"
    assert cmd[-1] == "1.2.3.4"

    # Точечные L7-вызовы с явными портами остаются connect-сканом (без raw).
    for profile in ("services", "default", "safe", "http", "mail", "vuln", "vulners", "ftp"):
        targeted = nmap._build_command("/usr/bin/nmap", profile, "1.2.3.4", "80,443")
        assert "-sT" in targeted, profile
        assert "-sS" not in targeted, profile


def test_batch10_nmap_syn_proxy_heuristic_many_open_ports():
    # 99 из 100 открытых (--top-ports 100 через WARP) — выше порога 25.
    ports = list(range(1, 100))
    degraded = nmap.syn_proxy_degraded([{"stdout": _nmap_open_stdout(ports)}])
    assert degraded["degraded"] is True
    assert any("possible_syn_proxy_false_positives" in reason for reason in degraded["degraded_reasons"])
    assert "SYN-proxy" in degraded["warning"]
    # Ровно 25 открытых — уже порог (>= 25).
    assert nmap.syn_proxy_degraded([{"stdout": _nmap_open_stdout(list(range(1, 26)))}])["degraded"] is True
    # 24 открытых без tcpwrapped — ниже порога → чисто, но флаг выставляется явно.
    clean = nmap.syn_proxy_degraded([{"stdout": _nmap_open_stdout(list(range(1, 25)))}])
    assert clean["degraded"] is False
    assert clean["degraded_reasons"] == []
    assert "warning" not in clean


def test_batch10_nmap_syn_proxy_heuristic_tcpwrapped_majority():
    ports = list(range(1, 11))  # 10 открытых
    # >80% tcpwrapped → деградация.
    degraded = nmap.syn_proxy_degraded([{"stdout": _nmap_open_stdout(ports, tcpwrapped=9)}])
    assert degraded["degraded"] is True
    assert any("tcpwrapped_majority" in reason for reason in degraded["degraded_reasons"])
    # Ровно 80% — ещё не >80% → чисто.
    eighty = nmap.syn_proxy_degraded([{"stdout": _nmap_open_stdout(ports, tcpwrapped=8)}])
    assert eighty["degraded"] is False
    assert eighty["degraded_reasons"] == []
    # Меньше 10 портов при любом tcpwrapped → чисто.
    few = nmap.syn_proxy_degraded([{"stdout": _nmap_open_stdout([22, 80], tcpwrapped=2)}])
    assert few["degraded"] is False
    assert few["degraded_reasons"] == []


def test_batch10_nmap_status_flags_syn_proxy_on_finished_job(tmp_path, monkeypatch):
    monkeypatch.setattr(nmap_status, "JOBS_DIR", str(tmp_path))
    job_id = "44444444-4444-4444-4444-444444444444"
    stdout = _nmap_open_stdout(list(range(1, 102)))
    (tmp_path / f"{job_id}.json").write_text(
        json.dumps(
            {
                "job_id": job_id,
                "tool": "nmap",
                "profile": "quick",
                "target": "1.2.3.4",
                "status": "finished",
                "results": [{"mode": "quick", "returncode": 0, "stdout": stdout, "stderr": ""}],
            }
        ),
        encoding="utf-8",
    )
    res = nmap_status.execute([job_id])
    assert res["status"] == "finished"
    assert res["degraded"] is True
    assert any("possible_syn_proxy_false_positives" in reason for reason in res["degraded_reasons"])
    assert "naabu connect-scan" in res["warning"]


# --- 2. degraded-флаги: testssl / enrich_domain ------------------------------


def test_batch10_testssl_degraded_on_cert_numbers_zero():
    findings = [
        {"id": "cert_numbers", "finding": "0", "severity": "INFO"},
        {"id": "cert_subject", "finding": "(unknown)", "severity": "INFO"},
    ]
    block = testssl.degraded_block(findings)
    assert block["degraded"] is True
    assert "cert_numbers_zero" in block["degraded_reasons"]


def test_batch10_testssl_degraded_on_scan_problem():
    findings = [
        {"id": "scanProblem", "finding": "No server certificate could be retrieved", "severity": "ERROR"},
    ]
    block = testssl.degraded_block(findings)
    assert block["degraded"] is True
    assert any("scanProblem" in reason for reason in block["degraded_reasons"])

    sockets = [{"id": "socket", "finding": "Sockets didn't work", "severity": "ERROR"}]
    assert testssl.degraded_block(sockets)["degraded"] is True


def test_batch10_testssl_tls13_failure_marks_degraded_but_clean_run_does_not():
    degraded = [{"id": "TLS1_3", "finding": "TLS 1.3 not supported; handshake failed", "severity": "WARNING"}]
    assert testssl.degraded_block(degraded)["degraded"] is True

    clean = [
        {"id": "cert_numbers", "finding": "1", "severity": "INFO"},
        {"id": "TLS1_3", "finding": "TLS 1.3 offered", "severity": "INFO"},
    ]
    block = testssl.degraded_block(clean)
    assert block == {"degraded": False, "degraded_reasons": []}


def test_batch10_testssl_status_marks_degraded_and_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(testssl_status, "JOBS_DIR", str(tmp_path))

    degraded_job = "55555555-5555-5555-5555-555555555555"
    (tmp_path / f"{degraded_job}.json").write_text(
        json.dumps(
            {
                "job_id": degraded_job,
                "tool": "testssl",
                "target": "example.com",
                "status": "finished",
                "findings": [
                    {"id": "cert_numbers", "finding": "0"},
                    {"id": "scanProblem", "finding": "Sockets didn't work"},
                ],
            }
        ),
        encoding="utf-8",
    )
    res = testssl_status.execute([degraded_job])
    assert res["degraded"] is True
    assert "cert_numbers_zero" in res["degraded_reasons"]

    clean_job = "66666666-6666-6666-6666-666666666666"
    (tmp_path / f"{clean_job}.json").write_text(
        json.dumps(
            {
                "job_id": clean_job,
                "tool": "testssl",
                "target": "example.com",
                "status": "finished",
                "findings": [{"id": "cert_numbers", "finding": "2"}],
            }
        ),
        encoding="utf-8",
    )
    clean = testssl_status.execute([clean_job])
    assert clean["degraded"] is False
    assert clean["degraded_reasons"] == []


def test_batch10_enrich_domain_degraded_on_source_failure():
    """ED-02: reg_info: HTTP 404 → degraded=True, пустой registration ≠ «данных нет»."""

    def fake_nested(tool, args, timeout=15, parent_tool=""):
        if tool in ("rdap", "whois"):
            return {"status": "error", "error": "rdap: HTTP 404"}
        return {"status": "success"}

    with (
        patch("tools.enrich_domain.execute_nested", side_effect=fake_nested),
        patch("tools.enrich_domain.resolve_all", return_value=[ipaddress.ip_address("93.184.216.34")]),
    ):
        res = enrich_domain.execute(["example.com"])
    assert res["status"] == "partial"
    assert res["degraded"] is True
    assert any("reg_info" in reason and "404" in reason for reason in res["degraded_reasons"])


def test_batch10_enrich_domain_clean_run_not_degraded():
    with (
        patch("tools.enrich_domain.execute_nested", return_value={"status": "success"}),
        patch("tools.enrich_domain.resolve_all", return_value=[ipaddress.ip_address("93.184.216.34")]),
    ):
        res = enrich_domain.execute(["example.com"])
    assert res["status"] == "success"
    assert res["degraded"] is False
    assert res["degraded_reasons"] == []


# --- 3. Авто-ингест dnsx/naabu/httpx в SQLite-граф --------------------------


def _dnsx_result() -> dict:
    return {
        "domain": "example.com",
        "records": [
            {"host": "example.com", "a": ["93.184.216.10"], "aaaa": []},
            {"host": "www.example.com", "a": ["93.184.216.11"]},
        ],
        "returncode": 0,
    }


def _naabu_result() -> dict:
    return {"status": "success", "target": "93.184.216.10", "open_ports": [80, 443]}


def _httpx_result() -> dict:
    return {
        "status": "success",
        "target": "https://example.com",
        "probes": [
            {
                "url": "https://example.com",
                "input": "example.com",
                "host": "example.com",
                "port": 443,
                "scheme": "https",
                "status_code": 200,
                "title": "Example Domain",
                "webserver": "nginx",
                "final_url": "https://example.com/",
                "tls_grab": {
                    "certificate": {
                        "cn": "example.com",
                        "issuer": {"O": "Test CA"},
                        "not_after": "2027-01-01T00:00:00Z",
                    }
                },
            }
        ],
    }


def _graph_rows(db_path, table: str) -> list:
    with fact_graph_mod._connect(db_path) as conn:
        return conn.execute(f"SELECT * FROM {table}").fetchall()


def test_batch10_graph_ingest_dnsx_naabu_httpx(fact_graph_db, monkeypatch):
    from storage import graph_ingest as graph_ingest_mod

    monkeypatch.delenv("SCANNER_GRAPH_AUTO_INGEST", raising=False)

    dnsx_summary = graph_ingest_mod.ingest_tool_result("dnsx", _dnsx_result())
    assert dnsx_summary is not None and dnsx_summary["relations"] == 2

    naabu_summary = graph_ingest_mod.ingest_tool_result("naabu", _naabu_result())
    assert naabu_summary is not None and naabu_summary["relations"] == 2

    httpx_summary = graph_ingest_mod.ingest_tool_result("httpx", _httpx_result())
    assert httpx_summary is not None and httpx_summary["relations"] >= 4

    # dnsx: domain/subdomain resolves_to ip (confidence=confirmed, source_tool=dnsx).
    ip_edges = fact_graph_mod.query_graph("ip", "93.184.216.10", db_path=fact_graph_db)
    resolves = [(e["src"]["value"], e["rel_type"], e["dst"]["value"]) for e in ip_edges["edges"]]
    assert ("example.com", "resolves_to", "93.184.216.10") in resolves
    sub = fact_graph_mod.query_graph("subdomain", "www.example.com", db_path=fact_graph_db)
    assert sub["root"] is not None and sub["root"]["kind"] == "subdomain"

    # Batch 20B (P2.1): узел порта привязан к хосту — "<host>:<port>" вместо
    # голого "443"; иначе exposes_port/runs_service/serves_cert разных хостов
    # склеивались в один супер-узел порта.
    port_edges = fact_graph_mod.query_graph("port", "93.184.216.10:443", db_path=fact_graph_db)
    exposes = [e for e in port_edges["edges"] if e["rel_type"] == "exposes_port"]
    assert exposes and exposes[0]["source_tool"] == "naabu"
    assert exposes[0]["confidence"] == "confirmed"
    # Старый глобальный узел порта больше не создаётся.
    assert fact_graph_mod.query_graph("port", "443", db_path=fact_graph_db)["root"] is None

    # httpx: hosts_url + meta, runs_service, redirects_to, serves_cert.
    root_edges = fact_graph_mod.query_graph("domain", "example.com", depth=1, db_path=fact_graph_db)
    rels = {(e["src"]["value"], e["rel_type"], e["dst"]["value"]) for e in root_edges["edges"]}
    assert ("example.com", "hosts_url", "https://example.com") in rels
    hosts_url = next(e for e in root_edges["edges"] if e["rel_type"] == "hosts_url")
    assert hosts_url["meta"]["status_code"] == 200
    assert hosts_url["meta"]["webserver"] == "nginx"

    port_edges443 = fact_graph_mod.query_graph("port", "example.com:443", db_path=fact_graph_db)
    rels443 = {(e["rel_type"], e["src"]["value"], e["dst"]["value"]) for e in port_edges443["edges"]}
    assert ("runs_service", "example.com:443", "nginx") in rels443
    assert any(rel_type == "serves_cert" and dst.startswith("example.com|test ca|") for rel_type, _, dst in rels443)

    url_edges = fact_graph_mod.query_graph("url", "https://example.com", db_path=fact_graph_db)
    redirects = [e for e in url_edges["edges"] if e["rel_type"] == "redirects_to"]
    assert redirects and redirects[0]["dst"]["value"] == "https://example.com/"

    # scan_runs не засоряется без run_id (важно для graph_diff).
    assert _graph_rows(fact_graph_db, "scan_runs") == []


def test_batch10_graph_ingest_run_id_registers_scan_run(fact_graph_db, monkeypatch):
    from storage import graph_ingest as graph_ingest_mod

    monkeypatch.delenv("SCANNER_GRAPH_AUTO_INGEST", raising=False)
    summary = graph_ingest_mod.ingest_tool_result("dnsx", _dnsx_result(), run_id="auto-run-1")
    assert summary is not None
    runs = _graph_rows(fact_graph_db, "scan_runs")
    assert len(runs) == 1
    assert runs[0]["run_id"] == "auto-run-1"
    assert runs[0]["target"] == "example.com"


def test_batch10_graph_ingest_disabled_and_best_effort(fact_graph_db, monkeypatch):
    from storage import graph_ingest as graph_ingest_mod

    # SCANNER_GRAPH_AUTO_INGEST=0 → no-op.
    monkeypatch.setenv("SCANNER_GRAPH_AUTO_INGEST", "0")
    assert graph_ingest_mod.ingest_tool_result("dnsx", _dnsx_result()) is None
    assert _graph_rows(fact_graph_db, "entities") == []
    monkeypatch.delenv("SCANNER_GRAPH_AUTO_INGEST")

    # Ошибка БД никогда не ломает ответ инструмента — только None + warning.
    def boom(*args, **kwargs):
        raise RuntimeError("sqlite is down")

    monkeypatch.setattr(graph_ingest_mod, "upsert_graph", boom)
    assert graph_ingest_mod.ingest_tool_result("naabu", _naabu_result()) is None

    # Неподдерживаемый инструмент и ошибочный результат — тоже None.
    assert graph_ingest_mod.ingest_tool_result("curl", {"status": "success"}) is None
    assert graph_ingest_mod.ingest_tool_result("dnsx", {"status": "error", "error": "x"}) is None


def test_batch10_executor_adds_graph_ingested_marker(monkeypatch):
    from wrappers import executor as executor_mod

    def fake_ingest(tool, result, *, run_id=None):
        assert tool == "dnsx"
        return {"entities": 2, "relations": 3}

    monkeypatch.setattr(executor_mod, "ingest_tool_result", fake_ingest)
    res = executor_mod._maybe_graph_ingest("dnsx", {"status": "success"})
    assert res["graph_ingested"] == {"entities": 2, "relations": 3}

    # Прочие инструменты не ингестятся.
    assert "graph_ingested" not in executor_mod._maybe_graph_ingest("curl", {"status": "success"})

    # Сбой ингеста не ломает основной ответ.
    def boom(*args, **kwargs):
        raise RuntimeError("db down")

    monkeypatch.setattr(executor_mod, "ingest_tool_result", boom)
    res = executor_mod._maybe_graph_ingest("httpx", {"status": "success"})
    # Batch 11 (F2-1): основной ответ цел, но сбой больше не молчалив —
    # в ответе появляется компактное поле graph_ingest_error.
    assert res["status"] == "success"
    assert isinstance(res.get("graph_ingest_error"), str) and res["graph_ingest_error"]


def test_batch10_naabu_status_auto_ingests_once(fact_graph_db, tmp_path, monkeypatch):
    """Async-результат naabu инглестится при чтении finished-статуса, ровно один раз."""
    from storage import graph_ingest as graph_ingest_mod

    monkeypatch.setattr(naabu_status, "JOBS_DIR", str(tmp_path))
    monkeypatch.delenv("SCANNER_GRAPH_AUTO_INGEST", raising=False)

    job_id = "77777777-7777-7777-7777-777777777777"
    job = {
        "job_id": job_id,
        "tool": "naabu",
        "target": "93.184.216.10",
        "status": "finished",
        "ports": [80, 443],
        "start_time": time.time(),
        "end_time": time.time(),
    }
    job_file = tmp_path / f"{job_id}.json"
    job_file.write_text(json.dumps(job), encoding="utf-8")

    first = naabu_status.execute([job_id])
    assert first["graph_ingested"]["relations"] == 2

    second = naabu_status.execute([job_id])
    assert "graph_ingested" not in second  # повторный опрос — без повторной записи

    edges = fact_graph_mod.query_graph("ip", "93.184.216.10", db_path=fact_graph_db)
    exposes = [e for e in edges["edges"] if e["rel_type"] == "exposes_port"]
    assert exposes and all(e["seen_count"] == 1 for e in exposes)
    assert graph_ingest_mod.SUPPORTED_TOOLS == {"dnsx", "naabu", "httpx"}


# --- 4. get_runbook: динамический реестр -------------------------------------

_BATCH10_RUNBOOKS = {
    "domain-baseline",
    "delta-watch",
    "ip-triage",
    "quick-triage",
    "perimeter",
    "deep-dfir",
}


def test_batch10_get_runbook_lists_all_six_dynamically():
    import asyncio

    listing = runbook.execute([*runbook.validate([""])])
    assert listing["status"] == "success" and listing["action"] == "list"
    names = {item["name"] for item in listing["runbooks"]}
    assert names == _BATCH10_RUNBOOKS
    assert listing["count"] == len(_BATCH10_RUNBOOKS)

    # Описание MCP-инструмента формируется из реестра и содержит все 6 имён.
    description = mcp_server._runbook_names_for_description()
    for name in _BATCH10_RUNBOOKS:
        assert name in description

    # И фактическая схема зарегистрированного MCP-инструмента — тоже.
    tools = asyncio.run(mcp_server.mcp.list_tools())
    tool = next(t for t in tools if t.name == "get_runbook")
    assert tool.description
    for name in _BATCH10_RUNBOOKS:
        assert name in tool.description


# ==============================================================================
# Batch 11: Hardening & Hygiene
# ==============================================================================


def test_batch11_is_scanner_process_requires_scanner_markers(monkeypatch):
    """F1-2: _is_scanner_process матчит только сканер/воркер, не любой python."""
    from wrappers import limits as limits_mod

    class FakePath:
        def __init__(self, cmdline: str):
            self._raw = cmdline.encode()

        def is_file(self):
            return True

        def read_bytes(self):
            return self._raw

    def with_cmdline(cmdline: str):
        monkeypatch.setattr(limits_mod, "Path", lambda p: FakePath(cmdline))

    # Посторонний python-процесс (переиспользованный PID) — НЕ сканер.
    with_cmdline("python3\x00/tmp/other.py\x00")
    assert limits_mod._is_scanner_process(4242) is False
    with_cmdline("python3\x00-m\x00http.server\x00")
    assert limits_mod._is_scanner_process(4242) is False

    # Процессы сканера/воркера — матчатся.
    with_cmdline("/opt/venv/bin/python3\x00/opt/scanner/scanner_mcp/server.py\x00")
    assert limits_mod._is_scanner_process(4242) is True
    with_cmdline("/opt/venv/bin/python3\x00-c\x00cfg=...job_file...update_status...\x00")
    assert limits_mod._is_scanner_process(4242) is True
    with_cmdline("python3\x00/opt/scanner/api/server.py\x00")
    assert limits_mod._is_scanner_process(4242) is True


def test_batch11_stale_lock_never_unlinks_while_holder_alive(tmp_path: Path, monkeypatch):
    """F1-2: lock-файл не удаляется, пока держатель жив; inode не разрывается."""
    import signal as signal_mod

    from wrappers import limits as limits_mod

    lock_file = tmp_path / "execution.lock"
    monkeypatch.setattr(limits_mod, "LOCK_FILE", lock_file)
    monkeypatch.setattr(limits_mod, "STALE_LOCK_GRACE_SECONDS", 0.1)

    # 1. TTL истёк, держатель жив (SIGTERM игнорируется) → False, файл цел, SIGTERM отправлен.
    lock_file.write_text(f"4242:{time.time() - 5}\n", encoding="utf-8")
    monkeypatch.setattr(limits_mod, "_is_pid_alive", lambda pid: True)
    monkeypatch.setattr(limits_mod, "_is_scanner_process", lambda pid: True)
    sent: list[tuple[int, int]] = []
    monkeypatch.setattr(limits_mod.os, "kill", lambda pid, sig: sent.append((pid, sig)))
    assert limits_mod._check_and_break_stale_lock() is False
    assert lock_file.exists()
    assert sent == [(4242, signal_mod.SIGTERM)]

    # 2. Держатель — не сканер → SIGTERM не шлётся вообще, файл цел.
    sent.clear()
    monkeypatch.setattr(limits_mod, "_is_scanner_process", lambda pid: False)
    assert limits_mod._check_and_break_stale_lock() is False
    assert lock_file.exists()
    assert sent == []

    # 3. Мёртвый держатель → True (flock освободится ядром), но unlink по-прежнему нет.
    monkeypatch.setattr(limits_mod, "_is_pid_alive", lambda pid: False)
    assert limits_mod._check_and_break_stale_lock() is True
    assert lock_file.exists()

    # 4. Невалидное содержимое → ничего не рвём.
    lock_file.write_text("garbage\n", encoding="utf-8")
    assert limits_mod._check_and_break_stale_lock() is False
    assert lock_file.exists()


def test_batch11_submit_persists_before_enqueue(tmp_path: Path, monkeypatch):
    """F1-4: job-файл создаётся строго до постановки job_id в очередь.

    Batch 19 / PR-8: execute замокан и тест дожидается терминального статуса —
    раньше реальный dns-job доживал уже после teardown (monkeypatch снят) и
    плодил scanner/jobs/ + scanner/logs/audit.jsonl в рабочей копии.
    """
    monkeypatch.setattr("api.jobs.BASE_DIR", tmp_path)
    (tmp_path / "jobs").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(
        "api.jobs.execute",
        lambda *a, **kw: {"status": "success", "data": {"ok": True}},
    )

    jm = JobManager()
    jm._stop_retention.set()

    events: list[str] = []
    orig_persist = jm._persist

    def rec_persist(job):
        events.append("persist")
        orig_persist(job)

    orig_put = jm.queue.put_nowait

    def rec_put(item):
        events.append("enqueue")
        return orig_put(item)

    monkeypatch.setattr(jm, "_persist", rec_persist)
    jm.queue.put_nowait = rec_put

    job = jm.submit("dns", ["example.com"])

    assert events[0] == "persist"
    assert "enqueue" in events
    assert events.index("enqueue") > events.index("persist")
    # job-файл уже существует в момент submit-возврата.
    assert jm._job_file(job.job_id).exists()

    # Дожидаемся терминального статуса, чтобы финальный _persist воркера прошёл
    # ещё под monkeypatch (иначе после teardown он пишет в реальный BASE_DIR).
    deadline = time.time() + 5
    while time.time() < deadline and job.status in ("queued", "starting", "running"):
        time.sleep(0.02)
    assert job.status == "success"
    time.sleep(0.05)  # окно на финальный persist после смены статуса


def test_batch11_graph_ingest_error_visible_without_breaking_response(monkeypatch):
    """F2-1: сбой ингеста не ломает ответ инструмента и виден через graph_ingest_error."""
    from wrappers import executor as executor_mod

    def boom(*args, **kwargs):
        raise RuntimeError("sqlite is down")

    monkeypatch.setattr(executor_mod, "ingest_tool_result", boom)
    res = executor_mod._maybe_graph_ingest("dnsx", {"status": "success", "target": "example.com"})
    assert res["status"] == "success"
    assert res["target"] == "example.com"
    assert res["graph_ingest_error"].startswith("sqlite is down")
    assert len(res["graph_ingest_error"]) <= 200


def test_batch11_nmap_status_promotes_scan_meta_to_top_level(tmp_path: Path, monkeypatch):
    """ports/profile/mode присутствуют на верхнем уровне ответа nmap_status."""
    monkeypatch.setattr(nmap_status, "JOBS_DIR", str(tmp_path))

    job_id = "99999999-9999-9999-9999-999999999999"
    # Вариант 1: метаданные job без profile/ports/mode — fallback из results[0].
    job = {
        "job_id": job_id,
        "tool": "nmap",
        "status": "finished",
        "target": "1.1.1.1",
        "results": [{"mode": "default", "returncode": 0, "stdout": "80/tcp open http\n", "stderr": ""}],
        "start_time": time.time(),
        "end_time": time.time(),
    }
    (tmp_path / f"{job_id}.json").write_text(json.dumps(job), encoding="utf-8")

    res = nmap_status.execute([job_id])
    assert res["status"] == "finished"
    assert "ports" in res and "profile" in res and "mode" in res
    assert res["profile"] == "default"  # fallback: label первого результата
    assert res["mode"] == "default"

    # Вариант 2: метаданные job приоритетнее results[0].
    job["profile"] = "services"
    job["ports"] = "80,443"
    job["mode"] = "syn"
    (tmp_path / f"{job_id}.json").write_text(json.dumps(job), encoding="utf-8")

    res = nmap_status.execute([job_id])
    assert res["profile"] == "services"
    assert res["ports"] == "80,443"
    assert res["mode"] == "syn"


def test_batch11_browser_screenshot_reports_captured_at_and_final_url(tmp_path: Path, monkeypatch):
    """screenshot=True: ответ содержит captured_at_utc и final_url."""
    monkeypatch.setattr(browser, "SCREENSHOT_DIR", tmp_path / "screenshots")
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64

    class FakeResp:
        headers = {"X-Response-Code": "200", "X-Final-Url": "https://example.com/landing"}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size=-1):
            return png[:size] if size and size > 0 else png

    monkeypatch.setattr(browser.urllib.request, "urlopen", lambda req, timeout=None: FakeResp())

    res = browser.execute(["https://example.com", None, {"screenshot": True}])
    assert res["status"] == "success"
    assert res["final_url"] == "https://example.com/landing"
    # ISO-8601 UTC timestamp валиден.
    parsed = datetime.fromisoformat(res["captured_at_utc"])
    assert parsed.tzinfo is not None

    # Без заголовка X-Final-Url — final_url равен исходному (нормализованному) URL.
    class NoRedirectResp(FakeResp):
        headers = {"X-Response-Code": "200"}

    monkeypatch.setattr(browser.urllib.request, "urlopen", lambda req, timeout=None: NoRedirectResp())
    res = browser.execute(["https://example.com", None, {"screenshot": True}])
    assert res["final_url"] == "https://example.com"
    assert res["captured_at_utc"]


def test_batch11_runbooks_match_tool_contracts():
    """DRIFT: quick-triage bulk_dns(domains=...) и perimeter poll_with=subfinder_status."""
    quick = yaml.safe_load((REPO_ROOT / "configs" / "runbooks" / "quick-triage.yaml").read_text(encoding="utf-8"))
    sweep = next(step for step in quick["steps"] if step["id"] == "subdomain_sweep")
    assert sweep["tool"] == "bulk_dns"
    assert "domains" in sweep["args"] and "targets" not in sweep["args"]

    # enrich_ip: note перечисляет фактические источники и квоты.
    enrich = next(step for step in quick["steps"] if step["tool"] == "enrich_ip")
    note = enrich["note"].lower()
    for source in ("rdap", "shodan_ip", "abuseipdb", "abuse_ch", "virustotal"):
        assert source in note
    assert "quota" in note

    perimeter = yaml.safe_load((REPO_ROOT / "configs" / "runbooks" / "perimeter.yaml").read_text(encoding="utf-8"))
    subfinder = next(step for step in perimeter["phases"]["passive_warp_only"]["steps"] if step["tool"] == "subfinder")
    assert subfinder["poll_with"] == "subfinder_status"


def test_delta_watch_v11_degraded_policy():
    """delta-watch v1.2: degraded_policy, L3-окно для naabu, cron-алертинг."""
    rb = yaml.safe_load((REPO_ROOT / "configs" / "runbooks" / "delta-watch.yaml").read_text(encoding="utf-8"))
    assert rb["version"] == "1.2"

    # Явная ветка деградации: unhealthy gateway и сбой шага без asset_snapshot.
    degraded = rb["degraded_policy"]
    assert "gateway_unhealthy" in degraded and "step_failure" in degraded
    gw = degraded["gateway_unhealthy"][0]
    assert "healthy: false" in gw["condition"] and "DEGRADED" in gw["action"]
    step_err = degraded["step_failure"][0]
    assert "degraded: true" in step_err["action"] and "asset_snapshot" in step_err["action"]

    # L3-окно для check_ports: no-WARP профиль, обязательный откат на base_profile.
    l3 = rb["l3_window"]
    assert l3["applies_to"] == "check_ports"
    seq = " ".join(l3["sequence"]).lower()
    assert "base_profile" in seq and "gateway_switch" in seq and "warp=off" in seq
    assert "no_l3_profile_for_naabu" in l3["no_profile_fallback"]
    check_ports = next(step for step in rb["steps"] if step["id"] == "check_ports")
    assert check_ports["gate"] == "l3_window" and "on_error" in check_ports

    # Cron-алертинг: тихое завершение, алерт без auto-ack, короткое предупреждение о деградации.
    rules = " ".join(r["action"] for r in rb["cron_alerting_policy"]["rules"]).lower()
    assert "silent completion" in rules and "no auto-ack" in rules and "degraded" in rules

    # v1.2: NXDOMAIN/NODATA — достоверный отрицательный ответ, не деградация.
    negative = rb["degraded_policy"]["negative_answer_rule"]
    assert "NXDOMAIN" in negative and "NODATA" in negative and "records: []" in negative
    assert "NOT a" in negative and "degradation" in negative


def _doh_fake_response(payload: dict | None, status: int = 200):
    """Context-manager fake для urllib.request.urlopen в тестах doh_dns."""

    class _Resp:
        def __init__(self):
            self.status = status
            self._body = b"" if payload is None else json.dumps(payload).encode("utf-8")

        def read(self, n=-1):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    return _Resp()


def test_doh_dns_negative_answers_are_success_and_failures_are_error(monkeypatch):
    """NXDOMAIN/NODATA → status=success с пустыми records; сетевой сбой/HTTP 502 → status=error."""
    # NXDOMAIN (Status 3): достоверный отрицательный ответ.
    monkeypatch.setattr(doh_dns.urllib.request, "urlopen", lambda req, timeout=None: _doh_fake_response({"Status": 3}))
    res = doh_dns.execute(["_dmarc.example.com", "TXT"])
    assert res["status"] == "success"
    assert res["records"] == [] and res["count"] == 0
    assert res["dns_status"] == "NXDOMAIN"
    assert res["source"] == "cloudflare_doh" and res["type"] == "TXT"
    assert any("nxdomain" in n.lower() for n in res["notes"])

    # NODATA (Status 0, пустой Answer): тоже достоверный отрицательный ответ.
    monkeypatch.setattr(doh_dns.urllib.request, "urlopen", lambda req, timeout=None: _doh_fake_response({"Status": 0}))
    res = doh_dns.execute(["_dmarc.example.com", "TXT"])
    assert res["status"] == "success"
    assert res["records"] == [] and res["count"] == 0
    assert res["dns_status"] == "NODATA"

    # Положительный ответ сохраняется как раньше + dns_status=NOERROR.
    payload = {"Status": 0, "Answer": [{"data": '"v=DMARC1; p=none"'}]}
    monkeypatch.setattr(doh_dns.urllib.request, "urlopen", lambda req, timeout=None: _doh_fake_response(payload))
    res = doh_dns.execute(["_dmarc.example.com", "TXT"])
    assert res["status"] == "success" and res["count"] == 1 and res["dns_status"] == "NOERROR"
    assert any("p=none" in n for n in res["notes"])

    # HTTP 502 от DoH — реальная деградация.
    def _raise_502(req, timeout=None):
        hdrs = email.message.Message()
        hdrs["Content-Type"] = "text/plain"
        raise urllib.error.HTTPError("https://cloudflare-dns.com", 502, "Bad Gateway", hdrs, None)

    monkeypatch.setattr(doh_dns.urllib.request, "urlopen", _raise_502)
    res = doh_dns.execute(["_dmarc.example.com", "TXT"])
    assert res["status"] == "error" and "502" in res["error"]

    # Сетевой сбой (timeout) — реальная деградация.
    def _raise_timeout(req, timeout=None):
        raise TimeoutError("timed out")

    monkeypatch.setattr(doh_dns.urllib.request, "urlopen", _raise_timeout)
    res = doh_dns.execute(["_dmarc.example.com", "TXT"])
    assert res["status"] == "error"

    # SERVFAIL (Status 2) — не достоверный ответ, тоже error (раньше молча давал пустые records).
    monkeypatch.setattr(doh_dns.urllib.request, "urlopen", lambda req, timeout=None: _doh_fake_response({"Status": 2}))
    res = doh_dns.execute(["_dmarc.example.com", "TXT"])
    assert res["status"] == "error"


# ==============================================================================
# r3-fix: регрессии боевого прогона r3 (порты в графе, дубли правил,
#         action-allowlist network, dnsx-контракт ошибок, export degraded,
#         build_commit)
# ==============================================================================


def test_r3_port_node_normalized_to_host_port(fact_graph_db):
    """r3-fix #1: exposes_port с голым dst_value="443" нормализуется в
    "<src_host>:443"; явный entity kind=port привязывается по meta.host/meta.ip.
    Иначе depth=2 через общий порт-узел притягивал чужие IP."""
    _graph_upsert(
        entities=[{"kind": "domain", "value": "a.example.com"}],
        relations=[
            {
                "src_kind": "domain",
                "src_value": "a.example.com",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "443",
                "source_tool": "manual",
            },
            {
                "src_kind": "ip",
                "src_value": "198.51.100.20",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "22",
                "source_tool": "manual",
            },
        ],
    )
    # Оба порта привязаны к своим хостам; общий «супер-узел» не возникает.
    assert fact_graph_mod.query_graph("port", "a.example.com:443", db_path=fact_graph_db)["root"] is not None
    assert fact_graph_mod.query_graph("port", "198.51.100.20:22", db_path=fact_graph_db)["root"] is not None
    assert fact_graph_mod.query_graph("port", "443", db_path=fact_graph_db)["root"] is None
    assert fact_graph_mod.query_graph("port", "22", db_path=fact_graph_db)["root"] is None

    # Явные port-сущности с meta.host / meta.ip — тот же канонический формат.
    _graph_upsert(
        entities=[
            {"kind": "port", "value": "8443", "meta": {"host": "b.example.com"}},
            {"kind": "port", "value": "3306", "meta": {"ip": "198.51.100.21"}},
        ]
    )
    assert fact_graph_mod.query_graph("port", "b.example.com:8443", db_path=fact_graph_db)["root"] is not None
    assert fact_graph_mod.query_graph("port", "198.51.100.21:3306", db_path=fact_graph_db)["root"] is not None

    # Уже канонические "<host>:<port>" остаются как есть (идемпотентность).
    _graph_upsert(
        relations=[
            {
                "src_kind": "ip",
                "src_value": "198.51.100.20",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "198.51.100.20:22",
                "source_tool": "naabu",
            }
        ]
    )
    edges = fact_graph_mod.query_graph("ip", "198.51.100.20", db_path=fact_graph_db)["edges"]
    exposes = [e for e in edges if e["rel_type"] == "exposes_port"]
    assert {e["dst"]["value"] for e in exposes} == {"198.51.100.20:22"}


def test_r3_rule_engine_parses_host_port_and_legacy_bare_port(fact_graph_db):
    """r3-fix #1 (правила): exposed-sensitive-port / domain-to-sensitive-port
    матчат и "<host>:<port>", и старые голые "<port>"-записи."""
    from storage import graph_rules

    # Старый формат: голые порты "3389"/"445" (записи до Batch 20B).
    fact_graph_mod.upsert_graph(
        entities=[{"kind": "domain", "value": "legacy.example.com"}],
        relations=[
            {
                "src_kind": "domain",
                "src_value": "legacy.example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "198.51.100.30",
            },
            {
                "src_kind": "ip",
                "src_value": "198.51.100.30",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "3389",
            },
        ],
        db_path=fact_graph_db,
    )
    # Новый формат: канонический "<host>:<port>".
    fact_graph_mod.upsert_graph(
        relations=[
            {
                "src_kind": "ip",
                "src_value": "198.51.100.31",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "198.51.100.31:445",
            },
        ],
        db_path=fact_graph_db,
    )

    relation_rule = {
        "id": "test-sensitive-port",
        "title": "Sensitive port",
        "severity": "high",
        "description": "test",
        "enabled": True,
        "match": {
            "type": "relation",
            "src_kind": "ip",
            "rel_type": "exposes_port",
            "dst_kind": "port",
            "dst_value_in": ["3389", "445"],
        },
    }
    # evaluate_rules ожидает нормализованные правила (как отдаёт load_rules):
    # src_kind/dst_kind — списки, dst_value_in — список строк.
    validated = [graph_rules._validate_rule(relation_rule, set(), 0)]
    res = graph_rules.evaluate_rules(db_path=fact_graph_db, rules=validated)
    found_ips = {
        entity["value"]
        for finding in res["findings"]
        for entity in finding["matched_entities"]
        if entity["kind"] == "ip"
    }
    assert found_ips == {"198.51.100.30", "198.51.100.31"}

    # path-правило (domain -> ip -> sensitive port) тоже парсит оба формата.
    path_rule = {
        "id": "test-domain-sensitive-port",
        "title": "Domain to sensitive port",
        "severity": "high",
        "description": "test",
        "enabled": True,
        "match": {
            "type": "path",
            "hop1": {"src_kind": ["domain", "subdomain"], "rel_type": "resolves_to", "dst_kind": "ip"},
            "hop2": {"rel_type": "exposes_port", "dst_kind": "port", "dst_value_in": ["3389"]},
        },
    }
    res = graph_rules.evaluate_rules(db_path=fact_graph_db, rules=[graph_rules._validate_rule(path_rule, set(), 1)])
    assert res["findings_count"] >= 1
    values = {entity["value"] for finding in res["findings"] for entity in finding["matched_entities"]}
    assert {"legacy.example.com", "198.51.100.30"} <= values


def test_r3_rule_findings_always_carry_matched_entities_and_dedup(fact_graph_db):
    """r3-fix #2: graph_query.rule_findings — каждая находка с matched_entities,
    дедупликация по (rule_id, frozenset(matched_entities))."""
    from tools import graph_query as graph_query_tool

    rule = {
        "id": "dup-test",
        "title": "Dup test",
        "severity": "high",
        "description": "test",
        "enabled": True,
        "match": {"type": "entity_meta", "kind": "domain", "value": {"in": ["a.example.com"]}},
    }
    with patch("storage.graph_rules.load_rules", return_value=[rule]):
        fact_graph_mod.upsert_graph(
            entities=[{"kind": "domain", "value": "a.example.com"}],
            db_path=fact_graph_db,
        )
        validated = graph_query_tool.validate([{"kind": "domain", "value": "a.example.com"}])
        res = graph_query_tool.execute([*validated])

    findings = res["rule_findings"]
    assert findings, "правило должно сматчиться"
    for finding in findings:
        assert finding.get("matched_entities"), "каждая находка обязана нести matched_entities"
    keys = [(f["rule_id"], frozenset(f"{e['kind']}:{e['value']}" for e in f["matched_entities"])) for f in findings]
    assert len(keys) == len(set(keys)), "дубликаты (rule_id, matched_entities) в rule_findings"
    assert res["findings_count"] if "findings_count" in res else True


def test_r3_network_unknown_action_rejected(fact_graph_db=None):
    """r3-fix #3: network(action='ping') — ValidationError со списком
    допустимых action, а не молчаливый egress-IP."""
    from tools import network as network_tool

    with pytest.raises(ValidationError, match="ping"):
        network_tool.validate(["ping"])
    with pytest.raises(ValidationError):
        network_tool.validate(["traceroute"])
    with pytest.raises(ValidationError):
        network_tool.validate([])
    # Допустимые действия проходят валидацию как раньше.
    assert network_tool.validate(["ip"]) == ["ip"]


def test_r3_mcp_network_action_allowlist(monkeypatch):
    """r3-fix #3 (MCP): неизвестный action → структурированный validation_error,
    до execute_tool дело не доходит."""
    called: list = []

    def fake_execute_tool(tool, args, timeout=None):
        called.append((tool, args))
        return json.dumps({"status": "success"})

    monkeypatch.setattr(mcp_server, "execute_tool", fake_execute_tool)

    res = json.loads(mcp_server.network(action="ping"))
    assert res["status"] == "error"
    assert res["code"] == "validation_error"
    assert res["http_status"] == 400
    assert "ping" in res["error"] and "'ip'" in res["error"] and "'check'" in res["error"]
    assert called == []

    # Валидные action по-прежнему идут в execute_tool.
    mcp_server.network(action="ip")
    assert called[-1] == ("network", ["ip"])


def test_r3_mcp_dnsx_missing_domain_structured_error(monkeypatch):
    """r3-fix #4: dnsx без domain — структурированный validation_error,
    а не сырая строка/ValueError."""
    called: list = []

    def fake_execute_tool(tool, args, timeout=None):
        called.append((tool, args))
        return json.dumps({"status": "success"})

    monkeypatch.setattr(mcp_server, "execute_tool", fake_execute_tool)

    res = json.loads(mcp_server.dnsx())
    assert res["status"] == "error"
    assert res["code"] == "validation_error"
    assert res["http_status"] == 400
    assert "domain" in res["error"]
    assert called == []

    # Валидный вызов идёт как раньше.
    mcp_server.dnsx(domain="example.com")
    assert called[-1] == ("dnsx", ["example.com"])


def test_r3_asset_manage_export_unlinked_graph_degraded(tmp_path, monkeypatch):
    """r3-fix #5: export с включённым графом и graph_nodes == 0 →
    degraded=True + 'asset_not_linked_to_graph' (файл отчёта отдаётся)."""
    from wrappers import storage as storage_mod

    db = tmp_path / "assets.db"
    storage_mod.init_db(db)
    monkeypatch.setattr(storage_mod, "DB_PATH", db)
    monkeypatch.setenv("SCANNER_REPORTS_DIR", str(tmp_path / "reports"))
    # Граф существует, но цель в него не связана. Цель — example.org: другой
    # TLD, чтобы LIKE-сопоставление подстроки (%example.org%) ничего не поймало.
    graph_db = tmp_path / "fact_graph.db"
    fact_graph_mod.init_db(graph_db)
    fact_graph_mod.upsert_graph(
        entities=[{"kind": "domain", "value": "other.example.net"}],
        db_path=graph_db,
    )
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))

    storage_mod.upsert_asset(target="example.org", asset_type="domain", db_path=db)

    validated = asset_manage.validate(["export", "example.org", json.dumps({"format": "html"})])
    res = asset_manage.execute([*validated])
    assert res["status"] == "success"
    assert res["graph_nodes"] == 0
    assert res["degraded"] is True
    assert "asset_not_linked_to_graph" in res["degraded_reasons"]
    # Файл отчёта при этом реально создан и отдаётся.
    assert Path(res["file_path"]).exists()

    # Связанная цель — без деградации.
    fact_graph_mod.upsert_graph(
        entities=[{"kind": "domain", "value": "example.org"}],
        db_path=graph_db,
    )
    res2 = asset_manage.execute([*asset_manage.validate(["export", "example.org", json.dumps({"format": "html"})])])
    assert res2["graph_nodes"] >= 1
    assert not res2.get("degraded")


@pytest.mark.skipif(
    not (Path(__file__).resolve().parents[1] / "Dockerfile").is_file(),
    reason="Dockerfile is not shipped inside the scanner runtime image",
)
def test_r3_dockerfile_build_commit_wired():
    """r3-fix #6: Dockerfile/compose прокидывают BUILD_COMMIT → SCANNER_BUILD_COMMIT."""
    repo_root = Path(__file__).resolve().parents[1]
    dockerfile = (repo_root / "Dockerfile").read_text(encoding="utf-8")
    assert "ARG BUILD_COMMIT=dev" in dockerfile
    assert "ENV SCANNER_BUILD_COMMIT=${BUILD_COMMIT}" in dockerfile
    compose = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "BUILD_COMMIT" in compose
