#!/usr/bin/env python3

"""
Tool registry.

Central point for resolving scanner tools.

Each registered tool module must provide:

    validate(args)
    execute(args, timeout=...)

The registry deliberately does not contain tool-specific logic.
"""

from dataclasses import dataclass
from importlib import import_module
from typing import Any, Callable, cast


Validator = Callable[
    [list[Any]],
    list[Any],
]

Handler = Callable[
    ...,
    dict,
]


@dataclass(frozen=True)
class ToolDefinition:
    """
    Runtime definition of a scanner tool.
    """

    name: str

    validate: Validator

    execute: Handler


TOOL_MODULES = {
    "curl": "tools.curl",
    "network": "tools.network",
    "dns": "tools.dns",
    "whois": "tools.whois",
    "nmap": "tools.nmap",
    "httpx": "tools.httpx",
    "dnsx": "tools.dnsx",
    "crtsh": "tools.crtsh",
    "virustotal": "tools.virustotal",
    "browser_fetch": "tools.browser",
    "email_harvest": "tools.email_harvest",
    "email_breach_check": "tools.email_breach_check",
    "naabu": "tools.naabu",
    "naabu_status": "tools.naabu_status",
    "service_fingerprint": "tools.service_fingerprint",
    "nuclei_audit": "tools.nuclei_audit",
    "nuclei_status": "tools.nuclei_status",
    "shodan_ip": "tools.shodan_ip",
    "shodan_cve": "tools.shodan_cve",
    "shodan_ctl": "tools.shodan_ctl",
    "bgpview": "tools.bgpview",
    "cve_enrich": "tools.cve_enrich",
    "hackertarget_reverse": "tools.hackertarget_reverse",
    "robtex_ip": "tools.robtex_ip",
    "doh_dns": "tools.doh_dns",
    "api_limits": "tools.api_limits",
    "censys_view": "tools.censys_view",
    "censys_search": "tools.censys_search",
    "abuseipdb_check": "tools.abuseipdb_check",
    "subfinder": "tools.subfinder",
    "subfinder_status": "tools.subfinder_status",
    "usql": "tools.usql",
    "favicon_hash": "tools.favicon_hash",
    "otx": "tools.otx",
    "urlscan": "tools.urlscan",
    "rapiddns": "tools.rapiddns",
    "katana": "tools.katana",
    "gobuster": "tools.gobuster",
    "gobuster_status": "tools.gobuster_status",
    "abuse_ch": "tools.abuse_ch",
    "rdap": "tools.rdap",
    "theharvester": "tools.theharvester",
    "enrich_ip": "tools.enrich_ip",
    "enrich_domain": "tools.enrich_domain",
    "enrich_cve": "tools.enrich_cve",
    "html_artifacts": "tools.html_artifacts",
    "web_search": "tools.web_search",
    "bulk_dns": "tools.bulk_dns",
    "bulk_ip": "tools.bulk_ip",
    "jarm": "tools.jarm",
    "wafw00f": "tools.wafw00f",
    "exiftool": "tools.exiftool",
    "gitleaks": "tools.gitleaks",
    "wayback_osint": "tools.wayback_osint",
    "exploit_search": "tools.exploit_search",
    "pcap_triage": "tools.pcap_triage",
    "testssl": "tools.testssl",
    "testssl_status": "tools.testssl_status",
    "ffuf": "tools.ffuf",
    "ffuf_status": "tools.ffuf_status",
    "vpn_ctl": "tools.vpn_ctl",
    "speedtest": "tools.speedtest",
    "asset_manage": "tools.asset_manage",
    "asset_snapshot": "tools.asset_snapshot",
    "asset_diff": "tools.asset_diff",
    "graph_upsert": "tools.graph_upsert",
    "graph_query": "tools.graph_query",
    "graph_diff": "tools.graph_diff",
    "get_runbook": "tools.runbook",
    # Declarative YAML workflow pipelines (configs/workflows/*.yaml):
    # list / async launch / per-step progress. Все вызовы инструментов внутри —
    # только через execute_nested; см. tools/workflow_engine.py.
    "workflow_list": "tools.workflow_list",
    "workflow_run": "tools.workflow_run",
    "workflow_status": "tools.workflow_status",
    "nmap_status": "tools.nmap_status",
}


def get_tool(
    name: str,
) -> ToolDefinition:
    """
    Resolve a registered scanner tool.
    """

    if not isinstance(
        name,
        str,
    ):
        raise ValueError("Tool name must be a string")

    if name not in TOOL_MODULES:
        raise ValueError(f"Unknown tool: {name}")

    module = import_module(TOOL_MODULES[name])

    validate = getattr(
        module,
        "validate",
        None,
    )

    execute = getattr(
        module,
        "execute",
        None,
    )

    if not callable(validate):
        raise ValueError(f"Tool '{name}' has no validate()")

    if not callable(execute):
        raise ValueError(f"Tool '{name}' has no execute()")

    return ToolDefinition(
        name=name,
        validate=cast("Validator", validate),
        execute=cast("Handler", execute),
    )
