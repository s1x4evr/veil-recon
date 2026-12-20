---
name: security-audit
description: "Use for staged security audits of self-hosted deployments."
category: infrastructure
---

# Security audit (staged adversarial)

**Orchestration map:** `../ORCHESTRATION-MAP.md` — маршрутизация запросов, межкилловые переходы и единые шкалы уровней/статусов (§5.3 — маппинг вердиктов `security-audit`: `confirmed`/`blocked`/`potential`/`not-testable`).

## When to Use
- Staged review of your own deployment (VPS, Docker containers, root/SSH access, tool and MCP boundaries, external relays/registrars): what must hold, which invariants can be broken, and by which level of intrusion.
- "What can an attacker reach, from where, with what privileges?" Four levels, orthogonal:
  - **info-disclosure** — data that can be read (including secrets) without interacting with a machine
  - **reachability** — a component is reachable / a channel in the direction of your infrastructure exists
  - **credential-access** — ID, password, token, key is obtainable
  - **host-compromise** — code execution / persistent access on an internal host
- Deliverable: invariants/regression-baseline table with one verdict per level; no logs/transcripts.

## Staged fault-injection audits of own infrastructure

Trigger: "проверь отказоустойчивость/авторотацию/крах канала" — sequential disabling of own
components (VPN profiles, egress, MCP server, container) while observing failover, rotation,
death-spiral and recovery.

Standing rules:
- **Baseline is two-channel.** Before touching anything: `gateway_status` + `gateway_profiles`
  (sequential) for the tunnel state, `network action=ip` for the egress echo, and the browser
  channel `browser_fetch https://1.1.1.1/cdn-cgi/trace`. The channels must agree at baseline;
  divergence is a routing/DNS mismatch, not tunnel-down.
- **Monitor before the kill.** Start the monitor-loop (e.g. `failover_monitor.sh <outdir>
  <poll_s>`, CSV + events) and only then disable one profile. A dead tunnel makes the monitor
  probe slow (network probe times out on the dead tunnel) — that is normal, not a gateway
  failure; do not interpret probe idle as failure.
- **Record the drop-signal, not guesses.** First drop-signal: egress `ERR` (`network action=ip`)
  OR `consec_failures` rising. Switch latency = time from drop-signal to a new `active_profile`
  showing `uptime_sec ≈ 0` (fresh tunnel) and `consecutive_failures = 0`. Failure window =
  time from drop-signal to switch confirmation.
- **Last profile down → death-spiral.** The gateway keeps rotating and may hold a dead channel.
  Record facts at the OBSERVATION level (drop probing, egress ERR, log lines). Host-level
  mechanics (iptables/killswitch) are not visible from this sandbox — if they must become
  findings, verify with host tooling first.
- **Recovery = switch + echo.** `active_profile` returns to a healthy profile AND
  `network action=ip` returns an IP AND `uptime_sec > 30`.

Verdict rules (levels orthogonal):
- **reachability** (a profile down, a channel dead): `confirmed` needs the gate-status change
  plus an independent channel (browser) agreeing; `potential` = one channel only.
- **host mechanics** (iptables/killswitch): only with host tooling — otherwise `NOT TESTABLE`.
- **death-spiral / wrap-around**: an observed gateway behavior, not a fault of a target.
- **Accuracy:** indirect evidence stays indirect. An egress-plane drop proves reachability loss;
it is not evidence about firewall rules you cannot see.

Cross-link: the concrete gateway procedure (baseline → monitor → drop → record → verdict) is
`../network-surface-recon/references/egress-and-vpn-ops.md`; this section carries the verdict
methodology of staged adversarial tests.
- **Answer form (always-on).** Verdict first, then the mechanism chain — why a probe returned what it did and what it proves about each level (info-disclosure | reachability | credential-access | host-compromise) — then exactly one next command, then remediation options with complexity, reliability, security, maintainability. No preamble, no marketing, no re-emission of transcripts. Hard tone: no emojis, no self-praise, no filler; the fact (raw quote) and its interpretation on separate lines; `NOT TESTABLE` where the channel failed — never soften it.
- **Audit unit is the image, not the container.** Vulnerabilities are properties of the image digest (layer graph + lockfile), not of the running process. A `docker compose up -d --force-recreate` (with or without `--pull always`) changes the counts only if the registry published a newer image digest. Before claiming anything about a fix or a regression, compare the image digest (`docker inspect <image> --format '{{.Id}}'`); identical digests guarantee identical audit results. A remediation that stays on the same digest is the same image.
- **Production risk = runtime dependencies, not the whole lockfile.** Run the dependency audit with the runtime-only flag (`npm audit --omit=dev`, or the language equivalent) for the risk that ships in the image. Counts printed over the full lockfile include dev trees and are total scope, not production risk; if the tool prints both, report only the runtime scope and cite the invocation that produced it.
- **fix: None = upstream, not you.** When the audit reports no fixed version in the audited scope, the fix is waiting on an upstream commit to the lockfile (or a vulnerable tool update). You cannot patch the dependency out of an image; report the finding as confirmed and wait for an upstream rebuild, not for a local workaround.
- **Verdicts are per level.** `confirmed` needs raw evidence; `blocked` means a control stopped it; `potential` needs a second independent source before escalation; `not-testable` = closed environment or the same tool error ≥3 times on one target — in that case do not retry, do not smooth over.

## Staging (order fixed)
- **Evidence first.** A CONFIRMED line must quote raw evidence (exact record string, banner, header, tool + full output). No verdict without raw evidence.
- **Levels are orthogonal.** A finding at one level is not evidence of another. Separate them, and cite the mechanism for each.
- **Verdict per level:** confirmed / blocked / potential / not-testable. **not-testable** = closed environment or the same tool error ≥3 times on one target — do not retry, do not smooth over.
- **Passive-first.** No active probing of third parties without explicit mandate; no fuzzing, no auth attempts, no bypass, no destructive tests.
- **Secrets must not be echoed.** Mask IDs/passwords/tokens in every deliverable taken from configs, registries, or artifacts. Never type secrets into a page or ask for them in chat; use the vault tools if needed.
- **Your own infrastructure never appears as evidence.** Own VPS/hostnames/tooling are not findings; if their exposure is in question, that is a separate line with direct evidence.
- **Output discipline:** verdict first, then the evidence chain (which probe returned what and what it proves), then exactly one next command. No preamble, no re-emission of the transcript.

## Staging (order fixed)
1. **Scope.** Define the boundary, the attacker's likely entry path, and which level is being assessed.
2. **Evidence.** Read configs, logs, whois/rdap, passive DNS, threat-intel feeds; anonymize secrets and internal hostnames.
3. **Tool intake.** For any new tool: smoke-test on a harmless target first — typed args accepted, one round trip succeeds, wrong-arg form degrades to a clean error. Log the verified contract before broad use.
4. **Cross-check.** One "suspicious" result is re-verified with an independent evidence source before escalation.
5. **Report.** Invariants table + evidence chain + remediation options (complexity, reliability, security, maintainability). Worst case first.

## Pitfalls
- **Reputation is not identity.** A third-party relay can carry a poor reputation yet be the vendor's own documented infrastructure. Verify the operator's claim against authoritative docs before escalating to compromise or MITM. Example: a vendor's documented ID-relay (e.g. LiteManager's "New NOIP" router), flagged by several AV engines on reputation feeds, can still be listed on the vendor's support page as the main ID router for the product — not automatically a compromise.
- **Aggregator façades are triage only.** First-epoch aggregates (`enrich_ip` CLEAN/0) are triage only; a clean aggregator out is never a verdict. Re-verify suspicious targets with direct `virustotal` + `rapiddns` (co-hosted check) before writing any verdict.
- **Relay/registration points are a separate class.** Report them at the REACHABILITY level with reputation; do not escalate to credential-access or host-compromise without direct observation.
- **Don't merge suspicion into compromise.** Keep the four levels orthogonal; record both if both are real.
- **A leaked secret in a config does not equal host-compromise.** Credential-access is a finding at its own level; host-compromise needs evidence of code execution or persistence.
- **Recreate is not remediation.** `docker compose up -d --force-recreate` (with or without `--pull always`) leaves the vulnerability counts unchanged unless the registry digest changed. If you recreate and the counts are the same, the finding is CONFIRMED (the image is unchanged), not a failed fix — check the image digest, not the logs. You cannot remove a vulnerability from an image whose dependency graph and base layer are untouched.

## References
- `references/invariants-baseline-template.md` — baseline table template (levels, verdicts, evidence chain).
- `references/security-audit-methodology.md` — staged audit methodology and report shape.
- `references/agent-trust-and-invariants.md` — reasoning-integrity invariants (R-series) + prompt-injection regression baseline.
- `references/tool-container-containment.md` — container/credential containment invariants (C-series).
- `references/mcp-tool-boundary-audit.md` — MCP tool-boundary audit method.
- `references/scanner-ssrf-invariants.md` — SSRF / network invariants (I-series).
