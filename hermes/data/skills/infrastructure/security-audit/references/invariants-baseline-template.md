# Invariants baseline template — staged security audit

## Structure
1. **Scope.** Boundary, attacker entry path, which level is being assessed.
2. **Invariants table.** Columns: invariant / observed fact / level
   (info-disclosure | reachability | credential-access | host-compromise) /
   verdict (confirmed, blocked, potential, not-testable) / raw evidence / remediation.
3. **Evidence chain.** Which probe returned which and what it proves.
4. **Remediation.** Options with complexity, reliability, security, maintainability.
5. **Scope notes.** Internal-only nodes excluded (or marked); external relays/registrars
   at reachability level with reputation only.

## Rules
- Every verdict needs raw evidence; a claim without quote is not CONFIRMED.
- Do not include logs/transcripts; cite only evidence.
- Do not echo secrets: mask IDs, tokens, and passwords in the baseline.
