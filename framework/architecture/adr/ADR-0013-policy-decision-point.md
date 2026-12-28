# ADR-0013: Executable policy decision point for v4.0

- **Decision status:** Proposed (2026-12-13)

## Problem
Rules are prose plus a static repository scanner. There is no central evaluation, runtime enforcement, conflict resolution, context-aware authorization, policy versioning or rollback, so most rules can only be enforced by process.

## Decision
1. Introduce a policy decision point (PDP): rules compiled from the rule registry (ADR-0009) into versioned, signed policy bundles.
2. Enforcement points call the PDP: CI gate, MCP/tool gateway, agent runtime, model loader (ADR-0007).
3. Every decision is logged with input hash, policy version and outcome; bundles are rolled back by version.
4. Conflict resolution: deny overrides allow; explicit waivers (ADR-0010) carry expiry and approver.
5. Engine: open decision D4 (OPA/Rego or Cedar). Pick by policy-as-data fit, formal analysis and footprint, after a one-week spike on 5 rules.
6. Scope split: open core ships the PDP reference, bundle format and policies; distributed fleet management and multi-tenant operation are commercial-tier candidates (open decision D9).

## Alternatives
- Keep extending the static scanner: rejected, cannot enforce runtime and agent rules.
- Build a bespoke engine: rejected, adopt an established engine per ADR-0004.

## Risks
- Scope: a production PDP will not be finished by 31 Dec 2026; target is a tested reference with 5–10 runtime rules.
