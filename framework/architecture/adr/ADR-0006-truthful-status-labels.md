# ADR-0006: Evidence-based status labels for every capability claim

- **Decision status:** Proposed (2026-12-13)

## Problem
Docs label capabilities "100%", "Production-Ready" and "338 checks, 100% gated", while the generated enforcement map shows 28 of 237 rules (11.8%) automated and `solution/agents/` holds a README but no code. OWASP reviewers and enterprise buyers will check, and one overclaim discredits the rest.

## Decision
Every capability carries one implementation status (`Designed`, `In development`, `Implemented`, `Tested`, `Validated`) with linked evidence. Headline metrics come from generated data (`trisu map`), never hand-written.

## Acceptance criteria
- No README or state file uses "100%", "Production-Ready" or "Institutionalized" without linked evidence.
- A unit test fails the build if those phrases reappear in docs.
- `solution/agents/README.md` relabelled `Designed (specification)`.
