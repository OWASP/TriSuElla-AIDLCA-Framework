# ADR-0014: Agentic security runtime as a tested reference, mapped to ASI01–ASI10

- **Decision status:** Proposed (2026-12-13)

## Problem
`solution/agents/README.md` describes an 8-agent pipeline, signed inter-agent envelopes, SPIFFE identities, RFC 8693 token delegation, dual-key HITL and MCP sandboxing as production-ready. None of it exists as code or tests.

## Decision
1. Relabel the agents material as Designed (ADR-0006).
2. Build in thin, tested slices, each mapped to OWASP Top 10 for Agentic Applications 2026:
   - Envelope schema + verifier for signed inter-agent messages (ASI07).
   - Tool/MCP gateway: allowlisted tools, argument schemas, egress policy via the PDP (ASI02, ASI05).
   - Workload identity and scoped delegated tokens (ASI03).
   - Dual-key HITL as a verifiable approval record checked by the PDP, with bypass tests (ASI09, ASI10).
   - Memory/context write controls and provenance (ASI06).
3. Each slice ships with adversarial tests before any status above In development.

## Alternatives
- Ship the full 8-agent pipeline first: rejected, no evidence path in the time available.

## Dependencies
ADR-0008 (taxonomy), ADR-0013 (PDP), open decision D2.
