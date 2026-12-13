# ADR-0017: Standard output formats instead of SIEM/SOAR connectors

- **Decision status:** Approved (2026-12-13, maintainer)
- **Implementation status:** Designed

## Problem
The v4.0 gap list named SIEM/SOAR integrations as a P2 gap. TriSuElla is a governance and enforcement framework, not a monitoring product; vendor connectors would add maintenance load without strengthening enforcement.

## Decision
1. TriSuElla builds no vendor-specific SIEM or SOAR connectors.
2. It emits standard, vendor-neutral formats that any SIEM, SOAR or data lake can ingest:
   - SARIF 2.1.0 for scan findings (already produced).
   - JSON events in the Open Cybersecurity Schema Framework (OCSF) form for findings, policy decisions (ADR-0013), approvals (ADR-0014) and evidence bundle events (ADR-0015).
   - CycloneDX 1.6 AI-BoM for inventory (already produced).
3. Every event carries the rule ID, severity, policy version and evidence reference, so downstream tools can correlate without custom parsing.
4. SIEM connectors are removed from the backlog and from the open-core vs commercial decision (D9).

## Alternatives
- Build connectors for major SIEMs: rejected, vendor lock-in and maintenance cost.
- Plain logs only: rejected, forces every user to write parsers.

## Acceptance criteria
- `trisu audit --ocsf <file>` writes valid OCSF Detection Finding events; a schema check runs in CI.
