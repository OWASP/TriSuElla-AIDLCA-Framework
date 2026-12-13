# ADR-0017: Standard output formats instead of SIEM/SOAR connectors

- **Decision status:** Approved (2026-12-13, maintainer)
- **Implementation status:** Tested on local branch `arch/p0-fixes` (patch 0014), not merged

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

## Implementation notes (2026-12-13)
- Pinned to OCSF **1.10.0**, the latest released schema version on that date (the main branch is 1.11.0-dev).
- Output is JSON Lines, one Detection Finding (class 2004, `type_uid` 200401) per finding, from `audit`, `shadow` and `oss`.
- Rule ID goes in `finding_info.analytic.uid`; file and line in `vulnerabilities[].affected_code`; run ID in `metadata.correlation_uid`.
- Policy version and evidence reference have no standard OCSF home for a code gate, so they sit in `unmapped.trisuella` and in `metadata.labels`. Policy version = sha256 over the scanned repo's config and waiver file.
- Waived findings: `status_id` 3 (Suppressed), justification in `comment`.
- Acceptance gap: CI runs unit tests that check the required attributes and enums of OCSF 1.10.0, not a full schema validation. A full check needs the OCSF validator or a JSON Schema export; tracked as backlog B-29.
- Policy-decision, approval and evidence-bundle events (ADR-0013, 0014, 0015) are not built; they follow when those components exist.
