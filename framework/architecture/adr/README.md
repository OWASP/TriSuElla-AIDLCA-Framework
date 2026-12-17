# Architecture Decision Records (ADR)

Significant architecture decisions for TriSuElla-AIDLCA. One file per decision, numbered, never renumbered.
Template: [adr-template.md](../../guides/developer/adr-template.md).

## Status vocabulary

Decision status: `Proposed` → `Approved` (or `Rejected` / `Superseded by ADR-NNNN`).
Implementation status: `Designed` → `In development` → `Implemented` → `Tested` → `Validated`.
A capability is never described above the status its evidence supports.

## Log

| ID | Title | Decision | Implementation |
|---|---|---|---|
| [ADR-0001](ADR-0001-framework-solution-split.md) | One repo, `framework/` and `solution/`, two reader paths | Approved | Implemented |
| [ADR-0002](ADR-0002-apache-2-license.md) | Apache-2.0 for the whole repo; LICENSE file kept as is | Approved | Implemented |
| [ADR-0003](ADR-0003-open-core-commercial.md) | Open core: commercial editions alongside Apache-2.0 | Approved | Designed |
| [ADR-0004](ADR-0004-adopt-techniques-not-tools.md) | Adopt techniques from third-party scanners, do not redistribute them | Approved | In development |
| [ADR-0005](ADR-0005-manual-release-push.md) | Maintainer reviews and pushes to the remote manually | Approved | Implemented |
| [ADR-0006](ADR-0006-truthful-status-labels.md) | Evidence-based status labels for every capability claim | Proposed | Tested (local patch 0034, not merged) |
| [ADR-0007](ADR-0007-high-risk-model-loading.md) | Default-deny policy for high-risk model loading (`trust_remote_code`, pickle weights) | Proposed | - |
| [ADR-0008](ADR-0008-agentic-threat-taxonomy.md) | Anchor agentic threats on OWASP Top 10 for Agentic Applications 2026 + MITRE ATLAS | Proposed | - |
| [ADR-0009](ADR-0009-machine-readable-rulebook.md) | Machine-readable rule registry as the single source of truth | Proposed | - |
| [ADR-0010](ADR-0010-fail-closed-scanner.md) | Scanner fails closed on unreadable input; time-boxed waivers | Proposed | Tested (local patches 0004, 0011, not merged) |
| [ADR-0011](ADR-0011-pillars-engine-lifecycle.md) | Pillars SISU/TILLIT/DUGNAD under AIDLCA; TRI-SU-ELLA as the operational engine; one canonical model file | Proposed | - |
| [ADR-0012](ADR-0012-honest-enforcement-coverage.md) | Coverage counts only rules with detection code and a test | Proposed | - |
| [ADR-0013](ADR-0013-policy-decision-point.md) | Executable policy decision point for v4.0 | Proposed | - |
| [ADR-0014](ADR-0014-agentic-security-runtime.md) | Agentic security runtime as tested slices mapped to ASI01–ASI10 | Proposed | - |
| [ADR-0015](ADR-0015-continuous-assurance-evidence.md) | Continuous assurance through signed evidence bundles | Proposed | - |
| [ADR-0016](ADR-0016-lifecycle-phase-mapping.md) | Six AIDLCA phases mapped onto Inception/Construction/Operations | Approved | Designed |
| [ADR-0017](ADR-0017-standard-telemetry-formats.md) | Standard formats (SARIF, OCSF JSON events, CycloneDX) instead of SIEM/SOAR connectors | Approved | Tested (local patch 0014, not merged) |
| [ADR-0018](ADR-0018-gate-policy-from-base-branch.md) | On pull requests, the gate policy (config and waivers) comes from the base branch | Proposed | Tested (local patch 0019, not merged) |
| [ADR-0019](ADR-0019-model-pinning-in-ai-bom.md) | Every AI-BoM model is pinned to a fixed version (hosted) or a verified digest (self-hosted) | Proposed | Tested (local patch 0024, not merged) |
| [ADR-0020](ADR-0020-template-and-rule-integrity.md) | Signed releases, checksum manifest, template lock file and drift report for assistant instructions | Proposed | Designed |
| [ADR-0021](ADR-0021-mcp-config-scanning.md) | Static scanning of MCP client configs: pinned servers, least privilege, confined containers, no literal secrets | Proposed | Implemented (local) |
| [ADR-0022](ADR-0022-llm-agentic-code-checks.md) | Static AST checks for LLM and agent code: model output into sinks, user text in system prompts, shell-capable tools, unsandboxed execution, token caps, loop bounds | Proposed | Implemented (local) |
| [ADR-0023](ADR-0023-package-layout-and-release-pipeline.md) | CLI split into the trisuella_cli package with a compatibility file; one version source; tag-triggered release with trusted publishing, SHA256SUMS and build provenance | Proposed | Implemented (local) |
