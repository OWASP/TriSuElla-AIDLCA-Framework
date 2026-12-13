# ADR-0008: Anchor agentic threats on OWASP Agentic Top 10 (2026) and MITRE ATLAS

- **Decision status:** Proposed (2026-12-13)

## Problem
Docs cite an "Agentic Top 20" and map agent rules loosely. OWASP published the Top 10 for Agentic Applications (ASI01 to ASI10) on 9 Dec 2025. MITRE ATLAS now ships agentic techniques on a monthly cadence.

## Decision
Primary agentic taxonomy: OWASP ASI01 to ASI10. LLM taxonomy: OWASP LLM Top 10 2025. Adversary techniques: MITRE ATLAS with a pinned release recorded per crosswalk. Each TRISU-SEC/MCP/AIAM rule maps to at least one ASI or LLM ID; uncovered IDs become backlog items.

## Acceptance criteria
- Crosswalk table ASI01 to ASI10 with rule IDs and coverage level (none, partial, full).
- ATLAS release pinned and technique IDs checked against MITRE's published data.
