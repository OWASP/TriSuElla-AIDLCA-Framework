# ADR-0008: Anchor agentic threats on OWASP Agentic Top 10 (2026) and MITRE ATLAS

- **Decision status:** Proposed (2026-12-13)

## Problem
Docs cite an "Agentic Top 20" and map agent rules loosely. OWASP published the Top 10 for Agentic Applications (ASI01 to ASI10) on 9 Dec 2025. MITRE ATLAS now ships agentic techniques on a monthly cadence.

## Decision
Primary agentic taxonomy: OWASP ASI01 to ASI10. LLM taxonomy: OWASP LLM Top 10 2025. Adversary techniques: MITRE ATLAS with a pinned release recorded per crosswalk. Each TRISU-SEC/MCP/AIAM rule maps to at least one ASI or LLM ID; uncovered IDs become backlog items.

## Acceptance criteria
- Crosswalk table ASI01 to ASI10 with rule IDs and coverage level (none, partial, full).
- ATLAS release pinned and technique IDs checked against MITRE's published data.

## Implementation (20 Dec 2026, local patch 0039)
- Data: `framework/reference-data/ai-threat-crosswalk.json` maps ASI01 to ASI10, LLM01 to LLM10, 18 ATLAS 2026.11 techniques and the 19 NIST AI RMF categories to TriSuElla rules, each with what the scanner checks and what is not covered.
- Coverage is computed by `.github/scripts/build_crosswalk.py` from the rules the scanner emits, as none, guidance only or scanner (partial). "Full" is not used: a static scanner cannot fully cover a runtime threat. This replaces the "full" level in the acceptance criteria above.
- CI (`--check`) fails when the page is out of date, a rule is unknown, a check is claimed that the scanner does not have, or an agent, MCP or agent-identity rule is neither mapped nor explained.
- ATLAS IDs and names were checked against `ATLAS-2026.11.yaml` on 20 Dec 2026.
- Result on 20 Dec: ASI 8 of 10 partly checked, 2 guidance only; LLM 9 of 10 partly checked; ATLAS 14 of 18; NIST AI RMF 4 of 19, with 5 categories (GOVERN 3 to 5, MAP 3, MEASURE 4) not covered by any rule.
- Status: In development (local, not merged). Decision status stays Proposed until the maintainer approves.

