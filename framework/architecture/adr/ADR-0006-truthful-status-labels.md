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

## Implementation notes (patch 0034, 17 Dec 2026)
- `.github/scripts/check_claims.py` runs in the gate workflow and fails the build on overclaim phrases ("Production-Ready", "Institutionalized", "100% enforced", a `trisu` command said to verify "100%") in any in-scope Markdown file, and on any "100%" or "guarantee" in READMEs, the wiki, the state file, `solution/docs` and the changelog.
- Out of scope: ADRs (they quote the phrases), prompt templates (text sent to a model) and third-party reference data. In rule files "100%" is usually a target for the adopter, so it is checked only in claim documents.
- A line with real evidence stays by naming it in a hidden comment: `<!-- evidence: GitHub Actions run 34675720411 -->`.
- The first run found 48 unsupported claims that patch 0005 had missed (status banners in the rules README, wiki, Usage Guide and master rules; "100% enforced" in the rules table; `trisu audit` said to verify 100% of ISO Annex A.8). They were reworded to what the code shows.
- `ClaimsCheckTests` (5 tests) cover the patterns, the evidence comment, code fences and a clean repo.
- `solution/agents/README.md` already reads `Designed (specification only)` since patch 0005.
