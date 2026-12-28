# ADR-0004: Adopt techniques from third-party scanners, do not redistribute them

- **Decision status:** Approved (maintainer, Nov 2026)
- **Implementation status:** In development (zero-dependency scanner covers 28 rules)

## Decision
Learn detection techniques from tools such as Semgrep, Trivy, TruffleHog and SkillSpector and reimplement what fits in the zero-dependency `trisu` CLI. Do not vendor, bundle or redistribute their code, rules or data. Where a user already runs one of these tools, ingest its SARIF output instead of duplicating it.

## Consequences
- Licensing: no third-party rule packs copied (commit `a38ce6d` removed copied data already).
- Engineering: regex/AST reimplementation has lower recall than mature tools; a SARIF-ingest path (backlog) closes the gap without redistribution.
