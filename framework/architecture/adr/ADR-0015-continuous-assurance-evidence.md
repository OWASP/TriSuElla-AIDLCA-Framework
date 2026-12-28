# ADR-0015: Continuous assurance through signed evidence

- **Decision status:** Proposed (2026-12-13)

## Problem
The architecture describes Risk → Controls → Technical Reality → Evidence → Validation, but the solution produces only static scan results and SARIF. There is no red-team execution, behaviour assessment, drift detection, evidence integrity or risk recalculation.

## Decision
1. Each release produces an evidence bundle: scan results, test results, AI-BoM, red-team results and policy-decision summaries, signed as attestations (in-toto format, Sigstore signing).
2. Red-team runs call external tools (for example garak, promptfoo, PyRIT) through adapters, without redistributing them (ADR-0004); results map to rule IDs.
3. Drift: compare model and prompt hashes and evaluation scores against the last validated bundle; a regression reopens the affected rules.
4. Compliance views (NIST AI RMF / AI 600-1, ISO/IEC 42001, EU AI Act, SOC 2) are generated from evidence, not asserted.

## Risks
- Requires the rule registry (ADR-0009) and honest coverage (ADR-0012) first.
