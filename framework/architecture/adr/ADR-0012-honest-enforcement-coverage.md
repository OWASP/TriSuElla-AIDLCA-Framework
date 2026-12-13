# ADR-0012: Enforcement coverage counts only rules the scanner can detect, with a test

- **Decision status:** Proposed (2026-12-13)

## Problem
`scanner_emitted_rule_ids()` credits every `TRISU-*` string constant in the validator, including the SARIF rule-metadata table. 11 rules (ZTC-02, ZTC-06, OSS-02, OSS-06, SHADOW-05, DLIT-01, DLIT-04..08) are counted as automated without any detection logic. Real detection is 17 of 237 rules (7.2%), not 28 (11.8%); the ZTC, OSS, SHADOW and DLIT families are not at 100%. Only 5 rules have a fixture test that proves detection.

## Decision
1. A rule is **Automated** only when (a) a code path emits a finding with its ID and (b) a fixture test asserts that finding.
2. The SARIF rule table is generated from the master rulebook, not hand-listed in the scanner.
3. The enforcement map shows three columns: Detects, Tested, Status.
4. Coverage claims anywhere in the docs are generated from the map, never typed by hand.

## Acceptance criteria
- `map --check` fails when a rule is marked Automated without a matching test.
- Published numbers become 17 detected / 5 tested until tests are added.
