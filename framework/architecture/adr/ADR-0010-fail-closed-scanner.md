# ADR-0010: Scanner fails closed on unreadable input; time-boxed waivers

- **Decision status:** Proposed (2026-12-13)

## Problem
The gate preaches fail-closed (TRISU-ZTC-04) but `trisu_validator.py` swallows parse and read errors in 8 `except Exception: pass` blocks, so a file that fails to parse yields no findings and passes. File coverage is limited to 9 extensions (misses `.ipynb`, `.toml`, `.sh`, `Dockerfile`, `.tf`, `.env.*`). There is no waiver mechanism, so teams either fix everything or disable the gate.

## Decision
- Unreadable or unparsable in-scope files raise a `TRISU-GATE` finding (HIGH) in strict mode, which is the CI default.
- Extend scanned file types.
- Add `trisuella.waivers.yaml`: rule ID, path, reason, approver, expiry date. Expired waivers fail the gate.

## Acceptance criteria
- Tests: syntax-error Python file produces a finding; expired waiver fails; valid waiver suppresses and is reported in SARIF as suppressed.

## Amendment 1 (2026-12-13): as built on branch `arch/p0-fixes`, not yet merged
- **Implementation status:** Tested locally (patches 0004 and 0011). Decision still Proposed until the maintainer approves.
- **Finding ID:** integrity findings use `TRISU-ZTC-04` (fail-closed execution) instead of a new `TRISU-GATE` ID, so no new rule enters the rulebook.
- **Format: JSON, not YAML.** The file is `trisuella.waivers.json`. The CLI has no dependencies and supports Python 3.9+, which has no YAML or TOML parser in the standard library. Alternatives rejected: a hand-written YAML subset parser (parser bugs become gate bypasses); a PyYAML dependency (breaks the zero-dependency promise).
- **Fields:** `rule`, `path` (glob, relative to the scanned repo root), `reason`, `approved_by`, `expires` (YYYY-MM-DD) required; `line`, `ticket` optional.
- **Behavior:**
  - Waived findings do not block, are printed, and appear in SARIF with `suppressions` (kind `external`, justification).
  - Expired waivers re-enforce the finding and add a HIGH finding.
  - Any malformed entry rejects the whole file (fail-closed).
  - Unused waivers print a warning.
- **Limits:** expiry at most 30 days ahead (maintainer decision, 13 Dec 2026), so every accepted risk is re-approved at least monthly. `TRISU-ZTC-03` (exposed secrets) cannot be waived: a leaked credential is rotated, not accepted. Scan-integrity findings (scan incomplete, outside-root symlink, waiver errors) cannot be waived.
- **Residual risk:** a pull request can add its own waiver. Mitigations: CODEOWNERS on the waiver file (patch 0009) and, later, reading the waiver file from the base branch in CI (B-22).
- **Ceiling decided:** 30 days, chosen by the maintainer on 13 Dec 2026 over 90 and 365. Trade-off: more renewal work, shorter exposure for each accepted risk.
