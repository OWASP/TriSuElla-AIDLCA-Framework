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
