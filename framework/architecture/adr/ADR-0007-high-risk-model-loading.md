# ADR-0007: Default-deny policy for high-risk model loading

- **Decision status:** Proposed (2026-12-13)

## Problem
Loading a model can execute code: Hugging Face `trust_remote_code=True` runs repository Python; pickle-based weights (`torch.load` without `weights_only=True`, `.pkl`, `.bin`) deserialize arbitrary objects. No TriSuElla rule names these patterns and the scanner does not detect them (grep finds zero references to `trust_remote_code`).

## Decision
1. New rules (ID family per open decision D1) covering: remote code execution at load, unpinned model revisions, unsafe weight formats, missing provenance.
2. Policy as code in `trisuella.config.yaml`: `model_loading.trust_remote_code: deny` by default; an allowlist entry must carry repo ID, pinned commit SHA, approval ticket, approver and expiry.
3. Scanner detections (AST): `trust_remote_code=True`; `from_pretrained(...)` without `revision=`; `torch.load(...)` without `weights_only=True`; `pickle`/`joblib` model loads; weight files other than `.safetensors` in the repo.
4. Runtime guidance: allowed exceptions run sandboxed (no network egress, read-only FS, non-root, no secrets in env) with audit logging.

## Alternatives
- Documentation-only rule: rejected, gives no gate.
- Hard ban with no exception path: rejected, blocks legitimate custom architectures and invites bypass.

## Acceptance criteria
- Fixtures for each pattern detected; allowlisted pinned case passes; unpinned allowlisted case fails.
- Enforcement map regenerated and CI green.
