# ADR-0019: Every model in the AI-BoM is pinned to a fixed version or a verified digest

- **Decision status:** Proposed (2026-12-13)
- **Implementation status:** Tested on local branch `arch/v3.6-robustness` (patch 0024), not merged
- **Threat model:** C4 tampering ("a hand-edited BoM can hide a model"); ASI04 Agentic Supply Chain; backlog B-27

## Context
`trisu shadow` checks that each `machine-learning-model` component in `ai-bom.json` has an approved supplier, an approval status and an approval reference. It does not check *which* model was approved. A component named "approved-llm" with version `latest`, or a self-hosted model whose weights were swapped, passes.

## Problem
How does the AI-BoM name a model precisely enough that the approval means something, without asking for impossible evidence (nobody can hash a hosted API model)?

## Alternatives
1. **Require a digest for every model.** Impossible for hosted APIs. Rejected.
2. **Infer hosted vs self-hosted from the supplier name.** Fragile: the same supplier can be called through an API or run locally. Rejected.
3. **Declare the deployment, then require the matching kind of pin.** Chosen.

## Decision
1. A model component declares `trisuella:deployment` = `hosted-api` or `self-hosted`.
2. `hosted-api`: `version` must be a fixed model ID. Empty, `latest`, `default`, `stable`, `current`, `main`, `master`, `head`, or any value containing `latest`, fails as TRISU-SHADOW-04 (HIGH).
3. `self-hosted`, or no deployment declared (fail-closed): the component needs a CycloneDX `hashes` entry with SHA-256, SHA-384, SHA-512 or SHA3 and a digest of the right length. MD5 and SHA-1 do not count.
4. If `trisuella:artifact_path` names a file inside the repository, `shadow` hashes it and fails as CRITICAL on a mismatch. A path outside the repository fails.
5. Agent tools and MCP servers are not covered yet; they follow with MCP configuration scanning (B-12).

## Security
- Closes: an approval that silently covers a different model, floating hosted versions, and swapped weights that live in the repository.
- Residual: weights stored outside the repository (object store, model registry) are not re-hashed by the scanner; the digest still records what was approved, and the runtime (ADR-0014) should verify it at load time.

## Performance
Hashing reads the artifact once, streamed in 1 MB chunks; a multi-GB file adds seconds to a minute. Only files named by `artifact_path` are hashed.

## Complexity
Low: one function, five tests.

## Dependencies and risks
- **Breaking change:** existing AI-BoMs without `trisuella:deployment` fail until updated. The repository's own sample and `trisu bom` output now declare `hosted-api`. Release notes for v3.6 must say so.

## Migration
Add `{"name": "trisuella:deployment", "value": "hosted-api"}` to hosted models and pin `version` to the dated model ID. For self-hosted models add `"hashes": [{"alg": "SHA-256", "content": "<digest>"}]` and, if the weights are in the repository, `trisuella:artifact_path`.
