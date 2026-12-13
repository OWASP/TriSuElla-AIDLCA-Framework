# ADR-0020: Integrity of rules and assistant templates across releases

- **Decision status:** Proposed (2026-12-13)
- **Implementation status:** Designed, not built
- **Threat model:** TM-08 (instruction templates are a prompt channel into downstream AI assistants); ASI01, ASI04; AML.T0051.001, AML.T0081

## Context
`trisu init` copies `CLAUDE.md`, `.cursorrules`, `.windsurfrules` and similar files into downstream repositories. AI coding assistants read them as instructions. Whoever can change those files upstream, or in a downstream pull request, can steer every assistant that reads them. Today the only controls are CODEOWNERS (patch 0009) and the pinned `rev`/`ref` in the templates (patch 0011).

## Problem
How does a downstream team know that the instructions its assistants follow are the ones a TriSuElla release shipped, and see exactly what changes on upgrade?

## Alternatives
1. **Review only.** Relies on people noticing a one-line instruction change. Rejected as the only control.
2. **Block any edit to instruction files in the gate.** Stops legitimate local customization. Rejected.
3. **Provenance on both ends:** signed release tags with a checksum manifest upstream, and a lock file plus a drift report downstream. Chosen.

## Decision (proposed)
1. **Upstream release:** each release tag is signed (SSH or Sigstore `gitsign`), and the release attaches `SHA256SUMS` for `solution/templates/**` and `framework/rules/**`.
2. **`trisu init`** writes `.trisuella/templates.lock.json`: release version, tag commit SHA, and the sha256 of each file it scaffolded.
3. **`trisu templates --check`** (new) reports, without blocking, each scaffolded file that differs from the lock, and each lock entry whose release file has changed upstream. CI posts the report on pull requests that touch instruction files.
4. **Upgrade** is `trisu init --upgrade --rev <tag>`: it shows a diff of every instruction file and writes nothing until confirmed (keeps patch 0011's no-overwrite rule).
5. Instruction-file edits in a pull request are flagged for review, not blocked, because customization is expected.

## Security
- Detects silent upstream changes on upgrade and unreviewed downstream edits to assistant instructions.
- Does not stop a reviewed malicious change; it makes the change visible and attributable.

## Performance
Negligible: hashing a few dozen small files.

## Complexity
Medium: one new command, a lock format, release tooling.

## Dependencies and risks
- Needs the maintainer's signing key or Sigstore identity, and a release workflow. The maintainer pushes releases manually (ADR-0005), so signing is a maintainer step.
- The v3.5.0 tag must exist before templates pinned to `v3.5.0` work.

## Open questions for the maintainer
- SSH-signed tags or Sigstore `gitsign`?
- Should the drift report ever block (for example, an instruction file that disables a TriSuElla rule)?
