# ADR-0023: Package layout for the CLI and a release pipeline with build provenance

- **Decision status:** Proposed (2026-12-16)
- **Implementation status:** Implemented on a local branch (patch 0031), tested locally; the release workflow has not run on GitHub
- **Backlog:** scanner file split; signed release pipeline (improvement list of 13 Dec, item 4)
- **Related:** [ADR-0020](ADR-0020-template-and-rule-integrity.md) (signed tags and checksums; its signing choice stays open), [ADR-0010](ADR-0010-fail-closed-scanner.md) (scanner skips itself by real path)
- **Threat references:** threat model TM-08 (tampered scanner or rules), supply-chain risks from unpinned build tools and stored publishing tokens

## Context
The whole CLI was one file, `solution/cli/trisu_validator.py`, of about 2,600 lines. Every new check made it longer, review harder and merge conflicts likelier. The version was written in three places (`pyproject.toml`, `setup.py`, the module). The project had no release workflow: no built package, no checksums and no provenance for anything a user downloads.

## Problem
1. How to split the code without breaking the ways people run it today: `python solution/cli/trisu_validator.py ...` in CI and pre-commit, `import trisu_validator` in the tests, and the `trisu_validator:main` console scripts.
2. How to publish releases that a user can verify, without storing a long-lived publishing token.

## Alternatives
**Layout**
1. Keep one file. No migration, but the cost grows with every check.
2. A package with a new entry point, and drop `trisu_validator.py`. Cleanest, but breaks every workflow and pre-commit config that calls the file.
3. **A package plus a thin compatibility file.** Chosen.

**Release**
1. Manual uploads with a PyPI API token. Simple, but a stored token is a standing credential and nothing ties the upload to the source.
2. **Tag-triggered workflow with PyPI trusted publishing (OIDC), SHA256SUMS and a build provenance attestation.** Chosen.

## Decision
**Layout.** The code moves into `solution/cli/trisuella_cli/`, 13 modules imported in a fixed order so that a module imports only from earlier ones:

| Module | Contents |
|---|---|
| `core` | layout constants, file selection, secret patterns, waivers, gate-policy helpers |
| `config` | config file, gate policy findings, declared AI assets |
| `ztc` | Zero Trust Code AST checks, scan limits |
| `agentic` | LLM and agent checks (ADR-0022) |
| `shadow` | Shadow AI patterns |
| `filescan` | per-file scan entry points |
| `oss` | dependency manifests |
| `modelpin` | AI-BoM model pinning (ADR-0019) |
| `mcp` | MCP config checks (ADR-0021) |
| `report` | SARIF and OCSF export |
| `commands` | check, oss, audit, shadow, init, bom |
| `rulemap` | rulebook parsing, enforcement map, rules and matrix |
| `cli` | argument parsing and `main` |

`trisu_validator.py` stays as the entry point. It puts its own folder on the import path and re-exports every name from the package, so existing commands, imports and console scripts work unchanged. The scanner still skips its own code by real path (ADR-0010), now for the shim and every package module (`SELF_PATHS`); a file named like a package module elsewhere is still scanned. `scanner_emitted_rule_ids()` reads every package module, so `trisu map` and the coverage test still see all checks.

The version is set once, in `trisuella_cli/_version.py`. `pyproject.toml` reads it as a dynamic version, `setup.py` is reduced to a call to `setup()`, and the license is an SPDX string (setuptools 77 or later).

**Release.** `.github/workflows/release.yml` runs when a `v*.*.*` tag is pushed:
1. **build** (read-only contents): checks that the tag is annotated, matches `_version.py` and points at a commit on the default branch; runs the test suite and the repository's own gates; builds the sdist and wheel with hash-pinned tools (`requirements-release.txt`, installed with `--require-hashes`); writes `SHA256SUMS`; signs a build provenance attestation (Sigstore, `actions/attest-build-provenance`).
2. **publish-pypi**: runs in the `pypi` environment, so a required reviewer approves each upload; checks `SHA256SUMS`; uploads with PyPI trusted publishing and PEP 740 attestations. No token is stored.
3. **github-release**: creates the release with the files and `SHA256SUMS`.

Top-level permissions are empty and each job gets only what it needs. Every action is pinned to a full commit SHA, and `.github/dependabot.yml` proposes weekly updates for the actions and the release build tools.

Tag signing (SSH or gitsign) and whether template drift blocks are still open in ADR-0020. The workflow has a marked place for the signature check once that choice is made.

## Security
- Users can verify a download with `sha256sum -c SHA256SUMS`, `gh attestation verify <file> --repo OWASP/TriSuElla-AIDLCA-Framework`, or PyPI's attestations.
- No standing publishing credential. The OIDC token exists only for the publish job, and only after a person approves it in the `pypi` environment.
- A release cannot be cut from an unmerged branch or with a version that differs from the code.
- Not covered yet: signed tags (ADR-0020); reproducible builds (two builds of the same tag are not checked for identical bytes).
- The split changes no detection logic. On six public AI repositories, `audit`, `shadow` and `oss` gave the same 4,028 findings before and after, in 18 of 18 SARIF files.

## Performance
Import of 13 small modules instead of one file. Not measured; no change in run time was visible on the six repositories.

## Complexity
- More files to navigate, but each is under about 520 lines and has one subject.
- A test fails if a module imports from a later module, if the shim stops re-exporting a name, or if the version is set in a second place.
- Tests check that every workflow action is pinned to a SHA, that the release workflow grants permissions per job and uses no stored secret, and that the release build tools are hash-pinned.

## Dependencies and risks
- One-time setup by a maintainer: a PyPI trusted publisher for `trisuella-cli` (this repository, `release.yml`, environment `pypi`), the `pypi` environment with a required reviewer, and tag protection for `v*`. Until then the publish job fails safely.
- The project name `trisuella-cli` must be free or owned on PyPI before the first release.
- Anyone who copied only `trisu_validator.py` somewhere must now copy the `solution/cli` folder (MIGRATION.md).
- Dependabot pull requests that change `requirements-release.txt` must keep the hashes; the test fails otherwise.

## Migration
No change to commands, CI or pre-commit configs that call `solution/cli/trisu_validator.py` or run `pip install -e solution/cli`. To release: update `_version.py` in a pull request, merge, then push an annotated tag `vX.Y.Z` on the merged commit.

## Status
Proposed. Implemented and tested locally (patch 0031); needs the maintainer setup above before the first run.
