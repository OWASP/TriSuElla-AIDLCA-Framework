# Changelog

All notable changes to the `trisu` CLI and the TriSuElla framework files.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/).

## Unreleased (planned 3.5.0)

This release makes the gate stricter and more honest. Most projects that
passed under 3.4.0 will see new findings on their first run. Read
**Upgrade notes** before you upgrade a pipeline that must stay green.

### Upgrade notes: what may fail on the first run

- **AI-BoM model pinning (ADR-0019).** Each model in the AI-BoM needs a
  `trisuella:deployment` property and a pinned version, ID or verified
  digest. Unpinned models fail `shadow`.
- **MCP client configs are scanned (ADR-0021).** Servers launched with an
  unpinned `npx`, `uvx` or similar package, reached over plain HTTP to a non-local host, or given the whole disk or home folder, fail.
- **`oss` checks every dependency manifest.** Each manifest needs a lockfile
  beside it, and a manifest that cannot be read fails closed. In our test run
  on six public AI repositories, four failed this check.
- **New LLM and agentic checks (ADR-0022).** New HIGH and CRITICAL findings
  for model output that reaches `eval`, a shell or SQL; prompts built from
  user input; agent tools that run shell commands; dangerous built-in tools;
  and agent loops with no step limit. TRISU-SEC-08 (no output token limit) is
  MEDIUM and advisory unless you list MEDIUM (see below).
- **Only CRITICAL and HIGH block by default.** MEDIUM and LOW findings are
  printed as advisory and still exported to SARIF and OCSF. List them in
  `governance.blocking_severities` to make them block. That setting can
  only tighten the gate: removing CRITICAL or HIGH has no effect.
- **Waivers last at most 30 days.** A waiver with a longer or missing expiry
  is rejected. A malformed waiver file rejects every waiver in it.
  TRISU-ZTC-03 (hard-coded secrets) cannot be waived. AI provider keys now
  count as TRISU-ZTC-03 as well as TRISU-SHADOW-01, so a TRISU-SHADOW-01
  waiver no longer clears a real key: rotate it.
- **Model revisions must be full commit hashes (TRISU-SEC-18).** A branch,
  tag, short hash, `None`, or a value passed in from elsewhere now fails.
  Use a 40-character hash, written in the call or in a constant in the
  same file.
- **Passwords and AI provider keys in text files block.** Markdown, CSV,
  XML and similar files now get the same credential checks as code.
- **Pull requests are judged by the base branch's policy (ADR-0018).**
  Changes a PR makes to `trisuella.config.yaml`, waivers or the AI-BoM take
  effect only after merge.
- **Scan limits.** Code files over 5 MB block as an incomplete scan instead
  of being skipped; exclude generated directories with `--exclude-dir`.
  Files that cannot be read or parsed also block (fail closed), and so do
  folders that cannot be listed, a scan target that does not exist, and MCP
  configs over 1 MB. The CI job
  stops after 15 minutes.
- **Templates pin `rev: v3.5.0`** for the pre-commit hook. `trisu init` no
  longer overwrites existing files unless you pass `--force`.
- **Python 3.9 or later** is required.
- **Copy the whole `solution/cli` folder** if you vendor the CLI. The
  scanner is now a package (`trisuella_cli/`) behind the same
  `trisu_validator.py` entry point.

### Security fixes

From the threat model (`framework/architecture/threat-model.md`):

- TM-01: secrets after a `#` comment marker were missed.
- TM-02: files were skipped by base name anywhere in the tree.
- TM-03: Markdown and other text files were not scanned for secrets.
- TM-04: matched secret text was printed to the console and SARIF. Matches
  are now redacted.
- TM-05: file symlinks pointing outside the scan root were followed.
- TM-06: `trisu init` overwrote existing files without asking.
- TM-07: the template pre-commit hook ran a path that exists only in this
  repository.
- TM-09 (mitigated): a pull request could weaken its own gate.
- TM-10: `blocking_severities` was never read.
- TM-12: personal assistant settings were committed to the repository.
- TM-13: the local UI loaded fonts from a third party.
- TM-14: with `--target`, the scanner used its own AI-BoM and config instead
  of the scanned repository's.

From the review of pull request #2:

- Folders that could not be listed were skipped, so an incomplete scan could
  pass.
- `trisu init` could create a file outside the target through a dangling
  symlink at `audit.md` or `TRISUELLA-AIDLCA-state.md`.
- Findings quoted source lines, so a credential on the same line could reach
  the console, SARIF and OCSF. Code findings no longer quote the line;
  credentials in quoted audit entries and dependency URLs are masked.
- A waiver for TRISU-SHADOW-01 could hide a leaked AI provider key.
- An MCP config padded past 1 MB skipped every MCP check.
- TRISU-ZTC-01 trusted any ALL_CAPS name as a fixed collection, and accepted
  a name check that did not run on every path to the query.

### Added

- OCSF 1.10.0 Detection Finding output next to SARIF 2.1.0 (ADR-0017).
- Run metadata shared by SARIF and OCSF (tool version, policy source, limits).
- Time-boxed waivers with an owner, reason and expiry (ADR-0010 amendment 1).
- MCP config scanning (ADR-0021) and AI-BoM model pinning (ADR-0019).
- LLM and agentic code checks (ADR-0022).
- `trisu map --check`: reports which rules the scanner actually enforces.
- Release pipeline (ADR-0023): builds from hash-pinned tools, publishes to
  PyPI through trusted publishing, and attaches `SHA256SUMS` and build
  provenance to each GitHub release.
- `SECURITY.md` disclosure policy and `CODEOWNERS`.
- CI check that blocks unsupported capability claims in the docs (ADR-0006).
- Labelled scanner benchmark: 162 cases across the 27 enforced rules, with
  precision and recall per rule in `solution/docs/validation/benchmark.md`.
  CI fails when a result changes. The cases are written by the project, so
  the scores show regressions and known limits, not real-world accuracy.
- Three detections the benchmark listed as gaps: SQL built on an earlier
  line and then executed (Python), `child_process` imported under another
  name (JavaScript and TypeScript), and passwords written into code, config
  or `.env` files (TRISU-ZTC-01, ZTC-07, ZTC-03).
- AI threat crosswalk (ADR-0008): every OWASP Agentic and LLM Top 10 item,
  18 MITRE ATLAS 2026.11 techniques and the 19 NIST AI RMF categories mapped
  to rules, with what the scanner checks and what is not covered. Coverage is
  computed from the scanner code, and CI fails if the page claims a check
  that does not exist. See `framework/architecture/AI-Threat-Crosswalk.md`.
- Architecture decision records ADR-0001 to ADR-0023, and threat model 1.0
  with a security architecture and a residual-risk register.

### Changed

- TRISU-ZTC-04 now reports only catch-all empty exception handlers.
- TRISU-ZTC-01 now also blocks SQL written across several lines, including
  SQL that fills in a table or column name. A name passes only in the safe
  forms OWASP recommends: quoted by the driver (`sql.Identifier`,
  `quote_ident`, Django `quote_name`, SQLAlchemy `identifier_preparer`),
  picked from a fixed set or mapping in code, a string literal in code, or
  checked first with `if name not in ALLOWED: raise` or
  `if not name.isidentifier(): raise`. A name from a constructor argument
  needs that check in the constructor. Text inside `sql.SQL(...)` or
  `text(...)` is still checked. A mapping or set counts as fixed when the
  file shows it is made of constants and never changed, or when it is an
  ALL_CAPS import. A check counts only on the paths where it ran and passed.
  In one of six public repositories tested this
  added 83 blocking findings (54 of them table names passed in to a
  constructor without a check); the finding message says how to fix each one.
- Precision fixes from validation against public repositories; SARIF paths
  are relative to the scan target.
- Status labels in the docs now say what is built and what is planned, and
  standard citations were corrected.
- GitHub Actions are pinned to full commit SHAs, kept current by Dependabot.

### Removed

- `.claude/settings.local.json` from version control.

### Known limits

- The scanner enforces 27 of 237 framework rules (11.4%). The rest are
  guidance. `trisu map` lists which are which.
- Checks are pattern and AST based. They can be evaded and are not a
  complete security review.
- Signed tags and template integrity checks (ADR-0020) are designed but not
  built.
- Table-name checks read one class at a time. A name checked in a parent
  class's constructor still blocks in a subclass (safe side), and a name
  changed from outside the class (`store.table = x`) is not seen (recorded
  as a benchmark gap).
- An imported ALL_CAPS mapping is trusted without reading the other module.
- The benchmark records 11 known gaps, for example SQL built in another
  function, `child_process` loaded with a dynamic `import()`, passwords in
  Java properties files, and SSN-shaped part numbers. See
  `solution/docs/validation/benchmark.md`.
- The password check is narrow on purpose, because TRISU-ZTC-03 cannot be
  waived: it skips values without a digit or symbol and values that contain
  words such as "password", "secret" or "test".

### How to check a download

Each GitHub release carries `SHA256SUMS` and a build provenance attestation.

```sh
sha256sum -c SHA256SUMS
gh attestation verify trisuella_cli-3.5.0-py3-none-any.whl --repo OWASP/TriSuElla-AIDLCA-Framework
```

### Before tagging 3.5.0

- Set `VERSION` in `solution/cli/trisuella_cli/_version.py` to `3.5.0`.
- Push an annotated tag `v3.5.0` on the default branch.

## 3.4.0

Baseline before this changelog was started.
