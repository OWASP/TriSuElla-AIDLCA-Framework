# ADR-0001: One repository with `framework/` and `solution/`

- **Decision status:** Approved (maintainer, Nov 2026)
- **Implementation status:** Implemented (commits `bfb7812`, `c1b4140`, `2463836`)

## Context
Governance readers (GRC, auditors) and engineering readers (DevSecOps, AI engineers) need different entry points. Mixing rule documents with executable tooling blurred what is specification and what is software.

## Decision
One repository, two top-level folders: `framework/` (rules, architecture, guides; no executable code) and `solution/` (CLI, templates, agents, UI, AI-BoM). Root README offers two reader paths. The rule ID is the bridge between them.

## Alternatives
1. Two repositories: cleaner ownership, but rule-ID drift between repos and double release overhead.
2. Single flat repo (previous layout): rejected, see context.

## Consequences
- Security: a test asserts `framework/` holds no executable code (`test_framework_contains_no_executable_code`).
- Compatibility: `MIGRATION.md` documents moved paths.
- Risk: none open.
