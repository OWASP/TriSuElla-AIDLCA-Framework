# Security Policy

## Reporting a vulnerability

Please do not open a public issue for a security problem in TriSuElla.

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. This creates a private advisory that only the maintainers can see.

Please include:
- what is affected (CLI command, scanner rule, CI template, rule text or template)
- steps to reproduce, using dummy values only (never a real secret)
- the impact you expect, for example a secret that passes the gate or a gate that can be switched off

## What to expect

- We aim to acknowledge a report within 5 working days.
- We will agree a fix and disclosure date with you. Our default is to publish an advisory once a fixed release is available.
- We credit reporters in the advisory unless you ask us not to.

## Scope

In scope:
- `solution/cli` (the `trisu` CLI and scanner), including detection bypasses and anything that makes the scanner leak data
- CI workflows and the templates that `trisu init` copies into other repositories
- Rule and template text that could steer AI coding assistants in an unsafe direction

Out of scope:
- Findings in applications that use TriSuElla (report those to their owners)
- Detection gaps that are already listed in `framework/architecture/threat-model.md`

## Supported versions

Only the latest release on `main` receives security fixes.
