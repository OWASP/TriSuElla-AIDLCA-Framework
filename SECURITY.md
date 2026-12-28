# Security Policy

## Reporting a vulnerability

Please do not report security vulnerabilities in public GitHub issues, discussions or pull requests.

Report privately in either of these ways:

- **GitHub (preferred):** open the repository's **Security** tab and choose **Report a vulnerability**. This creates a private advisory that only the maintainers can see.
- **Email:** write to the project lead, Bhaskar Puppala, at bhaskarpatelp2@gmail.com with the subject line "TriSuElla security report".

Please include:

- the affected file, component and version (CLI command, scanner rule, CI template, rule text or template)
- steps to reproduce, using dummy values only (never a real secret)
- the impact you expect, for example a secret that passes the gate or a gate that can be switched off
- a suggested fix, if you have one

Do not include real credentials, personal data or customer data in your report.

Please check that the issue still exists in the latest release or on the main branch before you report it.

## What to expect

- We will acknowledge a report as soon as we are able to. We cannot promise a fixed response time.
- We will agree a fix and disclosure date with you. Our default is to publish an advisory once a fixed release is available.
- We credit reporters in the advisory unless you ask us not to.

Please give the project a reasonable time to investigate and release a fix before you share details publicly.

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
