# ADR-0002: Apache-2.0 for framework and solution; LICENSE file unchanged

- **Decision status:** Approved (maintainer, Nov 2026)
- **Implementation status:** Implemented (`LICENSE`, test `test_license_file_is_present_and_apache_based`)

## Context
One licence across both folders keeps adoption simple and matches OWASP's open-source expectations.

## Decision
Apache-2.0 for the whole repository. The existing `LICENSE` file, including its trademark and commercial appendix, stays as it is.

## Open points (not legal advice)
- Confirm the appendix wording against OWASP Foundation project and trademark policy (see open decision D7).
- `CONTRIBUTING.md` says accepted changes may go into commercial editions: consider DCO sign-off so contributors see this at contribution time.
