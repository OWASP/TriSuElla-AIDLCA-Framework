# ADR-0003: Open core with separate commercial editions

- **Decision status:** Approved (maintainer, Nov 2026)
- **Implementation status:** Designed (`COMMERCIAL.md` draft; no commercial modules in this repo)

## Decision
Framework stays fully open and vendor-neutral. Commercial value attaches to the solution tier only (hosted console, telemetry agents, SSO/RBAC, SLA support), delivered outside this repository.

## Consequences
- Architecture: open CLI must define stable extension points (plugin interface, SARIF/AI-BoM outputs) so commercial modules consume them without forking.
- Risk: community features must not be withheld to favour the commercial tier, or OWASP neutrality is questioned.
