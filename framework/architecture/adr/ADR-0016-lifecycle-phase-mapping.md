# ADR-0016: Six AIDLCA phases mapped onto the three rule stages

- **Decision status:** Approved (2026-12-13, maintainer)
- **Implementation status:** Designed

## Problem
The framework teaches six AIDLCA lifecycle phases, but rule details are organised in three stages (Inception, Construction, Operations). Readers cannot tell which rules apply in which phase.

## Decision
The six phases are the lifecycle readers learn. Each phase points to one or more of the existing stage folders; no rule file moves and no link breaks.

| AIDLCA phase | Stage folder | Rule details |
|---|---|---|
| Analyze | Inception | workspace-detection, reverse-engineering, requirements-analysis, threat-modeling |
| Ideate | Inception | user-stories, application-design, units-generation, workflow-planning |
| Develop | Construction | functional-design, nfr-requirements, nfr-design, infrastructure-design, code-generation |
| Launch | Construction → Operations | build-and-test, release gates, deployment in operations |
| Curate | Operations | operations (monitoring, model and data curation, drift, incident response) |
| Assurance & Alignment | All three stages | gates, audit evidence, compliance views; cross-cutting |

## Alternatives
- Rebuild the rule tree around six phases: rejected, large restructure and broken links.
- Drop the six phases: rejected, they are the framework's taught lifecycle.

## Follow-up
- Add the mapping to the canonical model file (ADR-0011) and a `phase:` tag per rule in the registry (ADR-0009).
