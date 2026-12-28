# ADR-0021: Static scanning of MCP client configurations

- **Decision status:** Proposed (2026-12-13)
- **Implementation status:** Implemented on a local branch (patch 0026), tested; not merged
- **Backlog:** B-12 (MCP config scanning); B-27 tool digests stay open
- **Rules:** TRISU-OSS-01, TRISU-MCP-01, TRISU-MCP-02, TRISU-MCP-03, TRISU-ZTC-03
- **Threat references:** OWASP LLM03 (supply chain), LLM06 (excessive agency); Agentic ASI02 (tool misuse), ASI04 (supply chain); MITRE ATLAS AML.T0010

## Context
Agent projects commit MCP client configs (`.mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`). Each entry starts a process or opens a connection that hands an AI agent tools. Before this ADR the scanner emitted none of the six TRISU-MCP rules, and MCP configs were only seen by the generic secret patterns.

## Problem
Which MCP risks can a static gate catch from the config alone, without starting servers?

## Alternatives
1. **Do nothing static; rely on runtime controls (ADR-0014).** Leaves the most common mistakes (unpinned `npx`, tokens in `env`) to code review.
2. **Connect to each server and inspect `tools/list`.** Catches tool-description poisoning, but runs third-party code inside CI. Rejected for the gate; see Follow-up.
3. **Static checks on the config in `trisu shadow`.** Chosen.

## Decision
`trisu shadow` parses MCP configs (known file names, plus any JSON with `mcpServers`; JSONC whole-line comments tolerated) and reports per server:
- **TRISU-OSS-01 (HIGH):** registry launchers (`npx`, `bunx`, `pnpm dlx`, `yarn dlx`, `uvx`, `uv tool run`, `pipx run`) without an exact version; container images without `@sha256:`.
- **TRISU-MCP-02 (HIGH):** arguments that are `/`, `~`, `$HOME`, `/home`, `/Users`, `/root` or a drive root.
- **TRISU-MCP-03 (HIGH):** `--privileged`, host network/PID/IPC, `--cap-add ALL|SYS_ADMIN`, Docker socket or root/home mounts.
- **TRISU-MCP-01 (HIGH):** plain-HTTP remote URLs to non-local hosts, since tool definitions could be altered in transit.
- **TRISU-ZTC-03 (CRITICAL, not waivable, value redacted):** literal values for token/key/secret/password/auth keys in `env` or `headers`, or `--token=`-style arguments, unless they are references (`${...}`, `$VAR`, `%VAR%`) or placeholders.
- An MCP config that cannot be read or parsed is a fail-closed "Scan incomplete" finding.

## Security
Closes the commonest MCP supply-chain and credential mistakes at pull-request time. Does not detect poisoned tool descriptions, over-broad tool sets inside a pinned server, or missing HITL (MCP-04 to MCP-06): those need runtime controls.

## Performance
JSON files are read only when their name matches or their text contains `mcpServers`, and only up to 1 MB.
A larger MCP config is reported as an incomplete scan, which blocks and cannot be waived.

## Complexity
About 200 lines and 9 tests. Rule coverage rises from 18 to 21 of 237.

## Dependencies and risks
- **Adoption cost:** most MCP setup guides use `npx -y <package>` without a version, so first runs will fail. This is intended; the Usage Guide shows the pinned form.
- Docker argument parsing is heuristic; an unusual flag that takes a value may hide the image name. False negatives here are possible; false positives are unlikely.

## Follow-up (not built)
- Declare MCP servers in the AI-BoM (`type: application`, `trisuella:mcp_server`) and reconcile configs against it, as models are today.
- Tool digests: an opt-in `trisu mcp snapshot` run outside CI records a sha256 of each server's `tools/list`; the gate compares the committed snapshot with the pinned version. Needs a sandbox decision before anything executes servers.
