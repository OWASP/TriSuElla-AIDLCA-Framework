# ADR-0022: Static checks for LLM and agentic application code

- **Decision status:** Proposed (2026-12-14)
- **Implementation status:** Implemented on a local branch (patch 0030), tested; not merged
- **Backlog:** rule coverage toward the OWASP LLM and agentic Top 10 (improvement list of 13 Dec, item 1)
- **Rules:** TRISU-SEC-02, TRISU-SEC-03, TRISU-SEC-04, TRISU-SEC-06, TRISU-SEC-08, TRISU-MCP-05
- **Threat references:** OWASP Top 10 for LLM Applications 2025: LLM01, LLM05, LLM06, LLM10; OWASP Agentic threats: tool misuse, unexpected code execution, resource overload

## Context
Before this ADR the scanner emitted 21 of 237 rules and only one (TRISU-SEC-18) of the 22 TRISU-SEC agent-security rules. The framework's subject is AI systems, yet its gate saw almost nothing specific to LLM or agent code.

## Problem
Which LLM and agentic risks show up as a code shape that is unsafe on its face, so a static gate can report it with few false alarms?

## Alternatives
1. **Keyword matching** (e.g. any file with `system` and `f"`). Cheap, but the validation run of 13 Dec showed what regex-only checks cost in false alarms.
2. **Full data-flow analysis** (e.g. a CodeQL or Semgrep taint pack). Most precise, but adds a heavy dependency to a zero-dependency CLI.
3. **Small Python AST checks, intra-function, for a few clear shapes.** Chosen.

## Decision
A new `AgenticCodeScanner` runs on every Python file that parses, inside `trisu audit`:

| Rule | What is reported | OWASP |
|---|---|---|
| TRISU-SEC-06 (CRITICAL) | Text from a model call (`chat.completions.create`, `responses.create`, `messages.create`, `generate_content`, `litellm.completion`) reaches `eval`/`exec`/`compile`, `os.system`, `subprocess.*`, SQL `execute`, template rendering or `pickle.loads` in the same function. Output passed through a schema validator (`model_validate_json`, `parse_raw`, `literal_eval` and similar) is treated as validated. | LLM05 |
| TRISU-SEC-02 (HIGH) | A system or developer message, or a `system=`/`instructions=` argument, built with an f-string, `+` or `.format` from a name that reads as user input (`user_input`, `query`, `question`, `request` and similar). Constants in capitals are ignored. | LLM01 |
| TRISU-SEC-03 (HIGH) | A function decorated as an agent tool (`@tool`, `@function_tool`, `@mcp.tool`, `@kernel_function`) that calls `os.system`, `eval`/`exec`, or `subprocess` with `shell=True`. | LLM06 |
| TRISU-SEC-04 (HIGH) | LangChain's `PythonREPLTool`, `PythonAstREPLTool`, `PythonREPL` or `ShellTool`; `allow_dangerous_code=True` or `allow_dangerous_requests=True`; smolagents `executor_type="local"`. | LLM06 |
| TRISU-SEC-08 (MEDIUM) | `chat.completions.create` or `responses.create` without `max_tokens`, `max_completion_tokens` or `max_output_tokens` (and without `**kwargs`). Anthropic's API requires `max_tokens`, so it is not checked. | LLM10 |
| TRISU-MCP-05 (HIGH) | `max_iterations`, `max_turns`, `max_steps`, `recursion_limit` or `max_rounds` set to `None` or to 1,000 or more. | LLM10 |

## Security
- Catches the clearest LLM05 case: a model writing the command, query or code that the application then runs.
- Everything is intra-function. Model output passed between functions, stored and read back, or reaching a sink through a wrapper is not tracked. A clean result is not proof of safety.
- Narrow by design: names were tuned on six public AI repositories. Two false-alarm classes were removed before merge: smolagents' own `LocalPythonExecutor` (a restricted interpreter the library builds everywhere) and openai-agents' `ShellTool` (a hosted container tool with the same name as LangChain's).

## Performance
One extra AST walk per Python file, on the tree that is already parsed. Not measured separately.

## Complexity
About 250 lines in the scanner; 24 test checks, positive and negative for each rule.

## Dependencies and risks
- SDK method names change. The list of model-call names will need upkeep; a missed name means a silent miss, not a false alarm.
- TRISU-SEC-02 relies on variable names. A user value held in `text` or `data` is not seen.

## Migration
Repos that adopt this version may see new SEC-06, SEC-02, SEC-03 and SEC-04 findings. TRISU-SEC-08 is MEDIUM, so it is advisory unless `governance.blocking_severities` lists MEDIUM (patch 0032; before that fix every finding failed the gate). On the six public repos the run added 9 findings in total (4 TRISU-MCP-05, 1 TRISU-SEC-04, 4 TRISU-SEC-08), all of the reported shape. Real cases that should stay record a time-boxed waiver.

## Not covered (stay process-enforced)
TRISU-SEC-05 and TRISU-MCP-06 (human approval for high-impact actions), TRISU-MCP-04 (tool output sanitization), TRISU-SEC-07 (PII detection), TRISU-SEC-10 (memory segregation), TRISU-SEC-12 (agent collusion), TRISU-SEC-19 (grounding). Each needs runtime context or intent that the code alone does not show.
