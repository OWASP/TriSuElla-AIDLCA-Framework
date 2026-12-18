# Validation run: `trisu` on six public AI repositories (13 Dec 2026)

> **Status:** First external validation. Tested, not yet Validated: the false-positive rates below come from samples, not a full manual review.

## What was scanned
Shallow clones, scanned read-only with `trisu audit`, `trisu shadow` and `trisu oss --target <repo>`. `trisu` parses files and never runs or imports them.

| Repository | Commit | Files |
|---|---|---|
| anthropics/claude-quickstarts | e8af19b80b48 | 877 |
| crewAIInc/crewAI-examples | da94a91e691e | 313 |
| huggingface/smolagents | cc4678498680 | 136 |
| modelcontextprotocol/servers | 172e0d52ae4a | 495 |
| openai/openai-agents-python | f997fdc44f9a | 1,738 |
| simonw/llm | 40248e1580da | 126 |

None of these repositories adopts TriSuElla, so none has an AI-BoM or a `trisuella.config.yaml`. Findings that only say "declare this in your AI-BoM" are expected and are counted separately.

## Results before and after patch 0027 (`trisu audit`, all six repos)

| Rule | Before | After | What changed |
|---|---:|---:|---|
| TRISU-ZTC-05 dynamic execution | 244 | 43 | Methods named `exec` (`session.exec`, `process.exec`, JavaScript `RegExp.exec`) were reported as Python's `exec()` |
| TRISU-SEC-18 model loading | 27 | 18 | `trust_remote_code=True` inside docstrings and error messages was reported as code |
| TRISU-ZTC-04 fail-open handlers | 241 | 237 | 4 matches inside test docstrings removed; the rule itself is unchanged |
| TRISU-ZTC-07 shell execution | 13 | 12 | 4 `os.system` matches inside prompt strings removed; 3 real `shell=True` calls newly found (any call name, e.g. `create_subprocess_shell`) |
| TRISU-SHADOW-01/02/03 | 1,835 | 1,835 | Unchanged: expected without an AI-BoM (see below) |
| Other code rules (ZTC-01, ZTC-03, DLIT-02, DLIT-03) | 23 | 23 | Unchanged |
| **Total** | **2,383** | **2,168** | |

Spot check after the fix: a random sample of 8 findings each for ZTC-05, SEC-18 and ZTC-07 all pointed at real code (`exec`, `pickle.loads`, unsafe YAML loading, `trust_remote_code`, unpinned Hub downloads, `shell=True`). Many sit in tests and examples. Every removed ZTC-07 and ZTC-04 finding was checked by hand and was text inside a string.

## Defects found in `trisu` itself
1. **Fixed (0027):** `exec`/`eval` matched any method of that name. About 80% of ZTC-05 findings were false.
2. **Fixed (0027):** regex fallbacks matched text inside Python strings and docstrings for rules the AST already checks.
3. **Fixed (0027):** with `--target`, SARIF `artifactLocation.uri` held absolute paths of the scanning machine, so GitHub code scanning could not map findings to files, and waivers with `--target` matched only by accident.
4. **Fixed (0028):** `trisu oss` read only a root `requirements.txt` and `package.json`. Repositories using `pyproject.toml`, `uv.lock`, `poetry.lock` or nested manifests passed with "0 blockers" although nothing was checked, against TriSuElla's fail-closed principle (ADR-0010). It now checks every manifest in the tree (see below).
5. **Fixed (0028):** `trisu oss` swallowed a malformed `package.json` in its license check (`except Exception: pass`), the same pattern TRISU-ZTC-04 forbids. Unreadable manifests now block as an incomplete scan.
6. **Open:** the typosquatting check (TRISU-OSS-04) is a fixed list of five names.

## `trisu oss` before and after patch 0028

| Repository | Manifests found | Before | After |
|---|---:|---|---|
| anthropics/claude-quickstarts | 34 | Pass, nothing checked | 36 TRISU-OSS-01: floating pins in example `requirements.txt` files |
| crewAIInc/crewAI-examples | 22 | Pass, nothing checked | Pass: every crew has a `uv.lock` |
| huggingface/smolagents | 3 | Pass, nothing checked | 44 TRISU-OSS-01: no committed lockfile for `pyproject.toml`; floating example pins |
| modelcontextprotocol/servers | 8 | Pass, nothing checked | Pass: root `package-lock.json` and a `uv.lock` per Python server |
| openai/openai-agents-python | 5 | Pass, nothing checked | 27 TRISU-OSS-01: floating pins in example `requirements.txt` files |
| simonw/llm | 3 | Pass, nothing checked | 5 TRISU-OSS-01: no committed lockfile for `pyproject.toml`; docs requirements |

Libraries published to PyPI often do not commit a lockfile on purpose. TRISU-OSS-01 still requires one, as the rule text says; a library that decides otherwise records a time-boxed waiver.

## Noise that needs a product decision
- **One finding per import:** a repository with no AI-BoM gets one SHADOW-01 and one SHADOW-02 finding per file that imports an AI library (openai-agents-python: 635 SHADOW-01 findings from 87 distinct messages). Grouping by library would make a first run readable.
- **`audit` repeats `shadow`:** both report SHADOW-01/02/03 for the same lines, so CI shows each twice.
- **Tests and examples:** 137 of 159 SHADOW-03 and 131 of 244 ZTC-05 findings (before the fix) were in `tests/` or `examples/`. Excluding them by default would hide real code, so the recommendation is a documented `--exclude-dir tests` option with a waiver, not a default.
- **TRISU-ZTC-04 scope (decided, patch 0029):** `except FileNotFoundError: pass` was reported like `except Exception: pass`. The maintainer chose to narrow the rule to catch-all handlers. Across the six repos ZTC-04 went from 237 to 135 findings: 106 narrow handlers dropped, and 4 newly found where a catch-all handler holds only `...` or `continue`. A spot check of the remaining findings showed `except Exception: pass` and `except BaseException: pass` in library code.

## Reproduce
```sh
git clone --depth 1 https://github.com/<repo>.git r && git -C r checkout <commit>   # full clone if the commit is not the tip
python3 solution/cli/trisu_validator.py audit --target r --sarif r.audit.sarif
```

## Follow-up, 17 Dec 2026: three benchmark gaps closed (patch 0036)

Patch 0036 adds three detections that the benchmark listed as known gaps: SQL built on an earlier line, `child_process` imported under another name, and passwords written into code. The same six repositories were cloned again at their tips (commits below) and scanned before and after the patch with `trisu audit`.

| Repository | Commit |
|---|---|
| anthropics/claude-quickstarts | 9089c6a3c9ce |
| crewAIInc/crewAI-examples | da94a91e691e |
| huggingface/smolagents | cc3bff97d245 |
| modelcontextprotocol/servers | 172e0d52ae4a |
| openai/openai-agents-python | bbd141304805 |
| simonw/llm | 57caccaf48cd |

| Rule | Before | After | What changed |
|---|---:|---:|---|
| TRISU-ZTC-07 shell execution | 18 | 18 | No renamed `child_process` import in these repositories |
| TRISU-ZTC-03 credentials | 1 | 1 | The password check found nothing after test values such as `"driver-secret"` were excluded |
| TRISU-ZTC-01 SQL, blocking | 6 | 92 | All in openai-agents-python: 55 fill in a name from `self` or a constant, 37 from a parameter or local (31 of those 37 in `tests/`) |
| TRISU-ZTC-01 `verify=False` | 6 | 6 | Unchanged |

**What the SQL findings are.** Every new SQL finding fills a table, index or column name into SQL text, with the values themselves passed as `?` parameters. The old check already blocked this pattern when the SQL sat on one line; it missed the same code written as a multi-line f-string.

**Severity (maintainer decision, 17 Dec 2026).** A first draft of patch 0036 reported SQL that fills in values only from `self`/`cls` attributes or ALL_CAPS constants as MEDIUM (advisory). The maintainer chose to keep it blocking: all 92 SQL findings are CRITICAL. Findings from `self` or a constant carry their own message, so triage can tell them apart.

**Open (answered in patch 0037, below):** the 92 blocking findings are names built in code, not request input, but a static check cannot tell the two apart.

## Follow-up, 18 Dec 2026: safe table names (patch 0037)

The maintainer chose to let table and column names through only in the safe forms OWASP recommends, rather than add a list of exceptions that never expires. A name passes when it is quoted by the driver, picked from a fixed set or mapping in code, a string literal in code, or checked first with `not in ALLOWED` or `isidentifier()` and a `raise` or `return`. For `self.name`, every assignment in the class must be one of these.

Same six repositories and commits. Only openai-agents-python has SQL findings.

| TRISU-ZTC-01 SQL, blocking | After 0036 | After 0037 | Why |
|---|---:|---:|---|
| Names from `self` or a constant | 55 | 54 | One cleared: a class constant set to the number 5000 |
| Names from a parameter or local | 37 | 35 | Two cleared: an index name built only from string literals |
| Total | 92 | 89 | |

**Why 54 still block.** 52 of them fill in `sessions_table` or `messages_table`. Two session classes take these as constructor arguments and store them on `self` without a check, so any caller can pass any text as a table name. That is the pattern the rule exists for. A check in each of the two constructors (`if not sessions_table.isidentifier(): raise ValueError(...)`) would clear the 37 findings in those classes. The 17 in a subclass and in tests would still block, because the check looks at one class at a time and cannot see a parent class's constructor. The 35 from parameters are mostly in `tests/` (31 of 35); a time-boxed waiver on the test folder is the honest fix there.
