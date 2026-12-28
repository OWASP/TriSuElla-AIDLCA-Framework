# OWASP TriSuElla-AIDLCA: Threat Model and Security Architecture

- Version: 1.0, 19 Dec 2026 (v0.1 was 13 Dec 2026). Backlog item B-11.
- Status of this document: **Designed**, proposed for maintainer approval. A control is "Implemented" only where code exists on `main` or on a local patch branch, and that is named. Nothing here is "Validated": that needs an independent test (ADR-0006).
- Baseline: `main` at f7801dc plus local branches `arch/v3.5-architecture-hardening` (patches 0004 to 0018) and `arch/v3.6-robustness` (patches 0019 to 0037). None of it is merged yet.
- What changed in v1.0: every finding re-checked against patches 0004 to 0037 (section 4); six new findings from the features built since v0.1, two of them reproduced on 19 Dec (section 4.1); component status brought up to date (sections 5 and 6); a residual-risk register (section 9).
- Method: STRIDE per trust boundary, mapped to OWASP Top 10 for Agentic Applications 2026 (ASI01-ASI10), OWASP LLM Top 10 2025, and MITRE ATLAS release 2026.11 (technique names checked against `atlas-data/dist/v6/ATLAS-2026.11.yaml`, modified 27 Nov 2026).
- Every finding marked **verified** was reproduced today with a throwaway temp directory and a dummy key string in AWS key format. No real secrets, no remote code.

## 1. Scope

| ID | Component | Today | Notes |
|---|---|---|---|
| C1 | `trisu` CLI and scanner (audit, shadow, oss, bom, map, init) | Implemented | Python AST + regex, SARIF 2.1.0, CycloneDX 1.6 |
| C2 | CI gate workflows (repo and downstream template) | Implemented | GitHub Actions |
| C3 | Rule corpus and AI-assistant instruction templates (CLAUDE.md, .cursorrules, .windsurfrules, copilot-instructions) | Implemented (documents) | Copied into downstream repos by `trisu init` |
| C4 | AI-BoM generator and file | Implemented | CycloneDX 1.6 |
| C5 | Static UI | Implemented (static HTML, no backend) | |
| C6 | Project governance (repo, maintainers, releases, wiki publish scripts) | Implemented | |
| C7 | Policy decision point (PDP) | Proposed (ADR-0013) | Engine open: D4 OPA vs Cedar |
| C8 | Agent runtime and tool/MCP gateway | Proposed (ADR-0014) | Slices mapped to ASI |
| C9 | Signed evidence bundles | Proposed (ADR-0015) | in-toto / Sigstore |
| C10 | OCSF event output | Approved, Designed (ADR-0017) | `trisu audit --ocsf` |

Out of scope: the downstream applications themselves. TriSuElla's rules cover those; this model covers TriSuElla as a product.

## 2. Assets

| ID | Asset | Why it matters |
|---|---|---|
| A1 | Integrity of the gate verdict | A false pass is the worst outcome: teams ship believing they are covered |
| A2 | Secrets in scanned repos | The scanner reads them; it must never spread them |
| A3 | Rule corpus integrity | Rules become instructions for AI coding assistants |
| A4 | Template integrity | Templates land in many downstream repos |
| A5 | Evidence integrity (SARIF, AI-BoM, future bundles) | Audit and compliance rely on it |
| A6 | Maintainer accounts and release channel | Single point of compromise |
| A7 | Downstream CI availability | Fail-closed gate can block delivery |
| A8 | (v4.0) Agent credentials, tool tokens, policy bundles | Runtime blast radius |

## 3. Trust boundaries and data flow

```mermaid
flowchart LR
  PR[PR author / contributor] -->|TB2 code, workflow, config| REPO[Scanned repo]
  REPO -->|TB1 untrusted files| SCAN[C1 trisu scanner]
  SCAN -->|TB4 SARIF, logs| GH[GitHub code scanning, CI logs, artifacts]
  UP[TriSuElla upstream repo] -->|TB3 rules, templates, CLI| DOWN[Downstream repos]
  DOWN -->|TB5 instruction files| AIA[AI coding assistants]
  subgraph v4[Planned v4.0]
    AG[Agent] -->|TB6 tool call envelope| GW[C8 tool/MCP gateway]
    GW -->|decision request| PDP[C7 PDP]
    GW --> TOOL[Tools / MCP servers]
    SCAN -->|TB7 signed evidence| VER[C9 verifier]
  end
```

- TB1: everything in a scanned repo is attacker-controlled input to the scanner.
- TB2: on `pull_request`, the PR's own version of the workflow and config runs.
- TB3: upstream content is trusted by downstream teams, often unreviewed.
- TB4: CI logs on public repos are public; SARIF goes to code scanning.
- TB5: instruction files steer AI assistants (a prompt channel).
- TB6/TB7: planned; design must make these explicit from the first slice.

## 4. Verified findings (13 Dec 2026, status as of 19 Dec)

Status on 19 Dec: TM-01 to TM-07, TM-10, TM-12, TM-13 and TM-14 are fixed on local branches and covered by tests (132 tests on `arch/v3.6-robustness`). TM-09 is mitigated with a residual. TM-08 is designed (ADR-0020, proposed) and not built. TM-11 is partly fixed: SECURITY.md and CODEOWNERS exist (patch 0009); branch protection and required checks are still unconfirmed, and the response commitment in SECURITY.md waits on the maintainer.

Update 13 Dec: TM-01 to TM-05 are fixed on local branch `arch/p0-fixes` (patch 0007) and TM-14 in patch 0010. Every rule the scanner emits now has a triggering test. Patch 0011 fixes TM-06 and TM-07 and adds time-boxed waivers; patch 0016 fixes TM-10. Patch 0019 mitigates TM-09 by reading the gate policy from the base branch, patch 0021 fixes TM-13 and patch 0022 fixes TM-12 (52 tests passing). Status: Implemented on local branches, not merged. TM-08 and TM-11 (drafted in 0009) are open.

| ID | Finding | Evidence | STRIDE | Maps to | Severity | Fix | Backlog |
|---|---|---|---|---|---|---|---|
| TM-01 | Secrets inside comments evade the secret check | Dummy AWS-format key after `#` in a .py file: audit PASSED. `_strip_inline_comment()` removes the comment before the ZTC-03 regexes run | Spoofing of verdict (A1), Info disclosure (A2) | ATLAS AML.T0055 Unsecured Credentials | **High** | Run secret patterns on the raw line; keep comment stripping only for code-pattern rules | B-19 |
| TM-02 | Files are skipped by basename anywhere in the tree | Same key in `trisuella-oss.sarif` and `package-lock.json` in any folder: PASSED. `is_self_or_data_file()` matches `fpath.name` only | Tampering (A1) | AML.T0055 | **High** | Skip by repo-relative path of the known files only; still run secret patterns on data files | B-19 |
| TM-03 | Markdown and other text files are not scanned for secrets | Key in `notes.md`: PASSED. `.md`, `.txt`, `.xml`, `.properties`, `.pem`, `.key` are outside `SCAN_SUFFIXES` | Info disclosure (A2) | AML.T0055 | Medium-High | Secret patterns on all text files (size cap, binary sniff); code rules stay suffix-scoped | B-19 |
| TM-04 | The scanner prints up to 60 characters of the matched line into console output and the SARIF message | Line 558: `f"{desc}: {stripped[:60]}..."`; SARIF `message.text` carries it. A real key ends up in public CI logs and the code-scanning upload | Info disclosure caused by the control itself (A2) | LLM02:2025 Sensitive Information Disclosure (by analogy) | **High** | Redact: report rule, file and line only, with nothing derived from the matched value (a hash would allow guess testing) | B-20 |
| TM-05 | File symlinks are followed outside the scan root | Symlink in the target dir pointing to a file outside it: the outside file was scanned and its matched line printed | Info disclosure (A2) | AML.T0025 Exfiltration via Cyber Means | High when combined with TM-04 (a PR can make CI print matching lines from runner files) | Skip symlinks whose real path is outside the root; report them as findings | B-20 |
| TM-06 | `trisu init` overwrites existing files without asking | `shutil.copy2` onto CLAUDE.md, .cursorrules, the CI workflow, config and pre-commit, no existence check | Tampering (A4, downstream), Denial (A7) | ASI04 Agentic Supply Chain | Medium | Refuse to overwrite unless `--force`; show a diff | B-21. **Fixed in patch 0011:** refuses without `--force`, writes nothing, never writes through a symlink (no diff yet) |
| TM-07 | Template pre-commit hook calls `python solution/cli/trisu_validator.py` | That path exists only in the TriSuElla repo. Downstream it fails, or runs whatever a contributor puts at that path | Tampering, Elevation | ASI05 Unexpected Code Execution; AML.T0011.001 Malicious Package | Medium | Install the CLI as a pinned, hash-checked package; hook calls `trisu audit` | B-21. **Fixed in patch 0011:** remote pre-commit hook pinned by `rev`; CI checks out a pinned TriSuElla copy. Pin to a commit SHA, not a tag |
| TM-08 | Instruction templates are a prompt channel into downstream AI assistants | Whoever changes rules or templates upstream steers assistants in every repo that copied them. Templates still say "338 checks" | Tampering (A3, A4) | ASI01 Agent Goal Hijack, ASI04; AML.T0051.001 Indirect prompt injection, AML.T0081 Modify AI Agent Configuration | Medium | CODEOWNERS on templates and rules, signed releases, version-pinned templates, review rule changes as code. **Designed in ADR-0020 (proposed):** signed tags, SHA256SUMS, template lock file and drift report | B-16 (existing), B-22 |
| TM-09 | PR can weaken its own gate | On `pull_request`, a PR can add `--exclude-dir` to the workflow or edit `trisuella.config.yaml` in the same change | Tampering (A1) | ASI03 Identity and Privilege Abuse (process) | Medium | **Mitigated in patch 0019 (ADR-0018):** config and waivers read from the base branch on pull requests. Residual: a PR can still edit the workflow file; needs a required status check and CODEOWNERS | B-22 |
| TM-10 | Config says blocking severities are CRITICAL/HIGH, but `audit` fails on any finding | `blocking_severities` is never read | Repudiation of policy intent (A1) | - | Low-Medium | Read the setting, or remove it and document fail-on-any; pairs with the waiver file (ADR-0010) | B-23. **Fixed in patch 0016:** read and tighten-only; dropping CRITICAL or HIGH fails the gate (not waivable). Patch 0032: MEDIUM and LOW findings are advisory unless the setting lists them, so the setting now matches what the gate does |
| TM-11 | No vulnerability disclosure policy, no CODEOWNERS | No SECURITY.md or CODEOWNERS in the repo. Branch protection could not be read from here (HTTP 403) | Repudiation, Elevation (A6) | - | Medium | Add SECURITY.md with private advisory reporting; add CODEOWNERS; you confirm branch protection and required checks. **Partly fixed in patch 0009:** SECURITY.md and `.github/CODEOWNERS` added. Open: branch protection, the gate as a required check, a second maintainer | B-24 |
| TM-12 | `.claude/settings.local.json` committed | Local assistant permissions (two shell allow rules) in the public repo | Info disclosure (low) | - | Low | **Fixed in patch 0022:** file removed and ignored. It stays in git history; it holds no secret, so history is not rewritten | existing |
| TM-13 | UI loads Google Fonts from a third party | No script loaded; privacy leak only | Info disclosure (low) | - | Low | **Fixed in patch 0021:** system fonts and a Content-Security-Policy that blocks all network loads | B-25 |
| TM-14 | With `--target`, the scanner checked the target against the TriSuElla installation's own AI-BoM and config | `import anthropic` in a target with no BoM: PASSED (TriSuElla's own BoM declares Anthropic). A target BoM declaring OpenAI was ignored and `import openai` still failed | Spoofing of verdict (A1) | ASI04 | **High** | Read config and AI-BoM from the scanned repo | B-28 |

### 4.1 New findings since v0.1 (19 Dec 2026)

These come from the features built in patches 0011 to 0037. TM-15 and TM-16 were reproduced on 19 Dec in a temporary directory with harmless SQL; TM-17 was checked against the public PyPI index on 19 Dec.

| ID | Finding | Evidence | STRIDE | Maps to | Severity | Recommended fix | Status |
|---|---|---|---|---|---|---|---|
| TM-15 | One waiver can cover a whole rule across the repository | A waiver for TRISU-ZTC-01 with `"path": "*"` waived CRITICAL SQL findings in `x.py` and `a/b/db.py`; the gate passed. `fnmatch` lets `*` match `/` | Tampering of verdict (A1) | ASI03 (process) | Medium | Reject a waiver whose path is only wildcards; for CRITICAL rules require a file path (and optionally `line`). Limits that already hold: base-branch policy (ADR-0018), 30 days, owner and reason, integrity findings and TRISU-ZTC-03 never waivable | **Open, decision needed** (tightens the gate; may break existing broad waivers) |
| TM-16 | The SQL check trusts a quoting function by its name | A file that defines its own `quote_ident(x)` returning `x` unchanged passed TRISU-ZTC-01 (patch 0037) | Spoofing of verdict (A1) | LLM05:2025 Improper Output Handling (by analogy) | Low | Do not trust a quoting name that the same file defines; later, trust only names imported from psycopg, Django or SQLAlchemy | Open, small fix |
| TM-17 | The package name is not registered on PyPI | `trisuella-cli` (the name in `pyproject.toml` on `main`) and `trisuella` both return 404 on pypi.org on 19 Dec. Docs install from source today, so nothing points users at PyPI yet | Spoofing, Tampering (A6, downstream) | ASI04; AML.T0010 Supply Chain Compromise | Medium; High once docs say `pip install trisuella-cli` | Register the name through a PyPI trusted publisher before the first release (ADR-0023); never publish install-by-name docs before that | **Waiting on maintainer** (PyPI account) |
| TM-18 | Static checks see one function or one class at a time | 11 known gaps in the benchmark, for example SQL built in a helper function, a table name changed from outside its class, `child_process` loaded with dynamic `import()`. Each passes today | Spoofing of verdict (A1) | - | Medium (residual, by design) | Keep the gaps listed in `benchmark.md` and the CHANGELOG; never describe the scanner as complete; close gaps where a test shows real use | Accepted, tracked |
| TM-19 | Fail-closed limits can stop delivery | Files over 5 MB, unreadable manifests and unparseable files block the gate (patches 0004, 0020, 0028) | Denial (A7) | - | Low | Intended. Teams exclude generated folders with `--exclude-dir`. Integrity findings are not waivable, so a waiver cannot hide a skipped file | Accepted |
| TM-20 | Lowering a rule's severity in code would make it advisory, and no test would notice | Patch 0032 makes MEDIUM and LOW advisory. The benchmark scores rule IDs, not severity, so a change from CRITICAL to MEDIUM would still pass `--check` | Tampering of verdict (A1) | - | Low | Record each case's expected severity in the benchmark and fail `--check` when a blocking finding becomes advisory; CODEOWNERS already covers `solution/cli/` | Open, small fix |

Positive controls confirmed today:
- The scanner makes no network calls (`urllib` is imported but unused). Keep egress opt-in only.
- Directory symlinks are not followed (`os.walk` default).
- Unparseable files now fail closed (patch 0004).
- Model-loading checks for `trust_remote_code`, unpinned hub revisions, `torch.load` and pickle-family loaders exist on `arch/p0-fixes` (patch 0004). Status: Implemented on a local branch, not merged.

## 5. STRIDE by component (current and planned)

### C1 Scanner
- S: false PASS through evasion (TM-01, 02, 03). Regex scanning is bypassable by design; never market it as complete.
- T: scanned content crafted to crash the parser. Mitigated by fail-closed (patch 0004).
- R: no record of which rules ran and which files were skipped. **Built in patch 0023 (B-26):** SARIF `invocations` and OCSF carry the rule set, skipped folders, file counts and a hash of the policy files.
- I: TM-04, TM-05 (fixed). Password findings are redacted the same way (patch 0036).
- D: huge or deeply nested files. **Built in patch 0020 (B-26):** per-file and per-run limits; an oversized code file blocks as an incomplete scan (TM-19).
- New since v0.1: waivers (TM-15), advisory severities (TM-20), one-function-at-a-time analysis (TM-16, TM-18).
- E: none today (no code execution of scanned content; AST only). Must stay that way: never import or execute scanned code.

### C2 CI gate
- T: TM-09; action supply chain mitigated by SHA pins (patch 0004). Gate policy and waivers come from the base branch on pull requests (patch 0019). Residual: a PR can still edit the workflow file itself until the gate is a required check and CODEOWNERS review is enforced.
- T: release pipeline (ADR-0023, patch 0031) builds from a tag; publishing needs a PyPI trusted publisher that does not exist yet (TM-17). The claims check (patch 0034) stops docs from stating capabilities the code lacks.
- I: TM-04 exposes secrets in public logs.
- E: `pull-requests: write` removed (patch 0004). Keep `permissions` minimal per job.

### C3 Rules and templates
- T: TM-08. Rules are code that steers assistants.
- R: rule changes lack a signed changelog. Fix with signed releases (ADR-0015).

### C4 AI-BoM
- T: hand-edited BoM can hide a model. `shadow` reconciles imports against the BoM; it does not verify hashes or sources. Fix: record model digests and revisions; check them (B-27). **Built in patch 0024 (ADR-0019):** hosted models need a fixed version, self-hosted models a SHA-256+ digest, checked against the file when it is in the repository.

### C7 PDP (planned, ADR-0013)
- S: forged caller identity. Design: workload identity (SPIFFE or OIDC) on every decision request.
- T: policy bundle swap. Design: signed bundles, verified at load.
- R: decision log with request hash, policy version and result.
- D: PDP outage. Design: fail closed for write and high-risk tools, cached allow for read-only tools with a short TTL.
- E: policy authors become privileged. Design: two-person review for policy changes.

### C8 Agent runtime and tool/MCP gateway (planned, ADR-0014)

| Threat | ASI | ATLAS 2026.11 | Design control | Slice |
|---|---|---|---|---|
| Goal hijack via injected content | ASI01 | AML.T0051 LLM Prompt Injection, AML.T0080 AI Agent Context Poisoning | Treat tool output as data; content provenance tags; PDP decides on actions, not on model text | S1 |
| Tool misuse | ASI02 | AML.T0053 AI Agent Tool Invocation, AML.T0101 Data Destruction via AI Agent Tool Invocation | Per-tool allow-list, argument schemas, rate limits, human approval for destructive tools | S1 |
| Over-privileged agent identity | ASI03 | AML.T0083 Credentials from AI Agent Configuration, AML.T0098 AI Agent Tool Credential Harvesting | Short-lived scoped tokens per task; no static keys in agent config | S2 |
| Poisoned or rug-pulled tools and models | ASI04 | AML.T0010.005 AI Agent Tool, AML.T0109 AI Supply Chain Rug Pull, AML.T0110 AI Agent Tool Poisoning | Pin MCP servers by digest; re-verify on change; tool manifest in AI-BoM. **Static part built in patch 0026 (ADR-0021):** `trisu shadow` fails unpinned MCP servers, broad access, risky container flags and literal secrets in MCP configs; tool manifests still open | S2 |
| Code execution from model or tool output | ASI05 | AML.T0011.000 Unsafe AI Artifacts, AML.T0105 Escape to Host | Sandboxed execution, no network by default; model-loading rules (SEC-18, ZTC-05) | S3 |
| Memory and context poisoning | ASI06 | AML.T0070 RAG Poisoning, AML.T0092 Manipulate User LLM Chat History | Write-gated memory, source tags, TTL, integrity hashes | S3 |
| Insecure inter-agent messages | ASI07 | AML.T0118 Autonomous AI Agent Communication | Signed message envelope, mutual auth, replay protection | S4 |
| Cascading failures | ASI08 | AML.T0029 Denial of AI Service, AML.T0034 Cost Harvesting | Budgets, circuit breakers, per-agent quotas | S4 |
| Human-agent trust exploitation | ASI09 | AML.T0100 AI Agent Clickbait, AML.T0130 AI Agent Response Biasing | Show provenance and confidence to approvers; never ask approval for an action the PDP would deny | S5 |
| Rogue agents | ASI10 | AML.T0103 Deploy AI Agent, AML.T0081 Modify AI Agent Configuration | Agent registry, attested config, kill switch tied to identity revocation | S5 |

### C9 Evidence (planned, ADR-0015)
- T/R: unsigned SARIF can be edited after the fact. Design: in-toto attestations signed with Sigstore keyless in CI; verifier checks subject digest, builder identity and rule-set version.

## 6. Target security architecture (v4.0)

Five control planes, each with an owner ADR:

1. **Supply chain plane**: pinned actions, pinned CLI package, signed releases, AI-BoM with model and tool digests. ADR-0007, ADR-0015, ADR-0019, ADR-0021, ADR-0023. Status on 19 Dec: Implemented on local branches for action pins, model pinning in the AI-BoM and MCP config checks; release pipeline built but not usable until the PyPI name is registered (TM-17); signed releases Proposed (ADR-0020).
2. **Detection plane**: scanner with redaction, path-scoped skips, raw-line secret checks, run metadata, waivers with expiry, base-branch policy, LLM and agent code checks, a labelled benchmark (162 cases, precision 0.98, recall 0.90). ADR-0010, ADR-0012, ADR-0018, ADR-0022. Status on 19 Dec: Implemented and tested on local branches; TM-01 to TM-05 fixed; open items TM-15, TM-16, TM-20.
3. **Decision plane**: PDP with signed policy bundles and decision logs. ADR-0013. Status: Proposed.
4. **Runtime plane**: agent gateway slices S1-S5 above. ADR-0014. Status: Proposed.
5. **Evidence plane**: SARIF, OCSF, CycloneDX, signed bundles, verifier. ADR-0015, ADR-0017. Status on 19 Dec: SARIF 2.1.0, OCSF 1.10.0 and CycloneDX 1.6 output Implemented and tested on local branches; signed bundles and the verifier Designed.

Design rules that hold across all planes:
- Fail closed on high-risk actions; fail open only for read-only, with logging.
- The scanner never executes scanned content and never makes network calls unless asked.
- Output never contains secret values.
- Every decision and finding carries the rule-set version that produced it.
- Status labels follow ADR-0006: nothing is called Implemented without code, or Validated without an independent test.

## 7. New backlog items

| ID | Item | Priority | Fixes |
|---|---|---|---|
| B-19 | Secret checks on raw lines, all text files, path-scoped data-file skip | P0 | TM-01, 02, 03 |
| B-20 | Redact matches in console and SARIF; skip out-of-root symlinks | P0 | TM-04, 05 |
| B-21 | `init` no-overwrite with `--force`; pre-commit hook via pinned package | P1 | TM-06, 07 |
| B-22 | CODEOWNERS for workflows, config, templates, rules; gate config from base branch | P1 | TM-08, 09 |
| B-23 | Honour or remove `blocking_severities`; tie to waiver file | P1 | TM-10 |
| B-24 | SECURITY.md disclosure policy; confirm branch protection | P0 (governance) | TM-11 |
| B-25 | Self-host UI fonts | P2 | TM-13 |
| B-26 | Run metadata in SARIF/OCSF; file size cap and per-file timeout | P1 | C1 R/D |
| B-27 | Model and tool digests in AI-BoM, verified by `shadow` | P1 | C4 T, ASI04 |
| B-28 | Governance (config, AI-BoM) read from the scanned repo | P0 | TM-14 (built, patch 0010) |
| B-29 | Reject wildcard-only waiver paths; require a file path for CRITICAL waivers | P1 | TM-15 (needs maintainer decision) |
| B-30 | Do not trust a quoting function the scanned file defines itself | P2 | TM-16 |
| B-31 | Register `trisuella-cli` on PyPI with a trusted publisher before the first release | P1 | TM-17 (maintainer action) |
| B-32 | Benchmark records expected severity; `--check` fails when a blocking finding turns advisory | P2 | TM-20 |

Status of B-19 to B-28 on 19 Dec: B-19, B-20, B-21, B-23, B-25, B-26, B-27 and B-28 are built on local branches. B-22 is built for the gate policy (patch 0019); CODEOWNERS exists, but rule and template integrity (ADR-0020) is not built. B-24 is partly built (TM-11).

## 8. Assumptions and limits

- Everything marked built is on local branches that are not merged. Until the maintainer pushes and merges them, `main` still has TM-01 to TM-07 and TM-14.
- Branch protection, required checks and org settings were not readable (HTTP 403); TM-09 and TM-11 depend on them.
- Regex detection cannot be complete. The gate is one layer, not the assurance.
- ATLAS changes monthly; IDs above are pinned to release 2026.11.
- No dynamic testing of the planned v4.0 components; they don't exist yet.

## 9. Residual-risk register (19 Dec 2026)

Risks that remain after the local patches are merged. Owner is the maintainer unless stated.

| Risk | From | Likelihood | Impact | Treatment | Next step |
|---|---|---|---|---|---|
| A PR edits the gate workflow and passes its own change | TM-09 | Medium | High (A1) | Reduce | Make the gate a required check; enforce CODEOWNERS review on `.github/` |
| A compromised maintainer account changes rules or templates that steer assistants downstream | TM-08, TM-11 | Low | High (A3, A4, A6) | Reduce | Second maintainer; decide ADR-0020 (signing method, drift blocking) |
| A broad waiver hides a CRITICAL rule for up to 30 days | TM-15 | Medium | Medium (A1) | Reduce | Decide B-29 |
| Someone registers `trisuella-cli` on PyPI first | TM-17 | Low today, rising with adoption | High (downstream) | Avoid | Register the name (B-31) |
| Evasion through patterns the scanner cannot see | TM-01 to TM-03 residual, TM-16, TM-18 | Medium | Medium (A1) | Accept and disclose | Keep the gap list current; close gaps shown by real use |
| Gate blocks delivery on oversized or unreadable files | TM-19 | Low | Low (A7) | Accept | Document `--exclude-dir` in onboarding |
| A severity change in code quietly turns a check advisory | TM-20 | Low | Medium (A1) | Reduce | B-32 |
| Agent runtime threats (ASI01 to ASI10) | Section 5, C7 and C8 | Not yet exposed | High once built | Avoid by design | Build slices S1 to S5 only with the controls listed |
