# 🔱 OWASP TriSuElla-AIDLCA Policy Gate Validator CLI (`trisu`)
> **Software Version**: 3.4.0 | **Framework Version**: 3.4.0 | **Status**: Implemented and tested for the 27 rules it detects; not a complete enforcement of all 237 rules (see [ENFORCEMENT-MAP](../../framework/rules/ENFORCEMENT-MAP.md))  
> **Consolidated Invariants**: 338 Checks | **Rules**: 237 | **Domain Families**: 33  
> **Author**: [Bhaskar Puppala (PATEL)](https://www.linkedin.com/in/bhaskerkpatel/)

The official zero-dependency command-line utility for the **OWASP TriSuElla-AIDLCA Framework (v3.4.0)**. Enforces deterministic Zero Trust Code (ZTC) invariants, Open Source Security (OSS) supply chain checks, Shadow AI model discovery, Data Literacy and provenance defense, SOC 2 / ISO 27001 ISMS / NIST AI RMF compliance checks, Full-Spectrum AppSec, CycloneDX AI-BoM generation, and automated CI/CD gating across any platform (GitHub, GitLab, Azure DevOps, Bitbucket, Jenkins, or Local).

---

## 📈 What each command does today

Status uses the project's ADR vocabulary: Proposed, Designed, Approved, In development, Implemented, Tested, Validated. "Tested" means a unit test triggers it; nothing here is independently validated yet.

| Capability | What it actually checks | Status |
| :--- | :--- | :---: |
| **`trisu audit`** | Secrets (AWS, GitHub, private keys, generic API keys) in code, comments, data files and prose, redacted in output; `eval`/`exec`, pickle/torch/joblib loading, `shell=True`, `os.system`, `except: pass`, SQL f-strings, TLS verify off, `trust_remote_code`, model output reaching shell/SQL/`eval` (TRISU-SEC-06), user text in system prompts (SEC-02), shell-capable agent tools (SEC-03), unsandboxed agent code execution (SEC-04), missing token caps (SEC-08), unbounded agent loops (MCP-05) and unpinned model revisions; DB dump files; SSN-shaped strings; fails closed on unparseable files and outside-root symlinks; time-boxed waivers | **Tested** |
| **Data literacy checks (`TRISU-DLIT`)** | SSN-shaped strings, dump files, vector queries without a filter argument (heuristic) | **Tested** |
| **`trisu shadow`** | AI SDK imports and model names not declared in the scanned repo's AI-BoM, direct public LLM endpoints, supplier allow-list, AI-BoM approval properties | **Tested** |
| **`trisu oss`** | Every `requirements*.txt`, `pyproject.toml`, `Pipfile` and `package.json` in the tree: exact pins, committed lockfiles, extra package indexes, a fixed list of prohibited licenses, a five-name typosquat list, AI-BoM format | **Tested** (shallow: not a vulnerability or typosquat database) |
| **`trisu bom`** | Writes a CycloneDX 1.6 AI-BoM skeleton | **Implemented** |
| **`trisu check`** | Presence of core artifacts and templates | **Implemented** |
| **`trisu rules`** | Counts rule identifiers in the master index | **Implemented** |
| **`trisu matrix`** | Prints the layer and engine crosswalk | **Implemented** |
| **`trisu init`** | Scaffolds IDE rules, config, a pinned pre-commit hook and CI gate; refuses to overwrite without `--force` | **Tested** |
| **SARIF 2.1.0 export** | Findings and waived (suppressed) findings; run ID, command and policy version in `runs[].properties.trisuella`, shared with the OCSF output | **Tested** |
| **OCSF 1.10.0 export (`--ocsf`)** | One Detection Finding event per finding, JSON Lines, with run ID and policy version; checked against the schema's required attributes in tests, not a full schema validator | **Tested** |
| **Base-branch policy (`--policy-dir`)** | On pull requests, config and waivers come from the base branch, so a pull request cannot waive its own findings (ADR-0018); a pull request can still edit the workflow file | **Tested** |
| **Scan limits** | Code files over 5 MB block as an incomplete scan (exclude generated directories); data files are streamed; CI job stops after 15 minutes | **Tested** |
| **Model pinning in the AI-BoM (`shadow`)** | Hosted models need a fixed version; self-hosted models a SHA-256+ digest, re-checked against the file when it is in the repo (ADR-0019) | **Tested** |

---

## ⚡ Quick Installation & Execution

### Option 1: Direct Execution (Zero Dependencies / Zero Install)
From the repository root:
```bash
# Windows (cmd / powershell)
.\solution\cli\trisu.cmd check
.\solution\cli\trisu.cmd audit
.\solution\cli\trisu.cmd shadow
.\solution\cli\trisu.cmd oss
.\solution\cli\trisu.cmd rules
.\solution\cli\trisu.cmd matrix

# Linux / macOS / Git Bash
./solution/cli/trisu check
./solution/cli/trisu audit
./solution/cli/trisu shadow
./solution/cli/trisu oss
./solution/cli/trisu rules
./solution/cli/trisu matrix
```

### Option 2: Pip Editable Install (Global Command)
```bash
pip install -e solution/cli
```
Now `trisu` is available globally in your system PATH:
```bash
trisu --help
trisu check
trisu audit --sarif audit.sarif
trisu shadow --sarif shadow.sarif
trisu oss --sarif oss.sarif
trisu bom --output ai-bom.json
trisu rules
trisu matrix
trisu init --target ./my-app
```

### Code layout
The code is in the `trisuella_cli/` package next to this file, one module per subject (ADR-0023). `trisu_validator.py` is the entry point: it loads the package, so the commands above work unchanged. To use the CLI elsewhere, copy the whole `solution/cli` folder, not the single file. The version is set only in `trisuella_cli/_version.py`.

### Releases and how to check a download
Pushing an annotated tag `vX.Y.Z` on a merged commit runs `.github/workflows/release.yml`. It checks the tag against `_version.py`, runs the tests and gates, builds with hash-pinned tools, writes `SHA256SUMS`, signs a build provenance attestation and, after a maintainer approves, publishes to PyPI with trusted publishing (no stored token). To check a file you downloaded:
```bash
sha256sum -c SHA256SUMS
gh attestation verify trisuella_cli-X.Y.Z-py3-none-any.whl --repo OWASP/TriSuElla-AIDLCA-Framework
```

---

## 🛠 Commands Matrix

| Command | Description | Exit Code Behavior |
|---|---|---|
| `trisu check` | Verifies repository readiness, core artifacts, and drop-in templates | Exits `0` if all artifacts exist; `1` if missing |
| `trisu audit` | Scans workspace for hardcoded secrets, dangerous sinks (`eval`, `exec`, `shell=True`), ZTC and Shadow AI violations | Exits `1` if unwaived findings exist; `0` if clean. Honors `trisuella.waivers.json` (see Usage Guide) |
| `trisu shadow` | Scans codebase for undeclared AI model invocations, supplier whitelist violations and Gateway bypasses, checks model pinning in the AI-BoM, and checks MCP client configs (pinned servers, scoped access, no literal secrets) | Exits `1` if unapproved or undeclared AI models are detected |
| `trisu oss` | Audits open source dependencies, pinned lockfiles, license contamination, and supply chain integrity | Exits `1` on unpinned dependencies or GPL in proprietary projects |
| `trisu bom` | Generates CycloneDX AI v1.6 Bill of Materials (`ai-bom.json`) with sanctioned status & model tracking | Exits `0` on successful generation |
| `trisu rules` | Validates master rules index and displays breakdown across all 33 domains and 237 rules (338 checks) | Exits `0` on valid index |
| `trisu matrix`| Displays unified crosswalk matrix across 9 solution layers and TRI-SU-ELLA engines | Exits `0` on successful display |
| `trisu init` | Scaffolds TriSuElla governance templates (`.cursorrules`, `CLAUDE.md`, config, CI workflow) into a project | Exits `0` on success; `1` if a file already exists (use `--force` to overwrite) |

---

## 🌐 Universal CI/CD Integration (Not Just GitHub)

The `trisu` validator generates open, vendor-neutral outputs (**OASIS SARIF 2.1.0** and **CycloneDX AI v1.6**). It integrates into any CI/CD platform:

### 1. GitLab CI (`.gitlab-ci.yml`)
```yaml
trisuella-gate:
  stage: test
  image: python:3.11-slim
  script:
    - python solution/cli/trisu_validator.py audit --sarif trisuella-audit.sarif
    - python solution/cli/trisu_validator.py oss --sarif trisuella-oss.sarif
  artifacts:
    reports:
      sast: trisuella-audit.sarif
    paths:
      - trisuella-audit.sarif
      - trisuella-oss.sarif
```

### 2. Azure DevOps (`azure-pipelines.yml`)
```yaml
steps:
- script: |
    python solution/cli/trisu_validator.py audit --sarif $(Build.ArtifactStagingDirectory)/audit.sarif
    python solution/cli/trisu_validator.py oss --sarif $(Build.ArtifactStagingDirectory)/oss.sarif
  displayName: 'Run TriSuElla Policy Gate'
- task: PublishSecurityAnalysisLogs@3
  inputs:
    ArtifactName: 'CodeAnalysisLogs'
    ArtifactType: 'Container'
```

### 3. Bitbucket Pipelines / Jenkins / Local Shell
```bash
# Runs deterministically anywhere Python 3 is installed
python solution/cli/trisu_validator.py audit
python solution/cli/trisu_validator.py oss
```
If a `[CRITICAL]` or `[HIGH]` violation is found, `trisu` automatically exits with code `1`, halting the build or deployment pipeline immediately regardless of the CI platform.

