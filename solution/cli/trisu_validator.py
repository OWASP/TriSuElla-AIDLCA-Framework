#!/usr/bin/env python3
"""
OWASP TriSuElla-AIDLCA Policy Gate Validator (solution/cli)
Zero-dependency CLI tool for verifying TriSuElla framework artifacts,
validating Zero Trust Code (ZTC) invariants, Open Source Security (OSS),
policy manifests, and auditing blockers.

Version: 3.4.0
Status: Production Gatekeeper & DevSecOps Engine
Author: Bhaskar Puppala (PATEL)
"""

import os
import sys
import argparse
import json
import re
import ast
import hashlib
import uuid
import fnmatch
import urllib.request
import urllib.parse
from datetime import datetime, timezone, date, timedelta
from pathlib import Path
import shutil

# Ensure UTF-8 output encoding for cross-platform compatibility
if sys.stdout.encoding != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

VERSION = "3.4.0"

# --- Repository layout --------------------------------------------------------
# framework/  = the WHAT: rules, architecture, guides (documents, no executable code)
# solution/   = the HOW:  this CLI, UI, agents, templates, AI-BoM (software)
MASTER_RULES_REL = "framework/rules/TRISUELLA_MASTER_RULES_AND_CHECKS.md"
ENFORCEMENT_MAP_REL = "framework/rules/ENFORCEMENT-MAP.md"
CONFIG_REL = "solution/cli/trisuella.config.yaml"
BOM_REL = "solution/ai-bom/ai-bom.json"
TEMPLATES_REL = "solution/templates"

# Directories skipped by `audit` / `shadow` unless extended with --exclude-dir.
# "tests" is deliberately NOT here: test code ships and leaks secrets too.
DEFAULT_EXCLUDE_DIRS = (".git", "node_modules", "venv", ".venv", "tmp", "scratch", ".gemini")

# Governance/data files that are validated by dedicated checks, not by the ZTC regexes.
_DATA_FILE_NAMES = {
    "ai-bom.json", "trisuella.config.yaml", "package-lock.json",
    "trisuella-audit.sarif", "trisuella-oss.sarif", "trisuella.waivers.json",
}
_SELF_PATH = Path(__file__).resolve()
_COMMENT_RX = re.compile(r"(?:^|\s)(?:#|//)")


def locate(base: Path, *rels: str) -> Path:
    """Return the first existing base/rel, else base/<first rel>."""
    for rel in rels:
        cand = base / rel
        if cand.exists():
            return cand
    return base / rels[0]


SCAN_SUFFIXES = (".py", ".js", ".ts", ".go", ".java", ".json", ".yaml", ".yml",
                 ".toml", ".ini", ".cfg", ".tf", ".sh", ".ipynb", ".env")
SCAN_NAMES = ("Dockerfile",)


def is_scannable(fname: str) -> bool:
    """Source, config and env files the scanner reads (includes .env.* variants such as .env.local)."""
    return fname.endswith(SCAN_SUFFIXES) or fname.startswith(".env") or fname in SCAN_NAMES


def is_self_or_data_file(fpath: Path) -> bool:
    """Skip the validator itself (by real path, not by name) and governance data files."""
    try:
        if fpath.resolve() == _SELF_PATH:
            return True
    except OSError:
        pass
    return fpath.name in _DATA_FILE_NAMES


# Text files that are not code but often hold leaked credentials. Only credential
# patterns run on these (no code rules), so prose and examples don't trip code checks.
SECRET_ONLY_SUFFIXES = (".md", ".txt", ".xml", ".properties", ".pem", ".key", ".conf", ".rst", ".html", ".csv")

# Rules whose match is a secret or personal data: run on the raw line (comments
# included) and never echo the matched text into console output or SARIF.
SENSITIVE_RULES = {"TRISU-ZTC-03", "TRISU-DLIT-02", "TRISU-SHADOW-01"}

SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "Exposed Hardcoded Private Key"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "Exposed AWS Access Key ID"),
    (re.compile(r"\bghp_[A-Za-z0-9]{36}\b"), "Exposed GitHub Personal Access Token"),
    (re.compile(r"""(?:api[_-]?key|secret[_-]?key|auth[_-]?token)\s*[=:]\s*['"][A-Za-z0-9_\-]{24,}['"]""", re.IGNORECASE), "Ambient Static API Key"),
]


def is_secret_only_scannable(fname: str) -> bool:
    return fname.lower().endswith(SECRET_ONLY_SUFFIXES)


_PLACEHOLDER_RUN = re.compile(r"(.)\1{11,}")


def is_placeholder(matched: str) -> bool:
    """Documentation placeholders such as sk-proj-xxxxxxxxxxxxxxxx: a run of 12+ identical characters."""
    return bool(_PLACEHOLDER_RUN.search(matched))


def redacted(desc: str, matched: str) -> str:
    """Finding text for a sensitive match: never includes the value itself."""
    digest = hashlib.sha256(matched.encode("utf-8", "ignore")).hexdigest()[:8]
    return f"{desc} (value redacted, sha256:{digest})"


def outside_root(fpath: Path, root: Path):
    """Return a finding if fpath is a symlink that resolves outside the scan root, else None."""
    if not fpath.is_symlink():
        return None
    try:
        target = fpath.resolve()
        base = root.resolve()
    except (OSError, RuntimeError):
        target, base = None, None
    if target is None or not target.is_relative_to(base):
        rel = str(fpath.relative_to(root)) if fpath.is_relative_to(root) else str(fpath)
        return (rel, 1, "HIGH", "TRISU-ZTC-04",
                "Symlink points outside the scan root; not followed (fail-closed)")
    return None



# --- Waivers (ADR-0010 part 2) -----------------------------------------------
# A waiver is a time-boxed, owned, reasoned exception for one rule on one path.
# JSON, not YAML, so it parses with the standard library on every supported Python.
WAIVERS_FILE = "trisuella.waivers.json"
WAIVER_MAX_DAYS = 30  # each accepted risk is re-reviewed at least monthly
# Leaked credentials are rotated, not waived. Scan-integrity findings are never waivable.
NON_WAIVABLE_RULES = {"TRISU-ZTC-03"}
_INTEGRITY_PREFIXES = ("Scan incomplete", "Symlink points outside", "Waiver ", "Gate policy")
_WAIVER_REQUIRED = ("rule", "path", "reason", "approved_by", "expires")


def _waiver_finding(sev: str, desc: str) -> tuple:
    return (WAIVERS_FILE, 1, sev, "TRISU-ZTC-04", desc)


def load_waivers(governance_root: Path, today: date = None):
    """Return (active_waivers, findings). Any defect rejects the whole file (fail-closed)."""
    today = today or datetime.now(timezone.utc).date()
    path = governance_root / WAIVERS_FILE
    if not path.exists():
        return [], []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        entries = data["waivers"] if isinstance(data, dict) else None
        if not isinstance(entries, list):
            raise ValueError("top level must be an object with a 'waivers' list")
        active, findings = [], []
        for i, w in enumerate(entries, start=1):
            if not isinstance(w, dict):
                raise ValueError(f"entry {i} is not an object")
            missing = [k for k in _WAIVER_REQUIRED if not str(w.get(k, "")).strip()]
            if missing:
                raise ValueError(f"entry {i} is missing {', '.join(missing)}")
            if w["rule"] in NON_WAIVABLE_RULES:
                raise ValueError(f"entry {i}: {w['rule']} cannot be waived; rotate the credential instead")
            expires = date.fromisoformat(str(w["expires"]))
            if expires > today + timedelta(days=WAIVER_MAX_DAYS):
                raise ValueError(f"entry {i} expires more than {WAIVER_MAX_DAYS} days ahead")
            if "line" in w and not isinstance(w["line"], int):
                raise ValueError(f"entry {i}: line must be a whole number")
            if expires < today:
                findings.append(_waiver_finding("HIGH",
                    f"Waiver expired on {expires.isoformat()} for {w['rule']} on {w['path']}; finding is enforced again"))
                continue
            active.append(dict(w, _index=i, _used=False))
        return active, findings
    except Exception as err:
        return [], [_waiver_finding("HIGH",
            f"Waiver file rejected (fail-closed), no waivers applied: {type(err).__name__}: {str(err)[:100]}")]


def _governance_rel(src: str, root_dir: Path, governance_root: Path) -> str:
    p = Path(src)
    if not p.is_absolute():
        p = root_dir / p
    try:
        return p.resolve().relative_to(governance_root.resolve()).as_posix()
    except ValueError:
        return src.replace("\\", "/")


def apply_waivers(findings: list, root_dir: Path, governance_root: Path, today: date = None,
                  policy_root: Path = None):
    """Split findings into (open, waived). waived holds (finding, waiver) pairs.

    Waivers are read from policy_root (the base branch in CI, B-22) when given; finding
    paths are always matched relative to governance_root (the tree being scanned)."""
    waivers, open_findings = load_waivers(policy_root or governance_root, today)
    waived = []
    for f in findings:
        src, lnum, _sev, rule_id, desc = f
        match = None
        if rule_id not in NON_WAIVABLE_RULES and not desc.startswith(_INTEGRITY_PREFIXES):
            rel = _governance_rel(src, root_dir, governance_root)
            for w in waivers:
                if w["rule"] == rule_id and fnmatch.fnmatchcase(rel, w["path"]) \
                        and ("line" not in w or w["line"] == lnum):
                    match = w
                    break
        if match:
            match["_used"] = True
            waived.append((f, match))
        else:
            open_findings.append(f)
    for w in waivers:
        if not w["_used"]:
            print(f"  {Colors.YELLOW}!{Colors.RESET} Unused waiver #{w['_index']} ({w['rule']} on {w['path']}); consider removing it")
    return open_findings, waived


def _report_waived(waived: list) -> None:
    if not waived:
        return
    print(f"\n{Colors.YELLOW}{Colors.BOLD}[*] {len(waived)} finding(s) waived (not blocking, still reported):{Colors.RESET}")
    for (src, lnum, sev, rule_id, _desc), w in waived:
        print(f"  {Colors.YELLOW}[WAIVED {sev}]{Colors.RESET} [{rule_id}] {src}:{lnum} until {w['expires']} "
              f"(approved by {w['approved_by']}: {w['reason']})")


POLICY_FILES = ("trisuella.config.yaml", WAIVERS_FILE)


def _policy_file(root: Path, name: str) -> Path:
    return locate(root, name, CONFIG_REL) if name == "trisuella.config.yaml" else root / name


def report_policy_source(governance_root: Path, policy_root: Path) -> None:
    """Say where the gate policy came from and flag scanned-tree policy edits that are not in effect."""
    if policy_root is None or policy_root.resolve() == governance_root.resolve():
        return
    print(f"  {Colors.BLUE}i{Colors.RESET} Gate policy read from {policy_root} (base branch), not from the scanned tree")
    for name in POLICY_FILES:
        here, base = _policy_file(governance_root, name), _policy_file(policy_root, name)
        mine = here.read_bytes() if here.is_file() else None
        theirs = base.read_bytes() if base.is_file() else None
        if mine != theirs:
            print(f"  {Colors.YELLOW}!{Colors.RESET} {name} in the scanned tree differs from the base branch; "
                  f"the change takes effect only after it is merged")


def _strip_inline_comment(line: str) -> str:
    """Remove a trailing '#' or '//' comment, but only when preceded by whitespace
    (or at line start) so URLs such as https://host/path are never truncated."""
    m = _COMMENT_RX.search(line)
    return (line[:m.start()] if m else line).strip()


def _report_skipped(names) -> None:
    shown = sorted(n for n in names if n != ".git")
    if shown:
        print(f"  {Colors.YELLOW}i{Colors.RESET} Skipped directories (default excludes or --exclude-dir): {', '.join(shown)}")



class Colors:
    GREEN = "\033[92m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    BOLD = "\033[1m"
    RESET = "\033[0m"

def print_banner():
    banner = f"""{Colors.BLUE}{Colors.BOLD}
============================================================
  OWASP TriSuElla Continuous Trust & Assurance Platform v{VERSION}
  Engines: TRI (Trust), SU (Secure), ELLA (Evaluate-Learn-Look-Act)
============================================================{Colors.RESET}"""
    print(banner)

def find_framework_root(candidate: Path = None) -> Path:
    """Intelligently discovers the TriSuElla framework root directory."""
    if candidate is not None:
        cand_path = Path(candidate).resolve()
        if (cand_path / MASTER_RULES_REL).exists():
            return cand_path
        for p in cand_path.parents:
            if (p / MASTER_RULES_REL).exists():
                return p

    cwd = Path.cwd().resolve()
    if (cwd / MASTER_RULES_REL).exists():
        return cwd
    for p in cwd.parents:
        if (p / MASTER_RULES_REL).exists():
            return p

    script_dir = Path(__file__).resolve().parent
    for p in [script_dir] + list(script_dir.parents):
        if (p / MASTER_RULES_REL).exists():
            return p

    return cwd

def print_usage_guide():
    guide = f"""
{Colors.BOLD}Usage:{Colors.RESET} trisu <command> [options]

{Colors.BOLD}Core Commands:{Colors.RESET}
  {Colors.GREEN}check{Colors.RESET}        Verify repository artifacts and drop-in templates readiness
  {Colors.GREEN}audit{Colors.RESET}        Audit source code for secrets, CVEs, and Zero Trust Code (ZTC) violations
  {Colors.GREEN}shadow{Colors.RESET}       Audit for Shadow AI, undeclared models, and AI-BoM discrepancies
  {Colors.GREEN}oss{Colors.RESET}          Audit Open Source Security (OSS) & software supply chain integrity
  {Colors.GREEN}bom{Colors.RESET}          Generate CycloneDX AI v1.6 Bill of Materials (AI-BoM)
  {Colors.GREEN}rules{Colors.RESET}        Validate all TRISU-* rule identifiers and domain breakdown
  {Colors.GREEN}matrix{Colors.RESET}       Display Unified Crosswalk & Lens Evaluation Matrix across standards
  {Colors.GREEN}init{Colors.RESET}         Scaffold TriSuElla templates into target directory

{Colors.BOLD}Common Examples:{Colors.RESET}
  trisu check                       # Verify repository setup
  trisu audit                       # Run blocking security & ZTC gate
  trisu audit --sarif audit.sarif   # Export SARIF for GitHub / VS Code
  trisu shadow                      # Run Shadow AI & Code-to-BOM reconciliation
  trisu shadow --sarif shadow.sarif # Export Shadow AI SARIF report
  trisu oss                         # Run OSS & supply chain audit
  trisu bom --output ai-bom.json    # Generate CycloneDX AI-BoM
  trisu rules                       # Inspect all rule families & counts
  trisu matrix                      # View unified compliance crosswalk matrix
  trisu init --target ./my-app      # Initialize governance in a new project

Use {Colors.BLUE}trisu <command> --help{Colors.RESET} for detailed options on any command.
"""
    print(guide)

def cmd_check(root_dir: Path = None) -> int:
    """Verifies existence and structural integrity of required TriSuElla artifacts."""
    root_dir = find_framework_root(root_dir)
    print(f"{Colors.BOLD}[*] Checking TriSuElla framework core artifacts in: {root_dir}...{Colors.RESET}")
    
    required_artifacts = [
        MASTER_RULES_REL,
        "framework/architecture/Unified-Trust-Risk-Compliance-Architecture.md",
        "framework/architecture/TriSuElla-Unified-Crosswalk-Matrix.md",
        "framework/rules/README.md",
        "framework/rules/CHARTER.md",
        "framework/rules/workflow/core-workflow.md",
        "framework/architecture/TRISUELLA-AIDLCA-state.md",
        "solution/agents/README.md",
        "framework/rules/rule-details/extensions/security/zero-trust/zero-trust-code.md",
        "framework/rules/rule-details/extensions/security/oss/open-source-security.md",
        "framework/rules/rule-details/extensions/compliance/compliance-soc2-iso27001.md",
        "framework/rules/rule-details/extensions/compliance/compliance-nist-ai-rmf.md",
        "framework/rules/rule-details/extensions/security/baseline/owasp-full-spectrum-appsec.md",
        CONFIG_REL,
        BOM_REL,
    ]

    missing = []
    for art in required_artifacts:
        p = root_dir / art
        if p.exists():
            print(f"  {Colors.GREEN}✓{Colors.RESET} Found: {art}")
        else:
            print(f"  {Colors.RED}✗{Colors.RESET} Missing: {art}")
            missing.append(art)

    print(f"\n{Colors.BOLD}[*] Checking Developer Drop-in Templates...{Colors.RESET}")
    required_templates = [
        "solution/templates/.cursorrules",
        "solution/templates/CLAUDE.md",
        "solution/templates/copilot-instructions.md",
        "solution/templates/.windsurfrules",
        "solution/templates/trisuella.config.yaml",
        "solution/templates/.pre-commit-config.yaml",
        "solution/templates/.github/workflows/trisuella-gate.yml",
    ]

    for tpl in required_templates:
        p = root_dir / tpl
        if p.exists():
            print(f"  {Colors.GREEN}✓{Colors.RESET} Template available: {tpl}")
        else:
            print(f"  {Colors.RED}✗{Colors.RESET} Missing template: {tpl}")
            missing.append(tpl)

    if missing:
        print(f"\n{Colors.RED}{Colors.BOLD}FAILED: {len(missing)} required artifact(s) or template(s) missing.{Colors.RESET}")
        return 1

    print(f"\n{Colors.GREEN}{Colors.BOLD}SUCCESS: All core artifacts and templates verified.{Colors.RESET}")
    return 0


def load_trisuella_config(root_dir: Path) -> dict:
    """Zero-dependency parser for trisuella.config.yaml."""
    cfg_file = locate(root_dir, "trisuella.config.yaml", CONFIG_REL)
    if not cfg_file.exists():
        return {}
    
    # Try PyYAML if installed, otherwise fallback to stdlib indentation parser
    try:
        import yaml
    except ImportError:
        yaml = None
    if yaml is not None:
        # Malformed YAML raises: a broken policy file must not silently fall back (fail-closed).
        return yaml.safe_load(cfg_file.read_text(encoding="utf-8")) or {}

    config = {}
    current_sec = None
    sub_sec = None
    for line in cfg_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        raw = line.split("#")[0].rstrip()
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip())
        stripped = raw.strip()
        if indent == 0 and stripped.endswith(":"):
            current_sec = stripped[:-1].strip()
            config[current_sec] = {}
            sub_sec = None
        elif indent == 2 and current_sec:
            if stripped.endswith(":"):
                sub_sec = stripped[:-1].strip()
                config[current_sec][sub_sec] = []
            elif ":" in stripped:
                k, v = stripped.split(":", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if v.lower() == "true":
                    v = True
                elif v.lower() == "false":
                    v = False
                elif v.startswith("[") and v.endswith("]"):
                    v = [item.strip().strip('"').strip("'") for item in v[1:-1].split(",") if item.strip()]
                config[current_sec][k] = v
                sub_sec = None
        elif indent == 4 and current_sec:
            target = config[current_sec]
            if sub_sec:
                if stripped.startswith("- "):
                    if not isinstance(target.get(sub_sec), list):
                        target[sub_sec] = []
                    target[sub_sec].append(stripped[2:].strip().strip('"').strip("'"))
                elif ":" in stripped:
                    if not isinstance(target.get(sub_sec), dict):
                        target[sub_sec] = {}
                    k, v = stripped.split(":", 1)
                    k = k.strip()
                    v = v.strip().strip('"').strip("'")
                    if v.lower() == "true":
                        v = True
                    elif v.lower() == "false":
                        v = False
                    elif v.startswith("[") and v.endswith("]"):
                        v = [item.strip().strip('"').strip("'") for item in v[1:-1].split(",") if item.strip()]
                    target[sub_sec][k] = v

    return config



def gate_policy_findings(config: dict) -> list:
    """blocking_severities may tighten the gate, never loosen it (threat model TM-10, B-23).

    CRITICAL and HIGH always block. Exceptions go through owned, time-boxed waivers instead.
    """
    gov = config.get("governance") if isinstance(config, dict) else None
    sevs = gov.get("blocking_severities") if isinstance(gov, dict) else None
    if sevs is None:
        return []
    listed = {str(x).strip().upper() for x in sevs} if isinstance(sevs, list) else set()
    missing = sorted({"CRITICAL", "HIGH"} - listed)
    if missing:
        return [("trisuella.config.yaml", 1, "HIGH", "TRISU-ZTC-04",
                 f"Gate policy: governance.blocking_severities omits {', '.join(missing)}; "
                 "CRITICAL and HIGH always block, use time-boxed waivers for exceptions")]
    return []


def get_declared_ai_assets(root_dir: Path) -> dict:
    """Extracts declared AI models, suppliers, and data components from CycloneDX ai-bom.json."""
    bom_file = locate(root_dir, "ai-bom.json", BOM_REL)
    declared = {
        "models": set(),
        "suppliers": set(),
        "datasets": set(),
        "components": [],
        "raw": {}
    }
    if not bom_file.exists():
        return declared
    try:
        data = json.loads(bom_file.read_text(encoding="utf-8", errors="ignore"))
        declared["raw"] = data
        for c in data.get("components", []):
            declared["components"].append(c)
            name = c.get("name", "").lower()
            if name:
                declared["models"].add(name)
            supplier = c.get("supplier", {}).get("name", "").lower()
            if supplier:
                declared["suppliers"].add(supplier)
            version = c.get("version", "").lower()
            if version:
                declared["models"].add(version)
            if c.get("type") == "data":
                declared["datasets"].add(name)
    except Exception:
        pass
    return declared


HF_HUB_LOADERS = ("from_pretrained", "snapshot_download", "hf_hub_download")
_HUB_REPO_ID = re.compile(r"^[A-Za-z0-9][\w.\-]*/[\w.\-]+$")


def _looks_like_hub_repo_id(node) -> bool:
    """True when the call names a remote hub repo ("owner/name") as a string literal.
    Local paths ("./x", "/x", "x\\y") and variables are not flagged."""
    candidates = list(node.args[:1]) + [kw.value for kw in node.keywords
                                        if kw.arg in ("pretrained_model_name_or_path", "repo_id")]
    for arg in candidates:
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            v = arg.value
            if not v.startswith((".", "/", "~")) and _HUB_REPO_ID.match(v):
                return True
    return False


class ASTSecurityScanner(ast.NodeVisitor):
    """Hybrid AST parser detecting Zero Trust Code violations in Python source."""
    def __init__(self, filename: str, rel_path: str):
        self.filename = filename
        self.rel_path = rel_path
        self.findings = []

    # TRISU-ZTC-04 (maintainer decision 2026-12-13): an empty handler is fail-open when it
    # catches everything (bare except, Exception, BaseException). A narrow, named exception
    # such as FileNotFoundError is an expected case and is not reported.
    _BROAD_EXCEPTIONS = {"Exception", "BaseException"}

    @classmethod
    def _is_broad_handler(cls, exc_type) -> bool:
        if exc_type is None:
            return True
        if isinstance(exc_type, ast.Tuple):
            return any(cls._is_broad_handler(e) for e in exc_type.elts)
        if isinstance(exc_type, ast.Name):
            return exc_type.id in cls._BROAD_EXCEPTIONS
        if isinstance(exc_type, ast.Attribute):
            return (exc_type.attr in cls._BROAD_EXCEPTIONS and isinstance(exc_type.value, ast.Name)
                    and exc_type.value.id in ("builtins", "__builtins__"))
        return False

    @staticmethod
    def _is_empty_body(body) -> bool:
        """Only pass, `...`, continue or a bare string: the error is dropped."""
        for stmt in body:
            if isinstance(stmt, (ast.Pass, ast.Continue)):
                continue
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and (
                    stmt.value.value is Ellipsis or isinstance(stmt.value.value, str)):
                continue
            return False
        return True

    def visit_Try(self, node):
        for handler in node.handlers:
            if self._is_broad_handler(handler.type) and self._is_empty_body(handler.body):
                exc_name = ast.unparse(handler.type) if handler.type is not None else "All"
                self.findings.append((
                    self.rel_path,
                    handler.lineno,
                    "HIGH",
                    "TRISU-ZTC-04",
                    f"Fail-Open Naked Exception Suppression (except {exc_name}: pass)"
                ))
        self.generic_visit(node)

    visit_TryStar = visit_Try  # except* (Python 3.11+)

    def visit_Dict(self, node):
        # TRISU-SEC-18: {"trust_remote_code": True} passed on as **kwargs or a config dict
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and k.value == "trust_remote_code" and not (
                    isinstance(v, ast.Constant) and v.value is False):
                self.findings.append((self.rel_path, k.lineno, "CRITICAL", "TRISU-SEC-18",
                                      "Remote Code Execution at Model Load (trust_remote_code is not False)"))
        self.generic_visit(node)

    def visit_Call(self, node):
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr

        # TRISU-ZTC-05: Insecure Dynamic Execution. Only the builtins: a method that happens to be
        # called exec (sandbox.exec, process.exec) is not Python's exec().
        is_builtin_call = isinstance(node.func, ast.Name) or (
            isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
            and node.func.value.id in ("builtins", "__builtins__"))
        if func_name in ("eval", "exec") and is_builtin_call:
            self.findings.append((
                self.rel_path,
                node.lineno,
                "CRITICAL",
                "TRISU-ZTC-05",
                f"Banned Dynamic Execution Sink ({func_name})"
            ))
        elif func_name in ("loads", "load"):
            # check for pickle.loads or yaml.load without SafeLoader
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                module_name = node.func.value.id
                if module_name in ("pickle", "joblib", "dill", "cloudpickle"):
                    self.findings.append((
                        self.rel_path,
                        node.lineno,
                        "CRITICAL",
                        "TRISU-ZTC-05",
                        f"Insecure Object Deserialization ({module_name}.{func_name})"
                    ))
                elif module_name == "torch" and func_name == "load":
                    weights_only = any(
                        kw.arg == "weights_only" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                        for kw in node.keywords
                    )
                    if not weights_only:
                        self.findings.append((
                            self.rel_path,
                            node.lineno,
                            "CRITICAL",
                            "TRISU-ZTC-05",
                            "Unsafe Model Deserialization (torch.load without weights_only=True)"
                        ))
                elif module_name in ("yaml", "ruamel"):
                    # Check if safe loader used
                    is_safe = False
                    for kw in node.keywords:
                        if kw.arg in ("Loader", "loader"):
                            if "safe" in ast.dump(kw.value).lower():
                                is_safe = True
                    if not is_safe and func_name == "load":
                        self.findings.append((
                            self.rel_path,
                            node.lineno,
                            "CRITICAL",
                            "TRISU-ZTC-05",
                            "Unsafe YAML Deserialization (missing SafeLoader)"
                        ))

        # TRISU-SEC-18: AI supply chain - high-risk model loading (ADR-0007)
        for kw in node.keywords:
            if kw.arg == "trust_remote_code" and not (
                isinstance(kw.value, ast.Constant) and kw.value.value is False
            ):
                self.findings.append((
                    self.rel_path,
                    node.lineno,
                    "CRITICAL",
                    "TRISU-SEC-18",
                    "Remote Code Execution at Model Load (trust_remote_code is not False)"
                ))
        if func_name in HF_HUB_LOADERS and _looks_like_hub_repo_id(node):
            if not any(kw.arg == "revision" for kw in node.keywords):
                self.findings.append((
                    self.rel_path,
                    node.lineno,
                    "HIGH",
                    "TRISU-SEC-18",
                    f"Unpinned Hub Model Revision ({func_name} without revision=<commit SHA>)"
                ))

        # TRISU-ZTC-07: Unsafe Shell Execution (shell=True on any call: subprocess, sandbox and agent APIs alike)
        if any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
               for kw in node.keywords):
            self.findings.append((
                self.rel_path,
                node.lineno,
                "CRITICAL",
                "TRISU-ZTC-07",
                f"Unsafe Subprocess Shell Execution ({func_name} with shell=True)"
            ))
        elif func_name in ("system", "popen") and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                self.findings.append((
                    self.rel_path,
                    node.lineno,
                    "CRITICAL",
                    "TRISU-ZTC-07",
                    f"Direct OS Shell Invocation (os.{func_name})"
                ))

        # TRISU-DLIT-03: RAG Vector Context Access Control Lists (ACL) Pre-Filtering
        if func_name in ("similarity_search", "similarity_search_with_score", "similarity_search_by_vector", "query"):
            is_vector_query = False
            if isinstance(node.func, ast.Attribute):
                caller_name = getattr(node.func.value, "id", "") or getattr(node.func.value, "attr", "")
                if any(k in caller_name.lower() for k in ["vector", "index", "store", "collection", "chroma", "pinecone", "qdrant", "weaviate", "milvus"]):
                    is_vector_query = True
            if func_name.startswith("similarity_search") or is_vector_query:
                has_acl_filter = any(kw.arg in ("filter", "where", "expr", "pre_filter", "filter_expr") for kw in node.keywords)
                if not has_acl_filter:
                    self.findings.append((
                        self.rel_path,
                        node.lineno,
                        "CRITICAL",
                        "TRISU-DLIT-03",
                        f"Unfiltered RAG Vector Retrieval (Missing Pre-Retrieval Authorization Filter in {func_name})"
                    ))

        self.generic_visit(node)


def _scan_incomplete(rel_path: str, err: Exception) -> tuple:
    """A file the scanner cannot read or parse is a blocking finding, never a silent skip (ADR-0010)."""
    line = getattr(err, "lineno", None) or 1
    return (rel_path, line, "HIGH", "TRISU-ZTC-04",
            f"Scan incomplete (fail-closed): {type(err).__name__}: {str(err)[:80]}")


MAX_CODE_FILE_BYTES = 5 * 1024 * 1024  # B-26: bounds memory and time per file


def oversize_finding(fpath: Path, root_dir: Path):
    """A code file over the limit is reported as an incomplete scan, never skipped silently.

    Code over 5 MB is almost always generated or minified; exclude its directory with
    --exclude-dir (visible in the workflow) rather than raising the limit."""
    try:
        size = fpath.stat().st_size
    except OSError as err:
        rel = str(fpath.relative_to(root_dir)) if fpath.is_relative_to(root_dir) else str(fpath)
        return _scan_incomplete(rel, err)
    if size <= MAX_CODE_FILE_BYTES:
        return None
    rel = str(fpath.relative_to(root_dir)) if fpath.is_relative_to(root_dir) else str(fpath)
    return (rel, 1, "HIGH", "TRISU-ZTC-04",
            f"Scan incomplete (fail-closed): file is {size // (1024 * 1024)} MB, over the "
            f"{MAX_CODE_FILE_BYTES // (1024 * 1024)} MB code-scan limit; exclude its directory if it is generated")


# Regex fallbacks that duplicate an AST check. On Python files that parse, the AST result is
# used instead, so text inside strings, docstrings and error messages is not reported.
# shell=True keeps its regex: it also catches `shell = True` set in a variable first.
AST_COVERED_PATTERNS = {
    "Fail-Open Exception Suppression (except: pass)",
    "Insecure Dynamic Execution Sink (eval/exec)",
    "Insecure Object Deserialization (pickle)",
    "Remote Code Execution at Model Load (trust_remote_code enabled)",
    "Direct OS Command Invocation (os.system)",
}


# --- LLM and agentic application checks (patch 0030, ADR-0022) -------------------------
# Static, intra-function checks for the OWASP Top 10 for LLM Applications (2025) and the
# agentic threats the rulebook names. Each check reports only a code shape that is unsafe
# on its face; anything that needs runtime context stays a review item.
_LLM_CALL_SUFFIXES = (
    "chat.completions.create", "chat.completions.acreate", "completions.create",
    "responses.create", "messages.create", "messages.stream", "generate_content",
    "generate_content_async", "chat.complete", "chat.complete_async",
)
_LLM_CALL_NAMES = {"completion", "acompletion"}          # litellm.completion / from litellm import completion
_LLM_INVOKE_METHODS = {"invoke", "ainvoke", "predict", "apredict"}  # LangChain models and chains
_OUTPUT_VALIDATORS = {"model_validate", "model_validate_json", "parse_obj", "parse_raw", "validate_python",
                      "validate_json", "validate", "literal_eval"}
_SHELL_SINKS = {("os", "system"), ("os", "popen"), ("subprocess", "run"), ("subprocess", "call"),
                ("subprocess", "check_call"), ("subprocess", "check_output"), ("subprocess", "Popen"),
                ("subprocess", "getoutput"), ("subprocess", "getstatusoutput")}
# Tools that give an agent a host interpreter or shell. smolagents' LocalPythonExecutor is left out:
# it is a restricted interpreter and the library itself builds it everywhere (validation run 2026-12-14).
_DANGEROUS_AGENT_TOOLS = {"PythonREPLTool", "PythonAstREPLTool", "PythonREPL", "ShellTool"}
_DANGEROUS_AGENT_FLAGS = {"allow_dangerous_code", "allow_dangerous_requests", "dangerously_allow_code_execution"}
_LOOP_BOUND_KWARGS = {"max_iterations", "max_turns", "max_steps", "recursion_limit", "max_rounds"}
_TOKEN_LIMIT_KWARGS = {"max_tokens", "max_completion_tokens", "max_output_tokens"}
_USERISH = re.compile(r"(user_?(input|message|msg|query|question|text|prompt)|^(query|question|user|request|"
                      r"input|user_text|human_input)$)", re.I)


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func) + "()")
    return ".".join(reversed(parts))


def _is_llm_call(node) -> bool:
    if not isinstance(node, ast.Call):
        return False
    name = _dotted(node.func)
    if any(name == s or name.endswith("." + s) for s in _LLM_CALL_SUFFIXES):
        return True
    if isinstance(node.func, ast.Name) and node.func.id in _LLM_CALL_NAMES:
        return True
    return (isinstance(node.func, ast.Attribute) and node.func.attr in _LLM_CALL_NAMES
            and _dotted(node.func.value) == "litellm")


def _is_llm_or_invoke_call(node) -> bool:
    return _is_llm_call(node) or (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                                  and node.func.attr in _LLM_INVOKE_METHODS)


class AgenticCodeScanner(ast.NodeVisitor):
    """TRISU-SEC-02/03/04/06/08 and TRISU-MCP-05 on Python source."""

    def __init__(self, rel_path: str):
        self.rel_path = rel_path
        self.findings = []
        self.imported_from = {}  # local name -> module it was imported from

    def visit_Module(self, node):
        for n in ast.walk(node):
            if isinstance(n, ast.ImportFrom) and n.module:
                for alias in n.names:
                    self.imported_from[alias.asname or alias.name] = n.module
        self.generic_visit(node)

    def _add(self, node, sev, rule, msg):
        self.findings.append((self.rel_path, node.lineno, sev, rule, msg))

    # ---- model output into code, shell, SQL or template sinks (TRISU-SEC-06, LLM05) ----
    def _function_scope(self, func):
        tainted = set()
        body_nodes = [n for n in ast.walk(func) if n is not func]
        assigns = [n for n in body_nodes if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr))]
        assigns.sort(key=lambda n: (n.lineno, n.col_offset))
        for _ in range(2):  # forward pass, twice for simple loops
            for a in assigns:
                value = a.value
                if value is None:
                    continue
                if (isinstance(value, ast.Call) and isinstance(value.func, (ast.Attribute, ast.Name))
                        and (getattr(value.func, "attr", None) or getattr(value.func, "id", None)) in _OUTPUT_VALIDATORS):
                    continue  # schema-validated output is no longer raw model text
                if self._is_tainted(value, tainted):
                    targets = a.targets if isinstance(a, ast.Assign) else [a.target]
                    for t in targets:
                        for n in ast.walk(t):
                            if isinstance(n, ast.Name):
                                tainted.add(n.id)
        for node in body_nodes:
            if isinstance(node, ast.Call):
                self._check_sink(node, tainted)

    def _is_tainted(self, expr, tainted) -> bool:
        for n in ast.walk(expr):
            if isinstance(n, ast.Name) and n.id in tainted:
                return True
            if _is_llm_call(n):
                return True
        return False

    def _check_sink(self, call, tainted):
        args = list(call.args) + [k.value for k in call.keywords if k.arg in (None, "args", "cmd", "command", "source", "sql")]
        if not args or not any(self._is_tainted(a, tainted) for a in args):
            return
        func = call.func
        name = _dotted(func)
        label = None
        if isinstance(func, ast.Name) and func.id in ("eval", "exec", "compile"):
            label = f"{func.id}()"
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and \
                (func.value.id, func.attr) in _SHELL_SINKS:
            label = name
        elif isinstance(func, ast.Attribute) and func.attr in ("execute", "executemany", "executescript") \
                and call.args and self._is_tainted(call.args[0], tainted):
            label = f"{func.attr}() (SQL)"
        elif name.split(".")[-1] in ("render_template_string",) or name in ("jinja2.Template", "Template"):
            label = "template rendering"
        elif isinstance(func, ast.Attribute) and func.attr in ("loads", "load") and \
                isinstance(func.value, ast.Name) and func.value.id in ("pickle", "dill", "cloudpickle", "marshal"):
            label = name
        if label:
            self._add(call, "CRITICAL", "TRISU-SEC-06",
                      f"Model output reaches {label} without schema validation (LLM05 improper output handling)")

    def visit_FunctionDef(self, node):
        self._function_scope(node)
        self._check_tool_function(node)
        self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    # ---- agent tools that hand the model a shell or interpreter (TRISU-SEC-03, LLM06) ----
    def _check_tool_function(self, func):
        decorators = [_dotted(d.func if isinstance(d, ast.Call) else d) for d in func.decorator_list]
        if not any(d.split(".")[-1] in ("tool", "function_tool", "register_tool", "kernel_function") for d in decorators):
            return
        for n in ast.walk(func):
            if not isinstance(n, ast.Call):
                continue
            f = n.func
            hit = None
            if isinstance(f, ast.Name) and f.id in ("eval", "exec"):
                hit = f"{f.id}()"
            elif isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and (f.value.id, f.attr) in _SHELL_SINKS:
                shell_kw = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                               for k in n.keywords)
                if f.value.id == "os" or shell_kw or f.attr in ("getoutput", "getstatusoutput"):
                    hit = _dotted(f)
            if hit:
                self._add(func, "HIGH", "TRISU-SEC-03",
                          f"Agent tool '{func.name}' gives the model {hit}; scope the action or require approval "
                          f"(LLM06 excessive agency)")
                return

    def visit_Call(self, node):
        func_name = node.func.id if isinstance(node.func, ast.Name) else (
            node.func.attr if isinstance(node.func, ast.Attribute) else "")
        # ---- unsandboxed code execution handed to an agent (TRISU-SEC-04) ----
        # Same class names exist in other SDKs (openai-agents ShellTool runs in a hosted container),
        # so only LangChain's are reported: imported from langchain*, or called as langchain_*.X().
        tool_origin = self.imported_from.get(func_name, "") if isinstance(node.func, ast.Name) else _dotted(node.func.value) \
            if isinstance(node.func, ast.Attribute) else ""
        if func_name in _DANGEROUS_AGENT_TOOLS and tool_origin.startswith("langchain"):
            self._add(node, "HIGH", "TRISU-SEC-04",
                      f"Agent gets an unsandboxed interpreter or shell ({func_name}); run it in an isolated sandbox")
        for kw in node.keywords:
            if kw.arg in _DANGEROUS_AGENT_FLAGS and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                self._add(node, "HIGH", "TRISU-SEC-04", f"Agent safety switch turned off ({kw.arg}=True)")
            if kw.arg == "executor_type" and isinstance(kw.value, ast.Constant) and kw.value.value == "local":
                self._add(node, "HIGH", "TRISU-SEC-04",
                          "Agent code runs in the host process (executor_type='local'); use a sandboxed executor")
            # ---- unbounded agent loops (TRISU-MCP-05, LLM10) ----
            if kw.arg in _LOOP_BOUND_KWARGS and isinstance(kw.value, ast.Constant) and (
                    kw.value.value is None or (isinstance(kw.value.value, (int, float))
                                               and not isinstance(kw.value.value, bool) and kw.value.value >= 1000)):
                self._add(node, "HIGH", "TRISU-MCP-05",
                          f"Agent loop has no practical bound ({kw.arg}={kw.value.value!r}) (LLM10 unbounded consumption)")
        # ---- no output-token cap on a model call (TRISU-SEC-08, LLM10) ----
        name = _dotted(node.func)
        if any(name == s or name.endswith("." + s) for s in ("chat.completions.create", "responses.create")) \
                and not any(k.arg in _TOKEN_LIMIT_KWARGS or k.arg is None for k in node.keywords):
            self._add(node, "MEDIUM", "TRISU-SEC-08",
                      "Model call without an output-token cap (max_tokens / max_output_tokens) (LLM10 unbounded consumption)")
        self.generic_visit(node)

    # ---- user text inside the system prompt (TRISU-SEC-02, LLM01) ----
    def visit_Dict(self, node):
        keys = {k.value: v for k, v in zip(node.keys, node.values) if isinstance(k, ast.Constant)}
        role, content = keys.get("role"), keys.get("content")
        if isinstance(role, ast.Constant) and role.value in ("system", "developer") and content is not None:
            self._check_system_text(content, node)
        self.generic_visit(node)

    def visit_keyword(self, node):
        # Anthropic: messages.create(system=f"...{user_input}...")
        if node.arg in ("system", "system_prompt", "instructions") and node.value is not None:
            self._check_system_text(node.value, node.value)
        self.generic_visit(node)

    def _check_system_text(self, expr, at):
        if not isinstance(expr, (ast.JoinedStr, ast.BinOp, ast.Call)):
            return
        if isinstance(expr, ast.Call) and not (isinstance(expr.func, ast.Attribute) and expr.func.attr == "format"):
            return
        for n in ast.walk(expr):
            ident = n.id if isinstance(n, ast.Name) else (n.attr if isinstance(n, ast.Attribute) else None)
            if ident and not ident.isupper() and _USERISH.search(ident) and "system" not in ident.lower():
                self._add(at, "HIGH", "TRISU-SEC-02",
                          f"User-supplied text '{ident}' is built into the system prompt; pass it as a user "
                          f"message instead (LLM01 prompt injection)")
                return


def scan_file_for_ztc(fpath: Path, root_dir: Path) -> list:
    """Scans a file using hybrid AST and static regex patterns for ZTC and Data Literacy rules."""
    findings = []
    rel_path = str(fpath.relative_to(root_dir)) if fpath.is_relative_to(root_dir) else str(fpath)
    
    # 1. AST Scanning for Python files
    ast_parsed = False
    if fpath.suffix == ".py":
        try:
            code = fpath.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(code, filename=str(fpath))
            scanner = ASTSecurityScanner(fpath.name, rel_path)
            scanner.visit(tree)
            findings.extend(scanner.findings)
            agentic = AgenticCodeScanner(rel_path)
            agentic.visit(tree)
            findings.extend(agentic.findings)
            ast_parsed = True
        except (SyntaxError, ValueError, OSError, RecursionError) as err:
            findings.append(_scan_incomplete(rel_path, err))

    # 2. Universal Static Regex Patterns
    ztc_patterns = [
        # TRISU-ZTC-03: Zero Ambient Credentials
        (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "CRITICAL", "TRISU-ZTC-03", "Exposed Hardcoded Private Key"),
        (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "CRITICAL", "TRISU-ZTC-03", "Exposed AWS Access Key ID"),
        (re.compile(r"\bghp_[A-Za-z0-9]{36}\b"), "CRITICAL", "TRISU-ZTC-03", "Exposed GitHub Personal Access Token"),
        (re.compile(r"""(?:api[_-]?key|secret[_-]?key|auth[_-]?token)\s*=\s*['"][A-Za-z0-9_\-]{24,}['"]""", re.IGNORECASE), "CRITICAL", "TRISU-ZTC-03", "Ambient Static API Key in Code"),
        
        # TRISU-ZTC-01: Explicit Boundary Validation & Insecure TLS
        (re.compile(r"""(?:execute|cursor\.execute)\s*\(\s*f["'].*?\{.*?\}"""), "CRITICAL", "TRISU-ZTC-01", "Unparameterized Raw SQL Interpolation"),
        (re.compile(r"""(?:execute|cursor\.execute)\s*\(\s*["'](?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*\+"""), "CRITICAL", "TRISU-ZTC-01", "Raw SQL String Concatenation"),
        (re.compile(r"""\bverify\s*=\s*False\b"""), "HIGH", "TRISU-ZTC-01", "Insecure TLS Verification Bypass (verify=False)"),
        
        # TRISU-ZTC-04: Deterministic Fail-Closed (Regex fallback)
        (re.compile(r"""\bexcept\s*(?:(?:Base)?Exception(?:\s+as\s+\w+)?)?\s*:\s*pass\b"""), "HIGH", "TRISU-ZTC-04", "Fail-Open Exception Suppression (except: pass)"),
        
        # TRISU-ZTC-05: Insecure Dynamic Execution & Deserialization
        # (?<![.\w]): a method named exec, such as JavaScript's RegExp.prototype.exec, is not eval/exec.
        (re.compile(r"""(?<![.\w])(?:eval|exec)\s*\(\s*(?!['"][^'"]*['"]\s*\))(?:[A-Za-z0-9_]|request|params)"""), "CRITICAL", "TRISU-ZTC-05", "Insecure Dynamic Execution Sink (eval/exec)"),
        (re.compile(r"""\bnew\s+Function\s*\("""), "CRITICAL", "TRISU-ZTC-05", "Insecure Dynamic Execution Sink (new Function)"),
        (re.compile(r"""pickle\.loads?\s*\("""), "CRITICAL", "TRISU-ZTC-05", "Insecure Object Deserialization (pickle)"),
        
        # TRISU-SEC-18: Remote code execution at model load in configs, CLIs and other languages
        (re.compile(r"""\btrust[_-]remote[_-]code["']?\s*[:=]\s*["']?(?:true|1|yes)\b""", re.IGNORECASE), "CRITICAL", "TRISU-SEC-18", "Remote Code Execution at Model Load (trust_remote_code enabled)"),
        (re.compile(r"""--trust-remote-code\b"""), "CRITICAL", "TRISU-SEC-18", "Remote Code Execution at Model Load (--trust-remote-code flag)"),

        # TRISU-ZTC-07: Unsafe Shell Execution
        (re.compile(r"""\bshell\s*=\s*True\b"""), "CRITICAL", "TRISU-ZTC-07", "Unsafe Subprocess Shell Execution (shell=True)"),
        (re.compile(r"""\bos\.system\s*\("""), "CRITICAL", "TRISU-ZTC-07", "Direct OS Command Invocation (os.system)"),
        (re.compile(r"""\bchild_process\.exec(?:Sync)?\s*\("""), "CRITICAL", "TRISU-ZTC-07", "Shell Command Execution (child_process.exec)"),
        
        # TRISU-ZTC-08: Autonomous Agent Tool Dispatch Confinement
        (re.compile(r"""\bexecute_tool_dynamically\s*\("""), "CRITICAL", "TRISU-ZTC-08", "Unconstrained Dynamic Tool Execution in Agent"),

        # TRISU-DLIT-02: Production Data Air-Gap & PII Ingestion Defense
        (re.compile(r"""\b[2-9]\d{3}\s\d{4}\s\d{4}\b"""), "CRITICAL", "TRISU-DLIT-02", "Unmasked Production Aadhaar Number in Non-Prod File"),
        (re.compile(r"""\b\d{3}-\d{2}-\d{4}\b"""), "CRITICAL", "TRISU-DLIT-02", "Unmasked Production SSN Pattern in Non-Prod File"),
        (re.compile(r"""\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b"""), "CRITICAL", "TRISU-DLIT-02", "Unmasked Payment Card (PAN) in Non-Prod File"),
    ]

    try:
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        for idx, line in enumerate(text.splitlines(), 1):
            stripped = _strip_inline_comment(line)
            for pattern, sev, rule_id, desc in ztc_patterns:
                if ast_parsed and desc in AST_COVERED_PATTERNS:
                    continue  # the AST pass decides; the regex would also hit strings and docstrings
                sensitive = rule_id in SENSITIVE_RULES
                # Credentials in comments still leak: sensitive rules see the raw line.
                subject = line if sensitive else stripped
                if not subject.strip() or (not sensitive and stripped.startswith("*")):
                    continue
                m = pattern.search(subject)
                if m and not (rule_id == "TRISU-ZTC-03" and is_placeholder(m.group(0))):
                    # Avoid duplicate if AST already flagged it on same line
                    if not any(f[0] == rel_path and f[1] == idx and f[3] == rule_id for f in findings):
                        msg = redacted(desc, m.group(0)) if sensitive else f"{desc}: {stripped[:60]}..."
                        findings.append((rel_path, idx, sev, rule_id, msg))
    except OSError as err:
        findings.append(_scan_incomplete(rel_path, err))

    return findings


KNOWN_AI_LIBRARIES = {
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "google.genai": "Google",
    "google.generativeai": "Google",
    "groq": "Groq",
    "cohere": "Cohere",
    "replicate": "Replicate",
    "together": "Together",
    "mistralai": "Mistral",
    "ollama": "Ollama",
    "transformers": "HuggingFace",
    "huggingface_hub": "HuggingFace",
    "langchain": "LangChain",
    "crewai": "CrewAI",
    "autogen": "AutoGen",
    "semantic_kernel": "SemanticKernel",
    "litellm": "LiteLLM",
}

KNOWN_VECTOR_ENGINES = {
    "chromadb": "ChromaDB",
    "pinecone": "Pinecone",
    "qdrant_client": "Qdrant",
    "weaviate": "Weaviate",
    "faiss": "FAISS",
}

SHADOW_ENDPOINT_PATTERNS = [
    (re.compile(r"""https?://api\.openai\.com[^\s"']*"""), "api.openai.com"),
    (re.compile(r"""https?://api\.anthropic\.com[^\s"']*"""), "api.anthropic.com"),
    (re.compile(r"""https?://api\.cohere\.ai[^\s"']*"""), "api.cohere.ai"),
    (re.compile(r"""https?://api\.groq\.com[^\s"']*"""), "api.groq.com"),
    (re.compile(r"""https?://api\.mistral\.ai[^\s"']*"""), "api.mistral.ai"),
    (re.compile(r"""https?://generativelanguage\.googleapis\.com[^\s"']*"""), "generativelanguage.googleapis.com"),
    (re.compile(r"""https?://api\.together\.xyz[^\s"']*"""), "api.together.xyz"),
]

SHADOW_KEY_PATTERNS = [
    (re.compile(r"""\bsk-[a-zA-Z0-9]{24,}\b"""), "OpenAI Secret Key"),
    (re.compile(r"""\bsk-ant-[a-zA-Z0-9_\-]{24,}\b"""), "Anthropic API Key"),
    (re.compile(r"""\bAIzaSy[a-zA-Z0-9_\-]{33}\b"""), "Google AI API Key"),
    (re.compile(r"""\bhf_[a-zA-Z0-9]{34}\b"""), "HuggingFace Access Token"),
    (re.compile(r"""\bgsk_[a-zA-Z0-9]{40,}\b"""), "Groq API Key"),
]


class ShadowAIScanner(ast.NodeVisitor):
    """AST parser inspecting Python source for undeclared AI frameworks and vector engines."""
    def __init__(self, filename: str, rel_path: str, declared_assets: dict, config: dict):
        self.filename = filename
        self.rel_path = rel_path
        self.declared_assets = declared_assets
        self.config = config
        self.findings = []
        raw_allowed = config.get("shadow_ai_governance", {}).get(
            "allowed_model_suppliers", ["Anthropic", "Google", "AzureOpenAI", "Internal"]
        )
        self.allowed_suppliers = [s.lower() for s in (raw_allowed if isinstance(raw_allowed, list) else [])]

    def visit_Import(self, node):
        for alias in node.names:
            self._check_module(alias.name, node.lineno)
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module:
            self._check_module(node.module, node.lineno)
        self.generic_visit(node)

    def _check_module(self, mod_name: str, lineno: int):
        root_mod = mod_name.split(".")[0]
        # 1. AI Frameworks check (TRISU-SHADOW-01 & TRISU-SHADOW-02)
        for lib, supplier in KNOWN_AI_LIBRARIES.items():
            if root_mod == lib or mod_name.startswith(lib):
                supp_lower = supplier.lower()
                # Check supplier whitelisting (TRISU-SHADOW-02)
                if self.allowed_suppliers and supp_lower not in self.allowed_suppliers and "all" not in self.allowed_suppliers:
                    self.findings.append((
                        self.rel_path,
                        lineno,
                        "HIGH",
                        "TRISU-SHADOW-02",
                        f"Unsanctioned AI Model Supplier Imported: {supplier} (Not in enterprise allowed catalog)"
                    ))
                # Check declaration in ai-bom.json (TRISU-SHADOW-01)
                is_declared = (
                    supp_lower in self.declared_assets["suppliers"] or
                    any(supp_lower in m for m in self.declared_assets["models"]) or
                    any(lib in m for m in self.declared_assets["models"])
                )
                if not is_declared:
                    self.findings.append((
                        self.rel_path,
                        lineno,
                        "CRITICAL",
                        "TRISU-SHADOW-01",
                        f"Undeclared Shadow AI Library Imported: {mod_name} (Supplier '{supplier}' missing in ai-bom.json)"
                    ))
                break

        # 2. Vector engines check (TRISU-SHADOW-06)
        for vec, name in KNOWN_VECTOR_ENGINES.items():
            if root_mod == vec:
                is_catalogued = (
                    any(vec in d or name.lower() in d for d in self.declared_assets["datasets"]) or
                    any(vec in m for m in self.declared_assets["models"])
                )
                if not is_catalogued:
                    self.findings.append((
                        self.rel_path,
                        lineno,
                        "HIGH",
                        "TRISU-SHADOW-06",
                        f"Uncatalogued Vector Database Engine: {name} (Missing corresponding data component in ai-bom.json)"
                    ))
                break


def scan_file_for_secrets_only(fpath: Path, root_dir: Path) -> list:
    """Credential patterns only, on every raw line. Used for prose/data files and for
    governance data files that skip the code rules (ADR-0012, threat model TM-01..03)."""
    findings = []
    rel_path = str(fpath.relative_to(root_dir)) if fpath.is_relative_to(root_dir) else str(fpath)
    # Streamed line by line, so a large lockfile or data file is checked without loading it whole.
    try:
        with fpath.open("r", encoding="utf-8", errors="ignore") as handle:
            for idx, line in enumerate(handle, 1):
                for pattern, desc in SECRET_PATTERNS:
                    m = pattern.search(line)
                    if m and not is_placeholder(m.group(0)):
                        findings.append((rel_path, idx, "CRITICAL", "TRISU-ZTC-03", redacted(desc, m.group(0))))
    except OSError as err:
        return [_scan_incomplete(rel_path, err)]
    return findings


def scan_file_for_shadow_ai(fpath: Path, root_dir: Path, declared_assets: dict, config: dict) -> list:
    """Scans code files for undeclared AI frameworks, direct endpoint bypasses, and shadow keys."""
    findings = []
    rel_path = str(fpath.relative_to(root_dir)) if fpath.is_relative_to(root_dir) else str(fpath)

    # 1. AST Analysis for Python files
    if fpath.suffix == ".py":
        try:
            code = fpath.read_text(encoding="utf-8", errors="ignore")
            tree = ast.parse(code, filename=str(fpath))
            scanner = ShadowAIScanner(fpath.name, rel_path, declared_assets, config)
            scanner.visit(tree)
            findings.extend(scanner.findings)
        except (SyntaxError, ValueError, OSError, RecursionError) as err:
            findings.append(_scan_incomplete(rel_path, err))

    # 2. Universal Static Regex Analysis (All supported languages & configs)
    try:
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        require_gateway = config.get("shadow_ai_governance", {}).get("require_enterprise_gateway", True)
        
        for idx, line in enumerate(text.splitlines(), 1):
            stripped = _strip_inline_comment(line)
            code_line = bool(stripped) and not stripped.startswith("*")

            # Check direct endpoint bypass (TRISU-SHADOW-03)
            if require_gateway and code_line:
                for pattern, host in SHADOW_ENDPOINT_PATTERNS:
                    if pattern.search(stripped):
                        findings.append((
                            rel_path,
                            idx,
                            "HIGH",
                            "TRISU-SHADOW-03",
                            f"Direct Public AI Endpoint Bypass: {host} (Must route through Enterprise AI Gateway)"
                        ))

            # Check hardcoded AI API keys (TRISU-SHADOW-01 / TRISU-ZTC-03), comments included
            for pattern, key_name in SHADOW_KEY_PATTERNS:
                m = pattern.search(line)
                if m:
                    findings.append((
                        rel_path,
                        idx,
                        "CRITICAL",
                        "TRISU-SHADOW-01",
                        f"Shadow AI Ambient Credential Ingestion: {key_name} detected in source"
                    ))
    except OSError as err:
        findings.append(_scan_incomplete(rel_path, err))

    return findings


# --- Dependency manifests (trisu oss) -------------------------------------------------
# Every manifest in the tree is checked, not just the root (validation run 2026-12-13:
# repositories using pyproject.toml or uv.lock passed with nothing checked).
PY_LOCKFILES = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml")
JS_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
PROHIBITED_LICENSES = ("AGPL-3.0", "AGPL-1.0", "SSPL-1.0", "EUPL-1.2")
KNOWN_TYPOSQUATS = {"reqeusts", "urllib4", "colorma", "pydantic-core-fake", "colorama-v2"}
_REQ_FILE = re.compile(r"^requirements[\w.-]*\.txt$", re.IGNORECASE)
_PEP508_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_REQ_SKIP_OPTIONS = ("-r", "--requirement", "-c", "--constraint", "--hash", "--require-hashes",
                     "--index-url", "-i", "--no-index", "--prefer-binary", "--only-binary", "--no-binary",
                     "--trusted-host", "--pre", "-f", "--find-links")


def find_dependency_manifests(search_path: Path) -> list:
    """All dependency manifests under search_path, skipping DEFAULT_EXCLUDE_DIRS."""
    found = []
    for root, dirs, files in os.walk(search_path):
        dirs[:] = sorted(d for d in dirs if d not in DEFAULT_EXCLUDE_DIRS)
        in_req_dir = Path(root).name.lower() == "requirements"
        for fname in sorted(files):
            if (_REQ_FILE.match(fname) or (in_req_dir and fname.lower().endswith(".txt"))
                    or fname in ("pyproject.toml", "Pipfile", "package.json")):
                fpath = Path(root) / fname
                if outside_root(fpath, search_path):
                    continue  # links out of the tree are reported by audit/shadow
                found.append(fpath)
    return found


def _has_lockfile(manifest: Path, search_path: Path, names) -> bool:
    """A lockfile in the manifest's folder or any parent up to the scan root (workspaces)."""
    folder = manifest.parent
    root = search_path.resolve()
    while True:
        if any((folder / n).exists() for n in names) or any(folder.glob("pylock.*.toml")):
            return True
        if folder.resolve() == root or folder.parent == folder:
            return False
        folder = folder.parent


def _load_toml(path: Path) -> dict:
    try:
        import tomllib as toml_reader
    except ImportError:  # Python < 3.11
        try:
            import tomli as toml_reader
        except ImportError:
            raise RuntimeError("pyproject.toml needs Python 3.11+ or the tomli package to be checked")
    with open(path, "rb") as fh:
        return toml_reader.load(fh)


def _pyproject_requirements(data: dict) -> list:
    """Requirement strings from PEP 621, PEP 735 and Poetry tables."""
    reqs = []
    project = data.get("project") or {}
    reqs += [r for r in project.get("dependencies") or [] if isinstance(r, str)]
    for group in (project.get("optional-dependencies") or {}).values():
        reqs += [r for r in group or [] if isinstance(r, str)]
    for group in (data.get("dependency-groups") or {}).values():
        reqs += [r for r in group or [] if isinstance(r, str)]
    poetry = (data.get("tool") or {}).get("poetry") or {}
    tables = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}]
    tables += [(g or {}).get("dependencies") or {} for g in (poetry.get("group") or {}).values()]
    for table in tables:
        reqs += [name for name in table if name.lower() != "python"]
    return reqs


def _req_name(req: str) -> str:
    m = _PEP508_NAME.match(req)
    return m.group(1).lower().replace("_", "-") if m else ""


def _license_text(value) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return str(value.get("text") or value.get("type") or "")
    return ""


def audit_dependency_manifest(manifest: Path, search_path: Path) -> list:
    """TRISU-OSS-01/03/04 for one manifest. Unreadable manifests fail closed (ADR-0010)."""
    rel = manifest.relative_to(search_path).as_posix()
    findings = []
    try:
        if manifest.name == "package.json":
            data = json.loads(manifest.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("package.json is not a JSON object")
            names = []
            for key in ("dependencies", "devDependencies", "optionalDependencies"):
                section = data.get(key) or {}
                if isinstance(section, dict):
                    names += list(section)
            if names and not _has_lockfile(manifest, search_path, JS_LOCKFILES):
                findings.append((rel, 1, "HIGH", "TRISU-OSS-01",
                                 "Missing committed lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock or bun.lock) "
                                 "for package.json dependencies"))
            lic = _license_text(data.get("license"))
            if any(p in lic.upper() for p in PROHIBITED_LICENSES):
                findings.append((rel, 1, "HIGH", "TRISU-OSS-03",
                                 f"Prohibited restrictive/copyleft license detected in manifest: {lic}"))
            for name in names:
                if name.lower() in KNOWN_TYPOSQUATS:
                    findings.append((rel, 1, "CRITICAL", "TRISU-OSS-04",
                                     f"Malicious or typosquatted package identified: {name}"))
        elif manifest.name == "pyproject.toml":
            data = _load_toml(manifest)
            reqs = _pyproject_requirements(data)
            if reqs and not _has_lockfile(manifest, search_path, PY_LOCKFILES):
                findings.append((rel, 1, "HIGH", "TRISU-OSS-01",
                                 "Missing committed lockfile (uv.lock, poetry.lock, pdm.lock or pylock.toml) "
                                 "for pyproject.toml dependencies"))
            lic = _license_text((data.get("project") or {}).get("license"))
            lic = lic or _license_text(((data.get("tool") or {}).get("poetry") or {}).get("license"))
            if any(p in lic.upper() for p in PROHIBITED_LICENSES):
                findings.append((rel, 1, "HIGH", "TRISU-OSS-03",
                                 f"Prohibited restrictive/copyleft license detected in manifest: {lic}"))
            for req in reqs:
                if _req_name(req) in KNOWN_TYPOSQUATS:
                    findings.append((rel, 1, "CRITICAL", "TRISU-OSS-04",
                                     f"Malicious or typosquatted package identified: {_req_name(req)}"))
        elif manifest.name == "Pipfile":
            if not _has_lockfile(manifest, search_path, PY_LOCKFILES):
                findings.append((rel, 1, "HIGH", "TRISU-OSS-01", "Missing committed Pipfile.lock for Pipfile"))
        else:
            findings.extend(_audit_requirements_txt(manifest, rel))
    except Exception as err:  # parse or read failure is a finding, never a pass
        findings.append(_scan_incomplete(rel, err))
    return findings


def _audit_requirements_txt(manifest: Path, rel: str) -> list:
    findings = []
    content = manifest.read_text(encoding="utf-8")
    for idx, line in enumerate(content.splitlines(), 1):
        line_str = line.split(" #", 1)[0].strip().rstrip("\\").strip()
        if not line_str or line_str.startswith("#"):
            continue
        if line_str.startswith("--extra-index-url"):
            findings.append((rel, idx, "HIGH", "TRISU-OSS-04",
                             "Extra package index allows dependency confusion (public packages can shadow private ones): "
                             f"{line_str[:80]}"))
            continue
        if line_str.split()[0].split("=")[0] in _REQ_SKIP_OPTIONS:
            continue
        if line_str.startswith(("-e", "--editable")):
            target = line_str.split(None, 1)[1] if " " in line_str else ""
            if target.startswith((".", "/")) or target.startswith("file:"):
                continue  # local editable install
            findings.append((rel, idx, "HIGH", "TRISU-OSS-01", f"Unpinned editable/VCS dependency: {line_str}"))
            continue
        spec = line_str.split(";", 1)[0].strip()  # drop environment markers
        name = _req_name(spec)
        if name in KNOWN_TYPOSQUATS:
            findings.append((rel, idx, "CRITICAL", "TRISU-OSS-04", f"Malicious or typosquatted package identified: {name}"))
        if any(op in spec for op in (">=", ">", "~=", "<=", "<", "!=", "*")) or "==" not in spec:
            findings.append((rel, idx, "HIGH", "TRISU-OSS-01", f"Unpinned or floating dependency version: {line_str}"))
    return findings


def cmd_oss(root_dir: Path, target_dir: Path = None, sarif_file: str = None, ocsf_file: str = None,
            policy_dir: Path = None) -> int:
    """Audits open source dependencies, lockfile hash pinning, licenses, and SBOM integrity."""
    search_path = target_dir or root_dir
    print(f"{Colors.BOLD}[*] Auditing Open Source Security (OSS) & Supply Chain in: {search_path}{Colors.RESET}")
    
    findings = []
    
    manifests = find_dependency_manifests(search_path)
    print(f"  Dependency manifests found: {len(manifests)}")
    if not manifests:
        print(f"  {Colors.YELLOW}No dependency manifests (requirements*.txt, pyproject.toml, Pipfile, package.json) found; "
              f"dependency checks had nothing to check.{Colors.RESET}")

    print(f"\n  {Colors.BLUE}--> Checking Dependency Pinning & Lockfiles (TRISU-OSS-01), Licenses (TRISU-OSS-03), "
          f"Typosquatting & Dependency Confusion (TRISU-OSS-04)...{Colors.RESET}")
    for manifest in manifests:
        findings.extend(audit_dependency_manifest(manifest, search_path))

    # 4. TRISU-OSS-05: Automated CycloneDX AI-BoM Validation
    print(f"  {Colors.BLUE}--> Checking Software Bill of Materials (SBOM / AI-BoM) (TRISU-OSS-05)...{Colors.RESET}")
    bom_file = locate(search_path, "ai-bom.json", BOM_REL)
    if bom_file.exists():
        try:
            bom_data = json.loads(bom_file.read_text(encoding="utf-8", errors="ignore"))
            if bom_data.get("bomFormat") != "CycloneDX":
                findings.append(("ai-bom.json", 1, "HIGH", "TRISU-OSS-05", "Invalid BoM format; must be CycloneDX"))
            if not bom_data.get("components"):
                findings.append(("ai-bom.json", 1, "HIGH", "TRISU-OSS-05", "AI-BoM components list is empty"))
            else:
                for c in bom_data.get("components", []):
                    if c.get("type") == "machine-learning-model":
                        props = {p.get("name"): p.get("value") for p in c.get("properties", [])}
                        if props.get("trisuella:sanctioned_status") != "approved":
                            findings.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04", f"AI-BoM Model '{c.get('name')}' missing approved sanctioned status"))
                        if not (props.get("trisuella:approval_ref") or props.get("trisuella:approval_ticket")):
                            findings.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04", f"AI-BoM Model '{c.get('name')}' missing approval ticket reference"))
        except Exception as err:
            findings.append(("ai-bom.json", 1, "HIGH", "TRISU-OSS-05", f"Malformed ai-bom.json: {err}"))
    else:
        # Check if project root requires AI-BoM
        if locate(search_path, "trisuella.config.yaml", CONFIG_REL).exists():
            findings.append((
                "ai-bom.json",
                1,
                "HIGH",
                "TRISU-OSS-05",
                "Missing required CycloneDX AI-BoM (ai-bom.json) in governance root"
            ))

    governance_root = target_dir or root_dir
    policy_root = policy_dir or governance_root
    report_policy_source(governance_root, policy_dir)
    findings, waived = apply_waivers(findings, search_path, governance_root, policy_root=policy_root)
    _report_waived(waived)

    if sarif_file:
        export_sarif(findings, sarif_file, root_dir, waived=waived, command="oss", policy_root=policy_root)
    if ocsf_file:
        export_ocsf(findings, ocsf_file, "oss", policy_root, waived=waived, sarif_file=sarif_file)

    if findings:
        print(f"\n{Colors.RED}{Colors.BOLD}🚨 OSS SUPPLY CHAIN BLOCKERS TRIGGERED ({len(findings)} findings):{Colors.RESET}")
        for src, lnum, sev, rule_id, desc in findings:
            print(f"  {Colors.RED}[{sev}]{Colors.RESET} [{rule_id}] {src}:{lnum} -> {desc}")
        return 1

    print(f"\n{Colors.GREEN}{Colors.BOLD}PASSED: Open Source Security (OSS) & Supply Chain verification clear (0 blockers).{Colors.RESET}")
    return 0


def cmd_audit(root_dir: Path, target_dir: Path = None, sarif_file: str = None, extra_exclude=None, ocsf_file: str = None,
              policy_dir: Path = None) -> int:
    """Audits repository files for blocking security tags, Zero Trust Code violations, and exposed secrets."""
    search_path = target_dir or root_dir
    print(f"{Colors.BOLD}[*] Auditing for blocking security findings in: {search_path}{Colors.RESET}")

    blocking_tags = ["CRITICAL", "HIGH"]
    open_findings = []

    # 1. Files to inspect for recorded unresolved issues
    audit_files = [
        search_path / "audit.md",
        search_path / "TRISUELLA-AIDLCA-state.md",
    ]

    for fpath in audit_files:
        if not fpath.exists():
            continue
        print(f"  Reading governance file: {fpath.name}")
        content = fpath.read_text(encoding="utf-8", errors="ignore")
        for line_num, line in enumerate(content.splitlines(), start=1):
            for tag in blocking_tags:
                if f"[{tag}]" in line and any(k in line.lower() for k in ["open", "unresolved", "failing", "blocker"]):
                    open_findings.append((fpath.name, line_num, tag, f"TRISU-SEC-{tag}", line.strip()))

    # 2. Static Zero Trust Code (ZTC) & Secret Scanning
    print(f"\n{Colors.BOLD}[*] Running hybrid AST & static Zero Trust Code (ZTC) scanning...{Colors.RESET}")
    # Governance (config + AI-BoM) belongs to the repository being scanned, not to the
    # TriSuElla installation (threat model TM-14).
    governance_root = target_dir or root_dir
    policy_root = policy_dir or governance_root
    report_policy_source(governance_root, policy_dir)
    config = load_trisuella_config(policy_root)
    declared_assets = get_declared_ai_assets(governance_root)
    exclude_dirs = set(DEFAULT_EXCLUDE_DIRS) | set(extra_exclude or ())
    skipped_dirs = set()
    open_findings.extend(gate_policy_findings(config))
    
    for root, dirs, files in os.walk(search_path):
        skipped_dirs.update(d for d in dirs if d in exclude_dirs)
        dirs[:] = [d for d in dirs if d not in exclude_dirs]
        for fname in files:
            # Check for raw production database dumps or unmasked dataset artifacts (TRISU-DLIT-02)
            lower_name = fname.lower()
            if any(lower_name.endswith(ext) for ext in (".dump", ".parquet", ".bak", ".mdf", ".sqlite3", ".db")):
                f_p = Path(root) / fname
                rel_dump = str(f_p.relative_to(search_path)) if f_p.is_relative_to(search_path) else str(f_p)
                open_findings.append((rel_dump, 1, "CRITICAL", "TRISU-DLIT-02", f"Raw Production Database Dump/Artifact detected in repository: {fname}"))

            fpath = Path(root) / fname
            link_finding = outside_root(fpath, search_path)
            if link_finding:
                open_findings.append(link_finding)
                continue
            if fpath.resolve() == _SELF_PATH:
                continue
            if fpath.name in _DATA_FILE_NAMES or (is_secret_only_scannable(fname) and not is_scannable(fname)):
                # Governance data files and prose skip code rules, never the credential check.
                open_findings.extend(scan_file_for_secrets_only(fpath, search_path))
                continue
            if is_scannable(fname):
                too_big = oversize_finding(fpath, search_path)
                if too_big:
                    open_findings.append(too_big)
                    continue
                f_findings = scan_file_for_ztc(fpath, search_path)
                open_findings.extend(f_findings)
                # Shadow AI & Code-to-BOM scanning
                s_findings = scan_file_for_shadow_ai(fpath, search_path, declared_assets, config)
                open_findings.extend(s_findings)

    _report_skipped(skipped_dirs)
    open_findings = list(dict.fromkeys(open_findings))
    open_findings, waived = apply_waivers(open_findings, search_path, governance_root, policy_root=policy_root)
    _report_waived(waived)

    if sarif_file:
        export_sarif(open_findings, sarif_file, root_dir, waived=waived, command="audit", policy_root=policy_root)
    if ocsf_file:
        export_ocsf(open_findings, ocsf_file, "audit", policy_root, waived=waived, sarif_file=sarif_file)

    if open_findings:
        print(f"\n{Colors.RED}{Colors.BOLD}🚨 BLOCKING GATE TRIGGERED ({len(open_findings)} findings):{Colors.RESET}")
        for src, lnum, sev, rule_id, desc in open_findings:
            print(f"  {Colors.RED}[{sev}]{Colors.RESET} [{rule_id}] {src}:{lnum} -> {desc}")
        print(f"\n{Colors.RED}Enforcement: System Halt. Remediate all [CRITICAL]/[HIGH] findings before proceeding.{Colors.RESET}")
        return 1

    print(f"\n{Colors.GREEN}{Colors.BOLD}PASSED: Zero open [CRITICAL]/[HIGH] blockers detected. Pipeline clear.{Colors.RESET}")
    return 0


# B-27 / ADR-0019: a model in the AI-BoM must be pinned to something checkable.
_DIGEST_LEN = {"SHA-256": 64, "SHA-384": 96, "SHA-512": 128, "SHA3-256": 64, "SHA3-384": 96, "SHA3-512": 128}
_HASHLIB_NAME = {"SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512",
                 "SHA3-256": "sha3_256", "SHA3-384": "sha3_384", "SHA3-512": "sha3_512"}
_FLOATING_VERSIONS = {"", "latest", "default", "stable", "current", "main", "master", "head"}


def _file_digest(path: Path, alg: str) -> str:
    h = hashlib.new(_HASHLIB_NAME[alg])
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def model_pin_findings(component: dict, props: dict, governance_root: Path) -> list:
    """Hosted API models need a fixed version; self-hosted models need a digest that matches the file."""
    name = component.get("name", "unnamed")
    out = []
    deployment = str(props.get("trisuella:deployment", "")).strip().lower()
    if deployment == "hosted-api":
        version = str(component.get("version", "")).strip()
        if version.lower() in _FLOATING_VERSIONS or "latest" in version.lower():
            out.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04",
                        f"Model '{name}' is a hosted API model without a fixed version (got '{version or 'none'}'); "
                        f"pin the dated model ID"))
        return out
    hashes = [h for h in component.get("hashes", []) if isinstance(h, dict)]
    good = [h for h in hashes
            if str(h.get("alg", "")).upper() in _DIGEST_LEN
            and re.fullmatch(r"[0-9a-fA-F]{%d}" % _DIGEST_LEN[str(h.get("alg", "")).upper()], str(h.get("content", "")))]
    if not good:
        why = "no deployment declared, so it is treated as self-hosted" if not deployment else "self-hosted"
        out.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04",
                    f"Model '{name}' has no SHA-256 or stronger digest in 'hashes' ({why}); add the weights' digest, "
                    f"or set trisuella:deployment to hosted-api"))
        return out
    artifact = str(props.get("trisuella:artifact_path", "")).strip()
    if artifact:
        path = (governance_root / artifact).resolve()
        if not path.is_relative_to(governance_root.resolve()):
            out.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04",
                        f"Model '{name}' artifact_path points outside the repository"))
        elif path.is_file():
            alg = str(good[0]["alg"]).upper()
            if _file_digest(path, alg) != str(good[0]["content"]).lower():
                out.append(("ai-bom.json", 1, "CRITICAL", "TRISU-SHADOW-04",
                            f"Model '{name}' file {artifact} does not match its declared {alg} digest"))
    return out


# ---------------------------------------------------------------------------
# MCP client configuration scanning (B-12, ADR-0021)
# ---------------------------------------------------------------------------
# Files that MCP clients read their server list from. Any other .json file is
# also checked when its text contains "mcpServers".
MCP_CONFIG_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json",
                    "cline_mcp_settings.json", "mcp_settings.json"}
MCP_PARSE_LIMIT_BYTES = 1024 * 1024

_NPM_PINNED = re.compile(r"^(?:@[a-z0-9][\w.\-]*/)?[a-z0-9][\w.\-]*@\d+\.\d+\.\d+(?:[-+][\w.\-]+)?$", re.IGNORECASE)
_PY_PINNED = re.compile(r"(?:==|@)\d+(?:\.\d+)*(?:[a-z0-9.+\-]*)$", re.IGNORECASE)
_ENV_REFERENCE = re.compile(r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)$")
_SENSITIVE_KEY = re.compile(r"(TOKEN|SECRET|PASSW|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH|\bPAT\b|_PAT$)", re.IGNORECASE)
_SECRET_ARG = re.compile(r"^--?(?:api[-_]?key|token|access[-_]?token|secret|password|auth)=(.+)$", re.IGNORECASE)
_BROAD_PATHS = {"/", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%", "%HOMEPATH%", "/home", "/Users", "/root"}
_BROAD_ROOTS = {p.rstrip("/\\") or "/" for p in _BROAD_PATHS}
_DRIVE_ROOT = re.compile(r"^[A-Za-z]:[\\/]?$")
_DOCKER_VALUE_FLAGS = {"-e", "--env", "-v", "--volume", "--name", "--network", "--net", "-p", "--publish",
                       "--mount", "-w", "--workdir", "-u", "--user", "--env-file", "--entrypoint", "-l",
                       "--label", "-m", "--memory", "--cpus", "--platform", "--add-host", "--cap-add",
                       "--cap-drop", "--security-opt", "--tmpfs", "--device", "--pull", "--restart",
                       "--hostname", "-h", "--pid", "--ipc", "--userns", "--ulimit", "--shm-size"}
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"}


def _is_reference_or_placeholder(value: str) -> bool:
    v = value.strip()
    if not v or _ENV_REFERENCE.match(v) or is_placeholder(v):
        return True
    low = v.lower()
    return v.startswith("<") or "your" in low or "changeme" in low or "example" in low or len(v) < 12


def _mcp_servers(data, fpath: Path) -> dict:
    if not isinstance(data, dict):
        return {}
    servers = data.get("mcpServers")
    if servers is None and (fpath.name == "mcp.json" or fpath.parent.name == ".vscode"):
        servers = data.get("servers")  # VS Code's mcp.json layout
    return servers if isinstance(servers, dict) else {}


def _load_mcp_json(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # VS Code allows JSONC: drop whole-line // comments and retry once.
        stripped = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("//"))
        return json.loads(stripped)


def _first_package_arg(args: list, skip: int = 0) -> str:
    for a in args[skip:]:
        if not a.startswith("-"):
            return a
    return ""


def _docker_image_and_risks(args: list):
    """Return (image, risky-flag descriptions) for `docker run ...` arguments."""
    risks, image = [], ""
    if "run" not in args:
        return image, risks
    rest = args[args.index("run") + 1:]
    i = 0
    while i < len(rest):
        a = rest[i]
        flag, _, inline = a.partition("=")
        value = inline if inline else (rest[i + 1] if flag in _DOCKER_VALUE_FLAGS and i + 1 < len(rest) else "")
        if a == "--privileged":
            risks.append("runs privileged")
        elif flag in ("--network", "--net") and value == "host":
            risks.append("shares the host network")
        elif flag in ("--pid", "--ipc") and value == "host":
            risks.append(f"shares the host {flag.lstrip('-')} namespace")
        elif flag == "--cap-add" and value.upper() in ("ALL", "SYS_ADMIN"):
            risks.append(f"adds capability {value.upper()}")
        elif flag in ("-v", "--volume", "--mount"):
            src = value.split(":", 1)[0] if flag != "--mount" else next(
                (p.split("=", 1)[1] for p in value.split(",") if p.startswith(("source=", "src="))), "")
            if "docker.sock" in value:
                risks.append("mounts the Docker socket")
            elif src in _BROAD_PATHS or _DRIVE_ROOT.match(src or "-"):
                risks.append(f"mounts {src} from the host")
        if a.startswith("-"):
            i += 1 if (inline or flag not in _DOCKER_VALUE_FLAGS) else 2
            continue
        image = a
        break
    return image, risks


def scan_mcp_config(fpath: Path, root_dir: Path) -> list:
    """Static checks on an MCP client config: pinned servers, scoped access, no literal secrets."""
    rel_path = str(fpath.relative_to(root_dir)) if fpath.is_relative_to(root_dir) else fpath.name
    try:
        if fpath.stat().st_size > MCP_PARSE_LIMIT_BYTES:
            return []
        text = fpath.read_text(encoding="utf-8", errors="replace")
    except OSError as err:
        return [_scan_incomplete(rel_path, err)]
    if fpath.name not in MCP_CONFIG_NAMES and '"mcpServers"' not in text:
        return []
    try:
        data = _load_mcp_json(text)
    except json.JSONDecodeError as err:
        return [_scan_incomplete(rel_path, err)]
    lines = text.splitlines()

    def line_of(name: str) -> int:
        needle = json.dumps(name)
        return next((i for i, l in enumerate(lines, 1) if needle in l), 1)

    findings = []
    for name, cfg in _mcp_servers(data, fpath).items():
        if not isinstance(cfg, dict):
            continue
        ln = line_of(name)
        label = f"MCP server '{name}'"
        cmd = os.path.basename(str(cfg.get("command", ""))).lower()
        cmd = re.sub(r"\.(cmd|exe)$", "", cmd)
        args = [str(a) for a in cfg.get("args", []) if isinstance(a, (str, int, float))]

        # Pinning (TRISU-OSS-01): a registry package or image must name an exact version or digest.
        pkg, kind = "", ""
        if cmd in ("npx", "bunx"):
            pkg, kind = _first_package_arg(args), "npm"
        elif cmd in ("pnpm", "yarn") and args[:1] == ["dlx"]:
            pkg, kind = _first_package_arg(args, 1), "npm"
        elif cmd == "uvx" or (cmd == "pipx" and args[:1] == ["run"]) or (cmd == "uv" and args[:2] == ["tool", "run"]):
            # `uv run script.py` runs local code, so only these three fetch a package.
            if "--from" in args and args.index("--from") + 1 < len(args):
                pkg = args[args.index("--from") + 1]
            else:
                pkg = _first_package_arg(args, {"uvx": 0, "pipx": 1, "uv": 2}[cmd])
            kind = "python"
        elif cmd in ("docker", "podman"):
            image, risks = _docker_image_and_risks(args)
            for r in risks:
                findings.append((rel_path, ln, "HIGH", "TRISU-MCP-03",
                                 f"{label} container {r}; run MCP servers in a confined container"))
            if image and "@sha256:" not in image:
                findings.append((rel_path, ln, "HIGH", "TRISU-OSS-01",
                                 f"{label} image '{image}' is not pinned by digest (@sha256:...)"))
        if pkg and not pkg.startswith((".", "/", "file:", "~")):
            pinned = _NPM_PINNED.match(pkg) if kind == "npm" else _PY_PINNED.search(pkg)
            if not pinned:
                findings.append((rel_path, ln, "HIGH", "TRISU-OSS-01",
                                 f"{label} runs '{pkg}' without an exact version, so each start may fetch new code"))

        # Transport (TRISU-MCP-01): remote tool definitions must not travel over plain HTTP.
        url = str(cfg.get("url") or cfg.get("serverUrl") or "")
        if url.lower().startswith("http://"):
            host = re.sub(r"^http://", "", url, flags=re.IGNORECASE).split("/", 1)[0].rsplit("@", 1)[-1]
            host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
            if host.lower() not in _LOCAL_HOSTS:
                findings.append((rel_path, ln, "HIGH", "TRISU-MCP-01",
                                 f"{label} connects over plain HTTP to {host}; tool definitions can be altered in transit"))

        # Least privilege (TRISU-MCP-02): no whole-disk or whole-home access.
        for a in args:
            if a and ((a.rstrip("/\\") or "/") in _BROAD_ROOTS or _DRIVE_ROOT.match(a)):
                findings.append((rel_path, ln, "HIGH", "TRISU-MCP-02",
                                 f"{label} is given '{a}', which exposes the whole disk or home folder; pass only the folders it needs"))

        # Literal credentials (TRISU-ZTC-03): env, headers and arguments must reference secrets, not hold them.
        for section in ("env", "headers"):
            values = cfg.get(section)
            if not isinstance(values, dict):
                continue
            for key, value in values.items():
                if not isinstance(value, str) or not _SENSITIVE_KEY.search(str(key)):
                    continue
                token = value.split(None, 1)[1] if value.lower().startswith(("bearer ", "basic ", "token ")) and " " in value else value
                if not _is_reference_or_placeholder(token):
                    findings.append((rel_path, ln, "CRITICAL", "TRISU-ZTC-03",
                                     redacted(f"{label} holds a literal credential in {section}.{key}; use an environment or input reference", token)))
        for a in args:
            m = _SECRET_ARG.match(a)
            if m and not _is_reference_or_placeholder(m.group(1)):
                findings.append((rel_path, ln, "CRITICAL", "TRISU-ZTC-03",
                                 redacted(f"{label} passes a literal credential as an argument", m.group(1))))
    return findings


def cmd_shadow(root_dir: Path, target_dir: Path = None, sarif_file: str = None, extra_exclude=None, ocsf_file: str = None,
              policy_dir: Path = None) -> int:
    """Comprehensive Shadow AI audit, model whitelisting, and Code-to-BOM reconciliation."""
    root_dir = find_framework_root(root_dir)
    search_path = target_dir or root_dir
    print(f"{Colors.BOLD}[*] Auditing for Shadow AI & AI-BoM Reconciliation in: {search_path}{Colors.RESET}")

    # Governance (config + AI-BoM) belongs to the repository being scanned, not to the
    # TriSuElla installation (threat model TM-14).
    governance_root = target_dir or root_dir
    policy_root = policy_dir or governance_root
    report_policy_source(governance_root, policy_dir)
    config = load_trisuella_config(policy_root)
    declared_assets = get_declared_ai_assets(governance_root)
    findings = []

    # 1. TRISU-SHADOW-04 & TRISU-OSS-05: AI-BoM Structural and Attestation Verification
    print(f"\n  {Colors.BLUE}--> Verifying AI-BoM Attestation & Governance Properties (TRISU-SHADOW-04)...{Colors.RESET}")
    bom_file = locate(governance_root, "ai-bom.json", BOM_REL)
    if not bom_file.exists():
        findings.append(("ai-bom.json", 1, "CRITICAL", "TRISU-SHADOW-01", "Missing required CycloneDX ai-bom.json inventory"))
    else:
        try:
            bom_data = json.loads(bom_file.read_text(encoding="utf-8", errors="ignore"))
            components = bom_data.get("components", [])
            if not components:
                findings.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04", "AI-BoM components inventory is empty"))

            raw_allowed = config.get("shadow_ai_governance", {}).get(
                "allowed_model_suppliers", ["Anthropic", "Google", "AzureOpenAI", "Internal"]
            )
            allowed_suppliers = [s.lower() for s in (raw_allowed if isinstance(raw_allowed, list) else [])]

            ml_count = 0
            for c in components:
                ctype = c.get("type")
                cname = c.get("name", "unnamed")
                props = {p.get("name"): p.get("value") for p in c.get("properties", [])}

                if ctype == "machine-learning-model":
                    ml_count += 1
                    supplier = c.get("supplier", {}).get("name", "")
                    if not supplier:
                        findings.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04", f"Model '{cname}' missing required supplier declaration"))
                    elif allowed_suppliers and supplier.lower() not in allowed_suppliers and "all" not in allowed_suppliers:
                        findings.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-02", f"Model '{cname}' supplier '{supplier}' is not on enterprise sanctioned list"))

                    sanctioned = props.get("trisuella:sanctioned_status")
                    if sanctioned != "approved":
                        findings.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04", f"Model '{cname}' missing 'trisuella:sanctioned_status: approved' property"))

                    approval_ref = props.get("trisuella:approval_ref") or props.get("trisuella:approval_ticket")
                    if not approval_ref:
                        findings.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04", f"Model '{cname}' missing formal governance approval reference (trisuella:approval_ref)"))
                    findings.extend(model_pin_findings(c, props, governance_root))

            print(f"  {Colors.GREEN}✓{Colors.RESET} Verified {len(components)} declared AI components ({ml_count} ML model cards).")
        except Exception as e:
            findings.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04", f"Malformed ai-bom.json: {e}"))

    # 2. Code-to-BOM Reconciliation & Static Scanner
    print(f"\n  {Colors.BLUE}--> Running Code-to-BOM Reconciliation & Egress Scanner (TRISU-SHADOW-01/03/05/06)...{Colors.RESET}")
    exclude_dirs = set(DEFAULT_EXCLUDE_DIRS) | set(extra_exclude or ())
    skipped_dirs = set()
    for root, dirs, files in os.walk(search_path):
        skipped_dirs.update(d for d in dirs if d in exclude_dirs)
        dirs[:] = [d for d in dirs if d not in exclude_dirs]
        for fname in files:
            fpath = Path(root) / fname
            link_finding = outside_root(fpath, search_path)
            if link_finding:
                findings.append(link_finding)
                continue
            if is_scannable(fname):
                if is_self_or_data_file(fpath):
                    continue
                too_big = oversize_finding(fpath, search_path)
                if too_big:
                    findings.append(too_big)
                    continue
                f_findings = scan_file_for_shadow_ai(fpath, search_path, declared_assets, config)
                findings.extend(f_findings)
                if fname.endswith(".json"):
                    findings.extend(scan_mcp_config(fpath, search_path))

    _report_skipped(skipped_dirs)
    findings, waived = apply_waivers(findings, search_path, governance_root, policy_root=policy_root)
    _report_waived(waived)

    if sarif_file:
        export_sarif(findings, sarif_file, root_dir, waived=waived, command="shadow", policy_root=policy_root)
    if ocsf_file:
        export_ocsf(findings, ocsf_file, "shadow", policy_root, waived=waived, sarif_file=sarif_file)

    if findings:
        print(f"\n{Colors.RED}{Colors.BOLD}🚨 SHADOW AI AUDIT BLOCKERS TRIGGERED ({len(findings)} findings):{Colors.RESET}")
        for src, lnum, sev, rule_id, desc in findings:
            print(f"  {Colors.RED}[{sev}]{Colors.RESET} [{rule_id}] {src}:{lnum} -> {desc}")
        print(f"\n{Colors.RED}Enforcement: System Halt. Reconcile all undeclared models and endpoints before release.{Colors.RESET}")
        return 1

    print(f"\n{Colors.GREEN}{Colors.BOLD}PASSED: Zero Shadow AI discrepancies detected. AI-BoM reconciliation 100% verified.{Colors.RESET}")
    return 0


SARIF_RULES = [
    {"id": "TRISU-ZTC-01", "name": "ExplicitBoundaryValidation", "shortDescription": {"text": "Validate all in-code boundaries and parameters independently."}},
    {"id": "TRISU-ZTC-02", "name": "ScopedObjectAuthorization", "shortDescription": {"text": "Enforce tenancy and user scoping on every database and object query."}},
    {"id": "TRISU-ZTC-03", "name": "ZeroAmbientCredentials", "shortDescription": {"text": "Prohibit static ambient credentials and long-lived private keys in source code."}},
    {"id": "TRISU-ZTC-04", "name": "FailClosedExecution", "shortDescription": {"text": "Prohibit error suppression and fail-open exception handling."}},
    {"id": "TRISU-ZTC-05", "name": "BannedInsecureDeserialization", "shortDescription": {"text": "Prohibit dynamic execution (eval/exec) and insecure deserialization (pickle)."}},
    {"id": "TRISU-ZTC-06", "name": "InCodeAuditTelemetry", "shortDescription": {"text": "Emit structured tamper-evident audit events on all state transitions."}},
    {"id": "TRISU-ZTC-07", "name": "UnsafeSubprocessExecution", "shortDescription": {"text": "Prohibit shell=True and unparameterized OS command invocations."}},
    {"id": "TRISU-ZTC-08", "name": "AutonomousAgentToolConfinement", "shortDescription": {"text": "Enforce schema validation, HITL gating, and blast-radius bounds on agent tools."}},
    {"id": "TRISU-OSS-01", "name": "DependencyLockfilePinning", "shortDescription": {"text": "Pin all dependencies to exact versions and cryptographic hashes."}},
    {"id": "TRISU-OSS-02", "name": "VulnerabilityAdvisoryGating", "shortDescription": {"text": "Automate SCA scans and block on CVEs with CVSS >= 7.0."}},
    {"id": "TRISU-OSS-03", "name": "LicenseGovernanceContamination", "shortDescription": {"text": "Audit open-source licenses and prohibit unauthorized copyleft licenses."}},
    {"id": "TRISU-OSS-04", "name": "NamespaceTyposquattingDefense", "shortDescription": {"text": "Prevent dependency confusion and typosquatted package ingestion."}},
    {"id": "TRISU-OSS-05", "name": "SoftwareBillOfMaterials", "shortDescription": {"text": "Generate machine-readable CycloneDX v1.6 SBOM and AI-BoM."}},
    {"id": "TRISU-OSS-06", "name": "CryptographicBuildProvenance", "shortDescription": {"text": "Enforce SLSA Level 2+ cryptographic provenance attestations."}},
    {"id": "TRISU-SHADOW-01", "name": "UndeclaredAIComponentDrift", "shortDescription": {"text": "Enforce strict Code-to-BOM reconciliation for all AI models, SDKs, and agents."}},
    {"id": "TRISU-SHADOW-02", "name": "SanctionedModelWhitelisting", "shortDescription": {"text": "Verify models and suppliers against enterprise approved catalog."}},
    {"id": "TRISU-SHADOW-03", "name": "DirectPublicEgressBypass", "shortDescription": {"text": "Prohibit direct public LLM vendor URLs; require Enterprise GenAI Gateway."}},
    {"id": "TRISU-SHADOW-04", "name": "AIBOMAttestationIntegrity", "shortDescription": {"text": "Verify CycloneDX v1.6 AI-BoM governance properties, freshness, and approval tokens."}},
    {"id": "TRISU-SHADOW-05", "name": "AutonomousAgentSandboxing", "shortDescription": {"text": "Confine autonomous agent loops and require Dual-Key HITL for tool execution."}},
    {"id": "TRISU-SHADOW-06", "name": "UncataloguedVectorDatabaseIngestion", "shortDescription": {"text": "Catalog vector stores and training datasets as governed BoM data components."}},
    {"id": "TRISU-DLIT-01", "name": "DatasetProvenanceAttestation", "shortDescription": {"text": "Enforce cryptographic lineage, source provenance, and licensing attestation for training and RAG data."}},
    {"id": "TRISU-DLIT-02", "name": "ProductionDataAirGapDefense", "shortDescription": {"text": "Prohibit ingestion of unmasked production databases, PII/SPI, and customer records into non-production environments."}},
    {"id": "TRISU-DLIT-03", "name": "VectorContextPreRetrievalACL", "shortDescription": {"text": "Mandate pre-retrieval authorization filters and document-level ACLs before vector embeddings are returned to context."}},
    {"id": "TRISU-DLIT-04", "name": "DataQualityIntegrityProfiling", "shortDescription": {"text": "Automate data quality gatekeeping, anomaly detection, drift monitoring, and schema validation across pipelines."}},
    {"id": "TRISU-DLIT-05", "name": "ModelDeletionRightToBeForgotten", "shortDescription": {"text": "Establish verifiable machine unlearning and data purging mechanisms for privacy compliance."}},
    {"id": "TRISU-DLIT-06", "name": "DatasetDifferentialPrivacySanitization", "shortDescription": {"text": "Apply differential privacy, tokenization, or k-anonymity prior to embedding generation or fine-tuning."}},
    {"id": "TRISU-DLIT-07", "name": "ConsentAttestationRevocation", "shortDescription": {"text": "Attest explicit lawful consent basis and lineage linkage for datasets ingested into AI pipelines."}},
    {"id": "TRISU-DLIT-08", "name": "ContinuousVectorStorePoisoningDefense", "shortDescription": {"text": "Continuously audit vector database collections for adversarial corpus poisoning and unauthorized drift."}},
    {"id": "TRISU-MCP-01", "name": "MCPToolDefinitionIntegrity", "shortDescription": {"text": "Treat MCP tool definitions as untrusted; never load them over unauthenticated transport."}},
    {"id": "TRISU-MCP-02", "name": "MCPLeastPrivilegeScope", "shortDescription": {"text": "Give MCP servers only the folders and tools a task needs."}},
    {"id": "TRISU-MCP-03", "name": "MCPExecutionSandboxing", "shortDescription": {"text": "Run MCP servers in confined containers without host privileges."}},
    {"id": "TRISU-SEC-02", "name": "PromptDifferentiation", "shortDescription": {"text": "Keep user and external text out of system instructions."}},
    {"id": "TRISU-SEC-03", "name": "AgentActionContainment", "shortDescription": {"text": "Agent tools must not hand the model a shell or interpreter."}},
    {"id": "TRISU-SEC-04", "name": "AgentRuntimeSandboxing", "shortDescription": {"text": "Run agent-generated code only in an isolated sandbox."}},
    {"id": "TRISU-SEC-06", "name": "ModelOutputValidation", "shortDescription": {"text": "Validate model output against a schema before it reaches code, shell, SQL or templates."}},
    {"id": "TRISU-SEC-08", "name": "TokenAndCostLimits", "shortDescription": {"text": "Cap output tokens on model calls."}},
    {"id": "TRISU-MCP-05", "name": "AgentLoopBounds", "shortDescription": {"text": "Bound agent and tool-calling loops."}},
    {"id": "TRISU-SEC-18", "name": "AISupplyChainModelLoading", "shortDescription": {"text": "Deny remote code execution at model load, require pinned model revisions and safe weight formats."}},
]
_RULE_NAMES = {r["id"]: r["name"] for r in SARIF_RULES}


# One ID per process, shared by the SARIF and OCSF output of the same run, so a SIEM can join them.
RUN_ID = str(uuid.uuid4())


def export_sarif(findings: list, sarif_file: str, root_dir: Path, waived: list = None,
                 command: str = None, policy_root: Path = None):
    """Generates OASIS SARIF v2.1.0 output for GitHub Advanced Security and CI/CD tools."""
    rules_def = SARIF_RULES
    run_props = {"trisuella": {"run_id": RUN_ID, "command": command,
                               "policy_version": governance_digest(policy_root or root_dir)}}
    invocation = {"executionSuccessful": True,
                  "endTimeUtc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}

    sarif_data = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "TriSuElla-AIDLCA Policy Gate Validator",
                    "version": VERSION,
                    "informationUri": "https://github.com/OWASP/TriSuElla-AIDLCA-Framework",
                    "rules": rules_def
                }
            },
            "invocations": [invocation],
            "properties": run_props,
            "results": [
                {
                    "ruleId": rule_id,
                    "level": "error" if sev == "CRITICAL" else "warning",
                    "message": {"text": desc},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": src.replace("\\", "/")},
                            "region": {"startLine": lnum}
                        }
                    }]
                } for src, lnum, sev, rule_id, desc in findings
            ] + [
                {
                    "ruleId": rule_id,
                    "level": "error" if sev == "CRITICAL" else "warning",
                    "message": {"text": desc},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": src.replace("\\", "/")},
                            "region": {"startLine": lnum}
                        }
                    }],
                    "suppressions": [{
                        "kind": "external",
                        "status": "accepted",
                        "justification": f"{w['reason']} (approved by {w['approved_by']}, expires {w['expires']}"
                                         + (f", {w['ticket']}" if w.get("ticket") else "") + ")"
                    }]
                } for (src, lnum, sev, rule_id, desc), w in (waived or [])
            ]
        }]
    }
    sarif_path = Path(sarif_file)
    sarif_path.write_text(json.dumps(sarif_data, indent=2), encoding="utf-8")
    print(f"\n{Colors.BLUE}[*] Exported SARIF report to: {sarif_path.resolve()}{Colors.RESET}")



# --- OCSF export (ADR-0017) ---------------------------------------------------
OCSF_VERSION = "1.10.0"
_OCSF_SEVERITY = {"INFO": (1, "Informational"), "LOW": (2, "Low"), "MEDIUM": (3, "Medium"),
                  "HIGH": (4, "High"), "CRITICAL": (5, "Critical")}


def governance_digest(governance_root: Path) -> str:
    """sha256 over the policy inputs of a run (config + waivers), so events name the policy version."""
    h = hashlib.sha256()
    for path in (locate(governance_root, "trisuella.config.yaml", CONFIG_REL), governance_root / WAIVERS_FILE):
        h.update(path.name.encode())
        h.update(path.read_bytes() if path.is_file() else b"<absent>")
    return "sha256:" + h.hexdigest()


def export_ocsf(findings: list, ocsf_file: str, command: str, governance_root: Path,
                waived: list = None, sarif_file: str = None) -> None:
    """Writes one OCSF Detection Finding (class 2004) per finding, as JSON Lines."""
    now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    run_id = RUN_ID
    policy = governance_digest(governance_root)
    rows = [(f, None) for f in findings] + list(waived or [])
    with Path(ocsf_file).open("w", encoding="utf-8") as out:
        for (src, lnum, sev, rule_id, desc), w in rows:
            sev_id, sev_name = _OCSF_SEVERITY.get(sev, (99, "Other"))
            path = src.replace("\\", "/")
            key = f"{rule_id}|{path}|{lnum}|{desc}".encode()
            event = {
                "activity_id": 1, "activity_name": "Create",
                "category_uid": 2, "category_name": "Findings",
                "class_uid": 2004, "class_name": "Detection Finding",
                "type_uid": 200401, "type_name": "Detection Finding: Create",
                "severity_id": sev_id, "severity": sev if sev_id == 99 else sev_name,
                "time": now_ms,
                "message": desc,
                "status_id": 3 if w else 1, "status": "Suppressed" if w else "New",
                "is_alert": not w,
                "metadata": {
                    "version": OCSF_VERSION,
                    "product": {"name": "TriSuElla-AIDLCA Policy Gate Validator",
                                "vendor_name": "OWASP TriSuElla", "version": VERSION},
                    "correlation_uid": run_id,
                    "labels": [f"trisuella:command={command}", f"trisuella:policy_version={policy}"],
                },
                "finding_info": {
                    "uid": hashlib.sha256(key).hexdigest()[:32],
                    "title": desc,
                    "created_time": now_ms,
                    "types": [command],
                    "analytic": {"type_id": 1, "type": "Rule", "uid": rule_id,
                                 "name": _RULE_NAMES.get(rule_id, rule_id)},
                },
                "vulnerabilities": [{
                    "title": desc,
                    "affected_code": [{"file": {"name": Path(path).name, "path": path, "type_id": 1},
                                       "start_line": lnum}],
                }],
                "unmapped": {"trisuella": {
                    "rule_id": rule_id, "severity": sev, "policy_version": policy,
                    "evidence_ref": str(Path(sarif_file).name) if sarif_file else f"run:{run_id}",
                }},
            }
            if w:
                event["comment"] = (f"Waived: {w['reason']} (approved by {w['approved_by']}, "
                                    f"expires {w['expires']}" + (f", {w['ticket']}" if w.get("ticket") else "") + ")")
            out.write(json.dumps(event, sort_keys=True) + "\n")
    print(f"{Colors.BLUE}[*] Exported {len(rows)} OCSF Detection Finding event(s) to: {Path(ocsf_file).resolve()}{Colors.RESET}")


def cmd_init(target_dir: Path, framework_dir: Path = None, force: bool = False) -> int:
    """Scaffolds TriSuElla templates and configuration into a target project.

    Never overwrites an existing file unless --force is given, and never writes through
    a symlink (threat model TM-06). The check runs before anything is written.
    """
    framework_dir = find_framework_root(framework_dir)
    print(f"{Colors.BOLD}[*] Initializing TriSuElla-AIDLCA v{VERSION} in: {target_dir}{Colors.RESET}")
    print(f"[*] Framework templates source: {framework_dir / TEMPLATES_REL}")
    templates_dir = framework_dir / TEMPLATES_REL
    
    if not templates_dir.exists():
        print(f"{Colors.RED}Templates directory not found at: {templates_dir}{Colors.RESET}")
        return 1

    files_to_copy = [
        (".cursorrules", target_dir / ".cursorrules"),
        ("CLAUDE.md", target_dir / "CLAUDE.md"),
        (".windsurfrules", target_dir / ".windsurfrules"),
        ("copilot-instructions.md", target_dir / ".github" / "copilot-instructions.md"),
        ("trisuella.config.yaml", target_dir / "trisuella.config.yaml"),
        (".pre-commit-config.yaml", target_dir / ".pre-commit-config.yaml"),
        (".github/workflows/trisuella-gate.yml", target_dir / ".github" / "workflows" / "trisuella-gate.yml"),
    ]

    target_real = target_dir.resolve()
    links = [d for _, d in files_to_copy if d.is_symlink()
             or not d.parent.resolve().is_relative_to(target_real)]
    if links:
        print(f"{Colors.RED}Refusing to write through a symlink or outside the target (fail-closed):{Colors.RESET}")
        for d in links:
            print(f"  {d}")
        return 1
    existing = [d for _, d in files_to_copy if d.exists()]
    if existing and not force:
        print(f"{Colors.RED}These files already exist; nothing was written:{Colors.RESET}")
        for d in existing:
            print(f"  {d.relative_to(target_dir)}")
        print("Review them, then re-run with --force to overwrite.")
        return 1

    for src_rel, dest_path in files_to_copy:
        src_path = templates_dir / src_rel
        if src_path.exists():
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            verb = "Overwrote" if dest_path.exists() else "Scaffolded"
            shutil.copy2(src_path, dest_path)
            print(f"  {Colors.GREEN}✓{Colors.RESET} {verb}: {dest_path.relative_to(target_dir)}")
        else:
            print(f"  {Colors.YELLOW}!{Colors.RESET} Template source not found: {src_rel}")

    state_file = target_dir / "TRISUELLA-AIDLCA-state.md"
    if not state_file.exists():
        state_file.write_text(f"""# Project Governance State
Framework: TRISUELLA-AIDLCA v{VERSION}
Current Phase: Phase 0 - Inception
Active Blockers: 0
Last Audit: Clean
""", encoding="utf-8")
        print(f"  {Colors.GREEN}✓{Colors.RESET} Created: TRISUELLA-AIDLCA-state.md")

    audit_file = target_dir / "audit.md"
    if not audit_file.exists():
        audit_file.write_text(f"""# Security Audit Trail (TRISUELLA-AIDLCA v{VERSION})
| Timestamp | Phase | Reviewer | Severity | Description | Status |
|---|---|---|---|---|---|
""", encoding="utf-8")
        print(f"  {Colors.GREEN}✓{Colors.RESET} Created: audit.md")

    print(f"\n{Colors.GREEN}{Colors.BOLD}Initialization Complete: TriSuElla v{VERSION} governance active.{Colors.RESET}")
    return 0


def cmd_bom(root_dir: Path = None, output_file: str = "ai-bom.json") -> int:
    """Generates CycloneDX AI v1.6 Bill of Materials for AI models, agents, and data components."""
    root_dir = find_framework_root(root_dir)
    print(f"{Colors.BOLD}[*] Generating CycloneDX AI v1.6 Bill of Materials (AI-BoM)...{Colors.RESET}")
    
    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:6f9c2d18-8420-4a87-b651-7f912e4b85c1",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "OWASP",
                    "name": "TriSuElla-AIDLCA Gate Validator",
                    "version": VERSION
                }
            ],
            "authors": [
                {
                    "name": "Bhaskar Puppala (PATEL)",
                    "role": "Lead Architect"
                }
            ],
            "component": {
                "type": "application",
                "name": "TriSuElla-Governed-AI-System",
                "version": VERSION,
                "properties": [
                    {"name": "trisuella:risk_tier", "value": "tier_2"},
                    {"name": "trisuella:governance_pillar", "value": "TILLIT"},
                    {"name": "trisuella:dual_key_hitl", "value": "enabled"},
                    {"name": "trisuella:ztc_invariants", "value": "enforced"},
                    {"name": "trisuella:oss_supply_chain", "value": "attested"}
                ]
            }
        },
        "components": [
            {
                "type": "machine-learning-model",
                "name": "primary-reasoning-agent-llm",
                "version": "claude-3-5-sonnet-20241022",
                "supplier": {"name": "Anthropic"},
                "modelCard": {
                    "modelParameters": {"task": "autonomous-software-engineering"},
                    "inputs": [{"format": "structured-json-prompt"}],
                    "outputs": [{"format": "code-diff-and-sarif"}]
                },
                "properties": [
                    {"name": "trisuella:sanctioned_status", "value": "approved"},
                    {"name": "trisuella:approval_ref", "value": "SEC-AI-2026-088"},
                    {"name": "trisuella:data_classification_limit", "value": "Confidential"},
                    {"name": "trisuella:deployment", "value": "hosted-api"}
                ]
            },
            {
                "type": "data",
                "name": "trisuella-master-rules",
                "version": VERSION,
                "description": "338 consolidated security, privacy, zero trust, and data literacy governance rules",
                "properties": [
                    {"name": "trisuella:total_checks", "value": "338"},
                    {"name": "trisuella:unique_rules", "value": "237"},
                    {"name": "trisuella:domain_families", "value": "33"},
                    {"name": "trisuella:data_provenance_hash", "value": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
                    {"name": "trisuella:licensing", "value": "CC-BY-4.0"},
                    {"name": "trisuella:consent_attestation", "value": "verified_explicit_author_attestation"}
                ]
            }
        ],
        "dependencies": [
            {
                "ref": "primary-reasoning-agent-llm",
                "dependsOn": ["trisuella-master-rules"]
            }
        ]
    }

    out_path = Path(output_file)
    out_path.write_text(json.dumps(bom, indent=2), encoding="utf-8")
    print(f"  {Colors.GREEN}✓{Colors.RESET} AI-BoM generated at: {out_path.resolve()}")
    print(f"  {Colors.GREEN}✓{Colors.RESET} Spec format: CycloneDX v1.6 (AI/ML extensions)")
    return 0


def cmd_rules(root_dir: Path = None) -> int:
    """Validates rule identifiers and cross-references in the master rules file."""
    root_dir = find_framework_root(root_dir)
    master_file = root_dir / MASTER_RULES_REL
    if not master_file.exists():
        print(f"{Colors.RED}Master rules file not found: {master_file}{Colors.RESET}")
        return 1

    print(f"{Colors.BOLD}[*] Validating rules in {master_file.name}...{Colors.RESET}")
    content = master_file.read_text(encoding="utf-8", errors="ignore")

    rule_matches = re.findall(r"(TRISU-[A-Z0-9]+-\d+)", content)
    unique_rules = sorted(set(rule_matches))

    # Tally by rule family prefix
    families = {}
    for r in unique_rules:
        prefix = r.rsplit("-", 1)[0]
        families[prefix] = families.get(prefix, 0) + 1

    print(f"\n{Colors.BOLD}[*] Rule Families Breakdown ({len(families)} domains, {len(unique_rules)} rules):{Colors.RESET}")
    for fam in sorted(families.keys()):
        count = families[fam]
        print(f"  {Colors.BLUE}•{Colors.RESET} {fam:<16} : {count:>2} rules")

    print(f"\n  {Colors.GREEN}✓{Colors.RESET} Discovered {len(unique_rules)} unique TRISU-* rule identifiers across {len(families)} domains.")
    emitted = scanner_emitted_rule_ids()
    enforced = [r for r in unique_rules if r in emitted]
    pct = (100.0 * len(enforced) / len(unique_rules)) if unique_rules else 0.0
    print(f"  {Colors.GREEN}✓{Colors.RESET} Master rules index parsed: {len(unique_rules)} unique rules in {len(families)} families.")
    print(f"  {Colors.YELLOW}i{Colors.RESET} Scanner-enforced: {len(enforced)} of {len(unique_rules)} rules ({pct:.1f}%). Run `trisu map` for the rule-to-enforcement map.")
    return 0 if unique_rules else 1


_RULE_DEF = re.compile(
    r"^\s*[-*]\s*\*\*(TRISU-[A-Z0-9]+-\d+)\s*\[(CRITICAL|HIGH|MEDIUM|LOW)\]\*\*:\s*(?:\*\*(.+?)\*\*)?",
    re.M,
)
FAMILY_COMMAND = {
    "TRISU-ZTC": "trisu audit",
    "TRISU-DLIT": "trisu audit",
    "TRISU-OSS": "trisu oss",
    "TRISU-SHADOW": "trisu shadow",
}


def scanner_emitted_rule_ids() -> set:
    """Rule IDs that scanner code emits as findings (exact string constants in this file's AST;
    comments and prose are ignored)."""
    tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    rx = re.compile(r"^TRISU-[A-Z0-9]+-\d+$")
    # Rule IDs used as `"id": ...` in dict literals are SARIF rule metadata, not detections (ADR-0012).
    metadata = {id(v) for d in ast.walk(tree) if isinstance(d, ast.Dict)
                for k, v in zip(d.keys, d.values)
                if isinstance(k, ast.Constant) and k.value == "id"}
    return {n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and rx.match(n.value)
            and id(n) not in metadata}


def parse_master_rules(text: str) -> dict:
    """Return {rule_id: (severity, title)} from the master rulebook."""
    rules = {}
    for m in _RULE_DEF.finditer(text):
        title = (m.group(3) or "").strip().rstrip(".")
        rules.setdefault(m.group(1), (m.group(2), title))
    for rid in re.findall(r"(TRISU-[A-Z0-9]+-\d+)", text):
        rules.setdefault(rid, ("-", ""))
    return rules


def render_enforcement_map(rules: dict, emitted: set) -> str:
    ids = sorted(rules)
    families = {}
    for rid in ids:
        families.setdefault(rid.rsplit("-", 1)[0], []).append(rid)
    total = len(ids)
    auto = sum(1 for r in ids if r in emitted)
    pct = (100.0 * auto / total) if total else 0.0
    out = [
        "# Rule Enforcement Map",
        "",
        f"> Generated by `trisu map --write` (TriSuElla v{VERSION}). **Do not edit by hand** - CI runs `trisu map --check`.",
        ">",
        "> **Automated** = the scanner (`solution/cli/trisu_validator.py`) emits a finding tagged with this rule ID.",
        "> That is a coverage floor, not proof the whole rule text is enforced - read the rule in the",
        "> [master rulebook](TRISUELLA_MASTER_RULES_AND_CHECKS.md).",
        "> **Not scanner-enforced** = enforced by process: AI-assistant directives, human review, or manual evidence.",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Unique rules in the master rulebook | {total} |",
        f"| Automated (scanner emits a finding) | {auto} ({pct:.1f}%) |",
        f"| Not scanner-enforced | {total - auto} |",
        "",
        "## Coverage by family",
        "",
        "| Family | Rules | Automated | Coverage |",
        "|---|---:|---:|---:|",
    ]
    for fam in sorted(families):
        rs = families[fam]
        a = sum(1 for r in rs if r in emitted)
        out.append(f"| `{fam}` | {len(rs)} | {a} | {100.0 * a / len(rs):.0f}% |")
    out += ["", "## Every rule", ""]
    for fam in sorted(families):
        out += [f"### {fam}", "", "| Rule | Severity | Title | Status | Primary command |", "|---|---|---|---|---|"]
        for rid in families[fam]:
            sev, title = rules[rid]
            title = title.replace("|", "\\|")
            if rid in emitted:
                out.append(f"| `{rid}` | {sev} | {title} | Automated | `{FAMILY_COMMAND.get(fam, 'trisu audit')}` |")
            else:
                out.append(f"| `{rid}` | {sev} | {title} | Not scanner-enforced | - |")
        out.append("")
    return "\n".join(out).rstrip("\n") + "\n"


def cmd_map(root_dir: Path = None, output_file: str = None, write: bool = False, check: bool = False) -> int:
    """Rule-to-enforcement map: which framework rules does the solution actually enforce?"""
    root_dir = find_framework_root(root_dir)
    master = root_dir / MASTER_RULES_REL
    if not master.exists():
        print(f"{Colors.RED}Master rules file not found: {master}{Colors.RESET}")
        return 1
    rules = parse_master_rules(master.read_text(encoding="utf-8", errors="ignore"))
    emitted = scanner_emitted_rule_ids()
    doc = render_enforcement_map(rules, emitted)
    target = Path(output_file) if output_file else root_dir / ENFORCEMENT_MAP_REL
    auto = sum(1 for r in rules if r in emitted)
    print(f"{Colors.BOLD}[*] Rule enforcement coverage{Colors.RESET}: {auto} of {len(rules)} rules "
          f"({100.0 * auto / max(len(rules), 1):.1f}%) are emitted by scanner code.")
    if check:
        current = target.read_text(encoding="utf-8").replace("\r\n", "\n") if target.exists() else ""
        if current != doc:
            print(f"{Colors.RED}STALE:{Colors.RESET} {target} is out of date. Run `trisu map --write`.")
            return 1
        print(f"  {Colors.GREEN}✓{Colors.RESET} {target.name} is up to date.")
        return 0
    if write or output_file:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(doc, encoding="utf-8", newline="\n")
        print(f"  {Colors.GREEN}✓{Colors.RESET} Wrote {target}")
    return 0



def cmd_matrix(root_dir: Path = None) -> int:
    """Displays the TriSuElla Unified Crosswalk & Lens Evaluation Matrix."""
    root_dir = find_framework_root(root_dir)
    print(f"\n{Colors.BOLD}{Colors.BLUE}========================================================================================{Colors.RESET}")
    print(f"{Colors.BOLD}   TriSuElla — Continuous Trust & Assurance Platform for Digital and AI Systems (v{VERSION}){Colors.RESET}")
    print(f"{Colors.BOLD}{Colors.BLUE}========================================================================================{Colors.RESET}")
    print(f"{Colors.BOLD}Universal Formula:{Colors.RESET} TRUST → VERIFY → CONTROL → OBSERVE → VALIDATE\n")
    
    print(f"{Colors.BOLD}🔱 The TriSuElla Engine Triad:{Colors.RESET}")
    print(f"  {Colors.GREEN}• TRI (TRUST){Colors.RESET}  : Identity, Provenance, Supply Chain, Governance, Ownership")
    print(f"  {Colors.GREEN}• SU (SECURE){Colors.RESET}  : Cybersecurity, Application Security, Cloud Security, LLM Security, Agent Security, Data Security")
    print(f"  {Colors.GREEN}• ELLA{Colors.RESET}         : Evaluate → Learn → Look → Act (Risk, Red Teaming, Drift Monitoring, Evidence, Remediation)\n")

    layers = [
        ("Layer 1: Core Enterprise GRC & Compliance", "SOC 2 Type II, ISO/IEC 27001:2022, ISO/IEC 27701, ISO 42001, ISO 23894, NIST CSF 2.0, NIST SP 800-53 Rev. 5, CIS Controls v8, COBIT, CSA CCM v4"),
        ("Layer 2: AI Governance, Safety & Risk", "NIST AI RMF 1.0 (NIST 100-1), NIST GenAI Profile (IR 8596), EU AI Act (2024/1689), OECD AI Principles, AI Incident Mgmt, Model Inventory, Impact Assessments"),
        ("Layer 3: Application & LLM/Agent Security", "OWASP Top 10 for LLM Applications (2025), OWASP Agentic AI, OWASP ASVS, OWASP API Security Top 10, OWASP SAMM, MITRE ATT&CK, MITRE ATLAS, CWE, CISA KEV"),
        ("Layer 4: Software Supply-Chain Trust", "Code → Dependency → Package → Container → Build → Artifact → Deployment (CycloneDX AI v1.6, SPDX v2.3, SLSA Level 2+, Sigstore/Cosign, in-toto)"),
        ("Layer 5: Cloud & Infrastructure Posture", "Multi-Cloud CSPM (AWS, Azure, GCP, Alibaba, OCI), KSPM, IaC Pre-flight (Checkov/Trivy), Secrets Lifecycle (Vault), CIEM, Zero Trust (NIST SP 800-207)"),
        ("Layer 6: Privacy & Data Protection", "EU GDPR, India DPDP Act 2023, ISO/IEC 27701, NIST Privacy Framework, L0-L4 Data Classification, PII Detection, Lineage, Consent, Retention"),
        ("Layer 7: Cyber Resilience & Operational Continuity", "Business Continuity, Disaster Recovery, Ransomware Readiness, WORM Backup Validation (ISO 22301, DORA, NIS2, SEBI/RBI CSCRF)"),
        ("Layer 8: Third-Party & Vendor Risk (TPRM)", "Vendor → Product → Components → Data → AI → Controls → Risk → Evidence (SaaS, Cloud, AI/LLM Providers, Open-Source Dependencies)"),
        ("Layer 9: Sector-Specific Compliance Packs", "Healthcare (HIPAA, HITRUST, FDA AI/ML), BFSI (PCI-DSS v4.0, DORA, FFIEC, RBI), Sovereign India (DPDPA, CERT-In, SEBI), Sovereign EU (GDPR, EU AI Act, NIS2, CRA)"),
    ]

    for title, frameworks in layers:
        print(f"  {Colors.BLUE}{Colors.BOLD}▶ {title}{Colors.RESET}")
        print(f"    {Colors.BOLD}Coverage :{Colors.RESET} {frameworks}\n")

    print(f"{Colors.BOLD}[*] Continuous Assurance Closed Loop:{Colors.RESET}")
    print(f"  DISCOVER (Map) --> ASSESS (Standards) --> ATTACK (Red Team) --> CONTROL (Guardrails)")
    print(f"  --> OBSERVE (Telemetry) --> EVIDENCE (Audit Ledger) --> VALIDATE (Independent Assurance)\n")
    print(f"  {Colors.GREEN}✓{Colors.RESET} Full crosswalk available at: framework/architecture/TriSuElla-Unified-Crosswalk-Matrix.md")
    return 0


def resolve_target_dir(target_arg: str = None) -> Path:
    """Resolves target directory intelligently, handling executions from subdirectories."""
    if target_arg:
        return Path(target_arg).resolve()
    cwd = Path.cwd().resolve()
    script_dir = Path(__file__).resolve().parent
    if cwd == script_dir:
        # Default to repo root if invoked from solution/cli without explicit dir
        return find_framework_root()
    return cwd


def main():
    print_banner()
    if len(sys.argv) == 1 or (len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help")):
        print_usage_guide()
        sys.exit(0)

    parser = argparse.ArgumentParser(
        description=f"OWASP TriSuElla-AIDLCA Policy Gate Validator v{VERSION}",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="Verify repository artifacts and templates")
    check_parser.add_argument("path", nargs="?", default=None, help="Root directory (default: autodetected framework root)")
    check_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Root directory (default: autodetected framework root)")

    audit_parser = subparsers.add_parser("audit", help="Audit for blocking security vulnerabilities and ZTC violations")
    audit_parser.add_argument("path", nargs="?", default=None, help="Target directory to audit (default: current workspace)")
    audit_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Target directory to audit (default: current workspace)")
    audit_parser.add_argument("--sarif", default=None, help="File path to write OASIS SARIF report")

    shadow_parser = subparsers.add_parser("shadow", help="Audit for Shadow AI, undeclared models, and AI-BoM discrepancies")
    shadow_parser.add_argument("path", nargs="?", default=None, help="Target directory to audit (default: current workspace)")
    shadow_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Target directory to audit (default: current workspace)")
    shadow_parser.add_argument("--sarif", default=None, help="File path to write OASIS SARIF report")

    oss_parser = subparsers.add_parser("oss", help="Audit Open Source Security (OSS) & supply chain integrity")
    oss_parser.add_argument("path", nargs="?", default=None, help="Target directory to audit (default: current workspace)")
    oss_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Target directory to audit (default: current workspace)")
    oss_parser.add_argument("--sarif", default=None, help="File path to write OASIS SARIF report")

    init_parser = subparsers.add_parser("init", help="Scaffold TriSuElla templates into target directory")
    init_parser.add_argument("target_pos", nargs="?", default=None, help="Target repository directory to initialize")
    init_parser.add_argument("--target", "--dir", dest="target", default=None, help="Target repository directory to initialize")
    init_parser.add_argument("--framework-dir", default=None, help="Path to TriSuElla framework root (default: autodetected)")
    init_parser.add_argument("--force", action="store_true", help="Overwrite files that already exist (default: refuse)")

    bom_parser = subparsers.add_parser("bom", help="Generate CycloneDX AI v1.6 AI-BoM")
    bom_parser.add_argument("path", nargs="?", default=None, help="Root directory (default: autodetected framework root)")
    bom_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Root directory (default: autodetected framework root)")
    bom_parser.add_argument("--output", default="ai-bom.json", help="Path to write AI-BoM JSON")

    rules_parser = subparsers.add_parser("rules", help="Validate rule identifiers and master rules file")
    rules_parser.add_argument("path", nargs="?", default=None, help="Root directory (default: autodetected framework root)")
    rules_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Root directory (default: autodetected framework root)")

    matrix_parser = subparsers.add_parser("matrix", help="Display Unified Crosswalk & Lens Evaluation Matrix")
    matrix_parser.add_argument("path", nargs="?", default=None, help="Root directory (default: autodetected framework root)")
    matrix_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Root directory (default: autodetected framework root)")

    map_parser = subparsers.add_parser("map", help="Rule-to-enforcement map: which framework rules the scanner actually enforces")
    map_parser.add_argument("path", nargs="?", default=None, help="Root directory (default: autodetected repo root)")
    map_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Root directory (default: autodetected repo root)")
    map_parser.add_argument("--write", action="store_true", help="Write framework/rules/ENFORCEMENT-MAP.md")
    map_parser.add_argument("--output", default=None, help="Write the map to this path instead")
    map_parser.add_argument("--check", action="store_true", help="Exit 1 if the committed map is stale")

    for _p in (audit_parser, shadow_parser, oss_parser):
        _p.add_argument("--ocsf", default=None, metavar="FILE",
                        help="File path to write OCSF 1.10 Detection Finding events (JSON Lines)")
        _p.add_argument("--policy-dir", default=None, metavar="DIR",
                        help="Read trisuella.config.yaml and trisuella.waivers.json from DIR (for example a "
                             "checkout of the base branch) instead of the scanned tree")
    for _p in (audit_parser, shadow_parser):
        _p.add_argument("--exclude-dir", action="append", default=[], metavar="NAME",
                        help="Additional directory name to skip (repeatable). 'tests' is scanned by default.")

    args = parser.parse_args()
    policy_dir = None
    if getattr(args, "policy_dir", None):
        policy_dir = Path(args.policy_dir).resolve()
        if not policy_dir.is_dir():
            # Fail closed: a missing base-branch checkout must not fall back to the PR's own policy.
            print(f"{Colors.RED}[!] --policy-dir {args.policy_dir} is not a directory; refusing to run{Colors.RESET}")
            sys.exit(2)

    if args.command == "check":
        chosen_dir = args.dir or args.path
        sys.exit(cmd_check(Path(chosen_dir) if chosen_dir else None))
    elif args.command == "audit":
        chosen_dir = args.dir or args.path
        target = resolve_target_dir(chosen_dir)
        sys.exit(cmd_audit(find_framework_root(), target_dir=target, sarif_file=args.sarif, extra_exclude=args.exclude_dir, ocsf_file=args.ocsf,
                         policy_dir=policy_dir))
    elif args.command == "shadow":
        chosen_dir = args.dir or args.path
        target = resolve_target_dir(chosen_dir)
        sys.exit(cmd_shadow(find_framework_root(), target_dir=target, sarif_file=args.sarif, extra_exclude=args.exclude_dir, ocsf_file=args.ocsf,
                         policy_dir=policy_dir))
    elif args.command == "oss":
        chosen_dir = args.dir or args.path
        target = resolve_target_dir(chosen_dir)
        sys.exit(cmd_oss(find_framework_root(), target_dir=target, sarif_file=args.sarif, ocsf_file=args.ocsf,
                         policy_dir=policy_dir))
    elif args.command == "init":
        chosen_target = args.target or args.target_pos or "."
        fw_dir = Path(args.framework_dir) if args.framework_dir else find_framework_root()
        sys.exit(cmd_init(Path(chosen_target).resolve(), fw_dir, force=args.force))
    elif args.command == "bom":
        chosen_dir = args.dir or args.path
        sys.exit(cmd_bom(Path(chosen_dir) if chosen_dir else None, output_file=args.output))
    elif args.command == "rules":
        chosen_dir = args.dir or args.path
        sys.exit(cmd_rules(Path(chosen_dir) if chosen_dir else None))
    elif args.command == "map":
        chosen_dir = args.dir or args.path
        sys.exit(cmd_map(Path(chosen_dir) if chosen_dir else None,
                         output_file=args.output, write=args.write, check=args.check))
    elif args.command == "matrix":
        chosen_dir = args.dir or args.path
        sys.exit(cmd_matrix(Path(chosen_dir) if chosen_dir else None))


if __name__ == "__main__":
    main()
