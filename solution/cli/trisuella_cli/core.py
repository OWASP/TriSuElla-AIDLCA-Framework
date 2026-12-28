"""Shared layout, file selection, secret patterns, waivers and gate-policy helpers.

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import sys
import json
import re
import fnmatch
from datetime import datetime, timezone, date, timedelta
from pathlib import Path

# Ensure UTF-8 output encoding for cross-platform compatibility
if sys.stdout.encoding != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

from ._version import VERSION  # single source of the version (ADR-0023)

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
# The scanner skips its own code by real path (not by file name): the shim and every module of this package.
PACKAGE_DIR = Path(__file__).resolve().parent
CLI_DIR = PACKAGE_DIR.parent
SELF_PATHS = frozenset([(CLI_DIR / "trisu_validator.py").resolve()]
                       + [p.resolve() for p in PACKAGE_DIR.glob("*.py")])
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
        if fpath.resolve() in SELF_PATHS:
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

# Keys issued by AI providers. A match is both undeclared AI use (TRISU-SHADOW-01) and a leaked
# credential (TRISU-ZTC-03, which cannot be waived).
SHADOW_KEY_PATTERNS = [
    (re.compile(r"""\bsk-(?:(?:proj|svcacct)-[a-zA-Z0-9_\-]{24,}|[a-zA-Z0-9]{24,}\b)"""), "OpenAI Secret Key"),
    (re.compile(r"""\bsk-ant-[a-zA-Z0-9_\-]{24,}\b"""), "Anthropic API Key"),
    (re.compile(r"""\bAIzaSy[a-zA-Z0-9_\-]{33}\b"""), "Google AI API Key"),
    (re.compile(r"""\bhf_[a-zA-Z0-9]{34}\b"""), "HuggingFace Access Token"),
    (re.compile(r"""\bgsk_[a-zA-Z0-9]{40,}\b"""), "Groq API Key"),
]


def is_secret_only_scannable(fname: str) -> bool:
    return fname.lower().endswith(SECRET_ONLY_SUFFIXES)


_PLACEHOLDER_RUN = re.compile(r"(.)\1{11,}")


def is_placeholder(matched: str) -> bool:
    """Documentation placeholders such as sk-proj-xxxxxxxxxxxxxxxx: a run of 12+ identical characters."""
    return bool(_PLACEHOLDER_RUN.search(matched))


# TRISU-ZTC-03: a password written into code or config. ZTC-03 cannot be waived, so this check
# is deliberately narrow: the name must end in password/passwd/pwd/passphrase, the value must be
# quoted (unquoted only in .env files), 8+ characters with no spaces, mix letters with digits or
# symbols, and must not look like a reference, an environment-variable name or a placeholder.
_PASSWORD_NAME = r"(?P<name>[A-Za-z0-9_\-]*(?:password|passwd|pwd|passphrase))"
_PASSWORD_QUOTED = re.compile(r"""(?<![\w\-])["']?""" + _PASSWORD_NAME
                              + r"""["']?\s*(?::=|[:=])\s*(?P<q>["'])(?P<val>[^"'\s]{8,})(?P=q)""", re.IGNORECASE)
_PASSWORD_DOTENV = re.compile(r"""^\s*(?:export\s+)?""" + _PASSWORD_NAME
                              + r"""\s*=\s*(?P<val>[^\s'"#]{8,})\s*(?:#.*)?$""", re.IGNORECASE)
_PASSWORD_PLACEHOLDER_WORDS = ("password", "passwd", "changeme", "change_me", "change-me", "example", "placeholder",
                               "your_", "your-", "yourpass", "dummy", "redacted", "sample", "notreal", "not_real",
                               "fake", "xxxx", "****", "todo", "secret", "test", "demo")
_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")


def _looks_like_password_value(val: str) -> bool:
    low = val.lower()
    if is_placeholder(val) or _ENV_NAME.match(val):
        return False
    if val.startswith(("$", "%", "{", "<", "/", "./", "~", "#{")) or "://" in val:
        return False
    if any(ref in val for ref in ("${", "{{", "%(")) or any(w in low for w in _PASSWORD_PLACEHOLDER_WORDS):
        return False
    has_letter = any(c.isalpha() for c in val)
    has_other = any(c.isdigit() or not c.isalnum() for c in val)
    return has_letter and has_other


def password_literal(line: str, dotenv: bool = False):
    """The matched text of a hardcoded password on `line`, or None."""
    for pattern in ((_PASSWORD_QUOTED, _PASSWORD_DOTENV) if dotenv else (_PASSWORD_QUOTED,)):
        for m in pattern.finditer(line):
            if _looks_like_password_value(m.group("val")):
                return m.group(0)
    return None


def is_dotenv(fname: str) -> bool:
    low = fname.lower()
    return low.startswith(".env") or low.endswith(".env")


def redacted(desc: str) -> str:
    """Finding text for a sensitive match: nothing derived from the value.

    A hash, even a truncated one, would let anyone who reads a CI log test guesses against it.
    """
    return f"{desc} (value redacted)"


_URL_USERINFO = re.compile(r"(://)[^/\s]+@")
# Masking is wider than detection: hiding too much costs nothing, printing a credential does.
_CREDENTIAL_ASSIGNMENT = re.compile(
    r"""(?P<key>(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key)[A-Za-z0-9_\-]*"""
    r"""["']?\s*(?::=|[:=])\s*)(?P<val>"[^"]*"|'[^']*'|[^\s"'&;,)}\]]+)""", re.IGNORECASE)


def mask_secrets(text: str) -> str:
    """`text` with anything credential-shaped replaced, for findings that quote part of a file."""
    text = _URL_USERINFO.sub(r"\1***@", text)
    for pattern, _desc in SECRET_PATTERNS + SHADOW_KEY_PATTERNS:
        text = pattern.sub("***", text)
    return _CREDENTIAL_ASSIGNMENT.sub(lambda m: m.group("key") + "***", text)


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

    for p in [CLI_DIR] + list(CLI_DIR.parents):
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

