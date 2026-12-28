"""Per-file scan entry points used by `trisu audit` and `trisu shadow`.

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import re
import ast
from pathlib import Path

from .core import (SECRET_PATTERNS, SENSITIVE_RULES, _strip_inline_comment, is_dotenv, is_placeholder,
                   password_literal, redacted)
from .ztc import ASTSecurityScanner, AST_COVERED_PATTERNS, _scan_incomplete
from .agentic import AgenticCodeScanner
from .shadow import SHADOW_ENDPOINT_PATTERNS, SHADOW_KEY_PATTERNS, ShadowAIScanner


# TRISU-ZTC-07: child_process bound to another name. `const cp = require('child_process')` or
# `import * as cp from 'node:child_process'` makes `cp.exec(...)` a shell call; destructuring
# (`const { exec: run } = require('child_process')`) makes the bare name one. execFile and spawn
# take an argument list and are not reported.
_CP_MODULE = r"""['"](?:node:)?child_process['"]"""
_CP_NAMESPACE = (
    re.compile(r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*""" + _CP_MODULE + r"""\s*\)"""),
    re.compile(r"""\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s+""" + _CP_MODULE),
    re.compile(r"""\bimport\s+([A-Za-z_$][\w$]*)\s+from\s+""" + _CP_MODULE),
)
_CP_DESTRUCTURE = (
    re.compile(r"""\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\s*\(\s*""" + _CP_MODULE + r"""\s*\)"""),
    re.compile(r"""\bimport\s*\{([^}]*)\}\s*from\s+""" + _CP_MODULE),
)
_CP_SHELL_FUNCS = ("exec", "execSync")


def child_process_aliases(text: str):
    """Names bound to the child_process module, and local names bound to its exec functions."""
    modules, funcs = set(), set()
    for pattern in _CP_NAMESPACE:
        modules.update(m.group(1) for m in pattern.finditer(text))
    for pattern in _CP_DESTRUCTURE:
        for m in pattern.finditer(text):
            for part in m.group(1).split(","):
                bits = re.split(r"\s*(?::|\bas\b)\s*", part.strip())
                if bits and bits[0] in _CP_SHELL_FUNCS:
                    funcs.add(bits[-1] if len(bits) > 1 and bits[-1] else bits[0])
    modules.discard("child_process")  # the literal name has its own pattern
    return modules, funcs


def child_process_alias_patterns(text: str) -> list:
    """Per-file ZTC-07 patterns for the aliases found in `text` (empty for most files)."""
    if "child_process" not in text:
        return []
    modules, funcs = child_process_aliases(text)
    patterns = []
    for name in sorted(modules):
        patterns.append((re.compile(r"(?<![\w$.])" + re.escape(name) + r"\s*\.\s*exec(?:Sync)?\s*\("),
                         "CRITICAL", "TRISU-ZTC-07", f"Shell Command Execution (child_process.exec as {name})"))
    for name in sorted(funcs):
        patterns.append((re.compile(r"(?<![\w$.])" + re.escape(name) + r"\s*\("),
                         "CRITICAL", "TRISU-ZTC-07", f"Shell Command Execution (child_process exec as {name})"))
    return patterns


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
        (re.compile(r"""\brequire\s*\(\s*['"](?:node:)?child_process['"]\s*\)\s*\.\s*exec(?:Sync)?\s*\("""), "CRITICAL", "TRISU-ZTC-07", "Shell Command Execution (require('child_process').exec)"),
        
        # TRISU-ZTC-08: Autonomous Agent Tool Dispatch Confinement
        (re.compile(r"""\bexecute_tool_dynamically\s*\("""), "CRITICAL", "TRISU-ZTC-08", "Unconstrained Dynamic Tool Execution in Agent"),

        # TRISU-DLIT-02: Production Data Air-Gap & PII Ingestion Defense
        (re.compile(r"""\b[2-9]\d{3}\s\d{4}\s\d{4}\b"""), "CRITICAL", "TRISU-DLIT-02", "Unmasked Production Aadhaar Number in Non-Prod File"),
        (re.compile(r"""\b\d{3}-\d{2}-\d{4}\b"""), "CRITICAL", "TRISU-DLIT-02", "Unmasked Production SSN Pattern in Non-Prod File"),
        (re.compile(r"""\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b"""), "CRITICAL", "TRISU-DLIT-02", "Unmasked Payment Card (PAN) in Non-Prod File"),
    ]
    ztc_patterns.extend(
        (pattern, "CRITICAL", "TRISU-ZTC-03", f"Exposed {key_name}")
        for pattern, key_name in SHADOW_KEY_PATTERNS
    )

    try:
        text = fpath.read_text(encoding="utf-8", errors="ignore")
        if not ast_parsed:
            ztc_patterns = ztc_patterns + child_process_alias_patterns(text)
        dotenv = is_dotenv(fpath.name)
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
                        msg = redacted(desc) if sensitive else desc
                        findings.append((rel_path, idx, sev, rule_id, msg))
            # TRISU-ZTC-03: hardcoded password (raw line: a commented-out password still leaks)
            pw = password_literal(line, dotenv)
            if pw and not any(f[0] == rel_path and f[1] == idx and f[3] == "TRISU-ZTC-03" for f in findings):
                findings.append((rel_path, idx, "CRITICAL", "TRISU-ZTC-03", redacted("Hardcoded Password Literal")))
    except OSError as err:
        findings.append(_scan_incomplete(rel_path, err))

    return findings


def scan_file_for_secrets_only(fpath: Path, root_dir: Path) -> list:
    """Credential patterns only, on every raw line. Used for prose/data files and for
    governance data files that skip the code rules (ADR-0012, threat model TM-01..03)."""
    findings = []
    rel_path = str(fpath.relative_to(root_dir)) if fpath.is_relative_to(root_dir) else str(fpath)
    secret_patterns = SECRET_PATTERNS + [
        (pattern, f"Exposed {key_name}") for pattern, key_name in SHADOW_KEY_PATTERNS
    ]
    # Streamed line by line, so a large lockfile or data file is checked without loading it whole.
    try:
        with fpath.open("r", encoding="utf-8", errors="ignore") as handle:
            for idx, line in enumerate(handle, 1):
                for pattern, desc in secret_patterns:
                    m = pattern.search(line)
                    if m and not is_placeholder(m.group(0)):
                        findings.append((rel_path, idx, "CRITICAL", "TRISU-ZTC-03", redacted(desc)))
                pw = password_literal(line, is_dotenv(fpath.name))
                if pw:
                    findings.append((rel_path, idx, "CRITICAL", "TRISU-ZTC-03",
                                     redacted("Hardcoded Password Literal")))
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
                if m and not is_placeholder(m.group(0)):
                    findings.append((
                        rel_path,
                        idx,
                        "CRITICAL",
                        "TRISU-SHADOW-01",
                        redacted(f"Shadow AI Ambient Credential Ingestion: {key_name} detected in source")
                    ))
                    findings.append((
                        rel_path,
                        idx,
                        "CRITICAL",
                        "TRISU-ZTC-03",
                        redacted(f"Exposed {key_name}")
                    ))
    except OSError as err:
        findings.append(_scan_incomplete(rel_path, err))

    return findings


