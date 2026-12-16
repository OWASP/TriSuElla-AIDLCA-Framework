"""Per-file scan entry points used by `trisu audit` and `trisu shadow`.

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import re
import ast
from pathlib import Path

from .core import SECRET_PATTERNS, SENSITIVE_RULES, _strip_inline_comment, is_placeholder, redacted
from .ztc import ASTSecurityScanner, AST_COVERED_PATTERNS, _scan_incomplete
from .agentic import AgenticCodeScanner
from .shadow import SHADOW_ENDPOINT_PATTERNS, SHADOW_KEY_PATTERNS, ShadowAIScanner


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


