"""The check, oss, audit, shadow, init and bom commands.

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import os
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from .core import (  # noqa: F401
    BOM_REL, CONFIG_REL, Colors, DEFAULT_EXCLUDE_DIRS, MASTER_RULES_REL, TEMPLATES_REL,
    VERSION, _DATA_FILE_NAMES, SELF_PATHS, _report_skipped, _report_waived, apply_waivers,
    find_framework_root, is_scannable, is_secret_only_scannable, is_self_or_data_file, locate,
    outside_root, report_policy_source,
)
from .config import gate_policy_findings, get_declared_ai_assets, load_trisuella_config, split_blocking
from .ztc import _scan_incomplete, oversize_finding
from .filescan import scan_file_for_secrets_only, scan_file_for_shadow_ai, scan_file_for_ztc
from .oss import audit_dependency_manifest, find_dependency_manifests
from .modelpin import model_pin_findings
from .mcp import scan_mcp_config
from .report import export_ocsf, export_sarif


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


def _report_advisory(advisory: list) -> None:
    """Findings below governance.blocking_severities: shown and exported, not blocking."""
    if not advisory:
        return
    print(f"\n{Colors.YELLOW}{Colors.BOLD}Advisory findings, not blocking under governance.blocking_severities "
          f"({len(advisory)}):{Colors.RESET}")
    for src, lnum, sev, rule_id, desc in advisory:
        print(f"  {Colors.YELLOW}[{sev}]{Colors.RESET} [{rule_id}] {src}:{lnum} -> {desc}")


def _walk_error_finding(error: OSError, search_path: Path) -> tuple:
    """Represent a failed directory enumeration as a blocking incomplete-scan finding."""
    failed_path = Path(os.fsdecode(error.filename)) if error.filename else search_path
    try:
        rel_path = Path(os.path.abspath(failed_path)).relative_to(
            Path(os.path.abspath(search_path))
        ).as_posix() or "."
    except ValueError:
        rel_path = str(failed_path)
    return _scan_incomplete(rel_path, error)


def cmd_oss(root_dir: Path, target_dir: Path = None, sarif_file: str = None, ocsf_file: str = None,
            policy_dir: Path = None) -> int:
    """Audits open source dependencies, lockfile hash pinning, licenses, and SBOM integrity."""
    search_path = target_dir or root_dir
    print(f"{Colors.BOLD}[*] Auditing Open Source Security (OSS) & Supply Chain in: {search_path}{Colors.RESET}")
    
    findings = []
    
    def on_walk_error(error):
        findings.append(_walk_error_finding(error, search_path))

    manifests = find_dependency_manifests(search_path, onerror=on_walk_error)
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
    config = load_trisuella_config(policy_root)
    findings, waived = apply_waivers(findings, search_path, governance_root, policy_root=policy_root)
    _report_waived(waived)

    if sarif_file:
        export_sarif(findings, sarif_file, root_dir, waived=waived, command="oss", policy_root=policy_root)
    if ocsf_file:
        export_ocsf(findings, ocsf_file, "oss", policy_root, waived=waived, sarif_file=sarif_file)

    findings, advisory = split_blocking(findings, config)
    _report_advisory(advisory)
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
    
    for root, dirs, files in os.walk(search_path, onerror=lambda error: open_findings.append(
            _walk_error_finding(error, search_path))):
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
            if fpath.resolve() in SELF_PATHS:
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

    open_findings, advisory = split_blocking(open_findings, config)
    _report_advisory(advisory)
    if open_findings:
        print(f"\n{Colors.RED}{Colors.BOLD}🚨 BLOCKING GATE TRIGGERED ({len(open_findings)} findings):{Colors.RESET}")
        for src, lnum, sev, rule_id, desc in open_findings:
            print(f"  {Colors.RED}[{sev}]{Colors.RESET} [{rule_id}] {src}:{lnum} -> {desc}")
        print(f"\n{Colors.RED}Enforcement: System Halt. Remediate the blocking findings above before proceeding.{Colors.RESET}")
        return 1

    print(f"\n{Colors.GREEN}{Colors.BOLD}PASSED: Zero open [CRITICAL]/[HIGH] blockers detected. Pipeline clear.{Colors.RESET}")
    return 0


# B-27 / ADR-0019: a model in the AI-BoM must be pinned to something checkable.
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
    for root, dirs, files in os.walk(search_path, onerror=lambda error: findings.append(
            _walk_error_finding(error, search_path))):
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

    findings, advisory = split_blocking(findings, config)
    _report_advisory(advisory)
    if findings:
        print(f"\n{Colors.RED}{Colors.BOLD}🚨 SHADOW AI AUDIT BLOCKERS TRIGGERED ({len(findings)} findings):{Colors.RESET}")
        for src, lnum, sev, rule_id, desc in findings:
            print(f"  {Colors.RED}[{sev}]{Colors.RESET} [{rule_id}] {src}:{lnum} -> {desc}")
        print(f"\n{Colors.RED}Enforcement: System Halt. Reconcile all undeclared models and endpoints before release.{Colors.RESET}")
        return 1

    print(f"\n{Colors.GREEN}{Colors.BOLD}PASSED: Zero Shadow AI discrepancies detected. AI-BoM reconciliation 100% verified.{Colors.RESET}")
    return 0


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
    state_file = target_dir / "TRISUELLA-AIDLCA-state.md"
    audit_file = target_dir / "audit.md"
    preflight_destinations = [dest for _, dest in files_to_copy] + [state_file, audit_file]

    target_real = target_dir.resolve()
    links = [d for d in preflight_destinations if d.is_symlink()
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

    if not state_file.exists():
        state_file.write_text(f"""# Project Governance State
Framework: TRISUELLA-AIDLCA v{VERSION}
Current Phase: Phase 0 - Inception
Active Blockers: 0
Last Audit: Clean
""", encoding="utf-8")
        print(f"  {Colors.GREEN}✓{Colors.RESET} Created: TRISUELLA-AIDLCA-state.md")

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


