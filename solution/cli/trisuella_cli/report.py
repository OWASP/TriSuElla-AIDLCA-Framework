"""SARIF 2.1.0 and OCSF 1.10.0 export.

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import json
import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .core import CONFIG_REL, Colors, VERSION, WAIVERS_FILE, locate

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


