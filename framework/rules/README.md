# 🔱 TriSuElla-AIDLCA Secure Development Framework
> **Version**: 3.4.0 | **Status**: Rules documented; the CLI gate enforces 27 of 237 rules ([enforcement map](ENFORCEMENT-MAP.md)) | **Checks**: 338 | **Rules**: 237 | **Domain Families**: 33  
> **Author**: [Bhaskar Puppala (PATEL)](https://www.linkedin.com/in/bhaskerkpatel/)  
> **AI-Driven. Policy-Governed. Trustworthy by Design.**

**TriSuElla** is the foundational governance framework for AI-driven development. It ensures that AI agents operate within secure, compliant, and human-aligned boundaries across the entire software lifecycle.

---

## 📈 Rule documentation status (v3.4.0)

All 33 families have documented rules. Documented is not enforced: the scanner detects **27 of 237 rules (11.4%)**, and the rest are enforced by process. See the [enforcement map](ENFORCEMENT-MAP.md) for the per-rule status.

| Domain & Invariant Category | Rule Count | Scope & Standards | Rules documented |
| :--- | :---: | :--- | :---: |
| **System Security Baseline (`TRISU-BASE`)** | 15 | OWASP Top 10:2025, API security, encryption | All |
| **AI & Agentic Security (`TRISU-SEC`)** | 22 | OWASP Top 10 for LLM Applications (2025 Standard), OWASP Top 10 for Agentic Applications 2026, Video KYC | All |
| **Data Literacy & Integrity (`TRISU-DLIT`)** | 8 | Provenance attestation, vector retrieval ACL, air-gap PII defense | All |
| **Shadow AI & Model Discovery (`TRISU-SHADOW`)**| 6 | AST & regex scan, AI-BOM reconciliation, Gateway bypass gate | All |
| **Core GRC & ISMS (`TRISU-SOC2`/`ISMS`)** | 8 | SOC 2 Type II (CC6.1..CC8.1), ISO/IEC 27001:2022 ISMS Controls | All |
| **AI Risk Management (`TRISU-AIRMF`)** | 6 | NIST AI RMF 1.0 (Govern, Map, Measure, Manage), GenAI Profile | All |
| **Full-Spectrum AppSec (`TRISU-API`/`MOB`/`WEB`)**| 11 | OWASP API Security Top 10, Mobile Top 10, ASVS 5.0, CWE, CISA KEV | All |
| **Zero Trust Architecture & Code (`TRISU-TRUST`/`ZTC`)** | 22 | CISA ZT Model, NIST SP 800-207, 8 in-code AST invariants | All |
| **Sensitive Data Security (`TRISU-DATA`)** | 10 | DPDPA (India), GDPR, HIPAA, L0–L4 Classification | All |
| **Infrastructure & NTP Integrity (`TRISU-INFRA`)** | 16 | CIS Benchmarks, Cosign/SLSA container gates, NTP sync | All |
| **Cloud & Multi-Cloud CSPM (`TRISU-CLOUD`/`CSPM`)** | 24 | 14 CSPM controls across AWS, Azure, GCP, Alibaba, OCI | All |
| **Privacy, Secure & Safety by Design (`TRISU-DESIGN`)** | 10 | Art. 25 GDPR, NIST SSDF, Privacy-by-Default | All |
| **Regulatory & BFSI Compliance (`TRISU-COMP`/`ISO-IND`)**| 41 | India BFSI (CERT-In 6h), DPDPA, PCI-DSS v4, HIPAA, SOC 2 | All |
| **Property-Based Testing (`TRISU-TEST`)** | 10 | Hypothesis, fast-check, proptest invariant verification | All |
| **Model Context Protocol Security (`TRISU-MCP`)** | 6 | MCP Schema Sanitization, Recursion Bounds, HITL | All |
| **EU AI Act High-Risk Compliance (`TRISU-EUAI`)** | 7 | EU Regulation 2024/1689 (Articles 9–15, CE Gate) | All |
| **Agentic Identity & Delegation (`TRISU-AIAM`)** | 5 | RFC 8693 Token Exchange, SPIFFE/mTLS, Ephemeral Keys | All |
| **Open Source & Supply Chain Security (`TRISU-OSS`)** | 6 | Lockfile hash pinning, license scan, CycloneDX AI v1.6 | All |
| **TOTAL INVARIANTS & POLICIES** | **237 Rules / 338 Checks** | **All documented in the master rules; 27 enforced by the CLI** | **All** |

---

## 🚦 TriSuElla Severity Scale
Every rule in this framework is assigned a severity rating based on its risk-first impact:
*   `[CRITICAL]`: Immediate risk of systemic compromise or data breach. **Atomic/Blocking**.
*   `[HIGH]`: Significant risk of exploitation or non-compliance. Must be resolved within the phase.
*   `[MEDIUM]`: Moderate risk; best practice or deferred hardening.
*   `[LOW]`: Minor optimization or UI/UX hygiene.

---

## 🏗️ The Three Pillars
1.  🔴 **SISU (Execution & Intelligence)**: Intelligent, resilient execution of development tasks.
2.  🔵 **TILLIT (Trust, Security & Compliance)**: Zero Trust governance and regulatory alignment.
3.  🟢 **DUGNAD (Collaboration & Orchestration)**: Multi-agent and human-in-the-loop coordination.

---

## 🛡️ Risk-First AI Security (The 3-Layer Model)
We prioritize security investment where the actual financial and operational loss occurs:

```mermaid
graph TD
    subgraph "Three-Layer Risk-First AI Security Model"
    L1["<b>Layer 1: Cyber Residual Risk Floor</b><br/>(70% Loss Impact - Foundation)"]
    L2["<b>Layer 2: Fundamental AI/App Security</b><br/>(20% Loss Impact - AI-Native)"]
    L3["<b>Layer 3: Technical & Operational Governance</b><br/>(10% Loss Impact - Lifecycle)"]
    
    L1 --> L2
    L1 --> L3
    L2 --> L3
    
    style L1 fill:#ff9966,stroke:#333,stroke-width:2px,color:#000
    style L2 fill:#66ccff,stroke:#333,stroke-width:2px,color:#000
    style L3 fill:#99ff66,stroke:#333,stroke-width:2px,color:#000
    end
```

### 🏗️ The Financial Architecture of the 3-Layer Model
The model is based on the insight that AI systems don't exist in a vacuum; they sit on top of legacy infrastructure and under a governance umbrella.

| Layer | Focus | Est. Loss Impact | Why the "Next Dollar" belongs here: |
| :--- | :--- | :--- | :--- |
| **Layer 1: Cyber Residual Risk Floor** | Fundamentals: Identity (IAM), Cloud Posture, Patching, Endpoint Security. | **~70%** | **The Baseline:** Even if your LLM is perfectly secure, if an attacker steals the API key because of a misconfigured S3 bucket or an unpatched server, the AI system is compromised. This is where 70% of actual loss occurs in the real world. |
| **Layer 2: AI / App Security** | AI-Native Risks: Prompt Injection, Tool-use boundaries, Agent Sandboxing, Semantic WAFs. | **~20%** | **The New Surface:** This is the layer of "Prompt Injection" and "Excessive Agency." While high-profile, it accounts for a smaller fraction of total financial loss than Layer 1, but it requires specialized, AI-native security tools. |
| **Layer 3: Technical & Operational Governance** | Lifecycle & Oversight: NI-IAM, AI-BoM, Policy-as-Code, Human-in-the-Loop, Audit. | **~10%** | **The Long Game:** This layer manages the "silent failures"—model drift, compliance fines, and operational overreach. It is the cheapest to implement but the most critical for long-term legal and regulatory survival. |

---

## 🚀 Quick Setup (30 Seconds)

### Option A: Turnkey Zero-Setup Scaffolding
From the repository root:
```bash
# Windows
.\solution\cli\trisu.cmd init --target /path/to/my-repo

# Linux / macOS / Git Bash
./solution/cli/trisu init --target /path/to/my-repo

# Global CLI (via pip install -e solution/cli)
trisu init --target /path/to/my-repo
```
This automatically scaffolds `.cursorrules`, `CLAUDE.md`, `.windsurfrules`, `.github/copilot-instructions.md`, `trisuella.config.yaml`, and the PR verification gate (`.github/workflows/trisuella-gate.yml`).

### Option B: Direct AI Assistant Instruction
1.  **Activate**: Tell your AI assistant (Cursor, Claude, Copilot, Windsurf):
    > *"Follow the TRISUELLA-AIDLCA v3.0 workflow defined in framework/rules/workflow/core-workflow.md"*
2.  **Initialize**: Describe what you want to build. The framework handles the rest.
3.  **Enforce**: All code generated is automatically audited against the 20-item **Security Review Checklist** and 338 consolidated invariants.

---

## 📚 Documentation & Key References
*   📖 **[Master Rules & Checks Reference (338 Checks, 237 Rules)](TRISUELLA_MASTER_RULES_AND_CHECKS.md)**
*   🏛️ **[Unified Architecture Blueprint (9 Solution Layers)](../architecture/Unified-Trust-Risk-Compliance-Architecture.md)**
*   🌐 **[Multi-Standard Crosswalk Matrix](../architecture/TriSuElla-Unified-Crosswalk-Matrix.md)**
*   📘 **[Framework Usage Guide (v3.4.0)](../../solution/docs/Usage-Guide.md)**
*   📜 **[Complete Rule Directory & Detailed Guide](FULL_README.md)**
*   🏛️ **[Framework Charter & Philosophy](CHARTER.md)**
*   🛡️ **[Zero Trust Code (TRISU-ZTC)](rule-details/extensions/security/zero-trust/zero-trust-code.md)**
*   📦 **[Open Source Security & Supply Chain (TRISU-OSS)](rule-details/extensions/security/oss/open-source-security.md)**
*   ☁️ **[Multi-Cloud CSPM Architecture (TRISU-CSPM)](rule-details/extensions/security/cloud-security/cloud-security.md)**
*   🔌 **[Model Context Protocol Security (TRISU-MCP)](rule-details/extensions/security/ai-agentic/mcp-security.md)**
*   🇪🇺 **[EU AI Act High-Risk Compliance (TRISU-EUAI)](rule-details/extensions/compliance/compliance-eu-ai-act.md)**
*   🔑 **[Agentic Identity & Delegation (TRISU-AIAM)](rule-details/extensions/security/zero-trust/agentic-iam.md)**
*   🏢 **[SOC 2 & ISO 27001 ISMS Compliance](rule-details/extensions/compliance/compliance-soc2-iso27001.md)**
*   🤖 **[NIST AI RMF 1.0 & GenAI Profile](rule-details/extensions/compliance/compliance-nist-ai-rmf.md)**
*   🎯 **[Full-Spectrum AppSec Suite (API, Mobile, Web)](rule-details/extensions/security/baseline/owasp-full-spectrum-appsec.md)**
*   🛠️ **[Validator CLI Manual (`trisu`)](../../solution/cli/README.md)**
*   🤝 **[Multi-Agent System & Protocol (solution/agents)](../../solution/agents/README.md)**

---

*v3.4.0 — Continuous Trust & Assurance for Digital and AI Systems. Built for the era of Agentic Autonomy.*

