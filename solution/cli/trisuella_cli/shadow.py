"""Shadow AI detection: known libraries, endpoints and key patterns.

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import re
import ast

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


