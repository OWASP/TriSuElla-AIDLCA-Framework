"""Zero Trust Code AST checks (TRISU-ZTC-*), scan limits and the incomplete-scan finding.

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import re
import ast
from pathlib import Path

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


