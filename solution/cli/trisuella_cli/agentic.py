"""LLM and agentic application checks (ADR-0022).

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import re
import ast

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


