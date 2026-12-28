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


# TRISU-ZTC-01: SQL text built from variables. A literal counts as SQL when it starts with a
# statement keyword; f-strings, + concatenation, % formatting and .format() on it are dynamic.
# Both kinds block at CRITICAL (maintainer decision 2026-12-17). Values filled in only from
# self/cls attributes or ALL_CAPS constants (typically a table name set in code) are "config" and
# get their own message, so triage can tell them from a parameter or local ("input"). Names put
# in safely (see is_safe_identifier below) do not count as filled-in values.
_SQL_START = re.compile(r"^\s*\(?\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH|REPLACE|MERGE|UPSERT|CREATE|DROP|ALTER"
                        r"|TRUNCATE|PRAGMA)\b", re.IGNORECASE)
SQL_EXEC_METHODS = ("execute", "executemany", "executescript")
_CONSTANT_NAME = re.compile(r"^_*[A-Z][A-Z0-9_]*$")


def _sql_literal_text(node) -> str:
    """Leading literal text of a string expression, or '' when it does not start with a literal."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        first = node.values[0] if node.values else None
        return first.value if isinstance(first, ast.Constant) and isinstance(first.value, str) else ""
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _sql_literal_text(node.left)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _sql_literal_text(node.func.value)
    return ""


def _is_static_str(node) -> bool:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _is_static_str(node.left) and _is_static_str(node.right)
    return False


def _filled_values(node) -> list:
    """The non-literal expressions spliced into a string expression."""
    if isinstance(node, ast.JoinedStr):
        return [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _filled_values(node.left) + _filled_values(node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        right = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        return _filled_values(node.left) + list(right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _filled_values(node.func.value) + list(node.args) + [kw.value for kw in node.keywords]
    if isinstance(node, ast.Constant):
        return []
    return [node]


def _is_config_value(node) -> bool:
    """self.table, cls.LIMIT, MAX_ROWS, settings.TABLE_NAME, or a literal number."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Name):
        return bool(_CONSTANT_NAME.match(node.id))
    if isinstance(node, ast.Attribute):
        root = node
        while isinstance(root, ast.Attribute):
            root = root.value
        return (isinstance(root, ast.Name) and root.id in ("self", "cls")) or bool(_CONSTANT_NAME.match(node.attr))
    return False


def _risk(values) -> str:
    return "config" if values and all(_is_config_value(v) for v in values) else "input"


# Safe ways to put a table or column name into SQL text (maintainer decision 2026-12-18,
# following OWASP SQL injection prevention guidance for identifiers):
#   1. the driver's identifier quoting: psycopg2 quote_ident(), Django connection.ops.quote_name(),
#      SQLAlchemy dialect.identifier_preparer.quote()/quote_identifier(). (psycopg sql.SQL(...).format(
#      sql.Identifier(...)) builds a Composed object, not text, so it never reaches this check.)
#   2. a lookup in a fixed set defined in code: TABLES[kind], TABLES.get(kind), ("a", "b")[i]
#   3. a name checked first in the same function: `if name not in ALLOWED: raise ...`,
#      `if not name.isidentifier(): raise ...`, or `assert ...` of the same; for self.attr, every
#      assignment in the class must be one of these (so a constructor argument needs the check).
# Anything else still blocks. Text inside psycopg sql.SQL(...) or SQLAlchemy text(...) is still SQL.
_QUOTE_FUNCS = {"quote_ident", "quote_identifier", "quote_name", "quote_table", "quote_schema", "quote_column"}
_SQL_WRAPPERS = {"SQL", "text"}
_KIND_RANK = {"static": 0, "deferred": 1, "config": 2, "input": 3}


def _call_name(node) -> str:
    f = node.func if isinstance(node, ast.Call) else None
    return f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else "")


def unwrap_sql(node):
    """sql.SQL(f"...") or text(f"...") -> the text expression inside, which is still SQL."""
    while isinstance(node, ast.Call) and _call_name(node) in _SQL_WRAPPERS and len(node.args) == 1 \
            and not node.keywords:
        node = node.args[0]
    return node


def _is_fixed_collection(node) -> bool:
    """A set, tuple, list or dict written in code: ALL_CAPS name, or a literal of string constants."""
    if isinstance(node, ast.Name):
        return bool(_CONSTANT_NAME.match(node.id))
    if isinstance(node, ast.Attribute):
        return bool(_CONSTANT_NAME.match(node.attr))
    if isinstance(node, (ast.Set, ast.Tuple, ast.List)):
        return bool(node.elts) and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts)
    if isinstance(node, ast.Dict):
        return bool(node.keys) and all(isinstance(v, ast.Constant) and isinstance(v.value, str) for v in node.values)
    if isinstance(node, ast.Call) and _call_name(node) in ("frozenset", "set", "tuple") and len(node.args) == 1:
        return _is_fixed_collection(node.args[0])
    return False


def _name_key(node):
    """'table' or 'self.table' for a value a guard can vouch for, else None."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return None


def is_safe_identifier(node, vetted=frozenset()) -> bool:
    """True when the value is a quoted identifier, a fixed-set lookup or a name checked by a guard."""
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.Call):
        name = _call_name(node)
        if name in _QUOTE_FUNCS:
            return True
        if name == "quote" and isinstance(node.func, ast.Attribute) and "preparer" in ast.unparse(node.func.value):
            return True
        if name == "get" and isinstance(node.func, ast.Attribute) and _is_fixed_collection(node.func.value):
            return len(node.args) == 1 or (len(node.args) == 2 and isinstance(node.args[1], ast.Constant))
        return False
    if isinstance(node, ast.Subscript):
        return _is_fixed_collection(node.value)
    key = _name_key(node)
    return key is not None and key in vetted


def guarded_names(test) -> list:
    """Names a failing `if` test vouches for: `x not in ALLOWED`, `not x.isidentifier()`, joined by `or`."""
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        out = []
        for v in test.values:
            names = guarded_names(v)
            if not names:
                return []
            out += names
        return out
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotIn) \
            and _is_fixed_collection(test.comparators[0]) and _name_key(test.left):
        return [_name_key(test.left)]
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Call) \
            and _call_name(test.operand) == "isidentifier" and not test.operand.args \
            and isinstance(test.operand.func, ast.Attribute) and _name_key(test.operand.func.value):
        return [_name_key(test.operand.func.value)]
    return []


def asserted_names(test) -> list:
    """Names an assert vouches for: `x in ALLOWED`, `x.isidentifier()`, joined by `and`."""
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        out = []
        for v in test.values:
            out += asserted_names(v)
        return out
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.In) \
            and _is_fixed_collection(test.comparators[0]) and _name_key(test.left):
        return [_name_key(test.left)]
    if isinstance(test, ast.Call) and _call_name(test) == "isidentifier" and not test.args \
            and isinstance(test.func, ast.Attribute) and _name_key(test.func.value):
        return [_name_key(test.func.value)]
    return []


def sql_build_kind(node, inline: bool = False, classify=_risk):
    """None, "static", "config" or "input" for an expression that may build SQL text.

    Inline arguments to execute() are SQL by position, so an f-string there needs no keyword.
    `classify` turns the filled-in values into a kind; the scanner passes one that knows guards."""
    node = unwrap_sql(node)
    is_sql = bool(_SQL_START.match(_sql_literal_text(node)))
    if isinstance(node, ast.JoinedStr):
        values = _filled_values(node)
        if not values:
            return "static" if is_sql else None
        return classify(values) if (is_sql or inline) else None
    if not is_sql:
        return None
    if _is_static_str(node):
        return "static"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)) or (
            isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"):
        return classify(_filled_values(node))
    return None


class ASTSecurityScanner(ast.NodeVisitor):
    """Hybrid AST parser detecting Zero Trust Code violations in Python source."""
    def __init__(self, filename: str, rel_path: str):
        self.filename = filename
        self.rel_path = rel_path
        self.findings = []
        # ZTC-01: per-scope SQL variables, name -> "dynamic" or "static". Flow-insensitive:
        # the latest assignment seen in source order wins.
        self._sql_scopes = [{}]
        # Names vouched for by a guard or a safe assignment, per scope (see is_safe_identifier).
        self._vetted = [set()]
        self._bound = [set()]  # names a function binds itself (parameters, assignments): they shadow outer ones
        # Per class: whether each self.attr assignment was safe, and findings that wait on that.
        self._classes = []
        self._depth = 0

    def _enter_scope(self, node):
        a = node.args
        bound = {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs}
        bound |= {x.arg for x in (a.vararg, a.kwarg) if x}
        bound |= {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
        self._sql_scopes.append({})
        self._vetted.append(set())
        self._bound.append(bound)
        self._depth += 1
        self.generic_visit(node)
        self._depth -= 1
        self._bound.pop()
        self._vetted.pop()
        self._sql_scopes.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = _enter_scope

    def visit_Module(self, node):
        # A module-level name assigned only string literals in this file (TABLE = "users") is a
        # fixed value in code, unless a function rebinds it with `global`.
        assigned, rebound = {}, set()
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    if isinstance(t, ast.Name):
                        assigned.setdefault(t.id, []).append(stmt.value)
            elif isinstance(stmt, (ast.AnnAssign, ast.AugAssign)) and isinstance(stmt.target, ast.Name):
                assigned.setdefault(stmt.target.id, []).append(getattr(stmt, "value", None) if
                                                               isinstance(stmt, ast.AnnAssign) else None)
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Global, ast.Nonlocal)):
                rebound.update(sub.names)
        self._literal_names = {n for n, vals in assigned.items() if n not in rebound and vals and all(
            isinstance(v, ast.Constant) and isinstance(v.value, str) for v in vals)}
        self._vetted[0].update(self._literal_names)
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        ctx = {"depth": self._depth, "assigns": {}, "pending": []}
        self._classes.append(ctx)
        self.generic_visit(node)
        self._classes.pop()
        ok = {a for a, flags in ctx["assigns"].items() if flags and all(flags)}
        for finding, attrs in ctx["pending"]:
            if not attrs <= ok:
                self.findings.append(finding)

    def _vetted_now(self) -> set:
        out, shadowed = set(), set()
        for vetted, bound in zip(reversed(self._vetted), reversed(self._bound)):
            out |= {k for k in vetted if k.split(".")[0] not in shadowed}
            shadowed |= bound
        return out

    def _classify(self, values) -> str:
        """static (all safe), deferred:<attrs> (safe once the class's self.attr assignments are), config or input."""
        vetted = self._vetted_now()
        rest = [v for v in values if not is_safe_identifier(v, vetted)]
        if not rest:
            return "static"
        attrs = {v.attr for v in rest if isinstance(v, ast.Attribute) and isinstance(v.value, ast.Name)
                 and v.value.id in ("self", "cls")}
        if self._classes and len(attrs) == len(rest):
            return "deferred:" + ",".join(sorted(attrs))
        return _risk(rest)

    @staticmethod
    def _combine(a, b):
        ka, kb = a.split(":")[0], b.split(":")[0]
        if ka == kb == "deferred":
            return "deferred:" + ",".join(sorted(set(a[9:].split(",")) | set(b[9:].split(","))))
        return a if _KIND_RANK[ka] >= _KIND_RANK[kb] else b

    def _record(self, name, value):
        value = unwrap_sql(value)
        kind = self._sql_kind(value.id) if isinstance(value, ast.Name) else sql_build_kind(value, classify=self._classify)
        if kind:
            self._sql_scopes[-1][name] = kind
        else:
            self._sql_scopes[-1].pop(name, None)
        # table = TABLES[kind] / quote_ident(t) / "users": the name itself is safe from here on.
        # At module and class level only the pre-scan decides (a later rebinding may follow).
        if self._depth == 0:
            return
        if is_safe_identifier(value, self._vetted_now()):
            self._vetted[-1].add(name)
        else:
            self._vetted[-1].discard(name)

    def _record_attr(self, target, value):
        """self.attr = value inside a class: remember whether this assignment was safe."""
        if not self._classes or not (isinstance(target.value, ast.Name) and target.value.id in ("self", "cls")):
            return
        safe = is_safe_identifier(value, self._vetted_now())
        self._classes[-1]["assigns"].setdefault(target.attr, []).append(safe)

    def visit_Assign(self, node):
        self.generic_visit(node)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._record(target.id, node.value)
                if self._classes and self._depth == self._classes[-1]["depth"]:
                    # class body: table = "users" is read later as self.table
                    self._classes[-1]["assigns"].setdefault(target.id, []).append(
                        is_safe_identifier(node.value))
            elif isinstance(target, ast.Attribute):
                self._record_attr(target, node.value)

    def visit_AnnAssign(self, node):
        self.generic_visit(node)
        if isinstance(node.target, ast.Name) and node.value is not None:
            self._record(node.target.id, node.value)
            if self._classes and self._depth == self._classes[-1]["depth"]:
                self._classes[-1]["assigns"].setdefault(node.target.id, []).append(is_safe_identifier(node.value))
        elif isinstance(node.target, ast.Attribute) and node.value is not None:
            self._record_attr(node.target, node.value)

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        if isinstance(node.target, ast.Attribute):
            self._record_attr(node.target, node)  # self.t += x is never a safe identifier
        elif isinstance(node.target, ast.Name) and not (
                isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
            self._vetted[-1].discard(node.target.id)  # name += "_" stays fixed; name += x does not
        # q = "SELECT ... WHERE 1=1"; q += f" AND name = '{name}'"
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add) and self._sql_kind(node.target.id):
            if not _is_static_str(node.value):
                added = self._classify(_filled_values(node.value))
                self._sql_scopes[-1][node.target.id] = self._combine(self._sql_kind(node.target.id), added)

    def visit_If(self, node):
        # if name not in ALLOWED: raise ...  /  if not name.isidentifier(): return
        names = guarded_names(node.test)
        if names and node.body and isinstance(node.body[-1], (ast.Raise, ast.Return)):
            self._vetted[-1].update(names)
        self.generic_visit(node)

    def visit_Assert(self, node):
        self._vetted[-1].update(asserted_names(node.test))
        self.generic_visit(node)

    def _sql_kind(self, name):
        for scope in reversed(self._sql_scopes):
            if name in scope:
                return scope[name]
        return None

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

        # TRISU-ZTC-01: SQL built from values and passed to execute(), inline or in a variable
        if func_name in SQL_EXEC_METHODS and node.args and isinstance(node.func, (ast.Name, ast.Attribute)):
            sql = unwrap_sql(node.args[0])
            if isinstance(sql, ast.Name):
                kind, where = self._sql_kind(sql.id), f"in variable {sql.id}"
            else:
                kind, where = sql_build_kind(sql, inline=True, classify=self._classify), "inline"
            if kind == "input":
                self.findings.append((self.rel_path, node.lineno, "CRITICAL", "TRISU-ZTC-01",
                                      f"Unparameterized SQL built from variables ({func_name}, {where}); "
                                      "pass values as query parameters"))
            elif kind and kind.startswith(("config", "deferred")):
                finding = (self.rel_path, node.lineno, "CRITICAL", "TRISU-ZTC-01",
                           f"SQL text filled in from code or config values ({func_name}, {where}); "
                           "quote names with the driver (sql.Identifier, quote_ident, quote_name) "
                           "or check them against a fixed set or with isidentifier() first")
                if kind.startswith("deferred"):
                    self._classes[-1]["pending"].append((finding, set(kind[9:].split(","))))
                else:
                    self.findings.append(finding)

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


def _walk_error_finding(err: OSError, search_path: Path) -> tuple:
    path = Path(err.filename) if err.filename else search_path
    rel = str(path.relative_to(search_path)) if path.is_relative_to(search_path) else str(path)
    return _scan_incomplete(rel, err)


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
    "Unparameterized Raw SQL Interpolation",
    "Raw SQL String Concatenation",
}


