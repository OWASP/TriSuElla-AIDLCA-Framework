"""Zero Trust Code AST checks (TRISU-ZTC-*), scan limits and the incomplete-scan finding.

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import re
import ast
from pathlib import Path

HF_HUB_LOADERS = ("from_pretrained", "snapshot_download", "hf_hub_download")
_HUB_REPO_ID = re.compile(r"^[A-Za-z0-9][\w.\-]*/[\w.\-]+$")
# The Hub accepts a branch, a tag or a full commit hash as a revision; only the hash is fixed.
_COMMIT_SHA = re.compile(r"^[0-9a-f]{40}$")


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
#   2. a lookup in a fixed set defined in code: TABLES[kind], TABLES.get(kind), ("a", "b")[i]. An
#      ALL_CAPS name counts only when this file shows it is fixed (every assignment is a literal of
#      constants and nothing changes it) or when it is imported from another module.
#   3. a name checked first in the same function: `if name not in ALLOWED: raise ...`,
#      `if not name.isidentifier(): raise ...`, or `assert ...` of the same; for self.attr, every
#      assignment in the class must be one of these (so a constructor argument needs the check).
#      The check counts only on the paths where it ran and passed (see ASTSecurityScanner.visit_If).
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


# Facts the scanner knows about names, as strings: "t" or "self.t" is a safe value; "TABLES[]" has fixed
# values (safe to look up); "TABLES{}" has fixed members (safe to test against); "names.*" is an import,
# so its ALL_CAPS attributes are constants of another module.
_LOOKUP, _MEMBERS, _IMPORTED = "[]", "{}", ".*"
_COPY_FUNCS = ("frozenset", "set", "tuple", "list", "sorted")
_MUTATORS = {"add", "append", "extend", "insert", "setdefault", "update", "symmetric_difference_update",
             "__setitem__", "__ior__", "__ixor__", "__iadd__"}
# ALL_CAPS attributes that hold what a caller sent, not a module constant (request.GET[key]).
_REQUEST_ATTRS = {"GET", "POST", "PUT", "PATCH", "DELETE", "COOKIES", "FILES", "META", "REQUEST", "HEADERS",
                  "ARGS", "FORM", "ENV", "ENVIRON"}


def _fact_root(fact: str) -> str:
    """The variable a fact depends on: 'self' for 'self.t', 'TABLES' for 'TABLES[]'."""
    return re.split(r"[.\[{]", fact, maxsplit=1)[0]


def _is_fixed_collection(node, facts=frozenset(), use=_LOOKUP) -> bool:
    """A set, tuple, list or dict fixed in code: a literal of constants, or a name known to hold one."""
    if isinstance(node, (ast.Name, ast.Attribute)):
        key = _name_key(node)
        if key is not None and key + use in facts:
            return True
        if isinstance(node, ast.Attribute) and _CONSTANT_NAME.match(node.attr):
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            return isinstance(root, ast.Name) and root.id != "request" and node.attr not in _REQUEST_ATTRS \
                and (key is None or key + "!" not in facts) and root.id + _IMPORTED in facts
        return False
    if isinstance(node, (ast.Set, ast.Tuple, ast.List)):
        return bool(node.elts) and all(_is_fixed_element(e, facts) for e in node.elts)
    if isinstance(node, ast.Dict):
        parts = node.keys if use == _MEMBERS else node.values
        return bool(node.keys) and None not in node.keys and all(_is_fixed_element(e, facts) for e in parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.BitOr, ast.Add)):
        return _is_fixed_collection(node.left, facts, use) and _is_fixed_collection(node.right, facts, use)
    if isinstance(node, ast.Call) and not node.keywords:
        name = _call_name(node)
        if name in _COPY_FUNCS and isinstance(node.func, ast.Name) and len(node.args) == 1:
            return _is_fixed_collection(node.args[0], facts, _MEMBERS)  # copying a dict copies its keys
        if name == "MappingProxyType" and len(node.args) == 1:
            return _is_fixed_collection(node.args[0], facts, use)
        if name in ("keys", "values") and isinstance(node.func, ast.Attribute) and not node.args:
            return _is_fixed_collection(node.func.value, facts, _MEMBERS if name == "keys" else _LOOKUP)
    return False


def _is_fixed_element(node, facts) -> bool:
    return isinstance(node, ast.Constant) or (isinstance(node, ast.Name) and node.id in facts)


def _collection_facts(name: str, values: list, facts) -> set:
    """Facts for an ALL_CAPS name bound only to `values`."""
    if not _CONSTANT_NAME.match(name.rsplit(".", 1)[-1]) or not values:
        return set()
    return {name + use for use in (_LOOKUP, _MEMBERS)
            if all(v is not None and _is_fixed_collection(v, facts, use) for v in values)}


def _own_nodes(scope):
    """Every node that runs in this module, class or function scope, not in one nested inside it."""
    stack = list(scope.body) if isinstance(scope.body, list) else [scope.body]
    while stack:
        node = stack.pop()
        yield node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        stack.extend(ast.iter_child_nodes(node))


def _imported_names(node) -> list:
    """Local names bound by an import statement."""
    return [a.asname or a.name.split(".")[0] for a in node.names]


def scope_bindings(scope, nodes=None) -> dict:
    """name -> every value it is bound to in this scope. None stands for a value that is not a plain
    assignment (a parameter, a loop variable, an import, x += y, ...)."""
    out, plain = {}, set()
    args = getattr(scope, "args", None)
    if args is not None:
        for a in args.posonlyargs + args.args + args.kwonlyargs + [x for x in (args.vararg, args.kwarg) if x]:
            out.setdefault(a.arg, []).append(None)
    nodes = list(_own_nodes(scope)) if nodes is None else nodes
    for node in nodes:
        targets = node.targets if isinstance(node, ast.Assign) else (
            [node.target] if isinstance(node, ast.AnnAssign) else [])
        for t in targets:
            if isinstance(t, ast.Name):
                plain.add(id(t))
                if node.value is not None:
                    out.setdefault(t.id, []).append(node.value)
    for node in nodes:
        for name in _bound_here(node):
            if not (isinstance(node, ast.Name) and id(node) in plain):
                out.setdefault(name, []).append(None)
    return out


def _bound_here(node) -> list:
    """Names this one node binds or deletes (its children are not looked at)."""
    if isinstance(node, ast.Name):
        return [node.id] if isinstance(node.ctx, (ast.Store, ast.Del)) else []
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return _imported_names(node)
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return [node.name]
    if isinstance(node, ast.ExceptHandler):
        return [node.name] if node.name else []
    if type(node).__name__ in ("MatchAs", "MatchStar", "MatchMapping"):  # Python 3.10+
        name = getattr(node, "name", None) or getattr(node, "rest", None)
        return [name] if name else []
    return []


def _changed_in(stmts) -> set:
    """Names and attributes that running these statements may rebind ('t', 'self.t')."""
    out = set()
    for stmt in stmts:
        for node in ast.walk(stmt):
            out.update(_bound_here(node))
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)) and _name_key(node):
                out.add(_name_key(node))
    return out


def _without(facts, changed) -> set:
    """`facts` minus everything that depends on a changed name."""
    return {f for f in facts if _fact_root(f) not in changed and f.rstrip("[]{}") not in changed}


def _unchanged(facts, stmts) -> set:
    """The facts that running `stmts` cannot affect."""
    return _without(facts, _changed_in(stmts)) if facts else set()


def _leaves(body) -> bool:
    """True when control never runs off the end of this block."""
    if not body:
        return False
    last = body[-1]
    if isinstance(last, (ast.Raise, ast.Return, ast.Continue, ast.Break)):
        return True
    return isinstance(last, ast.If) and _leaves(last.body) and _leaves(last.orelse)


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
        if name == "get" and isinstance(node.func, ast.Attribute) and _is_fixed_collection(node.func.value, vetted):
            return len(node.args) == 1 or (len(node.args) == 2 and isinstance(node.args[1], ast.Constant))
        return False
    if isinstance(node, ast.Subscript):
        return _is_fixed_collection(node.value, vetted)
    key = _name_key(node)
    return key is not None and key in vetted


def _walrus_targets(node) -> set:
    """Names that assignment expressions under `node` bind in the enclosing scope."""
    pending, out = [node], set()
    while pending:
        sub = pending.pop()
        if isinstance(sub, ast.Lambda):
            continue
        if isinstance(sub, ast.NamedExpr):
            out.add(sub.target.id)
        pending.extend(ast.iter_child_nodes(sub))
    return out


def guarded_names(test, facts=frozenset()) -> list:
    """Names a failing `if` test vouches for: `x not in ALLOWED`, `not x.isidentifier()`, joined by `or`."""
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        out = []
        for v in test.values:
            names = guarded_names(v, facts)
            if not names:
                return []
            out = [n for n in out if _fact_root(n) not in _walrus_targets(v)] + names
        return out
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.NotIn) \
            and _is_fixed_collection(test.comparators[0], facts, _MEMBERS) and _name_key(test.left):
        return [_name_key(test.left)]
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) and isinstance(test.operand, ast.Call) \
            and _call_name(test.operand) == "isidentifier" and not test.operand.args \
            and isinstance(test.operand.func, ast.Attribute) and _name_key(test.operand.func.value):
        return [_name_key(test.operand.func.value)]
    return []


def asserted_names(test, facts=frozenset()) -> list:
    """Names a passing test vouches for: `x in ALLOWED`, `x.isidentifier()`, joined by `and`."""
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        out = []
        for v in test.values:
            out = [n for n in out if _fact_root(n) not in _walrus_targets(v)] + asserted_names(v, facts)
        return out
    if isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.In) \
            and _is_fixed_collection(test.comparators[0], facts, _MEMBERS) and _name_key(test.left):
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
        # Facts that hold at the current point, per scope (see is_safe_identifier and _LOOKUP above).
        self._vetted = [set()]
        self._bound = [set()]  # names a function binds itself (parameters, assignments): they shadow outer ones
        # Per class: whether each self.attr assignment was safe, and findings that wait on that.
        self._classes = []
        self._depth = 0
        self._bindings = []  # per scope: name -> values, to resolve a constant such as REV
        self._mutated = set()  # collections changed in place anywhere in the file
        self._volatile = [set()]  # per scope: names a nested function may rebind with `nonlocal`
        self._bad_receiver = [False]  # per scope: `self`/`cls` is not the method's own receiver
        self._conditional = 0  # inside a branch, loop or try block
        self._suppressors = {"suppress"}  # names that build an exception-swallowing context manager

    def _enter_scope(self, node):
        nodes = list(_own_nodes(node))
        bindings = scope_bindings(node, nodes)
        declared = {n for sub in nodes if isinstance(sub, (ast.Global, ast.Nonlocal)) for n in sub.names}
        volatile = {n for sub in ast.walk(node) if isinstance(sub, ast.Nonlocal) for n in sub.names}
        bound = set(bindings)  # includes rebound global/nonlocal names: outer facts no longer apply
        self._bindings.append({n: v + [None] if n in volatile else v
                               for n, v in bindings.items() if n not in declared})
        self._volatile.append(self._volatile[-1] | volatile)
        args = node.args
        first = [a.arg for a in (args.posonlyargs + args.args)[:1]]
        method = bool(self._classes) and self._depth == self._classes[-1]["depth"] and not any(
            isinstance(d, ast.Name) and d.id == "staticmethod" for d in getattr(node, "decorator_list", []))
        bad = any(n in bindings and not (method and first == [n] and len(bindings[n]) == 1) for n in ("self", "cls"))
        self._bad_receiver.append(self._bad_receiver[-1] or bad)
        self._sql_scopes.append({})
        self._vetted.append(set())
        self._bound.append(bound)
        self._depth += 1
        self.generic_visit(node)
        self._depth -= 1
        self._volatile.pop()
        self._bad_receiver.pop()
        self._bindings.pop()
        self._bound.pop()
        self._vetted.pop()
        self._sql_scopes.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = visit_Lambda = _enter_scope

    def visit_Module(self, node):
        # A module-level name assigned only string literals in this file (TABLE = "users") is a
        # fixed value in code, unless a function rebinds it with `global`. The same goes for an
        # ALL_CAPS collection of constants, unless anything in the file changes it in place.
        rebound, aliases, imported = set(), set(), {}
        for sub in ast.walk(node):
            if isinstance(sub, ast.ImportFrom) and sub.module == "contextlib":
                self._suppressors.update(a.asname or a.name for a in sub.names if a.name == "suppress")
            if isinstance(sub, ast.AugAssign) and _name_key(sub.target) and not isinstance(sub.value, ast.Constant):
                self._mutated.add(_name_key(sub.target))
            if isinstance(sub, ast.Attribute) and isinstance(sub.ctx, (ast.Store, ast.Del)) and _name_key(sub):
                if _CONSTANT_NAME.match(sub.attr):
                    self._mutated.add(_name_key(sub))
            if isinstance(sub, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and sub.value is not None \
                    and _name_key(sub.value):
                targets = sub.targets if isinstance(sub, ast.Assign) else [sub.target]
                aliases.update((_name_key(t), _name_key(sub.value)) for t in targets if _name_key(t))
            if isinstance(sub, (ast.Global, ast.Nonlocal)):
                rebound.update(sub.names)
            if isinstance(sub, ast.Subscript) and isinstance(sub.ctx, ast.Store) and _name_key(sub.value):
                self._mutated.add(_name_key(sub.value))
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr in _MUTATORS \
                    and _name_key(sub.func.value):
                self._mutated.add(_name_key(sub.func.value))
        size = -1
        while size != len(self._mutated):  # alias = TABLES; alias["x"] = value changes TABLES too
            size = len(self._mutated)
            self._mutated |= {source for alias, source in aliases if alias in self._mutated}
        for sub in ast.walk(node):  # s = suppress(...)
            if isinstance(sub, ast.Assign) and _call_name(sub.value) in self._suppressors:
                self._suppressors.update(t.id for t in sub.targets if isinstance(t, ast.Name))
        nodes = list(_own_nodes(node))
        assigned = {n: v for n, v in scope_bindings(node, nodes).items() if n not in rebound}
        self._bindings.append(assigned)
        facts = {n for n, vals in assigned.items() if all(
            isinstance(v, ast.Constant) and isinstance(v.value, str) for v in vals)}
        for sub in nodes:
            if isinstance(sub, (ast.Import, ast.ImportFrom)):
                for n in _imported_names(sub):
                    imported[n] = imported.get(n, 0) + 1
        # only when every binding of the name is an import (not also a loop variable, `except as`, ...)
        facts |= self._import_facts([n for n, count in imported.items()
                                     if len(assigned.get(n, [])) == count and all(v is None for v in assigned[n])])
        self._add_collections(facts, assigned)
        for sub in nodes:
            if isinstance(sub, ast.ClassDef):
                facts |= self._class_facts(sub, facts, (sub.name,))
        self._vetted[0].update(facts)
        self.generic_visit(node)
        self._bindings.pop()

    def _import_facts(self, names) -> set:
        """An imported ALL_CAPS collection is another module's constant; a caller cannot choose it."""
        out = {n + _IMPORTED for n in names}
        out |= {k + "!" for k in self._mutated if k.split(".")[0] in names}
        out |= {n + use for n in names for use in (_LOOKUP, _MEMBERS)
                if _CONSTANT_NAME.match(n) and n not in self._mutated}
        return out

    def _add_collections(self, facts: set, assigned: dict) -> None:
        """Add facts for ALL_CAPS collections; repeated, since one may be built from another."""
        size = -1
        while size != len(facts):
            size = len(facts)
            for name, values in assigned.items():
                if name not in self._mutated:
                    facts |= _collection_facts(name, values, facts)

    def _class_facts(self, cls, facts, owners) -> set:
        """Fixed ALL_CAPS collections of a class body, as seen through each owner ('self', 'cls', 'Store')."""
        rebound = {n.attr for n in ast.walk(cls) if isinstance(n, ast.Attribute)
                   and isinstance(n.ctx, (ast.Store, ast.Del))}
        rebound |= {k.rsplit(".", 1)[-1] for k in self._mutated}
        assigned = {n: v for n, v in scope_bindings(cls).items() if n not in rebound}
        local = {f for f in facts if _fact_root(f) not in scope_bindings(cls)}
        self._add_collections(local, assigned)
        return {f"{owner}.{f}" for owner in owners for f in local if _fact_root(f) in assigned}

    def visit_ClassDef(self, node):
        own = scope_bindings(node)
        outer = {f for f in self._vetted_now() if _fact_root(f) not in own}
        self._add_collections(outer, {n: v for n, v in own.items() if n not in self._mutated})
        ctx = {"own": outer, "seen": set(), "depth": self._depth, "assigns": {}, "pending": [], "bindings": scope_bindings(node),
               "set_attrs": {n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)
                             and isinstance(n.ctx, (ast.Store, ast.Del))},
               "facts": self._class_facts(node, self._vetted_now(), ("self", "cls"))}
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
            out |= {k for k in vetted if _fact_root(k) not in shadowed}
            shadowed |= bound
        if self._classes:
            out |= self._classes[-1]["facts"]
        return {f for f in out if _fact_root(f) not in self._volatile[-1]
                and not (self._bad_receiver[-1] and _fact_root(f) in ("self", "cls"))}

    def _classify(self, values) -> str:
        """static (all safe), deferred:<attrs> (safe once the class's self.attr assignments are), config or input."""
        vetted = self._vetted_now()
        rest = [v for v in values if not is_safe_identifier(v, vetted)]
        if not rest:
            return "static"
        attrs = {v.attr for v in rest if isinstance(v, ast.Attribute) and isinstance(v.value, ast.Name)
                 and v.value.id in ("self", "cls")}
        if self._classes and len(attrs) == len(rest) and not self._bad_receiver[-1]:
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
        facts = self._vetted_now()
        safe = is_safe_identifier(value, facts)
        collection = set() if name in self._mutated else _collection_facts(name, [value], facts)
        self._forget(name)
        self._vetted[-1].update(collection | ({name} if safe else set()))

    def _forget(self, *names):
        """A name was rebound: drop what was known about it (and about its attributes)."""
        self._vetted[-1] = _without(self._vetted[-1], set(names))

    def _forget_targets(self, *targets):
        """Forget every name and attribute stored to by these targets (loops, with, unpacking)."""
        self._vetted[-1] = _unchanged(self._vetted[-1], [t for t in targets if t is not None])

    def _record_attr(self, target, value):
        """self.attr = value inside a class: remember whether this assignment was safe."""
        if not self._classes or not (isinstance(target.value, ast.Name) and target.value.id in ("self", "cls")) \
                or self._bad_receiver[-1]:
            return
        safe = is_safe_identifier(value, self._vetted_now())
        self._classes[-1]["assigns"].setdefault(target.attr, []).append(safe)

    def _record_class_attr(self, name, value):
        ctx = self._classes[-1]
        if not self._conditional:
            ctx["seen"].add(name)
        ctx["assigns"].setdefault(name, []).append(is_safe_identifier(value, ctx["own"]))

    def visit_Assign(self, node):
        self.generic_visit(node)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self._record(target.id, node.value)
                if self._classes and self._depth == self._classes[-1]["depth"]:
                    # class body: table = "users" is read later as self.table
                    self._record_class_attr(target.id, node.value)
            elif isinstance(target, ast.Attribute):
                self._record_attr(target, node.value)
                self._forget_targets(target)
            else:
                self._forget_targets(target)  # a, b = ...

    def visit_AnnAssign(self, node):
        self.generic_visit(node)
        if isinstance(node.target, ast.Name) and node.value is not None:
            self._record(node.target.id, node.value)
            if self._classes and self._depth == self._classes[-1]["depth"]:
                self._record_class_attr(node.target.id, node.value)
        elif isinstance(node.target, ast.Attribute) and node.value is not None:
            self._record_attr(node.target, node.value)
            self._forget_targets(node.target)

    def visit_AugAssign(self, node):
        self.generic_visit(node)
        if isinstance(node.target, ast.Attribute):
            self._record_attr(node.target, node)  # self.t += x is never a safe identifier
            self._forget_targets(node.target)
        elif isinstance(node.target, ast.Name) and not (
                isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
            self._forget(node.target.id)  # name += "_" stays fixed; name += x does not
        # q = "SELECT ... WHERE 1=1"; q += f" AND name = '{name}'"
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add) and self._sql_kind(node.target.id):
            if not _is_static_str(node.value):
                added = self._classify(_filled_values(node.value))
                self._sql_scopes[-1][node.target.id] = self._combine(self._sql_kind(node.target.id), added)

    # ---- which checks hold where (TRISU-ZTC-01) ----
    # Facts follow the paths through a function. After a branch only what holds on every path that
    # gets there is kept; blocks that may run zero times or stop half-way add nothing afterwards.

    def _block(self, stmts, facts) -> set:
        """Visit statements starting from `facts`; return the facts that hold at the end."""
        self._vetted[-1] = set(facts)
        self._conditional += 1
        for stmt in stmts:
            self.visit(stmt)
        self._conditional -= 1
        return self._vetted[-1]

    def visit_If(self, node):
        # if name not in ALLOWED: raise ...  /  if not name.isidentifier(): return
        self.visit(node.test)
        known, before = self._vetted_now(), self._vetted[-1]
        body = self._block(node.body, before | set(asserted_names(node.test, known)))
        orelse = self._block(node.orelse, before | set(guarded_names(node.test, known)))
        if _leaves(node.body):
            self._vetted[-1] = orelse
        elif _leaves(node.orelse):
            self._vetted[-1] = body
        else:
            self._vetted[-1] = body & orelse

    def visit_Assert(self, node):
        self.generic_visit(node)
        self._vetted[-1].update(asserted_names(node.test, self._vetted_now()))

    def _visit_loop(self, node):
        for part in (getattr(node, "iter", None), getattr(node, "test", None)):
            if part is not None:
                self.visit(part)
        # The body may run again after changing a name, or not at all.
        target = [node.target] if hasattr(node, "target") else []
        start = _unchanged(self._vetted[-1], target + node.body + [e for e in [getattr(node, "test", None)] if e])
        self._block(node.body, start)
        self._block(node.orelse, start)
        self._vetted[-1] = _unchanged(start, node.orelse)

    visit_For = visit_AsyncFor = visit_While = _visit_loop

    def _visit_with(self, node):
        for item in node.items:
            self.visit(item.context_expr)
            self._forget_targets(item.optional_vars)
        before = self._vetted[-1]
        after = self._block(node.body, before)
        if any(_call_name(i.context_expr) in self._suppressors or (
                isinstance(i.context_expr, ast.Name) and i.context_expr.id in self._suppressors) for i in node.items):
            after = _unchanged(before, node.body)  # a failed check may have been swallowed
        self._vetted[-1] = after

    visit_With = visit_AsyncWith = _visit_with

    def visit_Match(self, node):
        self.visit(node.subject)
        before = self._vetted[-1]
        for case in node.cases:
            self._block(([case.guard] if case.guard else []) + case.body, _unchanged(before, [case.pattern]))
        self._vetted[-1] = _unchanged(before, node.cases)

    def visit_IfExp(self, node):
        self.visit(node.test)
        before = set(self._vetted[-1])
        ends = []
        for branch in (node.body, node.orelse):
            self._vetted[-1] = set(before)
            self.visit(branch)
            ends.append(self._vetted[-1])
        self._vetted[-1] = ends[0] & ends[1]

    def visit_BoolOp(self, node):
        self.visit(node.values[0])
        for value in node.values[1:]:  # short-circuit: may not run
            before = set(self._vetted[-1])
            self.visit(value)
            self._vetted[-1] &= before

    def visit_NamedExpr(self, node):
        self.generic_visit(node)
        self._record(node.target.id, node.value)

    def _visit_comprehension(self, node):
        before = self._vetted[-1]
        self._forget_targets(*[g.target for g in node.generators])
        self.generic_visit(node)
        self._vetted[-1] = _without(before, _walrus_targets(node))

    visit_ListComp = visit_SetComp = visit_DictComp = visit_GeneratorExp = _visit_comprehension

    def visit_Delete(self, node):
        self.generic_visit(node)
        self._forget_targets(node)

    def visit_Import(self, node):
        if self._depth:  # module level was read up front
            self._forget(*_imported_names(node))
            self._vetted[-1] |= self._import_facts(_imported_names(node))

    visit_ImportFrom = visit_Import

    def _is_commit_sha(self, node) -> bool:
        """A full commit hash, written here or in a constant that only ever holds one."""
        if isinstance(node, ast.Constant):
            return isinstance(node.value, str) and bool(_COMMIT_SHA.match(node.value))
        values = None
        if isinstance(node, ast.Name):
            values = next((b[node.id] for b in reversed(self._bindings) if node.id in b), None)
            if self._classes and self._depth == self._classes[-1]["depth"] \
                    and node.id in self._classes[-1]["bindings"]:
                own = self._classes[-1]["bindings"][node.id]
                # before the class assigns it, the outer value is still the one read
                values = own if node.id in self._classes[-1]["seen"] else own + (values or [None])
        elif isinstance(node, ast.Attribute) and _name_key(node) and node.value.id in ("self", "cls") and self._classes:
            if node.attr not in self._classes[-1]["set_attrs"]:
                values = self._classes[-1]["bindings"].get(node.attr)
        return bool(values) and all(isinstance(v, ast.Constant) and self._is_commit_sha(v) for v in values)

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
        # A handler can start after any statement of the body, so it keeps only what the body cannot change.
        before = self._vetted[-1]
        failed = _unchanged(before, node.body)
        ends = []
        done = self._block(node.orelse, self._block(node.body, before))
        if not (_leaves(node.orelse) or _leaves(node.body)):
            ends.append(done)
        for handler in node.handlers:
            if handler.type is not None:
                self.visit(handler.type)
            end = self._block(handler.body, _without(failed, {handler.name}))
            if not _leaves(handler.body):
                ends.append(end)
        after = set.intersection(*ends) if ends else failed
        if node.finalbody:
            final = self._block(node.finalbody, _unchanged(before, node.body + node.orelse + node.handlers))
            after = _unchanged(after, node.finalbody) | final
        self._vetted[-1] = after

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
            revisions = [kw.value for kw in node.keywords if kw.arg == "revision"]
            if not revisions:
                why = "without revision=<commit SHA>"
            else:
                why = "" if self._is_commit_sha(revisions[0]) else \
                    "revision is not a full 40-character commit SHA fixed in this file"
            if why:
                self.findings.append((self.rel_path, node.lineno, "HIGH", "TRISU-SEC-18",
                                      f"Unpinned Hub Model Revision ({func_name} {why})"))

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


def walk_error_recorder(root_dir: Path, findings: list):
    """An os.walk onerror callback: a folder that cannot be listed (or a missing scan target) is an
    incomplete scan. os.walk ignores these errors by default."""
    def record(err: OSError) -> None:
        path = Path(err.filename) if err.filename else root_dir
        rel = path.relative_to(root_dir).as_posix() if path.is_relative_to(root_dir) else str(path)
        findings.append((rel, 1, "HIGH", "TRISU-ZTC-04",
                         f"Scan incomplete (fail-closed): cannot list folder: {type(err).__name__}: {err.strerror}"))
    return record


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


