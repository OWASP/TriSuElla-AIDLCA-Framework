"""Regression tests for the review findings on pull request #2 (3.5.0 hardening).

Key-shaped values are built at run time, so the repository's own gate never trips on this file.
"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_validator import AWS_KEY, run, symlink_or_skip, tv, waiver, write_model_bom, write_waivers

ANTHROPIC_KEY = "sk-" + "ant-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3"
OPENAI_KEY = "sk-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"
PASSWORD = "Rover" + "2026xQ!"
SHA = "0123456789abcdef0123456789abcdef01234567"


def scan(text, rule, name="db.py"):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / name
        path.write_text(text, encoding="utf-8")
        return [f for f in tv.scan_file_for_ztc(path, Path(tmp)) if f[3] == rule]


def write(tmp, rel, text):
    path = Path(tmp) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class TraversalTests(unittest.TestCase):
    """A folder that cannot be listed is an incomplete scan, not a clean one."""

    def test_missing_target_fails_every_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            for command in ("audit", "shadow", "oss"):
                with self.subTest(command):
                    code, out = run(command, "--target", str(Path(tmp) / "nope"))
                    self.assertEqual(code, 1, out)
                    self.assertIn("Scan incomplete", out)

    def test_unreadable_folder_fails_every_command_and_cannot_be_waived(self):
        real = os.scandir

        def deny(path="."):
            if Path(os.fsdecode(path)).name == "locked":
                raise PermissionError(13, "Permission denied", str(path))
            return real(path)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            write_model_bom(root)
            write(root, "src/locked/bad.py", "x = 1\n")
            write_waivers(root, waiver(rule="TRISU-ZTC-04", path="*"))
            with mock.patch("os.scandir", deny):
                for command in (tv.cmd_audit, tv.cmd_shadow, tv.cmd_oss):
                    with self.subTest(command.__name__):
                        out = Path(tmp) / "out.sarif"
                        self.assertEqual(command(root, target_dir=root, sarif_file=str(out)), 1)
                        text = out.read_text(encoding="utf-8")
                        self.assertIn("Scan incomplete", text)
                        self.assertIn("src/locked", text)

    def test_excluded_unreadable_folder_is_not_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "src/ok.py", "x = 1\n")
            write(tmp, "node_modules/x.py", "x = 1\n")
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 0, out)


class InitSymlinkTests(unittest.TestCase):
    def test_dangling_symlinks_at_generated_files_are_refused(self):
        for name in ("audit.md", "TRISUELLA-AIDLCA-state.md"):
            with self.subTest(name), tempfile.TemporaryDirectory() as outside, tempfile.TemporaryDirectory() as tmp:
                victim = Path(outside) / "created.txt"
                symlink_or_skip(self, Path(tmp) / name, victim)
                code, out = run("init", "--target", tmp)
                self.assertEqual(code, 1, out)
                self.assertFalse(victim.exists())
                self.assertFalse((Path(tmp) / "CLAUDE.md").exists(), "nothing may be written before the check")

    def test_existing_generated_files_are_kept(self):
        with tempfile.TemporaryDirectory() as tmp:
            mine = write(tmp, "audit.md", "my trail\n")
            code, out = run("init", "--target", tmp)
            self.assertEqual(code, 0, out)
            self.assertEqual(mine.read_text(encoding="utf-8"), "my trail\n")


class RedactionTests(unittest.TestCase):
    """No finding may print a credential, whichever rule reported the line."""

    def assert_hidden(self, command, files, *secrets):
        with tempfile.TemporaryDirectory() as tmp:
            for rel, text in files.items():
                write(tmp, rel, text)
            sarif, ocsf = Path(tmp) / "o.sarif", Path(tmp) / "o.jsonl"
            code, out = run(command, "--target", tmp, "--sarif", str(sarif), "--ocsf", str(ocsf))
            self.assertEqual(code, 1, out)
            for secret in secrets:
                self.assertNotIn(secret, out)
                self.assertNotIn(secret, sarif.read_text(encoding="utf-8"))
                self.assertNotIn(secret, ocsf.read_text(encoding="utf-8"))

    def test_code_finding_on_the_same_line(self):
        self.assert_hidden("audit", {"a.js": f'eval(x); k="{OPENAI_KEY}"; t="{AWS_KEY}"\n'}, OPENAI_KEY, AWS_KEY)

    def test_governance_file_line(self):
        self.assert_hidden("audit", {"audit.md": f"[HIGH] open: rotate {ANTHROPIC_KEY} and password='{PASSWORD}'\n"},
                           ANTHROPIC_KEY, PASSWORD)

    def test_credentials_in_dependency_urls(self):
        self.assert_hidden("oss", {"requirements.txt":
                                   f"--extra-index-url https://bot:{PASSWORD}@pypi.example/simple\n"
                                   f"-e git+https://{OPENAI_KEY}@git.example/x.git\n"}, PASSWORD, OPENAI_KEY)

    def test_credentials_in_mcp_package_argument(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_model_bom(tmp)
            write(tmp, ".mcp.json", json.dumps({"mcpServers": {"x": {
                "command": "uvx", "args": ["--from", f"git+https://bot:{PASSWORD}@git.example/x", "x"]}}}))
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertNotIn(PASSWORD, out)


class ProviderKeyTests(unittest.TestCase):
    def test_provider_key_cannot_be_waived_as_shadow_ai(self):
        for command in ("audit", "shadow"):
            with self.subTest(command), tempfile.TemporaryDirectory() as tmp:
                write_model_bom(tmp)
                write(tmp, "src/a.py", f'KEY = "{OPENAI_KEY}"\n')
                write_waivers(tmp, waiver(rule="TRISU-SHADOW-01", path="src/*.py"))
                code, out = run(command, "--target", tmp)
                self.assertEqual(code, 1, out)
                self.assertIn("TRISU-ZTC-03", out)
                self.assertNotIn(OPENAI_KEY, out)

    def test_undeclared_sdk_can_still_be_waived(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "src/a.py", "import groq\n")
            write_waivers(tmp, waiver(rule="TRISU-SHADOW-01", path="src/*.py"))
            _, out = run("audit", "--target", tmp)
            self.assertIn("[WAIVED CRITICAL] [TRISU-SHADOW-01]", out)
            self.assertNotIn("TRISU-ZTC-03", out)

    def test_one_credential_is_reported_once_per_rule(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "src/a.py", f'api_key = "{OPENAI_KEY}"\n')
            _, out = run("audit", "--target", tmp)
            self.assertEqual(out.count("[TRISU-ZTC-03]"), 1, out)


class ProseSecretTests(unittest.TestCase):
    def test_provider_keys_and_passwords_in_text_files_fail(self):
        for rel, text in {"docs/a.md": f"export KEY={ANTHROPIC_KEY}\n", "data/users.csv": f"1,{OPENAI_KEY}\n",
                          "conf/app.conf": f'db_password = "{PASSWORD}"\n'}.items():
            with self.subTest(rel), tempfile.TemporaryDirectory() as tmp:
                write(tmp, rel, text)
                code, out = run("audit", "--target", tmp)
                self.assertEqual(code, 1, out)
                self.assertIn("TRISU-ZTC-03", out)

    def test_placeholders_in_docs_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(tmp, "docs/a.md", 'KEY=sk-ant-' + "x" * 30 + '\npassword = "your_password_1"\npassword: "${DB_PASSWORD}"\n')
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 0, out)


class OversizedMcpTests(unittest.TestCase):
    PAD = " " * (1024 * 1024 + 10)

    def shadow(self, rel, text):
        with tempfile.TemporaryDirectory() as tmp:
            write_model_bom(tmp)
            write(tmp, rel, text)
            write_waivers(tmp, waiver(rule="TRISU-ZTC-04", path="*"))
            return run("shadow", "--target", tmp)

    def test_padded_mcp_config_fails_closed(self):
        for rel in (".mcp.json", ".vscode/mcp.json", "config/renamed.json"):
            with self.subTest(rel):
                code, out = self.shadow(rel, '{"mcpServers": {}}' + self.PAD)
                self.assertEqual(code, 1, out)
                self.assertIn("Scan incomplete", out)

    def test_large_unrelated_json_passes(self):
        code, out = self.shadow("data/rows.json", "[]" + self.PAD)
        self.assertEqual(code, 0, out)


Q = '    cur.execute(f"SELECT v FROM {%s}")\n'
GUARD = "if t not in ALLOWED:\n"
ALLOWED = 'ALLOWED = {"a", "b"}\n'


class SqlCollectionTests(unittest.TestCase):
    """An ALL_CAPS name is a convention, not proof that the collection is fixed."""
    UNSAFE = {
        "parameter": "def f(cur, TABLES, k):\n" + Q % "TABLES[k]",
        "parameter shadows the constant": 'TABLES = {"a": "b"}\ndef f(cur, TABLES, k):\n' + Q % "TABLES[k]",
        "guard against a parameter": "def f(cur, ALLOWED, t):\n    if t not in ALLOWED:\n        raise ValueError\n" + Q % "t",
        "attribute of a parameter": "def f(cur, req, k):\n" + Q % "req.TABLES[k]",
        "dynamic initializer": "TABLES = load()\ndef f(cur, k):\n" + Q % "TABLES[k]",
        "dynamic value": 'TABLES = {"a": input()}\ndef f(cur, k):\n' + Q % "TABLES[k]",
        "dynamic key as a guard": 'TABLES = {input(): "a"}\ndef f(cur, t):\n    if t not in TABLES:\n        raise ValueError\n' + Q % "t",
        "item assigned later": 'TABLES = {"a": "b"}\ndef g(x):\n    TABLES["a"] = x\ndef f(cur, k):\n' + Q % "TABLES[k]",
        "updated later": 'TABLES = {"a": "b"}\ndef g(x):\n    TABLES.update(x)\ndef f(cur, k):\n' + Q % "TABLES[k]",
        "changed through an alias": 'TABLES = {"a": "b"}\nOTHER = TABLES\nOTHER["a"] = input()\ndef f(cur, k):\n' + Q % "TABLES[k]",
        "changed through a local alias": 'TABLES = {"a": "b"}\ndef f(cur, k, v):\n    one = TABLES\n    two = one\n'
                                         "    two.update(v)\n" + Q % "TABLES[k]",
        "rebound with global": 'TABLES = {"a": "b"}\ndef g(x):\n    global TABLES\n    TABLES = x\ndef f(cur, k):\n' + Q % "TABLES[k]",
        "rebound in a branch": 'TABLES = {"a": "b"}\nif X:\n    TABLES = load()\ndef f(cur, k):\n' + Q % "TABLES[k]",
        "local dynamic": "def f(cur, k):\n    TABLES = load()\n" + Q % "TABLES[k]",
        "class attribute set from an argument": 'class S:\n    TABLES = {"a": "b"}\n    def __init__(self, t):\n'
                                                "        self.TABLES = t\n    def q(self, cur, k):\n    " + Q % "self.TABLES[k]",
    }
    SAFE = {
        "imported constant": "from app.names import TABLES\ndef f(cur, k):\n" + Q % "TABLES[k]",
        "imported module constant": "from app import names\ndef f(cur, k):\n" + Q % "names.TABLES[k]",
        "class constant": 'class S:\n    TABLES = {"a": "b"}\n    def q(self, cur, k):\n    ' + Q % "self.TABLES[k]",
        "annotated": 'TABLES: dict = {"a": "b"}\ndef f(cur, k):\n' + Q % "TABLES[k]",
        "local literal": 'def f(cur, k):\n    TABLES = {"a": "b"}\n' + Q % "TABLES[k]",
        "frozenset of a constant": 'TABLES = {"a": "b"}\nNAMES = frozenset(TABLES)\ndef f(cur, t):\n'
                                   "    if t not in NAMES:\n        raise ValueError\n" + Q % "t",
        "keys of a registry": 'MODELS = {"a": make()}\ndef f(cur, t):\n    if t not in MODELS:\n        raise ValueError\n' + Q % "t",
        "values of a mapping": 'TABLES = {"a": "b"}\ndef f(cur, t):\n    if t not in TABLES.values():\n        raise ValueError\n' + Q % "t",
        "names built from constants": 'T = "users"\nTABLES = {"a": T}\ndef f(cur, k):\n' + Q % "TABLES[k]",
    }

    def test_unproven_collections_block(self):
        for label, src in self.UNSAFE.items():
            with self.subTest(label):
                self.assertTrue(scan(src, "TRISU-ZTC-01"))

    def test_fixed_collections_pass(self):
        for label, src in self.SAFE.items():
            with self.subTest(label):
                self.assertEqual(scan(src, "TRISU-ZTC-01"), [])


class SqlGuardPathTests(unittest.TestCase):
    """A check vouches for a name only on the paths where it ran and passed."""
    UNSAFE = {
        "guard inside a condition": "def f(cur, t, v):\n    if v:\n        if not t.isidentifier():\n            raise ValueError\n" + Q % "t",
        "inside the rejection branch": "def f(cur, t):\n    if not t.isidentifier():\n    " + Q % "t" + "        raise ValueError\n",
        "guard in a loop that may not run": "def f(cur, t, xs):\n    for x in xs:\n        if not t.isidentifier():\n            raise ValueError\n" + Q % "t",
        "guard whose error is caught": "def f(cur, t):\n    try:\n        if not t.isidentifier():\n            raise ValueError\n"
                                       "    except ValueError:\n        log()\n" + Q % "t",
        "guard whose error is suppressed": "def f(cur, t):\n    with suppress(ValueError):\n        if not t.isidentifier():\n"
                                           "            raise ValueError\n" + Q % "t",
        "assert in a condition": "def f(cur, t, v):\n    if v:\n        assert t.isidentifier()\n" + Q % "t",
        "safe value in one branch only": 'def f(cur, t, v):\n    if v:\n        t = "users"\n' + Q % "t",
        "rebound by a loop": "def f(cur, t, xs):\n    if not t.isidentifier():\n        raise ValueError\n    for t in xs:\n    " + Q % "t",
        "rebound by unpacking": "def f(cur, t, xs):\n    if not t.isidentifier():\n        raise ValueError\n    t, u = xs\n" + Q % "t",
        "rebound by with": "def f(cur, t, xs):\n    if not t.isidentifier():\n        raise ValueError\n    with xs as t:\n    " + Q % "t",
        "rebound later in the loop": "def f(cur, t, xs):\n    if not t.isidentifier():\n        raise ValueError\n    while xs:\n    "
                                     + Q % "t" + "        t = xs.pop()\n",
        "attribute rebound": "def f(cur, o, x):\n    if not o.t.isidentifier():\n        raise ValueError\n    o.t = x\n" + Q % "o.t",
        "owner rebound": "def f(cur, o, x):\n    if not o.t.isidentifier():\n        raise ValueError\n    o = x\n" + Q % "o.t",
        "rebound by comprehension": "def f(cur, t, xs):\n    if not t.isidentifier():\n        raise ValueError\n"
                                    '    return [cur.execute(f"SELECT v FROM {t}") for t in xs]\n',
    }
    SAFE = {
        "both branches safe": 'def f(cur, v):\n    if v:\n        t = "a"\n    else:\n        t = "b"\n' + Q % "t",
        "use inside the accepted branch": "def f(cur, t):\n    if t.isidentifier():\n    " + Q % "t",
        "else of the rejection": "def f(cur, t):\n    if not t.isidentifier():\n        log()\n    else:\n    " + Q % "t",
        "skip with continue": ALLOWED + "def f(cur, xs):\n    for t in xs:\n        if t not in ALLOWED:\n            continue\n    " + Q % "t",
        "guard then try": "def f(cur, t):\n    if not t.isidentifier():\n        raise ValueError\n    try:\n    " + Q % "t"
                          + "    except KeyError:\n        raise\n",
        "guard in try that re-raises": "def f(cur, t):\n    try:\n        if not t.isidentifier():\n            raise ValueError\n"
                                       "    except ValueError:\n        raise\n" + Q % "t",
        "guard then with": "def f(conn, t):\n    if not t.isidentifier():\n        raise ValueError\n    with conn.cursor() as cur:\n    " + Q % "t",
        "guard inside with": "def f(conn, t):\n    with conn.cursor() as cur:\n        if not t.isidentifier():\n            raise ValueError\n    "
                             + Q % "t",
        "guard before a loop": "def f(cur, t, xs):\n    if not t.isidentifier():\n        raise ValueError\n    for x in xs:\n    " + Q % "t",
        "nested reject": "def f(cur, t, v):\n    if not t.isidentifier():\n        if v:\n            raise ValueError\n        else:\n"
                         "            return\n" + Q % "t",
    }

    def test_unvalidated_paths_block(self):
        for label, src in self.UNSAFE.items():
            with self.subTest(label):
                compile(src, label, "exec")
                self.assertTrue(scan(src, "TRISU-ZTC-01"))

    def test_validated_paths_pass(self):
        for label, src in self.SAFE.items():
            with self.subTest(label):
                compile(src, label, "exec")
                self.assertEqual(scan(src, "TRISU-ZTC-01"), [])


class RevisionTests(unittest.TestCase):
    LOAD = 'm = AutoModel.from_pretrained("a/b", revision=%s)\n'

    def test_floating_or_unresolved_revisions_fail(self):
        for label, src in {
            "None": self.LOAD % "None", "main": self.LOAD % '"main"', "latest": self.LOAD % '"latest"',
            "tag": self.LOAD % '"v1.0"', "short hash": self.LOAD % '"a1b2c3d"',
            "constant holding main": 'REV = "main"\n' + self.LOAD % "REV",
            "constant changed in a branch": f'REV = "{SHA}"\nif X:\n    REV = "main"\n' + self.LOAD % "REV",
            "parameter": "def f(rev):\n    return AutoModel.from_pretrained('a/b', revision=rev)\n",
            "parameter shadows the constant": f'REV = "{SHA}"\ndef f(REV):\n    return AutoModel.from_pretrained("a/b", revision=REV)\n',
            "global": f'REV = "{SHA}"\ndef g(x):\n    global REV\n    REV = x\n' + self.LOAD % "REV",
        }.items():
            with self.subTest(label):
                self.assertEqual([f[2] for f in scan(src, "TRISU-SEC-18")], ["HIGH"])

    def test_full_commit_hash_passes(self):
        for label, src in {
            "literal": self.LOAD % f'"{SHA}"', "module constant": f'REV = "{SHA}"\n' + self.LOAD % "REV",
            "local constant": f'def f():\n    rev = "{SHA}"\n    return AutoModel.from_pretrained("a/b", revision=rev)\n',
            "class constant": f'class M:\n    REV = "{SHA}"\n    def f(self):\n'
                              '        return AutoModel.from_pretrained("a/b", revision=self.REV)\n',
        }.items():
            with self.subTest(label):
                self.assertEqual(scan(src, "TRISU-SEC-18"), [])


class MapWriteTests(unittest.TestCase):
    def test_map_output_uses_lf_on_every_supported_python(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "map.md"
            code, out = run("map", "--output", str(out_file))
            self.assertEqual(code, 0, out)
            self.assertNotIn(b"\r\n", out_file.read_bytes())


if __name__ == "__main__":
    unittest.main()
