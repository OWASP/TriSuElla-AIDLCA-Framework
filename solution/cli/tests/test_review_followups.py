"""Second review round on the 3.5.0 fixes: each case failed before its fix."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from trisuella_cli.core import mask_secrets, password_literal  # noqa: E402
from trisuella_cli.filescan import scan_file_for_secrets_only, scan_file_for_shadow_ai, scan_file_for_ztc  # noqa: E402
from trisuella_cli.mcp import scan_mcp_config  # noqa: E402

PROJECT_KEY = "sk-" + "proj-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3"
VALUE = "Rover" + "2026xQ!"
Q = '    cur.execute(f"SELECT * FROM {%s}")\n'
SHA = "0123456789abcdef0123456789abcdef01234567"
LOAD = 'AutoModel.from_pretrained("org/model", revision=REV)\n'
GUARD = "    if not t.isidentifier():\n        raise ValueError\n"


def scan(source, name="m.py"):
    with tempfile.TemporaryDirectory() as tmp:
        path, root = Path(tmp) / name, Path(tmp)
        path.write_text(source, encoding="utf-8")
        if name.endswith(".py"):
            return scan_file_for_ztc(path, root) + scan_file_for_shadow_ai(path, root, {}, {})
        return scan_file_for_secrets_only(path, root)


def rules(source, rule, name="m.py"):
    return [f for f in scan(source, name) if f[3] == rule]


class SqlFollowUps(unittest.TestCase):
    T = 'T = {"a": "users"}\nTABLES = {"a": "users"}\n'
    UNSAFE = {
        "symmetric difference": 'OK = {"a"}\ndef add(x):\n    OK.symmetric_difference_update(x)\n'
                                "def f(cur, t):\n    if t not in OK:\n        raise ValueError\n" + Q % "t",
        "augmented alias": 'TABLES = {"a": "b"}\nalias = TABLES\ndef add(x):\n    global alias\n    alias |= x\n'
                           "def f(cur, k):\n" + Q % "TABLES[k]",
        "request attribute": "from flask import request\ndef f(cur, k):\n" + Q % "request.GET[k]",
        "walrus in later operand": "def f(cur, t, u):\n    assert t.isidentifier() and (t := u)\n" + Q % "t",
        "walrus in comprehension": "def f(cur, t, xs):\n" + GUARD + "    [(t := x) for x in xs]\n" + Q % "t",
        "walrus in conditional": "def f(cur, t, c):\n    (t := \"users\") if c else None\n" + Q % "t",
        "nonlocal rebinding": "def f(cur, t, u):\n" + GUARD + "    def g():\n        nonlocal t\n        t = u\n    g()\n"
                              + Q % "t",
        "nonlocal shadows module": 'T = "users"\ndef o(cur, u):\n    T = "a"\n    def f(v):\n        nonlocal T\n'
                                   "        T = v\n    f(u)\n" + Q % "T",
        "import also a loop variable": "from app import TABLES\ndef f(cur, k):\n" + Q % "TABLES[k]"
                                       + "for TABLES in data():\n    pass\n",
        "imported attribute mutated": "from app import names\ndef add(x):\n    names.TABLES['z'] = x\n"
                                      "    names.TABLES.update(x)\ndef f(cur, k):\n" + Q % "names.TABLES[k]",
        "rebound receiver": 'class S:\n    TABLES = {"a": "b"}\n    def q(self, cur, k, other):\n        self = other\n    '
                            + Q % "self.TABLES[k]",
        "aliased suppress": "from contextlib import suppress as quiet\ndef f(cur, t):\n    with quiet(ValueError):\n"
                            "        if not t.isidentifier():\n            raise ValueError\n" + Q % "t",
        "short-circuit guard": "def f(cur, t, c):\n    c and (t := \"users\")\n" + Q % "t",
    }
    SAFE = {
        "class table named like a module one": 'TABLES = {"a": "users"}\nclass S:\n    TABLES = {"a": "users"}\n'
                                               "    def q(self, cur, k):\n    " + Q % "self.TABLES[k]",
        "class attribute from fixed table": 'TABLES = {"a": "users"}\nclass S:\n    table = TABLES["a"]\n'
                                            "    def q(self, cur):\n    " + Q % "self.table",
        "guard in finally": "def f(cur, t):\n    try:\n        pass\n    finally:\n"
                            "        if not t.isidentifier():\n            raise ValueError\n" + Q % "t",
    }

    def test_unsafe(self):
        for name, source in self.UNSAFE.items():
            with self.subTest(name):
                self.assertTrue(rules(source, "TRISU-ZTC-01"), source)

    def test_safe(self):
        for name, source in self.SAFE.items():
            with self.subTest(name):
                self.assertFalse(rules(source, "TRISU-ZTC-01"), source)

    def test_class_body_revision(self):
        bad = f'REV = "{SHA}"\nclass S:\n    REV = "main"\n    m = ' + LOAD
        good = f'class S:\n    REV = "{SHA}"\n    m = ' + LOAD
        self.assertTrue(rules(bad, "TRISU-SEC-18"))
        self.assertFalse(rules(good, "TRISU-SEC-18"))

    def test_nonlocal_revision(self):
        source = (f'def o(x):\n    REV = "{SHA}"\n    def g():\n        nonlocal REV\n        REV = x\n    g()\n    '
                  + LOAD)
        self.assertTrue(rules(source, "TRISU-SEC-18"))


class CredentialFollowUps(unittest.TestCase):
    def test_project_key(self):
        self.assertTrue(rules(f"# {PROJECT_KEY}\n", "TRISU-ZTC-03"))

    def test_real_key_after_placeholder(self):
        line = "sk-" + "a" * 30 + " " + "sk-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4\n"
        for name in ("n.md", "m.py"):
            with self.subTest(name):
                self.assertTrue(rules("# " + line, "TRISU-ZTC-03", name))

    def test_later_password_match(self):
        self.assertTrue(password_literal("password='${DB_PASSWORD}' db_password='%s'" % VALUE))

    def test_masking(self):
        for text in ("password='${X}' db_password='%s'" % VALUE, "db_password=%s" % VALUE,
                     "https://h.test/?access_token=%s&x=1" % VALUE, "token=%s" % VALUE,
                     "https://u:p@%s@h.test/x" % VALUE):
            with self.subTest(text[:20]):
                self.assertNotIn(VALUE, mask_secrets(text))

    def test_escaped_mcp_member(self):
        body = '{"mcp\\u0053ervers": {}, "pad": "%s"}' % ("x" * (1024 * 1024 + 10))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "renamed.json"
            path.write_text(body, encoding="utf-8")
            self.assertIn("mcpServers", json.loads(body))
            self.assertTrue(scan_mcp_config(path, Path(tmp)))


if __name__ == "__main__":
    unittest.main()
