"""Black-box tests for the TriSuElla scanner.

Bad-code samples live in tests/fixtures/*.txt (a non-scanned extension) and are copied into a
temp directory at run time, so the repository's own `trisu audit` never trips on them.

Run:  python -m unittest discover -s solution/cli/tests -v
"""
import os
import re
import subprocess
import sys
import tempfile
import json
import unittest
import contextlib
import io
from datetime import date, timedelta
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
CLI = HERE.parent / "trisu_validator.py"
FIXTURES = HERE / "fixtures"
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"   # built at run time: no key-shaped literal in the repo

sys.path.insert(0, str(HERE.parent))
import trisu_validator as tv  # noqa: E402
from trisuella_cli import commands as command_module  # noqa: E402


def run(*args):
    proc = subprocess.run([sys.executable, str(CLI), *args], capture_output=True, text=True)
    return proc.returncode, re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout + proc.stderr)


def place(tmp, fixture, dest):
    text = (FIXTURES / fixture).read_text(encoding="utf-8").replace("{{AWS_KEY}}", AWS_KEY)
    path = Path(tmp) / dest
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def symlink_or_skip(test, link, target):
    """Create a symlink, or skip the test when Windows withholds the privilege."""
    try:
        link.symlink_to(target)
    except OSError as exc:
        if getattr(exc, "winerror", None) != 1314:  # ERROR_PRIVILEGE_NOT_HELD
            raise
        test.skipTest("creating symlinks needs a privilege this Windows account lacks")


class DetectionTests(unittest.TestCase):
    CASES = [
        ("eval_sink.py.txt", "src/bad.py", "TRISU-ZTC-05"),
        ("pickle_loads.py.txt", "src/bad.py", "TRISU-ZTC-05"),
        ("shell_true.py.txt", "src/bad.py", "TRISU-ZTC-07"),
        ("except_pass.py.txt", "src/bad.py", "TRISU-ZTC-04"),
        ("aws_key.py.txt", "src/bad.py", "TRISU-ZTC-03"),
        ("sql_fstring.py.txt", "src/bad.py", "TRISU-ZTC-01"),
        # Regressions: a URL earlier on the line used to truncate it before the regexes ran.
        ("verify_false_url.py.txt", "src/bad.py", "TRISU-ZTC-01"),
        ("eval_url_line.js.txt", "src/app.js", "TRISU-ZTC-05"),
        # ADR-0007: high-risk model loading
        ("trust_remote_code.py.txt", "src/model.py", "TRISU-SEC-18"),
        ("unpinned_revision.py.txt", "src/model.py", "TRISU-SEC-18"),
        ("trust_remote_code_config.yaml.txt", "deploy/config.yaml", "TRISU-SEC-18"),
        ("trust_remote_code_flag.sh.txt", "deploy/serve.sh", "TRISU-SEC-18"),
        ("torch_load.py.txt", "src/model.py", "TRISU-ZTC-05"),
        ("joblib_load.py.txt", "src/model.py", "TRISU-ZTC-05"),
        # ADR-0010: fail closed on unparseable input; wider file coverage
        ("syntax_error.py.txt", "src/broken.py", "TRISU-ZTC-04"),
        ("env_local.txt", ".env.local", "TRISU-ZTC-03"),
        # Threat model TM-01..03: credentials in comments, data-file names and prose
        ("key_in_comment.py.txt", "src/cfg.py", "TRISU-ZTC-03"),
        ("key_in_data_file.json.txt", "nested/package-lock.json", "TRISU-ZTC-03"),
        ("key_in_markdown.md.txt", "docs/setup.md", "TRISU-ZTC-03"),
    ]

    def test_each_rule_is_detected(self):
        for fixture, dest, rule in self.CASES:
            with self.subTest(fixture=fixture, rule=rule), tempfile.TemporaryDirectory() as tmp:
                place(tmp, fixture, dest)
                code, out = run("audit", "--target", tmp)
                self.assertEqual(code, 1, out)
                self.assertIn(rule, out)

    def test_safe_model_loading_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "model_loading_ok.py.txt", "src/model.py")
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 0, out)

    def test_model_revision_must_resolve_to_full_commit_sha(self):
        def findings(source):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "model.py"
                path.write_text(source, encoding="utf-8")
                return [finding for finding in tv.scan_file_for_ztc(path, Path(tmp))
                        if finding[3] == "TRISU-SEC-18"]

        sha = "0123456789abcdef0123456789abcdef01234567"
        valid_sources = (
            f'AutoModel.from_pretrained("acme/model", revision="{sha}")\n',
            f'REV = "{sha}"\nAutoModel.from_pretrained("acme/model", revision=REV)\n',
        )
        for source in valid_sources:
            with self.subTest(source=source):
                self.assertEqual(findings(source), [])

        invalid_sources = (
            'AutoModel.from_pretrained("acme/model", revision="main")\n',
            'AutoModel.from_pretrained("acme/model", revision="v1.2.3")\n',
            'AutoModel.from_pretrained("acme/model", revision=None)\n',
            'REV = None\nAutoModel.from_pretrained("acme/model", revision=REV)\n',
            'REV = "main"\nAutoModel.from_pretrained("acme/model", revision=REV)\n',
            'AutoModel.from_pretrained("acme/model", revision=UNKNOWN)\n',
            'REV = resolve_revision()\nAutoModel.from_pretrained("acme/model", revision=REV)\n',
            f'REV = "{sha}"\ndef load(REV):\n    AutoModel.from_pretrained("acme/model", revision=REV)\n',
            f'REV = "{sha}"\ndef load():\n    REV = "main"\n    AutoModel.from_pretrained("acme/model", revision=REV)\n',
            f'REV = "{sha}"\ndef load():\n    import external as REV\n    AutoModel.from_pretrained("acme/model", revision=REV)\n',
            f'REV = "{sha}"\ndef load():\n    from external import revision as REV\n    AutoModel.from_pretrained("acme/model", revision=REV)\n',
            f'REV = "{sha}"\nimport external as REV\nAutoModel.from_pretrained("acme/model", revision=REV)\n',
        )
        for source in invalid_sources:
            with self.subTest(source=source):
                self.assertEqual(len(findings(source)), 1)

    def test_unparseable_file_is_reported_not_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "syntax_error.py.txt", "src/broken.py")
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("Scan incomplete", out)

    def test_findings_never_print_the_secret(self):
        # Threat model TM-04: output goes to public CI logs and the SARIF upload.
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "aws_key.py.txt", "src/bad.py")
            place(tmp, "key_in_markdown.md.txt", "docs/setup.md")
            sarif = Path(tmp) / "out" / "r.sarif"
            sarif.parent.mkdir()
            code, out = run("audit", "--target", tmp, "--sarif", str(sarif))
            self.assertEqual(code, 1, out)
            self.assertIn("value redacted", out)
            self.assertNotIn("sha256:", out)  # a hash of the secret would allow guess testing
            self.assertNotIn(AWS_KEY, out)
            self.assertNotIn(AWS_KEY, sarif.read_text(encoding="utf-8"))

    def test_symlink_outside_root_is_not_followed(self):
        # Threat model TM-05: a PR must not make CI read files outside the checkout.
        with tempfile.TemporaryDirectory() as outside, tempfile.TemporaryDirectory() as tmp:
            place(outside, "aws_key.py.txt", "secret.py")
            symlink_or_skip(self, Path(tmp) / "link.py", Path(outside) / "secret.py")
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("Symlink points outside the scan root", out)
            self.assertNotIn("Exposed AWS Access Key ID", out)

    def test_documentation_placeholder_key_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "placeholder_key.md.txt", "docs/example.md")
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 0, out)

    def test_clean_code_with_url_fragment_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "clean.py.txt", "src/ok.py")
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 0, out)


class FilescanReviewRegressionTests(unittest.TestCase):
    def test_non_sensitive_findings_do_not_include_source_snippets(self):
        line = "requests.get(url, verify=False) # customer-private-note"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "client.py"
            path.write_text(line + "\n", encoding="utf-8")
            findings = tv.scan_file_for_ztc(path, Path(tmp))

        finding = next(f for f in findings if f[3] == "TRISU-ZTC-01")
        self.assertEqual(finding[4], "Insecure TLS Verification Bypass (verify=False)")
        self.assertNotIn("customer-private-note", finding[4])

    def test_provider_credentials_get_non_waivable_ztc_finding(self):
        credential = "sk-" + "Ab9" * 8
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "provider.ts"
            path.write_text(f"provider_key = '{credential}'\n", encoding="utf-8")
            findings = tv.scan_file_for_ztc(path, Path(tmp))

        provider_findings = [f for f in findings if f[3] == "TRISU-ZTC-03"]
        self.assertEqual(len(provider_findings), 1)
        self.assertIn("value redacted", provider_findings[0][4])
        self.assertNotIn(credential, provider_findings[0][4])
        self.assertIn("TRISU-ZTC-03", tv.NON_WAIVABLE_RULES)

    def test_shadow_provider_credentials_also_get_ztc_finding(self):
        credential = "sk-" + "Q7v" * 8
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "provider.txt"
            path.write_text(f"token = '{credential}'\n", encoding="utf-8")
            findings = tv.scan_file_for_shadow_ai(
                path, Path(tmp),
                {"suppliers": [], "models": [], "datasets": []},
                {"shadow_ai_governance": {}},
            )

        rules = {f[3] for f in findings}
        self.assertIn("TRISU-SHADOW-01", rules)
        self.assertIn("TRISU-ZTC-03", rules)
        self.assertNotIn("TRISU-SHADOW-01", tv.NON_WAIVABLE_RULES)
        self.assertTrue(all("value redacted" in f[4] for f in findings))
        self.assertTrue(all(credential not in f[4] for f in findings))

    def test_prose_scans_provider_keys_and_passwords_but_ignores_placeholders(self):
        credential = "sk-" + "R4m" * 8
        fixture_value = "Tr0ub4dor" + "-2026x"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prose = root / "setup.md"
            prose.write_text(
                f"provider token: '{credential}'\n{'pass' + 'word'} = '{fixture_value}'\n",
                encoding="utf-8",
            )
            findings = tv.scan_file_for_secrets_only(prose, root)

            placeholders = root / "example.txt"
            placeholders.write_text(
                f"provider token: 'sk-{'x' * 24}'\npassword = 'changeme123'\n",
                encoding="utf-8",
            )
            placeholder_findings = tv.scan_file_for_secrets_only(placeholders, root)

        self.assertEqual(len(findings), 2)
        self.assertTrue(all(f[3] == "TRISU-ZTC-03" for f in findings))
        self.assertTrue(all("value redacted" in f[4] for f in findings))
        self.assertTrue(all(credential not in f[4] and fixture_value not in f[4] for f in findings))
        self.assertEqual(placeholder_findings, [])


# Agentic samples. Sinks are split with + so this file passes the repository's own audit.
_SYS, _OS = "os." + "system", "subprocess." + "run"
AGENTIC = {
    "sec06_shell": ("import os\nfrom openai import OpenAI\nclient = OpenAI()\n"
                    "def run(task):\n"
                    "    resp = client.chat.completions.create(model='m', max_tokens=50, messages=[{'role': 'user', 'content': task}])\n"
                    "    cmd = resp.choices[0].message.content\n"
                    f"    {_SYS}(cmd)\n"),
    "sec06_sql": ("import anthropic\nc = anthropic.Anthropic()\n"
                  "def q(cur, ask):\n"
                  "    msg = c.messages.create(model='m', max_tokens=100, messages=[{'role': 'user', 'content': ask}])\n"
                  "    sql = msg.content[0].text.strip()\n"
                  "    cur.execute(sql)\n"),
    "sec06_validated": ("import os\nfrom pydantic import BaseModel\nclass Plan(BaseModel):\n    step: str\n"
                        "def run(client, task):\n"
                        "    raw = client.responses.create(model='m', max_output_tokens=50, input=task).output_text\n"
                        "    plan = Plan.model_validate_json(raw)\n"
                        f"    {_OS}(['echo', plan.step])\n"),
    "sec06_unrelated": ("import os\ndef run(client, task):\n"
                        "    resp = client.messages.create(model='m', max_tokens=10, messages=[])\n"
                        "    print(resp)\n"
                        f"    {_SYS}('ls')\n"),
    "sec02_fstring": ("def ask(client, user_input):\n"
                      "    return client.chat.completions.create(model='m', max_tokens=10, messages=[\n"
                      "        {'role': 'system', 'content': f'You are a helper. The user said: {user_input}'}])\n"),
    "sec02_kwarg": ("def ask(client, query):\n"
                    "    return client.messages.create(model='m', max_tokens=10, system='Answer: ' + query, messages=[])\n"),
    "sec02_ok": ("TODAY = '2026-12-14'\ndef ask(client, user_input, tools_text):\n"
                 "    return client.chat.completions.create(model='m', max_tokens=10, messages=[\n"
                 "        {'role': 'system', 'content': f'Date {TODAY}. Tools: {tools_text}'},\n"
                 "        {'role': 'user', 'content': user_input}])\n"),
    "sec03_tool": ("import os\nfrom agents import function_tool\n"
                   "@function_tool\ndef run_command(cmd: str) -> str:\n"
                   f"    return str({_SYS}(cmd))\n"),
    "sec03_ok": ("from agents import function_tool\n"
                 "@function_tool\ndef get_weather(city: str) -> str:\n    return 'sunny in ' + city\n"),
    "sec04_repl": ("from langchain_experimental.tools import PythonREPLTool\ntools = [PythonREPLTool()]\n"),
    "sec04_flag": ("def build(create_pandas_dataframe_agent, llm, df):\n"
                   "    return create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)\n"),
    "sec04_local": ("from smolagents import CodeAgent\ndef build(model):\n"
                    "    return CodeAgent(tools=[], model=model, executor_type='local')\n"),
    "sec04_other_sdk": ("from agents import ShellTool\ntool = ShellTool(environment={'type': 'container_auto'})\n"),
    "sec04_sandboxed": ("from smolagents import CodeAgent\ndef build(model):\n"
                        "    return CodeAgent(tools=[], model=model, executor_type='docker')\n"),
    "sec08_nocap": ("def ask(client, q):\n"
                    "    return client.chat.completions.create(model='m', messages=[{'role': 'user', 'content': q}])\n"),
    "sec08_ok": ("def ask(client, q, **opts):\n"
                 "    a = client.chat.completions.create(model='m', max_completion_tokens=200, messages=[])\n"
                 "    b = client.responses.create(model='m', input=q, **opts)\n    return a, b\n"),
    "mcp05_unbounded": ("def build(AgentExecutor, agent, tools):\n"
                        "    return AgentExecutor(agent=agent, tools=tools, max_iterations=None)\n"),
    "mcp05_ok": ("async def go(Runner, agent):\n    return await Runner.run(agent, 'hi', max_turns=10)\n"),
}


MEDIUM_BLOCKS = 'governance:\n  blocking_severities:\n    - "CRITICAL"\n    - "HIGH"\n    - "MEDIUM"\n'


class RuleCoverageTests(unittest.TestCase):
    """ADR-0012: every rule the scanner emits has at least one test that triggers it.
    Inline samples are written to a temp dir; none of them is a real secret. Samples are split
    with + so this file itself passes the repository's own audit."""
    CASES = [
        ("audit", {"src/pii.py": 'ssn = "123-' + '45-6789"\n'}, "TRISU-DLIT-02"),
        ("audit", {"src/rag.py": "docs = vector_store.similarity_search(query)\n"}, "TRISU-DLIT-03"),
        ("audit", {"src/agent.py": "result = execute_tool_" + "dynamically(name, args)\n"}, "TRISU-ZTC-08"),
        ("audit", {"src/llm.py": "import anthropic\n"}, "TRISU-SHADOW-01"),
        ("audit", {"src/llm.py": "import openai\n"}, "TRISU-SHADOW-02"),
        ("audit", {"src/llm.py": 'URL = "https://api.' + 'openai.com/v1/chat/completions"\n'}, "TRISU-SHADOW-03"),
        ("audit", {"src/rag.py": "import chromadb\n"}, "TRISU-SHADOW-06"),
        ("shadow", {"ai-bom.json": '{"bomFormat": "CycloneDX", "components": [{"type": "machine-learning-model", "name": "m1"}]}\n'}, "TRISU-SHADOW-04"),
        ("oss", {"requirements.txt": "requests>=2.0\n"}, "TRISU-OSS-01"),
        ("shadow", {".mcp.json": '{"mcpServers": {"r": {"url": "http://tools.example.org/mcp"}}}\n'}, "TRISU-MCP-01"),
        ("shadow", {".mcp.json": '{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "pkg@1.0.0", "/"]}}}\n'}, "TRISU-MCP-02"),
        ("shadow", {".mcp.json": '{"mcpServers": {"d": {"command": "docker", "args": ["run", "--privileged", "img@sha256:' + "ab" * 32 + '"]}}}\n'}, "TRISU-MCP-03"),
        ("oss", {"package.json": '{"name": "x", "license": "AGPL-3.0"}\n', "package-lock.json": "{}\n"}, "TRISU-OSS-03"),
        ("oss", {"requirements.txt": "reqeusts==1.0.0\n"}, "TRISU-OSS-04"),
        ("oss", {"ai-bom.json": '{"bomFormat": "SPDX", "components": [{"name": "x"}]}\n'}, "TRISU-OSS-05"),
        # Patch 0030 / ADR-0022: LLM and agentic application checks
        ("audit", {"src/a.py": AGENTIC["sec06_shell"]}, "TRISU-SEC-06"),
        ("audit", {"src/a.py": AGENTIC["sec02_fstring"]}, "TRISU-SEC-02"),
        ("audit", {"src/a.py": AGENTIC["sec03_tool"]}, "TRISU-SEC-03"),
        ("audit", {"src/a.py": AGENTIC["sec04_repl"]}, "TRISU-SEC-04"),
        # MEDIUM: blocks only when the policy lists MEDIUM (otherwise advisory, see SeverityGateTests).
        ("audit", {"src/a.py": AGENTIC["sec08_nocap"], "trisuella.config.yaml": MEDIUM_BLOCKS}, "TRISU-SEC-08"),
        ("audit", {"src/a.py": AGENTIC["mcp05_unbounded"]}, "TRISU-MCP-05"),
    ]

    def test_each_emitted_rule_triggers(self):
        for command, files, rule in self.CASES:
            with self.subTest(rule=rule, command=command), tempfile.TemporaryDirectory() as tmp:
                for dest, text in files.items():
                    path = Path(tmp) / dest
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding="utf-8")
                code, out = run(command, "--target", tmp)
                self.assertEqual(code, 1, out)
                self.assertIn(rule, out)

    def test_target_bom_is_used_not_the_installation_bom(self):
        # Threat model TM-14: a scanned repo is reconciled against its own AI-BoM.
        bom = ('{"bomFormat": "CycloneDX", "components": [{"type": "machine-learning-model", '
               '"name": "gpt", "supplier": {"name": "OpenAI"}}]}')
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "ai-bom.json").write_text(bom, encoding="utf-8")
            (Path(tmp) / "app.py").write_text("import openai\n", encoding="utf-8")
            code, out = run("audit", "--target", tmp)
            self.assertNotIn("TRISU-SHADOW-01", out)

    def test_every_emitted_rule_has_a_test(self):
        tested = {rule for _, _, rule in DetectionTests.CASES} | {rule for _, _, rule in self.CASES}
        missing = sorted(tv.scanner_emitted_rule_ids() - tested)
        self.assertEqual(missing, [], f"Rules emitted by the scanner with no triggering test: {missing}")


def write_waivers(tmp, *entries, raw=None):
    path = Path(tmp) / "trisuella.waivers.json"
    path.write_text(raw if raw is not None else json.dumps({"waivers": list(entries)}), encoding="utf-8")


def waiver(rule="TRISU-ZTC-07", path="src/*.py", days=30, **extra):
    w = {"rule": rule, "path": path, "reason": "legacy job, rewrite planned",
         "approved_by": "security-lead", "expires": (date.today() + timedelta(days=days)).isoformat()}
    w.update(extra)
    return w


class WaiverTests(unittest.TestCase):
    """ADR-0010 part 2: time-boxed, owned exceptions that stay visible."""

    def test_valid_waiver_suppresses_and_is_reported_in_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "shell_true.py.txt", "src/bad.py")
            write_waivers(tmp, waiver(ticket="SEC-42"))
            sarif = Path(tmp) / "out" / "r.sarif"
            sarif.parent.mkdir()
            code, out = run("audit", "--target", tmp, "--sarif", str(sarif))
            self.assertEqual(code, 0, out)
            self.assertIn("WAIVED", out)
            results = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
            waived = [r for r in results if r.get("suppressions")]
            self.assertEqual(len(waived), 1)
            self.assertEqual(waived[0]["ruleId"], "TRISU-ZTC-07")
            self.assertEqual(waived[0]["suppressions"][0]["kind"], "external")
            self.assertIn("SEC-42", waived[0]["suppressions"][0]["justification"])

    def test_expired_waiver_fails_the_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "shell_true.py.txt", "src/bad.py")
            write_waivers(tmp, waiver(days=-1))
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("Waiver expired", out)
            self.assertIn("TRISU-ZTC-07", out)

    def test_malformed_waiver_file_fails_closed(self):
        for raw in ("{not json", json.dumps({"waivers": [{"rule": "TRISU-ZTC-07", "path": "src/*.py"}]})):
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as tmp:
                place(tmp, "shell_true.py.txt", "src/bad.py")
                write_waivers(tmp, raw=raw)
                code, out = run("audit", "--target", tmp)
                self.assertEqual(code, 1, out)
                self.assertIn("Waiver file rejected", out)
                self.assertNotIn("WAIVED", out)

    def test_waiver_cannot_be_open_ended(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "shell_true.py.txt", "src/bad.py")
            write_waivers(tmp, waiver(days=tv.WAIVER_MAX_DAYS + 30))
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("Waiver file rejected", out)

    def test_secrets_cannot_be_waived(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "aws_key.py.txt", "src/bad.py")
            write_waivers(tmp, waiver(rule="TRISU-ZTC-03"))
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("cannot be waived", out)

    def test_waiver_only_covers_its_rule_and_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "shell_true.py.txt", "src/bad.py")
            place(tmp, "shell_true.py.txt", "other/bad.py")
            write_waivers(tmp, waiver())
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("other/bad.py", out.replace("\\", "/"))  # Windows prints backslashes

    def test_waiver_applies_to_shadow(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_waivers(tmp, waiver(rule="TRISU-SHADOW-01", path="ai-bom.json"))
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 0, out)
            self.assertIn("WAIVED", out)


# Required attributes for OCSF 1.10.0 Detection Finding (class 2004), taken from
# ocsf-schema v1.10.0: base_event, finding, finding_info, metadata, analytic, file.
OCSF_REQUIRED = ("activity_id", "category_uid", "class_uid", "metadata", "severity_id", "time",
                 "type_uid", "finding_info")
OCSF_SEVERITY_IDS = {0, 1, 2, 3, 4, 5, 6, 99}


def read_ocsf(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


class OcsfTests(unittest.TestCase):
    """ADR-0017: findings as standard OCSF Detection Finding events."""

    def test_sarif_and_ocsf_share_run_id_and_policy_version(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as out:
            place(tmp, "shell_true.py.txt", "src/bad.py")
            sarif, ocsf = Path(out) / "r.sarif", Path(out) / "r.jsonl"
            run("audit", "--target", tmp, "--sarif", str(sarif), "--ocsf", str(ocsf))
            sarif_run = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]
            props = sarif_run["properties"]["trisuella"]
            self.assertEqual(props["command"], "audit")
            self.assertTrue(sarif_run["invocations"][0]["executionSuccessful"])
            event = read_ocsf(ocsf)[0]
            self.assertEqual(props["run_id"], event["metadata"]["correlation_uid"])
            self.assertEqual(props["policy_version"], event["unmapped"]["trisuella"]["policy_version"])

    def assertValidEvent(self, e):
        for key in OCSF_REQUIRED:
            self.assertIn(key, e)
        self.assertEqual((e["category_uid"], e["class_uid"]), (2, 2004))
        self.assertEqual(e["type_uid"], e["class_uid"] * 100 + e["activity_id"])
        self.assertIn(e["severity_id"], OCSF_SEVERITY_IDS)
        self.assertIsInstance(e["time"], int)
        self.assertEqual(e["metadata"]["version"], "1.10.0")
        self.assertIn("name", e["metadata"]["product"])
        self.assertTrue(e["finding_info"]["uid"])
        self.assertEqual(e["finding_info"]["analytic"]["type_id"], 1)
        code = e["vulnerabilities"][0]["affected_code"][0]
        self.assertTrue(code["file"]["name"])
        self.assertEqual(code["file"]["type_id"], 1)
        t = e["unmapped"]["trisuella"]
        for key in ("rule_id", "severity", "policy_version", "evidence_ref"):
            self.assertTrue(t[key], key)
        self.assertTrue(t["policy_version"].startswith("sha256:"))

    def test_audit_writes_valid_detection_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "shell_true.py.txt", "src/bad.py")
            place(tmp, "aws_key.py.txt", "src/key.py")
            ocsf = Path(tmp) / "out" / "events.jsonl"
            ocsf.parent.mkdir()
            code, out = run("audit", "--target", tmp, "--ocsf", str(ocsf))
            self.assertEqual(code, 1, out)
            events = read_ocsf(ocsf)
            self.assertGreaterEqual(len(events), 2)
            for e in events:
                self.assertValidEvent(e)
            rules = {e["finding_info"]["analytic"]["uid"] for e in events}
            self.assertTrue({"TRISU-ZTC-07", "TRISU-ZTC-03"} <= rules)
            self.assertEqual(len({e["metadata"]["correlation_uid"] for e in events}), 1)
            self.assertNotIn(AWS_KEY, ocsf.read_text(encoding="utf-8"))

    def test_waived_finding_is_a_suppressed_event(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "shell_true.py.txt", "src/bad.py")
            write_waivers(tmp, waiver())
            ocsf = Path(tmp) / "out" / "events.jsonl"
            ocsf.parent.mkdir()
            code, out = run("audit", "--target", tmp, "--ocsf", str(ocsf))
            self.assertEqual(code, 0, out)
            events = read_ocsf(ocsf)
            self.assertEqual(len(events), 1)
            self.assertValidEvent(events[0])
            self.assertEqual(events[0]["status_id"], 3)
            self.assertIn("security-lead", events[0]["comment"])

    def test_policy_version_changes_with_the_waiver_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = tv.governance_digest(Path(tmp))
            write_waivers(tmp, waiver())
            self.assertNotEqual(before, tv.governance_digest(Path(tmp)))

    def test_shadow_and_oss_accept_ocsf(self):
        for command in ("shadow", "oss"):
            with self.subTest(command=command), tempfile.TemporaryDirectory() as tmp:
                ocsf = Path(tmp) / "out" / "events.jsonl"
                ocsf.parent.mkdir()
                run(command, "--target", tmp, "--ocsf", str(ocsf))
                for e in read_ocsf(ocsf):
                    self.assertValidEvent(e)


def write_config(tmp, severities):
    lines = ["governance:", "  blocking_severities:"] + [f'    - "{x}"' for x in severities]
    (Path(tmp) / "trisuella.config.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")


class GatePolicyTests(unittest.TestCase):
    """Threat model TM-10: blocking_severities may tighten the gate, never loosen it."""

    def test_config_cannot_drop_high(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "clean.py.txt", "src/ok.py")
            write_config(tmp, ["CRITICAL"])
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("Gate policy", out)
            self.assertIn("HIGH", out)

    def test_config_that_keeps_critical_and_high_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "clean.py.txt", "src/ok.py")
            write_config(tmp, ["CRITICAL", "HIGH", "MEDIUM"])
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 0, out)

    def test_gate_policy_finding_cannot_be_waived(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "clean.py.txt", "src/ok.py")
            write_config(tmp, ["CRITICAL"])
            write_waivers(tmp, waiver(rule="TRISU-ZTC-04", path="trisuella.config.yaml"))
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("Gate policy", out)


class PolicyDirTests(unittest.TestCase):
    """Threat model TM-09 / B-22: a pull request cannot loosen the gate that judges it."""

    def test_waiver_added_by_the_pr_does_not_apply(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as base:
            place(tmp, "shell_true.py.txt", "src/bad.py")
            write_waivers(tmp, waiver())
            code, out = run("audit", "--target", tmp, "--policy-dir", base)
            self.assertEqual(code, 1, out)
            self.assertIn("TRISU-ZTC-07", out)
            self.assertIn("differs from the base branch", out)

    def test_waiver_on_the_base_branch_applies(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as base:
            place(tmp, "shell_true.py.txt", "src/bad.py")
            write_waivers(base, waiver())
            code, out = run("audit", "--target", tmp, "--policy-dir", base)
            self.assertEqual(code, 0, out)
            self.assertIn("WAIVED", out)

    def test_config_edit_in_the_pr_is_not_in_effect(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as base:
            place(tmp, "clean.py.txt", "src/ok.py")
            write_config(tmp, ["CRITICAL"])
            write_config(base, ["CRITICAL", "HIGH"])
            code, out = run("audit", "--target", tmp, "--policy-dir", base)
            self.assertEqual(code, 0, out)
            self.assertNotIn("Gate policy:", out)
            self.assertIn("trisuella.config.yaml in the scanned tree differs", out)

    def test_missing_policy_dir_refuses_to_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "clean.py.txt", "src/ok.py")
            for cmd in ("audit", "shadow", "oss"):
                with self.subTest(cmd=cmd):
                    code, out = run(cmd, "--target", tmp, "--policy-dir", str(Path(tmp) / "missing"))
                    self.assertEqual(code, 2, out)

    def test_ocsf_names_the_base_policy(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as base:
            place(tmp, "shell_true.py.txt", "src/bad.py")
            write_waivers(tmp, waiver())
            ocsf = Path(base) / "out.jsonl"
            run("audit", "--target", tmp, "--policy-dir", base, "--ocsf", str(ocsf))
            events = read_ocsf(ocsf)
            self.assertTrue(events)
            expected = tv.governance_digest(Path(base))
            self.assertNotEqual(expected, tv.governance_digest(Path(tmp)))
            for event in events:
                self.assertEqual(event["unmapped"]["trisuella"]["policy_version"], expected)

    def test_gate_workflows_read_policy_from_the_base_branch(self):
        root = HERE.parent.parent.parent
        for wf in (root / ".github/workflows/trisuella-gate.yml",
                   root / "solution/templates/.github/workflows/trisuella-gate.yml"):
            text = wf.read_text(encoding="utf-8")
            with self.subTest(workflow=str(wf.relative_to(root))):
                self.assertIn("github.event.pull_request.base.sha", text)
                for cmd in ("audit", "shadow", "oss"):
                    lines = [l for l in text.splitlines() if f"trisu_validator.py {cmd} " in l]
                    self.assertTrue(lines, cmd)
                    self.assertTrue(all("$POLICY_ARGS" in l for l in lines), cmd)


class ScanLimitTests(unittest.TestCase):
    """B-26: oversized code files block as an incomplete scan; large data files are still checked."""

    def test_oversized_code_file_blocks_and_cannot_be_waived(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "src" / "gen.py"
            big.parent.mkdir()
            big.write_text("x = 1\n" * (tv.MAX_CODE_FILE_BYTES // 6 + 10), encoding="utf-8")
            write_waivers(tmp, waiver(rule="TRISU-ZTC-04", path="src/*.py"))
            for cmd in ("audit", "shadow"):
                with self.subTest(cmd=cmd):
                    code, out = run(cmd, "--target", tmp)
                    self.assertEqual(code, 1, out)
                    self.assertIn("code-scan limit", out)

    def test_excluding_the_directory_clears_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "dist" / "bundle.js"
            big.parent.mkdir()
            big.write_text("var a=1;\n" * (tv.MAX_CODE_FILE_BYTES // 9 + 10), encoding="utf-8")
            code, out = run("audit", "--target", tmp, "--exclude-dir", "dist")
            self.assertEqual(code, 0, out)

    def test_large_data_file_is_streamed_and_still_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "package-lock.json"
            with lock.open("w", encoding="utf-8") as fh:
                fh.write('{"a": 1}\n' * (tv.MAX_CODE_FILE_BYTES // 9 + 10))
                fh.write('{"key": "' + AWS_KEY + '"}\n')
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("TRISU-ZTC-03", out)
            self.assertNotIn(AWS_KEY, out)


class UiPrivacyTests(unittest.TestCase):
    """Threat model TM-13: the local UI makes no third-party requests."""

    def test_ui_loads_nothing_from_other_sites(self):
        html = (HERE.parent.parent / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"""(?:src|href)\s*=\s*["']?(?:https?:)?//""", html))
        self.assertNotIn("@import", html)
        self.assertIn("connect-src 'none'", html)


def write_model_bom(tmp, version="claude-sonnet-4-5-20250929", deployment="hosted-api", hashes=None, artifact=None):
    props = [{"name": "trisuella:sanctioned_status", "value": "approved"},
             {"name": "trisuella:approval_ref", "value": "SEC-1"}]
    if deployment:
        props.append({"name": "trisuella:deployment", "value": deployment})
    if artifact:
        props.append({"name": "trisuella:artifact_path", "value": artifact})
    comp = {"type": "machine-learning-model", "name": "m1", "version": version,
            "supplier": {"name": "Internal"}, "properties": props}
    if hashes is not None:
        comp["hashes"] = hashes
    (Path(tmp) / "ai-bom.json").write_text(json.dumps({"bomFormat": "CycloneDX", "components": [comp]}),
                                          encoding="utf-8")


class ModelPinTests(unittest.TestCase):
    """B-27 / ADR-0019: every model in the AI-BoM is pinned to a version or a verified digest."""

    def test_hosted_model_with_fixed_version_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_model_bom(tmp)
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 0, out)

    def test_hosted_model_with_floating_version_fails(self):
        for version in ("latest", "", "claude-sonnet-latest"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as tmp:
                write_model_bom(tmp, version=version)
                code, out = run("shadow", "--target", tmp)
                self.assertEqual(code, 1, out)
                self.assertIn("without a fixed version", out)

    def test_model_without_deployment_or_digest_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_model_bom(tmp, deployment=None)
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("no SHA-256 or stronger digest", out)

    def test_self_hosted_digest_is_checked_against_the_file(self):
        import hashlib
        with tempfile.TemporaryDirectory() as tmp:
            weights = Path(tmp) / "models" / "m1.safetensors"
            weights.parent.mkdir()
            weights.write_bytes(b"weights-v1")
            good = hashlib.sha256(b"weights-v1").hexdigest()
            write_model_bom(tmp, deployment="self-hosted", artifact="models/m1.safetensors",
                            hashes=[{"alg": "SHA-256", "content": good}])
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 0, out)
            weights.write_bytes(b"weights-tampered")
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("does not match its declared SHA-256 digest", out)

    def test_bad_digest_or_outside_path_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_model_bom(tmp, deployment="self-hosted", hashes=[{"alg": "MD5", "content": "0" * 32}])
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("no SHA-256 or stronger digest", out)
        with tempfile.TemporaryDirectory() as tmp:
            write_model_bom(tmp, deployment="self-hosted", artifact="../outside.bin",
                            hashes=[{"alg": "SHA-256", "content": "a" * 64}])
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("outside the repository", out)


class InitTests(unittest.TestCase):
    """Threat model TM-06/TM-07: init must not clobber files, and its hooks must run."""

    def test_init_refuses_to_overwrite_without_force(self):
        with tempfile.TemporaryDirectory() as tmp:
            mine = Path(tmp) / "CLAUDE.md"
            mine.write_text("my own instructions\n", encoding="utf-8")
            code, out = run("init", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("nothing was written", out)
            self.assertEqual(mine.read_text(encoding="utf-8"), "my own instructions\n")
            self.assertFalse((Path(tmp) / ".cursorrules").exists())
            code, out = run("init", "--target", tmp, "--force")
            self.assertEqual(code, 0, out)
            self.assertNotEqual(mine.read_text(encoding="utf-8"), "my own instructions\n")

    def test_init_refuses_symlinked_destination(self):
        with tempfile.TemporaryDirectory() as outside, tempfile.TemporaryDirectory() as tmp:
            victim = Path(outside) / "victim.txt"
            victim.write_text("keep\n", encoding="utf-8")
            symlink_or_skip(self, Path(tmp) / "CLAUDE.md", victim)
            code, out = run("init", "--target", tmp, "--force")
            self.assertEqual(code, 1, out)
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep\n")

    def test_init_preserves_existing_governance_files_without_force(self):
        for name in ("TRISUELLA-AIDLCA-state.md", "audit.md"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as tmp:
                existing = Path(tmp) / name
                existing.write_text("existing governance data\n", encoding="utf-8")
                code, out = run("init", "--target", tmp)
                self.assertEqual(code, 0, out)
                self.assertEqual(existing.read_text(encoding="utf-8"), "existing governance data\n")
                self.assertTrue((Path(tmp) / ".cursorrules").exists())

    def test_init_refuses_symlinked_governance_files_before_writing(self):
        for name in ("TRISUELLA-AIDLCA-state.md", "audit.md"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as outside, \
                    tempfile.TemporaryDirectory() as tmp:
                victim = Path(outside) / "victim.txt"
                victim.write_text("keep\n", encoding="utf-8")
                symlink_or_skip(self, Path(tmp) / name, victim)
                code, out = run("init", "--target", tmp, "--force")
                self.assertEqual(code, 1, out)
                self.assertEqual(victim.read_text(encoding="utf-8"), "keep\n")
                self.assertFalse((Path(tmp) / ".cursorrules").exists())

    def test_templates_do_not_call_a_path_missing_from_adopting_repos(self):
        templates = HERE.parent.parent / "templates"
        for rel in (".pre-commit-config.yaml", ".github/workflows/trisuella-gate.yml"):
            text = (templates / rel).read_text(encoding="utf-8")
            for line in text.splitlines():
                if "trisu_validator.py" in line and not line.lstrip().startswith("#"):
                    self.assertIn(".trisuella/solution/cli/", line, f"{rel}: {line}")

    def test_pre_commit_hook_manifest_points_at_an_executable(self):
        repo = HERE.parent.parent.parent
        manifest = (repo / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
        for entry in re.findall(r"entry:\s*(\S+)", manifest):
            self.assertTrue((repo / entry).is_file(), entry)
            self.assertTrue(os.access(repo / entry, os.X_OK), entry)


class ExclusionTests(unittest.TestCase):
    def test_tests_directory_is_scanned_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "eval_sink.py.txt", "tests/test_x.py")
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)

    def test_exclusion_is_explicit_and_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "eval_sink.py.txt", "tests/test_x.py")
            code, out = run("audit", "--target", tmp, "--exclude-dir", "tests")
            self.assertEqual(code, 0, out)
            self.assertIn("Skipped directories", out)

    def test_a_file_named_like_the_validator_is_still_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "eval_sink.py.txt", "src/trisu_validator.py")
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)


class CommentStripTests(unittest.TestCase):
    def test_urls_are_not_truncated(self):
        line = 'client.get("https://a.example/x", timeout=5)'
        self.assertEqual(tv._strip_inline_comment(line), line)

    def test_real_comments_are_removed(self):
        self.assertEqual(tv._strip_inline_comment("x = 1  # note"), "x = 1")
        self.assertEqual(tv._strip_inline_comment("go();  // note"), "go();")
        self.assertEqual(tv._strip_inline_comment("# whole line"), "")


class FrameworkSolutionBridgeTests(unittest.TestCase):
    def test_check_passes_on_this_repo(self):
        code, out = run("check")
        self.assertEqual(code, 0, out)

    def test_rules_parses_master_rulebook(self):
        code, out = run("rules")
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"parsed: \d+ unique rules")

    def test_committed_enforcement_map_is_fresh(self):
        code, out = run("map", "--check")
        self.assertEqual(code, 0, out)

    def test_sarif_metadata_ids_are_not_counted_as_detections(self):
        # ADR-0012: these rules have a SARIF description but no detection code.
        emitted = tv.scanner_emitted_rule_ids()
        for rid in ("TRISU-ZTC-02", "TRISU-OSS-02", "TRISU-DLIT-05"):
            self.assertNotIn(rid, emitted)
        self.assertIn("TRISU-SEC-18", emitted)

    def test_every_emitted_rule_id_exists_in_the_rulebook(self):
        text = (tv.find_framework_root() / tv.MASTER_RULES_REL).read_text(encoding="utf-8")
        in_book = set(tv.parse_master_rules(text))
        missing = tv.scanner_emitted_rule_ids() - in_book
        self.assertFalse(missing, f"scanner emits rule IDs absent from the rulebook: {sorted(missing)}")


class RepoLayoutTests(unittest.TestCase):
    """Keeps the framework/solution split from eroding."""
    ROOT = HERE.parents[2]
    EXECUTABLE_SUFFIXES = {".py", ".sh", ".ps1", ".js", ".ts", ".cmd", ".bat", ".exe", ".jar"}
    DOCS = ["README.md", "framework/README.md", "solution/README.md", "COMMERCIAL.md",
            "TRADEMARKS.md", "MIGRATION.md", "CONTRIBUTING.md"]

    def test_framework_contains_no_executable_code(self):
        offenders = [str(p.relative_to(self.ROOT)) for p in (self.ROOT / "framework").rglob("*")
                     if p.is_file() and p.suffix.lower() in self.EXECUTABLE_SUFFIXES]
        self.assertEqual(offenders, [], "framework/ must stay documents-only; move code to solution/")

    def test_top_level_docs_have_no_broken_relative_links(self):
        link = re.compile(r"\]\(([^)\s]+)\)")
        broken = []
        for doc in self.DOCS:
            text = re.sub(r"```.*?```", "", (self.ROOT / doc).read_text(encoding="utf-8"), flags=re.S)
            for target in link.findall(text):
                if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I) or target.startswith("#"):
                    continue
                if not ((self.ROOT / doc).parent / target.split("#")[0]).exists():
                    broken.append((doc, target))
        self.assertEqual(broken, [])

    def test_repo_wide_links_match_known_gaps(self):
        proc = subprocess.run([sys.executable, str(self.ROOT / ".github" / "scripts" / "check_links.py")],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_license_file_is_present_and_apache_based(self):
        text = (self.ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("Apache License", text)
        self.assertIn("END OF TERMS AND CONDITIONS", text)



def write_mcp(tmp, servers, name=".mcp.json", key="mcpServers"):
    """A clean AI-BoM plus an MCP client config, so only MCP findings can fail shadow."""
    write_model_bom(tmp)
    path = Path(tmp) / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({key: servers}, indent=2), encoding="utf-8")


PINNED_NPX = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2026.1.14", "./docs"]}


class McpConfigTests(unittest.TestCase):
    """B-12 / ADR-0021: MCP client configs pin their servers, scope access and hold no secrets."""

    def shadow(self, servers, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            write_mcp(tmp, servers, **kw)
            return run("shadow", "--target", tmp)

    def test_pinned_scoped_config_passes(self):
        code, out = self.shadow({
            "fs": PINNED_NPX,
            "git": {"command": "uvx", "args": ["mcp-server-git==2026.3.1"]},
            "gh": {"command": "docker", "args": ["run", "-i", "--rm", "-e", "GITHUB_TOKEN",
                                                 "ghcr.io/example/mcp@sha256:" + "0" * 64],
                   "env": {"GITHUB_TOKEN": "${env:GITHUB_TOKEN}"}},
            "remote": {"url": "https://mcp.example.com/sse", "headers": {"Authorization": "Bearer ${input:token}"}},
            "local": {"url": "http://localhost:3000/mcp"},
            "script": {"command": "uv", "args": ["--directory", "./srv", "run", "server.py"]},
            "pipx": {"command": "pipx", "args": ["run", "mcp-server-x==1.4.0"]},
        })
        self.assertEqual(code, 0, out)

    def test_unpinned_servers_fail(self):
        cases = [
            {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "./docs"]},
            {"command": "npx", "args": ["-y", "some-server@latest"]},
            {"command": "npx.cmd", "args": ["-y", "some-server@^1.2.0"]},
            {"command": "uvx", "args": ["mcp-server-git"]},
            {"command": "pnpm", "args": ["dlx", "some-server"]},
            {"command": "pipx", "args": ["run", "mcp-server-x"]},
            {"command": "uv", "args": ["tool", "run", "mcp-server-x"]},
            {"command": "docker", "args": ["run", "-i", "--rm", "-e", "X", "ghcr.io/example/mcp:latest"]},
        ]
        for server in cases:
            with self.subTest(server=server):
                code, out = self.shadow({"s": server})
                self.assertEqual(code, 1, out)
                self.assertIn("TRISU-OSS-01", out)

    def test_whole_disk_or_home_access_fails(self):
        for root in ("/", "~", "$HOME", "C:\\"):
            with self.subTest(root=root):
                server = dict(PINNED_NPX, args=["-y", PINNED_NPX["args"][1], root])
                code, out = self.shadow({"fs": server})
                self.assertEqual(code, 1, out)
                self.assertIn("TRISU-MCP-02", out)

    def test_risky_container_flags_fail(self):
        image = "ghcr.io/example/mcp@sha256:" + "0" * 64
        for flags in (["--privileged"], ["--network", "host"], ["-v", "/var/run/docker.sock:/var/run/docker.sock"],
                      ["-v", "/:/host"], ["--cap-add=SYS_ADMIN"]):
            with self.subTest(flags=flags):
                code, out = self.shadow({"d": {"command": "docker", "args": ["run", "-i", *flags, image]}})
                self.assertEqual(code, 1, out)
                self.assertIn("TRISU-MCP-03", out)

    def test_literal_credentials_fail_and_are_redacted(self):
        secret = "s3cr" + "etValue" + "1234567890"
        for server in ({**PINNED_NPX, "env": {"API_KEY": secret}},
                       {"url": "https://mcp.example.com", "headers": {"Authorization": "Bearer " + secret}},
                       {**PINNED_NPX, "args": PINNED_NPX["args"] + ["--token=" + secret]}):
            with self.subTest(server=server):
                code, out = self.shadow({"s": server})
                self.assertEqual(code, 1, out)
                self.assertIn("TRISU-ZTC-03", out)
                self.assertNotIn(secret, out)

    def test_plain_http_remote_fails(self):
        code, out = self.shadow({"r": {"url": "http://10.0.0.5:8080/mcp"}})
        self.assertEqual(code, 1, out)
        self.assertIn("TRISU-MCP-01", out)

    def test_vscode_layout_and_jsonc_are_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_model_bom(tmp)
            path = Path(tmp) / ".vscode" / "mcp.json"
            path.parent.mkdir()
            path.write_text('{\n  // servers for this workspace\n  "servers": {"s": {"command": "uvx", "args": ["mcp-x"]}}\n}\n',
                            encoding="utf-8")
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("TRISU-OSS-01", out)

    def test_unreadable_mcp_config_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_model_bom(tmp)
            (Path(tmp) / ".mcp.json").write_text('{"mcpServers": {', encoding="utf-8")
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("Scan incomplete", out)

    def test_oversized_recognized_mcp_config_is_not_waivable(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_model_bom(tmp)
            (Path(tmp) / ".mcp.json").write_text(" " * (1024 * 1024 + 1024), encoding="utf-8")
            write_waivers(tmp, waiver(rule="TRISU-ZTC-04", path=".mcp.json"))
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("Scan incomplete", out)
            self.assertIn("TRISU-ZTC-04", out)
            self.assertIn("parse limit", out)
            self.assertNotIn("finding(s) waived", out)

    def test_unrelated_oversized_json_remains_bounded_and_unreported(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_model_bom(tmp)
            (Path(tmp) / "package-data.json").write_text(" " * (1024 * 1024 + 1024), encoding="utf-8")
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 0, out)

    def test_unrelated_json_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_model_bom(tmp)
            (Path(tmp) / "data.json").write_text('{"servers": {"a": {"command": "npx", "args": ["x"]}}}', encoding="utf-8")
            code, out = run("shadow", "--target", tmp)
            self.assertEqual(code, 0, out)


class PrecisionTests(unittest.TestCase):
    """Validation run of 13 Dec 2026 on six public AI repos: false-positive classes fixed in patch 0027.
    Samples are split with + so this file passes the repository's own audit."""

    def audit_py(self, code, dest="src/app.py"):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / dest
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(code, encoding="utf-8")
            return run("audit", "--target", tmp)

    def test_methods_named_exec_are_not_builtin_exec(self):
        code, out = self.audit_py("async def f(session, sandbox, cmd):\n"
                                  "    await session." + "exec(cmd)\n"
                                  "    return await sandbox.process." + "exec('ls')\n")
        self.assertNotIn("TRISU-ZTC-05", out)
        self.assertEqual(code, 0, out)

    def test_builtin_exec_and_eval_still_fail(self):
        for call in ("ex" + "ec(user_code)\n", "ev" + "al(user_code)\n", "import builtins\nbuiltins.ex" + "ec(user_code)\n"):
            with self.subTest(call=call):
                code, out = self.audit_py("user_code = input()\n" + call)
                self.assertEqual(code, 1, out)
                self.assertIn("TRISU-ZTC-05", out)

    def test_text_in_strings_and_docstrings_is_not_code(self):
        sample = ('def load(name):\n'
                  '    """Loading from the Hub needs you to pass `trust_remote' + '_code=True`."""\n'
                  '    raise ValueError("pass trust_remote' + '_code=True to run os.sys' + 'tem(\':\')")\n')
        code, out = self.audit_py(sample)
        self.assertNotIn("TRISU-SEC-18", out)
        self.assertNotIn("TRISU-ZTC-07", out)
        self.assertEqual(code, 0, out)

    def test_javascript_regexp_exec_is_not_eval(self):
        code, out = self.audit_py("const m = /^v(\\d+)$/." + "exec(tag);\n", dest="src/tag.ts")
        self.assertNotIn("TRISU-ZTC-05", out)
        self.assertEqual(code, 0, out)

    def test_javascript_eval_new_function_and_child_process_fail(self):
        for line, rule in (("ev" + "al(input);\n", "TRISU-ZTC-05"), ("const f = new Fun" + "ction(body);\n", "TRISU-ZTC-05"),
                           ("child_process." + "exec(cmd);\n", "TRISU-ZTC-07")):
            with self.subTest(line=line):
                code, out = self.audit_py(line, dest="src/a.js")
                self.assertEqual(code, 1, out)
                self.assertIn(rule, out)

    def test_trust_remote_code_in_a_dict_fails(self):
        code, out = self.audit_py('kwargs = {"trust_remote' + '_code": True}\n')
        self.assertEqual(code, 1, out)
        self.assertIn("TRISU-SEC-18", out)

    def test_shell_true_on_any_call_fails(self):
        code, out = self.audit_py("async def f(session, cmd):\n    await session.run_cmd(cmd, shell" + "=True)\n")
        self.assertEqual(code, 1, out)
        self.assertIn("TRISU-ZTC-07", out)

    def test_sarif_paths_are_relative_to_the_target(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as out_dir:
            (Path(tmp) / "src").mkdir()
            (Path(tmp) / "src" / "bad.py").write_text("ev" + "al(input())\n", encoding="utf-8")
            sarif = Path(out_dir) / "r.sarif"
            run("audit", "--target", tmp, "--sarif", str(sarif))
            uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                    for r in json.loads(sarif.read_text())["runs"][0]["results"]]
            self.assertIn("src/bad.py", uris)
            self.assertFalse(any(u.startswith("/") for u in uris), uris)

class OssManifestTests(unittest.TestCase):
    """Patch 0028: trisu oss checks every manifest in the tree and never passes what it cannot read."""

    def oss(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            for rel, text in files.items():
                path = Path(tmp) / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            return run("oss", "--target", tmp)

    PYPROJECT = '[project]\nname = "x"\nversion = "1.0"\ndependencies = ["requests>=2"]\n'

    def test_pyproject_without_lockfile_fails(self):
        code, out = self.oss({"pyproject.toml": self.PYPROJECT})
        self.assertEqual(code, 1, out)
        self.assertIn("[TRISU-OSS-01] pyproject.toml", out)

    def test_pyproject_with_lockfile_passes(self):
        for lock in ("uv.lock", "poetry.lock", "pdm.lock", "pylock.toml"):
            code, out = self.oss({"pyproject.toml": self.PYPROJECT, lock: "# lock\n"})
            self.assertEqual(code, 0, f"{lock}: {out}")

    def test_pyproject_without_dependencies_passes(self):
        code, out = self.oss({"pyproject.toml": '[project]\nname = "x"\nversion = "1.0"\n'})
        self.assertEqual(code, 0, out)

    def test_poetry_dependencies_need_lockfile(self):
        code, out = self.oss({"pyproject.toml": '[tool.poetry.dependencies]\npython = "^3.11"\nhttpx = "^0.27"\n'})
        self.assertEqual(code, 1, out)
        self.assertIn("TRISU-OSS-01", out)

    def test_nested_manifests_are_checked(self):
        code, out = self.oss({"examples/app/requirements.txt": "fastapi>=0.110\n",
                              "services/api/requirements-dev.txt": "pytest\n"})
        self.assertEqual(code, 1, out)
        self.assertIn("examples/app/requirements.txt:1", out)
        self.assertIn("services/api/requirements-dev.txt:1", out)

    def test_workspace_lockfile_in_parent_counts(self):
        code, out = self.oss({"package.json": '{"name": "root", "devDependencies": {"typescript": "5.6.2"}}',
                              "package-lock.json": "{}",
                              "src/server/package.json": '{"name": "srv", "dependencies": {"zod": "3.23.8"}}'})
        self.assertEqual(code, 0, out)

    def test_package_json_with_dependencies_needs_lockfile(self):
        code, out = self.oss({"web/package.json": '{"name": "w", "dependencies": {"react": "18.3.1"}}'})
        self.assertEqual(code, 1, out)
        self.assertIn("[TRISU-OSS-01] web/package.json", out)

    def test_package_json_without_dependencies_passes(self):
        code, out = self.oss({"package.json": '{"name": "x", "private": true}'})
        self.assertEqual(code, 0, out)

    def test_unreadable_manifests_fail_closed(self):
        for name, text in (("package.json", "{not json"), ("pyproject.toml", "[project\nname=")):
            code, out = self.oss({name: text})
            self.assertEqual(code, 1, f"{name}: {out}")
            self.assertIn("Scan incomplete", out)

    def test_discovery_errors_reach_oss_as_blocking_scan_integrity_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            failed_dir = Path(tmp) / "src"

            def failed_walk(path, onerror=None):
                onerror(PermissionError(13, "permission denied", str(failed_dir)))
                return iter(())

            output = io.StringIO()
            with mock.patch.object(command_module.os, "walk", side_effect=failed_walk), \
                    contextlib.redirect_stdout(output):
                code = command_module.cmd_oss(Path(tmp), Path(tmp))
            self.assertEqual(code, 1, output.getvalue())
            self.assertIn("Scan incomplete", output.getvalue())
            self.assertIn("src", output.getvalue())

    def test_requirements_options_and_markers(self):
        code, out = self.oss({"requirements.txt": (
            "--index-url https://pypi.org/simple\n-r base.txt\n-c constraints.txt\n"
            "requests==2.32.3 ; python_version > \"3.8\"\n"
            "idna==3.7 \\\n    --hash=sha256:" + "0" * 64 + "\n-e .\n# comment\n")})
        self.assertEqual(code, 0, out)

    def test_extra_index_url_is_dependency_confusion(self):
        code, out = self.oss({"requirements.txt": "--extra-index-url https://pkgs.example.com/simple\nrequests==2.32.3\n"})
        self.assertEqual(code, 1, out)
        self.assertIn("TRISU-OSS-04", out)

    def test_floating_and_vcs_requirements_fail(self):
        for line in ("requests==2.*", "requests!=2.0", "requests", "-e git+https://github.com/x/y.git#egg=y"):
            code, out = self.oss({"requirements.txt": line + "\n"})
            self.assertEqual(code, 1, f"{line}: {out}")
            self.assertIn("TRISU-OSS-01", out)

    def test_pyproject_license_and_typosquat(self):
        code, out = self.oss({"pyproject.toml": '[project]\nname = "x"\nlicense = "AGPL-3.0-only"\n'
                                                'dependencies = ["reqeusts==1.0"]\n', "uv.lock": "#\n"})
        self.assertEqual(code, 1, out)
        self.assertIn("TRISU-OSS-03", out)
        self.assertIn("TRISU-OSS-04", out)

    def test_pipfile_needs_lock(self):
        code, out = self.oss({"Pipfile": "[packages]\nrequests = \"*\"\n"})
        self.assertEqual(code, 1, out)
        self.assertIn("Pipfile.lock", out)

    def test_excluded_dirs_are_skipped(self):
        code, out = self.oss({"node_modules/x/package.json": '{"name": "x", "dependencies": {"a": "1"}}',
                              ".venv/lib/requirements.txt": "requests\n"})
        self.assertEqual(code, 0, out)


class TraversalIntegrityTests(unittest.TestCase):
    def test_audit_and_shadow_block_on_nonwaivable_traversal_errors(self):
        for command in (command_module.cmd_audit, command_module.cmd_shadow):
            with self.subTest(command=command.__name__), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                failed_dir = root / "src"
                write_waivers(root, waiver(rule="TRISU-ZTC-04", path="src"))

                def failed_walk(path, onerror=None):
                    onerror(PermissionError(13, "permission denied", str(failed_dir)))
                    return iter(())

                output = io.StringIO()
                with mock.patch.object(command_module.os, "walk", side_effect=failed_walk), \
                        contextlib.redirect_stdout(output):
                    code = command(root, root)
                self.assertEqual(code, 1, output.getvalue())
                self.assertIn("Scan incomplete", output.getvalue())
                self.assertNotIn("finding(s) waived", output.getvalue())


class FailOpenHandlerTests(unittest.TestCase):
    """TRISU-ZTC-04 (decision 2026-12-13): flag empty handlers that catch everything, not narrow named ones.
    Samples are split with + so this file passes the repository's own audit."""

    P = "pa" + "ss"

    def audit_handler(self, clause, body=None):
        body = body or self.P
        code = f"def f(path):\n    try:\n        return open(path).read()\n    {clause}:\n        {body}\n"
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text(code, encoding="utf-8")
            return run("audit", "--target", tmp)

    def test_broad_empty_handlers_fail(self):
        for clause in ("except", "except Exception", "except BaseException", "except Exception as err",
                       "except (OSError, Exception)", "except builtins.Exception"):
            code, out = self.audit_handler(clause)
            self.assertEqual(code, 1, f"{clause}: {out}")
            self.assertIn("TRISU-ZTC-04", out)

    def test_other_empty_bodies_fail(self):
        for body in ("...", '"ignore"'):
            code, out = self.audit_handler("except Exception", body)
            self.assertEqual(code, 1, f"{body}: {out}")
            self.assertIn("TRISU-ZTC-04", out)

    def test_continue_in_loop_fails(self):
        code_text = ("def f(paths):\n    for p in paths:\n        try:\n            open(p)\n"
                     "        except Exception:\n            continue\n")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text(code_text, encoding="utf-8")
            code, out = run("audit", "--target", tmp)
        self.assertEqual(code, 1, out)

    def test_narrow_named_exceptions_pass(self):
        for clause in ("except FileNotFoundError", "except (KeyError, IndexError)",
                       "except json.JSONDecodeError", "except asyncio.CancelledError"):
            code, out = self.audit_handler(clause)
            self.assertEqual(code, 0, f"{clause}: {out}")

    def test_broad_handler_that_acts_passes(self):
        code, out = self.audit_handler("except Exception as err", "raise RuntimeError('read failed') from err")
        self.assertEqual(code, 0, out)

    def test_regex_fallback_on_unparseable_file_still_flags(self):
        # A file that does not parse is itself a ZTC-04 finding; the regex also catches `except Exception as e: pass`.
        code_text = "def f(:\n    try:\n        x()\n    except Exception as e: " + self.P + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "app.py").write_text(code_text, encoding="utf-8")
            code, out = run("audit", "--target", tmp)
        self.assertEqual(code, 1, out)
        self.assertIn("Fail-Open Exception Suppression", out)


class AgenticCheckTests(unittest.TestCase):
    """Patch 0030 / ADR-0022: LLM and agentic checks fire on the unsafe shape and stay quiet on the safe one."""

    def rules_for(self, key):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "a.py").write_text(AGENTIC[key], encoding="utf-8")
            _, out = run("audit", "--target", tmp)
        return set(re.findall(r"\[(TRISU-(?:SEC|MCP)-\d+)\]", out)), out

    def assertFires(self, key, rule):
        rules, out = self.rules_for(key)
        self.assertIn(rule, rules, out)

    def assertQuiet(self, key, rule):
        rules, out = self.rules_for(key)
        self.assertNotIn(rule, rules, out)

    def test_model_output_into_sinks(self):
        self.assertFires("sec06_shell", "TRISU-SEC-06")
        self.assertFires("sec06_sql", "TRISU-SEC-06")
        self.assertQuiet("sec06_validated", "TRISU-SEC-06")
        self.assertQuiet("sec06_unrelated", "TRISU-SEC-06")

    def test_user_text_in_system_prompt(self):
        self.assertFires("sec02_fstring", "TRISU-SEC-02")
        self.assertFires("sec02_kwarg", "TRISU-SEC-02")
        self.assertQuiet("sec02_ok", "TRISU-SEC-02")

    def test_tools_with_shell(self):
        self.assertFires("sec03_tool", "TRISU-SEC-03")
        self.assertQuiet("sec03_ok", "TRISU-SEC-03")

    def test_unsandboxed_execution(self):
        for key in ("sec04_repl", "sec04_flag", "sec04_local"):
            self.assertFires(key, "TRISU-SEC-04")
        self.assertQuiet("sec04_other_sdk", "TRISU-SEC-04")
        self.assertQuiet("sec04_sandboxed", "TRISU-SEC-04")

    def test_token_caps_and_loop_bounds(self):
        self.assertFires("sec08_nocap", "TRISU-SEC-08")
        self.assertQuiet("sec08_ok", "TRISU-SEC-08")
        self.assertFires("mcp05_unbounded", "TRISU-MCP-05")
        self.assertQuiet("mcp05_ok", "TRISU-MCP-05")


class PackageLayoutTests(unittest.TestCase):
    """The scanner is split into the trisuella_cli package (ADR-0023); these keep the split safe."""
    ROOT = HERE.parents[2]
    PKG = HERE.parent / "trisuella_cli"

    def test_shim_reexports_every_public_and_private_name(self):
        import importlib
        for name in tv.trisuella_cli.MODULES:
            module = importlib.import_module(f"trisuella_cli.{name}")
            for attr in vars(module):
                if not attr.startswith("__"):
                    self.assertTrue(hasattr(tv, attr), f"trisu_validator does not re-export {name}.{attr}")

    def test_modules_import_only_from_earlier_modules(self):
        import ast
        order = list(tv.trisuella_cli.MODULES)
        for name in order:
            tree = ast.parse((self.PKG / f"{name}.py").read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module in order:
                    self.assertLess(order.index(node.module), order.index(name),
                                    f"{name} imports from later module {node.module}")

    def test_scanner_skips_every_package_module_by_real_path(self):
        on_disk = {p.resolve() for p in self.PKG.glob("*.py")} | {(HERE.parent / "trisu_validator.py").resolve()}
        self.assertEqual(set(tv.SELF_PATHS), on_disk)
        with tempfile.TemporaryDirectory() as tmp:
            place(tmp, "eval_sink.py.txt", "src/trisuella_cli/core.py")
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, "a file named like a package module elsewhere is still scanned")

    def test_version_has_one_source(self):
        pyproject = (HERE.parent / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('dynamic = ["version"]', pyproject)
        self.assertIn('attr = "trisuella_cli._version.VERSION"', pyproject)
        project_table = pyproject.split("[project]", 1)[1].split("\n[", 1)[0]
        self.assertNotRegex(project_table, r'(?m)^version\s*=')
        self.assertNotIn("version=", (HERE.parent / "setup.py").read_text(encoding="utf-8"))
        self.assertEqual(tv.VERSION, tv.trisuella_cli.__version__)
        code, out = run("--help")
        self.assertIn(f"v{tv.VERSION}", out)


class ReleasePipelineTests(unittest.TestCase):
    """Checks on the workflows and release build inputs (ADR-0023), read as text (no YAML dependency)."""
    ROOT = HERE.parents[2]
    WORKFLOWS = ROOT / ".github" / "workflows"

    def test_every_action_is_pinned_to_a_commit_sha(self):
        uses = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
        for wf in sorted(self.WORKFLOWS.glob("*.yml")):
            for n, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
                m = uses.match(line)
                if m and not m.group(1).startswith("./"):
                    self.assertRegex(m.group(1), r"@[0-9a-f]{40}$", f"{wf.name}:{n} is not pinned to a SHA")

    def test_release_workflow_grants_permissions_per_job(self):
        text = (self.WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^permissions: \{\}$")
        self.assertNotIn("secrets.", text, "PyPI upload uses trusted publishing, not a stored token")
        self.assertNotIn("pull_request", text)
        jobs = re.split(r"(?m)^  (?=[a-z][\w-]*:\n)", text.split("\njobs:\n", 1)[1])
        body = {j.split(":", 1)[0]: j for j in jobs if j.strip()}
        self.assertEqual(set(body), {"build", "publish-pypi", "github-release"})
        self.assertIn("contents: read", body["build"])
        self.assertNotIn("contents: write", body["build"] + body["publish-pypi"])
        self.assertIn("environment:", body["publish-pypi"])
        self.assertNotIn("id-token", body["github-release"])

    def test_release_build_tools_are_hash_pinned(self):
        reqs = (HERE.parent / "requirements-release.txt").read_text(encoding="utf-8")
        entries = re.findall(r"(?m)^([A-Za-z0-9_.-]+)==([\w.]+) \\\n\s+--hash=sha256:[0-9a-f]{64}$", reqs)
        names = [n.lower() for n, _ in entries]
        self.assertEqual(sorted(names), ["build", "packaging", "pyproject-hooks", "setuptools"])
        self.assertEqual(len(re.findall(r"(?m)^[A-Za-z0-9_.-]+==", reqs)), len(entries))

    def test_dependabot_watches_actions_and_release_tools(self):
        text = (self.ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
        self.assertIn('package-ecosystem: "github-actions"', text)
        self.assertIn('directory: "/solution/cli"', text)


class SeverityGateTests(unittest.TestCase):
    """CRITICAL and HIGH always block; MEDIUM and LOW block only when blocking_severities lists them."""

    def audit(self, config=None, sarif=False):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "src" / "a.py"
            path.parent.mkdir(parents=True)
            path.write_text(AGENTIC["sec08_nocap"], encoding="utf-8")
            if config is not None:
                (Path(tmp) / "trisuella.config.yaml").write_text(config, encoding="utf-8")
            args = ["audit", "--target", tmp]
            report = Path(tmp) / "out.sarif"
            if sarif:
                args += ["--sarif", str(report)]
            code, out = run(*args)
            data = json.loads(report.read_text(encoding="utf-8")) if sarif else None
            return code, out, data

    def test_medium_is_advisory_by_default(self):
        code, out, data = self.audit(sarif=True)
        self.assertEqual(code, 0, out)
        self.assertIn("Advisory findings", out)
        self.assertIn("TRISU-SEC-08", out)
        rules = [r["ruleId"] for r in data["runs"][0]["results"]]
        self.assertIn("TRISU-SEC-08", rules, "advisory findings are still exported")

    def test_medium_blocks_when_policy_lists_it(self):
        code, out, _ = self.audit(config=MEDIUM_BLOCKS)
        self.assertEqual(code, 1, out)

    def test_listing_low_does_not_make_medium_block(self):
        code, out, _ = self.audit(config='governance:\n  blocking_severities:\n    - "CRITICAL"\n    - "HIGH"\n    - "LOW"\n')
        self.assertEqual(code, 0, out)

    def test_high_still_blocks_next_to_an_advisory(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            (src / "a.py").write_text(AGENTIC["sec08_nocap"], encoding="utf-8")
            place(tmp, "eval_sink.py.txt", "src/b.py")
            code, out = run("audit", "--target", tmp)
            self.assertEqual(code, 1, out)
            self.assertIn("Advisory findings", out)


if __name__ == "__main__":
    unittest.main()


class ClaimsCheckTests(unittest.TestCase):
    """The docs check that blocks unsupported capability claims (ADR-0006)."""
    ROOT = HERE.parents[2]

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "check_claims", cls.ROOT / ".github" / "scripts" / "check_claims.py")
        cls.cc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.cc)

    def test_overclaim_is_flagged_in_any_doc(self):
        hits = self.cc.scan_text("framework/rules/x.md", "**Status**: Production-Ready\n")
        self.assertEqual([h[1] for h in hits], ["Production-Ready"])

    def test_percent_is_flagged_only_in_claim_docs(self):
        text = "- 100% of VMs enforce IMDSv2\n"
        self.assertEqual(self.cc.scan_text("framework/rules/rule-details/a.md", text), [])
        self.assertEqual(len(self.cc.scan_text("solution/README.md", text)), 1)
        self.assertEqual(len(self.cc.scan_text("wiki/Home.md", text)), 1)

    def test_claim_about_the_tool_is_flagged_anywhere(self):
        hits = self.cc.scan_text("framework/rules/a.md", "`trisu audit` verifies 100% compliance\n")
        self.assertEqual(len(hits), 1)

    def test_evidence_comment_and_code_fences_are_allowed(self):
        text = ("All 23 steps passed: 100% <!-- evidence: run 123 -->\n"
                "```\nproduction-ready\n```\n")
        self.assertEqual(self.cc.scan_text("README.md", text), [])
        self.assertEqual(len(self.cc.scan_text("README.md", "100% <!-- evidence: -->\n")), 1)

    def test_repository_docs_are_clean(self):
        out = subprocess.run([sys.executable, str(self.ROOT / ".github" / "scripts" / "check_claims.py")],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:])


class CrosswalkTests(unittest.TestCase):
    """The AI threat crosswalk (ADR-0008) works out coverage from the scanner, never by hand."""
    ROOT = HERE.parents[2]

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "build_crosswalk", cls.ROOT / ".github" / "scripts" / "build_crosswalk.py")
        cls.bc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.bc)
        cls.data = json.loads(cls.bc.DATA.read_text(encoding="utf-8"))
        cls.emitted = cls.bc.emitted_rules()
        cls.known = cls.bc.known_rules()

    def _copy(self):
        return json.loads(json.dumps(self.data))

    def test_data_is_valid_and_page_is_current(self):
        self.assertEqual(self.bc.validate(self.data, self.emitted, self.known), [])
        out = subprocess.run([sys.executable, str(self.ROOT / ".github" / "scripts" / "build_crosswalk.py"), "--check"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-2000:])

    def test_all_ten_asi_and_llm_items_are_present(self):
        self.assertEqual([e["id"] for e in self.data["frameworks"]["ASI"]], [f"ASI{i:02d}" for i in range(1, 11)])
        self.assertEqual([e["id"] for e in self.data["frameworks"]["LLM"]], [f"LLM{i:02d}" for i in range(1, 11)])

    def test_coverage_follows_the_scanner(self):
        entry = {"rules": ["TRISU-SEC-02"], "detects": "x", "gap": "y"}
        self.assertEqual(self.bc.coverage(entry, {"TRISU-SEC-02"}), "scanner (partial)")
        self.assertEqual(self.bc.coverage(entry, set()), "guidance only")
        self.assertEqual(self.bc.coverage({"rules": []}, set()), "none")
        self.assertNotIn("full", self.bc.render(self.data, self.emitted).split("## Summary")[1])

    def test_claiming_a_check_that_does_not_exist_fails(self):
        data = self._copy()
        asi07 = next(e for e in data["frameworks"]["ASI"] if e["id"] == "ASI07")
        asi07["detects"] = "message signing"
        self.assertTrue(any("ASI07" in e for e in self.bc.validate(data, self.emitted, self.known)))

    def test_unknown_rule_and_bad_atlas_id_fail(self):
        data = self._copy()
        data["frameworks"]["LLM"][0]["rules"].append("TRISU-SEC-99")
        data["frameworks"]["ATLAS"][0]["id"] = "T0051"
        errors = self.bc.validate(data, self.emitted, self.known)
        self.assertTrue(any("TRISU-SEC-99" in e for e in errors))
        self.assertTrue(any("not an ATLAS technique ID" in e for e in errors))

    def test_every_agent_rule_is_mapped_or_explained(self):
        data = self._copy()
        data["not_mapped"] = []
        errors = self.bc.validate(data, self.emitted, self.known)
        self.assertTrue(any("TRISU-SEC-14" in e for e in errors))


class GapFixTests(unittest.TestCase):
    """Patch 0036: the three benchmark gaps closed (B-15 follow-up). Literals are split so the
    repo's own gate does not read this file as holding a password or a shell call."""

    def _ztc(self, name, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_text(text, encoding="utf-8")
            return [f[3] for f in tv.scan_file_for_ztc(path, Path(tmp))]

    def test_renamed_child_process_exec_is_flagged(self):
        mod = "child" + "_process"
        for src in (f"const cp = require('{mod}');\ncp.exec('ls ' + d);\n",
                    f"import * as p from 'node:{mod}';\np.execSync(cmd);\n",
                    f"const {{ exec: run }} = require('{mod}');\nrun('ls ' + d);\n",
                    f"require('{mod}').exec(cmd);\n"):
            with self.subTest(src=src):
                self.assertIn("TRISU-ZTC-07", self._ztc("a.js", src))

    def test_renamed_child_process_execfile_is_clean(self):
        mod = "child" + "_process"
        src = f"const cp = require('{mod}');\ncp.execFile('ls', [d]);\n"
        self.assertNotIn("TRISU-ZTC-07", self._ztc("a.js", src))

    def test_sql_built_earlier_is_flagged(self):
        q = "SELECT * FROM t WHERE n = "
        for body in (f"    q = f\"{q}'{{name}}'\"\n    cur.execute(q)\n",
                     f"    q = \"{q}1\"\n    q += f\" OR n = '{{name}}'\"\n    cur.execute(q)\n",
                     f"    cur.execute(\"{q}'{{}}'\".format(name))\n"):
            with self.subTest(body=body):
                self.assertIn("TRISU-ZTC-01", self._ztc("db.py", "def f(cur, name):\n" + body))

    def test_sql_from_self_or_argument_blocks(self):
        def sev(body):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "db.py"
                path.write_text(body, encoding="utf-8")
                return {f[2] for f in tv.scan_file_for_ztc(path, Path(tmp)) if f[3] == "TRISU-ZTC-01"}
        from_self = "class S:\n    def f(self, c):\n        c.execute(f\"SELECT 1 FROM {self.table} WHERE a = ?\", (1,))\n"
        from_arg = "def f(c, table):\n    c.execute(f\"SELECT 1 FROM {table} WHERE a = ?\", (1,))\n"
        # Maintainer decision 2026-12-17: a table name from self or a constant blocks too.
        self.assertEqual(sev(from_self), {"CRITICAL"})
        self.assertEqual(sev(from_arg), {"CRITICAL"})

    def test_sql_variable_with_parameters_is_clean(self):
        src = "def f(cur, name):\n    q = \"SELECT * FROM t WHERE n = %s\"\n    cur.execute(q, (name,))\n"
        self.assertNotIn("TRISU-ZTC-01", self._ztc("db.py", src))

    def test_password_literal_is_flagged_and_redacted(self):
        value = "Tr0ub4dor" + "-2026x"
        src = "DB_PASS" + f"WORD = \"{value}\"\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cfg.py"
            path.write_text(src, encoding="utf-8")
            found = [f for f in tv.scan_file_for_ztc(path, Path(tmp)) if f[3] == "TRISU-ZTC-03"]
        self.assertEqual(len(found), 1)
        self.assertNotIn(value, found[0][4])

    def test_password_references_and_labels_are_clean(self):
        name = "pass" + "word"
        for line in (f"{name} = os.environ['DB']", f"{name}: \"${{DB_PASS}}\"", f"{name} = \"DB_{name.upper()}\"",
                     f"autocomplete_{name} = \"new-{name}\"", f"{name} = \"change" + "me123\""):
            with self.subTest(line=line):
                self.assertIsNone(tv.password_literal(line))

    def test_password_is_not_waivable(self):
        self.assertIn("TRISU-ZTC-03", tv.NON_WAIVABLE_RULES)


class SafeIdentifierTests(unittest.TestCase):
    """Patch 0037 (maintainer decision 2026-12-18): table and column names put into SQL text pass
    the gate only in the safe forms OWASP recommends; everything else still blocks."""

    def _flags(self, text):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "db.py"
            path.write_text(text, encoding="utf-8")
            return [f for f in tv.scan_file_for_ztc(path, Path(tmp)) if f[3] == "TRISU-ZTC-01"]

    SAFE = {
        "driver quoting": "def f(cur, conn, t):\n    cur.execute(f\"SELECT * FROM {quote_ident(t, conn)}\")\n",
        "Django quote_name": "def f(cur, conn, t):\n    cur.execute(f\"SELECT * FROM {conn.ops.quote_name(t)}\")\n",
        "SQLAlchemy preparer": "def f(c, d, t):\n    c.execute(f\"SELECT * FROM {d.identifier_preparer.quote(t)}\")\n",
        "psycopg composed": "from psycopg import sql\ndef f(cur, t):\n"
                            "    cur.execute(sql.SQL(\"SELECT * FROM {}\").format(sql.Identifier(t)))\n",
        "fixed mapping": "TABLES = {\"a\": \"alpha\"}\ndef f(cur, k):\n    cur.execute(f\"SELECT * FROM {TABLES[k]}\")\n",
        "lowercase fixed mapping": "tables = {\"a\": \"alpha\"}\ndef f(cur, k):\n"
                                  "    cur.execute(f\"SELECT * FROM {tables[k]}\")\n",
        "mapping in a variable": "TABLES = {\"a\": \"alpha\"}\ndef f(cur, k):\n    t = TABLES.get(k)\n"
                                 "    cur.execute(f\"SELECT * FROM {t}\")\n",
        "checked against a set": "ALLOWED = {\"a\", \"b\"}\ndef f(cur, t):\n    if t not in ALLOWED:\n"
                                 "        raise ValueError(t)\n    cur.execute(f\"SELECT * FROM {t}\")\n",
        "isidentifier check": "def f(cur, t):\n    if not t.isidentifier():\n        raise ValueError(t)\n"
                              "    cur.execute(f\"SELECT * FROM {t}\")\n",
        "assert in a tuple": "def f(cur, t):\n    assert t in (\"a\", \"b\")\n    cur.execute(f\"SELECT * FROM {t}\")\n",
        "constructor checks it": "class S:\n    def __init__(self, t=\"x\"):\n        if not t.isidentifier():\n"
                                 "            raise ValueError(t)\n        self.t = t\n    def q(self, cur):\n"
                                 "        cur.execute(f\"SELECT * FROM {self.t}\")\n",
        "class literal": "class S:\n    t = \"users\"\n    def q(self, cur):\n        cur.execute(f\"SELECT * FROM {self.t}\")\n",
        "literal extended by a literal": "def f(cur):\n    t = \"idx\"\n    t += \"_\"\n"
                                         "    cur.execute(f\"CREATE INDEX {t} ON a(b)\")\n",
        "module literal": "TABLE = \"users\"\ndef f(cur):\n    cur.execute(f\"SELECT * FROM {TABLE}\")\n",
    }
    UNSAFE = {
        "constructor argument": "class S:\n    def __init__(self, t=\"x\"):\n        self.t = t\n    def q(self, cur):\n"
                                "        cur.execute(f\"SELECT * FROM {self.t}\")\n",
        "checked, then reassigned": "class S:\n    def __init__(self, t=\"x\"):\n        if not t.isidentifier():\n"
                                    "            raise ValueError(t)\n        self.t = t\n    def use(self, t):\n"
                                    "        self.t = t\n    def q(self, cur):\n"
                                    "        cur.execute(f\"SELECT * FROM {self.t}\")\n",
        "set by a parent class": "class S(Base):\n    def q(self, cur):\n        cur.execute(f\"SELECT * FROM {self.t}\")\n",
        "check that does not stop": "def f(cur, t):\n    if not t.isidentifier():\n        print(t)\n"
                                    "    cur.execute(f\"SELECT * FROM {t}\")\n",
        "literal extended by a caller": "def f(cur, x):\n    t = \"users\"\n    t += x\n"
                                        "    cur.execute(f\"SELECT * FROM {t}\")\n",
        "check after use": "def f(cur, t):\n    cur.execute(f\"SELECT * FROM {t}\")\n    assert t.isidentifier()\n",
        "URL quoting is not SQL quoting": "def f(cur, t):\n    cur.execute(f\"SELECT * FROM {quote(t)}\")\n",
        "lookup with a caller default": "TABLES = {\"a\": \"b\"}\ndef f(cur, k, d):\n"
                                        "    cur.execute(f\"SELECT * FROM {TABLES.get(k, d)}\")\n",
        "uppercase dynamic collection": "ALLOWED = load_allowed()\ndef f(cur, t):\n"
                                        "    if t not in ALLOWED:\n        raise ValueError(t)\n"
                                        "    cur.execute(f\"SELECT * FROM {t}\")\n",
        "local dynamic collection": "def f(cur, t):\n    ALLOWED = load_allowed()\n"
                                    "    if t not in ALLOWED:\n        raise ValueError(t)\n"
                                    "    cur.execute(f\"SELECT * FROM {t}\")\n",
        "parameter shadows fixed collection": "ALLOWED = {\"a\", \"b\"}\ndef f(cur, t, ALLOWED):\n"
                                              "    if t not in ALLOWED:\n        raise ValueError(t)\n"
                                              "    cur.execute(f\"SELECT * FROM {t}\")\n",
        "unsafe collection rebinding": "ALLOWED = {\"a\", \"b\"}\nALLOWED = load_allowed()\n"
                                       "def f(cur, t):\n    if t not in ALLOWED:\n"
                                       "        raise ValueError(t)\n    cur.execute(f\"SELECT * FROM {t}\")\n",
        "subscript mutation of fixed mapping": "TABLES = {\"x\": \"safe\"}\nTABLES[\"x\"] = user_input\n"
                                               "def f(cur, k):\n"
                                               "    cur.execute(f\"SELECT * FROM {TABLES[k]}\")\n",
        "subscript deletion from fixed mapping": "TABLES = {\"x\": \"safe\"}\ndel TABLES[\"x\"]\n"
                                                  "def f(cur, k):\n"
                                                  "    cur.execute(f\"SELECT * FROM {TABLES[k]}\")\n",
        "subscript mutation of inherited mapping": "TABLES = {\"x\": \"safe\"}\n"
                                                   "def f(cur, k, value):\n"
                                                   "    TABLES[\"x\"] = value\n"
                                                   "    cur.execute(f\"SELECT * FROM {TABLES[k]}\")\n",
        "mutation through collection alias": "TABLES = {\"x\": \"safe\"}\nALIASES = TABLES\n"
                                             "ALIASES[\"x\"] = user_input\n"
                                             "def f(cur, k):\n"
                                             "    cur.execute(f\"SELECT * FROM {TABLES[k]}\")\n",
        "mutation through local alias": "TABLES = {\"x\": \"safe\"}\n"
                                        "def f(cur, k, value):\n"
                                        "    alias = TABLES\n"
                                        "    alias[\"x\"] = value\n"
                                        "    cur.execute(f\"SELECT * FROM {TABLES[k]}\")\n",
        "method mutation of inherited mapping": "TABLES = {\"x\": \"safe\"}\n"
                                                "def f(cur, k, value):\n"
                                                "    TABLES.update({\"x\": value})\n"
                                                "    cur.execute(f\"SELECT * FROM {TABLES[k]}\")\n",
        "validated name rebound": "def f(cur, t):\n"
                                  "    if not t.isidentifier():\n        raise ValueError(t)\n"
                                  "    t = get_user_input()\n"
                                  "    cur.execute(f\"SELECT * FROM {t}\")\n",
        "parameter shadows a constant": "table = \"users\"\ndef f(cur, table):\n"
                                        "    cur.execute(f\"SELECT * FROM {table}\")\n",
        "constant changed by a function": "TABLE = \"users\"\ndef set_t(x):\n    global TABLE\n    TABLE = x\n"
                                          "def f(cur):\n    cur.execute(f\"SELECT * FROM {TABLE}\")\n",
        "f-string inside sql.SQL": "from psycopg import sql\ndef f(cur, t):\n    cur.execute(sql.SQL(f\"SELECT * FROM {t}\"))\n",
        "f-string inside text()": "def f(conn, t):\n    conn.execute(text(f\"SELECT * FROM {t}\"))\n",
        "safe name, unsafe value": "class S:\n    t = \"users\"\n    def q(self, cur, n):\n"
                                   "        cur.execute(f\"SELECT * FROM {self.t} WHERE n = '{n}'\")\n",
    }

    def test_safe_name_forms_pass(self):
        for label, src in self.SAFE.items():
            with self.subTest(label):
                self.assertEqual(self._flags(src), [])

    def test_other_name_forms_still_block(self):
        for label, src in self.UNSAFE.items():
            with self.subTest(label):
                found = self._flags(src)
                self.assertTrue(found)
                self.assertEqual({f[2] for f in found}, {"CRITICAL"})

    def test_message_says_how_to_fix(self):
        msg = self._flags(self.UNSAFE["constructor argument"])[0][4]
        self.assertIn("sql.Identifier", msg)
        self.assertIn("isidentifier()", msg)

    def test_validation_facts_follow_successful_paths_only(self):
        safe = (
            "def f(cur, t):\n"
            "    if not t.isidentifier():\n"
            "        raise ValueError(t)\n"
            "    cur.execute(f\"SELECT * FROM {t}\")\n",
            "def f(cur, t):\n"
            "    if t.isidentifier():\n"
            "        cur.execute(f\"SELECT * FROM {t}\")\n"
            "    else:\n"
            "        raise ValueError(t)\n",
        )
        unsafe = (
            "def f(cur, t):\n"
            "    if not t.isidentifier():\n"
            "        cur.execute(f\"SELECT * FROM {t}\")\n"
            "        raise ValueError(t)\n",
            "def f(cur, t):\n"
            "    if not t.isidentifier():\n"
            "        print(t)\n"
            "    cur.execute(f\"SELECT * FROM {t}\")\n",
            "def f(cur, t):\n"
            "    if t.isidentifier():\n"
            "        return\n"
            "    cur.execute(f\"SELECT * FROM {t}\")\n",
        )
        for src in safe:
            with self.subTest(src=src):
                self.assertEqual(self._flags(src), [])
        for src in unsafe:
            with self.subTest(src=src):
                self.assertTrue(self._flags(src))


class BenchmarkTests(unittest.TestCase):
    """The labelled benchmark (B-15): per-rule precision and recall on a project-written corpus."""
    BENCH = HERE.parent / "benchmark"

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location("run_benchmark", cls.BENCH / "run_benchmark.py")
        cls.rb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.rb)

    def test_benchmark_matches_labels_and_report_is_current(self):
        out = subprocess.run([sys.executable, str(self.BENCH / "run_benchmark.py"), "--check"],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stdout[-3000:])

    def test_case_files_are_not_scanned_by_the_repo_gate(self):
        stray = [str(p) for p in (self.BENCH / "cases").rglob("files/**/*") if p.is_file() and p.suffix != ".bench"]
        self.assertEqual(stray, [])
        # Names such as .env.bench still match the scanner's .env* rule, so the repo gate reads them:
        # such a file must hold placeholders, never a value the gate flags.
        read_by_gate = [p for p in (self.BENCH / "cases").rglob("files/**/*") if p.is_file() and tv.is_scannable(p.name)]
        flagged = [(str(p), f[3]) for p in read_by_gate for f in tv.scan_file_for_ztc(p, self.BENCH)]
        self.assertEqual(flagged, [])

    def test_wrong_label_is_scored_as_an_error(self):
        root = self.rb.find_framework_root(self.rb.REPO_ROOT)
        case = {"id": "t/x", "rule": "TRISU-ZTC-07", "command": "audit", "expect": "clean", "why": "test",
                "files": {"src/a.py": "import os\n" + "os." + "system('ls')\n"}}
        rows, outcomes = self.rb.score([case], root)
        self.assertEqual(outcomes[0]["result"], "FP")
        self.assertEqual(rows["TRISU-ZTC-07"]["FP"], 1)
