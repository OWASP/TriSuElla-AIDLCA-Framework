"""Black-box tests for the TriSuElla scanner.

Bad-code samples live in tests/fixtures/*.txt (a non-scanned extension) and are copied into a
temp directory at run time, so the repository's own `trisu audit` never trips on them.

Run:  python -m unittest discover -s solution/cli/tests -v
"""
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLI = HERE.parent / "trisu_validator.py"
FIXTURES = HERE / "fixtures"
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"   # built at run time: no key-shaped literal in the repo

sys.path.insert(0, str(HERE.parent))
import trisu_validator as tv  # noqa: E402


def run(*args):
    proc = subprocess.run([sys.executable, str(CLI), *args], capture_output=True, text=True)
    return proc.returncode, re.sub(r"\x1b\[[0-9;]*m", "", proc.stdout + proc.stderr)


def place(tmp, fixture, dest):
    text = (FIXTURES / fixture).read_text(encoding="utf-8").replace("{{AWS_KEY}}", AWS_KEY)
    path = Path(tmp) / dest
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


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
            self.assertNotIn(AWS_KEY, out)
            self.assertNotIn(AWS_KEY, sarif.read_text(encoding="utf-8"))

    def test_symlink_outside_root_is_not_followed(self):
        # Threat model TM-05: a PR must not make CI read files outside the checkout.
        with tempfile.TemporaryDirectory() as outside, tempfile.TemporaryDirectory() as tmp:
            place(outside, "aws_key.py.txt", "secret.py")
            (Path(tmp) / "link.py").symlink_to(Path(outside) / "secret.py")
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
        ("oss", {"package.json": '{"name": "x", "license": "AGPL-3.0"}\n', "package-lock.json": "{}\n"}, "TRISU-OSS-03"),
        ("oss", {"requirements.txt": "reqeusts==1.0.0\n"}, "TRISU-OSS-04"),
        ("oss", {"ai-bom.json": '{"bomFormat": "SPDX", "components": [{"name": "x"}]}\n'}, "TRISU-OSS-05"),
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


if __name__ == "__main__":
    unittest.main()
