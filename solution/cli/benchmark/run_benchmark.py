"""Labelled benchmark for the TriSuElla scanner (backlog B-15).

Each case under benchmark/cases/<RULE>/<slug>/ holds a case.json and the files to scan under
files/, each stored with a .bench suffix so the repository's own gate does not scan them.
The runner copies a case into a temporary folder, fills the {{PLACEHOLDER}} values, runs the
named command in-process and reads the rule IDs from its SARIF output.

Only the case's own rule is scored:
  expect "flag":  rule reported -> true positive,  missing -> false negative
  expect "clean": rule reported -> false positive, missing -> true negative

Cases marked "known_gap": true are documented limits. They count in the scores like any other
case. --check fails on any result that differs from the label, except a known gap that still
behaves as documented, and it also fails when a known gap starts to pass, so the label and the
docs get updated.

The corpus is written by the project. It measures regressions and documented limits; it is not
a measure of precision or recall on real-world code.

Usage:
  python benchmark/run_benchmark.py            # print the table
  python benchmark/run_benchmark.py --write    # also write the report files
  python benchmark/run_benchmark.py --check    # exit 1 on unexpected results or a stale report
"""

import argparse
import contextlib
import io
import json
import shutil
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLI_DIR = HERE.parent
CASES_DIR = HERE / "cases"
sys.path.insert(0, str(CLI_DIR))

from trisuella_cli.commands import cmd_audit, cmd_oss, cmd_shadow  # noqa: E402
from trisuella_cli.core import find_framework_root  # noqa: E402
from trisuella_cli.rulemap import scanner_emitted_rule_ids  # noqa: E402

REPO_ROOT = CLI_DIR.parent.parent
REPORT_MD = REPO_ROOT / "solution" / "docs" / "validation" / "benchmark.md"
REPORT_JSON = REPO_ROOT / "solution" / "docs" / "validation" / "benchmark.json"
MIN_PER_LABEL = 2  # every emitted rule needs at least this many flag and clean cases

# Built at run time so no secret-shaped or PII-shaped literal is stored in the repository.
PLACEHOLDERS = {
    "AWS_KEY": "AKIA" + "Q3VMB7XK2PLN8RT5",
    "GH_TOKEN": "ghp_" + "8fKq2LmZx7Vb4Nc1Rt6Yh3Wd9Pj5Gs0Ea2Uo",
    "LONG_SECRET": "k7Qm2Xv9" + "Lp4Rz8Ws1Nd6Hb3Tf5Jc0",
    "OPENAI_KEY": "sk-" + "Hq7Lm2Pz9Xc4Vb8Nr1Kt6Ws3Jd5",
    "SSN": "123-" + "45-6789",
    "AADHAAR": "2345 " + "6789 0123",
    "CARD": "4111" + "111111111111",
    "DB_PASSWORD": "Rover" + "2026xQ",
    "OPENAI_HOST": "openai" + ".com",
    "ANTHROPIC_HOST": "anthropic" + ".com",
}

COMMANDS = {"audit": cmd_audit, "shadow": cmd_shadow, "oss": cmd_oss}


def fill(text: str) -> str:
    for key, value in PLACEHOLDERS.items():
        text = text.replace("{{" + key + "}}", value)
    return text


def load_cases():
    cases = []
    for meta_path in sorted(CASES_DIR.glob("*/*/case.json")):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        case_dir = meta_path.parent
        if meta["rule"] != case_dir.parent.name:
            raise SystemExit(f"{case_dir}: rule {meta['rule']} does not match its folder")
        if meta["expect"] not in ("flag", "clean") or meta["command"] not in COMMANDS:
            raise SystemExit(f"{case_dir}: expect must be flag or clean, command one of {sorted(COMMANDS)}")
        files = {}
        for f in sorted((case_dir / "files").rglob("*.bench")):
            files[f.relative_to(case_dir / "files").as_posix()[:-len(".bench")]] = f.read_text(encoding="utf-8")
        if not files:
            raise SystemExit(f"{case_dir}: no files/*.bench to scan")
        cases.append({**meta, "id": f"{meta['rule']}/{case_dir.name}", "files": files})
    return cases


def run_case(case, root_dir: Path) -> set:
    with tempfile.TemporaryDirectory() as target, tempfile.TemporaryDirectory() as out:
        target = Path(target)
        for rel, text in case["files"].items():
            path = target / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(fill(text), encoding="utf-8")
        sarif = Path(out) / "result.sarif"
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            COMMANDS[case["command"]](root_dir, target_dir=target, sarif_file=str(sarif))
        data = json.loads(sarif.read_text(encoding="utf-8"))
        return {r.get("ruleId") for run in data.get("runs", []) for r in run.get("results", [])}


def score(cases, root_dir: Path):
    rows = {}
    outcomes = []
    for case in cases:
        reported = case["rule"] in run_case(case, root_dir)
        flag = case["expect"] == "flag"
        kind = ("TP" if reported else "FN") if flag else ("FP" if reported else "TN")
        r = rows.setdefault(case["rule"], {"TP": 0, "FN": 0, "FP": 0, "TN": 0, "flag_cases": 0, "clean_cases": 0, "known_gaps": 0})
        r[kind] += 1
        r["flag_cases" if flag else "clean_cases"] += 1
        r["known_gaps"] += 1 if case.get("known_gap") else 0
        outcomes.append({"id": case["id"], "expect": case["expect"], "result": kind,
                         "known_gap": bool(case.get("known_gap")), "why": case["why"]})
    return rows, outcomes


def ratio(num, den):
    return round(num / den, 2) if den else None


def build_report(rows, outcomes):
    totals = {k: sum(r[k] for r in rows.values()) for k in ("TP", "FN", "FP", "TN", "flag_cases", "clean_cases", "known_gaps")}
    per_rule = {}
    for rule in sorted(rows):
        r = rows[rule]
        per_rule[rule] = {**r, "precision": ratio(r["TP"], r["TP"] + r["FP"]), "recall": ratio(r["TP"], r["TP"] + r["FN"])}
    summary = {**totals, "precision": ratio(totals["TP"], totals["TP"] + totals["FP"]),
               "recall": ratio(totals["TP"], totals["TP"] + totals["FN"]), "cases": len(outcomes), "rules": len(rows)}
    data = {"note": "Project-written corpus: measures regressions and documented limits, not real-world accuracy.",
            "summary": summary, "rules": per_rule, "cases": outcomes}

    def fmt(v):
        return "n/a" if v is None else f"{v:.2f}"

    lines = [
        "# Scanner benchmark (labelled cases)",
        "",
        "<!-- Generated by solution/cli/benchmark/run_benchmark.py --write. Do not edit by hand. -->",
        "",
        "This is a project-written test set. It checks that each rule fires on the code it targets and stays",
        "quiet on near-miss code. It also records the limits we know about. It does not measure how the",
        "scanner performs on real-world code; for that, see the public repository runs in this folder.",
        "",
        f"- **Cases:** {summary['cases']} across {summary['rules']} rules ({totals['flag_cases']} should flag, "
        f"{totals['clean_cases']} should stay clean).",
        f"- **Overall:** precision {fmt(summary['precision'])}, recall {fmt(summary['recall'])}.",
        f"- **Known gaps:** {totals['known_gaps']} documented misses or false alarms, counted in the scores.",
        "",
        "Precision is TP / (TP + FP). Recall is TP / (TP + FN). Scores are decimals from 0 to 1.",
        "",
        "| Rule | Flag cases | Clean cases | TP | FN | FP | TN | Precision | Recall |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for rule, r in per_rule.items():
        lines.append(f"| {rule} | {r['flag_cases']} | {r['clean_cases']} | {r['TP']} | {r['FN']} | {r['FP']} | {r['TN']} "
                     f"| {fmt(r['precision'])} | {fmt(r['recall'])} |")
    lines += ["", "## Known gaps", "",
              "Each line is a case the scanner gets wrong today, kept so the gap stays visible.", ""]
    for o in outcomes:
        if o["known_gap"]:
            label = "missed" if o["result"] == "FN" else "false alarm" if o["result"] == "FP" else "now correct"
            lines.append(f"- **{o['id']}** ({label}): {o['why']}")
    lines += ["", "## How to add a case", "",
              "1. Make a folder `solution/cli/benchmark/cases/<RULE>/<pos|neg|gap>-<slug>/`.",
              "2. Add `case.json` with `rule`, `command` (audit, shadow or oss), `expect` (flag or clean) and `why`.",
              "3. Put the files to scan under `files/`, each ending in `.bench`. Write secrets as `{{AWS_KEY}}` and similar placeholders.",
              "4. Run `python solution/cli/benchmark/run_benchmark.py --write` and commit the updated report.", ""]
    return data, "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--write", action="store_true", help="write the Markdown and JSON report")
    parser.add_argument("--check", action="store_true", help="exit 1 on unexpected results, thin coverage or a stale report")
    args = parser.parse_args(argv)

    root_dir = find_framework_root(REPO_ROOT)
    cases = load_cases()
    rows, outcomes = score(cases, root_dir)
    data, markdown = build_report(rows, outcomes)
    json_text = json.dumps(data, indent=2) + "\n"

    print(f"{'Rule':<18}{'TP':>4}{'FN':>4}{'FP':>4}{'TN':>4}  precision  recall")
    for rule, r in data["rules"].items():
        p = "n/a" if r["precision"] is None else f"{r['precision']:.2f}"
        rc = "n/a" if r["recall"] is None else f"{r['recall']:.2f}"
        print(f"{rule:<18}{r['TP']:>4}{r['FN']:>4}{r['FP']:>4}{r['TN']:>4}  {p:>9}  {rc:>6}")
    s = data["summary"]
    print(f"\n{s['cases']} cases, {s['rules']} rules: precision {s['precision']:.2f}, recall {s['recall']:.2f}, "
          f"{s['known_gaps']} known gaps")

    if args.write:
        REPORT_MD.parent.mkdir(parents=True, exist_ok=True)
        REPORT_MD.write_text(markdown, encoding="utf-8")
        REPORT_JSON.write_text(json_text, encoding="utf-8")
        print(f"Wrote {REPORT_MD.relative_to(REPO_ROOT)} and {REPORT_JSON.relative_to(REPO_ROOT)}")

    if args.check:
        problems = []
        for o in outcomes:
            correct = o["result"] in ("TP", "TN")
            if o["known_gap"] and correct:
                problems.append(f"{o['id']}: known gap now behaves correctly; drop known_gap and update the docs")
            elif not o["known_gap"] and not correct:
                problems.append(f"{o['id']}: expected {o['expect']}, got {o['result']}")
        emitted = scanner_emitted_rule_ids()
        for rule in sorted(emitted):
            r = rows.get(rule, {"flag_cases": 0, "clean_cases": 0})
            if r["flag_cases"] < MIN_PER_LABEL or r["clean_cases"] < MIN_PER_LABEL:
                problems.append(f"{rule}: needs {MIN_PER_LABEL}+ flag and {MIN_PER_LABEL}+ clean cases "
                                f"(has {r['flag_cases']} and {r['clean_cases']})")
        for rule in sorted(set(rows) - emitted):
            problems.append(f"{rule}: has benchmark cases but the scanner no longer emits it")
        for path, text in ((REPORT_MD, markdown), (REPORT_JSON, json_text)):
            if not path.exists() or path.read_text(encoding="utf-8") != text:
                problems.append(f"{path.relative_to(REPO_ROOT)} is stale; run run_benchmark.py --write")
        if problems:
            print("\nBenchmark check failed:")
            for p in problems:
                print(f"  - {p}")
            return 1
        print("Benchmark check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
