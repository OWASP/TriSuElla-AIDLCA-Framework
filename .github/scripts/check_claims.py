#!/usr/bin/env python3
"""Block unsupported capability claims in the docs (ADR-0006, stdlib only).

ADR-0006 says no README or state file may call TriSuElla "100%", "Production-Ready" or
"Institutionalized" without linked evidence. This check enforces that rule so the docs
cannot drift back to claims the code does not support.

Two kinds of phrase are checked:
- Overclaims about the product, checked in every Markdown file that is in scope.
- "100%" and "guarantee", checked only in claim documents (READMEs, the wiki, the state
  file, solution/docs and the changelog). In rule files, FULL_README.md included, "100%" is
  usually a target set for the adopter ("100% of VMs use IMDSv2"), not a claim about TriSuElla.

A line with real evidence can stay: end it with an HTML comment that names the evidence,
for example `<!-- evidence: GitHub Actions run 34675720411 -->`. The comment is invisible
when the Markdown is rendered and shows up in review.

Exit 0 when clean, 1 when any unsupported claim is found.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKIP_DIRS = {".git", "node_modules"}

# Out of scope: ADRs quote these phrases to forbid them; prompt templates are text sent to a
# model ("generate a production-ready Dockerfile"), not claims; reference data is third party.
SKIP_PREFIX = (
    "framework/architecture/adr/",
    "framework/guides/prompts/ai-agents/",
    "framework/guides/prompts/build/",
    "framework/guides/prompts/compliance/",
    "framework/guides/prompts/planning/",
    "framework/guides/prompts/test/",
    "framework/reference-data/",
    ".github/scripts/",
)

OVERCLAIM = re.compile(
    r"production[- ]ready|enterprise[- ]ready|institutionali[sz]ed|unquestionabl[ey]"
    r"|zero false (?:positives|alarms)|bullet[- ]?proof|unhackable|military[- ]grade"
    r"|100 ?% (?:enforced|gated|automated|accura\w*|detection)"
    r"|trisu\w*\b[^.\n]{0,40}\b100 ?%",
    re.I,
)
CLAIM_ONLY = re.compile(r"100 ?%|guarantee", re.I)
EVIDENCE = re.compile(r"<!--\s*evidence:\s*\S[^>]*-->", re.I)
FENCE = re.compile(r"^\s*(```|~~~)")


def is_claim_doc(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return (
        name in ("README.md", "CHANGELOG.md")
        or rel.startswith(("wiki/", "solution/docs/"))
        or rel == "framework/architecture/TRISUELLA-AIDLCA-state.md"
    )


def scan_text(rel: str, text: str) -> list:
    """Return (line number, phrase, line) for each unsupported claim in one file."""
    hits = []
    claim_doc = is_claim_doc(rel)
    in_fence = False
    for n, line in enumerate(text.splitlines(), 1):
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence or EVIDENCE.search(line):
            continue
        m = OVERCLAIM.search(line) or (CLAIM_ONLY.search(line) if claim_doc else None)
        if m:
            hits.append((n, m.group(0), line.strip()))
    return hits


def main() -> int:
    found = 0
    for path in sorted(ROOT.rglob("*.md")):
        rel = path.relative_to(ROOT).as_posix()
        if set(path.relative_to(ROOT).parts) & SKIP_DIRS or rel.startswith(SKIP_PREFIX):
            continue
        for n, phrase, line in scan_text(rel, path.read_text(encoding="utf-8", errors="ignore")):
            found += 1
            print(f"{rel}:{n}: unsupported claim '{phrase}': {line[:120]}")
    if found:
        print(f"\n{found} unsupported claim(s). Reword to what the code shows, or add "
              f"'<!-- evidence: ... -->' naming the evidence (ADR-0006).")
        return 1
    print("claims ok: no unsupported claims")
    return 0


if __name__ == "__main__":
    sys.exit(main())
