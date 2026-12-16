"""Argument parsing and the `trisu` entry point.

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import sys
import argparse
from pathlib import Path

from .core import CLI_DIR, Colors, VERSION, find_framework_root, print_banner, print_usage_guide
from .commands import cmd_audit, cmd_bom, cmd_check, cmd_init, cmd_oss, cmd_shadow
from .rulemap import cmd_map, cmd_matrix, cmd_rules


def resolve_target_dir(target_arg: str = None) -> Path:
    """Resolves target directory intelligently, handling executions from subdirectories."""
    if target_arg:
        return Path(target_arg).resolve()
    cwd = Path.cwd().resolve()
    if cwd == CLI_DIR:
        # Default to repo root if invoked from solution/cli without explicit dir
        return find_framework_root()
    return cwd


def main():
    print_banner()
    if len(sys.argv) == 1 or (len(sys.argv) == 2 and sys.argv[1] in ("-h", "--help")):
        print_usage_guide()
        sys.exit(0)

    parser = argparse.ArgumentParser(
        description=f"OWASP TriSuElla-AIDLCA Policy Gate Validator v{VERSION}",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    check_parser = subparsers.add_parser("check", help="Verify repository artifacts and templates")
    check_parser.add_argument("path", nargs="?", default=None, help="Root directory (default: autodetected framework root)")
    check_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Root directory (default: autodetected framework root)")

    audit_parser = subparsers.add_parser("audit", help="Audit for blocking security vulnerabilities and ZTC violations")
    audit_parser.add_argument("path", nargs="?", default=None, help="Target directory to audit (default: current workspace)")
    audit_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Target directory to audit (default: current workspace)")
    audit_parser.add_argument("--sarif", default=None, help="File path to write OASIS SARIF report")

    shadow_parser = subparsers.add_parser("shadow", help="Audit for Shadow AI, undeclared models, and AI-BoM discrepancies")
    shadow_parser.add_argument("path", nargs="?", default=None, help="Target directory to audit (default: current workspace)")
    shadow_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Target directory to audit (default: current workspace)")
    shadow_parser.add_argument("--sarif", default=None, help="File path to write OASIS SARIF report")

    oss_parser = subparsers.add_parser("oss", help="Audit Open Source Security (OSS) & supply chain integrity")
    oss_parser.add_argument("path", nargs="?", default=None, help="Target directory to audit (default: current workspace)")
    oss_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Target directory to audit (default: current workspace)")
    oss_parser.add_argument("--sarif", default=None, help="File path to write OASIS SARIF report")

    init_parser = subparsers.add_parser("init", help="Scaffold TriSuElla templates into target directory")
    init_parser.add_argument("target_pos", nargs="?", default=None, help="Target repository directory to initialize")
    init_parser.add_argument("--target", "--dir", dest="target", default=None, help="Target repository directory to initialize")
    init_parser.add_argument("--framework-dir", default=None, help="Path to TriSuElla framework root (default: autodetected)")
    init_parser.add_argument("--force", action="store_true", help="Overwrite files that already exist (default: refuse)")

    bom_parser = subparsers.add_parser("bom", help="Generate CycloneDX AI v1.6 AI-BoM")
    bom_parser.add_argument("path", nargs="?", default=None, help="Root directory (default: autodetected framework root)")
    bom_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Root directory (default: autodetected framework root)")
    bom_parser.add_argument("--output", default="ai-bom.json", help="Path to write AI-BoM JSON")

    rules_parser = subparsers.add_parser("rules", help="Validate rule identifiers and master rules file")
    rules_parser.add_argument("path", nargs="?", default=None, help="Root directory (default: autodetected framework root)")
    rules_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Root directory (default: autodetected framework root)")

    matrix_parser = subparsers.add_parser("matrix", help="Display Unified Crosswalk & Lens Evaluation Matrix")
    matrix_parser.add_argument("path", nargs="?", default=None, help="Root directory (default: autodetected framework root)")
    matrix_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Root directory (default: autodetected framework root)")

    map_parser = subparsers.add_parser("map", help="Rule-to-enforcement map: which framework rules the scanner actually enforces")
    map_parser.add_argument("path", nargs="?", default=None, help="Root directory (default: autodetected repo root)")
    map_parser.add_argument("--dir", "--target", dest="dir", default=None, help="Root directory (default: autodetected repo root)")
    map_parser.add_argument("--write", action="store_true", help="Write framework/rules/ENFORCEMENT-MAP.md")
    map_parser.add_argument("--output", default=None, help="Write the map to this path instead")
    map_parser.add_argument("--check", action="store_true", help="Exit 1 if the committed map is stale")

    for _p in (audit_parser, shadow_parser, oss_parser):
        _p.add_argument("--ocsf", default=None, metavar="FILE",
                        help="File path to write OCSF 1.10 Detection Finding events (JSON Lines)")
        _p.add_argument("--policy-dir", default=None, metavar="DIR",
                        help="Read trisuella.config.yaml and trisuella.waivers.json from DIR (for example a "
                             "checkout of the base branch) instead of the scanned tree")
    for _p in (audit_parser, shadow_parser):
        _p.add_argument("--exclude-dir", action="append", default=[], metavar="NAME",
                        help="Additional directory name to skip (repeatable). 'tests' is scanned by default.")

    args = parser.parse_args()
    policy_dir = None
    if getattr(args, "policy_dir", None):
        policy_dir = Path(args.policy_dir).resolve()
        if not policy_dir.is_dir():
            # Fail closed: a missing base-branch checkout must not fall back to the PR's own policy.
            print(f"{Colors.RED}[!] --policy-dir {args.policy_dir} is not a directory; refusing to run{Colors.RESET}")
            sys.exit(2)

    if args.command == "check":
        chosen_dir = args.dir or args.path
        sys.exit(cmd_check(Path(chosen_dir) if chosen_dir else None))
    elif args.command == "audit":
        chosen_dir = args.dir or args.path
        target = resolve_target_dir(chosen_dir)
        sys.exit(cmd_audit(find_framework_root(), target_dir=target, sarif_file=args.sarif, extra_exclude=args.exclude_dir, ocsf_file=args.ocsf,
                         policy_dir=policy_dir))
    elif args.command == "shadow":
        chosen_dir = args.dir or args.path
        target = resolve_target_dir(chosen_dir)
        sys.exit(cmd_shadow(find_framework_root(), target_dir=target, sarif_file=args.sarif, extra_exclude=args.exclude_dir, ocsf_file=args.ocsf,
                         policy_dir=policy_dir))
    elif args.command == "oss":
        chosen_dir = args.dir or args.path
        target = resolve_target_dir(chosen_dir)
        sys.exit(cmd_oss(find_framework_root(), target_dir=target, sarif_file=args.sarif, ocsf_file=args.ocsf,
                         policy_dir=policy_dir))
    elif args.command == "init":
        chosen_target = args.target or args.target_pos or "."
        fw_dir = Path(args.framework_dir) if args.framework_dir else find_framework_root()
        sys.exit(cmd_init(Path(chosen_target).resolve(), fw_dir, force=args.force))
    elif args.command == "bom":
        chosen_dir = args.dir or args.path
        sys.exit(cmd_bom(Path(chosen_dir) if chosen_dir else None, output_file=args.output))
    elif args.command == "rules":
        chosen_dir = args.dir or args.path
        sys.exit(cmd_rules(Path(chosen_dir) if chosen_dir else None))
    elif args.command == "map":
        chosen_dir = args.dir or args.path
        sys.exit(cmd_map(Path(chosen_dir) if chosen_dir else None,
                         output_file=args.output, write=args.write, check=args.check))
    elif args.command == "matrix":
        chosen_dir = args.dir or args.path
        sys.exit(cmd_matrix(Path(chosen_dir) if chosen_dir else None))


if __name__ == "__main__":
    main()
