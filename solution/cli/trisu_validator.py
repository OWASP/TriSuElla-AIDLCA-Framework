#!/usr/bin/env python3
"""
OWASP TriSuElla-AIDLCA Policy Gate Validator (solution/cli)
Zero-dependency CLI tool for verifying TriSuElla framework artifacts,
validating Zero Trust Code (ZTC) invariants, Open Source Security (OSS),
policy manifests, and auditing blockers.

The code lives in the trisuella_cli package next to this file (ADR-0023). This file keeps
`python solution/cli/trisu_validator.py ...`, `import trisu_validator` and the
`trisu_validator:main` console scripts working, and re-exports every name from the package.

Status: Production Gatekeeper & DevSecOps Engine
Author: Bhaskar Puppala (PATEL)
"""

import importlib
import sys
from pathlib import Path

_CLI_DIR = str(Path(__file__).resolve().parent)
if _CLI_DIR not in sys.path:
    sys.path.insert(0, _CLI_DIR)

import trisuella_cli  # noqa: E402

for _name in trisuella_cli.MODULES:
    _module = importlib.import_module(f"trisuella_cli.{_name}")
    globals().update({k: v for k, v in vars(_module).items() if not k.startswith("__")})
del _name, _module

from trisuella_cli.cli import main  # noqa: E402,F401

if __name__ == "__main__":
    main()
