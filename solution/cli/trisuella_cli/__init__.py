"""OWASP TriSuElla-AIDLCA policy gate validator, split into modules (ADR-0023).

Zero dependencies at run time. `trisu_validator.py` in the parent folder stays the entry point
for `python solution/cli/trisu_validator.py ...` and re-exports every name from these modules.
"""

from ._version import VERSION

__version__ = VERSION

# Import order follows the dependency graph: later modules import only from earlier ones.
MODULES = ("core", "config", "ztc", "agentic", "shadow", "filescan", "oss", "modelpin",
           "mcp", "report", "commands", "rulemap", "cli")
