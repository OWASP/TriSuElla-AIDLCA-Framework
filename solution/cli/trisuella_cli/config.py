"""Reads trisuella.config.yaml, gate policy findings and declared AI assets.

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import json
from pathlib import Path

from .core import BOM_REL, CONFIG_REL, locate


def load_trisuella_config(root_dir: Path) -> dict:
    """Zero-dependency parser for trisuella.config.yaml."""
    cfg_file = locate(root_dir, "trisuella.config.yaml", CONFIG_REL)
    if not cfg_file.exists():
        return {}
    
    # Try PyYAML if installed, otherwise fallback to stdlib indentation parser
    try:
        import yaml
    except ImportError:
        yaml = None
    if yaml is not None:
        # Malformed YAML raises: a broken policy file must not silently fall back (fail-closed).
        return yaml.safe_load(cfg_file.read_text(encoding="utf-8")) or {}

    config = {}
    current_sec = None
    sub_sec = None
    for line in cfg_file.read_text(encoding="utf-8", errors="ignore").splitlines():
        raw = line.split("#")[0].rstrip()
        if not raw.strip():
            continue
        indent = len(raw) - len(raw.lstrip())
        stripped = raw.strip()
        if indent == 0 and stripped.endswith(":"):
            current_sec = stripped[:-1].strip()
            config[current_sec] = {}
            sub_sec = None
        elif indent == 2 and current_sec:
            if stripped.endswith(":"):
                sub_sec = stripped[:-1].strip()
                config[current_sec][sub_sec] = []
            elif ":" in stripped:
                k, v = stripped.split(":", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if v.lower() == "true":
                    v = True
                elif v.lower() == "false":
                    v = False
                elif v.startswith("[") and v.endswith("]"):
                    v = [item.strip().strip('"').strip("'") for item in v[1:-1].split(",") if item.strip()]
                config[current_sec][k] = v
                sub_sec = None
        elif indent == 4 and current_sec:
            target = config[current_sec]
            if sub_sec:
                if stripped.startswith("- "):
                    if not isinstance(target.get(sub_sec), list):
                        target[sub_sec] = []
                    target[sub_sec].append(stripped[2:].strip().strip('"').strip("'"))
                elif ":" in stripped:
                    if not isinstance(target.get(sub_sec), dict):
                        target[sub_sec] = {}
                    k, v = stripped.split(":", 1)
                    k = k.strip()
                    v = v.strip().strip('"').strip("'")
                    if v.lower() == "true":
                        v = True
                    elif v.lower() == "false":
                        v = False
                    elif v.startswith("[") and v.endswith("]"):
                        v = [item.strip().strip('"').strip("'") for item in v[1:-1].split(",") if item.strip()]
                    target[sub_sec][k] = v

    return config



def gate_policy_findings(config: dict) -> list:
    """blocking_severities may tighten the gate, never loosen it (threat model TM-10, B-23).

    CRITICAL and HIGH always block. Exceptions go through owned, time-boxed waivers instead.
    """
    gov = config.get("governance") if isinstance(config, dict) else None
    sevs = gov.get("blocking_severities") if isinstance(gov, dict) else None
    if sevs is None:
        return []
    listed = {str(x).strip().upper() for x in sevs} if isinstance(sevs, list) else set()
    missing = sorted({"CRITICAL", "HIGH"} - listed)
    if missing:
        return [("trisuella.config.yaml", 1, "HIGH", "TRISU-ZTC-04",
                 f"Gate policy: governance.blocking_severities omits {', '.join(missing)}; "
                 "CRITICAL and HIGH always block, use time-boxed waivers for exceptions")]
    return []


ALWAYS_BLOCKING = ("CRITICAL", "HIGH")


def blocking_severities(config: dict) -> set:
    """Severities that fail the gate: CRITICAL and HIGH always, plus MEDIUM or LOW when
    governance.blocking_severities lists them (tighten-only, TM-10)."""
    gov = config.get("governance") if isinstance(config, dict) else None
    sevs = gov.get("blocking_severities") if isinstance(gov, dict) else None
    listed = {str(x).strip().upper() for x in sevs} if isinstance(sevs, list) else set()
    return set(ALWAYS_BLOCKING) | (listed & {"MEDIUM", "LOW"})


def split_blocking(findings: list, config: dict):
    """Return (blocking, advisory). Advisory findings are printed and exported, but do not fail."""
    sevs = blocking_severities(config)
    blocking = [f for f in findings if f[2] in sevs]
    return blocking, [f for f in findings if f[2] not in sevs]


def get_declared_ai_assets(root_dir: Path) -> dict:
    """Extracts declared AI models, suppliers, and data components from CycloneDX ai-bom.json."""
    bom_file = locate(root_dir, "ai-bom.json", BOM_REL)
    declared = {
        "models": set(),
        "suppliers": set(),
        "datasets": set(),
        "components": [],
        "raw": {}
    }
    if not bom_file.exists():
        return declared
    try:
        data = json.loads(bom_file.read_text(encoding="utf-8", errors="ignore"))
        declared["raw"] = data
        for c in data.get("components", []):
            declared["components"].append(c)
            name = c.get("name", "").lower()
            if name:
                declared["models"].add(name)
            supplier = c.get("supplier", {}).get("name", "").lower()
            if supplier:
                declared["suppliers"].add(supplier)
            version = c.get("version", "").lower()
            if version:
                declared["models"].add(version)
            if c.get("type") == "data":
                declared["datasets"].add(name)
    except Exception:
        pass
    return declared


