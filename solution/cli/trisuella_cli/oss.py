"""Dependency manifest discovery and checks for `trisu oss`.

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import os
import json
import re
from pathlib import Path

from .core import DEFAULT_EXCLUDE_DIRS, mask_secrets, outside_root
from .ztc import _scan_incomplete, walk_error_recorder

# --- Dependency manifests (trisu oss) -------------------------------------------------
# Every manifest in the tree is checked, not just the root (validation run 2026-12-13:
# repositories using pyproject.toml or uv.lock passed with nothing checked).
PY_LOCKFILES = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml")
JS_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
PROHIBITED_LICENSES = ("AGPL-3.0", "AGPL-1.0", "SSPL-1.0", "EUPL-1.2")
KNOWN_TYPOSQUATS = {"reqeusts", "urllib4", "colorma", "pydantic-core-fake", "colorama-v2"}
_REQ_FILE = re.compile(r"^requirements[\w.-]*\.txt$", re.IGNORECASE)
_PEP508_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_REQ_SKIP_OPTIONS = ("-r", "--requirement", "-c", "--constraint", "--hash", "--require-hashes",
                     "--index-url", "-i", "--no-index", "--prefer-binary", "--only-binary", "--no-binary",
                     "--trusted-host", "--pre", "-f", "--find-links")


def find_dependency_manifests(search_path: Path, errors: list = None) -> list:
    """All dependency manifests under search_path, skipping DEFAULT_EXCLUDE_DIRS.

    Folders that cannot be listed are added to `errors` as incomplete-scan findings."""
    errors = [] if errors is None else errors
    found = []
    for root, dirs, files in os.walk(search_path, onerror=walk_error_recorder(search_path, errors)):
        dirs[:] = sorted(d for d in dirs if d not in DEFAULT_EXCLUDE_DIRS)
        in_req_dir = Path(root).name.lower() == "requirements"
        for fname in sorted(files):
            if (_REQ_FILE.match(fname) or (in_req_dir and fname.lower().endswith(".txt"))
                    or fname in ("pyproject.toml", "Pipfile", "package.json")):
                fpath = Path(root) / fname
                if outside_root(fpath, search_path):
                    continue  # links out of the tree are reported by audit/shadow
                found.append(fpath)
    return found


def _has_lockfile(manifest: Path, search_path: Path, names) -> bool:
    """A lockfile in the manifest's folder or any parent up to the scan root (workspaces)."""
    folder = manifest.parent
    root = search_path.resolve()
    while True:
        if any((folder / n).exists() for n in names) or any(folder.glob("pylock.*.toml")):
            return True
        if folder.resolve() == root or folder.parent == folder:
            return False
        folder = folder.parent


def _load_toml(path: Path) -> dict:
    try:
        import tomllib as toml_reader
    except ImportError:  # Python < 3.11
        try:
            import tomli as toml_reader
        except ImportError:
            raise RuntimeError("pyproject.toml needs Python 3.11+ or the tomli package to be checked")
    with open(path, "rb") as fh:
        return toml_reader.load(fh)


def _pyproject_requirements(data: dict) -> list:
    """Requirement strings from PEP 621, PEP 735 and Poetry tables."""
    reqs = []
    project = data.get("project") or {}
    reqs += [r for r in project.get("dependencies") or [] if isinstance(r, str)]
    for group in (project.get("optional-dependencies") or {}).values():
        reqs += [r for r in group or [] if isinstance(r, str)]
    for group in (data.get("dependency-groups") or {}).values():
        reqs += [r for r in group or [] if isinstance(r, str)]
    poetry = (data.get("tool") or {}).get("poetry") or {}
    tables = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}]
    tables += [(g or {}).get("dependencies") or {} for g in (poetry.get("group") or {}).values()]
    for table in tables:
        reqs += [name for name in table if name.lower() != "python"]
    return reqs


def _req_name(req: str) -> str:
    m = _PEP508_NAME.match(req)
    return m.group(1).lower().replace("_", "-") if m else ""


def _license_text(value) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return str(value.get("text") or value.get("type") or "")
    return ""


def audit_dependency_manifest(manifest: Path, search_path: Path) -> list:
    """TRISU-OSS-01/03/04 for one manifest. Unreadable manifests fail closed (ADR-0010)."""
    rel = manifest.relative_to(search_path).as_posix()
    findings = []
    try:
        if manifest.name == "package.json":
            data = json.loads(manifest.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("package.json is not a JSON object")
            names = []
            for key in ("dependencies", "devDependencies", "optionalDependencies"):
                section = data.get(key) or {}
                if isinstance(section, dict):
                    names += list(section)
            if names and not _has_lockfile(manifest, search_path, JS_LOCKFILES):
                findings.append((rel, 1, "HIGH", "TRISU-OSS-01",
                                 "Missing committed lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock or bun.lock) "
                                 "for package.json dependencies"))
            lic = _license_text(data.get("license"))
            if any(p in lic.upper() for p in PROHIBITED_LICENSES):
                findings.append((rel, 1, "HIGH", "TRISU-OSS-03",
                                 f"Prohibited restrictive/copyleft license detected in manifest: {lic}"))
            for name in names:
                if name.lower() in KNOWN_TYPOSQUATS:
                    findings.append((rel, 1, "CRITICAL", "TRISU-OSS-04",
                                     f"Malicious or typosquatted package identified: {name}"))
        elif manifest.name == "pyproject.toml":
            data = _load_toml(manifest)
            reqs = _pyproject_requirements(data)
            if reqs and not _has_lockfile(manifest, search_path, PY_LOCKFILES):
                findings.append((rel, 1, "HIGH", "TRISU-OSS-01",
                                 "Missing committed lockfile (uv.lock, poetry.lock, pdm.lock or pylock.toml) "
                                 "for pyproject.toml dependencies"))
            lic = _license_text((data.get("project") or {}).get("license"))
            lic = lic or _license_text(((data.get("tool") or {}).get("poetry") or {}).get("license"))
            if any(p in lic.upper() for p in PROHIBITED_LICENSES):
                findings.append((rel, 1, "HIGH", "TRISU-OSS-03",
                                 f"Prohibited restrictive/copyleft license detected in manifest: {lic}"))
            for req in reqs:
                if _req_name(req) in KNOWN_TYPOSQUATS:
                    findings.append((rel, 1, "CRITICAL", "TRISU-OSS-04",
                                     f"Malicious or typosquatted package identified: {_req_name(req)}"))
        elif manifest.name == "Pipfile":
            if not _has_lockfile(manifest, search_path, PY_LOCKFILES):
                findings.append((rel, 1, "HIGH", "TRISU-OSS-01", "Missing committed Pipfile.lock for Pipfile"))
        else:
            findings.extend(_audit_requirements_txt(manifest, rel))
    except Exception as err:  # parse or read failure is a finding, never a pass
        findings.append(_scan_incomplete(rel, err))
    return findings


def _audit_requirements_txt(manifest: Path, rel: str) -> list:
    findings = []
    content = manifest.read_text(encoding="utf-8")
    for idx, line in enumerate(content.splitlines(), 1):
        line_str = line.split(" #", 1)[0].strip().rstrip("\\").strip()
        if not line_str or line_str.startswith("#"):
            continue
        if line_str.startswith("--extra-index-url"):
            findings.append((rel, idx, "HIGH", "TRISU-OSS-04",
                             "Extra package index allows dependency confusion (public packages can shadow private ones): "
                             f"{mask_secrets(line_str)[:80]}"))
            continue
        if line_str.split()[0].split("=")[0] in _REQ_SKIP_OPTIONS:
            continue
        if line_str.startswith(("-e", "--editable")):
            target = line_str.split(None, 1)[1] if " " in line_str else ""
            if target.startswith((".", "/")) or target.startswith("file:"):
                continue  # local editable install
            findings.append((rel, idx, "HIGH", "TRISU-OSS-01", f"Unpinned editable/VCS dependency: {mask_secrets(line_str)}"))
            continue
        spec = line_str.split(";", 1)[0].strip()  # drop environment markers
        name = _req_name(spec)
        if name in KNOWN_TYPOSQUATS:
            findings.append((rel, idx, "CRITICAL", "TRISU-OSS-04", f"Malicious or typosquatted package identified: {name}"))
        if any(op in spec for op in (">=", ">", "~=", "<=", "<", "!=", "*")) or "==" not in spec:
            findings.append((rel, idx, "HIGH", "TRISU-OSS-01", f"Unpinned or floating dependency version: {mask_secrets(line_str)}"))
    return findings


