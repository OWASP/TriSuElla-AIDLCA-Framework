"""Model pinning checks for the AI-BoM (ADR-0019).

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import re
import hashlib
from pathlib import Path

_DIGEST_LEN = {"SHA-256": 64, "SHA-384": 96, "SHA-512": 128, "SHA3-256": 64, "SHA3-384": 96, "SHA3-512": 128}
_HASHLIB_NAME = {"SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512",
                 "SHA3-256": "sha3_256", "SHA3-384": "sha3_384", "SHA3-512": "sha3_512"}
_FLOATING_VERSIONS = {"", "latest", "default", "stable", "current", "main", "master", "head"}


def _file_digest(path: Path, alg: str) -> str:
    h = hashlib.new(_HASHLIB_NAME[alg])
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def model_pin_findings(component: dict, props: dict, governance_root: Path) -> list:
    """Hosted API models need a fixed version; self-hosted models need a digest that matches the file."""
    name = component.get("name", "unnamed")
    out = []
    deployment = str(props.get("trisuella:deployment", "")).strip().lower()
    if deployment == "hosted-api":
        version = str(component.get("version", "")).strip()
        if version.lower() in _FLOATING_VERSIONS or "latest" in version.lower():
            out.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04",
                        f"Model '{name}' is a hosted API model without a fixed version (got '{version or 'none'}'); "
                        f"pin the dated model ID"))
        return out
    hashes = [h for h in component.get("hashes", []) if isinstance(h, dict)]
    good = [h for h in hashes
            if str(h.get("alg", "")).upper() in _DIGEST_LEN
            and re.fullmatch(r"[0-9a-fA-F]{%d}" % _DIGEST_LEN[str(h.get("alg", "")).upper()], str(h.get("content", "")))]
    if not good:
        why = "no deployment declared, so it is treated as self-hosted" if not deployment else "self-hosted"
        out.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04",
                    f"Model '{name}' has no SHA-256 or stronger digest in 'hashes' ({why}); add the weights' digest, "
                    f"or set trisuella:deployment to hosted-api"))
        return out
    artifact = str(props.get("trisuella:artifact_path", "")).strip()
    if artifact:
        path = (governance_root / artifact).resolve()
        if not path.is_relative_to(governance_root.resolve()):
            out.append(("ai-bom.json", 1, "HIGH", "TRISU-SHADOW-04",
                        f"Model '{name}' artifact_path points outside the repository"))
        elif path.is_file():
            alg = str(good[0]["alg"]).upper()
            if _file_digest(path, alg) != str(good[0]["content"]).lower():
                out.append(("ai-bom.json", 1, "CRITICAL", "TRISU-SHADOW-04",
                            f"Model '{name}' file {artifact} does not match its declared {alg} digest"))
    return out


