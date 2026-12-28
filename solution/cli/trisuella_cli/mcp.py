"""MCP client configuration checks (ADR-0021).

Part of the trisuella_cli package; `trisu_validator.py` re-exports it for compatibility.
"""

import os
import json
import re
from pathlib import Path

from .core import is_placeholder, mask_secrets, redacted
from .ztc import _scan_incomplete

# ---------------------------------------------------------------------------
# MCP client configuration scanning (B-12, ADR-0021)
# ---------------------------------------------------------------------------
# Files that MCP clients read their server list from. Any other .json file is
# also checked when its text contains "mcpServers".
MCP_CONFIG_NAMES = {".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json",
                    "cline_mcp_settings.json", "mcp_settings.json"}
MCP_PARSE_LIMIT_BYTES = 1024 * 1024

_NPM_PINNED = re.compile(r"^(?:@[a-z0-9][\w.\-]*/)?[a-z0-9][\w.\-]*@\d+\.\d+\.\d+(?:[-+][\w.\-]+)?$", re.IGNORECASE)
_PY_PINNED = re.compile(r"(?:==|@)\d+(?:\.\d+)*(?:[a-z0-9.+\-]*)$", re.IGNORECASE)
_ENV_REFERENCE = re.compile(r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)$")
_SENSITIVE_KEY = re.compile(r"(TOKEN|SECRET|PASSW|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL|AUTH|\bPAT\b|_PAT$)", re.IGNORECASE)
_SECRET_ARG = re.compile(r"^--?(?:api[-_]?key|token|access[-_]?token|secret|password|auth)=(.+)$", re.IGNORECASE)
_BROAD_PATHS = {"/", "~", "~/", "$HOME", "${HOME}", "%USERPROFILE%", "%HOMEPATH%", "/home", "/Users", "/root"}
_BROAD_ROOTS = {p.rstrip("/\\") or "/" for p in _BROAD_PATHS}
_DRIVE_ROOT = re.compile(r"^[A-Za-z]:[\\/]?$")
_DOCKER_VALUE_FLAGS = {"-e", "--env", "-v", "--volume", "--name", "--network", "--net", "-p", "--publish",
                       "--mount", "-w", "--workdir", "-u", "--user", "--env-file", "--entrypoint", "-l",
                       "--label", "-m", "--memory", "--cpus", "--platform", "--add-host", "--cap-add",
                       "--cap-drop", "--security-opt", "--tmpfs", "--device", "--pull", "--restart",
                       "--hostname", "-h", "--pid", "--ipc", "--userns", "--ulimit", "--shm-size"}
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"}


def _is_reference_or_placeholder(value: str) -> bool:
    v = value.strip()
    if not v or _ENV_REFERENCE.match(v) or is_placeholder(v):
        return True
    low = v.lower()
    return v.startswith("<") or "your" in low or "changeme" in low or "example" in low or len(v) < 12


def _mcp_servers(data, fpath: Path) -> dict:
    if not isinstance(data, dict):
        return {}
    servers = data.get("mcpServers")
    if servers is None and (fpath.name == "mcp.json" or fpath.parent.name == ".vscode"):
        servers = data.get("servers")  # VS Code's mcp.json layout
    return servers if isinstance(servers, dict) else {}


def _load_mcp_json(text: str):
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # VS Code allows JSONC: drop whole-line // comments and retry once.
        stripped = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("//"))
        return json.loads(stripped)


def _first_package_arg(args: list, skip: int = 0) -> str:
    for a in args[skip:]:
        if not a.startswith("-"):
            return a
    return ""


def _docker_image_and_risks(args: list):
    """Return (image, risky-flag descriptions) for `docker run ...` arguments."""
    risks, image = [], ""
    if "run" not in args:
        return image, risks
    rest = args[args.index("run") + 1:]
    i = 0
    while i < len(rest):
        a = rest[i]
        flag, _, inline = a.partition("=")
        value = inline if inline else (rest[i + 1] if flag in _DOCKER_VALUE_FLAGS and i + 1 < len(rest) else "")
        if a == "--privileged":
            risks.append("runs privileged")
        elif flag in ("--network", "--net") and value == "host":
            risks.append("shares the host network")
        elif flag in ("--pid", "--ipc") and value == "host":
            risks.append(f"shares the host {flag.lstrip('-')} namespace")
        elif flag == "--cap-add" and value.upper() in ("ALL", "SYS_ADMIN"):
            risks.append(f"adds capability {value.upper()}")
        elif flag in ("-v", "--volume", "--mount"):
            src = value.split(":", 1)[0] if flag != "--mount" else next(
                (p.split("=", 1)[1] for p in value.split(",") if p.startswith(("source=", "src="))), "")
            if "docker.sock" in value:
                risks.append("mounts the Docker socket")
            elif src in _BROAD_PATHS or _DRIVE_ROOT.match(src or "-"):
                risks.append(f"mounts {src} from the host")
        if a.startswith("-"):
            i += 1 if (inline or flag not in _DOCKER_VALUE_FLAGS) else 2
            continue
        image = a
        break
    return image, risks


def _has_escaped_member(text: str, name: str) -> bool:
    """True when a JSON member spelled with \\u escapes decodes to `name` (the file is not parsed)."""
    if "\\u" not in text:
        return False
    for match in re.finditer(r'("(?:[^"\\\n]|\\.)*")\s*:', text):
        try:
            if "\\u" in match.group(1) and json.loads(match.group(1)) == name:
                return True
        except ValueError:
            continue
    return False


def scan_mcp_config(fpath: Path, root_dir: Path) -> list:
    """Static checks on an MCP client config: pinned servers, scoped access, no literal secrets."""
    rel_path = str(fpath.relative_to(root_dir)) if fpath.is_relative_to(root_dir) else fpath.name
    try:
        oversized = fpath.stat().st_size > MCP_PARSE_LIMIT_BYTES
        text = fpath.read_text(encoding="utf-8", errors="replace")
    except OSError as err:
        return [_scan_incomplete(rel_path, err)]
    if fpath.name not in MCP_CONFIG_NAMES and '"mcpServers"' not in text and not _has_escaped_member(text, "mcpServers"):
        return []
    if oversized:  # padding a config must not hide it (callers cap the file size before this check)
        return [_scan_incomplete(rel_path, ValueError("MCP config is over the 1 MB parse limit"))]
    try:
        data = _load_mcp_json(text)
    except json.JSONDecodeError as err:
        return [_scan_incomplete(rel_path, err)]
    lines = text.splitlines()

    def line_of(name: str) -> int:
        needle = json.dumps(name)
        return next((i for i, l in enumerate(lines, 1) if needle in l), 1)

    findings = []
    for name, cfg in _mcp_servers(data, fpath).items():
        if not isinstance(cfg, dict):
            continue
        ln = line_of(name)
        label = f"MCP server '{name}'"
        cmd = os.path.basename(str(cfg.get("command", ""))).lower()
        cmd = re.sub(r"\.(cmd|exe)$", "", cmd)
        args = [str(a) for a in cfg.get("args", []) if isinstance(a, (str, int, float))]

        # Pinning (TRISU-OSS-01): a registry package or image must name an exact version or digest.
        pkg, kind = "", ""
        if cmd in ("npx", "bunx"):
            pkg, kind = _first_package_arg(args), "npm"
        elif cmd in ("pnpm", "yarn") and args[:1] == ["dlx"]:
            pkg, kind = _first_package_arg(args, 1), "npm"
        elif cmd == "uvx" or (cmd == "pipx" and args[:1] == ["run"]) or (cmd == "uv" and args[:2] == ["tool", "run"]):
            # `uv run script.py` runs local code, so only these three fetch a package.
            if "--from" in args and args.index("--from") + 1 < len(args):
                pkg = args[args.index("--from") + 1]
            else:
                pkg = _first_package_arg(args, {"uvx": 0, "pipx": 1, "uv": 2}[cmd])
            kind = "python"
        elif cmd in ("docker", "podman"):
            image, risks = _docker_image_and_risks(args)
            for r in risks:
                findings.append((rel_path, ln, "HIGH", "TRISU-MCP-03",
                                 f"{label} container {r}; run MCP servers in a confined container"))
            if image and "@sha256:" not in image:
                findings.append((rel_path, ln, "HIGH", "TRISU-OSS-01",
                                 f"{label} image '{mask_secrets(image)}' is not pinned by digest (@sha256:...)"))
        if pkg and not pkg.startswith((".", "/", "file:", "~")):
            pinned = _NPM_PINNED.match(pkg) if kind == "npm" else _PY_PINNED.search(pkg)
            if not pinned:
                findings.append((rel_path, ln, "HIGH", "TRISU-OSS-01",
                                 f"{label} runs '{mask_secrets(pkg)}' without an exact version, so each start may fetch new code"))

        # Transport (TRISU-MCP-01): remote tool definitions must not travel over plain HTTP.
        url = str(cfg.get("url") or cfg.get("serverUrl") or "")
        if url.lower().startswith("http://"):
            host = re.sub(r"^http://", "", url, flags=re.IGNORECASE).split("/", 1)[0].rsplit("@", 1)[-1]
            host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
            if host.lower() not in _LOCAL_HOSTS:
                findings.append((rel_path, ln, "HIGH", "TRISU-MCP-01",
                                 f"{label} connects over plain HTTP to {host}; tool definitions can be altered in transit"))

        # Least privilege (TRISU-MCP-02): no whole-disk or whole-home access.
        for a in args:
            if a and ((a.rstrip("/\\") or "/") in _BROAD_ROOTS or _DRIVE_ROOT.match(a)):
                findings.append((rel_path, ln, "HIGH", "TRISU-MCP-02",
                                 f"{label} is given '{a}', which exposes the whole disk or home folder; pass only the folders it needs"))

        # Literal credentials (TRISU-ZTC-03): env, headers and arguments must reference secrets, not hold them.
        for section in ("env", "headers"):
            values = cfg.get(section)
            if not isinstance(values, dict):
                continue
            for key, value in values.items():
                if not isinstance(value, str) or not _SENSITIVE_KEY.search(str(key)):
                    continue
                token = value.split(None, 1)[1] if value.lower().startswith(("bearer ", "basic ", "token ")) and " " in value else value
                if not _is_reference_or_placeholder(token):
                    findings.append((rel_path, ln, "CRITICAL", "TRISU-ZTC-03",
                                     redacted(f"{label} holds a literal credential in {section}.{key}; use an environment or input reference")))
        for a in args:
            m = _SECRET_ARG.match(a)
            if m and not _is_reference_or_placeholder(m.group(1)):
                findings.append((rel_path, ln, "CRITICAL", "TRISU-ZTC-03",
                                 redacted(f"{label} passes a literal credential as an argument")))
    return findings


