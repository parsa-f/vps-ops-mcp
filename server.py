"""
VPS Ops MCP Server (`vps-ops-mcp`)

Production-hardened Streamable HTTP MCP server for managing applications,
Docker Compose stacks, Git repositories, and Caddy subdomains on a Linux VPS
with OAuth 2.1 + PKCE, sandboxed project isolation, accurate ToolAnnotations,
and a sliding-window LoopGuard circuit breaker.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import socket
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import psutil
import uvicorn
import yaml
from dotenv import load_dotenv
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware

from mcp_guard import CURRENT_CLIENT_KEY, LoopGuard, compute_client_key, make_tool_guard

RUNTIME_DIR = Path(__file__).resolve().parent
load_dotenv(RUNTIME_DIR / ".env")

from oauth import OAuthStore, PUBLIC_BASE_URL, build_oauth_routes  # noqa: E402


def _parse_csv_set(env_val: str, *, lower: bool = True) -> set[str]:
    items = [x.strip() for x in (env_val or "").split(",") if x.strip()]
    return {x.lower() for x in items} if lower else set(items)


def _parse_port_set(env_val: str) -> set[int]:
    ports: set[int] = set()
    for part in (env_val or "").split(","):
        part = part.strip()
        if part.isdigit():
            ports.add(int(part))
    return ports


OPS_SECRET_TOKEN = os.getenv("OPS_SECRET_TOKEN", os.getenv("MCP_SECRET_TOKEN", "")).strip()
OPS_HOST = os.getenv("OPS_HOST", "127.0.0.1").strip()
OPS_PORT = int(os.getenv("OPS_PORT", "8090"))
VPS_USER = os.getenv("VPS_USER", "deploy").strip()
APPS_ROOT = Path(os.path.expanduser(os.getenv("APPS_ROOT", "~/apps"))).resolve()
BASE_DOMAIN = os.getenv("CADDY_BASE_DOMAIN", "example.com").strip().lower()
CADDY_CTL_PATH = os.getenv("CADDY_CTL_PATH", "/usr/local/bin/ops-caddy-ctl").strip()
ROOT_AUDIT_LOG = Path(os.getenv("OPS_ROOT_AUDIT_LOG", "/var/log/vps-ops-mcp-audit.log"))
ENABLE_ROOT_TOOLS = os.getenv("OPS_ENABLE_ROOT_TOOLS", "false").strip().lower() in ("1", "true", "yes")

JOBS_DIR = (RUNTIME_DIR / "jobs").resolve()
JOBS_DIR.mkdir(parents=True, exist_ok=True)
DATA_DIR = (RUNTIME_DIR / "data").resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)

PROTECTED_PROJECTS = _parse_csv_set(os.getenv("PROTECTED_PROJECTS", "production-crm,billing-core"))
RESERVED_SUBDOMAINS = _parse_csv_set(os.getenv("RESERVED_SUBDOMAINS", "www,api,mail,ns1,ns2,ops,admin"))
RESERVED_PORTS = _parse_port_set(os.getenv("RESERVED_PORTS", "8080,8090,8095,5432"))
PORT_MIN = int(os.getenv("PORT_RANGE_START", "49000"))
PORT_MAX = int(os.getenv("PORT_RANGE_END", "49999"))

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=True,
    destructiveHint=False,
    idempotentHint=True,
    openWorldHint=False,
)

ADDITIVE_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=False,
    idempotentHint=False,
    openWorldHint=False,
)

MUTATING_ANNOTATIONS = ToolAnnotations(
    readOnlyHint=False,
    destructiveHint=True,
    idempotentHint=False,
    openWorldHint=False,
)

_loop_guard = LoopGuard(
    poll_tools={"get_job_status"},
)
guard_tool = make_tool_guard(_loop_guard)

CATASTROPHIC_ROOT_PATTERNS = [
    (re.compile(r"rm\s+[^\n;|&]*--no-preserve-root", re.IGNORECASE), "rm --no-preserve-root"),
    (re.compile(r"(?:^|[;|&(\s`])rm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)+/\*(?:\s|$|[;|&)])"), "rm -rf /*"),
    (re.compile(r"(?:^|[;|&(\s`])rm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)+/(?:\s|$|[;|&)])"), "rm -rf /"),
    (re.compile(r"(?:^|[;|&(\s`])mkfs(?:\.[a-z0-9]+)?(?:\s|$)", re.IGNORECASE), "mkfs"),
    (re.compile(r"(?:^|[;|&(\s`])dd\s+if=", re.IGNORECASE), "dd if="),
    (re.compile(r":\(\)\s*\{"), "fork bomb"),
    (re.compile(r"(?:^|[;|&(\s`])(?:shutdown|reboot|halt|poweroff)(?=\s|$|[;|&)])", re.IGNORECASE), "system power command"),
    (re.compile(r">\s*/dev/sd[a-z0-9]*", re.IGNORECASE), "direct write to /dev/sd*"),
]

PROJECT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,48}$")
NEW_PROJECT_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,48}$")
SUBDOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])$")
SAFE_JOB_ID_RE = re.compile(r"^[a-f0-9]{8,32}$")
SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9_~^./-]{1,80}$")

SKIP_DIRS = {
    ".git",
    "node_modules",
    "dist",
    "__pycache__",
    ".venv",
    "venv",
    ".gradle",
    "build",
    ".next",
}

FORBIDDEN_SHELL_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:^|[;|&(\s`])(?:sudo|su|pkexec|doas)(?=\s|$|[;|&)])", re.IGNORECASE), "privilege escalation (sudo/su)"),
    (re.compile(r"rm\s+[^\n;|&]*--no-preserve-root", re.IGNORECASE), "rm --no-preserve-root"),
    (re.compile(r"rm\s+(?:-[a-z]*[rf][a-z]*\s+)+(?:/\*?|/\s*$)", re.IGNORECASE), "destructive rm on /"),
    (re.compile(r"rm\s+-[a-z]*r[a-z]*f?\s+/(?:\s|$|\*|;|&&|\|\|)", re.IGNORECASE), "destructive rm on /"),
    (re.compile(r"(?:^|[\s/\'\":=`])\.ssh(?:/|\s|$|\'|\")", re.IGNORECASE), "access to .ssh"),
    (re.compile(r"(?:~|\$HOME|\$\{HOME\}|/home/[^/]+)/backups(?:/|\s|$|\'|\")", re.IGNORECASE), "access to ~/backups"),
]
for _proj in sorted(PROTECTED_PROJECTS):
    FORBIDDEN_SHELL_PATTERNS.append((re.compile(re.escape(_proj), re.IGNORECASE), f"protected project {_proj}"))

PROTECTED_SHELL_PATHS = [
    (Path.home() / ".ssh").resolve(),
    (Path.home() / "backups").resolve(),
    *((APPS_ROOT / p).resolve() for p in sorted(PROTECTED_PROJECTS)),
]


# ==================== SANDBOX & SECURITY HELPERS ====================

def _require_root_tools_enabled() -> None:
    if not ENABLE_ROOT_TOOLS:
        raise ToolError("Access denied: root tools are disabled (set OPS_ENABLE_ROOT_TOOLS=true to enable).")


def _audit_root_action(action: str, detail: str) -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    clean_detail = detail.replace("\r", " ").replace("\n", "\\n")
    line = f"[{stamp}] action={action} {clean_detail}\n"
    try:
        with ROOT_AUDIT_LOG.open("a", encoding="utf-8") as f:
            f.write(line)
    except OSError as exc:
        raise ToolError(f"Cannot write to security audit log ({ROOT_AUDIT_LOG}): {exc}") from exc


def _sanitized_env() -> dict[str, str]:
    return {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("OPS_", "HUB_", "MCP_", "RO_DATABASE_"))
    }


def _resolve_shell_cwd(raw_cwd: str = "") -> Path:
    raw = (raw_cwd or str(APPS_ROOT)).strip()
    if not raw or "\x00" in raw:
        raise ToolError("Invalid cwd path.")
    expanded = os.path.expanduser(raw)
    candidate = Path(expanded).resolve() if os.path.isabs(expanded) else (APPS_ROOT / expanded).resolve()

    for blocked in PROTECTED_SHELL_PATHS:
        if candidate == blocked or candidate.is_relative_to(blocked):
            raise ToolError(f"Access denied: path '{candidate}' is protected.")

    if not candidate.is_dir():
        raise ToolError(f"Working directory not found: {candidate}")
    return candidate


def _validate_shell_command(command: str, cwd: Path) -> str:
    cmd = (command or "").strip()
    if not cmd or "\x00" in cmd:
        raise ToolError("Command cannot be empty.")
    for pat, reason in FORBIDDEN_SHELL_PATTERNS:
        if pat.search(cmd):
            raise ToolError(f"Access denied: {reason}")
    for blocked in PROTECTED_SHELL_PATHS:
        if cwd == blocked or cwd.is_relative_to(blocked):
            raise ToolError(f"Access denied: path '{cwd}' is protected.")
    return cmd


def _resolve_project_dir(project: str, *, must_exist: bool = True) -> Path:
    raw = (project or "").strip()
    if not raw or "\x00" in raw or "/" in raw or "\\" in raw or ".." in raw:
        raise ToolError("Access denied: protected project or invalid path.")
    if raw.lower() in PROTECTED_PROJECTS:
        raise ToolError(f"Access denied: protected project '{raw}'.")
    if not PROJECT_NAME_RE.fullmatch(raw):
        raise ToolError("Project name must match ^[a-z0-9][a-z0-9_-]{1,48}$.")

    candidate = (APPS_ROOT / raw).resolve()
    if candidate.parent != APPS_ROOT or not candidate.is_relative_to(APPS_ROOT):
        raise ToolError("Access denied: protected project.")
    if candidate.name.lower() in PROTECTED_PROJECTS:
        raise ToolError(f"Access denied: protected project '{candidate.name}'.")
    if must_exist and not candidate.is_dir():
        raise ToolError(f"Project '{raw}' not found under {APPS_ROOT}.")
    return candidate


def _resolve_project_file(project: str, rel_path: str, *, allow_missing: bool = False) -> tuple[Path, Path]:
    project_dir = _resolve_project_dir(project, must_exist=True)
    raw = (rel_path or "").strip()
    if not raw or "\x00" in raw or raw.startswith("/"):
        raise ToolError("Invalid relative file path.")

    candidate = (project_dir / raw).resolve()
    if not candidate.is_relative_to(project_dir) or candidate == project_dir:
        raise ToolError("Access denied: path escapes project directory.")

    rel = candidate.relative_to(project_dir)
    if ".git" in rel.parts:
        raise ToolError("Access denied: direct access to .git metadata is blocked.")
    if not allow_missing and not candidate.exists():
        raise ToolError(f"File does not exist: {rel_path}")
    return project_dir, candidate


def _iter_project_files(root: Path, project_dir: Path):
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            fpath = Path(dirpath, fname).resolve()
            if fpath.is_relative_to(project_dir) and ".git" not in fpath.relative_to(project_dir).parts:
                yield fpath


def _find_compose_file(project_dir: Path) -> Path | None:
    for name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
        p = project_dir / name
        if p.is_file():
            return p
    return None


def _extract_published_port(port_entry: Any) -> int | None:
    if isinstance(port_entry, dict):
        pub = port_entry.get("published")
        try:
            return int(pub) if pub is not None else None
        except (TypeError, ValueError):
            return None

    spec = str(port_entry).split("/")[0].strip()
    parts = spec.split(":")
    if len(parts) == 3:
        candidate = parts[1]
    elif len(parts) == 2:
        candidate = parts[0]
    else:
        return None
    try:
        return int(candidate)
    except ValueError:
        return None


def _validate_compose_ports(compose_path: Path) -> list[int]:
    raw = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or not isinstance(raw.get("services"), dict):
        raise ToolError("Invalid docker-compose file: missing 'services' mapping.")

    bound_ports: list[int] = []
    for svc_name, svc in raw["services"].items():
        if not isinstance(svc, dict):
            continue
        for port_entry in svc.get("ports") or []:
            p_int = _extract_published_port(port_entry)
            if p_int is None:
                continue
            if p_int in RESERVED_PORTS:
                raise ToolError(
                    f"Service '{svc_name}': port {p_int} collides with RESERVED_PORTS ({sorted(RESERVED_PORTS)})."
                )
            bound_ports.append(p_int)
    return bound_ports


def _is_port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.2)
        return s.connect_ex(("127.0.0.1", port)) == 0


# ==================== BACKGROUND JOBS ====================

def _job_paths(job_id: str) -> tuple[Path, Path]:
    if not SAFE_JOB_ID_RE.fullmatch(job_id):
        raise ToolError("Invalid job_id format.")
    return JOBS_DIR / f"{job_id}.json", JOBS_DIR / f"{job_id}.log"


def _write_job_state(job_id: str, state: dict[str, Any]) -> None:
    meta_path, _ = _job_paths(job_id)
    tmp_path = meta_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp_path.replace(meta_path)


def _append_job_log(job_id: str, text: str) -> None:
    _, log_path = _job_paths(job_id)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with log_path.open("a", encoding="utf-8") as f:
        for line in text.splitlines():
            f.write(f"[{stamp}] {line}\n")


def _deploy_worker(job_id: str, project: str, project_dir: Path, health_url: str) -> None:
    state: dict[str, Any] = {
        "job_id": job_id,
        "project": project,
        "status": "running",
        "step": "docker_compose_up",
        "started_at": datetime.now(timezone.utc).isoformat(),
        "finished_at": None,
        "error": None,
    }
    _write_job_state(job_id, state)
    try:
        _append_job_log(job_id, f"==> Starting docker compose up -d --build in {project_dir}")
        proc = subprocess.run(
            ["docker", "compose", "up", "-d", "--build"],
            cwd=str(project_dir),
            env=_sanitized_env(),
            capture_output=True,
            text=True,
            timeout=600,
            shell=False,
        )
        if proc.stdout:
            _append_job_log(job_id, proc.stdout.strip())
        if proc.stderr:
            _append_job_log(job_id, proc.stderr.strip())
        if proc.returncode != 0:
            raise RuntimeError(f"docker compose exited with code {proc.returncode}.")

        if health_url:
            state["step"] = "health_check"
            _write_job_state(job_id, state)
            _append_job_log(job_id, f"==> Polling health URL: {health_url}")
            ok = False
            last_err = ""
            for attempt in range(1, 16):
                try:
                    resp = httpx.get(health_url, timeout=5.0)
                    if 200 <= resp.status_code < 400:
                        _append_job_log(job_id, f"Health check PASSED (attempt {attempt}, HTTP {resp.status_code})")
                        ok = True
                        break
                    last_err = f"HTTP {resp.status_code}: {resp.text[:200]}"
                except Exception as exc:
                    last_err = str(exc)
                time.sleep(2.0)
            if not ok:
                raise RuntimeError(f"Health check failed: {last_err}")

        state["status"] = "succeeded"
        state["step"] = "completed"
        state["finished_at"] = datetime.now(timezone.utc).isoformat()
        _write_job_state(job_id, state)
        _append_job_log(job_id, "DEPLOY SUCCEEDED.")
    except Exception as exc:
        state["status"] = "failed"
        state["error"] = str(exc)
        state["finished_at"] = datetime.now(timezone.utc).isoformat()
        _write_job_state(job_id, state)
        _append_job_log(job_id, f"DEPLOY FAILED: {exc}")


# ==================== MCP SERVER & TOOLS ====================

mcp = MCPServer(
    name="vps-ops-mcp",
    instructions=(
        "Production-hardened VPS Ops MCP server for creating, inspecting, coding, and deploying "
        "sandboxed projects under APPS_ROOT with OAuth 2.1, ToolAnnotations, and LoopGuard protection."
    ),
)


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
@guard_tool("server_resources")
def server_resources() -> dict[str, Any]:
    """[VPS Ops] Return CPU, RAM, disk usage, active Docker containers, and suggested free ports in the configured dynamic port range."""
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    load1, load5, load15 = os.getloadavg()

    ps_proc = subprocess.run(
        ["docker", "ps", "--format", "{{.Names}}|{{.Image}}|{{.Status}}|{{.Ports}}"],
        env=_sanitized_env(),
        capture_output=True,
        text=True,
        timeout=15,
        shell=False,
    )
    containers = []
    for line in (ps_proc.stdout or "").splitlines():
        parts = line.split("|", 3)
        if len(parts) == 4:
            containers.append({"name": parts[0], "image": parts[1], "status": parts[2], "ports": parts[3]})

    free_ports: list[int] = []
    for p in range(PORT_MIN, PORT_MAX + 1):
        if p in RESERVED_PORTS:
            continue
        if not _is_port_in_use(p):
            free_ports.append(p)
            if len(free_ports) >= 12:
                break

    return {
        "cpu_count": psutil.cpu_count(),
        "cpu_percent": psutil.cpu_percent(interval=0.2),
        "load_avg": [round(load1, 2), round(load5, 2), round(load15, 2)],
        "memory": {
            "total_mb": round(mem.total / (1024 * 1024), 1),
            "used_mb": round(mem.used / (1024 * 1024), 1),
            "available_mb": round(mem.available / (1024 * 1024), 1),
            "percent": mem.percent,
        },
        "disk_root": {
            "total_gb": round(disk.total / (1024**3), 2),
            "used_gb": round(disk.used / (1024**3), 2),
            "free_gb": round(disk.free / (1024**3), 2),
            "percent": disk.percent,
        },
        "active_containers": containers,
        "suggested_free_ports": free_ports,
        "allowed_port_range": f"{PORT_MIN}-{PORT_MAX}",
    }


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
@guard_tool("list_projects")
def list_projects() -> dict[str, Any]:
    """[VPS Ops] List non-protected projects under APPS_ROOT with Git branch and Docker Compose status."""
    projects = []
    if APPS_ROOT.is_dir():
        for entry in sorted(APPS_ROOT.iterdir()):
            if not entry.is_dir() or entry.name.lower() in PROTECTED_PROJECTS:
                continue
            has_git = (entry / ".git").is_dir()
            compose_file = _find_compose_file(entry)
            git_branch = None
            if has_git:
                gp = subprocess.run(
                    ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                    cwd=str(entry),
                    env=_sanitized_env(),
                    capture_output=True,
                    text=True,
                    timeout=5,
                    shell=False,
                )
                if gp.returncode == 0:
                    git_branch = gp.stdout.strip()

            docker_status = None
            if compose_file:
                dp = subprocess.run(
                    ["docker", "compose", "ps", "--format", "json"],
                    cwd=str(entry),
                    env=_sanitized_env(),
                    capture_output=True,
                    text=True,
                    timeout=10,
                    shell=False,
                )
                docker_status = (dp.stdout or "").strip()[:500] or "stopped"

            projects.append(
                {
                    "name": entry.name,
                    "has_git": has_git,
                    "git_branch": git_branch,
                    "has_compose": compose_file is not None,
                    "docker_status": docker_status,
                }
            )
    return {"count": len(projects), "projects": projects}


@mcp.tool(annotations=ADDITIVE_ANNOTATIONS)
@guard_tool("create_project")
def create_project(name: str, description: str = "") -> dict[str, Any]:
    """[VPS Ops] Create a new project directory under APPS_ROOT/<name> and initialize a Git repository."""
    slug = (name or "").strip().lower()
    if slug in PROTECTED_PROJECTS:
        raise ToolError(f"Access denied: protected project '{slug}'.")
    if not NEW_PROJECT_SLUG_RE.fullmatch(slug):
        raise ToolError("Project slug must be 2-49 lowercase alphanumeric/hyphen characters.")

    target = (APPS_ROOT / slug).resolve()
    if target.parent != APPS_ROOT:
        raise ToolError("Access denied: invalid project location.")
    if target.exists():
        raise ToolError(f"Project '{slug}' already exists.")

    target.mkdir(parents=True, exist_ok=False)
    readme_text = f"# {slug}\n\n{description.strip()}\n" if description.strip() else f"# {slug}\n"
    (target / "README.md").write_text(readme_text, encoding="utf-8")

    subprocess.run(["git", "init", "-b", "main"], cwd=str(target), env=_sanitized_env(), check=True, capture_output=True, shell=False)
    return {"ok": True, "project": slug, "path": str(target), "git_initialized": True}


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
@guard_tool("inspect_project")
def inspect_project(project: str) -> dict[str, Any]:
    """[VPS Ops] Composite read-only project overview in a single call: top-level files/dirs, git status + last 10 commits, and docker compose ps."""
    project_dir = _resolve_project_dir(project, must_exist=True)
    env = _sanitized_env()

    entries = []
    all_entries = sorted(project_dir.iterdir(), key=lambda e: (not e.is_dir(), e.name.lower()))
    for entry in all_entries[:100]:
        if entry.name == ".git":
            continue
        item: dict[str, Any] = {
            "name": entry.name,
            "type": "dir" if entry.is_dir() else "file",
        }
        if entry.is_file():
            try:
                item["size_bytes"] = entry.stat().st_size
            except OSError:
                pass
        entries.append(item)

    git_info: dict[str, Any] = {"has_git": (project_dir / ".git").is_dir(), "status": "", "recent_commits": []}
    if git_info["has_git"]:
        st_proc = subprocess.run(
            ["git", "status", "--short", "--branch"],
            cwd=str(project_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
        log_proc = subprocess.run(
            ["git", "log", "-n", "10", "--oneline", "--decorate"],
            cwd=str(project_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
        git_info["status"] = ((st_proc.stdout or "") + (st_proc.stderr or "")).strip()
        git_info["recent_commits"] = [ln for ln in (log_proc.stdout or "").splitlines() if ln.strip()]

    compose_path = _find_compose_file(project_dir)
    docker_info: dict[str, Any] = {
        "has_compose": compose_path is not None,
        "compose_file": compose_path.name if compose_path else None,
        "ps": "",
    }
    if compose_path:
        dp = subprocess.run(
            ["docker", "compose", "ps"],
            cwd=str(project_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            shell=False,
        )
        docker_info["ps"] = ((dp.stdout or "") + (dp.stderr or "")).strip()
        docker_info["returncode"] = dp.returncode

    return {
        "project": project,
        "path": str(project_dir),
        "top_level_count": len(all_entries),
        "entries_truncated": len(all_entries) > 100,
        "top_level_entries": entries,
        "git": git_info,
        "docker": docker_info,
    }


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
@guard_tool("read_container_logs")
def read_container_logs(project: str, service: str = "", lines: int = 80) -> dict[str, Any]:
    """[VPS Ops] Read Docker Compose container logs (read-only, tail-truncated safely) without calling manage_containers."""
    project_dir = _resolve_project_dir(project, must_exist=True)
    if not _find_compose_file(project_dir):
        raise ToolError(f"No docker-compose file found in project '{project}'.")

    svc = (service or "").strip()
    if svc and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", svc):
        raise ToolError("Invalid service name.")

    safe_lines = max(1, min(int(lines or 80), 300))
    cmd = ["docker", "compose", "logs", "--no-color", "--tail", str(safe_lines)]
    if svc:
        cmd.append(svc)

    proc = subprocess.run(
        cmd,
        cwd=str(project_dir),
        env=_sanitized_env(),
        capture_output=True,
        text=True,
        timeout=20,
        shell=False,
    )
    return {
        "project": project,
        "service": svc or "all",
        "lines": safe_lines,
        "returncode": proc.returncode,
        "logs": (proc.stdout or "") + (proc.stderr or ""),
    }


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
@guard_tool("list_project_files")
def list_project_files(project: str, subdir: str = "") -> dict[str, Any]:
    """[VPS Ops] List files inside a non-protected project under APPS_ROOT/<project>."""
    project_dir = _resolve_project_dir(project, must_exist=True)
    search_root = _resolve_project_file(project, subdir.strip())[1] if subdir.strip() else project_dir
    files = [
        str(p.relative_to(project_dir)).replace("\\", "/")
        for p in _iter_project_files(search_root, project_dir)
    ]
    return {"project": project, "count": len(files), "files": files[:1000], "truncated": len(files) > 1000}


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
@guard_tool("search_code")
def search_code(project: str, pattern: str, subdir: str = "") -> dict[str, Any]:
    """[VPS Ops] Case-insensitive regex or text search inside a non-protected project (capped at 100 matches)."""
    pat = (pattern or "").strip()
    if not pat:
        raise ToolError("Search pattern cannot be empty.")
    project_dir = _resolve_project_dir(project, must_exist=True)
    search_root = _resolve_project_file(project, subdir.strip())[1] if subdir.strip() else project_dir

    try:
        regex = re.compile(pat, re.IGNORECASE)
    except re.error:
        regex = re.compile(re.escape(pat), re.IGNORECASE)

    matches = []
    for fpath in _iter_project_files(search_root, project_dir):
        if fpath.stat().st_size > 1_000_000:
            continue
        try:
            text = fpath.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        rel = str(fpath.relative_to(project_dir)).replace("\\", "/")
        for idx, line in enumerate(text.splitlines(), start=1):
            if regex.search(line):
                matches.append({"file": rel, "line": idx, "text": line[:240]})
                if len(matches) >= 100:
                    return {"project": project, "count": len(matches), "truncated": True, "matches": matches}

    return {"project": project, "count": len(matches), "truncated": False, "matches": matches}


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
@guard_tool("read_file")
def read_file(project: str, path: str, start_line: int = 1, end_line: int = 0) -> dict[str, Any]:
    """[VPS Ops] Read a line-numbered slice of a text file inside a project (defaults to 1000 lines, capped at 2000 lines)."""
    project_dir, target = _resolve_project_file(project, path, allow_missing=False)
    if not target.is_file():
        raise ToolError(f"File does not exist: {path}")

    s_line = max(1, int(start_line or 1))
    requested_end = (s_line + 999) if (end_line is None or int(end_line) <= 0) else int(end_line)
    e_line = max(s_line, min(requested_end, s_line + 1999))
    all_lines = target.read_text(encoding="utf-8").splitlines()
    total = len(all_lines)
    numbered = "\n".join(f"{i}: {line}" for i, line in enumerate(all_lines[s_line - 1 : e_line], start=s_line))

    return {
        "project": project,
        "path": str(target.relative_to(project_dir)).replace("\\", "/"),
        "total_lines": total,
        "start_line": s_line,
        "end_line": min(e_line, total),
        "content": numbered,
    }


@mcp.tool(annotations=MUTATING_ANNOTATIONS)
@guard_tool("write_file")
def write_file(project: str, path: str, content: str) -> dict[str, Any]:
    """[VPS Ops] Create or overwrite a file inside a non-protected project."""
    project_dir, target = _resolve_project_file(project, path, allow_missing=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return {
        "ok": True,
        "project": project,
        "path": str(target.relative_to(project_dir)).replace("\\", "/"),
        "bytes_written": len(content.encode("utf-8")),
    }


@mcp.tool(annotations=MUTATING_ANNOTATIONS)
@guard_tool("patch_file")
def patch_file(project: str, path: str, old_text: str, new_text: str) -> dict[str, Any]:
    """[VPS Ops] Replace an exact unique snippet inside a project file."""
    project_dir, target = _resolve_project_file(project, path, allow_missing=False)
    if not target.is_file():
        raise ToolError(f"File does not exist: {path}")
    if not old_text:
        raise ToolError("old_text cannot be empty.")

    content = target.read_text(encoding="utf-8")
    occ = content.count(old_text)
    if occ == 0:
        raise ToolError("old_text was not found in file.")
    if occ > 1:
        raise ToolError(f"old_text matched {occ} times; provide more surrounding context.")

    updated = content.replace(old_text, new_text, 1)
    target.write_text(updated, encoding="utf-8")
    return {
        "ok": True,
        "project": project,
        "path": str(target.relative_to(project_dir)).replace("\\", "/"),
        "bytes_written": len(updated.encode("utf-8")),
    }


@mcp.tool(annotations=MUTATING_ANNOTATIONS)
@guard_tool("delete_file")
def delete_file(project: str, path: str) -> dict[str, Any]:
    """[VPS Ops] Delete a single regular file inside a non-protected project."""
    project_dir, target = _resolve_project_file(project, path, allow_missing=False)
    if not target.is_file():
        raise ToolError("Only regular files may be deleted (not directories).")
    rel = str(target.relative_to(project_dir)).replace("\\", "/")
    target.unlink()
    return {"ok": True, "project": project, "deleted_path": rel}


@mcp.tool(annotations=MUTATING_ANNOTATIONS)
@guard_tool("run_shell")
def run_shell(command: str, cwd: str = "", timeout: int = 180) -> dict[str, Any]:
    """[VPS Ops] Execute a shell command (bash -lc) as the service user with sanitized env (blocks sudo, .ssh, ~/backups, and PROTECTED_PROJECTS)."""
    cwd_path = _resolve_shell_cwd(cwd)
    cmd = _validate_shell_command(command, cwd_path)
    safe_timeout = max(1, min(int(timeout or 180), 600))

    try:
        proc = subprocess.run(
            ["/bin/bash", "-lc", cmd],
            cwd=str(cwd_path),
            env=_sanitized_env(),
            capture_output=True,
            text=True,
            timeout=safe_timeout,
            shell=False,
        )
        return {
            "cwd": str(cwd_path),
            "exit_code": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
        }
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {
            "cwd": str(cwd_path),
            "exit_code": -1,
            "timed_out": True,
            "stdout": out,
            "stderr": f"{err}\nCommand timed out after {safe_timeout}s",
        }


@mcp.tool(annotations=MUTATING_ANNOTATIONS)
@guard_tool("run_project_cmd")
def run_project_cmd(project: str, command: str, timeout: int = 180) -> dict[str, Any]:
    """[VPS Ops] Execute a shell command inside APPS_ROOT/<project> without sudo."""
    project_dir = _resolve_project_dir(project, must_exist=True)
    cmd = _validate_shell_command(command, project_dir)
    safe_timeout = max(1, min(int(timeout or 180), 600))

    try:
        proc = subprocess.run(
            ["/bin/bash", "-lc", cmd],
            cwd=str(project_dir),
            env=_sanitized_env(),
            capture_output=True,
            text=True,
            timeout=safe_timeout,
            shell=False,
        )
        return {
            "project": project,
            "exit_code": proc.returncode,
            "returncode": proc.returncode,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
        }
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {
            "project": project,
            "exit_code": -1,
            "returncode": -1,
            "timed_out": True,
            "stdout": out,
            "stderr": f"{err}\nCommand timed out after {safe_timeout}s",
        }


@mcp.tool(annotations=MUTATING_ANNOTATIONS)
@guard_tool("git_ops")
def git_ops(project: str, action: str, message: str = "", target: str = "") -> dict[str, Any]:
    """[VPS Ops] Run Git operations on a project: status, log, commit, push, branch, rollback. Prefer inspect_project for read-only status/log checks."""
    project_dir = _resolve_project_dir(project, must_exist=True)
    act = (action or "").strip().lower()
    env = _sanitized_env()

    if act == "status":
        p = subprocess.run(["git", "status", "--short", "--branch"], cwd=str(project_dir), env=env, capture_output=True, text=True, timeout=15)
        return {"returncode": p.returncode, "output": (p.stdout or "") + (p.stderr or "")}
    if act == "log":
        p = subprocess.run(["git", "log", "-n15", "--oneline", "--decorate"], cwd=str(project_dir), env=env, capture_output=True, text=True, timeout=15)
        return {"returncode": p.returncode, "output": (p.stdout or "") + (p.stderr or "")}
    if act == "commit":
        msg = (message or "").strip()
        if not msg or "\n" in msg:
            raise ToolError("A single-line commit message is required.")
        subprocess.run(["git", "add", "-A"], cwd=str(project_dir), env=env, check=True, capture_output=True)
        p = subprocess.run(["git", "commit", "-m", msg], cwd=str(project_dir), env=env, capture_output=True, text=True, timeout=30)
        return {"returncode": p.returncode, "output": (p.stdout or "") + (p.stderr or "")}
    if act == "push":
        branch = (target or "main").strip()
        if not SAFE_GIT_REF_RE.fullmatch(branch):
            raise ToolError("Invalid branch name.")
        p = subprocess.run(["git", "push", "-u", "origin", branch], cwd=str(project_dir), env=env, capture_output=True, text=True, timeout=60)
        return {"returncode": p.returncode, "output": (p.stdout or "") + (p.stderr or "")}
    if act == "branch":
        t = (target or "").strip()
        if t:
            if not SAFE_GIT_REF_RE.fullmatch(t):
                raise ToolError("Invalid branch name.")
            p = subprocess.run(["git", "checkout", "-B", t], cwd=str(project_dir), env=env, capture_output=True, text=True, timeout=15)
        else:
            p = subprocess.run(["git", "branch", "-a"], cwd=str(project_dir), env=env, capture_output=True, text=True, timeout=15)
        return {"returncode": p.returncode, "output": (p.stdout or "") + (p.stderr or "")}
    if act == "rollback":
        ref = (target or "HEAD~1").strip()
        if not SAFE_GIT_REF_RE.fullmatch(ref):
            raise ToolError("Invalid git ref.")
        p = subprocess.run(["git", "reset", "--hard", ref], cwd=str(project_dir), env=env, capture_output=True, text=True, timeout=20)
        return {"returncode": p.returncode, "output": (p.stdout or "") + (p.stderr or "")}

    raise ToolError("Invalid action. Allowed values: status, log, commit, push, branch, rollback.")


@mcp.tool(annotations=MUTATING_ANNOTATIONS)
@guard_tool("deploy_project")
def deploy_project(project: str, health_url: str = "") -> dict[str, Any]:
    """[VPS Ops] Validate Compose ports against RESERVED_PORTS and launch async docker compose up -d --build."""
    project_dir = _resolve_project_dir(project, must_exist=True)
    compose_path = _find_compose_file(project_dir)
    if not compose_path:
        raise ToolError(f"No docker-compose file found in project '{project}'.")

    bound_ports = _validate_compose_ports(compose_path)
    clean_health = (health_url or "").strip()
    if clean_health:
        parsed = urlparse(clean_health)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ToolError("health_url must be a valid http or https URL.")
        if parsed.port is not None and parsed.port in RESERVED_PORTS:
            raise ToolError(f"Port {parsed.port} collides with RESERVED_PORTS.")

    job_id = uuid.uuid4().hex[:12]
    _write_job_state(
        job_id,
        {
            "job_id": job_id,
            "project": project,
            "status": "queued",
            "step": "queued",
            "bound_ports": bound_ports,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "finished_at": None,
            "error": None,
        },
    )
    threading.Thread(target=_deploy_worker, args=(job_id, project, project_dir, clean_health), daemon=False).start()
    return {
        "job_id": job_id,
        "status": "running",
        "bound_ports": bound_ports,
        "message": "Deployment started in background. Poll status with get_job_status.",
    }


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
@guard_tool("get_job_status")
def get_job_status(job_id: str) -> dict[str, Any]:
    """[VPS Ops] Check live or final status and log tail of a background deployment job."""
    meta_path, log_path = _job_paths((job_id or "").strip())
    if not meta_path.is_file():
        raise ToolError(f"Job '{job_id}' not found.")
    state = json.loads(meta_path.read_text(encoding="utf-8"))
    if log_path.is_file():
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        state["log_tail"] = "\n".join(lines[-80:])
    else:
        state["log_tail"] = ""
    return state


@mcp.tool(annotations=MUTATING_ANNOTATIONS)
@guard_tool("manage_containers")
def manage_containers(project: str, action: str, service: str = "", lines: int = 80) -> dict[str, Any]:
    """[VPS Ops] Manage project Docker Compose containers: ps, logs, restart, down. Prefer inspect_project or read_container_logs for read-only checks."""
    project_dir = _resolve_project_dir(project, must_exist=True)
    if not _find_compose_file(project_dir):
        raise ToolError(f"No docker-compose file found in project '{project}'.")

    act = (action or "").strip().lower()
    svc = (service or "").strip()
    if svc and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", svc):
        raise ToolError("Invalid service name.")

    cmd = ["docker", "compose"]
    if act == "ps":
        cmd.append("ps")
    elif act == "logs":
        safe_lines = max(1, min(int(lines or 80), 500))
        cmd.extend(["logs", "--no-color", "--tail", str(safe_lines)])
        if svc:
            cmd.append(svc)
    elif act == "restart":
        cmd.append("restart")
        if svc:
            cmd.append(svc)
    elif act == "down":
        cmd.append("down")
    else:
        raise ToolError("Invalid action. Allowed values: ps, logs, restart, down.")

    proc = subprocess.run(cmd, cwd=str(project_dir), env=_sanitized_env(), capture_output=True, text=True, timeout=60, shell=False)
    return {"project": project, "action": act, "returncode": proc.returncode, "output": (proc.stdout or "") + (proc.stderr or "")}


@mcp.tool(annotations=ADDITIVE_ANNOTATIONS)
@guard_tool("register_subdomain")
def register_subdomain(subdomain: str, local_port: int) -> dict[str, Any]:
    """[VPS Ops] Register <subdomain>.<CADDY_BASE_DOMAIN> in Caddy pointing to an allowed dynamic local port."""
    sub = (subdomain or "").strip().lower()
    if not SUBDOMAIN_RE.fullmatch(sub) or sub in RESERVED_SUBDOMAINS:
        raise ToolError(f"Subdomain '{sub}' is invalid or reserved.")
    port_int = int(local_port)
    if not (PORT_MIN <= port_int <= PORT_MAX) or port_int in RESERVED_PORTS:
        raise ToolError(f"Port must be within {PORT_MIN}-{PORT_MAX} and not reserved.")

    proc = subprocess.run(
        ["sudo", "-n", CADDY_CTL_PATH, "add", sub, str(port_int)],
        env=_sanitized_env(),
        capture_output=True,
        text=True,
        timeout=20,
        shell=False,
    )
    if proc.returncode != 0:
        raise ToolError(f"Failed to register subdomain: {(proc.stderr or proc.stdout).strip()}")
    return {"ok": True, "url": f"https://{sub}.{BASE_DOMAIN}", "upstream": f"127.0.0.1:{port_int}"}


@mcp.tool(annotations=MUTATING_ANNOTATIONS)
@guard_tool("remove_subdomain")
def remove_subdomain(subdomain: str) -> dict[str, Any]:
    """[VPS Ops] Remove <subdomain>.<CADDY_BASE_DOMAIN> from Caddy."""
    sub = (subdomain or "").strip().lower()
    if not SUBDOMAIN_RE.fullmatch(sub) or sub in RESERVED_SUBDOMAINS:
        raise ToolError(f"Subdomain '{sub}' is invalid or reserved.")

    proc = subprocess.run(
        ["sudo", "-n", CADDY_CTL_PATH, "remove", sub],
        env=_sanitized_env(),
        capture_output=True,
        text=True,
        timeout=20,
        shell=False,
    )
    if proc.returncode != 0:
        raise ToolError(f"Failed to remove subdomain: {(proc.stderr or proc.stdout).strip()}")
    return {"ok": True, "removed_subdomain": f"{sub}.{BASE_DOMAIN}"}


@mcp.tool(annotations=MUTATING_ANNOTATIONS)
@guard_tool("run_root_command")
def run_root_command(command: str, timeout: int = 60) -> dict[str, Any]:
    """[VPS Ops] Execute an audited sudo command with catastrophic-pattern blocking (requires OPS_ENABLE_ROOT_TOOLS=true)."""
    _require_root_tools_enabled()
    cmd = (command or "").strip()
    if not cmd or "\x00" in cmd:
        raise ToolError("Command cannot be empty.")
    for pat, reason in CATASTROPHIC_ROOT_PATTERNS:
        if pat.search(cmd):
            raise ToolError(f"Access denied: catastrophic command pattern blocked ({reason}).")

    _audit_root_action("RUN_ROOT_COMMAND", f"timeout={timeout} cmd={cmd}")
    safe_timeout = max(1, min(int(timeout or 60), 180))

    try:
        res = subprocess.run(["sudo", "bash", "-lc", cmd], capture_output=True, text=True, timeout=safe_timeout, shell=False)
        return {
            "ok": res.returncode == 0,
            "returncode": res.returncode,
            "stdout": (res.stdout or "")[-8000:],
            "stderr": (res.stderr or "")[-4000:],
        }
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return {
            "ok": False,
            "returncode": -1,
            "stdout": out[-8000:],
            "stderr": (err + f"\nCommand timed out after {safe_timeout}s")[-4000:],
        }


@mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
@guard_tool("read_system_file")
def read_system_file(path: str, start_line: int = 1, end_line: int = 400) -> dict[str, Any]:
    """[VPS Ops] Safely read a text system config file (max 400 lines, no binaries; requires OPS_ENABLE_ROOT_TOOLS=true)."""
    _require_root_tools_enabled()
    target_path = (path or "").strip()
    if not target_path or "\x00" in target_path or not target_path.startswith("/"):
        raise ToolError("System file path must be an absolute path starting with '/'.")

    s_line = max(1, int(start_line or 1))
    req_end = int(end_line) if end_line is not None else (s_line + 399)
    e_line = max(s_line, min(req_end, s_line + 399))

    helper_py = (
        "import json, os, sys; "
        "p, s, e = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]); "
        "if not os.path.exists(p): sys.exit('File does not exist'); "
        "if not os.path.isfile(p): sys.exit('Path is not a regular file'); "
        "raw = open(p, 'rb').read(); "
        "if b'\\x00' in raw: sys.exit('Binary file cannot be read'); "
        "lines = raw.decode('utf-8').splitlines(); "
        "total = len(lines); "
        "sliced = '\\n'.join(f'{i}: {ln}' for i, ln in enumerate(lines[s-1:e], start=s)); "
        "print(json.dumps({'path': p, 'total_lines': total, 'start_line': s, 'end_line': min(e, total), 'content': sliced}))"
    )
    res = subprocess.run(
        ["sudo", "python3", "-c", helper_py, target_path, str(s_line), str(e_line)],
        capture_output=True,
        text=True,
        timeout=20,
        shell=False,
    )
    if res.returncode != 0:
        err = (res.stderr or res.stdout or "").strip()
        raise ToolError(f"Failed to read system file '{target_path}': {err}")
    return json.loads(res.stdout)


@mcp.tool(annotations=MUTATING_ANNOTATIONS)
@guard_tool("write_system_file")
def write_system_file(path: str, content: str, backup: bool = True) -> dict[str, Any]:
    """[VPS Ops] Atomically write a system config file via sudo tee with optional .bak backup and audit log (requires OPS_ENABLE_ROOT_TOOLS=true)."""
    _require_root_tools_enabled()
    target_path = (path or "").strip()
    if not target_path or "\x00" in target_path or not target_path.startswith("/"):
        raise ToolError("System file path must be an absolute path starting with '/'.")
    if target_path.startswith(("/dev/", "/proc/", "/sys/")):
        raise ToolError("Access denied: writing to /dev, /proc, or /sys is blocked.")

    payload_bytes = content.encode("utf-8")
    _audit_root_action("WRITE_SYSTEM_FILE", f"path={target_path} backup={bool(backup)} bytes={len(payload_bytes)}")

    existed = subprocess.run(["sudo", "test", "-e", target_path], capture_output=True, timeout=10, shell=False).returncode == 0
    backup_path = None
    if backup and existed:
        backup_path = f"{target_path}.bak"
        bk = subprocess.run(["sudo", "cp", "-p", "--", target_path, backup_path], capture_output=True, text=True, timeout=15, shell=False)
        if bk.returncode != 0:
            raise ToolError(f"Failed to create backup '{backup_path}': {(bk.stderr or bk.stdout).strip()}")

    parent_dir = str(Path(target_path).parent)
    mk = subprocess.run(["sudo", "mkdir", "-p", parent_dir], capture_output=True, text=True, timeout=10, shell=False)
    if mk.returncode != 0:
        raise ToolError(f"Failed to create parent dir '{parent_dir}': {(mk.stderr or mk.stdout).strip()}")

    tmp_path = f"{target_path}.mcp_tmp_{uuid.uuid4().hex[:8]}"
    tee = subprocess.run(["sudo", "tee", tmp_path], input=content, capture_output=True, text=True, timeout=30, shell=False)
    if tee.returncode != 0:
        subprocess.run(["sudo", "rm", "-f", "--", tmp_path], capture_output=True, timeout=10, shell=False)
        raise ToolError(f"Failed writing temp file: {(tee.stderr or '').strip()}")

    if existed:
        subprocess.run(["sudo", "chmod", f"--reference={target_path}", tmp_path], capture_output=True, timeout=10, shell=False)
        subprocess.run(["sudo", "chown", f"--reference={target_path}", tmp_path], capture_output=True, timeout=10, shell=False)

    mv = subprocess.run(["sudo", "mv", "-f", "--", tmp_path, target_path], capture_output=True, text=True, timeout=15, shell=False)
    if mv.returncode != 0:
        subprocess.run(["sudo", "rm", "-f", "--", tmp_path], capture_output=True, timeout=10, shell=False)
        raise ToolError(f"Atomic replace failed: {(mv.stderr or mv.stdout).strip()}")

    return {"ok": True, "path": target_path, "backup_path": backup_path, "bytes_written": len(payload_bytes)}


# ==================== ASGI GATEWAY & ENTRYPOINT ====================

PROTECTED_RESOURCE_METADATA_URL = f"{PUBLIC_BASE_URL}/.well-known/oauth-protected-resource"
OAUTH_PUBLIC_PREFIXES = (
    "/.well-known/oauth-protected-resource",
    "/.well-known/oauth-authorization-server",
    "/.well-known/openid-configuration",
    "/oauth/",
)


class OpsGatewayASGIMiddleware:
    """Routes OAuth/Discovery publicly and enforces OAuth 2.1 / Bearer auth on /mcp."""

    def __init__(self, mcp_app, oauth_app, oauth_store: OAuthStore):
        self.mcp_app = mcp_app
        self.oauth_app = oauth_app
        self.oauth_store = oauth_store

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.mcp_app(scope, receive, send)
            return

        path = scope.get("path", "")
        if any(path.startswith(prefix) for prefix in OAUTH_PUBLIC_PREFIXES):
            await self.oauth_app(scope, receive, send)
            return

        if not OPS_SECRET_TOKEN or len(OPS_SECRET_TOKEN) < 32:
            await self._send_json(send, 500, {"error": "Server auth token is not configured (min 32 chars)."})
            return

        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        method = (scope.get("method") or "GET").upper()
        session_id = headers.get(b"mcp-session-id", b"").decode("latin-1").strip()
        if method == "DELETE" and path in ("/mcp", "/mcp/") and session_id:
            normalized_scope = {**scope, "path": "/mcp"} if path == "/mcp/" else scope
            await self._forward_delete_session(normalized_scope, receive, send)
            return

        auth_val = headers.get(b"authorization", b"").decode("latin-1").strip()
        bearer_token = auth_val[7:].strip() if auth_val.lower().startswith("bearer ") else ""

        is_static_valid = bool(bearer_token) and hmac.compare_digest(bearer_token, OPS_SECRET_TOKEN)
        is_oauth_valid = bool(bearer_token) and self.oauth_store.verify_access_token(bearer_token)

        if not (is_static_valid or is_oauth_valid):
            www_auth = f'Bearer resource_metadata="{PROTECTED_RESOURCE_METADATA_URL}"'
            await self._send_json(
                send,
                401,
                {"error": "Unauthorized", "resource_metadata": PROTECTED_RESOURCE_METADATA_URL},
                extra_headers=[(b"www-authenticate", www_auth.encode("ascii"))],
            )
            return

        if path == "/mcp/":
            scope = {**scope, "path": "/mcp"}

        client_info = scope.get("client") or ("", 0)
        client_key = compute_client_key(session_id, bearer_token, str(client_info[0]))
        token_ctx = CURRENT_CLIENT_KEY.set(client_key)
        try:
            await self.mcp_app(scope, receive, send)
        finally:
            CURRENT_CLIENT_KEY.reset(token_ctx)

    async def _forward_delete_session(self, scope, receive, send):
        intercepted_status: list[int] = []
        buffered_headers: list[tuple[bytes, bytes]] = []
        body_chunks: list[bytes] = []

        async def capture_send(message):
            if message["type"] == "http.response.start":
                intercepted_status.append(int(message["status"]))
                buffered_headers.extend(message.get("headers", []))
            elif message["type"] == "http.response.body":
                body_chunks.append(message.get("body", b""))
                if not message.get("more_body", False):
                    st = intercepted_status[0] if intercepted_status else 200
                    if st in (400, 404):
                        await send({"type": "http.response.start", "status": 204, "headers": [(b"content-length", b"0")]})
                        await send({"type": "http.response.body", "body": b""})
                    else:
                        await send({"type": "http.response.start", "status": st, "headers": buffered_headers})
                        await send({"type": "http.response.body", "body": b"".join(body_chunks)})

        await self.mcp_app(scope, receive, capture_send)

    @staticmethod
    async def _send_json(send, status_code: int, payload: dict[str, Any], extra_headers=None):
        body = json.dumps(payload).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            *(extra_headers or []),
        ]
        await send({"type": "http.response.start", "status": status_code, "headers": headers})
        await send({"type": "http.response.body", "body": body})


def build_app():
    oauth_store = OAuthStore(
        db_path=(DATA_DIR / "oauth.db").resolve(),
        csrf_secret=OPS_SECRET_TOKEN,
    )
    oauth_app = Starlette(
        routes=build_oauth_routes(oauth_store),
        middleware=[
            Middleware(
                CORSMiddleware,
                allow_origins=["*"],
                allow_methods=["GET", "POST", "OPTIONS"],
                allow_headers=["*"],
            )
        ],
    )

    public_host = (urlparse(PUBLIC_BASE_URL).hostname or "ops.example.com").lower()
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[
            "127.0.0.1:*",
            "localhost:*",
            "0.0.0.0:*",
            public_host,
            f"{public_host}:*",
        ],
        allowed_origins=[
            PUBLIC_BASE_URL,
            "http://127.0.0.1:*",
            "http://localhost:*",
        ],
    )
    inner_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=security,
        host=OPS_HOST,
    )
    return OpsGatewayASGIMiddleware(inner_app, oauth_app, oauth_store)


app = build_app()

if __name__ == "__main__":
    uvicorn.run(
        app,
        host=OPS_HOST,
        port=OPS_PORT,
        workers=1,
        log_level="info",
    )
