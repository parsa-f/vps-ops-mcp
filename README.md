# vps-ops-mcp

Production-hardened **Streamable HTTP MCP server** for managing Linux VPS projects, Docker Compose stacks, Git repositories, and Caddy subdomains from AI agents — featuring **OAuth 2.1 + PKCE**, **sandboxed project isolation**, accurate **`ToolAnnotations`**, and a sliding-window **`LoopGuard` circuit breaker**.

## Why This Exists

Running a general-purpose shell MCP server against a live VPS quickly runs into three real-world failure modes:

1. **Permission-prompt fatigue** — Bundling read-only checks (`git status`, `docker compose ps`, logs) inside `destructiveHint: true` tools forces users to approve dozens of safe inspection clicks per task.
2. **Runaway tool-call loops** — Under MCP SDK v2.x, raw Python exceptions are masked as generic `UnexpectedToolError`, leaving the model blind to *why* a call failed and causing rapid retries until hitting call-depth limits.
3. **Unbounded context bloat & weak isolation** — Uncapped log/file outputs flood the context window, while missing path/project boundaries expose critical services, `.ssh`, and backups.

`vps-ops-mcp` solves all three in a compact, auditable Python codebase with zero external state beyond a local SQLite database.

## Architecture

```text
MCP Client (Gemini / Claude / Inspector)
        │  HTTPS (Streamable HTTP + OAuth 2.1 / Bearer)
        ▼
Caddy Reverse Proxy (flush_interval -1, zero buffering)
        │  HTTP 127.0.0.1:8090
        ▼
OpsGatewayASGIMiddleware
  ├── Public OAuth 2.1 + PKCE + RFC 9728/8414/7591 routes
  ├── Constant-time Bearer / OAuth access token verification
  ├── Client fingerprint ContextVar (stateless_http=True)
  └── MCPServer (mcp>=2.0, json_response=True, workers=1)
        └── @guard_tool (mcp_guard.py)
              ├── LoopGuard sliding-window circuit breaker
              ├── Sandbox / protected-project / path confinement
              ├── Structured ToolError + [DO NOT RETRY] hints
              └── Recursive head/tail payload truncation
```

## Tool Catalog

Every tool emits explicit MCP `ToolAnnotations` and `[VPS Ops]` description prefixes to prevent cross-server name collisions when multiple MCP servers are connected simultaneously.

### Read-Only Tools (`readOnlyHint=True`, `destructiveHint=False`, `idempotentHint=True`)
| Tool | Description |
| :--- | :--- |
| `server_resources` | CPU, RAM, disk usage, active Docker containers, and suggested free ports in the configured range. |
| `list_projects` | Lists non-protected projects under `APPS_ROOT` with Git branch and Compose status. |
| `inspect_project` | **Composite one-shot inspector:** top-level directory listing, `git status --short` + last 10 commits, and `docker compose ps` in a single read-only call. |
| `read_container_logs` | Reads Docker Compose logs (tail-truncated safely) without invoking `manage_containers`. |
| `list_project_files` | Recursively lists project files (skipping `.git`, `node_modules`, `.venv`, build caches). |
| `search_code` | Case-insensitive regex/text search inside a non-protected project (capped at 100 matches). |
| `read_file` | Reads a line-numbered slice of a file (defaults to 1,000 lines, capped at 2,000 lines and 24K chars). |
| `get_job_status` | Checks status and log tail of a background `deploy_project` job. |
| `read_system_file` | Reads text system configs (only when `OPS_ENABLE_ROOT_TOOLS=true`, no binary files, max 400 lines). |

### Additive Tools (`readOnlyHint=False`, `destructiveHint=False`, `idempotentHint=False`)
| Tool | Description |
| :--- | :--- |
| `create_project` | Creates a new project under `APPS_ROOT/<slug>` with `README.md` and `git init -b main`. |
| `register_subdomain` | Registers `<subdomain>.<CADDY_BASE_DOMAIN>` via `CADDY_CTL_PATH` for an allowed dynamic port. |

### Mutating / Execution Tools (`readOnlyHint=False`, `destructiveHint=True`, `idempotentHint=False`)
| Tool | Description |
| :--- | :--- |
| `write_file` | Creates or overwrites a file inside a non-protected project. |
| `patch_file` | Performs a strict single-match text replacement inside a non-protected project. |
| `delete_file` | Deletes a single regular file inside a non-protected project. |
| `run_shell` | Runs `bash -lc` as `VPS_USER` with sanitized env (blocks `sudo`, `.ssh`, `~/backups`, and `PROTECTED_PROJECTS`). |
| `run_project_cmd` | Runs a shell command scoped to `APPS_ROOT/<project>` under the same guardrails. |
| `git_ops` | Runs `status`, `log`, `commit`, `push`, `branch`, or `rollback` (use `inspect_project` for read-only checks). |
| `deploy_project` | Validates Compose ports against `RESERVED_PORTS` and runs async `docker compose up -d --build` with optional health polling. |
| `manage_containers` | Runs `ps`, `logs`, `restart`, or `down` (use `inspect_project` / `read_container_logs` for read-only checks). |
| `remove_subdomain` | Removes `<subdomain>.<CADDY_BASE_DOMAIN>` via `CADDY_CTL_PATH`. |
| `run_root_command` | Audited `sudo` execution with catastrophic pattern blocklist (disabled unless `OPS_ENABLE_ROOT_TOOLS=true`). |
| `write_system_file` | Atomic `sudo tee` system file writer with `.bak` backup and audit logging (disabled unless `OPS_ENABLE_ROOT_TOOLS=true`). |

## Quickstart

### 1. Install & Configure
```bash
git clone https://github.com/parsa-f/vps-ops-mcp.git
cd vps-ops-mcp
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Generate a strong bearer token and scrypt admin password hash:
```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
python3 -c "import base64,hashlib,os; s=os.urandom(16); dk=hashlib.scrypt(b'CHANGE_ME',salt=s,n=16384,r=8,p=1,dklen=32); b=lambda x:base64.urlsafe_b64encode(x).rstrip(b'=').decode(); print(f'scrypt\$16384\$8\$1\${b(s)}\${b(dk)}')"
```

Edit `.env` with your `MCP_PUBLIC_URL`, `CADDY_BASE_DOMAIN`, `APPS_ROOT`, `PROTECTED_PROJECTS`, `OPS_SECRET_TOKEN`, and `OPS_ADMIN_PASS_HASH`.

### 2. Run Locally
```bash
python server.py
```

### 3. Deploy with systemd & Caddy
Example unit and reverse proxy configs are provided under `deploy/`:
- `deploy/vps-ops-mcp.service.example` — runs single-worker (`workers=1`) with `NoNewPrivileges=true` when root tools are disabled.
- `deploy/Caddyfile.example` — configures `flush_interval -1` and zero-buffer HTTP transport so Streamable HTTP / SSE never stalls.

```bash
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

### 4. Docker Option
```bash
docker compose -f docker-compose.example.yml up -d --build
```

## Connecting an MCP Client (Gemini / Claude / Custom)

- **Endpoint:** `https://ops.example.com/mcp`
- **Transport:** Streamable HTTP (`stateless_http=True`, `json_response=True`)
- **Auth:**
  - **OAuth 2.1:** Auto-discovered via `/.well-known/oauth-protected-resource` (PKCE `S256` + dynamic client registration).
  - **Static Bearer:** Send `Authorization: Bearer <OPS_SECRET_TOKEN>`.

## Security

See [SECURITY.md](SECURITY.md) for the full defense-in-depth architecture, threat model, and deployment recommendations.

## License

MIT License — Copyright (c) 2026 Parsa Fadaei.
