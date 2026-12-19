# Security Model & Reporting

`vps-ops-mcp` exposes operational tools (file management, Docker Compose, Git, shell execution, and optional Caddy/root management) over Streamable HTTP. It is designed with **defense-in-depth** guardrails so autonomous LLM agents can operate productively without unrestricted blast radius.

## Defense-in-Depth Layers

### 1. Authentication & Authorization (OAuth 2.1 + Bearer)
- **RFC 9728 / RFC 8414 discovery** and **RFC 7591 dynamic client registration** for seamless MCP client onboarding.
- **OAuth 2.1 Authorization Code + PKCE (`S256` required)** with HMAC-signed CSRF tokens and SQLite-persisted hashed tokens/refresh tokens (with rotation).
- **Scrypt password verification** (`hmac.compare_digest`) and IP-based login rate limiting (10 failed attempts per 15-minute window).
- **Static Bearer fallback** (`OPS_SECRET_TOKEN`, minimum 32 chars enforced at startup) compared in constant time via `hmac.compare_digest`.
- **DNS rebinding protection** via `TransportSecuritySettings` scoped to `MCP_PUBLIC_URL` hostname and loopback.

### 2. Filesystem & Project Isolation
- **Path-traversal confinement:** Every project file operation resolves symlinks and enforces `candidate.is_relative_to(project_dir)`. Direct access to `.git` internals is blocked.
- **Protected-project isolation:** Projects listed in `PROTECTED_PROJECTS` (comma-separated env var) are completely inaccessible via file tools, Git tools, container tools, and shell validation patterns.
- **Sensitive host paths blocked:** `~/.ssh`, `~/backups`, and every protected project path are explicitly blocked from `run_shell` and `run_project_cmd`.

### 3. Command & Environment Hardening
- **Sanitized subprocess environment:** Secret-bearing env prefixes (`OPS_`, `HUB_`, `MCP_`, `RO_DATABASE_`) are stripped from child commands.
- **No privilege escalation in standard shell tools:** `sudo`, `su`, `pkexec`, and `doas` are blocked in `run_shell` and `run_project_cmd`.
- **Opt-in root tools:** `OPS_ENABLE_ROOT_TOOLS` defaults to `false`. When enabled, privileged operations reject catastrophic patterns (`rm -rf /`, `mkfs`, `dd if=`, fork bombs, power commands, raw writes to `/dev/sd*`) and append an immutable entry to `OPS_ROOT_AUDIT_LOG`.
- **Port & subdomain guardrails:** `deploy_project` parses Compose files and blocks collisions with `RESERVED_PORTS`. Subdomain registration only accepts ports within `PORT_RANGE_START`–`PORT_RANGE_END` and refuses `RESERVED_SUBDOMAINS`.

### 4. Agent Reliability & Loop Prevention
- **Accurate `ToolAnnotations`:** Read-only tools explicitly declare `readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False`; additive tools declare `destructiveHint=False`; mutating/exec tools declare `readOnlyHint=False, destructiveHint=True`.
- **Composite read-only inspection:** `inspect_project` and `read_container_logs` eliminate unnecessary multi-call sequences and avoid invoking destructive-flagged wrappers (`git_ops`, `manage_containers`) for read-only inspection.
- **Error normalization (`ToolError`):** In MCP SDK v2.x, raw exceptions are masked as generic `UnexpectedToolError`. `mcp_guard.py` converts all failures into structured `ToolError` responses (`isError: true`) containing actionable context and explicit `[DO NOT RETRY]` instructions.
- **Sliding-window `LoopGuard` circuit breaker:** Tracks `(client_key, tool_name, canonical_args_hash)` over a configurable window (`50s` default). Short-circuits after **3 identical calls** (or **2 identical failures**; **6 calls** for `get_job_status` polling) to prevent runaway call-depth exhaustion.
- **Payload truncation:** Recursive head/tail truncation caps individual strings (16K–24K chars) and total responses (48K chars) with `[TRUNCATED]` pagination hints.

## Recommended Production Posture
1. Keep `OPS_ENABLE_ROOT_TOOLS=false` unless you explicitly require root administration from an agent.
2. Run behind Caddy (or another TLS-terminating reverse proxy) bound strictly to `127.0.0.1`.
3. Never commit `.env`, `*.db`, `*.pem`, `*.key`, or `*.log` files.
4. Use a dedicated low-privilege Linux user (`VPS_USER`) with narrowly scoped `sudoers` rules only if you enable `CADDY_CTL_PATH`.

## Reporting a Vulnerability
Please open a private security advisory on GitHub or contact the maintainer directly before disclosing any security issue publicly.
