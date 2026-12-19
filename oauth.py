"""
Standalone OAuth 2.1 + PKCE + RFC 9728/8414 Discovery + RFC 7591 DCR
for VPS Ops MCP Server (`vps-ops-mcp`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse
from starlette.routing import Route

PUBLIC_BASE_URL = os.getenv("MCP_PUBLIC_URL", os.getenv("OPS_PUBLIC_BASE_URL", "https://ops.example.com")).rstrip("/")
RESOURCE_URL = f"{PUBLIC_BASE_URL}/mcp"
OPS_ADMIN_USER = os.getenv("OPS_ADMIN_USER", "admin").strip()
OPS_ADMIN_PASS_HASH = os.getenv("OPS_ADMIN_PASS_HASH", "").strip()

AUTH_CODE_TTL_SECONDS = 180
ACCESS_TOKEN_TTL_SECONDS = 3600
ACCESS_TOKEN_GRACE_SECONDS = 300
REFRESH_TOKEN_TTL_SECONDS = 30 * 86400
CSRF_TTL_SECONDS = 600

_FAILED_LOGIN_WINDOW_SECONDS = 900
_MAX_FAILED_LOGINS_PER_IP = 10
_FAILED_LOGINS: dict[str, deque[float]] = defaultdict(deque)


def _sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _b64url_sha256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def verify_scrypt_password(password: str, stored_hash: str) -> bool:
    try:
        parts = stored_hash.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = _b64url_decode(parts[4])
        expected_dk = _b64url_decode(parts[5])
        actual_dk = hashlib.scrypt(
            (password or "").encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected_dk),
        )
        return hmac.compare_digest(actual_dk, expected_dk)
    except Exception:
        return False


def _is_valid_redirect_uri(uri: str) -> bool:
    try:
        parsed = urlparse(uri)
    except Exception:
        return False
    if parsed.scheme == "https" and bool(parsed.netloc):
        return True
    if parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1"):
        return True
    return False


def _client_ip(request: Request) -> str:
    xff = (request.headers.get("x-forwarded-for") or "").strip()
    if xff:
        return xff.split(",")[0].strip()[:64]
    real_ip = (request.headers.get("x-real-ip") or "").strip()
    if real_ip:
        return real_ip[:64]
    return request.client.host if request.client else "unknown"


def _is_rate_limited(ip: str) -> bool:
    now = time.time()
    q = _FAILED_LOGINS[ip]
    while q and now - q[0] > _FAILED_LOGIN_WINDOW_SECONDS:
        q.popleft()
    return len(q) >= _MAX_FAILED_LOGINS_PER_IP


def _record_failure(ip: str) -> None:
    now = time.time()
    q = _FAILED_LOGINS[ip]
    while q and now - q[0] > _FAILED_LOGIN_WINDOW_SECONDS:
        q.popleft()
    q.append(now)


def _clear_failures(ip: str) -> None:
    _FAILED_LOGINS.pop(ip, None)


class OAuthStore:
    def __init__(self, db_path: Path, csrf_secret: str):
        self.db_path = db_path
        self.csrf_secret = csrf_secret or secrets.token_urlsafe(32)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                PRAGMA journal_mode=WAL;

                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_secret_hash TEXT,
                    client_name TEXT,
                    redirect_uris TEXT NOT NULL,
                    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none',
                    scope TEXT NOT NULL DEFAULT 'mcp:tools',
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    code_challenge_method TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT,
                    username TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS oauth_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT,
                    expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT,
                    expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL
                );
                """
            )
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def register_client(
        self,
        *,
        client_name: str,
        redirect_uris: list[str],
        auth_method: str,
        scope: str,
    ) -> dict[str, Any]:
        client_id = f"ops_mcp_{secrets.token_urlsafe(18)}"
        client_secret = None
        secret_hash = None
        if auth_method in ("client_secret_post", "client_secret_basic"):
            client_secret = f"ops_sec_{secrets.token_urlsafe(32)}"
            secret_hash = _sha256_hex(client_secret)

        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO oauth_clients (
                    client_id, client_secret_hash, client_name, redirect_uris,
                    token_endpoint_auth_method, scope, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    client_id,
                    secret_hash,
                    client_name[:120],
                    json.dumps(redirect_uris),
                    auth_method,
                    scope,
                    now,
                ),
            )
            conn.commit()

        resp: dict[str, Any] = {
            "client_id": client_id,
            "client_id_issued_at": now,
            "client_name": client_name[:120],
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": auth_method,
            "scope": scope,
        }
        if client_secret is not None:
            resp["client_secret"] = client_secret
            resp["client_secret_expires_at"] = 0
        return resp

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ?",
                (client_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "client_id": row["client_id"],
            "client_secret_hash": row["client_secret_hash"],
            "client_name": row["client_name"],
            "redirect_uris": json.loads(row["redirect_uris"]),
            "token_endpoint_auth_method": row["token_endpoint_auth_method"],
            "scope": row["scope"],
        }

    def create_auth_code(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        scope: str,
        resource: str,
        username: str,
    ) -> str:
        raw_code = f"ops_code_{secrets.token_urlsafe(32)}"
        now = int(time.time())
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO oauth_codes (
                    code_hash, client_id, redirect_uri, code_challenge,
                    code_challenge_method, scope, resource, username, expires_at, used
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    _sha256_hex(raw_code),
                    client_id,
                    redirect_uri,
                    code_challenge,
                    code_challenge_method,
                    scope,
                    resource,
                    username,
                    now + AUTH_CODE_TTL_SECONDS,
                ),
            )
            conn.commit()
        return raw_code

    def consume_auth_code(self, raw_code: str) -> dict[str, Any] | None:
        code_hash = _sha256_hex(raw_code)
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_codes WHERE code_hash = ?",
                (code_hash,),
            ).fetchone()
            if not row or row["used"] or row["expires_at"] < now:
                return None
            cur = conn.execute(
                "UPDATE oauth_codes SET used = 1 WHERE code_hash = ? AND used = 0",
                (code_hash,),
            )
            conn.commit()
            if cur.rowcount != 1:
                return None
            return dict(row)

    def issue_token_pair(
        self,
        *,
        client_id: str,
        username: str,
        scope: str,
        resource: str,
    ) -> dict[str, Any]:
        now = int(time.time())
        access_token = f"ops_at_{secrets.token_urlsafe(40)}"
        refresh_token = f"ops_rt_{secrets.token_urlsafe(40)}"

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO oauth_tokens (
                    token_hash, client_id, username, scope, resource, expires_at, revoked, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    _sha256_hex(access_token),
                    client_id,
                    username,
                    scope,
                    resource,
                    now + ACCESS_TOKEN_TTL_SECONDS,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO oauth_refresh_tokens (
                    token_hash, client_id, username, scope, resource, expires_at, revoked, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (
                    _sha256_hex(refresh_token),
                    client_id,
                    username,
                    scope,
                    resource,
                    now + REFRESH_TOKEN_TTL_SECONDS,
                    now,
                ),
            )
            conn.commit()

        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECONDS,
            "refresh_token": refresh_token,
            "scope": scope,
        }

    def rotate_refresh_token(self, raw_refresh: str, client_id: str) -> dict[str, Any] | None:
        token_hash = _sha256_hex(raw_refresh)
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_refresh_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
            if not row or row["revoked"] or row["expires_at"] < now or row["client_id"] != client_id:
                return None
            cur = conn.execute(
                "UPDATE oauth_refresh_tokens SET revoked = 1 WHERE token_hash = ? AND revoked = 0",
                (token_hash,),
            )
            if cur.rowcount != 1:
                conn.commit()
                return None
            # Keep previously issued access tokens valid during a 5-minute grace window
            conn.execute(
                """
                UPDATE oauth_tokens
                SET expires_at = MAX(expires_at, ?)
                WHERE client_id = ? AND username = ? AND revoked = 0
                """,
                (now + ACCESS_TOKEN_GRACE_SECONDS, row["client_id"], row["username"]),
            )
            conn.commit()
        return self.issue_token_pair(
            client_id=row["client_id"],
            username=row["username"],
            scope=row["scope"],
            resource=row["resource"] or RESOURCE_URL,
        )

    def verify_access_token(self, raw_token: str) -> bool:
        if not raw_token or not raw_token.startswith("ops_at_"):
            return False
        token_hash = _sha256_hex(raw_token)
        now = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT expires_at, revoked FROM oauth_tokens WHERE token_hash = ?",
                (token_hash,),
            ).fetchone()
        return bool(
            row
            and not row["revoked"]
            and (row["expires_at"] + ACCESS_TOKEN_GRACE_SECONDS) >= now
        )

    def revoke_token(self, raw_token: str) -> None:
        if not raw_token:
            return
        token_hash = _sha256_hex(raw_token)
        with self._connect() as conn:
            conn.execute("UPDATE oauth_tokens SET revoked = 1 WHERE token_hash = ?", (token_hash,))
            conn.execute("UPDATE oauth_refresh_tokens SET revoked = 1 WHERE token_hash = ?", (token_hash,))
            conn.commit()

    def make_csrf_token(self, client_id: str, redirect_uri: str, code_challenge: str) -> str:
        exp = int(time.time()) + CSRF_TTL_SECONDS
        nonce = secrets.token_urlsafe(12)
        payload = f"{exp}.{nonce}.{client_id}.{redirect_uri}.{code_challenge}"
        sig = hmac.new(self.csrf_secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{exp}.{nonce}.{sig}"

    def verify_csrf_token(self, token: str, client_id: str, redirect_uri: str, code_challenge: str) -> bool:
        try:
            exp_s, nonce, sig = token.split(".", 2)
            if int(exp_s) < int(time.time()):
                return False
            payload = f"{exp_s}.{nonce}.{client_id}.{redirect_uri}.{code_challenge}"
            expected = hmac.new(self.csrf_secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
            return hmac.compare_digest(sig, expected)
        except Exception:
            return False


def _render_authorize_page(
    *,
    client_name: str,
    client_id: str,
    redirect_uri: str,
    scope: str,
    state: str,
    code_challenge: str,
    code_challenge_method: str,
    resource: str,
    csrf_token: str,
    error_message: str = "",
) -> HTMLResponse:
    esc = html.escape
    err_block = f'<div class="err">{esc(error_message)}</div>' if error_message else ""
    body = f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Authorize VPS Ops MCP</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; font-family: system-ui, -apple-system, sans-serif;
      background: #09090b; color: #f4f4f5;
      min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 16px;
    }}
    .card {{
      width: 100%; max-width: 420px; background: #18181b;
      border: 1px solid #27272a; border-radius: 16px; padding: 24px;
      box-shadow: 0 24px 48px rgba(0,0,0,0.45);
    }}
    h1 {{ margin: 0 0 8px; font-size: 18px; color: #fafafa; }}
    .sub {{ font-size: 13px; color: #a1a1aa; line-height: 1.6; margin-bottom: 16px; }}
    .info {{
      background: #09090b; border: 1px solid #27272a; border-radius: 12px;
      padding: 12px; font-size: 12px; color: #d4d4d8; margin-bottom: 16px; line-height: 1.7;
    }}
    .badge {{
      display: inline-block; padding: 2px 8px; border-radius: 6px;
      background: rgba(16,185,129,0.15); border: 1px solid rgba(16,185,129,0.35);
      color: #6ee7b7; font-family: monospace; font-size: 11px;
    }}
    label {{ display: block; font-size: 12px; color: #d4d4d8; margin-bottom: 6px; }}
    input[type="text"], input[type="password"] {{
      width: 100%; padding: 10px 12px; border-radius: 10px;
      border: 1px solid #3f3f46; background: #09090b; color: #fafafa;
      font-size: 14px; margin-bottom: 14px;
    }}
    input:focus {{ outline: none; border-color: #10b981; }}
    .actions {{ display: flex; gap: 10px; margin-top: 6px; }}
    button {{
      flex: 1; padding: 11px; border-radius: 10px; border: none;
      font-size: 13px; font-weight: 600; cursor: pointer;
    }}
    .btn-primary {{ background: #059669; color: #fff; }}
    .btn-primary:hover {{ background: #10b981; }}
    .btn-cancel {{ background: #27272a; color: #d4d4d8; }}
    .err {{
      background: rgba(244,63,94,0.15); border: 1px solid rgba(244,63,94,0.4);
      color: #fda4af; border-radius: 10px; padding: 10px 12px; font-size: 12px;
      margin-bottom: 14px; line-height: 1.6;
    }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Connect to VPS Ops MCP</h1>
    <p class="sub">The application below is requesting access to sandboxed VPS operations, Docker Compose, Git, and reverse-proxy tools.</p>
    <div class="info">
      <div><strong>Client:</strong> {esc(client_name or client_id)}</div>
      <div><strong>Scope:</strong> <span class="badge">{esc(scope)}</span></div>
      <div><strong>Redirect Host:</strong> <span class="badge">{esc(urlparse(redirect_uri).netloc)}</span></div>
    </div>
    {err_block}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="client_id" value="{esc(client_id)}" />
      <input type="hidden" name="redirect_uri" value="{esc(redirect_uri)}" />
      <input type="hidden" name="scope" value="{esc(scope)}" />
      <input type="hidden" name="state" value="{esc(state)}" />
      <input type="hidden" name="code_challenge" value="{esc(code_challenge)}" />
      <input type="hidden" name="code_challenge_method" value="{esc(code_challenge_method)}" />
      <input type="hidden" name="resource" value="{esc(resource)}" />
      <input type="hidden" name="csrf_token" value="{esc(csrf_token)}" />

      <label for="username">Admin Username</label>
      <input id="username" name="username" type="text" autocomplete="username" required autofocus />

      <label for="password">Admin Password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required />

      <div class="actions">
        <button type="submit" name="decision" value="approve" class="btn-primary">Approve &amp; Connect</button>
        <button type="submit" name="decision" value="deny" class="btn-cancel" formnovalidate>Cancel</button>
      </div>
    </form>
  </div>
</body>
</html>"""
    return HTMLResponse(body, headers={"Cache-Control": "no-store"})


def _oauth_error(code: str, description: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse(
        {"error": code, "error_description": description},
        status_code=status_code,
        headers={"Cache-Control": "no-store"},
    )


def _extract_client_credentials(request: Request, form_data: dict[str, Any]) -> tuple[str, str]:
    auth_header = (request.headers.get("authorization") or "").strip()
    if auth_header.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
            cid, csec = decoded.split(":", 1)
            return cid, csec
        except Exception:
            pass
    return str(form_data.get("client_id") or "").strip(), str(form_data.get("client_secret") or "").strip()


def _verify_ops_admin(request: Request, username: str, password: str) -> tuple[bool, str]:
    ip = _client_ip(request)
    if _is_rate_limited(ip):
        return False, "Too many failed login attempts. Please wait a few minutes and try again."
    if not OPS_ADMIN_PASS_HASH:
        return False, "Admin password hash is not configured on the server."

    user_ok = hmac.compare_digest((username or "").strip().lower(), OPS_ADMIN_USER.lower())
    pw_ok = verify_scrypt_password(password, OPS_ADMIN_PASS_HASH)
    if not (user_ok and pw_ok):
        _record_failure(ip)
        return False, "Invalid admin username or password."

    _clear_failures(ip)
    return True, OPS_ADMIN_USER


def build_oauth_routes(store: OAuthStore) -> list[Route]:
    async def protected_resource_metadata(request: Request):
        return JSONResponse(
            {
                "resource": RESOURCE_URL,
                "authorization_servers": [PUBLIC_BASE_URL],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["mcp:tools"],
            },
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def auth_server_metadata(request: Request):
        return JSONResponse(
            {
                "issuer": PUBLIC_BASE_URL,
                "authorization_endpoint": f"{PUBLIC_BASE_URL}/oauth/authorize",
                "token_endpoint": f"{PUBLIC_BASE_URL}/oauth/token",
                "registration_endpoint": f"{PUBLIC_BASE_URL}/oauth/register",
                "revocation_endpoint": f"{PUBLIC_BASE_URL}/oauth/revoke",
                "scopes_supported": ["mcp:tools"],
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
                "code_challenge_methods_supported": ["S256"],
            },
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def register_client(request: Request):
        try:
            payload = await request.json()
        except Exception:
            return _oauth_error("invalid_client_metadata", "Invalid JSON body.")

        redirect_uris = payload.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return _oauth_error("invalid_redirect_uri", "redirect_uris must be a non-empty list.")
        cleaned_uris = [str(u).strip() for u in redirect_uris]
        if any(not _is_valid_redirect_uri(u) for u in cleaned_uris):
            return _oauth_error("invalid_redirect_uri", "All redirect_uris must use https or localhost http.")

        auth_method = str(payload.get("token_endpoint_auth_method") or "none").strip()
        if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
            auth_method = "none"

        client_name = str(payload.get("client_name") or "MCP Client").strip()
        scope = str(payload.get("scope") or "mcp:tools").strip() or "mcp:tools"
        created = store.register_client(
            client_name=client_name,
            redirect_uris=cleaned_uris,
            auth_method=auth_method,
            scope=scope,
        )
        return JSONResponse(created, status_code=201, headers={"Cache-Control": "no-store"})

    async def authorize(request: Request):
        if request.method == "GET":
            q = request.query_params
            response_type = q.get("response_type", "")
            client_id = q.get("client_id", "").strip()
            redirect_uri = q.get("redirect_uri", "").strip()
            code_challenge = q.get("code_challenge", "").strip()
            code_challenge_method = q.get("code_challenge_method", "").strip()
            scope = (q.get("scope") or "mcp:tools").strip() or "mcp:tools"
            state = q.get("state", "")
            resource = q.get("resource", RESOURCE_URL).strip()

            client = store.get_client(client_id) if client_id else None
            if not client:
                return _oauth_error("invalid_client", "Unknown client_id.")
            if redirect_uri not in client["redirect_uris"]:
                return _oauth_error("invalid_request", "redirect_uri is not registered for this client.")
            if response_type != "code":
                return RedirectResponse(f"{redirect_uri}?{urlencode({'error': 'unsupported_response_type', 'state': state})}", status_code=302)
            if not code_challenge or code_challenge_method != "S256":
                return RedirectResponse(f"{redirect_uri}?{urlencode({'error': 'invalid_request', 'error_description': 'PKCE S256 is required', 'state': state})}", status_code=302)

            csrf = store.make_csrf_token(client_id, redirect_uri, code_challenge)
            return _render_authorize_page(
                client_name=client["client_name"],
                client_id=client_id,
                redirect_uri=redirect_uri,
                scope=scope,
                state=state,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                resource=resource,
                csrf_token=csrf,
            )

        form = await request.form()
        client_id = str(form.get("client_id") or "").strip()
        redirect_uri = str(form.get("redirect_uri") or "").strip()
        scope = str(form.get("scope") or "mcp:tools").strip() or "mcp:tools"
        state = str(form.get("state") or "")
        code_challenge = str(form.get("code_challenge") or "").strip()
        code_challenge_method = str(form.get("code_challenge_method") or "").strip()
        resource = str(form.get("resource") or RESOURCE_URL).strip()
        csrf_token = str(form.get("csrf_token") or "")
        decision = str(form.get("decision") or "approve")

        client = store.get_client(client_id) if client_id else None
        if not client or redirect_uri not in client["redirect_uris"]:
            return _oauth_error("invalid_request", "Invalid client_id or redirect_uri.")

        if decision == "deny":
            params = {"error": "access_denied"}
            if state:
                params["state"] = state
            return RedirectResponse(f"{redirect_uri}?{urlencode(params)}", status_code=302)

        if not store.verify_csrf_token(csrf_token, client_id, redirect_uri, code_challenge):
            new_csrf = store.make_csrf_token(client_id, redirect_uri, code_challenge)
            return _render_authorize_page(
                client_name=client["client_name"],
                client_id=client_id,
                redirect_uri=redirect_uri,
                scope=scope,
                state=state,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                resource=resource,
                csrf_token=new_csrf,
                error_message="Form session expired. Please sign in again.",
            )

        username = str(form.get("username") or "").strip()
        password = str(form.get("password") or "")
        ok, info = _verify_ops_admin(request, username, password)
        if not ok:
            new_csrf = store.make_csrf_token(client_id, redirect_uri, code_challenge)
            return _render_authorize_page(
                client_name=client["client_name"],
                client_id=client_id,
                redirect_uri=redirect_uri,
                scope=scope,
                state=state,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                resource=resource,
                csrf_token=new_csrf,
                error_message=info,
            )

        code = store.create_auth_code(
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            scope=scope,
            resource=resource,
            username=info,
        )
        params = {"code": code}
        if state:
            params["state"] = state
        return RedirectResponse(f"{redirect_uri}?{urlencode(params)}", status_code=302)

    async def token(request: Request):
        ct = (request.headers.get("content-type") or "").lower()
        if "application/json" in ct:
            try:
                body_data = dict(await request.json())
            except Exception:
                return _oauth_error("invalid_request", "Malformed JSON body.")
        else:
            body_data = dict(await request.form())

        grant_type = str(body_data.get("grant_type") or "").strip()
        client_id, client_secret = _extract_client_credentials(request, body_data)
        if not client_id:
            return _oauth_error("invalid_client", "Missing client_id.", 401)

        client = store.get_client(client_id)
        if not client:
            return _oauth_error("invalid_client", "Unknown client_id.", 401)

        if client["token_endpoint_auth_method"] != "none":
            expected_hash = client.get("client_secret_hash") or ""
            if not client_secret or not hmac.compare_digest(_sha256_hex(client_secret), expected_hash):
                return _oauth_error("invalid_client", "Invalid client_secret.", 401)

        if grant_type == "authorization_code":
            raw_code = str(body_data.get("code") or "").strip()
            redirect_uri = str(body_data.get("redirect_uri") or "").strip()
            code_verifier = str(body_data.get("code_verifier") or "").strip()
            if not raw_code or not redirect_uri or not code_verifier:
                return _oauth_error("invalid_request", "code, redirect_uri, and code_verifier are required.")

            code_row = store.consume_auth_code(raw_code)
            if not code_row or code_row["client_id"] != client_id or code_row["redirect_uri"] != redirect_uri:
                return _oauth_error("invalid_grant", "Invalid, expired, or mismatched authorization code.")

            if code_row["code_challenge_method"] != "S256" or not hmac.compare_digest(
                _b64url_sha256(code_verifier), code_row["code_challenge"]
            ):
                return _oauth_error("invalid_grant", "PKCE verification failed.")

            tokens = store.issue_token_pair(
                client_id=client_id,
                username=code_row["username"],
                scope=code_row["scope"],
                resource=code_row["resource"] or RESOURCE_URL,
            )
            return JSONResponse(tokens, headers={"Cache-Control": "no-store"})

        if grant_type == "refresh_token":
            raw_refresh = str(body_data.get("refresh_token") or "").strip()
            if not raw_refresh:
                return _oauth_error("invalid_request", "refresh_token is required.")
            rotated = store.rotate_refresh_token(raw_refresh, client_id)
            if not rotated:
                return _oauth_error("invalid_grant", "Invalid or expired refresh_token.")
            return JSONResponse(rotated, headers={"Cache-Control": "no-store"})

        return _oauth_error("unsupported_grant_type", "Supported grant types: authorization_code, refresh_token.")

    async def revoke(request: Request):
        form = await request.form()
        store.revoke_token(str(form.get("token") or "").strip())
        return JSONResponse({"ok": True}, headers={"Cache-Control": "no-store"})

    return [
        Route("/.well-known/oauth-protected-resource", protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-protected-resource/mcp", protected_resource_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server", auth_server_metadata, methods=["GET"]),
        Route("/.well-known/oauth-authorization-server/mcp", auth_server_metadata, methods=["GET"]),
        Route("/.well-known/openid-configuration", auth_server_metadata, methods=["GET"]),
        Route("/oauth/register", register_client, methods=["POST"]),
        Route("/oauth/authorize", authorize, methods=["GET", "POST"]),
        Route("/oauth/token", token, methods=["POST"]),
        Route("/oauth/revoke", revoke, methods=["POST"]),
    ]
