"""
Shared MCP runtime guard:
- Thread-safe sliding-window duplicate-call circuit breaker (LoopGuard)
- Standardized ToolError formatting with anti-retry hints (prevents MCP v2.x UnexpectedToolError masking)
- Safe recursive payload truncation (head for code/text, tail for logs/stdout/stderr)
- Per-client/session ContextVar tracking for stateless HTTP mode
"""

from __future__ import annotations

import contextvars
import functools
import hashlib
import inspect
import json
import os
import threading
import time
from collections import deque
from typing import Any, Callable

from mcp.server.mcpserver.exceptions import ToolError

CURRENT_CLIENT_KEY: contextvars.ContextVar[str] = contextvars.ContextVar(
    "mcp_current_client_key",
    default="default",
)

WINDOW_SECONDS = float(os.getenv("MCP_LOOP_WINDOW_SECONDS", "50"))
DEFAULT_MAX_CALLS = int(os.getenv("MCP_LOOP_MAX_CALLS", "3"))
DEFAULT_MAX_ERROR_REPEATS = int(os.getenv("MCP_LOOP_MAX_ERROR_REPEATS", "2"))
POLL_MAX_CALLS = int(os.getenv("MCP_LOOP_POLL_MAX_CALLS", "6"))
MAX_TRACKED_KEYS = 2048

MAX_STR_CHARS = 16000
MAX_CONTENT_CHARS = 24000
MAX_TOTAL_CHARS = 48000

HEAD_TRUNCATE_KEYS = {"content", "body", "patch", "text", "diff"}
TAIL_TRUNCATE_KEYS = {"stdout", "stderr", "logs", "log_tail", "output"}

_ANTI_RETRY_SUFFIX = (
    "\n[DO NOT RETRY with the same arguments. "
    "Change your approach/parameters or report this error directly to the user.]"
)


def compute_client_key(session_id: str, bearer_token: str, client_ip: str = "") -> str:
    seed = session_id.strip() or (f"tok:{bearer_token}" if bearer_token else f"ip:{client_ip}")
    return hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()[:16]


def _normalize_args(sig: inspect.Signature, args: tuple[Any, ...], kwargs: dict[str, Any]) -> str:
    try:
        bound = sig.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        payload: Any = dict(bound.arguments)
    except Exception:
        payload = {"a": args, "k": kwargs}
    try:
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
    except Exception:
        raw = repr(payload)
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:24]


class LoopGuard:
    """Thread-safe sliding-window duplicate-call circuit breaker."""

    def __init__(
        self,
        window_seconds: float = WINDOW_SECONDS,
        max_calls: int = DEFAULT_MAX_CALLS,
        max_error_repeats: int = DEFAULT_MAX_ERROR_REPEATS,
        poll_max_calls: int = POLL_MAX_CALLS,
        poll_tools: set[str] | None = None,
    ) -> None:
        self.window_seconds = window_seconds
        self.max_calls = max_calls
        self.max_error_repeats = max_error_repeats
        self.poll_max_calls = poll_max_calls
        self.poll_tools = poll_tools or set()
        self._lock = threading.Lock()
        self._seq = 0
        # key -> deque of [timestamp, call_id, is_error]
        self._history: dict[tuple[str, str, str], deque[list[Any]]] = {}

    def _prune_locked(self, now: float) -> None:
        cutoff = now - self.window_seconds
        stale_keys = []
        for k, dq in self._history.items():
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                stale_keys.append(k)
        for k in stale_keys:
            del self._history[k]
        if len(self._history) > MAX_TRACKED_KEYS:
            ordered = sorted(
                self._history.items(),
                key=lambda item: item[1][-1][0] if item[1] else 0.0,
            )
            for k, _ in ordered[: len(self._history) - MAX_TRACKED_KEYS]:
                del self._history[k]

    def check_and_record(self, client_key: str, tool_name: str, args_hash: str) -> int:
        now = time.monotonic()
        key = (client_key, tool_name, args_hash)
        limit = self.poll_max_calls if tool_name in self.poll_tools else self.max_calls
        with self._lock:
            self._prune_locked(now)
            dq = self._history.get(key)
            if dq:
                err_count = sum(1 for entry in dq if entry[2])
                if err_count >= self.max_error_repeats:
                    raise ToolError(
                        f"[LOOP GUARD — STOP, DO NOT RETRY] Tool '{tool_name}' already failed "
                        f"{err_count} times in the last {int(self.window_seconds)}s with identical arguments. "
                        "Stop calling tools with these arguments and report the error directly to the user."
                    )
                if len(dq) >= limit:
                    raise ToolError(
                        f"[LOOP GUARD — STOP, DO NOT RETRY] Tool '{tool_name}' was already called "
                        f"{len(dq)} times in the last {int(self.window_seconds)}s with identical arguments. "
                        "Stop calling tools and report the previous result or status directly to the user."
                    )
            else:
                dq = deque()
                self._history[key] = dq
            self._seq += 1
            call_id = self._seq
            dq.append([now, call_id, False])
            return call_id

    def mark_error(self, client_key: str, tool_name: str, args_hash: str, call_id: int) -> None:
        key = (client_key, tool_name, args_hash)
        with self._lock:
            dq = self._history.get(key)
            if not dq:
                return
            for entry in reversed(dq):
                if entry[1] == call_id:
                    entry[2] = True
                    return

    def reset(self) -> None:
        with self._lock:
            self._history.clear()


def _truncate_str(text: str, limit: int, *, keep_tail: bool = False) -> str:
    if len(text) <= limit:
        return text
    omitted = len(text) - limit
    if keep_tail:
        note = (
            f"[TRUNCATED: omitted first {omitted} chars. "
            "Use smaller lines/tail or filter output (grep/head/tail) instead of repeating the same call.]\n"
        )
        return note + text[-limit:]
    note = (
        f"\n... [TRUNCATED: omitted {omitted} chars. "
        "Use start_line/end_line, smaller LIMIT/per_page, or narrower filters instead of repeating the same call.]"
    )
    return text[:limit] + note


def _truncate_obj(
    obj: Any,
    key_name: str = "",
    str_limit: int = MAX_STR_CHARS,
    content_limit: int = MAX_CONTENT_CHARS,
) -> Any:
    if isinstance(obj, str):
        kl = key_name.lower()
        if kl in TAIL_TRUNCATE_KEYS:
            return _truncate_str(obj, content_limit, keep_tail=True)
        if kl in HEAD_TRUNCATE_KEYS:
            return _truncate_str(obj, content_limit, keep_tail=False)
        return _truncate_str(obj, str_limit, keep_tail=False)
    if isinstance(obj, dict):
        return {
            k: _truncate_obj(v, str(k), str_limit=str_limit, content_limit=content_limit)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [
            _truncate_obj(item, key_name, str_limit=str_limit, content_limit=content_limit)
            for item in obj
        ]
    return obj


def truncate_payload(result: Any, max_total_chars: int = MAX_TOTAL_CHARS) -> Any:
    if result is None:
        return {"ok": False, "error": "Tool returned empty result." + _ANTI_RETRY_SUFFIX}
    out = _truncate_obj(result, str_limit=MAX_STR_CHARS, content_limit=MAX_CONTENT_CHARS)
    try:
        size = len(json.dumps(out, ensure_ascii=False, default=str))
    except Exception:
        return out
    if size <= max_total_chars:
        return out
    for str_lim, content_lim in ((4000, 8000), (1500, 4000), (600, 1500)):
        out = _truncate_obj(out, str_limit=str_lim, content_limit=content_lim)
        if isinstance(out, dict):
            out["_truncated"] = True
            out["_truncation_note"] = (
                "Response exceeded safe size budget and was truncated. "
                "Narrow your query/path/LIMIT/lines instead of repeating the same call."
            )
        size = len(json.dumps(out, ensure_ascii=False, default=str))
        if size <= max_total_chars:
            return out
    if isinstance(out, dict):
        for k, v in list(out.items()):
            if isinstance(v, list) and len(v) > 25:
                orig_len = len(v)
                out[k] = v[:25]
                out[f"{k}_truncated_from"] = orig_len
    return out


def _enrich_error_message(tool_name: str, msg: str) -> str:
    clean = (msg or "").strip()
    if "[LOOP GUARD" in clean:
        return clean
    if not clean:
        clean = f"Tool '{tool_name}' failed without details."
    low = clean.lower()
    extra = ""
    if "access denied: protected project" in low:
        extra = (
            "\nHint: This project is isolated by PROTECTED_PROJECTS policy. "
            "Use its dedicated MCP server or manage it outside this server instead of retrying."
        )
    elif "access denied:" in low:
        extra = "\nHint: This action or path is blocked by server security policy. Do NOT retry the same command."
    elif "timed out" in low or "timeout" in low:
        extra = "\nHint: The operation timed out. Use a narrower/faster command or filter."
    elif "file does not exist" in low:
        extra = "\nHint: That file path does not exist on disk. Do NOT retry the same path."
    if "[DO NOT RETRY" in clean:
        return clean
    return f"{clean}{extra}{_ANTI_RETRY_SUFFIX}"


def make_tool_guard(guard: LoopGuard) -> Callable[[str], Callable[[Callable[..., Any]], Callable[..., Any]]]:
    """Return a decorator factory `@guard_tool("name")` supporting sync and async tools."""

    def decorator(tool_name: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def wrap(fn: Callable[..., Any]) -> Callable[..., Any]:
            sig = inspect.signature(fn)
            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    client_key = CURRENT_CLIENT_KEY.get()
                    args_hash = _normalize_args(sig, args, kwargs)
                    call_id = guard.check_and_record(client_key, tool_name, args_hash)
                    try:
                        res = await fn(*args, **kwargs)
                    except ToolError as exc:
                        guard.mark_error(client_key, tool_name, args_hash, call_id)
                        raise ToolError(_enrich_error_message(tool_name, str(exc))) from exc
                    except Exception as exc:
                        guard.mark_error(client_key, tool_name, args_hash, call_id)
                        raise ToolError(
                            _enrich_error_message(tool_name, f"{type(exc).__name__}: {exc}")
                        ) from exc
                    return truncate_payload(res)

                return async_wrapper

            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                client_key = CURRENT_CLIENT_KEY.get()
                args_hash = _normalize_args(sig, args, kwargs)
                call_id = guard.check_and_record(client_key, tool_name, args_hash)
                try:
                    res = fn(*args, **kwargs)
                except ToolError as exc:
                    guard.mark_error(client_key, tool_name, args_hash, call_id)
                    raise ToolError(_enrich_error_message(tool_name, str(exc))) from exc
                except Exception as exc:
                    guard.mark_error(client_key, tool_name, args_hash, call_id)
                    raise ToolError(
                        _enrich_error_message(tool_name, f"{type(exc).__name__}: {exc}")
                    ) from exc
                return truncate_payload(res)

            return sync_wrapper

        return wrap

    return decorator
