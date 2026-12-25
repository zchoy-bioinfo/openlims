"""Redaction and sanitization hook registry for audit, webhook, and MCP payloads."""

from __future__ import annotations

import copy
import threading
from collections.abc import Callable
from typing import Any

REDACTED = "[REDACTED]"

_WHOLE_VALUE_REDACT_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "client_secret",
        "webhook_secret",
        "key_hash",
        "config",
    }
)

_registry_lock = threading.Lock()
_audit_redactors: list[Callable[[dict[str, Any]], dict[str, Any]]] = []
_webhook_sanitizers: list[Callable[[Any], Any]] = []
_mcp_sanitizers: list[Callable[[Any], Any]] = []


def register_audit_redactor(fn: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
    """Register a custom audit changes redactor executed in FIFO order."""
    with _registry_lock:
        _audit_redactors.append(fn)


def register_webhook_sanitizer(fn: Callable[[Any], Any]) -> None:
    """Register a custom outbound webhook payload sanitizer executed in FIFO order."""
    with _registry_lock:
        _webhook_sanitizers.append(fn)


def register_mcp_sanitizer(fn: Callable[[Any], Any]) -> None:
    """Register a custom outbound MCP payload sanitizer executed in FIFO order."""
    with _registry_lock:
        _mcp_sanitizers.append(fn)


def _redact_all_leaves(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, dict):
        if not value:
            return {}
        return {k: _redact_all_leaves(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_all_leaves(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_all_leaves(item) for item in value)
    return REDACTED


def _scrub_encrypted_data(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, dict):
        if not value:
            return {}
        # Preserve diff envelope {"old": ..., "new": ...} while scrubbing all nested leaves.
        if set(value.keys()) <= {"old", "new"}:
            return {k: _redact_all_leaves(v) for k, v in value.items()}
        return _redact_all_leaves(value)
    if isinstance(value, (list, tuple)):
        return _redact_all_leaves(value)
    return REDACTED


def _scrub_value(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for k, v in value.items():
            if k in _WHOLE_VALUE_REDACT_KEYS:
                out[k] = REDACTED
            elif k == "encrypted_data":
                out[k] = _scrub_encrypted_data(v)
            else:
                out[k] = _scrub_value(v)
        return out
    if isinstance(value, list):
        return [_scrub_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_scrub_value(item) for item in value)
    return copy.deepcopy(value)


def redact_audit_changes(changes: dict[str, Any]) -> dict[str, Any]:
    """Return a deeply redacted copy of an audit changes dict without mutating input.

    Applies built-in sensitive key scrubbing first, then invokes registered audit
    redactors sequentially in registration order.
    """
    if changes is None:
        return {}
    if not isinstance(changes, dict):
        raise TypeError(f"changes must be a dict, got {type(changes).__name__}.")
    result: dict[str, Any] = _scrub_value(changes)
    with _registry_lock:
        hooks = list(_audit_redactors)
    for hook in hooks:
        result = hook(result)
    return result


def sanitize_webhook_payload(payload: Any) -> Any:
    """Return a deeply copied payload passed through built-in scrubbing and webhook hooks."""
    result = _scrub_value(payload)
    with _registry_lock:
        hooks = list(_webhook_sanitizers)
    for hook in hooks:
        result = hook(result)
    return result


def sanitize_mcp_payload(payload: Any) -> Any:
    """Return a deeply copied payload passed through built-in scrubbing and MCP hooks."""
    result = _scrub_value(payload)
    with _registry_lock:
        hooks = list(_mcp_sanitizers)
    for hook in hooks:
        result = hook(result)
    return result
