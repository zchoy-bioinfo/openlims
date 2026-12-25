"""Redaction and sanitization hook registry for audit, webhook, and MCP payloads."""

from __future__ import annotations

import copy
import pickle
import threading
from collections.abc import Callable, Mapping
from typing import Any

REDACTED = "[REDACTED]"
MAX_REDACTION_DEPTH = 64
MAX_REDACTION_NODES = 10_000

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


def _normalize_key(key: Any) -> str | None:
    if isinstance(key, str):
        return str.casefold(key)
    if isinstance(key, bytes):
        return key.decode("utf-8", errors="ignore").casefold()
    return None


def _consume_node_budget(budget: list[int]) -> bool:
    if budget[0] >= MAX_REDACTION_NODES:
        return False
    budget[0] += 1
    return True


def _safe_deepcopy_leaf(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except (
        TypeError,
        RecursionError,
        ValueError,
        pickle.PicklingError,
        NotImplementedError,
        AttributeError,
    ):
        return REDACTED


def _redact_all_leaves(
    value: Any,
    *,
    active_ids: set[int] | None = None,
    depth: int = 0,
    budget: list[int] | None = None,
) -> Any:
    if value is None:
        return None
    if isinstance(value, (Mapping, list, tuple)):
        node_budget = budget if budget is not None else [0]
        if depth >= MAX_REDACTION_DEPTH or not _consume_node_budget(node_budget):
            return REDACTED
        seen = active_ids if active_ids is not None else set()
        obj_id = id(value)
        if obj_id in seen:
            return REDACTED
        seen.add(obj_id)
        try:
            if isinstance(value, Mapping):
                if not value:
                    return {}
                return {
                    k: _redact_all_leaves(v, active_ids=seen, depth=depth + 1, budget=node_budget)
                    for k, v in value.items()
                }
            if isinstance(value, list):
                return [
                    _redact_all_leaves(item, active_ids=seen, depth=depth + 1, budget=node_budget)
                    for item in value
                ]
            return tuple(
                _redact_all_leaves(item, active_ids=seen, depth=depth + 1, budget=node_budget)
                for item in value
            )
        finally:
            seen.discard(obj_id)
    return REDACTED


def _scrub_encrypted_data(
    value: Any,
    *,
    active_ids: set[int] | None = None,
    depth: int = 0,
    budget: list[int] | None = None,
) -> Any:
    if value is None:
        return None
    if isinstance(value, (Mapping, list, tuple)):
        node_budget = budget if budget is not None else [0]
        if depth >= MAX_REDACTION_DEPTH or not _consume_node_budget(node_budget):
            return REDACTED
        seen = active_ids if active_ids is not None else set()
        obj_id = id(value)
        if obj_id in seen:
            return REDACTED
        seen.add(obj_id)
        try:
            if isinstance(value, Mapping):
                if not value:
                    return {}
                # Preserve diff envelope {"old": ..., "new": ...} and keys while scrubbing leaves.
                return {
                    k: _redact_all_leaves(v, active_ids=seen, depth=depth + 1, budget=node_budget)
                    for k, v in value.items()
                }
            if isinstance(value, list):
                return [
                    _redact_all_leaves(item, active_ids=seen, depth=depth + 1, budget=node_budget)
                    for item in value
                ]
            return tuple(
                _redact_all_leaves(item, active_ids=seen, depth=depth + 1, budget=node_budget)
                for item in value
            )
        finally:
            seen.discard(obj_id)
    return REDACTED


def _scrub_value(
    value: Any,
    *,
    active_ids: set[int] | None = None,
    depth: int = 0,
    budget: list[int] | None = None,
) -> Any:
    if isinstance(value, (Mapping, list, tuple)):
        node_budget = budget if budget is not None else [0]
        if depth >= MAX_REDACTION_DEPTH or not _consume_node_budget(node_budget):
            return REDACTED
        seen = active_ids if active_ids is not None else set()
        obj_id = id(value)
        if obj_id in seen:
            return REDACTED
        seen.add(obj_id)
        try:
            if isinstance(value, Mapping):
                out: dict[Any, Any] = {}
                for k, v in value.items():
                    norm_key = _normalize_key(k)
                    if norm_key in _WHOLE_VALUE_REDACT_KEYS:
                        out[k] = REDACTED
                    elif norm_key == "encrypted_data":
                        out[k] = _scrub_encrypted_data(
                            v, active_ids=seen, depth=depth + 1, budget=node_budget
                        )
                    else:
                        out[k] = _scrub_value(
                            v, active_ids=seen, depth=depth + 1, budget=node_budget
                        )
                return out
            if isinstance(value, list):
                return [
                    _scrub_value(item, active_ids=seen, depth=depth + 1, budget=node_budget)
                    for item in value
                ]
            return tuple(
                _scrub_value(item, active_ids=seen, depth=depth + 1, budget=node_budget)
                for item in value
            )
        finally:
            seen.discard(obj_id)
    return _safe_deepcopy_leaf(value)


def redact_audit_changes(changes: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deeply redacted copy of an audit changes mapping without mutating input.

    Applies built-in sensitive key scrubbing first, then invokes registered audit
    redactors sequentially in registration order.
    """
    if changes is None:
        return {}
    if not isinstance(changes, Mapping):
        raise TypeError(f"changes must be a Mapping, got {type(changes).__name__}.")
    result: dict[str, Any] = _scrub_value(changes, active_ids=set(), depth=0, budget=[0])
    with _registry_lock:
        hooks = list(_audit_redactors)
    for hook in hooks:
        result = hook(result)
    return result


def sanitize_webhook_payload(payload: Any) -> Any:
    """Return a deeply copied payload passed through built-in scrubbing and webhook hooks."""
    result = _scrub_value(payload, active_ids=set(), depth=0, budget=[0])
    with _registry_lock:
        hooks = list(_webhook_sanitizers)
    for hook in hooks:
        result = hook(result)
    return result


def sanitize_mcp_payload(payload: Any) -> Any:
    """Return a deeply copied payload passed through built-in scrubbing and MCP hooks."""
    result = _scrub_value(payload, active_ids=set(), depth=0, budget=[0])
    with _registry_lock:
        hooks = list(_mcp_sanitizers)
    for hook in hooks:
        result = hook(result)
    return result
