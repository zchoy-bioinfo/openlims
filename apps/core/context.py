"""ASGI-safe per-request actor and metadata context using contextvars."""

from __future__ import annotations

from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Any


@dataclass
class RequestContext:
    """Actor and transport metadata propagated across web, API, MCP, and CLI."""

    user: Any | None = None
    api_key: Any | None = None
    actor_id: int | None = None
    actor_email: str = ""
    actor_roles: tuple[str, ...] = ()
    source: str = "system"
    api_key_prefix: str = ""
    ip_address: str | None = None
    user_agent: str = ""
    request_id: str = ""


_request_context_var: ContextVar[RequestContext | None] = ContextVar(
    "openlims_request_context",
    default=None,
)


def get_request_context() -> RequestContext | None:
    """Return the active RequestContext for the current execution context, if any."""
    return _request_context_var.get()


def set_request_context(ctx: RequestContext) -> Token[RequestContext | None]:
    """Bind ctx for the current execution context and return a reset Token."""
    return _request_context_var.set(ctx)


def reset_request_context(token: Token[RequestContext | None]) -> None:
    """Restore the prior RequestContext using token (raises ValueError on foreign token)."""
    _request_context_var.reset(token)
