"""ASGI-safe request context and 2FA enforcement middleware for OpenLIMS."""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote

from asgiref.sync import iscoroutinefunction, sync_to_async
from csp.middleware import CSPMiddleware
from django.conf import settings
from django.http import HttpRequest, HttpResponse
from django.shortcuts import redirect
from django.utils.decorators import sync_and_async_middleware

from apps.accounts.models import SecurityPolicy
from apps.core.context import RequestContext, reset_request_context, set_request_context

_PROBE_PATHS: frozenset[str] = frozenset({"/healthz", "/readyz"})
_EXEMPT_2FA_PREFIXES: tuple[str, ...] = ("/accounts/", "/static/", "/api/", "/mcp/")
_DEFAULT_SESSION_TIMEOUT_MINUTES = 480
_MAX_USER_AGENT_LEN = 512


def _sanitize_request_id(raw: Any) -> str:
    if isinstance(raw, str):
        cleaned = "".join(ch for ch in raw if 32 <= ord(ch) < 127).strip()[:64].strip()
        if cleaned:
            return cleaned
    return uuid.uuid4().hex


def _sanitize_user_agent(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    cleaned = "".join(ch for ch in raw if not (ord(ch) < 32 or 127 <= ord(ch) < 160))
    return cleaned.strip()[:_MAX_USER_AGENT_LEN]


def _parse_valid_ip(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    candidate = raw.strip()
    if not candidate or "%" in candidate:
        return None
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    if getattr(addr, "scope_id", None) is not None:
        return None
    return addr.compressed


def _extract_client_ip(request: HttpRequest) -> str | None:
    """Return client IP from REMOTE_ADDR unless OPENLIMS_TRUSTED_PROXY_COUNT > 0.

    When trusted proxies are configured (e.g., 1 behind nginx/GCLB/ALB), walk
    that many hops from the right of X-Forwarded-For so spoofed leftmost hops
    are ignored.
    """
    trusted_proxy_count = getattr(settings, "OPENLIMS_TRUSTED_PROXY_COUNT", 0)
    if type(trusted_proxy_count) is int and trusted_proxy_count > 0:
        forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR", "")
        if isinstance(forwarded_for, str) and forwarded_for.strip():
            hops = [hop.strip() for hop in forwarded_for.split(",") if hop.strip()]
            if len(hops) >= trusted_proxy_count:
                parsed = _parse_valid_ip(hops[-trusted_proxy_count])
                if parsed is not None:
                    return parsed
    return _parse_valid_ip(request.META.get("REMOTE_ADDR"))


def _is_2fa_exempt_path(path: Any) -> bool:
    if not isinstance(path, str):
        return False
    unquoted = unquote(path)
    if ".." in path.split("/") or ".." in unquoted.split("/") or "\\" in path or "\\" in unquoted:
        return False
    return path in _PROBE_PATHS or path.startswith(_EXEMPT_2FA_PREFIXES)


def _build_minimal_context(request: HttpRequest) -> RequestContext:
    return RequestContext(
        user=None,
        api_key=None,
        actor_id=None,
        actor_email="",
        actor_roles=(),
        source="web",
        api_key_prefix="",
        ip_address=_extract_client_ip(request),
        user_agent=_sanitize_user_agent(request.META.get("HTTP_USER_AGENT", "")),
        request_id=_sanitize_request_id(request.META.get("HTTP_X_REQUEST_ID")),
    )


def _build_request_context_and_apply_timeout(request: HttpRequest) -> RequestContext:
    base_ctx = _build_minimal_context(request)
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return base_ctx

    actor_roles = tuple(sorted(user.roles.values_list("slug", flat=True)))
    if hasattr(request, "session"):
        timeout_minutes = (
            SecurityPolicy.objects.filter(pk=1)
            .values_list("session_timeout_minutes", flat=True)
            .first()
        )
        effective_minutes = (
            timeout_minutes
            if type(timeout_minutes) is int and timeout_minutes > 0
            else _DEFAULT_SESSION_TIMEOUT_MINUTES
        )
        request.session.set_expiry(effective_minutes * 60)

    return RequestContext(
        user=user,
        api_key=None,
        actor_id=user.pk,
        actor_email=getattr(user, "email", ""),
        actor_roles=actor_roles,
        source="web",
        api_key_prefix="",
        ip_address=base_ctx.ip_address,
        user_agent=base_ctx.user_agent,
        request_id=base_ctx.request_id,
    )


def _needs_2fa_redirect(request: HttpRequest) -> bool:
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated or not getattr(user, "is_active", True):
        return False

    override = getattr(user, "require_2fa_override", None)
    if override is False:
        return False
    if override is True:
        requires_2fa = True
    else:
        requires_2fa = user.roles.filter(require_2fa=True).exists()

    if not requires_2fa:
        return False

    from allauth.mfa.models import Authenticator
    from allauth.mfa.utils import is_mfa_enabled

    return not is_mfa_enabled(
        user,
        types=[Authenticator.Type.TOTP, Authenticator.Type.WEBAUTHN],
    )


def _make_2fa_redirect_with_csp(request: HttpRequest) -> HttpResponse:
    response = redirect("/accounts/2fa/")
    if not response.has_header("Content-Security-Policy"):
        # Enforce2FAMiddleware precedes CSPMiddleware in MIDDLEWARE; apply CSP on early 302.
        response = CSPMiddleware(lambda _req: response).process_response(request, response)
    return response


@sync_and_async_middleware
def RequestContextMiddleware(get_response: Callable[[HttpRequest], Any]) -> Any:
    """Bind RequestContext for each request and apply SecurityPolicy session TTL when signed in."""
    if iscoroutinefunction(get_response):

        async def async_middleware(request: HttpRequest) -> Any:
            if request.path_info in _PROBE_PATHS:
                ctx = _build_minimal_context(request)
            else:
                ctx = await sync_to_async(
                    _build_request_context_and_apply_timeout,
                    thread_sensitive=True,
                )(request)
            token = set_request_context(ctx)
            try:
                return await get_response(request)
            finally:
                reset_request_context(token)

        return async_middleware

    def sync_middleware(request: HttpRequest) -> Any:
        if request.path_info in _PROBE_PATHS:
            ctx = _build_minimal_context(request)
        else:
            ctx = _build_request_context_and_apply_timeout(request)
        token = set_request_context(ctx)
        try:
            return get_response(request)
        finally:
            reset_request_context(token)

    return sync_middleware


@sync_and_async_middleware
def Enforce2FAMiddleware(get_response: Callable[[HttpRequest], Any]) -> Any:
    """Redirect unenrolled 2FA-required session users to /accounts/2fa/ with CSP applied."""
    if iscoroutinefunction(get_response):

        async def async_middleware(request: HttpRequest) -> Any:
            if _is_2fa_exempt_path(request.path_info):
                return await get_response(request)
            if await sync_to_async(_needs_2fa_redirect, thread_sensitive=True)(request):
                return _make_2fa_redirect_with_csp(request)
            return await get_response(request)

        return async_middleware

    def sync_middleware(request: HttpRequest) -> Any:
        if _is_2fa_exempt_path(request.path_info):
            return get_response(request)
        if _needs_2fa_redirect(request):
            return _make_2fa_redirect_with_csp(request)
        return get_response(request)

    return sync_middleware
