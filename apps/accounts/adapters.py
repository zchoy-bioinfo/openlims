"""django-allauth account and socialaccount adapters for OpenLIMS."""

from __future__ import annotations

import math
import re
import time
from collections.abc import Mapping
from typing import Any

from allauth.account.adapter import DefaultAccountAdapter
from allauth.account.adapter import get_adapter as get_account_adapter
from allauth.account.signals import user_logged_in
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from django.apps import apps
from django.dispatch import receiver
from django.http import HttpRequest, HttpResponseForbidden

from apps.accounts.models import Lab, Role, SecurityPolicy, SSOProviderConfig
from apps.accounts.sso import apply_oidc_group_mappings

_ASCII_DIGITS_RE = re.compile(r"[0-9]+")
_MAX_AUTH_TIME_FUTURE_SKEW_SECONDS = 60
_MISSING = object()


def _resolve_provider_id(sociallogin: Any) -> str:
    """Resolve provider_id across provider.app, account, and token.app; fail closed on mismatch."""
    provider = getattr(sociallogin, "provider", None)
    app = getattr(provider, "app", None)
    account = getattr(sociallogin, "account", None)
    token = getattr(sociallogin, "token", None)
    token_app = getattr(token, "app", None)

    candidates = (
        getattr(app, "provider_id", None),
        getattr(account, "provider", None),
        getattr(token_app, "provider_id", None),
    )
    resolved: list[str] = []
    for raw in candidates:
        if raw is None:
            continue
        if isinstance(raw, str):
            stripped = raw.strip()
            if stripped:
                resolved.append(stripped)
        else:
            return ""

    if not resolved:
        return ""
    unique_ids = set(resolved)
    if len(unique_ids) > 1:
        return ""
    return resolved[0]


def _extract_oidc_claims(sociallogin: Any) -> dict[str, Any]:
    account = getattr(sociallogin, "account", None)
    extra_data = getattr(account, "extra_data", None)
    if isinstance(extra_data, Mapping):
        return dict(extra_data)
    return {}


def _extract_auth_time(claims: Mapping[str, Any]) -> int:
    candidates: list[Any] = []
    id_token = claims.get("id_token")
    if isinstance(id_token, Mapping):
        candidates.append(id_token.get("auth_time"))
    candidates.append(claims.get("auth_time"))
    userinfo = claims.get("userinfo")
    if isinstance(userinfo, Mapping):
        candidates.append(userinfo.get("auth_time"))

    now = int(time.time())
    max_allowed = now + _MAX_AUTH_TIME_FUTURE_SKEW_SECONDS

    for raw in candidates:
        if isinstance(raw, bool) or raw is None:
            continue
        parsed: int | None = None
        if isinstance(raw, (int, float)) and math.isfinite(raw) and raw > 0:
            parsed = int(raw)
        elif isinstance(raw, str):
            stripped = raw.strip()
            if _ASCII_DIGITS_RE.fullmatch(stripped) is not None:
                if len(stripped) > 20:
                    return 0
                candidate_int = int(stripped, 10)
                if candidate_int > 0:
                    parsed = candidate_int
        if parsed is not None:
            if parsed > max_allowed:
                return 0
            return parsed

    return now


def _record_oidc_auth_time(request: Any, claims: Mapping[str, Any]) -> None:
    if request is None:
        return
    auth_time = _extract_auth_time(claims)
    # Stash on the request object so allauth's logout() during authenticated re-auth cannot lose it.
    request._openlims_oidc_auth_time = auth_time
    if hasattr(request, "session"):
        request.session["oidc_auth_time"] = auth_time


@receiver(user_logged_in, dispatch_uid="openlims_persist_oidc_auth_time")
def _persist_oidc_auth_time_on_login(
    sender: Any,
    request: Any,
    user: Any,
    **kwargs: Any,
) -> None:
    """Restore stashed oidc_auth_time into the post-login session after allauth rotates/flushes."""
    if request is None or not hasattr(request, "session"):
        return
    auth_time = getattr(request, "_openlims_oidc_auth_time", _MISSING)
    if auth_time is _MISSING:
        return
    delattr(request, "_openlims_oidc_auth_time")
    request.session["oidc_auth_time"] = auth_time


def _attach_default_role_and_lab(user: Any) -> None:
    if not user.roles.exists():
        policy = SecurityPolicy.objects.select_related("default_new_user_role").filter(pk=1).first()
        default_role = (
            policy.default_new_user_role
            if policy is not None
            else Role.objects.filter(slug="lab_member").first()
        )
        if default_role is not None:
            user.roles.add(default_role)

    if not user.labs.exists():
        default_lab = Lab.objects.filter(slug="default").first()
        if default_lab is not None:
            user.labs.add(default_lab)


def _emit_login_failed_audit(
    *,
    entity_type: str,
    entity_id: str,
    reason_code: str,
    actor: Any = None,
) -> None:
    if not apps.is_installed("apps.audit"):
        return
    try:
        from apps.audit.services import record_audit_event
    except ImportError:
        return

    record_audit_event(
        actor=actor,
        action="LOGIN_FAILED",
        entity_type=entity_type,
        entity_id=entity_id,
        changes={"reason": {"old": None, "new": reason_code}},
        reason=reason_code,
        source="web",
    )


class OpenLIMSAccountAdapter(DefaultAccountAdapter):
    """Account adapter disabling public local self-signup."""

    def is_open_for_signup(self, request: HttpRequest) -> bool:
        return False


class OpenLIMSSocialAccountAdapter(DefaultSocialAccountAdapter):
    """Social adapter synthesizing unsaved OIDC SocialApp objects from SSOProviderConfig."""

    def list_apps(
        self,
        request: HttpRequest | None,
        provider: str | None = None,
        client_id: str | None = None,
    ) -> list[Any]:
        """Return unsaved SocialApp instances solely for enabled SSOProviderConfig rows."""
        # Lazy import matches upstream allauth to avoid registry boot ordering issues.
        from allauth.socialaccount.models import SocialApp

        queryset = SSOProviderConfig.objects.filter(is_enabled=True)
        if provider and provider != "openid_connect":
            queryset = queryset.filter(provider_id=provider)
        if client_id:
            queryset = queryset.filter(client_id=client_id)

        return [
            SocialApp(
                provider="openid_connect",
                provider_id=cfg.provider_id,
                name=cfg.name,
                client_id=cfg.client_id,
                secret=cfg.client_secret,
                settings={
                    "server_url": cfg.issuer_url,
                    "fetch_userinfo": True,
                },
            )
            for cfg in queryset
        ]

    def is_open_for_signup(
        self,
        request: HttpRequest | None,
        sociallogin: Any,
    ) -> bool:
        """Override default delegation to OpenLIMSAccountAdapter so enabled SSO may provision."""
        provider_id = _resolve_provider_id(sociallogin)
        if not provider_id:
            return False
        return SSOProviderConfig.objects.filter(
            provider_id=provider_id,
            is_enabled=True,
        ).exists()

    def populate_user(
        self,
        request: HttpRequest,
        sociallogin: Any,
        data: dict[str, Any],
    ) -> Any:
        user = super().populate_user(request, sociallogin, data)
        if getattr(user, "email", None):
            user.email = user.email.strip().lower()
        return user

    def pre_social_login(
        self,
        request: HttpRequest,
        sociallogin: Any,
    ) -> None:
        provider_id = _resolve_provider_id(sociallogin)
        provider_cfg = (
            SSOProviderConfig.objects.filter(
                provider_id=provider_id,
                is_enabled=True,
            ).first()
            if provider_id
            else None
        )
        if provider_cfg is None:
            _emit_login_failed_audit(
                entity_type="SSOProviderConfig",
                entity_id=provider_id or "unknown",
                reason_code="provider_disabled",
            )
            raise ImmediateHttpResponse(HttpResponseForbidden("SSO provider is not enabled."))

        if (
            getattr(sociallogin, "is_existing", False)
            and sociallogin.user is not None
            and not sociallogin.user.is_active
        ):
            _emit_login_failed_audit(
                entity_type="User",
                entity_id=str(sociallogin.user.pk),
                reason_code="inactive_user",
                actor=sociallogin.user,
            )
            raise ImmediateHttpResponse(
                get_account_adapter(request).respond_user_inactive(request, sociallogin.user)
            )

        claims = _extract_oidc_claims(sociallogin)
        _record_oidc_auth_time(request, claims)

        if (
            getattr(sociallogin, "is_existing", False)
            and sociallogin.user is not None
            and sociallogin.user.is_active
        ):
            apply_oidc_group_mappings(sociallogin.user, provider_cfg, claims)

    def save_user(
        self,
        request: HttpRequest,
        sociallogin: Any,
        form: Any = None,
    ) -> Any:
        provider_id = _resolve_provider_id(sociallogin)
        provider_cfg = (
            SSOProviderConfig.objects.filter(
                provider_id=provider_id,
                is_enabled=True,
            ).first()
            if provider_id
            else None
        )
        if provider_cfg is None:
            _emit_login_failed_audit(
                entity_type="SSOProviderConfig",
                entity_id=provider_id or "unknown",
                reason_code="provider_disabled",
            )
            raise ImmediateHttpResponse(HttpResponseForbidden("SSO provider is not enabled."))

        pending_user = getattr(sociallogin, "user", None)
        if pending_user is not None and getattr(pending_user, "email", None):
            pending_user.email = pending_user.email.strip().lower()

        user = super().save_user(request, sociallogin, form=form)
        _attach_default_role_and_lab(user)

        claims = _extract_oidc_claims(sociallogin)
        _record_oidc_auth_time(request, claims)
        apply_oidc_group_mappings(user, provider_cfg, claims)

        return user
