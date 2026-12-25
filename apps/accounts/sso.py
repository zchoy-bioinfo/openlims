"""OIDC group-to-role/lab additive synchronization."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from django.apps import apps
from django.db import transaction

from apps.accounts.models import OIDCGroupRoleMapping, SSOProviderConfig, User
from apps.accounts.permissions import clear_permission_cache
from apps.core.context import get_request_context

_MISSING = object()


def _lookup_claim_path(mapping: Mapping[str, Any], claim_path: str) -> Any:
    """Resolve a direct key or dotted nested path inside a claim mapping."""
    if claim_path in mapping:
        direct = mapping[claim_path]
        if direct is not None:
            return direct
    if "." not in claim_path:
        return mapping.get(claim_path, _MISSING)
    current: Any = mapping
    for part in claim_path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return mapping.get(claim_path, _MISSING)
        current = current[part]
    return current


def _extract_group_names(claims: Mapping[str, Any], claim_path: str) -> set[str]:
    """Extract normalized group strings from flat, dotted, or userinfo/id_token claims.

    A flat string value is treated as a single group name (preserving spaces and LDAP DNs).
    """
    if not isinstance(claim_path, str) or not claim_path.strip():
        return set()
    path = claim_path.strip()

    value = _lookup_claim_path(claims, path)
    if value is _MISSING or value is None:
        for container_key in ("userinfo", "id_token"):
            container = claims.get(container_key)
            if isinstance(container, Mapping):
                nested = _lookup_claim_path(container, path)
                if nested is not _MISSING and nested is not None:
                    value = nested
                    break
    if value is _MISSING or value is None:
        return set()

    if isinstance(value, str):
        stripped = value.strip()
        return {stripped} if stripped else set()
    if isinstance(value, (list, tuple, set, frozenset)):
        return {item.strip() for item in value if isinstance(item, str) and item.strip()}
    return set()


def _emit_role_change_audit(
    user: Any,
    provider_cfg: SSOProviderConfig,
    old_roles: list[str],
    new_roles: list[str],
    old_labs: list[str],
    new_labs: list[str],
) -> None:
    if not apps.is_installed("apps.audit"):
        return
    try:
        from apps.audit.services import record_audit_event
    except ImportError:
        return

    ctx = get_request_context()
    source = ctx.source if ctx is not None else "system"
    changes: dict[str, Any] = {}
    if old_roles != new_roles:
        changes["roles"] = {"old": old_roles, "new": new_roles}
    if old_labs != new_labs:
        changes["labs"] = {"old": old_labs, "new": new_labs}

    record_audit_event(
        actor=ctx.user if ctx is not None else None,
        action="ROLE_CHANGE",
        entity_type="User",
        entity_id=str(user.pk),
        changes=changes,
        reason=f"OIDC group sync from {provider_cfg.provider_id}",
        source=source,
    )


def apply_oidc_group_mappings(
    user: Any,
    provider_cfg: SSOProviderConfig,
    claims: Any,
) -> None:
    """Additively union matched OIDC group roles and default labs onto user.

    Never removes existing manually assigned roles or labs. Complete no-op when
    sync_roles_on_login is False, user is inactive, or claims are malformed/unmatched.
    """
    if not provider_cfg.sync_roles_on_login:
        return
    if user is None or not getattr(user, "is_active", False):
        return
    if not isinstance(claims, Mapping):
        return

    group_names = _extract_group_names(claims, provider_cfg.group_claim)
    if not group_names:
        return

    mappings = list(
        OIDCGroupRoleMapping.objects.filter(
            provider=provider_cfg,
            group_name__in=group_names,
        )
        .select_related("role", "default_lab")
        .order_by("priority", "id")
    )
    if not mappings:
        return

    with transaction.atomic():
        locked_user = User.objects.select_for_update(no_key=True).filter(pk=user.pk).first()
        if locked_user is None or not locked_user.is_active:
            return
        existing_roles = dict(locked_user.roles.values_list("pk", "slug"))
        existing_labs = dict(locked_user.labs.values_list("pk", "slug"))

        roles_to_add = {}
        labs_to_add = {}
        for mapping in mappings:
            if mapping.role_id not in existing_roles:
                roles_to_add[mapping.role_id] = mapping.role
            if (
                mapping.default_lab_id is not None
                and mapping.default_lab is not None
                and mapping.default_lab.is_active
                and mapping.default_lab_id not in existing_labs
            ):
                labs_to_add[mapping.default_lab_id] = mapping.default_lab

        if not roles_to_add and not labs_to_add:
            return

        if roles_to_add:
            locked_user.roles.add(*roles_to_add.values())
        if labs_to_add:
            locked_user.labs.add(*labs_to_add.values())

        clear_permission_cache(locked_user)
        clear_permission_cache(user)

        old_roles = sorted(existing_roles.values())
        new_roles = sorted(set(existing_roles.values()) | {r.slug for r in roles_to_add.values()})
        old_labs = sorted(existing_labs.values())
        new_labs = sorted(set(existing_labs.values()) | {lab.slug for lab in labs_to_add.values()})

        _emit_role_change_audit(
            user=locked_user,
            provider_cfg=provider_cfg,
            old_roles=old_roles,
            new_roles=new_roles,
            old_labs=old_labs,
            new_labs=new_labs,
        )
