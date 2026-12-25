"""Per-request RBAC permission evaluator with API key intersection and object scoping."""

from __future__ import annotations

from typing import Any

from django.utils import timezone

from apps.accounts.models import PermissionDefinition, PermissionScope, RolePermission

_SCOPE_RANK: dict[str, int] = {
    PermissionScope.OWN.value: 1,
    PermissionScope.LAB.value: 2,
    PermissionScope.ALL.value: 3,
}


def clear_permission_cache(user: Any) -> None:
    """Clear per-instance permission caches on a user object after role/lab changes."""
    if user is None:
        return
    for attr in ("_effective_perms_cache", "_is_superadmin_cache", "_lab_ids_cache"):
        if hasattr(user, attr):
            delattr(user, attr)


def _is_active_authenticated(user: Any) -> bool:
    return bool(
        user is not None
        and getattr(user, "pk", None) is not None
        and getattr(user, "is_authenticated", False)
        and getattr(user, "is_active", False)
    )


def _is_superadmin(user: Any) -> bool:
    """Check whether user holds any Role with is_superadmin=True (not user.is_superuser)."""
    cached = getattr(user, "_is_superadmin_cache", None)
    if cached is not None:
        return bool(cached)
    result = bool(user.roles.filter(is_superadmin=True).exists())
    user._is_superadmin_cache = result
    return result


def _get_user_lab_ids(user: Any) -> frozenset[int]:
    cached = getattr(user, "_lab_ids_cache", None)
    if cached is not None:
        return cached
    lab_ids = frozenset(user.labs.values_list("pk", flat=True))
    user._lab_ids_cache = lab_ids
    return lab_ids


def get_effective_permissions(user: Any) -> dict[str, str]:
    """Return {permission_code: broadest_scope} merged across user's roles (all > lab > own).

    Executes a single indexed PostgreSQL query on cache miss and memoizes per user
    instance only (zero cross-request caching). Returns {} for anonymous/inactive users.
    """
    if not _is_active_authenticated(user):
        return {}

    cached = getattr(user, "_effective_perms_cache", None)
    if cached is not None:
        return dict(cached)

    if _is_superadmin(user):
        effective = {
            code: PermissionScope.ALL.value
            for code in PermissionDefinition.objects.values_list("code", flat=True)
        }
    else:
        effective = {}
        rows = RolePermission.objects.filter(role__users=user).values_list(
            "permission__code",
            "scope",
        )
        for code, scope in rows:
            rank = _SCOPE_RANK.get(scope)
            if rank is None:
                continue
            prev = effective.get(code)
            if prev is None or rank > _SCOPE_RANK[prev]:
                effective[code] = scope

    user._effective_perms_cache = effective
    return dict(effective)


def has_permission(
    user: Any,
    perm_code: str,
    obj: Any = None,
    *,
    api_key: Any = None,
) -> bool:
    """Evaluate whether user (and optional api_key) may perform perm_code on obj.

    Evaluation order:
    1. Reject anonymous or inactive users and malformed permission codes.
    2. Validate api_key ownership, revocation, expiry, and exact scope BEFORE superadmin.
    3. Grant immediately if user holds any Role(is_superadmin=True).
    4. Look up broadest effective scope (all > lab > own).
    5. Apply fail-closed object scoping via _meta.label_lower (no cross-app imports).
    """
    if not _is_active_authenticated(user):
        return False
    if not isinstance(perm_code, str) or not perm_code:
        return False

    if api_key is not None:
        key_owner_id = getattr(api_key, "user_id", None)
        if key_owner_id is None or key_owner_id != user.pk:
            return False
        if getattr(api_key, "revoked_at", None) is not None:
            return False
        expires_at = getattr(api_key, "expires_at", None)
        if expires_at is not None and expires_at <= timezone.now():
            return False
        scopes = getattr(api_key, "scopes", None)
        if not isinstance(scopes, list) or perm_code not in scopes:
            return False

    if _is_superadmin(user):
        return True

    scope = get_effective_permissions(user).get(perm_code)
    if scope is None:
        return False

    if obj is None or scope == PermissionScope.ALL.value:
        return True

    meta = getattr(obj, "_meta", None)
    label_lower = getattr(meta, "label_lower", None)

    # System audit events (lab_id is None) require audit.view_system or audit.view with scope=all.
    if (
        label_lower == "audit.auditevent"
        and getattr(obj, "lab_id", None) is None
        and perm_code != "audit.view_system"
    ):
        return False

    if scope == PermissionScope.LAB.value:
        user_lab_ids = _get_user_lab_ids(user)
        if not user_lab_ids:
            return False
        if label_lower == "accounts.lab":
            obj_pk = getattr(obj, "pk", None)
            return obj_pk is not None and obj_pk in user_lab_ids
        if label_lower == "accounts.user":
            obj_pk = getattr(obj, "pk", None)
            return obj_pk is not None and bool(
                user_lab_ids.intersection(obj.labs.values_list("pk", flat=True))
            )
        if hasattr(obj, "lab_id"):
            return obj.lab_id is not None and obj.lab_id in user_lab_ids
        return False

    if scope == PermissionScope.OWN.value:
        if label_lower == "accounts.user":
            obj_pk = getattr(obj, "pk", None)
            return obj_pk is not None and obj_pk == user.pk
        if label_lower == "accounts.apikey":
            owner_id = getattr(obj, "user_id", None)
            return owner_id is not None and owner_id == user.pk
        if label_lower == "eln.experiment" or hasattr(obj, "author_id"):
            author_id = getattr(obj, "author_id", None)
            return author_id is not None and author_id == user.pk
        if label_lower == "audit.auditevent" or hasattr(obj, "actor_id"):
            actor_id = getattr(obj, "actor_id", None)
            return actor_id is not None and actor_id == user.pk
        if hasattr(obj, "user_id"):
            obj_user_id = getattr(obj, "user_id", None)
            return obj_user_id is not None and obj_user_id == user.pk
        if hasattr(obj, "created_by_id"):
            created_by_id = getattr(obj, "created_by_id", None)
            return created_by_id is not None and created_by_id == user.pk
        return False

    return False
