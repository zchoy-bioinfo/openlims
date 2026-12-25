"""Transactional RBAC, API key, SSO, security policy, user, and lab services."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from django.apps import apps
from django.conf import settings
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import PermissionDenied, ValidationError
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.utils import timezone

from apps.accounts.models import (
    APIKey,
    Lab,
    OIDCGroupRoleMapping,
    PermissionDefinition,
    PermissionScope,
    Role,
    RolePermission,
    SecurityPolicy,
    SSOProviderConfig,
    User,
)
from apps.accounts.permissions import (
    _SCOPE_RANK,
    clear_permission_cache,
    get_effective_permissions,
    has_permission,
)
from apps.core.context import get_request_context

_KEY_PREFIX_TAG = "lims_live_"
_HEX8_RE = re.compile(r"[0-9a-f]{8}")
_API_KEY_SECRET_RE = re.compile(r"[A-Za-z0-9_-]{32,128}")
_MAX_API_KEY_LEN = 256
_MAX_SESSION_TIMEOUT_MINUTES = 525600
_MAX_PRIORITY = 32767
_LAST_USED_THROTTLE = timedelta(minutes=5)
_MAX_PREFIX_RETRIES = 5
_UNSET: Any = object()


def _record_audit_if_installed(
    *,
    actor: Any,
    action: str,
    entity_type: str,
    entity_id: str,
    changes: dict[str, Any] | None = None,
    reason: str = "",
    lab: Lab | None = None,
    source: str | None = None,
) -> Any:
    if not apps.is_installed("apps.audit"):
        return None
    try:
        from apps.audit.services import record_audit_event
    except ImportError:
        return None

    ctx = get_request_context()
    effective_source = (
        source if source is not None else (ctx.source if ctx is not None else "system")
    )
    return record_audit_event(
        actor=actor,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        changes=changes or {},
        reason=reason,
        lab=lab,
        source=effective_source,
    )


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValidationError(f"{field_name} must be a boolean.")
    return value


def _require_priority_int(value: Any) -> int:
    if type(value) is not int or not (0 <= value <= _MAX_PRIORITY):
        raise ValidationError(f"priority must be an integer between 0 and {_MAX_PRIORITY}.")
    return value


def _validate_issuer_url(issuer_url: Any) -> None:
    if not isinstance(issuer_url, str) or not issuer_url.strip():
        raise ValidationError("issuer_url must not be blank.")
    parsed = urlsplit(issuer_url.strip())
    allowed_schemes = {"https", "http"} if settings.DEBUG else {"https"}
    if parsed.scheme.lower() not in allowed_schemes or not parsed.netloc:
        allowed = " or ".join(sorted(allowed_schemes))
        raise ValidationError(f"issuer_url must use {allowed} scheme with a valid host.")


def _validate_role_instance_list(roles: Iterable[Role]) -> list[int]:
    if isinstance(roles, (str, bytes, Mapping)) or not isinstance(roles, Iterable):
        raise ValidationError("roles must be an iterable of saved Role instances.")
    ids: list[int] = []
    for role in roles:
        if not isinstance(role, Role) or role.pk is None:
            raise ValidationError("roles must contain only saved Role instances.")
        ids.append(role.pk)
    return sorted(set(ids))


def _validate_lab_instance_list(labs: Iterable[Lab]) -> list[int]:
    if isinstance(labs, (str, bytes, Mapping)) or not isinstance(labs, Iterable):
        raise ValidationError("labs must be an iterable of saved Lab instances.")
    ids: list[int] = []
    for lab in labs:
        if not isinstance(lab, Lab) or lab.pk is None:
            raise ValidationError("labs must contain only saved Lab instances.")
        ids.append(lab.pk)
    return sorted(set(ids))


def _require_active_actor(actor: Any) -> None:
    if (
        actor is None
        or getattr(actor, "pk", None) is None
        or not getattr(actor, "is_authenticated", False)
        or not getattr(actor, "is_active", False)
    ):
        raise PermissionDenied("An active authenticated actor is required.")


def _is_superadmin_user(user: Any) -> bool:
    if (
        user is None
        or getattr(user, "pk", None) is None
        or not getattr(user, "is_authenticated", False)
        or not getattr(user, "is_active", False)
    ):
        return False
    return bool(user.roles.filter(is_superadmin=True).exists())


def _is_admin_target(user: User) -> bool:
    return bool(user.roles.filter(is_superadmin=True).exists())


def _lock_roles_with_superadmin(extra_role_ids: Iterable[int] = ()) -> dict[int, Role]:
    """Lock superadmin roles and requested role PKs in ascending pk order using no_key=True.

    PG16 FOR NO KEY UPDATE blocks concurrent mutations to role metadata/is_superadmin while
    remaining compatible with FK FOR KEY SHARE checks to avoid AB-BA deadlocks.
    """
    extra_ids = sorted(set(extra_role_ids))
    qs = Role.objects.select_for_update(no_key=True)
    if extra_ids:
        qs = qs.filter(Q(is_superadmin=True) | Q(pk__in=extra_ids))
    else:
        qs = qs.filter(is_superadmin=True)
    locked = {r.pk: r for r in qs.order_by("pk")}
    missing = sorted(set(extra_ids) - set(locked.keys()))
    if missing:
        raise ValidationError(f"Unknown role id(s): {', '.join(str(pk) for pk in missing)}.")
    return locked


def _lock_users_sorted(user_ids: Iterable[int]) -> dict[int, User]:
    ids = sorted(set(user_ids))
    if not ids:
        return {}
    return {
        u.pk: u
        for u in User.objects.select_for_update(no_key=True).filter(pk__in=ids).order_by("pk")
    }


def _lock_and_fetch_labs(lab_ids: list[int]) -> dict[int, Lab]:
    if not lab_ids:
        return {}
    locked = {
        lab.pk: lab
        for lab in Lab.objects.select_for_update(no_key=True).filter(pk__in=lab_ids).order_by("pk")
    }
    missing = sorted(set(lab_ids) - set(locked.keys()))
    if missing:
        raise ValidationError(f"Unknown lab id(s): {', '.join(str(pk) for pk in missing)}.")
    return locked


def _lock_fresh_actor(actor: Any) -> User:
    _require_active_actor(actor)
    fresh = _lock_users_sorted([actor.pk]).get(actor.pk)
    if fresh is None or not fresh.is_active:
        raise PermissionDenied("An active authenticated actor is required.")
    clear_permission_cache(fresh)
    return fresh


def _lock_and_check_last_admin(removing_user_ids: set[int]) -> None:
    """Serialize concurrent admin removals and block leaving zero active admins."""
    _lock_roles_with_superadmin()
    # PostgreSQL rejects SELECT ... FOR UPDATE combined with DISTINCT over M2M joins.
    candidate_ids = sorted(
        set(
            User.objects.filter(is_active=True, roles__is_superadmin=True).values_list(
                "pk",
                flat=True,
            )
        )
    )
    active_admin_ids = set(
        User.objects.select_for_update(no_key=True)
        .filter(pk__in=candidate_ids, is_active=True)
        .order_by("pk")
        .values_list("pk", flat=True)
    )
    if not (active_admin_ids - removing_user_ids):
        raise ValidationError("Cannot deactivate or remove the last active administrator.")


def _require_change_reason_if_enabled(reason: str, action_label: str) -> None:
    policy = SecurityPolicy.objects.filter(pk=1).first()
    required = True if policy is None else policy.require_change_reason_for_critical_edits
    if required and (not isinstance(reason, str) or not reason.strip()):
        raise ValidationError(f"A change reason is required for {action_label}.")


def _assert_actor_covers_roles(
    actor: User,
    locked_roles: Iterable[Role],
    *,
    action_desc: str,
) -> None:
    """Require non-superadmin actor to hold every DB-loaded (code, scope) in locked_roles."""
    role_list = list(locked_roles)
    if not role_list:
        return
    if any(r.is_superadmin for r in role_list):
        raise PermissionDenied(f"Only administrators may {action_desc} the admin role.")
    clear_permission_cache(actor)
    actor_perms = get_effective_permissions(actor)
    role_ids = [r.pk for r in role_list]
    grants = RolePermission.objects.filter(role_id__in=role_ids).values_list(
        "role__slug",
        "permission__code",
        "scope",
    )
    for role_slug, code, scope in grants:
        actor_scope = actor_perms.get(code)
        if actor_scope is None or _SCOPE_RANK.get(scope, 99) > _SCOPE_RANK.get(actor_scope, 0):
            raise PermissionDenied(
                f"Cannot {action_desc} role {role_slug!r} granting {code!r} ({scope}) "
                "exceeding your own permissions."
            )


def _assert_actor_covers_user_permissions(actor: User, target_user: User) -> None:
    """Block non-superadmin actor from editing a target whose grants exceed the actor's."""
    clear_permission_cache(actor)
    actor_perms = get_effective_permissions(actor)
    grants = RolePermission.objects.filter(role__users=target_user).values_list(
        "permission__code",
        "scope",
    )
    for code, scope in grants:
        actor_scope = actor_perms.get(code)
        if actor_scope is None or _SCOPE_RANK.get(scope, 99) > _SCOPE_RANK.get(actor_scope, 0):
            raise PermissionDenied("Cannot modify a user whose permissions exceed your own.")


def _validate_non_escalation_permissions(
    actor: User,
    permissions: Mapping[str, str],
) -> dict[str, str]:
    if not isinstance(permissions, Mapping):
        raise ValidationError("permissions must be a mapping of permission code to scope.")

    clean_perms: dict[str, str] = {}
    valid_scopes = set(PermissionScope.values)
    for code, scope in permissions.items():
        if not isinstance(code, str) or not code or "*" in code:
            raise ValidationError(f"Invalid permission code: {code!r}.")
        if not isinstance(scope, str) or scope not in valid_scopes:
            raise ValidationError(f"Invalid permission scope for {code!r}: {scope!r}.")
        clean_perms[code] = scope

    if clean_perms:
        existing_codes = set(
            PermissionDefinition.objects.filter(code__in=clean_perms.keys()).values_list(
                "code",
                flat=True,
            )
        )
        unknown = sorted(set(clean_perms.keys()) - existing_codes)
        if unknown:
            raise ValidationError(f"Unknown permission code(s): {', '.join(unknown)}.")

        if not _is_superadmin_user(actor):
            clear_permission_cache(actor)
            actor_perms = get_effective_permissions(actor)
            for code, scope in clean_perms.items():
                actor_scope = actor_perms.get(code)
                if actor_scope is None or _SCOPE_RANK[scope] > _SCOPE_RANK[actor_scope]:
                    raise PermissionDenied(
                        f"Cannot grant permission {code!r} with scope {scope!r} exceeding your own."
                    )

    return dict(sorted(clean_perms.items()))


def _hash_api_key(raw_token: str) -> str:
    try:
        encoded = raw_token.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PermissionDenied("Invalid API key.") from exc
    return hashlib.sha256(encoded).hexdigest()


def _parse_api_key_token(raw_token: str) -> tuple[str, str]:
    if (
        not isinstance(raw_token, str)
        or not raw_token
        or len(raw_token) > _MAX_API_KEY_LEN
        or raw_token != raw_token.strip()
    ):
        raise PermissionDenied("Invalid API key.")
    if not raw_token.startswith(_KEY_PREFIX_TAG):
        raise PermissionDenied("Invalid API key.")
    remainder = raw_token[len(_KEY_PREFIX_TAG) :]
    if "_" not in remainder:
        raise PermissionDenied("Invalid API key.")
    prefix, secret = remainder.split("_", 1)
    if _HEX8_RE.fullmatch(prefix) is None:
        raise PermissionDenied("Invalid API key.")
    if _API_KEY_SECRET_RE.fullmatch(secret) is None:
        raise PermissionDenied("Invalid API key.")
    return prefix, secret


def authenticate_api_key_token(
    raw_token: str,
    *,
    require_mcp: bool = False,
) -> tuple[User, APIKey]:
    """Validate a raw lims_live_<8-hex>_<secret> token and return (user, api_key).

    Uses constant-time SHA-256 verification even when prefix lookup misses, rejects
    Bearer-prefixed/malformed/revoked/expired/inactive tokens, and throttles
    last_used_at writes to >5 minutes stale.
    """
    prefix, _ = _parse_api_key_token(raw_token)
    candidate_hash = _hash_api_key(raw_token)
    api_key = APIKey.objects.select_related("user").filter(prefix=prefix).first()
    if api_key is None:
        hmac.compare_digest(candidate_hash, "0" * 64)
        raise PermissionDenied("Invalid API key.")

    if not hmac.compare_digest(api_key.key_hash, candidate_hash):
        raise PermissionDenied("Invalid API key.")
    if api_key.revoked_at is not None:
        raise PermissionDenied("API key has been revoked.")

    now = timezone.now()
    if api_key.expires_at is not None and api_key.expires_at <= now:
        raise PermissionDenied("API key has expired.")
    if not api_key.user.is_active:
        raise PermissionDenied("API key owner is inactive.")
    if require_mcp and not api_key.allow_mcp:
        raise PermissionDenied("API key is not enabled for MCP access.")

    stale_cutoff = now - _LAST_USED_THROTTLE
    if api_key.last_used_at is None or api_key.last_used_at < stale_cutoff:
        updated = (
            APIKey.objects.filter(pk=api_key.pk, revoked_at__isnull=True)
            .filter(Q(last_used_at__isnull=True) | Q(last_used_at__lt=stale_cutoff))
            .update(last_used_at=now)
        )
        if updated == 1:
            api_key.last_used_at = now

    return api_key.user, api_key


def _is_prefix_integrity_error(exc: IntegrityError) -> bool:
    cause = getattr(exc, "__cause__", None)
    diag = getattr(cause, "diag", None)
    constraint_name = getattr(diag, "constraint_name", None)
    if constraint_name:
        return "prefix" in constraint_name.lower()
    return True


def create_api_key(
    user: User,
    name: str,
    scopes: Iterable[str],
    *,
    allow_mcp: bool = False,
    expires_at: datetime | None = None,
    actor: Any = None,
) -> tuple[APIKey, str]:
    """Create a scoped APIKey for user and return (api_key, raw_token)."""
    acting_user = user if actor is None else actor
    _require_active_actor(acting_user)
    if not isinstance(user, User) or user.pk is None:
        raise ValidationError("user must be a saved User instance.")
    allow_mcp_bool = _require_bool(allow_mcp, "allow_mcp")

    if not isinstance(name, str) or not name.strip():
        raise ValidationError("API key name must not be blank.")
    clean_name = name.strip()
    if len(clean_name) > 128:
        raise ValidationError("API key name must be at most 128 characters.")

    if isinstance(scopes, (str, bytes, Mapping)) or not isinstance(scopes, Iterable):
        raise ValidationError("scopes must be a non-empty collection of permission codes.")
    raw_scopes = list(scopes)
    if not raw_scopes:
        raise ValidationError("scopes must contain at least one permission code.")
    for scope_code in raw_scopes:
        if not isinstance(scope_code, str) or not scope_code or "*" in scope_code:
            raise ValidationError(f"Invalid or wildcard API key scope: {scope_code!r}.")
    clean_scopes = sorted(set(raw_scopes))

    with transaction.atomic():
        _lock_roles_with_superadmin()
        locked_users = _lock_users_sorted([acting_user.pk, user.pk])
        fresh_actor = locked_users.get(acting_user.pk)
        if fresh_actor is None or not fresh_actor.is_active:
            raise PermissionDenied("An active authenticated actor is required.")
        fresh_owner = locked_users.get(user.pk)
        if fresh_owner is None or not fresh_owner.is_active:
            raise ValidationError("Cannot create an API key for an inactive user.")
        clear_permission_cache(fresh_actor)
        clear_permission_cache(fresh_owner)

        if fresh_actor.pk == fresh_owner.pk:
            if not (
                has_permission(fresh_actor, "apikeys.manage_own")
                or has_permission(fresh_actor, "apikeys.manage_all")
            ):
                raise PermissionDenied("You do not have permission to manage your API keys.")
        else:
            if not has_permission(fresh_actor, "apikeys.manage_all"):
                raise PermissionDenied(
                    "You do not have permission to manage other users' API keys."
                )
            if _is_admin_target(fresh_owner) and not _is_superadmin_user(fresh_actor):
                raise PermissionDenied("Only administrators may create API keys for admin users.")

        existing_codes = set(
            PermissionDefinition.objects.filter(code__in=clean_scopes).values_list(
                "code",
                flat=True,
            )
        )
        unknown = sorted(set(clean_scopes) - existing_codes)
        if unknown:
            raise ValidationError(f"Unknown permission code(s): {', '.join(unknown)}.")

        owner_perms = get_effective_permissions(fresh_owner)
        if not _is_superadmin_user(fresh_owner):
            missing = [code for code in clean_scopes if code not in owner_perms]
            if missing:
                raise PermissionDenied(
                    f"User does not hold requested API key scope(s): {', '.join(missing)}."
                )

        if fresh_actor.pk != fresh_owner.pk and not _is_superadmin_user(fresh_actor):
            actor_perms = get_effective_permissions(fresh_actor)
            for code in clean_scopes:
                actor_scope = actor_perms.get(code)
                owner_scope = owner_perms.get(code)
                if actor_scope is None or (
                    owner_scope is not None
                    and _SCOPE_RANK.get(owner_scope, 99) > _SCOPE_RANK.get(actor_scope, 0)
                ):
                    raise PermissionDenied(
                        f"Actor does not hold requested API key scope {code!r} at sufficient scope."
                    )

        api_key: APIKey | None = None
        raw_token = ""
        prefix = ""
        for _ in range(_MAX_PREFIX_RETRIES):
            prefix = secrets.token_hex(4)
            secret = secrets.token_urlsafe(32)
            raw_token = f"{_KEY_PREFIX_TAG}{prefix}_{secret}"
            key_hash = _hash_api_key(raw_token)
            try:
                with transaction.atomic():
                    api_key = APIKey.objects.create(
                        user=fresh_owner,
                        name=clean_name,
                        prefix=prefix,
                        key_hash=key_hash,
                        scopes=clean_scopes,
                        allow_mcp=allow_mcp_bool,
                        expires_at=expires_at,
                    )
                break
            except IntegrityError as exc:
                if not _is_prefix_integrity_error(exc):
                    raise
                continue

        if api_key is None:
            raise RuntimeError("Failed to generate a unique API key prefix.")

        _record_audit_if_installed(
            actor=fresh_actor,
            action="CREATE",
            entity_type="APIKey",
            entity_id=str(api_key.pk),
            changes={
                "name": {"old": None, "new": api_key.name},
                "prefix": {"old": None, "new": prefix},
                "scopes": {"old": None, "new": clean_scopes},
                "allow_mcp": {"old": None, "new": allow_mcp_bool},
                "key_hash": {"old": None, "new": "[REDACTED]"},
            },
        )
        return api_key, raw_token


def revoke_api_key(actor: Any, api_key: APIKey, *, reason: str = "") -> APIKey:
    """Revoke an APIKey idempotently with lock-then-authorize ordering."""
    _require_active_actor(actor)
    if not isinstance(api_key, APIKey) or api_key.pk is None:
        raise ValidationError("api_key must be a saved APIKey instance.")

    with transaction.atomic():
        _lock_roles_with_superadmin()
        fresh_actor = _lock_fresh_actor(actor)
        locked = (
            APIKey.objects.select_for_update(no_key=True, of=("self",))
            .select_related("user")
            .get(pk=api_key.pk)
        )
        can_manage_all = has_permission(fresh_actor, "apikeys.manage_all")
        is_owner = locked.user_id == fresh_actor.pk and has_permission(
            fresh_actor, "apikeys.manage_own"
        )
        if not (can_manage_all or is_owner):
            raise PermissionDenied("You do not have permission to revoke this API key.")
        if (
            can_manage_all
            and locked.user_id != fresh_actor.pk
            and _is_admin_target(locked.user)
            and not _is_superadmin_user(fresh_actor)
        ):
            raise PermissionDenied("Only administrators may revoke API keys for admin users.")

        if locked.revoked_at is not None:
            return locked
        now = timezone.now()
        locked.revoked_at = now
        locked.save(update_fields=["revoked_at"])
        _record_audit_if_installed(
            actor=fresh_actor,
            action="UPDATE",
            entity_type="APIKey",
            entity_id=str(locked.pk),
            changes={"revoked_at": {"old": None, "new": now.isoformat()}},
            reason=reason,
        )
        return locked


def create_role(
    actor: Any,
    slug: str,
    name: str,
    *,
    description: str = "",
    require_2fa: bool = False,
    permissions: Mapping[str, str] | None = None,
    reason: str = "",
) -> Role:
    """Create a custom RBAC Role enforcing non-escalation."""
    _require_active_actor(actor)
    require_2fa_bool = _require_bool(require_2fa, "require_2fa")
    raw_permissions = {} if permissions is None else permissions

    with transaction.atomic():
        _lock_roles_with_superadmin()
        fresh_actor = _lock_fresh_actor(actor)
        if not has_permission(fresh_actor, "roles.manage"):
            raise PermissionDenied("Permission roles.manage is required to create roles.")

        clean_perms = _validate_non_escalation_permissions(fresh_actor, raw_permissions)

        role = Role(
            slug=slug,
            name=name,
            description=description,
            is_system=False,
            is_superadmin=False,
            require_2fa=require_2fa_bool,
            created_by=fresh_actor,
        )
        role.full_clean()
        role.save()

        if clean_perms:
            perm_map = {
                p.code: p for p in PermissionDefinition.objects.filter(code__in=clean_perms.keys())
            }
            RolePermission.objects.bulk_create(
                [
                    RolePermission(role=role, permission=perm_map[code], scope=scope)
                    for code, scope in clean_perms.items()
                ]
            )

        _record_audit_if_installed(
            actor=fresh_actor,
            action="ROLE_CHANGE",
            entity_type="Role",
            entity_id=str(role.pk),
            changes={
                "slug": {"old": None, "new": role.slug},
                "name": {"old": None, "new": role.name},
                "require_2fa": {"old": None, "new": role.require_2fa},
                "permissions": {"old": {}, "new": clean_perms},
            },
            reason=reason,
        )
        return role


def update_role_permissions(
    actor: Any,
    role: Role,
    permissions: Mapping[str, str],
    *,
    name: str | None = None,
    description: str | None = None,
    require_2fa: bool | None = None,
    reason: str = "",
) -> Role:
    """Replace a non-superadmin role's permission grants and optional metadata."""
    _require_active_actor(actor)
    if not isinstance(role, Role) or role.pk is None:
        raise ValidationError("role must be a saved Role instance.")
    require_2fa_val = _require_bool(require_2fa, "require_2fa") if require_2fa is not None else None

    with transaction.atomic():
        locked_roles = _lock_roles_with_superadmin([role.pk])
        locked_role = locked_roles[role.pk]
        fresh_actor = _lock_fresh_actor(actor)
        if not has_permission(fresh_actor, "roles.manage"):
            raise PermissionDenied("Permission roles.manage is required to update roles.")

        clean_perms = _validate_non_escalation_permissions(fresh_actor, permissions)

        if locked_role.is_superadmin:
            raise PermissionDenied("The built-in admin role cannot be modified.")

        _require_change_reason_if_enabled(reason, "role permission changes")

        old_perms = dict(
            sorted(
                RolePermission.objects.filter(role=locked_role).values_list(
                    "permission__code",
                    "scope",
                )
            )
        )

        changes: dict[str, Any] = {}
        if name is not None and name != locked_role.name:
            changes["name"] = {"old": locked_role.name, "new": name}
            locked_role.name = name
        if description is not None and description != locked_role.description:
            changes["description"] = {"old": locked_role.description, "new": description}
            locked_role.description = description
        if require_2fa_val is not None and require_2fa_val != locked_role.require_2fa:
            changes["require_2fa"] = {"old": locked_role.require_2fa, "new": require_2fa_val}
            locked_role.require_2fa = require_2fa_val

        locked_role.full_clean()
        locked_role.save()

        existing_rp = {
            rp.permission.code: rp
            for rp in RolePermission.objects.filter(role=locked_role).select_related("permission")
        }
        to_delete_ids = [rp.pk for code, rp in existing_rp.items() if code not in clean_perms]
        if to_delete_ids:
            RolePermission.objects.filter(pk__in=to_delete_ids).delete()

        perm_map = {
            p.code: p for p in PermissionDefinition.objects.filter(code__in=clean_perms.keys())
        }
        to_create = []
        for code, scope in clean_perms.items():
            existing = existing_rp.get(code)
            if existing is None:
                to_create.append(
                    RolePermission(role=locked_role, permission=perm_map[code], scope=scope)
                )
            elif existing.scope != scope:
                existing.scope = scope
                existing.save(update_fields=["scope"])
        if to_create:
            RolePermission.objects.bulk_create(to_create)

        if old_perms != clean_perms:
            changes["permissions"] = {"old": old_perms, "new": clean_perms}

        if changes:
            _record_audit_if_installed(
                actor=fresh_actor,
                action="PERMISSION_CHANGE",
                entity_type="Role",
                entity_id=str(locked_role.pk),
                changes=changes,
                reason=reason,
            )
        return locked_role


def delete_custom_role(
    actor: Any,
    role: Role,
    reassign_to: Role | None = None,
    *,
    reason: str = "",
) -> None:
    """Delete a custom role with optional atomic user reassignment."""
    _require_active_actor(actor)
    if not isinstance(role, Role) or role.pk is None:
        raise ValidationError("role must be a saved Role instance.")
    if reassign_to is not None:
        if not isinstance(reassign_to, Role) or reassign_to.pk is None:
            raise ValidationError("reassign_to must be a saved Role instance.")
        if reassign_to.pk == role.pk:
            raise ValidationError("reassign_to must be a different role.")

    extra_role_ids = [role.pk]
    if reassign_to is not None:
        extra_role_ids.append(reassign_to.pk)

    with transaction.atomic():
        locked_map = _lock_roles_with_superadmin(extra_role_ids)
        locked_role = locked_map[role.pk]
        locked_target = locked_map[reassign_to.pk] if reassign_to is not None else None
        fresh_actor = _lock_fresh_actor(actor)
        if not has_permission(fresh_actor, "roles.manage"):
            raise PermissionDenied("Permission roles.manage is required to delete roles.")

        if locked_role.is_system or locked_role.is_superadmin:
            raise PermissionDenied("Built-in system roles cannot be deleted.")

        _require_change_reason_if_enabled(reason, "custom role deletion")

        if locked_target is not None and not _is_superadmin_user(fresh_actor):
            _assert_actor_covers_roles(
                fresh_actor,
                [locked_target],
                action_desc="reassign users to",
            )

        affected_user_ids = sorted(set(locked_role.users.values_list("pk", flat=True)))
        affected_users = list(
            User.objects.select_for_update(no_key=True)
            .filter(pk__in=affected_user_ids)
            .order_by("pk")
        )
        affected_count = len(affected_users)
        if locked_target is not None and affected_users:
            locked_target.users.add(*affected_users)

        old_pk = str(locked_role.pk)
        old_slug = locked_role.slug
        # Let PROTECT FKs (OIDCGroupRoleMapping, SecurityPolicy) raise ProtectedError.
        locked_role.delete()

        _record_audit_if_installed(
            actor=fresh_actor,
            action="ROLE_CHANGE",
            entity_type="Role",
            entity_id=old_pk,
            changes={
                "deleted": {"old": False, "new": True},
                "slug": {"old": old_slug, "new": None},
                "reassigned_to": {
                    "old": None,
                    "new": locked_target.slug if locked_target is not None else None,
                },
                "affected_users": {"old": affected_count, "new": 0},
            },
            reason=reason,
        )


def upsert_sso_provider(
    actor: Any,
    *,
    provider_id: str,
    name: str,
    issuer_url: str,
    client_id: str,
    client_secret: str | None = None,
    group_claim: str = "groups",
    sync_roles_on_login: bool = True,
    is_enabled: bool = True,
    reason: str = "",
) -> SSOProviderConfig:
    """Create or update an OIDC SSOProviderConfig without ever logging plaintext secrets."""
    _require_active_actor(actor)
    sync_bool = _require_bool(sync_roles_on_login, "sync_roles_on_login")
    enabled_bool = _require_bool(is_enabled, "is_enabled")
    _validate_issuer_url(issuer_url)

    with transaction.atomic():
        _lock_roles_with_superadmin()
        fresh_actor = _lock_fresh_actor(actor)
        if not has_permission(fresh_actor, "security.sso_manage"):
            raise PermissionDenied("Permission security.sso_manage is required.")

        existing = (
            SSOProviderConfig.objects.select_for_update(no_key=True)
            .filter(provider_id=provider_id)
            .first()
        )
        if existing is None:
            if not isinstance(client_secret, str) or not client_secret.strip():
                raise ValidationError("client_secret is required when creating an SSO provider.")
            cfg = SSOProviderConfig(
                provider_id=provider_id,
                name=name,
                issuer_url=issuer_url,
                client_id=client_id,
                client_secret=client_secret,
                group_claim=group_claim,
                sync_roles_on_login=sync_bool,
                is_enabled=enabled_bool,
            )
            cfg.full_clean()
            try:
                with transaction.atomic():
                    cfg.save()
            except IntegrityError:
                existing = (
                    SSOProviderConfig.objects.select_for_update(no_key=True)
                    .filter(provider_id=provider_id)
                    .first()
                )
                if existing is None:
                    raise
            else:
                changes: dict[str, Any] = {
                    "provider_id": {"old": None, "new": cfg.provider_id},
                    "name": {"old": None, "new": cfg.name},
                    "issuer_url": {"old": None, "new": cfg.issuer_url},
                    "client_id": {"old": None, "new": cfg.client_id},
                    "client_secret": {"old": None, "new": "[REDACTED]"},
                    "group_claim": {"old": None, "new": cfg.group_claim},
                    "sync_roles_on_login": {"old": None, "new": cfg.sync_roles_on_login},
                    "is_enabled": {"old": None, "new": cfg.is_enabled},
                }
                _record_audit_if_installed(
                    actor=fresh_actor,
                    action="CREATE",
                    entity_type="SSOProviderConfig",
                    entity_id=str(cfg.pk),
                    changes=changes,
                    reason=reason,
                )
                return cfg

        changes = {}
        for field_name, new_val in (
            ("name", name),
            ("issuer_url", issuer_url),
            ("client_id", client_id),
            ("group_claim", group_claim),
            ("sync_roles_on_login", sync_bool),
            ("is_enabled", enabled_bool),
        ):
            old_val = getattr(existing, field_name)
            if old_val != new_val:
                changes[field_name] = {"old": old_val, "new": new_val}
                setattr(existing, field_name, new_val)
        if client_secret is not None:
            if not isinstance(client_secret, str):
                raise ValidationError("client_secret must be a string.")
            if client_secret != "":
                if not client_secret.strip():
                    raise ValidationError("client_secret must not be whitespace-only.")
                existing.client_secret = client_secret
                changes["client_secret"] = {"old": "[REDACTED]", "new": "[REDACTED]"}
        existing.full_clean()
        existing.save()
        if changes:
            _record_audit_if_installed(
                actor=fresh_actor,
                action="UPDATE",
                entity_type="SSOProviderConfig",
                entity_id=str(existing.pk),
                changes=changes,
                reason=reason,
            )
        return existing


def upsert_oidc_group_mapping(
    actor: Any,
    *,
    provider: SSOProviderConfig,
    group_name: str,
    role: Role | None = None,
    role_slug: str | None = None,
    default_lab: Lab | None = None,
    priority: int = 100,
    reason: str = "",
) -> OIDCGroupRoleMapping:
    """Create or update an OIDCGroupRoleMapping accepting either role or role_slug."""
    _require_active_actor(actor)
    clean_priority = _require_priority_int(priority)

    if not isinstance(provider, SSOProviderConfig) or provider.pk is None:
        raise ValidationError("provider must be a saved SSOProviderConfig instance.")
    if role is None and not role_slug:
        raise ValidationError("Either role or role_slug must be provided.")
    if role is not None and (not isinstance(role, Role) or role.pk is None):
        raise ValidationError("role must be a saved Role instance.")
    if default_lab is not None and (not isinstance(default_lab, Lab) or default_lab.pk is None):
        raise ValidationError("default_lab must be a saved Lab instance.")
    if not isinstance(group_name, str) or not group_name.strip():
        raise ValidationError("group_name must not be blank.")
    clean_group_name = group_name.strip()

    with transaction.atomic():
        if role is not None:
            target_role_pk = role.pk
        else:
            found_pk = Role.objects.filter(slug=role_slug).values_list("pk", flat=True).first()
            if found_pk is None:
                raise ValidationError(f"Unknown role slug: {role_slug!r}.")
            target_role_pk = found_pk

        locked_roles = _lock_roles_with_superadmin([target_role_pk])
        locked_target_role = locked_roles[target_role_pk]
        if role_slug is not None and locked_target_role.slug != role_slug:
            raise ValidationError("role and role_slug refer to different roles.")

        fresh_actor = _lock_fresh_actor(actor)
        if not has_permission(fresh_actor, "security.group_mapping_manage"):
            raise PermissionDenied("Permission security.group_mapping_manage is required.")
        if locked_target_role.is_superadmin and not _is_superadmin_user(fresh_actor):
            raise PermissionDenied("Only administrators may map OIDC groups to the admin role.")

        locked_lab: Lab | None = None
        if default_lab is not None:
            locked_lab = (
                Lab.objects.select_for_update(no_key=True).filter(pk=default_lab.pk).first()
            )
            if locked_lab is None:
                raise ValidationError("Unknown default_lab.")
            if not locked_lab.is_active:
                raise ValidationError("default_lab must be an active lab.")

        locked_provider = (
            SSOProviderConfig.objects.select_for_update(no_key=True).filter(pk=provider.pk).first()
        )
        if locked_provider is None:
            raise ValidationError("Unknown SSO provider.")

        existing = (
            OIDCGroupRoleMapping.objects.select_for_update(no_key=True, of=("self",))
            .select_related("provider", "role", "default_lab")
            .filter(
                provider=locked_provider,
                group_name=clean_group_name,
                role=locked_target_role,
            )
            .first()
        )
        new_lab_slug = locked_lab.slug if locked_lab is not None else None
        if existing is None:
            mapping = OIDCGroupRoleMapping(
                provider=locked_provider,
                group_name=clean_group_name,
                role=locked_target_role,
                default_lab=locked_lab,
                priority=clean_priority,
            )
            mapping.full_clean()
            mapping.save()
            _record_audit_if_installed(
                actor=fresh_actor,
                action="CREATE",
                entity_type="OIDCGroupRoleMapping",
                entity_id=str(mapping.pk),
                changes={
                    "provider_id": {"old": None, "new": locked_provider.provider_id},
                    "group_name": {"old": None, "new": clean_group_name},
                    "role": {"old": None, "new": locked_target_role.slug},
                    "default_lab": {"old": None, "new": new_lab_slug},
                    "priority": {"old": None, "new": clean_priority},
                },
                reason=reason,
            )
            return mapping

        old_lab_slug = existing.default_lab.slug if existing.default_lab is not None else None
        old_priority = existing.priority
        changes: dict[str, Any] = {}
        if existing.default_lab_id != (locked_lab.pk if locked_lab is not None else None):
            changes["default_lab"] = {"old": old_lab_slug, "new": new_lab_slug}
            existing.default_lab = locked_lab
        if old_priority != clean_priority:
            changes["priority"] = {"old": old_priority, "new": clean_priority}
            existing.priority = clean_priority
        existing.full_clean()
        existing.save()
        if changes:
            _record_audit_if_installed(
                actor=fresh_actor,
                action="UPDATE",
                entity_type="OIDCGroupRoleMapping",
                entity_id=str(existing.pk),
                changes=changes,
                reason=reason,
            )
        return existing


def update_security_policy(
    actor: Any,
    *,
    session_timeout_minutes: int | None = None,
    require_change_reason_for_critical_edits: bool | None = None,
    default_new_user_role: Role | None = None,
    reason: str = "",
) -> SecurityPolicy:
    """Update the singleton SecurityPolicy(pk=1) with strict bounds validation."""
    _require_active_actor(actor)

    if session_timeout_minutes is not None:
        if type(session_timeout_minutes) is not int or not (
            1 <= session_timeout_minutes <= _MAX_SESSION_TIMEOUT_MINUTES
        ):
            raise ValidationError(
                f"session_timeout_minutes must be an integer between 1 and "
                f"{_MAX_SESSION_TIMEOUT_MINUTES}."
            )

    new_reason_flag = (
        _require_bool(
            require_change_reason_for_critical_edits,
            "require_change_reason_for_critical_edits",
        )
        if require_change_reason_for_critical_edits is not None
        else None
    )

    if default_new_user_role is not None and (
        not isinstance(default_new_user_role, Role) or default_new_user_role.pk is None
    ):
        raise ValidationError("default_new_user_role must be a saved Role instance.")

    extra_role_ids = [default_new_user_role.pk] if default_new_user_role is not None else []

    with transaction.atomic():
        locked_roles = _lock_roles_with_superadmin(extra_role_ids)
        fresh_actor = _lock_fresh_actor(actor)
        if not has_permission(fresh_actor, "security.policy_manage"):
            raise PermissionDenied("Permission security.policy_manage is required.")

        locked_default_role: Role | None = None
        if default_new_user_role is not None:
            locked_default_role = locked_roles[default_new_user_role.pk]
            if locked_default_role.is_superadmin:
                raise ValidationError("default_new_user_role cannot be the admin role.")

        policy = (
            SecurityPolicy.objects.select_for_update(no_key=True, of=("self",))
            .select_related("default_new_user_role")
            .get(pk=1)
        )
        changes: dict[str, Any] = {}
        update_fields: list[str] = []

        if (
            session_timeout_minutes is not None
            and session_timeout_minutes != policy.session_timeout_minutes
        ):
            changes["session_timeout_minutes"] = {
                "old": policy.session_timeout_minutes,
                "new": session_timeout_minutes,
            }
            policy.session_timeout_minutes = session_timeout_minutes
            update_fields.append("session_timeout_minutes")

        if (
            new_reason_flag is not None
            and new_reason_flag != policy.require_change_reason_for_critical_edits
        ):
            changes["require_change_reason_for_critical_edits"] = {
                "old": policy.require_change_reason_for_critical_edits,
                "new": new_reason_flag,
            }
            policy.require_change_reason_for_critical_edits = new_reason_flag
            update_fields.append("require_change_reason_for_critical_edits")

        if (
            locked_default_role is not None
            and locked_default_role.pk != policy.default_new_user_role_id
        ):
            changes["default_new_user_role"] = {
                "old": policy.default_new_user_role.slug,
                "new": locked_default_role.slug,
            }
            policy.default_new_user_role = locked_default_role
            update_fields.append("default_new_user_role")

        if update_fields:
            policy.full_clean()
            policy.save(update_fields=update_fields)
            _record_audit_if_installed(
                actor=fresh_actor,
                action="UPDATE",
                entity_type="SecurityPolicy",
                entity_id="1",
                changes=changes,
                reason=reason,
            )
        return policy


def create_user_account(
    actor: Any,
    *,
    email: str,
    password: str | None = None,
    first_name: str = "",
    last_name: str = "",
    employee_id: str = "",
    department: str = "",
    title: str = "",
    credentials: str = "",
    phone: str = "",
    require_2fa_override: bool | None = None,
    roles: Iterable[Role] | None = None,
    labs: Iterable[Lab] | None = None,
    is_active: bool = True,
    reason: str = "",
) -> User:
    """Create a user account enforcing users.manage scope and strict non-escalation."""
    _require_active_actor(actor)
    is_active_bool = _require_bool(is_active, "is_active")
    if require_2fa_override is not None:
        _require_bool(require_2fa_override, "require_2fa_override")

    role_ids = _validate_role_instance_list(roles) if roles is not None else None
    lab_ids = _validate_lab_instance_list(labs) if labs is not None else None

    with transaction.atomic():
        locked_roles = _lock_roles_with_superadmin(role_ids or [])
        fresh_actor = _lock_fresh_actor(actor)
        if not has_permission(fresh_actor, "users.manage"):
            raise PermissionDenied("Permission users.manage is required to create users.")
        actor_is_superadmin = _is_superadmin_user(fresh_actor)
        actor_manage_scope = get_effective_permissions(fresh_actor).get("users.manage")

        effective_role_list: list[Role]
        if role_ids is not None:
            effective_role_list = [locked_roles[pk] for pk in role_ids]
        else:
            policy = (
                SecurityPolicy.objects.select_related("default_new_user_role").filter(pk=1).first()
            )
            default_role = (
                policy.default_new_user_role
                if policy is not None
                else Role.objects.filter(slug="lab_member").first()
            )
            effective_role_list = [default_role] if default_role is not None else []

        if not actor_is_superadmin:
            _assert_actor_covers_roles(fresh_actor, effective_role_list, action_desc="assign")

        lab_list: list[Lab] | None = None
        if lab_ids is not None:
            locked_labs = _lock_and_fetch_labs(lab_ids)
            lab_list = [locked_labs[pk] for pk in lab_ids]
            if not actor_is_superadmin:
                if actor_manage_scope != PermissionScope.ALL.value and not lab_list:
                    raise PermissionDenied(
                        "Lab-scoped managers must assign users to at least one managed lab."
                    )
                for lab in lab_list:
                    if not has_permission(fresh_actor, "users.manage", lab):
                        raise PermissionDenied(f"You cannot assign users to lab {lab.slug!r}.")
        elif not actor_is_superadmin and actor_manage_scope != PermissionScope.ALL.value:
            default_lab = Lab.objects.filter(slug="default").first()
            if default_lab is None or not has_permission(fresh_actor, "users.manage", default_lab):
                raise PermissionDenied("You must specify labs you manage when creating users.")

        user = User.objects.create_user(
            email=email,
            password=password,
            first_name=first_name,
            last_name=last_name,
            employee_id=employee_id,
            department=department,
            title=title,
            credentials=credentials,
            phone=phone,
            require_2fa_override=require_2fa_override,
            is_active=is_active_bool,
        )
        if role_ids is not None:
            user.roles.set(effective_role_list)
        if lab_list is not None:
            user.labs.set(lab_list)
        clear_permission_cache(user)

        _record_audit_if_installed(
            actor=fresh_actor,
            action="CREATE",
            entity_type="User",
            entity_id=str(user.pk),
            changes={
                "email": {"old": None, "new": user.email},
                "is_active": {"old": None, "new": user.is_active},
                "roles": {"old": [], "new": sorted(user.roles.values_list("slug", flat=True))},
                "labs": {"old": [], "new": sorted(user.labs.values_list("slug", flat=True))},
            },
            reason=reason,
        )
        return user


def update_user_account(
    actor: Any,
    target_user: User,
    *,
    email: str | None = None,
    first_name: str | None = None,
    last_name: str | None = None,
    employee_id: str | None = None,
    department: str | None = None,
    title: str | None = None,
    credentials: str | None = None,
    phone: str | None = None,
    require_2fa_override: Any = _UNSET,
    roles: Iterable[Role] | None = None,
    labs: Iterable[Lab] | None = None,
    is_active: bool | None = None,
    reason: str = "",
) -> User:
    """Update user profile, status, roles, and labs with strict non-escalation and locking."""
    _require_active_actor(actor)
    if not isinstance(target_user, User) or target_user.pk is None:
        raise ValidationError("target_user must be a saved User instance.")
    if is_active is not None:
        is_active = _require_bool(is_active, "is_active")
    if require_2fa_override is not _UNSET and require_2fa_override is not None:
        _require_bool(require_2fa_override, "require_2fa_override")

    role_ids = _validate_role_instance_list(roles) if roles is not None else None
    lab_ids = _validate_lab_instance_list(labs) if labs is not None else None

    with transaction.atomic():
        # Global lock order: Role (pk asc) -> User (pk asc) -> Lab (pk asc), all no_key=True.
        locked_roles = _lock_roles_with_superadmin(role_ids or [])
        locked_users = _lock_users_sorted([actor.pk, target_user.pk])
        fresh_actor = locked_users.get(actor.pk)
        if fresh_actor is None or not fresh_actor.is_active:
            raise PermissionDenied("An active authenticated actor is required.")
        locked_target = locked_users.get(target_user.pk)
        if locked_target is None:
            raise User.DoesNotExist("Target user does not exist.")
        clear_permission_cache(fresh_actor)

        locked_labs = _lock_and_fetch_labs(lab_ids) if lab_ids is not None else {}
        requested_roles = [locked_roles[pk] for pk in role_ids] if role_ids is not None else None
        requested_labs = [locked_labs[pk] for pk in lab_ids] if lab_ids is not None else None

        if not has_permission(fresh_actor, "users.manage", locked_target):
            raise PermissionDenied("You do not have permission to manage this user.")

        actor_is_superadmin = _is_superadmin_user(fresh_actor)
        target_was_admin = _is_admin_target(locked_target)

        if target_was_admin and not actor_is_superadmin:
            raise PermissionDenied("Only administrators may modify admin accounts.")

        if not actor_is_superadmin:
            _assert_actor_covers_user_permissions(fresh_actor, locked_target)
            if requested_roles is not None:
                existing_role_ids = set(locked_target.roles.values_list("pk", flat=True))
                if locked_target.pk == fresh_actor.pk and set(role_ids or []) != existing_role_ids:
                    raise PermissionDenied("Non-administrators may not modify their own roles.")
                _assert_actor_covers_roles(fresh_actor, requested_roles, action_desc="assign")

            actor_manage_scope = get_effective_permissions(fresh_actor).get("users.manage")
            if actor_manage_scope != PermissionScope.ALL.value:
                existing_labs_map = {lab.pk: lab for lab in locked_target.labs.all()}
                if requested_labs is not None:
                    changed_lab_ids = set(existing_labs_map.keys()) ^ set(lab_ids or [])
                    for lid in changed_lab_ids:
                        lab_obj = locked_labs.get(lid) or existing_labs_map[lid]
                        if not has_permission(fresh_actor, "users.manage", lab_obj):
                            raise PermissionDenied(
                                f"You cannot modify membership for lab {lab_obj.slug!r}."
                            )

                email_changing = False
                if email is not None:
                    try:
                        email_changing = (
                            User.objects._normalize_email_address(email) != locked_target.email
                        )
                    except ValueError as exc:
                        raise ValidationError(str(exc)) from exc
                global_change = (
                    (is_active is not None and is_active != locked_target.is_active)
                    or email_changing
                    or (
                        require_2fa_override is not _UNSET
                        and require_2fa_override != locked_target.require_2fa_override
                    )
                )
                if global_change:
                    for existing_lab in existing_labs_map.values():
                        if not has_permission(fresh_actor, "users.manage", existing_lab):
                            raise PermissionDenied(
                                "Cannot perform global account changes on a user belonging to "
                                f"unmanaged lab {existing_lab.slug!r}."
                            )

        deactivating = is_active is False and locked_target.is_active
        stripping_admin = (
            target_was_admin
            and requested_roles is not None
            and not any(r.is_superadmin for r in requested_roles)
        )
        if locked_target.is_active and target_was_admin and (deactivating or stripping_admin):
            _lock_and_check_last_admin({locked_target.pk})

        changes: dict[str, Any] = {}
        if email is not None:
            try:
                normalized_email = User.objects._normalize_email_address(email)
            except ValueError as exc:
                raise ValidationError(str(exc)) from exc
            if normalized_email != locked_target.email:
                changes["email"] = {"old": locked_target.email, "new": normalized_email}
                locked_target.email = normalized_email
        for field_name, new_val in (
            ("first_name", first_name),
            ("last_name", last_name),
            ("employee_id", employee_id),
            ("department", department),
            ("title", title),
            ("credentials", credentials),
            ("phone", phone),
        ):
            if new_val is not None:
                old_val = getattr(locked_target, field_name)
                if old_val != new_val:
                    changes[field_name] = {"old": old_val, "new": new_val}
                    setattr(locked_target, field_name, new_val)

        if require_2fa_override is not _UNSET:
            if require_2fa_override != locked_target.require_2fa_override:
                changes["require_2fa_override"] = {
                    "old": locked_target.require_2fa_override,
                    "new": require_2fa_override,
                }
                locked_target.require_2fa_override = require_2fa_override

        if is_active is not None and is_active != locked_target.is_active:
            changes["is_active"] = {"old": locked_target.is_active, "new": is_active}
            locked_target.is_active = is_active

        locked_target.full_clean()
        locked_target.save()

        action = "UPDATE"
        if requested_roles is not None:
            old_roles = sorted(locked_target.roles.values_list("slug", flat=True))
            locked_target.roles.set(requested_roles)
            new_roles = sorted(r.slug for r in requested_roles)
            if old_roles != new_roles:
                changes["roles"] = {"old": old_roles, "new": new_roles}
                action = "ROLE_CHANGE"
        if requested_labs is not None:
            old_labs = sorted(locked_target.labs.values_list("slug", flat=True))
            locked_target.labs.set(requested_labs)
            new_labs = sorted(lab.slug for lab in requested_labs)
            if old_labs != new_labs:
                changes["labs"] = {"old": old_labs, "new": new_labs}

        clear_permission_cache(locked_target)
        clear_permission_cache(target_user)
        clear_permission_cache(fresh_actor)

        if changes:
            _record_audit_if_installed(
                actor=fresh_actor,
                action=action,
                entity_type="User",
                entity_id=str(locked_target.pk),
                changes=changes,
                reason=reason,
            )
        return locked_target


def reset_user_auth(
    actor: Any,
    target_user: User,
    *,
    new_password: str | None = None,
    reset_2fa: bool = False,
    reason: str = "",
) -> None:
    """Reset password and/or MFA authenticators for target_user with admin protection.

    Password resets automatically rotate get_session_auth_hash() so existing Django
    sessions fail auth on the next request.
    """
    _require_active_actor(actor)
    if not isinstance(target_user, User) or target_user.pk is None:
        raise ValidationError("target_user must be a saved User instance.")
    reset_2fa_bool = _require_bool(reset_2fa, "reset_2fa")

    with transaction.atomic():
        _lock_roles_with_superadmin()
        locked_users = _lock_users_sorted([actor.pk, target_user.pk])
        fresh_actor = locked_users.get(actor.pk)
        if fresh_actor is None or not fresh_actor.is_active:
            raise PermissionDenied("An active authenticated actor is required.")
        locked_target = locked_users.get(target_user.pk)
        if locked_target is None:
            raise User.DoesNotExist("Target user does not exist.")
        clear_permission_cache(fresh_actor)

        if not has_permission(fresh_actor, "users.reset_auth", locked_target):
            raise PermissionDenied("Permission users.reset_auth is required.")
        if _is_admin_target(locked_target) and not _is_superadmin_user(fresh_actor):
            raise PermissionDenied("Only administrators may reset authentication for admin users.")

        changes: dict[str, Any] = {}
        if new_password is not None:
            if not isinstance(new_password, str) or not new_password.strip():
                raise ValidationError("new_password must be a non-empty string.")
            validate_password(new_password, user=locked_target)
            locked_target.set_password(new_password)
            locked_target.save(update_fields=["password"])
            changes["password"] = {"old": "[REDACTED]", "new": "[REDACTED]"}

        if reset_2fa_bool:
            from allauth.mfa.models import Authenticator

            deleted_count, _ = Authenticator.objects.filter(user=locked_target).delete()
            changes["mfa_reset"] = {"old": deleted_count, "new": 0}

        if changes:
            _record_audit_if_installed(
                actor=fresh_actor,
                action="UPDATE",
                entity_type="User",
                entity_id=str(locked_target.pk),
                changes=changes,
                reason=reason,
            )


def create_or_update_lab(
    actor: Any,
    *,
    slug: str,
    name: str,
    description: str = "",
    is_active: bool = True,
    lab: Lab | None = None,
    reason: str = "",
) -> Lab:
    """Create or update a Lab organizational unit (requires labs.manage)."""
    _require_active_actor(actor)
    is_active_bool = _require_bool(is_active, "is_active")
    if lab is not None and (not isinstance(lab, Lab) or lab.pk is None):
        raise ValidationError("lab must be a saved Lab instance.")

    with transaction.atomic():
        _lock_roles_with_superadmin()
        fresh_actor = _lock_fresh_actor(actor)
        if not has_permission(fresh_actor, "labs.manage"):
            raise PermissionDenied("Permission labs.manage is required.")

        if lab is None:
            instance = Lab(
                slug=slug,
                name=name,
                description=description,
                is_active=is_active_bool,
            )
            instance.full_clean()
            instance.save()
            changes: dict[str, Any] = {
                "slug": {"old": None, "new": instance.slug},
                "name": {"old": None, "new": instance.name},
                "description": {"old": None, "new": instance.description},
                "is_active": {"old": None, "new": instance.is_active},
            }
            action = "CREATE"
        else:
            instance = Lab.objects.select_for_update(no_key=True).filter(pk=lab.pk).first()
            if instance is None:
                raise ValidationError("Lab does not exist.")
            changes = {}
            for field_name, new_val in (
                ("slug", slug),
                ("name", name),
                ("description", description),
                ("is_active", is_active_bool),
            ):
                old_val = getattr(instance, field_name)
                if old_val != new_val:
                    changes[field_name] = {"old": old_val, "new": new_val}
                    setattr(instance, field_name, new_val)
            instance.full_clean()
            instance.save()
            action = "UPDATE"

        if changes:
            _record_audit_if_installed(
                actor=fresh_actor,
                action=action,
                entity_type="Lab",
                entity_id=str(instance.pk),
                changes=changes,
                reason=reason,
            )
        return instance
