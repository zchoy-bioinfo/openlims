"""Transactional RBAC, API key, SSO, security policy, user, and lab services."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any

from django.apps import apps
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


def _require_active_actor(actor: Any) -> None:
    if (
        actor is None
        or not getattr(actor, "is_authenticated", False)
        or not getattr(actor, "is_active", False)
    ):
        raise PermissionDenied("An active authenticated actor is required.")


def _is_superadmin_user(user: Any) -> bool:
    if (
        user is None
        or not getattr(user, "is_authenticated", False)
        or not getattr(user, "is_active", False)
    ):
        return False
    return bool(user.roles.filter(is_superadmin=True).exists())


def _is_admin_target(user: User) -> bool:
    return bool(user.roles.filter(is_superadmin=True).exists())


def _lock_and_check_last_admin(removing_user_ids: set[int]) -> None:
    """Serialize concurrent admin removals and block leaving zero active admins."""
    list(Role.objects.select_for_update().filter(is_superadmin=True).order_by("pk"))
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
        User.objects.select_for_update()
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


def _validate_non_escalation_permissions(
    actor: Any,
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
            actor_perms = get_effective_permissions(actor)
            for code, scope in clean_perms.items():
                actor_scope = actor_perms.get(code)
                if actor_scope is None or _SCOPE_RANK[scope] > _SCOPE_RANK[actor_scope]:
                    raise PermissionDenied(
                        f"Cannot grant permission {code!r} with scope {scope!r} exceeding your own."
                    )

    return dict(sorted(clean_perms.items()))


def _hash_api_key(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _parse_api_key_token(raw_token: str) -> tuple[str, str]:
    if not isinstance(raw_token, str) or not raw_token or raw_token != raw_token.strip():
        raise PermissionDenied("Invalid API key.")
    if not raw_token.startswith(_KEY_PREFIX_TAG):
        raise PermissionDenied("Invalid API key.")
    remainder = raw_token[len(_KEY_PREFIX_TAG) :]
    if "_" not in remainder:
        raise PermissionDenied("Invalid API key.")
    prefix, secret = remainder.split("_", 1)
    if _HEX8_RE.fullmatch(prefix) is None:
        raise PermissionDenied("Invalid API key.")
    if len(secret) < 32 or any(ch.isspace() for ch in secret):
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
            APIKey.objects.filter(pk=api_key.pk)
            .filter(Q(last_used_at__isnull=True) | Q(last_used_at__lt=stale_cutoff))
            .update(last_used_at=now)
        )
        if updated == 1:
            api_key.last_used_at = now

    return api_key.user, api_key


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
    if not getattr(user, "is_active", False):
        raise ValidationError("Cannot create an API key for an inactive user.")

    if acting_user.pk == user.pk:
        if not (
            has_permission(acting_user, "apikeys.manage_own")
            or has_permission(acting_user, "apikeys.manage_all")
        ):
            raise PermissionDenied("You do not have permission to manage your API keys.")
    else:
        if not has_permission(acting_user, "apikeys.manage_all"):
            raise PermissionDenied("You do not have permission to manage other users' API keys.")
        if _is_admin_target(user) and not _is_superadmin_user(acting_user):
            raise PermissionDenied("Only administrators may create API keys for admin users.")

    if not isinstance(name, str) or not name.strip():
        raise ValidationError("API key name must not be blank.")
    clean_name = name.strip()
    if len(clean_name) > 128:
        raise ValidationError("API key name must be at most 128 characters.")

    if isinstance(scopes, (str, bytes)) or not isinstance(scopes, Iterable):
        raise ValidationError("scopes must be a non-empty collection of permission codes.")
    raw_scopes = list(scopes)
    if not raw_scopes:
        raise ValidationError("scopes must contain at least one permission code.")
    for scope_code in raw_scopes:
        if not isinstance(scope_code, str) or not scope_code or "*" in scope_code:
            raise ValidationError(f"Invalid or wildcard API key scope: {scope_code!r}.")

    clean_scopes = sorted(set(raw_scopes))
    existing_codes = set(
        PermissionDefinition.objects.filter(code__in=clean_scopes).values_list("code", flat=True)
    )
    unknown = sorted(set(clean_scopes) - existing_codes)
    if unknown:
        raise ValidationError(f"Unknown permission code(s): {', '.join(unknown)}.")

    if not _is_superadmin_user(user):
        owner_perms = get_effective_permissions(user)
        missing = [code for code in clean_scopes if code not in owner_perms]
        if missing:
            raise PermissionDenied(
                f"User does not hold requested API key scope(s): {', '.join(missing)}."
            )

    if acting_user.pk != user.pk and not _is_superadmin_user(acting_user):
        actor_perms = get_effective_permissions(acting_user)
        missing = [code for code in clean_scopes if code not in actor_perms]
        if missing:
            raise PermissionDenied(
                f"Actor does not hold requested API key scope(s): {', '.join(missing)}."
            )

    with transaction.atomic():
        api_key: APIKey | None = None
        raw_token = ""
        key_hash = ""
        prefix = ""
        for _ in range(_MAX_PREFIX_RETRIES):
            prefix = secrets.token_hex(4)
            secret = secrets.token_urlsafe(32)
            raw_token = f"{_KEY_PREFIX_TAG}{prefix}_{secret}"
            key_hash = _hash_api_key(raw_token)
            try:
                with transaction.atomic():
                    api_key = APIKey.objects.create(
                        user=user,
                        name=clean_name,
                        prefix=prefix,
                        key_hash=key_hash,
                        scopes=clean_scopes,
                        allow_mcp=bool(allow_mcp),
                        expires_at=expires_at,
                    )
                break
            except IntegrityError:
                continue

        if api_key is None:
            raise RuntimeError("Failed to generate a unique API key prefix.")

        _record_audit_if_installed(
            actor=acting_user,
            action="CREATE",
            entity_type="APIKey",
            entity_id=str(api_key.pk),
            changes={
                "name": {"old": None, "new": api_key.name},
                "prefix": {"old": None, "new": prefix},
                "scopes": {"old": None, "new": clean_scopes},
                "allow_mcp": {"old": None, "new": bool(allow_mcp)},
                "key_hash": {"old": None, "new": key_hash},
            },
        )
        return api_key, raw_token


def revoke_api_key(actor: Any, api_key: APIKey, *, reason: str = "") -> APIKey:
    """Revoke an APIKey idempotently."""
    _require_active_actor(actor)
    can_manage_all = has_permission(actor, "apikeys.manage_all")
    is_owner = api_key.user_id == actor.pk and has_permission(actor, "apikeys.manage_own")
    if not (can_manage_all or is_owner):
        raise PermissionDenied("You do not have permission to revoke this API key.")
    if (
        can_manage_all
        and api_key.user_id != actor.pk
        and _is_admin_target(api_key.user)
        and not _is_superadmin_user(actor)
    ):
        raise PermissionDenied("Only administrators may revoke API keys for admin users.")

    with transaction.atomic():
        locked = APIKey.objects.select_for_update().get(pk=api_key.pk)
        if locked.revoked_at is not None:
            return locked
        now = timezone.now()
        locked.revoked_at = now
        locked.save(update_fields=["revoked_at"])
        _record_audit_if_installed(
            actor=actor,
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
    if not has_permission(actor, "roles.manage"):
        raise PermissionDenied("Permission roles.manage is required to create roles.")

    clean_perms = _validate_non_escalation_permissions(actor, permissions or {})

    with transaction.atomic():
        role = Role(
            slug=slug,
            name=name,
            description=description,
            is_system=False,
            is_superadmin=False,
            require_2fa=bool(require_2fa),
            created_by=actor,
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
            actor=actor,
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
    if not has_permission(actor, "roles.manage"):
        raise PermissionDenied("Permission roles.manage is required to update roles.")

    clean_perms = _validate_non_escalation_permissions(actor, permissions)

    with transaction.atomic():
        locked_role = Role.objects.select_for_update().get(pk=role.pk)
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
        if require_2fa is not None and bool(require_2fa) != locked_role.require_2fa:
            changes["require_2fa"] = {"old": locked_role.require_2fa, "new": bool(require_2fa)}
            locked_role.require_2fa = bool(require_2fa)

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

        _record_audit_if_installed(
            actor=actor,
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
    if not has_permission(actor, "roles.manage"):
        raise PermissionDenied("Permission roles.manage is required to delete roles.")

    with transaction.atomic():
        if reassign_to is not None:
            if reassign_to.pk == role.pk:
                raise ValidationError("reassign_to must be a different role.")
            lock_ids = sorted({role.pk, reassign_to.pk})
            locked_map = {
                r.pk: r
                for r in Role.objects.select_for_update().filter(pk__in=lock_ids).order_by("pk")
            }
            locked_role = locked_map[role.pk]
            locked_target = locked_map[reassign_to.pk]
        else:
            locked_role = Role.objects.select_for_update().get(pk=role.pk)
            locked_target = None

        if locked_role.is_system or locked_role.is_superadmin:
            raise PermissionDenied("Built-in system roles cannot be deleted.")

        _require_change_reason_if_enabled(reason, "custom role deletion")

        if (
            locked_target is not None
            and locked_target.is_superadmin
            and not _is_superadmin_user(actor)
        ):
            raise PermissionDenied("Only administrators may reassign users to the admin role.")

        affected_users = list(locked_role.users.all())
        affected_count = len(affected_users)
        if locked_target is not None and affected_users:
            locked_target.users.add(*affected_users)

        old_pk = str(locked_role.pk)
        old_slug = locked_role.slug
        # Let PROTECT FKs (OIDCGroupRoleMapping, SecurityPolicy) raise ProtectedError.
        locked_role.delete()

        _record_audit_if_installed(
            actor=actor,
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
    if not has_permission(actor, "security.sso_manage"):
        raise PermissionDenied("Permission security.sso_manage is required.")

    with transaction.atomic():
        existing = (
            SSOProviderConfig.objects.select_for_update().filter(provider_id=provider_id).first()
        )
        if existing is None:
            if not isinstance(client_secret, str) or not client_secret:
                raise ValidationError("client_secret is required when creating an SSO provider.")
            cfg = SSOProviderConfig(
                provider_id=provider_id,
                name=name,
                issuer_url=issuer_url,
                client_id=client_id,
                client_secret=client_secret,
                group_claim=group_claim,
                sync_roles_on_login=bool(sync_roles_on_login),
                is_enabled=bool(is_enabled),
            )
            cfg.full_clean()
            cfg.save()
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
            action = "CREATE"
        else:
            changes = {}
            for field_name, new_val in (
                ("name", name),
                ("issuer_url", issuer_url),
                ("client_id", client_id),
                ("group_claim", group_claim),
                ("sync_roles_on_login", bool(sync_roles_on_login)),
                ("is_enabled", bool(is_enabled)),
            ):
                old_val = getattr(existing, field_name)
                if old_val != new_val:
                    changes[field_name] = {"old": old_val, "new": new_val}
                    setattr(existing, field_name, new_val)
            if isinstance(client_secret, str) and client_secret != "":
                existing.client_secret = client_secret
                changes["client_secret"] = {"old": "[REDACTED]", "new": "[REDACTED]"}
            existing.full_clean()
            existing.save()
            cfg = existing
            action = "UPDATE"

        _record_audit_if_installed(
            actor=actor,
            action=action,
            entity_type="SSOProviderConfig",
            entity_id=str(cfg.pk),
            changes=changes,
            reason=reason,
        )
        return cfg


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
    if not has_permission(actor, "security.group_mapping_manage"):
        raise PermissionDenied("Permission security.group_mapping_manage is required.")

    if role is None and not role_slug:
        raise ValidationError("Either role or role_slug must be provided.")
    if role is not None and role_slug is not None and role.slug != role_slug:
        raise ValidationError("role and role_slug refer to different roles.")
    if role is not None:
        target_role = role
    else:
        try:
            target_role = Role.objects.get(slug=role_slug)
        except Role.DoesNotExist as exc:
            raise ValidationError(f"Unknown role slug: {role_slug!r}.") from exc

    if target_role.is_superadmin and not _is_superadmin_user(actor):
        raise PermissionDenied("Only administrators may map OIDC groups to the admin role.")

    if not isinstance(group_name, str) or not group_name.strip():
        raise ValidationError("group_name must not be blank.")
    clean_group_name = group_name.strip()

    with transaction.atomic():
        mapping, created = OIDCGroupRoleMapping.objects.update_or_create(
            provider=provider,
            group_name=clean_group_name,
            role=target_role,
            defaults={
                "default_lab": default_lab,
                "priority": priority,
            },
        )
        mapping.full_clean()
        mapping.save()

        _record_audit_if_installed(
            actor=actor,
            action="CREATE" if created else "UPDATE",
            entity_type="OIDCGroupRoleMapping",
            entity_id=str(mapping.pk),
            changes={
                "provider_id": {"old": None, "new": provider.provider_id},
                "group_name": {"old": None, "new": clean_group_name},
                "role": {"old": None, "new": target_role.slug},
                "default_lab": {
                    "old": None,
                    "new": default_lab.slug if default_lab is not None else None,
                },
                "priority": {"old": None, "new": priority},
            },
            reason=reason,
        )
        return mapping


def update_security_policy(
    actor: Any,
    *,
    session_timeout_minutes: int | None = None,
    require_change_reason_for_critical_edits: bool | None = None,
    default_new_user_role: Role | None = None,
    reason: str = "",
) -> SecurityPolicy:
    """Update the singleton SecurityPolicy(pk=1) with strict timeout validation."""
    _require_active_actor(actor)
    if not has_permission(actor, "security.policy_manage"):
        raise PermissionDenied("Permission security.policy_manage is required.")

    if session_timeout_minutes is not None:
        if (
            isinstance(session_timeout_minutes, bool)
            or not isinstance(session_timeout_minutes, int)
            or session_timeout_minutes < 1
        ):
            raise ValidationError("session_timeout_minutes must be an integer >= 1.")

    if default_new_user_role is not None and (
        not isinstance(default_new_user_role, Role) or default_new_user_role.pk is None
    ):
        raise ValidationError("default_new_user_role must be a saved Role instance.")

    with transaction.atomic():
        policy = (
            SecurityPolicy.objects.select_for_update()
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

        if require_change_reason_for_critical_edits is not None:
            new_flag = bool(require_change_reason_for_critical_edits)
            if new_flag != policy.require_change_reason_for_critical_edits:
                changes["require_change_reason_for_critical_edits"] = {
                    "old": policy.require_change_reason_for_critical_edits,
                    "new": new_flag,
                }
                policy.require_change_reason_for_critical_edits = new_flag
                update_fields.append("require_change_reason_for_critical_edits")

        if (
            default_new_user_role is not None
            and default_new_user_role.pk != policy.default_new_user_role_id
        ):
            changes["default_new_user_role"] = {
                "old": policy.default_new_user_role.slug,
                "new": default_new_user_role.slug,
            }
            policy.default_new_user_role = default_new_user_role
            update_fields.append("default_new_user_role")

        if update_fields:
            policy.full_clean()
            policy.save(update_fields=update_fields)

        _record_audit_if_installed(
            actor=actor,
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
    """Create a user account enforcing users.manage scope and admin non-escalation."""
    _require_active_actor(actor)
    if not has_permission(actor, "users.manage"):
        raise PermissionDenied("Permission users.manage is required to create users.")

    role_list = list(roles) if roles is not None else None
    lab_list = list(labs) if labs is not None else None
    actor_is_superadmin = _is_superadmin_user(actor)

    if role_list is not None and not actor_is_superadmin:
        if any(r.is_superadmin for r in role_list):
            raise PermissionDenied("Only administrators may assign the admin role.")

    if lab_list is not None and not actor_is_superadmin:
        for lab in lab_list:
            if not has_permission(actor, "users.manage", lab):
                raise PermissionDenied(f"You cannot assign users to lab {lab.slug!r}.")

    with transaction.atomic():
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
            is_active=bool(is_active),
        )
        if role_list is not None:
            user.roles.set(role_list)
        if lab_list is not None:
            user.labs.set(lab_list)
        clear_permission_cache(user)

        _record_audit_if_installed(
            actor=actor,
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
    """Update user profile, status, roles, and labs with non-escalation and last-admin guard."""
    _require_active_actor(actor)
    if not has_permission(actor, "users.manage", target_user):
        raise PermissionDenied("You do not have permission to manage this user.")

    role_list = list(roles) if roles is not None else None
    lab_list = list(labs) if labs is not None else None
    actor_is_superadmin = _is_superadmin_user(actor)

    with transaction.atomic():
        # Lock superadmin Role row before reading/locking admin users to prevent races.
        list(Role.objects.select_for_update().filter(is_superadmin=True).order_by("pk"))
        locked_target = User.objects.select_for_update().get(pk=target_user.pk)
        target_was_admin = _is_admin_target(locked_target)

        if target_was_admin and not actor_is_superadmin:
            raise PermissionDenied("Only administrators may modify admin accounts.")
        if role_list is not None and not actor_is_superadmin:
            if any(r.is_superadmin for r in role_list):
                raise PermissionDenied("Only administrators may assign the admin role.")
        if lab_list is not None and not actor_is_superadmin:
            for lab in lab_list:
                if not has_permission(actor, "users.manage", lab):
                    raise PermissionDenied(f"You cannot assign users to lab {lab.slug!r}.")

        deactivating = is_active is False and locked_target.is_active
        stripping_admin = (
            target_was_admin
            and role_list is not None
            and not any(r.is_superadmin for r in role_list)
        )
        if locked_target.is_active and target_was_admin and (deactivating or stripping_admin):
            _lock_and_check_last_admin({locked_target.pk})

        changes: dict[str, Any] = {}
        if email is not None:
            normalized_email = User.objects._normalize_email_address(email)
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

        if is_active is not None:
            new_active = bool(is_active)
            if new_active != locked_target.is_active:
                changes["is_active"] = {"old": locked_target.is_active, "new": new_active}
                locked_target.is_active = new_active

        locked_target.full_clean()
        locked_target.save()

        action = "UPDATE"
        if role_list is not None:
            old_roles = sorted(locked_target.roles.values_list("slug", flat=True))
            locked_target.roles.set(role_list)
            new_roles = sorted(r.slug for r in role_list)
            if old_roles != new_roles:
                changes["roles"] = {"old": old_roles, "new": new_roles}
                action = "ROLE_CHANGE"
        if lab_list is not None:
            old_labs = sorted(locked_target.labs.values_list("slug", flat=True))
            locked_target.labs.set(lab_list)
            new_labs = sorted(lab.slug for lab in lab_list)
            if old_labs != new_labs:
                changes["labs"] = {"old": old_labs, "new": new_labs}

        clear_permission_cache(locked_target)
        clear_permission_cache(target_user)

        _record_audit_if_installed(
            actor=actor,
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
    """Reset password and/or MFA authenticators for target_user with admin protection."""
    _require_active_actor(actor)
    if not has_permission(actor, "users.reset_auth", target_user):
        raise PermissionDenied("Permission users.reset_auth is required.")

    with transaction.atomic():
        locked_target = User.objects.select_for_update().get(pk=target_user.pk)
        if _is_admin_target(locked_target) and not _is_superadmin_user(actor):
            raise PermissionDenied("Only administrators may reset authentication for admin users.")

        changes: dict[str, Any] = {}
        if new_password is not None:
            if not isinstance(new_password, str) or not new_password.strip():
                raise ValidationError("new_password must be a non-empty string.")
            locked_target.set_password(new_password)
            locked_target.save(update_fields=["password"])
            changes["password"] = {"old": "[REDACTED]", "new": "[REDACTED]"}

        if reset_2fa:
            from allauth.mfa.models import Authenticator

            deleted_count, _ = Authenticator.objects.filter(user=locked_target).delete()
            changes["mfa_reset"] = {"old": deleted_count, "new": 0}

        _record_audit_if_installed(
            actor=actor,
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
    if not has_permission(actor, "labs.manage"):
        raise PermissionDenied("Permission labs.manage is required.")

    with transaction.atomic():
        if lab is None:
            instance = Lab(
                slug=slug,
                name=name,
                description=description,
                is_active=bool(is_active),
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
            instance = Lab.objects.select_for_update().get(pk=lab.pk)
            changes = {}
            for field_name, new_val in (
                ("slug", slug),
                ("name", name),
                ("description", description),
                ("is_active", bool(is_active)),
            ):
                old_val = getattr(instance, field_name)
                if old_val != new_val:
                    changes[field_name] = {"old": old_val, "new": new_val}
                    setattr(instance, field_name, new_val)
            instance.full_clean()
            instance.save()
            action = "UPDATE"

        _record_audit_if_installed(
            actor=actor,
            action=action,
            entity_type="Lab",
            entity_id=str(instance.pk),
            changes=changes,
            reason=reason,
        )
        return instance
