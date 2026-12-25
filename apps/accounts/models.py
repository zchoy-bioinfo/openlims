"""Database models for OpenLIMS accounts, labs, RBAC, API keys, SSO, and security policy."""

from __future__ import annotations

import uuid

from django.conf import settings
from django.contrib.auth.models import AbstractUser
from django.contrib.postgres.indexes import GinIndex
from django.db import models
from django.db.models.functions import Lower

from apps.accounts.managers import OpenLIMSUserManager
from apps.core.encryption import EncryptedTextField
from apps.core.models import CustomDataMixin


class PermissionScope(models.TextChoices):
    """Data-visibility scope attached to a role permission grant."""

    ALL = "all", "All"
    LAB = "lab", "Lab"
    OWN = "own", "Own"


class Lab(models.Model):
    """Organizational lab unit used for lab-scoped RBAC isolation."""

    slug = models.SlugField(max_length=64, unique=True)
    name = models.CharField(max_length=128)
    description = models.TextField(blank=True, default="")
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name", "slug"]

    def __str__(self) -> str:
        return self.name


class PermissionDefinition(models.Model):
    """Registry entry for a dot-namespaced RBAC permission code."""

    code = models.CharField(max_length=128, unique=True)
    category = models.CharField(max_length=64)
    label = models.CharField(max_length=128)
    description = models.TextField(blank=True, default="")
    source_plugin = models.CharField(max_length=64, blank=True, default="", db_index=True)
    is_sensitive = models.BooleanField(default=False)

    class Meta:
        ordering = ["category", "code"]

    def __str__(self) -> str:
        return self.code


class Role(models.Model):
    """Dynamic RBAC role composed of scoped PermissionDefinition grants."""

    slug = models.SlugField(max_length=64, unique=True)
    name = models.CharField(max_length=128)
    description = models.TextField(blank=True, default="")
    is_system = models.BooleanField(default=False)
    is_superadmin = models.BooleanField(default=False)
    require_2fa = models.BooleanField(default=False)
    permissions = models.ManyToManyField(
        PermissionDefinition,
        through="RolePermission",
        related_name="roles",
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_roles",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name", "slug"]

    def __str__(self) -> str:
        return self.name


class RolePermission(models.Model):
    """Scoped grant linking a Role to a PermissionDefinition."""

    role = models.ForeignKey(
        Role,
        on_delete=models.CASCADE,
        related_name="role_permissions",
    )
    permission = models.ForeignKey(
        PermissionDefinition,
        on_delete=models.CASCADE,
        related_name="role_permissions",
    )
    scope = models.CharField(
        max_length=8,
        choices=PermissionScope.choices,
        default=PermissionScope.ALL,
    )

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["role", "permission"],
                name="role_permission_uniq",
            ),
            models.CheckConstraint(
                condition=models.Q(scope__in=PermissionScope.values),
                name="role_permission_valid_scope",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.role_id}:{self.permission_id}={self.scope}"


class User(CustomDataMixin, AbstractUser):
    """Email-only OpenLIMS user account with multi-role RBAC and lab memberships."""

    username = None
    email = models.EmailField(unique=True)
    roles = models.ManyToManyField(Role, related_name="users", blank=True)
    labs = models.ManyToManyField(Lab, related_name="users", blank=True)
    employee_id = models.CharField(max_length=64, blank=True, default="")
    department = models.CharField(max_length=128, blank=True, default="")
    title = models.CharField(max_length=128, blank=True, default="")
    credentials = models.CharField(max_length=128, blank=True, default="")
    phone = models.CharField(max_length=32, blank=True, default="")
    require_2fa_override = models.BooleanField(null=True, blank=True)
    last_digest_sent_date = models.DateField(null=True, blank=True)

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS: list[str] = []

    objects = OpenLIMSUserManager()

    class Meta(AbstractUser.Meta):
        indexes = [
            GinIndex(fields=["custom_data"], name="user_custom_data_gin"),
        ]
        constraints = [
            models.UniqueConstraint(
                Lower("email"),
                name="user_email_ci_uniq",
            ),
        ]

    def __str__(self) -> str:
        return self.email


class APIKey(models.Model):
    """Scoped API/MCP bearer token storing only its 8-hex prefix and SHA-256 hash."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="api_keys",
    )
    name = models.CharField(max_length=128)
    # Resolution #2: stores ONLY the 8-hex substring (<8-hex-prefix>), not "lims_live_<8-hex>".
    prefix = models.CharField(max_length=16, unique=True, db_index=True)
    key_hash = models.CharField(max_length=64)
    scopes = models.JSONField(default=list)
    allow_mcp = models.BooleanField(default=False)
    expires_at = models.DateTimeField(null=True, blank=True)
    last_used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.name} ({self.prefix})"


class SSOProviderConfig(models.Model):
    """Database-managed OIDC identity provider config with Fernet-encrypted client_secret."""

    provider_id = models.SlugField(max_length=64, unique=True)
    name = models.CharField(max_length=128)
    issuer_url = models.URLField()
    client_id = models.CharField(max_length=255)
    client_secret = EncryptedTextField()
    group_claim = models.CharField(max_length=64, default="groups")
    sync_roles_on_login = models.BooleanField(default=True)
    is_enabled = models.BooleanField(default=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name", "provider_id"]

    def __str__(self) -> str:
        return f"{self.name} ({self.provider_id})"


class OIDCGroupRoleMapping(models.Model):
    """Additive mapping from an IdP group claim value to an OpenLIMS Role and optional Lab."""

    provider = models.ForeignKey(
        SSOProviderConfig,
        on_delete=models.CASCADE,
        related_name="group_mappings",
    )
    group_name = models.CharField(max_length=255)
    role = models.ForeignKey(
        Role,
        on_delete=models.PROTECT,
        related_name="oidc_group_mappings",
    )
    default_lab = models.ForeignKey(
        Lab,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="oidc_group_mappings",
    )
    priority = models.PositiveSmallIntegerField(default=100)

    class Meta:
        ordering = ["priority", "group_name"]
        constraints = [
            models.UniqueConstraint(
                fields=["provider", "group_name", "role"],
                name="oidc_group_role_mapping_uniq",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.provider_id}:{self.group_name}->{self.role_id}"


class SecurityPolicy(models.Model):
    """Singleton global security policy (pk=1 enforced strictly by DB CheckConstraint)."""

    session_timeout_minutes = models.PositiveIntegerField(default=480)
    require_change_reason_for_critical_edits = models.BooleanField(default=True)
    default_new_user_role = models.ForeignKey(
        Role,
        on_delete=models.PROTECT,
        related_name="+",
    )

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=models.Q(id=1),
                name="security_policy_singleton",
            ),
            models.CheckConstraint(
                condition=models.Q(session_timeout_minutes__gte=1),
                name="security_policy_timeout_positive",
            ),
        ]

    def __str__(self) -> str:
        return f"SecurityPolicy (timeout={self.session_timeout_minutes}m)"

    @classmethod
    def load(cls) -> SecurityPolicy:
        """Load the fresh singleton SecurityPolicy(pk=1) row directly from PostgreSQL."""
        return cls.objects.select_related("default_new_user_role").get(pk=1)
