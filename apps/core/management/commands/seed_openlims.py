"""Idempotent core seed command for OpenLIMS (labs, roles, permissions, security policy)."""

from __future__ import annotations

from typing import Any

from django.apps import apps
from django.core.management.base import BaseCommand
from django.db import transaction

# (slug, name, is_superadmin, require_2fa)
SYSTEM_ROLES: tuple[tuple[str, str, bool, bool], ...] = (
    ("admin", "Administrator", True, True),
    ("it_support", "IT Support", False, True),
    ("lab_manager", "Lab Manager", False, False),
    ("supervisor", "Supervisor", False, False),
    ("lab_member", "Lab Member", False, False),
)

# Canonical 44 Phase 1 core permissions: (code, category, label, is_sensitive)
CORE_PERMISSIONS: tuple[tuple[str, str, str, bool], ...] = (
    ("roles.view", "Users & Roles", "View Roles", False),
    ("roles.manage", "Users & Roles", "Manage Roles", True),
    ("labs.view", "Users & Roles", "View Labs", False),
    ("labs.manage", "Users & Roles", "Manage Labs", True),
    ("users.view", "Users & Roles", "View Users", False),
    ("users.manage", "Users & Roles", "Manage Users", True),
    ("users.reset_auth", "Users & Roles", "Reset User Authentication", True),
    ("security.view", "Security", "View Security Settings", False),
    ("security.sso_manage", "Security", "Manage SSO Providers", True),
    ("security.group_mapping_manage", "Security", "Manage OIDC Group Mappings", True),
    ("security.policy_manage", "Security", "Manage Security Policy", True),
    ("plugins.view", "Plugins", "View Plugins", False),
    ("plugins.configure", "Plugins", "Configure Plugins", True),
    ("plugins.install", "Plugins", "Install or Uninstall Plugins", True),
    ("schemas.view", "Schemas", "View Schemas", False),
    ("schemas.manage", "Schemas", "Manage Schemas", False),
    ("schemas.migrate", "Schemas", "Migrate Schema Data", True),
    ("specimens.view", "Specimens", "View Specimens", False),
    ("specimens.create", "Specimens", "Create Specimens", False),
    ("specimens.edit", "Specimens", "Edit Specimens", False),
    ("specimens.dispose", "Specimens", "Dispose Specimens", True),
    ("reagents.view", "Reagents", "View Reagents", False),
    ("reagents.create", "Reagents", "Create Reagents", False),
    ("reagents.edit", "Reagents", "Edit Reagents", False),
    ("reagents.consume", "Reagents", "Consume Reagents", False),
    ("reagents.adjust", "Reagents", "Adjust Reagent Quantities", True),
    ("equipment.view", "Equipment", "View Equipment", False),
    ("equipment.manage", "Equipment", "Manage Equipment", False),
    ("equipment.log", "Equipment", "Log Equipment Usage", False),
    ("eln.view", "ELN", "View ELN Entries", False),
    ("eln.create", "ELN", "Create ELN Entries", False),
    ("eln.edit", "ELN", "Edit ELN Entries", False),
    ("eln.sign", "ELN", "Sign ELN Entries", True),
    ("audit.view", "Audit", "View Audit Trail", False),
    ("audit.view_system", "Audit", "View System Audit Trail", False),
    ("audit.verify", "Audit", "Verify Audit Chain", False),
    ("audit.export", "Audit", "Export Audit Trail", True),
    ("pipelines.view", "Pipelines", "View Pipelines", False),
    ("pipelines.configure", "Pipelines", "Configure Pipelines", True),
    ("pipelines.run", "Pipelines", "Run Pipelines", False),
    ("reports.upload", "Pipelines", "Upload Analysis Reports", False),
    ("reports.approve", "Pipelines", "Approve Analysis Reports", True),
    ("apikeys.manage_own", "API Keys", "Manage Own API Keys", False),
    ("apikeys.manage_all", "API Keys", "Manage All API Keys", True),
)

# Default role -> permission -> scope grants applied ONLY when a role or permission is new.
DEFAULT_ROLE_PERMISSION_SCOPES: dict[str, dict[str, str]] = {
    "admin": {code: "all" for code, _, _, _ in CORE_PERMISSIONS},
    "it_support": {
        "labs.view": "all",
        "users.view": "all",
        "users.manage": "all",
        "users.reset_auth": "all",
        "security.view": "all",
        "security.group_mapping_manage": "all",
        "plugins.view": "all",
        "schemas.view": "all",
        "schemas.manage": "all",
        "schemas.migrate": "all",
        "specimens.view": "all",
        "reagents.view": "all",
        "equipment.view": "all",
        "eln.view": "all",
        "audit.view_system": "all",
        "pipelines.view": "all",
        "apikeys.manage_own": "own",
    },
    "lab_manager": {
        "labs.view": "lab",
        "users.view": "lab",
        "users.manage": "lab",
        "security.view": "all",
        "plugins.view": "all",
        "schemas.view": "all",
        "specimens.view": "lab",
        "specimens.create": "lab",
        "specimens.edit": "lab",
        "specimens.dispose": "lab",
        "reagents.view": "lab",
        "reagents.create": "lab",
        "reagents.edit": "lab",
        "reagents.consume": "lab",
        "reagents.adjust": "lab",
        "equipment.view": "lab",
        "equipment.manage": "lab",
        "equipment.log": "lab",
        "eln.view": "lab",
        "eln.create": "lab",
        "eln.edit": "lab",
        "eln.sign": "lab",
        "audit.view": "lab",
        "audit.verify": "lab",
        "audit.export": "lab",
        "pipelines.view": "lab",
        "pipelines.configure": "lab",
        "pipelines.run": "lab",
        "reports.upload": "lab",
        "reports.approve": "lab",
        "apikeys.manage_own": "own",
    },
    "supervisor": {
        "labs.view": "lab",
        "users.view": "lab",
        "schemas.view": "all",
        "specimens.view": "lab",
        "specimens.create": "lab",
        "specimens.edit": "lab",
        "specimens.dispose": "lab",
        "reagents.view": "lab",
        "reagents.create": "lab",
        "reagents.edit": "lab",
        "reagents.consume": "lab",
        "reagents.adjust": "lab",
        "equipment.view": "lab",
        "equipment.manage": "lab",
        "equipment.log": "lab",
        "eln.view": "lab",
        "eln.create": "lab",
        "eln.edit": "lab",
        "eln.sign": "lab",
        "audit.view": "lab",
        "audit.verify": "lab",
        "pipelines.view": "lab",
        "pipelines.run": "lab",
        "reports.upload": "lab",
        "reports.approve": "lab",
        "apikeys.manage_own": "own",
    },
    "lab_member": {
        "labs.view": "lab",
        "users.view": "own",
        "schemas.view": "all",
        "specimens.view": "lab",
        "specimens.create": "lab",
        "specimens.edit": "lab",
        "reagents.view": "lab",
        "reagents.create": "lab",
        "reagents.consume": "lab",
        "equipment.view": "lab",
        "equipment.log": "lab",
        "eln.view": "lab",
        "eln.create": "lab",
        "eln.edit": "own",
        "audit.view": "own",
        "pipelines.view": "lab",
        "pipelines.run": "lab",
        "reports.upload": "lab",
        "apikeys.manage_own": "own",
    },
}


def seed_default_lab() -> tuple[Any, bool]:
    """Ensure the default Lab exists without overwriting customized fields."""
    lab_model = apps.get_model("accounts", "Lab")
    return lab_model.objects.get_or_create(
        slug="default",
        defaults={"name": "Default Lab", "is_active": True},
    )


def seed_default_roles_and_permissions() -> dict[str, int]:
    """Seed the 44 core permissions, 5 system roles, and initial role grants.

    Default RolePermission entries are inserted strictly when either the role or
    permission was newly created on this run, so admin revocations are preserved
    across upgrades and repeated seed executions.
    """
    perm_model = apps.get_model("accounts", "PermissionDefinition")
    role_model = apps.get_model("accounts", "Role")
    role_perm_model = apps.get_model("accounts", "RolePermission")

    permissions_by_code: dict[str, Any] = {}
    created_perm_codes: set[str] = set()
    for code, category, label, is_sensitive in CORE_PERMISSIONS:
        perm, created = perm_model.objects.get_or_create(
            code=code,
            defaults={
                "category": category,
                "label": label,
                "description": "",
                "source_plugin": "",
                "is_sensitive": is_sensitive,
            },
        )
        permissions_by_code[code] = perm
        if created:
            created_perm_codes.add(code)

    roles_by_slug: dict[str, Any] = {}
    created_role_slugs: set[str] = set()
    for slug, name, is_superadmin, require_2fa in SYSTEM_ROLES:
        role, created = role_model.objects.get_or_create(
            slug=slug,
            defaults={
                "name": name,
                "is_system": True,
                "is_superadmin": is_superadmin,
                "require_2fa": require_2fa,
            },
        )
        roles_by_slug[slug] = role
        if created:
            created_role_slugs.add(slug)

    grants_created = 0
    for role_slug, perm_scopes in DEFAULT_ROLE_PERMISSION_SCOPES.items():
        role = roles_by_slug[role_slug]
        role_is_new = role_slug in created_role_slugs
        for perm_code, scope in perm_scopes.items():
            if not role_is_new and perm_code not in created_perm_codes:
                continue
            _, created = role_perm_model.objects.get_or_create(
                role=role,
                permission=permissions_by_code[perm_code],
                defaults={"scope": scope},
            )
            if created:
                grants_created += 1

    return {
        "permissions_created": len(created_perm_codes),
        "roles_created": len(created_role_slugs),
        "grants_created": grants_created,
    }


def seed_security_policy() -> tuple[Any, bool]:
    """Ensure singleton SecurityPolicy(pk=1) exists without overwriting admin edits."""
    policy_model = apps.get_model("accounts", "SecurityPolicy")
    role_model = apps.get_model("accounts", "Role")
    lab_member_role = role_model.objects.get(slug="lab_member")
    return policy_model.objects.get_or_create(
        pk=1,
        defaults={
            "session_timeout_minutes": 480,
            "require_change_reason_for_critical_edits": True,
            "default_new_user_role": lab_member_role,
        },
    )


class Command(BaseCommand):
    help = "Idempotently seed default Lab, 44 core permissions, 5 system roles, and SecurityPolicy."

    def handle(self, *args: Any, **options: Any) -> None:
        with transaction.atomic():
            _, lab_created = seed_default_lab()
            rbac_stats = seed_default_roles_and_permissions()
            _, policy_created = seed_security_policy()

            if apps.is_installed("apps.schemas"):
                self.stdout.write(
                    "Detected apps.schemas; preinstalled schema seeding is wired in Phase 2."
                )
            if apps.is_installed("apps.plugins"):
                self.stdout.write(
                    "Detected apps.plugins; bundled entry-point plugin sync is wired in Phase 4."
                )

        self.stdout.write(
            self.style.SUCCESS(
                "seed_openlims complete: "
                f"lab_created={lab_created}, "
                f"permissions_created={rbac_stats['permissions_created']}, "
                f"roles_created={rbac_stats['roles_created']}, "
                f"grants_created={rbac_stats['grants_created']}, "
                f"policy_created={policy_created}."
            )
        )
