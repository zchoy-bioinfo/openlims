"""Custom email-only user manager for OpenLIMS."""

from __future__ import annotations

from typing import Any

from django.apps import apps
from django.contrib.auth.base_user import BaseUserManager
from django.db import transaction


class OpenLIMSUserManager(BaseUserManager):
    """Manager for email-only OpenLIMS User accounts (no username field)."""

    use_in_migrations = False

    def _normalize_email_address(self, email: str) -> str:
        """Validate and normalize an email address to lowercase stripped form."""
        if not isinstance(email, str) or not email.strip():
            raise ValueError("The email field must be set.")
        if "\r" in email or "\n" in email:
            raise ValueError("The email field must not contain newline characters.")
        return self.normalize_email(email.strip()).strip().lower()

    def create_user(
        self,
        email: str,
        password: str | None = None,
        **extra_fields: Any,
    ) -> Any:
        """Create a standard user and attach default role and default lab if seeded."""
        extra_fields.setdefault("is_staff", False)
        extra_fields.setdefault("is_superuser", False)
        normalized_email = self._normalize_email_address(email)

        user = self.model(email=normalized_email, **extra_fields)
        if password is not None and password != "":
            if not isinstance(password, str) or not password.strip():
                raise ValueError("Password must not be whitespace-only.")
            user.set_password(password)
        else:
            user.set_unusable_password()

        with transaction.atomic(using=self._db):
            user.save(using=self._db)

            policy_model = apps.get_model("accounts", "SecurityPolicy")
            role_model = apps.get_model("accounts", "Role")
            lab_model = apps.get_model("accounts", "Lab")

            policy = (
                policy_model.objects.using(self._db)
                .select_related("default_new_user_role")
                .filter(pk=1)
                .first()
            )
            default_role = (
                policy.default_new_user_role
                if policy is not None
                else role_model.objects.using(self._db).filter(slug="lab_member").first()
            )
            if default_role is not None:
                user.roles.add(default_role)

            default_lab = lab_model.objects.using(self._db).filter(slug="default").first()
            if default_lab is not None:
                user.labs.add(default_lab)

        return user

    def create_superuser(
        self,
        email: str,
        password: str | None = None,
        **extra_fields: Any,
    ) -> Any:
        """Create an administrator superuser and ensure admin role + default lab exist."""
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)

        if extra_fields.get("is_staff") is not True:
            raise ValueError("Superuser must have is_staff=True.")
        if extra_fields.get("is_superuser") is not True:
            raise ValueError("Superuser must have is_superuser=True.")

        normalized_email = self._normalize_email_address(email)
        if not isinstance(password, str) or not password.strip():
            raise ValueError("Superuser must have a non-empty password.")

        user = self.model(email=normalized_email, **extra_fields)
        user.set_password(password)

        with transaction.atomic(using=self._db):
            user.save(using=self._db)

            role_model = apps.get_model("accounts", "Role")
            lab_model = apps.get_model("accounts", "Lab")

            admin_role, _ = role_model.objects.using(self._db).get_or_create(
                slug="admin",
                defaults={
                    "name": "Administrator",
                    "is_system": True,
                    "is_superadmin": True,
                    "require_2fa": True,
                },
            )
            default_lab, _ = lab_model.objects.using(self._db).get_or_create(
                slug="default",
                defaults={
                    "name": "Default Lab",
                    "is_active": True,
                },
            )
            user.roles.add(admin_role)
            user.labs.add(default_lab)

        return user
