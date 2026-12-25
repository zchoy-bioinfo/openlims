"""App configuration for apps.accounts."""

from django.apps import AppConfig


class AccountsConfig(AppConfig):
    """Django app configuration for OpenLIMS accounts and RBAC."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.accounts"
    label = "accounts"
    verbose_name = "OpenLIMS Accounts"
