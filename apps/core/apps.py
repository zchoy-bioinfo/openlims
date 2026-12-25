"""Django app configuration for apps.core."""

from django.apps import AppConfig


class CoreConfig(AppConfig):
    """Configuration for the OpenLIMS core infrastructure application."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.core"
    label = "core"
    verbose_name = "OpenLIMS Core"
