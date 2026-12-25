"""ASGI entrypoint for OpenLIMS (Phase 1)."""

import os

from django.core.asgi import get_asgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "openlims.settings.production")

application = get_asgi_application()
