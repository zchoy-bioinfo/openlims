"""WSGI entrypoint for OpenLIMS."""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "openlims.settings.production")

application = get_wsgi_application()
