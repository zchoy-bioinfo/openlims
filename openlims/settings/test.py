"""Test Django settings for OpenLIMS (PostgreSQL 16 required)."""

import base64
import os

os.environ.setdefault("DATABASE_URL", "postgres://openlims:openlims@localhost:5432/openlims")

from .base import *  # noqa: E402, F403
from .base import OPENLIMS_ENCRYPTION_KEYS, STORAGES, validate_fernet_keys  # noqa: E402

DEBUG = True
SECRET_KEY = (
    os.environ.get("SECRET_KEY", "").strip()
    or "openlims-test-only-insecure-secret-key-do-not-use-in-production"  # noqa: S105
)
ALLOWED_HOSTS = ["*"]

# Provide an explicit non-production dev Fernet key only when DEBUG=True.
if DEBUG and not OPENLIMS_ENCRYPTION_KEYS:
    OPENLIMS_ENCRYPTION_KEYS = [
        base64.urlsafe_b64encode(b"openlims-dev-only-key-32-bytes!!").decode("ascii")
    ]
else:
    OPENLIMS_ENCRYPTION_KEYS = validate_fernet_keys(OPENLIMS_ENCRYPTION_KEYS)

# Avoid requiring a pre-built staticfiles manifest during unit/integration tests.
STORAGES = {
    **STORAGES,
    "staticfiles": {
        "BACKEND": "django.contrib.staticfiles.storage.StaticFilesStorage",
    },
}
