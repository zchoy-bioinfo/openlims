"""Build-time settings solely for `python manage.py collectstatic --noinput`.

WARNING: NEVER use this module at runtime. It injects a non-live PostgreSQL URL
and a non-secret placeholder Fernet key purely so `base.py` can load during
container image builds without live database credentials or encryption keys.
"""

import base64
import os

# Non-secret 32-byte placeholder key for build-time static asset collection only.
_BUILD_PLACEHOLDER_KEY = base64.urlsafe_b64encode(b"openlims-build-only-placeholder!").decode(
    "ascii"
)

os.environ["DATABASE_URL"] = "postgres://build:build@localhost:5432/openlims"
os.environ["OPENLIMS_ENCRYPTION_KEYS"] = _BUILD_PLACEHOLDER_KEY

from .base import *  # noqa: E402, F403

DEBUG = False
SECRET_KEY = "build-time-only-placeholder-key-never-use-at-runtime"  # noqa: S105
OPENLIMS_ENCRYPTION_KEYS = [_BUILD_PLACEHOLDER_KEY]
ALLOWED_HOSTS: list[str] = []
