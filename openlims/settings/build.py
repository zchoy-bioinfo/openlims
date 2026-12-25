"""Build-time settings solely for `python manage.py collectstatic --noinput`.

WARNING: NEVER use this module at runtime. It injects a non-live PostgreSQL URL
and a non-secret placeholder Fernet key purely so `base.py` can load during
container image builds without live database credentials or encryption keys.
"""

import base64
import os

os.environ.setdefault("DATABASE_URL", "postgres://build:build@localhost:5432/openlims")

from .base import *  # noqa: E402, F403

DEBUG = False
SECRET_KEY = "build-time-only-placeholder-key-never-use-at-runtime"  # noqa: S105
# Non-secret 32-byte placeholder key for build-time static asset collection only.
OPENLIMS_ENCRYPTION_KEYS = [
    base64.urlsafe_b64encode(b"openlims-build-only-placeholder!").decode("ascii")
]
ALLOWED_HOSTS = ["localhost"]
