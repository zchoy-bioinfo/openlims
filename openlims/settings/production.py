"""Production Django settings for OpenLIMS."""

from __future__ import annotations

import json
import logging
import os
from datetime import UTC, datetime

from django.core.exceptions import ImproperlyConfigured

from .base import *  # noqa: F403
from .base import OPENLIMS_ENCRYPTION_KEYS, _env_list, validate_fernet_keys

DEBUG = False

SECRET_KEY = os.environ.get("SECRET_KEY", "").strip()
if not SECRET_KEY:
    raise ImproperlyConfigured("SECRET_KEY environment variable is required in production.")
if len(SECRET_KEY) < 50:
    raise ImproperlyConfigured("SECRET_KEY must be at least 50 characters long in production.")
if SECRET_KEY.startswith("django-insecure-"):
    raise ImproperlyConfigured(
        "SECRET_KEY must not use a 'django-insecure-' development key in production."
    )

OPENLIMS_ENCRYPTION_KEYS = validate_fernet_keys(OPENLIMS_ENCRYPTION_KEYS)

ALLOWED_HOSTS = _env_list("OPENLIMS_ALLOWED_HOSTS") or _env_list("ALLOWED_HOSTS")
if not ALLOWED_HOSTS:
    raise ImproperlyConfigured(
        "OPENLIMS_ALLOWED_HOSTS (or ALLOWED_HOSTS) must define at least one host in production."
    )
if "*" in ALLOWED_HOSTS:
    raise ImproperlyConfigured("Wildcard '*' is not permitted in ALLOWED_HOSTS when DEBUG=False.")
CSRF_TRUSTED_ORIGINS = _env_list("OPENLIMS_CSRF_TRUSTED_ORIGINS")

# HTTPS / transport hardening
SECURE_SSL_REDIRECT = True
SECURE_REDIRECT_EXEMPT = [r"^healthz\Z", r"^readyz\Z"]
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

_VALID_LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
_log_level = os.environ.get("OPENLIMS_LOG_LEVEL", "").strip().upper() or "INFO"
if _log_level not in _VALID_LOG_LEVELS:
    raise ImproperlyConfigured(
        f"OPENLIMS_LOG_LEVEL must be one of {', '.join(sorted(_VALID_LOG_LEVELS))}."
    )


class JSONFormatter(logging.Formatter):
    """Structured JSON log formatter suitable for container stdout ingestion."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=True)


LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "json": {
            "()": JSONFormatter,
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "json",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": _log_level,
    },
}
