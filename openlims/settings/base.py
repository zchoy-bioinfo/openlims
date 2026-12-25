"""Base Django settings for OpenLIMS (Phase 1)."""

from __future__ import annotations

import base64
import binascii
import importlib.util
import os
import re
from pathlib import Path

import dj_database_url
from cryptography.fernet import Fernet
from django.core.exceptions import ImproperlyConfigured

BASE_DIR = Path(__file__).resolve().parent.parent.parent

_FERNET_KEY_RE = re.compile(r"[A-Za-z0-9_-]{43}=")
_POSITIVE_INT_RE = re.compile(r"[0-9]+")


def _env_list(name: str, default: str = "") -> list[str]:
    """Parse a comma-separated environment variable into stripped non-empty items."""
    raw = os.environ.get(name, default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def _env_optional_positive_int(name: str) -> int | None:
    """Parse an optional strictly decimal positive integer env var (>= 1)."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    if not _POSITIVE_INT_RE.fullmatch(raw):
        raise ImproperlyConfigured(f"{name} must be a positive integer.")
    value = int(raw, 10)
    if value < 1:
        raise ImproperlyConfigured(f"{name} must be >= 1.")
    return value


def parse_encryption_keys(raw: str) -> list[str]:
    """Parse comma-separated Fernet keys, rejecting blank entries when non-empty."""
    if not raw.strip():
        return []
    parts = [item.strip() for item in raw.split(",")]
    if any(not part for part in parts):
        raise ImproperlyConfigured(
            "OPENLIMS_ENCRYPTION_KEYS must not contain empty comma-separated entries."
        )
    return parts


def validate_fernet_keys(keys: list[str]) -> list[str]:
    """Validate that at least one canonical 32-byte URL-safe base64 Fernet key is configured."""
    if not keys:
        raise ImproperlyConfigured(
            "OPENLIMS_ENCRYPTION_KEYS must define at least one valid Fernet key."
        )
    for key in keys:
        if not isinstance(key, str) or _FERNET_KEY_RE.fullmatch(key) is None:
            raise ImproperlyConfigured(
                "OPENLIMS_ENCRYPTION_KEYS contains an invalid 32-byte URL-safe base64 Fernet key."
            )
        try:
            key_bytes = key.encode("ascii")
            raw = base64.urlsafe_b64decode(key_bytes)
            if len(raw) != 32 or base64.urlsafe_b64encode(raw).decode("ascii") != key:
                raise ValueError("Non-canonical Fernet key encoding.")
            Fernet(key_bytes)
        except (ValueError, TypeError, binascii.Error, UnicodeEncodeError) as exc:
            raise ImproperlyConfigured(
                "OPENLIMS_ENCRYPTION_KEYS contains an invalid 32-byte URL-safe base64 Fernet key."
            ) from exc
    return keys


# Security defaults (overridden explicitly in development/test/build/production modules)
SECRET_KEY = os.environ.get("SECRET_KEY", "")
DEBUG = False
ALLOWED_HOSTS: list[str] = _env_list("OPENLIMS_ALLOWED_HOSTS") or _env_list("ALLOWED_HOSTS")
CSRF_TRUSTED_ORIGINS: list[str] = _env_list("OPENLIMS_CSRF_TRUSTED_ORIGINS")

# Application definition (Phase 1)
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.humanize",
    "csp",
    "allauth",
    "allauth.account",
    "allauth.socialaccount",
    "allauth.socialaccount.providers.openid_connect",
    "allauth.mfa",
    "apps.core",
    "apps.accounts",
    "apps.audit",
    "apps.ui",
]

# Exact middleware order mandated by implementation_plan.md
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "allauth.account.middleware.AccountMiddleware",
    "apps.accounts.middleware.RequestContextMiddleware",
    "apps.accounts.middleware.Enforce2FAMiddleware",
    "csp.middleware.CSPMiddleware",
]

ROOT_URLCONF = "openlims.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "openlims.wsgi.application"
ASGI_APPLICATION = "openlims.asgi.application"

# Database: strictly PostgreSQL 16 (no SQLite fallback)
DATABASES = {
    "default": dj_database_url.config(
        env="DATABASE_URL",
        conn_max_age=0,
        conn_health_checks=True,
    )
}
if DATABASES["default"].get("ENGINE") != "django.db.backends.postgresql":
    raise ImproperlyConfigured(
        "OpenLIMS requires PostgreSQL ('django.db.backends.postgresql'); "
        "set DATABASE_URL to a postgres:// connection string."
    )

_db_pool_max_size = _env_optional_positive_int("OPENLIMS_DB_POOL_MAX_SIZE")
if _db_pool_max_size is not None:
    if importlib.util.find_spec("psycopg_pool") is None:
        raise ImproperlyConfigured(
            "OPENLIMS_DB_POOL_MAX_SIZE requires psycopg_pool (install psycopg[binary,pool])."
        )
    DATABASES["default"].setdefault("OPTIONS", {})["pool"] = {
        "min_size": 1,
        "max_size": _db_pool_max_size,
    }

# Custom email-only user model
AUTH_USER_MODEL = "accounts.User"

# Password hashing & validation
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.Argon2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",
    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",
    "django.contrib.auth.hashers.ScryptPasswordHasher",
]

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

# Session, CSRF, and frame security defaults
CSRF_COOKIE_HTTPONLY = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
X_FRAME_OPTIONS = "DENY"
SESSION_SAVE_EVERY_REQUEST = True

# Content Security Policy (django-csp>=4.0 dict format)
CONTENT_SECURITY_POLICY = {
    "DIRECTIVES": {
        "default-src": ["'self'"],
        "script-src": ["'self'"],
        "style-src": ["'self'", "'unsafe-inline'"],
        "img-src": ["'self'", "data:", "blob:"],
        "connect-src": ["'self'"],
    }
}

# django-allauth >= 65 configuration
AUTHENTICATION_BACKENDS = [
    "django.contrib.auth.backends.ModelBackend",
    "allauth.account.auth_backends.AuthenticationBackend",
]
ACCOUNT_USER_MODEL_USERNAME_FIELD = None
ACCOUNT_LOGIN_METHODS = {"email"}
ACCOUNT_SIGNUP_FIELDS = ["email*"]
ACCOUNT_EMAIL_VERIFICATION = "optional"
MFA_SUPPORTED_TYPES = ["totp", "recovery_codes", "webauthn"]
ACCOUNT_ADAPTER = "apps.accounts.adapters.OpenLIMSAccountAdapter"
SOCIALACCOUNT_ADAPTER = "apps.accounts.adapters.OpenLIMSSocialAccountAdapter"
LOGIN_REDIRECT_URL = "/"
ACCOUNT_LOGOUT_REDIRECT_URL = "/accounts/login/"

# Database-backed cache for TOTP 90s replay tracking across workers (Resolution #1)
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.db.DatabaseCache",
        "LOCATION": "django_cache_table",
    }
}

# Internationalization
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

# Static and media storage
STATIC_URL = "/static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"

GCS_BUCKET_NAME = os.environ.get("GCS_BUCKET_NAME", "").strip()
MEDIA_ROOT = os.environ.get("OPENLIMS_MEDIA_ROOT", "").strip() or "/data/media"
MEDIA_URL = "/media/"

if GCS_BUCKET_NAME:
    GS_BUCKET_NAME = GCS_BUCKET_NAME
    _DEFAULT_STORAGE = {"BACKEND": "storages.backends.gcloud.GoogleCloudStorage"}
else:
    _DEFAULT_STORAGE = {"BACKEND": "django.core.files.storage.FileSystemStorage"}

STORAGES = {
    "default": _DEFAULT_STORAGE,
    "staticfiles": {
        "BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage",
    },
}

# Upload bounds and allowlists
OPENLIMS_MAX_UPLOAD_BYTES = _env_optional_positive_int("OPENLIMS_MAX_UPLOAD_BYTES") or 26214400
OPENLIMS_MAX_LAB_STORAGE_BYTES = (
    _env_optional_positive_int("OPENLIMS_MAX_LAB_STORAGE_BYTES") or 10737418240
)
if OPENLIMS_MAX_UPLOAD_BYTES > OPENLIMS_MAX_LAB_STORAGE_BYTES:
    raise ImproperlyConfigured(
        "OPENLIMS_MAX_UPLOAD_BYTES must not exceed OPENLIMS_MAX_LAB_STORAGE_BYTES."
    )
OPENLIMS_ALLOWED_UPLOAD_EXTENSIONS = {
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".csv",
    ".tsv",
    ".txt",
    ".md",
    ".json",
    ".xlsx",
    ".docx",
    ".html",
}
OPENLIMS_ALLOWED_UPLOAD_MIME_TYPES = {
    "application/pdf",
    "image/png",
    "image/jpeg",
    "text/csv",
    "text/tab-separated-values",
    "text/plain",
    "text/markdown",
    "application/json",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "text/html",
}

# Fernet multi-key ring (index 0 encrypts new writes; all keys decrypt)
OPENLIMS_ENCRYPTION_KEYS = parse_encryption_keys(os.environ.get("OPENLIMS_ENCRYPTION_KEYS", ""))

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
