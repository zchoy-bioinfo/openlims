"""Single-process advisory-locked database bootstrap command for OpenLIMS."""

from __future__ import annotations

import math
import os
import time
from typing import Any

import psycopg
from django.apps import apps
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import BaseCommand, CommandError
from django.db import connections, transaction

BOOTSTRAP_ADVISORY_LOCK_ID = 88421001

_ALLOWED_LIBPQ_OPTIONS: frozenset[str] = frozenset(
    {
        "sslmode",
        "sslrootcert",
        "sslcert",
        "sslkey",
        "sslcrl",
        "sslcompression",
        "application_name",
        "options",
        "channel_binding",
        "target_session_attrs",
    }
)


def _parse_wait_seconds() -> int:
    raw = os.environ.get("OPENLIMS_DB_WAIT_SECONDS", "60").strip()
    if not raw:
        return 60
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise CommandError(
            f"OPENLIMS_DB_WAIT_SECONDS must be a non-negative integer, got {raw!r}."
        ) from exc
    if value < 0:
        raise CommandError("OPENLIMS_DB_WAIT_SECONDS must be >= 0.")
    return value


def _build_psycopg_connect_kwargs() -> dict[str, Any]:
    cfg = connections["default"].settings_dict
    kwargs: dict[str, Any] = {}
    if cfg.get("NAME"):
        kwargs["dbname"] = str(cfg["NAME"])
    if cfg.get("USER"):
        kwargs["user"] = str(cfg["USER"])
    if cfg.get("PASSWORD"):
        kwargs["password"] = str(cfg["PASSWORD"])
    if cfg.get("HOST"):
        kwargs["host"] = str(cfg["HOST"])
    if cfg.get("PORT"):
        kwargs["port"] = int(cfg["PORT"])
    raw_options = cfg.get("OPTIONS")
    if isinstance(raw_options, dict):
        for key, value in raw_options.items():
            if key in _ALLOWED_LIBPQ_OPTIONS and value is not None:
                kwargs[key] = value
    return kwargs


def _wait_for_postgres(wait_seconds: int) -> psycopg.Connection[Any]:
    """Wait until PostgreSQL responds to SELECT 1 and return a dedicated autocommit connection."""
    base_kwargs = _build_psycopg_connect_kwargs()
    deadline = time.monotonic() + wait_seconds
    last_error: str = "unknown error"

    while True:
        remaining = deadline - time.monotonic()
        attempt_timeout = max(1, min(5, math.ceil(remaining))) if remaining > 0 else 1
        conn: psycopg.Connection[Any] | None = None
        try:
            conn = psycopg.connect(
                **base_kwargs,
                autocommit=True,
                connect_timeout=attempt_timeout,
            )
            conn.execute("SELECT 1").fetchone()
            return conn
        except (psycopg.Error, OSError) as exc:
            last_error = type(exc).__name__
            if conn is not None:
                try:
                    conn.close()
                except (psycopg.Error, OSError):
                    pass
            now = time.monotonic()
            if now >= deadline:
                raise CommandError(
                    f"PostgreSQL was not ready within {wait_seconds}s ({last_error})."
                ) from exc
            time.sleep(min(1.0, max(0.05, deadline - now)))


class Command(BaseCommand):
    help = (
        "Wait for PostgreSQL, acquire advisory lock 88421001, run migrations, "
        "create cache table, seed defaults, and optionally create initial admin superuser."
    )

    def handle(self, *args: Any, **options: Any) -> None:
        wait_seconds = _parse_wait_seconds()
        # Hold the session-level advisory lock on a dedicated standalone psycopg connection
        # so Django's CONN_MAX_AGE=0 never replaces the connection and drops the lock mid-run.
        lock_conn = _wait_for_postgres(wait_seconds)
        lock_acquired = False
        try:
            lock_conn.execute(
                "SELECT pg_advisory_lock(%s)",
                [BOOTSTRAP_ADVISORY_LOCK_ID],
            )
            lock_acquired = True
            call_command("migrate", "--noinput", stdout=self.stdout, stderr=self.stderr)
            call_command("createcachetable", stdout=self.stdout, stderr=self.stderr)
            call_command("seed_openlims", stdout=self.stdout, stderr=self.stderr)
            self._ensure_initial_superuser()
        finally:
            if lock_acquired:
                try:
                    lock_conn.execute(
                        "SELECT pg_advisory_unlock(%s)",
                        [BOOTSTRAP_ADVISORY_LOCK_ID],
                    )
                except (psycopg.Error, OSError):
                    pass
            lock_conn.close()

        self.stdout.write(self.style.SUCCESS("bootstrap_db complete."))

    def _ensure_initial_superuser(self) -> None:
        email = os.environ.get("DJANGO_SUPERUSER_EMAIL", "").strip()
        password = os.environ.get("DJANGO_SUPERUSER_PASSWORD", "")
        has_email = bool(email)
        has_password = bool(password.strip())

        if not has_email and not has_password:
            return
        if has_email != has_password:
            self.stderr.write(
                self.style.WARNING(
                    "Both DJANGO_SUPERUSER_EMAIL and DJANGO_SUPERUSER_PASSWORD must be set "
                    "to create the initial superuser; skipping user creation."
                )
            )
            return

        user_model = get_user_model()
        lab_model = apps.get_model("accounts", "Lab")
        role_model = apps.get_model("accounts", "Role")

        with transaction.atomic():
            if user_model.objects.filter(email__iexact=email).exists():
                self.stdout.write(
                    f"Initial superuser {email} already exists; preserving existing credentials."
                )
                return
            user = user_model.objects.create_superuser(email=email, password=password)
            admin_role = role_model.objects.get(slug="admin")
            default_lab = lab_model.objects.get(slug="default")
            user.roles.add(admin_role)
            user.labs.add(default_lab)
            self.stdout.write(f"Created initial superuser {email} with admin role in default lab.")
