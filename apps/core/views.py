"""Liveness and readiness probe endpoints for OpenLIMS."""

from __future__ import annotations

import logging
import threading
import time

import psycopg
from django.db import DatabaseError, connections
from django.db.migrations.executor import MigrationExecutor
from django.http import HttpRequest, JsonResponse
from django.views.decorators.http import require_GET

logger = logging.getLogger(__name__)

_MIGRATION_CHECK_TTL_SECONDS = 60.0
_migration_cache_lock = threading.Lock()
_migration_cache: dict[tuple[str, str, str, str], float] = {}


def _db_identity(conn) -> tuple[str, str, str, str]:
    cfg = conn.settings_dict
    return (
        str(conn.alias),
        str(cfg.get("NAME", "")),
        str(cfg.get("HOST", "")),
        str(cfg.get("PORT", "")),
    )


def _check_migrations_cached(conn) -> bool:
    """Return True when all migrations are applied, caching only passing checks for 60s."""
    key = _db_identity(conn)
    now = time.monotonic()
    with _migration_cache_lock:
        cached_at = _migration_cache.get(key)
        if cached_at is not None and (now - cached_at) < _MIGRATION_CHECK_TTL_SECONDS:
            return True

    executor = MigrationExecutor(conn)
    targets = executor.loader.graph.leaf_nodes()
    has_unapplied = bool(executor.migration_plan(targets))
    if has_unapplied:
        return False

    with _migration_cache_lock:
        _migration_cache[key] = time.monotonic()
    return True


@require_GET
def healthz(request: HttpRequest) -> JsonResponse:
    """Process liveness probe; performs zero database or cache queries."""
    return JsonResponse({"status": "ok"})


@require_GET
def readyz(request: HttpRequest) -> JsonResponse:
    """Readiness probe: executes SELECT 1 on every call and caches passing migration checks."""
    conn = connections["default"]
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT 1")
            row = cursor.fetchone()
        if row != (1,):
            return JsonResponse(
                {"status": "not_ready", "reason": "database_unavailable"},
                status=503,
            )
    except (DatabaseError, psycopg.Error, OSError) as exc:
        logger.warning("Readiness DB check failed: %s", type(exc).__name__)
        return JsonResponse(
            {"status": "not_ready", "reason": "database_unavailable"},
            status=503,
        )

    try:
        migrations_ok = _check_migrations_cached(conn)
    except (DatabaseError, psycopg.Error, OSError) as exc:
        logger.warning("Readiness migration check failed: %s", type(exc).__name__)
        return JsonResponse(
            {"status": "not_ready", "reason": "unapplied_migrations"},
            status=503,
        )

    if not migrations_ok:
        return JsonResponse(
            {"status": "not_ready", "reason": "unapplied_migrations"},
            status=503,
        )

    return JsonResponse({"status": "ready"})
