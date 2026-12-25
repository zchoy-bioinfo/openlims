"""Keyset-batched raw-SQL Fernet key rotation command for OpenLIMS."""

from __future__ import annotations

from typing import Any

from cryptography.fernet import InvalidToken
from django.apps import apps
from django.core.exceptions import ImproperlyConfigured
from django.core.management.base import BaseCommand, CommandError
from django.db import connection, models, transaction
from psycopg import sql

from apps.core.encryption import (
    EncryptedJSONField,
    EncryptedTextField,
    get_fernet,
    rotate_token,
)

BATCH_SIZE = 500


def _discover_encrypted_targets() -> list[tuple[type[models.Model], str, str, str]]:
    """Return deduplicated (owner_model, db_table, pk_column, col_name) tuples."""
    seen: set[tuple[str, str]] = set()
    targets: list[tuple[type[models.Model], str, str, str]] = []

    for model in apps.get_models(include_auto_created=False):
        meta = model._meta
        if meta.abstract or meta.proxy or not meta.managed:
            continue
        for field in meta.get_fields():
            if not isinstance(field, (EncryptedTextField, EncryptedJSONField)):
                continue
            if not field.concrete or not field.column:
                continue
            owner_meta = field.model._meta
            if owner_meta.pk is None or not owner_meta.pk.column:
                continue
            table_name = owner_meta.db_table
            key = (table_name, field.column)
            if key in seen:
                continue
            seen.add(key)
            targets.append((field.model, table_name, owner_meta.pk.column, field.column))

    return targets


class Command(BaseCommand):
    help = (
        "Auto-discover EncryptedTextField/EncryptedJSONField columns and rotate ciphertext "
        "in 500-row PK-ordered FOR UPDATE batches using parameterized CAS raw SQL "
        "(each batch commits independently)."
    )

    def handle(self, *args: Any, **options: Any) -> None:
        # Validate OPENLIMS_ENCRYPTION_KEYS upfront before reading any table rows.
        try:
            get_fernet()
        except ImproperlyConfigured as exc:
            raise CommandError(str(exc)) from exc

        targets = _discover_encrypted_targets()
        total_rotated = 0

        for _, table_name, pk_col, col_name in targets:
            rotated = self._rotate_column(table_name, pk_col, col_name)
            total_rotated += rotated
            self.stdout.write(f"Rotated {rotated} value(s) in {table_name}.{col_name}.")

        if apps.is_installed("apps.audit"):
            from apps.audit.services import record_audit_event

            record_audit_event(
                action="KEY_ROTATION",
                entity_type="EncryptionKeyRing",
                entity_id="global",
                changes={
                    "tables_scanned": len(targets),
                    "rows_rotated": total_rotated,
                },
                reason="Fernet encryption key rotation",
                actor=None,
                source="cli",
            )

        self.stdout.write(
            self.style.SUCCESS(
                f"rotate_encryption_keys complete: "
                f"columns_scanned={len(targets)}, rows_rotated={total_rotated}."
            )
        )

    def _rotate_column(self, table_name: str, pk_col: str, col_name: str) -> int:
        rotated_count = 0
        last_pk: Any = None
        has_cursor_pk = False

        table_ident = sql.Identifier(table_name)
        pk_ident = sql.Identifier(pk_col)
        col_ident = sql.Identifier(col_name)

        while True:
            with transaction.atomic():
                with connection.cursor() as cursor:
                    raw_conn = connection.connection
                    if not has_cursor_pk:
                        select_sql = (
                            sql.SQL(
                                "SELECT {pk}, {col} FROM {table} "
                                "WHERE {col} IS NOT NULL AND {col} <> '' "
                                "ORDER BY {pk} ASC LIMIT %s FOR UPDATE"
                            )
                            .format(pk=pk_ident, col=col_ident, table=table_ident)
                            .as_string(raw_conn)
                        )
                        cursor.execute(select_sql, [BATCH_SIZE])
                    else:
                        select_sql = (
                            sql.SQL(
                                "SELECT {pk}, {col} FROM {table} "
                                "WHERE {pk} > %s AND {col} IS NOT NULL AND {col} <> '' "
                                "ORDER BY {pk} ASC LIMIT %s FOR UPDATE"
                            )
                            .format(pk=pk_ident, col=col_ident, table=table_ident)
                            .as_string(raw_conn)
                        )
                        cursor.execute(select_sql, [last_pk, BATCH_SIZE])

                    rows = cursor.fetchall()
                    if not rows:
                        break

                    updates: list[tuple[str, Any, str]] = []
                    for pk_val, raw_val in rows:
                        last_pk = pk_val
                        has_cursor_pk = True
                        if raw_val is None or raw_val == "":
                            continue
                        try:
                            new_token = rotate_token(raw_val)
                        except (InvalidToken, TypeError) as exc:
                            raise CommandError(
                                f"Failed to rotate {table_name}.{col_name} for pk={pk_val}: "
                                "invalid token or missing decrypting key."
                            ) from exc
                        updates.append((new_token, pk_val, raw_val))

                    if updates:
                        update_sql = (
                            sql.SQL("UPDATE {table} SET {col} = %s WHERE {pk} = %s AND {col} = %s")
                            .format(table=table_ident, col=col_ident, pk=pk_ident)
                            .as_string(raw_conn)
                        )
                        for new_token, pk_val, old_token in updates:
                            cursor.execute(update_sql, [new_token, pk_val, old_token])
                            if cursor.rowcount == 1:
                                rotated_count += 1

                    if len(rows) < BATCH_SIZE:
                        break

        return rotated_count
