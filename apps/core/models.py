"""Core abstract mixins and sequence generation models for OpenLIMS."""

from __future__ import annotations

from datetime import UTC, datetime

from django.db import connection, models, transaction
from psycopg import sql

from apps.core.encryption import EncryptedJSONField


class CustomDataMixin(models.Model):
    """Abstract base mixin providing structured JSON and encrypted JSON custom fields.

    Concrete subclasses declare a GinIndex on ``custom_data`` (e.g.
    ``GinIndex(fields=["custom_data"], name="<model>_custom_data_gin")``).
    """

    custom_data = models.JSONField(default=dict, blank=True)
    encrypted_data = EncryptedJSONField(default=dict, blank=True)
    schema_version = models.PositiveIntegerField(default=1)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        abstract = True


class CodeSequence(models.Model):
    """Concurrency-safe per-(prefix, year) monotonic sequence counter."""

    prefix = models.CharField(max_length=16)
    year = models.PositiveSmallIntegerField()
    last_value = models.PositiveIntegerField(default=0)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["prefix", "year"],
                name="code_sequence_prefix_year_uniq",
            ),
            models.CheckConstraint(
                condition=~models.Q(prefix=""),
                name="code_sequence_prefix_nonempty",
            ),
            models.CheckConstraint(
                condition=models.Q(year__gte=0),
                name="code_sequence_year_nonneg",
            ),
            models.CheckConstraint(
                condition=models.Q(last_value__gte=0),
                name="code_sequence_last_value_nonneg",
            ),
        ]

    def __str__(self) -> str:
        return f"{self.prefix}-{self.year} ({self.last_value})"

    @classmethod
    def next_entity_code(cls, prefix: str, year: int | None = None) -> str:
        """Allocate and return the next entity code formatted as PREFIX-YYYY-NNNN.

        Uses INSERT ... ON CONFLICT DO NOTHING before SELECT ... FOR UPDATE so concurrent
        first-of-year calls never race on the unique constraint. Numbers past 9999 expand
        naturally to 5+ digits.
        """
        if not isinstance(prefix, str) or not prefix.strip() or prefix != prefix.strip():
            raise ValueError("prefix must be a non-empty string without leading/trailing spaces.")
        if len(prefix) > 16:
            raise ValueError("prefix must be at most 16 characters.")

        target_year = datetime.now(UTC).year if year is None else year
        if isinstance(target_year, bool) or not isinstance(target_year, int):
            raise ValueError("year must be an integer or None.")
        if target_year < 0 or target_year > 32767:
            raise ValueError("year must be between 0 and 32767.")

        with transaction.atomic():
            with connection.cursor() as cursor:
                statement = (
                    sql.SQL(
                        "INSERT INTO {table} (prefix, year, last_value) "
                        "VALUES (%s, %s, 0) "
                        "ON CONFLICT (prefix, year) DO NOTHING"
                    )
                    .format(table=sql.Identifier(cls._meta.db_table))
                    .as_string(connection.connection)
                )
                cursor.execute(statement, [prefix, target_year])

            seq = cls.objects.select_for_update().get(prefix=prefix, year=target_year)
            seq.last_value += 1
            seq.save(update_fields=["last_value"])
            return f"{prefix}-{target_year}-{seq.last_value:04d}"
