"""Dry-run/delete CLI pruning unreferenced storage files older than 24 hours."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from django.core.files.storage import default_storage
from django.core.management.base import BaseCommand, CommandParser
from django.utils import timezone

from apps.core.files import get_referenced_storage_paths

ORPHAN_MIN_AGE = timedelta(hours=24)


def _walk_storage_files(prefix: str = "") -> list[str]:
    """Recursively enumerate file paths in default_storage using POSIX separators."""
    try:
        subdirs, filenames = default_storage.listdir(prefix)
    except FileNotFoundError:
        return []
    except OSError:
        if not prefix:
            return []
        raise

    collected: list[str] = []
    for filename in filenames:
        rel_path = f"{prefix}/{filename}" if prefix else filename
        collected.append(rel_path)
    for subdir in subdirs:
        child_prefix = f"{prefix}/{subdir}" if prefix else subdir
        collected.extend(_walk_storage_files(child_prefix))
    return collected


class Command(BaseCommand):
    help = "Identify or delete unreferenced storage files strictly older than 24 hours."

    def add_arguments(self, parser: CommandParser) -> None:
        group = parser.add_mutually_exclusive_group()
        group.add_argument(
            "--dry-run",
            action="store_false",
            dest="delete",
            help="Report orphaned files older than 24 hours without deleting (default).",
        )
        group.add_argument(
            "--delete",
            action="store_true",
            dest="delete",
            help="Delete orphaned files older than 24 hours from storage.",
        )
        parser.set_defaults(delete=False)

    def handle(self, *args: Any, **options: Any) -> None:
        do_delete = bool(options.get("delete", False))
        cutoff = datetime.now(UTC) - ORPHAN_MIN_AGE
        referenced = get_referenced_storage_paths()
        all_files = _walk_storage_files()

        orphan_count = 0
        deleted_count = 0

        for path in sorted(all_files):
            if path in referenced:
                continue
            try:
                modified = default_storage.get_modified_time(path)
            except FileNotFoundError:
                continue
            if timezone.is_naive(modified):
                modified = modified.replace(tzinfo=UTC)
            else:
                modified = modified.astimezone(UTC)

            if modified >= cutoff:
                continue

            orphan_count += 1
            if do_delete:
                try:
                    default_storage.delete(path)
                except FileNotFoundError:
                    continue
                deleted_count += 1
                self.stdout.write(f"Deleted orphan: {path}")
            else:
                self.stdout.write(f"[DRY-RUN] Would delete orphan: {path}")

        mode = "delete" if do_delete else "dry-run"
        self.stdout.write(
            self.style.SUCCESS(
                f"cleanup_orphan_files ({mode}) complete: "
                f"scanned={len(all_files)}, orphans={orphan_count}, deleted={deleted_count}."
            )
        )
