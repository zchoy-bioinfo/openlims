"""Dry-run/delete CLI pruning unreferenced storage files older than 24 hours."""

from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from typing import Any

from django.core.exceptions import SuspiciousFileOperation
from django.core.files.storage import FileSystemStorage, default_storage
from django.core.management.base import BaseCommand, CommandParser
from django.utils import timezone

from apps.core.files import _normalize_storage_path, get_referenced_storage_paths

ORPHAN_MIN_AGE = timedelta(hours=24)
_UNSET = object()


def _get_local_storage_root() -> str | None:
    if not isinstance(default_storage, FileSystemStorage):
        return None
    location = getattr(default_storage, "location", None)
    if not isinstance(location, str) or not location:
        return None
    return os.path.realpath(location)


def _is_safe_local_path(local_root: str, rel_path: str) -> bool:
    candidate_abs = os.path.join(local_root, *rel_path.split("/"))
    if os.path.islink(candidate_abs):
        return False
    real_path = os.path.realpath(candidate_abs)
    try:
        return os.path.commonpath([local_root, real_path]) == local_root
    except ValueError:
        return False


def _walk_storage_files(
    prefix: str = "",
    *,
    _local_root: Any = _UNSET,
    _visited_prefixes: set[str] | None = None,
) -> list[str]:
    """Recursively enumerate file paths in default_storage using POSIX separators."""
    local_root = _get_local_storage_root() if _local_root is _UNSET else _local_root
    visited = _visited_prefixes if _visited_prefixes is not None else set()
    if prefix in visited:
        return []
    visited.add(prefix)
    try:
        subdirs, filenames = default_storage.listdir(prefix)
    except FileNotFoundError:
        return []

    collected: list[str] = []
    for filename in filenames:
        if (
            not isinstance(filename, str)
            or filename in ("", ".", "..")
            or "/" in filename
            or "\\" in filename
            or "\x00" in filename
        ):
            continue
        raw_rel = f"{prefix}/{filename}" if prefix else filename
        try:
            rel_path = _normalize_storage_path(raw_rel)
        except SuspiciousFileOperation:
            continue
        if not rel_path:
            continue
        if local_root is not None and not _is_safe_local_path(local_root, rel_path):
            continue
        collected.append(rel_path)
    for subdir in subdirs:
        if not isinstance(subdir, str):
            continue
        cleaned_subdir = subdir.rstrip("/")
        if (
            cleaned_subdir in ("", ".", "..")
            or "/" in cleaned_subdir
            or "\\" in cleaned_subdir
            or "\x00" in cleaned_subdir
        ):
            continue
        raw_child = f"{prefix}/{cleaned_subdir}" if prefix else cleaned_subdir
        try:
            child_prefix = _normalize_storage_path(raw_child)
        except SuspiciousFileOperation:
            continue
        if not child_prefix or child_prefix == prefix or child_prefix in visited:
            continue
        if local_root is not None and not _is_safe_local_path(local_root, child_prefix):
            continue
        collected.extend(
            _walk_storage_files(
                child_prefix,
                _local_root=local_root,
                _visited_prefixes=visited,
            )
        )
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
        local_root = _get_local_storage_root()
        all_files = _walk_storage_files(_local_root=local_root)

        orphan_count = 0
        deleted_count = 0

        for path in sorted(all_files):
            if path in referenced:
                continue
            if local_root is not None and not _is_safe_local_path(local_root, path):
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
                if local_root is not None and not _is_safe_local_path(local_root, path):
                    continue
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
