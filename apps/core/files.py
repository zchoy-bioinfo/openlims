"""Attachment registry, upload validation/hashing, and protected file downloads."""

from __future__ import annotations

import codecs
import hashlib
import logging
import posixpath
import re
import stat
import threading
import unicodedata
import urllib.parse
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

import filetype
from django.conf import settings
from django.core.exceptions import SuspiciousFileOperation, ValidationError
from django.core.files.storage import default_storage
from django.db import models
from django.http import FileResponse

logger = logging.getLogger(__name__)

_UPLOAD_CHUNK_SIZE = 65536
_MAGIC_HEADER_BYTES = 8192
MAX_OOXML_ENTRIES = 1000
MAX_OOXML_UNCOMPRESSED_BYTES = 40 * 1024 * 1024
MAX_OOXML_COMPRESSION_RATIO = 100
_OOXML_RATIO_MIN_UNCOMPRESSED_BYTES = 1_048_576
_OOXML_CONTENT_TYPES_ENTRY = "[Content_Types].xml"
_OOXML_MACRO_ENTRIES_LOWER: frozenset[str] = frozenset({"word/vbaproject.bin", "xl/vbaproject.bin"})

_TEXT_EXT_TO_MIME: dict[str, str] = {
    ".csv": "text/csv",
    ".tsv": "text/tab-separated-values",
    ".txt": "text/plain",
    ".md": "text/markdown",
    ".json": "application/json",
    ".html": "text/html",
}

_BINARY_EXT_EXPECTED_MIMES: dict[str, frozenset[str]] = {
    ".pdf": frozenset({"application/pdf"}),
    ".png": frozenset({"image/png"}),
    ".jpg": frozenset({"image/jpeg"}),
    ".jpeg": frozenset({"image/jpeg"}),
    ".xlsx": frozenset({"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}),
    ".docx": frozenset({"application/vnd.openxmlformats-officedocument.wordprocessingml.document"}),
}

_OOXML_SENTINELS: dict[str, tuple[str, str]] = {
    ".docx": (
        "word/document.xml",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
    ".xlsx": (
        "xl/workbook.xml",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ),
}

_CONTENT_TYPE_RE = re.compile(r"^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$")
_UNSAFE_FILENAME_CHARS_RE = re.compile(r'["\';:/\\]+')
_UPLOAD_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


@dataclass(frozen=True)
class AttachmentRegistration:
    """Registered storage reference source for quota calculation and orphan cleanup."""

    model: type[models.Model]
    file_field: str
    lab_accessor: str | None = None


_registry_lock = threading.Lock()
_attachment_registry: list[AttachmentRegistration] = []


def _normalize_storage_path(raw: Any) -> str:
    if raw is None:
        return ""
    if isinstance(raw, str):
        candidate = raw
    else:
        name = getattr(raw, "name", "")
        candidate = name if isinstance(name, str) else ""
    if not candidate or not candidate.strip():
        return ""
    cleaned = candidate.replace("\\", "/").lstrip("/")
    if not cleaned:
        return ""
    if any(part == ".." for part in cleaned.split("/")):
        return ""
    normalized = posixpath.normpath(cleaned)
    if normalized in ("", ".", "..") or normalized.startswith("../"):
        return ""
    return normalized


def register_attachment_model(
    model: type[models.Model],
    *,
    file_field: str,
    lab_accessor: str | None = None,
) -> None:
    """Register a model and field holding storage paths.

    Accepts FileField as well as CharField/TextField path columns (read via values_list).
    Duplicate ``(model, file_field)`` registrations are deduplicated in place.
    """
    if not isinstance(file_field, str) or not file_field.strip():
        raise ValueError("file_field must be a non-empty field name.")
    # Verify the field exists on the model to catch typos early.
    model._meta.get_field(file_field)

    entry = AttachmentRegistration(
        model=model,
        file_field=file_field,
        lab_accessor=lab_accessor,
    )
    with _registry_lock:
        for idx, existing in enumerate(_attachment_registry):
            if existing.model is model and existing.file_field == file_field:
                _attachment_registry[idx] = entry
                return
        _attachment_registry.append(entry)


def get_registered_attachment_models() -> tuple[AttachmentRegistration, ...]:
    """Return a snapshot tuple of registered attachment model descriptors."""
    with _registry_lock:
        return tuple(_attachment_registry)


def get_referenced_storage_paths() -> set[str]:
    """Collect normalized storage paths referenced by all registered attachment models."""
    paths: set[str] = set()
    for reg in get_registered_attachment_models():
        qs = reg.model._default_manager.exclude(**{f"{reg.file_field}__isnull": True}).values_list(
            reg.file_field, flat=True
        )
        for raw_value in qs.iterator():
            normalized = _normalize_storage_path(raw_value)
            if normalized:
                paths.add(normalized)
    return paths


def get_lab_storage_usage_bytes(lab: Any) -> int:
    """Sum referenced attachment byte sizes for the given lab across registered models."""
    if lab is None:
        return 0
    seen_paths: set[str] = set()
    total_bytes = 0
    for reg in get_registered_attachment_models():
        if reg.lab_accessor is None:
            continue
        qs = (
            reg.model._default_manager.filter(**{reg.lab_accessor: lab})
            .exclude(**{f"{reg.file_field}__isnull": True})
            .values_list(reg.file_field, flat=True)
        )
        for raw_value in qs.iterator():
            normalized = _normalize_storage_path(raw_value)
            if not normalized or normalized in seen_paths:
                continue
            seen_paths.add(normalized)
            try:
                total_bytes += int(default_storage.size(normalized))
            except SuspiciousFileOperation:
                logger.warning("Skipping suspicious storage path during quota calculation.")
                continue
            except (FileNotFoundError, OSError):
                continue
    return total_bytes


def _inspect_ooxml_zip(uploaded_file: Any, ext: str) -> str | None:
    """Verify OOXML ZIP entries for .docx/.xlsx when filetype reports application/zip."""
    sentinel_entry, expected_mime = _OOXML_SENTINELS[ext]
    if not (hasattr(uploaded_file, "seek") and callable(uploaded_file.seek)):
        return None
    try:
        _rewind(uploaded_file)
        with zipfile.ZipFile(uploaded_file, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_OOXML_ENTRIES:
                return None

            seen_names: set[str] = set()
            total_uncompressed = 0
            total_compressed = 0

            for info in infos:
                name = info.filename
                if name in seen_names:
                    return None
                seen_names.add(name)

                if name.lower() in _OOXML_MACRO_ENTRIES_LOWER:
                    return None
                if (info.external_attr >> 16) & 0o170000 == stat.S_IFLNK:
                    return None
                if info.file_size < 0 or info.compress_size < 0:
                    return None
                if info.file_size > 0 and info.compress_size == 0:
                    return None

                total_uncompressed += info.file_size
                total_compressed += info.compress_size
                if total_uncompressed > MAX_OOXML_UNCOMPRESSED_BYTES:
                    return None

            if total_uncompressed > _OOXML_RATIO_MIN_UNCOMPRESSED_BYTES and (
                total_compressed == 0
                or total_uncompressed > total_compressed * MAX_OOXML_COMPRESSION_RATIO
            ):
                return None

            if _OOXML_CONTENT_TYPES_ENTRY in seen_names and sentinel_entry in seen_names:
                return expected_mime
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError):
        return None
    return None


def _rewind(file_obj: Any) -> None:
    if hasattr(file_obj, "seek") and callable(file_obj.seek):
        file_obj.seek(0)


def validate_and_hash_upload(
    uploaded_file: Any,
    *,
    lab: Any = None,
) -> tuple[str, str, int]:
    """Validate an uploaded file and compute its streaming SHA-256 digest.

    Returns canonical tuple ``(content_type, sha256_hex, size_bytes)``.
    Always rewinds seekable streams back to offset 0 in ``finally``.

    Callers enforcing strict per-lab storage quotas must serialize the quota check
    and attachment record creation per ``lab`` (for example, by locking the
    ``Lab`` row with ``select_for_update()`` inside ``transaction.atomic()``).
    """
    max_bytes = int(settings.OPENLIMS_MAX_UPLOAD_BYTES)
    max_lab_bytes = int(settings.OPENLIMS_MAX_LAB_STORAGE_BYTES)
    allowed_exts = {ext.lower() for ext in settings.OPENLIMS_ALLOWED_UPLOAD_EXTENSIONS}
    allowed_mimes = set(settings.OPENLIMS_ALLOWED_UPLOAD_MIME_TYPES)

    raw_name = getattr(uploaded_file, "name", None)
    if (
        not isinstance(raw_name, str)
        or not raw_name.strip()
        or _UPLOAD_CONTROL_CHARS_RE.search(raw_name) is not None
        or raw_name.endswith(("/", "\\"))
    ):
        raise ValidationError("Invalid upload filename.", code="invalid_filename")

    ext = PurePosixPath(raw_name.replace("\\", "/")).suffix.lower()
    if not ext or ext not in allowed_exts:
        raise ValidationError(
            f"File extension {ext or '(none)'!r} is not allowed.",
            code="disallowed_extension",
        )

    declared_size = getattr(uploaded_file, "size", None)
    if (
        isinstance(declared_size, int)
        and not isinstance(declared_size, bool)
        and declared_size > max_bytes
    ):
        raise ValidationError(
            f"File exceeds maximum allowed size of {max_bytes} bytes.",
            code="file_too_large",
        )

    is_text_ext = ext in _TEXT_EXT_TO_MIME
    utf8_decoder = codecs.getincrementaldecoder("utf-8")("strict") if is_text_ext else None
    header = bytearray()
    hasher = hashlib.sha256()
    total_size = 0
    invalid_text_reason: str | None = None

    try:
        _rewind(uploaded_file)
        while True:
            chunk = uploaded_file.read(_UPLOAD_CHUNK_SIZE)
            if not chunk:
                break
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise ValidationError("Upload stream must yield bytes.", code="invalid_stream")
            chunk_bytes = bytes(chunk)
            total_size += len(chunk_bytes)
            if total_size > max_bytes:
                raise ValidationError(
                    f"File exceeds maximum allowed size of {max_bytes} bytes.",
                    code="file_too_large",
                )
            hasher.update(chunk_bytes)
            if len(header) < _MAGIC_HEADER_BYTES:
                needed = _MAGIC_HEADER_BYTES - len(header)
                header.extend(chunk_bytes[:needed])
            if utf8_decoder is not None and invalid_text_reason is None:
                if b"\x00" in chunk_bytes:
                    invalid_text_reason = "Text upload contains NUL bytes."
                else:
                    try:
                        utf8_decoder.decode(chunk_bytes, final=False)
                    except UnicodeDecodeError:
                        invalid_text_reason = "Text upload must be valid UTF-8."

        if utf8_decoder is not None and invalid_text_reason is None:
            try:
                utf8_decoder.decode(b"", final=True)
            except UnicodeDecodeError:
                invalid_text_reason = "Text upload must be valid UTF-8."

        if lab is not None:
            used_bytes = get_lab_storage_usage_bytes(lab)
            if used_bytes + total_size > max_lab_bytes:
                raise ValidationError(
                    "Lab storage quota exceeded.",
                    code="quota_exceeded",
                )

        kind = filetype.guess(bytes(header)) if header else None
        detected_mime: str | None

        if is_text_ext:
            if kind is not None:
                raise ValidationError(
                    f"Binary content ({kind.mime}) does not match text extension {ext!r}.",
                    code="mime_mismatch",
                )
            if invalid_text_reason is not None:
                raise ValidationError(invalid_text_reason, code="invalid_utf8")
            detected_mime = _TEXT_EXT_TO_MIME[ext]
        else:
            if kind is None:
                raise ValidationError(
                    f"Could not verify content magic bytes for extension {ext!r}.",
                    code="unrecognized_content",
                )
            detected_mime = kind.mime
            expected_mimes = _BINARY_EXT_EXPECTED_MIMES.get(ext, frozenset())
            if ext in _OOXML_SENTINELS and detected_mime in ({"application/zip"} | expected_mimes):
                detected_mime = _inspect_ooxml_zip(uploaded_file, ext)
            if detected_mime is None or detected_mime not in expected_mimes:
                raise ValidationError(
                    f"Detected MIME type {kind.mime!r} does not match extension {ext!r}.",
                    code="mime_mismatch",
                )

        if detected_mime not in allowed_mimes:
            raise ValidationError(
                f"Detected MIME type {detected_mime!r} is not allowed.",
                code="disallowed_mime",
            )

        return (detected_mime, hasher.hexdigest(), total_size)
    finally:
        _rewind(uploaded_file)


def _sanitize_download_filename(original_filename: str) -> tuple[str, str]:
    """Return ``(ascii_filename, unicode_filename)`` safe for Content-Disposition."""
    if not isinstance(original_filename, str):
        return ("download", "download")
    normalized = original_filename.replace("\\", "/")
    segments = [seg for seg in normalized.split("/") if seg]
    basename = segments[-1] if segments else ""
    without_controls = "".join(
        ch for ch in basename if unicodedata.category(ch) not in {"Cc", "Cf"}
    )
    cleaned = _UNSAFE_FILENAME_CHARS_RE.sub("", without_controls)
    while ".." in cleaned:
        cleaned = cleaned.replace("..", "")
    cleaned = cleaned.strip(" .")
    if not cleaned:
        return ("download", "download")

    stem, dot, ext = cleaned.rpartition(".")
    if dot:
        ascii_stem = stem.encode("ascii", "ignore").decode("ascii").strip(" .")
        ascii_ext = ext.encode("ascii", "ignore").decode("ascii").strip(" .")
        if ascii_stem and ascii_ext:
            ascii_only = f"{ascii_stem}.{ascii_ext}"
        elif ascii_ext:
            ascii_only = f"download.{ascii_ext}"
        else:
            ascii_only = ascii_stem or "download"
    else:
        ascii_only = cleaned.encode("ascii", "ignore").decode("ascii").strip(" .") or "download"
    return (ascii_only, cleaned)


def _sanitize_content_type(content_type: str) -> str:
    """Return a validated ``type/subtype`` MIME string or application/octet-stream."""
    if not isinstance(content_type, str):
        return "application/octet-stream"
    candidate = content_type.split(";", maxsplit=1)[0].strip()
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate):
        return "application/octet-stream"
    if _CONTENT_TYPE_RE.fullmatch(candidate) is None:
        return "application/octet-stream"
    return candidate


def serve_protected_file(
    file_field: Any,
    original_filename: str,
    content_type: str,
) -> FileResponse:
    """Stream a Django FieldFile or file-like object with safe download headers."""
    if hasattr(file_field, "open") and callable(file_field.open):
        opened = file_field.open("rb")
        stream = opened if opened is not None else file_field
    else:
        stream = file_field

    ascii_name, unicode_name = _sanitize_download_filename(original_filename)
    safe_content_type = _sanitize_content_type(content_type)

    response = FileResponse(stream, content_type=safe_content_type)
    if unicode_name != ascii_name:
        encoded = urllib.parse.quote(unicode_name, safe="")
        disposition = f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{encoded}"
    else:
        disposition = f'attachment; filename="{ascii_name}"'
    response["Content-Disposition"] = disposition
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "private, no-store"
    return response
