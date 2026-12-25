"""Attachment registry, upload validation/hashing, and protected file downloads."""

from __future__ import annotations

import codecs
import hashlib
import io
import logging
import posixpath
import re
import stat
import struct
import threading
import unicodedata
import urllib.parse
import zipfile
import zlib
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
_OOXML_MACRO_BASENAMES_LOWER: frozenset[str] = frozenset(
    {"vbaproject.bin", "vbaprojectsignature.bin", "vbadata.xml"}
)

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
    if _UPLOAD_CONTROL_CHARS_RE.search(candidate) is not None:
        raise SuspiciousFileOperation("Storage path contains control characters.")
    if candidate.startswith(("/", "\\")):
        raise SuspiciousFileOperation("Absolute storage paths are not allowed.")
    cleaned = candidate.replace("\\", "/")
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
            try:
                normalized = _normalize_storage_path(raw_value)
            except (SuspiciousFileOperation, ValueError):
                logger.warning("Skipping suspicious storage path while collecting references.")
                continue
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
            try:
                normalized = _normalize_storage_path(raw_value)
                if not normalized or normalized in seen_paths:
                    continue
                seen_paths.add(normalized)
                total_bytes += int(default_storage.size(normalized))
            except (SuspiciousFileOperation, ValueError):
                logger.warning("Skipping suspicious storage path during quota calculation.")
                continue
            except (FileNotFoundError, OSError):
                continue
    return total_bytes


def _inspect_ooxml_zip(uploaded_file: Any, ext: str) -> str | None:
    """Verify OOXML ZIP entries for .docx/.xlsx against macros, spoofing, and zip bombs."""
    sentinel_entry, expected_mime = _OOXML_SENTINELS[ext]
    if not _rewind(uploaded_file):
        return None
    try:
        uploaded_file.seek(0, io.SEEK_END)
        file_end = uploaded_file.tell()
        if not isinstance(file_end, int) or file_end < 22:
            return None
        uploaded_file.seek(file_end - 22)
        eocd_tail = uploaded_file.read(22)
        if len(eocd_tail) != 22 or eocd_tail[:4] != b"PK\x05\x06":
            return None
        if struct.unpack("<H", eocd_tail[20:22])[0] != 0:
            return None
        cd_size, cd_offset = struct.unpack("<II", eocd_tail[12:20])
        if cd_size != 0xFFFFFFFF and cd_offset != 0xFFFFFFFF:
            has_zip64_locator = False
            if file_end >= 42:
                uploaded_file.seek(file_end - 42)
                has_zip64_locator = uploaded_file.read(4) == b"PK\x06\x07"
            if not has_zip64_locator and cd_offset + cd_size != file_end - 22:
                return None

        if not _rewind(uploaded_file):
            return None
        with zipfile.ZipFile(uploaded_file, "r") as zf:
            if zf.comment:
                return None
            infos = zf.infolist()
            if len(infos) > MAX_OOXML_ENTRIES:
                return None

            seen_canon: set[str] = set()
            exact_declared: set[str] = set()
            total_declared_uncompressed = 0
            total_compressed = 0

            for info in infos:
                raw_name = info.filename
                if (
                    "\\" in raw_name
                    or "\x00" in raw_name
                    or raw_name.startswith("/")
                    or any(part == ".." for part in raw_name.split("/"))
                ):
                    return None
                is_dir = raw_name.endswith("/")
                stripped = raw_name.rstrip("/") if is_dir else raw_name
                canon_base = posixpath.normpath(stripped).casefold() if stripped else ""
                if not canon_base or canon_base in (".", "..") or canon_base.startswith("../"):
                    return None
                canon = f"{canon_base}/" if is_dir else canon_base
                if canon in seen_canon:
                    return None
                seen_canon.add(canon)
                exact_declared.add(raw_name)

                if posixpath.basename(canon_base) in _OOXML_MACRO_BASENAMES_LOWER:
                    return None
                if "/macrosheets/" in f"/{canon}":
                    return None
                if info.flag_bits & 0x1:
                    return None
                unix_mode = info.external_attr >> 16
                file_type = stat.S_IFMT(unix_mode)
                if file_type != 0 and file_type not in (stat.S_IFREG, stat.S_IFDIR):
                    return None
                if info.file_size < 0 or info.compress_size < 0:
                    return None
                if info.file_size > 0 and info.compress_size == 0:
                    return None

                header_offset = info.header_offset
                if (
                    not isinstance(header_offset, int)
                    or header_offset < 0
                    or header_offset > file_end - 30
                ):
                    return None
                uploaded_file.seek(header_offset)
                lfh = uploaded_file.read(30)
                if len(lfh) != 30:
                    return None
                (
                    lfh_sig,
                    _lfh_version,
                    lfh_flags,
                    lfh_compress_type,
                    _lfh_mod_time,
                    _lfh_mod_date,
                    _lfh_crc,
                    lfh_compress_size,
                    lfh_file_size,
                    lfh_fname_len,
                    _lfh_extra_len,
                ) = struct.unpack("<4sHHHHHIIIHH", lfh)
                if lfh_sig != b"PK\x03\x04":
                    return None
                lfh_fname_bytes = uploaded_file.read(lfh_fname_len)
                if len(lfh_fname_bytes) != lfh_fname_len:
                    return None
                lfh_encoding = "utf-8" if (lfh_flags & 0x800) else "cp437"
                try:
                    lfh_fname = lfh_fname_bytes.decode(lfh_encoding)
                except UnicodeDecodeError:
                    return None
                if (
                    lfh_fname != raw_name
                    or lfh_flags != info.flag_bits
                    or lfh_compress_type != info.compress_type
                ):
                    return None
                if (info.flag_bits & 0x08) == 0:
                    if (
                        lfh_compress_size != 0xFFFFFFFF
                        and info.compress_size != 0xFFFFFFFF
                        and lfh_compress_size != info.compress_size
                    ):
                        return None
                    if (
                        lfh_file_size != 0xFFFFFFFF
                        and info.file_size != 0xFFFFFFFF
                        and lfh_file_size != info.file_size
                    ):
                        return None

                total_declared_uncompressed += info.file_size
                total_compressed += info.compress_size
                if total_declared_uncompressed > MAX_OOXML_UNCOMPRESSED_BYTES:
                    return None

            if total_declared_uncompressed >= _OOXML_RATIO_MIN_UNCOMPRESSED_BYTES and (
                total_compressed == 0
                or total_declared_uncompressed > total_compressed * MAX_OOXML_COMPRESSION_RATIO
            ):
                return None

            if (
                _OOXML_CONTENT_TYPES_ENTRY not in exact_declared
                or sentinel_entry not in exact_declared
            ):
                return None

            total_actual_uncompressed = 0
            nonempty_exact_names: set[str] = set()
            for info in infos:
                entry_actual_size = 0
                with zf.open(info, "r") as member:
                    while True:
                        remaining = MAX_OOXML_UNCOMPRESSED_BYTES - total_actual_uncompressed
                        read_len = min(_UPLOAD_CHUNK_SIZE, remaining + 1)
                        chunk = member.read(read_len)
                        if not chunk:
                            break
                        entry_actual_size += len(chunk)
                        total_actual_uncompressed += len(chunk)
                        if total_actual_uncompressed > MAX_OOXML_UNCOMPRESSED_BYTES:
                            return None
                if entry_actual_size != info.file_size:
                    return None
                if entry_actual_size > 0:
                    nonempty_exact_names.add(info.filename)

            if total_actual_uncompressed >= _OOXML_RATIO_MIN_UNCOMPRESSED_BYTES and (
                total_compressed == 0
                or total_actual_uncompressed > total_compressed * MAX_OOXML_COMPRESSION_RATIO
            ):
                return None

            if (
                _OOXML_CONTENT_TYPES_ENTRY in nonempty_exact_names
                and sentinel_entry in nonempty_exact_names
            ):
                return expected_mime
    except (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        OSError,
        ValueError,
        struct.error,
        zlib.error,
        EOFError,
        NotImplementedError,
        io.UnsupportedOperation,
    ):
        return None
    return None


def _rewind(file_obj: Any) -> bool:
    seekable = getattr(file_obj, "seekable", None)
    if callable(seekable):
        try:
            if not seekable():
                return False
        except (io.UnsupportedOperation, OSError):
            return False
    seek = getattr(file_obj, "seek", None)
    if not callable(seek):
        return False
    try:
        seek(0)
    except (io.UnsupportedOperation, OSError):
        return False
    return True


def _has_unsafe_upload_name_char(name: str) -> bool:
    for ch in name:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
        if unicodedata.category(ch) in {"Cc", "Cf", "Zl", "Zp"}:
            return True
    return False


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
        or _has_unsafe_upload_name_char(raw_name)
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
                if detected_mime is None:
                    raise ValidationError(
                        f"OOXML archive validation failed for extension {ext!r}.",
                        code="mime_mismatch",
                    )
            if detected_mime not in expected_mimes:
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
        ch
        for ch in basename
        if not (0xD800 <= ord(ch) <= 0xDFFF)
        and unicodedata.category(ch) not in {"Cc", "Cf", "Zl", "Zp"}
    )
    cleaned = _UNSAFE_FILENAME_CHARS_RE.sub("", without_controls)
    cleaned = re.sub(r"\.{2,}", ".", cleaned)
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
