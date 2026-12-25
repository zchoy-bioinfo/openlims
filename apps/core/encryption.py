"""Fernet multi-key encryption helpers and encrypted Django model fields."""

from __future__ import annotations

import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured, ValidationError
from django.db import models


def _canonical_json(value: dict[str, Any] | list[Any]) -> str:
    """Serialize a JSON object or array deterministically."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def get_fernet() -> MultiFernet:
    """Build a MultiFernet dynamically from settings.OPENLIMS_ENCRYPTION_KEYS.

    Key index 0 encrypts new writes; all configured keys are accepted for decryption.
    """
    from openlims.settings.base import validate_fernet_keys

    raw_keys = getattr(settings, "OPENLIMS_ENCRYPTION_KEYS", None)
    if not isinstance(raw_keys, (list, tuple)):
        raise ImproperlyConfigured(
            "OPENLIMS_ENCRYPTION_KEYS must be a list or tuple of valid Fernet keys."
        )
    keys = validate_fernet_keys(list(raw_keys))
    return MultiFernet([Fernet(key.encode("ascii")) for key in keys])


def rotate_token(raw_ciphertext: str) -> str:
    """Re-encrypt an existing Fernet token under the primary key, preserving its timestamp."""
    if not isinstance(raw_ciphertext, str):
        raise TypeError("raw_ciphertext must be a str.")
    return get_fernet().rotate(raw_ciphertext.encode("utf-8")).decode("utf-8")


class EncryptedTextField(models.TextField):
    """TextField storing UTF-8 Fernet ciphertext in PostgreSQL TEXT.

    Preserves None as SQL NULL while encrypting empty strings ("") into non-null tokens.
    Decryption runs strictly in from_db_value() and raises InvalidToken on corruption or
    key mismatch without falling back to plaintext.
    """

    description = "Fernet-encrypted text"

    def __init__(
        self,
        *args: Any,
        plaintext_max_length: int | None = None,
        **kwargs: Any,
    ) -> None:
        if plaintext_max_length is not None and (
            isinstance(plaintext_max_length, bool)
            or not isinstance(plaintext_max_length, int)
            or plaintext_max_length < 0
        ):
            raise ValueError("plaintext_max_length must be a non-negative integer or None.")
        self.plaintext_max_length = plaintext_max_length
        super().__init__(*args, **kwargs)

    def deconstruct(self) -> tuple[str, str, list[Any], dict[str, Any]]:
        name, path, args, kwargs = super().deconstruct()
        if self.plaintext_max_length is not None:
            kwargs["plaintext_max_length"] = self.plaintext_max_length
        return name, path, args, kwargs

    def to_python(self, value: Any) -> str | None:
        if value is None or isinstance(value, str):
            return value
        return str(value)

    def clean(self, value: Any, model_instance: Any) -> Any:
        value = super().clean(value, model_instance)
        if (
            value is not None
            and self.plaintext_max_length is not None
            and len(value) > self.plaintext_max_length
        ):
            raise ValidationError(
                f"Ensure this value has at most {self.plaintext_max_length} characters "
                f"(it has {len(value)}).",
                code="max_length",
                params={
                    "limit_value": self.plaintext_max_length,
                    "show_value": len(value),
                },
            )
        return value

    def get_prep_value(self, value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise TypeError(f"EncryptedTextField expects str or None, got {type(value).__name__}.")
        return get_fernet().encrypt(value.encode("utf-8")).decode("utf-8")

    def from_db_value(self, value: Any, expression: Any, connection: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise InvalidToken("EncryptedTextField database value must be a string.")
        return get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")


class EncryptedJSONField(models.TextField):
    """TextField storing Fernet-encrypted canonical JSON (dict or list) in PostgreSQL TEXT.

    Preserves None as SQL NULL and encrypts empty containers ({}, []) into non-null tokens.
    """

    description = "Fernet-encrypted canonical JSON"

    def __init__(self, *args: Any, default: Any = dict, **kwargs: Any) -> None:
        super().__init__(*args, default=default, **kwargs)

    def to_python(self, value: Any) -> dict[str, Any] | list[Any] | None:
        if value is None or isinstance(value, (dict, list)):
            return value
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
            except json.JSONDecodeError as exc:
                raise ValidationError("Enter a valid JSON value.", code="invalid") from exc
            if parsed is None:
                return None
            if not isinstance(parsed, (dict, list)):
                raise ValidationError("JSON value must be an object or array.", code="invalid")
            return parsed
        raise ValidationError("Enter a valid JSON object or array.", code="invalid")

    def get_prep_value(self, value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, (dict, list)):
            raise TypeError(
                f"EncryptedJSONField expects dict, list, or None, got {type(value).__name__}."
            )
        plaintext = _canonical_json(value).encode("utf-8")
        return get_fernet().encrypt(plaintext).decode("utf-8")

    def from_db_value(
        self,
        value: Any,
        expression: Any,
        connection: Any,
    ) -> dict[str, Any] | list[Any] | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise InvalidToken("EncryptedJSONField database value must be a string.")
        decrypted = get_fernet().decrypt(value.encode("utf-8")).decode("utf-8")
        parsed = json.loads(decrypted)
        if not isinstance(parsed, (dict, list)):
            raise ValidationError("Decrypted JSON value must be an object or array.")
        return parsed

    def value_to_string(self, obj: models.Model) -> str:
        value = self.value_from_object(obj)
        if value is None:
            return "null"
        if not isinstance(value, (dict, list)):
            raise TypeError(
                f"EncryptedJSONField expects dict, list, or None, got {type(value).__name__}."
            )
        return _canonical_json(value)
