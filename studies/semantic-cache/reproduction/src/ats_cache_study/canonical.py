"""Strict canonical JSON bytes and SHA-256 identity digests.

The M4 contract makes byte-identical canonical envelopes the precondition for exact
reuse, so canonicalization may not coerce. This module accepts only the closed value
grammar in :data:`CanonicalValue`: exact built-in ``dict`` (string keys), ``list``,
``str``, ``int`` excluding ``bool``, finite ``float``, ``bool``, and ``None``. No
``__dict__`` walking, no ``dataclass`` introspection, no ``str()`` fallback, no ambient
mapping, and no third-party ``Mapping``/``Sequence`` implementations that could redefine
their own iteration order. A container graph that revisits itself — directly, through an
alias, or through a shared container — raises the same :class:`CanonicalError` family as
any other unsupported value, never an uncontrolled :class:`RecursionError`.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Final, NoReturn

__all__ = [
    "CANONICAL_JSON_DIALECT",
    "MAX_CONTAINER_SIZE",
    "MAX_DEPTH",
    "MAX_TEXT_CHARS",
    "CanonicalError",
    "CanonicalValue",
    "canonical_digest",
    "canonical_json_text",
    "canonicalize",
    "require_commit",
    "require_commit_or_none",
    "require_count",
    "require_digest",
    "require_digest_or_none",
    "require_probability",
    "require_probability_or_none",
    "require_revision",
    "require_scope",
    "require_text",
]

#: Names the byte grammar so a later arm can prove it computed identity with these
#: rules rather than a look-alike encoder.
CANONICAL_JSON_DIALECT: Final[str] = "m4-canonical-json/1"

#: Longest single-line text accepted for a bounded identity or provenance field.
MAX_TEXT_CHARS: Final[int] = 256

#: Largest container accepted anywhere in a canonical projection.
MAX_CONTAINER_SIZE: Final[int] = 128

#: Deepest container nesting accepted anywhere in a canonical projection.
MAX_DEPTH: Final[int] = 32

#: Substrings that may never appear in a bounded text field, matched case-insensitively.
#: They name the leak classes the contract excludes: credentials and credential markers,
#: provider bodies, raw model or prompt text, and exception text. The Draft 2020-12
#: schemas reject the same vocabulary through :func:`marker_free_schema`, so a schema
#: document cannot drift from the Python guard.
FORBIDDEN_TEXT_MARKERS: Final[tuple[str, ...]] = (
    "bearer",
    "authoriz",
    "apikey",
    "api_key",
    "secret",
    "password",
    "passphrase",
    "credential",
    "private_key",
    "access_key",
    "traceback",
    "exception",
    "stderr",
    "stdout",
    "provider_body",
    "response_body",
    "raw_text",
    "completion_text",
    "prompt_text",
)

_SHA256_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{64}\Z")
_REVISION_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9A-Za-z][0-9A-Za-z._-]{0,63}\Z")
_SCOPE_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-z][0-9a-z._:-]{0,63}\Z")
_COMMIT_RE: Final[re.Pattern[str]] = re.compile(r"\A[0-9a-f]{40}\Z")

#: The closed canonical grammar. Only exact built-in JSON-compatible types appear here:
#: a ``tuple``, ``set``, ``bytes``, ``range``, or a third-party ``Mapping`` has no
#: defined byte form and is rejected rather than coerced.
CanonicalValue = (
    str | bool | int | float | None | list["CanonicalValue"] | dict[str, "CanonicalValue"]
)


class CanonicalError(ValueError):
    """Raised when a value cannot be canonicalized without coercion."""


def _fail(reason: str) -> NoReturn:
    raise CanonicalError(reason)


def _encode_text(value: str) -> str:
    # ensure_ascii keeps emitted bytes pure ASCII, so identity never depends on a
    # later locale, terminal, or filesystem encoding choice.
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def _encode_float(value: float) -> str:
    if not math.isfinite(value):
        _fail("non-finite numbers are not canonical")
    if value == 0.0:
        # Collapses both -0.0 and 0.0 onto one byte string.
        return "0"
    if value.is_integer():
        return str(int(value))
    # repr() is the shortest round-tripping form and is JSON-number compatible.
    return repr(value)


def _encode_scalar(value: str | bool | float | None) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return _encode_text(value)
    if isinstance(value, float):
        return _encode_float(value)
    if isinstance(value, int):
        return str(value)
    _fail(f"unsupported scalar type: {type(value).__name__}")


def _encode(value: CanonicalValue, active: set[int], depth: int) -> str:
    kind = type(value)
    if kind is str or kind is bool or kind is int or kind is float or value is None:
        return _encode_scalar(value)  # type: ignore[arg-type]
    if kind is dict:
        mapping: dict[str, CanonicalValue] = value  # type: ignore[assignment]
        marker = id(mapping)
        if marker in active:
            _fail("cyclic containers are not canonical")
        if depth >= MAX_DEPTH:
            _fail(f"canonical nesting exceeds the {MAX_DEPTH} level bound")
        if len(mapping) > MAX_CONTAINER_SIZE:
            _fail(f"mapping exceeds the {MAX_CONTAINER_SIZE} member bound")
        if not mapping:
            return "{}"
        keys: list[str] = []
        for key in mapping:
            if type(key) is not str:
                _fail("mapping keys must be exactly str")
            keys.append(key)
        active.add(marker)
        try:
            body = ",".join(
                f"{_encode_text(key)}:{_encode(mapping[key], active, depth + 1)}"
                for key in sorted(keys)
            )
        finally:
            active.discard(marker)
        return "{" + body + "}"
    if kind is list:
        items: list[CanonicalValue] = value  # type: ignore[assignment]
        marker = id(items)
        if marker in active:
            _fail("cyclic containers are not canonical")
        if depth >= MAX_DEPTH:
            _fail(f"canonical nesting exceeds the {MAX_DEPTH} level bound")
        if len(items) > MAX_CONTAINER_SIZE:
            _fail(f"sequence exceeds the {MAX_CONTAINER_SIZE} member bound")
        active.add(marker)
        try:
            body = ",".join(_encode(item, active, depth + 1) for item in items)
        finally:
            active.discard(marker)
        return "[" + body + "]"
    _fail(f"unsupported value type: {kind.__name__}")


def canonical_json_text(value: CanonicalValue) -> str:
    """Return the canonical JSON text for *value*."""

    return _encode(value, set(), 0)


def canonicalize(value: CanonicalValue) -> bytes:
    """Return the strict canonical UTF-8 encoding of *value*."""

    return _encode(value, set(), 0).encode("utf-8")


def canonical_digest(value: CanonicalValue) -> str:
    """Return the lowercase SHA-256 hex digest of the canonical bytes of *value*."""

    return hashlib.sha256(canonicalize(value)).hexdigest()


def require_text(field: str, value: object, *, max_length: int = MAX_TEXT_CHARS) -> str:
    """Return *value* as bounded single-line text, or raise :class:`CanonicalError`."""

    if type(value) is not str:
        _fail(f"{field} must be exactly str")
    text: str = value
    if not text:
        _fail(f"{field} must not be empty")
    if len(text) > max_length:
        _fail(f"{field} exceeds the {max_length} character bound")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        _fail(f"{field} must not contain control characters")
    if text != text.strip():
        _fail(f"{field} must not have surrounding whitespace")
    return text


def require_digest(field: str, value: object) -> str:
    """Return *value* only when it is a lowercase 64-hex-digit SHA-256 digest."""

    if type(value) is not str or not _SHA256_RE.match(value):
        _fail(f"{field} must be a lowercase 64-character hexadecimal SHA-256 digest")
    return value


def require_commit(field: str, value: object) -> str:
    """Return *value* only when it is a lowercase 40-hex-digit commit identifier."""

    if type(value) is not str or not _COMMIT_RE.match(value):
        _fail(f"{field} must be a lowercase 40-character hexadecimal commit identifier")
    return value


def require_revision(field: str, value: object) -> str:
    """Return *value* as a bounded revision token."""

    text = require_text(field, value, max_length=64)
    if not _REVISION_RE.match(text):
        _fail(f"{field} must match [0-9A-Za-z][0-9A-Za-z._-]{{0,63}}")
    return text


def require_scope(field: str, value: object) -> str:
    """Return *value* as a bounded lowercase security-scope token."""

    text = require_text(field, value, max_length=64)
    if not _SCOPE_RE.match(text):
        _fail(f"{field} must match [0-9a-z][0-9a-z._:-]{{0,63}}")
    return text


def require_count(field: str, value: object) -> int:
    """Return *value* as a non-negative integer, rejecting ``bool`` and ``float``."""

    if isinstance(value, bool) or type(value) is not int:
        _fail(f"{field} must be an int, not a bool or float")
    count: int = value
    if count < 0:
        _fail(f"{field} must not be negative")
    return count


def require_probability(field: str, value: object) -> float:
    """Return *value* as a finite number in the closed unit interval."""

    if isinstance(value, bool) or not isinstance(value, int | float):
        _fail(f"{field} must be a real number")
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        _fail(f"{field} must be a finite number between 0 and 1")
    return number


def require_commit_or_none(field: str, value: object) -> str | None:
    """Return *value* when it is ``None`` or a commit identifier."""

    return None if value is None else require_commit(field, value)


def require_digest_or_none(field: str, value: object) -> str | None:
    """Return *value* when it is ``None`` or a SHA-256 digest."""

    return None if value is None else require_digest(field, value)


def require_probability_or_none(field: str, value: object) -> float | None:
    """Return *value* when it is ``None`` or a number in the closed unit interval."""

    return None if value is None else require_probability(field, value)
