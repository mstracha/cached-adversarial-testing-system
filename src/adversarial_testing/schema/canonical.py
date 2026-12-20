"""Strict canonical JSON bytes and content identity for ATS Core v1.

Canonical bytes are UTF-8 encoded JSON with recursively sorted object keys, the compact
``(",", ":")`` separators, unescaped (preserved) Unicode, and no non-finite numbers. Object keys
must already be strings: they are never stringified silently. Sets have no canonical order and are
rejected, as is any value that is not JSON-compatible.

Content identity is the lowercase SHA-256 hex digest of those exact bytes. This module is the
schema-package projection of the integrated campaign kernel canonicalization and is byte-compatible
with it for every value both accept.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections.abc import Mapping
from enum import Enum
from typing import Any, Final

__all__ = [
    "CANONICAL_SEPARATORS",
    "DIGEST_HEX_LENGTH",
    "canonical_bytes",
    "canonical_digest",
    "canonical_text",
    "to_canonical_value",
]

CANONICAL_SEPARATORS: Final[tuple[str, str]] = (",", ":")
DIGEST_HEX_LENGTH: Final[int] = 64


def _project(value: Any) -> Any:
    if isinstance(value, Enum):
        return _project(value.value)
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"non-finite numbers are forbidden in canonical data: {value!r}")
        return value
    if isinstance(value, Mapping):
        projected: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"canonical object keys must be strings, got {key!r}")
            projected[key] = _project(item)
        return projected
    if isinstance(value, (frozenset, set)):
        raise TypeError("sets have no canonical order; use a sequence")
    if isinstance(value, (list, tuple)):
        return [_project(item) for item in value]
    to_canonical = getattr(value, "to_canonical", None)
    if callable(to_canonical):
        return _project(to_canonical())
    raise TypeError(f"value is not canonically encodable: {value!r}")


def to_canonical_value(value: Any) -> Any:
    """Project ``value`` onto closed, JSON-compatible data.

    Enumerations project onto their member value, objects exposing a ``to_canonical`` method project
    through it, and everything else must already be JSON data. Non-finite floats, non-string mapping
    keys, and sets are rejected rather than coerced.
    """
    return _project(value)


def canonical_bytes(value: Any) -> bytes:
    """Return canonical JSON bytes: UTF-8, sorted keys, deterministic separators."""
    text = json.dumps(
        _project(value),
        sort_keys=True,
        separators=CANONICAL_SEPARATORS,
        ensure_ascii=False,
        allow_nan=False,
    )
    return text.encode("utf-8")


def canonical_text(value: Any) -> str:
    """Return the canonical JSON text whose UTF-8 encoding is :func:`canonical_bytes`."""
    return canonical_bytes(value).decode("utf-8")


def canonical_digest(value: Any) -> str:
    """Content identity: lowercase SHA-256 hex digest of the canonical bytes."""
    return hashlib.sha256(canonical_bytes(value)).hexdigest()
