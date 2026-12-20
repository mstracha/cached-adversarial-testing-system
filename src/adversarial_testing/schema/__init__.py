"""ATS Core v1 closed schemas, strict canonicalization, and deterministic validation.

The package exposes the canonical byte and digest primitives, the closed allowlist of ATS Core v1
record schemas, and the bounded structured validator. It performs no network, subprocess, model,
cache, or target access: schema selection is a closed name allowlist and validation is a pure
function of the record and the selected schema document.
"""

from __future__ import annotations

from .canonical import (
    CANONICAL_SEPARATORS,
    DIGEST_HEX_LENGTH,
    canonical_bytes,
    canonical_digest,
    canonical_text,
    to_canonical_value,
)
from .validation import (
    ATS_CORE_SCHEMA_BASE_URI,
    CORE_SCHEMA_NAMES,
    MAX_DIAGNOSTICS,
    MAX_RECORDS,
    SchemaLoadError,
    SchemaSelectionError,
    core_schema_names,
    core_validator,
    load_core_schema,
    validate_record,
    validate_records,
)

__all__ = [
    "ATS_CORE_SCHEMA_BASE_URI",
    "CANONICAL_SEPARATORS",
    "CORE_SCHEMA_NAMES",
    "DIGEST_HEX_LENGTH",
    "MAX_DIAGNOSTICS",
    "MAX_RECORDS",
    "SchemaLoadError",
    "SchemaSelectionError",
    "canonical_bytes",
    "canonical_digest",
    "canonical_text",
    "core_schema_names",
    "core_validator",
    "load_core_schema",
    "to_canonical_value",
    "validate_record",
    "validate_records",
]
