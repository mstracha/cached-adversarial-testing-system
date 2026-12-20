"""Append-only local evidence store and deterministic replay reader.

Implements the ATS Core v1 evidence and replay boundary: writes are append-only beneath one
explicit caller-provided root, every retained record is an immutable content-addressed file
described by a deterministic manifest, and replay re-reads and re-verifies those bytes before it
reconstructs semantic state. Missing, malformed, reordered, truncated, or tampered evidence fails
closed with bounded diagnostics; it is never repaired, skipped, or reinterpreted as success.
"""

from __future__ import annotations

from .replay import ReplayError, ReplayReader
from .store import (
    MANIFEST_NAME,
    MAX_RECORD_BYTES,
    MEDIA_TYPE,
    RECORDS_DIR_NAME,
    RESULT_MEDIA_TYPE,
    RESULTS_DIR_NAME,
    EvidenceConflictError,
    EvidenceError,
    EvidenceStore,
    StoredRecord,
    StoredResult,
    UnsafeEvidencePathError,
)

__all__ = [
    "MANIFEST_NAME",
    "MAX_RECORD_BYTES",
    "MEDIA_TYPE",
    "RECORDS_DIR_NAME",
    "RESULTS_DIR_NAME",
    "RESULT_MEDIA_TYPE",
    "EvidenceConflictError",
    "EvidenceError",
    "EvidenceStore",
    "ReplayError",
    "ReplayReader",
    "StoredRecord",
    "StoredResult",
    "UnsafeEvidencePathError",
]
