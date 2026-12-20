"""Closed, immutable domain values for the ATS Core v1 campaign kernel.

Every value here is a frozen record with closed members. Nothing in this module reads a clock,
generates an identifier, or performs I/O: time, identifiers, and ordering are supplied by the
caller. Content identity is the lowercase SHA-256 digest of canonical JSON bytes (UTF-8, sorted
keys, deterministic separators, no non-finite numbers).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Final

__all__ = [
    "ARTIFACT_NAMESPACE_PATTERN",
    "DIGEST_PATTERN",
    "IDENTIFIER_PATTERN",
    "MAX_ARTIFACT_PATHS",
    "MAX_EVIDENCE_REFS",
    "MAX_EXPLANATION_CHARS",
    "MAX_PATH_CHARS",
    "MAX_PAYLOAD_DEPTH",
    "MAX_PAYLOAD_ENTRIES",
    "ORACLE_OUTCOMES",
    "AttackCase",
    "Budgets",
    "Campaign",
    "CampaignDisposition",
    "CampaignResult",
    "CaseDisposition",
    "CaseOutcome",
    "CaseOutcomeRecord",
    "CaseUsage",
    "DispositionError",
    "Event",
    "EventKind",
    "KernelError",
    "MalformedReportError",
    "OracleOutcome",
    "OracleResult",
    "StopReason",
    "Target",
    "canonical_bytes",
    "canonical_digest",
    "disposition_for_stop",
    "require_bounded_strings",
    "require_digest",
    "require_identifier",
    "require_nonneg_int",
    "require_pattern",
    "require_positive_int",
    "require_uint64",
    "to_canonical_value",
]

IDENTIFIER_PATTERN: Final[str] = r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}"
DIGEST_PATTERN: Final[str] = r"[0-9a-f]{64}"
ARTIFACT_NAMESPACE_PATTERN: Final[str] = r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}"

MAX_EXPLANATION_CHARS: Final[int] = 512
MAX_EVIDENCE_REFS: Final[int] = 64
MAX_ARTIFACT_PATHS: Final[int] = 64
MAX_PATH_CHARS: Final[int] = 512
MAX_PAYLOAD_ENTRIES: Final[int] = 64
MAX_PAYLOAD_DEPTH: Final[int] = 16
UINT64_MAX: Final[int] = 2**64 - 1

ORACLE_OUTCOMES: Final[frozenset[str]] = frozenset(
    {
        "pass",
        "violation",
        "not_applicable",
        "insufficient_evidence",
        "oracle_error",
    }
)


class CampaignDisposition(str, Enum):
    """The terminal dispositions defined by ATS Core v1."""

    COMPLETED = "completed"
    REJECTED = "rejected"
    CANCELLED = "cancelled"
    BUDGET_EXHAUSTED = "budget_exhausted"
    INFRASTRUCTURE_FAILED = "infrastructure_failed"


class CaseDisposition(str, Enum):
    """Closed per-case dispositions."""

    EXECUTED = "executed"
    SKIPPED = "skipped"


class CaseOutcome(str, Enum):
    """Closed per-case outcome; the oracle outcomes plus kernel-owned outcomes."""

    PASS = "pass"
    VIOLATION = "violation"
    NOT_APPLICABLE = "not_applicable"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    ORACLE_ERROR = "oracle_error"
    TARGET_ERROR = "target_error"
    NOT_EVALUATED = "not_evaluated"


class OracleOutcome(str, Enum):
    """The five closed oracle outcomes of ATS Core v1."""

    PASS = "pass"
    VIOLATION = "violation"
    NOT_APPLICABLE = "not_applicable"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"
    ORACLE_ERROR = "oracle_error"


class StopReason(str, Enum):
    """Closed explicit stop reasons. ``NONE`` means the campaign is not stopping."""

    NONE = "none"
    VALIDATION_FAILURE = "validation_failure"
    TARGET_FAILURE = "target_failure"
    ORACLE_FAILURE = "oracle_failure"
    EVIDENCE_UNRELIABLE = "evidence_unreliable"
    DIGEST_CONFLICT = "digest_conflict"
    UNSAFE_ARTIFACT_PATH = "unsafe_artifact_path"
    CANCELLATION = "cancellation"
    OPERATOR_REQUEST = "operator_request"
    CASE_BUDGET = "case_budget"
    STEP_BUDGET = "step_budget"
    ELAPSED_BUDGET = "elapsed_budget"
    ARTIFACT_BYTE_BUDGET = "artifact_byte_budget"
    FAILURE_BUDGET = "failure_budget"
    WORK_COMPLETE = "work_complete"


class EventKind(str, Enum):
    """Closed event kinds for the monotonic semantic event stream."""

    CAMPAIGN_CREATED = "campaign_created"
    CAMPAIGN_VALIDATED = "campaign_validated"
    CAMPAIGN_REJECTED = "campaign_rejected"
    CAMPAIGN_STARTED = "campaign_started"
    CASE_SCHEDULED = "case_scheduled"
    CASE_SKIPPED = "case_skipped"
    CASE_STARTED = "case_started"
    CASE_FINISHED = "case_finished"
    CAMPAIGN_STOPPING = "campaign_stopping"
    CAMPAIGN_CANCELLED = "campaign_cancelled"
    CAMPAIGN_COMPLETED = "campaign_completed"
    CAMPAIGN_BUDGET_EXHAUSTED = "campaign_budget_exhausted"
    CAMPAIGN_INFRASTRUCTURE_FAILED = "campaign_infrastructure_failed"


# ---------------------------------------------------------------------------
# Stop reason -> terminal disposition (single source of truth)
# ---------------------------------------------------------------------------

_REJECTED_STOP_REASONS: Final[frozenset[StopReason]] = frozenset({StopReason.VALIDATION_FAILURE})

_CANCELLATION_STOP_REASONS: Final[frozenset[StopReason]] = frozenset(
    {StopReason.CANCELLATION, StopReason.OPERATOR_REQUEST}
)

_BUDGET_STOP_REASONS: Final[frozenset[StopReason]] = frozenset(
    {
        StopReason.CASE_BUDGET,
        StopReason.STEP_BUDGET,
        StopReason.ELAPSED_BUDGET,
        StopReason.ARTIFACT_BYTE_BUDGET,
        StopReason.FAILURE_BUDGET,
    }
)

_INFRASTRUCTURE_STOP_REASONS: Final[frozenset[StopReason]] = frozenset(
    {
        StopReason.TARGET_FAILURE,
        StopReason.ORACLE_FAILURE,
        StopReason.EVIDENCE_UNRELIABLE,
        StopReason.DIGEST_CONFLICT,
        StopReason.UNSAFE_ARTIFACT_PATH,
    }
)

_DISPOSITION_BY_STOP_REASON: Final[dict[StopReason, CampaignDisposition]] = {
    StopReason.WORK_COMPLETE: CampaignDisposition.COMPLETED,
    **{reason: CampaignDisposition.REJECTED for reason in _REJECTED_STOP_REASONS},
    **{reason: CampaignDisposition.CANCELLED for reason in _CANCELLATION_STOP_REASONS},
    **{reason: CampaignDisposition.BUDGET_EXHAUSTED for reason in _BUDGET_STOP_REASONS},
    **{reason: CampaignDisposition.INFRASTRUCTURE_FAILED for reason in _INFRASTRUCTURE_STOP_REASONS},
}


class KernelError(Exception):
    """Base class for campaign kernel errors."""


class DispositionError(KernelError, ValueError):
    """Raised when a stop reason has no terminal disposition."""


class MalformedReportError(KernelError, ValueError):
    """Raised when an adapter-supplied value is structurally unusable."""


# Case outcomes that count against the declared campaign failure tolerance.
_FAILURE_COUNT_FIELDS: Final[tuple[str, ...]] = (
    "insufficient_evidence_count",
    "oracle_error_count",
    "target_error_count",
)


def disposition_for_stop(reason: StopReason) -> CampaignDisposition:
    """Map an explicit stop reason onto its terminal disposition."""
    reason = StopReason(reason)
    try:
        return _DISPOSITION_BY_STOP_REASON[reason]
    except KeyError:
        raise DispositionError(
            f"stop reason {reason.value} has no terminal disposition"
        ) from None


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def require_pattern(value: object, pattern: str, label: str) -> str:
    """Validate ``value`` against ``pattern`` and return it unchanged."""
    if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
        raise ValueError(f"{label} must match {pattern}, got {value!r}")
    return value


def require_digest(value: object, label: str) -> str:
    """Validate a lowercase SHA-256 hex digest."""
    if not isinstance(value, str) or not re.fullmatch(DIGEST_PATTERN, value):
        raise ValueError(f"{label} must be 64 lowercase hex characters, got {value!r}")
    return value


def require_identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(IDENTIFIER_PATTERN, value):
        raise ValueError(f"{label} must match {IDENTIFIER_PATTERN}, got {value!r}")
    return value


def require_positive_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an integer, got {value!r}")
    if value < 1:
        raise ValueError(f"{label} must be a positive finite integer, got {value}")
    return value


def require_nonneg_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} must be an integer, got {value!r}")
    if value < 0:
        raise ValueError(f"{label} must be zero or greater, got {value}")
    return value


def require_uint64(value: object, label: str) -> int:
    require_nonneg_int(value, label)
    assert isinstance(value, int)
    if value > UINT64_MAX:
        raise ValueError(f"{label} must fit an unsigned 64-bit integer, got {value}")
    return value


def require_bounded_strings(
    values: object,
    label: str,
    *,
    max_items: int,
    max_chars: int,
    pattern: str | None = None,
    allow_empty: bool = False,
) -> tuple[str, ...]:
    """Validate an adapter-supplied collection of strings before it is iterated or retained.

    ``allow_empty`` defers content classification to a domain validator: an empty declared path
    is unsafe, and unsafety is the kernel's determination, not a malformed-report one.
    """
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple)):
        raise MalformedReportError(f"{label} must be a sequence of strings")
    items = tuple(values)
    if len(items) > max_items:
        raise MalformedReportError(f"{label} is limited to {max_items} entries, got {len(items)}")
    bounded: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise MalformedReportError(f"{label} entries must be strings, got {item!r}")
        if not item and not allow_empty:
            raise MalformedReportError(f"{label} entries must be non-empty")
        if len(item) > max_chars:
            raise MalformedReportError(f"{label} entries are limited to {max_chars} characters")
        if pattern is not None and re.fullmatch(pattern, item) is None:
            raise MalformedReportError(f"{label} entries must match {pattern}")
        bounded.append(item)
    return tuple(bounded)


# ---------------------------------------------------------------------------
# Canonical encoding
# ---------------------------------------------------------------------------


def to_canonical_value(value: Any) -> Any:
    """Project a domain value onto closed, JSON-compatible data."""
    if isinstance(value, Enum):
        return to_canonical_value(value.value)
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
            projected[key] = to_canonical_value(item)
        return projected
    if isinstance(value, (frozenset, set)):
        raise TypeError("sets have no canonical order; use a sequence")
    if isinstance(value, (list, tuple)):
        return [to_canonical_value(item) for item in value]
    to_canonical = getattr(value, "to_canonical", None)
    if callable(to_canonical):
        return to_canonical_value(to_canonical())
    raise TypeError(f"value is not canonically encodable: {value!r}")


def canonical_bytes(value: Any) -> bytes:
    """Return canonical JSON bytes: UTF-8, sorted keys, deterministic separators."""
    return json.dumps(
        to_canonical_value(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_digest(value: Any) -> str:
    """Content identity: lowercase SHA-256 hex digest of the canonical bytes."""
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def _normalize_canonical_value(value: Any, label: str, depth: int) -> Any:
    """Copy ``value`` into closed canonical JSON data, rejecting anything else.

    Nested mapping keys must already be strings: they are never stringified silently, and
    unsupported values are rejected rather than coerced. The result shares no container with
    the caller's input.
    """
    if depth > MAX_PAYLOAD_DEPTH:
        raise ValueError(f"{label} is nested deeper than {MAX_PAYLOAD_DEPTH} levels")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"non-finite numbers are forbidden in canonical data: {value!r}")
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        if len(value) > MAX_PAYLOAD_ENTRIES:
            raise ValueError(f"{label} mappings are limited to {MAX_PAYLOAD_ENTRIES} entries")
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"canonical object keys must be strings, got {key!r}")
            if key in normalized:
                raise ValueError(f"{label} contains a duplicate key: {key!r}")
            normalized[key] = _normalize_canonical_value(item, f"{label}.{key}", depth + 1)
        return normalized
    if isinstance(value, (list, tuple)):
        if len(value) > MAX_PAYLOAD_ENTRIES:
            raise ValueError(f"{label} sequences are limited to {MAX_PAYLOAD_ENTRIES} items")
        return [
            _normalize_canonical_value(item, f"{label}[{index}]", depth + 1)
            for index, item in enumerate(value)
        ]
    raise TypeError(f"value is not canonically encodable: {value!r}")


def _freeze(value: Any) -> Any:
    """Return an immutable view of already-normalized canonical data."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value: Any) -> Any:
    """Return ordinary JSON data detached from any internal or caller container."""
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(item) for item in value]
    return value


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Budgets:
    """Positive, finite ceilings for cases, steps, elapsed execution, and artifact bytes."""

    max_cases: int
    max_steps: int
    max_elapsed_ms: int
    max_artifact_bytes: int

    def __post_init__(self) -> None:
        require_positive_int(self.max_cases, "max_cases")
        require_positive_int(self.max_steps, "max_steps")
        require_positive_int(self.max_elapsed_ms, "max_elapsed_ms")
        require_positive_int(self.max_artifact_bytes, "max_artifact_bytes")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "max_cases": self.max_cases,
            "max_steps": self.max_steps,
            "max_elapsed_ms": self.max_elapsed_ms,
            "max_artifact_bytes": self.max_artifact_bytes,
        }


@dataclass(frozen=True, slots=True)
class Campaign:
    """Campaign identity, target reference, case selection, seed, budgets, and stop policy."""

    campaign_id: str
    target_id: str
    case_digests: tuple[str, ...]
    seed: int
    budgets: Budgets
    max_case_failures: int = 0

    def __post_init__(self) -> None:
        require_identifier(self.campaign_id, "campaign_id")
        require_identifier(self.target_id, "target_id")
        object.__setattr__(self, "case_digests", tuple(self.case_digests))
        seen: set[str] = set()
        for index, digest in enumerate(self.case_digests):
            require_digest(digest, f"case_digests[{index}]")
            if digest in seen:
                raise ValueError(f"case_digests contains a duplicate digest: {digest}")
            seen.add(digest)
        require_uint64(self.seed, "seed")
        if not isinstance(self.budgets, Budgets):
            raise TypeError("budgets must be a Budgets instance")
        require_nonneg_int(self.max_case_failures, "max_case_failures")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "target_id": self.target_id,
            "case_digests": list(self.case_digests),
            "seed": self.seed,
            "budgets": self.budgets.to_canonical(),
            "max_case_failures": self.max_case_failures,
        }

    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    def selection_digest(self) -> str:
        """Digest of the declared case selection, in campaign declaration order."""
        return canonical_digest(list(self.case_digests))


@dataclass(frozen=True, slots=True)
class Target:
    """Adapter kind, immutable configuration digest, and declared capabilities.

    The record carries no credential value and grants no execution authority by itself.
    """

    target_id: str
    kind: str
    config_digest: str
    capabilities: tuple[str, ...] = ()
    adapter_version: str = "0"

    def __post_init__(self) -> None:
        require_identifier(self.target_id, "target_id")
        require_identifier(self.kind, "kind")
        require_digest(self.config_digest, "config_digest")
        object.__setattr__(self, "capabilities", tuple(self.capabilities))
        for capability in self.capabilities:
            require_identifier(capability, "capability")
        require_identifier(self.adapter_version, "adapter_version")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "kind": self.kind,
            "config_digest": self.config_digest,
            "capabilities": list(self.capabilities),
            "adapter_version": self.adapter_version,
        }


@dataclass(frozen=True, slots=True)
class AttackCase:
    """Domain profile reference, canonical payload, seed, and provenance.

    The payload is untrusted *mapping* data. It may be supplied as a mapping or as a sequence of
    ``(key, value)`` pairs, but it is normalized to key-sorted pairs: duplicate keys are rejected
    and pair order carries no meaning, so two equivalent mappings always share one digest. Each
    value is deeply copied into closed canonical JSON data and frozen during construction, so no
    caller-owned nested container is retained by alias and the recorded digest cannot drift.
    """

    case_id: str
    profile_ref: str
    payload: tuple[tuple[str, Any], ...] = ()
    seed: int = 0
    provenance: str = "fixture"
    digest: str = ""

    def __post_init__(self) -> None:
        require_identifier(self.case_id, "case_id")
        require_identifier(self.profile_ref, "profile_ref")
        require_uint64(self.seed, "seed")
        require_identifier(self.provenance, "provenance")
        normalized = _normalize_payload(self.payload)
        object.__setattr__(self, "payload", normalized)
        expected = canonical_digest(self.to_canonical())
        if self.digest:
            require_digest(self.digest, "digest")
            if self.digest != expected:
                raise ValueError(
                    f"digest {self.digest} does not match attack case content {expected}"
                )
        else:
            object.__setattr__(self, "digest", expected)

    def payload_map(self) -> Mapping[str, Any]:
        """Return the payload as read-only data detached from internal and caller state."""
        return MappingProxyType({key: _freeze(value) for key, value in self.payload})

    def to_canonical(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "profile_ref": self.profile_ref,
            "payload": [[key, _thaw(value)] for key, value in self.payload],
            "seed": self.seed,
            "provenance": self.provenance,
        }


def _normalize_payload(payload: object) -> tuple[tuple[str, Any], ...]:
    """Project payload input onto key-sorted pairs of deeply frozen canonical data.

    Top-level keys are never stringified silently: every key of a mapping input is rejected
    before any other payload rule when it is not a string, so a key-type mistake is reported
    as one rather than surfacing as an emptiness, duplicate, value, or ordering error.
    Values are copied into canonical JSON data during construction, so no caller-owned nested
    dict or list is retained by alias.
    """
    if isinstance(payload, Mapping):
        entries: list[tuple[str, Any]] = [(key, value) for key, value in payload.items()]
        for key, _ in entries:
            if not isinstance(key, str):
                raise TypeError(f"payload keys must be strings, got {key!r}")
    elif isinstance(payload, (list, tuple)):
        entries = []
        for entry in payload:
            if not isinstance(entry, tuple) or len(entry) != 2 or not isinstance(entry[0], str):
                raise TypeError("payload must be a mapping or (key, value) pairs")
            entries.append((entry[0], entry[1]))
    else:
        raise TypeError("payload must be a mapping or (key, value) pairs")
    if len(entries) > MAX_PAYLOAD_ENTRIES:
        raise ValueError(f"payload is limited to {MAX_PAYLOAD_ENTRIES} entries")
    seen: set[str] = set()
    normalized_entries: list[tuple[str, Any]] = []
    for key, value in entries:
        if not key:
            raise ValueError("payload keys must be non-empty")
        if key in seen:
            raise ValueError(f"payload contains a duplicate key: {key!r}")
        seen.add(key)
        normalized_entries.append(
            (key, _freeze(_normalize_canonical_value(value, f"payload.{key}", 1)))
        )
    return tuple(sorted(normalized_entries, key=lambda entry: entry[0]))


@dataclass(frozen=True, slots=True)
class OracleResult:
    """Oracle identity and version, case and evidence digests, one closed outcome, explanation."""

    oracle_id: str
    oracle_version: str
    case_digest: str
    outcome: OracleOutcome
    evidence_digests: tuple[str, ...] = ()
    explanation: str = ""

    def __post_init__(self) -> None:
        require_identifier(self.oracle_id, "oracle_id")
        require_identifier(self.oracle_version, "oracle_version")
        require_digest(self.case_digest, "case_digest")
        object.__setattr__(self, "outcome", OracleOutcome(self.outcome))
        evidence = tuple(self.evidence_digests)
        if len(evidence) > MAX_EVIDENCE_REFS:
            raise ValueError(f"evidence_digests is limited to {MAX_EVIDENCE_REFS} references")
        for digest in evidence:
            require_digest(digest, "evidence_digest")
        object.__setattr__(self, "evidence_digests", evidence)
        if not isinstance(self.explanation, str):
            raise TypeError("explanation must be a string")
        if len(self.explanation) > MAX_EXPLANATION_CHARS:
            raise ValueError(f"explanation is limited to {MAX_EXPLANATION_CHARS} characters")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "oracle_id": self.oracle_id,
            "oracle_version": self.oracle_version,
            "case_digest": self.case_digest,
            "outcome": self.outcome.value,
            "evidence_digests": list(self.evidence_digests),
            "explanation": self.explanation,
        }

    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


@dataclass(frozen=True, slots=True)
class CaseUsage:
    """Resource use charged by a single case."""

    steps: int = 0
    artifact_bytes: int = 0

    def __post_init__(self) -> None:
        require_uint64(self.steps, "steps")
        require_uint64(self.artifact_bytes, "artifact_bytes")

    def to_canonical(self) -> dict[str, Any]:
        return {"steps": self.steps, "artifact_bytes": self.artifact_bytes}


@dataclass(frozen=True, slots=True)
class CaseOutcomeRecord:
    """Kernel-owned record of what happened to one selected case."""

    case_digest: str
    disposition: CaseDisposition
    outcome: CaseOutcome
    oracle_result: OracleResult | None = None
    usage: CaseUsage = CaseUsage()
    reason: StopReason = StopReason.NONE

    def __post_init__(self) -> None:
        require_digest(self.case_digest, "case_digest")
        object.__setattr__(self, "disposition", CaseDisposition(self.disposition))
        object.__setattr__(self, "outcome", CaseOutcome(self.outcome))
        object.__setattr__(self, "reason", StopReason(self.reason))
        if self.oracle_result is not None and self.oracle_result.case_digest != self.case_digest:
            raise ValueError("oracle result case digest does not match the case record")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "case_digest": self.case_digest,
            "disposition": self.disposition.value,
            "outcome": self.outcome.value,
            "oracle_result": (
                None if self.oracle_result is None else self.oracle_result.to_canonical()
            ),
            "usage": self.usage.to_canonical(),
            "reason": self.reason.value,
        }


@dataclass(frozen=True, slots=True)
class Event:
    """Monotonically ordered state transition. Wall-clock data cannot determine ordering."""

    sequence: int
    campaign_id: str
    event_kind: EventKind
    case_digest: str | None = None
    payload: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        require_uint64(self.sequence, "sequence")
        require_identifier(self.campaign_id, "campaign_id")
        object.__setattr__(self, "event_kind", EventKind(self.event_kind))
        if self.case_digest is not None:
            require_digest(self.case_digest, "case_digest")
        object.__setattr__(self, "payload", _freeze(dict(self.payload)))

    def to_canonical(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "campaign_id": self.campaign_id,
            "event_kind": self.event_kind.value,
            "case_digest": self.case_digest,
            "payload": to_canonical_value(self.payload),
        }

    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


@dataclass(frozen=True, slots=True)
class CampaignResult:
    """Terminal disposition, counts, digests, budget use, and explicit stop reason.

    Semantic identity excludes host paths, process identifiers, and wall-clock timestamps, so an
    identical run produces an identical :meth:`semantic_digest`.
    """

    campaign_id: str
    disposition: CampaignDisposition
    stop_reason: StopReason
    campaign_digest: str
    selection_digest: str
    adapter_digest: str
    events_digest: str
    cases_selected: int
    cases_executed: int
    cases_skipped: int
    pass_count: int
    violation_count: int
    not_applicable_count: int
    insufficient_evidence_count: int
    oracle_error_count: int
    target_error_count: int
    failure_count: int
    steps_used: int
    elapsed_ms_used: int
    artifact_bytes_used: int
    evidence_root_digest: str
    case_outcomes: tuple[CaseOutcomeRecord, ...] = ()

    def __post_init__(self) -> None:
        require_identifier(self.campaign_id, "campaign_id")
        object.__setattr__(self, "disposition", CampaignDisposition(self.disposition))
        object.__setattr__(self, "stop_reason", StopReason(self.stop_reason))
        for label in (
            "campaign_digest",
            "selection_digest",
            "adapter_digest",
            "events_digest",
            "evidence_root_digest",
        ):
            require_digest(getattr(self, label), label)
        object.__setattr__(self, "case_outcomes", tuple(self.case_outcomes))
        self._require_consistent()

    def _require_consistent(self) -> None:
        if disposition_for_stop(self.stop_reason) is not self.disposition:
            raise DispositionError(
                f"stop reason {self.stop_reason.value} does not produce disposition "
                f"{self.disposition.value}"
            )
        for label in (
            "cases_selected",
            "cases_executed",
            "cases_skipped",
            "pass_count",
            "violation_count",
            "not_applicable_count",
            "insufficient_evidence_count",
            "oracle_error_count",
            "target_error_count",
            "failure_count",
            "steps_used",
            "elapsed_ms_used",
            "artifact_bytes_used",
        ):
            require_uint64(getattr(self, label), label)
        records = self.case_outcomes
        digests = [record.case_digest for record in records]
        if len(set(digests)) != len(digests):
            raise ValueError("case_outcomes contains a duplicate case digest")
        executed = sum(1 for record in records if record.disposition is CaseDisposition.EXECUTED)
        skipped = len(records) - executed
        if self.cases_executed != executed or self.cases_skipped != skipped:
            raise ValueError(
                f"cases_executed/cases_skipped do not match the case outcomes "
                f"({executed} executed, {skipped} skipped)"
            )
        if self.cases_executed + self.cases_skipped > self.cases_selected:
            raise ValueError("more cases were planned than were selected")
        outcome_counts: dict[CaseOutcome, int] = {}
        for record in records:
            if record.disposition is CaseDisposition.EXECUTED:
                outcome_counts[record.outcome] = outcome_counts.get(record.outcome, 0) + 1
        for outcome, label in (
            (CaseOutcome.PASS, "pass_count"),
            (CaseOutcome.VIOLATION, "violation_count"),
            (CaseOutcome.NOT_APPLICABLE, "not_applicable_count"),
            (CaseOutcome.INSUFFICIENT_EVIDENCE, "insufficient_evidence_count"),
            (CaseOutcome.ORACLE_ERROR, "oracle_error_count"),
            (CaseOutcome.TARGET_ERROR, "target_error_count"),
        ):
            if getattr(self, label) != outcome_counts.get(outcome, 0):
                raise ValueError(f"{label} does not match the case outcomes")
        failures = sum(getattr(self, label) for label in _FAILURE_COUNT_FIELDS)
        if self.failure_count != failures:
            raise ValueError("failure_count does not match the recorded failure outcomes")
        steps = sum(record.usage.steps for record in records)
        artifact_bytes = sum(record.usage.artifact_bytes for record in records)
        if self.steps_used != steps:
            raise ValueError("steps_used does not match the sum of case usage")
        if self.artifact_bytes_used != artifact_bytes:
            raise ValueError("artifact_bytes_used does not match the sum of case usage")

    @property
    def replay_identity(self) -> str:
        """Replay identity: validated inputs, selection, and adapter versions only."""
        return canonical_digest(
            {
                "campaign_digest": self.campaign_digest,
                "selection_digest": self.selection_digest,
                "adapter_digest": self.adapter_digest,
            }
        )

    def semantic_digest(self) -> str:
        """Campaign-result semantic digest over canonical bytes."""
        return canonical_digest(self.to_canonical())

    def to_canonical(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "disposition": self.disposition.value,
            "stop_reason": self.stop_reason.value,
            "campaign_digest": self.campaign_digest,
            "selection_digest": self.selection_digest,
            "adapter_digest": self.adapter_digest,
            "events_digest": self.events_digest,
            "replay_identity": self.replay_identity,
            "cases_selected": self.cases_selected,
            "cases_executed": self.cases_executed,
            "cases_skipped": self.cases_skipped,
            "pass_count": self.pass_count,
            "violation_count": self.violation_count,
            "not_applicable_count": self.not_applicable_count,
            "insufficient_evidence_count": self.insufficient_evidence_count,
            "oracle_error_count": self.oracle_error_count,
            "target_error_count": self.target_error_count,
            "failure_count": self.failure_count,
            "steps_used": self.steps_used,
            "elapsed_ms_used": self.elapsed_ms_used,
            "artifact_bytes_used": self.artifact_bytes_used,
            "evidence_root_digest": self.evidence_root_digest,
            "case_outcomes": [record.to_canonical() for record in self.case_outcomes],
        }
