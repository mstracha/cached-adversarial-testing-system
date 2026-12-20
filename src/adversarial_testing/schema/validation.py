"""Deterministic, bounded validation of ATS Core v1 records.

Schema selection is an explicit allowlist of the six ATS Core v1 record schemas. Names are matched
exactly against that allowlist before any path is formed, so traversal, absolute paths, remote
references, and arbitrary filesystem locations are rejected rather than resolved. Every schema
document is re-parsed, checked for non-local references, and passed through
``Draft202012Validator.check_schema`` before it can validate anything.

Work is bounded at every stage, not only at the final output. An input record is first canonicalized
into ordinary JSON data with a deterministic traversal order (mapping keys are emitted in canonical
sorted order, so equivalent mapping insertion orders traverse identically) under explicit canonical
byte, node, member, and depth budgets. Only then is the Draft 2020-12 validator consumed lazily and
up to a bounded number of errors are materialized, so an oversized or hostile record is rejected
early without an unbounded error list ever existing.

Diagnostics are structured, single-line, byte-stable, and bounded. A diagnostic message is a stable
value-free code or template derived from an allowlisted validator keyword and a structural path:
instance values, secret-like content, host paths, and exception text never appear in one. Diagnostics
are ordered by their canonical JSON pointer, then field, kind, and message, so semantically identical
input produces identical output regardless of mapping insertion order, locale, current working
directory, or filesystem order. Records that cannot be canonically encoded are reported as invalid
rather than raised, so malformed or unsupported input can never validate.

Cross-field rules that JSON Schema cannot express are enforced after structural validation for the
campaign-result record: terminal disposition and stop-reason compatibility, every count and budget
consistency invariant, and the replay identity recomputed from its canonical source digests. These
reproduce the invariants the integrated campaign kernel enforces when it constructs a campaign result.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Any, Final

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from jsonschema.exceptions import SchemaError, ValidationError  # type: ignore[import-untyped]
from jsonschema.validators import extend  # type: ignore[import-untyped]

from .canonical import canonical_digest

__all__ = [
    "CORE_SCHEMA_NAMES",
    "MAX_CANONICAL_BYTES",
    "MAX_DEPTH",
    "MAX_DIAGNOSTICS",
    "MAX_MEMBERS",
    "MAX_NODES",
    "MAX_RECORDS",
    "MAX_VALIDATOR_ERRORS",
    "SchemaLoadError",
    "SchemaSelectionError",
    "core_schema_names",
    "core_validator",
    "load_core_schema",
    "validate_record",
    "validate_records",
]

ATS_CORE_SCHEMA_BASE_URI: Final[str] = "https://musicshaper.dev/adversarial-testing/ats-core-v1/"
CORE_SCHEMA_NAMES: Final[frozenset[str]] = frozenset(
    {
        "campaign.schema.json",
        "target.schema.json",
        "attack-case.schema.json",
        "oracle-result.schema.json",
        "event.schema.json",
        "campaign-result.schema.json",
    }
)

MAX_DIAGNOSTICS: Final[int] = 32
MAX_RECORDS: Final[int] = 1024
MAX_MESSAGE_CHARS: Final[int] = 256
MAX_PATH_SEGMENTS: Final[int] = 24
MAX_PATH_SEGMENT_CHARS: Final[int] = 64

# Structural preflight budgets applied before any schema traversal.
MAX_CANONICAL_BYTES: Final[int] = 4_194_304
MAX_NODES: Final[int] = 200_000
MAX_MEMBERS: Final[int] = 100_000
MAX_DEPTH: Final[int] = 64
# Validator errors are consumed lazily and at most this many are ever materialized.
MAX_VALIDATOR_ERRORS: Final[int] = 256
MAX_SEMANTIC_DIAGNOSTICS: Final[int] = 64

_SCHEMA_NAME_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.schema\.json$"
)
_REF_KEYWORDS: Final[frozenset[str]] = frozenset({"$ref", "$dynamicRef"})
PAIR_ARRAY_KEYWORD: Final[str] = "x-ats-canonical-pair-array"
_CORE_SCHEMA_ROOT: Final[Path] = Path(__file__).resolve().parents[3] / "schemas" / "core"
CAMPAIGN_RESULT_SCHEMA: Final[str] = "campaign-result.schema.json"


def _strict_integer(checker: object, instance: object) -> bool:
    return isinstance(instance, int) and not isinstance(instance, bool)


# Draft 2020-12 treats 1.0 as an integer instance. The integrated campaign kernel requires real
# integers for every uint64 field, so the ATS Core type checker is narrowed to Python integers.
_STRICT_DRAFT_2020_12 = extend(
    Draft202012Validator,
    type_checker=Draft202012Validator.TYPE_CHECKER.redefine("integer", _strict_integer),
)


class SchemaSelectionError(ValueError):
    """Raised when a schema name is not an exact allowlisted ATS Core v1 schema name."""


class SchemaLoadError(ValueError):
    """Raised when an allowlisted schema document is unreadable or not a usable schema."""


def core_schema_names() -> tuple[str, ...]:
    """Return the allowlisted schema names in deterministic sorted order."""
    return tuple(sorted(CORE_SCHEMA_NAMES))


def _require_schema_name(name: object) -> str:
    if not isinstance(name, str):
        raise SchemaSelectionError("schema name must be a string")
    if name not in CORE_SCHEMA_NAMES:
        if not _SCHEMA_NAME_PATTERN.fullmatch(name):
            raise SchemaSelectionError("schema name is not a plain ATS Core v1 schema filename")
        raise SchemaSelectionError("schema name is not an allowlisted ATS Core schema")
    return name


def _reject_non_local_refs(node: Any, label: str) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in _REF_KEYWORDS and (not isinstance(value, str) or not value.startswith("#")):
                raise SchemaLoadError(
                    f"{label} contains a non-local {key}; only local pointers are permitted"
                )
            _reject_non_local_refs(value, label)
    elif isinstance(node, list):
        for item in node:
            _reject_non_local_refs(item, label)


def _check_schema_document(document: Any, label: str) -> dict[str, Any]:
    if not isinstance(document, dict):
        raise SchemaLoadError(f"{label} did not parse to a JSON object")
    identifier = document.get("$id")
    if identifier is not None and (
        not isinstance(identifier, str) or not identifier.startswith(ATS_CORE_SCHEMA_BASE_URI)
    ):
        raise SchemaLoadError(f"{label} declares an unexpected $id")
    _reject_non_local_refs(document, label)
    try:
        _STRICT_DRAFT_2020_12.check_schema(document)
    except SchemaError:
        raise SchemaLoadError(f"{label} is not a valid Draft 2020-12 schema") from None
    return document


def load_core_schema(name: str) -> dict[str, Any]:
    """Load one allowlisted ATS Core v1 schema by exact name.

    The name is matched against the closed allowlist before any path is built, the resolved file is
    confirmed to stay inside ``schemas/core``, and the parsed document is checked for non-local
    references and schema validity. Failure text names only the allowlisted schema name.
    """
    _require_schema_name(name)
    root = _CORE_SCHEMA_ROOT
    candidate = (root / name).resolve()
    if candidate.parent != root or not candidate.is_file():
        raise SchemaLoadError(f"schema {name!r} is not readable inside the ATS Core schema root")
    try:
        document = json.loads(candidate.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise SchemaLoadError(f"schema {name!r} could not be read") from None
    return _check_schema_document(document, f"schema {name!r}")


# ---------------------------------------------------------------------------
# Structural preflight: canonicalize, normalize, and budget before validating
# ---------------------------------------------------------------------------


class _PreflightError(Exception):
    """Raised internally when a record exceeds a structural budget or is unencodable."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _canonicalize(value: Any, depth: int, state: dict[str, int]) -> Any:
    """Project ``value`` onto ordinary JSON data with a deterministic member order.

    Mapping keys are emitted in canonical sorted order, so two equivalent mappings that differ only
    in insertion order produce the identical data and the identical traversal. Enumerations project
    onto their member value and objects exposing ``to_canonical`` project through it, matching the
    integrated kernel canonicalization. Node, member, depth, and canonical byte budgets are charged
    as the value is built, so oversized input is rejected during projection rather than after it.
    """
    if isinstance(value, Enum):
        return _canonicalize(value.value, depth, state)
    try:
        to_canonical = getattr(value, "to_canonical", None)
    except Exception:  # noqa: BLE001 - hostile descriptors must not escape or leak text
        raise _PreflightError("projectionFailure") from None
    if callable(to_canonical) and not isinstance(value, (dict, list, tuple, str, bytes)):
        try:
            canonical_value = to_canonical()
        except Exception:  # noqa: BLE001 - hostile projection failures must not escape or leak text
            raise _PreflightError("projectionFailure") from None
        return _canonicalize(canonical_value, depth, state)

    state["nodes"] += 1
    if state["nodes"] > MAX_NODES:
        raise _PreflightError("nodeBudget")

    if value is None:
        state["bytes"] += 4
        return value
    if isinstance(value, bool):
        state["bytes"] += 4 if value else 5
        return value
    if isinstance(value, int):
        state["bytes"] += len(repr(value))
        if state["bytes"] > MAX_CANONICAL_BYTES:
            raise _PreflightError("canonicalByteBudget")
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _PreflightError("nonFiniteNumber")
        state["bytes"] += len(repr(value))
        if state["bytes"] > MAX_CANONICAL_BYTES:
            raise _PreflightError("canonicalByteBudget")
        return value
    if isinstance(value, str):
        state["bytes"] += len(
            json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")
        )
        if state["bytes"] > MAX_CANONICAL_BYTES:
            raise _PreflightError("canonicalByteBudget")
        return value
    if depth > MAX_DEPTH:
        raise _PreflightError("depthBudget")
    if isinstance(value, (frozenset, set)):
        raise _PreflightError("unsupportedValue")
    if isinstance(value, Mapping):
        state["bytes"] += 2
        keys: list[str] = []
        for key in value:
            if not isinstance(key, str):
                raise _PreflightError("nonStringKey")
            state["members"] += 1
            if state["members"] > MAX_MEMBERS:
                raise _PreflightError("memberBudget")
            state["bytes"] += len(
                json.dumps(key, ensure_ascii=False, allow_nan=False).encode("utf-8")
            ) + 1
            if keys:
                state["bytes"] += 1
            if state["bytes"] > MAX_CANONICAL_BYTES:
                raise _PreflightError("canonicalByteBudget")
            keys.append(key)
        keys.sort()
        projected: dict[str, Any] = {}
        for key in keys:
            projected[key] = _canonicalize(value[key], depth + 1, state)
        return projected
    if isinstance(value, (list, tuple)):
        state["bytes"] += 2 + max(0, len(value) - 1)
        if state["bytes"] > MAX_CANONICAL_BYTES:
            raise _PreflightError("canonicalByteBudget")
        return [
            _canonicalize(item, depth + 1, state) for item in value
        ]
    raise _PreflightError("unsupportedValue")


def _preflight(record: Any) -> Any:
    """Return budgeted canonical data for ``record`` or raise :class:`_PreflightError`."""
    state = {"bytes": 0, "members": 0, "nodes": 0}
    canonical = _canonicalize(record, 0, state)
    state["bytes"] += 1
    if state["bytes"] > MAX_CANONICAL_BYTES:
        raise _PreflightError("canonicalByteBudget")
    return canonical


# ---------------------------------------------------------------------------
# Value-free diagnostics
# ---------------------------------------------------------------------------

# Structural keywords whose diagnostics name the offending member in a pointer.
_MEMBER_KEYWORDS: Final[frozenset[str]] = frozenset({"required", "additionalProperties"})
# Allowlisted validator keywords. A keyword outside this set still produces a diagnostic, but only
# with the generic template: an unexpected keyword must not smuggle instance text into a message.
_KEYWORD_CODES: Final[dict[str, str]] = {
    "additionalProperties": "one or more members are not declared by the closed schema object",
    "additionalItems": "the array carries more items than the closed schema array permits",
    "anyOf": "the value matches none of the permitted alternatives",
    "const": "the value is not the required constant",
    "enum": "the value is outside the closed enumeration",
    "exclusiveMaximum": "the value exceeds the permitted exclusive maximum",
    "exclusiveMinimum": "the value is below the permitted exclusive minimum",
    "format": "the value does not match the required format",
    "items": "an array item does not match the item schema",
    "maxItems": "the array carries more items than permitted",
    "maxLength": "the string is longer than permitted",
    "maxProperties": "the object has more members than permitted",
    "maximum": "the value exceeds the permitted maximum",
    "minItems": "the array carries fewer items than required",
    "minLength": "the string is shorter than required",
    "minProperties": "the object has fewer members than required",
    "minimum": "the value is below the permitted minimum",
    "multipleOf": "the value is not a multiple of the required divisor",
    "oneOf": "the value does not match exactly one permitted alternative",
    "pattern": "the string does not match the required pattern",
    "prefixItems": "an array item does not match its positional schema",
    "propertyNames": "an object member name is not permitted",
    "required": "a required member is absent",
    "type": "the value has an unexpected JSON type",
    "uniqueItems": "the array contains duplicate items",
}
_GENERIC_CODE: Final[str] = "the value does not match the schema"


def _escape_pointer_segment(segment: str) -> str:
    return segment.replace("~", "~0").replace("/", "~1")


def _untrusted_member_token(member: str) -> str:
    digest = hashlib.sha256(member.encode("utf-8")).hexdigest()[:16]
    return f"member-{digest}"


def _unescape_pointer_segment(segment: str) -> str:
    return segment.replace("~1", "/").replace("~0", "~")


def _pointer(path: Sequence[Any]) -> tuple[str, str | None]:
    """Bound and RFC 6901-escape an error path so pointers stay single-line and unambiguous."""
    segments: list[str] = []
    field: str | None = None
    for part in list(path)[:MAX_PATH_SEGMENTS]:
        if isinstance(part, str):
            if field is None:
                field = part[:MAX_PATH_SEGMENT_CHARS]
            segments.append(_escape_pointer_segment(part[:MAX_PATH_SEGMENT_CHARS]))
        else:
            segments.append(str(part))
    return "/" + "/".join(segments), field


def _single_line(message: str) -> str:
    collapsed = " ".join(message.split())
    if len(collapsed) > MAX_MESSAGE_CHARS:
        return collapsed[: MAX_MESSAGE_CHARS - 3] + "..."
    return collapsed


def _value_digest(value: Any) -> str | None:
    try:
        return canonical_digest(value)
    except (TypeError, ValueError):
        return None


def _diagnostic(
    pointer: str, field: str | None, kind: str, code: str, value: Any = None
) -> dict[str, Any]:
    return {
        "field": field,
        "kind": kind,
        "message": _single_line(code),
        "pointer": pointer,
        "severity": "error",
        "value_digest": _value_digest(value),
    }


def _member_names(error: ValidationError, keyword: str, limit: int) -> list[str]:
    """Name the object members a ``required`` or ``additionalProperties`` error is about.

    jsonschema reports one error per schema object for both keywords, so the offending members are
    recovered from the schema and instance rather than parsed out of the message text, which is never
    quoted.
    """
    schema, instance = error.schema, error.instance
    if not isinstance(instance, dict):
        return []
    if keyword == "required":
        return [name for name in schema.get("required", []) if name not in instance][:limit]
    known = set(schema.get("properties", {}))
    known.update(name for name in schema.get("patternProperties", {}) if name in instance)
    return sorted(name for name in instance if name not in known)[:limit]


def _diagnostics(error: ValidationError, limit: int) -> list[dict[str, Any]]:
    """Project one validator error onto bounded, value-free diagnostics.

    The message is a fixed template chosen from the allowlisted keyword; the instance value is only
    ever carried as a SHA-256 digest.
    """
    base_pointer, base_field = _pointer(error.absolute_path)
    kind = str(error.validator)
    code = _KEYWORD_CODES.get(kind, _GENERIC_CODE)
    members = _member_names(error, kind, limit) if kind in _MEMBER_KEYWORDS else []
    diagnostics: list[dict[str, Any]] = []
    for member in (members or [""])[:limit]:
        if member:
            safe_member = (
                _untrusted_member_token(member)
                if kind == "additionalProperties"
                else member
            )
            escaped = _escape_pointer_segment(safe_member)
            pointer = f"{base_pointer}/{escaped}" if base_pointer != "/" else f"/{escaped}"
            field: str | None = safe_member
            value: Any = None
        else:
            pointer, field, value = base_pointer, base_field, error.instance
        diagnostics.append(_diagnostic(pointer, field, kind, code, value))
    return diagnostics


def _unsupported_diagnostic(code: str) -> dict[str, Any]:
    return _diagnostic("/", None, "unsupported_input", code)


def _unsupported(code: str, schema_name: str) -> dict[str, Any]:
    return _result(schema_name, None, [_unsupported_diagnostic(code)])


# ---------------------------------------------------------------------------
# Canonical (key, value) pair arrays
# ---------------------------------------------------------------------------


def _pair_array_pointers(node: Any, found: list[str]) -> None:
    """Collect record pointers of arrays declared as canonical (key, value) pair arrays.

    JSON Schema cannot compare sibling items, so a schema document names the boundary with the
    allowlisted ``x-ats-canonical-pair-array`` annotation, whose value is the JSON pointer of the
    record array it applies to. The validator then enforces key uniqueness and key ordering there.
    Only that one annotation keyword is honoured, and only when it is a pointer string.
    """
    if isinstance(node, dict):
        annotation = node.get(PAIR_ARRAY_KEYWORD)
        if isinstance(annotation, str) and (annotation == "" or annotation.startswith("/")):
            found.append(annotation)
        for value in node.values():
            _pair_array_pointers(value, found)
    elif isinstance(node, list):
        for item in node:
            _pair_array_pointers(item, found)


def _pair_array_locations(schema: dict[str, Any]) -> tuple[str, ...]:
    found: list[str] = []
    _pair_array_pointers(schema, found)
    return tuple(sorted(found))


def _resolve_pointer(document: Any, pointer: str) -> Any:
    current = document
    for raw in pointer.lstrip("/").split("/") if pointer.strip("/") else []:
        key = _unescape_pointer_segment(raw)
        if isinstance(current, list):
            if not key.isdigit() or int(key) >= len(current):
                return None
            current = current[int(key)]
        elif isinstance(current, dict) and key in current:
            current = current[key]
        else:
            return None
    return current


def _pair_array_diagnostics(
    schema: dict[str, Any], record: Any, limit: int = MAX_SEMANTIC_DIAGNOSTICS
) -> list[dict[str, Any]]:
    """Report duplicate or unsorted keys inside canonical pair arrays of ``record``.

    At most ``limit`` diagnostics are produced, so a wide pair array cannot expand into an unbounded
    number of them. Payload keys are structural identifiers, so they appear in the pointer only.
    """
    diagnostics: list[dict[str, Any]] = []
    for pointer in _pair_array_locations(schema):
        array = _resolve_pointer(record, pointer)
        if not isinstance(array, list):
            continue
        previous: str | None = None
        seen: set[str] = set()
        for index, item in enumerate(array):
            if len(diagnostics) >= limit:
                return diagnostics
            if not isinstance(item, list) or not item or not isinstance(item[0], str):
                continue
            key = item[0]
            where = f"{pointer}/{index}"
            safe_key = _untrusted_member_token(key)
            if key in seen:
                diagnostics.append(
                    _diagnostic(
                        where,
                        safe_key,
                        "uniquePairKeys",
                        "pair array contains a duplicate key",
                    )
                )
            elif previous is not None and key < previous:
                diagnostics.append(
                    _diagnostic(
                        where,
                        safe_key,
                        "sortedPairKeys",
                        "pair array keys must be in sorted order",
                    )
                )
            seen.add(key)
            previous = key
    return diagnostics


# ---------------------------------------------------------------------------
# Campaign-result semantics that JSON Schema cannot express
# ---------------------------------------------------------------------------

# Mirrors the integrated campaign kernel stop-reason to disposition mapping.
_DISPOSITION_BY_STOP_REASON: Final[dict[str, str]] = {
    "work_complete": "completed",
    "validation_failure": "rejected",
    "cancellation": "cancelled",
    "operator_request": "cancelled",
    "case_budget": "budget_exhausted",
    "step_budget": "budget_exhausted",
    "elapsed_budget": "budget_exhausted",
    "artifact_byte_budget": "budget_exhausted",
    "failure_budget": "budget_exhausted",
    "target_failure": "infrastructure_failed",
    "oracle_failure": "infrastructure_failed",
    "evidence_unreliable": "infrastructure_failed",
    "digest_conflict": "infrastructure_failed",
    "unsafe_artifact_path": "infrastructure_failed",
}
_OUTCOME_COUNT_FIELDS: Final[tuple[tuple[str, str], ...]] = (
    ("pass", "pass_count"),
    ("violation", "violation_count"),
    ("not_applicable", "not_applicable_count"),
    ("insufficient_evidence", "insufficient_evidence_count"),
    ("oracle_error", "oracle_error_count"),
    ("target_error", "target_error_count"),
)
_FAILURE_COUNT_FIELDS: Final[tuple[str, ...]] = (
    "insufficient_evidence_count",
    "oracle_error_count",
    "target_error_count",
)
_UINT64_FIELDS: Final[tuple[str, ...]] = (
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
)
_UINT64_LIMIT: Final[int] = 18446744073709551615


def _semantic(pointer: str, field: str | None, code: str) -> dict[str, Any]:
    return _diagnostic(pointer, field, "semantic", code)


def _is_uint64(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _UINT64_LIMIT


def _campaign_result_diagnostics(record: Any) -> list[dict[str, Any]]:
    """Enforce the campaign-result invariants the integrated model enforces on construction.

    Structural rules already ran; this pass only recomputes derived and cross-field facts, so every
    diagnostic is a fixed code and no instance value is ever quoted.
    """
    diagnostics: list[dict[str, Any]] = []

    def reject(pointer: str, field: str | None, code: str) -> None:
        if len(diagnostics) < MAX_SEMANTIC_DIAGNOSTICS:
            diagnostics.append(_semantic(pointer, field, code))

    if not isinstance(record, dict):
        return diagnostics
    stop_reason = record.get("stop_reason")
    disposition = record.get("disposition")
    expected = _DISPOSITION_BY_STOP_REASON.get(stop_reason) if isinstance(stop_reason, str) else None
    if expected is None:
        reject("/stop_reason", "stop_reason", "stop reason has no terminal disposition")
    elif disposition != expected:
        reject(
            "/disposition",
            "disposition",
            "disposition is not the terminal disposition of the stop reason",
        )
    for field in _UINT64_FIELDS:
        if not _is_uint64(record.get(field)):
            reject(f"/{field}", field, "counter must be an unsigned 64-bit integer")
    outcomes = record.get("case_outcomes")
    if not isinstance(outcomes, list):
        return diagnostics
    seen: set[str] = set()
    executed = 0
    skipped = 0
    outcome_counts: dict[str, int] = {}
    steps = 0
    artifact_bytes = 0
    for index, item in enumerate(outcomes):
        if not isinstance(item, dict):
            continue
        case_digest = item.get("case_digest")
        if isinstance(case_digest, str):
            if case_digest in seen:
                reject(
                    f"/case_outcomes/{index}/case_digest",
                    None,
                    "case outcomes contain a duplicate case digest",
                )
            seen.add(case_digest)
        record_executed = item.get("disposition") == "executed"
        executed += 1 if record_executed else 0
        skipped += 0 if record_executed else 1
        if record_executed and isinstance(item.get("outcome"), str):
            outcome = str(item.get("outcome"))
            outcome_counts[outcome] = outcome_counts.get(outcome, 0) + 1
        usage = item.get("usage")
        if isinstance(usage, dict):
            steps_value = usage.get("steps")
            bytes_value = usage.get("artifact_bytes")
            if isinstance(steps_value, int) and not isinstance(steps_value, bool):
                steps += steps_value
            if isinstance(bytes_value, int) and not isinstance(bytes_value, bool):
                artifact_bytes += bytes_value
        oracle_result = item.get("oracle_result")
        if isinstance(oracle_result, dict) and oracle_result.get("case_digest") != case_digest:
            reject(
                f"/case_outcomes/{index}/oracle_result/case_digest",
                None,
                "oracle result case digest does not match the case record",
            )
    if record.get("cases_executed") != executed:
        reject(
            "/cases_executed",
            "cases_executed",
            "cases_executed does not match the case outcomes",
        )
    if record.get("cases_skipped") != skipped:
        reject(
            "/cases_skipped",
            "cases_skipped",
            "cases_skipped does not match the case outcomes",
        )
    selected = record.get("cases_selected")
    if (
        isinstance(selected, int)
        and not isinstance(selected, bool)
        and executed + skipped > selected
    ):
        reject(
            "/cases_selected",
            "cases_selected",
            "more cases were planned than were selected",
        )
    for outcome, field in _OUTCOME_COUNT_FIELDS:
        if record.get(field) != outcome_counts.get(outcome, 0):
            reject(f"/{field}", field, f"{field} does not match the case outcomes")
    failures = 0
    failures_valid = True
    for field in _FAILURE_COUNT_FIELDS:
        value = record.get(field)
        if isinstance(value, int) and not isinstance(value, bool):
            failures += value
        else:
            failures_valid = False
    if failures_valid and record.get("failure_count") != failures:
        reject(
            "/failure_count",
            "failure_count",
            "failure_count does not match the recorded failure outcomes",
        )
    if record.get("steps_used") != steps:
        reject("/steps_used", "steps_used", "steps_used does not match the sum of case usage")
    if record.get("artifact_bytes_used") != artifact_bytes:
        reject(
            "/artifact_bytes_used",
            "artifact_bytes_used",
            "artifact_bytes_used does not match the sum of case usage",
        )
    sources = {
        "campaign_digest": record.get("campaign_digest"),
        "selection_digest": record.get("selection_digest"),
        "adapter_digest": record.get("adapter_digest"),
    }
    if all(isinstance(value, str) for value in sources.values()) and record.get(
        "replay_identity"
    ) != canonical_digest(sources):
        reject(
            "/replay_identity",
            "replay_identity",
            "replay identity does not match its canonical source digests",
        )
    return diagnostics


_SEMANTIC_CHECKS: Final[dict[str, Any]] = {CAMPAIGN_RESULT_SCHEMA: _campaign_result_diagnostics}


@lru_cache(maxsize=len(CORE_SCHEMA_NAMES))
def core_validator(name: str) -> Draft202012Validator:
    """Return the cached Draft 2020-12 validator for one allowlisted schema name."""
    return _STRICT_DRAFT_2020_12(load_core_schema(name))


# ---------------------------------------------------------------------------
# Result assembly
# ---------------------------------------------------------------------------


def _sort_key(diagnostic: dict[str, Any]) -> tuple[str, str, str, str]:
    field = diagnostic["field"] or ""
    return (diagnostic["pointer"], field, diagnostic["kind"], diagnostic["message"])


def _result(
    schema_name: str, record_digest: str | None, diagnostics: list[dict[str, Any]]
) -> dict[str, Any]:
    ordered = sorted(diagnostics, key=_sort_key)
    truncated = len(ordered) > MAX_DIAGNOSTICS
    kept = ordered[:MAX_DIAGNOSTICS]
    return {
        "diagnostics": kept,
        "diagnostics_truncated": truncated,
        "diagnostic_count": len(ordered),
        "record_digest": record_digest,
        "schema_name": schema_name,
        "status": "valid" if not ordered else "invalid",
        "valid": not ordered,
    }


def validate_record(record: Any, schema_name: str) -> dict[str, Any]:
    """Validate ``record`` against one allowlisted ATS Core v1 schema.

    Returns a structured result with a lowercase SHA-256 ``record_digest`` over the record's
    canonical bytes, a ``status`` of ``valid`` or ``invalid``, and bounded value-free diagnostics
    ordered by canonical JSON pointer. Malformed, non-finite, oversized, or otherwise unencodable
    input is reported as invalid with no digest rather than raised, so it can never validate.
    """
    _require_schema_name(schema_name)
    try:
        canonical = _preflight(record)
    except _PreflightError as preflight_error:
        return _unsupported(preflight_error.code, schema_name)
    except RecursionError:
        return _unsupported("depthBudget", schema_name)
    except Exception:  # noqa: BLE001 - hostile container protocols must not leak exception text
        return _unsupported("projectionFailure", schema_name)
    try:
        digest = canonical_digest(canonical)
    except (TypeError, ValueError):
        return _unsupported("unsupportedValue", schema_name)
    validator = core_validator(schema_name)
    diagnostics: list[dict[str, Any]] = []
    try:
        # Consumed lazily: at most MAX_VALIDATOR_ERRORS errors are ever materialized.
        for validation_error in validator.iter_errors(canonical):
            remaining = MAX_VALIDATOR_ERRORS - len(diagnostics)
            if remaining <= 0:
                break
            diagnostics.extend(_diagnostics(validation_error, remaining))
    except (KeyError, RecursionError, TypeError, ValueError):
        return _unsupported("validatorFailure", schema_name)
    try:
        diagnostics.extend(_pair_array_diagnostics(validator.schema, canonical))
        check = _SEMANTIC_CHECKS.get(schema_name)
        if check is not None:
            diagnostics.extend(check(canonical))
    except (KeyError, RecursionError, TypeError, ValueError):
        return _unsupported("validatorFailure", schema_name)
    return _result(schema_name, digest, diagnostics)


def validate_records(records: Sequence[Any], schema_name: str) -> dict[str, Any]:
    """Validate a bounded batch of records against one allowlisted ATS Core v1 schema.

    The batch digest is the canonical digest of the per-record digests in input order, and the
    per-record results are returned in input order.
    """
    _require_schema_name(schema_name)
    if isinstance(records, (str, bytes)) or not isinstance(records, Sequence):
        raise TypeError("records must be a sequence of records")
    if len(records) > MAX_RECORDS:
        raise ValueError(f"records is limited to {MAX_RECORDS} entries")
    results = [validate_record(record, schema_name) for record in records]
    digests = [result["record_digest"] for result in results]
    try:
        batch_digest = canonical_digest(digests)
    except (TypeError, ValueError):
        return _unsupported("unsupportedValue", schema_name)
    return {
        "batch_digest": batch_digest,
        "invalid_count": sum(1 for result in results if not result["valid"]),
        "record_count": len(records),
        "results": results,
        "schema_name": schema_name,
        "status": "valid" if all(result["valid"] for result in results) else "invalid",
        "valid": all(result["valid"] for result in results),
    }
