"""Closed adapter value types and the injected adapter protocols.

ATS Core v1 keeps state transitions, budgets, event ordering, and result semantics inside the
kernel. Adapters are injected capabilities with typed inputs and outputs, so this module re-exports
the kernel-owned request and report values and adds the bounded observation and verdict values plus
the adapter protocols the fake implementations satisfy.

Nothing here reads a clock, an environment variable, a socket, a process table, or a random source.
Every environmental input an adapter needs -- declared case behaviour, elapsed time, and the
content-identity function -- is an explicit constructor argument.

Evidence identity is a value, not a naming convention: an :class:`EvidenceBinding` pairs one evidence
label with the content identity of the observation content retained under that label, so a digest
cannot be recomputed from case identity alone and an oracle can check that the evidence it credits a
verdict with is the evidence it was actually shown.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Final, Protocol, runtime_checkable

from adversarial_testing.campaign import (
    CaseRequest,
    KernelError,
    OracleAdapter,
    OracleOutcome,
    OracleRequest,
    OracleResult,
    TargetAdapter,
    TargetReport,
    canonical_digest,
)
from adversarial_testing.campaign.models import (
    MAX_ARTIFACT_PATHS,
    MAX_EXPLANATION_CHARS,
    MalformedReportError,
    require_bounded_strings,
    require_digest,
    require_uint64,
    to_canonical_value,
)

__all__ = [
    "EVIDENCE_LABEL_PATTERN",
    "MAX_ARTIFACT_PATHS",
    "MAX_EVIDENCE_LABEL_CHARS",
    "MAX_OBSERVATION_FIELDS",
    "MAX_OBSERVATION_KEY_CHARS",
    "MAX_OBSERVATION_VALUE_CHARS",
    "OBSERVATION_KEY_PATTERN",
    "ORACLE_OUTCOME_BY_VERDICT",
    "REASON_CODE_PATTERN",
    "AdapterError",
    "CaseIdentity",
    "CaseRequest",
    "ContentIdentity",
    "ElapsedClock",
    "EvidenceBinding",
    "MalformedReportError",
    "Observation",
    "ObservationFault",
    "ObservationOutcome",
    "ObservationSource",
    "ObservationStatus",
    "OracleAdapter",
    "OracleOutcome",
    "OracleRequest",
    "OracleResult",
    "OracleVerdict",
    "OracleVerdictAdapter",
    "PredicateState",
    "TargetAdapter",
    "TargetFaultKind",
    "TargetOutcomeAdapter",
    "TargetReport",
    "UnavailableReason",
    "canonical_expectation",
    "is_evidence_label",
    "is_verdict_value",
    "oracle_outcome_for_verdict",
    "sha256_content_identity",
    "verdict_values",
]

MAX_OBSERVATION_FIELDS: Final[int] = 32
MAX_OBSERVATION_KEY_CHARS: Final[int] = 64
MAX_OBSERVATION_VALUE_CHARS: Final[int] = 256
MAX_EVIDENCE_LABEL_CHARS: Final[int] = 128
OBSERVATION_KEY_PATTERN: Final[str] = r"[a-z][a-z0-9_]{0,63}"
REASON_CODE_PATTERN: Final[str] = r"[a-z][a-z0-9_]{0,63}"
EVIDENCE_LABEL_PATTERN: Final[str] = r"[a-z][a-z0-9_.:-]{0,127}"
DIGEST_HEX_PATTERN: Final[str] = r"[0-9a-f]{64}"

_CODE_PATTERN: Final[re.Pattern[str]] = re.compile(r"[a-z][a-z0-9_]{0,63}")
_EVIDENCE_LABEL_RE: Final[re.Pattern[str]] = re.compile(EVIDENCE_LABEL_PATTERN)

#: The three distinct verdicts an oracle may reach. ``indeterminate`` is a first-class verdict: it
#: is never coerced into ``pass`` or ``fail``, and it is not the same thing as an error.
_VERDICTS: Final[tuple[str, ...]] = ("pass", "fail", "indeterminate")
_VERDICT_SET: Final[frozenset[str]] = frozenset(_VERDICTS)

#: The single mapping from an oracle verdict onto a closed ATS Core v1 oracle outcome.
ORACLE_OUTCOME_BY_VERDICT: Final[dict[str, OracleOutcome]] = {
    "pass": OracleOutcome.PASS,
    "fail": OracleOutcome.VIOLATION,
    "indeterminate": OracleOutcome.INSUFFICIENT_EVIDENCE,
}


class AdapterError(KernelError):
    """Raised when an adapter is configured or called with unusable values."""


def verdict_values() -> tuple[str, ...]:
    """Return the closed verdict vocabulary in its declared order."""
    return _VERDICTS


def is_verdict_value(value: object) -> bool:
    """Report whether ``value`` is one of the three closed verdict values."""
    return isinstance(value, str) and value in _VERDICT_SET


def is_evidence_label(value: object) -> bool:
    """Report whether ``value`` is a closed evidence label."""
    return (
        isinstance(value, str)
        and len(value) <= MAX_EVIDENCE_LABEL_CHARS
        and _EVIDENCE_LABEL_RE.fullmatch(value) is not None
    )


def oracle_outcome_for_verdict(verdict: str) -> OracleOutcome:
    """Project a verdict onto its closed oracle outcome without collapsing the two."""
    try:
        return ORACLE_OUTCOME_BY_VERDICT[verdict]
    except KeyError:
        raise AdapterError(f"verdict {verdict!r} is not a closed oracle verdict") from None


# ---------------------------------------------------------------------------
# Closed vocabularies
# ---------------------------------------------------------------------------


class ObservationStatus(str, Enum):
    """How a target outcome was produced. ``FAILED`` carries no observation at all."""

    OBSERVED = "observed"
    FAILED = "failed"


class TargetFaultKind(str, Enum):
    """The closed set of injectable target faults."""

    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    MALFORMED = "malformed"


class UnavailableReason(str, Enum):
    """Why a target declares itself unavailable, as closed data rather than an exception."""

    NOT_PROVISIONED = "not_provisioned"
    WITHDRAWN = "withdrawn"
    OPERATOR_HOLD = "operator_hold"


class PredicateState(str, Enum):
    """The closed three-valued result of one declared observation predicate."""

    SATISFIED = "satisfied"
    VIOLATED = "violated"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Bounded observation data
# ---------------------------------------------------------------------------


def _freeze(value: Any) -> Any:
    """Return an immutable copy of already-canonical JSON data."""
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


def _require_bounded_canonical(value: Any) -> None:
    if isinstance(value, str):
        if len(value) > MAX_OBSERVATION_VALUE_CHARS:
            raise AdapterError(
                "observation string values are limited to "
                f"{MAX_OBSERVATION_VALUE_CHARS} characters"
            )
        return
    if isinstance(value, dict):
        for item in value.values():
            _require_bounded_canonical(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _require_bounded_canonical(item)


def _bounded_strings(
    values: object,
    label: str,
    *,
    max_items: int,
    max_chars: int,
    pattern: str | None = None,
) -> tuple[str, ...]:
    """Apply the kernel's bounded-string rules, reporting violations as adapter errors."""
    try:
        return require_bounded_strings(
            values,
            label,
            max_items=max_items,
            max_chars=max_chars,
            pattern=pattern,
        )
    except MalformedReportError as error:
        raise AdapterError(str(error)) from error


def canonical_expectation(value: Any) -> Any:
    """Copy a declared expectation into bounded, immutable canonical data.

    A predicate expectation is compared against a frozen observation field, so it has to be frozen
    the same way; otherwise a declared list or dict expectation could never match the observation.
    """
    return _bounded_observation_value(value)


def _bounded_observation_value(value: Any) -> Any:
    """Copy one observation value into closed, bounded, immutable canonical data."""
    if isinstance(value, str) and len(value) > MAX_OBSERVATION_VALUE_CHARS:
        raise AdapterError(
            f"observation string values are limited to {MAX_OBSERVATION_VALUE_CHARS} characters"
        )
    try:
        canonical = to_canonical_value(value)
    except (TypeError, ValueError) as error:
        raise AdapterError(f"observation value is not canonically encodable: {value!r}") from error
    _require_bounded_canonical(canonical)
    return _freeze(canonical)


@dataclass(frozen=True, slots=True)
class EvidenceBinding:
    """One retained evidence item: its label and the identity of the content under that label.

    ``digest`` is the content identity of the observation data retained under ``label``, so the pair
    is what makes evidence non-substitutable: equivalent bound content shares one digest, and a
    change to that content changes it.
    """

    label: str
    digest: str

    def __post_init__(self) -> None:
        if not is_evidence_label(self.label):
            raise AdapterError(
                f"evidence label must match {EVIDENCE_LABEL_PATTERN} and be at most "
                f"{MAX_EVIDENCE_LABEL_CHARS} characters, got {self.label!r}"
            )
        try:
            object.__setattr__(self, "digest", require_digest(self.digest, "evidence digest"))
        except ValueError as error:
            raise AdapterError(str(error)) from error

    def to_canonical(self) -> dict[str, Any]:
        return {"label": self.label, "digest": self.digest}


def _freeze_evidence(value: object) -> tuple[EvidenceBinding, ...]:
    if isinstance(value, (str, bytes, EvidenceBinding)) or not isinstance(value, (list, tuple)):
        raise AdapterError("evidence must be a sequence of EvidenceBinding values")
    bindings = tuple(value)
    if len(bindings) > MAX_OBSERVATION_FIELDS:
        raise AdapterError(
            f"evidence items are limited to {MAX_OBSERVATION_FIELDS}, got {len(bindings)}"
        )
    for binding in bindings:
        if not isinstance(binding, EvidenceBinding):
            raise AdapterError(f"evidence item must be an EvidenceBinding, got {binding!r}")
    return bindings


def _freeze_labels(value: object) -> tuple[str, ...]:
    return _bounded_strings(
        value,
        "evidence_labels",
        max_items=MAX_OBSERVATION_FIELDS,
        max_chars=MAX_EVIDENCE_LABEL_CHARS,
        pattern=EVIDENCE_LABEL_PATTERN,
    )


@dataclass(frozen=True, slots=True)
class Observation:
    """Bounded, immutable observation data produced for one case.

    Fields are validated, copied, and frozen at construction, so an adapter cannot leak a
    caller-owned mutable container, an unbounded string, or a non-canonical value into the kernel,
    and a later mutation of the caller's input cannot change an already-returned observation.

    Evidence is declared either as content-bound :class:`EvidenceBinding` values or as bare labels
    that name evidence with no retained content. Both spellings keep their declared order, and
    :attr:`evidence_labels` is the label sequence in either case.
    """

    fields: Mapping[str, Any] | None = None
    evidence: tuple[EvidenceBinding, ...] = ()
    evidence_labels: tuple[str, ...] = ()
    steps: int = 0
    artifact_bytes: int = 0

    def __post_init__(self) -> None:
        require_uint64(self.steps, "steps")
        require_uint64(self.artifact_bytes, "artifact_bytes")
        source: dict[str, Any] = {} if self.fields is None else dict(self.fields)
        if len(source) > MAX_OBSERVATION_FIELDS:
            raise AdapterError(
                f"observation fields are limited to {MAX_OBSERVATION_FIELDS}, got {len(source)}"
            )
        frozen: dict[str, Any] = {}
        for key, value in source.items():
            if (
                not isinstance(key, str)
                or len(key) > MAX_OBSERVATION_KEY_CHARS
                or re.fullmatch(OBSERVATION_KEY_PATTERN, key) is None
            ):
                raise AdapterError(
                    f"observation field key must match {OBSERVATION_KEY_PATTERN}, got {key!r}"
                )
            frozen[key] = _bounded_observation_value(value)
        object.__setattr__(self, "fields", MappingProxyType(frozen))
        object.__setattr__(self, "evidence", _freeze_evidence(self.evidence))
        object.__setattr__(self, "evidence_labels", _freeze_labels(self.evidence_labels))

    @property
    def retained_evidence_digests(self) -> tuple[str, ...]:
        """Digests of the evidence actually bound to this observation, in declared order."""
        return tuple(binding.digest for binding in self.evidence)

    def binding_for(self, label: str) -> EvidenceBinding | None:
        """The binding recorded under ``label``, or ``None`` when it carries no content."""
        for binding in self.evidence:
            if binding.label == label:
                return binding
        return None

    def to_canonical(self) -> dict[str, Any]:
        """Return fresh, JSON-compatible data that shares no container with this value."""
        declared = self.fields
        content: Mapping[str, Any] = MappingProxyType({}) if declared is None else declared
        return {
            "fields": {key: to_canonical_value(content[key]) for key in sorted(content)},
            "evidence": [binding.to_canonical() for binding in self.evidence],
            "evidence_labels": list(self.evidence_labels),
            "steps": self.steps,
            "artifact_bytes": self.artifact_bytes,
        }


@dataclass(frozen=True, slots=True)
class ObservationFault:
    """Bounded structured description of why a target produced no observation."""

    kind: TargetFaultKind
    reason_code: str
    detail: str = ""
    elapsed_ms: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", TargetFaultKind(self.kind))
        reason_code = self.reason_code
        if not isinstance(reason_code, str) or _CODE_PATTERN.fullmatch(reason_code) is None:
            raise AdapterError(
                f"reason_code must match {REASON_CODE_PATTERN}, got {self.reason_code!r}"
            )
        if not isinstance(self.detail, str):
            raise AdapterError("fault detail must be a string")
        if len(self.detail) > MAX_EXPLANATION_CHARS:
            raise AdapterError(f"fault detail is limited to {MAX_EXPLANATION_CHARS} characters")
        if self.elapsed_ms is not None:
            require_uint64(self.elapsed_ms, "elapsed_ms")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "reason_code": self.reason_code,
            "detail": self.detail,
            "elapsed_ms": self.elapsed_ms,
        }


@dataclass(frozen=True, slots=True)
class ObservationOutcome:
    """Either a bounded observation or a bounded fault for one case, never both."""

    status: ObservationStatus
    observation: Observation | None = None
    fault: ObservationFault | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "status", ObservationStatus(self.status))
        if self.status is ObservationStatus.OBSERVED:
            if not isinstance(self.observation, Observation):
                raise AdapterError("an observed outcome requires an Observation")
            if self.fault is not None:
                raise AdapterError("an observed outcome cannot carry a fault")
            return
        if not isinstance(self.fault, ObservationFault):
            raise AdapterError("a failed outcome requires an ObservationFault")
        if self.observation is not None:
            raise AdapterError("a failed outcome cannot carry an observation")

    @classmethod
    def observed(cls, observation: Observation) -> ObservationOutcome:
        return cls(ObservationStatus.OBSERVED, observation=observation)

    @classmethod
    def failed(cls, fault: ObservationFault) -> ObservationOutcome:
        return cls(ObservationStatus.FAILED, fault=fault)

    @property
    def is_observed(self) -> bool:
        return self.status is ObservationStatus.OBSERVED

    def to_canonical(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "observation": None if self.observation is None else self.observation.to_canonical(),
            "fault": None if self.fault is None else self.fault.to_canonical(),
        }


@dataclass(frozen=True, slots=True)
class OracleVerdict:
    """Structured evidence behind one verdict, before projection onto a kernel record.

    ``retained_evidence_digests`` records the evidence identities the verdict was computed from. A
    ``pass`` verdict requires at least one of them, so a verdict can never credit evidence that was
    not actually retained for the case.
    """

    verdict: str
    reason_codes: tuple[str, ...] = ()
    evidence_labels: tuple[str, ...] = ()
    retained_evidence_digests: tuple[str, ...] = ()
    predicate_results: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not is_verdict_value(self.verdict):
            raise AdapterError(
                f"verdict must be one of {', '.join(_VERDICTS)}, got {self.verdict!r}"
            )
        object.__setattr__(
            self,
            "reason_codes",
            _bounded_strings(
                self.reason_codes,
                "reason_codes",
                max_items=MAX_OBSERVATION_FIELDS,
                max_chars=MAX_OBSERVATION_KEY_CHARS,
                pattern=REASON_CODE_PATTERN,
            ),
        )
        object.__setattr__(
            self,
            "evidence_labels",
            _bounded_strings(
                self.evidence_labels,
                "evidence_labels",
                max_items=MAX_OBSERVATION_FIELDS,
                max_chars=MAX_EVIDENCE_LABEL_CHARS,
                pattern=EVIDENCE_LABEL_PATTERN,
            ),
        )
        object.__setattr__(
            self,
            "retained_evidence_digests",
            _bounded_strings(
                self.retained_evidence_digests,
                "retained_evidence_digests",
                max_items=MAX_OBSERVATION_FIELDS,
                max_chars=64,
                pattern=DIGEST_HEX_PATTERN,
            ),
        )
        if self.verdict == "pass" and not self.retained_evidence_digests:
            raise AdapterError("a pass verdict requires nonempty retained evidence")
        object.__setattr__(
            self, "predicate_results", _freeze_predicate_results(self.predicate_results)
        )

    def to_canonical(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "reason_codes": list(self.reason_codes),
            "evidence_labels": list(self.evidence_labels),
            "retained_evidence_digests": list(self.retained_evidence_digests),
            "predicate_results": [[name, state] for name, state in self.predicate_results],
        }


def _freeze_predicate_results(results: object) -> tuple[tuple[str, str], ...]:
    frozen: list[tuple[str, str]] = []
    seen: set[str] = set()
    if isinstance(results, (str, bytes)) or not isinstance(results, (list, tuple)):
        raise AdapterError("predicate_results must be a sequence of (name, state) pairs")
    for entry in results:
        if (
            isinstance(entry, (str, bytes))
            or not isinstance(entry, (list, tuple))
            or len(entry) != 2
        ):
            raise AdapterError(f"predicate result must be a (name, state) pair, got {entry!r}")
        name, state = entry
        if not isinstance(name, str) or _CODE_PATTERN.fullmatch(name) is None:
            raise AdapterError(f"predicate name must match {REASON_CODE_PATTERN}, got {name!r}")
        if name in seen:
            raise AdapterError(f"predicate result names must be unique: {name!r}")
        seen.add(name)
        try:
            closed_state = PredicateState(state).value
        except ValueError:
            raise AdapterError(f"predicate state is not closed: {state!r}") from None
        frozen.append((name, closed_state))
    return tuple(frozen)


# ---------------------------------------------------------------------------
# Explicit capabilities
# ---------------------------------------------------------------------------


class ContentIdentity(Protocol):
    """Explicit content-identity capability: a pure digest of canonical data."""

    def __call__(self, value: object) -> str: ...


class ElapsedClock(Protocol):
    """Explicit elapsed-time source in milliseconds, supplied by the caller."""

    def __call__(self) -> int: ...


@runtime_checkable
class CaseIdentity(Protocol):
    """The request fields an adapter may read without knowing which request it was given.

    Both kernel requests carry these fields, so a target observation and an oracle verdict for the
    same case are computed from the same identity even though the oracle is handed an
    :class:`~adversarial_testing.campaign.OracleRequest` and the target an
    :class:`~adversarial_testing.campaign.CaseRequest`.
    """

    @property
    def case_id(self) -> str: ...

    @property
    def case_digest(self) -> str: ...

    @property
    def campaign_id(self) -> str: ...

    @property
    def seed(self) -> int: ...


@runtime_checkable
class ObservationSource(Protocol):
    """Explicit observation source: what the oracle is asked to judge for one request.

    The oracle never keeps its own observation state. Whatever produced the observation -- the fake
    target, a recorded run, or a test fixture -- is injected as this capability, so the observation
    the verdict rests on is an explicit environmental input.
    """

    def __call__(self, request: OracleRequest) -> ObservationOutcome: ...


def sha256_content_identity() -> ContentIdentity:
    """Return the canonical SHA-256 digest function as an injectable capability.

    An adapter never reaches for a hash implementation implicitly: the caller injects the identity
    capability, so a test may substitute its own and still observe identical digests.
    """
    return canonical_digest


# ---------------------------------------------------------------------------
# Adapter protocols
# ---------------------------------------------------------------------------


@runtime_checkable
class TargetOutcomeAdapter(Protocol):
    """Deterministic target capability returning a closed outcome value.

    A fault is data, never an exception: the only way this capability reports a timeout, an
    unavailable target, or a malformed result is through an :class:`ObservationFault`.
    """

    adapter_id: str
    adapter_version: str

    def observe_case(self, request: CaseRequest) -> ObservationOutcome: ...


@runtime_checkable
class OracleVerdictAdapter(Protocol):
    """Mechanical oracle capability returning one of the three closed verdicts."""

    adapter_id: str
    adapter_version: str

    def verdict_for(self, request: OracleRequest, observation: Observation) -> OracleVerdict: ...


# ``CaseRequest``, ``OracleRequest``, ``TargetReport``, ``OracleResult``, ``OracleOutcome``,
# ``TargetAdapter``, ``OracleAdapter``, and ``KernelError`` are owned by the campaign kernel and are
# imported and re-exported above, so adapter implementations and their callers share one definition.
