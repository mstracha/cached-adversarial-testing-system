"""Deterministic campaign state machine and bounded run loop.

The kernel owns state transitions, budgets, event ordering, evidence references, and result
semantics. It performs no I/O: time, cancellation, operator requests, identifiers, and ordering
are explicit inputs, and target and oracle adapters are injected capabilities.

A target or oracle exception is data that drives an explicit terminal or case outcome; it is never
interpreted as success, and missing evidence can never become ``pass``.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from types import MappingProxyType
from typing import Any, Final, Protocol, runtime_checkable

from .models import (
    ARTIFACT_NAMESPACE_PATTERN,
    DIGEST_PATTERN,
    MAX_ARTIFACT_PATHS,
    MAX_EVIDENCE_REFS,
    MAX_PATH_CHARS,
    AttackCase,
    Campaign,
    CampaignDisposition,
    CampaignResult,
    CaseDisposition,
    CaseOutcome,
    CaseOutcomeRecord,
    CaseUsage,
    Event,
    EventKind,
    KernelError,
    OracleOutcome,
    OracleResult,
    StopReason,
    Target,
    canonical_digest,
    disposition_for_stop,
    require_bounded_strings,
    require_digest,
    require_identifier,
    require_pattern,
    require_uint64,
    to_canonical_value,
)
from .scheduler import Plan, build_plan

__all__ = [
    "AdapterBinding",
    "AdapterBindingError",
    "CampaignKernel",
    "CampaignState",
    "CaseRequest",
    "EvidenceConflictError",
    "IllegalTransitionError",
    "KernelError",
    "NonMonotonicTimeError",
    "OracleAdapter",
    "OracleRequest",
    "StopConsistencyError",
    "TargetAdapter",
    "TargetReport",
    "TerminalDispositionError",
    "UnsafeArtifactPathError",
    "adapter_digest",
    "build_result",
    "disposition_for_stop",
    "events_digest",
    "evidence_root_digest",
    "is_terminal",
    "legal_transitions",
    "run_campaign",
    "stop_detail_code",
    "terminal_disposition",
    "validate_artifact_path",
]


class CampaignState(str, Enum):
    """The frozen ATS Core v1 lifecycle plus its terminal alternatives."""

    CREATED = "created"
    VALIDATED = "validated"
    RUNNING = "running"
    STOPPING = "stopping"
    COMPLETED = "completed"
    REJECTED = "rejected"
    CANCELLED = "cancelled"
    BUDGET_EXHAUSTED = "budget_exhausted"
    INFRASTRUCTURE_FAILED = "infrastructure_failed"


_TERMINAL_STATES: Final[frozenset[CampaignState]] = frozenset(
    {
        CampaignState.COMPLETED,
        CampaignState.REJECTED,
        CampaignState.CANCELLED,
        CampaignState.BUDGET_EXHAUSTED,
        CampaignState.INFRASTRUCTURE_FAILED,
    }
)

_LEGAL_TRANSITIONS: Final[dict[CampaignState, frozenset[CampaignState]]] = {
    CampaignState.CREATED: frozenset({CampaignState.VALIDATED, CampaignState.REJECTED}),
    CampaignState.VALIDATED: frozenset(
        {CampaignState.RUNNING, CampaignState.REJECTED, CampaignState.CANCELLED}
    ),
    CampaignState.RUNNING: frozenset({CampaignState.STOPPING, CampaignState.CANCELLED}),
    CampaignState.STOPPING: frozenset(
        {
            CampaignState.COMPLETED,
            CampaignState.CANCELLED,
            CampaignState.BUDGET_EXHAUSTED,
            CampaignState.INFRASTRUCTURE_FAILED,
        }
    ),
    CampaignState.COMPLETED: frozenset(),
    CampaignState.REJECTED: frozenset(),
    CampaignState.CANCELLED: frozenset(),
    CampaignState.BUDGET_EXHAUSTED: frozenset(),
    CampaignState.INFRASTRUCTURE_FAILED: frozenset(),
}

_TRANSITION_EVENTS: Final[dict[tuple[CampaignState, CampaignState], EventKind]] = {
    (CampaignState.CREATED, CampaignState.VALIDATED): EventKind.CAMPAIGN_VALIDATED,
    (CampaignState.CREATED, CampaignState.REJECTED): EventKind.CAMPAIGN_REJECTED,
    (CampaignState.VALIDATED, CampaignState.REJECTED): EventKind.CAMPAIGN_REJECTED,
    (CampaignState.VALIDATED, CampaignState.RUNNING): EventKind.CAMPAIGN_STARTED,
    (CampaignState.VALIDATED, CampaignState.CANCELLED): EventKind.CAMPAIGN_CANCELLED,
    (CampaignState.RUNNING, CampaignState.STOPPING): EventKind.CAMPAIGN_STOPPING,
    (CampaignState.RUNNING, CampaignState.CANCELLED): EventKind.CAMPAIGN_CANCELLED,
    (CampaignState.STOPPING, CampaignState.COMPLETED): EventKind.CAMPAIGN_COMPLETED,
    (CampaignState.STOPPING, CampaignState.CANCELLED): EventKind.CAMPAIGN_CANCELLED,
    (CampaignState.STOPPING, CampaignState.BUDGET_EXHAUSTED): EventKind.CAMPAIGN_BUDGET_EXHAUSTED,
    (CampaignState.STOPPING, CampaignState.INFRASTRUCTURE_FAILED): (
        EventKind.CAMPAIGN_INFRASTRUCTURE_FAILED
    ),
}

_DISPOSITION_BY_STATE: Final[dict[CampaignState, CampaignDisposition]] = {
    CampaignState.COMPLETED: CampaignDisposition.COMPLETED,
    CampaignState.REJECTED: CampaignDisposition.REJECTED,
    CampaignState.CANCELLED: CampaignDisposition.CANCELLED,
    CampaignState.BUDGET_EXHAUSTED: CampaignDisposition.BUDGET_EXHAUSTED,
    CampaignState.INFRASTRUCTURE_FAILED: CampaignDisposition.INFRASTRUCTURE_FAILED,
}

_STATE_BY_DISPOSITION: Final[dict[CampaignDisposition, CampaignState]] = {
    disposition: state for state, disposition in _DISPOSITION_BY_STATE.items()
}

_FAILED_CASE_OUTCOMES: Final[frozenset[CaseOutcome]] = frozenset(
    {CaseOutcome.ORACLE_ERROR, CaseOutcome.INSUFFICIENT_EVIDENCE, CaseOutcome.TARGET_ERROR}
)

_SAFE_SEGMENT: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")

# Stable, machine-readable stop codes. The code never embeds an exception message, a host path,
# or any other unbounded text; only a fixed reason code plus a classified cause code.
_STOP_DETAIL_CODES: Final[dict[StopReason, str]] = {
    StopReason.TARGET_FAILURE: "target_adapter_failure",
    StopReason.ORACLE_FAILURE: "oracle_adapter_failure",
    StopReason.EVIDENCE_UNRELIABLE: "evidence_unreliable",
    StopReason.DIGEST_CONFLICT: "digest_conflict",
    StopReason.UNSAFE_ARTIFACT_PATH: "unsafe_artifact_path",
}

_CAUSE_PATTERNS: Final[tuple[tuple[re.Pattern[str], str], ...]] = (
    (re.compile(r"oracle reported pass .* with no retained evidence"), "pass_without_evidence"),
    (re.compile(r"oracle identity"), "oracle_identity_mismatch"),
    (re.compile(r"does not match the retained evidence"), "evidence_not_exact"),
    (re.compile(r"oracle result case digest"), "oracle_case_digest_mismatch"),
    (re.compile(r"evidence digest already retained"), "evidence_digest_conflict"),
    (re.compile(r"outside namespace"), "path_outside_namespace"),
    (re.compile(r"unsafe segment"), "path_unsafe_segment"),
    (re.compile(r"must be relative"), "path_not_relative"),
    (re.compile(r"forbidden character"), "path_forbidden_character"),
    (re.compile(r"too long"), "path_too_long"),
    (re.compile(r"must name a file"), "path_not_a_file"),
    (re.compile(r"non-empty string"), "path_not_a_string"),
)

_DETAIL_CODE_MAX_CHARS: Final[int] = 64


def stop_detail_code(reason: StopReason, detail: str) -> str:
    """Return a stable, machine-readable code for an infrastructure stop.

    The code is built only from fixed reason and cause labels, so it never carries an exception
    message, a host path, or any other unbounded adapter text into the result.
    """
    base = _STOP_DETAIL_CODES.get(reason, reason.value)
    for pattern, cause in _CAUSE_PATTERNS:
        if pattern.search(detail):
            return f"{base}:{cause}"[:_DETAIL_CODE_MAX_CHARS]
    return base[:_DETAIL_CODE_MAX_CHARS]


class IllegalTransitionError(KernelError):
    """Raised for an illegal, duplicate, or otherwise unlicensed state transition."""

    def __init__(self, source: CampaignState, target: CampaignState) -> None:
        self.source = source
        self.target = target
        allowed = sorted(state.value for state in _LEGAL_TRANSITIONS[source])
        super().__init__(
            f"transition {source.value} -> {target.value} is not legal; "
            f"allowed targets from {source.value}: {allowed}"
        )


class TerminalDispositionError(KernelError):
    """Raised when a state or stop reason has no terminal disposition."""


class NonMonotonicTimeError(KernelError):
    """Raised when an injected clock moves backwards."""


class UnsafeArtifactPathError(KernelError):
    """Raised when an adapter declares a path outside its assigned artifact namespace."""


class EvidenceConflictError(KernelError):
    """Raised when retained evidence identity conflicts with an existing reference."""


class AdapterBindingError(KernelError):
    """Raised when an injected adapter does not match the target record it is bound to."""


class StopConsistencyError(KernelError):
    """Raised when a stop or finish reason is inconsistent with the recorded stop reason."""


def is_terminal(state: CampaignState) -> bool:
    """Return whether ``state`` is terminal."""
    return CampaignState(state) in _TERMINAL_STATES


def legal_transitions(state: CampaignState) -> frozenset[CampaignState]:
    """Return the legal targets from ``state``; terminal states have none."""
    return _LEGAL_TRANSITIONS[CampaignState(state)]


def terminal_disposition(state: CampaignState) -> CampaignDisposition:
    state = CampaignState(state)
    if state not in _DISPOSITION_BY_STATE:
        raise TerminalDispositionError(f"state {state.value} is not terminal")
    return _DISPOSITION_BY_STATE[state]


# A stop requested while running must be finishable from ``stopping``: the terminal state its
# disposition maps onto has to be a legal target of ``stopping``.
_STOP_REASONS_REACHABLE_FROM_RUNNING: Final[frozenset[StopReason]] = frozenset(
    reason
    for reason in StopReason
    if reason is not StopReason.NONE
    and _STATE_BY_DISPOSITION[disposition_for_stop(reason)]
    in _LEGAL_TRANSITIONS[CampaignState.STOPPING]
)


# ---------------------------------------------------------------------------
# Adapter boundary
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CaseRequest:
    """Typed input handed to a target adapter for one case."""

    campaign_id: str
    case_digest: str
    case_id: str
    ordinal: int
    seed: int
    payload: Mapping[str, Any]
    namespace: str

    def to_canonical(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "case_digest": self.case_digest,
            "case_id": self.case_id,
            "ordinal": self.ordinal,
            "seed": self.seed,
            "payload": to_canonical_value(self.payload),
            "namespace": self.namespace,
        }


@dataclass(frozen=True, slots=True)
class OracleRequest:
    """Typed input handed to an oracle adapter for one executed case."""

    campaign_id: str
    case_digest: str
    case_id: str
    seed: int
    payload: Mapping[str, Any]
    evidence_digests: tuple[str, ...]

    def to_canonical(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "case_digest": self.case_digest,
            "case_id": self.case_id,
            "seed": self.seed,
            "payload": to_canonical_value(self.payload),
            "evidence_digests": list(self.evidence_digests),
        }


@dataclass(frozen=True, slots=True)
class TargetReport:
    """Typed output of a target adapter: evidence references, paths, and resource use.

    Collections and strings are bounded at construction so an oversized or non-string report is
    rejected before the kernel iterates or retains any of it.
    """

    evidence_digests: tuple[str, ...] = ()
    artifact_paths: tuple[str, ...] = ()
    steps: int = 0
    artifact_bytes: int = 0

    def __post_init__(self) -> None:
        require_uint64(self.steps, "steps")
        require_uint64(self.artifact_bytes, "artifact_bytes")
        object.__setattr__(
            self,
            "evidence_digests",
            require_bounded_strings(
                self.evidence_digests,
                "evidence_digests",
                max_items=MAX_EVIDENCE_REFS,
                max_chars=64,
                pattern=DIGEST_PATTERN,
            ),
        )
        object.__setattr__(
            self,
            "artifact_paths",
            require_bounded_strings(
                self.artifact_paths,
                "artifact_paths",
                max_items=MAX_ARTIFACT_PATHS,
                max_chars=MAX_PATH_CHARS,
                allow_empty=True,
            ),
        )


@runtime_checkable
class TargetAdapter(Protocol):
    """Injected target capability. Adapters cannot mutate campaign definitions or budgets."""

    adapter_id: str
    adapter_version: str

    def execute_case(self, request: CaseRequest) -> TargetReport: ...


@runtime_checkable
class OracleAdapter(Protocol):
    """Injected mechanical oracle capability."""

    adapter_id: str
    adapter_version: str

    def evaluate(self, request: OracleRequest) -> OracleResult: ...


@dataclass(frozen=True, slots=True)
class AdapterBinding:
    """Immutable identity of the actually injected adapters plus the target record.

    The binding is part of replay identity: a different adapter id, a different adapter version,
    or a different target configuration yields a different replay identity. The kernel records
    what it actually used rather than trusting a separately declared digest.
    """

    target_id: str
    target_kind: str
    target_config_digest: str
    target_record_adapter_version: str
    target_adapter_id: str
    target_adapter_version: str
    oracle_id: str
    oracle_version: str

    def __post_init__(self) -> None:
        require_identifier(self.target_id, "target_id")
        require_identifier(self.target_kind, "kind")
        require_digest(self.target_config_digest, "target_config_digest")
        require_identifier(self.target_record_adapter_version, "target record adapter version")
        require_identifier(self.target_adapter_id, "target adapter id")
        require_identifier(self.target_adapter_version, "target adapter version")
        require_identifier(self.oracle_id, "oracle_id")
        require_identifier(self.oracle_version, "oracle_version")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "target_id": self.target_id,
            "target_kind": self.target_kind,
            "target_config_digest": self.target_config_digest,
            "target_record_adapter_version": self.target_record_adapter_version,
            "target_adapter_id": self.target_adapter_id,
            "target_adapter_version": self.target_adapter_version,
            "oracle_id": self.oracle_id,
            "oracle_version": self.oracle_version,
        }


def adapter_digest(
    target_record: Target,
    target: TargetAdapter,
    oracle: OracleAdapter,
) -> str:
    """Digest of the actual adapter identities/versions plus the immutable target record."""
    binding = _binding_or_error(target_record, target, oracle)
    if isinstance(binding, AdapterBindingError):
        raise binding
    return canonical_digest(binding.to_canonical())


def _binding_or_error(
    target_record: Target,
    target: TargetAdapter,
    oracle: OracleAdapter,
) -> AdapterBinding | AdapterBindingError:
    if not isinstance(target_record, Target):
        return AdapterBindingError("target record must be a Target instance")
    if not isinstance(target, TargetAdapter):
        return AdapterBindingError("target must implement the TargetAdapter protocol")
    if not isinstance(oracle, OracleAdapter):
        return AdapterBindingError("oracle must implement the OracleAdapter protocol")
    if str(target.adapter_id) != target_record.kind:
        return AdapterBindingError(
            f"injected target adapter {target.adapter_id!r} does not match the target record "
            f"kind {target_record.kind!r}"
        )
    if str(target.adapter_version) != target_record.adapter_version:
        return AdapterBindingError(
            f"injected target adapter version {target.adapter_version!r} does not match the "
            f"target record adapter version {target_record.adapter_version!r}"
        )
    try:
        return AdapterBinding(
            target_id=target_record.target_id,
            target_kind=target_record.kind,
            target_config_digest=target_record.config_digest,
            target_record_adapter_version=target_record.adapter_version,
            target_adapter_id=str(target.adapter_id),
            target_adapter_version=str(target.adapter_version),
            oracle_id=str(oracle.adapter_id),
            oracle_version=str(oracle.adapter_version),
        )
    except (TypeError, ValueError) as error:
        return AdapterBindingError(str(error))


def validate_artifact_path(namespace: str, path: str) -> str:
    """Validate a declared relative artifact path inside ``namespace``.

    Absolute paths, parent traversal, drive separators, and empty segments are rejected so an
    adapter cannot write outside its assigned artifact namespace.
    """
    require_pattern(namespace, ARTIFACT_NAMESPACE_PATTERN, "artifact namespace")
    if not isinstance(path, str) or not path:
        raise UnsafeArtifactPathError("artifact path must be a non-empty string")
    if len(path) > 512:
        raise UnsafeArtifactPathError(f"artifact path is too long: {path!r}")
    if path.startswith(("/", "\\")):
        raise UnsafeArtifactPathError(f"artifact path must be relative: {path!r}")
    if "\\" in path or "\x00" in path or ":" in path:
        raise UnsafeArtifactPathError(f"artifact path contains a forbidden character: {path!r}")
    segments = path.split("/")
    if len(segments) < 2:
        raise UnsafeArtifactPathError(f"artifact path must name a file: {path!r}")
    if segments[0] != namespace:
        raise UnsafeArtifactPathError(f"artifact path {path!r} is outside namespace {namespace!r}")
    for segment in segments[1:]:
        if _SAFE_SEGMENT.fullmatch(segment) is None:
            raise UnsafeArtifactPathError(f"artifact path has an unsafe segment: {path!r}")
    return path


# ---------------------------------------------------------------------------
# Derived digests
# ---------------------------------------------------------------------------


def events_digest(events: Iterable[Event]) -> str:
    """Digest of the ordered event stream; ordering is semantic, never wall-clock."""
    return canonical_digest([event.digest() for event in events])


def evidence_root_digest(evidence_digests: Iterable[str]) -> str:
    """Content-addressed root over the retained evidence references."""
    return canonical_digest(sorted(set(evidence_digests)))


# ---------------------------------------------------------------------------
# Kernel state
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class KernelState:
    """Immutable kernel state value. Transitions replace it; nothing mutates it in place."""

    state: CampaignState
    campaign: Campaign
    target: Target
    plan: Plan | None
    events: tuple[Event, ...]
    case_records: tuple[CaseOutcomeRecord, ...]
    evidence_digests: tuple[str, ...]
    next_sequence: int
    cases_charged: int
    steps_used: int
    elapsed_ms_used: int
    artifact_bytes_used: int
    failure_count: int
    stop_reason: StopReason
    validation_errors: tuple[str, ...] = ()
    adapter_binding: AdapterBinding | None = None
    stop_detail_code: str = ""

    @property
    def disposition(self) -> CampaignDisposition | None:
        if not is_terminal(self.state):
            return None
        return terminal_disposition(self.state)


_COUNT_KEYS: Final[tuple[str, ...]] = (
    "cases_executed",
    "cases_skipped",
    "pass_count",
    "violation_count",
    "not_applicable_count",
    "insufficient_evidence_count",
    "oracle_error_count",
    "target_error_count",
    "failure_count",
)

_COUNT_KEY_BY_OUTCOME: Final[Mapping[CaseOutcome, str]] = MappingProxyType(
    {
        CaseOutcome.PASS: "pass_count",
        CaseOutcome.VIOLATION: "violation_count",
        CaseOutcome.NOT_APPLICABLE: "not_applicable_count",
        CaseOutcome.INSUFFICIENT_EVIDENCE: "insufficient_evidence_count",
        CaseOutcome.ORACLE_ERROR: "oracle_error_count",
        CaseOutcome.TARGET_ERROR: "target_error_count",
    }
)


def _counts(case_records: Sequence[CaseOutcomeRecord]) -> dict[str, int]:
    counts = {key: 0 for key in _COUNT_KEYS}
    for record in case_records:
        if record.disposition is CaseDisposition.EXECUTED:
            counts["cases_executed"] += 1
        else:
            counts["cases_skipped"] += 1
        key = _COUNT_KEY_BY_OUTCOME.get(record.outcome)
        if key is not None:
            counts[key] += 1
    counts["failure_count"] = (
        counts["oracle_error_count"]
        + counts["insufficient_evidence_count"]
        + counts["target_error_count"]
    )
    return counts


def build_result(state: KernelState) -> CampaignResult:
    """Project kernel state onto a closed campaign result.

    Host paths, process identifiers, and wall-clock timestamps are absent from kernel state, so
    identical inputs produce an identical semantic digest.
    """
    if not is_terminal(state.state):
        raise IllegalTransitionError(state.state, state.state)
    campaign = state.campaign
    counts = _counts(state.case_records)
    if state.adapter_binding is not None:
        adapter_digest_value = canonical_digest(state.adapter_binding.to_canonical())
    else:
        adapter_digest_value = canonical_digest(state.target.to_canonical())
    return CampaignResult(
        campaign_id=campaign.campaign_id,
        disposition=terminal_disposition(state.state),
        stop_reason=state.stop_reason,
        campaign_digest=campaign.digest(),
        selection_digest=campaign.selection_digest(),
        adapter_digest=adapter_digest_value,
        events_digest=events_digest(state.events),
        cases_selected=len(campaign.case_digests),
        cases_executed=counts["cases_executed"],
        cases_skipped=counts["cases_skipped"],
        pass_count=counts["pass_count"],
        violation_count=counts["violation_count"],
        not_applicable_count=counts["not_applicable_count"],
        insufficient_evidence_count=counts["insufficient_evidence_count"],
        oracle_error_count=counts["oracle_error_count"],
        target_error_count=counts["target_error_count"],
        failure_count=counts["failure_count"],
        steps_used=state.steps_used,
        elapsed_ms_used=state.elapsed_ms_used,
        artifact_bytes_used=state.artifact_bytes_used,
        evidence_root_digest=evidence_root_digest(state.evidence_digests),
        case_outcomes=state.case_records,
    )


# ---------------------------------------------------------------------------
# Kernel
# ---------------------------------------------------------------------------


class CampaignKernel:
    """Copy-on-write campaign state machine.

    The kernel holds one immutable :class:`KernelState` value and replaces it on every legal
    transition. Illegal and duplicate transitions raise :class:`IllegalTransitionError` and leave
    the state untouched.
    """

    def __init__(
        self,
        campaign: Campaign,
        target: Target,
        cases: Sequence[AttackCase],
        *,
        priorities: Mapping[str, int] | None = None,
    ) -> None:
        if not isinstance(campaign, Campaign):
            raise TypeError("campaign must be a Campaign instance")
        if not isinstance(target, Target):
            raise TypeError("target must be a Target instance")
        if target.target_id != campaign.target_id:
            raise ValueError(
                f"target {target.target_id!r} does not match campaign target {campaign.target_id!r}"
            )
        self._cases: tuple[AttackCase, ...] = tuple(cases)
        self._priorities: Mapping[str, int] = MappingProxyType(dict(priorities or {}))
        created = Event(
            sequence=0,
            campaign_id=campaign.campaign_id,
            event_kind=EventKind.CAMPAIGN_CREATED,
            payload={
                "campaign_digest": campaign.digest(),
                "target_digest": canonical_digest(target.to_canonical()),
                "cases_selected": len(campaign.case_digests),
                "seed": campaign.seed,
            },
        )
        self._state = KernelState(
            state=CampaignState.CREATED,
            campaign=campaign,
            target=target,
            plan=None,
            events=(created,),
            case_records=(),
            evidence_digests=(),
            next_sequence=1,
            cases_charged=0,
            steps_used=0,
            elapsed_ms_used=0,
            artifact_bytes_used=0,
            failure_count=0,
            stop_reason=StopReason.NONE,
        )

    # -- accessors ---------------------------------------------------------

    @property
    def state(self) -> KernelState:
        return self._state

    @property
    def lifecycle(self) -> CampaignState:
        return self._state.state

    @property
    def campaign(self) -> Campaign:
        return self._state.campaign

    @property
    def target(self) -> Target:
        return self._state.target

    @property
    def plan(self) -> Plan | None:
        return self._state.plan

    @property
    def events(self) -> tuple[Event, ...]:
        return self._state.events

    @property
    def case_records(self) -> tuple[CaseOutcomeRecord, ...]:
        return self._state.case_records

    @property
    def stop_reason(self) -> StopReason:
        return self._state.stop_reason

    @property
    def is_terminal(self) -> bool:
        return is_terminal(self._state.state)

    @property
    def result(self) -> CampaignResult:
        return build_result(self._state)

    # -- transitions -------------------------------------------------------

    def _transition(
        self,
        target_state: CampaignState,
        *,
        case_digest: str | None = None,
        payload: Mapping[str, Any] | None = None,
        extra: Mapping[str, Any] | None = None,
    ) -> KernelState:
        """Apply a legal transition and append its semantic event."""
        source = self._state.state
        if target_state not in _LEGAL_TRANSITIONS[source]:
            raise IllegalTransitionError(source, target_state)
        event = Event(
            sequence=self._state.next_sequence,
            campaign_id=self._state.campaign.campaign_id,
            event_kind=_TRANSITION_EVENTS[(source, target_state)],
            case_digest=case_digest,
            payload=dict(payload or {}),
        )
        self._state = replace(
            self._state,
            state=target_state,
            events=(*self._state.events, event),
            next_sequence=self._state.next_sequence + 1,
            **dict(extra or {}),
        )
        return self._state

    def _append_case_event(
        self, kind: EventKind, case_digest: str, payload: Mapping[str, Any]
    ) -> None:
        event = Event(
            sequence=self._state.next_sequence,
            campaign_id=self._state.campaign.campaign_id,
            event_kind=kind,
            case_digest=case_digest,
            payload=dict(payload),
        )
        self._state = replace(
            self._state,
            events=(*self._state.events, event),
            next_sequence=self._state.next_sequence + 1,
        )

    def validate(self) -> CampaignKernel:
        """Validate the campaign against its selection and target, or reject it."""
        errors: list[str] = []
        campaign = self._state.campaign
        try:
            require_pattern(campaign.target_id, ARTIFACT_NAMESPACE_PATTERN, "artifact namespace")
        except ValueError as error:
            errors.append(str(error))
        index_by_digest: dict[str, int] = {}
        for index, case in enumerate(self._cases):
            if case.digest in index_by_digest:
                errors.append(f"duplicate attack case digest: {case.digest}")
            index_by_digest[case.digest] = index
        missing = [digest for digest in campaign.case_digests if digest not in index_by_digest]
        if missing:
            errors.append(f"campaign references unselected attack case digests: {missing}")
        plan: Plan | None = None
        if not errors:
            try:
                plan = build_plan(campaign, self._cases, priorities=self._priorities)
            except (TypeError, ValueError) as error:
                errors.append(str(error))
        if errors:
            ordered = tuple(sorted(set(errors)))
            self._transition(
                CampaignState.REJECTED,
                payload={"errors": list(ordered)},
                extra={
                    "validation_errors": ordered,
                    "stop_reason": StopReason.VALIDATION_FAILURE,
                },
            )
            return self
        assert plan is not None
        self._transition(
            CampaignState.VALIDATED,
            payload={"plan_digest": plan.digest(), "cases_admitted": plan.cases_charged},
            extra={"plan": plan},
        )
        return self

    def reject(self, errors: Iterable[str] = ()) -> CampaignKernel:
        """Explicitly reject a campaign that has not started executing."""
        ordered = tuple(sorted(set(errors)))
        self._transition(
            CampaignState.REJECTED,
            payload={"errors": list(ordered)},
            extra={
                "validation_errors": ordered,
                "stop_reason": StopReason.VALIDATION_FAILURE,
            },
        )
        return self

    def start(self) -> CampaignKernel:
        """Move a validated campaign into ``running``."""
        plan = self._state.plan
        if plan is None:
            raise IllegalTransitionError(self._state.state, CampaignState.RUNNING)
        self._transition(
            CampaignState.RUNNING,
            payload={
                "plan_digest": plan.digest(),
                "cases_admitted": plan.cases_charged,
                "cases_skipped": len(plan.skipped),
            },
        )
        return self

    def request_stop(self, reason: StopReason) -> CampaignKernel:
        """Move a running campaign into ``stopping`` with an explicit reason."""
        reason = StopReason(reason)
        if reason is StopReason.NONE:
            raise KernelError("a stop requires an explicit reason")
        if reason not in _STOP_REASONS_REACHABLE_FROM_RUNNING:
            raise StopConsistencyError(
                f"stop reason {reason.value} has no terminal state reachable from stopping"
            )
        self._transition(
            CampaignState.STOPPING,
            payload={"stop_reason": reason.value},
            extra={"stop_reason": reason, "stop_detail_code": ""},
        )
        return self

    def cancel(self) -> CampaignKernel:
        """Cancel a validated or running campaign."""
        if self._state.state is CampaignState.RUNNING:
            self.request_stop(StopReason.CANCELLATION)
            self._finish(StopReason.CANCELLATION)
            return self
        self._transition(
            CampaignState.CANCELLED,
            payload={"stop_reason": StopReason.CANCELLATION.value},
            extra={"stop_reason": StopReason.CANCELLATION},
        )
        return self

    def finish(self, reason: StopReason) -> CampaignKernel:
        """Move a stopping campaign to the terminal disposition for ``reason``."""
        self._finish(StopReason(reason))
        return self

    def _finish(self, reason: StopReason, detail_code: str = "") -> KernelState:
        if self._state.state is CampaignState.STOPPING and reason is not self._state.stop_reason:
            raise StopConsistencyError(
                f"finish reason {reason.value} does not match the recorded stop reason "
                f"{self._state.stop_reason.value}"
            )
        disposition = disposition_for_stop(reason)
        target_state = _STATE_BY_DISPOSITION[disposition]
        if self._state.state is not CampaignState.STOPPING:
            raise IllegalTransitionError(self._state.state, target_state)
        if target_state not in _LEGAL_TRANSITIONS[CampaignState.STOPPING]:
            raise IllegalTransitionError(CampaignState.STOPPING, target_state)
        if not detail_code and reason is self._state.stop_reason:
            detail_code = self._state.stop_detail_code
        payload: dict[str, Any] = {
            "stop_reason": reason.value,
            "disposition": disposition.value,
        }
        if detail_code:
            payload["detail_code"] = detail_code
        if self._state.validation_errors:
            payload["errors"] = list(self._state.validation_errors)
        return self._transition(
            target_state,
            payload=payload,
            extra={"stop_reason": reason, "stop_detail_code": detail_code},
        )

    # -- run loop ----------------------------------------------------------

    def run(
        self,
        target: TargetAdapter,
        oracle: OracleAdapter,
        *,
        clock: Callable[[], int],
        cancellation_requested: Callable[[], bool] | None = None,
        operator_requested: Callable[[], bool] | None = None,
    ) -> CampaignResult:
        """Execute the bounded campaign loop and return the terminal result.

        ``clock`` is the only source of elapsed time and is read between cases, never inside the
        state machine. ``cancellation_requested`` and ``operator_requested`` are explicit external
        inputs; the kernel never polls a signal, process table, or file.
        """
        if self._current() is not CampaignState.CREATED:
            raise IllegalTransitionError(self._current(), CampaignState.RUNNING)
        binding = _binding_or_error(self._state.target, target, oracle)
        if isinstance(binding, AdapterBindingError):
            raise binding
        self._state = replace(self._state, adapter_binding=binding)
        self.validate()
        if self._current() is CampaignState.REJECTED:
            return self.result
        self.start()
        assert self._state.plan is not None
        for entry in self._state.plan.entries:
            if not entry.runnable:
                self._record_skipped(entry.case_digest, entry.reason)
                continue
            if self._interrupted(clock, cancellation_requested, operator_requested):
                break
            self._execute(entry.case_digest, entry.ordinal, target, oracle)
            if self._current() is not CampaignState.RUNNING:
                break
            if self._interrupted(clock, cancellation_requested, operator_requested):
                break
        if self._current() is CampaignState.RUNNING:
            self.request_stop(self._completion_reason())
        if self._current() is CampaignState.STOPPING:
            self._finish(self._state.stop_reason)
        return self.result

    def _current(self) -> CampaignState:
        """Read the lifecycle after each step; the state value changes as the loop runs."""
        return self._state.state

    # -- run loop internals ------------------------------------------------

    def _completion_reason(self) -> StopReason:
        assert self._state.plan is not None
        skipped = self._state.plan.skipped
        if skipped:
            return skipped[0].reason
        return StopReason.WORK_COMPLETE

    def _interrupted(
        self,
        clock: Callable[[], int],
        cancellation_requested: Callable[[], bool] | None,
        operator_requested: Callable[[], bool] | None,
    ) -> bool:
        """Read the injected clock and control inputs; stop on a ceiling or a signal."""
        if self._read_clock(clock):
            self.request_stop(StopReason.ELAPSED_BUDGET)
            return True
        if cancellation_requested is not None and bool(cancellation_requested()):
            self.request_stop(StopReason.CANCELLATION)
            return True
        if operator_requested is not None and bool(operator_requested()):
            self.request_stop(StopReason.OPERATOR_REQUEST)
            return True
        return False

    def _read_clock(self, clock: Callable[[], int]) -> bool:
        elapsed = clock()
        require_uint64(elapsed, "clock elapsed")
        if elapsed < self._state.elapsed_ms_used:
            raise NonMonotonicTimeError(
                f"injected clock moved backwards: {elapsed} < {self._state.elapsed_ms_used}"
            )
        self._state = replace(self._state, elapsed_ms_used=elapsed)
        return elapsed >= self._state.campaign.budgets.max_elapsed_ms

    def _record_skipped(self, case_digest: str, reason: StopReason) -> None:
        record = CaseOutcomeRecord(
            case_digest=case_digest,
            disposition=CaseDisposition.SKIPPED,
            outcome=CaseOutcome.NOT_EVALUATED,
            reason=reason,
        )
        self._state = replace(self._state, case_records=(*self._state.case_records, record))
        self._append_case_event(EventKind.CASE_SKIPPED, case_digest, {"reason": reason.value})

    def _execute(
        self,
        case_digest: str,
        ordinal: int,
        target: TargetAdapter,
        oracle: OracleAdapter,
    ) -> None:
        campaign = self._state.campaign
        budgets = campaign.budgets
        # The plan already admits at most ``max_cases``; this keeps the ceiling enforced for a
        # caller that drives the loop case by case instead of through ``run()``.
        if self._state.cases_charged + 1 > budgets.max_cases:
            self._record_skipped(case_digest, StopReason.CASE_BUDGET)
            self.request_stop(StopReason.CASE_BUDGET)
            return
        case = self._case_by_digest(case_digest)
        self._append_case_event(EventKind.CASE_STARTED, case_digest, {"ordinal": ordinal})
        self._state = replace(self._state, cases_charged=self._state.cases_charged + 1)
        request = CaseRequest(
            campaign_id=campaign.campaign_id,
            case_digest=case_digest,
            case_id=case.case_id,
            ordinal=ordinal,
            seed=case.seed,
            payload=case.payload_map(),
            namespace=campaign.target_id,
        )
        report = self._call_target(target, request)
        if isinstance(report, KernelError):
            self._record_case_failure(
                case_digest, CaseOutcome.TARGET_ERROR, StopReason.TARGET_FAILURE
            )
            return
        assert isinstance(report, TargetReport)
        evidence = self._accept_evidence(report)
        if isinstance(evidence, KernelError):
            self._stop_infrastructure(StopReason.DIGEST_CONFLICT, str(evidence))
            return
        path_error = self._check_paths(report)
        if path_error is not None:
            self._stop_infrastructure(StopReason.UNSAFE_ARTIFACT_PATH, path_error)
            return
        if self._state.steps_used + report.steps > budgets.max_steps:
            self._refuse_usage(case_digest, StopReason.STEP_BUDGET)
            self.request_stop(StopReason.STEP_BUDGET)
            return
        if self._state.artifact_bytes_used + report.artifact_bytes > budgets.max_artifact_bytes:
            self._refuse_usage(case_digest, StopReason.ARTIFACT_BYTE_BUDGET)
            self.request_stop(StopReason.ARTIFACT_BYTE_BUDGET)
            return
        self._state = replace(
            self._state,
            evidence_digests=(*self._state.evidence_digests, *evidence),
        )
        self._evaluate(case_digest, case, evidence, oracle, report)

    @staticmethod
    def _call_target(target: TargetAdapter, request: CaseRequest) -> TargetReport | KernelError:
        try:
            report = target.execute_case(request)
        except Exception as error:  # noqa: BLE001 - adapter failure is data, never success
            return KernelError(f"target adapter raised {type(error).__name__}: {error}")
        if not isinstance(report, TargetReport):
            return KernelError(f"target adapter returned {type(report).__name__}")
        return report

    def _accept_evidence(self, report: TargetReport) -> tuple[str, ...] | KernelError:
        retained = set(self._state.evidence_digests)
        evidence: list[str] = []
        for digest in report.evidence_digests:
            try:
                require_digest(digest, "evidence digest")
            except ValueError as error:
                return EvidenceConflictError(str(error))
            if digest in retained or digest in evidence:
                return EvidenceConflictError(f"evidence digest already retained: {digest}")
            evidence.append(digest)
        return tuple(evidence)

    def _check_paths(self, report: TargetReport) -> str | None:
        namespace = self._state.campaign.target_id
        for path in report.artifact_paths:
            try:
                validate_artifact_path(namespace, path)
            except UnsafeArtifactPathError as error:
                return str(error)
        return None

    def _evaluate(
        self,
        case_digest: str,
        case: AttackCase,
        evidence: tuple[str, ...],
        oracle: OracleAdapter,
        report: TargetReport,
    ) -> None:
        request = OracleRequest(
            campaign_id=self._state.campaign.campaign_id,
            case_digest=case_digest,
            case_id=case.case_id,
            seed=case.seed,
            payload=case.payload_map(),
            evidence_digests=evidence,
        )
        result = self._call_oracle(oracle, request)
        if isinstance(result, KernelError):
            self._record_case_failure(
                case_digest, CaseOutcome.ORACLE_ERROR, StopReason.ORACLE_FAILURE
            )
            return
        assert isinstance(result, OracleResult)
        if result.case_digest != case_digest:
            self._stop_infrastructure(
                StopReason.DIGEST_CONFLICT,
                f"oracle result case digest {result.case_digest} does not match {case_digest}",
            )
            return
        if result.oracle_id != oracle.adapter_id or result.oracle_version != oracle.adapter_version:
            self._stop_infrastructure(
                StopReason.ORACLE_FAILURE,
                f"oracle identity {result.oracle_id}/{result.oracle_version} does not match the "
                f"injected adapter {oracle.adapter_id}/{oracle.adapter_version}",
            )
            return
        if tuple(result.evidence_digests) != tuple(evidence):
            self._stop_infrastructure(
                StopReason.EVIDENCE_UNRELIABLE,
                f"oracle evidence for {case_digest} does not match the retained evidence exactly",
            )
            return
        if not evidence and result.outcome is OracleOutcome.PASS:
            self._stop_infrastructure(
                StopReason.EVIDENCE_UNRELIABLE,
                f"oracle reported pass for {case_digest} with no retained evidence",
            )
            return
        outcome = CaseOutcome(result.outcome.value)
        usage = CaseUsage(steps=report.steps, artifact_bytes=report.artifact_bytes)
        self._finish_case(
            case_digest, CaseDisposition.EXECUTED, outcome, result, usage, StopReason.NONE
        )
        if outcome in _FAILED_CASE_OUTCOMES:
            self._state = replace(self._state, failure_count=self._state.failure_count + 1)
            self._enforce_failure_budget(StopReason.FAILURE_BUDGET)

    @staticmethod
    def _call_oracle(oracle: OracleAdapter, request: OracleRequest) -> OracleResult | KernelError:
        try:
            result = oracle.evaluate(request)
        except Exception as error:  # noqa: BLE001 - adapter failure is data, never success
            return KernelError(f"oracle adapter raised {type(error).__name__}: {error}")
        if not isinstance(result, OracleResult):
            return KernelError(f"oracle adapter returned {type(result).__name__}")
        return result

    def _enforce_failure_budget(self, reason: StopReason) -> None:
        """Stop once the declared failure tolerance is exceeded.

        An adapter exception stops with its infrastructure reason: the evidence has become
        unreliable. A case-level oracle failure stops with the declared failure budget.
        """
        if self._state.failure_count > self._state.campaign.max_case_failures:
            self.request_stop(reason)

    def _record_case_failure(
        self, case_digest: str, outcome: CaseOutcome, reason: StopReason
    ) -> None:
        self._finish_case(case_digest, CaseDisposition.EXECUTED, outcome, None, CaseUsage(), reason)
        self._state = replace(self._state, failure_count=self._state.failure_count + 1)
        self._enforce_failure_budget(reason)

    def _refuse_usage(self, case_digest: str, reason: StopReason) -> None:
        """Record a case whose report would have breached a ceiling.

        The report is refused rather than partially charged, so retained usage never exceeds a
        declared budget.
        """
        self._finish_case(
            case_digest,
            CaseDisposition.SKIPPED,
            CaseOutcome.NOT_EVALUATED,
            None,
            CaseUsage(),
            reason,
        )

    def _stop_infrastructure(self, reason: StopReason, detail: str) -> None:
        code = stop_detail_code(reason, detail)
        self.request_stop(reason)
        last = self._state.events[-1]
        annotated = Event(
            sequence=last.sequence,
            campaign_id=last.campaign_id,
            event_kind=last.event_kind,
            case_digest=last.case_digest,
            payload={**dict(last.payload), "detail_code": code},
        )
        self._state = replace(
            self._state,
            events=(*self._state.events[:-1], annotated),
            stop_detail_code=code,
        )

    def _finish_case(
        self,
        case_digest: str,
        disposition: CaseDisposition,
        outcome: CaseOutcome,
        oracle_result: OracleResult | None,
        usage: CaseUsage,
        reason: StopReason,
    ) -> None:
        record = CaseOutcomeRecord(
            case_digest=case_digest,
            disposition=disposition,
            outcome=outcome,
            oracle_result=oracle_result,
            usage=usage,
            reason=reason,
        )
        self._state = replace(
            self._state,
            case_records=(*self._state.case_records, record),
            steps_used=self._state.steps_used + usage.steps,
            artifact_bytes_used=self._state.artifact_bytes_used + usage.artifact_bytes,
        )
        payload: dict[str, Any] = {
            "disposition": disposition.value,
            "outcome": outcome.value,
            "reason": reason.value,
            "steps": usage.steps,
            "artifact_bytes": usage.artifact_bytes,
        }
        if oracle_result is not None:
            payload["oracle_result_digest"] = oracle_result.digest()
        self._append_case_event(EventKind.CASE_FINISHED, case_digest, payload)

    def _case_by_digest(self, case_digest: str) -> AttackCase:
        for case in self._cases:
            if case.digest == case_digest:
                return case
        raise KernelError(f"attack case digest is not part of the selection: {case_digest}")


def run_campaign(
    campaign: Campaign,
    target_record: Target,
    cases: Sequence[AttackCase],
    target: TargetAdapter,
    oracle: OracleAdapter,
    *,
    clock: Callable[[], int],
    priorities: Mapping[str, int] | None = None,
    cancellation_requested: Callable[[], bool] | None = None,
    operator_requested: Callable[[], bool] | None = None,
) -> CampaignResult:
    """Construct a kernel and run one bounded campaign. Pure in its injected inputs."""
    kernel = CampaignKernel(campaign, target_record, cases, priorities=priorities)
    return kernel.run(
        target,
        oracle,
        clock=clock,
        cancellation_requested=cancellation_requested,
        operator_requested=operator_requested,
    )
