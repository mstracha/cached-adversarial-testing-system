"""Deterministic paired-arm runner for the frozen M3b comparison contract.

The runner is the coordinator TASK-021 deferred: it walks the committed workload in order, gives
each arm exactly one attempt per item under one shared model, configuration, budget, inventory, and
seed identity, converts every terminal disposition into exactly one :class:`ArmTrial`, and calls the
frozen :func:`compare_arms` boundary only after complete pairing.

It coordinates typed values only. Both arms arrive as injected capabilities, so this module cannot
open a socket, discover an endpoint or credential, execute TCI, launch a process, write evidence,
call an oracle, inspect execution output, accept a finding, or select a winning arm: it never names
a provider, an adapter, a compiler, an optimizer, an evidence sink, or a filesystem, and it holds no
reference to any of them. Elapsed time is metered here, from one injected clock, so both arms are
timed on the same basis.

Every non-admission becomes a trial rather than being dropped, because silently omitting a failed
model attempt would inflate an arm's admission yield. A non-admission carries no selection identity:
its :class:`EvaluationTrial` carries a refusal digest derived from the typed request and the closed
failure code, plus a closed :class:`AdmissionRejectionCode`.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Final, Protocol, runtime_checkable

from adversarial_testing.campaign.models import (
    canonical_digest,
    require_digest,
    require_identifier,
    require_uint64,
)
from adversarial_testing.model.selection_program import (
    SelectionErrorCode,
    SelectionOutcome,
    SelectionProvenance,
    SelectionRequest,
    SelectionStatus,
    SelectionUsage,
    derived_admission_identity,
)
from adversarial_testing.tci.comparison import (
    Arm,
    ArmTrial,
    ComparisonGate,
    ComparisonReport,
    ComparisonWorkload,
    ResourceUse,
    WorkloadItem,
    compare_arms,
)
from adversarial_testing.tci.evaluation import EvaluationTrial, RegisteredProperty
from adversarial_testing.tci.planning import AdmissionRejectionCode

__all__ = [
    "MAX_BUDGET_CALLS",
    "RUNNER_VERSION",
    "ArmAttempt",
    "ExperimentBudget",
    "PairedRunResult",
    "SelectionArm",
    "inventory_from_properties",
    "run_paired_experiment",
]

RUNNER_VERSION: Final[str] = "1.0"
MAX_BUDGET_CALLS: Final[int] = 4096
_INVENTORY_SEPARATOR: Final[str] = "="

_REJECTION_BY_CODE: Final[dict[SelectionErrorCode, AdmissionRejectionCode]] = {
    SelectionErrorCode.UNSAFE_SCOPE: AdmissionRejectionCode.PLANNING_CONTEXT_INVALID,
    SelectionErrorCode.UNSAFE_PROVENANCE: AdmissionRejectionCode.PLANNING_CONTEXT_INVALID,
    SelectionErrorCode.BUDGET_EXHAUSTED: AdmissionRejectionCode.SELECTION_INVALID,
}


@runtime_checkable
class SelectionArm(Protocol):
    """One injected advisory arm: it answers one selection request and nothing else."""

    @property
    def arm(self) -> str: ...

    def provenance(self, request: SelectionRequest) -> SelectionProvenance: ...

    def select(self, request: SelectionRequest) -> SelectionOutcome: ...


@dataclass(frozen=True, slots=True)
class ExperimentBudget:
    """One declared budget, applied identically to both arms.

    The ceilings are per arm for the whole run, so neither arm can be starved by the other's
    consumption while both remain bound by the same declared identity. A refusal is a measured
    zero-call outcome, never a dropped attempt.
    """

    version: str
    max_calls_per_arm: int
    max_input_tokens_per_arm: int
    max_output_tokens_per_arm: int
    max_elapsed_ms_per_arm: int

    def __post_init__(self) -> None:
        if self.version != RUNNER_VERSION:
            raise ValueError("unsupported experiment budget version")
        _require_positive(self.max_calls_per_arm, "max_calls_per_arm")
        if self.max_calls_per_arm > MAX_BUDGET_CALLS:
            raise ValueError("max_calls_per_arm is outside the declared bound")
        for name in (
            "max_input_tokens_per_arm",
            "max_output_tokens_per_arm",
            "max_elapsed_ms_per_arm",
        ):
            _require_positive(getattr(self, name), name)

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "max_calls_per_arm": self.max_calls_per_arm,
            "max_input_tokens_per_arm": self.max_input_tokens_per_arm,
            "max_output_tokens_per_arm": self.max_output_tokens_per_arm,
            "max_elapsed_ms_per_arm": self.max_elapsed_ms_per_arm,
        }


def _require_positive(value: int, label: str) -> int:
    require_uint64(value, label)
    if value < 1:
        raise ValueError(f"{label} must be positive")
    return value


@dataclass(frozen=True, slots=True)
class ArmAttempt:
    """One arm's bounded result for one item: the trial plus the closed disposition."""

    trial: ArmTrial
    status: SelectionStatus
    error_code: SelectionErrorCode | None
    rejection_code: AdmissionRejectionCode | None

    def __post_init__(self) -> None:
        if not isinstance(self.trial, ArmTrial):
            raise TypeError("trial must be an ArmTrial")
        if not isinstance(self.status, SelectionStatus):
            raise TypeError("status must be a SelectionStatus")
        if self.status is SelectionStatus.ADMITTED:
            if self.error_code is not None or self.rejection_code is not None:
                raise ValueError("an admitted attempt forbids a failure code")
        elif self.rejection_code is None:
            raise ValueError("a non-admission attempt requires a rejection code")

    @property
    def admitted(self) -> bool:
        return self.status is SelectionStatus.ADMITTED

    def to_canonical(self) -> dict[str, Any]:
        return {
            "trial": self.trial.to_canonical(),
            "status": self.status.value,
            "error_code": self.error_code.value if self.error_code is not None else None,
            "rejection_code": (
                self.rejection_code.value if self.rejection_code is not None else None
            ),
        }


@dataclass(frozen=True, slots=True)
class PairedRunResult:
    """One complete paired run: every trial in workload order plus the frozen report."""

    version: str
    experiment_id: str
    workload_digest: str
    budget_digest: str
    attempts: tuple[ArmAttempt, ...]
    report: ComparisonReport

    def __post_init__(self) -> None:
        if self.version != RUNNER_VERSION:
            raise ValueError("unsupported paired run version")
        require_identifier(self.experiment_id, "experiment_id")
        require_digest(self.workload_digest, "workload_digest")
        require_digest(self.budget_digest, "budget_digest")
        attempts = tuple(self.attempts)
        if any(not isinstance(attempt, ArmAttempt) for attempt in attempts):
            raise TypeError("attempts contain an invalid member")
        if len(attempts) % 2 != 0:
            raise ValueError("a paired run must contain complete pairs")
        object.__setattr__(self, "attempts", attempts)
        if not isinstance(self.report, ComparisonReport):
            raise TypeError("report must be a ComparisonReport")
        if self.report.trial_count * 2 != len(attempts):
            raise ValueError("the report and the attempts disagree about coverage")
        if self.report.workload_digest != self.workload_digest:
            raise ValueError("the report is bound to a different workload")

    @property
    def trials(self) -> tuple[ArmTrial, ...]:
        return tuple(attempt.trial for attempt in self.attempts)

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "experiment_id": self.experiment_id,
            "workload_digest": self.workload_digest,
            "budget_digest": self.budget_digest,
            "attempts": [attempt.to_canonical() for attempt in self.attempts],
            "report": self.report.to_canonical(),
        }

    def __repr__(self) -> str:
        return (
            "PairedRunResult("
            f"experiment_id={self.experiment_id!r}, "
            f"attempt_count={len(self.attempts)}, "
            f"disposition={self.report.disposition.value!r})"
        )


def inventory_from_properties(
    registered_properties: Sequence[RegisteredProperty],
) -> tuple[str, ...]:
    """Project the host's registered catalog onto the closed inventory the arms may cite.

    The projection is ordered by first appearance, so the same catalog always yields the same
    inventory and therefore the same request digest. It cannot express a scenario the catalog does
    not already register.
    """
    grouped: dict[str, list[str]] = {}
    for item in registered_properties:
        if not isinstance(item, RegisteredProperty):
            raise TypeError("registered properties contain an invalid member")
        bucket = grouped.setdefault(item.scenario_id, [])
        if item.property_id in bucket:
            raise ValueError("registered properties contain a duplicate")
        bucket.append(item.property_id)
    if not grouped:
        raise ValueError("the registered inventory must not be empty")
    return tuple(
        _INVENTORY_SEPARATOR.join((scenario_id, *properties))
        for scenario_id, properties in grouped.items()
    )


def run_paired_experiment(
    workload: ComparisonWorkload,
    registered_properties: Sequence[RegisteredProperty],
    *,
    handwritten: SelectionArm,
    dspy: SelectionArm,
    experiment_id: str,
    model_identity: str,
    model_configuration_digest: str,
    budget: ExperimentBudget,
    gate: ComparisonGate | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> PairedRunResult:
    """Run both arms once per workload item and compare them through the frozen boundary.

    Each arm is invoked exactly once per item, in workload order, under one shared model identity,
    configuration digest, budget digest, registered inventory, and item seed. Program and prompt
    identities stay arm-specific, which is what the frozen comparison treats as arm provenance.
    """
    if not isinstance(workload, ComparisonWorkload):
        raise TypeError("workload must be a ComparisonWorkload")
    if not isinstance(budget, ExperimentBudget):
        raise TypeError("budget must be an ExperimentBudget")
    require_identifier(experiment_id, "experiment_id")
    require_identifier(model_identity, "model_identity")
    require_digest(model_configuration_digest, "model_configuration_digest")
    if not callable(clock):
        raise TypeError("clock must be callable")
    properties = tuple(registered_properties)
    inventory = inventory_from_properties(properties)
    arms = ((_require_arm(handwritten, Arm.HANDWRITTEN), Arm.HANDWRITTEN),
            (_require_arm(dspy, Arm.DSPY), Arm.DSPY))
    consumed: dict[Arm, _Consumption] = {label: _Consumption() for _, label in arms}

    attempts: list[ArmAttempt] = []
    for item in workload.items:
        for capability, label in arms:
            attempts.append(
                _attempt(
                    capability,
                    label,
                    item,
                    workload=workload,
                    inventory=inventory,
                    experiment_id=experiment_id,
                    model_identity=model_identity,
                    model_configuration_digest=model_configuration_digest,
                    budget=budget,
                    consumed=consumed[label],
                    clock=clock,
                )
            )
    report = compare_arms(workload, properties, tuple(item.trial for item in attempts), gate)
    return PairedRunResult(
        version=RUNNER_VERSION,
        experiment_id=experiment_id,
        workload_digest=workload.digest,
        budget_digest=budget.digest,
        attempts=tuple(attempts),
        report=report,
    )


def _require_arm(capability: SelectionArm, expected: Arm) -> SelectionArm:
    if not isinstance(capability, SelectionArm):
        raise TypeError("each arm must be an injected selection capability")
    if capability.arm != expected.value:
        raise ValueError("an injected arm carries a mismatched arm label")
    return capability


class _Consumption:
    """The per-arm tally the declared budget is checked against."""

    def __init__(self) -> None:
        self.calls = 0
        self.input_tokens = 0
        self.output_tokens = 0
        self.elapsed_ms = 0

    def exhausted(self, budget: ExperimentBudget) -> bool:
        return (
            self.calls + 1 > budget.max_calls_per_arm
            or self.input_tokens >= budget.max_input_tokens_per_arm
            or self.output_tokens >= budget.max_output_tokens_per_arm
            or self.elapsed_ms >= budget.max_elapsed_ms_per_arm
        )

    def charge(self, use: ResourceUse) -> None:
        self.calls += use.calls
        self.input_tokens += use.input_tokens
        self.output_tokens += use.output_tokens
        self.elapsed_ms += use.elapsed_ms


def _attempt(
    capability: SelectionArm,
    label: Arm,
    item: WorkloadItem,
    *,
    workload: ComparisonWorkload,
    inventory: tuple[str, ...],
    experiment_id: str,
    model_identity: str,
    model_configuration_digest: str,
    budget: ExperimentBudget,
    consumed: _Consumption,
    clock: Callable[[], float],
) -> ArmAttempt:
    request = SelectionRequest(
        version=RUNNER_VERSION,
        experiment_id=experiment_id,
        workload_digest=workload.digest,
        item_id=item.item_id,
        objective_text=item.objective_text,
        inventory=inventory,
        seed=item.seed,
        model_identity=model_identity,
        model_configuration_digest=model_configuration_digest,
        budget_digest=budget.digest,
    )
    provenance = capability.provenance(request)
    if provenance.arm != label.value:
        raise ValueError("an injected arm returned a mismatched provenance label")
    if consumed.exhausted(budget):
        outcome = SelectionOutcome(
            status=SelectionStatus.BUDGET_REFUSED,
            usage=_ZERO_USAGE,
            error_code=SelectionErrorCode.BUDGET_EXHAUSTED,
        )
        use = _ZERO_RESOURCE_USE
    else:
        started = clock()
        outcome = _invoke(capability, request)
        use = ResourceUse(
            calls=outcome.usage.calls,
            input_tokens=outcome.usage.input_tokens,
            output_tokens=outcome.usage.output_tokens,
            elapsed_ms=max(0, round((clock() - started) * 1000)),
        )
    consumed.charge(use)
    trial = _trial(
        request,
        provenance,
        outcome,
        label=label,
        workload_digest=workload.digest,
        budget=budget,
        model_identity=model_identity,
        model_configuration_digest=model_configuration_digest,
        use=use,
    )
    return ArmAttempt(
        trial=trial,
        status=outcome.status,
        error_code=outcome.error_code,
        rejection_code=_rejection(outcome),
    )


def _invoke(capability: SelectionArm, request: SelectionRequest) -> SelectionOutcome:
    """Convert an arm fault into one closed non-admission so no attempt is ever dropped."""
    try:
        outcome = capability.select(request)
    except Exception:  # noqa: BLE001 - a faulting arm is a measured non-admission
        return SelectionOutcome(
            status=SelectionStatus.PROVIDER_FAILED,
            usage=_ZERO_USAGE,
            error_code=SelectionErrorCode.PROVIDER_FAILURE,
        )
    if not isinstance(outcome, SelectionOutcome):
        return SelectionOutcome(
            status=SelectionStatus.PROVIDER_FAILED,
            usage=_ZERO_USAGE,
            error_code=SelectionErrorCode.INVALID_OUTPUT,
        )
    return outcome


def _trial(
    request: SelectionRequest,
    provenance: SelectionProvenance,
    outcome: SelectionOutcome,
    *,
    label: Arm,
    workload_digest: str,
    budget: ExperimentBudget,
    model_identity: str,
    model_configuration_digest: str,
    use: ResourceUse,
) -> ArmTrial:
    return ArmTrial(
        workload_digest=workload_digest,
        item_id=request.item_id,
        arm=label,
        model_identity=model_identity,
        model_configuration_digest=model_configuration_digest,
        program_version=provenance.program_version,
        program_digest=provenance.program_digest,
        prompt_digest=provenance.prompt_digest,
        seed=request.seed,
        budget_digest=budget.digest,
        resource=use,
        trial=_evaluation(request, provenance, outcome),
    )


def _evaluation(
    request: SelectionRequest,
    provenance: SelectionProvenance,
    outcome: SelectionOutcome,
) -> EvaluationTrial:
    if outcome.status is SelectionStatus.ADMITTED and outcome.selection is not None:
        selection = outcome.selection
        return EvaluationTrial(
            selection_digest=selection.digest,
            scenario_id=selection.scenario_id,
            property_id=selection.property_id,
            admission_record_digest=derived_admission_identity(
                selection, arm=provenance.arm, item_id=request.item_id
            ),
        )
    return EvaluationTrial(
        selection_digest=_refusal_digest(request, provenance, outcome),
        scenario_id=None,
        property_id=None,
        rejection_code=_rejection(outcome),
    )


def _refusal_digest(
    request: SelectionRequest,
    provenance: SelectionProvenance,
    outcome: SelectionOutcome,
) -> str:
    code = outcome.error_code or SelectionErrorCode.INVALID_OUTPUT
    rejection = _rejection(outcome) or AdmissionRejectionCode.SELECTION_INVALID
    return canonical_digest(
        {
            "refusal": code.value,
            "rejection": rejection.value,
            "request_digest": request.digest,
            "arm": provenance.arm,
        }
    )


def _rejection(outcome: SelectionOutcome) -> AdmissionRejectionCode | None:
    if outcome.status is SelectionStatus.ADMITTED:
        return None
    if outcome.rejection_code is not None:
        return outcome.rejection_code
    if outcome.error_code is not None:
        return _REJECTION_BY_CODE.get(
            outcome.error_code, AdmissionRejectionCode.SELECTION_INVALID
        )
    return AdmissionRejectionCode.SELECTION_INVALID


_ZERO_USAGE: Final[SelectionUsage] = SelectionUsage(
    calls=0, input_tokens=0, output_tokens=0, elapsed_ms=0
)
_ZERO_RESOURCE_USE: Final[ResourceUse] = ResourceUse(
    calls=0, input_tokens=0, output_tokens=0, elapsed_ms=0
)
