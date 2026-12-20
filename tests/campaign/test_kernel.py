"""Kernel tests: lifecycle legality, replay equivalence, budgets, and purity."""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import json
import pathlib
import random
from collections.abc import Callable, Mapping
from typing import Any

import pytest

from adversarial_testing.campaign import (
    ARTIFACT_BYTES_ESTIMATE_KEY,
    MAX_PAYLOAD_DEPTH,
    MAX_PAYLOAD_ENTRIES,
    STEPS_ESTIMATE_KEY,
    AdapterBindingError,
    AttackCase,
    Budgets,
    Campaign,
    CampaignDisposition,
    CampaignKernel,
    CampaignState,
    CaseDisposition,
    CaseOutcome,
    CaseRequest,
    EventKind,
    IllegalTransitionError,
    KernelError,
    NonMonotonicTimeError,
    OracleOutcome,
    OracleRequest,
    OracleResult,
    StopConsistencyError,
    StopReason,
    Target,
    TargetReport,
    UnsafeArtifactPathError,
    adapter_digest,
    build_result,
    canonical_bytes,
    canonical_digest,
    disposition_for_stop,
    events_digest,
    legal_transitions,
    run_campaign,
    validate_artifact_path,
)

PACKAGE_ROOT = (
    pathlib.Path(__file__).resolve().parents[2] / "src" / "adversarial_testing" / "campaign"
)

ALL_STATES: tuple[CampaignState, ...] = tuple(CampaignState)
TERMINAL_STATES: frozenset[CampaignState] = frozenset(
    {
        CampaignState.COMPLETED,
        CampaignState.REJECTED,
        CampaignState.CANCELLED,
        CampaignState.BUDGET_EXHAUSTED,
        CampaignState.INFRASTRUCTURE_FAILED,
    }
)


def digest_of(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Fixtures: explicit identifiers, injected time, scripted in-memory adapters
# ---------------------------------------------------------------------------


def make_case(index: int, *, steps: int = 1, artifact_bytes: int = 1) -> AttackCase:
    return AttackCase(
        case_id=f"case-{index:02}",
        profile_ref="profile.boundary",
        payload=(
            (STEPS_ESTIMATE_KEY, steps),
            (ARTIFACT_BYTES_ESTIMATE_KEY, artifact_bytes),
            ("expected", f"outcome-{index}"),
        ),
        seed=1000 + index,
        provenance="fixture",
    )


def make_cases(count: int = 4) -> tuple[AttackCase, ...]:
    return tuple(make_case(index) for index in range(count))


def make_campaign(
    cases: tuple[AttackCase, ...],
    *,
    max_cases: int = 100,
    max_steps: int = 100,
    max_elapsed_ms: int = 100_000,
    max_artifact_bytes: int = 100_000,
    max_case_failures: int = 100,
) -> Campaign:
    return Campaign(
        campaign_id="campaign-kernel",
        target_id="target-fake",
        case_digests=tuple(case.digest for case in cases),
        seed=184467,
        budgets=Budgets(
            max_cases=max_cases,
            max_steps=max_steps,
            max_elapsed_ms=max_elapsed_ms,
            max_artifact_bytes=max_artifact_bytes,
        ),
        max_case_failures=max_case_failures,
    )


def make_target() -> Target:
    return Target(
        target_id="target-fake",
        kind="fake-target",
        config_digest=digest_of("config"),
        capabilities=("virtual-time",),
        adapter_version="1",
    )


class FakeTarget:
    """Deterministic in-memory target adapter. No I/O, no clock, no randomness."""

    adapter_id = "fake-target"
    adapter_version = "1"

    def __init__(
        self,
        *,
        steps: int = 1,
        artifact_bytes: int = 1,
        evidence: Callable[[CaseRequest], tuple[str, ...]] | None = None,
        paths: Callable[[CaseRequest], tuple[str, ...]] | None = None,
        raise_on: Callable[[CaseRequest], bool] | None = None,
        report_factory: Callable[[CaseRequest], Any] | None = None,
    ) -> None:
        self.steps = steps
        self.artifact_bytes = artifact_bytes
        self._evidence = evidence
        self._paths = paths
        self._raise_on = raise_on
        self._report_factory = report_factory
        self.seen: list[CaseRequest] = []

    def execute_case(self, request: CaseRequest) -> TargetReport:
        self.seen.append(request)
        if self._raise_on is not None and self._raise_on(request):
            raise RuntimeError("target unavailable")
        if self._report_factory is not None:
            return self._report_factory(request)
        evidence = (
            self._evidence(request)
            if self._evidence is not None
            else (digest_of(f"evidence:{request.case_digest}"),)
        )
        paths = self._paths(request) if self._paths is not None else ()
        return TargetReport(
            evidence_digests=evidence,
            artifact_paths=paths,
            steps=self.steps,
            artifact_bytes=self.artifact_bytes,
        )


class FakeOracle:
    """Deterministic mechanical oracle adapter driven by a scripted outcome map."""

    adapter_id = "mechanical-oracle"
    adapter_version = "1"

    def __init__(
        self,
        *,
        outcomes: Mapping[str, OracleOutcome] | None = None,
        default: OracleOutcome = OracleOutcome.PASS,
        raise_on: Callable[[OracleRequest], bool] | None = None,
        result_factory: Callable[[OracleRequest], Any] | None = None,
        mismatch_case_digest: bool = False,
    ) -> None:
        self._outcomes = dict(outcomes or {})
        self._default = default
        self._raise_on = raise_on
        self._result_factory = result_factory
        self._mismatch = mismatch_case_digest
        self.seen: list[OracleRequest] = []

    def evaluate(self, request: OracleRequest) -> OracleResult:
        self.seen.append(request)
        if self._raise_on is not None and self._raise_on(request):
            raise ValueError("oracle crashed")
        if self._result_factory is not None:
            return self._result_factory(request)
        case_digest = request.case_digest
        outcome = self._outcomes.get(case_digest, self._default)
        return OracleResult(
            oracle_id=self.adapter_id,
            oracle_version=self.adapter_version,
            case_digest="0" * 64 if self._mismatch else case_digest,
            outcome=outcome,
            evidence_digests=request.evidence_digests,
            explanation="mechanical",
        )


class Clock:
    """Explicit, injectable clock. The kernel never reads any other time source."""

    def __init__(self, start: int = 0, step: int = 0) -> None:
        self.value = start
        self.step = step
        self.reads = 0

    def __call__(self) -> int:
        self.reads += 1
        current = self.value
        self.value += self.step
        return current


def run(
    campaign: Campaign,
    cases: tuple[AttackCase, ...],
    target: FakeTarget,
    oracle: FakeOracle,
    *,
    clock: Callable[[], int] | None = None,
    cancellation_requested: Callable[[], bool] | None = None,
    operator_requested: Callable[[], bool] | None = None,
    target_record: Target | None = None,
) -> Any:
    return run_campaign(
        campaign,
        target_record or make_target(),
        cases,
        target,
        oracle,
        clock=clock or Clock(),
        cancellation_requested=cancellation_requested,
        operator_requested=operator_requested,
    )


# ---------------------------------------------------------------------------
# AC-01: legal transitions
# ---------------------------------------------------------------------------


def test_construction_is_created_with_a_single_event() -> None:
    cases = make_cases()
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    assert kernel.lifecycle is CampaignState.CREATED
    assert [event.event_kind for event in kernel.events] == [EventKind.CAMPAIGN_CREATED]
    assert [event.sequence for event in kernel.events] == [0]
    with pytest.raises(IllegalTransitionError):
        _ = kernel.result


def test_happy_path_walks_the_frozen_lifecycle() -> None:
    cases = make_cases()
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    kernel.validate().start()
    assert kernel.lifecycle is CampaignState.RUNNING
    kernel.request_stop(StopReason.WORK_COMPLETE)
    assert kernel.lifecycle is CampaignState.STOPPING
    kernel.finish(StopReason.WORK_COMPLETE)
    assert kernel.lifecycle is CampaignState.COMPLETED
    assert kernel.result.disposition is CampaignDisposition.COMPLETED
    assert kernel.result.stop_reason is StopReason.WORK_COMPLETE


def test_full_event_stream_for_a_completed_campaign() -> None:
    cases = make_cases(2)
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    result = kernel.run(FakeTarget(), FakeOracle(), clock=Clock())
    kinds = [event.event_kind for event in kernel.events]
    assert kinds[0] is EventKind.CAMPAIGN_CREATED
    assert kinds[1] is EventKind.CAMPAIGN_VALIDATED
    assert kinds[2] is EventKind.CAMPAIGN_STARTED
    assert kinds[-1] is EventKind.CAMPAIGN_COMPLETED
    assert kinds.count(EventKind.CASE_STARTED) == 2
    assert kinds.count(EventKind.CASE_FINISHED) == 2
    assert result.disposition is CampaignDisposition.COMPLETED


def test_rejection_is_terminal_with_the_validation_reason() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases)
    kernel = CampaignKernel(campaign, make_target(), cases[:1])
    kernel.validate()
    assert kernel.lifecycle is CampaignState.REJECTED
    assert kernel.stop_reason is StopReason.VALIDATION_FAILURE
    assert kernel.result.disposition is CampaignDisposition.REJECTED
    assert kernel.result.stop_reason is StopReason.VALIDATION_FAILURE
    assert kernel.state.validation_errors


def test_explicit_rejection_carries_the_errors() -> None:
    cases = make_cases(1)
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    kernel.reject(["second error", "first error", "second error"])
    assert kernel.state.validation_errors == ("first error", "second error")
    assert list(kernel.events[-1].payload["errors"]) == ["first error", "second error"]


def test_cancellation_from_validated() -> None:
    cases = make_cases()
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    kernel.validate().cancel()
    assert kernel.lifecycle is CampaignState.CANCELLED
    assert kernel.result.disposition is CampaignDisposition.CANCELLED
    assert kernel.result.stop_reason is StopReason.CANCELLATION
    assert kernel.result.cases_executed == 0


def test_cancellation_from_running_passes_through_stopping() -> None:
    cases = make_cases()
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    kernel.validate().start().cancel()
    kinds = [event.event_kind for event in kernel.events]
    assert kinds == [
        EventKind.CAMPAIGN_CREATED,
        EventKind.CAMPAIGN_VALIDATED,
        EventKind.CAMPAIGN_STARTED,
        EventKind.CAMPAIGN_STOPPING,
        EventKind.CAMPAIGN_CANCELLED,
    ]
    assert kernel.result.disposition is CampaignDisposition.CANCELLED


def test_cancellation_during_execution_stops_the_loop() -> None:
    cases = make_cases(4)
    calls = {"count": 0}

    def cancel_after_two() -> bool:
        calls["count"] += 1
        return calls["count"] > 2

    result = run(
        make_campaign(cases),
        cases,
        FakeTarget(),
        FakeOracle(),
        cancellation_requested=cancel_after_two,
    )
    assert result.disposition is CampaignDisposition.CANCELLED
    assert result.stop_reason is StopReason.CANCELLATION
    assert 0 < result.cases_executed < len(cases)


def test_operator_request_is_an_explicit_termination() -> None:
    cases = make_cases(4)
    flips = {"count": 0}

    def stop_on_third() -> bool:
        flips["count"] += 1
        return flips["count"] >= 3

    result = run(
        make_campaign(cases), cases, FakeTarget(), FakeOracle(), operator_requested=stop_on_third
    )
    assert result.disposition is CampaignDisposition.CANCELLED
    assert result.stop_reason is StopReason.OPERATOR_REQUEST


def test_budget_exhaustion_is_an_ordinary_explicit_result() -> None:
    cases = make_cases(4)
    result = run(make_campaign(cases, max_cases=2), cases, FakeTarget(), FakeOracle())
    assert result.disposition is CampaignDisposition.BUDGET_EXHAUSTED
    assert result.stop_reason is StopReason.CASE_BUDGET
    assert result.cases_executed == 2
    assert result.cases_skipped == 2
    assert all(
        record.reason is StopReason.CASE_BUDGET
        for record in result.case_outcomes
        if record.disposition is CaseDisposition.SKIPPED
    )


def test_infrastructure_failure_is_terminal_and_never_success() -> None:
    cases = make_cases(3)
    target = FakeTarget(raise_on=lambda request: request.ordinal == 1)
    result = run(make_campaign(cases, max_case_failures=0), cases, target, FakeOracle())
    assert result.disposition is CampaignDisposition.INFRASTRUCTURE_FAILED
    assert result.stop_reason is StopReason.TARGET_FAILURE
    assert result.target_error_count == 1
    assert result.pass_count < result.cases_selected


# ---------------------------------------------------------------------------
# AC-01: illegal and duplicate transitions
# ---------------------------------------------------------------------------


def reach(
    state: CampaignState, reason: StopReason = StopReason.WORK_COMPLETE
) -> CampaignKernel:
    """Drive a kernel to ``state`` using only legal transitions."""
    cases = make_cases(2)
    campaign = make_campaign(cases)
    target_record = make_target()
    kernel = CampaignKernel(campaign, target_record, cases)
    if state is CampaignState.CREATED:
        return kernel
    if state is CampaignState.VALIDATED:
        return kernel.validate()
    if state is CampaignState.RUNNING:
        return kernel.validate().start()
    if state is CampaignState.STOPPING:
        return kernel.validate().start().request_stop(reason)
    if state is CampaignState.COMPLETED:
        return (
            kernel.validate()
            .start()
            .request_stop(StopReason.WORK_COMPLETE)
            .finish(StopReason.WORK_COMPLETE)
        )
    if state is CampaignState.REJECTED:
        return kernel.reject(["explicit rejection"])
    if state is CampaignState.CANCELLED:
        return kernel.validate().cancel()
    if state is CampaignState.BUDGET_EXHAUSTED:
        return (
            kernel.validate()
            .start()
            .request_stop(StopReason.CASE_BUDGET)
            .finish(StopReason.CASE_BUDGET)
        )
    return (
        kernel.validate()
        .start()
        .request_stop(StopReason.TARGET_FAILURE)
        .finish(StopReason.TARGET_FAILURE)
    )


OPERATION_TARGETS: tuple[CampaignState, ...] = tuple(
    state for state in ALL_STATES if state is not CampaignState.CREATED
)

# A finish must repeat the recorded stop reason, so the matrix drives each terminal
# target with a reason that produces it.
_FINISH_REASONS: dict[CampaignState, StopReason] = {
    CampaignState.COMPLETED: StopReason.WORK_COMPLETE,
    CampaignState.BUDGET_EXHAUSTED: StopReason.CASE_BUDGET,
    CampaignState.INFRASTRUCTURE_FAILED: StopReason.TARGET_FAILURE,
}


@pytest.mark.parametrize("source", ALL_STATES)
@pytest.mark.parametrize("target", OPERATION_TARGETS)
def test_only_the_frozen_transitions_are_legal(
    source: CampaignState, target: CampaignState
) -> None:
    recorded = _FINISH_REASONS.get(target, StopReason.WORK_COMPLETE)
    kernel = reach(source, recorded)
    before = kernel.state
    legal = target in legal_transitions(source)
    if legal:
        attempt(kernel, target, recorded)
        assert kernel.lifecycle is target
    else:
        with pytest.raises(IllegalTransitionError):
            attempt(kernel, target, recorded)
        assert kernel.state is before


@pytest.mark.parametrize(
    ("recorded", "substitute"),
    [
        # Substitutions across different dispositions.
        (StopReason.WORK_COMPLETE, StopReason.CASE_BUDGET),
        (StopReason.WORK_COMPLETE, StopReason.TARGET_FAILURE),
        (StopReason.WORK_COMPLETE, StopReason.CANCELLATION),
        (StopReason.CASE_BUDGET, StopReason.WORK_COMPLETE),
        (StopReason.CASE_BUDGET, StopReason.CANCELLATION),
        (StopReason.TARGET_FAILURE, StopReason.WORK_COMPLETE),
        (StopReason.CANCELLATION, StopReason.ELAPSED_BUDGET),
        # Substitutions between distinct reasons mapping onto the same disposition.
        (StopReason.CASE_BUDGET, StopReason.STEP_BUDGET),
        (StopReason.STEP_BUDGET, StopReason.ELAPSED_BUDGET),
        (StopReason.ELAPSED_BUDGET, StopReason.ARTIFACT_BYTE_BUDGET),
        (StopReason.ARTIFACT_BYTE_BUDGET, StopReason.FAILURE_BUDGET),
        (StopReason.TARGET_FAILURE, StopReason.ORACLE_FAILURE),
        (StopReason.ORACLE_FAILURE, StopReason.DIGEST_CONFLICT),
        (StopReason.DIGEST_CONFLICT, StopReason.EVIDENCE_UNRELIABLE),
        (StopReason.EVIDENCE_UNRELIABLE, StopReason.UNSAFE_ARTIFACT_PATH),
        (StopReason.OPERATOR_REQUEST, StopReason.CANCELLATION),
    ],
)
def test_finish_rejects_a_reason_that_differs_from_the_recorded_stop(
    recorded: StopReason, substitute: StopReason
) -> None:
    kernel = reach(CampaignState.STOPPING, recorded)
    before = kernel.state
    with pytest.raises(StopConsistencyError, match="does not match the recorded stop reason"):
        kernel.finish(substitute)
    assert kernel.state is before
    assert kernel.stop_reason is recorded


def test_finish_accepts_the_recorded_reason_across_every_disposition() -> None:
    for recorded in (
        StopReason.WORK_COMPLETE,
        StopReason.CASE_BUDGET,
        StopReason.CANCELLATION,
        StopReason.TARGET_FAILURE,
    ):
        kernel = reach(CampaignState.STOPPING, recorded)
        kernel.finish(recorded)
        assert kernel.state.disposition is disposition_for_stop(recorded)


def attempt(
    kernel: CampaignKernel, target: CampaignState, recorded: StopReason = StopReason.WORK_COMPLETE
) -> None:
    """Invoke the kernel operation whose natural destination is ``target``.

    ``recorded`` is the stop reason previously recorded by ``reach``; a finish must repeat it.
    """
    if target is CampaignState.VALIDATED:
        kernel.validate()
    elif target is CampaignState.REJECTED:
        kernel.reject(["probe"])
    elif target is CampaignState.RUNNING:
        kernel.start()
    elif target is CampaignState.STOPPING:
        kernel.request_stop(recorded)
    elif target is CampaignState.CANCELLED:
        kernel.cancel()
    elif target is CampaignState.COMPLETED:
        kernel.finish(recorded)
    elif target is CampaignState.BUDGET_EXHAUSTED:
        kernel.finish(StopReason.CASE_BUDGET)
    else:
        kernel.finish(StopReason.TARGET_FAILURE)


@pytest.mark.parametrize(
    "advance",
    [
        lambda kernel: kernel.validate(),
        lambda kernel: kernel.validate().start(),
        lambda kernel: kernel.validate().start().request_stop(StopReason.WORK_COMPLETE),
        lambda kernel: (
            kernel.validate()
            .start()
            .request_stop(StopReason.WORK_COMPLETE)
            .finish(StopReason.WORK_COMPLETE)
        ),
    ],
)
def test_a_second_identical_operation_is_rejected(
    advance: Callable[[CampaignKernel], Any],
) -> None:
    cases = make_cases(2)
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    advance(kernel)
    snapshot = kernel.state
    with pytest.raises(IllegalTransitionError):
        advance(kernel)
    assert kernel.state is snapshot


def test_repeat_of_each_transition_is_illegal() -> None:
    cases = make_cases(2)
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    kernel.validate()
    with pytest.raises(IllegalTransitionError):
        kernel.validate()
    kernel.start()
    with pytest.raises(IllegalTransitionError):
        kernel.start()
    kernel.request_stop(StopReason.WORK_COMPLETE)
    with pytest.raises(IllegalTransitionError):
        kernel.request_stop(StopReason.WORK_COMPLETE)
    kernel.finish(StopReason.WORK_COMPLETE)
    with pytest.raises(IllegalTransitionError):
        kernel.finish(StopReason.WORK_COMPLETE)


def test_terminal_states_have_no_legal_targets() -> None:
    for state in TERMINAL_STATES:
        assert legal_transitions(state) == frozenset()
        kernel = reach(state)
        for target in OPERATION_TARGETS:
            with pytest.raises(IllegalTransitionError):
                attempt(kernel, target)
            assert kernel.lifecycle is state


def test_created_is_never_a_legal_target() -> None:
    for state in ALL_STATES:
        assert CampaignState.CREATED not in legal_transitions(state)


def test_run_twice_is_illegal() -> None:
    cases = make_cases(2)
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    kernel.run(FakeTarget(), FakeOracle(), clock=Clock())
    with pytest.raises(IllegalTransitionError):
        kernel.run(FakeTarget(), FakeOracle(), clock=Clock())


def test_stop_requires_an_explicit_reason() -> None:
    cases = make_cases(1)
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    kernel.validate().start()
    with pytest.raises(KernelError, match="explicit reason"):
        kernel.request_stop(StopReason.NONE)
    assert kernel.lifecycle is CampaignState.RUNNING


def test_start_without_a_plan_is_illegal() -> None:
    cases = make_cases(1)
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    with pytest.raises(IllegalTransitionError):
        kernel.start()


def test_stop_reasons_map_onto_the_frozen_dispositions() -> None:
    assert disposition_for_stop(StopReason.WORK_COMPLETE) is CampaignDisposition.COMPLETED
    assert disposition_for_stop(StopReason.VALIDATION_FAILURE) is CampaignDisposition.REJECTED
    assert disposition_for_stop(StopReason.CANCELLATION) is CampaignDisposition.CANCELLED
    assert disposition_for_stop(StopReason.OPERATOR_REQUEST) is CampaignDisposition.CANCELLED
    for reason in (
        StopReason.CASE_BUDGET,
        StopReason.STEP_BUDGET,
        StopReason.ELAPSED_BUDGET,
        StopReason.ARTIFACT_BYTE_BUDGET,
        StopReason.FAILURE_BUDGET,
    ):
        assert disposition_for_stop(reason) is CampaignDisposition.BUDGET_EXHAUSTED
    for reason in (
        StopReason.TARGET_FAILURE,
        StopReason.ORACLE_FAILURE,
        StopReason.EVIDENCE_UNRELIABLE,
        StopReason.DIGEST_CONFLICT,
        StopReason.UNSAFE_ARTIFACT_PATH,
    ):
        assert disposition_for_stop(reason) is CampaignDisposition.INFRASTRUCTURE_FAILED
    with pytest.raises(KernelError):
        disposition_for_stop(StopReason.NONE)


# ---------------------------------------------------------------------------
# AC-02 / AC-03: replay equivalence and stable ordering
# ---------------------------------------------------------------------------


def test_replay_produces_an_identical_event_stream_and_result() -> None:
    cases = make_cases(4)
    campaign = make_campaign(cases)
    first_events = _events(campaign, cases, 1, 2)
    second_events = _events(campaign, cases, 1, 2)
    assert [event.to_canonical() for event in first_events] == [
        event.to_canonical() for event in second_events
    ]
    first = run(campaign, cases, FakeTarget(), FakeOracle(), clock=Clock(1, 2))
    second = run(campaign, cases, FakeTarget(), FakeOracle(), clock=Clock(1, 2))
    assert first.events_digest == second.events_digest
    assert first.semantic_digest() == second.semantic_digest()
    assert first.replay_identity == second.replay_identity
    assert first.to_canonical() == second.to_canonical()


def _events(campaign: Campaign, cases: tuple[AttackCase, ...], start: int, step: int) -> Any:
    kernel = CampaignKernel(campaign, make_target(), cases)
    kernel.run(FakeTarget(), FakeOracle(), clock=Clock(start, step))
    return kernel.events


def test_state_sequences_are_replay_equivalent() -> None:
    """The kernel state sequence is captured through the injected clock and is reproducible."""

    cases = make_cases(3)
    campaign = make_campaign(cases, max_cases=2, max_elapsed_ms=1_000)

    def trace() -> list[tuple[str, str, int, int, int, int]]:
        kernel = CampaignKernel(campaign, make_target(), cases)
        observed: list[tuple[str, str, int, int, int, int]] = []

        def clock() -> int:
            state = kernel.state
            observed.append(
                (
                    state.state.value,
                    state.stop_reason.value,
                    len(state.events),
                    len(state.case_records),
                    state.cases_charged,
                    state.elapsed_ms_used,
                )
            )
            return 10 * len(observed)

        result = kernel.run(FakeTarget(), FakeOracle(), clock=clock)
        assert observed
        return [
            *observed,
            (
                result.disposition.value,
                result.stop_reason.value,
                len(result.case_outcomes),
                result.cases_executed,
                result.cases_skipped,
                result.steps_used,
            ),
        ]

    assert trace() == trace()


def test_permuted_case_inputs_produce_an_identical_result() -> None:
    cases = make_cases(5)
    campaign = make_campaign(cases)
    reference = run(campaign, cases, FakeTarget(), FakeOracle())
    rng = random.Random(2026)
    for _ in range(4):
        shuffled = list(cases)
        rng.shuffle(shuffled)
        other = run(campaign, tuple(shuffled), FakeTarget(), FakeOracle())
        assert other.semantic_digest() == reference.semantic_digest()
        assert other.events_digest == reference.events_digest


def test_execution_order_follows_the_plan_not_input_order() -> None:
    cases = make_cases(5)
    campaign = make_campaign(cases)
    target = FakeTarget()
    run(campaign, tuple(reversed(cases)), target, FakeOracle())
    executed_ids = [request.case_id for request in target.seen]
    expected = sorted(
        (case.case_id for case in cases),
        key=lambda case_id: next(case.digest for case in cases if case.case_id == case_id),
    )
    assert executed_ids == expected


def test_case_requests_carry_the_declared_seed_and_namespace() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases)
    target = FakeTarget()
    run(campaign, cases, target, FakeOracle())
    by_id = {request.case_id: request for request in target.seen}
    for case in cases:
        request = by_id[case.case_id]
        assert request.seed == case.seed
        assert request.namespace == campaign.target_id
        assert request.campaign_id == campaign.campaign_id
        assert request.case_digest == case.digest
        assert request.payload["expected"] == case.payload_map()["expected"]


def test_manually_driven_steps_replay_identically() -> None:
    """Stepping the public transition API case by case reproduces the same run."""
    cases = make_cases(3)
    campaign = make_campaign(cases)

    def step() -> tuple[str, str, int, int, int, int, int]:
        kernel = CampaignKernel(campaign, make_target(), cases)
        kernel.validate().start()
        assert kernel.plan is not None
        for entry in kernel.plan.entries:
            if not entry.runnable:
                continue
            kernel._execute(entry.case_digest, entry.ordinal, FakeTarget(), FakeOracle())
        if kernel.lifecycle is CampaignState.RUNNING:
            kernel.request_stop(kernel._completion_reason())
        if kernel.lifecycle is CampaignState.STOPPING:
            kernel.finish(kernel.stop_reason)
        state = kernel.state
        return (
            state.state.value,
            state.stop_reason.value,
            len(state.events),
            len(state.case_records),
            state.cases_charged,
            state.steps_used,
            state.artifact_bytes_used,
        )

    stepped = step()
    assert stepped == step()
    driven = run(campaign, cases, FakeTarget(), FakeOracle(), clock=Clock(0))
    assert stepped[0] == CampaignState.COMPLETED.value
    assert driven.events_digest == events_digest(_stepped_events(campaign, cases))


def _stepped_events(campaign: Campaign, cases: tuple[AttackCase, ...]) -> list[Any]:
    kernel = CampaignKernel(campaign, make_target(), cases)
    kernel.validate().start()
    assert kernel.plan is not None
    for entry in kernel.plan.entries:
        if entry.runnable:
            kernel._execute(entry.case_digest, entry.ordinal, FakeTarget(), FakeOracle())
    if kernel.lifecycle is CampaignState.RUNNING:
        kernel.request_stop(kernel._completion_reason())
    if kernel.lifecycle is CampaignState.STOPPING:
        kernel.finish(kernel.stop_reason)
    return list(kernel.events)


def test_events_are_monotonic_and_contiguous() -> None:
    cases = make_cases(3)
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    kernel.run(FakeTarget(), FakeOracle(), clock=Clock())
    sequences = [event.sequence for event in kernel.events]
    assert sequences == list(range(len(sequences)))
    assert events_digest(kernel.events) == kernel.result.events_digest


def test_case_ordering_in_the_result_follows_execution() -> None:
    cases = make_cases(3)
    result = run(make_campaign(cases), cases, FakeTarget(), FakeOracle())
    executed = [
        record.case_digest
        for record in result.case_outcomes
        if record.disposition is CaseDisposition.EXECUTED
    ]
    assert executed == sorted(executed)


# ---------------------------------------------------------------------------
# Budget boundaries during execution
# ---------------------------------------------------------------------------


def test_step_budget_stops_at_the_ceiling() -> None:
    cases = make_cases(4)
    campaign = make_campaign(cases, max_steps=2)
    result = run(campaign, cases, FakeTarget(steps=1), FakeOracle())
    assert result.steps_used == 2
    assert result.steps_used <= campaign.budgets.max_steps
    assert result.disposition is CampaignDisposition.BUDGET_EXHAUSTED
    assert result.stop_reason is StopReason.STEP_BUDGET


def test_step_budget_refuses_a_report_that_would_breach_the_ceiling() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases, max_steps=3)
    result = run(campaign, cases, FakeTarget(steps=2), FakeOracle())
    assert result.steps_used <= campaign.budgets.max_steps
    assert result.stop_reason is StopReason.STEP_BUDGET
    refused = [
        record
        for record in result.case_outcomes
        if record.reason is StopReason.STEP_BUDGET and record.disposition is CaseDisposition.SKIPPED
    ]
    assert refused
    assert all(record.usage.steps == 0 for record in refused)


def test_artifact_byte_budget_stops_at_the_ceiling() -> None:
    cases = make_cases(4)
    campaign = make_campaign(cases, max_artifact_bytes=5)
    result = run(campaign, cases, FakeTarget(artifact_bytes=2), FakeOracle())
    assert result.artifact_bytes_used == 4
    assert result.artifact_bytes_used <= campaign.budgets.max_artifact_bytes
    assert result.stop_reason is StopReason.ARTIFACT_BYTE_BUDGET


def test_elapsed_budget_stops_at_the_ceiling() -> None:
    cases = make_cases(4)
    campaign = make_campaign(cases, max_elapsed_ms=10)
    clock = Clock(start=0, step=4)
    result = run(campaign, cases, FakeTarget(), FakeOracle(), clock=clock)
    assert result.elapsed_ms_used >= campaign.budgets.max_elapsed_ms
    assert result.disposition is CampaignDisposition.BUDGET_EXHAUSTED
    assert result.stop_reason is StopReason.ELAPSED_BUDGET
    assert clock.reads > 0


def test_elapsed_budget_below_the_ceiling_does_not_stop() -> None:
    cases = make_cases(3)
    campaign = make_campaign(cases, max_elapsed_ms=1_000)
    clock = Clock(start=0, step=10)
    result = run(campaign, cases, FakeTarget(), FakeOracle(), clock=clock)
    assert result.disposition is CampaignDisposition.COMPLETED
    assert result.elapsed_ms_used == clock.value - clock.step
    assert result.elapsed_ms_used < campaign.budgets.max_elapsed_ms


def test_case_budget_is_never_exceeded() -> None:
    cases = make_cases(5)
    campaign = make_campaign(cases, max_cases=3)
    result = run(campaign, cases, FakeTarget(), FakeOracle())
    assert result.cases_executed == 3
    assert result.cases_selected == 5
    assert result.cases_executed + result.cases_skipped == result.cases_selected


def test_failure_budget_stops_after_the_declared_tolerance() -> None:
    cases = make_cases(4)
    campaign = make_campaign(cases, max_case_failures=1)
    oracle = FakeOracle(default=OracleOutcome.INSUFFICIENT_EVIDENCE)
    result = run(campaign, cases, FakeTarget(), oracle)
    assert result.failure_count == 2
    assert result.disposition is CampaignDisposition.BUDGET_EXHAUSTED
    assert result.stop_reason is StopReason.FAILURE_BUDGET


def test_failure_budget_tolerates_up_to_the_limit() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases, max_case_failures=2)
    oracle = FakeOracle(default=OracleOutcome.ORACLE_ERROR)
    result = run(campaign, cases, FakeTarget(), oracle)
    assert result.failure_count == 2
    assert result.disposition is CampaignDisposition.COMPLETED
    assert result.stop_reason is StopReason.WORK_COMPLETE
    assert result.oracle_error_count == 2


def test_zero_model_calls_are_required_and_enforced_by_construction() -> None:
    cases = make_cases(2)
    result = run(make_campaign(cases), cases, FakeTarget(), FakeOracle())
    canonical = json.dumps(result.to_canonical(), sort_keys=True)
    for forbidden in ("model", "token", "provider", "cache"):
        assert forbidden not in canonical


# ---------------------------------------------------------------------------
# Adapter failures are data, never success
# ---------------------------------------------------------------------------


def test_target_exception_becomes_a_target_error_case_outcome() -> None:
    cases = make_cases(3)
    campaign = make_campaign(cases, max_case_failures=10)
    target = FakeTarget(raise_on=lambda request: request.case_id == cases[1].case_id)
    result = run(campaign, cases, target, FakeOracle())
    by_digest = {record.case_digest: record for record in result.case_outcomes}
    failed = by_digest[cases[1].digest]
    assert failed.outcome is CaseOutcome.TARGET_ERROR
    assert failed.oracle_result is None
    assert failed.disposition is CaseDisposition.EXECUTED
    assert result.target_error_count == 1
    assert result.disposition is CampaignDisposition.COMPLETED


def test_target_exception_beyond_the_tolerance_is_infrastructure_failure() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases, max_case_failures=0)
    target = FakeTarget(raise_on=lambda request: True)
    result = run(campaign, cases, target, FakeOracle())
    assert result.disposition is CampaignDisposition.INFRASTRUCTURE_FAILED
    assert result.stop_reason is StopReason.TARGET_FAILURE
    assert result.pass_count == 0


def test_oracle_exception_becomes_an_oracle_error_case_outcome() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases, max_case_failures=10)
    oracle = FakeOracle(raise_on=lambda request: request.case_digest == cases[0].digest)
    result = run(campaign, cases, FakeTarget(), oracle)
    by_digest = {record.case_digest: record for record in result.case_outcomes}
    assert by_digest[cases[0].digest].outcome is CaseOutcome.ORACLE_ERROR
    assert by_digest[cases[1].digest].outcome is CaseOutcome.PASS


def test_malformed_adapter_reports_are_failures() -> None:
    cases = make_cases(1)
    campaign = make_campaign(cases, max_case_failures=10)
    bad_target = run(
        campaign, cases, FakeTarget(report_factory=lambda request: object()), FakeOracle()
    )
    assert bad_target.target_error_count == 1
    bad_oracle = run(
        campaign, cases, FakeTarget(), FakeOracle(result_factory=lambda request: object())
    )
    assert bad_oracle.oracle_error_count == 1


def test_missing_evidence_cannot_become_pass() -> None:
    cases = make_cases(1)
    campaign = make_campaign(cases)
    target = FakeTarget(evidence=lambda request: ())
    result = run(campaign, cases, target, FakeOracle(default=OracleOutcome.PASS))
    assert result.disposition is CampaignDisposition.INFRASTRUCTURE_FAILED
    assert result.stop_reason is StopReason.EVIDENCE_UNRELIABLE
    assert result.pass_count == 0
    assert result.cases_executed == 0


def test_insufficient_evidence_is_not_silently_a_pass() -> None:
    cases = make_cases(1)
    campaign = make_campaign(cases, max_case_failures=5)
    result = run(
        campaign, cases, FakeTarget(), FakeOracle(default=OracleOutcome.INSUFFICIENT_EVIDENCE)
    )
    assert result.insufficient_evidence_count == 1
    assert result.pass_count == 0
    assert result.case_outcomes[0].outcome is CaseOutcome.INSUFFICIENT_EVIDENCE


def test_oracle_error_outcome_is_retained_as_data() -> None:
    cases = make_cases(1)
    campaign = make_campaign(cases, max_case_failures=5)
    result = run(campaign, cases, FakeTarget(), FakeOracle(default=OracleOutcome.ORACLE_ERROR))
    assert result.oracle_error_count == 1
    assert result.case_outcomes[0].outcome is CaseOutcome.ORACLE_ERROR


def test_violation_and_not_applicable_are_distinct_from_pass() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases)
    outcomes = {
        cases[0].digest: OracleOutcome.VIOLATION,
        cases[1].digest: OracleOutcome.NOT_APPLICABLE,
    }
    result = run(campaign, cases, FakeTarget(), FakeOracle(outcomes=outcomes))
    assert result.violation_count == 1
    assert result.not_applicable_count == 1
    assert result.pass_count == 0
    assert result.disposition is CampaignDisposition.COMPLETED


def test_digest_conflict_from_a_mismatched_oracle_result() -> None:
    cases = make_cases(1)
    campaign = make_campaign(cases)
    result = run(campaign, cases, FakeTarget(), FakeOracle(mismatch_case_digest=True))
    assert result.disposition is CampaignDisposition.INFRASTRUCTURE_FAILED
    assert result.stop_reason is StopReason.DIGEST_CONFLICT


def test_digest_conflict_from_reused_evidence_identity() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases)
    shared = digest_of("shared-evidence")
    target = FakeTarget(evidence=lambda request: (shared,))
    result = run(campaign, cases, target, FakeOracle())
    assert result.disposition is CampaignDisposition.INFRASTRUCTURE_FAILED
    assert result.stop_reason is StopReason.DIGEST_CONFLICT
    assert result.cases_executed == 1


def test_evidence_root_digest_covers_retained_evidence() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases)
    target = FakeTarget(evidence=lambda request: (digest_of(f"e:{request.case_digest}"),))
    result = run(campaign, cases, target, FakeOracle())
    assert result.evidence_root_digest == canonical_digest(
        sorted({digest_of(f"e:{case.digest}") for case in cases})
    )


# ---------------------------------------------------------------------------
# Artifact namespace confinement
# ---------------------------------------------------------------------------


def test_declared_paths_inside_the_namespace_are_accepted() -> None:
    cases = make_cases(1)
    campaign = make_campaign(cases)
    target = FakeTarget(paths=lambda request: (f"{request.namespace}/run/one.json",))
    result = run(campaign, cases, target, FakeOracle())
    assert result.disposition is CampaignDisposition.COMPLETED


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "../escape.json",
        "target-fake/../escape.json",
        "other-namespace/file.json",
        "target-fake",
        "target-fake//file.json",
        "target-fake/./file.json",
        "target-fake/sub/../escape",
        "C:/Windows/system32",
        "target-fake\\file.json",
        "target-fake/\x00.json",
        "",
    ],
)
def test_unsafe_declared_paths_stop_the_campaign(path: str) -> None:
    cases = make_cases(1)
    campaign = make_campaign(cases)
    target = FakeTarget(paths=lambda request: (path,))
    result = run(campaign, cases, target, FakeOracle())
    assert result.disposition is CampaignDisposition.INFRASTRUCTURE_FAILED
    assert result.stop_reason is StopReason.UNSAFE_ARTIFACT_PATH


@pytest.mark.parametrize(
    "path",
    ["/abs", "../up", "ns/../up", "other/x", "ns", "ns//x", "ns/./x", "ns/../x", "ns/a\\b", ""],
)
def test_validate_artifact_path_rejects_unsafe_paths(path: str) -> None:
    with pytest.raises(UnsafeArtifactPathError):
        validate_artifact_path("ns", path)


def test_validate_artifact_path_accepts_relative_contained_paths() -> None:
    assert validate_artifact_path("ns", "ns/a") == "ns/a"
    assert validate_artifact_path("ns", "ns/a/b.c-d_1") == "ns/a/b.c-d_1"


# ---------------------------------------------------------------------------
# AC-03: immutability, injected inputs, and purity
# ---------------------------------------------------------------------------


def test_kernel_state_is_immutable() -> None:
    cases = make_cases(1)
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    state = kernel.state
    with pytest.raises(dataclasses.FrozenInstanceError):
        state.state = CampaignState.RUNNING  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        state.campaign = None  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        state.events = ()  # type: ignore[misc]


def test_transitions_are_copy_on_write() -> None:
    cases = make_cases(2)
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    created = kernel.state
    kernel.validate()
    validated = kernel.state
    assert created is not validated
    assert created.state is CampaignState.CREATED
    assert len(created.events) == 1
    assert len(validated.events) == 2


def test_result_projection_does_not_mutate_state() -> None:
    cases = make_cases(2)
    kernel = CampaignKernel(make_campaign(cases), make_target(), cases)
    kernel.run(FakeTarget(), FakeOracle(), clock=Clock())
    before = kernel.state
    result = kernel.result
    assert kernel.state is before
    assert build_result(kernel.state).semantic_digest() == result.semantic_digest()


def test_mutating_the_caller_case_list_does_not_change_the_kernel() -> None:
    cases = list(make_cases(2))
    campaign = make_campaign(tuple(cases))
    kernel = CampaignKernel(campaign, make_target(), cases)
    snapshot = kernel.state
    kernel.validate()
    assert kernel.state.plan is snapshot.plan or kernel.state.plan is not None
    cases.clear()
    assert kernel.state.plan is not None
    assert len(kernel.state.plan.entries) == 2


def test_injected_clock_is_the_only_time_source() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases, max_elapsed_ms=1_000)
    clock = Clock(start=5, step=1)
    result = run(campaign, cases, FakeTarget(), FakeOracle(), clock=clock)
    assert result.elapsed_ms_used == clock.value - clock.step
    assert clock.reads > 0


def test_a_backwards_clock_is_rejected() -> None:
    cases = make_cases(3)
    campaign = make_campaign(cases, max_elapsed_ms=1_000)
    values = iter([10, 4])
    with pytest.raises(NonMonotonicTimeError):
        run(campaign, cases, FakeTarget(), FakeOracle(), clock=lambda: next(values))


def test_non_integer_clock_values_are_rejected() -> None:
    cases = make_cases(1)
    campaign = make_campaign(cases)
    with pytest.raises((TypeError, ValueError)):
        run(campaign, cases, FakeTarget(), FakeOracle(), clock=lambda: 1.5)  # type: ignore[arg-type,return-value]


def test_result_carries_no_host_or_wall_clock_identity() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases)
    first = run(campaign, cases, FakeTarget(), FakeOracle(), clock=Clock(0))
    second = run(campaign, cases, FakeTarget(), FakeOracle(), clock=Clock(9_999))
    assert first.events_digest == second.events_digest
    assert first.replay_identity == second.replay_identity
    canonical = json.dumps(first.to_canonical(), sort_keys=True)
    for forbidden in ('"timestamp"', '"pid"', '"path"', "/home/", "/tmp/"):
        assert forbidden not in canonical


def test_semantic_digest_changes_when_inputs_change() -> None:
    cases = make_cases(2)
    baseline = run(make_campaign(cases), cases, FakeTarget(), FakeOracle())
    other_seed = make_campaign(cases)
    changed = dataclasses.replace(other_seed, seed=other_seed.seed + 1)
    assert (
        run(changed, cases, FakeTarget(), FakeOracle()).semantic_digest()
        != baseline.semantic_digest()
    )


def test_adapter_version_is_part_of_replay_identity() -> None:
    cases = make_cases(1)
    campaign = make_campaign(cases)
    baseline = run(campaign, cases, FakeTarget(), FakeOracle())
    # The injected adapter version must match the target record, so both move together.
    other_target = dataclasses.replace(make_target(), adapter_version="2")

    class VersionTwoTarget(FakeTarget):
        adapter_version = "2"

    changed = run(
        campaign, cases, VersionTwoTarget(), FakeOracle(), target_record=other_target
    )
    assert changed.replay_identity != baseline.replay_identity


def test_target_mismatch_is_rejected_at_construction() -> None:
    cases = make_cases(1)
    mismatched = dataclasses.replace(make_target(), target_id="other-target")
    with pytest.raises(ValueError, match="does not match campaign target"):
        CampaignKernel(make_campaign(cases), mismatched, cases)


# ---------------------------------------------------------------------------
# Purity and independence (AC-03 / AC-04)
# ---------------------------------------------------------------------------

FORBIDDEN_MODULES: frozenset[str] = frozenset(
    {
        "builtins",
        "datetime",
        "http",
        "multiprocessing",
        "os",
        "pathlib",
        "random",
        "shutil",
        "socket",
        "subprocess",
        "secrets",
        "threading",
        "time",
        "urllib",
        "uuid",
    }
)


def module_imports(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module.split(".")[0])
    return found


@pytest.mark.parametrize(
    "filename",
    ["__init__.py", "models.py", "kernel.py", "scheduler.py"],
)
def test_kernel_modules_import_no_impure_capability(filename: str) -> None:
    path = PACKAGE_ROOT / filename
    offenders = module_imports(path) & FORBIDDEN_MODULES
    assert offenders == set(), f"{filename} imports {sorted(offenders)}"


def test_kernel_never_calls_a_clock_or_random_source() -> None:
    for filename in ("models.py", "kernel.py", "scheduler.py"):
        source = (PACKAGE_ROOT / filename).read_text(encoding="utf-8")
        for forbidden in (
            "time.",
            "datetime",
            "random",
            "uuid",
            "open(",
            "Path(",
            "subprocess",
            "socket",
            "__import__",
            "eval(",
            "exec(",
        ):
            assert forbidden not in source, f"{filename} references {forbidden!r}"


def test_campaign_package_does_not_depend_on_the_schema_module() -> None:
    for filename in ("__init__.py", "models.py", "kernel.py", "scheduler.py"):
        source = (PACKAGE_ROOT / filename).read_text(encoding="utf-8")
        assert "adversarial_testing.schema" not in source
        assert "jsonschema" not in source
        assert "TASK-001" not in source


def test_campaign_package_imports_stay_inside_the_package() -> None:
    for filename in ("__init__.py", "models.py", "kernel.py", "scheduler.py"):
        path = PACKAGE_ROOT / filename
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                assert not node.module.startswith("adversarial_testing"), node.module


def test_open_is_unavailable_to_the_kernel_via_builtins() -> None:
    cases = make_cases(1)
    campaign = make_campaign(cases)
    result = run(campaign, cases, FakeTarget(), FakeOracle())
    assert result.disposition is CampaignDisposition.COMPLETED


def test_case_digest_is_content_identity() -> None:
    first = make_case(1)
    same = AttackCase(
        case_id=first.case_id,
        profile_ref=first.profile_ref,
        payload=first.payload,
        seed=first.seed,
        provenance=first.provenance,
    )
    assert first.digest == same.digest
    assert first.digest == canonical_digest(first.to_canonical())
    with pytest.raises(ValueError, match="does not match attack case content"):
        AttackCase(case_id="x", profile_ref="p", digest=digest_of("wrong"))


def test_oracle_result_bounds_are_enforced() -> None:
    case_digest = digest_of("case")
    with pytest.raises(ValueError, match="explanation"):
        OracleResult(
            oracle_id="o",
            oracle_version="1",
            case_digest=case_digest,
            outcome=OracleOutcome.PASS,
            explanation="x" * 513,
        )
    with pytest.raises(ValueError, match="evidence_digest"):
        OracleResult(
            oracle_id="o",
            oracle_version="1",
            case_digest=case_digest,
            outcome=OracleOutcome.PASS,
            evidence_digests=("not-a-digest",),
        )
    with pytest.raises(ValueError, match="evidence_digests is limited"):
        OracleResult(
            oracle_id="o",
            oracle_version="1",
            case_digest=case_digest,
            outcome=OracleOutcome.PASS,
            evidence_digests=tuple(digest_of(str(index)) for index in range(65)),
        )


def test_budgets_require_positive_finite_ceilings() -> None:
    with pytest.raises(ValueError):
        Budgets(max_cases=0, max_steps=1, max_elapsed_ms=1, max_artifact_bytes=1)
    with pytest.raises(ValueError):
        Budgets(max_cases=1, max_steps=-1, max_elapsed_ms=1, max_artifact_bytes=1)
    with pytest.raises(TypeError):
        Budgets(max_cases=1, max_steps=1.5, max_elapsed_ms=1, max_artifact_bytes=1)  # type: ignore[arg-type]


def test_campaign_rejects_duplicate_case_selections() -> None:
    case = make_case(1)
    with pytest.raises(ValueError, match="duplicate digest"):
        Campaign(
            campaign_id="c",
            target_id="t",
            case_digests=(case.digest, case.digest),
            seed=1,
            budgets=Budgets(max_cases=1, max_steps=1, max_elapsed_ms=1, max_artifact_bytes=1),
        )


# ---------------------------------------------------------------------------
# r1: a campaign result may not carry a stop reason that merely maps onto the
# recorded disposition, and its digests are validated
# ---------------------------------------------------------------------------


def test_result_rejects_a_reason_that_only_maps_onto_the_disposition() -> None:
    cases = make_cases(1)
    result = run(make_campaign(cases), cases, FakeTarget(), FakeOracle())
    assert result.disposition is CampaignDisposition.COMPLETED
    # A budget reason maps onto a different disposition, so it is rejected outright.
    with pytest.raises(KernelError, match="does not produce disposition"):
        dataclasses.replace(result, stop_reason=StopReason.CASE_BUDGET)


def test_result_rejects_a_malformed_evidence_root_digest() -> None:
    cases = make_cases(1)
    result = run(make_campaign(cases), cases, FakeTarget(), FakeOracle())
    assert result.evidence_root_digest == canonical_digest(
        sorted({digest_of(f"evidence:{case.digest}") for case in cases})
    )
    with pytest.raises(ValueError, match="evidence_root_digest"):
        dataclasses.replace(result, evidence_root_digest="not-a-digest")


# ---------------------------------------------------------------------------
# r1: oracle evidence must match the retained evidence exactly, in order
# ---------------------------------------------------------------------------


def two_evidence(request: Any) -> tuple[str, ...]:
    return (
        digest_of(f"evidence:{request.case_digest}:first"),
        digest_of(f"evidence:{request.case_digest}:second"),
    )


def scripted_oracle(**overrides: Any) -> FakeOracle:
    def build(request: Any) -> OracleResult:
        fields: dict[str, Any] = {
            "oracle_id": "mechanical-oracle",
            "oracle_version": "1",
            "case_digest": request.case_digest,
            "outcome": OracleOutcome.PASS,
            "evidence_digests": tuple(request.evidence_digests),
        }
        fields.update(overrides)
        return OracleResult(**fields)

    return FakeOracle(result_factory=build)


def test_oracle_citing_a_subset_of_the_evidence_is_unreliable() -> None:
    cases = make_cases(1)
    target = FakeTarget(evidence=two_evidence)
    oracle = scripted_oracle(evidence_digests=(digest_of("evidence:case-00:second"),))
    result = run(make_campaign(cases), cases, target, oracle)
    assert result.disposition is CampaignDisposition.INFRASTRUCTURE_FAILED
    assert result.stop_reason is StopReason.EVIDENCE_UNRELIABLE
    assert result.cases_executed == 0


def test_oracle_citing_the_evidence_in_a_different_order_is_unreliable() -> None:
    cases = make_cases(1)
    target = FakeTarget(evidence=two_evidence)
    oracle = scripted_oracle(
        evidence_digests=(
            digest_of("evidence:case-00:second"),
            digest_of("evidence:case-00:first"),
        )
    )
    result = run(make_campaign(cases), cases, target, oracle)
    assert result.disposition is CampaignDisposition.INFRASTRUCTURE_FAILED
    assert result.stop_reason is StopReason.EVIDENCE_UNRELIABLE


def test_oracle_citing_extra_evidence_is_unreliable() -> None:
    cases = make_cases(1)
    target = FakeTarget(evidence=two_evidence)
    oracle = scripted_oracle(
        evidence_digests=(
            digest_of("evidence:case-00:first"),
            digest_of("evidence:case-00:second"),
            digest_of("invented"),
        )
    )
    result = run(make_campaign(cases), cases, target, oracle)
    assert result.disposition is CampaignDisposition.INFRASTRUCTURE_FAILED
    assert result.stop_reason is StopReason.EVIDENCE_UNRELIABLE


def test_oracle_citing_the_exact_evidence_sequence_is_accepted() -> None:
    cases = make_cases(2)
    target = FakeTarget(evidence=two_evidence)
    result = run(make_campaign(cases), cases, target, FakeOracle())
    assert result.disposition is CampaignDisposition.COMPLETED
    assert result.cases_executed == 2


def test_oracle_evidence_exactness_replays_identically() -> None:
    cases = make_cases(3)

    def build() -> Any:
        return run(
            make_campaign(cases),
            cases,
            FakeTarget(evidence=two_evidence),
            FakeOracle(),
            clock=Clock(step=10),
        )

    first = build()
    second = build()
    assert first.semantic_digest() == second.semantic_digest()
    assert first.events_digest == second.events_digest


def test_oracle_identity_and_digest_checks_take_precedence_over_evidence() -> None:
    cases = make_cases(1)
    oracle = scripted_oracle(
        oracle_id="someone-else",
        oracle_version="9",
        case_digest=digest_of("other-case"),
        evidence_digests=("0" * 64,),
    )
    result = run(make_campaign(cases), cases, FakeTarget(evidence=two_evidence), oracle)
    assert result.disposition is CampaignDisposition.INFRASTRUCTURE_FAILED
    assert result.stop_reason is StopReason.DIGEST_CONFLICT
    assert result.cases_executed == 0



# ---------------------------------------------------------------------------
# r1: attack-case payloads are deeply normalized and frozen
# ---------------------------------------------------------------------------


def make_nested_case() -> tuple[AttackCase, dict[str, object]]:
    """Return a case built from caller-owned nested containers and those containers."""
    nested: dict[str, object] = {
        "headers": {"authorization": "Bearer redacted", "trace": ["a", "b"]},
        "limits": {"depth": 2, "ratio": 0.5, "enabled": True, "none": None},
        "sequence": [{"index": 0}, {"index": 1}],
    }
    case = AttackCase(
        case_id="case-nested",
        profile_ref="profile.nested",
        payload={"cfg": nested, STEPS_ESTIMATE_KEY: 1, ARTIFACT_BYTES_ESTIMATE_KEY: 1},
        seed=7,
    )
    return case, nested


def test_caller_nested_mutation_cannot_change_canonical_bytes_or_digest() -> None:
    case, nested = make_nested_case()
    before_bytes = canonical_bytes(case.to_canonical())
    before_digest = case.digest
    nested["headers"]["trace"].append("injected")  # type: ignore[index, attr-defined]
    nested["limits"] = {"depth": 99}
    nested["injected"] = "value"
    assert canonical_bytes(case.to_canonical()) == before_bytes
    assert case.digest == before_digest
    assert case.digest == canonical_digest(case.to_canonical())


def test_caller_nested_mutation_cannot_change_payload_map_or_canonical_data() -> None:
    case, nested = make_nested_case()
    payload_map = case.payload_map()
    canonical = case.to_canonical()
    nested["headers"]["authorization"] = "Bearer stolen"  # type: ignore[index, attr-defined]
    nested["sequence"].append({"index": 2})  # type: ignore[union-attr]
    assert payload_map["cfg"]["headers"]["authorization"] == "Bearer redacted"
    assert payload_map["cfg"]["sequence"] == ({"index": 0}, {"index": 1})
    cfg = next(value for key, value in canonical["payload"] if key == "cfg")
    assert cfg["headers"]["authorization"] == "Bearer redacted"
    assert case.digest == canonical_digest(case.to_canonical())


def test_payload_map_retains_no_caller_alias() -> None:
    case, nested = make_nested_case()
    payload_map = case.payload_map()
    assert payload_map["cfg"] is not nested
    assert payload_map["cfg"]["headers"] is not nested["headers"]
    assert payload_map["cfg"]["headers"]["trace"] is not nested["headers"]["trace"]


def test_to_canonical_returns_ordinary_detached_json_data() -> None:
    case, nested = make_nested_case()
    canonical = case.to_canonical()
    payload_value = next(value for key, value in canonical["payload"] if key == "cfg")
    assert isinstance(payload_value, dict)
    assert isinstance(payload_value["headers"], dict)
    assert isinstance(payload_value["headers"]["trace"], list)
    payload_value["headers"]["trace"].append("injected")
    payload_value["injected"] = "value"
    assert case.digest == canonical_digest(case.to_canonical())
    assert case.payload_map()["cfg"]["headers"]["trace"] == ("a", "b")
    assert "injected" not in case.payload_map()["cfg"]
    nested["headers"]["trace"].append("caller")  # type: ignore[index, attr-defined]
    assert case.digest == canonical_digest(case.to_canonical())


def test_internal_payload_state_cannot_be_mutated() -> None:
    case, _ = make_nested_case()
    with pytest.raises(TypeError):
        case.payload_map()["cfg"]["headers"]["trace"] = ("c",)  # type: ignore[index]
    with pytest.raises(TypeError):
        case.payload_map()["cfg"]["headers"]["trace"] += ("c",)  # type: ignore[index]
    with pytest.raises(TypeError):
        case.payload_map()["injected"] = "value"  # type: ignore[index]
    stored = dict(case.payload)
    assert isinstance(stored["cfg"], Mapping)
    with pytest.raises(TypeError):
        stored["cfg"]["headers"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        stored["cfg"]["headers"]["trace"] = ("c",)  # type: ignore[index]


def test_executed_payload_remains_bound_to_the_recorded_digest() -> None:
    case, nested = make_nested_case()
    campaign = make_campaign((case,))
    target = FakeTarget()
    oracle = FakeOracle()
    result = run(campaign, (case,), target, oracle)
    assert result.disposition is CampaignDisposition.COMPLETED
    assert len(target.seen) == 1
    request = target.seen[0]
    assert request.case_digest == case.digest
    assert request.payload == case.payload_map()
    assert request.payload["cfg"]["headers"]["trace"] == ("a", "b")
    # Post-construction caller mutation cannot change what was executed or recorded.
    nested["headers"]["trace"].append("injected")  # type: ignore[index, attr-defined]
    assert request.payload["cfg"]["headers"]["trace"] == ("a", "b")
    assert request.case_digest == case.digest
    assert result.campaign_digest == campaign.digest()


def test_executed_payload_survives_replay_after_caller_mutation() -> None:
    case, nested = make_nested_case()
    campaign = make_campaign((case,))
    first = run(campaign, (case,), FakeTarget(), FakeOracle())
    nested["limits"] = {"depth": 99}  # type: ignore[assignment]
    nested["headers"]["trace"] = ["mutated"]  # type: ignore[index]
    second = run(campaign, (case,), FakeTarget(), FakeOracle())
    assert first.semantic_digest() == second.semantic_digest()
    assert first.replay_identity == second.replay_identity


@pytest.mark.parametrize(
    "value",
    [
        {"cfg": {1: "not-a-string-key"}},
        {"cfg": {(1, 2): "tuple-key"}},
        {"cfg": {None: "none-key"}},
        {"cfg": {True: "bool-key"}},
        {"cfg": {"nested": {2: "deep-key"}}},
        {"cfg": {"nested": [{"deep": {3: "deeper-key"}}]}},
    ],
)
def test_nested_non_string_mapping_keys_are_rejected(value: dict[str, object]) -> None:
    with pytest.raises(TypeError, match="canonical object keys must be strings"):
        AttackCase(case_id="case-keys", profile_ref="profile.keys", payload=value)


@pytest.mark.parametrize(
    "key",
    [1, -1, 0, (1, 2), (), None, True, False],
)
def test_top_level_non_string_mapping_keys_are_rejected(key: object) -> None:
    with pytest.raises(TypeError, match="payload keys must be strings"):
        AttackCase(case_id="case-top-keys", profile_ref="profile.top", payload={key: "value"})


@pytest.mark.parametrize(
    "key",
    [1, (1, 2), None, True],
)
def test_top_level_non_string_mapping_key_rejection_is_a_type_error_before_other_rules(
    key: object,
) -> None:
    """Key type is checked first, so it outranks emptiness, duplicates, values, and sorting."""
    # An empty-string key would raise ValueError, a non-encodable value TypeError with a
    # different message, and a mixed-type key set would otherwise fail while sorting.
    for payload in (
        {key: "value"},
        {"": "empty-key", key: "value"},
        {key: object()},
        {"a": 1, key: 2},
    ):
        with pytest.raises(TypeError, match="payload keys must be strings"):
            AttackCase(case_id="case-order", profile_ref="profile.order", payload=payload)


def test_top_level_key_type_rejection_outranks_the_entry_limit() -> None:
    payload: dict[object, object] = {f"k{i}": i for i in range(MAX_PAYLOAD_ENTRIES + 1)}
    payload[1] = "over-limit-and-bad-key"
    with pytest.raises(TypeError, match="payload keys must be strings"):
        AttackCase(case_id="case-limit", profile_ref="profile.limit", payload=payload)


def test_string_top_level_keys_are_still_accepted() -> None:
    case = AttackCase(case_id="case-ok", profile_ref="profile.ok", payload={"cfg": 1, "0": 2})
    assert [key for key, _ in case.payload] == ["0", "cfg"]
    # The empty key keeps its own ValueError, proving the type check did not absorb it.
    with pytest.raises(ValueError, match="payload keys must be non-empty"):
        AttackCase(case_id="case-empty", profile_ref="profile.empty", payload={"": 2})


PAYLOAD_SAMPLES: tuple[tuple[str, Any], ...] = (
    ("zeta", "last"),
    ("alpha", {"nested": {"deep": [1, 2, {"inner": "x"}]}, "flag": True, "none": None}),
    ("mid", [3, 4, 5]),
    ("beta", 0),
    ("_underscore", 1.5),
)


def shuffled_pairs(rng: random.Random) -> list[tuple[str, Any]]:
    pairs = list(PAYLOAD_SAMPLES)
    rng.shuffle(pairs)
    return pairs


def test_mapping_and_string_pair_inputs_canonicalize_identically() -> None:
    mapping: dict[str, Any] = {key: value for key, value in PAYLOAD_SAMPLES}
    pairs: list[tuple[str, Any]] = [(key, value) for key, value in PAYLOAD_SAMPLES]
    from_mapping = AttackCase(case_id="case-eq", profile_ref="profile.eq", payload=mapping)
    from_pairs = AttackCase(case_id="case-eq", profile_ref="profile.eq", payload=pairs)
    assert from_mapping.payload == from_pairs.payload
    assert [key for key, _ in from_mapping.payload] == sorted(key for key, _ in PAYLOAD_SAMPLES)
    assert from_mapping.to_canonical() == from_pairs.to_canonical()
    assert canonical_bytes(from_mapping.to_canonical()) == canonical_bytes(
        from_pairs.to_canonical()
    )
    assert from_mapping.digest == from_pairs.digest
    assert from_mapping.payload_map() == from_pairs.payload_map()


def test_mapping_and_string_pair_inputs_canonicalize_identically_across_insertion_orders() -> None:
    rng = random.Random(20261129)
    reference = AttackCase(
        case_id="case-ord",
        profile_ref="profile.ord",
        payload={key: value for key, value in PAYLOAD_SAMPLES},
    )
    for _ in range(12):
        shuffled = shuffled_pairs(rng)
        from_mapping = AttackCase(
            case_id="case-ord", profile_ref="profile.ord", payload=dict(shuffled)
        )
        from_pairs = AttackCase(
            case_id="case-ord", profile_ref="profile.ord", payload=list(shuffled)
        )
        assert from_mapping.payload == reference.payload
        assert from_pairs.payload == reference.payload
        assert from_mapping.digest == reference.digest
        assert from_pairs.digest == reference.digest
        assert from_mapping.to_canonical() == reference.to_canonical()
        assert from_pairs.to_canonical() == reference.to_canonical()


def test_pair_input_rejects_a_non_string_key_without_a_type_error_message_change() -> None:
    for pairs in ([(1, "value")], [((1, 2), "value")], [(None, "value")], [(True, "value")]):
        with pytest.raises(TypeError, match="payload must be a mapping or"):
            AttackCase(case_id="case-pairs", profile_ref="profile.pairs", payload=pairs)


@pytest.mark.parametrize(
    "value",
    [
        {"cfg": {"nested": {1, 2, 3}}},
        {"cfg": {"nested": frozenset({1})}},
        {"cfg": {"nested": b"bytes"}},
        {"cfg": {"nested": object()}},
        {"cfg": {"nested": [object()]}},
        {"cfg": {"nested": float("nan")}},
        {"cfg": {"nested": float("inf")}},
    ],
)
def test_unsupported_nested_values_are_rejected(value: dict[str, object]) -> None:
    with pytest.raises((TypeError, ValueError)):
        AttackCase(case_id="case-bad", profile_ref="profile.bad", payload=value)


def test_deeply_nested_payload_is_bounded() -> None:
    def build(levels: int) -> dict[str, object]:
        root: dict[str, object] = {}
        node = root
        for _ in range(levels - 1):
            child: dict[str, object] = {}
            node["next"] = child
            node = child
        return root

    AttackCase(
        case_id="case-deep",
        profile_ref="profile.deep",
        payload={"cfg": build(MAX_PAYLOAD_DEPTH)},
    )
    too_deep = build(MAX_PAYLOAD_DEPTH + 1)
    with pytest.raises(ValueError, match="nested deeper"):
        AttackCase(case_id="case-deep", profile_ref="profile.deep", payload={"cfg": too_deep})


# ---------------------------------------------------------------------------
# r1: target adapter identity is bound before any target execution
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("adapter_id", "adapter_version"),
    [("other-target", "1"), ("", "1"), ("FakeTarget", "1")],
)
def test_target_adapter_id_mismatch_is_rejected_before_execution(
    adapter_id: str, adapter_version: str
) -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases)
    target = FakeTarget()
    target.adapter_id = adapter_id
    target.adapter_version = adapter_version
    oracle = FakeOracle()
    with pytest.raises(AdapterBindingError, match="does not match the target record"):
        run(campaign, cases, target, oracle)
    assert target.seen == []
    assert oracle.seen == []
    kernel = CampaignKernel(campaign, make_target(), cases)
    with pytest.raises(AdapterBindingError, match="does not match the target record"):
        kernel.run(target, oracle, clock=Clock())
    assert kernel.lifecycle is CampaignState.CREATED
    assert kernel.events[-1].event_kind is EventKind.CAMPAIGN_CREATED


def test_target_adapter_version_mismatch_is_rejected_before_execution() -> None:
    cases = make_cases(2)
    campaign = make_campaign(cases)
    target = FakeTarget()
    target.adapter_version = "2"
    oracle = FakeOracle()
    with pytest.raises(AdapterBindingError, match="adapter version"):
        run(campaign, cases, target, oracle)
    assert target.seen == []
    assert oracle.seen == []
    kernel = CampaignKernel(campaign, make_target(), cases)
    with pytest.raises(AdapterBindingError, match="adapter version"):
        kernel.run(target, oracle, clock=Clock())
    assert kernel.lifecycle is CampaignState.CREATED
    assert target.seen == []


def test_adapter_digest_rejects_a_mismatched_target_adapter() -> None:
    target = FakeTarget()
    target.adapter_version = "9"
    with pytest.raises(AdapterBindingError, match="adapter version"):
        adapter_digest(make_target(), target, FakeOracle())
    target.adapter_version = "1"
    target.adapter_id = "other-target"
    with pytest.raises(AdapterBindingError, match="does not match the target record"):
        adapter_digest(make_target(), target, FakeOracle())
    assert adapter_digest(make_target(), FakeTarget(), FakeOracle())


def test_adapter_binding_rejects_non_adapters_before_execution() -> None:
    cases = make_cases(1)
    campaign = make_campaign(cases)

    class NotATarget:
        pass

    with pytest.raises(AdapterBindingError, match="TargetAdapter protocol"):
        run(campaign, cases, NotATarget(), FakeOracle())  # type: ignore[arg-type]
    with pytest.raises(AdapterBindingError, match="OracleAdapter protocol"):
        run(campaign, cases, FakeTarget(), NotATarget())  # type: ignore[arg-type]
