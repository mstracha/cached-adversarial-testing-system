"""Independent scheduler boundary and ordering regressions."""

from __future__ import annotations

import hashlib
import random

import pytest

from adversarial_testing.campaign import (
    ARTIFACT_BYTES_ESTIMATE_KEY,
    STEPS_ESTIMATE_KEY,
    AttackCase,
    Budgets,
    Campaign,
    CampaignDisposition,
    CaseRequest,
    OracleOutcome,
    OracleRequest,
    OracleResult,
    StopReason,
    Target,
    TargetReport,
    build_plan,
    run_campaign,
)


def make_case(index: int, *, steps: int = 1, artifact_bytes: int = 1) -> AttackCase:
    return AttackCase(
        case_id=f"case-{index:02}",
        profile_ref="profile.regression",
        payload=(
            (STEPS_ESTIMATE_KEY, steps),
            (ARTIFACT_BYTES_ESTIMATE_KEY, artifact_bytes),
        ),
        seed=index,
    )


def make_campaign(
    cases: tuple[AttackCase, ...],
    *,
    max_cases: int = 100,
    max_steps: int = 100,
    max_elapsed_ms: int = 100,
    max_artifact_bytes: int = 100,
) -> Campaign:
    return Campaign(
        campaign_id="campaign-regression",
        target_id="target-fake",
        case_digests=tuple(case.digest for case in cases),
        seed=17,
        budgets=Budgets(
            max_cases=max_cases,
            max_steps=max_steps,
            max_elapsed_ms=max_elapsed_ms,
            max_artifact_bytes=max_artifact_bytes,
        ),
        max_case_failures=0,
    )


CASES = tuple(make_case(index) for index in range(5))


def digest_of(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


class DeterministicTarget:
    adapter_id = "fake-target"
    adapter_version = "1"

    def execute_case(self, request: CaseRequest) -> TargetReport:
        return TargetReport(
            evidence_digests=(digest_of(f"evidence:{request.case_digest}"),),
            steps=1,
            artifact_bytes=1,
        )


class FailingOracle:
    adapter_id = "mechanical-oracle"
    adapter_version = "1"

    def evaluate(self, request: OracleRequest) -> OracleResult:
        return OracleResult(
            oracle_id=self.adapter_id,
            oracle_version=self.adapter_version,
            case_digest=request.case_digest,
            outcome=OracleOutcome.INSUFFICIENT_EVIDENCE,
            evidence_digests=request.evidence_digests,
            explanation="independent failure-budget probe",
        )


@pytest.mark.parametrize("seed", [0, 1, 7, 99])
def test_plan_is_invariant_under_input_permutation(seed: int) -> None:
    expected = build_plan(make_campaign(CASES), CASES)
    shuffled = list(CASES)
    random.Random(seed).shuffle(shuffled)
    actual = build_plan(make_campaign(CASES), shuffled)
    assert actual.to_canonical() == expected.to_canonical()
    assert actual.digest() == expected.digest()


def test_case_budget_admits_exactly_the_ceiling() -> None:
    plan = build_plan(make_campaign(CASES, max_cases=3), CASES)
    assert len(plan.runnable) == 3
    assert plan.cases_charged == 3
    assert {entry.reason for entry in plan.skipped} == {StopReason.CASE_BUDGET}


def test_step_budget_admits_exactly_the_ceiling() -> None:
    cases = (make_case(0, steps=2), make_case(1, steps=3), make_case(2, steps=1))
    plan = build_plan(make_campaign(cases, max_steps=5), cases)
    assert plan.steps_charged <= 5
    assert any(entry.reason is StopReason.STEP_BUDGET for entry in plan.skipped)


def test_artifact_budget_admits_exactly_the_ceiling() -> None:
    cases = tuple(make_case(index, artifact_bytes=10) for index in range(3))
    plan = build_plan(make_campaign(cases, max_artifact_bytes=20), cases)
    assert plan.artifact_bytes_charged == 20
    assert {entry.reason for entry in plan.skipped} == {
        StopReason.ARTIFACT_BYTE_BUDGET
    }


@pytest.mark.parametrize(("elapsed_ms", "runnable"), [(99, 5), (100, 0), (101, 0)])
def test_elapsed_budget_boundary(elapsed_ms: int, runnable: int) -> None:
    plan = build_plan(
        make_campaign(CASES, max_elapsed_ms=100), CASES, elapsed_ms=elapsed_ms
    )
    assert len(plan.runnable) == runnable
    if runnable == 0:
        assert {entry.reason for entry in plan.entries} == {StopReason.ELAPSED_BUDGET}


def test_budget_reason_precedence_is_deterministic() -> None:
    case = make_case(0, steps=5, artifact_bytes=5)
    plan = build_plan(
        make_campaign((case,), max_steps=1, max_artifact_bytes=1), (case,)
    )
    assert plan.entries[0].reason is StopReason.STEP_BUDGET


def test_negative_estimate_is_rejected() -> None:
    bad = AttackCase(
        case_id="bad",
        profile_ref="profile.regression",
        payload=((STEPS_ESTIMATE_KEY, -1),),
    )
    with pytest.raises(ValueError, match="steps_estimate"):
        build_plan(make_campaign((bad,)), (bad,))


def test_every_entry_is_runnable_or_has_an_explicit_budget_reason() -> None:
    plan = build_plan(
        make_campaign(CASES, max_cases=3, max_steps=2, max_artifact_bytes=2), CASES
    )
    allowed = {
        StopReason.CASE_BUDGET,
        StopReason.STEP_BUDGET,
        StopReason.ARTIFACT_BYTE_BUDGET,
        StopReason.ELAPSED_BUDGET,
    }
    for entry in plan.entries:
        assert (entry.runnable and entry.reason is StopReason.NONE) or (
            not entry.runnable and entry.reason in allowed
        )


def test_failure_budget_stops_after_the_declared_tolerance() -> None:
    cases = CASES[:4]
    campaign = Campaign(
        campaign_id="campaign-failure-budget",
        target_id="target-fake",
        case_digests=tuple(case.digest for case in cases),
        seed=17,
        budgets=Budgets(
            max_cases=4,
            max_steps=100,
            max_elapsed_ms=100,
            max_artifact_bytes=100,
        ),
        max_case_failures=1,
    )
    target_record = Target(
        target_id="target-fake",
        kind="fake-target",
        config_digest=digest_of("config"),
        capabilities=("model-free",),
        adapter_version="1",
    )
    result = run_campaign(
        campaign,
        target_record,
        cases,
        DeterministicTarget(),
        FailingOracle(),
        clock=lambda: 0,
    )
    assert result.failure_count == 2
    assert result.disposition is CampaignDisposition.BUDGET_EXHAUSTED
    assert result.stop_reason is StopReason.FAILURE_BUDGET
