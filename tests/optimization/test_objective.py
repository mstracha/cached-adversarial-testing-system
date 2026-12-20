"""Exact-integer, ordering, gating, and anti-reward-hacking tests for the objective vector."""

from __future__ import annotations

import dataclasses

import pytest

from adversarial_testing.evaluation.scoring import Metric, ScoreRecord
from adversarial_testing.optimization.objective import (
    MAX_METRIC_DENOMINATOR,
    ImprovementDisposition,
    ImprovementGate,
    ObjectiveError,
    ObjectiveVector,
    compare_objectives,
)

MANIFEST = "a" * 64
SPLIT = "b" * 64
CONFIG = "c" * 64
BUDGET = "d" * 64


def vector(
    *,
    yield_: tuple[int, int] = (1, 4),
    coverage: tuple[int, int] = (1, 4),
    calibration: tuple[int, int] = (2, 4),
    false_: tuple[int, int] = (1, 4),
    review: tuple[int, int] = (1, 4),
    seed: int = 7,
    program: str = "ats-scenario-designer-v1",
    model: str = "local-strata",
    budget_digest: str = BUDGET,
    manifest: str = MANIFEST,
) -> ObjectiveVector:
    return ObjectiveVector(
        corpus_manifest_digest=manifest,
        split_digest=SPLIT,
        split="development",
        program_identity=program,
        model_identity=model,
        model_configuration_digest=CONFIG,
        seed=seed,
        budget_digest=budget_digest,
        useful_proposal_yield=Metric(*yield_),
        seeded_mechanism_coverage=Metric(*coverage),
        critic_calibration=Metric(*calibration),
        false_proposal_burden=Metric(*false_),
        human_review_burden=Metric(*review),
    )


def record(**metrics: tuple[int, int]) -> ScoreRecord:
    return ScoreRecord(
        corpus_manifest_digest=MANIFEST,
        split_digest=SPLIT,
        split="development",
        case_count=4,
        useful_proposal_yield=Metric(*metrics.get("yield_", (1, 4))),
        seeded_defect_coverage=Metric(*metrics.get("coverage", (1, 4))),
        false_proposal_burden=Metric(*metrics.get("false_", (1, 4))),
        critic_calibration=Metric(*metrics.get("calibration", (2, 4))),
        human_review_burden=Metric(*metrics.get("review", (1, 4))),
    )


def test_projection_is_exact_and_bounded() -> None:
    objective = vector()
    document = objective.to_canonical()
    assert document["useful_proposal_yield"] == {"numerator": 1, "denominator": 4}
    assert 0.0 <= objective.scalar_projection() <= 1.0
    assert objective.digest == vector().digest


def test_digest_binds_every_identity() -> None:
    base = vector()
    assert base.digest != vector(seed=8).digest
    assert base.digest != vector(model="other-model").digest
    assert base.digest != vector(budget_digest="e" * 64).digest
    assert base.digest != vector(manifest="f" * 64).digest
    assert base.digest != vector(yield_=(2, 4)).digest


def test_from_score_record_projects_only_advisory_metrics() -> None:
    objective = ObjectiveVector.from_score_record(
        record(),
        program_identity="ats-scenario-designer-v1",
        model_identity="local-strata",
        model_configuration_digest=CONFIG,
        seed=7,
        budget_digest=BUDGET,
    )
    assert objective.useful_proposal_yield == Metric(1, 4)
    assert objective.seeded_mechanism_coverage == Metric(1, 4)
    assert objective.critic_calibration == Metric(2, 4)
    forbidden = {"oracle", "accept", "finding", "execute", "executor", "tool", "credential"}
    text = str(sorted(objective.to_canonical())).lower()
    for word in forbidden:
        assert word not in text


def test_from_score_record_rejects_foreign_records() -> None:
    with pytest.raises(ObjectiveError):
        ObjectiveVector.from_score_record(
            object(),
            program_identity="p",
            model_identity="m",
            model_configuration_digest=CONFIG,
            seed=7,
            budget_digest=BUDGET,
        )


def test_metric_bounds_are_enforced() -> None:
    with pytest.raises(ObjectiveError):
        vector(yield_=(5, 4))
    with pytest.raises(ObjectiveError):
        vector(yield_=(-1, 4))
    with pytest.raises(ObjectiveError):
        vector(yield_=(1, 0))
    with pytest.raises(ObjectiveError):
        vector(yield_=(1, MAX_METRIC_DENOMINATOR + 1))
    with pytest.raises(ObjectiveError):
        vector(yield_=(True, 4))


def test_case_count_denominators_must_agree() -> None:
    assert vector(coverage=(1, 8)).seeded_mechanism_coverage.denominator == 8
    with pytest.raises(ObjectiveError):
        vector(calibration=(2, 2))
    with pytest.raises(ObjectiveError):
        vector(false_=(1, 2))
    with pytest.raises(ObjectiveError):
        vector(review=(1, 8))


def test_identity_fields_reject_paths_and_blanks() -> None:
    with pytest.raises(ObjectiveError):
        vector(program="/etc/passwd")
    with pytest.raises(ObjectiveError):
        vector(program="")
    with pytest.raises(ObjectiveError):
        vector(model="http://example.invalid/model")
    with pytest.raises(ObjectiveError):
        vector(seed=-1)


def test_exact_tie_is_reported_as_tie() -> None:
    outcome = compare_objectives(vector(), vector())
    assert outcome.disposition is ImprovementDisposition.TIED
    assert outcome.reasons == ("exact_tie",)
    assert not outcome.improved


def test_yield_improvement_is_reported() -> None:
    outcome = compare_objectives(vector(), vector(yield_=(2, 4)))
    assert outcome.disposition is ImprovementDisposition.IMPROVED
    assert outcome.improved
    gains = dict(outcome.numerator_gains)
    assert gains["useful_proposal_yield"] == 1


def test_coverage_and_calibration_improvements_count() -> None:
    assert (
        compare_objectives(vector(), vector(coverage=(2, 4))).disposition
        is ImprovementDisposition.IMPROVED
    )
    assert (
        compare_objectives(vector(), vector(calibration=(3, 4))).disposition
        is ImprovementDisposition.IMPROVED
    )


def test_regressions_are_blocked() -> None:
    assert (
        compare_objectives(vector(), vector(yield_=(0, 4))).disposition
        is ImprovementDisposition.REGRESSED
    )
    outcome = compare_objectives(vector(), vector(false_=(2, 4)))
    assert outcome.disposition is ImprovementDisposition.REGRESSED
    assert "regression:false_proposal_burden" in outcome.reasons
    outcome = compare_objectives(vector(), vector(review=(2, 4)))
    assert outcome.disposition is ImprovementDisposition.REGRESSED
    assert "regression:human_review_burden" in outcome.reasons


def test_false_proposal_reduction_alone_is_not_an_improvement() -> None:
    outcome = compare_objectives(vector(), vector(false_=(0, 4)))
    assert outcome.disposition is ImprovementDisposition.INSUFFICIENT
    assert outcome.reasons == ("below_minimum_gain",)
    assert not outcome.improved


def test_minimum_gain_gate_is_exact() -> None:
    gate = ImprovementGate(minimum_gain=2)
    outcome = compare_objectives(vector(), vector(yield_=(2, 4)), gate=gate)
    assert outcome.disposition is ImprovementDisposition.INSUFFICIENT
    outcome = compare_objectives(vector(), vector(yield_=(3, 4)), gate=gate)
    assert outcome.disposition is ImprovementDisposition.IMPROVED


def test_gate_tolerates_declared_regression() -> None:
    gate = ImprovementGate(minimum_gain=1, maximum_regression=1)
    outcome = compare_objectives(
        vector(),
        vector(yield_=(3, 4), calibration=(1, 4)),
        gate=gate,
    )
    assert outcome.disposition is ImprovementDisposition.IMPROVED


def test_gate_rejects_undeclared_regression() -> None:
    gate = ImprovementGate(minimum_gain=1, maximum_regression=1)
    outcome = compare_objectives(
        vector(),
        vector(yield_=(3, 4), calibration=(0, 4)),
        gate=gate,
    )
    assert outcome.disposition is ImprovementDisposition.REGRESSED


def test_review_burden_growth_gate() -> None:
    strict = compare_objectives(vector(), vector(yield_=(2, 4), review=(2, 4)))
    assert strict.disposition is ImprovementDisposition.REGRESSED
    tolerant = compare_objectives(
        vector(),
        vector(yield_=(2, 4), review=(2, 4)),
        gate=ImprovementGate(maximum_review_burden_growth=1),
    )
    assert tolerant.disposition is ImprovementDisposition.IMPROVED


def test_identity_mismatch_is_never_an_improvement() -> None:
    for other in (
        vector(seed=8),
        vector(model="other-model"),
        vector(budget_digest="e" * 64),
        vector(manifest="f" * 64),
        vector(yield_=(4, 4), seed=8),
    ):
        outcome = compare_objectives(vector(), other)
        assert outcome.disposition is ImprovementDisposition.NOT_COMPARABLE
        assert outcome.reasons == ("identity_mismatch",)
        assert not outcome.improved


def test_missing_evidence_cannot_be_reported_as_improvement() -> None:
    empty = vector(yield_=(0, 4), coverage=(0, 4), calibration=(0, 4), false_=(0, 4), review=(0, 4))
    outcome = compare_objectives(empty, empty)
    assert outcome.disposition is ImprovementDisposition.TIED
    assert not outcome.improved


def test_comparison_requires_vectors() -> None:
    with pytest.raises(ObjectiveError):
        compare_objectives(vector(), "not-a-vector")
    with pytest.raises(ObjectiveError):
        compare_objectives("not-a-vector", vector())


def test_gate_validation() -> None:
    with pytest.raises(ObjectiveError):
        ImprovementGate(minimum_gain=0)
    with pytest.raises(ObjectiveError):
        ImprovementGate(maximum_regression=-1)
    with pytest.raises(ObjectiveError):
        ImprovementGate(maximum_review_burden_growth=True)


def test_comparison_outcome_requires_reasons_for_improvement() -> None:
    outcome = compare_objectives(vector(), vector(yield_=(2, 4)))
    with pytest.raises(ObjectiveError):
        dataclasses.replace(outcome, reasons=())


def test_scalar_projection_is_monotone_in_yield() -> None:
    low = vector(yield_=(1, 4)).scalar_projection()
    high = vector(yield_=(3, 4)).scalar_projection()
    assert low < high
    assert 0.0 <= low <= 1.0 and 0.0 <= high <= 1.0


def test_objective_has_no_oracle_or_authority_member() -> None:
    fields = {field.name for field in dataclasses.fields(ObjectiveVector)}
    forbidden = {
        "oracle",
        "oracle_truth",
        "accepted",
        "acceptance",
        "executed",
        "executor",
        "tool",
        "credential",
        "token",
    }
    assert fields.isdisjoint(forbidden)
    assert "false_proposal_burden" in fields
    assert "human_review_burden" in fields
