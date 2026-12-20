"""Authority separation and conservative improvement regressions for M2."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from adversarial_testing.evaluation import (
    CorpusSplit,
    Metric,
    Prediction,
    ScoreRecord,
)
from adversarial_testing.model import CritiqueVerdict
from adversarial_testing.optimization import (
    CompilationDisposition,
    CorpusProvider,
    ImprovementDisposition,
    ObjectiveVector,
    OptimizationError,
    OptimizationErrorCode,
    OptimizerBudget,
    OptimizerConfig,
    compare_objectives,
    compile_programs,
    evaluate_held_out,
)
from adversarial_testing.orchestration import (
    CampaignDisposition,
    CampaignNodeResult,
    JsonCheckpointStore,
    OrchestrationBudgets,
    OrchestrationGraph,
    OrchestrationStatus,
    ProposalDisposition,
    ProposalNodeResult,
)

MANIFEST = "a" * 64
SPLIT = "b" * 64
CONFIG = "c" * 64
BUDGET = "d" * 64
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "evaluation"


class Proposal:
    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, **_: object) -> ProposalNodeResult:
        self.calls += 1
        return ProposalNodeResult(ProposalDisposition.COMPLETED, "e" * 64)


class Campaign:
    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, **_: object) -> CampaignNodeResult:
        self.calls += 1
        return CampaignNodeResult(CampaignDisposition.COMPLETED, "f" * 64)


def vector(
    *,
    useful: int = 1,
    false_proposals: int = 1,
    reviews: int = 1,
    seed: int = 7,
) -> ObjectiveVector:
    record = ScoreRecord(
        corpus_manifest_digest=MANIFEST,
        split_digest=SPLIT,
        split="development",
        case_count=4,
        useful_proposal_yield=Metric(useful, 4),
        seeded_defect_coverage=Metric(1, 4),
        false_proposal_burden=Metric(false_proposals, 4),
        critic_calibration=Metric(2, 4),
        human_review_burden=Metric(reviews, 4),
    )
    return ObjectiveVector.from_score_record(
        record,
        program_identity="ats-scenario-designer-v1",
        model_identity="fake-local",
        model_configuration_digest=CONFIG,
        seed=seed,
        budget_digest=BUDGET,
    )


class Predictor:
    def __init__(
        self,
        policy: dict[str, tuple[bool, CritiqueVerdict]],
        *,
        program_identity: str = "ats-scenario-designer-v1",
        partial: bool = False,
    ) -> None:
        self.program_identity = program_identity
        self.prompt_identity = "m2-independent-regression"
        self._policy = policy
        self._partial = partial

    def predict(self, split: CorpusSplit) -> tuple[Prediction, ...]:
        predictions = tuple(
            Prediction(
                case_id=case.case_id,
                proposal_digest=case.proposal_digest,
                predicted_useful=self._policy.get(
                    case.case_id, (False, CritiqueVerdict.AMBIGUOUS)
                )[0],
                critique_verdict=self._policy.get(
                    case.case_id, (False, CritiqueVerdict.AMBIGUOUS)
                )[1],
                evidence_digests=case.evidence_digests,
                request_human_review=self._policy.get(
                    case.case_id, (False, CritiqueVerdict.AMBIGUOUS)
                )[1]
                is CritiqueVerdict.AMBIGUOUS,
            )
            for case in split.cases
        )
        return predictions[:1] if self._partial else predictions


class Optimizer:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def compile(self, student: Any, **_: Any) -> Any:
        self.calls.append(dict(_))
        return student


def optimizer_config(
    *, seed: int = 7, budget: OptimizerBudget | None = None
) -> OptimizerConfig:
    return OptimizerConfig(
        seed=seed,
        budget=budget or OptimizerBudget(),
        program_identity="ats-scenario-designer-v1",
        prompt_identity="m2-independent-regression",
        model_identity="fake-local",
        model_configuration_digest=CONFIG,
    )


def baseline(*, partial: bool = False) -> Predictor:
    return Predictor(
        {
            "train-ordering": (True, CritiqueVerdict.CONFIRMED),
            "train-redundant": (True, CritiqueVerdict.CONFIRMED),
            "dev-boundary": (True, CritiqueVerdict.CONFIRMED),
            "dev-review": (True, CritiqueVerdict.CONFIRMED),
            "test-cancellation": (True, CritiqueVerdict.CONFIRMED),
            "test-unsupported": (True, CritiqueVerdict.CONFIRMED),
        },
        partial=partial,
    )


def candidate(_: str) -> Predictor:
    return Predictor(
        {
            "train-ordering": (True, CritiqueVerdict.CONFIRMED),
            "train-redundant": (False, CritiqueVerdict.REJECTED),
            "dev-boundary": (True, CritiqueVerdict.CONFIRMED),
            "dev-review": (False, CritiqueVerdict.AMBIGUOUS),
            "test-cancellation": (True, CritiqueVerdict.CONFIRMED),
            "test-unsupported": (False, CritiqueVerdict.REJECTED),
        }
    )


def compile_candidate(
    source: CorpusProvider, *, predictor: Predictor | None = None
) -> Any:
    return compile_programs(
        source,
        optimizer_config(),
        baseline=predictor or baseline(),
        candidate_factory=candidate,
        optimizer_factory=lambda config, *, metric: Optimizer(),
    )


def test_campaign_execution_requires_explicit_human_approval(tmp_path: Path) -> None:
    proposal, campaign = Proposal(), Campaign()
    runner = OrchestrationGraph(
        store=JsonCheckpointStore(tmp_path),
        proposal_node=proposal,
        campaign_node=campaign,
    )
    awaiting = runner.start(
        run_id="run", input_digest=MANIFEST, budgets=OrchestrationBudgets(1, 1, 1)
    )
    assert awaiting.status is OrchestrationStatus.AWAITING_HUMAN
    assert proposal.calls == 1
    assert campaign.calls == 0
    completed = runner.resume("run", approved=True)
    assert completed.status is OrchestrationStatus.COMPLETED
    assert campaign.calls == 1


def test_rejection_is_terminal_and_never_executes_campaign(tmp_path: Path) -> None:
    proposal, campaign = Proposal(), Campaign()
    runner = OrchestrationGraph(
        store=JsonCheckpointStore(tmp_path),
        proposal_node=proposal,
        campaign_node=campaign,
    )
    runner.start(
        run_id="run", input_digest=MANIFEST, budgets=OrchestrationBudgets(1, 1, 1)
    )
    rejected = runner.resume("run", approved=False)
    assert rejected.status is OrchestrationStatus.CANCELLED
    assert campaign.calls == 0


def test_objective_contains_only_advisory_metrics() -> None:
    document = vector().to_canonical()
    forbidden = {"oracle", "finding", "accept", "execute", "credential", "tool"}
    serialized = str(sorted(document.items())).lower()
    assert all(word not in serialized for word in forbidden)
    assert set(document) == {
        "corpus_manifest_digest",
        "split_digest",
        "split",
        "model_identity",
        "model_configuration_digest",
        "seed",
        "budget_digest",
        "program_identity",
        "useful_proposal_yield",
        "seeded_mechanism_coverage",
        "critic_calibration",
        "false_proposal_burden",
        "human_review_burden",
    }


def test_tie_regression_and_identity_mismatch_never_claim_improvement() -> None:
    baseline = vector()
    outcomes = (
        compare_objectives(baseline, vector()),
        compare_objectives(baseline, vector(false_proposals=2)),
        compare_objectives(baseline, vector(useful=2, seed=8)),
    )
    assert tuple(outcome.disposition for outcome in outcomes) == (
        ImprovementDisposition.TIED,
        ImprovementDisposition.REGRESSED,
        ImprovementDisposition.NOT_COMPARABLE,
    )
    assert not any(outcome.improved for outcome in outcomes)


def test_higher_review_burden_blocks_an_apparent_gain() -> None:
    outcome = compare_objectives(vector(), vector(useful=2, reviews=2))
    assert outcome.disposition is ImprovementDisposition.REGRESSED
    assert not outcome.improved


def test_compilation_cannot_open_the_held_out_split() -> None:
    source = CorpusProvider(FIXTURES)
    result = compile_candidate(source)
    assert result.disposition in {
        CompilationDisposition.COMPLETED,
        CompilationDisposition.NO_IMPROVEMENT,
    }
    assert result.permit is not None
    assert source.accessed_splits == ("train", "development")


def test_held_out_split_refuses_missing_or_forged_authority() -> None:
    source = CorpusProvider(FIXTURES)
    with pytest.raises(OptimizationError) as missing:
        source.test(None)
    assert missing.value.code is OptimizationErrorCode.SEALED_TEST_ACCESS
    assert source.accessed_splits == ()


def test_identity_mismatch_never_opens_test_or_claims_improvement() -> None:
    source = CorpusProvider(FIXTURES)
    result = compile_candidate(source)
    with pytest.raises(OptimizationError) as mismatch:
        evaluate_held_out(
            source,
            result,
            baseline=baseline(),
            compiled=candidate(""),
            config=optimizer_config(seed=8),
        )
    assert mismatch.value.code is OptimizationErrorCode.IDENTITY_MISMATCH
    assert "test" not in source.accessed_splits


def test_incomplete_predictions_cannot_issue_an_evaluation_permit() -> None:
    source = CorpusProvider(FIXTURES)
    result = compile_candidate(source, predictor=baseline(partial=True))
    assert result.disposition is CompilationDisposition.MALFORMED_OUTPUT
    assert result.error_code is OptimizationErrorCode.INCOMPLETE_PREDICTIONS
    assert result.permit is None
    assert source.accessed_splits == ("train", "development")


def test_optimizer_call_budget_exhausts_without_permit_or_artifact() -> None:
    source = CorpusProvider(FIXTURES)
    result = compile_programs(
        source,
        optimizer_config(budget=OptimizerBudget(max_calls=1)),
        baseline=baseline(),
        candidate_factory=candidate,
        optimizer_factory=lambda config, *, metric: Optimizer(),
    )
    assert result.disposition is CompilationDisposition.BUDGET_EXHAUSTED
    assert result.error_code is OptimizationErrorCode.BUDGET_EXHAUSTED
    assert result.permit is None
    assert result.artifact is None
    assert "test" not in source.accessed_splits


def test_optimizer_receives_every_declared_search_ceiling() -> None:
    source = CorpusProvider(FIXTURES)
    recorder = Optimizer()
    seen: list[OptimizerBudget] = []
    budget = OptimizerBudget(
        max_candidates=3,
        max_trials=2,
        max_bootstrapped_demos=1,
        max_labeled_demos=1,
        max_threads=1,
        max_errors=1,
    )
    def factory(config: OptimizerConfig, *, metric: Any) -> Optimizer:
        seen.append(config.budget)
        return recorder

    result = compile_programs(
        source,
        optimizer_config(budget=budget),
        baseline=baseline(),
        candidate_factory=candidate,
        optimizer_factory=factory,
    )
    assert result.permit is not None
    assert len(recorder.calls) == 1
    assert seen == [budget]
    call = recorder.calls[0]
    assert call["num_trials"] == budget.max_trials
    assert call["max_bootstrapped_demos"] == budget.max_bootstrapped_demos
    assert call["max_labeled_demos"] == budget.max_labeled_demos
    assert call["seed"] == 7
    assert call["minibatch"] is False
    assert call["requires_permission_to_run"] is False
    assert call["provide_traceback"] is False


def test_bound_permit_is_the_only_path_to_held_out_comparison() -> None:
    source = CorpusProvider(FIXTURES)
    config = optimizer_config()
    result = compile_programs(
        source,
        config,
        baseline=baseline(),
        candidate_factory=candidate,
        optimizer_factory=lambda optimizer_config, *, metric: Optimizer(),
    )
    comparison = evaluate_held_out(
        source,
        result,
        baseline=baseline(),
        compiled=candidate(""),
        config=config,
    )
    assert source.accessed_splits == ("train", "development", "test")
    assert comparison.improvement_claimed

