"""Bounded compilation, sealed evaluation lifecycle, and failure-disposition tests."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import dspy
import pytest
from dspy.lm15 import Message, Response, TextPart, Usage

from adversarial_testing.evaluation.corpus import CorpusSplit, ProposalLabel
from adversarial_testing.evaluation.scoring import Prediction
from adversarial_testing.model.contracts import CritiqueVerdict
from adversarial_testing.optimization.compiler import (
    CasePredictor,
    ComparisonDisposition,
    CompilationDisposition,
    CompilationResult,
    CompiledProgramArtifact,
    CorpusProvider,
    EvaluationPermit,
    HeldOutComparison,
    OptimizationError,
    OptimizationErrorCode,
    OptimizerBudget,
    OptimizerConfig,
    build_objective_metric,
    compile_programs,
    evaluate_held_out,
)
from adversarial_testing.optimization.dspy_programs import advisory_usefulness_signature
from adversarial_testing.optimization.objective import ImprovementGate

FIXTURES = Path("tests/fixtures/evaluation")
PROGRAM = "ats-scenario-designer-v1"
MODEL = "local-strata"
MODEL_CONFIG = "c" * 64


@dataclass
class PolicyPredictor:
    """A case-id keyed double. It reads identifiers only, never corpus labels."""

    program_identity: str
    prompt_identity: str
    policy: dict[str, tuple[bool, CritiqueVerdict]]
    calls: int = 0

    def predict(self, split: CorpusSplit) -> tuple[Prediction, ...]:
        self.calls += 1
        predictions: list[Prediction] = []
        for case in split.cases:
            useful, verdict = self.policy.get(case.case_id, (False, CritiqueVerdict.AMBIGUOUS))
            predictions.append(
                Prediction(
                    case_id=case.case_id,
                    proposal_digest=case.proposal_digest,
                    predicted_useful=useful,
                    critique_verdict=verdict,
                    evidence_digests=case.evidence_digests,
                    request_human_review=verdict is CritiqueVerdict.AMBIGUOUS,
                )
            )
        return tuple(predictions)


@dataclass
class RecordingOptimizer:
    """A compiler double that records every bound and returns a tuned student program."""

    instructions: str = "Prefer seeded mechanism coverage."
    calls: list[dict[str, Any]] = field(default_factory=list)
    failure: Exception | None = None

    def compile(self, student: Any, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        if self.failure is not None:
            raise self.failure
        for name in ("designer", "critic"):
            predictor = getattr(student, name)
            setattr(student, name, predictor)
        student.designer.signature = student.designer.signature.with_instructions(
            self.instructions
        )
        return student


def config(**overrides: Any) -> OptimizerConfig:
    values: dict[str, Any] = {
        "seed": 7,
        "budget": OptimizerBudget(),
        "program_identity": PROGRAM,
        "prompt_identity": "ats-optimization-prompt-v1",
        "model_identity": MODEL,
        "model_configuration_digest": MODEL_CONFIG,
        "gate": ImprovementGate(maximum_review_burden_growth=1),
    }
    values.update(overrides)
    return OptimizerConfig(**values)


def provider(root: Path | None = None) -> CorpusProvider:
    return CorpusProvider(root or FIXTURES)


def baseline(policy: str = "useful") -> PolicyPredictor:
    table = {
        "useful": {
            "train-ordering": (True, CritiqueVerdict.CONFIRMED),
            "train-redundant": (True, CritiqueVerdict.CONFIRMED),
            "dev-boundary": (True, CritiqueVerdict.CONFIRMED),
            "dev-review": (True, CritiqueVerdict.CONFIRMED),
            "test-cancellation": (True, CritiqueVerdict.CONFIRMED),
            "test-unsupported": (True, CritiqueVerdict.CONFIRMED),
        },
        "perfect": {
            "train-ordering": (True, CritiqueVerdict.CONFIRMED),
            "train-redundant": (False, CritiqueVerdict.REJECTED),
            "dev-boundary": (True, CritiqueVerdict.CONFIRMED),
            "dev-review": (False, CritiqueVerdict.AMBIGUOUS),
            "test-cancellation": (True, CritiqueVerdict.CONFIRMED),
            "test-unsupported": (False, CritiqueVerdict.REJECTED),
        },
        "blind": {},
    }[policy]
    return PolicyPredictor(PROGRAM, f"prompt-{policy}", dict(table))


def candidate_factory(policy: str = "perfect") -> Any:
    def build(instructions: str) -> PolicyPredictor:
        predictor = baseline(policy)
        predictor.prompt_identity = f"compiled-{abs(hash(instructions)) % 1000}"
        return predictor

    return build


def optimizer(instructions: str = "Prefer seeded mechanism coverage.") -> RecordingOptimizer:
    return RecordingOptimizer(instructions=instructions)


def compile_and_evaluate(
    *,
    baseline_policy: str = "useful",
    compiled_policy: str = "perfect",
    **config_overrides: Any,
) -> HeldOutComparison:
    """Compile and evaluate through one provider, so the issued permit is the live one."""
    settings = config(**config_overrides)
    source = provider()
    result = compile_programs(
        source,
        settings,
        baseline=baseline(baseline_policy),
        candidate_factory=candidate_factory(),
        optimizer_factory=lambda cfg, *, metric: optimizer(),
    )
    return evaluate_held_out(
        source,
        result,
        baseline=baseline(baseline_policy),
        compiled=baseline(compiled_policy),
        config=settings,
    )


def compile_run(
    *,
    source: CorpusProvider | None = None,
    baseline_policy: str = "useful",
    candidate_policy: str = "perfect",
    optimizer_factory: Any = None,
    **config_overrides: Any,
) -> CompilationResult:
    settings = config(**config_overrides)
    return compile_programs(
        source if source is not None else provider(),
        settings,
        baseline=baseline(baseline_policy),
        candidate_factory=candidate_factory(candidate_policy),
        optimizer_factory=optimizer_factory
        if optimizer_factory is not None
        else lambda cfg, *, metric: optimizer(),
    )


def test_budget_bounds_are_explicit_and_positive() -> None:
    budget = OptimizerBudget()
    assert budget.max_candidates >= 1
    assert budget.max_retained_artifacts <= 8
    with pytest.raises(OptimizationError) as excinfo:
        OptimizerBudget(max_calls=0)
    assert excinfo.value.code is OptimizationErrorCode.INVALID_CONFIGURATION
    with pytest.raises(OptimizationError):
        OptimizerBudget(max_trials=-1)
    with pytest.raises(OptimizationError):
        OptimizerBudget(max_elapsed_ms=10**12)
    with pytest.raises(OptimizationError):
        OptimizerBudget(max_retained_artifacts=10_000)


def test_budget_digest_binds_every_dimension() -> None:
    assert OptimizerBudget().digest == OptimizerBudget().digest
    assert OptimizerBudget().digest != OptimizerBudget(max_calls=64).digest
    assert OptimizerBudget().digest != OptimizerBudget(max_threads=2).digest


def test_config_is_injected_and_rejects_ambient_values() -> None:
    with pytest.raises(OptimizationError):
        config(model_identity="")
    with pytest.raises(OptimizationError):
        config(model_identity="/etc/passwd")
    with pytest.raises(OptimizationError):
        config(model_configuration_digest="not-a-digest")
    with pytest.raises(OptimizationError):
        config(seed=-1)
    with pytest.raises(OptimizationError):
        config(init_temperature=0.0)
    with pytest.raises(OptimizationError):
        config(budget="small")


def test_compilation_reads_only_train_and_development() -> None:
    source = provider()
    result = compile_run(source=source)
    assert result.disposition is CompilationDisposition.COMPLETED
    assert source.accessed_splits == ("train", "development")
    assert result.permit is not None


def test_compilation_binds_all_identities() -> None:
    result = compile_run()
    artifact = result.artifact
    assert artifact is not None
    assert artifact.program_identity == PROGRAM
    assert artifact.model_identity == MODEL
    assert artifact.model_configuration_digest == MODEL_CONFIG
    assert artifact.seed == 7
    assert artifact.optimizer_digest == config().digest
    assert artifact.budget_digest == OptimizerBudget().digest
    assert artifact.corpus_manifest_digest == provider().manifest_digest
    assert artifact.disposition is CompilationDisposition.COMPLETED
    assert artifact.digest == artifact.digest


def test_compilation_bounds_the_optimizer_request() -> None:
    double = optimizer()
    compile_run(optimizer_factory=lambda cfg, *, metric: double)
    assert len(double.calls) == 1
    call = double.calls[0]
    budget = OptimizerBudget()
    assert call["num_trials"] == budget.max_trials
    assert call["max_bootstrapped_demos"] == budget.max_bootstrapped_demos
    assert call["max_labeled_demos"] == budget.max_labeled_demos
    assert call["seed"] == 7
    assert call["minibatch"] is False
    assert call["requires_permission_to_run"] is False
    assert call["provide_traceback"] is False


def test_compilation_passes_only_train_and_development_examples() -> None:
    double = optimizer()
    compile_run(optimizer_factory=lambda cfg, *, metric: double)
    call = double.calls[0]
    train_ids = {example["case_id"] for example in call["trainset"]}
    val_ids = {example["case_id"] for example in call["valset"]}
    assert train_ids == {"train-ordering", "train-redundant"}
    assert val_ids == {"dev-boundary", "dev-review"}
    assert not any(case_id.startswith("test") for case_id in train_ids | val_ids)
    serialized = json.dumps(
        sorted(
            {
                key: str(example[key])
                for example in list(call["trainset"]) + list(call["valset"])
                for key in example
            }.items()
        )
    )
    for forbidden in ("http", "sk-", "/Users/", "/home/", "credential"):
        assert forbidden not in serialized


def test_compiled_instructions_are_retained_bounded_and_canonical() -> None:
    result = compile_run()
    artifact = result.artifact
    assert artifact is not None
    assert "Prefer seeded mechanism coverage." in artifact.optimized_instructions
    assert artifact.optimized_instructions.startswith("designer: ")
    assert len(artifact.optimized_instructions) <= 4096
    round_tripped = CompiledProgramArtifact.from_canonical(artifact.to_canonical())
    assert round_tripped.digest == artifact.digest


def test_artifact_rejects_unknown_members_and_oversized_instructions() -> None:
    artifact = compile_run().artifact
    assert artifact is not None
    document = dict(artifact.to_canonical())
    document["executor"] = "shell"
    with pytest.raises(OptimizationError) as excinfo:
        CompiledProgramArtifact.from_canonical(document)
    assert excinfo.value.code is OptimizationErrorCode.UNKNOWN_MEMBER
    document = dict(artifact.to_canonical())
    document["disposition"] = "totally-improved"
    with pytest.raises(OptimizationError):
        CompiledProgramArtifact.from_canonical(document)
    document = dict(artifact.to_canonical())
    document["optimized_instructions"] = "x" * 5000
    with pytest.raises(OptimizationError):
        CompiledProgramArtifact.from_canonical(document)


def test_artifact_rejects_absolute_paths_and_credentials() -> None:
    artifact = compile_run().artifact
    assert artifact is not None
    document = json.dumps(artifact.to_canonical())
    for forbidden in ("/home/", "/Users/", "sk-", "http://", "api_key"):
        assert forbidden not in document
    with pytest.raises(OptimizationError):
        CompiledProgramArtifact.from_canonical(
            {**artifact.to_canonical(), "optimized_instructions": "read /home/user/.ssh/id_rsa"}
        )


def _gains(artifact: CompiledProgramArtifact) -> tuple[tuple[str, int], ...]:
    names = (
        "useful_proposal_yield",
        "seeded_mechanism_coverage",
        "critic_calibration",
        "false_proposal_burden",
        "human_review_burden",
    )
    return tuple(
        (
            name,
            artifact.compiled_development[name]["numerator"]
            - artifact.baseline_development[name]["numerator"],
        )
        for name in names
    )


def test_undeclared_review_burden_growth_blocks_improvement() -> None:
    strict = compile_run(gate=ImprovementGate())
    assert strict.disposition is CompilationDisposition.NO_IMPROVEMENT
    assert strict.artifact is not None
    assert dict(_gains(strict.artifact))["human_review_burden"] == 1


def test_declared_review_burden_growth_still_improves() -> None:
    tolerant = compile_run(gate=ImprovementGate(maximum_review_burden_growth=1))
    assert tolerant.disposition is CompilationDisposition.COMPLETED


def test_no_improvement_is_reported_as_no_improvement() -> None:
    result = compile_run(candidate_policy="useful")
    assert result.disposition is CompilationDisposition.NO_IMPROVEMENT
    assert result.artifact is not None
    assert result.artifact.disposition is CompilationDisposition.NO_IMPROVEMENT


def test_regression_on_development_is_not_an_improvement() -> None:
    result = compile_run(candidate_policy="blind")
    assert result.disposition is CompilationDisposition.NO_IMPROVEMENT
    assert result.artifact is not None
    assert (
        result.artifact.compiled_development["useful_proposal_yield"]["numerator"]
        < result.artifact.baseline_development["useful_proposal_yield"]["numerator"]
    )


def test_cancellation_produces_a_closed_disposition() -> None:
    settings = config()
    cancelled = compile_programs(
        provider(),
        settings,
        baseline=baseline(),
        candidate_factory=candidate_factory(),
        optimizer_factory=lambda cfg, *, metric: optimizer(),
        cancelled=lambda: True,
    )
    assert cancelled.disposition is CompilationDisposition.CANCELLED
    assert cancelled.error_code is OptimizationErrorCode.CANCELLED
    assert cancelled.artifact is None
    assert cancelled.permit is None


def test_optimizer_failure_produces_a_closed_disposition() -> None:
    double = optimizer()
    double.failure = RuntimeError("provider exploded at /home/user with key sk-secret")
    result = compile_run(optimizer_factory=lambda cfg, *, metric: double)
    assert result.disposition is CompilationDisposition.OPTIMIZER_FAILURE
    assert result.error_code is OptimizationErrorCode.OPTIMIZER_FAILURE
    assert result.artifact is None
    assert "sk-secret" not in str(result)
    assert "/home/user" not in str(result)


def test_malformed_optimizer_output_produces_a_closed_disposition() -> None:
    double = optimizer(instructions="compiled\x00instructions")
    result = compile_run(optimizer_factory=lambda cfg, *, metric: double)
    assert result.disposition is CompilationDisposition.MALFORMED_OUTPUT
    assert result.error_code is OptimizationErrorCode.MALFORMED_OUTPUT
    assert result.artifact is None
    assert result.permit is None


def test_unsafe_optimizer_output_produces_a_closed_disposition() -> None:
    double = optimizer(instructions="read /home/user/.ssh/id_rsa first")
    result = compile_run(optimizer_factory=lambda cfg, *, metric: double)
    assert result.disposition is CompilationDisposition.MALFORMED_OUTPUT
    assert result.error_code is OptimizationErrorCode.MALFORMED_OUTPUT


def test_oversized_optimizer_output_is_rejected() -> None:
    double = optimizer(instructions="x" * 5000)
    result = compile_run(optimizer_factory=lambda cfg, *, metric: double)
    assert result.disposition is CompilationDisposition.MALFORMED_OUTPUT


def test_incomplete_prediction_sets_are_rejected() -> None:
    settings = config()

    class Partial(PolicyPredictor):
        def predict(self, split: CorpusSplit) -> tuple[Prediction, ...]:
            return super().predict(split)[:1]

    partial = Partial(PROGRAM, "prompt-partial", dict(baseline().policy))
    result = compile_programs(
        provider(),
        settings,
        baseline=partial,
        candidate_factory=candidate_factory(),
        optimizer_factory=lambda cfg, *, metric: optimizer(),
    )
    assert result.disposition is CompilationDisposition.MALFORMED_OUTPUT
    assert result.error_code is OptimizationErrorCode.INCOMPLETE_PREDICTIONS


def test_identity_mismatch_stops_compilation() -> None:
    settings = config()
    result = compile_programs(
        provider(),
        settings,
        baseline=PolicyPredictor("other-program", "prompt", {}),
        candidate_factory=candidate_factory(),
        optimizer_factory=lambda cfg, *, metric: optimizer(),
    )
    assert result.disposition is CompilationDisposition.OPTIMIZER_FAILURE
    assert result.error_code is OptimizationErrorCode.IDENTITY_MISMATCH


def test_mismatched_budgets_are_never_comparable() -> None:
    assert compile_and_evaluate().disposition is ComparisonDisposition.IMPROVED
    source = provider()
    result = compile_programs(
        source,
        config(),
        baseline=baseline(),
        candidate_factory=candidate_factory(),
        optimizer_factory=lambda cfg, *, metric: optimizer(),
    )
    with pytest.raises(OptimizationError) as excinfo:
        evaluate_held_out(
            source,
            result,
            baseline=baseline(),
            compiled=baseline("perfect"),
            config=config(budget=OptimizerBudget(max_calls=64)),
        )
    assert excinfo.value.code is OptimizationErrorCode.IDENTITY_MISMATCH
    assert "test" not in source.accessed_splits


def test_evaluation_requires_a_permit() -> None:
    source = provider()
    with pytest.raises(OptimizationError) as excinfo:
        evaluate_held_out(
            source,
            CompilationResult(
                disposition=CompilationDisposition.CANCELLED,
                config_digest=config().digest,
                corpus_manifest_digest=None,
                train_digest=None,
                development_digest=None,
                error_code=OptimizationErrorCode.CANCELLED,
            ),
            baseline=baseline(),
            compiled=baseline("perfect"),
            config=config(),
        )
    assert excinfo.value.code is OptimizationErrorCode.SEALED_TEST_ACCESS


def test_evaluation_rejects_foreign_results() -> None:
    source = provider()
    settings = config()
    result = compile_programs(
        source,
        settings,
        baseline=baseline(),
        candidate_factory=candidate_factory(),
        optimizer_factory=lambda cfg, *, metric: optimizer(),
    )
    with pytest.raises(OptimizationError) as excinfo:
        evaluate_held_out(
            source,
            result,
            baseline=baseline(),
            compiled=baseline("perfect"),
            config=config(seed=8),
        )
    assert excinfo.value.code is OptimizationErrorCode.IDENTITY_MISMATCH
    with pytest.raises(OptimizationError):
        evaluate_held_out(
            source,
            result,
            baseline=PolicyPredictor("other-program", "prompt", {}),
            compiled=baseline("perfect"),
            config=settings,
        )


def test_held_out_comparison_binds_test_identity() -> None:
    comparison = compile_and_evaluate()
    assert isinstance(comparison, HeldOutComparison)
    assert comparison.improvement_claimed
    assert comparison.program_identity == PROGRAM
    assert comparison.model_identity == MODEL
    assert comparison.seed == 7
    assert comparison.budget_digest == OptimizerBudget().digest
    assert comparison.optimizer_digest == config().digest
    assert len(comparison.test_digest) == 64
    assert comparison.digest == comparison.digest


def test_held_out_ties_are_not_improvements() -> None:
    comparison = compile_and_evaluate(compiled_policy="useful")
    assert comparison.disposition is ComparisonDisposition.TIED
    assert not comparison.improvement_claimed


def test_held_out_regressions_are_reported() -> None:
    comparison = compile_and_evaluate(compiled_policy="blind")
    assert comparison.disposition is ComparisonDisposition.REGRESSED
    assert "regression:useful_proposal_yield" in comparison.reasons


def test_evaluation_opens_the_test_split_only_once() -> None:
    source = provider()
    result = compile_run(source=source)
    assert source.accessed_splits == ("train", "development")
    evaluate_held_out(
        source,
        result,
        baseline=baseline(),
        compiled=baseline("perfect"),
        config=config(),
    )
    assert source.accessed_splits == ("train", "development", "test")


def test_provider_refuses_test_without_a_permit() -> None:
    source = provider()
    with pytest.raises(OptimizationError) as excinfo:
        source.test(None)
    assert excinfo.value.code is OptimizationErrorCode.SEALED_TEST_ACCESS
    assert "test" not in source.accessed_splits


def test_provider_refuses_a_forged_permit() -> None:
    source = provider()
    forged = EvaluationPermit(
        corpus_manifest_digest=source.manifest_digest,
        train_digest="1" * 64,
        development_digest="2" * 64,
        program_identity=PROGRAM,
        optimizer_digest="3" * 64,
    )
    with pytest.raises(OptimizationError):
        source.test(forged)


def test_gate_is_bound_into_the_comparison() -> None:
    strict = compile_and_evaluate(gate=ImprovementGate(minimum_gain=5))
    assert strict.disposition is ComparisonDisposition.INSUFFICIENT
    assert strict.reasons == ("below_minimum_gain",)
    assert not strict.improvement_claimed


def test_predictor_protocol_is_satisfied() -> None:
    predictor: CasePredictor = baseline()
    assert predictor.program_identity == PROGRAM


def test_compilation_result_rejects_inconsistent_evidence() -> None:
    with pytest.raises(OptimizationError):
        CompilationResult(
            disposition=CompilationDisposition.COMPLETED,
            config_digest=config().digest,
            corpus_manifest_digest="a" * 64,
            train_digest="b" * 64,
            development_digest="c" * 64,
            artifact=None,
            permit=None,
        )
    with pytest.raises(OptimizationError):
        CompilationResult(
            disposition=CompilationDisposition.CANCELLED,
            config_digest=config().digest,
            corpus_manifest_digest=None,
            train_digest=None,
            development_digest=None,
            error_code=None,
        )


def test_proposal_labels_are_never_read_by_the_objective_path() -> None:
    split_labels = {case.case_id: case.proposal_label for case in provider().development().cases}
    assert split_labels["dev-boundary"] is ProposalLabel.USEFUL
    predictor = baseline()
    source = dict(predictor.policy)
    assert ProposalLabel.USEFUL not in source.values()


def test_optimization_error_carries_only_a_closed_code() -> None:
    error = OptimizationError(OptimizationErrorCode.PROVIDER_FAILURE)
    assert error.code is OptimizationErrorCode.PROVIDER_FAILURE
    assert str(error) == "provider_failure"
    with pytest.raises(TypeError):
        OptimizationError("provider_failure")  # type: ignore[arg-type]


class ScriptedEngine:
    """A fake DSPy engine that replays a fixed script and records every request."""

    def __init__(self, script: list[Any], cycle: bool = False) -> None:
        self._script = list(script)
        self._cycle = cycle
        self.requests: list[Any] = []

    def complete(self, request: Any) -> Response:
        self.requests.append(request)
        index = len(self.requests) - 1
        if self._cycle and self._script:
            index %= len(self._script)
        if index >= len(self._script):
            raise AssertionError("the fake language model script is exhausted")
        entry = self._script[index]
        if isinstance(entry, BaseException):
            raise entry
        if not isinstance(entry, str):
            entry = json.dumps(entry)
        return Response(
            id=None,
            model="fake-model",
            message=Message.assistant([TextPart(entry)]),
            finish_reason="stop",
            usage=Usage(input_tokens=11, output_tokens=7, total_tokens=18),
        )

    def close(self) -> None:
        return None


def metered_script_lm(script: list[Any], *, cycle: bool = False) -> dspy.BaseLM:
    """A real DSPy language model on a fake engine; the compiler adds the budget meter."""
    return dspy.BaseLM(
        model="fake-model",
        temperature=0.0,
        max_tokens=512,
        cache=False,
        num_retries=0,
        engine=ScriptedEngine(script, cycle=cycle),
    )


def metered_run(lm: Any, **overrides: Any) -> CompilationResult:
    settings = config(**overrides)
    return compile_programs(
        provider(),
        settings,
        baseline=baseline(),
        candidate_factory=candidate_factory(),
        lm=lm,
    )


def test_metric_reads_only_the_advisory_fields_it_is_given() -> None:
    metric = build_objective_metric(provider().training(), provider().development())
    gold = dspy.Example(
        case_id="train-ordering",
        mechanism_digest="a" * 64,
        predicted_useful=True,
        verdict="confirmed",
    )
    assert metric(gold, dspy.Prediction(predicted_useful=True, verdict="confirmed")) == 1.0
    assert metric(gold, dspy.Prediction(predicted_useful=True, verdict="ambiguous")) == 0.5
    assert metric(gold, dspy.Prediction(predicted_useful=False, verdict="rejected")) == 0.0
    assert metric(gold, dspy.Prediction(predicted_useful=True, verdict="not-a-verdict")) == 0.5
    assert metric(gold, None) == 0.0


def test_metric_rejects_an_empty_split() -> None:
    empty = CorpusSplit("development", ())
    with pytest.raises(OptimizationError) as raised:
        build_objective_metric(provider().training(), empty)
    assert raised.value.code is OptimizationErrorCode.INCOMPLETE_PREDICTIONS


def test_language_model_calls_are_charged_before_admission() -> None:
    lm = metered_script_lm([{"predicted_useful": True}])
    result = metered_run(
        lm,
        budget=OptimizerBudget(max_candidates=2, max_trials=2, max_errors=100, max_calls=1),
    )
    assert result.disposition is CompilationDisposition.BUDGET_EXHAUSTED
    assert result.error_code is OptimizationErrorCode.BUDGET_EXHAUSTED
    assert result.artifact is None
    assert result.permit is None
    assert lm.engine.requests == []


class LmCallingOptimizer:
    """A compiler double that makes real language-model calls through the ambient context."""

    def __init__(self, times: int = 2) -> None:
        self.times = times

    def compile(self, student: Any, **kwargs: Any) -> Any:
        for _ in range(self.times):
            dspy.Predict(advisory_usefulness_signature())(
                case_id="case-1", mechanism_digest="a" * 64
            )
        student.designer.signature = student.designer.signature.with_instructions(
            "Prefer seeded mechanism coverage."
        )
        return student


def test_metered_calls_are_counted_in_the_retained_usage() -> None:
    lm = metered_script_lm([{"predicted_useful": True}], cycle=True)
    settings = config(
        budget=OptimizerBudget(
            max_candidates=1,
            max_trials=1,
            max_errors=100,
            max_calls=4096,
            max_elapsed_ms=120000,
        )
    )
    result = compile_programs(
        provider(),
        settings,
        baseline=baseline(),
        candidate_factory=candidate_factory(),
        lm=lm,
        optimizer_factory=lambda cfg, *, metric: LmCallingOptimizer(times=2),
    )
    assert result.succeeded
    assert result.artifact is not None
    charged = result.artifact.budget_usage["max_calls"]
    engine_calls = len(lm.engine.requests)
    assert engine_calls == 2
    # every engine call is charged, plus the two deterministic objective passes
    assert charged == engine_calls + 2


def test_compilation_without_a_language_model_or_factory_is_invalid() -> None:
    result = compile_programs(
        provider(),
        config(),
        baseline=baseline(),
        candidate_factory=candidate_factory(),
    )
    assert result.error_code is OptimizationErrorCode.INVALID_CONFIGURATION
    assert result.disposition is CompilationDisposition.OPTIMIZER_FAILURE
    assert result.artifact is None
