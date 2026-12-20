"""Bounded MIPROv2 compilation boundary and the sealed held-out evaluation lifecycle.

Compilation may read the training split and select candidates on the development split only. The
test split stays sealed behind an explicit evaluation permit that only a completed compilation
issues, so no compile or selection path can open, enumerate, or derive from held-out records.
Every result binds manifest, split, program, prompt, model, optimizer, configuration, budget, and
seed identities, and every failure resolves to a closed disposition without secrets, absolute
paths, or unrestricted model text.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Final, Protocol

import dspy

from adversarial_testing.campaign.models import canonical_digest, require_digest, require_identifier
from adversarial_testing.evaluation.corpus import (
    CorpusSplit,
    EvaluationCorpus,
    ProposalLabel,
    TrainingCorpus,
    load_evaluation_corpus,
    load_training_corpus,
)
from adversarial_testing.evaluation.scoring import Prediction, ScoreRecord, score_split
from adversarial_testing.model.contracts import CritiqueVerdict
from adversarial_testing.optimization.dspy_programs import (
    MAX_INSTRUCTION_CHARS,
    MeteredLanguageModel,
    advisory_usefulness_signature,
    advisory_verdict_signature,
    build_dspy_lm,
)
from adversarial_testing.optimization.objective import (
    ImprovementGate,
    ObjectiveVector,
    compare_objectives,
)

__all__ = [
    "ARTIFACT_VERSION",
    "MAX_BUDGET_COMPONENT",
    "CasePredictor",
    "ComparisonDisposition",
    "CompilationDisposition",
    "CompilationResult",
    "CompiledProgramArtifact",
    "CorpusProvider",
    "EvaluationPermit",
    "HeldOutComparison",
    "MeteredLanguageModel",
    "OptimizationError",
    "OptimizationErrorCode",
    "OptimizerBudget",
    "OptimizerConfig",
    "OptimizerFactory",
    "advisory_prediction_metric",
    "build_dspy_lm",
    "build_objective_metric",
    "build_optimizer",
    "compile_programs",
    "compose_instructions",
    "evaluate_held_out",
    "unsafe_instruction_text",
]

ARTIFACT_VERSION: Final[str] = "1.0"
MAX_BUDGET_COMPONENT: Final[int] = 1_000_000
MAX_ARTIFACTS: Final[int] = 8

_PREDICTOR_NAMES: Final[tuple[str, ...]] = ("designer", "critic")

BUDGET_FIELDS: Final[tuple[str, ...]] = (
    "max_candidates",
    "max_trials",
    "max_bootstrapped_demos",
    "max_labeled_demos",
    "max_threads",
    "max_errors",
    "max_calls",
    "max_input_tokens",
    "max_output_tokens",
    "max_elapsed_ms",
    "max_retained_artifacts",
)


class OptimizationErrorCode(str, Enum):
    """The closed, value-free failure codes of the optimization boundary."""

    SEALED_TEST_ACCESS = "sealed_test_access"
    IDENTITY_MISMATCH = "identity_mismatch"
    INCOMPLETE_PREDICTIONS = "incomplete_predictions"
    BUDGET_EXHAUSTED = "budget_exhausted"
    CANCELLED = "cancelled"
    PROVIDER_FAILURE = "provider_failure"
    MALFORMED_OUTPUT = "malformed_output"
    OPTIMIZER_FAILURE = "optimizer_failure"
    INVALID_CONFIGURATION = "invalid_configuration"
    UNKNOWN_MEMBER = "unknown_member"
    UNSAFE_ARTIFACT = "unsafe_artifact"


class OptimizationError(ValueError):
    """A bounded optimization violation carrying only a closed code."""

    def __init__(self, code: OptimizationErrorCode) -> None:
        if not isinstance(code, OptimizationErrorCode):
            raise TypeError("code must be an OptimizationErrorCode")
        super().__init__(code.value)
        self.code = code


class CompilationDisposition(str, Enum):
    """The closed terminal dispositions of one bounded compilation."""

    COMPLETED = "completed"
    NO_IMPROVEMENT = "no_improvement"
    CANCELLED = "cancelled"
    PROVIDER_FAILURE = "provider_failure"
    MALFORMED_OUTPUT = "malformed_output"
    BUDGET_EXHAUSTED = "budget_exhausted"
    OPTIMIZER_FAILURE = "optimizer_failure"


class ComparisonDisposition(str, Enum):
    """The closed held-out comparison dispositions, including the sealed-test guard."""

    IMPROVED = "improved"
    TIED = "tied"
    REGRESSED = "regressed"
    INSUFFICIENT = "insufficient"
    NOT_COMPARABLE = "not_comparable"
    SEALED_TEST_ACCESS = "sealed_test_access"


@dataclass(frozen=True, slots=True)
class OptimizerBudget:
    """Explicit positive ceilings for every optimizer dimension."""

    max_candidates: int = 3
    max_trials: int = 2
    max_bootstrapped_demos: int = 1
    max_labeled_demos: int = 1
    max_threads: int = 1
    max_errors: int = 1
    max_calls: int = 32
    max_input_tokens: int = 65_536
    max_output_tokens: int = 16_384
    max_elapsed_ms: int = 60_000
    max_retained_artifacts: int = 1

    def __post_init__(self) -> None:
        for name in BUDGET_FIELDS:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
            if not 1 <= value <= MAX_BUDGET_COMPONENT:
                raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
        if self.max_retained_artifacts > MAX_ARTIFACTS:
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)

    def to_canonical(self) -> dict[str, int]:
        return {name: getattr(self, name) for name in BUDGET_FIELDS}

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    def usage_document(self, usage: Mapping[str, int]) -> dict[str, int]:
        return {name: int(usage.get(name, 0)) for name in BUDGET_FIELDS}


@dataclass(frozen=True, slots=True)
class OptimizerConfig:
    """Injected optimizer configuration. Nothing here is discovered from the environment."""

    seed: int
    budget: OptimizerBudget
    program_identity: str
    prompt_identity: str
    model_identity: str
    model_configuration_digest: str
    gate: ImprovementGate = field(default_factory=ImprovementGate)
    init_temperature: float = 0.7

    def __post_init__(self) -> None:
        if isinstance(self.seed, bool) or not isinstance(self.seed, int) or not 0 <= self.seed < 2**64:
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
        if not isinstance(self.budget, OptimizerBudget):
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
        if not isinstance(self.gate, ImprovementGate):
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
        for value, label in (
            (self.program_identity, "program_identity"),
            (self.prompt_identity, "prompt_identity"),
            (self.model_identity, "model_identity"),
        ):
            _bounded_identity(value, label)
        try:
            require_digest(self.model_configuration_digest, "model_configuration_digest")
        except (TypeError, ValueError) as exc:
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION) from exc
        if isinstance(self.init_temperature, bool) or not isinstance(
            self.init_temperature, (int, float)
        ):
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
        if not 0.0 < float(self.init_temperature) <= 2.0:
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)

    def to_canonical(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "budget": self.budget.to_canonical(),
            "program_identity": self.program_identity,
            "prompt_identity": self.prompt_identity,
            "model_identity": self.model_identity,
            "model_configuration_digest": self.model_configuration_digest,
            "gate": self.gate.to_canonical(),
            "init_temperature": float(self.init_temperature),
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


@dataclass(frozen=True, slots=True)
class EvaluationPermit:
    """The only authority that may open the held-out test split."""

    corpus_manifest_digest: str
    train_digest: str
    development_digest: str
    program_identity: str
    optimizer_digest: str

    def __post_init__(self) -> None:
        for value, label in (
            (self.corpus_manifest_digest, "corpus_manifest_digest"),
            (self.train_digest, "train_digest"),
            (self.development_digest, "development_digest"),
            (self.optimizer_digest, "optimizer_digest"),
        ):
            require_digest(value, label)
        _bounded_identity(self.program_identity, "program_identity")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "corpus_manifest_digest": self.corpus_manifest_digest,
            "train_digest": self.train_digest,
            "development_digest": self.development_digest,
            "program_identity": self.program_identity,
            "optimizer_digest": self.optimizer_digest,
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


class CorpusProvider:
    """Split-sealed corpus access with a recorded, closed access log."""

    def __init__(
        self,
        root: Path,
        *,
        training_loader: Callable[[Path], TrainingCorpus] = load_training_corpus,
        evaluation_loader: Callable[[Path], EvaluationCorpus] = load_evaluation_corpus,
    ) -> None:
        if not isinstance(root, Path):
            raise TypeError("root must be a Path")
        self._root = root
        self._training_loader = training_loader
        self._evaluation_loader = evaluation_loader
        self._accessed: list[str] = []
        self._cached: TrainingCorpus | None = None
        self._permit: EvaluationPermit | None = None

    @property
    def accessed_splits(self) -> tuple[str, ...]:
        return tuple(self._accessed)

    @property
    def manifest_digest(self) -> str:
        return self._training().manifest.digest

    def _training(self) -> TrainingCorpus:
        if self._cached is None:
            self._cached = self._training_loader(self._root)
            self._accessed = ["train", "development"]
        return self._cached

    def training(self) -> CorpusSplit:
        return self._training().train

    def development(self) -> CorpusSplit:
        return self._training().development

    def issue_permit(self, permit: EvaluationPermit) -> None:
        if not isinstance(permit, EvaluationPermit):
            raise TypeError("permit must be an EvaluationPermit")
        if self._permit is not None and self._permit.digest != permit.digest:
            raise OptimizationError(OptimizationErrorCode.IDENTITY_MISMATCH)
        self._permit = permit

    def test(self, permit: EvaluationPermit | None) -> CorpusSplit:
        if self._permit is None or permit is None or self._permit.digest != permit.digest:
            raise OptimizationError(OptimizationErrorCode.SEALED_TEST_ACCESS)
        if permit.corpus_manifest_digest != self._training().manifest.digest:
            raise OptimizationError(OptimizationErrorCode.IDENTITY_MISMATCH)
        corpus = self._evaluation_loader(self._root)
        if corpus.manifest.digest != permit.corpus_manifest_digest:
            raise OptimizationError(OptimizationErrorCode.IDENTITY_MISMATCH)
        if corpus.test.digest != self._test_digest(corpus):
            raise OptimizationError(OptimizationErrorCode.IDENTITY_MISMATCH)
        if "test" not in self._accessed:
            self._accessed.append("test")
        return corpus.test

    @staticmethod
    def _test_digest(corpus: EvaluationCorpus) -> str:
        return corpus.manifest.metadata("test").digest


class CasePredictor(Protocol):
    """One advisory program's bounded predictions for every case of a split."""

    @property
    def program_identity(self) -> str: ...

    @property
    def prompt_identity(self) -> str: ...

    def predict(self, split: CorpusSplit) -> tuple[Prediction, ...]: ...


class OptimizerFactory(Protocol):
    """Constructs the bounded optimizer; production uses real DSPy MIPROv2."""

    def __call__(
        self, config: OptimizerConfig, *, metric: Callable[[Any, Any, Any], float]
    ) -> Any: ...


@dataclass
class _BudgetMeter:
    budget: OptimizerBudget
    clock: Callable[[], float]
    started_at: float
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    errors: int = 0
    artifacts: int = 0
    exhausted: bool = False

    def _exhaust(self) -> None:
        self.exhausted = True
        raise OptimizationError(OptimizationErrorCode.BUDGET_EXHAUSTED)

    def record_call(self, *, input_tokens: int, output_tokens: int) -> None:
        self.calls += 1
        self.input_tokens += input_tokens
        self.output_tokens += output_tokens
        self.checkpoint()

    def admit_call(self) -> None:
        """Charge one language-model call and its elapsed time before it is admitted."""
        self.calls += 1
        self.checkpoint()

    def charge_usage(self, *, input_tokens: int, output_tokens: int) -> None:
        """Charge one admitted call's token usage and re-check every ceiling."""
        self.input_tokens += int(input_tokens)
        self.output_tokens += int(output_tokens)
        self.checkpoint()

    def record_error(self) -> None:
        self.errors += 1
        if self.errors > self.budget.max_errors:
            self._exhaust()

    def record_artifact(self) -> None:
        self.artifacts += 1
        if self.artifacts > self.budget.max_retained_artifacts:
            self._exhaust()

    def elapsed_ms(self) -> int:
        return max(0, int((self.clock() - self.started_at) * 1000))

    def checkpoint(self) -> None:
        if self.calls > self.budget.max_calls:
            self._exhaust()
        if self.input_tokens > self.budget.max_input_tokens:
            self._exhaust()
        if self.output_tokens > self.budget.max_output_tokens:
            self._exhaust()
        if self.elapsed_ms() > self.budget.max_elapsed_ms:
            self._exhaust()

    def usage(self) -> dict[str, int]:
        return {
            "max_candidates": self.budget.max_candidates,
            "max_trials": self.budget.max_trials,
            "max_bootstrapped_demos": self.budget.max_bootstrapped_demos,
            "max_labeled_demos": self.budget.max_labeled_demos,
            "max_threads": self.budget.max_threads,
            "max_errors": self.budget.max_errors,
            "max_calls": self.calls,
            "max_input_tokens": self.input_tokens,
            "max_output_tokens": self.output_tokens,
            "max_elapsed_ms": self.elapsed_ms(),
            "max_retained_artifacts": self.artifacts,
        }


def build_optimizer(
    config: OptimizerConfig,
    *,
    metric: Callable[[Any, Any, Any], float],
    lm: dspy.BaseLM,
) -> dspy.MIPROv2:
    """Construct a real, explicitly bounded DSPy MIPROv2 with no ambient configuration.

    ``auto`` is disabled so the candidate and trial ceilings stay exactly as configured, retries
    are disabled on the injected model, and no log directory is created. The caller passes an
    already-metered language model so every internal call is charged against the budget.
    """
    model = lm
    return dspy.MIPROv2(
        metric=metric,
        prompt_model=model,
        task_model=model,
        max_bootstrapped_demos=config.budget.max_bootstrapped_demos,
        max_labeled_demos=config.budget.max_labeled_demos,
        auto=None,
        num_candidates=config.budget.max_candidates,
        num_threads=config.budget.max_threads,
        max_errors=config.budget.max_errors,
        seed=config.seed,
        init_temperature=config.init_temperature,
        verbose=False,
        track_stats=False,
        log_dir=None,
    )


_FAILURE_DISPOSITIONS: Final[frozenset[CompilationDisposition]] = frozenset(
    {
        CompilationDisposition.CANCELLED,
        CompilationDisposition.PROVIDER_FAILURE,
        CompilationDisposition.MALFORMED_OUTPUT,
        CompilationDisposition.BUDGET_EXHAUSTED,
        CompilationDisposition.OPTIMIZER_FAILURE,
    }
)


@dataclass(frozen=True, slots=True)
class CompilationResult:
    """One terminal compilation: a bounded artifact, or a closed reason why not."""

    disposition: CompilationDisposition
    config_digest: str
    corpus_manifest_digest: str | None
    train_digest: str | None
    development_digest: str | None
    artifact: CompiledProgramArtifact | None = None
    permit: EvaluationPermit | None = None
    error_code: OptimizationErrorCode | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.disposition, CompilationDisposition):
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
        require_digest(self.config_digest, "config_digest")
        if self.disposition in _FAILURE_DISPOSITIONS:
            if self.artifact is not None or self.permit is not None:
                raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
            if self.error_code is None:
                raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
        else:
            if self.artifact is None or self.permit is None:
                raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
            if self.error_code is not None:
                raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
            for value, label in (
                (self.corpus_manifest_digest, "corpus_manifest_digest"),
                (self.train_digest, "train_digest"),
                (self.development_digest, "development_digest"),
            ):
                require_digest(value, label)

    @property
    def succeeded(self) -> bool:
        return self.disposition is CompilationDisposition.COMPLETED


@dataclass(frozen=True, slots=True)
class CompiledProgramArtifact:
    """Canonical, credential-free record of one bounded compilation."""

    version: str
    corpus_manifest_digest: str
    train_digest: str
    development_digest: str
    program_identity: str
    prompt_identity: str
    optimized_instructions: str
    model_identity: str
    model_configuration_digest: str
    optimizer_digest: str
    optimizer_configuration: Mapping[str, Any]
    seed: int
    budget_digest: str
    budget_usage: Mapping[str, int]
    baseline_development: Mapping[str, Any]
    compiled_development: Mapping[str, Any]
    comparison_digest: str
    disposition: CompilationDisposition

    def __post_init__(self) -> None:
        if self.version != ARTIFACT_VERSION:
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
        for value, label in (
            (self.corpus_manifest_digest, "corpus_manifest_digest"),
            (self.train_digest, "train_digest"),
            (self.development_digest, "development_digest"),
            (self.model_configuration_digest, "model_configuration_digest"),
            (self.optimizer_digest, "optimizer_digest"),
            (self.budget_digest, "budget_digest"),
            (self.comparison_digest, "comparison_digest"),
        ):
            require_digest(value, label)
        for value, label in (
            (self.program_identity, "program_identity"),
            (self.prompt_identity, "prompt_identity"),
            (self.model_identity, "model_identity"),
        ):
            _bounded_identity(value, label)
        if (
            not isinstance(self.optimized_instructions, str)
            or not 1 <= len(self.optimized_instructions) <= MAX_INSTRUCTION_CHARS
        ):
            raise OptimizationError(OptimizationErrorCode.UNSAFE_ARTIFACT)
        if any(ord(char) < 0x20 and char not in "\n\t" for char in self.optimized_instructions):
            raise OptimizationError(OptimizationErrorCode.UNSAFE_ARTIFACT)
        if unsafe_instruction_text(self.optimized_instructions):
            raise OptimizationError(OptimizationErrorCode.UNSAFE_ARTIFACT)
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
        if not isinstance(self.disposition, CompilationDisposition):
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
        document = canonical_bytes_of(self.to_canonical())
        if len(document) > 64 * 1024:
            raise OptimizationError(OptimizationErrorCode.UNSAFE_ARTIFACT)

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "corpus_manifest_digest": self.corpus_manifest_digest,
            "train_digest": self.train_digest,
            "development_digest": self.development_digest,
            "program_identity": self.program_identity,
            "prompt_identity": self.prompt_identity,
            "optimized_instructions": self.optimized_instructions,
            "model_identity": self.model_identity,
            "model_configuration_digest": self.model_configuration_digest,
            "optimizer_digest": self.optimizer_digest,
            "optimizer_configuration": dict(self.optimizer_configuration),
            "seed": self.seed,
            "budget_digest": self.budget_digest,
            "budget_usage": dict(self.budget_usage),
            "baseline_development": dict(self.baseline_development),
            "compiled_development": dict(self.compiled_development),
            "comparison_digest": self.comparison_digest,
            "disposition": self.disposition.value,
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    @classmethod
    def from_canonical(cls, value: Mapping[str, Any]) -> CompiledProgramArtifact:
        members = {
            "version",
            "corpus_manifest_digest",
            "train_digest",
            "development_digest",
            "program_identity",
            "prompt_identity",
            "optimized_instructions",
            "model_identity",
            "model_configuration_digest",
            "optimizer_digest",
            "optimizer_configuration",
            "seed",
            "budget_digest",
            "budget_usage",
            "baseline_development",
            "compiled_development",
            "comparison_digest",
            "disposition",
        }
        if not isinstance(value, Mapping) or set(value) != members:
            raise OptimizationError(OptimizationErrorCode.UNKNOWN_MEMBER)
        try:
            disposition = CompilationDisposition(value["disposition"])
        except ValueError as exc:
            raise OptimizationError(OptimizationErrorCode.UNKNOWN_MEMBER) from exc
        return cls(
            version=value["version"],
            corpus_manifest_digest=value["corpus_manifest_digest"],
            train_digest=value["train_digest"],
            development_digest=value["development_digest"],
            program_identity=value["program_identity"],
            prompt_identity=value["prompt_identity"],
            optimized_instructions=value["optimized_instructions"],
            model_identity=value["model_identity"],
            model_configuration_digest=value["model_configuration_digest"],
            optimizer_digest=value["optimizer_digest"],
            optimizer_configuration=dict(value["optimizer_configuration"]),
            seed=value["seed"],
            budget_digest=value["budget_digest"],
            budget_usage=dict(value["budget_usage"]),
            baseline_development=dict(value["baseline_development"]),
            compiled_development=dict(value["compiled_development"]),
            comparison_digest=value["comparison_digest"],
            disposition=disposition,
        )


@dataclass(frozen=True, slots=True)
class HeldOutComparison:
    """Evaluation-only comparison of the handwritten baseline and the compiled program."""

    disposition: ComparisonDisposition
    corpus_manifest_digest: str
    test_digest: str
    program_identity: str
    model_identity: str
    model_configuration_digest: str
    seed: int
    budget_digest: str
    optimizer_digest: str
    baseline: Mapping[str, Any]
    compiled: Mapping[str, Any]
    comparison_digest: str
    reasons: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.disposition, ComparisonDisposition):
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
        if self.improvement_claimed and self.disposition is not ComparisonDisposition.IMPROVED:
            raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)

    @property
    def improvement_claimed(self) -> bool:
        return self.disposition is ComparisonDisposition.IMPROVED

    def to_canonical(self) -> dict[str, Any]:
        return {
            "disposition": self.disposition.value,
            "corpus_manifest_digest": self.corpus_manifest_digest,
            "test_digest": self.test_digest,
            "program_identity": self.program_identity,
            "model_identity": self.model_identity,
            "model_configuration_digest": self.model_configuration_digest,
            "seed": self.seed,
            "budget_digest": self.budget_digest,
            "optimizer_digest": self.optimizer_digest,
            "baseline": dict(self.baseline),
            "compiled": dict(self.compiled),
            "comparison_digest": self.comparison_digest,
            "reasons": list(self.reasons),
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


def compile_programs(
    provider: CorpusProvider,
    config: OptimizerConfig,
    *,
    baseline: CasePredictor,
    candidate_factory: Callable[[str], CasePredictor],
    optimizer_factory: OptimizerFactory | None = None,
    lm: dspy.BaseLM | None = None,
    clock: Callable[[], float] = time.monotonic,
    cancelled: Callable[[], bool] = lambda: False,
) -> CompilationResult:
    """Compile the DSPy program on train, select on development, and never touch test."""
    if not isinstance(provider, CorpusProvider):
        raise TypeError("provider must be a CorpusProvider")
    if not isinstance(config, OptimizerConfig):
        raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
    meter = _BudgetMeter(config.budget, clock, clock())
    try:
        if baseline.program_identity != config.program_identity:
            raise OptimizationError(OptimizationErrorCode.IDENTITY_MISMATCH)
        manifest_digest = provider.manifest_digest
        train = provider.training()
        development = provider.development()
        _require_prediction_coverage(train)
        _require_prediction_coverage(development)
        train_digest = train.digest
        development_digest = development.digest
        baseline_objective = _objective(
            baseline, development, config, manifest_digest, meter
        )
        metric = build_objective_metric(train, development)
        metered_lm = _metered_lm(lm, meter)
        optimizer = _construct_optimizer(config, optimizer_factory, metered_lm, metric)
        trainset = _trainset(train)
        valset = _trainset(development)
        student = _StudentProgram(config)
        tuned = _run_optimizer(
            optimizer,
            student,
            trainset,
            valset,
            config,
            meter,
            cancelled,
            context_lm=metered_lm,
        )
        instructions = tuned.instructions
        candidate = candidate_factory(instructions)
        if candidate.program_identity != config.program_identity:
            raise OptimizationError(OptimizationErrorCode.IDENTITY_MISMATCH)
        candidate_objective = _objective(
            candidate, development, config, manifest_digest, meter
        )
        comparison = compare_objectives(
            baseline_objective, candidate_objective, gate=config.gate
        )
        artifact = _artifact(
            config=config,
            manifest_digest=manifest_digest,
            train_digest=train_digest,
            development_digest=development_digest,
            instructions=instructions,
            meter=meter,
            baseline_objective=baseline_objective,
            candidate_objective=candidate_objective,
            comparison_digest=comparison.digest,
            disposition=CompilationDisposition.COMPLETED
            if comparison.improved
            else CompilationDisposition.NO_IMPROVEMENT,
        )
        meter.record_artifact()
        permit = EvaluationPermit(
            corpus_manifest_digest=manifest_digest,
            train_digest=train_digest,
            development_digest=development_digest,
            program_identity=config.program_identity,
            optimizer_digest=config.digest,
        )
        provider.issue_permit(permit)
        disposition = (
            CompilationDisposition.COMPLETED
            if comparison.improved
            else CompilationDisposition.NO_IMPROVEMENT
        )
        return CompilationResult(
            disposition=disposition,
            config_digest=config.digest,
            corpus_manifest_digest=manifest_digest,
            train_digest=train_digest,
            development_digest=development_digest,
            artifact=artifact,
            permit=permit,
            error_code=None,
        )
    except OptimizationError as exc:
        return _failure(exc.code, config)
    except (KeyboardInterrupt, SystemExit):
        return _failure(OptimizationErrorCode.CANCELLED, config)
    except dspy.utils.exceptions.AdapterParseError:
        return _failure(OptimizationErrorCode.MALFORMED_OUTPUT, config)
    except (TimeoutError, ConnectionError):
        return _failure(OptimizationErrorCode.PROVIDER_FAILURE, config)
    except Exception:  # noqa: BLE001 - optimizer failures resolve to a closed disposition
        if meter.exhausted:
            return _failure(OptimizationErrorCode.BUDGET_EXHAUSTED, config)
        return _failure(OptimizationErrorCode.OPTIMIZER_FAILURE, config)


def evaluate_held_out(
    provider: CorpusProvider,
    result: CompilationResult,
    *,
    baseline: CasePredictor,
    compiled: CasePredictor,
    config: OptimizerConfig,
) -> HeldOutComparison:
    """Explicit evaluation-only comparison against the sealed test split."""
    if not isinstance(result, CompilationResult) or result.permit is None:
        raise OptimizationError(OptimizationErrorCode.SEALED_TEST_ACCESS)
    if (
        result.config_digest != config.digest
        or result.corpus_manifest_digest != provider.manifest_digest
        or result.permit.program_identity != config.program_identity
        or result.permit.optimizer_digest != config.digest
    ):
        raise OptimizationError(OptimizationErrorCode.IDENTITY_MISMATCH)
    for predictor in (baseline, compiled):
        if predictor.program_identity != config.program_identity:
            raise OptimizationError(OptimizationErrorCode.IDENTITY_MISMATCH)
    test = provider.test(result.permit)
    manifest_digest = provider.manifest_digest
    baseline_objective = _score(
        baseline, test, config, manifest_digest, prompt_identity=baseline.prompt_identity
    )
    compiled_objective = _score(
        compiled, test, config, manifest_digest, prompt_identity=compiled.prompt_identity
    )
    comparison = compare_objectives(baseline_objective, compiled_objective, gate=config.gate)
    disposition = ComparisonDisposition(comparison.disposition.value)
    return HeldOutComparison(
        disposition=disposition,
        corpus_manifest_digest=manifest_digest,
        test_digest=test.digest,
        program_identity=config.program_identity,
        model_identity=config.model_identity,
        model_configuration_digest=config.model_configuration_digest,
        seed=config.seed,
        budget_digest=config.budget.digest,
        optimizer_digest=config.digest,
        baseline=baseline_objective.to_canonical(),
        compiled=compiled_objective.to_canonical(),
        comparison_digest=comparison.digest,
        reasons=comparison.reasons,
    )


def _construct_optimizer(
    config: OptimizerConfig,
    optimizer_factory: OptimizerFactory | None,
    lm: dspy.BaseLM | None,
    metric: Callable[[Any, Any, Any], float],
) -> Any:
    if optimizer_factory is not None:
        return optimizer_factory(config, metric=metric)
    if lm is None:
        raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
    return build_optimizer(config, metric=metric, lm=lm)


_METRIC_MAX_CASES: Final[int] = 4096
_VERDICT_VALUES: Final[frozenset[str]] = frozenset(verdict.value for verdict in CritiqueVerdict)


def _metered_lm(lm: dspy.BaseLM | None, meter: _BudgetMeter) -> dspy.BaseLM | None:
    if lm is None:
        return None
    return MeteredLanguageModel(lm, meter)


def _field(obj: Any, name: str, default: Any = None) -> Any:
    try:
        return obj[name]
    except (KeyError, TypeError):
        return getattr(obj, name, default)


def _as_bool(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "yes", "1"}
    return bool(value)


def _as_verdict(value: object) -> str:
    text = str(value).strip().lower()
    return text if text in _VERDICT_VALUES else ""


def advisory_prediction_metric(gold: Any, pred: Any, trace: Any = None) -> float:
    """Bounded advisory agreement between one prediction and its frozen advisory label.

    The metric reads only the two advisory output fields (usefulness and verdict) against the two
    frozen advisory labels of the same case. It never reads an oracle classification, a finding
    decision, an execution result, or a held-out record, and it returns a bounded float in
    ``[0, 1]`` carrying no model text. A missing or malformed prediction scores zero.
    """
    if gold is None or pred is None:
        return 0.0
    score = 0.0
    if _as_bool(_field(pred, "predicted_useful", False)) is _as_bool(
        _field(gold, "predicted_useful", False)
    ):
        score += 0.5
    gold_verdict = str(_field(gold, "verdict", "")).strip().lower()
    pred_verdict = _as_verdict(_field(pred, "verdict", ""))
    if pred_verdict and pred_verdict == gold_verdict:
        score += 0.5
    return score


def build_objective_metric(
    train: CorpusSplit, development: CorpusSplit
) -> Callable[[Any, Any, Any], float]:
    """Bind the DSPy metric to the frozen training and development advisory labels.

    The returned metric scores each candidate prediction against the advisory labels of the same
    case, so a candidate that reproduces more of the frozen usefulness and verdict judgements
    receives a strictly higher score. The metric is bounded, oracle-free, and test-split-free: it
    is constructed only from the two splits compilation is allowed to read.
    """
    for split in (train, development):
        if not split.cases or len(split.cases) > _METRIC_MAX_CASES:
            raise OptimizationError(OptimizationErrorCode.INCOMPLETE_PREDICTIONS)
    return advisory_prediction_metric


def _trainset(split: CorpusSplit) -> list[dspy.Example]:
    examples: list[dspy.Example] = []
    for case in split.cases:
        examples.append(
            dspy.Example(
                case_id=case.case_id,
                mechanism_digest=case.mechanism_digest,
                predicted_useful=case.proposal_label is ProposalLabel.USEFUL,
                verdict=case.critique_verdict.value,
            ).with_inputs("case_id", "mechanism_digest")
        )
    return examples


class _StudentProgram(dspy.Module):  # type: ignore[misc]
    """The optimizable DSPy program: the two advisory judgement signatures under one module.

    Each predictor exposes only the case identifier and mechanism digest as input and a single
    advisory output, so the metric can score a candidate without ever seeing an oracle label, an
    expected-review flag, or a held-out record.
    """

    def __init__(self, config: OptimizerConfig) -> None:
        super().__init__()
        self.designer = dspy.Predict(advisory_usefulness_signature())
        self.critic = dspy.Predict(advisory_verdict_signature())
        self.program_identity = config.program_identity

    def forward(self, case_id: str = "", mechanism_digest: str = "") -> dspy.Prediction:
        designer = self.designer(case_id=case_id, mechanism_digest=mechanism_digest)
        critic = self.critic(case_id=case_id, mechanism_digest=mechanism_digest)
        return dspy.Prediction(
            predicted_useful=_as_bool(_field(designer, "predicted_useful", False)),
            verdict=_as_verdict(_field(critic, "verdict", "")),
        )

    def instructions_text(self) -> str:
        designer_doc = str(self.designer.signature.instructions)
        critic_doc = str(self.critic.signature.instructions)
        return f"designer: {designer_doc}\ncritic: {critic_doc}"


@dataclass(frozen=True, slots=True)
class _TunedProgram:
    instructions: str
    prompt_identity: str


def _run_optimizer(
    optimizer: Any,
    student: _StudentProgram,
    trainset: Sequence[dspy.Example],
    valset: Sequence[dspy.Example],
    config: OptimizerConfig,
    meter: _BudgetMeter,
    cancelled: Callable[[], bool],
    context_lm: dspy.BaseLM | None = None,
) -> _TunedProgram:
    if cancelled():
        raise OptimizationError(OptimizationErrorCode.CANCELLED)
    if context_lm is None:
        context = dspy.context(adapter=dspy.JSONAdapter())
    else:
        context = dspy.context(lm=context_lm, adapter=dspy.JSONAdapter())
    with context:
        compiled = optimizer.compile(
            student,
            trainset=list(trainset),
            valset=list(valset),
            num_trials=config.budget.max_trials,
            max_bootstrapped_demos=config.budget.max_bootstrapped_demos,
            max_labeled_demos=config.budget.max_labeled_demos,
            seed=config.seed,
            minibatch=False,
            requires_permission_to_run=False,
            provide_traceback=False,
        )
    if cancelled():
        raise OptimizationError(OptimizationErrorCode.CANCELLED)
    meter.checkpoint()
    instructions = _instructions_of(compiled, student)
    return _TunedProgram(
        instructions=instructions,
        prompt_identity=canonical_digest({"instructions": instructions}),
    )


def _instructions_of(compiled: Any, student: _StudentProgram) -> str:
    """Read each optimized signature's instructions and compose one bounded document."""
    collected: dict[str, str] = {}
    for name in _PREDICTOR_NAMES:
        predictor = getattr(compiled, name, None)
        signature = getattr(predictor, "signature", None)
        if signature is None:
            signature = getattr(getattr(student, name), "signature", None)
        if signature is None:
            raise OptimizationError(OptimizationErrorCode.MALFORMED_OUTPUT)
        getattr(student, name).signature = signature
        collected[name] = str(signature.instructions)
    return compose_instructions(collected)


def compose_instructions(parts: Mapping[str, str]) -> str:
    """Validate and canonically compose the per-predictor optimized instructions."""
    if set(parts) != set(_PREDICTOR_NAMES):
        raise OptimizationError(OptimizationErrorCode.MALFORMED_OUTPUT)
    for name in _PREDICTOR_NAMES:
        instructions = parts[name]
        if not isinstance(instructions, str) or not 1 <= len(instructions) <= MAX_INSTRUCTION_CHARS:
            raise OptimizationError(OptimizationErrorCode.MALFORMED_OUTPUT)
        if any(ord(char) < 0x20 and char not in "\n\t" for char in instructions):
            raise OptimizationError(OptimizationErrorCode.MALFORMED_OUTPUT)
        if unsafe_instruction_text(instructions):
            raise OptimizationError(OptimizationErrorCode.MALFORMED_OUTPUT)
    composed = "\n".join(f"{name}: {parts[name]}" for name in _PREDICTOR_NAMES)
    if len(composed) > MAX_INSTRUCTION_CHARS:
        raise OptimizationError(OptimizationErrorCode.MALFORMED_OUTPUT)
    return composed


def _objective(
    predictor: CasePredictor,
    split: CorpusSplit,
    config: OptimizerConfig,
    manifest_digest: str,
    meter: _BudgetMeter,
) -> ObjectiveVector:
    meter.record_call(input_tokens=0, output_tokens=0)
    return _score(predictor, split, config, manifest_digest, prompt_identity=predictor.prompt_identity)


def _score(
    predictor: CasePredictor,
    split: CorpusSplit,
    config: OptimizerConfig,
    manifest_digest: str,
    *,
    prompt_identity: str,
) -> ObjectiveVector:
    predictions = predictor.predict(split)
    if not isinstance(predictions, tuple):
        raise OptimizationError(OptimizationErrorCode.INCOMPLETE_PREDICTIONS)
    expected = {case.case_id for case in split.cases}
    produced = {prediction.case_id for prediction in predictions}
    if produced != expected or len(predictions) != len(expected):
        raise OptimizationError(OptimizationErrorCode.INCOMPLETE_PREDICTIONS)
    try:
        record: ScoreRecord = score_split(
            split, predictions, corpus_manifest_digest=manifest_digest
        )
    except Exception as exc:
        raise OptimizationError(OptimizationErrorCode.INCOMPLETE_PREDICTIONS) from exc
    return ObjectiveVector.from_score_record(
        record,
        program_identity=predictor.program_identity,
        model_identity=config.model_identity,
        model_configuration_digest=config.model_configuration_digest,
        seed=config.seed,
        budget_digest=config.budget.digest,
    )


def _require_prediction_coverage(split: CorpusSplit) -> None:
    if not split.cases:
        raise OptimizationError(OptimizationErrorCode.INCOMPLETE_PREDICTIONS)


def _artifact(
    *,
    config: OptimizerConfig,
    manifest_digest: str,
    train_digest: str,
    development_digest: str,
    instructions: str,
    meter: _BudgetMeter,
    baseline_objective: ObjectiveVector,
    candidate_objective: ObjectiveVector,
    comparison_digest: str,
    disposition: CompilationDisposition,
) -> CompiledProgramArtifact:
    return CompiledProgramArtifact(
        version=ARTIFACT_VERSION,
        corpus_manifest_digest=manifest_digest,
        train_digest=train_digest,
        development_digest=development_digest,
        program_identity=config.program_identity,
        prompt_identity=canonical_digest({"instructions": instructions}),
        optimized_instructions=instructions,
        model_identity=config.model_identity,
        model_configuration_digest=config.model_configuration_digest,
        optimizer_digest=config.digest,
        optimizer_configuration=config.to_canonical(),
        seed=config.seed,
        budget_digest=config.budget.digest,
        budget_usage=config.budget.usage_document(meter.usage()),
        baseline_development=baseline_objective.to_canonical(),
        compiled_development=candidate_objective.to_canonical(),
        comparison_digest=comparison_digest,
        disposition=disposition,
    )


def _failure(code: OptimizationErrorCode, config: OptimizerConfig) -> CompilationResult:
    return CompilationResult(
        disposition=_DISPOSITIONS[code],
        config_digest=config.digest,
        corpus_manifest_digest=None,
        train_digest=None,
        development_digest=None,
        artifact=None,
        permit=None,
        error_code=code,
    )


_DISPOSITIONS: Final[dict[OptimizationErrorCode, CompilationDisposition]] = {
    OptimizationErrorCode.SEALED_TEST_ACCESS: CompilationDisposition.OPTIMIZER_FAILURE,
    OptimizationErrorCode.IDENTITY_MISMATCH: CompilationDisposition.OPTIMIZER_FAILURE,
    OptimizationErrorCode.INCOMPLETE_PREDICTIONS: CompilationDisposition.MALFORMED_OUTPUT,
    OptimizationErrorCode.BUDGET_EXHAUSTED: CompilationDisposition.BUDGET_EXHAUSTED,
    OptimizationErrorCode.CANCELLED: CompilationDisposition.CANCELLED,
    OptimizationErrorCode.PROVIDER_FAILURE: CompilationDisposition.PROVIDER_FAILURE,
    OptimizationErrorCode.MALFORMED_OUTPUT: CompilationDisposition.MALFORMED_OUTPUT,
    OptimizationErrorCode.OPTIMIZER_FAILURE: CompilationDisposition.OPTIMIZER_FAILURE,
    OptimizationErrorCode.INVALID_CONFIGURATION: CompilationDisposition.OPTIMIZER_FAILURE,
    OptimizationErrorCode.UNKNOWN_MEMBER: CompilationDisposition.MALFORMED_OUTPUT,
    OptimizationErrorCode.UNSAFE_ARTIFACT: CompilationDisposition.MALFORMED_OUTPUT,
}


def canonical_bytes_of(document: Mapping[str, Any]) -> bytes:
    from adversarial_testing.campaign.models import canonical_bytes

    return canonical_bytes(dict(document))


_UNSAFE_PATTERNS: Final[tuple[str, ...]] = (
    "://",
    "api_key",
    "api-key",
    "apikey",
    "secret_key",
    "password",
    "bearer ",
    "sk-",
    "/home/",
    "/Users/",
    "/etc/",
    "/usr/",
    "/var/",
    "/root/",
    "/private/",
    "c:\\",
)


def unsafe_instruction_text(text: str) -> bool:
    """True when retained model text carries a path, URL, or credential marker."""
    lowered = text.lower()
    return any(marker in lowered for marker in _UNSAFE_PATTERNS)


def _bounded_identity(value: object, label: str) -> str:
    if not isinstance(value, str):
        raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION)
    try:
        require_identifier(value, label)
    except ValueError as exc:
        raise OptimizationError(OptimizationErrorCode.INVALID_CONFIGURATION) from exc
    return value
