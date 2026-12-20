"""Deterministic integer-vector objective for advisory program optimization.

The objective is a closed vector of exact rational metrics. It is derived only from advisory
proposal and critique predictions scored against frozen corpus labels; it never reads oracle
classification, finding acceptance, execution, or executor selection, so oracle truth cannot be
optimized directly. Comparisons are conservative: an identity mismatch, a missing denominator, a
tie, or any regression is never reported as an improvement.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum
from typing import Any, Final

from adversarial_testing.campaign.models import canonical_digest
from adversarial_testing.evaluation.scoring import Metric, ScoreRecord

__all__ = [
    "MAX_METRIC_DENOMINATOR",
    "ComparisonOutcome",
    "ImprovementDisposition",
    "ImprovementGate",
    "ObjectiveError",
    "ObjectiveVector",
    "compare_objectives",
]

MAX_METRIC_DENOMINATOR: Final[int] = 1_048_576

METRIC_ORDER: Final[tuple[str, ...]] = (
    "useful_proposal_yield",
    "seeded_mechanism_coverage",
    "critic_calibration",
    "false_proposal_burden",
    "human_review_burden",
)
_MAXIMIZED: Final[frozenset[str]] = frozenset(
    {"useful_proposal_yield", "seeded_mechanism_coverage", "critic_calibration"}
)


class ObjectiveError(ValueError):
    """The objective vector or gate is malformed, unbounded, or not comparable."""


class ImprovementDisposition(str, Enum):
    """The closed set of comparison outcomes between two objective vectors."""

    IMPROVED = "improved"
    TIED = "tied"
    REGRESSED = "regressed"
    INSUFFICIENT = "insufficient"
    NOT_COMPARABLE = "not_comparable"


def _metric(value: object, label: str) -> Metric:
    if not isinstance(value, Metric):
        raise ObjectiveError(f"{label} must be a Metric")
    numerator = value.numerator
    denominator = value.denominator
    for integer, name in ((numerator, f"{label}.numerator"), (denominator, f"{label}.denominator")):
        if isinstance(integer, bool) or not isinstance(integer, int):
            raise ObjectiveError(f"{name} must be an integer")
    if not 1 <= denominator <= MAX_METRIC_DENOMINATOR:
        raise ObjectiveError(f"{label}.denominator must be in 1..{MAX_METRIC_DENOMINATOR}")
    if not 0 <= numerator <= denominator:
        raise ObjectiveError(f"{label}.numerator must be in 0..denominator")
    return Metric(numerator, denominator)


@dataclass(frozen=True, slots=True)
class ObjectiveVector:
    """Exact integer numerators and denominators for the five advisory dimensions."""

    corpus_manifest_digest: str
    split_digest: str
    split: str
    program_identity: str
    model_identity: str
    model_configuration_digest: str
    seed: int
    budget_digest: str
    useful_proposal_yield: Metric
    seeded_mechanism_coverage: Metric
    critic_calibration: Metric
    false_proposal_burden: Metric
    human_review_burden: Metric

    def __post_init__(self) -> None:
        for value, label in (
            (self.corpus_manifest_digest, "corpus_manifest_digest"),
            (self.split_digest, "split_digest"),
            (self.model_configuration_digest, "model_configuration_digest"),
            (self.budget_digest, "budget_digest"),
        ):
            _digest(value, label)
        for value, label in (
            (self.program_identity, "program_identity"),
            (self.model_identity, "model_identity"),
            (self.split, "split"),
        ):
            _identifier(value, label)
        if isinstance(self.seed, bool) or not isinstance(self.seed, int) or not 0 <= self.seed < 2**64:
            raise ObjectiveError("seed must fit an unsigned 64-bit integer")
        for name in METRIC_ORDER:
            _metric(getattr(self, name), name)
        case_count = self.useful_proposal_yield.denominator
        for name in ("critic_calibration", "false_proposal_burden", "human_review_burden"):
            if getattr(self, name).denominator != case_count:
                raise ObjectiveError(f"{name} must use the split case count as its denominator")

    @classmethod
    def from_score_record(
        cls,
        record: ScoreRecord,
        *,
        program_identity: str,
        model_identity: str,
        model_configuration_digest: str,
        seed: int,
        budget_digest: str,
    ) -> ObjectiveVector:
        """Project a frozen score record onto the objective vector.

        Only advisory score fields are read. Oracle classification, finding acceptance, and
        execution authority have no representation here by construction.
        """
        if not isinstance(record, ScoreRecord):
            raise ObjectiveError("score record is required")
        return cls(
            corpus_manifest_digest=record.corpus_manifest_digest,
            split_digest=record.split_digest,
            split=record.split,
            program_identity=program_identity,
            model_identity=model_identity,
            model_configuration_digest=model_configuration_digest,
            seed=seed,
            budget_digest=budget_digest,
            useful_proposal_yield=record.useful_proposal_yield,
            seeded_mechanism_coverage=record.seeded_defect_coverage,
            critic_calibration=record.critic_calibration,
            false_proposal_burden=record.false_proposal_burden,
            human_review_burden=record.human_review_burden,
        )

    def metrics(self) -> dict[str, Metric]:
        return {name: getattr(self, name) for name in METRIC_ORDER}

    def identities(self) -> dict[str, Any]:
        return {
            "corpus_manifest_digest": self.corpus_manifest_digest,
            "split_digest": self.split_digest,
            "split": self.split,
            "model_identity": self.model_identity,
            "model_configuration_digest": self.model_configuration_digest,
            "seed": self.seed,
            "budget_digest": self.budget_digest,
        }

    def comparable(self, other: ObjectiveVector) -> bool:
        """Two vectors are comparable only under identical corpus, split, model, seed, budget."""
        return self.identities() == other.identities()

    def to_canonical(self) -> dict[str, Any]:
        document: dict[str, Any] = dict(self.identities())
        document["program_identity"] = self.program_identity
        for name in METRIC_ORDER:
            document[name] = getattr(self, name).to_canonical()
        return document

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    def rank_key(self) -> tuple[int, ...]:
        """Deterministic cross-multiplication ordering key; larger is better on every axis."""
        key: list[int] = []
        for name in METRIC_ORDER:
            metric = getattr(self, name)
            signed = metric.numerator if name in _MAXIMIZED else -metric.numerator
            key.append(signed)
        key.append(0)
        return tuple(key)

    def scalar_projection(self) -> float:
        """Bounded projection used only to steer the optimizer's internal search.

        The reported and gated objective is always the vector; this projection is a total
        preorder consistent with ``rank_key`` and carries no oracle information.
        """
        total = self.useful_proposal_yield.denominator
        if total <= 0:
            raise ObjectiveError("objective denominator must be positive")
        weighted = (
            3 * self.useful_proposal_yield.numerator
            + 2 * self.seeded_mechanism_coverage.numerator
            + 2 * self.critic_calibration.numerator
            - 2 * self.false_proposal_burden.numerator
            - 1 * self.human_review_burden.numerator
        )
        scaled = weighted / (8 * total)
        return min(1.0, max(0.0, 0.5 + scaled / 2))


@dataclass(frozen=True, slots=True)
class ImprovementGate:
    """Conservative deterministic improvement thresholds expressed in exact integers.

    ``minimum_gain`` is the minimum total numerator gain across the maximized dimensions,
    ``maximum_regression`` is the largest tolerated numerator regression on any single axis, and
    ``maximum_review_burden_growth`` caps human-review growth specifically.
    """

    minimum_gain: int = 1
    maximum_regression: int = 0
    maximum_review_burden_growth: int = 0

    def __post_init__(self) -> None:
        for name in ("minimum_gain", "maximum_regression", "maximum_review_burden_growth"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ObjectiveError(f"{name} must be a non-negative integer")
        if self.minimum_gain < 1:
            raise ObjectiveError("minimum_gain must be at least one")

    def to_canonical(self) -> dict[str, int]:
        return {
            "minimum_gain": self.minimum_gain,
            "maximum_regression": self.maximum_regression,
            "maximum_review_burden_growth": self.maximum_review_burden_growth,
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


@dataclass(frozen=True, slots=True)
class ComparisonOutcome:
    """The closed result of comparing a candidate objective against a baseline objective."""

    disposition: ImprovementDisposition
    baseline_digest: str
    candidate_digest: str
    gate_digest: str
    numerator_gains: tuple[tuple[str, int], ...]
    reasons: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.disposition, ImprovementDisposition):
            raise ObjectiveError("disposition is unknown")
        if self.disposition is ImprovementDisposition.IMPROVED and not self.reasons:
            raise ObjectiveError("an improvement claim requires its supporting reasons")

    @property
    def improved(self) -> bool:
        return self.disposition is ImprovementDisposition.IMPROVED

    def to_canonical(self) -> dict[str, Any]:
        return {
            "disposition": self.disposition.value,
            "baseline_digest": self.baseline_digest,
            "candidate_digest": self.candidate_digest,
            "gate_digest": self.gate_digest,
            "numerator_gains": [[name, gain] for name, gain in self.numerator_gains],
            "reasons": list(self.reasons),
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


def compare_objectives(
    baseline: ObjectiveVector,
    candidate: ObjectiveVector,
    *,
    gate: ImprovementGate | None = None,
) -> ComparisonOutcome:
    """Compare two vectors with deterministic tie-breaking and conservative gating."""
    if gate is None:
        gate = ImprovementGate()
    if not isinstance(baseline, ObjectiveVector) or not isinstance(candidate, ObjectiveVector):
        raise ObjectiveError("both operands must be objective vectors")
    gains = tuple(
        (
            name,
            _gain(baseline.metrics()[name], candidate.metrics()[name]),
        )
        for name in METRIC_ORDER
    )
    if not baseline.comparable(candidate):
        return ComparisonOutcome(
            disposition=ImprovementDisposition.NOT_COMPARABLE,
            baseline_digest=baseline.digest,
            candidate_digest=candidate.digest,
            gate_digest=gate.digest,
            numerator_gains=gains,
            reasons=("identity_mismatch",),
        )
    gain_map = dict(gains)
    reasons: list[str] = []
    maximized_gain = 0
    for name in METRIC_ORDER:
        gain = gain_map[name]
        if name in _MAXIMIZED:
            maximized_gain += gain
            if gain < -gate.maximum_regression:
                reasons.append(f"regression:{name}")
        else:
            limit = (
                gate.maximum_review_burden_growth
                if name == "human_review_burden"
                else gate.maximum_regression
            )
            if gain > limit:
                reasons.append(f"regression:{name}")
    if reasons:
        return ComparisonOutcome(
            disposition=ImprovementDisposition.REGRESSED,
            baseline_digest=baseline.digest,
            candidate_digest=candidate.digest,
            gate_digest=gate.digest,
            numerator_gains=gains,
            reasons=tuple(sorted(reasons)),
        )
    if maximized_gain < gate.minimum_gain:
        tied = all(gain_map[name] == 0 for name in METRIC_ORDER)
        return ComparisonOutcome(
            disposition=ImprovementDisposition.TIED if tied else ImprovementDisposition.INSUFFICIENT,
            baseline_digest=baseline.digest,
            candidate_digest=candidate.digest,
            gate_digest=gate.digest,
            numerator_gains=gains,
            reasons=("exact_tie",) if tied else ("below_minimum_gain",),
        )
    if baseline.rank_key() == candidate.rank_key():
        return ComparisonOutcome(
            disposition=ImprovementDisposition.TIED,
            baseline_digest=baseline.digest,
            candidate_digest=candidate.digest,
            gate_digest=gate.digest,
            numerator_gains=gains,
            reasons=("exact_tie",),
        )
    reasons.append(f"minimum_gain:{gate.minimum_gain}")
    return ComparisonOutcome(
        disposition=ImprovementDisposition.IMPROVED,
        baseline_digest=baseline.digest,
        candidate_digest=candidate.digest,
        gate_digest=gate.digest,
        numerator_gains=gains,
        reasons=tuple(reasons),
    )


def _gain(baseline: Metric, candidate: Metric) -> int:
    """Exact numerator gain after scaling both ratios onto a common denominator."""
    if baseline.denominator != candidate.denominator:
        scale_base = candidate.denominator
        scale_candidate = baseline.denominator
        return candidate.numerator * scale_candidate - baseline.numerator * scale_base
    return candidate.numerator - baseline.numerator


def _digest(value: object, label: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(
        char not in "0123456789abcdef" for char in value
    ):
        raise ObjectiveError(f"{label} must be 64 lowercase hex characters")
    return value


def _identifier(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 128
        or any(char in value for char in "\r\n\0")
    ):
        raise ObjectiveError(f"{label} must be a bounded identifier")
    if value.startswith("/") or "://" in value:
        raise ObjectiveError(f"{label} must not be an absolute path or URL")
    return value


def is_finite(value: object) -> bool:
    """Guard used by callers that receive optimizer-provided floats."""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))
