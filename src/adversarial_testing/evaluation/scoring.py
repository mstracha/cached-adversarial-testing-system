"""Deterministic, bounded scoring of advisory proposal and critique output."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from adversarial_testing.campaign.models import require_digest, require_identifier
from adversarial_testing.model.contracts import CritiqueVerdict
from adversarial_testing.schema.canonical import canonical_digest

from .corpus import CorpusError, CorpusSplit, ProposalLabel


@dataclass(frozen=True, slots=True)
class Prediction:
    case_id: str
    proposal_digest: str
    predicted_useful: bool
    critique_verdict: CritiqueVerdict
    evidence_digests: tuple[str, ...]
    request_human_review: bool

    def __post_init__(self) -> None:
        try:
            require_identifier(self.case_id, "case_id")
            require_digest(self.proposal_digest, "proposal_digest")
        except (TypeError, ValueError) as exc:
            raise CorpusError(str(exc)) from exc
        if not isinstance(self.predicted_useful, bool):
            raise CorpusError("predicted_useful must be boolean")
        if not isinstance(self.critique_verdict, CritiqueVerdict):
            raise CorpusError("critique_verdict is unknown")
        evidence = tuple(self.evidence_digests)
        if len(evidence) > 64 or len(set(evidence)) != len(evidence):
            raise CorpusError("prediction evidence is unbounded or duplicated")
        try:
            for digest in evidence:
                require_digest(digest, "evidence_digest")
        except (TypeError, ValueError) as exc:
            raise CorpusError(str(exc)) from exc
        object.__setattr__(self, "evidence_digests", evidence)
        if not isinstance(self.request_human_review, bool):
            raise CorpusError("request_human_review must be boolean")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "proposal_digest": self.proposal_digest,
            "predicted_useful": self.predicted_useful,
            "critique_verdict": self.critique_verdict.value,
            "evidence_digests": list(self.evidence_digests),
            "request_human_review": self.request_human_review,
        }


@dataclass(frozen=True, slots=True)
class Metric:
    numerator: int
    denominator: int

    def to_canonical(self) -> dict[str, int]:
        return {"numerator": self.numerator, "denominator": self.denominator}


@dataclass(frozen=True, slots=True)
class ScoreRecord:
    corpus_manifest_digest: str
    split_digest: str
    split: str
    case_count: int
    useful_proposal_yield: Metric
    seeded_defect_coverage: Metric
    false_proposal_burden: Metric
    critic_calibration: Metric
    human_review_burden: Metric

    def to_canonical(self) -> dict[str, Any]:
        return {
            "corpus_manifest_digest": self.corpus_manifest_digest,
            "split_digest": self.split_digest,
            "split": self.split,
            "case_count": self.case_count,
            "useful_proposal_yield": self.useful_proposal_yield.to_canonical(),
            "seeded_defect_coverage": self.seeded_defect_coverage.to_canonical(),
            "false_proposal_burden": self.false_proposal_burden.to_canonical(),
            "critic_calibration": self.critic_calibration.to_canonical(),
            "human_review_burden": self.human_review_burden.to_canonical(),
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


def score_split(
    split: CorpusSplit,
    predictions: tuple[Prediction, ...],
    *,
    corpus_manifest_digest: str,
) -> ScoreRecord:
    """Score exactly one advisory prediction per frozen case."""
    try:
        require_digest(corpus_manifest_digest, "corpus_manifest_digest")
    except (TypeError, ValueError) as exc:
        raise CorpusError(str(exc)) from exc
    if not isinstance(predictions, tuple):
        raise CorpusError("predictions must be an immutable tuple")
    by_id: dict[str, Prediction] = {}
    for prediction in predictions:
        if not isinstance(prediction, Prediction):
            raise CorpusError("predictions contain an unsupported value")
        if prediction.case_id in by_id:
            raise CorpusError("duplicate prediction case_id")
        by_id[prediction.case_id] = prediction
    expected_ids = {case.case_id for case in split.cases}
    if set(by_id) != expected_ids:
        raise CorpusError("predictions must cover the split exactly")

    useful_correct = 0
    covered_mechanisms: set[str] = set()
    false_positive = 0
    critic_correct = 0
    human_review = 0
    mechanisms = {case.mechanism_digest for case in split.cases}
    for case in split.cases:
        prediction = by_id[case.case_id]
        if prediction.proposal_digest != case.proposal_digest:
            raise CorpusError("prediction proposal identity differs from the frozen case")
        evidence_exact = prediction.evidence_digests == case.evidence_digests
        expected_useful = case.proposal_label is ProposalLabel.USEFUL
        if prediction.predicted_useful and expected_useful and evidence_exact:
            useful_correct += 1
            covered_mechanisms.add(case.mechanism_digest)
        if prediction.predicted_useful and not expected_useful:
            false_positive += 1
        if prediction.critique_verdict is case.critique_verdict and evidence_exact:
            critic_correct += 1
        if prediction.request_human_review:
            human_review += 1

    total = len(split.cases)
    return ScoreRecord(
        corpus_manifest_digest,
        split.digest,
        split.name,
        total,
        Metric(useful_correct, total),
        Metric(len(covered_mechanisms), len(mechanisms)),
        Metric(false_positive, total),
        Metric(critic_correct, total),
        Metric(human_review, total),
    )
