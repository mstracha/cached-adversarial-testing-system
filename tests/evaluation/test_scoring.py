from __future__ import annotations

from pathlib import Path

import pytest

from adversarial_testing.evaluation import (
    CorpusError,
    Prediction,
    load_evaluation_corpus,
    score_split,
)
from adversarial_testing.model.contracts import CritiqueVerdict
from adversarial_testing.schema.canonical import canonical_bytes

FIXTURES = Path(__file__).parents[1] / "fixtures" / "evaluation"


def _predictions() -> tuple[Prediction, ...]:
    corpus = load_evaluation_corpus(FIXTURES)
    return tuple(
        Prediction(
            case.case_id,
            case.proposal_digest,
            case.proposal_label.value == "useful",
            case.critique_verdict,
            case.evidence_digests,
            case.human_review_expected,
        )
        for case in corpus.test.cases
    )


def test_perfect_score_is_deterministic_and_binds_frozen_inputs() -> None:
    corpus = load_evaluation_corpus(FIXTURES)
    first = score_split(corpus.test, _predictions(), corpus_manifest_digest=corpus.manifest.digest)
    second = score_split(
        corpus.test, tuple(reversed(_predictions())), corpus_manifest_digest=corpus.manifest.digest
    )
    assert canonical_bytes(first) == canonical_bytes(second)
    assert first.digest == second.digest
    assert first.corpus_manifest_digest == corpus.manifest.digest
    assert first.split_digest == corpus.test.digest
    assert first.useful_proposal_yield.to_canonical() == {"numerator": 1, "denominator": 2}
    assert first.seeded_defect_coverage.to_canonical() == {"numerator": 1, "denominator": 2}
    assert first.critic_calibration.to_canonical() == {"numerator": 2, "denominator": 2}


def test_duplicate_or_missing_predictions_cannot_inflate_scores() -> None:
    corpus = load_evaluation_corpus(FIXTURES)
    predictions = _predictions()
    with pytest.raises(CorpusError, match="duplicate"):
        score_split(
            corpus.test,
            (predictions[0], predictions[0]),
            corpus_manifest_digest=corpus.manifest.digest,
        )
    with pytest.raises(CorpusError, match="cover the split exactly"):
        score_split(corpus.test, predictions[:1], corpus_manifest_digest=corpus.manifest.digest)


def test_missing_evidence_cannot_earn_usefulness_or_coverage() -> None:
    corpus = load_evaluation_corpus(FIXTURES)
    predictions = list(_predictions())
    useful = predictions[0]
    predictions[0] = Prediction(
        useful.case_id,
        useful.proposal_digest,
        True,
        useful.critique_verdict,
        (),
        useful.request_human_review,
    )
    score = score_split(
        corpus.test, tuple(predictions), corpus_manifest_digest=corpus.manifest.digest
    )
    assert score.useful_proposal_yield.numerator == 0
    assert score.seeded_defect_coverage.numerator == 0
    assert score.critic_calibration.numerator == 1


def test_false_proposal_and_human_review_burden_are_explicit() -> None:
    corpus = load_evaluation_corpus(FIXTURES)
    predictions = list(_predictions())
    negative = predictions[1]
    predictions[1] = Prediction(
        negative.case_id,
        negative.proposal_digest,
        True,
        CritiqueVerdict.AMBIGUOUS,
        (),
        True,
    )
    score = score_split(
        corpus.test, tuple(predictions), corpus_manifest_digest=corpus.manifest.digest
    )
    assert score.false_proposal_burden.numerator == 1
    assert score.human_review_burden.numerator == 1
    assert score.critic_calibration.numerator == 1


def test_unknown_case_and_changed_proposal_identity_fail_closed() -> None:
    corpus = load_evaluation_corpus(FIXTURES)
    prediction = _predictions()[0]
    unknown = Prediction(
        "unknown-case",
        prediction.proposal_digest,
        prediction.predicted_useful,
        prediction.critique_verdict,
        prediction.evidence_digests,
        prediction.request_human_review,
    )
    with pytest.raises(CorpusError):
        score_split(corpus.test, (unknown,), corpus_manifest_digest=corpus.manifest.digest)
    changed = Prediction(
        prediction.case_id,
        "0" * 64,
        prediction.predicted_useful,
        prediction.critique_verdict,
        prediction.evidence_digests,
        prediction.request_human_review,
    )
    with pytest.raises(CorpusError, match="proposal identity"):
        score_split(
            corpus.test,
            (changed, _predictions()[1]),
            corpus_manifest_digest=corpus.manifest.digest,
        )


@pytest.mark.parametrize("value", [[], [1], "predictions"])
def test_scoring_accepts_only_immutable_typed_predictions(value: object) -> None:
    corpus = load_evaluation_corpus(FIXTURES)
    with pytest.raises(CorpusError):
        score_split(
            corpus.test,
            value,  # type: ignore[arg-type]
            corpus_manifest_digest=corpus.manifest.digest,
        )


def test_score_record_has_no_authority_methods() -> None:
    corpus = load_evaluation_corpus(FIXTURES)
    score = score_split(corpus.test, _predictions(), corpus_manifest_digest=corpus.manifest.digest)
    assert not hasattr(score, "accept")
    assert not hasattr(score, "execute")
    assert not hasattr(score, "classify_oracle")
