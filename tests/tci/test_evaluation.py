"""Closed-record tests for advisory TCI selection metrics."""

from __future__ import annotations

from dataclasses import replace

import pytest

from adversarial_testing.campaign.models import canonical_bytes, canonical_digest
from adversarial_testing.tci.evaluation import (
    MAX_EVALUATION_TRIALS,
    EvaluationTrial,
    Metric,
    RegisteredProperty,
    TCIEvaluationError,
    TCIEvaluationReport,
    evaluate_admission_trials,
)
from adversarial_testing.tci.planning import AdmissionRejectionCode


def digest(label: str) -> str:
    return canonical_digest({"label": label})


def registered() -> tuple[RegisteredProperty, ...]:
    return (
        RegisteredProperty("tci-normal-completion", "tci.normal_completion"),
        RegisteredProperty("tci-sender-minimum-boundary", "tci.sender_interval"),
        RegisteredProperty("tci-position-out-of-range", "tci.position_range"),
    )


def admitted(label: str, scenario: str, property_id: str) -> EvaluationTrial:
    return EvaluationTrial(
        selection_digest=digest(f"selection-{label}"),
        scenario_id=scenario,
        property_id=property_id,
        admission_record_digest=digest(f"admission-{label}"),
    )


def rejected(label: str, *, with_identity: bool = True) -> EvaluationTrial:
    return EvaluationTrial(
        selection_digest=digest(f"selection-{label}"),
        scenario_id="tci-unknown" if with_identity else None,
        property_id="tci.unknown" if with_identity else None,
        rejection_code=AdmissionRejectionCode.SCENARIO_NOT_REGISTERED,
    )


def test_exact_integer_metrics_cover_all_five_dimensions() -> None:
    first = admitted("one", "tci-normal-completion", "tci.normal_completion")
    duplicate = replace(first, selection_digest=digest("duplicate"))
    second = admitted("two", "tci-sender-minimum-boundary", "tci.sender_interval")
    report = evaluate_admission_trials((first, duplicate, second, rejected("bad")), registered())
    assert report.admission_yield == Metric(3, 4)
    assert report.registered_property_coverage == Metric(2, 3)
    assert report.invalid_selection_burden == Metric(1, 4)
    assert report.duplicate_burden == Metric(1, 4)
    assert report.human_review_burden == Metric(2, 4)


def test_ordering_and_repeated_evaluation_are_byte_identical() -> None:
    trials = (
        admitted("one", "tci-normal-completion", "tci.normal_completion"),
        rejected("bad", with_identity=False),
    )
    first = evaluate_admission_trials(trials, registered())
    second = evaluate_admission_trials(tuple(reversed(trials)), tuple(reversed(registered())))
    assert first == second
    assert canonical_bytes(first.to_canonical()) == canonical_bytes(second.to_canonical())
    assert first.digest == second.digest


def test_report_and_trial_have_closed_canonical_round_trips() -> None:
    trial = admitted("one", "tci-normal-completion", "tci.normal_completion")
    rebuilt_trial = EvaluationTrial.from_mapping(trial.to_canonical())
    assert rebuilt_trial == trial
    report = evaluate_admission_trials((trial,), registered())
    rebuilt_report = TCIEvaluationReport.from_mapping(report.to_canonical())
    assert rebuilt_report == report
    assert rebuilt_report.digest == report.digest


def test_rejected_trials_cover_malformed_and_registered_selection_failures() -> None:
    malformed = EvaluationTrial(
        selection_digest=digest("malformed"),
        scenario_id=None,
        property_id=None,
        rejection_code=AdmissionRejectionCode.SELECTION_INVALID,
    )
    report = evaluate_admission_trials((malformed, rejected("unknown")), registered())
    assert report.admission_yield == Metric(0, 2)
    assert report.invalid_selection_burden == Metric(2, 2)
    assert report.registered_property_coverage == Metric(0, 3)
    assert report.human_review_burden == Metric(0, 2)


@pytest.mark.parametrize(
    "trial",
    [
        EvaluationTrial(
            digest("rejected"),
            None,
            None,
            rejection_code=AdmissionRejectionCode.SELECTION_INVALID,
        ),
        EvaluationTrial(
            digest("known-rejected"),
            "tci-unknown",
            "tci.unknown",
            rejection_code=AdmissionRejectionCode.SCENARIO_NOT_REGISTERED,
        ),
    ],
)
def test_rejection_records_never_require_raw_rejected_values(trial: EvaluationTrial) -> None:
    document = trial.to_canonical()
    assert set(document) == {
        "selection_digest",
        "scenario_id",
        "property_id",
        "admission_record_digest",
        "rejection_code",
    }
    assert "model_text" not in document and "execution" not in document


def test_unknown_fields_codes_and_inconsistent_outcomes_fail_closed() -> None:
    value = rejected("bad").to_canonical()
    value["oracle_result"] = "forbidden"
    with pytest.raises(TCIEvaluationError, match="closed contract"):
        EvaluationTrial.from_mapping(value)
    value = rejected("bad").to_canonical()
    value["rejection_code"] = "unknown"
    with pytest.raises(TCIEvaluationError, match="unknown rejection"):
        EvaluationTrial.from_mapping(value)
    with pytest.raises(TCIEvaluationError, match="exactly one"):
        EvaluationTrial(digest("bad"), None, None)
    with pytest.raises(TCIEvaluationError, match="exactly one"):
        EvaluationTrial(
            digest("bad"),
            "scenario",
            "property",
            digest("admission"),
            AdmissionRejectionCode.SELECTION_INVALID,
        )


def test_bounds_types_and_duplicate_universe_are_rejected() -> None:
    trial = admitted("one", "tci-normal-completion", "tci.normal_completion")
    with pytest.raises(TCIEvaluationError, match="bound"):
        evaluate_admission_trials((), registered())
    with pytest.raises(TCIEvaluationError, match="bound"):
        evaluate_admission_trials((trial,) * (MAX_EVALUATION_TRIALS + 1), registered())
    with pytest.raises(TypeError, match="invalid member"):
        evaluate_admission_trials((object(),), registered())  # type: ignore[arg-type]
    with pytest.raises(TCIEvaluationError, match="duplicate"):
        evaluate_admission_trials((trial,), registered() + (registered()[0],))
    with pytest.raises((TypeError, ValueError)):
        Metric(True, 1)


def test_admitted_pair_must_be_in_the_registered_universe() -> None:
    trial = admitted("outside", "tci-unknown", "tci.unknown")
    with pytest.raises(TCIEvaluationError, match="outside"):
        evaluate_admission_trials((trial,), registered())


def test_report_rejects_tampered_counts_and_denominators() -> None:
    report = evaluate_admission_trials(
        (admitted("one", "tci-normal-completion", "tci.normal_completion"),),
        registered(),
    )
    with pytest.raises(TCIEvaluationError, match="denominator"):
        replace(report, admission_yield=Metric(1, 2))
    with pytest.raises(TCIEvaluationError, match="trial_count"):
        replace(report, trial_count=0)
