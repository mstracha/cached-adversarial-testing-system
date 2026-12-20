"""Closed deterministic metrics for advisory TCI scenario selections."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from adversarial_testing.campaign.models import (
    canonical_bytes,
    canonical_digest,
    require_digest,
    require_identifier,
    require_uint64,
)
from adversarial_testing.tci.planning import AdmissionRejectionCode

EVALUATION_VERSION: Final[str] = "1.0"
MAX_EVALUATION_TRIALS: Final[int] = 256
MAX_REGISTERED_PROPERTIES: Final[int] = 256


class TCIEvaluationError(ValueError):
    """Evaluation input is malformed, inconsistent, or outside its bounds."""


@dataclass(frozen=True, slots=True)
class Metric:
    numerator: int
    denominator: int

    def __post_init__(self) -> None:
        require_uint64(self.numerator, "metric numerator")
        require_uint64(self.denominator, "metric denominator")
        if self.denominator == 0 or self.numerator > self.denominator:
            raise TCIEvaluationError("metric values are inconsistent")

    def to_canonical(self) -> dict[str, int]:
        return {"numerator": self.numerator, "denominator": self.denominator}

    @classmethod
    def from_mapping(cls, value: object) -> Metric:
        return cls(**_closed(value, {"numerator", "denominator"}, "metric"))


@dataclass(frozen=True, slots=True)
class RegisteredProperty:
    scenario_id: str
    property_id: str

    def __post_init__(self) -> None:
        require_identifier(self.scenario_id, "scenario_id")
        require_identifier(self.property_id, "property_id")

    def to_canonical(self) -> dict[str, str]:
        return {"scenario_id": self.scenario_id, "property_id": self.property_id}

    @classmethod
    def from_mapping(cls, value: object) -> RegisteredProperty:
        return cls(**_closed(value, {"scenario_id", "property_id"}, "registered property"))


@dataclass(frozen=True, slots=True)
class EvaluationTrial:
    """One bounded selection outcome without model text or execution evidence."""

    selection_digest: str
    scenario_id: str | None
    property_id: str | None
    admission_record_digest: str | None = None
    rejection_code: AdmissionRejectionCode | None = None

    def __post_init__(self) -> None:
        require_digest(self.selection_digest, "selection_digest")
        if (self.scenario_id is None) != (self.property_id is None):
            raise TCIEvaluationError("selection identity must be complete or absent")
        if self.scenario_id is not None:
            require_identifier(self.scenario_id, "scenario_id")
            require_identifier(self.property_id, "property_id")
        if (self.admission_record_digest is None) == (self.rejection_code is None):
            raise TCIEvaluationError("trial must have exactly one outcome")
        if self.admission_record_digest is not None:
            require_digest(self.admission_record_digest, "admission_record_digest")
            if self.scenario_id is None:
                raise TCIEvaluationError("admitted trial requires a selection identity")
        if self.rejection_code is not None and not isinstance(
            self.rejection_code, AdmissionRejectionCode
        ):
            raise TypeError("rejection_code must be AdmissionRejectionCode")

    @property
    def admitted(self) -> bool:
        return self.admission_record_digest is not None

    def to_canonical(self) -> dict[str, object]:
        return {
            "selection_digest": self.selection_digest,
            "scenario_id": self.scenario_id,
            "property_id": self.property_id,
            "admission_record_digest": self.admission_record_digest,
            "rejection_code": self.rejection_code.value if self.rejection_code else None,
        }

    @classmethod
    def from_mapping(cls, value: object) -> EvaluationTrial:
        data = _closed(
            value,
            {
                "selection_digest",
                "scenario_id",
                "property_id",
                "admission_record_digest",
                "rejection_code",
            },
            "evaluation trial",
        )
        rejection = data.pop("rejection_code")
        try:
            rejection_code = None if rejection is None else AdmissionRejectionCode(rejection)
        except (TypeError, ValueError) as exc:
            raise TCIEvaluationError("trial has an unknown rejection code") from exc
        return cls(rejection_code=rejection_code, **data)


@dataclass(frozen=True, slots=True)
class TCIEvaluationReport:
    version: str
    registered_properties_digest: str
    trials_digest: str
    trial_count: int
    registered_property_count: int
    admission_yield: Metric
    registered_property_coverage: Metric
    invalid_selection_burden: Metric
    duplicate_burden: Metric
    human_review_burden: Metric

    def __post_init__(self) -> None:
        if self.version != EVALUATION_VERSION:
            raise TCIEvaluationError("unsupported evaluation version")
        require_digest(self.registered_properties_digest, "registered_properties_digest")
        require_digest(self.trials_digest, "trials_digest")
        require_uint64(self.trial_count, "trial_count")
        require_uint64(self.registered_property_count, "registered_property_count")
        if not 0 < self.trial_count <= MAX_EVALUATION_TRIALS:
            raise TCIEvaluationError("trial_count is outside the evaluation bound")
        if not 0 < self.registered_property_count <= MAX_REGISTERED_PROPERTIES:
            raise TCIEvaluationError("registered_property_count is outside the evaluation bound")
        for name in (
            "admission_yield",
            "registered_property_coverage",
            "invalid_selection_burden",
            "duplicate_burden",
            "human_review_burden",
        ):
            if not isinstance(getattr(self, name), Metric):
                raise TypeError(f"{name} must be a Metric")
        if any(
            metric.denominator != self.trial_count
            for metric in (
                self.admission_yield,
                self.invalid_selection_burden,
                self.duplicate_burden,
                self.human_review_burden,
            )
        ):
            raise TCIEvaluationError("trial metrics use an inconsistent denominator")
        if self.registered_property_coverage.denominator != self.registered_property_count:
            raise TCIEvaluationError("coverage uses an inconsistent denominator")

    def to_canonical(self) -> dict[str, object]:
        return {
            "version": self.version,
            "registered_properties_digest": self.registered_properties_digest,
            "trials_digest": self.trials_digest,
            "trial_count": self.trial_count,
            "registered_property_count": self.registered_property_count,
            "admission_yield": self.admission_yield.to_canonical(),
            "registered_property_coverage": self.registered_property_coverage.to_canonical(),
            "invalid_selection_burden": self.invalid_selection_burden.to_canonical(),
            "duplicate_burden": self.duplicate_burden.to_canonical(),
            "human_review_burden": self.human_review_burden.to_canonical(),
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    @classmethod
    def from_mapping(cls, value: object) -> TCIEvaluationReport:
        fields = {
            "version",
            "registered_properties_digest",
            "trials_digest",
            "trial_count",
            "registered_property_count",
            "admission_yield",
            "registered_property_coverage",
            "invalid_selection_burden",
            "duplicate_burden",
            "human_review_burden",
        }
        data = _closed(value, fields, "evaluation report")
        for name in (
            "admission_yield",
            "registered_property_coverage",
            "invalid_selection_burden",
            "duplicate_burden",
            "human_review_burden",
        ):
            data[name] = Metric.from_mapping(data[name])
        return cls(**data)


def evaluate_admission_trials(
    trials: Sequence[EvaluationTrial],
    registered_properties: Sequence[RegisteredProperty],
) -> TCIEvaluationReport:
    """Compute exact advisory metrics without consulting execution or oracle state."""

    trial_values = _bounded_sequence(
        trials, EvaluationTrial, MAX_EVALUATION_TRIALS, "evaluation trials"
    )
    property_values = _bounded_sequence(
        registered_properties,
        RegisteredProperty,
        MAX_REGISTERED_PROPERTIES,
        "registered properties",
    )
    property_keys = {(item.scenario_id, item.property_id) for item in property_values}
    if len(property_keys) != len(property_values):
        raise TCIEvaluationError("registered properties contain a duplicate")
    for trial in trial_values:
        if trial.admitted and (trial.scenario_id, trial.property_id) not in property_keys:
            raise TCIEvaluationError("admitted trial is outside the registered property catalog")

    admitted = [trial for trial in trial_values if trial.admitted]
    covered = {(trial.scenario_id, trial.property_id) for trial in admitted}
    identities = [
        (trial.scenario_id, trial.property_id)
        if trial.scenario_id is not None
        else (trial.selection_digest, None)
        for trial in trial_values
    ]
    duplicate_count = len(identities) - len(set(identities))
    review_count = len(
        {trial.admission_record_digest for trial in admitted if trial.admission_record_digest}
    )
    total = len(trial_values)
    registered_total = len(property_values)
    ordered_trials = sorted((trial.to_canonical() for trial in trial_values), key=canonical_bytes)
    ordered_properties = sorted(
        (item.to_canonical() for item in property_values), key=canonical_bytes
    )
    return TCIEvaluationReport(
        version=EVALUATION_VERSION,
        registered_properties_digest=canonical_digest(ordered_properties),
        trials_digest=canonical_digest(ordered_trials),
        trial_count=total,
        registered_property_count=registered_total,
        admission_yield=Metric(len(admitted), total),
        registered_property_coverage=Metric(len(covered), registered_total),
        invalid_selection_burden=Metric(total - len(admitted), total),
        duplicate_burden=Metric(duplicate_count, total),
        human_review_burden=Metric(review_count, total),
    )


def _bounded_sequence(value: object, expected: type, limit: int, label: str) -> tuple[Any, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise TypeError(f"{label} must be a sequence")
    result = tuple(value)
    if not 0 < len(result) <= limit:
        raise TCIEvaluationError(f"{label} are outside the configured bound")
    if any(not isinstance(item, expected) for item in result):
        raise TypeError(f"{label} contain an invalid member")
    return result


def _closed(value: object, fields: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise TCIEvaluationError(f"{label} members differ from the closed contract")
    if any(not isinstance(key, str) for key in value):
        raise TypeError(f"{label} keys must be strings")
    return dict(value)


__all__ = [
    "EVALUATION_VERSION",
    "MAX_EVALUATION_TRIALS",
    "MAX_REGISTERED_PROPERTIES",
    "EvaluationTrial",
    "Metric",
    "RegisteredProperty",
    "TCIEvaluationError",
    "TCIEvaluationReport",
    "evaluate_admission_trials",
]
