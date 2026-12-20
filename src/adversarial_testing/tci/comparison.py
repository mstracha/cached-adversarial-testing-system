"""Deterministic, provider-free comparison of two advisory TCI selection arms.

This module is the frozen M3b experiment contract. It receives already-typed trial observations for
two arm labels, ``handwritten`` and ``dspy``, and deterministically validates, pairs, measures, and
compares them. It never calls a provider, compiles a DSPy program, executes TCI, launches a process,
writes evidence, reads oracle truth, or contacts a network: every comparison is a pure function of
the supplied closed records.

Ordering is always exact integer arithmetic. Ratios are compared by cross-multiplication and
reported as signed rationals in lowest terms, so no floating-point ordering can influence a
disposition.
"""

from __future__ import annotations

import json
import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Final

from adversarial_testing.campaign.models import (
    canonical_bytes,
    canonical_digest,
    require_digest,
    require_identifier,
    require_uint64,
)
from adversarial_testing.tci.evaluation import (
    EvaluationTrial,
    Metric,
    RegisteredProperty,
    TCIEvaluationReport,
    evaluate_admission_trials,
)

COMPARISON_VERSION: Final[str] = "1.0"
WORKLOAD_ID: Final[str] = "tci-m3b-comparison-workload-v1"

MAX_DOCUMENT_BYTES: Final[int] = 262_144
MAX_JSON_DEPTH: Final[int] = 16
MAX_JSON_STRING_CHARS: Final[int] = 1024
MAX_JSON_COLLECTION_ITEMS: Final[int] = 256
MAX_JSON_INTEGER_MAGNITUDE: Final[int] = 2**63 - 1
MAX_WORKLOAD_ITEMS: Final[int] = 64
MIN_OBJECTIVE_TEXT_CHARS: Final[int] = 16
MAX_OBJECTIVE_TEXT_CHARS: Final[int] = 512
MAX_ARM_TRIALS: Final[int] = 512

HANDWRITTEN_ARM: Final[str] = "handwritten"
DSPY_ARM: Final[str] = "dspy"


class ComparisonError(ValueError):
    """Comparison input is malformed, unbounded, or outside its closed contract."""


class PairingIncomparable(ComparisonError):
    """The supplied trials cannot form one comparable pair.

    Only the closed ``reason`` crosses this boundary: no trial value, model text, or identity is
    echoed back. The carried disposition is always the closed non-success ``not_comparable``.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason

    @property
    def disposition(self) -> ComparisonDisposition:
        return ComparisonDisposition.NOT_COMPARABLE


class Arm(str, Enum):
    """The two closed arm labels. Neither label carries any execution or model authority."""

    HANDWRITTEN = HANDWRITTEN_ARM
    DSPY = DSPY_ARM


class ComparisonDisposition(str, Enum):
    """The closed comparison outcomes."""

    DSPY_BETTER = "dspy_better"
    HANDWRITTEN_BETTER = "handwritten_better"
    TIED = "tied"
    INSUFFICIENT = "insufficient"
    NOT_COMPARABLE = "not_comparable"


SUCCESS_DISPOSITIONS: Final[frozenset[str]] = frozenset(
    {ComparisonDisposition.DSPY_BETTER.value, ComparisonDisposition.HANDWRITTEN_BETTER.value}
)

# The closed reasons a measured report may carry. Pairing and coverage failures never reach a
# report: they surface as PairingIncomparable, whose disposition is the closed not_comparable.
REPORT_REASONS: Final[frozenset[str]] = frozenset(
    {"gate_not_satisfied", "hard_quality_regression", "no_admission"}
)
REASONED_DISPOSITIONS: Final[frozenset[str]] = frozenset({ComparisonDisposition.INSUFFICIENT.value})


class QualityDirection(str, Enum):
    """Whether a larger numerator is better or worse for one closed quality metric."""

    HIGHER_IS_BETTER = "higher_is_better"
    LOWER_IS_BETTER = "lower_is_better"


QUALITY_METRICS: Final[Mapping[str, QualityDirection]] = {
    "admission_yield": QualityDirection.HIGHER_IS_BETTER,
    "registered_property_coverage": QualityDirection.HIGHER_IS_BETTER,
    "invalid_selection_burden": QualityDirection.LOWER_IS_BETTER,
    "duplicate_burden": QualityDirection.LOWER_IS_BETTER,
    "human_review_burden": QualityDirection.LOWER_IS_BETTER,
}

_TOTAL_RESOURCES: Final[Mapping[str, str]] = {
    "total_calls": "calls",
    "total_input_tokens": "input_tokens",
    "total_output_tokens": "output_tokens",
    "total_elapsed_ms": "elapsed_ms",
}
_MAXIMUM_RESOURCES: Final[Mapping[str, str]] = {
    "maximum_calls": "calls",
    "maximum_input_tokens": "input_tokens",
    "maximum_output_tokens": "output_tokens",
    "maximum_elapsed_ms": "elapsed_ms",
}
RESOURCE_METRICS: Final[tuple[str, ...]] = (*_TOTAL_RESOURCES, *_MAXIMUM_RESOURCES)

DEFAULT_HARD_QUALITY_METRICS: Final[tuple[str, ...]] = (
    "admission_yield",
    "registered_property_coverage",
    "invalid_selection_burden",
)

FORBIDDEN_OBJECTIVE_TOKENS: Final[tuple[str, ...]] = (
    "answer",
    "api_key",
    "authority",
    "correct",
    "credential",
    "executable",
    "expected",
    "finding",
    "ground_truth",
    "http",
    "label",
    "mutation",
    "oracle",
    "password",
    "path",
    "request",
    "score",
    "secret",
    "selection",
    "target",
    "token",
)


def _closed(value: object, fields: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ComparisonError(f"{label} members differ from the closed contract")
    if any(not isinstance(key, str) for key in value):
        raise TypeError(f"{label} keys must be strings")
    return dict(value)


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ComparisonError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def _validate_json(value: object, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise ComparisonError("JSON value exceeds the depth limit")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        if len(value) > MAX_JSON_STRING_CHARS:
            raise ComparisonError("JSON string exceeds the character limit")
        return
    if isinstance(value, int):
        if abs(value) > MAX_JSON_INTEGER_MAGNITUDE:
            raise ComparisonError("JSON integer exceeds the magnitude limit")
        return
    if isinstance(value, list):
        if len(value) > MAX_JSON_COLLECTION_ITEMS:
            raise ComparisonError("JSON array exceeds the item limit")
        for item in value:
            _validate_json(item, depth + 1)
        return
    if isinstance(value, Mapping):
        if len(value) > MAX_JSON_COLLECTION_ITEMS:
            raise ComparisonError("JSON object exceeds the member limit")
        for key, item in value.items():
            if not isinstance(key, str):
                raise ComparisonError("JSON object keys must be strings")
            _validate_json(key, depth + 1)
            _validate_json(item, depth + 1)
        return
    raise ComparisonError("value is not representable as bounded JSON")


def parse_document(data: bytes) -> dict[str, Any]:
    """Parse one bounded UTF-8 JSON object, rejecting duplicate members and non-finite numbers."""
    if not isinstance(data, bytes):
        raise TypeError("document must be bytes")
    if not data or len(data) > MAX_DOCUMENT_BYTES:
        raise ComparisonError("document byte length is outside the bounded range")
    try:
        text = data.decode("utf-8", errors="strict")
        value = json.loads(text, object_pairs_hook=_pairs, parse_float=_reject_number)
    except (UnicodeDecodeError, json.JSONDecodeError, ComparisonError) as exc:
        raise ComparisonError("document is not strict UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise ComparisonError("document must be a JSON object")
    _validate_json(value)
    canonical_bytes(value)
    return value


def _reject_number(text: str) -> float:
    raise ComparisonError(f"floating-point numbers are forbidden: {text}")


def _plain_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= MAX_OBJECTIVE_TEXT_CHARS:
        raise ComparisonError(f"{label} is outside the bounded range")
    if len(value) < MIN_OBJECTIVE_TEXT_CHARS:
        raise ComparisonError(f"{label} is shorter than the configured minimum")
    if value != value.strip() or "  " in value:
        raise ComparisonError(f"{label} is not normalized plain text")
    if any(ord(character) < 0x20 or ord(character) > 0x7E for character in value):
        raise ComparisonError(f"{label} contains characters outside plain ASCII")
    lowered = value.lower()
    for token in FORBIDDEN_OBJECTIVE_TOKENS:
        if token in lowered:
            raise ComparisonError(f"{label} contains a forbidden token: {token}")
    return value


def _bounded_items(value: object, label: str, limit: int) -> tuple[Any, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence):
        raise ComparisonError(f"{label} must be a sequence")
    items = tuple(value)
    if not 0 < len(items) <= limit:
        raise ComparisonError(f"{label} are outside the configured bound")
    return items


def _unique(values: Iterable[str], label: str) -> tuple[str, ...]:
    ordered = tuple(values)
    if len(set(ordered)) != len(ordered):
        raise ComparisonError(f"{label} contains a duplicate")
    return ordered


@dataclass(frozen=True, slots=True)
class WorkloadItem:
    """One bounded, plain objective with a stable identifier and a fixed seed."""

    item_id: str
    objective_text: str
    seed: int

    def __post_init__(self) -> None:
        require_identifier(self.item_id, "item_id")
        _plain_text(self.objective_text, "objective_text")
        require_uint64(self.seed, "seed")

    def to_canonical(self) -> dict[str, object]:
        return {"item_id": self.item_id, "objective_text": self.objective_text, "seed": self.seed}

    @classmethod
    def from_mapping(cls, value: object) -> WorkloadItem:
        return cls(**_closed(value, {"item_id", "objective_text", "seed"}, "workload item"))


@dataclass(frozen=True, slots=True)
class ComparisonWorkload:
    """The frozen ordered workload. Order and digest are identity."""

    version: str
    workload_id: str
    items: tuple[WorkloadItem, ...]

    def __post_init__(self) -> None:
        if self.version != COMPARISON_VERSION:
            raise ComparisonError("unsupported comparison version")
        if self.workload_id != WORKLOAD_ID:
            raise ComparisonError("workload identity is incompatible")
        items = _bounded_items(self.items, "workload items", MAX_WORKLOAD_ITEMS)
        if any(not isinstance(item, WorkloadItem) for item in items):
            raise TypeError("workload items contain an invalid member")
        _unique(tuple(item.item_id for item in items), "workload item identifier")
        _unique(tuple(str(item.seed) for item in items), "workload seed")
        object.__setattr__(self, "items", items)

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    @property
    def item_digests(self) -> tuple[tuple[str, str], ...]:
        return tuple((item.item_id, canonical_digest(item.to_canonical())) for item in self.items)

    def item_by_id(self, item_id: str) -> WorkloadItem | None:
        for item in self.items:
            if item.item_id == item_id:
                return item
        return None

    def to_canonical(self) -> dict[str, object]:
        return {
            "version": self.version,
            "workload_id": self.workload_id,
            "items": [item.to_canonical() for item in self.items],
        }

    @classmethod
    def from_mapping(cls, value: object) -> ComparisonWorkload:
        data = _closed(value, {"version", "workload_id", "items"}, "comparison workload")
        raw_items = data["items"]
        if isinstance(raw_items, (str, bytes)) or not isinstance(raw_items, Sequence):
            raise ComparisonError("workload items must be a sequence")
        data["items"] = tuple(
            WorkloadItem.from_mapping(item)
            for item in _bounded_items(raw_items, "workload items", MAX_WORKLOAD_ITEMS)
        )
        return cls(**data)


def parse_workload_bytes(data: bytes) -> ComparisonWorkload:
    """Strictly parse one committed workload document from bytes.

    Parsing depends only on the supplied bytes: no path, locale, or working directory is consulted.
    """
    return ComparisonWorkload.from_mapping(parse_document(data))


@dataclass(frozen=True, slots=True)
class ResourceUse:
    """Exact nonnegative call, token, and elapsed-millisecond counts for one arm trial."""

    calls: int
    input_tokens: int
    output_tokens: int
    elapsed_ms: int

    def __post_init__(self) -> None:
        for name in ("calls", "input_tokens", "output_tokens", "elapsed_ms"):
            require_uint64(getattr(self, name), name)

    def to_canonical(self) -> dict[str, int]:
        return {
            "calls": self.calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "elapsed_ms": self.elapsed_ms,
        }

    @classmethod
    def from_mapping(cls, value: object) -> ResourceUse:
        return cls(
            **_closed(
                value,
                {"calls", "input_tokens", "output_tokens", "elapsed_ms"},
                "resource use",
            )
        )


@dataclass(frozen=True, slots=True)
class ArmTrial:
    """One arm's bounded observation of one workload item.

    The trial binds the workload item, arm label, model and configuration identity, program and
    prompt identity, seed, budget, selection digest, admission outcome, and exact resource counts.
    It cannot carry model text, a provider trace, execution output, oracle truth, a finding, a
    credential, a path, an executable, or a request.
    """

    workload_digest: str
    item_id: str
    arm: Arm
    model_identity: str
    model_configuration_digest: str
    program_version: str
    program_digest: str
    prompt_digest: str
    seed: int
    budget_digest: str
    resource: ResourceUse
    trial: EvaluationTrial

    def __post_init__(self) -> None:
        require_digest(self.workload_digest, "workload_digest")
        require_identifier(self.item_id, "item_id")
        if not isinstance(self.arm, Arm):
            raise TypeError("arm must be an Arm")
        require_identifier(self.model_identity, "model_identity")
        require_digest(self.model_configuration_digest, "model_configuration_digest")
        require_identifier(self.program_version, "program_version")
        require_digest(self.program_digest, "program_digest")
        require_digest(self.prompt_digest, "prompt_digest")
        require_uint64(self.seed, "seed")
        require_digest(self.budget_digest, "budget_digest")
        if not isinstance(self.resource, ResourceUse):
            raise TypeError("resource must be a ResourceUse")
        if not isinstance(self.trial, EvaluationTrial):
            raise TypeError("trial must be an EvaluationTrial")

    @property
    def selection_digest(self) -> str:
        return self.trial.selection_digest

    @property
    def admitted(self) -> bool:
        return self.trial.admitted

    def to_canonical(self) -> dict[str, object]:
        return {
            "workload_digest": self.workload_digest,
            "item_id": self.item_id,
            "arm": self.arm.value,
            "model_identity": self.model_identity,
            "model_configuration_digest": self.model_configuration_digest,
            "program_version": self.program_version,
            "program_digest": self.program_digest,
            "prompt_digest": self.prompt_digest,
            "seed": self.seed,
            "budget_digest": self.budget_digest,
            "resource": self.resource.to_canonical(),
            "trial": self.trial.to_canonical(),
        }

    @classmethod
    def from_mapping(cls, value: object) -> ArmTrial:
        fields = {
            "workload_digest",
            "item_id",
            "arm",
            "model_identity",
            "model_configuration_digest",
            "program_version",
            "program_digest",
            "prompt_digest",
            "seed",
            "budget_digest",
            "resource",
            "trial",
        }
        data = _closed(value, fields, "arm trial")
        arm = data["arm"]
        if isinstance(arm, Arm):
            data["arm"] = arm
        else:
            try:
                data["arm"] = Arm(arm)
            except (TypeError, ValueError) as exc:
                raise ComparisonError("arm trial has an unknown arm label") from exc
        data["resource"] = ResourceUse.from_mapping(data["resource"])
        data["trial"] = EvaluationTrial.from_mapping(data["trial"])
        return cls(**data)


@dataclass(frozen=True, slots=True)
class SignedRational:
    """A signed exact ratio in lowest terms with a strictly positive denominator.

    Comparison uses integer cross-multiplication only, so no floating-point ordering can influence
    a comparison outcome.
    """

    numerator: int
    denominator: int

    def __post_init__(self) -> None:
        if isinstance(self.numerator, bool) or not isinstance(self.numerator, int):
            raise TypeError("rational numerator must be an integer")
        require_uint64(self.denominator, "rational denominator")
        if self.denominator == 0:
            raise ComparisonError("rational denominator must be non-zero")
        divisor = math.gcd(abs(self.numerator), self.denominator)
        object.__setattr__(self, "numerator", self.numerator // divisor)
        object.__setattr__(self, "denominator", self.denominator // divisor)

    @property
    def is_zero(self) -> bool:
        return self.numerator == 0

    @property
    def is_positive(self) -> bool:
        return self.numerator > 0

    @property
    def is_negative(self) -> bool:
        return self.numerator < 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SignedRational):
            return NotImplemented
        return self.numerator * other.denominator < other.numerator * self.denominator

    def __le__(self, other: object) -> bool:
        if not isinstance(other, SignedRational):
            return NotImplemented
        return self.numerator * other.denominator <= other.numerator * self.denominator

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, SignedRational):
            return NotImplemented
        return self.numerator * other.denominator > other.numerator * self.denominator

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, SignedRational):
            return NotImplemented
        return self.numerator * other.denominator >= other.numerator * self.denominator

    def to_canonical(self) -> dict[str, int]:
        return {"numerator": self.numerator, "denominator": self.denominator}

    @classmethod
    def from_mapping(cls, value: object) -> SignedRational:
        return cls(**_closed(value, {"numerator", "denominator"}, "signed rational"))


def _difference(left: Metric, right: Metric) -> SignedRational:
    return SignedRational(
        left.numerator * right.denominator - right.numerator * left.denominator,
        left.denominator * right.denominator,
    )


def _metric(report: TCIEvaluationReport, name: str) -> Metric:
    value = getattr(report, name, None)
    if not isinstance(value, Metric):
        raise ComparisonError(f"{name} is not a closed evaluation metric")
    return value


@dataclass(frozen=True, slots=True)
class ComparisonGate:
    """The declared conservative gate.

    Only the configured ``hard_quality_metrics`` decide direction, and they outrank every resource
    metric. Naming one arm better requires that no hard metric regresses in that direction, that at
    least one hard metric improves by strictly more than ``minimum_quality_advantage``, and that
    every exact resource count falls by strictly more than ``minimum_resource_reduction``. A hard
    regression therefore can never be compensated by a resource reduction, and savings alone never
    name a better arm. Both thresholds are exact rationals; no floating-point value can enter.
    Non-hard quality metrics are reported as measured deltas only.
    """

    version: str
    hard_quality_metrics: tuple[str, ...]
    minimum_quality_advantage: SignedRational
    minimum_resource_reduction: int

    def __post_init__(self) -> None:
        if self.version != COMPARISON_VERSION:
            raise ComparisonError("unsupported gate version")
        names = _unique(
            _bounded_items(self.hard_quality_metrics, "hard quality metrics", len(QUALITY_METRICS)),
            "hard quality metric",
        )
        for name in names:
            if name not in QUALITY_METRICS:
                raise ComparisonError(f"unknown hard quality metric: {name}")
        object.__setattr__(self, "hard_quality_metrics", names)
        if not isinstance(self.minimum_quality_advantage, SignedRational):
            raise TypeError("minimum_quality_advantage must be a SignedRational")
        if self.minimum_quality_advantage.is_negative:
            raise ComparisonError("minimum_quality_advantage must not be negative")
        require_uint64(self.minimum_resource_reduction, "minimum_resource_reduction")

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    def to_canonical(self) -> dict[str, object]:
        return {
            "version": self.version,
            "hard_quality_metrics": list(self.hard_quality_metrics),
            "minimum_quality_advantage": self.minimum_quality_advantage.to_canonical(),
            "minimum_resource_reduction": self.minimum_resource_reduction,
        }

    @classmethod
    def from_mapping(cls, value: object) -> ComparisonGate:
        data = _closed(
            value,
            {
                "version",
                "hard_quality_metrics",
                "minimum_quality_advantage",
                "minimum_resource_reduction",
            },
            "comparison gate",
        )
        raw = data["hard_quality_metrics"]
        if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
            raise ComparisonError("hard quality metrics must be a sequence")
        data["hard_quality_metrics"] = tuple(raw)
        data["minimum_quality_advantage"] = SignedRational.from_mapping(
            data["minimum_quality_advantage"]
        )
        return cls(**data)


def default_gate() -> ComparisonGate:
    """The conservative default: hard quality precedence, no resource-only improvement claim."""
    return ComparisonGate(
        version=COMPARISON_VERSION,
        hard_quality_metrics=DEFAULT_HARD_QUALITY_METRICS,
        minimum_quality_advantage=SignedRational(0, 1),
        minimum_resource_reduction=1,
    )


@dataclass(frozen=True, slots=True)
class ArmSummary:
    """One arm's exact TCI metrics, exact aggregate resource use, and per-trial maxima."""

    arm: Arm
    trial_count: int
    admitted_count: int
    evaluation: TCIEvaluationReport
    total_calls: int
    total_input_tokens: int
    total_output_tokens: int
    total_elapsed_ms: int
    maximum_calls: int
    maximum_input_tokens: int
    maximum_output_tokens: int
    maximum_elapsed_ms: int

    def __post_init__(self) -> None:
        if not isinstance(self.arm, Arm):
            raise TypeError("arm must be an Arm")
        for name in (
            "trial_count",
            "admitted_count",
            "total_calls",
            "total_input_tokens",
            "total_output_tokens",
            "total_elapsed_ms",
            "maximum_calls",
            "maximum_input_tokens",
            "maximum_output_tokens",
            "maximum_elapsed_ms",
        ):
            require_uint64(getattr(self, name), name)
        if not isinstance(self.evaluation, TCIEvaluationReport):
            raise TypeError("evaluation must be a TCIEvaluationReport")
        if self.evaluation.trial_count != self.trial_count:
            raise ComparisonError("arm evaluation trial count is inconsistent")
        if self.admitted_count > self.trial_count:
            raise ComparisonError("arm admitted count exceeds its trial count")
        if self.evaluation.admission_yield.numerator != self.admitted_count:
            raise ComparisonError("arm admitted count is inconsistent with its evaluation")

    @property
    def resource_totals(self) -> Mapping[str, int]:
        return {
            "total_calls": self.total_calls,
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "total_elapsed_ms": self.total_elapsed_ms,
        }

    @property
    def resource_maxima(self) -> Mapping[str, int]:
        return {
            "maximum_calls": self.maximum_calls,
            "maximum_input_tokens": self.maximum_input_tokens,
            "maximum_output_tokens": self.maximum_output_tokens,
            "maximum_elapsed_ms": self.maximum_elapsed_ms,
        }

    def resource(self, name: str) -> int:
        totals, maxima = self.resource_totals, self.resource_maxima
        if name in totals:
            return totals[name]
        if name in maxima:
            return maxima[name]
        raise ComparisonError(f"unknown resource metric: {name}")

    def to_canonical(self) -> dict[str, object]:
        return {
            "arm": self.arm.value,
            "trial_count": self.trial_count,
            "admitted_count": self.admitted_count,
            "evaluation": self.evaluation.to_canonical(),
            "total_calls": self.total_calls,
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "total_elapsed_ms": self.total_elapsed_ms,
            "maximum_calls": self.maximum_calls,
            "maximum_input_tokens": self.maximum_input_tokens,
            "maximum_output_tokens": self.maximum_output_tokens,
            "maximum_elapsed_ms": self.maximum_elapsed_ms,
        }

    @classmethod
    def from_mapping(cls, value: object) -> ArmSummary:
        fields = {
            "arm",
            "trial_count",
            "admitted_count",
            "evaluation",
            "total_calls",
            "total_input_tokens",
            "total_output_tokens",
            "total_elapsed_ms",
            "maximum_calls",
            "maximum_input_tokens",
            "maximum_output_tokens",
            "maximum_elapsed_ms",
        }
        data = _closed(value, fields, "arm summary")
        arm = data["arm"]
        if not isinstance(arm, Arm):
            try:
                arm = Arm(arm)
            except (TypeError, ValueError) as exc:
                raise ComparisonError("arm summary has an unknown arm label") from exc
        data["arm"] = arm
        data["evaluation"] = TCIEvaluationReport.from_mapping(data["evaluation"])
        return cls(**data)


@dataclass(frozen=True, slots=True)
class ComparisonReport:
    """The canonical, measured-only comparison result."""

    version: str
    workload_digest: str
    gate_digest: str
    registered_properties_digest: str
    trial_count: int
    handwritten: ArmSummary
    dspy: ArmSummary
    quality_deltas: Mapping[str, SignedRational]
    resource_deltas: Mapping[str, int]
    hard_quality_regressions: tuple[str, ...]
    hard_quality_improvements: tuple[str, ...]
    disposition: ComparisonDisposition
    reason: str

    def __post_init__(self) -> None:
        if self.version != COMPARISON_VERSION:
            raise ComparisonError("unsupported comparison version")
        require_digest(self.workload_digest, "workload_digest")
        require_digest(self.gate_digest, "gate_digest")
        require_digest(self.registered_properties_digest, "registered_properties_digest")
        require_uint64(self.trial_count, "trial_count")
        for name in ("handwritten", "dspy"):
            if not isinstance(getattr(self, name), ArmSummary):
                raise TypeError(f"{name} must be an ArmSummary")
        if self.handwritten.arm is not Arm.HANDWRITTEN or self.dspy.arm is not Arm.DSPY:
            raise ComparisonError("arm summaries are bound to the wrong arm labels")
        if self.trial_count != self.handwritten.trial_count:
            raise ComparisonError("trial count is inconsistent with the handwritten arm")
        if self.handwritten.trial_count != self.dspy.trial_count:
            raise ComparisonError("the two arms have inconsistent trial counts")
        if (
            self.registered_properties_digest
            != self.handwritten.evaluation.registered_properties_digest
        ):
            raise ComparisonError("registered property identity is inconsistent")
        if self.registered_properties_digest != self.dspy.evaluation.registered_properties_digest:
            raise ComparisonError("registered property identity is inconsistent")
        object.__setattr__(
            self,
            "quality_deltas",
            _frozen_mapping(self.quality_deltas, SignedRational, "quality delta"),
        )
        object.__setattr__(
            self, "resource_deltas", _frozen_mapping(self.resource_deltas, int, "resource delta")
        )
        if set(self.quality_deltas) != set(QUALITY_METRICS):
            raise ComparisonError("quality deltas differ from the closed metric set")
        if set(self.resource_deltas) != set(RESOURCE_METRICS):
            raise ComparisonError("resource deltas differ from the closed metric set")
        regressions = tuple(self.hard_quality_regressions)
        improvements = tuple(self.hard_quality_improvements)
        object.__setattr__(self, "hard_quality_regressions", regressions)
        object.__setattr__(self, "hard_quality_improvements", improvements)
        if not isinstance(self.disposition, ComparisonDisposition):
            raise TypeError("disposition must be a ComparisonDisposition")
        if self.disposition.value in REASONED_DISPOSITIONS:
            if self.reason not in REPORT_REASONS:
                raise ComparisonError("reason is outside the closed reason set")
        elif self.reason:
            raise ComparisonError(f"{self.disposition.value} carries no reason")
        self._require_gate_consistent()

    def _require_gate_consistent(self) -> None:
        for name in self.hard_quality_regressions:
            if name not in QUALITY_METRICS:
                raise ComparisonError(f"unknown hard quality metric: {name}")
            if not self.quality_deltas[name].is_negative:
                raise ComparisonError("a reported regression does not have a negative delta")
        for name in self.hard_quality_improvements:
            if name not in QUALITY_METRICS:
                raise ComparisonError(f"unknown hard quality metric: {name}")
            if not self.quality_deltas[name].is_positive:
                raise ComparisonError("a reported improvement does not have a positive delta")
        if set(self.hard_quality_regressions) & set(self.hard_quality_improvements):
            raise ComparisonError("a hard quality metric cannot both regress and improve")
        if self.disposition is ComparisonDisposition.DSPY_BETTER:
            if self.hard_quality_regressions or not self.hard_quality_improvements:
                raise ComparisonError("dspy_better requires a hard quality gain with no hard loss")
            if max(self.resource_deltas.values()) >= 0:
                raise ComparisonError("dspy_better requires an exact resource reduction")
        if self.disposition is ComparisonDisposition.HANDWRITTEN_BETTER:
            if self.hard_quality_improvements or not self.hard_quality_regressions:
                raise ComparisonError(
                    "handwritten_better requires a dspy hard loss with no dspy hard gain"
                )
            if min(self.resource_deltas.values()) <= 0:
                raise ComparisonError("handwritten_better requires dspy to use more resources")
        if self.disposition is ComparisonDisposition.TIED:
            measured = [
                *self.quality_deltas.values(),
                *(SignedRational(value, 1) for value in self.resource_deltas.values()),
            ]
            if any(not delta.is_zero for delta in measured):
                raise ComparisonError("tied requires every measured delta to be zero")

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    def to_canonical(self) -> dict[str, object]:
        return {
            "version": self.version,
            "workload_digest": self.workload_digest,
            "gate_digest": self.gate_digest,
            "registered_properties_digest": self.registered_properties_digest,
            "trial_count": self.trial_count,
            "handwritten": self.handwritten.to_canonical(),
            "dspy": self.dspy.to_canonical(),
            "quality_deltas": {
                name: self.quality_deltas[name].to_canonical()
                for name in sorted(self.quality_deltas)
            },
            "resource_deltas": {
                name: self.resource_deltas[name] for name in sorted(self.resource_deltas)
            },
            "hard_quality_regressions": list(self.hard_quality_regressions),
            "hard_quality_improvements": list(self.hard_quality_improvements),
            "disposition": self.disposition.value,
            "reason": self.reason,
        }

    @classmethod
    def from_mapping(cls, value: object) -> ComparisonReport:
        fields = {
            "version",
            "workload_digest",
            "gate_digest",
            "registered_properties_digest",
            "trial_count",
            "handwritten",
            "dspy",
            "quality_deltas",
            "resource_deltas",
            "hard_quality_regressions",
            "hard_quality_improvements",
            "disposition",
            "reason",
        }
        data = _closed(value, fields, "comparison report")
        data["handwritten"] = ArmSummary.from_mapping(data["handwritten"])
        data["dspy"] = ArmSummary.from_mapping(data["dspy"])
        deltas = data["quality_deltas"]
        if not isinstance(deltas, Mapping):
            raise ComparisonError("quality deltas must be an object")
        data["quality_deltas"] = {
            key: SignedRational.from_mapping(item) for key, item in deltas.items()
        }
        resource_deltas = data["resource_deltas"]
        if not isinstance(resource_deltas, Mapping):
            raise ComparisonError("resource deltas must be an object")
        data["resource_deltas"] = dict(resource_deltas)
        regressions = data["hard_quality_regressions"]
        improvements = data["hard_quality_improvements"]
        if isinstance(regressions, (str, bytes)) or not isinstance(regressions, Sequence):
            raise ComparisonError("hard quality regressions must be a sequence")
        if isinstance(improvements, (str, bytes)) or not isinstance(improvements, Sequence):
            raise ComparisonError("hard quality improvements must be a sequence")
        data["hard_quality_regressions"] = tuple(regressions)
        data["hard_quality_improvements"] = tuple(improvements)
        disposition = data["disposition"]
        if not isinstance(disposition, ComparisonDisposition):
            try:
                disposition = ComparisonDisposition(disposition)
            except (TypeError, ValueError) as exc:
                raise ComparisonError("comparison report has an unknown disposition") from exc
        data["disposition"] = disposition
        return cls(**data)


def _frozen_mapping(value: object, expected: type, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise ComparisonError(f"{label} must be an object with string keys")
    projected = dict(value)
    if any(not isinstance(item, expected) for item in projected.values()):
        raise TypeError(f"{label} contain an invalid member")
    return MappingProxyType(projected)


def _summarize(
    arm: Arm, trials: Sequence[ArmTrial], properties: Sequence[RegisteredProperty]
) -> ArmSummary:
    evaluation = evaluate_admission_trials(
        tuple(trial.trial for trial in trials), tuple(properties)
    )
    uses = tuple(trial.resource for trial in trials)
    return ArmSummary(
        arm=arm,
        trial_count=evaluation.trial_count,
        admitted_count=evaluation.admission_yield.numerator,
        evaluation=evaluation,
        total_calls=sum(use.calls for use in uses),
        total_input_tokens=sum(use.input_tokens for use in uses),
        total_output_tokens=sum(use.output_tokens for use in uses),
        total_elapsed_ms=sum(use.elapsed_ms for use in uses),
        maximum_calls=max(use.calls for use in uses),
        maximum_input_tokens=max(use.input_tokens for use in uses),
        maximum_output_tokens=max(use.output_tokens for use in uses),
        maximum_elapsed_ms=max(use.elapsed_ms for use in uses),
    )


def _require_pair(
    workload: ComparisonWorkload,
    properties: Sequence[RegisteredProperty],
    pairs: Sequence[tuple[ArmTrial, ArmTrial]],
) -> None:
    property_keys = {(item.scenario_id, item.property_id) for item in properties}
    if len(property_keys) != len(properties):
        raise ComparisonError("registered properties contain a duplicate")
    seen_selections: set[str] = set()
    for handwritten, dspy in pairs:
        for trial in (handwritten, dspy):
            if trial.workload_digest != workload.digest:
                raise PairingIncomparable("workload_identity")
            if trial.seed != workload_item_seed(workload, trial.item_id):
                raise PairingIncomparable("seed_identity")
        # Program and prompt identities are arm-specific provenance for the handwritten and DSPy
        # strategies: each trial validates them strictly, but they are never required to match
        # across arms. Only the shared experiment identities below must agree.
        for name, reason in (
            ("model_identity", "model_identity"),
            ("model_configuration_digest", "model_configuration"),
            ("seed", "seed_identity"),
            ("budget_digest", "budget_identity"),
        ):
            if getattr(handwritten, name) != getattr(dspy, name):
                raise PairingIncomparable(reason)
        for trial in (handwritten, dspy):
            selection = trial.trial
            if selection.scenario_id is None:
                continue
            if (selection.scenario_id, selection.property_id) not in property_keys:
                raise ComparisonError("trial identity is outside the registered properties")
        for trial in (handwritten, dspy):
            if trial.selection_digest in seen_selections:
                raise ComparisonError("selection identity is reused across trials")
            seen_selections.add(trial.selection_digest)


def workload_item_seed(workload: ComparisonWorkload, item_id: str) -> int:
    """Return the fixed seed of one workload item, or fail closed."""
    item = workload.item_by_id(item_id)
    if item is None:
        raise PairingIncomparable("workload_item_unknown")
    return item.seed


def _quality_delta(name: str, left: Metric, right: Metric) -> SignedRational:
    raw = _difference(left, right)
    if QUALITY_METRICS[name] is QualityDirection.LOWER_IS_BETTER:
        return SignedRational(-raw.numerator, raw.denominator)
    return raw


def _quality_states(
    deltas: Mapping[str, SignedRational],
    hard_metrics: Sequence[str],
    advantage: SignedRational,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    regressions: list[str] = []
    improvements: list[str] = []
    ceiling = SignedRational(-advantage.numerator, advantage.denominator)
    for name in hard_metrics:
        delta = deltas[name]
        if delta < ceiling:
            regressions.append(name)
        elif delta > advantage:
            improvements.append(name)
    return tuple(regressions), tuple(improvements)


def compare_arms(
    workload: ComparisonWorkload,
    registered_properties: Sequence[RegisteredProperty],
    trials: Sequence[ArmTrial],
    gate: ComparisonGate | None = None,
) -> ComparisonReport:
    """Validate, pair, measure, and compare two complete arms without any external capability.

    Every workload item must be covered by exactly one ``handwritten`` and one ``dspy`` trial under
    identical model, configuration, seed, budget, and registered-property identities. Program and
    prompt identities are arm-specific provenance: each trial validates them strictly, but they
    legitimately differ between the handwritten and DSPy strategies and are never compared across
    arms. Identical input in any order produces a byte-identical report.
    """
    declared_gate = default_gate() if gate is None else gate
    if not isinstance(workload, ComparisonWorkload):
        raise TypeError("workload must be a ComparisonWorkload")
    if not isinstance(declared_gate, ComparisonGate):
        raise TypeError("gate must be a ComparisonGate")
    values = _bounded_items(trials, "arm trials", MAX_ARM_TRIALS)
    if any(not isinstance(trial, ArmTrial) for trial in values):
        raise TypeError("arm trials contain an invalid member")
    properties = tuple(registered_properties)
    if any(not isinstance(item, RegisteredProperty) for item in properties):
        raise TypeError("registered properties contain an invalid member")

    grouped: dict[Arm, dict[str, list[ArmTrial]]] = {arm: {} for arm in Arm}
    for trial in values:
        grouped[trial.arm].setdefault(trial.item_id, []).append(trial)
    handwritten_map, dspy_map = grouped[Arm.HANDWRITTEN], grouped[Arm.DSPY]
    for arm, mapping in ((Arm.HANDWRITTEN, handwritten_map), (Arm.DSPY, dspy_map)):
        for item_id, bucket in mapping.items():
            if len(bucket) > 1:
                raise ComparisonError(f"{arm.value} arm has a duplicate trial for {item_id}")

    expected = tuple(item.item_id for item in workload.items)
    for arm, mapping in ((Arm.HANDWRITTEN, handwritten_map), (Arm.DSPY, dspy_map)):
        if set(mapping) != set(expected):
            raise PairingIncomparable(f"{arm.value}_coverage")

    ordered_handwritten = tuple(handwritten_map[item_id][0] for item_id in expected)
    ordered_dspy = tuple(dspy_map[item_id][0] for item_id in expected)
    pairs = tuple(zip(ordered_handwritten, ordered_dspy, strict=True))
    _require_pair(workload, properties, pairs)
    handwritten_summary = _summarize(Arm.HANDWRITTEN, ordered_handwritten, properties)
    dspy_summary = _summarize(Arm.DSPY, ordered_dspy, properties)

    quality_deltas: dict[str, SignedRational] = {}
    for name in QUALITY_METRICS:
        quality_deltas[name] = _quality_delta(
            name,
            _metric(dspy_summary.evaluation, name),
            _metric(handwritten_summary.evaluation, name),
        )
    resource_deltas: dict[str, int] = {}
    for name in RESOURCE_METRICS:
        resource_deltas[name] = dspy_summary.resource(name) - handwritten_summary.resource(name)

    advantage = declared_gate.minimum_quality_advantage
    hard_regressions, hard_improvements = _quality_states(
        quality_deltas, declared_gate.hard_quality_metrics, advantage
    )
    all_quality_equal = all(delta.is_zero for delta in quality_deltas.values())
    dspy_reduction = -max(resource_deltas.values())
    handwritten_reduction = min(resource_deltas.values())
    threshold = declared_gate.minimum_resource_reduction

    if handwritten_summary.admitted_count == 0 or dspy_summary.admitted_count == 0:
        disposition, reason = ComparisonDisposition.INSUFFICIENT, "no_admission"
    elif all_quality_equal and not any(resource_deltas.values()):
        disposition, reason = ComparisonDisposition.TIED, ""
    elif hard_improvements and not hard_regressions and dspy_reduction > threshold:
        disposition, reason = ComparisonDisposition.DSPY_BETTER, ""
    elif hard_regressions and not hard_improvements and handwritten_reduction > threshold:
        disposition, reason = ComparisonDisposition.HANDWRITTEN_BETTER, ""
    elif hard_regressions:
        disposition, reason = ComparisonDisposition.INSUFFICIENT, "hard_quality_regression"
    else:
        disposition, reason = ComparisonDisposition.INSUFFICIENT, "gate_not_satisfied"

    return ComparisonReport(
        version=COMPARISON_VERSION,
        workload_digest=workload.digest,
        gate_digest=declared_gate.digest,
        registered_properties_digest=handwritten_summary.evaluation.registered_properties_digest,
        trial_count=len(expected),
        handwritten=handwritten_summary,
        dspy=dspy_summary,
        quality_deltas=quality_deltas,
        resource_deltas=resource_deltas,
        hard_quality_regressions=hard_regressions,
        hard_quality_improvements=hard_improvements,
        disposition=disposition,
        reason=reason,
    )


__all__ = [
    "COMPARISON_VERSION",
    "DEFAULT_HARD_QUALITY_METRICS",
    "DSPY_ARM",
    "HANDWRITTEN_ARM",
    "MAX_ARM_TRIALS",
    "MAX_WORKLOAD_ITEMS",
    "QUALITY_METRICS",
    "RESOURCE_METRICS",
    "WORKLOAD_ID",
    "Arm",
    "ArmSummary",
    "ArmTrial",
    "ComparisonDisposition",
    "ComparisonError",
    "ComparisonGate",
    "ComparisonReport",
    "ComparisonWorkload",
    "PairingIncomparable",
    "QualityDirection",
    "ResourceUse",
    "SignedRational",
    "WorkloadItem",
    "compare_arms",
    "default_gate",
    "parse_document",
    "parse_workload_bytes",
]
