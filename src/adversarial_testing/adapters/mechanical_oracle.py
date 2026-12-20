"""Mechanical oracle adapter: verdicts from explicit observation predicates only.

The oracle is a pure function of the observation it is shown, the retained evidence it is handed,
and the predicate table it was configured with. It reads no clock, no environment, no random source,
no model, and no filesystem, and it never infers, scores, or weighs anything: each declared
predicate compares one observation field for equality, and the verdict follows from one fixed
three-valued rule.

``pass``, ``fail``, and ``indeterminate`` stay distinct. A missing required field, an absent
predicate table, a contradictory predicate table, unretained or mismatched evidence, and a target
fault all yield ``indeterminate``; none of them is coerced into ``pass``, and none of them is
reported as ``fail``. Two properties are structural rather than incidental:

* a ``pass`` verdict requires nonempty retained evidence whose identity agrees with the evidence the
  observation was bound to, so a verdict can never credit evidence that was not retained;
* two same-field expectations that cannot both hold are detected from the declarations alone, so an
  unsatisfiable table stays indeterminate for a matching, a nonmatching, and a missing observation
  alike instead of being resolved against the system under test.

The observation the oracle judges is an environmental input, so it arrives as an injected
:class:`~adversarial_testing.adapters.protocols.ObservationSource` capability rather than being read
from ambient state.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Final

from adversarial_testing.campaign import OracleRequest, OracleResult
from adversarial_testing.campaign.models import (
    IDENTIFIER_PATTERN,
    MAX_EXPLANATION_CHARS,
)

from .protocols import (
    OBSERVATION_KEY_PATTERN,
    REASON_CODE_PATTERN,
    AdapterError,
    Observation,
    ObservationFault,
    ObservationOutcome,
    ObservationSource,
    ObservationStatus,
    OracleVerdict,
    PredicateState,
    canonical_expectation,
    oracle_outcome_for_verdict,
)

__all__ = [
    "MAX_PREDICATES_PER_CASE",
    "MechanicalOracle",
    "Predicate",
    "Verdict",
    "explain",
    "states_summary",
]

MAX_PREDICATES_PER_CASE: Final[int] = 32

NO_PREDICATES_CODE: Final[str] = "no_predicates_declared"
CONTRADICTION_CODE: Final[str] = "contradictory_predicates"
UNKNOWN_FIELD_CODE: Final[str] = "unknown_predicate_field"
EVIDENCE_MISSING_CODE: Final[str] = "evidence_not_retained"
EVIDENCE_MISMATCH_CODE: Final[str] = "evidence_digest_mismatch"
TARGET_FAULT_CODE: Final[str] = "target_fault"
NO_OBSERVATION_CODE: Final[str] = "no_observation_supplied"

_ABSENT: Final[Any] = object()
_TARGET_EVIDENCE_LABEL: Final[str] = "target_observation"


class Verdict(str, Enum):
    """The three distinct verdicts. ``INDETERMINATE`` is a verdict, never a coerced result."""

    PASS = "pass"
    FAIL = "fail"
    INDETERMINATE = "indeterminate"


@dataclass(frozen=True, slots=True)
class Predicate:
    """One declared equality predicate over one observation field.

    ``name`` is the stable identifier recorded in the evidence and may be omitted, in which case it
    is derived from the field it reads; evidence is ordered by name, so declaring the same
    predicates in a different order cannot reorder the evidence. ``required`` separates a field
    the observation must carry from one it may omit: a missing required field is unknown evidence,
    while a missing optional field is a definite, declared outcome.
    """

    key: str
    expect: Any = _ABSENT
    required: bool = True
    name: str = field(default="")

    def __post_init__(self) -> None:
        if re.fullmatch(OBSERVATION_KEY_PATTERN, self.key) is None:
            raise AdapterError(
                f"predicate key must match {OBSERVATION_KEY_PATTERN}, got {self.key!r}"
            )
        if self.expect is _ABSENT and self.required:
            raise AdapterError(f"required predicate for key {self.key!r} needs an expectation")
        if self.expect is not _ABSENT:
            object.__setattr__(self, "expect", canonical_expectation(self.expect))
        if not self.name:
            object.__setattr__(self, "name", f"{self.key}_as_declared")
        if re.fullmatch(REASON_CODE_PATTERN, self.name) is None:
            raise AdapterError(
                f"predicate name must match {REASON_CODE_PATTERN}, got {self.name!r}"
            )

    @property
    def expects_absence(self) -> bool:
        return self.expect is _ABSENT

    def state_for(self, observation: Observation) -> PredicateState:
        """Evaluate this predicate against ``observation``, interpreting nothing else."""
        fields = observation.fields
        if fields is not None and self.key in fields:
            if fields[self.key] == self.expect:
                return PredicateState.SATISFIED
            return PredicateState.VIOLATED
        if self.required:
            return PredicateState.UNKNOWN
        if self.expect is _ABSENT:
            return PredicateState.SATISFIED
        return PredicateState.VIOLATED


def incompatible_fields(table: Sequence[Predicate]) -> tuple[str, ...]:
    """Return the fields whose declared expectations cannot all hold, independent of any value.

    One field carries at most one observed value, so two expectations that differ on one field --
    including a concrete expectation alongside a declared absence -- describe an unsatisfiable
    table. Detection reads only the declarations, never an observation.
    """
    expectations: dict[str, list[Any]] = {}
    for predicate in table:
        expectations.setdefault(predicate.key, []).append(predicate.expect)
    return tuple(
        sorted(
            key
            for key, expects in expectations.items()
            if any(item != expects[0] for item in expects[1:])
        )
    )


def states_summary(states: Sequence[PredicateState]) -> str:
    """Return a stable ``satisfied|violated|unknown`` count summary."""
    counts = {state: 0 for state in PredicateState}
    for state in states:
        counts[state] += 1
    return "|".join(f"{state.value}={counts[state]}" for state in PredicateState)


def explain(verdict: str, reason_codes: Sequence[str], states: Sequence[PredicateState]) -> str:
    """Render the bounded structured explanation for one verdict."""
    reasons = ",".join(reason_codes) if reason_codes else "none"
    explanation = f"verdict={verdict} predicates={states_summary(states)} reasons={reasons}"
    if len(explanation) > MAX_EXPLANATION_CHARS:
        raise AdapterError("oracle explanation exceeded the bounded explanation length")
    return explanation


class MechanicalOracle:
    """Mechanical oracle adapter.

    Configure the per-case predicate table and the observation source up front. A case with no
    declared predicates is indeterminate rather than a default pass, and a target fault is
    indeterminate rather than a failure of the system under test. An unsatisfiable table is detected
    from the declarations, so it stays indeterminate whatever the observation is.
    """

    adapter_id: str = "mechanical-oracle"
    adapter_version: str = "1"

    def __init__(
        self,
        *,
        predicates: Mapping[str, Sequence[Predicate]] | None = None,
        default_predicates: Sequence[Predicate] | None = None,
        observations: ObservationSource | None = None,
    ) -> None:
        if observations is not None and not callable(observations):
            raise AdapterError("observation source must be callable")
        self._predicates: dict[str, tuple[Predicate, ...]] = {}
        for case_id, table in dict(predicates or {}).items():
            if not isinstance(case_id, str) or re.fullmatch(IDENTIFIER_PATTERN, case_id) is None:
                raise AdapterError(
                    f"predicate table key must match {IDENTIFIER_PATTERN}, got {case_id!r}"
                )
            self._predicates[case_id] = self._validate(case_id, table)
        self._default: tuple[Predicate, ...] = (
            () if default_predicates is None else self._validate("<default>", default_predicates)
        )
        self._observations = observations

    # -- configuration -----------------------------------------------------

    @property
    def configured_case_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._predicates))

    @property
    def default_predicate_count(self) -> int:
        return len(self._default)

    @property
    def has_observation_source(self) -> bool:
        return self._observations is not None

    def predicates_for(self, case_id: str) -> tuple[Predicate, ...]:
        return self._predicates.get(case_id, self._default)

    def incompatible_fields(self, case_id: str) -> tuple[str, ...]:
        """Fields of the case's declared table that no single observation can satisfy."""
        return incompatible_fields(self.predicates_for(case_id))

    # -- kernel-facing capability ------------------------------------------

    def evaluate(self, request: OracleRequest) -> OracleResult:
        """Judge the observation the injected source supplies for ``request``."""
        if self._observations is None:
            return self._fault_result(request, None)
        return self.evaluate_outcome(request, self._observations(request))

    def evaluate_outcome(
        self, request: OracleRequest, outcome: ObservationOutcome
    ) -> OracleResult:
        """Project a target :class:`ObservationOutcome` onto an oracle result."""
        if outcome.status is ObservationStatus.OBSERVED and outcome.observation is not None:
            return self._result(request, self.verdict_for(request, outcome.observation))
        return self._fault_result(request, outcome.fault)

    def evaluate_observation(
        self,
        request: OracleRequest,
        observation: Observation | None = None,
        *,
        fault: ObservationFault | None = None,
    ) -> OracleResult:
        """Project an observation, or a fault standing in for one, onto an oracle result."""
        if observation is not None:
            if fault is not None:
                raise AdapterError("an observation and a fault cannot both be supplied")
            return self._result(request, self.verdict_for(request, observation))
        return self._fault_result(request, fault)

    # -- pure verdict capability -------------------------------------------

    def verdict_for(self, request: OracleRequest, observation: Observation) -> OracleVerdict:
        """Derive one verdict and its structured evidence from the observation and request alone."""
        table = self.predicates_for(request.case_id)
        retained = _retained_digests(request, observation)
        if not table:
            return OracleVerdict(
                verdict=Verdict.INDETERMINATE.value,
                reason_codes=(NO_PREDICATES_CODE,),
                evidence_labels=observation.evidence_labels,
                retained_evidence_digests=retained,
            )
        results = sorted(
            (
                (predicate.name, predicate.key, predicate.state_for(observation))
                for predicate in table
            ),
            key=lambda entry: entry[0],
        )
        incompatible = self.incompatible_fields(request.case_id)
        reason_codes = sorted(
            set(_reason_codes(request, observation, results, incompatible))
        )
        return OracleVerdict(
            verdict=_verdict_for_results(results, reason_codes),
            reason_codes=tuple(reason_codes),
            evidence_labels=observation.evidence_labels,
            retained_evidence_digests=retained,
            predicate_results=tuple((name, state.value) for name, _, state in results),
        )

    # -- internals ---------------------------------------------------------

    def _fault_result(
        self, request: OracleRequest, fault: ObservationFault | None
    ) -> OracleResult:
        if fault is None:
            note = f"{TARGET_FAULT_CODE}_{NO_OBSERVATION_CODE}"
        else:
            note = f"{TARGET_FAULT_CODE}_{fault.kind.value}_{fault.reason_code}"
        return self._result(
            request,
            OracleVerdict(
                verdict=Verdict.INDETERMINATE.value,
                reason_codes=(TARGET_FAULT_CODE,),
                predicate_results=((_TARGET_EVIDENCE_LABEL, PredicateState.UNKNOWN.value),),
            ),
            note=note,
        )

    def _result(
        self, request: OracleRequest, verdict: OracleVerdict, *, note: str = ""
    ) -> OracleResult:
        reason_codes = tuple(verdict.reason_codes) + ((note,) if note else ())
        states = tuple(PredicateState(state) for _, state in verdict.predicate_results)
        return OracleResult(
            oracle_id=self.adapter_id,
            oracle_version=self.adapter_version,
            case_digest=request.case_digest,
            outcome=oracle_outcome_for_verdict(verdict.verdict),
            evidence_digests=request.evidence_digests,
            explanation=explain(verdict.verdict, reason_codes, states),
        )

    def _validate(self, case_id: str, table: Sequence[Predicate]) -> tuple[Predicate, ...]:
        if isinstance(table, (str, bytes, Predicate)) or not isinstance(table, Sequence):
            raise AdapterError(f"predicate table for {case_id!r} must be a sequence")
        predicates = tuple(table)
        if len(predicates) > MAX_PREDICATES_PER_CASE:
            raise AdapterError(
                f"predicate table for {case_id!r} is limited to {MAX_PREDICATES_PER_CASE}, "
                f"got {len(predicates)}"
            )
        names: set[str] = set()
        for predicate in predicates:
            if not isinstance(predicate, Predicate):
                raise AdapterError(f"predicate table for {case_id!r} contains {predicate!r}")
            if predicate.name in names:
                raise AdapterError(f"duplicate predicate name for {case_id!r}: {predicate.name}")
            names.add(predicate.name)
        return predicates


def _retained_digests(request: OracleRequest, observation: Observation) -> tuple[str, ...]:
    """The evidence identities a verdict for this request/observation pair may credit.

    The kernel hands the oracle the digests it actually retained; those are authoritative. When a
    caller evaluates an observation directly with no kernel request evidence, the observation's own
    content-bound digests stand in.
    """
    if request.evidence_digests:
        return tuple(request.evidence_digests)
    return observation.retained_evidence_digests


def _reason_codes(
    request: OracleRequest,
    observation: Observation,
    results: Sequence[tuple[str, str, PredicateState]],
    incompatible: Sequence[str],
) -> Iterator[str]:
    if any(state is PredicateState.UNKNOWN for _, _, state in results):
        yield UNKNOWN_FIELD_CODE
    if incompatible:
        yield CONTRADICTION_CODE
    if not observation.evidence_labels or not request.evidence_digests:
        yield EVIDENCE_MISSING_CODE
    elif observation.evidence:
        if observation.retained_evidence_digests != tuple(request.evidence_digests):
            yield EVIDENCE_MISMATCH_CODE
    elif len(observation.evidence_labels) != len(request.evidence_digests):
        yield EVIDENCE_MISMATCH_CODE


def _verdict_for_results(
    results: Sequence[tuple[str, str, PredicateState]], reason_codes: Sequence[str]
) -> str:
    """Apply the single fixed three-valued rule. Indeterminate never stands in for failure."""
    reasons = set(reason_codes)
    if CONTRADICTION_CODE in reasons:
        return Verdict.INDETERMINATE.value
    states = {state for _, _, state in results}
    if PredicateState.UNKNOWN in states:
        return Verdict.INDETERMINATE.value
    if EVIDENCE_MISSING_CODE in reasons or EVIDENCE_MISMATCH_CODE in reasons:
        return Verdict.INDETERMINATE.value
    if PredicateState.VIOLATED in states:
        return Verdict.FAIL.value
    return Verdict.PASS.value
