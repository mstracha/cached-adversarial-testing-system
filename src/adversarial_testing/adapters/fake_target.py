"""Deterministic in-process fake target adapter.

The fake target maps declared attack cases onto fixed observations. It is a pure function of its
constructor configuration and the request it is handed: it reads no clock, no environment variable,
no random source, no filesystem, and no socket, and it never raises to report a fault. A timeout, an
unavailable target, and a malformed result are all returned as bounded
:class:`~adversarial_testing.adapters.protocols.ObservationFault` values.

Every environmental input is explicit:

* the declared per-case behaviour is constructor data, validated once at construction,
* elapsed time is read only from the injected ``elapsed`` callable,
* evidence content identity is read only from the injected :class:`ContentIdentity` capability,
* the artifact namespace is the request's own namespace, never an ambient default.

Generated evidence identity is content-bound: one digest is derived from the canonical observation
content together with the evidence label it is retained under (and the case identity, so two cases
never share one evidence reference by accident). Equivalent observations therefore keep one digest
across executions, and any change to the observed content changes it.

:func:`FakeTarget.observe_case` mutates nothing, so repeated executions of the same case produce an
identical observation and identical bounded error values. Only the kernel-facing
:func:`FakeTarget.execute_case` records that a case was executed.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from adversarial_testing.campaign import (
    CaseRequest,
    MalformedReportError,
    TargetReport,
    canonical_digest,
)
from adversarial_testing.campaign.models import (
    IDENTIFIER_PATTERN,
    MAX_ARTIFACT_PATHS,
    MAX_EXPLANATION_CHARS,
    require_digest,
    require_uint64,
)

from .protocols import (
    REASON_CODE_PATTERN,
    AdapterError,
    CaseIdentity,
    ContentIdentity,
    ElapsedClock,
    EvidenceBinding,
    Observation,
    ObservationFault,
    ObservationOutcome,
    ObservationSource,
    OracleRequest,
    TargetFaultKind,
    UnavailableReason,
)

__all__ = [
    "DEFAULT_ARTIFACT_BYTES",
    "DEFAULT_STEPS",
    "MAX_DECLARED_ARTIFACT_PATHS",
    "CaseFault",
    "DeclaredCase",
    "FakeTarget",
]

DEFAULT_STEPS: Final[int] = 1
DEFAULT_ARTIFACT_BYTES: Final[int] = 64
#: The integrated ``TargetReport`` artifact-path ceiling. A declaration above it can never be
#: reported, so it is rejected during construction rather than at path-allocation time.
MAX_DECLARED_ARTIFACT_PATHS: Final[int] = MAX_ARTIFACT_PATHS
_ARTIFACT_EXTENSION: Final[str] = "json"
_CODE_PATTERN: Final[re.Pattern[str]] = re.compile(REASON_CODE_PATTERN)


@dataclass(frozen=True, slots=True)
class CaseFault:
    """One injected fault for a declared case.

    A declared fault replaces the observation on every execution of that case, so a fault is
    reproducible without any randomness and repeated executions return an identical fault.
    """

    kind: TargetFaultKind
    reason_code: str
    detail: str = ""
    elapsed_ms: int | None = None

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "kind", TargetFaultKind(self.kind))
        except ValueError:
            raise AdapterError(
                f"fault kind must be one of TargetFaultKind, got {self.kind!r}"
            ) from None
        if not isinstance(self.reason_code, str) or _CODE_PATTERN.fullmatch(self.reason_code) is None:
            raise AdapterError(
                f"reason_code must match {REASON_CODE_PATTERN}, got {self.reason_code!r}"
            )
        if not isinstance(self.detail, str) or len(self.detail) > MAX_EXPLANATION_CHARS:
            raise AdapterError(f"fault detail is limited to {MAX_EXPLANATION_CHARS} characters")
        if self.elapsed_ms is not None:
            try:
                require_uint64(self.elapsed_ms, "elapsed_ms")
            except (TypeError, ValueError) as error:
                raise AdapterError(str(error)) from error


@dataclass(frozen=True, slots=True)
class DeclaredCase:
    """The fixed observation a fake target declares for one attack case.

    ``evidence_labels`` name the evidence items the case produces. When ``evidence_digests`` are
    omitted, the target derives one content identity per label from the canonical observation
    content with the injected capability, so evidence identity stays an explicit capability rather
    than an ambient hash.
    """

    observations: tuple[tuple[str, Any], ...] = ()
    evidence_labels: tuple[str, ...] = ()
    steps: int = DEFAULT_STEPS
    artifact_bytes: int = DEFAULT_ARTIFACT_BYTES
    artifact_count: int = 0
    evidence_digests: tuple[str, ...] = ()
    fault: CaseFault | None = None

    def __post_init__(self) -> None:
        # Scalar bounds come first: an oversized artifact count is rejected here, before any
        # sequence is copied and before any artifact path can be allocated for it.
        require_uint64(self.steps, "steps")
        require_uint64(self.artifact_bytes, "artifact_bytes")
        require_uint64(self.artifact_count, "artifact_count")
        if self.artifact_count > MAX_DECLARED_ARTIFACT_PATHS:
            raise AdapterError(
                f"artifact_count is limited to {MAX_DECLARED_ARTIFACT_PATHS} reported artifact "
                f"paths, got {self.artifact_count}"
            )
        object.__setattr__(self, "observations", tuple(self.observations))
        object.__setattr__(self, "evidence_labels", tuple(self.evidence_labels))
        object.__setattr__(self, "evidence_digests", tuple(self.evidence_digests))
        for digest in self.evidence_digests:
            try:
                require_digest(digest, "declared evidence digest")
            except ValueError as error:
                raise AdapterError(str(error)) from error
        if self.fault is not None and not isinstance(self.fault, CaseFault):
            raise AdapterError("fault must be a CaseFault instance")


class FakeTarget:
    """Deterministic fake target adapter.

    Construct with the complete declared case table plus the explicit capabilities the behaviour
    needs. A case with no declaration is reported as an unavailable fault rather than guessed at,
    and the adapter exposes no method that mutates its configuration.
    """

    adapter_id: str = "fake-target"
    adapter_version: str = "1"

    def __init__(
        self,
        *,
        cases: Mapping[str, DeclaredCase] | None = None,
        content_identity: ContentIdentity | None = None,
        elapsed: ElapsedClock | None = None,
        unavailable_reason: UnavailableReason = UnavailableReason.NOT_PROVISIONED,
    ) -> None:
        if content_identity is not None and not callable(content_identity):
            raise AdapterError("content identity capability must be callable")
        if elapsed is not None and not callable(elapsed):
            raise AdapterError("elapsed capability must be callable")
        self._declared: dict[str, DeclaredCase] = {}
        self._observations: dict[str, Observation] = {}
        for case_id, declared in dict(cases or {}).items():
            if not isinstance(case_id, str) or re.fullmatch(IDENTIFIER_PATTERN, case_id) is None:
                raise AdapterError(
                    f"declared case id must match {IDENTIFIER_PATTERN}, got {case_id!r}"
                )
            self._declared[case_id] = self._validate(case_id, declared)
        self._content_identity: ContentIdentity = (
            canonical_digest if content_identity is None else content_identity
        )
        self._elapsed = elapsed
        self._unavailable_reason = UnavailableReason(unavailable_reason)
        self._executions: dict[str, int] = {}

    # -- configuration -----------------------------------------------------

    @property
    def declared_case_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._declared))

    @property
    def unavailable_reason(self) -> UnavailableReason:
        return self._unavailable_reason

    def declared_observation(self, case_id: str) -> Observation | None:
        """The fixed observation content declared for ``case_id``, before any execution."""
        return self._observations.get(case_id)

    def execution_count(self, case_id: str) -> int:
        """How many times this adapter has been asked to execute ``case_id``."""
        return self._executions.get(case_id, 0)

    # -- pure observation capability ---------------------------------------

    def observe_case(self, request: CaseRequest) -> ObservationOutcome:
        """Return the declared observation or fault for ``request``. Pure, and does no I/O."""
        return self._observe(request)

    def observation_source(self) -> ObservationSource:
        """Return the oracle-facing observation source bound to this target.

        The oracle is handed an :class:`OracleRequest`, so this is how the observation a verdict
        rests on reaches it without either adapter holding ambient state.
        """

        def source(request: OracleRequest) -> ObservationOutcome:
            return self._observe(request)

        return source

    def _observe(self, request: CaseIdentity) -> ObservationOutcome:
        declared = self._declared.get(request.case_id)
        if declared is None:
            return self._fault(
                TargetFaultKind.UNAVAILABLE,
                self._unavailable_reason.value,
                f"case {request.case_id} is not declared",
            )
        fault = declared.fault
        if fault is None:
            observation = self._observations[request.case_id]
            return ObservationOutcome.observed(
                self._bound(request, observation, self._bindings(request, observation))
            )
        return self._fault(fault.kind, fault.reason_code, fault.detail, fault.elapsed_ms)

    # -- kernel-facing capability ------------------------------------------

    def execute_case(self, request: CaseRequest) -> TargetReport:
        """Project the declared observation onto the kernel-facing report.

        A fault raises :class:`MalformedReportError`: the kernel records an adapter exception as a
        target error, so a case with no observation can never be charged as a result.
        """
        outcome = self.observe_case(request)
        self._executions[request.case_id] = self._executions.get(request.case_id, 0) + 1
        if not outcome.is_observed or outcome.observation is None:
            fault = outcome.fault
            assert fault is not None
            raise MalformedReportError(
                f"target produced no observation ({fault.kind.value}:{fault.reason_code})"
            )
        observation = outcome.observation
        return TargetReport(
            evidence_digests=observation.retained_evidence_digests,
            artifact_paths=self.artifact_paths(request),
            steps=observation.steps,
            artifact_bytes=observation.artifact_bytes,
        )

    def evidence_digests(
        self, request: CaseIdentity, observation: Observation
    ) -> tuple[str, ...]:
        """Return the observation's evidence digests in evidence-label order."""
        return tuple(binding.digest for binding in self._bindings(request, observation))

    def artifact_paths(self, request: CaseRequest) -> tuple[str, ...]:
        """Return the declared artifact paths inside the request's own namespace."""
        declared = self._declared.get(request.case_id)
        count = 0 if declared is None else declared.artifact_count
        return tuple(
            f"{request.namespace}/{request.case_digest}/{index:02d}.{_ARTIFACT_EXTENSION}"
            for index in range(count)
        )

    # -- internals ---------------------------------------------------------

    def _bindings(
        self, request: CaseIdentity, observation: Observation
    ) -> tuple[EvidenceBinding, ...]:
        """Pair each evidence label with the content identity retained under it."""
        declared = self._declared.get(request.case_id)
        labels = observation.evidence_labels
        if declared is None or not labels:
            return ()
        if declared.evidence_digests:
            return tuple(
                EvidenceBinding(label, digest)
                for label, digest in zip(declared.evidence_labels, declared.evidence_digests)
            )
        return tuple(
            EvidenceBinding(
                label,
                self._content_identity(
                    {
                        "case_digest": request.case_digest,
                        "case_id": request.case_id,
                        "content": _observation_content(observation),
                        "label": label,
                    }
                ),
            )
            for label in labels
        )

    def _bound(
        self,
        request: CaseIdentity,
        observation: Observation,
        bindings: tuple[EvidenceBinding, ...],
    ) -> Observation:
        if not bindings:
            return observation
        declared = observation.fields
        return Observation(
            fields={} if declared is None else dict(declared),
            evidence=bindings,
            evidence_labels=observation.evidence_labels,
            steps=observation.steps,
            artifact_bytes=observation.artifact_bytes,
        )

    def _fault(
        self,
        kind: TargetFaultKind,
        reason_code: str,
        detail: str,
        elapsed_ms: int | None = None,
    ) -> ObservationOutcome:
        return ObservationOutcome.failed(
            ObservationFault(
                kind=kind,
                reason_code=reason_code,
                detail=detail,
                elapsed_ms=self._read_elapsed(elapsed_ms),
            )
        )

    def _read_elapsed(self, declared: int | None) -> int | None:
        """A declared elapsed time is a fixed fact; the injected clock supplies the rest."""
        if declared is not None:
            return declared
        if self._elapsed is None:
            return None
        return self._elapsed()

    def _validate(self, case_id: str, declared: DeclaredCase) -> DeclaredCase:
        if not isinstance(declared, DeclaredCase):
            raise AdapterError(f"declared case {case_id!r} must be a DeclaredCase instance")
        try:
            observation = Observation(
                fields=dict(declared.observations),
                evidence_labels=declared.evidence_labels,
                steps=declared.steps,
                artifact_bytes=declared.artifact_bytes,
            )
        except (AdapterError, TypeError, ValueError) as error:
            raise AdapterError(f"declared case {case_id!r} is unusable: {error}") from error
        digests = declared.evidence_digests
        if digests:
            if len(digests) != len(declared.evidence_labels):
                raise AdapterError(
                    f"declared case {case_id!r} declares {len(digests)} evidence digests for "
                    f"{len(declared.evidence_labels)} evidence labels"
                )
            if len(set(digests)) != len(digests):
                raise AdapterError(f"declared case {case_id!r} declares duplicate digests")
        self._observations[case_id] = observation
        return declared


def _observation_content(observation: Observation) -> dict[str, Any]:
    """Canonical observation content that evidence identity is bound to.

    Retained-evidence bindings are excluded: they are derived from this content, so including them
    would let a previously derived digest change the digest derived next.
    """
    canonical = observation.to_canonical()
    canonical.pop("evidence", None)
    return canonical

