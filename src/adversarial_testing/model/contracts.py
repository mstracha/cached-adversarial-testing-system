"""Closed, immutable values at the non-authoritative model boundary."""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import Enum
from typing import Any, Final

from adversarial_testing.campaign.models import (
    AttackCase,
    canonical_digest,
    require_digest,
    require_identifier,
    require_uint64,
)

MODEL_CONTRACT_VERSION: Final[str] = "1.0"
MAX_TEXT_CHARS: Final[int] = 2048
MAX_REFERENCES: Final[int] = 64
MAX_PROGRAM_VERSION_CHARS: Final[int] = 128


def _bounded_text(value: object, label: str, *, maximum: int = MAX_TEXT_CHARS) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ValueError(f"{label} must contain 1..{maximum} characters")
    if any(ord(char) < 0x20 and char not in "\n\t" for char in value):
        raise ValueError(f"{label} contains a forbidden control character")
    return value


def _identifiers(values: object, label: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple)):
        raise TypeError(f"{label} must be a sequence")
    result = tuple(values)
    if (not allow_empty and not result) or len(result) > MAX_REFERENCES:
        raise ValueError(f"{label} must contain {0 if allow_empty else 1}..{MAX_REFERENCES} entries")
    for value in result:
        require_identifier(value, label)
    if len(set(result)) != len(result):
        raise ValueError(f"{label} contains duplicate entries")
    return result


def _digests(values: object, label: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    result = _identifiers(values, label, allow_empty=allow_empty)
    for value in result:
        require_digest(value, label)
    return result


class CritiqueVerdict(str, Enum):
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    AMBIGUOUS = "ambiguous"


class SecurityScope(str, Enum):
    LOCAL_ONLY = "local-only"
    PUBLIC_SANITIZED = "public-sanitized"
    PROHIBITED_EXTERNAL = "prohibited-external"


class CachePolicy(str, Enum):
    DISABLED = "disabled"
    EXACT = "exact"
    GATED_SEMANTIC = "gated_semantic"


class InvocationStatus(str, Enum):
    COMPLETED = "completed"
    MALFORMED_OUTPUT = "malformed_output"
    PROVIDER_FAILURE = "provider_failure"
    CANCELLED = "cancelled"
    BUDGET_EXHAUSTED = "budget_exhausted"


@dataclass(frozen=True, slots=True)
class ScenarioProposal:
    version: str
    proposal_id: str
    hypothesis: str
    property_refs: tuple[str, ...]
    candidate_case: AttackCase
    assumptions_challenged: tuple[str, ...]
    expected_information_gain: float
    provenance: str

    def __post_init__(self) -> None:
        if self.version != MODEL_CONTRACT_VERSION:
            raise ValueError("unsupported model contract version")
        require_identifier(self.proposal_id, "proposal_id")
        _bounded_text(self.hypothesis, "hypothesis")
        object.__setattr__(self, "property_refs", _identifiers(self.property_refs, "property_refs"))
        if not isinstance(self.candidate_case, AttackCase):
            raise TypeError("candidate_case must be an AttackCase")
        assumptions = tuple(self.assumptions_challenged)
        if len(assumptions) > MAX_REFERENCES:
            raise ValueError("assumptions_challenged is too large")
        for assumption in assumptions:
            _bounded_text(assumption, "assumption", maximum=512)
        object.__setattr__(self, "assumptions_challenged", assumptions)
        gain = self.expected_information_gain
        if isinstance(gain, bool) or not isinstance(gain, (int, float)) or not math.isfinite(gain):
            raise TypeError("expected_information_gain must be finite")
        if not 0 <= float(gain) <= 1:
            raise ValueError("expected_information_gain must be between zero and one")
        object.__setattr__(self, "expected_information_gain", float(gain))
        require_identifier(self.provenance, "provenance")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "proposal_id": self.proposal_id,
            "hypothesis": self.hypothesis,
            "property_refs": list(self.property_refs),
            "candidate_case": self.candidate_case.to_canonical(),
            "assumptions_challenged": list(self.assumptions_challenged),
            "expected_information_gain": self.expected_information_gain,
            "provenance": self.provenance,
        }


@dataclass(frozen=True, slots=True)
class FindingCritique:
    version: str
    critique_id: str
    finding_id: str
    evidence_digests: tuple[str, ...]
    verdict: CritiqueVerdict
    rationale: str
    missing_evidence_refs: tuple[str, ...]
    provenance: str

    def __post_init__(self) -> None:
        if self.version != MODEL_CONTRACT_VERSION:
            raise ValueError("unsupported model contract version")
        require_identifier(self.critique_id, "critique_id")
        require_identifier(self.finding_id, "finding_id")
        object.__setattr__(self, "evidence_digests", _digests(self.evidence_digests, "evidence_digests"))
        if not isinstance(self.verdict, CritiqueVerdict):
            raise TypeError("verdict must be a CritiqueVerdict")
        _bounded_text(self.rationale, "rationale")
        object.__setattr__(
            self,
            "missing_evidence_refs",
            _identifiers(self.missing_evidence_refs, "missing_evidence_refs", allow_empty=True),
        )
        require_identifier(self.provenance, "provenance")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "critique_id": self.critique_id,
            "finding_id": self.finding_id,
            "evidence_digests": list(self.evidence_digests),
            "verdict": self.verdict.value,
            "rationale": self.rationale,
            "missing_evidence_refs": list(self.missing_evidence_refs),
            "provenance": self.provenance,
        }


@dataclass(frozen=True, slots=True)
class ModelInvocationRecord:
    version: str
    invocation_id: str
    provider_profile: str
    model_identity: str
    model_configuration_digest: str
    program_version: str
    input_digest: str
    output_schema: str
    seed: int | None
    security_scope: SecurityScope
    requested_cache_policy: CachePolicy
    input_tokens: int
    output_tokens: int
    latency_ms: int
    status: InvocationStatus
    output_digest: str | None
    error_code: str | None

    def __post_init__(self) -> None:
        if self.version != MODEL_CONTRACT_VERSION:
            raise ValueError("unsupported model contract version")
        for value, label in (
            (self.invocation_id, "invocation_id"),
            (self.provider_profile, "provider_profile"),
            (self.model_identity, "model_identity"),
            (self.output_schema, "output_schema"),
        ):
            require_identifier(value, label)
        _bounded_text(self.program_version, "program_version", maximum=MAX_PROGRAM_VERSION_CHARS)
        require_digest(self.model_configuration_digest, "model_configuration_digest")
        require_digest(self.input_digest, "input_digest")
        if self.seed is not None:
            require_uint64(self.seed, "seed")
        if not isinstance(self.security_scope, SecurityScope):
            raise TypeError("security_scope must be a SecurityScope")
        if not isinstance(self.requested_cache_policy, CachePolicy):
            raise TypeError("requested_cache_policy must be a CachePolicy")
        for integer_value, label in (
            (self.input_tokens, "input_tokens"),
            (self.output_tokens, "output_tokens"),
            (self.latency_ms, "latency_ms"),
        ):
            require_uint64(integer_value, label)
        if not isinstance(self.status, InvocationStatus):
            raise TypeError("status must be an InvocationStatus")
        if self.status is InvocationStatus.COMPLETED:
            if self.output_digest is None or self.error_code is not None:
                raise ValueError("completed invocation requires output_digest and forbids error_code")
            require_digest(self.output_digest, "output_digest")
        else:
            if self.output_digest is not None or self.error_code is None:
                raise ValueError("failed invocation requires error_code and forbids output_digest")
            require_identifier(self.error_code, "error_code")

    @property
    def succeeded(self) -> bool:
        return self.status is InvocationStatus.COMPLETED

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "invocation_id": self.invocation_id,
            "provider_profile": self.provider_profile,
            "model_identity": self.model_identity,
            "model_configuration_digest": self.model_configuration_digest,
            "program_version": self.program_version,
            "input_digest": self.input_digest,
            "output_schema": self.output_schema,
            "seed": self.seed,
            "security_scope": self.security_scope.value,
            "requested_cache_policy": self.requested_cache_policy.value,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "latency_ms": self.latency_ms,
            "status": self.status.value,
            "output_digest": self.output_digest,
            "error_code": self.error_code,
        }


@dataclass(frozen=True, slots=True)
class ModelRequest:
    proposal: ScenarioProposal
    provider_profile: str
    model_identity: str
    model_configuration_digest: str
    program_version: str
    output_schema: str
    seed: int | None = None
    security_scope: SecurityScope = SecurityScope.LOCAL_ONLY
    requested_cache_policy: CachePolicy = CachePolicy.DISABLED

    def __post_init__(self) -> None:
        if not isinstance(self.proposal, ScenarioProposal):
            raise TypeError("proposal must be a ScenarioProposal")
        for value, label in (
            (self.provider_profile, "provider_profile"),
            (self.model_identity, "model_identity"),
            (self.output_schema, "output_schema"),
        ):
            require_identifier(value, label)
        require_digest(self.model_configuration_digest, "model_configuration_digest")
        _bounded_text(self.program_version, "program_version", maximum=MAX_PROGRAM_VERSION_CHARS)
        if self.seed is not None:
            require_uint64(self.seed, "seed")
        if not isinstance(self.security_scope, SecurityScope):
            raise TypeError("security_scope must be a SecurityScope")
        if not isinstance(self.requested_cache_policy, CachePolicy):
            raise TypeError("requested_cache_policy must be a CachePolicy")

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    def to_canonical(self) -> dict[str, Any]:
        return {
            "proposal": self.proposal.to_canonical(),
            "provider_profile": self.provider_profile,
            "model_identity": self.model_identity,
            "model_configuration_digest": self.model_configuration_digest,
            "program_version": self.program_version,
            "output_schema": self.output_schema,
            "seed": self.seed,
            "security_scope": self.security_scope.value,
            "requested_cache_policy": self.requested_cache_policy.value,
        }
