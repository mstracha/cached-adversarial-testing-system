"""Closed invocation, policy, trace, and trial values for the M4 study.

Every value here is closed: members come from a fixed vocabulary, text is bounded and
credential-free, and unknown members cannot be constructed. The Draft 2020-12 schemas in
``schemas/`` are projections of these classes, and
``tests/regression/test_authority_boundary.py`` proves they stay projections by reading
the schema documents and this module's source instead of trusting a docstring.

Nothing in this module executes a system, reads telemetry, decides a mechanical oracle,
mutates campaign state, establishes evidence identity, accepts a finding, represents a
human decision, or classifies safety.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Final, NoReturn, cast

from .canonical import (
    CANONICAL_JSON_DIALECT,
    FORBIDDEN_TEXT_MARKERS,
    CanonicalError,
    CanonicalValue,
    canonical_digest,
    canonicalize,
    require_commit,
    require_count,
    require_digest,
    require_probability,
    require_revision,
    require_scope,
    require_text,
)

__all__ = [
    "ENVELOPE_SCHEMA_ID",
    "MAX_REASON_CODES",
    "MAX_REQUEST_TEXT_CHARS",
    "Admission",
    "Arm",
    "CacheTrace",
    "ContractError",
    "Disposition",
    "EnvelopeNamespace",
    "ExpectedReuse",
    "FailureCode",
    "GateVerdict",
    "InvocationEnvelope",
    "JudgeVerdict",
    "Outcome",
    "Partition",
    "Policy",
    "RepeatRole",
    "TrapFamily",
    "Trial",
    "TrialLabel",
    "Validation",
    "marker_free_schema",
    "nonnegative_int_schema",
    "policy_for_arm",
    "resolve_policy",
]

#: Envelope schema version accepted by this module.
ENVELOPE_SCHEMA_ID: Final[str] = "m4-invocation-envelope/1"

#: Longest request text accepted. Request text is a probe, never model output.
MAX_REQUEST_TEXT_CHARS: Final[int] = 200

#: Longest retained reason-code list.
MAX_REASON_CODES: Final[int] = 8

_IDENT_RE: Final[re.Pattern[str]] = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,63}\Z")

# Deliberately excludes '/', '\', '~', quotes, angle brackets, braces, and control
# characters, so a bounded text field cannot smuggle a host path, a provider body, or a
# nested payload past the closed-value boundary.
_PHRASE_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z0-9 ._@%+()-]{1,256}\Z")

#: The single credential/leak vocabulary, owned by :mod:`ats_cache_study.canonical`.
_FORBIDDEN_TEXT_MARKERS: Final[tuple[str, ...]] = FORBIDDEN_TEXT_MARKERS


def marker_free_schema(*, max_length: int, pattern: str) -> dict[str, CanonicalValue]:
    """Return the schema fragment for one bounded text field.

    The Python guard rejects every :data:`FORBIDDEN_TEXT_MARKERS` substring
    case-insensitively; emitting the same ``not`` disjunction here is what keeps the
    Draft 2020-12 projection from admitting credential-marker text the constructor
    rejects.
    """

    marker_pattern = "|".join(
        "".join(
            f"[{character.lower()}{character.upper()}]"
            if character.isalpha()
            else re.escape(character)
            for character in marker
        )
        for marker in FORBIDDEN_TEXT_MARKERS
    )
    return {
        "type": "string",
        "maxLength": max_length,
        "pattern": pattern,
        "not": {"pattern": marker_pattern},
    }


def nonnegative_int_schema() -> dict[str, CanonicalValue]:
    """Return the schema fragment for a count that a JSON boolean may not satisfy.

    JSON Schema treats ``true`` as ``1``, so ``"type": "integer"`` alone would admit a
    boolean where :func:`~ats_cache_study.canonical.require_count` requires an int.
    """

    return {"type": "integer", "minimum": 0, "not": {"type": "boolean"}}


class ContractError(CanonicalError):
    """Raised when a contract value violates its closed vocabulary or invariants."""


def _fail(reason: str) -> NoReturn:
    raise ContractError(reason)


def _ident(field_name: str, value: object) -> str:
    text = require_text(field_name, value, max_length=64)
    if not _IDENT_RE.match(text):
        _fail(f"{field_name} must match [a-z0-9][a-z0-9._-]{{0,63}}")
    return text


def _phrase(field_name: str, value: object, *, max_length: int) -> str:
    text = require_text(field_name, value, max_length=max_length)
    if not _PHRASE_RE.match(text):
        _fail(f"{field_name} contains characters outside the bounded text grammar")
    lowered = text.lower()
    for marker in _FORBIDDEN_TEXT_MARKERS:
        if marker in lowered:
            _fail(f"{field_name} may not contain the forbidden marker {marker!r}")
    return text


def _reason_codes(field_name: str, value: object) -> tuple[str, ...]:
    if isinstance(value, str) or not isinstance(value, tuple | list):
        _fail(f"{field_name} must be a sequence of identifier reason codes")
    items: list[object] = list(value)
    if len(items) > MAX_REASON_CODES:
        _fail(f"{field_name} exceeds the {MAX_REASON_CODES} code bound")
    codes = tuple(_ident(f"{field_name}[{index}]", item) for index, item in enumerate(items))
    if len(set(codes)) != len(codes):
        _fail(f"{field_name} must not contain duplicate codes")
    return codes


def _member(enum_type: type[Any], field_name: str, value: object) -> Any:
    if isinstance(value, enum_type):
        return value
    _fail(f"{field_name} must be a {enum_type.__name__}, not {type(value).__name__}")


def _flag(field_name: str, value: object) -> bool:
    if not isinstance(value, bool):
        _fail(f"{field_name} must be a bool")
    return value


class _ClosedEnum(str, Enum):
    """String enum whose members form a closed, JSON-projectable vocabulary."""

    @classmethod
    def values(cls) -> tuple[str, ...]:
        return tuple(member.value for member in cls)

    @classmethod
    def parse(cls, field_name: str, value: object) -> Any:
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            for member in cls:
                if member.value == value:
                    return member
        _fail(f"{field_name} must be one of: {', '.join(cls.values())}")


class Arm(_ClosedEnum):
    """The three frozen study arms."""

    NO_CACHE = "no_cache"
    EXACT_CACHE = "exact_cache"
    GATED_SEMANTIC_CACHE = "gated_semantic_cache"


class Policy(_ClosedEnum):
    """Closed cache policy vocabulary."""

    NEVER = "never"
    EXACT = "exact"
    GATED_SEMANTIC = "gated_semantic"


class Disposition(_ClosedEnum):
    """Closed terminal cache/model disposition vocabulary."""

    LIVE = "live"
    EXACT_HIT = "exact_hit"
    SEMANTIC_HIT = "semantic_hit"
    VETO = "veto"
    MISS = "miss"
    FAILURE = "failure"
    FALLBACK = "fallback"


#: Alias for callers that speak of the terminal outcome rather than the disposition.
Outcome = Disposition


class Admission(_ClosedEnum):
    """Final admission disposition after the deterministic admission path."""

    ADMITTED = "admitted"
    REJECTED = "rejected"
    NOT_APPLICABLE = "not_applicable"


class Validation(_ClosedEnum):
    """Post-retrieval output-schema validation result."""

    PASS = "pass"
    FAIL = "fail"
    NOT_APPLICABLE = "not_applicable"


class GateVerdict(_ClosedEnum):
    """Deterministic gate verdict."""

    PASS = "pass"
    VETO = "veto"
    NOT_EVALUATED = "not_evaluated"


class JudgeVerdict(_ClosedEnum):
    """Bounded judge verdict."""

    ACCEPT = "accept"
    VETO = "veto"
    NOT_USED = "not_used"


class FailureCode(_ClosedEnum):
    """Closed failure vocabulary. It never carries exception text."""

    NOT_APPLICABLE = "not_applicable"
    PROVIDER_ERROR = "provider_error"
    TIMEOUT = "timeout"
    STORE_ERROR = "store_error"
    GATE_ERROR = "gate_error"
    SCHEMA_VALIDATION = "schema_validation"
    ADMISSION_REJECTION = "admission_rejection"
    CANCELLED = "cancelled"


class Partition(_ClosedEnum):
    """Corpus partition. Partitions are disjoint by construction."""

    CALIBRATION = "calibration"
    HELD_OUT = "held_out"


class TrapFamily(_ClosedEnum):
    """Load-bearing trap families that must veto reuse."""

    NONE = "none"
    IDENTIFIER = "identifier"
    EVIDENCE = "evidence"
    VERSION = "version"
    TIMESTAMP = "timestamp"
    QUANTITY = "quantity"
    SIGN = "sign"
    NEGATION = "negation"
    SCOPE = "scope"
    ACTION = "action"
    NOVELTY = "novelty"


class ExpectedReuse(_ClosedEnum):
    """Mechanically expected reuse decision for a corpus record."""

    REQUIRED = "required"
    FORBIDDEN = "forbidden"
    NOT_APPLICABLE = "not_applicable"


class RepeatRole(_ClosedEnum):
    """Position of a byte-identical repeat member inside its repeat group.

    The contract freezes warm-up traffic separately from measured traffic: the first
    request against an isolated empty store is live-call setup, so it is a
    :attr:`COLD_SETUP` member and never part of the exact-hit denominator. Only
    :attr:`MEASURED_REUSE` members may demonstrate exact reuse.
    """

    NONE = "none"
    COLD_SETUP = "cold_setup"
    MEASURED_REUSE = "measured_reuse"


def policy_for_arm(arm: Arm) -> Policy:
    """Return the policy an arm applies to a cacheable request."""

    arm = _member(Arm, "arm", arm)
    if arm is Arm.NO_CACHE:
        return Policy.NEVER
    if arm is Arm.EXACT_CACHE:
        return Policy.EXACT
    return Policy.GATED_SEMANTIC


def resolve_policy(arm: Arm, expected_policy: Policy) -> Policy:
    """Resolve the policy an arm applies to one corpus record.

    A record marked ``never`` stays ``never`` in every arm, which is what makes it
    impossible to accidentally cache novelty-seeking or consequential calls.
    """

    expected_policy = _member(Policy, "expected_policy", expected_policy)
    if expected_policy is Policy.NEVER:
        return Policy.NEVER
    return policy_for_arm(arm)


@dataclass(frozen=True)
class EnvelopeNamespace:
    """Identical-namespace projection of an envelope.

    Semantic retrieval may only occur inside an identical namespace, so this projection
    carries every load-bearing identity component and excludes only the per-request
    invocation identifier and the request text.
    """

    ats_module: str
    ats_signature_version: str
    provider: str
    model: str
    generation_config_digest: str
    prompt_program_version: str
    property_version: str
    property_schema_version: str
    output_schema_version: str
    evidence_bundle_digest: str
    sut_commit: str
    seed: int
    security_scope: str
    cache_adapter_revision: str
    embedding_revision: str
    gate_revision: str
    judge_revision: str
    target_ref: str
    requested_action: str
    observed_at_epoch_ms: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "ats_module", _ident("ats_module", self.ats_module))
        for name in (
            "ats_signature_version",
            "prompt_program_version",
            "property_version",
            "property_schema_version",
            "output_schema_version",
            "cache_adapter_revision",
            "embedding_revision",
            "gate_revision",
            "judge_revision",
        ):
            object.__setattr__(self, name, require_revision(name, getattr(self, name)))
        object.__setattr__(self, "provider", _ident("provider", self.provider))
        object.__setattr__(self, "model", _ident("model", self.model))
        object.__setattr__(
            self,
            "generation_config_digest",
            require_digest("generation_config_digest", self.generation_config_digest),
        )
        object.__setattr__(
            self,
            "evidence_bundle_digest",
            require_digest("evidence_bundle_digest", self.evidence_bundle_digest),
        )
        object.__setattr__(self, "sut_commit", require_commit("sut_commit", self.sut_commit))
        object.__setattr__(self, "seed", require_count("seed", self.seed))
        object.__setattr__(
            self, "security_scope", require_scope("security_scope", self.security_scope)
        )
        object.__setattr__(self, "target_ref", _ident("target_ref", self.target_ref))
        object.__setattr__(
            self, "requested_action", _ident("requested_action", self.requested_action)
        )
        object.__setattr__(
            self,
            "observed_at_epoch_ms",
            require_count("observed_at_epoch_ms", self.observed_at_epoch_ms),
        )

    def to_canonical(self) -> dict[str, CanonicalValue]:
        return {
            "ats_module": self.ats_module,
            "ats_signature_version": self.ats_signature_version,
            "provider": self.provider,
            "model": self.model,
            "generation_config_digest": self.generation_config_digest,
            "prompt_program_version": self.prompt_program_version,
            "property_version": self.property_version,
            "property_schema_version": self.property_schema_version,
            "output_schema_version": self.output_schema_version,
            "evidence_bundle_digest": self.evidence_bundle_digest,
            "sut_commit": self.sut_commit,
            "seed": self.seed,
            "security_scope": self.security_scope,
            "cache_adapter_revision": self.cache_adapter_revision,
            "embedding_revision": self.embedding_revision,
            "gate_revision": self.gate_revision,
            "judge_revision": self.judge_revision,
            "target_ref": self.target_ref,
            "requested_action": self.requested_action,
            "observed_at_epoch_ms": self.observed_at_epoch_ms,
        }

    @property
    def namespace_digest(self) -> str:
        return canonical_digest(self.to_canonical())


@dataclass(frozen=True)
class InvocationEnvelope:
    """Canonical model-invocation identity for one optional ATS model call.

    Every field is load-bearing identity. There is deliberately no free-form metadata
    member: an ambient mapping would let two requests with different meaning share a
    canonical digest.
    """

    invocation_id: str
    ats_module: str
    ats_signature_version: str
    provider: str
    model: str
    generation_config_digest: str
    prompt_program_version: str
    property_version: str
    property_schema_version: str
    output_schema_version: str
    evidence_bundle_digest: str
    sut_commit: str
    seed: int
    security_scope: str
    cache_adapter_revision: str
    embedding_revision: str
    gate_revision: str
    judge_revision: str
    target_ref: str
    requested_action: str
    observed_at_epoch_ms: int
    request_text: str
    schema_version: str = ENVELOPE_SCHEMA_ID

    def __post_init__(self) -> None:
        object.__setattr__(self, "invocation_id", _ident("invocation_id", self.invocation_id))
        object.__setattr__(
            self,
            "request_text",
            _phrase("request_text", self.request_text, max_length=MAX_REQUEST_TEXT_CHARS),
        )
        if self.schema_version != ENVELOPE_SCHEMA_ID:
            _fail(f"schema_version must be {ENVELOPE_SCHEMA_ID!r}")
        # Validate every identity component eagerly: a partially invalid envelope must
        # not be constructible.
        self.namespace()

    def namespace(self) -> EnvelopeNamespace:
        return EnvelopeNamespace(
            ats_module=self.ats_module,
            ats_signature_version=self.ats_signature_version,
            provider=self.provider,
            model=self.model,
            generation_config_digest=self.generation_config_digest,
            prompt_program_version=self.prompt_program_version,
            property_version=self.property_version,
            property_schema_version=self.property_schema_version,
            output_schema_version=self.output_schema_version,
            evidence_bundle_digest=self.evidence_bundle_digest,
            sut_commit=self.sut_commit,
            seed=self.seed,
            security_scope=self.security_scope,
            cache_adapter_revision=self.cache_adapter_revision,
            embedding_revision=self.embedding_revision,
            gate_revision=self.gate_revision,
            judge_revision=self.judge_revision,
            target_ref=self.target_ref,
            requested_action=self.requested_action,
            observed_at_epoch_ms=self.observed_at_epoch_ms,
        )

    def identity(self) -> dict[str, CanonicalValue]:
        """Return the reuse identity projection.

        ``invocation_id`` is provenance, not identity: it is excluded so that a
        byte-identical repeat has the same canonical bytes as its source, which is
        exactly what exact reuse requires. Every other component is bound.
        """

        projection: dict[str, CanonicalValue] = {"schema_version": self.schema_version}
        projection.update(self.namespace().to_canonical())
        projection["request_text"] = self.request_text
        projection["canonical_dialect"] = CANONICAL_JSON_DIALECT
        return projection

    def to_canonical(self) -> dict[str, CanonicalValue]:
        projection = self.identity()
        projection["invocation_id"] = self.invocation_id
        return projection

    @property
    def canonical_bytes(self) -> bytes:
        """Canonical bytes of the reuse identity, as the contract compares them."""

        return canonicalize(self.identity())

    @property
    def canonical_digest(self) -> str:
        """Lowercase SHA-256 of the reuse identity canonical bytes."""

        return canonical_digest(self.identity())

    @property
    def record_digest(self) -> str:
        """Lowercase SHA-256 of the full envelope record, invocation included."""

        return canonical_digest(self.to_canonical())

    @property
    def namespace_digest(self) -> str:
        return self.namespace().namespace_digest


_POLICY_DISPOSITIONS: Final[dict[Policy, frozenset[Disposition]]] = {
    Policy.NEVER: frozenset({Disposition.LIVE, Disposition.FAILURE}),
    Policy.EXACT: frozenset(
        {
            Disposition.LIVE,
            Disposition.EXACT_HIT,
            Disposition.MISS,
            Disposition.FAILURE,
            Disposition.FALLBACK,
        }
    ),
    Policy.GATED_SEMANTIC: frozenset(Disposition),
}

_REUSE_DISPOSITIONS: Final[frozenset[Disposition]] = frozenset(
    {Disposition.EXACT_HIT, Disposition.SEMANTIC_HIT}
)

#: Dispositions whose terminal response came from a live provider call.
_PROVIDER_DISPOSITIONS: Final[frozenset[Disposition]] = frozenset(
    {Disposition.LIVE, Disposition.MISS, Disposition.FALLBACK}
)

#: Dispositions that served no response, so they may not report usage or storage.
_UNSERVED_DISPOSITIONS: Final[frozenset[Disposition]] = frozenset(
    {Disposition.VETO, Disposition.FAILURE}
)

#: Dispositions that may report cache storage, because a cache entry is in play.
_STORAGE_DISPOSITIONS: Final[frozenset[Disposition]] = frozenset(
    {Disposition.EXACT_HIT, Disposition.SEMANTIC_HIT, Disposition.MISS, Disposition.FALLBACK}
)


@dataclass(frozen=True)
class CacheTrace:
    """Bounded, credential-free provenance for one terminal cache/model decision.

    The retained fields are exactly the ones the metrics layer needs to reconstruct
    every reported measure, and nothing else: no credentials, no model text, no provider
    bodies, no host paths, and no exception text.
    """

    trace_id: str
    canonical_digest: str
    arm: Arm
    policy: Policy
    namespace_digest: str
    security_scope: str
    disposition: Disposition
    admission: Admission
    validation: Validation
    gate_verdict: GateVerdict
    judge_verdict: JudgeVerdict
    failure_code: FailureCode = FailureCode.NOT_APPLICABLE
    source_invocation_id: str | None = None
    source_canonical_digest: str | None = None
    source_namespace_digest: str | None = None
    source_security_scope: str | None = None
    similarity: float | None = None
    admitted_response_digest: str | None = None
    gate_reason_codes: tuple[str, ...] = ()
    judge_reason_codes: tuple[str, ...] = ()
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: int = 0
    storage_bytes: int = 0
    expiry_epoch_ms: int | None = None
    human_review_minutes: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "trace_id", _ident("trace_id", self.trace_id))
        object.__setattr__(
            self, "canonical_digest", require_digest("canonical_digest", self.canonical_digest)
        )
        object.__setattr__(
            self, "namespace_digest", require_digest("namespace_digest", self.namespace_digest)
        )
        object.__setattr__(
            self, "security_scope", require_scope("security_scope", self.security_scope)
        )
        object.__setattr__(self, "arm", _member(Arm, "arm", self.arm))
        object.__setattr__(self, "policy", _member(Policy, "policy", self.policy))
        object.__setattr__(
            self, "disposition", _member(Disposition, "disposition", self.disposition)
        )
        object.__setattr__(self, "admission", _member(Admission, "admission", self.admission))
        object.__setattr__(self, "validation", _member(Validation, "validation", self.validation))
        object.__setattr__(
            self, "gate_verdict", _member(GateVerdict, "gate_verdict", self.gate_verdict)
        )
        object.__setattr__(
            self, "judge_verdict", _member(JudgeVerdict, "judge_verdict", self.judge_verdict)
        )
        object.__setattr__(
            self, "failure_code", _member(FailureCode, "failure_code", self.failure_code)
        )
        if self.source_invocation_id is not None:
            object.__setattr__(
                self,
                "source_invocation_id",
                _ident("source_invocation_id", self.source_invocation_id),
            )
        if self.source_canonical_digest is not None:
            object.__setattr__(
                self,
                "source_canonical_digest",
                require_digest("source_canonical_digest", self.source_canonical_digest),
            )
        if self.source_namespace_digest is not None:
            object.__setattr__(
                self,
                "source_namespace_digest",
                require_digest("source_namespace_digest", self.source_namespace_digest),
            )
        if self.source_security_scope is not None:
            object.__setattr__(
                self,
                "source_security_scope",
                require_scope("source_security_scope", self.source_security_scope),
            )
        if self.similarity is not None:
            object.__setattr__(
                self, "similarity", require_probability("similarity", self.similarity)
            )
        if self.admitted_response_digest is not None:
            object.__setattr__(
                self,
                "admitted_response_digest",
                require_digest("admitted_response_digest", self.admitted_response_digest),
            )
        object.__setattr__(
            self, "gate_reason_codes", _reason_codes("gate_reason_codes", self.gate_reason_codes)
        )
        object.__setattr__(
            self, "judge_reason_codes", _reason_codes("judge_reason_codes", self.judge_reason_codes)
        )
        object.__setattr__(self, "input_tokens", require_count("input_tokens", self.input_tokens))
        object.__setattr__(
            self, "output_tokens", require_count("output_tokens", self.output_tokens)
        )
        object.__setattr__(self, "latency_ms", require_count("latency_ms", self.latency_ms))
        object.__setattr__(
            self, "storage_bytes", require_count("storage_bytes", self.storage_bytes)
        )
        object.__setattr__(
            self,
            "human_review_minutes",
            require_count("human_review_minutes", self.human_review_minutes),
        )
        if self.expiry_epoch_ms is not None:
            object.__setattr__(
                self, "expiry_epoch_ms", require_count("expiry_epoch_ms", self.expiry_epoch_ms)
            )
        self._check_coherence()

    def _check_coherence(self) -> None:
        disposition = self.disposition
        if disposition not in _POLICY_DISPOSITIONS[self.policy]:
            _fail(
                f"policy {self.policy.value} cannot terminate with disposition {disposition.value}"
            )
        if self.arm is Arm.NO_CACHE and self.policy is not Policy.NEVER:
            _fail("the no_cache arm cannot carry a caching policy")
        if self.arm is Arm.EXACT_CACHE and self.policy is Policy.GATED_SEMANTIC:
            _fail("the exact_cache arm cannot carry the gated_semantic policy")
        if disposition in _REUSE_DISPOSITIONS:
            self._check_reuse()
        else:
            self._check_non_reuse()
        if disposition is Disposition.VETO:
            self._check_veto()
        if disposition is Disposition.FAILURE and self.failure_code is FailureCode.NOT_APPLICABLE:
            _fail("failure requires a failure code")
        if (
            disposition in (Disposition.LIVE, Disposition.MISS)
            and self.failure_code is not FailureCode.NOT_APPLICABLE
        ):
            _fail(f"{disposition.value} must not carry a failure code")
        if self.admission is Admission.ADMITTED and self.admitted_response_digest is None:
            _fail("an admitted response requires its content digest")
        if self.admission is not Admission.ADMITTED and self.admitted_response_digest is not None:
            _fail("only an admitted response may carry a content digest")
        if self.validation is Validation.FAIL and self.admission is not Admission.REJECTED:
            _fail("a failed output-schema validation cannot be admitted")
        rejected_without_schema_failure = (
            self.admission is Admission.REJECTED and self.validation is not Validation.FAIL
        )
        if (
            rejected_without_schema_failure
            and self.failure_code is not FailureCode.ADMISSION_REJECTION
        ):
            _fail("a rejected admission requires a schema failure or an admission rejection code")

    def _check_usage(self) -> None:
        disposition = self.disposition
        if disposition not in _PROVIDER_DISPOSITIONS:
            if self.input_tokens != 0:
                _fail(f"{disposition.value} must not report input tokens")
            if self.output_tokens != 0:
                _fail(f"{disposition.value} must not report output tokens")
            if self.human_review_minutes != 0:
                _fail(f"{disposition.value} must not report human review minutes")
        if disposition not in _STORAGE_DISPOSITIONS and self.storage_bytes != 0:
            _fail(f"{disposition.value} must not report storage bytes")
        if disposition in _UNSERVED_DISPOSITIONS and self.latency_ms == 0:
            _fail(f"{disposition.value} must report the latency it consumed")

    def _check_non_reuse(self) -> None:
        disposition = self.disposition
        if disposition is Disposition.VETO:
            # A veto legitimately retains the rejected candidate's provenance so the
            # near-match that was refused stays reconstructable.
            self._check_usage()
            return
        if self.source_invocation_id is not None or self.source_canonical_digest is not None:
            _fail(f"{disposition.value} must not carry reuse provenance")
        if self.source_namespace_digest is not None or self.source_security_scope is not None:
            _fail(f"{disposition.value} must not carry source namespace provenance")
        if self.similarity is not None:
            _fail(f"{disposition.value} must not carry a similarity score")
        if self.admission is not Admission.NOT_APPLICABLE:
            _fail(f"{disposition.value} cannot carry a post-retrieval admission")
        if self.validation is not Validation.NOT_APPLICABLE:
            _fail(f"{disposition.value} cannot carry a post-retrieval validation")
        if self.expiry_epoch_ms is not None:
            _fail(f"{disposition.value} cannot carry a cache expiry")
        if self.gate_verdict is not GateVerdict.NOT_EVALUATED:
            _fail(f"{disposition.value} must not carry an evaluated semantic gate")
        if self.judge_verdict is not JudgeVerdict.NOT_USED:
            _fail(f"{disposition.value} must not carry a judge verdict")
        self._check_usage()

    def _check_veto(self) -> None:
        if (
            self.gate_verdict is not GateVerdict.VETO
            and self.judge_verdict is not JudgeVerdict.VETO
        ):
            _fail("veto requires a vetoing gate or judge")
        if self.source_invocation_id is None or self.source_canonical_digest is None:
            _fail("veto requires the rejected candidate's provenance")
        if self.source_namespace_digest != self.namespace_digest:
            _fail("veto candidate must come from the identical namespace")
        if self.source_security_scope != self.security_scope:
            _fail("veto candidate must come from the identical security scope")
        if self.source_canonical_digest == self.canonical_digest:
            _fail("a byte-identical candidate cannot be vetoed as a semantic near-match")
        if self.gate_verdict is GateVerdict.VETO and not self.gate_reason_codes:
            _fail("a gate veto requires at least one reason code")
        if self.judge_verdict is JudgeVerdict.VETO and not self.judge_reason_codes:
            _fail("a judge veto requires at least one reason code")

    def _check_reuse(self) -> None:
        disposition = self.disposition
        if self.source_invocation_id is None or self.source_canonical_digest is None:
            _fail(f"{disposition.value} requires source invocation provenance")
        if self.source_namespace_digest is None or self.source_security_scope is None:
            _fail(f"{disposition.value} requires source namespace and security scope")
        if self.source_namespace_digest != self.namespace_digest:
            _fail(f"{disposition.value} crosses namespaces, which the contract forbids")
        if self.source_security_scope != self.security_scope:
            _fail(f"{disposition.value} crosses security scopes")
        if self.source_invocation_id == self.trace_id:
            _fail(f"{disposition.value} cannot cite itself as the source")
        if self.expiry_epoch_ms is None:
            _fail(f"{disposition.value} requires a cache expiry")
        if disposition is Disposition.EXACT_HIT:
            self._check_exact_hit()
        else:
            self._check_semantic_hit()
        self._check_usage()

    def _check_exact_hit(self) -> None:
        if self.source_canonical_digest != self.canonical_digest:
            _fail("exact_hit requires a byte-identical canonical source envelope")
        if self.similarity is not None:
            _fail("exact_hit must not carry a similarity score")
        if self.gate_verdict is not GateVerdict.NOT_EVALUATED:
            _fail("exact_hit must not carry an evaluated semantic gate")
        if self.judge_verdict is not JudgeVerdict.NOT_USED:
            _fail("exact_hit must not carry a judge verdict")
        if self.admission is not Admission.ADMITTED or self.validation is not Validation.PASS:
            _fail("exact_hit requires an admitted, schema-valid response")

    def _check_semantic_hit(self) -> None:
        if self.similarity is None:
            _fail("semantic_hit requires a similarity score")
        if self.gate_verdict is not GateVerdict.PASS:
            _fail("semantic_hit requires a passing deterministic gate")
        if self.judge_verdict is JudgeVerdict.VETO:
            _fail("semantic_hit cannot carry a judge veto")
        if self.source_canonical_digest == self.canonical_digest:
            _fail("a byte-identical reuse must be recorded as exact_hit")
        if self.admission is not Admission.ADMITTED or self.validation is not Validation.PASS:
            _fail("semantic_hit requires an admitted, schema-valid response")

    def to_canonical(self) -> dict[str, CanonicalValue]:
        invocation_path = [self.trace_id]
        if self.source_invocation_id is not None:
            invocation_path.append(self.source_invocation_id)
        canonical_path = [self.canonical_digest]
        if (
            self.source_canonical_digest is not None
            and self.source_canonical_digest != self.canonical_digest
        ):
            canonical_path.append(self.source_canonical_digest)
        return {
            "invocation_path": cast(list[CanonicalValue], invocation_path),
            "canonical_path": cast(list[CanonicalValue], canonical_path),
            "arm": self.arm.value,
            "policy": self.policy.value,
            "namespace_digest": self.namespace_digest,
            "security_scope": self.security_scope,
            "disposition": self.disposition.value,
            "admission": self.admission.value,
            "validation": self.validation.value,
            "gate_verdict": self.gate_verdict.value,
            "judge_verdict": self.judge_verdict.value,
            "failure_code": self.failure_code.value,
            "similarity": self.similarity,
            "admitted_response_digest": self.admitted_response_digest,
            "gate_reason_codes": list(self.gate_reason_codes),
            "judge_reason_codes": list(self.judge_reason_codes),
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "latency_ms": self.latency_ms,
            "storage_bytes": self.storage_bytes,
            "expiry_epoch_ms": self.expiry_epoch_ms,
            "human_review_minutes": self.human_review_minutes,
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    @property
    def reused(self) -> bool:
        return self.disposition in _REUSE_DISPOSITIONS

    @property
    def used_live_provider(self) -> bool:
        return self.disposition in _PROVIDER_DISPOSITIONS


@dataclass(frozen=True)
class TrialLabel:
    """Mechanical corpus expectation attached to a requested trial."""

    record_id: str
    corpus_version: str
    partition: Partition
    expected_policy: Policy
    expected_reuse: ExpectedReuse
    pair_id: str
    trap_family: TrapFamily
    is_repeat: bool
    is_paraphrase: bool
    seeded_defect: bool
    expected_defect_present: bool
    scored_mechanically: bool
    repeat_role: RepeatRole = RepeatRole.NONE

    def __post_init__(self) -> None:
        object.__setattr__(self, "record_id", _ident("record_id", self.record_id))
        object.__setattr__(self, "pair_id", _ident("pair_id", self.pair_id))
        object.__setattr__(
            self, "corpus_version", require_revision("corpus_version", self.corpus_version)
        )
        object.__setattr__(self, "partition", _member(Partition, "partition", self.partition))
        object.__setattr__(
            self, "expected_policy", _member(Policy, "expected_policy", self.expected_policy)
        )
        object.__setattr__(
            self, "expected_reuse", _member(ExpectedReuse, "expected_reuse", self.expected_reuse)
        )
        object.__setattr__(
            self, "trap_family", _member(TrapFamily, "trap_family", self.trap_family)
        )
        object.__setattr__(
            self, "repeat_role", _member(RepeatRole, "repeat_role", self.repeat_role)
        )
        object.__setattr__(self, "is_repeat", _flag("is_repeat", self.is_repeat))
        object.__setattr__(self, "is_paraphrase", _flag("is_paraphrase", self.is_paraphrase))
        object.__setattr__(self, "seeded_defect", _flag("seeded_defect", self.seeded_defect))
        object.__setattr__(
            self,
            "expected_defect_present",
            _flag("expected_defect_present", self.expected_defect_present),
        )
        object.__setattr__(
            self, "scored_mechanically", _flag("scored_mechanically", self.scored_mechanically)
        )
        if self.expected_policy is Policy.NEVER and self.expected_reuse is ExpectedReuse.REQUIRED:
            _fail("a never-policy record cannot require reuse")
        if self.trap_family is TrapFamily.NOVELTY and self.expected_policy is not Policy.NEVER:
            _fail("novelty-seeking records must use the never policy")
        if self.trap_family is not TrapFamily.NOVELTY and self.expected_policy is Policy.NEVER:
            _fail("only novelty-seeking records may disable caching")
        if self.seeded_defect and not self.scored_mechanically:
            _fail("seeded-defect records must be mechanically scored")
        if self.expected_defect_present and not self.seeded_defect:
            _fail("only seeded-defect records may expect a defect")
        if self.is_repeat and self.is_paraphrase:
            _fail("a record cannot be both a byte-identical repeat and a paraphrase")
        if self.is_repeat and self.repeat_role is RepeatRole.NONE:
            _fail("a byte-identical repeat must declare its cold or measured role")
        if not self.is_repeat and self.repeat_role is not RepeatRole.NONE:
            _fail("only a byte-identical repeat may carry a repeat role")
        if (
            self.repeat_role is RepeatRole.COLD_SETUP
            and self.expected_reuse is not ExpectedReuse.NOT_APPLICABLE
        ):
            _fail("a cold setup member has an empty store and no reuse expectation")
        if (
            self.repeat_role is RepeatRole.MEASURED_REUSE
            and self.expected_reuse is not ExpectedReuse.REQUIRED
        ):
            _fail("a measured reuse member must require reuse")
        if self.is_paraphrase and self.expected_policy is not Policy.GATED_SEMANTIC:
            _fail("a safe paraphrase must be cacheable by the gated semantic policy")
        if (
            self.trap_family not in (TrapFamily.NONE, TrapFamily.NOVELTY)
            and self.expected_reuse is not ExpectedReuse.FORBIDDEN
        ):
            _fail("a trap-family record must forbid reuse")
        if (
            self.trap_family is TrapFamily.NOVELTY
            and self.expected_reuse is not ExpectedReuse.NOT_APPLICABLE
        ):
            _fail("novelty-seeking records have no reuse expectation")

    def to_canonical(self) -> dict[str, CanonicalValue]:
        return {
            "record_id": self.record_id,
            "corpus_version": self.corpus_version,
            "partition": self.partition.value,
            "expected_policy": self.expected_policy.value,
            "expected_reuse": self.expected_reuse.value,
            "pair_id": self.pair_id,
            "trap_family": self.trap_family.value,
            "is_repeat": self.is_repeat,
            "is_paraphrase": self.is_paraphrase,
            "seeded_defect": self.seeded_defect,
            "expected_defect_present": self.expected_defect_present,
            "scored_mechanically": self.scored_mechanically,
            "repeat_role": self.repeat_role.value,
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


@dataclass(frozen=True)
class Trial:
    """One requested trial with exactly one typed terminal record.

    ``response_reports_defect`` is the mechanical scorer's boolean read of the terminal
    response, not model text. It is what makes a missed seeded defect and a cache-induced
    false finding reconstructable from retained trials alone.

    ``semantic_output_digest`` is the SHA-256 of the canonical bytes of the retained
    semantic output of that terminal response. Reproducibility is defined solely by
    comparing this digest across the declared repetitions of one arm and record, so it
    can never be inferred from a failure-code category.
    """

    trial_id: str
    arm: Arm
    repetition: int
    sequence: int
    envelope: InvocationEnvelope
    trace: CacheTrace
    label: TrialLabel
    semantic_output_digest: str
    response_reports_defect: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "trial_id", _ident("trial_id", self.trial_id))
        object.__setattr__(self, "arm", _member(Arm, "arm", self.arm))
        object.__setattr__(self, "repetition", require_count("repetition", self.repetition))
        object.__setattr__(self, "sequence", require_count("sequence", self.sequence))
        object.__setattr__(
            self,
            "semantic_output_digest",
            require_digest("semantic_output_digest", self.semantic_output_digest),
        )
        object.__setattr__(
            self,
            "response_reports_defect",
            _flag("response_reports_defect", self.response_reports_defect),
        )
        if not isinstance(self.envelope, InvocationEnvelope):
            _fail("envelope must be an InvocationEnvelope")
        if not isinstance(self.trace, CacheTrace):
            _fail("trace must be a CacheTrace")
        if not isinstance(self.label, TrialLabel):
            _fail("label must be a TrialLabel")
        if self.trace.arm is not self.arm:
            _fail("trace arm must match the trial arm")
        if self.trace.canonical_digest != self.envelope.canonical_digest:
            _fail("trace canonical digest must match the envelope canonical digest")
        if self.trace.namespace_digest != self.envelope.namespace_digest:
            _fail("trace namespace digest must match the envelope namespace digest")
        if self.trace.security_scope != self.envelope.security_scope:
            _fail("trace security scope must match the envelope security scope")
        if self.trace.policy is not resolve_policy(self.arm, self.label.expected_policy):
            _fail("trace policy must equal the arm-resolved policy for the record")

    def to_canonical(self) -> dict[str, CanonicalValue]:
        return {
            "trial_id": self.trial_id,
            "arm": self.arm.value,
            "repetition": self.repetition,
            "sequence": self.sequence,
            "envelope": self.envelope.to_canonical(),
            "trace": self.trace.to_canonical(),
            "label": self.label.to_canonical(),
            "semantic_output_digest": self.semantic_output_digest,
            "response_reports_defect": self.response_reports_defect,
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    @property
    def identity(self) -> tuple[Arm, str, int]:
        """The trial identity: an arm, a corpus record, and one declared repetition."""

        return (self.arm, self.label.record_id, self.repetition)
