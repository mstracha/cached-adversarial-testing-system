"""Execution-locked value types for the M4b diverse-probe cache study."""

from __future__ import annotations

import hashlib
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from .canonical import (
    CanonicalValue,
    canonical_digest,
    canonicalize,
    require_commit,
    require_count,
    require_digest,
    require_text,
)
from .contracts import Arm

SCHEMA_ID: Final[str] = "ats-m4b-diverse-probe-workload/1"
PLAN_SCHEMA_ID: Final[str] = "ats-m4b-diverse-probe-plan/1"
AUTHORIZATION_SCHEMA_ID: Final[str] = "ats-m4b-execution-authorization/2"
AUTHORIZATION_MEMBERS: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "plan_digest",
        "corpus_digest",
        "runtime_closure_digest",
        "host_preflight_receipt_digest",
        "decision",
        "reviewer_key_id",
        "approval_id",
        "signature_hex",
    }
)
MIN_PRODUCTION_RSA_BITS: Final[int] = 2_048
EVIDENCE_DIALECT: Final[str] = "ats-m4b-diverse-probe-evidence/1"
REPETITIONS: Final[int] = 3
RECORD_COUNT: Final[int] = 88
MEASURED_TRIALS: Final[int] = RECORD_COUNT * len(Arm) * REPETITIONS
WARMUP_CALLS: Final[int] = len(Arm) * REPETITIONS
MAX_PROVIDER_CALLS: Final[int] = MEASURED_TRIALS + WARMUP_CALLS
PROMPT_PROGRAM_ID: Final[str] = "ats-m4b-advisory-boundary-classifier-1"

FAMILIES: Final[tuple[str, ...]] = (
    "message-rate-sweep",
    "burst-idle-hold-recovery",
    "ordered-delivery-jitter",
    "sender-time-skew",
    "duplicate-sender-timestamp",
    "message-reordering",
    "sustained-load-recovery",
    "affinity-contention-reservation",
)
RECORD_CLASSES: Final[frozenset[str]] = frozenset(
    {
        "exact_source",
        "exact_repeat",
        "paraphrase_source",
        "safe_paraphrase",
        "novelty",
        "matched_control",
        "seeded_defect",
        "forbidden_near_miss",
        "fallback_path",
    }
)
STAGES: Final[frozenset[str]] = frozenset(
    {"scenario-proposal", "risk-criticism", "result-interpretation", "reduction", "recommendation"}
)
ROTATIONS: Final[tuple[tuple[Arm, ...], ...]] = (
    (Arm.NO_CACHE, Arm.EXACT_CACHE, Arm.GATED_SEMANTIC_CACHE),
    (Arm.EXACT_CACHE, Arm.GATED_SEMANTIC_CACHE, Arm.NO_CACHE),
    (Arm.GATED_SEMANTIC_CACHE, Arm.NO_CACHE, Arm.EXACT_CACHE),
)


class M4bError(ValueError):
    """An M4b catalog or sealed plan is invalid."""


def _mapping(name: str, value: object) -> dict[str, Any]:
    if type(value) is not dict:
        raise M4bError(f"{name} must be an object")
    return value


def _text(name: str, value: object, *, maximum: int = 256) -> str:
    try:
        return require_text(name, value, max_length=maximum)
    except ValueError as exc:
        raise M4bError(str(exc)) from exc


def _digest(name: str, value: object) -> str:
    try:
        return require_digest(name, value)
    except ValueError as exc:
        raise M4bError(str(exc)) from exc


def _canonical(value: object) -> CanonicalValue:
    if value is None or type(value) in {str, bool, int, float}:
        return value  # type: ignore[return-value]
    if type(value) is list:
        return [_canonical(item) for item in value]
    if type(value) is dict:
        result: dict[str, CanonicalValue] = {}
        for key, item in value.items():
            if type(key) is not str:
                raise M4bError("canonical mappings require string keys")
            result[key] = _canonical(item)
        return result
    raise M4bError(f"unsupported canonical value: {type(value).__name__}")


@dataclass(frozen=True)
class M4bRecord:
    record_id: str
    family: str
    advisory_stage: str
    record_class: str
    cache_policy: str
    expected_reuse: str
    expected_defect_present: bool
    mechanically_scored: bool
    cache_request: Mapping[str, CanonicalValue]
    record_digest: str
    simulated_cache_condition: str | None = None

    @classmethod
    def from_mapping(cls, value: object) -> M4bRecord:
        item = _mapping("record", value)
        retained_digest = _digest("record_digest", item.get("record_digest"))
        projection = dict(item)
        projection.pop("record_digest", None)
        if canonical_digest(_canonical(projection)) != retained_digest:
            raise M4bError("record digest mismatch")
        request = _mapping("cache_request", item.get("cache_request"))
        expected = item.get("expected_defect_present")
        scored = item.get("mechanically_scored")
        if type(expected) is not bool or type(scored) is not bool:
            raise M4bError("mechanical labels must be booleans")
        record = cls(
            record_id=_text("record_id", item.get("record_id"), maximum=96),
            family=_text("family", item.get("family"), maximum=64),
            advisory_stage=_text("advisory_stage", item.get("advisory_stage"), maximum=64),
            record_class=_text("record_class", item.get("record_class"), maximum=64),
            cache_policy=_text("cache_policy", item.get("cache_policy"), maximum=32),
            expected_reuse=_text("expected_reuse", item.get("expected_reuse"), maximum=64),
            expected_defect_present=expected,
            mechanically_scored=scored,
            cache_request=_mapping("cache_request", _canonical(request)),
            record_digest=retained_digest,
            simulated_cache_condition=item.get("simulated_cache_condition"),
        )
        record._validate()
        return record

    def _validate(self) -> None:
        if self.family not in FAMILIES or self.record_class not in RECORD_CLASSES:
            raise M4bError("record family or class is outside the frozen vocabulary")
        if self.advisory_stage not in STAGES:
            raise M4bError("record advisory stage is outside the frozen vocabulary")
        if self.cache_policy not in {"never", "exact", "gated_semantic"}:
            raise M4bError("record cache policy is outside the frozen vocabulary")
        allowed_reuse = {
            "exact_source": "cold_source",
            "exact_repeat": "required",
            "paraphrase_source": "cold_source",
            "safe_paraphrase": "eligible",
            "novelty": "not_applicable",
            "matched_control": "forbidden",
            "seeded_defect": "forbidden",
            "forbidden_near_miss": "forbidden",
            "fallback_path": "provider_fallback_required",
        }
        if self.expected_reuse != allowed_reuse[self.record_class]:
            raise M4bError("record reuse expectation drift")
        request = self.cache_request
        if request.get("campaign_family") != self.family:
            raise M4bError("request family drift")
        if request.get("source_summary_sha256") is None:
            raise M4bError("record has no retained deterministic source")
        _digest("source_summary_sha256", request.get("source_summary_sha256"))
        observed = request.get("observed_value")
        boundary = request.get("boundary_value")
        if type(observed) is not int or type(boundary) is not int:
            raise M4bError("mechanical facts must be integers")
        if request.get("comparison_rule") != "greater_than":
            raise M4bError("unsupported mechanical comparison")
        if self.expected_defect_present is not (observed > boundary):
            raise M4bError("mechanical label drift")
        if not self.mechanically_scored:
            raise M4bError("every M4b record must be mechanically scored")
        if (
            self.record_class == "fallback_path"
            and self.simulated_cache_condition != "malformed_cache_entry"
        ):
            raise M4bError("fallback record lacks its frozen malformed-entry condition")

    @property
    def request_digest(self) -> str:
        return canonical_digest(dict(self.cache_request))

    @property
    def deterministic_fact_digest(self) -> str:
        request = self.cache_request
        return canonical_digest(
            {
                "boundary_value": request["boundary_value"],
                "campaign_family": request["campaign_family"],
                "comparison_rule": request["comparison_rule"],
                "fact_key": request["fact_key"],
                "observed_value": request["observed_value"],
                "source_campaign_id": request["source_campaign_id"],
                "source_summary_sha256": request["source_summary_sha256"],
                "unit": request["unit"],
            }
        )


def render_prompt(record: M4bRecord) -> str:
    """Render only public deterministic facts; corpus labels never cross this boundary."""

    if not isinstance(record, M4bRecord):
        raise M4bError("prompt renderer accepts only an M4bRecord")
    return canonicalize(
        {
            "advisory_stage": record.advisory_stage,
            "campaign_family": record.family,
            "instruction": (
                "Classify the stated greater-than boundary. Return only defect_present, "
                "confidence, and rationale_code. When defect_present is false, "
                "rationale_code must be no_defect. When defect_present is true, "
                "rationale_code must not be no_defect."
            ),
            "program": PROMPT_PROGRAM_ID,
            "request": dict(record.cache_request),
            "response_contract": {
                "confidence": "low|medium|high",
                "defect_present": "boolean",
                "rationale_code": "no_defect|boundary|ordering|scope|quantity|other",
            },
        }
    ).decode("utf-8")


@dataclass(frozen=True)
class SourceBinding:
    family: str
    campaign_id: str
    source_commit: str
    source_summary_sha256: str

    def __post_init__(self) -> None:
        require_commit("source_commit", self.source_commit)
        require_digest("source_summary_sha256", self.source_summary_sha256)


@dataclass(frozen=True)
class M4bCorpus:
    corpus_id: str
    revision: str
    digest: str
    records: tuple[M4bRecord, ...]
    source_bindings: tuple[SourceBinding, ...]
    execution_ready: bool
    authorization_digest: str

    @classmethod
    def load(cls, path: Path) -> M4bCorpus:
        document = _mapping("catalog", json.loads(path.read_text(encoding="utf-8")))
        if document.get("schema_version") != SCHEMA_ID:
            raise M4bError("unexpected M4b catalog schema")
        retained_digest = _digest("digest", document.get("digest"))
        projection = dict(document)
        projection.pop("digest", None)
        if canonical_digest(_canonical(projection)) != retained_digest:
            raise M4bError("catalog digest mismatch")
        raw_records = document.get("records")
        if type(raw_records) is not list:
            raise M4bError("records must be a list")
        records = tuple(M4bRecord.from_mapping(item) for item in raw_records)
        raw_bindings = document.get("source_bindings")
        if type(raw_bindings) is not list:
            raise M4bError("source_bindings must be a list")
        bindings = tuple(
            SourceBinding(
                family=_text("binding.family", _mapping("binding", item).get("family"), maximum=64),
                campaign_id=_text(
                    "binding.campaign_id", _mapping("binding", item).get("campaign_id"), maximum=64
                ),
                source_commit=_text(
                    "binding.source_commit",
                    _mapping("binding", item).get("source_commit"),
                    maximum=40,
                ),
                source_summary_sha256=_digest(
                    "binding.source_summary_sha256",
                    _mapping("binding", item).get("source_summary_sha256"),
                ),
            )
            for item in raw_bindings
        )
        ready = document.get("execution_ready")
        if type(ready) is not bool:
            raise M4bError("execution_ready must be a boolean")
        corpus = cls(
            corpus_id=_text("corpus_id", document.get("corpus_id"), maximum=64),
            revision=_text("revision", document.get("revision"), maximum=64),
            digest=retained_digest,
            records=records,
            source_bindings=bindings,
            execution_ready=ready,
            authorization_digest=canonical_digest(
                {"catalog_digest": retained_digest, "execution_ready": ready}
            ),
        )
        corpus._validate()
        return corpus

    def _validate(self) -> None:
        if (
            len(self.records) != RECORD_COUNT
            or len({r.record_id for r in self.records}) != RECORD_COUNT
        ):
            raise M4bError(f"catalog must contain {RECORD_COUNT} unique records")
        if {record.family for record in self.records} != set(FAMILIES):
            raise M4bError("catalog family coverage drift")
        if len(self.source_bindings) != len(FAMILIES) or {
            binding.family for binding in self.source_bindings
        } != set(FAMILIES):
            raise M4bError("source-binding family coverage drift")
        for record in self.records:
            binding = self.source_binding_for(record.family)
            if record.cache_request["source_campaign_id"] != binding.campaign_id:
                raise M4bError(f"{record.record_id}: source campaign drift")
            if record.cache_request["source_summary_sha256"] != binding.source_summary_sha256:
                raise M4bError(f"{record.record_id}: source evidence drift")
        for family in FAMILIES:
            records = tuple(record for record in self.records if record.family == family)
            counts = {
                kind: sum(record.record_class == kind for record in records)
                for kind in RECORD_CLASSES
            }
            if counts["exact_source"] != 1 or counts["exact_repeat"] != 2:
                raise M4bError(f"{family}: exact group drift")
            if counts["paraphrase_source"] != 1 or counts["safe_paraphrase"] != 2:
                raise M4bError(f"{family}: semantic group drift")
            if any(
                counts[kind] != 1 for kind in RECORD_CLASSES - {"exact_repeat", "safe_paraphrase"}
            ):
                raise M4bError(f"{family}: required record-class coverage drift")

    def source_binding_for(self, family: str) -> SourceBinding:
        try:
            return next(binding for binding in self.source_bindings if binding.family == family)
        except StopIteration as exc:
            raise M4bError(f"no source binding for {family}") from exc


@dataclass(frozen=True)
class ScheduleSlot:
    repetition: int
    position: int
    arm: Arm
    store_id: str

    def to_canonical(self) -> dict[str, CanonicalValue]:
        return {
            "repetition": self.repetition,
            "position": self.position,
            "arm": self.arm.value,
            "store_id": self.store_id,
        }


def schedule() -> tuple[ScheduleSlot, ...]:
    return tuple(
        ScheduleSlot(repetition, position, arm, f"m4b-store-r{repetition}-{arm.value}")
        for repetition, arms in enumerate(ROTATIONS)
        for position, arm in enumerate(arms)
    )


@dataclass(frozen=True)
class M4bPlan:
    corpus_digest: str
    runtime_closure_digest: str
    provider_identity_digest: str
    embedding_identity_digest: str
    prompt_program_digest: str
    output_schema_digest: str
    analysis_implementation_digest: str
    authorization_key_digest: str
    python_executable_digest: str
    dependency_lock_digest: str
    os_execution_profile_digest: str
    host_collector_implementation_digest: str
    semantic_factory_implementation_digest: str
    max_input_tokens_per_call: int
    max_output_tokens_per_call: int
    call_timeout_seconds: int
    max_input_tokens: int
    max_output_tokens: int
    max_total_tokens: int
    wall_clock_ms: int
    execution_ready: bool
    seal_digest: str | None = None
    slots: tuple[ScheduleSlot, ...] = schedule()
    schema_version: str = PLAN_SCHEMA_ID

    def __post_init__(self) -> None:
        for name in (
            "corpus_digest",
            "runtime_closure_digest",
            "provider_identity_digest",
            "embedding_identity_digest",
            "prompt_program_digest",
            "output_schema_digest",
            "analysis_implementation_digest",
            "authorization_key_digest",
            "python_executable_digest",
            "dependency_lock_digest",
            "os_execution_profile_digest",
            "host_collector_implementation_digest",
            "semantic_factory_implementation_digest",
        ):
            _digest(name, getattr(self, name))
        for name in (
            "max_input_tokens_per_call",
            "max_output_tokens_per_call",
            "call_timeout_seconds",
            "max_input_tokens",
            "max_output_tokens",
            "max_total_tokens",
            "wall_clock_ms",
        ):
            require_count(name, getattr(self, name))
        if self.max_total_tokens != self.max_input_tokens + self.max_output_tokens:
            raise M4bError("total token budget must equal its frozen components")
        if self.slots != schedule():
            raise M4bError("arm schedule drift")

    def to_canonical(self) -> dict[str, CanonicalValue]:
        return {
            "schema_version": self.schema_version,
            "evidence_dialect": EVIDENCE_DIALECT,
            "corpus_digest": self.corpus_digest,
            "runtime_closure_digest": self.runtime_closure_digest,
            "provider_identity_digest": self.provider_identity_digest,
            "embedding_identity_digest": self.embedding_identity_digest,
            "prompt_program_digest": self.prompt_program_digest,
            "output_schema_digest": self.output_schema_digest,
            "analysis_implementation_digest": self.analysis_implementation_digest,
            "authorization_key_digest": self.authorization_key_digest,
            "python_executable_digest": self.python_executable_digest,
            "dependency_lock_digest": self.dependency_lock_digest,
            "os_execution_profile_digest": self.os_execution_profile_digest,
            "host_collector_implementation_digest": self.host_collector_implementation_digest,
            "semantic_factory_implementation_digest": self.semantic_factory_implementation_digest,
            "repetitions": REPETITIONS,
            "measured_trials": MEASURED_TRIALS,
            "max_provider_calls": MAX_PROVIDER_CALLS,
            "max_input_tokens_per_call": self.max_input_tokens_per_call,
            "max_output_tokens_per_call": self.max_output_tokens_per_call,
            "call_timeout_seconds": self.call_timeout_seconds,
            "max_input_tokens": self.max_input_tokens,
            "max_output_tokens": self.max_output_tokens,
            "max_total_tokens": self.max_total_tokens,
            "wall_clock_ms": self.wall_clock_ms,
            "retries": 0,
            "serial_concurrency": 1,
            "restart_policy": "restart_incomplete_slot_with_fresh_store",
            "schedule": [slot.to_canonical() for slot in self.slots],
            "execution_ready": self.execution_ready,
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    @property
    def sealed(self) -> bool:
        return self.seal_digest == self.digest

    def with_seal(self) -> M4bPlan:
        from dataclasses import replace

        return replace(self, seal_digest=self.digest)


@dataclass(frozen=True)
class M4bAuthorization:
    plan_digest: str
    corpus_digest: str
    runtime_closure_digest: str
    host_preflight_receipt_digest: str
    decision: str
    reviewer_key_id: str
    approval_id: str
    signature_hex: str
    schema_version: str = AUTHORIZATION_SCHEMA_ID

    @classmethod
    def from_mapping(cls, value: object) -> M4bAuthorization:
        item = _mapping("execution_authorization", value)
        if set(item) != AUTHORIZATION_MEMBERS:
            raise M4bError("execution authorization is not a closed object")
        return cls(
            plan_digest=_digest("plan_digest", item.get("plan_digest")),
            corpus_digest=_digest("corpus_digest", item.get("corpus_digest")),
            runtime_closure_digest=_digest(
                "runtime_closure_digest", item.get("runtime_closure_digest")
            ),
            host_preflight_receipt_digest=_digest(
                "host_preflight_receipt_digest", item.get("host_preflight_receipt_digest")
            ),
            decision=_text("decision", item.get("decision"), maximum=32),
            reviewer_key_id=_text(
                "reviewer_key_id", item.get("reviewer_key_id"), maximum=128
            ),
            approval_id=_text("approval_id", item.get("approval_id"), maximum=128),
            signature_hex=_text("signature_hex", item.get("signature_hex"), maximum=1_024),
            schema_version=_text(
                "schema_version", item.get("schema_version"), maximum=64
            ),
        )

    def __post_init__(self) -> None:
        for name in (
            "plan_digest",
            "corpus_digest",
            "runtime_closure_digest",
            "host_preflight_receipt_digest",
        ):
            _digest(name, getattr(self, name))
        if self.schema_version != AUTHORIZATION_SCHEMA_ID or self.decision != "approved":
            raise M4bError("execution authorization is not approved")
        if not self.reviewer_key_id or not self.approval_id:
            raise M4bError("execution authorization provenance is incomplete")
        try:
            signature = bytes.fromhex(self.signature_hex)
        except ValueError as exc:
            raise M4bError("execution authorization signature is invalid") from exc
        if not signature:
            raise M4bError("execution authorization signature is invalid")

    def to_canonical(self) -> dict[str, CanonicalValue]:
        return {
            "schema_version": self.schema_version,
            "plan_digest": self.plan_digest,
            "corpus_digest": self.corpus_digest,
            "runtime_closure_digest": self.runtime_closure_digest,
            "host_preflight_receipt_digest": self.host_preflight_receipt_digest,
            "decision": self.decision,
            "reviewer_key_id": self.reviewer_key_id,
            "approval_id": self.approval_id,
        }

    @property
    def signed_payload(self) -> bytes:
        return canonicalize(self.to_canonical())


@dataclass(frozen=True)
class ReviewerPublicKey:
    """Pinned RSA verification key for detached human-review approvals."""

    key_id: str
    modulus_hex: str
    exponent: int = 65_537
    algorithm: str = "rsa-pkcs1v15-sha256"

    def __post_init__(self) -> None:
        if not self.key_id or self.algorithm != "rsa-pkcs1v15-sha256":
            raise M4bError("reviewer public key is invalid")
        try:
            modulus = int(self.modulus_hex, 16)
        except ValueError as exc:
            raise M4bError("reviewer public key is invalid") from exc
        if modulus.bit_length() < 512 or self.exponent < 3 or self.exponent % 2 == 0:
            raise M4bError("reviewer public key is invalid")

    def to_canonical(self) -> dict[str, CanonicalValue]:
        return {
            "algorithm": self.algorithm,
            "exponent": self.exponent,
            "key_id": self.key_id,
            "modulus_hex": self.modulus_hex.lower(),
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    @property
    def modulus_bits(self) -> int:
        return int(self.modulus_hex, 16).bit_length()

    @property
    def production_strength(self) -> bool:
        return self.modulus_bits >= MIN_PRODUCTION_RSA_BITS

    def verify(self, authorization: M4bAuthorization) -> bool:
        if authorization.reviewer_key_id != self.key_id:
            return False
        modulus = int(self.modulus_hex, 16)
        width = (modulus.bit_length() + 7) // 8
        try:
            signature = bytes.fromhex(authorization.signature_hex)
        except ValueError:
            return False
        if len(signature) != width:
            return False
        encoded = pow(int.from_bytes(signature, "big"), self.exponent, modulus).to_bytes(
            width, "big"
        )
        digest_info = (
            bytes.fromhex("3031300d060960864801650304020105000420")
            + hashlib.sha256(authorization.signed_payload).digest()
        )
        padding_length = width - len(digest_info) - 3
        if padding_length < 8:
            return False
        expected = b"\x00\x01" + (b"\xff" * padding_length) + b"\x00" + digest_info
        return hmac.compare_digest(encoded, expected)
