"""Production contract layer for the pinned TCI virtual-time process boundary.

This module is the only place the frozen TASK-013 artifacts are read for validation: the two
Draft 2020-12 schemas, the pinned identity constants, and the exact semantic predicates frozen in
``docs/contracts/tci-process-v1.md``. It imports no test helpers.

Target identity is a closed set of exactly two compiled-in immutable profiles: the published TCI
v1.0.0 reproduction target and the locally corrected inclusive-minimum candidate. A request selects
one profile by identifier and must then match that profile on every identity member; it can never
define, override, or merge one.

Each profile carries its own separately named, content-distinct request/result schema pair. The
published pair keeps its frozen bytes and digests untouched; the candidate pair is a separate
allowlisted lineage. The validated profile identity selects exactly one pair for both request and
result validation, so a mixed request/result pair, a cross-profile identity member, an unknown
profile, or modified schema bytes fail closed.

Validation is a pipeline with no shortcuts:

1. strict bounded JSON transport decoding (duplicate members, non-finite constants, control
   characters, malformed escapes, depth, size, and trailing data are all rejected),
2. schema validation with the strict integer/number type checker the contract requires,
3. the exact request semantic predicates, evaluated after schema validation and before any
   executable lookup,
4. for results, the exact request-binding, process-reconciliation, evidence-completeness, and
   terminal-reconciliation predicates.

It also implements ``ats-host-secrets-v1`` byte-exactly: the one algorithm permitted to transform
child stderr before any retention, hashing, or byte counting. Raw stderr never leaves the redaction
call; only the retained redacted bytes, their digest, their count, and the two truncation flags do.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final

from jsonschema import Draft202012Validator  # type: ignore[import-untyped]
from jsonschema.validators import extend  # type: ignore[import-untyped]

from adversarial_testing.schema.canonical import canonical_bytes, canonical_digest

__all__ = [
    "CANDIDATE_PROFILE",
    "CANDIDATE_SCHEMAS",
    "CHILD_CONTRACT_VERSION",
    "CHILD_MAX_BYTES",
    "CONTRACT_VERSION",
    "EARLY_RETURN_OUTCOMES",
    "EMPTY_SHA256_HEX",
    "FAULT_REASONS",
    "HARNESS_OUTCOMES",
    "MAX_CUMULATIVE_DELIVERY_NS",
    "MAX_TELEMETRY_SAMPLES",
    "PROCESS_DISPOSITIONS",
    "PROFILES",
    "PROFILE_DIGEST",
    "PROFILE_ID",
    "PUBLISHED_PROFILE",
    "PUBLISHED_SCHEMAS",
    "REDACTION_PROFILE",
    "REQUEST_SCHEMA_ID",
    "RESULT_SCHEMA_ID",
    "TERMINATIONS",
    "TRAJECTORY_REASONS",
    "ContractViolation",
    "RedactedStderr",
    "RequestRejected",
    "ResultInvalid",
    "SchemaLineage",
    "TargetProfile",
    "ValidatedRequest",
    "build_identity",
    "child_document_semantic_errors",
    "load_strict_json",
    "profile_for_id",
    "redact_stderr_ats_host_secrets_v1",
    "request_schema_validator",
    "request_semantic_errors",
    "result_schema_validator",
    "result_semantic_errors",
    "validate_request_bytes",
    "validate_result",
]

# ---------------------------------------------------------------------------
# Frozen identity constants (docs/contracts/tci-process-v1.md)
# ---------------------------------------------------------------------------

CONTRACT_VERSION: Final[str] = "1.0"
PROFILE_ID: Final[str] = "tci-virtual-time-v1.0.0"
PROFILE_DIGEST: Final[str] = "3fc9e38ce3610bdd6a67a787eccc61ef2cee1734e4b0ebf4b7908c84be985820"
TARGET_COMMIT: Final[str] = "bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87"
BUILD_ID: Final[str] = "tci-1.0.0-msvc19.50-x64-release-observed"
EMPTY_SHA256_HEX: Final[str] = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

_TARGET_REPOSITORY_URL: Final[str] = (
    "https://github.com/mstracha/teleoperation-command-interpolator"
)
_TARGET_LICENSE: Final[str] = "MIT"

REQUEST_SCHEMA_ID: Final[str] = (
    "https://musicshaper.dev/adversarial-testing-system/tci/virtual-time-request.schema.json"
)
RESULT_SCHEMA_ID: Final[str] = (
    "https://musicshaper.dev/adversarial-testing-system/tci/virtual-time-result.schema.json"
)


@dataclass(frozen=True, slots=True)
class SchemaLineage:
    """One profile's separately named request/result schema pair and their exact content.

    Each pair is allowlisted twice: by the canonical digest the frozen oracle and corpus manifests
    already content-address, and by the SHA-256 of the committed file bytes. A schema document that
    differs in any way -- a substituted constant, a swapped ``$id``, or reformatted bytes -- fails
    closed before it can validate anything.
    """

    request_path: str
    result_path: str
    request_id: str
    result_id: str
    request_digest: str
    result_digest: str
    request_file_digest: str
    result_file_digest: str


#: The published v1.0.0 schema pair. Its bytes and digests stay byte-for-byte identical to the
#: lineage the frozen oracle and the frozen corpus manifests content-address.
PUBLISHED_SCHEMAS: Final[SchemaLineage] = SchemaLineage(
    request_path="schemas/tci/virtual-time-request.schema.json",
    result_path="schemas/tci/virtual-time-result.schema.json",
    request_id=REQUEST_SCHEMA_ID,
    result_id=RESULT_SCHEMA_ID,
    request_digest="c2142dd31fde842fe80b04ec29380cbd1fb7930cd160d65b4901f2843cdbbe16",
    result_digest="7dafa483e9e4a994bd15aa8940e410e597ead7a7bf6242ad3eafcf75073b6b30",
    request_file_digest="f3e84a258716a9f332cc612993b70559b5375ddba8bd5aafce0eb89afbbd17f3",
    result_file_digest="b541aca8b1134386552f54cafc92a74cc614cc3d521b1f0d4dc4de6fe0914f32",
)

#: The candidate schema pair. It is a separate lineage: the published pair is never mutated, and
#: the candidate pair never validates a published-identity document.
CANDIDATE_SCHEMAS: Final[SchemaLineage] = SchemaLineage(
    request_path="schemas/tci/virtual-time-request-v1.0.1-candidate.schema.json",
    result_path="schemas/tci/virtual-time-result-v1.0.1-candidate.schema.json",
    request_id=(
        "https://musicshaper.dev/adversarial-testing-system/tci/"
        "virtual-time-request-v1.0.1-candidate.schema.json"
    ),
    result_id=(
        "https://musicshaper.dev/adversarial-testing-system/tci/"
        "virtual-time-result-v1.0.1-candidate.schema.json"
    ),
    request_digest="46a49fd17a68f3419984563f99c44df778bd57b8597203982be38d040b6239f6",
    result_digest="0048718c6e51b70a7a12bf2616b229cec8b59d54946fbd8b96f49c95c9fcae56",
    request_file_digest="4bd4bbfdac07060e8f8858efcfb4b1b5fac550e22a3685387615ae3285343f6d",
    result_file_digest="bbead2317183528301a3514fd95d94b9dff381ac1ff8dea657484f87d7d66817",
)


@dataclass(frozen=True, slots=True)
class TargetProfile:
    """One compiled-in immutable target identity.

    A profile is the only source of target identity. A caller may select a profile by its
    identifier; it may not supply, replace, or merge any member of the selected identity.
    """

    profile_id: str
    profile_digest: str
    contract_version: str
    repository_url: str
    release: str
    target_commit: str
    license_id: str
    build_id: str
    adapter_id: str
    adapter_version: str
    schemas: SchemaLineage


#: The published Teleoperation Command Interpolator v1.0.0 reproduction target.
PUBLISHED_PROFILE: Final[TargetProfile] = TargetProfile(
    profile_id=PROFILE_ID,
    profile_digest=PROFILE_DIGEST,
    contract_version=CONTRACT_VERSION,
    repository_url=_TARGET_REPOSITORY_URL,
    release="v1.0.0",
    target_commit=TARGET_COMMIT,
    license_id=_TARGET_LICENSE,
    build_id=BUILD_ID,
    adapter_id=PROFILE_ID,
    adapter_version="1.0.0",
    schemas=PUBLISHED_SCHEMAS,
)

#: The locally corrected inclusive-minimum candidate. It is a local candidate checkout, never a
#: published release, and it never replaces or rewrites the published profile or its evidence.
CANDIDATE_PROFILE: Final[TargetProfile] = TargetProfile(
    profile_id="tci-virtual-time-v1.0.1-candidate",
    profile_digest="2cd390ef2564586aeceb88221333a79bcc138053738e236e7c946eec989b7e7b",
    contract_version=CONTRACT_VERSION,
    repository_url=_TARGET_REPOSITORY_URL,
    release="1.0.1-candidate",
    target_commit="f1b804f43ee8ba5d0a1b9cee15ec3fa6e6b444d1",
    license_id=_TARGET_LICENSE,
    build_id="tci-1.0.1-candidate-msvc19.50-x64-release-observed",
    adapter_id="tci-virtual-time-v1.0.1-candidate",
    adapter_version="1.0.1",
    schemas=CANDIDATE_SCHEMAS,
)

#: The closed set of selectable profiles: exactly the two reviewed identities, no more.
PROFILES: Final[Mapping[str, TargetProfile]] = MappingProxyType(
    {profile.profile_id: profile for profile in (PUBLISHED_PROFILE, CANDIDATE_PROFILE)}
)


def profile_for_id(profile_id: object) -> TargetProfile:
    """Resolve one compiled-in profile by identifier, failing closed on anything else."""
    profile = PROFILES.get(profile_id) if isinstance(profile_id, str) else None
    if profile is None:
        raise ContractViolation("profile_unknown")
    return profile


REDACTION_PROFILE: Final[str] = "ats-host-secrets-v1"

# ---------------------------------------------------------------------------
# Frozen limits
# ---------------------------------------------------------------------------

MAX_STDIN_BYTES: Final[int] = 1_048_576
MAX_STDOUT_BYTES: Final[int] = 4_194_304
MAX_STDERR_BYTES: Final[int] = 16_384
TIMEOUT_MS: Final[int] = 30_000
MAX_TELEMETRY_SAMPLES: Final[int] = 2_048
MAX_COMMANDS: Final[int] = 4_096
MAX_CONTROLLER_NS: Final[int] = 4_000_000_000_000_000
MAX_CUMULATIVE_DELIVERY_NS: Final[int] = 4_096_000_000_000_000
MAX_END_TO_END_NS: Final[int] = MAX_CONTROLLER_NS + MAX_CUMULATIVE_DELIVERY_NS
MAX_CONFIGURATION_SUM_NS: Final[int] = 2_000_000_000_000

#: Transport ceilings for the strict reader. The request ceiling is the frozen stdin ceiling; the
#: response ceiling is the frozen stdout ceiling.
MAX_JSON_DEPTH: Final[int] = 64

#: The internal child document emitted by the native bridge on stdout. It is not the final result
#: envelope; the trusted host wraps it into the frozen TASK-013 result.
CHILD_CONTRACT_VERSION: Final[str] = "tci-vt-child/1"
CHILD_MAX_BYTES: Final[int] = MAX_STDOUT_BYTES

# ---------------------------------------------------------------------------
# Closed vocabularies
# ---------------------------------------------------------------------------

PROCESS_DISPOSITIONS: Final[tuple[str, ...]] = (
    "exited",
    "request_rejected",
    "launch_failed",
    "timed_out",
    "cancelled",
    "output_limit_exceeded",
    "adapter_failure",
)
TERMINATIONS: Final[tuple[str, ...]] = (
    "not_started",
    "launch_failed",
    "normal_exit",
    "nonzero_exit",
    "timeout_kill",
    "cancel_kill",
    "output_kill",
    "adapter_failure",
)
HARNESS_OUTCOMES: Final[tuple[str, ...]] = (
    "completed",
    "faulted",
    "invalid_controller_range",
    "invalid_controller_period",
    "delivery_times_out_of_order",
    "controller_tick_limit_exceeded",
)
EARLY_RETURN_OUTCOMES: Final[frozenset[str]] = frozenset(
    {
        "invalid_controller_range",
        "invalid_controller_period",
        "delivery_times_out_of_order",
        "controller_tick_limit_exceeded",
    }
)
FAULT_REASONS: Final[tuple[str, ...]] = (
    "none",
    "excessive_sender_gap",
    "receive_timeout",
    "controller_time_regression",
    "controller_time_before_latest_receive",
    "command_buffer_inconsistent",
    "invalid_segment_timing",
    "invalid_state_transition",
    "missing_hold_target",
    "advance_limit_exceeded",
    "derivative_estimation_failed",
    "trajectory_configuration_failed",
    "trajectory_position_limit_exceeded",
    "trajectory_velocity_limit_exceeded",
    "trajectory_acceleration_limit_exceeded",
    "trajectory_jerk_limit_exceeded",
    "trajectory_evaluation_failed",
)
TRAJECTORY_REASONS: Final[frozenset[str]] = frozenset(
    {
        "trajectory_configuration_failed",
        "trajectory_position_limit_exceeded",
        "trajectory_velocity_limit_exceeded",
        "trajectory_acceleration_limit_exceeded",
        "trajectory_jerk_limit_exceeded",
        "trajectory_evaluation_failed",
    }
)

_ROOT: Final[Path] = Path(__file__).resolve().parents[4]


class ContractViolation(ValueError):
    """A value violates the frozen TCI process contract. Carries only bounded codes."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class RequestRejected(ContractViolation):
    """The request failed transport, schema, or semantic validation before any lookup."""


class ResultInvalid(ContractViolation):
    """A result envelope is schema-invalid, semantically invalid, or identity-mismatched."""


# ---------------------------------------------------------------------------
# Strict bounded JSON transport
# ---------------------------------------------------------------------------


def _reject_duplicate_keys(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_object_member")
        result[key] = value
    return result


def _reject_constant(constant: str) -> Any:
    raise ValueError(f"non-finite constant: {constant}")


def _measure_depth(value: Any) -> int:
    depth = 0
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, level = stack.pop()
        depth = max(depth, level)
        if isinstance(node, dict):
            stack.extend((child, level + 1) for child in node.values())
        elif isinstance(node, list):
            stack.extend((child, level + 1) for child in node)
    return depth


def load_strict_json(data: bytes, *, max_bytes: int, max_depth: int = MAX_JSON_DEPTH) -> Any:
    """Decode exactly one JSON document under strict transport rules.

    Rejected: oversized input, duplicate object members, ``NaN``/``Infinity``/``-Infinity``,
    unescaped control characters, malformed escapes, malformed UTF-8, excessive nesting, and
    trailing data. No value coercion happens anywhere.
    """
    if not isinstance(data, bytes):
        raise TypeError("transport input must be bytes")
    if len(data) > max_bytes:
        raise ValueError("transport input exceeds the byte ceiling")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("malformed_utf8") from None
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except RecursionError:
        raise ValueError("transport nesting too deep") from None
    except ValueError as error:
        raise ValueError(str(error)) from None
    if _measure_depth(value) > max_depth:
        raise ValueError("transport nesting too deep")
    return value


# ---------------------------------------------------------------------------
# Schema validators
# ---------------------------------------------------------------------------


def _strict_integer(checker: object, instance: object) -> bool:
    del checker
    return isinstance(instance, int) and not isinstance(instance, bool)


def _finite_number(checker: object, instance: object) -> bool:
    del checker
    return (
        isinstance(instance, (int, float))
        and not isinstance(instance, bool)
        and math.isfinite(instance)
    )


_STRICT_TYPES = Draft202012Validator.TYPE_CHECKER.redefine(
    "integer", _strict_integer
).redefine("number", _finite_number)
_StrictValidator: Any = extend(Draft202012Validator, type_checker=_STRICT_TYPES)


def _load_schema(
    path: Path, expected_id: str, expected_digest: str, expected_file_digest: str
) -> dict[str, Any]:
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_file_digest:
        raise ContractViolation("schema_bytes_modified")
    document = json.loads(raw.decode("utf-8"))
    if not isinstance(document, dict) or document.get("$id") != expected_id:
        raise ContractViolation("schema_identity_mismatch")
    if canonical_digest(document) != expected_digest:
        raise ContractViolation("schema_digest_mismatch")
    Draft202012Validator.check_schema(document)
    return document


def _validator_for(lineage: SchemaLineage, which: str) -> Any:
    path, schema_id, digest, file_digest = {
        "request": (
            lineage.request_path,
            lineage.request_id,
            lineage.request_digest,
            lineage.request_file_digest,
        ),
        "result": (
            lineage.result_path,
            lineage.result_id,
            lineage.result_digest,
            lineage.result_file_digest,
        ),
    }[which]
    return _StrictValidator(_load_schema(_ROOT / path, schema_id, digest, file_digest))


def request_schema_validator(lineage: SchemaLineage = PUBLISHED_SCHEMAS) -> Any:
    """Fresh strict validator for one allowlisted request schema."""
    return _validator_for(lineage, "request")


def result_schema_validator(lineage: SchemaLineage = PUBLISHED_SCHEMAS) -> Any:
    """Fresh strict validator for one allowlisted result schema."""
    return _validator_for(lineage, "result")


def _schema_errors(validator: Any, value: Any, limit: int = 8) -> tuple[str, ...]:
    errors = []
    for index, error in enumerate(validator.iter_errors(value)):
        if index >= limit:
            break
        pointer = "/" + "/".join(str(part) for part in error.absolute_path)
        errors.append(f"{pointer or '/'}:{error.validator}")
    return tuple(errors)


# ---------------------------------------------------------------------------
# Request semantic predicates (frozen order)
# ---------------------------------------------------------------------------


def request_semantic_errors(request: Mapping[str, Any]) -> tuple[str, ...]:
    """The exact TASK-013 request predicates, evaluated in the frozen order.

    Identity resolution is closed: the request selects one compiled-in profile by identifier and
    every other identity member must equal that profile's own value. A request that mixes members
    of two profiles, or that names a profile that is not compiled in, produces errors and is never
    launched.
    """
    errors: list[str] = []
    selected = request.get("target_id")
    profile = PROFILES.get(selected) if isinstance(selected, str) else None
    if profile is None:
        errors.append("profile_unknown")
        return tuple(errors)
    expected_identity = (
        ("contract_version", profile.contract_version),
        ("target_id", profile.profile_id),
        ("profile_digest", profile.profile_digest),
    )
    for field, expected in expected_identity:
        if request.get(field) != expected:
            errors.append(f"identity_mismatch:{field}")
    target = request.get("target")
    target = target if isinstance(target, Mapping) else {}
    expected_target = (
        ("repository_url", profile.repository_url),
        ("release", profile.release),
        ("commit", profile.target_commit),
        ("license", profile.license_id),
    )
    for field, expected in expected_target:
        if target.get(field) != expected:
            errors.append(f"identity_mismatch:target_{field}")
    build = request.get("build")
    build = build if isinstance(build, Mapping) else {}
    if build.get("build_id") != profile.build_id:
        errors.append("identity_mismatch:build_id")
    scenario = request["scenario"]
    start = scenario["controller_start"]["ns"]
    end = scenario["controller_end"]["ns"]
    offsets = [command["delivery"]["offset_ns"] for command in scenario["commands"]]
    cumulative = sum(offsets)
    if start > end:
        errors.append("controller_range_invalid")
    if cumulative > MAX_CUMULATIVE_DELIVERY_NS or start + cumulative > MAX_END_TO_END_NS:
        errors.append("delivery_sum_overflow")
    config = scenario["interpolator"]["configuration"]
    if config["minimum_message_interval_ns"] + config["sender_interval_margin_ns"] > (
        MAX_CONFIGURATION_SUM_NS
    ):
        errors.append("sender_interval_overflow")
    if config["hold_timeout_ns"] + config["fault_timeout_margin_ns"] > MAX_CONFIGURATION_SUM_NS:
        errors.append("fault_timeout_overflow")
    for index, joint in enumerate(scenario["interpolator"]["joint_limits"]):
        for degree in ("position", "velocity", "acceleration", "jerk"):
            if joint[degree]["minimum"] > joint[degree]["maximum"]:
                errors.append(f"joint_limit_order:{index}:{degree}")
    return tuple(errors)


# ---------------------------------------------------------------------------
# Result semantic predicates
# ---------------------------------------------------------------------------


def build_identity(request: Mapping[str, Any]) -> dict[str, Any]:
    """The closed identity object a bound result must carry for this request.

    The profile-bound members come from the compiled-in profile the request selected, never from
    caller-supplied text, so a result can only ever be bound to one of the two reviewed identities.
    """
    profile = profile_for_id(request["target_id"])
    return {
        "request_id": request["request_id"],
        "request_digest": canonical_digest(request),
        "target_id": profile.profile_id,
        "profile_digest": profile.profile_digest,
        "target_commit": profile.target_commit,
        "build_id": profile.build_id,
        "executable_digest": request["executable"]["executable_digest"],
    }


def result_semantic_errors(
    result: Mapping[str, Any], request: Mapping[str, Any]
) -> tuple[str, ...]:
    """The exact TASK-013 result predicates: binding, reconciliation, completeness, terminal."""
    errors: list[str] = []
    process = result["process"]
    run = result.get("run")
    evidence = result.get("evidence")
    completeness = result["evidence_completeness"]

    if result["identity_status"] == "request_bound":
        identity = result["identity"]
        for field, expected in build_identity(request).items():
            if identity[field] != expected:
                errors.append(f"request_binding_mismatch:{field}")

    if run is not None and (
        process["termination"] != "normal_exit"
        or process["exit_code"] != 0
        or not process["stdout"]["complete"]
        or not process["stdout"]["parsed"]
    ):
        errors.append("process_harness_contradiction")

    if completeness == "complete" and isinstance(evidence, Mapping) and isinstance(run, Mapping):
        inputs = evidence["input_telemetry"]
        controls = evidence["control_telemetry"]
        if [sample["sequence"] for sample in inputs] != list(range(len(inputs))):
            errors.append("input_sequence_gap")
        if [sample["sequence"] for sample in controls] != list(range(len(controls))):
            errors.append("control_sequence_gap")
        if len(inputs) != run["delivered_command_count"]:
            errors.append("input_evidence_count_mismatch")
        if len(controls) != run["controller_tick_count"]:
            errors.append("control_evidence_count_mismatch")
        if run["outcome"] not in EARLY_RETURN_OUTCOMES and (
            not inputs or not controls
        ):
            errors.append("executed_run_missing_telemetry")

    if completeness == "incomplete" and isinstance(evidence, Mapping) and isinstance(run, Mapping):
        capture = evidence["capture"]
        has_loss = (
            not capture["input_complete"]
            or not capture["control_complete"]
            or run["dropped_input_telemetry_count"] > 0
            or run["dropped_control_telemetry_count"] > 0
        )
        if not has_loss:
            errors.append("incomplete_without_loss")

    if isinstance(run, Mapping) and isinstance(evidence, Mapping):
        inputs = evidence["input_telemetry"]
        controls = evidence["control_telemetry"]
        if run["outcome"] in EARLY_RETURN_OUTCOMES:
            if inputs or controls:
                errors.append("early_return_has_telemetry")
        elif not controls:
            errors.append("executed_run_missing_terminal_control")
        else:
            final = controls[-1]
            if final["state"] != run["final_state"]:
                errors.append("terminal_state_mismatch")
            if final["fault_reason"] != run["fault_reason"]:
                errors.append("terminal_fault_mismatch")
            if run["outcome"] == "completed" and (
                final["result"] == "faulted"
                or final["state"] == "faulted"
                or final["fault_reason"] != "none"
            ):
                errors.append("completed_terminal_fault")
            if run["outcome"] == "faulted" and (
                final["result"] != "faulted"
                or final["state"] != "faulted"
                or final["fault_reason"] == "none"
            ):
                errors.append("faulted_terminal_not_faulted")
    return tuple(errors)


# ---------------------------------------------------------------------------
# Request pipeline
# ---------------------------------------------------------------------------


def _deep_freeze_json(value: Any) -> Any:
    """Detach validated JSON from caller-owned mutable containers."""
    if isinstance(value, dict):
        return MappingProxyType({key: _deep_freeze_json(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_deep_freeze_json(item) for item in value)
    return value


@dataclass(frozen=True, slots=True)
class ValidatedRequest:
    """A canonical request whose constructor enforces the complete validation boundary."""

    data: Mapping[str, Any]
    canonical: bytes
    digest: str

    def __post_init__(self) -> None:
        if not isinstance(self.data, dict):
            raise RequestRejected("validated_request_invalid:data")
        try:
            profile = profile_for_id(self.data.get("target_id"))
        except ContractViolation:
            raise RequestRejected("validated_request_invalid:profile") from None
        schema_errors = _schema_errors(request_schema_validator(profile.schemas), self.data)
        if schema_errors or request_semantic_errors(self.data):
            raise RequestRejected("validated_request_invalid:contract")
        try:
            expected = canonical_bytes(self.data)
        except (TypeError, ValueError):
            raise RequestRejected("validated_request_invalid:canonical") from None
        if self.canonical != expected:
            raise RequestRejected("validated_request_invalid:canonical")
        if self.digest != hashlib.sha256(expected).hexdigest():
            raise RequestRejected("validated_request_invalid:digest")
        object.__setattr__(self, "data", _deep_freeze_json(self.data))


def validate_request_bytes(data: bytes) -> ValidatedRequest:
    """Decode, schema-validate, and semantically validate one canonical request.

    The compiled-in profile named by the decoded ``target_id`` selects the request schema; an
    unknown profile is a rejection, never a default. Every failure raises
    :class:`RequestRejected` with a bounded code; nothing about a rejected request may reach
    executable lookup or launch.
    """
    try:
        value = load_strict_json(data, max_bytes=MAX_STDIN_BYTES)
    except (TypeError, ValueError) as error:
        raise RequestRejected(f"request_transport_invalid:{error}") from None
    if not isinstance(value, dict):
        raise RequestRejected("request_transport_invalid:not_an_object")
    try:
        profile = profile_for_id(value.get("target_id"))
    except ContractViolation:
        raise RequestRejected("request_profile_unknown") from None
    schema_errors = _schema_errors(request_schema_validator(profile.schemas), value)
    if schema_errors:
        raise RequestRejected("request_schema_invalid")
    semantic_errors = request_semantic_errors(value)
    if semantic_errors:
        raise RequestRejected("request_semantic_invalid")
    try:
        canonical = canonical_bytes(value)
    except (TypeError, ValueError) as error:
        raise RequestRejected(f"request_canonicalization_failed:{type(error).__name__}") from None
    return ValidatedRequest(
        data=value,
        canonical=canonical,
        digest=hashlib.sha256(canonical).hexdigest(),
    )


def validate_result(result: Any, request: Mapping[str, Any]) -> None:
    """Schema- and semantic-validate a constructed result envelope against its request.

    The request's validated profile selects the result schema, so a result carrying the other
    profile's pinned identity constants is a schema violation and a mixed request/result pair can
    never be accepted.
    """
    try:
        profile = profile_for_id(request.get("target_id"))
    except ContractViolation:
        raise ResultInvalid("result_request_profile_unknown") from None
    schema_errors = _schema_errors(result_schema_validator(profile.schemas), result)
    if schema_errors:
        raise ResultInvalid("result_schema_invalid")
    semantic_errors = result_semantic_errors(result, request)
    if semantic_errors:
        raise ResultInvalid("result_semantic_invalid")


# ---------------------------------------------------------------------------
# Child document predicates
# ---------------------------------------------------------------------------


def child_document_semantic_errors(document: Any) -> tuple[str, ...]:
    """Structural checks the host applies to the bridge child document before wrapping.

    The child document is closed and bounded: exactly ``contract_version``, ``run``, and
    ``evidence``. Full run/evidence validation happens after the host wraps it into the final
    result envelope, so a child that contradicts itself can never produce usable evidence.
    """
    errors: list[str] = []
    if not isinstance(document, dict):
        return ("child_not_object",)
    if set(document) != {"contract_version", "run", "evidence"}:
        errors.append("child_members_invalid")
        return tuple(errors)
    if document["contract_version"] != CHILD_CONTRACT_VERSION:
        errors.append("child_contract_version_mismatch")
    run = document["run"]
    evidence = document["evidence"]
    if not isinstance(run, dict) or not isinstance(evidence, dict):
        errors.append("child_sections_invalid")
        return tuple(errors)
    run_fields = {
        "outcome",
        "final_state",
        "fault_reason",
        "shutdown_phase",
        "delivered_command_count",
        "controller_tick_count",
        "dropped_input_telemetry_count",
        "dropped_control_telemetry_count",
    }
    if set(run) != run_fields:
        errors.append("child_run_members_invalid")
    if set(evidence) != {"capture", "input_telemetry", "control_telemetry"}:
        errors.append("child_evidence_members_invalid")
    if not isinstance(evidence.get("capture"), dict):
        errors.append("child_capture_invalid")
        return tuple(errors)
    if set(evidence["capture"]) != {"input_complete", "control_complete"}:
        errors.append("child_capture_members_invalid")
    for name in ("input_telemetry", "control_telemetry"):
        samples = evidence.get(name)
        if (
            not isinstance(samples, list)
            or len(samples) > MAX_TELEMETRY_SAMPLES
            or any(not isinstance(sample, dict) for sample in samples)
        ):
            errors.append(f"child_{name}_invalid")
    return tuple(errors)


# ---------------------------------------------------------------------------
# ats-host-secrets-v1 stderr redaction (byte-exact)
# ---------------------------------------------------------------------------

_SOURCE_LIMIT_MARKER: Final[bytes] = b"[SOURCE_LIMIT_EXCEEDED]\n"
_INVALID_UTF8_MARKER: Final[bytes] = b"[INVALID_UTF8]\n"
_TRUNCATION_MARKER: Final[bytes] = b"\n[REDACTED_TRUNCATED]\n"
_RETENTION_CEILING: Final[int] = 16_384
_RETENTION_PREFIX_BUDGET: Final[int] = 16_362

_CREDENTIAL_RE: Final[str] = r"(api[_-]?key|token|secret|password|authorization)[ \t]*[:=][ \t]*[^\s,;]+"
_DRIVE_PATH_RE: Final[str] = r"[A-Za-z]:[\\/][^\r\n\t <>\"|?*]+"
_UNC_PATH_RE: Final[str] = r"\\\\[^\\/\r\n\t <>\"|?*]+[\\/][^\r\n\t <>\"|?*]+"
_CONTROL_RE: Final[str] = r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+"


@dataclass(frozen=True, slots=True)
class RedactedStderr:
    """The only stderr facts the adapter may retain."""

    retained: bytes
    redacted_digest: str
    redacted_byte_count: int
    source_truncated: bool
    retention_truncated: bool


def _env_pattern(value: str) -> str:
    escaped = re.escape(value)
    return escaped


def _apply_env_redaction(text: str, env_values: Sequence[str]) -> str:
    values = [value for value in env_values if value]
    if not values:
        return text
    # Descending UTF-8 byte length; ties by ordinal byte order for determinism.
    ordered = sorted(values, key=lambda value: (-len(value.encode("utf-8")), value))
    pattern = "|".join(_env_pattern(value) for value in ordered)
    return re.sub(pattern, "[ENV]", text, flags=re.IGNORECASE | re.ASCII)


def _codepoint_boundary_prefix(data: bytes, budget: int) -> bytes:
    prefix = data[:budget]
    while prefix:
        try:
            prefix.decode("utf-8")
            return prefix
        except UnicodeDecodeError:
            prefix = prefix[:-1]
    return b""


def redact_stderr_ats_host_secrets_v1(
    raw: bytes, env_values: Sequence[str] = ()
) -> RedactedStderr:
    """Apply ``ats-host-secrets-v1`` exactly as frozen in the contract."""
    if len(raw) > _RETENTION_CEILING:
        return _finish(_SOURCE_LIMIT_MARKER, source_truncated=True, retention_truncated=False)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return _finish(_INVALID_UTF8_MARKER, source_truncated=False, retention_truncated=False)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _apply_env_redaction(text, env_values)
    text = re.sub(_CREDENTIAL_RE, "[SECRET]", text, flags=re.IGNORECASE | re.ASCII)
    text = re.sub(
        f"(?:{_UNC_PATH_RE})|(?:{_DRIVE_PATH_RE})", "[PATH]", text, flags=re.ASCII
    )
    text = re.sub(_CONTROL_RE, "[CONTROL]", text, flags=re.ASCII)
    encoded = text.encode("utf-8")
    if len(encoded) <= _RETENTION_CEILING:
        return _finish(encoded, source_truncated=False, retention_truncated=False)
    prefix = _codepoint_boundary_prefix(encoded, _RETENTION_PREFIX_BUDGET)
    return _finish(prefix + _TRUNCATION_MARKER, source_truncated=False, retention_truncated=True)


def _finish(retained: bytes, *, source_truncated: bool, retention_truncated: bool) -> RedactedStderr:
    return RedactedStderr(
        retained=retained,
        redacted_digest=hashlib.sha256(retained).hexdigest(),
        redacted_byte_count=len(retained),
        source_truncated=source_truncated,
        retention_truncated=retention_truncated,
    )
