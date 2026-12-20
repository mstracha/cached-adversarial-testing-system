"""Evidence-bound campaign target for the pinned TCI virtual-time bridge."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Protocol

from adversarial_testing.campaign import CaseRequest, TargetReport, validate_artifact_path
from adversarial_testing.schema.canonical import canonical_bytes

from .contract import (
    CHILD_MAX_BYTES,
    CONTRACT_VERSION,
    PUBLISHED_PROFILE,
    REDACTION_PROFILE,
    TargetProfile,
    ValidatedRequest,
    build_identity,
    child_document_semantic_errors,
    load_strict_json,
    profile_for_id,
    validate_request_bytes,
    validate_result,
)
from .process import LaunchSpec, ProcessLimits, RetainedProcessResult

__all__ = [
    "EvidenceArtifact",
    "EvidenceSink",
    "ExecutionReceipt",
    "IsolationAttestation",
    "ProcessExecutor",
    "TciTargetAdapter",
    "TciTargetError",
]

_SHA256: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_SOURCE_LIMIT_MARKER: Final[bytes] = b"[SOURCE_LIMIT_EXCEEDED]\n"
_RETENTION_MARKER: Final[bytes] = b"\n[REDACTED_TRUNCATED]\n"
_FAILURE_CODES: Final[dict[str, str]] = {
    "cancelled": "process_cancelled",
    "cleanup_failed": "process_cleanup_failed",
    "launch_failed": "process_launch_failed",
    "nonzero_exit": "process_nonzero_exit",
    "output_limit": "process_output_limit",
    "timed_out": "process_timed_out",
}


class TciTargetError(RuntimeError):
    """A bounded fail-closed target outcome; the message is always a stable code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class EvidenceArtifact:
    """One validated retained byte stream and its confined relative path."""

    relative_path: str
    content: bytes
    digest: str = field(init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.content, bytes):
            raise TypeError("evidence content must be bytes")
        object.__setattr__(self, "digest", hashlib.sha256(self.content).hexdigest())


class EvidenceSink(Protocol):
    """Atomic host-owned retention boundary."""

    def retain(self, artifacts: tuple[EvidenceArtifact, ...]) -> None: ...


class ProcessExecutor(Protocol):
    """The injected TASK-014 process boundary.

    The only value it can return is an :class:`ExecutionReceipt`, so process output and the
    isolation facts observed for that same launch cannot be supplied to the adapter separately.
    """

    def execute(
        self,
        request: ValidatedRequest,
        spec: LaunchSpec,
        *,
        limits: ProcessLimits | None = None,
        cancellation_requested: bool = False,
    ) -> ExecutionReceipt: ...


@dataclass(frozen=True, slots=True)
class IsolationAttestation:
    """Host-observed isolation facts for the already configured boundary."""

    appcontainer_sid_digest: str

    def __post_init__(self) -> None:
        if not _SHA256.fullmatch(self.appcontainer_sid_digest):
            raise ValueError("appcontainer_sid_digest must be lowercase SHA-256")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "policy": "appcontainer-zero-capabilities-job-v1",
            "network_policy": "appcontainer-zero-capabilities-v1",
            "status": "established",
            "appcontainer_sid_digest": self.appcontainer_sid_digest,
            "capability_count": 0,
            "job_kill_on_close": True,
            "active_process_limit": 1,
            "breakaway_denied": True,
            "child_assigned_before_resume": True,
        }


@dataclass(frozen=True, slots=True)
class ExecutionReceipt:
    """One execution's retained process result bound to that execution's isolation facts.

    The receipt is the only carrier of both halves. It is issued by the injected execution
    capability inside a single ``execute`` call and is immutable afterwards, so the adapter has
    no channel through which isolation facts observed for one execution could be attached to the
    retained result of another.
    """

    result: RetainedProcessResult
    isolation: IsolationAttestation

    def __post_init__(self) -> None:
        if not isinstance(self.result, RetainedProcessResult):
            raise TypeError("receipt result must be a RetainedProcessResult")
        if not isinstance(self.isolation, IsolationAttestation):
            raise TypeError("receipt isolation must be an IsolationAttestation")


@dataclass(frozen=True, slots=True)
class TciTargetAdapter:
    """Run one request through the pinned bridge and retain only validated evidence.

    The caller selects one of the two compiled-in target profiles by identifier. Every identity
    member the adapter uses -- adapter id and version, target commit, build id, profile digest --
    is resolved from that selection and cannot be supplied or overridden by the caller.
    """

    executor: ProcessExecutor
    launch_spec: LaunchSpec
    evidence_sink: EvidenceSink
    limits: ProcessLimits = field(default_factory=ProcessLimits)
    cancellation_requested: bool = False
    profile_id: str = PUBLISHED_PROFILE.profile_id

    def __post_init__(self) -> None:
        profile_for_id(self.profile_id)

    @property
    def profile(self) -> TargetProfile:
        return profile_for_id(self.profile_id)

    @property
    def adapter_id(self) -> str:
        return self.profile.adapter_id

    @property
    def adapter_version(self) -> str:
        return self.profile.adapter_version

    def execute_case(self, request: CaseRequest) -> TargetReport:
        validated = self._validated_request(request)
        self._validate_launch_binding(validated)
        receipt = self.executor.execute(
            validated,
            self.launch_spec,
            limits=self.limits,
            cancellation_requested=self.cancellation_requested,
        )
        if not isinstance(receipt, ExecutionReceipt):
            raise TciTargetError("execution_receipt_invalid")
        retained = receipt.result
        if retained.disposition != "completed":
            raise TciTargetError(_FAILURE_CODES[retained.disposition])

        child = self._validated_child(retained.stdout)
        envelope = self._result_envelope(validated, receipt, child)
        try:
            validate_result(envelope, validated.data)
        except (TypeError, ValueError) as error:
            raise TciTargetError("result_invalid") from error
        if envelope["evidence_completeness"] != "complete":
            raise TciTargetError("evidence_incomplete")

        result_bytes = canonical_bytes(envelope)
        result_path = validate_artifact_path(
            request.namespace,
            f"{request.namespace}/{request.case_digest}/tci-result.json",
        )
        stderr_path = validate_artifact_path(
            request.namespace,
            f"{request.namespace}/{request.case_digest}/stderr.redacted",
        )
        artifacts = (
            EvidenceArtifact(result_path, result_bytes),
            EvidenceArtifact(stderr_path, retained.stderr_redacted),
        )
        self.evidence_sink.retain(artifacts)
        return TargetReport(
            evidence_digests=tuple(artifact.digest for artifact in artifacts),
            artifact_paths=tuple(artifact.relative_path for artifact in artifacts),
            steps=1,
            artifact_bytes=sum(len(artifact.content) for artifact in artifacts),
        )

    def _validated_request(self, request: CaseRequest) -> ValidatedRequest:
        payload = request.payload
        if set(payload) != {"tci_request"} or not isinstance(payload["tci_request"], Mapping):
            raise TciTargetError("request_payload_invalid")
        try:
            encoded = canonical_bytes(payload["tci_request"])
            validated = validate_request_bytes(encoded)
        except (TypeError, ValueError) as error:
            raise TciTargetError("request_invalid") from error
        scenario = validated.data["scenario"]
        if scenario["scenario_id"] != request.case_id:
            raise TciTargetError("case_identity_mismatch")
        return validated

    def _validate_launch_binding(self, request: ValidatedRequest) -> None:
        expected_name = f"ats-tci-{request.digest[:32]}"
        if (
            request.data["target_id"] != self.profile_id
            or self.launch_spec.executable_sha256
            != request.data["executable"]["executable_digest"]
            or self.launch_spec.build_id != request.data["build"]["build_id"]
            or self.launch_spec.appcontainer_name != expected_name
        ):
            raise TciTargetError("launch_identity_mismatch")

    @staticmethod
    def _validated_child(stdout: bytes) -> dict[str, Any]:
        try:
            child = load_strict_json(stdout, max_bytes=CHILD_MAX_BYTES)
        except (TypeError, ValueError) as error:
            raise TciTargetError("child_transport_invalid") from error
        errors = child_document_semantic_errors(child)
        if errors:
            raise TciTargetError(errors[0])
        assert isinstance(child, dict)
        return child

    def _result_envelope(
        self,
        request: ValidatedRequest,
        receipt: ExecutionReceipt,
        child: Mapping[str, Any],
    ) -> dict[str, Any]:
        retained = receipt.result
        run = child["run"]
        evidence = child["evidence"]
        capture = evidence["capture"]
        complete = (
            capture["input_complete"]
            and capture["control_complete"]
            and run["dropped_input_telemetry_count"] == 0
            and run["dropped_control_telemetry_count"] == 0
        )
        return {
            "contract_version": CONTRACT_VERSION,
            "process_disposition": "exited",
            "identity_status": "request_bound",
            "identity": build_identity(request.data),
            "process": {
                "started": True,
                "termination": "normal_exit",
                "exit_code": 0,
                "stdout": {
                    "digest": retained.stdout_sha256,
                    "byte_count": len(retained.stdout),
                    "complete": True,
                    "parsed": True,
                },
                "stderr": {
                    "redaction_profile": REDACTION_PROFILE,
                    "redacted_digest": retained.stderr_sha256,
                    "redacted_byte_count": len(retained.stderr_redacted),
                    "source_truncated": retained.stderr_redacted == _SOURCE_LIMIT_MARKER,
                    "retention_truncated": retained.stderr_redacted.endswith(_RETENTION_MARKER),
                },
                "isolation": receipt.isolation.to_canonical(),
            },
            "evidence_completeness": "complete" if complete else "incomplete",
            "run": run,
            "evidence": evidence,
            "diagnostics": {"codes": list(retained.diagnostics), "truncated": False},
        }
