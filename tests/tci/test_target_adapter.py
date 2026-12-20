"""Evidence and identity tests for the pinned TCI campaign target."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
from pathlib import Path, PureWindowsPath
from typing import Any, cast

import pytest

from adversarial_testing.adapters.tci.contract import (
    ContractViolation,
    validate_request_bytes,
    validate_result,
)
from adversarial_testing.adapters.tci.process import (
    LaunchSpec,
    ProcessLimits,
    RetainedProcessResult,
)
from adversarial_testing.adapters.tci.target import (
    EvidenceArtifact,
    ExecutionReceipt,
    IsolationAttestation,
    TciTargetAdapter,
    TciTargetError,
)
from adversarial_testing.campaign import CaseRequest, TargetAdapter
from adversarial_testing.schema.canonical import canonical_bytes

ROOT = Path(__file__).resolve().parents[2]
CASE_DIGEST = "a" * 64


CANDIDATE_PROFILE_ID = "tci-virtual-time-v1.0.1-candidate"


def _request_document(candidate: bool = False) -> dict[str, Any]:
    name = (
        "valid-request-v1.0.1-candidate.json"
        if candidate
        else "valid-request.json"
    )
    return cast(
        dict[str, Any],
        json.loads((ROOT / "tests/fixtures/tci" / name).read_text(encoding="utf-8")),
    )


def _child_document(candidate: bool = False) -> dict[str, Any]:
    name = (
        "valid-result-v1.0.1-candidate.json"
        if candidate
        else "valid-result.json"
    )
    result = json.loads((ROOT / "tests/fixtures/tci" / name).read_text(encoding="utf-8"))
    return {
        "contract_version": "tci-vt-child/1",
        "run": result["run"],
        "evidence": result["evidence"],
    }


def _case(document: dict[str, Any]) -> CaseRequest:
    return CaseRequest(
        campaign_id="campaign-001",
        case_digest=CASE_DIGEST,
        case_id=document["scenario"]["scenario_id"],
        ordinal=0,
        seed=7,
        payload={"tci_request": document},
        namespace="tci-run",
    )


def _spec(document: dict[str, Any]) -> LaunchSpec:
    validated = validate_request_bytes(canonical_bytes(document))
    return LaunchSpec(
        executable=PureWindowsPath(r"C:\reviewed\ats-tci.exe"),
        executable_sha256=document["executable"]["executable_digest"],
        build_id=document["build"]["build_id"],
        appcontainer_name=f"ats-tci-{validated.digest[:32]}",
        environment=(("SYSTEMROOT", r"C:\Windows"), ("WINDIR", r"C:\Windows")),
    )


def _retained(child: dict[str, Any]) -> RetainedProcessResult:
    stdout = canonical_bytes(child)
    stderr = b"diagnostic without secrets\n"
    return RetainedProcessResult(
        disposition="completed",
        exit_code=0,
        stdout=stdout,
        stdout_sha256=hashlib.sha256(stdout).hexdigest(),
        stderr_redacted=stderr,
        stderr_sha256=hashlib.sha256(stderr).hexdigest(),
        elapsed_ms=12,
    )


class ExecutorDouble:
    def __init__(self, receipt: ExecutionReceipt) -> None:
        self.receipt = receipt
        self.calls = 0

    def execute(
        self,
        request: object,
        spec: LaunchSpec,
        *,
        limits: ProcessLimits | None = None,
        cancellation_requested: bool = False,
    ) -> ExecutionReceipt:
        del request, spec, limits, cancellation_requested
        self.calls += 1
        return self.receipt


class NotAnExecution:
    """A capability that returns something other than the bound receipt type."""

    def __init__(self, result: RetainedProcessResult) -> None:
        self.result = result
        self.calls = 0

    def execute(
        self,
        request: object,
        spec: LaunchSpec,
        *,
        limits: ProcessLimits | None = None,
        cancellation_requested: bool = False,
    ) -> RetainedProcessResult:
        del request, spec, limits, cancellation_requested
        self.calls += 1
        return self.result


class SinkDouble:
    def __init__(self) -> None:
        self.batches: list[tuple[EvidenceArtifact, ...]] = []

    def retain(self, artifacts: tuple[EvidenceArtifact, ...]) -> None:
        self.batches.append(artifacts)


def _adapter(
    document: dict[str, Any],
    child: dict[str, Any] | None = None,
    *,
    spec: LaunchSpec | None = None,
    isolation: IsolationAttestation | None = None,
    profile_id: str | None = None,
) -> tuple[TciTargetAdapter, ExecutorDouble, SinkDouble]:
    candidate = document["target_id"] == CANDIDATE_PROFILE_ID
    retained = _retained(_child_document(candidate) if child is None else child)
    executor = ExecutorDouble(
        ExecutionReceipt(
            result=retained,
            isolation=IsolationAttestation("b" * 64) if isolation is None else isolation,
        )
    )
    sink = SinkDouble()
    return (
        TciTargetAdapter(
            executor=executor,
            launch_spec=_spec(document) if spec is None else spec,
            evidence_sink=sink,
            **({} if profile_id is None else {"profile_id": profile_id}),
        ),
        executor,
        sink,
    )


def test_adapter_is_protocol_conformant_and_retains_validated_content() -> None:
    document = _request_document()
    adapter, executor, sink = _adapter(document)
    assert isinstance(adapter, TargetAdapter)

    report = adapter.execute_case(_case(document))

    assert executor.calls == 1
    assert report.steps == 1
    assert report.artifact_paths == (
        f"tci-run/{CASE_DIGEST}/tci-result.json",
        f"tci-run/{CASE_DIGEST}/stderr.redacted",
    )
    assert len(sink.batches) == 1
    artifacts = sink.batches[0]
    assert report.evidence_digests == tuple(artifact.digest for artifact in artifacts)
    assert report.artifact_bytes == sum(len(artifact.content) for artifact in artifacts)
    result = json.loads(artifacts[0].content)
    validate_result(result, document)
    assert result["identity"]["request_digest"] == hashlib.sha256(
        canonical_bytes(document)
    ).hexdigest()
    assert result["process"]["isolation"]["status"] == "established"
    assert artifacts[1].content == b"diagnostic without secrets\n"


@pytest.mark.parametrize("field", ["case_id", "scenario_id"])
def test_case_identity_mismatch_is_rejected_before_launch(field: str) -> None:
    document = _request_document()
    adapter, executor, sink = _adapter(document)
    case = _case(document)
    if field == "case_id":
        case = CaseRequest(
            campaign_id=case.campaign_id,
            case_digest=case.case_digest,
            case_id="different-case",
            ordinal=case.ordinal,
            seed=case.seed,
            payload=case.payload,
            namespace=case.namespace,
        )
    else:
        changed = copy.deepcopy(document)
        changed["scenario"]["scenario_id"] = "different-case"
        case = _case(document)
        case = CaseRequest(
            campaign_id=case.campaign_id,
            case_digest=case.case_digest,
            case_id=case.case_id,
            ordinal=case.ordinal,
            seed=case.seed,
            payload={"tci_request": changed},
            namespace=case.namespace,
        )
    with pytest.raises(TciTargetError, match="^case_identity_mismatch$"):
        adapter.execute_case(case)
    assert executor.calls == 0
    assert sink.batches == []


@pytest.mark.parametrize(
    "mutation",
    [
        lambda value: value["target"].update(commit="0" * 40),
        lambda value: value.update(profile_digest="0" * 64),
        lambda value: value["build"].update(build_id="wrong-build"),
    ],
)
def test_frozen_request_identity_mismatch_is_rejected_before_launch(mutation: Any) -> None:
    document = _request_document()
    changed = copy.deepcopy(document)
    mutation(changed)
    adapter, executor, sink = _adapter(document)
    with pytest.raises(TciTargetError, match="^request_invalid$"):
        adapter.execute_case(_case(changed))
    assert executor.calls == 0
    assert sink.batches == []


def test_launch_spec_identity_mismatch_is_rejected_before_executor() -> None:
    document = _request_document()
    good = _spec(document)
    bad = LaunchSpec(
        executable=good.executable,
        executable_sha256="0" * 64,
        build_id=good.build_id,
        appcontainer_name=good.appcontainer_name,
        environment=good.environment,
    )
    adapter, executor, sink = _adapter(document, spec=bad)
    with pytest.raises(TciTargetError, match="^launch_identity_mismatch$"):
        adapter.execute_case(_case(document))
    assert executor.calls == 0
    assert sink.batches == []


def test_evidence_digest_changes_with_validated_child_content() -> None:
    document = _request_document()
    first_child = _child_document()
    second_child = copy.deepcopy(first_child)
    second_child["evidence"]["control_telemetry"][0]["target_positions"][0] = 0.25
    first, _, _ = _adapter(document, first_child)
    second, _, _ = _adapter(document, second_child)

    first_report = first.execute_case(_case(document))
    second_report = second.execute_case(_case(document))

    assert first_report.evidence_digests[0] != second_report.evidence_digests[0]
    assert first_report.artifact_paths == second_report.artifact_paths


def test_payload_boundary_is_closed_and_never_launches_on_error() -> None:
    document = _request_document()
    adapter, executor, sink = _adapter(document)
    case = _case(document)
    malformed = CaseRequest(
        campaign_id=case.campaign_id,
        case_digest=case.case_digest,
        case_id=case.case_id,
        ordinal=case.ordinal,
        seed=case.seed,
        payload={"tci_request": document, "extra": True},
        namespace=case.namespace,
    )
    with pytest.raises(TciTargetError, match="^request_payload_invalid$"):
        adapter.execute_case(malformed)
    assert executor.calls == 0
    assert sink.batches == []


def test_adapter_construction_rejects_a_standalone_isolation_attestation() -> None:
    """Isolation facts are no longer a construction input, so revision 3 cannot be reused.

    Revision 3 accepted an `IsolationAttestation` directly on the adapter, which let a host pair
    arbitrary isolation facts with any execution.
    """
    document = _request_document()
    executor = ExecutorDouble(
        ExecutionReceipt(
            result=_retained(_child_document()),
            isolation=IsolationAttestation("b" * 64),
        )
    )
    with pytest.raises(TypeError, match="isolation"):
        TciTargetAdapter(  # type: ignore[call-arg]
            executor=executor,
            launch_spec=_spec(document),
            isolation=IsolationAttestation("c" * 64),
            evidence_sink=SinkDouble(),
        )
    assert executor.calls == 0

    field_names = {f.name for f in dataclasses.fields(TciTargetAdapter)}
    assert "isolation" not in field_names
    assert "executor" in field_names


def test_receipt_rejects_non_execution_values() -> None:
    retained = _retained(_child_document())
    not_a_result: object = object()
    not_an_attestation: object = object()
    with pytest.raises(TypeError, match="RetainedProcessResult"):
        receipt_result: RetainedProcessResult = not_a_result  # type: ignore[assignment]
        ExecutionReceipt(result=receipt_result, isolation=IsolationAttestation("b" * 64))
    with pytest.raises(TypeError, match="IsolationAttestation"):
        receipt_isolation: IsolationAttestation = not_an_attestation  # type: ignore[assignment]
        ExecutionReceipt(result=retained, isolation=receipt_isolation)


def test_receipt_cannot_be_repointed_at_other_isolation_facts() -> None:
    receipt = ExecutionReceipt(
        result=_retained(_child_document()),
        isolation=IsolationAttestation("b" * 64),
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        receipt.isolation = IsolationAttestation("c" * 64)  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        receipt.result = _retained(_child_document())  # type: ignore[misc]
    assert receipt.isolation.appcontainer_sid_digest == "b" * 64


def test_unattached_isolation_facts_cannot_reach_the_envelope() -> None:
    """A bare retained result carries no isolation facts and is never treated as an execution."""
    document = _request_document()
    executor = NotAnExecution(_retained(_child_document()))
    sink = SinkDouble()
    adapter = TciTargetAdapter(
        executor=executor,  # type: ignore[arg-type]
        launch_spec=_spec(document),
        evidence_sink=sink,
    )
    with pytest.raises(TciTargetError, match="^execution_receipt_invalid$"):
        adapter.execute_case(_case(document))
    assert executor.calls == 1
    assert sink.batches == []


def test_receipt_isolation_facts_appear_unchanged_in_the_validated_envelope() -> None:
    document = _request_document()
    isolation = IsolationAttestation("c" * 64)
    adapter, executor, sink = _adapter(document, isolation=isolation)

    report = adapter.execute_case(_case(document))

    assert executor.calls == 1
    assert len(sink.batches) == 1
    envelope = json.loads(sink.batches[0][0].content)
    validate_result(envelope, document)
    assert envelope["process"]["isolation"] == isolation.to_canonical()
    assert envelope["process"]["isolation"]["appcontainer_sid_digest"] == "c" * 64
    assert envelope["process"]["isolation"]["status"] == "established"
    assert report.evidence_digests[0] == hashlib.sha256(canonical_bytes(envelope)).hexdigest()


def test_distinct_receipt_isolation_facts_change_the_evidence_digest() -> None:
    document = _request_document()
    first, _, first_sink = _adapter(document, isolation=IsolationAttestation("c" * 64))
    second, _, second_sink = _adapter(document, isolation=IsolationAttestation("d" * 64))

    first_report = first.execute_case(_case(document))
    second_report = second.execute_case(_case(document))

    assert first_report.evidence_digests[0] != second_report.evidence_digests[0]
    first_envelope = json.loads(first_sink.batches[0][0].content)
    second_envelope = json.loads(second_sink.batches[0][0].content)
    assert first_envelope["process"]["isolation"]["appcontainer_sid_digest"] == "c" * 64
    assert second_envelope["process"]["isolation"]["appcontainer_sid_digest"] == "d" * 64

# ---------------------------------------------------------------------------
# Candidate profile selection and cross-profile identity binding
# ---------------------------------------------------------------------------


def test_candidate_profile_executes_and_binds_candidate_identity() -> None:
    document = _request_document(candidate=True)
    adapter, executor, sink = _adapter(document, profile_id=CANDIDATE_PROFILE_ID)
    assert adapter.adapter_id == CANDIDATE_PROFILE_ID
    assert adapter.adapter_version == "1.0.1"

    report = adapter.execute_case(_case(document))

    assert executor.calls == 1
    envelope = json.loads(sink.batches[0][0].content)
    validate_result(envelope, document)
    assert envelope["identity"]["target_id"] == CANDIDATE_PROFILE_ID
    assert envelope["identity"]["build_id"] == document["build"]["build_id"]
    assert envelope["identity"]["target_commit"] == document["target"]["commit"]
    assert envelope["identity"]["executable_digest"] == document["executable"][
        "executable_digest"
    ]
    assert report.steps == 1


def test_published_profile_defaults_and_keeps_its_adapter_identity() -> None:
    document = _request_document()
    adapter, _, _ = _adapter(document)
    assert adapter.profile_id == "tci-virtual-time-v1.0.0"
    assert adapter.adapter_id == "tci-virtual-time-v1.0.0"
    assert adapter.adapter_version == "1.0.0"


def test_candidate_adapter_rejects_a_published_request_before_launch() -> None:
    published = _request_document()
    adapter, executor, sink = _adapter(published, profile_id=CANDIDATE_PROFILE_ID)
    with pytest.raises(TciTargetError, match="^launch_identity_mismatch$"):
        adapter.execute_case(_case(published))
    assert executor.calls == 0
    assert sink.batches == []


def test_published_adapter_rejects_a_candidate_request_before_launch() -> None:
    candidate = _request_document(candidate=True)
    adapter, executor, sink = _adapter(candidate)
    with pytest.raises(TciTargetError, match="^launch_identity_mismatch$"):
        adapter.execute_case(_case(candidate))
    assert executor.calls == 0
    assert sink.batches == []


def test_candidate_adapter_rejects_a_published_build_identity_substitution() -> None:
    document = _request_document(candidate=True)
    forged = copy.deepcopy(document)
    forged["build"]["build_id"] = "tci-1.0.0-msvc19.50-x64-release-observed"
    adapter, executor, sink = _adapter(document, profile_id=CANDIDATE_PROFILE_ID)
    with pytest.raises(TciTargetError, match="^request_invalid$"):
        adapter.execute_case(_case(forged))
    assert executor.calls == 0
    assert sink.batches == []


def test_candidate_adapter_rejects_a_foreign_launch_spec_before_the_executor() -> None:
    document = _request_document(candidate=True)
    published_spec = _spec(_request_document())
    adapter, executor, sink = _adapter(
        document, spec=published_spec, profile_id=CANDIDATE_PROFILE_ID
    )
    with pytest.raises(TciTargetError, match="^launch_identity_mismatch$"):
        adapter.execute_case(_case(document))
    assert executor.calls == 0
    assert sink.batches == []


def test_unknown_profile_id_is_rejected_at_construction() -> None:
    document = _request_document()
    executor = ExecutorDouble(
        ExecutionReceipt(
            result=_retained(_child_document()),
            isolation=IsolationAttestation("b" * 64),
        )
    )
    with pytest.raises(ContractViolation):
        TciTargetAdapter(
            executor=executor,
            launch_spec=_spec(document),
            evidence_sink=SinkDouble(),
            profile_id="tci-virtual-time-v9.9.9",
        )
    assert executor.calls == 0


def test_candidate_lineage_produces_a_distinct_evidence_digest() -> None:
    published = _request_document()
    candidate = _request_document(candidate=True)
    published_adapter, _, _ = _adapter(published)
    candidate_adapter, _, candidate_sink = _adapter(
        candidate, profile_id=CANDIDATE_PROFILE_ID
    )
    published_report = published_adapter.execute_case(_case(published))
    candidate_report = candidate_adapter.execute_case(_case(candidate))
    assert published_report.evidence_digests != candidate_report.evidence_digests
    envelope = json.loads(candidate_sink.batches[0][0].content)
    assert envelope["identity"]["profile_digest"] == candidate["profile_digest"]
    assert envelope["identity"]["profile_digest"] != published["profile_digest"]
