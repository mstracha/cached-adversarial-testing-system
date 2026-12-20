"""Authority and durability tests for admitted TCI campaign orchestration."""

from __future__ import annotations

from pathlib import Path

import pytest

from adversarial_testing.campaign.models import AttackCase, canonical_digest
from adversarial_testing.orchestration.graph import (
    CampaignDisposition,
    CampaignNodeResult,
    OrchestrationGraph,
    ProposalDisposition,
    ProposalNodeResult,
)
from adversarial_testing.orchestration.state import (
    JsonCheckpointStore,
    OrchestrationBudgets,
    OrchestrationStatus,
)
from adversarial_testing.orchestration.tci_nodes import AdmittedTCICampaignNode
from adversarial_testing.tci import planning
from adversarial_testing.tci.planning import TCIAdmissionRecord, TCIAdmissionStore
from tests.tci.test_planning import admit

NODE_ID = "d" * 64
RESULT_DIGEST = "e" * 64


class RecordingCampaign:
    def __init__(self, *, fail: bool = False, malformed: bool = False) -> None:
        self.calls: list[tuple[str, str, AttackCase]] = []
        self.fail = fail
        self.malformed = malformed

    def __call__(
        self, *, node_id: str, admission_digest: str, attack_case: AttackCase
    ) -> CampaignNodeResult:
        self.calls.append((node_id, admission_digest, attack_case))
        if self.fail:
            raise RuntimeError("private capability detail")
        if self.malformed:
            return object()  # type: ignore[return-value]
        return CampaignNodeResult(CampaignDisposition.COMPLETED, RESULT_DIGEST)


class FixedProposal:
    def __init__(self, digest: str) -> None:
        self.digest = digest

    def __call__(self, **_: object) -> ProposalNodeResult:
        return ProposalNodeResult(ProposalDisposition.COMPLETED, self.digest)


def budgets() -> OrchestrationBudgets:
    return OrchestrationBudgets(
        max_model_calls=1,
        max_campaign_runs=1,
        max_human_reviews=1,
    )


def admitted_node(
    tmp_path: Path, campaign: RecordingCampaign
) -> tuple[TCIAdmissionRecord, AdmittedTCICampaignNode]:
    decision = admit(tmp_path)
    assert decision.record is not None
    node = AdmittedTCICampaignNode(TCIAdmissionStore(tmp_path / "admissions"), campaign)
    return decision.record, node


def test_node_passes_the_retained_attack_case_unchanged(tmp_path: Path) -> None:
    campaign = RecordingCampaign()
    record, node = admitted_node(tmp_path, campaign)
    result = node(node_id=NODE_ID, proposal_output_digest=record.digest)
    assert result == CampaignNodeResult(CampaignDisposition.COMPLETED, RESULT_DIGEST)
    assert campaign.calls == [(NODE_ID, record.digest, record.attack_case)]
    assert campaign.calls[0][2] == record.attack_case
    assert campaign.calls[0][2].digest == record.attack_case.digest


@pytest.mark.parametrize("digest", ["bad", "g" * 64, "0" * 63])
def test_invalid_or_missing_admission_never_invokes_campaign(tmp_path: Path, digest: str) -> None:
    campaign = RecordingCampaign()
    _, node = admitted_node(tmp_path, campaign)
    result = node(node_id=NODE_ID, proposal_output_digest=digest)
    assert result.disposition is CampaignDisposition.FAILED
    assert result.error_code in {"admission_digest_invalid", "admission_record_invalid"}
    assert campaign.calls == []


def test_tampered_oversized_and_misaddressed_records_fail_before_call(
    tmp_path: Path,
) -> None:
    for index, payload in enumerate((b"{}", b"x" * (planning.MAX_ADMISSION_BYTES + 1))):
        root = tmp_path / str(index)
        campaign = RecordingCampaign()
        record, node = admitted_node(root, campaign)
        path = root / "admissions" / f"{record.digest}.json"
        path.write_bytes(payload)
        result = node(node_id=NODE_ID, proposal_output_digest=record.digest)
        assert result.error_code == "admission_record_invalid"
        assert campaign.calls == []

    root = tmp_path / "misaddressed"
    campaign = RecordingCampaign()
    record, node = admitted_node(root, campaign)
    other_digest = canonical_digest({"other": True})
    source = root / "admissions" / f"{record.digest}.json"
    (root / "admissions" / f"{other_digest}.json").write_bytes(source.read_bytes())
    result = node(node_id=NODE_ID, proposal_output_digest=other_digest)
    assert result.error_code == "admission_record_invalid"
    assert campaign.calls == []


def test_symlinked_record_fails_closed_when_supported(tmp_path: Path) -> None:
    campaign = RecordingCampaign()
    record, node = admitted_node(tmp_path, campaign)
    path = tmp_path / "admissions" / f"{record.digest}.json"
    target = tmp_path / "copy.json"
    target.write_bytes(path.read_bytes())
    path.unlink()
    try:
        path.symlink_to(target)
    except OSError as exc:
        pytest.skip(f"host cannot create symlink fixture: {exc}")
    assert node(node_id=NODE_ID, proposal_output_digest=record.digest).error_code == (
        "admission_record_invalid"
    )
    assert campaign.calls == []


def test_capability_failure_or_malformed_result_remains_post_call_ambiguity(
    tmp_path: Path,
) -> None:
    for campaign in (RecordingCampaign(fail=True), RecordingCampaign(malformed=True)):
        root = tmp_path / str(len(campaign.calls)) / str(campaign.fail)
        record, node = admitted_node(root, campaign)
        with pytest.raises((RuntimeError, TypeError)):
            node(node_id=NODE_ID, proposal_output_digest=record.digest)
        assert len(campaign.calls) == 1


def test_generic_graph_replays_completion_without_a_second_campaign_call(
    tmp_path: Path,
) -> None:
    campaign = RecordingCampaign()
    record, node = admitted_node(tmp_path, campaign)
    checkpoints = JsonCheckpointStore(tmp_path / "checkpoints")
    graph = OrchestrationGraph(
        store=checkpoints,
        proposal_node=FixedProposal(record.digest),
        campaign_node=node,
    )
    awaiting = graph.start(
        run_id="tci-run-1",
        input_digest="a" * 64,
        budgets=budgets(),
    )
    assert awaiting.status is OrchestrationStatus.AWAITING_HUMAN
    completed = graph.resume("tci-run-1", approved=True)
    assert completed.status is OrchestrationStatus.COMPLETED
    assert completed.proposal_output_digest == record.digest
    assert completed.campaign_result_digest == RESULT_DIGEST
    assert graph.restart("tci-run-1") == completed
    assert len(campaign.calls) == 1


def test_cancellation_budget_and_ambiguous_restart_never_invoke_campaign(
    tmp_path: Path,
) -> None:
    for run_id, mode in (("cancelled", "cancel"), ("budget", "budget"), ("ambiguous", "ambiguous")):
        root = tmp_path / run_id
        campaign = RecordingCampaign()
        record, node = admitted_node(root, campaign)
        checkpoints = JsonCheckpointStore(root / "checkpoints")
        graph = OrchestrationGraph(
            store=checkpoints,
            proposal_node=FixedProposal(record.digest),
            campaign_node=node,
        )
        awaiting = graph.start(
            run_id=run_id,
            input_digest="b" * 64,
            budgets=budgets(),
        )
        if mode == "cancel":
            result = graph.cancel(run_id)
            assert result.status is OrchestrationStatus.CANCELLED
        elif mode == "budget":
            checkpoints.save(awaiting.evolve(status=OrchestrationStatus.APPROVED, campaign_runs=1))
            result = graph.restart(run_id)
            assert result.status is OrchestrationStatus.BUDGET_EXHAUSTED
        else:
            checkpoints.save(
                awaiting.evolve(
                    status=OrchestrationStatus.CAMPAIGN_RUNNING,
                    campaign_node_id="c" * 64,
                    campaign_runs=1,
                )
            )
            result = graph.restart(run_id)
            assert result.status is OrchestrationStatus.INTERRUPTED
            assert result.error_code == "ambiguous_node_completion"
        assert campaign.calls == []


def test_capability_exception_is_retained_and_not_repeated(tmp_path: Path) -> None:
    campaign = RecordingCampaign(fail=True)
    record, node = admitted_node(tmp_path, campaign)
    graph = OrchestrationGraph(
        store=JsonCheckpointStore(tmp_path / "checkpoints"),
        proposal_node=FixedProposal(record.digest),
        campaign_node=node,
    )
    graph.start(run_id="failed-run", input_digest="f" * 64, budgets=budgets())
    interrupted = graph.resume("failed-run", approved=True)
    assert interrupted.status is OrchestrationStatus.INTERRUPTED
    assert interrupted.error_code == "campaign_exception"
    assert graph.restart("failed-run") == interrupted
    assert len(campaign.calls) == 1


def test_node_signature_exposes_no_execution_authority_members() -> None:
    forbidden = {
        "target",
        "executable",
        "path",
        "oracle",
        "evidence",
        "credential",
        "provider",
        "cache",
        "acceptance",
    }
    assert forbidden.isdisjoint(AdmittedTCICampaignNode.__dataclass_fields__)
