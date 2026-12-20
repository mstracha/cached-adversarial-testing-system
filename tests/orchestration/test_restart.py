from __future__ import annotations

from pathlib import Path

from adversarial_testing.campaign.models import canonical_digest
from adversarial_testing.model.contracts import SecurityScope
from adversarial_testing.orchestration import (
    CampaignDisposition,
    CampaignNodeResult,
    JsonCheckpointStore,
    OrchestrationBudgets,
    OrchestrationGraph,
    OrchestrationState,
    OrchestrationStatus,
    ProposalDisposition,
    ProposalNodeResult,
)

INPUT = canonical_digest({"input": "restart"})
PROPOSAL = canonical_digest({"proposal": "restart"})
RESULT = canonical_digest({"result": "restart"})


class CountingProposal:
    def __init__(self, *, fail: bool = False) -> None:
        self.calls = 0
        self.fail = fail

    def __call__(self, *, node_id: str, input_digest: str, security_scope: SecurityScope) -> ProposalNodeResult:
        self.calls += 1
        if self.fail:
            raise RuntimeError("simulated crash")
        return ProposalNodeResult(ProposalDisposition.COMPLETED, PROPOSAL)


class CountingCampaign:
    def __init__(self, *, fail: bool = False) -> None:
        self.calls = 0
        self.fail = fail

    def __call__(self, *, node_id: str, proposal_output_digest: str) -> CampaignNodeResult:
        self.calls += 1
        if self.fail:
            raise RuntimeError("simulated crash")
        return CampaignNodeResult(CampaignDisposition.COMPLETED, RESULT)


def runner(path: Path, proposal: CountingProposal, campaign: CountingCampaign) -> OrchestrationGraph:
    return OrchestrationGraph(
        store=JsonCheckpointStore(path), proposal_node=proposal, campaign_node=campaign
    )


def test_restart_does_not_repeat_completed_proposal(tmp_path: Path) -> None:
    proposal, campaign = CountingProposal(), CountingCampaign()
    first = runner(tmp_path, proposal, campaign)
    paused = first.start(
        run_id="run",
        input_digest=INPUT,
        budgets=OrchestrationBudgets(1, 1, 1),
    )
    assert paused.status is OrchestrationStatus.AWAITING_HUMAN

    restarted = runner(tmp_path, proposal, campaign)
    assert restarted.restart("run") == paused
    completed = restarted.resume("run", approved=True)
    assert completed.status is OrchestrationStatus.COMPLETED
    assert proposal.calls == 1
    assert campaign.calls == 1


def test_proposal_exception_is_durable_and_never_retried(tmp_path: Path) -> None:
    proposal, campaign = CountingProposal(fail=True), CountingCampaign()
    first = runner(tmp_path, proposal, campaign)
    interrupted = first.start(
        run_id="run", input_digest=INPUT, budgets=OrchestrationBudgets(1, 1, 1)
    )
    assert interrupted.status is OrchestrationStatus.INTERRUPTED
    assert interrupted.model_calls == 1
    assert runner(tmp_path, proposal, campaign).restart("run") == interrupted
    assert proposal.calls == 1
    assert campaign.calls == 0


def test_campaign_exception_is_durable_and_never_retried(tmp_path: Path) -> None:
    proposal, campaign = CountingProposal(), CountingCampaign(fail=True)
    first = runner(tmp_path, proposal, campaign)
    first.start(run_id="run", input_digest=INPUT, budgets=OrchestrationBudgets(1, 1, 1))
    interrupted = first.resume("run", approved=True)
    assert interrupted.status is OrchestrationStatus.INTERRUPTED
    assert interrupted.campaign_runs == 1
    assert runner(tmp_path, proposal, campaign).restart("run") == interrupted
    assert proposal.calls == 1
    assert campaign.calls == 1


def test_ambiguous_started_receipt_becomes_interrupted_without_call(tmp_path: Path) -> None:
    store = JsonCheckpointStore(tmp_path)
    original = OrchestrationState.create(
        run_id="run",
        input_digest=INPUT,
        budgets=OrchestrationBudgets(1, 1, 1),
    ).evolve(
        status=OrchestrationStatus.PROPOSAL_RUNNING,
        proposal_node_id=canonical_digest({"node": "proposal"}),
        model_calls=1,
    )
    store.save(original)
    proposal, campaign = CountingProposal(), CountingCampaign()
    recovered = runner(tmp_path, proposal, campaign).restart("run")
    assert recovered.status is OrchestrationStatus.INTERRUPTED
    assert recovered.error_code == "ambiguous_node_completion"
    assert proposal.calls == campaign.calls == 0


def test_budget_exhaustion_is_durable_without_call(tmp_path: Path) -> None:
    store = JsonCheckpointStore(tmp_path)
    exhausted = OrchestrationState.create(
        run_id="run",
        input_digest=INPUT,
        budgets=OrchestrationBudgets(1, 1, 1),
    ).evolve(model_calls=1)
    store.save(exhausted)
    proposal, campaign = CountingProposal(), CountingCampaign()
    final = runner(tmp_path, proposal, campaign).restart("run")
    assert final.status is OrchestrationStatus.BUDGET_EXHAUSTED
    assert runner(tmp_path, proposal, campaign).restart("run") == final
    assert proposal.calls == campaign.calls == 0
