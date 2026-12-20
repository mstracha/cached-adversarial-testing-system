from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest

from adversarial_testing.campaign.models import canonical_digest
from adversarial_testing.model.contracts import SecurityScope
from adversarial_testing.orchestration import (
    CampaignDisposition,
    CampaignNodeResult,
    CheckpointError,
    JsonCheckpointStore,
    OrchestrationBudgets,
    OrchestrationGraph,
    OrchestrationStatus,
    ProposalDisposition,
    ProposalNodeResult,
)

INPUT = canonical_digest({"campaign": "fixture"})
PROPOSAL = canonical_digest({"proposal": "fixture"})
RESULT = canonical_digest({"result": "fixture"})


@dataclass
class Proposal:
    result: object = ProposalNodeResult(ProposalDisposition.COMPLETED, PROPOSAL)
    calls: int = 0
    last_node_id: str | None = None

    def __call__(self, *, node_id: str, input_digest: str, security_scope: SecurityScope) -> object:
        self.calls += 1
        self.last_node_id = node_id
        assert input_digest == INPUT
        assert security_scope is SecurityScope.LOCAL_ONLY
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


@dataclass
class Campaign:
    result: object = CampaignNodeResult(CampaignDisposition.COMPLETED, RESULT)
    calls: int = 0
    last_node_id: str | None = None

    def __call__(self, *, node_id: str, proposal_output_digest: str) -> object:
        self.calls += 1
        self.last_node_id = node_id
        assert proposal_output_digest == PROPOSAL
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def graph(tmp_path: Path, proposal: Proposal, campaign: Campaign) -> OrchestrationGraph:
    return OrchestrationGraph(
        store=JsonCheckpointStore(tmp_path),
        proposal_node=proposal,  # type: ignore[arg-type]
        campaign_node=campaign,  # type: ignore[arg-type]
    )


def budgets() -> OrchestrationBudgets:
    return OrchestrationBudgets(1, 1, 1)


def test_happy_path_interrupts_for_human_then_completes(tmp_path: Path) -> None:
    proposal, campaign = Proposal(), Campaign()
    runner = graph(tmp_path, proposal, campaign)
    paused = runner.start(run_id="run", input_digest=INPUT, budgets=budgets())
    assert paused.status is OrchestrationStatus.AWAITING_HUMAN
    assert paused.model_calls == 1
    assert paused.human_reviews == 1
    assert campaign.calls == 0

    completed = runner.resume("run", approved=True)
    assert completed.status is OrchestrationStatus.COMPLETED
    assert completed.campaign_result_digest == RESULT
    assert completed.campaign_runs == 1
    assert proposal.calls == campaign.calls == 1


def test_human_rejection_is_durable_cancellation(tmp_path: Path) -> None:
    proposal, campaign = Proposal(), Campaign()
    runner = graph(tmp_path, proposal, campaign)
    runner.start(run_id="run", input_digest=INPUT, budgets=budgets())
    cancelled = runner.resume("run", approved=False)
    assert cancelled.status is OrchestrationStatus.CANCELLED
    assert cancelled.cancellation_requested
    assert runner.restart("run") == cancelled
    assert campaign.calls == 0


@pytest.mark.parametrize(
    ("disposition", "expected"),
    [
        (ProposalDisposition.PROVIDER_FAILED, OrchestrationStatus.PROVIDER_FAILED),
        (ProposalDisposition.MALFORMED_OUTPUT, OrchestrationStatus.MALFORMED_OUTPUT),
        (ProposalDisposition.CANCELLED, OrchestrationStatus.CANCELLED),
        (ProposalDisposition.BUDGET_EXHAUSTED, OrchestrationStatus.BUDGET_EXHAUSTED),
    ],
)
def test_proposal_terminal_states_remain_distinct(
    tmp_path: Path,
    disposition: ProposalDisposition,
    expected: OrchestrationStatus,
) -> None:
    proposal = Proposal(ProposalNodeResult(disposition, error_code=disposition.value))
    campaign = Campaign()
    final = graph(tmp_path, proposal, campaign).start(
        run_id="run", input_digest=INPUT, budgets=budgets()
    )
    assert final.status is expected
    assert final.status is not OrchestrationStatus.COMPLETED
    assert campaign.calls == 0


def test_malformed_node_return_fails_closed(tmp_path: Path) -> None:
    proposal, campaign = Proposal({"output_digest": PROPOSAL}), Campaign()
    final = graph(tmp_path, proposal, campaign).start(
        run_id="run", input_digest=INPUT, budgets=budgets()
    )
    assert final.status is OrchestrationStatus.MALFORMED_OUTPUT
    assert final.error_code == "invalid_proposal_result"


def test_explicit_cancel_before_resume_never_calls_campaign(tmp_path: Path) -> None:
    proposal, campaign = Proposal(), Campaign()
    runner = graph(tmp_path, proposal, campaign)
    runner.start(run_id="run", input_digest=INPUT, budgets=budgets())
    assert runner.cancel("run").status is OrchestrationStatus.CANCELLED
    assert runner.restart("run").status is OrchestrationStatus.CANCELLED
    assert campaign.calls == 0


def test_node_identities_are_deterministic(tmp_path: Path) -> None:
    first_proposal, first_campaign = Proposal(), Campaign()
    second_proposal, second_campaign = Proposal(), Campaign()
    first = graph(tmp_path / "a", first_proposal, first_campaign)
    second = graph(tmp_path / "b", second_proposal, second_campaign)
    first.start(run_id="one", input_digest=INPUT, budgets=budgets())
    second.start(run_id="two", input_digest=INPUT, budgets=budgets())
    first.resume("one", approved=True)
    second.resume("two", approved=True)
    assert first_proposal.last_node_id == second_proposal.last_node_id
    assert first_campaign.last_node_id == second_campaign.last_node_id


def test_resume_rejects_wrong_lifecycle_state(tmp_path: Path) -> None:
    runner = graph(tmp_path, Proposal(), Campaign())
    runner.start(run_id="run", input_digest=INPUT, budgets=budgets())
    runner.resume("run", approved=True)
    with pytest.raises(ValueError, match="awaiting_human"):
        runner.resume("run", approved=True)


def test_duplicate_start_cannot_repeat_proposal(tmp_path: Path) -> None:
    proposal, campaign = Proposal(), Campaign()
    runner = graph(tmp_path, proposal, campaign)
    runner.start(run_id="run", input_digest=INPUT, budgets=budgets())
    with pytest.raises(CheckpointError, match="already exists"):
        runner.start(run_id="run", input_digest=INPUT, budgets=budgets())
    assert proposal.calls == 1
