"""Cross-component determinism and restart regressions for M2."""

from __future__ import annotations

import ast
import importlib
import importlib.abc
import inspect
import sys
from pathlib import Path

from adversarial_testing.campaign import AttackCase, canonical_bytes, canonical_digest
from adversarial_testing.cli import main
from adversarial_testing.evidence import EvidenceStore, ReplayReader
from adversarial_testing.model import (
    MODEL_CONTRACT_VERSION,
    FakeProvider,
    InvocationStatus,
    ModelRequest,
    ScenarioProposal,
)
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

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "examples" / "model-free" / "campaign.json"
RUN_ID = "campaign-model-free-m1"
DIGEST = "a" * 64


def request(seed: int = 7) -> ModelRequest:
    proposal = ScenarioProposal(
        version=MODEL_CONTRACT_VERSION,
        proposal_id="proposal-regression-001",
        hypothesis="A bounded ordering hypothesis.",
        property_refs=("property-ordering",),
        candidate_case=AttackCase(
            "case-regression-001",
            "profile-regression",
            (("order", [2, 1]),),
            seed,
        ),
        assumptions_challenged=("Input order is irrelevant.",),
        expected_information_gain=0.5,
        provenance="m2-regression",
    )
    return ModelRequest(
        proposal=proposal,
        provider_profile="fake-local",
        model_identity="fake-model",
        model_configuration_digest="b" * 64,
        program_version="m2-regression-v1",
        output_schema="scenario-proposal-v1",
        seed=seed,
    )


class CountingProposal:
    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, **_: object) -> ProposalNodeResult:
        self.calls += 1
        return ProposalNodeResult(ProposalDisposition.COMPLETED, "c" * 64)


class CountingCampaign:
    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, **_: object) -> CampaignNodeResult:
        self.calls += 1
        return CampaignNodeResult(CampaignDisposition.COMPLETED, "d" * 64)


def graph(
    root: Path, proposal: CountingProposal, campaign: CountingCampaign
) -> OrchestrationGraph:
    return OrchestrationGraph(
        store=JsonCheckpointStore(root),
        proposal_node=proposal,
        campaign_node=campaign,
    )


def run_model_free(root: Path) -> None:
    assert main(
        [
            "run",
            "--campaign",
            str(FIXTURE),
            "--run-id",
            RUN_ID,
            "--evidence-root",
            str(root),
        ]
    ) == 0


def test_fake_provider_is_repeatable_and_seed_bound() -> None:
    provider = FakeProvider()
    first = provider.invoke(request())
    second = provider.invoke(request())
    changed = provider.invoke(request(seed=8))
    assert canonical_bytes(first) == canonical_bytes(second)
    assert first.input_digest == second.input_digest
    assert first.output_digest == second.output_digest
    assert first.input_digest != changed.input_digest
    assert first.output_digest != changed.output_digest


def test_fake_provider_failure_identity_is_repeatable() -> None:
    provider = FakeProvider()
    first = provider.invoke(request(), status=InvocationStatus.PROVIDER_FAILURE)
    second = provider.invoke(request(), status=InvocationStatus.PROVIDER_FAILURE)
    assert canonical_bytes(first) == canonical_bytes(second)
    assert first.error_code == "provider_failure"
    assert first.output_digest is None


def test_restart_never_repeats_a_completed_proposal(tmp_path: Path) -> None:
    proposal, campaign = CountingProposal(), CountingCampaign()
    first = graph(tmp_path, proposal, campaign)
    awaiting = first.start(
        run_id="run", input_digest=DIGEST, budgets=OrchestrationBudgets(1, 1, 1)
    )
    assert awaiting.status is OrchestrationStatus.AWAITING_HUMAN
    restarted = graph(tmp_path, proposal, campaign)
    assert restarted.restart("run") == awaiting
    completed = restarted.resume("run", approved=True)
    assert completed.status is OrchestrationStatus.COMPLETED
    assert proposal.calls == campaign.calls == 1
    assert graph(tmp_path, proposal, campaign).restart("run") == completed
    assert proposal.calls == campaign.calls == 1


def test_ambiguous_started_receipt_is_interrupted_without_reexecution(
    tmp_path: Path,
) -> None:
    store = JsonCheckpointStore(tmp_path)
    started = OrchestrationState.create(
        run_id="run",
        input_digest=DIGEST,
        budgets=OrchestrationBudgets(2, 1, 1),
    ).evolve(
        status=OrchestrationStatus.PROPOSAL_RUNNING,
        proposal_node_id=canonical_digest({"node": "proposal"}),
        model_calls=1,
    )
    store.save(started)
    proposal, campaign = CountingProposal(), CountingCampaign()
    recovered = graph(tmp_path, proposal, campaign).restart("run")
    assert recovered.status is OrchestrationStatus.INTERRUPTED
    assert recovered.error_code == "ambiguous_node_completion"
    assert recovered.model_calls == 1
    assert proposal.calls == campaign.calls == 0


def test_cancellation_survives_restart_without_campaign_call(tmp_path: Path) -> None:
    proposal, campaign = CountingProposal(), CountingCampaign()
    runner = graph(tmp_path, proposal, campaign)
    runner.start(
        run_id="run", input_digest=DIGEST, budgets=OrchestrationBudgets(1, 1, 1)
    )
    cancelled = runner.resume("run", approved=False)
    assert cancelled.status is OrchestrationStatus.CANCELLED
    assert cancelled.cancellation_requested
    assert graph(tmp_path, proposal, campaign).restart("run") == cancelled
    assert proposal.calls == 1
    assert campaign.calls == 0


def test_model_free_execution_and_replay_do_not_require_model_assistance(
    tmp_path: Path,
) -> None:
    first_root, second_root = tmp_path / "first", tmp_path / "second"
    run_model_free(first_root)
    run_model_free(second_root)
    first = ReplayReader(EvidenceStore(first_root)).replay(RUN_ID)
    second = ReplayReader(EvidenceStore(second_root)).replay(RUN_ID)
    assert canonical_bytes(first) == canonical_bytes(second)
    assert first["semantic_digest"] == second["semantic_digest"]
    assert canonical_digest(first["state"]) == canonical_digest(second["state"])
    first_records = EvidenceStore(first_root).records()
    second_records = EvidenceStore(second_root).records()
    assert [record.sequence for record in first_records] == list(range(len(first_records)))
    assert [record.event for record in first_records] == [
        record.event for record in second_records
    ]


def test_model_free_cli_has_no_optional_m2_import_edge() -> None:
    import adversarial_testing.cli.main as cli_main

    source = inspect.getsource(cli_main)
    tree = ast.parse(source)
    imported = {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module is not None
    }
    optional = {
        "adversarial_testing.model",
        "adversarial_testing.orchestration",
        "adversarial_testing.optimization",
        "dspy",
        "langgraph",
    }
    assert imported.isdisjoint(optional)


def test_model_free_cli_runs_when_optional_m2_imports_are_blocked(
    tmp_path: Path,
) -> None:
    blocked = (
        "adversarial_testing.model",
        "adversarial_testing.orchestration",
        "adversarial_testing.optimization",
        "dspy",
        "langgraph",
    )
    class BlockOptional(importlib.abc.MetaPathFinder):
        def find_spec(
            self,
            fullname: str,
            path: object = None,
            target: object = None,
        ) -> None:
            if any(
                fullname == name or fullname.startswith(name + ".")
                for name in blocked
            ):
                raise ImportError(f"optional M2 module blocked: {fullname}")

    selected = tuple(
        name
        for name in sys.modules
        if name == "adversarial_testing.cli"
        or name.startswith("adversarial_testing.cli.")
        or any(name == item or name.startswith(item + ".") for item in blocked)
    )
    saved = {name: sys.modules.pop(name) for name in selected}
    blocker = BlockOptional()
    sys.meta_path.insert(0, blocker)
    try:
        isolated_cli = importlib.import_module("adversarial_testing.cli")
        code = isolated_cli.main(
            [
                "run",
                "--campaign",
                str(FIXTURE),
                "--run-id",
                RUN_ID,
                "--evidence-root",
                str(tmp_path / "isolated"),
            ]
        )
        loaded = sorted(
            name
            for name in sys.modules
            if any(
                name == item or name.startswith(item + ".") for item in blocked
            )
        )
    finally:
        sys.meta_path.remove(blocker)
        for name in tuple(sys.modules):
            if name == "adversarial_testing.cli" or name.startswith(
                "adversarial_testing.cli."
            ):
                sys.modules.pop(name)
        sys.modules.update(saved)
    assert code == 0
    assert loaded == []

