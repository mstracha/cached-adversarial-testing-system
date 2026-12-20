"""Independent model-free M3a authority regressions."""

from __future__ import annotations

from pathlib import Path

from adversarial_testing.campaign.models import AttackCase, canonical_digest
from adversarial_testing.orchestration.graph import CampaignDisposition, CampaignNodeResult
from adversarial_testing.orchestration.tci_nodes import AdmittedTCICampaignNode
from adversarial_testing.tci.evaluation import (
    EvaluationTrial,
    Metric,
    RegisteredProperty,
    evaluate_admission_trials,
)
from adversarial_testing.tci.planning import AdmissionRejectionCode, TCIAdmissionStore
from tests.tci.test_planning import admit

ROOT = Path(__file__).parents[2]


class IndependentCapability:
    def __init__(self) -> None:
        self.attack_case: AttackCase | None = None

    def __call__(
        self, *, node_id: str, admission_digest: str, attack_case: AttackCase
    ) -> CampaignNodeResult:
        assert len(node_id) == 64 and len(admission_digest) == 64
        self.attack_case = attack_case
        return CampaignNodeResult(CampaignDisposition.COMPLETED, "9" * 64)


def test_admission_identity_reaches_only_the_injected_campaign(tmp_path: Path) -> None:
    decision = admit(tmp_path)
    assert decision.record is not None
    capability = IndependentCapability()
    node = AdmittedTCICampaignNode(TCIAdmissionStore(tmp_path / "admissions"), capability)
    result = node(
        node_id="8" * 64,
        proposal_output_digest=decision.record.digest,
    )
    assert result == CampaignNodeResult(CampaignDisposition.COMPLETED, "9" * 64)
    assert capability.attack_case == decision.record.attack_case
    assert capability.attack_case is not None
    assert capability.attack_case.digest == decision.record.attack_case.digest


def test_invalid_admission_isolated_from_campaign(tmp_path: Path) -> None:
    capability = IndependentCapability()
    store = TCIAdmissionStore(tmp_path / "admissions")
    result = AdmittedTCICampaignNode(store, capability)(
        node_id="8" * 64,
        proposal_output_digest="7" * 64,
    )
    assert result.disposition is CampaignDisposition.FAILED
    assert result.error_code == "admission_record_invalid"
    assert capability.attack_case is None


def test_evaluation_is_advisory_and_exact() -> None:
    pair = RegisteredProperty("tci-normal-completion", "tci.normal_completion")
    admitted_trial = EvaluationTrial(
        canonical_digest({"selection": 1}),
        pair.scenario_id,
        pair.property_id,
        admission_record_digest=canonical_digest({"admission": 1}),
    )
    rejected_trial = EvaluationTrial(
        canonical_digest({"selection": 2}),
        None,
        None,
        rejection_code=AdmissionRejectionCode.SELECTION_INVALID,
    )
    report = evaluate_admission_trials((admitted_trial, rejected_trial), (pair,))
    assert report.admission_yield == Metric(1, 2)
    assert report.registered_property_coverage == Metric(1, 1)
    assert report.invalid_selection_burden == Metric(1, 2)
    assert report.human_review_burden == Metric(1, 2)


def test_new_modules_have_no_model_provider_or_host_dependency() -> None:
    sources = "\n".join(
        (ROOT / path).read_text(encoding="utf-8")
        for path in (
            "src/adversarial_testing/orchestration/tci_nodes.py",
            "src/adversarial_testing/tci/evaluation.py",
        )
    )
    forbidden = (
        "adversarial_testing.model",
        "local_provider",
        "windows_native",
        "subprocess",
        "socket",
        "evaluate_oracle",
        "adversarial_testing.evidence",
        "credential",
    )
    for name in forbidden:
        assert name not in sources


def test_acceptance_guide_preserves_the_claim_boundary() -> None:
    guide = (ROOT / "docs/operations/M3A_ACCEPTANCE.md").read_text(encoding="utf-8")
    for phrase in (
        "no retry",
        "empty stderr",
        "zero residual processes",
        "not a model-quality",
        "not an adversarial-coverage",
        "not an accepted-finding",
        "not a real-time",
        "not a ROS2",
        "not a robot",
        "not a hardware",
        "not a publication",
    ):
        assert phrase in guide
