"""Campaign adapter for immutable, retained TCI admission records.

The generic :class:`OrchestrationGraph` owns checkpoints, cancellation, budgets,
human interruption, and at-most-once invocation. This module only resolves the
approved admission digest and passes its unchanged ``AttackCase`` to one injected
campaign capability.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from adversarial_testing.campaign.models import AttackCase, require_digest
from adversarial_testing.orchestration.graph import (
    CampaignDisposition,
    CampaignNodeResult,
)
from adversarial_testing.tci.planning import TCIAdmissionStore


class TCICampaignCapability(Protocol):
    """The sole execution-bearing capability accepted by the adapter."""

    def __call__(
        self,
        *,
        node_id: str,
        admission_digest: str,
        attack_case: AttackCase,
    ) -> CampaignNodeResult: ...


@dataclass(frozen=True, slots=True)
class AdmittedTCICampaignNode:
    """Load one admitted record and invoke an injected campaign capability once."""

    admission_store: TCIAdmissionStore
    campaign: TCICampaignCapability

    def __post_init__(self) -> None:
        if not isinstance(self.admission_store, TCIAdmissionStore):
            raise TypeError("admission_store must be a TCIAdmissionStore")
        if not callable(self.campaign):
            raise TypeError("campaign must be callable")

    def __call__(
        self,
        *,
        node_id: str,
        proposal_output_digest: str,
    ) -> CampaignNodeResult:
        try:
            require_digest(node_id, "node_id")
        except (TypeError, ValueError):
            return _failed("campaign_node_invalid")
        try:
            require_digest(proposal_output_digest, "admission_digest")
        except (TypeError, ValueError):
            return _failed("admission_digest_invalid")
        try:
            record = self.admission_store.load(proposal_output_digest)
        except (OSError, TypeError, ValueError):
            return _failed("admission_record_invalid")

        result = self.campaign(
            node_id=node_id,
            admission_digest=proposal_output_digest,
            attack_case=record.attack_case,
        )
        if not isinstance(result, CampaignNodeResult):
            raise TypeError("campaign capability returned an invalid result")
        return result


def _failed(code: str) -> CampaignNodeResult:
    return CampaignNodeResult(CampaignDisposition.FAILED, error_code=code)


__all__ = ["AdmittedTCICampaignNode", "TCICampaignCapability"]
