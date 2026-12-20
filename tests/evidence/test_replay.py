"""Deterministic replay tests over real persisted evidence roots."""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
from pathlib import Path
from typing import Any

import pytest

from adversarial_testing.campaign import (
    AttackCase,
    Budgets,
    Campaign,
    CampaignKernel,
    CaseRequest,
    OracleOutcome,
    OracleRequest,
    OracleResult,
    Target,
    TargetReport,
    canonical_bytes,
    canonical_digest,
    evidence_root_digest,
)
from adversarial_testing.evidence import (
    EvidenceConflictError,
    EvidenceError,
    EvidenceStore,
    ReplayError,
    ReplayReader,
)
from adversarial_testing.evidence.replay import reconstruct_state

CAMPAIGN = "camp-1"
CASE = "e" * 64
DIGESTS = tuple(character * 64 for character in "abcd")


def event(
    sequence: int,
    event_kind: str,
    *,
    case_digest: str | None = None,
    payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "sequence": sequence,
        "campaign_id": CAMPAIGN,
        "event_kind": event_kind,
        "case_digest": case_digest,
        "payload": {} if payload is None else payload,
    }


def completed_stream() -> list[dict[str, Any]]:
    oracle_result = fixture_oracle_result()
    return [
        event(
            0,
            "campaign_created",
            payload={
                "campaign_digest": DIGESTS[0],
                "target_digest": DIGESTS[1],
                "cases_selected": 1,
                "seed": 7,
            },
        ),
        event(1, "campaign_validated", payload={"plan_digest": DIGESTS[3]}),
        event(2, "campaign_started", payload={"plan_digest": DIGESTS[3]}),
        event(3, "case_started", case_digest=CASE, payload={"ordinal": 1}),
        event(
            4,
            "case_finished",
            case_digest=CASE,
            payload={
                "disposition": "executed",
                "outcome": "pass",
                "reason": "none",
                "steps": 2,
                "artifact_bytes": 7,
                "oracle_result_digest": canonical_digest(oracle_result),
            },
        ),
        event(5, "campaign_stopping", payload={"stop_reason": "work_complete"}),
        event(
            6,
            "campaign_completed",
            payload={"stop_reason": "work_complete", "disposition": "completed"},
        ),
    ]


def fixture_oracle_result() -> dict[str, Any]:
    return {
        "oracle_id": "mechanical-oracle",
        "oracle_version": "1",
        "case_digest": CASE,
        "outcome": "pass",
        "evidence_digests": ["f" * 64],
        "explanation": "fixture",
    }


def completed_result(events: list[dict[str, Any]]) -> dict[str, Any]:
    selection_digest = DIGESTS[2]
    adapter_digest = DIGESTS[3]
    result = {
        "campaign_id": CAMPAIGN,
        "disposition": "completed",
        "stop_reason": "work_complete",
        "campaign_digest": DIGESTS[0],
        "selection_digest": selection_digest,
        "adapter_digest": adapter_digest,
        "events_digest": canonical_digest([canonical_digest(item) for item in events]),
        "replay_identity": canonical_digest(
            {
                "campaign_digest": DIGESTS[0],
                "selection_digest": selection_digest,
                "adapter_digest": adapter_digest,
            }
        ),
        "cases_selected": 1,
        "cases_executed": 1,
        "cases_skipped": 0,
        "pass_count": 1,
        "violation_count": 0,
        "not_applicable_count": 0,
        "insufficient_evidence_count": 0,
        "oracle_error_count": 0,
        "target_error_count": 0,
        "failure_count": 0,
        "steps_used": 2,
        "elapsed_ms_used": 0,
        "artifact_bytes_used": 7,
        "evidence_root_digest": evidence_root_digest(("f" * 64,)),
        "case_outcomes": [
            {
                "case_digest": CASE,
                "disposition": "executed",
                "outcome": "pass",
                "oracle_result": fixture_oracle_result(),
                "usage": {"steps": 2, "artifact_bytes": 7},
                "reason": "none",
            }
        ],
    }
    return result


def persist(
    root: Path,
    events: list[dict[str, Any]],
    result: dict[str, Any] | None = None,
) -> EvidenceStore:
    store = EvidenceStore(root)
    for retained in events:
        store.append(retained)
    if result is not None:
        store.bind_result(result)
    elif events and events[-1]["event_kind"].startswith("campaign_") and events[-1][
        "event_kind"
    ] in {
        "campaign_completed",
        "campaign_rejected",
        "campaign_cancelled",
        "campaign_budget_exhausted",
        "campaign_infrastructure_failed",
    }:
        store.bind_result(completed_result(events))
    return store


def test_replay_reconstructs_terminal_state_from_persisted_bytes(tmp_path: Path) -> None:
    store = persist(tmp_path / "evidence", completed_stream())
    result = ReplayReader(EvidenceStore(store.root)).replay(CAMPAIGN)

    assert result["record_count"] == 7
    assert result["campaign_id"] == CAMPAIGN
    assert result["events_digest"] == result["state"]["events_digest"]
    assert result["replay_identity"] == result["state"]["replay_identity"]
    assert result["semantic_digest"] == canonical_digest(result["state"])
    assert result["state"]["disposition"] == "completed"
    assert result["state"]["stop_reason"] == "work_complete"
    assert result["state"]["cases_executed"] == 1
    assert result["state"]["pass_count"] == 1
    assert result["state"]["steps_used"] == 2
    assert result["state"]["artifact_bytes_used"] == 7


def test_replay_is_byte_deterministic_across_roots_and_restarts(tmp_path: Path) -> None:
    first = persist(tmp_path / "first", completed_stream())
    second = persist(tmp_path / "second", deepcopy(completed_stream()))

    first_result = ReplayReader(EvidenceStore(first.root)).replay(CAMPAIGN)
    second_result = ReplayReader(EvidenceStore(second.root)).replay(CAMPAIGN)

    assert canonical_bytes(first_result) == canonical_bytes(second_result)
    assert first_result["semantic_digest"] == second_result["semantic_digest"]
    assert first_result["replay_identity"] == second_result["replay_identity"]


def test_result_cannot_seal_a_nonterminal_stream(tmp_path: Path) -> None:
    events = completed_stream()
    store = EvidenceStore(tmp_path / "evidence")
    for retained in events[:5]:
        store.append(retained)
    premature = completed_result(events[:5])

    with pytest.raises(EvidenceConflictError, match="terminal event|never reached"):
        store.bind_result(premature)

    store.append(events[5])
    store.append(events[6])
    store.bind_result(completed_result(events))
    assert ReplayReader(store).replay(CAMPAIGN)["state"]["disposition"] == "completed"


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda result: result["case_outcomes"][0].__setitem__("reason", "target_failure"),
            "case outcome reason",
        ),
        (
            lambda result: result["case_outcomes"][0]["oracle_result"].__setitem__(
                "explanation", "fabricated"
            ),
            "oracle result",
        ),
        (
            lambda result: result.__setitem__("evidence_root_digest", "0" * 64),
            "evidence root",
        ),
    ],
)
def test_result_binding_rejects_unattested_terminal_data(
    tmp_path: Path, mutate: Any, message: str
) -> None:
    events = completed_stream()
    store = EvidenceStore(tmp_path / "evidence")
    for retained in events:
        store.append(retained)
    result = completed_result(events)
    mutate(result)

    with pytest.raises(EvidenceConflictError, match=message):
        store.bind_result(result)


def test_replay_rereads_and_rejects_mutated_persisted_bytes(tmp_path: Path) -> None:
    store = persist(tmp_path / "evidence", completed_stream())
    target = store.root / store.records()[4].relative_path
    target.write_bytes(target.read_bytes().replace(b'"outcome":"pass"', b'"outcome":"fail"'))

    with pytest.raises(EvidenceError, match="bytes|digest"):
        ReplayReader(store).replay(CAMPAIGN)


def test_replay_rejects_empty_and_unterminated_streams(tmp_path: Path) -> None:
    empty = EvidenceStore(tmp_path / "empty")
    with pytest.raises(ReplayError, match="at least one"):
        ReplayReader(empty).replay(CAMPAIGN)

    incomplete = completed_stream()[:-2]
    store = persist(tmp_path / "incomplete", incomplete)
    with pytest.raises(ReplayError, match="terminal event|never reached"):
        ReplayReader(store).replay(CAMPAIGN)


def test_reconstruct_rejects_mismatched_terminal_disposition() -> None:
    events = completed_stream()
    events[-1] = event(
        6,
        "campaign_cancelled",
        payload={"stop_reason": "work_complete", "disposition": "cancelled"},
    )
    with pytest.raises(ReplayError, match="produces.*terminal event"):
        reconstruct_state(tuple(events))


def test_reconstruct_rejects_missing_attested_identity_evidence() -> None:
    events = completed_stream()
    del events[0]["payload"]["target_digest"]
    with pytest.raises(ReplayError, match="omits a target digest"):
        reconstruct_state(tuple(events))


def test_reconstruct_rejects_started_case_without_outcome() -> None:
    events = completed_stream()
    del events[4]
    for sequence, retained in enumerate(events):
        retained["sequence"] = sequence
    with pytest.raises(ReplayError, match="never reached a retained outcome"):
        reconstruct_state(tuple(events))


def test_reconstruct_includes_skipped_cases_in_counts_and_outcomes() -> None:
    events = completed_stream()
    events[3:5] = [
        event(
            3,
            "case_skipped",
            case_digest=CASE,
            payload={"reason": "case_failure_limit"},
        )
    ]
    for sequence, retained in enumerate(events):
        retained["sequence"] = sequence

    state = reconstruct_state(tuple(events))

    assert state["cases_executed"] == 0
    assert state["cases_skipped"] == 1
    assert state["not_evaluated_count"] == 1
    assert state["case_outcomes"][0]["disposition"] == "skipped"


def test_reconstruct_rejects_case_outcome_without_required_evidence() -> None:
    events = completed_stream()
    del events[4]["payload"]["outcome"]
    with pytest.raises(ReplayError, match="has no outcome"):
        reconstruct_state(tuple(events))


def test_replay_returns_only_json_compatible_data(tmp_path: Path) -> None:
    result = ReplayReader(persist(tmp_path / "evidence", completed_stream())).replay(CAMPAIGN)
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False)
    assert json.loads(encoded) == result


def test_replay_reader_requires_an_evidence_store() -> None:
    with pytest.raises(TypeError, match="EvidenceStore"):
        ReplayReader(object())  # type: ignore[arg-type]


def digest_of(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


class KernelTarget:
    adapter_id = "fake-target"
    adapter_version = "1"

    def execute_case(self, request: CaseRequest) -> TargetReport:
        return TargetReport(
            evidence_digests=(digest_of(f"evidence:{request.case_digest}"),),
            steps=2,
            artifact_bytes=7,
        )


class KernelOracle:
    adapter_id = "mechanical-oracle"
    adapter_version = "1"

    def evaluate(self, request: OracleRequest) -> OracleResult:
        return OracleResult(
            oracle_id=self.adapter_id,
            oracle_version=self.adapter_version,
            case_digest=request.case_digest,
            outcome=OracleOutcome.PASS,
            evidence_digests=request.evidence_digests,
            explanation="mechanical",
        )


class FailingKernelTarget(KernelTarget):
    def execute_case(self, request: CaseRequest) -> TargetReport:
        raise RuntimeError(f"target failed for {request.case_id}")


def kernel_case(index: int) -> AttackCase:
    return AttackCase(
        case_id=f"case-{index}",
        profile_ref="profile.boundary",
        payload=(("value", index),),
        seed=index,
        provenance="replay-test",
    )


def run_kernel(
    case_count: int, max_cases: int, *, target_adapter: Any | None = None
) -> tuple[CampaignKernel, Any]:
    cases = tuple(kernel_case(index) for index in range(case_count))
    campaign = Campaign(
        campaign_id="campaign-kernel-replay",
        target_id="target-fake",
        case_digests=tuple(case.digest for case in cases),
        seed=99,
        budgets=Budgets(
            max_cases=max_cases,
            max_steps=100,
            max_elapsed_ms=1000,
            max_artifact_bytes=1000,
        ),
        max_case_failures=10,
    )
    target = Target(
        target_id="target-fake",
        kind="fake-target",
        config_digest=digest_of("config"),
        capabilities=("virtual-time",),
        adapter_version="1",
    )
    kernel = CampaignKernel(campaign, target, cases)
    result = kernel.run(target_adapter or KernelTarget(), KernelOracle(), clock=lambda: 0)
    return kernel, result


def test_replay_consumes_the_integrated_kernel_event_vocabulary(tmp_path: Path) -> None:
    kernel, expected = run_kernel(case_count=1, max_cases=1)
    events = [retained.to_canonical() for retained in kernel.events]
    replayed = ReplayReader(
        persist(tmp_path / "kernel", events, expected.to_canonical())
    ).replay(expected.campaign_id)
    state = replayed["state"]

    assert state["campaign_digest"] == expected.campaign_digest
    assert state["events_digest"] == expected.events_digest
    assert state["disposition"] == expected.disposition.value
    assert state["stop_reason"] == expected.stop_reason.value
    assert state["cases_selected"] == expected.cases_selected
    assert state["cases_executed"] == expected.cases_executed
    assert state["cases_skipped"] == expected.cases_skipped
    assert state["pass_count"] == expected.pass_count
    assert state["steps_used"] == expected.steps_used
    assert state["artifact_bytes_used"] == expected.artifact_bytes_used


def test_replay_consumes_real_kernel_case_skipped_events(tmp_path: Path) -> None:
    kernel, expected = run_kernel(case_count=2, max_cases=1)
    events = [retained.to_canonical() for retained in kernel.events]
    replayed = ReplayReader(
        persist(tmp_path / "kernel", events, expected.to_canonical())
    ).replay(expected.campaign_id)
    state = replayed["state"]
    attested = replayed["attested_state"]

    assert state["cases_executed"] == expected.cases_executed
    assert state["cases_skipped"] == expected.cases_skipped
    assert attested["not_evaluated_count"] == 1
    assert state["case_outcomes"][-1]["disposition"] == "skipped"
    assert state["case_outcomes"][-1]["outcome"] == "not_evaluated"


def test_result_binding_rejects_fabricated_oracle_evidence_for_skipped_case(
    tmp_path: Path,
) -> None:
    kernel, expected = run_kernel(case_count=2, max_cases=1)
    events = [retained.to_canonical() for retained in kernel.events]
    result = expected.to_canonical()
    skipped = result["case_outcomes"][-1]
    fabricated_digest = digest_of("fabricated-skipped-evidence")
    skipped["oracle_result"] = {
        "oracle_id": "mechanical-oracle",
        "oracle_version": "1",
        "case_digest": skipped["case_digest"],
        "outcome": "pass",
        "evidence_digests": [fabricated_digest],
        "explanation": "fabricated",
    }
    evidence = tuple(
        digest
        for record in result["case_outcomes"]
        if record["oracle_result"] is not None
        for digest in record["oracle_result"]["evidence_digests"]
    )
    result["evidence_root_digest"] = evidence_root_digest(evidence)

    store = EvidenceStore(tmp_path / "kernel")
    for retained in events:
        store.append(retained)
    with pytest.raises(EvidenceConflictError, match="skipped case.*invents an oracle result"):
        store.bind_result(result)


def test_replay_consumes_real_kernel_target_failure_events(tmp_path: Path) -> None:
    kernel, expected = run_kernel(
        case_count=1, max_cases=1, target_adapter=FailingKernelTarget()
    )
    events = [retained.to_canonical() for retained in kernel.events]
    replayed = ReplayReader(
        persist(tmp_path / "kernel", events, expected.to_canonical())
    ).replay(expected.campaign_id)

    assert replayed["state"]["target_error_count"] == 1
    assert replayed["attested_state"]["case_outcomes"][0]["reason"] == "target_failure"


def test_reconstruct_rejects_an_impossible_lifecycle_order() -> None:
    events = completed_stream()
    del events[1]
    for sequence, retained in enumerate(events):
        retained["sequence"] = sequence

    with pytest.raises(ReplayError, match="illegal after lifecycle phase created"):
        reconstruct_state(tuple(events))
