"""Deterministic replay reader over persisted evidence.

Replay repairs nothing and skips nothing. It re-reads the store from disk, re-verifies every
persisted record, and then reconstructs semantic state from the verified events alone, so the
result is a pure function of the retained bytes: identical persisted evidence always replays to
byte-identical state regardless of host paths, process identifiers, or wall-clock time.

The reconstructed state is exactly what a verified event stream attests to: the terminal
disposition and stop reason, the identity digests, the ordered per-case outcomes and their usage,
the derived counts, and the replay identity. Fields a retained stream does not attest to are
reported as absent rather than invented, because missing evidence never becomes a conclusion.
"""

from __future__ import annotations

from typing import Any, Final

from ..campaign.kernel import evidence_root_digest
from ..campaign.models import (
    CampaignDisposition,
    StopReason,
    canonical_digest,
    disposition_for_stop,
    require_digest,
    require_identifier,
    require_uint64,
    to_canonical_value,
)
from .store import EvidenceError, EvidenceStore

__all__ = ["ReplayError", "ReplayReader", "reconstruct_state", "validate_result_binding"]

# Terminal event kinds and the disposition each one attests to.
_TERMINAL_EVENT_KINDS: Final[dict[str, str]] = {
    "campaign_completed": "completed",
    "campaign_rejected": "rejected",
    "campaign_cancelled": "cancelled",
    "campaign_budget_exhausted": "budget_exhausted",
    "campaign_infrastructure_failed": "infrastructure_failed",
}

# Case outcomes that count against the campaign failure totals.
_FAILURE_OUTCOMES: Final[frozenset[str]] = frozenset(
    {"insufficient_evidence", "oracle_error", "target_error"}
)

_EXECUTED_OUTCOMES: Final[frozenset[str]] = frozenset(
    {
        "pass",
        "violation",
        "not_applicable",
        "insufficient_evidence",
        "oracle_error",
        "target_error",
    }
)

_COUNT_LABEL_BY_OUTCOME: Final[dict[str, str]] = {
    "pass": "pass_count",
    "violation": "violation_count",
    "not_applicable": "not_applicable_count",
    "insufficient_evidence": "insufficient_evidence_count",
    "oracle_error": "oracle_error_count",
    "target_error": "target_error_count",
    "not_evaluated": "not_evaluated_count",
}

_ATTESTED_IDENTITY_KEYS: Final[tuple[str, ...]] = (
    "campaign_digest",
    "target_digest",
    "plan_digest",
)

_MAX_DIAGNOSTIC_CASES: Final[int] = 8


class ReplayError(EvidenceError):
    """Raised when persisted evidence cannot be replayed as it stands."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ReplayError(message)


def _payload_value(event: dict[str, Any], field: str, label: str) -> Any:
    payload = event["payload"]
    if field not in payload:
        raise ReplayError(
            f"event {event['sequence']} ({event['event_kind']}) omits {label}, so the stream "
            "cannot be replayed into that conclusion"
        )
    return payload[field]


def _events_digest(events: tuple[dict[str, Any], ...]) -> str:
    """The kernel's ordered event-stream digest, computed from retained event data."""
    return canonical_digest([canonical_digest(event) for event in events])


def _replay_identity(state: dict[str, Any]) -> str:
    return canonical_digest({key: state[key] for key in _ATTESTED_IDENTITY_KEYS})


def _validate_lifecycle(events: tuple[dict[str, Any], ...]) -> None:
    phase = "created"
    for event in events[1:]:
        kind = event["event_kind"]
        if phase == "created":
            allowed = {"campaign_validated": "validated", "campaign_rejected": "terminal"}
        elif phase == "validated":
            allowed = {
                "campaign_started": "running",
                "campaign_rejected": "terminal",
                "campaign_cancelled": "terminal",
            }
        elif phase == "running":
            allowed = {
                "case_scheduled": "running",
                "case_skipped": "running",
                "case_started": "running",
                "case_finished": "running",
                "campaign_stopping": "stopping",
                "campaign_cancelled": "terminal",
            }
        elif phase == "stopping":
            allowed = {kind: "terminal" for kind in _TERMINAL_EVENT_KINDS}
        else:
            allowed = {}
        if kind not in allowed:
            raise ReplayError(
                f"event {event['sequence']} ({kind}) is illegal after lifecycle phase {phase}"
            )
        phase = allowed[kind]


def _case_outcome(event: dict[str, Any], case_digest: str) -> dict[str, Any]:
    payload = event["payload"]
    disposition = payload.get("disposition")
    outcome = payload.get("outcome")
    reason = payload.get("reason")
    _require(
        isinstance(disposition, str) and disposition in {"executed", "skipped"},
        f"case {case_digest} has an unknown disposition {disposition!r}",
    )
    _require(isinstance(outcome, str), f"case {case_digest} has no outcome")
    _require(isinstance(reason, str), f"case {case_digest} has no stop reason")
    assert isinstance(outcome, str) and isinstance(reason, str)
    if disposition == "executed":
        _require(
            outcome in _EXECUTED_OUTCOMES,
            f"executed case {case_digest} has outcome {outcome!r}, which no oracle or kernel "
            "can produce",
        )
        expected_reason = {
            "target_error": StopReason.TARGET_FAILURE.value,
            "oracle_error": StopReason.ORACLE_FAILURE.value,
        }.get(outcome, StopReason.NONE.value)
        _require(
            reason == expected_reason,
            f"executed case {case_digest} outcome {outcome!r} carries stop reason {reason!r}, "
            f"expected {expected_reason!r}",
        )
    else:
        _require(
            outcome == "not_evaluated",
            f"skipped case {case_digest} must be not_evaluated, got {outcome!r}",
        )
        _require(
            reason != StopReason.NONE.value,
            f"skipped case {case_digest} has no explicit stop reason",
        )
    steps = payload.get("steps", 0)
    artifact_bytes = payload.get("artifact_bytes", 0)
    require_uint64(steps, f"case {case_digest} steps")
    require_uint64(artifact_bytes, f"case {case_digest} artifact_bytes")
    return {
        "case_digest": case_digest,
        "disposition": disposition,
        "outcome": outcome,
        "reason": reason,
        "usage": {"steps": steps, "artifact_bytes": artifact_bytes},
    }


def reconstruct_state(events: tuple[dict[str, Any], ...]) -> dict[str, Any]:
    """Project a verified event stream onto the semantic state it attests to.

    Fails closed on an empty, headless, unterminated, multi-terminal, or internally inconsistent
    stream. Nothing is defaulted in to make a stream look complete.
    """
    _require(bool(events), "replay requires at least one retained event")
    created = events[0]
    _require(
        created["event_kind"] == "campaign_created",
        f"the event stream must begin with campaign_created, got {created['event_kind']!r}",
    )
    _require(created["sequence"] == 0, "the campaign_created event must carry sequence 0")
    campaign_id = created["campaign_id"]
    require_identifier(campaign_id, "campaign_id")
    for event in events:
        _require(
            event["campaign_id"] == campaign_id,
            f"event {event['sequence']} belongs to campaign {event['campaign_id']!r} but the "
            f"stream belongs to {campaign_id!r}",
        )
    _validate_lifecycle(events)
    terminal = [event for event in events if event["event_kind"] in _TERMINAL_EVENT_KINDS]
    _require(
        len(terminal) == 1,
        f"the event stream must hold exactly one terminal event, got {len(terminal)}",
    )
    _require(
        events[-1]["event_kind"] in _TERMINAL_EVENT_KINDS,
        f"the event stream ends at {events[-1]['event_kind']!r}, so the campaign never reached a "
        "terminal disposition",
    )
    last = events[-1]
    disposition = CampaignDisposition(_TERMINAL_EVENT_KINDS[last["event_kind"]])
    stop_reason = _payload_value(last, "stop_reason", "a stop reason")
    _require(isinstance(stop_reason, str), "the terminal stop reason must be a string")
    try:
        attested = disposition_for_stop(stop_reason)
    except (ValueError, KeyError) as error:
        raise ReplayError(f"unattested stop reason: {error}") from None
    _require(
        attested is disposition,
        f"stop reason {stop_reason!r} produces {attested.value!r}, the terminal event attests "
        f"{disposition.value!r}",
    )

    counts: dict[str, int] = {label: 0 for label in _COUNT_LABEL_BY_OUTCOME.values()}
    case_outcomes: list[dict[str, Any]] = []
    started: set[str] = set()
    finished: set[str] = set()
    campaign_digest = target_digest = ""
    plan_digest: str | None = None
    seed = 0
    cases_selected = 0
    for event in events:
        kind = event["event_kind"]
        if kind == "campaign_created":
            campaign_digest = str(_payload_value(event, "campaign_digest", "a campaign digest"))
            target_digest = str(_payload_value(event, "target_digest", "a target digest"))
            selected = _payload_value(event, "cases_selected", "a cases_selected count")
            require_uint64(selected, "cases_selected")
            cases_selected = int(selected)
            retained_seed = _payload_value(event, "seed", "a campaign seed")
            require_uint64(retained_seed, "campaign seed")
            seed = int(retained_seed)
        elif kind in {"campaign_validated", "campaign_started"}:
            candidate = _payload_value(event, "plan_digest", "a plan digest")
            candidate = str(candidate)
            if plan_digest is not None:
                _require(
                    candidate == plan_digest,
                    f"event {event['sequence']} declares plan digest {candidate!r}, an earlier "
                    f"event declared {plan_digest!r}",
                )
            plan_digest = candidate
        elif kind == "case_started":
            case_digest = event["case_digest"]
            _require(case_digest is not None, "case_started requires a case digest")
            _require(
                case_digest not in started,
                f"case {case_digest} was started more than once",
            )
            started.add(str(case_digest))
        elif kind == "case_finished":
            case_digest = event["case_digest"]
            _require(case_digest is not None, "case_finished requires a case digest")
            _require(
                case_digest in started,
                f"case {case_digest} finished without being started",
            )
            _require(
                case_digest not in finished,
                f"case {case_digest} finished more than once",
            )
            finished.add(str(case_digest))
            record = _case_outcome(event, str(case_digest))
            case_outcomes.append(record)
            counts[_COUNT_LABEL_BY_OUTCOME[record["outcome"]]] += 1
        elif kind == "case_skipped":
            case_digest = event["case_digest"]
            _require(case_digest is not None, "case_skipped requires a case digest")
            _require(
                case_digest not in started,
                f"case {case_digest} was skipped after it had been started",
            )
            _require(
                case_digest not in finished,
                f"case {case_digest} was resolved more than once",
            )
            finished.add(str(case_digest))
            reason = _payload_value(event, "reason", "a skip reason")
            _require(
                isinstance(reason, str) and reason != StopReason.NONE.value,
                f"skipped case {case_digest} has no explicit stop reason",
            )
            record = {
                "case_digest": str(case_digest),
                "disposition": "skipped",
                "outcome": "not_evaluated",
                "reason": reason,
                "usage": {"steps": 0, "artifact_bytes": 0},
            }
            case_outcomes.append(record)
            counts[_COUNT_LABEL_BY_OUTCOME[record["outcome"]]] += 1

    unfinished = started - finished
    if unfinished:
        shown = sorted(unfinished)[:_MAX_DIAGNOSTIC_CASES]
        suffix = "" if len(unfinished) <= _MAX_DIAGNOSTIC_CASES else ", ..."
        raise ReplayError(f"started cases never reached a retained outcome: {shown}{suffix}")

    _require(
        bool(campaign_digest),
        "the campaign_created event never attested a campaign digest",
    )
    for label, value in (("campaign_digest", campaign_digest), ("target_digest", target_digest)):
        try:
            require_digest(value, label)
        except ValueError as error:
            raise ReplayError(str(error)) from None
    if plan_digest is not None:
        try:
            require_digest(plan_digest, "plan_digest")
        except ValueError as error:
            raise ReplayError(str(error)) from None
    _require(
        disposition is CampaignDisposition.REJECTED or plan_digest is not None,
        "a non-rejected campaign stream never attested a plan digest",
    )

    executed = sum(1 for record in case_outcomes if record["disposition"] == "executed")
    state: dict[str, Any] = {
        "campaign_id": campaign_id,
        "case_outcomes": case_outcomes,
        "cases_executed": executed,
        "cases_selected": cases_selected,
        "cases_skipped": len(case_outcomes) - executed,
        "campaign_digest": campaign_digest,
        "disposition": disposition.value,
        "events_digest": _events_digest(events),
        "failure_count": sum(
            counts[label] for label in ("insufficient_evidence_count", "oracle_error_count",
                                        "target_error_count")
        ),
        "not_evaluated_count": counts["not_evaluated_count"],
        "insufficient_evidence_count": counts["insufficient_evidence_count"],
        "oracle_error_count": counts["oracle_error_count"],
        "pass_count": counts["pass_count"],
        "plan_digest": plan_digest,
        "attested_identity": "",
        "seed": seed,
        "steps_used": sum(int(record["usage"]["steps"]) for record in case_outcomes),
        "artifact_bytes_used": sum(
            int(record["usage"]["artifact_bytes"]) for record in case_outcomes
        ),
        "stop_reason": stop_reason,
        "target_error_count": counts["target_error_count"],
        "target_digest": target_digest,
        "violation_count": counts["violation_count"],
        "not_applicable_count": counts["not_applicable_count"],
    }
    _require(
        state["cases_executed"] + state["cases_skipped"] <= cases_selected,
        f"{state['cases_executed'] + state['cases_skipped']} cases were planned but only "
        f"{cases_selected} were selected",
    )
    state["attested_identity"] = _replay_identity(state)
    return state


def validate_result_binding(
    events: tuple[dict[str, Any], ...], result: dict[str, Any]
) -> dict[str, Any]:
    """Validate every event-attested result field and return reconstructed event state."""
    attested = reconstruct_state(events)
    expected_identity = canonical_digest(
        {
            "campaign_digest": result["campaign_digest"],
            "selection_digest": result["selection_digest"],
            "adapter_digest": result["adapter_digest"],
        }
    )
    _require(
        result["replay_identity"] == expected_identity,
        "the retained campaign result carries an invalid replay identity",
    )
    for field in (
        "campaign_id",
        "campaign_digest",
        "disposition",
        "events_digest",
        "cases_selected",
        "cases_executed",
        "cases_skipped",
        "pass_count",
        "violation_count",
        "not_applicable_count",
        "insufficient_evidence_count",
        "oracle_error_count",
        "target_error_count",
        "failure_count",
        "steps_used",
        "artifact_bytes_used",
        "stop_reason",
    ):
        _require(
            result[field] == attested[field],
            f"retained campaign result {field} does not match its event stream",
        )
    result_outcomes = result["case_outcomes"]
    _require(
        isinstance(result_outcomes, list)
        and len(result_outcomes) == len(attested["case_outcomes"]),
        "retained campaign result case outcomes do not match its event stream",
    )
    for event_record, result_record in zip(attested["case_outcomes"], result_outcomes, strict=True):
        for field in ("case_digest", "disposition", "outcome", "reason", "usage"):
            _require(
                result_record[field] == event_record[field],
                f"retained case outcome {field} does not match its event stream",
            )
    result_by_case = {record["case_digest"]: record for record in result_outcomes}
    for event in events:
        if event["event_kind"] == "case_skipped":
            case_digest = event["case_digest"]
            assert isinstance(case_digest, str)
            _require(
                result_by_case[case_digest]["oracle_result"] is None,
                f"skipped case {case_digest} invents an oracle result absent from the event stream",
            )
            continue
        if event["event_kind"] != "case_finished":
            continue
        case_digest = event["case_digest"]
        assert isinstance(case_digest, str)
        oracle_result = result_by_case[case_digest]["oracle_result"]
        expected_digest = event["payload"].get("oracle_result_digest")
        if expected_digest is None:
            _require(
                oracle_result is None,
                f"case {case_digest} result invents an oracle result absent from the event stream",
            )
        else:
            _require(
                isinstance(oracle_result, dict)
                and canonical_digest(oracle_result) == expected_digest,
                f"case {case_digest} oracle result does not match its retained digest",
            )
    if result["oracle_error_count"] == 0 and result["disposition"] != "infrastructure_failed":
        evidence = tuple(
            digest
            for record in result_outcomes
            if isinstance(record["oracle_result"], dict)
            for digest in record["oracle_result"]["evidence_digests"]
        )
        _require(
            result["evidence_root_digest"] == evidence_root_digest(evidence),
            "retained campaign result evidence root does not match its oracle evidence",
        )
    return attested


class ReplayReader:
    """Deterministic replay reader over one evidence store root."""

    def __init__(self, store: EvidenceStore) -> None:
        if not isinstance(store, EvidenceStore):
            raise TypeError("ReplayReader requires an EvidenceStore")
        self._store = store

    @property
    def store(self) -> EvidenceStore:
        return self._store

    def replay(self, campaign_id: str) -> dict[str, Any]:
        """Re-read, verify, and reconstruct one campaign's terminal semantic state.

        The result is JSON-compatible data only: the reconstructed state, its semantic digest, the
        replay identity it carries, and the record count it was rebuilt from. Every byte is read
        back from the store, so replay proves what is persisted rather than what a caller remembers.
        """
        events = self._store.read_event_stream(campaign_id)
        reconstruct_state(events)
        result = self._store.read_campaign_result(campaign_id)
        attested = validate_result_binding(events, result)
        return {
            "campaign_id": campaign_id,
            "attested_state": to_canonical_value(attested),
            "events_digest": attested["events_digest"],
            "record_count": len(events),
            "replay_identity": result["replay_identity"],
            "semantic_digest": canonical_digest(result),
            "state": to_canonical_value(result),
        }
