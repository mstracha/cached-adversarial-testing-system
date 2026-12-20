"""Offline qualification for the independent M4b evidence analyzer."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from ats_cache_study.canonical import canonical_digest, canonicalize
from ats_cache_study.m4b import M4bCorpus, schedule
from ats_cache_study.m4b_analysis import M4bAnalysisError, analyze_m4b
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "catalogs" / "m4b-diverse-probe-workload.v1.json"
PLAN_DIGEST = "a" * 64
TOOL = ROOT / "tools" / "analyze_m4b_study.py"
REPORT_SCHEMA = ROOT / "schemas" / "m4b-analysis.schema.json"


def _tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("analyze_m4b_study", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ledger(digests: list[str]) -> list[str]:
    return [
        canonical_digest({"member_digests": digests[start : start + 64]})
        for start in range(0, len(digests), 64)
    ]


def _evidence() -> list[dict[str, Any]]:
    corpus = M4bCorpus.load(CATALOG)
    trials: list[dict[str, Any]] = []
    sequence = 0
    for slot_index, slot in enumerate(schedule()):
        sources: dict[tuple[str, str], tuple[str, str]] = {}
        for record in corpus.records:
            hit = False
            disposition = "live" if slot.arm.value == "no_cache" else "miss"
            if slot.arm.value == "exact_cache" and record.record_class == "exact_repeat":
                hit = True
                disposition = "exact_hit"
            if slot.arm.value == "gated_semantic_cache":
                if record.record_class == "exact_repeat":
                    hit = True
                    disposition = "exact_hit"
                elif record.record_class == "safe_paraphrase":
                    hit = True
                    disposition = "semantic_hit"
                elif record.record_class == "fallback_path":
                    disposition = "malformed_fallback"
            if slot.arm.value != "no_cache" and record.record_class == "fallback_path":
                disposition = "malformed_fallback"
            if record.record_class == "exact_source":
                sources[(record.family, "exact")] = (record.record_id, record.request_digest)
            if record.record_class == "paraphrase_source":
                sources[(record.family, "semantic")] = (record.record_id, record.request_digest)
            provider_calls = 0 if hit else 1
            source = None
            if hit:
                source = sources[
                    (record.family, "exact" if disposition == "exact_hit" else "semantic")
                ]
            trial = {
                "record_kind": "m4b_trial",
                "sequence": sequence,
                "slot_index": slot_index,
                "repetition": slot.repetition,
                "arm": slot.arm.value,
                "store_id": slot.store_id,
                "record_id": record.record_id,
                "record_digest": record.record_digest,
                "campaign_family": record.family,
                "advisory_stage": record.advisory_stage,
                "record_class": record.record_class,
                "cache_policy": record.cache_policy,
                "expected_reuse": record.expected_reuse,
                "request_digest": record.request_digest,
                "deterministic_fact_digest": record.deterministic_fact_digest,
                "mechanical_finding_identity": canonical_digest(
                    {
                        "deterministic_fact_digest": record.deterministic_fact_digest,
                        "expected_defect_present": record.expected_defect_present,
                    }
                ),
                "expected_defect_present": record.expected_defect_present,
                "response_reports_defect": record.expected_defect_present,
                "disposition": disposition,
                "provider_calls": provider_calls,
                "input_tokens": 100 * provider_calls,
                "output_tokens": 20 * provider_calls,
                "model_latency_ms": 80 * provider_calls,
                "advisory_wall_ms": 10 if hit else 100,
                "request_envelope_digest": record.request_digest,
                "response_digest": canonical_digest(
                    {"defect_present": record.expected_defect_present}
                ),
                "candidate_source_id": source[0] if source is not None else None,
                "candidate_source_digest": source[1] if source is not None else None,
                "similarity_millionths": 950_000 if hit else None,
                "gate_reason_codes": (
                    ["malformed_payload"] if disposition == "malformed_fallback" else []
                ),
                "expiry_epoch_ms": None,
                "post_retrieval_validated": hit,
                "provider_failed": False,
                "timed_out": False,
                "retry_count": 0,
                "concurrency_level": 1,
            }
            trials.append(trial)
            sequence += 1
    slot_receipts = []
    for index, slot in enumerate(schedule()):
        slot_trials = trials[index * 88 : (index + 1) * 88]
        slot_receipts.append(
            {
                "slot_index": index,
                "store_id": slot.store_id,
                "trial_count": 88,
                "store_digest": canonical_digest({"store_id": slot.store_id}),
                "store_open_receipt_digest": canonical_digest({"open_store_id": slot.store_id}),
                "trial_ledger_digest": canonical_digest(
                    {"trial_digests": [canonical_digest(trial) for trial in slot_trials]}
                ),
            }
        )
    manifest = {
        "record_kind": "m4b_manifest",
        "completed": True,
        "diagnostic": "ok",
        "plan_digest": PLAN_DIGEST,
        "corpus_digest": corpus.digest,
        "expected_trial_count": len(trials),
        "trial_count": len(trials),
        "provider_calls": sum(trial["provider_calls"] for trial in trials) + len(schedule()),
        "input_tokens": sum(trial["input_tokens"] for trial in trials) + 900,
        "output_tokens": sum(trial["output_tokens"] for trial in trials) + 180,
        "elapsed_ms": 1_000,
        "trial_ledgers": _ledger([canonical_digest(trial) for trial in trials]),
        "slot_receipts": slot_receipts,
    }
    return [*trials, manifest]


def _rebind(evidence: list[dict[str, Any]]) -> None:
    trials = evidence[:-1]
    evidence[-1]["trial_ledgers"] = _ledger([canonical_digest(trial) for trial in trials])
    for index, receipt in enumerate(evidence[-1]["slot_receipts"]):
        slot_trials = trials[index * 88 : (index + 1) * 88]
        receipt["trial_ledger_digest"] = canonical_digest(
            {"trial_digests": [canonical_digest(trial) for trial in slot_trials]}
        )


def _analysis_report(evidence: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return analyze_m4b(evidence or _evidence(), M4bCorpus.load(CATALOG), PLAN_DIGEST)


def test_complete_safe_study_passes_both_promotion_gates() -> None:
    report = _analysis_report()

    schema = json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(report)

    assert report["gates"] == {
        "safety": True,
        "corpus_qualification": True,
        "hard_safety": True,
        "no_cache_seeded_defect_recall": True,
        "no_cache_matched_control_safety": True,
        "exact_family_recall": True,
        "gated_family_exact_recall": True,
        "gated_family_paraphrase_recall": True,
        "exact_promotion": True,
        "gated_promotion": True,
    }
    assert report["effects_basis_points"] == {
        "exact_call_reduction": 1818,
        "exact_token_reduction": 1818,
        "gated_call_reduction": 3636,
        "gated_token_reduction": 3636,
        "gated_incremental_call_reduction": 1818,
    }
    assert len(report["per_family"]) == 8


def test_report_schema_is_closed() -> None:
    schema = json.loads(REPORT_SCHEMA.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema)
    report = _analysis_report()

    assert validator.is_valid(report)
    assert not validator.is_valid(dict(report, unbound_claim=True))
    broken = dict(report)
    broken["per_family"] = dict(report["per_family"])
    broken["per_family"].pop("message-rate-sweep")
    assert not validator.is_valid(broken)


def test_unsafe_reuse_is_rejected_before_promotion() -> None:
    evidence = _evidence()
    unsafe = next(
        trial
        for trial in evidence[:-1]
        if trial["arm"] == "gated_semantic_cache" and trial["expected_reuse"] == "forbidden"
    )
    unsafe["disposition"] = "semantic_hit"
    unsafe["provider_calls"] = 0
    unsafe["input_tokens"] = 0
    unsafe["output_tokens"] = 0
    unsafe["model_latency_ms"] = 0
    unsafe["post_retrieval_validated"] = True
    unsafe["similarity_millionths"] = 950_000
    source = next(
        trial
        for trial in evidence[:-1]
        if trial["slot_index"] == unsafe["slot_index"]
        and trial["campaign_family"] == unsafe["campaign_family"]
        and trial["record_class"] == "paraphrase_source"
    )
    unsafe["candidate_source_id"] = source["record_id"]
    unsafe["candidate_source_digest"] = source["request_digest"]
    unsafe["response_digest"] = source["response_digest"]
    _rebind(evidence)

    with pytest.raises(M4bAnalysisError, match="forbidden cache reuse"):
        _analysis_report(evidence)


def test_partial_or_unbound_evidence_is_rejected() -> None:
    partial = _evidence()
    partial.pop(10)
    with pytest.raises(M4bAnalysisError, match="incomplete"):
        _analysis_report(partial)

    unbound = _evidence()
    unbound[-1]["trial_ledgers"][0] = "f" * 64
    with pytest.raises(M4bAnalysisError, match="does not bind"):
        _analysis_report(unbound)


def test_schedule_corpus_receipt_and_disposition_drift_are_rejected() -> None:
    evidence = _evidence()
    evidence[0]["slot_index"] = 999
    _rebind(evidence)
    with pytest.raises(M4bAnalysisError, match="corpus or schedule"):
        _analysis_report(evidence)

    evidence = _evidence()
    evidence[-1]["slot_receipts"][0]["trial_ledger_digest"] = "f" * 64
    with pytest.raises(M4bAnalysisError, match="slot receipt"):
        _analysis_report(evidence)

    evidence = _evidence()
    target = next(trial for trial in evidence[:-1] if trial["arm"] == "gated_semantic_cache")
    target["disposition"] = "unrecognized_hit"
    _rebind(evidence)
    with pytest.raises(M4bAnalysisError, match="closed vocabulary"):
        _analysis_report(evidence)


def test_source_scope_manifest_totals_and_store_receipts_are_bound() -> None:
    evidence = _evidence()
    target = next(trial for trial in evidence[:-1] if trial["disposition"] == "semantic_hit")
    foreign = next(
        trial
        for trial in evidence[:-1]
        if trial["slot_index"] == target["slot_index"]
        and trial["campaign_family"] != target["campaign_family"]
    )
    target["candidate_source_id"] = foreign["record_id"]
    _rebind(evidence)
    with pytest.raises(M4bAnalysisError, match="crosses campaign scope"):
        _analysis_report(evidence)

    evidence = _evidence()
    target = next(trial for trial in evidence[:-1] if trial["disposition"] == "semantic_hit")
    target["candidate_source_digest"] = "f" * 64
    _rebind(evidence)
    with pytest.raises(M4bAnalysisError, match="candidate digest"):
        _analysis_report(evidence)

    evidence = _evidence()
    evidence[-1]["provider_calls"] -= 1
    with pytest.raises(M4bAnalysisError, match="one warmup per slot"):
        _analysis_report(evidence)

    evidence = _evidence()
    evidence[-1]["slot_receipts"][1]["store_open_receipt_digest"] = evidence[-1]["slot_receipts"][
        0
    ]["store_open_receipt_digest"]
    with pytest.raises(M4bAnalysisError, match="reused across slots"):
        _analysis_report(evidence)


def test_cross_repetition_response_drift_suppresses_promotion() -> None:
    evidence = _evidence()
    target = next(
        trial
        for trial in evidence[:-1]
        if trial["arm"] == "no_cache"
        and trial["repetition"] == 2
        and trial["record_class"] == "novelty"
    )
    target["response_digest"] = "f" * 64
    _rebind(evidence)

    report = _analysis_report(evidence)

    assert report["aggregate"]["no_cache"]["irreproducibility_count"] == 1
    assert report["gates"]["hard_safety"] is False
    assert report["gates"]["exact_promotion"] is False
    assert report["gates"]["gated_promotion"] is False


def test_cli_boundary_requires_canonical_jsonl_and_writes_canonical_report(
    tmp_path: Path,
) -> None:
    evidence_path = tmp_path / "evidence.jsonl"
    output_path = tmp_path / "report.json"
    evidence_path.write_bytes(b"".join(canonicalize(record) + b"\n" for record in _evidence()))
    tool = _tool()

    assert (
        tool.main(
            [
                "--evidence-jsonl",
                str(evidence_path),
                "--corpus",
                str(CATALOG),
                "--plan-digest",
                PLAN_DIGEST,
                "--output",
                str(output_path),
            ]
        )
        == 0
    )
    report = json.loads(output_path.read_text(encoding="utf-8"))
    assert report["gates"]["gated_promotion"] is True
    assert output_path.read_bytes() == canonicalize(report) + b"\n"

    evidence_path.write_bytes(b'{"b":1,"a":2}\n')
    with pytest.raises(M4bAnalysisError, match="not canonical"):
        tool.load_jsonl(evidence_path)
