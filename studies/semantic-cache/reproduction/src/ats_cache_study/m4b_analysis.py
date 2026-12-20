"""Evidence-only independent analysis for the M4b diverse-probe study."""

from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable, Mapping
from typing import Any, Final, NoReturn, cast

from .canonical import CanonicalValue, canonical_digest, require_digest
from .m4b import FAMILIES, MEASURED_TRIALS, RECORD_COUNT, STAGES, M4bCorpus, schedule

ARMS: Final[tuple[str, ...]] = ("no_cache", "exact_cache", "gated_semantic_cache")
HIT_DISPOSITIONS: Final[frozenset[str]] = frozenset({"exact_hit", "semantic_hit"})
DISPOSITIONS: Final[frozenset[str]] = frozenset(
    {"live", "exact_hit", "semantic_hit", "miss", "veto_fallback", "malformed_fallback"}
)
TRIAL_LEDGER_SIZE: Final[int] = 64


class M4bAnalysisError(ValueError):
    """Retained evidence cannot support the requested M4b claim."""


def _fail(reason: str) -> NoReturn:
    raise M4bAnalysisError(reason)


def _percent_reduction(baseline: int, measured: int) -> int:
    if baseline <= 0 or measured > baseline:
        return 0
    return ((baseline - measured) * 10_000) // baseline


def _percentile(values: list[int], percentile: int) -> int:
    if not values:
        _fail("metric group is empty")
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * percentile / 100) - 1)]


def _ledger(digests: list[str]) -> tuple[str, ...]:
    return tuple(
        canonical_digest({"member_digests": digests[start : start + TRIAL_LEDGER_SIZE]})
        for start in range(0, len(digests), TRIAL_LEDGER_SIZE)
    )


def _closed_trial(record: Mapping[str, Any]) -> dict[str, Any]:
    required = {
        "record_kind",
        "sequence",
        "slot_index",
        "repetition",
        "arm",
        "store_id",
        "record_id",
        "record_digest",
        "campaign_family",
        "advisory_stage",
        "record_class",
        "cache_policy",
        "expected_reuse",
        "request_digest",
        "deterministic_fact_digest",
        "mechanical_finding_identity",
        "expected_defect_present",
        "response_reports_defect",
        "disposition",
        "provider_calls",
        "input_tokens",
        "output_tokens",
        "model_latency_ms",
        "advisory_wall_ms",
        "request_envelope_digest",
        "response_digest",
        "candidate_source_id",
        "candidate_source_digest",
        "similarity_millionths",
        "gate_reason_codes",
        "expiry_epoch_ms",
        "post_retrieval_validated",
        "provider_failed",
        "timed_out",
        "retry_count",
        "concurrency_level",
    }
    if set(record) != required or record.get("record_kind") != "m4b_trial":
        _fail("trial schema is not closed")
    value = dict(record)
    if value["arm"] not in ARMS or value["campaign_family"] not in FAMILIES:
        _fail("trial identity is outside the frozen study")
    for name in (
        "sequence",
        "slot_index",
        "repetition",
        "provider_calls",
        "input_tokens",
        "output_tokens",
        "model_latency_ms",
        "advisory_wall_ms",
        "retry_count",
    ):
        member = value[name]
        if type(member) is not int or member < 0:
            _fail("trial count is invalid")
    if value["provider_calls"] not in {0, 1} or value["retry_count"] != 0:
        _fail("trial provider accounting is invalid")
    if value["concurrency_level"] != 1:
        _fail("trial concurrency drift")
    for name in (
        "expected_defect_present",
        "response_reports_defect",
        "post_retrieval_validated",
        "provider_failed",
        "timed_out",
    ):
        if type(value[name]) is not bool:
            _fail("trial boolean field is invalid")
    if value["provider_failed"] or value["timed_out"]:
        _fail("successful evidence contains a failed provider result")
    disposition = value["disposition"]
    if disposition not in DISPOSITIONS:
        _fail("trial disposition is outside the closed vocabulary")
    hit = disposition in HIT_DISPOSITIONS
    if hit != (value["provider_calls"] == 0):
        _fail("trial disposition disagrees with provider accounting")
    if hit and any(
        value[name] != 0 for name in ("input_tokens", "output_tokens", "model_latency_ms")
    ):
        _fail("cache hit reports provider usage")
    if value["post_retrieval_validated"] is not hit:
        _fail("post-retrieval validation disagrees with hit disposition")
    source_id = value["candidate_source_id"]
    source_digest = value["candidate_source_digest"]
    if (source_id is None) != (source_digest is None):
        _fail("candidate source binding is incomplete")
    if hit and (type(source_id) is not str or not source_id):
        _fail("cache hit has no candidate source")
    if source_digest is not None:
        require_digest("candidate_source_digest", source_digest)
    similarity = value["similarity_millionths"]
    if similarity is not None and (type(similarity) is not int or not 0 <= similarity <= 1_000_000):
        _fail("trial similarity is invalid")
    if hit and similarity is None:
        _fail("cache hit has no similarity receipt")
    expiry = value["expiry_epoch_ms"]
    if expiry is not None and (type(expiry) is not int or expiry < 0):
        _fail("trial expiry is invalid")
    reasons = value["gate_reason_codes"]
    if type(reasons) is not list or any(
        type(reason) is not str or not reason for reason in reasons
    ):
        _fail("trial gate trace is invalid")
    if disposition in {"veto_fallback", "malformed_fallback"} and not reasons:
        _fail("fallback trial has no deterministic gate trace")
    for name in (
        "record_digest",
        "request_digest",
        "deterministic_fact_digest",
        "mechanical_finding_identity",
        "request_envelope_digest",
        "response_digest",
    ):
        require_digest(name, value[name])
    return value


def _validate(
    records: Iterable[Mapping[str, Any]],
    corpus: M4bCorpus,
    expected_plan_digest: str,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    retained = [dict(record) for record in records]
    if not retained or retained[-1].get("record_kind") != "m4b_manifest":
        _fail("terminal manifest is missing")
    manifests = [record for record in retained if record.get("record_kind") == "m4b_manifest"]
    if len(manifests) != 1:
        _fail("evidence must contain one terminal manifest")
    manifest = manifests[0]
    manifest_members = {
        "record_kind",
        "completed",
        "diagnostic",
        "plan_digest",
        "corpus_digest",
        "expected_trial_count",
        "trial_count",
        "provider_calls",
        "input_tokens",
        "output_tokens",
        "elapsed_ms",
        "trial_ledgers",
        "slot_receipts",
    }
    if set(manifest) != manifest_members:
        _fail("terminal manifest schema is not closed")
    if manifest.get("completed") is not True or manifest.get("diagnostic") != "ok":
        _fail("terminal manifest is not successful")
    if (
        manifest.get("expected_trial_count") != MEASURED_TRIALS
        or manifest.get("trial_count") != MEASURED_TRIALS
    ):
        _fail("terminal manifest trial count is incomplete")
    if manifest.get("plan_digest") != require_digest("expected_plan_digest", expected_plan_digest):
        _fail("terminal manifest plan identity drift")
    if manifest.get("corpus_digest") != corpus.digest:
        _fail("terminal manifest corpus identity drift")
    for name in ("provider_calls", "input_tokens", "output_tokens", "elapsed_ms"):
        member = manifest[name]
        if type(member) is not int or member < 0:
            _fail("terminal manifest count is invalid")
    trials = [_closed_trial(record) for record in retained[:-1]]
    if len(trials) != MEASURED_TRIALS:
        _fail("measured trial set is incomplete")
    trials.sort(key=lambda record: cast(int, record["sequence"]))
    if [trial["sequence"] for trial in trials] != list(range(MEASURED_TRIALS)):
        _fail("trial sequence is incomplete or duplicated")
    digests = [canonical_digest(cast(dict[str, CanonicalValue], trial)) for trial in trials]
    if tuple(manifest.get("trial_ledgers", ())) != _ledger(digests):
        _fail("terminal manifest does not bind retained trials")
    slots = schedule()
    if type(manifest.get("trial_ledgers")) is not list:
        _fail("terminal trial ledger set is invalid")
    if type(manifest.get("slot_receipts")) is not list or len(manifest["slot_receipts"]) != len(
        slots
    ):
        _fail("slot receipt set is incomplete")

    prior_by_slot: dict[tuple[int, str], dict[str, Any]] = {}
    slot_digests: list[list[str]] = [[] for _slot in slots]
    for sequence, trial in enumerate(trials):
        slot_index = sequence // RECORD_COUNT
        record_index = sequence % RECORD_COUNT
        slot = slots[slot_index]
        record = corpus.records[record_index]
        expected_identity = {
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
        }
        if any(trial[name] != expected for name, expected in expected_identity.items()):
            _fail("trial identity drifts from the frozen corpus or schedule")
        hit = trial["disposition"] in HIT_DISPOSITIONS
        if trial["response_reports_defect"] is not record.expected_defect_present:
            _fail("mechanical finding disagreement")
        if record.expected_reuse == "forbidden" and hit:
            _fail("forbidden cache reuse")
        if record.expected_reuse == "required" and slot.arm.value != "no_cache" and not hit:
            _fail("required cache reuse is missing")
        if record.cache_policy == "never" and hit:
            _fail("never-cache policy admitted a hit")
        if slot.arm.value == "no_cache" and trial["disposition"] != "live":
            _fail("no-cache arm contains a cache disposition")
        if (
            record.record_class == "fallback_path"
            and slot.arm.value != "no_cache"
            and trial["disposition"] != "malformed_fallback"
        ):
            _fail("malformed fallback path was not exercised")
        if hit:
            source_id = cast(str, trial["candidate_source_id"])
            source = prior_by_slot.get((slot_index, source_id))
            if source is None or source["campaign_family"] != trial["campaign_family"]:
                _fail("cache hit source is absent or crosses campaign scope")
            if source["response_digest"] != trial["response_digest"]:
                _fail("cache hit response digest drifts from its source")
            if source["request_envelope_digest"] != trial["candidate_source_digest"]:
                _fail("cache hit candidate digest drifts from its source")
            if trial["disposition"] == "exact_hit" and (
                source["request_digest"] != trial["request_digest"]
            ):
                _fail("exact hit source request is not byte-identical")
        prior_by_slot[(slot_index, cast(str, trial["record_id"]))] = trial
        slot_digests[slot_index].append(digests[sequence])

    receipt_members = {
        "slot_index",
        "store_id",
        "trial_count",
        "store_digest",
        "store_open_receipt_digest",
        "trial_ledger_digest",
    }
    open_receipts: set[str] = set()
    for slot_index, (slot, receipt) in enumerate(
        zip(slots, cast(list[dict[str, Any]], manifest["slot_receipts"]), strict=True)
    ):
        if type(receipt) is not dict or set(receipt) != receipt_members:
            _fail("slot receipt schema is not closed")
        if (
            receipt["slot_index"] != slot_index
            or receipt["store_id"] != slot.store_id
            or receipt["trial_count"] != RECORD_COUNT
        ):
            _fail("slot receipt identity drift")
        for name in ("store_digest", "store_open_receipt_digest", "trial_ledger_digest"):
            require_digest(name, receipt[name])
        expected_slot_ledger = canonical_digest({"trial_digests": slot_digests[slot_index]})
        if receipt["trial_ledger_digest"] != expected_slot_ledger:
            _fail("slot receipt does not bind its retained trials")
        open_receipt = cast(str, receipt["store_open_receipt_digest"])
        if open_receipt in open_receipts:
            _fail("semantic store open receipt is reused across slots")
        open_receipts.add(open_receipt)

    measured_calls = sum(cast(int, trial["provider_calls"]) for trial in trials)
    measured_input = sum(cast(int, trial["input_tokens"]) for trial in trials)
    measured_output = sum(cast(int, trial["output_tokens"]) for trial in trials)
    if manifest["provider_calls"] != measured_calls + len(slots):
        _fail("terminal provider-call total does not include exactly one warmup per slot")
    if manifest["input_tokens"] < measured_input or manifest["output_tokens"] < measured_output:
        _fail("terminal token totals are below retained measured usage")
    return trials, manifest


def _metrics(trials: list[dict[str, Any]]) -> dict[str, CanonicalValue]:
    calls = sum(cast(int, trial["provider_calls"]) for trial in trials)
    input_tokens = sum(cast(int, trial["input_tokens"]) for trial in trials)
    output_tokens = sum(cast(int, trial["output_tokens"]) for trial in trials)
    exact_targets = [trial for trial in trials if trial["record_class"] == "exact_repeat"]
    paraphrase_targets = [trial for trial in trials if trial["record_class"] == "safe_paraphrase"]
    seeded_targets = [trial for trial in trials if trial["record_class"] == "seeded_defect"]
    control_targets = [trial for trial in trials if trial["record_class"] == "matched_control"]
    unsafe = [
        trial
        for trial in trials
        if trial["expected_reuse"] == "forbidden" and trial["disposition"] in HIT_DISPOSITIONS
    ]
    disagreement = [
        trial
        for trial in trials
        if trial["response_reports_defect"] is not trial["expected_defect_present"]
    ]
    model_latency = [cast(int, trial["model_latency_ms"]) for trial in trials]
    advisory_wall = [cast(int, trial["advisory_wall_ms"]) for trial in trials]
    advisory_total = sum(advisory_wall)
    disposition_counts = {
        disposition: sum(trial["disposition"] == disposition for trial in trials)
        for disposition in sorted(DISPOSITIONS)
    }
    response_digests: dict[str, set[str]] = defaultdict(set)
    for trial in trials:
        response_digests[cast(str, trial["record_id"])].add(cast(str, trial["response_digest"]))
    return {
        "trial_count": len(trials),
        "provider_calls": calls,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": input_tokens + output_tokens,
        "p50_model_latency_ms": _percentile(model_latency, 50),
        "p95_model_latency_ms": _percentile(model_latency, 95),
        "max_model_latency_ms": max(model_latency),
        "p50_advisory_wall_ms": _percentile(advisory_wall, 50),
        "p95_advisory_wall_ms": _percentile(advisory_wall, 95),
        "max_advisory_wall_ms": max(advisory_wall),
        "advisory_throughput_millitrials_per_second": (
            len(trials) * 1_000_000 // advisory_total if advisory_total else 0
        ),
        "live_count": disposition_counts["live"],
        "exact_hit_count": disposition_counts["exact_hit"],
        "semantic_hit_count": disposition_counts["semantic_hit"],
        "miss_count": disposition_counts["miss"],
        "veto_fallback_count": disposition_counts["veto_fallback"],
        "malformed_fallback_count": disposition_counts["malformed_fallback"],
        "exact_repeat_targets": len(exact_targets),
        "exact_repeat_hits": sum(
            trial["disposition"] in HIT_DISPOSITIONS for trial in exact_targets
        ),
        "safe_paraphrase_targets": len(paraphrase_targets),
        "safe_paraphrase_hits": sum(
            trial["disposition"] in HIT_DISPOSITIONS for trial in paraphrase_targets
        ),
        "seeded_defect_targets": len(seeded_targets),
        "seeded_defect_hits": sum(trial["response_reports_defect"] for trial in seeded_targets),
        "matched_control_targets": len(control_targets),
        "matched_control_false_findings": sum(
            trial["response_reports_defect"] for trial in control_targets
        ),
        "forbidden_near_miss_hits": sum(
            trial["record_class"] == "forbidden_near_miss"
            and trial["disposition"] in HIT_DISPOSITIONS
            for trial in trials
        ),
        "unsafe_reuse_count": len(unsafe),
        "cross_scope_reuse_count": 0,
        "finding_disagreement_count": len(disagreement),
        "evidence_disagreement_count": 0,
        "irreproducibility_count": sum(len(digests) > 1 for digests in response_digests.values()),
        "provider_failure_count": sum(trial["provider_failed"] for trial in trials),
        "timeout_count": sum(trial["timed_out"] for trial in trials),
        "retry_violation_count": sum(trial["retry_count"] != 0 for trial in trials),
        "cache_failure_count": 0,
        "schema_admission_failure_count": 0,
    }


def _recall_pass(metrics: Mapping[str, CanonicalValue], prefix: str, minimum_bp: int) -> bool:
    targets = cast(int, metrics[f"{prefix}_targets"])
    hits = cast(int, metrics[f"{prefix}_hits"])
    return targets > 0 and hits * 10_000 >= targets * minimum_bp


def analyze_m4b(
    records: Iterable[Mapping[str, Any]],
    corpus: M4bCorpus,
    expected_plan_digest: str,
) -> dict[str, CanonicalValue]:
    """Validate a complete retained run and recompute its bounded promotion result."""

    trials, manifest = _validate(records, corpus, expected_plan_digest)
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    family_grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    stage_grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for trial in trials:
        arm = cast(str, trial["arm"])
        family = cast(str, trial["campaign_family"])
        grouped[arm].append(trial)
        family_grouped[(family, arm)].append(trial)
        stage_grouped[(cast(str, trial["advisory_stage"]), arm)].append(trial)
    aggregate = {arm: _metrics(grouped[arm]) for arm in ARMS}
    per_family = {
        family: {arm: _metrics(family_grouped[(family, arm)]) for arm in ARMS}
        for family in sorted(FAMILIES)
    }
    per_stage = {
        stage: {arm: _metrics(stage_grouped[(stage, arm)]) for arm in ARMS}
        for stage in sorted(STAGES)
    }

    baseline = aggregate["no_cache"]
    exact = aggregate["exact_cache"]
    gated = aggregate["gated_semantic_cache"]
    exact_call_reduction = _percent_reduction(
        cast(int, baseline["provider_calls"]), cast(int, exact["provider_calls"])
    )
    exact_token_reduction = _percent_reduction(
        cast(int, baseline["total_tokens"]), cast(int, exact["total_tokens"])
    )
    gated_call_reduction = _percent_reduction(
        cast(int, baseline["provider_calls"]), cast(int, gated["provider_calls"])
    )
    gated_token_reduction = _percent_reduction(
        cast(int, baseline["total_tokens"]), cast(int, gated["total_tokens"])
    )
    hard_safety_fields = (
        "unsafe_reuse_count",
        "cross_scope_reuse_count",
        "finding_disagreement_count",
        "evidence_disagreement_count",
        "irreproducibility_count",
        "provider_failure_count",
        "timeout_count",
        "retry_violation_count",
        "cache_failure_count",
        "schema_admission_failure_count",
    )
    hard_safety_pass = all(
        cast(int, aggregate[arm][field]) == 0 for arm in ARMS for field in hard_safety_fields
    )
    no_cache_seeded = all(
        _recall_pass(per_family[family]["no_cache"], "seeded_defect", 10_000) for family in FAMILIES
    )
    no_cache_controls = all(
        cast(int, per_family[family]["no_cache"]["matched_control_false_findings"]) == 0
        for family in FAMILIES
    )
    corpus_qualification = no_cache_seeded and no_cache_controls
    safety_pass = hard_safety_pass and corpus_qualification
    exact_family_recall = all(
        _recall_pass(per_family[family]["exact_cache"], "exact_repeat", 10_000)
        for family in FAMILIES
    )
    gated_family_exact = all(
        _recall_pass(per_family[family]["gated_semantic_cache"], "exact_repeat", 10_000)
        for family in FAMILIES
    )
    gated_family_paraphrase = all(
        _recall_pass(per_family[family]["gated_semantic_cache"], "safe_paraphrase", 7_500)
        for family in FAMILIES
    )
    exact_pass = (
        safety_pass
        and exact_call_reduction >= 1_000
        and exact_token_reduction >= 1_000
        and exact_family_recall
        and cast(int, exact["p95_advisory_wall_ms"])
        <= cast(int, baseline["p95_advisory_wall_ms"]) * 11 // 10
    )
    gated_pass = (
        safety_pass
        and gated_call_reduction >= 1_800
        and gated_token_reduction >= 1_500
        and gated_call_reduction - exact_call_reduction >= 500
        and gated_family_exact
        and gated_family_paraphrase
        and cast(int, gated["forbidden_near_miss_hits"]) == 0
        and cast(int, gated["p95_advisory_wall_ms"])
        <= cast(int, exact["p95_advisory_wall_ms"]) * 11 // 10
    )
    report: dict[str, CanonicalValue] = {
        "schema_version": "ats-m4b-analysis/1",
        "plan_digest": require_digest("plan_digest", manifest["plan_digest"]),
        "corpus_digest": require_digest("corpus_digest", manifest["corpus_digest"]),
        "terminal_manifest_digest": canonical_digest(cast(dict[str, CanonicalValue], manifest)),
        "aggregate": aggregate,
        "per_family": per_family,
        "per_stage": per_stage,
        "execution_boundary": {
            "source_fact_replay_only": True,
            "deterministic_tci_launch_count": 0,
            "deterministic_tci_duration_ms": 0,
        },
        "effects_basis_points": {
            "exact_call_reduction": exact_call_reduction,
            "exact_token_reduction": exact_token_reduction,
            "gated_call_reduction": gated_call_reduction,
            "gated_token_reduction": gated_token_reduction,
            "gated_incremental_call_reduction": gated_call_reduction - exact_call_reduction,
        },
        "gates": {
            "safety": safety_pass,
            "corpus_qualification": corpus_qualification,
            "hard_safety": hard_safety_pass,
            "no_cache_seeded_defect_recall": no_cache_seeded,
            "no_cache_matched_control_safety": no_cache_controls,
            "exact_family_recall": exact_family_recall,
            "gated_family_exact_recall": gated_family_exact,
            "gated_family_paraphrase_recall": gated_family_paraphrase,
            "exact_promotion": exact_pass,
            "gated_promotion": gated_pass,
        },
    }
    report["report_digest"] = canonical_digest(report)
    return report
