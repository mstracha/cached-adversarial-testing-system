"""Deterministic Markdown rendering for an accepted M4b analysis report."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final, NoReturn, cast

from .canonical import CanonicalValue, canonical_digest, require_digest
from .m4b import FAMILIES, MEASURED_TRIALS, STAGES
from .m4b_analysis import ARMS

TOP_LEVEL: Final[frozenset[str]] = frozenset(
    {
        "schema_version",
        "plan_digest",
        "corpus_digest",
        "terminal_manifest_digest",
        "aggregate",
        "per_family",
        "per_stage",
        "execution_boundary",
        "effects_basis_points",
        "gates",
        "report_digest",
    }
)
METRICS: Final[frozenset[str]] = frozenset(
    {
        "advisory_throughput_millitrials_per_second",
        "cache_failure_count",
        "cross_scope_reuse_count",
        "evidence_disagreement_count",
        "exact_hit_count",
        "trial_count",
        "provider_calls",
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "p95_advisory_wall_ms",
        "p50_advisory_wall_ms",
        "max_advisory_wall_ms",
        "p50_model_latency_ms",
        "p95_model_latency_ms",
        "max_model_latency_ms",
        "live_count",
        "semantic_hit_count",
        "miss_count",
        "veto_fallback_count",
        "malformed_fallback_count",
        "exact_repeat_targets",
        "exact_repeat_hits",
        "safe_paraphrase_targets",
        "safe_paraphrase_hits",
        "seeded_defect_targets",
        "seeded_defect_hits",
        "matched_control_targets",
        "matched_control_false_findings",
        "forbidden_near_miss_hits",
        "unsafe_reuse_count",
        "finding_disagreement_count",
        "irreproducibility_count",
        "provider_failure_count",
        "timeout_count",
        "retry_violation_count",
        "schema_admission_failure_count",
    }
)
EFFECTS: Final[frozenset[str]] = frozenset(
    {
        "exact_call_reduction",
        "exact_token_reduction",
        "gated_call_reduction",
        "gated_token_reduction",
        "gated_incremental_call_reduction",
    }
)
GATES: Final[frozenset[str]] = frozenset(
    {
        "safety",
        "corpus_qualification",
        "hard_safety",
        "no_cache_seeded_defect_recall",
        "no_cache_matched_control_safety",
        "exact_family_recall",
        "gated_family_exact_recall",
        "gated_family_paraphrase_recall",
        "exact_promotion",
        "gated_promotion",
    }
)
NONADDITIVE_METRICS: Final[frozenset[str]] = frozenset(
    {
        "p50_model_latency_ms",
        "p95_model_latency_ms",
        "max_model_latency_ms",
        "p50_advisory_wall_ms",
        "p95_advisory_wall_ms",
        "max_advisory_wall_ms",
        "advisory_throughput_millitrials_per_second",
    }
)
ADDITIVE_METRICS: Final[frozenset[str]] = METRICS - NONADDITIVE_METRICS


class M4bPublicationError(ValueError):
    """An analysis report cannot support deterministic publication output."""


def _fail(reason: str) -> NoReturn:
    raise M4bPublicationError(reason)


def _object(name: str, value: object, members: frozenset[str]) -> dict[str, Any]:
    if type(value) is not dict or set(value) != members:
        _fail(f"{name} is not a closed object")
    return value


def _count(name: str, value: object) -> int:
    if type(value) is not int or value < 0:
        _fail(f"{name} is not a nonnegative integer")
    return value


def _metrics(value: object) -> dict[str, Any]:
    result = _object("metrics", value, METRICS)
    for name, member in result.items():
        _count(name, member)
    return result


def _percent(basis_points: int) -> str:
    sign = "-" if basis_points < 0 else ""
    magnitude = abs(basis_points)
    return f"{sign}{magnitude // 100}.{magnitude % 100:02d}%"


def _reduction(baseline: int, measured: int) -> int:
    if baseline <= 0 or measured > baseline:
        return 0
    return ((baseline - measured) * 10_000) // baseline


def _recall(metrics: Mapping[str, Any], prefix: str, minimum: int) -> bool:
    targets = cast(int, metrics[f"{prefix}_targets"])
    hits = cast(int, metrics[f"{prefix}_hits"])
    return targets > 0 and hits * 10_000 >= targets * minimum


def _ratio(metrics: Mapping[str, Any], prefix: str) -> str:
    return f"{metrics[f'{prefix}_hits']}/{metrics[f'{prefix}_targets']}"


def _validated(report: Mapping[str, Any]) -> dict[str, Any]:
    value = _object("report", report, TOP_LEVEL)
    if value["schema_version"] != "ats-m4b-analysis/1":
        _fail("analysis schema version is unsupported")
    for name in ("plan_digest", "corpus_digest", "terminal_manifest_digest"):
        require_digest(name, value[name])
    report_digest = require_digest("report_digest", value["report_digest"])
    digest_projection = dict(value)
    digest_projection.pop("report_digest")
    if canonical_digest(cast(dict[str, CanonicalValue], digest_projection)) != report_digest:
        _fail("analysis report digest does not match its content")

    aggregate = _object("aggregate", value["aggregate"], frozenset(ARMS))
    for arm in ARMS:
        metrics = _metrics(aggregate[arm])
        if metrics["trial_count"] * len(ARMS) != MEASURED_TRIALS:
            _fail("aggregate trial count is invalid")
    per_family = _object("per_family", value["per_family"], frozenset(FAMILIES))
    for family in FAMILIES:
        arms = _object(family, per_family[family], frozenset(ARMS))
        for arm in ARMS:
            _metrics(arms[arm])
    for arm in ARMS:
        for name in ADDITIVE_METRICS:
            family_total = sum(per_family[family][arm][name] for family in FAMILIES)
            if family_total != aggregate[arm][name]:
                _fail("per-family metrics do not reconcile with aggregate metrics")
    per_stage = _object("per_stage", value["per_stage"], frozenset(STAGES))
    for stage in STAGES:
        arms = _object(stage, per_stage[stage], frozenset(ARMS))
        for arm in ARMS:
            _metrics(arms[arm])
    for arm in ARMS:
        for name in ADDITIVE_METRICS:
            stage_total = sum(per_stage[stage][arm][name] for stage in STAGES)
            if stage_total != aggregate[arm][name]:
                _fail("per-stage metrics do not reconcile with aggregate metrics")
    execution_boundary = _object(
        "execution_boundary",
        value["execution_boundary"],
        frozenset(
            {
                "source_fact_replay_only",
                "deterministic_tci_launch_count",
                "deterministic_tci_duration_ms",
            }
        ),
    )
    if execution_boundary != {
        "source_fact_replay_only": True,
        "deterministic_tci_launch_count": 0,
        "deterministic_tci_duration_ms": 0,
    }:
        _fail("execution boundary is not the frozen replay-only boundary")

    effects = _object("effects_basis_points", value["effects_basis_points"], EFFECTS)
    for name, member in effects.items():
        if type(member) is not int:
            _fail(f"{name} is not an integer")
        if name != "gated_incremental_call_reduction" and member < 0:
            _fail(f"{name} is negative")
    baseline = aggregate["no_cache"]
    exact = aggregate["exact_cache"]
    gated = aggregate["gated_semantic_cache"]
    expected_effects = {
        "exact_call_reduction": _reduction(baseline["provider_calls"], exact["provider_calls"]),
        "exact_token_reduction": _reduction(baseline["total_tokens"], exact["total_tokens"]),
        "gated_call_reduction": _reduction(baseline["provider_calls"], gated["provider_calls"]),
        "gated_token_reduction": _reduction(baseline["total_tokens"], gated["total_tokens"]),
    }
    expected_effects["gated_incremental_call_reduction"] = (
        expected_effects["gated_call_reduction"] - expected_effects["exact_call_reduction"]
    )
    if effects != expected_effects:
        _fail("reported effects do not match aggregate metrics")

    gates = _object("gates", value["gates"], GATES)
    if any(type(member) is not bool for member in gates.values()):
        _fail("promotion gate is not boolean")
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
    hard_safety = all(aggregate[arm][name] == 0 for arm in ARMS for name in hard_safety_fields)
    no_cache_seeded = all(
        _recall(per_family[family]["no_cache"], "seeded_defect", 10_000) for family in FAMILIES
    )
    no_cache_controls = all(
        per_family[family]["no_cache"]["matched_control_false_findings"] == 0 for family in FAMILIES
    )
    corpus_qualification = no_cache_seeded and no_cache_controls
    safety = hard_safety and corpus_qualification
    exact_family = all(
        _recall(per_family[family]["exact_cache"], "exact_repeat", 10_000) for family in FAMILIES
    )
    gated_family_exact = all(
        _recall(per_family[family]["gated_semantic_cache"], "exact_repeat", 10_000)
        for family in FAMILIES
    )
    gated_family_paraphrase = all(
        _recall(per_family[family]["gated_semantic_cache"], "safe_paraphrase", 7_500)
        for family in FAMILIES
    )
    expected_gates = {
        "safety": safety,
        "corpus_qualification": corpus_qualification,
        "hard_safety": hard_safety,
        "no_cache_seeded_defect_recall": no_cache_seeded,
        "no_cache_matched_control_safety": no_cache_controls,
        "exact_family_recall": exact_family,
        "gated_family_exact_recall": gated_family_exact,
        "gated_family_paraphrase_recall": gated_family_paraphrase,
        "exact_promotion": (
            safety
            and expected_effects["exact_call_reduction"] >= 1_000
            and expected_effects["exact_token_reduction"] >= 1_000
            and exact_family
            and exact["p95_advisory_wall_ms"] <= baseline["p95_advisory_wall_ms"] * 11 // 10
        ),
        "gated_promotion": (
            safety
            and expected_effects["gated_call_reduction"] >= 1_800
            and expected_effects["gated_token_reduction"] >= 1_500
            and expected_effects["gated_incremental_call_reduction"] >= 500
            and gated_family_exact
            and gated_family_paraphrase
            and gated["forbidden_near_miss_hits"] == 0
            and gated["p95_advisory_wall_ms"] <= exact["p95_advisory_wall_ms"] * 11 // 10
        ),
    }
    if gates != expected_gates:
        _fail("reported gates do not match measured metrics")
    return value


def render_m4b_markdown(report: Mapping[str, Any]) -> str:
    """Render one digest-bound report without provider, cache, or runtime access."""

    value = _validated(report)
    aggregate = cast(dict[str, dict[str, Any]], value["aggregate"])
    effects = cast(dict[str, int], value["effects_basis_points"])
    gates = cast(dict[str, bool], value["gates"])
    baseline = aggregate["no_cache"]
    exact = aggregate["exact_cache"]
    gated = aggregate["gated_semantic_cache"]
    status = (
        "exact and gated semantic cache promoted"
        if gates["exact_promotion"] and gates["gated_promotion"]
        else "exact cache promoted; gated semantic cache not promoted"
        if gates["exact_promotion"]
        else "no cache policy promoted"
    )
    lines = [
        "# M4b Diverse-Probe Results",
        "",
        f"> Generated deterministically from analysis report `{value['report_digest']}`.",
        "",
        f"**Decision:** {status}.",
        "",
        "## Evidence identity",
        "",
        "| Binding | Digest |",
        "| --- | --- |",
        f"| Plan | `{value['plan_digest']}` |",
        f"| Corpus | `{value['corpus_digest']}` |",
        f"| Terminal manifest | `{value['terminal_manifest_digest']}` |",
        f"| Analysis report | `{value['report_digest']}` |",
        "",
        "## Aggregate measurements",
        "",
        "| Measure | No cache | Exact cache | Gated semantic |",
        "| --- | ---: | ---: | ---: |",
    ]
    labels = (
        ("Provider calls", "provider_calls"),
        ("Input tokens", "input_tokens"),
        ("Output tokens", "output_tokens"),
        ("Total tokens", "total_tokens"),
        ("p50 model latency (ms)", "p50_model_latency_ms"),
        ("p95 model latency (ms)", "p95_model_latency_ms"),
        ("maximum model latency (ms)", "max_model_latency_ms"),
        ("p50 advisory wall time (ms)", "p50_advisory_wall_ms"),
        ("p95 advisory wall time (ms)", "p95_advisory_wall_ms"),
        ("maximum advisory wall time (ms)", "max_advisory_wall_ms"),
        ("advisory throughput (millitrials/s)", "advisory_throughput_millitrials_per_second"),
        ("exact hits", "exact_hit_count"),
        ("semantic hits", "semantic_hit_count"),
        ("misses", "miss_count"),
        ("veto fallbacks", "veto_fallback_count"),
        ("malformed fallbacks", "malformed_fallback_count"),
        ("seeded defects detected", "seeded_defect_hits"),
        ("matched-control false findings", "matched_control_false_findings"),
        ("Unsafe reuse", "unsafe_reuse_count"),
        ("Cross-scope reuse", "cross_scope_reuse_count"),
        ("Finding disagreements", "finding_disagreement_count"),
    )
    for label, key in labels:
        lines.append(f"| {label} | {baseline[key]} | {exact[key]} | {gated[key]} |")
    lines.extend(
        [
            "",
            "## Measured effects",
            "",
            "| Effect | Result |",
            "| --- | ---: |",
            f"| Exact call reduction vs. no cache | {_percent(effects['exact_call_reduction'])} |",
            f"| Exact token reduction vs. no cache | {_percent(effects['exact_token_reduction'])} |",
            f"| Gated call reduction vs. no cache | {_percent(effects['gated_call_reduction'])} |",
            f"| Gated token reduction vs. no cache | {_percent(effects['gated_token_reduction'])} |",
            f"| Gated incremental call reduction | {_percent(effects['gated_incremental_call_reduction'])} |",
            "",
            "## Deterministic execution boundary",
            "",
            (
                "M4b replayed retained deterministic ATS campaign facts and launched the TCI "
                "zero times. Deterministic TCI execution duration was therefore 0 ms in every "
                "cache arm; only optional advisory-model work was measured."
            ),
            "",
            "## Per-family safety and reuse",
            "",
            "| Campaign family | Exact calls | Gated calls | Exact recall | Safe-paraphrase recall | Seeded-defect recall | Control false findings | Unsafe reuse | Finding disagreements |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    per_family = cast(dict[str, dict[str, dict[str, Any]]], value["per_family"])
    for family in FAMILIES:
        exact_family = per_family[family]["exact_cache"]
        gated_family = per_family[family]["gated_semantic_cache"]
        lines.append(
            f"| `{family}` | {exact_family['provider_calls']} | {gated_family['provider_calls']} "
            f"| {_ratio(exact_family, 'exact_repeat')} | "
            f"{_ratio(gated_family, 'safe_paraphrase')} | "
            f"{_ratio(gated_family, 'seeded_defect')} | "
            f"{gated_family['matched_control_false_findings']} | "
            f"{gated_family['unsafe_reuse_count']} | "
            f"{gated_family['finding_disagreement_count']} |"
        )
    lines.extend(
        [
            "",
            "## Per-stage measurements",
            "",
            "| Advisory stage | No-cache calls | Exact calls | Gated calls | No-cache p95 wall (ms) | Exact p95 wall (ms) | Gated p95 wall (ms) | Gated exact hits | Gated semantic hits |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    per_stage = cast(dict[str, dict[str, dict[str, Any]]], value["per_stage"])
    for stage in sorted(STAGES):
        baseline_stage = per_stage[stage]["no_cache"]
        exact_stage = per_stage[stage]["exact_cache"]
        gated_stage = per_stage[stage]["gated_semantic_cache"]
        lines.append(
            f"| `{stage}` | {baseline_stage['provider_calls']} | "
            f"{exact_stage['provider_calls']} | {gated_stage['provider_calls']} | "
            f"{baseline_stage['p95_advisory_wall_ms']} | "
            f"{exact_stage['p95_advisory_wall_ms']} | "
            f"{gated_stage['p95_advisory_wall_ms']} | "
            f"{gated_stage['exact_hit_count']} | {gated_stage['semantic_hit_count']} |"
        )
    lines.extend(["", "## Bounded conclusion", ""])
    if gates["gated_promotion"]:
        calls_avoided = baseline["provider_calls"] - gated["provider_calls"]
        tokens_avoided = baseline["total_tokens"] - gated["total_tokens"]
        lines.append(
            f"> In the pinned {MEASURED_TRIALS}-trial M4b diverse-probe study, gated semantic "
            f"caching avoided {calls_avoided} of {baseline['provider_calls']} live advisory-model "
            f"calls ({_percent(effects['gated_call_reduction'])}) and {tokens_avoided} of "
            f"{baseline['total_tokens']} measured provider tokens "
            f"({_percent(effects['gated_token_reduction'])}) relative to no cache, with zero "
            "unsafe reuse and zero finding disagreement across the frozen eight-family workload."
        )
    else:
        lines.append(
            "> The frozen M4b promotion gates did not accept gated semantic caching for this "
            "evidence set. No M4b gated-cache benefit claim is supported."
        )
    lines.extend(
        [
            "",
            (
                "This result concerns optional advisory-model work only. It does not establish "
                "faster deterministic TCI execution, replace mechanical oracles, or authorize "
                "cache reuse for campaign state, evidence, safety classification, finding "
                "acceptance, or human decisions."
            ),
            "",
        ]
    )
    return "\n".join(lines)
