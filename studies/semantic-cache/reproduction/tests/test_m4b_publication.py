"""Deterministic publication output for accepted M4b evidence."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest
from ats_cache_study.canonical import canonical_digest, canonicalize
from ats_cache_study.m4b_publication import M4bPublicationError, render_m4b_markdown
from test_m4b_analysis import _analysis_report

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "render_m4b_results.py"


def _tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("render_m4b_results", TOOL)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_renderer_emits_digest_bound_bounded_claim() -> None:
    report = _analysis_report()

    rendered = render_m4b_markdown(report)

    assert f"analysis report `{report['report_digest']}`" in rendered
    assert "792-trial M4b diverse-probe study" in rendered
    assert "avoided 96 of 264 live advisory-model calls (36.36%)" in rendered
    assert "zero unsafe reuse and zero finding disagreement" in rendered
    assert "## Per-stage measurements" in rendered
    assert "`result-interpretation`" in rendered
    assert "does not establish faster deterministic TCI execution" in rendered
    assert rendered.endswith("\n")


def test_renderer_rejects_tampered_or_open_report() -> None:
    report = _analysis_report()
    report["unbound_claim"] = True
    with pytest.raises(M4bPublicationError, match="closed object"):
        render_m4b_markdown(report)

    report = _analysis_report()
    report["aggregate"]["no_cache"]["provider_calls"] = 1
    with pytest.raises(M4bPublicationError, match="digest"):
        render_m4b_markdown(report)


def test_renderer_recomputes_effects_and_promotion_gates() -> None:
    report = _analysis_report()
    report["effects_basis_points"]["gated_call_reduction"] = 9999
    projection = dict(report)
    projection.pop("report_digest")
    report["report_digest"] = canonical_digest(projection)
    with pytest.raises(M4bPublicationError, match="effects"):
        render_m4b_markdown(report)

    report = _analysis_report()
    report["gates"]["gated_promotion"] = False
    projection = dict(report)
    projection.pop("report_digest")
    report["report_digest"] = canonical_digest(projection)
    with pytest.raises(M4bPublicationError, match="gates"):
        render_m4b_markdown(report)


def test_cli_requires_canonical_report_and_writes_deterministic_markdown(
    tmp_path: Path,
) -> None:
    report = _analysis_report()
    report_path = tmp_path / "analysis.json"
    output_path = tmp_path / "results.md"
    report_path.write_bytes(canonicalize(report) + b"\n")
    tool = _tool()

    assert tool.main(["--analysis", str(report_path), "--output", str(output_path)]) == 0
    assert output_path.read_text(encoding="utf-8") == render_m4b_markdown(report)

    report_path.write_bytes(b'{"schema_version":"ats-m4b-analysis/1"}\n')
    with pytest.raises(M4bPublicationError):
        tool.main(["--analysis", str(report_path), "--output", str(output_path)])
