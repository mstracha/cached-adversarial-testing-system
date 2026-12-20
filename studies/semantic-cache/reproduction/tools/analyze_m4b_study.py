"""Analyze one complete canonical M4b JSONL evidence stream without runtime access."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, NoReturn

from ats_cache_study.canonical import CanonicalValue, canonicalize
from ats_cache_study.m4b import M4bCorpus
from ats_cache_study.m4b_analysis import M4bAnalysisError, analyze_m4b


def _fail(reason: str) -> NoReturn:
    raise M4bAnalysisError(reason)


def _closed_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail("duplicate JSON object member")
        result[key] = value
    return result


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    """Load canonical one-object-per-line evidence with duplicate-key rejection."""

    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise M4bAnalysisError("evidence stream is unavailable") from exc
    if not raw or not raw.endswith(b"\n"):
        _fail("evidence stream must end with a newline")
    records: list[dict[str, Any]] = []
    for line in raw.splitlines():
        try:
            value = json.loads(
                line.decode("utf-8"),
                object_pairs_hook=_closed_object,
                parse_constant=lambda _value: _fail("non-JSON numeric constant"),
            )
        except M4bAnalysisError:
            raise
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
            raise M4bAnalysisError("evidence stream is not canonical JSONL") from exc
        if type(value) is not dict:
            _fail("each evidence member must be an object")
        if canonicalize(value) != line:
            _fail("evidence member bytes are not canonical")
        records.append(value)
    return records


def write_report(path: Path, report: dict[str, CanonicalValue]) -> None:
    path.write_bytes(canonicalize(report) + b"\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-jsonl", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--plan-digest", required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args(argv)
    retained = load_jsonl(arguments.evidence_jsonl)
    records = [
        record
        for record in retained
        if record.get("record_kind") in {"m4b_trial", "m4b_manifest"}
    ]
    corpus = M4bCorpus.load(arguments.corpus)
    report = analyze_m4b(records, corpus, arguments.plan_digest)
    deterministic_repeat = analyze_m4b(records, corpus, arguments.plan_digest)
    if canonicalize(report) != canonicalize(deterministic_repeat):
        _fail("deterministic analyzer repeat disagrees")
    write_report(arguments.output, report)
    print(
        json.dumps(
            {
                "deterministic_repeat_identical": True,
                "report_digest": report["report_digest"],
                "status": "passed",
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
