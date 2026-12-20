"""Render a canonical M4b analysis report as deterministic Markdown."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any, NoReturn

from ats_cache_study.canonical import canonicalize
from ats_cache_study.m4b_publication import M4bPublicationError, render_m4b_markdown


def _fail(reason: str) -> NoReturn:
    raise M4bPublicationError(reason)


def _closed_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail("duplicate JSON object member")
        result[key] = value
    return result


def load_report(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_closed_object,
            parse_constant=lambda _value: _fail("non-JSON numeric constant"),
        )
    except M4bPublicationError:
        raise
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise M4bPublicationError("analysis report is unavailable or invalid") from exc
    if type(value) is not dict or raw != canonicalize(value) + b"\n":
        _fail("analysis report bytes are not canonical")
    return value


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analysis", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args(argv)
    report = load_report(arguments.analysis)
    rendered = render_m4b_markdown(report)
    arguments.output.write_text(rendered, encoding="utf-8", newline="\n")
    print(json.dumps({"report_digest": report["report_digest"], "status": "rendered"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
