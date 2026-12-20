"""Closed command-surface tests for the model-free M1 CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from adversarial_testing.cli import (
    EXIT_REPLAY,
    EXIT_USAGE,
    EXIT_VALIDATION,
    build_parser,
    main,
)

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
FIXTURE = REPOSITORY_ROOT / "examples" / "model-free" / "campaign.json"
RUN_ID = "campaign-model-free-m1"


def test_parser_exposes_exactly_run_and_replay() -> None:
    parser = build_parser()
    subparsers = next(
        action for action in parser._actions if getattr(action, "choices", None)
    )
    assert set(subparsers.choices) == {"run", "replay"}


@pytest.mark.parametrize(
    "forbidden",
    ["langgraph", "dspy", "cache", "tci", "network", "hardware", "live"],
)
def test_help_exposes_no_future_or_live_operation(
    forbidden: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--help"])
    assert exit_info.value.code == 0
    assert forbidden not in capsys.readouterr().out.lower()


def test_unknown_operation_is_usage_error() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["unknown"])
    assert exit_info.value.code == EXIT_USAGE


def test_no_operation_is_usage_error() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main([])
    assert exit_info.value.code == EXIT_USAGE


def test_run_requires_all_explicit_inputs(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["run", "--campaign", str(FIXTURE), "--run-id", RUN_ID])
    assert exit_info.value.code == EXIT_USAGE
    assert not list(tmp_path.iterdir())


def test_replay_requires_run_id_and_evidence_root() -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["replay"])
    assert exit_info.value.code == EXIT_USAGE


def test_invalid_document_leaves_no_evidence(tmp_path: Path) -> None:
    campaign = tmp_path / "campaign.json"
    campaign.write_text(json.dumps({"document": "wrong"}), encoding="utf-8")
    evidence = tmp_path / "evidence"

    result = main(
        [
            "run",
            "--campaign",
            str(campaign),
            "--run-id",
            RUN_ID,
            "--evidence-root",
            str(evidence),
        ]
    )

    assert result == EXIT_VALIDATION
    assert not evidence.exists()


def test_replay_missing_run_fails_without_writing(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    result = main(
        ["replay", "--run-id", RUN_ID, "--evidence-root", str(evidence)]
    )
    assert result == EXIT_REPLAY
    assert not [path for path in evidence.rglob("*") if path.is_file()]

