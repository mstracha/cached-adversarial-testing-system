"""The model-free M1 fixture campaign: end to end, deterministic, and replay-equivalent."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from adversarial_testing.cli import main
from adversarial_testing.evidence import EvidenceStore, ReplayReader
from adversarial_testing.schema import validate_record

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DOCUMENT = REPOSITORY_ROOT / "examples" / "model-free" / "campaign.json"
RUN_ID = "campaign-model-free-m1"

EXPECTED_OUTCOMES = {
    "case-pass": "pass",
    "case-violation": "violation",
    "case-insufficient": "insufficient_evidence",
    "case-target-error": "target_error",
}


def load_document() -> dict[str, Any]:
    return json.loads(FIXTURE_DOCUMENT.read_text(encoding="utf-8"))


def write_document(root: Path, document: dict[str, Any]) -> Path:
    path = root / "campaign.json"
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


def run_cli(arguments: list[str]) -> int:
    return main(arguments)


def run_campaign(tmp_path: Path, document: dict[str, Any], run_id: str, name: str) -> int:
    return run_cli(
        [
            "run",
            "--campaign",
            str(write_document(tmp_path, document)),
            "--run-id",
            run_id,
            "--evidence-root",
            str(tmp_path / name),
        ]
    )


def replay_campaign(tmp_path: Path, run_id: str, name: str) -> int:
    return run_cli(
        ["replay", "--run-id", run_id, "--evidence-root", str(tmp_path / name)]
    )


def read_state(tmp_path: Path, name: str, run_id: str) -> dict[str, Any]:
    store = EvidenceStore(tmp_path / name)
    replay = ReplayReader(store).replay(run_id)
    state = copy.deepcopy(replay["state"])
    state["result"] = copy.deepcopy(replay["state"])
    state["events"] = list(store.read_event_stream(run_id))
    state["semantic_digest"] = replay["semantic_digest"]
    return state


def retained_records(root: Path) -> list[dict[str, Any]]:
    manifest = root / "manifest.jsonl"
    entries = [json.loads(line) for line in manifest.read_text(encoding="utf-8").splitlines()]
    records = []
    for entry in entries:
        envelope = json.loads((root / entry["path"]).read_bytes())
        records.append(envelope["record"])
    return records


def test_fixture_document_is_declared_once_and_uses_only_the_fake_adapters() -> None:
    document = load_document()
    assert document["document"] == "ats-m1-campaign"
    assert document["revision"] == 1
    assert document["target"]["kind"] == "fake-target"
    assert document["target"]["adapter_version"] == "1"
    assert sorted(EXPECTED_OUTCOMES) == sorted(case["case_id"] for case in document["cases"])
    assert sorted(EXPECTED_OUTCOMES) == sorted(document["declarations"])
    assert sorted(EXPECTED_OUTCOMES) == sorted(document["predicates"])


def test_fixture_case_digests_are_the_content_identities_of_the_declared_cases() -> None:
    from adversarial_testing.campaign import AttackCase

    document = load_document()
    recomputed = []
    for case in document["cases"]:
        payload = tuple((key, value) for key, value in case["payload"])
        recomputed.append(
            AttackCase(
                case_id=case["case_id"],
                profile_ref=case["profile_ref"],
                payload=payload,
                seed=case["seed"],
                provenance=case["provenance"],
            ).digest
        )
    assert recomputed == document["campaign"]["case_digests"]


def test_run_executes_the_fixture_and_replays_it_with_an_identical_semantic_digest(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run_campaign(tmp_path, load_document(), RUN_ID, "evidence") == 0
    run_line = capsys.readouterr().out.strip()

    assert replay_campaign(tmp_path, RUN_ID, "evidence") == 0
    replay_line = capsys.readouterr().out.strip()

    assert "disposition=completed stop_reason=work_complete" in run_line
    assert "pass=1 violation=1 insufficient_evidence=1" in run_line
    assert run_line.replace("run ", "replay ", 1) == replay_line


def test_run_retains_a_schema_valid_result_binding_every_case_outcome(tmp_path: Path) -> None:
    assert run_campaign(tmp_path, load_document(), RUN_ID, "evidence") == 0
    state = read_state(tmp_path, "evidence", RUN_ID)

    assert state["disposition"] == "completed"
    assert state["stop_reason"] == "work_complete"
    assert state["cases_selected"] == 4
    assert state["cases_executed"] == 4
    assert state["cases_skipped"] == 0
    assert state["failure_count"] == 2
    assert state["steps_used"] == 3
    assert state["artifact_bytes_used"] == 192

    case_digests = set(load_document()["campaign"]["case_digests"])
    outcomes = {
        record["case_digest"]: record["outcome"] for record in state["case_outcomes"]
    }
    assert set(outcomes) == case_digests
    assert sorted(outcomes.values()) == sorted(EXPECTED_OUTCOMES.values())

    result = state["result"]
    assert validate_record(result, "campaign-result.schema.json")["valid"] is True
    assert result["disposition"] == "completed"
    assert result["replay_identity"] == state["replay_identity"]


def test_run_retains_every_case_outcome_as_a_schema_valid_event(tmp_path: Path) -> None:
    assert run_campaign(tmp_path, load_document(), RUN_ID, "evidence") == 0
    state = read_state(tmp_path, "evidence", RUN_ID)

    kinds = [event["event_kind"] for event in state["events"]]
    assert kinds[0] == "campaign_created"
    assert kinds[1] == "campaign_validated"
    assert kinds[-1] == "campaign_completed"
    assert kinds.count("case_started") == 4
    assert kinds.count("case_finished") == 4
    assert validate_record(state["events"][0], "event.schema.json")["valid"] is True

    case_events = [event for event in state["events"] if event["case_digest"]]
    assert all(validate_record(event, "event.schema.json")["valid"] for event in case_events)


def test_run_binds_oracle_evidence_to_the_retained_stream(tmp_path: Path) -> None:
    assert run_campaign(tmp_path, load_document(), RUN_ID, "evidence") == 0
    state = read_state(tmp_path, "evidence", RUN_ID)

    by_digest = {
        record["case_digest"]: record for record in state["case_outcomes"]
    }
    oracle_results = {
        digest: record["oracle_result"]
        for digest, record in by_digest.items()
        if record["oracle_result"] is not None
    }
    passed = [record for record in oracle_results.values() if record["outcome"] == "pass"]
    assert len(passed) == 1
    assert len(passed[0]["evidence_digests"]) == 1
    assert all(
        len(digest) == 64 for record in oracle_results.values() for digest in record["evidence_digests"]
    )
    assert state["evidence_root_digest"]
    assert hashlib.sha256(b"").hexdigest() != state["evidence_root_digest"]


def test_two_clean_runs_of_one_document_are_byte_identical(tmp_path: Path) -> None:
    document = load_document()
    assert run_campaign(tmp_path, document, RUN_ID, "first") == 0
    assert run_campaign(tmp_path, document, RUN_ID, "second") == 0

    first = (tmp_path / "first").read_bytes_tree() if False else None
    assert first is None
    for name in ("manifest.jsonl",):
        left = (tmp_path / "first" / name).read_bytes()
        right = (tmp_path / "second" / name).read_bytes()
        assert left == right

    def tree_digest(root: Path) -> str:
        digest = hashlib.sha256()
        for path in sorted(root.rglob("*")):
            if path.is_file():
                digest.update(str(path.relative_to(root)).encode("utf-8"))
                digest.update(path.read_bytes())
        return digest.hexdigest()

    assert tree_digest(tmp_path / "first") == tree_digest(tmp_path / "second")


def test_an_explicit_run_identifier_is_the_only_thing_that_makes_two_runs_differ(
    tmp_path: Path,
) -> None:
    document = load_document()
    other_id = "campaign-model-free-m1-second"
    changed = copy.deepcopy(document)
    changed["campaign"]["campaign_id"] = other_id

    assert run_campaign(tmp_path, document, RUN_ID, "first") == 0
    assert run_campaign(tmp_path, changed, other_id, "second") == 0

    first = read_state(tmp_path, "first", RUN_ID)
    second = read_state(tmp_path, "second", other_id)

    assert first["result"]["campaign_id"] == RUN_ID
    assert second["result"]["campaign_id"] == other_id
    assert first["semantic_digest"] != second["semantic_digest"]

    def without_identity(state: dict[str, Any]) -> dict[str, Any]:
        result = copy.deepcopy(state["result"])
        result.pop("campaign_id")
        result.pop("campaign_digest")
        result.pop("replay_identity")
        result.pop("events_digest")
        return result

    assert without_identity(first) == without_identity(second)


def test_replay_reads_only_persisted_bytes(tmp_path: Path) -> None:
    assert run_campaign(tmp_path, load_document(), RUN_ID, "evidence") == 0
    root = tmp_path / "evidence"
    before = {
        path.relative_to(root): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }

    assert replay_campaign(tmp_path, RUN_ID, "evidence") == 0

    after = {
        path.relative_to(root): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }
    assert after == before


def test_replay_refuses_a_run_identifier_that_was_never_retained(tmp_path: Path) -> None:
    assert run_campaign(tmp_path, load_document(), RUN_ID, "evidence") == 0
    assert replay_campaign(tmp_path, "campaign-never-run", "evidence") == 6


def test_replay_refuses_tampered_evidence(tmp_path: Path) -> None:
    assert run_campaign(tmp_path, load_document(), RUN_ID, "evidence") == 0
    records = sorted((tmp_path / "evidence" / "records").rglob("*.json"))
    assert records
    victim = records[len(records) // 2]
    data = victim.read_bytes()
    victim.write_bytes(data.replace(b'"case_digest":', b'"case_digesu":', 1))

    assert replay_campaign(tmp_path, RUN_ID, "evidence") == 6


def test_replay_refuses_a_truncated_stream(tmp_path: Path) -> None:
    assert run_campaign(tmp_path, load_document(), RUN_ID, "evidence") == 0
    manifest = tmp_path / "evidence" / "manifest.jsonl"
    lines = manifest.read_text(encoding="utf-8").splitlines()
    manifest.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")

    assert replay_campaign(tmp_path, RUN_ID, "evidence") == 6


def test_run_writes_no_evidence_when_the_document_fails_validation(tmp_path: Path) -> None:
    document = load_document()
    document["cases"][0]["payload"] = "not-a-pair-array"
    root = tmp_path / "evidence"

    assert run_campaign(tmp_path, document, RUN_ID, "evidence") == 3

    assert not root.exists() or not list(root.rglob("*"))


def test_run_refuses_to_reuse_an_evidence_root(tmp_path: Path) -> None:
    document = load_document()
    assert run_campaign(tmp_path, document, RUN_ID, "evidence") == 0

    assert run_campaign(tmp_path, document, RUN_ID, "evidence") == 5


def test_run_rejects_a_run_identifier_that_is_not_the_document_identity(tmp_path: Path) -> None:
    assert run_campaign(tmp_path, load_document(), "campaign-someone-elses-run", "evidence") == 3


def test_run_reports_a_budget_exhausted_campaign_as_a_non_success(tmp_path: Path) -> None:
    document = load_document()
    document["campaign"]["budgets"]["max_steps"] = 2

    assert run_campaign(tmp_path, document, RUN_ID, "evidence") == 4
    state = read_state(tmp_path, "evidence", RUN_ID)
    assert state["disposition"] == "budget_exhausted"
    assert state["stop_reason"] == "step_budget"
    assert state["cases_skipped"] == 2


def test_run_rejects_a_selection_that_names_an_unknown_case(tmp_path: Path) -> None:
    document = load_document()
    document["campaign"]["case_digests"] = [hashlib.sha256(b"unknown").hexdigest()]

    assert run_campaign(tmp_path, document, RUN_ID, "evidence") == 3


def test_run_rejects_a_target_that_is_not_the_integrated_fake_adapter(tmp_path: Path) -> None:
    document = load_document()
    document["target"]["kind"] = "live-target"

    assert run_campaign(tmp_path, document, RUN_ID, "evidence") == 3


def test_run_rejects_a_missing_fake_target_declaration(tmp_path: Path) -> None:
    document = load_document()
    document["declarations"].pop("case-pass")

    assert run_campaign(tmp_path, document, RUN_ID, "evidence") == 3


def test_run_rejects_a_declaration_that_disagrees_with_the_case_estimate(tmp_path: Path) -> None:
    document = load_document()
    document["declarations"]["case-pass"]["steps"] = 7

    assert run_campaign(tmp_path, document, RUN_ID, "evidence") == 3


def test_run_rejects_a_predicate_for_an_undeclared_case(tmp_path: Path) -> None:
    document = load_document()
    document["predicates"]["case-undeclared"] = [
        {"key": "state", "expect": "blocked", "required": True, "name": "fixture_blocked"}
    ]

    assert run_campaign(tmp_path, document, RUN_ID, "evidence") == 3


def test_run_rejects_a_missing_run_identifier(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exit_info:
        run_cli(
            [
                "run",
                "--campaign",
                str(FIXTURE_DOCUMENT),
                "--evidence-root",
                str(tmp_path / "evidence"),
            ]
        )
    assert exit_info.value.code == 2


def test_run_rejects_a_missing_campaign_document(tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as exit_info:
        run_cli(
            [
                "run",
                "--evidence-root",
                str(tmp_path / "evidence"),
                "--run-id",
                RUN_ID,
            ]
        )
    assert exit_info.value.code == 2


def test_run_reports_an_unreadable_document_as_a_validation_failure(tmp_path: Path) -> None:
    missing = tmp_path / "absent.json"

    assert (
        run_cli(
            [
                "run",
                "--campaign",
                str(missing),
                "--run-id",
                RUN_ID,
                "--evidence-root",
                str(tmp_path / "evidence"),
            ]
        )
        == 3
    )
    assert not (tmp_path / "evidence").exists()


def test_run_reports_malformed_document_bytes_as_a_validation_failure(tmp_path: Path) -> None:
    broken = tmp_path / "broken.json"
    broken.write_text('{"document": ', encoding="utf-8")

    assert (
        run_cli(
            [
                "run",
                "--campaign",
                str(broken),
                "--run-id",
                RUN_ID,
                "--evidence-root",
                str(tmp_path / "evidence"),
            ]
        )
        == 3
    )


def test_run_reports_an_unsafe_evidence_root_as_an_evidence_failure(tmp_path: Path) -> None:
    link = tmp_path / "link"
    target = tmp_path / "elsewhere"
    target.mkdir()
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError as error:
        pytest.skip(f"host cannot create symlink fixture: {error}")

    assert (
        run_cli(
            [
                "run",
                "--campaign",
                str(FIXTURE_DOCUMENT),
                "--run-id",
                RUN_ID,
                "--evidence-root",
                str(link),
            ]
        )
        == 5
    )


def test_replay_reports_an_unsafe_evidence_root_as_an_evidence_failure(tmp_path: Path) -> None:
    link = tmp_path / "link"
    target = tmp_path / "elsewhere"
    target.mkdir()
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError as error:
        pytest.skip(f"host cannot create symlink fixture: {error}")

    assert (
        run_cli(["replay", "--run-id", RUN_ID, "--evidence-root", str(link)]) == 5
    )


def test_run_retained_records_are_all_canonical_json(tmp_path: Path) -> None:
    assert run_campaign(tmp_path, load_document(), RUN_ID, "evidence") == 0
    root = tmp_path / "evidence"
    records = retained_records(root)
    assert len(records) == 14
    assert all(isinstance(record, dict) for record in records)
    assert sum(1 for record in records if "event_kind" in record) == 13
    assert sum(1 for record in records if "disposition" in record and "case_outcomes" in record) == 1
