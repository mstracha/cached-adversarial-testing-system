"""Independent determinism and replay-equivalence regressions."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from adversarial_testing.campaign import canonical_bytes, canonical_digest
from adversarial_testing.cli import main
from adversarial_testing.evidence import EvidenceStore, ReplayReader

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
FIXTURE = REPOSITORY_ROOT / "examples" / "model-free" / "campaign.json"
RUN_ID = "campaign-model-free-m1"


def load_document() -> dict[str, Any]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def run_campaign(tmp_path: Path, name: str) -> Path:
    root = tmp_path / name
    assert main(
        [
            "run",
            "--campaign",
            str(FIXTURE),
            "--run-id",
            RUN_ID,
            "--evidence-root",
            str(root),
        ]
    ) == 0
    return root


def tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if path.is_file():
            digest.update(path.relative_to(root).as_posix().encode("utf-8"))
            digest.update(path.read_bytes())
    return digest.hexdigest()


def test_canonical_bytes_ignore_mapping_insertion_order() -> None:
    left = {"z": [3, {"b": 2, "a": "cafe"}], "a": 1}
    right = {"a": 1, "z": [3, {"a": "cafe", "b": 2}]}
    assert canonical_bytes(left) == canonical_bytes(right)
    assert canonical_digest(left) == canonical_digest(right)


def test_two_clean_runs_are_byte_identical(tmp_path: Path) -> None:
    first = run_campaign(tmp_path, "first")
    second = run_campaign(tmp_path, "second")
    assert tree_digest(first) == tree_digest(second)
    assert (first / "manifest.jsonl").read_bytes() == (
        second / "manifest.jsonl"
    ).read_bytes()


def test_replay_is_identical_across_roots_and_restarts(tmp_path: Path) -> None:
    first = run_campaign(tmp_path, "first")
    second = run_campaign(tmp_path, "second")
    first_replay = ReplayReader(EvidenceStore(first)).replay(RUN_ID)
    second_replay = ReplayReader(EvidenceStore(second)).replay(RUN_ID)
    assert canonical_bytes(first_replay) == canonical_bytes(second_replay)
    assert first_replay["semantic_digest"] == second_replay["semantic_digest"]
    assert first_replay["replay_identity"] == second_replay["replay_identity"]


def test_replay_does_not_mutate_persisted_evidence(tmp_path: Path) -> None:
    root = run_campaign(tmp_path, "evidence")
    before = {
        path.relative_to(root): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }
    assert main(["replay", "--run-id", RUN_ID, "--evidence-root", str(root)]) == 0
    after = {
        path.relative_to(root): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }
    assert after == before


def test_fixture_case_digests_remain_content_identities() -> None:
    from adversarial_testing.campaign import AttackCase

    document = load_document()
    recomputed = [
        AttackCase(
            case_id=case["case_id"],
            profile_ref=case["profile_ref"],
            payload=tuple((key, value) for key, value in case["payload"]),
            seed=case["seed"],
            provenance=case["provenance"],
        ).digest
        for case in document["cases"]
    ]
    assert recomputed == document["campaign"]["case_digests"]
