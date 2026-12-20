"""Independent evidence-chain and replay tampering regressions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from adversarial_testing.cli import main
from adversarial_testing.evidence import EvidenceError, EvidenceStore, ReplayReader

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
FIXTURE = REPOSITORY_ROOT / "examples" / "model-free" / "campaign.json"
RUN_ID = "campaign-model-free-m1"


def populated_root(tmp_path: Path) -> Path:
    root = tmp_path / "evidence"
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


def manifest_lines(root: Path) -> list[bytes]:
    raw = (root / "manifest.jsonl").read_bytes()
    assert raw.endswith(b"\n")
    return raw[:-1].split(b"\n")


def test_evidence_chain_verifies_before_replay(tmp_path: Path) -> None:
    root = populated_root(tmp_path)
    store = EvidenceStore(root)
    assert store.verify() == len(store.records())
    replay = ReplayReader(store).replay(RUN_ID)
    assert replay["state"]["disposition"] == "completed"
    assert replay["semantic_digest"]


def test_missing_evidence_never_becomes_a_pass(tmp_path: Path) -> None:
    root = populated_root(tmp_path)
    state = ReplayReader(EvidenceStore(root)).replay(RUN_ID)["state"]
    outcomes = [item["outcome"] for item in state["case_outcomes"]]
    assert "insufficient_evidence" in outcomes
    assert outcomes.count("pass") == 1


def test_mutated_record_bytes_are_rejected(tmp_path: Path) -> None:
    root = populated_root(tmp_path)
    records = sorted((root / "records").rglob("*.json"))
    victim = records[len(records) // 2]
    data = victim.read_bytes()
    victim.write_bytes(data.replace(b'"case_digest":', b'"case_digesu":', 1))
    with pytest.raises(EvidenceError, match="bytes|digest"):
        EvidenceStore(root)


def test_truncated_manifest_is_rejected(tmp_path: Path) -> None:
    root = populated_root(tmp_path)
    manifest = root / "manifest.jsonl"
    manifest.write_bytes(manifest.read_bytes()[:-17])
    with pytest.raises(EvidenceError, match="truncated|malformed"):
        EvidenceStore(root)


def test_reordered_manifest_breaks_the_chain(tmp_path: Path) -> None:
    root = populated_root(tmp_path)
    lines = manifest_lines(root)
    lines[0], lines[1] = lines[1], lines[0]
    (root / "manifest.jsonl").write_bytes(b"\n".join(lines) + b"\n")
    with pytest.raises(EvidenceError, match="chains from|non-monotonic"):
        EvidenceStore(root)


def test_manifest_digest_rewrite_is_rejected(tmp_path: Path) -> None:
    root = populated_root(tmp_path)
    lines = manifest_lines(root)
    first = json.loads(lines[0])
    first["digest"] = "0" * 64
    lines[0] = json.dumps(first, sort_keys=True, separators=(",", ":")).encode()
    (root / "manifest.jsonl").write_bytes(b"\n".join(lines) + b"\n")
    with pytest.raises(EvidenceError, match="digest does not match"):
        EvidenceStore(root)


def test_cli_replay_fails_closed_after_tampering(tmp_path: Path) -> None:
    root = populated_root(tmp_path)
    victim = min((root / "records").rglob("*.json"))
    victim.write_bytes(victim.read_bytes()[:-8])
    assert main(["replay", "--run-id", RUN_ID, "--evidence-root", str(root)]) == 6
