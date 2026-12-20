"""Independent traversal and symlink-confinement regressions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from adversarial_testing.cli import main
from adversarial_testing.evidence import EvidenceStore, UnsafeEvidencePathError

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
FIXTURE = REPOSITORY_ROOT / "examples" / "model-free" / "campaign.json"
RUN_ID = "campaign-model-free-m1"


def created_event() -> dict[str, object]:
    return {
        "sequence": 0,
        "campaign_id": "campaign-path-regression",
        "event_kind": "campaign_created",
        "case_digest": None,
        "payload": {
            "campaign_digest": "a" * 64,
            "target_digest": "b" * 64,
            "cases_selected": 1,
            "seed": 7,
        },
    }


def make_symlink(target: Path, link: Path, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
    except (OSError, NotImplementedError) as error:
        pytest.skip(f"host cannot create symlink fixture: {error}")


@pytest.mark.parametrize(
    "unsafe_path",
    [
        "records/../../outside/000000000000.json",
        "/etc/records/campaign/000000000000.json",
        "records\\campaign\\000000000000.json",
        "records/campaign/../000000000000.json",
        "",
    ],
)
def test_manifest_paths_cannot_escape_the_store(tmp_path: Path, unsafe_path: str) -> None:
    root = tmp_path / "evidence"
    EvidenceStore(root).append(created_event())
    manifest = root / "manifest.jsonl"
    entry = json.loads(manifest.read_text(encoding="utf-8"))
    entry["path"] = unsafe_path
    manifest.write_bytes(
        json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
        + b"\n"
    )
    with pytest.raises(UnsafeEvidencePathError, match="retained location"):
        EvidenceStore(root)


def test_symlinked_root_is_rejected_without_touching_target(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    marker = outside / "marker.txt"
    marker.write_text("unchanged", encoding="utf-8")
    link = tmp_path / "link"
    make_symlink(outside, link, directory=True)
    with pytest.raises(UnsafeEvidencePathError, match="symlink"):
        EvidenceStore(link)
    assert marker.read_text(encoding="utf-8") == "unchanged"


def test_symlinked_records_directory_is_rejected(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "evidence"
    root.mkdir()
    make_symlink(outside, root / "records", directory=True)
    with pytest.raises(UnsafeEvidencePathError, match="real directory"):
        EvidenceStore(root)
    assert list(outside.iterdir()) == []


def test_cli_run_rejects_a_symlinked_evidence_root(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    link = tmp_path / "link"
    make_symlink(outside, link, directory=True)
    assert main(
        [
            "run",
            "--campaign",
            str(FIXTURE),
            "--run-id",
            RUN_ID,
            "--evidence-root",
            str(link),
        ]
    ) == 5
    assert list(outside.iterdir()) == []


def test_store_writes_only_beneath_its_root(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    marker = outside / "marker.bin"
    marker.write_bytes(b"original")
    root = tmp_path / "evidence"
    EvidenceStore(root).append(created_event())
    assert marker.read_bytes() == b"original"
    assert all(path.resolve().is_relative_to(root.resolve()) for path in root.rglob("*"))
