"""Evidence store tests: real persisted files, append-only invariants, path confinement.

Every assertion is about bytes that actually landed in a temporary root. Tampering is done by
rewriting those bytes the way an attacker would and then reopening the store, so the tests cover
what a restart really verifies rather than what an in-memory object happens to remember.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import adversarial_testing.evidence.store as evidence_store
from adversarial_testing.evidence import (
    MANIFEST_NAME,
    MEDIA_TYPE,
    RECORDS_DIR_NAME,
    EvidenceConflictError,
    EvidenceError,
    EvidenceStore,
    UnsafeEvidencePathError,
)

CAMPAIGN = "camp-1"
CAMPAIGN_B = "camp-2"
DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
DIGEST_C = "c" * 64
PLAN = "d" * 64
CASE = "e" * 64


def created(sequence: int = 0, campaign_id: str = CAMPAIGN) -> dict[str, Any]:
    return {
        "sequence": sequence,
        "campaign_id": campaign_id,
        "event_kind": "campaign_created",
        "case_digest": None,
        "payload": {
            "campaign_digest": DIGEST_A,
            "selection_digest": DIGEST_B,
            "adapter_digest": DIGEST_C,
            "plan_digest": PLAN,
            "cases_selected": 1,
        },
    }


def validated(sequence: int = 1, campaign_id: str = CAMPAIGN) -> dict[str, Any]:
    return {
        "sequence": sequence,
        "campaign_id": campaign_id,
        "event_kind": "campaign_validated",
        "case_digest": None,
        "payload": {"plan_digest": PLAN, "cases_admitted": 1},
    }


def started(sequence: int = 2, campaign_id: str = CAMPAIGN) -> dict[str, Any]:
    return {
        "sequence": sequence,
        "campaign_id": campaign_id,
        "event_kind": "campaign_started",
        "case_digest": None,
        "payload": {"plan_digest": PLAN, "cases_admitted": 1, "cases_skipped": 0},
    }


def case_started(sequence: int = 3, campaign_id: str = CAMPAIGN) -> dict[str, Any]:
    return {
        "sequence": sequence,
        "campaign_id": campaign_id,
        "event_kind": "case_started",
        "case_digest": CASE,
        "payload": {"ordinal": 1},
    }


def case_finished(sequence: int = 4, campaign_id: str = CAMPAIGN) -> dict[str, Any]:
    return {
        "sequence": sequence,
        "campaign_id": campaign_id,
        "event_kind": "case_finished",
        "case_digest": CASE,
        "payload": {
            "disposition": "executed",
            "outcome": "pass",
            "reason": "none",
            "steps": 2,
            "artifact_bytes": 7,
        },
    }


def stopping(sequence: int = 5, campaign_id: str = CAMPAIGN) -> dict[str, Any]:
    return {
        "sequence": sequence,
        "campaign_id": campaign_id,
        "event_kind": "campaign_stopping",
        "case_digest": None,
        "payload": {"stop_reason": "work_complete"},
    }


def completed(sequence: int = 6, campaign_id: str = CAMPAIGN) -> dict[str, Any]:
    return {
        "sequence": sequence,
        "campaign_id": campaign_id,
        "event_kind": "campaign_completed",
        "case_digest": None,
        "payload": {"stop_reason": "work_complete", "disposition": "completed"},
    }


def full_stream(campaign_id: str = CAMPAIGN) -> list[dict[str, Any]]:
    return [
        created(0, campaign_id),
        validated(1, campaign_id),
        started(2, campaign_id),
        case_started(3, campaign_id),
        case_finished(4, campaign_id),
        stopping(5, campaign_id),
        completed(6, campaign_id),
    ]


def record_path(root: Path, campaign_id: str = CAMPAIGN, sequence: int = 0) -> Path:
    key = hashlib.sha256(campaign_id.encode("utf-8")).hexdigest()
    return root / RECORDS_DIR_NAME / key / f"{sequence:012d}.json"


def manifest_lines(root: Path) -> list[bytes]:
    raw = (root / MANIFEST_NAME).read_bytes()
    assert raw.endswith(b"\n"), "a well-formed manifest always ends with a newline"
    return raw[:-1].split(b"\n")


def write_manifest(root: Path, lines: list[bytes]) -> None:
    (root / MANIFEST_NAME).write_bytes(b"".join(line + b"\n" for line in lines))


def canonical_line(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def rewrite_manifest(root: Path, transform: Callable[[dict[str, Any]], dict[str, Any]]) -> None:
    """Rewrite every manifest line through ``transform``, keeping each line canonical."""
    entries = [json.loads(line.decode("utf-8")) for line in manifest_lines(root)]
    write_manifest(root, [canonical_line(transform(entry)) for entry in entries])


def seal_record(root: Path, sequence: int = 0, campaign_id: str = CAMPAIGN) -> None:
    """Rewrite one record file so its bytes, byte count, and digest stay mutually consistent."""
    target = record_path(root, campaign_id, sequence)
    data = target.read_bytes()
    rewrite_manifest(
        root,
        lambda entry: (
            {**entry, "bytes": len(data), "digest": hashlib.sha256(data).hexdigest()}
            if entry["path"] == target.relative_to(root).as_posix()
            else entry
        ),
    )


def snapshot(tree: Path) -> dict[str, tuple[int, str, int]]:
    """Map every path beneath ``tree`` to its kind, content digest, and modification time."""
    seen: dict[str, tuple[int, str, int]] = {}
    for path in sorted(tree.rglob("*")):
        stat = path.lstat()
        if path.is_symlink():
            kind, content = -1, str(path.readlink())
        elif path.is_file():
            kind, content = 0, hashlib.sha256(path.read_bytes()).hexdigest()
        else:
            kind, content = 2, ""
        seen[path.relative_to(tree).as_posix()] = (kind, content, stat.st_mtime_ns)
    return seen


def make_symlink(target: Path, link: Path, *, directory: bool = False) -> None:
    """Create a symlink, skipping only where the platform or privileges make one impossible."""
    try:
        if directory:
            link.symlink_to(target, target_is_directory=True)
        else:
            link.symlink_to(target)
    except (OSError, NotImplementedError) as error:  # pragma: no cover - platform dependent
        pytest.skip(f"this platform cannot create the symlink this test needs: {error}")


# -- normal append ----------------------------------------------------------


def test_append_writes_content_addressed_record_and_manifest(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    stored = store.append(created())

    assert store.root == root.resolve()
    assert len(store) == 1
    assert record_path(root).is_file()
    data = record_path(root).read_bytes()

    assert stored.relative_path == record_path(root).relative_to(root).as_posix()
    assert stored.byte_count == len(data)
    assert stored.media_type == MEDIA_TYPE
    assert stored.digest == hashlib.sha256(data).hexdigest()
    assert stored.sequence == 0
    assert store.evidence_digests() == (stored.digest,)

    lines = manifest_lines(root)
    assert len(lines) == 1
    entry = json.loads(lines[0].decode("utf-8"))
    assert entry == {
        "path": stored.relative_path,
        "bytes": len(data),
        "media_type": MEDIA_TYPE,
        "digest": stored.digest,
        "sequence": 0,
        "chain_predecessor": stored.chain_predecessor,
    }
    assert lines[0] == canonical_line(entry)

    envelope = json.loads(data.decode("utf-8"))
    assert set(envelope) == {"chain_predecessor", "record"}
    assert envelope["record"] == created()
    assert envelope["chain_predecessor"] == stored.chain_predecessor


def test_record_bytes_are_canonical(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    data = record_path(root).read_bytes()
    envelope = json.loads(data.decode("utf-8"))
    assert data == json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
    assert not list(root.rglob("*.unfinalized"))
    assert not list(root.rglob(".tmp-*"))


def test_chain_links_each_record_to_its_predecessor(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for event in full_stream():
        store.append(event)
    records = store.records()
    assert len(records) == 7
    head = hashlib.sha256(b"ats-evidence-chain-v1\x00").hexdigest()
    for record in records:
        assert record.chain_predecessor == head
        data = record_path(root, record.campaign_id, record.sequence).read_bytes()
        head = hashlib.sha256(bytes.fromhex(head) + data).hexdigest()
    assert store.chain_head() == head
    assert records[0].chain_predecessor != records[1].chain_predecessor


def test_manifest_is_deterministic_for_the_same_appends(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    for root in (first, second):
        store = EvidenceStore(root)
        for event in full_stream():
            store.append(event)
    assert len(manifest_lines(first)) == len(manifest_lines(second)) == 7
    assert (first / MANIFEST_NAME).read_bytes() == (second / MANIFEST_NAME).read_bytes()


def test_two_campaigns_are_retained_independently(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for campaign_id in (CAMPAIGN, CAMPAIGN_B):
        for event in full_stream(campaign_id):
            store.append(event)
    assert len(store) == 14
    assert store.next_sequence(CAMPAIGN) == 7
    assert store.next_sequence(CAMPAIGN_B) == 7
    assert store.next_sequence("camp-3") == 0
    assert record_path(root, CAMPAIGN_B, 6).is_file()
    assert store.verify() == 14


# -- same-root restart ------------------------------------------------------


def test_restart_loads_and_validates_persisted_evidence(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for event in full_stream():
        store.append(event)
    expected = [(record.digest, record.sequence) for record in store.records()]

    reopened = EvidenceStore(root)
    assert len(reopened) == 7
    assert [(record.digest, record.sequence) for record in reopened.records()] == expected
    assert reopened.chain_head() == store.chain_head()
    assert reopened.next_sequence(CAMPAIGN) == 7
    assert reopened.read_event_stream(CAMPAIGN)[0]["event_kind"] == "campaign_created"


def test_restart_after_every_single_append(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    for index, event in enumerate(full_stream(), start=1):
        store = EvidenceStore(root)
        assert len(store) == index - 1
        store.append(event)
    reopened = EvidenceStore(root)
    assert [record.sequence for record in reopened.records()] == list(range(7))


def test_append_after_restart_continues_the_chain(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    head = store.chain_head()

    reopened = EvidenceStore(root)
    assert reopened.chain_head() == head
    second = reopened.append(validated())
    envelope = json.loads(record_path(root, sequence=1).read_bytes())
    assert envelope["chain_predecessor"] == head
    assert second.chain_predecessor == head
    assert len(EvidenceStore(root)) == 2


# -- rejected appends -------------------------------------------------------


@pytest.mark.parametrize(
    "campaign_id",
    [
        "..",
        "../escape",
        "a/b",
        "/abs",
        ".hidden",
        "-leading",
        "back\\slash",
        "nul\x00byte",
        "",
        "x" * 129,
    ],
)
def test_rejects_unsafe_campaign_identifier(tmp_path: Path, campaign_id: str) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    with pytest.raises(UnsafeEvidencePathError, match="campaign_id"):
        store.append({**created(), "campaign_id": campaign_id})
    assert not record_path(root).exists()
    assert not any((root / RECORDS_DIR_NAME).iterdir())
    assert not (root / MANIFEST_NAME).exists()


def test_rejects_missing_unknown_and_non_mapping_records(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "evidence")
    missing = {key: value for key, value in created().items() if key != "payload"}
    with pytest.raises(EvidenceError, match="missing members"):
        store.append(missing)
    with pytest.raises(EvidenceError, match="unknown members"):
        store.append({**created(), "digest": "0" * 64})
    with pytest.raises(EvidenceError, match="must be a mapping"):
        store.append("not-a-record")  # type: ignore[arg-type]
    assert len(store) == 0


def test_rejects_events_the_core_validator_refuses(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "evidence")
    with pytest.raises(EvidenceError, match="valid ATS Core v1 event"):
        store.append({**created(), "event_kind": "not_a_real_kind"})
    with pytest.raises(EvidenceError, match="valid ATS Core v1 event"):
        store.append({**created(), "payload": "not-an-object"})
    with pytest.raises(UnsafeEvidencePathError, match="campaign_id"):
        store.append({**created(), "campaign_id": "not a valid identifier!!"})
    with pytest.raises(EvidenceError, match="valid ATS Core v1 event"):
        store.append({**created(), "case_digest": "zz" + "0" * 62})
    with pytest.raises(EvidenceError, match="valid ATS Core v1 event"):
        store.append({**created(), "case_digest": "A" * 64})
    assert len(store) == 0


@pytest.mark.parametrize("sequence", ["0", 1.0, True, None, -1, 2**64])
def test_rejects_sequences_that_are_not_uint64(tmp_path: Path, sequence: object) -> None:
    store = EvidenceStore(tmp_path / "evidence")
    with pytest.raises(EvidenceError):
        store.append({**created(), "sequence": sequence})  # type: ignore[dict-item]
    assert len(store) == 0


def test_rejects_non_monotonic_sequence(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    with pytest.raises(EvidenceConflictError, match="non-monotonic"):
        store.append(validated(1))
    store.append(created(0))
    with pytest.raises(EvidenceConflictError, match="non-monotonic"):
        store.append(validated(2))
    with pytest.raises(EvidenceConflictError, match="non-monotonic"):
        store.append(validated(0))
    assert len(store) == 1
    assert len(manifest_lines(root)) == 1
    assert not record_path(root, sequence=1).exists()


def test_rejects_duplicate_identity(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created(0))
    replayed = {**created(1), "payload": {**created(1)["payload"], "cases_selected": 2}}
    with pytest.raises(EvidenceConflictError, match="duplicate evidence identity"):
        store.append(replayed)
    assert len(store) == 1
    assert len(manifest_lines(root)) == 1


def test_rejects_replaying_identical_event_bytes(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "evidence")
    store.append(created(0))
    with pytest.raises(EvidenceConflictError, match="duplicate evidence identity"):
        store.append(created(1))
    assert len(store) == 1


def test_rejects_reusing_an_occupied_location(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created(0))
    planted = record_path(root, sequence=1)
    planted.parent.mkdir(parents=True, exist_ok=True)
    planted.write_bytes(b'{"planted": true}')
    with pytest.raises(EvidenceConflictError, match="refusing to overwrite"):
        store.append(validated(1))
    assert planted.read_bytes() == b'{"planted": true}'
    assert len(manifest_lines(root)) == 1


# -- tampering with persisted bytes -----------------------------------------


def test_rejects_a_missing_record(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for event in full_stream():
        store.append(event)
    record_path(root).unlink()
    with pytest.raises(EvidenceError, match="names a missing record"):
        EvidenceStore(root)


def test_rejects_a_deleted_manifest_over_retained_records(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    (root / MANIFEST_NAME).unlink()
    with pytest.raises(EvidenceError, match="not listed"):
        EvidenceStore(root)


def test_rejects_a_truncated_record(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for event in full_stream():
        store.append(event)
    target = record_path(root)
    data = target.read_bytes()
    target.write_bytes(data[: len(data) - 12])
    with pytest.raises(EvidenceError, match=rf"holds {len(data) - 12} bytes"):
        EvidenceStore(root)


def test_rejects_a_truncated_manifest(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for event in full_stream():
        store.append(event)
    manifest = root / MANIFEST_NAME
    manifest.write_bytes(manifest.read_bytes()[:-30])
    with pytest.raises(EvidenceError, match="is truncated"):
        EvidenceStore(root)


def test_rejects_a_dropped_manifest_line(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for event in full_stream():
        store.append(event)
    write_manifest(root, manifest_lines(root)[:-1])
    with pytest.raises(EvidenceError, match="not listed"):
        EvidenceStore(root)


def test_rejects_a_mutated_record(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for event in full_stream():
        store.append(event)
    target = record_path(root, sequence=3)
    data = target.read_bytes()
    assert b'"ordinal":1' in data
    target.write_bytes(data.replace(b'"ordinal":1', b'"ordinal":9'))
    with pytest.raises(EvidenceError, match="digest does not match"):
        EvidenceStore(root)


def test_rejects_a_consistently_rewritten_record(tmp_path: Path) -> None:
    """A rewrite that fixes up its own byte count and digest still breaks the chain."""
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for event in full_stream():
        store.append(event)
    target = record_path(root, sequence=3)
    data = target.read_bytes()
    target.write_bytes(data.replace(b'"ordinal":1', b'"ordinal":9'))
    seal_record(root, sequence=3)
    with pytest.raises(EvidenceError, match="chains from"):
        EvidenceStore(root)


def test_rejects_a_rewritten_record_digest(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    rewrite_manifest(root, lambda entry: {**entry, "digest": "0" * 64})
    with pytest.raises(EvidenceError, match="digest does not match"):
        EvidenceStore(root)


def test_rejects_a_noncanonical_record(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    target = record_path(root)
    envelope = json.loads(target.read_bytes())
    target.write_bytes(json.dumps(envelope, separators=(", ", ": ")).encode())
    seal_record(root)
    with pytest.raises(EvidenceError, match="is not canonical bytes"):
        EvidenceStore(root)


def test_rejects_a_malformed_record(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    target = record_path(root)
    broken = b'{"chain_predecessor": "' + store.records()[0].chain_predecessor.encode() + b'"'
    target.write_bytes(broken)
    seal_record(root)
    with pytest.raises(EvidenceError, match="malformed JSON"):
        EvidenceStore(root)


def test_rejects_a_record_that_is_not_an_object(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    target = record_path(root)
    target.write_bytes(b"[1, 2, 3]")
    seal_record(root)
    with pytest.raises(EvidenceError, match="not a JSON object"):
        EvidenceStore(root)


def test_rejects_a_noncanonical_manifest_line(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    entry = json.loads(manifest_lines(root)[0])
    write_manifest(root, [json.dumps(entry, separators=(", ", ": ")).encode()])
    with pytest.raises(EvidenceError, match="is not canonical"):
        EvidenceStore(root)


def test_rejects_a_malformed_manifest_line(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    write_manifest(root, [b'{"path": '])
    with pytest.raises(EvidenceError, match="malformed JSON"):
        EvidenceStore(root)


def test_rejects_a_manifest_line_that_is_not_an_object(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    write_manifest(root, [b"[1, 2, 3]"])
    with pytest.raises(EvidenceError, match="not a JSON object"):
        EvidenceStore(root)


def test_rejects_extra_and_missing_manifest_members(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    rewrite_manifest(root, lambda entry: {**entry, "extra": 1})
    with pytest.raises(EvidenceError, match="must hold exactly"):
        EvidenceStore(root)

    other = tmp_path / "other"
    EvidenceStore(other).append(created())
    rewrite_manifest(
        other, lambda entry: {k: v for k, v in entry.items() if k != "media_type"}
    )
    with pytest.raises(EvidenceError, match="must hold exactly"):
        EvidenceStore(other)


def test_rejects_a_rewritten_media_type(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    rewrite_manifest(root, lambda entry: {**entry, "media_type": "text/plain"})
    with pytest.raises(EvidenceError, match="media type"):
        EvidenceStore(root)


def test_rejects_a_rewritten_byte_count(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    rewrite_manifest(root, lambda entry: {**entry, "bytes": entry["bytes"] + 1})
    with pytest.raises(EvidenceError, match="holds 553 bytes"):
        EvidenceStore(root)


def test_rejects_reordering_manifest_lines(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for event in full_stream():
        store.append(event)
    lines = manifest_lines(root)
    swapped = list(lines)
    swapped[0], swapped[1] = swapped[1], swapped[0]
    write_manifest(root, swapped)
    with pytest.raises(EvidenceError, match="chains from|non-monotonic"):
        EvidenceStore(root)


def test_rejects_swapping_record_files(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for event in full_stream():
        store.append(event)
    first, second = record_path(root, sequence=1), record_path(root, sequence=2)
    payload_first, payload_second = first.read_bytes(), second.read_bytes()
    first.write_bytes(payload_second)
    second.write_bytes(payload_first)
    with pytest.raises(EvidenceError, match="digest does not match|holds .* bytes"):
        EvidenceStore(root)


def test_rejects_consistently_swapping_record_files(tmp_path: Path) -> None:
    """Swapping two records and resealing both still breaks the chain."""
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for event in full_stream():
        store.append(event)
    first, second = record_path(root, sequence=1), record_path(root, sequence=2)
    payload_first, payload_second = first.read_bytes(), second.read_bytes()
    first.write_bytes(payload_second)
    second.write_bytes(payload_first)
    seal_record(root, sequence=1)
    seal_record(root, sequence=2)
    with pytest.raises(EvidenceError, match="chains from"):
        EvidenceStore(root)


def test_rejects_a_transplanted_record(tmp_path: Path) -> None:
    source = tmp_path / "source"
    store = EvidenceStore(source)
    for event in full_stream("camp-9"):
        store.append(event)
    destination = tmp_path / "destination"
    other = EvidenceStore(destination)
    for event in full_stream():
        other.append(event)
    shutil.copyfile(
        record_path(source, "camp-9", sequence=4), record_path(destination, sequence=4)
    )
    with pytest.raises(EvidenceError, match="digest does not match|does not match its location"):
        EvidenceStore(destination)


def test_rejects_a_duplicate_record_on_disk(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created(0))
    store.append(validated(1))
    lines = manifest_lines(root)
    write_manifest(root, [lines[0], lines[0]])
    with pytest.raises(EvidenceError, match="digest conflict|duplicate evidence identity"):
        EvidenceStore(root)


def test_rejects_an_orphan_record_file(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    record_path(root, sequence=99).write_bytes(b"{}")
    with pytest.raises(EvidenceError, match="not listed"):
        EvidenceStore(root)


def test_rejects_an_unexpected_root_entry(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    (root / "secrets.txt").write_text("leaked")
    with pytest.raises(UnsafeEvidencePathError, match="does not own"):
        EvidenceStore(root)


def test_rejects_a_non_directory_beneath_records(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    (root / RECORDS_DIR_NAME / "stray").write_text("x")
    with pytest.raises(UnsafeEvidencePathError, match="not a campaign directory"):
        EvidenceStore(root)


# -- traversal and symlink confinement --------------------------------------


@pytest.mark.parametrize(
    "declared",
    [
        f"{RECORDS_DIR_NAME}/../../outside/000000000000.json",
        f"{RECORDS_DIR_NAME}/camp-1/../../../../outside.json",
        f"{RECORDS_DIR_NAME}/..%2f/000000000000.json",
        f"/etc/{RECORDS_DIR_NAME}/camp-1/000000000000.json",
        f"{RECORDS_DIR_NAME}/camp-1/000000000000.json/../../x",
        f"{RECORDS_DIR_NAME}/camp-1/..",
        f"{RECORDS_DIR_NAME}\\camp-1\\000000000000.json",
        "",
        f"{RECORDS_DIR_NAME}/camp-1/00000000000.json",
    ],
)
def test_rejects_traversal_in_a_manifest_path(tmp_path: Path, declared: str) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    rewrite_manifest(root, lambda entry: {**entry, "path": declared})
    with pytest.raises(UnsafeEvidencePathError, match="not a retained location"):
        EvidenceStore(root)


def test_rejects_a_symlinked_records_directory(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "evidence"
    root.mkdir()
    make_symlink(outside, root / RECORDS_DIR_NAME, directory=True)
    with pytest.raises(UnsafeEvidencePathError, match="must be a real directory"):
        EvidenceStore(root)
    assert list(outside.iterdir()) == []


def test_rejects_a_symlinked_campaign_directory(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    campaign_key = hashlib.sha256(CAMPAIGN.encode("utf-8")).hexdigest()
    make_symlink(outside, root / RECORDS_DIR_NAME / campaign_key, directory=True)
    with pytest.raises(UnsafeEvidencePathError, match="symlink"):
        store.append(created())
    assert list(outside.iterdir()) == []


def test_rejects_a_symlinked_record_file(tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text("do not overwrite me")
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    target = record_path(root)
    target.parent.mkdir(parents=True)
    make_symlink(outside, target)
    with pytest.raises(UnsafeEvidencePathError, match="symlink"):
        store.append(created())
    assert outside.read_text() == "do not overwrite me"
    assert not (root / MANIFEST_NAME).exists() or manifest_lines(root) == []


def test_rejects_a_symlinked_manifest(tmp_path: Path) -> None:
    outside = tmp_path / "outside.jsonl"
    outside.write_text("")
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    manifest = root / MANIFEST_NAME
    manifest.unlink()
    make_symlink(outside, manifest)
    with pytest.raises(UnsafeEvidencePathError, match="must not be a symlink"):
        EvidenceStore(root)
    assert outside.read_text() == ""


def test_rejects_a_symlinked_root(tmp_path: Path) -> None:
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    make_symlink(real, link, directory=True)
    with pytest.raises(UnsafeEvidencePathError, match="must not be a symlink"):
        EvidenceStore(link)


def test_rejects_a_symlinked_record_declared_by_the_manifest(tmp_path: Path) -> None:
    outside = tmp_path / "outside.json"
    outside.write_text('{"chain_predecessor": "' + "0" * 64 + '", "record": {}}')
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    store.append(created())
    target = record_path(root)
    target.unlink()
    make_symlink(outside, target)
    with pytest.raises(UnsafeEvidencePathError, match="symlink"):
        EvidenceStore(root)
    assert outside.read_text().startswith('{"chain_predecessor"')


# -- root handling ----------------------------------------------------------


def test_rejects_unusable_roots(tmp_path: Path) -> None:
    with pytest.raises(UnsafeEvidencePathError, match="text, not bytes"):
        EvidenceStore(b"/tmp/bytes-root")  # type: ignore[arg-type]
    with pytest.raises(UnsafeEvidencePathError, match="path or string"):
        EvidenceStore(42)  # type: ignore[arg-type]
    with pytest.raises(UnsafeEvidencePathError, match="filesystem root"):
        EvidenceStore(os.sep)
    with pytest.raises(UnsafeEvidencePathError, match="filesystem root"):
        EvidenceStore(Path.cwd().anchor)
    assert not (tmp_path / "bytes-root").exists()


def test_accepts_a_relative_root_and_keeps_it_confined(tmp_path: Path) -> None:
    previous = Path.cwd()
    (tmp_path / "workspace").mkdir()
    os.chdir(tmp_path / "workspace")
    try:
        store = EvidenceStore(Path("relative-root"))
        store.append(created())
        assert store.root == (tmp_path / "workspace" / "relative-root").resolve()
        assert len(EvidenceStore("relative-root")) == 1
    finally:
        os.chdir(previous)


# -- nothing outside the root is touched ------------------------------------


def test_no_writes_outside_the_root(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("original")
    (outside / "nested").mkdir()
    (outside / "nested" / "keep.bin").write_bytes(b"\x00\x01\x02")
    before = snapshot(outside)

    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    for campaign_id in (CAMPAIGN, CAMPAIGN_B):
        for event in full_stream(campaign_id):
            store.append(event)
    store.verify()
    EvidenceStore(root).verify()

    assert snapshot(outside) == before
    assert (outside / "keep.txt").read_text() == "original"
    assert not (tmp_path / RECORDS_DIR_NAME).exists()
    assert not (tmp_path / MANIFEST_NAME).exists()
    assert not (tmp_path / "evidence.json").exists()
    for path in root.rglob("*"):
        assert path.resolve().is_relative_to(root.resolve())


def test_symlink_escape_leaves_the_target_untouched(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    victim = outside / "victim.json"
    victim.write_text('{"chain_predecessor": "' + "0" * 64 + '", "record": {}}')
    before = snapshot(outside)

    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    target = record_path(root)
    target.parent.mkdir(parents=True)
    make_symlink(victim, target)
    with pytest.raises(UnsafeEvidencePathError, match="symlink"):
        store.append(created())

    assert snapshot(outside) == before
    assert victim.is_symlink() or victim.read_bytes()


def test_manifest_append_retries_short_os_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_write = os.write

    def short_write(descriptor: int, data: bytes) -> int:
        return real_write(descriptor, data[: max(1, min(3, len(data)))])

    monkeypatch.setattr(os, "write", short_write)
    root = tmp_path / "evidence"
    EvidenceStore(root).append(created())

    assert len(EvidenceStore(root)) == 1


def test_rejects_oversized_manifest_before_reading_it(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    root.mkdir()
    (root / MANIFEST_NAME).write_bytes(b"x" * (evidence_store.MAX_MANIFEST_BYTES + 1))

    with pytest.raises(EvidenceError, match="manifest.jsonl is .* above"):
        EvidenceStore(root)


def test_rejects_oversized_record_before_reading_it(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    store = EvidenceStore(root)
    retained = store.append(created())
    path = root / retained.relative_path
    with path.open("ab") as stream:
        stream.truncate(evidence_store.MAX_RECORD_BYTES + 1)

    with pytest.raises(EvidenceError, match="record .* is .* above"):
        EvidenceStore(root)


def test_campaign_ids_map_to_distinct_portable_storage_keys(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path / "evidence")
    identifiers = ("valid:kernel-id", "campaign", "campaign.", "Camp", "camp")

    retained = [store.append(created(campaign_id=value)) for value in identifiers]

    assert len({record.relative_path for record in retained}) == len(identifiers)
    assert all(":" not in record.relative_path for record in retained)
    assert len(EvidenceStore(store.root)) == len(identifiers)
