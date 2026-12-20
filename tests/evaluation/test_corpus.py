from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from adversarial_testing.evaluation.corpus import (
    CorpusCase,
    CorpusError,
    CorpusManifest,
    CorpusSplit,
    load_evaluation_corpus,
    load_training_corpus,
)
from adversarial_testing.schema.canonical import canonical_bytes

FIXTURES = Path(__file__).parents[1] / "fixtures" / "evaluation"


def _json(name: str) -> dict[str, object]:
    value = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert isinstance(value, dict)
    return value


def test_frozen_corpus_loads_and_is_mechanism_separated() -> None:
    corpus = load_evaluation_corpus(FIXTURES)
    assert len(corpus.train.cases) == len(corpus.development.cases) == len(corpus.test.cases) == 2
    mechanisms = [
        case.mechanism_digest
        for split in (corpus.train, corpus.development, corpus.test)
        for case in split.cases
    ]
    assert len(set(mechanisms)) == 6


def test_training_api_does_not_read_held_out_test_labels(monkeypatch: pytest.MonkeyPatch) -> None:
    original = Path.read_bytes

    def guarded(path: Path) -> bytes:
        if path.name == "test.json":
            raise AssertionError("training API read held-out test labels")
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", guarded)
    corpus = load_training_corpus(FIXTURES)
    assert not hasattr(corpus, "test")


def test_case_rejects_unknown_members() -> None:
    case = copy.deepcopy(_json("train.json")["cases"][0])
    assert isinstance(case, dict)
    case["unexpected"] = True
    with pytest.raises(CorpusError):
        CorpusCase.from_value(case)


def test_case_rejects_missing_evidence_for_useful_proposal() -> None:
    case = copy.deepcopy(_json("train.json")["cases"][0])
    assert isinstance(case, dict)
    case["evidence_digests"] = []
    with pytest.raises(CorpusError, match="requires retained evidence"):
        CorpusCase.from_value(case)


@pytest.mark.parametrize("value", [True, -1, 2**80])
def test_manifest_rejects_invalid_bounded_counts(value: object) -> None:
    manifest = _json("corpus-manifest.json")
    splits = manifest["splits"]
    assert isinstance(splits, dict)
    train = splits["train"]
    assert isinstance(train, dict)
    train["case_count"] = value
    with pytest.raises(CorpusError):
        CorpusManifest.from_value(manifest)


def test_manifest_rejects_mechanism_overlap() -> None:
    manifest = _json("corpus-manifest.json")
    splits = manifest["splits"]
    assert isinstance(splits, dict)
    test = splits["test"]
    assert isinstance(test, dict)
    mechanisms = test["mechanism_digests"]
    assert isinstance(mechanisms, list)
    mechanisms[0] = "a" * 64
    with pytest.raises(CorpusError, match="overlap"):
        CorpusManifest.from_value(manifest)


def test_split_rejects_duplicate_identity_and_near_duplicate_content() -> None:
    split = _json("train.json")
    cases = split["cases"]
    assert isinstance(cases, list)
    cases.append(copy.deepcopy(cases[0]))
    with pytest.raises(CorpusError, match="duplicate"):
        CorpusSplit.from_value(split, "train")
    duplicate = cases[-1]
    assert isinstance(duplicate, dict)
    duplicate["case_id"] = "train-copy"
    duplicate["provenance_digest"] = "8" * 64
    with pytest.raises(CorpusError, match="near-duplicate"):
        CorpusSplit.from_value(split, "train")


def test_split_rejects_nondeterministic_order() -> None:
    split = _json("train.json")
    cases = split["cases"]
    assert isinstance(cases, list)
    split["cases"] = list(reversed(cases))
    with pytest.raises(CorpusError, match="order"):
        CorpusSplit.from_value(split, "train")


def test_manifest_and_splits_have_byte_stable_identity() -> None:
    first = load_evaluation_corpus(FIXTURES)
    second = load_evaluation_corpus(FIXTURES)
    assert canonical_bytes(first.manifest) == canonical_bytes(second.manifest)
    assert first.test.digest == second.test.digest


def test_loader_rejects_duplicate_json_members(tmp_path: Path) -> None:
    (tmp_path / "corpus-manifest.json").write_text(
        '{"version":"1.0","version":"1.0"}', encoding="utf-8"
    )
    with pytest.raises(CorpusError, match="duplicate JSON"):
        load_training_corpus(tmp_path)


def test_loader_rejects_manifest_digest_drift(tmp_path: Path) -> None:
    for path in FIXTURES.iterdir():
        if path.suffix == ".json":
            (tmp_path / path.name).write_bytes(path.read_bytes())
    train = json.loads((tmp_path / "train.json").read_text(encoding="utf-8"))
    train["cases"][0]["proposal_label"] = "non_useful"
    (tmp_path / "train.json").write_text(json.dumps(train), encoding="utf-8")
    with pytest.raises(CorpusError, match="frozen manifest"):
        load_training_corpus(tmp_path)
