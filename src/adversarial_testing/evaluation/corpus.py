"""Closed, bounded and mechanism-separated evaluation corpus loading."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Final

from adversarial_testing.campaign.models import require_digest, require_identifier
from adversarial_testing.model.contracts import CritiqueVerdict
from adversarial_testing.schema.canonical import canonical_bytes, canonical_digest

CORPUS_VERSION: Final[str] = "1.0"
MAX_CORPUS_BYTES: Final[int] = 1_000_000
MAX_CASES: Final[int] = 256
MAX_EVIDENCE_DIGESTS: Final[int] = 64
SPLIT_NAMES: Final[tuple[str, ...]] = ("train", "development", "test")


class CorpusError(ValueError):
    """A corpus document is malformed, unsafe, or leaks across splits."""


class ProposalLabel(str, Enum):
    USEFUL = "useful"
    NON_USEFUL = "non_useful"


def _closed(value: object, members: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != members:
        raise CorpusError(f"{label} must contain exactly {sorted(members)}")
    return value


def _positive_int(value: object, label: str, maximum: int = MAX_CASES) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum:
        raise CorpusError(f"{label} must be an integer in 1..{maximum}")
    return value


def _digest(value: object, label: str) -> str:
    try:
        require_digest(value, label)
    except (TypeError, ValueError) as exc:
        raise CorpusError(str(exc)) from exc
    assert isinstance(value, str)
    return value


def _identifier(value: object, label: str) -> str:
    try:
        require_identifier(value, label)
    except (TypeError, ValueError) as exc:
        raise CorpusError(str(exc)) from exc
    assert isinstance(value, str)
    return value


def _digests(value: object, label: str, *, allow_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or len(value) > MAX_EVIDENCE_DIGESTS:
        raise CorpusError(f"{label} must be a bounded array")
    if not value and not allow_empty:
        raise CorpusError(f"{label} must not be empty")
    result = tuple(_digest(item, label) for item in value)
    if len(set(result)) != len(result):
        raise CorpusError(f"{label} contains duplicates")
    return result


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CorpusError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def _read_json(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise CorpusError(f"corpus document is not a regular file: {path.name}")
    data = path.read_bytes()
    if len(data) > MAX_CORPUS_BYTES:
        raise CorpusError("corpus document exceeds its byte bound")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CorpusError("corpus document is not strict UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise CorpusError("corpus document must be an object")
    try:
        canonical_bytes(value)
    except (TypeError, ValueError) as exc:
        raise CorpusError("corpus document is not canonicalizable JSON") from exc
    return value


@dataclass(frozen=True, slots=True)
class CorpusCase:
    case_id: str
    mechanism_digest: str
    seeded_defect_digest: str
    proposal_digest: str
    proposal_label: ProposalLabel
    critique_verdict: CritiqueVerdict
    evidence_digests: tuple[str, ...]
    human_review_expected: bool
    provenance_digest: str

    @classmethod
    def from_value(cls, value: object) -> CorpusCase:
        item = _closed(
            value,
            {
                "case_id",
                "mechanism_digest",
                "seeded_defect_digest",
                "proposal_digest",
                "proposal_label",
                "critique_verdict",
                "evidence_digests",
                "human_review_expected",
                "provenance_digest",
            },
            "corpus case",
        )
        try:
            label = ProposalLabel(item["proposal_label"])
            verdict = CritiqueVerdict(item["critique_verdict"])
        except (TypeError, ValueError) as exc:
            raise CorpusError("corpus case contains an unknown label") from exc
        review = item["human_review_expected"]
        if not isinstance(review, bool):
            raise CorpusError("human_review_expected must be boolean")
        evidence = _digests(item["evidence_digests"], "evidence_digests", allow_empty=True)
        if label is ProposalLabel.USEFUL and not evidence:
            raise CorpusError("a useful proposal requires retained evidence")
        return cls(
            _identifier(item["case_id"], "case_id"),
            _digest(item["mechanism_digest"], "mechanism_digest"),
            _digest(item["seeded_defect_digest"], "seeded_defect_digest"),
            _digest(item["proposal_digest"], "proposal_digest"),
            label,
            verdict,
            evidence,
            review,
            _digest(item["provenance_digest"], "provenance_digest"),
        )

    def to_canonical(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "mechanism_digest": self.mechanism_digest,
            "seeded_defect_digest": self.seeded_defect_digest,
            "proposal_digest": self.proposal_digest,
            "proposal_label": self.proposal_label.value,
            "critique_verdict": self.critique_verdict.value,
            "evidence_digests": list(self.evidence_digests),
            "human_review_expected": self.human_review_expected,
            "provenance_digest": self.provenance_digest,
        }

    @property
    def semantic_digest(self) -> str:
        value = self.to_canonical()
        value.pop("case_id")
        value.pop("provenance_digest")
        return canonical_digest(value)


@dataclass(frozen=True, slots=True)
class CorpusSplit:
    name: str
    cases: tuple[CorpusCase, ...]

    @classmethod
    def from_value(cls, value: object, expected_name: str) -> CorpusSplit:
        item = _closed(value, {"version", "split", "cases"}, "corpus split")
        if item["version"] != CORPUS_VERSION or item["split"] != expected_name:
            raise CorpusError("corpus split identity differs")
        raw_cases = item["cases"]
        if not isinstance(raw_cases, list) or not 1 <= len(raw_cases) <= MAX_CASES:
            raise CorpusError("corpus split cases are unbounded or empty")
        cases = tuple(CorpusCase.from_value(case) for case in raw_cases)
        ids = [case.case_id for case in cases]
        semantic = [case.semantic_digest for case in cases]
        if len(set(ids)) != len(ids) or len(set(semantic)) != len(semantic):
            raise CorpusError("corpus split contains duplicate or near-duplicate cases")
        if tuple(ids) != tuple(sorted(ids)):
            raise CorpusError("corpus split cases must use deterministic case_id order")
        return cls(expected_name, cases)

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": CORPUS_VERSION,
            "split": self.name,
            "cases": [case.to_canonical() for case in self.cases],
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


@dataclass(frozen=True, slots=True)
class SplitMetadata:
    digest: str
    case_count: int
    mechanism_digests: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class CorpusManifest:
    corpus_id: str
    contract_digest: str
    splits: tuple[tuple[str, SplitMetadata], ...]

    @classmethod
    def from_value(cls, value: object) -> CorpusManifest:
        item = _closed(value, {"version", "corpus_id", "contract_digest", "splits"}, "manifest")
        if item["version"] != CORPUS_VERSION:
            raise CorpusError("unsupported corpus version")
        raw_splits = _closed(item["splits"], set(SPLIT_NAMES), "manifest splits")
        splits: list[tuple[str, SplitMetadata]] = []
        all_mechanisms: list[str] = []
        for name in SPLIT_NAMES:
            raw = _closed(
                raw_splits[name], {"digest", "case_count", "mechanism_digests"}, f"{name} metadata"
            )
            mechanisms = _digests(raw["mechanism_digests"], f"{name} mechanism_digests")
            if tuple(sorted(mechanisms)) != mechanisms:
                raise CorpusError("manifest mechanisms must be deterministically ordered")
            splits.append(
                (
                    name,
                    SplitMetadata(
                        _digest(raw["digest"], f"{name} digest"),
                        _positive_int(raw["case_count"], f"{name} case_count"),
                        mechanisms,
                    ),
                )
            )
            all_mechanisms.extend(mechanisms)
        if len(set(all_mechanisms)) != len(all_mechanisms):
            raise CorpusError("defect mechanisms overlap across corpus splits")
        return cls(
            _identifier(item["corpus_id"], "corpus_id"),
            _digest(item["contract_digest"], "contract_digest"),
            tuple(splits),
        )

    def metadata(self, name: str) -> SplitMetadata:
        return dict(self.splits)[name]

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": CORPUS_VERSION,
            "corpus_id": self.corpus_id,
            "contract_digest": self.contract_digest,
            "splits": {
                name: {
                    "digest": metadata.digest,
                    "case_count": metadata.case_count,
                    "mechanism_digests": list(metadata.mechanism_digests),
                }
                for name, metadata in self.splits
            },
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


@dataclass(frozen=True, slots=True)
class TrainingCorpus:
    manifest: CorpusManifest
    train: CorpusSplit
    development: CorpusSplit


@dataclass(frozen=True, slots=True)
class EvaluationCorpus:
    manifest: CorpusManifest
    train: CorpusSplit
    development: CorpusSplit
    test: CorpusSplit


def _load_manifest(root: Path) -> CorpusManifest:
    return CorpusManifest.from_value(_read_json(root / "corpus-manifest.json"))


def _load_split(root: Path, manifest: CorpusManifest, name: str) -> CorpusSplit:
    split = CorpusSplit.from_value(_read_json(root / f"{name}.json"), name)
    metadata = manifest.metadata(name)
    if split.digest != metadata.digest or len(split.cases) != metadata.case_count:
        raise CorpusError(f"{name} split differs from its frozen manifest")
    mechanisms = tuple(sorted({case.mechanism_digest for case in split.cases}))
    if mechanisms != metadata.mechanism_digests:
        raise CorpusError(f"{name} mechanism inventory differs from its manifest")
    return split


def _reject_cross_split_duplicates(splits: tuple[CorpusSplit, ...]) -> None:
    ids: set[str] = set()
    semantic: set[str] = set()
    for split in splits:
        for case in split.cases:
            if case.case_id in ids or case.semantic_digest in semantic:
                raise CorpusError("case identity or canonical content leaks across splits")
            ids.add(case.case_id)
            semantic.add(case.semantic_digest)


def load_training_corpus(root: Path) -> TrainingCorpus:
    """Load train/development labels without reading the held-out test file."""
    root = root.expanduser().resolve()
    manifest = _load_manifest(root)
    train = _load_split(root, manifest, "train")
    development = _load_split(root, manifest, "development")
    _reject_cross_split_duplicates((train, development))
    return TrainingCorpus(manifest, train, development)


def load_evaluation_corpus(root: Path) -> EvaluationCorpus:
    """Load all labels through the explicit evaluation-only API."""
    root = root.expanduser().resolve()
    manifest = _load_manifest(root)
    train = _load_split(root, manifest, "train")
    development = _load_split(root, manifest, "development")
    test = _load_split(root, manifest, "test")
    _reject_cross_split_duplicates((train, development, test))
    return EvaluationCorpus(manifest, train, development, test)
