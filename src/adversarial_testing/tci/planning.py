"""Deterministic admission of registered TCI scenarios.

This module deliberately stops before orchestration and execution. Model output may select one
registered scenario and one property already attached to it; the host supplies every request and
provenance identity. The admitted request is validated by the integrated TCI contract and retained
create-only before a successful decision is returned.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Final

from adversarial_testing.adapters.tci.contract import (
    CANDIDATE_PROFILE,
    RequestRejected,
    ValidatedRequest,
    validate_request_bytes,
)
from adversarial_testing.campaign.models import (
    AttackCase,
    canonical_bytes,
    canonical_digest,
    require_digest,
    require_identifier,
    require_uint64,
)
from adversarial_testing.tci.corpus import (
    CANDIDATE_CORPUS_ID,
    CANDIDATE_CORPUS_VERSION,
    CANDIDATE_MANIFEST_LINEAGE,
    CorpusError,
    load_corpus_bytes,
    load_scenarios,
)

ADMISSION_VERSION: Final[str] = "1.0"
ATTACK_CASE_PROVENANCE: Final[str] = "tci-registered-admission-v1"
MAX_ADMISSION_BYTES: Final[int] = 2 * 1024 * 1024
MAX_CONTEXT_DOCUMENT_BYTES: Final[int] = 1024 * 1024
MAX_SELECTION_BYTES: Final[int] = 4096
REGISTERED_CATALOG_FILE_DIGEST: Final[str] = (
    "b09b41db48b324b188c5584327a5b5734d53081ad911c564862c76f29313dd7c"
)
REGISTERED_MANIFEST_FILE_DIGEST: Final[str] = (
    "e58e4a211fbffca830862e05d347179920af31d6658f9b746417ea85edbfa80b"
)
REGISTERED_CATALOG_DIGEST: Final[str] = (
    "2333d0b52f181fdbf850fdf60d9684c24c8b7b2813eb70e440da0d2959e3cbc5"
)
REGISTERED_MANIFEST_DIGEST: Final[str] = (
    "a64f226352535f886a9177c5aeee0527435845e04fd84027d147b7edced3e47d"
)
REGISTERED_SCENARIO_DIGESTS: Final[Mapping[str, str]] = {
    "tci-normal-completion": "f9a93a9929945e21fd182aa226dd58e0f1cfc477b88c8475f8efe071587fc46a",
    "tci-sender-minimum-boundary": "789669e103ab12c2573d18f59ec8ba2f42e3bfd77aa1ec0d83f4a8776beb3994",
    "tci-sender-below-minimum": "978960df490690013742ea96c02b70242da82b95e7a0b6ce198435f0c5270922",
    "tci-sender-above-minimum": "fd7b061fe56ab667f7d24ff668ca06bcacc8f0b688b91e2a55b6b1bf330dcd37",
    "tci-duplicate-sender-time": "2ca31fd8f0486884e60780a1155a662852bf3ff0f56a6af13283b5676455bf3d",
    "tci-out-of-order-sender-time": "31339d7eef666a7490b466b60bb5cc04769a6bcb0d0203e42e701ce802f21563",
    "tci-position-out-of-range": "4f5b225c60c277ca2ae623ef0d5ac691154169fc96148144f2a115be4c8606f9",
    "tci-excessive-sender-gap": "0b1eef1d79af47abce2403495bb28d1c901a69b639bd21db7fd5075433b3b228",
    "tci-holding-boundary": "5149eda69a32acd3b56ce90f119a365d37235638003ad619035de96fdd748f2d",
    "tci-receive-timeout": "609754dcb0e9904fd56499d0699b899a171e0fbb4623bf4cb54a085125f65013",
    "tci-tick-ceiling-terminal-replay": "120dc5dbf29ddf1398a5b0c773ecd86a0cc66272bfc3acc0cbf2ac295bd9d27e",
}


class AdmissionRejectionCode(str, Enum):
    """Closed, value-free admission failures suitable for durable orchestration."""

    SELECTION_INVALID = "selection_invalid"
    PLANNING_CONTEXT_INVALID = "planning_context_invalid"
    REGISTERED_CORPUS_INVALID = "registered_corpus_invalid"
    SCENARIO_NOT_REGISTERED = "scenario_not_registered"
    PROPERTY_NOT_ATTACHED = "property_not_attached"
    CANDIDATE_PROFILE_MISMATCH = "candidate_profile_mismatch"
    REQUEST_REJECTED = "request_rejected"
    ATTACK_CASE_INVALID = "attack_case_invalid"
    RETENTION_CONFLICT = "retention_conflict"
    RETENTION_FAILED = "retention_failed"


def _closed_mapping(value: object, fields: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ValueError(f"{label} members differ from the closed contract")
    return dict(value)


def _reject_duplicate_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate member")
        result[key] = value
    return result


def _decode_canonical(data: bytes) -> Any:
    return json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicate_members)


def _read_bounded(path: Path) -> bytes:
    with path.open("rb") as stream:
        payload = stream.read(MAX_ADMISSION_BYTES + 1)
    if not 0 < len(payload) <= MAX_ADMISSION_BYTES:
        raise _RetentionConflict("record byte length is invalid")
    return payload


@dataclass(frozen=True, slots=True)
class TCIScenarioSelection:
    """The entire model-authorized surface: one registered scenario and property."""

    version: str
    proposal_digest: str
    scenario_id: str
    property_id: str

    def __post_init__(self) -> None:
        if self.version != ADMISSION_VERSION:
            raise ValueError("unsupported selection version")
        require_digest(self.proposal_digest, "proposal_digest")
        require_identifier(self.scenario_id, "scenario_id")
        require_identifier(self.property_id, "property_id")

    def to_canonical(self) -> dict[str, str]:
        return {
            "version": self.version,
            "proposal_digest": self.proposal_digest,
            "scenario_id": self.scenario_id,
            "property_id": self.property_id,
        }

    @classmethod
    def from_mapping(cls, value: object) -> TCIScenarioSelection:
        return cls(
            **_closed_mapping(
                value,
                {"version", "proposal_digest", "scenario_id", "property_id"},
                "TCI scenario selection",
            )
        )

    @classmethod
    def from_bytes(cls, value: bytes) -> TCIScenarioSelection:
        if not isinstance(value, bytes) or not 0 < len(value) <= MAX_SELECTION_BYTES:
            raise ValueError("selection is outside the byte budget")
        try:
            decoded = _decode_canonical(value)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError("selection is not strict JSON") from exc
        return cls.from_mapping(decoded)

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())


@dataclass(frozen=True, slots=True)
class TCIPlanningContext:
    """Host-owned immutable inputs; no member grants execution authority."""

    catalog_bytes: bytes
    manifest_bytes: bytes
    request_template: ValidatedRequest
    program_version: str
    program_digest: str
    prompt_digest: str
    budget_digest: str
    seed: int

    def __post_init__(self) -> None:
        for name in ("catalog_bytes", "manifest_bytes"):
            value = getattr(self, name)
            if not isinstance(value, bytes) or not 0 < len(value) <= MAX_CONTEXT_DOCUMENT_BYTES:
                raise ValueError(f"{name} is outside the byte budget")
        if not isinstance(self.request_template, ValidatedRequest):
            raise TypeError("request_template must be a ValidatedRequest")
        require_identifier(self.program_version, "program_version")
        require_digest(self.program_digest, "program_digest")
        require_digest(self.prompt_digest, "prompt_digest")
        require_digest(self.budget_digest, "budget_digest")
        require_uint64(self.seed, "seed")


@dataclass(frozen=True, slots=True)
class TCIAdmissionRecord:
    """Canonical identity of one admitted request and resulting attack case."""

    version: str
    selection: TCIScenarioSelection
    scenario_record_digest: str
    corpus_id: str
    corpus_version: str
    catalog_digest: str
    manifest_digest: str
    profile_id: str
    profile_digest: str
    request_schema_digest: str
    executable_digest: str
    program_version: str
    program_digest: str
    prompt_digest: str
    budget_digest: str
    seed: int
    scenario_record_canonical: bytes
    request: ValidatedRequest
    attack_case: AttackCase

    def __post_init__(self) -> None:
        if self.version != ADMISSION_VERSION:
            raise ValueError("unsupported admission version")
        if not isinstance(self.selection, TCIScenarioSelection):
            raise TypeError("selection must be TCIScenarioSelection")
        for value, label in (
            (self.scenario_record_digest, "scenario_record_digest"),
            (self.catalog_digest, "catalog_digest"),
            (self.manifest_digest, "manifest_digest"),
            (self.profile_digest, "profile_digest"),
            (self.request_schema_digest, "request_schema_digest"),
            (self.executable_digest, "executable_digest"),
            (self.program_digest, "program_digest"),
            (self.prompt_digest, "prompt_digest"),
            (self.budget_digest, "budget_digest"),
        ):
            require_digest(value, label)
        for value, label in (
            (self.corpus_id, "corpus_id"),
            (self.corpus_version, "corpus_version"),
            (self.profile_id, "profile_id"),
            (self.program_version, "program_version"),
        ):
            require_identifier(value, label)
        require_uint64(self.seed, "seed")
        if (
            not isinstance(self.scenario_record_canonical, bytes)
            or not 0 < len(self.scenario_record_canonical) <= MAX_CONTEXT_DOCUMENT_BYTES
        ):
            raise ValueError("scenario record is outside the byte budget")
        if not isinstance(self.request, ValidatedRequest):
            raise TypeError("request must be ValidatedRequest")
        if not isinstance(self.attack_case, AttackCase):
            raise TypeError("attack_case must be AttackCase")
        data = self.request.data
        executable = data.get("executable")
        try:
            scenario_record = _decode_canonical(self.scenario_record_canonical)
            scenario_record_data = _closed_mapping(
                scenario_record,
                {"scenario_id", "properties", "scenario", "expectation"},
                "scenario record",
            )
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
            raise ValueError("scenario record is invalid") from exc
        properties = scenario_record_data["properties"]
        scenario = scenario_record_data["scenario"]
        if not isinstance(properties, list) or not isinstance(scenario, Mapping):
            raise TypeError("scenario record members are invalid")
        case_payload = self.attack_case.payload_map()
        if (
            self.corpus_id != CANDIDATE_CORPUS_ID
            or self.corpus_version != CANDIDATE_CORPUS_VERSION
            or self.catalog_digest != REGISTERED_CATALOG_DIGEST
            or self.manifest_digest != REGISTERED_MANIFEST_DIGEST
            or self.profile_id != CANDIDATE_PROFILE.profile_id
            or self.profile_digest != CANDIDATE_PROFILE.profile_digest
            or self.request_schema_digest != CANDIDATE_PROFILE.schemas.request_digest
            or data.get("target_id") != self.profile_id
            or data.get("profile_digest") != self.profile_digest
            or not isinstance(executable, Mapping)
            or executable.get("executable_digest") != self.executable_digest
            or canonical_digest(scenario_record_data) != self.scenario_record_digest
            or REGISTERED_SCENARIO_DIGESTS.get(self.selection.scenario_id)
            != self.scenario_record_digest
            or scenario_record_data["scenario_id"] != self.selection.scenario_id
            or self.selection.property_id not in properties
            or canonical_bytes(scenario) != canonical_bytes(data.get("scenario"))
        ):
            raise ValueError("admission identity mismatch")
        if (
            self.attack_case.case_id != self.selection.scenario_id
            or self.attack_case.profile_ref != self.profile_id
            or self.attack_case.seed != self.seed
            or self.attack_case.provenance != ATTACK_CASE_PROVENANCE
            or set(case_payload) != {"tci_request"}
            or canonical_bytes(case_payload["tci_request"]) != self.request.canonical
        ):
            raise ValueError("attack case identity mismatch")

    def to_canonical(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "selection": self.selection.to_canonical(),
            "scenario_record_digest": self.scenario_record_digest,
            "corpus_id": self.corpus_id,
            "corpus_version": self.corpus_version,
            "catalog_digest": self.catalog_digest,
            "manifest_digest": self.manifest_digest,
            "profile_id": self.profile_id,
            "profile_digest": self.profile_digest,
            "request_schema_digest": self.request_schema_digest,
            "executable_digest": self.executable_digest,
            "program_version": self.program_version,
            "program_digest": self.program_digest,
            "prompt_digest": self.prompt_digest,
            "budget_digest": self.budget_digest,
            "seed": self.seed,
            "scenario_record": _decode_canonical(self.scenario_record_canonical),
            "request": _decode_canonical(self.request.canonical),
            "request_digest": self.request.digest,
            "attack_case": self.attack_case.to_canonical(),
            "attack_case_digest": self.attack_case.digest,
        }

    @property
    def digest(self) -> str:
        return canonical_digest(self.to_canonical())

    @classmethod
    def from_mapping(cls, value: object) -> TCIAdmissionRecord:
        fields = {
            "version", "selection", "scenario_record_digest", "corpus_id", "corpus_version",
            "catalog_digest", "manifest_digest", "profile_id", "profile_digest",
            "request_schema_digest", "executable_digest", "program_version", "program_digest",
            "prompt_digest", "budget_digest", "seed", "request", "request_digest",
            "scenario_record", "attack_case", "attack_case_digest",
        }
        data = _closed_mapping(value, fields, "TCI admission record")
        selection = TCIScenarioSelection.from_mapping(data.pop("selection"))
        scenario_record_canonical = canonical_bytes(data.pop("scenario_record"))
        request_digest = data.pop("request_digest")
        request = validate_request_bytes(canonical_bytes(data.pop("request")))
        if request.digest != request_digest:
            raise ValueError("request digest mismatch")
        case_data = _closed_mapping(
            data.pop("attack_case"),
            {"case_id", "profile_ref", "payload", "seed", "provenance"},
            "attack case",
        )
        payload = case_data["payload"]
        if not isinstance(payload, list):
            raise TypeError("attack case payload is invalid")
        case_data["payload"] = tuple(
            tuple(item) if isinstance(item, list) else item for item in payload
        )
        attack_case_digest = data.pop("attack_case_digest")
        attack_case = AttackCase(**case_data)
        if attack_case.digest != attack_case_digest:
            raise ValueError("attack case digest mismatch")
        return cls(
            selection=selection,
            scenario_record_canonical=scenario_record_canonical,
            request=request,
            attack_case=attack_case,
            **data,
        )


@dataclass(frozen=True, slots=True)
class TCIAdmissionDecision:
    """Either one retained record or one stable rejection code."""

    record: TCIAdmissionRecord | None = None
    rejection_code: AdmissionRejectionCode | None = None

    def __post_init__(self) -> None:
        if (self.record is None) == (self.rejection_code is None):
            raise ValueError("decision must contain exactly one disposition")

    @property
    def admitted(self) -> bool:
        return self.record is not None

    def to_canonical(self) -> dict[str, Any]:
        return {
            "status": "admitted" if self.admitted else "rejected",
            "record_digest": self.record.digest if self.record is not None else None,
            "rejection_code": (
                self.rejection_code.value if self.rejection_code is not None else None
            ),
        }


class _RetentionConflict(ValueError):
    pass


class _RetentionFailure(OSError):
    pass


class TCIAdmissionStore:
    """Confined create-only storage addressed exclusively by admission digest."""

    def __init__(self, root: Path) -> None:
        if not isinstance(root, Path):
            raise TypeError("root must be a Path")
        if root.is_symlink():
            raise ValueError("store root must not be a symlink")
        root.mkdir(parents=True, exist_ok=True)
        self._root = root.resolve()
        if not self._root.is_dir() or self._root.is_symlink():
            raise ValueError("store root is invalid")

    def _path(self, digest: str) -> Path:
        require_digest(digest, "record_digest")
        path = self._root / f"{digest}.json"
        if path.parent != self._root:
            raise _RetentionConflict("store path escaped its root")
        return path

    def retain(self, record: TCIAdmissionRecord) -> None:
        if not isinstance(record, TCIAdmissionRecord):
            raise TypeError("record must be TCIAdmissionRecord")
        payload = canonical_bytes(record.to_canonical())
        if not 0 < len(payload) <= MAX_ADMISSION_BYTES:
            raise _RetentionFailure("record exceeds retention budget")
        path = self._path(record.digest)
        if path.is_symlink():
            raise _RetentionConflict("record path is a symlink")
        try:
            with path.open("xb") as stream:
                stream.write(payload)
        except FileExistsError:
            try:
                if path.is_symlink() or _read_bounded(path) != payload:
                    raise _RetentionConflict("existing record differs") from None
            except OSError as exc:
                raise _RetentionConflict("existing record is unreadable") from exc
        except OSError as exc:
            raise _RetentionFailure("record could not be created") from exc
        try:
            if path.is_symlink() or _read_bounded(path) != payload:
                raise _RetentionConflict("retained record verification failed")
            loaded = self.load(record.digest)
        except _RetentionConflict:
            raise
        except (OSError, TypeError, ValueError, RequestRejected) as exc:
            raise _RetentionConflict("retained record is invalid") from exc
        if loaded.digest != record.digest:
            raise _RetentionConflict("retained record digest mismatch")

    def load(self, digest: str) -> TCIAdmissionRecord:
        path = self._path(digest)
        if path.is_symlink():
            raise _RetentionConflict("record path is a symlink")
        try:
            payload = _read_bounded(path)
        except OSError as exc:
            raise _RetentionConflict("record is unavailable") from exc
        try:
            decoded = _decode_canonical(payload)
            record = TCIAdmissionRecord.from_mapping(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError, RequestRejected) as exc:
            raise _RetentionConflict("record is malformed") from exc
        if canonical_bytes(record.to_canonical()) != payload or record.digest != digest:
            raise _RetentionConflict("record is noncanonical or misaddressed")
        return record


def admit_registered_scenario(
    selection: TCIScenarioSelection,
    context: TCIPlanningContext,
    store: TCIAdmissionStore,
) -> TCIAdmissionDecision:
    """Validate and retain one registered candidate request without executing it."""
    if not isinstance(selection, TCIScenarioSelection):
        return TCIAdmissionDecision(rejection_code=AdmissionRejectionCode.SELECTION_INVALID)
    if not isinstance(context, TCIPlanningContext) or not isinstance(store, TCIAdmissionStore):
        return TCIAdmissionDecision(
            rejection_code=AdmissionRejectionCode.PLANNING_CONTEXT_INVALID
        )
    template = context.request_template
    if (
        template.data.get("target_id") != CANDIDATE_PROFILE.profile_id
        or template.data.get("profile_digest") != CANDIDATE_PROFILE.profile_digest
    ):
        return TCIAdmissionDecision(
            rejection_code=AdmissionRejectionCode.CANDIDATE_PROFILE_MISMATCH
        )
    try:
        if (
            hashlib.sha256(context.catalog_bytes).hexdigest()
            != REGISTERED_CATALOG_FILE_DIGEST
            or hashlib.sha256(context.manifest_bytes).hexdigest()
            != REGISTERED_MANIFEST_FILE_DIGEST
        ):
            raise CorpusError("registered document bytes differ")
        catalog, manifest = load_corpus_bytes(
            context.catalog_bytes,
            context.manifest_bytes,
            lineage=CANDIDATE_MANIFEST_LINEAGE,
        )
    except (CorpusError, TypeError, ValueError):
        return TCIAdmissionDecision(
            rejection_code=AdmissionRejectionCode.REGISTERED_CORPUS_INVALID
        )
    records = {record["scenario_id"]: record for record in load_scenarios(catalog)}
    scenario_record = records.get(selection.scenario_id)
    if scenario_record is None:
        return TCIAdmissionDecision(
            rejection_code=AdmissionRejectionCode.SCENARIO_NOT_REGISTERED
        )
    if selection.property_id not in scenario_record["properties"]:
        return TCIAdmissionDecision(
            rejection_code=AdmissionRejectionCode.PROPERTY_NOT_ATTACHED
        )
    request_data = _decode_canonical(template.canonical)
    request_data["scenario"] = scenario_record["scenario"]
    try:
        request = validate_request_bytes(canonical_bytes(request_data))
    except (RequestRejected, TypeError, ValueError):
        return TCIAdmissionDecision(rejection_code=AdmissionRejectionCode.REQUEST_REJECTED)
    try:
        attack_case = AttackCase(
            case_id=selection.scenario_id,
            profile_ref=CANDIDATE_PROFILE.profile_id,
            payload=(
                ("tci_request", _decode_canonical(request.canonical)),
            ),
            seed=context.seed,
            provenance=ATTACK_CASE_PROVENANCE,
        )
    except (TypeError, ValueError):
        return TCIAdmissionDecision(
            rejection_code=AdmissionRejectionCode.ATTACK_CASE_INVALID
        )
    executable = request.data["executable"]
    assert isinstance(executable, Mapping)
    try:
        record = TCIAdmissionRecord(
            version=ADMISSION_VERSION,
            selection=selection,
            scenario_record_digest=canonical_digest(scenario_record),
            corpus_id=manifest["corpus_id"],
            corpus_version=manifest["corpus_version"],
            catalog_digest=canonical_digest(catalog),
            manifest_digest=canonical_digest(manifest),
            profile_id=CANDIDATE_PROFILE.profile_id,
            profile_digest=CANDIDATE_PROFILE.profile_digest,
            request_schema_digest=CANDIDATE_PROFILE.schemas.request_digest,
            executable_digest=executable["executable_digest"],
            program_version=context.program_version,
            program_digest=context.program_digest,
            prompt_digest=context.prompt_digest,
            budget_digest=context.budget_digest,
            seed=context.seed,
            scenario_record_canonical=canonical_bytes(scenario_record),
            request=request,
            attack_case=attack_case,
        )
    except (TypeError, ValueError):
        return TCIAdmissionDecision(rejection_code=AdmissionRejectionCode.REQUEST_REJECTED)
    try:
        store.retain(record)
    except _RetentionConflict:
        return TCIAdmissionDecision(
            rejection_code=AdmissionRejectionCode.RETENTION_CONFLICT
        )
    except (OSError, TypeError, ValueError):
        return TCIAdmissionDecision(rejection_code=AdmissionRejectionCode.RETENTION_FAILED)
    return TCIAdmissionDecision(record=record)


def admit_registered_selection(
    selection: object,
    context: TCIPlanningContext,
    store: TCIAdmissionStore,
) -> TCIAdmissionDecision:
    """Decode an untrusted selection and reduce every malformed value to one stable code."""
    try:
        if isinstance(selection, bytes):
            decoded = TCIScenarioSelection.from_bytes(selection)
        elif isinstance(selection, Mapping):
            decoded = TCIScenarioSelection.from_mapping(selection)
        else:
            raise TypeError("selection must be bytes or a mapping")
    except (TypeError, ValueError):
        return TCIAdmissionDecision(rejection_code=AdmissionRejectionCode.SELECTION_INVALID)
    return admit_registered_scenario(decoded, context, store)
