"""Append-only, filesystem-backed evidence store.

One store owns exactly one caller-provided root and writes only beneath it. Every retained record
is an immutable, content-addressed file finalized atomically, and every finalization is described
by exactly one manifest line carrying the record's relative path, byte count, media type, lowercase
SHA-256 digest, sequence, and chain predecessor.

Layout beneath the root::

    manifest.jsonl                            append-only index, one canonical JSON object per line
    records/<campaign_id>/<sequence:012d>.json      one immutable record file
    results/<campaign_id>.json                one immutable terminal campaign result

A record file holds the canonical bytes of ``{"chain_predecessor": ..., "record": <event>}``, where
``<event>`` is an ATS Core v1 event accepted by the integrated core validator. A terminal result
uses the same envelope and is validated against the ATS Core campaign-result schema. The manifest
digest is the SHA-256 of those exact file bytes, and the chain is

    chain value = SHA-256(bytes.fromhex(chain_predecessor) + record bytes)

seeded from a fixed domain tag, with ``chain_predecessor`` naming the chain value of the preceding
record. A local mutation, truncation, reorder, insertion, deletion, or transplant of any single
record therefore breaks either that record's digest or exactly one chain link. The chain is
unkeyed: it detects local tampering, it does not authenticate against an attacker free to recompute
the whole manifest.

Nothing is trusted from disk. A store opened on an existing root re-reads and re-verifies every
byte before it will append anything, and it fails closed on overwrite, duplicate identity, digest
conflict, truncation, mutation, reordering, malformed JSON, unsafe identifiers, traversal, and
symlink escape.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from ..campaign.models import (
    canonical_bytes,
    require_digest,
    require_identifier,
    require_uint64,
    to_canonical_value,
)
from ..schema.validation import validate_record

__all__ = [
    "MANIFEST_NAME",
    "MAX_RECORD_BYTES",
    "MEDIA_TYPE",
    "RECORDS_DIR_NAME",
    "RESULTS_DIR_NAME",
    "RESULT_MEDIA_TYPE",
    "EvidenceConflictError",
    "EvidenceError",
    "EvidenceStore",
    "StoredRecord",
    "StoredResult",
    "UnsafeEvidencePathError",
]

MEDIA_TYPE: Final[str] = "application/vnd.ats.evidence-record+json; charset=utf-8"
RESULT_MEDIA_TYPE: Final[str] = "application/vnd.ats.campaign-result+json; charset=utf-8"
MANIFEST_NAME: Final[str] = "manifest.jsonl"
RECORDS_DIR_NAME: Final[str] = "records"
RESULTS_DIR_NAME: Final[str] = "results"

EVENT_SCHEMA_NAME: Final[str] = "event.schema.json"
RESULT_SCHEMA_NAME: Final[str] = "campaign-result.schema.json"
EVENT_KEYS: Final[frozenset[str]] = frozenset(
    {"sequence", "campaign_id", "event_kind", "case_digest", "payload"}
)
ENVELOPE_KEYS: Final[frozenset[str]] = frozenset({"chain_predecessor", "record"})
MANIFEST_KEYS: Final[frozenset[str]] = frozenset(
    {"path", "bytes", "media_type", "digest", "sequence", "chain_predecessor"}
)

MAX_RECORD_BYTES: Final[int] = 1 << 20
MAX_MANIFEST_LINES: Final[int] = 1 << 16
MAX_MANIFEST_BYTES: Final[int] = MAX_MANIFEST_LINES * 1024
MAX_DIAGNOSTICS: Final[int] = 8
MAX_DIAGNOSTIC_CHARS: Final[int] = 200

_CHAIN_SEED: Final[bytes] = b"ats-evidence-chain-v1\x00"
# O_NOFOLLOW refuses a symlink at the final component where the platform supports it. Windows has
# no equivalent open flag, so explicit path checks guard the append-only manifest there.
_NOFOLLOW: Final[int] = getattr(os, "O_NOFOLLOW", 0)
_BINARY: Final[int] = getattr(os, "O_BINARY", 0)
# Directory descriptors cannot be opened for fsync on Windows, and there the durability of a
# rename is the platform's business; containment is enforced by explicit checks instead.
_FSYNC_DIRECTORIES: Final[bool] = os.name == "posix"
# Stricter than the semantic identifier pattern: a stored path segment carries no colon, so no
# identifier can be reinterpreted as a drive prefix or an alternate data stream.
_FS_SEGMENT: Final[re.Pattern[str]] = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_CAMPAIGN_KEY_PATTERN: Final[str] = r"[0-9a-f]{64}"
_RECORD_LOCATION: Final[re.Pattern[str]] = re.compile(
    rf"{RECORDS_DIR_NAME}/({_CAMPAIGN_KEY_PATTERN})/([0-9]{{12}})\.json"
)
_RESULT_LOCATION: Final[re.Pattern[str]] = re.compile(
    rf"{RESULTS_DIR_NAME}/({_CAMPAIGN_KEY_PATTERN})\.json"
)

# One semantic event identity: a campaign, an event kind, and the case it concerns.
Identity = tuple[str, str, str | None]


class EvidenceError(ValueError):
    """Base class for evidence store failures. Every failure is fatal and bounded."""


class UnsafeEvidencePathError(EvidenceError):
    """Raised when an identifier or path would resolve outside the evidence root."""


class EvidenceConflictError(EvidenceError):
    """Raised when new evidence conflicts with what is already retained."""


def _digest_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _chain_value(predecessor: str, data: bytes) -> str:
    return _digest_of(bytes.fromhex(predecessor) + data)


def _chain_seed() -> str:
    return _digest_of(_CHAIN_SEED)


def _bounded(codes: list[str]) -> str:
    kept = [code[:MAX_DIAGNOSTIC_CHARS] for code in codes[:MAX_DIAGNOSTICS]]
    if len(codes) > MAX_DIAGNOSTICS:
        kept.append(f"truncated:{len(codes) - MAX_DIAGNOSTICS}")
    return "; ".join(kept)


def _require_fs_segment(value: object, label: str) -> str:
    if not isinstance(value, str) or _FS_SEGMENT.fullmatch(value) is None:
        raise UnsafeEvidencePathError(
            f"{label} must be a safe path segment matching {_FS_SEGMENT.pattern}, got {value!r}"
        )
    return value


def _require_campaign_id(value: object) -> str:
    try:
        require_identifier(value, "campaign_id")
    except (TypeError, ValueError) as error:
        raise UnsafeEvidencePathError(str(error)) from None
    assert isinstance(value, str)
    return value


def _campaign_key(campaign_id: str) -> str:
    return hashlib.sha256(campaign_id.encode("utf-8")).hexdigest()


def _require_plain_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise EvidenceError(f"{label} must be an integer, got {value!r}")
    return value


def _load_json_object(data: bytes, label: str) -> dict[str, Any]:
    try:
        loaded = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EvidenceError(
            f"{label} is malformed JSON: {type(error).__name__}: {str(error)[:80]}"
        ) from None
    if not isinstance(loaded, dict):
        raise EvidenceError(f"{label} is not a JSON object")
    return loaded


def _validate_event(event: dict[str, Any]) -> None:
    result = validate_record(event, EVENT_SCHEMA_NAME)
    if result["valid"]:
        return
    codes = [
        f"{item['pointer']}:{item['kind']}:{item['message']}" for item in result["diagnostics"]
    ]
    raise EvidenceError(
        f"evidence record is not a valid ATS Core v1 event: {_bounded(codes)}"
    )


@dataclass(frozen=True)
class StoredRecord:
    """One immutable retained evidence record together with its manifest description."""

    sequence: int
    campaign_id: str
    event_kind: str
    case_digest: str | None
    payload: Any
    relative_path: str
    byte_count: int
    media_type: str
    digest: str
    chain_predecessor: str

    def __post_init__(self) -> None:
        require_uint64(self.sequence, "sequence")
        require_identifier(self.campaign_id, "campaign_id")
        if self.case_digest is not None:
            require_digest(self.case_digest, "case_digest")
        require_digest(self.digest, "digest")
        require_digest(self.chain_predecessor, "chain_predecessor")
        object.__setattr__(self, "payload", to_canonical_value(self.payload))

    @property
    def event(self) -> dict[str, Any]:
        """The semantic event this record retains, as ordinary JSON data."""
        return {
            "sequence": self.sequence,
            "campaign_id": self.campaign_id,
            "event_kind": self.event_kind,
            "case_digest": self.case_digest,
            "payload": to_canonical_value(self.payload),
        }

    def manifest_entry(self) -> dict[str, Any]:
        return {
            "path": self.relative_path,
            "bytes": self.byte_count,
            "media_type": self.media_type,
            "digest": self.digest,
            "sequence": self.sequence,
            "chain_predecessor": self.chain_predecessor,
        }


@dataclass(frozen=True)
class StoredResult:
    """One immutable terminal result bound into the evidence chain."""

    campaign_id: str
    result: dict[str, Any]
    relative_path: str
    byte_count: int
    digest: str
    chain_predecessor: str

    def __post_init__(self) -> None:
        require_identifier(self.campaign_id, "campaign_id")
        require_digest(self.digest, "digest")
        require_digest(self.chain_predecessor, "chain_predecessor")
        object.__setattr__(self, "result", to_canonical_value(self.result))


class EvidenceStore:
    """Append-only evidence store confined beneath one explicit caller-provided root."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self._root = self._confine_root(root)
        self._manifest_path = self._root / MANIFEST_NAME
        self._records_dir = self._root / RECORDS_DIR_NAME
        self._results_dir = self._root / RESULTS_DIR_NAME
        self._records: list[StoredRecord] = []
        self._results: dict[str, StoredResult] = {}
        self._digests: dict[str, str] = {}
        self._identity: dict[Identity, str] = {}
        self._next_by_campaign: dict[str, int] = {}
        self._head = _chain_seed()
        self._ensure_layout()
        self._load_existing()

    # -- public surface ----------------------------------------------------

    @property
    def root(self) -> Path:
        return self._root

    def __len__(self) -> int:
        return len(self._records)

    def records(self) -> tuple[StoredRecord, ...]:
        """Retained records in append order."""
        return tuple(self._records)

    def next_sequence(self, campaign_id: str) -> int:
        """The sequence a caller must supply next for ``campaign_id``."""
        return self._next_by_campaign.get(campaign_id, 0)

    def chain_head(self) -> str:
        """Trailing chain value over all retained records."""
        return self._head

    def evidence_digests(self) -> tuple[str, ...]:
        """Retained event and result artifact digests in manifest order."""
        return tuple(self._digests)

    def verify(self) -> int:
        """Re-read and re-verify every persisted byte from scratch. Returns the record count."""
        (
            self._records,
            self._results,
            self._digests,
            self._identity,
            self._next_by_campaign,
            self._head,
        ) = self._verify_manifest()
        return len(self._records)

    def append(self, record: dict[str, Any]) -> StoredRecord:
        """Finalize one evidence record and return what was retained.

        A record carries no digest member: the retained digest is always the SHA-256 of the
        canonical bytes that get written, so an omitted digest is never a second source of truth
        that has to be reconciled against the bytes.
        """
        if not isinstance(record, dict):
            raise EvidenceError(f"evidence record must be a mapping, got {type(record).__name__}")
        unknown = sorted(key for key in record if key not in EVENT_KEYS)
        if unknown:
            raise EvidenceError(f"evidence record has unknown members: {unknown}")
        missing = sorted(EVENT_KEYS - set(record))
        if missing:
            raise EvidenceError(f"evidence record is missing members: {missing}")

        campaign_id = _require_campaign_id(record["campaign_id"])
        if campaign_id in self._results:
            raise EvidenceConflictError(
                f"campaign {campaign_id!r} already has an immutable terminal result"
            )
        sequence = _require_plain_int(record["sequence"], "sequence")
        try:
            require_uint64(sequence, "sequence")
        except ValueError as error:
            raise EvidenceError(str(error)) from None
        event = {
            "sequence": sequence,
            "campaign_id": campaign_id,
            "event_kind": record["event_kind"],
            "case_digest": record["case_digest"],
            "payload": to_canonical_value(record["payload"]),
        }
        _validate_event(event)

        expected = self._next_by_campaign.get(campaign_id, 0)
        if sequence != expected:
            raise EvidenceConflictError(
                f"non-monotonic sequence for campaign {campaign_id!r}: expected {expected}, "
                f"got {sequence}"
            )
        identity: Identity = (campaign_id, event["event_kind"], event["case_digest"])
        prior = self._identity.get(identity)
        if prior is not None:
            raise EvidenceConflictError(
                f"duplicate evidence identity at sequence {sequence} for campaign "
                f"{campaign_id!r}: already retained at {prior}"
            )

        data = canonical_bytes({"chain_predecessor": self._head, "record": event})
        if len(data) > MAX_RECORD_BYTES:
            raise EvidenceError(
                f"evidence record is {len(data)} bytes, above the {MAX_RECORD_BYTES} byte limit"
            )
        digest = _digest_of(data)
        clash = self._digests.get(digest)
        if clash is not None:
            raise EvidenceConflictError(f"digest conflict: {digest} already retained at {clash}")
        relative_path = (
            f"{RECORDS_DIR_NAME}/{_campaign_key(campaign_id)}/{sequence:012d}.json"
        )
        entry = {
            "path": relative_path,
            "bytes": len(data),
            "media_type": MEDIA_TYPE,
            "digest": digest,
            "sequence": sequence,
            "chain_predecessor": self._head,
        }

        self._guard_location(relative_path)
        self._ensure_campaign_dir(campaign_id)
        self._write_record_file(relative_path, data)
        self._append_manifest_line(entry)

        stored = StoredRecord(
            sequence=sequence,
            campaign_id=campaign_id,
            event_kind=event["event_kind"],
            case_digest=event["case_digest"],
            payload=event["payload"],
            relative_path=relative_path,
            byte_count=len(data),
            media_type=MEDIA_TYPE,
            digest=digest,
            chain_predecessor=self._head,
        )
        self._records.append(stored)
        self._digests[digest] = relative_path
        self._identity[identity] = relative_path
        self._next_by_campaign[campaign_id] = sequence + 1
        self._head = _chain_value(self._head, data)
        return stored

    def bind_result(self, result: dict[str, Any]) -> StoredResult:
        """Persist one validated terminal result after its complete event stream."""
        if not isinstance(result, dict):
            raise EvidenceError(f"campaign result must be a mapping, got {type(result).__name__}")
        validated = validate_record(result, RESULT_SCHEMA_NAME)
        if not validated["valid"]:
            codes = [
                f"{item['pointer']}:{item['kind']}:{item['message']}"
                for item in validated["diagnostics"]
            ]
            raise EvidenceError(f"campaign result is invalid: {_bounded(codes)}")
        canonical = to_canonical_value(result)
        assert isinstance(canonical, dict)
        campaign_id = _require_campaign_id(canonical["campaign_id"])
        if campaign_id in self._results:
            raise EvidenceConflictError(f"campaign {campaign_id!r} already has a terminal result")
        events = tuple(record.event for record in self._records if record.campaign_id == campaign_id)
        if not events:
            raise EvidenceError(f"campaign {campaign_id!r} has no retained event stream")
        from .replay import ReplayError, validate_result_binding

        try:
            validate_result_binding(events, canonical)
        except ReplayError as error:
            raise EvidenceConflictError(
                f"campaign result does not bind retained campaign {campaign_id!r}: {error}"
            ) from None
        data = canonical_bytes({"chain_predecessor": self._head, "record": canonical})
        if len(data) > MAX_RECORD_BYTES:
            raise EvidenceError(
                f"campaign result is {len(data)} bytes, above the {MAX_RECORD_BYTES} byte limit"
            )
        digest = _digest_of(data)
        relative_path = f"{RESULTS_DIR_NAME}/{_campaign_key(campaign_id)}.json"
        entry = {
            "path": relative_path,
            "bytes": len(data),
            "media_type": RESULT_MEDIA_TYPE,
            "digest": digest,
            "sequence": self._next_by_campaign.get(campaign_id, 0),
            "chain_predecessor": self._head,
        }
        self._guard_location(relative_path)
        self._write_record_file(relative_path, data)
        self._append_manifest_line(entry)
        stored = StoredResult(
            campaign_id=campaign_id,
            result=canonical,
            relative_path=relative_path,
            byte_count=len(data),
            digest=digest,
            chain_predecessor=self._head,
        )
        self._results[campaign_id] = stored
        self._digests[digest] = relative_path
        self._head = _chain_value(self._head, data)
        return stored

    def read_campaign_result(self, campaign_id: str) -> dict[str, Any]:
        """Return one verified terminal result as detached JSON data."""
        campaign_id = _require_campaign_id(campaign_id)
        self.verify()
        stored = self._results.get(campaign_id)
        if stored is None:
            raise EvidenceError(f"campaign {campaign_id!r} has no retained terminal result")
        value = to_canonical_value(stored.result)
        assert isinstance(value, dict)
        return value

    def read_event_stream(self, campaign_id: str) -> tuple[dict[str, Any], ...]:
        """Re-read one campaign's persisted events from disk, verifying every record first."""
        self.verify()
        return tuple(
            record.event for record in self._records if record.campaign_id == campaign_id
        )

    # -- root and path confinement ----------------------------------------

    @staticmethod
    def _confine_root(root: str | os.PathLike[str]) -> Path:
        if isinstance(root, bytes):
            raise UnsafeEvidencePathError("evidence root must be text, not bytes")
        if not isinstance(root, (str, os.PathLike)):
            raise UnsafeEvidencePathError(
                f"evidence root must be a path or string, got {type(root).__name__}"
            )
        try:
            supplied = Path(os.fspath(root)).expanduser().absolute()
        except (OSError, ValueError) as error:
            raise UnsafeEvidencePathError(f"evidence root is unusable: {error}") from None
        if supplied.is_symlink():
            raise UnsafeEvidencePathError(f"evidence root must not be a symlink: {root!r}")
        resolved = supplied.resolve(strict=False)
        # ``Path.anchor`` is the portable way to name a drive or filesystem root: "/" on POSIX,
        # "C:\\" or "\\\\server\\share" on Windows. A root there would put evidence outside any
        # containment the caller can reason about.
        if not resolved.parts or resolved.anchor == str(resolved):
            raise UnsafeEvidencePathError("evidence root must not be the filesystem root")
        return resolved

    def _resolve(self, relative_path: str) -> Path:
        if not isinstance(relative_path, str) or not relative_path:
            raise UnsafeEvidencePathError(
                f"evidence path must be a non-empty string, got {relative_path!r}"
            )
        if "\x00" in relative_path or "\\" in relative_path:
            raise UnsafeEvidencePathError(
                f"evidence path contains a forbidden character: {relative_path!r}"
            )
        segments = relative_path.split("/")
        if segments[0] not in {RECORDS_DIR_NAME, RESULTS_DIR_NAME}:
            raise UnsafeEvidencePathError(
                f"evidence path must be beneath a retained namespace: {relative_path!r}"
            )
        candidate = self._root
        for segment in segments:
            if _FS_SEGMENT.fullmatch(segment) is None:
                raise UnsafeEvidencePathError(
                    f"evidence path has an unsafe segment: {relative_path!r}"
                )
            candidate = candidate / segment
            if candidate.is_symlink():
                raise UnsafeEvidencePathError(
                    f"evidence path component is a symlink: {relative_path!r}"
                )
        return candidate

    def _guard_location(self, relative_path: str) -> None:
        if (
            _RECORD_LOCATION.fullmatch(relative_path) is None
            and _RESULT_LOCATION.fullmatch(relative_path) is None
        ):
            raise UnsafeEvidencePathError(
                f"evidence path is not a retained location: {relative_path!r}"
            )
        resolved = self._resolve(relative_path).resolve(strict=False)
        if not resolved.is_relative_to(self._root):
            raise UnsafeEvidencePathError(
                f"evidence path escapes the root: {relative_path!r} resolves to {resolved!r}"
            )

    def _ensure_layout(self) -> None:
        if self._root.is_symlink():
            raise UnsafeEvidencePathError(f"evidence root must not be a symlink: {self._root!r}")
        self._root.mkdir(parents=True, exist_ok=True)
        if self._manifest_path.is_symlink():
            raise UnsafeEvidencePathError("evidence manifest must not be a symlink")
        if self._manifest_path.exists() and not self._manifest_path.is_file():
            raise UnsafeEvidencePathError(f"evidence manifest is not a file: {MANIFEST_NAME}")
        if self._records_dir.exists():
            if self._records_dir.is_symlink() or not self._records_dir.is_dir():
                raise UnsafeEvidencePathError(
                    f"{RECORDS_DIR_NAME} must be a real directory beneath the evidence root"
                )
        else:
            self._records_dir.mkdir()
        if self._results_dir.exists():
            if self._results_dir.is_symlink() or not self._results_dir.is_dir():
                raise UnsafeEvidencePathError(
                    f"{RESULTS_DIR_NAME} must be a real directory beneath the evidence root"
                )
        else:
            self._results_dir.mkdir()

    def _reject_unexpected_root_entries(self) -> None:
        for entry in sorted(self._root.iterdir()):
            if entry.name in {MANIFEST_NAME, RECORDS_DIR_NAME, RESULTS_DIR_NAME}:
                continue
            raise UnsafeEvidencePathError(
                f"evidence root holds an entry this store does not own: {entry.name!r}"
            )

    def _ensure_campaign_dir(self, campaign_id: str) -> None:
        campaign_id = _require_campaign_id(campaign_id)
        directory = self._records_dir / _campaign_key(campaign_id)
        if directory.is_symlink():
            raise UnsafeEvidencePathError(
                f"campaign evidence directory must not be a symlink: {campaign_id!r}"
            )
        if directory.exists():
            if not directory.is_dir():
                raise UnsafeEvidencePathError(
                    f"campaign evidence directory is not a directory: {campaign_id!r}"
                )
            return
        directory.mkdir()

    # -- writing -----------------------------------------------------------

    def _write_record_file(self, relative_path: str, data: bytes) -> None:
        target = self._resolve(relative_path)
        if target.is_symlink():
            raise UnsafeEvidencePathError(
                f"refusing to overwrite a symlinked record: {relative_path!r}"
            )
        if target.exists():
            raise EvidenceConflictError(
                f"refusing to overwrite immutable record {relative_path!r}: a different record "
                "already occupies that location"
            )
        descriptor, temporary = tempfile.mkstemp(
            dir=target.parent, prefix=".tmp-", suffix=".unfinalized"
        )
        published = False
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            self._publish(Path(temporary), target, relative_path)
            published = True
        finally:
            if not published:
                self._discard(Path(temporary))
        if _digest_of(target.read_bytes()) != _digest_of(data):
            raise EvidenceError(
                f"record {relative_path} does not hold the bytes this store finalized"
            )
        self._fsync_dir(target.parent)

    def _publish(self, temporary: Path, target: Path, relative_path: str) -> None:
        """Move fully fsynced bytes to their final name without ever replacing an existing file.

        Windows ``os.rename`` refuses an existing destination. POSIX ``os.rename`` replaces one,
        so there we publish the already-fsynced inode with an exclusive hard link and then remove
        its temporary name. In both cases the final name appears only after every byte is durable.
        """
        if target.is_symlink():
            raise UnsafeEvidencePathError(
                f"refusing to publish over a symlinked record: {relative_path!r}"
            )
        try:
            if os.name == "nt":
                os.rename(temporary, target)
            else:
                os.link(temporary, target, follow_symlinks=False)
                temporary.unlink()
        except FileExistsError:
            raise EvidenceConflictError(
                f"refusing to overwrite immutable record {relative_path!r}"
            ) from None
        except OSError as error:
            raise EvidenceError(f"cannot publish record {relative_path!r}: {error}") from None
        try:
            # Immutability is enforced by the append-only gates and by re-verifying every digest
            # on load. A read-only mode would be defeated by the chmod that precedes any rewrite
            # anyway, and it would leave the tree undeletable for the caller.
            os.chmod(target, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
        except OSError as error:
            self._discard(target)
            raise EvidenceError(f"cannot publish record {relative_path!r}: {error}") from None

    @staticmethod
    def _discard(path: Path) -> None:
        try:
            path.unlink()
        except OSError:
            pass

    def _append_manifest_line(self, entry: dict[str, Any]) -> None:
        line = canonical_bytes(entry) + b"\n"
        descriptor = os.open(
            self._manifest_path,
            os.O_WRONLY | os.O_APPEND | os.O_CREAT | _NOFOLLOW | _BINARY,
            0o644,
        )
        try:
            offset = 0
            while offset < len(line):
                written = os.write(descriptor, line[offset:])
                if written <= 0:
                    raise EvidenceError("manifest append made no forward progress")
                offset += written
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        self._fsync_dir(self._root)

    @staticmethod
    def _fsync_dir(directory: Path) -> None:
        if not _FSYNC_DIRECTORIES:
            return
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    # -- loading and verification ------------------------------------------

    def _load_existing(self) -> None:
        self.verify()

    def _verify_manifest(
        self,
    ) -> tuple[
        list[StoredRecord],
        dict[str, StoredResult],
        dict[str, str],
        dict[Identity, str],
        dict[str, int],
        str,
    ]:
        records: list[StoredRecord] = []
        results: dict[str, StoredResult] = {}
        digests: dict[str, str] = {}
        identity: dict[Identity, str] = {}
        next_by_campaign: dict[str, int] = {}
        head = _chain_seed()
        for number, line in self._read_manifest_lines():
            entry = self._check_manifest_entry(number, line)
            relative_path = entry["path"]
            self._guard_location(relative_path)
            data = self._check_record_bytes(number, entry, relative_path)
            if entry["digest"] != _digest_of(data):
                raise EvidenceError(
                    f"manifest line {number}: record {relative_path} digest does not match its "
                    "persisted bytes"
                )
            envelope = self._check_envelope(entry, relative_path, data)
            if entry["digest"] in digests:
                raise EvidenceConflictError(
                    f"manifest line {number}: digest conflict for {entry['digest']} between "
                    f"{digests[entry['digest']]} and {relative_path}"
                )
            if envelope["chain_predecessor"] != head:
                raise EvidenceError(
                    f"manifest line {number}: record {relative_path} chains from "
                    f"{envelope['chain_predecessor']}, the retained stream ends at {head}"
                )
            if entry["media_type"] == MEDIA_TYPE:
                stored = self._check_event(entry, relative_path, envelope)
                if stored.campaign_id in results:
                    raise EvidenceConflictError(
                        f"manifest line {number}: event follows terminal result for campaign "
                        f"{stored.campaign_id!r}"
                    )
                expected = next_by_campaign.get(stored.campaign_id, 0)
                if stored.sequence != expected:
                    raise EvidenceConflictError(
                        f"manifest line {number}: non-monotonic sequence for campaign "
                        f"{stored.campaign_id!r}: expected {expected}, got {stored.sequence}"
                    )
                event_identity: Identity = (
                    stored.campaign_id,
                    stored.event_kind,
                    stored.case_digest,
                )
                if event_identity in identity:
                    raise EvidenceConflictError(
                        f"manifest line {number}: duplicate evidence identity for campaign "
                        f"{stored.campaign_id!r} event kind {stored.event_kind!r} between "
                        f"{identity[event_identity]} and {relative_path}"
                    )
                identity[event_identity] = relative_path
                next_by_campaign[stored.campaign_id] = stored.sequence + 1
                records.append(stored)
            else:
                stored_result = self._check_result(entry, relative_path, envelope, records)
                if stored_result.campaign_id in results:
                    raise EvidenceConflictError(
                        f"manifest line {number}: duplicate terminal result for campaign "
                        f"{stored_result.campaign_id!r}"
                    )
                expected = next_by_campaign.get(stored_result.campaign_id, 0)
                if entry["sequence"] != expected:
                    raise EvidenceConflictError(
                        f"manifest line {number}: terminal result sequence for campaign "
                        f"{stored_result.campaign_id!r} must be {expected}"
                    )
                results[stored_result.campaign_id] = stored_result
            digests[entry["digest"]] = relative_path
            head = _chain_value(head, data)
        self._reject_unexpected_root_entries()
        self._reject_orphan_records(records, results)
        return records, results, digests, identity, next_by_campaign, head

    def _reject_orphan_records(
        self, records: list[StoredRecord], results: dict[str, StoredResult]
    ) -> None:
        listed = {record.relative_path for record in records}
        for campaign_dir in sorted(self._records_dir.iterdir()):
            if campaign_dir.is_symlink() or not campaign_dir.is_dir():
                raise UnsafeEvidencePathError(
                    f"{RECORDS_DIR_NAME} holds an entry that is not a campaign directory: "
                    f"{campaign_dir.name!r}"
                )
            for candidate in sorted(campaign_dir.iterdir()):
                relative = f"{RECORDS_DIR_NAME}/{campaign_dir.name}/{candidate.name}"
                if candidate.is_symlink():
                    raise UnsafeEvidencePathError(f"record {relative} is a symlink")
                if not candidate.is_file():
                    raise UnsafeEvidencePathError(f"record {relative} is not a regular file")
                if relative not in listed:
                    raise EvidenceError(
                        f"record file is not listed in {MANIFEST_NAME}: {relative}"
                    )
        listed_results = {result.relative_path for result in results.values()}
        for candidate in sorted(self._results_dir.iterdir()):
            relative = f"{RESULTS_DIR_NAME}/{candidate.name}"
            if candidate.is_symlink():
                raise UnsafeEvidencePathError(f"result {relative} is a symlink")
            if not candidate.is_file():
                raise UnsafeEvidencePathError(f"result {relative} is not a regular file")
            if relative not in listed_results:
                raise EvidenceError(
                    f"result file is not listed in {MANIFEST_NAME}: {relative}"
                )

    def _read_manifest_lines(self) -> list[tuple[int, bytes]]:
        if self._manifest_path.is_symlink():
            raise UnsafeEvidencePathError("evidence manifest must not be a symlink")
        if not self._manifest_path.exists():
            return []
        try:
            byte_count = self._manifest_path.stat().st_size
            if byte_count > MAX_MANIFEST_BYTES:
                raise EvidenceError(
                    f"{MANIFEST_NAME} is {byte_count} bytes, above the "
                    f"{MAX_MANIFEST_BYTES} byte limit"
                )
            raw = self._manifest_path.read_bytes()
        except OSError as error:
            raise UnsafeEvidencePathError(f"evidence manifest is unreadable: {error}") from None
        if raw and not raw.endswith(b"\n"):
            raise EvidenceError(f"{MANIFEST_NAME} is truncated: its final line has no newline")
        chunks = raw.split(b"\n")
        if chunks and chunks[-1] == b"":
            chunks.pop()
        if len(chunks) > MAX_MANIFEST_LINES:
            raise EvidenceError(
                f"{MANIFEST_NAME} holds {len(chunks)} lines, above the {MAX_MANIFEST_LINES} limit"
            )
        return list(enumerate(chunks, start=1))

    @staticmethod
    def _check_manifest_entry(number: int, line: bytes) -> dict[str, Any]:
        entry = _load_json_object(line, f"manifest line {number}")
        if set(entry) != MANIFEST_KEYS:
            raise EvidenceError(
                f"manifest line {number} must hold exactly {sorted(MANIFEST_KEYS)}"
            )
        if canonical_bytes(entry) != line:
            raise EvidenceError(
                f"manifest line {number} is not canonical: {MANIFEST_NAME} has been rewritten"
            )
        if not isinstance(entry["path"], str):
            raise EvidenceError(f"manifest line {number} has a non-string path")
        if entry["media_type"] not in {MEDIA_TYPE, RESULT_MEDIA_TYPE}:
            raise EvidenceError(
                f"manifest line {number} declares unsupported media type "
                f"{entry['media_type']!r}"
            )
        try:
            require_digest(entry["digest"], f"manifest line {number} digest")
            require_digest(entry["chain_predecessor"], f"manifest line {number} chain predecessor")
        except ValueError as error:
            raise EvidenceError(str(error)) from None
        if _require_plain_int(entry["bytes"], f"manifest line {number} bytes") < 1:
            raise EvidenceError(f"manifest line {number} declares a non-positive byte count")
        _require_plain_int(entry["sequence"], f"manifest line {number} sequence")
        return entry

    def _check_record_bytes(
        self, number: int, entry: dict[str, Any], relative_path: str
    ) -> bytes:
        path = self._resolve(relative_path)
        if path.is_symlink():
            raise UnsafeEvidencePathError(f"record {relative_path} is a symlink")
        if not path.is_file():
            raise EvidenceError(f"manifest line {number} names a missing record: {relative_path}")
        declared = _require_plain_int(entry["bytes"], f"manifest line {number} bytes")
        if declared > MAX_RECORD_BYTES:
            raise EvidenceError(
                f"record {relative_path} declares {declared} bytes, above the "
                f"{MAX_RECORD_BYTES} byte limit"
            )
        actual = path.stat().st_size
        if actual > MAX_RECORD_BYTES:
            raise EvidenceError(
                f"record {relative_path} is {actual} bytes, above the {MAX_RECORD_BYTES} byte limit"
            )
        data = path.read_bytes()
        if len(data) != entry["bytes"]:
            raise EvidenceError(
                f"record {relative_path} holds {len(data)} bytes, {MANIFEST_NAME} declares "
                f"{entry['bytes']}"
            )
        return data

    @staticmethod
    def _check_envelope(entry: dict[str, Any], relative_path: str, data: bytes) -> dict[str, Any]:
        envelope = _load_json_object(data, f"record {relative_path}")
        if set(envelope) != ENVELOPE_KEYS:
            raise EvidenceError(
                f"record {relative_path} must hold exactly {sorted(ENVELOPE_KEYS)}"
            )
        if canonical_bytes(envelope) != data:
            raise EvidenceError(f"record {relative_path} is not canonical bytes")
        if envelope["chain_predecessor"] != entry["chain_predecessor"]:
            raise EvidenceError(
                f"record {relative_path} chains from {envelope['chain_predecessor']!r}, "
                f"{MANIFEST_NAME} declares {entry['chain_predecessor']!r}"
            )
        if not isinstance(envelope["record"], dict):
            raise EvidenceError(f"record {relative_path} holds no event object")
        return envelope

    @staticmethod
    def _check_event(
        entry: dict[str, Any], relative_path: str, envelope: dict[str, Any]
    ) -> StoredRecord:
        event = envelope["record"]
        if set(event) != EVENT_KEYS:
            raise EvidenceError(
                f"record {relative_path} event must hold exactly {sorted(EVENT_KEYS)}"
            )
        if event["sequence"] != entry["sequence"]:
            raise EvidenceError(
                f"record {relative_path} event sequence {event['sequence']!r} does not match "
                f"{MANIFEST_NAME} sequence {entry['sequence']!r}"
            )
        location = _RECORD_LOCATION.fullmatch(relative_path)
        assert location is not None
        if _campaign_key(event["campaign_id"]) != location.group(1):
            raise EvidenceError(
                f"record {relative_path} campaign does not match its location beneath "
                f"{RECORDS_DIR_NAME}/"
            )
        _validate_event(event)
        try:
            return StoredRecord(
                sequence=event["sequence"],
                campaign_id=event["campaign_id"],
                event_kind=event["event_kind"],
                case_digest=event["case_digest"],
                payload=event["payload"],
                relative_path=relative_path,
                byte_count=entry["bytes"],
                media_type=entry["media_type"],
                digest=entry["digest"],
                chain_predecessor=entry["chain_predecessor"],
            )
        except ValueError as error:
            raise EvidenceError(f"record {relative_path} is invalid: {error}") from None

    @staticmethod
    def _check_result(
        entry: dict[str, Any],
        relative_path: str,
        envelope: dict[str, Any],
        records: list[StoredRecord],
    ) -> StoredResult:
        result = envelope["record"]
        location = _RESULT_LOCATION.fullmatch(relative_path)
        if location is None:
            raise EvidenceError(f"campaign result has an invalid location: {relative_path}")
        campaign_id = _require_campaign_id(result.get("campaign_id"))
        if _campaign_key(campaign_id) != location.group(1):
            raise EvidenceError(
                f"campaign result {relative_path} does not match its campaign location"
            )
        validated = validate_record(result, RESULT_SCHEMA_NAME)
        if not validated["valid"]:
            codes = [
                f"{item['pointer']}:{item['kind']}:{item['message']}"
                for item in validated["diagnostics"]
            ]
            raise EvidenceError(f"campaign result is invalid: {_bounded(codes)}")
        events = tuple(record.event for record in records if record.campaign_id == campaign_id)
        if not events:
            raise EvidenceError(f"campaign result {relative_path} has no preceding event stream")
        from .replay import ReplayError, validate_result_binding

        try:
            validate_result_binding(events, result)
        except ReplayError as error:
            raise EvidenceError(
                f"campaign result {relative_path} does not bind its retained event stream: {error}"
            ) from None
        try:
            return StoredResult(
                campaign_id=campaign_id,
                result=result,
                relative_path=relative_path,
                byte_count=entry["bytes"],
                digest=entry["digest"],
                chain_predecessor=entry["chain_predecessor"],
            )
        except ValueError as error:
            raise EvidenceError(f"campaign result {relative_path} is invalid: {error}") from None
