"""The narrow, validated local M1 command line for ATS Core v1.

Two operations exist and nothing else: ``run`` executes one explicit campaign document against the
integrated in-process fake target and mechanical oracle, and ``replay`` reconstructs one retained
run from persisted evidence. No model, LangGraph, DSPy, semantic-cache, TCI, provider, live-target,
network, or hardware operation is reachable from this module.

Ordering is fixed: the document is read, decoded, schema-validated, and semantically validated in
full before a single case executes, and the evidence store is only written once the kernel reaches
a terminal disposition. A document that fails validation therefore leaves no evidence behind, and a
campaign that fails to execute leaves no *success* artifact behind.

Run identifiers are explicit. ``run --run-id`` is required and is the only per-run input, so two
clean runs of one document differ only by that identifier; ``replay --run-id`` names the retained
run to reconstruct. The identifier is the campaign identity, so it is also the only thing that can
make two otherwise identical runs differ.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any, Final

from adversarial_testing.adapters import (
    CaseFault,
    DeclaredCase,
    FakeTarget,
    MechanicalOracle,
    Predicate,
)
from adversarial_testing.campaign import (
    ARTIFACT_BYTES_ESTIMATE_KEY,
    STEPS_ESTIMATE_KEY,
    AttackCase,
    Budgets,
    Campaign,
    CampaignDisposition,
    CampaignKernel,
    KernelError,
    Target,
)
from adversarial_testing.evidence import (
    EvidenceError,
    EvidenceStore,
    ReplayError,
    ReplayReader,
    UnsafeEvidencePathError,
)
from adversarial_testing.schema import validate_record

__all__ = [
    "EXIT_EVIDENCE",
    "EXIT_EXECUTION",
    "EXIT_INTERNAL",
    "EXIT_OK",
    "EXIT_REPLAY",
    "EXIT_USAGE",
    "EXIT_VALIDATION",
    "build_parser",
    "main",
]

EXIT_OK: Final[int] = 0
EXIT_USAGE: Final[int] = 2
EXIT_VALIDATION: Final[int] = 3
EXIT_EXECUTION: Final[int] = 4
EXIT_EVIDENCE: Final[int] = 5
EXIT_REPLAY: Final[int] = 6
EXIT_INTERNAL: Final[int] = 7

#: The closed M1 adapter pair. A document can name nothing else.
FAKE_TARGET_KIND: Final[str] = "fake-target"
FAKE_TARGET_VERSION: Final[str] = "1"
MECHANICAL_ORACLE_ID: Final[str] = "mechanical-oracle"
MECHANICAL_ORACLE_VERSION: Final[str] = "1"

DOCUMENT_NAME: Final[str] = "ats-m1-campaign"
DOCUMENT_REVISION: Final[int] = 1
MAX_DOCUMENT_BYTES: Final[int] = 1 << 20
MAX_DOCUMENT_CHARS: Final[int] = 1 << 20
MAX_CASES: Final[int] = 64
MAX_DIAGNOSTIC_LINES: Final[int] = 32

CAMPAIGN_SCHEMA: Final[str] = "campaign.schema.json"
TARGET_SCHEMA: Final[str] = "target.schema.json"
CASE_SCHEMA: Final[str] = "attack-case.schema.json"

_TARGET_FIELDS: Final[frozenset[str]] = frozenset(
    {"target_id", "kind", "config_digest", "capabilities", "adapter_version"}
)
_CASE_FIELDS: Final[frozenset[str]] = frozenset(
    {"case_id", "profile_ref", "payload", "seed", "provenance"}
)
_DECLARATION_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "observations",
        "evidence_labels",
        "steps",
        "artifact_bytes",
        "artifact_count",
        "fault",
    }
)
_PREDICATE_FIELDS: Final[frozenset[str]] = frozenset({"key", "expect", "required", "name"})
_FAULT_FIELDS: Final[frozenset[str]] = frozenset({"kind", "reason_code", "detail"})
_TARGET_FAULT_KINDS: Final[frozenset[str]] = frozenset({"timeout", "unavailable", "malformed"})


class DocumentError(ValueError):
    """Raised when a campaign document cannot be projected onto the closed M1 model."""


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------


def _emit(message: str) -> None:
    print(message, file=sys.stderr)


def _bounded(errors: Sequence[str]) -> list[str]:
    if len(errors) <= MAX_DIAGNOSTIC_LINES:
        return list(errors)
    kept = list(errors[:MAX_DIAGNOSTIC_LINES])
    kept.append(f"truncated:{len(errors) - MAX_DIAGNOSTIC_LINES}")
    return kept


def _fail(where: str, errors: Sequence[str], code: int) -> int:
    for line in _bounded(errors):
        _emit(f"{where}: {line}")
    return code


def _schema_diagnostics(name: str, schema_name: str, record: Any) -> list[str]:
    result = validate_record(record, schema_name)
    if result["valid"]:
        return []
    codes = [
        f"{name}{item['pointer'] or '/'}: {item['kind']}: {item['message']}"
        for item in result["diagnostics"]
    ]
    if not codes:
        codes = [f"{name}: rejected by {schema_name}"]
    return codes


# ---------------------------------------------------------------------------
# Document loading
# ---------------------------------------------------------------------------


def _read_document(path: Path) -> tuple[Any, list[str]]:
    try:
        raw = path.read_bytes()
    except OSError as error:
        return None, [f"campaign document is not readable: {error.strerror or error}"]
    if len(raw) > MAX_DOCUMENT_BYTES:
        return None, [f"campaign document exceeds {MAX_DOCUMENT_BYTES} bytes"]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, ["campaign document is not valid UTF-8"]
    if len(text) > MAX_DOCUMENT_CHARS:
        return None, [f"campaign document exceeds {MAX_DOCUMENT_CHARS} characters"]
    try:
        document = json.loads(text)
    except json.JSONDecodeError as error:
        return None, [f"campaign document is not valid JSON: {error.msg} at line {error.lineno}"]
    if not isinstance(document, dict):
        return None, ["campaign document must be a JSON object"]
    return document, []


def _require_members(name: str, record: Any, allowed: Iterable[str]) -> list[str]:
    if not isinstance(record, dict):
        return [f"{name} must be a JSON object"]
    unknown = sorted(key for key in record if key not in set(allowed))
    if unknown:
        return [f"{name} has unknown members: {unknown}"]
    return []


def _check_document_shape(document: dict[str, Any]) -> list[str]:
    errors = _require_members(
        "document",
        document,
        {"document", "revision", "campaign", "target", "cases", "declarations", "predicates"},
    )
    if errors:
        return errors
    if document.get("document") != DOCUMENT_NAME:
        errors.append(f'document must be "{DOCUMENT_NAME}"')
    if document.get("revision") != DOCUMENT_REVISION:
        errors.append(f"revision must be {DOCUMENT_REVISION}")
    for field in ("campaign", "target", "cases", "declarations", "predicates"):
        if field not in document:
            errors.append(f"document is missing {field}")
    if not isinstance(document.get("campaign"), dict):
        errors.append("campaign must be a JSON object")
    if not isinstance(document.get("target"), dict):
        errors.append("target must be a JSON object")
    cases = document.get("cases")
    if not isinstance(cases, list) or not cases:
        errors.append("cases must be a non-empty array")
    elif len(cases) > MAX_CASES:
        errors.append(f"cases is limited to {MAX_CASES} entries")
    if not isinstance(document.get("declarations"), dict):
        errors.append("declarations must be a JSON object")
    if not isinstance(document.get("predicates"), dict):
        errors.append("predicates must be a JSON object")
    return errors


def _check_schema_records(document: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    campaign = document.get("campaign")
    target = document.get("target")
    cases = document.get("cases")
    if isinstance(campaign, dict):
        errors.extend(_schema_diagnostics("campaign", CAMPAIGN_SCHEMA, campaign))
    if isinstance(target, dict):
        errors.extend(_schema_diagnostics("target", TARGET_SCHEMA, target))
    if isinstance(cases, list):
        for index, case in enumerate(cases):
            errors.extend(_schema_diagnostics(f"cases[{index}]", CASE_SCHEMA, case))
    return errors


def _check_selection(document: dict[str, Any]) -> list[str]:
    campaign = document["campaign"]
    target = document["target"]
    cases = document["cases"]
    declarations = document["declarations"]
    predicates = document["predicates"]
    errors: list[str] = []

    if campaign["target_id"] != target.get("target_id"):
        errors.append("campaign target_id does not match the target record target_id")
    if target.get("kind") != FAKE_TARGET_KIND:
        errors.append(f"target kind must be {FAKE_TARGET_KIND!r} for the M1 CLI")
    if target.get("adapter_version") != FAKE_TARGET_VERSION:
        errors.append(f"target adapter_version must be {FAKE_TARGET_VERSION!r} for the M1 CLI")

    case_ids = [case.get("case_id") for case in cases if isinstance(case, dict)]
    if len(set(case_ids)) != len(case_ids):
        errors.append("cases contains a duplicate case_id")
    declared = {case_id for case_id in case_ids if isinstance(case_id, str)}
    missing_declarations = sorted(declared - set(declarations))
    if missing_declarations:
        errors.append(f"declarations is missing cases: {missing_declarations}")
    undeclared = sorted(str(key) for key in declarations if key not in declared)
    if undeclared:
        errors.append(f"declarations names undeclared cases: {undeclared}")
    unknown_predicates = sorted(str(key) for key in predicates if key not in declared)
    if unknown_predicates:
        errors.append(f"predicates names undeclared cases: {unknown_predicates}")

    selection = campaign.get("case_digests")
    if not isinstance(selection, list):
        errors.append("campaign case_digests must be an array")
        return errors
    if not selection:
        errors.append("campaign case_digests must not be empty")
    if len(selection) > MAX_CASES:
        errors.append(f"campaign case_digests is limited to {MAX_CASES} entries")
    if len(set(selection)) != len(selection):
        errors.append("campaign case_digests contains a duplicate digest")
    return errors


def _load_document(path: Path) -> tuple[dict[str, Any] | None, list[str]]:
    document, errors = _read_document(path)
    if errors:
        return None, errors
    assert isinstance(document, dict)
    errors = _check_document_shape(document)
    if errors:
        return None, errors
    errors = _check_schema_records(document)
    if errors:
        return None, errors
    errors = _check_selection(document)
    if errors:
        return None, errors
    return document, []


# ---------------------------------------------------------------------------
# Projection onto the closed domain model
# ---------------------------------------------------------------------------


def _build_campaign(record: dict[str, Any]) -> Campaign:
    budgets = record["budgets"]
    return Campaign(
        campaign_id=record["campaign_id"],
        target_id=record["target_id"],
        case_digests=tuple(record["case_digests"]),
        seed=record["seed"],
        budgets=Budgets(
            max_cases=budgets["max_cases"],
            max_steps=budgets["max_steps"],
            max_elapsed_ms=budgets["max_elapsed_ms"],
            max_artifact_bytes=budgets["max_artifact_bytes"],
        ),
        max_case_failures=record["max_case_failures"],
    )


def _build_target(record: dict[str, Any]) -> Target:
    errors = _require_members("target", record, _TARGET_FIELDS)
    if errors:
        raise DocumentError(errors[0])
    return Target(
        target_id=record["target_id"],
        kind=record["kind"],
        config_digest=record["config_digest"],
        capabilities=tuple(record["capabilities"]),
        adapter_version=record["adapter_version"],
    )


def _build_fault(case_id: str, record: Any) -> CaseFault | None:
    if record is None:
        return None
    errors = _require_members(f"declarations[{case_id}].fault", record, _FAULT_FIELDS)
    if errors:
        raise DocumentError(errors[0])
    kind = record.get("kind")
    if kind not in _TARGET_FAULT_KINDS:
        raise DocumentError(
            f"declarations[{case_id}].fault kind must be one of {sorted(_TARGET_FAULT_KINDS)}"
        )
    reason_code = record.get("reason_code")
    if not isinstance(reason_code, str) or not reason_code:
        raise DocumentError(f"declarations[{case_id}].fault reason_code must be a non-empty string")
    detail = record.get("detail", "")
    if not isinstance(detail, str):
        raise DocumentError(f"declarations[{case_id}].fault detail must be a string")
    return CaseFault(kind=kind, reason_code=reason_code, detail=detail)


def _build_declared_case(case_id: str, case: dict[str, Any]) -> DeclaredCase:
    observations = case.get("observations", [])
    evidence_labels = case.get("evidence_labels", [])
    if not isinstance(observations, dict):
        raise DocumentError(f"declarations[{case_id}].observations must be a JSON object")
    if not isinstance(evidence_labels, list) or any(
        not isinstance(label, str) for label in evidence_labels
    ):
        raise DocumentError(f"declarations[{case_id}].evidence_labels must be an array of strings")
    return DeclaredCase(
        observations=tuple(sorted(observations.items())),
        evidence_labels=tuple(evidence_labels),
        steps=case["steps"],
        artifact_bytes=case["artifact_bytes"],
        artifact_count=case["artifact_count"],
        fault=_build_fault(case_id, case.get("fault")),
    )


def _payload_pairs(case_id: str, payload: Any) -> tuple[tuple[str, Any], ...]:
    if not isinstance(payload, list) or not payload:
        raise DocumentError(f"cases[{case_id}].payload must be a non-empty pair array")
    pairs: list[tuple[str, Any]] = []
    for pair in payload:
        if not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[0], str):
            raise DocumentError(f"cases[{case_id}].payload must hold [key, value] pairs")
        pairs.append((pair[0], pair[1]))
    return tuple(pairs)


def _check_declared_estimates(case_id: str, payload: Any, declaration: dict[str, Any]) -> None:
    estimates = dict(_payload_pairs(case_id, payload))
    for key, field in (
        (STEPS_ESTIMATE_KEY, "steps"),
        (ARTIFACT_BYTES_ESTIMATE_KEY, "artifact_bytes"),
    ):
        if key not in estimates:
            raise DocumentError(f"cases[{case_id}].payload is missing the {key} estimate")
        if estimates[key] != declaration[field]:
            raise DocumentError(
                f"cases[{case_id}].payload {key} does not match declarations[{case_id}].{field}"
            )


def _build_cases(
    document: dict[str, Any],
) -> tuple[tuple[AttackCase, ...], dict[str, DeclaredCase]]:
    cases: list[AttackCase] = []
    declared: dict[str, DeclaredCase] = {}
    for record in document["cases"]:
        case_id = record["case_id"]
        errors = _require_members(f"cases[{case_id}]", record, _CASE_FIELDS)
        if errors:
            raise DocumentError(errors[0])
        declaration_record = document["declarations"][case_id]
        declaration_errors = _require_members(
            f"declarations[{case_id}]", declaration_record, _DECLARATION_FIELDS
        )
        if declaration_errors:
            raise DocumentError(declaration_errors[0])
        _check_declared_estimates(case_id, record["payload"], declaration_record)
        cases.append(
            AttackCase(
                case_id=case_id,
                profile_ref=record["profile_ref"],
                payload=_payload_pairs(case_id, record["payload"]),
                seed=record["seed"],
                provenance=record["provenance"],
            )
        )
        declared[case_id] = _build_declared_case(case_id, declaration_record)
    return tuple(cases), declared


def _build_predicates(document: dict[str, Any]) -> dict[str, tuple[Predicate, ...]]:
    tables: dict[str, tuple[Predicate, ...]] = {}
    for case_id, table in document["predicates"].items():
        if not isinstance(table, list) or not table:
            raise DocumentError(f"predicates[{case_id}] must be a non-empty array")
        predicates: list[Predicate] = []
        for entry in table:
            errors = _require_members(f"predicates[{case_id}]", entry, _PREDICATE_FIELDS)
            if errors:
                raise DocumentError(errors[0])
            predicates.append(Predicate(**dict(entry)))
        tables[case_id] = tuple(predicates)
    return tables


# ---------------------------------------------------------------------------
# Evidence persistence
# ---------------------------------------------------------------------------


def _result_record(result: Any) -> dict[str, Any]:
    record = dict(result.to_canonical())
    record["replay_identity"] = result.replay_identity
    return record


def _retain(store: EvidenceStore, kernel: CampaignKernel) -> int:
    for event in kernel.events:
        store.append(dict(event.to_canonical()))
    store.bind_result(_result_record(kernel.result))
    return len(store)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def _clock() -> int:
    """The M1 virtual clock: elapsed time is a declared fact, never a wall-clock reading."""
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    document, errors = _load_document(args.campaign)
    if errors:
        return _fail(str(args.campaign), errors, EXIT_VALIDATION)
    assert document is not None

    try:
        campaign = _build_campaign(document["campaign"])
        target_record = _build_target(document["target"])
        cases, declared = _build_cases(document)
        predicates = _build_predicates(document)
    except (DocumentError, KernelError, TypeError, ValueError) as error:
        return _fail(
            str(args.campaign), [f"campaign document is unusable: {error}"], EXIT_VALIDATION
        )

    available_case_digests = {case.digest for case in cases}
    unknown_case_digests = sorted(set(campaign.case_digests) - available_case_digests)
    if unknown_case_digests:
        return _fail(
            str(args.campaign),
            [f"campaign selects unknown case digests: {unknown_case_digests}"],
            EXIT_VALIDATION,
        )

    if campaign.campaign_id != args.run_id:
        return _fail(
            str(args.campaign),
            [
                (
                    f"--run-id {args.run_id!r} must equal the document campaign_id "
                    f"{campaign.campaign_id!r}"
                )
            ],
            EXIT_VALIDATION,
        )

    try:
        store = EvidenceStore(args.evidence_root)
    except UnsafeEvidencePathError as error:
        return _fail(
            str(args.evidence_root), [f"evidence root is unsafe: {error}"], EXIT_EVIDENCE
        )
    except OSError as error:
        return _fail(
            str(args.evidence_root),
            [f"evidence root is not usable: {error.strerror or error}"],
            EXIT_EVIDENCE,
        )
    if len(store):
        return _fail(
            str(args.evidence_root),
            ["evidence root already holds retained evidence; a run never reuses a root"],
            EXIT_EVIDENCE,
        )

    target = FakeTarget(cases=declared)
    oracle = MechanicalOracle(predicates=predicates, observations=target.observation_source())

    try:
        kernel = CampaignKernel(campaign, target_record, cases)
        result = kernel.run(target, oracle, clock=_clock)
    except (KernelError, TypeError, ValueError) as error:
        return _fail(campaign.campaign_id, [f"campaign execution failed: {error}"], EXIT_EXECUTION)

    try:
        record_count = _retain(store, kernel)
    except (EvidenceError, TypeError, ValueError) as error:
        return _fail(
            campaign.campaign_id, [f"evidence retention failed: {error}"], EXIT_EVIDENCE
        )

    print(
        f"run campaign={campaign.campaign_id} disposition={result.disposition.value} "
        f"stop_reason={result.stop_reason.value} "
        f"cases={result.cases_executed}+{result.cases_skipped}/{result.cases_selected} "
        f"pass={result.pass_count} violation={result.violation_count} "
        f"insufficient_evidence={result.insufficient_evidence_count} "
        f"records={record_count} semantic_digest={result.semantic_digest()}"
    )
    if result.disposition is CampaignDisposition.REJECTED:
        return _fail(
            campaign.campaign_id, ["campaign was rejected by kernel validation"], EXIT_VALIDATION
        )
    if result.disposition is CampaignDisposition.COMPLETED:
        return EXIT_OK
    return _fail(
        campaign.campaign_id,
        [f"campaign terminated with disposition {result.disposition.value}"],
        EXIT_EXECUTION,
    )


def _cmd_replay(args: argparse.Namespace) -> int:
    try:
        store = EvidenceStore(args.evidence_root)
    except UnsafeEvidencePathError as error:
        return _fail(
            str(args.evidence_root), [f"evidence root is unsafe: {error}"], EXIT_EVIDENCE
        )
    except EvidenceError as error:
        return _fail(args.run_id, [f"replay failed: {error}"], EXIT_REPLAY)
    except OSError as error:
        return _fail(
            str(args.evidence_root),
            [f"evidence root is not usable: {error.strerror or error}"],
            EXIT_EVIDENCE,
        )

    try:
        state = ReplayReader(store).replay(args.run_id)
    except (ReplayError, EvidenceError, TypeError, ValueError) as error:
        return _fail(args.run_id, [f"replay failed: {error}"], EXIT_REPLAY)

    retained = state["state"]
    print(
        f"replay campaign={args.run_id} disposition={retained['disposition']} "
        f"stop_reason={retained['stop_reason']} "
        f"cases={retained['cases_executed']}+{retained['cases_skipped']}/"
        f"{retained['cases_selected']} pass={retained['pass_count']} "
        f"violation={retained['violation_count']} "
        f"insufficient_evidence={retained['insufficient_evidence_count']} "
        f"records={state['record_count']} semantic_digest={state['semantic_digest']}"
    )
    if retained["disposition"] == CampaignDisposition.COMPLETED.value:
        return EXIT_OK
    if retained["disposition"] == CampaignDisposition.REJECTED.value:
        return EXIT_VALIDATION
    return EXIT_EXECUTION


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    """Build the closed M1 parser: exactly ``run`` and ``replay``, and nothing else."""
    parser = argparse.ArgumentParser(
        prog="ats",
        description=(
            "Adversarial Testing System M1: run one model-free campaign against the in-process "
            "fake target and mechanical oracle, and replay retained evidence."
        ),
    )
    subparsers = parser.add_subparsers(dest="operation", required=True, metavar="{run,replay}")
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--evidence-root",
        required=True,
        type=Path,
        metavar="DIR",
        help="directory this command reads or writes evidence beneath",
    )
    run = subparsers.add_parser(
        "run",
        parents=[common],
        help="validate one campaign document, then execute it against the fake adapters",
    )
    run.add_argument(
        "--campaign",
        required=True,
        type=Path,
        metavar="FILE",
        help="campaign document to validate and execute",
    )
    run.add_argument(
        "--run-id",
        required=True,
        metavar="ID",
        help="explicit run identifier; it must equal the document campaign_id",
    )
    run.set_defaults(handler=_cmd_run)
    replay = subparsers.add_parser(
        "replay",
        parents=[common],
        help="re-read and reconstruct one retained run from its evidence root",
    )
    replay.add_argument(
        "--run-id",
        required=True,
        metavar="ID",
        help="explicit run identifier to reconstruct",
    )
    replay.set_defaults(handler=_cmd_replay)
    parser.set_defaults(handler=_reject_extras)
    return parser


def _reject_extras(_: argparse.Namespace) -> int:
    """Refuse any parse that resolved to no operation."""
    _emit("the M1 CLI offers only the run and replay operations")
    return EXIT_USAGE


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return its process exit code."""
    parser = build_parser()
    arguments = parser.parse_args(argv)
    handler: Callable[[argparse.Namespace], int] | None = getattr(arguments, "handler", None)
    if handler is None:
        parser.error("an operation is required")
        return EXIT_USAGE
    try:
        return int(handler(arguments))
    except SystemExit:
        raise
    except Exception as error:  # noqa: BLE001 - an unexpected fault is never a success
        _emit(f"internal error: {type(error).__name__}: {error}")
        return EXIT_INTERNAL
