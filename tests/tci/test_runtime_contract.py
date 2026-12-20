from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path, PureWindowsPath
from typing import Any

import pytest

from adversarial_testing.adapters.tci.contract import (
    MAX_JSON_DEPTH,
    MAX_STDIN_BYTES,
    PROFILES,
    ContractViolation,
    RequestRejected,
    build_identity,
    load_strict_json,
    profile_for_id,
    redact_stderr_ats_host_secrets_v1,
    request_semantic_errors,
    validate_request_bytes,
)
from adversarial_testing.adapters.tci.process import (
    LaunchSpec,
    ProcessLimits,
    RetainedProcessResult,
)
from adversarial_testing.schema.canonical import canonical_digest

ROOT = Path(__file__).resolve().parents[2]
VALID_REQUEST = ROOT / "tests" / "fixtures" / "tci" / "valid-request.json"
DIGEST = "a" * 64


def test_valid_request_fixture_is_accepted_and_canonicalized() -> None:
    request = validate_request_bytes(VALID_REQUEST.read_bytes())
    assert request.canonical
    assert hashlib.sha256(request.canonical).hexdigest() == request.digest
    assert request.data["target_id"] == "tci-virtual-time-v1.0.0"


@pytest.mark.parametrize(
    "payload",
    [
        b'{"a":1,"a":2}',
        b'{"value":NaN}',
        b'{"value":Infinity}',
        b'{"value":1} trailing',
        b'\xff',
    ],
)
def test_strict_json_rejects_ambiguous_or_non_json_input(payload: bytes) -> None:
    with pytest.raises(RequestRejected):
        validate_request_bytes(payload)


def test_strict_json_enforces_byte_and_depth_bounds() -> None:
    with pytest.raises(RequestRejected):
        validate_request_bytes(b"{}" + b" " * MAX_STDIN_BYTES)
    nested = b"[" * (MAX_JSON_DEPTH + 1) + b"0" + b"]" * (MAX_JSON_DEPTH + 1)
    with pytest.raises(ValueError):
        load_strict_json(nested, max_bytes=len(nested) + 1)


def test_invalid_semantics_are_rejected_before_launch_layer() -> None:
    raw = VALID_REQUEST.read_text(encoding="utf-8").replace(
        '"target_id": "tci-virtual-time-v1.0.0"',
        '"target_id": "wrong-profile"',
    )
    with pytest.raises(RequestRejected):
        validate_request_bytes(raw.encode())


def test_validated_request_is_deeply_detached_from_decoded_json(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from adversarial_testing.adapters.tci import contract

    decoded = contract.load_strict_json(
        VALID_REQUEST.read_bytes(), max_bytes=MAX_STDIN_BYTES
    )
    assert isinstance(decoded, dict)
    monkeypatch.setattr(contract, "load_strict_json", lambda *_args, **_kwargs: decoded)
    request = validate_request_bytes(VALID_REQUEST.read_bytes())
    before_data = request.data["scenario"]["commands"][0]["joint_positions"][0]
    before_canonical = request.canonical
    before_digest = request.digest

    decoded["scenario"]["commands"][0]["joint_positions"][0] = 99.0

    assert request.data["scenario"]["commands"][0]["joint_positions"][0] == before_data
    assert request.canonical == before_canonical
    assert request.digest == before_digest
    with pytest.raises(TypeError):
        request.data["target_id"] = "changed"  # type: ignore[index]


def test_validated_request_public_constructor_rejects_forged_identity() -> None:
    from adversarial_testing.adapters.tci.contract import ValidatedRequest

    data = json.loads(VALID_REQUEST.read_text(encoding="utf-8"))
    forged = b'{"forged":true}'
    with pytest.raises(RequestRejected, match="canonical"):
        ValidatedRequest(data, forged, hashlib.sha256(forged).hexdigest())
    canonical = validate_request_bytes(VALID_REQUEST.read_bytes()).canonical
    with pytest.raises(RequestRejected, match="digest"):
        ValidatedRequest(data, canonical, "0" * 64)


def test_validated_request_public_constructor_deep_freezes_valid_data() -> None:
    from adversarial_testing.adapters.tci.contract import ValidatedRequest

    data = json.loads(VALID_REQUEST.read_text(encoding="utf-8"))
    canonical = validate_request_bytes(VALID_REQUEST.read_bytes()).canonical
    request = ValidatedRequest(data, canonical, hashlib.sha256(canonical).hexdigest())
    data["scenario"]["commands"][0]["joint_positions"][0] = 99.0
    assert request.data["scenario"]["commands"][0]["joint_positions"][0] == 0.1


def test_redaction_is_byte_stable_and_removes_paths_credentials_and_env() -> None:
    raw = b"api_key=supersecret C:\\private\\target.exe token-value\r\n"
    first = redact_stderr_ats_host_secrets_v1(raw, ("token-value",))
    second = redact_stderr_ats_host_secrets_v1(raw, ("token-value",))
    assert first == second
    assert b"supersecret" not in first.retained
    assert b"private" not in first.retained
    assert b"token-value" not in first.retained
    assert hashlib.sha256(first.retained).hexdigest() == first.redacted_digest


def test_launch_spec_is_closed_to_explicit_identity_and_environment() -> None:
    spec = LaunchSpec(
        executable=PureWindowsPath("C:/ATS/bin/tci-bridge.exe"),
        executable_sha256=DIGEST,
        build_id="tci-build-1",
        appcontainer_name="ats-tci-1",
        environment=(("SYSTEMROOT", "C:\\Windows"), ("WINDIR", "C:\\Windows")),
    )
    assert spec.executable_sha256 == DIGEST
    with pytest.raises(ValueError):
        LaunchSpec(PureWindowsPath("relative.exe"), DIGEST, "build", "container")
    with pytest.raises(ValueError):
        LaunchSpec(
            PureWindowsPath("C:/bridge.exe"),
            DIGEST.upper(),
            "build",
            "container",
        )
    with pytest.raises(ValueError):
        LaunchSpec(
            PureWindowsPath("C:/bridge.exe"),
            DIGEST,
            "build",
            "container",
            (("PATH", "C:\\bin"),),
        )


def test_process_limits_and_retained_digests_fail_closed() -> None:
    ProcessLimits()
    with pytest.raises(ValueError):
        ProcessLimits(timeout_ms=30_001)
    with pytest.raises(ValueError):
        ProcessLimits(stdin_bytes=True)
    with pytest.raises(ValueError):
        RetainedProcessResult(
            disposition="completed",
            exit_code=0,
            stdout=b"ok",
            stdout_sha256=DIGEST,
            stderr_redacted=b"",
            stderr_sha256=hashlib.sha256(b"").hexdigest(),
            elapsed_ms=1,
        )


# ---------------------------------------------------------------------------
# Dual compiled-in target profiles
# ---------------------------------------------------------------------------

CANDIDATE_COMMIT = "f1b804f43ee8ba5d0a1b9cee15ec3fa6e6b444d1"
CANDIDATE_PROFILE_ID = "tci-virtual-time-v1.0.1-candidate"
CANDIDATE_PROFILE_DIGEST = "2cd390ef2564586aeceb88221333a79bcc138053738e236e7c946eec989b7e7b"


def _candidate_request() -> dict[str, Any]:
    request = copy.deepcopy(json.loads(VALID_REQUEST.read_text(encoding="utf-8")))
    request["target_id"] = CANDIDATE_PROFILE_ID
    request["profile_digest"] = CANDIDATE_PROFILE_DIGEST
    request["target"]["release"] = "1.0.1-candidate"
    request["target"]["commit"] = CANDIDATE_COMMIT
    request["build"]["build_id"] = "tci-1.0.1-candidate-msvc19.50-x64-release-observed"
    return request


def test_exactly_two_compiled_in_profiles_are_closed_and_distinct() -> None:
    assert set(PROFILES) == {"tci-virtual-time-v1.0.0", CANDIDATE_PROFILE_ID}
    published = PROFILES["tci-virtual-time-v1.0.0"]
    candidate = PROFILES[CANDIDATE_PROFILE_ID]
    assert published.target_commit == "bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87"
    assert published.profile_digest == "3fc9e38ce3610bdd6a67a787eccc61ef2cee1734e4b0ebf4b7908c84be985820"
    assert candidate.target_commit == CANDIDATE_COMMIT
    assert candidate.profile_digest == CANDIDATE_PROFILE_DIGEST
    assert candidate.release != published.release
    assert candidate.build_id != published.build_id


def test_each_profile_digest_binds_its_committed_profile_file() -> None:
    for profile_id, path in (
        ("tci-virtual-time-v1.0.0", ROOT / "config/tci/v1.0.0.json"),
        (CANDIDATE_PROFILE_ID, ROOT / "config/tci/v1.0.1-candidate.json"),
    ):
        assert canonical_digest(json.loads(path.read_text(encoding="utf-8"))) == (
            PROFILES[profile_id].profile_digest
        )


@pytest.mark.parametrize("profile_id", ["", "wrong-profile", "v1.0.1", None, 1])
def test_unknown_profile_selection_fails_closed(profile_id: object) -> None:
    with pytest.raises(ContractViolation):
        profile_for_id(profile_id)


def test_both_profiles_validate_semantically_and_are_not_interchangeable() -> None:
    published = json.loads(VALID_REQUEST.read_text(encoding="utf-8"))
    candidate = _candidate_request()
    assert request_semantic_errors(published) == ()
    assert request_semantic_errors(candidate) == ()
    assert build_identity(published)["target_commit"] != build_identity(candidate)["target_commit"]
    assert build_identity(candidate)["profile_digest"] == CANDIDATE_PROFILE_DIGEST


@pytest.mark.parametrize(
    ("member", "value"),
    [
        ("profile_digest", "3fc9e38ce3610bdd6a67a787eccc61ef2cee1734e4b0ebf4b7908c84be985820"),
        ("target", {"commit": "bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87"}),
        ("target", {"release": "v1.0.0"}),
        ("build", {"build_id": "tci-1.0.0-msvc19.50-x64-release-observed"}),
    ],
)
def test_candidate_request_rejects_every_published_identity_substitution(
    member: str, value: object
) -> None:
    request = _candidate_request()
    if isinstance(value, dict):
        request[member].update(value)
    else:
        request[member] = value
    assert request_semantic_errors(request) != ()


@pytest.mark.parametrize(
    ("member", "value"),
    [
        ("profile_digest", CANDIDATE_PROFILE_DIGEST),
        ("target", {"commit": CANDIDATE_COMMIT}),
        ("target", {"release": "1.0.1-candidate"}),
        ("build", {"build_id": "tci-1.0.1-candidate-msvc19.50-x64-release-observed"}),
    ],
)
def test_published_request_rejects_every_candidate_identity_substitution(
    member: str, value: object
) -> None:
    request = json.loads(VALID_REQUEST.read_text(encoding="utf-8"))
    if isinstance(value, dict):
        request[member].update(value)
    else:
        request[member] = value
    assert request_semantic_errors(request) != ()


def test_identity_is_resolved_from_the_profile_not_from_caller_text() -> None:
    request = _candidate_request()
    request["target"]["repository_url"] = "https://example.invalid/attacker"
    request["target"]["license"] = "unlicense"
    identity = build_identity(request)
    assert identity["target_commit"] == CANDIDATE_COMMIT
    assert identity["build_id"] == PROFILES[CANDIDATE_PROFILE_ID].build_id
    assert identity["profile_digest"] == CANDIDATE_PROFILE_DIGEST
