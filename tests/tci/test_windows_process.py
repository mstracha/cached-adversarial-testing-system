from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

import pytest

from adversarial_testing.adapters.tci.contract import validate_request_bytes
from adversarial_testing.adapters.tci.process import LaunchSpec, TransientProcessResult
from adversarial_testing.adapters.tci.windows import WindowsIsolationBoundary

ROOT = Path(__file__).resolve().parents[2]
REQUEST = validate_request_bytes(
    (ROOT / "tests" / "fixtures" / "tci" / "valid-request.json").read_bytes()
)
DIGEST = REQUEST.data["executable"]["executable_digest"]
BUILD_ID = REQUEST.data["build"]["build_id"]
APPCONTAINER_NAME = f"ats-tci-{REQUEST.digest[:32]}"
SPEC = LaunchSpec(
    executable=PureWindowsPath("C:/ATS/bin/tci-bridge.exe"),
    executable_sha256=DIGEST,
    build_id=BUILD_ID,
    appcontainer_name=APPCONTAINER_NAME,
    environment=(("SYSTEMROOT", "C:\\Windows"), ("WINDIR", "C:\\Windows")),
)


@dataclass
class FakeWindows:
    digest: str = DIGEST
    static_policy: bool = True
    loopback: bool = False
    job_policy: bool = True
    profile_exists: bool = False
    result: TransientProcessResult = field(
        default_factory=lambda: TransientProcessResult(0, b"{}", b"", 10)
    )
    cleanup_ok: bool = True
    fail_stage: str | None = None
    calls: list[str] = field(default_factory=list)

    def _call(self, name: str) -> None:
        self.calls.append(name)
        if self.fail_stage == name:
            raise OSError("host-specific detail must not escape")

    def executable_sha256(self, path: PureWindowsPath) -> str:
        self._call("digest")
        return self.digest

    def verify_static_runtime_policy(self, path: PureWindowsPath) -> bool:
        self._call("policy")
        return self.static_policy

    def create_empty_sandbox(self) -> object:
        self._call("sandbox")
        return object()

    def appcontainer_profile_exists(self, name: str) -> bool:
        self._call("profile_exists")
        assert name == APPCONTAINER_NAME
        return self.profile_exists

    def create_zero_capability_appcontainer(self, name: str) -> object:
        self._call("appcontainer")
        return object()

    def has_loopback_exemption(self, appcontainer: object) -> bool:
        self._call("loopback")
        return self.loopback

    def create_suspended_process(
        self,
        executable: PureWindowsPath,
        stdin: bytes,
        environment: tuple[tuple[str, str], ...],
        sandbox: object,
        appcontainer: object,
    ) -> object:
        self._call("create_suspended")
        assert stdin == REQUEST.canonical
        return object()

    def assign_constrained_job(self, process: object) -> object:
        self._call("assign_job")
        return object()

    def verify_constrained_job(self, job: object) -> bool:
        self._call("verify_job")
        return self.job_policy

    def resume_and_drain(
        self,
        process: object,
        job: object,
        limits: object,
        cancellation_requested: bool,
    ) -> TransientProcessResult:
        self._call("resume")
        return self.result

    def terminate_process_tree(self, job: object) -> None:
        self._call("terminate")

    def cleanup(
        self,
        process: object | None,
        job: object | None,
        sandbox: object | None,
        appcontainer: object | None,
        appcontainer_name: str,
    ) -> bool:
        self._call("cleanup")
        assert appcontainer_name == APPCONTAINER_NAME
        return self.cleanup_ok


def test_success_uses_exact_isolation_order_and_retains_no_path() -> None:
    platform = FakeWindows()
    result = WindowsIsolationBoundary(platform).execute(REQUEST, SPEC)
    assert result.disposition == "completed"
    assert result.diagnostics == ("completed",)
    assert platform.calls == [
        "digest",
        "policy",
        "profile_exists",
        "sandbox",
        "appcontainer",
        "loopback",
        "create_suspended",
        "assign_job",
        "verify_job",
        "resume",
        "cleanup",
    ]
    assert "C:" not in repr(result)


@pytest.mark.parametrize(
    ("changes", "diagnostic", "last_call"),
    [
        ({"digest": "b" * 64}, "executable_identity", "digest"),
        ({"static_policy": False}, "executable_policy", "policy"),
        ({"profile_exists": True}, "appcontainer_exists", "profile_exists"),
        ({"loopback": True}, "loopback_exemption", "cleanup"),
        ({"job_policy": False}, "job_policy", "cleanup"),
    ],
)
def test_identity_and_isolation_fail_before_resume(
    changes: dict[str, object], diagnostic: str, last_call: str
) -> None:
    platform = FakeWindows(**changes)
    result = WindowsIsolationBoundary(platform).execute(REQUEST, SPEC)
    assert result.disposition == "launch_failed"
    assert result.diagnostics == (diagnostic,)
    assert "resume" not in platform.calls
    assert platform.calls[-1] == last_call


@pytest.mark.parametrize(
    ("transient", "disposition", "must_terminate"),
    [
        (TransientProcessResult(None, b"", b"", 10, timed_out=True), "timed_out", True),
        (TransientProcessResult(None, b"", b"", 10, cancelled=True), "cancelled", True),
        (
            TransientProcessResult(0, b"partial", b"", 10, stdout_limit_exceeded=True),
            "output_limit",
            True,
        ),
        (TransientProcessResult(7, b"", b"", 10), "nonzero_exit", False),
    ],
)
def test_terminal_outcomes_are_deterministic_and_bounded(
    transient: TransientProcessResult, disposition: str, must_terminate: bool
) -> None:
    platform = FakeWindows(result=transient)
    result = WindowsIsolationBoundary(platform).execute(REQUEST, SPEC)
    assert result.disposition == disposition
    assert ("terminate" in platform.calls) is must_terminate
    assert platform.calls[-1] == "cleanup"


def test_cleanup_failure_overrides_apparent_success() -> None:
    result = WindowsIsolationBoundary(FakeWindows(cleanup_ok=False)).execute(REQUEST, SPEC)
    assert result.disposition == "cleanup_failed"
    assert result.diagnostics == ("cleanup_failure",)


def test_platform_exception_is_reduced_to_fixed_diagnostic() -> None:
    platform = FakeWindows(fail_stage="create_suspended")
    result = WindowsIsolationBoundary(platform).execute(REQUEST, SPEC)
    assert result.disposition == "launch_failed"
    assert result.diagnostics == ("platform_failure",)
    assert "host-specific" not in repr(result)


def test_stderr_is_redacted_before_retention() -> None:
    transient = TransientProcessResult(
        0,
        b"{}",
        b"api_key=secret C:\\private\\bridge.exe C:\\Windows",
        10,
    )
    result = WindowsIsolationBoundary(FakeWindows(result=transient)).execute(REQUEST, SPEC)
    assert result.disposition == "completed"
    assert b"secret" not in result.stderr_redacted
    assert b"private" not in result.stderr_redacted
    assert b"Windows" not in result.stderr_redacted


@pytest.mark.parametrize(
    ("change", "diagnostic"),
    [
        ({"executable_sha256": "a" * 64}, "request_executable_identity"),
        ({"build_id": "different-build"}, "request_build_identity"),
        ({"appcontainer_name": "ats-tci-wrong"}, "appcontainer_identity"),
    ],
)
def test_launch_identity_mismatch_never_invokes_platform(
    change: dict[str, object], diagnostic: str
) -> None:
    values = {
        "executable": SPEC.executable,
        "executable_sha256": SPEC.executable_sha256,
        "build_id": SPEC.build_id,
        "appcontainer_name": SPEC.appcontainer_name,
        "environment": SPEC.environment,
    }
    values.update(change)
    platform = FakeWindows()
    result = WindowsIsolationBoundary(platform).execute(REQUEST, LaunchSpec(**values))
    assert result.disposition == "launch_failed"
    assert result.diagnostics == (diagnostic,)
    assert platform.calls == []


@pytest.mark.parametrize(
    "environment",
    [
        (),
        (("SYSTEMROOT", "C:\\Windows"),),
        (("WINDIR", "C:\\Windows"), ("SYSTEMROOT", "C:\\Windows")),
        (("SYSTEMROOT", "C:\\Windows"), ("WINDIR", "C:\\Windows"), ("TEMP", "C:\\Temp")),
    ],
)
def test_launch_spec_requires_exact_ordered_environment(
    environment: tuple[tuple[str, str], ...]
) -> None:
    with pytest.raises(ValueError, match="exact ordered allowlist"):
        LaunchSpec(
            SPEC.executable,
            SPEC.executable_sha256,
            SPEC.build_id,
            SPEC.appcontainer_name,
            environment,
        )


@pytest.mark.parametrize(
    "transient",
    [
        TransientProcessResult(0, b"x" * (4 * 1024 * 1024 + 1), b"", 10),
        TransientProcessResult(0, b"{}", b"x" * 16385, 10),
    ],
)
def test_stream_lengths_are_enforced_when_platform_flags_are_false(
    transient: TransientProcessResult,
) -> None:
    platform = FakeWindows(result=transient)
    result = WindowsIsolationBoundary(platform).execute(REQUEST, SPEC)
    assert result.disposition == "output_limit"
    assert result.diagnostics == ("stream_limit",)
    assert "terminate" in platform.calls


def test_actual_child_environment_values_are_always_redacted() -> None:
    secret_root = "C:\\sensitive-host-root"
    spec = LaunchSpec(
        SPEC.executable,
        SPEC.executable_sha256,
        SPEC.build_id,
        SPEC.appcontainer_name,
        (("SYSTEMROOT", secret_root), ("WINDIR", secret_root)),
    )
    transient = TransientProcessResult(0, b"{}", secret_root.encode(), 10)
    result = WindowsIsolationBoundary(FakeWindows(result=transient)).execute(REQUEST, spec)
    assert result.disposition == "completed"
    assert b"sensitive-host-root" not in result.stderr_redacted
