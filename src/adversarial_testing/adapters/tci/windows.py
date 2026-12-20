"""Injected Windows isolation orchestration for one pinned TCI process."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Protocol

from .contract import ValidatedRequest, redact_stderr_ats_host_secrets_v1
from .process import (
    LaunchSpec,
    ProcessLimits,
    RetainedProcessResult,
    TransientProcessResult,
    stream_digest,
)


class WindowsOperations(Protocol):
    """Narrow privileged operations implemented by the Windows host layer."""

    def executable_sha256(self, path: PureWindowsPath) -> str: ...

    def verify_static_runtime_policy(self, path: PureWindowsPath) -> bool: ...

    def create_empty_sandbox(self) -> object: ...

    def appcontainer_profile_exists(self, name: str) -> bool: ...

    def create_zero_capability_appcontainer(self, name: str) -> object: ...

    def has_loopback_exemption(self, appcontainer: object) -> bool: ...

    def create_suspended_process(
        self,
        executable: PureWindowsPath,
        stdin: bytes,
        environment: tuple[tuple[str, str], ...],
        sandbox: object,
        appcontainer: object,
    ) -> object: ...

    def assign_constrained_job(self, process: object) -> object: ...

    def verify_constrained_job(self, job: object) -> bool: ...

    def resume_and_drain(
        self,
        process: object,
        job: object,
        limits: ProcessLimits,
        cancellation_requested: bool,
    ) -> TransientProcessResult: ...

    def terminate_process_tree(self, job: object) -> None: ...

    def cleanup(
        self,
        process: object | None,
        job: object | None,
        sandbox: object | None,
        appcontainer: object | None,
        appcontainer_name: str,
    ) -> bool: ...


class _BoundaryFailure(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class WindowsIsolationBoundary:
    operations: WindowsOperations

    def execute(
        self,
        request: ValidatedRequest,
        spec: LaunchSpec,
        *,
        limits: ProcessLimits | None = None,
        cancellation_requested: bool = False,
    ) -> RetainedProcessResult:
        """Run one already validated request through the fixed isolation sequence."""
        selected_limits = limits or ProcessLimits()
        stdin = request.canonical
        if len(stdin) > selected_limits.stdin_bytes:
            return _retained("output_limit", None, b"", b"", 0, ("stdin_limit",))

        expected_digest = request.data["executable"]["executable_digest"]
        expected_build_id = request.data["build"]["build_id"]
        expected_appcontainer = f"ats-tci-{request.digest[:32]}"
        if spec.executable_sha256 != expected_digest:
            return _retained("launch_failed", None, b"", b"", 0, ("request_executable_identity",))
        if spec.build_id != expected_build_id:
            return _retained("launch_failed", None, b"", b"", 0, ("request_build_identity",))
        if spec.appcontainer_name != expected_appcontainer:
            return _retained("launch_failed", None, b"", b"", 0, ("appcontainer_identity",))

        process: object | None = None
        job: object | None = None
        sandbox: object | None = None
        appcontainer: object | None = None
        transient: TransientProcessResult | None = None
        disposition = "launch_failed"
        diagnostic = "launch_failed"
        try:
            if self.operations.executable_sha256(spec.executable) != spec.executable_sha256:
                raise _BoundaryFailure("executable_identity")
            if not self.operations.verify_static_runtime_policy(spec.executable):
                raise _BoundaryFailure("executable_policy")
            if self.operations.appcontainer_profile_exists(spec.appcontainer_name):
                raise _BoundaryFailure("appcontainer_exists")
            sandbox = self.operations.create_empty_sandbox()
            appcontainer = self.operations.create_zero_capability_appcontainer(spec.appcontainer_name)
            if self.operations.has_loopback_exemption(appcontainer):
                raise _BoundaryFailure("loopback_exemption")
            process = self.operations.create_suspended_process(
                spec.executable,
                stdin,
                spec.environment,
                sandbox,
                appcontainer,
            )
            job = self.operations.assign_constrained_job(process)
            if not self.operations.verify_constrained_job(job):
                raise _BoundaryFailure("job_policy")
            transient = self.operations.resume_and_drain(
                process, job, selected_limits, cancellation_requested
            )
            if transient.timed_out:
                disposition, diagnostic = "timed_out", "timeout"
            elif transient.cancelled:
                disposition, diagnostic = "cancelled", "cancelled"
            elif (
                transient.stdout_limit_exceeded
                or transient.stderr_limit_exceeded
                or len(transient.stdout) > selected_limits.stdout_bytes
                or len(transient.stderr) > selected_limits.stderr_bytes
            ):
                disposition, diagnostic = "output_limit", "stream_limit"
            elif transient.exit_code != 0:
                disposition, diagnostic = "nonzero_exit", "nonzero_exit"
            else:
                disposition, diagnostic = "completed", "completed"
        except _BoundaryFailure as exc:
            disposition, diagnostic = "launch_failed", exc.code
        except (OSError, RuntimeError, ValueError, TypeError):
            disposition, diagnostic = "launch_failed", "platform_failure"
        finally:
            if job is not None and disposition in {
                "timed_out",
                "cancelled",
                "output_limit",
                "launch_failed",
            }:
                try:
                    self.operations.terminate_process_tree(job)
                except (OSError, RuntimeError, ValueError):
                    disposition, diagnostic = "cleanup_failed", "termination_failure"
            cleanup_ok = True
            if any(value is not None for value in (process, job, sandbox, appcontainer)):
                try:
                    cleanup_ok = self.operations.cleanup(
                        process, job, sandbox, appcontainer, spec.appcontainer_name
                    )
                except (OSError, RuntimeError, ValueError):
                    cleanup_ok = False
            if not cleanup_ok:
                disposition, diagnostic = "cleanup_failed", "cleanup_failure"

        if transient is None:
            return _retained(disposition, None, b"", b"", 0, (diagnostic,))
        redacted = redact_stderr_ats_host_secrets_v1(
            transient.stderr,
            env_values=tuple(value for _, value in spec.environment),
        )
        return _retained(
            disposition,
            transient.exit_code,
            transient.stdout[: selected_limits.stdout_bytes],
            redacted.retained,
            transient.elapsed_ms,
            (diagnostic,),
        )


def _retained(
    disposition: str,
    exit_code: int | None,
    stdout: bytes,
    stderr: bytes,
    elapsed_ms: int,
    diagnostics: tuple[str, ...],
) -> RetainedProcessResult:
    return RetainedProcessResult(
        disposition=disposition,
        exit_code=exit_code,
        stdout=stdout,
        stdout_sha256=stream_digest(stdout),
        stderr_redacted=stderr,
        stderr_sha256=stream_digest(stderr),
        elapsed_ms=elapsed_ms,
        diagnostics=diagnostics,
    )
