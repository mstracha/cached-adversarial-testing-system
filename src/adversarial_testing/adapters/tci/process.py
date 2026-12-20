"""Bounded process value types for the pinned TCI virtual-time adapter."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import PureWindowsPath
from typing import Final

from .contract import MAX_STDERR_BYTES, MAX_STDIN_BYTES, MAX_STDOUT_BYTES, TIMEOUT_MS

SHA256_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
IDENTIFIER_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
MAX_DIAGNOSTICS: Final[int] = 8
MAX_DIAGNOSTIC_CHARS: Final[int] = 160
REQUIRED_ENVIRONMENT_NAMES: Final[tuple[str, str]] = ("SYSTEMROOT", "WINDIR")
PROCESS_DISPOSITIONS: Final[frozenset[str]] = frozenset(
    {
        "completed",
        "cancelled",
        "timed_out",
        "launch_failed",
        "nonzero_exit",
        "output_limit",
        "cleanup_failed",
    }
)


def _bounded_identifier(value: str, label: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER_RE.fullmatch(value):
        raise ValueError(f"{label} is malformed")
    return value


@dataclass(frozen=True, slots=True)
class LaunchSpec:
    """Trusted local launch input; paths never enter retained evidence."""

    executable: PureWindowsPath
    executable_sha256: str
    build_id: str
    appcontainer_name: str
    environment: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.executable, PureWindowsPath) or not self.executable.is_absolute():
            raise ValueError("executable must be an absolute Windows path")
        if not SHA256_RE.fullmatch(self.executable_sha256):
            raise ValueError("executable_sha256 must be lowercase SHA-256")
        _bounded_identifier(self.build_id, "build_id")
        _bounded_identifier(self.appcontainer_name, "appcontainer_name")
        if tuple(name for name, _ in self.environment) != REQUIRED_ENVIRONMENT_NAMES:
            raise ValueError("environment is not the exact ordered allowlist")
        for _, value in self.environment:
            if (
                not isinstance(value, str)
                or not value
                or len(value) > 512
                or any(character in value for character in ("\x00", "\r", "\n"))
            ):
                raise ValueError("environment value is malformed")


@dataclass(frozen=True, slots=True)
class ProcessLimits:
    stdin_bytes: int = MAX_STDIN_BYTES
    stdout_bytes: int = MAX_STDOUT_BYTES
    stderr_bytes: int = MAX_STDERR_BYTES
    timeout_ms: int = TIMEOUT_MS

    def __post_init__(self) -> None:
        ceilings = (
            (self.stdin_bytes, MAX_STDIN_BYTES),
            (self.stdout_bytes, MAX_STDOUT_BYTES),
            (self.stderr_bytes, MAX_STDERR_BYTES),
            (self.timeout_ms, TIMEOUT_MS),
        )
        if any(isinstance(value, bool) or not 1 <= value <= maximum for value, maximum in ceilings):
            raise ValueError("process limit exceeds the frozen ceiling")


@dataclass(frozen=True, slots=True)
class TransientProcessResult:
    """Raw platform output, confined to one in-memory conversion step."""

    exit_code: int | None
    stdout: bytes
    stderr: bytes
    elapsed_ms: int
    timed_out: bool = False
    cancelled: bool = False
    stdout_limit_exceeded: bool = False
    stderr_limit_exceeded: bool = False

    def __post_init__(self) -> None:
        if self.exit_code is not None and isinstance(self.exit_code, bool):
            raise ValueError("exit_code is malformed")
        if not isinstance(self.stdout, bytes) or not isinstance(self.stderr, bytes):
            raise TypeError("process streams must be bytes")
        if isinstance(self.elapsed_ms, bool) or self.elapsed_ms < 0 or self.elapsed_ms > TIMEOUT_MS:
            raise ValueError("elapsed_ms is outside the frozen bound")
        if self.timed_out and self.cancelled:
            raise ValueError("timeout and cancellation are mutually exclusive")


@dataclass(frozen=True, slots=True)
class RetainedProcessResult:
    disposition: str
    exit_code: int | None
    stdout: bytes
    stdout_sha256: str
    stderr_redacted: bytes
    stderr_sha256: str
    elapsed_ms: int
    diagnostics: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.disposition not in PROCESS_DISPOSITIONS:
            raise ValueError("unknown process disposition")
        if len(self.stdout) > MAX_STDOUT_BYTES or len(self.stderr_redacted) > MAX_STDERR_BYTES:
            raise ValueError("retained stream exceeds its bound")
        if hashlib.sha256(self.stdout).hexdigest() != self.stdout_sha256:
            raise ValueError("stdout digest mismatch")
        if hashlib.sha256(self.stderr_redacted).hexdigest() != self.stderr_sha256:
            raise ValueError("stderr digest mismatch")
        if len(self.diagnostics) > MAX_DIAGNOSTICS or any(
            not item or len(item) > MAX_DIAGNOSTIC_CHARS for item in self.diagnostics
        ):
            raise ValueError("diagnostics are not bounded")
        if self.disposition == "completed" and self.exit_code != 0:
            raise ValueError("completed process requires exit code zero")
        if self.disposition == "nonzero_exit" and (self.exit_code is None or self.exit_code == 0):
            raise ValueError("nonzero_exit requires a nonzero exit code")


def stream_digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()
