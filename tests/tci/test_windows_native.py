"""Deterministic unit tests for the concrete Windows host backend.

The privileged seam is replaced by a scripted in-memory fake, so every operation and every
partial-failure boundary is exercised without a Windows host and without a mock framework.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import sys
import threading
from dataclasses import asdict
from pathlib import Path, PureWindowsPath
from typing import Any

import pytest

from adversarial_testing.adapters.tci.contract import (
    MAX_STDERR_BYTES,
    MAX_STDIN_BYTES,
    MAX_STDOUT_BYTES,
    validate_request_bytes,
)
from adversarial_testing.adapters.tci.process import (
    LaunchSpec,
    ProcessLimits,
    TransientProcessResult,
)
from adversarial_testing.adapters.tci.windows import WindowsIsolationBoundary
from adversarial_testing.adapters.tci.windows_native import (
    APPCONTAINER_ENVIRONMENT_NAMES,
    APPCONTAINER_NAME_PREFIX,
    CANARY_INTERFACE,
    JOB_ACTIVE_PROCESS_LIMIT,
    JOB_BREAKAWAY_OK,
    JOB_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_JOB_MEMORY_LIMIT_BYTES,
    JOB_PROCESS_MEMORY_LIMIT_BYTES,
    JOB_REQUESTED_BASIC_LIMIT_FLAGS,
    ExecutableVerification,
    HostAppContainer,
    HostCanaryError,
    HostCanaryInvocation,
    HostJob,
    HostProcess,
    HostSandbox,
    StartedProcess,
    WindowsHostError,
    WindowsHostOperations,
    WindowsNativeApi,
    build_environment_block,
    environment_block_digest,
    execute_host_canary,
    parse_pe_static_facts,
    startup_contract_digest,
)
from adversarial_testing.schema.canonical import canonical_bytes

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = (ROOT / "tests" / "fixtures" / "tci" / "valid-request.json").read_bytes()
BUILD_ID = "tci-1.0.0-msvc19.50-x64-release-observed"
EXECUTABLE = PureWindowsPath("C:/ATS/bin/tci-bridge.exe")
SANDBOX_PARENT = PureWindowsPath("C:/ATS/tmp")
SANDBOX_PATH = SANDBOX_PARENT / "sbx"
ENVIRONMENT = (("SYSTEMROOT", "C:\\Windows"), ("WINDIR", "C:\\Windows"))
PROFILE_LOCAL_APP_DATA = PureWindowsPath("C:/Users/test/AppData/Local/Packages/ats-tci/AC")
SID = bytes.fromhex("01050000000005150000000000000000f0ffffff00000000")
SID_STRING = "S-1-15-2-1234567890-1234567890-1234567890-1234567890-1234567890-1234567890-1234567890"


# ---------------------------------------------------------------------------
# A deterministic, scriptable seam
# ---------------------------------------------------------------------------


class ScriptedApi(WindowsNativeApi):
    """An in-memory seam whose behaviour each test scripts, recording every call."""

    def __init__(self, image: bytes, *, identity_drift: bool = False) -> None:
        self.image = image
        self.identity_drift = identity_drift
        self.calls: list[str] = []
        self.next_handle = 100
        self.handles: dict[int, str] = {}
        self.opened = 0
        self.closed: list[int] = []
        self.profiles: set[str] = set()
        self.grants: dict[tuple[str, bytes], int] = {}
        self.sandboxes: set[PureWindowsPath] = set()
        self.sandbox_is_empty = True
        self.sandbox_enumerable = True
        self.written: list[tuple[int, bytes]] = []
        self.write_result: int | None = None
        self.pipe_sid_strings: list[str] = []
        self.sid_string = SID_STRING
        self.loopback = False
        self.job_limits: dict[str, Any] = {
            "basic_limit_flags": JOB_REQUESTED_BASIC_LIMIT_FLAGS,
            "kill_on_close": True,
            "active_process_limit": JOB_ACTIVE_PROCESS_LIMIT,
            "die_on_unhandled_exception": True,
            "breakaway_ok": False,
            "silent_breakaway_ok": False,
            "job_memory_limit_bytes": JOB_JOB_MEMORY_LIMIT_BYTES,
            "process_memory_limit_bytes": JOB_PROCESS_MEMORY_LIMIT_BYTES,
            "job_time_limit_ms": ProcessLimits().timeout_ms,
            "process_time_limit_ms": ProcessLimits().timeout_ms,
        }
        self.job_processes = 1
        self.process_states: list[dict[str, Any]] = []
        self.pipe_available = 0
        self.pipe_chunks: dict[int, list[bytes]] = {}
        self.resumes = 0
        self.terminated_jobs = 0
        self.wait_result = "signaled"
        self.fail: set[str] = set()
        self.request: Any = None
        self.drift_count = 0

    def _record(self, name: str) -> None:
        self.calls.append(name)
        if name in self.fail:
            raise WindowsHostError(f"{name}_failed")

    def _take(self) -> int:
        self.next_handle += 1
        return self.next_handle

    def available_calls(self) -> frozenset[str]:
        return frozenset({"scripted"})

    def close_handle(self, handle: int) -> bool:
        self._record("close_handle")
        if handle in self.closed:
            raise WindowsHostError("handle_double_close")
        self.closed.append(handle)
        return True

    def open_executable(self, path: PureWindowsPath) -> int:
        self._record("open_executable")
        if path != EXECUTABLE:
            raise WindowsHostError("executable_path_invalid")
        self.opened += 1
        handle = self._take()
        self.handles[handle] = "exe"
        return handle

    def _identity(self, handle: int) -> dict[str, Any]:
        if self.identity_drift and self.handles.get(handle) == "exe":
            self.drift_count += 1
            if self.drift_count > 1:
                return {
                    "volume_serial": 2,
                    "file_index": 9,
                    "size_bytes": len(self.image),
                    "final_path": "\\\\?\\C:\\Other\\tci-bridge.exe",
                }
        return {
            "volume_serial": 1,
            "file_index": 7,
            "size_bytes": len(self.image),
            "final_path": "\\\\?\\C:\\ATS\\bin\\tci-bridge.exe",
        }

    def read_executable(self, handle: int, *, max_bytes: int) -> tuple[bytes, int]:
        self._record("read_executable")
        if len(self.image) > max_bytes:
            raise WindowsHostError("executable_too_large")
        return self.image, len(self.image)

    def executable_identity(self, handle: int) -> dict[str, Any]:
        self._record("executable_identity")
        return self._identity(handle)

    def canonical_path(self, handle: int) -> str:
        self._record("canonical_path")
        return self._identity(handle)["final_path"]

    def sandbox_parent_exists(self, path: PureWindowsPath) -> bool:
        self._record("sandbox_parent_exists")
        return path == SANDBOX_PARENT

    def create_empty_directory(self, path: PureWindowsPath) -> None:
        self._record("create_empty_directory")
        if path in self.sandboxes:
            raise WindowsHostError("sandbox_not_fresh")
        self.sandboxes.add(path)

    def directory_is_empty(self, path: PureWindowsPath) -> bool:
        self._record("directory_is_empty")
        if not self.sandbox_enumerable:
            raise WindowsHostError("sandbox_enumeration_failed")
        if path not in self.sandboxes:
            raise WindowsHostError("sandbox_missing")
        return self.sandbox_is_empty

    def sandbox_empty(self, path: PureWindowsPath) -> bool:
        self._record("sandbox_empty")
        try:
            return self.directory_is_empty(path)
        except WindowsHostError as error:
            return error.code == "sandbox_missing"

    def remove_directory(self, path: PureWindowsPath) -> bool:
        self._record("remove_directory")
        self.sandboxes.discard(path)
        return True

    def grant_access(self, path: PureWindowsPath, sid_bytes: bytes, mask: int) -> bool:
        self._record("grant_access")
        key = (str(path), sid_bytes)
        if key in self.grants:
            raise WindowsHostError("access_grant_duplicate")
        self.grants[key] = mask
        return True

    def revoke_access(self, path: PureWindowsPath, sid_bytes: bytes) -> bool:
        self._record("revoke_access")
        self.grants.pop((str(path), sid_bytes), None)
        return True

    def appcontainer_profile_exists(self, name: str) -> bool:
        self._record("appcontainer_profile_exists")
        return name in self.profiles

    def create_appcontainer_profile(self, name: str) -> bytes:
        self._record("create_appcontainer_profile")
        if name in self.profiles:
            raise WindowsHostError("appcontainer_exists")
        self.profiles.add(name)
        return SID

    def appcontainer_folder_path(self, sid_string: str) -> PureWindowsPath:
        self._record("appcontainer_folder_path")
        if sid_string != self.sid_string:
            raise WindowsHostError("appcontainer_sid_invalid")
        return PROFILE_LOCAL_APP_DATA

    def delete_appcontainer_profile(self, name: str) -> bool:
        self._record("delete_appcontainer_profile")
        self.profiles.discard(name)
        return True

    def count_appcontainer_profiles(self, name: str) -> int:
        self._record("count_appcontainer_profiles")
        return 1 if name in self.profiles else 0

    def sid_length(self, sid_bytes: bytes) -> int:
        self._record("sid_length")
        return len(sid_bytes)

    def sid_to_string(self, sid_bytes: bytes) -> str:
        self._record("sid_to_string")
        return self.sid_string

    def has_loopback_exemption(self, sid_bytes: bytes) -> bool:
        self._record("has_loopback_exemption")
        return self.loopback

    def create_stdin_pipe(self, bound_bytes: int, sid_string: str) -> tuple[int, int]:
        self._record("create_stdin_pipe")
        self.pipe_sid_strings.append(sid_string)
        return self._take(), self._take()

    def create_output_pipe(self, bound_bytes: int, sid_string: str) -> tuple[int, int]:
        self._record("create_output_pipe")
        self.pipe_sid_strings.append(sid_string)
        return self._take(), self._take()

    def create_process(self, request: Any) -> StartedProcess:
        self._record("create_process")
        self.request = request
        block = request.environment_block
        block_digest = environment_block_digest(block)
        contract = startup_contract_digest(
            create_flags=request.create_flags,
            extended_startupinfo_present=True,
            inherit_handles=True,
            security_capabilities_attribute_present=True,
            capability_count=request.capability_count,
            handle_list_attribute_present=True,
            handle_list_count=3,
            environment_block_digest_value=block_digest,
            environment_member_count=len(APPCONTAINER_ENVIRONMENT_NAMES),
            no_shell=True,
            no_arguments=True,
            working_directory_is_fresh_sandbox=True,
            stdin_bound_bytes=request.stdin_bound_bytes,
            stdout_bound_bytes=request.stdout_bound_bytes,
            stderr_bound_bytes=request.stderr_bound_bytes,
        )
        return StartedProcess(
            process_handle=self._take(),
            thread_handle=self._take(),
            stdin_read_handle=request.stdin_read_handle,
            stdin_write_handle=request.stdin_write_handle,
            stdout_write_handle=request.stdout_write_handle,
            stdout_read_handle=request.stdout_read_handle,
            stderr_write_handle=request.stderr_write_handle,
            stderr_read_handle=request.stderr_read_handle,
            environment_block=block,
            environment_block_digest_value=block_digest,
            startup_contract_digest_value=contract,
            job_policy_digest_value="",
            appcontainer_sid_digest_value=hashlib.sha256(
                f"appcontainer-sid-v1|{SID.hex()}".encode()
            ).hexdigest(),
            capability_count=request.capability_count,
            handle_list_count=3,
            create_flags=request.create_flags,
            inherit_handles=True,
            extended_startupinfo_present=True,
            security_capabilities_attribute_present=True,
            handle_list_attribute_present=True,
            no_shell=True,
            no_arguments=True,
            working_directory_is_fresh_sandbox=True,
            stdin_bound_bytes=request.stdin_bound_bytes,
            stdout_bound_bytes=request.stdout_bound_bytes,
            stderr_bound_bytes=request.stderr_bound_bytes,
        )

    def recover_pending_process_creation(self) -> bool:
        self._record("recover_pending_process_creation")
        return True

    def resume(self, thread_handle: int) -> bool:
        self._record("resume")
        self.resumes += 1
        return True

    def process_state(self, process_handle: int) -> dict[str, Any]:
        self._record("process_state")
        if self.process_states:
            return self.process_states.pop(0)
        return {"exit_code": 0, "still_active": False}

    def terminate_process(self, process_handle: int, exit_code: int) -> bool:
        self._record("terminate_process")
        return True

    def wait(self, handle: int, timeout_ms: int) -> str:
        self._record("wait")
        if self.terminated_jobs:
            return "signaled"
        return self.wait_result

    def create_job(self, limits: ProcessLimits) -> int:
        self._record("create_job")
        if "job_time_limit_ms" not in self.job_limits:
            self.job_limits["job_time_limit_ms"] = limits.timeout_ms
            self.job_limits["process_time_limit_ms"] = limits.timeout_ms
        return self._take()

    def assign_process_to_job(self, job: int, process_handle: int) -> bool:
        self._record("assign_process_to_job")
        return True

    def is_process_in_job(self, process_handle: int, job: int) -> bool:
        self._record("is_process_in_job")
        return True

    def query_job_limits(self, job: int) -> dict[str, Any]:
        self._record("query_job_limits")
        return dict(self.job_limits)

    def terminate_job(self, job: int, exit_code: int) -> bool:
        self._record("terminate_job")
        self.terminated_jobs += 1
        self.job_processes = 0
        return True

    def count_processes_in_job(self, job: int) -> int:
        self._record("count_processes_in_job")
        return self.job_processes

    def pipe_state(self, handle: int) -> dict[str, Any]:
        self._record("pipe_state")
        pending = self.pipe_chunks.get(handle)
        available = len(pending[0]) if pending else self.pipe_available
        return {"available": available, "closed": available == 0}

    def read_pipe(self, handle: int, max_bytes: int) -> bytes:
        self._record("read_pipe")
        pending = self.pipe_chunks.get(handle)
        if pending:
            chunk = pending.pop(0)[:max_bytes]
            if not pending:
                self.pipe_chunks.pop(handle, None)
            return chunk
        data = b"" if self.pipe_available <= max_bytes else b"t" * max_bytes
        self.pipe_available = max(0, self.pipe_available - max_bytes)
        return data

    def write_pipe(self, handle: int, data: bytes) -> int:
        self._record("write_pipe")
        self.written.append((handle, bytes(data)))
        if self.write_result is not None:
            return self.write_result
        return len(data)

    def flush_pipe(self, handle: int) -> bool:
        self._record("flush_pipe")
        return True

    def cancel_synchronous_io(self, thread_id: int) -> bool:
        self._record("cancel_synchronous_io")
        return True


# ---------------------------------------------------------------------------
# A minimal, policy-valid PE/COFF image
# ---------------------------------------------------------------------------

_IMPORT_DLL = b"api-ms-win-core-processenvironment-l1-1-0.dll\x00"


def build_image(
    *,
    machine: int = 0x8664,
    subsystem: int = 3,
    dll_characteristics: int = 0x4140,
    characteristics: int = 0x0020,
    imported: bytes | None = _IMPORT_DLL,
    debug_rva: int = 0,
    debug_type: int | None = None,
) -> bytes:
    """Assemble the smallest image the static runtime policy accepts."""
    image = bytearray(0x1000)

    def put(offset: int, size: int, value: int) -> None:
        image[offset : offset + size] = int(value).to_bytes(size, "little")

    image[0:2] = b"MZ"
    put(0x3C, 4, 0x80)
    pe = 0x80
    image[pe : pe + 4] = b"PE\0\0"
    file_header = pe + 4
    put(file_header, 2, machine)
    put(file_header + 2, 2, 1)
    put(file_header + 16, 2, 240)
    put(file_header + 18, 2, characteristics)
    optional = file_header + 20
    put(optional, 2, 0x020B)
    put(optional + 68, 2, subsystem)
    put(optional + 70, 2, dll_characteristics)
    sections = optional + 240
    entry = sections
    image[entry : entry + 6] = b".rdata"
    put(entry + 8, 4, 0x200)
    put(entry + 12, 4, 0x1000)
    put(entry + 16, 4, 0x200)
    put(entry + 20, 4, 0x400)

    def data_directory(index: int, rva: int, size: int) -> None:
        base = optional + 112 + index * 8
        put(base, 4, rva)
        put(base + 4, 4, size)

    if imported is not None:
        descriptor_file = 0x400
        name_file = 0x440
        image[name_file : name_file + len(imported)] = imported
        data_directory(1, 0x1000, 40)
        image[descriptor_file + 12 : descriptor_file + 16] = (0x1040).to_bytes(4, "little")
    data_directory(10, 0x1000, 8)
    if debug_rva:
        data_directory(6, debug_rva, 8)
    if debug_type is not None:
        debug_file = 0x480
        raw_file = 0x4C0
        data_directory(6, 0x1080, 28)
        put(debug_file + 12, 4, debug_type)
        put(debug_file + 16, 4, 8)
        put(debug_file + 20, 4, 0x10C0)
        put(debug_file + 24, 4, raw_file)
        image[raw_file : raw_file + 8] = b"coffgrp\0"
    return bytes(image)


class Clock:
    def __init__(self, step: float = 0.001) -> None:
        self.now = 1000.0
        self.step = step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


def make_operations(
    api: WindowsNativeApi, *, digest: str | None = None, **kwargs: Any
) -> WindowsHostOperations:
    return WindowsHostOperations(
        api,
        executable=EXECUTABLE,
        sandbox_parent=SANDBOX_PARENT,
        sandbox_name="sbx",
        expected_digest=digest,
        **kwargs,
    )


def prepared(
    tmp_api: WindowsNativeApi | None = None, *, clock: Clock | None = None
) -> tuple[ScriptedApi, WindowsHostOperations]:
    api = tmp_api if tmp_api is not None else ScriptedApi(IMAGE)
    operations = make_operations(api, clock=clock or Clock())
    operations.executable_sha256(EXECUTABLE)
    return api, operations


def make_request(image_digest: str) -> Any:
    """The frozen minimal request re-bound to one executable digest."""
    document = json.loads(FIXTURE)
    document["executable"]["executable_digest"] = image_digest
    return validate_request_bytes(canonical_bytes(document))


IMAGE = build_image()
DIGEST = hashlib.sha256(IMAGE).hexdigest()
REQUEST = make_request(DIGEST)
APPCONTAINER_NAME = f"{APPCONTAINER_NAME_PREFIX}{REQUEST.digest[:32]}"


def spec() -> LaunchSpec:
    return LaunchSpec(
        executable=EXECUTABLE,
        executable_sha256=DIGEST,
        build_id=BUILD_ID,
        appcontainer_name=APPCONTAINER_NAME,
        environment=ENVIRONMENT,
    )


# ---------------------------------------------------------------------------
# Construction guards
# ---------------------------------------------------------------------------


def test_rejects_non_api_seam() -> None:
    with pytest.raises(WindowsHostError, match="native_api_missing"):
        WindowsHostOperations(
            object(),  # type: ignore[arg-type]
            executable=EXECUTABLE,
            sandbox_parent=SANDBOX_PARENT,
            sandbox_name="sbx",
        )


@pytest.mark.parametrize(
    "executable, parent, name",
    [
        (PureWindowsPath("relative/bridge.exe"), SANDBOX_PARENT, "sbx"),
        (EXECUTABLE, PureWindowsPath("relative"), "sbx"),
        (EXECUTABLE, SANDBOX_PARENT, ""),
        (EXECUTABLE, SANDBOX_PARENT, ".."),
        (EXECUTABLE, SANDBOX_PARENT, "a\\b"),
        (EXECUTABLE, SANDBOX_PARENT, "a/b"),
        (EXECUTABLE, SANDBOX_PARENT, "a:b"),
        (EXECUTABLE, SANDBOX_PARENT, "~sbx"),
    ],
)
def test_rejects_ambiguous_paths(executable: PureWindowsPath, parent: PureWindowsPath, name: str) -> None:
    with pytest.raises(WindowsHostError):
        WindowsHostOperations(
            ScriptedApi(IMAGE),
            executable=executable,
            sandbox_parent=parent,
            sandbox_name=name,
        )


def test_seam_is_the_only_privileged_path() -> None:
    api, operations = prepared()
    assert api.calls
    assert operations.verification is not None
    assert not any(c.startswith(("system(", "popen")) for c in api.calls)


# ---------------------------------------------------------------------------
# Pre-flight verification
# ---------------------------------------------------------------------------


def test_digest_is_proven_before_any_mutation() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, clock=Clock())
    digest = operations.executable_sha256(EXECUTABLE)
    assert digest == DIGEST
    mutating = {
        "create_empty_directory",
        "create_appcontainer_profile",
        "grant_access",
        "create_process",
    }
    assert not mutating.intersection(api.calls)


def test_digest_rejects_other_path() -> None:
    _, operations = prepared()
    with pytest.raises(WindowsHostError, match="executable_path_invalid"):
        operations.executable_sha256(PureWindowsPath("C:/Other/bridge.exe"))


def test_identity_drift_between_reads_is_rejected() -> None:
    api = ScriptedApi(IMAGE, identity_drift=True)
    operations = make_operations(api, clock=Clock())
    with pytest.raises(WindowsHostError, match="executable_identity"):
        operations.executable_sha256(EXECUTABLE)


def test_static_policy_recheck_without_verification_is_false() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, clock=Clock())
    assert operations.verify_static_runtime_policy(EXECUTABLE) is False


def test_static_policy_recheck_holds() -> None:
    _api, operations = prepared()
    assert operations.verify_static_runtime_policy(EXECUTABLE) is True


@pytest.mark.parametrize(
    "mutate",
    [
        lambda: build_image(machine=0x14c),
        lambda: build_image(subsystem=2),
        lambda: build_image(dll_characteristics=0x4100),
        lambda: build_image(dll_characteristics=0x4040),
        lambda: build_image(dll_characteristics=0x0140),
        lambda: build_image(imported=b"user32.dll\x00"),
        lambda: build_image(debug_rva=0x1000),
    ],
)
def test_static_policy_rejects_unsupported_images(mutate: Any) -> None:
    api = ScriptedApi(mutate())
    operations = make_operations(api, clock=Clock())
    with pytest.raises(WindowsHostError):
        operations.executable_sha256(EXECUTABLE)


def test_static_policy_allows_only_bounded_coff_group_debug_metadata() -> None:
    facts = parse_pe_static_facts(build_image(debug_type=13))
    assert facts.debug_directory_present is True

    with pytest.raises(WindowsHostError, match="executable_debug_directory_present"):
        parse_pe_static_facts(build_image(debug_type=2))


def test_static_policy_rejects_oversized_image() -> None:
    api = ScriptedApi(IMAGE)
    api.image = b"MZ" + bytes(70 * 1024 * 1024)
    operations = make_operations(api, clock=Clock())
    with pytest.raises(WindowsHostError, match="executable_too_large"):
        operations.executable_sha256(EXECUTABLE)


def test_policy_recheck_fails_when_image_changes() -> None:
    api, operations = prepared()
    api.image = build_image(subsystem=2)
    assert operations.verify_static_runtime_policy(EXECUTABLE) is False


# ---------------------------------------------------------------------------
# Sandbox and AppContainer
# ---------------------------------------------------------------------------


def test_sandbox_must_be_empty() -> None:
    api, operations = prepared()
    api.sandbox_is_empty = False
    with pytest.raises(WindowsHostError, match="sandbox_not_empty"):
        operations.create_empty_sandbox()


def test_sandbox_requires_a_proven_parent_directory() -> None:
    class NoParent(ScriptedApi):
        def sandbox_parent_exists(self, path: PureWindowsPath) -> bool:
            self._record("sandbox_parent_exists")
            return False

    api = NoParent(IMAGE)
    operations = make_operations(api, clock=Clock())
    with pytest.raises(WindowsHostError, match="sandbox_path_invalid"):
        operations.create_empty_sandbox()
    assert "create_empty_directory" not in api.calls
    assert api.sandboxes == set()


def test_sandbox_is_fresh() -> None:
    _api, operations = prepared()
    operations.create_empty_sandbox()
    with pytest.raises(WindowsHostError, match="sandbox_not_fresh"):
        operations.create_empty_sandbox()


def test_ambiguous_or_substituted_final_path_is_rejected() -> None:
    class Substituted(ScriptedApi):
        def canonical_path(self, handle: int) -> str:
            self._record("canonical_path")
            return "\\\\?\\C:\\Other\\" + EXECUTABLE.name

    api = Substituted(IMAGE)
    operations = make_operations(api, clock=Clock())
    with pytest.raises(WindowsHostError, match="canonical_path_mismatch"):
        operations.executable_sha256(EXECUTABLE)
    assert operations.verification is None
    assert api.sandboxes == set()
    assert api.profiles == set()


def test_final_path_change_between_verification_and_launch_is_rejected() -> None:
    class DriftingPath(ScriptedApi):
        def canonical_path(self, handle: int) -> str:
            self._record("canonical_path")
            self.path_reads += 1
            if self.path_reads > 1:
                return "\\\\?\\C:\\Other\\" + EXECUTABLE.name
            return "\\\\?\\C:\\ATS\\bin\\" + EXECUTABLE.name

    api = DriftingPath(IMAGE)
    api.path_reads = 0
    operations = make_operations(api, clock=Clock())
    operations.executable_sha256(EXECUTABLE)
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    with pytest.raises(WindowsHostError, match="executable_identity_changed"):
        operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)


def test_appcontainer_is_zero_capability_and_single() -> None:
    api, operations = prepared()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    assert isinstance(container, HostAppContainer)
    assert container.sid_bytes == SID
    assert container.granted == []
    assert api.profiles == {APPCONTAINER_NAME}


def test_appcontainer_duplicate_is_rejected() -> None:
    _api, operations = prepared()
    operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    with pytest.raises(WindowsHostError, match="appcontainer_exists"):
        operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)


def test_real_seam_never_deletes_a_profile_it_did_not_create() -> None:
    import adversarial_testing.adapters.tci.windows_native as native

    deleted: list[str] = []
    complete = {name: (lambda *args: 0) for name in native.REQUIRED_NATIVE_CALLS}
    complete["CreateAppContainerProfile"] = lambda *_args: native._HRESULT_ERROR_ALREADY_EXISTS
    complete["DeleteAppContainerProfile"] = lambda name: deleted.append(name) or 0
    api = native.Win32WindowsNativeApi(complete)

    with pytest.raises(WindowsHostError, match="appcontainer_exists"):
        api.create_appcontainer_profile(APPCONTAINER_NAME)
    assert api.delete_appcontainer_profile(APPCONTAINER_NAME) is True
    assert deleted == []


def test_loopback_exemption_is_visible_to_the_boundary() -> None:
    api, operations = prepared()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    assert operations.has_loopback_exemption(container) is False
    api.loopback = True
    assert operations.has_loopback_exemption(container) is True


def test_real_loopback_query_uses_sid_and_attributes_layout() -> None:
    import adversarial_testing.adapters.tci.windows_native as native

    entries = (native._SidAndAttributes * 1)()
    entries[0].sid = 1234
    entries[0].attributes = 0

    def query(count: Any, array: Any) -> int:
        count._obj.value = 1
        array._obj.value = ctypes.addressof(entries)
        return 0

    complete = {name: (lambda *args: 0) for name in native.REQUIRED_NATIVE_CALLS}
    complete["NetworkIsolationGetAppContainerConfig"] = query
    complete["EqualSid"] = lambda *_args: 1
    api = native.Win32WindowsNativeApi(complete)

    assert api.has_loopback_exemption(SID) is True


def test_loopback_rejects_foreign_identity() -> None:
    _, operations = prepared()
    with pytest.raises(WindowsHostError, match="launch_identity"):
        operations.has_loopback_exemption(object())


def test_minimum_access_grants_exactly_two_entries() -> None:
    api, operations = prepared()
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    process = operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)
    assert isinstance(process, HostProcess)
    assert sorted(api.grants) == sorted(
        [(str(EXECUTABLE), SID), (str(SANDBOX_PATH), SID)]
    )
    assert set(container.granted) == {EXECUTABLE, SANDBOX_PATH}


def test_unverified_grant_fails_closed() -> None:
    class NoGrant(ScriptedApi):
        def grant_access(self, path: PureWindowsPath, sid_bytes: bytes, mask: int) -> bool:
            return False

    api = NoGrant(IMAGE)
    operations = make_operations(api, clock=Clock())
    operations.executable_sha256(EXECUTABLE)
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    with pytest.raises(WindowsHostError, match="access_grant_unverified"):
        operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)


# ---------------------------------------------------------------------------
# Launch
# ---------------------------------------------------------------------------


def test_launch_rejects_foreign_identity_objects() -> None:
    _, operations = prepared()
    with pytest.raises(WindowsHostError, match="launch_identity"):
        operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, object(), object())


def test_launch_rejects_other_executable() -> None:
    _, operations = prepared()
    sandbox = HostSandbox(path=SANDBOX_PATH)
    container = HostAppContainer(
        name=APPCONTAINER_NAME,
        sid_bytes=SID,
        local_app_data=PROFILE_LOCAL_APP_DATA,
    )
    with pytest.raises(WindowsHostError, match="launch_identity"):
        operations.create_suspended_process(
            PureWindowsPath("C:/Other/bridge.exe"), b"{}", ENVIRONMENT, sandbox, container
        )


@pytest.mark.parametrize(
    "environment",
    [
        (),
        (("SYSTEMROOT", "C:\\Windows"),),
        (("WINDIR", "C:\\Windows"), ("SYSTEMROOT", "C:\\Windows")),
        (("SYSTEMROOT", "C:\\Windows"), ("WINDIR", "C:\\Windows"), ("PATH", "C:\\x")),
        (("COMSPEC", "C:\\Windows\\System32\\cmd.exe"), ("WINDIR", "C:\\Windows")),
    ],
)
def test_launch_rejects_any_environment_other_than_the_exact_allowlist(
    environment: tuple[tuple[str, str], ...],
) -> None:
    _, operations = prepared()
    sandbox = HostSandbox(path=SANDBOX_PATH)
    container = HostAppContainer(
        name=APPCONTAINER_NAME,
        sid_bytes=SID,
        local_app_data=PROFILE_LOCAL_APP_DATA,
    )
    with pytest.raises(WindowsHostError, match="launch_interpolation"):
        operations.create_suspended_process(
            EXECUTABLE, b"{}", environment, sandbox, container
        )


def test_launch_rejects_oversized_stdin() -> None:
    _, operations = prepared()
    sandbox = HostSandbox(path=SANDBOX_PATH)
    container = HostAppContainer(
        name=APPCONTAINER_NAME,
        sid_bytes=SID,
        local_app_data=PROFILE_LOCAL_APP_DATA,
    )
    with pytest.raises(WindowsHostError, match="stream_limit"):
        operations.create_suspended_process(
            EXECUTABLE, b"{" * (MAX_STDIN_BYTES + 1), ENVIRONMENT, sandbox, container
        )


def test_launch_without_verification_fails_closed() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, clock=Clock())
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    with pytest.raises(WindowsHostError, match="executable_identity"):
        operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)


def test_identity_change_between_verification_and_launch_is_rejected() -> None:
    api, operations = prepared()
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    api.identity_drift = True
    with pytest.raises(WindowsHostError, match="executable_identity_changed"):
        operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)


def test_launch_contract_is_the_frozen_one() -> None:
    api, operations = prepared()
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    process = operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)
    request = api.request
    assert request.create_flags == 0x0808_0404
    assert request.inherit_handles is True
    assert request.capability_count == 0
    assert request.sandbox == SANDBOX_PATH
    assert request.sid_bytes == SID
    assert request.environment_block == build_environment_block(
        (("LOCALAPPDATA", str(PROFILE_LOCAL_APP_DATA)), *ENVIRONMENT)
    )
    assert request.stdout_bound_bytes == ProcessLimits().stdout_bytes
    assert request.stderr_bound_bytes == ProcessLimits().stderr_bytes
    assert process.started.no_shell is True
    assert process.started.no_arguments is True
    assert process.started.handle_list_count == 3
    assert process.started.security_capabilities_attribute_present is True
    assert process.started.working_directory_is_fresh_sandbox is True


def test_launch_lock_remains_open_through_process_creation() -> None:
    class ObservesLaunchLock(ScriptedApi):
        launch_lock: int | None = None

        def create_process(self, request: Any) -> StartedProcess:
            open_executable_handles = [
                handle
                for handle, kind in self.handles.items()
                if kind == "exe" and handle not in self.closed
            ]
            assert len(open_executable_handles) == 1
            self.launch_lock = open_executable_handles[0]
            return super().create_process(request)

    api = ObservesLaunchLock(IMAGE)
    operations = make_operations(api, clock=Clock())
    operations.executable_sha256(EXECUTABLE)
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)

    assert api.launch_lock is not None
    assert api.launch_lock in api.closed


def test_child_only_handles_are_closed_after_create() -> None:
    api, operations = prepared()
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    process = operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)
    child_only = {
        process.started.stdin_read_handle,
        process.started.stdout_write_handle,
        process.started.stderr_write_handle,
    }
    assert child_only.issubset(set(api.closed))
    parent = set(process.parent_handles())
    assert parent.isdisjoint(child_only)


@pytest.mark.parametrize("recovery_failure", ("terminate", "wait", "close"))
def test_post_create_failure_retains_ownership_until_cleanup_is_proven(
    recovery_failure: str,
) -> None:
    class FailsRecovery(ScriptedApi):
        active = True
        child_close_attempts = 0
        failure: str | None

        def __init__(self, image: bytes) -> None:
            super().__init__(image)
            self.failure = recovery_failure

        def close_handle(self, handle: int) -> bool:
            request = self.request
            if request is not None and handle == request.stdin_read_handle:
                self.child_close_attempts += 1
                if self.child_close_attempts == 1 or self.failure == "close":
                    return False
            return super().close_handle(handle)

        def process_state(self, process_handle: int) -> dict[str, Any]:
            self._record("process_state")
            return {"exit_code": 259 if self.active else 0xA7A50001, "still_active": self.active}

        def terminate_process(self, process_handle: int, exit_code: int) -> bool:
            self._record("terminate_process")
            if self.failure == "terminate":
                return False
            if self.failure != "wait":
                self.active = False
            return True

        def wait(self, handle: int, timeout_ms: int) -> str:
            self._record("wait")
            return "timeout" if self.failure == "wait" else "signaled"

    api = FailsRecovery(IMAGE)
    operations = make_operations(api, clock=Clock())
    operations.executable_sha256(EXECUTABLE)
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)

    with pytest.raises(WindowsHostError, match="child_handle_close_failed"):
        operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)

    pending = operations._pending_process
    assert pending is not None
    expected_handles = set(pending.parent_handles())
    assert operations.cleanup(None, None, sandbox, container, APPCONTAINER_NAME) is False
    assert operations._pending_process is pending
    if recovery_failure in {"terminate", "wait"}:
        assert pending.started.process_handle not in pending.closed
        assert sandbox.path in api.sandboxes
        assert APPCONTAINER_NAME in api.profiles
        assert api.grants

    api.failure = None
    api.active = True
    assert operations.cleanup(None, None, sandbox, container, APPCONTAINER_NAME) is True
    assert operations._pending_process is None
    assert api.active is False
    assert expected_handles.issubset(set(api.closed))
    assert len(api.closed) == len(set(api.closed))


def test_create_failure_still_closes_child_handles() -> None:
    class NoCreate(ScriptedApi):
        def create_process(self, request: Any) -> StartedProcess:
            raise WindowsHostError("process_create_failed")

    api = NoCreate(IMAGE)
    operations = make_operations(api, clock=Clock())
    operations.executable_sha256(EXECUTABLE)
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    with pytest.raises(WindowsHostError, match="process_create_failed"):
        operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)
    all_pipe_handles = {103, 104, 105, 106, 107, 108}
    assert all_pipe_handles.issubset(set(api.closed))
    assert len(api.closed) == len(set(api.closed))


@pytest.mark.parametrize("failure", ("create_output_pipe", "create_process"))
def test_every_acquired_pipe_handle_is_closed_on_launch_failure(failure: str) -> None:
    class FailsAt(ScriptedApi):
        output_calls = 0
        pipe_handles: list[int]

        def __init__(self, image: bytes) -> None:
            super().__init__(image)
            self.pipe_handles = []

        def create_stdin_pipe(self, bound_bytes: int, sid_string: str) -> tuple[int, int]:
            pair = super().create_stdin_pipe(bound_bytes, sid_string)
            self.pipe_handles.extend(pair)
            return pair

        def create_output_pipe(self, bound_bytes: int, sid_string: str) -> tuple[int, int]:
            self.output_calls += 1
            if failure == "create_output_pipe" and self.output_calls == 2:
                raise WindowsHostError("pipe_create_failed")
            pair = super().create_output_pipe(bound_bytes, sid_string)
            self.pipe_handles.extend(pair)
            return pair

        def create_process(self, request: Any) -> StartedProcess:
            if failure == "create_process":
                raise WindowsHostError("process_create_failed")
            return super().create_process(request)

    api = FailsAt(IMAGE)
    operations = make_operations(api, clock=Clock())
    operations.executable_sha256(EXECUTABLE)
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    with pytest.raises(WindowsHostError):
        operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)
    assert set(api.pipe_handles).issubset(set(api.closed))


# ---------------------------------------------------------------------------
# Job object
# ---------------------------------------------------------------------------


def launched(
    *, clock: Clock | None = None
) -> tuple[ScriptedApi, WindowsHostOperations, HostSandbox, HostAppContainer, HostProcess]:
    api, operations = prepared(clock=clock)
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    process = operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)
    return api, operations, sandbox, container, process


def test_job_is_assigned_and_verified_before_resume() -> None:
    api, operations, _, _, process = launched()
    job = operations.assign_constrained_job(process)
    assert isinstance(job, HostJob)
    assert operations.verify_constrained_job(job) is True
    assert "resume" not in api.calls
    assert api.calls.index("assign_process_to_job") < api.calls.index("query_job_limits")
    assert job.facts is not None
    assert job.process.started.job_policy_digest_value == job.policy_digest_value


def test_job_rejects_foreign_identity() -> None:
    _, operations, _, _, _ = launched()
    with pytest.raises(WindowsHostError, match="launch_identity"):
        operations.assign_constrained_job(object())
    assert operations.verify_constrained_job(object()) is False


@pytest.mark.parametrize(
    "key, value",
    [
        ("kill_on_close", False),
        ("active_process_limit", 4),
        ("die_on_unhandled_exception", False),
        ("breakaway_ok", True),
        ("silent_breakaway_ok", True),
        ("job_memory_limit_bytes", JOB_JOB_MEMORY_LIMIT_BYTES * 4),
        ("process_memory_limit_bytes", JOB_PROCESS_MEMORY_LIMIT_BYTES * 4),
        ("job_time_limit_ms", ProcessLimits().timeout_ms * 2),
        ("process_time_limit_ms", ProcessLimits().timeout_ms * 2),
        ("basic_limit_flags", JOB_REQUESTED_BASIC_LIMIT_FLAGS | JOB_BREAKAWAY_OK),
        ("basic_limit_flags", JOB_REQUESTED_BASIC_LIMIT_FLAGS & ~JOB_DIE_ON_UNHANDLED_EXCEPTION),
        ("basic_limit_flags", 0),
    ],
)
def test_unenforced_job_policy_is_rejected(key: str, value: Any) -> None:
    api, operations, _, _, process = launched()
    api.job_limits[key] = value
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job) is False


def test_failed_assignment_fails_closed() -> None:
    class NoAssign(ScriptedApi):
        def assign_process_to_job(self, job: int, process_handle: int) -> bool:
            return False

    api = NoAssign(IMAGE)
    operations = make_operations(api, clock=Clock())
    operations.executable_sha256(EXECUTABLE)
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    process = operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)
    with pytest.raises(WindowsHostError, match="job_assign_failed"):
        operations.assign_constrained_job(process)
    assert api.next_handle in api.closed


def test_unproven_membership_is_rejected() -> None:
    class NoMember(ScriptedApi):
        def is_process_in_job(self, process_handle: int, job: int) -> bool:
            return False

    api = NoMember(IMAGE)
    operations = make_operations(api, clock=Clock())
    operations.executable_sha256(EXECUTABLE)
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    process = operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)
    with pytest.raises(WindowsHostError, match="job_membership"):
        operations.assign_constrained_job(process)
    assert api.next_handle in api.closed


# ---------------------------------------------------------------------------
# Drain
# ---------------------------------------------------------------------------


def drained(
    states: list[dict[str, Any]] | None = None,
    *,
    chunks: dict[int, list[bytes]] | None = None,
    clock: Clock | None = None,
) -> tuple[ScriptedApi, WindowsHostOperations, HostProcess, HostJob]:
    api, operations, _, _, process = launched(clock=clock or Clock())
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    api.process_states = list(states or [])
    api.pipe_chunks = {process.started.stdout_read_handle: list(chunks.get("out", []))} if chunks else {}
    if chunks and "err" in chunks:
        api.pipe_chunks[process.started.stderr_read_handle] = list(chunks["err"])
    return api, operations, process, job


def test_clean_run_returns_exit_zero_and_no_output() -> None:
    api, operations, process, job = drained()
    result = operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert isinstance(result, TransientProcessResult)
    assert result.exit_code == 0
    assert result.stdout == b"" and result.stderr == b""
    assert result.timed_out is False and result.cancelled is False
    assert api.resumes == 1


def test_resume_happens_after_job_verification() -> None:
    api, operations, process, job = drained()
    operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert api.calls.index("query_job_limits") < api.calls.index("resume")


def test_stdin_is_written_once_and_the_write_handle_closed() -> None:
    api, operations, process, job = drained()
    operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert process.stdin_closed is True
    assert process.started.stdin_write_handle in api.closed
    assert api.closed.count(process.started.stdin_write_handle) == 1


def test_captured_output_is_returned() -> None:
    _api, operations, process, job = drained(
        [{"exit_code": 0, "still_active": False}],
        chunks={"out": [b'{"ok":true}'], "err": [b"note"]},
    )
    result = operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert result.stdout == b'{"ok":true}'
    assert result.stderr == b"note"


def test_nonzero_exit_is_reported() -> None:
    _, operations, process, job = drained([{"exit_code": 3, "still_active": False}])
    result = operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert result.exit_code == 3


def test_signaled_wait_refreshes_the_terminal_exit_code() -> None:
    _api, operations, process, job = drained(
        [
            {"exit_code": 259, "still_active": True},
            {"exit_code": 0, "still_active": False},
        ]
    )

    result = operations.resume_and_drain(process, job, ProcessLimits(), False)

    assert result.exit_code == 0
    assert result.timed_out is False


def test_timeout_terminates_the_whole_tree() -> None:
    states = [{"exit_code": 259, "still_active": True}] * 400
    api, operations, process, job = drained(states, clock=Clock(step=31.0))
    api.wait_result = "timeout"
    result = operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert result.timed_out is True
    assert result.exit_code is None
    assert api.terminated_jobs == 1
    assert "terminate_job" in api.calls


def test_cancellation_terminates_before_resume() -> None:
    api, operations, process, job = drained()
    result = operations.resume_and_drain(process, job, ProcessLimits(), True)
    assert result.cancelled is True
    assert api.resumes == 0
    assert api.terminated_jobs == 1


def test_stdout_overflow_terminates_the_tree() -> None:
    limits = ProcessLimits(stdout_bytes=8)
    api, operations, _, _, process = launched()
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    api.pipe_chunks = {process.started.stdout_read_handle: [b"0123456789"]}
    result = operations.resume_and_drain(process, job, limits, False)
    assert result.stdout_limit_exceeded is True
    assert api.terminated_jobs == 1
    assert len(result.stdout) <= 8


def test_stderr_overflow_terminates_the_tree() -> None:
    limits = ProcessLimits(stderr_bytes=8)
    api, operations, _, _, process = launched()
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    api.pipe_chunks = {process.started.stderr_read_handle: [b"e" * 40]}
    result = operations.resume_and_drain(process, job, limits, False)
    assert result.stderr_limit_exceeded is True
    assert api.terminated_jobs == 1


def test_elapsed_ms_stays_within_the_frozen_bound() -> None:
    _, operations, process, job = drained([{"exit_code": 0, "still_active": False}])
    result = operations.resume_and_drain(process, job, ProcessLimits(timeout_ms=25), False)
    assert 0 <= result.elapsed_ms <= 25


def test_drain_rejects_foreign_identity() -> None:
    _, operations, process, job = drained()
    with pytest.raises(WindowsHostError, match="launch_identity"):
        operations.resume_and_drain(object(), job, ProcessLimits(), False)
    with pytest.raises(WindowsHostError, match="launch_identity"):
        operations.resume_and_drain(process, object(), ProcessLimits(), False)


def test_drain_requires_a_verified_job_policy() -> None:
    _api, operations, _, _, process = launched()
    job = HostJob(handle=1, process=process)
    with pytest.raises(WindowsHostError, match="job_policy"):
        operations.resume_and_drain(process, job, ProcessLimits(), False)


def test_termination_that_leaves_a_process_is_a_failure() -> None:
    api, operations, _process, job = drained(
        [{"exit_code": 259, "still_active": True}] * 400
    )
    api.wait_result = "timeout"
    api.job_processes = 3

    def fake_terminate(job_handle: int, exit_code: int) -> bool:
        return True

    api.terminate_job = fake_terminate  # type: ignore[method-assign]
    with pytest.raises(WindowsHostError, match="termination_failure"):
        operations.terminate_process_tree(job)


def test_termination_that_never_signals_is_a_failure() -> None:
    api, operations, _process, job = drained()

    def never(job_handle: int, exit_code: int) -> bool:
        return True

    api.terminate_job = never  # type: ignore[method-assign]
    api.wait_result = "timeout"
    with pytest.raises(WindowsHostError, match="termination_failure"):
        operations.terminate_process_tree(job)


def test_proven_termination_is_not_repeated() -> None:
    api, operations, _, _, process = launched()
    job = operations.assign_constrained_job(process)
    operations.terminate_process_tree(job)
    operations.terminate_process_tree(job)
    assert api.calls.count("terminate_job") == 1


def test_termination_rejects_foreign_identity() -> None:
    _, operations, _, _, _ = launched()
    with pytest.raises(WindowsHostError, match="launch_identity"):
        operations.terminate_process_tree(object())


# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------


def test_cleanup_releases_everything_on_success() -> None:
    api, operations, sandbox, container, process = launched()
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert operations.cleanup(process, job, sandbox, container, APPCONTAINER_NAME) is True
    assert api.profiles == set()
    assert api.sandboxes == set()
    assert api.grants == {}
    for handle in process.parent_handles():
        assert handle in api.closed
    assert job.handle in api.closed
    assert container.granted == []


def test_cleanup_is_idempotent_for_closed_handles() -> None:
    _api, operations, sandbox, container, process = launched()
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert operations.cleanup(process, job, sandbox, container, APPCONTAINER_NAME) is True
    assert operations.cleanup(process, job, sandbox, container, APPCONTAINER_NAME) is False


def test_cleanup_terminates_a_child_that_failed_before_job_assignment() -> None:
    api, operations, sandbox, container, process = launched()
    api.process_states = [
        {"exit_code": 259, "still_active": True},
        {"exit_code": 0xA7A50001, "still_active": False},
    ]

    assert operations.cleanup(process, None, sandbox, container, APPCONTAINER_NAME) is True
    assert "terminate_process" in api.calls
    assert "wait" in api.calls
    assert api.profiles == set()
    assert api.grants == {}


def test_cleanup_reports_a_stuck_handle() -> None:
    api, operations, sandbox, container, process = launched()
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    operations.resume_and_drain(process, job, ProcessLimits(), False)
    stuck = process.started.process_handle

    def partial(handle: int) -> bool:
        if handle == stuck:
            raise WindowsHostError("close_failed")
        return api.__class__.close_handle(api, handle)

    api.close_handle = partial  # type: ignore[method-assign]
    assert operations.cleanup(process, job, sandbox, container, APPCONTAINER_NAME) is False


def test_cleanup_reports_a_residual_profile() -> None:
    api, operations, sandbox, container, process = launched()
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    operations.resume_and_drain(process, job, ProcessLimits(), False)

    def lingering(name: str) -> bool:
        return True

    api.delete_appcontainer_profile = lingering  # type: ignore[method-assign]
    assert operations.cleanup(process, job, sandbox, container, APPCONTAINER_NAME) is False


def test_cleanup_reports_a_residual_grant() -> None:
    _api, operations, sandbox, container, process = launched()
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert operations.cleanup(process, job, sandbox, container, APPCONTAINER_NAME) is True
    container.granted.append(EXECUTABLE)
    assert operations.cleanup(process, job, sandbox, container, APPCONTAINER_NAME) is False


def test_cleanup_survives_missing_objects() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, clock=Clock())
    assert operations.cleanup(None, None, None, None, APPCONTAINER_NAME) is True


def test_cleanup_after_a_launch_failure_still_removes_the_profile() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, clock=Clock())
    operations.executable_sha256(EXECUTABLE)
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    with pytest.raises(WindowsHostError):
        operations.assign_constrained_job(object())
    assert operations.cleanup(None, None, sandbox, container, APPCONTAINER_NAME) is True
    assert api.profiles == set()


# ---------------------------------------------------------------------------
# Boundary integration
# ---------------------------------------------------------------------------


def test_boundary_completes_through_the_real_host_layer() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    boundary = WindowsIsolationBoundary(operations)
    retained = boundary.execute(REQUEST, spec())
    assert retained.disposition == "completed"
    assert retained.exit_code == 0
    assert retained.diagnostics == ("completed",)
    assert api.profiles == set()
    assert api.sandboxes == set()


def test_boundary_reports_a_platform_failure_without_leaking_text() -> None:
    api = ScriptedApi(IMAGE)
    api.fail = {"create_appcontainer_profile"}
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    retained = WindowsIsolationBoundary(operations).execute(REQUEST, spec())
    assert retained.disposition == "launch_failed"
    assert retained.diagnostics == ("platform_failure",)
    assert all(len(code) <= 64 and code.isidentifier() for code in retained.diagnostics)


def test_boundary_reports_a_job_policy_failure() -> None:
    api = ScriptedApi(IMAGE)
    api.job_limits["kill_on_close"] = False
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    retained = WindowsIsolationBoundary(operations).execute(REQUEST, spec())
    assert retained.disposition == "launch_failed"
    assert retained.diagnostics == ("job_policy",)


def test_boundary_reports_a_loopback_exemption() -> None:
    api = ScriptedApi(IMAGE)
    api.loopback = True
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    retained = WindowsIsolationBoundary(operations).execute(REQUEST, spec())
    assert retained.disposition == "launch_failed"
    assert retained.diagnostics == ("loopback_exemption",)


def test_boundary_reports_a_timeout() -> None:
    api = ScriptedApi(IMAGE)
    api.process_states = [{"exit_code": 259, "still_active": True}] * 400
    api.wait_result = "timeout"
    operations = make_operations(api, digest=DIGEST, clock=Clock(step=31.0))
    retained = WindowsIsolationBoundary(operations).execute(REQUEST, spec())
    assert retained.disposition == "timed_out"
    assert api.terminated_jobs == 1


def test_boundary_reports_a_cleanup_failure() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())

    def lingering(name: str) -> bool:
        return True

    api.delete_appcontainer_profile = lingering  # type: ignore[method-assign]
    retained = WindowsIsolationBoundary(operations).execute(REQUEST, spec())
    assert retained.disposition == "cleanup_failed"
    assert retained.diagnostics == ("cleanup_failure",)


def test_retained_evidence_holds_no_host_paths_or_sids() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, clock=Clock())
    retained = WindowsIsolationBoundary(operations).execute(REQUEST, spec())
    text = repr(asdict(retained))
    for forbidden in ("C:/", "C:\\", "ATS", "S-1-", "Windows\\", str(SID.hex())):
        assert forbidden not in text


# ---------------------------------------------------------------------------
# Host canary
# ---------------------------------------------------------------------------


def invocation() -> HostCanaryInvocation:
    return HostCanaryInvocation(
        executable=EXECUTABLE,
        executable_sha256=DIGEST,
        request_digest=REQUEST.digest,
        build_id=BUILD_ID,
        appcontainer_name=APPCONTAINER_NAME,
        environment=ENVIRONMENT,
        stdin=REQUEST.canonical,
        limits=ProcessLimits(),
    )


def host_identity() -> dict[str, str]:
    return {
        "os_build": "10.0.22631",
        "machine_architecture": "AMD64",
        "toolchain_id": "msvc-19.41",
        "python_version": "3.12.7",
    }


def test_canary_interface_identity() -> None:
    assert CANARY_INTERFACE == "ats.tci.host-canary.execute/1"
    assert invocation().interface if hasattr(invocation(), "interface") else CANARY_INTERFACE


def test_canary_runs_and_produces_a_scrubbed_receipt() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    receipt = execute_host_canary(invocation(), operations, host_identity())
    document = receipt.to_canonical()
    assert document["interface"] == CANARY_INTERFACE
    assert document["exit_code"] == 0
    assert document["cleanup_complete"] is True
    assert document["sandbox_empty"] is True
    assert document["capability_count"] == 0
    assert document["residual_process_count"] == 0
    assert document["residual_profile_count"] == 0
    assert document["stdout_sha256"] == hashlib.sha256(b"").hexdigest()
    assert "canary_completed" in document["diagnostics"]
    assert "canary_cleanup_verified" in document["diagnostics"]
    assert api.profiles == set()
    assert api.sandboxes == set()
    assert api.grants == {}


@pytest.mark.parametrize(
    ("stdout", "stderr", "exit_code"),
    [
        (b"o" * MAX_STDOUT_BYTES, b"", 0),
        (b"", b"e" * MAX_STDERR_BYTES, 5),
    ],
    ids=("stdout", "stderr"),
)
def test_canary_receipt_accepts_each_exact_process_stream_bound(
    stdout: bytes, stderr: bytes, exit_code: int
) -> None:
    class ExactBoundStreams(WindowsHostOperations):
        def resume_and_drain(
            self,
            process: object,
            job: object,
            limits: ProcessLimits,
            cancellation_requested: bool,
        ) -> TransientProcessResult:
            return TransientProcessResult(
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                elapsed_ms=1,
            )

    api = ScriptedApi(IMAGE)
    operations = ExactBoundStreams(
        api,
        executable=EXECUTABLE,
        sandbox_parent=SANDBOX_PARENT,
        sandbox_name=SANDBOX_PATH.name,
        limits=ProcessLimits(),
        expected_digest=DIGEST,
        clock=Clock(),
    )

    receipt = execute_host_canary(invocation(), operations, host_identity())

    assert receipt.stdout_sha256 == hashlib.sha256(stdout).hexdigest()
    assert receipt.stderr_sha256 == hashlib.sha256(stderr).hexdigest()


@pytest.mark.parametrize(
    ("stdout", "stderr", "exit_code"),
    [
        (b"o" * (MAX_STDOUT_BYTES + 1), b"", 0),
        (b"", b"e" * (MAX_STDERR_BYTES + 1), 5),
    ],
    ids=("stdout", "stderr"),
)
def test_canary_receipt_rejects_the_first_byte_above_each_process_stream_bound(
    stdout: bytes, stderr: bytes, exit_code: int
) -> None:
    class OversizedStreams(WindowsHostOperations):
        def resume_and_drain(
            self,
            process: object,
            job: object,
            limits: ProcessLimits,
            cancellation_requested: bool,
        ) -> TransientProcessResult:
            return TransientProcessResult(
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                elapsed_ms=1,
            )

    api = ScriptedApi(IMAGE)
    operations = OversizedStreams(
        api,
        executable=EXECUTABLE,
        sandbox_parent=SANDBOX_PARENT,
        sandbox_name=SANDBOX_PATH.name,
        limits=ProcessLimits(),
        expected_digest=DIGEST,
        clock=Clock(),
    )

    with pytest.raises(HostCanaryError, match="canary_stream_ceiling"):
        execute_host_canary(invocation(), operations, host_identity())


def test_canary_receipt_still_rejects_nonempty_stderr_on_success() -> None:
    class SuccessfulStderr(WindowsHostOperations):
        def resume_and_drain(
            self,
            process: object,
            job: object,
            limits: ProcessLimits,
            cancellation_requested: bool,
        ) -> TransientProcessResult:
            return TransientProcessResult(
                exit_code=0,
                stdout=b"",
                stderr=b"unexpected",
                elapsed_ms=1,
            )

    api = ScriptedApi(IMAGE)
    operations = SuccessfulStderr(
        api,
        executable=EXECUTABLE,
        sandbox_parent=SANDBOX_PARENT,
        sandbox_name=SANDBOX_PATH.name,
        limits=ProcessLimits(),
        expected_digest=DIGEST,
        clock=Clock(),
    )

    with pytest.raises(HostCanaryError, match="canary_stderr_not_empty"):
        execute_host_canary(invocation(), operations, host_identity())


def test_canary_receipt_holds_no_host_text() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    text = repr(execute_host_canary(invocation(), operations, host_identity()).to_canonical())
    for forbidden in ("C:/", "C:\\", "ATS", "S-1-", str(SID.hex()), "10.0.22631", "msvc-"):
        assert forbidden not in text


def test_canary_rejects_foreign_operations() -> None:
    with pytest.raises(HostCanaryError, match="canary_operations_invalid"):
        execute_host_canary(invocation(), object(), host_identity())  # type: ignore[arg-type]


def test_canary_rejects_a_limits_mismatch() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, limits=ProcessLimits(timeout_ms=1000), clock=Clock())
    with pytest.raises(HostCanaryError, match="canary_limits_identity"):
        execute_host_canary(invocation(), operations, host_identity())


def test_canary_rejects_a_digest_mismatch() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    api.image = IMAGE + b"\0"
    with pytest.raises(HostCanaryError, match="canary_executable_identity"):
        execute_host_canary(invocation(), operations, host_identity())


def test_canary_rejects_an_existing_profile() -> None:
    api = ScriptedApi(IMAGE)
    api.profiles.add(APPCONTAINER_NAME)
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    with pytest.raises(HostCanaryError, match="canary_appcontainer_exists"):
        execute_host_canary(invocation(), operations, host_identity())


def test_canary_rejects_a_loopback_exemption() -> None:
    api = ScriptedApi(IMAGE)
    api.loopback = True
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    with pytest.raises(HostCanaryError, match="canary_loopback_exemption"):
        execute_host_canary(invocation(), operations, host_identity())


def test_canary_rejects_an_unenforced_job_policy() -> None:
    api = ScriptedApi(IMAGE)
    api.job_limits["active_process_limit"] = 2
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    with pytest.raises(HostCanaryError, match="canary_job_policy"):
        execute_host_canary(invocation(), operations, host_identity())


def test_canary_reports_a_nonzero_exit() -> None:
    api = ScriptedApi(IMAGE)
    api.process_states = [{"exit_code": 5, "still_active": False}]
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    receipt = execute_host_canary(invocation(), operations, host_identity())
    assert receipt.exit_code == 5
    assert "canary_nonzero_exit" in receipt.diagnostics


def test_canary_reports_a_timeout() -> None:
    api = ScriptedApi(IMAGE)
    api.process_states = [{"exit_code": 259, "still_active": True}] * 400
    api.wait_result = "timeout"
    operations = make_operations(api, digest=DIGEST, clock=Clock(step=31.0))
    receipt = execute_host_canary(invocation(), operations, host_identity())
    assert "canary_timed_out" in receipt.diagnostics


def test_canary_never_converts_an_unknown_exit_code_to_success() -> None:
    class UnknownExit(WindowsHostOperations):
        def resume_and_drain(
            self,
            process: object,
            job: object,
            limits: ProcessLimits,
            cancellation_requested: bool,
        ) -> TransientProcessResult:
            return TransientProcessResult(exit_code=None, stdout=b"", stderr=b"", elapsed_ms=1)

    api = ScriptedApi(IMAGE)
    operations = UnknownExit(
        api,
        executable=EXECUTABLE,
        sandbox_parent=SANDBOX_PARENT,
        sandbox_name=SANDBOX_PATH.name,
        limits=ProcessLimits(),
        expected_digest=DIGEST,
        clock=Clock(),
    )
    receipt = execute_host_canary(invocation(), operations, host_identity())

    assert receipt.exit_code == 259
    assert "canary_exit_unknown" in receipt.diagnostics
    assert "canary_completed" not in receipt.diagnostics


def test_canary_reports_a_cleanup_failure() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())

    def lingering(name: str) -> bool:
        return True

    api.delete_appcontainer_profile = lingering  # type: ignore[method-assign]
    receipt = execute_host_canary(invocation(), operations, host_identity())
    assert "canary_cleanup_failed" in receipt.diagnostics
    assert receipt.cleanup_complete is False
    assert receipt.residual_profile_count == 1


def test_canary_rejects_an_invalid_host_identity() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    with pytest.raises(HostCanaryError, match="host_identity_invalid"):
        execute_host_canary(invocation(), operations, {"os_build": ""})


def test_canary_never_runs_the_tci_campaign() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    execute_host_canary(invocation(), operations, host_identity())
    assert api.resumes == 1
    assert api.opened == 3


def test_verification_type_is_retained_free_of_paths() -> None:
    verified = ExecutableVerification(
        digest=DIGEST,
        size_bytes=1,
        identity={"volume_serial": 1, "file_index": 1, "size_bytes": 1},
        policy_digest=DIGEST,
        static_facts=None,  # type: ignore[arg-type]
    )
    assert verified.digest == DIGEST


def test_operations_reuse_one_seam_instance() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, clock=Clock())
    assert operations.api is api


# ---------------------------------------------------------------------------
# Platform gating of the real seam
# ---------------------------------------------------------------------------


def test_real_seam_fails_closed_without_every_required_entry_point() -> None:
    from adversarial_testing.adapters.tci.windows_native import (
        REQUIRED_NATIVE_CALLS,
        Win32WindowsNativeApi,
        win32_api,
    )

    incomplete = {name: (lambda *args: 0) for name in REQUIRED_NATIVE_CALLS[:-1]}
    with pytest.raises(WindowsHostError, match="native_api_unavailable"):
        Win32WindowsNativeApi(incomplete)
    if sys.platform == "win32":
        assert frozenset(REQUIRED_NATIVE_CALLS).issubset(win32_api().available_calls())
    else:
        with pytest.raises((WindowsHostError, OSError)):
            win32_api()


def test_native_memory_release_functions_are_bound_to_their_exporting_modules() -> None:
    from adversarial_testing.adapters.tci.windows_native import (
        _SDDL_PIPE_TEMPLATE,
        _SDDL_SANDBOX,
        SIGNATURES,
    )

    assert SIGNATURES["LocalFree"][0] == "kernel32"
    assert SIGNATURES["FreeSid"][0] == "advapi32"
    assert "InitializeAcl" in SIGNATURES
    assert "CreateAcl" not in SIGNATURES
    assert len(SIGNATURES["GetAclInformation"][2]) == 4
    assert len(SIGNATURES["QueryInformationJobObject"][2]) == 5
    assert ";;;OW)" in _SDDL_SANDBOX
    assert ";;;AC)" not in _SDDL_SANDBOX
    assert ";;;OW)" in _SDDL_PIPE_TEMPLATE
    assert ";;;AC)" not in _SDDL_PIPE_TEMPLATE
    assert ";;;WD)" not in _SDDL_PIPE_TEMPLATE


@pytest.mark.skipif(sys.platform != "win32", reason="Windows ABI")
def test_explicit_access_uses_the_nested_windows_x64_trustee_layout() -> None:
    from adversarial_testing.adapters.tci.windows_native import _ExplicitAccessW, _TrusteeW

    assert ctypes.sizeof(_TrusteeW) == 32
    assert _ExplicitAccessW.trustee.offset == 16
    assert ctypes.sizeof(_ExplicitAccessW) == 48


def test_retention_bounds_are_distinct_from_the_windows_pipe_buffer_hint() -> None:
    from adversarial_testing.adapters.tci.windows_native import _pipe_buffer_size

    assert _pipe_buffer_size(1, 4 * 1024 * 1024) == 1
    assert _pipe_buffer_size(4 * 1024 * 1024, 4 * 1024 * 1024) == 65_536
    with pytest.raises(WindowsHostError, match="pipe_bound_invalid"):
        _pipe_buffer_size(4 * 1024 * 1024 + 1, 4 * 1024 * 1024)


def test_device_qualified_local_path_is_checked_using_its_drive_root() -> None:
    from adversarial_testing.adapters.tci.windows_native import (
        REQUIRED_NATIVE_CALLS,
        Win32WindowsNativeApi,
    )

    roots: list[str] = []
    complete = {name: (lambda *args: 0) for name in REQUIRED_NATIVE_CALLS}
    complete["GetDriveTypeW"] = lambda root: roots.append(root) or 3
    api = Win32WindowsNativeApi(complete)

    api._assert_local_fixed_volume(r"\\?\C:\reviewed\bridge.exe")

    assert roots == ["C:\\"]


def test_real_directory_enumeration_ignores_both_dot_entries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import adversarial_testing.adapters.tci.windows_native as native

    entries = iter((".", ".."))

    def first(_pattern: str, data_pointer: Any) -> int:
        data_pointer._obj.c_file_name = next(entries)
        return 100

    def next_entry(_handle: Any, data_pointer: Any) -> int:
        try:
            data_pointer._obj.c_file_name = next(entries)
        except StopIteration:
            return 0
        return 1

    complete = {name: (lambda *args: 0) for name in native.REQUIRED_NATIVE_CALLS}
    complete["FindFirstFileW"] = first
    complete["FindNextFileW"] = next_entry
    complete["FindClose"] = lambda _handle: 1
    monkeypatch.setattr(native, "_last_error", lambda: 18)
    api = native.Win32WindowsNativeApi(complete)

    assert api.directory_is_empty(PureWindowsPath("C:/ATS/tmp/sbx")) is True


@pytest.mark.parametrize(
    "protected, expected_flag",
    (
        (True, 0x80000000),
        (False, 0x20000000),
    ),
)
def test_dacl_restoration_preserves_the_original_protection_state(
    protected: bool,
    expected_flag: int,
) -> None:
    import adversarial_testing.adapters.tci.windows_native as native

    observed_flags: list[int] = []

    def set_security(
        _path: Any,
        _object_type: Any,
        flags: int,
        *_arguments: Any,
    ) -> int:
        observed_flags.append(flags)
        return 0

    complete = {name: (lambda *args: 0) for name in native.REQUIRED_NATIVE_CALLS}
    complete["SetNamedSecurityInfoW"] = set_security
    api = native.Win32WindowsNativeApi(complete)
    snapshot = native._DaclSnapshot(data=b"12345678", protected=protected)
    api._read_dacl = lambda _path: snapshot  # type: ignore[method-assign]

    assert api._restore_original_dacl(PureWindowsPath("C:/ATS/bin/bridge.exe"), snapshot)
    assert observed_flags == [native._DACL_SECURITY_INFORMATION | expected_flag]


@pytest.mark.parametrize("error_code", (2, 3))
def test_real_sandbox_postcondition_accepts_an_absent_directory(
    monkeypatch: pytest.MonkeyPatch,
    error_code: int,
) -> None:
    import adversarial_testing.adapters.tci.windows_native as native

    complete = {name: (lambda *args: 0) for name in native.REQUIRED_NATIVE_CALLS}
    complete["FindFirstFileW"] = lambda *_args: native._MAX_HANDLE
    monkeypatch.setattr(native, "_last_error", lambda: error_code)
    api = native.Win32WindowsNativeApi(complete)

    assert api.sandbox_empty(PureWindowsPath("C:/ATS/tmp/removed")) is True


def test_real_seam_reports_its_available_entry_points() -> None:
    from adversarial_testing.adapters.tci.windows_native import (
        REQUIRED_NATIVE_CALLS,
        Win32WindowsNativeApi,
    )

    complete = {name: (lambda *args: 0) for name in REQUIRED_NATIVE_CALLS}
    api = Win32WindowsNativeApi(complete)
    assert frozenset(REQUIRED_NATIVE_CALLS).issubset(api.available_calls())


def test_job_limit_constants_match_the_windows_sdk_contract() -> None:
    from adversarial_testing.adapters.tci.windows_native import (
        JOB_DIE_ON_UNHANDLED_EXCEPTION,
        JOB_LIMIT_ACTIVE_PROCESS,
        JOB_LIMIT_JOB_TIME,
        JOB_LIMIT_PROCESS_TIME,
    )

    assert JOB_LIMIT_PROCESS_TIME == 0x00000002
    assert JOB_LIMIT_JOB_TIME == 0x00000004
    assert JOB_LIMIT_ACTIVE_PROCESS == 0x00000008
    assert JOB_DIE_ON_UNHANDLED_EXCEPTION == 0x00000400


def test_unavailable_platform_call_fails_closed() -> None:
    from adversarial_testing.adapters.tci.windows_native import (
        REQUIRED_NATIVE_CALLS,
        Win32WindowsNativeApi,
    )

    def boom(*args: Any) -> int:
        raise OSError("no such entry point")

    complete = {name: (lambda *args: 0) for name in REQUIRED_NATIVE_CALLS}
    complete["CloseHandle"] = boom
    api = Win32WindowsNativeApi(complete)
    with pytest.raises(WindowsHostError, match="platform_call_failed"):
        api.close_handle(5)


@pytest.mark.parametrize("error_code", [109, 232])
def test_real_pipe_state_treats_a_closed_pipe_as_end_of_stream(
    monkeypatch: pytest.MonkeyPatch, error_code: int
) -> None:
    import adversarial_testing.adapters.tci.windows_native as native

    complete = {name: (lambda *args: 0) for name in native.REQUIRED_NATIVE_CALLS}
    complete["PeekNamedPipe"] = lambda *args: 0
    monkeypatch.setattr(native, "_last_error", lambda: error_code)
    api = native.Win32WindowsNativeApi(complete)

    assert api.pipe_state(5) == {
        "available": 0,
        "message_count": 0,
        "buffer_size": 0,
        "byte_mode": True,
        "closed": True,
    }


# ---------------------------------------------------------------------------
# SECURITY_CAPABILITIES ABI layout and payload
# ---------------------------------------------------------------------------


def test_security_capabilities_abi_matches_the_windows_sdk() -> None:
    import ctypes

    from adversarial_testing.adapters.tci.windows_native import (
        _SECURITY_CAPABILITIES_ABI_FIELDS,
        _SECURITY_CAPABILITIES_ABI_OFFSETS,
        _SECURITY_CAPABILITIES_ABI_SIZE,
        _security_capabilities_abi_layout,
        _SecurityCapabilities,
    )

    names = tuple(name for name, _ in _SecurityCapabilities._fields_)
    assert names == _SECURITY_CAPABILITIES_ABI_FIELDS == (
        "app_container_sid",
        "capabilities",
        "capability_count",
        "reserved",
    )
    pointer = ctypes.sizeof(ctypes.c_void_p)
    dword = ctypes.sizeof(ctypes.c_uint32)
    dword_field = ctypes.sizeof(_SecurityCapabilities) - 2 * pointer - 2 * dword
    assert dword_field == 0, "the two DWORD fields must be adjacent with no padding"
    assert ctypes.sizeof(_SecurityCapabilities) == _SECURITY_CAPABILITIES_ABI_SIZE
    assert _security_capabilities_abi_layout() == (
        _SECURITY_CAPABILITIES_ABI_SIZE,
        _SECURITY_CAPABILITIES_ABI_OFFSETS,
    )
    assert _SECURITY_CAPABILITIES_ABI_OFFSETS == (0, pointer, 2 * pointer, 2 * pointer + dword)
    # On the Windows x64 ABI, the SDK structure is two pointers followed by two
    # adjacent DWORDs. Its size is therefore 24 bytes at offsets (0, 8, 16, 20).
    if ctypes.sizeof(ctypes.c_void_p) == 8:
        expected_size = 2 * pointer + 2 * dword
        assert expected_size == 24
        assert _SECURITY_CAPABILITIES_ABI_SIZE == expected_size
        assert _SECURITY_CAPABILITIES_ABI_OFFSETS == (0, 8, 16, 20)


def test_security_capabilities_payload_binds_the_sid_and_zero_capabilities() -> None:
    import ctypes

    from adversarial_testing.adapters.tci.windows_native import (
        Win32WindowsNativeApi,
        _SecurityCapabilities,
        _SidAndAttributes,
    )

    sid_bytes = bytes.fromhex("01050000000005150000000000000000f0ffffff00000000")
    buffer = ctypes.create_string_buffer(sid_bytes, len(sid_bytes) + 1)
    pointer = ctypes.c_void_p(ctypes.addressof(buffer))
    security = Win32WindowsNativeApi._security_capabilities_payload(pointer, 0)
    assert isinstance(security, _SecurityCapabilities)
    assert security.app_container_sid == int(pointer.value or 0)
    assert security.capability_count == 0
    assert security.reserved == 0
    assert not bool(security.capabilities)
    assert ctypes.sizeof(security) == ctypes.sizeof(_SecurityCapabilities)
    assert ctypes.sizeof(_SidAndAttributes) > 0


def _launch_request(**overrides: Any) -> Any:
    from adversarial_testing.adapters.tci.windows_native import LaunchRequest

    api, operations = prepared()
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)
    base = asdict(api.request)
    base.update(overrides)
    return LaunchRequest(**base)


def test_launch_request_binds_the_sid_string_and_zero_capabilities() -> None:
    import ctypes

    from adversarial_testing.adapters.tci.windows_native import (
        CREATE_PROCESS_SECURITY_CAPABILITIES_ATTRIBUTE,
        _SecurityCapabilities,
    )

    request = _launch_request()
    assert request.sid_string == SID_STRING
    assert request.sid_bytes == SID
    assert request.capability_count == 0
    assert CREATE_PROCESS_SECURITY_CAPABILITIES_ATTRIBUTE == 0x00020009
    assert ctypes.sizeof(_SecurityCapabilities) % ctypes.sizeof(ctypes.c_void_p) == 0


def test_launch_request_rejects_a_malformed_sid_string() -> None:
    with pytest.raises(WindowsHostError, match="appcontainer_sid_invalid"):
        _launch_request(sid_string="S-1-15-2-; drop table")
    with pytest.raises(WindowsHostError, match="appcontainer_sid_invalid"):
        _launch_request(sid_string="")
    with pytest.raises(WindowsHostError, match="appcontainer_sid_invalid"):
        _launch_request(sid_string="S-1-15")


# ---------------------------------------------------------------------------
# stdin is actually written
# ---------------------------------------------------------------------------


def test_stdin_bytes_are_written_to_the_child_read_end_before_close() -> None:
    api, operations, _, _, process = launched()
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    api.process_states = [{"exit_code": 0, "still_active": False}]
    operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert api.written == [(process.started.stdin_write_handle, b"{}")]
    assert process.stdin_pending == b""
    assert "flush_pipe" not in api.calls
    assert api.closed.count(process.started.stdin_write_handle) == 1


def test_stdin_is_written_once_across_repeated_drains() -> None:
    api, operations, _, _, process = launched()
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    api.process_states = [{"exit_code": 0, "still_active": False}] * 2
    operations.resume_and_drain(process, job, ProcessLimits(), False)
    operations._feed_stdin(process)
    assert len(api.written) == 1


def test_a_short_stdin_write_terminates_the_tree_and_fails_closed() -> None:
    api, operations, _, _, process = launched()
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    api.write_result = 1
    with pytest.raises(WindowsHostError, match="stdin_write_incomplete"):
        operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert api.terminated_jobs == 1
    assert process.stdin_pending == b""


def test_an_empty_stdin_writes_nothing_but_still_closes_the_pipe() -> None:
    api, operations = prepared()
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    process = operations.create_suspended_process(EXECUTABLE, b"", ENVIRONMENT, sandbox, container)
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    api.process_states = [{"exit_code": 0, "still_active": False}]
    operations.resume_and_drain(process, job, ProcessLimits(), False)
    assert api.written == []
    assert process.stdin_closed is True
    assert process.started.stdin_write_handle in api.closed


def test_blocked_stdin_writer_is_released_by_the_timeout_and_joined() -> None:
    class BlockedWrite(ScriptedApi):
        def __init__(self, image: bytes) -> None:
            super().__init__(image)
            self.release_write = threading.Event()

        def write_pipe(self, handle: int, data: bytes) -> int:
            self._record("write_pipe")
            self.release_write.wait(2.0)
            return len(data)

        def terminate_job(self, job: int, exit_code: int) -> bool:
            self.release_write.set()
            return super().terminate_job(job, exit_code)

    api = BlockedWrite(IMAGE)
    operations = make_operations(api, clock=Clock(step=31.0))
    operations.executable_sha256(EXECUTABLE)
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    process = operations.create_suspended_process(
        EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container
    )
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    api.process_states = [{"exit_code": 259, "still_active": True}]

    result = operations.resume_and_drain(process, job, ProcessLimits(), False)

    assert result.timed_out is True
    assert process.stdin_worker is not None
    assert process.stdin_worker.is_alive() is False
    assert process.started.stdin_write_handle in api.closed


@pytest.mark.parametrize(
    "state",
    (
        {},
        {"exit_code": None, "still_active": False},
        {"exit_code": True, "still_active": False},
        {"exit_code": "0", "still_active": False},
        {"exit_code": -1, "still_active": False},
        {"exit_code": 0x1_0000_0000, "still_active": False},
        {"exit_code": 0, "still_active": True},
        {"exit_code": 259, "still_active": False},
    ),
)
def test_malformed_process_states_fail_with_one_fixed_code(state: dict[str, Any]) -> None:
    with pytest.raises(WindowsHostError, match="process_state_invalid"):
        WindowsHostOperations._decode_process_state(state)


# ---------------------------------------------------------------------------
# Pipe access control is scoped to the request AppContainer SID
# ---------------------------------------------------------------------------


def test_pipes_are_granted_only_to_the_request_appcontainer_sid() -> None:
    api, operations = prepared()
    sandbox = operations.create_empty_sandbox()
    container = operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    operations.create_suspended_process(EXECUTABLE, b"{}", ENVIRONMENT, sandbox, container)
    assert api.pipe_sid_strings == [SID_STRING, SID_STRING, SID_STRING]
    assert api.request.sid_string == SID_STRING


def test_a_malformed_appcontainer_sid_string_fails_closed_before_any_pipe() -> None:
    class BadSid(ScriptedApi):
        def sid_to_string(self, sid_bytes: bytes) -> str:
            return "S-1-15-2-*"

    api = BadSid(IMAGE)
    operations = make_operations(api, clock=Clock())
    operations.executable_sha256(EXECUTABLE)
    operations.create_empty_sandbox()
    with pytest.raises(WindowsHostError, match="appcontainer_sid_invalid"):
        operations.create_zero_capability_appcontainer(APPCONTAINER_NAME)
    assert "create_stdin_pipe" not in api.calls
    assert "create_output_pipe" not in api.calls
    assert api.profiles == set()


def test_the_pipe_dacl_template_grants_nothing_to_all_application_packages() -> None:
    from adversarial_testing.adapters.tci.windows_native import _SDDL_PIPE_TEMPLATE

    assert "{sid}" in _SDDL_PIPE_TEMPLATE
    rendered = _SDDL_PIPE_TEMPLATE.format(sid=SID_STRING)
    assert rendered.startswith("D:P(")
    assert ";AC)" not in rendered
    assert ";WD)" not in rendered
    assert ";AU)" not in rendered
    assert ";AN)" not in rendered
    assert rendered.endswith("(A;;GA;;;" + SID_STRING + ")")
    assert ";;;OW)" in rendered
    assert rendered.count("(A;;GA;;;") == 4


# ---------------------------------------------------------------------------
# Cleanup postconditions are measured, not inferred
# ---------------------------------------------------------------------------


def test_canary_reports_a_residual_process_even_when_cleanup_succeeds() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())

    def lingering(job_handle: int, exit_code: int) -> bool:
        api.terminated_jobs += 1
        return True

    api.terminate_job = lingering  # type: ignore[method-assign]
    api.job_processes = 2
    receipt = execute_host_canary(invocation(), operations, host_identity())
    assert receipt.residual_process_count == 2
    assert receipt.cleanup_complete is False
    assert "canary_cleanup_failed" in receipt.diagnostics
    assert "canary_cleanup_verified" not in receipt.diagnostics


def test_canary_reports_a_non_empty_sandbox_even_when_cleanup_succeeds() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())

    def keep(path: PureWindowsPath) -> bool:
        api.sandbox_is_empty = False
        return True

    api.remove_directory = keep  # type: ignore[method-assign]
    receipt = execute_host_canary(invocation(), operations, host_identity())
    assert receipt.sandbox_empty is False
    assert receipt.cleanup_complete is False
    assert "canary_cleanup_failed" in receipt.diagnostics


def test_canary_reports_an_unmeasurable_postcondition_as_a_failure() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())

    def unmeasurable(path: PureWindowsPath) -> bool:
        raise WindowsHostError("sandbox_enumeration_failed")

    operations.sandbox_empty = unmeasurable  # type: ignore[method-assign]
    receipt = execute_host_canary(invocation(), operations, host_identity())
    assert receipt.sandbox_empty is False
    assert receipt.cleanup_complete is False
    assert "canary_cleanup_failed" in receipt.diagnostics


def test_canary_measures_postconditions_at_valid_native_boundaries() -> None:
    api = ScriptedApi(IMAGE)
    operations = make_operations(api, digest=DIGEST, clock=Clock())
    receipt = execute_host_canary(invocation(), operations, host_identity())
    calls = api.calls
    assert calls[-3:] == [
        "appcontainer_profile_exists",
        "sandbox_empty",
        "directory_is_empty",
    ]
    assert max(
        index for index, name in enumerate(calls) if name == "count_processes_in_job"
    ) < max(index for index, name in enumerate(calls) if name == "close_handle")
    assert receipt.cleanup_complete is True
    assert receipt.residual_process_count == 0
    assert receipt.residual_profile_count == 0
    assert receipt.sandbox_empty is True


def test_operations_measure_job_and_sandbox_postconditions() -> None:
    api, operations, sandbox, _, process = launched()
    job = operations.assign_constrained_job(process)
    assert operations.verify_constrained_job(job)
    assert operations.job_active_process_count(job) == api.job_processes
    assert operations.sandbox_empty(sandbox.path) is True
    api.sandbox_is_empty = False
    assert operations.sandbox_empty(sandbox.path) is False
    api.sandbox_enumerable = False
    assert operations.sandbox_empty(sandbox.path) is False
    with pytest.raises(WindowsHostError, match="launch_identity"):
        operations.job_active_process_count(object())
