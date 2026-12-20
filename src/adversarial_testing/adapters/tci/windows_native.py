"""Bounded Windows kernel-call seams, static runtime policy, and host-canary receipts.

This module is the only place in the ATS that names a Win32 entry point. Every privileged operation
is reached through the injected :class:`WindowsNativeApi` seam, so the production backend in
:mod:`adversarial_testing.adapters.tci.windows` is exercisable deterministically on a non-Windows
host with a bounded double.

Three rules govern everything here.

*Fail closed.* A missing API, an unexpected return value, an unprovable flag, or a cleanup step that
cannot be verified raises :class:`WindowsHostError` carrying one fixed code. Nothing is assumed to
have succeeded.

*Never retain host text.* No Windows error text, path, username, SID string, or ambient environment
value is placed in a raised message, in a receipt, or in any other retained value. Retained values
carry digests, bounded counters, and fixed codes only, and every retained string is checked by
:func:`assert_scrubbed`.

*Bind identity.* The executable digest and the static runtime policy are computed from the same file
handle whose volume serial and file index are recorded, so a change of identity between verification
and launch is detectable rather than assumed away.
"""

from __future__ import annotations

import ctypes
import hashlib
import itertools
import re
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import PureWindowsPath
from typing import Any, Final

from .contract import MAX_STDERR_BYTES, MAX_STDIN_BYTES, MAX_STDOUT_BYTES
from .process import (
    REQUIRED_ENVIRONMENT_NAMES,
    ProcessLimits,
    TransientProcessResult,
)

__all__ = [
    'APPCONTAINER_CAPABILITY_COUNT',
    'APPCONTAINER_DISPLAY_PREFIX',
    'APPCONTAINER_NAME_PREFIX',
    'CANARY_DIAGNOSTIC_CODES',
    'CANARY_ID',
    'CANARY_INTERFACE',
    'CANARY_RECEIPT_MEMBERS',
    'CANARY_REQUIRED_DIAGNOSTICS',
    'CANARY_SCRUB_FORBIDDEN_RE',
    'CANARY_STREAM_CEILING_BYTES',
    'CREATE_PROCESS_CREATE_FLAGS',
    'CREATE_PROCESS_EXTENDED_STARTUPINFO',
    'CREATE_PROCESS_HANDLE_LIST_ATTRIBUTE',
    'CREATE_PROCESS_INHERIT_HANDLES',
    'CREATE_PROCESS_SECURITY_CAPABILITIES_ATTRIBUTE',
    'CREATE_PROCESS_SUSPENDED',
    'CREATE_PROCESS_UNICODE_ENVIRONMENT',
    'EMPTY_SHA256_HEX',
    'EXECUTABLE_ACCESS_MASK',
    'HOST_IDENTITY_MEMBER_NAMES',
    'JOB_ACCESS_MASK',
    'JOB_ACTIVE_PROCESS_LIMIT',
    'JOB_BREAKAWAY_OK',
    'JOB_DIE_ON_UNHANDLED_EXCEPTION',
    'JOB_JOB_MEMORY_LIMIT_BYTES',
    'JOB_KILL_ON_JOB_CLOSE',
    'JOB_PROCESS_MEMORY_LIMIT_BYTES',
    'JOB_SILENT_BREAKAWAY_OK',
    'MAX_EXECUTABLE_BYTES',
    'MAX_HOST_IDENTITY_CHARS',
    'MAX_RECEIPT_CODE_CHARS',
    'PE_MACHINE_AMD64',
    'PE_SUBSYSTEM_WINDOWS_CUI',
    'REQUIRED_NATIVE_CALLS',
    'SANDBOX_ACCESS_MASK',
    'STATIC_RUNTIME_DLL_NAMES',
    'TREE_TERMINATION_WAIT_MS',
    'ExecutableVerification',
    'HostAppContainer',
    'HostCanaryError',
    'HostCanaryInvocation',
    'HostCanaryReceipt',
    'HostJob',
    'HostProcess',
    'HostSandbox',
    'JobPolicyFacts',
    'LaunchRequest',
    'NativeCall',
    'PeStaticFacts',
    'StartedProcess',
    'Win32WindowsNativeApi',
    'WindowsHostError',
    'WindowsHostOperations',
    'WindowsNativeApi',
    'appcontainer_sid_digest',
    'assert_scrubbed',
    'build_environment_block',
    'build_host_canary_receipt',
    'environment_block_digest',
    'execute_host_canary',
    'host_identity_digest',
    'job_policy_digest',
    'parse_pe_static_facts',
    'semantic_digest',
    'startup_contract_digest',
    'static_runtime_policy_digest',
    'win32_api',
]
# ---------------------------------------------------------------------------
# Fixed identities, ceilings, and vocabularies
# ---------------------------------------------------------------------------

EMPTY_SHA256_HEX: Final[str] = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

#: The executable is read in full to bind its digest, so its size must be bounded.
MAX_EXECUTABLE_BYTES: Final[int] = 64 * 1024 * 1024

APPCONTAINER_NAME_PREFIX: Final[str] = "ats-tci-"
APPCONTAINER_DISPLAY_PREFIX: Final[str] = "ATS TCI Virtual-Time"
APPCONTAINER_CAPABILITY_COUNT: Final[int] = 0

JOB_ACTIVE_PROCESS_LIMIT: Final[int] = 1
JOB_JOB_MEMORY_LIMIT_BYTES: Final[int] = 512 * 1024 * 1024
JOB_PROCESS_MEMORY_LIMIT_BYTES: Final[int] = 512 * 1024 * 1024

#: Wall time granted to the job's own time ceilings beyond the drain deadline.
TREE_TERMINATION_WAIT_MS: Final[int] = 5_000

PE_MACHINE_AMD64: Final[int] = 0x00008664
PE_SUBSYSTEM_WINDOWS_CUI: Final[int] = 3

#: The only imports the statically verified bridge may reference. Current MSVC links the same
#: console/runtime surface either through the process-environment API set or directly through its
#: Kernel32 contract; no dynamic C/C++ runtime or additional subsystem library is permitted.
STATIC_RUNTIME_DLL_NAMES: Final[tuple[str, ...]] = (
    "api-ms-win-core-processenvironment-l1-1-0.dll",
    "kernel32.dll",
)

MAX_RECEIPT_CODE_CHARS: Final[int] = 64
MAX_HOST_IDENTITY_CHARS: Final[int] = 256

#: Granted to the AppContainer SID on the executable: read and execute only.
EXECUTABLE_ACCESS_MASK: Final[int] = 0x00020000 | 0x00000020 | 0x00000001
#: Granted to the AppContainer SID on the empty sandbox: read, write, and execute.
SANDBOX_ACCESS_MASK: Final[int] = 0x00020000 | 0x00000040 | 0x00000020 | 0x00000001
#: Job object access needed to set limits, assign, query, and terminate.
JOB_ACCESS_MASK: Final[int] = 0x00000008 | 0x00000080 | 0x00000004

CANARY_ID: Final[str] = "ats-tci-host-canary-v1"
CANARY_INTERFACE: Final[str] = "ats.tci.host-canary.execute/1"
CANARY_STREAM_CEILING_BYTES: Final[int] = MAX_STDOUT_BYTES
CANARY_RECEIPT_MEMBERS: Final[tuple[str, ...]] = (
    "appcontainer_sid_digest",
    "capability_count",
    "cleanup_complete",
    "diagnostics",
    "environment_block_digest",
    "executable_digest",
    "exit_code",
    "host_identity_digest",
    "interface",
    "job_policy_digest",
    "request_digest",
    "residual_profile_count",
    "residual_process_count",
    "sandbox_empty",
    "startup_contract_digest",
    "static_runtime_policy_digest",
    "stderr_sha256",
    "stdout_sha256",
)
CANARY_REQUIRED_DIAGNOSTICS: Final[tuple[str, ...]] = (
    "canary_completed",
    "canary_cleanup_verified",
)
CANARY_DIAGNOSTIC_CODES: Final[frozenset[str]] = frozenset(
    {
        "canary_cancelled",
        "canary_cleanup_failed",
        "canary_cleanup_verified",
        "canary_completed",
        "canary_exit_unknown",
        "canary_nonzero_exit",
        "canary_output_limit",
        "canary_stream_limit",
        "canary_timed_out",
    }
)

#: Every Win32 entry point the backend requires. A missing one is a hard platform failure.
REQUIRED_NATIVE_CALLS: Final[tuple[str, ...]] = (
    "AddAccessAllowedAceEx",
    "AssignProcessToJobObject",
    "CancelSynchronousIo",
    "CloseHandle",
    "CoTaskMemFree",
    "ConvertSidToStringSidW",
    "ConvertStringSecurityDescriptorToSecurityDescriptorW",
    "InitializeAcl",
    "CreateAppContainerProfile",
    "CreateDirectoryW",
    "CreateFileW",
    "CreateJobObjectW",
    "CreatePipe",
    "CreateProcessW",
    "DeleteAppContainerProfile",
    "DeleteProcThreadAttributeList",
    "DeriveAppContainerSidFromAppContainerName",
    "EqualSid",
    "FindClose",
    "FindFirstFileW",
    "FindNextFileW",
    "FlushFileBuffers",
    "FreeSid",
    "GetAce",
    "GetAppContainerFolderPath",
    "GetAclInformation",
    "GetDriveTypeW",
    "GetExitCodeProcess",
    "GetFileInformationByHandle",
    "GetFinalPathNameByHandleW",
    "GetLengthSid",
    "GetNamedSecurityInfoW",
    "GetPriorityClass",
    "GetProcessTimes",
    "GetSecurityDescriptorDacl",
    "GetSecurityDescriptorControl",
    "GetStartupInfoW",
    "InitializeProcThreadAttributeList",
    "InitializeSecurityDescriptor",
    "IsProcessInJob",
    "IsValidSid",
    "LocalFree",
    "NetworkIsolationGetAppContainerConfig",
    "OpenThread",
    "PeekNamedPipe",
    "QueryInformationJobObject",
    "ReadFile",
    "RemoveDirectoryW",
    "ResumeThread",
    "SetEntriesInAclW",
    "SetFilePointerEx",
    "SetInformationJobObject",
    "SetNamedSecurityInfoW",
    "SetSecurityDescriptorDacl",
    "TerminateJobObject",
    "TerminateProcess",
    "UpdateProcThreadAttribute",
    "WaitForSingleObject",
    "WriteFile",
)

#: The child environment is the caller's two-value launch contract plus the profile-local
#: directory Windows requires while creating an AppContainer process.  The host derives the
#: latter from the freshly created profile; it is never accepted from ambient state or the caller.
APPCONTAINER_ENVIRONMENT_NAMES: Final[tuple[str, ...]] = (
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "WINDIR",
)

HOST_IDENTITY_MEMBER_NAMES: Final[tuple[str, ...]] = (
    "os_build",
    "machine_architecture",
    "toolchain_id",
    "python_version",
)

#: A retained string must match none of these. Host paths, device-qualified volumes, home and
#: repository directories, file names, embedded digests, and SID strings are all rejected.
CANARY_SCRUB_FORBIDDEN_RE: Final[re.Pattern[str]] = re.compile(
    r"[A-Za-z]:[\\/]"
    r"|\\\\"
    r"|/home/"
    r"|/mnt/"
    r"|/project"
    r"|/usr/"
    r"|/tmp/"
    r"|/var/"
    r"|/etc/"
    r"|/opt/"
    r"|\\?\busers\\?"
    r"|\.json"
    r"|\.exe"
    r"|\.py"
    r"|\.dll"
    r"|[0-9a-fA-F]{64}"
    r"|S-\d(?:-\d+)+",
    re.ASCII,
)


# ---------------------------------------------------------------------------
# Win32 constants (values from the documented Windows SDK headers)
# ---------------------------------------------------------------------------

#: ``EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT |
#: CREATE_NO_WINDOW``. No ``CREATE_NEW_CONSOLE``, ``DETACHED_PROCESS``, ``BREAKAWAY``, or
#: ``CREATE_PROTECTED_PROCESS`` flag is ever combined with these.
CREATE_PROCESS_CREATE_FLAGS: Final[int] = 0x0808_0404
CREATE_PROCESS_EXTENDED_STARTUPINFO: Final[int] = 0x00080000
CREATE_PROCESS_SUSPENDED: Final[int] = 0x00000004
CREATE_PROCESS_UNICODE_ENVIRONMENT: Final[int] = 0x00000400
CREATE_PROCESS_NO_WINDOW: Final[int] = 0x08000000
#: ``PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`` and ``PROC_THREAD_ATTRIBUTE_HANDLE_LIST``.
CREATE_PROCESS_SECURITY_CAPABILITIES_ATTRIBUTE: Final[int] = 0x00020009
CREATE_PROCESS_HANDLE_LIST_ATTRIBUTE: Final[int] = 0x00020002
#: ``bInheritHandles`` must be true so the three adapter-created stream handles are usable; the
#: attribute list is what bounds inheritance to exactly those three.
CREATE_PROCESS_INHERIT_HANDLES: Final[int] = 1

JOB_KILL_ON_JOB_CLOSE: Final[int] = 0x00002000
JOB_DIE_ON_UNHANDLED_EXCEPTION: Final[int] = 0x00000400
JOB_BREAKAWAY_OK: Final[int] = 0x00000800
JOB_SILENT_BREAKAWAY_OK: Final[int] = 0x00001000
#: ``JOB_OBJECT_LIMIT_ACTIVE_PROCESS`` and ``JOB_OBJECT_LIMIT_PROCESS_MEMORY`` /
#: ``JOB_OBJECT_LIMIT_JOB_MEMORY`` / ``JOB_OBJECT_LIMIT_PROCESS_TIME`` /
#: ``JOB_OBJECT_LIMIT_JOB_TIME``.
JOB_LIMIT_ACTIVE_PROCESS: Final[int] = 0x00000008
JOB_LIMIT_PROCESS_MEMORY: Final[int] = 0x00000100
JOB_LIMIT_JOB_MEMORY: Final[int] = 0x00000200
JOB_LIMIT_PROCESS_TIME: Final[int] = 0x00000002
JOB_LIMIT_JOB_TIME: Final[int] = 0x00000004
#: The exact requested limit bitmask: kill-on-close, die-on-unhandled-exception, active-process one,
#: bounded job and process memory, and bounded job and process time. No breakaway bit.
JOB_REQUESTED_BASIC_LIMIT_FLAGS: Final[int] = (
    JOB_KILL_ON_JOB_CLOSE
    | JOB_DIE_ON_UNHANDLED_EXCEPTION
    | JOB_LIMIT_ACTIVE_PROCESS
    | JOB_LIMIT_JOB_MEMORY
    | JOB_LIMIT_PROCESS_MEMORY
    | JOB_LIMIT_JOB_TIME
    | JOB_LIMIT_PROCESS_TIME
)
#: ``JobObjectExtendedLimitInformation`` and ``JobObjectBasicAccountingInformation``.
JOB_INFO_CLASS_EXTENDED_LIMIT: Final[int] = 9
JOB_INFO_CLASS_BASIC_ACCOUNTING: Final[int] = 1


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class WindowsHostError(RuntimeError):
    """A host operation failed. The message is always one fixed code, never host text."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class HostCanaryError(RuntimeError):
    """The host canary could not be invoked or retained. Carries one fixed code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# ---------------------------------------------------------------------------
# Scrubbing
# ---------------------------------------------------------------------------


def assert_scrubbed(value: str, code: str = "receipt_not_scrubbed") -> str:
    """Return ``value`` only if it carries no host path, digest, SID, or device-qualified text."""
    if not isinstance(value, str):
        raise HostCanaryError(code)
    if CANARY_SCRUB_FORBIDDEN_RE.search(value):
        raise HostCanaryError(code)
    return value


# ---------------------------------------------------------------------------
# Semantic digests
# ---------------------------------------------------------------------------


def semantic_digest(label: str, members: Sequence[tuple[str, Any]]) -> str:
    """SHA-256 over a labelled, order-significant projection of semantic facts.

    Only bounded semantic facts are inputs: policy identifiers, flag bitmasks, byte counts,
    millisecond ceilings, and other digests. Paths, profile names, SIDs, and environment values
    never are.
    """
    parts: list[str] = [f"ats-tci-semantics-v1\0{label}"]
    for name, member in members:
        rendered = member.hex() if isinstance(member, bytes) else str(member)
        parts.append(f"{name}={rendered}")
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()


def static_runtime_policy_digest(facts: PeStaticFacts) -> str:
    return semantic_digest(
        "static-runtime-policy-v1",
        (
            ("machine", facts.machine),
            ("subsystem", facts.subsystem),
            ("dll_count", len(facts.imported_dlls)),
            ("dll_0", facts.imported_dlls[0] if facts.imported_dlls else ""),
            ("static_runtime", facts.static_runtime),
            ("guarded_stack", facts.guarded_stack),
            ("nx_compat", facts.nx_compat),
            ("cf_guard", facts.cf_guard),
            ("aslr", facts.address_space_layout_randomization),
            ("reloc_stripped", facts.relocations_stripped),
            ("debug_directory_present", facts.debug_directory_present),
            ("load_config_present", facts.load_configuration_present),
        ),
    )


def job_policy_digest(facts: JobPolicyFacts) -> str:
    return semantic_digest(
        "windows-job-kill-on-close-active-process-1-no-breakaway-v1",
        (
            ("basic_limit_flags", facts.basic_limit_flags),
            ("kill_on_close", facts.kill_on_close),
            ("active_process_limit", facts.active_process_limit),
            ("die_on_unhandled_exception", facts.die_on_unhandled_exception),
            ("breakaway_ok", facts.breakaway_ok),
            ("silent_breakaway_ok", facts.silent_breakaway_ok),
            ("job_memory_limit_bytes", facts.job_memory_limit_bytes),
            ("process_memory_limit_bytes", facts.process_memory_limit_bytes),
            ("job_time_limit_ms", facts.job_time_limit_ms),
            ("process_time_limit_ms", facts.process_time_limit_ms),
            ("assign_before_resume", facts.assign_before_resume),
            ("membership_verified", facts.membership_verified),
        ),
    )


def startup_contract_digest(
    *,
    create_flags: int,
    extended_startupinfo_present: bool,
    inherit_handles: bool,
    security_capabilities_attribute_present: bool,
    capability_count: int,
    handle_list_attribute_present: bool,
    handle_list_count: int,
    environment_block_digest_value: str,
    environment_member_count: int,
    no_shell: bool,
    no_arguments: bool,
    working_directory_is_fresh_sandbox: bool,
    stdin_bound_bytes: int,
    stdout_bound_bytes: int,
    stderr_bound_bytes: int,
) -> str:
    return semantic_digest(
        "startup-contract-v1",
        (
            ("create_flags", create_flags),
            ("extended_startupinfo_present", extended_startupinfo_present),
            ("inherit_handles", inherit_handles),
            ("security_capabilities_attribute_present", security_capabilities_attribute_present),
            ("capability_count", capability_count),
            ("handle_list_attribute_present", handle_list_attribute_present),
            ("handle_list_count", handle_list_count),
            ("environment_block_digest", environment_block_digest_value),
            ("environment_member_count", environment_member_count),
            ("no_shell", no_shell),
            ("no_arguments", no_arguments),
            ("working_directory_is_fresh_sandbox", working_directory_is_fresh_sandbox),
            ("stdin_bound_bytes", stdin_bound_bytes),
            ("stdout_bound_bytes", stdout_bound_bytes),
            ("stderr_bound_bytes", stderr_bound_bytes),
        ),
    )


def environment_block_digest(block: bytes) -> str:
    return hashlib.sha256(block).hexdigest()


def appcontainer_sid_digest(sid_bytes: bytes) -> str:
    if not sid_bytes:
        raise WindowsHostError("appcontainer_sid_missing")
    return hashlib.sha256(sid_bytes).hexdigest()


def host_identity_digest(identity: Mapping[str, str]) -> str:
    """Digest of the host/toolchain identity, hashed member by member so no value is retained."""
    members: list[tuple[str, Any]] = []
    for name in HOST_IDENTITY_MEMBER_NAMES:
        value = identity.get(name, "")
        if not isinstance(value, str) or not value or len(value) > MAX_HOST_IDENTITY_CHARS:
            raise HostCanaryError("host_identity_invalid")
        members.append((name, hashlib.sha256(value.encode("utf-8")).hexdigest()))
    return semantic_digest("host-identity-v1", tuple(members))


# ---------------------------------------------------------------------------
# Portable value types
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PeStaticFacts:
    """Static image-directory facts parsed from the executable bytes."""

    machine: int
    subsystem: int
    imported_dlls: tuple[str, ...]
    static_runtime: bool
    guarded_stack: bool
    nx_compat: bool
    cf_guard: bool
    address_space_layout_randomization: bool
    relocations_stripped: bool
    debug_directory_present: bool
    load_configuration_present: bool


@dataclass(frozen=True, slots=True)
class ExecutableVerification:
    """The identity and policy facts proven before any platform mutation.

    ``identity`` binds the digest to the exact file instance the handle referred to. It is used only
    for a same-process re-check and never enters a retained value.
    """

    digest: str
    size_bytes: int
    identity: Mapping[str, Any]
    policy_digest: str
    static_facts: PeStaticFacts
    canonical_path: str = ""


@dataclass(frozen=True, slots=True)
class JobPolicyFacts:
    """The job limits the host both requested and read back from the kernel."""

    basic_limit_flags: int
    kill_on_close: bool
    active_process_limit: int
    die_on_unhandled_exception: bool
    breakaway_ok: bool
    silent_breakaway_ok: bool
    job_memory_limit_bytes: int
    process_memory_limit_bytes: int
    job_time_limit_ms: int
    process_time_limit_ms: int
    assign_before_resume: bool
    membership_verified: bool


@dataclass(frozen=True, slots=True)
class NativeCall:
    """One recorded seam invocation: a name and bounded integer arguments."""

    name: str
    arguments: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name or len(self.name) > 96:
            raise ValueError("native call name is not bounded")
        if len(self.arguments) > 16:
            raise ValueError("native call arguments are not bounded")
        for value in self.arguments:
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError("native call arguments must be integers")
            if not -(1 << 63) <= value < (1 << 63):
                raise ValueError("native call argument is not bounded")


@dataclass(frozen=True, slots=True)
class StartedProcess:
    """The suspended child together with the exact contract it was created under.

    Construction is the launch-time gate: a contract that does not hold cannot be represented.
    """

    process_handle: int
    thread_handle: int
    stdin_read_handle: int
    stdin_write_handle: int
    stdout_write_handle: int
    stdout_read_handle: int
    stderr_write_handle: int
    stderr_read_handle: int
    environment_block: bytes
    environment_block_digest_value: str
    startup_contract_digest_value: str
    job_policy_digest_value: str
    appcontainer_sid_digest_value: str
    capability_count: int
    handle_list_count: int
    create_flags: int
    inherit_handles: bool
    extended_startupinfo_present: bool
    security_capabilities_attribute_present: bool
    handle_list_attribute_present: bool
    no_shell: bool
    no_arguments: bool
    working_directory_is_fresh_sandbox: bool
    stdin_bound_bytes: int
    stdout_bound_bytes: int
    stderr_bound_bytes: int

    def __post_init__(self) -> None:
        if self.capability_count != APPCONTAINER_CAPABILITY_COUNT:
            raise WindowsHostError("appcontainer_capabilities")
        if self.handle_list_count != 3:
            raise WindowsHostError("handle_list_size")
        if not self.no_shell or not self.no_arguments:
            raise WindowsHostError("launch_interpolation")
        if not self.extended_startupinfo_present:
            raise WindowsHostError("startupinfo_extended")
        if not self.security_capabilities_attribute_present:
            raise WindowsHostError("security_capabilities_attribute")
        if not self.handle_list_attribute_present:
            raise WindowsHostError("handle_list_attribute")
        if not self.working_directory_is_fresh_sandbox:
            raise WindowsHostError("working_directory")
        if self.environment_block_digest_value != environment_block_digest(self.environment_block):
            raise WindowsHostError("environment_block_digest")
        if self.create_flags != CREATE_PROCESS_CREATE_FLAGS:
            raise WindowsHostError("create_flags")
        if not self.inherit_handles:
            raise WindowsHostError("handle_inheritance")
        if self.startup_contract_digest_value != startup_contract_digest(
            create_flags=self.create_flags,
            extended_startupinfo_present=self.extended_startupinfo_present,
            inherit_handles=self.inherit_handles,
            security_capabilities_attribute_present=self.security_capabilities_attribute_present,
            capability_count=self.capability_count,
            handle_list_attribute_present=self.handle_list_attribute_present,
            handle_list_count=self.handle_list_count,
            environment_block_digest_value=self.environment_block_digest_value,
            environment_member_count=len(APPCONTAINER_ENVIRONMENT_NAMES),
            no_shell=self.no_shell,
            no_arguments=self.no_arguments,
            working_directory_is_fresh_sandbox=self.working_directory_is_fresh_sandbox,
            stdin_bound_bytes=self.stdin_bound_bytes,
            stdout_bound_bytes=self.stdout_bound_bytes,
            stderr_bound_bytes=self.stderr_bound_bytes,
        ):
            raise WindowsHostError("startup_contract_digest")


# ---------------------------------------------------------------------------
# Static executable policy
# ---------------------------------------------------------------------------

_IMAGE_DOS_HEADER_SIZE: Final[int] = 64
_IMAGE_FILE_HEADER_SIZE: Final[int] = 20
_IMAGE_OPTIONAL_HEADER64_MIN_SIZE: Final[int] = 112
_IMAGE_NUMBER_OF_DATA_DIRECTORIES: Final[int] = 16
_IMAGE_DATA_DIRECTORY_ENTRY_BASERELOC: Final[int] = 5
_IMAGE_DATA_DIRECTORY_ENTRY_DEBUG: Final[int] = 6
_IMAGE_DATA_DIRECTORY_ENTRY_LOAD_CONFIG: Final[int] = 10
_IMAGE_FILE_HEADER_CHARACTERISTICS_DLL: Final[int] = 0x2000
_IMAGE_FILE_HEADER_CHARACTERISTICS_RELOCS_STRIPPED: Final[int] = 0x0001
_IMAGE_OPTIONAL_HEADER_MAGIC_PE32_PLUS: Final[int] = 0x020B
_IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE: Final[int] = 0x00000040
_IMAGE_DLL_CHARACTERISTICS_GUARD_CF: Final[int] = 0x00004000
_IMAGE_DLL_CHARACTERISTICS_NX_COMPAT: Final[int] = 0x00000100
_IMAGE_SUBSYSTEM_LOW_BYTE_MASK: Final[int] = 0x00FF
_IMAGE_IMPORT_DESCRIPTOR_SIZE: Final[int] = 20
_IMAGE_IMPORT_NAME_MAX_CHARS: Final[int] = 96
_IMAGE_DEBUG_DIRECTORY_SIZE: Final[int] = 28
_IMAGE_DEBUG_TYPE_COFF_GROUP: Final[int] = 13
_IMAGE_DEBUG_DIRECTORY_MAX_ENTRIES: Final[int] = 8
_IMAGE_DEBUG_DATA_MAX_BYTES: Final[int] = 65_536
_IMAGE_SECTION_HEADER_SIZE: Final[int] = 40
_IMAGE_SECTION_COUNT_BOUNDS: Final[tuple[int, int]] = (1, 96)


def _u16(image: bytes, offset: int) -> int:
    if offset < 0 or offset + 2 > len(image):
        raise WindowsHostError("executable_image_truncated")
    return int.from_bytes(image[offset : offset + 2], "little")


def _u32(image: bytes, offset: int) -> int:
    if offset < 0 or offset + 4 > len(image):
        raise WindowsHostError("executable_image_truncated")
    return int.from_bytes(image[offset : offset + 4], "little")


def _image_layout(image: bytes) -> tuple[int, int, int, int, int, int]:
    """Return (file_header, optional_header, sections, section_count, size_of_optional, pe)."""
    if not isinstance(image, bytes):
        raise WindowsHostError("executable_image_truncated")
    if len(image) < _IMAGE_DOS_HEADER_SIZE or len(image) > MAX_EXECUTABLE_BYTES:
        raise WindowsHostError("executable_image_truncated")
    if image[:2] != b"MZ":
        raise WindowsHostError("executable_image_invalid")
    pe = _u32(image, 0x3C)
    if image[pe : pe + 4] != b"PE\0\0":
        raise WindowsHostError("executable_image_invalid")
    file_header = pe + 4
    if file_header + _IMAGE_FILE_HEADER_SIZE > len(image):
        raise WindowsHostError("executable_image_truncated")
    section_count = _u16(image, file_header + 2)
    size_of_optional = _u16(image, file_header + 16)
    if size_of_optional < _IMAGE_OPTIONAL_HEADER64_MIN_SIZE:
        raise WindowsHostError("executable_optional_header_unsupported")
    optional = file_header + _IMAGE_FILE_HEADER_SIZE
    if optional + size_of_optional > len(image):
        raise WindowsHostError("executable_image_truncated")
    sections = optional + size_of_optional
    if sections + section_count * _IMAGE_SECTION_HEADER_SIZE > len(image):
        raise WindowsHostError("executable_image_truncated")
    return file_header, optional, sections, section_count, size_of_optional, pe


def _rva_to_offset(image: bytes, rva: int) -> int:
    _, _, sections, section_count, _, _ = _image_layout(image)
    low, high = _IMAGE_SECTION_COUNT_BOUNDS
    if not low <= section_count <= high:
        raise WindowsHostError("executable_section_count")
    for index in range(section_count):
        entry = sections + index * _IMAGE_SECTION_HEADER_SIZE
        virtual_size = _u32(image, entry + 8)
        virtual_address = _u32(image, entry + 12)
        raw_size = _u32(image, entry + 16)
        raw_pointer = _u32(image, entry + 20)
        span = max(virtual_size, raw_size, 1)
        if raw_pointer + span > len(image):
            raise WindowsHostError("executable_image_truncated")
        if virtual_address <= rva < virtual_address + span:
            offset = raw_pointer + (rva - virtual_address)
            if offset + 1 > len(image):
                raise WindowsHostError("executable_rva_unmapped")
            return offset
    raise WindowsHostError("executable_rva_unmapped")


def _read_image_ascii(image: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(image):
        raise WindowsHostError("executable_import_name_invalid")
    limit = min(offset + _IMAGE_IMPORT_NAME_MAX_CHARS + 1, len(image))
    end = image.find(b"\0", offset, limit)
    if end < 0:
        raise WindowsHostError("executable_import_name_invalid")
    raw = image[offset:end]
    if not raw:
        raise WindowsHostError("executable_import_name_invalid")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise WindowsHostError("executable_import_name_invalid") from None
    if any(character in text for character in ("\x00", "\r", "\n", "/", "\\")):
        raise WindowsHostError("executable_import_name_invalid")
    return text


def _imported_dll_names(image: bytes, data_rva: int, data_size: int) -> tuple[str, ...]:
    if data_rva == 0:
        return ()
    offset = _rva_to_offset(image, data_rva)
    if data_size and data_size % _IMAGE_IMPORT_DESCRIPTOR_SIZE:
        raise WindowsHostError("executable_import_table_invalid")
    bound = offset + (data_size if data_size else len(image) - offset)
    names: list[str] = []
    visited: set[int] = set()
    entry = offset
    while entry + _IMAGE_IMPORT_DESCRIPTOR_SIZE <= min(bound, len(image)):
        if entry in visited:
            raise WindowsHostError("executable_import_table_invalid")
        visited.add(entry)
        name_rva = _u32(image, entry + 12)
        first_thunk = _u32(image, entry + 16)
        original_first_thunk = _u32(image, entry)
        if original_first_thunk == 0 and first_thunk == 0 and name_rva == 0:
            return tuple(names)
        if name_rva == 0:
            raise WindowsHostError("executable_import_name_invalid")
        names.append(_read_image_ascii(image, _rva_to_offset(image, name_rva)).lower())
        entry += _IMAGE_IMPORT_DESCRIPTOR_SIZE
    raise WindowsHostError("executable_import_table_invalid")


def _data_directory(image: bytes, optional: int, index: int) -> tuple[int, int]:
    if not 0 <= index < _IMAGE_NUMBER_OF_DATA_DIRECTORIES:
        raise WindowsHostError("executable_data_directory_unsupported")
    base = optional + 112 + index * 8
    return _u32(image, base), _u32(image, base + 4)


def _assert_safe_debug_directory(image: bytes, data_rva: int, data_size: int) -> bool:
    """Allow only bounded COFF-group metadata, never symbols or PDB references."""
    if data_rva == 0:
        if data_size != 0:
            raise WindowsHostError("executable_debug_directory_invalid")
        return False
    if (
        data_size == 0
        or data_size % _IMAGE_DEBUG_DIRECTORY_SIZE
        or data_size // _IMAGE_DEBUG_DIRECTORY_SIZE > _IMAGE_DEBUG_DIRECTORY_MAX_ENTRIES
    ):
        raise WindowsHostError("executable_debug_directory_invalid")
    offset = _rva_to_offset(image, data_rva)
    if offset + data_size > len(image):
        raise WindowsHostError("executable_debug_directory_invalid")
    for entry in range(offset, offset + data_size, _IMAGE_DEBUG_DIRECTORY_SIZE):
        if _u32(image, entry + 12) != _IMAGE_DEBUG_TYPE_COFF_GROUP:
            raise WindowsHostError("executable_debug_directory_present")
        raw_size = _u32(image, entry + 16)
        raw_pointer = _u32(image, entry + 24)
        if (
            raw_size == 0
            or raw_size > _IMAGE_DEBUG_DATA_MAX_BYTES
            or raw_pointer == 0
            or raw_pointer + raw_size > len(image)
        ):
            raise WindowsHostError("executable_debug_directory_invalid")
    return True


def parse_pe_static_facts(image: bytes) -> PeStaticFacts:
    """Parse and enforce the static runtime policy from one in-memory PE/COFF image.

    Rejected: a non-PE or truncated image, a machine other than AMD64, a DLL, a non-console
    subsystem, a missing or malformed import table, any import outside the single reviewed API set,
    missing ASLR, missing NX compatibility, missing Control Flow Guard, a missing load-configuration
    directory, or symbol/PDB/unknown debug records. Bounded COFF-group metadata emitted by the
    Control Flow Guard linker pass is permitted.
    """
    file_header, optional, _, _, size_of_optional, _ = _image_layout(image)
    machine = _u16(image, file_header)
    if machine != PE_MACHINE_AMD64:
        raise WindowsHostError("executable_machine_unsupported")
    characteristics = _u16(image, file_header + 18)
    if characteristics & _IMAGE_FILE_HEADER_CHARACTERISTICS_DLL:
        raise WindowsHostError("executable_is_a_library")
    if _u16(image, optional) != _IMAGE_OPTIONAL_HEADER_MAGIC_PE32_PLUS:
        raise WindowsHostError("executable_optional_header_unsupported")
    if size_of_optional < 72:
        raise WindowsHostError("executable_optional_header_unsupported")
    subsystem = _u16(image, optional + 68) & _IMAGE_SUBSYSTEM_LOW_BYTE_MASK
    if subsystem != PE_SUBSYSTEM_WINDOWS_CUI:
        raise WindowsHostError("executable_subsystem_unsupported")
    dll_characteristics = _u16(image, optional + 70)
    if not dll_characteristics & _IMAGE_DLL_CHARACTERISTICS_DYNAMIC_BASE:
        raise WindowsHostError("executable_aslr_disabled")
    if not dll_characteristics & _IMAGE_DLL_CHARACTERISTICS_NX_COMPAT:
        raise WindowsHostError("executable_nx_disabled")
    if not dll_characteristics & _IMAGE_DLL_CHARACTERISTICS_GUARD_CF:
        raise WindowsHostError("executable_cf_guard_missing")
    load_config_rva, _ = _data_directory(image, optional, _IMAGE_DATA_DIRECTORY_ENTRY_LOAD_CONFIG)
    if load_config_rva == 0:
        raise WindowsHostError("executable_load_config_missing")
    debug_rva, debug_size = _data_directory(image, optional, _IMAGE_DATA_DIRECTORY_ENTRY_DEBUG)
    debug_directory_present = _assert_safe_debug_directory(image, debug_rva, debug_size)
    import_rva, import_size = _data_directory(image, optional, 1)
    imported = _imported_dll_names(image, import_rva, import_size)
    if not imported:
        raise WindowsHostError("executable_import_table_missing")
    if any(name not in STATIC_RUNTIME_DLL_NAMES for name in imported):
        raise WindowsHostError("executable_import_unsupported")
    reloc_rva, _ = _data_directory(image, optional, _IMAGE_DATA_DIRECTORY_ENTRY_BASERELOC)
    return PeStaticFacts(
        machine=machine,
        subsystem=subsystem,
        imported_dlls=imported,
        static_runtime=True,
        guarded_stack=True,
        nx_compat=True,
        cf_guard=True,
        address_space_layout_randomization=True,
        relocations_stripped=reloc_rva == 0
        and bool(characteristics & _IMAGE_FILE_HEADER_CHARACTERISTICS_RELOCS_STRIPPED),
        debug_directory_present=debug_directory_present,
        load_configuration_present=True,
    )


# ---------------------------------------------------------------------------
# Environment block
# ---------------------------------------------------------------------------


def build_environment_block(environment: Sequence[tuple[str, str]]) -> bytes:
    """Encode the exact ordered allowlist as one ``CREATE_UNICODE_ENVIRONMENT`` block.

    The block is built only from the trusted launch specification. No ambient environment member is
    read, appended, or merged, and the child never inherits the parent environment.
    """
    names = tuple(name for name, _ in environment)
    if names != APPCONTAINER_ENVIRONMENT_NAMES:
        raise WindowsHostError("environment_allowlist")
    parts: list[str] = []
    for name, value in environment:
        if (
            not name
            or not value
            or len(value) > 512
            or any(character in value for character in ("\x00", "\r", "\n", "="))
        ):
            raise WindowsHostError("environment_value")
        parts.append(f"{name}={value}")
    return ("\0".join(parts) + "\0\0").encode("utf-16-le")


# ---------------------------------------------------------------------------
# Launch request
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LaunchRequest:
    """Everything the seam needs to create one suspended, AppContainer-bound child."""

    executable: PureWindowsPath
    executable_identity: Mapping[str, Any]
    sandbox: PureWindowsPath
    environment_block: bytes
    sid_bytes: bytes
    sid_string: str
    capability_count: int
    stdin_read_handle: int
    stdin_write_handle: int
    stdout_write_handle: int
    stdout_read_handle: int
    stderr_write_handle: int
    stderr_read_handle: int
    stdin_bound_bytes: int
    stdout_bound_bytes: int
    stderr_bound_bytes: int
    create_flags: int
    inherit_handles: bool

    def __post_init__(self) -> None:
        if not isinstance(self.executable, PureWindowsPath) or not self.executable.is_absolute():
            raise WindowsHostError("executable_path_invalid")
        if not isinstance(self.sandbox, PureWindowsPath) or not self.sandbox.is_absolute():
            raise WindowsHostError("sandbox_path_invalid")
        if self.capability_count != APPCONTAINER_CAPABILITY_COUNT:
            raise WindowsHostError("appcontainer_capabilities")
        if not self.sid_bytes:
            raise WindowsHostError("appcontainer_sid_missing")
        if not _SID_STRING_PATTERN.fullmatch(self.sid_string):
            raise WindowsHostError("appcontainer_sid_invalid")
        if self.create_flags != CREATE_PROCESS_CREATE_FLAGS:
            raise WindowsHostError("create_flags")
        if self.inherit_handles is not True:
            raise WindowsHostError("handle_inheritance")
        if not self.environment_block:
            raise WindowsHostError("environment_block_empty")
        if self.stdin_bound_bytes < 0 or self.stdout_bound_bytes < 0 or self.stderr_bound_bytes < 0:
            raise WindowsHostError("stream_bound_invalid")
        child_handles = {self.stdin_read_handle, self.stdout_write_handle, self.stderr_write_handle}
        if any(value <= 0 for value in child_handles):
            raise WindowsHostError("handle_invalid")
        if len({*child_handles, self.stdin_write_handle, self.stdout_read_handle,
                self.stderr_read_handle}) != 6:
            raise WindowsHostError("handle_reuse")


# ---------------------------------------------------------------------------
# Injected seam protocol
# ---------------------------------------------------------------------------


class WindowsNativeApi:
    """The injected Win32 surface: one documented entry point per method, nothing else.

    Implementations raise :class:`WindowsHostError` carrying one fixed code on any failure and never
    return a value that leaves a required guarantee unproven. Handles are opaque integers owned by
    the caller and closed exactly once by the caller.
    """

    def available_calls(self) -> frozenset[str]:
        """The Win32 entry points this host can actually reach."""
        raise NotImplementedError

    # -- executable identity and content -----------------------------------

    def open_executable(self, path: PureWindowsPath) -> int:
        """Open the executable for verification only, denying every write access."""
        raise NotImplementedError

    def read_executable(self, handle: int, *, max_bytes: int) -> tuple[bytes, int]:
        """Read the whole image from ``handle``, failing closed above ``max_bytes``."""
        raise NotImplementedError

    def executable_identity(self, handle: int) -> Mapping[str, Any]:
        """Volume serial, file index, size, and last-write time of ``handle``."""
        raise NotImplementedError

    def canonical_path(self, handle: int) -> str:
        """The device-qualified final path of ``handle``: local, fixed, non-reparse."""
        raise NotImplementedError

    def close_handle(self, handle: int) -> bool:
        raise NotImplementedError

    # -- sandbox and AppContainer ------------------------------------------

    def sandbox_parent_exists(self, path: PureWindowsPath) -> bool:
        """Whether ``path`` is an existing, non-reparse directory the sandbox may live under."""
        raise NotImplementedError

    def create_empty_directory(self, path: PureWindowsPath) -> None:
        """Create a fresh directory that must not already exist."""
        raise NotImplementedError

    def directory_is_empty(self, path: PureWindowsPath) -> bool:
        raise NotImplementedError

    def remove_directory(self, path: PureWindowsPath) -> bool:
        raise NotImplementedError

    def grant_access(self, path: PureWindowsPath, sid_bytes: bytes, mask: int) -> bool:
        """Grant ``mask`` to exactly one SID on exactly one path."""
        raise NotImplementedError

    def revoke_access(self, path: PureWindowsPath, sid_bytes: bytes) -> bool:
        """Remove every access entry for exactly one SID from exactly one path."""
        raise NotImplementedError

    def sandbox_empty(self, path: PureWindowsPath) -> bool:
        """True when the directory is absent or provably contains no entries."""
        raise NotImplementedError

    def appcontainer_profile_exists(self, name: str) -> bool:
        raise NotImplementedError

    def create_appcontainer_profile(self, name: str) -> bytes:
        """Create a fresh zero-capability profile and return its binary SID."""
        raise NotImplementedError

    def appcontainer_folder_path(self, sid_string: str) -> PureWindowsPath:
        """Return the profile-local data directory for exactly one AppContainer SID."""
        raise NotImplementedError

    def delete_appcontainer_profile(self, name: str) -> bool:
        raise NotImplementedError

    def count_appcontainer_profiles(self, name: str) -> int:
        """How many profiles on this host still carry exactly this name."""
        raise NotImplementedError

    def sid_length(self, sid_bytes: bytes) -> int:
        raise NotImplementedError

    def sid_to_string(self, sid_bytes: bytes) -> str:
        """The canonical ``S-...`` text for one SID, used only to build a request-specific DACL."""
        raise NotImplementedError

    def has_loopback_exemption(self, sid_bytes: bytes) -> bool:
        raise NotImplementedError

    # -- streams and process creation --------------------------------------

    def create_stdin_pipe(self, bound_bytes: int, sid_string: str) -> tuple[int, int]:
        """Return ``(parent_write_handle, child_read_handle)`` for one bounded anonymous pipe."""
        raise NotImplementedError

    def create_output_pipe(self, bound_bytes: int, sid_string: str) -> tuple[int, int]:
        """Return ``(child_write_handle, parent_read_handle)`` for one bounded byte-mode pipe."""
        raise NotImplementedError

    def create_process(self, request: LaunchRequest) -> StartedProcess:
        """Create the target suspended under ``PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES``."""
        raise NotImplementedError

    def recover_pending_process_creation(self) -> bool:
        """Terminate and release any process retained after a malformed creation result."""
        raise NotImplementedError

    def resume(self, thread_handle: int) -> bool:
        raise NotImplementedError

    def process_state(self, process_handle: int) -> Mapping[str, Any]:
        """Exit code, priority class, and accumulated user time of one process."""
        raise NotImplementedError

    def terminate_process(self, process_handle: int, exit_code: int) -> bool:
        raise NotImplementedError

    def wait(self, handle: int, timeout_ms: int) -> str:
        """``"signaled"`` or ``"timeout"``; any other wait status is a failure."""
        raise NotImplementedError

    # -- job object --------------------------------------------------------

    def create_job(self, limits: ProcessLimits) -> int:
        """Create the job with kill-on-close and every bound already applied."""
        raise NotImplementedError

    def assign_process_to_job(self, job: int, process_handle: int) -> bool:
        raise NotImplementedError

    def is_process_in_job(self, process_handle: int, job: int) -> bool:
        raise NotImplementedError

    def query_job_limits(self, job: int) -> Mapping[str, Any]:
        """The limits the kernel reports for ``job``, read back after they were set."""
        raise NotImplementedError

    def terminate_job(self, job: int, exit_code: int) -> bool:
        raise NotImplementedError

    def count_processes_in_job(self, job: int) -> int:
        raise NotImplementedError

    # -- bounded draining --------------------------------------------------

    def pipe_state(self, handle: int) -> Mapping[str, Any]:
        """Bounded available-byte count and closed state for one parent read handle."""
        raise NotImplementedError

    def read_pipe(self, handle: int, max_bytes: int) -> bytes:
        raise NotImplementedError

    def write_pipe(self, handle: int, data: bytes) -> int:
        raise NotImplementedError

    def flush_pipe(self, handle: int) -> bool:
        raise NotImplementedError

    def cancel_synchronous_io(self, thread_id: int) -> bool:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Host canary
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class HostCanaryInvocation:
    """One harmless, fully request-bound canary request.

    The canary is the pinned bridge run with the frozen minimal valid request. It reads that
    request's canonical bytes on its own stdin, writes nothing to stdout, writes nothing to stderr,
    and exits zero. It performs no other I/O, opens no socket, and reads no ambient environment
    member.
    """

    executable: PureWindowsPath
    executable_sha256: str
    request_digest: str
    build_id: str
    appcontainer_name: str
    environment: tuple[tuple[str, str], ...]
    stdin: bytes
    limits: ProcessLimits

    def __post_init__(self) -> None:
        if not isinstance(self.executable, PureWindowsPath) or not self.executable.is_absolute():
            raise HostCanaryError("canary_executable_path_invalid")
        if not re.fullmatch(r"[0-9a-f]{64}", self.executable_sha256 or ""):
            raise HostCanaryError("canary_executable_digest_invalid")
        if not re.fullmatch(r"[0-9a-f]{64}", self.request_digest or ""):
            raise HostCanaryError("canary_request_digest_invalid")
        if self.appcontainer_name != f"{APPCONTAINER_NAME_PREFIX}{self.request_digest[:32]}":
            raise HostCanaryError("canary_appcontainer_identity")
        if not isinstance(self.limits, ProcessLimits):
            raise HostCanaryError("canary_limits_invalid")
        if not self.stdin or len(self.stdin) > self.limits.stdin_bytes:
            raise HostCanaryError("canary_stdin_invalid")
        if tuple(name for name, _ in self.environment) != tuple(REQUIRED_ENVIRONMENT_NAMES):
            raise HostCanaryError("canary_environment_allowlist")


@dataclass(frozen=True, slots=True)
class HostCanaryReceipt:
    """The only canary facts that may be retained: digests, counters, and fixed codes."""

    interface: str
    executable_digest: str
    request_digest: str
    appcontainer_sid_digest: str
    job_policy_digest_value: str
    startup_contract_digest_value: str
    environment_block_digest_value: str
    static_runtime_policy_digest_value: str
    host_identity_digest_value: str
    exit_code: int
    stdout_sha256: str
    stderr_sha256: str
    cleanup_complete: bool
    capability_count: int
    residual_process_count: int
    residual_profile_count: int
    sandbox_empty: bool
    diagnostics: tuple[str, ...]

    def __post_init__(self) -> None:
        if self.interface != CANARY_INTERFACE:
            raise HostCanaryError("canary_receipt_interface")
        if self.capability_count != APPCONTAINER_CAPABILITY_COUNT:
            raise HostCanaryError("canary_receipt_capabilities")
        if len(self.diagnostics) > 8:
            raise HostCanaryError("canary_receipt_diagnostics")
        for code in self.diagnostics:
            if code not in CANARY_DIAGNOSTIC_CODES or len(code) > MAX_RECEIPT_CODE_CHARS:
                raise HostCanaryError("canary_receipt_diagnostics")
            assert_scrubbed(code)
        for value in (
            self.executable_digest,
            self.request_digest,
            self.appcontainer_sid_digest,
            self.job_policy_digest_value,
            self.startup_contract_digest_value,
            self.environment_block_digest_value,
            self.static_runtime_policy_digest_value,
            self.host_identity_digest_value,
            self.stdout_sha256,
            self.stderr_sha256,
        ):
            if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                raise HostCanaryError("canary_receipt_digest")
        for counter in (self.residual_process_count, self.residual_profile_count):
            if isinstance(counter, bool) or not 0 <= counter <= 4096:
                raise HostCanaryError("canary_receipt_counter")
        if isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int):
            raise HostCanaryError("canary_receipt_exit_code")
        for flag in (self.cleanup_complete, self.sandbox_empty):
            if not isinstance(flag, bool):
                raise HostCanaryError("canary_receipt_flag")

    def to_canonical(self) -> dict[str, Any]:
        """The closed, scrubbed receipt document."""
        document: dict[str, Any] = {
            "appcontainer_sid_digest": self.appcontainer_sid_digest,
            "capability_count": self.capability_count,
            "cleanup_complete": self.cleanup_complete,
            "diagnostics": list(self.diagnostics),
            "environment_block_digest": self.environment_block_digest_value,
            "executable_digest": self.executable_digest,
            "exit_code": self.exit_code,
            "host_identity_digest": self.host_identity_digest_value,
            "interface": self.interface,
            "job_policy_digest": self.job_policy_digest_value,
            "request_digest": self.request_digest,
            "residual_profile_count": self.residual_profile_count,
            "residual_process_count": self.residual_process_count,
            "sandbox_empty": self.sandbox_empty,
            "startup_contract_digest": self.startup_contract_digest_value,
            "static_runtime_policy_digest": self.static_runtime_policy_digest_value,
            "stderr_sha256": self.stderr_sha256,
            "stdout_sha256": self.stdout_sha256,
        }
        if tuple(document) != CANARY_RECEIPT_MEMBERS:
            raise HostCanaryError("canary_receipt_members")
        return document


def build_host_canary_receipt(
    invocation: HostCanaryInvocation,
    started: StartedProcess,
    job_facts: JobPolicyFacts,
    verification: ExecutableVerification,
    host_identity: Mapping[str, str],
    *,
    exit_code: int,
    stdout: bytes,
    stderr: bytes,
    cleanup_complete: bool,
    residual_process_count: int,
    residual_profile_count: int,
    sandbox_empty: bool,
    diagnostics: Sequence[str],
) -> HostCanaryReceipt:
    """Assemble one receipt, failing closed if any binding or scrub check does not hold."""
    if not isinstance(invocation, HostCanaryInvocation):
        raise HostCanaryError("canary_invocation_invalid")
    if not isinstance(started, StartedProcess):
        raise HostCanaryError("canary_started_process_invalid")
    if verification.digest != invocation.executable_sha256:
        raise HostCanaryError("canary_executable_identity")
    if started.job_policy_digest_value != job_policy_digest(job_facts):
        raise HostCanaryError("canary_job_policy_identity")
    if len(stdout) > MAX_STDOUT_BYTES or len(stderr) > MAX_STDERR_BYTES:
        raise HostCanaryError("canary_stream_ceiling")
    codes = tuple(diagnostics)
    if not codes or any(code not in CANARY_DIAGNOSTIC_CODES for code in codes):
        raise HostCanaryError("canary_diagnostics")
    if exit_code == 0 and stderr:
        raise HostCanaryError("canary_stderr_not_empty")
    receipt = HostCanaryReceipt(
        interface=CANARY_INTERFACE,
        executable_digest=invocation.executable_sha256,
        request_digest=invocation.request_digest,
        appcontainer_sid_digest=started.appcontainer_sid_digest_value,
        job_policy_digest_value=started.job_policy_digest_value,
        startup_contract_digest_value=started.startup_contract_digest_value,
        environment_block_digest_value=started.environment_block_digest_value,
        static_runtime_policy_digest_value=verification.policy_digest,
        host_identity_digest_value=host_identity_digest(host_identity),
        exit_code=exit_code,
        stdout_sha256=hashlib.sha256(stdout).hexdigest(),
        stderr_sha256=hashlib.sha256(stderr).hexdigest(),
        cleanup_complete=cleanup_complete,
        capability_count=started.capability_count,
        residual_process_count=residual_process_count,
        residual_profile_count=residual_profile_count,
        sandbox_empty=sandbox_empty,
        diagnostics=codes,
    )
    return receipt


# ===========================================================================
# The real Win32 implementation of the injected seam
# ===========================================================================

_READ_CHUNK_BYTES: Final[int] = 1 << 20
_MAX_PROFILE_NAME_CHARS: Final[int] = 64
_MIN_SID_BYTES: Final[int] = 8
_MAX_SID_BYTES: Final[int] = 68
_MAX_PARENT_PROBE_DEPTH: Final[int] = 32
_MAX_HANDLE: Final[int] = (1 << 64) - 1
_NO_ERROR: Final[int] = 0
_ERROR_ALREADY_EXISTS: Final[int] = 183
_ERROR_FILE_NOT_FOUND: Final[int] = 2
_ERROR_BROKEN_PIPE: Final[int] = 109
_ERROR_NO_DATA: Final[int] = 232
_ERROR_NO_MORE_FILES: Final[int] = 18
_ERROR_NOT_FOUND: Final[int] = 1168
_THREAD_TERMINATE: Final[int] = 0x0001
_PROCESS_CREATE_FAILURE_CODES: Final[Mapping[int, str]] = {
    2: "process_create_file_missing",
    5: "process_create_access_denied",
    6: "process_create_invalid_handle",
    87: "process_create_invalid_parameter",
    193: "process_create_bad_image",
    267: "process_create_directory_invalid",
    1314: "process_create_privilege_missing",
}
_HRESULT_ERROR_ALREADY_EXISTS: Final[int] = -2147024713
_ERROR_PATH_NOT_FOUND: Final[int] = 3
_WAIT_OBJECT_0: Final[int] = 0x00000000
_WAIT_TIMEOUT: Final[int] = 0x00000102
_EXIT_CODE_STILL_ACTIVE: Final[int] = 259
_EXIT_CODE_TERMINATED: Final[int] = 0x40010004
_PRIORITY_CLASS_NORMAL: Final[int] = 0x00000020
_100NS_PER_MS: Final[int] = 10_000
_GENERIC_READ: Final[int] = 0x80000000
_READ_CONTROL: Final[int] = 0x00020000
_SYNCHRONIZE: Final[int] = 0x00100000
_FILE_SHARE_READ: Final[int] = 0x00000001
_FILE_SHARE_DELETE: Final[int] = 0x00000004
_CREATE_NEW: Final[int] = 1
_OPEN_EXISTING: Final[int] = 3
_FILE_ATTRIBUTE_DIRECTORY: Final[int] = 0x00000010
_FILE_ATTRIBUTE_REPARSE_POINT: Final[int] = 0x00000400
_FILE_FLAG_BACKUP_SEMANTICS: Final[int] = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT: Final[int] = 0x00200000
_FILE_FLAG_POSIX_SEMANTICS: Final[int] = 0x01000000
_SE_FILE_OBJECT: Final[int] = 1
_DACL_SECURITY_INFORMATION: Final[int] = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION: Final[int] = 0x80000000
_UNPROTECTED_DACL_SECURITY_INFORMATION: Final[int] = 0x20000000
_SE_DACL_PROTECTED: Final[int] = 0x1000
_ACL_REVISION: Final[int] = 2
_ACL_SIZE_INFORMATION_CLASS: Final[int] = 2
_ACL_HEADER_BYTES: Final[int] = 8
_ACL_MAX_BYTES: Final[int] = 65_536
_ACE_ACCESS_ALLOWED: Final[int] = 0
_ACE_ACCESS_ALLOWED_OBJECT: Final[int] = 5
_ACE_MASK_OFFSET: Final[int] = 4
_ACE_SID_OFFSET: Final[int] = 8
_ACE_OBJECT_SID_OFFSET: Final[int] = 40
_ACE_SIZE_OFFSET: Final[int] = 2
_TRUSTEE_IS_SID: Final[int] = 0
_TRUSTEE_IS_UNKNOWN: Final[int] = 0
_GRANT_ACCESS: Final[int] = 1
_NO_INHERITANCE: Final[int] = 0
_SECURITY_DESCRIPTOR_REVISION: Final[int] = 1
_SDDL_SANDBOX: Final[str] = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"

#: The pipe DACL is built per request from this template: the fixed host principals plus one
#: GENERIC_ALL entry for the exact request AppContainer SID substituted into ``{sid}``. Nothing is
#: granted to All Application Packages, the world, or anonymous callers, so only the one child
#: created with this request's SID can reach the pipes.
_SDDL_PIPE_TEMPLATE: Final[str] = (
    "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GA;;;" + "{sid})"
)
_ATTRIBUTE_COUNT: Final[int] = 2
_PIPE_BUFFER_SIZE_BYTES: Final[int] = 1 << 16
_DEVICE_NAMESPACE_PREFIX: Final[str] = "\\\\?\\"
_VOLUME_NAMESPACE_PREFIX: Final[str] = "\\\\.\\"
_UNC_NAMESPACE_PREFIX: Final[str] = "\\\\?\\" + "UNC\\"
_DRIVE_NO_ROOT_DIR: Final[int] = 1
_DRIVE_REMOVABLE: Final[int] = 2
_DRIVE_REMOTE: Final[int] = 4
_DRIVE_CDROM: Final[int] = 5
_DRIVE_RAMDISK: Final[int] = 6
_FORBIDDEN_DRIVE_TYPES: Final[frozenset[int]] = frozenset(
    {_DRIVE_NO_ROOT_DIR, _DRIVE_REMOVABLE, _DRIVE_REMOTE, _DRIVE_CDROM, _DRIVE_RAMDISK}
)


def _pipe_buffer_size(bound_bytes: int, ceiling: int) -> int:
    if isinstance(bound_bytes, bool) or not 1 <= bound_bytes <= ceiling:
        raise WindowsHostError("pipe_bound_invalid")
    return min(bound_bytes, _PIPE_BUFFER_SIZE_BYTES)


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p), ("attributes", ctypes.c_uint32)]


#: The exact Windows SDK ``SECURITY_CAPABILITIES`` ABI (winnt.h) passed as the value of
#: ``PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES``: AppContainerSid, Capabilities,
#: CapabilityCount, Reserved. Any other layout is rejected by ``CreateProcessW`` or, worse,
#: reinterprets host memory as capability SIDs.
class _SecurityCapabilities(ctypes.Structure):
    _fields_ = [
        ("app_container_sid", ctypes.c_void_p),
        ("capabilities", ctypes.POINTER(_SidAndAttributes)),
        ("capability_count", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
    ]


#: The SDK field order this host definition is written against. Windows ``DWORD`` members use
#: fixed-width ``c_uint32`` so non-Windows structural tests exercise the same layout.
_SECURITY_CAPABILITIES_ABI_FIELDS: Final[tuple[str, ...]] = (
    "app_container_sid",
    "capabilities",
    "capability_count",
    "reserved",
)


def _security_capabilities_abi_layout() -> tuple[int, tuple[int, ...]]:
    names = tuple(str(entry[0]) for entry in _SecurityCapabilities._fields_)
    if names != _SECURITY_CAPABILITIES_ABI_FIELDS:
        raise WindowsHostError("security_capabilities_layout")
    offsets = tuple(getattr(_SecurityCapabilities, name).offset for name in names)
    size = ctypes.sizeof(_SecurityCapabilities)
    if offsets[0] != 0 or any(b - a < 4 for a, b in itertools.pairwise(offsets)):
        raise WindowsHostError("security_capabilities_layout")
    if size - offsets[-1] < 4:
        raise WindowsHostError("security_capabilities_layout")
    return size, offsets


_SECURITY_CAPABILITIES_ABI_SIZE, _SECURITY_CAPABILITIES_ABI_OFFSETS = (
    _security_capabilities_abi_layout()
)


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [
        ("length", ctypes.c_ulong),
        ("security_descriptor", ctypes.c_void_p),
        ("inherit_handle", ctypes.c_int),
    ]


class _StartupInfoW(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("lp_reserved", ctypes.c_wchar_p),
        ("lp_desktop", ctypes.c_wchar_p),
        ("lp_title", ctypes.c_wchar_p),
        ("dw_x", ctypes.c_ulong),
        ("dw_y", ctypes.c_ulong),
        ("dw_x_size", ctypes.c_ulong),
        ("dw_y_size", ctypes.c_ulong),
        ("dw_x_count_chars", ctypes.c_ulong),
        ("dw_y_count_chars", ctypes.c_ulong),
        ("dw_fill_attribute", ctypes.c_ulong),
        ("dw_flags", ctypes.c_ulong),
        ("w_show_window", ctypes.c_ushort),
        ("cb_reserved2", ctypes.c_ushort),
        ("lp_reserved2", ctypes.c_void_p),
        ("h_std_input", ctypes.c_void_p),
        ("h_std_output", ctypes.c_void_p),
        ("h_std_error", ctypes.c_void_p),
    ]


class _StartupInfoExW(ctypes.Structure):
    _fields_ = [("startup_info", _StartupInfoW), ("lp_attribute_list", ctypes.c_void_p)]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("h_process", ctypes.c_void_p),
        ("h_thread", ctypes.c_void_p),
        ("dw_process_id", ctypes.c_ulong),
        ("dw_thread_id", ctypes.c_ulong),
    ]


class _ByHandleFileInformation(ctypes.Structure):
    _fields_ = [
        ("dw_file_attributes", ctypes.c_ulong),
        ("ft_creation_lo", ctypes.c_ulong),
        ("ft_creation_hi", ctypes.c_ulong),
        ("ft_last_access_lo", ctypes.c_ulong),
        ("ft_last_access_hi", ctypes.c_ulong),
        ("ft_last_write_lo", ctypes.c_ulong),
        ("ft_last_write_hi", ctypes.c_ulong),
        ("dw_volume_serial_number", ctypes.c_ulong),
        ("n_file_size_high", ctypes.c_ulong),
        ("n_file_size_low", ctypes.c_ulong),
        ("n_number_of_links", ctypes.c_ulong),
        ("n_file_index_high", ctypes.c_ulong),
        ("n_file_index_low", ctypes.c_ulong),
    ]


class _Win32FindDataW(ctypes.Structure):
    _fields_ = [
        ("dw_file_attributes", ctypes.c_ulong),
        ("ft_creation_lo", ctypes.c_ulong),
        ("ft_creation_hi", ctypes.c_ulong),
        ("ft_last_access_lo", ctypes.c_ulong),
        ("ft_last_access_hi", ctypes.c_ulong),
        ("ft_last_write_lo", ctypes.c_ulong),
        ("ft_last_write_hi", ctypes.c_ulong),
        ("n_file_size_high", ctypes.c_ulong),
        ("n_file_size_low", ctypes.c_ulong),
        ("dw_reserved0", ctypes.c_ulong),
        ("dw_reserved1", ctypes.c_ulong),
        ("c_file_name", ctypes.c_wchar * 260),
        ("c_alternate_file_name", ctypes.c_wchar * 14),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [("value", ctypes.c_ulonglong)] * 6


class _BasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("per_process_user_time_limit", ctypes.c_longlong),
        ("per_job_user_time_limit", ctypes.c_longlong),
        ("limit_flags", ctypes.c_ulong),
        ("minimum_working_set_size", ctypes.c_void_p),
        ("maximum_working_set_size", ctypes.c_void_p),
        ("active_process_limit", ctypes.c_ulong),
        ("affinity", ctypes.c_void_p),
        ("priority_class", ctypes.c_ulong),
        ("scheduling_class", ctypes.c_ulong),
    ]


class _ExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("basic_limit_information", _BasicLimitInformation),
        ("io_info", _IoCounters),
        ("process_memory_limit", ctypes.c_void_p),
        ("job_memory_limit", ctypes.c_void_p),
        ("peak_process_memory_used", ctypes.c_void_p),
        ("peak_job_memory_used", ctypes.c_void_p),
    ]


class _BasicAccountingInformation(ctypes.Structure):
    _fields_ = [
        ("total_user_time", ctypes.c_longlong),
        ("total_kernel_time", ctypes.c_longlong),
        ("this_period_total_user_time", ctypes.c_longlong),
        ("this_period_total_kernel_time", ctypes.c_longlong),
        ("total_page_fault_count", ctypes.c_ulong),
        ("total_processes", ctypes.c_ulong),
        ("active_processes", ctypes.c_ulong),
        ("total_terminated_processes", ctypes.c_ulong),
    ]


class _AclSizeInformation(ctypes.Structure):
    _fields_ = [
        ("ace_count", ctypes.c_ulong),
        ("acl_bytes_in_use", ctypes.c_ulong),
        ("remaining_free_bytes", ctypes.c_ulong),
    ]


@dataclass(frozen=True, slots=True)
class _DaclSnapshot:
    data: bytes
    protected: bool


class _TrusteeW(ctypes.Structure):
    _fields_ = [
        ("multiple_trustee", ctypes.c_void_p),
        ("multiple_trustee_operation", ctypes.c_ulong),
        ("trustee_form", ctypes.c_ulong),
        ("trustee_type", ctypes.c_ulong),
        ("trustee_name", ctypes.c_void_p),
    ]


class _ExplicitAccessW(ctypes.Structure):
    _fields_ = [
        ("grf_access_permissions", ctypes.c_ulong),
        ("grf_access_mode", ctypes.c_ulong),
        ("grf_inheritance", ctypes.c_ulong),
        ("trustee", _TrusteeW),
    ]


_Arg = Any

#: ``(module, restype, argtypes)`` for every entry point the seam binds.
SIGNATURES: Final[Mapping[str, tuple[str, Any, tuple[_Arg, ...]]]] = {
    "CloseHandle": ("kernel32", ctypes.c_int, (ctypes.c_void_p,)),
    "CreateFileW": (
        "kernel32",
        ctypes.c_void_p,
        (
            ctypes.c_wchar_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_ulong,
            ctypes.c_void_p,
        ),
    ),
    "ReadFile": (
        "kernel32",
        ctypes.c_int,
        (
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.c_void_p,
        ),
    ),
    "WriteFile": (
        "kernel32",
        ctypes.c_int,
        (
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.c_void_p,
        ),
    ),
    "SetFilePointerEx": (
        "kernel32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.c_longlong, ctypes.POINTER(ctypes.c_ulonglong), ctypes.c_ulong),
    ),
    "GetFileInformationByHandle": (
        "kernel32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.POINTER(_ByHandleFileInformation)),
    ),
    "GetFinalPathNameByHandleW": (
        "kernel32",
        ctypes.c_ulong,
        (ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_ulong, ctypes.c_ulong),
    ),
    "GetDriveTypeW": ("kernel32", ctypes.c_uint, (ctypes.c_wchar_p,)),
    "GetFileAttributesW": ("kernel32", ctypes.c_ulong, (ctypes.c_wchar_p,)),
    "CreateDirectoryW": (
        "kernel32",
        ctypes.c_int,
        (ctypes.c_wchar_p, ctypes.POINTER(_SecurityAttributes)),
    ),
    "RemoveDirectoryW": ("kernel32", ctypes.c_int, (ctypes.c_wchar_p,)),
    "FindFirstFileW": (
        "kernel32",
        ctypes.c_void_p,
        (ctypes.c_wchar_p, ctypes.POINTER(_Win32FindDataW)),
    ),
    "FindNextFileW": (
        "kernel32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.POINTER(_Win32FindDataW)),
    ),
    "FindClose": ("kernel32", ctypes.c_int, (ctypes.c_void_p,)),
    "CreatePipe": (
        "kernel32",
        ctypes.c_int,
        (
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(_SecurityAttributes),
            ctypes.c_ulong,
        ),
    ),
    "PeekNamedPipe": (
        "kernel32",
        ctypes.c_int,
        (
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.POINTER(ctypes.c_ulong),
        ),
    ),
    "FlushFileBuffers": ("kernel32", ctypes.c_int, (ctypes.c_void_p,)),
    "CreateProcessW": (
        "kernel32",
        ctypes.c_int,
        (
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            ctypes.POINTER(_StartupInfoExW),
            ctypes.POINTER(_ProcessInformation),
        ),
    ),
    "GetStartupInfoW": ("kernel32", None, (ctypes.c_void_p,)),
    "InitializeProcThreadAttributeList": (
        "kernel32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong, ctypes.POINTER(ctypes.c_size_t)),
    ),
    "UpdateProcThreadAttribute": (
        "kernel32",
        ctypes.c_int,
        (
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ),
    ),
    "DeleteProcThreadAttributeList": ("kernel32", None, (ctypes.c_void_p,)),
    "ResumeThread": ("kernel32", ctypes.c_ulong, (ctypes.c_void_p,)),
    "GetExitCodeProcess": (
        "kernel32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)),
    ),
    "GetPriorityClass": ("kernel32", ctypes.c_ulong, (ctypes.c_void_p,)),
    "GetProcessTimes": (
        "kernel32",
        ctypes.c_int,
        (
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_longlong),
            ctypes.POINTER(ctypes.c_longlong),
            ctypes.POINTER(ctypes.c_longlong),
            ctypes.POINTER(ctypes.c_longlong),
        ),
    ),
    "TerminateProcess": ("kernel32", ctypes.c_int, (ctypes.c_void_p, ctypes.c_uint)),
    "OpenThread": (
        "kernel32",
        ctypes.c_void_p,
        (ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong),
    ),
    "CancelSynchronousIo": ("kernel32", ctypes.c_int, (ctypes.c_void_p,)),
    "WaitForSingleObject": ("kernel32", ctypes.c_ulong, (ctypes.c_void_p, ctypes.c_ulong)),
    "CreateJobObjectW": ("kernel32", ctypes.c_void_p, (ctypes.c_void_p, ctypes.c_wchar_p)),
    "SetInformationJobObject": (
        "kernel32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong),
    ),
    "QueryInformationJobObject": (
        "kernel32",
        ctypes.c_int,
        (
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_ulong),
        ),
    ),
    "AssignProcessToJobObject": ("kernel32", ctypes.c_int, (ctypes.c_void_p, ctypes.c_void_p)),
    "IsProcessInJob": (
        "kernel32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)),
    ),
    "TerminateJobObject": ("kernel32", ctypes.c_int, (ctypes.c_void_p, ctypes.c_uint)),
    "InitializeAcl": (
        "advapi32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.c_ulong, ctypes.c_ulong),
    ),
    "AddAccessAllowedAceEx": (
        "advapi32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p),
    ),
    "GetAclInformation": (
        "advapi32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int),
    ),
    "GetAce": (
        "advapi32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p)),
    ),
    "GetNamedSecurityInfoW": (
        "advapi32",
        ctypes.c_ulong,
        (
            ctypes.c_wchar_p,
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
        ),
    ),
    "SetNamedSecurityInfoW": (
        "advapi32",
        ctypes.c_ulong,
        (
            ctypes.c_wchar_p,
            ctypes.c_int,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ),
    ),
    "InitializeSecurityDescriptor": (
        "advapi32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.c_ulong),
    ),
    "SetSecurityDescriptorDacl": (
        "advapi32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_int),
    ),
    "GetSecurityDescriptorDacl": (
        "advapi32",
        ctypes.c_int,
        (
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_int),
        ),
    ),
    "GetSecurityDescriptorControl": (
        "advapi32",
        ctypes.c_int,
        (
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_ushort),
            ctypes.POINTER(ctypes.c_ulong),
        ),
    ),
    "ConvertStringSecurityDescriptorToSecurityDescriptorW": (
        "advapi32",
        ctypes.c_int,
        (ctypes.c_wchar_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p),
    ),
    "SetEntriesInAclW": (
        "advapi32",
        ctypes.c_ulong,
        (
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_void_p),
        ),
    ),
    "GetLengthSid": ("advapi32", ctypes.c_ulong, (ctypes.c_void_p,)),
    "IsValidSid": ("advapi32", ctypes.c_int, (ctypes.c_void_p,)),
    "EqualSid": ("advapi32", ctypes.c_int, (ctypes.c_void_p, ctypes.c_void_p)),
    "ConvertSidToStringSidW": (
        "advapi32",
        ctypes.c_int,
        (ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)),
    ),
    "LocalFree": ("kernel32", ctypes.c_void_p, (ctypes.c_void_p,)),
    "CreateAppContainerProfile": (
        "userenv",
        ctypes.c_long,
        (
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_void_p,
            ctypes.c_ulong,
            ctypes.POINTER(ctypes.c_void_p),
        ),
    ),
    "DeleteAppContainerProfile": ("userenv", ctypes.c_long, (ctypes.c_wchar_p,)),
    "DeriveAppContainerSidFromAppContainerName": (
        "userenv",
        ctypes.c_long,
        (ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)),
    ),
    "GetAppContainerFolderPath": (
        "userenv",
        ctypes.c_long,
        (ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_void_p)),
    ),
    "FreeSid": ("advapi32", ctypes.c_void_p, (ctypes.c_void_p,)),
    "NetworkIsolationGetAppContainerConfig": (
        "firewallapi",
        ctypes.c_ulong,
        (ctypes.POINTER(ctypes.c_ulong), ctypes.POINTER(ctypes.c_void_p)),
    ),
    "CoTaskMemFree": ("ole32", None, (ctypes.c_void_p,)),
}


def _load_libraries() -> dict[str, Any]:
    """Bind every required entry point, failing closed if any module or symbol is missing."""
    if not hasattr(ctypes, "WinDLL"):
        raise WindowsHostError("platform_not_windows")
    libraries: dict[str, Any] = {}
    for module in sorted({entry[0] for entry in SIGNATURES.values()}):
        try:
            libraries[module] = ctypes.WinDLL(module, use_last_error=True)
        except OSError:
            raise WindowsHostError("native_api_unavailable") from None
    resolved: dict[str, Any] = {}
    for name, (module, result, arguments) in SIGNATURES.items():
        try:
            function = libraries[module][name]
        except (AttributeError, KeyError):
            raise WindowsHostError("native_api_unavailable") from None
        function.restype = result
        function.argtypes = list(arguments)
        resolved[name] = function
    if not frozenset(REQUIRED_NATIVE_CALLS) <= frozenset(resolved):
        raise WindowsHostError("native_api_unavailable")
    return resolved


def win32_api() -> WindowsNativeApi:
    """Construct the real Win32 seam, failing closed off Windows or without every API."""
    return Win32WindowsNativeApi(_load_libraries())


#: A canonical ``S-1-<rev>-<id>-<subauthority>...`` string, the only shape accepted into the
#: pipe SDDL template.
_SID_STRING_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"S-1-[0-5]\d?(?:-\d{1,10}){1,15}"
)


def _last_error() -> int:
    get_last_error = getattr(ctypes, "get_last_error", None)
    if not callable(get_last_error):
        raise WindowsHostError("native_api_unavailable")
    return int(get_last_error())


def _as_handle(raw: int) -> ctypes.c_void_p:
    return ctypes.c_void_p(raw)


def _handle_is_open(value: int) -> bool:
    return 0 < value < _MAX_HANDLE


class Win32WindowsNativeApi(WindowsNativeApi):
    """The real seam: one bound Win32 entry point per method, and nothing else.

    Every failure raises :class:`WindowsHostError` carrying one fixed code. No Windows error text,
    device path, username, or SID string is ever placed in a raised message or returned value.
    """

    def __init__(self, calls: Mapping[str, Any]) -> None:
        missing = frozenset(REQUIRED_NATIVE_CALLS) - frozenset(calls)
        if missing:
            raise WindowsHostError("native_api_unavailable")
        self._calls: dict[str, Any] = dict(calls)
        self._owned_profiles: set[str] = set()
        self._original_dacls: dict[str, _DaclSnapshot] = {}
        self._pending_process_handles: set[int] = set()

    # -- helpers -----------------------------------------------------------

    def _call(self, name: str, *arguments: Any) -> Any:
        try:
            function = self._calls[name]
        except KeyError:
            raise WindowsHostError("native_api_unavailable") from None
        try:
            return function(*arguments)
        except OSError:
            raise WindowsHostError("platform_call_failed") from None

    def available_calls(self) -> frozenset[str]:
        return frozenset(self._calls)

    def close_handle(self, handle: int) -> bool:
        if not _handle_is_open(handle):
            raise WindowsHostError("handle_invalid")
        return bool(self._call("CloseHandle", _as_handle(handle)))

    def _final_path(self, handle: int) -> str:
        for size in (4096, 8192):
            buffer = ctypes.create_unicode_buffer(size)
            written = int(self._call("GetFinalPathNameByHandleW", _as_handle(handle), buffer, size, 0))
            if written == 0:
                raise WindowsHostError("canonical_path_unavailable")
            if written < size:
                return str(buffer.value)
        raise WindowsHostError("canonical_path_unavailable")

    def _assert_local_fixed_volume(self, final_path: str) -> None:
        if not final_path.startswith(_DEVICE_NAMESPACE_PREFIX) or final_path.startswith(
            (_VOLUME_NAMESPACE_PREFIX, _UNC_NAMESPACE_PREFIX)
        ):
            raise WindowsHostError("canonical_path_namespace")
        local_path = _device_stripped(final_path)
        if len(local_path) < 3 or local_path[1] != ":" or local_path[2] != "\\":
            raise WindowsHostError("canonical_path_namespace")
        if int(self._call("GetDriveTypeW", local_path[:3])) in _FORBIDDEN_DRIVE_TYPES:
            raise WindowsHostError("volume_type_forbidden")

    # -- executable identity and content -----------------------------------

    def open_executable(self, path: PureWindowsPath) -> int:
        if not isinstance(path, PureWindowsPath) or not path.is_absolute():
            raise WindowsHostError("executable_path_invalid")
        if path.root != "\\" or path.is_reserved():
            raise WindowsHostError("executable_path_invalid")
        if path.drive and len(path.drive) != 2:
            raise WindowsHostError("executable_path_invalid")
        if path.name in ("", ".", "..") or any(part in (".", "..") for part in path.parts[1:]):
            raise WindowsHostError("executable_path_not_normalized")
        probe = path.parent
        for _ in range(_MAX_PARENT_PROBE_DEPTH):
            attributes = int(self._call("GetFileAttributesW", str(probe)))
            if attributes == 0xFFFFFFFF:
                raise WindowsHostError("executable_open_failed")
            if attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
                raise WindowsHostError("reparse_point")
            if probe == probe.parent:
                break
            probe = probe.parent
        handle = int(
            self._calls["CreateFileW"](
                str(path),
                _GENERIC_READ | _READ_CONTROL | _SYNCHRONIZE,
                _FILE_SHARE_READ,
                None,
                _OPEN_EXISTING,
                _FILE_FLAG_BACKUP_SEMANTICS
                | _FILE_FLAG_OPEN_REPARSE_POINT
                | _FILE_FLAG_POSIX_SEMANTICS,
                None,
            )
            or 0
        )
        if not _handle_is_open(handle):
            raise WindowsHostError("executable_open_failed")
        try:
            identity = self._file_information(handle)
            if identity.dw_file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
                raise WindowsHostError("reparse_point")
            if identity.dw_file_attributes & _FILE_ATTRIBUTE_DIRECTORY:
                raise WindowsHostError("executable_is_a_directory")
            self._assert_local_fixed_volume(self._final_path(handle))
        except WindowsHostError:
            self.close_handle(handle)
            raise
        return handle

    def _file_information(self, handle: int) -> _ByHandleFileInformation:
        info = _ByHandleFileInformation()
        if not self._call("GetFileInformationByHandle", _as_handle(handle), ctypes.byref(info)):
            raise WindowsHostError("executable_identity_unavailable")
        return info

    def read_executable(self, handle: int, *, max_bytes: int) -> tuple[bytes, int]:
        if not 0 < max_bytes <= MAX_EXECUTABLE_BYTES:
            raise WindowsHostError("executable_size_ceiling")
        if not self._call("SetFilePointerEx", _as_handle(handle), 0, None, 0):
            raise WindowsHostError("executable_read_failed")
        chunks: list[bytes] = []
        total = 0
        while True:
            buffer = ctypes.create_string_buffer(_READ_CHUNK_BYTES)
            read = ctypes.c_ulong(0)
            if not self._call(
                "ReadFile",
                _as_handle(handle),
                buffer,
                _READ_CHUNK_BYTES,
                ctypes.byref(read),
                None,
            ):
                raise WindowsHostError("executable_read_failed")
            if read.value == 0:
                break
            chunks.append(buffer.raw[: int(read.value)])
            total += int(read.value)
            if total > max_bytes:
                raise WindowsHostError("executable_too_large")
        return b"".join(chunks), total

    def executable_identity(self, handle: int) -> Mapping[str, Any]:
        info = self._file_information(handle)
        if info.dw_file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise WindowsHostError("reparse_point")
        return {
            "volume_serial": int(info.dw_volume_serial_number),
            "file_index": (int(info.n_file_index_high) << 32) | int(info.n_file_index_low),
            "size_bytes": (int(info.n_file_size_high) << 32) | int(info.n_file_size_low),
            "last_write_time": (int(info.ft_last_write_hi) << 32) | int(info.ft_last_write_lo),
            "attributes": int(info.dw_file_attributes),
            "final_path": self._final_path(handle),
        }

    def canonical_path(self, handle: int) -> str:
        final_path = self._final_path(handle)
        self._assert_local_fixed_volume(final_path)
        return final_path

    # -- sandbox and AppContainer ------------------------------------------

    def _sandbox_descriptor(self) -> tuple[Any, _SecurityAttributes]:
        descriptor = ctypes.c_void_p()
        if not self._call(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            _SDDL_SANDBOX,
            _SECURITY_DESCRIPTOR_REVISION,
            ctypes.byref(descriptor),
            None,
        ):
            raise WindowsHostError("sandbox_security_descriptor")
        attributes = _SecurityAttributes()
        attributes.length = ctypes.sizeof(_SecurityAttributes)
        attributes.security_descriptor = int(descriptor.value or 0)
        attributes.inherit_handle = 0
        return descriptor, attributes

    def sandbox_parent_exists(self, path: PureWindowsPath) -> bool:
        if not isinstance(path, PureWindowsPath) or not path.is_absolute():
            return False
        probe = _Win32FindDataW()
        token = int(
            self._calls["FindFirstFileW"](str(path).rstrip("\\"), ctypes.byref(probe)) or 0
        )
        if not _handle_is_open(token):
            return False
        try:
            return bool(probe.dw_file_attributes & _FILE_ATTRIBUTE_DIRECTORY) and not bool(
                probe.dw_file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT
            )
        finally:
            self._call("FindClose", _as_handle(token))

    def create_empty_directory(self, path: PureWindowsPath) -> None:
        if not isinstance(path, PureWindowsPath) or not path.is_absolute():
            raise WindowsHostError("sandbox_path_invalid")
        descriptor, attributes = self._sandbox_descriptor()
        try:
            created = self._call("CreateDirectoryW", str(path), ctypes.byref(attributes))
            if not created:
                raise WindowsHostError("sandbox_not_fresh")
        finally:
            self._call("LocalFree", descriptor)
        if not self.directory_is_empty(path):
            raise WindowsHostError("sandbox_not_empty")

    def directory_is_empty(self, path: PureWindowsPath) -> bool:
        data = _Win32FindDataW()
        token = int(
            self._calls["FindFirstFileW"](str(path).rstrip("\\") + "\\*", ctypes.byref(data)) or 0
        )
        if not _handle_is_open(token):
            if _last_error() in (_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND):
                raise WindowsHostError("sandbox_missing")
            raise WindowsHostError("sandbox_enumeration_failed")
        try:
            while True:
                if str(data.c_file_name) not in (".", ".."):
                    return False
                if self._call("FindNextFileW", _as_handle(token), ctypes.byref(data)):
                    continue
                if _last_error() == _ERROR_NO_MORE_FILES:
                    return True
                raise WindowsHostError("sandbox_enumeration_failed")
        finally:
            self._call("FindClose", _as_handle(token))

    def remove_directory(self, path: PureWindowsPath) -> bool:
        return bool(self._call("RemoveDirectoryW", str(path)))

    def sandbox_empty(self, path: PureWindowsPath) -> bool:
        try:
            return self.directory_is_empty(path)
        except WindowsHostError as error:
            # A removed sandbox satisfies the postcondition; any other failure is unproven.
            return error.code == "sandbox_missing"

    def _read_dacl(self, path: PureWindowsPath) -> _DaclSnapshot:
        dacl = ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        status = int(
            self._calls["GetNamedSecurityInfoW"](
                str(path),
                _SE_FILE_OBJECT,
                _DACL_SECURITY_INFORMATION,
                None,
                None,
                ctypes.byref(dacl),
                None,
                ctypes.byref(descriptor),
            )
            or 0
        )
        if status != _NO_ERROR or dacl.value is None:
            raise WindowsHostError("sandbox_dacl_unavailable")
        try:
            control = ctypes.c_ushort(0)
            revision = ctypes.c_ulong(0)
            if not self._call(
                "GetSecurityDescriptorControl",
                descriptor,
                ctypes.byref(control),
                ctypes.byref(revision),
            ):
                raise WindowsHostError("sandbox_dacl_unreadable")
            size = _AclSizeInformation()
            if not self._call(
                "GetAclInformation",
                dacl,
                ctypes.byref(size),
                ctypes.sizeof(size),
                _ACL_SIZE_INFORMATION_CLASS,
            ):
                raise WindowsHostError("sandbox_dacl_unreadable")
            byte_count = int(size.acl_bytes_in_use)
            if not _ACL_HEADER_BYTES <= byte_count <= _ACL_MAX_BYTES:
                raise WindowsHostError("sandbox_dacl_unreadable")
            return _DaclSnapshot(
                data=bytes(ctypes.string_at(dacl, byte_count)),
                protected=bool(int(control.value) & _SE_DACL_PROTECTED),
            )
        finally:
            self._call("LocalFree", descriptor)

    def _ace_matches_sid(self, dacl: bytes, sid_pointer: Any) -> tuple[int, int]:
        if not _ACL_HEADER_BYTES <= len(dacl) <= _ACL_MAX_BYTES:
            raise WindowsHostError("sandbox_dacl_unreadable")
        dacl_buffer = ctypes.create_string_buffer(dacl, len(dacl))
        dacl_pointer = ctypes.c_void_p(ctypes.addressof(dacl_buffer))
        size = _AclSizeInformation()
        if not self._call(
            "GetAclInformation",
            dacl_pointer,
            ctypes.byref(size),
            ctypes.sizeof(size),
            _ACL_SIZE_INFORMATION_CLASS,
        ):
            raise WindowsHostError("sandbox_dacl_unreadable")
        matches = 0
        masks = 0
        for index in range(int(size.ace_count)):
            ace = ctypes.c_void_p()
            if not self._call("GetAce", dacl_pointer, index, ctypes.byref(ace)):
                raise WindowsHostError("sandbox_dacl_unreadable")
            base = int(ace.value or 0)
            if base == 0:
                raise WindowsHostError("sandbox_dacl_unreadable")
            ace_type = int(ctypes.c_ubyte.from_address(base).value)
            if ace_type == _ACE_ACCESS_ALLOWED:
                sid_at = base + _ACE_SID_OFFSET
            elif ace_type == _ACE_ACCESS_ALLOWED_OBJECT:
                sid_at = base + _ACE_OBJECT_SID_OFFSET
            else:
                continue
            if self._call("EqualSid", _as_handle(sid_at), sid_pointer):
                matches += 1
                masks |= int(ctypes.c_ulong.from_address(base + _ACE_MASK_OFFSET).value)
        return matches, masks

    def grant_access(self, path: PureWindowsPath, sid_bytes: bytes, mask: int) -> bool:
        if not sid_bytes or mask <= 0:
            raise WindowsHostError("access_grant_invalid")
        buffer = ctypes.create_string_buffer(sid_bytes, len(sid_bytes) + 1)
        sid_pointer = ctypes.c_void_p(ctypes.addressof(buffer))
        if not self._call("IsValidSid", sid_pointer):
            raise WindowsHostError("appcontainer_sid_invalid")
        existing = self._read_dacl(path)
        if self._ace_matches_sid(existing.data, sid_pointer)[0]:
            raise WindowsHostError("access_grant_duplicate")
        key = str(path)
        if key in self._original_dacls:
            raise WindowsHostError("access_grant_duplicate")
        existing_buffer = ctypes.create_string_buffer(existing.data, len(existing.data))
        existing_pointer = ctypes.c_void_p(ctypes.addressof(existing_buffer))
        entry = _ExplicitAccessW()
        entry.grf_access_permissions = mask
        entry.grf_access_mode = _GRANT_ACCESS
        entry.grf_inheritance = _NO_INHERITANCE
        entry.trustee.multiple_trustee = None
        entry.trustee.multiple_trustee_operation = 0
        entry.trustee.trustee_form = _TRUSTEE_IS_SID
        entry.trustee.trustee_type = _TRUSTEE_IS_UNKNOWN
        entry.trustee.trustee_name = int(sid_pointer.value or 0)
        updated = ctypes.c_void_p()
        status = int(
            self._calls["SetEntriesInAclW"](
                1,
                ctypes.byref(entry),
                existing_pointer,
                ctypes.byref(updated),
            )
            or 0
        )
        if status != _NO_ERROR or updated.value is None:
            raise WindowsHostError("access_grant_acl")
        self._original_dacls[key] = existing
        try:
            status = int(
                self._calls["SetNamedSecurityInfoW"](
                    str(path),
                    _SE_FILE_OBJECT,
                    _DACL_SECURITY_INFORMATION
                    | (
                        _PROTECTED_DACL_SECURITY_INFORMATION
                        if existing.protected
                        else _UNPROTECTED_DACL_SECURITY_INFORMATION
                    ),
                    None,
                    None,
                    updated,
                    None,
                )
                or 0
            )
            if status != _NO_ERROR:
                self._original_dacls.pop(key, None)
                raise WindowsHostError("access_grant_failed")
            matches, masks = self._ace_matches_sid(self._read_dacl(path).data, sid_pointer)
            if matches == 1 and masks == mask:
                return True
            if not self._restore_original_dacl(path, existing):
                raise WindowsHostError("access_grant_rollback")
            self._original_dacls.pop(key, None)
            return False
        except WindowsHostError:
            if key in self._original_dacls:
                if not self._restore_original_dacl(path, existing):
                    raise WindowsHostError("access_grant_rollback") from None
                self._original_dacls.pop(key, None)
            raise
        finally:
            self._call("LocalFree", updated)

    def _restore_original_dacl(self, path: PureWindowsPath, original: _DaclSnapshot) -> bool:
        buffer = ctypes.create_string_buffer(original.data, len(original.data))
        pointer = ctypes.c_void_p(ctypes.addressof(buffer))
        status = int(
            self._calls["SetNamedSecurityInfoW"](
                str(path),
                _SE_FILE_OBJECT,
                _DACL_SECURITY_INFORMATION
                | (
                    _PROTECTED_DACL_SECURITY_INFORMATION
                    if original.protected
                    else _UNPROTECTED_DACL_SECURITY_INFORMATION
                ),
                None,
                None,
                pointer,
                None,
            )
            or 0
        )
        if status != _NO_ERROR:
            return False
        try:
            return self._read_dacl(path) == original
        except WindowsHostError:
            return False

    def revoke_access(self, path: PureWindowsPath, sid_bytes: bytes) -> bool:
        if not sid_bytes:
            raise WindowsHostError("access_revoke_invalid")
        buffer = ctypes.create_string_buffer(sid_bytes, len(sid_bytes) + 1)
        sid_pointer = ctypes.c_void_p(ctypes.addressof(buffer))
        key = str(path)
        original = self._original_dacls.get(key)
        if original is None:
            return self._ace_matches_sid(self._read_dacl(path).data, sid_pointer)[0] == 0
        if not self._restore_original_dacl(path, original):
            raise WindowsHostError("access_revoke_failed")
        if self._ace_matches_sid(self._read_dacl(path).data, sid_pointer)[0] != 0:
            raise WindowsHostError("access_revoke_failed")
        self._original_dacls.pop(key, None)
        return True

    def _derive_sid(self, name: str) -> ctypes.c_void_p | None:
        sid = ctypes.c_void_p()
        status = int(
            self._calls["DeriveAppContainerSidFromAppContainerName"](name, ctypes.byref(sid)) or 0
        )
        if status != _NO_ERROR or sid.value is None:
            return None
        return sid

    def appcontainer_profile_exists(self, name: str) -> bool:
        if not name or len(name) > _MAX_PROFILE_NAME_CHARS:
            raise WindowsHostError("appcontainer_name_invalid")
        return name in self._owned_profiles

    def create_appcontainer_profile(self, name: str) -> bytes:
        if not name or len(name) > _MAX_PROFILE_NAME_CHARS:
            raise WindowsHostError("appcontainer_name_invalid")
        sid = ctypes.c_void_p()
        display = f"{APPCONTAINER_DISPLAY_PREFIX} {name}"
        status = int(
            self._calls["CreateAppContainerProfile"](
                name,
                display,
                display,
                None,
                APPCONTAINER_CAPABILITY_COUNT,
                ctypes.byref(sid),
            )
            or 0
        )
        if status == _HRESULT_ERROR_ALREADY_EXISTS:
            raise WindowsHostError("appcontainer_exists")
        if status != _NO_ERROR or sid.value is None:
            raise WindowsHostError("appcontainer_create_failed")
        self._owned_profiles.add(name)
        try:
            length = int(self._call("GetLengthSid", sid) or 0)
            if not _MIN_SID_BYTES <= length <= _MAX_SID_BYTES:
                raise WindowsHostError("appcontainer_sid_invalid")
            if not self._call("IsValidSid", sid):
                raise WindowsHostError("appcontainer_sid_invalid")
            raw = (ctypes.c_ubyte * length)()
            ctypes.memmove(raw, sid, length)
            return bytes(raw)
        finally:
            self._call("FreeSid", sid)

    def appcontainer_folder_path(self, sid_string: str) -> PureWindowsPath:
        if not _SID_STRING_PATTERN.fullmatch(sid_string):
            raise WindowsHostError("appcontainer_sid_invalid")
        text = ctypes.c_void_p()
        status = int(
            self._calls["GetAppContainerFolderPath"](sid_string, ctypes.byref(text)) or 0
        )
        try:
            if status != _NO_ERROR or text.value is None:
                raise WindowsHostError("appcontainer_folder_unavailable")
            value = ctypes.cast(text.value, ctypes.c_wchar_p).value
            if (
                not value
                or len(value) > 512
                or any(character in value for character in ("\x00", "\r", "\n", "="))
            ):
                raise WindowsHostError("appcontainer_folder_invalid")
            path = PureWindowsPath(value)
            if not path.is_absolute():
                raise WindowsHostError("appcontainer_folder_invalid")
            return path
        finally:
            if text.value is not None:
                self._call("CoTaskMemFree", text)

    def delete_appcontainer_profile(self, name: str) -> bool:
        if name not in self._owned_profiles:
            return True
        status = int(self._calls["DeleteAppContainerProfile"](name) or 0)
        if status != _NO_ERROR:
            return False
        self._owned_profiles.discard(name)
        return True

    def count_appcontainer_profiles(self, name: str) -> int:
        return 1 if self.appcontainer_profile_exists(name) else 0

    def sid_length(self, sid_bytes: bytes) -> int:
        buffer = ctypes.create_string_buffer(sid_bytes, len(sid_bytes) + 1)
        return int(self._call("GetLengthSid", ctypes.c_void_p(ctypes.addressof(buffer))) or 0)

    def _sid_string(self, sid_pointer: ctypes.c_void_p) -> str:
        text = ctypes.c_void_p()
        if not self._call("ConvertSidToStringSidW", sid_pointer, ctypes.byref(text)):
            raise WindowsHostError("appcontainer_sid_invalid")
        try:
            address = int(text.value or 0)
            if not address:
                raise WindowsHostError("appcontainer_sid_invalid")
            value = ctypes.cast(address, ctypes.c_wchar_p).value
            if not value:
                raise WindowsHostError("appcontainer_sid_invalid")
            return str(value)
        finally:
            self._call("LocalFree", text)

    def sid_to_string(self, sid_bytes: bytes) -> str:
        buffer = ctypes.create_string_buffer(sid_bytes, len(sid_bytes) + 1)
        return self._sid_string(ctypes.c_void_p(ctypes.addressof(buffer)))

    def has_loopback_exemption(self, sid_bytes: bytes) -> bool:
        buffer = ctypes.create_string_buffer(sid_bytes, len(sid_bytes) + 1)
        sid_pointer = ctypes.c_void_p(ctypes.addressof(buffer))
        count = ctypes.c_ulong(0)
        array = ctypes.c_void_p()
        status = int(
            self._calls["NetworkIsolationGetAppContainerConfig"](
                ctypes.byref(count), ctypes.byref(array)
            )
            or 0
        )
        if status != _NO_ERROR:
            raise WindowsHostError("loopback_query_failed")
        try:
            if count.value == 0 or array.value is None:
                return False
            entries = ctypes.cast(array, ctypes.POINTER(_SidAndAttributes))
            for index in range(int(count.value)):
                entry = entries[index]
                if not entry.sid:
                    raise WindowsHostError("loopback_query_malformed")
                if self._call("EqualSid", _as_handle(int(entry.sid)), sid_pointer):
                    return True
            return False
        finally:
            self._call("CoTaskMemFree", array)

    # -- streams and process creation --------------------------------------

    def _inheritable_pipe_attributes(
        self, sid_string: str
    ) -> tuple[Any, _SecurityAttributes]:
        """A pipe handle the child may inherit and only the request child may reach.

        The DACL grants GENERIC_ALL to the two fixed host principals and to exactly the request
        AppContainer SID; it grants nothing to All Application Packages, the world, or anonymous
        callers. ``inherit_handle`` stays one so the explicit handle list can pass the pipe to the
        suspended child.
        """
        if not _SID_STRING_PATTERN.fullmatch(sid_string):
            raise WindowsHostError("pipe_security_descriptor")
        descriptor = ctypes.c_void_p()
        if not self._call(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            _SDDL_PIPE_TEMPLATE.format(sid=sid_string),
            _SECURITY_DESCRIPTOR_REVISION,
            ctypes.byref(descriptor),
            None,
        ):
            raise WindowsHostError("pipe_security_descriptor")
        attributes = _SecurityAttributes()
        attributes.length = ctypes.sizeof(_SecurityAttributes)
        attributes.security_descriptor = int(descriptor.value or 0)
        attributes.inherit_handle = 1
        return descriptor, attributes

    def create_stdin_pipe(self, bound_bytes: int, sid_string: str) -> tuple[int, int]:
        buffer_size = _pipe_buffer_size(bound_bytes, MAX_STDIN_BYTES)
        descriptor, attributes = self._inheritable_pipe_attributes(sid_string)
        try:
            read_handle = ctypes.c_void_p()
            write_handle = ctypes.c_void_p()
            if not self._call(
                "CreatePipe",
                ctypes.byref(read_handle),
                ctypes.byref(write_handle),
                ctypes.byref(attributes),
                buffer_size,
            ):
                for handle in (read_handle.value, write_handle.value):
                    if handle and _handle_is_open(int(handle)):
                        self.close_handle(int(handle))
                raise WindowsHostError("pipe_create_failed")
        finally:
            self._call("LocalFree", descriptor)
        return int(write_handle.value or 0), int(read_handle.value or 0)

    def create_output_pipe(self, bound_bytes: int, sid_string: str) -> tuple[int, int]:
        buffer_size = _pipe_buffer_size(bound_bytes, max(MAX_STDOUT_BYTES, MAX_STDERR_BYTES))
        descriptor, attributes = self._inheritable_pipe_attributes(sid_string)
        try:
            read_handle = ctypes.c_void_p()
            write_handle = ctypes.c_void_p()
            if not self._call(
                "CreatePipe",
                ctypes.byref(read_handle),
                ctypes.byref(write_handle),
                ctypes.byref(attributes),
                buffer_size,
            ):
                for handle in (read_handle.value, write_handle.value):
                    if handle and _handle_is_open(int(handle)):
                        self.close_handle(int(handle))
                raise WindowsHostError("pipe_create_failed")
        finally:
            self._call("LocalFree", descriptor)
        return int(write_handle.value or 0), int(read_handle.value or 0)

    @staticmethod
    def _security_capabilities_payload(
        sid_pointer: ctypes.c_void_p, capability_count: int
    ) -> _SecurityCapabilities:
        security = _SecurityCapabilities()
        security.app_container_sid = int(sid_pointer.value or 0)
        security.capabilities = ctypes.POINTER(_SidAndAttributes)()
        security.capability_count = capability_count
        security.reserved = 0
        return security

    def _attribute_list(self) -> tuple[Any, ctypes.c_void_p]:
        size = ctypes.c_size_t(0)
        self._call("InitializeProcThreadAttributeList", None, _ATTRIBUTE_COUNT, 0, ctypes.byref(size))
        if not size.value:
            raise WindowsHostError("attribute_list_size")
        storage = ctypes.create_string_buffer(int(size.value))
        if not self._call(
            "InitializeProcThreadAttributeList",
            storage,
            _ATTRIBUTE_COUNT,
            0,
            ctypes.byref(size),
        ):
            raise WindowsHostError("attribute_list_initialize")
        return storage, ctypes.c_void_p(ctypes.addressof(storage))

    def create_process(self, request: LaunchRequest) -> StartedProcess:
        if not isinstance(request, LaunchRequest):
            raise WindowsHostError("launch_request_invalid")
        if request.create_flags != CREATE_PROCESS_CREATE_FLAGS:
            raise WindowsHostError("create_flags")
        if request.capability_count != APPCONTAINER_CAPABILITY_COUNT:
            raise WindowsHostError("appcontainer_capabilities")
        if request.environment_block in (b"", None):
            raise WindowsHostError("environment_block_empty")
        if request.executable_identity != self._identity_of(request.executable):
            raise WindowsHostError("executable_identity_changed")
        if not self.directory_is_empty(request.sandbox):
            raise WindowsHostError("sandbox_not_empty")

        sid_buffer = ctypes.create_string_buffer(request.sid_bytes, len(request.sid_bytes) + 1)
        sid_pointer = ctypes.c_void_p(ctypes.addressof(sid_buffer))
        if not self._call("IsValidSid", sid_pointer):
            raise WindowsHostError("appcontainer_sid_invalid")
        if ctypes.sizeof(_SecurityCapabilities) != _SECURITY_CAPABILITIES_ABI_SIZE:
            raise WindowsHostError("security_capabilities_layout")
        security = self._security_capabilities_payload(sid_pointer, request.capability_count)

        environment = ctypes.create_string_buffer(
            request.environment_block, len(request.environment_block) + 1
        )
        handles = (ctypes.c_void_p * 3)(
            ctypes.c_void_p(request.stdin_read_handle),
            ctypes.c_void_p(request.stdout_write_handle),
            ctypes.c_void_p(request.stderr_write_handle),
        )
        _storage, attribute_list = self._attribute_list()
        create_error = 0
        try:
            if not self._call(
                "UpdateProcThreadAttribute",
                attribute_list,
                0,
                ctypes.c_size_t(CREATE_PROCESS_SECURITY_CAPABILITIES_ATTRIBUTE),
                ctypes.byref(security),
                ctypes.sizeof(security),
                None,
                None,
            ):
                raise WindowsHostError("security_capabilities_attribute")
            if not self._call(
                "UpdateProcThreadAttribute",
                attribute_list,
                0,
                ctypes.c_size_t(CREATE_PROCESS_HANDLE_LIST_ATTRIBUTE),
                handles,
                ctypes.sizeof(handles),
                None,
                None,
            ):
                raise WindowsHostError("handle_list_attribute")
            startup = _StartupInfoExW()
            self._call("GetStartupInfoW", ctypes.byref(startup))
            startup.startup_info.cb = ctypes.sizeof(_StartupInfoExW)
            startup.startup_info.lp_reserved = None
            startup.startup_info.lp_desktop = None
            startup.startup_info.lp_title = None
            startup.startup_info.dw_flags = 0x00000100
            startup.startup_info.h_std_input = ctypes.c_void_p(request.stdin_read_handle)
            startup.startup_info.h_std_output = ctypes.c_void_p(request.stdout_write_handle)
            startup.startup_info.h_std_error = ctypes.c_void_p(request.stderr_write_handle)
            startup.lp_attribute_list = int(attribute_list.value or 0)
            info = _ProcessInformation()
            created = int(
                self._calls["CreateProcessW"](
                    str(request.executable),
                    None,
                    None,
                    None,
                    1,
                    request.create_flags,
                    environment,
                    str(request.sandbox),
                    ctypes.byref(startup),
                    ctypes.byref(info),
                )
                or 0
            )
            if not created:
                create_error = _last_error()
        finally:
            self._call("DeleteProcThreadAttributeList", attribute_list)
        if not created:
            raise WindowsHostError(
                _PROCESS_CREATE_FAILURE_CODES.get(create_error, "process_create_failed")
            )
        # ``ctypes`` exposes ``c_void_p`` structure fields as ``int | None`` rather than as
        # ``c_void_p`` instances.  Reading ``.value`` here only worked with scripted stand-ins and
        # failed after the real CreateProcessW call had already created the suspended child.
        process_handle = int(info.h_process or 0)
        thread_handle = int(info.h_thread or 0)
        if not _handle_is_open(process_handle) or not _handle_is_open(thread_handle):
            cleanup_ok = True
            if _handle_is_open(process_handle):
                self._pending_process_handles.add(process_handle)
            if _handle_is_open(thread_handle):
                cleanup_ok = self.close_handle(thread_handle) and cleanup_ok
            cleanup_ok = self.recover_pending_process_creation() and cleanup_ok
            if not cleanup_ok:
                raise WindowsHostError("process_create_cleanup_failed")
            raise WindowsHostError("process_create_failed")
        # A supervised broker can itself run in a job, which makes the child inherit that job.
        # Windows supports nested jobs; the host still creates, assigns, and verifies its own exact
        # restrictive job before resuming this thread.  Rejecting the inherited outer job here made
        # the production host unusable under an otherwise compatible supervisor.
        block_digest = environment_block_digest(request.environment_block)
        try:
            return StartedProcess(
                process_handle=process_handle,
                thread_handle=thread_handle,
                stdin_read_handle=request.stdin_read_handle,
                stdin_write_handle=request.stdin_write_handle,
                stdout_write_handle=request.stdout_write_handle,
                stdout_read_handle=request.stdout_read_handle,
                stderr_write_handle=request.stderr_write_handle,
                stderr_read_handle=request.stderr_read_handle,
                environment_block=request.environment_block,
                environment_block_digest_value=block_digest,
                startup_contract_digest_value=startup_contract_digest(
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
                ),
                job_policy_digest_value="",
                appcontainer_sid_digest_value=appcontainer_sid_digest(request.sid_bytes),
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
        except (OSError, RuntimeError, ValueError):
            self._pending_process_handles.add(process_handle)
            cleanup_ok = self.close_handle(thread_handle)
            cleanup_ok = self.recover_pending_process_creation() and cleanup_ok
            if not cleanup_ok:
                raise WindowsHostError("process_create_cleanup_failed") from None
            raise

    def recover_pending_process_creation(self) -> bool:
        ok = True
        for process_handle in tuple(self._pending_process_handles):
            try:
                state = self.process_state(process_handle)
                if bool(state["still_active"]) and (
                    not self.terminate_process(process_handle, _EXIT_CODE_TREE_TERMINATED)
                    or self.wait(process_handle, TREE_TERMINATION_WAIT_MS) != "signaled"
                    or bool(self.process_state(process_handle)["still_active"])
                ):
                    ok = False
                    continue
                if not self.close_handle(process_handle):
                    ok = False
                    continue
                self._pending_process_handles.remove(process_handle)
            except (KeyError, OSError, RuntimeError, TypeError, ValueError):
                ok = False
        return ok and not self._pending_process_handles

    def _identity_of(self, path: PureWindowsPath) -> Mapping[str, Any]:
        handle = self.open_executable(path)
        try:
            return self.executable_identity(handle)
        finally:
            self.close_handle(handle)

    def resume(self, thread_handle: int) -> bool:
        resumed = int(self._call("ResumeThread", _as_handle(thread_handle)))
        if resumed == 0xFFFFFFFF or resumed < 0:
            raise WindowsHostError("resume_failed")
        return resumed == 1

    def process_state(self, process_handle: int) -> Mapping[str, Any]:
        code = ctypes.c_ulong(0)
        if not self._call("GetExitCodeProcess", _as_handle(process_handle), ctypes.byref(code)):
            raise WindowsHostError("process_state_unavailable")
        priority = int(self._call("GetPriorityClass", _as_handle(process_handle)))
        if priority == 0:
            raise WindowsHostError("process_state_unavailable")
        creation = ctypes.c_longlong(0)
        exit_time = ctypes.c_longlong(0)
        kernel = ctypes.c_longlong(0)
        user = ctypes.c_longlong(0)
        if not self._call(
            "GetProcessTimes",
            _as_handle(process_handle),
            ctypes.byref(creation),
            ctypes.byref(exit_time),
            ctypes.byref(kernel),
            ctypes.byref(user),
        ):
            raise WindowsHostError("process_state_unavailable")
        return {
            "exit_code": int(code.value),
            "still_active": int(code.value) == _EXIT_CODE_STILL_ACTIVE,
            "priority_class": priority,
            "user_time_ms": int(user.value) // _100NS_PER_MS,
            "kernel_time_ms": int(kernel.value) // _100NS_PER_MS,
        }

    def terminate_process(self, process_handle: int, exit_code: int) -> bool:
        return bool(self._call("TerminateProcess", _as_handle(process_handle), exit_code))

    def wait(self, handle: int, timeout_ms: int) -> str:
        if timeout_ms < 0:
            raise WindowsHostError("wait_timeout_invalid")
        status = int(self._call("WaitForSingleObject", _as_handle(handle), timeout_ms))
        if status == _WAIT_OBJECT_0:
            return "signaled"
        if status == _WAIT_TIMEOUT:
            return "timeout"
        raise WindowsHostError("wait_status_unknown")

    # -- job object --------------------------------------------------------

    def create_job(self, limits: ProcessLimits) -> int:
        job = int(self._calls["CreateJobObjectW"](None, None) or 0)
        if not _handle_is_open(job):
            raise WindowsHostError("job_create_failed")
        settings = _ExtendedLimitInformation()
        basic = settings.basic_limit_information
        basic.limit_flags = JOB_REQUESTED_BASIC_LIMIT_FLAGS
        basic.active_process_limit = JOB_ACTIVE_PROCESS_LIMIT
        basic.per_process_user_time_limit = limits.timeout_ms * _100NS_PER_MS
        basic.per_job_user_time_limit = limits.timeout_ms * _100NS_PER_MS
        settings.process_memory_limit = JOB_PROCESS_MEMORY_LIMIT_BYTES
        settings.job_memory_limit = JOB_JOB_MEMORY_LIMIT_BYTES
        if not self._call(
            "SetInformationJobObject",
            _as_handle(job),
            JOB_INFO_CLASS_EXTENDED_LIMIT,
            ctypes.byref(settings),
            ctypes.sizeof(settings),
        ):
            self.close_handle(job)
            raise WindowsHostError("job_limits_unsupported")
        read_back = self.query_job_limits(job)
        if (
            int(read_back["basic_limit_flags"]) != JOB_REQUESTED_BASIC_LIMIT_FLAGS
            or not bool(read_back["kill_on_close"])
            or int(read_back["active_process_limit"]) != JOB_ACTIVE_PROCESS_LIMIT
            or int(read_back["job_memory_limit_bytes"]) != JOB_JOB_MEMORY_LIMIT_BYTES
            or int(read_back["process_memory_limit_bytes"]) != JOB_PROCESS_MEMORY_LIMIT_BYTES
            or int(read_back["job_time_limit_ms"]) != limits.timeout_ms
            or int(read_back["process_time_limit_ms"]) != limits.timeout_ms
            or bool(read_back["breakaway_ok"])
            or bool(read_back["silent_breakaway_ok"])
        ):
            self.close_handle(job)
            raise WindowsHostError("job_limits_not_enforced")
        return job

    def assign_process_to_job(self, job: int, process_handle: int) -> bool:
        return bool(self._call("AssignProcessToJobObject", _as_handle(job), _as_handle(process_handle)))

    def is_process_in_job(self, process_handle: int, job: int) -> bool:
        member = ctypes.c_int(0)
        if not self._call(
            "IsProcessInJob",
            _as_handle(process_handle),
            _as_handle(job) if job else None,
            ctypes.byref(member),
        ):
            raise WindowsHostError("job_membership_unavailable")
        return bool(member.value)

    def query_job_limits(self, job: int) -> Mapping[str, Any]:
        settings = _ExtendedLimitInformation()
        if not self._call(
            "QueryInformationJobObject",
            _as_handle(job),
            JOB_INFO_CLASS_EXTENDED_LIMIT,
            ctypes.byref(settings),
            ctypes.sizeof(settings),
            None,
        ):
            raise WindowsHostError("job_limits_unreadable")
        basic = settings.basic_limit_information
        flags = int(basic.limit_flags)
        return {
            "basic_limit_flags": flags,
            "kill_on_close": bool(flags & JOB_KILL_ON_JOB_CLOSE),
            "die_on_unhandled_exception": bool(flags & JOB_DIE_ON_UNHANDLED_EXCEPTION),
            "breakaway_ok": bool(flags & JOB_BREAKAWAY_OK),
            "silent_breakaway_ok": bool(flags & JOB_SILENT_BREAKAWAY_OK),
            "active_process_limit": int(basic.active_process_limit),
            "job_memory_limit_bytes": int(settings.job_memory_limit or 0),
            "process_memory_limit_bytes": int(settings.process_memory_limit or 0),
            "job_time_limit_ms": int(basic.per_job_user_time_limit) // _100NS_PER_MS,
            "process_time_limit_ms": int(basic.per_process_user_time_limit) // _100NS_PER_MS,
        }

    def terminate_job(self, job: int, exit_code: int) -> bool:
        return bool(self._call("TerminateJobObject", _as_handle(job), exit_code))

    def count_processes_in_job(self, job: int) -> int:
        accounting = _BasicAccountingInformation()
        if not self._call(
            "QueryInformationJobObject",
            _as_handle(job),
            JOB_INFO_CLASS_BASIC_ACCOUNTING,
            ctypes.byref(accounting),
            ctypes.sizeof(accounting),
            None,
        ):
            raise WindowsHostError("job_accounting_unreadable")
        return int(accounting.active_processes)

    # -- bounded draining --------------------------------------------------

    def pipe_state(self, handle: int) -> Mapping[str, Any]:
        closed_state = {
            "available": 0,
            "message_count": 0,
            "buffer_size": 0,
            "byte_mode": True,
            "closed": True,
        }
        available = ctypes.c_ulong(0)
        if not self._call(
            "PeekNamedPipe",
            _as_handle(handle),
            None,
            0,
            None,
            ctypes.byref(available),
            None,
        ):
            if _last_error() in {_ERROR_BROKEN_PIPE, _ERROR_NO_DATA}:
                return closed_state
            raise WindowsHostError("pipe_state_unavailable")
        return {
            "available": int(available.value),
            "message_count": 0,
            "buffer_size": 0,
            "byte_mode": True,
            "closed": False,
        }

    def read_pipe(self, handle: int, max_bytes: int) -> bytes:
        if max_bytes <= 0:
            raise WindowsHostError("pipe_read_bound_invalid")
        buffer = ctypes.create_string_buffer(max_bytes)
        read = ctypes.c_ulong(0)
        if not self._call(
            "ReadFile",
            _as_handle(handle),
            buffer,
            max_bytes,
            ctypes.byref(read),
            None,
        ):
            if _last_error() == _ERROR_BROKEN_PIPE:
                return b""
            raise WindowsHostError("pipe_read_failed")
        return bytes(buffer.raw[: int(read.value)])

    def write_pipe(self, handle: int, data: bytes) -> int:
        if not data:
            return 0
        buffer = ctypes.create_string_buffer(data, len(data))
        written = ctypes.c_ulong(0)
        if not self._call(
            "WriteFile",
            _as_handle(handle),
            buffer,
            len(data),
            ctypes.byref(written),
            None,
        ):
            if _last_error() in (_ERROR_BROKEN_PIPE, _ERROR_NO_DATA):
                return 0
            raise WindowsHostError("pipe_write_failed")
        return int(written.value)

    def flush_pipe(self, handle: int) -> bool:
        return bool(self._call("FlushFileBuffers", _as_handle(handle)))

    def cancel_synchronous_io(self, thread_id: int) -> bool:
        if isinstance(thread_id, bool) or thread_id <= 0:
            raise WindowsHostError("stdin_writer_identity")
        thread = int(self._calls["OpenThread"](_THREAD_TERMINATE, 0, thread_id) or 0)
        if not _handle_is_open(thread):
            raise WindowsHostError("stdin_writer_identity")
        try:
            if self._call("CancelSynchronousIo", _as_handle(thread)):
                return True
            return _last_error() == _ERROR_NOT_FOUND
        finally:
            self.close_handle(thread)


# ===========================================================================
# The concrete host operations built on the seam
# ===========================================================================

_DRAIN_POLL_MS: Final[int] = 5
_MAX_DRAIN_ITERATIONS: Final[int] = 2_000_000
_EXIT_CODE_TREE_TERMINATED: Final[int] = 0x40010004
_MIN_PIPE_BUFFER_BYTES: Final[int] = 1
_MAX_PIPE_READS: Final[int] = 4096


@dataclass(slots=True)
class HostSandbox:
    """One freshly created, empty, request-scoped working directory."""

    path: PureWindowsPath


@dataclass(slots=True)
class HostAppContainer:
    """One freshly created zero-capability AppContainer profile and its binary SID."""

    name: str
    sid_bytes: bytes
    local_app_data: PureWindowsPath
    granted: list[PureWindowsPath] = field(default_factory=list)


@dataclass(slots=True)
class HostProcess:
    """The suspended child, the parent-side handles still owned, and the bounded buffers."""

    started: StartedProcess
    job: HostJob | None = None
    closed: set[int] = field(default_factory=set)
    stdin_pending: bytes = b""
    stdin_closed: bool = False
    stdin_error: str | None = None
    stdin_worker: threading.Thread | None = None
    stdout: bytearray = field(default_factory=bytearray)
    stderr: bytearray = field(default_factory=bytearray)
    stdout_overflow: bool = False
    stderr_overflow: bool = False
    recovery_handles: set[int] = field(default_factory=set)

    def parent_handles(self) -> tuple[int, ...]:
        started = self.started
        regular = (
            started.process_handle,
            started.thread_handle,
            started.stdin_write_handle,
            started.stdout_read_handle,
            started.stderr_read_handle,
        )
        return tuple(dict.fromkeys((*regular, *sorted(self.recovery_handles))))


@dataclass(slots=True)
class HostJob:
    """The job object bound to one process, plus the policy facts it was verified against."""

    handle: int
    process: HostProcess
    facts: JobPolicyFacts | None = None
    policy_digest_value: str = ""
    terminated: bool = False


def _digest(image: bytes) -> str:
    return hashlib.sha256(image).hexdigest()


def _device_stripped(path: str) -> str:
    return path.removeprefix("\\\\?\\")


class WindowsHostOperations:
    """The concrete :class:`WindowsOperations` implementation for a real Windows host.

    ``api`` is the only path to a privileged call. ``sandbox_parent`` is the trusted fixed directory
    under which exactly one fresh empty sandbox is created per request; neither it nor the sandbox
    path ever enters a retained value.
    """

    def __init__(
        self,
        api: WindowsNativeApi,
        *,
        executable: PureWindowsPath,
        sandbox_parent: PureWindowsPath,
        sandbox_name: str,
        limits: ProcessLimits | None = None,
        expected_digest: str | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not isinstance(api, WindowsNativeApi):
            raise WindowsHostError("native_api_missing")
        if not isinstance(executable, PureWindowsPath) or not executable.is_absolute():
            raise WindowsHostError("executable_path_invalid")
        if not isinstance(sandbox_parent, PureWindowsPath) or not sandbox_parent.is_absolute():
            raise WindowsHostError("sandbox_path_invalid")
        if not sandbox_name or any(m in sandbox_name for m in ("\\", "/", "..", ":", "~")):
            raise WindowsHostError("sandbox_path_invalid")
        self.api = api
        self.executable = executable
        self.sandbox_path = sandbox_parent / sandbox_name
        self.limits = limits or ProcessLimits()
        self.expected_digest = expected_digest
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self._verified: ExecutableVerification | None = None
        self._pending_process: HostProcess | None = None

    @property
    def verification(self) -> ExecutableVerification | None:
        """The pre-flight facts proven by :meth:`executable_sha256`, if any."""
        return self._verified

    # -- pre-flight verification -------------------------------------------

    def executable_sha256(self, path: PureWindowsPath) -> str:
        """Prove the exact digest of the exact file instance, before any mutating call."""
        if path != self.executable:
            raise WindowsHostError("executable_path_invalid")
        handle = self.api.open_executable(path)
        try:
            before = self.api.executable_identity(handle)
            canonical = self.api.canonical_path(handle)
            image, size = self.api.read_executable(handle, max_bytes=MAX_EXECUTABLE_BYTES)
            after = self.api.executable_identity(handle)
            if before != after or size != len(image) or int(before["size_bytes"]) != size:
                raise WindowsHostError("executable_identity")
            if _device_stripped(canonical) != _device_stripped(str(self.executable)):
                raise WindowsHostError("canonical_path_mismatch")
            facts = parse_pe_static_facts(image)
            digest = _digest(image)
            if self.expected_digest is not None and digest != self.expected_digest:
                raise WindowsHostError("executable_identity")
            self._verified = ExecutableVerification(
                digest=digest,
                size_bytes=size,
                identity=dict(before),
                policy_digest=static_runtime_policy_digest(facts),
                static_facts=facts,
                canonical_path=canonical,
            )
            return digest
        finally:
            self.api.close_handle(handle)

    def verify_static_runtime_policy(self, path: PureWindowsPath) -> bool:
        """Re-read the image and confirm the static policy still describes the same bytes."""
        verified = self._verified
        if verified is None or path != self.executable:
            return False
        handle = self.api.open_executable(path)
        try:
            identity = self.api.executable_identity(handle)
            canonical = self.api.canonical_path(handle)
            image, _size = self.api.read_executable(handle, max_bytes=MAX_EXECUTABLE_BYTES)
        finally:
            self.api.close_handle(handle)
        if (
            identity != verified.identity
            or canonical != verified.canonical_path
            or _digest(image) != verified.digest
        ):
            return False
        try:
            facts = parse_pe_static_facts(image)
        except WindowsHostError:
            return False
        return static_runtime_policy_digest(facts) == verified.policy_digest

    # -- sandbox and AppContainer ------------------------------------------

    def create_empty_sandbox(self) -> HostSandbox:
        if not self.api.sandbox_parent_exists(self.sandbox_path.parent):
            raise WindowsHostError("sandbox_path_invalid")
        self.api.create_empty_directory(self.sandbox_path)
        if not self.api.directory_is_empty(self.sandbox_path):
            raise WindowsHostError("sandbox_not_empty")
        return HostSandbox(path=self.sandbox_path)

    def appcontainer_profile_exists(self, name: str) -> bool:
        return self.api.appcontainer_profile_exists(name)

    def sandbox_empty(self, path: PureWindowsPath) -> bool:
        """Measure whether the sandbox directory is absent or provably contains no entries."""
        return self.api.sandbox_empty(path)

    def job_active_process_count(self, job: object) -> int:
        """Measure the processes the kernel still counts inside one job, while it is openable."""
        if not isinstance(job, HostJob):
            raise WindowsHostError("launch_identity")
        return int(self.api.count_processes_in_job(job.handle))

    def create_zero_capability_appcontainer(self, name: str) -> HostAppContainer:
        sid_bytes = self.api.create_appcontainer_profile(name)
        try:
            if self.api.sid_length(sid_bytes) != len(sid_bytes):
                raise WindowsHostError("appcontainer_sid_invalid")
            if not appcontainer_sid_digest(sid_bytes):
                raise WindowsHostError("appcontainer_sid_invalid")
            if self.api.count_appcontainer_profiles(name) != 1:
                raise WindowsHostError("appcontainer_exists")
            sid_string = self.api.sid_to_string(sid_bytes)
            local_app_data = self.api.appcontainer_folder_path(sid_string)
            return HostAppContainer(
                name=name,
                sid_bytes=sid_bytes,
                local_app_data=local_app_data,
            )
        except WindowsHostError:
            if not self.api.delete_appcontainer_profile(name):
                raise WindowsHostError("appcontainer_cleanup_failed") from None
            raise

    def has_loopback_exemption(self, appcontainer: object) -> bool:
        if not isinstance(appcontainer, HostAppContainer):
            raise WindowsHostError("launch_identity")
        return self.api.has_loopback_exemption(appcontainer.sid_bytes)

    def _grant_minimum_access(
        self, sandbox: HostSandbox, appcontainer: HostAppContainer
    ) -> None:
        """Grant exactly two entries: execute on the image, read/write on the empty sandbox."""
        for path, mask in (
            (self.executable, EXECUTABLE_ACCESS_MASK),
            (sandbox.path, SANDBOX_ACCESS_MASK),
        ):
            if not self.api.grant_access(path, appcontainer.sid_bytes, mask):
                raise WindowsHostError("access_grant_unverified")
            appcontainer.granted.append(path)

    def _revoke_grants(self, appcontainer: HostAppContainer | None) -> bool:
        if appcontainer is None:
            return True
        ok = True
        for path in list(appcontainer.granted):
            try:
                if not self.api.revoke_access(path, appcontainer.sid_bytes):
                    ok = False
                    continue
            except WindowsHostError:
                ok = False
                continue
            appcontainer.granted.remove(path)
        return ok

    # -- launch ------------------------------------------------------------

    def create_suspended_process(
        self,
        executable: PureWindowsPath,
        stdin: bytes,
        environment: tuple[tuple[str, str], ...],
        sandbox: object,
        appcontainer: object,
    ) -> HostProcess:
        if not isinstance(sandbox, HostSandbox) or not isinstance(appcontainer, HostAppContainer):
            raise WindowsHostError("launch_identity")
        if executable != self.executable:
            raise WindowsHostError("launch_identity")
        if tuple(name for name, _ in environment) != tuple(REQUIRED_ENVIRONMENT_NAMES):
            raise WindowsHostError("launch_interpolation")
        if len(stdin) > self.limits.stdin_bytes:
            raise WindowsHostError("stream_limit")
        verified = self._verified
        if verified is None:
            raise WindowsHostError("executable_identity")

        verification_handle = self.api.open_executable(executable)
        acquired: list[int] = []
        started: StartedProcess | None = None
        try:
            identity = self.api.executable_identity(verification_handle)
            canonical = self.api.canonical_path(verification_handle)
            image, size = self.api.read_executable(
                verification_handle, max_bytes=MAX_EXECUTABLE_BYTES
            )
            final_identity = self.api.executable_identity(verification_handle)
            try:
                policy_digest = static_runtime_policy_digest(parse_pe_static_facts(image))
            except WindowsHostError:
                raise WindowsHostError("executable_identity_changed") from None
            if (
                identity != verified.identity
                or final_identity != identity
                or canonical != verified.canonical_path
                or size != len(image)
                or _digest(image) != verified.digest
                or policy_digest != verified.policy_digest
            ):
                raise WindowsHostError("executable_identity_changed")

            self._grant_minimum_access(sandbox, appcontainer)
            sid_string = self.api.sid_to_string(appcontainer.sid_bytes)
            if not _SID_STRING_PATTERN.fullmatch(sid_string):
                raise WindowsHostError("appcontainer_sid_invalid")
            stdin_buffer = max(_MIN_PIPE_BUFFER_BYTES, min(len(stdin), self.limits.stdin_bytes))
            stdin_write, stdin_read = self.api.create_stdin_pipe(stdin_buffer, sid_string)
            acquired.extend((stdin_write, stdin_read))
            stdout_write, stdout_read = self.api.create_output_pipe(
                self.limits.stdout_bytes, sid_string
            )
            acquired.extend((stdout_write, stdout_read))
            stderr_write, stderr_read = self.api.create_output_pipe(
                self.limits.stderr_bytes, sid_string
            )
            acquired.extend((stderr_write, stderr_read))
            native_environment = (
                ("LOCALAPPDATA", str(appcontainer.local_app_data)),
                *environment,
            )
            request = LaunchRequest(
                executable=executable,
                executable_identity=dict(identity),
                sandbox=sandbox.path,
                environment_block=build_environment_block(native_environment),
                sid_bytes=appcontainer.sid_bytes,
                sid_string=sid_string,
                capability_count=APPCONTAINER_CAPABILITY_COUNT,
                stdin_read_handle=stdin_read,
                stdin_write_handle=stdin_write,
                stdout_write_handle=stdout_write,
                stdout_read_handle=stdout_read,
                stderr_write_handle=stderr_write,
                stderr_read_handle=stderr_read,
                stdin_bound_bytes=len(stdin),
                stdout_bound_bytes=self.limits.stdout_bytes,
                stderr_bound_bytes=self.limits.stderr_bytes,
                create_flags=CREATE_PROCESS_CREATE_FLAGS,
                inherit_handles=True,
            )
            started = self.api.create_process(request)
            process = HostProcess(started=started, stdin_pending=bytes(stdin))
            self._pending_process = process
            for child_only in (stdin_read, stdout_write, stderr_write):
                if not self.api.close_handle(child_only):
                    raise WindowsHostError("child_handle_close_failed")
                acquired.remove(child_only)
            self._pending_process = None
            return process
        except (OSError, RuntimeError, ValueError):
            if started is not None:
                process = self._pending_process or HostProcess(
                    started=started, stdin_pending=bytes(stdin)
                )
                process.recovery_handles.update(acquired)
                self._pending_process = process
                self._recover_failed_launch(process)
            else:
                for owned_handle in tuple(dict.fromkeys(acquired)):
                    try:
                        self.api.close_handle(owned_handle)
                    except (OSError, RuntimeError, ValueError):
                        pass
            raise
        finally:
            self.api.close_handle(verification_handle)

    def _recover_failed_launch(self, process: HostProcess) -> bool:
        """Best-effort cleanup that retains ownership until every postcondition is proven."""
        process_handle = process.started.process_handle
        terminated = False
        try:
            state = self.api.process_state(process_handle)
            if bool(state["still_active"]):
                terminated = bool(
                    self.api.terminate_process(process_handle, _EXIT_CODE_TREE_TERMINATED)
                    and self.api.wait(process_handle, TREE_TERMINATION_WAIT_MS) == "signaled"
                    and not bool(self.api.process_state(process_handle)["still_active"])
                )
            else:
                terminated = True
        except (KeyError, OSError, RuntimeError, TypeError, ValueError):
            terminated = False

        close_ok = True
        process_last = tuple(
            handle for handle in process.parent_handles() if handle != process_handle
        ) + (process_handle,)
        for handle in process_last:
            if handle in process.closed or (handle == process_handle and not terminated):
                continue
            try:
                if self.api.close_handle(handle):
                    process.closed.add(handle)
                else:
                    close_ok = False
            except (OSError, RuntimeError, ValueError):
                close_ok = False
        recovered = terminated and close_ok and all(
            handle in process.closed for handle in process.parent_handles()
        )
        if recovered:
            self._pending_process = None
        return recovered

    def assign_constrained_job(self, process: object) -> HostJob:
        if not isinstance(process, HostProcess):
            raise WindowsHostError("launch_identity")
        job = HostJob(handle=self.api.create_job(self.limits), process=process)
        try:
            if not self.api.assign_process_to_job(job.handle, process.started.process_handle):
                raise WindowsHostError("job_assign_failed")
            if not self.api.is_process_in_job(process.started.process_handle, job.handle):
                raise WindowsHostError("job_membership")
        except (OSError, RuntimeError, ValueError):
            self.api.close_handle(job.handle)
            raise
        process.job = job
        return job

    def verify_constrained_job(self, job: object) -> bool:
        if not isinstance(job, HostJob):
            return False
        reported = self.api.query_job_limits(job.handle)
        facts = JobPolicyFacts(
            basic_limit_flags=int(reported["basic_limit_flags"]),
            kill_on_close=bool(reported["kill_on_close"]),
            active_process_limit=int(reported["active_process_limit"]),
            die_on_unhandled_exception=bool(reported["die_on_unhandled_exception"]),
            breakaway_ok=bool(reported["breakaway_ok"]),
            silent_breakaway_ok=bool(reported["silent_breakaway_ok"]),
            job_memory_limit_bytes=int(reported["job_memory_limit_bytes"]),
            process_memory_limit_bytes=int(reported["process_memory_limit_bytes"]),
            job_time_limit_ms=int(reported["job_time_limit_ms"]),
            process_time_limit_ms=int(reported["process_time_limit_ms"]),
            assign_before_resume=True,
            membership_verified=self.api.is_process_in_job(
                job.process.started.process_handle, job.handle
            ),
        )
        if (
            facts.basic_limit_flags != JOB_REQUESTED_BASIC_LIMIT_FLAGS
            or not facts.kill_on_close
            or facts.active_process_limit != JOB_ACTIVE_PROCESS_LIMIT
            or not facts.die_on_unhandled_exception
            or facts.breakaway_ok
            or facts.silent_breakaway_ok
            or facts.job_memory_limit_bytes != JOB_JOB_MEMORY_LIMIT_BYTES
            or facts.process_memory_limit_bytes != JOB_PROCESS_MEMORY_LIMIT_BYTES
            or facts.job_time_limit_ms != self.limits.timeout_ms
            or facts.process_time_limit_ms != self.limits.timeout_ms
            or not facts.membership_verified
        ):
            return False
        job.facts = facts
        job.policy_digest_value = job_policy_digest(facts)
        job.process.started = replace(
            job.process.started, job_policy_digest_value=job.policy_digest_value
        )
        return True

    # -- run ---------------------------------------------------------------

    @staticmethod
    def _decode_process_state(state: Mapping[str, Any]) -> tuple[int, bool]:
        try:
            exit_code = state["exit_code"]
            still_active = state["still_active"]
        except KeyError:
            raise WindowsHostError("process_state_invalid") from None
        if (
            isinstance(exit_code, bool)
            or not isinstance(exit_code, int)
            or not 0 <= exit_code <= 0xFFFFFFFF
            or not isinstance(still_active, bool)
            or still_active != (exit_code == _EXIT_CODE_STILL_ACTIVE)
        ):
            raise WindowsHostError("process_state_invalid")
        return exit_code, still_active

    def resume_and_drain(
        self,
        process: object,
        job: object,
        limits: ProcessLimits,
        cancellation_requested: bool,
    ) -> TransientProcessResult:
        if not isinstance(process, HostProcess) or not isinstance(job, HostJob):
            raise WindowsHostError("launch_identity")
        started = process.started
        if not job.policy_digest_value or started.job_policy_digest_value != job.policy_digest_value:
            raise WindowsHostError("job_policy")
        started_at = self._clock()
        deadline = started_at + (limits.timeout_ms / 1000.0)
        observed_exit_code: int | None = None
        if cancellation_requested:
            self.terminate_process_tree(job)
            self._pump_streams(process, limits)
            return self._result(process, limits, started_at, None, cancelled=True)
        if not self.api.resume(started.thread_handle):
            raise WindowsHostError("resume_failed")
        self._start_stdin_worker(process)
        timed_out = False
        for _ in range(_MAX_DRAIN_ITERATIONS):
            self._pump_streams(process, limits)
            self._raise_stdin_error(process, job)
            if process.stdout_overflow or process.stderr_overflow:
                self.terminate_process_tree(job)
                return self._result(process, limits, started_at, observed_exit_code)
            observed_exit_code, still_active = self._decode_process_state(
                self.api.process_state(started.process_handle)
            )
            if not still_active:
                break
            remaining_ms = int((deadline - self._clock()) * 1000)
            if remaining_ms <= 0:
                self.terminate_process_tree(job)
                timed_out = True
                break
            wait_ms = min(_DRAIN_POLL_MS, remaining_ms)
            if self.api.wait(started.process_handle, wait_ms) == "signaled":
                observed_exit_code, still_active = self._decode_process_state(
                    self.api.process_state(started.process_handle)
                )
                if still_active:
                    raise WindowsHostError("process_state_inconsistent")
                break
            continue
        else:
            self.terminate_process_tree(job)
            timed_out = True
        self._pump_streams(process, limits)
        self._finish_stdin_worker(process, job, deadline)
        return self._result(
            process, limits, started_at, observed_exit_code, timed_out=timed_out
        )

    def _start_stdin_worker(self, process: HostProcess) -> None:
        if process.stdin_worker is not None:
            raise WindowsHostError("stdin_writer_duplicate")

        def deliver() -> None:
            try:
                self._feed_stdin(process)
            except WindowsHostError as error:
                process.stdin_error = error.code
            except (OSError, RuntimeError, ValueError):
                process.stdin_error = "stdin_write_failed"

        process.stdin_worker = threading.Thread(
            target=deliver,
            name="ats-tci-stdin",
            daemon=False,
        )
        process.stdin_worker.start()

    def _raise_stdin_error(self, process: HostProcess, job: HostJob) -> None:
        if process.stdin_error is None:
            return
        self.terminate_process_tree(job)
        raise WindowsHostError(process.stdin_error)

    def _finish_stdin_worker(
        self, process: HostProcess, job: HostJob, deadline: float
    ) -> None:
        worker = process.stdin_worker
        if worker is None:
            raise WindowsHostError("stdin_writer_missing")
        worker.join(max(0.0, deadline - self._clock()))
        if worker.is_alive():
            self.terminate_process_tree(job)
            worker.join(TREE_TERMINATION_WAIT_MS / 1000.0)
        if worker.is_alive():
            native_id = worker.native_id
            if native_id is None or not self.api.cancel_synchronous_io(native_id):
                raise WindowsHostError("stdin_writer_stalled")
            worker.join(TREE_TERMINATION_WAIT_MS / 1000.0)
        if worker.is_alive():
            raise WindowsHostError("stdin_writer_stalled")
        self._raise_stdin_error(process, job)

    def _feed_stdin(self, process: HostProcess) -> None:
        """Write the retained request bytes exactly once, then flush and close the write end.

        The retained bytes are dropped as soon as they have been handed to the pipe, whether
        or not the write completed: a short or failed write fails closed and nothing downstream
        may retry it with the child already running.
        """
        if process.stdin_closed:
            return
        handle = process.started.stdin_write_handle
        pending = process.stdin_pending
        process.stdin_pending = b""
        try:
            if pending:
                written = int(self.api.write_pipe(handle, pending))
                if written != len(pending):
                    raise WindowsHostError("stdin_write_incomplete")
        finally:
            process.stdin_closed = True
            if self.api.close_handle(handle):
                process.closed.add(handle)

    def _pump_streams(self, process: HostProcess, limits: ProcessLimits) -> None:
        for name, read_handle, bound in (
            ("stdout", process.started.stdout_read_handle, limits.stdout_bytes),
            ("stderr", process.started.stderr_read_handle, limits.stderr_bytes),
        ):
            buffer: bytearray = getattr(process, name)
            if len(buffer) > bound:
                setattr(process, f"{name}_overflow", True)
                continue
            for _ in range(_MAX_PIPE_READS):
                remaining = bound + 1 - len(buffer)
                if remaining <= 0:
                    setattr(process, f"{name}_overflow", True)
                    break
                available = int(self.api.pipe_state(read_handle)["available"])
                if available <= 0:
                    break
                chunk = self.api.read_pipe(read_handle, min(available, remaining))
                if not chunk:
                    break
                buffer.extend(chunk)
            if len(buffer) > bound:
                setattr(process, f"{name}_overflow", True)

    def _result(
        self,
        process: HostProcess,
        limits: ProcessLimits,
        started_at: float,
        observed_exit_code: int | None,
        *,
        timed_out: bool = False,
        cancelled: bool = False,
    ) -> TransientProcessResult:
        elapsed_ms = max(0, int((self._clock() - started_at) * 1000))
        elapsed_ms = min(elapsed_ms, limits.timeout_ms)
        if timed_out or cancelled or observed_exit_code is None:
            exit_code: int | None = None
        else:
            exit_code = None if observed_exit_code == _EXIT_CODE_TREE_TERMINATED else int(
                observed_exit_code
            )
        stdout_bound = limits.stdout_bytes
        stderr_bound = limits.stderr_bytes
        return TransientProcessResult(
            exit_code=exit_code,
            stdout=bytes(process.stdout[:stdout_bound]),
            stderr=bytes(process.stderr[:stderr_bound]),
            elapsed_ms=elapsed_ms,
            timed_out=timed_out,
            cancelled=cancelled,
            stdout_limit_exceeded=process.stdout_overflow,
            stderr_limit_exceeded=process.stderr_overflow,
        )

    def terminate_process_tree(self, job: object) -> None:
        if not isinstance(job, HostJob):
            raise WindowsHostError("launch_identity")
        if job.terminated:
            return
        if not self.api.terminate_job(job.handle, _EXIT_CODE_TREE_TERMINATED):
            raise WindowsHostError("termination_failure")
        wait = self.api.wait(job.process.started.process_handle, TREE_TERMINATION_WAIT_MS)
        if wait != "signaled":
            raise WindowsHostError("termination_failure")
        if self.api.count_processes_in_job(job.handle) != 0:
            raise WindowsHostError("termination_failure")
        job.terminated = True

    # -- cleanup -----------------------------------------------------------

    def cleanup(
        self,
        process: object | None,
        job: object | None,
        sandbox: object | None,
        appcontainer: object | None,
        appcontainer_name: str,
    ) -> bool:
        ok = True
        owned_process = process if isinstance(process, HostProcess) else self._pending_process
        try:
            if not self.api.recover_pending_process_creation():
                return False
        except (OSError, RuntimeError, ValueError):
            return False
        if isinstance(owned_process, HostProcess) and not isinstance(job, HostJob):
            # A failure between CreateProcessW and successful job assignment leaves a suspended
            # child that is not covered by kill-on-close. Prove it is stopped before releasing
            # handles or restoring the executable and sandbox ACLs.
            try:
                state = self.api.process_state(owned_process.started.process_handle)
                if bool(state["still_active"]) and (
                    not self.api.terminate_process(
                        owned_process.started.process_handle, _EXIT_CODE_TREE_TERMINATED
                    )
                    or self.api.wait(
                        owned_process.started.process_handle, TREE_TERMINATION_WAIT_MS
                    )
                    != "signaled"
                    or bool(
                        self.api.process_state(owned_process.started.process_handle)[
                            "still_active"
                        ]
                    )
                ):
                    ok = False
            except (KeyError, TypeError, WindowsHostError):
                ok = False
            if not ok:
                # The child may still be alive. Preserve every handle, grant, sandbox, and profile
                # required for a later bounded recovery attempt.
                return False
        if isinstance(owned_process, HostProcess):
            for handle in owned_process.parent_handles():
                if handle in owned_process.closed:
                    continue
                try:
                    if not self.api.close_handle(handle):
                        ok = False
                    else:
                        owned_process.closed.add(handle)
                except WindowsHostError:
                    ok = False
        if isinstance(job, HostJob):
            try:
                if not self.api.close_handle(job.handle):
                    ok = False
            except WindowsHostError:
                ok = False
        container = appcontainer if isinstance(appcontainer, HostAppContainer) else None
        if not self._revoke_grants(container):
            ok = False
        if isinstance(sandbox, HostSandbox):
            try:
                if not self.api.remove_directory(sandbox.path):
                    ok = False
            except WindowsHostError:
                ok = False
        try:
            if not self.api.delete_appcontainer_profile(appcontainer_name):
                ok = False
            if self.api.count_appcontainer_profiles(appcontainer_name) != 0:
                ok = False
        except WindowsHostError:
            ok = False
        if container is not None and container.granted:
            ok = False
        if ok and owned_process is self._pending_process:
            self._pending_process = None
        return ok


def _measure_postcondition(observe: Callable[[], int]) -> int:
    """Run one postcondition probe, treating any failure as the worst measured outcome."""
    try:
        return max(0, int(observe()))
    except (OSError, RuntimeError, ValueError):
        return 1


def execute_host_canary(
    invocation: HostCanaryInvocation,
    operations: WindowsHostOperations,
    host_identity: Mapping[str, str],
) -> HostCanaryReceipt:
    """Run the one harmless canary and return the only document that may be retained.

    The trusted Windows host performs the real execution after collection: the canary is the pinned
    bridge fed the frozen minimal valid request on its own stdin, so it writes nothing, exits zero,
    and performs no other I/O. Every failure path still cleans up and still yields a receipt whose
    diagnostics are fixed codes only.
    """
    if not isinstance(invocation, HostCanaryInvocation):
        raise HostCanaryError("canary_invocation_invalid")
    if not isinstance(operations, WindowsHostOperations):
        raise HostCanaryError("canary_operations_invalid")
    if invocation.limits != operations.limits:
        raise HostCanaryError("canary_limits_identity")
    if invocation.executable != operations.executable:
        raise HostCanaryError("canary_executable_identity")

    diagnostics: list[str] = []
    cleanup_ok = False
    termination_failed = False
    residual_process_count = 1
    residual_profile_count = 1
    process: HostProcess | None = None
    job: HostJob | None = None
    sandbox: HostSandbox | None = None
    appcontainer: HostAppContainer | None = None
    transient: TransientProcessResult | None = None
    exit_code = 1
    sandbox_empty = False
    try:
        try:
            digest = operations.executable_sha256(invocation.executable)
        except WindowsHostError:
            raise HostCanaryError("canary_executable_identity") from None
        if digest != invocation.executable_sha256:
            raise HostCanaryError("canary_executable_identity")
        if not operations.verify_static_runtime_policy(invocation.executable):
            raise HostCanaryError("canary_static_policy")
        if operations.appcontainer_profile_exists(invocation.appcontainer_name):
            raise HostCanaryError("canary_appcontainer_exists")
        sandbox = operations.create_empty_sandbox()
        appcontainer = operations.create_zero_capability_appcontainer(invocation.appcontainer_name)
        if operations.has_loopback_exemption(appcontainer):
            raise HostCanaryError("canary_loopback_exemption")
        process = operations.create_suspended_process(
            invocation.executable,
            invocation.stdin,
            invocation.environment,
            sandbox,
            appcontainer,
        )
        job = operations.assign_constrained_job(process)
        if not operations.verify_constrained_job(job):
            raise HostCanaryError("canary_job_policy")
        transient = operations.resume_and_drain(process, job, invocation.limits, False)
        exit_code = (
            transient.exit_code
            if transient.exit_code is not None
            else _EXIT_CODE_STILL_ACTIVE
        )
        if transient.exit_code is None and not (transient.timed_out or transient.cancelled):
            diagnostics.append("canary_exit_unknown")
        elif transient.timed_out:
            diagnostics.append("canary_timed_out")
        elif transient.cancelled:
            diagnostics.append("canary_cancelled")
        elif transient.stdout_limit_exceeded or transient.stderr_limit_exceeded:
            diagnostics.append("canary_output_limit")
        elif exit_code != 0:
            diagnostics.append("canary_nonzero_exit")
        else:
            diagnostics.append("canary_completed")
    except HostCanaryError:
        diagnostics.append("canary_cleanup_failed")
        raise
    finally:
        if job is not None:
            try:
                operations.terminate_process_tree(job)
            except (OSError, RuntimeError, ValueError):
                termination_failed = True
        # Measure the job while its kernel handle is still valid, after termination has been
        # requested and verified. Profile and sandbox postconditions are measured after cleanup.
        residual_process_count = _measure_postcondition(
            lambda: int(operations.job_active_process_count(job))
            if job is not None
            else (0 if process is None else 1)
        )
        cleanup_ok = False
        try:
            cleanup_ok = operations.cleanup(
                process, job, sandbox, appcontainer, invocation.appcontainer_name
            )
        except (OSError, RuntimeError, ValueError):
            cleanup_ok = False
        # Every postcondition is measured independently rather than inferred from the cleanup
        # return value. A nominal cleanup that leaves a process, profile, or non-empty sandbox is a
        # failure, and so is any postcondition that cannot be measured.
        residual_profile_count = _measure_postcondition(
            lambda: 1 if operations.appcontainer_profile_exists(invocation.appcontainer_name) else 0
        )
        sandbox_empty = _measure_postcondition(
            lambda: 1 if (sandbox is not None and not operations.sandbox_empty(sandbox.path)) else 0
        ) == 0
        cleanup_complete = bool(
            cleanup_ok
            and not termination_failed
            and residual_process_count == 0
            and residual_profile_count == 0
            and sandbox_empty
        )
        if cleanup_complete:
            diagnostics.append("canary_cleanup_verified")
        else:
            diagnostics.append("canary_cleanup_failed")
        if not diagnostics:
            diagnostics.append("canary_cleanup_failed")

    if transient is None:
        raise HostCanaryError("canary_not_run")
    if len(transient.stdout) > MAX_STDOUT_BYTES or len(transient.stderr) > MAX_STDERR_BYTES:
        diagnostics.append("canary_stream_limit")
    started = process.started if process is not None else None
    facts = job.facts if job is not None else None
    verified = operations.verification
    if started is None or facts is None or verified is None:
        raise HostCanaryError("canary_not_run")
    return build_host_canary_receipt(
        invocation,
        started,
        facts,
        verified,
        host_identity,
        exit_code=exit_code,
        stdout=transient.stdout,
        stderr=transient.stderr,
        cleanup_complete=cleanup_complete,
        residual_process_count=residual_process_count,
        residual_profile_count=residual_profile_count,
        sandbox_empty=sandbox_empty,
        diagnostics=tuple(diagnostics),
    )
