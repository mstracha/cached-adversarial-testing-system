# TCI Windows Isolation Host

## Scope

`adversarial_testing.adapters.tci.windows_native` is the concrete `WindowsOperations` backend behind
the existing `WindowsIsolationBoundary`. It implements one pinned process per request and nothing
else: no network, no model, no ROS2, no hardware, no live target, and no campaign execution. The
campaign, TCI contract, candidate schemas, corpus, oracle, and native bridge are unchanged.

Every privileged call goes through the injected `WindowsNativeApi` seam. `Win32WindowsNativeApi`
binds the 58 required entry points once, through `ctypes.WinDLL` with explicit signatures, and
raises `WindowsHostError` carrying one fixed code for every failure. `win32_api()` fails closed with
`platform_not_windows` or `native_api_unavailable` when the platform or any required symbol is
missing, so the module imports cleanly and the unit suite is deterministic on non-Windows hosts.
No operation requires administrator elevation: an AppContainer profile is created for the calling
user, and the only filesystem grants are two explicit entries for that profile SID.

## Fixed sequence

`WindowsIsolationBoundary.execute` drives the operations in this order and is the only caller the
campaign uses:

1. `executable_sha256` proves the digest of the exact file instance, its device-qualified final
   path, and its static runtime policy before any mutating call. Reparse points, UNC and volume
   namespaces, removable or network drives, ambiguous or non-normalized paths, an oversized image,
   and any identity change between the two reads fail before a sandbox or profile exists.
2. `verify_static_runtime_policy` re-reads the image and requires the same identity, the same
   canonical path, the same digest, and the same policy digest.
3. `appcontainer_profile_exists` must be false, then `create_empty_sandbox` creates one fresh empty
   directory under the trusted fixed parent (the parent itself is probed for existence and for the
   absence of a reparse point first), and `create_zero_capability_appcontainer` derives the
   request-bound profile `ats-tci-<request digest prefix>` with zero capabilities. A loopback
   exemption is a hard failure.
4. `create_suspended_process` re-checks identity and canonical path, grants exactly two ACEs
   (execute on the image, read/write on the empty sandbox), creates three bounded anonymous pipes,
   closes the three child-only pipe handles after `CreateProcessW`, and creates the target suspended
   with `STARTUPINFOEX`, `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`,
   `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` of exactly those three handles, the exact ordered
   `SYSTEMROOT`/`WINDIR` block, `CREATE_UNICODE_ENVIRONMENT`, no shell, no command line, and the
   fresh sandbox as the only working directory. No ambient environment member is read or merged.
5. `assign_constrained_job` then `verify_constrained_job` create and read back the Job Object
   before resume: kill-on-close, one active process, die-on-unhandled-exception, no breakaway of
   either kind, bounded job and per-process memory, and job and per-process time equal to the frozen
   timeout. Any unproven value rejects the launch.
6. `resume_and_drain` writes stdin once and closes the write handle, drains both streams against
   their byte ceilings, and terminates the whole job on timeout, cancellation, or output overflow.
   Termination must signal and must leave zero processes in the job, otherwise it is a failure.
7. `cleanup` closes every parent handle exactly once, revokes both temporary ACEs, removes the
   sandbox, and deletes the profile, then re-counts the profile. It runs on every success and every
   failure path and reports residual state rather than hiding it.

Retained evidence carries fixed diagnostic codes, semantic digests, and bounded counters only. Raw
host paths, usernames, SIDs, secrets, ambient environment values, and exception text never enter a
retained value.

## Host canary

`ats.tci.host-canary.execute/1` is the one harmless host interface. The trusted Windows host
performs the real execution after collection; nothing in this repository runs it automatically, and
it is not the corrected 33-run TCI campaign.

Invocation contract — `HostCanaryInvocation`:

| Member | Requirement |
| --- | --- |
| `executable` | absolute, non-reparse, normalized path of the pinned bridge |
| `executable_sha256` | SHA-256 of the exact bytes that will be launched |
| `request_digest` | digest of the frozen minimal valid `tci-process-v1` request |
| `build_id` | the request's build identity |
| `appcontainer_name` | exactly `ats-tci-` plus the first 32 hex characters of `request_digest` |
| `environment` | exactly the ordered pair `SYSTEMROOT`, `WINDIR` |
| `stdin` | the request's canonical bytes, within the stdin ceiling |
| `limits` | the frozen `ProcessLimits`, identical to the operations' limits |

The canary is that pinned bridge fed those canonical request bytes on its own stdin. It writes one
bounded canonical result to stdout, writes nothing to stderr, performs no other I/O, opens no
socket, reads no ambient environment member, and exits zero. `execute_host_canary` verifies the
image and static policy, requires a freshly created profile, runs the fixed sequence above, and
always cleans up; every failure path still returns or raises with fixed codes only.

Retained receipt schema — the closed document `HostCanaryReceipt.to_canonical` produces, in this
order:

`appcontainer_sid_digest`, `capability_count`, `cleanup_complete`, `diagnostics`,
`environment_block_digest`, `executable_digest`, `exit_code`, `host_identity_digest`, `interface`,
`job_policy_digest`, `request_digest`, `residual_profile_count`, `residual_process_count`,
`sandbox_empty`, `startup_contract_digest`, `static_runtime_policy_digest`, `stderr_sha256`,
`stdout_sha256`.

Every digest member is a 64-character lowercase SHA-256, including the host and toolchain identity,
which is hashed from the four members `os_build`, `machine_architecture`, `toolchain_id`, and
`python_version`. `diagnostics` is at most eight codes drawn from `canary_completed`,
`canary_cleanup_verified`, `canary_nonzero_exit`, `canary_timed_out`, `canary_cancelled`,
`canary_exit_unknown`, `canary_output_limit`, `canary_stream_limit`, and
`canary_cleanup_failed`. The document holds no
path, username, SID string, secret, or exception text.

## Running the canary on a production host

On the reviewed Windows host, with the pinned bridge built as described in
`TCI_ADAPTER_M3.md`:

```python
from pathlib import PureWindowsPath

from adversarial_testing.adapters.tci.contract import validate_request_bytes
from adversarial_testing.adapters.tci.process import ProcessLimits
from adversarial_testing.adapters.tci.windows_native import (
    HostCanaryInvocation,
    WindowsHostOperations,
    execute_host_canary,
    win32_api,
)
from adversarial_testing.schema.canonical import canonical_bytes

request = validate_request_bytes(canonical_bytes(minimal_valid_document))
operations = WindowsHostOperations(
    win32_api(),
    executable=PureWindowsPath("C:/reviewed/bin/tci-bridge.exe"),
    sandbox_parent=PureWindowsPath("C:/reviewed/tmp"),
    sandbox_name=f"sbx-{request.digest[:16]}",
    limits=ProcessLimits(),
    expected_digest=request.data["executable"]["executable_digest"],
)
invocation = HostCanaryInvocation(
    executable=PureWindowsPath("C:/reviewed/bin/tci-bridge.exe"),
    executable_sha256=request.data["executable"]["executable_digest"],
    request_digest=request.digest,
    build_id=request.data["build"]["build_id"],
    appcontainer_name=f"ats-tci-{request.digest[:32]}",
    environment=(("SYSTEMROOT", "C:\\Windows"), ("WINDIR", "C:\\Windows")),
    stdin=request.canonical,
    limits=ProcessLimits(),
)
receipt = execute_host_canary(invocation, operations, host_identity)
document = receipt.to_canonical()
```

Retain `document` immutably and confirm the manual checks recorded in the task: no surviving child
process, AppContainer profile, Job Object handle, temporary ACL grant, or sandbox directory; no
network, model, real-time campaign, ROS2, robot, hardware, publication, or dependency-download
capability; and no administrator elevation.
