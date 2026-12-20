# TCI Virtual-Time Process Contract v1

## Status and authority

This contract freezes the data boundary for a later ATS adapter to the public Teleoperation
Command Interpolator (TCI). TASK-013 supplies contract, schemas, profile, fixtures, tests, and build
instructions only. It authorizes no adapter, subprocess launch, native bridge, network operation,
model call, real-time target, ROS2 component, robot, or hardware.

The two self-contained Draft 2020-12 schemas are the structural authority:

- `schemas/tci/virtual-time-request.schema.json`
- `schemas/tci/virtual-time-result.schema.json`

JSON Schema cannot compare sibling numbers, sum arrays, or prove sequence continuity. The exact
semantic predicates below are therefore equally normative. A future adapter must run them after
schema validation and before launch or oracle classification. It may not replace them with an
approximation.

## Pinned identity

| Item | Exact value |
| --- | --- |
| Repository | `https://github.com/mstracha/teleoperation-command-interpolator` |
| Release | `v1.0.0` |
| Commit | `bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87` |
| Build id | `tci-1.0.0-msvc19.50-x64-release-observed` |
| Profile digest | `3fc9e38ce3610bdd6a67a787eccc61ef2cee1734e4b0ebf4b7908c84be985820` |
| License | MIT |

The commit, build fields, target id, and profile digest are schema constants, not syntax patterns.
Only the executable digest remains a per-build content identity. A branch, tag, different 40-hex
commit, different compiler label, edited profile, or rebuilt executable cannot silently substitute
for the reviewed target.

## Request model

One request is one canonical JSON object on stdin. It contains the pinned target, build, and profile
identity; an externally verified executable digest; fixed process authority; and one bounded
virtual-time scenario.

Sender and controller clocks remain distinct. Controller instants are nonnegative and at most
`4,000,000,000,000,000` ns. Each delivery is a nonnegative offset no larger than
`1,000,000,000,000` ns from the previous delivery, so ordering is structural. At most 4096
commands are allowed; therefore the maximum cumulative delivery offset is
`4,096,000,000,000,000` ns and integer addition stays inside the frozen safe range.

The interpolator configuration represents strict ordering structurally:

```text
maximum_sender_interval_ns =
    minimum_message_interval_ns + sender_interval_margin_ns

fault_timeout_ns =
    hold_timeout_ns + fault_timeout_margin_ns
```

Both margins are positive. Each component is at most `1,000,000,000,000` ns, so both derived
values are bounded at `2,000,000,000,000` ns. An invalid ordering cannot be represented.

## Request semantic predicate

After schema validation and before executable lookup, the adapter evaluates these rules in this
order and returns a request rejection if any fails:

1. `controller_start.ns <= controller_end.ns`.
2. The mathematical sum of every `delivery.offset_ns` is no greater than
   `4,096,000,000,000,000`.
3. `controller_start.ns + cumulative_delivery_offset` is no greater than
   `8,096,000,000,000,000`.
4. Each derived configuration sum above is no greater than `2,000,000,000,000`.
5. For every joint and each of position, velocity, acceleration, and jerk,
   `minimum <= maximum`.

All arithmetic uses mathematical integers with checked addition. Overflow is rejection, never
wraparound. The tests execute this exact semantic predicate at both sides of every boundary.

## Three independent result states

The result deliberately separates:

1. **Process disposition**: whether validation rejected, launch failed, the process exited, timed
   out, was cancelled, exceeded output, or the adapter failed.
2. **Harness outcome**: the pinned `VirtualTimeRunResult` outcome, including `completed`,
   `faulted`, and the four early return outcomes.
3. **Evidence completeness**: `complete`, `incomplete`, or `unavailable`.

A fully observed faulted harness run is valid complete evidence. It has process disposition
`exited`, normal exit code zero, harness outcome `faulted`, and evidence completeness
`complete`. Complete evidence does not mean the target passed; it means a mechanical oracle has
all required observations. Conversely, a normal process exit does not make incomplete evidence
complete.

## Truthful identity envelopes

`identity_status` is either `request_bound` or `unavailable`. Bound identity requires the
complete closed identity object. Unavailable identity forbids it.

A malformed or oversized input rejected before canonical request identity exists uses
`process_disposition=request_rejected`, `identity_status=unavailable`,
`termination=not_started`, no exit code, no run, and unavailable evidence. Launch failure may
carry bound identity when validation and executable verification completed, or unavailable
identity when failure preceded that boundary. No placeholder request id, digest, build id, or
executable identity is invented.

## Process facts and fail-closed reconciliation

Every envelope records whether the process started, one termination reason, nullable exit code,
bounded stdout facts, and bounded stderr facts. A parsed harness run is usable only when all are
true:

- process disposition is `exited`;
- termination is `normal_exit`;
- exit code is exactly zero;
- stdout is complete and parsed.

A nonzero exit, abnormal termination, partial stdout, or parse contradiction invalidates the run
even if stdout contains parseable JSON. Parseable output never overrides process failure. One
launch is one attempt; there is no automatic retry.

## Evidence completeness predicate

There are no `retained_count` or echoed ceiling claims. Completeness cannot be spoofed by an
unverified count. Every input and control sample carries a zero-based sequence number.

For `evidence_completeness=complete`, all of these are required:

1. The process reconciliation predicate above passes.
2. Both capture completion flags are true.
3. Both harness dropped-telemetry counts are zero.
4. Input sample sequences are exactly `0..len(input_telemetry)-1`.
5. Control sample sequences are exactly `0..len(control_telemetry)-1`.
6. `len(input_telemetry) == run.delivered_command_count`.
7. `len(control_telemetry) == run.controller_tick_count`.
8. For `completed` and `faulted`, both arrays are present, nonempty, and within the profile
   ceiling of 2048.

The four pre-loop early returns are the sole exception to the nonempty rule. Their run counts and
dropped counts are all zero, their final state is `buffering`, and both telemetry arrays must be
present and empty. This is complete evidence of zero execution, not missing evidence. Any telemetry
on an early return is invalid; any empty telemetry array on `completed` or `faulted` is invalid.

For `evidence_completeness=incomplete`, at least one capture flag is false or one harness dropped
count is nonzero. Incomplete and unavailable evidence are mechanically classified
`insufficient_evidence`; they can never be a pass. A gap, duplicate, reordering, missing sample,
or count mismatch makes a purported complete result invalid rather than incomplete by inference.

## Trajectory failure telemetry

Each control sample contains `trajectory_failure_time_seconds` and
`trajectory_failure_value`. For a trajectory fault reason both are required finite numbers;
time is between 0 and 1,000,000 seconds and value is between -1,000,000 and 1,000,000. For every
non-trajectory reason both are exactly null. A trajectory fault also requires faulted result and
state. The terminal run must be `faulted`, and its fault reason must equal the last trajectory
fault sample. A trajectory terminal reason without a matching retained sample is invalid. These
are the upstream fields in the pinned `ControlTelemetrySample`; omission is not permitted.

Terminal reconciliation applies to every fault kind. For `completed`, the run final state and
fault reason equal the final control sample state and reason; neither may be faulted and the reason
is `none`. For `faulted`, the final control sample has result and state `faulted`, and its
non-`none` fault reason exactly equals the run fault reason. A missing final control sample,
state mismatch, or reason mismatch invalidates the result.

## Frozen child process boundary

The future adapter constructs the child process as follows:

- direct launch, no shell and no arguments;
- one disposable child per request;
- child environment allowlist exactly `SYSTEMROOT`, then `WINDIR`; every value is copied only
  from the trusted host environment after rejecting NUL, CR, and LF;
- no other child environment variable, credential, proxy, token, profile, path search, or agent
  configuration is inherited;
- working directory is a newly created empty sandbox directory assigned by the adapter, never a
  request-provided path;
- no inheritable handles except the three adapter-created standard streams;
- Windows isolation policy is `appcontainer-zero-capabilities-job-v1`. The adapter derives the
  profile name `ats-tci-` plus the first 32 lowercase hex characters of `request_digest`,
  refuses a pre-existing profile of that name, creates it with `CreateAppContainerProfile`, and
  uses its SID in `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` with `CapabilityCount=0` and no
  capability array;
- it confirms with `NetworkIsolationGetAppContainerConfig` that the SID has no loopback
  exemption. It never creates an exemption. Zero capabilities plus no exemption is the pinned
  Windows network-deny mechanism; failure to create or verify it is `launch_failed`;
- it creates the process suspended with `CreateProcessW`,
  `EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT |
  CREATE_NO_WINDOW`, and a `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` containing only the three
  adapter-created standard-stream handles;
- process group policy is
  `windows-job-kill-on-close-active-process-1-no-breakaway-v1`. Before resume, the adapter creates
  a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
  `JOB_OBJECT_LIMIT_ACTIVE_PROCESS` set to one, and
  `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`; neither breakaway flag is set. It assigns the
  suspended child, verifies membership with `IsProcessInJob`, and verifies limits with
  `QueryInformationJobObject` before `ResumeThread`;
- timeout and cancellation close the Job Object and wait for process-tree termination;
- after termination the adapter deletes the AppContainer profile. Cleanup failure is an adapter
  diagnostic but cannot rewrite observed process or harness facts;
- the result isolation attestation is `established` only after all pre-resume checks pass. It
  records both exact policy ids, SHA-256 of the binary SID bytes returned by `GetLengthSid`, zero
  capabilities, active-process limit one, kill-on-close, breakaway denied, and assignment before
  resume. A started process without this attestation is invalid;
- executable bytes are selected outside model output and verified against the request digest
  before launch.

The request contains no path, command, environment map, socket, host, device, service, or discovery
hint. The executable cannot be found through `PATH`, registry, solution metadata, or model output.

## Stderr retention

`ats-host-secrets-v1` is the following byte-exact algorithm:

1. Capture at most `max_stderr_bytes + 1` raw bytes. If byte 16385 exists, discard every captured
   raw byte and use the ASCII bytes `[SOURCE_LIMIT_EXCEEDED]\n` as the complete redacted stream;
   set `source_truncated=true` and `retention_truncated=false`. This boundary rule prevents a
   secret split at the source limit from leaking a prefix.
2. Otherwise require strict UTF-8: reject overlong forms, surrogates, values above U+10FFFF, and
   incomplete sequences. If validation fails, discard all source bytes and use the ASCII bytes
   `[INVALID_UTF8]\n`. No replacement-character decoder is used.
3. Convert CRLF and lone CR to LF. Then apply these categories in order to the whole decoded
   string. Within a category use leftmost-longest, non-overlapping matches; ties use ordinal byte
   order:
   1. exact nonempty values of the pinned child environment entries, ordered by descending UTF-8
      byte length, ASCII case-insensitive, replaced by ASCII `[ENV]`;
   2. ASCII case-insensitive credential assignments matching
      `(api[_-]?key|token|secret|password|authorization)[ \t]*[:=][ \t]*[^\s,;]+`, replaced
      in full by ASCII `[SECRET]`;
   3. Windows drive-absolute paths matching
      `[A-Za-z]:[\\/][^\r\n\t <>"|?*]+` and UNC paths matching
      `\\\\[^\\/\r\n\t <>"|?*]+[\\/][^\r\n\t <>"|?*]+`, replaced by ASCII
      `[PATH]`;
   4. each maximal run of C0 controls other than LF and TAB, plus DEL U+007F, replaced by ASCII
      `[CONTROL]`.
4. Encode the result as UTF-8. If it is at most 16384 bytes, retain it exactly and set
   `retention_truncated=false`. If it is longer, retain the longest prefix of at most 16362 bytes
   ending on a UTF-8 code-point boundary, append the 22 ASCII bytes
   `\n[REDACTED_TRUNCATED]\n`, and set `retention_truncated=true`.
5. `redacted_digest` is lowercase SHA-256 over exactly the final retained bytes.
   `redacted_byte_count` is exactly their byte length. At exactly 16384 source or retained bytes
   no truncation occurs; at 16385 the applicable rule above does.

Raw stderr is never persisted, hashed as an artifact, placed in a manifest, or returned in
diagnostics. Empty stderr has byte count zero and the SHA-256 of empty bytes.

Diagnostics contain only bounded identifier codes. They never contain raw stdout/stderr, paths,
arguments, environment values, exception text, or secrets.

## Evidence and replay

ATS retains canonical request bytes, the validated result envelope, verified executable digest,
profile bytes, and redacted stderr bytes. Replay identity is:

```text
(profile_digest, target_commit, build_id, executable_digest, request_digest)
```

The result semantic predicate binds that identity to the exact validated request. It requires
`identity.request_id == request.request_id`, `identity.request_digest == canonical_digest(request)`,
`identity.profile_digest == request.profile_digest`, `identity.target_id == request.target_id`,
`identity.target_commit == request.target.commit`, `identity.build_id == request.build.build_id`,
and `identity.executable_digest == request.executable.executable_digest`. A schema-valid result
that fails any one of these comparisons is invalid and cannot be mechanically evaluated or replayed
as evidence for that request.

Every artifact uses a relative manifest path, media type, byte count, and lowercase SHA-256.
Absolute paths and credentials stay outside evidence. Mechanical oracles may classify only
schema-valid and semantic-predicate-valid results. Models may propose scenario content but may not
select executables, budgets, process facts, evidence completeness, or findings.

## TASK-013 boundary

This release remains contract-only. It does not claim an adapter exists or that TCI has been
executed by ATS. Adding execution, network access, hardware authority, model authority, or oracle
judgment is a separately reviewed task and cannot be inferred from passing contract tests.
