# TCI Virtual-Time Adapter M3

## Scope

This adapter is the reviewed software-only process boundary for the public Teleoperation Command
Interpolator (TCI) virtual-time harness. It consumes a validated `tci-process-v1` request, launches
one locally selected executable once through the injected Windows isolation boundary, validates the
bridge child document, constructs the final host envelope, and atomically retains content-addressed
evidence. It does not discover an executable or accept a path from a case payload.

## Target profiles

Target identity is a closed set of exactly two compiled-in immutable profiles. A request selects
one profile by identifier and must then match that profile on every identity member; it can never
define, override, or merge one, and a document that mixes members of the two profiles fails closed.

| Profile id | Kind | Commit | Profile digest |
| --- | --- | --- | --- |
| `tci-virtual-time-v1.0.0` | Published release reproduction | `bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87` | `3fc9e38ce3610bdd6a67a787eccc61ef2cee1734e4b0ebf4b7908c84be985820` |
| `tci-virtual-time-v1.0.1-candidate` | Local candidate checkout, not a published release | `f1b804f43ee8ba5d0a1b9cee15ec3fa6e6b444d1` | `2cd390ef2564586aeceb88221333a79bcc138053738e236e7c946eec989b7e7b` |

The published profile keeps its own `config/tci/v1.0.0.json`, which stays byte-identical, and all
retained v1.0.0 campaign evidence remains valid and unmodified. The corrected candidate is a local
candidate identity recorded in `config/tci/v1.0.1-candidate.json`; it corrects only the
inclusive-minimum boundary, advances only the local package version, and is never described or
tagged as a published release. Profile, target commit, build id, executable digest, request digest,
result digest, launch spec, and adapter identity stay mutually bound for whichever profile ran.

Pinned source (published profile):

- repository: `https://github.com/mstracha/teleoperation-command-interpolator`
- release: `v1.0.0`
- commit: `bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87`
- build identity: `tci-1.0.0-msvc19.50-x64-release-observed`

## Offline build

Obtain and verify the pinned checkout separately. No build step in this directory fetches source,
uses `PATH`, invokes Git, or performs package discovery. In a Visual Studio x64 developer shell,
configure with explicit reviewed inputs:

```powershell
cmake -S native/tci_virtual_time_bridge -B build/tci-bridge `
  -G "NMake Makefiles" `
  -DCMAKE_BUILD_TYPE=Release `
  -DTARGET_PROFILE=tci-virtual-time-v1.0.0 `
  -DTCI_SOURCE_DIR=C:/reviewed/tci-v1.0.0 `
  -DTCI_SOURCE_COMMIT=bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87
cmake --build build/tci-bridge
```

`TARGET_PROFILE` has no default and accepts only the two reviewed identities. The candidate is
built the same way from its own clean checkout:

```powershell
cmake -S native/tci_virtual_time_bridge -B build/tci-bridge-candidate `
  -G "NMake Makefiles" `
  -DCMAKE_BUILD_TYPE=Release `
  -DTARGET_PROFILE=tci-virtual-time-v1.0.1-candidate `
  -DTCI_SOURCE_DIR=C:/reviewed/tci-v1.0.1-candidate `
  -DTCI_SOURCE_COMMIT=f1b804f43ee8ba5d0a1b9cee15ec3fa6e6b444d1
cmake --build build/tci-bridge-candidate
```

An unselected or unknown `TARGET_PROFILE`, or a `TCI_SOURCE_COMMIT` that is not the reviewed commit
for the selected profile, fails configure. The selected identity is compiled into the bridge, which
refuses any request naming a different profile or a foreign target commit before the harness runs,
so one binary can never attest to the other identity.

The bridge uses C++17, disables extensions, links the pinned static TCI library, and selects the
static MSVC runtime. `CMAKE_MSVC_RUNTIME_LIBRARY` is set before the pinned TCI subdirectory is
added, so the global policy governs the pinned static library and the bridge alike; the explicit
target property on the bridge is retained as a second check. Hash the exact built executable and
place that digest in the request and host-owned `LaunchSpec`; a mismatch is rejected before
execution. Retain the external checkout and build record outside this repository.

## Isolation prerequisites

The host must inject the TASK-014 Windows boundary and establish every condition before resume:

- direct launch with no shell or arguments;
- an absolute host-selected executable whose bytes match the request digest;
- child environment exactly `SYSTEMROOT`, then `WINDIR`;
- a fresh empty working directory and only the three standard-stream handles;
- a fresh zero-capability AppContainer with no loopback exemption;
- a Job Object with kill-on-close, active-process limit one, no breakaway, and assignment verified
  before resume;
- bounded stdin, stdout, stderr, elapsed time, and one launch with no retry;
- `ats-host-secrets-v1` redaction before stderr retention or hashing.

The host observes the AppContainer SID digest during the same launch it performs and returns it
inside the execution receipt. The target adapter never accepts an isolation attestation on its own
and never invents isolation facts from a request.

## Invocation and evidence

`TciTargetAdapter` is constructed with three host-owned capabilities: `ProcessExecutor`,
`LaunchSpec`, and an atomic `EvidenceSink`. A campaign case carries exactly one `tci_request`
object. Its scenario identifier must match the case identifier; the request identifier remains
independently bound in the validated result identity.

`ProcessExecutor.execute` returns exactly one immutable `ExecutionReceipt`, which binds the
`RetainedProcessResult` of that call to the `IsolationAttestation` the host observed for that same
execution. The receipt is the adapter's only source of process and isolation facts: it has no
construction parameter and no other channel through which isolation facts could be supplied, so an
unattached or arbitrary attestation cannot be paired with a retained result, and a returned value
that is not a receipt is rejected before any evidence is retained. The final envelope is built from
the receipt alone, and the receipt's isolation facts are carried into the validated envelope
unchanged.

On a completed zero-exit process, the host:

1. strictly parses the bounded child stdout;
2. requires the closed `tci-vt-child/1` run/evidence document;
3. binds request, target, profile, build, executable, stdout, stderr, and isolation identities;
4. validates the final `tci-process-v1` result envelope;
5. requires complete retained telemetry;
6. atomically retains canonical `tci-result.json` and redacted `stderr.redacted` beneath the
   campaign namespace; and
7. returns only those content digests, confined relative paths, and bounded resource use.

Malformed requests, identity mismatches, abnormal process dispositions, malformed child output,
incomplete telemetry, invalid final envelopes, and retention failures do not produce a
`TargetReport`. Diagnostics are stable bounded codes; raw exception text and raw stderr are not
evidence.

Portable verification uses deterministic process and retention doubles:

```powershell
python -m pytest tests/tci/test_process_adapter.py tests/tci/test_target_adapter.py -q -p no:cacheprovider
python -m pytest tests -q -p no:cacheprovider
```

Native source/build inspection is additional evidence when the pinned checkout and supported MSVC
toolchain are present. A pre-existing executable is not required for portable verification.

## Corpus baselines

Two versioned corpora exist under `catalogs/tci/`. Corpus v1
(`virtual-time-corpus.v1.json`, corpus id `tci-virtual-time-corpus-v1`, version `1.0`,
eleven scenarios) is frozen evidence: it loads and validates byte-for-byte exactly as
committed, and it is never rewritten, including its stale "ten-case" builder description.
Corpus v2 (`virtual-time-corpus.v2.json`, corpus id `tci-virtual-time-corpus-v2`, version
`2.0`) is the current deterministic baseline. It carries exactly eleven ordered scenarios,
its own `virtual-time-corpus.v2.manifest.json` with lowercase SHA-256 corpus, contract, and
per-scenario bindings, and regenerating it twice from the frozen inputs produces
byte-identical bytes.

### V1 failure disposition

The first native characterization bound ATS commit
`755ac558a36d77201b3b2a00c4edbcc5d9637ed2`, TCI commit
`bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87`, and bridge SHA-256
`221be637cffb36e5643328672dcc8947844273b722d822a8ef21c72cf950733e`. It completed 33/33
launches (eleven scenarios, three repetitions each) with exit code zero, empty stderr, and
byte-identical results per scenario. That run is retained immutable negative and
characterization evidence; it is not authority to modify the target.

The characterization exposed two distinct issues:

1. A target contract discrepancy (candidate only). The pinned TCI design admits a command
   interval that is "not below" the configured minimum, while the pinned v1.0.0
   implementation rejects `sender_interval <= minimum_interval`. At exactly 10,000,000 ns
   the observed sequence is accepted/rejected/accepted/rejected; at 10,000,001 ns all four
   inputs are accepted. Corpus v2 keeps the inclusive exact-minimum expectation so this
   stays one explicit target candidate rather than being redefined around the
   implementation.
2. A confirmed ATS corpus defect. V1 normal motion changes joint positions over roughly
   10 ms intervals, which can exceed the configured velocity limits by a large factor; the
   +1 ns isolation probe accepts every command and then deterministically faults
   `trajectory_velocity_limit_exceeded`. The v1 builder text also says ten cases while
   emitting eleven. The ten raw v1 mismatches are not ten target defects and were not
   promoted as such.

### Characterization-002 disposition

Characterization 002 ran the compiled pinned bridge over the revision-3 v2 baseline: eleven
scenarios, three repetitions each, 33/33 launches with zero retries, zero harness errors, empty
stderr, and deterministic output for every scenario. It produced three passes and eight
expectation mismatches. Those eight mismatches are corpus defects in the revision-3 construction,
not eight target findings, and they were dispositioned as follows:

1. Short interpolation horizons. Four constant-position commands exhaust the interpolation horizon
   immediately, five exhaust it by 40 ms, and six by 60 ms, so a `running` expectation ended its
   controller window after the target had run out of future commands. Direct probes showed eight
   commands at 20 ms spacing remain running through 60 ms.
2. Boundary-adjacent resume. The rejection scenarios resumed at exactly 10,000,000 ns. Pinned
   v1.0.0 rejects equality, so every later command alternated between accepted and
   `rejected_interval_too_small` and the retention the terminal state depended on never existed.
   Resume after the one intentional rejection at the ordinary 20,000,000 ns spacing.
3. A repeated excessive gap. The excessive-gap case kept sending commands after a rejected
   100,000,001 ns gap. Because the implementation compares against the last accepted sender time,
   each tail command repeated the same gap. The scenario now uses exactly two commands, so it
   contains one accepted input and one `rejected_excessive_sender_gap` and then terminates faulted.
4. Watchdog cases that passed for the wrong reason. They would have passed merely because the
   interpolation buffer emptied. Direct probes showed seven commands at the inclusive 100,000,000 ns
   sender interval remain running at 140 ms, enter holding at 150 ms, and fault `receive_timeout`
   at 500 ms without filling the 16-command buffer. The spans are 151 ms and 501 ms so neither
   expectation rests on an equality.
5. The exact-minimum case. It stays an inclusive contract expectation rather than being rewritten
   around the pinned defect: nine commands at exactly 10,000,000 ns with a 20 ms controller window.
   Under the contract all nine are accepted and the state is running; pinned v1.0.0 alternates
   rejection but still retains five commands and reaches running, which isolates the mismatch to
   the ordered ingress result sequence.

### Revision-4 isolation rules

Revision 4 is retained as a clean executor failure: it inspected metadata and canonical main,
tested an unchanged worktree, and produced no allowed product output. Its isolation rules are part
of this baseline:

- the five TASK-015 output paths are the complete output contract, and corpus v1, the integrated
  revision-3 implementation, both native characterization packets, the pinned TCI checkout, and
  the native bridge stay immutable evidence;
- a scenario isolates exactly one property: one intentional ingress deviation, non-boundary
  spacing on resume, and enough retained commands and interpolation horizon for its expected
  state;
- a watchdog expectation may not be satisfiable by buffer exhaustion, so the sender horizon must
  extend beyond the controller window and the buffer must stay unfilled;
- a contract boundary is never redefined around the pinned implementation: the exact-minimum
  inclusive expectation stays, and the pinned equality behaviour stays a candidate;
- no bridge launch, network, model, real-time, thread, ROS2, robot, hardware, publication, or
  finding-acceptance capability inside the agent task.

### V2 purpose

V2 is a repaired, versioned baseline. Every non-trajectory scenario uses constant joint
positions so trajectory feasibility cannot mask the property under test, and a
deterministic feasibility preflight in `corpus.py` rejects any retained quintic segment
whose analytic peak velocity, acceleration, or jerk exceeds the configured limits (an
average-velocity check alone is insufficient). Every final-state expectation is reachable:
retained-command counts are derived from the expected ingress results, and the four-command
startup buffer requirement is validated, so no four-command scenario with a rejected command
expects `running`. The preflight also models startup retention against the interpolation
horizon: for any expected `running` state the controller window must end strictly before the
horizon the retained commands supply, and a watchdog scenario must keep the sender horizon
beyond the controller window with fewer than sixteen retained commands, so holding and faulting
cannot be attributed to an emptied interpolation buffer. The eleven ordered v2 scenario ids, the
declared count, the manifest
count, and the generated count are bound by tests, and all required property families
(normal completion, below/equal/above minimum interval, duplicate and out-of-order sender
time, out-of-range position, excessive sender gap, holding boundary, receive timeout,
controller-tick ceiling, telemetry accounting, terminal reconciliation, and deterministic
replay) are covered with unique identifiers.

The v2 construction constraints are exact. Normal completion uses eight constant-position
commands at 20 ms spacing over a 60 ms span. The exact minimum uses nine commands at exactly the
configured minimum over a 20 ms span and expects every command accepted and a final state of
running. One above the minimum uses eight commands at minimum plus 1 ns over 20 ms. Below
minimum, duplicate, out-of-order, and out-of-range position each use six commands with exactly
one rejection injected at index 1, then resume at 20 ms from the original sender epoch over a
20 ms span, retaining five commands and ending running. The excessive gap uses two commands only,
at the sender epoch and at the derived maximum plus 1 ns, expecting accepted,
rejected-excessive-gap, and a terminal excessive-gap fault. Holding and receive timeout each use
seven commands at the derived inclusive maximum sender interval over 151 ms and 501 ms
respectively. The tick ceiling remains the bounded pre-loop case with no delivered input
telemetry.

### Candidate-only minimum-boundary discrepancy

`TCI-CANDIDATE-MINIMUM-INTERVAL-INCLUSIVE` remains a candidate
`target_contract_implementation_discrepancy` with status `candidate`. It is not an accepted
target finding. No raw mismatch from any characterization run is an accepted finding;
acceptance requires independent semantic review and coordinator integration.

### Post-integration native characterization gate

After coordinator integration of the v2 baseline, a fresh coordinator-owned native
characterization runs the compiled bridge over all eleven v2 scenarios three times each
(33 launches) with zero retry, retaining a fresh immutable plan, result, and boundary-probe
evidence. The gate is exactly 33/33 harness-clean deterministic launches, ten scenarios whose
expectations match exactly, and one exact-minimum candidate mismatch whose run outcome, final
state, and fault reason still match and whose only difference is the ordered ingress result
sequence. Any additional mismatch, any harness error, any retry, or any non-deterministic repeat
fails the gate; a remaining mismatch is only an independently reviewable target contract
candidate.

Direct native characterization through the compiled bridge does not establish the
production AppContainer/Job Object receipt described under "Isolation prerequisites" — that
receipt is observed only by the host during a production `TciTargetAdapter` launch — and it
does not accept a finding.

## Non-claims

This adapter does not authorize or claim real-time TCI, threads, ROS2, a robot, hardware, network
access, model-generated execution authority, formal proof, certification, universal defect
detection, publication, or finding acceptance. A validated envelope proves only that one bounded
software-only run was retained consistently under the stated identities and isolation evidence.
