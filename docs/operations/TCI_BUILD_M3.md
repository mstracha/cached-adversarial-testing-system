# TCI v1.0.0 Build Evidence and Reproduction Guide

## Purpose and limits

This records what was observed while building the pinned Teleoperation Command Interpolator target
for the TASK-013 virtual-time process contract, and how to reproduce those observations. It is
build evidence, not a build capability: TASK-013 built nothing as part of delivery, launches
nothing, and modifies no TCI source. No ATS component reads this file at runtime, and no claim in
the contract depends on a build succeeding.

The contract boundary itself is `docs/contracts/tci-process-v1.md`. The executable identity that
boundary demands is an exact SHA-256 of the built binary; this guide explains where such a digest
comes from and why it is not yet asserted in the profile.

## Pinned source

| Field | Value |
| --- | --- |
| Repository | `https://github.com/mstracha/teleoperation-command-interpolator` |
| Release | `v1.0.0` |
| Commit | `bb3f6e83f5fa74fa743cfc0ea526429bc9d37d87` |
| License | MIT |
| Language standard | C++17, `CXX_EXTENSIONS OFF` |
| Upstream CTest suites | 10 (`BUILD_TESTING=ON`) |
| Source modification | none |

Obtain the source by checking out the full commit, never a branch or tag name, and verify the
checkout digest before and after building. The upstream repository owns its license and
documentation; ATS stores no copy of TCI source.

## Verified Windows baseline

The baseline recorded in the target profile is the verified Windows configuration:

| Field | Value |
| --- | --- |
| Compiler | MSVC 19.50.35720.0, x64 |
| Configuration | Release |
| Upstream CTest result | 10 passed, 0 failed |
| Source modification | none |

This is the configuration the contract treats as the reference build identity. It is a statement
about that machine and toolset, observed once, and it is what `build.compiler_id`,
`build.platform_id`, `build.build_mode`, `build.expected_ctest_suites`, and
`build.observed_ctest_suites_passed` in `config/tci/v1.0.0.json` record.

## Sandbox-compatible local build

A sandbox-compatible local build was used to confirm the pinned source configures, compiles, and
passes its own test suites without modification, using the tooling available in that environment:

| Field | Value |
| --- | --- |
| Environment | Visual Studio 2026 x64 developer environment (`vcvars64`) |
| Generator | `NMake Makefiles` |
| Configuration | Release |
| Debug information | embedded (`/Z7`) |
| Warning level | upstream `/W4 /permissive-`, unchanged |
| Build testing | `BUILD_TESTING=ON` |
| Source modification | none |

Illustrative sequence, from a clean checkout of the pinned commit inside a `vcvars64` shell:

    cmake -S . -B build -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release ^
      -DCMAKE_CXX_FLAGS_RELEASE="/Od /Ob2 /Oi /Ot /Oy /GT /GL /Z7 /DNDEBUG" ^
      -DBUILD_TESTING=ON
    cmake --build build
    ctest --test-dir build --output-on-failure

Notes on what was and was not changed:

- `/Z7` (embedded debug information) replaced the default separate-program-database flag so the
  build needed no writable PDB path. It changes debug information layout only.
- `CMAKE_BUILD_TYPE=Release` with the Release flag set above reproduces upstream Release
  optimization. No optimization flag was weakened.
- Upstream warning flags, the C++17 requirement, `CXX_EXTENSIONS OFF`, and every target definition
  were left exactly as pinned.
- No TCI file was edited, generated, vendored, or patched.

The upstream `CMakePresets.json` at this commit declares a single `msvc-release` preset that uses
the `Visual Studio 18 2026` generator with `BUILD_TESTING=ON`. The `NMake Makefiles` form above is
the sandbox-compatible equivalent used for the local observation; both are Release, both enable the
same ten test suites, and neither alters source.

## Upstream test expectation

The pinned `CMakeLists.txt` registers exactly ten CTest suites, and the profile records that count
as a const so a build that silently drops a suite cannot be described as the reference build:

1. `InterpolatorStateMachineTests`
2. `CommandInterpolatorTests`
3. `ShutdownCoordinatorTests`
4. `QuinticSegmentTests`
5. `JointTrajectorySegmentTests`
6. `CommandDerivativeEstimatorTests`
7. `QuinticValidatorTests`
8. `VirtualTimeHarnessTests`
9. `RealTimeHarnessTests`
10. `RunReportWriterTests`

`VirtualTimeHarnessTests` is the suite that exercises the deterministic event loop the contract
models. `RealTimeHarnessTests` exercises the real-thread harness, which ATS does not use and the
contract does not expose.

## Executable digest status

The contract identifies the launch target by exact SHA-256 of the executable bytes, and the request
schema requires a full lowercase 64-hex digest there. The profile deliberately records
`executable.executable_digest: null` with
`executable.digest_status: "pending_build_record"`, because:

- the pinned CMake build produces a static library plus test and tool executables, none of which is
  yet a designated ATS virtual-time entry point;
- designating an entry point and hashing it is a build-record act that must be reviewed on its own;
- asserting a digest before that record exists would let a request claim an identity that nothing
  has verified.

A later approved task must produce the build record, hash the exact bytes, and update the profile
under human review. Until then, every request that names a digest is bound to a digest that the
launcher must re-verify byte-for-byte before creating a process, and a mismatch is refused without
retry.

## Reproduction checklist

1. Check out the full pinned commit and confirm the commit id matches exactly.
2. Confirm no file differs from the checkout before building and none is added afterwards.
3. Configure Release with `BUILD_TESTING=ON`, using either the upstream preset or the
   sandbox-compatible `NMake Makefiles` form above.
4. Build and run all ten CTest suites; record the pass count, not a percentage.
5. Record compiler id/version, platform, generator, configuration, and debug-information mode
   exactly as observed.
6. Hash the bytes of the designated entry point, if one has been designated, and open a reviewed
   profile change. Do not edit a digest into a request or fixture.
7. Store the build record outside the repository as reviewed evidence; keep only the observed
   identity fields in the profile.

## Adapter isolation prerequisites

Before a future adapter may launch the designated entry point, its build record must demonstrate
the process boundary frozen in the contract:

- direct launch with no shell, argument vector, or path discovery;
- child environment restricted to the ordered allowlist `SYSTEMROOT`, `WINDIR`;
- a newly created empty working directory;
- no inherited handles except adapter-created stdin, stdout, and stderr;
- a Windows Job Object with kill-on-close, active-process limit one, no breakaway flags, and child
  assignment verified before resume;
- a fresh zero-capability AppContainer with no loopback exemption, established through the
  documented Windows APIs before launch; failure to establish or attest network denial is launch
  failure;
- deterministic `ats-host-secrets-v1` stderr redaction before retention, hashing, or byte
  counting.

The stderr digest covers the final retained redacted bytes, not raw child output. The adapter must
implement the strict UTF-8, ordered matching, fixed replacement, source-limit, UTF-8-boundary
truncation, digest, and byte-count algorithm in the contract exactly. Raw stderr must never be
retained as a build artifact. The build record must also bind the exact target commit, build id,
profile digest, and executable digest. These prerequisites document future implementation
requirements; TASK-013 still performs no execution.

## Non-claims

This guide does not claim the target builds on any other compiler, generator, or operating system.
It does not claim the ATS adapter exists, that a process has been launched, or that any TCI result
has been observed. It grants no execution authority: launching anything requires the separately
approved adapter task and the human gates in `docs/contracts/tci-process-v1.md`.
