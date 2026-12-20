# Portfolio Context

## Managed project

- Project ID: `adversarial-testing-system`
- Repository ID: `adversarial-testing-system`
- Managed checkout: `projects/adversarial-testing-system/main`
- Agent Canvas root: `/projects/adversarial-testing-system`
- Privacy: local/private; no Git remote is configured during M1 preparation.

The repository retains the independent history beginning with design baseline commit
`89428904f1b1672aac8a50c002673326c4b40232`.

## Development executors

`local-agent-canvas` binds the Strata profile and is recommended for cross-module architecture and
the deterministic campaign kernel. `local-agent-canvas-lfm` binds the private Tailscale LFM profile
and is recommended for closed schemas, evidence utilities, and independent regression packs.

Both executors edit isolated worktrees mounted by Agent Canvas on the 192 machine. LFM inference is
remote; shell, filesystem, test, collection, and verification execution remain on the Canvas host.
Each lane has capacity one.

The LFM host's internal cooling is operational. An external cooling pad is unavailable. LFM tasks
must run one at a time with no concurrent local inference workload. Reachability loss stops the
task for reconciliation. Existing temperature telemetry may be consulted before dispatch, but M1
preparation installs no monitor and changes no power or thermal setting.

## Repository relationships

ATS is independent from the public Teleoperation Command Interpolator repository. TCI supplies a
pinned future system-under-test profile; it is not vendored, modified, or executed during M1.

A later semantic-cache comparison will live in a separate repository and portfolio project. It may
consume a stable ATS adapter and exported fixtures, but cache behavior cannot affect ATS mechanical
results, evidence identity, or campaign state.

## M1 campaign governance

The semantic-review thread owns contract meaning and criterion review. The Workbench thread owns
schema-valid task packaging and lifecycle operation. Mark retains acceptance and integration at the
Wave A, Wave B, and M1 gates. Preparation creates no queue item, worktree, or Agent Canvas
conversation.
