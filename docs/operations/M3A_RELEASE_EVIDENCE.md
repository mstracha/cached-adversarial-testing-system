# M3a Release Evidence

## Baseline

- Date: 2026-12-05
- Canonical integration commit: `c5ecec05bc862201d3ccffe82a299d054b28ab1c`
- Boundary: local software-only virtual time
- TCI candidate commit: `f1b804f43ee8ba5d0a1b9cee15ec3fa6e6b444d1`
- Candidate bridge SHA-256: `30f43620164df633e98d3815b15968d9e237179b79adba81c1a90654b570b35f`

## Characterization and correction

The first native characterization ran 11 scenarios three times each. All 33 executions exited cleanly and every scenario was byte-deterministic. Ten frozen expectations mismatched because the corpus placed nominal motion at the exact minimum-message interval and also exceeded trajectory feasibility in cases intended to test other properties.

A controlled below/equal/above probe isolated one TCI contract discrepancy: the published design described the configured minimum interval as inclusive, while the implementation rejected equality. The original evidence was retained. TCI and the ATS corpus were corrected through separate versioned changes.

## Candidate production qualification

The corrected candidate corpus ran 11 scenarios three times each through the Windows production host:

```json
{"clean_production_launches":33,"deterministic_scenarios":11,"exact_expectation_passes":11,"harness_errors":0,"nonempty_sandboxes":0,"residual_processes":0,"residual_profiles":0,"retries":0,"status":"passed","stderr_nonempty":0}
```

This established deterministic candidate-profile execution and cleanup for the registered corpus. It did not establish broad adversarial coverage or real-time behavior.

## Admitted orchestration canary

TASK-017 revision 2 was integrated at `c5ecec05bc862201d3ccffe82a299d054b28ab1c`. Canonical post-integration verification reported 1,714 passing tests and 17 expected Windows symlink-privilege skips. Ruff and strict typing for the new source boundary passed.

The retained canary then bound one canonical selection to an immutable admission record, unchanged `AttackCase`, pre-call LangGraph checkpoint, campaign result, replay state, host receipt, executable identity, and cleanup evidence. It performed exactly one production-host launch and no retry:

```json
{"exit_code":0,"nonempty_sandboxes":0,"production_launches":1,"replay_identical":true,"residual_processes":0,"residual_profiles":0,"retries":0,"schema_valid_result":true,"status":"passed","stderr_empty":true}
```

- Evidence manifest SHA-256: `ae1233ea2e5648273b247a9edde127a7e43e8e102bf242fb74671dd19262683e`
- Admission record digest: `08efa17df1f65a12af7f535640728cb7b666fc803141fa8575a4d3b1b9dec737`
- Campaign result digest: `4d954d73d0316d1aa579c6e831cbc94d590c0be6f893ef719d69606b7d1196da`
- Replay digest: `6769a2546bb332a41edb5a57cd99ee94c15cb1288cf48caf62ed67b9ef9a0c71`

One earlier preflight stopped before production execution because the coordinator runner applied the outer adapter-envelope validator to the bridge child document. That failed preflight was retained separately, the validator binding was corrected, and it is not counted as a production attempt.

## Claim boundary

This evidence supports one local candidate-profile path through registered admission, durable approval and campaign checkpoints, constrained Windows execution, schema validation, deterministic replay, and cleanup. It is not evidence of broad model-quality improvement, broad adversarial coverage, semantic-cache value, real-time or thread behavior, ROS2, robot or hardware safety, publication, certification, or universal correctness.
