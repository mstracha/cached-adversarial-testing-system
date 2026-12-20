# M1 Release Evidence

## Baseline

- Date: 2026-11-30
- Canonical pre-release commit: `b9b53e8`
- Python: 3.12.14 from the managed project `.venv`
- Campaign: `examples/model-free/campaign.json`
- Run ID: `campaign-model-free-m1`

## Golden demonstration

Two executions used distinct fresh evidence roots outside the canonical checkout. Each execution and replay returned exit code zero and produced:

```text
disposition=completed
stop_reason=work_complete
cases=4+0/4
pass=1
violation=1
insufficient_evidence=1
records=13
semantic_digest=837a8a9c50b51e1611ba1e12ceadc12c8c8a485956f3e916b26a580eeaf42e50
```

The identical semantic digest across both fresh runs and both replays demonstrates the accepted fixture's deterministic semantic output. Evidence root names are deliberately omitted because absolute local paths are not release identity.

## Adversarial demonstrations

- Truncating one copied retained record caused replay to fail closed with exit code `6` and a manifest-length mismatch.
- Replacing one attack-case payload with a non-pair value caused validation exit code `3` and retained zero evidence files.
- Reducing the step budget to two produced `budget_exhausted` / `step_budget`, skipped two cases, and returned non-success exit code `4` from both run and replay. Both reported semantic digest `1fa3774de5890f01ce8743cbbd2f760865624c91c5701b23789d92c043d3b9d1`.

## Release checks

- Full suite: `729 passed`, `13 skipped` because this Windows process lacks symlink-creation privilege.
- Ruff: clean across the repository.
- Strict mypy: clean across all 18 source files.
- Git diff hygiene: clean.
- `uv.lock`: parsed successfully; its root package name and `0.1.0` version match `pyproject.toml`, and it contains 32 packages. A native `uv lock --check` could not run because `uv` is not exposed on this PowerShell session's `PATH`; the committed CI workflow performs the authoritative native check before any remote release.
- Repository scan: no credential-shaped value was found. One preserved historical TASK-002 seed record contains a local worktree path, and one security test contains a deliberately synthetic private-key path. The local tag is acceptable, but publication must use an explicitly reviewed history-preserving or sanitized-export strategy.

The audit also exposed and corrected small repository-wide lint and typing debt in replay, adapter protocols, oracle iteration typing, CLI formatting, and tests. No campaign behavior or authority boundary changed.

## Claim boundary

This evidence supports only the local model-free fake-target vertical slice described in `MODEL_FREE_ACCEPTANCE.md`. It is not evidence about TCI, a model provider, a network target, a robot, or hardware safety.
