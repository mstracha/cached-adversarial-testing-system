# Model-Free M1 Campaign

This fixture composes the ATS Core schemas, deterministic campaign kernel,
append-only evidence store, fake target, and mechanical oracle. It performs no
model calls, network access, subprocess execution, live target access, or
hardware I/O.

From the repository root, run the fixture with an explicit evidence directory:

```powershell
$env:PYTHONPATH = "src"
python -m adversarial_testing run `
  --campaign examples/model-free/campaign.json `
  --run-id campaign-model-free-m1 `
  --evidence-root .local/model-free-evidence
```

Replay the retained evidence without executing the target again:

```powershell
$env:PYTHONPATH = "src"
python -m adversarial_testing replay `
  --run-id campaign-model-free-m1 `
  --evidence-root .local/model-free-evidence
```

Use a fresh evidence root for each run. The store is append-only and refuses to
overwrite or reuse an existing terminal campaign.
