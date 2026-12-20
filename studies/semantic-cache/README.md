# Semantic Cache Study

This directory contains the sanitized, repository-owned evidence and deterministic
analysis path for the final M4g three-arm qualification. It does not contain an
API credential, provider response text, machine-local authorization, private
path, or a command that silently initiates paid provider calls.

## Published result

The final report is [`results/M4G_TRACE_COMPATIBLE_RESULT_2026-12-15.md`](results/M4G_TRACE_COMPATIBLE_RESULT_2026-12-15.md).
The cache-specific product design is
[`docs/design/CachedATSArchitecture.md`](../../docs/design/CachedATSArchitecture.md).

## Verify the retained evidence

From the cached ATS repository root with Python 3.12:

```powershell
$ErrorActionPreference = 'Stop'
$study = "studies\semantic-cache"
# Set $Python to an approved Python 3.12 executable when the checkout has no
# prepared local environment. The retained analyzer uses only its packaged source.
$python = if ($Python) {
    (Get-Item -LiteralPath $Python -ErrorAction Stop).FullName
} else {
    (Get-Item -LiteralPath ".\.venv\Scripts\python.exe" -ErrorAction Stop).FullName
}
$version = @(& $python --version)
if ($LASTEXITCODE -ne 0 -or ($version -join '') -notmatch '^Python 3\.12\.') {
    throw 'The retained analyzer requires Python 3.12.'
}
$output = Join-Path $env:TEMP ("m4g-reanalysis-" + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($output)
$analysis = Join-Path $output "m4g-analysis.json"
$rendered = Join-Path $output "m4g-results.md"
$env:PYTHONPATH = "$PWD\$study\reproduction\src"

& $python "$study\reproduction\tools\analyze_m4b_study.py" `
  --evidence-jsonl "$study\evidence\evidence.jsonl" `
  --corpus "$study\evidence\heldout-corpus.json" `
  --plan-digest 89925dbcb97be89054111428e818784d1304f0840586ca3816e81d64f19a4de0 `
  --output $analysis
if ($LASTEXITCODE -ne 0) { throw 'M4g analysis failed.' }

& $python "$study\reproduction\tools\render_m4b_results.py" `
  --analysis $analysis `
  --output $rendered
if ($LASTEXITCODE -ne 0) { throw 'M4g rendering failed.' }

Get-FileHash $analysis -Algorithm SHA256
"Retained outputs: $output"
Remove-Item Env:\PYTHONPATH
```

The report digest inside the canonical analysis must be
`a760ec4acc9e8744d90e985d180d054dc015d70a913f46f019de1a71678c359e`.
The generated Markdown must report promotion of both exact and gated semantic
policies. The report digest is an internal canonical field; it is distinct from
the output file's byte SHA-256 printed by the command.

## Evidence files

The package retains the frozen corpus and plan, canonical 792-trial JSONL stream,
terminal manifest, canonical analysis, provider and embedding identities,
preregistration, qualification receipt, study contract, cost report, and SHA-256
inventory. Raw provider text is not required to recompute the published metrics
and is not included.

## Repeat the live study

Exact numerical verification uses the retained evidence above. A new live
replication requires an explicitly supplied provider credential, fresh isolated
stores, newly generated host authorization, and a separate human decision to
spend funds. Live results may differ in latency, output length, and price. They
must be published as a new study identity rather than written over this evidence.

## Claim boundary

M4g replayed retained deterministic campaign facts and launched TCI zero times.
The measured savings apply only to optional advisory-model work. The cache cannot
replace target execution, telemetry, mechanical oracles, evidence, campaign
state, safety classification, finding acceptance, or human decisions.
