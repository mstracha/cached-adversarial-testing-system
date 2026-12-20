# M2 Model Evaluation

TASK-009 establishes a deterministic evaluation boundary for advisory scenario proposals and
finding critiques. It does not call a model, execute a campaign, classify an oracle result, accept a
finding, or alter human-review state.

## Corpus boundary

The frozen corpus uses three mechanism-separated split files and a manifest that binds each split's
canonical digest, case count, and sorted mechanism digest inventory. Every case is closed and
bounded. Case identity, canonical semantic identity, and defect mechanism may occur in only one
split.

`load_training_corpus()` reads train and development labels only. It does not open `test.json`.
The explicit `load_evaluation_corpus()` API is the sole path that reads held-out test labels. This
keeps optimization code from receiving the evaluation answers through the training-facing API.

## Deterministic scoring

`score_split()` requires exactly one typed prediction for every frozen case. Duplicate, missing,
unknown, or proposal-mismatched predictions fail closed. Useful yield and seeded-defect coverage
require the exact retained evidence set, so missing or unrelated evidence cannot improve a score.
Metrics are retained as integer numerator/denominator pairs rather than floating-point summaries.
Every score record binds both the corpus-manifest digest and split digest and has canonical JSON
identity.

The five reported measures are proposal usefulness yield, seeded-defect mechanism coverage, false
proposal burden, critic calibration, and requested human-review burden. They are measurements only;
the API has no campaign, oracle, finding, tool, executor, network, cache, or acceptance authority.
