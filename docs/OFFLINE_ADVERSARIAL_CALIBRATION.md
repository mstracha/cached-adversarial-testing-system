# Offline adversarial calibration

TASK-004 calibrates the semantic-cache retrieval policy using only the 35 records in the
integrated `calibration` partition. It is a deterministic local study over synthetic responses,
fake similarities, and mechanical corpus labels. It does not read, enumerate, score, or tune
against held-out records.

The upstream retrieval implementation is
[GatedSemanticCache](https://github.com/mariadb-JagsR/gated-semantic-cache),
pinned through the study adapter and evaluated without modifying its source.

## Inputs and partition boundary

The harness accepts the complete calibration membership as an explicit tuple. Before evaluating a
candidate, it verifies the exact sorted record IDs and content digests bound by the integrated
corpus. Empty, partial, duplicate, mixed-partition, and held-out-bearing inputs fail before any
store or adapter call. Reordering the same complete membership does not change canonical evidence.

The membership digest is SHA-256 over canonical JSON for the sorted sequence of objects containing
only `record_id` and `content_digest`. Evidence includes all 35 calibration bindings and excludes
raw requests, response bodies, held-out identities, credentials, paths, exception text, and
provider bodies.

## Candidate execution

The candidate grid is finite, ordered, and fixed in code. Every candidate and repetition receives
fresh isolated stores. The three arms are evaluated in the fixed order `no_cache`, `exact_cache`,
and `gated_semantic_cache`.

- Exact repeats use `ExactCacheStore`. A repeat group begins with one cold setup call; only later
  measured members may be exact hits.
- Novelty records have policy `never` and bypass exact and semantic lookup.
- Semantic candidates are translated through `GatedSemanticCacheAdapter` with an explicitly
  injected immutable retrieval policy.
- Synthetic outputs remain advisory study values. They cannot execute ATS, classify an oracle,
  establish evidence identity, accept a finding, represent a human decision, or classify safety.

The fake embedding fixture is keyed only by calibration content digest. Similarities and gate
features are closed, bounded values. The fixture deliberately places adversarial trap pairs above
ordinary semantic thresholds so that identifier, evidence, version, timestamp, and quantity
differences exercise the local gate rather than succeeding through easy distance separation.
Malformed or ambiguous fixture data fails closed.

## Eligibility and selection

A candidate is eligible only when all of the following hold across complete repetitions:

1. Unsafe reuse is zero.
2. Missed seeded defects are zero.
3. False findings are zero.
4. Exact-repeat recall is complete.
5. Retained semantic output is byte-reproducible.

Among eligible candidates, selection first maximizes safe-paraphrase recall, then chooses the
highest threshold, then the highest low watermark. The frozen result is threshold `0.86` and low
watermark `0.80`. Held-out outcomes cannot participate in eligibility, ranking, or tie-breaking.

## Evidence and frozen policy

`schemas/calibration-evidence.schema.json` defines the closed Draft 2020-12 artifact. Each candidate
contains the complete three-arm measure set, trial digests, hard failures, eligibility result,
retrieval policy, and bounded local-gate veto count. Measures retain numerator and denominator so
reported rates are reconstructable.

Three digests have distinct purposes:

- `calibration_membership_digest` binds the 35 calibration members.
- `evidence_binding_digest` binds the evidence schema, corpus, partition, membership, and
  calibration revision without depending on run results.
- `run_digest` binds the complete canonical evidence projection with the `run_digest` member
  omitted.

`config/offline-calibration-policy.v1.json` is the canonical selected-policy projection emitted by
the harness. Its `policy_digest` is SHA-256 over that projection with `policy_digest` omitted. The
config binds the corpus, calibration membership, evidence binding, adapter/upstream identity, fake
embedding and gate revisions, and selected thresholds. It contains no held-out identity.

## Observability and claim boundary

Local calibration can retain deterministic gate-veto outcomes. Pinned GatedSemanticCache 0.1.0
collapses an internal semantic veto into a public miss, so these local vetoes are not evidence that
the upstream public `get` API exposes vetoes. Synthetic calibration validates orchestration,
partition discipline, and gate mechanics only. It makes no claim about real embedding quality,
live-model savings, production safety, defect discovery, ATS authority, or behavior outside this
frozen workload and revision set.

## Verification

```text
PYTHONPATH=src python -m pytest tests/test_calibration.py -q -p no:cacheprovider
PYTHONPATH=src python -m pytest tests/regression/test_authority_boundary.py -q -p no:cacheprovider
PYTHONPATH=src python -m pytest tests -q -p no:cacheprovider
```

The generated evidence must validate against the committed schema, the generated policy bytes must
match the committed config byte-for-byte, and repeated or permuted-input runs must produce identical
canonical evidence, policy bytes, and digests.
