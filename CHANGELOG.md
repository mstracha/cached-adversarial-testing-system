# Changelog

## v1.0.0 - 2026-12-15

First public cached distribution candidate:

- preserves the vanilla ATS authority boundary and disabled-by-default policy;
- adds deterministic exact reuse and a verified, opt-in
  [GatedSemanticCache](https://github.com/mariadb-JagsR/gated-semantic-cache) `0.1.0`
  composition pinned to commit `06a8dc22358ab3aef35dbe41af18f6dac1890477`;
- packages upstream MIT attribution and a content-bound wheel/source manifest;
- publishes the sanitized, reproducible 792-trial M4g study package;
- reports 45.45% fewer provider calls and 45.50% fewer measured provider tokens
  relative to no cache on the pinned workload, with 24/24 seeded defects preserved
  and zero observed unsafe reuse;
- adopts GPL-3.0-only with alternative commercial licensing available from
  <https://www.mark-strachan.com>.

Release limitations:

- The positive v3 and M4g results are workload-, provider-, model-, embedding-,
  policy-, and identity-specific; they do not establish universal semantic
  equivalence or statistically significant latency improvement.
- M4g replayed retained source facts and launched TCI zero times. Its call,
  token, latency, and throughput measurements apply only to optional advisory
  model work.
- The earlier M4b study remains a retained non-promotion result: exact reuse
  saved calls and tokens, while semantic reuse admitted 0/48 eligible safe
  paraphrases and added no benefit.
- Gated semantic mode is disabled by default and requires the separately
  verified GatedSemanticCache wheelhouse and ATS-owned admission checks.

## v0.3.0 - 2026-12-05

Local M3a checkpoint:

- added typed, bounded, non-authoritative model proposal and critique contracts;
- added durable LangGraph checkpoints, explicit interruption semantics, and at-most-once campaign invocation;
- integrated bounded DSPy 3.5 optimization and held-out evaluation behind an injected local-model boundary;
- added pinned TCI virtual-time contracts, candidate corpus, mechanical expectations, and immutable registered admission;
- added a constrained Windows production host with executable identity, zero-capability AppContainer execution, Job Object limits, bounded streams, and verified cleanup;
- characterized TCI v1.0.0, isolated an inclusive minimum-message-interval contract discrepancy, and retained the original evidence;
- qualified the corrected candidate with 33 clean isolated launches across 11 scenarios;
- passed one retained M3a canary through admission, durable orchestration, production execution, replay, and cleanup.

This release makes no claim about broad model-quality improvement, broad adversarial coverage, semantic-cache value, real-time or thread behavior, ROS2, robots, hardware safety, publication, certification, or universal correctness.

## v0.1.0 - 2026-11-30

Initial local model-free foundation:

- six closed ATS Core schemas with deterministic canonical validation;
- bounded deterministic campaign scheduling and execution;
- in-process fake target and mechanical oracle adapters;
- append-only evidence retention, integrity checks, and deterministic replay;
- validated model-free `run` and `replay` command-line operations;
- independent determinism, budget, tamper, path-confinement, and isolation regressions;
- field guide, release evidence, and locked cross-platform CI definition.

This release makes no claim about model assistance, LangGraph, DSPy, semantic caching, TCI execution, network targets, robots, or hardware safety.
