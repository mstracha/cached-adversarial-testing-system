# Cached ATS Variant

## Repository identity

This repository is a history-preserving product fork of the vanilla
`adversarial-testing-system` repository.

- Vanilla baseline commit:
  `962266ec178c73e4026e9f665a47ac27acfa0b31`
- Cached distribution name: `cached-adversarial-testing-system`
- Historical integration checkpoint: `0.4.0`
- First public release: `1.0.0`
- Default runtime policy: cache disabled

The vanilla repository remains the canonical cache-free ATS implementation. This
repository may add only optional model-invocation caching and the evidence needed
to qualify it. It must not change mechanical execution or oracle semantics merely
to improve cache measurements.

## Qualified study input

The integration is based on the independent
`ats-semantic-cache-study` repository at commit
`6d8f94ab291cc1066d84871f75b52e69a85a10f4`.

The frozen live qualification promoted exact and gated semantic reuse for the
pinned workload:

- corpus digest:
  `4575912925a8552c02d95fb2ed4715f4258f16acf2a25ad9e95a7c79cb57986d`
- sealed plan digest:
  `ec8fa9806a3cdbc2a06c0929dd0192dada7b91bba86191b4c10acd1d87845feb`
- terminal evidence root:
  `1ae95fc997c0835c11486d03afa127858c710d93fb6fa34a41b19d06ab14bd3e`
- independent analysis SHA-256:
  `97a37c155622eee4a5f26998c6912e24cb71ae8b77d21115c1e2857b858ffbb7`

That evidence is a bounded qualification, not a universal semantic-equivalence or
production-safety claim.

The later M4g trace-compatible diverse-probe campaign extended qualification to
792 measured trials across eight ATS campaign families. Its gated-semantic arm
reduced provider calls from 264 to 144 (45.45%) and measured provider tokens from
96,195 to 52,422 (45.50%), admitted all 48 eligible safe-paraphrase targets, and
preserved all 24/24 seeded-defect detections with zero matched-control false
findings, unsafe reuse, cross-scope reuse, or finding disagreement.

M4g corrected task-scope and trace-compatibility defects observed in the first
diverse-probe execution. It did not relax admission criteria or move execution,
oracles, evidence, state, safety classification, finding acceptance, or human
decisions inside the cache boundary.

- plan digest: `89925dbcb97be89054111428e818784d1304f0840586ca3816e81d64f19a4de0`
- corpus digest: `74287f9b9034e0d57e7955d34662927644d47f0dd7b39b5d1c10b3c8ad0ffbb8`
- terminal manifest: `279bc6aa1d1936fc8b5dd57416eb29537bee655c7a633d982d87fb5fc75c061e`
- analysis report: `a760ec4acc9e8744d90e985d180d054dc015d70a913f46f019de1a71678c359e`

## Product integration checkpoint

The first product integration adds the three cache policies, a structural provider
protocol, typed cache provenance, a disabled-by-default provider wrapper, a
deterministic exact backend, and an explicitly injected semantic-candidate gate.
Entries bind their source cache-request digest, provider/model/schema identity, and
local security scope. Misses, vetoes, malformed backend results, and cache faults
fall back to one live provider call; only completed transport is inserted.

`tools/run_cache_integration_regression.py` exercises no-cache, exact, and gated
semantic paths. The accepted run made two live calls for two no-cache requests and
one live call for two requests in each cache-enabled mode, while preserving
identical advisory content. The full product suite passed 2,053 tests with 17
expected Windows symlink-permission skips; full Ruff and focused strict mypy passed.

## Verified local Jags composition

The optional [GatedSemanticCache](https://github.com/mariadb-JagsR/gated-semantic-cache) integration is pinned to version `0.1.0`, commit
`06a8dc22358ab3aef35dbe41af18f6dac1890477`, and a verified local wheel. The
[artifact manifest](src/adversarial_testing/model/jags-artifact.json) binds the
upstream Git tree, source inventory, wheel SHA-256, offline requirements, and
supported CPython/Windows target. The product does not silently download or
construct an embedding service, network client, database, or filesystem store.

The verified composition ranks only previously retained transport entries inside
an explicitly reviewed instruction group. ATS still checks source identity,
policy identity, request compatibility, signed quantities, negation tokens, and
typed output admission. Missing provenance, a veto, an import or artifact mismatch,
or a lookup fault falls back to the authorized live provider. The upstream MIT
license and attribution are packaged in [`NOTICE.md`](NOTICE.md) and `LICENSES/`.

Installation and qualification instructions are in the
[Cached ATS README](README.md#verified-local-jags-cache-package). Standard ATS
operation and deterministic exact caching do not require the Jags dependency
package. Only gated-semantic caching requires the verified local wheelhouse.

## Authority boundary

Caching is permitted only around optional validated model invocations. It may not
supply or alter:

- target execution or telemetry;
- mechanical oracle results;
- campaign or graph state transitions;
- evidence identity;
- finding acceptance;
- safety classification;
- human decisions.

Every cache hit remains untrusted data and passes through the same output-schema
and typed-admission path as a live response. Uncertainty, malformed state, missing
provenance, scope disagreement, semantic drift, or backend failure falls back to
the live provider and produces bounded evidence.

## Synchronization policy

Vanilla ATS changes are imported as explicit, reviewed merge commits. Each cached
release records the exact vanilla commit it incorporates. Cache-specific changes
must stay localized to model invocation contracts, adapters, composition, tests,
and documentation so vanilla updates remain reviewable.

No cached change is backported into vanilla ATS unless it is independently useful
without caching, such as a provider protocol or a defect correction. The two
repositories must never silently share mutable runtime state.
