# Cached ATS Public Release Plan

Cached ATS is a separate product repository derived from the vanilla ATS history. Its cache is optional and disabled by default. The repository must preserve a complete no-cache execution path and must never allow cached advisory text to replace deterministic execution, mechanical oracles, retained evidence, lifecycle authority, or human finding acceptance.

## Before publication

- Finish and verify the cache-provider implementation and its no-cache, exact, gated-semantic, drift-veto, malformed-entry, provider-failure, and evidence-receipt regressions.
- Pin the vanilla ATS baseline and the qualified semantic-cache study release.
- Decide whether the upstream cache is vendored, packaged, or pinned as a dependency; do not depend on an unversioned local checkout.
- Regenerate the lockfile and run the full test, Ruff, strict-mypy, and lock checks.
- Add a clean-clone example showing that default configuration performs no cache lookup.
- Add a paired regression that proves identical mechanical findings across no-cache and cache-enabled runs.
- Include the completed M4g diverse-probe result, its sanitized evidence bundle,
  deterministic analyzer, and exact identity digests. Preserve the earlier M4b
  non-promotion result as part of the study history.
- Review license, acknowledgments, secrets, private paths, ignored files, and Git history.
- Create the public GitHub remote only after the vanilla ATS and cache-study evidence are stable.

## Reproduction contract

The public repository must provide one versioned command that runs the same deterministic advisory workload in three modes: no cache, exact cache, and gated semantic cache. It must retain request identities, cache dispositions, provider-call facts, source provenance, response validation, and final mechanical verdicts. The command must emit a compact JSON summary and must fail on any cache-induced finding disagreement or unsafe reuse.

The release notes must link the vanilla ATS version, cached ATS version, semantic-cache-study version, qualified upstream cache commit, corpus revision, sealed plan, and analysis digest. Performance claims belong to the pinned study; the product documentation should describe them as measured evidence rather than guaranteed runtime behavior.

Publication remains a separate human decision and is not performed by this plan.
