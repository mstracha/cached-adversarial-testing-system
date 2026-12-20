# Sanitized public export

The Cached ATS public repository contains the reviewed cache integration,
no-cache execution path, tests, examples, pinned Jags provenance, sanitized
semantic-cache study, retained study evidence, analyzers, and reproduction
tooling. Inherited private operational task records beneath `docs/agent-work/`
are not part of the product export.

Run the exporter from a clean, exact candidate checkout with a new destination
outside the repository:

```powershell
python tools/create_public_export.py C:\path\to\cached-ats-public-export
```

The exporter uses `git archive` at `HEAD`, verifies the exclusion, scans text
for private host paths and credential patterns, validates every local Markdown
link, and emits `PUBLIC_EXPORT_MANIFEST.json` with the commit, tree, path
inventory, byte lengths, and SHA-256 digests. Synthetic redaction fixtures are
accepted only at their reviewed file hashes.

The public repository must be created with a new history from the verified
export. The internal history remains private provenance. Publication, push,
tagging, and release remain separate owner-authorized operations.
