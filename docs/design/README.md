# Design documentation

This directory contains the current cache-specific architecture and retained
design history.

- `CachedATSArchitecture.md` is the authoritative cache-specific architectural
  delta for this distribution.
- The current comprehensive base-system architecture is
  `AdversarialTestingSystemDesign.md` in the base ATS distribution.
- `IntelligentAdversarialTestingDesign.md` is the historical v0.3 proposal. It
  is retained for design lineage and is not authoritative for this release.
- `diagrams/src/` contains editable Mermaid sources.
- `diagrams/rendered/` contains generated SVG figures.
- `exports/` contains browser and printable editions.
- `tools/` contains the documentation build scripts.

The versioned schemas, property catalog, and examples live at the repository root because they are implementation contracts rather than documentation-only assets.

## Rebuild

From this directory, with Node.js and npm installed:

```powershell
npm install
npm run diagrams
npm run html
npm run pdf
```

Puppeteer supplies the default browser used for Mermaid and PDF generation. To use an installed browser instead, set `PUPPETEER_EXECUTABLE_PATH` before running the commands.

Current Markdown sources, Mermaid diagrams, schemas, catalogs, and examples are
authoritative. Historical proposals remain evidence of design evolution, not
current product contracts. HTML, PDF, and SVG files are generated artifacts and
must be regenerated after a material source change.
