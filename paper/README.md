# Paper source: Measuring Exploit-Gadget Entropy Under Binary Diversification

LaTeX source for the EnVisen / EQI preprint by Archishmat Gore
(independent researcher, ORCID
[0009-0002-4098-4377](https://orcid.org/0009-0002-4098-4377)), stored
here so the source lives next to the reference implementation it
describes.

## Status

Published on Zenodo, version 1.1, December 28, 2026:
DOI [10.5281/zenodo.25729673](https://doi.org/10.5281/zenodo.25729673)
(CC BY 4.0), under concept DOI
[10.5281/zenodo.25428397](https://doi.org/10.5281/zenodo.25428397).
Version 1.0 was published December 19, 2026, DOI
[10.5281/zenodo.25428398](https://doi.org/10.5281/zenodo.25428398).

Version 1.1 corrects the author affiliation to independent researcher,
adds the author ORCID, and makes no scientific changes.

## Files

- `main.tex` — the paper (9 pages).
- `refs.bib` — bibliography.
- `results/` — raw JSON output from the headless CLI
  (`node cli/envisen.js <A> <B>`) for every corpus pair reported in
  the evaluation: stored scrambled libc samples, natural-drift
  control, SQLite compiler ladder, and scrambled kernels.

## Compile

Requires a TeX distribution with `biber`:

```bash
pdflatex main
biber main
pdflatex main
pdflatex main
```

## Companion preprint

The Evasive Linux paper this work builds on is published on Zenodo:
DOI [10.5281/zenodo.25402889](https://doi.org/10.5281/zenodo.25402889).
