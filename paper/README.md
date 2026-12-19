# Paper source: Measuring Exploit-Gadget Entropy Under Binary Diversification

LaTeX source for the EnVisen / EQI preprint by Archishmat Gore
(Encrypted Execution), stored here so the source lives next to the
reference implementation it describes.

## Status

Preprint draft, December 2026. Not yet uploaded to Zenodo — the
author publishes it himself after review. This directory will be
updated with the DOI once published.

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
