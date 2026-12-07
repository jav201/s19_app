# INC 2a — 04 Validation Record (E5)

**Verdict: PASS.** Headless MAC Compare service (`mac_compare_service.py`) and Markdown + self-contained HTML report writer (`artifact_diff_report_service.py`) verified GREEN with `8/8` negative-control mutants KILLED, AST service purity confirmed, and all E5 MAJOR findings (`F-E5-02`, `F-E5-03`, `F-E5-04`) fixed and regression-tested.

## Evidence (generated & committed)

- Code-Wire lint (`not read=0 nodes=5 entities=0 edges=2`): `evidence/codewire-lint.txt`
- Strict TUI linter (`0 error(s), 0 warning(s)`): `evidence/tui-lint.txt`
- GREEN test run (`7 passed`, post-E5 fixes including NUL path refusal, BiDi/ZWSP HTML normalization, A2L mismatch on UNCHANGED/ADDED): `evidence/green-inc2a.txt`
- Negative-control mutant battery (`8/8 KILLED, 0 SURVIVED`): `evidence/mutant-run.txt`

## Independent E5 Review & Fixes

Reviewed by independent E5 code & security reviewer (`c5209c3c-f4ee-4025-823a-83f200d3f6cb`, `../inc-2b/E5-review.md`):
- `F-E5-02` (MAJOR): Rejected embedded NUL bytes + non-regular files (`S_ISREG`) and caught `(ValueError, OSError, RuntimeError)` in `compare_mac_files` and `_resolve_report_destination`.
- `F-E5-03` (MAJOR): Applied `markdown_safety._normalise` inside `_esc()` so BiDi RLO/ZWSP/surrogates never leak or crash HTML output.
- `F-E5-04` (MAJOR): Extended A2L address-mismatch annotation to `UNCHANGED`, `ADDED`, and `ALIAS_CHANGED` rows.
- `F-E5-07` (MINOR): Reconciled `interfaces.md` §2 report signatures.

## Not Run

- Full repository suite and `REQUIREMENTS.md` canon fold (batch-end obligations).

## Trace

`trace_check.py --req .dev-flow/2026-12-07-compare-cdfx-reports/inc-2a/01-requirements.md --base b5ebdb0db --src s19_app`: `US`, `CASE`, `TEST`, `SLICE`, `EVID` — **0 gap(s)** (verified after commit).
