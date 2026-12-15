# Validation record — folio S19 plugin, increment 1

## Scope verified

Increment `inc-1` delivers the Design 1 unified multi-line query parser (`s19_app/folio_plugin/query.py`), the read-only S19 / Intel HEX + A2L inspection engine (`s19_app/folio_plugin/engine.py`), and the package marker (`s19_app/folio_plugin/__init__.py`) covering `US-FP1`, `US-FP2`, and `US-FP3` (`R-FPLG-001`..`R-FPLG-031`, 31 active EARS requirements).

## Evidence committed

- **Suite run:** `evidence/green.txt` — `154 passed in 0.51s` (`0` failed, `0` skipped) across `tests/test_folio_plugin_query.py` and `tests/test_folio_plugin_engine.py`, verified on Python 3.12 (`deskenv`) and Python 3.11.18 (`s19env`, `163 passed` including standing engine/seam/import guards).
- **Negative-control mutant battery:** `evidence/mutants.txt` (round 2 after E5 fixes, with `evidence/mutants-round1.txt` preserved beside it and `evidence/run_mutants.py` committed) — `31/31` mutants `KILLED`, `0` survived, `0` timeout, `0` gaps.
- **Standing repository law guards:** `evidence/law-guards.txt` — `python -m compileall -q -f s19_app tests` exited 0 and all 9 standing guard modules (`test_engine_unchanged.py`, `test_deps_seam_law.py`, `test_import_census.py`, `test_id_registry.py`, `test_ci_green_inc4_records_privacy.py`, `test_no_private_tokens.py`, `test_requirements_canon.py`, `test_docs_canon.py`, `test_suite_hygiene.py`) passed (`135 passed, 2 skipped` for existing Windows-only suite-hygiene arms, `0` failed).
- **UI captures:** Not applicable for `inc-1` (headless query parser and inspection engine; no TUI widgets changed).

## Reviews and rulings

- **E3 Design & Security Review:** 10 findings (`F-1`..`F-10`: 5 BLOCKER, 4 MAJOR, 1 MINOR) all ruled `fixed` and resolved in `01-requirements.md`, `interfaces.md`, and `graph.md` before E4 implementation.
- **E5 Code & Security Review + Focused Re-Review:** Round 1 found 10 items (`F-11`..`F-20`: 2 BLOCKER, 5 MAJOR, 3 MINOR), all fixed test-first (`F-11` ReDoS `BRANCH` and choice-product bounds, `F-12`/`F-14` linear sliding-window glob matcher verified with 400-trial differential fuzzing at 0 mismatches and ~110x speedup on 20 KiB adversarial input, `F-13` embedded-NUL path handling, `F-15` `finditer(pos, endpos)` regex window boundaries, `F-16` printable-ASCII `txt:` enforcement, `F-17` non-vacuous hex-style and post-parse identity tests, `F-18`..`F-20` cleanup). Focused re-review passed with **0 BLOCKER, 0 MAJOR** open; 2 residual MINOR items (`F-21`, `F-22`) recorded as `deferred` in `03-rulings.md`.

## Risks and residual notes

- Windows-native symlink/reparse-point and non-`O_NOFOLLOW` branches were audited statically on Linux; CI on target environments remains the cross-platform gate at batch end.
- `F-21` (greedy `$`/`\Z` regex probe on >1024 B printable runs) and `F-22` (scoped `(?x:...)` / `{,n}` on single-char `IN` alternation) remain deferred as low-risk MINOR items.
