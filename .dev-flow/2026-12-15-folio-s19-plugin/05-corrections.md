# Corrections, batch 2026-12-15-folio-s19-plugin

No failures.

## Batch END verification summary

- **All plugin suites + 10 standing repository law/hygiene guards + `test_capped_text_area.py` (Python 3.12):** `493 passed, 2 skipped, 0 failed` (`0` skips across all 303 `folio_plugin` tests and all standing law guards; the 2 skipped items are Windows-only clipboard tests on Linux).
- **Python 3.11.18 CI floor (`compileall -q -f s19_app tests` + all 4 `folio_plugin` suites):** `303 passed, 0 skipped, 0 failed` in `20.09s`.
- **Canonical requirements fold (`REQUIREMENTS.md` S6.10 + `US-FP1`..`US-FP8`):** `tests/test_requirements_canon.py` `11 passed, 0 failed`.
- **Batch-wide Code-Wire extraction (`extract/extract.json`):** `33/33` nodes marked across `inc-1` + `inc-2` + `inc-3`, `48` inter-node calls, `0` parse failures.
- **Deferred to GitHub Actions `tui-ci` (PR/push):** the 4-shard full legacy TUI regression matrix (`~235 min` combined wall time across 441 test files; `s19_app/folio_plugin/` makes zero modifications to frozen engine or legacy TUI modules as verified by `test_engine_unchanged.py`, `test_deps_seam_law.py`, and `test_import_census.py`).
