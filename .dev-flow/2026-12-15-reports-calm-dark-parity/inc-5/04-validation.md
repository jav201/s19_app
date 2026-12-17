# Validation, reports calm-dark parity increment 5

## Verdict

PASS

## Runs

- RED on base before implementation (7 failed): `evidence/red-inc5.txt`.
- GREEN increment suite (285 passed, 1 skipped Windows-only CRLF test across Project Summary HTML, Reports Hub 9-entry catalog and a2l_data forwarding, 12-report cross-cutting theme, security, UTC, and ASD-STE100 battery, staging allowlist, binary-write law, deps seam law, import census, field census, and hue census): `evidence/green-inc5.txt`.
- Mutant battery pass 1 (`evidence/mutants-pass1.txt`, 17/17 killed) and strengthened pass 2 (`evidence/mutants.txt`, 22/22 killed) via `evidence/run_mutants.py`.
- Repo-wide law guards (`compileall`, `report_hub_service` doctests 7/7, `test_engine_unchanged`, `test_no_private_tokens`, `test_deps_seam_law`, `test_import_census`, `test_tui_patch_json`, `test_report_markup_safety`, `test_report_document_bytes`, `test_report_field_census`, `test_requirements_canon`, `test_id_registry`, `test_b99_staging`, `test_report_service`, `test_report_hub_service`, `test_tui_report_hub`): `evidence/e5-guards.txt` (359 passed, 1 skipped).

## Mutant score

22/22 killed.

## Review verdicts

PASS, no open MAJOR or BLOCKER. Independent E3 review raised 3 BLOCKER (F-1, F-2, F-3), 2 MAJOR (F-4, F-5), and 1 MINOR (F-6), all fixed in requirements, graph, and rulings before E4. Independent E5 review raised 1 BLOCKER (F-7), 4 MAJOR (F-8, F-9, F-10, F-11), and 2 MINOR (F-12, F-13); all 7 findings and all test-oracle gaps were fixed, re-tested, mutant-verified (22/22 killed), and re-sealed at E3 and E4.

## Not run

- Windows CRLF runtime check (`AT-175` in `tests/test_report_document_bytes.py`): skipped automatically on Linux; structural binary-write check (`AT-193`) ran and passed.
- Live browser or PDF print-preview render: not run in headless terminal environment; Calm Dark tokens, `@media print` Paper Light overrides, zero external URLs, zero scripts, and strict HTML5 tag balance were verified programmatically across all 12 rendered HTML outputs.
- Standalone Check Editor last-result retention across `checks_diff.py`, `core.py`, and `project_load.py`: deferred as a bounded follow-up outside the 4-source-file increment cap; live Hub snapshot strictly gates on `check_run_is_current()`.
- Full repository multi-shard pytest suite: deferred to batch END.
