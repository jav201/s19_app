# Validation Report — Batch E Inc 4 (`US-BE-4`: `R-BE.10`, `R-BE.11`)

- **Base commit:** `1d7201bbc`
- **Runtime source files modified/created (4/4):**
  1. `s19_app/tui/services/check_report_service.py` *(new pure headless service — zero Textual/Rich/logging/patch_four_base/safe_text imports)*
  2. `s19_app/tui/screens_directionb/check_editor.py` (`#check_report_button`, `#check_results_detail`, `show_report_results`, `detail_lines` in `refresh_check_results`, clear in `clear_check_results`)
  3. `s19_app/tui/app/checks_diff.py` (`CHECK_EDITOR_ACTIONS` + `report_doc` + `_format_check_rows_and_details` + metadata-only `_log_report_event`)
  4. `s19_app/tui/window_help.py` (`Report — ...` entry in `WINDOW_HELP_SECTIONS["check_editor"]["steps"]`)
- **Test files:** `tests/test_batch_e_inc4_check_reports.py` (new, 2 tests covering `R-BE.10/1`, `R-BE.11/1`), `tests/test_b99_staging.py` (`_FINAL_NAME_ALLOWLIST`), `tests/test_window_usage_help.py` (`_PINNED_STEP_COUNTS["check_editor"] = 29`), `tests/test_id_registry.py` (`427 -> 428`).

## Stage Evidence

- **RED (`evidence/red.txt`):** `2 failed` against `1d7201bbc`.
- **GREEN (`evidence/green.txt`):** `2 passed in 2.29s`.
- **Regression & Law Guards:** `82 passed` across `test_tui_patch_checks_strip.py`, `test_window_usage_help.py`, `test_tui_check_editor.py`, `test_deps_seam_law.py`, `test_id_registry.py`, `test_u2_inc6_static_gates_zero.py`, `test_no_private_tokens.py`, `test_engine_unchanged.py`, `test_batch_e_inc3b_check_json_loading.py` *(only pre-existing `cdfx_export_modal`/`full_cal_compare` drift in `test_import_census.py`)*; `test_b99_staging.py -k final_name` PASS; `test_tc_b97_32_check_editor_help_names_every_label` PASS; `11/11` `test_b97_width.py` PASS; post-E5 re-run `65 passed` + `test_b99_staging` PASS; `tui_lint --strict`: `0 error(s), 0 warning(s)`; Python 3.11 AST: `OK`; EOLs: pure CRLF (`check_editor.py`) & pure LF (all other files).
- **Semantic Mutants (`evidence/mutants.txt`):** `10/10 KILLED (all rc=1), 0 SURVIVED/ERROR`.
- **Independent E5 Review (`fd6d8be1`):** Initial `FAIL (1B / 4M / 3m / 6P)` -> ALL 8 findings resolved and re-verified:
  - `B-1`: Reject `".."` traversal & lexically normalize `dest_dir`/`trust_root` via `os.path.abspath` BEFORE any `mkdir`, failing closed before creating directories or crossing relative/absolute `trust_root` mismatches.
  - `M-1`: Read `a2l_data.get("compu_methods_by_name") or a2l_data.get("compu_methods") or {}` so `compu_description` renders live in both MD & HTML.
  - `M-2`: Drop surrounding backticks on Mode A `_md_val(...)` detail bullets so decimals/brackets render cleanly and embedded backticks never break CommonMark parity.
  - `M-3`: Bound `array`/`curve`/`map` decoding by `definition.element_count * elem_sz` on both full-span and mid-symbol reads so trailing `AXIS_PTS_X`/`Y` bytes are never decoded as values.
  - `M-4`: Hoist `os.open` before outer `try:` and isolate `os.fdopen` failure guard in `_write_report_atomic` (zero double-close, zero unlink of unowned `.part`).
  - `m-1`..`m-3`: Fix `>256 B` text NUL counting in `_format_utf8_ascii`; share single `_prepare_rows(...)` pass across MD+HTML in `write_check_report`; update `checks_diff.py` docstring; add assertions for `B-1`, `M-1`, `M-2`, `M-3`, `m-1`, and embedded NUL.
