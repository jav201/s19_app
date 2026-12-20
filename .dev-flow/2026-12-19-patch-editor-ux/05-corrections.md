# Batch-End Corrections — Patch Editor UX & Funnel (`2026-12-19-patch-editor-ux`)

## Source files updated during batch-end reconciliation

- `s19_app/tui/window_help.py`:
  - `WINDOW_HELP_SECTIONS["patch"]`: documented live `Alt+G` (`R-PUX1-002`) and added 8 `label — effect` entries (`Staged`, `Whole Bytes`, `Back to Sheet`, `Funnel`, `Jump`, `Unstage`, `Validate & Refresh`, `Import Paste`) plus updated `Edit JSON` description (`R-PUX2-008`), updating the pinned step count `57 -> 65` so `tests/test_window_usage_help.py` and `tests/test_b97_chips_help.py` pass with 100% live control and shortcut parity.
  - `WINDOW_HELP_SECTIONS["flow"]`: appended 2 `label — effect` entries (`Detect`, `Drop var`, `R-PUX4-010`/`R-PUX4-011`) at the end of `steps` (preserving all existing `FLOW_STEPS` indices), updating the pinned step count `63 -> 65`.

## Legacy test & hygiene reconciliations

- `R-PUX2-001` / `R-PUX2-005` / `R-PUX2-006` / `R-PUX2-008`: Paste Import drawer starts blank and collapsed by default, `#patch_paste_parse_button` stays disabled on blank buffers, and `Edit JSON` seeds from the live active change document. Updated shared helper `tests/support/b103_clipboard.py::show_patch_paste` and legacy Patch Editor & clipboard TUI tests to expand `#patch_paste_toggle_button` before interacting with `#patch_paste_text` / `#patch_paste_gauge`.
- `R-PUX3-001` / `R-PUX3-002` / `R-PUX3-011`: Staging Sheet subtitle now advertises `Alt+R whole bytes` (`tests/test_b103_inc9_i.py`), and opening `Alt+R` with an A2L symbol selected opens the symbol-bound Whole-Bytes Type-Over Editor focused on `#patch_raw_value_input` rather than blank detached address mode (`tests/test_patch_v2_workbench.py`).
- `R-PUX3-012` test hygiene: added `@pytest.mark.serial_timing` and `report_margin` wrappers to the two ReDoS/DoS timing bounds in `tests/test_patch_ux_inc3.py::test_pux3_012_pure_sanitizer_linear_escapes_bidi_tags_firmware_and_dos` (`tests/test_suite_hygiene.py`).
- Static census updates: bumped `EXPECTED_SCANNED_TEST_FILES` (`445 -> 449` for `test_patch_ux_inc1..4.py`) in `tests/test_id_registry.py`, registered `s19_app.tui.screens_directionb.patch_editor.document` in `MEASURED_SAFE_TEXT_CONSUMERS` in `tests/test_import_census.py`, updated pinned Patch/Flow help step counts in `tests/test_window_usage_help.py` and `tests/test_b101_help_legend_docs.py`, and aligned `_control_label` count-badge stripping in `tests/test_b97_chips_help.py`.
