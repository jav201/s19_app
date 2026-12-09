# Inc 3 Requirements — Option E2 Dedicated 2-Column Export Patch JSON Modal, App Wiring, Canon & VTE Closeout

- **Batch:** `2026-12-09-cdfx-patch-json-export`
- **Increment:** `inc-3`
- **User Stories:** `US-CDFX-EXP-3`
- **US-CDFX-EXP-3:** As an engineer working inside `CdfxImportPanel`, I use the dedicated 2-column Export Patch JSON modal (`E2`) to inspect the A2L gate, toggle `Changed only` / `Strict A2L` / `Symbol + Address` vs `Address only`, assign `${VAR}` Funnel names, preview the round-trip-verified JSON + companion Funnel snippet, and write atomically into `patches/` with immediate dropdown refresh.
- **Target Source Files (4/4):**
  - `s19_app/tui/screens_directionb/cdfx_export_modal.py` *(new presentational `CdfxExportPatchScreen`, C-7 pure, 0 raw `#RRGGBB`)*
  - `s19_app/tui/screens_directionb/cdfx_import.py` *(add `Export JSON…` button + `ExportJsonRequested` message)*
  - `s19_app/tui/app/patch.py` *(wire modal open, live planner, clipboard Funnel copy, atomic write, and dropdown refresh)*
  - `s19_app/tui/styles.tcss` *(Calm Dark CSS for `CdfxExportPatchScreen`, zero unclaimed hues)*

## EARS Requirements

### R-CDFX-EXP.13 — `Export JSON…` trigger in `CdfxImportPanel` and modal launch
- **Story:** `US-CDFX-EXP-3`
- **Pass threshold:** `3/3`
- **Negative control (`M13`):** Ignore `#cdfx_imp_export_json_button` press or skip pushing `CdfxExportPatchScreen`.
- **Statement:** `CdfxImportPanel` shall render an `Export JSON…` button (`#cdfx_imp_export_json_button`) in `#cdfx_imp_action_row`; when pressed with no loaded CDFX plan the panel shall report a warning in `#cdfx_imp_status` without pushing a modal, and when pressed with a loaded plan the panel shall post `CdfxImportPanel.ExportJsonRequested(selected_names)` causing `S19TuiApp` to push `CdfxExportPatchScreen`.

### R-CDFX-EXP.14 — Live A2L gate strip and interactive export option toggles
- **Story:** `US-CDFX-EXP-3`
- **Pass threshold:** `3/3`
- **Negative control (`M14`):** Leave `strict_a2l` or `addressing` frozen when `#cdfx_exp_opt_strict` or `#cdfx_exp_opt_addr` is clicked.
- **Statement:** When `CdfxExportPatchScreen` mounts, the modal shall render the A2L Gate bar (`#cdfx_exp_gate_bar`), candidate table (`#cdfx_exp_table`), live JSON preview (`#cdfx_exp_json_preview`), and three interactive option toggle chips (`#cdfx_exp_opt_changed`, `#cdfx_exp_opt_strict`, `#cdfx_exp_opt_addr`); toggling any chip shall recompute the export plan immediately through `plan_cdfx_patch_export` and update gate counts, table rows, and JSON preview in place.

### R-CDFX-EXP.15 — Per-entry Funnel `${VAR}` binding, validation, companion snippet and clipboard copy
- **Story:** `US-CDFX-EXP-3`
- **Pass threshold:** `3/3`
- **Negative control (`M15`):** Leave `#cdfx_exp_write_btn` enabled when an invalid Funnel variable name is entered, or skip routing `Copy Funnel` to `copy_to_clipboard`.
- **Statement:** When the operator toggles Funnel parameterization on a highlighted eligible row (`Space` or `#cdfx_exp_toggle_var`) or sets a custom variable name (`#cdfx_exp_var_input` + `#cdfx_exp_set_var`), `CdfxExportPatchScreen` shall immediately re-run `plan_cdfx_patch_export`, render companion `VAR = HEX` pairs in `#cdfx_exp_funnel_preview`, disable `#cdfx_exp_write_btn` with visible diagnostics whenever validation refuses, and route the formatted companion snippet through `S19TuiApp.copy_to_clipboard` when `#cdfx_exp_copy_funnel` is pressed.

### R-CDFX-EXP.16 — Atomic write to `patches/`, immediate dropdown refresh, and cancel safety
- **Story:** `US-CDFX-EXP-3`
- **Pass threshold:** `3/3`
- **Negative control (`M16`):** Omit `_prefill_patch_change_files()` after writing the exported JSON or allow Cancel/Esc to write a file.
- **Statement:** When the operator activates `#cdfx_exp_write_btn` (or submits `#cdfx_exp_file_input`) on a valid export plan, `S19TuiApp` shall write the validated `.json` atomically via `export_cdfx_to_patch_json` into the active `patches/` home, dismiss the modal, update `#cdfx_imp_status`, and refresh `PatchEditorPanel` change-file choices (`_prefill_patch_change_files`) and Flow Builder reference annotations immediately so the written file is selectable and parses cleanly; pressing `#cdfx_exp_cancel_btn` or `Escape` shall dismiss the modal with zero files written.

### R-CDFX-EXP.17 — C-17 hostile markup and control-character neutralization in export modal
- **Story:** `US-CDFX-EXP-3`
- **Pass threshold:** `3/3`
- **Negative control (`M17`):** Set `markup=True` on `#cdfx_exp_json_preview` or render raw untrusted strings without `safe_text`/`Text`.
- **Statement:** Every CDFX-derived or filename-derived string rendered in `CdfxExportPatchScreen` (table cells, companion Funnel preview, JSON preview, status diagnostics, border titles/subtitles) shall flow through `safe_text` / `rich.text.Text` with `markup=False` on every `Static` widget so hostile Rich markup (`[bold red]`, `[@click=...]`) and C0/C1 control characters render literally without markup injection.

### R-CDFX-EXP.18 — C-7 purity, zero raw hex literals in Python, hue census, and strict `tui_lint`
- **Story:** `US-CDFX-EXP-3`
- **Pass threshold:** `3/3`
- **Negative control (`M18`):** Import `s19_app.tui.services` or embed a raw `#RRGGBB` literal in `s19_app/tui/screens_directionb/cdfx_export_modal.py`.
- **Statement:** `s19_app/tui/screens_directionb/cdfx_export_modal.py` and `s19_app/tui/screens_directionb/cdfx_import.py` shall import nothing from `s19_app.tui.services`, `s19_app.tui.a2l`, or `s19_app.tui.changes` (`C-7`), `cdfx_export_modal.py` shall contain zero raw `#RRGGBB` literals, `s19_app/tui/styles.tcss` shall pass `test_tc079_5c_hue_census_is_complete`, and all four Inc 3 source files shall pass `tui_lint.py --strict` with zero errors and zero warnings.
