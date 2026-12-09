# Inc 2 Requirements — Patch Editor V2 Split Calibration Workbench UI

- **Batch:** `2026-12-08-patch-v2-and-nav-n1`
- **Increment:** `inc-2`
- **User Stories:** `US-PE-V2-1`, `US-PE-V2-2`
- **US-PE-V2-1:** As a calibration engineer editing A2L variables in Patch Editor, I see live `Physical`, `Raw Dec`, `Raw Hex`, and `UTF-8` representations (`Before -> After`) plus surrounding S19 memory context across scalars, ASCII strings, enums, bit masks, curves, and maps, and can enter new values directly in any of the four bases.
- **US-PE-V2-2:** As a calibration engineer, the Patch Editor sheet fits my terminal with zero horizontal scrollbar and places the live 4-base editor directly alongside the selected row or bench cell instead of behind a cramped bottom input or detached Inspector tab.
- **Target Source Files (4/4):**
  - `s19_app/tui/screens_directionb/patch_editor/sheet.py`
  - `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`
  - `s19_app/tui/window_help.py`
  - `s19_app/tui/styles.tcss`

## EARS Requirements

### R-PE-V2.9 — Side-by-side Split Workbench layout with zero horizontal scrollbar
- **Story:** `US-PE-V2-2`
- **Pass threshold:** `3/3`
- **Negative control (`M9`):** Restore `overflow-x: auto` and 143-column `definition_sheet.sheet_widths` in `StagingSheet` so `#patch_sheet_grid` overflows horizontally.
- **Statement:** When `StagingSheet` mounts inside `PatchEditorPanel`, the system shall lay out the zero-horizontal-scroll sheet grid (`#v2_left_col` with `#patch_sheet_grid` `show_horizontal_scrollbar == False`) side-by-side with the permanent right-hand 4-Base Live Editor (`#v2_right_pane`), hide the legacy bottom `#patch_sheet_bar` while retaining its compatibility labels (`#patch_sheet_name`, `#patch_sheet_label`, `#patch_sheet_tail`), and give `#patch_inspector` (`LANDS IN`) a slimmer 6-row height.

### R-PE-V2.10 — Simultaneous 4-base editable fields, `was` lines, and S19 memory context
- **Story:** `US-PE-V2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M10`):** Skip populating `#v2_inp_dec`, `#v2_inp_hex`, `#v2_inp_utf`, or `#v2_mem` inside `StagingSheet._paint`.
- **Statement:** When a row is selected in `StagingSheet`, the system shall display its target identity (`#v2_hdr`), populate all four editable base inputs (`#patch_sheet_input` labelled `Phys`, `#v2_inp_dec` labelled `Dec`, `#v2_inp_hex` labelled `Hex`, `#v2_inp_utf` labelled `UTF-8`) with their current values, show each base's `was ...` line (`#v2_was_phys`, `#v2_was_dec`, `#v2_was_hex`, `#v2_was_utf`), render `#v2_verdict`, and render the 3-line `S19 MEMORY` (`WAS` vs `NOW`) strip in `#v2_mem`.

### R-PE-V2.11 — Live bidirectional base synchronization across `Phys`, `Dec`, `Hex`, and `UTF-8`
- **Story:** `US-PE-V2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M11`):** Ignore `Input.Changed` events from `#v2_inp_hex` / `#v2_inp_dec` / `#v2_inp_utf` in `StagingSheet.on_input_changed`.
- **Statement:** When the operator edits any one of `#patch_sheet_input`, `#v2_inp_dec`, `#v2_inp_hex`, or `#v2_inp_utf` with a valid value, the system shall immediately recompute the other three bases without modifying the focused input's cursor text, mark changed `was` lines with `◆`, update `#v2_mem` `NOW` bytes, and stage the resulting canonical edit on `Enter` or pressing `#v2_btn_stage`.

### R-PE-V2.12 — Fail-closed secondary-base error handling and Revert / Escape recovery
- **Story:** `US-PE-V2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M12`):** Allow `Enter` or `#v2_btn_stage` to post `StageRequested` while a secondary base input holds invalid hex/decimal syntax.
- **Statement:** If the operator enters invalid syntax or an out-of-range value into `#v2_inp_dec`, `#v2_inp_hex`, or `#v2_inp_utf`, then the system shall surface the fail-closed error in `#v2_verdict`, refuse staging until corrected, and restore the row's clean baseline values and body focus when pressing `Escape` or `#v2_btn_revert`.

### R-PE-V2.13 — Bench (`curve` / `map` / `array`) cursor cell 4-base live sync and tool labelling
- **Story:** `US-PE-V2-1`
- **Pass threshold:** `3/3`
- **Negative control (`M13`):** Keep `#v2_lbl_phys` hardcoded to `"Phys"` when a bench row uses the `+Δ` (`d`) or `×%` (`p`) tool.
- **Statement:** When an `ArrayBenchSheet` row is selected, the system shall update `#v2_hdr`, the four base inputs, and `#v2_mem` to track the active bench cursor cell, relabel `#v2_lbl_phys` to `"+Δ op"` for tool `d` and `"×% op"` for tool `p`, route valid secondary-base edits through bench `Set` (`s`), and keep `_input_has_focus()` true across all four base inputs so bench shortcuts never hijack typing.

### R-PE-V2.14 — Patch Editor help completeness and zero raw hex regressions
- **Story:** `US-PE-V2-2`
- **Pass threshold:** `3/3`
- **Negative control (`M14`):** Omit `Hex — ...` or `Stage — ...` from `window_help.py` `"patch"` steps.
- **Statement:** The system shall document every new V2 workbench control (`Phys`, `Dec`, `Hex`, `UTF-8`, `Stage`, `Revert`) in `s19_app/tui/window_help.py` (`"patch"` help) and keep `sheet.py` and `bench_sheet.py` free of raw `#RRGGBB` literals while passing the repository hue census.
