# Inc 4a Requirements — Option C2 Full Calibration Set Compare TUI Workbench

- **Batch:** `2026-12-09-full-cal-compare`
- **Increment:** `inc-4a`
- **User Stories:** `US-FULL-CMP-4`
- **US-FULL-CMP-4:** As a TUI operator switching between `Patch Editor`, `Import CDFX`, `A2B Diff` (`Images | A2L | MAC | Full Cal Set`), and `Flow Builder`, I want the approved **Option C2** Full Calibration Set Compare workbench live inside Compare Hub with Binary Diff Coverage Ribbon, full-width 4-base matrix, filter chips + live search, 2D Map / 1D Curve / 4-base Inspector, bidirectional target-A2L-validated Delta Patch JSON export (+ Funnel & 1-click Patch Editor handoff), and Option H2 report generation.
- **Target Source Files (4/4):**
  - `s19_app/tui/screens_directionb/full_cal_compare.py` *(new C-7 pure, raw-hex-free presentational widget)*
  - `s19_app/tui/app/compose_screens.py`
  - `s19_app/tui/app/checks_diff.py`
  - `s19_app/tui/styles.tcss`

## EARS Requirements

### R-FULL-CMP.19 — Compare Hub 4th mode mounting, exclusive switching, Set A prefill, and live breadcrumb sync
- **Story:** `US-FULL-CMP-4`
- **Pass threshold:** `3/3`
- **Negative control (`M19`):** Fail to hide sibling Compare Hub panels (`#ab_diff_panel`, `#a2l_compare_panel`, `#mac_compare_panel`) when switching to `"full_cal"`, or fail to sync `#n1_crumb` on direct Compare Hub mode-chip clicks.
- **Statement:** `_compose_screen_diff` shall mount `FullCalComparePanel` (`#full_cal_compare_panel`, hidden initially) inside `#screen_diff`; clicking `#diff_mode_full_cal` (or calling `_set_diff_hub_mode("full_cal")`) shall exclusively show `#full_cal_compare_panel`, hide `#ab_diff_panel` / `#a2l_compare_panel` / `#mac_compare_panel`, prefill blank Set A image/A2L/MAC inputs from `self.current_file`, and call `_sync_top_menu()` on every Compare Hub mode transition so `#n1_crumb` reflects the active mode live.

### R-FULL-CMP.20 — Option C2 comparison execution, coverage ribbon, filters/search, swap, and live 2D Map / 1D Curve / 4-base Inspector
- **Story:** `US-FULL-CMP-4`
- **Pass threshold:** `3/3`
- **Negative control (`M20`):** Omit updating `#fcc_coverage_bar`, `#fcc_table`, filter chips, or `#fcc_inspector_card` when comparing valid Set A/B artifacts, or wipe a prior valid comparison on a refused compare attempt.
- **Statement:** When `FullCalComparePanel` requests a comparison, `ChecksDiffMixin` shall invoke `compare_full_calibration_sets`, render the proportional Binary Diff Coverage Ribbon (`#fcc_coverage_bar`), populate the full-width 7-column Multi-Base Matrix (`#fcc_table`) with calibration rows, MAC-only rows, and unattributed raw spans, filter rows live via category chips (`All`, `Val Δ`, `Reloc`, `Def Δ`, `Add/Rem`, `MAC`, `Raw`) and `#fcc_search`, support Set A/B swapping (`#fcc_swap_btn`), update `#fcc_inspector_card` live for 2D `MAP`, 1D `CURVE`, `VAL_BLK`, 4-base scalars, MAC drift, and unattributed raw spans as the cursor moves, and surface refusals in `#fcc_status` without wiping a previously rendered comparison.

### R-FULL-CMP.21 — Bidirectional Delta Patch JSON export (+ Funnel & 1-click Patch Editor handoff), H2 report export, and row copy
- **Story:** `US-FULL-CMP-4`
- **Pass threshold:** `3/3`
- **Negative control (`M21`):** Skip `export_compare_deltas_to_patch_json` or omit `#fcc_open_patch_btn` handoff / H2 report generation (`generate_full_cal_compare_report` + `generate_full_cal_compare_report_html`).
- **Statement:** `FullCalComparePanel` and `ChecksDiffMixin` shall support toggling port direction (`Port A->B` / `Port B->A`), exporting selected/changed deltas via `export_compare_deltas_to_patch_json` with optional Funnel binding into `.s19tool/workarea/patches/` (revealing `#fcc_open_patch_btn` on success, whose activation switches to `#screen_patch`, closes CDFX Import if open, and loads the exported JSON via `_patch_editor_load`), generating paired Markdown + Option `H2` HTML dossiers via `#fcc_report_btn`, and copying the active row summary via `#fcc_copy_btn`.

### R-FULL-CMP.22 — C-7 purity, zero raw `#RRGGBB` literals, `OsClipboardInput` compliance, and C-17 literal escaping
- **Story:** `US-FULL-CMP-4`
- **Pass threshold:** `3/3`
- **Negative control (`M22`):** Import `s19_app.tui.services` or embed a raw `#RRGGBB` literal inside `full_cal_compare.py`, or allow raw ANSI/Rich markup from hostile artifact labels into rendered `Static` widgets.
- **Statement:** `s19_app/tui/screens_directionb/full_cal_compare.py` shall contain zero service/engine imports (`C-7`), zero raw `#RRGGBB` hex literals, use `OsClipboardInput` / `ListFilterInput` for all inputs, scrub all artifact-derived text through `safe_text(...).plain` with `markup=False` (`C-17`), and pass `tui_lint --strict` with `0` errors and `0` warnings.
