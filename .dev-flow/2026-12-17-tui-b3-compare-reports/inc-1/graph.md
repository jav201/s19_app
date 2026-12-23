# TUI Design 0.8.0 Batch 3, increment 1 graph

The prototype is this graph only, written as the differences from Batch 2 HEAD (`5be38b20c`), updated for E3 findings F-1 through F-4. Four source files are touched (`<= 4` budget): `s19_app/tui/screens_directionb/cdfx_import.py`, `s19_app/tui/screens_directionb/report_hub.py`, `s19_app/tui/screens_directionb/mac_compare.py`, and `s19_app/tui/styles.tcss`. All 86 raw hex declarations (82 `TUI-COL-04` warnings + 4 `border-title-color`/`border-subtitle-color` declarations across `cdfx_import.py`: 41, `report_hub.py`: 41, `mac_compare.py`: 4) are eliminated by removing `DEFAULT_CSS` from those three panel classes and moving their exact rules into a new append-only Batch 3 section at the end of `s19_app/tui/styles.tcss` using `CALM_DARK_THEME` `$` variables exclusively (`$bg-base`, `$bg-panel`, `$odd-row`, `$rule`, `$fg-base`, `$accent-calm`, `$text-muted`, `$info`, `$ok`, `$warn`, `$err`). Consolidating `#223050` onto `$rule` (`#1b233a`) removes every `#223050` literal from `s19_app/`, so test-only standing updates drop `"#223050"` from `_EXCLUDED_LITERALS` in `tests/test_tui_patch_json.py` (F-1) and bump `EXPECTED_SCANNED_TEST_FILES` `443 -> 444` in `tests/test_id_registry.py` for new `tests/test_tui_b3_compare_reports.py` (F-2). Two benign App-CSS cascade promotions (F-4) activate previously authored rules: `CdfxImportPanel Input` `padding: 0 1` (preserving `#cdfx_imp_report_dest` `width=17, right=80` at `80x24`) and `#mac_compare_panel.mac-cmp-narrow .mac-cmp-filter-chip` (widening `#mac_cmp_search` `19 -> 31` cols at `80x24` with zero chip clipping). Dead handler `DiffHubHeader.on_input_changed` (`mac_compare.py:191-198`) is removed while `MacComparePanel.on_input_changed` remains untouched as the sole live filter handler for `#mac_cmp_search`. Architectural invariants: 0 edits to frozen core engines, 0 edits to `core.py`/`navigation.py`/`compose_screens.py`, 0 new `S19TuiApp` `self.*` attrs, `S19TuiApp.BINDINGS == 42`, pure LF on `styles.tcss`, all 794 baseline `styles.tcss` rules untouched (`test_r_tb1_6`), `0` raw hexes across all 138 files of `s19_app/tui/`, C-7 & C-17 preserved.

## Nodes

CdfxImportPanel
req: R-TB3.1, R-TB3.2
in: CdfxImportPanel class definition
out: Container subclass with no `DEFAULT_CSS` raw hex literals; all styling resolved from centralized `CALM_DARK_THEME` `$` rules in `styles.tcss`
func: deletes `CdfxImportPanel.DEFAULT_CSS` (41 raw hex color declarations) so `CdfxImportPanel` delegates 100% of surface, input, focus, chip, border, and severity styling to `styles.tcss` matching `FullCalComparePanel` and `A2lComparePanel`, keeping standalone instantiation on a bare `App` free of `StylesheetError`
examples: (T-1) `"DEFAULT_CSS" not in CdfxImportPanel.__dict__`; mounted `#cdfx_import_panel` resolves `background == "#0f1525"`, `color == "#e9e9e9"`, focused `#cdfx_imp_path` `background == "#1b233a"` and unfocused `background == "#131a2c"`, unfocused `.cdfx-imp-pane` border `== "#1b233a"` and `:focus-within` border `== "#91abec"`, and all 5 `sev-*` classes on `#cdfx_imp_status` match Calm Dark tokens with WCAG AA contrast >= 4.5:1
module: s19_app/tui/screens_directionb/cdfx_import.py

ReportHubPanel
req: R-TB3.1, R-TB3.2
in: ReportHubPanel class definition
out: Container subclass with no `DEFAULT_CSS` raw hex literals; all styling resolved from centralized `CALM_DARK_THEME` `$` rules in `styles.tcss`
func: deletes `ReportHubPanel.DEFAULT_CSS` (41 raw hex color declarations) so `ReportHubPanel` delegates 100% of surface, input, focus, chip, border, and severity styling to `styles.tcss`, keeping standalone instantiation on a bare `App` free of `StylesheetError`
examples: (T-2) `"DEFAULT_CSS" not in ReportHubPanel.__dict__`; mounted `#report_hub_panel` resolves `background == "#0f1525"`, unfocused `#rpt_hub_dest` `background == "#131a2c"` and focused `background == "#1b233a"`, `.rpt-hub-fmt-chip.-selected` `color == "#91abec"`, unfocused `.rpt-hub-pane` border `== "#1b233a"` and `:focus-within` border `== "#91abec"`, and all 5 `sev-*` classes on `#rpt_hub_status` match Calm Dark tokens with WCAG AA contrast >= 4.5:1
module: s19_app/tui/screens_directionb/report_hub.py

DiffHubHeader
req: R-TB3.3
in: DiffHubHeader class definition
out: Horizontal header widget with mode-switching `compose`, `set_active_mode`, and `on_button_pressed` and zero dead `on_input_changed` handler
func: removes dead `DiffHubHeader.on_input_changed` (lines 191-198) that referenced nonexistent attributes on `DiffHubHeader`, preserving `ModeSelected` dispatch on chip press verbatim
examples: (T-3) `"on_input_changed" not in DiffHubHeader.__dict__` and pressing `#diff_mode_mac` posts `DiffHubHeader.ModeSelected("mac")` cleanly
module: s19_app/tui/screens_directionb/mac_compare.py

MacComparePanel
req: R-TB3.1, R-TB3.2, R-TB3.3
in: MacComparePanel class definition
out: Container subclass with no `DEFAULT_CSS` raw hex literals and sole live `on_input_changed` handler for `#mac_cmp_search`
func: deletes `MacComparePanel.DEFAULT_CSS` (4 raw hex declarations on `#mac_cmp_filter_row Input` and narrow chip rule moved to `styles.tcss`) while preserving `MacComparePanel.on_input_changed` as the sole live filter handler on `#mac_cmp_search`
examples: (T-4) `"DEFAULT_CSS" not in MacComparePanel.__dict__`, unfocused `#mac_cmp_search` resolves `background == "#131a2c"` (`"#1b233a"` focused), at `80x24` `.mac-cmp-filter-chip` resolves `padding == (0, 0, 0, 0)` and `min_width == 3`, and typing into `#mac_cmp_search` filters `#mac_cmp_table_a`/`#mac_cmp_table_b` rows live
module: s19_app/tui/screens_directionb/mac_compare.py

b3_tokenized_panels_css
req: R-TB3.1, R-TB3.2
in: appended Batch 3 CSS rules in `s19_app/tui/styles.tcss`
out: tokenized rules for `CdfxImportPanel`, `ReportHubPanel`, and `#mac_cmp_filter_row` / `#mac_compare_panel.mac-cmp-narrow .mac-cmp-filter-chip` using `CALM_DARK_THEME` `$` variables exclusively
func: appends all moved `CdfxImportPanel`, `ReportHubPanel`, and `#mac_cmp_filter_row Input` / `#mac_compare_panel.mac-cmp-narrow .mac-cmp-filter-chip` rules under a dedicated Batch 3 tail section mapping every `#hex` (`#0a0e1b`, `#0f1525`, `#131a2c`, `#1b233a`, `#223050`, `#e9e9e9`, `#91abec`, `#969aad`, `#7dd3fc`, `#54efae`, `#f6ff8f`, `#fd8383`) onto `$bg-base`, `$bg-panel`, `$odd-row`, `$rule`, `$fg-base`, `$accent-calm`, `$text-muted`, `$info`, `$ok`, `$warn`, `$err`, achieving `0` raw hex literals in any `DEFAULT_CSS`/`CSS` or `styles.tcss` rule across all 138 files of `s19_app/tui/` and `>= 4.5:1` WCAG AA contrast on all interactive and severity states while preserving all 794 baseline rules intact
examples: (T-5) unconditional in-repo AST+CSS sweep finds `0` raw hexes across all `DEFAULT_CSS`/`CSS` strings in `s19_app/tui/**/*.py` and `styles.tcss`, local `tui_lint.py --strict s19_app/tui` exits `0` with `0` errors and `0` warnings, and `test_r_tb1_6` baseline parity passes verbatim
module: s19_app/tui/styles.tcss
