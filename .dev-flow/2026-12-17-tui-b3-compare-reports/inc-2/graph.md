# TUI Design 0.8.0 Batch 3, increment 2 graph

The prototype is this graph only, written as the differences from increment 1 (`254da04e1`), updated for E3 findings F-1 through F-8. Four source files are touched (`<= 4` budget): `s19_app/tui/screens_directionb/ab_diff.py`, `s19_app/tui/screens_directionb/full_cal_compare.py`, `s19_app/tui/app/checks_diff.py`, and `s19_app/tui/styles.tcss`. Standing-test contracts preserved verbatim: (1) `tests/test_tui_diff_screen.py` pins `_DIFF_WIDE_MIN = 139`, `_DIFF_MIN_W = 94`, `_DIFF_MIN_H = 29`, `_REGIME_CLASSES = ("diff-wide", "diff-fallback", "diff-notice")`, `sorted(c for c in panel.classes if c.startswith("diff-")) == ["diff-wide"]` at `160x40`, exact 79-cell `render_hex_view` output, and `str(widget.render())` plain-text parity — therefore the extra-wide class is named `"-xwide"` (never `"diff-*"`) at `width >= 152 and regime == "diff-wide"` widening `#diff_range_list` to `width: 40; scrollbar-size-vertical: 1;` (`35 >= 33` scrollable content cols even with active scrollbar, F-4), and `_highlight_diff_hex_text` parses row addresses directly from `^0x([0-9A-F]{8})  ` lines (`len >= 79`) on a literal `Text(full_plain)` (never `from_markup`, safe across notice lines and `[`/`]` ASCII bytes, F-6) using `self._KIND_MARKUP.get(kind, self._KIND_MARKUP["changed"])` (F-8); (2) concurrency & stale-request safety (F-1, F-7): both `AbDiffPanel` and `FullCalComparePanel` own monotonic `_compare_seq` counters (0 new `S19TuiApp` `self.*` attrs); `AbDiffPanel.invalidate_comparison()` bumps `_compare_seq` so mid-compare source edits invalidate in-flight responses while `_apply_compare_request` awaits `asyncio.to_thread(...)` (preserving 4 standing bare-`pilot.pause()` diff test files without mutating unrelated suites) and keeps `_diff_compare_generation += 1` strictly in `finally:`; `FullCalComparePanel` compare and H2 report handlers dispatch via `self.run_worker(..., exclusive=True, group="fcc_compare" / "fcc_report")` running `await asyncio.to_thread(...)` so `S19TuiApp`'s message pump stays 100% responsive and overlapping requests cancel cleanly, with all `self.*` state snapshotted on the UI thread before thread entry, `panel.is_mounted` checked on resume, `try/except Exception` reporting bounded `type(exc).__name__` (C-17), and orphan `.md` unlinked if `.html` fails; (3) Full Cal geometry & focus (F-2, F-3, F-5, F-8): `#fcc_filter_bar` gets `overflow-x: auto; scrollbar-size-horizontal: 0;` so live expanded chip counts never push `#fcc_search` into `TUI-RUN-GEO-02`, `_render_coverage_ribbon` adapts prefix + bar + metric text to `cov_bar.content_region.width` / `self.size.width` (`<= 76` interior cols at `80x24`, `<= 118` at `120x34`) with non-zero floor deducting from the largest bucket, explicit distinct `:focus` cues (`$fg-base` on `$bg-base` / `bold underline`) cover already-accented `.fcc-btn.-primary`, `.fcc-btn.-ok`, and `.fcc-chip.chip-selected`, zero-shift `outline-left: thick $accent-calm` covers `.fcc-deck-scroll:focus`, and `.fcc-dest-input` (`min-width: 8; max-width: 30; margin-right: 0;`) fits beside revealed `#fcc_open_patch_btn` at `120x34`. Architectural invariants: 0 edits to frozen core engines, 0 edits to `core.py`/`navigation.py`/`compose_screens.py`, 0 new `S19TuiApp` `self.*` attrs, `S19TuiApp.BINDINGS == 42`, pure LF on `styles.tcss`, all 794 baseline `styles.tcss` rules untouched (`test_r_tb1_6`), `0` raw hexes across all 138 files of `s19_app/tui/`, C-7 & C-17 preserved.

## Nodes

_highlight_diff_hex_text
req: R-TB3.5
in: str side_label; str header; str plain_hex; int start; int end; str highlight_style
out: Text styled_window
func: constructs literal `Text(f"{side_label} — {header}\n{plain_hex}")` (never `from_markup`, preserving 79-cell rows and literal `[`/`]` ASCII gutter bytes), scans each emitted line matching `^0x([0-9A-F]{8})  ` with `len(line) >= 79`, parses `row_addr = int(m.group(1), 16)` (immune to prepended `render_hex_view` notice lines, F-6), and stylizes hex bytes `[12 + col*3, 14 + col*3)` and ASCII `[62 + col, 63 + col)` with `f"bold {highlight_style}"` for every address `row_addr + col` in `[start, end)` when `start < end`
examples: (T-1) calling `_highlight_diff_hex_text("Image A", "Run #0 ...", notice_plus_hex, 0x1002, 0x1004, "#d9a35b")` yields identical `.plain`, 79-cell hex rows, zero markup interpretation on `[bold]` ASCII bytes, and 4 highlight spans aligned to parsed `0x00001000` despite a prepended notice line
module: s19_app/tui/screens_directionb/ab_diff.py

AbDiffPanel.apply_regime
req: R-TB3.4
in: AbDiffPanel self; int width; int height
out: str regime
func: retains the existing 3-regime class selection (`_DIFF_WIDE_MIN=139`, `_DIFF_MIN_W=94`, `_DIFF_MIN_H=29`, returning `regime`) verbatim and toggles additive non-regime class `"-xwide"` when `regime == self._REGIME_WIDE and width >= 152` so `#diff_range_list` widens to `40` cols (`scrollbar-size-vertical: 1`, `35 >= 33` scrollable cols, F-4) without polluting `diff-*` regime class assertions
examples: (T-2) `apply_regime(139, 40)` sets `diff-wide` without `-xwide`; `apply_regime(160, 40)` and `apply_regime(200, 44)` set `diff-wide` + `-xwide` while `[c for c in panel.classes if c.startswith("diff-")] == ["diff-wide"]`
module: s19_app/tui/screens_directionb/ab_diff.py

AbDiffPanel.invalidate_comparison
req: R-TB3.7
in: AbDiffPanel self
out: None
func: clears cached comparison state and bumps monotonic `self._compare_seq += 1` so any in-flight off-thread compare result is discarded on return if sources changed mid-compare (F-1, R-BE.12)
examples: (T-3) calling `invalidate_comparison()` increments `panel._compare_seq` by 1 and clears `_has_result`
module: s19_app/tui/screens_directionb/ab_diff.py

AbDiffPanel._render_run_windows
req: R-TB3.5
in: AbDiffPanel self; int run_index
out: None
func: computes `row_bases`, calls `render_hex_view` for A and B identically to base, and updates `#diff_hex_a` and `#diff_hex_b` with `_highlight_diff_hex_text(...)` using `self._KIND_MARKUP.get(kind, self._KIND_MARKUP["changed"])` (F-8) so differing bytes stand out visually on both panes with zero plain-text or 79-cell row-width drift
examples: (T-4) rendering a `changed` run at `0x1000..0x1004` populates `#diff_hex_a` and `#diff_hex_b` with Rich `Text` containing `bold #d9a35b` highlight spans and exact 79-cell lines
module: s19_app/tui/screens_directionb/ab_diff.py

FullCalComparePanel.compose
req: R-TB3.6, R-TB3.7
in: FullCalComparePanel self
out: ComposeResult
func: initializes `self._compare_seq = 0`, `self._panel_width = 0`, wraps `#fcc_inspector_body` in `VerticalScroll(id="fcc_inspector_scroll", classes="fcc-deck-scroll")` and `#fcc_audit_body` in `VerticalScroll(id="fcc_audit_scroll", classes="fcc-deck-scroll")` (`height: 1fr`), keeps the two compact `.fcc-port-row` bars below `#fcc_audit_scroll` so `#fcc_export_json_btn` stays inside `#fcc_port_card` across all 4 sizes, and adds compact `OsClipboardInput(placeholder="H2 dir (no-proj)", id="fcc_report_dest", classes="fcc-dest-input")` inside the second `.fcc-port-row` beside `Export Δ JSON` and hidden `Open Patch →`
examples: (T-5) mounted `#full_cal_compare_panel` contains `#fcc_inspector_scroll`, `#fcc_audit_scroll`, `#fcc_export_json_btn` inside `#fcc_port_card` bounds, and `#fcc_report_dest` fitting cleanly alongside revealed `#fcc_open_patch_btn` at `120x34`
module: s19_app/tui/screens_directionb/full_cal_compare.py

FullCalComparePanel.on_resize
req: R-TB3.6
in: FullCalComparePanel self; events.Resize event
out: None
func: records `self._panel_width = event.size.width`, toggles `"-narrow"` when `event.size.width < 110`, and re-renders `#fcc_coverage_bar` via `_render_coverage_ribbon(self._result)` when a comparison is active so the coverage bar adapts cleanly across all 4 breakpoints
examples: (T-6) resizing `#full_cal_compare_panel` from `120x34` to `80x24` toggles `"-narrow"` on and compacts `#fcc_coverage_bar` length to fit within `76` interior columns
module: s19_app/tui/screens_directionb/full_cal_compare.py

FullCalComparePanel._render_coverage_ribbon
req: R-TB3.6
in: FullCalComparePanel self; Any result
out: None
func: measures live width via `cov_bar.content_region.width or self._panel_width or self.size.width`, selects compact narrow format (`< 110c`: `bar_len=8`, `"COV "`, compact `"A2L ..% (..B) MAC ..% Raw ..% │ 100% ..B"` `<= 76` cells), medium (`110..134c`: `bar_len=14`, `"COVERAGE "`, `<= 118` cells), or wide (`>= 135c`: `bar_len=27`, `"BINARY DIFF COVERAGE  "`), guarantees `>= 1` cell for every positive bucket while keeping `w_a2l + w_mac + w_raw == bar_len` by deducting from the largest bucket (F-3), and preserves `"A2L"`, `"MAC"`, `"Raw"`, `"100%"`
examples: (T-7) at `80x24` rendered `#fcc_coverage_bar` plain text width is `<= 76` cells, at `120x34` `<= 118` cells, and both contain `"A2L"`, `"MAC"`, `"Raw"`, `"100%"`
module: s19_app/tui/screens_directionb/full_cal_compare.py

FullCalComparePanel._update_filter_chip_labels
req: R-TB3.6
in: FullCalComparePanel self
out: None
func: assigns plain string `f"{base_lbl} {counts[fkey]}"` to `chip.label`, toggles `"chip-selected"`, and calls `chip.refresh(layout=True)` on every filter chip so Textual recomputes `width: auto` immediately and displays every live count on line 1 without wrapping onto an invisible second line
examples: (T-8) after `render_comparison`, `#fcc_f_all` renders `"All 14"` on line 1 with `chip.content_region.width >= len("All 14")` at all 4 breakpoints and `#fcc_filter_bar` scrolls horizontally at `80x24` with 0 `TUI-RUN-GEO-02` errors
module: s19_app/tui/screens_directionb/full_cal_compare.py

FullCalComparePanel.on_button_pressed
req: R-TB3.7
in: FullCalComparePanel self; Button.Pressed event
out: None
func: reads `#fcc_report_dest` stripped value when `#fcc_report_btn` is pressed and posts `self.ReportRequested(dest_input=dest_val or None)` so no-project operators can target a custom output folder while active projects remain unaffected
examples: (T-9) with `"out_dir"` typed into `#fcc_report_dest`, pressing `#fcc_report_btn` posts `ReportRequested(dest_input="out_dir")`
module: s19_app/tui/screens_directionb/full_cal_compare.py

ChecksDiffMixin._apply_compare_request
req: R-TB3.7
in: S19TuiApp self; AbDiffPanel.CompareRequested event
out: None
func: bumps `panel._compare_seq += 1` (snapshot `seq`), snapshots all `self.*` state (`_variant_set`, `base_dir`, `current_a2l_data`, `mac_records`, `src_a`, `src_b`) on the UI thread before calling `await asyncio.to_thread(deps.compare_images, ...)` and `await asyncio.to_thread(self._diff_load_maps, result)` inside `try/except Exception` (reporting bounded `type(exc).__name__` on error, F-7), checks `panel.is_mounted and panel._compare_seq == seq` after every `await` (including after `await panel.render_comparison(...)`, F-1), and keeps `self._diff_compare_generation += 1` strictly in `finally:` of `on_ab_diff_panel_compare_requested`
examples: (T-10) monkeypatching `deps.compare_images` to record `threading.get_ident()` proves execution occurs on a non-event-loop worker thread, mid-compare `invalidate_comparison()` drops stale results, and exceptions surface bounded `type(exc).__name__`
module: s19_app/tui/app/checks_diff.py

ChecksDiffMixin.on_full_cal_compare_panel_compare_requested
req: R-TB3.7
in: S19TuiApp self; FullCalComparePanel.CompareRequested event
out: None
func: snapshots inputs and `base_dir` on the UI thread, bumps `panel._compare_seq += 1` (`seq`), sets `"Comparing calibration sets..."` on `#fcc_status`, and dispatches an async worker via `self.run_worker(..., exclusive=True, group="fcc_compare")` running `await asyncio.to_thread(compare_full_calibration_sets, ...)` inside `try/except Exception` (bounded `type(exc).__name__`, F-7), checking `panel.is_mounted and panel._compare_seq == seq` before updating `_full_cal_compare_last_result` and `panel.render_comparison(result)` so `S19TuiApp`'s message pump stays responsive and overlapping compares cancel cleanly (F-1)
examples: (T-11) monkeypatching `compare_full_calibration_sets` to record `threading.get_ident()` proves execution occurs off the event-loop thread via `run_worker`, keeps UI events responsive, drops stale superseded runs, and preserves prior rows on refusal or exception
module: s19_app/tui/app/checks_diff.py

ChecksDiffMixin.on_full_cal_compare_panel_report_requested
req: R-TB3.7
in: S19TuiApp self; FullCalComparePanel.ReportRequested event
out: None
func: snapshots `result`, `project_dir`, `dest_input`, and `source_tag` on the UI thread and dispatches an async worker via `self.run_worker(..., exclusive=True, group="fcc_report")` running `generate_full_cal_compare_report` and `generate_full_cal_compare_report_html` off the event loop via `await asyncio.to_thread(...)`, unlinking an orphan `.md` file if `.html` refuses or raises (F-7), reporting bounded `type(exc).__name__` on exception (C-17), and honoring `event.dest_input` strictly when `project_dir is None`
examples: (T-12) with `_active_project_dir() is None` and `dest_input=str(out_dir)`, both `.md` and `.html` reports write into `out_dir` from a worker thread and orphan `.md` is cleaned up if HTML generation raises
module: s19_app/tui/app/checks_diff.py

b3_ab_diff_and_full_cal_css
req: R-TB3.4, R-TB3.6, R-TB3.7
in: appended Batch 3 Inc 2 CSS rules in `s19_app/tui/styles.tcss`
out: tokenized rules using `CALM_DARK_THEME` `$` variables exclusively
func: sets `#ab_diff_panel #diff_select_a, #ab_diff_panel #diff_select_b` `width: 24; min-width: 16; max-width: 28;`, `#diff_path_a, #diff_path_b, #diff_report_dest` `width: 1fr; min-width: 12; max-width: 72;`, `#ab_diff_panel.diff-wide.-xwide #diff_range_list` `width: 40; scrollbar-size-vertical: 1;` (F-4); adds `overflow-x: auto; scrollbar-size-horizontal: 0;` to `#full_cal_compare_panel .fcc-filter-row` (F-2), `text-wrap: nowrap` on `.fcc-chip`, distinct `:focus` contrast (`$fg-base` on `$bg-base`, `bold underline`) on `.fcc-chip.chip-selected:focus`, `.fcc-btn.-primary:focus`, `.fcc-btn.-ok:focus` and `$accent-calm`/`$bg-base` on unfocused `.fcc-btn:focus`/`.fcc-chip:focus` (F-5), zero-shift `outline-left: thick $accent-calm; background: $odd-row;` on `.fcc-deck-scroll:focus`, caps `.fcc-path-input` (`max-width: 52`), `.fcc-mac-input` (`max-width: 28`), `.fcc-search` (`max-width: 48`), `.fcc-dest-input` (`width: 1fr; min-width: 8; max-width: 30; margin-right: 0;`, F-8), compacts vertical margins on `#fcc_coverage_bar`/`.fcc-filter-row`/`.fcc-deck`/`.fcc-port-row` without out-specifying `#workspace_body.width-narrow #full_cal_compare_panel .fcc-chip`/`.fcc-search`
examples: (T-13) `tui_lint.py --strict s19_app/tui` reports `0` errors and `0` warnings across all 138 files and `test_r_tb1_6` baseline parity stays green
module: s19_app/tui/styles.tcss
