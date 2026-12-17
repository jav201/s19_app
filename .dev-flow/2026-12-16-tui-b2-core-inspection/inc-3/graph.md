# TUI Design 0.8.0 Batch 2, increment 3 graph

The prototype is this graph only, written as the differences from increment 2 (`9f634b972`). Four source files are touched (`<= 4` budget): `s19_app/tui/issues_view.py`, `s19_app/tui/app/issues_checks.py`, `s19_app/tui/app/compose_screens.py`, and `s19_app/tui/styles.tcss`. Standing-contract continuity: (1) `#issues_hex_pane` remains a `Static` with `border_title = "Hex Peek"` wrapped inside `ScrollableContainer(id="issues_hex_scroll")` so `test_tui_issues_view.py:440`, `test_tui_directionb.py:2172`, and `test_b101_reach_and_reports_escape.py:1126` keep working verbatim; (2) when `self._validation_issues` is genuinely empty (`total == 0`), `#validation_issues_summary` still renders `"No validation issues."` (`test_tui_app.py:911`) and `GroupedIssuesPanel` renders `EMPTY_TEXT`; (3) all 4 filter buttons (`#issues_filter_all`, `#issues_filter_error`, `#issues_filter_warning`, `#issues_legend_button`) stay 1-row and `x + width <= 80` at `80x24` (`test_u1_inc1_shell_chrome.py:563-566`), and `#validation_issues_groups.region.height >= 8` at `80x24`; (4) `s19_app/tui/app/core.py` is NOT touched — the filtered-empty `[ Show All ]` button posts `GroupedIssuesPanel.ResetFilterRequested` handled by `IssuesChecksMixin.on_grouped_issues_panel_reset_filter_requested`; (5) `_update_issues_hex_pane` passes literal `bytes_per_row=8` (zero new `render.hexview` import, keeping `test_render_hexview.py::MEASURED_CONSUMERS` intact); (6) all 794 baseline rules in `styles.tcss` remain 100% untouched (`test_r_tb1_6`) and all appended Batch 2 CSS rules use Calm Dark `$` tokens only (`0` raw hexes, `test_r_tb1_2`); (7) frozen core engines untouched, C-7 presentational purity & C-17 `safe_text` markup safety preserved, 0 new `S19TuiApp` attributes or bindings (`BINDINGS == 42`).

## Nodes

build_issues_severity_strip
req: R-TB2.8
in: int error; int warning; int info
out: Text strip
func: passes `floor=True` into `microbar(frac, _ISSUES_STRIP_BAR_WIDTH, style=style, floor=True)` so any non-zero severity count (e.g. `1` error out of `501` issues) paints at least one filled `█` cell in its severity accent (`RED`/`YELLOW`/`CYAN`) while zero counts stay strictly empty `░░░░░` (C-17 markup-safe via `Text.append` / `append_text`)
examples: (T-1) `build_issues_severity_strip(1, 500, 0).plain == "Errors 1 █░░░░  Warnings 500 █████  Info 0 ░░░░░"`
module: s19_app/tui/issues_view.py

IssueRow.on_key
req: R-TB2.8
in: IssueRow self; events.Key event
out: None
func: keeps `enter` -> `event.stop(); self.post_message(self.Selected(self.address))`; adds `up`/`k` and `down`/`j` keyboard travel across sibling `IssueRow` widgets inside `self.parent` (`list(self.parent.query(IssueRow))` when `self.parent is not None`), clamping cleanly at first/last row, moving focus with `target.focus(); target.scroll_visible()`, and stopping event propagation so `GroupedIssuesPanel` arrow scrolling does not fight row focus
examples: (T-2) on a 3-row panel `[E0, W0, I0]`, pressing `down` from `E0` focuses `W0`, `j` focuses `I0`, `j` at `I0` stays on `I0`, `up`/`k` retreats cleanly to `W0` -> `E0`
module: s19_app/tui/issues_view.py

GroupedIssuesPanel.render_groups
req: R-TB2.7
in: GroupedIssuesPanel self; Sequence[ValidationIssue] window_issues; Dict[ValidationSeverity, int] group_counts; bool truncated = False; str active_filter = "all"; int hidden_total = 0
out: None
func: when `not window_issues and not any(group_counts.values())`: if `hidden_total > 0 and active_filter != "all"`, mounts a warning `Static(safe_text(f"No issue matches filter '{active_filter}' ({hidden_total} total)."), classes="issues-empty-note sev-warning")` and a compact focusable `Button("Show All", id="issues_empty_show_all", compact=True, classes="issues-empty-reset-btn")`; otherwise keeps mounting `Static(safe_text(self.EMPTY_TEXT), classes="issues-empty-note sev-neutral")`; preserves existing non-empty grouping and `_GROUP_DISPLAY_MAX` cap untouched
examples: (T-3) `panel.render_groups([], {}, active_filter="error", hidden_total=3)` mounts `"No issue matches filter 'error' (3 total)."` and focusable `Button#issues_empty_show_all`; `panel.render_groups([], {})` mounts `EMPTY_TEXT` with 0 buttons
module: s19_app/tui/issues_view.py

GroupedIssuesPanel.on_button_pressed
req: R-TB2.7
in: GroupedIssuesPanel self; Button.Pressed event
out: None
func: intercepts presses from `Button#issues_empty_show_all`, calls `event.stop()`, and posts `self.ResetFilterRequested()` so `IssuesChecksMixin` resets the active filter without touching `core.py`
examples: (T-4) pressing Enter or clicking `#issues_empty_show_all` emits `GroupedIssuesPanel.ResetFilterRequested`
module: s19_app/tui/issues_view.py

IssuesChecksMixin._update_issues_filter_buttons
req: R-TB2.7
in: S19TuiApp self; int total; int errors; int warnings
out: None
func: updates `#issues_filter_all` (`f"All ({total})"`), `#issues_filter_error` (`f"Errors ({errors})"`), and `#issues_filter_warning` (`f"Warnings ({warnings})"`) labels and toggles `.issues-filter-active` on the button matching `self.validation_issue_filter_mode` (`"all"`/`"error"`/`"warning"`), guarded against absent/mocked widgets (safe no-op when `query_one` returns `None` or raises in headless unit tests)
examples: (T-5) with 1 error + 2 warnings and `validation_issue_filter_mode == "error"`, `#issues_filter_all` reads `"All (3)"`, `#issues_filter_error` reads `"Errors (1)"` with class `issues-filter-active`, and `#issues_filter_warning` reads `"Warnings (2)"` without `issues-filter-active`
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin.update_validation_issues_view
req: R-TB2.7
in: S19TuiApp self
out: None
func: calls `_update_issues_filter_buttons(len(self._validation_issues), error_count, warning_count)` on every update; when `not filtered`: if `self._validation_issues` is non-empty, updates `#validation_issues_summary` with `f"No issue matches filter '{self.validation_issue_filter_mode}' ({len(self._validation_issues)} total)."` instead of `"No validation issues."` (which remains exact when `len(self._validation_issues) == 0` for `test_tui_app.py:911`), then calls `_render_validation_issues_groups()`
examples: (T-6) with 3 warnings and `validation_issue_filter_mode == "error"`, `#validation_issues_summary` reads `"No issue matches filter 'error' (3 total)."`; with 0 total issues it reads `"No validation issues."`
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin._render_validation_issues_groups
req: R-TB2.7
in: S19TuiApp self
out: None
func: when `not filtered`, passes `active_filter=self.validation_issue_filter_mode` and `hidden_total=len(self._validation_issues)` to `panel.render_groups([], {}, truncated=False, active_filter=..., hidden_total=...)` so the filtered-empty panel shows the hidden count and `[ Show All ]` reset button
examples: (T-7) filtering 3 warnings by `"error"` mounts `#issues_empty_show_all` inside `#validation_issues_groups`
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin.on_grouped_issues_panel_reset_filter_requested
req: R-TB2.7
in: S19TuiApp self; GroupedIssuesPanel.ResetFilterRequested _event
out: None
func: resets `self.validation_issue_filter_mode = "all"` and `self._validation_issues_window_start = 0`, calls `self.update_validation_issues_view()`, and focuses the first mounted `IssueRow` (if any) so keyboard triage resumes seamlessly
examples: (T-8) activating `#issues_empty_show_all` restores `validation_issue_filter_mode == "all"`, remounts all 3 warnings, and focuses the first `IssueRow`
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin._update_issues_hex_pane
req: R-TB2.10
in: S19TuiApp self; Optional[int] address
out: None
func: renders the ±6-row window via `deps.render_hex_view_text(self.current_file.mem_map, address, row_bases, None, focus_row_marker_address=address, bytes_per_row=8)` (49-cell 8-byte compact rows with `> ` focus marker on the exact 8-byte half containing `address`, zero new `render.hexview` import), resets `#issues_hex_scroll` horizontal scroll to 0 if present, and keeps `"(issue has no address — nothing to show)"` when `address` is not an int or `current_file` is absent
examples: (T-9) selecting an issue at `0x00000010` renders 49-cell 8-byte lines with `"> 0x00000010  ..."` inside `#issues_hex_pane`; selecting an address-less issue clears to the placeholder
module: s19_app/tui/app/issues_checks.py

ComposeScreensMixin._compose_screen_issues
req: R-TB2.10
in: S19TuiApp self
out: Container screen_issues
func: wraps `_issues_hex_pane` (`Static("", id="issues_hex_pane", markup=False)` with `border_title = "Hex Peek"` preserved for `test_tui_issues_view.py:440`) inside `_issues_hex_scroll = ScrollableContainer(_issues_hex_pane, id="issues_hex_scroll")` with `_issues_hex_scroll.border_title = "Hex Peek"`, and sets compact initial filter button labels `"All"`, `"Errors"`, `"Warnings"`, `"Legend"` on `#validation_issues_filters`
examples: (T-10) `#issues_hex_pane` is a `Static` descendant of `ScrollableContainer#issues_hex_scroll` with `border_title == "Hex Peek"`
module: s19_app/tui/app/compose_screens.py

issues_narrow_and_scroll_css
req: R-TB2.7, R-TB2.9, R-TB2.10
in: Issues Report widgets in `s19_app/tui/styles.tcss` (Batch 2 tail only, zero baseline edits, zero raw hexes)
out: Calm Dark token CSS rules
func: appends rules under the Batch 2 tail: (1) `#validation_issues_filters Button.issues-filter-active` (`background: $bg-elevated; color: $accent-calm; text-style: bold;`) and `.issues-empty-reset-btn` compact styling; (2) `#issues_hex_scroll` (`width: 1fr; height: 100%; border: round $rule; border-title-color: $accent-calm; border-title-background: $bg-panel; overflow-x: auto; overflow-y: auto;`), `#issues_hex_scroll:focus, #issues_hex_scroll:focus-within` (`border: heavy $accent-calm; border-title-color: $accent-calm;`), and `#issues_hex_scroll > #issues_hex_pane` (`width: auto; min-width: 100%; height: auto; border: none; padding: 0 1;`) so 49-cell 8-byte hex rows never wrap and scroll cleanly without double borders; (3) `#workspace_body.width-compact` overrides stacking `#issues_columns` vertically (`#issues_list_stack { width: 100%; height: 2fr; min-height: 10; }`, `#issues_hex_scroll { width: 100%; height: 1fr; min-height: 5; }`) and stacking `.issue-row` vertically (`layout: vertical; border-bottom: solid $bg-elevated;`, full-width `.issue-code-chip` with `min-width: 0; margin-right: 0;`, full-width `.issue-detail` and `.issue-related`) so `80x24` eliminates 9-line crushed cards while keeping `#validation_issues_groups.region.height >= 8`
examples: (T-11) at `80x24`, `#issues_hex_scroll.region.y > #issues_list_stack.region.y`, `#validation_issues_groups.region.height >= 8`, `.issue-row` height is <= 4 rows, and `#issues_hex_pane` renders unwrapped 49-cell lines; at `120x34`, `#issues_hex_scroll.region.x > #issues_list_stack.region.x`
module: s19_app/tui/styles.tcss
