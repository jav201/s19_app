# TUI Design 0.8.0 Batch 2, increment 3 graph

The prototype is this graph only, written as the differences from increment 2 (`9f634b972`), updated for E3 findings F-1 through F-7. Four source files are touched (`<= 4` budget): `s19_app/tui/issues_view.py`, `s19_app/tui/app/issues_checks.py`, `s19_app/tui/app/compose_screens.py`, and `s19_app/tui/styles.tcss`. Standing-contract continuity: (1) `#issues_hex_pane` remains a `Static` with `border_title = "Hex Peek"` wrapped inside `ScrollableContainer(id="issues_hex_scroll")` (`test_tui_issues_view.py:440`, `test_tui_directionb.py:2172`, `test_b101_reach_and_reports_escape.py:1126`); (2) when `self._validation_issues` is genuinely empty (`total == 0`), `#validation_issues_summary` still renders plain `str` `"No validation issues."` (`test_tui_app.py:911`) while the filtered-empty branch uses `safe_text(...)` for C-17 safety (F-5); (3) all 4 filter buttons stay 1-row and `x + width <= 80` at `80x24` (`test_u1_inc1_shell_chrome.py:563-566`), calling `btn.refresh(layout=True)` after mutating `btn.label` so Textual 8 never clips live counts (F-3), and `#validation_issues_groups.region.height >= 8` at `80x24`; (4) `IssueRow.on_key` restricts keyboard travel to `up`/`down`/`enter` matching `RegionRow` / `LLR-115.4` so global `j`/`k` (`k Legend` in `#key_bar`) stay unobstructed (F-4); (5) `core.py` is NOT touched — `[ Show All ]` posts `GroupedIssuesPanel.ResetFilterRequested` handled by `IssuesChecksMixin.on_grouped_issues_panel_reset_filter_requested`; (6) `_update_issues_hex_pane` passes literal `bytes_per_row=8` (zero new `render.hexview` import) and scrolls `#issues_hex_scroll` to the `> ` target line (F-7); (7) all 794 baseline rules in `styles.tcss` remain 100% untouched (`test_r_tb1_6`) and all appended Batch 2 CSS rules use valid `CALM_DARK_THEME` `$` tokens (`$btn-surface`, `$accent-calm`, `$bg-base`, `$rule`, `$bg-panel`, 0 raw hexes, F-1/F-2/F-6); (8) frozen core engines untouched, C-7 presentational purity & C-17 markup safety preserved, 0 new `S19TuiApp` attributes or bindings (`BINDINGS == 42`).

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
func: keeps `enter` -> `event.stop(); self.post_message(self.Selected(self.address))`; adds `up` and `down` keyboard travel across sibling `IssueRow` widgets (`sibs = [c for c in self.parent.children if isinstance(c, IssueRow)]` with `if self not in sibs: return`, matching `RegionRow` / `LLR-115.4` per F-4 so global `j`/`k` bindings stay unobstructed), clamping cleanly at ends, moving focus with `target.focus(); target.scroll_visible()`, and calling `event.stop()`
examples: (T-2) on a 3-row panel `[E0, W0, I0]`, pressing `down` from `E0` focuses `W0`, `down` focuses `I0`, `down` at `I0` stays on `I0`, `up` retreats cleanly to `W0` -> `E0`, and pressing `k` opens Legend cleanly
module: s19_app/tui/issues_view.py

GroupedIssuesPanel.render_groups
req: R-TB2.7
in: GroupedIssuesPanel self; Sequence[ValidationIssue] window_issues; Dict[ValidationSeverity, int] group_counts; bool truncated = False; str active_filter = "all"; int hidden_total = 0
out: None
func: when `not window_issues and not any(group_counts.values())`: if `hidden_total > 0 and active_filter != "all"`, mounts a warning `Static(safe_text(f"No issue matches filter '{active_filter}' ({hidden_total} total)."), classes="issues-empty-note sev-warning")` and a compact focusable `Button("Show All", compact=True, classes="issues-empty-reset-btn")` (class-identified, no static ID, so rapid synchronous re-renders never hit Textual `DuplicateIds`); otherwise keeps mounting `Static(safe_text(self.EMPTY_TEXT), classes="issues-empty-note sev-neutral")`; preserves existing non-empty grouping and `_GROUP_DISPLAY_MAX` cap untouched
examples: (T-3) `panel.render_groups([], {}, active_filter="error", hidden_total=3)` mounts `"No issue matches filter 'error' (3 total)."` and focusable `.issues-empty-reset-btn` button; `panel.render_groups([], {})` mounts `EMPTY_TEXT` with 0 buttons
module: s19_app/tui/issues_view.py

GroupedIssuesPanel.on_button_pressed
req: R-TB2.7
in: GroupedIssuesPanel self; Button.Pressed event
out: None
func: intercepts presses from `Button.issues-empty-reset-btn`, calls `event.stop()`, and posts `self.ResetFilterRequested()` so `IssuesChecksMixin` resets the active filter without touching `core.py`
examples: (T-4) pressing Enter or clicking `.issues-empty-reset-btn` emits `GroupedIssuesPanel.ResetFilterRequested`
module: s19_app/tui/issues_view.py

IssuesChecksMixin._update_issues_filter_buttons
req: R-TB2.7
in: S19TuiApp self; int total; int errors; int warnings
out: None
func: updates `#issues_filter_all` (`f"All ({total})"`), `#issues_filter_error` (`f"Errors ({errors})"`), and `#issues_filter_warning` (`f"Warnings ({warnings})"`) labels, calls `btn.refresh(layout=True)` on each button so Textual 8 recomputes auto-width without truncating counts (F-3), and toggles `.issues-filter-active` on the button matching `self.validation_issue_filter_mode` (`"all"`/`"error"`/`"warning"`), guarded against absent/mocked widgets (`query_one` returning `None` or raising in headless unit tests)
examples: (T-5) with 1 error + 2 warnings and `validation_issue_filter_mode == "error"`, `#issues_filter_all` reads `"All (3)"`, `#issues_filter_error` reads `"Errors (1)"` with `issues-filter-active` and unclipped layout width, and `#issues_filter_warning` reads `"Warnings (2)"`
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin.update_validation_issues_view
req: R-TB2.7
in: S19TuiApp self
out: None
func: calls `_update_issues_filter_buttons(len(self._validation_issues), error_count, warning_count)` on every update; when `not filtered`: if `self._validation_issues` is non-empty, updates `#validation_issues_summary` with `safe_text(f"No issue matches filter '{self.validation_issue_filter_mode}' ({len(self._validation_issues)} total).")` (C-17 markup-safe per F-5) instead of `"No validation issues."` (which remains plain `str` when `len(self._validation_issues) == 0` for `test_tui_app.py:911`), then calls `_render_validation_issues_groups()`
examples: (T-6) with 3 warnings and `validation_issue_filter_mode == "error"`, `#validation_issues_summary` renders `safe_text("No issue matches filter 'error' (3 total).")`; with 0 total issues it updates `"No validation issues."`; hostile filter string `[bold]x[/bad]` renders literal without `MarkupError`
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin._render_validation_issues_groups
req: R-TB2.7
in: S19TuiApp self
out: None
func: when `not filtered`, passes `active_filter=self.validation_issue_filter_mode` and `hidden_total=len(self._validation_issues)` to `panel.render_groups([], {}, truncated=False, active_filter=..., hidden_total=...)` so the filtered-empty panel shows the hidden count and `[ Show All ]` reset button
examples: (T-7) filtering 3 warnings by `"error"` mounts `.issues-empty-reset-btn` inside `#validation_issues_groups`
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin.on_grouped_issues_panel_reset_filter_requested
req: R-TB2.7
in: S19TuiApp self; GroupedIssuesPanel.ResetFilterRequested _event
out: None
func: resets `self.validation_issue_filter_mode = "all"` and `self._validation_issues_window_start = 0`, calls `self.update_validation_issues_view()`, and focuses the first mounted `IssueRow` (if any) so keyboard triage resumes seamlessly
examples: (T-8) activating `.issues-empty-reset-btn` restores `validation_issue_filter_mode == "all"`, remounts all 3 warnings, and focuses the first `IssueRow`
module: s19_app/tui/app/issues_checks.py

IssuesChecksMixin._update_issues_hex_pane
req: R-TB2.10
in: S19TuiApp self; Optional[int] address
out: None
func: renders the ±6-row window via `rendered = deps.render_hex_view_text(self.current_file.mem_map, address, row_bases, None, focus_row_marker_address=address, bytes_per_row=8)` (49-cell 8-byte compact rows with `> ` focus marker on the exact 8-byte half containing `address`, zero new `render.hexview` import), finds the line index `target_line` starting with `"> "` in `rendered.plain.splitlines()` and calls `scroll.scroll_to(x=0, y=max(0, target_line - 1), animate=False)` on `#issues_hex_scroll` (F-7) so `> 0x...` is immediately visible even inside the 3-row interior at `80x24`; on placeholder (`address` not an int or no `current_file`), updates `"(issue has no address — nothing to show)"` and scrolls `#issues_hex_scroll` to `(0, 0)`
examples: (T-9) selecting an issue at `0x00000100` at `80x24` renders 49-cell 8-byte lines with `"> 0x00000100  ..."` scrolled into the visible rows of `#issues_hex_scroll`; selecting an address-less issue clears to the placeholder at `(0, 0)`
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
func: appends rules under the Batch 2 tail using strictly defined `CALM_DARK_THEME` variables (F-1/F-2/F-6): (1) `#validation_issues_filters Button.issues-filter-active` (`background: $btn-surface; color: $accent-calm; text-style: bold;`), `#validation_issues_filters Button.issues-filter-active:focus` (`background: $accent-calm; color: $bg-base; text-style: bold underline;`), `.issues-empty-reset-btn` (`margin: 0 1; background: $btn-surface; color: $accent-calm;`), and `.issues-empty-reset-btn:focus` (`background: $accent-calm; color: $bg-base; text-style: bold underline;`); (2) `#issues_hex_scroll` (`width: 1fr; height: 100%; border: round $rule; border-title-color: $accent-calm; border-title-background: $bg-panel; overflow-x: auto; overflow-y: auto;`), `#issues_hex_scroll:focus, #issues_hex_scroll:focus-within` (`border: heavy $accent-calm; border-title-color: $accent-calm;`), and `#issues_hex_scroll > #issues_hex_pane` (`width: auto; min-width: 100%; height: auto; border: none; padding: 0 1;`); (3) `#workspace_body.width-compact` overrides stacking `#issues_columns` vertically (`#issues_list_stack { width: 100%; height: 2fr; min-height: 10; }`, `#issues_hex_scroll { width: 100%; height: 1fr; min-height: 5; }`) and stacking `.issue-row` vertically (`layout: vertical; padding: 0 1;` without `border-bottom` so cards stay `<= 4` rows tall per F-6, full-width `.issue-code-chip` with `min-width: 0; margin-right: 0;`, full-width `.issue-detail` and `.issue-related`)
examples: (T-11) at `80x24`, `#issues_hex_scroll.region.y > #issues_list_stack.region.y`, `#validation_issues_groups.region.height >= 8`, `.issue-row` height is <= 4 rows, `#validation_issues_filters Button.issues-filter-active:focus` keeps dual-channel `$accent-calm`/`$bg-base` focus styling, and at `120x34` `#issues_hex_scroll.region.x > #issues_list_stack.region.x`
module: s19_app/tui/styles.tcss
