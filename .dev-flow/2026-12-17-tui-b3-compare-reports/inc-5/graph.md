# TUI Design 0.8.0 Batch 3, increment 5 graph

The prototype is this graph only, written as the differences from increment 4 (`27f80e9cb`), updated for E3 findings F-1 through F-7. Four source files are touched (`<= 4` budget): `s19_app/tui/screens_directionb/report_hub.py`, `s19_app/tui/app/reports.py`, `s19_app/tui/window_help.py`, and `s19_app/tui/styles.tcss`. Standing-test contracts preserved and explicitly reconciled (tests are uncapped): (1) `tests/test_tui_report_hub.py` requires `#rpt_hub_recent` to remain a `Static` (`markup=False`) containing every full literal recent report filename (`written_path.name in out["gen_recent"]`, `_HOSTILE_RECENT_NAME in recent_plain`, zero `@click` spans), `rpt-hub-narrow` strictly `< 85`, positive regions at `80x24` & `120x34`, and C-7 purity (zero service imports, zero stock `Input` imports/calls in `report_hub.py`); (2) standing help/keybar pins reconciled across `tests/test_window_usage_help.py` (`_ALL_SECTION_KEYS`, `_PINNED_STEP_COUNTS`), `tests/test_b101_help_legend_docs.py` (`SECTION_KEYS`, `_SECTION_WINDOW["reports_hub"] = None`, F-4), `tests/test_changes_file_notation_help.py` (`_ALL_KEYS`, F-4), `tests/test_b97_key_bar.py` (`test_tc_b97_66_table_stores_no_labels` allowlist), `tests/test_u1_inc4_keybar_help_bracket.py` (line 718-738 allowlist, F-4), and `tests/test_tui_b3_compare_reports.py::test_r_tb3_2` (probing `#rpt_hub_refresh_button` for generic `.rpt-hub-action-btn` and `("#0a0e1b", "#e9e9e9")` on `#rpt_hub_fmt_both.-selected:focus`); (3) `window_help._container_id` maps `"patch_cdfx"` -> `"cdfx_import_panel"` via `_SUBVIEW_CONTAINER_IDS` outside the four key-bar tables so `KeyBar.on_mount` never queries non-existent `#screen_patch_cdfx` (F-1); (4) `app/navigation.py::_active_window_help_key()` stays untouched in Inc 5 (returning `"reports"` until wired to `"reports_hub"` in Inc 6); (5) `app/reports.py` never imports `safe_text` (`test_import_census.py`, F-5), resolves relative `dest_input` strictly against `self.base_dir` after `expanduser()` with zero CWD fallback, enforces bounded-`stop_at` symlink/reparse rejection on scan, batch generation (pre-dispatch, blocking symlink parent traversal, F-3), and `OpenRecentRequested` (also rejecting `[`/control-char filenames and escaping header label via `rich.markup.escape`, F-5), runs `generate_selected_reports` in a non-blocking exclusive worker (`run_worker(..., exclusive=True, group="reports_hub_gen")`) on shallow-copied `ab_diff` maps checking `panel is not None and panel.is_mounted and panel._gen_seq == seq` AND `#screen_reports_hub` visibility (F-6), and reports only bounded `type(exc).__name__`; (6) all appended CSS lives strictly after line 7151 of `s19_app/tui/styles.tcss` (pure LF, `$` tokens only, zero raw `#RRGGBB` literals, zero `"light"` strings outside comments, `#report_hub_panel`-scoped selectors with explicit `-compact-split` `.rpt-hub-detail-scroll { width: 1fr; height: 100%; }` and `min-width: 70` on `.rpt-hub-catalog-pane` outside `-compact-split`, F-2, F-7).

## Nodes

ReportHubPanel.compose
req: R-TB3.16, R-TB3.17
in: ReportHubPanel self
out: ComposeResult
func: initializes `self._gen_seq: int = 0` and `self._recent_index: int = 0`, marks `#rpt_hub_gen_selected_button` with `classes="rpt-hub-action-btn -primary"`, keeps `#rpt_hub_recent` as `Static(..., markup=False)` inside `#rpt_hub_recent_scroll`, defines `OpenRecentRequested(Message)` carrying `path: Any`, and preserves all pinned widget IDs and zero stock `Input` usage
examples: (T-1) mounted `#report_hub_panel` carries `-primary` on `#rpt_hub_gen_selected_button`, keeps `#rpt_hub_recent` as `Static` with `markup=False`, and exposes `OpenRecentRequested`
module: s19_app/tui/screens_directionb/report_hub.py

ReportHubPanel._apply_width_class
req: R-TB3.16, R-TB3.17
in: ReportHubPanel self; int width
out: None
func: preserves `rpt-hub-narrow` strictly at `width < _REPORT_HUB_NARROW_COLS` (`85`), toggles additive `"-compact-split"` strictly at `width < _REPORT_HUB_COMPACT_SPLIT_COLS` (`110`, stacking `#rpt_hub_catalog_pane` above `#rpt_hub_detail_pane` so `#rpt_hub_table` uses full width with `max_scroll_x == 0`), and toggles `"-wide"` at `width >= 120` for clean side-by-side catalog + docked detail/recent layout
examples: (T-2) at `80x24` both `rpt-hub-narrow` and `-compact-split` are True; at `104x30` only `-compact-split` is True; at `110x30`, `120x34`, and `200x44` `-compact-split` is False (`-wide` True at `>= 120`) and `#rpt_hub_table.max_scroll_x == 0` across all sizes
module: s19_app/tui/screens_directionb/report_hub.py

ReportHubPanel.invalidate_gen
req: R-TB3.18
in: ReportHubPanel self
out: None
func: bumps monotonic `self._gen_seq += 1` so any in-flight off-thread batch report generation discards stale UI status/refresh updates on completion
examples: (T-3) calling `panel.invalidate_gen()` increments `panel._gen_seq` by 1
module: s19_app/tui/screens_directionb/report_hub.py

ReportHubPanel._render_recent
req: R-TB3.17
in: ReportHubPanel self
out: None
func: clamps `self._recent_index` within visible recent entries `self._recent_reports[:_MAX_RECENT_DISPLAY]`, renders a compact single-line header `RECENT REPORTS (<n>) · Enter open` and one strictly non-wrapping line per recent file (`▸ <name>` for the selected row, `· <name>` for others) joined by `"\n"` with NO trailing newline (F-7) using `safe_text(name)` so full filenames remain intact and C-17 markup-safe
examples: (T-4) rendering 4 timestamped recent report paths emits exactly 5 lines (header + 4 rows, no trailing newline) with `▸ ` on row `_recent_index` and full literal filenames preserved
module: s19_app/tui/screens_directionb/report_hub.py

ReportHubPanel.on_key
req: R-TB3.17
in: ReportHubPanel self; events.Key event
out: None
func: guards `len(self.app.screen_stack) == 1` and `not self.has_class("hidden")`; when `self.app.focused is recent_scroll` (never when `OsClipboardInput` has focus) and visible recent reports `self._recent_reports[:_MAX_RECENT_DISPLAY]` are non-empty, handles `down`/`up` by stopping the event (`event.stop()`, `event.prevent_default()`), updating and clamping `self._recent_index`, re-rendering `_render_recent()`, and scrolling `#rpt_hub_recent_scroll` to keep the selected line in view (F-7); handles `enter` by stopping the event and posting `self.OpenRecentRequested(visible[self._recent_index])`
examples: (T-5) focusing `#rpt_hub_recent_scroll` and pressing `down` stops the key event, advances `_recent_index` from `0` to `1`, and keeps row 1 scrolled in view; pressing `enter` posts `OpenRecentRequested` with `self._recent_reports[1]`
module: s19_app/tui/screens_directionb/report_hub.py

ReportsMixin._resolve_reports_hub_dest_input
req: R-TB3.18
in: S19TuiApp self; Optional[str] dest_input
out: Optional[str]
func: trims `dest_input`, returns `None` if blank, preserves NUL-containing strings verbatim for service refusal, runs `path_obj = Path(stripped).expanduser()` BEFORE checking `is_absolute()`, and whenever `not path_obj.is_absolute()` unconditionally returns `str(self.base_dir / path_obj)` with ZERO CWD fallback (F-3)
examples: (T-6) relative `"rel_reports"` resolves to `str(self.base_dir / "rel_reports")` even when a same-named `"rel_reports"` directory exists in process CWD; `"~/..."` expands home before absolute check
module: s19_app/tui/app/reports.py

ReportsMixin._is_reports_hub_symlink_or_reparse
req: R-TB3.17, R-TB3.18
in: S19TuiApp self; Path candidate
out: bool
func: checks whether `candidate` is a symlink (`os.lstat` / `candidate.is_symlink()`) or traverses any symlink/reparse parent component via `_path_traverses_reparse_point(candidate, stop_at=stop_at)` where `stop_at` is `self.base_dir` when `candidate.is_relative_to(self.base_dir)` with no `".."` parts else `None` (F-3), failing closed on `OSError`
examples: (T-7) returns True for both direct symlink `base_dir / "link"` and nested child under symlink parent `base_dir / "link_dir" / "sub"`, and False for real directories under `self.base_dir` even when OS `/tmp` lives under a symlinked parent
module: s19_app/tui/app/reports.py

ReportsMixin._resolve_reports_hub_scan_dir
req: R-TB3.18
in: S19TuiApp self; Optional[str] dest_input; Optional[Path] project_dir
out: Optional[Path]
func: when explicit non-blank `dest_input` is supplied, resolves via `_resolve_reports_hub_dest_input` and returns `candidate` ONLY if it has no NUL byte, passes `not self._is_reports_hub_symlink_or_reparse(candidate)`, and `candidate.is_dir()` — returning `None` (never falling through to `project_dir`, F-3) when an explicit `dest_input` is refused; only falls back to `project_dir / REPORTS_DIR_NAME` when `dest_input` is blank/None
examples: (T-8) existing relative dir `"rel_reports"` under `self.base_dir` returns `self.base_dir / "rel_reports"`; symlink explicit dest returns `None` even when `project_dir` is active
module: s19_app/tui/app/reports.py

ReportsMixin._build_report_session_snapshot
req: R-TB3.18
in: S19TuiApp self; Optional[str] dest_input
out: ReportSessionSnapshot
func: captures immutable session snapshot including shallow-copied `dict(ab_panel.mem_map_a)` and `dict(ab_panel.mem_map_b)` when present (F-6) so off-thread batch generation never reads live mutable A2B dicts
examples: (T-9) `snapshot.ab_diff_mem_map_a` is a distinct dict copy from `ab_panel.mem_map_a`
module: s19_app/tui/app/reports.py

ReportsMixin._refresh_reports_hub
req: R-TB3.18
in: S19TuiApp self; Optional[str] dest_input; bool _from_gen
out: None
func: when called externally (`_from_gen=False`), calls `panel.invalidate_gen()` so an `Escape` -> reopen or manual Refresh race invalidates any prior in-flight generation (F-6), then rebuilds catalog and recent list into `panel.render_catalog`
examples: (T-10) reopening Reports Hub after Escape calls `_refresh_reports_hub()` which bumps `_gen_seq` and drops any stale in-flight worker completion
module: s19_app/tui/app/reports.py

ReportsMixin.on_report_hub_panel_generate_requested
req: R-TB3.18
in: S19TuiApp self; ReportHubPanel.GenerateRequested event
out: None
func: synchronous handler (never importing `safe_text`, F-5) that resolves `resolved_dest = self._resolve_reports_hub_dest_input(dest_clean)`, guards `panel is None` cleanly (F-6), rejects explicit destinations failing `_is_reports_hub_symlink_or_reparse` BEFORE dispatching to `generate_selected_reports` (logging `refused` and setting warning status with 0 files written, F-3), snapshots session via `_build_report_session_snapshot`, bumps `panel._gen_seq += 1` (`seq`), sets `"Generating selected reports..."`, and schedules `self.run_worker(_run_hub_generate(), exclusive=True, group="reports_hub_gen")` calling `await asyncio.to_thread(generate_selected_reports, snapshot, event.report_ids, fmt=event.fmt, dest_input=resolved_dest)`; checks `panel is not None and panel.is_mounted and panel._gen_seq == seq` AND `#screen_reports_hub` not `.hidden` (F-6) on BOTH exception (reporting bounded `f"Reports Hub failed: {type(exc).__name__}"`) and completion (logging metadata, calling `_refresh_reports_hub(dest_input=dest_clean, _from_gen=True)`, and reporting summary/refusal)
examples: (T-11) pressing `#rpt_hub_close_button` OR `Escape` mid-flight closes `#screen_reports_hub` immediately and drops stale worker completion; symlink parent `"link_dir/sub"` is refused with 0 files written; `RuntimeError("/secret/path")` surfaces `"Reports Hub failed: RuntimeError"` without leaking the path
module: s19_app/tui/app/reports.py

ReportsMixin.on_report_hub_panel_open_recent_requested
req: R-TB3.17
in: S19TuiApp self; ReportHubPanel.OpenRecentRequested event
out: None
func: validates `event.path` AND every sibling path added to `ordered_reports` via `os.lstat` (`not stat.S_ISLNK` and `stat.S_ISREG`), `not self._is_reports_hub_symlink_or_reparse(p)`, `"\x00" not in str(p)`, `p.suffix.lower() in {".md", ".html"}`, and rejects filenames containing `"["` or control chars (`ord(c) < 32 or ord(c) == 127`, F-5) with a warning status; for valid files escapes the viewer header label via `rich.markup.escape(self.current_project or "Reports Hub")` and pushes `ReportViewerScreen(safe_label, ordered_reports, declared_regions=self._declared_regions)` with the selected file at index 0
examples: (T-12) pressing `enter` on a generated `.md` file opens `ReportViewerScreen` with `reports[0] == selected_path`; symlink file or `[red]evil[@click=app.quit]-report.md` posts warning status and pushes no modal
module: s19_app/tui/app/reports.py

ReportsMixin.on_report_hub_panel_close_requested
req: R-TB3.18
in: S19TuiApp self; ReportHubPanel.CloseRequested event
out: None
func: invokes `panel.invalidate_gen()` on `#report_hub_panel` (guarded for missing panel) before restoring the prior rail screen via `action_show_screen(target)` so any in-flight batch generation cannot clobber UI state after close
examples: (T-13) clicking `#rpt_hub_close_button` bumps `panel._gen_seq` and hides `#screen_reports_hub`
module: s19_app/tui/app/reports.py

WINDOW_HELP_SECTIONS
req: R-TB3.19
in: none
out: Mapping[str, Mapping[str, object]]
func: adds authored `"reports_hub"` entry (`title="Reports Hub"`, 11 concise non-empty steps free of Markdown marks, requirement IDs, and unbacked backticked keys per F-4, covering destination folder, format chips, selection toggles, batch generate, refresh, close, catalog columns, detail card, recent reports Enter open, and `?` help) guaranteeing overflow scroll (`max_scroll_y >= 2`) at `80x24`
examples: (T-14) `open_window_help(app, "reports_hub")` opens `WindowHelpScreen` titled `"Reports Hub"` with `max_scroll_y >= 2` at `80x24` and passes `_census_defects`, `_numbering_defects`, and `_key_defects`
module: s19_app/tui/window_help.py

HELP_KEY_WINDOW
req: R-TB3.19
in: none
out: Mapping[str, Optional[str]]
func: maps `"reports_hub": None` so `set(HELP_KEY_WINDOW) == set(WINDOW_HELP_SECTIONS)` stays exact without referencing a non-existent `WINDOW_KEYS` key
examples: (T-15) `"reports_hub" in HELP_KEY_WINDOW and HELP_KEY_WINDOW["reports_hub"] is None`
module: s19_app/tui/window_help.py

_container_id
req: R-TB3.19
in: App app; str window
out: str
func: consults `_SUBVIEW_CONTAINER_IDS = {"patch_cdfx": "cdfx_import_panel"}` (declared outside `GLOBAL_KEYS`/`WINDOW_KEYS`/`WINDOW_GO_KEYS`/`SUBVIEW_KEYS` per F-1) before falling back to `app.SCREEN_CONTAINER_IDS.get(window, f"screen_{window}")` so `owner_widget`, `KeyBar.on_mount`, `KeyBar._owner_live`, and `KeyBar.run_token` resolve `#cdfx_import_panel` cleanly without raising `NoMatches` for `#screen_patch_cdfx`
examples: (T-16) `_container_id(app, "patch_cdfx") == "cdfx_import_panel"` and `KeyBar.on_mount()` completes with zero `NoMatches`
module: s19_app/tui/window_help.py

SUBVIEW_KEYS
req: R-TB3.19
in: none
out: Mapping[str, Tuple[KeyEntry, ...]]
func: populates `SUBVIEW_KEYS["patch_cdfx"]` with live `CdfxImportPanel` bindings `(KeyEntry("ctrl+e", owner="#cdfx_import_panel"), KeyEntry("m", owner="#cdfx_import_panel"), KeyEntry("ctrl+c", owner="#cdfx_import_panel"))` resolved dynamically from `CdfxImportPanel.BINDINGS` (zero hardcoded labels; 58 total Row 2 cells `<= 80`, F-1)
examples: (T-17) opening Import CDFX paints `"Import CDFX"`, `"^e Export JSON"`, `"m More actions"`, and `"^c Copy row"` on KeyBar Row 2 with `dropped == 0` at `80x24`
module: s19_app/tui/window_help.py

b3_reports_hub_css
req: R-TB3.16, R-TB3.17, R-TB3.19
in: styles.tcss CALM_DARK_THEME tokens
out: tokenized CSS rules
func: appends pure-LF `$`-token-only rules strictly after line 7151 scoped under `#report_hub_panel` (zero raw hexes, zero `"light"` strings outside comments, F-7): `#rpt_hub_dest` `min-width: 14; max-width: 72;`, `#rpt_hub_dest_row`/`#rpt_hub_action_row` `overflow-x: auto; scrollbar-size-horizontal: 0;`, `.rpt-hub-action-btn.-primary` fill (`$accent-calm`/`$bg-base`) and `:focus` (`$fg-base`/`$bg-base` bold underline), `.rpt-hub-fmt-chip.-selected:focus` (`$fg-base`/`$bg-base` bold underline), `.rpt-hub-detail-scroll:focus` (`$odd-row` + `outline-left: thick $accent-calm`, preserving any `border-left`, F-2), `#rpt_hub_recent` (`width: auto; min-width: 100%; height: auto; text-wrap: nowrap;`) inside `#rpt_hub_recent_scroll { overflow-x: auto; }`, `.rpt-hub-catalog-pane { min-width: 70; }` closing the `110..116` dead-zone (F-7), `-compact-split` (`< 110`) vertical `#rpt_hub_split` with `#rpt_hub_catalog_pane { width: 100%; min-width: 0; height: 2fr; margin-right: 0; }`, `#rpt_hub_detail_pane { width: 100%; height: 1fr; layout: horizontal; }`, `.rpt-hub-detail-scroll { width: 1fr; height: 100%; }`, and `#rpt_hub_recent_scroll { border-top: none; border-left: solid $rule; }` (F-2), plus `-wide` (`>= 120`) docked catalog `3fr` + detail/recent `2fr` (`min-width: 44`)
examples: (T-18) zero raw hex literals across `styles.tcss` and `report_hub.py`/`reports.py`/`window_help.py`; `#rpt_hub_detail_scroll` and `#rpt_hub_recent_scroll` stay visible (`rw > 0 and rh > 0`) at `80x24`/`104x30` with distinct `:focus` bg + thick outline; `#rpt_hub_recent` stays strictly 1 line per entry (`height == line_count`)
module: s19_app/tui/styles.tcss
