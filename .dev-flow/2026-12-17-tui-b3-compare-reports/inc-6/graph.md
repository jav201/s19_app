# TUI Design 0.8.0 Batch 3, increment 6 graph

The prototype is this graph only, written as the differences from increment 5 (`cad472a49`), updated for E3 findings F-1 through F-7. Four source files are touched (`<= 4` budget): `s19_app/tui/screens_directionb/shared.py`, `s19_app/tui/app/core.py`, `s19_app/tui/app/navigation.py`, and `s19_app/tui/styles.tcss`. Standing-test contracts preserved and explicitly reconciled: (1) `tests/test_u1_inc4_keybar_help_bracket.py:700-740` enforces `0` new `S19TuiApp` `self.*` attribute assignments in `core.py` and `navigation.py` plus frozen `S19TuiApp.BINDINGS` (42), `SCREEN_CONTAINER_IDS`, `_FOCUS_TARGETS`, and `ENABLE_COMMAND_PALETTE` — therefore `MinSizeGuard` holds all state internally and `core.py`/`navigation.py` query `#min_size_guard` directly without adding any `self.*` attribute; (2) `tests/test_u1_inc4_keybar_help_bracket.py:377, 433, 437` is reconciled (test file — uncapped) to expect `"reports_hub"` when `#n1_help` or `?` is triggered on `#screen_reports_hub`, while `ReportViewerScreen`'s `?` chip continues opening `"reports"`; (3) `tests/test_b103_a2l_list_view.py:1169, 1203` tests A2L list layout at `80x13`/`80x14`/`80x18` — with `dock: top;` on `#min_size_guard` scoped to `layer: guard;` and `can_focus = False`, `#workspace_body` retains exact `80`-col geometry (`80x9`/`80x10`/`80x14`) with zero root vertical scrollbar and zero reflow (F-1); (4) `tests/test_import_census.py:272-277, 300-305` pins exact `safe_text` importers and forbids defining `safe_text` or `_CONTROL_SCRUB` — therefore `shared.py` uses a local `_scrub_plain` helper stripping ANSI OSC + 7-bit/8-bit CSI + C0/DEL/C1 (`0x00..0x1F`, `0x7F..0x9F`) paired with `markup=False` on `Static` and `Button(Text(_scrub_plain(label)))` on contextual CTAs (F-5), keeping zero static child `id=` (`test_tui_b2_core_inspection.py:1916-1918`); (5) `s19_app/tui/app/core.py` imports `MinSizeGuard` directly from `..screens_directionb.shared` (zero edits to `screens_directionb/__init__.py`, staying strictly within 4 source files); (6) `MinSizeGuard` never emits raw terminal resize escapes (`CSI 8;h;w t`), imposes zero upper size cap, and guards pre-mount `update_dimensions` safely (F-7); (7) Full Cal focus lands on `#fcc_run_btn` (or `#fcc_table` when rows exist) across BOTH `action_open_full_cal_compare()` (cross-screen and same-screen from `#diff_mode_images`) AND `#diff_mode_full_cal` mode-chip activation via `S19TuiApp.on_diff_hub_header_mode_selected` + `NavigationMixin._open_compare_hub_mode`, while leaving direct `app._set_diff_hub_mode(...)` calls stationary (`test_u1_inc4_keybar_help_bracket.py:214-225`, F-3); (8) all appended CSS lives strictly after line 7227 of `s19_app/tui/styles.tcss` (pure LF, `$` tokens only, zero raw hexes, zero `"light"` strings outside comments, `EmptyStatePanel` framed base rule for `panel_id=None`, F-4, F-6).

## Nodes

MIN_TERMINAL_WIDTH
req: R-TB3.20, R-TB3.21
in: none
out: int
func: module constant `80` defining the minimum supported terminal column floor (no upper cap)
examples: (T-1) `MIN_TERMINAL_WIDTH == 80`
module: s19_app/tui/screens_directionb/shared.py

MIN_TERMINAL_HEIGHT
req: R-TB3.20, R-TB3.21
in: none
out: int
func: module constant `24` defining the minimum supported terminal row floor (no upper cap)
examples: (T-2) `MIN_TERMINAL_HEIGHT == 24`
module: s19_app/tui/screens_directionb/shared.py

MinSizeGuard.compose
req: R-TB3.20
in: MinSizeGuard self
out: ComposeResult
func: non-focusable (`can_focus = False`) overlay container (`id="min_size_guard"`) yielding a centered framed `.min-size-guard-card` containing `markup=False` `Static` labels with non-empty default text (F-7) for title (`#min_size_guard_title`), live vs minimum dimensions (`#min_size_guard_dims`), exact expand delta (`#min_size_guard_delta`), and expansion-welcome reassurance (`#min_size_guard_hint`)
examples: (T-3) mounted `#min_size_guard` has `can_focus is False`, all four `Static` children have `_render_markup is False` and non-empty initial text, and each renders with `region.width > 0 and region.height > 0` when active
module: s19_app/tui/screens_directionb/shared.py

MinSizeGuard.update_dimensions
req: R-TB3.20, R-TB3.21
in: MinSizeGuard self; int width; int height
out: bool
func: evaluates `too_small = (width > 0 and width < self.min_width) or (height > 0 and height < self.min_height)` (treating non-positive unmeasured startup sizes `<= 0` as inactive), toggles `"-active"` class on `self`, guards child `query_one` updates behind `if self.is_mounted:` (F-7) updating `#min_size_guard_dims` (`f"Current: {width} x {height}   Minimum: {self.min_width} x {self.min_height}"`) and `#min_size_guard_delta` (singular/plural `+N col(s)` and/or `+M row(s)` when active, or `"Terminal size OK"` when inactive), and returns `too_small` without emitting any ANSI resize escape
examples: (T-4) `(64, 19)` returns `True` with `"+16 cols, +5 rows"`; `(79, 24)` returns `True` with `"+1 col"`; `(80, 23)` returns `True` with `"+1 row"`; `(80, 24)` and `(320, 90)` return `False` and clear `"-active"`; pre-mount call raises no `NoMatches`
module: s19_app/tui/screens_directionb/shared.py

EmptyStatePanel.compose
req: R-TB3.23
in: EmptyStatePanel self
out: ComposeResult
func: accepts optional backwards-compatible constructor arguments `title: Optional[str] = None`, `prompt: Optional[str] = None`, `panel_id: Optional[str] = "empty_state_panel"`, and `actions: Optional[Sequence[Tuple[str, str]]] = None`, scrubbing ANSI OSC + 7-bit/8-bit CSI + C0/DEL/C1 control bytes (`0x00..0x1F`, `0x7F..0x9F`) via local `_scrub_plain` (never naming `safe_text` or `_CONTROL_SCRUB`, F-5) and rendering `markup=False` title/body `Static` widgets (zero static child `id=`) plus: when `actions is None`, legacy `Load Firmware (^L)` / `Open Project (p)` buttons; when `actions` is non-empty, contextual `.empty-cta-custom` buttons wrapped in `Button(Text(_scrub_plain(label)), compact=True, name=action_id, classes="empty-cta-custom")` so brackets/markup never strip or execute (F-5); when `actions == ()`, omits the `.empty-state-actions` row cleanly
examples: (T-5) zero-arg `EmptyStatePanel()` mounts `#empty_state_panel` with `.empty-cta-load`, `.empty-cta-project`, and `child_ids == []`; `EmptyStatePanel.for_context("[red]No Matches", "Reset.", actions=(("[Clear] \x1b[31m", "clear_filters"),))` mounts with `id is None`, literal `"[Clear] "` button text with zero spans, and `actions=()` omits `.empty-state-actions`
module: s19_app/tui/screens_directionb/shared.py

EmptyStatePanel.for_context
req: R-TB3.23
in: type cls; str title; str prompt; Sequence[Tuple[str, str]] actions; Optional[str] panel_id
out: EmptyStatePanel
func: classmethod factory constructing a contextual framed 3-part `EmptyStatePanel` (default `panel_id=None` to avoid `DuplicateIds` across screens/sub-views) with custom title, guidance prompt, and optional CTA `(label, action_id)` pairs
examples: (T-6) `EmptyStatePanel.for_context("No Diffs", "Run Compare.", actions=(("Run Compare", "run_compare"),))` returns a framed `EmptyStatePanel` with `id is None`
module: s19_app/tui/screens_directionb/shared.py

EmptyStatePanel.on_button_pressed
req: R-TB3.23
in: EmptyStatePanel self; Button.Pressed event
out: None
func: stops button propagation, preserves existing `.empty-cta-load` -> `action_load_file` and `.empty-cta-project` -> `action_load_project` dispatch, and for `.empty-cta-custom` buttons calls `event.stop()` and posts `EmptyStatePanel.ActionSelected(action_id)` carrying `str(event.button.name or "")` (F-5)
examples: (T-7) pressing a contextual `.empty-cta-custom` button stops propagation and posts `EmptyStatePanel.ActionSelected("clear_filters")`
module: s19_app/tui/screens_directionb/shared.py

S19TuiApp.compose
req: R-TB3.20, R-TB3.22
in: S19TuiApp self
out: ComposeResult
func: switches `#screen_reports_hub`'s `WindowSection` help key from `"reports"` to `"reports_hub"` (so focused `?` inside Reports Hub opens the authored Reports Hub guide while keeping legacy `"reports"` on `ReportViewerScreen`), and yields `MinSizeGuard(id="min_size_guard")` on the root screen right after `KeyBar(id="key_bar")` with zero new `self.*` attributes
examples: (T-8) mounted app contains `#min_size_guard` (`MinSizeGuard`) and `#screen_reports_hub._window_help_key == "reports_hub"`
module: s19_app/tui/app/core.py

S19TuiApp.on_mount
req: R-TB3.20, R-TB3.21
in: S19TuiApp self
out: None
func: invokes `self._sync_min_size_guard(self.size.width, self.size.height)` during startup mount so a terminal launched already smaller than `80x24` activates `#min_size_guard` immediately and a terminal launched at `>= 80x24` keeps it hidden
examples: (T-9) launching `S19TuiApp` at `(64, 19)` shows `#min_size_guard.-active` immediately on mount; launching at `(80, 24)` keeps it hidden
module: s19_app/tui/app/core.py

S19TuiApp.on_diff_hub_header_mode_selected
req: R-TB3.22
in: S19TuiApp self; DiffHubHeader.ModeSelected event
out: None
func: overrides `ChecksDiffMixin.on_diff_hub_header_mode_selected` calling `super().on_diff_hub_header_mode_selected(event)` and, when `event.mode == "full_cal"`, schedules `self.call_after_refresh(self._land_full_cal_focus)` so clicking or pressing Enter on `#diff_mode_full_cal` lands focus cleanly on `#fcc_table` / `#fcc_run_btn` (never `#fcc_swap_btn`) while keeping direct `_set_diff_hub_mode(...)` calls stationary (F-3)
examples: (T-10) clicking `#diff_mode_full_cal` moves focus from `#diff_mode_full_cal` onto `#fcc_run_btn` (or `#fcc_table` when populated)
module: s19_app/tui/app/core.py

NavigationMixin._sync_min_size_guard
req: R-TB3.20, R-TB3.21
in: S19TuiApp self; int width; int height
out: None
func: queries `#min_size_guard` (tolerating unmounted trees safely) and calls `guard.update_dimensions(width, height)` with zero new `self.*` attributes
examples: (T-11) `_sync_min_size_guard(70, 24)` activates `#min_size_guard`; `_sync_min_size_guard(200, 44)` deactivates it
module: s19_app/tui/app/navigation.py

NavigationMixin.on_resize
req: R-TB3.20, R-TB3.21
in: S19TuiApp self; events.Resize event
out: None
func: calls `self._sync_min_size_guard(event.size.width, event.size.height)` alongside existing `_apply_width_regime` and `_apply_diff_regime` so live shrink/expand transitions activate and dismiss `#min_size_guard` immediately using fresh `event.size` dimensions
examples: (T-12) `await pilot.resize_terminal(64, 19)` activates `#min_size_guard`, and `await pilot.resize_terminal(80, 24)` hides it immediately with active screen and input text preserved
module: s19_app/tui/app/navigation.py

NavigationMixin._active_window_help_key
req: R-TB3.22
in: S19TuiApp self
out: Optional[str]
func: returns `"reports_hub"` (instead of legacy `"reports"`) whenever `#screen_reports_hub` is mounted and not hidden, so `#n1_help` opens the authored `WINDOW_HELP_SECTIONS["reports_hub"]` modal
examples: (T-13) with Reports Hub open, `app._active_window_help_key() == "reports_hub"` and clicking `#n1_help` pushes `WindowHelpScreen("reports_hub")`
module: s19_app/tui/app/navigation.py

NavigationMixin._open_compare_hub_mode
req: R-TB3.22
in: S19TuiApp self; str mode
out: None
func: activates `diff` in `mode`, syncs header + top menu, and when `mode == "full_cal"` schedules `self.call_after_refresh(self._land_full_cal_focus)` so same-screen `action_open_full_cal_compare()` (e.g. from `#diff_mode_images`) also lands focus on `#fcc_run_btn` / `#fcc_table` (F-3)
examples: (T-14) invoking `app.action_open_full_cal_compare()` while already on `diff` with focus on `#diff_mode_images` lands focus on `#fcc_run_btn`
module: s19_app/tui/app/navigation.py

NavigationMixin._resolve_subview_focus_target
req: R-TB3.22
in: S19TuiApp self
out: Optional[Widget]
func: when `panel_selector == "#full_cal_compare_panel"`, prefers `#fcc_table` (when `panel.has_comparison()` and `table.row_count > 0` and focusable/visible) else `#fcc_run_btn` (primary Compare action — non-Input so single-key bindings stay live per `R-U1.9`/`R-U1.16`), preventing landing focus from falling onto `#fcc_swap_btn`; paired helper `_land_full_cal_focus()` applies that target safely when `_active_screen_key == "diff"`, `_diff_hub_mode == "full_cal"`, `not _n1_open_group`, and `len(self.screen_stack) == 1` (F-3)
examples: (T-15) `app.action_open_full_cal_compare()` lands focus on `#fcc_run_btn` when unloaded (and `#fcc_table` when rows are present), never on `#fcc_swap_btn`
module: s19_app/tui/app/navigation.py

b3_min_size_guard_and_empty_css
req: R-TB3.20, R-TB3.21, R-TB3.23
in: styles.tcss CALM_DARK_THEME tokens
out: tokenized CSS rules
func: appends pure-LF `$`-token-only rules strictly after line 7227 (zero raw hexes, zero `"light"` strings outside comments): adds `guard` to `Screen { layers: base overlay guard; }`, styles `#min_size_guard` (`layer: guard; dock: top; display: none; width: 100%; height: 100%; background: $bg-base; align: center middle; padding: 1 2;`, F-1) and `#min_size_guard.-active { display: block; }` with centered `.min-size-guard-card` (`border: heavy $warn; background: $bg-panel; color: $fg-base; width: 100%; max-width: 72; height: auto; padding: 1 2;`, F-2) and `.min-size-guard-card Static { width: 100%; height: auto; }` + styled title/dims/delta/hint lines, appends `EmptyStatePanel` framed base & `.hidden` rules so `panel_id=None` contextual cards render identically framed (F-4), plus `.empty-cta-custom` matching `.empty-cta-load` with `:focus` `$accent-calm`/`$bg-base` bold underline
examples: (T-16) `0` raw hex literals in `styles.tcss`, `navigation.py`, and all added/modified symbols of `shared.py` (outside pinned `PATCH_TEAL`) & `core.py` (outside `build_calm_dark_theme()`) with `tui_lint --strict` `0E/0W` across 138 files (F-6); `#min_size_guard` covers exact `(0, 0, w, h)` with zero root scrollbar and positive label regions below `80x24`, and `display: none` at `>= 80x24`
module: s19_app/tui/styles.tcss
