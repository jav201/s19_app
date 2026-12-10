# Code-Wire delta — Batch U1 Inc 1 Variant B Shell Chrome & Collapsible Log Drawer (Post-E3)

Stage E2/E3. Base `main @ aa0c4537b`. Source file budget: `3/4` (`s19_app/tui/app/core.py`, `s19_app/tui/app/shell.py`, `s19_app/tui/styles.tcss`). All 10 E3 findings ruled in `E3-rulings.md` and folded below.

**Shared DOM, CSS & Law-Guard contracts preserved:**
- `#workspace_status_bar` keeps `#status_line`, `#status_text`, `#status_context`, `#progress_bar`, `#log_line_1`..`#log_line_4` mounted.
- `#progress_bar` is placed inline inside `#status_line` with `display: none` when idle; `ShellMixin.set_progress` (the sole AST-permitted `#progress_bar` seam per `LLR-176.2a`) toggles `"-busy"` on `#progress_bar` and `#status_line` based on `bool(self._busy.runs)`.
- `#log_line_1`..`#log_line_4` sit inside `#status_log_drawer` (`display: none` by default; `.-open { display: block; }`), toggled by `#status_log_toggle` (`compact=True`, `.can_focus = False` set post-construction) and `ctrl+j` (intercepted on `not event.is_forwarded` with explicit early return when `len(self.screen_stack) == 1`).
- `escape` collapses `#status_log_drawer` inside `S19TuiApp.key_escape` (NOT `on_event`), which Textual's `App._on_key` calls via `dispatch_key(self, event)` STRICTLY AFTER active modals, focused widget `on_key`, `NavigationMixin.on_key` (`_n1_open_group`), and `self._check_bindings("escape")` (`ListFilterInput`, `ABDiffPanel`, `BenchSheet`, `StagingSheet`) decline it; a minimal `S19TuiApp.on_key` calls `prevent_default()` when blurring `_FIND_GOTO_INPUT_IDS` (when `_n1_open_group` is unset) so find/go-to blur never cascades into `App._on_key -> key_escape`.
- Drawer open state lives strictly in `#status_log_drawer`'s CSS class `"-open"` (zero new `self.*` attributes on `S19TuiApp`, preserving `TC-B100-09`).
- `S19TuiApp._CONTEXT_BAR_INSET` updates `4 -> 2` matching `Screen { padding: 0; }` (`TC-B79-02`, `TC-B79-04`).
- All `styles.tcss` overrides are APPENDED after line 5184 (byte-preserving the `b514b07` guarded prefix) using ONLY Calm Dark variables (`$bg-panel`, `$odd-row`, `$rule`, `$fg-base`, `$accent-calm`) with zero new raw `#RRGGBB` literals.

## Nodes

S19TuiApp._CONTEXT_BAR_INSET
req: R-U1.1, R-U1.6
in: class constant int
out: int inset
func: Set S19TuiApp._CONTEXT_BAR_INSET = 2 (matching Screen padding 0 + #workspace_status_bar horizontal padding 2) so TC-B79-02 and _compose_context_line apportion #status_context accurately at 80, 120, and 160 cols.
module: s19_app/tui/app/core.py
examples: (R-U1.6/1) mount at 80x24, 120x30, 136x48 -> viewport_w - #workspace_status_bar.size.width == 2 == S19TuiApp._CONTEXT_BAR_INSET

S19TuiApp.compose
req: R-U1.1, R-U1.2.1, R-U1.3.1, R-U1.6
in: S19TuiApp self
out: ComposeResult widgets
func: Preserve Header and #workspace_status_bar DOM ids. Place #progress_bar inline inside #status_line between #status_text and #status_context. Construct log_toggle = Button(Text("Log (0) ▴"), id="status_log_toggle", compact=True), set log_toggle.can_focus = False, and append it to #status_line. Group #log_line_1..#log_line_4 inside Container(id="status_log_drawer") (default collapsed without -open).
module: s19_app/tui/app/core.py
examples: (R-U1.2.1/1) idle mount at 80x24 and 136x48 -> #workspace_status_bar height is 1, #progress_bar height is 0, #status_log_drawer height is 0
examples: (R-U1.3.1/1) mount at 136x48 -> #status_log_toggle renders "Log (0) ▴" with can_focus False and #status_log_drawer lacks "-open"

S19TuiApp.on_button_pressed
req: R-U1.3.1
in: S19TuiApp self; Button.Pressed event
out: None
func: Handle event.button.id == "status_log_toggle" by stopping event propagation and calling self.action_toggle_log_drawer(); leave all existing button arms unchanged.
module: s19_app/tui/app/core.py
examples: (R-U1.3.1/1) click #status_log_toggle while Input focused -> #status_log_drawer gains "-open", label becomes "Log (<n>) ▾", Input keeps focus

S19TuiApp.on_event
req: R-U1.3.1
in: S19TuiApp self; events.Event event
out: None
func: On events.Key when len(self.screen_stack) == 1 and not event.is_forwarded and event.key == "ctrl+j", call event.stop(), event.prevent_default(), self.action_toggle_log_drawer(), and return early without calling super().on_event so Input/TextArea never receive ctrl+j as newline and no double-toggle occurs. Preserve all existing right-click and super().on_event behavior.
module: s19_app/tui/app/core.py
examples: (R-U1.3.1/1) press ctrl+j while Input/TextArea focused -> toggles #status_log_drawer once with no stray newline; while LoadDialog modal open -> inert

S19TuiApp.on_key
req: R-U1.3.2
in: S19TuiApp self; events.Key event
out: None
func: Minimal MRO pre-hook (without calling super().on_key, since Textual _get_dispatch_methods invokes NavigationMixin.on_key automatically): only when event.key == "escape", len(self.screen_stack) == 1, not _n1_open_group, and focused is an Input in _FIND_GOTO_INPUT_IDS, blur focus and call event.stop() + event.prevent_default() so NavigationMixin's find/go-to blur does not fall through to App._on_key -> key_escape.
module: s19_app/tui/app/core.py
examples: (R-U1.3.2/1) open drawer, focus #search_input, press escape -> #search_input blurs to None while #status_log_drawer remains open

S19TuiApp.key_escape
req: R-U1.3.2
in: S19TuiApp self; events.Key event
out: None
func: Invoked by Textual App._on_key -> dispatch_key(self, event) strictly after widget on_key, NavigationMixin.on_key, and App._check_bindings("escape") return False (preserving ListFilterInput, ABDiffPanel, BenchSheet, StagingSheet, and ModalScreen Escape bindings). Guard on len(self.screen_stack) == 1 and not getattr(self, "_n1_open_group", None); if #status_log_drawer has class "-open", stop the event and call self.action_toggle_log_drawer(open_state=False).
module: s19_app/tui/app/core.py
examples: (R-U1.3.2/1) open drawer then test escape with LoadDialog, #n1_dropdown (focused & unfocused), #search_input, ListFilterInput (#patch_param_filter), ABDiffPanel run overlay -> each wins leaving drawer open; plain default screen escape -> drawer collapses

ShellMixin.set_progress
req: R-U1.2.1, R-U1.2.2, R-U1.2.3
in: ShellMixin self; int value; Optional[str] message = None
out: None
func: Sole AST-permitted query_one("#progress_bar", ProgressBar) seam (LLR-176.2a). Update bar progress clamped 0..100, compute is_busy = bool(self._busy.runs), call bar.set_class(is_busy, "-busy"), and synchronize "-busy" on #status_line via query_one_optional so #progress_bar shows inline and #status_context yields only while busy. Preserve optional message forwarding to set_status.
module: s19_app/tui/app/shell.py
examples: (R-U1.2.2/1) begin_busy + step_busy(50%) at 80x24 -> #progress_bar and #status_line have "-busy", bar height is 1 on same y as #status_text, #status_context hidden, #status_log_toggle on-screen
examples: (R-U1.2.3/1) overlapping begin_busy A+B then end_busy A -> "-busy" remains; end_busy B -> "-busy" cleared on #progress_bar and #status_line, #status_context restored

ShellMixin.action_toggle_log_drawer
req: R-U1.3.1, R-U1.3.2, R-U1.4
in: ShellMixin self; Optional[bool] open_state = None
out: bool is_open
func: Look up #status_log_drawer via query_one_optional; if absent return False. Compute target = (not drawer.has_class("-open")) if open_state is None else bool(open_state), apply drawer.set_class(target, "-open"), call self._sync_log_toggle_label(), and return target. Adds zero instance attributes on self.
module: s19_app/tui/app/shell.py
examples: (R-U1.3.1/1) toggle from collapsed -> returns True, #status_log_drawer has "-open", #status_log_toggle shows "Log (<n>) ▾"

ShellMixin._sync_log_toggle_label
req: R-U1.3.1, R-U1.4
in: ShellMixin self
out: None
func: Look up #status_log_toggle and #status_log_drawer via query_one_optional (safe no-op if unmounted). Count non-empty entries after safe_text(str(entry)).plain.strip() in self.log_lines (0..4) and assign toggle.label = Text(f"Log ({count}) {'▾' if is_open else '▴'}") so Rich markup is structurally disabled.
module: s19_app/tui/app/shell.py
examples: (R-U1.4/1) hostile status "\x1b[31m[bold red]boom[/]\x07" appended -> toggle.label renders strictly plain Text("Log (1) ▴")

ShellMixin._render_log_lines
req: R-U1.3.1, R-U1.4
in: ShellMixin self
out: None
func: Pad self.log_lines to 4 entries, apply safe_text(entry).plain defense-in-depth before updating #log_line_1..#log_line_4 (existing markup=False labels), and invoke self._sync_log_toggle_label().
module: s19_app/tui/app/shell.py
examples: (R-U1.4/1) set_status with ANSI CSI, C0/C1/DEL, and Rich brackets -> compositor-painted #log_line_4 contains zero control bytes and literal brackets

u1_shell_chrome_css_append
req: R-U1.1, R-U1.2.1, R-U1.2.2, R-U1.2.3, R-U1.3.1, R-U1.5, R-U1.6
in: stylesheet s19_app/tui/styles.tcss (appended after line 5184, b514b07 prefix byte-identical)
out: CSS rules using Calm Dark tokens only (zero new raw hex literals)
func: Append Variant B shell rules: Screen { padding: 0; }, Header { display: none; }, #workspace_status_bar { border-top: none; height: auto; background: $bg-panel; }, #status_line { height: 1; }, #status_line.-busy #status_context { display: none; }, #progress_bar { display: none; width: auto; height: 1; margin-top: 0; padding: 0 1; }, #progress_bar.-busy { display: block; }, #progress_bar Bar { width: 12; }, #status_log_toggle { width: auto; min-width: 0; height: 1; border: none; padding: 0 1; margin-left: 1; background: $odd-row; color: $accent-calm; }, #status_log_drawer { display: none; height: auto; background: $odd-row; }, #status_log_drawer.-open { display: block; }, #status_log_drawer Label { height: 1; text-wrap: nowrap; text-overflow: ellipsis; }, #validation_issues_filters { padding-top: 0; height: 1; }, #validation_issues_filters Button { height: 1; min-height: 1; min-width: 0; border: none; padding: 0 1; }.
module: s19_app/tui/styles.tcss
examples: (R-U1.5/1) #screen_issues at 80x24 -> #validation_issues_filters height 1 with all 4 buttons <= 80 cols, #validation_issues_groups height >= 8
examples: (R-U1.6/1) #screen_workspace at 136x48 -> #ws_center height >= 34, b514b07 prefix byte-identical, hue census 0 unaccounted hexes
