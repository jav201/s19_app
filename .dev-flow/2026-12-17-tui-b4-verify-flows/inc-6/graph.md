# TUI Design 0.8.0 Batch 4, increment 6 graph

The prototype is this graph only, written against commit `0e3b7cf88` and revised after dual-family E3 design & security review (`gemini-4-neon` `df72c453` + `claude-sonnet-5-5`, folding all 6 BLOCKERs and 7 MAJORs before code). Exactly four source files are touched (`<= 4` budget): `s19_app/tui/flow_screens.py`, `s19_app/tui/app/flow.py`, `s19_app/tui/app/core.py`, and `s19_app/tui/styles.tcss`. Zero frozen core engines are modified (`s19_app/tui/services/flow_execution_service.py` stays 100% untouched), `S19TuiApp.BINDINGS == 42` stays intact, `0` new `S19TuiApp` `self.*` attributes are added, C-7 presentational purity and C-17 literal markup safety hold across every sink, all painted glyphs belong to the closed `FX_CABLE_GLYPHS | FLOW_CABLE_GLYPHS | {FX_PENDING_GLYPH} | _FX_STRUCTURE` vocabulary, and all standing Flow Execution, Flow Builder, help, and CSS isolation contracts stay intact.

## Nodes

_FxRequiredBar
req: R-TB4.21
in: none
out: Horizontal
func: single-row `Horizontal` container (`BLANK = True` so Textual's compositor never paints `render()` beneath children into gaps) mounted as `id="fx_required"` holding `Static(id="fx_required_text", markup=False, classes="nowrap-log")` and right-docked `FlowChip("Confirm: #1 (c)", id="fx_dock_confirm", classes="fx-dock-confirm")` (colon label matches D20 `"Set Report: on"` so `_fx_label` parses `"Confirm"` for `test_tc_b97_32`; no `variant="primary"`, no `fill-accent`, no `fx-confirm` class so `_filled(panel)` stays strictly `fx_run` + waiting `fx_confirm_*` and `owners["required"]` encloses both text and button); overrides `render()` guarded with `try/except NoMatches: return Text("")` returning `#fx_required_text.render()` for C-17 span audits
examples: (T-1) while lane 1 waits, `#fx_required` has height 1, `#fx_dock_confirm` label is `"Confirm: #2 (c)"` inside `#fx_required.region` at scroll 0 across 80x24..200x44 with zero margin text bleed, and `_filled(panel)` excludes `fx_dock_confirm`
module: s19_app/tui/flow_screens.py

_lane_progress_tracker
req: R-TB4.22
in: _FxLane lane; bool compact
out: Text
func: pure helper mapping every block `j` in `lane.flow.blocks` to its closed `FX_CABLE_GLYPHS` glyph (`▓` `GREEN`, `◇` `YELLOW`, `✗` `RED`, `□` `"bold " + _S_WAIT`, `░` `_S_DIM`) joined by `"─"` (`_S_DIM`) when `not compact and len(blocks) <= 8` or contiguous glyphs when `compact or len(blocks) > 8`, capped at 16 cells (`head + "…" + tail` for `> 16` blocks), introducing zero glyphs outside the closed WT-narrow vocabulary
examples: (T-2) a 4-block lane with `(ok, ok, waiting, skipped)` renders `▓─▓─□─░` (`compact=False`) or `▓▓□░` (`compact=True`) with `□` in `WAITING_HUMAN`; an unrun 4-block lane renders `░─░─░─░`
module: s19_app/tui/flow_screens.py

FlowBuilderPanel.is_running
req: R-TB4.24
in: none
out: bool
func: read-only properties `is_running` (`self._in_flight`) and `run_seq` (`self._run_seq`, incremented on `begin_run_busy`, `set_blocks`, and `_clear`) so `FlowMixin` enforces single-run exclusion and stale-result rejection without adding any attribute to `S19TuiApp`
examples: (T-3) `panel.is_running` is `False` at rest, `True` between `begin_run_busy()` and `render_result()` / `end_run_busy()`, and `panel.run_seq` advances on `set_blocks` or `_clear`
module: s19_app/tui/flow_screens.py

FlowBuilderPanel.begin_run_busy
req: R-TB4.24
in: none
out: int
func: increments `self._run_seq`, sets `self._in_flight = True`, records `_busy_started`, disables `#flow_run` without shifting focus, mounts an id-less `Static(Text("Running flow · 00:00.0", style=_S_DIM), markup=False, classes="flow-busy-line")` inside `#flow_result` (no `.flow-banner` class, no `id=`), starts a `0.2s` interval timer guarded by `is_mounted`/`_in_flight`/`_busy_started is not None`, stops the timer in `on_unmount()`, and returns the captured `seq`
examples: (T-4) calling `begin_run_busy()` returns monotonic `seq`, disables `#flow_run`, paints `"Running flow · "` without matching `.flow-banner`, and ticks elapsed seconds without freezing input
module: s19_app/tui/flow_screens.py

FlowBuilderPanel.render_result
req: R-TB4.24
in: FlowRunResult result
out: None
func: stops any active busy timer (`_end_run_busy`), clears `self._in_flight = False`, re-enables `#flow_run`, and paints the flow run result banner and per-block nodes identically to before; exposes `end_run_busy()` for cancel/stale exit cleanup
examples: (T-5) after a completed, failed, cancelled, or stale worker run, `#flow_run.disabled` is `False`, `panel.is_running` is `False`, and `_busy_timer` is `None`
module: s19_app/tui/flow_screens.py

FlowExecutionPanel.compose
req: R-TB4.21, R-TB4.23
in: none
out: ComposeResult
func: yields `_FxRequiredBar(id="fx_required")` in place of bare `Static(id="fx_required")` directly between `#fx_lanes_scroll` and `#fx_log`, sets `markup=False` on `#fx_log` (C-17 defense-in-depth), and keeps `#fx_set_select` compact 1-row with all existing widget IDs intact
examples: (T-6) mounted `#fx_panel` contains `#fx_required`, `#fx_required_text`, `#fx_dock_confirm`, `markup=False` `#fx_log`, and 1-row `#fx_set_select` with 0 blank rows outside `#fx_lanes_scroll`
module: s19_app/tui/flow_screens.py

FlowExecutionPanel._lane_head_text
req: R-TB4.22
in: int index
out: Text
func: formats `<mark> <chain> · <status> · <tracker> [· <elapsed>] · N blocks [· wrote ...]` using `chip_w = len(self._rpt_toggle_label(lane)) + 3` (`avail = 57` at `80x24`) and `_lane_progress_tracker(lane, compact=(avail < 70))`; when mandatory `<mark> <chain> · <status> · <tracker> [· <stamp>]` exceeds `avail`, clips `<chain>` first (`clip_head`, min 8 cells) before tail-truncating optional metadata so `<mark>`, `<status>`, full `<tracker>`, and set-clock `<stamp>` stay legible at `scroll_x == 0` across `80x24`..`200x44` even for long/hostile chain names while keeping `"▓ flash2_chain · done"` intact at `118x54`
examples: (T-7) waiting lane 1 paints `"□ flash_chain · waiting for a human at #3 · ▓▓□░"` (or `▓─▓─□─░` when wide) at `scroll_x == 0` across 80x24..200x44; long hostile chain name keeps full tracker visible; completed lane starts with `"▓ flash2_chain · done"`
module: s19_app/tui/flow_screens.py

FlowExecutionPanel._rearm_attention
req: R-TB4.21
in: bool restart
out: None
func: updates `#fx_required_text` (literal `safe_text` chain name in `bold WAITING_HUMAN`; compact `"REQUIRED for <chain> · press c"` when viewport width `< 92` cols and canonical `"log + output file: REQUIRED for <chain> · press c to confirm"` at `>= 92` cols), updates `#fx_dock_confirm.label` to `f"Confirm: #{lane_index + 1} (c)"`, toggles `#fx_required.display`, and manages `.fx-attention`, dwell base, and viewport scroll identically when attention changes or clears
examples: (T-8) pausing lane 1 sets `#fx_dock_confirm.label == "Confirm: #2 (c)"` and shows `#fx_required` with full chain name + confirm button unclipped at `80x24`..`200x44`; clearing all waits hides `#fx_required` and empties `#fx_required_text`
module: s19_app/tui/flow_screens.py

FlowExecutionPanel._run_controls
req: R-TB4.21, R-TB4.24
in: none
out: List[Widget]
func: returns `[#fx_run]`, every displayed `.fx-confirm`, and `#fx_dock_confirm` unconditionally (avoiding any visibility-transition race) so `_disable_runs()` locks every confirmation surface during an in-flight run without moving focus
examples: (T-9) during an active run with a waiting lane, `#fx_run`, `#fx_confirm_1`, and `#fx_dock_confirm` are all disabled
module: s19_app/tui/flow_screens.py

FlowExecutionPanel._enable_runs
req: R-TB4.21, R-TB4.24
in: none
out: None
func: clears `self._in_flight = False` and unconditionally re-enables `#fx_run`, every `.fx-confirm`, and `#fx_dock_confirm` after repaint completes
examples: (T-10) after `render_run`, `apply_confirmed_run`, `render_run_error`, `render_confirm_error`, or stale/cancel exit, `#fx_run`, `#fx_confirm_*`, and `#fx_dock_confirm` have `disabled == False`
module: s19_app/tui/flow_screens.py

FlowExecutionPanel.begin_run_busy
req: R-TB4.24
in: str label
out: int
func: increments `self._run_seq`, records `_busy_started`, `_busy_active = True`, and scrubbed `_busy_label = clip_head(safe_text(label).plain, 48)`, paints a transient `Text` copy of `[*self._log, Text(f"{_busy_label} · 00:00.0", style=_S_DIM)]` capped to `FX_LOG_MAX_ROWS` on `#fx_log` (zero mutation to `self._log`, zero vertical bounce, zero markup parsing), starts a `0.2s` interval timer guarded by `is_mounted`/`_busy_started is not None`/`_in_flight`, stops the timer in `on_unmount()`, and returns `seq`; exposes `is_busy`, `run_seq`, and `cancel_stale_run()` (also invoked by `begin_set_restore` to invalidate in-flight tokens)
examples: (T-11) while a slow worker executes with a hostile chain name, `#fx_log` paints literal `"Re-running [bold]x… · 00:00."` inside `<= 8` rows without mutating `self._log` or parsing markup
module: s19_app/tui/flow_screens.py

FlowExecutionPanel._end_run_busy
req: R-TB4.24
in: none
out: None
func: stops and clears any active `_busy_timer`, clears `_busy_started = None` and `_busy_active = False` so any already-queued tick callback immediately no-ops without overwriting `#fx_log`
examples: (T-12) calling `_end_run_busy()` leaves `_busy_timer is None` and `_busy_started is None`; a subsequent late `_tick_run_busy()` call leaves `#fx_log` untouched
module: s19_app/tui/flow_screens.py

FlowExecutionPanel.render_run
req: R-TB4.24
in: ChainSetRunRecord record
out: None
func: calls `_end_run_busy()` first, then updates lane states, `self._log`, repaints lanes/log, re-arms attention, and schedules `_enable_runs`
examples: (T-13) after `render_run(record)`, `_busy_timer` is stopped, `#fx_log` holds exact run lines, and `_in_flight` resets to `False`
module: s19_app/tui/flow_screens.py

FlowExecutionPanel.apply_confirmed_run
req: R-TB4.24
in: int lane_index; ChainSetRunRecord record
out: Optional[str]
func: calls `_end_run_busy()` first, bounds-checks `0 <= lane_index < len(self._lanes)` and `record.outcomes` (scheduling `_enable_runs` and returning `None` if lanes changed), then updates the re-run lane, appends exact re-run lines to `self._log`, repaints, re-arms attention, schedules `_enable_runs`, and returns failure status line or `None`
examples: (T-14) after confirm re-run completes, `#fx_log` gains only the re-run start/end lines with zero leaked busy text; out-of-range `lane_index` after set restore safely re-enables runs without `IndexError`
module: s19_app/tui/flow_screens.py

FlowExecutionPanel.render_run_error
req: R-TB4.24
in: str message
out: None
func: calls `_end_run_busy()` first, replaces `self._log` with one `✗ <safe_text(message)>` line, repaints `#fx_log`, and schedules `_enable_runs`
examples: (T-15) worker exception produces `["✗ run failed - RuntimeError: boom"]` and re-enables `#fx_run` and `#fx_dock_confirm`
module: s19_app/tui/flow_screens.py

FlowExecutionPanel.render_confirm_error
req: R-TB4.24
in: int lane_index; str line
out: None
func: calls `_end_run_busy()` first, bounds-checks `0 <= lane_index < len(self._lanes)`, leaves the waiting block unconfirmed, appends exactly one `✗ <chain> · confirm re-run failed - <line>` entry to `self._log`, repaints, re-arms attention, and schedules `_enable_runs`
examples: (T-16) worker exception during confirm re-run appends exactly 1 error line (0 busy lines), leaves lane waiting, and re-enables `#fx_confirm_*` and `#fx_dock_confirm`
module: s19_app/tui/flow_screens.py

FlowExecutionPanel.on_button_pressed
req: R-TB4.21, R-TB4.24
in: Button.Pressed event
out: None
func: guards `fx_run` with `if self._in_flight: return` before `_disable_runs()` and handles `button_id == "fx_dock_confirm"` by invoking `self._post_confirm(self._attention)` when `self._attention is not None` (identical deliberate single-confirm route as `fx_confirm_<N>`, blocked when `_in_flight`), keeping all existing button routes intact
examples: (T-17) pressing `#fx_dock_confirm` when lane 1 has attention posts `ExternalStepConfirmed(1, 2)` and disables run/confirm controls; pressing `#fx_run` or `#fx_dock_confirm` while `_in_flight` posts nothing
module: s19_app/tui/flow_screens.py

FlowMixin.on_flow_builder_panel_run_requested
req: R-TB4.24
in: FlowBuilderPanel.RunRequested event
out: None
func: checks `project_dir` synchronously (immediate no-project error), rejects overlapping runs when `panel.is_running` or `#fx_panel.is_busy` (single-run cross-panel exclusion without cancelling active file-writing threads), calls `seq = panel.begin_run_busy()`, and dispatches `await asyncio.to_thread(run_flow, event.flow, FlowContext(project_dir=project_dir, auto_report=True))` inside `self.run_worker(_run_builder(), exclusive=False, group="flow_builder_run", exit_on_error=False)`; checks `panel.is_mounted`, `panel.run_seq == seq`, and `self._active_project_dir() == project_dir` before updating `self._last_flow_run` (never storing `_last_flow_run` on exception or stale completion), catches `asyncio.CancelledError` cleanly with `panel.end_run_busy()`, and paints a single-line error `FlowRunResult` on worker exceptions
examples: (T-18) slow `run_flow` runs on a worker thread (`threading.get_ident() != ui_tid`) while UI stays responsive; session reset mid-run discards stale result without setting `_last_flow_run`; exception paints single-line error and re-enables `#flow_run`
module: s19_app/tui/app/flow.py

FlowMixin.on_flow_execution_panel_run_requested
req: R-TB4.24
in: FlowExecutionPanel.RunRequested event
out: None
func: validates `project_dir` synchronously, rejects overlapping runs when `panel.is_busy` or `#flow_panel.is_running` (re-enabling runs cleanly if blocked by Builder), builds `ChainSpec` list and `included_chains`, captures `seq = panel.begin_run_busy("Running set")` and `lanes_ver = panel.lanes_version`, and dispatches `await asyncio.to_thread(run_chain_set, ...)` inside `self.run_worker(_run_fx_set(), exclusive=False, group="fx_run", exit_on_error=False)`; checks `panel.is_mounted`, `panel.run_seq == seq`, `panel.lanes_version == lanes_ver`, and `self._active_project_dir() == project_dir` on completion (discarding stale results while always cleaning up busy timer & run controls in `CancelledError`/stale paths), then calls `panel.render_run(record)` + refusal status or `panel.render_run_error(fx_run_error_line(exc))`
examples: (T-19) slow `run_chain_set` runs off the UI thread (`worker_tid != ui_tid`) while UI stays responsive; concurrent presses start 0 extra runs; `begin_set_restore` mid-run safely discards stale outcome without corrupting restored lanes; worker raise paints `✗ run failed - RuntimeError: boom` and re-enables controls
module: s19_app/tui/app/flow.py

CoreMixin.on_flow_execution_panel_external_step_confirmed
req: R-TB4.24
in: FlowExecutionPanel.ExternalStepConfirmed event
out: None
func: keeps synchronous `def` signature (`ConfirmSpy` compatible), runs all synchronous refusal guards (`project_dir`, `lane_index`, `confirmed`, `ExternalStepBlock`), rejects overlapping runs when `panel.is_busy` or `#flow_panel.is_running`, captures `set_name` and `lanes_ver = panel.lanes_version` on the UI thread, calls `seq = panel.begin_run_busy(f"Re-running {safe_text(spec.name).plain}")`, and dispatches `await asyncio.to_thread(run_chain_set, chains, ctx, mode=CHAIN_RUN_CONFIRM_RERUN, set_name=set_name)` inside `self.run_worker(_run_fx_confirm(), exclusive=False, group="fx_run", exit_on_error=False)`; checks `panel.is_mounted`, `panel.run_seq == seq`, `panel.lanes_version == lanes_ver`, and `self._active_project_dir() == project_dir` before calling `panel.apply_confirmed_run` + `self.set_status` or `panel.render_confirm_error`, handling `CancelledError`/stale exits cleanly
examples: (T-20) slow confirm re-run executes off-thread (`worker_tid != ui_tid`) without freezing UI, blocks duplicate confirms, survives `begin_set_restore` mid-run without `IndexError`, and leaves entry unconfirmed + re-enables controls on raise
module: s19_app/tui/app/core.py

b4_flow_execution_css
req: R-TB4.21, R-TB4.23
in: none
out: styles.tcss rules
func: appends `#fx_panel`-scoped Calm Dark token-only CSS (zero raw hexes, zero stray flow selectors): `#fx_panel #fx_set_name { max-width: 36; }`, `#fx_panel #fx_set_select { height: 1; max-height: 1; }`, `#fx_panel #fx_set_select > SelectCurrent { height: 1; border: none; padding: 0 1; }`, `#fx_panel #fx_set_select > SelectCurrent > Static#label { height: 1; text-wrap: nowrap; text-overflow: ellipsis; }`, `#fx_panel #fx_required { height: 1; padding: 0 1; }`, `#fx_panel #fx_required_text { width: 1fr; height: 1; padding: 0 1 0 0; text-wrap: nowrap; text-overflow: ellipsis; }`, and `#fx_panel #fx_dock_confirm` (`width: auto; height: 1; margin: 0 0 0 1; padding: 0; background: $waiting-human; color: $bg-base; text-style: bold;`, `:focus { text-style: bold reverse; }`)
examples: (T-21) `tui_lint --strict` 0E/0W, `_stray_flow_selectors == []`, `#fx_set_select.region.height == 1` with 1-row ellipsized `Static#label`, `#fx_set_name.region.width <= 36` at `200x44`, and `#fx_dock_confirm` unclipped inside `#fx_required` with 0 margin bleed at `80x24`..`200x44`
module: s19_app/tui/styles.tcss
