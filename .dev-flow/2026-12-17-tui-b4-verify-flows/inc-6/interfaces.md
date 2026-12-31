# Shared interfaces, TUI Design 0.8.0 Batch 4, increment 6

## Source file budget (exact 4 source files <= 4)

1. `s19_app/tui/flow_screens.py`
2. `s19_app/tui/app/flow.py`
3. `s19_app/tui/app/core.py`
4. `s19_app/tui/styles.tcss`

**Frozen files untouched:** `s19_app/tui/services/flow_execution_service.py` (0 edits), `s19_app/core.py`, `s19_app/hexfile.py`, `s19_app/range_index.py`, `s19_app/segment_ops.py`, `s19_app/crc_kernel.py`, `s19_app/validation/`, `s19_app/tui/a2l.py`, `s19_app/tui/mac.py`, `s19_app/tui/color_policy.py`, `s19_app/tui/changes/check.py`, `s19_app/tui/window_help.py` (0 edits).

**Zero new `S19TuiApp` `self.*` attributes** (`app/flow.py` and `app/core.py` store all busy/in-flight/sequence state on `FlowBuilderPanel` / `FlowExecutionPanel`).

## Docked Confirm Banner (`_FxRequiredBar` in `flow_screens.py`)

- `class _FxRequiredBar(Horizontal)`:
  - Sets `BLANK = True` so Textual's compositor never paints container text beneath children into margin gaps (fixes E3-G2 / E3-C4).
  - Mounted with `id="fx_required"` directly between `#fx_lanes_scroll` and `#fx_log` (1 row tall, `display = False` until a lane waits).
  - Contains:
    1. `Static("", id="fx_required_text", markup=False, classes="nowrap-log")` — `width: 1fr; height: 1; text-wrap: nowrap; text-overflow: ellipsis; padding: 0 1 0 0;`. Holds `"REQUIRED for <chain> · press c"` when viewport `< 92` cols (so `80x24` shows chain + action unclipped) and canonical `"log + output file: REQUIRED for <chain> · press c to confirm"` at `>= 92` cols (`104x30`, `118x53`, `118x54`, `120x34`, `200x44`, `220x60`) in `bold WAITING_HUMAN`.
    2. `FlowChip("Confirm: #1 (c)", id="fx_dock_confirm", classes="fx-dock-confirm")` — uses D20 colon form `f"Confirm: #{lane_index + 1} (c)"` so `test_tc_b97_32` parses `"Confirm"` matching `window_help.py:525` (fixes E3-G1). CSS: `width: auto; height: 1; margin: 0 0 0 1; padding: 0;` (uses `Button`'s 1-cell `line_pad`; NO `variant="primary"`, NO `"fill-accent"`, NO `"fx-confirm"` class).
  - Overrides `def render(self) -> Text:` with `try: return self.query_one("#fx_required_text", Static).render() except NoMatches: return Text("")` so `test_tc_b97_26` audits live banner spans safely before/after mount.
  - Unconditionally included in `_run_controls()` and `_enable_runs()` (fixes E3-G4 / E3-C10).

## `x=0` Lane Progress Tracker (`_lane_progress_tracker` in `flow_screens.py`)

- Pure helper `_lane_progress_tracker(lane: _FxLane, *, compact: bool = False) -> Text`:
  - Renders each block `j` using ONLY `FX_CABLE_GLYPHS` (`▓` `GREEN`, `◇` `YELLOW`, `✗` `RED`, `□` `"bold " + _S_WAIT`, `░` `_S_DIM`), joined by `"─"` (`_S_DIM`) when `not compact and len(blocks) <= 8`, contiguous when `compact or len(blocks) > 8`, capped at 16 cells (`head + "…" + tail`).
  - `_lane_head_text(index)` uses `chip_w = len(self._rpt_toggle_label(lane)) + 3` (`57` cols avail at `80x24`), passes `compact=(avail < 70)`, and clips `<chain>` with `clip_head` (min 8 cells) BEFORE tail-truncating optional metadata when mandatory `<mark> <chain> · <status> · <tracker> [· <stamp>]` exceeds `avail` (fixes E3-G5 / E3-C5).
  - Preserves col-0 worst-status mark (`test_tc_b97_63`), `"▓ flash2_chain · done"` prefix (`test_tc_b97_23:1938`), set-clock stamp (`test_tc_b97_63:1959`), closed WT-narrow glyph vocab (`test_tc_b97_33`), and `owners["status"]` waiting-hue boundary (`test_tc_b97_52`).
  - Note on horizontal scroll: `_lane_head_text` lives inside `#fx_lanes_scroll`, so the `x=0` progress tracker is always visible at horizontal scroll zero across `80x24`..`200x44`, while docked `#fx_required` (`Confirm: #N (c)`) sits outside `#fx_lanes_scroll` and remains permanently visible regardless of horizontal scroll.

## 1-Row Set Selector & Set Row Budget (`styles.tcss`)

- All new CSS selectors rooted at `#fx_panel` (zero raw hexes, zero `'light'`, zero stray selectors):
  - `#fx_panel #fx_set_name { max-width: 36; }`
  - `#fx_panel #fx_set_select { height: 1; max-height: 1; }`
  - `#fx_panel #fx_set_select > SelectCurrent { height: 1; border: none; padding: 0 1; }`
  - `#fx_panel #fx_set_select > SelectCurrent > Static#label { height: 1; text-wrap: nowrap; text-overflow: ellipsis; }` (fixes E3-G6 so long saved-set names ellipsize on 1 row without wrapping!)
  - `#fx_panel #fx_required`, `#fx_panel #fx_required_text`, `#fx_panel #fx_dock_confirm` (non-primary waiting-human pill inside `#fx_required`).

## Off-Thread Async Workers (`app/flow.py`, `app/core.py`, `flow_screens.py`)

- **Exclusion & non-cancellation (`exclusive=False`, fixes E3-C2 / E3-G4):**
  - Never use `exclusive=True` on file-writing flow workers (cancelling a coroutine leaves `asyncio.to_thread` writing concurrently).
  - Instead use `exclusive=False` + explicit guards:
    - `FlowExecutionPanel.on_button_pressed` (`fx_run`): `if self._in_flight: return` before `_disable_runs()`.
    - Builder handler rejects if `panel.is_running` or `#fx_panel.is_busy`.
    - Execution set-run & confirm handlers reject if `panel.is_busy` or `#flow_panel.is_running` (re-enabling controls cleanly if rejected before worker start).
- **Generation token & stale-completion safety (fixes E3-C1 / E3-G4 / E3-C11):**
  - Both panels keep monotonic `_run_seq: int = 0` (`@property def run_seq`), incremented on `begin_run_busy`, `begin_set_restore`, `set_blocks`, and `_clear` (plus `FlowExecutionPanel.lanes_version`).
  - After `await asyncio.to_thread(...)`, handlers check `if not panel.is_mounted or panel.run_seq != seq or self._active_project_dir() != project_dir` (and `panel.lanes_version != lanes_ver` on Execution). Stale completions discard results without mutating `_last_flow_run` or restored lanes, while still cleaning up busy timers & controls on cancellation/error.
  - `FlowMixin.on_flow_builder_panel_run_requested` never writes `self._last_flow_run` on worker exception or stale completion.
  - `apply_confirmed_run` and `render_confirm_error` bounds-check `0 <= lane_index < len(self._lanes)`.
- **Busy indicator, C-17 safety, and timer hygiene (fixes E3-G3 / E3-C3 / E3-C8 / E3-C9 / E3-G7):**
  - `#fx_log` has `markup=False`; `FlowExecutionPanel.begin_run_busy` scrubs `clip_head(safe_text(label).plain, 48)` and paints a transient `Text` copy of `[*self._log, busy_line]` capped to `FX_LOG_MAX_ROWS` (zero mutation to `self._log`, zero vertical bounce).
  - `FlowBuilderPanel.begin_run_busy` mounts an id-less `Static(Text(...), markup=False, classes="flow-busy-line")` into `#flow_result` (`VerticalScroll`) and updates that reference on `0.2s` ticks (never `.flow-banner`, never an `id=`).
  - Both `_tick_run_busy` callbacks immediately return if `not self.is_mounted or self._busy_started is None or not self._in_flight`; both panels stop `_busy_timer` in `on_unmount()`.
- **Standing short-pause test reconciliation (fixes E3-C6 / E3-G4):**
  - Audit and reconcile every standing test pressing `#flow_run`, `#fx_run`, or `#fx_confirm_*` that relies on 2-4 synchronous `pilot.pause()` ticks (`test_flow_builder_render.py`, `test_flow_crc_ui.py`, `test_flow_report_ui.py`, `test_flow_multi_image_ui.py`, `test_tui_flow_report_block_f2.py`, `test_tui_flow_execution_report_f2.py`, `test_tui_directionb.py`, `test_b97_flow_execution.py:1391` `test_tc_b97_56`, and verify `test_tui_flow_execution_b94.py`, `test_tui_flow_builder_b94.py`, `test_flow_external_step_b96.py`, `test_b97_flow_builder.py`, `test_b97_width.py` green).
