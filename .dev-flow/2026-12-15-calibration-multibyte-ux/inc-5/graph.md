# Code-Wire Graph, calibration multibyte UX, increment 5

Scope: strictly 3 source files (`s19_app/tui/definition_bench_view.py`, `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`, `s19_app/tui/window_help.py`).
Zero edits to engine-frozen files, `s19_app/tui/a2l_definition.py`, `s19_app/tui/definition_bench.py`, `S19TuiApp.BINDINGS`, `WINDOW_KEYS`, or raw hex colour census.
E3 rulings F-1..F-9 folded: `_combined_edit` across all 4 preview/reload sites (F-1), `staged_axes` capture/diff/large-row eviction (F-2), `_as_axis_state` upgrading plain `BenchState` safely (F-3), full axis routing in `on_array_bench_sheet_bench_apply_requested`/`_stage_button_pressed`/`_revert_button_pressed`/`action_stage_record` (F-4), full interactive dispatch and refusal guards across arrows/`Escape`/`u`/`d`/`p`/`i`/`m`/base jumps/secondary inputs/snap/2D paste/TAB_VERB axis typing (F-5), strict ASCII-only `0x20..0x7E` axis validation + decode refusal distinction + `show_page` cursor reset (F-6), `chart_canvas` `room==3` & wide-curve windowing + `_shown_axis_point` `Decoded` guard + plural `"axes"` + curve/map gating (F-7), full 57-step help reconciliation with zero non-app backticks/marks/stale phrases (F-8), and V2 `#v2_lbl_phys`/placeholder axis cue + zero `safe_text` import (F-9).

## Nodes

editable_std_axes
req: R-PE-V2.42, R-PE-V2.45
in: Definition definition
out: tuple[AxisDefinition, ...] axes
func: restricted to `definition.kind in ("curve", "map")` (allowed letters `("X",)` for curve, `("X", "Y")` for map); returns tuple of `AxisDefinition` entries in `definition.axes` where `axis_kind == "STD_AXIS"`, `has_points` is True, `(point_count or 0) > 0`, and `letter` is allowed; returns `()` for `FIX_AXIS`, `COM_AXIS`, `VAL_BLK`, or empty axes
examples: (T-1) `CAL_TRQ_CRV` (`STD_AXIS` X, 5 pts) -> `(X,)`; dual-`STD_AXIS` MAP -> `(X, Y)`
examples: (T-2) `CURVE_DEF_0001` (`COM_AXIS`), `FIX_AXIS`, `VAL_BLK_DEF_0001` -> `()`
module: s19_app/tui/definition_bench_view.py

_shown_axis_point
req: R-PE-V2.42, R-PE-V2.44
in: str letter; int index; str base_label; BenchState | None state
out: tuple[str, bool] label_and_edited
func: checks pending `axis_edit[(letter, index)]` first (returning `(plain(text), True)`); else searches `staged_axes` for matching `letter` with `points is not None` and `0 <= index < len(points)` and `isinstance(points[index], Decoded)` comparing `plain(points[index].text) != plain(base_label)` (returning `(plain(points[index].text), True)` when different); else returns `(plain(base_label), False)`
examples: (T-3) `axis_edit={("X", 2): "3200"}` -> `("3200", True)`; `Refusal` in `staged_axes` -> `(plain(base_label), False)` without raising
module: s19_app/tui/definition_bench_view.py

axis_bench_cells
req: R-PE-V2.42, R-PE-V2.45
in: SheetRow row; BenchState | None state; SheetWidths widths
out: tuple[Text, Text, Text, Text, Text] cells
func: delegates to `bench_cells(row, state, widths)`; when `axis_edit` is empty returns unchanged; otherwise formats singular `"1 axis"` / plural `f"{n} axes"` (never `count_text(n, "axis")`), combines value change count and axis count in `New` (`f"{v_txt}+{n_ax} ax"` or `ax_txt`), preserves `✗ refused` in `Δ` on `isinstance(state.preview, Refusal)`, and shows `ax_txt` in `Δ` when only axis edits are pending
examples: (T-4) 2 axis edits, 0 value edits -> `New="2 axes"`, `Δ="2 axes"` (or `"✗ refused"` on monotony refusal)
module: s19_app/tui/definition_bench_view.py

axis_bench_mark
req: R-PE-V2.42
in: SheetRow row; BenchState | None state
out: str mark
func: returns `"◆"` when `state` has non-empty `edit` or non-empty `axis_edit`, otherwise delegates to `bench_mark(row, state)`
examples: (T-5) `axis_edit={("X", 2): "3200"}` and `edit={}` -> `"◆"`
module: s19_app/tui/definition_bench_view.py

grid_canvas
req: R-PE-V2.42
in: Definition definition; Grid grid; BenchValues values; BenchValues | None staged; BenchState state; int width; int room
out: list[Text] lines
func: paints 2D/flat grid canvas overlaying `_shown_axis_point` on X column headers and Y row gutter (`EDIT` bold + `*` when edited, `▸` on active `axis_cursor` only when `state.focus` is True, while suppressing value-cell `▸` whenever `axis_cursor is not None`); byte-identical when `axis_cursor` is `None` and no axis edits/staged axes differ; never exceeds `room` lines or `width` cells
examples: (T-6) `MAP_DEF_0001` (`STD_AXIS` X) with `focus=True, axis_cursor=("X", 1), axis_edit={("X", 1): "600"}` -> header shows `▸600*` in `EDIT` style and value cell omits `▸`
module: s19_app/tui/definition_bench_view.py

chart_canvas
req: R-PE-V2.42
in: Definition definition; Grid grid; BenchValues values; BenchValues | None staged; BenchState state; int width; int room
out: list[Text] lines
func: paints curve chart canvas; when `editable_std_axes(definition)` contains `"X"` and `room >= 3`, uses `h = max(1, min(16, room - 5))`, runs `tick` labels through `_shown_axis_point` cut to `width`, builds a width-windowed scrubbed `X axis` breakpoint strip anchored to show `axis_cursor` (with `▸` when `state.focus`, `*` and `EDIT` on edited/staged points) always `<= width` cells, and replaces the last line if `len(lines) >= room` (the `room == 3` edited-value case) so `X axis` always renders inside `room` lines; leaves `COM_AXIS`/`FIX_AXIS` curves byte-identical
examples: (T-7) `CAL_TRQ_CRV` at `room=3` with value edit and `axis_cursor=("X", 2)` -> `len(lines) <= 3`, `max cell_len <= width`, `X axis` shows `▸3200*`; 16-pt curve at `width=60` with `axis_cursor=("X", 15)` keeps `▸` visible inside 60 cells
module: s19_app/tui/definition_bench_view.py

tool_row
req: R-PE-V2.42
in: str tool; bool has_std_axis = False; bool axis_active = False
out: Text line
func: paints bench tool row; when `has_std_axis` is True appends ` a  Axis` (reversed when `axis_active`, clearing reverse on value tools) right before `    shift+arrows select`; byte-identical for default 1-arg calls
examples: (T-8) `tool_row("s", has_std_axis=True, axis_active=True)` -> ` a  Axis` reversed, ends with `shift+arrows select`
module: s19_app/tui/definition_bench_view.py

op_line
req: R-PE-V2.42
in: SheetRow row; BenchState state; int width
out: tuple[str, Text] name_and_tail
func: when `axis_cursor == (letter, k)` renders `[<letter><k>]` suffix on `name` (within `_NAME_CELLS`) and `Axis <letter>[<k>]` plus scrubbed `plain(axis.points.unit)`, `state.preview` verdict (`✓`/`▲`/`✗`), and `enter apply  a/esc cells  alt+s stage record` cut to `width`; unchanged when `axis_cursor` is `None`
examples: (T-9) `CAL_TRQ_CRV` with `axis_cursor=("X", 2)` -> `name` ends with `[X2]`, tail names `Axis X[2]` and preview verdict
module: s19_app/tui/definition_bench_view.py

bench_detail
req: R-PE-V2.42
in: SheetRow row; Preview | None preview; int width; BenchState | None state; int room
out: list[Text] lines
func: paints full bench detail passing `has_std_axis=bool(editable_std_axes(row.definition))` and `axis_active=getattr(state, "axis_cursor", None) is not None` to `tool_row`, keeping every line `<= width` and total `<= room`
examples: (T-10) `CAL_TRQ_CRV` detail includes ` a  Axis` and `X axis` strip inside `room` and `width`
module: s19_app/tui/definition_bench_view.py

ArrayBenchSheet._as_axis_state
req: R-PE-V2.43
in: BenchState state
out: AxisBenchState axis_state
func: returns `state` unchanged when already an `AxisBenchState`, else upgrades any plain `BenchState` (including externally seeded test states) to `AxisBenchState` preserving all 18 base fields (F-3)
examples: (T-11a) plain `BenchState(focus=True)` -> `AxisBenchState(focus=True, axis_cursor=None, axis_edit={}, axis_undo=(), staged_axes=())`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._state_for
req: R-PE-V2.42, R-PE-V2.43
in: str name
out: AxisBenchState state
func: returns cached `AxisBenchState` for `name`, creating a fresh `AxisBenchState()` when absent and upgrading any plain `BenchState` via `_as_axis_state` (F-3)
examples: (T-11) fresh or test-seeded bench row returns `AxisBenchState`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._combined_edit
req: R-PE-V2.44
in: BenchState | None state
out: dict[tuple, str] merged
func: merges `state.edit` and `getattr(state, "axis_edit", {})` into one dict accepted directly by `a2l_definition.encode_values`
examples: (T-12) `edit={(2,): "150"}` + `axis_edit={("X", 2): "3200"}` -> `{(2,): "150", ("X", 2): "3200"}`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._paint
req: R-PE-V2.43
in: None
out: None
func: runs bench strip sizing and `super()._paint()`; when the selected bench row has `axis_cursor == (letter, k)`, updates `#v2_lbl_phys` to `f"Axis {letter}"` and `#patch_sheet_input.placeholder` to the focused breakpoint current/edited label + scrubbed axis unit (F-9)
examples: (T-12a) `axis_cursor=("X", 2)` on `CAL_TRQ_CRV` paints `#v2_lbl_phys` as `"Axis X"` and placeholder `"X[2] = 3000 cnt"`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._start_next
req: R-PE-V2.44
in: None
out: None
func: dequeues next bench worker job; for `kind == "preview"` snapshots `tuple(self._combined_edit(self.states.get(name)).items())` so axis-only and combined edits run live `encode_values` preview (F-1)
examples: (T-12b) axis-only `axis_edit={("X", 2): "3200"}` dispatches preview with `(("X", 2), "3200")`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._run_job
req: R-PE-V2.44
in: str kind; str name; int generation; object definition_box; tuple snapshot; tuple | None edit
out: None
func: worker thread executing summary/staged/decode/preview/record; captures `staged_axes` from `decoded.axes` for `"staged"` and `"decode"` jobs into `derived["staged_axes"]` (F-2) and passes `dict(edit)` to `encode_values` for `"preview"` and `"record"`
examples: (T-12c) staged axis overlay populates `derived["staged_axes"]` with staged `DecodedAxis` points
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._staged_pair
req: R-PE-V2.44
in: Definition definition; StagedOverlay overlay; tuple snapshot; object current
out: tuple[object, tuple[DecodedAxis, ...]] staged_and_axes
func: decodes overlay once when snapshot overlaps record span, returning `(BenchValues | Refusal, decoded.axes)`; returns `(current, ())` when no snapshot entry overlaps (F-2)
examples: (T-12d) staged entry on `CAL_TRQ_CRV` returns staged values and staged X axis points
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._job_done
req: R-PE-V2.44
in: str kind; str name; int generation; object result; dict derived
out: None
func: validates staleness using `tuple(self._combined_edit(state).items()) != running[4]` for `"preview"` (F-1) before calling `_assign_result` and repainting
examples: (T-12e) preview for combined value+axis edit passes staleness check and populates `state.preview`/`state.runs`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._assign_result
req: R-PE-V2.44
in: str kind; BenchState state; object result; dict derived
out: AxisBenchState updated
func: upgrades `state` via `_as_axis_state` and updates `staged_axes = derived.get("staged_axes", ())` on `"decode"` and `"staged"` results alongside `values`, `staged`, `axes`, `preview`, and `runs` (F-2, F-3)
examples: (T-12f) `"staged"` result stores updated `staged_axes` on `AxisBenchState`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.check_action
req: R-PE-V2.43
in: str action; tuple parameters
out: bool | None allowed
func: gates `"toggle_axis"` on `state is not None and state.focus and not self._input_has_focus()`; preserves existing gates for cursor/page/tool/leave_bench/stage_record/open_bulk_paste/paste_clipboard (F-5)
examples: (T-12g) `toggle_axis` enabled only while bench focus is active and op input is not focused
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_edit
req: R-PE-V2.43
in: None
out: None
func: Enter on bench body turns `focus=True`, then focuses `#patch_sheet_input`; when `axis_cursor is not None` seeds input with current/edited breakpoint text and `select_on_focus=True` so explicit Enter edits cleanly (F-9)
examples: (T-12h) Enter during `axis_cursor=("X", 2)` focuses input seeded with `"3000"`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_toggle_axis
req: R-PE-V2.43, R-PE-V2.45
in: None
out: None
func: `a` binding: refuses rows with `state.refusal is not None and state.job != "decode"` (naming `plain(state.refusal.message)`), decoding rows, and rows with empty `editable_std_axes` keeping `axis_cursor=None` with explicit status; otherwise cycles `None -> (axes[0].letter, clamped_k) -> ... -> None` clamping aligned value `cursor`/`anchor` into grid bounds, clearing inline/dirty/stale input text, and revealing `k` (F-5, F-6, F-9)
examples: (T-13) `a` on `CAL_TRQ_CRV` toggles `None -> ("X", cursor_col) -> None`; `a` on `FIX_AXIS`/`COM_AXIS`/`VAL_BLK` or `A2L-DEF-AXIS-PARTIAL` keeps `None` and reports status
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._step_axis
req: R-PE-V2.43
in: SheetRow row; AxisBenchState state; int delta
out: None
func: clamps `k + delta` into `[0, axis.point_count - 1]` for active `axis_cursor == (letter, k)`, updates `axis_cursor` and grid-clamped value `cursor`/`anchor`, and calls `_reveal` so the viewport tracks the focused breakpoint (F-6)
examples: (T-14) `axis_cursor=("X", 0)` + `delta=-1` stays `("X", 0)`; `delta=+1` moves to `("X", 1)`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._apply_axis_input
req: R-PE-V2.43, R-PE-V2.44, R-PE-V2.45
in: SheetRow row; AxisBenchState state; str text
out: AxisBenchState | None updated
func: verifies active `axis_cursor == (letter, k)` belongs to `editable_std_axes(row.definition)`; rejects any character outside ASCII printable `0x20..0x7E` BEFORE stripping (`\x85`/`\xa0`/`\t`/`\n` refused fail-closed, F-6); validates `body = text.strip(" ")` strictly with `parse_operand(body)` (rejecting empty, non-numeric, NaN/Inf, or multi-token/comma text returning `None` with status); compares `body` against base `Decoded.text` (guarding `isinstance(pt, Decoded)`) popping unchanged points, pushes bounded 32-step `axis_undo`, clears input dirty flags, and calls `_edit_changed`
examples: (T-15) `"3200"` at `("X", 2)` sets `axis_edit[("X", 2)] = "3200"` and queues preview; `"\x853200"`, `"abc"`, or `"3100, 3200"` refuses returning `None`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._undo_axis
req: R-PE-V2.43
in: AxisBenchState state
out: AxisBenchState updated
func: pops the previous `axis_edit` snapshot from `state.axis_undo` or sets refusal status when `axis_undo` is empty (never crosses into `state.undo`)
examples: (T-16) `u` in axis mode after setting `X[2]=3200` restores `axis_edit == {}`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._commit_inline_step
req: R-PE-V2.43
in: SheetRow row; BenchState state; int dx; int dy; bool extend
out: None
func: when `axis_cursor == (letter, _)` commits via `_apply_axis_input`, returns early without stepping if refused (`None`, F-5), otherwise ends inline edit, focuses `#patch_sheet_body`, and steps along `letter` (`dx` on X, `dy` on Y) via `_step_axis`; when `axis_cursor is None` runs inc-4 value commit-and-step
examples: (T-17) typing `3200` then `right` on `("X", 2)` commits `3200` and steps to `("X", 3)`; typing `abc` then `right` stays on `("X", 2)` in input
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.on_key
req: R-PE-V2.43
in: events.Key event
out: None
func: starts inline edit on `0-9-.+` when bench focus is active on decoded numeric value cells OR whenever `axis_cursor is not None` (even on `TAB_VERB` curves/maps, F-5); routes arrows during inline edit to `_commit_inline_step`
examples: (T-17a) typing `3` during `axis_cursor=("X", 2)` on a `TAB_VERB` curve starts inline edit with `"3"`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_move
req: R-PE-V2.43
in: int delta
out: None
func: in bench focus with `axis_cursor == ("Y", k)` steps Y via `_step_axis`; with `axis_cursor == ("X", k)` swallows vertical arrows without moving value cursor (F-5); otherwise moves value cursor or selects row
examples: (T-17b) `down` during `axis_cursor=("X", 2)` keeps `axis_cursor=("X", 2)` and value cursor unchanged
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_choose
req: R-PE-V2.43
in: int delta
out: None
func: in bench focus with `axis_cursor == ("X", k)` steps X via `_step_axis`; with `axis_cursor == ("Y", k)` swallows horizontal arrows without moving value cursor (F-5); otherwise moves value cursor or chooses enum
examples: (T-17c) `right` during `axis_cursor=("X", 2)` moves to `("X", 3)`; `right` during `("Y", 0)` is swallowed
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_cursor
req: R-PE-V2.43
in: int dx; int dy
out: None
func: in bench focus with `axis_cursor is not None`, swallows shift+arrows (or steps along active axis without extending value anchor) so value selection is never corrupted during axis focus (F-5)
examples: (T-17d) `shift+right` during `axis_cursor=("X", 2)` does not mutate value `anchor`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_page
req: R-PE-V2.43
in: object direction
out: None
func: in bench focus with `axis_cursor is not None`, returns without mutating value cursor/origin (F-5)
examples: (T-17e) `pagedown` during `axis_cursor=("X", 2)` preserves `axis_cursor` and `origin`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_leave_bench
req: R-PE-V2.43
in: None
out: None
func: first `Escape` while `axis_cursor is not None` clears `axis_cursor=None` keeping `state.focus=True`; second `Escape` turns `state.focus=False` (F-5)
examples: (T-17f) Escape in axis mode drops to value cells (`focus=True, axis_cursor=None`); 2nd Escape sets `focus=False`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._live_bench_draft
req: R-PE-V2.43
in: SheetRow | None row
out: str | None draft
func: returns `None` whenever `axis_cursor is not None` so `four_base_for_row` never mis-encodes axis breakpoint text against value-cell limits (F-5)
examples: (T-17g) typing `"3200"` on `CAL_TRQ_CRV` `X[2]` returns `None` from `_live_bench_draft` (no bogus `>1000` value limit refusal)
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._focus_base
req: R-PE-V2.43
in: str base
out: None
func: when a bench row has `axis_cursor is not None` and `base != "phys"`, refuses with explicit status instead of focusing secondary value-cell base inputs (F-5)
examples: (T-17h) `Alt+X` during `axis_cursor=("X", 2)` emits status refusal and keeps focus off `#v2_inp_hex`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._on_secondary_base_input
req: R-PE-V2.43
in: SheetRow row; str value; str base
out: None
func: refuses secondary-base edits with explicit status when `axis_cursor is not None` so value cells are never silently mutated during axis focus (F-5)
examples: (T-17i) editing `#v2_inp_hex` during `axis_cursor=("X", 2)` refuses with status and leaves `state.edit == {}`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_snap_precision
req: R-PE-V2.43
in: None
out: None
func: refuses `Alt+N` snap with explicit status when `axis_cursor is not None` instead of snapping value cells (F-5)
examples: (T-17j) `Alt+N` during `axis_cursor=("X", 2)` refuses with status and mutates 0 value cells
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._on_formula_escape
req: R-PE-V2.43
in: None
out: None
func: Escape from op input clears inline state/dirty input, returns focus to `#patch_sheet_body`, and preserves `focus=True` AND active `axis_cursor` (F-5)
examples: (T-17k) Escape while typing an axis breakpoint cancels input and stays on `axis_cursor=("X", 2)`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._revert_button_pressed
req: R-PE-V2.44
in: None
out: None
func: clears BOTH `edit={}` and `axis_edit={}`, `axis_undo=()`, `axis_cursor=None`, `preview=None`, `runs=()`, `status=None`, and pending dirty input (F-4)
examples: (T-17l) pressing Revert clears pending axis and value edits together
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._stage_button_pressed
req: R-PE-V2.44, R-PE-V2.45
in: None
out: None
func: flushes dirty inline/op input to `_apply_axis_input` when `axis_cursor is not None` else `_apply_bench_input`, then stages via `action_stage_record()` whenever `_combined_edit(state)` is non-empty (F-4)
examples: (T-17m) clicking `[Stage]` with axis-only edit enqueues atomic record stage
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_tool
req: R-PE-V2.43
in: str key
out: None
func: when `axis_cursor is not None`, routes `u` to `_undo_axis` + `_edit_changed` and refuses `s`/`d`/`p`/`i`/`m` with explicit status (F-5); when `axis_cursor is None`, runs inc-4 tool behavior (`u` uses value `undo` only)
examples: (T-17n) pressing `i`/`m`/`d`/`p` in axis mode emits status refusal and leaves `state.edit` untouched; `u` undoes last axis edit
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._edit_changed
req: R-PE-V2.44, R-PE-V2.45
in: str name; BenchState old; BenchState new
out: None
func: compares `_combined_edit(new)` against `_combined_edit(old)` and queues `"preview"` when merged edits are non-empty or clears preview/runs when empty, then repaints
examples: (T-18) changing `axis_edit` alone queues `"preview"` through `encode_values`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.on_array_bench_sheet_bench_apply_requested
req: R-PE-V2.43, R-PE-V2.45
in: ArrayBenchSheet.BenchApplyRequested event
out: None
func: when `axis_cursor is not None`, commits via `_apply_axis_input(row, state, event.text)`, ends inline edit, returns focus to `#patch_sheet_body` keeping `focus=True` and `axis_cursor` active when accepted, and stays focused on input when refused (F-4)
examples: (T-18a) pressing Enter with `"3200"` during `axis_cursor=("X", 2)` commits axis breakpoint; `"3100, 3200"` refuses fail-closed
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._open_paste_modal
req: R-PE-V2.43
in: str initial_text; str initial_base = "phys"
out: None
func: refuses with explicit status when `axis_cursor is not None` so `Alt+B`, `Ctrl+V`, `on_paste`, and `_make_input_paste_hook` never silently paste onto value cells during axis focus (F-5)
examples: (T-18b) `Alt+B` during `axis_cursor=("X", 2)` emits status refusal and pushes 0 modals
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_stage_record
req: R-PE-V2.44, R-PE-V2.45
in: None
out: None
func: `Alt+S` action: refuses while `state.values is None or state.job == "decode"`, flushes dirty inline axis/value input first (aborting if invalid, F-4), then checks `_combined_edit(state)` and enqueues `"record"` with `tuple(combined.items())` so `encode_values` encodes axis and value edits atomically or returns `Refusal` (staging 0 bytes)
examples: (T-19) `CAL_TRQ_CRV` `X[2]=3200` + `[2]=150` -> stages 22-byte record with `+0x00=05 00`, `+0x06=80 0C`, `+0x10=2C 01`; `X[2]=4500` -> monotony refusal, 0 bytes staged
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.record_staged
req: R-PE-V2.44
in: str name; tuple edit
out: None
func: upgrades `state` via `_as_axis_state`; when `tuple(_combined_edit(state).items()) == tuple(edit)`, clears `edit`, `undo`, `axis_edit`, `axis_undo`, `preview`, `runs`, and `status`, then repaints (F-3)
examples: (T-20) after `Alt+S` confirms combined record, both `state.edit` and `state.axis_edit` are `{}`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.on_staging_sheet_selection_changed
req: R-PE-V2.44
in: StagingSheet.SelectionChanged event
out: None
func: on large-row eviction (`element_count > BENCH_LARGE`) clears `staged_axes=()` and `axis_cursor=None` alongside `values`/`axes` (F-2); on bench row selection enqueues `"preview"` whenever `_combined_edit(state)` is non-empty (F-1)
examples: (T-20a) selecting away from large row drops `staged_axes`; returning to row with `axis_edit` requeues preview
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.show_page
req: R-PE-V2.43
in: list names; dict definitions; object a2l_data; object image
out: None
func: rebuilds rows and resets `axis_cursor=None` on retained states so A2L reload cannot leave an out-of-bounds `axis_cursor` (F-6)
examples: (T-20b) reloading page resets `axis_cursor` to `None`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.set_document
req: R-PE-V2.44
in: tuple entries; object image
out: None
func: requeues `"preview"` on selected bench row whenever `_combined_edit(state)` is non-empty (F-1), and requeues `"staged"` when `_staged_differs` reports value or axis diff (F-2)
examples: (T-20c) removing an axis-only staged entry requeues `"staged"` and clears stale `staged_axes` highlight
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._staged_differs
req: R-PE-V2.44
in: str name
out: bool differs
func: returns True when `state.staged != state.values` OR `staged_axes` holds any `Decoded` point differing from base `state.axes` (F-2)
examples: (T-20d) row with axis-only staged change returns True so undo/remove triggers `"staged"` refresh
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

register_bench_kinds
req: R-PE-V2.42
in: None
out: None
func: registers `cells=axis_bench_cells` and `mark=axis_bench_mark` in `_KIND_OPS` for `BENCH_KINDS`
examples: (T-21) `_KIND_OPS["curve"].cells is axis_bench_cells` and `.mark is axis_bench_mark`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

section_body_text
req: R-PE-V2.46
in: str window_key
out: str body
func: renders `WINDOW_HELP_SECTIONS["patch"]["steps"]` (exact pinned length 57) reconciled in place so every live panel-local shortcut (`Alt+P`, `Alt+D`, `Alt+X`, `Alt+U`, `Alt+N`, `Alt+V`, `Alt+A`, `Alt+W`, `Alt+J`, `Alt+R`, `Alt+T`, `Alt+E`, `Alt+S`, `Alt+B`, `Ctrl+V`, `Alt+I`, `s`, `d`, `p`, `i`, `m`, `u`, `a`, `Shift+arrows`, `PgUp`/`PgDn`, direct typing, arrow commit-and-step, and 4-stage lifecycle stepper) is documented with zero phantom keys, legacy `home`/`end` excluded from `STAGING SHEET`, `` `^L` `` kept in step 1, zero non-app backticks, zero `*...*` italic pairs, zero stale phrases, and all 56 `label — effect` lines intact (F-8)
examples: (T-22) `section_body_text("patch")` documents all live bindings across 57 numbered steps with 0 `_key_defects` and 0 mark/ref/stale hits
module: s19_app/tui/window_help.py

## Edges

bench_detail ──▶ editable_std_axes
when: bench detail checks whether the definition has editable STD_AXIS breakpoints
bench_detail ──▶ grid_canvas
when: bench detail renders a map or array grid canvas
bench_detail ──▶ chart_canvas
when: bench detail renders a curve chart canvas
bench_detail ──▶ tool_row
when: bench detail renders the tool row with optional a Axis indicator
grid_canvas ──▶ _shown_axis_point
when: grid canvas resolves pending or staged X header and Y gutter breakpoints
chart_canvas ──▶ editable_std_axes
when: chart canvas checks whether to allocate the 1-row X axis strip
chart_canvas ──▶ _shown_axis_point
when: chart canvas formats visible X axis strip and tick labels
ArrayBenchSheet._state_for ──▶ ArrayBenchSheet._as_axis_state
when: state lookup upgrades any plain BenchState to AxisBenchState
ArrayBenchSheet._assign_result ──▶ ArrayBenchSheet._as_axis_state
when: worker result updates AxisBenchState with staged_axes
ArrayBenchSheet.record_staged ──▶ ArrayBenchSheet._as_axis_state
when: stage confirmation clears axis fields safely
ArrayBenchSheet._start_next ──▶ ArrayBenchSheet._combined_edit
when: preview job snapshots merged value and axis edits
ArrayBenchSheet._job_done ──▶ ArrayBenchSheet._combined_edit
when: preview completion verifies merged edit is still current
ArrayBenchSheet._job_done ──▶ ArrayBenchSheet._assign_result
when: non-stale worker result updates state
ArrayBenchSheet._run_job ──▶ ArrayBenchSheet._staged_pair
when: decode job reads staged overlay values and staged_axes
ArrayBenchSheet.action_toggle_axis ──▶ editable_std_axes
when: pressing a inspects editable STD_AXIS definitions on the selected bench row
ArrayBenchSheet._apply_axis_input ──▶ editable_std_axes
when: committing axis text verifies the active axis is an editable STD_AXIS
ArrayBenchSheet._apply_axis_input ──▶ ArrayBenchSheet._edit_changed
when: valid axis edit queues live encode_values preview
ArrayBenchSheet.action_move ──▶ ArrayBenchSheet._step_axis
when: up or down steps Y axis cursor
ArrayBenchSheet.action_choose ──▶ ArrayBenchSheet._step_axis
when: left or right steps X axis cursor
ArrayBenchSheet._commit_inline_step ──▶ ArrayBenchSheet._apply_axis_input
when: arrow commit-and-step validates and stores inline axis breakpoint text
ArrayBenchSheet._commit_inline_step ──▶ ArrayBenchSheet._step_axis
when: arrow commit-and-step moves axis_cursor to the adjacent breakpoint
ArrayBenchSheet.on_key ──▶ ArrayBenchSheet._commit_inline_step
when: arrow key commits inline axis or value edit and steps cursor
ArrayBenchSheet.action_tool ──▶ ArrayBenchSheet._undo_axis
when: u undoes last axis edit while axis_cursor is active
ArrayBenchSheet.action_tool ──▶ ArrayBenchSheet._edit_changed
when: undo refreshes preview and paint
ArrayBenchSheet._edit_changed ──▶ ArrayBenchSheet._combined_edit
when: state change checks whether merged value and axis edits changed
ArrayBenchSheet.on_array_bench_sheet_bench_apply_requested ──▶ ArrayBenchSheet._apply_axis_input
when: Enter commits axis breakpoint edit while axis_cursor is active
ArrayBenchSheet._stage_button_pressed ──▶ ArrayBenchSheet._apply_axis_input
when: Stage button flushes dirty inline axis edit before staging
ArrayBenchSheet._stage_button_pressed ──▶ ArrayBenchSheet._combined_edit
when: Stage button checks whether value or axis edits exist
ArrayBenchSheet._stage_button_pressed ──▶ ArrayBenchSheet.action_stage_record
when: Stage button dispatches atomic record stage
ArrayBenchSheet.action_stage_record ──▶ ArrayBenchSheet._apply_axis_input
when: Alt+S flushes dirty inline axis input before staging
ArrayBenchSheet.action_stage_record ──▶ ArrayBenchSheet._combined_edit
when: Alt+S collects merged value and axis edits for atomic encode_values record stage
ArrayBenchSheet.record_staged ──▶ ArrayBenchSheet._combined_edit
when: stage confirmation verifies merged edit matches before clearing value and axis state
ArrayBenchSheet.on_staging_sheet_selection_changed ──▶ ArrayBenchSheet._combined_edit
when: selecting bench row with pending axis edit requeues preview
ArrayBenchSheet.set_document ──▶ ArrayBenchSheet._combined_edit
when: document update requeues preview for pending axis edit
ArrayBenchSheet.set_document ──▶ ArrayBenchSheet._staged_differs
when: document update checks whether staged values or staged_axes changed
register_bench_kinds ──▶ axis_bench_cells
when: module registration binds axis-aware sheet row cells
register_bench_kinds ──▶ axis_bench_mark
when: module registration binds axis-aware sheet row mark
