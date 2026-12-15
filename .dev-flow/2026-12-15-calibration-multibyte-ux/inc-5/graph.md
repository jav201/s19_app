# Code-Wire Graph, calibration multibyte UX, increment 5

Scope: strictly 3 source files (`s19_app/tui/definition_bench_view.py`, `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`, `s19_app/tui/window_help.py`).
Zero edits to engine-frozen files, `s19_app/tui/a2l_definition.py`, `s19_app/tui/definition_bench.py`, `S19TuiApp.BINDINGS`, `WINDOW_KEYS`, or raw hex colour census.

## Nodes

editable_std_axes
req: R-PE-V2.42, R-PE-V2.45
in: Definition definition
out: tuple[AxisDefinition, ...] axes
func: returns the tuple of `AxisDefinition` entries in `definition.axes` whose `axis_kind == "STD_AXIS"`, `has_points` is True, `(point_count or 0) > 0`, and `letter in ("X", "Y")`; returns `()` for `FIX_AXIS`, `COM_AXIS`, `VAL_BLK`, or empty axes
examples: (T-1) `CAL_TRQ_CRV` (`STD_AXIS` X, 5 pts) -> 1-tuple `(X,)`
examples: (T-2) `CURVE_DEF_0001` (`COM_AXIS`), `FIX_AXIS`, `VAL_BLK_DEF_0001` -> `()`
module: s19_app/tui/definition_bench_view.py

_shown_axis_point
req: R-PE-V2.42, R-PE-V2.44
in: str letter; int index; str base_label; BenchState | None state
out: tuple[str, bool] label_and_edited
func: checks pending `state.axis_edit[(letter, index)]` first (returning `(plain(text), True)`), else compares `state.staged_axes` decoded point `index` against `base_label` (returning `(plain(pt.text), True)` when different), else returns `(base_label, False)`
examples: (T-3) `axis_edit={("X", 2): "3200"}` -> `("3200", True)`; unmodified index -> `("3000", False)`
module: s19_app/tui/definition_bench_view.py

axis_bench_cells
req: R-PE-V2.42, R-PE-V2.45
in: SheetRow row; BenchState | None state; SheetWidths widths
out: tuple[Text, Text, Text, Text, Text] cells
func: delegates to `bench_cells(row, state, widths)`; when `axis_edit` is empty returns unchanged; otherwise combines value change count and `len(axis_edit)` in `New` (e.g. `1 pt+1 ax` or `1 axis`), preserves `✗ refused` in `Δ` when `isinstance(state.preview, Refusal)`, and shows `<n> axis` in `Δ` when only axis edits are pending
examples: (T-4) `axis_edit={("X", 2): "3200"}` with 0 value edits -> `New="1 axis"`, `Δ="1 axis"` (or `"✗ refused"` on monotony refusal)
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
func: paints 2D/flat grid canvas overlaying `_shown_axis_point` on X column headers and Y row gutter (`EDIT` bold + `*` when edited, `▸` on active `axis_cursor` while suppressing value-cell `▸`); byte-identical when `axis_cursor` is `None` and no axis edits/staged axes differ; never exceeds `room` lines or `width` cells
examples: (T-6) `MAP_DEF_0001` (`STD_AXIS` X) with `axis_cursor=("X", 1)` and `axis_edit={("X", 1): "600"}` -> header shows `▸600*` in `EDIT` style and value cell omits `▸`
module: s19_app/tui/definition_bench_view.py

chart_canvas
req: R-PE-V2.42
in: Definition definition; Grid grid; BenchValues values; BenchValues | None staged; BenchState state; int width; int room
out: list[Text] lines
func: paints curve chart canvas; when `editable_std_axes(definition)` contains `"X"` and `room >= 3`, reserves 1 row for a scrubbed `X axis` breakpoint strip showing visible breakpoints with `▸` on `axis_cursor`, `*` and `EDIT` on edited/staged points (`h >= 1`, `len(lines) <= room`, `max cell_len <= width`); leaves `COM_AXIS`/`FIX_AXIS` curves byte-identical
examples: (T-7) `CAL_TRQ_CRV` with `axis_cursor=("X", 2)` and `axis_edit={("X", 2): "3200"}` -> `X axis` strip displays `▸3200*` within `width` and `len(lines) <= room`
module: s19_app/tui/definition_bench_view.py

tool_row
req: R-PE-V2.42
in: str tool; bool has_std_axis = False; bool axis_active = False
out: Text line
func: paints bench tool row; when `has_std_axis` is True appends ` a  Axis` (reversed when `axis_active`, clearing tool reverse on value tools) right before `    shift+arrows select`; byte-identical for default 1-arg calls
examples: (T-8) `tool_row("s", has_std_axis=True, axis_active=True)` -> ` a  Axis` reversed, ends with `shift+arrows select`
module: s19_app/tui/definition_bench_view.py

op_line
req: R-PE-V2.42
in: SheetRow row; BenchState state; int width
out: tuple[str, Text] name_and_tail
func: when `axis_cursor == (letter, k)` renders `[<letter><k>]` suffix on `name` (within `_NAME_CELLS`) and `Axis <letter>[<k>]` plus axis unit, `state.preview` verdict (`✓`/`▲`/`✗`), and `enter apply  a/esc cells  alt+s stage record` cut to `width`; unchanged when `axis_cursor` is `None`
examples: (T-9) `CAL_TRQ_CRV` with `axis_cursor=("X", 2)` -> `name` ends with `[X2]`, tail names `Axis X[2]` and preview verdict
module: s19_app/tui/definition_bench_view.py

bench_detail
req: R-PE-V2.42
in: SheetRow row; Preview | None preview; int width; BenchState | None state; int room
out: list[Text] lines
func: paints full bench detail passing `has_std_axis=bool(editable_std_axes(row.definition))` and `axis_active=getattr(state, "axis_cursor", None) is not None` to `tool_row`, keeping every line `<= width` and total `<= room`
examples: (T-10) `CAL_TRQ_CRV` detail includes ` a  Axis` and `X axis` strip inside `room` and `width`
module: s19_app/tui/definition_bench_view.py

ArrayBenchSheet._state_for
req: R-PE-V2.42, R-PE-V2.43
in: str name
out: AxisBenchState state
func: returns cached `AxisBenchState` for `name`, creating a fresh `AxisBenchState()` when absent (preserving `BenchState` subclass compatibility with `dataclasses.replace`)
examples: (T-11) fresh bench row gets `AxisBenchState(axis_cursor=None, axis_edit={}, axis_undo=(), staged_axes=())`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._combined_edit
req: R-PE-V2.44
in: BenchState | None state
out: dict[tuple, str] merged
func: merges `state.edit` and `getattr(state, "axis_edit", {})` into one dict accepted directly by `a2l_definition.encode_values`
examples: (T-12) `edit={(2,): "150"}` + `axis_edit={("X", 2): "3200"}` -> `{(2,): "150", ("X", 2): "3200"}`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_toggle_axis
req: R-PE-V2.43, R-PE-V2.45
in: None
out: None
func: `a` binding gated to `state.focus` and non-input focus; refuses decoding rows and rows with empty `editable_std_axes` keeping `axis_cursor=None` with explicit status; otherwise cycles `None -> (axes[0].letter, clamped_k) -> ... -> None`, clears inline/dirty state, and scrolls viewport to reveal `k`
examples: (T-13) `a` on `CAL_TRQ_CRV` toggles `None -> ("X", cursor_col) -> None`; `a` on `VAL_BLK` keeps `None` and reports status
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._step_axis
req: R-PE-V2.43
in: SheetRow row; AxisBenchState state; int delta
out: None
func: clamps `k + delta` into `[0, axis.point_count - 1]` for active `axis_cursor == (letter, k)`, updates `axis_cursor` and aligned value `cursor`/`anchor`, and calls `_reveal` so the viewport tracks the focused breakpoint
examples: (T-14) `axis_cursor=("X", 0)` + `delta=-1` stays `("X", 0)`; `delta=+1` moves to `("X", 1)`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._apply_axis_input
req: R-PE-V2.43, R-PE-V2.44, R-PE-V2.45
in: SheetRow row; AxisBenchState state; str text
out: AxisBenchState | None updated
func: verifies active `axis_cursor == (letter, k)` belongs to `editable_std_axes(row.definition)`; validates stripped `text` strictly with `parse_operand` (rejecting empty, non-numeric, NaN/Inf, or multi-token/comma text fail-closed returning `None` with status); updates or pops `(letter, k)` in `axis_edit` against decoded base point, pushes bounded 32-step `axis_undo`, and calls `_edit_changed` to trigger live `encode_values` preview
examples: (T-15) `"3200"` at `("X", 2)` sets `axis_edit[("X", 2)] = "3200"` and queues preview; `"abc"` or `"3100, 3200"` refuses leaving `axis_edit` unchanged
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._undo_axis
req: R-PE-V2.43
in: AxisBenchState state
out: AxisBenchState updated
func: pops the previous `axis_edit` snapshot from `state.axis_undo` or sets refusal status when `axis_undo` is empty
examples: (T-16) `u` after setting `X[2]=3200` restores `axis_edit == {}`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._commit_inline_step
req: R-PE-V2.43
in: SheetRow row; BenchState state; int dx; int dy; bool extend
out: None
func: when `axis_cursor is not None`, commits inline text via `_apply_axis_input`, ends inline edit, returns focus to `#patch_sheet_body`, and steps `axis_cursor` via `_step_axis` (`dx` on X, `dy` on Y); otherwise commits value cell and steps value cursor as in inc-4
examples: (T-17) typing `3200` then `right` on `("X", 2)` commits `3200` and steps to `("X", 3)`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._edit_changed
req: R-PE-V2.44, R-PE-V2.45
in: str name; BenchState old; BenchState new
out: None
func: compares `_combined_edit(new)` against `_combined_edit(old)` and queues `"preview"` when merged edits are non-empty or clears preview/runs when empty, then repaints
examples: (T-18) changing `axis_edit` alone queues `"preview"` through `encode_values`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_stage_record
req: R-PE-V2.44, R-PE-V2.45
in: None
out: None
func: `Alt+S` action: checks `_combined_edit(state)` and enqueues `"record"` with `tuple(combined.items())` so `encode_values` encodes axis and value edits atomically or returns `Refusal` (staging 0 bytes)
examples: (T-19) `CAL_TRQ_CRV` `X[2]=3200` + `[2]=150` -> stages 22-byte record with `+0x00=05 00`, `+0x06=80 0C`, `+0x10=2C 01`; `X[2]=4500` -> monotony refusal, 0 bytes staged
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.record_staged
req: R-PE-V2.44
in: str name; tuple edit
out: None
func: when `tuple(_combined_edit(state).items()) == tuple(edit)`, clears `edit`, `undo`, `axis_edit`, `axis_undo`, `preview`, `runs`, and `status`, then repaints
examples: (T-20) after `Alt+S` confirms combined record, both `state.edit` and `state.axis_edit` are `{}`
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
func: renders `WINDOW_HELP_SECTIONS["patch"]["steps"]` (exact pinned length 57) reconciled in place so every live panel-local shortcut (`Alt+P/D/X/U`, `Alt+N`, `Alt+V/A/W/J`, `Alt+R/T/E`, `Alt+S`, `Alt+B`, `Ctrl+V`, `Alt+I`, `a`, `i`, `m`, direct typing, arrow commit-and-step, 4-stage lifecycle stepper) is documented with zero phantom keys, zero backticked non-app tokens, and all existing `label — effect` and layout guards preserved
examples: (T-22) `section_body_text("patch")` contains every live panel-local key with 57 numbered steps and 0 `_key_defects`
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
when: chart canvas formats visible X axis breakpoints
ArrayBenchSheet.action_toggle_axis ──▶ editable_std_axes
when: pressing a inspects editable STD_AXIS definitions on the selected bench row
ArrayBenchSheet._apply_axis_input ──▶ editable_std_axes
when: committing axis text verifies the active axis is an editable STD_AXIS
ArrayBenchSheet._apply_axis_input ──▶ ArrayBenchSheet._edit_changed
when: valid axis edit queues live encode_values preview
ArrayBenchSheet._commit_inline_step ──▶ ArrayBenchSheet._apply_axis_input
when: arrow commit-and-step validates and stores inline axis breakpoint text
ArrayBenchSheet._commit_inline_step ──▶ ArrayBenchSheet._step_axis
when: arrow commit-and-step moves axis_cursor to the adjacent breakpoint
ArrayBenchSheet._edit_changed ──▶ ArrayBenchSheet._combined_edit
when: state change checks whether merged value and axis edits changed
ArrayBenchSheet.action_stage_record ──▶ ArrayBenchSheet._combined_edit
when: Alt+S collects merged value and axis edits for atomic encode_values record stage
ArrayBenchSheet.record_staged ──▶ ArrayBenchSheet._combined_edit
when: stage confirmation verifies merged edit matches before clearing value and axis state
register_bench_kinds ──▶ axis_bench_cells
when: module registration binds axis-aware sheet row cells
register_bench_kinds ──▶ axis_bench_mark
when: module registration binds axis-aware sheet row mark
