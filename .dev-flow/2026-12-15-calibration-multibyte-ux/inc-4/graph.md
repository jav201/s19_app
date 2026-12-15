# Code-Wire Graph, calibration multibyte UX, increment 4

Scope: 4 source files (`s19_app/tui/definition_bench.py`, `s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py`, `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`, `s19_app/tui/styles.tcss`).
Zero edits to engine-frozen files, `s19_app/tui/a2l_definition.py`, `S19TuiApp.BINDINGS`, or raw hex colour census.
Preserves all shipped `test_b103_inc9*` and `test_p279*` contracts (`Enter` #1 activates bench focus; explicit `Enter` #2 keeps `apply_tool(..., back=False)` semantics; `test_r_pe_bench_44` tool selection and app-binding isolation remain intact).

## Nodes

_parse_paste_matrix
req: R-PE-V2.36, R-PE-V2.37
in: str text; str base; int elem_size
out: tuple[list[list[str]] | None, str | None] rows_and_error
func: validates ASCII/UTF-8 length (`<= BENCH_PASTE_MAX_CHARS`), refuses C0 controls (except `\t`, `\r`, `\n`), C1 controls, DEL, lone surrogates, and bidi controls; normalizes `\r\n`/`\r` to `\n` and drops trailing blank lines; chooses delimiter (`\t` TSV, `,` CSV, else whitespace); in `hex` mode without tabs/commas groups `elem_size` hex byte tokens per cell; verifies rectangular `rows x cols` with `1 <= rows*cols <= BENCH_PASTE_MAX_CELLS` and fails closed on empty cells or ragged rows
examples: (T-1) `"10\t20\t30\n40\t50\t60"` (`phys`) -> `([["10","20","30"],["40","50","60"]], None)`
examples: (T-2) `"64 00 C8 00\n2C 01 90 01"` (`hex`, `elem_size=2`) -> `([["64 00","C8 00"],["2C 01","90 01"]], None)`
examples: (T-3) `"10\t20\n30"` -> `(None, "Ragged paste matrix: row 2 has 1 column(s), expected 2.")`
module: s19_app/tui/definition_bench.py

_decode_hex_paste_cell
req: R-PE-V2.36, R-PE-V2.37
in: str token; Definition scalar_def; int elem_size; dict | None a2l_data
out: tuple[str | None, str | None] phys_text_and_error
func: parses one cell in `hex` mode as either `0x<hex>` logical word (packed in `scalar_def.byte_order` or `"little"`) or space-separated hex bytes matching exact `elem_size`; decodes wire bytes canonically through `a2l_definition.decode_definition(scalar_def, a2l_data or {}, mem)` so `RAT_FUNC`, `LINEAR`, `TAB_INTP`, `BIT_MASK`, and `FLOAT32_IEEE` are respected without ad-hoc math; returns `(decoded.text, None)` or `(None, scrubbed_error)`
examples: (T-4) `"F4 01"` on `UWORD` LE `IDENTICAL` -> `("500", None)`; `"0x01F4"` -> `("500", None)`
examples: (T-5) `"ZZ"` or wrong byte width `"AA"` for 2-byte `UWORD` -> `(None, error)`
module: s19_app/tui/definition_bench.py

parse_2d_paste
req: R-PE-V2.36, R-PE-V2.37
in: str text; str base; Definition definition; Grid grid; BenchValues values; BenchState state; dict | None a2l_data
out: BenchPastePlan plan
func: parses rectangular 2D paste via `_parse_paste_matrix`; resolves target origin from multi-cell `Shift+arrows` selection (requiring exact `cols == sel_cols and rows == sel_rows`) or expands right/down from `state.cursor` checking `c0 + cols <= grid.nx`, `r0 + rows <= grid.ny`, and every cell index `< grid.count`; validates each token via `parse_operand` (`phys` numeric) or `_decode_hex_paste_cell` (`hex`) or literal text (`values.texts is not None`); maps every `(r, c)` to canonical `_position_of(grid, r0 + r, c0 + c)` respecting `ROW_DIR`/`COLUMN_DIR`; computes `max |new - current|` across finite cells; fails closed with `BenchPastePlan(ok=False, ..., updates=(), error=...)` on any violation
examples: (T-6) `3x2` TSV on `CAL_IGN_MAP` (3x2 `MAP`) at `(0,0)` -> `plan.ok=True, rows=2, cols=3, cell_count=6` with positions `(0,0)..(2,1)`
examples: (T-7) `4x2` TSV on `3x2` `CAL_IGN_MAP` -> `plan.ok=False, updates=()`, error mentions grid overflow
examples: (T-8) `2x1` TSV with `3x1` selection active -> `plan.ok=False, updates=()`, error mentions selection mismatch
module: s19_app/tui/definition_bench.py

apply_2d_paste
req: R-PE-V2.36, R-PE-V2.37
in: Definition definition; BenchState state; Grid grid; BenchValues values; BenchPastePlan plan
out: BenchState new_state
func: if `not plan.ok` returns `_refuse(state, plan.error or "Invalid 2D paste.")` leaving `state.edit` untouched; otherwise merges `plan.updates` into a copy of `state.edit` (dropping cells equal to `_current_text`) and commits via `_finish_apply(state, new_edit)` so one `u` undo restores the full pre-paste edit atomically
examples: (T-9) valid 6-cell `BenchPastePlan` -> updates all 6 positions and pushes 1 undo snapshot; `undo(new_state).edit == old.edit`
examples: (T-10) failed `BenchPastePlan(ok=False)` -> `new_state.edit == state.edit` and `new_state.status` carries refusal
module: s19_app/tui/definition_bench.py

BenchPasteModal.compose
req: R-PE-V2.41
in: None
out: ComposeResult widgets
func: composes modal dialog `#bench_paste_dialog` containing header title (`safe_text` literal `markup=False`), mode bar `#bench_paste_mode` (`Alt+T` Phys/Hex · `Alt+I` Insert · `Esc` Cancel), bounded `TextArea` `#bench_paste_textarea`, live plan summary `#bench_paste_summary` (`markup=False`), and footer buttons `#bench_paste_insert` (`Insert (Alt+I)`) and `#bench_paste_cancel` (`Cancel (Esc)`) styled via `styles.tcss` `$tokens` only
examples: (T-11) mounts inside `ModalScreen` at `80x24` and `118x34` with 0 clipped controls and 0 raw hex literals
module: s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py

BenchPasteModal.on_mount
req: R-PE-V2.41
in: None
out: None
func: seeds `#bench_paste_textarea` with clamped `initial_text`, calls `_refresh_plan()`, and focuses `#bench_paste_textarea`
examples: (T-12) mounting with `"10\t20\n30\t40"` populates textarea and computes initial `2x2` plan
module: s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py

BenchPasteModal._refresh_plan
req: R-PE-V2.41
in: None
out: BenchPastePlan plan
func: reads textarea text (clamping to `BENCH_PASTE_MAX_CHARS`), calls `parse_2d_paste(...)`, updates `#bench_paste_mode` and `#bench_paste_summary` with literal `Text` (`W×H`, target origin/selection match, `max |Δ|`, or scrubbed refusal), and sets `#bench_paste_insert.disabled = not plan.ok`
examples: (T-13) invalid ragged paste disables `#bench_paste_insert` and shows refusal; fixing matrix enables button and shows `3×2` and `max |Δ|`
module: s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py

BenchPasteModal.on_text_area_changed
req: R-PE-V2.41
in: TextArea.Changed event
out: None
func: stops event and calls `_refresh_plan()` on every edit inside `#bench_paste_textarea`
examples: (T-14) typing into `#bench_paste_textarea` updates live dimensions and refusal summary
module: s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py

BenchPasteModal.action_toggle_base
req: R-PE-V2.41
in: None
out: None
func: toggles modal base between `"phys"` and `"hex"` (`Alt+T`) and calls `_refresh_plan()`
examples: (T-15) pressing `Alt+T` switches mode bar to `Hex` and re-parses pasted hex bytes
module: s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py

BenchPasteModal.action_confirm_paste
req: R-PE-V2.41
in: None
out: None
func: refreshes plan and calls `self.dismiss(plan)` when `plan.ok` is True; stays open when `not plan.ok`
examples: (T-16) pressing `Alt+I` on valid `3x2` plan dismisses modal returning `BenchPastePlan`
module: s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py

BenchPasteModal.action_cancel_paste
req: R-PE-V2.41
in: None
out: None
func: dismisses modal with `None` (`Escape`), guaranteeing zero cell mutations
examples: (T-17) pressing `Escape` dismisses with `None` leaving `state.edit` unchanged
module: s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py

BenchPasteModal.on_button_pressed
req: R-PE-V2.41
in: Button.Pressed event
out: None
func: routes `#bench_paste_insert` to `action_confirm_paste()` and `#bench_paste_cancel` to `action_cancel_paste()`
examples: (T-18) clicking Cancel dismisses with `None`; clicking Insert dismisses with valid `BenchPastePlan`
module: s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py

ArrayBenchSheet.check_action
req: R-PE-V2.39, R-PE-V2.41
in: str action; tuple parameters
out: bool | None allowed
func: preserves shipped `cursor`/`page`/`tool`/`leave_bench`/`stage_record` gating and enables `open_bulk_paste` (`Alt+B`) whenever on a bench row with bench focus, op input focus, or right-pane focus
examples: (T-19) `check_action("open_bulk_paste", ())` is True on active bench row and False on scalar row
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_edit
req: R-PE-V2.38
in: None
out: None
func: preserves Enter #1 enabling `state.focus=True` and Enter #2 focusing `#patch_sheet_input`, explicitly setting `self._inline_editing = False` so explicit Enter keeps shipped `R-PE-BENCH.51` focus-stay behavior
examples: (T-20) Enter #1 sets `state.focus=True`; Enter #2 focuses `#patch_sheet_input` with `_inline_editing=False`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._start_inline_edit
req: R-PE-V2.38, R-PE-V2.40
in: SheetRow row; BenchState state; str char
out: None
func: enters direct spreadsheet cell edit from bench focus: sets `state.tool = "s"`, clears stale status/operands, sets `self._inline_editing = True`, marks `_bench_input_dirty`, writes `char` into `#patch_sheet_input` with cursor at end (no selection), enables and focuses `#patch_sheet_input`, and repaints live 4-base preview immediately
examples: (T-21) typing `"5"` on cell `[0]` in bench focus focuses `#patch_sheet_input` with `"5"`, cursor at index 1, `_inline_editing=True`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._commit_inline_step
req: R-PE-V2.38, R-PE-V2.40
in: SheetRow row; BenchState state; int dx; int dy; bool extend
out: None
func: commits `#patch_sheet_input.value` via `_apply_bench_input(row, state, text)`; if refused or error, keeps focus in `#patch_sheet_input` fail-closed; on clean commit clears `self._inline_editing = False`, returns focus to `self._body`, and steps/extends cursor via `_reveal(row.name, move_cursor(applied, grid, dx, dy, extend), grid)`
examples: (T-22) pressing `Right` after typing `"500"` commits `{(0,): "500"}`, returns focus to `#patch_sheet_body`, and moves cursor to `[1]`
examples: (T-23) pressing `Shift+Left` after typing `"800"` at `[3]` commits `[3]="800"` and extends selection to `[2..3]`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.on_key
req: R-PE-V2.38, R-PE-V2.40
in: events.Key event
out: None
func: handles two bench spreadsheet fast paths before falling back to `super().on_key(event)`: (1) when `state.focus` is True on a decoded numeric bench row and focus is on `#patch_sheet_body` (not an `Input`), a plain printable char in `"0123456789-.+"` stops/prevents default (shadowing app digit keys `1..6` ONLY inside active bench focus) and calls `_start_inline_edit(row, state, char)`; (2) when `self._inline_editing` is True and `#patch_sheet_input` has focus, `left`/`right`/`up`/`down` and `shift+{left,right,up,down}` stop/prevent default and call `_commit_inline_step(...)`
examples: (T-24) `state.focus=True`, press `"5"`, `"0"`, `"0"`, `"right"` -> commits `[0]="500"` and lands cursor on `[1]` in 4 keys
examples: (T-25) `state.focus=False`, press `"1"` -> not intercepted, switches to Workspace cleanly
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._on_formula_escape
req: R-PE-V2.38
in: None
out: None
func: clears `self._inline_editing = False` along with dirty/pending flags and returns focus to `#patch_sheet_body` with `state.focus=True` (cancelling inline edit cleanly and preserving `R-PE-BENCH.47` when entered explicitly)
examples: (T-26) typing `"99"` via direct typing then pressing `Escape` cancels without mutating `state.edit` and returns focus to `#patch_sheet_body`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_tool
req: R-PE-V2.39, R-PE-V2.40
in: str key
out: None
func: in active bench focus: `u` runs `undo(state)`; `s`/`d`/`p` select the tool without applying; `i` (Interpolate) and `m` (Smooth) select `tool=key` AND immediately run `apply_tool(row.definition, replace(state, tool=key, status=None), grid, state.values, "")` when decoded values exist (applying immediately on `>= 2` cols for `i` or `>= 3` cols for `m` over edited cells, or reporting honest refusal status on narrower selections while keeping `tool=key` so `R-PE-BENCH.44` stays intact)
examples: (T-27) `[0]=500`, `[3]=800`, selection `[0..3]`, single key `i` -> `state.edit` immediately holds `[1]="600"`, `[2]="700"`
examples: (T-28) single-cell selection `(0,0)`, key `i` -> `state.tool == "i"`, `state.edit` unchanged, honest status message emitted
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.on_array_bench_sheet_bench_apply_requested
req: R-PE-V2.38, R-PE-V2.40
in: ArrayBenchSheet.BenchApplyRequested event
out: None
func: applies bench input via `_apply_bench_input(row, state, event.text)`; when `self._inline_editing` was True and apply succeeded without status refusal, clears `self._inline_editing = False` and returns focus to `self._body` (`state.focus=True`); when entered explicitly (`_inline_editing=False`), keeps focus in `#patch_sheet_input` (`R-PE-BENCH.51`)
examples: (T-29) direct-typed `"800"` + `Enter` commits `[3]="800"` and returns focus to `#patch_sheet_body`; explicit `Enter` + `"10"` + `Enter` keeps focus in `#patch_sheet_input`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._open_paste_modal
req: R-PE-V2.41
in: str initial_text; str initial_base
out: None
func: validates active decoded bench row (`state.values is not None and state.job != "decode"`), clears `_inline_editing`, builds `grid = bench_grid(row.definition)`, and pushes `BenchPasteModal(row.name, row.definition, grid, state.values, state, initial_text=initial_text, a2l_data=self.a2l_data, initial_base=initial_base)` with callback `_on_bulk_paste_dismissed`
examples: (T-30) called on decoded `CAL_IGN_MAP` -> pushes `BenchPasteModal` onto screen stack
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_open_bulk_paste
req: R-PE-V2.41
in: None
out: None
func: panel-local `Alt+B` action: opens empty `BenchPasteModal` via `_open_paste_modal("", "phys")` on active bench row
examples: (T-31) press `Alt+B` on bench row -> opens `BenchPasteModal`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.on_paste
req: R-PE-V2.41
in: events.Paste event
out: None
func: when on a decoded bench row and pasted text contains `\n`, `\r`, or `\t`, stops/prevents default single-line paste and opens `BenchPasteModal` seeded with `event.text` (defaulting to `"hex"` when `#v2_inp_hex` held focus else `"phys"`)
examples: (T-32) `Paste("10\t20\n30\t40")` on `CAL_IGN_MAP` -> opens `BenchPasteModal` seeded with `2x2` matrix
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._on_bulk_paste_dismissed
req: R-PE-V2.41
in: str row_name; BenchPastePlan | None plan
out: None
func: callback when `BenchPasteModal` closes: if `plan is None or not plan.ok`, leaves `state.edit` unchanged; otherwise re-verifies row and `state.values`, applies `apply_2d_paste(...)`, calls `_edit_changed(row_name, state, new)` (queuing live preview), and returns focus to `#patch_sheet_body` with `state.focus=True`
examples: (T-33) valid `3x2` `BenchPastePlan` -> updates 6 cells on `CAL_IGN_MAP`; single `u` restores pre-paste state
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

## Edges

parse_2d_paste ──▶ _parse_paste_matrix
when: parser splits and validates rectangular paste text
parse_2d_paste ──▶ _decode_hex_paste_cell
when: parser decodes hex bytes or words through canonical a2l_definition
BenchPasteModal.on_mount ──▶ BenchPasteModal._refresh_plan
when: modal opens with optional seeded paste text
BenchPasteModal.on_text_area_changed ──▶ BenchPasteModal._refresh_plan
when: operator edits paste buffer in modal
BenchPasteModal.action_toggle_base ──▶ BenchPasteModal._refresh_plan
when: Alt+T toggles Phys and Hex paste parsing
BenchPasteModal._refresh_plan ──▶ parse_2d_paste
when: modal computes live WxH, max delta, and refusal verdict
BenchPasteModal.on_button_pressed ──▶ BenchPasteModal.action_confirm_paste
when: operator clicks Insert button
BenchPasteModal.on_button_pressed ──▶ BenchPasteModal.action_cancel_paste
when: operator clicks Cancel button
ArrayBenchSheet.on_key ──▶ ArrayBenchSheet._start_inline_edit
when: operator types digit, sign, or decimal in active bench focus
ArrayBenchSheet.on_key ──▶ ArrayBenchSheet._commit_inline_step
when: operator presses arrow or shift-arrow during inline cell edit
ArrayBenchSheet.action_open_bulk_paste ──▶ ArrayBenchSheet._open_paste_modal
when: operator presses Alt+B on bench row
ArrayBenchSheet.on_paste ──▶ ArrayBenchSheet._open_paste_modal
when: multi-line or tabbed paste arrives on bench row
ArrayBenchSheet._open_paste_modal ──▶ BenchPasteModal.compose
when: sheet pushes 2D bulk paste modal onto app screen stack
ArrayBenchSheet._on_bulk_paste_dismissed ──▶ apply_2d_paste
when: modal confirms valid BenchPastePlan
