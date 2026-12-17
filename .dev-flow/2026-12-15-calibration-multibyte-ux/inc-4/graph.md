# Code-Wire Graph, calibration multibyte UX, increment 4

Scope: 4 source files (`s19_app/tui/definition_bench.py`, `s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py`, `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`, `s19_app/tui/styles.tcss`).
Zero edits to engine-frozen files, `s19_app/tui/a2l_definition.py`, `S19TuiApp.BINDINGS`, or raw hex colour census.
E3 rulings F-1..F-11 folded: `select_on_focus=False` + `_end_inline_edit` lifecycle, `_take_paste` + `ctrl+v` + `on_paste` across all 3 bench surfaces, lossless `_scalar_paste_def` + `_decode_hex_paste_cell`, `CappedTextArea` (`R-PASTE.18`), `plain`/`name_echo` (`test_tc653_safe_text_import_census`), `BENCH_PASTE_MAX_CHARS + 1` fail-closed cap, inline numeric pre-validation, TOCTOU generation/pages/definition/values snapshot, `job != "decode"` guard, and compact `80x24` modal styles.

## Nodes

_parse_paste_matrix
req: R-PE-V2.36, R-PE-V2.37
in: str text; str base; int elem_size
out: tuple[list[list[str]] | None, str | None] rows_and_error
func: refuses empty text, `len(text) > BENCH_PASTE_MAX_CHARS` (`65535`, strictly below `_CLIPBOARD_CAP_CHARS = 65536` so clipboard-capped payloads refuse fail-closed across every ingress), and any character outside ASCII printable `0x20..0x7E` plus `\t\r\n` (rejecting C0/C1/DEL, lone surrogates, bidi controls, NBSP, `\u2028`/`\u2029`, and non-ASCII digits); normalizes `\r\n`/`\r` to `\n`, splits strictly on `"\n"`, strips trailing blank lines, refuses leading/internal blank lines; chooses delimiter (`\t` TSV, `,` CSV, else whitespace); in whitespace `hex` mode guards `elem_size <= 0`, preserves 1 cell per token if all tokens start with `0x`/`0X`, groups `elem_size` bare hex tokens when none start with `0x`/`0X`, and refuses mixed `0x` and bare tokens; enforces rectangular `rows x cols` with `1 <= rows*cols <= BENCH_PASTE_MAX_CELLS` and zero empty cells
examples: (T-1) `"10\t20\t30\n40\t50\t60"` (`phys`, 2) -> `([["10","20","30"],["40","50","60"]], None)`
examples: (T-2) `"64 00 C8 00\n2C 01 90 01"` (`hex`, 2) -> `([["64 00","C8 00"],["2C 01","90 01"]], None)`; `"0x0064 0x00C8"` (`hex`, 2) -> `([["0x0064","0x00C8"]], None)`
examples: (T-3) `"10\t20\n30"` or `"\u00a0"` or `"1\n\n2"` -> `(None, error)`
module: s19_app/tui/definition_bench.py

_scalar_paste_def
req: R-PE-V2.36, R-PE-V2.37
in: Definition definition; int elem_size
out: Definition scalar_def
func: builds a synthetic 1-element scalar `Definition` mirroring `patch_four_base._scalar_element_def` (`kind="enum"` if `conversion_type == "TAB_VERB"` else `"number"`, `address=0`, `byte_length=elem_size`, `shape=()`, `element_count=1`, `values_offset=0`, `index_mode=None`, `record_layout=None`, `axes=()`, `shared_with=None`, `refusal=None`, synthesizing `method_name="__SYNTH_METHOD__"` when `conversion_type not in (None, "IDENTICAL")` and `method_name in (None, "NO_COMPU_METHOD")`)
examples: (T-3a) `MAP` with `RAT_FUNC` and `method_name="NO_COMPU_METHOD"` -> `scalar_def.kind == "number"` and `scalar_def.method_name == "__SYNTH_METHOD__"`
module: s19_app/tui/definition_bench.py

_decode_hex_paste_cell
req: R-PE-V2.36, R-PE-V2.37
in: str token; Definition scalar_def; int elem_size; dict | None a2l_data
out: tuple[str | None, str | None] phys_text_and_error
func: parses one `hex` cell strictly as either a single `0x`/`0X` ASCII hex word (`1 <= len(digits) <= elem_size * 2`, unsigned in `"big"` if `byte_order == "big"` else `"little"`) or exactly `elem_size` space-separated 2-hex-digit ASCII bytes; decodes canonically via `a2l_definition.decode_definition(scalar_def, scrubbed_a2l, mem)`; refuses `Refusal`, unmatched `TAB_VERB` (`dec.value is None`), and non-finite `FLOAT16/32/64_IEEE` (`NaN`/`Inf`); returns lossless canonical physical string (never rounded `decoded.text`)
examples: (T-4) `"03 00"` on `LINEAR a=0.03, decimals=1` -> `("0.09", None)` (round-trips back to `b"\x03\x00"`)
examples: (T-5) `"00 00 C0 7F"` (`FLOAT32` NaN) or `"09"` (unmatched `TAB_VERB`) or `"AA"` (wrong width for `UWORD`) -> `(None, scrubbed_error)`
module: s19_app/tui/definition_bench.py

parse_2d_paste
req: R-PE-V2.36, R-PE-V2.37
in: str text; str base; Definition definition; Grid grid; BenchValues values; BenchState state; dict | None a2l_data
out: BenchPastePlan plan
func: validates `base in ("phys", "hex")` and `definition.refusal is None`; calls `_parse_paste_matrix`; resolves target origin `(min(anchor[0], cursor[0]), min(anchor[1], cursor[1]))` for multi-cell selection (requiring exact `cols == sel_cols and rows == sel_rows`) or expands right/down from `state.cursor` checking `c0 + cols <= grid.nx`, `r0 + rows <= grid.ny`, and every cell index `< grid.count`; validates each token via `parse_operand` (`phys` numeric), `_decode_hex_paste_cell` (`hex`), or literal text (`values.texts is not None`); maps `(r, c)` via `_position_of(grid, r0 + r, c0 + c)` matching `ROW_DIR`/`COLUMN_DIR`; computes finite `max |new - current|` (guarded with `math.isfinite`); scrubs echoed tokens via `name_echo`; fails closed with `BenchPastePlan(ok=False, ..., updates=(), error=...)` on any violation
examples: (T-6) `3x2` TSV on `CAL_IGN_MAP` (`ROW_DIR` or `COLUMN_DIR`) at `(0,0)` -> `plan.ok=True, rows=2, cols=3, cell_count=6`
examples: (T-7) `4x2` TSV on `3x2` map or `2x1` TSV on `3x1` selection -> `plan.ok=False, updates=()`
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
func: composes modal dialog `#bench_paste_dialog` containing header title (`name_echo` literal `markup=False`, zero `safe_text` import), mode bar `#bench_paste_mode` (`Alt+T` Phys/Hex · `Alt+I` Insert · `Esc` Cancel), `CappedTextArea` `#bench_paste_textarea` (`R-PASTE.18` compliant), live plan summary `#bench_paste_summary` (`markup=False`), and compact 1-row footer buttons `#bench_paste_insert` (`Insert (Alt+I)`) and `#bench_paste_cancel` (`Cancel (Esc)`) styled via `styles.tcss` `$tokens` only
examples: (T-11) mounts inside `ModalScreen` at `80x24` and `118x34` with 0 clipped controls, 0 raw hex literals, and `CappedTextArea`
module: s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py

BenchPasteModal.on_mount
req: R-PE-V2.41
in: None
out: None
func: seeds `#bench_paste_textarea` with `initial_text[:BENCH_PASTE_MAX_CHARS + 1]` (`65536` chars, preserving `>65535` refusal without silent truncation across every clipboard ingress while bounding UI memory), calls `_refresh_plan()`, and focuses `#bench_paste_textarea`
examples: (T-12) mounting with `"10\t20\n30\t40"` populates textarea and computes initial `2x2` plan; mounting with 70000 chars shows oversized refusal
module: s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py

BenchPasteModal._refresh_plan
req: R-PE-V2.41
in: None
out: BenchPastePlan plan
func: reads textarea text clamped to `BENCH_PASTE_MAX_CHARS + 1`, calls `parse_2d_paste(...)`, updates `#bench_paste_mode` and `#bench_paste_summary` with literal `Text` (`W×H`, target origin/selection match, `max |Δ|`, or `plain(plan.error)` refusal), and sets `#bench_paste_insert.disabled = not plan.ok`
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
func: priority `Alt+T` binding toggling modal base between `"phys"` and `"hex"` and calling `_refresh_plan()`
examples: (T-15) pressing `Alt+T` switches mode bar to `Hex` and re-parses pasted hex bytes
module: s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py

BenchPasteModal.action_confirm_paste
req: R-PE-V2.41
in: None
out: None
func: priority `Alt+I` binding: refreshes plan and calls `self.dismiss(plan)` when `plan.ok` is True; stays open when `not plan.ok`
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

ArrayBenchSheet.on_mount
req: R-PE-V2.41
in: None
out: None
func: starts busy timer and wires `OsClipboardInput`'s `_take_paste` hook on `_input`, `_v2_dec`, `_v2_hex`, and `_v2_utf` via `_make_input_paste_hook` so both bracketed paste and `Ctrl+V` of multi-line or tabbed text route to `BenchPasteModal` instead of truncating to line 1
examples: (T-18a) `Ctrl+V` or bracketed paste of `"10\t20\n30\t40"` inside `#patch_sheet_input` or `#v2_inp_hex` opens `BenchPasteModal` (with `"hex"` base for `#v2_inp_hex`)
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._make_input_paste_hook
req: R-PE-V2.41
in: str default_base
out: Callable[[str], bool] hook
func: returns a `_take_paste(text)` callback that checks if active row is a decoded bench row and `any(c in text for c in ("\n", "\r", "\t"))`; when True opens `BenchPasteModal(initial_text=text, initial_base=default_base)` and returns `True`; else returns `False` preserving single-line paste
examples: (T-18b) single-line `"123.5"` returns `False`; multi-line `"10\t20\n30\t40"` opens modal and returns `True`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.check_action
req: R-PE-V2.39, R-PE-V2.41
in: str action; tuple parameters
out: bool | None allowed
func: preserves shipped `cursor`/`page`/`tool`/`leave_bench`/`stage_record` gating; enables `open_bulk_paste` (`Alt+B`) when `row is not None and self.has_focus_within`; enables `paste_clipboard` (`Ctrl+V`) when `row is not None and not self._input_has_focus() and self.has_focus_within`
examples: (T-19) `check_action("open_bulk_paste", ())` is True on focused bench row and False on scalar row
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._end_inline_edit
req: R-PE-V2.38
in: None
out: None
func: resets `self._inline_editing = False` and restores `self._input.select_on_focus = True` whenever `_input` exists; called from `on_descendant_blur`, `action_edit`, `_on_formula_escape`, `_revert_button_pressed`, `action_leave_bench`, `action_snap_precision`, `record_staged`, `_select`, `show_page`, `set_document`, `_open_paste_modal`, and clean inline commits
examples: (T-19a) leaving inline edit via Tab or row switch clears `_inline_editing` and restores `select_on_focus=True`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.on_descendant_blur
req: R-PE-V2.38
in: events.DescendantBlur event
out: None
func: when `event.widget is self._input` and `self._inline_editing` is True, calls `_end_inline_edit()` so blur via Tab, `Alt+P/D/X/U`, or mouse click never leaves stale inline state
examples: (T-19b) Tab out of inline edit clears `_inline_editing` immediately
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_edit
req: R-PE-V2.38
in: None
out: None
func: preserves Enter #1 enabling `state.focus=True` and Enter #2 focusing `#patch_sheet_input`, calling `_end_inline_edit()` before focusing so explicit Enter retains `select_on_focus=True` and shipped `R-PE-BENCH.51` focus-stay behavior
examples: (T-20) Enter #1 sets `state.focus=True`; Enter #2 focuses `#patch_sheet_input` with `_inline_editing=False`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._start_inline_edit
req: R-PE-V2.38, R-PE-V2.40
in: SheetRow row; BenchState state; str char
out: None
func: sets `state.tool = "s"`, clears stale status/operands, sets `self._inline_editing = True`, marks `_bench_input_dirty`, disables `self._input.select_on_focus = False` BEFORE `focus()` (preventing Textual `Input._on_focus` select-all from overwriting the first typed digit), writes `char` inside `with self._input.prevent(Input.Changed):`, sets `cursor_position = len(char)`, enables and focuses `#patch_sheet_input`, and repaints live 4-base preview immediately
examples: (T-21) typing `"5"`, `"0"`, `"0"` on cell `[0]` produces exact value `"500"` (not `"00"`) with `_inline_editing=True`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._commit_inline_step
req: R-PE-V2.38, R-PE-V2.40
in: SheetRow row; BenchState state; int dx; int dy; bool extend
out: None
func: validates `#patch_sheet_input.value` via `parse_operand` (or every token for multi-token Set) on numeric bench rows BEFORE calling `_apply_bench_input`; on empty or invalid numeric text (e.g. `"-"`, `""`, `"5..0"`) emits honest status refusal and stays in `#patch_sheet_input` fail-closed; on clean commit calls `_end_inline_edit()`, returns focus to `self._body`, and steps/extends cursor via `_reveal(row.name, move_cursor(applied, grid, dx, dy, extend), grid)`
examples: (T-22) pressing `Right` after typing `"500"` commits `{(0,): "500"}`, returns focus to `#patch_sheet_body`, and moves cursor to `[1]`
examples: (T-23) typing `"-"` then `Right` refuses fail-closed leaving `state.edit` clean and focus in `#patch_sheet_input`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.on_key
req: R-PE-V2.38, R-PE-V2.40
in: events.Key event
out: None
func: handles two bench spreadsheet fast paths before `super().on_key(event)`: (1) when `state.focus` is True on a decoded numeric bench row (`state.values is not None and state.job != "decode" and state.values.texts is None`) and `#patch_sheet_body` has focus, a printable char in `"0123456789-.+"` with no `ctrl+`/`alt+` modifier stops/prevents default and calls `_start_inline_edit(row, state, char)`; (2) when `self._inline_editing` is True and `#patch_sheet_input` has focus, `left`/`right`/`up`/`down` and `shift+{left,right,up,down}` stop/prevent default and call `_commit_inline_step(...)`
examples: (T-24) `state.focus=True`, press `"5"`, `"0"`, `"0"`, `"right"` -> commits `[0]="500"` and lands cursor on `[1]` in 4 keys
examples: (T-25) `state.focus=False`, press `"1"` -> not intercepted, switches to Workspace cleanly
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._on_formula_escape
req: R-PE-V2.38
in: None
out: None
func: captures `was_inline = self._inline_editing`, calls `_end_inline_edit()`, clears dirty/pending flags, clears `#patch_sheet_input` text ONLY when `was_inline` was True (so explicit `Enter` preserves operand per `R-PE-BENCH.47`), and returns focus to `#patch_sheet_body` with `state.focus=True`
examples: (T-26) typing `"99"` via direct typing then pressing `Escape` cancels without mutating `state.edit` and clears `#patch_sheet_input`; explicit `Enter` keeps operand
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_tool
req: R-PE-V2.39, R-PE-V2.40
in: str key
out: None
func: guards `if self._input_has_focus(): return`; in active bench focus: `u` runs `undo(state)`; `s`/`d`/`p` select tool without applying; `i` (Interpolate) and `m` (Smooth) select `tool=key` AND immediately run `apply_tool(row.definition, replace(state, tool=key, status=None), grid, state.values, "")` when `state.values is not None and state.job != "decode"` (executing immediately on `>= 2` cols for `i` or `>= 3` cols for `m` over edited cells, or reporting honest refusal status on narrower/decoding selections while keeping `tool=key` so `R-PE-BENCH.44` stays intact)
examples: (T-27) `[0]=500`, `[3]=800`, selection `[0..3]`, single key `i` -> `state.edit` immediately holds `[1]="600"`, `[2]="700"`
examples: (T-28) single-cell selection `(0,0)`, key `i` -> `state.tool == "i"`, `state.edit` unchanged, honest status message emitted
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.on_array_bench_sheet_bench_apply_requested
req: R-PE-V2.38, R-PE-V2.40
in: ArrayBenchSheet.BenchApplyRequested event
out: None
func: when `self._inline_editing` is True on a numeric bench row, validates `parse_operand` fail-closed before applying; calls `_apply_bench_input(row, state, event.text)`; when `was_inline` and apply succeeded without status refusal, calls `_end_inline_edit()` and returns focus to `self._body` (`state.focus=True`); when entered explicitly (`_inline_editing=False`), keeps focus in `#patch_sheet_input` (`R-PE-BENCH.51`)
examples: (T-29) direct-typed `"800"` + `Enter` commits `[3]="800"` and returns focus to `#patch_sheet_body`; explicit `Enter` + `"10"` + `Enter` keeps focus in `#patch_sheet_input`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._open_paste_modal
req: R-PE-V2.41
in: str initial_text; str initial_base
out: None
func: guards `self.is_attached and self.app.screen is self.screen` (preventing stacked duplicate modals), verifies active decoded bench row (emitting honest status if `state.values is None or state.job == "decode"` or `state.refusal`), calls `_end_inline_edit()`, snapshots `(self.generation, self._pages, row.definition, state.values)`, and pushes `BenchPasteModal(...)` with `_on_bulk_paste_dismissed`
examples: (T-30) called on decoded `CAL_IGN_MAP` -> pushes one `BenchPasteModal`; double call while modal open is a no-op
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_open_bulk_paste
req: R-PE-V2.41
in: None
out: None
func: panel-local `Alt+B` action: opens empty `BenchPasteModal` via `_open_paste_modal("", "phys")` on active bench row
examples: (T-31) press `Alt+B` on bench row -> opens `BenchPasteModal`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_paste_clipboard
req: R-PE-V2.41
in: None
out: None
func: async `Ctrl+V` action on bench body (`not self._input_has_focus()`): snapshots active row name, reads clipboard via `os_clipboard_input.read_os_clipboard` in executor, re-checks focus and row identity after `await` (F-16), falls back to `self.app.clipboard`, and calls `_open_paste_modal(text, "phys")` if text contains `\n`, `\r`, or `\t`
examples: (T-31a) `Ctrl+V` on `#patch_sheet_body` with `"10\t20\n30\t40"` in clipboard -> opens `BenchPasteModal` seeded with `2x2` matrix
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.on_paste
req: R-PE-V2.41
in: events.Paste event
out: None
func: when on a decoded bench row and bracketed paste text on `#patch_sheet_body` contains `\n`, `\r`, or `\t`, stops/prevents default and opens `BenchPasteModal` seeded with `event.text`
examples: (T-32) `Paste("10\t20\n30\t40")` on `#patch_sheet_body` -> opens `BenchPasteModal` seeded with `2x2` matrix
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._on_bulk_paste_dismissed
req: R-PE-V2.41
in: str row_name; int open_gen; int open_pages; Definition open_def; BenchValues open_values; BenchPastePlan | None plan
out: None
func: guards `self.is_attached and self.is_mounted`; if `plan is None or not plan.ok`, leaves `state.edit` unchanged; verifies `(self.generation, self._pages, row.definition, state.values)` still match snapshot and `state.job != "decode"` (refusing with honest status and 0 mutations on TOCTOU drift); applies `apply_2d_paste(...)`, sets `focus=True`, calls `_edit_changed(row_name, state, new)`, and focuses `#patch_sheet_body`
examples: (T-33) valid `3x2` `BenchPastePlan` -> updates 6 cells on `CAL_IGN_MAP`; single `u` restores pre-paste state; stale generation bump -> refused with 0 mutations
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

## Edges

parse_2d_paste ──▶ _parse_paste_matrix
when: parser splits and validates rectangular paste text
parse_2d_paste ──▶ _scalar_paste_def
when: parser constructs canonical 1-element definition for hex decoding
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
ArrayBenchSheet.on_mount ──▶ ArrayBenchSheet._make_input_paste_hook
when: sheet mounts and wires OsClipboardInput _take_paste hooks
ArrayBenchSheet._make_input_paste_hook ──▶ ArrayBenchSheet._open_paste_modal
when: multi-line or tabbed paste arrives in any bench base input
ArrayBenchSheet.on_descendant_blur ──▶ ArrayBenchSheet._end_inline_edit
when: focus leaves inline op input via Tab, base jump, or click
ArrayBenchSheet.action_edit ──▶ ArrayBenchSheet._end_inline_edit
when: explicit Enter focuses op input preserving R-PE-BENCH.51
ArrayBenchSheet.on_key ──▶ ArrayBenchSheet._start_inline_edit
when: operator types digit, sign, or decimal in active bench focus
ArrayBenchSheet.on_key ──▶ ArrayBenchSheet._commit_inline_step
when: operator presses arrow or shift-arrow during inline cell edit
ArrayBenchSheet._commit_inline_step ──▶ ArrayBenchSheet._end_inline_edit
when: inline commit succeeds before stepping cursor
ArrayBenchSheet._on_formula_escape ──▶ ArrayBenchSheet._end_inline_edit
when: Escape cancels inline edit
ArrayBenchSheet.on_array_bench_sheet_bench_apply_requested ──▶ ArrayBenchSheet._end_inline_edit
when: inline Enter commits cell back to bench body
ArrayBenchSheet.action_open_bulk_paste ──▶ ArrayBenchSheet._open_paste_modal
when: operator presses Alt+B on bench row
ArrayBenchSheet.action_paste_clipboard ──▶ ArrayBenchSheet._open_paste_modal
when: Ctrl+V on bench body reads multi-line or tabbed clipboard text
ArrayBenchSheet.on_paste ──▶ ArrayBenchSheet._open_paste_modal
when: multi-line or tabbed bracketed paste arrives on bench body
ArrayBenchSheet._open_paste_modal ──▶ ArrayBenchSheet._end_inline_edit
when: opening modal cleanly terminates any active inline edit
ArrayBenchSheet._open_paste_modal ──▶ BenchPasteModal.compose
when: sheet pushes 2D bulk paste modal onto app screen stack
ArrayBenchSheet._on_bulk_paste_dismissed ──▶ apply_2d_paste
when: modal confirms valid BenchPastePlan with matching context snapshot
