# Code-Wire delta — Batch E Inc 2 Patch Editor Multi-Byte Calibration & V2 Bench Fixes (post-E3)

Stage E2 (updated with E3 rulings `R-E3-1`..`R-E3-13`). Base `feat/batch-e-field-usability-fixes @ 24462a423`. Source file budget: `4/4` (`s19_app/tui/patch_four_base.py`, `s19_app/tui/definition_bench.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`).

## Nodes

patch_four_base.bench_multibyte_and_untruncated_inputs
req: R-BE.6a, R-BE.7a, R-BE.7b
in: FourBasePair, four_base_for_row, decode_base_input, decode_bench_base_input, _pack_scalar, _decode_raw_int, _bench_cell_index, _elem_size_for_datatype
out: Untruncated dec_input/hex_input/utf_input fields on FourBasePair (preserving non-empty numeric utf_input and trailing-NUL-stripped text hex/dec decode); 1-D flat VAL_BLK tuple key (elem_idx,); STD_AXIS values_offset + datatype elem_sz + COLUMN_DIR address math; FLOAT16_IEEE, FLOAT64_IEEE UTF-8, overflow-safe _pack_scalar; multi-byte/multi-element decode_bench_base_input for array/curve/map
func: Add shared _elem_size_for_datatype(dt) (FLOAT16_IEEE=2, FLOAT32_IEEE=4, FLOAT64_IEEE=8, _INT_FMT). Extend FourBasePair with default-empty dec_input, hex_input, utf_input populated from full untruncated bytes/text up to min(span, 256) (preserving R-BD.2a zero-read when span<=0, non-empty printable/dot utf_input on numeric rows per R-E3-7, and plain() scrubbed text). Strip trailing NULs in decode_base_input for row.kind=="text" hex/dec (R-E3-4). Add FLOAT16_IEEE ("e", 2 B) in _pack_scalar/_decode_raw_int/decode_base_input, catch OverflowError in _pack_scalar returning (None,)*elem_sz, enforce math.isfinite on all float branches, and handle FLOAT64_IEEE in base=="utf" (R-E3-6). Fix _bench_cell_index to derive elem_sz from _elem_size_for_datatype(d.datatype), clamp max(0, d.values_offset or 0), honor COLUMN_DIR for 2d maps (R-E3-10), look up (elem_idx,) for chart/flat VAL_BLK, and show edited verdict whenever changed or state.edit (R-E3-11). Add pure decode_bench_base_input(row, user_text, base, start_index, max_elements) refusing odd multi-byte hex digits, non-multiple spans, non-finite floats, and out-of-span inputs fail-closed, supporting TAB_VERB enum_entries.
module: s19_app/tui/patch_four_base.py
examples: (R-BE.6a/1) decode_bench_base_input(val_blk_16_ubyte, "AA BB CC DD", "hex", 0, 16) == (["170", "187", "204", "221"], None); odd "AA B" refuses
examples: (R-BE.7b/1) 16 B ASCII "Cal (Rev2) 123\x00\x00" -> pair.utf_input == "Cal (Rev2) 123", len(pair.hex_input.split()) == 16, decode_base_input(hex) succeeds

definition_bench.preserve_edits_and_multi_set
req: R-BE.6a, R-BE.7a
in: _set_edit, apply_tool, apply_multi_set
out: Sequential cell edits preserve edits on other cells (named supersession of P-054 F-2 cross-cell replace, R-E3-1) while popping any selected cell restored to its current value; apply_multi_set applies 1..N contiguous operands starting at start_index into dict(state.edit) with undo history and bounds validation
func: Start new_edit = dict(state.edit) in _set_edit and apply_tool, updating selected positions when changed and popping positions brought back to current value (preserving R-PE-BENCH.58/.59). Add apply_multi_set(definition, state, grid, values, start_index, operands) validating start_index >= 0, operands non-empty, grid.nx > 0, and start_index + len(operands) <= grid.count fail-closed via _refuse (R-E3-10), mapping each element index to its I-2 position via _position_of, updating dict(state.edit), and pushing previous state.edit onto undo (<= _UNDO_MAX).
module: s19_app/tui/definition_bench.py
examples: (R-BE.7a/1) Set cell (0,) to "10", move to (1,), Set to "20" -> state.edit == {(0,): "10", (1,): "20"}
examples: (R-BE.6a/2) apply_multi_set(def, state, grid, vals, 0, ["170", "187"]) -> state.edit has (0,)="170" and (1,)="187"

sheet.scrollable_v2_pane_and_row_sync
req: R-BE.6b, R-BE.7b
in: StagingSheet.compose, _select, show_page, set_document, _paint_v2_pane, on_input_changed, on_button_pressed, _v2_pane_has_focus
out: #v2_right_pane is VerticalScroll(can_focus=False); _v2_force_sync=True on _select/show_page/set_document; base inputs populate from pair.dec_input/hex_input/utf_input; overridable _on_secondary_base_input, _stage_button_pressed, _revert_button_pressed hooks and _v2_pane_has_focus() helper
func: Replace Vertical(id="v2_right_pane") with VerticalScroll(id="v2_right_pane", can_focus=False) (R-E3-8). Set self._v2_force_sync = True in _select, show_page, and set_document so focused base inputs never hold stale values across row switches. Fill #v2_inp_dec/#v2_inp_hex/#v2_inp_utf from pair.dec_input/hex_input/utf_input. Add _v2_pane_has_focus() returning True when app.focused is inside #v2_right_pane. Delegate secondary-base decoding to _on_secondary_base_input and #v2_btn_stage/#v2_btn_revert presses to _stage_button_pressed/_revert_button_pressed.
module: s19_app/tui/screens_directionb/patch_editor/sheet.py
examples: (R-BE.7b/2) Focus #v2_inp_hex on row 0 then select row 1 -> #v2_inp_hex immediately displays row 1's hex bytes
examples: (R-BE.7b/3) At 120x30 and 80x24 #v2_right_pane is VerticalScroll(can_focus=False) and #v2_btn_stage scrolls into view

bench_sheet.multibyte_stage_and_revert
req: R-BE.6a, R-BE.6b, R-BE.7a
in: ArrayBenchSheet._on_secondary_base_input, _apply_bench_input, _stage_button_pressed, _revert_button_pressed, check_action, on_array_bench_sheet_bench_apply_requested, on_input_changed, _job_done
out: Multi-byte hex/dec/utf and multi-token Set Phys on bench rows decode via decode_bench_base_input and apply via apply_multi_set; _bench_input_dirty prevents re-applying stale _input.value after cursor move; clicking Stage applies dirty/pending input then calls action_stage_record(); clicking Revert clears state.edit/preview/runs/pending/queued preview jobs; check_action("stage_record") allows Alt+S when _v2_pane_has_focus()
func: Track _pending_bench_operands and _bench_input_dirty per row name (R-E3-3, R-E3-5), clearing both on apply, stage, revert, record_staged, show_page, _reveal, and row switch. Share _apply_bench_input(row, state, text) between on_array_bench_sheet_bench_apply_requested and _stage_button_pressed. Override _on_secondary_base_input for BENCH_KINDS to call decode_bench_base_input (single-element syncs _input to scalar text; multi-element stashes operands and syncs _input to ", ".join(operands)). Override _stage_button_pressed to fail-closed on _v2_base_error or decoding state, apply only dirty/pending input, and immediately call action_stage_record(). Override _revert_button_pressed to drop queued preview slot, clear state.edit/preview/runs/status/pending/dirty, force-sync inputs, and focus _body; ignore stale preview completions in _job_done (R-E3-9). Update check_action("stage_record") to allow when state.focus or _input_has_focus() or _v2_pane_has_focus() (R-E3-2).
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py
examples: (R-BE.6b/1) Enter "AA BB" in #v2_inp_hex on 16 B UBYTE VAL_BLK and click #v2_btn_stage -> RecordStageRequested emitted with 2 edited bytes
examples: (R-BE.7a/2) Click #v2_btn_revert on bench row with edits -> state.edit == {}, state.runs == ()
