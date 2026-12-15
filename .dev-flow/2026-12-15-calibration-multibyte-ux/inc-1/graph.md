# Calibration multibyte UX, increment 1 graph

The prototype is this graph only, written as the differences from `main` (`98167f438`), updated for E3 findings F-1 through F-10. Four source files are touched: `s19_app/tui/patch_four_base.py`, `s19_app/tui/definition_bench.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, and `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`. Shared interfaces exported for later increments: `FourBasePair.snap_candidate`, `StagingSheet._focus_base`, `StagingSheet._live_bench_draft`, and `ArrayBenchSheet._live_bench_draft`.

## Nodes

_scalar_element_def
req: R-PE-V2.15, R-PE-V2.18, R-PE-V2.22
in: Definition definition; bool relax_limits
out: Definition scalar_def
func: derives a single-element Definition at address 0 with `kind="enum"` when `definition.conversion_type == "TAB_VERB"` (or `definition.kind == "enum"`) else `"number"`, `byte_length=_elem_size_for_datatype(definition.datatype)`, `shape=()`, `element_count=1`, `values_offset=0`, `index_mode=None`, `record_layout=None`, `axes=()`, `shared_with=None`, `refusal=None`, preserving `_table_form`, `conversion_type`, `coeffs`, `coeffs_linear`, `compu_tab_ref`, `enum_entries`, `datatype`, `byte_order`, `bit_mask`, `limits`, and `decimals`; synthesizes `method_name="__SYNTH_METHOD__"` when a non-IDENTICAL conversion has `method_name=None`; when `relax_limits=True`, keeps `limits` and `decimals` intact (preserving quadratic `RAT_FUNC` root selection and `TAB_INTP` display tolerance) while setting `extended_limits=Limits(None, None, "", "")` and clearing `bit_mask` for standalone element byte packing
examples: (T-1) `CAL_RPM_LIM` (`RAT_FUNC COEFFS 0 10 0 0 0 1`) -> scalar `Definition(kind="number", address=0, byte_length=2, conversion_type="RAT_FUNC")`
examples: (T-2) `CAL_BLK_U16` (`VAL_BLK` `UWORD[4]`) -> scalar `Definition(kind="number", address=0, byte_length=2, shape=(), element_count=1)`
module: s19_app/tui/patch_four_base.py

_pack_scalar
req: R-PE-V2.15, R-PE-V2.22
in: float val; Definition definition; dict | None a2l_data
out: tuple[int | None, ...] packed_bytes
func: packs a physical float into wire-order bytes by delegating to `a2l_definition.encode_definition` over `_scalar_element_def(definition, relax_limits=True)` with scrubbed `{"compu_tabs_by_name": (a2l_data or {}).get("compu_tabs_by_name") or {}}` (never tripped by `a2l_data["errors"]`); for `FLOAT16_IEEE` (unsupported by frozen `a2l.py` encode), inverts via a `FLOAT64_IEEE` copy through `encode_definition` to get the exact raw float before `struct.pack(order + "e", raw_float)`; returns `(None,) * elem_sz` on non-finite values, overflow, or Refusal; defaults `a2l_data=None` for backward compatibility; zero Textual imports and zero raw hex color literals
examples: (T-3) `val=150.0`, `CAL_RPM_LIM` (`RAT_FUNC` `phys=raw/10`) -> `(0xDC, 0x05)`
examples: (T-4) `val=11.0`, `CAL_F32_LIN` (`FLOAT32_IEEE` `LINEAR 2*raw+1`) -> `(0x00, 0x00, 0xA0, 0x40)`
examples: (T-5) `val=70000.0`, `FLOAT16_IEEE` -> `(None, None)`
module: s19_app/tui/patch_four_base.py

snap_candidate_for_refusal
req: R-PE-V2.17, R-PE-V2.18
in: Definition definition; Refusal | None refusal; dict | None a2l_data; Mapping[int, int] | None image
out: str | None candidate
func: extracts and verifies the nearest representable physical candidate using normalized `_scalar_element_def(definition, relax_limits=False)` (returning `None` immediately when scalar `definition.shared_with is not None`); supports (1) `A2L-DEF-PRECISION` (`the nearest stored value is <v>`, skipping `(none)`), (2) non-integral `A2L-DEF-ENCODE` (`the converted raw value <signed_or_sci_float> is not integral` -> tries clamped integer candidates `[round(f), floor(f), ceil(f)]` ordered by `abs(k - f)`, checking `(k << shift) & ~mask == 0` and unsigned packing `k << shift` when `bit_mask` is set, decoding canonically and trying `decoded.text` then lossless `f"{decoded.value:.15g}"`), and (3) `TAB_NOINTP` (`the value <x> is not a table value - the nearest table values are <c1>[ and <c2>]`, sorting candidates by `abs(cand - x)` so nearest distance wins over ascending order); verifies each candidate passes `encode_definition` (seeding the `elem_sz`-byte synthetic image from real `image` bytes when `bit_mask` is set) before returning it; returns `None` otherwise
examples: (T-6) `CAL_GAIN_LIN` (`LINEAR 0.25`) refused on `"10.1"` (`raw 40.4 is not integral`) -> `"10.00"`
examples: (T-7) `CAL_RPM_LIM` (`RAT_FUNC /10`) refused on `"100.04"` (`raw 1000.4 is not integral`) -> `"100.0"`
examples: (T-8) `CAL_LUT_INTP` refused with `A2L-DEF-PRECISION` (`nearest stored value is 75.0`) -> `"75.0"`
examples: (T-8b) `TAB_NOINTP` `{0, 50, 100}` refused on `"40"` (`nearest table values are 0.0 and 50.0`) -> `"50.0"` (nearest by distance, not ascending first)
examples: (T-9) `A2L-DEF-LIMITS` refusal -> `None`
module: s19_app/tui/patch_four_base.py

_parse_logical_hex_word
req: R-PE-V2.16, R-PE-V2.18
in: str raw; int elem_sz; str byte_order
out: tuple[bytes | None, str | None] wire_bytes_and_error
func: shared fail-closed parser invoked whenever `"0x"` appears anywhere in numeric hex input; accepts ONLY a single whitespace-free token starting with `0x` or `0X` whose digits (with `_` stripped) are `1..elem_sz*2` ASCII hex characters (length checked before `int()` to prevent bignum DoS; odd nibble counts like `0x1F4` are valid logical integers); converts `int(digits, 16).to_bytes(elem_sz, byte_order, signed=False)` into wire byte order; rejects empty `"0x"`, multiple `0x` tokens, stray spaces, invalid digits, or digit count exceeding `elem_sz*2` (`Logical hex exceeds <elem_sz> B`)
examples: (T-15a) `"0x0028"`, `elem_sz=2`, `"little"` -> `(b"\x28\x00", None)`
examples: (T-15b) `"0x1F4"`, `elem_sz=2`, `"little"` -> `(b"\xF4\x01", None)`
examples: (T-16) `"0x12345"`, `elem_sz=2`, `"little"` -> `(None, "Logical hex exceeds 2 B")`
examples: (T-16b) `"0x28 0x00"`, `elem_sz=2`, `"little"` -> `(None, "Logical hex expects a single 0x word")`
module: s19_app/tui/patch_four_base.py

_decode_chunk_bytes
req: R-PE-V2.15, R-PE-V2.18
in: SheetRow row; bytes chunk; dict | None a2l_data
out: tuple[str, str | None] canonical_and_error
func: decodes one exact-width wire byte chunk through `a2l_definition.decode_definition(_scalar_element_def(row.definition, relax_limits=False), a2l_data or {}, synth_img)` so `RAT_FUNC`, `TAB_INTP`, `TAB_NOINTP`, `TAB_VERB`, `BIT_MASK`, and `FLOAT+LINEAR` decode canonically; formats `decoded.value` (exact `str(v)` for `int` preserving 64-bit precision, `str(int(v))` for integral float `< 1e15`, else `f"{v:.15g}"`; for enum returns `decoded.value` and fails closed when `decoded.value is None`, never returning unencodable `default_text`); rejects `Refusal` or non-finite floats fail-closed with bounded scrubbed `name_echo()` error text; defaults `a2l_data=None`
examples: (T-10) `CAL_RPM_LIM`, `b"\xDC\x05"` -> `("150", None)`
examples: (T-11) `CAL_LUT_INTP`, `b"\x64\x00"` -> `("50", None)`
examples: (T-12) `CAL_FLAGS_BM` (`BIT_MASK 0x00F0`), `b"\x50\x12"` -> `("5", None)`
examples: (T-13) `CAL_F32_LIN`, `b"\x00\x00\xA0\x40"` -> `("11", None)`
examples: (T-14) `FLOAT32_IEEE` NaN bytes `b"\x00\x00\xC0\x7F"` -> `("", "Non-finite IEEE754 bytes")`
module: s19_app/tui/patch_four_base.py

decode_base_input
req: R-PE-V2.15, R-PE-V2.16, R-PE-V2.18
in: SheetRow row; str user_text; str base; dict | None a2l_data
out: tuple[str, str | None] canonical_and_error
func: transcodes `phys`, `dec`, `hex`, and `utf` inputs fail-closed with `a2l_data=None` default; validates ASCII decimal tokens against `^[+-]?[0-9]{1,20}$` before `int()` (blocking underscores, Unicode digits, and bignum DoS); for numeric `hex`, routes any input containing `0x` through `_parse_logical_hex_word` and parses non-`0x` input as wire-order hex bytes; for `BIT_MASK` `dec`, validates `ival >= 0 and ((ival << shift) & ~mask) == 0` and packs `(ival << shift).to_bytes(elem_sz, d.byte_order, signed=False)`; for `BIT_MASK` `hex` or `utf`, compares non-mask bits against the row image bytes at `d.address` when mapped and refuses fail-closed if non-mask bits differ; delegates all numeric wire chunks through `_decode_chunk_bytes(row, bs, a2l_data)`; uses `name_echo()` for all echoed error tokens
examples: (T-15) `CAL_GAIN_LIN` (`UWORD LE`, `LINEAR 0.25`), `"0x0028"`, `"hex"` -> `("10", None)` (wire `28 00`), while `"00 28"` wire hex -> `("2560", None)`
examples: (T-17) `CAL_FLAGS_BM` (`BIT_MASK 0x00F0`, image `30 12`), `"5"`, `"dec"` -> `("5", None)`; `"16"`, `"dec"` -> `("", "...BIT_MASK...")`; `"54 12"`, `"hex"` -> `("", "...outside BIT_MASK...")`
examples: (T-18) `CAL_RPM_LIM`, `"DC 05"`, `"hex"` -> `("150", None)` -> `encode_definition` produces `b"\xDC\x05"`
module: s19_app/tui/patch_four_base.py

decode_bench_base_input
req: R-PE-V2.15, R-PE-V2.16, R-PE-V2.18
in: SheetRow row; str user_text; str base; int start_index; int max_elements; dict | None a2l_data
out: tuple[list[str], str | None] operands_and_error
func: decodes 1..N contiguous bench elements in `phys`, `dec`, `hex`, or `utf` fail-closed with backward-compatible `a2l_data=None` default; forwards `a2l_data` to `decode_base_input` and `_decode_chunk_bytes`; for `hex` containing `0x`, delegates to `_parse_logical_hex_word` and decodes that single logical element canonically (preventing `0x` stripping / B5 on bench rows); uses `name_echo()` for echoed non-finite tokens
examples: (T-18b) `CAL_BLK_U16` (`UWORD LE`), `"0x01F4"`, `"hex"`, `0`, `4` -> `(["500"], None)`
examples: (T-18c) `CAL_BLK_U16`, `"0x12345"`, `"hex"`, `0`, `4` -> `([], "Logical hex exceeds 2 B")`
module: s19_app/tui/patch_four_base.py

four_base_for_row
req: R-PE-V2.15, R-PE-V2.16, R-PE-V2.17, R-PE-V2.19, R-PE-V2.22
in: SheetRow row; Preview | None preview; BenchState | None state; str | None live_draft; dict | None a2l_data
out: FourBasePair pair
func: builds `FourBasePair` appending `hex_word: str = ""` (unsigned MSB-first `0x...` word for multi-byte numeric rows when all `elem_sz` bytes are present, else `""`) and `snap_candidate: Optional[str] = None`; on bench rows, interprets `live_draft` by `state.tool` (`"s"` takes first token for multi-token numeric drafts, `"d"` adds `parse_operand(live_draft)` to `orig_val`, `"p"` scales `orig_val` by `1 + op/100`, `"i"`/`"m"` ignore `live_draft`), encodes the resolved target canonically via `encode_definition` (with `_pack_scalar` fallback for `FLOAT16_IEEE`) to populate live `after_bytes`, `hex_after`, `hex_word`, `verdict_text` (`◆ editing · enter apply cell` or refusal), and `snap_candidate` before `Enter`; when `live_draft is None` and `isinstance(state.preview, Refusal)`, checks only the cursor cell's own `state.edit.get(pos)` for `snap_candidate` so non-cursor refusals never misapply; on scalar rows, computes `snap_candidate` from `preview.result` when refused; defaults `state=None, live_draft=None, a2l_data=None`; zero Textual imports and zero raw hex color literals
examples: (T-19) `CAL_BLK_U16` cursor `(0, 0)` with `live_draft="500"` -> `changed=True`, `hex_after="F4 01"`, `hex_word="0x01F4"`, `verdict_text` starts `"◆ editing"`
examples: (T-19b) `CAL_BLK_U16` cursor `(0, 0)` (`orig=100`), `tool="d"`, `live_draft="-20"` -> `phys_after="80 cnt"`, `hex_after="50 00"`, `is_refused=False`
examples: (T-20) `CAL_GAIN_LIN` with `preview` refused on `"10.1"` -> `is_refused=True`, `snap_candidate="10.00"`
examples: (T-21) `CAL_GAIN_LIN` with bytes `(0x28, 0x00)` -> `hex_after="28 00"`, `hex_word="0x0028"`
module: s19_app/tui/patch_four_base.py

_precheck
req: R-PE-V2.20
in: Definition definition; BenchState state; Grid grid; BenchValues values; str operand
out: tuple[float | None, str | None] operand_and_error
func: preserves existing `R-PE-BENCH.62..65` checks and, for `state.tool in ("i", "m")`, refuses fail-closed when any cell inside `selection_cells(state, grid)` has an entry in `state.edit` whose text does not parse as a finite number via `parse_operand`
examples: (T-22b) `CAL_BLK_U16` with `edit={(0,): "abc"}`, `tool="i"`, selection `0..3` -> `(None, "...invalid edited value...")`
module: s19_app/tui/definition_bench.py

_tool_results
req: R-PE-V2.20, R-PE-V2.22
in: str tool; Grid grid; BenchValues values; float | None operand_number; BenchState state
out: dict[tuple, float] results
func: for `tool in ("i", "m")`, copies `values.numbers` via `array("d", values.numbers)` and overlays finite `parse_operand(text)` values from `state.edit` (guarding integer-only non-bool position tuples matching `grid` arity and bounds so future `("X", k)`/`("Y", k)` axis keys are skipped safely) before computing linear interpolation (`i`) or 3-point smoothing (`m`); for `tool in ("d", "p")`, continues computing over image baseline `values.numbers` to preserve `R-PE-BENCH.51/.58/.59`; zero Textual imports and zero new raw hex color literals
examples: (T-22) `CAL_BLK_U16` (`[100, 200, 300, 400]`) with `edit={(0,): "500", (3,): "800"}`, selection `0..3`, `tool="i"` -> `{(1,): 600.0, (2,): 700.0}`
examples: (T-23) `CAL_BLK_U16` with `edit={(0,): "300", (2,): "900"}`, selection `0..2`, `tool="m"` -> `{(1,): 466.6666666666667}`
examples: (T-24) `MAP` with `edit={(0, 0): "572"}`, image `472`, `tool="d"`, `operand=-100` -> `{(0, 0): 372.0}` (image baseline preserved)
module: s19_app/tui/definition_bench.py

StagingSheet.compose
req: R-PE-V2.17, R-PE-V2.18, R-PE-V2.22
in: StagingSheet self
out: ComposeResult widgets
func: places `#v2_was_phys`, `#v2_was_dec`, `#v2_was_hex`, and `#v2_was_utf` inline inside each corresponding `.v2-field-row` `Horizontal` with `.v2-was { width: auto; max-width: 14; height: 1; padding-left: 1; }` (saving 4 rows while keeping `.v2-inp` usable at `>= 15` cols and preserving every `#v2_was_*` Static id), bounds `#v2_inp_utf` (`max_length=FORMULA_MAX`) and `#v2_inp_dec`/`#v2_inp_hex` (`max_length=16384`), removes extra vertical top margins on `#v2_verdict`, `#v2_mem`, and `#v2_btns` so `#v2_right_pane` fits unclipped within 16 rows at `118x34`, and mounts `#v2_btn_snap` (`Button("Snap", id="v2_btn_snap", classes="v2-btn", compact=True)`, initially `display = False`) inside `#v2_btns`
examples: (T-25) `S19TuiApp` at `118x34` with A2L loaded -> `#v2_right_pane.virtual_size.height <= #v2_right_pane.content_size.height` (0 clipped rows) and `.v2-inp.region.width >= 14`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._live_bench_draft
req: R-PE-V2.19
in: StagingSheet self; SheetRow | None row
out: str | None draft
func: base stub returning `None` on non-bench `StagingSheet` instances so `_paint_v2_pane` safely calls `self._live_bench_draft(row)` on both `StagingSheet` and `ArrayBenchSheet`
examples: (T-31a) `StagingSheet._live_bench_draft(scalar_row)` -> `None`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._on_secondary_base_input
req: R-PE-V2.15, R-PE-V2.16, R-PE-V2.18
in: StagingSheet self; SheetRow row; str value; str base
out: None
func: calls `decode_base_input(row, value, base, a2l_data=self.a2l_data)` so scalar `TAB_INTP`, `TAB_NOINTP`, `RAT_FUNC`, `BIT_MASK`, and `0x` logical word edits decode canonically with the loaded A2L tables
examples: (T-18d) scalar `CAL_LUT_INTP` hex `"64 00"` in `#v2_inp_hex` -> sets `#patch_sheet_input.value == "50"`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._focus_base
req: R-PE-V2.21
in: StagingSheet self; str base
out: bool focused
func: panel-local action target for `Alt+P` (`phys`), `Alt+D` (`dec`), `Alt+X` (`hex`), and `Alt+U` (`utf`) (`show=False` bindings); enables, focuses, and selects all text in the target base input for editable rows so typing overwrites immediately; returns `False` for unknown base, missing row, or non-editable row
examples: (T-26) pressing `alt+x` on `CAL_GAIN_LIN` focuses `#v2_inp_hex` with full selection active
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet.select_after
req: R-PE-V2.21
in: StagingSheet self; str name
out: None
func: advances selection via `self._select(...)` after staging `name` and afterwards, when `self.app.focused` is an enabled input in `self._base_inputs()`, calls `focused.action_select_all()` so consecutive typing overwrites the new row's prefilled value without `Ctrl+A`
examples: (T-27) stage row 0 from `#v2_inp_hex` -> row 1 selected, `#v2_inp_hex` still focused with `selection.start != selection.end`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet.action_snap_precision
req: R-PE-V2.17
in: StagingSheet self
out: None
func: bound to `Alt+N` (`show=False`) and dispatched from `on_button_pressed` on `#v2_btn_snap`; reads `pair.snap_candidate` from `four_base_for_row(row, self._preview_of(row), self.states.get(row.name), live_draft=self._live_bench_draft(row), a2l_data=self.a2l_data)`, replaces the refused pending scalar text with `snap_candidate`, clears `_v2_base_error`, syncs all 4 bases, focuses `#patch_sheet_input`, and repaints to a valid preview
examples: (T-28) `CAL_GAIN_LIN` with pending `"10.1"` (refused) -> `Alt+N` sets `"10.00"`, verdict turns `"✓ in limits"`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._paint_v2_pane
req: R-PE-V2.16, R-PE-V2.17, R-PE-V2.19, R-PE-V2.22
in: StagingSheet self; SheetRow | None row; Preview | None preview
out: None
func: passes `live_draft=self._live_bench_draft(row)` and `a2l_data=self.a2l_data` to `four_base_for_row`; resets `#v2_btn_snap.display = False` and `#v2_lbl_hex` to `"Hex"` when `row is None`; sets `#v2_lbl_hex` to `"Hex LE"` or `"Hex BE"` for multi-byte numeric rows (else `"Hex"`); shows compact `#v2_hdr` (`target_label` on line 1, `addr · type · Word <hex_word> · formula` clipped to keep header `<= 3` rows); paints `#v2_was_*` as `Text("◆ was " + clip(before_s, 26))` when changed else `Text("was " + clip(before_s, 26))` with `no_wrap=True` so both `"◆"` and full `render()` text stay intact; updates `#v2_btn_snap` with `Text(f"Snap {clip(cand, 10)}")` (C-17 safe) and `display = bool(cand)`
examples: (T-29) `CAL_GAIN_LIN` (`UWORD LE`) -> `#v2_lbl_hex` is `"Hex LE"` and `#v2_hdr` contains `"Word 0x0028"`
examples: (T-30) `CAL_GAIN_LIN` with `"10.1"` -> `#v2_btn_snap.display is True` and label contains `"10.00"`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

ArrayBenchSheet._live_bench_draft
req: R-PE-V2.19
in: ArrayBenchSheet self; SheetRow | None row
out: str | None draft
func: returns the active unsaved physical draft text for a bench row while `row.name in self._bench_input_dirty` (first decoded operand when `_pending_bench_operands` holds a multi-element secondary-base draft, else `self._input.value`), or `None` when clean
examples: (T-31) typing `"500"` in `#patch_sheet_input` on `CAL_BLK_U16` before `Enter` -> `_live_bench_draft(row) == "500"`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet._on_secondary_base_input
req: R-PE-V2.15, R-PE-V2.16, R-PE-V2.19
in: ArrayBenchSheet self; SheetRow row; str value; str base
out: None
func: passes `a2l_data=self.a2l_data` to `decode_bench_base_input` so multi-byte and `0x` logical-word bench edits use canonical A2L decoding, and triggers live bench draft repainting before `Enter`
examples: (T-32) typing `"F4 01"` or `"0x01F4"` in `#v2_inp_hex` on `CAL_BLK_U16[0]` -> live `NOW = F4 01` and `#patch_sheet_input.value == "500"`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_snap_precision
req: R-PE-V2.17
in: ArrayBenchSheet self
out: None
func: overrides `StagingSheet.action_snap_precision` for bench rows; when the active bench cursor cell has a `snap_candidate`: if the refusal came from an unsaved live draft, switches `tool="s"` if needed, writes `snap_candidate` into `_input`, preserves `_bench_input_dirty`, and repaints; if the refusal came from applied `state.edit` (`state.preview`), updates ONLY the single cursor cell via `apply_multi_set(row.definition, state, grid, state.values, elem_idx, [cand])` and `self._edit_changed(...)` so multi-cell selections are never clobbered and undo history is preserved
examples: (T-33) `CAL_TRQ_CRV` (`LINEAR 0.5`) bench cell `[0]` with `"100.3"` refused while `[0..2]` selected -> `Alt+N` snaps only `[0]` to `"100.5"` and clears refusal without modifying `[1]` or `[2]`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py
