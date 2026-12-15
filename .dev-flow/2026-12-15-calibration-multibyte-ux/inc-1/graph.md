# Calibration multibyte UX, increment 1 graph

The prototype is this graph only, written as the differences from `main` (`98167f438`). Four source files are touched: `s19_app/tui/patch_four_base.py`, `s19_app/tui/definition_bench.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, and `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`. Shared interfaces exported for later increments: `FourBasePair.snap_candidate`, `StagingSheet._focus_base`, and `ArrayBenchSheet._live_bench_draft`.

## Nodes

_scalar_element_def
req: R-PE-V2.15, R-PE-V2.18, R-PE-V2.22
in: Definition definition; bool relax_limits
out: Definition scalar_def
func: derives a single-element Definition at address 0 with `byte_length = _elem_size_for_datatype(definition.datatype)`, `shape=()`, `axes=()`, `shared_with=None`, `refusal=None`, preserving `_table_form`, `conversion_type`, `coeffs`, `coeffs_linear`, `compu_tab_ref`, `enum_entries`, `datatype`, `byte_order`, and `bit_mask` (with synthetic `method_name` when a non-IDENTICAL conversion has `method_name=None`, and relaxed limits/decimals when `relax_limits=True` for preview byte packing)
examples: (T-1) `CAL_RPM_LIM` (`RAT_FUNC COEFFS 0 10 0 0 0 1`) -> scalar `Definition(address=0, byte_length=2, conversion_type="RAT_FUNC")`
examples: (T-2) `CAL_BLK_U16` (`VAL_BLK` `UWORD[4]`) -> scalar `Definition(kind="number", address=0, byte_length=2, shape=())`
module: s19_app/tui/patch_four_base.py

_pack_scalar
req: R-PE-V2.15, R-PE-V2.22
in: float val; Definition definition; dict | None a2l_data
out: tuple[int | None, ...] packed_bytes
func: packs a physical float into wire-order bytes by delegating to `a2l_definition.encode_definition` over `_scalar_element_def(definition, relax_limits=True)` (inverting via FLOAT64 for FLOAT16_IEEE before `struct.pack(order + "e", ...)` because frozen `a2l.py` omits FLOAT16 encode); returns `(None,) * elem_sz` on non-finite values, overflow, or Refusal; imports zero Textual modules and uses zero raw hex color literals
examples: (T-3) `val=150.0`, `CAL_RPM_LIM` (`RAT_FUNC` `phys=raw/10`) -> `(0xDC, 0x05)`
examples: (T-4) `val=11.0`, `CAL_F32_LIN` (`FLOAT32_IEEE` `LINEAR 2*raw+1`) -> `(0x00, 0x00, 0xA0, 0x40)`
examples: (T-5) `val=70000.0`, `FLOAT16_IEEE` -> `(None, None)`
module: s19_app/tui/patch_four_base.py

snap_candidate_for_refusal
req: R-PE-V2.17, R-PE-V2.18
in: Definition definition; Refusal | None refusal; dict | None a2l_data; Mapping[int, int] | None image
out: str | None candidate
func: extracts and verifies the nearest representable physical candidate from `A2L-DEF-PRECISION` (`the nearest stored value is <v>`), non-integral `A2L-DEF-ENCODE` (`the converted raw value <f> is not integral` -> rounds raw to clamped integer, decodes canonically via `decode_definition`), and `TAB_NOINTP` (`the nearest table values are <v>`), verifying the candidate passes `encode_definition` within limits before returning it; returns `None` for any other refusal or unencodable candidate
examples: (T-6) `CAL_GAIN_LIN` (`LINEAR 0.25`) refused on `"10.1"` (`raw 40.4 is not integral`) -> `"10.00"`
examples: (T-7) `CAL_RPM_LIM` (`RAT_FUNC /10`) refused on `"100.04"` (`raw 1000.4 is not integral`) -> `"100.0"`
examples: (T-8) `CAL_LUT_INTP` refused with `A2L-DEF-PRECISION` (`nearest stored value is 75.0`) -> `"75.0"`
examples: (T-9) `A2L-DEF-LIMITS` refusal -> `None`
module: s19_app/tui/patch_four_base.py

_decode_chunk_bytes
req: R-PE-V2.15, R-PE-V2.18
in: SheetRow row; bytes chunk; dict | None a2l_data
out: tuple[str, str | None] canonical_and_error
func: decodes one exact-width wire byte chunk through `a2l_definition.decode_definition(_scalar_element_def(row.definition), a2l_data or {}, synth_img)` so `RAT_FUNC`, `TAB_INTP`, `TAB_NOINTP`, `TAB_VERB`, `BIT_MASK`, and `FLOAT+LINEAR` decode canonically; rejects `Refusal`, non-finite floats, or unmatched enum raw values fail-closed with scrubbed `plain()` error text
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
func: transcodes `phys`, `dec`, `hex`, and `utf` inputs fail-closed; for numeric `hex`, treats a single whitespace-free `0x`/`0X`-prefixed token as an unsigned MSB-first logical word converted to wire byte order (`little` or `big`) and rejects non-hex characters or width overflow; for `BIT_MASK` `dec`, validates `(ival << shift) & ~mask == 0` before shifting into the synthetic word; delegates all non-text wire chunks through `_decode_chunk_bytes` for canonical A2L conversion; scrubs control characters and renders brackets literally in all error messages
examples: (T-15) `CAL_GAIN_LIN` (`UWORD LE`, `LINEAR 0.25`), `"0x0028"`, `"hex"` -> `("10", None)` (wire `28 00`), while `"00 28"` wire hex -> `("2560", None)`
examples: (T-16) `CAL_GAIN_LIN` (`UWORD LE`), `"0x12345"`, `"hex"` -> `("", "Logical hex exceeds 2 B")`
examples: (T-17) `CAL_FLAGS_BM` (`BIT_MASK 0x00F0`), `"5"`, `"dec"` -> `("5", None)`; `"16"`, `"dec"` -> `("", "...BIT_MASK...")`
examples: (T-18) `CAL_RPM_LIM`, `"DC 05"`, `"hex"` -> `("150", None)` -> `encode_definition` produces `b"\xDC\x05"`
module: s19_app/tui/patch_four_base.py

four_base_for_row
req: R-PE-V2.15, R-PE-V2.16, R-PE-V2.17, R-PE-V2.19, R-PE-V2.22
in: SheetRow row; Preview | None preview; BenchState | None state; str | None live_draft; dict | None a2l_data
out: FourBasePair pair
func: builds `FourBasePair` with new fields `hex_word: str = ""` (MSB-first `0x...` word for multi-byte numeric rows) and `snap_candidate: Optional[str] = None`; on bench rows, applies `live_draft` (when non-None) to compute live `phys_after`, `dec_after`, `hex_after`, `utf_after`, `after_bytes`, `changed`, `verdict_text` (`◆ editing · enter apply cell` or refusal), and `snap_candidate` before `Enter`; on scalar rows, computes `snap_candidate` from `preview.result` when refused; uses canonical `_pack_scalar` / `encode_definition` with zero Textual imports
examples: (T-19) `CAL_BLK_U16` cursor `(0, 0)` with `live_draft="500"` -> `changed=True`, `hex_after="F4 01"`, `hex_word="0x01F4"`, `verdict_text` starts `"◆ editing"`
examples: (T-20) `CAL_GAIN_LIN` with `preview` refused on `"10.1"` -> `is_refused=True`, `snap_candidate="10.00"`
examples: (T-21) `CAL_GAIN_LIN` with bytes `(0x28, 0x00)` -> `hex_after="28 00"`, `hex_word="0x0028"`
module: s19_app/tui/patch_four_base.py

_tool_results
req: R-PE-V2.20, R-PE-V2.22
in: str tool; Grid grid; BenchValues values; float | None operand_number; BenchState state
out: dict[tuple, float] results
func: for `tool in ("i", "m")`, overlays finite parsed values from `state.edit` (skipping non-integer axis keys) onto a copy of `values.numbers` before computing linear interpolation (`i`) or 3-point smoothing (`m`); for `tool in ("d", "p")`, continues computing over image baseline `values.numbers` to preserve `R-PE-BENCH.51/.58/.59`; imports zero Textual modules
examples: (T-22) `CAL_BLK_U16` (`[100, 200, 300, 400]`) with `edit={(0,): "500", (3,): "800"}`, selection `0..3`, `tool="i"` -> `{(1,): 600.0, (2,): 700.0}`
examples: (T-23) `CAL_BLK_U16` with `edit={(0,): "300", (2,): "900"}`, selection `0..2`, `tool="m"` -> `{(1,): 466.6666666666667}`
examples: (T-24) `MAP` with `edit={(0, 0): "572"}`, image `472`, `tool="d"`, `operand=-100` -> `{(0, 0): 372.0}` (image baseline preserved)
module: s19_app/tui/definition_bench.py

StagingSheet.compose
req: R-PE-V2.17, R-PE-V2.22
in: StagingSheet self
out: ComposeResult widgets
func: places `#v2_was_phys`, `#v2_was_dec`, `#v2_was_hex`, and `#v2_was_utf` inline at the right end of each corresponding `.v2-field-row` `Horizontal` (saving 4 vertical rows while keeping every `#v2_was_*` Static id intact), compacts `#v2_verdict` and `#v2_mem` top margins so `#v2_right_pane` virtual height fits within 16 visible rows at `118x34`, and mounts `#v2_btn_snap` (`Button("Snap", id="v2_btn_snap")`, initially hidden) inside `#v2_btns`
examples: (T-25) `S19TuiApp` at `118x34` with A2L loaded -> `#v2_right_pane.virtual_size.height <= #v2_right_pane.content_size.height` (0 clipped rows)
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._focus_base
req: R-PE-V2.21
in: StagingSheet self; str base
out: bool focused
func: panel-local action target for `Alt+P` (`phys`), `Alt+D` (`dec`), `Alt+X` (`hex`), and `Alt+U` (`utf`); enables, focuses, and selects all text in the target base input for editable rows so typing overwrites immediately; returns `False` for non-editable or missing rows
examples: (T-26) pressing `alt+x` on `CAL_GAIN_LIN` focuses `#v2_inp_hex` with full selection active
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet.select_after
req: R-PE-V2.21
in: StagingSheet self; str name
out: None
func: advances selection to the next row after staging `name` and, when focus remains on one of `_base_inputs()`, calls `action_select_all()` on the focused input after populating the new row so consecutive typing overwrites immediately without `Ctrl+A`
examples: (T-27) stage row 0 from `#v2_inp_hex` -> row 1 selected, `#v2_inp_hex` still focused with `selection.start != selection.end`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet.action_snap_precision
req: R-PE-V2.17
in: StagingSheet self
out: None
func: bound to `Alt+N` and `#v2_btn_snap`; reads the active row's `snap_candidate` from `four_base_for_row`, and when present replaces the refused pending scalar text with `snap_candidate`, clears `_v2_base_error`, syncs all 4 bases, focuses `#patch_sheet_input`, and repaints to a valid preview
examples: (T-28) `CAL_GAIN_LIN` with pending `"10.1"` (refused) -> `Alt+N` sets `"10.00"`, verdict turns `"✓ in limits"`
module: s19_app/tui/screens_directionb/patch_editor/sheet.py

StagingSheet._paint_v2_pane
req: R-PE-V2.16, R-PE-V2.17, R-PE-V2.19, R-PE-V2.22
in: StagingSheet self; SheetRow | None row; Preview | None preview
out: None
func: passes `live_draft=self._live_bench_draft(row)` and `a2l_data=self.a2l_data` to `four_base_for_row`, sets `#v2_lbl_hex` to `"Hex LE"` or `"Hex BE"` for multi-byte numeric rows (else `"Hex"`), includes `Word <hex_word>` in `#v2_hdr` when present, updates inline `#v2_was_*` with `no_wrap=True`, and shows/relabels `#v2_btn_snap` (`Snap <cand>`) iff `pair.snap_candidate` is present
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
req: R-PE-V2.15, R-PE-V2.19
in: ArrayBenchSheet self; SheetRow row; str value; str base
out: None
func: passes `a2l_data=self.a2l_data` to `decode_bench_base_input` so multi-byte bench secondary-base edits use canonical A2L decoding, and triggers live bench draft repainting before `Enter`
examples: (T-32) typing `"F4 01"` in `#v2_inp_hex` on `CAL_BLK_U16[0]` -> live `NOW = F4 01` and `#patch_sheet_input.value == "500"`
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py

ArrayBenchSheet.action_snap_precision
req: R-PE-V2.17
in: ArrayBenchSheet self
out: None
func: overrides `StagingSheet.action_snap_precision` for bench rows; when the active bench row's live draft or preview refusal carries a `snap_candidate`, writes `snap_candidate` into the cursor cell (applying through Set when `state.preview` was refused, or updating the live draft input when unsaved) and repaints cleanly
examples: (T-33) `CAL_TRQ_CRV` (`LINEAR 0.5`) bench cell with `"100.3"` refused -> `Alt+N` snaps to `"100.5"` and clears refusal
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py
