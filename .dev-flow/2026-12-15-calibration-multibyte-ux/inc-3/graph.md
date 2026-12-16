# Calibration multibyte UX, increment 3 graph

The prototype is this graph only, written as the differences from `inc-2` (`9ce616162`), updated for E3 findings F-1 through F-8. Four source files are touched (keeping strictly within the 4-file budget by placing styles in `RawTargetPane.DEFAULT_CSS` instead of editing `styles.tcss`): `s19_app/tui/patch_raw_packer.py` (new, C-7 pure: zero Textual imports, zero service/engine imports, zero raw hex literals even in comments), `s19_app/tui/screens_directionb/patch_editor/layout.py` (`RawTargetPane` using ONLY Textual built-in theme tokens `$surface`, `$panel`, `$boost`, `$accent`, `$text`, `$text-muted` with `height: 1; border: none;` paired with explicit `Input:focus` for `tui_lint --strict`, zero raw hex literals, zero case-insensitive `light` substring, mounted inside `ContentSwitcher(id="patch_sheet_switcher")` with `height: 1fr` inside `#patch_sheet_win` using zero `Button` widgets and 1-row `Horizontal` wrappers for exact `Label("Address")` and `Label("Bytes")` so `_BUTTON_HOMES`, `AT-076a`, and `TC-B97-32` stay green), `s19_app/tui/screens_directionb/patch_editor/entries.py`, and `s19_app/tui/screens_directionb/patch_editor/panel.py` (C-7 pure, zero `self.app`, zero in-class imports, direct `self.query(...)` calls, class-level defaults `_raw_target_override: bool = False`, `_raw_target_manual: bool = False`, `_raw_focus_armed: bool = False`, `_had_a2l: bool = False` for `__new__` safety, and border subtitle using `"·"` never `"●"`). Named test supersession (F-4): `tests/test_patch_v2_workbench.py` updates `test_r_pe_v2_23` Arm D and `test_r_pe_v2_24` `Alt+R` from `inc-2`'s pre-`RawTargetPane` fallback `#patch_entry_address_input` to `#patch_raw_addr_input`, and `test_r_pe_v2_27` selects `#patch_tab_inspector` directly to keep Inspector `Enter` routing tested. Shared interfaces exported: `pack_raw_target`, `format_raw_entry_reload`, `PatchEditorPanel._sync_raw_target_mode`, `RawTargetPane`.

## Nodes

parse_raw_address
req: R-PE-V2.30, R-PE-V2.31
in: str addr_text
out: tuple[int | None, str | None] address_and_error
func: strict ASCII fail-closed target address parser capped at 32 chars (`.isascii()` verified first); accepts `0x`/`0X` hex (`0x1000`, optional `_` between hex digits) or plain ASCII non-negative decimal integer; rejects empty input, negative signs, Unicode digits, malformed tokens, or addresses above `0xFFFFFFFF`; returns `(addr, None)` or `(None, scrubbed_error)`
examples: (T-1) `"0x1000"` -> `(0x1000, None)`
examples: (T-2) `"-1"` or `"0x1_0000_0000"` or `"0xZZ"` or `"\uff11\uff10"` -> `(None, "Invalid address ...")`
module: s19_app/tui/patch_raw_packer.py

_build_mem_slices
req: R-PE-V2.30, R-PE-V2.31
in: int address; tuple[int, ...] packed; Mapping[int, int] | None mem_map
out: tuple[Text, Text, int, bool] slices_and_coverage
func: builds 16-byte aligned surrounding `WAS` and `NOW` `rich.text.Text` slices (capped to at most 2 16-byte rows = 32 bytes, <= 64 cells per line for zero wrap in 73-col 80x24 inner pane) using only `insight_style` semantic constants (`CYAN`, `DGRAY`, `GREEN`, `VALUE`, `YELLOW`, zero raw hex literals); shows `--` for unmapped image bytes, styles changed in-range target bytes in `GREEN`, out-of-range target bytes in `YELLOW`, and unchanged bytes in `VALUE`/`DGRAY`; returns `(was_slice, now_slice, in_image_count, out_of_range)`
examples: (T-3) `address=0x1000`, `packed=(0xDE, 0xAD, 0xBE, 0xEF)`, `mem_map` covering `0x1000..0x100F` -> 16-byte `WAS` + `NOW` lines, `in_image_count=4`, `out_of_range=False`
examples: (T-4) `address=0x9000` outside `mem_map` -> `WAS` shows `--`, `in_image_count=0`, `out_of_range=True`
module: s19_app/tui/patch_raw_packer.py

pack_raw_target
req: R-PE-V2.30, R-PE-V2.31
in: str addr_text; str value_text; str kind; str byte_order; Mapping[int, int] | None mem_map; int max_bytes
out: RawPackResult result
func: pure C-7 multi-byte packer (`DEFAULT_RAW_MAX_BYTES = 256`) supporting `kind` in `("raw", "u8", "u16", "u32", "f32", "utf8")` and `byte_order` in `("little", "big")`; validates `kind` and `byte_order` fail-closed; parses `addr_text` via `parse_raw_address` and emits canonical `address_text = f"0x{address:X}"` (when valid address has empty `value_text`, still returns live 16-byte `WAS` context with `ok=False`); packs `raw` (strict ASCII: spaced 1..2-digit hex tokens with optional `0x` per token, OR single continuous even-length hex token with optional `0x`, rejecting odd nibbles, commas, or `> max_bytes`), `u8`/`u16`/`u32` (strict ASCII decimal or `0x` logical word within exact unsigned width bounds), `f32` (strict ASCII finite float catching `struct.pack` `OverflowError` on values like `1e39`, OR 8-hex-digit `0x` IEEE-754 bit pattern verified finite via `struct.unpack(">f", ...)` + `math.isfinite`, rejecting `nan`/`inf`/`-inf` while allowing `-0.0` and subnormals), and `utf8` (preserves intentional spaces without `.strip()`, rejects empty, lone surrogates, any char with `ord(ch) < 0x20` or `0x7F <= ord(ch) <= 0x9F`, and `len(encoded) > max_bytes`); rejects 32-bit span end overflow (`address + len(packed) > 0x1_0000_0000`); computes `word_hex` for `u16`/`u32`/`f32`, formats `bytes_hex` uppercase spaced, and scrubs any echoed error text via `safe_text`
examples: (T-5) `("0x1000", "500", "u16", "little")` -> `ok=True`, `address_text="0x1000"`, `packed=(0xF4, 0x01)`, `bytes_hex="F4 01"`, `word_hex="0x01F4"`
examples: (T-6) `("0x1000", "500", "u16", "big")` -> `ok=True`, `packed=(0x01, 0xF4)`, `bytes_hex="01 F4"`, `word_hex="0x01F4"`
examples: (T-7) `("0x1000", "1.5", "f32", "little")` -> `ok=True`, `bytes_hex="00 00 C0 3F"`, `word_hex="0x3FC00000"`
examples: (T-8) `("0x1000", "DE AD BE EF", "raw", "little")` -> `ok=True`, `bytes_hex="DE AD BE EF"`
examples: (T-9) `("0x1000", "nan", "f32", "little")`, `("0x1000", "1e39", "f32", "little")`, `("0x1000", "0x7FC00000", "f32", "little")`, `("0xFFFFFFFE", "DE AD BE EF", "raw", "little")`, `("0x1000", "70000", "u16", "little")`, `("0x1000", "a\tb", "utf8", "little")` -> `ok=False`, scrubbed `error`
module: s19_app/tui/patch_raw_packer.py

format_raw_entry_reload
req: R-PE-V2.34
in: int address; Sequence[int] encoded_bytes
out: tuple[str, str] addr_and_bytes
func: pure formatter converting a staged ledger row's integer address and encoded bytes into `(f"0x{address:X}", " ".join(f"{int(b) & 0xFF:02X}" for b in encoded_bytes))` for reloading into RawTargetPane and Inspector inputs on ledger `Enter`
examples: (T-10) `(0x1000, (0xDE, 0xAD, 0xBE, 0xEF))` -> `("0x1000", "DE AD BE EF")`
module: s19_app/tui/patch_raw_packer.py

RawTargetPane.compose
req: R-PE-V2.32, R-PE-V2.35
in: None
out: ComposeResult widgets
func: composes compact Adaptive Top Target Raw Packer inside `#patch_sheet_win` (fitting `75x10` at 80x24 and `115x16` at 118x34 with zero clipping and zero `Button` widgets): 1-row `#patch_raw_mode_bar` (`Static`, `markup=False`), 1-row `Horizontal` (`Label("Address", classes="pe-label")` + `OsClipboardInput(id="patch_raw_addr_input", compact=True, max_length=32)`), 1-row `Horizontal` (`Label("Bytes", classes="pe-label")` + `OsClipboardInput(id="patch_raw_value_input", compact=True, max_length=1024)`), 1-row `#patch_raw_verdict` (`Static`, `markup=False`), and `#patch_raw_mem_preview` (`Static`, `markup=False`) displaying live 16-byte `WAS`/`NOW` slices (4..5 rows total <= 9 rows); labels remain literally `"Address"` and `"Bytes"` for `TC-B97-32`
examples: (T-11) mounted at `80x24` and `118x34` -> all controls fit inside `#patch_sheet_win` with 0 clipping and 0 Buttons
module: s19_app/tui/screens_directionb/patch_editor/layout.py

RawTargetPane.set_mem_map
req: R-PE-V2.32, R-PE-V2.35
in: Mapping[int, int] | None mem_map
out: None
func: retains the loaded image sparse memory map and triggers `_refresh_preview()` when mounted so the live 16-byte `WAS`/`NOW` slice tracks the active image
examples: (T-12) `set_mem_map({0x1000: 0xAA, ...})` updates `#patch_raw_mem_preview` immediately
module: s19_app/tui/screens_directionb/patch_editor/layout.py

RawTargetPane.action_cycle_raw_kind
req: R-PE-V2.32
in: None
out: None
func: pane-local `alt+t` (`show=False`) action cycling `self._kind` through `RAW_KINDS` (`raw -> u8 -> u16 -> u32 -> f32 -> utf8`), updating `#patch_raw_value_input` placeholder (never renaming `Label("Bytes")`), and calling `_refresh_preview()`
examples: (T-13) `raw` -> `alt+t` -> `u8` -> `alt+t` -> `u16`
module: s19_app/tui/screens_directionb/patch_editor/layout.py

RawTargetPane.action_cycle_raw_endian
req: R-PE-V2.32
in: None
out: None
func: pane-local `alt+e` (`show=False`) action toggling `self._byte_order` between `"little"` and `"big"` and calling `_refresh_preview()`
examples: (T-14) `"little"` -> `alt+e` -> `"big"` (mode bar updates `LE` -> `BE` and packed bytes flip immediately)
module: s19_app/tui/screens_directionb/patch_editor/layout.py

RawTargetPane.load_entry
req: R-PE-V2.34
in: int address; Sequence[int] encoded_bytes; bool focus
out: None
func: resets `self._kind = "raw"`, formats `(addr_text, bytes_hex)` via `format_raw_entry_reload`, populates `#patch_raw_addr_input` and `#patch_raw_value_input`, refreshes preview, and focuses `#patch_raw_value_input` with all text selected ONLY when `focus=True` (never focusing a hidden widget)
examples: (T-15) `load_entry(0x1000, (0xDE, 0xAD), focus=True)` -> address `"0x1000"`, value `"DE AD"`, value input focused
module: s19_app/tui/screens_directionb/patch_editor/layout.py

RawTargetPane._refresh_preview
req: R-PE-V2.30, R-PE-V2.31, R-PE-V2.35
in: None
out: RawPackResult result
func: calls `pack_raw_target(addr_val, val_text, self._kind, self._byte_order, self._mem_map)` and renders `#patch_raw_mode_bar` (compact form below 78 cols), `#patch_raw_verdict` (`GREEN` ready / `YELLOW` out-of-range / `RED` error / `DGRAY` prompt), and `#patch_raw_mem_preview` (`WAS` + `NOW` `Text` slices) with zero raw hex literals and C-17 literal `Text`
examples: (T-16) `0x1000` + `DE AD BE EF` -> verdict shows `Ready · 4 B` and preview shows `WAS` and `NOW`
module: s19_app/tui/screens_directionb/patch_editor/layout.py

RawTargetPane.on_input_changed
req: R-PE-V2.30, R-PE-V2.31
in: Input.Changed event
out: None
func: handles live typing in `#patch_raw_addr_input` and `#patch_raw_value_input`, stops event propagation, and calls `_refresh_preview()` on every keystroke
examples: (T-17) typing `500` in `u16 LE` updates live preview to `F4 01` before `Enter`
module: s19_app/tui/screens_directionb/patch_editor/layout.py

RawTargetPane.on_input_submitted
req: R-PE-V2.31, R-PE-V2.33, R-PE-V2.34
in: Input.Submitted event
out: None
func: on `#patch_raw_addr_input`, stops event and focuses `#patch_raw_value_input`; on `#patch_raw_value_input`, stops event, runs `_refresh_preview()`, and posts `RawTargetSubmitted(address=result.address, address_text=result.address_text, bytes_text=result.bytes_hex, value_text="")` ONLY when `result.ok` is True (staging 0 entries on invalid input)
examples: (T-18) Enter in `#patch_raw_addr_input` -> focus moves to `#patch_raw_value_input`
examples: (T-19) Enter in `#patch_raw_value_input` with `DE AD BE EF` -> posts `RawTargetSubmitted(address=0x1000, address_text="0x1000", bytes_text="DE AD BE EF", value_text="")`; with `ZZ` -> posts nothing
module: s19_app/tui/screens_directionb/patch_editor/layout.py

LayoutMixin.compose
req: R-PE-V2.32, R-PE-V2.35
in: None
out: ComposeResult widgets
func: mounts `ContentSwitcher(initial="patch_sheet", id="patch_sheet_switcher")` (with `switcher.styles.height = "1fr"`) inside `#patch_sheet_win` containing `self._sheet` and `RawTargetPane(id="patch_raw_target_pane")`, preserving `#patch_sheet_win` as ancestor of `#patch_sheet` and keeping all shipped widget IDs and parentage intact
examples: (T-20) `#patch_sheet_win` contains `#patch_sheet_switcher` with children `#patch_sheet` and `#patch_raw_target_pane`
module: s19_app/tui/screens_directionb/patch_editor/layout.py

EntriesMixin.on_raw_target_pane_raw_target_submitted
req: R-PE-V2.33, R-PE-V2.34
in: RawTargetPane.RawTargetSubmitted event
out: None
func: stops event, counts matching entries at `event.address` in `self._entry_rows`; if `matching > 1`, refuses fail-closed with a warning directing the operator to Inspector / Edit JSON so duplicate-address entries are never silently overwritten; otherwise assigns explicit named fields (`event.address_text -> #patch_entry_address_input`, `event.value_text -> #patch_entry_value_input`, `event.bytes_text -> #patch_entry_bytes_input`) and dispatches `"edit_entry"` when `matching == 1` else `"add_entry"`
examples: (T-21) new address `0x1000` -> dispatches `"add_entry"`; unique existing `0x1000` -> dispatches `"edit_entry"` updating bytes in place; duplicate `0x1000` rows -> warns and leaves both rows unchanged
module: s19_app/tui/screens_directionb/patch_editor/entries.py

EntriesMixin.on_data_table_row_selected
req: R-PE-V2.34
in: DataTable.RowSelected event
out: None
func: filters strictly to `getattr(getattr(event, "data_table", None), "id", None) == "patch_doc_entries_table"`, stops event, validates `0 <= event.cursor_row < len(self._entry_rows)`, formats `(addr_text, bytes_hex)` via `format_raw_entry_reload`, populates Inspector `#patch_entry_address_input` and `#patch_entry_bytes_input` (clearing `#patch_entry_value_input`), switches top canvas explicitly to visible `RawTargetPane` (`_raw_target_manual = True`, `_raw_target_override = True`, `_sync_raw_target_mode()`), calls `raw_pane.load_entry(address, encoded_bytes, focus=True)`, and emits an explicit warning pointing to Inspector / Edit JSON if `len(encoded) > DEFAULT_RAW_MAX_BYTES`
examples: (T-22) Enter on ledger row `0x1000 DE AD BE EF` -> RawTargetPane visible and populated with `0x1000` and `DE AD BE EF`, value input focused
module: s19_app/tui/screens_directionb/patch_editor/entries.py

EntriesMixin.refresh_entries
req: R-PE-V2.32
in: Sequence[object] rows; Mapping[int, int] | None | _Unset mem_map; object document
out: None
func: existing ledger refresh extended to forward `self._mem_map` into `RawTargetPane.set_mem_map(self._mem_map)` when mounted so the live 16-byte `WAS`/`NOW` slice tracks image updates
examples: (T-23) `refresh_entries(rows, mem_map=mm)` updates `#patch_raw_target_pane` memory map
module: s19_app/tui/screens_directionb/patch_editor/entries.py

PatchEditorPanel._raw_target_active
req: R-PE-V2.32, R-PE-V2.35
in: None
out: bool active
func: `__new__`-safe mode predicate: returns `bool(self._raw_target_override)` when `self._raw_target_manual` is True; otherwise computes `has_a2l = bool(getattr(sheet, "rows", None) or getattr(sheet, "a2l_data", None) is not None or getattr(picker, "definitions_source", None) is not None)` and returns `self._mem_map is not None and not has_a2l` (avoiding async `ViewChanged` race while keeping `#patch_sheet` active on empty startup and zero-match A2L filters)
examples: (T-24) S19 loaded, no A2L -> `True`; empty startup -> `False`; S19 + A2L with 0 filter matches -> `False`; manual `Alt+R` -> toggles state
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_raw_target_mode
req: R-PE-V2.32, R-PE-V2.35
in: None
out: None
func: switches `#patch_sheet_switcher.current` to `"patch_raw_target_pane"` when `_raw_target_active()` is True else `"patch_sheet"`, rehoming focus cleanly to `#patch_raw_addr_input`, `#patch_sheet_body`, or `self` whenever the outgoing pane held focus on the active panel (never leaving `screen.focused` as `None`), updates `#patch_sheet_win` border title/subtitle (`"RAW TARGET PACKER"` / `"Alt+T type · Alt+E endian · Enter stage · Alt+R sheet"` using `"·"` never `"●"` vs `"STAGING SHEET"` / `"enter edit · ↑↓ row · arrays open the bench"`), forwards `self._mem_map` to `RawTargetPane`, and never yanks `#patch_inspector` tabs
examples: (T-25) `_raw_target_active()=True` -> `#patch_sheet_switcher.current == "patch_raw_target_pane"` and border title `"RAW TARGET PACKER"`; automatic A2L attach while focused on raw addr rehomes focus onto `#patch_sheet_body`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_toggle_raw_target
req: R-PE-V2.32
in: None
out: None
func: guarded by `_is_panel_active()`; sets `target_raw = not self._raw_target_active()`, `self._raw_target_manual = True`, `self._raw_target_override = target_raw`, `self._raw_focus_armed = target_raw`, calls `_sync_raw_target_mode()`, and focuses `#patch_raw_addr_input` when enabling raw mode or `#patch_sheet_body` / `self` when returning to A2L sheet
examples: (T-26) press `Alt+R` with A2L loaded -> switches top canvas to Raw Target Packer and focuses `#patch_raw_addr_input`; press `Alt+R` again -> returns to `#patch_sheet_body`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._raw_addr_focus_target
req: R-PE-V2.33, R-PE-V2.35
in: None
out: Widget | None target
func: returns `#patch_raw_addr_input` when `_raw_target_active() and self._raw_focus_armed` and the input passes `_is_focus_candidate`, else `None`
examples: (T-26a) S19-only armed -> returns `#patch_raw_addr_input`; background load unarmed -> returns `None`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.primary_focus_target
req: R-PE-V2.33, R-PE-V2.35
in: None
out: Widget target
func: delegates raw landing to `_raw_addr_focus_target()` and uses direct `self.query("#patch_sheet_body")` calls (preserving `R-PE.114` AST guard): returns `#patch_raw_addr_input` when raw mode is active and armed; else returns `#patch_sheet_body` when A2L rows exist; else returns `self`
examples: (T-27) S19-only loaded on Workspace (`_raw_focus_armed=True`), press `6` -> `#patch_raw_addr_input`
examples: (T-28) Patch Editor open empty, background S19 load finishes (`_raw_focus_armed=False`) -> `#patch_editor_panel`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._focus_raw_addr_if_on_panel
req: R-PE-V2.33, R-PE-V2.35
in: None
out: None
func: guarded post-refresh callback scheduled by `on_show`; ONLY when `self._is_panel_active()` and `self.screen.focused is self`, focuses `_raw_addr_focus_target()` if non-None
examples: (T-29a) S19 loaded on Patch -> `1` -> `6` -> focus moves cleanly from `#patch_editor_panel` onto `#patch_raw_addr_input`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.on_show
req: R-PE-V2.33, R-PE-V2.35
in: events.Show event
out: None
func: calls `self._sync_raw_target_mode()`; when `self._raw_target_active()` and `self._is_panel_active()`, sets `self._raw_focus_armed = True` and schedules `call_after_refresh(self._focus_raw_addr_if_on_panel)`; schedules `_sync_responsive_chrome` and `_apply_layout`
examples: (T-29) switch to screen `6` with S19 loaded and no A2L -> ensures RawTargetPane active and focuses `#patch_raw_addr_input`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.refresh_entries
req: R-PE-V2.32, R-PE-V2.33, R-PE-V2.35
in: Sequence[object] rows; Mapping[int, int] | None | _Unset mem_map; object document; bool sheet
out: None
func: captures `prev_map = self._mem_map` and `prev_entries` before `super().refresh_entries(...)`; when `not isinstance(mem_map, _Unset)`: if `prev_map is None and self._mem_map is not None`, sets `self._raw_focus_armed = not self._is_panel_active()` (arms focus when S19 loads while hidden on Workspace; keeps `False` when S19 loads in background while Patch Editor is already active per `test_tc_b100_12`), and calls `self._sync_raw_target_mode()`; preserves existing lifecycle stage & sheet sync
examples: (T-30a) S19 load on Workspace (`_is_panel_active()=False`) -> `_raw_focus_armed=True`, switcher switches to `patch_raw_target_pane` before `6`
examples: (T-30b) S19 load while on Patch (`_is_panel_active()=True`) -> `_raw_focus_armed=False`, switcher switches to `patch_raw_target_pane`, focus stays on `#patch_editor_panel`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.set_image_mem_map
req: R-PE-V2.32, R-PE-V2.35
in: Mapping[int, int] | None mem_map
out: None
func: updates `_mem_map`, resets `_raw_focus_armed = False`, `_raw_target_manual = False`, and `_raw_target_override = False` when `mem_map is None` (unload), calls `_sync_raw_target_mode()`, updates sheet/prompts, and refreshes lifecycle stepper
examples: (T-30) image unload (`mem_map=None`) -> resets manual raw override and `_raw_focus_armed=False`, top canvas returns to `#patch_sheet` and fresh S19 load re-activates raw mode
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._on_a2l_parameter_picker_view_changed
req: R-PE-V2.32
in: A2LParameterPicker.ViewChanged event
out: None
func: calls `super()._on_a2l_parameter_picker_view_changed(event)`, checks current `has_a2l`, resets `_raw_target_manual = False` and `_raw_target_override = False` when `has_a2l` transitions `False -> True` (fresh A2L attach returns automatically to `#patch_sheet`), updates `_had_a2l = has_a2l`, and calls `self._sync_raw_target_mode()`
examples: (T-31) loading A2L after S19 transitions top canvas automatically back to `#patch_sheet`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.hide_save_prompt
req: R-PE-V2.35
in: self
out: None
func: temporarily clears `_raw_focus_armed` around `super().hide_save_prompt()` so post-save-back focus returns to `#patch_editor_panel` (never trapping global single-key bindings like `s` inside `#patch_raw_addr_input`), then restores `_raw_focus_armed` in `finally`
examples: (T-32) save-back completion in S19-only mode focuses `#patch_editor_panel` rather than `#patch_raw_addr_input`, leaving `s` Save project reachable
module: s19_app/tui/screens_directionb/patch_editor/panel.py

## Edges

LayoutMixin.compose ──▶ RawTargetPane.compose
when: Patch Editor mounts Adaptive Top Target switcher inside patch_sheet_win
RawTargetPane.on_input_changed ──▶ RawTargetPane._refresh_preview
when: operator types in raw address or value input
RawTargetPane.action_cycle_raw_kind ──▶ RawTargetPane._refresh_preview
when: Alt+T cycles raw kind
RawTargetPane.action_cycle_raw_endian ──▶ RawTargetPane._refresh_preview
when: Alt+E toggles LE and BE
RawTargetPane.set_mem_map ──▶ RawTargetPane._refresh_preview
when: loaded image memory map updates
RawTargetPane.load_entry ──▶ format_raw_entry_reload
when: ledger row reloads into raw target inputs
RawTargetPane._refresh_preview ──▶ pack_raw_target
when: raw pane computes live wire bytes and 16-byte memory preview
pack_raw_target ──▶ parse_raw_address
when: packer validates target address syntax and bounds
pack_raw_target ──▶ _build_mem_slices
when: packer builds surrounding 16-byte WAS and NOW slices
RawTargetPane.on_input_submitted ──▶ RawTargetPane._refresh_preview
when: Enter in raw value input validates before staging
EntriesMixin.on_raw_target_pane_raw_target_submitted ──▶ EntriesMixin.refresh_entries
when: staged or edited raw entry routes through ChangeService and refreshes ledger
EntriesMixin.on_data_table_row_selected ──▶ format_raw_entry_reload
when: Enter on ledger row formats address and bytes for edit
EntriesMixin.on_data_table_row_selected ──▶ RawTargetPane.load_entry
when: Enter on ledger row loads bytes into visible RawTargetPane
EntriesMixin.refresh_entries ──▶ RawTargetPane.set_mem_map
when: ledger refresh updates retained image map
PatchEditorPanel._sync_raw_target_mode ──▶ PatchEditorPanel._raw_target_active
when: panel decides whether top canvas shows Raw Target Packer or Staging Sheet
PatchEditorPanel._sync_raw_target_mode ──▶ RawTargetPane.set_mem_map
when: mode sync refreshes raw pane memory slice
PatchEditorPanel.action_toggle_raw_target ──▶ PatchEditorPanel._sync_raw_target_mode
when: Alt+R toggles between Raw Target Packer and Staging Sheet
PatchEditorPanel.primary_focus_target ──▶ PatchEditorPanel._raw_addr_focus_target
when: focus resolution checks armed raw target input
PatchEditorPanel._raw_addr_focus_target ──▶ PatchEditorPanel._raw_target_active
when: raw focus helper checks whether raw target mode is active
PatchEditorPanel._focus_raw_addr_if_on_panel ──▶ PatchEditorPanel._raw_addr_focus_target
when: guarded post-refresh callback resolves armed raw target input
PatchEditorPanel.on_show ──▶ PatchEditorPanel._sync_raw_target_mode
when: switching to Patch Editor syncs top target
PatchEditorPanel.on_show ──▶ PatchEditorPanel._focus_raw_addr_if_on_panel
when: switching to Patch Editor in raw mode schedules guarded focus onto raw address input
PatchEditorPanel.refresh_entries ──▶ PatchEditorPanel._sync_raw_target_mode
when: image load through refresh_entries updates top canvas and raw focus arming
PatchEditorPanel.set_image_mem_map ──▶ PatchEditorPanel._sync_raw_target_mode
when: image unload updates top canvas mode
PatchEditorPanel._on_a2l_parameter_picker_view_changed ──▶ PatchEditorPanel._sync_raw_target_mode
when: A2L load or unload updates top canvas mode
PatchEditorPanel.hide_save_prompt ──▶ PatchEditorPanel.primary_focus_target
when: closing save-back prompt restores non-Input focus in S19-only mode
