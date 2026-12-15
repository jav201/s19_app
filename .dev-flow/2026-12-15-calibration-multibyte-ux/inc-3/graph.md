# Calibration multibyte UX, increment 3 graph

The prototype is this graph only, written as the differences from `inc-2` (`9ce616162`). Four source files are touched: `s19_app/tui/patch_raw_packer.py` (new, C-7 pure: zero Textual imports, zero service/engine imports, zero raw hex literals), `s19_app/tui/screens_directionb/patch_editor/layout.py` (`RawTargetPane` using Calm Dark `$tokens`-only `DEFAULT_CSS` with zero raw hex literals and zero case-insensitive `light` substring, mounted inside `ContentSwitcher(id="patch_sheet_switcher")` inside `#patch_sheet_win` with zero new `Button` widgets so `_BUTTON_HOMES`, `AT-076a`, and `TC-B97-32` stay green), `s19_app/tui/screens_directionb/patch_editor/entries.py`, and `s19_app/tui/screens_directionb/patch_editor/panel.py` (C-7 pure, zero `self.app`, zero in-class imports, direct `self.query(...)` calls). Shared interfaces exported: `pack_raw_target`, `format_raw_entry_reload`, `PatchEditorPanel._sync_raw_target_mode`, `RawTargetPane`.

## Nodes

parse_raw_address
req: R-PE-V2.30, R-PE-V2.31
in: str addr_text
out: tuple[int | None, str | None] address_and_error
func: strict ASCII fail-closed target address parser capped at 32 chars; accepts `0x`/`0X` hex (`0x1000`, optional `_` separators stripped after prefix) or plain ASCII decimal non-negative integer; rejects empty input, negative signs, non-ASCII digits, malformed tokens, or addresses above `0xFFFFFFFF`; returns `(addr, None)` or `(None, scrubbed_error)`
examples: (T-1) `"0x1000"` -> `(0x1000, None)`
examples: (T-2) `"-1"` or `"0x1_0000_0000"` or `"0xZZ"` -> `(None, "Invalid address ...")`
module: s19_app/tui/patch_raw_packer.py

_build_mem_slices
req: R-PE-V2.30, R-PE-V2.31
in: int address; tuple[int, ...] packed; Mapping[int, int] | None mem_map
out: tuple[Text, Text, int, bool] slices_and_coverage
func: builds 16-byte aligned surrounding `WAS` and `NOW` `rich.text.Text` slices (capped to at most 2 16-byte rows = 32 bytes for compact fit at 80x24 and 118x34) using only `insight_style` semantic constants (`CYAN`, `DGRAY`, `GREEN`, `VALUE`, `YELLOW`, zero raw hex literals); shows `--` for unmapped image bytes, highlights changed in-range target bytes in `GREEN`, out-of-range target bytes in `YELLOW`, and unchanged bytes in `VALUE`/`DGRAY`; returns `(was_slice, now_slice, in_image_count, out_of_range)`
examples: (T-3) `address=0x1000`, `packed=(0xDE, 0xAD, 0xBE, 0xEF)`, `mem_map` covering `0x1000..0x100F` -> 16-byte `WAS` + `NOW` lines, `in_image_count=4`, `out_of_range=False`
examples: (T-4) `address=0x9000` outside `mem_map` -> `WAS` shows `--`, `in_image_count=0`, `out_of_range=True`
module: s19_app/tui/patch_raw_packer.py

pack_raw_target
req: R-PE-V2.30, R-PE-V2.31
in: str addr_text; str value_text; str kind; str byte_order; Mapping[int, int] | None mem_map; int max_bytes
out: RawPackResult result
func: pure C-7 multi-byte packer supporting `kind` in `("raw", "u8", "u16", "u32", "f32", "utf8")` and `byte_order` in `("little", "big")`; validates `kind` and `byte_order` fail-closed; parses `addr_text` via `parse_raw_address` (when valid address has empty `value_text`, still returns live 16-byte `WAS` context with `ok=False`); packs `raw` (spaced 1..2-digit hex tokens with optional `0x`, or continuous even-length hex up to `max_bytes`), `u8`/`u16`/`u32` (ASCII decimal or `0x` logical word within exact unsigned width bounds), `f32` (finite ASCII float or 8-hex-digit `0x` IEEE-754 bit pattern via `struct.pack`), and `utf8` (non-empty UTF-8 without C0/C1 control chars except tab/space, capped at `max_bytes`); computes `word_hex` for `u16`/`u32`/`f32`, formats `bytes_hex` uppercase spaced, and scrubs any echoed input via `safe_text`
examples: (T-5) `("0x1000", "500", "u16", "little")` -> `ok=True`, `packed=(0xF4, 0x01)`, `bytes_hex="F4 01"`, `word_hex="0x01F4"`
examples: (T-6) `("0x1000", "500", "u16", "big")` -> `ok=True`, `packed=(0x01, 0xF4)`, `bytes_hex="01 F4"`, `word_hex="0x01F4"`
examples: (T-7) `("0x1000", "1.5", "f32", "little")` -> `ok=True`, `bytes_hex="00 00 C0 3F"`, `word_hex="0x3FC00000"`
examples: (T-8) `("0x1000", "DE AD BE EF", "raw", "little")` -> `ok=True`, `bytes_hex="DE AD BE EF"`
examples: (T-9) `("0x1000", "nan", "f32", "little")` or `("0x1000", "70000", "u16", "little")` or `("0x1000", "ABC", "raw", "little")` -> `ok=False`, scrubbed `error`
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
func: composes compact Adaptive Top Target Raw Packer inside `#patch_sheet_win` using zero `Button` widgets (preserving `_BUTTON_HOMES`, `AT-076a`, `TC-B97-32`): 1-row `#patch_raw_mode_bar` (`Static`, `markup=False`), `Label("Address")` + `OsClipboardInput(id="patch_raw_addr_input", compact=True, max_length=32)`, `Label("Bytes")` + `OsClipboardInput(id="patch_raw_value_input", compact=True, max_length=1024)`, 1-row `#patch_raw_verdict` (`Static`, `markup=False`), and `#patch_raw_mem_preview` (`Static`, `markup=False`) displaying live 16-byte `WAS`/`NOW` slices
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
func: pane-local `alt+t` (`show=False`) action cycling `self._kind` through `RAW_KINDS` (`raw -> u8 -> u16 -> u32 -> f32 -> utf8`), updating `#patch_raw_value_input` placeholder, and calling `_refresh_preview()`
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
in: int address; Sequence[int] encoded_bytes
out: None
func: resets `self._kind = "raw"`, formats `(addr_text, bytes_hex)` via `format_raw_entry_reload`, populates `#patch_raw_addr_input` and `#patch_raw_value_input`, refreshes preview, and focuses `#patch_raw_value_input` with all text selected for immediate replacement
examples: (T-15) `load_entry(0x1000, (0xDE, 0xAD))` -> address `"0x1000"`, value `"DE AD"`, value input focused
module: s19_app/tui/screens_directionb/patch_editor/layout.py

RawTargetPane._refresh_preview
req: R-PE-V2.30, R-PE-V2.31, R-PE-V2.35
in: None
out: RawPackResult result
func: calls `pack_raw_target(addr_val, val_text, self._kind, self._byte_order, self._mem_map)` and renders `#patch_raw_mode_bar` (responsive compact form below 78 cols), `#patch_raw_verdict` (`GREEN` ready / `YELLOW` out-of-range / `RED` error / `DGRAY` prompt), and `#patch_raw_mem_preview` (`WAS` + `NOW` `Text` slices) with zero raw hex literals and C-17 literal `Text`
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
func: on `#patch_raw_addr_input`, stops event and focuses `#patch_raw_value_input`; on `#patch_raw_value_input`, stops event, runs `_refresh_preview()`, and posts `RawTargetSubmitted(result.address_text, result.bytes_hex, "")` ONLY when `result.ok` is True (staging 0 entries on invalid input)
examples: (T-18) Enter in `#patch_raw_addr_input` -> focus moves to `#patch_raw_value_input`
examples: (T-19) Enter in `#patch_raw_value_input` with `DE AD BE EF` -> posts `RawTargetSubmitted("0x1000", "DE AD BE EF", "")`; with `ZZ` -> posts nothing
module: s19_app/tui/screens_directionb/patch_editor/layout.py

LayoutMixin.compose
req: R-PE-V2.32, R-PE-V2.35
in: None
out: ComposeResult widgets
func: mounts `ContentSwitcher(initial="patch_sheet", id="patch_sheet_switcher")` inside `#patch_sheet_win` containing `self._sheet` and `RawTargetPane(id="patch_raw_target_pane")`, preserving `#patch_sheet_win` as ancestor of `#patch_sheet` and keeping all shipped widget IDs and parentage intact
examples: (T-20) `#patch_sheet_win` contains `#patch_sheet_switcher` with children `#patch_sheet` and `#patch_raw_target_pane`
module: s19_app/tui/screens_directionb/patch_editor/layout.py

EntriesMixin.on_raw_target_pane_raw_target_submitted
req: R-PE-V2.33, R-PE-V2.34
in: RawTargetPane.RawTargetSubmitted event
out: None
func: stops event, copies `event.address_text`, `event.value_text`, and `event.bytes_text` into `#patch_entry_address_input`, `#patch_entry_value_input`, and `#patch_entry_bytes_input`, and calls `self.request_action("add_entry")` to stage through the single shipped change-service seam
examples: (T-21) `RawTargetSubmitted("0x1000", "DE AD BE EF", "")` -> ledger grows with 4-byte entry at `0x1000`
module: s19_app/tui/screens_directionb/patch_editor/entries.py

EntriesMixin.on_data_table_row_selected
req: R-PE-V2.34
in: DataTable.RowSelected event
out: None
func: handles Enter on `#patch_doc_entries_table`: validates `0 <= event.cursor_row < len(self._entry_rows)`, formats `(addr_text, bytes_hex)` via `format_raw_entry_reload`, populates Inspector `#patch_entry_address_input` and `#patch_entry_bytes_input` (clearing `#patch_entry_value_input`), and when `RawTargetPane` is mounted switches top canvas if in raw mode (or no A2L attached) and calls `raw_pane.load_entry(...)` so Enter on any ledger row reloads it immediately for edit/replace
examples: (T-22) Enter on ledger row `0x1000 DE AD BE EF` -> RawTargetPane and Inspector inputs populated with `0x1000` and `DE AD BE EF`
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
func: returns `bool(self._raw_target_override)` when explicitly toggled via `Alt+R`; otherwise returns `self._mem_map is not None and not has_a2l` (where `has_a2l` is True when `self._sheet.rows` is non-empty or `self._sheet.a2l_data is not None`), keeping `#patch_sheet` active on empty startup (`a2l=False, image=False`) and zero-match A2L filters while replacing the dead no-A2L sheet whenever an image is loaded without an A2L
examples: (T-24) S19 loaded, no A2L -> `True`; empty startup -> `False`; S19 + A2L with 0 filter matches -> `False`; `Alt+R` -> toggles state
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._sync_raw_target_mode
req: R-PE-V2.32, R-PE-V2.35
in: bool switch_tab
out: None
func: switches `#patch_sheet_switcher.current` to `"patch_raw_target_pane"` when `_raw_target_active()` is True else `"patch_sheet"`, updates `#patch_sheet_win` border title/subtitle (`"RAW TARGET PACKER"` vs `"STAGING SHEET"`), forwards `self._mem_map` to `RawTargetPane`, and never yanks `#patch_inspector` tabs
examples: (T-25) `_raw_target_active()=True` -> `#patch_sheet_switcher.current == "patch_raw_target_pane"` and border title `"RAW TARGET PACKER"`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.action_toggle_raw_target
req: R-PE-V2.32
in: None
out: None
func: guarded by `_is_panel_active()`; flips `self._raw_target_override = not self._raw_target_active()`, sets `self._raw_focus_armed = self._raw_target_override`, calls `_sync_raw_target_mode()`, and focuses `#patch_raw_addr_input` when enabling raw mode or `#patch_sheet_body` / `self` when returning to A2L sheet
examples: (T-26) press `Alt+R` with A2L loaded -> switches top canvas to Raw Target Packer and focuses `#patch_raw_addr_input`; press `Alt+R` again -> returns to `#patch_sheet_body`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.primary_focus_target
req: R-PE-V2.33, R-PE-V2.35
in: None
out: Widget target
func: uses direct `self.query(...)` calls (preserving `R-PE.114` AST guard): when `_raw_target_active() and self._raw_focus_armed`, returns `#patch_raw_addr_input` if focusable and visible; else when `not _raw_target_active()` and `self._sheet.rows`, returns `#patch_sheet_body` if focusable and visible; else returns `self` (so background S19 load onto already-open empty Patch Editor preserves `test_b100_focus.py` panel landing while pressing `6` lands directly on `#patch_raw_addr_input`)
examples: (T-27) S19-only loaded on Workspace, press `6` -> `_raw_focus_armed=True` -> `#patch_raw_addr_input`
examples: (T-28) Patch Editor open empty, background S19 load finishes -> `_raw_focus_armed=False` -> `#patch_editor_panel`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.on_show
req: R-PE-V2.33, R-PE-V2.35
in: events.Show event
out: None
func: sets `self._raw_focus_armed = self._raw_target_active()`, calls `self._sync_raw_target_mode()` synchronously before deferred `_land_focus`, and schedules `_sync_responsive_chrome` and `_apply_layout`
examples: (T-29) switch to screen `6` with S19 loaded and no A2L -> arms `_raw_focus_armed=True` and switches top canvas before `_land_focus`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel.set_image_mem_map
req: R-PE-V2.32, R-PE-V2.35
in: Mapping[int, int] | None mem_map
out: None
func: updates `_mem_map`, resets `_raw_focus_armed = False` (preventing background image load from stealing focus into a text input while already on Patch Editor), calls `_sync_raw_target_mode()`, updates sheet/prompts, and refreshes lifecycle stepper
examples: (T-30) `load_selected_file(firmware.s19)` while on Patch Editor -> top canvas shows Raw Target Packer without stealing focus from `#patch_editor_panel`
module: s19_app/tui/screens_directionb/patch_editor/panel.py

PatchEditorPanel._on_a2l_parameter_picker_view_changed
req: R-PE-V2.32
in: A2LParameterPicker.ViewChanged event
out: None
func: calls `super()._on_a2l_parameter_picker_view_changed(event)` then `self._sync_raw_target_mode()` so attaching or unloading an A2L automatically transitions the top canvas between `#patch_sheet` and `#patch_raw_target_pane`
examples: (T-31) loading A2L after S19 transitions top canvas automatically back to `#patch_sheet`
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
when: staged raw entry routes through ChangeService and refreshes ledger
EntriesMixin.on_data_table_row_selected ──▶ format_raw_entry_reload
when: Enter on ledger row formats address and bytes for edit
EntriesMixin.on_data_table_row_selected ──▶ RawTargetPane.load_entry
when: Enter on ledger row loads bytes into RawTargetPane
EntriesMixin.refresh_entries ──▶ RawTargetPane.set_mem_map
when: ledger refresh updates retained image map
PatchEditorPanel._sync_raw_target_mode ──▶ PatchEditorPanel._raw_target_active
when: panel decides whether top canvas shows Raw Target Packer or Staging Sheet
PatchEditorPanel._sync_raw_target_mode ──▶ RawTargetPane.set_mem_map
when: mode sync refreshes raw pane memory slice
PatchEditorPanel.action_toggle_raw_target ──▶ PatchEditorPanel._sync_raw_target_mode
when: Alt+R toggles between Raw Target Packer and Staging Sheet
PatchEditorPanel.primary_focus_target ──▶ PatchEditorPanel._raw_target_active
when: focus resolution checks active top target
PatchEditorPanel.on_show ──▶ PatchEditorPanel._sync_raw_target_mode
when: switching to Patch Editor syncs top target before focus landing
PatchEditorPanel.set_image_mem_map ──▶ PatchEditorPanel._sync_raw_target_mode
when: image load or unload updates top canvas mode
PatchEditorPanel._on_a2l_parameter_picker_view_changed ──▶ PatchEditorPanel._sync_raw_target_mode
when: A2L load or unload updates top canvas mode
