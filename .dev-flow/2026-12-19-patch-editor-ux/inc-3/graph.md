# Patch Editor UX and Funnel — Increment 3 Code-Wire Graph

Single-owner design map for `inc-3` (`US-PUX3`) after dual-family E3 design and security review (`F-1`..`F-10` resolved): discoverable Whole-Bytes Type-Over Editor prefilled from the selected A2L calibration symbol with selectable overwrite datatypes (`hex`, `int`, `bool`, `ascii`, `utf`), inline byte offset, zero forced padding, preserved untouched leading/trailing bytes, live stage-time merge against `StagedOverlay`, aligned 4-row Byte Map (`OFF / IMG / NOW / CHR`), compact 2-row 5-format readout fitting strictly within 10 inner rows and 74 inner cols at `80x24`, and full backward compatibility with detached S19-only Raw Target Packer (`zero Button widgets` inside `#patch_raw_target_pane`, exact `_BUTTON_HOMES` and `AT-076a` compliance). Strictly 4 source files (`patch_raw_packer.py`, `layout.py`, `panel.py`, `app/patch.py`), owned by one worker group (`G1`).

## Entities

[Data: symbol type-over context]
in: dict?
desc: optional active A2L symbol metadata held by RawTargetPane (raw canonical symbol, address, span_length, datatype, elem_width, signed, byte_order, base_bytes, image_bytes, existing_ranges) when in Symbol Type-Over mode; None in detached S19-only mode

[Data: raw pane mode state]
in: str
desc: active overwrite datatype (_typeover_kind in TYPEOVER_KINDS or _kind in RAW_KINDS), active byte order (_byte_order in RAW_ENDIANS), and inline offset input text (#patch_raw_offset_input, OsClipboardInput width 7)

[Data: active ChangeDocument]
in: ChangeDocument
desc: active change document entries, issues, kind, and optional source_path owned by ChangeService

[Data: undo/redo history stacks]
in: list[ChangeDocument]
desc: bounded deep-copy _undo_stack and _redo_stack owned by ChangeService

[Outside: button Whole Bytes]
desc: docked chip #patch_whole_bytes_button inside #patch_tabs (switching label Whole Bytes / Back to Sheet, or Bytes / Sheet in narrow 80x24 mode, re-synced on resize)

[Outside: clickable mode pills]
desc: non-focusable Static pill widgets (_RawModePill, can_focus=False, markup=False, not Button subclasses) inside RawTargetPane for Hex, Int, Bool, ASCII/ASC, UTF-8/UTF, LE/BE, Stage Overwrite/Stage, and Back to Sheet/Back

[Interface: PatchEditor whole-bytes messages]
desc: distinct RawTargetPane.SymbolTypeOverSubmitted (zero MRO collision with EntriesMixin.on_raw_target_pane_raw_target_submitted), RawTargetPane.RawTargetClosed, RawTargetPane.RawTargetModeChanged, and PatchEditorPanel.WholeBytesStageRequested carrying (symbol, address, span_length, offset, written_bytes, kind) for live stage-time merge

## Nodes

_sanitize_raw_token
req: R-PUX3-012
in: object raw; int limit = 96
out: str cleaned
func: bounds raw text to 4096 chars before linear disjoint ECMA-48 regex stripping (7-bit/8-bit CSI, OSC including embedded ESC and 8-bit ST, DCS/SOS/PM/APC with disjoint non-backtracking body, 2-byte ESC [0-~]), strips Unicode bidi overrides/isolates, zero-width/BOM (U+200B-200D, U+2060, U+FEFF), and Unicode tag chars (U+E0000-E007F), replaces CR/LF/VT/FF/FS/GS/RS/NEL/U+2028/U+2029 with spaces, drops every remaining Unicode Cc/Cf/Cs/Zl/Zp code point (U+00AD, U+2061..206F, U+180E, U+FFF9..FFFB), scrubs C0/C1 via safe_text, and clips strictly to <= limit chars with ellipsis
module: s19_app/tui/patch_raw_packer.py
examples: (T-PUX3-012a) raw containing "\x1b[31m\x9d0;pwn\x9c\u202e\u2028\U000e0041[red]PWN[/red]" -> returns " [red]PWN[/red]" with zero escape/bidi/line-sep/tag controls

resolve_typeover_layout
req: R-PUX3-002, R-PUX3-003, R-PUX3-005
in: str? datatype; str? char_type; str? kind; int span_length
out: tuple[str, int, bool] (default_kind, elem_width, signed)
func: pure C-7 helper mapping A2L definition metadata to initial type-over mode, scalar element width, and signedness: returns ("ascii", 1, False) when kind == "text" or char_type == "ASCII" or datatype == "ASCII"; maps SBYTE/UBYTE->1, SWORD/UWORD->2, SLONG/ULONG->4, A_INT64/A_UINT64->8 with signed True for SBYTE/SWORD/SLONG/A_INT64 and default_kind="int" when span_length == elem_width else "hex"; falls back to ("hex", 1, False) for floats or unknown types
module: s19_app/tui/patch_raw_packer.py
examples: (T-PUX3-002f) datatype="UBYTE", char_type="ASCII", kind="text", span_length=8 -> ("ascii", 1, False); datatype="SWORD", char_type="VALUE", kind="scalar", span_length=2 -> ("int", 2, True)

parse_raw_offset
req: R-PUX3-008, R-PUX3-012
in: str offset_text; int span_length
out: tuple[int?, str?] (offset, error)
func: parses empty string as offset 0; rejects non-ASCII or length > 12 BEFORE int() (zero int-DoS); parses ASCII decimal or 0x hex integer; rejects negative, syntax errors, or offset >= span_length with sanitized single-line error
module: s19_app/tui/patch_raw_packer.py
examples: (T-PUX3-008a) offset_text="" with span_length=8 -> (0, None); offset_text="4" -> (4, None); offset_text="8" -> (None, "Offset +8 out of range 0..7"); offset_text="9"*50 -> error without big-int allocation

pack_typeover
req: R-PUX3-003, R-PUX3-004, R-PUX3-005, R-PUX3-006, R-PUX3-008, R-PUX3-010, R-PUX3-012
in: str symbol; int address; int span_length; Sequence[int?] base_bytes; str value_text; str kind = "hex"; str offset_text = "0"; str byte_order = "little"; int elem_width = 1; bool signed = False; Sequence[int?]? image_bytes = None; Sequence[tuple[int, int]]? existing_ranges = None
out: TypeOverResult result
func: preserves raw canonical symbol untouched (sanitizing only display fields); validates span_length in 1..DEFAULT_RAW_MAX_BYTES, len(base_bytes) == span_length (all non-None entries non-bool int in 0..255), address + span_length <= 0x1_0000_0000, kind in TYPEOVER_KINDS ("hex","int","bool","ascii","utf"), byte_order in RAW_ENDIANS, and offset via parse_raw_offset; encodes ONLY value_text (zero forced padding, NEVER .strip() on ascii/utf!) into written_bytes: hex via _pack_raw_bytes(max_bytes=remaining); int via capped ASCII regexes (<=20 dec digits or <=16 hex digits before int()), target width = elem_width for scalar (refusing silent widening and refusing negative decimal on unsigned fields; 0x hex admitted as raw bit pattern within width) or smallest width in (1,2,4,8) <= remaining for byte buffers; bool via exact case-insensitive tokens true/false/1/0/on/off/yes/no (1 B, checked first) or strict ASCII 0b/8-bit MSB-first bitstring capped at remaining*8 bits (refusing multi-byte non-multiple-of-8 bitstrings); ascii via strict 7-bit printable 0x20..0x7E (refusing non-ASCII with UTF-8 hint); utf via len(str) <= remaining pre-check, rejecting C0/DEL/C1/surrogates/bidi/line-sep/zero-width/BOM/tag chars, strict UTF-8 encode with len(encoded) <= remaining; detects no-op when written_bytes already equal known base_bytes at offset..offset+k (ok=False, error="No byte change at offset +O"); merges written_bytes onto base_bytes preserving every untouched leading/trailing byte; checks partial-image status (full span at address with symbol when all untouched base_bytes are known and the span is not already covered by address-form slices over missing image bytes, else ONLY written_bytes at address+offset with partial_stage=True and symbol_for_stage=None — zero fabricated 0x00, and completing the final no-image gap never self-collides with prior slices!) and flags partial-overlap conflicts against existing_ranges fail-closed before submit; builds 4-row byte_map (hex 00..FF offsets) and sanitized FiveBaseReadout
module: s19_app/tui/patch_raw_packer.py
examples: (T-PUX3-003a) 8-byte base [0x41..0x48], kind="hex", offset="2", value="DE AD" -> ok=True, written=(0xDE,0xAD), merged=(0x41,0x42,0xDE,0xAD,0x45,0x46,0x47,0x48), changed=(2,3), stage_address=address
examples: (T-PUX3-003b) 2-byte UWORD base [0x00,0x00], kind="int", value="500", byte_order="little" -> written=(0xF4,0x01); byte_order="big" -> written=(0x01,0xF4); value="-5" on unsigned -> ok=False; value="70000" on 2 B UWORD -> ok=False
examples: (T-PUX3-004a) 8-byte base [0x10..0x17], kind="bool", offset="1", value="true" -> written=(0x01,), merged[0]==0x10, merged[1]==0x01, merged[2:]==[0x12..0x17]; value="0b10100101" -> written=(0xA5,); value="0b101010101" (9 bits) -> ok=False
examples: (T-PUX3-005a) 8-byte base b"ABCDEFGH", kind="ascii", offset="0", value="HI " -> written=(0x48,0x49,0x20), merged=b"HI DEFGH" (preserves significant space and tail, zero NUL padding); value="café" -> ok=False directing to UTF-8
examples: (T-PUX3-006a) 8-byte base b"ABCDEFGH", kind="utf", offset="1", value="é" -> written=(0xC3,0xA9), merged[0]==0x41, merged[3:]==b"DEFGH"; "ééé" (6 B) at offset 3 (remaining 5 B) -> ok=False overflow
examples: (T-PUX3-010a) 8-byte base [None]*8 (no image), kind="ascii", offset="2", value="HI" -> ok=True, stage_address=address+2, stage_bytes=(0x48,0x49), partial_stage=True (zero 0x00 fabricated)

format_five_bases
req: R-PUX3-007, R-PUX3-010, R-PUX3-012
in: Sequence[int?] data; str byte_order = "little"
out: FiveBaseReadout readout
func: formats all 5 live representations bounded cleanly for 2-row 80x24 display: hex_text (clipped space-separated uppercase hex, "--" for None), int_text (unsigned + signed if MSB set ONLY for 1/2/4/8 B fully known spans, else "<N B span>" / "<partial image>"), bool_bin_text (True/False + <= 2-4 clipped 8-bit binary groups), ascii_text (strict printable 7-bit ASCII with middle-dot for non-printable/missing), and utf8_text (strict UTF-8 decode passed through _sanitize_raw_token so hostile firmware bytes like 1B 5B 32 4A or E2 80 AE never reach the terminal, else "<invalid UTF-8>" / "<partial image>")
module: s19_app/tui/patch_raw_packer.py
examples: (T-PUX3-007a) data=(0xF4, 0x01), byte_order="little" -> hex="F4 01", int contains "500", bool_bin contains "11110100 00000001", ascii="··", utf8="<invalid UTF-8>"
examples: (T-PUX3-012b) hostile firmware bytes b"\x1b[2J\xe2\x80\xaeOK" -> utf8_text=="OK" with zero ESC or bidi controls

build_byte_map
req: R-PUX3-007, R-PUX3-010
in: int offset; Sequence[int?] base_bytes; Sequence[int?] merged_bytes; Sequence[int?]? image_bytes = None; Sequence[int] changed_offsets = (); int window_cols = 16
out: Text byte_map
func: builds a 4-row column-aligned literal Rich Text map (OFF / IMG / NOW / CHR, <= 53 cells wide for 16 cols with 2-char hex offsets 00..FF so alignment never breaks past offset 9, plus window ellipsis marker when span exceeds window_cols), showing "--" for missing image positions and highlighting changed offsets in bold GREEN (or bold YELLOW when image byte was None)
module: s19_app/tui/patch_raw_packer.py
examples: (T-PUX3-007b) 8-byte ASCII overwrite "HI" over "ABCDEFGH" -> 4 lines starting with OFF, IMG, NOW, CHR with 00/01 highlighted and 02..07 untouched

pack_raw_target
req: R-PUX3-011, R-PUX3-012
in: str addr_text; str value_text; str kind = "raw"; str byte_order = "little"; Mapping[int, int]? mem_map = None; int max_bytes = DEFAULT_RAW_MAX_BYTES
out: RawPackResult result
func: preserves detached raw target packing across RAW_KINDS ("raw", "u8", "u16", "u32", "f32", "utf8") using hardened _sanitize_raw_token for diagnostics and refusing bidi/line-sep/tag controls in utf8
module: s19_app/tui/patch_raw_packer.py
examples: (T-PUX3-011a) pack_raw_target("0x1000", "500", "u16", "little", mem) -> ok=True, packed=(0xF4, 0x01)

RawTargetPane.compose
req: R-PUX3-001, R-PUX3-007, R-PUX3-011
in: RawTargetPane self
out: ComposeResult widgets
func: composes zero Button widgets: yields #patch_raw_context_bar (Horizontal height 1, hidden in detached mode: 1fr nowrap/ellipsis sanitized symbol Static + auto Back pill), #patch_raw_mode_bar (Horizontal height 1: detached Static OR clickable non-focusable _RawModePill chips Hex/Int/Bool/ASCII/UTF-8, LE/BE, Stage Overwrite with compact labels below width 92), #patch_raw_addr_row (Address label + #patch_raw_addr_input, hidden in symbol mode), #patch_raw_value_row (Bytes/Data label + #patch_raw_value_input 1fr + inline #patch_raw_offset_label + #patch_raw_offset_input OsClipboardInput width 7 max_length 12 hidden in detached mode), single-line #patch_raw_verdict, 4-row #patch_raw_mem_preview (margin-top 0 in symbol mode, margin-top 1 in detached mode), and compact 2-row #patch_raw_five_base (hidden in detached mode so detached S19-only stays <= 9 rows and Symbol Type-Over stays exactly 10 rows fitting 80x24 with max_scroll_y == 0)
module: s19_app/tui/screens_directionb/patch_editor/layout.py
examples: (T-PUX3-001a) query(Button) inside #patch_raw_target_pane returns [] (0 Button widgets) and max_scroll_y == 0 at 80x24 in both detached and Symbol Type-Over modes

RawTargetPane.load_symbol_context
req: R-PUX3-002, R-PUX3-008, R-PUX3-010, R-PUX3-012
in: RawTargetPane self; str symbol; int address; int span_length; str datatype; str char_type; str row_kind; str byte_order; Sequence[int?] base_bytes; Sequence[int?]? image_bytes = None; Sequence[tuple[int, int]]? existing_ranges = None; bool focus = True
out: None
func: activates Symbol Type-Over mode; derives (default_kind, elem_width, signed) via resolve_typeover_layout; stores raw canonical symbol plus metadata in _symbol_ctx; updates #patch_raw_addr_input internally with canonical 0x address and hides #patch_raw_addr_row; resets #patch_raw_value_input to "" and #patch_raw_offset_input to "0"; reveals #patch_raw_context_bar, symbol pills, inline #patch_raw_offset_input, and 2-row #patch_raw_five_base; refreshes preview/Byte Map/5-base readout; focuses #patch_raw_value_input via call_after_refresh when focus is True
module: s19_app/tui/screens_directionb/patch_editor/layout.py
modify: [Data: symbol type-over context] (replace); [Data: raw pane mode state] (replace)
examples: (T-PUX3-002a) load_symbol_context("A_CAL_STR", 0x1040, 8, "UBYTE", "ASCII", "text", "little", ...) -> prefill address 0x1040, kind="ascii", offset="0", focus on #patch_raw_value_input

RawTargetPane.update_symbol_bytes
req: R-PUX3-009, R-PUX3-010
in: RawTargetPane self; Sequence[int?] base_bytes; Sequence[int?]? image_bytes; Sequence[tuple[int, int]]? existing_ranges = None
out: None
func: updates base_bytes, image_bytes, and existing_ranges on an active _symbol_ctx without resetting operator mode/offset, clearing #patch_raw_value_input only when requested after a successful stage, and immediately repaints Byte Map, verdict, and 5-base readout
module: s19_app/tui/screens_directionb/patch_editor/layout.py
modify: [Data: symbol type-over context] (replace)
examples: (T-PUX3-009e) after staging "HI" at +0, update_symbol_bytes refreshes base_bytes to b"HICDEFGH" so next edit at +4 previews b"HICDXYGH"

RawTargetPane.clear_symbol_context
req: R-PUX3-011
in: RawTargetPane self
out: None
func: clears _symbol_ctx to None and, when leaving symbol mode, clears #patch_raw_addr_input, #patch_raw_value_input, and resets #patch_raw_offset_input to "0" (so an A2L unload never reinterprets typed ASCII as raw hex at the unloaded address), shows #patch_raw_addr_row with #patch_raw_addr_input enabled, hides #patch_raw_context_bar, symbol pills, inline offset input, and #patch_raw_five_base, restoring detached S19-only mode (Address -> Tab -> Bytes -> Enter, <= 9 rows at 80x24) and refreshing preview
module: s19_app/tui/screens_directionb/patch_editor/layout.py
modify: [Data: symbol type-over context] (replace)
examples: (T-PUX3-011b) clear_symbol_context() -> #patch_raw_addr_row.display is True, #patch_raw_offset_input.display is False, #patch_raw_five_base.display is False

RawTargetPane.load_entry
req: R-PUX3-011
in: RawTargetPane self; int address; Sequence[int] encoded_bytes; bool focus = True
out: None
func: clears any active _symbol_ctx via clear_symbol_context() before loading detached raw address and hex bytes, posts RawTargetModeChanged so PatchEditorPanel syncs title and button labels, refreshes preview, and focuses #patch_raw_value_input
module: s19_app/tui/screens_directionb/patch_editor/layout.py
modify: [Data: symbol type-over context] (replace); [Data: raw pane mode state] (replace)
examples: (T-PUX3-011c) ledger-row Enter while Symbol Type-Over was active -> clears _symbol_ctx, re-enables detached raw mode, and loads ledger entry bytes cleanly

RawTargetPane.set_overwrite_kind
req: R-PUX3-007
in: RawTargetPane self; str kind
out: None
func: ignores calls when _symbol_ctx is None or kind not in TYPEOVER_KINDS; updates _typeover_kind, value placeholder, active pill highlight, and repaints preview, Byte Map, and 5-format readout
module: s19_app/tui/screens_directionb/patch_editor/layout.py
modify: [Data: raw pane mode state] (replace)
examples: (T-PUX3-007c) clicking ASCII pill calls set_overwrite_kind("ascii") -> placeholder updates and active pill highlights ASCII

RawTargetPane.action_cycle_raw_kind
req: R-PUX3-007, R-PUX3-011
in: RawTargetPane self
out: None
func: pane-local Alt+T: when in Symbol Type-Over mode cycles TYPEOVER_KINDS ("hex" -> "int" -> "bool" -> "ascii" -> "utf" -> "hex"); when in detached mode cycles RAW_KINDS ("raw" -> "u8" -> "u16" -> "u32" -> "f32" -> "utf8" -> "raw") unchanged
module: s19_app/tui/screens_directionb/patch_editor/layout.py
modify: [Data: raw pane mode state] (replace)
examples: (T-PUX3-007d) Alt+T in symbol mode cycles all 5 TYPEOVER_KINDS; Alt+T in detached mode cycles all 6 RAW_KINDS

RawTargetPane.action_cycle_raw_endian
req: R-PUX3-007, R-PUX3-011
in: RawTargetPane self
out: None
func: pane-local Alt+E: toggles _byte_order between "little" and "big" and immediately repaints context bar, endian pill, verdict, Byte Map, and 5-format readout (updating Int readout immediately in all modes)
module: s19_app/tui/screens_directionb/patch_editor/layout.py
modify: [Data: raw pane mode state] (replace)
examples: (T-PUX3-007e) Alt+E on int "500" flips F4 01 <-> 01 F4 in live Byte Map and 5-format readout

RawTargetPane.action_close_raw_target
req: R-PUX3-002
in: RawTargetPane self
out: None
func: pane-local Escape binding and Back to Sheet pill handler: posts RawTargetClosed() so PatchEditorPanel exits cleanly to StagingSheet and returns focus to #patch_sheet_body
module: s19_app/tui/screens_directionb/patch_editor/layout.py
examples: (T-PUX3-002b) pressing Escape inside RawTargetPane posts RawTargetClosed and returns focus to #patch_sheet_body

RawTargetPane._refresh_preview
req: R-PUX3-003, R-PUX3-004, R-PUX3-005, R-PUX3-006, R-PUX3-007, R-PUX3-008, R-PUX3-010, R-PUX3-011, R-PUX3-012
in: RawTargetPane self
out: Union[RawPackResult, TypeOverResult] result
func: adapts pill labels to container width (< 92 cols -> compact ASC/UTF/Stage/Back); in Symbol Type-Over mode calls pack_typeover and paints sanitized context header, active mode pills, single-line verdict (naming chosen width/range + untouched count, partial no-image slice note, or error), 4-row aligned Byte Map into #patch_raw_mem_preview, and 2-row bounded 5-format readout into #patch_raw_five_base; in detached mode calls pack_raw_target and paints detached mode bar, verdict, and 16-byte WAS/NOW slices (keeping #patch_raw_five_base hidden)
module: s19_app/tui/screens_directionb/patch_editor/layout.py
examples: (T-PUX3-007f) typing "HI" in ASCII mode immediately updates #patch_raw_mem_preview 4-row Byte Map and #patch_raw_five_base 2-row 5-format readout within 10 inner rows at 80x24

RawTargetPane.submit_current
req: R-PUX3-008, R-PUX3-009, R-PUX3-010, R-PUX3-011
in: RawTargetPane self
out: bool submitted
func: shared handler for Enter in #patch_raw_value_input or #patch_raw_offset_input and clicking the Stage pill; sets _submit_attempted so an empty payload paints a red error verdict instead of the gray hint (reset on any input change or mode switch); runs _refresh_preview(); refuses fail-closed on invalid/empty/no-op/overlap result; in Symbol Type-Over mode posts distinct SymbolTypeOverSubmitted(symbol=ctx["symbol"], address=ctx["address"], span_length=ctx["span_length"], offset=result.offset, written_bytes=result.written_bytes, kind=result.overwrite_kind) (zero MRO double-dispatch!); in detached mode posts RawTargetSubmitted unchanged
module: s19_app/tui/screens_directionb/patch_editor/layout.py
examples: (T-PUX3-009a) valid Symbol Type-Over submit posts SymbolTypeOverSubmitted once with raw canonical symbol, offset, and written_bytes; invalid or no-op returns False without posting

PatchEditorPanel.compose
req: R-PUX3-001
in: PatchEditorPanel self
out: ComposeResult widgets
func: yields #patch_whole_bytes_button ("Whole Bytes", classes="patch-chip", compact=True) inside #patch_tabs immediately after #patch_ledger_delete_button (inside _BUTTON_HOMES and _NO_GROUP_CONTAINERS, with compact narrow CSS and built-in Textual tokens only so all controls fit at 80x24 with zero overflow)
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX3-001b) mounted panel at 80x24 and 120x34 -> #patch_whole_bytes_button is visible inside #patch_tabs with zero clipping or overlap

PatchEditorPanel.on_button_pressed
req: R-PUX3-001, R-PUX3-002
in: PatchEditorPanel self; Button.Pressed event
out: None
func: intercepts #patch_whole_bytes_button (event.stop() and return) and invokes action_toggle_raw_target(from_button=True) so clicking Whole Bytes opens prefilled Whole-Bytes Type-Over mode (moving focus off the button into #patch_raw_value_input via call_after_refresh) and clicking Back to Sheet returns focus cleanly to #patch_sheet_body
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX3-001c) clicking #patch_whole_bytes_button toggles into Whole Bytes and switches label to "Back to Sheet" (or "Sheet" at 80x24)

PatchEditorPanel._sync_raw_target_mode
req: R-PUX3-001, R-PUX3-002, R-PUX3-011
in: PatchEditorPanel self
out: None
func: switches #patch_sheet_switcher between patch_sheet and patch_raw_target_pane; sets constant border_title "WHOLE-BYTES TYPE-OVER" (never interpolating symbol names!) when symbol context is active or "RAW TARGET PACKER" in detached S19-only mode, and "STAGING SHEET" with subtitle "enter edit · ↑↓ row · Alt+R whole bytes" when sheet is active (zero "●" in raw subtitles); syncs #patch_whole_bytes_button label ("Whole Bytes"/"Back to Sheet", or "Bytes"/"Sheet" in narrow mode, also called on resize) and -raw-active class
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX3-001d) S19-only auto-open keeps border_title "RAW TARGET PACKER"; A2L Whole Bytes open shows "WHOLE-BYTES TYPE-OVER" and updates #patch_whole_bytes_button to "Back to Sheet"

PatchEditorPanel.action_toggle_raw_target
req: R-PUX3-001, R-PUX3-002, R-PUX3-011
in: PatchEditorPanel self; bool from_button = False
out: None
func: toggles between StagingSheet and RawTargetPane on Alt+R or #patch_whole_bytes_button click; when entering with A2L loaded and a symbol row selected calls _prefill_raw_target_from_selection() (staying on StagingSheet with sanitized refusal status if symbol is MEASUREMENT/bit_mask/refused/>256 B); when entering without A2L or with no symbol row selected clears symbol context for detached mode; when exiting clears symbol context and returns focus to #patch_sheet_body via call_after_refresh; check_action disables the panel Escape fallback whenever Whole Bytes is closed so Escape propagates to other handlers
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX3-002c) Alt+R with A_CAL_SCALAR_A selected opens Whole-Bytes prefilled for A_CAL_SCALAR_A; second Alt+R returns focus to #patch_sheet_body

PatchEditorPanel._prefill_raw_target_from_selection
req: R-PUX3-002, R-PUX3-008, R-PUX3-009, R-PUX3-010
in: PatchEditorPanel self; bool focus = True
out: bool prefilled
func: reads currently selected SheetRow from self._sheet._row(); enforces Staging Sheet editability gates (refuses MEASUREMENT, bit_mask is not None, refusal is not None, missing/bool/negative address or byte_length, 32-bit overflow, or byte_length > DEFAULT_RAW_MAX_BYTES via sanitized StatusMessageRequested, returning False); reads current base_bytes from StagedOverlay over self._mem_map + self._entry_rows and raw image_bytes from self._mem_map plus existing_ranges; calls RawTargetPane.load_symbol_context(...)
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX3-002d) selected editable A2L symbol with 8 B span -> calls load_symbol_context with overlay base_bytes and raw image_bytes
examples: (T-PUX3-008b) selected MEASUREMENT, bit_mask, or >256 B symbol -> refuses with sanitized status message and leaves StagingSheet active

PatchEditorPanel._sync_raw_target_symbol_context
req: R-PUX3-009, R-PUX3-010, R-PUX3-011
in: PatchEditorPanel self; bool clear_input = False
out: None
func: called from refresh_entries, refresh_sheet_document, and set_image_mem_map (and clears symbol context on A2L unload/source swap or ledger jump): if RawTargetPane holds an active _symbol_ctx, recomputes fresh base_bytes/image_bytes directly from self._mem_map and self._entry_rows (keyed by ctx address/span, independent of current picker page) and updates RawTargetPane via update_symbol_bytes so sequential overwrites, Undo/Redo, and image swaps never use stale bytes
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX3-009c) staging ASCII "HI" at +0 then staging ASCII "XY" at +4 -> refresh_sheet_document updates base_bytes so second overwrite sees "HI" and produces "HICDXYGH"

PatchEditorPanel.on_raw_target_pane_raw_target_closed
req: R-PUX3-002
in: PatchEditorPanel self; RawTargetPane.RawTargetClosed event
out: None
func: guarded by _is_panel_active(); clears symbol context, sets _raw_target_manual=True, _raw_target_override=False, _raw_focus_armed=False, calls _sync_raw_target_mode(), and returns focus cleanly to #patch_sheet_body
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX3-002e) Escape inside RawTargetPane switches back to StagingSheet and focuses #patch_sheet_body

PatchEditorPanel.on_raw_target_pane_symbol_type_over_submitted
req: R-PUX3-009, R-PUX3-010
in: PatchEditorPanel self; RawTargetPane.SymbolTypeOverSubmitted event
out: None
func: handles distinct SymbolTypeOverSubmitted once (zero MRO collision with EntriesMixin.on_raw_target_pane_raw_target_submitted), stops event, and posts PatchEditorPanel.WholeBytesStageRequested(symbol=event.symbol, address=event.address, span_length=event.span_length, offset=event.offset, written_bytes=event.written_bytes, kind=event.kind) to app/patch.py
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX3-009b) symbol type-over submit posts WholeBytesStageRequested exactly once without calling add_entry or edit_entry twice

PatchMixin.on_patch_editor_panel_whole_bytes_stage_requested
req: R-PUX3-009, R-PUX3-010, R-PUX3-012
in: PatchMixin self; PatchEditorPanel.WholeBytesStageRequested event
out: None
func: refuses when busy; re-validates symbol against live self.current_a2l_data via describe_definition (confirming editable non-MEASUREMENT, bit_mask is None, refusal is None, matching address/span_length <= 256 B, valid offset and written_bytes, 32-bit bound); builds live overlay bytes from _strip_source_map(self.current_file) + service.document.entries at stage time (eliminating stale snapshots); refuses no-op identical writes; when full span is known merges into full span and calls service.stage_record(defn.name, Encoded(defn.address, merged, ()), len(event.written_bytes)) preserving canonical symbol linkage with 1 Undo snapshot; when untouched image positions are missing stages ONLY event.written_bytes at address+offset as valid address-form bytes (symbol=None, zero fabricated 0x00, zero CHG-SYMBOL-VALUE on JSON reload, refusing partial overlaps fail-closed, replacing exact-span match via edit_entry or appending via add_entry); sanitizes all status output; on ok calls panel.note_staged(defn.name), panel.hide_save_prompt(), and clears RawTargetPane payload input; always calls self._refresh_patch_history_view() so Staging Sheet, ledger, live JSON view, unvalidated JSON verdict, and active RawTargetPane base bytes stay synchronized
module: s19_app/tui/app/patch.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX3-009d, root on_patch_editor_panel_whole_bytes_stage_requested) valid whole-bytes stage for A_CAL_STR -> merges live overlay, stages entry with symbol="A_CAL_STR", pushes 1 Undo snapshot, updates live JSON view, resets JSON verdict to unvalidated, and supports Ctrl+Z Undo restore
