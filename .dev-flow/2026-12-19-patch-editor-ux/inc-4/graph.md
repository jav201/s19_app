# Patch Editor UX and Funnel — Increment 4 Code-Wire Graph

Single-owner design map for `inc-4` (`US-PUX4`) after dual-family E3 design and security review (`F-1`..`F-16` resolved): guided Patch Editor to Funnel `${VAR}` binding studio (Variant C 3-step `FunnelPane` inside `#patch_sheet_switcher`, zero Button widgets inside `FunnelPane`, `#patch_funnel_button` in `#patch_tabs`, structural fixed-height 10-row `80x24` fit, `F2`/`F3`/`F4`/`F5`/`Enter`/`Esc` keyboard bindings + clickable pills), additive `ChangeEntry` Funnel metadata (`funnel_var`, `funnel_mode`, `funnel_unresolved`) with live derived `funnel_default_value()`, shared `is_safe_funnel_value()` anti-injection predicate across all boundaries, strict separation between `preserve_funnel=False` Flow Execution (never applying defaults on missing vars) and `preserve_funnel=True` Patch Editor / `Edit JSON` template round-tripping, O(1) single-entry 4-guard contract evaluation with monotonic preview sequence tokens, stale-entry `(index, address, entry_type)` commit checks, atomic `Send to Flow Builder` sync, and hardened Flow Builder `Detect` (component symlink + `O_NOFOLLOW` + `O_NONBLOCK` + `fstat` + 2 MiB per-file / 8 MiB aggregate cap + conflict check) and `Drop var` controls. Operator-approved 6-source-file budget (`changes/model.py`, `changes/io.py`, `services/change_service.py`, `screens_directionb/patch_editor/panel.py`, `flow_screens.py`, `app/patch.py`), owned by one worker group (`G1`).

## Entities

[Data: ChangeEntry Funnel metadata]
in: tuple[str?, str?, bool]
desc: optional additive slots on ChangeEntry (funnel_var matching ^[A-Z0-9_]{1,32}$ via fullmatch, funnel_mode in {"hex", "text"}, funnel_unresolved bool for bare preserved placeholders); default value is ALWAYS derived live via funnel_default_value() from encoded_bytes/value so byte edits never desync

[Data: active ChangeDocument]
in: ChangeDocument
desc: active change document entries, issues, kind, encoding, value_mode, and optional source_path owned by ChangeService

[Data: undo/redo history stacks]
in: list[ChangeDocument]
desc: bounded deep-copy _undo_stack and _redo_stack owned by ChangeService

[Data: FunnelPane state]
in: dict
desc: selected entry index, active emit mode ("hex" | "text"), var name input (#patch_funnel_var_input, OsClipboardInput), monotonic _preview_seq token, and last rendered FunnelContractPreview inside FunnelPane

[Data: FlowBuilderPanel funnel table]
in: list[tuple[str, str]]
desc: ordered declared (name, value) variable pairs self._funnel (max 32 entries, unique names matching FUNNEL_NAME_RE via fullmatch, safe non-empty values <= 256 chars) plus dirty flag on FlowBuilderPanel

[Outside: button Funnel]
desc: docked chip #patch_funnel_button inside #patch_tabs immediately after #patch_whole_bytes_button (label "Funnel" / "Funnel (F)" / "Back to Sheet", or compact "Fun" / "Fun(F)" / "Sheet" at narrow width, margin-right 0)

[Outside: FunnelPane clickable pills]
desc: non-focusable Static pill widgets (_FunnelPill, can_focus=False, markup=False, not Button subclasses) inside FunnelPane for Auto, Hex (bytes), Text (value), Bind, Clear, Send to Flow, and Back to Sheet, paired with pane-local F2/F3/F4/F5/Enter/Esc bindings

[Outside: Flow variable controls]
desc: FlowChip buttons #flow_funnel_remove ("Drop var") and #flow_funnel_detect ("Detect") inside #flow_funnel_editor immediately after #flow_funnel_add, with responsive narrow #flow_funnel_name width

[Interface: PatchEditor Funnel messages]
desc: FunnelPane and PatchEditorPanel messages (FunnelPreviewRequested with request_seq, FunnelAutoNameRequested, FunnelBindRequested with index/address/entry_type, FunnelUnbindRequested with index/address/entry_type, FunnelSendToFlowRequested, FunnelClosed) decoupling C-7 pure view from ChangeService and FlowBuilderPanel

## Nodes

is_safe_funnel_value
req: R-PUX4-002, R-PUX4-006, R-PUX4-012
in: object value
out: bool safe
func: shared anti-injection predicate (companion validate_funnel_value returns concise reason): requires isinstance(value, str), 1 <= len(value) <= 256, bool(value.strip()), rejects '"', '\\', '${', '}', C0/DEL/C1 (ord < 0x20 or 0x7F <= ord <= 0x9F), Unicode Cc/Cf/Cs/Zl/Zp categories (bidi, zero-width, BOM, line/paragraph separators, surrogates), and Unicode tag range U+E0000..U+E007F
module: s19_app/tui/changes/model.py
examples: (T-PUX4-012b) is_safe_funnel_value('DE AD') is True; is_safe_funnel_value('A"},{"type":"bytes"') is False; is_safe_funnel_value('${OTHER}') is False; is_safe_funnel_value('   ') is False

ChangeEntry.__post_init__
req: R-PUX4-002, R-PUX4-012
in: ChangeEntry self
out: None
func: validates encoded_bytes unchanged (non-empty tuple of ints 0..255); validates isinstance(funnel_unresolved, bool); when funnel_var is None requires funnel_mode is None and funnel_unresolved is False (raising ValueError on orphan metadata); when funnel_var is set requires isinstance(funnel_var, str) and fullmatch ^[A-Z0-9_]{1,32}$ (rejecting trailing newline!), funnel_mode in ("hex", "text"), cross-field entry_type consistency ("hex" <-> "bytes" with 3*len(encoded_bytes)-1 <= 256 when resolved; "text" <-> "string" with symbol is None, funnel_unresolved is False, and is_safe_funnel_value(value))
module: s19_app/tui/changes/model.py
modify: [Data: ChangeEntry Funnel metadata] (replace)
examples: (T-PUX4-002a) ChangeEntry("bytes", 0x1000, (0xDE, 0xAD), funnel_var="BOOST", funnel_mode="hex") succeeds; funnel_var="BOOST\n" or funnel_var=None with funnel_mode="hex" raises ValueError

ChangeEntry.funnel_default_value
req: R-PUX4-002, R-PUX4-007
in: ChangeEntry self
out: Optional[str] default_value
func: derives canonical Funnel default live from encoded_bytes/value: returns None when funnel_var is None or funnel_unresolved is True; returns canonical uppercase space-separated hex for funnel_mode=="hex"; returns self.value (str) for funnel_mode=="text" — never goes stale when bytes change
module: s19_app/tui/changes/model.py
examples: (T-PUX4-002d) hex entry with encoded_bytes=(0x12, 0xAB) derives "12 AB"; unresolved bare entry derives None

ChangeDocument.concrete_entries
req: R-PUX4-003
in: ChangeDocument self
out: list[ChangeEntry] entries
func: returns entries carrying real bytes (excluding funnel_unresolved bare placeholder entries so overlays and byte consumers never read placeholder zeros)
module: s19_app/tui/changes/model.py
examples: (T-PUX4-003i) document with 1 unresolved bare entry -> concrete_entries() == []

read_change_document
req: R-PUX4-003, R-PUX4-004
in: str path_text; Path base_dir; SizeProbe? size_probe = None; dict? a2l_context = None; bool preserve_funnel = False
out: ChangeDocument document
func: preserves existing path containment, size cap, and read behavior unchanged; threads keyword-only preserve_funnel flag into parse_change_document so Patch Editor loads preserve Funnel templates while default Flow Execution reads remain strict (preserve_funnel=False)
module: s19_app/tui/changes/io.py
examples: (T-PUX4-003a) read_change_document(path, base_dir, preserve_funnel=True) preserves bare "${BOOST}" bytes entry with blocking CHG-FUNNEL-DEFAULT-MISSING issue; preserve_funnel=False emits CHG-BYTES-SYNTAX

parse_change_document
req: R-PUX4-003, R-PUX4-004, R-PUX4-012
in: str text; dict? a2l_context = None; bool preserve_funnel = False
out: ChangeDocument document
func: preserves existing JSON/v1/metadata parsing and collision checks; threads preserve_funnel into _parse_entries -> _parse_entry; when preserve_funnel=True runs doc-level duplicate funnel_var check appending ERROR CHG-FUNNEL-DUPLICATE and quota > 32 check appending ERROR CHG-FUNNEL-QUOTA; guarantees parse_change_document(serialize_change_document(doc).decode("ascii"), a2l_context=ctx, preserve_funnel=True) restores every Funnel-bound entry losslessly with zero errors
module: s19_app/tui/changes/io.py
examples: (T-PUX4-003b) parse_change_document(serialize_change_document(bound_doc).decode("ascii"), preserve_funnel=True) restores funnel_var="BOOST", funnel_mode="hex", encoded_bytes=(0xDE, 0xAD), funnel_default_value()=="DE AD", issues=[]

_parse_entry
req: R-PUX4-003, R-PUX4-004, R-PUX4-012
in: int index; object element; str encoding; str value_mode; list[ValidationIssue] issues; dict[str, dict]? symbol_index = None; bool preserve_funnel = False
out: ChangeEntry? entry
func: handles concrete non-placeholder entries unchanged (post-substitute_funnel Flow Execution parses substituted values directly with funnel_var=None; under preserve_funnel=True appends WARNING CHG-FUNNEL-STALE-META if concrete entry still carries funnel_var); when preserve_funnel=False EVERY surviving bytes "${VAR}" emits CHG-BYTES-SYNTAX (even if funnel_default is present — Flow Execution never silently flashes stale defaults!) and string "${VAR}" stays literal text; when preserve_funnel=True and wire bytes/value matches exact placeholder "${VAR}" (fullmatch ^[A-Z0-9_]{1,32}$): (a) if wire carries strict str funnel_var==VAR, matching funnel_mode ("hex" for bytes / "text" for string), and valid str funnel_default <= 256 chars passing is_safe_funnel_value (strict-hex tokens re-canonicalized for hex mode, value_mode=="text" + encodable under encoding + symbol is None for text mode), parses encoded_bytes from funnel_default, runs symbol drift check, and stamps funnel_var/funnel_mode with funnel_unresolved=False; (b) rejects forged/mismatched/non-str/unsafe funnel_* metadata fail-closed; (c) for bare "bytes": "${VAR}" without funnel_default preserves entry with funnel_var=VAR, funnel_mode="hex", funnel_unresolved=True, bounded span length (validated int non-bool 1 <= tag_length <= 256 from resolved tag else 1), and appends ERROR CHG-FUNNEL-DEFAULT-MISSING
module: s19_app/tui/changes/io.py
examples: (T-PUX4-003c) preserve_funnel=True with bytes="${BOOST}", funnel_var="BOOST", funnel_mode="hex", funnel_default="de ad" -> encoded_bytes=(0xDE, 0xAD), funnel_default_value()=="DE AD", zero issues; mismatched funnel_var="OTHER" -> rejected fail-closed
examples: (T-PUX4-004a) preserve_funnel=False on bytes="${BOOST}" WITH funnel_default="DE AD" -> rejected with CHG-BYTES-SYNTAX; after substitute_funnel replaces "${BOOST}" with "AA BB" -> parses concrete (0xAA, 0xBB) with funnel_var=None

_encode_entry
req: R-PUX4-002, R-PUX4-003
in: ChangeEntry entry
out: dict[str, object] wire_obj
func: keeps unbound entries (entry.funnel_var is None) 100% byte-identical; when entry.funnel_unresolved is True emits {"type": "bytes", "address": ..., "bytes": "${VAR}", (optional "symbol")} with NO funnel_default and NO fabricated "00" bytes; when entry.funnel_var is set and resolved emits "${VAR}" in "bytes" ("hex" mode, preserving optional "symbol") or "value" ("text" mode, omitting "symbol"), plus additive funnel_var, funnel_mode, and live entry.funnel_default_value(); serialize_change_document keeps ensure_ascii=True so .decode("ascii") never fails
module: s19_app/tui/changes/io.py
examples: (T-PUX4-002b) hex-bound symbol entry -> {"type": "bytes", "address": "0x1000", "bytes": "${BOOST}", "symbol": "BoostLim", "funnel_var": "BOOST", "funnel_mode": "hex", "funnel_default": "DE AD"}
examples: (T-PUX4-002c) unresolved bare entry -> {"type": "bytes", "address": "0x1000", "bytes": "${TRQ_LIM}"} without funnel_default

ChangeService.suggest_funnel_var_name
req: R-PUX4-005, R-PUX4-012
in: ChangeService self; int index
out: str suggested_name
func: sanitizes entry.symbol through _sanitize_raw_token BEFORE stripping non-[A-Z0-9] to underscores so terminal escapes never pollute the name; falls back to f"PATCH_{entry.address:X}" when empty; clips base to 32 - len(suffix) when appending _2, _3, ... to avoid collisions against all other entries' funnel_var bindings
module: s19_app/tui/services/change_service.py
examples: (T-PUX4-005a) symbol="\x1b[31mBoost-Max.Lim" -> "BOOST_MAX_LIM"; collision -> "BOOST_MAX_LIM_2" (<= 32 chars)

ChangeService.evaluate_funnel_contract
req: R-PUX4-003, R-PUX4-005, R-PUX4-006, R-PUX4-012
in: ChangeService self; int index; str var_name; str mode; dict? a2l_context = None; int request_seq = 0
out: FunnelContractPreview preview
func: pure Textual-free O(1) contract evaluator returning ok, request_seq, var_name, mode, default_value, emit_preview_line, default_preview_line, symbol_caution, all_defaults, and 4 guards (name_ok, unique_ok, quota_ok, roundtrip_ok) with concise reasons: refuses fail-closed when entry.funnel_unresolved is True (never previews "00"!); checks FUNNEL_NAME_RE.fullmatch(var_name); checks no other entry binds var_name; checks unique bound count excluding index + 1 <= 32 (self-rebind never double-counts!); derives default (canonical uppercase hex <= 256 chars i.e. <= 85 B for hex; for text requires value_mode=="text", strict UTF-8 decode + lossless document.encoding round-trip, and is_safe_funnel_value, adding non-blocking symbol_caution when entry.symbol is set); builds a SINGLE-ENTRY candidate ChangeDocument, serializes it, substitutes (var_name, default_value) via substitute_funnel, verifies missing == [], parses strictly via parse_change_document(..., preserve_funnel=False, a2l_context=a2l_context) confirming zero errors and exact byte/address match, and runs validate_patch_document_against_a2l on that single-entry candidate when a2l_context is provided
module: s19_app/tui/services/change_service.py
examples: (T-PUX4-005b) valid var "BOOST" in hex mode on 2-byte entry -> all 4 guards True, default="DE AD"; unresolved bare entry -> ok=False refusing fabricated 00
examples: (T-PUX4-006a) text mode on bytes (0xFF, 0xFE), quote '"', whitespace "  ", or value_mode="codes" -> roundtrip_ok=False with explicit reason

ChangeService.bind_funnel_var
req: R-PUX4-003, R-PUX4-005, R-PUX4-006, R-PUX4-007
in: ChangeService self; int index; str var_name; str mode; dict? a2l_context = None; tuple[int, str]? expected = None
out: ChangeActionResult result
func: verifies index bounds and optional stale-entry (address, entry_type) match; validates via evaluate_funnel_contract; refuses fail-closed without mutating document or history if any guard fails or entry.funnel_unresolved is True; snapshots via _push_history(); replaces entries[index] with bound ChangeEntry (hex keeps entry_type="bytes" and symbol; text sets entry_type="string", value=default_text, symbol=None); refreshes CHG-FUNNEL-* issues, resets _applied_addresses and active check run, returns ok=True
module: s19_app/tui/services/change_service.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX4-007a) bind_funnel_var(0, "BOOST", "hex") -> ok=True, entries[0].funnel_var=="BOOST", Undo stack depth +1; stale expected=(0x9999, "bytes") -> ok=False

ChangeService.unbind_funnel_var
req: R-PUX4-003, R-PUX4-007
in: ChangeService self; int index; tuple[int, str]? expected = None
out: ChangeActionResult result
func: verifies index bounds and optional stale-entry (address, entry_type); refuses if unbound or if entry.funnel_unresolved is True (never turning placeholder zeros concrete!); snapshots via _push_history(), clears funnel_var/funnel_mode to None keeping concrete encoded_bytes/value intact, refreshes CHG-FUNNEL-* issues, resets _applied_addresses and active check run, returns ok=True
module: s19_app/tui/services/change_service.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX4-007b) unbind_funnel_var(0) clears funnel_var back to None preserving concrete bytes and pushing 1 Undo snapshot

ChangeService.funnel_defaults
req: R-PUX4-007, R-PUX4-009
in: ChangeService self
out: tuple[tuple[str, str], ...] defaults
func: returns document-order (funnel_var, entry.funnel_default_value()) pairs for every resolved bound entry; companion missing_funnel_defaults() returns var names of any entry with funnel_unresolved=True
module: s19_app/tui/services/change_service.py
examples: (T-PUX4-009a) document with BOOST (hex "DE AD") and VIN (text "ABC") -> (("BOOST", "DE AD"), ("VIN", "ABC"))

ChangeService.validate_funnel_bindings
req: R-PUX4-008, R-PUX4-012
in: ChangeService self; dict? a2l_context = None
out: list[ValidationIssue] funnel_issues
func: validates all bound entries in self.document: flags funnel_unresolved (CHG-FUNNEL-DEFAULT-MISSING), invalid names/modes/unsafe values (CHG-FUNNEL-CONTRACT), duplicate funnel_var (CHG-FUNNEL-DUPLICATE), unique var count > 32 (CHG-FUNNEL-QUOTA), and when all bound entries are resolved runs strict substitute_funnel -> parse_change_document(..., preserve_funnel=False, a2l_context=a2l_context) round-trip check
module: s19_app/tui/services/change_service.py
examples: (T-PUX4-008a) valid bound document -> []; unresolved or duplicate var -> CHG-FUNNEL-* ERROR issue

ChangeService.validate
req: R-PUX4-008
in: ChangeService self; Sequence[tuple[int, int]]? ranges; dict? a2l_context = None
out: ChangeActionResult result
func: drops stale CHG-COLLISION and CHG-FUNNEL-* issues, recomputes collision_issues + validate_funnel_bindings(a2l_context=a2l_context), stamps containment via classify_containment, and returns accurate error/warning counts
module: s19_app/tui/services/change_service.py
examples: (T-PUX4-008b) validate(ranges, a2l_context=a2l) on valid symbol-linked Funnel doc -> ok=True, 0 errors

ChangeService.apply
req: R-PUX4-003, R-PUX4-008
in: ChangeService self; Optional[Dict[int, int]] mem_map; Optional[Sequence[Tuple[int, int]]] ranges; Optional[Sequence[dict]] mac_records; Optional[Sequence[dict]] a2l_tags; Optional[Callable] now_fn = None; Optional[str] variant_id = None; dict? a2l_context = None
out: ChangeActionResult result
func: recomputes CHG-FUNNEL-* issues via validate_funnel_bindings before applying (structurally blocking apply on any funnel_unresolved or faulted Funnel binding even if document.issues was previously cleared!) alongside existing collision and apply gates; also preserves hex-mode Funnel binding across equal-span byte edits (<= 85 B) in _stage_encoded and clears stale CHG-FUNNEL-* issues on remove/edit/unstage
module: s19_app/tui/services/change_service.py
examples: (T-PUX4-003g) clearing document.issues manually on an unresolved bare placeholder entry still blocks apply with zero writes to mem_map

ChangeService.load
req: R-PUX4-003
in: ChangeService self; str path_text; Path base_dir; dict? a2l_context = None
out: ChangeActionResult result
func: passes preserve_funnel=True to read_change_document and reconciles CHG-FUNNEL-* issues so Patch Editor loads preserve both metadata-bound and bare CDFX ${VAR} entries without dropping them as CHG-BYTES-SYNTAX
module: s19_app/tui/services/change_service.py
examples: (T-PUX4-003d) service.load("cdfx_funnel.json", base_dir) preserves entry with funnel_var="TRQ_LIM", funnel_unresolved=True, and CHG-FUNNEL-DEFAULT-MISSING

ChangeService.load_text
req: R-PUX4-003
in: ChangeService self; str text; dict? a2l_context = None; bool preserve_source_path = False
out: ChangeActionResult result
func: passes preserve_funnel=True to parse_change_document so Paste Import and live-seeded Edit JSON preserve Funnel bindings losslessly
module: s19_app/tui/services/change_service.py
examples: (T-PUX4-003e) service.load_text(serialized_funnel_json, preserve_source_path=True) preserves funnel_var/funnel_mode and source_path with 0 errors

ChangeService.edit_entry_json
req: R-PUX4-003, R-PUX4-007
in: ChangeService self; int index; str text; dict? a2l_context = None
out: ChangeActionResult result
func: passes preserve_funnel=True to parse_change_document, checks sibling duplicate funnel_var and >32 quota against the live document before committing, and refreshes CHG-FUNNEL-* issues after replacement
module: s19_app/tui/services/change_service.py
examples: (T-PUX4-003f) edit_entry_json(0, '{"type":"bytes","address":"0x1000","bytes":"${BOOST}","funnel_var":"BOOST","funnel_mode":"hex","funnel_default":"11 22"}') succeeds; duplicate var against entry 1 is refused

ChangeService.rows
req: R-PUX4-003, R-PUX4-007
in: ChangeService self; Sequence[tuple[int, int]]? ranges
out: list[ChangeEntryRow] rows
func: populates additive ChangeEntryRow fields funnel_var, funnel_mode, funnel_default (from entry.funnel_default_value()), funnel_unresolved; renders "${VAR} = <preview>" when bound and resolved or "${VAR} (no default)" when funnel_unresolved is True (never presenting fabricated zeros!) while leaving unbound rows untouched
module: s19_app/tui/services/change_service.py
examples: (T-PUX4-007c) bound entry rows()[0] carries funnel_var="BOOST", funnel_mode="hex", funnel_default="DE AD", and "${BOOST}" in value_text

FunnelPane.compose
req: R-PUX4-001
in: FunnelPane self
out: ComposeResult widgets
func: composes Variant C 3-step studio with ZERO Button widgets (using non-focusable _FunnelPill Static widgets, 1 OsClipboardInput #patch_funnel_var_input max_length=40, 1 DataTable #patch_funnel_entries_table, and pane-local BINDINGS f2=auto, f3=toggle_mode, f4=clear, f5=send_to_flow, escape=close): row 0 header bar (h=1); body horizontal split: left 40% (#patch_funnel_left: Step 1 h=1 + DataTable 1fr + empty Static); right 1fr (#patch_funnel_right: Step 2 h=1, Var input + Auto pill h=1, Hex/Text/Bind/Clear pills h=1, fixed-height 2-row overflow-hidden #patch_funnel_guards h=2, Step 3 + Send pill h=1, fixed-height 3-row overflow-hidden #patch_funnel_emit_preview h=3) — structurally 10 inner rows with max_scroll_y == 0 at 80x24 and 120x34 using built-in Textual CSS tokens only
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX4-001a) query(Button) inside #patch_funnel_pane returns []; max_scroll_y == 0 and max_scroll_x == 0 at 80x24 and 120x34 even with long symbol/reason and 85-byte entry

FunnelPane.set_entries
req: R-PUX4-001, R-PUX4-007, R-PUX4-012
in: FunnelPane self; Sequence[object] rows; bool force_sync_inputs = False
out: None
func: updates sanitized single-line #patch_funnel_header_text via _sanitize_raw_token, populates #patch_funnel_entries_table with literal Text cells (Index, clipped sanitized Target, ${VAR} or -), toggles empty state when 0 entries exist, preserves in-progress #patch_funnel_var_input edits unless selection changed or force_sync_inputs is True, and emits FunnelPreviewRequested with monotonic _preview_seq without recursive loops
module: s19_app/tui/screens_directionb/patch_editor/panel.py
modify: [Data: FunnelPane state] (replace)
examples: (T-PUX4-007d) binding BOOST on row 0 repaints #patch_funnel_entries_table Var cell to "${BOOST}" and updates header bound count to "1 bound"

FunnelPane.apply_contract_preview
req: R-PUX4-005, R-PUX4-006, R-PUX4-012
in: FunnelPane self; object preview
out: None
func: drops stale previews whose request_seq < self._preview_seq; renders sanitized clipped 2-line 4-guard summary into fixed-height #patch_funnel_guards (Name, Unique, Quota, Round-trip using ✓/✗ and literal Text via _sanitize_raw_token), updates mode pill active highlight, and paints clipped 3-line emit preview + Flow default + summary/caution into fixed-height #patch_funnel_emit_preview
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX4-005c) stale request_seq is dropped; failing name guard paints "✗ Name" with sanitized reason; valid contract paints all 4 ✓ checks and emitted JSON line

PatchEditorPanel.compose
req: R-PUX4-001
in: PatchEditorPanel self
out: ComposeResult widgets
func: injects FunnelPane(id="patch_funnel_pane") into #patch_sheet_switcher (after patch_raw_target_pane) and yields #patch_funnel_button ("Funnel", classes="patch-chip", compact=True, margin-right 0 with 1-col separation from #patch_whole_bytes_button) inside #patch_tabs immediately after #patch_whole_bytes_button (zero edits to layout.py, preserving all 4 tab-chip labels, _BUTTON_HOMES, and AT-076a)
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX4-001b) mounted panel at 80x24 and 120x34 -> #patch_funnel_button fits inside #patch_tabs with zero overflow or overlap

PatchEditorPanel.on_button_pressed
req: R-PUX4-001
in: PatchEditorPanel self; Button.Pressed event
out: None
func: intercepts #patch_funnel_button (event.stop() and return) and invokes action_toggle_funnel_studio(from_button=True)
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX4-001c) clicking #patch_funnel_button opens FunnelPane and updates label to "Back to Sheet" (or "Sheet" at 80x24)

PatchEditorPanel.action_toggle_funnel_studio
req: R-PUX4-001
in: PatchEditorPanel self; bool from_button = False
out: None
func: toggles _funnel_studio_open mutually exclusively with RawTargetPane (clearing RawTargetPane symbol context and _raw_target_override on open); updates switcher via _sync_raw_target_mode(), syncs Funnel entries and requests live preview on open, focuses #patch_funnel_var_input (or table when empty), and on close returns focus cleanly to #patch_sheet_body (or #patch_raw_addr_input on S19-only resume)
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX4-001d) Escape or Back to Sheet closes FunnelPane and returns focus cleanly to #patch_sheet_body; opening Whole Bytes closes FunnelPane

PatchEditorPanel._sync_raw_target_mode
req: R-PUX4-001
in: PatchEditorPanel self
out: None
func: respects _funnel_studio_open FIRST so mem_map/A2L/on_show/resize refreshes NEVER clobber an open FunnelPane: sets switcher.current = "patch_funnel_pane", constant border_title "FUNNEL CONTRACT", subtitle "F2 auto · F3 mode · F4 clear · F5 flow · esc sheet", and syncs both #patch_whole_bytes_button and #patch_funnel_button cleanly; action_toggle_raw_target and _jump_to_selected_ledger_entry clear _funnel_studio_open=False
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX4-001f) triggering set_image_mem_map or A2L swap while FunnelPane is open keeps FunnelPane active and triggers live preview refresh

PatchEditorPanel.check_action
req: R-PUX4-001
in: PatchEditorPanel self; str action; tuple parameters
out: Optional[bool] allowed
func: enables Escape close action whenever _funnel_studio_open OR _raw_target_active() is True, returning False when both are closed so Escape propagates cleanly; action_close_raw_target_if_open closes FunnelPane first when open
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX4-001g) Escape closes FunnelPane when open and propagates when both FunnelPane and RawTargetPane are closed

PatchEditorPanel._sync_funnel_button
req: R-PUX4-001, R-PUX4-007
in: PatchEditorPanel self
out: None
func: updates #patch_funnel_button label ("Funnel" / "Funnel (N)" / "Back to Sheet", or narrow "Fun" / "Fun(N)" / "Sheet") and -funnel-active class across refresh_entries, open/close, and _sync_responsive_chrome resize
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (T-PUX4-001e) 2 bound vars -> #patch_funnel_button displays "Funnel (2)" at 120x34 and "Fun(2)" at 80x24

FlowBuilderPanel.compose
req: R-PUX4-010, R-PUX4-011
in: FlowBuilderPanel self
out: ComposeResult widgets
func: adds FlowChip("Drop var", id="flow_funnel_remove") and FlowChip("Detect", id="flow_funnel_detect") inside #flow_funnel_editor immediately after #flow_funnel_add, with responsive narrow #flow_funnel_name CSS in DEFAULT_CSS so #flow_funnel_value keeps usable width at 80x24 with zero clipping and full keyboard focus-order compliance
module: s19_app/tui/flow_screens.py
examples: (T-PUX4-011a) opening Variables editor at 80x24 and 120x34 displays #flow_funnel_name, #flow_funnel_value, #flow_funnel_add, #flow_funnel_remove ("Drop var"), and #flow_funnel_detect with zero clipping

FlowBuilderPanel._add_funnel_entry
req: R-PUX4-009, R-PUX4-012
in: FlowBuilderPanel self
out: None
func: hardens manual Add var with FUNNEL_NAME_RE.fullmatch (rejecting trailing newline), is_safe_funnel_value (rejecting quotes, backslashes, nested ${...}, controls, whitespace-only, >256 chars), and FUNNEL_MAX_ENTRIES (32) quota check on new names; renders notices and funnel list via _sanitize_raw_token
module: s19_app/tui/flow_screens.py
modify: [Data: FlowBuilderPanel funnel table] (replace)
examples: (T-PUX4-012c) attempting manual Add var with value 'AA"},{"type":"bytes"' or >256 chars or 33rd unique var is refused with sanitized notice

FlowBuilderPanel.merge_funnel_vars
req: R-PUX4-009, R-PUX4-012
in: FlowBuilderPanel self; Sequence[tuple[str, str]] pairs; bool open_editor = True
out: tuple[int, int, str?] (added, updated, error)
func: validates ALL pairs BEFORE mutating (atomic, fail-closed): FUNNEL_NAME_RE.fullmatch, no duplicate names within pairs, is_safe_funnel_value, and total unique vars <= 32; updates existing names in place and appends new pairs; opens #flow_funnel_editor and #flow_funnel_list when open_editor=True; repaints list + Variables (N) via _sanitize_raw_token; marks dirty only when table changed; sets sanitized wiring notice naming added and updated variable names
module: s19_app/tui/flow_screens.py
modify: [Data: FlowBuilderPanel funnel table] (replace)
examples: (T-PUX4-009b) merge_funnel_vars([("BOOST", "DE AD"), ("VIN", "ABC")]) merges both, updates Variables (2), opens editor, marks dirty, and names BOOST and VIN in notice

FlowBuilderPanel._remove_funnel_entry
req: R-PUX4-011, R-PUX4-012
in: FlowBuilderPanel self
out: bool removed
func: reads #flow_funnel_name (stripped); refuses empty name or undeclared variable with sanitized wiring notice leaving self._funnel untouched; removes declared entry, clears inputs, refreshes #flow_funnel_list and Variables (N), marks dirty, and paints sanitized confirmation notice
module: s19_app/tui/flow_screens.py
modify: [Data: FlowBuilderPanel funnel table] (replace)
examples: (T-PUX4-011b) typing "BOOST" and pressing Drop var removes BOOST, decrements Variables (N), and marks Flow dirty

FlowBuilderPanel._detect_funnel_entries
req: R-PUX4-010, R-PUX4-012
in: FlowBuilderPanel self
out: tuple[int, tuple[str, ...]] (added_count, missing_default_names)
func: resolves active project via self._resolve_base() (honest notice when None); iterates PatchBlock and CheckBlock refs in self._blocks (max 64 unique canonical files); rejects NUL, absolute/drive/UNC paths, "..", trailing dot/space, intermediate or leaf symlinks/reparse points (os.lstat + _is_reparse_point per path component), opens with O_NOFOLLOW, verifies S_ISREG + (st_dev, st_ino) match against lstat (closing TOCTOU), reads at most 2 MiB + 1 bytes; catches OSError/UnicodeDecodeError/JSONDecodeError/RecursionError/ValueError/MemoryError per file; extracts ${VAR} matching FUNNEL_NAME_RE.fullmatch; pairs funnel_default ONLY from entry dicts matching funnel_var==var, mode, and wire placeholder passing is_safe_funnel_value (strict hex canonicalized for hex mode); treats conflicting cross-file defaults as missing/ambiguous rather than silently picking one; never overwrites already-declared vars; auto-adds unambiguous defaults up to FUNNEL_MAX_ENTRIES (32); prefills #flow_funnel_name with first missing/conflicting var; caps listed names to 5 (+N more) in sanitized notice and appends honest note when CheckBlock placeholders were found
module: s19_app/tui/flow_screens.py
modify: [Data: FlowBuilderPanel funnel table] (append)
examples: (T-PUX4-010a) Detect on Flow referencing Patch JSON with ${BOOST} (funnel_default="DE AD") and ${EXTRA} (no default) auto-adds BOOST="DE AD", preserves pre-existing vars, prefills #flow_funnel_name="EXTRA", and reports missing default
examples: (T-PUX4-012a) Detect skips "../escape.json", intermediate/leaf symlinks, >2 MiB files, and deeply nested JSON fail-closed with sanitized warning notice

PatchMixin.on_patch_editor_panel_action_requested
req: R-PUX4-008
in: PatchMixin self; PatchEditorPanel.ActionRequested event
out: None
func: passes a2l_context=self.current_a2l_data to ChangeService.validate(loaded_ranges, a2l_context=...) on validate_doc (Alt+V) and to ChangeService.apply(..., a2l_context=...) on apply_doc so symbol-linked Funnel docs validate and apply consistently across every trigger
module: s19_app/tui/app/patch.py
examples: (T-PUX4-008d) Alt+V on valid symbol-linked Funnel doc with A2L loaded succeeds with 0 errors instead of false CHG-SYMBOL-UNRESOLVED

PatchMixin._apply_changeset_json_edit
req: R-PUX4-003
in: PatchMixin self; str edited
out: None
func: passes preserve_funnel=True to pre-validation parse_change_document(edited, a2l_context=self.current_a2l_data, preserve_funnel=True) before calling service.load_text so live-seeded Edit JSON preserves Funnel-bound and bare placeholder entries cleanly
module: s19_app/tui/app/patch.py
examples: (T-PUX4-003h) confirming live-seeded Edit JSON on a Funnel-bound document preserves all bindings and source_path with 0 errors

PatchMixin.on_patch_editor_panel_funnel_preview_requested
req: R-PUX4-005, R-PUX4-006
in: PatchMixin self; PatchEditorPanel.FunnelPreviewRequested event
out: None
func: invokes ChangeService.evaluate_funnel_contract(event.index, event.var_name, event.mode, a2l_context=self.current_a2l_data, request_seq=event.request_seq) (or suggest_funnel_var_name on auto request) and pushes sanitized preview back to FunnelPane.apply_contract_preview
module: s19_app/tui/app/patch.py
examples: (T-PUX4-005d) typing var name or toggling Hex/Text posts FunnelPreviewRequested and updates FunnelPane guards and emit preview live

PatchMixin.on_patch_editor_panel_funnel_bind_requested
req: R-PUX4-007
in: PatchMixin self; PatchEditorPanel.FunnelBindRequested event
out: None
func: refuses when busy; calls ChangeService.bind_funnel_var(event.index, event.var_name, event.mode, a2l_context=self.current_a2l_data, expected=(event.address, event.entry_type)); on refusal sets sanitized status and refreshes guard preview without mutating document; on success calls _refresh_patch_history_view() (updating Staging Sheet, Patch script ledger, Live JSON, FunnelPane, and resetting JSON verdict to unvalidated) and sets sanitized status
module: s19_app/tui/app/patch.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX4-007e) valid bind updates Live JSON to "${BOOST}", refreshes ledger/FunnelPane, resets JSON verdict, and supports Ctrl+Z restore

PatchMixin.on_patch_editor_panel_funnel_unbind_requested
req: R-PUX4-007
in: PatchMixin self; PatchEditorPanel.FunnelUnbindRequested event
out: None
func: refuses when busy; calls ChangeService.unbind_funnel_var(event.index, expected=(event.address, event.entry_type)); on success calls _refresh_patch_history_view() so Live JSON returns to concrete bytes/value and FunnelPane updates cleanly
module: s19_app/tui/app/patch.py
modify: [Data: active ChangeDocument] (replace); [Data: undo/redo history stacks] (append)
examples: (T-PUX4-007f) Clear unbinds entry, restores concrete JSON, pushes Undo snapshot

PatchMixin.on_patch_editor_panel_funnel_send_to_flow_requested
req: R-PUX4-009, R-PUX4-012
in: PatchMixin self; PatchEditorPanel.FunnelSendToFlowRequested event
out: None
func: refuses when busy; validates via ChangeService.validate_funnel_bindings(a2l_context=self.current_a2l_data) and checks ChangeService.funnel_defaults() (refusing with sanitized status and staying on Patch Editor when 0 bound vars or any Funnel error exists); queries #flow_panel safely (handling NoMatches cleanly) and calls FlowBuilderPanel.merge_funnel_vars(defaults, open_editor=True); if merge refuses (e.g. >32 quota) stays on Patch Editor with sanitized status; otherwise switches to Flow Builder via action_show_screen("flow") and sets sanitized summary status
module: s19_app/tui/app/patch.py
modify: [Data: FlowBuilderPanel funnel table] (replace)
examples: (T-PUX4-009c, root on_patch_editor_panel_funnel_send_to_flow_requested) Send to Flow Builder with 2 bound vars merges defaults into #flow_panel, opens variable editor, switches active screen to "flow"

PatchMixin.on_patch_editor_panel_validate_refresh_json_requested
req: R-PUX4-008
in: PatchMixin self; PatchEditorPanel.ValidateRefreshJsonRequested event
out: None
func: passes a2l_context=self.current_a2l_data to ChangeService.validate(loaded_ranges, a2l_context=...) so Validate & Refresh verifies Funnel round-trip, uniqueness, quota, and missing-default rules alongside collisions and containment, updating Live JSON, verdict, and issues
module: s19_app/tui/app/patch.py
examples: (T-PUX4-008c) Validate & Refresh on valid Funnel-bound doc -> green/caution verdict; on missing-default bare `${VAR}` doc -> red error verdict naming CHG-FUNNEL-DEFAULT-MISSING
