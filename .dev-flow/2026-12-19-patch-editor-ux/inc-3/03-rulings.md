# Rulings, increment 3

E3 builder: gemini-pro

Conductor: gemini-pro

E3 reviewer: design-security-gemini (gemini-pro)

E3 reviewer: design-security-claude (claude-sonnet-4)

E5 builder: gemini-pro

E5 reviewer: code-security-gemini (gemini-pro)

E5 reviewer: code-security-claude (claude-sonnet-4)

All E3 design and security findings from both independent reviewers (conductor-family `gemini-pro` inspecting live codebase invariants and cross-family `claude-sonnet-4` reviewing the specification and inline code excerpts) were synthesized, deduplicated into `F-1`..`F-10`, and resolved directly in `01-requirements.md` and `graph.md` before writing any source code. The 4-source-file budget (`patch_raw_packer.py`, `layout.py`, `panel.py`, `app/patch.py`) is strictly preserved. Two intentional test-contract updates in existing test files (`OS_CLIPBOARD_BOXES = 73` in `tests/test_b103_clipboard_core.py` for `#patch_raw_offset_input`, and `PUX3_TAB_STOPS = ("patch_whole_bytes_button",)` in `tests/test_b103_inc8b_at.py` for `#patch_whole_bytes_button`) will be applied alongside `inc-3` tests (tests are not capped by the 4-source-file budget).

At E5, both independent reviewers (`code-security-gemini` on `gemini-pro` with live Pilot probes and `code-security-claude` on `claude-sonnet-4`) reported 0 BLOCKERs; their findings deduplicate to 5 MAJOR (`F-11`..`F-15`) and 4 MINOR (`F-16`..`F-19`). All 5 MAJOR findings (Escape pass-through via `check_action`, stale symbol inputs cleared on A2L unload, no-image final-gap self-collision, red verdict after empty submit, detached fallback with A2L loaded and no symbol selected) plus the bundled MINOR hardening in `F-16` were fixed test-first (RED observed on 7 tests before source edits). Three scope-bounded MINOR findings (`F-17`..`F-19`) are deferred to backlog; `F-19` names `entries.py` and `document.py`, which are outside the 4-source-file budget.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/layout.py` RawTargetPane.SymbolTypeOverSubmitted and `s19_app/tui/screens_directionb/patch_editor/panel.py` on_raw_target_pane_symbol_type_over_submitted eliminating Textual MRO double-dispatch |
| F-2 | E3 | BLOCKER | fixed | `s19_app/tui/patch_raw_packer.py` pack_typeover and `s19_app/tui/app/patch.py` on_patch_editor_panel_whole_bytes_stage_requested live stage-time overlay merge, address-form no-image sub-slices (preventing CHG-SYMBOL-VALUE), and fail-closed partial-overlap detection |
| F-3 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/layout.py` RawTargetPane.compose and _refresh_preview keeping detached mode <= 9 rows and Symbol Type-Over mode exactly 10 inner rows with compact <= 74-col pills at 80x24 (max_scroll_y == 0) |
| F-4 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/layout.py` #patch_raw_offset_input (OsClipboardInput) and `s19_app/tui/screens_directionb/patch_editor/panel.py` #patch_whole_bytes_button with planned test updates for OS_CLIPBOARD_BOXES and n1_tab_order |
| F-5 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` _sync_raw_target_symbol_context called from refresh_entries, refresh_sheet_document, and set_image_mem_map plus clear on A2L swap/unload |
| F-6 | E3 | MAJOR | fixed | `s19_app/tui/patch_raw_packer.py` pack_typeover and `s19_app/tui/screens_directionb/patch_editor/layout.py` load_symbol_context preserving raw canonical symbol in data fields while sanitizing display-only strings and keeping border titles constant |
| F-7 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/layout.py` RawTargetPane.load_entry clearing _symbol_ctx and posting RawTargetModeChanged before detached reload |
| F-8 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` _prefill_raw_target_from_selection, `s19_app/tui/patch_raw_packer.py` resolve_typeover_layout, and `s19_app/tui/app/patch.py` on_patch_editor_panel_whole_bytes_stage_requested enforcing MEASUREMENT, bit_mask, refusal, ASCII char_type, and >256 B gates |
| F-9 | E3 | MAJOR | fixed | `s19_app/tui/patch_raw_packer.py` pack_typeover, parse_raw_offset, format_five_bases, build_byte_map, and _sanitize_raw_token pinning strict int/bool/ascii/utf contracts, hex offsets, no-op refusal, linear ECMA-48/bidi/line-sep/tag sanitizer, and hostile firmware-byte scrubbing |
| F-10 | E3 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/layout.py` and `s19_app/tui/screens_directionb/patch_editor/panel.py` #patch_raw_offset_input Enter/Changed handling, call_after_refresh focus, resize pill/button re-sync, Escape active guard, and StagingSheet subtitle invariant |
| F-11 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` check_action returning False for close_raw_target_if_open while Whole Bytes is closed so Escape propagates to higher handlers |
| F-12 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/layout.py` clear_symbol_context clearing stale address, payload, and offset inputs on symbol exit so A2L unload never reinterprets ASCII text as raw hex |
| F-13 | E5 | MAJOR | fixed | `s19_app/tui/patch_raw_packer.py` pack_typeover and `s19_app/tui/app/patch.py` on_patch_editor_panel_whole_bytes_stage_requested keeping no-image final-gap completion as an address-form slice instead of self-colliding full span |
| F-14 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/layout.py` _submit_attempted flag painting a red error verdict after Enter on an empty payload, plus strengthened R-PUX3-008/2 verdict assertions |
| F-15 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` action_toggle_raw_target falling back to detached Raw Target Packer when an A2L is loaded but no symbol row is selected |
| F-16 | E5 | MINOR | fixed | `s19_app/tui/patch_raw_packer.py` Unicode Cc/Cf/Cs/Zl/Zp scrubbing and refusal, multi-token bitstring byte alignment, Payload-exceeds prefix match replacing cap substring, left window ellipsis; `s19_app/tui/screens_directionb/patch_editor/layout.py` five-base int budget reallocation; `s19_app/tui/app/patch.py` single shared sanitizer, unknown-symbol refusal echo, written_bytes type guard, and post-refresh payload clear |
| F-17 | E5 | MINOR | deferred | `s19_app/tui/app/patch.py` preview base from panel mem_map versus stage base from _strip_source_map can diverge across dual-image fixtures; stage path is authoritative and re-validates, expected-base hash handshake deferred |
| F-18 | E5 | MINOR | deferred | `s19_app/tui/patch_raw_packer.py` int mode on multi-element blocks writes minimal width rather than element width, and existing_ranges carries no symbol so preview may show ready where app refuses an exact symbol-linked span |
| F-19 | E5 | MINOR | deferred | `s19_app/tui/screens_directionb/patch_editor/entries.py` ledger Enter calls _sync_raw_target_mode before load_entry causing a one-frame title flash (outside the 4-file budget), plus pre-existing `s19_app/tui/screens_directionb/patch_editor/document.py` sanitizer lacking the 4096-char cap and Cf scrubbing |
