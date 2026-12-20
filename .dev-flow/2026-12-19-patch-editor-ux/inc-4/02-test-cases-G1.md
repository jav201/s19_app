# Test cases, Patch Editor UX and Funnel, increment 4, group G1

Every case below executes against the real application under Textual Pilot, the real change document reader/writer, the real change service, and the real flow execution engine over generated synthetic A2L, S19, and project fixtures. Expected bytes, serialized JSON, and flow execution outputs are computed from standard encoders and the real serializer rather than hard-coded stubs.

## Funnel studio entry point, 80x24 and 120x34 fit, keyboard bindings, and mutual exclusion

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-001/1 | `T-PUX4-001a`, `T-PUX4-001b`, `T-PUX4-001c`, `T-PUX4-001e`: at `80x24` and `120x34` (plus live resize `120x34 -> 80x24 -> 120x34`), `#patch_funnel_button` fits inside `#patch_tabs` immediately after `#patch_whole_bytes_button` with zero overflow or overlap, switches into `#patch_funnel_pane` with border title `FUNNEL CONTRACT`, mounts zero `Button` widgets inside `#patch_funnel_pane`, and keeps `max_scroll_y == 0` and `max_scroll_x == 0` with fixed-height guards (`2`) and emit preview (`3`) even with a >96-char symbol, long error reason, and an 85-byte entry | test_pux4_001_funnel_button_and_studio_layout_fit_80x24_and_120x34 | full |
| R-PUX4-001/2 | `T-PUX4-001d`, `T-PUX4-001f`, `T-PUX4-001g`: opening `FunnelPane` closes `RawTargetPane` (clearing its symbol context) and vice versa, image/A2L refresh does not clobber an open `FunnelPane`, pane-local keyboard bindings (`F2` Auto, `F3` Mode, `Enter` Bind, `F4` Clear, `F5` Send, `Escape` Back) operate end to end, and `Escape` closes `FunnelPane` returning focus to `#patch_sheet_body` after which `check_action` disables panel Escape so `Escape` propagates | test_pux4_001_mutual_exclusion_refresh_survival_and_keyboard_bindings | full |

## ChangeEntry Funnel metadata, live derived defaults, and ASCII-safe serialization

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-002/1 | `T-PUX4-002a`, `T-PUX4-002d`: `ChangeEntry` accepts valid `hex` (with symbol) and `text` (without symbol) Funnel bindings, derives `funnel_default_value()` live from `encoded_bytes` or `value` (returning `None` for unbound or `funnel_unresolved=True` entries), and rejects orphan metadata, trailing-newline `funnel_var`, lowercase or overlong names, cross-field type/mode mismatches, symbol on `text` mode, `>85`-byte resolved hex entries, non-bool `funnel_unresolved`, and unsafe text defaults | test_pux4_002_entry_metadata_derived_default_and_construction_guards | full |
| R-PUX4-002/2 | `T-PUX4-002b`, `T-PUX4-002c`: `serialize_change_document` keeps unbound documents byte-identical, emits pure ASCII JSON (`ensure_ascii=True`) with `${VAR}` in `bytes` (preserving `symbol`) for `hex` mode and in `value` (omitting `symbol`) for `text` mode alongside `funnel_var`, `funnel_mode`, and live `funnel_default`, and omits `funnel_default` and fabricated `"00"` bytes on `funnel_unresolved=True` entries | test_pux4_002_serialize_hex_text_unbound_and_unresolved_ascii_safe | full |

## Lossless Funnel reload, live-seeded Edit JSON, duplicate refusal, and bare placeholder blocking

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-003/1 | `T-PUX4-003a`, `T-PUX4-003b`, `T-PUX4-003c`, `T-PUX4-003e`, `T-PUX4-003f`: `parse_change_document(..., preserve_funnel=True)`, `read_change_document(..., preserve_funnel=True)`, `ChangeService.load`, `ChangeService.load_text`, and `ChangeService.edit_entry_json` restore `hex` (symbol-linked) and `text` Funnel bindings losslessly with zero `CHG-BYTES-SYNTAX` errors, flag duplicate bindings with blocking `CHG-FUNNEL-DUPLICATE`, refuse sibling duplicate in `edit_entry_json`, and warn `CHG-FUNNEL-STALE-META` on concrete entries carrying stale `funnel_var` | test_pux4_003_roundtrip_parse_read_service_load_and_edit_entry_json | full |
| R-PUX4-003/2 | `T-PUX4-003h`: opening live-seeded `Edit JSON` (`ChangeSetJsonScreen`) on a Funnel-bound document with an active `source_path` and confirming restores every Funnel binding and `source_path` with zero errors and preserves `${VAR}` in Live JSON | test_pux4_003_pilot_live_seeded_edit_json_preserves_funnel_bindings | full |
| R-PUX4-003/3 | `T-PUX4-003d`, `T-PUX4-003g`: loading a bare CDFX `"bytes": "${TRQ_LIM}"` entry under `preserve_funnel=True` preserves it with `funnel_unresolved=True`, bounded span length, `funnel_default_value() is None`, `CHG-FUNNEL-DEFAULT-MISSING` error, `(no default)` row preview, and refuses `evaluate_funnel_contract`, `bind_funnel_var`, `unbind_funnel_var`, and `apply` (even after manually clearing `document.issues`) without fabricating `0x00` bytes | test_pux4_003_bare_cdfx_placeholder_preserved_unresolved_and_blocks_all_mutations | full |

## Strict Flow Execution semantics under preserve_funnel=False

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-004/1 | `T-PUX4-004a`: running real `run_flow` + `substitute_funnel` on a serialized Funnel-bound change document applies Flow's hex and text override values (never stale `funnel_default` metadata) cleanly, and leaves an unsubstituted string `"value": "${MISSING}"` placeholder intact as literal text with a named notice | test_pux4_004_flow_execution_applies_overrides_and_preserves_literal_string | full |
| R-PUX4-004/2 | `T-PUX4-004a`: strict `parse_change_document(..., preserve_funnel=False)` and `run_flow` with a missing hex variable refuse any surviving `"bytes": "${BOOST}"` placeholder with `CHG-BYTES-SYNTAX` even when `funnel_default` is present on the wire entry | test_pux4_004_strict_preserve_funnel_false_refuses_unsubstituted_bytes_even_with_default | full |

## Auto naming, live 4-guard single-entry verification, quota without self double-count, and stale preview drop

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-005/1 | `T-PUX4-005a`, `T-PUX4-005b`: `suggest_funnel_var_name` strips terminal escapes before normalization, falls back to `PATCH_<ADDR>`, and suffixes `_2`/`_3` clipped to `<= 32` chars; `evaluate_funnel_contract` enforces `fullmatch` name regex, uniqueness, 32-var quota without double-counting self-rebind, and `<= 85`-byte hex (`<= 256`-char) strict single-entry round-trip ceiling | test_pux4_005_auto_naming_sanitization_collision_and_four_guards | full |
| R-PUX4-005/2 | `T-PUX4-005c`, `T-PUX4-005d`: inside `FunnelPane` under Pilot, `Auto` populates a valid name with four `✓` checks and emitted JSON preview, typing an invalid name flips the Name guard to `✗`, and `apply_contract_preview` drops out-of-order previews whose `request_seq < pane._preview_seq` | test_pux4_005_pilot_live_guards_auto_pill_and_stale_request_seq_drop | full |

## Hex versus Text emit mode switching, symbol caution, and safety refusals

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-006/1 | `T-PUX4-006a`: `evaluate_funnel_contract` derives canonical uppercase hex in `hex` mode, derives UTF-8 plus document-codec verified text with a non-blocking symbol caution notice in `text` mode, and refuses `text` mode on non-UTF-8 bytes, codec-unencodable text, double quotes, backslashes, whitespace-only strings, nested `${OTHER}` tokens, and `value_mode="codes"` documents | test_pux4_006_text_mode_guards_utf8_codec_safety_and_codes_mode | full |
| R-PUX4-006/2 | `T-PUX4-006a`: toggling `Hex (bytes)` and `Text (value)` inside `FunnelPane` updates `#patch_funnel_emit_preview` and Flow default live, displays the symbol caution notice on symbol-bearing entries in `text` mode, and refuses `text` mode bind on binary `(0xFF, 0xFE)` entries without mutating the document | test_pux4_006_pilot_mode_switch_updates_preview_and_refuses_binary_text | full |

## Guarded bind/unbind commits, stale-entry refusal, hex byte-edit preservation, and Undo/Redo

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-007/1 | `T-PUX4-007a`, `T-PUX4-007b`, `T-PUX4-007c`: `bind_funnel_var` and `unbind_funnel_var` refuse invalid guards or mismatched `(address, entry_type)` without mutating document or Undo stack, commit valid bindings/removals with one Undo snapshot, preserve `hex`-mode binding with live updated derived default across equal-span `<= 85`-byte edits, expose `${VAR}` in `rows()`, and round-trip cleanly across `undo()` and `redo()` | test_pux4_007_service_guarded_bind_stale_refusal_hex_edit_preservation_and_undo | full |
| R-PUX4-007/2 | `T-PUX4-007d`, `T-PUX4-007e`, `T-PUX4-007f`: binding via `FunnelPane` updates Live JSON to `"${VAR}"`, renders `${VAR}` in Patch script ledger and `#patch_funnel_entries_table`, updates `#patch_funnel_button` to `Funnel (1)` / `Fun(1)`, resets `#patch_json_verdict` to unvalidated, Clear restores concrete bytes, and `Ctrl+Z` / `Ctrl+Y` restores prior binding states | test_pux4_007_pilot_bind_clear_live_json_ledger_badge_verdict_and_undo_redo | full |

## Validate & Refresh, Alt+V, and Apply integrity with A2L context and stale issue clearing

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-008/1 | `T-PUX4-008a`, `T-PUX4-008b`, `T-PUX4-008c`, `T-PUX4-008d`: on a valid symbol-linked Funnel-bound document with A2L and S19 loaded, both `Validate & Refresh` and `Alt+V` pass `a2l_context` and validate cleanly with zero errors, and `Apply` writes the concrete default bytes cleanly into `mem_map` | test_pux4_008_pilot_validate_refresh_and_alt_v_with_a2l_context | full |
| R-PUX4-008/2 | `T-PUX4-008a`, `T-PUX4-008c`: bare unresolved `${VAR}` and duplicate Funnel documents surface red error verdicts (`CHG-FUNNEL-DEFAULT-MISSING`, `CHG-FUNNEL-DUPLICATE`) and block `Apply` with zero memory writes, and deleting the offending entry clears stale `CHG-FUNNEL-*` findings on re-validation | test_pux4_008_faulted_and_unresolved_block_apply_and_clear_on_removal | full |

## One-step Send to Flow Builder sync, atomic quota refusal, and manual Add var hardening

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-009/1 | `T-PUX4-009a`, `T-PUX4-009c`: `Send to Flow Builder` refuses cleanly without leaving Patch Editor on zero bound variables, on a faulted Funnel document, and atomically on `> 32` Flow variable quota overflow leaving the existing Flow variable table untouched | test_pux4_009_pilot_send_to_flow_refusals_stay_on_patch | full |
| R-PUX4-009/2 | `T-PUX4-009b`, `T-PUX4-009c`: `Send to Flow Builder` merges validated `(VAR, default)` pairs into `#flow_panel`, updates existing names in place while preserving unrelated Flow variables, opens `#flow_funnel_editor`, marks Flow dirty, names added and updated variables in `#flow_wiring_notice`, and switches to the Flow Builder screen; manual `#flow_funnel_add` enforces identical safe-value and 32-var quota guards | test_pux4_009_pilot_send_to_flow_merges_updates_opens_editor_and_hardens_manual_add | full |

## Flow Builder Detect placeholders, conflict refusal, CheckBlock note, and empty states

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-010/1 | `T-PUX4-010a`: Flow Builder `Detect` scans project Patch JSON files referenced by the Flow's blocks, auto-populates undeclared variables with unambiguous valid `funnel_default` values, preserves already-declared operator Flow values without overwriting them, and refuses to silently pick a value when two files declare conflicting defaults for the same variable | test_pux4_010_pilot_detect_autopopulates_preserves_existing_and_flags_conflicts | full |
| R-PUX4-010/2 | `T-PUX4-010a`: Flow Builder `Detect` on missing-default Patch and `CheckBlock` placeholders fabricates no dummy values, prefills `#flow_funnel_name` with the first missing variable, caps notice variable names cleanly, surfaces an honest note on `CheckBlock` runtime substitution, and reports clear notices when no project is active or zero placeholders exist | test_pux4_010_pilot_detect_missing_defaults_checkblock_note_and_empty_states | full |

## Flow Builder Drop var control, refusal paths, and responsive 80x24 / 120x34 focus order

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-011/1 | `T-PUX4-011b`: Flow Builder `Drop var` (`#flow_funnel_remove`, distinct from block Remove and free of Spanish stopwords) removes a named declared variable, decrements `Variables (N)`, refreshes `#flow_funnel_list`, marks Flow dirty, and refuses blank or unknown variable names with a clear notice leaving the table untouched | test_pux4_011_pilot_del_var_removes_declared_and_refuses_blank_or_unknown | full |
| R-PUX4-011/2 | `T-PUX4-011a`: at both `80x24` and `120x34`, `#flow_funnel_editor` displays `#flow_funnel_name`, `#flow_funnel_value`, `#flow_funnel_add`, `#flow_funnel_remove` (`Drop var`), and `#flow_funnel_detect` (`Detect`) with zero clipping or overlap, usable `#flow_funnel_value` width, and exact Flow Builder keyboard focus order | test_pux4_011_flow_funnel_editor_layout_and_focus_order_80x24_and_120x34 | full |

## Hostile security inputs, metadata forgery, JSON injection, sanitization, and Detect containment

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PUX4-012/1 | `T-PUX4-012b`, `T-PUX4-012c`: `is_safe_funnel_value`, `ChangeEntry`, `parse_change_document(..., preserve_funnel=True)`, and `FlowBuilderPanel.merge_funnel_vars` reject forged/non-string/mismatched `funnel_*` metadata, JSON-breaking quotes and backslashes, nested `${OTHER}` placeholders, `>256`-char and whitespace-only values, and trailing-newline variable names fail-closed | test_pux4_012_forged_metadata_json_injection_and_trailing_newline_rejected | full |
| R-PUX4-012/2 | `T-PUX4-012a`, `T-PUX4-012c`: hostile ANSI CSI, C1 OSC/DCS, bidi, zero-width, line-separator, Unicode tag, and Rich markup payloads in A2L symbols, variable inputs, Funnel previews, Flow variable lists, and wiring notices are stripped in linear time and rendered literally on single-line widgets without crashes | test_pux4_012_pilot_ansi_c1_bidi_markup_sanitized_in_funnel_and_flow | full |
| R-PUX4-012/3 | `T-PUX4-012a`: Flow Builder `Detect` blocks `..` path traversal, leaf symlinks, intermediate directory symlinks, `> 2 MiB` oversized JSON files, and deeply nested JSON (`RecursionError`) fail-closed without leaking external variables or crashing while still detecting valid in-project placeholders | test_pux4_012_pilot_detect_blocks_symlinks_traversal_oversize_and_deep_json | full |
| R-PUX4-003/4 | `T-PUX4-003c`: non-int or boolean `tag_address`/`tag_length` inside `a2l_context` emits `CHG-SYMBOL-VALUE` without raising; prior symbol-fault `CHG-FUNNEL-CONTRACT` is retained across `a2l_context=None` mutations; concrete orphan `funnel_mode`/`funnel_default` emits `CHG-FUNNEL-STALE-META` and clears on edit | test_pux4_e5_f17_f18_symbol_drift_retention_non_int_tag_and_stale_meta | full |
| R-PUX4-003/5 | `T-PUX4-003i`: `ChangeDocument.concrete_entries()` excludes `funnel_unresolved` placeholders, `ChangeService.rows()` exposes empty `encoded_bytes=()` for bare placeholders while allowing positional delete, `validate_funnel_bindings` probes bound entries without breaking unrelated literal `${OTHER}` strings, and text-mode bind reports omitted symbol | test_pux4_e5_f19_f21_unbound_literal_string_and_unresolved_zero_projection | full |
| R-PUX4-001/4 | `T-PUX4-001b`, `T-PUX4-007d`: `FunnelPane.set_entries(force_sync_inputs=False)` prevents async `RowHighlighted` from clobbering in-progress `#patch_funnel_var_input` on row `> 0`, and `#patch_funnel_button` keeps 1-cell left gap from `#patch_whole_bytes_button` at `120x34` | test_pux4_e5_f20_f24_row_gt0_draft_preservation_and_wide_button_margin | full |
| R-PUX4-010/3 | `T-PUX4-010a`: Flow `Detect` emits the `CheckBlock` notice on shared Patch/Check file refs, refuses silent auto-add on mixed defaulted plus bare occurrences, preserves non-empty operator input, and caps total attempted refs with an explicit notice | test_pux4_e5_f23_detect_shared_checkblock_mixed_bare_preserve_input_and_caps | full |
