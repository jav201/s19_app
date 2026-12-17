# Rulings, increment 3

Independent E3 design and security review identified 8 `design-gap` findings (4 BLOCKER, 3 MAJOR, 1 MINOR), all ruled `fixed` and folded into `01-requirements.md` and `graph.md` before build.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` PatchEditorPanel.refresh_entries, on_show, _focus_raw_addr_if_on_panel, set_image_mem_map, primary_focus_target |
| F-2 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/layout.py` RawTargetPane.on_input_submitted (`RawTargetSubmitted` explicit named attrs); `s19_app/tui/screens_directionb/patch_editor/entries.py` EntriesMixin.on_raw_target_pane_raw_target_submitted (`edit_entry` on existing address) |
| F-3 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` PatchEditorPanel._raw_target_active (`_raw_target_manual` + `definitions_source` check), action_toggle_raw_target, _on_a2l_parameter_picker_view_changed |
| F-4 | E3 | BLOCKER | fixed | `graph.md` preamble; `tests/test_patch_v2_workbench.py` (`test_r_pe_v2_23`, `test_r_pe_v2_24`, `test_r_pe_v2_27` named supersession to `#patch_raw_addr_input`) |
| F-5 | E3 | MAJOR | fixed | `s19_app/tui/patch_raw_packer.py` parse_raw_address, pack_raw_target (`0x1_0000_0000` span overflow, `f32` `OverflowError` and non-finite `0x`, `.isascii()`, canonical `0x` addr, `utf8` control chars and `DEFAULT_RAW_MAX_BYTES = 256`) |
| F-6 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/entries.py` EntriesMixin.on_data_table_row_selected; `s19_app/tui/screens_directionb/patch_editor/layout.py` RawTargetPane.load_entry (`focus` param, always visible pane) |
| F-7 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/layout.py` `RawTargetPane.DEFAULT_CSS` (Textual built-in theme tokens only, `Input:focus` for `--strict`, 1-row `Label("Address")`/`Label("Bytes")`, `75x10` fit); `LayoutMixin.compose` (`switcher.styles.height = "1fr"`) |
| F-8 | E3 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` class-level defaults (`_raw_focus_armed`, `_raw_target_manual`, `_had_a2l`), `"·"` border subtitle; `graph.md` 4-file architecture note |
| F-9 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` PatchEditorPanel._sync_raw_target_mode (rehomes focus cleanly whenever outgoing ContentSwitcher pane held focus) |
| F-10 | E5 | MAJOR | fixed | `.dev-flow/2026-12-15-calibration-multibyte-ux/inc-3/evidence/run_mutants.py` (`M-32` mutates `_raw_target_active` dead-sheet control; `M-33` mutates `_raw_addr_focus_target` switch-6 landing control) |
| F-11 | E5 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` PatchEditorPanel.set_image_mem_map, refresh_entries (clear `_raw_target_manual`/`_raw_target_override` on image unload); `01-requirements.md` R-PE-V2.32; `graph.md` |
| F-12 | E5 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/entries.py` EntriesMixin.on_raw_target_pane_raw_target_submitted (fail-closed warning when multiple rows share address), on_data_table_row_selected (>256 B cap warning); `01-requirements.md` R-PE-V2.34; `graph.md` |
| F-13 | E5 | MINOR | fixed | `tests/test_patch_four_base.py` (`test_r_pe_v2_30` unaligned/cross-boundary slices, `test_r_pe_v2_31` bad byte_order), `tests/test_patch_v2_workbench.py` (`test_r_pe_v2_32` 6-kind wrap + F-9 + F-11, `test_r_pe_v2_34` hostile markup UI + stale value clear + F-12, `test_r_pe_v2_35` labels + 2-row cross-boundary + `'p'` modal + `hide_save_prompt`); `01-requirements.md` Slice table; `panel.py` removed unused `switch_tab` param |
