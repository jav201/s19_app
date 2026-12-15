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
