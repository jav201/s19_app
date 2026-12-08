# INC 6 — E3 Design Review Rulings (`c08ae210`)

All E3 findings folded before E4 coding:
1. **BLOCKER 3 (`TC-706`/`TC-703`/`TC-B97-31`/`TC-028`):**
   - Keep `titled_header(...)` untouched as `#screen_patch`'s first child (`child_ids == [None, "window_help_patch", "open_folder_patch"]`).
   - Mount `#patch_import_cdfx_button` inside a 1-row sibling `Horizontal(Button("Import CDFX", id="patch_import_cdfx_button", compact=True), id="patch_cdfx_bar")` between `titled_header` and `PatchEditorPanel()`.
   - Update `tests/test_tui_directionb.py:6466` (`TC-028`) allowlist to permit `Button`, `Horizontal`, `CdfxImportPanel` inside `_compose_screen_patch`.
   - Register `"Import CDFX — open the CDFX calibration importer."` in `s19_app/tui/window_help.py` (`WINDOW_HELP_SECTIONS["patch"]`) + `_SESSION_SNAPSHOT_NAMES` in `project_load.py` via dedicated 2-file **Inc 6b** so every increment stays strictly `<= 4` source files.
2. **BLOCKER 5 (C2 Visual Preview fields):**
   - Use ONLY verified `CdfxImportItem` fields (`values_preview`, `values_raw`, `axis_x`, `axis_y`, `warnings`, `flags`, `history`, `status`, `address`, `byte_length`, `encoded_bytes`, `a2l_unit`, `cdfx_unit`, `block_reason`, `a2l_present`, `can_stamp_symbol`, `line_no`); never read `lower_limit`, `upper_limit`, or `value_rows`.
   - Map `BOOLEAN` into `VALUE` filter chip (and show `BOOLEAN`, `COM_AXIS`, `UNSUPPORTED` under `ALL`).
3. **MAJOR 1 (Exact Target APIs):**
   - Patch target: `serialize_change_document(doc).decode("utf-8")` → `self._change_service.load_text(payload, a2l_context=self.current_a2l_data)` → `_hide_replaced_document_controls` / `_report_change_result` / `mark_pasted()` / `_patch_editor_load_tail`.
   - Check target: `deps.write_change_document(doc, self.base_dir, f"{stem}.chk.json", dest_dir=self._check_home())` → `_prefill_check_editor()` → `CheckEditorPanel.load_spec(items, filename)` → `_prefill_patch_change_files()` / `_prefill_diff_check_files()`.
   - Watchlist target: `self._set_a2l_filter_field("name")` → `self.a2l_tags_filter_text = joined` + `#a2l_tags_filter_input.value = joined` → `self._refresh_a2l_filtered_tags(preserve_anchor=False)`.
4. **MAJOR 4 & MINORS 2–5:**
   - Do not overwrite `self._cdfx_last_plan` or clear prior valid plan on refusal (`R-CDFX.21`).
   - Route copy through `self.copy_to_clipboard(event.text)`; log reports with `_log_report_event(..., ok=...)`.
   - Use explicit Calm Dark hex tokens (`border-title-color: #91abec`) in `DEFAULT_CSS`, `Text(...)` border titles, `safe_text`, `OsClipboardInput` only, and `action_show_screen("patch")` before `_set_patch_cdfx_mode(True)`.
