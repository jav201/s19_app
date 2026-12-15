# Rulings, increment 2

Independent E3 design and security review identified 10 `design-gap` findings (4 BLOCKER, 3 MAJOR, 3 MINOR), all ruled `fixed` and folded into `01-requirements.md` and `graph.md` before build.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` PatchEditorPanel._is_panel_active, action_pipeline_*, action_toggle_raw_target; `s19_app/tui/screens_directionb/patch_editor/actions.py` ActionsMixin.show_save_prompt |
| F-2 | E3 | BLOCKER | fixed | `01-requirements.md` R-PE-V2.24; `s19_app/tui/screens_directionb/patch_editor/actions.py` ActionsMixin._compose_doc_controls (`#patch_pipeline_hints` beside shipped button labels) |
| F-3 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` PatchEditorPanel.refresh_entries, note_staged, set_image_mem_map; `s19_app/tui/screens_directionb/patch_editor/actions.py` ActionsMixin.request_action |
| F-4 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` PatchEditorPanel.refresh_lifecycle_stepper, on_mount; `s19_app/tui/styles.tcss` |
| F-5 | E3 | MAJOR | fixed | `s19_app/tui/app/navigation.py` NavigationMixin._note_focus_landing, NavigationMixin._rehome_placeholder_focus_after_load |
| F-6 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` PatchEditorPanel.primary_focus_target, action_toggle_raw_target, _sync_raw_target_mode |
| F-7 | E3 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/actions.py` ActionsMixin._confirm_saveback, show_save_prompt, hide_save_prompt |
| F-8 | E3 | MINOR | fixed | `graph.md` preamble; `s19_app/tui/styles.tcss` |
| F-9 | E3 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` PatchEditorPanel class defaults, _lifecycle_stage |
| F-10 | E3 | MINOR | fixed | `01-requirements.md` R-PE-V2.28; `s19_app/tui/screens_directionb/patch_editor/panel.py` PatchEditorPanel.refresh_lifecycle_stepper (`WT_NARROW_GLYPHS` done/active/future glyphs) |
