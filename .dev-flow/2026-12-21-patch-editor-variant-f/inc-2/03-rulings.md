# Rulings, Variant F increment 2

E3 builder: gemini-pro

Conductor: gemini-pro

E3 reviewer: design-security-gemini (gemini-pro)

E3 reviewer: design-security-claude (claude-sonnet)

R-PF2-001 supersedes R-BD.5b fixed 13-row cap on `#patch_inspector.-expanded` per operator prototype verdict (`Decision: F`); line 5524 of `styles.tcss` stays untouched (`R-BD.8` append-only law), while higher-specificity Variant F drawer/overlay rules expand non-script tabs to full workspace height and `tests/test_batch_d_inc2_hardening.py::test_r_bd_5` is reconciled in E4.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-004 dropped `-compact-tray` to preserve 6-row default `Patch script` ledger across `80x24`..`220x60` (`test_tc_b97_02`) |
| F-2 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-001 explicit Before/After `R-BD.5b` supersession carrier and `test_r_bd_5` reconciliation in E4 |
| F-3 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-002 and `inc-2/interfaces.md` fractional `52fr`/`48fr` (`56fr`/`44fr`) widths eliminating 1-cell `margin-left: 1` overflow |
| F-4 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-007 and `inc-2/interfaces.md` `#patch_execute_buttons { width: auto }` + `#patch_scope_line { width: 1fr; text-overflow: ellipsis }` |
| F-5 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-002/005/007 and `inc-2/interfaces.md` `_drawer_compact` gating Whole Bytes, Funnel, JSON labels, and removing inline `#patch_funnel_button` margin |
| F-6 | E3 | BLOCKER | fixed | `inc-2/interfaces.md` full-specificity `#patch_editor_panel #patch_doc_entry_inputs .pe-row` and `.-drawer-open.-drawer-wide #patch_inspector.-expanded` selectors |
| F-7 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-003/005 and `inc-2/graph.md` overlay-first Escape priority, S19-only auto-RawTarget preservation, and closing overlay before opening Funnel/Whole Bytes |
| F-8 | E3 | BLOCKER | fixed | `inc-2/interfaces.md` and `inc-2/graph.md` `_InspectorPane.on_resize` deterministic BeforeAfterCard repaint, shared `patch_layout` reuse, and ledger-width protection in `_apply_layout` |
| F-9 | E3 | MAJOR | fixed | `inc-2/01-requirements.md` R-PF2-005/008 and `inc-2/interfaces.md` `<VIEW>` before `<sym>`, dynamic symbol budget `<= 40`, `_scrub_breadcrumb_symbol` with filler/Mn filter, and `bool`/negative address guard |
| F-10 | E3 | MAJOR | fixed | `inc-2/01-requirements.md` R-PF2-001/006 and `inc-2/interfaces.md` `#patch_workspace_split` `min-height: 18` (`0` in overlay) and verified `80x24` row budget (`12 >= 10` rows) |
| F-11 | E3 | MAJOR | fixed | `inc-2/interfaces.md` and `inc-2/graph.md` `@on(events.Click, "#patch_drawer_breadcrumb")`, single focus rehome out of hidden sheet, and `_funnel_studio_open` guard in `_focus_sheet_body_or_panel` |
| F-12 | E3 | MAJOR | fixed | `inc-2/interfaces.md` and `inc-2/graph.md` C-7 pure `_viewport_size()`, class defaults on `PatchEditorPanel`, dropped unnecessary compose hooks, and synced Slice/Graph |
| F-13 | E3 | MINOR | fixed | `inc-2/01-requirements.md` R-PF2-007 and `inc-2/interfaces.md` Paste-collapsed default, `#patch_json_view { min-height: 3 }`, `:focus-within { border: heavy $accent-calm }`, and `#patch_editor_panel` CSS scoping |
