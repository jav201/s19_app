# Rulings, Variant F increment 2

E3 builder: gemini-pro

E5 builder: gemini-pro

Conductor: gemini-pro

E3 reviewer: design-security-gemini (gemini-pro)

E3 reviewer: design-security-claude (claude-sonnet)

E5 reviewer: code-security-gemini (gemini-pro)

E5 reviewer: code-security-claude (claude-sonnet)

R-PF2-001 supersedes R-BD.5b fixed 13-row cap on `#patch_inspector.-expanded` per operator prototype verdict (`Decision: F`); line 5524 of `styles.tcss` stays untouched (`R-BD.8` append-only law), while higher-specificity Variant F drawer/overlay rules expand non-script tabs to full workspace height and `tests/test_batch_d_inc2_hardening.py::test_r_bd_5` is reconciled in E4/E5.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-004 dropped `-compact-tray` to preserve 6-row default `Patch script` ledger across `80x24`..`220x60` (`test_tc_b97_02`) |
| F-2 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-001 explicit Before/After `R-BD.5b` supersession carrier and `test_r_bd_5` reconciliation in E4 |
| F-3 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-002 and `inc-2/interfaces.md` fractional `56fr`/`44fr` (`58fr`/`42fr` wide) widths eliminating 1-cell `margin-left: 1` overflow |
| F-4 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-007 and `inc-2/interfaces.md` `#patch_execute_buttons { width: auto }` + `#patch_scope_line { width: 1fr; text-overflow: ellipsis }` |
| F-5 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-002/005/007 and `inc-2/interfaces.md` `_drawer_compact` gating Whole Bytes, Funnel, JSON labels, and removing inline `#patch_funnel_button` margin |
| F-6 | E3 | BLOCKER | fixed | `inc-2/interfaces.md` full-specificity `#patch_editor_panel.-compact-inputs #patch_doc_entry_inputs .pe-row` and `.-drawer-open.-drawer-wide #patch_inspector.-expanded` selectors |
| F-7 | E3 | BLOCKER | fixed | `inc-2/01-requirements.md` R-PF2-003/005 and `inc-2/graph.md` overlay-first Escape priority, S19-only auto-RawTarget preservation, and closing overlay before opening Funnel/Whole Bytes |
| F-8 | E3 | BLOCKER | fixed | `inc-2/interfaces.md` and `inc-2/graph.md` `_InspectorPane.on_resize` deterministic BeforeAfterCard repaint, shared `patch_layout` reuse, and ledger-width protection in `_apply_layout` |
| F-9 | E3 | MAJOR | fixed | `inc-2/01-requirements.md` R-PF2-005/008 and `inc-2/interfaces.md` `<VIEW>` before `<sym>`, dynamic symbol budget `<= 40`, `_scrub_breadcrumb_symbol` with filler/Mn filter, and `bool`/negative address guard |
| F-10 | E3 | MAJOR | fixed | `inc-2/01-requirements.md` R-PF2-001/006 and `inc-2/interfaces.md` `#patch_workspace_split` `min-height: 18` (`0` in overlay) and verified `80x24` row budget (`max_scroll_y == 0`) |
| F-11 | E3 | MAJOR | fixed | `inc-2/interfaces.md` and `inc-2/graph.md` `@on(events.Click, "#patch_drawer_breadcrumb")`, single focus rehome out of hidden sheet, and `_funnel_studio_open` guard in `_focus_sheet_body_or_panel` |
| F-12 | E3 | MAJOR | fixed | `inc-2/interfaces.md` and `inc-2/graph.md` C-7 pure `_viewport_size()`, class defaults on `PatchEditorPanel`, dropped unnecessary compose hooks, and synced Slice/Graph |
| F-13 | E3 | MINOR | fixed | `inc-2/01-requirements.md` R-PF2-007 and `inc-2/interfaces.md` Paste-collapsed default, `:focus-within { border: heavy $accent-calm }`, and `#patch_editor_panel` CSS scoping |
| F-14 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` `_sync_workbench_layout` and `_focus_active_tab_chip` rehome focus when resizing drawer into overlay |
| F-15 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` `_focus_sheet_body_or_panel` restores RawTargetPane/FunnelPane focus instead of dropping to `None` |
| F-16 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` `_sync_workbench_layout` unconditionally enters `-overlay-open` below 118 cols even with Funnel open |
| F-17 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` and `styles.tcss` `-drawer-compact` raised to `<176c`, `min-width: 0` on compact `.patch-chip`, and disabled Jump/Unstage hidden in overlay |
| F-18 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` `_on_staging_sheet_selection_changed` refreshes `#patch_drawer_breadcrumb` live on sheet row navigation |
| F-19 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` `_scrub_breadcrumb_symbol` pre-strips ANSI/OSC/DCS/ESC with end-of-string anchor, drops `Me`/`Mc`/`Co`/`Cs`/non-ASCII `Zs`/`\uffa0` before truncation |
| F-20 | E5 | MAJOR | fixed | `tests/test_patch_ux_inc2.py` `test_pux2_012` parametrized across both `(120, 34)` and `(200, 44)` preserving sanitization checks at 120-col drawer width |
| F-21 | E5 | MINOR | fixed | `tests/test_batch_d_inc2_hardening.py` `test_r_bd_5` tightened to assert `insp.region.height == split.content_region.height` and updated docstrings/spec threshold to `118` |
| F-22 | E5 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/entries.py`, `panel.py`, `styles.tcss` aligned pre-settle drawer ratio `0.44`/`0.42` and differentiated `-drawer-wide` `58fr`/`42fr` |
| F-23 | E5 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` and `entries.py` public `_panel_mounted()`, narrow `(NoScreen, AttributeError)` catch, and removed duplicate sync calls |
| F-24 | E5 | MINOR | fixed | `tests/test_patch_f_inc2.py` unconditional breadcrumb assertions plus regression cases for G5-1..G5-6 and positive `(0x1234)` address check |
