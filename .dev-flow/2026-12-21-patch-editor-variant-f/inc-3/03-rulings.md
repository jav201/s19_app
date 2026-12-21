# Rulings, Variant F increment 3

E3 builder: gemini-pro

Conductor: gemini-pro

E3 reviewer: design-security-gemini (gemini-pro)

E3 reviewer: design-security-claude (claude-sonnet)

R-PF3-005 supersedes the narrow compact `Fun` / `Fun(N)` button labels on `#patch_funnel_button` with literal `${VAR}` / `${VAR}(N)` per operator prototype verdict (`Decision: F`); `tests/test_patch_ux_inc4.py:570` and `:1652` and `tests/test_b103_inc8b_at.py::BASE_TAB_ORDER` are reconciled in E4.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `inc-3/01-requirements.md` R-PF3-001 and `inc-3/interfaces.md` inline `cdfx_bar.display = False` in `compose_screens.py` instead of unscoped `#screen_patch #patch_cdfx_bar` CSS (`test_tc_b97_04`) |
| F-2 | E3 | BLOCKER | fixed | `inc-3/01-requirements.md` R-PF3-006 and `inc-3/interfaces.md` `-funnel-compact-dock` below 34 rows giving stacked `FunnelPane` 15 inner rows >= 14 with `max_scroll_y == 0` at `80x24` |
| F-3 | E3 | MAJOR | fixed | `inc-3/interfaces.md` and `inc-3/graph.md` `#patch_funnel_empty { padding: 0 }`, deferred `_repaint_table_rows` on `-narrow-stack` flip, bounded `_compute_col_widths`, and single `<96` back-pill writer |
| F-4 | E3 | MAJOR | fixed | `inc-3/01-requirements.md` R-PF3-003 and `inc-3/graph.md` added `PatchEditorPanel.refresh_entries` caller for `_refresh_pipeline_hints()` and `◆ unsaved` zero-entry form |
| F-5 | E3 | MAJOR | fixed | `inc-3/01-requirements.md` R-PF3-003 and `inc-3/interfaces.md` dynamic `content_region.width` candidate selection with 1-cell margin for `◆` eliminating ellipsis clipping across all widths |
| F-6 | E3 | MAJOR | fixed | `inc-3/interfaces.md` scheduled `tests/test_b103_inc8b_at.py::BASE_TAB_ORDER` reconciliation in E4 and `#patch_editor_panel #patch_import_cdfx_button { margin-right: 0 }` |
| F-7 | E3 | MINOR | fixed | `inc-3/01-requirements.md` R-PF3-004/005/008 and `inc-3/interfaces.md` literal `Text` `${VAR}` labels, `220x44` + CSS `max_width` test oracle, strict R-PF3-008 allow-list test, `_panel_mounted()`, and zero hex/bare-word hygiene in CSS |
