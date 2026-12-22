# Rulings, Variant F increment 3

E3 builder: gemini-pro

Conductor: gemini-pro

E3 reviewer: design-security-gemini (gemini-pro)

E3 reviewer: design-security-claude (claude-sonnet)

E5 builder: gemini-pro

E5 reviewer: code-security-gemini (gemini-pro)

E5 reviewer: code-security-claude (claude-sonnet)

R-PF3-005 supersedes the narrow compact `Fun` / `Fun(N)` button labels on `#patch_funnel_button` with literal `${VAR}` / `${VAR}(N)` per operator prototype verdict (`Decision: F`); `tests/test_patch_ux_inc4.py:570` and `:1652` and `tests/test_b103_inc8b_at.py::BASE_TAB_ORDER` are reconciled in E4. Historical pre-Variant-F geometry assertions superseded by locked Variant F requirements (`R-PF1-006` 46% right pane max-width 68, `R-PF1-008` 4-column `<48c` narrow table and balanced 36/24/22 ratios, `R-PF2-002` `>=118c` side-by-side right drawer, `R-PF3-001` hidden `#patch_cdfx_bar` reclaiming 1 row) are reconciled with full content preservation across `tests/test_b103_inc8b_bw.py`, `tests/test_b103_inc8b_at.py`, `tests/test_b103_inc10_g1_panel.py`, and `tests/test_patch_v2_workbench.py`.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `inc-3/01-requirements.md` R-PF3-001 and `inc-3/interfaces.md` inline `cdfx_bar.display = False` in `compose_screens.py` instead of unscoped `#screen_patch #patch_cdfx_bar` CSS (`test_tc_b97_04`) |
| F-2 | E3 | BLOCKER | fixed | `inc-3/01-requirements.md` R-PF3-006 and `inc-3/interfaces.md` `-funnel-compact-dock` below 34 rows giving stacked `FunnelPane` 15 inner rows >= 14 with `max_scroll_y == 0` at `80x24` |
| F-3 | E3 | MAJOR | fixed | `inc-3/interfaces.md` and `inc-3/graph.md` `#patch_funnel_empty { padding: 0 }`, deferred `_repaint_table_rows` on `-narrow-stack` flip, bounded `_compute_col_widths`, and single `<96` back-pill writer |
| F-4 | E3 | MAJOR | fixed | `inc-3/01-requirements.md` R-PF3-003 and `inc-3/graph.md` added `PatchEditorPanel.refresh_entries` caller for `_refresh_pipeline_hints()` and `◆ unsaved` zero-entry form |
| F-5 | E3 | MAJOR | fixed | `inc-3/01-requirements.md` R-PF3-003 and `inc-3/interfaces.md` dynamic `content_region.width` candidate selection with 1-cell margin for `◆` eliminating ellipsis clipping across all widths |
| F-6 | E3 | MAJOR | fixed | `inc-3/interfaces.md` scheduled `tests/test_b103_inc8b_at.py::BASE_TAB_ORDER` reconciliation in E4 and `#patch_editor_panel #patch_import_cdfx_button { margin-right: 0 }` |
| F-7 | E3 | MINOR | fixed | `inc-3/01-requirements.md` R-PF3-004/005/008 and `inc-3/interfaces.md` literal `Text` `${VAR}` labels, `220x44` + CSS `max_width` test oracle, strict R-PF3-008 allow-list test, `_panel_mounted()`, and zero hex/bare-word hygiene in CSS |
| F-8 | E5 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` gated `-funnel-compact-dock` on `not is_non_script and 0 < vp_w < 102` and added focus rehoming when shrinking below 34 rows so wide-short `118x30`/`160x30` Inspector/JSON/Checks tabs never blank |
| F-9 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` fixed `FunnelPane` stacked table column widths (`_compute_col_widths` full width under `-narrow-stack`, deduplicated `call_after_refresh` repaint from `_sync_layout_chrome` and `on_resize`) |
| F-10 | E5 | MAJOR | fixed | `s19_app/tui/styles.tcss` updated `-narrow-stack` Funnel layout to `#patch_funnel_left { height: 1fr; min-height: 4 }` over `#patch_funnel_right { height: 9 }` so tall narrow screens show all spare staged entries while keeping `80x24` zero-clip |
| F-11 | E5 | MAJOR | fixed | `s19_app/tui/styles.tcss` removed right margin on `-drawer-compact #patch_tabs .tab-chip` (freeing 4 cells so `${VAR}(32)` fits at `118x34` and `120x34`) and raised `drawer_compact` threshold to `vp_w < 190` eliminating `Funnel (N)` clip at `176x34` |
| F-12 | E5 | MAJOR | fixed | `tests/test_patch_f_inc3.py` added non-vacuous child containment checks across all 4 breakpoints, reverse resize, `118x30` tab switching, `90x44` tall stack, `33/34` boundary, 2-digit `${VAR}(10)`/`(32)`, View 4/5 pill containment, and removed prose comments and unused import |
| F-13 | E5 | MAJOR | fixed | `tests/test_patch_v2_workbench.py` pinned exact `sheet118 == 19`, `tests/test_b103_inc8b_bw.py` restored floor check `fitted_grid_width(24) == 30`, `tests/test_b103_inc8b_at.py` restored `118x54` bit-card and NaN Limits content assertions alongside full-width assertions, `tests/test_b97_chips_help.py` mapped strict `(widget.id, compact_label)` Variant F drawer abbreviations (`Script`/`Insp`/`Chk`/`Parse`/`Sheet`/`${VAR}`) to canonical `window_help.py` entries, and recorded all Variant F reconciliation rulings |
| F-14 | E5 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/panel.py` and `entries.py` fixed `_refresh_pipeline_hints` pre-layout fallback `panel_w - 43`, single candidate loop, structured docstring, deferred mode-transition refresh, removed duplicate synchronous call, and updated `_compose_file_row` docstring |
| F-15 | E5 | MINOR | deferred | `s19_app/tui/screens_directionb/patch_editor/panel.py` kept document-level `◆ N unsaved` count per locked R-PF3-003 specification; per-entry dirty diff tracking deferred beyond Variant F scope |
| F-16 | E5 | MINOR | fixed | `inc-3/evidence/` added targeted extra negative-control mutants (CDFX bubbling stop, `-funnel-compact-dock`, back-pill protection) alongside canonical 8/8 `mutants.txt` and recorded full reconciled + Patch Editor regression runs in `inc-3/04-validation.md` |
