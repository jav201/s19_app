# Rulings, Variant F increment 1

E3 builder: gemini-pro

E5 builder: gemini-pro

Conductor: gemini-pro

E3 reviewer: design-security-gemini (gemini-pro)

E3 reviewer: design-security-claude (claude-sonnet)

E5 reviewer: code-security-gemini (gemini-pro)

E5 reviewer: code-security-claude (claude-sonnet)

R-PF1-005 supersedes R-PE-V2.22's visible inline `.v2-was` display per operator prototype verdict (`Decision: F`); `#v2_was_*` remain mounted and text-updated with `display = False` while `#v2_diff_matrix` provides complete untruncated previous values.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | MAJOR | fixed | `inc-1/interfaces.md` StagingSheet `#v2_left_col` `1fr` |
| F-2 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` R-PF1-001/002/003 and `inc-1/interfaces.md` `render_diff_matrix` |
| F-3 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` R-PF1-004 and `inc-1/interfaces.md` `render_diff_matrix` |
| F-4 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` R-PF1-006/007 and `inc-1/graph.md` `StagingSheet.on_resize` |
| F-5 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` R-PF1-009 and `inc-1/graph.md` `_matrix_scrub` |
| F-6 | E3 | MAJOR | fixed | `inc-1/01-requirements.md` R-PF1-008 and `inc-1/graph.md` `fit_v2_widths` / `v2_row_line` |
| F-7 | E3 | MINOR | fixed | `inc-1/interfaces.md` `StagingSheet._sync_action_buttons` |
| F-8 | E3 | MINOR | fixed | `inc-1/01-requirements.md` R-PF1-005/007 and `inc-1/interfaces.md` |
| F-9 | E3 | MAJOR | fixed | `inc-1/interfaces.md` `render_diff_matrix` bench `d`/`p` and `--` missing marker |
| F-10 | E3 | MINOR | fixed | `inc-1/graph.md` `_v2_columns` / `v2_row_line` shared column loop |
| F-11 | E3 | MINOR | fixed | `inc-1/interfaces.md` narrow `ArrayBenchSheet` row contract |
| F-12 | E3 | MINOR | fixed | `inc-1/01-requirements.md` slice and `inc-1/graph.md` `_paint_v2_pane` naming |
| F-13 | E3 | MINOR | fixed | `inc-1/interfaces.md` `_matrix_scrub` on `base_error` |
| F-14 | E5 | MAJOR | fixed | `s19_app/tui/patch_four_base.py` `_wrap_cells` long original and pending chunking |
| F-15 | E5 | MAJOR | fixed | `s19_app/tui/patch_four_base.py` `render_diff_matrix` wide `orig_len <= orig_col` guard |
| F-16 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/sheet.py` `_v2_base_error` property clearing `_v2_base_error_base` and setting base before secondary decode |
| F-17 | E5 | MAJOR | fixed | `tests/test_patch_f_inc1.py` `test_pf1_007` border/padding removal and input fit assertions |
| F-18 | E5 | MINOR | fixed | `s19_app/tui/patch_four_base.py` `_matrix_scrub` 8-bit CSI/OSC/DCS and `unicodedata` `Cc`/`Cf`/`Zl`/`Zp` + 126-cell refused crop |
| F-19 | E5 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/sheet.py` `_matrix_scrub` on `#v2_hdr` and `#v2_verdict` + tightened Snap budget |
| F-20 | E5 | MINOR | fixed | `s19_app/tui/patch_four_base.py` compact header `orig_col` floor at width 24 |
| F-21 | E5 | MINOR | fixed | `tests/test_patch_v2_workbench.py` height-1 check on all 4 inputs |
| F-22 | E5 | MINOR | rejected | `s19_app/tui/styles.tcss` append-only override of lines 4754-4761 is required by `R-BD.8` append-only law |
| F-23 | E5 | MINOR | rejected | `s19_app/tui/patch_four_base.py` aligned header padding matches `R-PF1-002`/`R-PF1-003` dynamic column layout |
