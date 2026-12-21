# Rulings, Variant F increment 1

E3 builder: gemini-pro

Conductor: gemini-pro

E3 reviewer: design-security-gemini (gemini-pro)

E3 reviewer: design-security-claude (claude-sonnet)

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
