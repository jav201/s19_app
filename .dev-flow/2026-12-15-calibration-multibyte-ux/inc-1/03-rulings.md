# Rulings, increment 1

Independent E3 design and security review identified 10 `design-gap` findings (5 BLOCKER, 3 MAJOR, 2 MINOR), all ruled `fixed` and folded into `01-requirements.md` and `graph.md` before build.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E3 | BLOCKER | fixed | `s19_app/tui/patch_four_base.py` decode_bench_base_input, _parse_logical_hex_word |
| F-2 | E3 | BLOCKER | fixed | `s19_app/tui/patch_four_base.py` four_base_for_row; `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py` ArrayBenchSheet.action_snap_precision |
| F-3 | E3 | BLOCKER | fixed | `s19_app/tui/patch_four_base.py` snap_candidate_for_refusal |
| F-4 | E3 | BLOCKER | fixed | `s19_app/tui/patch_four_base.py` _scalar_element_def, _pack_scalar, _decode_chunk_bytes |
| F-5 | E3 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/sheet.py` StagingSheet.compose, StagingSheet._paint_v2_pane, StagingSheet._live_bench_draft, StagingSheet._on_secondary_base_input |
| F-6 | E3 | MAJOR | fixed | `01-requirements.md` R-PE-V2.22; `s19_app/tui/definition_bench.py` |
| F-7 | E3 | MAJOR | fixed | `s19_app/tui/patch_four_base.py` decode_base_input |
| F-8 | E3 | MAJOR | fixed | `s19_app/tui/patch_four_base.py` decode_base_input, decode_bench_base_input; `s19_app/tui/screens_directionb/patch_editor/sheet.py` StagingSheet.compose |
| F-9 | E3 | MINOR | fixed | `s19_app/tui/definition_bench.py` _tool_results, _precheck |
| F-10 | E3 | MINOR | fixed | `s19_app/tui/patch_four_base.py` four_base_for_row, _pack_scalar, _decode_chunk_bytes, decode_base_input; `s19_app/tui/screens_directionb/patch_editor/sheet.py` StagingSheet._focus_base, StagingSheet.select_after |
| F-11 | E5 | BLOCKER | fixed | `s19_app/tui/screens_directionb/patch_editor/sheet.py` StagingSheet._paint_v2_pane |
| F-12 | E5 | MAJOR | fixed | `s19_app/tui/screens_directionb/patch_editor/sheet.py` StagingSheet._paint_v2_pane |
| F-13 | E5 | MAJOR | fixed | `tests/test_patch_v2_workbench.py`, `tests/test_patch_four_base.py` |
| F-14 | E5 | MAJOR | fixed | `s19_app/tui/patch_four_base.py` _decode_chunk_bytes, decode_base_input, decode_bench_base_input, snap_candidate_for_refusal |
| F-15 | E5 | MINOR | fixed | `.dev-flow/2026-12-15-calibration-multibyte-ux/inc-1/evidence/run_mutants.py`, `evidence/mutants.txt` |
| F-16 | E5 | MINOR | fixed | `s19_app/tui/screens_directionb/patch_editor/sheet.py` StagingSheet._paint_v2_pane; `s19_app/tui/patch_four_base.py` four_base_for_row |
