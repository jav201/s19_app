# inc-5 triage notes (CI-only failures)

## Serial lane (`serial_timing and not slow`), from the CI logs by test name (peer session correction, 2026-12-12)

Both runs (b9b4e7752 run 48875169833, 7d75a4588 run 48921232369), 8 ids:
- `tests/test_alp_inc2_a2l_attach.py::test_r033_key_latency[copy|parse|enrichment|context]` (4)
- `tests/test_b103_inc9b_at.py::test_r_pe_bench_100_3_a_written_record_returns_the_window_to_its_idle_look_within_0_3_s_of_the_last_step`
- `tests/test_b103_inc9b_at.py::test_r_pe_bench_101_2_a_record_refused_by_its_encode_returns_the_window_to_its_idle_look_within_0_3_s`
- `test_r_pe_bench_101_5_a_record_made_stale_by_an_undo_returns_the_window_to_its_idle_look_within_0_3_s` (`tests/support/b103_inc9_w.py:92` "did not settle within 60 s")
- `tests/test_b103_inc9b_w.py::test_r_pe_bench_96_2_the_pill_is_bold_dark_on_amber_and_the_title_keeps_its_colour` (style-colour assert, line 460)

So three Staging Sheet idle-look tests, not two as the plan row says (row to be amended when inc-5 opens).

After Batch E only: `tests/test_b100_document.py::test_tc_b100_30_hostile_document_is_one_not_readable_under_one_second` (5.434 s vs bound 2.0, line 1214). Passed at b9b4e7752. Not filed as pre-existing until run at b9b4e7752 and 7d75a4588 in one environment.

Before Batch E only: `tests/test_b103_inc9b_w.py::test_r_pe_bench_101_6_a_decode_whose_worker_raises_returns_the_idle_look_within_0_3_s` (helper `idle_after_result`, line 226); passed at 7d75a4588: probably flaky.

## Inventory gap (conductor, 2026-12-12)

E0's failing-id lists came from CI run 48921232369, whose lane 1 timed out at 91 %: the last 9 % never ran. A clean-HEAD full local run found 3 more deterministic failures outside every list (`test_tui_directionb.py::test_tc017_workspace_three_panes_{fixed,proportional}_regime`, `::test_tc019_a2l_hex_pane_three_sevenths_at_wide_sizes`: rail width 0, the N1 rail class RC1 of inc-3). The complete inventory comes from the full local run on the batch head.
