# Cases, CI fan-in and decode grace release

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-TST.222/1 | T-12 | test_r_tst_222_fan_in_job_displays_the_one_required_check | full |
| R-TST.222/2 | T-10, T-13 | test_r_tst_222_fan_in_needs_the_shards_and_the_heavy_job | full |
| R-TST.222/3 | T-14 | test_r_tst_222_fan_in_runs_always | full |
| R-TST.222/4 | T-6, T-7, T-8, T-15 | test_r_tst_222_fan_in_has_one_shell_step_without_checkout_or_tests | full |
| R-TST.223/1 | T-1, T-2, T-3, T-4, T-5, T-16 | test_r_tst_223_fan_in_gate_refuses_a_non_green_shard_and_accepts_a_skipped_heavy | partial |
| R-PE-BENCH.95/1 | T-17 | test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue | partial |
