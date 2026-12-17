# Cases, focus landing, pipeline, and lifecycle stepper

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PE-V2.23/1 | Press 6 with A2L loaded lands on #patch_sheet_body; empty startup falls back to panel; post-A2L load rehomes from fallback to #patch_sheet_body; Alt+R raw override wins on 1 -> 6 switch | test_r_pe_v2_23_direct_focus_landing_and_post_load_rehome | full |
| R-PE-V2.24/1 | Panel-local Alt+V/A/J/R dispatch actions locally without global app bindings, preserve shipped button labels with #patch_pipeline_hints, preserve tab on non-toggle refresh, and stay inert when panel is hidden | test_r_pe_v2_24_panel_local_pipeline_shortcuts_and_hints | full |
| R-PE-V2.25/1 | Post-Apply focuses Write file on active panel without stealing focus while hidden; premature Alt+W posts 0 confirmations; rapid double Alt+W posts at most 1 SaveBackDecision | test_r_pe_v2_25_apply_autofocus_write_and_fail_closed_alt_w | full |
| R-PE-V2.26/1 | Real-key Pilot J-Scalar completes end-to-end in <= 9 keys (0 Tabs) via Phys at 118x34 and 80x24 and <= 11 keys (0 Tabs) via Hex at 118x34 with verified patched S19 bytes on disk | test_r_pe_v2_26_j_scalar_real_key_budget_phys_and_hex | full |
| R-PE-V2.27/1 | Enter in Inspector address focuses bytes; Enter in bytes or string posts add_entry; Enter in save-back name confirms write once | test_r_pe_v2_27_inspector_and_saveback_enter_submit | full |
| R-PE-V2.28/1 | 4-stage lifecycle stepper transitions Draft -> Staged -> Applied (RAM) -> Written (disk), survives post-apply refresh_entries and Validate, drops on decline/edit/note_staged/unload, safe on __new__, 0 new hexes | test_r_pe_v2_28_lifecycle_stepper_state_machine_and_zero_hex | full |
| R-PE-V2.29/1 | Commit Pipeline Bar and hints fit unclipped at scroll 0 at 80x24 and 118x34; post-Apply export dock visible at scroll 0 at 80x24 with 0 overlap; ribbon tail-clip survives stepper reflow | test_r_pe_v2_29_responsive_dock_80x24_and_ribbon_reflow | full |
