# Cases, adaptive top target and raw multibyte packer

| Case | Example | Test | Full or partial |
|---|---|---|---|
| R-PE-V2.30/1 | pack_raw_target encodes raw, u8, u16, u32, f32, and utf8 in LE and BE with canonical 0x address, logical word readout, 16-byte WAS/NOW slices, 0 Textual imports, and 0 raw hex literals | test_r_pe_v2_30_pure_raw_packer_kinds_endian_slices_and_purity | full |
| R-PE-V2.31/1 | Fail-closed refusal on invalid/non-ASCII/overflowing addresses and 32-bit span end, odd nibbles, out-of-range ints, nan/1e39/0x7FC00000 f32, empty/control/surrogate utf8, >256 B cap, and out-of-range flag | test_r_pe_v2_31_raw_packer_fail_closed_hostile_and_out_of_range | full |
| R-PE-V2.32/1 | Loading S19 without A2L activates RawTargetPane automatically (0% dead sheet) with Alt+T kind cycling and Alt+E LE/BE toggle; empty startup and zero-match A2L filter keep StagingSheet; Alt+R toggles both ways; fresh A2L attach returns to StagingSheet | test_r_pe_v2_32_adaptive_top_target_activation_and_alt_t_e_r | full |
| R-PE-V2.33/1 | Real-key Pilot J-Raw from Workspace -> 6 -> 0x1000 -> Tab -> DE AD BE EF -> Enter -> Alt+A -> Enter completes in <= 23 keys and <= 2 Tabs at both 118x34 and 80x24 with verified DE AD BE EF bytes written on disk | test_r_pe_v2_33_j_raw_real_key_budget_118x34_and_80x24 | full |
| R-PE-V2.34/1 | Enter advances raw address -> value, stages valid bytes and rejects invalid bytes with 0 entries; Enter on ledger row reloads into visible RawTargetPane and Inspector, and re-submitting updates existing address via edit_entry without duplicate refusal | test_r_pe_v2_34_raw_enter_submit_and_ledger_row_reload_edit | full |
| R-PE-V2.35/1 | RawTargetPane fits unclipped with 0 overlap at 80x24 (75x10) and 118x34 (115x16); background image load onto open empty Patch Editor shows RawTargetPane while keeping focus on panel container so p opens Load Project | test_r_pe_v2_35_raw_pane_fit_80x24_and_background_load_focus | full |
