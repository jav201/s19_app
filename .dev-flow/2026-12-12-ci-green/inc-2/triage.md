# inc-2 triage (Patch Editor sheet/bench), conductor notes from an independent read-only classification

Source: classification agent run on fix/ci-green @ 3082fb14b; scratch probes in the session scratchpad (not committed). Verdicts: (a) product regression, (b) stale test after an approved requirement, (c) environment/timing. Each (b) must amend or retire the V1 canon rows it contradicts in the same change (CTX-PE-DEF G=143 / fixed widths / Δ 20 / scrollbar; R-PE-DEF.89/.92/.94; R-PE-DEF.1.1 nine rows).

| Root cause | Tests | Verdict | Approved source / fix |
|---|---|---|---|
| V2 split sheet replaced the fixed horizontally scrolled grid | inc8b_bw 81_5, 91_1, 92_93 x2, 92_scroller, 81_6_a, 81_6_b; inc8b_at i8b_1..4, 94_6; i8b_6, i8b_7; p_wiring 10_1; sheet_rows 70_3; jobs 20_2 (17) | b | R-PE-V2.7/.9: new geometry constants from `fit_v2_widths`, `#patch_sheet` locator, prefix-matched cut names |
| N1 menu bar removed rail and screen header | inc8b_at i8b_5; b97 TC-B97-41; inc9b_w 105_1..3 x3, 105_4, e5 x2; mu_survivors body_regime (9) | b | R-NAV-N1.7/.10: rebuild tab order, rooms 71/111/213 (4 residual cuts off by one cell: re-derive from the painted width, never hand-count) |
| LANDS IN pane 9 → 6 rows | b97 AT-B97-01, TC-B97-02 x2, TC-B97-03 (4) | b | R-PE-V2.9, R-BD.5b; AT-B97-01 needs a scroll loop to reach all 6 entries |
| Batch E added a compliant OsClipboardInput | clipboard_core 044_1_18, paste_19_1/33_1 (2) | b | R-BE.8c: count 68 → 69 |
| Δ column dropped, no replacing requirement | sheet_rows 24_4; stage 15_16_18; mutants 22_6, 25_3 (4) | **a** | operator decision R1 (prototype round) |
| NaN no-position `?` lost in `adaptive_limits_cell` | inc8b_at i8b_10 (1) | **a** | restore R-PE-DEF.114 (`patch_four_base.py` adaptive_limits_cell) |
| Bench strip built for a stale width; count hidden at 80x24 | select bench_11 (1) | **a** | restore R-PE-BENCH.11 (`bench_sheet.py` `_strip_widths` cache) |
| Unscoped `#patch_sheet_body:focus` | b97 TC-B97-04 (1) | **a** (convention) | scope under `#patch_editor_panel` (D23) |
| (pre-existing at 7915bb33f) | stage 15_16_18 (shares the Δ cause above) | — | — |

Open observations (not failures): at 118x54 names of 16+ chars are cut; the enum card is cut at the right edge; the bench shows 11 of 16 columns; the right pane said "matches image" on a cell with a staged raw entry (to probe in E1).
