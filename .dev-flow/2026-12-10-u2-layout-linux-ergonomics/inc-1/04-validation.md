# Inc 1 Validation Record — Layout Clipping, CDFX/Full-Cal Ergonomics, Contrast & Zero-Shift Map Focus

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-1` (`4/4` SOURCE files: `compose_screens.py`, `cdfx_import.py`, `full_cal_compare.py`, `styles.tcss`)
- **E5 Reviewer:** Independent `research` subagent (`10447022-9323-4e50-8beb-a92ff0509ebf`)
- **E5 Verdict:** **`PASS WITH MINORS`** (`0 BLOCKER`, `0 MAJOR`, `3 MINOR` — E5 Minors 1 & 2 polished and re-verified)

## E5 Minors Addressed
- **Minor 1:** Made `patch_prev` disabled contrast check unconditional (`assert "patch_prev" in res["chip_cr"]`) in `tests/test_u2_inc1_layout_contrast_map.py::test_r_u2_4_disabled_pagination_chips_meet_wcag_contrast`.
- **Minor 2:** Added explicit `Ctrl+K` palette focus-preservation assertion alongside the `#n1_dropdown` guard in `tests/test_u2_inc1_layout_contrast_map.py::test_r_u2_2_cdfx_two_row_actions_zero_clip_and_path_focus`.

## Evidence Files
- `evidence/e4-red.txt` — `6/6` genuine `AssertionError` RED baseline before source edits.
- `evidence/e4-green.txt` — `6/6` GREEN acceptance run (`tests/test_u2_inc1_layout_contrast_map.py`).
- `evidence/e4-mutants.txt` — `10/10` semantic negative-control mutants (`M1`, `M2a`, `M2b`, `M3a`, `M3b`, `M4`, `M5a`, `M5b`, `M6a`, `M6b`) KILLED (`0` CRASH, `0` SURVIVED).
- `evidence/e5-regressions.txt` — `56/56` targeted regressions & hue/id guards PASSED (`test_map_click_chain.py` `7/7`, `test_u1_inc2_focus_chrome.py` `6/6`, `test_b103_a2l_list_at.py` `10/10`, CDFX & Full Cal suites, `test_tc079_5c_hue_census_is_complete`, `test_id_registry.py` `12/12`).
- `evidence/vte_u2_inc1_a2l_136x48.png` — Real GNOME VTE capture (`ready=True`, visually inspected).
- `evidence/vte_u2_inc1_cdfx_80x24.png` — Real GNOME VTE capture (`ready=True`, visually inspected).
- `evidence/vte_u2_inc1_full_cal_80x24.png` — Real GNOME VTE capture (`ready=True`, visually inspected).
