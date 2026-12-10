# Inc 3 Validation Record — Patch Editor V2 Ergonomics & Guided Empty A2L/MAC Tables (`UX-10`, `UX-15`)

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-3` (`4/4` SOURCE files: `s19_app/tui/app/navigation.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, `s19_app/tui/app/shared.py`, `s19_app/tui/app/compose_screens.py`)
- **E3 Reviewer:** Independent `research` subagent (`45d97755-e5b9-423a-8354-64b64c752f7d`) — **`GO WITH RULINGS`** (`R1`–`R5`, all folded before E4)
- **E5 Reviewer:** Independent `research` subagent (`2868d4cd-f916-4373-9503-baf01fbe4ecb`) — **`PASS WITH MINORS`** (`0` production code defects, `3` minors — all 3 polished and re-verified)

## E5 Findings Addressed
- **Finding 1 (Medium, test hygiene):** Switched `"full_stop"` → `"period"` (plus `"plus"`, `"minus"`) in `tests/test_u2_inc3_patch_empty_hints.py::test_r_u2_13_patch_slash_focuses_filter_protects_keys_and_esc_clears_or_releases` so `_command_bar_input_focused()` is exercised through `NavigationMixin.on_key`, and added mutant `M13d_omit_patch_filter_from_command_bar_input_focused` (KILLED).
- **Finding 2 (Low, coverage):** Added a `#patch_sheet_body` hidden fallback check in `test_r_u2_13` confirming `Esc` falls back cleanly to `#patch_editor_panel`.
- **Finding 3 (Low, style parity):** Passed `hint_style` to `adjust_cell_length(width, hint_style)` in `s19_app/tui/app/shared.py` so the full empty-hint row carries `meta={"out_of_bounds": True}`.

## Verification Summary
- **RED → GREEN:** `tests/test_u2_inc3_patch_empty_hints.py` — `6/6 FAILED` before source edits → `6/6 PASSED` (`30.58s`).
- **Semantic Negative-Control Mutants (`evidence/e4-mutants.txt`):** `12/12 KILLED`, `0 SURVIVED`, `0 CRASH` (`M13a`, `M13b`, `M13c`, `M13d`, `M14`, `M15a`, `M15b`, `M15c`, `M16a`, `M16b`, `M17`, `M18`).
- **Comprehensive 13-Suite Regressions:** `344 passed` across `test_u2_inc3_patch_empty_hints.py`, `test_tui_commandbar.py`, `test_list_record_filter.py`, `test_patch_v2_workbench.py`, `test_b103_inc8_s2_sheet_formula.py`, `test_b103_inc8_at.py`, `test_b103_a2l_refresh.py`, `test_b103_a2l_list_at.py`, `test_b103_copy_views.py`, `test_b97_key_bar.py`, `test_u1_inc3_palette_nav.py`, `test_b100_session_reset.py`, and `test_id_registry.py` (`0` Inc-3 failures; 1 pre-existing unrelated failure in `test_at_b103_i8_7_refused_formula_stages_nothing` from earlier Patch V2 66%-width split grid).
- **Post-Polish Targeted Gates:** `44 passed, 0 failed, 0 errors` (`test_u2_inc3_patch_empty_hints.py`, `test_id_registry.py`, `test_b100_session_reset.py`, and `test_tui_commandbar.py` find/goto/notice/map suites).
- **Static & Hygiene Gates:** Pure CRLF preserved on `s19_app/tui/app/shared.py`; `0` new `S19TuiApp` `self.*` attrs; frozen `BINDINGS`/`SCREEN_CONTAINER_IDS`/`_FOCUS_TARGETS`/`_FIND_GOTO_INPUTS`/`_FIND_GOTO_INPUT_IDS` untouched; `0` raw `#RRGGBB` literals in added source lines; `tui_lint.py --strict` `0E/0W` on `navigation.py`, `sheet.py`, `compose_screens.py` and only untouched pre-existing `TUI-GLYPH-01` (`⚠`) on `shared.py`.
- **Real GNOME VTE Visual Proof:**
  - `evidence/vte_u2_inc3_empty_a2l_136x48.png` (`ready=True`, visually inspected: guided `"No A2L loaded — press Ctrl+L..."` hint in `DGRAY` below header).
  - `evidence/vte_u2_inc3_empty_mac_136x48.png` (`ready=True`, visually inspected: clipped `"No MAC loaded — press Ctrl+L..."` hint in `DGRAY` below header).
  - `evidence/vte_u2_inc3_patch_v2_136x48.png` (`ready=True`, visually inspected: live synced `Phys` (`3`) aligned with `Dec`/`Hex`/`UTF-8` and `/` focus landed directly inside `#patch_param_filter`).
