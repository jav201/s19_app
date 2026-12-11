# Inc 5 Validation — `ab_diff` `.set_class()` & 1-Cell Warning Glyphs in MAC, Workspace & Issues (`UX-17` part 2)

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-5` (`R-U2.24`..`R-U2.28`, `US-U2-4`)
- **Branch:** `feat/u2-layout-linux-ergonomics` (base `a2188388c`)
- **Source Budget:** `4/4` SOURCE files (`s19_app/tui/screens_directionb/ab_diff.py`, `s19_app/tui/app/shared.py`, `s19_app/tui/app/workspace_view.py`, `s19_app/tui/issues_view.py`)
- **Independent E3 Reviewer:** `a463c90c-4632-4d29-b97b-e4a58e142320` (`GO WITH RULINGS` `R1`–`R5`, all folded in `0c40e1c5c`)
- **Independent E5 Reviewer:** `bbf50621-7785-4dc3-9fcb-713a606d27c4` (`PASS WITH MINORS` — `0 BLOCKER`, `0 MAJOR`, `1 MINOR` test-hygiene hardening at `tests/test_u2_inc5_static_gates_part2.py:160`, `0` production defects; minor polished and re-verified)

## 1. Requirement Coverage & RED → GREEN Proof

- **RED before implementation:** `tests/test_u2_inc5_static_gates_part2.py` ran `5/5 FAILED` against unmodified source files (`#diff_status` lost `-textual-compact` under `.set_classes()`, `_MAC_GLYPH_OUT_OF_IMAGE` returned `"⚠"`, `build_loader_facts_text` returned `"⚠4 OOO"`, `_SEVERITY_GLYPH[WARNING]` returned `"⚠"`, and `test_u2_inc3_patch_empty_hints.py` still expected the legacy `shared.py` `TUI-GLYPH-01` finding).
- **GREEN after implementation:** `tests/test_u2_inc5_static_gates_part2.py` passed `5/5 GREEN` (`1.81s`).
- **Post-E5-polish verification:** `tests/test_u2_inc5_static_gates_part2.py`, `tests/test_u2_inc4_static_gates_part1.py`, `tests/test_u2_inc3_patch_empty_hints.py`, and `tests/test_id_registry.py` passed `28/28 GREEN` (`33.10s`) after updating `visible_styles=[""]` (`E5 MINOR-1`).

## 2. Semantic Negative-Control Mutants (`10/10 KILLED`)

Evidence file: `evidence/e4-mutants.txt` (executed with `python -B` / `PYTHONDONTWRITEBYTECODE=1` to avoid same-second `.pyc` cache reuse)

- `M24a_set_classes` (revert `ab_diff.py:806` to `status.set_classes(css_class)`): **KILLED**
- `M24b_add_class` (replace 5-class loop with `status.add_class(css_class)`): **KILLED**
- `M24c_no_safe_text` (drop `safe_text(message).plain` in `ab_diff.py:808`): **KILLED**
- `M25_mac_glyph` (restore `_MAC_GLYPH_OUT_OF_IMAGE = ("⚠", "orange3")` in `shared.py:259`): **KILLED**
- `M25b_doc_glyph` (restore `⚠` in `shared.py:254` comment): **KILLED**
- `M26_ws_glyph` (restore `f"⚠{ooo_count} OOO"` in `workspace_view.py:168`): **KILLED**
- `M26b_ws_style` (drop `YELLOW` conditional style in `workspace_view.py:168`): **KILLED**
- `M27_issues_glyph` (restore `ValidationSeverity.WARNING: "⚠"` in `issues_view.py:75`): **KILLED**
- `M28a_lint_warn` (revert `ab_diff.py:806` targeted at `test_r_u2_28`): **KILLED**
- `M28b_crlf` (convert `issues_view.py` CRLF → LF): **KILLED**
- **Summary:** `total=10 KILLED=10 SURVIVED=0 CRASH=0`.

## 3. Static, Security & Line-Ending Gates

- `tui_lint.py --strict` on all 4 Inc 5 source files: **`0 error(s), 0 warning(s)`** (`rc=0`).
- `tui_lint.py s19_app/tui` repo-wide reduction: `14E/1W` → **`11 error(s), 0 warning(s)`** (`0` warnings of ANY rule, `0` `TUI-PY-03`, `0` `TUI-PY-02`, `0` `TUI-PY-01`, `11` `TUI-GLYPH-01` exclusively across the 4 Inc 6 files: `legend.py` ×6, `rail.py` ×1, `segment_split_view.py` ×3, `flow_report_service.py` ×1).
- Security hardening verified on `AbDiffPanel.set_status`: `safe_text(message).plain` neutralizes raw `\x1b`/`\x9b` C0/C1 control escapes while `#diff_status` retains `markup=False`; 5-class allowlist `.set_class()` prevents arbitrary class injection and preserves `-textual-compact`.
- Pure CRLF preserved on all 4 Inc 5 source files + 6 CRLF legacy test files (`10` pure CRLF); pure LF preserved on `test_u2_inc3_patch_empty_hints.py`, `test_id_registry.py`, and `test_u2_inc5_static_gates_part2.py` (`3` pure LF).
- `TC-B100-09` (`0` new `S19TuiApp` `self.*` attrs) and `SCREENS_MODULES_AT_BASE` untouched.

## 4. Targeted Regressions & Pre-Existing Disclosures

Executed across 14 suites (`test_u2_inc5_static_gates_part2.py`, `test_u2_inc4_static_gates_part1.py`, `test_u2_inc3_patch_empty_hints.py`, `test_tui_diff_compare_realpath.py`, `test_diff_same_path_guard.py`, `test_tui_mac_coverage.py`, `test_b103_copy_views.py`, `test_tui_workspace_insight.py`, `test_tui_issues_view.py`, `test_b101_issues_severity_view.py`, `test_b101_inc11_acceptance.py`, `test_tui_patch_json.py`, `test_b100_session_reset.py`, `test_id_registry.py`):
- **182 passed, 0 Inc-5 regressions** (plus E5 independent verification of `test_legend_n8.py` + `test_tui_patch_json.py` `55 passed`).
- **2 pre-existing failures disclosed (independently triaged by E5 reviewer to N1/U1 commit `23850adea`):**
  1. `tests/test_b101_inc11_acceptance.py::test_at_i11_7_split_join_lists_software_a_segments` — `#rail_slot { display: none; }` (`23850adea`) freed 22 columns so `_SegTable` shows full un-clamped names (`SystemCalFLash`, `SafetyCalFlash`, `PerformanceCalFlash`) instead of starved 10-cell clamped names (`SystemCal…`).
  2. `tests/test_b101_inc11_acceptance.py::test_at_i11_5_curve_description_index_note_once` — `.db-screen-header { display: none; }` (`23850adea`) hid `#window_help_a2l`, so `_land_focus` falls through to `#a2l_tags_list` where `DataTable` consumes `pagedown` locally instead of advancing A2L pages.
- **Advisory SVG Snapshot Drift (E3 `R2`):** 4 non-blocking baselines under `tests/__snapshots__/test_tui_snapshot/` (`issues-comfortable`, `issues-compact`, `workspace-comfortable`, `workspace-compact`) drift from `⚠` to `!`; deferred to canonical-CI `snapshot-regen.yml` post-Inc-6.

## 5. E5 Minor Finding Resolution

- **MINOR-1:** Updated `visible_styles=["orange3"]` → `visible_styles=[""]` in `tests/test_u2_inc5_static_gates_part2.py:160` so the `"orange3"` span assertion independently proves the leading glyph style comes from `_MAC_GLYPH_OUT_OF_IMAGE[1]`. Re-ran `10/10` mutants (`KILLED`) and post-polish gate suites (`GREEN`).
