# Inc 4 Validation — CRC `Select.NULL`, `.notify(markup=False)` & `flow_screens` `.set_class()` (`UX-12`, `UX-17` part 1)

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-4` (`R-U2.19`..`R-U2.23`, `US-U2-4`)
- **Branch:** `feat/u2-layout-linux-ergonomics` (base `a2188388c`)
- **Source Budget:** `4/4` SOURCE files (`s19_app/tui/crc_designer_view.py`, `s19_app/tui/capped_text_area.py`, `s19_app/tui/screens.py`, `s19_app/tui/flow_screens.py`)
- **Independent E3 Reviewer:** `9d851b17-645a-4e09-a0fc-023024dc9898` (`GO WITH RULINGS` `R1`–`R5`, all folded in `f3cc2908d`)
- **Independent E5 Reviewer:** `8bb5efa8-2363-4fda-8cac-c81a4d505c68` (`PASS WITH MINORS` — `0 BLOCKER`, `0 MAJOR`, `4 MINOR` test-hygiene/evidence items, `0` production defects; all 4 minors polished and re-verified)

## 1. Requirement Coverage & RED → GREEN Proof

- **RED before implementation:** `tests/test_u2_inc4_static_gates_part1.py` ran `5/5 FAILED` against unmodified source files (`Select.NULL` passed `'Select.NULL'` into `preset_by_name`, `CappedTextArea.action_paste()` omitted `markup=False`, `FlowBuilderPanel._refresh_name_strip` wiped `-textual-compact`, `tui_lint --strict` reported `5 error(s), 4 warning(s)` on the 4 Inc 4 files, and `test_u2_inc2_linux_recents.py` still expected the legacy `screens.py` finding).
- **GREEN after implementation:** `tests/test_u2_inc4_static_gates_part1.py` passed `5/5 GREEN` (`4.02s`).
- **Post-E5-polish verification:** `tests/test_u2_inc4_static_gates_part1.py`, `tests/test_u2_inc2_linux_recents.py`, `tests/test_id_registry.py`, and `tests/test_b100_load_dialog.py::test_tc_b100_64_the_dialog_reads_nothing_itself` passed `24/24 GREEN` (`18.84s`).

## 2. Semantic Negative-Control Mutants (`14/14 KILLED`)

Evidence file: [e4-mutants.txt](evidence/e4-mutants.txt)

- `M19a` (`Select.NULL` → `Select.BLANK` in `crc_designer_view.py:649`): **KILLED**
- `M19b_verdict` (`WARN Cannot compute:` → `⚠ Cannot compute:` in `_verdict_text`): **KILLED**
- `M19b_warnings` (`WARN {warning}` → `⚠ {warning}` in `_live_warnings_text`): **KILLED**
- `M19c_doc` (restore `⚠` in docstring line 882): **KILLED**
- `M20a` (omit `markup=False` in `capped_text_area.py:229`): **KILLED**
- `M20b` (omit `markup=False` in `screens.py:3899`): **KILLED**
- `M21a_fb` (revert `FlowBuilderPanel._refresh_name_strip` to `.set_classes`): **KILLED**
- `M21a_fx` (revert `FlowExecutionPanel._refresh_name_strip` to `.set_classes`): **KILLED**
- `M21b_fb` (revert `FlowBuilderPanel._show_wiring_notice` to `.set_classes`): **KILLED**
- `M21b_fx` (revert `FlowExecutionPanel._show_notice` to `.set_classes`): **KILLED**
- `M21c_fb_toggle` (omit `sev-neutral` toggle in `FlowBuilderPanel._refresh_name_strip`): **KILLED**
- `M22` (`Select.NULL` → `Select.BLANK` targeted at `test_r_u2_22`): **KILLED**
- `M23_crlf` (convert `capped_text_area.py` CRLF → LF): **KILLED**
- `M23_screens_import` (add `import urllib` to `screens.py`): **KILLED**
- **Summary:** `total=14 KILLED=14 SURVIVED=0 CRASH=0`.

## 3. Static, Security & Line-Ending Gates

- `tui_lint.py --strict` on all 4 Inc 4 source files: **`0 error(s), 0 warning(s)`** (`rc=0`).
- `tui_lint.py s19_app/tui` repo-wide reduction: `19E/5W` → **`14 error(s), 1 warning(s)`** (`0` `TUI-PY-03`, `0` `TUI-PY-02`, `1` `TUI-PY-01` in `ab_diff.py:806`, `14` `TUI-GLYPH-01` queued for Inc 5–6).
- C-17 markup safety verified on `_verdict_text` (hostile `[bold red]bad poly[/bold red]` renders literal `.plain` with `spans == []`), `_live_warnings_text`, `CappedTextArea.action_paste()`, and `ReportViewerScreen.on_button_pressed()`.
- Pure CRLF preserved on `crc_designer_view.py` and `capped_text_area.py`; pure LF preserved on `screens.py` and `flow_screens.py`.
- `SCREENS_MODULES_AT_BASE`: `0` new imports in `s19_app/tui/screens.py` (enforced both inside `test_r_u2_23` and `test_tc_b100_64_the_dialog_reads_nothing_itself`).
- `TC-B100-09`: `0` new `S19TuiApp` `self.*` attributes (`s19_app/tui/app/` untouched; `test_b100_session_reset.py` green).

## 4. Targeted Regressions & Pre-Existing Disclosures

Executed across 10 suites (`test_u2_inc2_linux_recents.py`, `test_crc_designer_view.py`, `test_b103_clipboard_tail.py`, `test_tui_report_seam.py`, `test_b97_flow_builder.py`, `test_b97_flow_execution.py`, `test_tui_flow_persistence_ui.py`, `test_b100_load_dialog.py::test_tc_b100_64_the_dialog_reads_nothing_itself`, `test_b100_session_reset.py`, `test_id_registry.py`):
- **280 passed, 8 skipped (Windows-only), 0 Inc-4 regressions.**
- **5 pre-existing failures disclosed (verified independently by E5 reviewer):**
  1. `tests/test_b97_flow_builder.py::test_tc_b97_51_keyboard_order_keys_and_chip_states` — legacy header chip group & 7-chip count (`474fa5432` added 8th `REPORT` chip; U1 shell chrome).
  2. `tests/test_b97_flow_builder.py::test_at_b97_07_each_kind_its_inputs_and_an_ext_step_card` — asserts 7 palette buttons vs 8 (`474fa5432` `REPORT` chip).
  3. `tests/test_b97_flow_builder.py::test_tc_b97_flow_css_shared_rules_byte_equal_and_section_scoped` — fails on `#flow_edit_rpt_*` CSS rules added in `474fa5432` (Inc 4 did not touch `styles.tcss`).
  4–5. `tests/test_b97_flow_execution.py::test_tc_b97_23_waiting_card_past_the_viewport_is_brought_into_view[deep-size0|deep-size1]` — precondition `at_zero[1] > edges[1]` (`36 > 39`/`36 > 38`) fails because Batch U1 Variant B shell chrome (`648d4f1d6`) freed vertical viewport rows so the `deep` lane fits at scroll 0.

## 5. E5 Minor Findings Resolution

All 4 E5 minors resolved before commit:
- **MINOR-1:** Added AST `SCREENS_MODULES_AT_BASE` assertion directly inside `test_r_u2_23_crlf_lf_and_screens_module_freeze`.
- **MINOR-2:** Removed unused `preset_by_name` import in `tests/test_u2_inc4_static_gates_part1.py`.
- **MINOR-3:** Added paired positive-control `Select.Changed(sel, "CRC-32/ISO-HDLC")` assertion and hostile `[bold red]bad poly[/bold red]` `spans == []` check in `test_r_u2_19_crc_select_null_and_warn_glyphs`.
- **MINOR-4:** Added `M22` and `M23_screens_import` to mutant harness and re-ran (`14/14 KILLED`).
