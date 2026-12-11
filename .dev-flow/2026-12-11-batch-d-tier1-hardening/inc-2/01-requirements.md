# Inc 2 Requirements — Patch Editor V2 Tab Expansion, V2 Button Homes & Flow Render/Status Hardening

- **Batch:** `2026-12-11-batch-d-tier1-hardening`
- **Increment:** `inc-2`
- **User Story:** `US-BD-3`
- **US-BD-3:** As an engineer using Patch Editor V2 (`JSON` / `Inspector` / `Checks` tabs and `80×24` viewports) and Flow Builder (symlinked folder refusals and report sinks), I want `#patch_inspector` never to clip `#patch_json_view` or `#patch_entry_add_button`, docked controls to remain reachable with V2 chip recognition, Flow symlink-refusal status checks to verify live painted status through the collapsible log drawer, and every Flow `render_result` sink to carry a `# SINK:` audit marker tested against hostile input.
- **Target Runtime Source Files (`3/4`):**
  - `s19_app/tui/screens_directionb/patch_editor/panel.py` (`PatchEditorPanel._show_tab`: inside `if selected:`, toggle `"-expanded"` on `#patch_inspector` via `set_class(tab_id != "patch_tab_script", "-expanded")`)
  - `s19_app/tui/styles.tcss` (strictly append-only after line `5510`: `#patch_editor_panel #patch_inspector.-expanded { height: 13; }`; zero 6-hex tokens even in comments; zero `light` word)
  - `s19_app/tui/flow_screens.py` (`FlowBuilderPanel.render_result` lines `2405-2412`: wrap `cap_static`'s `Static(...)` arg directly in `safe_text(("after: " if grown else "") + _ribbon_caption(after_ranges) + auto_rpt_suffix)` with `# SINK: auto report path`)
- **Target Test Files (`11` files scanned by `R-BD.8`):**
  - `tests/test_batch_d_inc2_hardening.py` (new acceptance + negative-control + static-hygiene guard; zero unregistered `AT-*`/`TC-*` tokens; bumps `EXPECTED_SCANNED_TEST_FILES` `421 -> 422` in `tests/test_id_registry.py`)
  - `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES: 421 -> 422`)
  - `tests/test_batch_c_focus_and_css.py` (**Named supersession `R-E3-1`:** convert whole-file `styles.tcss == base` at `L317` to append-only prefix guard `cur_norm.startswith(base_norm)` + zero 6-hex literals in appended tail, preserving `#flow_edit_rpt_*` CSS isolation checks)
  - `tests/test_batch_d_inc1_hardening.py` (**Named supersession `R-E3-1`:** convert whole-file `styles.tcss == base` at `L504` to append-only prefix guard `cur_norm.startswith(base_norm)` + zero 6-hex literals in appended tail)
  - `tests/test_b103_clipboard_matrix.py` (select `patch_tab_inspector` via `show_tab(pilot, "patch_tab_inspector")` before right-click hit-testing `#patch_entry_address_input` in `test_r_tui_044_1_walk_single_line_round_trip[patch]`)
  - `tests/test_tui_patch_editor_b94.py` (refresh `home = app.query_one("#patch_inspector").region` after `show_tab(pilot, "patch_tab_json")` at `L222` so `editor_visible` reads the live expanded tab home)
  - `tests/test_tui_patch_layout.py` & `tests/test_tui_patch_card.py` (add `"v2_right_pane"` to `_BUTTON_HOMES`)
  - `tests/test_tui_patch_chips.py` (recognize `_V2_BTN_CLASS = "v2-btn"` alongside `_CHIP_CLASS` / `_TAB_CHIP_CLASS` in `test_at076a` and register `"v2_btns"` in `_NO_GROUP_CONTAINERS`; `test_tc076_1` `chip_selectors` stays untouched)
  - `tests/test_flow_builder_render.py` (use non-vacuous slash-free/backslash-free `hostile_report_path = Path(_HOSTILE.replace("/", "_"))` with explicit non-vacuity assertion in `test_at088b_every_render_sink_renders_hostile_literally`, verify `#flow_result .flow-ribbon-cap` plain text + `spans == []` + `0` control bytes, and add `"report_paths"` to `risky_attrs` and `"auto_rpt_suffix"`, `"rpt_names"` to `risky_names` in AST Check (C))
  - `tests/test_b101_flow_names_ui.py` (make `async def _painted_status(app, pilot) -> str:` open `#status_log_drawer` via `action_toggle_log_drawer(True)` + `await settle(pilot, 2)`, read `#log_line_4` `painted_rows`, and restore `was_open` + `await settle(pilot, 2)` in `finally`; `await` at all 5 call sites `L437`, `L471`, `L588`, `L636`, `L647`)
- **Shared Interfaces & Contracts Preserved:**
  - `s19_app/tui/styles.tcss` lines `1..5510` remain byte-identical to `main @ 81eb6c201` (preserving all three `1..5379` append-only prefix guards, U2 `5380..5510` rules, and the updated Batch C / Batch D Inc 1 prefix guards), zero 6-hex literals anywhere in appended lines (including comments), `#patch_editor_panel` root scoping preserved (`TC-B97-04` clean), and hue census unchanged.
  - Default `patch_tab_script` retains `insp.region.height == 6` (`test_patch_v2_workbench.py::test_r_pe_v2_9`, `test_nav_n1_cutover.py::test_r_nav_n1_11`, and all `29/29` CI SVG baselines stay byte-identical).
  - `s19_app/tui/screens_directionb/patch_editor/sheet.py` stays untouched (preserving `#v2_btn_stage`/`#v2_btn_revert` visual styling and zero SVG drift).
  - Single consistent EOL on `panel.py` (preserving CRLF locally, pure LF in git blob), pure LF on `styles.tcss`/`flow_screens.py` on non-Windows; Python 3.11 AST + `0` PEP 701 hazards across all 13 Inc 2 Python files; `tui_lint.py --strict s19_app/tui` `0E/0W` locally (guarded in pytest when untracked on CI).

## EARS Requirements (Strict E1–E3)

### R-BD.5a — Patch Editor expands `#patch_inspector` on non-script tabs so JSON and Inspector controls never clip
- **Story:** `US-BD-3`
- **Pass threshold:** `3/3`
- **Negative control (`M5a`):** Remove `set_class(tab_id != "patch_tab_script", "-expanded")` inside `if selected:` in `s19_app/tui/screens_directionb/patch_editor/panel.py` (or the `#patch_editor_panel #patch_inspector.-expanded { height: 13; }` rule in `styles.tcss`) and verify `tests/test_batch_d_inc2_hardening.py::test_r_bd_5_patch_inspector_expands_on_non_script_tabs_and_unclips_controls` and `tests/test_b103_inc10_g2_arms.py::test_r_pe_export_3_an_apply_that_applies_nothing_hides_the_prompt[R-PE-EXPORT.3/1]` fail RED.
- **Statement:** When the operator selects a non-script tab (`patch_tab_inspector`, `patch_tab_json`, or `patch_tab_checks`) in `PatchEditorPanel._show_tab`, the system shall set CSS class `"-expanded"` on `#patch_inspector` so `#patch_editor_panel #patch_inspector.-expanded` renders at `height: 13`, keeping `#patch_json_view`, `#patch_paste_text`, and `#patch_entry_add_button` unclipped and clickable at `118×54` and `120×30`.

### R-BD.5b — Patch Editor preserves the 6-row `#patch_inspector` height on `patch_tab_script`
- **Story:** `US-BD-3`
- **Pass threshold:** `3/3`
- **Negative control (`M5b`):** Apply `height: 13` unconditionally on `#patch_editor_panel #patch_inspector` (without `.-expanded`) and verify `tests/test_patch_v2_workbench.py::test_r_pe_v2_9_split_workbench_zero_hscroll_and_slimmer_lands_in` and `test_r_bd_5_patch_inspector_expands_on_non_script_tabs_and_unclips_controls` fail RED (`insp_h == 13 != 6`).
- **Statement:** While `patch_tab_script` is active in `PatchEditorPanel`, the system shall keep CSS class `"-expanded"` absent on `#patch_inspector` so `#patch_inspector` renders at `height: 6`.

### R-BD.6a — Patch Editor layout guards recognize `#v2_right_pane` as a non-scrollable button home
- **Story:** `US-BD-3`
- **Pass threshold:** `3/3`
- **Negative control (`M6a`):** Move a docked button inside `#patch_win_script_body` (or remove `#v2_right_pane` from `_BUTTON_HOMES`) and verify `tests/test_tui_patch_layout.py::test_at064a_reachable_under_scroll_at_80` fails RED.
- **Statement:** While auditing Patch Editor V2 button reachability in `tests/test_tui_patch_layout.py` and `tests/test_tui_patch_card.py`, the system shall include `"v2_right_pane"` in `_BUTTON_HOMES` while rejecting any button housed inside `#patch_win_script_body`.

### R-BD.6b — Patch Editor chip guards recognize `.v2-btn` controls and `#v2_btns` container
- **Story:** `US-BD-3`
- **Pass threshold:** `3/3`
- **Negative control (`M6b`):** Remove `"v2-btn"` from `#v2_btn_stage` in `s19_app/tui/screens_directionb/patch_editor/sheet.py` in an isolated clone and verify `tests/test_tui_patch_chips.py::test_at076a_docked_buttons_are_grouped_chips` fails RED.
- **Statement:** While auditing Patch Editor V2 button chip-class coverage in `tests/test_tui_patch_chips.py`, the system shall recognize `.v2-btn` alongside `.patch-chip` and `.tab-chip` and register `"v2_btns"` in `_NO_GROUP_CONTAINERS` while rejecting any button carrying none of those chip classes.

### R-BD.7a — Flow Builder `render_result` wraps `cap_static` in `safe_text` with `# SINK: auto report path` and non-vacuous hostile-input verification
- **Story:** `US-BD-3`
- **Pass threshold:** `3/3`
- **Negative controls (`M7a_nosink`, `M7a_nosafetext`):** Remove `# SINK: auto report path` OR drop `safe_text(...)` from `cap_static` in `s19_app/tui/flow_screens.py:2408-2412` and verify `tests/test_flow_builder_render.py::test_at088b_every_render_sink_renders_hostile_literally` fails RED (catching both missing marker and unescaped control/markup injection via Check B, Check C, and literal runtime plain-text/span assertions).
- **Statement:** When `FlowBuilderPanel.render_result` constructs `cap_static` (`.flow-ribbon-cap`) including any `result.report_paths` suffix, the system shall pass `safe_text(...)` directly to `Static(..., markup=False)` annotated with `# SINK: auto report path` and verify non-vacuous slash-free hostile `report_paths` input renders literally with `spans == []` and zero control bytes under AST Checks A, B, and C.

### R-BD.7b — Flow symlink-refusal status verification reads live painted `#log_line_4` through `#status_log_drawer`
- **Story:** `US-BD-3`
- **Pass threshold:** `3/3`
- **Negative control (`M7b`):** Keep `#status_log_drawer` closed (skip `action_toggle_log_drawer(True)`) or corrupt `FLOW_REFUSED` in `tests/test_b101_flow_names_ui.py` and verify `tests/test_b101_flow_names_ui.py::test_r_fb_save_8_1_refused_home_status` fails RED.
- **Statement:** When `tests/test_b101_flow_names_ui.py` reads the live painted status line via `_painted_status`, the system shall open `#status_log_drawer` with `await settle(pilot, 2)`, capture painted rows from `#log_line_4`, and restore the drawer's prior open/closed state in a `finally` block.

### R-BD.8 — Append-only `styles.tcss`, Python 3.11 AST/PEP 701 hygiene, ID registry, and strict `tui_lint` cleanliness
- **Story:** `US-BD-3`
- **Pass threshold:** `3/3`
- **Negative control (`M8`):** Modify any byte in `s19_app/tui/styles.tcss` lines `1..5510` or inject a 6-hex literal in the appended CSS block and verify `tests/test_batch_d_inc2_hardening.py::test_r_bd_8_inc2_static_hygiene_and_append_only_tcss` fails RED.
- **Statement:** The system shall preserve `s19_app/tui/styles.tcss` lines `1..5510` byte-identical to `main @ 81eb6c201` with zero 6-hex literals and zero `light` tokens in appended lines, maintain single consistent EOLs and Python 3.11 AST plus zero PEP 701 hazards across all 13 Inc 2 Python files, maintain `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES = 422`), and pass `tui_lint.py --strict s19_app/tui` with `0` errors and `0` warnings.

## Slice of Functions / Declarations Changed

| # | Module | Symbol / Location | Requirements |
|---|---|---|---|
| 1 | `s19_app/tui/screens_directionb/patch_editor/panel.py` | `PatchEditorPanel._show_tab` (`-expanded` toggle inside `if selected:`) | `R-BD.5a`, `R-BD.5b`, `R-BD.8` |
| 2 | `s19_app/tui/styles.tcss` | Append-only rule after line `5510` (`#patch_editor_panel #patch_inspector.-expanded`) | `R-BD.5a`, `R-BD.5b`, `R-BD.8` |
| 3 | `s19_app/tui/flow_screens.py` | `FlowBuilderPanel.render_result` (`cap_static` direct `Static(safe_text(...))` + `# SINK: auto report path`) | `R-BD.7a`, `R-BD.8` |
