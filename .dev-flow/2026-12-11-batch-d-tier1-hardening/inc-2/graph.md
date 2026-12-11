# Code-Wire delta — Batch D Inc 2 Patch Editor V2 Tab Expansion & Flow Render Sink Hardening

Stage E2 (updated with E3 rulings `R-E3-1`..`R-E3-10`). Base `feat/batch-d-tier1-hardening @ 57f65d161`. Source file budget: `3/4` (`s19_app/tui/screens_directionb/patch_editor/panel.py`, `s19_app/tui/styles.tcss`, `s19_app/tui/flow_screens.py`).

**Shared DOM, CSS & Law-Guard contracts preserved:**
- `s19_app/tui/styles.tcss` lines `1..5510` remain byte-identical to `main @ 81eb6c201` (preserving all three `1..5379` append-only prefix guards, U2 rules `5380..5510`, and named supersession `R-E3-1` converting `test_batch_c_focus_and_css.py:317` and `test_batch_d_inc1_hardening.py:504` to append-only prefix guards); appended CSS uses `#patch_editor_panel` root prefix (`TC-B97-04` clean), zero 6-hex literals even in comments (`R-E3-8`), and zero `light` word.
- Default `patch_tab_script` keeps `"-expanded"` absent and renders `#patch_inspector` at `height: 6` (preserving `test_patch_v2_workbench.py::test_r_pe_v2_9`, `test_nav_n1_cutover.py::test_r_nav_n1_11`, and all 29/29 CI SVG baselines).
- `s19_app/tui/screens_directionb/patch_editor/sheet.py` stays untouched (zero `#v2_btn_stage`/`#v2_btn_revert` visual drift).
- Zero new `self.*` attributes on `S19TuiApp`, pure Python 3.11 AST + `0` PEP 701 hazards across all 12 Inc 2 Python files, single consistent EOL on `panel.py`, pure LF on `styles.tcss`/`flow_screens.py` (POSIX), and `tui_lint.py --strict s19_app/tui` `0E/0W` locally.

## Nodes

patch_editor.inspector_tab_expand
req: R-BD.5a, R-BD.5b, R-BD.8
in: PatchEditorPanel._show_tab(chip_id)
out: #patch_inspector has CSS class "-expanded" iff chip_id selects a non-script tab (height 13 on Inspector/JSON/Checks tabs, height 6 on Patch script tab, unknown chip_id is a no-op)
func: Inside if selected in PatchEditorPanel._show_tab (s19_app/tui/screens_directionb/patch_editor/panel.py:783-791), toggle the "-expanded" CSS class on #patch_inspector via inspector.set_class(tab_id != "patch_tab_script", "-expanded") alongside updating ContentSwitcher.current and border_title. Paired with append-only styles.tcss rule #patch_editor_panel #patch_inspector.-expanded { height: 13; }, default patch_tab_script keeps "-expanded" absent at height 6 (maximizing the V2 split staging sheet and preserving verified SVG snapshots) while patch_tab_json, patch_tab_inspector, and patch_tab_checks expand to 13 rows (11 inner rows) so #patch_json_view, #patch_paste_text, and #patch_entry_add_button are unclipped and clickable at 118x54 and 120x30.
module: s19_app/tui/screens_directionb/patch_editor/panel.py
examples: (R-BD.5a/1) Switch to patch_tab_json at 118x54 -> #patch_inspector.region.height == 13 and click on #patch_json_view at (0, 1) focuses ReadOnlyJsonView
examples: (R-BD.5b/1) Initial patch_tab_script or switch back from JSON to patch_tab_script -> #patch_inspector.has_class("-expanded") is False and region.height == 6

styles.patch_inspector_expanded_rule
req: R-BD.5a, R-BD.5b, R-BD.8
in: s19_app/tui/styles.tcss (append-only strictly after line 5510)
out: Scoped CSS rule #patch_editor_panel #patch_inspector.-expanded { height: 13; } with zero edits to lines 1..5510, zero 6-hex literals even in comments, and zero light word
func: Append strictly after line 5510 of s19_app/tui/styles.tcss a single root-scoped rule #patch_editor_panel #patch_inspector.-expanded { height: 13; } with specificity (2,1,0) after L3451 so non-script tabs receive 11 inner rows in both normal and -bench states while preserving byte-identity of lines 1..5510 (all prefix guards), #patch_editor_panel root scoping, and Calm Dark token hygiene.
module: s19_app/tui/styles.tcss
examples: (R-BD.5a/2) On patch_tab_inspector at 118x54 and 120x30 -> #patch_entry_add_button paints inside #patch_inspector content region and receives clicks cleanly
examples: (R-BD.8/1) First 5510 lines of styles.tcss match git show 81eb6c201:s19_app/tui/styles.tcss byte-for-byte

flow_screens.auto_report_sink_marker
req: R-BD.7a, R-BD.8
in: FlowBuilderPanel.render_result (result.report_paths -> cap_static)
out: Direct Static(safe_text(...), markup=False) on cap_static annotated with # SINK: auto report path so AST Checks A, B, and C cover all 6 render_result sinks
func: In FlowBuilderPanel.render_result (s19_app/tui/flow_screens.py:2405-2412), move safe_text(...) directly onto cap_static's Static(...) argument with "# SINK: auto report path" (safe_text(("after: " if grown else "") + _ribbon_caption(after_ranges) + auto_rpt_suffix)) so AST Check A (6 markers == 6 tested), Check B (6 safe_text calls == 6 markers), and Check C (adding report_paths, auto_rpt_suffix, rpt_names to risky sets) all enforce literal neutralization, verified end to end with a non-vacuous slash-free hostile report filename in tests/test_flow_builder_render.py.
module: s19_app/tui/flow_screens.py
examples: (R-BD.7a/1) FlowRunResult with slash-free hostile report_paths=[Path(_HOSTILE.replace("/", "_"))] -> .flow-ribbon-cap plain text matches scrubbed filename with spans == [] and 0 control bytes
