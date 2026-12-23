# Code-Wire extractor report

- Marks found: 0
- Graph nodes parsed: 38
- Real calls between marked nodes: 0
- Findings: 39 (38 drift, 1 info)
- Ambiguous call resolutions (a name matched several defs): 66
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|
| Graph node without mark (no code yet) | 38 |
| Info: nodes replaced by a later graph (`--layered`) | 1 |

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|

## Graph node without mark (no code yet)

- `s19_app/tui/screens_directionb/cdfx_import.py` — `CdfxImportPanel`
- `s19_app/tui/screens_directionb/report_hub.py` — `ReportHubPanel`
- `s19_app/tui/screens_directionb/mac_compare.py` — `DiffHubHeader`
- `s19_app/tui/screens_directionb/mac_compare.py` — `MacComparePanel`
- `s19_app/tui/styles.tcss` — `b3_tokenized_panels_css`
- `s19_app/tui/screens_directionb/ab_diff.py` — `_highlight_diff_hex_text`
- `s19_app/tui/screens_directionb/ab_diff.py` — `AbDiffPanel.apply_regime`
- `s19_app/tui/screens_directionb/ab_diff.py` — `AbDiffPanel.invalidate_comparison`
- `s19_app/tui/screens_directionb/ab_diff.py` — `AbDiffPanel._render_run_windows`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.compose`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.on_resize`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel._render_coverage_ribbon`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel._update_filter_chip_labels`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.on_button_pressed`
- `s19_app/tui/app/checks_diff.py` — `ChecksDiffMixin._apply_compare_request`
- `s19_app/tui/app/checks_diff.py` — `ChecksDiffMixin.on_full_cal_compare_panel_compare_requested`
- `s19_app/tui/app/checks_diff.py` — `ChecksDiffMixin.on_full_cal_compare_panel_report_requested`
- `s19_app/tui/styles.tcss` — `b3_ab_diff_and_full_cal_css`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `EcuBankCluster`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `build_ecu_bank_minimap`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel.compose`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel.on_key`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel._apply_width_class`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel._render_address_map`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel.action_prev_bank`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel.action_next_bank`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel._populate_table`
- `s19_app/tui/screens_directionb/a2l_compare.py` — `A2lComparePanel._build_mirror_side`
- `s19_app/tui/screens_directionb/mac_compare.py` — `MacComparePanel._apply_width_class`
- `s19_app/tui/screens_directionb/mac_compare.py` — `MacComparePanel.on_resize`
- `s19_app/tui/screens_directionb/mac_compare.py` — `MacComparePanel._render_hero`
- `s19_app/tui/screens_directionb/mac_compare.py` — `MacComparePanel._populate_tables`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.on_key`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel._render_bank_minimap`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.action_prev_bank`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.action_next_bank`
- `s19_app/tui/screens_directionb/full_cal_compare.py` — `FullCalComparePanel.action_copy_highlighted_row`
- `s19_app/tui/styles.tcss` — `b3_u3_minimap_and_a2l_mac_css`

## Info: nodes replaced by a later graph (`--layered`)

- `graphs` — 2 replaced by a later graph: `FullCalComparePanel.compose`, `FullCalComparePanel.on_resize`
