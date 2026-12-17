# Code-Wire extractor report

- Marks found: 31
- Graph nodes parsed: 31
- Real calls between marked nodes: 57
- Findings: 0 (0 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 61
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `_html_a2l_run_breakdown` | `escape_html` | s19_app/tui/services/diff_report_service.py:2001 |
| `_html_a2l_run_breakdown` | `render_pill` | s19_app/tui/services/diff_report_service.py:2026 |
| `_html_audit_header` | `render_callout` | s19_app/tui/services/diff_report_service.py:2618 |
| `_html_check_addendum` | `render_pill` | s19_app/tui/services/diff_report_service.py:2775, s19_app/tui/services/diff_report_service.py:2777, s19_app/tui/services/diff_report_service.py:2778 |
| `_html_flow_change_attribution` | `render_callout` | s19_app/tui/services/diff_report_service.py:2929 |
| `_html_flow_change_attribution` | `render_pill` | s19_app/tui/services/diff_report_service.py:2649 |
| `_html_header` | `format_report_utc` | s19_app/tui/services/diff_report_service.py:2541 |
| `_html_header` | `render_report_header` | s19_app/tui/services/diff_report_service.py:2553 |
| `_html_hex_windows` | `_html_side_by_side_pane` | s19_app/tui/services/diff_report_service.py:2974 |
| `_html_hex_windows` | `escape_html` | s19_app/tui/services/diff_report_service.py:2987 |
| `_html_hex_windows` | `render_pill` | s19_app/tui/services/diff_report_service.py:2970 |
| `_html_linkage` | `render_pill` | s19_app/tui/services/diff_report_service.py:2649 |
| `_html_run_rows` | `render_pill` | s19_app/tui/services/diff_report_service.py:2765 |
| `_html_side_by_side_pane` | `_html_hex_row` | s19_app/tui/services/diff_report_service.py:3049 |
| `_html_stats` | `render_kpi_strip` | s19_app/tui/services/diff_report_service.py:2706 |
| `_html_stats` | `render_pill` | s19_app/tui/services/diff_report_service.py:2731 |
| `_html_stats` | `render_stacked_bar_svg` | s19_app/tui/services/diff_report_service.py:2714 |
| `compose_before_after_report` | `generate_diff_report_html` | s19_app/tui/services/before_after_service.py:412 |
| `generate_check_report_html` | `escape_html` | s19_app/tui/services/check_report_service.py:1071, s19_app/tui/services/check_report_service.py:1103, s19_app/tui/services/check_report_service.py:1104, s19_app/tui/services/check_report_service.py:1105, s19_app/tui/services/check_report_service.py:1138, s19_app/tui/services/check_report_service.py:1139, s19_app/tui/services/check_report_service.py:1140, s19_app/tui/services/check_report_service.py:1141, s19_app/tui/services/check_report_service.py:1144, s19_app/tui/services/check_report_service.py:1145, s19_app/tui/services/check_report_service.py:1146, s19_app/tui/services/check_report_service.py:1147, s19_app/tui/services/check_report_service.py:1153, s19_app/tui/services/check_report_service.py:1154, s19_app/tui/services/check_report_service.py:1158, s19_app/tui/services/check_report_service.py:1186, s19_app/tui/services/check_report_service.py:1187, s19_app/tui/services/check_report_service.py:1193, s19_app/tui/services/check_report_service.py:1197, s19_app/tui/services/check_report_service.py:1200, s19_app/tui/services/check_report_service.py:1201, s19_app/tui/services/check_report_service.py:1202, s19_app/tui/services/check_report_service.py:1205, s19_app/tui/services/check_report_service.py:1208, s19_app/tui/services/check_report_service.py:1213, s19_app/tui/services/check_report_service.py:1214, s19_app/tui/services/check_report_service.py:1217, s19_app/tui/services/check_report_service.py:1218, s19_app/tui/services/check_report_service.py:1219, s19_app/tui/services/check_report_service.py:1220, s19_app/tui/services/check_report_service.py:1223, s19_app/tui/services/check_report_service.py:1224, s19_app/tui/services/check_report_service.py:1225, s19_app/tui/services/check_report_service.py:1226 |
| `generate_check_report_html` | `format_report_utc` | s19_app/tui/services/check_report_service.py:1021 |
| `generate_check_report_html` | `render_callout` | s19_app/tui/services/check_report_service.py:1069, s19_app/tui/services/check_report_service.py:1111 |
| `generate_check_report_html` | `render_details_card` | s19_app/tui/services/check_report_service.py:1229 |
| `generate_check_report_html` | `render_footer` | s19_app/tui/services/check_report_service.py:1240 |
| `generate_check_report_html` | `render_html_document` | s19_app/tui/services/check_report_service.py:1242 |
| `generate_check_report_html` | `render_kpi_strip` | s19_app/tui/services/check_report_service.py:1079 |
| `generate_check_report_html` | `render_pill` | s19_app/tui/services/check_report_service.py:996, s19_app/tui/services/check_report_service.py:998, s19_app/tui/services/check_report_service.py:999 |
| `generate_check_report_html` | `render_report_header` | s19_app/tui/services/check_report_service.py:1050 |
| `generate_check_report_html` | `render_stacked_bar_svg` | s19_app/tui/services/check_report_service.py:1089 |
| `generate_check_report_html` | `render_status_filter` | s19_app/tui/services/check_report_service.py:1162 |
| `generate_check_report_html` | `render_toc` | s19_app/tui/services/check_report_service.py:1064 |
| `generate_check_report_md` | `format_report_utc` | s19_app/tui/services/check_report_service.py:864 |
| `generate_diff_report_html` | `_html_a2l_run_breakdown` | s19_app/tui/services/diff_report_service.py:3285 |
| `generate_diff_report_html` | `_html_audit_header` | s19_app/tui/services/diff_report_service.py:3248 |
| `generate_diff_report_html` | `_html_check_addendum` | s19_app/tui/services/diff_report_service.py:3296 |
| `generate_diff_report_html` | `_html_flow_change_attribution` | s19_app/tui/services/diff_report_service.py:3293 |
| `generate_diff_report_html` | `_html_header` | s19_app/tui/services/diff_report_service.py:3222 |
| `generate_diff_report_html` | `_html_hex_windows` | s19_app/tui/services/diff_report_service.py:3287 |
| `generate_diff_report_html` | `_html_linkage` | s19_app/tui/services/diff_report_service.py:3271 |
| `generate_diff_report_html` | `_html_provenance` | s19_app/tui/services/diff_report_service.py:3259 |
| `generate_diff_report_html` | `_html_run_rows` | s19_app/tui/services/diff_report_service.py:3279 |
| `generate_diff_report_html` | `_html_stats` | s19_app/tui/services/diff_report_service.py:3272 |
| `generate_diff_report_html` | `format_report_utc` | s19_app/tui/services/diff_report_service.py:3306 |
| `generate_diff_report_html` | `render_footer` | s19_app/tui/services/diff_report_service.py:3306 |
| `generate_diff_report_html` | `render_html_document` | s19_app/tui/services/diff_report_service.py:3309 |
| `generate_diff_report_html` | `render_toc` | s19_app/tui/services/diff_report_service.py:3256 |
| `render_callout` | `escape_html` | s19_app/tui/services/report_style.py:530 |
| `render_diverging_heatmap` | `escape_html` | s19_app/tui/services/report_style.py:771, s19_app/tui/services/report_style.py:775, s19_app/tui/services/report_style.py:779, s19_app/tui/services/report_style.py:818, s19_app/tui/services/report_style.py:821 |
| `render_footer` | `escape_html` | s19_app/tui/services/report_style.py:539 |
| `render_html_document` | `escape_html` | s19_app/tui/services/report_style.py:433 |
| `render_html_document` | `sanitize_extra_css` | s19_app/tui/services/report_style.py:422 |
| `render_kpi_strip` | `escape_html` | s19_app/tui/services/report_style.py:505, s19_app/tui/services/report_style.py:508, s19_app/tui/services/report_style.py:509 |
| `render_limit_gauge_svg` | `escape_html` | s19_app/tui/services/report_style.py:717, s19_app/tui/services/report_style.py:719 |
| `render_pill` | `escape_html` | s19_app/tui/services/report_style.py:520, s19_app/tui/services/report_style.py:521 |
| `render_report_header` | `escape_html` | s19_app/tui/services/report_style.py:460, s19_app/tui/services/report_style.py:467, s19_app/tui/services/report_style.py:471, s19_app/tui/services/report_style.py:472 |
| `render_stacked_bar_svg` | `escape_html` | s19_app/tui/services/report_style.py:597, s19_app/tui/services/report_style.py:600, s19_app/tui/services/report_style.py:603, s19_app/tui/services/report_style.py:604 |
| `render_status_filter` | `escape_html` | s19_app/tui/services/report_style.py:896, s19_app/tui/services/report_style.py:925, s19_app/tui/services/report_style.py:926 |
| `render_toc` | `escape_html` | s19_app/tui/services/report_style.py:486, s19_app/tui/services/report_style.py:491 |

Top-level sites (no marked node above them):

- `compose_before_after_report`: s19_app/tui/app/reports.py:305
- `generate_check_report_html`: s19_app/tui/services/check_report_service.py:1412
- `generate_check_report_md`: s19_app/tui/services/check_report_service.py:1402
- `generate_diff_report_html`: s19_app/tui/app/reports.py:1648, s19_app/tui/services/report_hub_service.py:1198 (ref), s19_app/tui/services/report_hub_service.py:1230 (ref)
