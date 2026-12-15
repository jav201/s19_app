# Code-Wire extractor report

- Marks found: 47
- Graph nodes parsed: 47
- Real calls between marked nodes: 121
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
| `_render_a2l_html` | `_render_a2l_html_block_row` | s19_app/tui/services/artifact_diff_report_service.py:1280 |
| `_render_a2l_html` | `_render_a2l_html_row` | s19_app/tui/services/artifact_diff_report_service.py:1246 |
| `_render_a2l_html` | `escape_html` | s19_app/tui/services/artifact_diff_report_service.py:1184, s19_app/tui/services/artifact_diff_report_service.py:1190, s19_app/tui/services/artifact_diff_report_service.py:1298, s19_app/tui/services/artifact_diff_report_service.py:1300, s19_app/tui/services/artifact_diff_report_service.py:1302 |
| `_render_a2l_html` | `format_report_utc` | s19_app/tui/services/artifact_diff_report_service.py:1144 |
| `_render_a2l_html` | `render_callout` | s19_app/tui/services/artifact_diff_report_service.py:1305 |
| `_render_a2l_html` | `render_footer` | s19_app/tui/services/artifact_diff_report_service.py:1330 |
| `_render_a2l_html` | `render_html_document` | s19_app/tui/services/artifact_diff_report_service.py:1332 |
| `_render_a2l_html` | `render_kpi_strip` | s19_app/tui/services/artifact_diff_report_service.py:1212 |
| `_render_a2l_html` | `render_pill` | s19_app/tui/services/artifact_diff_report_service.py:1205 |
| `_render_a2l_html` | `render_report_header` | s19_app/tui/services/artifact_diff_report_service.py:1312 |
| `_render_a2l_html` | `render_stacked_bar_svg` | s19_app/tui/services/artifact_diff_report_service.py:1220 |
| `_render_a2l_html` | `render_status_filter` | s19_app/tui/services/artifact_diff_report_service.py:1254 |
| `_render_a2l_html` | `render_toc` | s19_app/tui/services/artifact_diff_report_service.py:1322 |
| `_render_a2l_html_block_row` | `escape_html` | s19_app/tui/services/artifact_diff_report_service.py:1132, s19_app/tui/services/artifact_diff_report_service.py:1133, s19_app/tui/services/artifact_diff_report_service.py:1135, s19_app/tui/services/artifact_diff_report_service.py:1136 |
| `_render_a2l_html_block_row` | `render_pill` | s19_app/tui/services/artifact_diff_report_service.py:1134 |
| `_render_a2l_html_row` | `escape_html` | s19_app/tui/services/artifact_diff_report_service.py:1107, s19_app/tui/services/artifact_diff_report_service.py:1108, s19_app/tui/services/artifact_diff_report_service.py:1115, s19_app/tui/services/artifact_diff_report_service.py:1116, s19_app/tui/services/artifact_diff_report_service.py:1117, s19_app/tui/services/artifact_diff_report_service.py:1118, s19_app/tui/services/artifact_diff_report_service.py:1119, s19_app/tui/services/artifact_diff_report_service.py:1121 |
| `_render_a2l_html_row` | `render_pill` | s19_app/tui/services/artifact_diff_report_service.py:1114 |
| `_render_a2l_markdown` | `format_report_utc` | s19_app/tui/services/artifact_diff_report_service.py:1011 |
| `_render_cdfx_html` | `_render_cdfx_html_detail` | s19_app/tui/services/artifact_diff_report_service.py:2025 |
| `_render_cdfx_html` | `_render_cdfx_html_row` | s19_app/tui/services/artifact_diff_report_service.py:2022 |
| `_render_cdfx_html` | `escape_html` | s19_app/tui/services/artifact_diff_report_service.py:1946, s19_app/tui/services/artifact_diff_report_service.py:1953, s19_app/tui/services/artifact_diff_report_service.py:1961, s19_app/tui/services/artifact_diff_report_service.py:1963, s19_app/tui/services/artifact_diff_report_service.py:2059 |
| `_render_cdfx_html` | `format_report_utc` | s19_app/tui/services/artifact_diff_report_service.py:1916 |
| `_render_cdfx_html` | `render_callout` | s19_app/tui/services/artifact_diff_report_service.py:1968, s19_app/tui/services/artifact_diff_report_service.py:2062 |
| `_render_cdfx_html` | `render_footer` | s19_app/tui/services/artifact_diff_report_service.py:2085 |
| `_render_cdfx_html` | `render_html_document` | s19_app/tui/services/artifact_diff_report_service.py:2087 |
| `_render_cdfx_html` | `render_kpi_strip` | s19_app/tui/services/artifact_diff_report_service.py:1985 |
| `_render_cdfx_html` | `render_pill` | s19_app/tui/services/artifact_diff_report_service.py:1978 |
| `_render_cdfx_html` | `render_report_header` | s19_app/tui/services/artifact_diff_report_service.py:2067 |
| `_render_cdfx_html` | `render_stacked_bar_svg` | s19_app/tui/services/artifact_diff_report_service.py:1993 |
| `_render_cdfx_html` | `render_status_filter` | s19_app/tui/services/artifact_diff_report_service.py:2037 |
| `_render_cdfx_html` | `render_toc` | s19_app/tui/services/artifact_diff_report_service.py:2077 |
| `_render_cdfx_html_detail` | `_render_cdfx_map_heatmap` | s19_app/tui/services/artifact_diff_report_service.py:1859 |
| `_render_cdfx_html_detail` | `escape_html` | s19_app/tui/services/artifact_diff_report_service.py:1813, s19_app/tui/services/artifact_diff_report_service.py:1814, s19_app/tui/services/artifact_diff_report_service.py:1815, s19_app/tui/services/artifact_diff_report_service.py:1821, s19_app/tui/services/artifact_diff_report_service.py:1823, s19_app/tui/services/artifact_diff_report_service.py:1825, s19_app/tui/services/artifact_diff_report_service.py:1829, s19_app/tui/services/artifact_diff_report_service.py:1830, s19_app/tui/services/artifact_diff_report_service.py:1831, s19_app/tui/services/artifact_diff_report_service.py:1836, s19_app/tui/services/artifact_diff_report_service.py:1837, s19_app/tui/services/artifact_diff_report_service.py:1838, s19_app/tui/services/artifact_diff_report_service.py:1841, s19_app/tui/services/artifact_diff_report_service.py:1843, s19_app/tui/services/artifact_diff_report_service.py:1845, s19_app/tui/services/artifact_diff_report_service.py:1848, s19_app/tui/services/artifact_diff_report_service.py:1849, s19_app/tui/services/artifact_diff_report_service.py:1850, s19_app/tui/services/artifact_diff_report_service.py:1857 |
| `_render_cdfx_html_detail` | `render_details_card` | s19_app/tui/services/artifact_diff_report_service.py:1864 |
| `_render_cdfx_html_detail` | `render_pill` | s19_app/tui/services/artifact_diff_report_service.py:1816 |
| `_render_cdfx_html_row` | `_render_cdfx_limit_gauge` | s19_app/tui/services/artifact_diff_report_service.py:1799 |
| `_render_cdfx_html_row` | `escape_html` | s19_app/tui/services/artifact_diff_report_service.py:1784, s19_app/tui/services/artifact_diff_report_service.py:1785, s19_app/tui/services/artifact_diff_report_service.py:1788, s19_app/tui/services/artifact_diff_report_service.py:1790, s19_app/tui/services/artifact_diff_report_service.py:1792, s19_app/tui/services/artifact_diff_report_service.py:1796, s19_app/tui/services/artifact_diff_report_service.py:1797 |
| `_render_cdfx_html_row` | `render_pill` | s19_app/tui/services/artifact_diff_report_service.py:1795 |
| `_render_cdfx_limit_gauge` | `escape_html` | s19_app/tui/services/artifact_diff_report_service.py:1678 |
| `_render_cdfx_limit_gauge` | `render_limit_gauge_svg` | s19_app/tui/services/artifact_diff_report_service.py:1694, s19_app/tui/services/artifact_diff_report_service.py:1716 |
| `_render_cdfx_limit_gauge` | `render_pill` | s19_app/tui/services/artifact_diff_report_service.py:1727, s19_app/tui/services/artifact_diff_report_service.py:1729 |
| `_render_cdfx_map_heatmap` | `render_diverging_heatmap` | s19_app/tui/services/artifact_diff_report_service.py:1762 |
| `_render_cdfx_markdown` | `format_report_utc` | s19_app/tui/services/artifact_diff_report_service.py:1544 |
| `_render_full_cal_html` | `escape_html` | s19_app/tui/services/artifact_diff_report_service.py:2327, s19_app/tui/services/artifact_diff_report_service.py:2334, s19_app/tui/services/artifact_diff_report_service.py:2343, s19_app/tui/services/artifact_diff_report_service.py:2348, s19_app/tui/services/artifact_diff_report_service.py:2353, s19_app/tui/services/artifact_diff_report_service.py:2358, s19_app/tui/services/artifact_diff_report_service.py:2362, s19_app/tui/services/artifact_diff_report_service.py:2383, s19_app/tui/services/artifact_diff_report_service.py:2395, s19_app/tui/services/artifact_diff_report_service.py:2404, s19_app/tui/services/artifact_diff_report_service.py:2405, s19_app/tui/services/artifact_diff_report_service.py:2406, s19_app/tui/services/artifact_diff_report_service.py:2419, s19_app/tui/services/artifact_diff_report_service.py:2422, s19_app/tui/services/artifact_diff_report_service.py:2431, s19_app/tui/services/artifact_diff_report_service.py:2432, s19_app/tui/services/artifact_diff_report_service.py:2435, s19_app/tui/services/artifact_diff_report_service.py:2443, s19_app/tui/services/artifact_diff_report_service.py:2488, s19_app/tui/services/artifact_diff_report_service.py:2495, s19_app/tui/services/artifact_diff_report_service.py:2498, s19_app/tui/services/artifact_diff_report_service.py:2509, s19_app/tui/services/artifact_diff_report_service.py:2510, s19_app/tui/services/artifact_diff_report_service.py:2511, s19_app/tui/services/artifact_diff_report_service.py:2515, s19_app/tui/services/artifact_diff_report_service.py:2532, s19_app/tui/services/artifact_diff_report_service.py:2534, s19_app/tui/services/artifact_diff_report_service.py:2541, s19_app/tui/services/artifact_diff_report_service.py:2616, s19_app/tui/services/artifact_diff_report_service.py:2617, s19_app/tui/services/artifact_diff_report_service.py:2619, s19_app/tui/services/artifact_diff_report_service.py:2620, s19_app/tui/services/artifact_diff_report_service.py:2621, s19_app/tui/services/artifact_diff_report_service.py:2622, s19_app/tui/services/artifact_diff_report_service.py:2651, s19_app/tui/services/artifact_diff_report_service.py:2652, s19_app/tui/services/artifact_diff_report_service.py:2653, s19_app/tui/services/artifact_diff_report_service.py:2654, s19_app/tui/services/artifact_diff_report_service.py:2661, s19_app/tui/services/artifact_diff_report_service.py:2662, s19_app/tui/services/artifact_diff_report_service.py:2663, s19_app/tui/services/artifact_diff_report_service.py:2670, s19_app/tui/services/artifact_diff_report_service.py:2671, s19_app/tui/services/artifact_diff_report_service.py:2672, s19_app/tui/services/artifact_diff_report_service.py:2679, s19_app/tui/services/artifact_diff_report_service.py:2681, s19_app/tui/services/artifact_diff_report_service.py:2689, s19_app/tui/services/artifact_diff_report_service.py:2690, s19_app/tui/services/artifact_diff_report_service.py:2691, s19_app/tui/services/artifact_diff_report_service.py:2692, s19_app/tui/services/artifact_diff_report_service.py:2693, s19_app/tui/services/artifact_diff_report_service.py:2694, s19_app/tui/services/artifact_diff_report_service.py:2701, s19_app/tui/services/artifact_diff_report_service.py:2711, s19_app/tui/services/artifact_diff_report_service.py:2716, s19_app/tui/services/artifact_diff_report_service.py:2729, s19_app/tui/services/artifact_diff_report_service.py:2731, s19_app/tui/services/artifact_diff_report_service.py:2734, s19_app/tui/services/artifact_diff_report_service.py:2735, s19_app/tui/services/artifact_diff_report_service.py:2736 |
| `_render_full_cal_html` | `format_report_utc` | s19_app/tui/services/artifact_diff_report_service.py:2551 |
| `_render_full_cal_html` | `render_html_document` | s19_app/tui/services/artifact_diff_report_service.py:2766 |
| `_render_full_cal_markdown` | `format_report_utc` | s19_app/tui/services/artifact_diff_report_service.py:2776 |
| `_render_mac_html` | `_render_mac_html_row` | s19_app/tui/services/artifact_diff_report_service.py:743 |
| `_render_mac_html` | `escape_html` | s19_app/tui/services/artifact_diff_report_service.py:676, s19_app/tui/services/artifact_diff_report_service.py:682, s19_app/tui/services/artifact_diff_report_service.py:794, s19_app/tui/services/artifact_diff_report_service.py:799, s19_app/tui/services/artifact_diff_report_service.py:807, s19_app/tui/services/artifact_diff_report_service.py:827, s19_app/tui/services/artifact_diff_report_service.py:829, s19_app/tui/services/artifact_diff_report_service.py:831 |
| `_render_mac_html` | `format_report_utc` | s19_app/tui/services/artifact_diff_report_service.py:643 |
| `_render_mac_html` | `render_callout` | s19_app/tui/services/artifact_diff_report_service.py:834 |
| `_render_mac_html` | `render_details_card` | s19_app/tui/services/artifact_diff_report_service.py:811 |
| `_render_mac_html` | `render_footer` | s19_app/tui/services/artifact_diff_report_service.py:860 |
| `_render_mac_html` | `render_html_document` | s19_app/tui/services/artifact_diff_report_service.py:862 |
| `_render_mac_html` | `render_kpi_strip` | s19_app/tui/services/artifact_diff_report_service.py:704 |
| `_render_mac_html` | `render_pill` | s19_app/tui/services/artifact_diff_report_service.py:697, s19_app/tui/services/artifact_diff_report_service.py:808 |
| `_render_mac_html` | `render_report_header` | s19_app/tui/services/artifact_diff_report_service.py:841 |
| `_render_mac_html` | `render_stacked_bar_svg` | s19_app/tui/services/artifact_diff_report_service.py:712 |
| `_render_mac_html` | `render_status_filter` | s19_app/tui/services/artifact_diff_report_service.py:757 |
| `_render_mac_html` | `render_toc` | s19_app/tui/services/artifact_diff_report_service.py:851 |
| `_render_mac_html_row` | `escape_html` | s19_app/tui/services/artifact_diff_report_service.py:616, s19_app/tui/services/artifact_diff_report_service.py:617, s19_app/tui/services/artifact_diff_report_service.py:618, s19_app/tui/services/artifact_diff_report_service.py:619, s19_app/tui/services/artifact_diff_report_service.py:620, s19_app/tui/services/artifact_diff_report_service.py:621, s19_app/tui/services/artifact_diff_report_service.py:632, s19_app/tui/services/artifact_diff_report_service.py:636, s19_app/tui/services/artifact_diff_report_service.py:637 |
| `_render_mac_html_row` | `render_pill` | s19_app/tui/services/artifact_diff_report_service.py:615 |
| `_render_mac_markdown` | `format_report_utc` | s19_app/tui/services/artifact_diff_report_service.py:493 |
| `compose_before_after_report` | `generate_diff_report_html` | s19_app/tui/services/before_after_service.py:412 |
| `generate_cdfx_import_report_html` | `_render_cdfx_html` | s19_app/tui/services/artifact_diff_report_service.py:2224 |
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

- `_render_a2l_html`: s19_app/tui/services/artifact_diff_report_service.py:1469
- `_render_a2l_markdown`: s19_app/tui/services/artifact_diff_report_service.py:1402
- `_render_cdfx_markdown`: s19_app/tui/services/artifact_diff_report_service.py:2156
- `_render_full_cal_html`: s19_app/tui/services/artifact_diff_report_service.py:2921
- `_render_full_cal_markdown`: s19_app/tui/services/artifact_diff_report_service.py:2896
- `_render_mac_html`: s19_app/tui/services/artifact_diff_report_service.py:989
- `_render_mac_markdown`: s19_app/tui/services/artifact_diff_report_service.py:927
- `compose_before_after_report`: s19_app/tui/app/reports.py:305
- `generate_cdfx_import_report_html`: s19_app/tui/app/patch.py:2777, s19_app/tui/services/report_hub_service.py:1444 (ref)
- `generate_check_report_html`: s19_app/tui/services/check_report_service.py:1412
- `generate_check_report_md`: s19_app/tui/services/check_report_service.py:1402
- `generate_diff_report_html`: s19_app/tui/app/reports.py:1648, s19_app/tui/services/report_hub_service.py:1198 (ref), s19_app/tui/services/report_hub_service.py:1230 (ref)
