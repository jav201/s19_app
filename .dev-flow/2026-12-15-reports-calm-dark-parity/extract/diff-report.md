# Code-Wire extractor report

- Marks found: 69
- Graph nodes parsed: 69
- Real calls between marked nodes: 188
- Findings: 0 (0 drift, 0 info)
- Ambiguous call resolutions (a name matched several defs): 63
- Files that failed to parse: 0

Type normalisation: spaces and quotes dropped; `List/Dict/Tuple/Set` -> builtins; `X | None` and graph `X?` -> `Optional[X]`; graph `(Callable) A->B` -> `Callable[[A], B]`; graph `tuple(A a, B b)` -> `tuple[A, B]`. A bare graph container (`dict`) against a parameterised code type (`dict[str, Any]`) is info (loose match), not drift.

Call resolution is name-based (`f()`, `Class()` -> `__init__`, `self.m()`, `x.m()` -> top-level `m` or a marked method `m`); dynamic calls and callables passed as values are not seen. Tests excluded.

## Counts

| Kind | Count |
|---|---|

## Real calls between marked nodes

| Caller | Callee | Sites |
|---|---|---|
| `_dispatch_single_report` | `_build_flow_report_state` | s19_app/tui/services/report_hub_service.py:1541 |
| `_dispatch_single_report` | `_generate_ab_diff_item` | s19_app/tui/services/report_hub_service.py:1582 |
| `_dispatch_single_report` | `_generate_before_after_item` | s19_app/tui/services/report_hub_service.py:1578 |
| `_dispatch_single_report` | `_generate_check_report_item` | s19_app/tui/services/report_hub_service.py:1586 |
| `_dispatch_single_report` | `_generate_project_item` | s19_app/tui/services/report_hub_service.py:1574 |
| `_dispatch_single_report` | `_render_a2l_html` | s19_app/tui/services/artifact_diff_report_service.py:1469 |
| `_dispatch_single_report` | `_render_a2l_markdown` | s19_app/tui/services/artifact_diff_report_service.py:1402 |
| `_dispatch_single_report` | `_render_cdfx_markdown` | s19_app/tui/services/artifact_diff_report_service.py:2156 |
| `_dispatch_single_report` | `_render_full_cal_html` | s19_app/tui/services/artifact_diff_report_service.py:2921 |
| `_dispatch_single_report` | `_render_full_cal_markdown` | s19_app/tui/services/artifact_diff_report_service.py:2896 |
| `_dispatch_single_report` | `_render_mac_html` | s19_app/tui/services/artifact_diff_report_service.py:989 |
| `_dispatch_single_report` | `_render_mac_markdown` | s19_app/tui/services/artifact_diff_report_service.py:927 |
| `_dispatch_single_report` | `compose_flow_report_html` | s19_app/tui/services/report_hub_service.py:1527 |
| `_dispatch_single_report` | `generate_cdfx_import_report_html` | s19_app/tui/services/report_hub_service.py:1641 (ref) |
| `_generate_ab_diff_item` | `generate_diff_report_html` | s19_app/tui/services/report_hub_service.py:1300 (ref) |
| `_generate_before_after_item` | `generate_diff_report_html` | s19_app/tui/services/report_hub_service.py:1265 (ref) |
| `_generate_check_report_item` | `generate_check_report_html` | s19_app/tui/services/report_hub_service.py:1398 |
| `_generate_check_report_item` | `generate_check_report_md` | s19_app/tui/services/report_hub_service.py:1370 |
| `_h` | `escape_html` | s19_app/tui/services/flow_report_service.py:1153 |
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
| `build_report_catalog` | `_evaluate_check_report_entry` | s19_app/tui/services/report_hub_service.py:737 |
| `build_report_catalog` | `_evaluate_project_entry` | s19_app/tui/services/report_hub_service.py:734 |
| `compose_before_after_report` | `generate_diff_report_html` | s19_app/tui/services/before_after_service.py:412 |
| `compose_chain_set_report_html` | `escape_html` | s19_app/tui/services/flow_execution_service.py:2776, s19_app/tui/services/flow_execution_service.py:2777, s19_app/tui/services/flow_execution_service.py:2791, s19_app/tui/services/flow_execution_service.py:2793, s19_app/tui/services/flow_execution_service.py:2794, s19_app/tui/services/flow_execution_service.py:2798, s19_app/tui/services/flow_execution_service.py:2818, s19_app/tui/services/flow_execution_service.py:2825, s19_app/tui/services/flow_execution_service.py:2855, s19_app/tui/services/flow_execution_service.py:2858, s19_app/tui/services/flow_execution_service.py:2870, s19_app/tui/services/flow_execution_service.py:2876, s19_app/tui/services/flow_execution_service.py:2903, s19_app/tui/services/flow_execution_service.py:2904, s19_app/tui/services/flow_execution_service.py:2905, s19_app/tui/services/flow_execution_service.py:2914, s19_app/tui/services/flow_execution_service.py:2918, s19_app/tui/services/flow_execution_service.py:2919, s19_app/tui/services/flow_execution_service.py:2931, s19_app/tui/services/flow_execution_service.py:2944, s19_app/tui/services/flow_execution_service.py:2945, s19_app/tui/services/flow_execution_service.py:2961, s19_app/tui/services/flow_execution_service.py:2965 |
| `compose_chain_set_report_html` | `format_report_utc` | s19_app/tui/services/flow_execution_service.py:2658 |
| `compose_chain_set_report_html` | `render_callout` | s19_app/tui/services/flow_execution_service.py:2842, s19_app/tui/services/flow_execution_service.py:2880 |
| `compose_chain_set_report_html` | `render_footer` | s19_app/tui/services/flow_execution_service.py:2970 |
| `compose_chain_set_report_html` | `render_html_document` | s19_app/tui/services/flow_execution_service.py:2978 |
| `compose_chain_set_report_html` | `render_kpi_strip` | s19_app/tui/services/flow_execution_service.py:2718 |
| `compose_chain_set_report_html` | `render_pill` | s19_app/tui/services/check_report_service.py:996, s19_app/tui/services/check_report_service.py:998, s19_app/tui/services/check_report_service.py:999, s19_app/tui/services/diff_report_service.py:2649, s19_app/tui/services/flow_execution_service.py:2769, s19_app/tui/services/flow_execution_service.py:2875, s19_app/tui/services/flow_report_service.py:1184, s19_app/tui/services/flow_report_service.py:1186, s19_app/tui/services/flow_report_service.py:1188, s19_app/tui/services/flow_report_service.py:1190, s19_app/tui/services/flow_report_service.py:1196, s19_app/tui/services/flow_report_service.py:1198, s19_app/tui/services/flow_report_service.py:1199 |
| `compose_chain_set_report_html` | `render_report_header` | s19_app/tui/services/flow_execution_service.py:2710 |
| `compose_chain_set_report_html` | `render_toc` | s19_app/tui/services/flow_execution_service.py:2717 |
| `compose_flow_report_html` | `_h` | s19_app/tui/services/flow_report_service.py:1209, s19_app/tui/services/flow_report_service.py:1216, s19_app/tui/services/flow_report_service.py:1389, s19_app/tui/services/flow_report_service.py:1390, s19_app/tui/services/flow_report_service.py:1409, s19_app/tui/services/flow_report_service.py:1420, s19_app/tui/services/flow_report_service.py:1424, s19_app/tui/services/flow_report_service.py:1441, s19_app/tui/services/flow_report_service.py:1447, s19_app/tui/services/flow_report_service.py:1485, s19_app/tui/services/flow_report_service.py:1487, s19_app/tui/services/flow_report_service.py:1498, s19_app/tui/services/flow_report_service.py:1500, s19_app/tui/services/flow_report_service.py:1501, s19_app/tui/services/flow_report_service.py:1511, s19_app/tui/services/flow_report_service.py:1521, s19_app/tui/services/flow_report_service.py:1523, s19_app/tui/services/flow_report_service.py:1532, s19_app/tui/services/flow_report_service.py:1534, s19_app/tui/services/flow_report_service.py:1535, s19_app/tui/services/flow_report_service.py:1540, s19_app/tui/services/flow_report_service.py:1573, s19_app/tui/services/flow_report_service.py:1589, s19_app/tui/services/flow_report_service.py:1592, s19_app/tui/services/flow_report_service.py:1593, s19_app/tui/services/flow_report_service.py:1594, s19_app/tui/services/flow_report_service.py:1618, s19_app/tui/services/flow_report_service.py:1644, s19_app/tui/services/flow_report_service.py:1646, s19_app/tui/services/flow_report_service.py:1671, s19_app/tui/services/flow_report_service.py:1692, s19_app/tui/services/flow_report_service.py:1731, s19_app/tui/services/flow_report_service.py:1737, s19_app/tui/services/flow_report_service.py:1738, s19_app/tui/services/flow_report_service.py:1761, s19_app/tui/services/flow_report_service.py:1767, s19_app/tui/services/flow_report_service.py:1772, s19_app/tui/services/flow_report_service.py:1778, s19_app/tui/services/flow_report_service.py:1788, s19_app/tui/services/flow_report_service.py:1791, s19_app/tui/services/flow_report_service.py:1792, s19_app/tui/services/flow_report_service.py:1802, s19_app/tui/services/flow_report_service.py:1811, s19_app/tui/services/flow_report_service.py:1814, s19_app/tui/services/flow_report_service.py:1838, s19_app/tui/services/flow_report_service.py:1849 |
| `compose_flow_report_html` | `format_report_utc` | s19_app/tui/services/flow_report_service.py:1238 |
| `compose_flow_report_html` | `render_callout` | s19_app/tui/services/flow_report_service.py:1275, s19_app/tui/services/flow_report_service.py:1605, s19_app/tui/services/flow_report_service.py:1631, s19_app/tui/services/flow_report_service.py:1862 |
| `compose_flow_report_html` | `render_footer` | s19_app/tui/services/flow_report_service.py:1264 |
| `compose_flow_report_html` | `render_html_document` | s19_app/tui/services/flow_report_service.py:1272, s19_app/tui/services/flow_report_service.py:1871 |
| `compose_flow_report_html` | `render_kpi_strip` | s19_app/tui/services/flow_report_service.py:1312 |
| `compose_flow_report_html` | `render_pill` | s19_app/tui/services/flow_report_service.py:1184, s19_app/tui/services/flow_report_service.py:1186, s19_app/tui/services/flow_report_service.py:1188, s19_app/tui/services/flow_report_service.py:1190, s19_app/tui/services/flow_report_service.py:1196, s19_app/tui/services/flow_report_service.py:1198, s19_app/tui/services/flow_report_service.py:1199, s19_app/tui/services/flow_report_service.py:1383, s19_app/tui/services/flow_report_service.py:1414, s19_app/tui/services/flow_report_service.py:1441, s19_app/tui/services/flow_report_service.py:1645, s19_app/tui/services/flow_report_service.py:1684, s19_app/tui/services/flow_report_service.py:1759, s19_app/tui/services/flow_report_service.py:1844, s19_app/tui/services/flow_report_service.py:1846 |
| `compose_flow_report_html` | `render_report_header` | s19_app/tui/services/flow_report_service.py:1303 |
| `compose_fused_flow_report_html` | `_h` | s19_app/tui/services/flow_fused_report_service.py:531, s19_app/tui/services/flow_fused_report_service.py:544, s19_app/tui/services/flow_fused_report_service.py:547, s19_app/tui/services/flow_fused_report_service.py:557, s19_app/tui/services/flow_fused_report_service.py:574, s19_app/tui/services/flow_fused_report_service.py:575, s19_app/tui/services/flow_fused_report_service.py:584, s19_app/tui/services/flow_fused_report_service.py:594, s19_app/tui/services/flow_fused_report_service.py:595, s19_app/tui/services/flow_fused_report_service.py:613, s19_app/tui/services/flow_fused_report_service.py:616, s19_app/tui/services/flow_fused_report_service.py:617, s19_app/tui/services/flow_fused_report_service.py:622, s19_app/tui/services/flow_fused_report_service.py:641, s19_app/tui/services/flow_report_service.py:1209, s19_app/tui/services/flow_report_service.py:1216 |
| `compose_fused_flow_report_html` | `format_report_utc` | s19_app/tui/services/flow_fused_report_service.py:441 |
| `compose_fused_flow_report_html` | `render_callout` | s19_app/tui/services/flow_fused_report_service.py:454, s19_app/tui/services/flow_fused_report_service.py:639, s19_app/tui/services/flow_fused_report_service.py:649 |
| `compose_fused_flow_report_html` | `render_footer` | s19_app/tui/services/flow_fused_report_service.py:443 |
| `compose_fused_flow_report_html` | `render_html_document` | s19_app/tui/services/flow_fused_report_service.py:451, s19_app/tui/services/flow_fused_report_service.py:658 |
| `compose_fused_flow_report_html` | `render_kpi_strip` | s19_app/tui/services/flow_fused_report_service.py:488 |
| `compose_fused_flow_report_html` | `render_pill` | s19_app/tui/services/flow_fused_report_service.py:528, s19_app/tui/services/flow_fused_report_service.py:546, s19_app/tui/services/flow_fused_report_service.py:568 |
| `compose_fused_flow_report_html` | `render_report_header` | s19_app/tui/services/flow_fused_report_service.py:476 |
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
| `generate_project_report_html` | `_report_filename` | s19_app/tui/services/report_service.py:3316 |
| `generate_project_report_html` | `escape_html` | s19_app/tui/services/report_service.py:3282, s19_app/tui/services/report_service.py:3289, s19_app/tui/services/report_service.py:3437, s19_app/tui/services/report_service.py:3504, s19_app/tui/services/report_service.py:3505, s19_app/tui/services/report_service.py:3506, s19_app/tui/services/report_service.py:3541, s19_app/tui/services/report_service.py:3566, s19_app/tui/services/report_service.py:3567, s19_app/tui/services/report_service.py:3568, s19_app/tui/services/report_service.py:3587, s19_app/tui/services/report_service.py:3602, s19_app/tui/services/report_service.py:3623, s19_app/tui/services/report_service.py:3642, s19_app/tui/services/report_service.py:3643, s19_app/tui/services/report_service.py:3644, s19_app/tui/services/report_service.py:3646, s19_app/tui/services/report_service.py:3647, s19_app/tui/services/report_service.py:3671, s19_app/tui/services/report_service.py:3702, s19_app/tui/services/report_service.py:3714, s19_app/tui/services/report_service.py:3722, s19_app/tui/services/report_service.py:3723, s19_app/tui/services/report_service.py:3725, s19_app/tui/services/report_service.py:3726, s19_app/tui/services/report_service.py:3751, s19_app/tui/services/report_service.py:3779, s19_app/tui/services/report_service.py:3809, s19_app/tui/services/report_service.py:3832, s19_app/tui/services/report_service.py:3874, s19_app/tui/services/report_service.py:3899 |
| `generate_project_report_html` | `format_report_utc` | s19_app/tui/services/report_service.py:3320 |
| `generate_project_report_html` | `render_callout` | s19_app/tui/services/report_service.py:3384, s19_app/tui/services/report_service.py:3449, s19_app/tui/services/report_service.py:3680, s19_app/tui/services/report_service.py:3919 |
| `generate_project_report_html` | `render_footer` | s19_app/tui/services/report_service.py:3358 |
| `generate_project_report_html` | `render_html_document` | s19_app/tui/services/report_service.py:3376, s19_app/tui/services/report_service.py:3928 |
| `generate_project_report_html` | `render_kpi_strip` | s19_app/tui/services/report_service.py:3453 |
| `generate_project_report_html` | `render_pill` | s19_app/tui/services/report_service.py:3268, s19_app/tui/services/report_service.py:3270, s19_app/tui/services/report_service.py:3272, s19_app/tui/services/report_service.py:3273, s19_app/tui/services/report_service.py:3502, s19_app/tui/services/report_service.py:3537, s19_app/tui/services/report_service.py:3590, s19_app/tui/services/report_service.py:3645, s19_app/tui/services/report_service.py:3670 |
| `generate_project_report_html` | `render_report_header` | s19_app/tui/services/report_service.py:3418 |
| `generate_project_report_html` | `render_toc` | s19_app/tui/services/report_service.py:3374, s19_app/tui/services/report_service.py:3911 |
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
| `run_chain_set` | `run_flow` | s19_app/tui/services/flow_execution_service.py:2315 (ref) |
| `run_chain_set` | `write_chain_set_report_outputs` | s19_app/tui/services/flow_execution_service.py:2415, s19_app/tui/services/flow_execution_service.py:2434 |
| `run_flow` | `_report_filename` | s19_app/tui/services/flow_report_service.py:1881 |
| `run_flow` | `compose_flow_report_html` | s19_app/tui/services/flow_report_service.py:1915 |
| `run_flow` | `generate_diff_report_html` | s19_app/tui/services/flow_execution_service.py:1276 |
| `run_flow_over_variants` | `_report_filename` | s19_app/tui/services/flow_report_service.py:1881 |
| `run_flow_over_variants` | `compose_fused_flow_report_html` | s19_app/tui/services/flow_fused_report_service.py:692 |
| `run_flow_over_variants` | `run_flow` | s19_app/tui/services/flow_execution_service.py:1887 (ref) |
| `write_chain_set_report` | `write_chain_set_report_outputs` | s19_app/tui/services/flow_execution_service.py:3084 |
| `write_chain_set_report_outputs` | `_chain_set_report_filename` | s19_app/tui/services/flow_execution_service.py:3060, s19_app/tui/services/flow_execution_service.py:3066 |
| `write_chain_set_report_outputs` | `compose_chain_set_report_html` | s19_app/tui/services/flow_execution_service.py:3050 |

Top-level sites (no marked node above them):

- `ReportsMixin._build_report_session_snapshot`: s19_app/tui/app/reports.py:1916, s19_app/tui/app/reports.py:1976
- `_dispatch_single_report`: s19_app/tui/services/report_hub_service.py:1822
- `_report_filename`: s19_app/tui/services/report_service.py:3134
- `build_report_catalog`: s19_app/tui/app/reports.py:1917, s19_app/tui/services/report_hub_service.py:1766
- `compose_before_after_report`: s19_app/tui/app/reports.py:305
- `generate_cdfx_import_report_html`: s19_app/tui/app/patch.py:2777
- `generate_check_report_html`: s19_app/tui/services/check_report_service.py:1412
- `generate_check_report_md`: s19_app/tui/services/check_report_service.py:1402
- `generate_diff_report_html`: s19_app/tui/app/reports.py:1648
- `run_chain_set`: s19_app/tui/app/core.py:719, s19_app/tui/app/flow.py:624
- `run_flow`: s19_app/tui/app/flow.py:83
