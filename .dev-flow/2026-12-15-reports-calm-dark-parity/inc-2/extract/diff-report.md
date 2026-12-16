# Code-Wire extractor report

- Marks found: 15
- Graph nodes parsed: 15
- Real calls between marked nodes: 12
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
