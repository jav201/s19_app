# TUI Design 0.8.0 Batch 2, increment 2 graph

The prototype is this graph only, written as the differences from increment 1 (`5b148fdd5`). Two source files are touched: `s19_app/tui/app/shared.py` and `s19_app/tui/services/validation_service.py`. Standing-test contract updates (2 existing tests referencing legacy raw ANSI strings): (1) `tests/test_u2_inc5_static_gates_part2.py:143-145` keeps `("!", "orange3")` unchanged (`R-U2.25`) and updates the three companion `_mac_status_glyph` style assertions to `GREEN`, `RED`, `DGRAY`; (2) `tests/test_tui_directionb.py:7743` (`test_at_038c_a2l_error_row_keeps_severity_style`) compares against `_severity_style(ValidationSeverity.ERROR)` matching its docstring and `test_tui_a2l_issue_recolor.py`. Zero new hex literals introduced (`GREEN`, `RED`, `CYAN`, `DGRAY` already live in `s19_app/tui/insight_style.py`, so `test_tui_patch_json.py` stays green); frozen core engines untouched; 0 new `S19TuiApp` attributes or bindings.

## Nodes

_severity_style
req: R-TB2.5
in: ValidationSeverity severity
out: str rich_style
func: looks up `severity` in module-level `_SEVERITY_TO_RICH_STYLE` updated to Calm Dark WCAG AA tokens imported from `..insight_style` (`OK -> GREEN "#54efae"` 10.63-13.13:1, `ERROR -> RED "#fd8383"` 6.49-8.02:1, `WARNING -> "orange3"` 5.46-6.74:1 preserving `AT-N8-07`/`R-U2.25` continuity, `INFO -> CYAN "#7dd3fc"` 9.34-11.54:1, `NEUTRAL -> DGRAY "#969aad"` 5.58-6.89:1); alongside module constants `_MAC_GLYPH_PARSE_ERROR = ("✗", RED)`, `_MAC_GLYPH_OUT_OF_IMAGE = ("!", "orange3")`, `_MAC_GLYPH_IN_IMAGE = ("✓", GREEN)`, `_MAC_GLYPH_UNCHECKED = ("·", DGRAY)` so every validation severity and MAC glyph passes WCAG AA (`>= 4.5:1`) across all four Calm Dark surfaces (`#0a0e1b`, `#0f1525`, `#131a2c`, `#1b233a`)
examples: (T-1) `_severity_style(ValidationSeverity.ERROR) == "#fd8383"`, `_severity_style(ValidationSeverity.OK) == "#54efae"`, `_severity_style(ValidationSeverity.WARNING) == "orange3"`, `_severity_style(ValidationSeverity.INFO) == "#7dd3fc"`, `_severity_style(ValidationSeverity.NEUTRAL) == "#969aad"`, `_MAC_GLYPH_UNCHECKED == ("·", "#969aad")`
module: s19_app/tui/app/shared.py

build_mac_coverage_strip
req: R-TB2.6
in: Optional[CoverageMetrics] coverage; int bar_width = _MAC_STRIP_BAR_WIDTH
out: Text strip
func: passes `floor=True` into `microbar(cov.mac_in_s19_pct() / 100.0, bar_width, style=GREEN, floor=True)` so non-zero in-image coverage below half a bar cell (e.g. `1 of 100`, `frac = 0.01`) paints at least one filled `█` cell in `GREEN` while `0 of 0` and `0 of N` (`frac == 0.0`) remain strictly empty `░░░░░` (C-17 markup-safe via `Text.append` / `append_text`)
examples: (T-2) `build_mac_coverage_strip(CoverageMetrics(mac_total=100, mac_in_s19=1)).plain` contains `"1 of 100 █░░░░"`; `build_mac_coverage_strip(CoverageMetrics(mac_total=100, mac_in_s19=0)).plain` contains `"0 of 100 ░░░░░"`
module: s19_app/tui/services/validation_service.py
