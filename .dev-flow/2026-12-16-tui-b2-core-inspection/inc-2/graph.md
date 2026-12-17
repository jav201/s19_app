# TUI Design 0.8.0 Batch 2, increment 2 graph

The prototype is this graph only, written as the differences from increment 1 (`5b148fdd5`), updated for E3 findings F-1 through F-5. Three source files are touched (`<= 4` budget): `s19_app/tui/app/shared.py`, `s19_app/tui/styles.tcss`, and `s19_app/tui/services/validation_service.py`. Import invariant (F-5): `shared.py:31` adds `RED` strictly from `..insight_style` (NOT `...render.format`, preserving `tests/test_import_census.py::MEASURED_FORMAT_CONSUMERS`); `validation_service.py` stays on `...render.format` (`LLR-004.3`). Standing-test contract updates (2 existing tests referencing legacy raw ANSI strings): (1) `tests/test_u2_inc5_static_gates_part2.py:143-145` keeps `("!", "orange3")` unchanged (`R-U2.25`) and updates the three companion `_mac_status_glyph` style assertions to `GREEN`, `RED`, `DGRAY`; (2) `tests/test_tui_directionb.py:7743` (`test_at_038c_a2l_error_row_keeps_severity_style`) compares against `_severity_style(ValidationSeverity.ERROR)` matching its docstring and `test_tui_a2l_issue_recolor.py`. CSS invariant: all 794 baseline rules in `styles.tcss` remain 100% untouched (`test_r_tb1_6` stays green); the single `.datatable--fixed` rule appends in the Batch 2 tail using `$odd-row` (`0` raw hexes, `test_r_tb1_2` stays green). Zero new hex literals introduced (`test_tui_patch_json.py` stays green); frozen core engines untouched; 0 new `S19TuiApp` attributes or bindings.

## Nodes

_severity_style
req: R-TB2.5
in: ValidationSeverity severity
out: str rich_style
func: looks up `severity` in module-level `_SEVERITY_TO_RICH_STYLE` (default `""` for unknown/None inputs) updated to Calm Dark WCAG AA tokens imported from `..insight_style` (`from ..insight_style import CYAN, DGRAY, GREEN, LABEL, RED, VALUE`): `OK -> GREEN "#54efae"` (10.63-13.13:1), `ERROR -> RED "#fd8383"` (6.49-8.02:1), `WARNING -> "orange3"` (5.46-6.74:1 preserving `AT-N8-07`/`R-U2.25` continuity), `INFO -> VALUE "#e9e9e9"` (12.83-15.85:1 preserving the A2L/MAC Legend `"White"` contract and keeping the `CYAN` Address column distinct on `OUT_OF_IMAGE` MAC rows per F-2), `NEUTRAL -> DGRAY "#969aad"` (5.58-6.89:1); alongside module constants `_MAC_GLYPH_PARSE_ERROR = ("✗", RED)`, `_MAC_GLYPH_OUT_OF_IMAGE = ("!", "orange3")`, `_MAC_GLYPH_IN_IMAGE = ("✓", GREEN)`, `_MAC_GLYPH_UNCHECKED = ("·", DGRAY)` consumed by `s19_app/tui/app/mac_view.py:92::_mac_status_glyph` and `s19_app/tui/app/shell.py:79::_MAC_COPY_GLYPHS` so every validation severity and MAC glyph clears WCAG AA (`>= 4.5:1`) across all four Calm Dark surfaces (`#0a0e1b`, `#0f1525`, `#131a2c`, `#1b233a`)
examples: (T-1) `_severity_style(ValidationSeverity.ERROR) == "#fd8383"`, `_severity_style(ValidationSeverity.OK) == "#54efae"`, `_severity_style(ValidationSeverity.WARNING) == "orange3"`, `_severity_style(ValidationSeverity.INFO) == "#e9e9e9"`, `_severity_style(ValidationSeverity.NEUTRAL) == "#969aad"`, `_severity_style(None) == ""`, `_mac_status_glyph("ERR_PARSE", "no") == ("✗", "#fd8383")`, `_mac_status_glyph("OK", "yes") == ("✓", "#54efae")`, `_mac_status_glyph("OK", "no") == ("!", "orange3")`, `_mac_status_glyph("OK", "n/a") == ("·", "#969aad")`
module: s19_app/tui/app/shared.py

datatable_fixed_surface_css
req: R-TB2.5
in: DataTable fixed columns (`.datatable--fixed`) under `CALM_DARK_THEME`
out: CSS rule setting `background: $odd-row;`
func: appends `DataTable > .datatable--fixed { background: $odd-row; }` under the Batch 2 section tail of `s19_app/tui/styles.tcss` (preserving all 794 baseline rules in `test_r_tb1_6` and using zero raw hex literals per `test_r_tb1_2`), replacing Textual 8's default `$secondary-muted` (`#2c495e`, where `ERROR`/`NEUTRAL`/`WARNING` failed WCAG AA at 2.93-3.94:1 on `#a2l_tags_list` `fixed_columns=2`) with `$odd-row` (`#131a2c`, lifting every severity to 6.07-15.85:1 unfocused and 5.42-14.24:1 focused)
examples: (T-2) live `#a2l_tags_list` (`fixed_columns=2`) with ERROR/WARNING/INFO/NEUTRAL/OK rows renders fixed `Address`/`Length` cells over `#131a2c` (unfocused) / `#1e2436` (focused) with CR >= 4.5:1 on every severity
module: s19_app/tui/styles.tcss

build_mac_coverage_strip
req: R-TB2.6
in: Optional[CoverageMetrics] coverage; int bar_width = _MAC_STRIP_BAR_WIDTH
out: Text strip
func: passes `floor=True` into `microbar(cov.mac_in_s19_pct() / 100.0, bar_width, style=GREEN, floor=True)` so non-zero in-image coverage below half a bar cell (e.g. `1 of 100`, `frac = 0.01`) paints at least one filled `█` cell in `GREEN` while `coverage=None`, `0 of 0`, `0 of 100`, and `mac_total == 0` with `mac_in_s19 > 0` (`frac == 0.0`) remain strictly empty `░░░░░`, `bar_width=0` emits 0 bar cells, and `mac_in_s19 > mac_total` clamps cleanly to `bar_width` filled cells (C-17 markup-safe via `Text.append` / `append_text`)
examples: (T-3) `build_mac_coverage_strip(None).plain` has `"0 of 0 ░░░░░"`, `CoverageMetrics(mac_total=100, mac_in_s19=1)` has `"1 of 100 █░░░░"` with `GREEN` span on `█`, `CoverageMetrics(mac_total=100, mac_in_s19=0)` has `"0 of 100 ░░░░░"`, `CoverageMetrics(mac_total=10, mac_in_s19=15)` has `"15 of 10 █████"`, and `bar_width=0` emits no `█`/`░` cells
module: s19_app/tui/services/validation_service.py
