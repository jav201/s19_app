# Reports calm-dark parity, increment 1 graph

The prototype is this graph only, defining the new pure-stdlib leaf module `s19_app/tui/services/report_style.py` consumed by increments 2 through 5. Shared interfaces: all public dataclasses, constants, and render helpers below.

## Nodes

format_report_utc
req: R-RPT-THEME.1, R-RPT-THEME.4
in: Optional[datetime] ts
out: str formatted_utc
func: formats `ts` (defaulting to current UTC datetime when `None`) into `YYYY-MM-DD HH:MM:SS UTC` by converting timezone-aware inputs via `.astimezone(timezone.utc)` and treating naive inputs as UTC
examples: (T-1) `datetime(2026, 12, 15, 6, 42, 8, tzinfo=timezone(timedelta(hours=-5)))` -> `"2026-12-15 11:42:08 UTC"`; naive `datetime(2026, 12, 15, 11, 42, 8)` -> `"2026-12-15 11:42:08 UTC"`
module: s19_app/tui/services/report_style.py

escape_html
req: R-RPT-THEME.1, R-RPT-THEME.5
in: object value; Optional[int] limit; bool preserve_newlines
out: str escaped
func: converts `value` to string (`""` for `None`), replaces `\r`/`\n`/`\t` with space unless `preserve_newlines` is true (where `\r\n` and `\r` normalize to `\n` and `\n`/`\t` survive), replaces dropped Unicode categories (`Cc`, `Cf`, `Cs`, `Zl`, `Zp`) with `\ufffd`, clamps non-positive `limit` to `""`, truncates strings longer than positive `limit` with `...`, and applies `html.escape(..., quote=True)`
examples: (T-2) `"<script>alert('x')</script>"` -> `"&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;"`; `"a\x00\u202eb"` -> `"a\ufffd\ufffdb"`; `limit=0` -> `""`
module: s19_app/tui/services/report_style.py

render_html_document
req: R-RPT-THEME.2, R-RPT-THEME.3, R-RPT-THEME.5, R-RPT-THEME.10
in: str title; str body_html; str extra_css; bool light_default; bool compact_css
out: str html_doc
func: emits a complete self-contained HTML5 document wrapping `body_html` in `<main class="report-sheet">` with escaped `<title>`, Calm Dark `:root` tokens and `@media print` Paper Light override (`REPORT_BASE_CSS` or `REPORT_MINIMAL_CSS`), optional `REPORT_LIGHT_ROOT_CSS` when `light_default=True`, and `extra_css` sanitized to neutralize any case-insensitive `</style` or `<script` breakout sequence; contains zero `<script>` tags and zero external URLs
examples: (T-3) default `light_default=False` -> includes `--bg: #0a0e1b`, `@media print`, `--bg: #ffffff !important`, zero `<script`; `light_default=True` -> emits `:root` Paper Light `--bg: #ffffff`; `extra_css="</STYLE><script>x</script>"` -> neutralized with zero raw `</style` or `<script`
module: s19_app/tui/services/report_style.py

render_report_header
req: R-RPT-THEME.6
in: str eyebrow; str title; Sequence[Tuple[str, str]] meta_items; str stamp_text; str stamp_tone
out: str header_html
func: emits `<header class="report-header">` containing escaped eyebrow, `<h1>`, key-value metadata spans, and optional `.status-stamp stamp-<tone>` with `stamp_tone` validated against `VALID_TONES` (fallback `"neutral"`)
examples: (T-4) `stamp_tone="ok"` -> `stamp-ok`; hostile `stamp_tone='err" onclick=alert(1)'` -> `stamp-neutral` with escaped `title`
module: s19_app/tui/services/report_style.py

render_toc
req: R-RPT-THEME.6
in: Sequence[Tuple[str, str]] items; str label
out: str toc_html
func: emits `<nav class="toc" aria-label="Report sections">` with sanitized `#<slug>` links and escaped labels; returns `""` for empty `items` and sanitizes anchor ids to `[A-Za-z0-9_-]` prefixed with `sec-` when invalid
examples: (T-5) `[("runs", "Diff Runs")]` -> `<a href="#runs">Diff Runs</a>`; `[("javascript:alert(1)", "<b>X</b>")]` -> safe `#sec-...` href and escaped `&lt;b&gt;X&lt;/b&gt;`; `[]` -> `""`
module: s19_app/tui/services/report_style.py

render_kpi_strip
req: R-RPT-THEME.6
in: Sequence[KpiCard] cards
out: str kpi_html
func: emits `<div class="kpi-grid">` containing `.kpi-card kpi-<tone>` tiles with escaped label, value, and optional subtitle; validates `tone` against `VALID_TONES` (fallback `"neutral"`); returns `""` when `cards` is empty
examples: (T-6) `[KpiCard("Changed", "25 B", "5 runs", "warn")]` -> `.kpi-card.kpi-warn` with escaped text; invalid tone -> `kpi-neutral`
module: s19_app/tui/services/report_style.py

render_pill
req: R-RPT-THEME.6
in: str label; str tone; str glyph
out: str pill_html
func: emits `<span class="pill pill-<tone>">` with optional escaped glyph and escaped label; validates `tone` against `VALID_TONES | {"kind"}` (fallback `"neutral"`)
examples: (T-7) `render_pill("PASS", "ok", glyph="✓")` -> `<span class="pill pill-ok">✓ PASS</span>`; unknown tone -> `pill-neutral`
module: s19_app/tui/services/report_style.py

render_callout
req: R-RPT-THEME.6
in: str title; str body_html; str tone
out: str callout_html
func: emits `<div class="callout callout-<tone>">` with escaped `.callout-title` and trusted pre-escaped `body_html`; validates `tone` against `{"ok", "warn", "err", "info", "neutral"}` (fallback `"info"`)
examples: (T-8) `render_callout("Refusals", "<p>None.</p>", "err")` -> `.callout.callout-err`; invalid tone -> `callout-info`
module: s19_app/tui/services/report_style.py

render_footer
req: R-RPT-THEME.6
in: Sequence[str] items
out: str footer_html
func: emits `<footer class="report-footer">` containing one escaped `<span>` per non-empty item; returns `""` when no non-empty items exist
examples: (T-9) `["s19_app", "2026-12-15 11:42:08 UTC"]` -> two escaped spans inside `<footer class="report-footer">`
module: s19_app/tui/services/report_style.py

render_stacked_bar_svg
req: R-RPT-THEME.7
in: Sequence[BarSegment] segments; str total_label; str aria_label
out: str svg_panel_html
func: renders a `.viz-panel` with inline `<svg role="img" viewBox="0 0 600 22">` proportional `<rect>` segments using whitelisted semantic SVG classes (`svg-a2l`, `svg-mac`, `svg-raw`, `svg-ok`, `svg-warn`, `svg-err`, `svg-muted-bar`) and legend; clamps negative counts to 0 and renders an empty track with zero division errors when total is 0
examples: (T-10) `[BarSegment("A2L", 24, "svg-a2l"), BarSegment("Raw", 6, "svg-raw")]` -> 80% / 20% rects; `[BarSegment("Empty", 0, "svg-ok")]` -> empty `.svg-track`, no exception
module: s19_app/tui/services/report_style.py

render_limit_gauge_svg
req: R-RPT-THEME.7
in: Optional[float] lo; Optional[float] hi; Optional[float] val_a; Optional[float] val_b; Optional[float] ext_lo; Optional[float] ext_hi; str unit; str symbol
out: str gauge_svg_html
func: renders a compact inline `<svg role="img" viewBox="0 0 180 28">` limit ruler with legal `[lo, hi]` rail, optional extended `[ext_lo, ext_hi]` rail, baseline marker `val_a`, target marker `val_b`, delta connector, and explicit overflow cue (`<` or `>` with `.svg-dot-err`) when `val_b` falls outside `[lo, hi]`; returns neutral `"—"` span without crashing or emitting `NaN` when limits are missing, inverted, or non-finite
examples: (T-11) `lo=0, hi=100, val_a=40, val_b=120` -> `.svg-dot-err` + `>` overflow marker; `lo=float("nan"), hi=10` -> neutral span with zero `NaN`
module: s19_app/tui/services/report_style.py

render_diverging_heatmap
req: R-RPT-THEME.8
in: str title; str subtitle; Sequence[str] x_headers; Sequence[str] y_headers; Sequence[Sequence[Optional[float]]] values; Sequence[Sequence[Optional[float]]] deltas; str unit
out: str heatmap_html
func: renders a `.hm-card` diverging 2D map table classifying each finite cell delta into `hm-neg2`, `hm-neg1`, `hm-zero`, `hm-pos1`, or `hm-pos2` normalized by maximum finite `abs(delta)`; renders missing or non-finite values/deltas as neutral `hm-zero` with `—`; returns `""` for empty matrices
examples: (T-12) deltas `[[-10.0, -2.0], [0.0, 10.0]]` -> classes `hm-neg2`, `hm-neg1`, `hm-zero`, `hm-pos2`; `deltas=[[float("nan")]]` -> `hm-zero`
module: s19_app/tui/services/report_style.py

render_details_card
req: R-RPT-THEME.9
in: str summary_html; str body_html; str tone; bool open_by_default; str status_attr
out: str details_html
func: emits `<details class="item-card card-<tone>"[ open][ data-status="<safe_status>"]><summary><span class="chev"></span>...</summary><div class="item-body">...</div></details>` validating `tone` and scrubbing `status_attr` to lowercase `[a-z0-9_-]`
examples: (T-13) `open_by_default=True, status_attr="blocked"` -> `<details class="item-card card-err" open data-status="blocked">`; `open_by_default=False, status_attr="ready"` -> no `open` attribute
module: s19_app/tui/services/report_style.py

render_status_filter
req: R-RPT-THEME.9
in: str group_id; Sequence[FilterOption] options; str items_html; str label
out: Tuple[str, str] css_and_html
func: returns `(filter_css, filter_html)` with hidden `.sr-ctrl` radio inputs, `.filter-bar` labels, and `.filter-items` wrapper using sanitized lowercase slugs `[a-z0-9-]+`, generating pure-CSS `:checked` visibility rules plus `@media print` unhide rule and zero `<script>` tags; returns `("", items_html)` when `options` is empty
examples: (T-14) `group_id="cdfx", options=[FilterOption("all", "All", 4, True), FilterOption("blocked", "Blocked", 1, False, ("blocked",))]` -> radio CSS hiding non-blocked items when `#flt-cdfx-blocked:checked` and `@media print` showing all `[data-status]` items
module: s19_app/tui/services/report_style.py
