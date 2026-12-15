# Reports calm-dark parity, increment 1 graph

The prototype is this graph plus `inc-1/interfaces.md` (which freezes `@dataclass(frozen=True)` schemas `KpiCard`, `BarSegment`, `FilterOption` and constants `REPORT_BODY_UTC_FORMAT`, `VALID_TONES`, `VALID_PILL_TONES`, `VALID_CALLOUT_TONES`, `VALID_SVG_BAR_CLASSES`, `REPORT_BASE_CSS`, `REPORT_MINIMAL_CSS`, `REPORT_LIGHT_ROOT_CSS`). Updated after E3 review (F-1 through F-11 fixed).

## Entities

[Dataclass: KpiCard]
desc: frozen dataclass(label: str, value: str, sub: str = "", tone: str = "neutral")

[Dataclass: BarSegment]
desc: frozen dataclass(label: str, count: int, css_class: str = "svg-muted-bar")

[Dataclass: FilterOption]
desc: frozen dataclass(key: str, label: str, count: Optional[int] = None, default: bool = False, match_statuses: Tuple[str, ...] = ())

[Constant: REPORT_BODY_UTC_FORMAT]
desc: "%Y-%m-%d %H:%M:%S UTC"

[Constant: VALID_TONES]
desc: frozenset({"ok", "warn", "err", "info", "shift", "neutral", "accent"})

[Constant: VALID_PILL_TONES]
desc: frozenset({"ok", "warn", "err", "info", "shift", "neutral", "accent", "kind"})

[Constant: VALID_CALLOUT_TONES]
desc: frozenset({"ok", "warn", "err", "info", "neutral"})

[Constant: VALID_SVG_BAR_CLASSES]
desc: frozenset({"svg-a2l", "svg-mac", "svg-raw", "svg-ok", "svg-warn", "svg-err", "svg-info", "svg-shift", "svg-muted-bar"})

[Constant: REPORT_BASE_CSS]
desc: Calm Dark + Paper Light print stylesheet (<= 14336 B, LF-only)

[Constant: REPORT_MINIMAL_CSS]
desc: Compact Calm Dark + Paper Light print stylesheet (<= 4096 B, LF-only)

[Constant: REPORT_LIGHT_ROOT_CSS]
desc: Screen Paper Light root override stylesheet (LF-only)

## Nodes

format_report_utc
req: R-RPT-THEME.1, R-RPT-THEME.4
in: Optional[datetime] ts = None
out: str formatted_utc
func: formats `ts` (defaulting to `datetime.now(timezone.utc)` when `None`) into `YYYY-MM-DD HH:MM:SS UTC`; converts timezone-aware inputs (`ts.tzinfo is not None and ts.utcoffset() is not None`) via `.astimezone(timezone.utc)` and treats naive inputs as UTC directly without local timezone shift
examples: (T-1) `datetime(2026, 12, 15, 6, 42, 8, tzinfo=timezone(timedelta(hours=-5)))` -> `"2026-12-15 11:42:08 UTC"`; naive `datetime(2026, 12, 15, 11, 42, 8)` -> `"2026-12-15 11:42:08 UTC"`; `None` -> matches `^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC$`
module: s19_app/tui/services/report_style.py

escape_html
req: R-RPT-THEME.1, R-RPT-THEME.5
in: object value; Optional[int] limit = None; bool preserve_newlines = False
out: str escaped
func: converts `value` to string (`""` for `None`), clamps `limit <= 0` immediately to `""`, caps pre-normalization scan to `max(limit * 8, limit + 64)` when `limit > 0`, normalizes `\r`/`\n`/`\t` to space when `preserve_newlines=False` or normalizes `\r\n`/`\r` to `\n` while exempting `\n` and `\t` from `Cc` replacement when `preserve_newlines=True`, replaces dropped Unicode categories (`Cc`, `Cf`, `Cs`, `Zl`, `Zp`) with `\ufffd`, truncates normalized text longer than positive `limit` to `text[:limit] + "..."`, and applies `html.escape(..., quote=True)`
examples: (T-2) `"<script>alert('x')</script>"` -> `"&lt;script&gt;alert(&#x27;x&#x27;)&lt;/script&gt;"`; `"a\x00\u202eb"` -> `"a\ufffd\ufffdb"`; `"a\r\n\t\x07b", preserve_newlines=True` -> `"a\n\t\ufffdb"`; `"abcdef", limit=3` -> `"abc..."`; `"abc", limit=0` -> `""`
module: s19_app/tui/services/report_style.py

sanitize_extra_css
req: R-RPT-THEME.2, R-RPT-THEME.5
in: str extra_css
out: str safe_css
func: normalizes `\r\n`/`\r` to `\n`, substitutes `\ufffd` for dropped Unicode categories (`Cc`, `Cf`, `Cs`, `Zl`, `Zp` exempting `\n` and `\t`), decodes ASCII CSS backslash escapes (`\00..\7f`), replaces `<` with `\3c ` (eliminating `</style>`, `</st</styleyle>`, and `<script` while preserving `>` child combinators), and repeatedly replaces `@import`, `url(`, `expression(`, `http://`, `https://`, `file://`, `data:`, and non-comment `//` with space so patterns cannot reassemble and adjacent `/* a *//* b */` comments remain intact
examples: (T-3a) `"</st</styleyle>@\69 mport \75 rl(https://evil.test/x.css); \ud800 /* a *//* b */ .a > .b {}"` -> zero `</style`, zero `<script`, zero `@import`, zero `url(`, zero `https://`, UTF-8 encodable, `/* a *//* b */` and `.a > .b` preserved
module: s19_app/tui/services/report_style.py

render_html_document
req: R-RPT-THEME.2, R-RPT-THEME.3, R-RPT-THEME.5, R-RPT-THEME.10, R-RPT-THEME.11
in: str title; str body_html; str extra_css = ""; bool light_default = False; bool compact_css = False
out: str html_doc
func: emits LF-only self-contained HTML5 document wrapping `body_html` in `<main class="report-sheet">` with escaped `<title>`, `REPORT_BASE_CSS` (<= 14,336 B, Calm Dark `:root` + full WCAG-readable `@media print` Paper Light override + byte-diff rose/teal classes) or `REPORT_MINIMAL_CSS` (<= 4,096 B when `compact_css=True`), optional `REPORT_LIGHT_ROOT_CSS` placed after Calm Dark `:root` and outside `@media print` when `light_default=True`, and `sanitize_extra_css(extra_css)`; contains zero `<script>` tags, zero `xmlns` URLs, and zero external URLs
examples: (T-3) default `light_default=False` -> includes `--bg: #0a0e1b`, `@media print`, `color-scheme: light`, `--bg: #ffffff !important`, zero `<script`, zero `http://`; `light_default=True` -> emits `color-scheme: light` and `--bg: #ffffff` in `:root` outside `@media print`; `compact_css=True` -> CSS <= 4096 B and LF-only
module: s19_app/tui/services/report_style.py

render_report_header
req: R-RPT-THEME.6
in: str eyebrow; str title; Sequence[Tuple[str, str]] meta_items = (); str stamp_text = ""; str stamp_tone = "neutral"
out: str header_html
func: emits `<header class="report-header">` with escaped eyebrow, `<h1>`, key-value metadata spans, and optional `.status-stamp stamp-<tone>` validating `stamp_tone` against `VALID_TONES` (fallback `"neutral"`)
examples: (T-4) `stamp_tone="ok"` -> `stamp-ok`; hostile `stamp_tone='err" onclick=alert(1)'` -> `stamp-neutral` with escaped `title`
module: s19_app/tui/services/report_style.py

render_toc
req: R-RPT-THEME.6
in: Sequence[Tuple[str, str]] items; str label = "Sections"
out: str toc_html
func: emits `<nav class="toc" aria-label="Report sections">` containing `<span class="toc-label">` with escaped `label` and `<a href="#<safe_id>">` links with escaped titles; returns `""` for empty `items`; keeps anchor verbatim only when matching `^[A-Za-z][A-Za-z0-9_-]*$` and otherwise replaces invalid runs with `-`, trims `-`, and prefixes `sec-` (fallback `sec-item`)
examples: (T-5) `[("runs", "Diff Runs")]` -> `<a href="#runs">Diff Runs</a>` with escaped `toc-label`; `[("javascript:alert(1)", "<b>X</b>")]` -> `#sec-javascript-alert-1` and `&lt;b&gt;X&lt;/b&gt;`; `[]` -> `""`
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
in: str label; str tone = "neutral"; str glyph = ""
out: str pill_html
func: emits `<span class="pill pill-<tone>">` with optional escaped glyph and escaped label; validates `tone` against `VALID_PILL_TONES` (fallback `"neutral"`)
examples: (T-7) `render_pill("PASS", "ok", glyph="✓")` -> `<span class="pill pill-ok">✓ PASS</span>`; unknown tone -> `pill-neutral`
module: s19_app/tui/services/report_style.py

render_callout
req: R-RPT-THEME.6
in: str title; str body_html; str tone = "info"
out: str callout_html
func: emits `<div class="callout callout-<tone>">` with escaped `.callout-title` and trusted pre-escaped `body_html`; validates `tone` against `VALID_CALLOUT_TONES` (fallback `"info"`)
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
in: Sequence[BarSegment] segments; str total_label = ""; str aria_label = "Breakdown"
out: str svg_panel_html
func: renders a `.viz-panel` with inline `<svg role="img" viewBox="0 0 600 22">` (zero `xmlns` URL) proportional `<rect>` segments using `VALID_SVG_BAR_CLASSES` (fallback `"svg-muted-bar"`) and escaped `aria_label`, `total_label`, and legend labels; coerces non-finite or negative counts to `0`, clamps cumulative width within `600`, and renders empty `.svg-track` cleanly when total is 0
examples: (T-10) `[BarSegment("A2L", 24, "svg-a2l"), BarSegment("Raw", 6, "svg-raw")]` -> 80% / 20% rects; `[BarSegment("<b>X</b>", -5, 'bad" onload=1')]` -> `svg-muted-bar`, escaped label, zero exception
module: s19_app/tui/services/report_style.py

render_limit_gauge_svg
req: R-RPT-THEME.7
in: Optional[float] lo; Optional[float] hi; Optional[float] val_a; Optional[float] val_b; Optional[float] ext_lo = None; Optional[float] ext_hi = None; str unit = ""; str symbol = ""
out: str gauge_svg_html
func: renders inline `<svg role="img" aria-label="Limit gauge for <escaped_symbol>" viewBox="0 0 180 28">` (zero `xmlns` URL) with legal `[lo, hi]` rail, optional finite extended `[ext_lo, ext_hi]` rail (`ext_lo < ext_hi`), optional baseline `val_a`, target `val_b` (CDFX single-value mode when `val_a` is `None`), delta connector when both finite, and explicit overflow marker (`<` or `>` with `.svg-dot-err`) when `val_b` falls outside `[lo, hi]`; uses half-scaled ratio when `hi - lo` overflows float; returns neutral `<span class="muted">—</span>` with zero `NaN` when limits are missing, non-finite, or `hi <= lo`, or when both `val_a` and `val_b` are missing or non-finite
examples: (T-11) `lo=0, hi=100, val_a=40, val_b=120, symbol="T_ENG"` -> `.svg-dot-err` + `>` overflow + `aria-label="Limit gauge for T_ENG"`; `lo=-1e308, hi=1e308, val_a=0.0, val_b=1e308` -> finite coords, zero `NaN`; `lo=10, hi=10` or `val_b=nan, val_a=None` -> neutral span
module: s19_app/tui/services/report_style.py

render_diverging_heatmap
req: R-RPT-THEME.8
in: str title; str subtitle = ""; Sequence[str] x_headers = (); Sequence[str] y_headers = (); Sequence[Sequence[Optional[float]]] values = (); Sequence[Sequence[Optional[float]]] deltas = (); str unit = ""
out: str heatmap_html
func: renders a `.hm-card` containing `<table class="hm-tbl">` with escaped title, subtitle, unit, and headers (synthesizing `X0..`/`Y0..` for short headers and normalizing ragged row widths), classifying each finite delta against epsilon `1e-12` (`hm-zero`) and strong ratio `0.5` of max finite `abs(delta)` (`hm-neg2`/`hm-neg1`/`hm-pos1`/`hm-pos2`), preserving finite calibration `values[r][c]` with neutral `hm-zero` when `deltas[r][c]` is `None` or non-finite, and returning `""` for empty matrices
examples: (T-12) `deltas=[[-10.0, -2.0], [0.0, 10.0]]` -> `hm-neg2`, `hm-neg1`, `hm-zero`, `hm-pos2`; finite `value=42.5` with `delta=None` -> renders `42.5` in `hm-zero`; `deltas=[[float("nan")]]` -> `hm-zero`
module: s19_app/tui/services/report_style.py

render_details_card
req: R-RPT-THEME.9
in: str summary_html; str body_html; str tone = "neutral"; bool open_by_default = False; str status_attr = ""
out: str details_html
func: emits `<details class="item-card card-<tone>"[ open][ data-status="<safe_status>"]><summary><span class="chev"></span>...</summary><div class="item-body">...</div></details>` validating `tone` against `VALID_TONES` and scrubbing `status_attr` with shared status-token sanitizer `[a-z0-9_-]+` (preserving underscores like `parse_error`, omitting attribute when empty)
examples: (T-13) `open_by_default=True, status_attr="parse_error"` -> `open data-status="parse_error"`; `open_by_default=False, status_attr="ready"` -> no `open` attribute
module: s19_app/tui/services/report_style.py

render_status_filter
req: R-RPT-THEME.9
in: str group_id; Sequence[FilterOption] options; str items_html; str label = "Filter"
out: Tuple[str, str] css_and_html
func: wraps hidden `.sr-ctrl` radio inputs, `.filter-bar` with escaped `label` and option labels, and `.filter-items` inside `<div class="filter-group">`, sanitizing HTML ID slugs to `[a-z0-9-]+` with deterministic collision suffixes (`-2`, `-3`) and status match tokens to `[a-z0-9_-]+` (matching `render_details_card`), checking exactly one default radio (falling back to option 0), emitting negated descendant hide rules (`#flt-<g>-<k>:checked ~ .filter-items [data-status]:not([data-status="..."]) { display: none; }`) and `@media print` rules that hide `.filter-bar`/`.sr-ctrl` and restore `tr[data-status] { display: table-row !important; }` and `details[data-status] { display: block !important; }` with zero `<script>`; returns `("", items_html)` when `options` is empty
examples: (T-14) `group_id="mac", options=[FilterOption("all", "All", 3, True), FilterOption("err", "Errors", 1, False, ("parse_error",))]` -> scoped `.filter-group`, selector matching `parse_error`, print restores `tr` as `table-row`
module: s19_app/tui/services/report_style.py
