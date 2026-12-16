# Shared Interfaces — `s19_app/tui/services/report_style.py` (Frozen for inc-1..5)

## Exported Constants
- `REPORT_BODY_UTC_FORMAT: str = "%Y-%m-%d %H:%M:%S UTC"`
- `VALID_TONES: frozenset[str] = frozenset({"ok", "warn", "err", "info", "shift", "neutral", "accent"})`
- `VALID_PILL_TONES: frozenset[str] = frozenset({"ok", "warn", "err", "info", "shift", "neutral", "accent", "kind"})`
- `VALID_CALLOUT_TONES: frozenset[str] = frozenset({"ok", "warn", "err", "info", "neutral"})`
- `VALID_SVG_BAR_CLASSES: frozenset[str] = frozenset({"svg-a2l", "svg-mac", "svg-raw", "svg-ok", "svg-warn", "svg-err", "svg-info", "svg-shift", "svg-muted-bar"})`
- `REPORT_BASE_CSS: str` — UTF-8 size <= 14,336 B, LF-only (`\n`, zero `\r`), Calm Dark `:root` + full semantic `@media print` Paper Light override + byte-diff rose/teal (`.byte-del`, `.byte-add`, `.diff-panes`, `.hex-pane`) + heatmap + SVG + `<details>` (`card-err`, `card-warn`, `card-ok`, `card-info`, `card-shift`, `card-accent`, `card-neutral`) + `.filter-bar` / `.flt-btn` / `.sr-ctrl` (while `.filter-group` scoping and `tr[data-status]` / `details[data-status]` print unhide rules are emitted by `render_status_filter`).
- `REPORT_MINIMAL_CSS: str` — UTF-8 size <= 4,096 B (including compact light root override when `light_default=True`), LF-only (`\n`, zero `\r`), Calm Dark `:root` + full semantic `@media print` Paper Light override + core layout classes for byte-budgeted Flow/Fused/Project HTML reports (`report-sheet`, `report-header`, `kpi-grid`, `pill-*`, `callout-*`, `table.data`, `code`/`.mono`, `report-footer`, `.trunc-banner`).
- `REPORT_LIGHT_ROOT_CSS: str` — LF-only `:root` Paper Light default block (with `color-scheme: light` and full WCAG-readable semantic light tokens) emitted outside `@media print` after Calm Dark `:root` when `light_default=True`.

## Frozen Dataclasses (`@dataclass(frozen=True)`)
- `KpiCard(label: str, value: str, sub: str = "", tone: str = "neutral")`
- `BarSegment(label: str, count: int, css_class: str = "svg-muted-bar")`
- `FilterOption(key: str, label: str, count: Optional[int] = None, default: bool = False, match_statuses: Tuple[str, ...] = ())`

## Public Function Signatures
- `format_report_utc(ts: Optional[datetime] = None) -> str`
- `escape_html(value: object, *, limit: Optional[int] = None, preserve_newlines: bool = False) -> str`
- `sanitize_extra_css(extra_css: str) -> str`
- `render_html_document(*, title: str, body_html: str, extra_css: str = "", light_default: bool = False, compact_css: bool = False) -> str`
- `render_report_header(*, eyebrow: str, title: str, meta_items: Sequence[Tuple[str, str]] = (), stamp_text: str = "", stamp_tone: str = "neutral") -> str`
- `render_toc(items: Sequence[Tuple[str, str]], *, label: str = "Sections") -> str`
- `render_kpi_strip(cards: Sequence[KpiCard]) -> str`
- `render_pill(label: str, tone: str = "neutral", *, glyph: str = "") -> str`
- `render_callout(title: str, body_html: str, tone: str = "info") -> str`
- `render_footer(items: Sequence[str]) -> str`
- `render_stacked_bar_svg(segments: Sequence[BarSegment], *, total_label: str = "", aria_label: str = "Breakdown") -> str`
- `render_limit_gauge_svg(*, lo: Optional[float], hi: Optional[float], val_a: Optional[float], val_b: Optional[float], ext_lo: Optional[float] = None, ext_hi: Optional[float] = None, unit: str = "", symbol: str = "") -> str`
- `render_diverging_heatmap(*, title: str, subtitle: str = "", x_headers: Sequence[str] = (), y_headers: Sequence[str] = (), values: Sequence[Sequence[Optional[float]]] = (), deltas: Sequence[Sequence[Optional[float]]] = (), unit: str = "") -> str`
- `render_details_card(*, summary_html: str, body_html: str, tone: str = "neutral", open_by_default: bool = False, status_attr: str = "") -> str`
- `render_status_filter(*, group_id: str, options: Sequence[FilterOption], items_html: str, label: str = "Filter") -> Tuple[str, str]`
