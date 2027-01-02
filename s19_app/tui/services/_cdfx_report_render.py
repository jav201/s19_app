"""Pure Markdown and self-contained HTML renderers for CDFX calibration import reports."""

from __future__ import annotations

import math
import re
from datetime import datetime
from typing import Dict, List, Optional, Sequence, Tuple

from ...version import __version__
from ..a2l_definition import describe_definitions
from .cdfx_import_service import (
    CDFX_STATUS_BLOCKED,
    CDFX_STATUS_ORDER,
    CDFX_STATUS_READY,
    CDFX_STATUS_UNCHANGED,
    CDFX_STATUS_WARNING,
    CdfxImportItem,
    CdfxImportPlan,
)
from .markdown_safety import md_safe
from .report_style import (
    BarSegment,
    FilterOption,
    KpiCard,
    escape_html,
    format_report_utc,
    render_callout,
    render_details_card,
    render_diverging_heatmap,
    render_footer,
    render_html_document,
    render_kpi_strip,
    render_limit_gauge_svg,
    render_pill,
    render_report_header,
    render_stacked_bar_svg,
    render_status_filter,
    render_toc,
)


def _a():
    """Lazily resolve shared constants/helpers from ``artifact_diff_report_service`` without import cycles."""
    from . import artifact_diff_report_service as _adrs

    return _adrs

#: Hard upper cap for non-truncating CDFX Mode-A fields (full MAP hex & history).
_CDFX_FULL_FIELD_CAP = 1_048_576

_CDFX_STATUS_LABEL: Dict[str, str] = {
    CDFX_STATUS_BLOCKED: "blocked",
    CDFX_STATUS_WARNING: "warning",
    CDFX_STATUS_READY: "ready",
    CDFX_STATUS_UNCHANGED: "unchanged",
}

_CDFX_STATUS_TONE: Dict[str, str] = {
    CDFX_STATUS_BLOCKED: "err",
    CDFX_STATUS_WARNING: "warn",
    CDFX_STATUS_READY: "ok",
    CDFX_STATUS_UNCHANGED: "neutral",
}

_VALID_CDFX_STATUSES = frozenset(CDFX_STATUS_ORDER)

_CDFX_MAX_HEATMAP_AXIS = 64
_CDFX_SCALAR_CATEGORIES = frozenset({"VALUE", "BOOLEAN"})
_CDFX_LOW_WARN_RE = re.compile(
    r"below A2L lower limit\s+([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)"
)
_CDFX_HIGH_WARN_RE = re.compile(
    r"exceeds A2L upper limit\s+([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)"
)

def _norm_cdfx_status(raw: object) -> str:
    s = str(raw or "").strip()
    return s if s in _VALID_CDFX_STATUSES else CDFX_STATUS_BLOCKED

def _md_safe_full(value: object) -> str:
    """Escape ``value`` via Mode-A :func:`md_safe` without 240-char truncation."""
    text = str(value)
    limit = min(max(len(text), _a()._MD_CELL_LIMIT), _CDFX_FULL_FIELD_CAP)
    return md_safe(text, limit=limit)


def _md_safe_or_dash(value: str) -> str:
    """Escape a non-empty string via :func:`_md_safe_full`, or return ``'-'``."""
    return _md_safe_full(value) if value else "-"


def _format_encoded_hex(encoded_bytes: Sequence[int]) -> str:
    """Render raw encoded bytes as uppercase space-separated two-hex-digit tokens."""
    if not encoded_bytes:
        return "-"
    return " ".join(f"{b & 0xFF:02X}" for b in encoded_bytes)


def _format_cdfx_units_md(item: CdfxImportItem) -> str:
    """Format CDFX / A2L units for a Mode-A Markdown table cell."""
    cdfx_u = _md_safe_or_dash(item.cdfx_unit)
    a2l_u = _md_safe_or_dash(item.a2l_unit)
    return f"{cdfx_u} / {a2l_u}"


def _format_cdfx_notes_md(item: CdfxImportItem) -> str:
    """Format block reason or warnings for a Mode-A Markdown table cell."""
    parts: List[str] = []
    if item.block_reason:
        parts.append(_md_safe_full(item.block_reason))
    for warning in item.warnings:
        parts.append(_md_safe_full(warning))
    return "; ".join(parts) if parts else "-"


def _render_cdfx_markdown(plan: CdfxImportPlan, timestamp: datetime) -> str:
    """
    Summary:
        Render a complete Mode-A escaped Markdown CDFX calibration import
        report with provenance, summary counts, full per-item table (zero
        ``md_code`` in table cells), and full untruncated encoded hex and
        change history.

    Args:
        plan (CdfxImportPlan): Non-refused reconciled CDFX import plan.
        timestamp (datetime): Report generation timestamp.

    Returns:
        str: Complete Markdown document text.

    Raises:
        None.

    Data Flow:
        - Emit header metadata and normalized ``<SW-INSTANCE-TREE-ORIGIN>``
          provenance escaped with Mode-A ``md_safe``.
        - Emit summary counts table across :data:`CDFX_STATUS_ORDER`.
        - Emit all reconciled items in a fixed-column GFM table using Mode-A
          ``md_safe`` exclusively.
        - Emit full encoded byte runs, axes, flags, warnings, and untruncated
          calibration history bullets per item.

    Dependencies:
        Uses:
            - _md_safe_full / _md_safe_or_dash / _format_encoded_hex
            - _fmt_hex
        Used by:
            - generate_cdfx_import_report
    """
    ts_utc = format_report_utc(timestamp)
    origin = plan.origin
    lines: List[str] = [
        "# CDFX Calibration Import Report",
        "",
        f"- **Generated (UTC):** {ts_utc}",
        f"- **Tool version:** {__version__}",
        f"- **CDFX Source:** {_md_safe_or_dash(plan.source_label)}",
    ]
    if plan.source_path:
        lines.append(f"- **CDFX Path:** {_md_safe_full(plan.source_path)}")
    lines.append(
        f"- **Origin Symbolic File:** {_md_safe_or_dash(origin.symbolic_file_name)} "
        f"(POSIX: {_md_safe_or_dash(origin.symbolic_file_posix)})"
    )
    lines.append(
        f"- **Origin Data File:** {_md_safe_or_dash(origin.data_file_name)} "
        f"(POSIX: {_md_safe_or_dash(origin.data_file_posix)})"
    )
    if origin.traversal_flagged:
        lines.append(
            "- **Origin Path Safety:** Tool neutralized parent-directory traversal segments in origin path."
        )
    lines.append("")

    if plan.diagnostics:
        lines.append("## Import Diagnostics")
        lines.append("")
        for diag in plan.diagnostics:
            lines.append(f"- {_md_safe_full(diag)}")
        lines.append("")

    lines.append("## Summary Statistics")
    lines.append("")
    lines.append("| Classification | Count |")
    lines.append("|---|---:|")
    for status in CDFX_STATUS_ORDER:
        lines.append(
            f"| {_CDFX_STATUS_LABEL[status]} | {plan.counts.get(status, 0)} |"
        )
    lines.append(f"| **Total items** | **{len(plan.items)}** |")
    lines.append("")

    lines.append("## Reconciled Calibration Items")
    lines.append("")
    lines.append(
        "| Status | Category | Symbol | Long Name | Feature | Variant | "
        "Address | Length | Units (CDFX / A2L) | Values | Flags | Notes |"
    )
    lines.append("|---|---|---|---|---|---|---|---:|---|---|---|---|")
    for item in plan.items:
        flags_cell = (
            ", ".join(_md_safe_full(f) for f in item.flags)
            if item.flags
            else "-"
        )
        length_cell = str(item.byte_length) if item.byte_length is not None else "-"
        cells = [
            _CDFX_STATUS_LABEL.get(item.status, _md_safe_full(item.status)),
            _md_safe_or_dash(item.category),
            _md_safe_or_dash(item.short_name),
            _md_safe_or_dash(item.long_name),
            _md_safe_or_dash(item.feature_ref),
            _md_safe_or_dash(item.variant_id),
            _a()._fmt_hex(item.address),
            length_cell,
            _format_cdfx_units_md(item),
            _md_safe_or_dash(item.values_preview),
            flags_cell,
            _format_cdfx_notes_md(item),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")

    lines.append("## Encoded Payloads & Calibration History")
    lines.append("")
    for item in plan.items:
        status_lbl = _CDFX_STATUS_LABEL.get(item.status, _md_safe_full(item.status))
        lines.append(f"### {_md_safe_or_dash(item.short_name)} ({status_lbl})")
        lines.append("")
        lines.append(
            f"- **Category:** {_md_safe_or_dash(item.category)} — "
            f"**Address:** {_a()._fmt_hex(item.address)} — "
            f"**Length:** {item.byte_length if item.byte_length is not None else '-'} B — "
            f"**Line:** {item.line_no}"
        )
        if item.encoded_bytes:
            full_hex = _format_encoded_hex(item.encoded_bytes)
            lines.append(
                f"- **Encoded Hex ({len(item.encoded_bytes)} B):** {full_hex}"
            )
        if item.axis_x is not None:
            ax_x_pts = ", ".join(_md_safe_full(p) for p in item.axis_x.points) if item.axis_x.points else "-"
            lines.append(
                f"- **Axis X:** {_md_safe_or_dash(item.axis_x.category)} "
                f"(unit: {_md_safe_or_dash(item.axis_x.unit)}, "
                f"ref: {_md_safe_or_dash(item.axis_x.instance_ref)}, "
                f"points: {ax_x_pts})"
            )
        if item.axis_y is not None:
            ax_y_pts = ", ".join(_md_safe_full(p) for p in item.axis_y.points) if item.axis_y.points else "-"
            lines.append(
                f"- **Axis Y:** {_md_safe_or_dash(item.axis_y.category)} "
                f"(unit: {_md_safe_or_dash(item.axis_y.unit)}, "
                f"ref: {_md_safe_or_dash(item.axis_y.instance_ref)}, "
                f"points: {ax_y_pts})"
            )
        if item.flags:
            flags_txt = ", ".join(_md_safe_full(f) for f in item.flags)
            lines.append(f"- **Flags:** {flags_txt}")
        if item.block_reason:
            lines.append(f"- **Blocked:** {_md_safe_full(item.block_reason)}")
        for warning in item.warnings:
            lines.append(f"- **Warning:** {_md_safe_full(warning)}")
        if item.history:
            lines.append("- **History:**")
            for entry in item.history:
                lines.append(
                    f"  - {_md_safe_or_dash(entry.date)} — "
                    f"{_md_safe_or_dash(entry.author)} "
                    f"({_md_safe_or_dash(entry.state)}): "
                    f"{_md_safe_or_dash(entry.remark)}"
                )
        lines.append("")

    return "\n".join(lines)


def _render_cdfx_limit_gauge(
    item: CdfxImportItem,
    a2l_limits: Optional[Tuple[Optional[float], Optional[float]]] = None,
) -> str:
    """Render escaped value text plus gated SVG limit gauge or one-sided soft-limit pill."""
    val_html = f"<code>{escape_html(item.values_preview or '-')}</code>"
    if (item.category or "").strip().upper() not in _CDFX_SCALAR_CATEGORIES:
        return val_html
    if len(item.values_raw) != 1:
        return val_html
    val = _a()._parse_finite_float(item.values_raw[0])
    if val is None:
        return val_html

    lo: Optional[float] = None
    hi: Optional[float] = None
    if a2l_limits is not None:
        cand_lo, cand_hi = a2l_limits
        lo = _a()._parse_finite_float(cand_lo) if cand_lo is not None else None
        hi = _a()._parse_finite_float(cand_hi) if cand_hi is not None else None
        if lo is not None and hi is not None and hi > lo:
            gauge = render_limit_gauge_svg(
                lo=lo,
                hi=hi,
                val_a=None,
                val_b=val,
                unit=item.a2l_unit or item.cdfx_unit,
                symbol=item.short_name,
            )
            return f"<div>{val_html}</div><div>{gauge}</div>"
        return val_html

    for warning in item.warnings:
        if lo is None:
            m_lo = _CDFX_LOW_WARN_RE.search(warning)
            if m_lo:
                lo = _a()._parse_finite_float(m_lo.group(1))
        if hi is None:
            m_hi = _CDFX_HIGH_WARN_RE.search(warning)
            if m_hi:
                hi = _a()._parse_finite_float(m_hi.group(1))

    if lo is not None and hi is not None and hi > lo:
        gauge = render_limit_gauge_svg(
            lo=lo,
            hi=hi,
            val_a=None,
            val_b=val,
            unit=item.a2l_unit or item.cdfx_unit,
            symbol=item.short_name,
        )
        return f"<div>{val_html}</div><div>{gauge}</div>"
    if (lo is None) != (hi is None):
        if lo is not None and val < lo:
            return f"{val_html} {render_pill(f'Below min {lo:g}', 'warn')}"
        if hi is not None and val > hi:
            return f"{val_html} {render_pill(f'Above max {hi:g}', 'warn')}"
    return val_html


def _render_cdfx_map_heatmap(item: CdfxImportItem) -> str:
    """Render a diverging 2D map heatmap for finite numeric MAP items (capped at 64x64)."""
    if (item.category or "").strip().upper() != "MAP":
        return ""
    if item.axis_x is None or item.axis_y is None:
        return ""
    nx = len(item.axis_x.points)
    ny = len(item.axis_y.points)
    if not (1 <= nx <= _CDFX_MAX_HEATMAP_AXIS and 1 <= ny <= _CDFX_MAX_HEATMAP_AXIS):
        return ""
    if nx * ny != len(item.values_raw):
        return ""
    flat: List[float] = []
    for raw in item.values_raw:
        parsed = _a()._parse_finite_float(raw)
        if parsed is None:
            return ""
        flat.append(parsed)
    n_cells = len(flat)
    center = sum(v / n_cells for v in flat)
    if not math.isfinite(center):
        return ""
    grid: List[List[Optional[float]]] = []
    deltas: List[List[Optional[float]]] = []
    for yi in range(ny):
        row_vals = flat[yi * nx : (yi + 1) * nx]
        grid.append([v for v in row_vals])
        deltas.append([v - center for v in row_vals])
    return render_diverging_heatmap(
        title=item.short_name or "MAP",
        subtitle=f"{ny}x{nx} map · Δ vs mean {center:.6g}",
        x_headers=item.axis_x.points,
        y_headers=item.axis_y.points,
        values=grid,
        deltas=deltas,
        unit=item.a2l_unit or item.cdfx_unit,
    )


def _render_cdfx_html_row(
    item: CdfxImportItem,
    a2l_limits: Optional[Tuple[Optional[float], Optional[float]]] = None,
) -> str:
    """Render one compact 7-column HTML ``<tr>`` for a :class:`CdfxImportItem`."""
    status = _norm_cdfx_status(item.status)
    tone = _CDFX_STATUS_TONE.get(status, "err")
    lbl = _CDFX_STATUS_LABEL.get(status, status)
    addr_txt = _a()._fmt_hex(item.address)
    len_txt = f"{item.byte_length} B" if item.byte_length is not None else "-"
    addr_len_html = f"<code>{escape_html(addr_txt)}</code><br><span class=\"muted\">{escape_html(len_txt)}</span>"
    units_html = f"{escape_html(item.cdfx_unit or '-')} / {escape_html(item.a2l_unit or '-')}"
    note_parts: List[str] = []
    if item.flags:
        note_parts.append(f"Flags: {escape_html(', '.join(item.flags))}")
    if item.block_reason:
        note_parts.append(escape_html(item.block_reason))
    for warning in item.warnings:
        note_parts.append(escape_html(warning))
    notes_html = "<br>".join(note_parts) if note_parts else "-"
    parts = [
        f"<td>{render_pill(lbl, tone)}</td>",
        f"<td><code>{escape_html(item.short_name or '-')}</code></td>",
        f"<td>{escape_html(item.category or '-')}</td>",
        f'<td class="mono">{addr_len_html}</td>',
        f"<td>{_render_cdfx_limit_gauge(item, a2l_limits)}</td>",
        f"<td>{units_html}</td>",
        f"<td>{notes_html}</td>",
    ]
    return f'<tr data-status="{status}">' + "".join(parts) + "</tr>"


def _render_cdfx_html_detail(item: CdfxImportItem) -> str:
    """Render one native ``<details>`` card for full encoded hex, axes, heatmap, and history."""
    status = _norm_cdfx_status(item.status)
    tone = _CDFX_STATUS_TONE.get(status, "err")
    lbl = _CDFX_STATUS_LABEL.get(status, status)
    summary_html = (
        f"<span><code>{escape_html(item.short_name or '-')}</code> "
        f'<span class="muted">({escape_html(item.category or "-")}, '
        f"addr {escape_html(_a()._fmt_hex(item.address))}, line {escape_html(item.line_no)})</span></span>"
        + render_pill(lbl, tone)
    )
    body_parts: List[str] = []
    meta_bits: List[str] = []
    if item.long_name:
        meta_bits.append(f"<li><strong>Long name:</strong> {escape_html(item.long_name)}</li>")
    if item.feature_ref:
        meta_bits.append(f"<li><strong>Feature:</strong> {escape_html(item.feature_ref)}</li>")
    if item.variant_id:
        meta_bits.append(f"<li><strong>Variant:</strong> {escape_html(item.variant_id)}</li>")
    if item.axis_x is not None:
        pts = ", ".join(item.axis_x.points) if item.axis_x.points else "-"
        meta_bits.append(
            f"<li><strong>Axis X:</strong> {escape_html(item.axis_x.category or '-')} "
            f"(unit: {escape_html(item.axis_x.unit or '-')}, ref: {escape_html(item.axis_x.instance_ref or '-')}, "
            f"points: {escape_html(pts)})</li>"
        )
    if item.axis_y is not None:
        pts = ", ".join(item.axis_y.points) if item.axis_y.points else "-"
        meta_bits.append(
            f"<li><strong>Axis Y:</strong> {escape_html(item.axis_y.category or '-')} "
            f"(unit: {escape_html(item.axis_y.unit or '-')}, ref: {escape_html(item.axis_y.instance_ref or '-')}, "
            f"points: {escape_html(pts)})</li>"
        )
    if item.flags:
        meta_bits.append(f"<li><strong>Flags:</strong> {escape_html(', '.join(item.flags))}</li>")
    if item.block_reason:
        meta_bits.append(f"<li><strong>Blocked:</strong> {escape_html(item.block_reason)}</li>")
    for warning in item.warnings:
        meta_bits.append(f"<li><strong>Warning:</strong> {escape_html(warning)}</li>")
    for entry in item.history:
        meta_bits.append(
            f"<li><strong>History</strong> [{escape_html(entry.date or '-')} | "
            f"{escape_html(entry.author or '-')} | {escape_html(entry.state or '-')}]: "
            f"{escape_html(entry.remark or '-')}</li>"
        )
    if meta_bits:
        body_parts.append(f"<ul>{''.join(meta_bits)}</ul>")
    if item.encoded_bytes:
        full_hex = _format_encoded_hex(item.encoded_bytes)
        body_parts.append(
            f"<pre>Encoded ({len(item.encoded_bytes)} B): {escape_html(full_hex)}</pre>"
        )
    heatmap_html = _render_cdfx_map_heatmap(item)
    if heatmap_html:
        body_parts.append(heatmap_html)
    if not body_parts:
        body_parts.append("<p>No extra metadata.</p>")
    return render_details_card(
        summary_html=summary_html,
        body_html="".join(body_parts),
        tone=tone,
        open_by_default=(status in (CDFX_STATUS_BLOCKED, CDFX_STATUS_WARNING)),
        status_attr=status,
    )


def _resolve_cdfx_a2l_limits(
    plan: CdfxImportPlan,
    a2l_data: Optional[dict],
) -> Dict[str, Tuple[Optional[float], Optional[float]]]:
    """Resolve finite A2L scalar limits strictly for ``definition.kind == 'number'`` symbols."""
    if not isinstance(a2l_data, dict):
        return {}
    names = sorted(
        {
            item.short_name
            for item in plan.items
            if item.short_name
            and (item.category or "").strip().upper() in _CDFX_SCALAR_CATEGORIES
        }
    )
    if not names:
        return {}
    described = describe_definitions(names, a2l_data)
    limits_map: Dict[str, Tuple[Optional[float], Optional[float]]] = {}
    for name, defn in described.items():
        if defn is None:
            continue
        if defn.kind != "number":
            # Explicitly mark non-numeric A2L symbols (e.g. TAB_VERB enum, ASCII) with sentinel
            # (None, None) so _render_cdfx_limit_gauge does not fall back to soft-limit pills.
            limits_map[name] = (None, None)
            continue
        if defn.limits is None:
            continue
        lo = _a()._parse_finite_float(defn.limits.lower) if defn.limits.lower is not None else None
        hi = _a()._parse_finite_float(defn.limits.upper) if defn.limits.upper is not None else None
        if lo is not None and hi is not None and hi > lo:
            limits_map[name] = (lo, hi)
    return limits_map


def _render_cdfx_html(
    plan: CdfxImportPlan,
    timestamp: datetime,
    a2l_data: Optional[dict] = None,
) -> str:
    """Render a self-contained Calm Dark HTML CDFX calibration import report."""
    ts_utc = format_report_utc(timestamp)
    origin = plan.origin
    norm_statuses = [_norm_cdfx_status(item.status) for item in plan.items]
    norm_counts: Dict[str, int] = {s: 0 for s in CDFX_STATUS_ORDER}
    for st in norm_statuses:
        norm_counts[st] = norm_counts.get(st, 0) + 1

    n_total = len(plan.items)
    n_blk = norm_counts.get(CDFX_STATUS_BLOCKED, 0)
    n_warn = norm_counts.get(CDFX_STATUS_WARNING, 0)
    n_ready = norm_counts.get(CDFX_STATUS_READY, 0)
    n_unch = norm_counts.get(CDFX_STATUS_UNCHANGED, 0)

    if n_blk > 0:
        stamp_text, stamp_tone = f"{n_blk} BLOCKED", "err"
    elif n_warn > 0:
        stamp_text, stamp_tone = f"{n_warn} WARNINGS", "warn"
    else:
        stamp_text, stamp_tone = "READY", "ok"

    toc_items: List[Tuple[str, str]] = [
        ("summary", "Summary"),
        ("items", "Calibration Items"),
        ("details", "Encoded Payloads & History"),
    ]
    if plan.diagnostics:
        toc_items.append(("diagnostics", "Diagnostics"))

    path_row = (
        f'<div class="prov-row"><span class="prov-k">CDFX path</span>'
        f'<span class="prov-v"><code>{escape_html(plan.source_path)}</code></span></div>'
        if plan.source_path
        else ""
    )
    prov_grid = (
        '<div class="prov-grid">'
        '<div class="prov-card">'
        f'<div class="prov-card-title"><span>CDFX Source: {escape_html(plan.source_label or "-")}</span></div>'
        f"{path_row}"
        f'<div class="prov-row"><span class="prov-k">Total items</span>'
        f'<span class="prov-v">{n_total}</span></div>'
        "</div>"
        '<div class="prov-card">'
        '<div class="prov-card-title"><span>Origin Provenance</span></div>'
        f'<div class="prov-row"><span class="prov-k">Symbolic file</span>'
        f'<span class="prov-v">{escape_html(origin.symbolic_file_name or "-")} (POSIX: {escape_html(origin.symbolic_file_posix or "-")})</span></div>'
        f'<div class="prov-row"><span class="prov-k">Data file</span>'
        f'<span class="prov-v">{escape_html(origin.data_file_name or "-")} (POSIX: {escape_html(origin.data_file_posix or "-")})</span></div>'
        "</div>"
        "</div>"
    )
    trav_callout = (
        render_callout(
            "Origin path safety",
            "<p>Tool neutralized parent-directory traversal segments in origin path.</p>",
            tone="warn",
        )
        if origin.traversal_flagged
        else ""
    )

    stats_rows = "".join(
        f"<tr><td>{render_pill(_CDFX_STATUS_LABEL[s], _CDFX_STATUS_TONE[s])}</td>"
        f"<td>{norm_counts.get(s, 0)}</td></tr>"
        for s in CDFX_STATUS_ORDER
    )
    summary_section = (
        '<section id="summary">'
        "<h2>Summary Statistics</h2>"
        + render_kpi_strip(
            [
                KpiCard("Ready", str(n_ready), "Apply ready", "ok"),
                KpiCard("Warning", str(n_warn), "Review limits", "warn" if n_warn else "neutral"),
                KpiCard("Blocked", str(n_blk), "Action required" if n_blk else "None", "err" if n_blk else "neutral"),
                KpiCard("Unchanged", str(n_unch), "Already matches", "neutral"),
            ]
        )
        + render_stacked_bar_svg(
            [
                BarSegment("Ready", n_ready, "svg-ok"),
                BarSegment("Warning", n_warn, "svg-warn"),
                BarSegment("Blocked", n_blk, "svg-err"),
                BarSegment("Unchanged", n_unch, "svg-muted-bar"),
            ],
            total_label=f"{n_total} items",
            aria_label="CDFX import status breakdown",
        )
        + '<div class="table-wrap"><table class="data">'
        "<thead><tr><th>Classification</th><th>Count</th></tr></thead>"
        f"<tbody>{stats_rows}"
        f"<tr><td><strong>Total items</strong></td><td><strong>{n_total}</strong></td></tr>"
        "</tbody></table></div>"
        "</section>"
    )

    a2l_limits_map = _resolve_cdfx_a2l_limits(plan, a2l_data)
    extra_css = ""
    if not plan.items:
        items_and_details_html = (
            '<section id="items"><h2>Reconciled Calibration Items</h2>'
            "<p>No calibration items found.</p></section>"
            '<section id="details"><h2>Encoded Payloads &amp; Calibration History</h2>'
            "<p>No calibration items found.</p></section>"
        )
    else:
        detail_rows = "\n".join(
            _render_cdfx_html_row(item, a2l_limits_map.get(item.short_name))
            for item in plan.items
        )
        detail_cards = "\n".join(_render_cdfx_html_detail(item) for item in plan.items)
        combined_items = (
            '<section id="items"><h2>Reconciled Calibration Items</h2>'
            '<div class="table-wrap"><table class="data">'
            "<thead><tr><th>Status</th><th>Symbol</th><th>Category</th>"
            "<th>Address / Len</th><th>Values / Gauge</th><th>Units</th>"
            "<th>Notes &amp; Flags</th></tr></thead>"
            f"<tbody>\n{detail_rows}\n</tbody>"
            "</table></div></section>"
            '<section id="details"><h2>Encoded Payloads &amp; Calibration History</h2>'
            f"{detail_cards}</section>"
        )
        extra_css, items_and_details_html = render_status_filter(
            group_id="cdfx-items",
            options=[
                FilterOption("all", "All", n_total, True, ()),
                FilterOption(
                    "action",
                    "Action Needed",
                    n_blk + n_warn,
                    False,
                    (CDFX_STATUS_BLOCKED, CDFX_STATUS_WARNING),
                ),
                FilterOption("blocked", "Blocked", n_blk, False, (CDFX_STATUS_BLOCKED,)),
                FilterOption("warning", "Warning", n_warn, False, (CDFX_STATUS_WARNING,)),
                FilterOption("ready", "Ready", n_ready, False, (CDFX_STATUS_READY,)),
                FilterOption("unchanged", "Unchanged", n_unch, False, (CDFX_STATUS_UNCHANGED,)),
            ],
            items_html=combined_items,
            label="Filter",
        )

    diag_section = ""
    if plan.diagnostics:
        diag_items = "".join(f"<li>{escape_html(diag)}</li>" for diag in plan.diagnostics)
        diag_section = (
            '<section id="diagnostics"><h2>Import Diagnostics</h2>'
            + render_callout("Diagnostics", f"<ul>{diag_items}</ul>", tone="warn")
            + "</section>"
        )

    body_parts = [
        render_report_header(
            eyebrow="CDFX Calibration Import",
            title="CDFX Calibration Import Report",
            meta_items=[
                ("Generated (UTC)", ts_utc),
                ("Source", plan.source_label or "-"),
            ],
            stamp_text=stamp_text,
            stamp_tone=stamp_tone,
        ),
        render_toc(toc_items),
        prov_grid,
    ]
    if trav_callout:
        body_parts.append(trav_callout)
    body_parts.extend([summary_section, items_and_details_html])
    if diag_section:
        body_parts.append(diag_section)
    body_parts.append(render_footer([f"Tool version: {__version__}", ts_utc]))

    return render_html_document(
        title="CDFX Calibration Import Report",
        body_html="\n".join(body_parts),
        extra_css=extra_css,
    )
