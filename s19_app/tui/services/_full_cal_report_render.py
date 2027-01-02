"""Pure print-first SVG, HTML, and Markdown renderers for Full Calibration Compare reports."""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Sequence, Tuple

from ...version import __version__
from .a2l_compare_service import A2L_RISK_BREAKING, A2L_RISK_LIMITS
from .full_calibration_compare_service import (
    FULL_CMP_ADDED,
    FULL_CMP_DEF_CHANGED,
    FULL_CMP_MAC_DRIFT,
    FULL_CMP_RELOCATED_ONLY,
    FULL_CMP_REMOVED,
    FULL_CMP_UNCHANGED,
    FULL_CMP_VAL_CHANGED,
    FullCalCompareResult,
    FullCalCompareRow,
)
from .mac_compare_service import format_signed_hex_offset
from .markdown_safety import md_code, md_safe
from .report_style import escape_html, format_report_utc, render_html_document


def _a():
    """Lazily resolve shared constants/helpers from ``artifact_diff_report_service`` without import cycles."""
    from . import artifact_diff_report_service as _adrs

    return _adrs

# ---------------------------------------------------------------------------
# Full Calibration Set Compare — Option H2 Print-First Release Sign-Off Dossier
# ---------------------------------------------------------------------------

_H2_EXTRA_CSS = """
.doc-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 16px;
  border-bottom: 3px solid var(--text);
  padding-bottom: 14px;
  margin-bottom: 20px;
}
.doc-head h1 { margin: 0; font-size: 1.45rem; letter-spacing: -0.01em; color: var(--text); border: none; padding: 0; }
.doc-id { font-family: ui-monospace, "DejaVu Sans Mono", Consolas, monospace; font-size: 0.8rem; color: var(--muted); margin-top: 4px; }
.stamp {
  border: 2px solid var(--amber);
  color: var(--amber);
  padding: 6px 12px;
  font-weight: 800;
  font-size: 0.8rem;
  border-radius: 4px;
  text-transform: uppercase;
  white-space: nowrap;
}
.stamp-ok { border-color: var(--ok); color: var(--ok); }
.meta-tbl { width: 100%; border-collapse: collapse; margin-bottom: 18px; font-size: 0.83rem; }
.meta-tbl th { width: 150px; background: var(--surface-alt); color: var(--muted); text-align: left; padding: 6px 10px; border: 1px solid var(--border); font-weight: 600; }
.meta-tbl td { padding: 6px 10px; border: 1px solid var(--border); font-family: ui-monospace, "DejaVu Sans Mono", Consolas, monospace; font-size: 0.79rem; word-break: break-word; }
.stat-strip { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin: 12px 0 18px; }
.st { border: 1px solid var(--border); background: var(--surface-alt); padding: 8px 10px; border-radius: 4px; }
.st .n { font-size: 1.2rem; font-weight: 800; font-family: ui-monospace, "DejaVu Sans Mono", Consolas, monospace; }
.st .k { font-size: 0.74rem; color: var(--muted); }
.tag { display: inline-block; padding: 1px 6px; border-radius: 3px; font-weight: 700; font-size: 0.71rem; font-family: ui-monospace, "DejaVu Sans Mono", Consolas, monospace; }
.t-val { background: #dbeafe; color: var(--accent); }
.t-def { background: #fef3c7; color: var(--amber); }
.t-mac { background: #ede9fe; color: var(--shift); }
.t-raw { background: #fee2e2; color: var(--err); }
.t-ok { background: #ccfbf1; color: var(--ok); }
.two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 14px; }
.fig { border: 1px solid var(--border); padding: 10px 12px; border-radius: 4px; background: var(--surface-alt); }
.fig-cap { font-size: 0.78rem; font-weight: 700; color: var(--muted); margin-bottom: 8px; }
table.hm-tbl th { background: #e2e8f0; padding: 4px; text-align: center; border: 1px solid var(--border); color: var(--text); }
table.hm-tbl td { padding: 4px 5px; text-align: center; border: 1px solid var(--border); }
.hm-hi { background: #ccfbf1; color: #0f766e; }
.hm-mid { background: #e0f2fe; color: #0369a1; }
.hm-eq { background: #ffffff; color: #64748b; }
.hm-d { font-size: 0.69rem; }
.gate-ok { color: var(--ok); font-weight: 700; }
.gate-warn { color: var(--amber); font-weight: 700; }
.gate-err { color: var(--err); font-weight: 700; }
.signoff { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 16px; margin-top: 24px; padding-top: 14px; border-top: 2px solid var(--text); font-size: 0.82rem; }
.sig-box { border: 1px dashed var(--border); padding: 10px 12px; min-height: 58px; color: var(--muted); }
""".strip()

_FULL_CMP_TAG_META: Dict[str, Tuple[str, str]] = {
    FULL_CMP_VAL_CHANGED: ("VAL Δ", "t-val"),
    FULL_CMP_DEF_CHANGED: ("DEF Δ", "t-def"),
    FULL_CMP_MAC_DRIFT: ("MAC DRIFT", "t-mac"),
    FULL_CMP_ADDED: ("ADDED", "t-ok"),
    FULL_CMP_REMOVED: ("REMOVED", "t-raw"),
    FULL_CMP_RELOCATED_ONLY: ("RELOC", "t-val"),
    FULL_CMP_UNCHANGED: ("SAME", "t-ok"),
}


def _fmt_bytes_hex(raw: Sequence[int]) -> str:
    return " ".join("--" if b < 0 else f"{b & 0xFF:02X}" for b in raw)


def _render_h2_coverage_svg(result: FullCalCompareResult) -> str:
    cov = result.coverage
    total = cov.total_changed_bytes
    bar_w = 760
    if total > 0:
        w_a2l = int(round(bar_w * cov.a2l_changed_bytes / total))
        w_mac = int(round(bar_w * cov.mac_only_changed_bytes / total))
        w_raw = max(0, bar_w - w_a2l - w_mac)
    else:
        w_a2l = w_mac = w_raw = 0
    x_mac = w_a2l
    x_raw = w_a2l + w_mac
    val_cnt = result.counts.get(FULL_CMP_VAL_CHANGED, 0)
    def_cnt = result.counts.get(FULL_CMP_DEF_CHANGED, 0)
    mac_cnt = len(result.mac_drifts) + len(result.mac_only_rows)
    span_cnt = len(result.unattributed_spans)
    accounted_lbl = (
        f"100% of {total} B accounted" if total > 0 else "0 changed bytes (identical images)"
    )
    segs: List[str] = [
        f'<rect x="0" y="6" width="{bar_w}" height="20" rx="5" fill="#e2e8f0"/>'
    ]
    if w_a2l > 0:
        segs.append(f'<rect x="0" y="6" width="{w_a2l}" height="20" rx="5" fill="#0284c7"/>')
        if w_a2l >= 140:
            segs.append(
                f'<text x="12" y="20" fill="#0a0e1b" font-family="DejaVu Sans Mono,monospace" '
                f'font-size="11" font-weight="700">'
                f'{escape_html(f"A2L Calibrations · {cov.a2l_pct:.1f}% ({cov.a2l_changed_bytes} B)")}</text>'
            )
    if w_mac > 0:
        segs.append(f'<rect x="{x_mac}" y="6" width="{w_mac}" height="20" fill="#7c3aed"/>')
        if w_mac >= 64:
            segs.append(
                f'<text x="{x_mac + 6}" y="20" fill="#ffffff" font-family="DejaVu Sans Mono,monospace" '
                f'font-size="10" font-weight="700">{escape_html(f"MAC {cov.mac_pct:.0f}%")}</text>'
            )
    if w_raw > 0:
        segs.append(
            f'<rect x="{x_raw}" y="6" width="{w_raw}" height="20" rx="5" fill="#d97706"/>'
        )
        if w_raw >= 64:
            segs.append(
                f'<text x="{x_raw + 6}" y="20" fill="#0a0e1b" font-family="DejaVu Sans Mono,monospace" '
                f'font-size="10" font-weight="700">{escape_html(f"Raw {cov.unattributed_pct:.0f}%")}</text>'
            )
    segs.append(
        f'<circle cx="8" cy="43" r="4.5" fill="#0284c7"/>'
        f'<text x="18" y="47" fill="#0f172a" font-family="system-ui,sans-serif" font-size="11">'
        f'{escape_html(f"A2L Calibrated ({cov.a2l_changed_bytes} B · {val_cnt} val Δ, {def_cnt} def Δ)")}</text>'
    )
    segs.append(
        f'<circle cx="290" cy="43" r="4.5" fill="#7c3aed"/>'
        f'<text x="300" y="47" fill="#0f172a" font-family="system-ui,sans-serif" font-size="11">'
        f'{escape_html(f"MAC Drift / Only ({cov.mac_only_changed_bytes} B · {mac_cnt} tag(s))")}</text>'
    )
    segs.append(
        f'<circle cx="495" cy="43" r="4.5" fill="#d97706"/>'
        f'<text x="505" y="47" fill="#0f172a" font-family="system-ui,sans-serif" font-size="11">'
        f'{escape_html(f"Unattributed Raw ({cov.unattributed_changed_bytes} B · {span_cnt} span(s))")}</text>'
    )
    segs.append(
        f'<text x="756" y="47" text-anchor="end" fill="#475569" font-family="DejaVu Sans Mono,monospace" '
        f'font-size="11">{escape_html(accounted_lbl)}</text>'
    )
    return (
        '<svg viewBox="0 0 760 54" width="100%" height="54" role="img" '
        'aria-label="Binary diff coverage bar">\n'
        + "\n".join(segs)
        + "\n</svg>"
    )


def _render_h2_limit_gauge_svg(row: FullCalCompareRow) -> str:
    lo = row.lower_limit_b if row.lower_limit_b is not None else row.lower_limit_a
    hi = row.upper_limit_b if row.upper_limit_b is not None else row.upper_limit_a
    if (
        row.multi is not None
        or row.numeric_a is None
        or row.numeric_b is None
        or lo is None
        or hi is None
        or hi <= lo
    ):
        return f"<code>{escape_html(row.kind)}</code>"

    def _pos(val: float) -> int:
        frac = max(0.0, min(1.0, (val - lo) / (hi - lo)))
        return int(round(12 + frac * 156))

    xa = _pos(row.numeric_a)
    xb = _pos(row.numeric_b)
    b_color = "#b91c1c" if row.in_limits_b is False else "#0f766e"
    mid_lbl = f"{row.numeric_a:g}->{row.numeric_b:g}"
    if row.unit_b:
        mid_lbl = f"{mid_lbl} {row.unit_b}"
    aria = escape_html(f"Limit gauge for {row.symbol}")
    return (
        f'<svg viewBox="0 0 180 30" width="180" height="30" role="img" aria-label="{aria}">'
        '<line x1="12" y1="12" x2="168" y2="12" stroke="#cbd5e1" stroke-width="3" stroke-linecap="round"/>'
        '<line x1="12" y1="7" x2="12" y2="17" stroke="#cbd5e1" stroke-width="2"/>'
        '<line x1="168" y1="7" x2="168" y2="17" stroke="#cbd5e1" stroke-width="2"/>'
        f'<line x1="{min(xa, xb)}" y1="12" x2="{max(xa, xb)}" y2="12" stroke="#0284c7" stroke-width="4"/>'
        f'<circle cx="{xa}" cy="12" r="4" fill="#d97706"/>'
        f'<circle cx="{xb}" cy="12" r="4.5" fill="{b_color}"/>'
        f'<text x="10" y="27" fill="#475569" font-family="DejaVu Sans Mono,monospace" font-size="9">{escape_html(f"{lo:g}")}</text>'
        f'<text x="90" y="27" text-anchor="middle" fill="#0284c7" font-family="DejaVu Sans Mono,monospace" font-size="9">{escape_html(mid_lbl)}</text>'
        f'<text x="170" y="27" text-anchor="end" fill="#475569" font-family="DejaVu Sans Mono,monospace" font-size="9">{escape_html(f"{hi:g}")}</text>'
        "</svg>"
    )


def _render_h2_map_heatmap(row: FullCalCompareRow, fig_num: int) -> str:
    multi = row.multi
    if multi is None or len(multi.shape) < 2:
        return ""
    nx, ny = multi.shape[0], multi.shape[1]
    x_hdrs = [f"{v:g}" for v in multi.x_axis_b[:nx]] if len(multi.x_axis_b) >= nx else [f"X{i}" for i in range(nx)]
    y_hdrs = [f"{v:g}" for v in multi.y_axis_b[:ny]] if len(multi.y_axis_b) >= ny else [f"Y{i}" for i in range(ny)]
    max_d = multi.max_abs_delta or 1.0
    head_cells = "".join(f"<th>{escape_html(h)}</th>" for h in x_hdrs)
    body_rows: List[str] = []
    for yi in range(ny):
        tds: List[str] = [f"<th>{escape_html(y_hdrs[yi])}</th>"]
        for xi in range(nx):
            flat_idx = yi * nx + xi
            vb = multi.values_b[flat_idx] if flat_idx < len(multi.values_b) else None
            dv = multi.deltas[flat_idx] if flat_idx < len(multi.deltas) else None
            val_txt = f"{vb:g}" if vb is not None else "-"
            if dv is not None and abs(dv) > 1e-12:
                cls = "hm-hi" if abs(dv) >= 0.7 * max_d else "hm-mid"
                tds.append(
                    f'<td class="{cls}"><strong>{escape_html(val_txt)}</strong> '
                    f'<span class="hm-d">{escape_html(f"{dv:+g}")}</span></td>'
                )
            else:
                tds.append(f'<td class="hm-eq">{escape_html(val_txt)} <span class="hm-d">·</span></td>')
        body_rows.append(f"<tr>{''.join(tds)}</tr>")
    cap = (
        f"Figure 2.{fig_num} — 2D Map Cell Deltas: {row.symbol} "
        f"({nx}x{ny} · {multi.changed_cells}/{multi.total_cells} cells · {format_signed_hex_offset(row.addr_offset)})"
    )
    return (
        '<div class="fig">'
        f'<div class="fig-cap">{escape_html(cap)}</div>'
        '<table class="hm-tbl">'
        f'<thead><tr><th>Y \\ X</th>{head_cells}</tr></thead>'
        f'<tbody>{"".join(body_rows)}</tbody>'
        "</table></div>"
    )


def _render_h2_curve_svg(row: FullCalCompareRow, fig_num: int) -> str:
    multi = row.multi
    if multi is None or not multi.values_a or not multi.values_b:
        return ""
    n = min(len(multi.values_a), len(multi.values_b))
    pts_a = [v if v is not None else 0.0 for v in multi.values_a[:n]]
    pts_b = [v if v is not None else 0.0 for v in multi.values_b[:n]]
    all_v = pts_a + pts_b
    vmin = min(all_v)
    vmax = max(all_v)
    if vmax <= vmin:
        vmax = vmin + 1.0
    xs = [
        42.0 + (330.0 * i / max(1, n - 1))
        for i in range(n)
    ]

    def _y(v: float) -> float:
        return 102.0 - 80.0 * ((v - vmin) / (vmax - vmin))

    coords_a = [(xs[i], _y(pts_a[i])) for i in range(n)]
    coords_b = [(xs[i], _y(pts_b[i])) for i in range(n)]
    poly_a = " ".join(f"{x:.1f},{y:.1f}" for x, y in coords_a)
    poly_b = " ".join(f"{x:.1f},{y:.1f}" for x, y in coords_b)
    shade_pts = poly_b + " " + " ".join(f"{x:.1f},{y:.1f}" for x, y in reversed(coords_a))

    dots: List[str] = []
    for i in range(n):
        if abs(pts_b[i] - pts_a[i]) > 1e-12:
            dots.append(f'<circle cx="{coords_b[i][0]:.1f}" cy="{coords_b[i][1]:.1f}" r="3.5" fill="#0f766e"/>')

    x_labels: List[str] = []
    x_src = multi.x_axis_b if len(multi.x_axis_b) >= n else tuple(float(i) for i in range(n))
    step = max(1, n // 6)
    for i in range(0, n, step):
        x_labels.append(
            f'<text x="{xs[i]:.1f}" y="119" text-anchor="middle" fill="#475569" '
            f'font-family="DejaVu Sans Mono,monospace" font-size="9">{escape_html(f"{x_src[i]:g}")}</text>'
        )
    vmid = 0.5 * (vmin + vmax)
    cap = (
        f"Figure 2.{fig_num} — 1D Curve Overlay: {row.symbol} "
        f"({n} pts · max Δ {multi.max_abs_delta:g} · {format_signed_hex_offset(row.addr_offset)})"
    )
    aria = escape_html(f"1D Curve overlay for {row.symbol}")
    return (
        '<div class="fig">'
        f'<div class="fig-cap">{escape_html(cap)}</div>'
        f'<svg viewBox="0 0 400 132" width="100%" height="132" role="img" aria-label="{aria}">'
        '<line x1="42" y1="20" x2="376" y2="20" stroke="#e2e8f0" stroke-width="1"/>'
        '<line x1="42" y1="62" x2="376" y2="62" stroke="#e2e8f0" stroke-width="1"/>'
        '<line x1="42" y1="104" x2="376" y2="104" stroke="#64748b" stroke-width="1.2"/>'
        '<line x1="42" y1="18" x2="42" y2="104" stroke="#64748b" stroke-width="1.2"/>'
        f'<polygon points="{shade_pts}" fill="#ccfbf1" fill-opacity="0.45"/>'
        f'<polyline points="{poly_a}" fill="none" stroke="#d97706" stroke-width="2" stroke-dasharray="5,4"/>'
        f'<polyline points="{poly_b}" fill="none" stroke="#0f766e" stroke-width="2.5"/>'
        + "".join(dots)
        + "".join(x_labels)
        + f'<text x="36" y="24" text-anchor="end" fill="#475569" font-family="DejaVu Sans Mono,monospace" font-size="9">{escape_html(f"{vmax:g}")}</text>'
        + f'<text x="36" y="65" text-anchor="end" fill="#475569" font-family="DejaVu Sans Mono,monospace" font-size="9">{escape_html(f"{vmid:g}")}</text>'
        + f'<text x="36" y="106" text-anchor="end" fill="#475569" font-family="DejaVu Sans Mono,monospace" font-size="9">{escape_html(f"{vmin:g}")}</text>'
        + '<line x1="215" y1="10" x2="233" y2="10" stroke="#d97706" stroke-width="2" stroke-dasharray="4,3"/>'
        + '<text x="237" y="13" fill="#475569" font-family="system-ui,sans-serif" font-size="10">Set A</text>'
        + '<line x1="292" y1="10" x2="310" y2="10" stroke="#0f766e" stroke-width="2.5"/>'
        + f'<text x="314" y="13" fill="#475569" font-family="system-ui,sans-serif" font-size="10">{escape_html(f"Set B (max Δ {multi.max_abs_delta:g})")}</text>'
        + "</svg></div>"
    )


def _render_h2_val_blk_figure(row: FullCalCompareRow, fig_num: int) -> str:
    multi = row.multi
    if multi is None or not multi.values_b:
        return ""
    n = len(multi.values_b)
    hdrs = "".join(f"<th>[{i}]</th>" for i in range(n))
    cells: List[str] = []
    for i in range(n):
        vb = multi.values_b[i]
        dv = multi.deltas[i] if i < len(multi.deltas) else None
        val_txt = f"{vb:g}" if vb is not None else "-"
        if dv is not None and abs(dv) > 1e-12:
            cells.append(f'<td class="hm-mid"><strong>{escape_html(val_txt)}</strong> <span class="hm-d">{escape_html(f"{dv:+g}")}</span></td>')
        else:
            cells.append(f'<td class="hm-eq">{escape_html(val_txt)} <span class="hm-d">·</span></td>')
    cap = (
        f"Figure 2.{fig_num} — Value Block Deltas: {row.symbol} "
        f"({multi.changed_cells}/{multi.total_cells} elems · {format_signed_hex_offset(row.addr_offset)})"
    )
    return (
        '<div class="fig">'
        f'<div class="fig-cap">{escape_html(cap)}</div>'
        '<table class="hm-tbl">'
        f"<thead><tr>{hdrs}</tr></thead>"
        f"<tbody><tr>{''.join(cells)}</tr></tbody>"
        "</table></div>"
    )


def _render_full_cal_html(result: FullCalCompareResult, timestamp: datetime) -> str:
    ts_utc = format_report_utc(timestamp)
    val_n = result.counts.get(FULL_CMP_VAL_CHANGED, 0)
    def_n = result.counts.get(FULL_CMP_DEF_CHANGED, 0)
    reloc_n = result.counts.get(FULL_CMP_RELOCATED_ONLY, 0)
    drift_n = len(result.mac_drifts)
    unattr_n = len(result.unattributed_spans)
    ool_n = sum(1 for r in result.rows if r.in_limits_b is False)
    brk_n = sum(1 for r in result.rows if r.a2l_risk == A2L_RISK_BREAKING)

    flags: List[str] = []
    if ool_n:
        flags.append(f"{ool_n} Out-of-Limits")
    if brk_n:
        flags.append(f"{brk_n} Breaking A2L")
    if drift_n:
        flags.append(f"{drift_n} MAC Drift")
    if unattr_n:
        flags.append(f"{unattr_n} Unattributed Span(s)")
    stamp_cls = "stamp" if flags else "stamp stamp-ok"
    stamp_txt = (
        f"Review Required · {', '.join(flags)}"
        if flags
        else "Ready for Calibration Release"
    )

    sa, sb = result.set_a, result.set_b
    mac_a_desc = f" | {sa.mac_label} ({sa.mac_record_count} tags)" if sa.mac_label else ""
    mac_b_desc = f" | {sb.mac_label} ({sb.mac_record_count} tags)" if sb.mac_label else ""
    set_a_line = f"{sa.label}: {sa.image_label} (sha256:{sa.image_sha256[:12]}...) | {sa.a2l_label} ({sa.a2l_symbol_count} syms){mac_a_desc}"
    set_b_line = f"{sb.label}: {sb.image_label} (sha256:{sb.image_sha256[:12]}...) | {sb.a2l_label} ({sb.a2l_symbol_count} syms){mac_b_desc}"
    gate_line = (
        f"{val_n} value Δ · {def_n} A2L def Δ ({brk_n} breaking) · "
        f"{ool_n} Set B limit violation(s) · {drift_n} MAC↔A2L drift · "
        f"{unattr_n} unattributed raw span(s) ({result.coverage.unattributed_changed_bytes} B)"
    )

    active_rows = [
        r
        for r in result.rows
        if r.status not in (FULL_CMP_RELOCATED_ONLY, FULL_CMP_UNCHANGED)
    ]
    reloc_rows = [r for r in result.rows if r.status == FULL_CMP_RELOCATED_ONLY]
    unch_rows = [r for r in result.rows if r.status == FULL_CMP_UNCHANGED]

    cal_trs: List[str] = []
    for row in active_rows:
        tag_lbl, tag_cls = _FULL_CMP_TAG_META.get(row.status, (row.status.upper(), "t-val"))
        phys_txt = f"{row.phys_a or '-'} -> {row.phys_b or '-'}"
        if row.kind == "ASCII":
            phys_txt = f"{row.utf_a or '-'} -> {row.utf_b or '-'}"
        dec_txt = f"{row.dec_a or '-'} -> {row.dec_b or '-'}"
        hex_txt = f"{row.hex_a or '-'} -> {row.hex_b or '-'}"
        off_txt = format_signed_hex_offset(row.addr_offset)
        if row.in_limits_b is False:
            gate_cell = '<td class="gate-err">FAIL (Out of Limits)</td>'
        elif row.a2l_risk == A2L_RISK_BREAKING:
            gate_cell = '<td class="gate-err">BREAKING A2L</td>'
        elif row.a2l_risk == A2L_RISK_LIMITS:
            gate_cell = '<td class="gate-warn">LIMITS CHANGED</td>'
        elif row.status == FULL_CMP_REMOVED:
            gate_cell = '<td class="gate-warn">REMOVED</td>'
        else:
            gate_cell = '<td class="gate-ok">PASS</td>'
        cal_trs.append(
            "<tr>"
            f'<td><span class="tag {tag_cls}">{escape_html(tag_lbl)}</span></td>'
            f"<td><code>{escape_html(row.symbol)}</code></td>"
            f"<td>{_render_h2_limit_gauge_svg(row)}</td>"
            f"<td><code>{escape_html(phys_txt)}</code></td>"
            f"<td><code>{escape_html(dec_txt)}</code></td>"
            f"<td><code>{escape_html(hex_txt)}</code></td>"
            f"<td><code>{escape_html(off_txt)}</code></td>"
            f"{gate_cell}"
            "</tr>"
        )
    if not cal_trs:
        cal_trs.append('<tr><td colspan="8">No calibrated value or definition changes detected.</td></tr>')

    figs: List[str] = []
    fig_idx = 0
    for row in active_rows:
        if row.multi is None:
            continue
        fig_idx += 1
        if row.kind == "MAP" and len(row.multi.shape) >= 2:
            figs.append(_render_h2_map_heatmap(row, fig_idx))
        elif row.kind == "CURVE":
            figs.append(_render_h2_curve_svg(row, fig_idx))
        else:
            figs.append(_render_h2_val_blk_figure(row, fig_idx))
    figs_html = f'<div class="two-col">{"".join(figs)}</div>' if figs else ""

    sec3_trs: List[str] = []
    for row in result.rows:
        if row.a2l_risk in (A2L_RISK_BREAKING, A2L_RISK_LIMITS):
            fields_desc = ", ".join(
                f"{fld}: {va} -> {vb}" for fld, va, vb in row.a2l_changed_fields if fld != "address"
            )
            sec3_trs.append(
                "<tr>"
                f'<td><span class="tag t-def">A2L {escape_html(row.a2l_risk.upper())}</span></td>'
                f"<td><code>{escape_html(row.symbol)}</code></td>"
                f"<td>{escape_html(fields_desc or row.note)}</td>"
                f"<td><code>{escape_html(format_signed_hex_offset(row.addr_offset))}</code></td>"
                "</tr>"
            )
    for dr in result.mac_drifts:
        sec3_trs.append(
            "<tr>"
            '<td><span class="tag t-mac">MAC DRIFT</span></td>'
            f"<td><code>{escape_html(dr.symbol)}</code></td>"
            f"<td>{escape_html(dr.note)}</td>"
            f"<td><code>{escape_html(f'drift {format_signed_hex_offset(dr.drift_bytes)}')}</code></td>"
            "</tr>"
        )
    for mr in result.mac_only_rows:
        sec3_trs.append(
            "<tr>"
            '<td><span class="tag t-mac">MAC ONLY</span></td>'
            f"<td><code>{escape_html(mr.name)}</code></td>"
            f"<td>{escape_html(f'{mr.status}: {_a()._fmt_hex(mr.addr_a)} -> {_a()._fmt_hex(mr.addr_b)}')}</td>"
            f"<td><code>{escape_html(format_signed_hex_offset(mr.offset))}</code></td>"
            "</tr>"
        )
    for sp in result.unattributed_spans:
        sec3_trs.append(
            "<tr>"
            '<td><span class="tag t-raw">UNATTRIB</span></td>'
            f"<td><code>{escape_html(f'{_a()._fmt_hex(sp.start)} ({sp.length} B)')}</code></td>"
            "<td>Changed firmware bytes outside all A2L &amp; MAC spans</td>"
            f"<td><code>{escape_html(f'{_fmt_bytes_hex(sp.bytes_a)} -> {_fmt_bytes_hex(sp.bytes_b)}')}</code></td>"
            "</tr>"
        )
    if not sec3_trs:
        sec3_trs.append('<tr><td colspan="4">Zero A2L schema regressions, MAC drifts, or unattributed bytes.</td></tr>')

    reloc_trs = [
        "<tr>"
        f"<td><code>{escape_html(r.symbol)}</code></td>"
        f"<td><code>{escape_html(r.kind)}</code></td>"
        f"<td><code>{escape_html(_a()._fmt_hex(r.addr_a))}</code></td>"
        f"<td><code>{escape_html(_a()._fmt_hex(r.addr_b))}</code></td>"
        f"<td><code>{escape_html(format_signed_hex_offset(r.addr_offset))}</code></td>"
        f"<td><code>{escape_html(r.phys_b or r.hex_b)}</code></td>"
        "</tr>"
        for r in reloc_rows
    ]
    reloc_empty_row = '<tr><td colspan="6">None</td></tr>'
    reloc_appendix = (
        "<details>"
        f"<summary>{escape_html(f'Appendix A — Relocated-Only Symbols ({reloc_n} symbol(s) moved with 100% identical calibrated values)')}</summary>"
        '<table class="data" style="margin-top:8px;">'
        "<thead><tr><th>Symbol</th><th>Kind</th><th>Addr A</th><th>Addr B</th><th>Offset</th><th>Calibrated Value</th></tr></thead>"
        f"<tbody>{''.join(reloc_trs) if reloc_trs else reloc_empty_row}</tbody>"
        "</table></details>"
    )

    unch_appendix = ""
    if unch_rows:
        unch_trs = [
            f"<tr><td><code>{escape_html(r.symbol)}</code></td><td><code>{escape_html(_a()._fmt_hex(r.addr_b))}</code></td><td><code>{escape_html(r.phys_b or r.hex_b)}</code></td></tr>"
            for r in unch_rows
        ]
        unch_appendix = (
            "<details>"
            f"<summary>{escape_html(f'Appendix B — Unchanged Symbols ({len(unch_rows)} symbol(s))')}</summary>"
            '<table class="data" style="margin-top:8px;">'
            "<thead><tr><th>Symbol</th><th>Address</th><th>Calibrated Value</th></tr></thead>"
            f"<tbody>{''.join(unch_trs)}</tbody></table></details>"
        )

    mode_str = "Relocation-Aware S19/HEX+A2L+MAC" if result.mac_result is not None else "Relocation-Aware S19/HEX+A2L"
    doc_id = f"DOC: {_a().FULL_CAL_COMPARE_REPORT_STEM} · Generated: {ts_utc} · Engine: s19_app {__version__} · Mode: {mode_str}"

    body_html = (
        '<div class="doc-head">\n'
        "  <div>\n"
        "    <h1>ECU Calibration Comparison &amp; Release Dossier</h1>\n"
        f'    <div class="doc-id">{escape_html(doc_id)}</div>\n'
        "  </div>\n"
        f'  <div class="{stamp_cls}">{escape_html(stamp_txt)}</div>\n'
        "</div>\n"
        '<table class="meta-tbl">\n'
        f"  <tr><th>Set A (Baseline)</th><td>{escape_html(set_a_line)}</td></tr>\n"
        f"  <tr><th>Set B (Target)</th><td>{escape_html(set_b_line)}</td></tr>\n"
        f"  <tr><th>Validation Gate</th><td>{escape_html(gate_line)}</td></tr>\n"
        "</table>\n"
        "<h2>1. Binary Coverage &amp; Attribution Summary</h2>\n"
        f"{_render_h2_coverage_svg(result)}\n"
        '<div class="stat-strip">\n'
        f'  <div class="st"><div class="n" style="color:var(--accent)">{val_n}</div><div class="k">Calibrated Value Δ</div></div>\n'
        f'  <div class="st"><div class="n" style="color:var(--muted)">{reloc_n}</div><div class="k">Relocated Only (Identical)</div></div>\n'
        f'  <div class="st"><div class="n" style="color:var(--amber)">{def_n}</div><div class="k">A2L Definition Δ</div></div>\n'
        f'  <div class="st"><div class="n" style="color:var(--shift)">{drift_n}</div><div class="k">MAC ↔ A2L Drift</div></div>\n'
        f'  <div class="st"><div class="n" style="color:var(--err)">{unattr_n} ({result.coverage.unattributed_changed_bytes} B)</div><div class="k">Unattributed Raw Spans</div></div>\n'
        "</div>\n"
        "<h2>2. Calibrated Value Changes (Set A → Set B)</h2>\n"
        '<table class="data">\n'
        "  <thead><tr><th>Tag</th><th>Symbol</th><th>Limits Gauge</th><th>Physical A → B</th><th>Raw Dec</th><th>Raw Hex</th><th>Address Δ</th><th>A2L B Gate</th></tr></thead>\n"
        f"  <tbody>{''.join(cal_trs)}</tbody>\n"
        "</table>\n"
        f"{figs_html}\n"
        "<h2>3. A2L Schema, MAC Drift &amp; Unattributed Binary Spans</h2>\n"
        '<table class="data">\n'
        "  <thead><tr><th>Layer</th><th>Identifier</th><th>Finding</th><th>Raw Bytes / Offset</th></tr></thead>\n"
        f"  <tbody>{''.join(sec3_trs)}</tbody>\n"
        "</table>\n"
        f"{reloc_appendix}\n"
        f"{unch_appendix}\n"
        '<div class="signoff">\n'
        '  <div class="sig-box"><strong>Calibration Engineer</strong><br/>Name / Date / Signature</div>\n'
        '  <div class="sig-box"><strong>SW Integration</strong><br/>Name / Date / Signature</div>\n'
        '  <div class="sig-box"><strong>Release Disposition</strong><br/>[ ] Approved &nbsp; [ ] Hold</div>\n'
        "</div>"
    )
    return render_html_document(
        title=f"ECU Calibration Release Dossier — {sa.label} vs {sb.label}",
        body_html=body_html,
        extra_css=_H2_EXTRA_CSS,
        light_default=True,
    )


def _render_full_cal_markdown(result: FullCalCompareResult, timestamp: datetime) -> str:
    ts_str = format_report_utc(timestamp)
    sa, sb, cov = result.set_a, result.set_b, result.coverage
    lines: List[str] = [
        f"# ECU Calibration Set Comparison Report — {md_safe(sa.label, limit=_a()._MD_CELL_LIMIT)} vs {md_safe(sb.label, limit=_a()._MD_CELL_LIMIT)}",
        "",
        f"- **Generated (UTC):** `{ts_str}` (`s19_app {__version__}`)",
        f"- **Set A (Baseline):** {md_code(sa.image_label)} (`sha256:{sa.image_sha256}`), A2L {md_code(sa.a2l_label)} (`{sa.a2l_symbol_count}` syms)"
        + (f", MAC {md_code(sa.mac_label)} (`{sa.mac_record_count}` tags)" if sa.mac_label else ""),
        f"- **Set B (Target):** {md_code(sb.image_label)} (`sha256:{sb.image_sha256}`), A2L {md_code(sb.a2l_label)} (`{sb.a2l_symbol_count}` syms)"
        + (f", MAC {md_code(sb.mac_label)} (`{sb.mac_record_count}` tags)" if sb.mac_label else ""),
        "",
        "## Binary Diff Coverage",
        "",
        "| Bucket | Changed Bytes | Share |",
        "| --- | ---: | ---: |",
        f"| A2L Calibrations | {cov.a2l_changed_bytes} | {cov.a2l_pct:.2f}% |",
        f"| MAC-Only Tags | {cov.mac_only_changed_bytes} | {cov.mac_pct:.2f}% |",
        f"| Unattributed Raw Firmware | {cov.unattributed_changed_bytes} | {cov.unattributed_pct:.2f}% |",
        f"| **Total Changed Bytes** | **{cov.total_changed_bytes}** | **100.00%** |",
        "",
        "## Calibration Symbols (Complete Set)",
        "",
        "| Status | Symbol | Kind | Addr A | Addr B | Offset | Physical A -> B | Raw Dec | Raw Hex | UTF-8 | A2L Risk | MAC |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for r in result.rows:
        lines.append(
            "| "
            + " | ".join(
                [
                    md_code(r.status),
                    md_code(r.symbol),
                    md_safe(r.kind, limit=_a()._MD_CELL_LIMIT),
                    md_code(_a()._fmt_hex(r.addr_a)),
                    md_code(_a()._fmt_hex(r.addr_b)),
                    md_code(format_signed_hex_offset(r.addr_offset)),
                    md_safe(f"{r.phys_a or '-'} -> {r.phys_b or '-'}", limit=_a()._MD_CELL_LIMIT),
                    md_safe(f"{r.dec_a or '-'} -> {r.dec_b or '-'}", limit=_a()._MD_CELL_LIMIT),
                    md_code(f"{r.hex_a or '-'} -> {r.hex_b or '-'}"),
                    md_safe(f"{r.utf_a or '-'} -> {r.utf_b or '-'}", limit=_a()._MD_CELL_LIMIT),
                    md_safe(r.a2l_risk or "-", limit=_a()._MD_CELL_LIMIT),
                    md_safe(
                        f"{r.mac_status} ({format_signed_hex_offset(r.mac_drift_bytes)})"
                        if r.mac_status == "drift"
                        else r.mac_status,
                        limit=_a()._MD_CELL_LIMIT,
                    ),
                ]
            )
            + " |"
        )

    multi_rows = [r for r in result.rows if r.multi is not None]
    if multi_rows:
        lines.extend(["", "## Multi-Element Summaries (VAL_BLK / CURVE / MAP)", ""])
        for r in multi_rows:
            m = r.multi
            assert m is not None
            lines.append(
                f"- {md_code(r.symbol)} ({md_safe(r.kind, limit=_a()._MD_CELL_LIMIT)}, shape `{m.shape}`): "
                f"`{m.changed_cells}/{m.total_cells}` cells changed, max `|Δ| = {m.max_abs_delta:g}`."
            )

    lines.extend(["", "## MAC Drift, MAC-Only Tags & Unattributed Raw Spans", ""])
    if result.mac_drifts:
        lines.append("### MAC <-> A2L Drift")
        lines.append("")
        for dr in result.mac_drifts:
            lines.append(
                f"- {md_code(dr.symbol)}: {md_safe(dr.note, limit=_a()._MD_CELL_LIMIT)} "
                f"(drift {md_code(format_signed_hex_offset(dr.drift_bytes))})"
            )
        lines.append("")
    if result.mac_only_rows:
        lines.append("### MAC-Only Tags")
        lines.append("")
        for mr in result.mac_only_rows:
            lines.append(
                f"- {md_code(mr.name)} ({md_safe(mr.status, limit=_a()._MD_CELL_LIMIT)}): "
                f"{md_code(_a()._fmt_hex(mr.addr_a))} -> {md_code(_a()._fmt_hex(mr.addr_b))} "
                f"({md_code(format_signed_hex_offset(mr.offset))})"
            )
        lines.append("")
    if result.unattributed_spans:
        lines.append("### Unattributed Raw Firmware Spans")
        lines.append("")
        for sp in result.unattributed_spans:
            lines.append(
                f"- {md_code(_a()._fmt_hex(sp.start))}..{md_code(_a()._fmt_hex(sp.end))} (`{sp.length} B`): "
                f"{md_code(_fmt_bytes_hex(sp.bytes_a))} -> {md_code(_fmt_bytes_hex(sp.bytes_b))}"
            )
        lines.append("")
    if not result.mac_drifts and not result.mac_only_rows and not result.unattributed_spans:
        lines.append("None detected.")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
