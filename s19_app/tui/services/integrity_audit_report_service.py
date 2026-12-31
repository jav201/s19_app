"""Pure headless Integrity Audit v2 report service for s19_app (10th Reports Hub family).

Renders self-contained zero-``<script>`` HTML (Calm Dark + Paper Light print via
``report_style``), Mode-A-safe Markdown, and strict RFC 8259 JSON reports from a
:class:`s19_app.validation.ValidationReport` / :class:`AuditSummaryV2`.

Features:
- 5-Domain Verification Gates (``FIRMWARE``, ``A2L_STRUCTURE``, ``A2L_OVERLAPS``,
  ``CROSS_FORENSICS``, ``CAL_SANITY``) with ``PASS`` / ``WARN`` / ``BLOCK`` verdicts.
- Untruncated exact finding counts & explicit truncation-delta ledger (no silent drops).
- Spatial Memory Atlas SVG + per-segment zone breakdown (including ``(unmapped)``
  and ``(Global / Unaddressed)``).
- Zero-JS CSS-filterable Actionable Root-Cause Clusters (connected-component islands
  and rule patterns) with inline SVG overlap geometry bars, live S19/HEX forensics
  proofs (``PROVEN_NO_INLINE_HEADER``, ``PROVEN_DATATYPE_*``, ``PROVEN_AXIS_DIM_*``),
  affected symbol metadata, and underlying findings.

Security & architectural boundary (``R-RPT-HUB.7``):
- ZERO ``textual``, ``rich``, ``logging``, or ``folio_a2l`` imports.
- ZERO ``<script>`` tags, ZERO inline event handlers, ZERO external URLs / CDN.
- Atomic ``O_CREAT | O_EXCL`` writes with ``-01..-99`` collision suffixes.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any, Callable, Optional, Tuple

from ...validation.audit_v2 import (
    AUDIT_DOMAIN_ORDER,
    ActionableCluster,
    AuditSummaryV2,
    DomainGate,
    build_audit_summary_v2,
    classify_issue_domain,
    run_cross_firmware_forensics,
)
from ...validation.model import ValidationIssue, ValidationSeverity
from ...version import __version__
from .artifact_diff_report_service import _next_report_filename, _write_report_atomic
from .markdown_safety import md_safe
from .report_style import (
    BarSegment,
    FilterOption,
    KpiCard,
    escape_html,
    format_report_utc,
    render_callout,
    render_details_card,
    render_footer,
    render_html_document,
    render_kpi_strip,
    render_pill,
    render_report_header,
    render_stacked_bar_svg,
    render_status_filter,
    render_toc,
)

#: Canonical filename stem for Reports Hub Integrity Audit reports.
INTEGRITY_AUDIT_REPORT_STEM: str = "integrity-audit-report"

#: Filename regexes for Integrity Audit reports.
INTEGRITY_AUDIT_MD_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(?:-\d{2})?-integrity-audit-report\.md\Z"
)
INTEGRITY_AUDIT_HTML_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(?:-\d{2})?-integrity-audit-report\.html\Z"
)

#: Cap on raw findings rendered in the flat findings table (exact untruncated ledger
#: always shows 100% of counts and deltas).
MAX_HTML_FINDINGS_ROWS: int = 500
MAX_MD_FINDINGS_ROWS: int = 250

_VERDICT_TONE: dict[str, str] = {
    "PASS": "ok",
    "WARN": "warn",
    "BLOCK": "err",
}

_SEV_TONE: dict[str, str] = {
    "ERROR": "err",
    "WARNING": "warn",
    "INFO": "info",
    "OK": "ok",
    "NEUTRAL": "neutral",
}

_EXTRA_CSS: str = """
.gate-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(195px, 1fr)); gap: 10px; margin: 0 0 14px; }
.gate-card { background: var(--surface-alt); border: 1px solid var(--border); border-top: 3px solid var(--border-strong); border-radius: 5px; padding: 10px 12px; }
.gate-ok { border-top-color: var(--ok); }
.gate-warn { border-top-color: var(--amber); }
.gate-err { border-top-color: var(--err); }
.gate-head { display: flex; justify-content: space-between; align-items: center; gap: 6px; margin-bottom: 6px; }
.gate-name { font: 700 11.5px var(--font-mono); color: var(--text-strong); letter-spacing: 0.02em; }
.gate-stats { font: 11.5px var(--font-mono); color: var(--muted); display: flex; flex-wrap: wrap; gap: 6px 10px; }
.cluster-meta { display: flex; flex-wrap: wrap; gap: 6px 12px; font: 11.5px var(--font-mono); color: var(--muted); margin-bottom: 8px; }
.cluster-summary-left { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; flex: 1 1 auto; }
.cluster-summary-right { font: 11.5px var(--font-mono); color: var(--muted); white-space: nowrap; }
.geom-box { background: var(--bg); border: 1px solid var(--border); border-radius: 5px; padding: 8px 10px; margin: 0 0 10px; }
.geom-title { font: 700 11px var(--font-mono); text-transform: uppercase; color: var(--accent); margin-bottom: 6px; display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.atlas-svg-wrap { background: var(--surface-alt); border: 1px solid var(--border); border-radius: 5px; padding: 10px 12px; margin-bottom: 12px; }
@media print {
  .gate-card, .geom-box, .atlas-svg-wrap { break-inside: avoid; }
}
"""


def _md(value: object, *, limit: int = 240) -> str:
    """Mode-A safe Markdown cell helper with explicit byte/char cap."""
    return md_safe(str(value or ""), limit=limit)


def _norm_sev(sev: Any) -> str:
    if isinstance(sev, ValidationSeverity):
        return sev.value.upper()
    return str(sev or "INFO").strip().upper()


def _fmt_addr(addr: Optional[int]) -> str:
    if isinstance(addr, int) and not isinstance(addr, bool):
        return f"0x{addr:08X}"
    return "—"


def _extract_loaded_fw_context(
    loaded_file: Any,
) -> Tuple[Optional[Mapping[int, int]], list[Tuple[int, int]], str]:
    if loaded_file is None:
        return None, [], ""
    mem_map = getattr(loaded_file, "mem_map", None)
    ranges = getattr(loaded_file, "ranges", None)
    path_val = getattr(loaded_file, "path", None)
    fw_name = Path(path_val).name if path_val is not None else ""
    range_list = (
        [(int(s), int(e)) for s, e in ranges]
        if isinstance(ranges, Sequence) and not isinstance(ranges, (str, bytes))
        else []
    )
    return (
        mem_map if isinstance(mem_map, Mapping) else None,
        range_list,
        fw_name,
    )


def ensure_audit_summary(
    report: Any,
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
) -> Tuple[AuditSummaryV2, list[ValidationIssue]]:
    """Return ``(AuditSummaryV2, effective_issues)``, enriching with live firmware
    forensics when a loaded image memory map is available and was not already
    incorporated into ``report.audit_summary``."""
    raw_issues = list(getattr(report, "issues", ()) or ())
    mem_map, s19_ranges, loaded_name = _extract_loaded_fw_context(loaded_file)
    eff_fw_name = firmware_name or loaded_name

    existing = getattr(report, "audit_summary", None)
    tags: list[Mapping[str, Any]] = []
    if a2l_records is not None:
        tags = [t for t in a2l_records if isinstance(t, Mapping)]
    elif isinstance(a2l_data, Mapping):
        tags = [t for t in (a2l_data.get("tags") or ()) if isinstance(t, Mapping)]

    if isinstance(existing, AuditSummaryV2):
        has_live = bool(existing.firmware_provenance.get("has_live_bytes"))
        if mem_map is not None and not has_live and tags:
            extra_cross = run_cross_firmware_forensics(
                a2l_data, tags, s19_ranges, mem_map
            )
            # Merge without duplicating existing codes on same symbol/address
            seen_keys = {
                (i.code, i.symbol, i.address) for i in raw_issues
            }
            merged = list(raw_issues)
            for ex in extra_cross:
                k = (ex.code, ex.symbol, ex.address)
                if k not in seen_keys:
                    seen_keys.add(k)
                    merged.append(ex)
            merged_stats: dict[str, Any] = {
                "raw_counts_by_code": dict(existing.raw_counts_by_code),
                "raw_counts_by_severity": dict(existing.raw_counts_by_severity),
                "pair_cap_hit": existing.pair_cap_hit,
            }
            fw_prov = dict(existing.firmware_provenance)
            fw_prov.update(
                {
                    "filename": eff_fw_name or fw_prov.get("filename", ""),
                    "range_count": len(s19_ranges) or fw_prov.get("range_count", 0),
                    "byte_count": len(mem_map),
                    "has_live_bytes": True,
                }
            )
            rebuilt = build_audit_summary_v2(
                merged,
                a2l_data=a2l_data,
                a2l_tags=tags,
                audit_stats=merged_stats,
                firmware_mem_map=mem_map,
                firmware_provenance=fw_prov,
            )
            return rebuilt, merged
        return existing, raw_issues

    # Legacy ValidationReport without precomputed audit_summary
    merged = list(raw_issues)
    if mem_map is not None and tags:
        extra_cross = run_cross_firmware_forensics(a2l_data, tags, s19_ranges, mem_map)
        seen_keys = {(i.code, i.symbol, i.address) for i in merged}
        for ex in extra_cross:
            k = (ex.code, ex.symbol, ex.address)
            if k not in seen_keys:
                seen_keys.add(k)
                merged.append(ex)
    fw_prov = (
        {
            "filename": eff_fw_name,
            "range_count": len(s19_ranges),
            "byte_count": len(mem_map) if mem_map is not None else 0,
            "has_live_bytes": mem_map is not None,
        }
        if (eff_fw_name or s19_ranges or mem_map is not None)
        else {}
    )
    summary = build_audit_summary_v2(
        merged,
        a2l_data=a2l_data,
        a2l_tags=tags,
        firmware_mem_map=mem_map,
        firmware_provenance=fw_prov,
    )
    return summary, merged


def _build_code_ledger_rows(
    summary: AuditSummaryV2,
    issues: Sequence[ValidationIssue],
) -> list[dict[str, Any]]:
    """Build deterministic code ledger sorted by severity -> raw count desc -> code."""
    sev_by_code: dict[str, str] = {}
    dom_by_code: dict[str, str] = {}
    sev_rank = {"ERROR": 0, "WARNING": 1, "INFO": 2}
    for issue in issues:
        code = str(issue.code or "UNKNOWN")
        sev = _norm_sev(issue.severity)
        prev = sev_by_code.get(code)
        if prev is None or sev_rank.get(sev, 9) < sev_rank.get(prev, 9):
            sev_by_code[code] = sev
        dom_by_code[code] = classify_issue_domain(issue)

    rows: list[dict[str, Any]] = []
    all_codes = sorted(
        set(summary.raw_counts_by_code) | set(summary.emitted_counts_by_code)
    )
    for code in all_codes:
        raw_cnt = int(summary.raw_counts_by_code.get(code, 0))
        emit_cnt = int(summary.emitted_counts_by_code.get(code, 0))
        trunc_cnt = int(summary.truncated_by_code.get(code, max(0, raw_cnt - emit_cnt)))
        sev = sev_by_code.get(code, "WARNING")
        dom = dom_by_code.get(code, "A2L_STRUCTURE")
        rows.append(
            {
                "code": code,
                "domain": dom,
                "severity": sev,
                "raw": raw_cnt,
                "emitted": emit_cnt,
                "truncated": trunc_cnt,
            }
        )
    rows.sort(
        key=lambda r: (
            sev_rank.get(r["severity"], 9),
            -r["raw"],
            r["code"],
        )
    )
    return rows


def _render_spatial_atlas_svg(zones: Sequence[Mapping[str, Any]]) -> str:
    """Render an inline proportional Spatial Memory Atlas SVG (zero xmlns URLs)."""
    if not zones:
        return '<p class="muted">No memory segments or issue zones recorded.</p>'
    width = 960.0
    height = 76.0
    pad = 8.0
    n = len(zones)
    gap = 6.0 if n <= 16 else 2.0
    usable = max(1.0, width - 2.0 * pad - gap * max(0, n - 1))
    weights = [
        float(max(1, int(z.get("errors", 0)) * 5 + int(z.get("warnings", 0)) * 2 + int(z.get("infos", 0)) + 1))
        for z in zones
    ]
    total_w = sum(weights) or float(n)
    min_w = min(68.0, usable / max(1, n))
    extra = max(0.0, usable - min_w * n)

    elems: list[str] = [
        '<rect class="svg-track" x="0" y="0" width="960" height="76" rx="5"/>'
    ]
    x = pad
    for idx, z in enumerate(zones):
        bw = (width - pad - x) if idx == n - 1 else (min_w + extra * (weights[idx] / total_w))
        bw = max(4.0, bw)
        errs = int(z.get("errors", 0))
        warns = int(z.get("warnings", 0))
        infos = int(z.get("infos", 0))
        if errs > 0:
            cls = "svg-err"
        elif warns > 0:
            cls = "svg-warn"
        elif infos > 0:
            cls = "svg-info"
        else:
            cls = "svg-ok"
        zname = escape_html(str(z.get("name") or "?"), limit=24)
        cl_cnt = len(z.get("cluster_ids") or ())
        elems.append(
            f'<rect class="{cls}" x="{x:.1f}" y="12" width="{bw:.1f}" height="28" rx="3">'
            f"<title>{zname}: {errs}E / {warns}W / {infos}I ({cl_cnt} cluster(s))</title>"
            "</rect>"
        )
        if bw >= 56.0:
            tx = x + bw * 0.5
            elems.append(
                f'<text x="{tx:.1f}" y="58" text-anchor="middle" fill="var(--text)" '
                f'font-size="10.5" font-family="var(--font-mono)">{zname[:14]}</text>'
            )
            elems.append(
                f'<text x="{tx:.1f}" y="70" text-anchor="middle" fill="var(--muted)" '
                f'font-size="9.5" font-family="var(--font-mono)">{errs}E/{warns}W/{infos}I</text>'
            )
        x += bw + gap

    return (
        '<div class="atlas-svg-wrap">'
        '<div class="viz-title"><span>Spatial Memory Atlas (Segment &amp; Zone Severity Map)</span>'
        f'<span class="mono">{n} zone(s)</span></div>'
        '<svg role="img" aria-label="Spatial Memory Atlas" viewBox="0 0 960 76" '
        'width="100%" height="76">'
        + "".join(elems)
        + "</svg>"
        '<div class="viz-legend">'
        '<span><svg class="viz-dot" viewBox="0 0 10 10" aria-hidden="true"><rect class="svg-err" width="10" height="10" rx="2"/></svg>Blocking Errors</span>'
        '<span><svg class="viz-dot" viewBox="0 0 10 10" aria-hidden="true"><rect class="svg-warn" width="10" height="10" rx="2"/></svg>Warnings</span>'
        '<span><svg class="viz-dot" viewBox="0 0 10 10" aria-hidden="true"><rect class="svg-info" width="10" height="10" rx="2"/></svg>Info / Aliases</span>'
        '<span><svg class="viz-dot" viewBox="0 0 10 10" aria-hidden="true"><rect class="svg-ok" width="10" height="10" rx="2"/></svg>Clean Segment</span>'
        "</div></div>"
    )


def _render_overlap_geometry_svg(geom: Mapping[str, Any]) -> str:
    """Render an inline SVG flash geometry bar comparing Symbol A span vs Linker Gap vs Symbol B."""
    a_span = int(geom.get("a_span_bytes") or 0)
    b_span = int(geom.get("b_span_bytes") or 0)
    gap = int(geom.get("gap_bytes") or 0)
    ov = int(geom.get("overlap_bytes") or 0)
    if a_span <= 0 or b_span <= 0:
        return ""
    total = max(a_span, gap + b_span, 1)
    w = 600.0
    a_w = max(8.0, (a_span / total) * w)
    b_x = max(0.0, (gap / total) * w)
    b_w = max(8.0, min(w - b_x, (b_span / total) * w))
    ov_x = b_x
    ov_w = max(4.0, min(a_w - ov_x, (ov / total) * w)) if ov > 0 and a_w > ov_x else 0.0

    sym_a = escape_html(str(geom.get("symbol_a") or "A"), limit=40)
    sym_b = escape_html(str(geom.get("symbol_b") or "B"), limit=40)
    a_range = escape_html(f"{geom.get('a_start', '')}..{geom.get('a_end', '')}")
    b_range = escape_html(f"{geom.get('b_start', '')}..{geom.get('b_end', '')}")

    ov_rect = (
        f'<rect class="svg-err" x="{ov_x:.1f}" y="6" width="{ov_w:.1f}" height="38" opacity="0.88"/>'
        if ov_w > 0
        else ""
    )
    hdr_hex = str(geom.get("header_bytes_hex") or "").strip()
    hdr_line = (
        f'<div class="cluster-meta" style="margin-top:6px"><span>Live flash bytes @ {escape_html(str(geom.get("a_start", "")))}: <code>{escape_html(hdr_hex)}</code></span></div>'
        if hdr_hex
        else ""
    )
    return (
        '<div class="geom-box">'
        f'<div class="geom-title"><span>Flash Overlap Geometry</span>'
        f'<span>Gap: {gap} B &middot; Overlap: {ov} B</span></div>'
        '<svg role="img" aria-label="Overlap geometry diagram" viewBox="0 0 600 50" width="100%" height="50">'
        '<rect class="svg-track" x="0" y="0" width="600" height="50" rx="4"/>'
        f'<rect class="svg-a2l" x="0" y="6" width="{a_w:.1f}" height="16" rx="2"/>'
        f'<rect class="svg-mac" x="{b_x:.1f}" y="28" width="{b_w:.1f}" height="16" rx="2"/>'
        f"{ov_rect}"
        "</svg>"
        '<div class="cluster-meta" style="margin-top:5px">'
        f"<span><strong>A:</strong> <code>{sym_a}</code> ({a_range}, {a_span} B)</span>"
        f"<span><strong>B:</strong> <code>{sym_b}</code> ({b_range}, {b_span} B)</span>"
        "</div>"
        f"{hdr_line}"
        "</div>"
    )


def render_integrity_audit_md(
    report: Any,
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
    a2l_name: str = "",
    mac_name: str = "",
    generated_at: Optional[datetime] = None,
) -> str:
    """Render an Integrity Audit v2 report in Mode-A-safe Markdown (LF-only)."""
    summary, issues = ensure_audit_summary(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_records,
        loaded_file=loaded_file,
        firmware_name=firmware_name,
    )
    cov = getattr(report, "coverage", None)
    ts_str = format_report_utc(generated_at)
    fw_label = firmware_name or str(summary.firmware_provenance.get("filename") or "") or "—"
    a2l_label = a2l_name or (
        Path(str(a2l_data["path"])).name
        if isinstance(a2l_data, Mapping) and a2l_data.get("path")
        else "—"
    )
    mac_label = mac_name or "—"

    raw_e = int(summary.raw_counts_by_severity.get("ERROR", 0))
    raw_w = int(summary.raw_counts_by_severity.get("WARNING", 0))
    raw_i = int(summary.raw_counts_by_severity.get("INFO", 0))
    total_trunc = sum(summary.truncated_by_severity.values())

    lines: list[str] = [
        f"# Integrity Audit Report (v{summary.schema_version})",
        "",
        f"- **Overall Verdict:** `{summary.overall_verdict}`",
        f"- **Generated (UTC):** {ts_str}",
        f"- **Tool:** s19_app v{__version__}",
        f"- **Firmware:** {_md(fw_label)}",
        f"- **A2L:** {_md(a2l_label)}",
        f"- **MAC:** {_md(mac_label)}",
        f"- **Exact Totals (Untruncated):** {raw_e} ERROR, {raw_w} WARNING, {raw_i} INFO ({total_trunc} truncated from detail list)",
        f"- **Actionable Clusters:** {len(summary.island_clusters)} island(s), {len(summary.pattern_clusters)} pattern(s)",
    ]
    if cov is not None:
        lines.append(
            f"- **Coverage:** A2L->S19 {cov.a2l_in_s19}/{cov.a2l_total} ({cov.a2l_in_s19_pct():.1f}%) | "
            f"MAC->S19 {cov.mac_in_s19}/{cov.mac_total} ({cov.mac_in_s19_pct():.1f}%) | "
            f"A2L<->MAC {cov.a2l_mac_address_matches}/{cov.a2l_mac_intersection} ({cov.a2l_mac_match_pct():.1f}%)"
        )
    if summary.pair_cap_hit:
        lines.extend(
            [
                "",
                "> **WARNING:** Overlap pair-check safety cap was reached; review large overlap clusters and rerun after fixing dominant oversized layouts.",
            ]
        )

    lines.extend(
        [
            "",
            "## 1. Verification Gates (5 Domains)",
            "",
            "| Domain | Status | Errors | Warnings | Info | Truncated | Clusters |",
            "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for g in summary.gates:
        lines.append(
            f"| `{g.domain}` | **{g.status}** | {g.errors} | {g.warnings} | {g.infos} | {g.truncated} | {g.clusters} |"
        )

    ledger = _build_code_ledger_rows(summary, issues)
    lines.extend(
        [
            "",
            "## 2. Untruncated Code Accounting",
            "",
        ]
    )
    if ledger:
        lines.extend(
            [
                "| Code | Domain | Severity | Exact Raw | Emitted | Truncated Delta |",
                "| --- | --- | --- | ---: | ---: | ---: |",
            ]
        )
        for row in ledger:
            lines.append(
                f"| {_md(row['code'], limit=96)} | `{row['domain']}` | {row['severity']} | "
                f"{row['raw']} | {row['emitted']} | {row['truncated']} |"
            )
    else:
        lines.append("_No findings recorded — all 5 verification domains are clean._")

    lines.extend(
        [
            "",
            "## 3. Spatial Memory Atlas",
            "",
        ]
    )
    if summary.segments_atlas:
        lines.extend(
            [
                "| Zone / Segment | Address Range | Errors | Warnings | Info | Clusters |",
                "| --- | --- | ---: | ---: | ---: | ---: |",
            ]
        )
        for z in summary.segments_atlas:
            rng = (
                f"`{_fmt_addr(z.get('base'))}..{_fmt_addr(z.get('end'))}`"
                if isinstance(z.get("base"), int) and isinstance(z.get("end"), int)
                else "—"
            )
            lines.append(
                f"| {_md(str(z.get('name') or '?'), limit=96)} | {rng} | "
                f"{int(z.get('errors', 0))} | {int(z.get('warnings', 0))} | "
                f"{int(z.get('infos', 0))} | {len(z.get('cluster_ids') or ())} |"
            )
    else:
        lines.append("_No segments or addressed findings recorded._")

    lines.extend(
        [
            "",
            "## 4. Actionable Root-Cause Clusters",
            "",
        ]
    )
    if summary.island_clusters:
        lines.extend(
            [
                "| ID | Severity | Domain | Segment | Address Range | Symbols | Findings | Root Cause / Proof |",
                "| --- | --- | --- | --- | --- | ---: | ---: | --- |",
            ]
        )
        for cl in summary.island_clusters:
            rng = (
                f"`{_fmt_addr(cl.addr_start)}..{_fmt_addr(cl.addr_end)}`"
                if isinstance(cl.addr_start, int) and isinstance(cl.addr_end, int)
                else (f"`{_fmt_addr(cl.addr_start)}`" if isinstance(cl.addr_start, int) else "(Global)")
            )
            proof_col = cl.proof_tag or cl.root_cause_code
            safe_proof = f"`{proof_col}`" if re.fullmatch(r"[A-Z0-9_]+", proof_col) else _md(proof_col, limit=80)
            lines.append(
                f"| `{cl.cluster_id}` | **{cl.severity}** | `{cl.domain}` | "
                f"{_md(cl.segment, limit=80)} | {rng} | {cl.symbol_count} | "
                f"{cl.finding_count} | {safe_proof} |"
            )
        # Forensic proof details for proven or ERROR clusters
        forensic_clusters = [
            cl for cl in summary.island_clusters if cl.proof_tag or cl.severity == "ERROR"
        ][:40]
        if forensic_clusters:
            lines.extend(["", "### Forensic Cluster Breakdown", ""])
            for cl in forensic_clusters:
                lines.append(
                    f"- **{cl.cluster_id} [{cl.severity}] {_md(cl.title, limit=160)}** ({_md(cl.segment, limit=80)})"
                )
                if cl.proof_summary:
                    ptag = f"`{cl.proof_tag}`" if re.fullmatch(r"[A-Z0-9_]+", cl.proof_tag) else _md(cl.proof_tag, limit=64)
                    lines.append(f"  - **Proof ({ptag}):** {_md(cl.proof_summary, limit=320)}")
                if cl.recommended_action:
                    lines.append(f"  - **Action:** {_md(cl.recommended_action, limit=260)}")
    else:
        lines.append("_No actionable clusters — zero findings._")

    lines.extend(
        [
            "",
            "## 5. Detailed Findings",
            "",
        ]
    )
    if issues:
        lines.extend(
            [
                "| Severity | Code | Domain | Symbol | Address | Line | Message |",
                "| --- | --- | --- | --- | --- | ---: | --- |",
            ]
        )
        for issue in issues[:MAX_MD_FINDINGS_ROWS]:
            ln_txt = str(issue.line_number) if issue.line_number is not None else "—"
            lines.append(
                f"| {_norm_sev(issue.severity)} | {_md(issue.code, limit=80)} | "
                f"`{classify_issue_domain(issue)}` | {_md(issue.symbol or '—', limit=96)} | "
                f"`{_fmt_addr(issue.address)}` | {ln_txt} | {_md(issue.message, limit=260)} |"
            )
        if len(issues) > MAX_MD_FINDINGS_ROWS:
            lines.append("")
            lines.append(
                f"_Showing first {MAX_MD_FINDINGS_ROWS} of {len(issues)} emitted findings "
                f"(see §2 Untruncated Code Accounting for exact totals across all findings)._"
            )
    else:
        lines.append("_No detailed findings._")

    return "\n".join(lines).replace("\r\n", "\n") + "\n"


def render_integrity_audit_html(
    report: Any,
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
    a2l_name: str = "",
    mac_name: str = "",
    generated_at: Optional[datetime] = None,
    light_default: bool = False,
) -> str:
    """Render an offline zero-``<script>`` Variant C+ Integrity Audit HTML report."""
    summary, issues = ensure_audit_summary(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_records,
        loaded_file=loaded_file,
        firmware_name=firmware_name,
    )
    cov = getattr(report, "coverage", None)
    ts_str = format_report_utc(generated_at)
    fw_label = firmware_name or str(summary.firmware_provenance.get("filename") or "") or "—"
    a2l_label = a2l_name or (
        Path(str(a2l_data["path"])).name
        if isinstance(a2l_data, Mapping) and a2l_data.get("path")
        else "—"
    )
    mac_label = mac_name or "—"

    sym_lookup: dict[str, Mapping[str, Any]] = {}
    for src_seq in (a2l_records or (), (a2l_data.get("tags") or ()) if isinstance(a2l_data, Mapping) else ()):
        for tag in src_seq:
            if isinstance(tag, Mapping):
                nm = str(tag.get("name") or "").strip()
                if nm and nm not in sym_lookup:
                    sym_lookup[nm] = tag

    raw_e = int(summary.raw_counts_by_severity.get("ERROR", 0))
    raw_w = int(summary.raw_counts_by_severity.get("WARNING", 0))
    raw_i = int(summary.raw_counts_by_severity.get("INFO", 0))
    total_trunc = sum(summary.truncated_by_severity.values())
    verdict_tone = _VERDICT_TONE.get(summary.overall_verdict, "neutral")

    meta_items: list[Tuple[str, str]] = [
        ("Generated", ts_str),
        ("Firmware", fw_label),
        ("A2L", a2l_label),
        ("MAC", mac_label),
        ("Live Bytes", "Yes" if summary.firmware_provenance.get("has_live_bytes") else "No"),
    ]
    header_html = render_report_header(
        eyebrow=f"s19_app Integrity Audit v{summary.schema_version}",
        title="A2L & Firmware Integrity Audit Report",
        meta_items=meta_items,
        stamp_text=summary.overall_verdict,
        stamp_tone=verdict_tone,
    )
    toc_html = render_toc(
        [
            ("gates", "1. 5-Domain Gates"),
            ("atlas", "2. Spatial Memory Atlas"),
            ("ledger", "3. Code Ledger"),
            ("clusters", "4. Actionable Clusters"),
            ("patterns", "5. Patterns"),
            ("findings", "6. Detailed Findings"),
        ]
    )

    kpis: list[KpiCard] = [
        KpiCard("Exact Errors", str(raw_e), f"Truncated: {summary.truncated_by_severity.get('ERROR', 0)}", "err" if raw_e else "ok"),
        KpiCard("Exact Warnings", str(raw_w), f"Truncated: {summary.truncated_by_severity.get('WARNING', 0)}", "warn" if raw_w else "ok"),
        KpiCard("Exact Info", str(raw_i), f"Truncated: {summary.truncated_by_severity.get('INFO', 0)}", "info"),
        KpiCard("Actionable Islands", str(len(summary.island_clusters)), f"{len(summary.pattern_clusters)} rule pattern(s)", "accent"),
    ]
    if cov is not None and (cov.a2l_total > 0 or cov.mac_total > 0):
        kpis.append(
            KpiCard(
                "A2L -> S19",
                f"{cov.a2l_in_s19_pct():.1f}%",
                f"{cov.a2l_in_s19} / {cov.a2l_total} symbol(s)",
                "ok" if cov.a2l_in_s19_pct() >= 99.9 else "warn",
            )
        )
    kpi_html = render_kpi_strip(kpis)

    trunc_banner = ""
    if total_trunc > 0 or summary.pair_cap_hit:
        notes: list[str] = []
        if total_trunc > 0:
            notes.append(
                f"{total_trunc} finding(s) exceeded per-severity emission caps and were omitted from the flat detail table; "
                f"exact untruncated totals are preserved in all 5 domain gates and §3 Code Ledger."
            )
        if summary.pair_cap_hit:
            notes.append(
                "Overlap sweep reached the 200,000 pair-check safety cap; fix dominant oversized layouts and re-run."
            )
        trunc_banner = render_callout("Truncation Accounting", escape_html(" ".join(notes)), tone="warn")

    # §1 5-Domain Gates
    gate_cards: list[str] = []
    for g in summary.gates:
        g_tone = _VERDICT_TONE.get(g.status, "neutral")
        gate_cards.append(
            f'<div class="gate-card gate-{g_tone}">'
            f'<div class="gate-head"><span class="gate-name">{escape_html(g.domain)}</span>'
            f'{render_pill(g.status, g_tone)}</div>'
            '<div class="gate-stats">'
            f"<span>E:{g.errors}</span><span>W:{g.warnings}</span><span>I:{g.infos}</span>"
            f"<span>Clusters:{g.clusters}</span>"
            + (f"<span>Trunc:{g.truncated}</span>" if g.truncated else "")
            + "</div></div>"
        )
    sev_bar = render_stacked_bar_svg(
        [
            BarSegment("Errors", raw_e, "svg-err"),
            BarSegment("Warnings", raw_w, "svg-warn"),
            BarSegment("Info", raw_i, "svg-info"),
        ],
        total_label=f"{raw_e + raw_w + raw_i} total exact finding(s)",
        aria_label="Exact Finding Severity Distribution",
    )
    gates_sec = (
        '<h2 id="gates">1. Verification Gates (5 Domains)</h2>'
        '<div class="gate-grid">' + "".join(gate_cards) + "</div>"
        + sev_bar
    )

    # §2 Spatial Memory Atlas
    atlas_svg = _render_spatial_atlas_svg(summary.segments_atlas)
    atlas_rows: list[str] = []
    for z in summary.segments_atlas:
        rng = (
            f"{_fmt_addr(z.get('base'))}..{_fmt_addr(z.get('end'))}"
            if isinstance(z.get("base"), int) and isinstance(z.get("end"), int)
            else "—"
        )
        cids = ", ".join(str(cid) for cid in (z.get("cluster_ids") or ())[:10])
        if len(z.get("cluster_ids") or ()) > 10:
            cids += f" (+{len(z['cluster_ids']) - 10})"
        atlas_rows.append(
            "<tr>"
            f'<td class="sym">{escape_html(str(z.get("name") or "?"))}</td>'
            f'<td class="addr">{escape_html(rng)}</td>'
            f'<td class="num">{int(z.get("errors", 0))}</td>'
            f'<td class="num">{int(z.get("warnings", 0))}</td>'
            f'<td class="num">{int(z.get("infos", 0))}</td>'
            f'<td class="mono">{escape_html(cids or "—")}</td>'
            "</tr>"
        )
    atlas_tbl = (
        '<div class="table-wrap"><table class="data"><thead><tr>'
        "<th>Segment / Zone</th><th>Address Range</th><th class=\"num\">Errors</th>"
        "<th class=\"num\">Warnings</th><th class=\"num\">Info</th><th>Cluster IDs</th>"
        "</tr></thead><tbody>"
        + ("".join(atlas_rows) or '<tr><td colspan="6" class="muted">No segments declared.</td></tr>')
        + "</tbody></table></div>"
    )
    atlas_sec = '<h2 id="atlas">2. Spatial Memory Atlas</h2>' + atlas_svg + atlas_tbl

    # §3 Untruncated Code Ledger
    ledger = _build_code_ledger_rows(summary, issues)
    ledger_rows: list[str] = []
    for row in ledger:
        tone = _SEV_TONE.get(row["severity"], "neutral")
        ledger_rows.append(
            "<tr>"
            f'<td class="sym">{escape_html(row["code"])}</td>'
            f'<td class="mono">{escape_html(row["domain"])}</td>'
            f'<td>{render_pill(row["severity"], tone)}</td>'
            f'<td class="num mono">{row["raw"]}</td>'
            f'<td class="num mono">{row["emitted"]}</td>'
            f'<td class="num mono">{row["truncated"]}</td>'
            "</tr>"
        )
    ledger_sec = (
        '<h2 id="ledger">3. Untruncated Code Accounting Ledger</h2>'
        '<div class="table-wrap"><table class="data"><thead><tr>'
        "<th>Finding Code</th><th>Domain</th><th>Severity</th>"
        '<th class="num">Exact Raw</th><th class="num">Emitted</th><th class="num">Truncated Delta</th>'
        "</tr></thead><tbody>"
        + ("".join(ledger_rows) or '<tr><td colspan="6" class="muted">Zero findings across all domains.</td></tr>')
        + "</tbody></table></div>"
    )

    # §4 Actionable Root-Cause Clusters (Forensic Workbench — Zero-JS CSS radio filters!)
    extra_css_parts: list[str] = [_EXTRA_CSS]
    cl_cards: list[str] = []
    cl_err = sum(1 for c in summary.island_clusters if c.severity == "ERROR")
    cl_warn = sum(1 for c in summary.island_clusters if c.severity == "WARNING")
    cl_info = sum(1 for c in summary.island_clusters if c.severity == "INFO")

    for cl in summary.island_clusters:
        tone = _SEV_TONE.get(cl.severity, "neutral")
        rng = (
            f"{_fmt_addr(cl.addr_start)}..{_fmt_addr(cl.addr_end)}"
            if isinstance(cl.addr_start, int) and isinstance(cl.addr_end, int)
            else (_fmt_addr(cl.addr_start) if isinstance(cl.addr_start, int) else "(Global / Unaddressed)")
        )
        proof_pill = (
            render_pill(cl.proof_tag, "shift") if cl.proof_tag else ""
        )
        summary_html = (
            '<div class="cluster-summary-left">'
            f"{render_pill(cl.cluster_id, 'accent')}"
            f"{render_pill(cl.severity, tone)}"
            f"{render_pill(cl.domain, 'neutral')}"
            f"{proof_pill}"
            f'<strong class="sym">{escape_html(cl.title, limit=120)}</strong>'
            "</div>"
            f'<div class="cluster-summary-right">{escape_html(cl.segment)} &middot; '
            f"{escape_html(rng)} &middot; {cl.finding_count} finding(s)</div>"
        )

        body_parts: list[str] = []
        if cl.geometry:
            geom_svg = _render_overlap_geometry_svg(cl.geometry)
            if geom_svg:
                body_parts.append(geom_svg)
        if cl.proof_summary:
            body_parts.append(
                render_callout(
                    f"Forensic Proof: {cl.proof_tag or cl.root_cause_code}",
                    escape_html(cl.proof_summary),
                    tone="err" if cl.severity == "ERROR" else "warn",
                )
            )
        if cl.recommended_action:
            body_parts.append(
                render_callout(
                    "Recommended Action",
                    escape_html(cl.recommended_action),
                    tone="info",
                )
            )

        # Symbol metadata sub-table
        if cl.symbols:
            meta_rows: list[str] = []
            for sname in cl.symbols:
                tag = sym_lookup.get(sname) or {}
                s_addr = _fmt_addr(tag.get("effective_address") if isinstance(tag.get("effective_address"), int) else tag.get("address"))
                s_len = str(tag.get("asam_length") or tag.get("byte_size") or tag.get("length") or "—")
                s_dt = str(tag.get("datatype") or tag.get("decode_type") or "—")
                s_rl = str(tag.get("record_layout_name") or tag.get("deposit") or "—")
                s_sec = str(tag.get("section") or "—")
                meta_rows.append(
                    "<tr>"
                    f'<td class="sym">{escape_html(sname)}</td>'
                    f'<td class="mono">{escape_html(s_sec)}</td>'
                    f'<td class="addr">{escape_html(s_addr)}</td>'
                    f'<td class="num mono">{escape_html(s_len)}</td>'
                    f'<td class="mono">{escape_html(s_dt)}</td>'
                    f'<td class="mono">{escape_html(s_rl)}</td>'
                    "</tr>"
                )
            body_parts.append(
                "<h3>Affected Symbols &amp; Layout Metadata</h3>"
                '<div class="table-wrap"><table class="data"><thead><tr>'
                "<th>Symbol</th><th>Section</th><th>Address</th><th class=\"num\">Bytes</th><th>Datatype</th><th>Record Layout</th>"
                "</tr></thead><tbody>"
                + "".join(meta_rows)
                + "</tbody></table></div>"
            )

        # Underlying findings sub-table
        if cl.sample_findings:
            sub_rows: list[str] = []
            for sf in cl.sample_findings:
                sf_tone = _SEV_TONE.get(str(sf.get("severity") or "INFO"), "neutral")
                ln_s = str(sf["line_number"]) if sf.get("line_number") is not None else "—"
                sub_rows.append(
                    "<tr>"
                    f'<td>{render_pill(str(sf.get("severity") or "INFO"), sf_tone)}</td>'
                    f'<td class="sym">{escape_html(str(sf.get("code") or ""))}</td>'
                    f'<td class="mono">{escape_html(str(sf.get("symbol") or "—"))}</td>'
                    f'<td class="addr">{escape_html(str(sf.get("address") or "—"))}</td>'
                    f'<td class="num mono">{escape_html(ln_s)}</td>'
                    f'<td>{escape_html(str(sf.get("message") or ""), limit=260)}</td>'
                    "</tr>"
                )
            body_parts.append(
                f"<h3>Underlying Findings ({len(cl.sample_findings)} of {cl.finding_count})</h3>"
                '<div class="table-wrap"><table class="data"><thead><tr>'
                "<th>Severity</th><th>Code</th><th>Symbol</th><th>Address</th><th class=\"num\">Line</th><th>Message</th>"
                "</tr></thead><tbody>"
                + "".join(sub_rows)
                + "</tbody></table></div>"
            )

        cl_cards.append(
            render_details_card(
                summary_html=summary_html,
                body_html="".join(body_parts),
                tone=tone,
                open_by_default=(cl.severity == "ERROR"),
                status_attr=cl.severity.lower(),
            )
        )

    if cl_cards:
        cl_css, cl_filtered_html = render_status_filter(
            group_id="clusters",
            options=[
                FilterOption("all", "All Clusters", count=len(cl_cards), default=True),
                FilterOption("error", "Errors", count=cl_err, match_statuses=("error",)),
                FilterOption("warning", "Warnings", count=cl_warn, match_statuses=("warning",)),
                FilterOption("info", "Info", count=cl_info, match_statuses=("info",)),
            ],
            items_html="".join(cl_cards),
            label="Cluster Severity",
        )
        extra_css_parts.append(cl_css)
    else:
        cl_filtered_html = render_callout("All Clear", "No actionable root-cause clusters found.", tone="ok")

    clusters_sec = '<h2 id="clusters">4. Actionable Root-Cause Clusters (Forensic Workbench)</h2>' + cl_filtered_html

    # §5 Pattern Clusters
    pat_rows: list[str] = []
    for pat in summary.pattern_clusters:
        p_tone = _SEV_TONE.get(pat.severity, "neutral")
        pat_rows.append(
            "<tr>"
            f'<td class="mono">{escape_html(pat.cluster_id)}</td>'
            f'<td>{render_pill(pat.severity, p_tone)}</td>'
            f'<td class="sym">{escape_html(pat.code)}</td>'
            f'<td class="mono">{escape_html(pat.domain)}</td>'
            f'<td class="mono">{escape_html(pat.segment)}</td>'
            f'<td class="num mono">{pat.finding_count}</td>'
            f'<td>{escape_html(pat.recommended_action, limit=180)}</td>'
            "</tr>"
        )
    patterns_sec = (
        '<h2 id="patterns">5. Rule Pattern Rollup</h2>'
        '<div class="table-wrap"><table class="data"><thead><tr>'
        "<th>ID</th><th>Severity</th><th>Code</th><th>Domain</th><th>Segment</th>"
        '<th class="num">Occurrences</th><th>Recommended Action</th>'
        "</tr></thead><tbody>"
        + ("".join(pat_rows) or '<tr><td colspan="7" class="muted">Zero patterns recorded.</td></tr>')
        + "</tbody></table></div>"
    )

    # §6 Detailed Findings Table (Zero-JS CSS radio filter!)
    shown_issues = issues[:MAX_HTML_FINDINGS_ROWS]
    f_err = sum(1 for i in shown_issues if _norm_sev(i.severity) == "ERROR")
    f_warn = sum(1 for i in shown_issues if _norm_sev(i.severity) == "WARNING")
    f_info = sum(1 for i in shown_issues if _norm_sev(i.severity) == "INFO")

    finding_rows: list[str] = []
    for issue in shown_issues:
        sev = _norm_sev(issue.severity)
        tone = _SEV_TONE.get(sev, "neutral")
        ln_s = str(issue.line_number) if issue.line_number is not None else "—"
        finding_rows.append(
            f'<tr data-status="{sev.lower()}">'
            f'<td>{render_pill(sev, tone)}</td>'
            f'<td class="sym">{escape_html(issue.code)}</td>'
            f'<td class="mono">{escape_html(classify_issue_domain(issue))}</td>'
            f'<td class="mono">{escape_html(issue.symbol or "—")}</td>'
            f'<td class="addr">{escape_html(_fmt_addr(issue.address))}</td>'
            f'<td class="num mono">{escape_html(ln_s)}</td>'
            f'<td>{escape_html(issue.message, limit=300)}</td>'
            "</tr>"
        )

    findings_table = (
        '<div class="table-wrap"><table class="data"><thead><tr>'
        "<th>Severity</th><th>Code</th><th>Domain</th><th>Symbol</th><th>Address</th>"
        '<th class="num">Line</th><th>Message</th>'
        "</tr></thead><tbody>"
        + ("".join(finding_rows) or '<tr><td colspan="7" class="muted">No findings recorded.</td></tr>')
        + "</tbody></table></div>"
    )
    if shown_issues:
        f_css, findings_filtered = render_status_filter(
            group_id="findings",
            options=[
                FilterOption("all", "All Findings", count=len(shown_issues), default=True),
                FilterOption("error", "Errors", count=f_err, match_statuses=("error",)),
                FilterOption("warning", "Warnings", count=f_warn, match_statuses=("warning",)),
                FilterOption("info", "Info", count=f_info, match_statuses=("info",)),
            ],
            items_html=findings_table,
            label="Finding Severity",
        )
        extra_css_parts.append(f_css)
    else:
        findings_filtered = findings_table

    omitted_html = ""
    if len(issues) > MAX_HTML_FINDINGS_ROWS:
        omitted_html = render_callout(
            "Display Cap Applied",
            escape_html(
                f"Showing first {MAX_HTML_FINDINGS_ROWS} of {len(issues)} emitted findings. "
                "See §3 Untruncated Code Accounting Ledger for exact counts."
            ),
            tone="info",
        )
    findings_sec = (
        '<h2 id="findings">6. Detailed Findings</h2>'
        + omitted_html
        + findings_filtered
    )

    footer_html = render_footer(
        [
            f"s19_app v{__version__}",
            f"Audit schema v{summary.schema_version}",
            f"Generated {ts_str}",
            "Offline self-contained HTML (zero scripts, zero CDN)",
        ]
    )

    body = "\n".join(
        [
            header_html,
            toc_html,
            kpi_html,
            trunc_banner,
            gates_sec,
            atlas_sec,
            ledger_sec,
            clusters_sec,
            patterns_sec,
            findings_sec,
            footer_html,
        ]
    )
    return render_html_document(
        title=f"Integrity Audit Report — {summary.overall_verdict}",
        body_html=body,
        extra_css="\n".join(extra_css_parts),
        light_default=light_default,
    )


def render_integrity_audit_json(
    report: Any,
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
    a2l_name: str = "",
    mac_name: str = "",
    generated_at: Optional[datetime] = None,
) -> str:
    """Serialize an Integrity Audit v2 report to strict RFC 8259 JSON (``allow_nan=False``)."""
    summary, issues = ensure_audit_summary(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_records,
        loaded_file=loaded_file,
        firmware_name=firmware_name,
    )
    cov = getattr(report, "coverage", None)
    payload: dict[str, Any] = {
        "schema_version": summary.schema_version,
        "tool": "s19_app",
        "tool_version": __version__,
        "generated_utc": format_report_utc(generated_at),
        "artifacts": {
            "firmware": firmware_name or str(summary.firmware_provenance.get("filename") or ""),
            "a2l": a2l_name or (
                Path(str(a2l_data["path"])).name
                if isinstance(a2l_data, Mapping) and a2l_data.get("path")
                else ""
            ),
            "mac": mac_name,
        },
        "coverage": (
            {
                "mac_total": cov.mac_total,
                "mac_in_s19": cov.mac_in_s19,
                "mac_in_s19_pct": round(cov.mac_in_s19_pct(), 2),
                "a2l_total": cov.a2l_total,
                "a2l_in_s19": cov.a2l_in_s19,
                "a2l_in_s19_pct": round(cov.a2l_in_s19_pct(), 2),
                "a2l_mac_intersection": cov.a2l_mac_intersection,
                "a2l_mac_address_matches": cov.a2l_mac_address_matches,
                "a2l_mac_match_pct": round(cov.a2l_mac_match_pct(), 2),
            }
            if cov is not None
            else {}
        ),
        "audit_summary": summary.to_dict(),
        "findings": [
            {
                "code": i.code,
                "severity": _norm_sev(i.severity),
                "domain": classify_issue_domain(i),
                "artifact": i.artifact,
                "symbol": i.symbol,
                "address": i.address,
                "line_number": i.line_number,
                "message": i.message,
                "related_artifacts": list(i.related_artifacts),
                "details": dict(i.details),
            }
            for i in issues
        ],
    }
    return json.dumps(payload, indent=2, allow_nan=False) + "\n"


def write_integrity_audit_md_atomic(
    report: Any,
    dest_dir: Path,
    clock: Callable[[], datetime],
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
    a2l_name: str = "",
    mac_name: str = "",
) -> Path:
    """Atomically write an Integrity Audit v2 Markdown report into ``dest_dir``."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    generated_at = clock()
    filename = _next_report_filename(
        dest_dir, generated_at, ".md", INTEGRITY_AUDIT_REPORT_STEM
    )
    target = dest_dir / filename
    text = render_integrity_audit_md(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_records,
        loaded_file=loaded_file,
        firmware_name=firmware_name,
        a2l_name=a2l_name,
        mac_name=mac_name,
        generated_at=generated_at,
    )
    _write_report_atomic(target, text.replace("\r\n", "\n"))
    return target


def write_integrity_audit_html_atomic(
    report: Any,
    dest_dir: Path,
    clock: Callable[[], datetime],
    *,
    a2l_data: Optional[Mapping[str, Any]] = None,
    a2l_records: Optional[Sequence[Mapping[str, Any]]] = None,
    loaded_file: Any = None,
    firmware_name: str = "",
    a2l_name: str = "",
    mac_name: str = "",
    light_default: bool = False,
) -> Path:
    """Atomically write an Integrity Audit v2 HTML report into ``dest_dir``."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    generated_at = clock()
    filename = _next_report_filename(
        dest_dir, generated_at, ".html", INTEGRITY_AUDIT_REPORT_STEM
    )
    target = dest_dir / filename
    text = render_integrity_audit_html(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_records,
        loaded_file=loaded_file,
        firmware_name=firmware_name,
        a2l_name=a2l_name,
        mac_name=mac_name,
        generated_at=generated_at,
        light_default=light_default,
    )
    _write_report_atomic(target, text.replace("\r\n", "\n"))
    return target


__all__ = [
    "INTEGRITY_AUDIT_HTML_REGEX",
    "INTEGRITY_AUDIT_MD_REGEX",
    "INTEGRITY_AUDIT_REPORT_STEM",
    "ensure_audit_summary",
    "render_integrity_audit_html",
    "render_integrity_audit_json",
    "render_integrity_audit_md",
    "write_integrity_audit_html_atomic",
    "write_integrity_audit_md_atomic",
]
