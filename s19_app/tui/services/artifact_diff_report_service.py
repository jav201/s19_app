"""Artifact comparison & import report writer (Markdown + self-contained HTML).

Headless service mirroring :mod:`s19_app.tui.services.diff_report_service`
conventions for non-image artifact reports:
  - Wave 1: MAC Compare reports (``<ts>-mac-diff-report.md`` / ``.html``)
  - Wave 2: A2L Compare reports (``<ts>-a2l-diff-report.md`` / ``.html``)
  - Wave 3: CDFX Import reports (``<ts>-cdfx-import-report.md`` / ``.html``)

Security, completeness, and confidentiality guarantees:
  - **Complete output:** zero row caps or silent truncation markers.
  - **Markdown safety:** all file-derived values flow through
    :mod:`s19_app.tui.services.markdown_safety` (``md_safe`` / ``md_code``).
  - **HTML safety:** inline CSS only, every embedded string ``html.escape``-d,
    zero ``<script>`` tags, zero external URLs or CDN links.
  - **Destination discipline:** ``<project_dir>/reports/`` when a project is
    active; explicit existing directory required when no project is active (no
    implicit default); ``-01..-99`` collision counter with atomic ``.part`` +
    ``os.replace`` write (never silent overwrite).
  - **Zero body logging:** this module performs no logging so raw artifact
    lines never reach rotating log files.
"""

from __future__ import annotations

import math
import os
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from ...version import __version__
from ..a2l_definition import describe_definitions
from .a2l_compare_service import (
    A2L_RISK_ADDED,
    A2L_RISK_ADDRESS,
    A2L_RISK_BREAKING,
    A2L_RISK_LIMITS,
    A2L_RISK_META,
    A2L_RISK_ORDER,
    A2L_RISK_REMOVED,
    A2L_RISK_UNCHANGED,
    A2lBlockDiffRow,
    A2lCompareResult,
    A2lCompareRow,
)
from .cdfx_import_service import (
    CDFX_STATUS_BLOCKED,
    CDFX_STATUS_ORDER,
    CDFX_STATUS_READY,
    CDFX_STATUS_UNCHANGED,
    CDFX_STATUS_WARNING,
    CdfxImportItem,
    CdfxImportPlan,
)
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
from .mac_compare_service import (
    MAC_STATUS_ADDED,
    MAC_STATUS_ALIAS_CHANGED,
    MAC_STATUS_MOVED,
    MAC_STATUS_ORDER,
    MAC_STATUS_PARSE_ERROR,
    MAC_STATUS_REMOVED,
    MAC_STATUS_UNCHANGED,
    MacCompareResult,
    MacDiffRow,
    format_signed_hex_offset,
)
from .markdown_safety import md_code, md_safe
from .report_service import REPORTS_DIR_NAME, REPORT_TIMESTAMP_FORMAT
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

#: Filenames stems per artifact report kind.
MAC_DIFF_REPORT_STEM = "mac-diff-report"
A2L_DIFF_REPORT_STEM = "a2l-diff-report"
CDFX_IMPORT_REPORT_STEM = "cdfx-import-report"
FULL_CAL_COMPARE_REPORT_STEM = "full-cal-compare-report"

#: Filename patterns matching generated MAC diff reports (newest-first sorting).
MAC_DIFF_REPORT_MD_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(-\d{2})?-mac-diff-report\.md$"
)
MAC_DIFF_REPORT_HTML_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(-\d{2})?-mac-diff-report\.html$"
)

#: Filename patterns matching generated A2L diff reports (newest-first sorting).
A2L_DIFF_REPORT_MD_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(-\d{2})?-a2l-diff-report\.md$"
)
A2L_DIFF_REPORT_HTML_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(-\d{2})?-a2l-diff-report\.html$"
)

#: Filename patterns matching generated CDFX import reports (newest-first sorting).
CDFX_IMPORT_REPORT_MD_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(-\d{2})?-cdfx-import-report\.md$"
)
CDFX_IMPORT_REPORT_HTML_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(-\d{2})?-cdfx-import-report\.html$"
)

#: Filename patterns matching generated Full Calibration Set Compare reports.
FULL_CAL_COMPARE_REPORT_MD_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(-\d{2})?-full-cal-compare-report\.md$"
)
FULL_CAL_COMPARE_REPORT_HTML_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(-\d{2})?-full-cal-compare-report\.html$"
)

#: Per-cell character cap for Mode-A Markdown escaping (matching diff_report_service).
_MD_CELL_LIMIT = 240


#: Injectable UTC clock for deterministic tests.
Clock = Callable[[], datetime]

_STATUS_LABEL: Dict[str, str] = {
    MAC_STATUS_PARSE_ERROR: "parse error",
    MAC_STATUS_MOVED: "moved",
    MAC_STATUS_ALIAS_CHANGED: "alias changed",
    MAC_STATUS_REMOVED: "removed",
    MAC_STATUS_ADDED: "added",
    MAC_STATUS_UNCHANGED: "unchanged",
}

_MAC_STATUS_TONE: Dict[str, str] = {
    MAC_STATUS_PARSE_ERROR: "err",
    MAC_STATUS_MOVED: "shift",
    MAC_STATUS_ALIAS_CHANGED: "warn",
    MAC_STATUS_REMOVED: "err",
    MAC_STATUS_ADDED: "ok",
    MAC_STATUS_UNCHANGED: "neutral",
}

_VALID_MAC_STATUSES = frozenset(MAC_STATUS_ORDER)

_A2L_RISK_LABEL: Dict[str, str] = {
    A2L_RISK_BREAKING: "breaking",
    A2L_RISK_REMOVED: "removed",
    A2L_RISK_ADDRESS: "address",
    A2L_RISK_LIMITS: "limits",
    A2L_RISK_META: "meta",
    A2L_RISK_ADDED: "added",
    A2L_RISK_UNCHANGED: "unchanged",
}

_A2L_RISK_TONE: Dict[str, str] = {
    A2L_RISK_BREAKING: "err",
    A2L_RISK_REMOVED: "err",
    A2L_RISK_ADDRESS: "shift",
    A2L_RISK_LIMITS: "warn",
    A2L_RISK_META: "info",
    A2L_RISK_ADDED: "ok",
    A2L_RISK_UNCHANGED: "neutral",
}

_VALID_A2L_RISKS = frozenset(A2L_RISK_ORDER)

_BLOCK_STATUS_TONE: Dict[str, str] = {
    "removed": "err",
    "changed": "warn",
    "added": "ok",
}



def _norm_mac_status(raw: object) -> str:
    s = str(raw or "").strip()
    return s if s in _VALID_MAC_STATUSES else MAC_STATUS_PARSE_ERROR


def _norm_a2l_risk(raw: object) -> str:
    s = str(raw or "").strip()
    return s if s in _VALID_A2L_RISKS else A2L_RISK_BREAKING





def _parse_finite_float(raw: object) -> Optional[float]:
    if isinstance(raw, bool):
        return None
    try:
        val = float(str(raw).strip())
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) else None


@dataclass(frozen=True)
class ArtifactReportOutcome:
    """
    Summary:
        Outcome of generating one Markdown or HTML artifact report.

    Args:
        path (Optional[Path]): Written report path on success, or ``None`` on
            refusal.
        diagnostics (Tuple[str, ...]): Refusal reasons when ``path`` is
            ``None``; empty on success.
        refused (bool): True when nothing was written.

    Returns:
        None: Dataclass container.

    Raises:
        None.

    Data Flow:
        - Returned by :func:`generate_mac_diff_report` and
          :func:`generate_mac_diff_report_html`.

    Dependencies:
        Used by:
            - Wave 1 Inc 1.2 TUI report trigger
            - Wave 4 Unified Reports Hub

    Example:
        >>> ArtifactReportOutcome(None, ("refused",), refused=True).refused
        True
    """

    path: Optional[Path]
    diagnostics: Tuple[str, ...] = ()
    refused: bool = False


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_hex(addr: Optional[int]) -> str:
    return f"0x{addr:08X}" if isinstance(addr, int) else "-"


def _resolve_report_destination(
    project_dir: Optional[Path],
    dest_input: Optional[str],
) -> Tuple[Optional[Path], Tuple[str, ...]]:
    """Resolve ``<project_dir>/reports/`` or validate an explicit no-project directory."""
    if project_dir is not None:
        try:
            dest_dir = Path(project_dir) / REPORTS_DIR_NAME
            dest_dir.mkdir(parents=True, exist_ok=True)
            return dest_dir, ()
        except (OSError, ValueError, RuntimeError) as exc:
            return None, (f"Cannot prepare project reports directory: {type(exc).__name__}: {exc}",)
    raw = (dest_input or "").strip()
    if not raw:
        return None, (
            "No destination directory supplied for a no-project report — "
            "refusing to write (no implicit default).",
        )
    if "\x00" in raw:
        return None, ("Destination path contains an embedded NUL byte — refusing to write.",)
    try:
        resolved = Path(raw).expanduser().resolve()
        is_dir = resolved.is_dir()
    except (OSError, ValueError, RuntimeError) as exc:
        return None, (
            f"Destination path is invalid ({type(exc).__name__}: {exc}) — refusing to write.",
        )
    if not is_dir:
        return None, (
            f"Destination is not an existing directory: {raw!r} "
            f"(resolved to {resolved}) — refusing to write.",
        )
    return resolved, ()


def _next_report_filename(
    dest_dir: Path,
    timestamp: datetime,
    suffix: str,
    stem: str,
) -> str:
    """Allocate ``<UTC_TS>-<stem><suffix>`` or ``<UTC_TS>-NN-<stem><suffix>`` without overwrite."""
    base = timestamp.strftime(REPORT_TIMESTAMP_FORMAT)
    candidate = f"{base}-{stem}{suffix}"
    target = dest_dir / candidate
    if not target.exists() and not target.is_symlink():
        return candidate
    for counter in range(1, 100):
        candidate = f"{base}-{counter:02d}-{stem}{suffix}"
        target = dest_dir / candidate
        if not target.exists() and not target.is_symlink():
            return candidate
    raise FileExistsError(
        f"100 reports already exist for second {base} ({stem}{suffix}) — "
        "refusing to overwrite an existing report"
    )


def _write_report_atomic(target: Path, text: str) -> None:
    """Write ``text`` atomically via unpredictable ``.part`` + ``os.replace``."""
    part = target.with_name(f"{target.name}.{secrets.token_hex(8)}.part")
    handle = open(part, "x", encoding="utf-8")
    try:
        with handle:
            handle.write(text)
        os.replace(part, target)
    except BaseException:
        part.unlink(missing_ok=True)
        raise


def _list_reports_by_regex(directory: Path, pattern: re.Pattern[str]) -> List[Path]:
    """List non-symlink regular files matching ``pattern`` sorted newest-first."""
    directory = Path(directory)
    if not directory.is_dir():
        return []
    ts_len = len("00000000T000000Z")
    keyed: List[Tuple[Tuple[str, int], Path]] = []
    for path in directory.iterdir():
        if path.is_symlink() or not path.is_file():
            continue
        match = pattern.match(path.name)
        if match is None:
            continue
        counter = int(match.group(1)[1:]) if match.group(1) else 0
        keyed.append(((path.name[:ts_len], counter), path))
    keyed.sort(key=lambda item: item[0], reverse=True)
    return [path for _key, path in keyed]


def list_mac_diff_reports(directory: Path) -> List[Path]:
    """
    Summary:
        List ``*-mac-diff-report.md`` files inside ``directory`` newest-first,
        sorting same-second ``-NN`` collision suffixes numerically after the
        un-suffixed base (matching ``diff_report_service.list_diff_reports``).

    Args:
        directory (Path): Directory holding generated MAC diff reports.

    Returns:
        List[Path]: Matching report paths sorted newest-first.

    Raises:
        None.

    Data Flow:
        - Scans immediate files in ``directory`` matching
          :data:`MAC_DIFF_REPORT_MD_REGEX`.

    Dependencies:
        Uses:
            - :data:`MAC_DIFF_REPORT_MD_REGEX`
            - :func:`_list_reports_by_regex`
        Used by:
            - Wave 4 Unified Reports Hub

    Example:
        >>> list_mac_diff_reports(Path("nonexistent_dir"))
        []
    """
    return _list_reports_by_regex(directory, MAC_DIFF_REPORT_MD_REGEX)


def list_a2l_diff_reports(directory: Path) -> List[Path]:
    """
    Summary:
        List ``*-a2l-diff-report.md`` files inside ``directory`` newest-first,
        sorting same-second ``-NN`` collision suffixes numerically after the
        un-suffixed base.

    Args:
        directory (Path): Directory holding generated A2L diff reports.

    Returns:
        List[Path]: Matching non-symlink regular report paths sorted
        newest-first.

    Raises:
        None.

    Data Flow:
        - Delegates to :func:`_list_reports_by_regex` with
          :data:`A2L_DIFF_REPORT_MD_REGEX`.

    Dependencies:
        Uses:
            - :data:`A2L_DIFF_REPORT_MD_REGEX`
            - :func:`_list_reports_by_regex`
        Used by:
            - Wave 2 Inc 4 A2L Compare TUI
            - Wave 4 Unified Reports Hub

    Example:
        >>> list_a2l_diff_reports(Path("nonexistent_dir"))
        []
    """
    return _list_reports_by_regex(directory, A2L_DIFF_REPORT_MD_REGEX)


def list_cdfx_import_reports(directory: Path) -> List[Path]:
    """
    Summary:
        List ``*-cdfx-import-report.md`` files inside ``directory`` newest-first,
        sorting same-second ``-NN`` collision suffixes numerically after the
        un-suffixed base.

    Args:
        directory (Path): Directory holding generated CDFX import reports.

    Returns:
        List[Path]: Matching non-symlink regular report paths sorted
        newest-first.

    Raises:
        None.

    Data Flow:
        - Delegates to :func:`_list_reports_by_regex` with
          :data:`CDFX_IMPORT_REPORT_MD_REGEX`.

    Dependencies:
        Uses:
            - :data:`CDFX_IMPORT_REPORT_MD_REGEX`
            - :func:`_list_reports_by_regex`
        Used by:
            - Wave 3 Inc 6 CDFX Import TUI
            - Wave 4 Unified Reports Hub

    Example:
        >>> list_cdfx_import_reports(Path("nonexistent_dir"))
        []
    """
    return _list_reports_by_regex(directory, CDFX_IMPORT_REPORT_MD_REGEX)


def _render_mac_markdown(comparison: MacCompareResult, timestamp: datetime) -> str:
    ts_utc = format_report_utc(timestamp)
    lines: List[str] = [
        "# MAC Address-Map Comparison Report",
        "",
        f"- **Generated (UTC):** {ts_utc}",
        f"- **Tool version:** {__version__}",
        f"- **MAC A (Baseline):** `{md_code(comparison.mac_a.label)}` "
        f"({comparison.mac_a.total_records} records, {comparison.mac_a.valid_records} valid, "
        f"{comparison.mac_a.diagnostic_count} diagnostics)",
        f"- **MAC B (Candidate):** `{md_code(comparison.mac_b.label)}` "
        f"({comparison.mac_b.total_records} records, {comparison.mac_b.valid_records} valid, "
        f"{comparison.mac_b.diagnostic_count} diagnostics)",
    ]
    if comparison.mac_a.path:
        lines.append(f"- **Path A:** `{md_code(comparison.mac_a.path)}`")
    if comparison.mac_b.path:
        lines.append(f"- **Path B:** `{md_code(comparison.mac_b.path)}`")
    lines.append(
        f"- **Cross-check context:** A2L={'yes' if comparison.a2l_checked else 'no'}, "
        f"Memory ranges={'yes' if comparison.mem_checked else 'no'}"
    )
    lines.append("")

    if comparison.diagnostics:
        lines.append("## Comparison Notes")
        lines.append("")
        for note in comparison.diagnostics:
            lines.append(f"- {md_safe(note, limit=_MD_CELL_LIMIT)}")
        lines.append("")

    lines.append("## Summary Statistics")
    lines.append("")
    lines.append("| Classification | Count |")
    lines.append("|---|---:|")
    for status in MAC_STATUS_ORDER:
        lines.append(f"| {_STATUS_LABEL[status]} | {comparison.counts.get(status, 0)} |")
    lines.append(f"| **Total rows** | **{len(comparison.rows)}** |")
    lines.append("")

    lines.append("## Detailed Symbol Deltas")
    lines.append("")
    header = "| Status | Tag | Line A | Addr A | Line B | Addr B | Offset |"
    sep = "|---|---|---:|---|---:|---|---|"
    if comparison.a2l_checked:
        header += " A2L |"
        sep += "---|"
    if comparison.mem_checked:
        header += " InMem A/B |"
        sep += "---|"
    header += " Note |"
    sep += "---|"
    lines.extend([header, sep])

    for row in comparison.rows:
        cells = [
            _STATUS_LABEL.get(row.status, row.status),
            md_safe(row.name, limit=_MD_CELL_LIMIT),
            str(row.line_a) if row.line_a is not None else "-",
            _fmt_hex(row.addr_a),
            str(row.line_b) if row.line_b is not None else "-",
            _fmt_hex(row.addr_b),
            format_signed_hex_offset(row.offset),
        ]
        if comparison.a2l_checked:
            if row.in_a2l is None:
                a2l_cell = "-"
            elif not row.in_a2l:
                a2l_cell = "missing"
            elif row.a2l_addr is not None:
                a2l_cell = f"yes ({_fmt_hex(row.a2l_addr)})"
            else:
                a2l_cell = "yes"
            cells.append(a2l_cell)
        if comparison.mem_checked:
            ma = "yes" if row.in_mem_a else ("no" if row.in_mem_a is False else "-")
            mb = "yes" if row.in_mem_b else ("no" if row.in_mem_b is False else "-")
            cells.append(f"{ma} / {mb}")
        cells.append(md_safe(row.note or "-", limit=_MD_CELL_LIMIT))
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")

    changed_rows = [r for r in comparison.rows if r.status != MAC_STATUS_UNCHANGED]
    if changed_rows:
        lines.append("## Raw Source Line Differences")
        lines.append("")
        for row in changed_rows:
            lines.append(
                f"### {md_safe(row.name, limit=_MD_CELL_LIMIT)} "
                f"({_STATUS_LABEL.get(row.status, row.status)})"
            )
            lines.append("")
            lines.append("```diff")
            if row.raw_a:
                lines.append(f"- L{row.line_a or '?'}: {md_code(row.raw_a)}")
            if row.raw_b:
                lines.append(f"+ L{row.line_b or '?'}: {md_code(row.raw_b)}")
            lines.append("```")
            lines.append("")

    if comparison.diags_a or comparison.diags_b:
        lines.append("## Parser Diagnostics")
        lines.append("")
        for diag in comparison.diags_a:
            lines.append(f"- **MAC A:** {md_safe(diag, limit=_MD_CELL_LIMIT)}")
        for diag in comparison.diags_b:
            lines.append(f"- **MAC B:** {md_safe(diag, limit=_MD_CELL_LIMIT)}")
        lines.append("")

    return "\n".join(lines)


def _render_mac_html_row(
    row: MacDiffRow,
    *,
    a2l_checked: bool,
    mem_checked: bool,
) -> str:
    status = _norm_mac_status(row.status)
    tone = _MAC_STATUS_TONE.get(status, "err")
    lbl = _STATUS_LABEL.get(status, status)
    parts = [
        f"<td>{render_pill(lbl, tone)}</td>",
        f"<td><code>{escape_html(row.name)}</code></td>",
        f"<td>{escape_html(row.line_a if row.line_a is not None else '-')}</td>",
        f'<td class="mono">{escape_html(_fmt_hex(row.addr_a))}</td>',
        f"<td>{escape_html(row.line_b if row.line_b is not None else '-')}</td>",
        f'<td class="mono">{escape_html(_fmt_hex(row.addr_b))}</td>',
        f'<td class="mono">{escape_html(format_signed_hex_offset(row.offset))}</td>',
    ]
    if a2l_checked:
        if row.in_a2l is None:
            a2l_txt = "-"
        elif not row.in_a2l:
            a2l_txt = "missing"
        elif row.a2l_addr is not None:
            a2l_txt = f"yes ({_fmt_hex(row.a2l_addr)})"
        else:
            a2l_txt = "yes"
        parts.append(f"<td>{escape_html(a2l_txt)}</td>")
    if mem_checked:
        ma = "yes" if row.in_mem_a else ("no" if row.in_mem_a is False else "-")
        mb = "yes" if row.in_mem_b else ("no" if row.in_mem_b is False else "-")
        parts.append(f"<td>{escape_html(f'{ma} / {mb}')}</td>")
    parts.append(f"<td>{escape_html(row.note or '-')}</td>")
    return f'<tr data-status="{status}">' + "".join(parts) + "</tr>"


def _render_mac_html(comparison: MacCompareResult, timestamp: datetime) -> str:
    ts_utc = format_report_utc(timestamp)
    norm_statuses = [_norm_mac_status(r.status) for r in comparison.rows]
    norm_counts: Dict[str, int] = {s: 0 for s in MAC_STATUS_ORDER}
    for st in norm_statuses:
        norm_counts[st] = norm_counts.get(st, 0) + 1

    n_total = len(comparison.rows)
    n_err = norm_counts.get(MAC_STATUS_PARSE_ERROR, 0)
    n_moved = norm_counts.get(MAC_STATUS_MOVED, 0)
    n_alias = norm_counts.get(MAC_STATUS_ALIAS_CHANGED, 0)
    n_rem = norm_counts.get(MAC_STATUS_REMOVED, 0)
    n_add = norm_counts.get(MAC_STATUS_ADDED, 0)
    n_unch = norm_counts.get(MAC_STATUS_UNCHANGED, 0)
    n_changed = n_total - n_unch

    if n_err > 0:
        stamp_text, stamp_tone = f"{n_err} PARSE ERRORS", "err"
    elif n_changed > 0:
        stamp_text, stamp_tone = f"{n_changed} DELTA ROWS", "warn"
    else:
        stamp_text, stamp_tone = "IDENTICAL", "ok"

    toc_items: List[Tuple[str, str]] = [("summary", "Summary"), ("deltas", "Symbol Deltas")]
    has_diffs = any(st != MAC_STATUS_UNCHANGED for st in norm_statuses)
    if has_diffs:
        toc_items.append(("raw-diffs", "Raw Line Differences"))
    has_diags = bool(comparison.diagnostics or comparison.diags_a or comparison.diags_b)
    if has_diags:
        toc_items.append(("diagnostics", "Diagnostics"))

    def _mac_card(side: str, ref) -> str:
        path_row = (
            f'<div class="prov-row"><span class="prov-k">Path</span>'
            f'<span class="prov-v"><code>{escape_html(ref.path)}</code></span></div>'
            if ref.path
            else ""
        )
        return (
            '<div class="prov-card">'
            f'<div class="prov-card-title"><span>MAC {side}: {escape_html(ref.label)}</span></div>'
            f"{path_row}"
            f'<div class="prov-row"><span class="prov-k">Records</span>'
            f'<span class="prov-v">{ref.total_records} total, {ref.valid_records} valid, {ref.diagnostic_count} diagnostics</span></div>'
            "</div>"
        )

    prov_grid = (
        '<div class="prov-grid">'
        + _mac_card("A (Baseline)", comparison.mac_a)
        + _mac_card("B (Candidate)", comparison.mac_b)
        + "</div>"
    )

    stats_rows = "".join(
        f"<tr><td>{render_pill(_STATUS_LABEL[s], _MAC_STATUS_TONE[s])}</td>"
        f"<td>{norm_counts.get(s, 0)}</td></tr>"
        for s in MAC_STATUS_ORDER
    )
    summary_section = (
        '<section id="summary">'
        "<h2>Summary Statistics</h2>"
        + render_kpi_strip(
            [
                KpiCard("Total rows", str(n_total), "All tags", "neutral"),
                KpiCard("Changed / Shifted", str(n_moved + n_alias + n_err), f"{n_moved} moved, {n_err} errors", "err" if n_err else ("accent" if n_moved + n_alias else "neutral")),
                KpiCard("Added / Removed", str(n_add + n_rem), f"+{n_add} / -{n_rem}", "warn" if n_add + n_rem else "neutral"),
                KpiCard("Unchanged", str(n_unch), "Matching tags", "ok" if n_unch == n_total else "neutral"),
            ]
        )
        + render_stacked_bar_svg(
            [
                BarSegment("Parse Error", n_err, "svg-err"),
                BarSegment("Moved", n_moved, "svg-shift"),
                BarSegment("Alias Changed", n_alias, "svg-warn"),
                BarSegment("Removed", n_rem, "svg-err"),
                BarSegment("Added", n_add, "svg-ok"),
                BarSegment("Unchanged", n_unch, "svg-muted-bar"),
            ],
            total_label=f"{n_total} rows",
            aria_label="MAC diff status breakdown",
        )
        + '<div class="table-wrap"><table class="data">'
        "<thead><tr><th>Classification</th><th>Count</th></tr></thead>"
        f"<tbody>{stats_rows}"
        f"<tr><td><strong>Total rows</strong></td><td><strong>{n_total}</strong></td></tr>"
        "</tbody></table></div>"
        "</section>"
    )

    extra_css = ""
    extra_headers = ""
    if comparison.a2l_checked:
        extra_headers += "<th>A2L</th>"
    if comparison.mem_checked:
        extra_headers += "<th>InMem A/B</th>"

    if not comparison.rows:
        deltas_body = "<p>No MAC rows compared.</p>"
    else:
        detail_rows = "\n".join(
            _render_mac_html_row(
                r,
                a2l_checked=comparison.a2l_checked,
                mem_checked=comparison.mem_checked,
            )
            for r in comparison.rows
        )
        table_html = (
            '<div class="table-wrap"><table class="data">'
            f"<thead><tr><th>Status</th><th>Tag</th><th>Line A</th><th>Addr A</th>"
            f"<th>Line B</th><th>Addr B</th><th>Offset</th>{extra_headers}<th>Note</th></tr></thead>"
            f"<tbody>\n{detail_rows}\n</tbody>"
            "</table></div>"
        )
        extra_css, deltas_body = render_status_filter(
            group_id="mac-rows",
            options=[
                FilterOption("all", "All", n_total, True, ()),
                FilterOption(
                    "changed",
                    "Changed",
                    n_changed,
                    False,
                    (
                        MAC_STATUS_PARSE_ERROR,
                        MAC_STATUS_MOVED,
                        MAC_STATUS_ALIAS_CHANGED,
                        MAC_STATUS_REMOVED,
                        MAC_STATUS_ADDED,
                    ),
                ),
                FilterOption("parse_error", "Parse Error", n_err, False, (MAC_STATUS_PARSE_ERROR,)),
                FilterOption("moved", "Moved", n_moved, False, (MAC_STATUS_MOVED,)),
                FilterOption("alias_changed", "Alias Changed", n_alias, False, (MAC_STATUS_ALIAS_CHANGED,)),
                FilterOption("removed", "Removed", n_rem, False, (MAC_STATUS_REMOVED,)),
                FilterOption("added", "Added", n_add, False, (MAC_STATUS_ADDED,)),
                FilterOption("unchanged", "Unchanged", n_unch, False, (MAC_STATUS_UNCHANGED,)),
            ],
            items_html=table_html,
            label="Filter",
        )
    deltas_section = f'<section id="deltas"><h2>Detailed Symbol Deltas</h2>{deltas_body}</section>'

    diff_cards: List[str] = []
    for row, st in zip(comparison.rows, norm_statuses):
        if st == MAC_STATUS_UNCHANGED:
            continue
        body_lines: List[str] = []
        if row.raw_a:
            la = row.line_a if row.line_a is not None else "?"
            body_lines.append(
                f'<span class="byte-del">- L{escape_html(la)}: {escape_html(row.raw_a)}</span>'
            )
        if row.raw_b:
            lb = row.line_b if row.line_b is not None else "?"
            body_lines.append(
                f'<span class="byte-add">+ L{escape_html(lb)}: {escape_html(row.raw_b)}</span>'
            )
        card_body = (
            "<pre>" + "\n".join(body_lines) + "</pre>"
            if body_lines
            else "<p>No raw source lines recorded.</p>"
        )
        summary_html = (
            f"<span><code>{escape_html(row.name)}</code></span>"
            + render_pill(_STATUS_LABEL.get(st, st), _MAC_STATUS_TONE.get(st, "err"))
        )
        diff_cards.append(
            render_details_card(
                summary_html=summary_html,
                body_html=card_body,
                tone=_MAC_STATUS_TONE.get(st, "err"),
                open_by_default=True,
                status_attr=st,
            )
        )
    diff_section = (
        f'<section id="raw-diffs"><h2>Raw Source Line Differences</h2>{"".join(diff_cards)}</section>'
        if diff_cards
        else ""
    )

    diag_items: List[str] = []
    for note in comparison.diagnostics:
        diag_items.append(f"<li>{escape_html(note)}</li>")
    for diag in comparison.diags_a:
        diag_items.append(f"<li><strong>MAC A:</strong> {escape_html(diag)}</li>")
    for diag in comparison.diags_b:
        diag_items.append(f"<li><strong>MAC B:</strong> {escape_html(diag)}</li>")
    diag_section = (
        '<section id="diagnostics"><h2>Diagnostics &amp; Notes</h2>'
        + render_callout("Diagnostics", f"<ul>{''.join(diag_items)}</ul>", tone="warn")
        + "</section>"
        if diag_items
        else ""
    )

    body_parts = [
        render_report_header(
            eyebrow="MAC Address-Map Comparison",
            title="MAC Address-Map Comparison Report",
            meta_items=[
                ("Generated (UTC)", ts_utc),
                ("Cross-check", f"A2L={'yes' if comparison.a2l_checked else 'no'}, Memory={'yes' if comparison.mem_checked else 'no'}"),
            ],
            stamp_text=stamp_text,
            stamp_tone=stamp_tone,
        ),
        render_toc(toc_items),
        prov_grid,
        summary_section,
        deltas_section,
    ]
    if diff_section:
        body_parts.append(diff_section)
    if diag_section:
        body_parts.append(diag_section)
    body_parts.append(render_footer([f"Tool version: {__version__}", ts_utc]))

    return render_html_document(
        title="MAC Address-Map Comparison Report",
        body_html="\n".join(body_parts),
        extra_css=extra_css,
    )


def generate_mac_diff_report(
    comparison: MacCompareResult,
    *,
    project_dir: Optional[Path] = None,
    dest_input: Optional[str] = None,
    clock: Clock = _utc_now,
) -> ArtifactReportOutcome:
    """
    Summary:
        Write a complete Markdown MAC comparison report to
        ``<project_dir>/reports/`` or an explicit existing destination
        directory without silently overwriting prior files.

    Args:
        comparison (MacCompareResult): Finished (non-refused) MAC comparison.
        project_dir (Optional[Path]): Active project work area, or ``None``.
        dest_input (Optional[str]): Explicit destination directory when
            ``project_dir`` is ``None``.
        clock (Clock): Injectable UTC clock for deterministic filenames.

    Returns:
        ArtifactReportOutcome: Written path or refusal diagnostics.

    Raises:
        FileExistsError: When 100 reports already occupy the same UTC second.

    Data Flow:
        - Reject refused comparisons.
        - Resolve/validate destination directory.
        - Render complete Markdown via :func:`_render_mac_markdown` and write
          atomically via :func:`_write_report_atomic`.

    Dependencies:
        Uses:
            - :func:`_resolve_report_destination`
            - :func:`_next_report_filename`
            - :func:`_write_report_atomic`
            - :mod:`s19_app.tui.services.markdown_safety`
        Used by:
            - Wave 1 Inc 1.2 MAC Compare TUI
            - Wave 4 Unified Reports Hub

    Example:
        >>> # see tests/test_mac_compare_service.py for executable usage
    """
    if comparison.refused:
        return ArtifactReportOutcome(
            path=None,
            diagnostics=("Cannot write a MAC diff report for a refused comparison.",),
            refused=True,
        )
    dest_dir, diags = _resolve_report_destination(project_dir, dest_input)
    if dest_dir is None:
        return ArtifactReportOutcome(path=None, diagnostics=diags, refused=True)

    timestamp = clock()
    filename = _next_report_filename(dest_dir, timestamp, ".md", MAC_DIFF_REPORT_STEM)
    target = dest_dir / filename
    _write_report_atomic(target, _render_mac_markdown(comparison, timestamp))
    return ArtifactReportOutcome(path=target, diagnostics=(), refused=False)


def generate_mac_diff_report_html(
    comparison: MacCompareResult,
    *,
    project_dir: Optional[Path] = None,
    dest_input: Optional[str] = None,
    clock: Clock = _utc_now,
) -> ArtifactReportOutcome:
    """
    Summary:
        Write a complete, self-contained HTML MAC comparison report (inline
        CSS only, zero scripts, zero external resources, every value
        ``html.escape``-d) to ``<project_dir>/reports/`` or an explicit
        existing destination directory.

    Args:
        comparison (MacCompareResult): Finished (non-refused) MAC comparison.
        project_dir (Optional[Path]): Active project work area, or ``None``.
        dest_input (Optional[str]): Explicit destination directory when
            ``project_dir`` is ``None``.
        clock (Clock): Injectable UTC clock for deterministic filenames.

    Returns:
        ArtifactReportOutcome: Written path or refusal diagnostics.

    Raises:
        FileExistsError: When 100 reports already occupy the same UTC second.

    Data Flow:
        - Reject refused comparisons.
        - Resolve/validate destination directory.
        - Render complete escaped HTML via :func:`_render_mac_html` and write
          atomically via :func:`_write_report_atomic`.

    Dependencies:
        Uses:
            - :func:`_resolve_report_destination`
            - :func:`_next_report_filename`
            - :func:`_write_report_atomic`
        Used by:
            - Wave 1 Inc 1.2 MAC Compare TUI
            - Wave 4 Unified Reports Hub

    Example:
        >>> # see tests/test_mac_compare_service.py for executable usage
    """
    if comparison.refused:
        return ArtifactReportOutcome(
            path=None,
            diagnostics=("Cannot write a MAC diff HTML report for a refused comparison.",),
            refused=True,
        )
    dest_dir, diags = _resolve_report_destination(project_dir, dest_input)
    if dest_dir is None:
        return ArtifactReportOutcome(path=None, diagnostics=diags, refused=True)

    timestamp = clock()
    filename = _next_report_filename(dest_dir, timestamp, ".html", MAC_DIFF_REPORT_STEM)
    target = dest_dir / filename
    _write_report_atomic(target, _render_mac_html(comparison, timestamp))
    return ArtifactReportOutcome(path=target, diagnostics=(), refused=False)


def _format_a2l_changed_fields_md(
    changed_fields: Sequence[Tuple[str, str, str]],
) -> str:
    """Format A2L ``changed_fields`` using Mode-A ``md_safe`` for table cells."""
    if not changed_fields:
        return "-"
    parts = [
        f"{md_safe(field_name, limit=80)}: "
        f"{md_safe(val_a, limit=_MD_CELL_LIMIT)} \u2192 "
        f"{md_safe(val_b, limit=_MD_CELL_LIMIT)}"
        for field_name, val_a, val_b in changed_fields
    ]
    return "; ".join(parts)


def _render_a2l_markdown(comparison: A2lCompareResult, timestamp: datetime) -> str:
    """Render a complete Mode-A escaped Markdown A2L comparison report."""
    ts_utc = format_report_utc(timestamp)
    addr_span = (
        f"{_fmt_hex(comparison.addr_min)} .. {_fmt_hex(comparison.addr_max)}"
        if comparison.addr_min is not None and comparison.addr_max is not None
        else "-"
    )
    lines: List[str] = [
        "# A2L Comparison Report",
        "",
        f"- **Generated (UTC):** {ts_utc}",
        f"- **Tool version:** {__version__}",
        f"- **A2L A (Baseline):** {md_safe(comparison.a2l_a.label, limit=_MD_CELL_LIMIT)} "
        f"({comparison.a2l_a.total_symbols} symbols, {comparison.a2l_a.parse_errors} parse errors)",
        f"- **A2L B (Candidate):** {md_safe(comparison.a2l_b.label, limit=_MD_CELL_LIMIT)} "
        f"({comparison.a2l_b.total_symbols} symbols, {comparison.a2l_b.parse_errors} parse errors)",
    ]
    if comparison.a2l_a.path:
        lines.append(f"- **Path A:** `{md_code(comparison.a2l_a.path)}`")
    if comparison.a2l_b.path:
        lines.append(f"- **Path B:** `{md_code(comparison.a2l_b.path)}`")
    lines.append(f"- **Address range:** {addr_span}")
    lines.append("")

    if comparison.diagnostics:
        lines.append("## Comparison Notes")
        lines.append("")
        for note in comparison.diagnostics:
            lines.append(f"- {md_safe(note, limit=_MD_CELL_LIMIT)}")
        lines.append("")

    lines.append("## Summary Statistics")
    lines.append("")
    lines.append("| Risk Tier | Count |")
    lines.append("|---|---:|")
    for tier in A2L_RISK_ORDER:
        lines.append(f"| {_A2L_RISK_LABEL[tier]} | {comparison.counts.get(tier, 0)} |")
    lines.append(f"| **Total symbols** | **{len(comparison.rows)}** |")
    lines.append(f"| **Supporting block diffs** | **{len(comparison.block_diffs)}** |")
    lines.append("")

    lines.append("## Detailed Symbol Deltas")
    lines.append("")
    lines.append("| Risk | Kind | Symbol | Addr A | Addr B | Offset | Changed Fields | Note |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for row in comparison.rows:
        cells = [
            _A2L_RISK_LABEL.get(row.risk_tier, md_safe(row.risk_tier, limit=_MD_CELL_LIMIT)),
            md_safe(row.kind, limit=_MD_CELL_LIMIT),
            md_safe(row.name, limit=_MD_CELL_LIMIT),
            _fmt_hex(row.addr_a),
            _fmt_hex(row.addr_b),
            format_signed_hex_offset(row.addr_offset),
            _format_a2l_changed_fields_md(row.changed_fields),
            md_safe(row.note or "-", limit=_MD_CELL_LIMIT),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    lines.append("")

    lines.append("## Supporting Block Differences")
    lines.append("")
    if comparison.block_diffs:
        lines.append("| Block Type | Name | Status | Side A | Side B |")
        lines.append("|---|---|---|---|---|")
        for blk in comparison.block_diffs:
            blk_cells = [
                md_safe(blk.block_type, limit=_MD_CELL_LIMIT),
                md_safe(blk.name, limit=_MD_CELL_LIMIT),
                md_safe(blk.status, limit=_MD_CELL_LIMIT),
                md_safe(blk.summary_a, limit=_MD_CELL_LIMIT) if blk.summary_a else "-",
                md_safe(blk.summary_b, limit=_MD_CELL_LIMIT) if blk.summary_b else "-",
            ]
            lines.append("| " + " | ".join(blk_cells) + " |")
    else:
        lines.append("No supporting block differences.")
    lines.append("")

    if comparison.errors_a or comparison.errors_b:
        lines.append("## Parser Errors")
        lines.append("")
        for err in comparison.errors_a:
            lines.append(f"- **A2L A:** {md_safe(err, limit=_MD_CELL_LIMIT)}")
        for err in comparison.errors_b:
            lines.append(f"- **A2L B:** {md_safe(err, limit=_MD_CELL_LIMIT)}")
        lines.append("")

    return "\n".join(lines)


def _render_a2l_html_row(row: A2lCompareRow) -> str:
    """Render one HTML ``<tr>`` for an :class:`A2lCompareRow` with full escaping."""
    tier = _norm_a2l_risk(row.risk_tier)
    tone = _A2L_RISK_TONE.get(tier, "err")
    lbl = _A2L_RISK_LABEL.get(tier, tier)
    if row.changed_fields:
        changed_html = "<br>".join(
            f"<strong>{escape_html(field_name)}</strong>: "
            f"{escape_html(val_a or '(empty)')} &rarr; {escape_html(val_b or '(empty)')}"
            for field_name, val_a, val_b in row.changed_fields
        )
    else:
        changed_html = "-"
    parts = [
        f"<td>{render_pill(lbl, tone)}</td>",
        f"<td>{escape_html(row.kind)}</td>",
        f"<td><code>{escape_html(row.name)}</code></td>",
        f'<td class="mono">{escape_html(_fmt_hex(row.addr_a))}</td>',
        f'<td class="mono">{escape_html(_fmt_hex(row.addr_b))}</td>',
        f'<td class="mono">{escape_html(format_signed_hex_offset(row.addr_offset))}</td>',
        f"<td>{changed_html}</td>",
        f"<td>{escape_html(row.note or '-')}</td>",
    ]
    return f'<tr data-status="{tier}">' + "".join(parts) + "</tr>"


def _render_a2l_html_block_row(blk: A2lBlockDiffRow) -> str:
    """Render one HTML ``<tr>`` for an :class:`A2lBlockDiffRow` with full escaping."""
    tone = _BLOCK_STATUS_TONE.get(blk.status, "neutral")
    return (
        "<tr>"
        f"<td>{escape_html(blk.block_type)}</td>"
        f"<td><code>{escape_html(blk.name)}</code></td>"
        f"<td>{render_pill(blk.status, tone)}</td>"
        f"<td>{escape_html(blk.summary_a or '-')}</td>"
        f"<td>{escape_html(blk.summary_b or '-')}</td>"
        "</tr>"
    )


def _render_a2l_html(comparison: A2lCompareResult, timestamp: datetime) -> str:
    """Render a complete self-contained Calm Dark HTML A2L comparison report."""
    ts_utc = format_report_utc(timestamp)
    addr_span = (
        f"{_fmt_hex(comparison.addr_min)} .. {_fmt_hex(comparison.addr_max)}"
        if comparison.addr_min is not None and comparison.addr_max is not None
        else "-"
    )
    norm_tiers = [_norm_a2l_risk(r.risk_tier) for r in comparison.rows]
    norm_counts: Dict[str, int] = {t: 0 for t in A2L_RISK_ORDER}
    for t in norm_tiers:
        norm_counts[t] = norm_counts.get(t, 0) + 1

    n_total = len(comparison.rows)
    n_brk = norm_counts.get(A2L_RISK_BREAKING, 0)
    n_rem = norm_counts.get(A2L_RISK_REMOVED, 0)
    n_addr = norm_counts.get(A2L_RISK_ADDRESS, 0)
    n_lim = norm_counts.get(A2L_RISK_LIMITS, 0)
    n_meta = norm_counts.get(A2L_RISK_META, 0)
    n_add = norm_counts.get(A2L_RISK_ADDED, 0)
    n_unch = norm_counts.get(A2L_RISK_UNCHANGED, 0)
    n_action = n_brk + n_rem + n_addr + n_lim

    if n_brk > 0:
        stamp_text, stamp_tone = f"{n_brk} BREAKING", "err"
    elif n_action > 0 or n_add + n_meta > 0:
        stamp_text, stamp_tone = f"{n_total - n_unch} DELTA SYMBOLS", "warn"
    else:
        stamp_text, stamp_tone = "NO BREAKING CHANGES", "ok"

    toc_items: List[Tuple[str, str]] = [
        ("summary", "Summary"),
        ("deltas", "Symbol Deltas"),
        ("blocks", "Supporting Blocks"),
    ]
    has_diags = bool(comparison.diagnostics or comparison.errors_a or comparison.errors_b)
    if has_diags:
        toc_items.append(("diagnostics", "Diagnostics"))

    def _a2l_card(side: str, ref) -> str:
        path_row = (
            f'<div class="prov-row"><span class="prov-k">Path</span>'
            f'<span class="prov-v"><code>{escape_html(ref.path)}</code></span></div>'
            if ref.path
            else ""
        )
        return (
            '<div class="prov-card">'
            f'<div class="prov-card-title"><span>A2L {side}: {escape_html(ref.label)}</span></div>'
            f"{path_row}"
            f'<div class="prov-row"><span class="prov-k">Symbols</span>'
            f'<span class="prov-v">{ref.total_symbols} symbols, {ref.parse_errors} parse errors</span></div>'
            "</div>"
        )

    prov_grid = (
        '<div class="prov-grid">'
        + _a2l_card("A (Baseline)", comparison.a2l_a)
        + _a2l_card("B (Candidate)", comparison.a2l_b)
        + "</div>"
    )

    stats_rows = "".join(
        f"<tr><td>{render_pill(_A2L_RISK_LABEL[t], _A2L_RISK_TONE[t])}</td>"
        f"<td>{norm_counts.get(t, 0)}</td></tr>"
        for t in A2L_RISK_ORDER
    )
    summary_section = (
        '<section id="summary">'
        "<h2>Summary Statistics</h2>"
        + render_kpi_strip(
            [
                KpiCard("Breaking", str(n_brk), f"{n_rem} removed", "err" if (n_brk + n_rem) else "neutral"),
                KpiCard("Address / Limits", str(n_addr + n_lim), f"{n_addr} addr, {n_lim} limits", "warn" if (n_addr + n_lim) else "neutral"),
                KpiCard("Added / Meta", str(n_add + n_meta), f"+{n_add} added, {n_meta} meta", "info" if (n_add + n_meta) else "neutral"),
                KpiCard("Total symbols", str(n_total), f"{len(comparison.block_diffs)} block diffs", "ok" if n_unch == n_total else "accent"),
            ]
        )
        + render_stacked_bar_svg(
            [
                BarSegment("Breaking", n_brk, "svg-err"),
                BarSegment("Removed", n_rem, "svg-err"),
                BarSegment("Address", n_addr, "svg-shift"),
                BarSegment("Limits", n_lim, "svg-warn"),
                BarSegment("Meta", n_meta, "svg-info"),
                BarSegment("Added", n_add, "svg-ok"),
                BarSegment("Unchanged", n_unch, "svg-muted-bar"),
            ],
            total_label=f"{n_total} symbols",
            aria_label="A2L risk tier breakdown",
        )
        + '<div class="table-wrap"><table class="data">'
        "<thead><tr><th>Risk Tier</th><th>Count</th></tr></thead>"
        f"<tbody>{stats_rows}"
        f"<tr><td><strong>Total symbols</strong></td><td><strong>{n_total}</strong></td></tr>"
        f"<tr><td><strong>Supporting block diffs</strong></td><td><strong>{len(comparison.block_diffs)}</strong></td></tr>"
        "</tbody></table></div>"
        "</section>"
    )

    extra_css = ""
    if not comparison.rows:
        deltas_body = "<p>No A2L symbols compared.</p>"
    else:
        detail_rows = "\n".join(_render_a2l_html_row(row) for row in comparison.rows)
        table_html = (
            '<div class="table-wrap"><table class="data">'
            "<thead><tr><th>Risk</th><th>Kind</th><th>Symbol</th><th>Addr A</th>"
            "<th>Addr B</th><th>Offset</th><th>Changed Fields</th><th>Note</th></tr></thead>"
            f"<tbody>\n{detail_rows}\n</tbody>"
            "</table></div>"
        )
        extra_css, deltas_body = render_status_filter(
            group_id="a2l-rows",
            options=[
                FilterOption("all", "All", n_total, True, ()),
                FilterOption(
                    "action",
                    "Action Needed",
                    n_action,
                    False,
                    (A2L_RISK_BREAKING, A2L_RISK_REMOVED, A2L_RISK_ADDRESS, A2L_RISK_LIMITS),
                ),
                FilterOption("breaking", "Breaking", n_brk, False, (A2L_RISK_BREAKING,)),
                FilterOption("removed", "Removed", n_rem, False, (A2L_RISK_REMOVED,)),
                FilterOption("address", "Address", n_addr, False, (A2L_RISK_ADDRESS,)),
                FilterOption("limits", "Limits", n_lim, False, (A2L_RISK_LIMITS,)),
                FilterOption("meta", "Meta", n_meta, False, (A2L_RISK_META,)),
                FilterOption("added", "Added", n_add, False, (A2L_RISK_ADDED,)),
                FilterOption("unchanged", "Unchanged", n_unch, False, (A2L_RISK_UNCHANGED,)),
            ],
            items_html=table_html,
            label="Filter",
        )
    deltas_section = f'<section id="deltas"><h2>Detailed Symbol Deltas</h2>{deltas_body}</section>'

    if comparison.block_diffs:
        block_rows = "\n".join(
            _render_a2l_html_block_row(blk) for blk in comparison.block_diffs
        )
        block_section = (
            '<section id="blocks"><h2>Supporting Block Differences</h2>'
            '<div class="table-wrap"><table class="data">'
            "<thead><tr><th>Block Type</th><th>Name</th><th>Status</th>"
            "<th>Side A</th><th>Side B</th></tr></thead>"
            f"<tbody>\n{block_rows}\n</tbody>"
            "</table></div></section>"
        )
    else:
        block_section = (
            '<section id="blocks"><h2>Supporting Block Differences</h2>'
            "<p>No supporting block differences.</p></section>"
        )

    diag_items: List[str] = []
    for note in comparison.diagnostics:
        diag_items.append(f"<li>{escape_html(note)}</li>")
    for err in comparison.errors_a:
        diag_items.append(f"<li><strong>A2L A:</strong> {escape_html(err)}</li>")
    for err in comparison.errors_b:
        diag_items.append(f"<li><strong>A2L B:</strong> {escape_html(err)}</li>")
    diag_section = (
        '<section id="diagnostics"><h2>Diagnostics &amp; Parser Errors</h2>'
        + render_callout("Diagnostics", f"<ul>{''.join(diag_items)}</ul>", tone="warn")
        + "</section>"
        if diag_items
        else ""
    )

    body_parts = [
        render_report_header(
            eyebrow="A2L Calibration Definition Diff",
            title="A2L Comparison Report",
            meta_items=[
                ("Generated (UTC)", ts_utc),
                ("Address range", addr_span),
            ],
            stamp_text=stamp_text,
            stamp_tone=stamp_tone,
        ),
        render_toc(toc_items),
        prov_grid,
        summary_section,
        deltas_section,
        block_section,
    ]
    if diag_section:
        body_parts.append(diag_section)
    body_parts.append(render_footer([f"Tool version: {__version__}", ts_utc]))

    return render_html_document(
        title="A2L Comparison Report",
        body_html="\n".join(body_parts),
        extra_css=extra_css,
    )


def generate_a2l_diff_report(
    comparison: A2lCompareResult,
    *,
    project_dir: Optional[Path] = None,
    dest_input: Optional[str] = None,
    clock: Clock = _utc_now,
) -> ArtifactReportOutcome:
    """
    Summary:
        Write a complete Mode-A escaped Markdown A2L comparison report to
        ``<project_dir>/reports/`` or an explicit existing destination
        directory without silently overwriting prior files.

    Args:
        comparison (A2lCompareResult): Finished (non-refused) A2L comparison.
        project_dir (Optional[Path]): Active project work area, or ``None``.
        dest_input (Optional[str]): Explicit destination directory when
            ``project_dir`` is ``None``.
        clock (Clock): Injectable UTC clock for deterministic filenames.

    Returns:
        ArtifactReportOutcome: Written report path on success, or refusal
        diagnostics with ``path=None`` and ``refused=True``.

    Raises:
        FileExistsError: When 100 reports already occupy the same UTC second.

    Data Flow:
        - Reject refused comparisons.
        - Resolve and validate destination directory via
          :func:`_resolve_report_destination`.
        - Allocate a collision-free filename via :func:`_next_report_filename`.
        - Render complete Markdown via :func:`_render_a2l_markdown` and write
          atomically via :func:`_write_report_atomic`.

    Dependencies:
        Uses:
            - :func:`_resolve_report_destination`
            - :func:`_next_report_filename`
            - :func:`_write_report_atomic`
            - :func:`_render_a2l_markdown`
            - :func:`format_signed_hex_offset`
            - :mod:`s19_app.tui.services.markdown_safety`
        Used by:
            - Wave 2 Inc 4 A2L Compare TUI
            - Wave 4 Unified Reports Hub

    Example:
        >>> # see compare_a2l_files + generate_a2l_diff_report
    """
    if comparison.refused:
        return ArtifactReportOutcome(
            path=None,
            diagnostics=("Cannot write an A2L diff report for a refused comparison.",),
            refused=True,
        )
    dest_dir, diags = _resolve_report_destination(project_dir, dest_input)
    if dest_dir is None:
        return ArtifactReportOutcome(path=None, diagnostics=diags, refused=True)

    timestamp = clock()
    filename = _next_report_filename(dest_dir, timestamp, ".md", A2L_DIFF_REPORT_STEM)
    target = dest_dir / filename
    _write_report_atomic(target, _render_a2l_markdown(comparison, timestamp))
    return ArtifactReportOutcome(path=target, diagnostics=(), refused=False)


def generate_a2l_diff_report_html(
    comparison: A2lCompareResult,
    *,
    project_dir: Optional[Path] = None,
    dest_input: Optional[str] = None,
    clock: Clock = _utc_now,
) -> ArtifactReportOutcome:
    """
    Summary:
        Write a complete, self-contained HTML A2L comparison report (inline
        Calm Dark CSS, zero scripts, zero external resources, every value
        normalized and ``html.escape``-d) to ``<project_dir>/reports/`` or an
        explicit existing destination directory.

    Args:
        comparison (A2lCompareResult): Finished (non-refused) A2L comparison.
        project_dir (Optional[Path]): Active project work area, or ``None``.
        dest_input (Optional[str]): Explicit destination directory when
            ``project_dir`` is ``None``.
        clock (Clock): Injectable UTC clock for deterministic filenames.

    Returns:
        ArtifactReportOutcome: Written report path on success, or refusal
        diagnostics with ``path=None`` and ``refused=True``.

    Raises:
        FileExistsError: When 100 reports already occupy the same UTC second.

    Data Flow:
        - Reject refused comparisons.
        - Resolve and validate destination directory via
          :func:`_resolve_report_destination`.
        - Allocate a collision-free filename via :func:`_next_report_filename`.
        - Render complete escaped HTML via :func:`_render_a2l_html` and write
          atomically via :func:`_write_report_atomic`.

    Dependencies:
        Uses:
            - :func:`_resolve_report_destination`
            - :func:`_next_report_filename`
            - :func:`_write_report_atomic`
            - :func:`_render_a2l_html`
            - :func:`format_signed_hex_offset`
        Used by:
            - Wave 2 Inc 4 A2L Compare TUI
            - Wave 4 Unified Reports Hub

    Example:
        >>> # see compare_a2l_files + generate_a2l_diff_report_html
    """
    if comparison.refused:
        return ArtifactReportOutcome(
            path=None,
            diagnostics=("Cannot write an A2L diff HTML report for a refused comparison.",),
            refused=True,
        )
    dest_dir, diags = _resolve_report_destination(project_dir, dest_input)
    if dest_dir is None:
        return ArtifactReportOutcome(path=None, diagnostics=diags, refused=True)

    timestamp = clock()
    filename = _next_report_filename(dest_dir, timestamp, ".html", A2L_DIFF_REPORT_STEM)
    target = dest_dir / filename
    _write_report_atomic(target, _render_a2l_html(comparison, timestamp))
    return ArtifactReportOutcome(path=target, diagnostics=(), refused=False)




def generate_cdfx_import_report(
    plan: CdfxImportPlan,
    *,
    project_dir: Optional[Path] = None,
    dest_input: Optional[str] = None,
    clock: Clock = _utc_now,
) -> ArtifactReportOutcome:
    """
    Summary:
        Write a complete Mode-A escaped Markdown CDFX import report (with full
        untruncated encoded hex and calibration history) atomically to
        ``<project_dir>/reports/`` or an explicit existing destination directory
        without overwriting prior files.

    Args:
        plan (CdfxImportPlan): Non-refused reconciled CDFX import plan.
        project_dir (Optional[Path]): Active project work area, or ``None``.
        dest_input (Optional[str]): Explicit destination directory when
            ``project_dir`` is ``None``.
        clock (Clock): Injectable UTC clock for deterministic filenames.

    Returns:
        ArtifactReportOutcome: Written report path on success, or refusal
        diagnostics with ``path=None`` and ``refused=True``.

    Raises:
        FileExistsError: When 100 reports already occupy the same UTC second.

    Data Flow:
        - Reject refused plans before touching the filesystem.
        - Resolve and validate destination via :func:`_resolve_report_destination`.
        - Allocate collision-free ``-01..-99`` filename via
          :func:`_next_report_filename`.
        - Render Markdown via :func:`_render_cdfx_markdown` and write atomically
          via :func:`_write_report_atomic`.

    Dependencies:
        Uses:
            - _resolve_report_destination
            - _next_report_filename
            - _write_report_atomic
            - _render_cdfx_markdown
        Used by:
            - Wave 3 Inc 6 CDFX Import TUI
            - Wave 4 Unified Reports Hub

    Example:
        >>> # see reconcile_cdfx_with_a2l + generate_cdfx_import_report
    """
    if plan.refused:
        return ArtifactReportOutcome(
            path=None,
            diagnostics=("Cannot write a CDFX import report for a refused import plan.",),
            refused=True,
        )
    dest_dir, diags = _resolve_report_destination(project_dir, dest_input)
    if dest_dir is None:
        return ArtifactReportOutcome(path=None, diagnostics=diags, refused=True)

    timestamp = clock()
    filename = _next_report_filename(dest_dir, timestamp, ".md", CDFX_IMPORT_REPORT_STEM)
    target = dest_dir / filename
    _write_report_atomic(target, _render_cdfx_markdown(plan, timestamp))
    return ArtifactReportOutcome(path=target, diagnostics=(), refused=False)


def generate_cdfx_import_report_html(
    plan: CdfxImportPlan,
    *,
    project_dir: Optional[Path] = None,
    dest_input: Optional[str] = None,
    clock: Clock = _utc_now,
    a2l_data: Optional[dict] = None,
) -> ArtifactReportOutcome:
    """
    Summary:
        Write a complete, self-contained Calm Dark HTML CDFX import report
        (inline CSS only, zero ``<script>`` tags, zero external URLs, every
        value normalized and ``html.escape``-d) atomically to
        ``<project_dir>/reports/`` or an explicit existing destination directory.

    Args:
        plan (CdfxImportPlan): Non-refused reconciled CDFX import plan.
        project_dir (Optional[Path]): Active project work area, or ``None``.
        dest_input (Optional[str]): Explicit destination directory when
            ``project_dir`` is ``None``.
        clock (Clock): Injectable UTC clock for deterministic filenames.

    Returns:
        ArtifactReportOutcome: Written report path on success, or refusal
        diagnostics with ``path=None`` and ``refused=True``.

    Raises:
        FileExistsError: When 100 reports already occupy the same UTC second.

    Data Flow:
        - Reject refused plans before touching the filesystem.
        - Resolve and validate destination via :func:`_resolve_report_destination`.
        - Allocate collision-free ``-01..-99`` filename via
          :func:`_next_report_filename`.
        - Render HTML via :func:`_render_cdfx_html` and write atomically via
          :func:`_write_report_atomic`.

    Dependencies:
        Uses:
            - _resolve_report_destination
            - _next_report_filename
            - _write_report_atomic
            - _render_cdfx_html
        Used by:
            - Wave 3 Inc 6 CDFX Import TUI
            - Wave 4 Unified Reports Hub

    Example:
        >>> # see reconcile_cdfx_with_a2l + generate_cdfx_import_report_html
    """
    if plan.refused:
        return ArtifactReportOutcome(
            path=None,
            diagnostics=("Cannot write a CDFX import HTML report for a refused import plan.",),
            refused=True,
        )
    dest_dir, diags = _resolve_report_destination(project_dir, dest_input)
    if dest_dir is None:
        return ArtifactReportOutcome(path=None, diagnostics=diags, refused=True)

    timestamp = clock()
    filename = _next_report_filename(dest_dir, timestamp, ".html", CDFX_IMPORT_REPORT_STEM)
    target = dest_dir / filename
    _write_report_atomic(target, _render_cdfx_html(plan, timestamp, a2l_data=a2l_data))
    return ArtifactReportOutcome(path=target, diagnostics=(), refused=False)


from ._cdfx_report_render import (  # noqa: F401, E402
    _CDFX_FULL_FIELD_CAP,
    _CDFX_HIGH_WARN_RE,
    _CDFX_LOW_WARN_RE,
    _CDFX_MAX_HEATMAP_AXIS,
    _CDFX_SCALAR_CATEGORIES,
    _CDFX_STATUS_LABEL,
    _CDFX_STATUS_TONE,
    _VALID_CDFX_STATUSES,
    _format_cdfx_notes_md,
    _format_cdfx_units_md,
    _format_encoded_hex,
    _md_safe_full,
    _md_safe_or_dash,
    _norm_cdfx_status,
    _render_cdfx_html,
    _render_cdfx_html_detail,
    _render_cdfx_html_row,
    _render_cdfx_limit_gauge,
    _render_cdfx_map_heatmap,
    _render_cdfx_markdown,
    _resolve_cdfx_a2l_limits,
)
from ._full_cal_report_render import (  # noqa: F401, E402
    _FULL_CMP_TAG_META,
    _H2_EXTRA_CSS,
    _fmt_bytes_hex,
    _render_full_cal_html,
    _render_full_cal_markdown,
    _render_h2_coverage_svg,
    _render_h2_curve_svg,
    _render_h2_limit_gauge_svg,
    _render_h2_map_heatmap,
    _render_h2_val_blk_figure,
)


def generate_full_cal_compare_report(
    result: FullCalCompareResult,
    *,
    project_dir: Optional[Path] = None,
    dest_input: Optional[str] = None,
    clock: Clock = _utc_now,
) -> ArtifactReportOutcome:
    """Write a complete Markdown Full Calibration Set Compare report atomically."""
    if result.refused:
        return ArtifactReportOutcome(
            path=None,
            diagnostics=("Cannot write a Full Calibration Compare report for a refused comparison.",),
            refused=True,
        )
    dest_dir, diags = _resolve_report_destination(project_dir, dest_input)
    if dest_dir is None:
        return ArtifactReportOutcome(path=None, diagnostics=diags, refused=True)

    timestamp = clock()
    filename = _next_report_filename(dest_dir, timestamp, ".md", FULL_CAL_COMPARE_REPORT_STEM)
    target = dest_dir / filename
    _write_report_atomic(target, _render_full_cal_markdown(result, timestamp))
    return ArtifactReportOutcome(path=target, diagnostics=(), refused=False)


def generate_full_cal_compare_report_html(
    result: FullCalCompareResult,
    *,
    project_dir: Optional[Path] = None,
    dest_input: Optional[str] = None,
    clock: Clock = _utc_now,
) -> ArtifactReportOutcome:
    """Write a self-contained Option H2 Print-First Release Sign-Off Dossier HTML report atomically."""
    if result.refused:
        return ArtifactReportOutcome(
            path=None,
            diagnostics=("Cannot write a Full Calibration Compare HTML dossier for a refused comparison.",),
            refused=True,
        )
    dest_dir, diags = _resolve_report_destination(project_dir, dest_input)
    if dest_dir is None:
        return ArtifactReportOutcome(path=None, diagnostics=diags, refused=True)

    timestamp = clock()
    filename = _next_report_filename(dest_dir, timestamp, ".html", FULL_CAL_COMPARE_REPORT_STEM)
    target = dest_dir / filename
    _write_report_atomic(target, _render_full_cal_html(result, timestamp))
    return ArtifactReportOutcome(path=target, diagnostics=(), refused=False)
