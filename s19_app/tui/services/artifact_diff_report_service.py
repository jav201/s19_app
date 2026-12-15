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

#: Hard upper cap for non-truncating CDFX Mode-A fields (full MAP hex & history).
_CDFX_FULL_FIELD_CAP = 1_048_576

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


def _norm_mac_status(raw: object) -> str:
    s = str(raw or "").strip()
    return s if s in _VALID_MAC_STATUSES else MAC_STATUS_PARSE_ERROR


def _norm_a2l_risk(raw: object) -> str:
    s = str(raw or "").strip()
    return s if s in _VALID_A2L_RISKS else A2L_RISK_BREAKING


def _norm_cdfx_status(raw: object) -> str:
    s = str(raw or "").strip()
    return s if s in _VALID_CDFX_STATUSES else CDFX_STATUS_BLOCKED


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


def _md_safe_full(value: object) -> str:
    """Escape ``value`` via Mode-A :func:`md_safe` without 240-char truncation."""
    text = str(value)
    limit = min(max(len(text), _MD_CELL_LIMIT), _CDFX_FULL_FIELD_CAP)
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
            _fmt_hex(item.address),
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
            f"**Address:** {_fmt_hex(item.address)} — "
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
    val = _parse_finite_float(item.values_raw[0])
    if val is None:
        return val_html

    lo: Optional[float] = None
    hi: Optional[float] = None
    if a2l_limits is not None:
        cand_lo, cand_hi = a2l_limits
        lo = _parse_finite_float(cand_lo) if cand_lo is not None else None
        hi = _parse_finite_float(cand_hi) if cand_hi is not None else None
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
                lo = _parse_finite_float(m_lo.group(1))
        if hi is None:
            m_hi = _CDFX_HIGH_WARN_RE.search(warning)
            if m_hi:
                hi = _parse_finite_float(m_hi.group(1))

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
        parsed = _parse_finite_float(raw)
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
    addr_txt = _fmt_hex(item.address)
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
        f"addr {escape_html(_fmt_hex(item.address))}, line {escape_html(item.line_no)})</span></span>"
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
        lo = _parse_finite_float(defn.limits.lower) if defn.limits.lower is not None else None
        hi = _parse_finite_float(defn.limits.upper) if defn.limits.upper is not None else None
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
            f"<td>{escape_html(f'{mr.status}: {_fmt_hex(mr.addr_a)} -> {_fmt_hex(mr.addr_b)}')}</td>"
            f"<td><code>{escape_html(format_signed_hex_offset(mr.offset))}</code></td>"
            "</tr>"
        )
    for sp in result.unattributed_spans:
        sec3_trs.append(
            "<tr>"
            '<td><span class="tag t-raw">UNATTRIB</span></td>'
            f"<td><code>{escape_html(f'{_fmt_hex(sp.start)} ({sp.length} B)')}</code></td>"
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
        f"<td><code>{escape_html(_fmt_hex(r.addr_a))}</code></td>"
        f"<td><code>{escape_html(_fmt_hex(r.addr_b))}</code></td>"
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
            f"<tr><td><code>{escape_html(r.symbol)}</code></td><td><code>{escape_html(_fmt_hex(r.addr_b))}</code></td><td><code>{escape_html(r.phys_b or r.hex_b)}</code></td></tr>"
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
    doc_id = f"DOC: {FULL_CAL_COMPARE_REPORT_STEM} · Generated: {ts_utc} · Engine: s19_app {__version__} · Mode: {mode_str}"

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
        f"# ECU Calibration Set Comparison Report — {md_safe(sa.label, limit=_MD_CELL_LIMIT)} vs {md_safe(sb.label, limit=_MD_CELL_LIMIT)}",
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
                    md_safe(r.kind, limit=_MD_CELL_LIMIT),
                    md_code(_fmt_hex(r.addr_a)),
                    md_code(_fmt_hex(r.addr_b)),
                    md_code(format_signed_hex_offset(r.addr_offset)),
                    md_safe(f"{r.phys_a or '-'} -> {r.phys_b or '-'}", limit=_MD_CELL_LIMIT),
                    md_safe(f"{r.dec_a or '-'} -> {r.dec_b or '-'}", limit=_MD_CELL_LIMIT),
                    md_code(f"{r.hex_a or '-'} -> {r.hex_b or '-'}"),
                    md_safe(f"{r.utf_a or '-'} -> {r.utf_b or '-'}", limit=_MD_CELL_LIMIT),
                    md_safe(r.a2l_risk or "-", limit=_MD_CELL_LIMIT),
                    md_safe(
                        f"{r.mac_status} ({format_signed_hex_offset(r.mac_drift_bytes)})"
                        if r.mac_status == "drift"
                        else r.mac_status,
                        limit=_MD_CELL_LIMIT,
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
                f"- {md_code(r.symbol)} ({md_safe(r.kind, limit=_MD_CELL_LIMIT)}, shape `{m.shape}`): "
                f"`{m.changed_cells}/{m.total_cells}` cells changed, max `|Δ| = {m.max_abs_delta:g}`."
            )

    lines.extend(["", "## MAC Drift, MAC-Only Tags & Unattributed Raw Spans", ""])
    if result.mac_drifts:
        lines.append("### MAC <-> A2L Drift")
        lines.append("")
        for dr in result.mac_drifts:
            lines.append(
                f"- {md_code(dr.symbol)}: {md_safe(dr.note, limit=_MD_CELL_LIMIT)} "
                f"(drift {md_code(format_signed_hex_offset(dr.drift_bytes))})"
            )
        lines.append("")
    if result.mac_only_rows:
        lines.append("### MAC-Only Tags")
        lines.append("")
        for mr in result.mac_only_rows:
            lines.append(
                f"- {md_code(mr.name)} ({md_safe(mr.status, limit=_MD_CELL_LIMIT)}): "
                f"{md_code(_fmt_hex(mr.addr_a))} -> {md_code(_fmt_hex(mr.addr_b))} "
                f"({md_code(format_signed_hex_offset(mr.offset))})"
            )
        lines.append("")
    if result.unattributed_spans:
        lines.append("### Unattributed Raw Firmware Spans")
        lines.append("")
        for sp in result.unattributed_spans:
            lines.append(
                f"- {md_code(_fmt_hex(sp.start))}..{md_code(_fmt_hex(sp.end))} (`{sp.length} B`): "
                f"{md_code(_fmt_bytes_hex(sp.bytes_a))} -> {md_code(_fmt_bytes_hex(sp.bytes_b))}"
            )
        lines.append("")
    if not result.mac_drifts and not result.mac_only_rows and not result.unattributed_spans:
        lines.append("None detected.")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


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
