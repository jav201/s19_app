"""Artifact comparison & import report writer (Markdown + self-contained HTML).

Headless service mirroring :mod:`s19_app.tui.services.diff_report_service`
conventions for non-image artifact reports:
  - Wave 1: MAC Compare reports (``<ts>-mac-diff-report.md`` / ``.html``)
  - Wave 2: A2L Compare reports (``<ts>-a2l-diff-report.md`` / ``.html``)
  - Wave 3 (planned): CDFX Import reports (``<ts>-cdfx-import-report.md`` / ``.html``)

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

import html
import os
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from ...version import __version__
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
from .markdown_safety import _normalise, md_code, md_safe
from .report_service import REPORTS_DIR_NAME, REPORT_TIMESTAMP_FORMAT

#: Filenames stems per artifact report kind.
MAC_DIFF_REPORT_STEM = "mac-diff-report"
A2L_DIFF_REPORT_STEM = "a2l-diff-report"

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

_STATUS_CSS: Dict[str, str] = {
    MAC_STATUS_PARSE_ERROR: "st-err",
    MAC_STATUS_MOVED: "st-shift",
    MAC_STATUS_ALIAS_CHANGED: "st-warn",
    MAC_STATUS_REMOVED: "st-err",
    MAC_STATUS_ADDED: "st-ok",
    MAC_STATUS_UNCHANGED: "st-same",
}

_A2L_RISK_LABEL: Dict[str, str] = {
    A2L_RISK_BREAKING: "breaking",
    A2L_RISK_REMOVED: "removed",
    A2L_RISK_ADDRESS: "address",
    A2L_RISK_LIMITS: "limits",
    A2L_RISK_META: "meta",
    A2L_RISK_ADDED: "added",
    A2L_RISK_UNCHANGED: "unchanged",
}

_A2L_RISK_CSS: Dict[str, str] = {
    A2L_RISK_BREAKING: "st-err",
    A2L_RISK_REMOVED: "st-err",
    A2L_RISK_ADDRESS: "st-shift",
    A2L_RISK_LIMITS: "st-warn",
    A2L_RISK_META: "st-info",
    A2L_RISK_ADDED: "st-ok",
    A2L_RISK_UNCHANGED: "st-same",
}

_BLOCK_STATUS_CSS: Dict[str, str] = {
    "removed": "st-err",
    "changed": "st-warn",
    "added": "st-ok",
}

#: Calm Dark self-contained CSS shared by all artifact diff/import HTML reports.
_HTML_CSS = """
:root {
  --bg: #0a0e1b;
  --panel: #0f1525;
  --odd: #131a2c;
  --rule: #1b233a;
  --fg: #e9e9e9;
  --muted: #98a9c8;
  --accent: #91abec;
  --ok: #54efae;
  --warn: #f6ff8f;
  --err: #fd8383;
  --shift: #b565f3;
  --cyan: #7dd3fc;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 24px;
  background: var(--bg);
  color: var(--fg);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px;
  line-height: 1.5;
}
h1, h2 { color: var(--accent); margin: 0 0 12px 0; }
h1 { font-size: 20px; border-bottom: 1px solid var(--rule); padding-bottom: 8px; }
h2 { font-size: 15px; margin-top: 24px; }
.meta {
  background: var(--panel);
  border: 1px solid var(--rule);
  border-radius: 6px;
  padding: 12px 16px;
  margin-bottom: 16px;
}
.meta p { margin: 4px 0; }
.label { color: var(--muted); }
table {
  width: 100%;
  border-collapse: collapse;
  background: var(--panel);
  border: 1px solid var(--rule);
  margin-bottom: 16px;
}
th, td {
  text-align: left;
  padding: 6px 10px;
  border-bottom: 1px solid var(--rule);
  vertical-align: top;
}
th {
  background: var(--odd);
  color: var(--accent);
  font-weight: 700;
}
tr:nth-child(even) td { background: var(--odd); }
.badge {
  display: inline-block;
  padding: 1px 6px;
  border-radius: 4px;
  font-weight: 700;
  font-size: 12px;
}
.st-err { color: var(--err); }
.st-shift { color: var(--shift); }
.st-warn { color: var(--warn); }
.st-info { color: var(--cyan); }
.st-ok { color: var(--ok); }
.st-same { color: var(--muted); }
.addr { color: var(--cyan); white-space: nowrap; }
.diff-block {
  background: var(--panel);
  border: 1px solid var(--rule);
  border-radius: 6px;
  padding: 10px 14px;
  margin: 8px 0;
  overflow-x: auto;
  white-space: pre;
}
.diff-del { color: var(--err); }
.diff-add { color: var(--ok); }
.diag-list { color: var(--err); padding-left: 20px; }
""".strip()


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


def _esc(value: object) -> str:
    return html.escape(_normalise(str(value)), quote=True)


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


def _render_mac_markdown(comparison: MacCompareResult, timestamp: datetime) -> str:
    ts_iso = timestamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines: List[str] = [
        "# MAC Address-Map Comparison Report",
        "",
        f"- **Generated (UTC):** {ts_iso}",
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
    css = _STATUS_CSS.get(row.status, "st-same")
    lbl = _STATUS_LABEL.get(row.status, row.status)
    parts = [
        f'<td><span class="badge {css}">{_esc(lbl)}</span></td>',
        f"<td>{_esc(row.name)}</td>",
        f"<td>{_esc(row.line_a if row.line_a is not None else '-')}</td>",
        f'<td class="addr">{_esc(_fmt_hex(row.addr_a))}</td>',
        f"<td>{_esc(row.line_b if row.line_b is not None else '-')}</td>",
        f'<td class="addr">{_esc(_fmt_hex(row.addr_b))}</td>',
        f'<td class="{css}">{_esc(format_signed_hex_offset(row.offset))}</td>',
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
        parts.append(f"<td>{_esc(a2l_txt)}</td>")
    if mem_checked:
        ma = "yes" if row.in_mem_a else ("no" if row.in_mem_a is False else "-")
        mb = "yes" if row.in_mem_b else ("no" if row.in_mem_b is False else "-")
        parts.append(f"<td>{_esc(f'{ma} / {mb}')}</td>")
    parts.append(f"<td>{_esc(row.note or '-')}</td>")
    return "<tr>" + "".join(parts) + "</tr>"


def _render_mac_html(comparison: MacCompareResult, timestamp: datetime) -> str:
    ts_iso = timestamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    stats_rows = "".join(
        f'<tr><td><span class="badge {_STATUS_CSS[s]}">{_esc(_STATUS_LABEL[s])}</span></td>'
        f"<td>{comparison.counts.get(s, 0)}</td></tr>"
        for s in MAC_STATUS_ORDER
    )
    extra_headers = ""
    if comparison.a2l_checked:
        extra_headers += "<th>A2L</th>"
    if comparison.mem_checked:
        extra_headers += "<th>InMem A/B</th>"
    detail_rows = "\n".join(
        _render_mac_html_row(
            r,
            a2l_checked=comparison.a2l_checked,
            mem_checked=comparison.mem_checked,
        )
        for r in comparison.rows
    )

    diff_blocks: List[str] = []
    for row in comparison.rows:
        if row.status == MAC_STATUS_UNCHANGED:
            continue
        body_lines: List[str] = []
        if row.raw_a:
            body_lines.append(
                f'<span class="diff-del">- L{_esc(row.line_a or "?")}: {_esc(row.raw_a)}</span>'
            )
        if row.raw_b:
            body_lines.append(
                f'<span class="diff-add">+ L{_esc(row.line_b or "?")}: {_esc(row.raw_b)}</span>'
            )
        diff_blocks.append(
            f"<div><strong>{_esc(row.name)}</strong> "
            f'<span class="label">({_esc(_STATUS_LABEL.get(row.status, row.status))})</span>'
            f'<div class="diff-block">{"<br>".join(body_lines)}</div></div>'
        )
    diff_section = (
        f"<h2>Raw Source Line Differences</h2>\n{''.join(diff_blocks)}"
        if diff_blocks
        else ""
    )

    diag_items: List[str] = []
    for note in comparison.diagnostics:
        diag_items.append(f"<li>{_esc(note)}</li>")
    for diag in comparison.diags_a:
        diag_items.append(f"<li><strong>MAC A:</strong> {_esc(diag)}</li>")
    for diag in comparison.diags_b:
        diag_items.append(f"<li><strong>MAC B:</strong> {_esc(diag)}</li>")
    diag_section = (
        f'<h2>Diagnostics &amp; Notes</h2><ul class="diag-list">{"".join(diag_items)}</ul>'
        if diag_items
        else ""
    )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        "  <title>MAC Address-Map Comparison Report</title>\n"
        f"  <style>\n{_HTML_CSS}\n  </style>\n"
        "</head>\n"
        "<body>\n"
        "  <h1>MAC Address-Map Comparison Report</h1>\n"
        '  <div class="meta">\n'
        f'    <p><span class="label">Generated (UTC):</span> {_esc(ts_iso)} &nbsp;|&nbsp; '
        f'<span class="label">Tool:</span> s19_app {_esc(__version__)}</p>\n'
        f'    <p><span class="label">MAC A (Baseline):</span> <strong>{_esc(comparison.mac_a.label)}</strong> '
        f"({comparison.mac_a.total_records} records, {comparison.mac_a.valid_records} valid, "
        f"{comparison.mac_a.diagnostic_count} diagnostics)</p>\n"
        f'    <p><span class="label">MAC B (Candidate):</span> <strong>{_esc(comparison.mac_b.label)}</strong> '
        f"({comparison.mac_b.total_records} records, {comparison.mac_b.valid_records} valid, "
        f"{comparison.mac_b.diagnostic_count} diagnostics)</p>\n"
        f'    <p><span class="label">Cross-check:</span> A2L={"yes" if comparison.a2l_checked else "no"}, '
        f'Memory ranges={"yes" if comparison.mem_checked else "no"}</p>\n'
        "  </div>\n"
        "  <h2>Summary Statistics</h2>\n"
        "  <table>\n"
        "    <thead><tr><th>Classification</th><th>Count</th></tr></thead>\n"
        f"    <tbody>{stats_rows}<tr><td><strong>Total rows</strong></td><td><strong>{len(comparison.rows)}</strong></td></tr></tbody>\n"
        "  </table>\n"
        "  <h2>Detailed Symbol Deltas</h2>\n"
        "  <table>\n"
        f"    <thead><tr><th>Status</th><th>Tag</th><th>Line A</th><th>Addr A</th><th>Line B</th><th>Addr B</th><th>Offset</th>{extra_headers}<th>Note</th></tr></thead>\n"
        f"    <tbody>\n{detail_rows}\n    </tbody>\n"
        "  </table>\n"
        f"  {diff_section}\n"
        f"  {diag_section}\n"
        "</body>\n"
        "</html>\n"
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
    ts_iso = timestamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    addr_span = (
        f"{_fmt_hex(comparison.addr_min)} .. {_fmt_hex(comparison.addr_max)}"
        if comparison.addr_min is not None and comparison.addr_max is not None
        else "-"
    )
    lines: List[str] = [
        "# A2L Comparison Report",
        "",
        f"- **Generated (UTC):** {ts_iso}",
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
        lines.append("No supporting block differences detected.")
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
    css = _A2L_RISK_CSS.get(row.risk_tier, "st-same")
    lbl = _A2L_RISK_LABEL.get(row.risk_tier, row.risk_tier)
    if row.changed_fields:
        changed_html = "<br>".join(
            f"<strong>{_esc(field_name)}</strong>: "
            f"{_esc(val_a or '(empty)')} &rarr; {_esc(val_b or '(empty)')}"
            for field_name, val_a, val_b in row.changed_fields
        )
    else:
        changed_html = "-"
    parts = [
        f'<td><span class="badge {css}">{_esc(lbl)}</span></td>',
        f"<td>{_esc(row.kind)}</td>",
        f"<td>{_esc(row.name)}</td>",
        f'<td class="addr">{_esc(_fmt_hex(row.addr_a))}</td>',
        f'<td class="addr">{_esc(_fmt_hex(row.addr_b))}</td>',
        f'<td class="{css}">{_esc(format_signed_hex_offset(row.addr_offset))}</td>',
        f"<td>{changed_html}</td>",
        f"<td>{_esc(row.note or '-')}</td>",
    ]
    return "<tr>" + "".join(parts) + "</tr>"


def _render_a2l_html_block_row(blk: A2lBlockDiffRow) -> str:
    """Render one HTML ``<tr>`` for an :class:`A2lBlockDiffRow` with full escaping."""
    css = _BLOCK_STATUS_CSS.get(blk.status, "st-same")
    return (
        "<tr>"
        f"<td>{_esc(blk.block_type)}</td>"
        f"<td>{_esc(blk.name)}</td>"
        f'<td><span class="badge {css}">{_esc(blk.status)}</span></td>'
        f"<td>{_esc(blk.summary_a or '-')}</td>"
        f"<td>{_esc(blk.summary_b or '-')}</td>"
        "</tr>"
    )


def _render_a2l_html(comparison: A2lCompareResult, timestamp: datetime) -> str:
    """Render a complete self-contained Calm Dark HTML A2L comparison report."""
    ts_iso = timestamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    addr_span = (
        f"{_fmt_hex(comparison.addr_min)} .. {_fmt_hex(comparison.addr_max)}"
        if comparison.addr_min is not None and comparison.addr_max is not None
        else "-"
    )
    stats_rows = "".join(
        f'<tr><td><span class="badge {_A2L_RISK_CSS[t]}">{_esc(_A2L_RISK_LABEL[t])}</span></td>'
        f"<td>{comparison.counts.get(t, 0)}</td></tr>"
        for t in A2L_RISK_ORDER
    )
    detail_rows = "\n".join(_render_a2l_html_row(row) for row in comparison.rows)

    if comparison.block_diffs:
        block_rows = "\n".join(
            _render_a2l_html_block_row(blk) for blk in comparison.block_diffs
        )
        block_section = (
            "  <h2>Supporting Block Differences</h2>\n"
            "  <table>\n"
            "    <thead><tr><th>Block Type</th><th>Name</th><th>Status</th>"
            "<th>Side A</th><th>Side B</th></tr></thead>\n"
            f"    <tbody>\n{block_rows}\n    </tbody>\n"
            "  </table>\n"
        )
    else:
        block_section = (
            "  <h2>Supporting Block Differences</h2>\n"
            '  <p class="label">No supporting block differences detected.</p>\n'
        )

    diag_items: List[str] = []
    for note in comparison.diagnostics:
        diag_items.append(f"<li>{_esc(note)}</li>")
    for err in comparison.errors_a:
        diag_items.append(f"<li><strong>A2L A:</strong> {_esc(err)}</li>")
    for err in comparison.errors_b:
        diag_items.append(f"<li><strong>A2L B:</strong> {_esc(err)}</li>")
    diag_section = (
        f'  <h2>Diagnostics &amp; Parser Errors</h2><ul class="diag-list">{"".join(diag_items)}</ul>\n'
        if diag_items
        else ""
    )

    path_lines: List[str] = []
    if comparison.a2l_a.path:
        path_lines.append(
            f'    <p><span class="label">Path A:</span> {_esc(comparison.a2l_a.path)}</p>\n'
        )
    if comparison.a2l_b.path:
        path_lines.append(
            f'    <p><span class="label">Path B:</span> {_esc(comparison.a2l_b.path)}</p>\n'
        )

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        "  <title>A2L Comparison Report</title>\n"
        f"  <style>\n{_HTML_CSS}\n  </style>\n"
        "</head>\n"
        "<body>\n"
        "  <h1>A2L Comparison Report</h1>\n"
        '  <div class="meta">\n'
        f'    <p><span class="label">Generated (UTC):</span> {_esc(ts_iso)} &nbsp;|&nbsp; '
        f'<span class="label">Tool:</span> s19_app {_esc(__version__)}</p>\n'
        f'    <p><span class="label">A2L A (Baseline):</span> <strong>{_esc(comparison.a2l_a.label)}</strong> '
        f"({comparison.a2l_a.total_symbols} symbols, {comparison.a2l_a.parse_errors} parse errors)</p>\n"
        f'    <p><span class="label">A2L B (Candidate):</span> <strong>{_esc(comparison.a2l_b.label)}</strong> '
        f"({comparison.a2l_b.total_symbols} symbols, {comparison.a2l_b.parse_errors} parse errors)</p>\n"
        f"{''.join(path_lines)}"
        f'    <p><span class="label">Address range:</span> <span class="addr">{_esc(addr_span)}</span></p>\n'
        "  </div>\n"
        "  <h2>Summary Statistics</h2>\n"
        "  <table>\n"
        "    <thead><tr><th>Risk Tier</th><th>Count</th></tr></thead>\n"
        f"    <tbody>{stats_rows}"
        f"<tr><td><strong>Total symbols</strong></td><td><strong>{len(comparison.rows)}</strong></td></tr>"
        f"<tr><td><strong>Supporting block diffs</strong></td><td><strong>{len(comparison.block_diffs)}</strong></td></tr>"
        "</tbody>\n"
        "  </table>\n"
        "  <h2>Detailed Symbol Deltas</h2>\n"
        "  <table>\n"
        "    <thead><tr><th>Risk</th><th>Kind</th><th>Symbol</th><th>Addr A</th>"
        "<th>Addr B</th><th>Offset</th><th>Changed Fields</th><th>Note</th></tr></thead>\n"
        f"    <tbody>\n{detail_rows}\n    </tbody>\n"
        "  </table>\n"
        f"{block_section}"
        f"{diag_section}"
        "</body>\n"
        "</html>\n"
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
