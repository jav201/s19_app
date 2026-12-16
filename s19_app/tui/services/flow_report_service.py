"""Flow Builder — flow-run report generation (batch-60 FB-P1b, HLR-001/002).

Compose a markdown report of a flow run from the state assembled so far in
``run_flow``, and write it into the project ``reports/`` directory under the
SAME ``<ts>-report.md`` convention the project reports use — so
``report_service.list_project_reports`` and ``ReportViewerScreen`` surface it
with no new viewer (D-3).

Textual-free (service-layer contract C-7): stdlib + the flow model + the report
service's filename/budget primitives only.

Semantics (operator decisions, §6.5 AMD-authoritative):

- **Explicit trigger (D-1).** A report exists only because the flow carries a
  ``ReportBlock``; nothing here runs implicitly.
- **Positional (D-2).** The composer sees the state UP TO the report block, so a
  REPORT-last flow captures the whole pipeline and a mid-flow REPORT captures a
  prefix. The status is therefore a PROVISIONAL rollup.
- **Abort is an input, not an inference (AMD-4).** :class:`FlowReportState`
  carries an explicit ``aborted`` flag threaded from ``run_flow``. The composer
  MUST NOT infer failure from ``BlockResult.summary`` or status: only one of the
  nine aborting sites in ``run_flow`` uses the summary ``"error"`` (the generic
  ``except``); the eight ``_record_error`` shapes carry custom summaries
  (``"source unresolved"``, ``"no image"``, ``"write failed"``, …) and would
  misclassify a FAILED run as COMPLETED WITH ISSUES.

Markup safety (C-17, AMD-1/2/5 — the load-bearing surface):

The report embeds file-derived text (block summaries echoing a ``change_doc_ref``,
finding messages, written filenames, the flow name) and is rendered by
``textual.widgets.Markdown``, which builds ``MarkdownIt("gfm-like")`` with
**linkify enabled**. That grammar is NOT plain CommonMark: ``~~x~~`` strikes
through, and linkify autolinks THREE distinct families — scheme (``http://x``),
protocol-relative (``//x``) and **fuzzy** (``www.evil.com``, ``evil.com``,
``ops@evil.com``, IDN ``банк.рф``), the last of which needs neither a scheme nor
a slash. :func:`_md_safe` is written against *that* grammar: on top of the usual
CommonMark set it escapes ``~`` plus ``/``, ``.`` and ``@`` (all of which render
invisibly, so filenames stay readable).

Since batch-62 the escaper itself lives in :mod:`markdown_safety`, a leaf module
shared with ``report_service``; the names below are thin aliases so this module's
call sites and tests are unchanged. Two behaviours moved with it: a backtick is
now ESCAPED rather than removed (removal silently rewrote one symbol as another
in a record meant to be evidentiary), and ``&`` is escaped so an HTML entity
cannot render as a character the file does not contain.

This is the **best-effort** control, and it is the one that matters once the
``.md`` leaves the app (GitHub, VS Code preview, Obsidian all autolink). The
**enforcing** control is ``screens._hardened_markdown_parser``, which renders
reports with linkify and raw HTML disabled regardless of document text.
"""

from __future__ import annotations

from itertools import islice
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePath
from typing import Dict, List, Optional, Sequence, Set, Tuple

from ...version import __version__

from .flow_model import (
    BLOCK_A2B,
    BLOCK_CHECK,
    BLOCK_CRC,
    BLOCK_EXTERNAL_STEP,
    BLOCK_PATCH,
    BLOCK_SOURCE,
    BLOCK_STATUS_ERROR,
    BLOCK_STATUS_NOTICES,
    BLOCK_STATUS_OK,
    BLOCK_STATUS_SKIPPED,
    BLOCK_STATUS_WAITING,
    BLOCK_WRITE_OUT,
    REPORT_FACET_BYTES,
    REPORT_FACET_DETAILS,
    REPORT_FACET_FINDINGS,
    REPORT_FACET_LEDGER,
    REPORT_FACET_VERDICTS,
    REPORT_FACETS,
    REPORT_FMT_BOTH,
    REPORT_FMT_HTML,
    REPORT_FMT_MD,
    BlockResult,
    FlowA2BRecord,
    FlowBlock,
    FlowChangeRecord,
    FlowCheckRecord,
    FlowCrcRecord,
    FlowExternalRecord,
    FlowRefusal,
    FlowSourceRecord,
    FlowWriteRecord,
    ReportBlock,
    build_default_report_facets,
)
from ..changes.model import DISPOSITION_APPLIED
from .check_report_service import (
    A2lLookupIndex,
    A2lMeta,
    build_a2l_lookup_index,
    decode_bytes_multi_base,
    preload_definitions,
    resolve_a2l_meta,
)
from .markdown_safety import MD_ESCAPE, TRUNCATION_MARKER, _normalise, md_safe
from .report_service import (
    REPORT_MAX_TOTAL_BYTES,
    REPORT_TIMESTAMP_FORMAT,
    REPORTS_DIR_NAME,
    _ByteBudget,
    _line_bytes,
    _report_filename,
    document_bytes,
)
from .report_style import (
    KpiCard,
    escape_html,
    format_report_utc,
    render_callout,
    render_footer,
    render_html_document,
    render_kpi_strip,
    render_pill,
    render_report_header,
)

#: Whole-document byte budget for a flow report. Bound to the project-report
#: budget so a flow report can never exceed ``screens.VIEWER_SIZE_CAP_BYTES``
#: (``2 * REPORT_MAX_TOTAL_BYTES``) and be refused by its own viewer (AMD-7).
FLOW_REPORT_MAX_TOTAL_BYTES = REPORT_MAX_TOTAL_BYTES

#: Per-cell character cap. A ledger cell is one line; a file-derived summary is
#: unbounded, so it is truncated BEFORE escaping (escaping can only grow it).
MAX_REPORT_CELL_CHARS = 240

#: Per-block findings cap. ``SOURCE`` emits one finding per parser error with no
#: cap of its own, so a corrupt image would otherwise compose an unbounded report.
MAX_REPORT_FINDINGS_PER_BLOCK = 200

#: Per-block structured check-verdict row cap and CRC-region row cap (R-FLOW-RPTB.9).
MAX_REPORT_CHECK_ENTRIES_PER_BLOCK = 200
MAX_REPORT_CRC_REGIONS_PER_BLOCK = 64

#: Truncation marker appended to an over-cap cell. Alias — owned by
#: :mod:`markdown_safety` since batch-62.
_TRUNCATION_MARKER = TRUNCATION_MARKER

#: Body timestamp format (pinned so the composer is byte-deterministic, m-3).
REPORT_BODY_TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S UTC"

#: Report status labels. Deliberately the report's OWN vocabulary (a markdown
#: record), NOT ``screens_directionb._FLOW_STATUS_BANNER`` (a TUI banner) — the
#: divergence is intentional so a future reader does not "fix" it (m-6).
STATUS_CLEAN = "CLEAN"
STATUS_ISSUES = "COMPLETED WITH ISSUES"
STATUS_FAILED = "FAILED"
STATUS_PAUSED = "PAUSED"

#: Per-status gutter glyph — enum-derived, never file-derived.
_STATUS_GLYPH = {
    BLOCK_STATUS_OK: "●",
    BLOCK_STATUS_NOTICES: "◈",
    BLOCK_STATUS_ERROR: "✗",
    BLOCK_STATUS_SKIPPED: "○",
    BLOCK_STATUS_WAITING: "◌",
}

#: The section headings, in order — the structural threshold (AMD-14/m-2).
#: batch-95 inc-004b (LLR-143.1) adds "## Change attribution" directly after
#: the Pipeline ledger: the ledger says WHAT ran ("patch: applied 2 entries"),
#: the attribution section names every change the flow's patch arms applied —
#: the operator's "Todo esto debe terminar en el reporte". batch-99 Inc-8
#: (LLR-156.4) adds "## Not applied" and "## Refusals" directly after it: a
#: not-applied entry or a refusal is never silently absent from the record,
#: and ``CLEAN`` can never head a run that holds one. Both sections are
#: ALWAYS present, reading ``- none`` when empty.
SECTION_HEADINGS = (
    "## Pipeline ledger",
    "## Change attribution",
    "## Not applied",
    "## Refusals",
    "## Findings",
    "## Image footprint",
    "## Written files",
)

#: Markdown-structural characters escaped by :func:`_md_safe`. Alias — owned by
#: :data:`markdown_safety.MD_ESCAPE` since batch-62, where the set and its
#: application order are documented.
_MD_ESCAPE = MD_ESCAPE

#: Absolute-path shapes redacted out of finding messages before they enter the
#: report (final-gate F2). ``_display_path`` only covers ``written_paths``; an
#: OSError diagnostic such as ``FileExistsError: [WinError 183] … 'C:\\Users\\me\\…'``
#: reaches the report through a block's findings, disclosing the operator's
#: username and local layout in a document meant to be shareable (AMD-8's intent).
_ABSOLUTE_PATH_RE = re.compile(r"(?:[A-Za-z]:[\\/]|(?<![\w.])/)[^\s'\"<>|]+")


def _default_now() -> datetime:
    """Current UTC instant — the injectable clock seam (tests monkeypatch this)."""
    return datetime.now(timezone.utc)


def _md_safe(value: object, limit: int = MAX_REPORT_CELL_CHARS) -> str:
    """Render ``value`` inert inside the report's markdown grammar (C-17).

    Summary:
        Thin binding of :func:`markdown_safety.md_safe` to THIS module's cell
        cap. The escaper moved to a leaf module at batch-62 so ``report_service``
        could share it without a circular import; this wrapper exists so the
        flow report keeps owning :data:`MAX_REPORT_CELL_CHARS` — the leaf takes
        a required, keyword-only ``limit`` precisely so no consumer inherits
        another's cap policy.

    Args:
        value (object): The raw, untrusted value; rendered via ``str()``.
        limit (int): Character cap applied before escaping. Defaults to
            :data:`MAX_REPORT_CELL_CHARS`.

    Returns:
        str: Inert text, never empty — ``"(empty)"`` when nothing survives.

    Data Flow:
        - Called on every file-derived field by :func:`compose_flow_report`.

    Dependencies:
        Uses:
            - markdown_safety.md_safe
        Used by:
            - compose_flow_report

    Example:
        >>> _md_safe("a|b http://x")
        'a\\\\|b http:\\\\/\\\\/x'
    """
    return md_safe(value, limit=limit)


@dataclass
class FlowReportState:
    """The slice of run state a positional report block composes from.

    Args:
        flow_name (str): The flow's display name (untrusted — markup-safe on use).
        block_results (List[BlockResult]): The blocks executed SO FAR (D-2).
        aborted (bool): Whether the image was broken by an upstream STOP — the
            EXPLICIT failure signal (AMD-4); never inferred from a summary.
        image_ranges (Optional[Sequence[Tuple[int, int]]]): The LOCAL threaded
            ranges at this instant (``result.image_ranges`` is only assigned
            after the block loop, so it would be empty here — AMD-9).
        pre_crc_ranges (Sequence[Tuple[int, int]]): ``result.pre_crc_ranges`` as
            it stands NOW — empty when no CRC block has run yet, which is why a
            pre-CRC report legitimately omits the "Before CRC" line (AMD-9).
        written_paths (Sequence[Path]): Image outputs written so far. The report's
            own path is NOT added (AMD-11 — that is the image-output contract).
        project_dir (Optional[Path]): Base used to render written paths RELATIVE,
            so absolute host paths never leak into a shareable record (AMD-8).
        change_records (Sequence[FlowChangeRecord]): The per-entry change
            identities the run's PATCH arms retained SO FAR (batch-95 inc-004b,
            LLR-143.1) — positional, exactly like ``block_results`` (D-2): a
            REPORT-last flow attributes every patch, a mid-flow report only
            the patches before it.
        refusals (Sequence[FlowRefusal]): The named refusals the run's PATCH
            arms retained SO FAR (batch-99 Inc-8, LLR-156.4) — positional
            exactly like ``change_records``: the "## Refusals" section lists
            each one, ``- none`` when empty.
    """

    flow_name: str
    block_results: List[BlockResult] = field(default_factory=list)
    aborted: bool = False
    image_ranges: Optional[Sequence[Tuple[int, int]]] = None
    pre_crc_ranges: Sequence[Tuple[int, int]] = field(default_factory=tuple)
    written_paths: Sequence[Path] = field(default_factory=tuple)
    project_dir: Optional[Path] = None
    change_records: Sequence[FlowChangeRecord] = field(default_factory=tuple)
    refusals: Sequence[FlowRefusal] = field(default_factory=tuple)
    source_records: Sequence[FlowSourceRecord] = field(default_factory=tuple)
    check_records: Sequence[FlowCheckRecord] = field(default_factory=tuple)
    crc_records: Sequence[FlowCrcRecord] = field(default_factory=tuple)
    a2b_records: Sequence[FlowA2BRecord] = field(default_factory=tuple)
    external_records: Sequence[FlowExternalRecord] = field(default_factory=tuple)
    write_records: Sequence[FlowWriteRecord] = field(default_factory=tuple)
    report_block: Optional[ReportBlock] = None
    upstream_blocks: Sequence[FlowBlock] = field(default_factory=tuple)
    paused: bool = False
    a2l_data: Optional[dict] = None


def _fmt_ranges(ranges: Optional[Sequence[Tuple[int, int]]]) -> str:
    """Render an address-range list with its byte total (enum/int-derived)."""
    if not ranges:
        return "(none)"
    parts = [f"0x{int(lo):08X}–0x{int(hi):08X}" for lo, hi in ranges]
    total = sum(int(hi) - int(lo) + 1 for lo, hi in ranges)
    return f"{', '.join(parts)}  ({total:,} bytes)"


def _display_path(path: Path, project_dir: Optional[Path]) -> str:
    """Render ``path`` relative to the project, never as an absolute host path.

    A report is a shareable record; an absolute path would disclose the operator's
    username and local directory layout (AMD-8). Falls back to the bare filename
    when the path is not under ``project_dir``.
    """
    candidate = Path(path)
    if project_dir is not None:
        try:
            return candidate.resolve().relative_to(Path(project_dir).resolve()).as_posix()
        except (ValueError, OSError):
            return candidate.name
    return candidate.name


def _redact_absolute_paths(message: object) -> str:
    """Reduce any absolute path inside ``message`` to its basename (F2).

    Summary:
        Findings carry exception text, and an ``OSError`` on Windows embeds the
        full absolute path (``FileExistsError: [WinError 183] … 'C:\\Users\\me\\…'``).
        :func:`_display_path` only guards ``written_paths``, so this closes the
        second disclosure channel at the single choke point every finding passes
        through — covering the report block's own degrade handler, the generic
        per-block handler, and any future one.

    Args:
        message (object): The raw finding message; rendered via ``str()``.

    Returns:
        str: The message with every absolute-path token replaced by its basename.

    Dependencies:
        Used by:
            - compose_flow_report (findings section)
    """
    def _basename(match: "re.Match[str]") -> str:
        token = match.group(0).rstrip("'\"")
        return PurePath(token.replace("\\", "/")).name or token

    return _ABSOLUTE_PATH_RE.sub(_basename, str(message))


def _provisional_status(state: FlowReportState) -> str:
    """Roll the blocks-so-far up to a report status label (LLR-001.2).

    FAILED keys on the EXPLICIT ``aborted`` flag (AMD-4) — never on a summary
    string; PAUSED keys on ``paused`` when not aborted (R-FLOW-RPT.4). Otherwise
    any ``notices``/``error`` block or any finding means advisories were
    produced; batch-99 Inc-8 (LLR-156.4) extends that to any not-applied change
    record or any retained refusal — a run that holds one can never head itself
    ``CLEAN``; else CLEAN.
    """
    if state.aborted:
        return STATUS_FAILED
    if state.paused:
        return STATUS_PAUSED
    if any(
        br.status in {BLOCK_STATUS_NOTICES, BLOCK_STATUS_ERROR} or br.findings
        for br in state.block_results
    ):
        return STATUS_ISSUES
    if any(
        record.disposition != DISPOSITION_APPLIED for record in state.change_records
    ) or state.refusals:
        return STATUS_ISSUES
    return STATUS_CLEAN


def _build_facet_oracle(state: FlowReportState):
    """Return ``(is_included, facet_on, report_block)`` closures for ``state``."""
    rb = state.report_block if state.report_block is not None else ReportBlock()
    excluded: Set[int] = set(rb.excluded_blocks)
    overrides: Dict[Tuple[int, str], bool] = {
        (idx, facet): bool(enabled)
        for idx, facet, enabled in rb.facet_overrides
        if facet in REPORT_FACETS
    }
    kind_by_idx: Dict[int, str] = {}
    for idx, blk in enumerate(state.upstream_blocks):
        kind_by_idx[idx] = getattr(blk, "kind", "")
    for br in state.block_results:
        kind_by_idx.setdefault(br.index, br.kind)

    def is_included(block_index: int) -> bool:
        return block_index not in excluded

    def facet_on(block_index: int, default_kind: str, facet: str) -> bool:
        if block_index in excluded:
            return False
        if (block_index, facet) in overrides:
            return overrides[(block_index, facet)]
        kind = kind_by_idx.get(block_index, default_kind)
        return build_default_report_facets(kind).get(facet, True)

    return is_included, facet_on, rb


def _fmt_hex_bytes(data: Optional[Sequence[int]], limit: int = 32) -> str:
    """Format an integer byte tuple as space-separated hex with bounded length."""
    if data is None:
        return "-"
    seq = list(data)
    if not seq:
        return "(empty)"
    shown = " ".join(f"{int(b):02X}" for b in seq[:limit])
    if len(seq) > limit:
        return f"{shown} ... (+{len(seq) - limit}B)"
    return shown


def _source_provenance_lines(
    state: FlowReportState,
    is_included,
    facet_on,
) -> List[str]:
    """Build ``## Source provenance`` bullets when included source records exist."""
    active = [
        rec
        for rec in state.source_records
        if is_included(rec.block_index)
        and (
            facet_on(rec.block_index, BLOCK_SOURCE, REPORT_FACET_DETAILS)
            or facet_on(rec.block_index, BLOCK_SOURCE, REPORT_FACET_BYTES)
        )
    ]
    if not active:
        return []
    lines = ["## Source provenance", ""]
    for rec in active:
        a2l_clause = (
            f" · A2L: {_md_safe(rec.a2l_ref)} ({rec.a2l_symbol_count:,} symbols)"
            if rec.a2l_ref
            else ""
        )
        notice_clause = (
            f" · {rec.integrity_notice_count} load notice(s)"
            if rec.integrity_notice_count
            else ""
        )
        lines.append(
            f"- **#{rec.block_index + 1} SOURCE** — {_md_safe(rec.image_ref)} "
            f"({_md_safe(rec.file_type)}, {rec.range_count} ranges, "
            f"{rec.total_bytes:,} bytes){a2l_clause}{notice_clause}"
        )
        if rec.funnel_vars and facet_on(
            rec.block_index, BLOCK_SOURCE, REPORT_FACET_DETAILS
        ):
            pairs = ", ".join(
                f"{_md_safe(name)}={_md_safe(val)}"
                for name, val in rec.funnel_vars
            )
            lines.append(f"  - Funnel variables: {pairs}")
    lines.append("")
    return lines


_FLOW_CHECK_DECODE_CAP = 4096


def _format_flow_a2l_summary(meta: Optional[A2lMeta]) -> str:
    """Format compact A2L explanation metadata for a flow check verdict row."""
    if meta is None:
        return "-"
    parts: List[str] = []
    if meta.description:
        parts.append(meta.description)
    if meta.datatype and meta.datatype != "-":
        parts.append(f"{meta.datatype} ({meta.byte_order})")
    if meta.formula:
        parts.append(meta.formula)
    if meta.unit and meta.unit not in (meta.formula or ""):
        parts.append(f"unit={meta.unit}")
    if meta.limits and meta.limits != "-":
        parts.append(f"limits={meta.limits}")
    return "; ".join(parts) if parts else "-"


def _format_flow_multibase_value(
    data: Optional[Sequence[int]],
    definition,
    a2l_data: Optional[dict],
    entry_address: int,
) -> str:
    """Render Hex / Dec / Phys / Text for a flow check byte sequence (R-BE.14)."""
    if data is None:
        return "-"
    sliced = tuple(int(b) & 0xFF for b in islice(data, _FLOW_CHECK_DECODE_CAP))
    if not sliced:
        return "(empty)"
    dec = decode_bytes_multi_base(
        sliced,
        definition,
        a2l_data=a2l_data,
        entry_address=entry_address,
    )
    parts = [f"Hex: {dec.hex_str}", f"Dec: {dec.dec_str}"]
    if dec.phys_str and dec.phys_str != "-":
        parts.append(f"Phys: {dec.phys_str}")
    if dec.utf8_str and dec.utf8_str != "-":
        parts.append(f"Text: {dec.utf8_str}")
    return "; ".join(parts)


def _check_verdict_lines(
    state: FlowReportState,
    is_included,
    facet_on,
) -> List[str]:
    """Build ``## Check verdicts`` for all included ``CheckBlock`` runs (R-FLOW-RPTB.9, R-BE.14)."""
    active = [rec for rec in state.check_records if is_included(rec.block_index)]
    if not active:
        return []
    a2l_index: Optional[A2lLookupIndex] = (
        build_a2l_lookup_index(state.a2l_data)
        if isinstance(state.a2l_data, dict)
        else None
    )
    lines = ["## Check verdicts", ""]
    for rec in active:
        blocked_clause = (
            f" · blocked: {_md_safe(rec.run_blocked_reason)}"
            if rec.run_blocked_reason
            else ""
        )
        lines.append(
            f"- **#{rec.block_index + 1} CHECK** — {_md_safe(rec.check_doc_ref)} "
            f"(gating: {_md_safe(rec.gating)}) — "
            f"passed={rec.passed} failed={rec.failed} "
            f"uncheckable={rec.uncheckable}{blocked_clause}"
        )
        show_table = (
            facet_on(rec.block_index, BLOCK_CHECK, REPORT_FACET_VERDICTS)
            or facet_on(rec.block_index, BLOCK_CHECK, REPORT_FACET_DETAILS)
        )
        if show_table and rec.entries:
            show_bytes = facet_on(rec.block_index, BLOCK_CHECK, REPORT_FACET_BYTES)
            enrich_a2l = show_bytes and a2l_index is not None
            shown = list(rec.entries)[:MAX_REPORT_CHECK_ENTRIES_PER_BLOCK]
            if enrich_a2l:
                preload_definitions(
                    a2l_index,
                    [e.linkage_symbol for e in shown if e.linkage_symbol],
                )
            lines.append("")
            if enrich_a2l:
                lines.extend(
                    [
                        "| Check | Document | Address | Length | Expected | Actual "
                        "| Verdict | Symbol | A2L | Reason |",
                        "|---|---|---|---|---|---|---|---|---|---|",
                    ]
                )
            elif show_bytes:
                lines.extend(
                    [
                        "| Check | Document | Address | Length | Expected | Actual "
                        "| Verdict | Symbol | Reason |",
                        "|---|---|---|---|---|---|---|---|---|",
                    ]
                )
            else:
                lines.extend(
                    [
                        "| Check | Document | Address | Length | Verdict | Symbol | Reason |",
                        "|---|---|---|---|---|---|---|",
                    ]
                )
            doc_cell = _md_safe(rec.check_doc_ref)
            for entry in shown:
                sym_cell = (
                    _md_safe(entry.linkage_symbol)
                    if entry.linkage_symbol
                    else "-"
                )
                reason_raw = entry.reason_code or entry.reason
                reason_cell = _md_safe(reason_raw) if reason_raw else "-"
                length = entry.address_end - entry.address_start
                if enrich_a2l:
                    meta, definition = resolve_a2l_meta(
                        a2l_index,
                        symbol=entry.linkage_symbol or None,
                        address=entry.address_start,
                        length=max(1, length),
                    )
                    if meta is not None and sym_cell == "-":
                        sym_cell = _md_safe(meta.symbol)
                    exp_cell = _md_safe(
                        _format_flow_multibase_value(
                            entry.expected_bytes,
                            definition,
                            state.a2l_data,
                            entry.address_start,
                        )
                    )
                    act_cell = _md_safe(
                        _format_flow_multibase_value(
                            entry.actual_bytes,
                            definition,
                            state.a2l_data,
                            entry.address_start,
                        )
                    )
                    a2l_cell = _md_safe(_format_flow_a2l_summary(meta))
                    lines.append(
                        f"| #{rec.block_index + 1} | {doc_cell} "
                        f"| 0x{entry.address_start:08X} | {length} "
                        f"| {exp_cell} | {act_cell} "
                        f"| {_md_safe(entry.result)} | {sym_cell} "
                        f"| {a2l_cell} | {reason_cell} |"
                    )
                elif show_bytes:
                    exp_cell = _fmt_hex_bytes(entry.expected_bytes)
                    act_cell = _fmt_hex_bytes(entry.actual_bytes)
                    lines.append(
                        f"| #{rec.block_index + 1} | {doc_cell} "
                        f"| 0x{entry.address_start:08X} | {length} "
                        f"| {exp_cell} | {act_cell} "
                        f"| {_md_safe(entry.result)} | {sym_cell} | {reason_cell} |"
                    )
                else:
                    lines.append(
                        f"| #{rec.block_index + 1} | {doc_cell} "
                        f"| 0x{entry.address_start:08X} | {length} "
                        f"| {_md_safe(entry.result)} | {sym_cell} | {reason_cell} |"
                    )
            omitted = len(rec.entries) - len(shown)
            if omitted > 0:
                lines.append("")
                lines.append(
                    f"- *{omitted} more check entries omitted "
                    f"(per-block cap {MAX_REPORT_CHECK_ENTRIES_PER_BLOCK}).*"
                )
        lines.append("")
    return lines


def _crc_computation_lines(
    state: FlowReportState,
    is_included,
    facet_on,
) -> List[str]:
    """Build ``## CRC computation`` bullets when included CRC records exist."""
    active = [
        rec
        for rec in state.crc_records
        if is_included(rec.block_index)
        and (
            facet_on(rec.block_index, BLOCK_CRC, REPORT_FACET_DETAILS)
            or facet_on(rec.block_index, BLOCK_CRC, REPORT_FACET_VERDICTS)
            or facet_on(rec.block_index, BLOCK_CRC, REPORT_FACET_BYTES)
        )
    ]
    if not active:
        return []
    lines = ["## CRC computation", ""]
    for rec in active:
        show_bytes = facet_on(rec.block_index, BLOCK_CRC, REPORT_FACET_BYTES)
        show_verdicts = facet_on(rec.block_index, BLOCK_CRC, REPORT_FACET_VERDICTS)
        shown = list(rec.regions)[:MAX_REPORT_CRC_REGIONS_PER_BLOCK]
        if not shown:
            lines.append(
                f"- **#{rec.block_index + 1} CRC** — {_md_safe(rec.config_ref)} (0 regions)"
            )
            continue
        for region in shown:
            span_txt = (
                ", ".join(f"0x{s:08X}–0x{e:08X}" for s, e in region.spans)
                if region.spans
                else "configured span"
            )
            crc_txt = (
                f" · CRC=0x{region.computed_crc:08X}"
                if show_bytes
                else ""
            )
            verdict_txt = ""
            if show_verdicts:
                verdict = "injected" if region.written else (
                    "matched" if region.matched else "checked"
                )
                verdict_txt = f" · {verdict}"
            absent_txt = (
                f" · absent={region.absent_bytes}B"
                if region.absent_bytes > 0
                else ""
            )
            lines.append(
                f"- **#{rec.block_index + 1} CRC** — {_md_safe(rec.config_ref)} · "
                f"{span_txt} → 0x{region.output_address:08X} "
                f"({region.output_bytes}B){crc_txt}{verdict_txt}{absent_txt}"
            )
        omitted = len(rec.regions) - len(shown)
        if omitted > 0:
            lines.append(
                f"- *{omitted} more CRC regions omitted "
                f"(per-block cap {MAX_REPORT_CRC_REGIONS_PER_BLOCK}).*"
            )
    lines.append("")
    return lines


def _a2b_delta_lines(
    state: FlowReportState,
    is_included,
    facet_on,
) -> List[str]:
    """Build ``## A2B image delta`` bullets when included A2B records exist."""
    active = [
        rec
        for rec in state.a2b_records
        if is_included(rec.block_index)
        and (
            facet_on(rec.block_index, BLOCK_A2B, REPORT_FACET_DETAILS)
            or facet_on(rec.block_index, BLOCK_A2B, REPORT_FACET_BYTES)
        )
    ]
    if not active:
        return []
    lines = ["## A2B image delta", ""]
    for rec in active:
        show_bytes = facet_on(rec.block_index, BLOCK_A2B, REPORT_FACET_BYTES)
        if show_bytes:
            delta = (
                f"changed={rec.changed_runs} runs ({rec.changed_bytes:,}B), "
                f"only_a={rec.only_a_runs} runs ({rec.only_a_bytes:,}B), "
                f"only_b={rec.only_b_runs} runs ({rec.only_b_bytes:,}B)"
            )
        else:
            delta = (
                f"changed={rec.changed_runs} runs, "
                f"only_a={rec.only_a_runs} runs, "
                f"only_b={rec.only_b_runs} runs"
            )
        rpt_clause = (
            f" · artifact: {_md_safe('reports/' + rec.report_name)}"
            if rec.report_name
            else ""
        )
        lines.append(
            f"- **#{rec.block_index + 1} A2B** — "
            f"{_md_safe(rec.image_a_label)} ({_md_safe(rec.image_a_source)}) vs "
            f"{_md_safe(rec.image_b_label)} ({_md_safe(rec.image_b_source)}) — "
            f"{delta}{rpt_clause}"
        )
    lines.append("")
    return lines


def _external_step_lines(
    state: FlowReportState,
    is_included,
    facet_on,
) -> List[str]:
    """Build ``## External step evidence`` bullets when included records exist."""
    active = [
        rec
        for rec in state.external_records
        if is_included(rec.block_index)
        and (
            facet_on(rec.block_index, BLOCK_EXTERNAL_STEP, REPORT_FACET_DETAILS)
            or facet_on(rec.block_index, BLOCK_EXTERNAL_STEP, REPORT_FACET_VERDICTS)
        )
    ]
    if not active:
        return []
    lines = ["## External step evidence", ""]
    for rec in active:
        verdict = "confirmed" if rec.confirmed else "pending confirmation"
        verdict_part = (
            f" [{verdict}]"
            if facet_on(rec.block_index, BLOCK_EXTERNAL_STEP, REPORT_FACET_VERDICTS)
            else ""
        )
        instr_part = (
            f" — {_md_safe(rec.instruction)}"
            if facet_on(rec.block_index, BLOCK_EXTERNAL_STEP, REPORT_FACET_DETAILS)
            and rec.instruction
            else ""
        )
        out_part = (
            f" · session output: {_md_safe(rec.copied_output_name)}"
            if rec.copied_output_name
            else ""
        )
        log_part = f" · log: {_md_safe(rec.log_name)}" if rec.log_name else ""
        lines.append(
            f"- **#{rec.block_index + 1} EXTERNAL_STEP** "
            f"({_md_safe(rec.mode)}){verdict_part}{instr_part}{log_part}{out_part}"
        )
    lines.append("")
    return lines


def _change_attribution_lines(
    state: FlowReportState,
    is_included=None,
    facet_on=None,
) -> List[str]:
    """Build the change-attribution section (batch-95 inc-004b, LLR-143.1)."""
    if is_included is None or facet_on is None:
        is_included, facet_on, _ = _build_facet_oracle(state)
    lines = ["## Change attribution", ""]
    applied = [
        record
        for record in state.change_records
        if record.disposition == DISPOSITION_APPLIED
        and is_included(record.block_index)
    ]
    if not applied:
        lines.extend(["- (no changes applied)", ""])
        return lines

    detailed_records = [
        record
        for record in applied
        if facet_on(record.block_index, BLOCK_PATCH, REPORT_FACET_DETAILS)
    ]
    summarized_blocks: Dict[int, Tuple[str, int]] = {}
    for record in applied:
        if not facet_on(record.block_index, BLOCK_PATCH, REPORT_FACET_DETAILS):
            prev_ref, prev_cnt = summarized_blocks.get(
                record.block_index, (record.change_doc_ref, 0)
            )
            summarized_blocks[record.block_index] = (prev_ref, prev_cnt + 1)

    for blk_idx, (doc_ref, count) in summarized_blocks.items():
        lines.append(
            f"- **#{blk_idx + 1} PATCH** — {_md_safe(doc_ref)}: "
            f"{count} applied change(s) (details hidden by facet configuration)"
        )
    if summarized_blocks and detailed_records:
        lines.append("")

    if detailed_records:
        lines.extend(
            [
                "| Patch | Change document | Address | Length | Before | After "
                "| Symbol | A2L reference |",
                "|---|---|---|---|---|---|---|---|",
            ]
        )
        for record in detailed_records:
            symbol_cell = _md_safe(record.symbol) if record.symbol else "-"
            a2l_cell = _md_safe(record.a2l_ref) if record.a2l_ref else "-"
            if facet_on(record.block_index, BLOCK_PATCH, REPORT_FACET_BYTES):
                before = (
                    " ".join(f"{byte:02X}" for byte in record.before_bytes)
                    if record.before_bytes is not None
                    else "-"
                )
                after = " ".join(f"{byte:02X}" for byte in record.after_bytes)
            else:
                before = "(hidden)"
                after = "(hidden)"
            lines.append(
                f"| #{record.block_index + 1} "
                f"| {_md_safe(record.change_doc_ref)} "
                f"| 0x{record.address_start:08X} "
                f"| {record.address_end - record.address_start} "
                f"| {before} | {after} "
                f"| {symbol_cell} | {a2l_cell} |"
            )
    lines.append("")
    return lines


def compose_flow_report(state: FlowReportState, generated_at: datetime) -> str:
    """Compose the markdown flow-run report — pure and deterministic (LLR-001.1).

    Summary:
        Emit, in order: a header block (flow name, generated timestamp,
        provisional status, block count), the **Pipeline ledger** table (one row
        per reported block), the **Change attribution** section (one row per
        change the flow's patch arms applied — symbol when present, always the
        resolved address; batch-95 inc-004b, LLR-143.1), the **Not applied**
        and **Refusals** sections (batch-99 Inc-8, LLR-156.4 — always present,
        ``- none`` when empty, so a run holding either can never read
        ``CLEAN``), a **Findings** section, the **Image footprint** (``Before
        CRC`` only when a CRC has already run), and **Written files**. Every
        file-derived field passes :func:`_md_safe`; every glyph, label and
        address is enum/int-derived. A whole-document byte budget bounds the
        output so it can never exceed the viewer's size cap (AMD-7).

    Args:
        state (FlowReportState): The run state up to the report block.
        generated_at (datetime): The generation instant (injected — the same
            state and instant always produce byte-identical output).

    Returns:
        str: The markdown document.

    Data Flow:
        - ``state`` → per-section line lists → budget-checked join.
        - Consumed by :func:`write_flow_report`.

    Dependencies:
        Uses:
            - _md_safe / _fmt_ranges / _display_path / _provisional_status
            - report_service._ByteBudget / _line_bytes (reuse, not fork)
        Used by:
            - write_flow_report
    """
    is_included, facet_on, rb = _build_facet_oracle(state)
    budget = _ByteBudget(limit=FLOW_REPORT_MAX_TOTAL_BYTES)
    lines: List[str] = []
    truncated_sections: List[str] = []

    def put(batch: Sequence[str], section: str) -> bool:
        """Append ``batch`` when it fits; record the section when it does not."""
        if not budget.fits(_line_bytes(batch)):
            truncated_sections.append(section)
            return False
        budget.consume(_line_bytes(batch))
        lines.extend(batch)
        return True

    custom_title = rb.title.strip()
    header_title = custom_title if custom_title else state.flow_name
    header_lines = [
        f"# Flow report — {_md_safe(header_title)}",
        "",
    ]
    if custom_title and custom_title != state.flow_name:
        header_lines.append(f"- **Flow:** {_md_safe(state.flow_name)}")
    header_lines.extend(
        [
            f"- **Generated:** {generated_at.strftime(REPORT_BODY_TIMESTAMP_FORMAT)}",
            f"- **Status:** {_provisional_status(state)}",
            f"- **Blocks reported:** {len(state.block_results)} "
            "(up to the report block)",
            "",
        ]
    )
    put(header_lines, "header")

    visible_ledger = [
        br
        for br in state.block_results
        if facet_on(br.index, br.kind, REPORT_FACET_LEDGER)
    ]
    if state.block_results and not visible_ledger:
        ledger = [
            "## Pipeline ledger",
            "",
            "- (all ledger rows excluded by report configuration)",
            "",
        ]
    else:
        ledger = [
            "## Pipeline ledger",
            "",
            "| # | Block | Status | Summary |",
            "|---|-------|--------|---------|",
        ]
        for br in visible_ledger:
            glyph = _STATUS_GLYPH.get(br.status, "·")
            ledger.append(
                f"| {br.index + 1} | {_md_safe(br.kind.upper())} | "
                f"{glyph} {_md_safe(br.status)} | {_md_safe(br.summary)} |"
            )
        ledger.append("")
    put(ledger, "Pipeline ledger")

    src_lines = _source_provenance_lines(state, is_included, facet_on)
    if src_lines:
        put(src_lines, "Source provenance")

    chk_lines = _check_verdict_lines(state, is_included, facet_on)
    if chk_lines:
        put(chk_lines, "Check verdicts")

    put(_change_attribution_lines(state, is_included, facet_on), "Change attribution")

    # batch-99 Inc-8 (LLR-156.4): the not-applied records and the refusals —
    # ALWAYS present, ``- none`` when empty, so a report that holds either
    # can never read ``CLEAN``. Filtered by F2 block exclusions.
    not_applied = [
        record
        for record in state.change_records
        if record.disposition != DISPOSITION_APPLIED
        and is_included(record.block_index)
    ]
    not_applied_lines = ["## Not applied", ""]
    if not not_applied:
        not_applied_lines.append("- none")
    else:
        not_applied_lines.extend(
            [
                "| Patch | Change document | Address | Disposition |",
                "|---|---|---|---|",
            ]
        )
        for record in not_applied:
            not_applied_lines.append(
                f"| #{record.block_index + 1} "
                f"| {_md_safe(record.change_doc_ref)} "
                f"| 0x{record.address_start:08X} "
                f"| {_md_safe(record.disposition)} |"
            )
    not_applied_lines.append("")
    put(not_applied_lines, "Not applied")

    visible_refusals = [
        refusal
        for refusal in state.refusals
        if is_included(refusal.block_index)
    ]
    refusals_lines = ["## Refusals", ""]
    if not visible_refusals:
        refusals_lines.append("- none")
    else:
        refusals_lines.extend(
            [
                "| Patch | Change document | Code | Detail |",
                "|---|---|---|---|",
            ]
        )
        for refusal in visible_refusals:
            refusals_lines.append(
                f"| #{refusal.block_index + 1} "
                f"| {_md_safe(refusal.change_doc_ref)} "
                f"| {_md_safe(refusal.code)} "
                f"| {_md_safe(refusal.message)} |"
            )
    refusals_lines.append("")
    put(refusals_lines, "Refusals")

    crc_lines = _crc_computation_lines(state, is_included, facet_on)
    if crc_lines:
        put(crc_lines, "CRC computation")

    a2b_lines = _a2b_delta_lines(state, is_included, facet_on)
    if a2b_lines:
        put(a2b_lines, "A2B image delta")

    ext_lines = _external_step_lines(state, is_included, facet_on)
    if ext_lines:
        put(ext_lines, "External step evidence")

    findings_lines = ["## Findings", ""]
    any_finding = False
    for br in state.block_results:
        if not facet_on(br.index, br.kind, REPORT_FACET_FINDINGS):
            continue
        label = f"- **[{_md_safe(br.kind.upper())} #{br.index + 1}]**"
        shown = list(br.findings)[:MAX_REPORT_FINDINGS_PER_BLOCK]
        for finding in shown:
            any_finding = True
            severity = getattr(finding, "severity", "warning")
            message = getattr(finding, "message", finding)
            findings_lines.append(
                f"{label} ({_md_safe(severity)}) "
                f"{_md_safe(_redact_absolute_paths(message))}"
            )
        suppressed = len(br.findings) - len(shown)
        if suppressed > 0:
            any_finding = True
            findings_lines.append(
                f"- *{suppressed} more findings omitted (per-block cap "
                f"{MAX_REPORT_FINDINGS_PER_BLOCK}).*"
            )
        for diagnostic in list(br.diagnostics)[:MAX_REPORT_FINDINGS_PER_BLOCK]:
            any_finding = True
            findings_lines.append(
                f"{label} (diagnostic) "
                f"{_md_safe(_redact_absolute_paths(diagnostic))}"
            )
    findings_lines.append("")
    if any_finding:
        put(findings_lines, "Findings")

    footprint = ["## Image footprint", ""]
    if state.pre_crc_ranges:
        footprint.append(f"- **Before CRC:** {_fmt_ranges(state.pre_crc_ranges)}")
    footprint.append(f"- **Final:** {_fmt_ranges(state.image_ranges)}")
    footprint.append("")
    put(footprint, "Image footprint")

    excluded_saved_names = {
        rec.saved_name
        for rec in state.write_records
        if not is_included(rec.block_index)
    } | {
        rec.copied_output_name
        for rec in state.external_records
        if rec.copied_output_name and not is_included(rec.block_index)
    }
    write_meta_by_name = {
        rec.saved_name: rec
        for rec in state.write_records
        if is_included(rec.block_index)
    }
    filtered_paths = [
        path
        for path in state.written_paths
        if Path(path).name not in excluded_saved_names
    ]
    written = ["## Written files", ""]
    if filtered_paths:
        for path in filtered_paths:
            disp = _md_safe(_display_path(path, state.project_dir))
            meta = write_meta_by_name.get(Path(path).name)
            if meta is not None and facet_on(
                meta.block_index, BLOCK_WRITE_OUT, REPORT_FACET_DETAILS
            ):
                ver_txt = "verified" if meta.verified else "read-back mismatch"
                written.append(
                    f"- {disp} ({_md_safe(meta.fmt)}, {meta.range_count} ranges, "
                    f"{meta.total_bytes:,} bytes, {ver_txt})"
                )
            else:
                written.append(f"- {disp}")
    else:
        written.append("- (none)")
    written.append("")
    put(written, "Written files")

    if truncated_sections:
        lines.extend([
            "> **Truncated:** the report exceeded its "
            f"{FLOW_REPORT_MAX_TOTAL_BYTES:,}-byte budget; omitted section(s): "
            f"{', '.join(truncated_sections)}.",
            "",
        ])

    lines.append("---")
    lines.append("*Generated by the s19_app Flow Builder (FB-P1b).*")
    return "\n".join(lines)


def _raw_cell(value: object, limit: int = MAX_REPORT_CELL_CHARS) -> str:
    """Truncate raw text to ``limit`` before single-pass escaping in ``report_style``."""
    if value is None:
        return ""
    text = str(value)
    if len(text) > limit:
        return text[:limit] + _TRUNCATION_MARKER
    return text


def _h(value: object, limit: int = MAX_REPORT_CELL_CHARS) -> str:
    """Truncate, Unicode-scrub, and HTML-escape ``value`` for XSS-safe output."""
    if value is None:
        return ""
    text = str(value)
    if len(text) > limit:
        text = text[:limit] + _TRUNCATION_MARKER
    return escape_html(text, limit=None)


def _flow_status_tone(status_label: str) -> str:
    norm = str(status_label or "").strip().lower()
    if norm in (STATUS_CLEAN.lower(), "ok"):
        return "ok"
    if norm in (STATUS_FAILED.lower(), "error"):
        return "err"
    if norm == STATUS_PAUSED.lower():
        return "info"
    if norm in (STATUS_ISSUES.lower(), "completed-with-issues", "notices"):
        return "warn"
    return "neutral"


def _block_status_tone(status: str) -> str:
    if status == BLOCK_STATUS_OK:
        return "ok"
    if status == BLOCK_STATUS_ERROR:
        return "err"
    if status == BLOCK_STATUS_NOTICES:
        return "warn"
    return "neutral"


def _verdict_pill(result: str) -> str:
    """Render an exact-matched semantic check verdict pill (never substring-matched)."""
    raw = str(result or "").strip()
    norm = raw.lower()
    if norm == "pass":
        return render_pill("PASS", "ok")
    if norm == "fail":
        return render_pill("FAIL", "err")
    if norm == "uncheckable":
        return render_pill("UNCHECKABLE", "warn")
    label = _raw_cell(raw.upper() if raw else "UNKNOWN", limit=32)
    return render_pill(label, "neutral")


def _disposition_pill(disposition: str) -> str:
    norm = str(disposition or "").strip().lower()
    if norm == DISPOSITION_APPLIED:
        return render_pill("applied", "ok")
    if norm == "blocked":
        return render_pill("blocked", "err")
    return render_pill(_raw_cell(disposition or "skipped", limit=32), "warn")


def _bounded_omitted_html(sections: Sequence[str], max_utf8_bytes: int = 180) -> str:
    """Format omitted section labels within a strict escaped UTF-8 byte ceiling."""
    parts: List[str] = []
    used = 0
    dropped = 0
    cap = max(40, max_utf8_bytes - 24)
    for idx, name in enumerate(sections):
        piece = _h(_raw_cell(name, limit=32), limit=32)
        piece_bytes = len(piece.encode("utf-8"))
        sep = 2 if parts else 0
        if parts and used + sep + piece_bytes > cap:
            dropped = len(sections) - idx
            break
        if not parts and piece_bytes > cap:
            piece = _h(str(name)[:16], limit=16)
            piece_bytes = len(piece.encode("utf-8"))
            if piece_bytes > cap:
                piece = "section"
                piece_bytes = len(piece)
        parts.append(piece)
        used += sep + piece_bytes
    joined = ", ".join(parts)
    if dropped > 0:
        return f"{joined} (+{dropped} more)" if joined else f"{dropped} section(s)"
    return joined


def compose_flow_report_html(state: FlowReportState, generated_at: datetime) -> str:
    """Compose a self-contained, XSS-safe, byte-bounded HTML5 flow report (R-FLOW-RPTB.12)."""
    is_included, facet_on, rb = _build_facet_oracle(state)
    status_label = _provisional_status(state)
    custom_title = rb.title.strip()
    raw_title = _raw_cell(custom_title if custom_title else state.flow_name)
    raw_flow = _raw_cell(state.flow_name)
    doc_title = f"Flow report — {raw_title}"
    utc_str = format_report_utc(generated_at)

    active_checks = [rec for rec in state.check_records if is_included(rec.block_index)]
    applied = [
        r
        for r in state.change_records
        if r.disposition == DISPOSITION_APPLIED and is_included(r.block_index)
    ]
    not_applied = [
        r
        for r in state.change_records
        if r.disposition != DISPOSITION_APPLIED and is_included(r.block_index)
    ]
    visible_refusals = [
        ref for ref in state.refusals if is_included(ref.block_index)
    ]
    total_findings_cnt = sum(
        len(br.findings) + len(br.diagnostics)
        for br in state.block_results
        if facet_on(br.index, br.kind, REPORT_FACET_FINDINGS)
    )
    chk_passed = sum(r.passed for r in active_checks)
    chk_failed = sum(r.failed for r in active_checks)
    chk_unc = sum(r.uncheckable for r in active_checks)
    chk_total = chk_passed + chk_failed + chk_unc

    footer_html = render_footer(
        [
            f"Tool version: {__version__}",
            utc_str,
            "Generated by s19_app Flow Builder",
        ]
    )
    shell_overhead = len(
        render_html_document(title=doc_title, body_html="", compact_css=True).encode("utf-8")
    )
    footer_bytes = len(footer_html.encode("utf-8")) + 1
    worst_trunc = render_callout(
        "Truncated",
        f"<p>Output exceeded the {FLOW_REPORT_MAX_TOTAL_BYTES:,}-byte budget. "
        f"Omitted: {'x' * 180}.</p>",
        tone="warn",
    )
    trunc_reserve = len(worst_trunc.encode("utf-8")) + 24
    budget = _ByteBudget(
        limit=max(0, FLOW_REPORT_MAX_TOTAL_BYTES - shell_overhead - footer_bytes - trunc_reserve)
    )
    chunks: List[str] = []
    truncated_sections: List[str] = []

    def put_html(lines_batch: Sequence[str], section: str) -> bool:
        cost = _line_bytes(lines_batch)
        if not budget.fits(cost):
            truncated_sections.append(section)
            return False
        budget.consume(cost)
        chunks.extend(lines_batch)
        return True

    meta_items: List[Tuple[str, str]] = []
    if custom_title and custom_title != state.flow_name:
        meta_items.append(("Flow", raw_flow))
    meta_items.append(("Generated", utc_str))
    meta_items.append(("Blocks", str(len(state.block_results))))

    header_html = render_report_header(
        eyebrow="Flow Execution Report",
        title=raw_title,
        meta_items=meta_items,
        stamp_text=status_label,
        stamp_tone=_flow_status_tone(status_label),
    )
    put_html([header_html], "Header")

    kpi_html = render_kpi_strip(
        [
            KpiCard(
                label="Blocks",
                value=str(len(state.block_results)),
                sub=status_label,
                tone=_flow_status_tone(status_label),
            ),
            KpiCard(
                label="Checks",
                value=f"{chk_passed}/{chk_total}" if chk_total else "0",
                sub=(
                    f"{chk_failed} failed, {chk_unc} uncheckable"
                    if chk_total
                    else "No checks"
                ),
                tone=(
                    "err"
                    if chk_failed
                    else ("warn" if chk_unc else ("ok" if chk_passed else "neutral"))
                ),
            ),
            KpiCard(
                label="Applied",
                value=str(len(applied)),
                sub=(
                    f"{len(not_applied)} not applied"
                    if not_applied
                    else ("All applied" if applied else "No changes")
                ),
                tone="warn" if not_applied else ("ok" if applied else "neutral"),
            ),
            KpiCard(
                label="Findings",
                value=str(total_findings_cnt + len(visible_refusals)),
                sub=(
                    f"{len(visible_refusals)} refusal(s)"
                    if visible_refusals
                    else "No refusals"
                ),
                tone=(
                    "err"
                    if visible_refusals
                    else ("warn" if total_findings_cnt else "ok")
                ),
            ),
        ]
    )
    put_html([kpi_html], "Summary KPIs")

    # 1. Pipeline ledger
    visible_ledger = [
        br
        for br in state.block_results
        if facet_on(br.index, br.kind, REPORT_FACET_LEDGER)
    ]
    ledger_html = ["<h2>Pipeline ledger</h2>"]
    if state.block_results and not visible_ledger:
        ledger_html.append(
            '<p class="muted">Report configuration excludes all ledger rows.</p>'
        )
    elif not visible_ledger:
        ledger_html.append('<p class="muted">No blocks ran.</p>')
    else:
        ledger_html.append(
            '<div class="table-wrap"><table class="data"><thead>'
            "<tr><th>#</th><th>Block</th><th>Status</th><th>Summary</th></tr>"
            "</thead><tbody>"
        )
        for br in visible_ledger:
            glyph = _STATUS_GLYPH.get(br.status, "·")
            pill = render_pill(
                _raw_cell(br.status, limit=32),
                _block_status_tone(br.status),
                glyph=glyph,
            )
            ledger_html.append(
                f"<tr><td>{br.index + 1}</td><td>{_h(br.kind.upper())}</td>"
                f"<td>{pill}</td><td>{_h(br.summary)}</td></tr>"
            )
        ledger_html.append("</tbody></table></div>")
    put_html(ledger_html, "Pipeline ledger")

    # 2. Source provenance
    active_sources = [
        rec
        for rec in state.source_records
        if is_included(rec.block_index)
        and (
            facet_on(rec.block_index, BLOCK_SOURCE, REPORT_FACET_DETAILS)
            or facet_on(rec.block_index, BLOCK_SOURCE, REPORT_FACET_BYTES)
        )
    ]
    if active_sources:
        src_html = ["<h2>Source provenance</h2><ul>"]
        for rec in active_sources:
            a2l_txt = (
                f" &middot; A2L: <code>{_h(rec.a2l_ref)}</code> ({rec.a2l_symbol_count:,} symbols)"
                if rec.a2l_ref
                else ""
            )
            notice_txt = (
                f" &middot; {render_pill(f'{rec.integrity_notice_count} load notice(s)', 'warn')}"
                if rec.integrity_notice_count
                else ""
            )
            funnel_txt = ""
            if rec.funnel_vars and facet_on(rec.block_index, BLOCK_SOURCE, REPORT_FACET_DETAILS):
                pairs = ", ".join(f"{_h(k)}={_h(v)}" for k, v in rec.funnel_vars)
                funnel_txt = f"<div>Funnel: <code>{pairs}</code></div>"
            src_html.append(
                f"<li><strong>#{rec.block_index + 1} SOURCE</strong> &mdash; "
                f"<code>{_h(rec.image_ref)}</code> ({_h(rec.file_type)}, "
                f"{rec.range_count} ranges, {rec.total_bytes:,} bytes)"
                f"{a2l_txt}{notice_txt}{funnel_txt}</li>"
            )
        src_html.append("</ul>")
        put_html(src_html, "Source provenance")

    # 3. Check verdicts
    if active_checks:
        a2l_index: Optional[A2lLookupIndex] = (
            build_a2l_lookup_index(state.a2l_data)
            if isinstance(state.a2l_data, dict)
            else None
        )
        chk_html = ["<h2>Check verdicts</h2>"]
        for rec in active_checks:
            blocked_html = (
                f" &middot; {render_pill('blocked', 'warn')} {_h(rec.run_blocked_reason)}"
                if rec.run_blocked_reason
                else ""
            )
            chk_html.append(
                f"<p><strong>#{rec.block_index + 1} CHECK</strong> &mdash; "
                f"<code>{_h(rec.check_doc_ref)}</code> (gating: {_h(rec.gating)}) &mdash; "
                f"passed={rec.passed} failed={rec.failed} uncheckable={rec.uncheckable}"
                f"{blocked_html}</p>"
            )
            show_table = (
                facet_on(rec.block_index, BLOCK_CHECK, REPORT_FACET_VERDICTS)
                or facet_on(rec.block_index, BLOCK_CHECK, REPORT_FACET_DETAILS)
            )
            if show_table and rec.entries:
                show_bytes = facet_on(rec.block_index, BLOCK_CHECK, REPORT_FACET_BYTES)
                enrich_a2l = show_bytes and a2l_index is not None
                shown = list(rec.entries)[:MAX_REPORT_CHECK_ENTRIES_PER_BLOCK]
                if enrich_a2l:
                    preload_definitions(
                        a2l_index,
                        [e.linkage_symbol for e in shown if e.linkage_symbol],
                    )
                    chk_html.append(
                        '<div class="table-wrap"><table class="data"><thead>'
                        "<tr><th>Check</th><th>Document</th><th>Address</th>"
                        "<th>Length</th><th>Expected</th><th>Actual</th><th>Verdict</th>"
                        "<th>Symbol</th><th>A2L</th><th>Reason</th></tr></thead><tbody>"
                    )
                elif show_bytes:
                    chk_html.append(
                        '<div class="table-wrap"><table class="data"><thead>'
                        "<tr><th>Check</th><th>Document</th><th>Address</th>"
                        "<th>Length</th><th>Expected</th><th>Actual</th><th>Verdict</th>"
                        "<th>Symbol</th><th>Reason</th></tr></thead><tbody>"
                    )
                else:
                    chk_html.append(
                        '<div class="table-wrap"><table class="data"><thead>'
                        "<tr><th>Check</th><th>Document</th><th>Address</th>"
                        "<th>Length</th><th>Verdict</th><th>Symbol</th><th>Reason</th></tr>"
                        "</thead><tbody>"
                    )
                for entry in shown:
                    sym = _h(entry.linkage_symbol) if entry.linkage_symbol else "-"
                    rsn_raw = entry.reason_code or entry.reason
                    rsn = _h(rsn_raw) if rsn_raw else "-"
                    length = entry.address_end - entry.address_start
                    v_pill = _verdict_pill(entry.result)
                    if enrich_a2l:
                        meta, definition = resolve_a2l_meta(
                            a2l_index,
                            symbol=entry.linkage_symbol or None,
                            address=entry.address_start,
                            length=max(1, length),
                        )
                        if entry.linkage_symbol:
                            sym = _h(_normalise(entry.linkage_symbol))
                        elif meta is not None:
                            sym = _h(_normalise(meta.symbol))
                        exp_html = _h(
                            _normalise(
                                _format_flow_multibase_value(
                                    entry.expected_bytes,
                                    definition,
                                    state.a2l_data,
                                    entry.address_start,
                                )
                            )
                        )
                        act_html = _h(
                            _normalise(
                                _format_flow_multibase_value(
                                    entry.actual_bytes,
                                    definition,
                                    state.a2l_data,
                                    entry.address_start,
                                )
                            )
                        )
                        a2l_html = _h(_normalise(_format_flow_a2l_summary(meta)))
                        chk_html.append(
                            f"<tr><td>#{rec.block_index + 1}</td><td>{_h(rec.check_doc_ref)}</td>"
                            f'<td class="mono">0x{entry.address_start:08X}</td><td>{length}</td>'
                            f'<td class="mono">{exp_html}</td>'
                            f'<td class="mono">{act_html}</td>'
                            f"<td>{v_pill}</td><td>{sym}</td>"
                            f"<td>{a2l_html}</td><td>{rsn}</td></tr>"
                        )
                    elif show_bytes:
                        chk_html.append(
                            f"<tr><td>#{rec.block_index + 1}</td><td>{_h(rec.check_doc_ref)}</td>"
                            f'<td class="mono">0x{entry.address_start:08X}</td><td>{length}</td>'
                            f'<td class="mono">{_h(_fmt_hex_bytes(entry.expected_bytes))}</td>'
                            f'<td class="mono">{_h(_fmt_hex_bytes(entry.actual_bytes))}</td>'
                            f"<td>{v_pill}</td><td>{sym}</td><td>{rsn}</td></tr>"
                        )
                    else:
                        chk_html.append(
                            f"<tr><td>#{rec.block_index + 1}</td><td>{_h(rec.check_doc_ref)}</td>"
                            f'<td class="mono">0x{entry.address_start:08X}</td><td>{length}</td>'
                            f"<td>{v_pill}</td><td>{sym}</td><td>{rsn}</td></tr>"
                        )
                chk_html.append("</tbody></table></div>")
                omitted = len(rec.entries) - len(shown)
                if omitted > 0:
                    chk_html.append(
                        f'<p class="muted">{omitted} more check entries omitted '
                        f"(per-block cap {MAX_REPORT_CHECK_ENTRIES_PER_BLOCK}).</p>"
                    )
        put_html(chk_html, "Check verdicts")

    # 4. Change attribution
    chg_html = ["<h2>Change attribution</h2>"]
    if not applied:
        chg_html.append('<p class="muted">No changes applied.</p>')
    else:
        detailed_records = [
            rec for rec in applied if facet_on(rec.block_index, BLOCK_PATCH, REPORT_FACET_DETAILS)
        ]
        summarized_blocks: Dict[int, Tuple[str, int]] = {}
        for rec in applied:
            if not facet_on(rec.block_index, BLOCK_PATCH, REPORT_FACET_DETAILS):
                prev_ref, prev_cnt = summarized_blocks.get(
                    rec.block_index, (rec.change_doc_ref, 0)
                )
                summarized_blocks[rec.block_index] = (prev_ref, prev_cnt + 1)
        if summarized_blocks:
            chg_html.append("<ul>")
            for blk_idx, (doc_ref, count) in summarized_blocks.items():
                chg_html.append(
                    f"<li><strong>#{blk_idx + 1} PATCH</strong> &mdash; "
                    f"<code>{_h(doc_ref)}</code>: {count} applied change(s) "
                    "(details hidden by facet configuration)</li>"
                )
            chg_html.append("</ul>")
        if detailed_records:
            chg_html.append(
                '<div class="table-wrap"><table class="data"><thead>'
                "<tr><th>Patch</th><th>Document</th><th>Address</th>"
                "<th>Length</th><th>Before</th><th>After</th><th>Symbol</th><th>A2L</th></tr>"
                "</thead><tbody>"
            )
            for rec in detailed_records:
                show_b = facet_on(rec.block_index, BLOCK_PATCH, REPORT_FACET_BYTES)
                before = _fmt_hex_bytes(rec.before_bytes) if show_b else "(hidden)"
                after = _fmt_hex_bytes(rec.after_bytes) if show_b else "(hidden)"
                chg_html.append(
                    f"<tr><td>#{rec.block_index + 1}</td><td>{_h(rec.change_doc_ref)}</td>"
                    f'<td class="mono">0x{rec.address_start:08X}</td>'
                    f"<td>{rec.address_end - rec.address_start}</td>"
                    f'<td class="mono">{_h(before)}</td><td class="mono">{_h(after)}</td>'
                    f"<td>{_h(rec.symbol) if rec.symbol else '-'}</td>"
                    f"<td>{_h(rec.a2l_ref) if rec.a2l_ref else '-'}</td></tr>"
                )
            chg_html.append("</tbody></table></div>")
    put_html(chg_html, "Change attribution")

    # 4b. Not applied (always present — Bug #1 parity)
    na_html = ["<h2>Not applied</h2>"]
    if not not_applied:
        na_html.append('<p class="muted">none</p>')
    else:
        na_html.append(
            render_callout(
                "Not applied entries",
                f"<p>{len(not_applied)} patch entry(s) did not apply.</p>",
                tone="warn",
            )
        )
        na_html.append(
            '<div class="table-wrap"><table class="data"><thead>'
            "<tr><th>Patch</th><th>Change document</th><th>Address</th><th>Disposition</th></tr>"
            "</thead><tbody>"
        )
        for rec in not_applied:
            na_html.append(
                f"<tr><td>#{rec.block_index + 1}</td><td><code>{_h(rec.change_doc_ref)}</code></td>"
                f'<td class="mono">0x{rec.address_start:08X}</td>'
                f"<td>{_disposition_pill(rec.disposition)}</td></tr>"
            )
        na_html.append("</tbody></table></div>")
    put_html(na_html, "Not applied")

    # 4c. Refusals (always present — Bug #1 parity)
    ref_html = ["<h2>Refusals</h2>"]
    if not visible_refusals:
        ref_html.append('<p class="muted">none</p>')
    else:
        ref_html.append(
            render_callout(
                "Patch refusals",
                f"<p>{len(visible_refusals)} refusal(s) blocked changes.</p>",
                tone="err",
            )
        )
        ref_html.append(
            '<div class="table-wrap"><table class="data"><thead>'
            "<tr><th>Patch</th><th>Change document</th><th>Code</th><th>Detail</th></tr>"
            "</thead><tbody>"
        )
        for ref in visible_refusals:
            ref_html.append(
                f"<tr><td>#{ref.block_index + 1}</td><td><code>{_h(ref.change_doc_ref)}</code></td>"
                f"<td>{render_pill(_raw_cell(ref.code, limit=64), 'err')}</td>"
                f"<td>{_h(_redact_absolute_paths(ref.message))}</td></tr>"
            )
        ref_html.append("</tbody></table></div>")
    put_html(ref_html, "Refusals")

    # 5. CRC, A2B & External Step
    active_crcs = [
        rec
        for rec in state.crc_records
        if is_included(rec.block_index)
        and (
            facet_on(rec.block_index, BLOCK_CRC, REPORT_FACET_DETAILS)
            or facet_on(rec.block_index, BLOCK_CRC, REPORT_FACET_VERDICTS)
            or facet_on(rec.block_index, BLOCK_CRC, REPORT_FACET_BYTES)
        )
    ]
    if active_crcs:
        crc_html = ["<h2>CRC computation</h2><ul>"]
        for rec in active_crcs:
            show_b = facet_on(rec.block_index, BLOCK_CRC, REPORT_FACET_BYTES)
            show_v = facet_on(rec.block_index, BLOCK_CRC, REPORT_FACET_VERDICTS)
            shown_regs = list(rec.regions)[:MAX_REPORT_CRC_REGIONS_PER_BLOCK]
            if not shown_regs:
                crc_html.append(
                    f"<li><strong>#{rec.block_index + 1} CRC</strong> &mdash; "
                    f"<code>{_h(rec.config_ref)}</code> (0 regions)</li>"
                )
                continue
            for reg in shown_regs:
                span_txt = (
                    ", ".join(f"0x{s:08X}&ndash;0x{e:08X}" for s, e in reg.spans)
                    if reg.spans
                    else "configured span"
                )
                crc_val = f" &middot; CRC=<code>0x{reg.computed_crc:08X}</code>" if show_b else ""
                verdict_txt = ""
                if show_v:
                    verdict = "injected" if reg.written else ("matched" if reg.matched else "checked")
                    verdict_txt = f" &middot; {render_pill(verdict, 'ok' if (reg.written or reg.matched) else 'info')}"
                absent_txt = (
                    f" &middot; absent={reg.absent_bytes}B"
                    if reg.absent_bytes > 0
                    else ""
                )
                crc_html.append(
                    f"<li><strong>#{rec.block_index + 1} CRC</strong> &mdash; "
                    f"<code>{_h(rec.config_ref)}</code> &middot; {span_txt} &rarr; "
                    f"<code>0x{reg.output_address:08X}</code> ({reg.output_bytes}B)"
                    f"{crc_val}{verdict_txt}{absent_txt}</li>"
                )
            omitted_regs = len(rec.regions) - len(shown_regs)
            if omitted_regs > 0:
                crc_html.append(
                    f'<li class="muted">{omitted_regs} more CRC regions omitted '
                    f"(per-block cap {MAX_REPORT_CRC_REGIONS_PER_BLOCK}).</li>"
                )
        crc_html.append("</ul>")
        put_html(crc_html, "CRC computation")

    active_a2b = [
        rec
        for rec in state.a2b_records
        if is_included(rec.block_index)
        and (
            facet_on(rec.block_index, BLOCK_A2B, REPORT_FACET_DETAILS)
            or facet_on(rec.block_index, BLOCK_A2B, REPORT_FACET_BYTES)
        )
    ]
    if active_a2b:
        a2b_html = ["<h2>A2B image delta</h2><ul>"]
        for rec in active_a2b:
            show_b = facet_on(rec.block_index, BLOCK_A2B, REPORT_FACET_BYTES)
            if show_b:
                delta = (
                    f"changed={rec.changed_runs} runs ({rec.changed_bytes:,}B), "
                    f"only_a={rec.only_a_runs} runs ({rec.only_a_bytes:,}B), "
                    f"only_b={rec.only_b_runs} runs ({rec.only_b_bytes:,}B)"
                )
            else:
                delta = (
                    f"changed={rec.changed_runs} runs, "
                    f"only_a={rec.only_a_runs} runs, "
                    f"only_b={rec.only_b_runs} runs"
                )
            rpt_clause = (
                f" &middot; artifact: <code>reports/{_h(rec.report_name)}</code>"
                if rec.report_name
                else ""
            )
            a2b_html.append(
                f"<li><strong>#{rec.block_index + 1} A2B</strong> &mdash; "
                f"{_h(rec.image_a_label)} ({_h(rec.image_a_source)}) vs "
                f"{_h(rec.image_b_label)} ({_h(rec.image_b_source)}) &mdash; "
                f"{delta}{rpt_clause}</li>"
            )
        a2b_html.append("</ul>")
        put_html(a2b_html, "A2B image delta")

    active_ext = [
        rec
        for rec in state.external_records
        if is_included(rec.block_index)
        and (
            facet_on(rec.block_index, BLOCK_EXTERNAL_STEP, REPORT_FACET_DETAILS)
            or facet_on(rec.block_index, BLOCK_EXTERNAL_STEP, REPORT_FACET_VERDICTS)
        )
    ]
    if active_ext:
        ext_html = ["<h2>External step evidence</h2><ul>"]
        for rec in active_ext:
            verdict_part = ""
            if facet_on(rec.block_index, BLOCK_EXTERNAL_STEP, REPORT_FACET_VERDICTS):
                v_txt = "confirmed" if rec.confirmed else "pending confirmation"
                verdict_part = f" {render_pill(v_txt, 'ok' if rec.confirmed else 'warn')}"
            instr_part = (
                f" &mdash; {_h(rec.instruction)}"
                if facet_on(rec.block_index, BLOCK_EXTERNAL_STEP, REPORT_FACET_DETAILS)
                and rec.instruction
                else ""
            )
            log_part = (
                f" &middot; log: <code>{_h(rec.log_name)}</code>"
                if rec.log_name
                else ""
            )
            out_part = (
                f" &middot; session output: <code>{_h(rec.copied_output_name)}</code>"
                if rec.copied_output_name
                else ""
            )
            ext_html.append(
                f"<li><strong>#{rec.block_index + 1} EXTERNAL_STEP</strong> "
                f"({_h(rec.mode)}){verdict_part}{instr_part}{log_part}{out_part}</li>"
            )
        ext_html.append("</ul>")
        put_html(ext_html, "External step evidence")

    # 6. Findings & Diagnostics
    f_items: List[str] = []
    for br in state.block_results:
        if not facet_on(br.index, br.kind, REPORT_FACET_FINDINGS):
            continue
        prefix = f"<strong>[{_h(br.kind.upper())} #{br.index + 1}]</strong>"
        shown_f = list(br.findings)[:MAX_REPORT_FINDINGS_PER_BLOCK]
        for finding in shown_f:
            sev = _h(getattr(finding, "severity", "warning"))
            msg = _h(_redact_absolute_paths(getattr(finding, "message", finding)))
            f_items.append(f"<li>{prefix} ({sev}) {msg}</li>")
        suppressed = len(br.findings) - len(shown_f)
        if suppressed > 0:
            f_items.append(
                f'<li class="muted">{suppressed} more findings omitted '
                f"(per-block cap {MAX_REPORT_FINDINGS_PER_BLOCK}).</li>"
            )
        for diag in list(br.diagnostics)[:MAX_REPORT_FINDINGS_PER_BLOCK]:
            f_items.append(
                f"<li>{prefix} (diagnostic) {_h(_redact_absolute_paths(diag))}</li>"
            )
    if f_items:
        put_html(["<h2>Findings</h2><ul>", *f_items, "</ul>"], "Findings")

    # 7. Footprint & Written files (Bug #1 parity)
    fp_html = ["<h2>Image footprint</h2><ul>"]
    if state.pre_crc_ranges:
        fp_html.append(
            f"<li><strong>Before CRC:</strong> <span class=\"mono\">{_h(_fmt_ranges(state.pre_crc_ranges))}</span></li>"
        )
    fp_html.append(
        f"<li><strong>Final:</strong> <span class=\"mono\">{_h(_fmt_ranges(state.image_ranges))}</span></li></ul>"
    )
    put_html(fp_html, "Image footprint")

    excluded_saved = {
        rec.saved_name
        for rec in state.write_records
        if not is_included(rec.block_index)
    } | {
        rec.copied_output_name
        for rec in state.external_records
        if rec.copied_output_name and not is_included(rec.block_index)
    }
    write_meta_by_name = {
        rec.saved_name: rec
        for rec in state.write_records
        if is_included(rec.block_index)
    }
    filtered_paths = [
        p for p in state.written_paths if Path(p).name not in excluded_saved
    ]
    wr_html = ["<h2>Written files</h2><ul>"]
    if filtered_paths:
        for p in filtered_paths:
            disp = _h(_display_path(p, state.project_dir))
            meta = write_meta_by_name.get(Path(p).name)
            if meta is not None and facet_on(
                meta.block_index, BLOCK_WRITE_OUT, REPORT_FACET_DETAILS
            ):
                ver_pill = (
                    render_pill("verified", "ok")
                    if meta.verified
                    else render_pill("read-back mismatch", "err")
                )
                wr_html.append(
                    f"<li><code>{disp}</code> ({_h(meta.fmt)}, {meta.range_count} ranges, "
                    f"{meta.total_bytes:,} bytes, {ver_pill})</li>"
                )
            else:
                wr_html.append(f"<li><code>{disp}</code></li>")
    else:
        wr_html.append('<li class="muted">none</li>')
    wr_html.append("</ul>")
    put_html(wr_html, "Written files")

    if truncated_sections:
        omitted_txt = _bounded_omitted_html(truncated_sections, max_utf8_bytes=180)
        chunks.append(
            render_callout(
                "Truncated",
                f"<p>Output exceeded the {FLOW_REPORT_MAX_TOTAL_BYTES:,}-byte budget. "
                f"Omitted: {omitted_txt}.</p>",
                tone="warn",
            )
        )

    chunks.append(footer_html)
    return render_html_document(
        title=doc_title,
        body_html="\n".join(chunks),
        compact_css=True,
    )


def _flow_report_filename(dest_dir: Path, timestamp: datetime, ext: str = ".md") -> str:
    """Pick a collision-free ``<ts>-report<ext>`` filename without overwriting."""
    if ext == ".md":
        return _report_filename(dest_dir, timestamp)
    base = timestamp.strftime(REPORT_TIMESTAMP_FORMAT)
    candidate = f"{base}-report{ext}"
    if not (dest_dir / candidate).exists():
        return candidate
    for counter in range(1, 100):
        candidate = f"{base}-{counter:02d}-report{ext}"
        if not (dest_dir / candidate).exists():
            return candidate
    raise FileExistsError(
        f"100 flow reports ({ext}) already exist for second {base} - refusing "
        "to overwrite an existing report"
    )


def write_flow_report_outputs(
    state: FlowReportState,
    project_dir: Path,
    now_fn=None,
) -> Tuple[Path, ...]:
    """Compose and write ``md``, ``html``, or ``both`` under ``<project>/reports/`` (R-FLOW-RPTB.13)."""
    clock = now_fn if now_fn is not None else _default_now
    generated_at = clock()
    reports_dir = Path(project_dir) / REPORTS_DIR_NAME
    reports_dir.mkdir(parents=True, exist_ok=True)
    fmt = state.report_block.report_format if state.report_block is not None else REPORT_FMT_MD

    written: List[Path] = []
    if fmt in (REPORT_FMT_MD, REPORT_FMT_BOTH):
        md_target = reports_dir / _flow_report_filename(reports_dir, generated_at, ".md")
        md_target.write_bytes(document_bytes(compose_flow_report(state, generated_at)))
        written.append(md_target)
    if fmt in (REPORT_FMT_HTML, REPORT_FMT_BOTH):
        html_target = reports_dir / _flow_report_filename(reports_dir, generated_at, ".html")
        html_target.write_bytes(document_bytes(compose_flow_report_html(state, generated_at)))
        written.append(html_target)
    return tuple(written)


def write_flow_report(
    state: FlowReportState,
    project_dir: Path,
    now_fn=None,
) -> Path:
    """Compose and write the primary flow report under ``<project>/reports/`` (LLR-002.1)."""
    paths = write_flow_report_outputs(state, project_dir, now_fn=now_fn)
    return paths[0]
