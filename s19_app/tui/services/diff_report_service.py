"""
Diff-report generator (Markdown + self-contained HTML) — s19_app batch-09,
increment I3 (HLR-004).

Headless service producing a COMPLETE diff report for a finished image
comparison in two output formats:

- :func:`generate_diff_report` writes one **Markdown** diff report.
- :func:`generate_diff_report_html` writes one **self-contained HTML** diff
  report (inline CSS only, every embedded value ``html.escape``-d, no
  ``<script>`` / external resource / CDN / network).

Both consume the §6.2 C-9 :class:`ComparisonResult` produced by
``compare_service`` (increment I2) plus the two memory maps the engine diffed.
Each report contains, in order (LLR-004.3 / LLR-004.7): a header (both image
identities and source kinds, the artifact-usage notes, the generation UTC
instant, the tool version), a statistics table (per-classification run/byte
counts), a run table (start, end, length, classification, best-effort symbol
annotation — LLR-004.4), and per-run bounded hex windows of image A and image B
rendered through the plain-string ``hexview.render_hex_view``. batch-95 inc-004b
(LLR-143.2) adds an OPTIONAL trailing flow-change attribution section — when the
caller passes the record of the flow run that produced image B, every flow
change is referenced (runs attributed to their producing entries by
address-range intersection; no-diff entries and named refusals listed as such).
In the Markdown
report each ``changed`` run additionally renders as a fenced ```diff block with
image A's bytes as ``-`` lines and image B's bytes as ``+`` lines; the HTML
report colours the three run kinds with inline CSS.

**Completeness (G-9, I3 gate, BINDING):** the WRITTEN files are COMPLETE —
every run present, no per-report run cap, no ``REPORT_MAX_TOTAL_BYTES`` byte
truncation, and no ``TRUNCATED`` marker anywhere. The batch-07 display caps
(``REPORT_MAX_TOTAL_BYTES``, the per-report run-dump cap) bound only the TUI
DISPLAY render path (relocated to increment I4 / LLR-005.2); they never bound
these files.

This module **reuses** the batch-07 report conventions as a PATTERN (D-5): it
imports ``REPORTS_DIR_NAME`` / ``REPORT_TIMESTAMP_FORMAT`` /
``REPORT_CONTEXT_BYTES_DEFAULT`` and ``compute_hexdump_windows`` from
``report_service`` and the plain ``render_hex_view`` from ``hexview``, but it
does **not** edit ``report_service`` at all. In particular it owns its own
filename schemes — :data:`DIFF_REPORT_FILENAME_REGEX` /
:data:`DIFF_REPORT_HTML_FILENAME_REGEX` + :func:`list_diff_reports`
(LLR-004.2 / LLR-004.7, G-4) — leaving the shared ``REPORT_FILENAME_REGEX`` and
``list_project_reports`` byte-for-byte untouched.

Destination resolution (LLR-004.6, G-5 + G-8 + M-4, security) — shared by both
formats:

- While a project is active the report is written into
  ``<project_dir>/reports/`` inside the gitignored ``.s19tool/`` tree
  (LLR-004.1, unchanged).
- While no project is active the destination is ALWAYS an operator-supplied
  directory — there is **no** implicit ``Downloads`` (or other) default. The
  supplied path is normalized via ``Path(operator_input).expanduser()
  .resolve()`` (which collapses ``..`` segments and resolves symbolic
  components — escape-prevention is normalize-then-confirm, not a textual
  scan; a relative path resolves against the app cwd) and the resolved path
  is required to be an existing directory (``dest.is_dir()``). An empty,
  invalid, or non-existent-directory path is REFUSED: no file is written and
  a diagnostic naming the rejected input is returned, raising no exception.
  ``sanitize_project_name`` is deliberately NOT used — it is a single-token
  name cleaner, structurally incapable of validating a directory path (M-4).

Both branches and both formats apply the SAME no-silent-overwrite collision
discipline in the resolved directory (LLR-004.1 / M-5): a zero-padded ``-NN``
counter, ``FileExistsError`` after 99, never an overwrite. The filename is
generated wholly by this module from the UTC timestamp — no operator-supplied
string forms any component of the filename.

Confidentiality (F-S-07, LLR-004.5): diff reports carry raw memory bytes.
This module performs NO logging at all — so report body content can never
reach the rotating log — and its tests use synthetic in-memory fixtures /
public example data exclusively.
"""

from __future__ import annotations

import html
import math
import os
import re
import secrets
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Dict, List, Optional, Sequence, Tuple

from ...compare import (
    DIFF_KIND_DOMAIN,
    KIND_CHANGED,
    KIND_ONLY_A,
    KIND_ONLY_B,
    ComparisonResult,
    DiffRun,
)

if TYPE_CHECKING:  # pragma: no cover - typing-only, keeps runtime imports flat
    from ..changes.model import ChangeSummaryEntry
    from .report_filter import ReportFilterMatcher
from ...range_index import address_in_sorted_ranges, build_sorted_range_index
from ...version import __version__
from ..a2l_definition import Decoded, Definition, decode_definition
from ..changes.display import format_memory_value
from ..changes.model import DISPOSITION_APPLIED
from ..changes.model import ChangeDocument
from .check_report_service import (
    A2lLookupIndex,
    A2lMeta,
    MultiBaseDecoded,
    _elem_size,
    build_a2l_lookup_index,
    decode_bytes_multi_base,
    preload_definitions,
    resolve_a2l_meta,
)
from .flow_model import FlowChangeRecord, FlowRefusal, FlowRunResult
from ...render.hexview import HEX_WIDTH
from .markdown_safety import _normalise, md_code, md_safe
from .report_service import (
    REPORT_CELL_CHARS,
    REPORT_CONTEXT_BYTES_DEFAULT,
    REPORT_TIMESTAMP_FORMAT,
    REPORTS_DIR_NAME,
    compute_hexdump_windows,
)
from .report_style import (
    BarSegment,
    KpiCard,
    escape_html,
    format_report_utc,
    render_callout,
    render_footer,
    render_html_document,
    render_kpi_strip,
    render_pill,
    render_report_header,
    render_stacked_bar_svg,
    render_toc,
)

#: Self-contained Markdown diff-report filename regex (LLR-004.2, G-4). Owned
#: HERE so the shared ``report_service.REPORT_FILENAME_REGEX`` is never edited;
#: it matches exactly the LLR-004.1
#: ``<UTC %Y%m%dT%H%M%SZ>(-NN)?-diff-report.md`` scheme.
DIFF_REPORT_FILENAME_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(-\d{2})?-diff-report\.md$"
)

#: Self-contained HTML diff-report filename regex (LLR-004.7, G-4). Sibling of
#: :data:`DIFF_REPORT_FILENAME_REGEX` for the
#: ``<UTC %Y%m%dT%H%M%SZ>(-NN)?-diff-report.html`` scheme; the shared
#: ``report_service.REPORT_FILENAME_REGEX`` is NOT edited.
DIFF_REPORT_HTML_FILENAME_REGEX = re.compile(
    r"^\d{8}T\d{6}Z(-\d{2})?-diff-report\.html$"
)

#: Semantic pill tones distinguishing the three run kinds in the HTML export.
_HTML_KIND_TONE = {
    KIND_CHANGED: "warn",
    KIND_ONLY_A: "err",
    KIND_ONLY_B: "info",
    "only in A": "err",
    "only in B": "info",
}

_PHYS_SCALAR_RE = re.compile(
    r"^\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)(?:\s+\S.*)?$"
)
_DEC_SCALAR_RE = re.compile(
    r"^\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)\s*$"
)

#: Injectable UTC clock type (the ``report_service`` ``now_fn`` / B-4 pattern).
NowFn = Callable[[], datetime]


def _default_now() -> datetime:
    """
    Summary:
        Return the current UTC time — the default ``now_fn`` clock (mirrors
        ``report_service._default_now``).

    Returns:
        datetime: Timezone-aware ``datetime.now(timezone.utc)``.

    Dependencies:
        Used by:
            - generate_diff_report
            - generate_diff_report_html
    """
    return datetime.now(timezone.utc)


@dataclass(slots=True)
class DiffReportResult:
    """
    Summary:
        Outcome of one diff-report generation request — the written path on
        success, or a diagnostic-bearing refusal when the no-project
        destination failed validation (LLR-004.6). Generation never raises for
        a bad destination; it returns this object.

    Args:
        path (Optional[Path]): The written report file when ``written`` is
            ``True``; ``None`` on refusal.
        written (bool): ``True`` when exactly one file was written.
        diagnostics (List[str]): Human-readable reasons; non-empty only on
            refusal, naming the rejected input (LLR-004.6).

    Returns:
        None: Dataclass container.

    Data Flow:
        - Built by :func:`generate_diff_report` / :func:`generate_diff_report_html`;
          consumed by the TUI report trigger (increment I4, LLR-005.4) and the
          tests.

    Dependencies:
        Used by:
            - generate_diff_report
            - generate_diff_report_html
            - s19_app.tui.app.S19TuiApp (increment I4)
    """

    path: Optional[Path] = None
    written: bool = False
    diagnostics: List[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class BeforeAfterProvenance:
    """
    Summary:
        The before/after provenance block for a save-back report (LLR-038.1,
        batch-24) — the identities the report header names so the written file
        proves WHICH original image was compared against WHICH saved patched
        image, when the change document was applied, and where that document
        came from.

    Args:
        original_path (Path): The ORIGINAL loaded image on disk
            (``LoadedFile.path``) — the report's "before" side.
        saved_path (Path): The SAVED patched image — the actual post-dedup
            written path (``ChangeSummary.saved_path``), the "after" side.
        applied_at_utc (str): ISO-8601 UTC apply instant
            (``ChangeSummary.timestamp_utc``).
        change_doc_path (Optional[Path]): The change document the applied
            entries came from (``ChangeSummary.source_path``); ``None`` for a
            programmatically composed document.

    Returns:
        None: Frozen dataclass container.

    Data Flow:
        - Built by the before/after composer (LLR-038.2, increment I4) from
          ``LoadedFile`` + ``ChangeService.last_summary``; consumed by
          :func:`generate_diff_report` / :func:`generate_diff_report_html`
          which render it into the written header section.

    Dependencies:
        Used by:
            - generate_diff_report
            - generate_diff_report_html
            - s19_app.tui.services.before_after_service (increment I4)
    """

    original_path: Path
    saved_path: Path
    applied_at_utc: str
    change_doc_path: Optional[Path] = None


def _strip_ctl(value: object) -> str:
    """
    Summary:
        Return the visible text of one parsed-artifact value (R-CMP-004.15,
        R-BEFORE-AFTER-REPORT-001.21): tab, CR and LF each become one space and
        every character of Unicode category Cc, Cf, Cs, Zl or Zp becomes
        U+FFFD. Shared by the Markdown cell pipeline and the HTML helpers so a
        control-bearing symbol renders identically in BOTH written formats;
        ``_esc`` escapes markup but does not replace. The private
        ``markdown_safety._normalise`` is imported on purpose (one definition of
        the dropped categories, pinned by ``tests/test_report_markup_safety.py``).
        No public alias exists because adding one would have been a fifth
        source file in batch-101 Inc 7 (the increment cap).

    Args:
        value (object): The raw value (symbol, path, entry field); rendered
            via ``str()``.

    Returns:
        str: The visible text.

    Dependencies:
        Uses:
            - markdown_safety._normalise
        Used by:
            - _md_cell
            - _html_header
            - _html_run_rows
            - _html_provenance
            - _html_linkage
    """
    return _normalise(str(value))


def _md_text(value: object, limit: int = REPORT_CELL_CHARS) -> str:
    """
    Summary:
        Write one label field (or refusal message, ``limit=500``) as S12
        report-safe text: visible-text steps, cut at ``limit``, escaped
        (R-CMP-004.9.1). The caller passes the RAW value (I-3).

    Args:
        value (object): The raw label, symbol, document reference or message.
        limit (int): Field limit (512 default; 500 for a refusal message).

    Returns:
        str: Markdown-inert text.

    Dependencies:
        Uses:
            - markdown_safety.md_safe
    """
    return md_safe(value, limit=limit)


def _md_path(value: object) -> str:
    """
    Summary:
        Write one path field as S12 path text (R-CMP-004.9.2): visible-text
        steps, a backtick becomes U+FFFD, nothing escaped or cut. The caller
        writes the two surrounding backticks.

    Args:
        value (object): The raw path.

    Returns:
        str: Text safe inside a code span.

    Dependencies:
        Uses:
            - markdown_safety.md_code
    """
    return md_code(value)


def _write_report(target: Path, text: str) -> None:
    """
    Summary:
        Write a report file whole or not at all (R-CMP-005.16): the text goes to
        ``<target>.<16 random hex>.part`` (exclusive create, UTF-8) and
        ``os.replace`` moves it onto ``target``. The staging name is
        unpredictable, so a link planted at a guessable name is never
        followed (Windows exclusive create follows a dangling link; E5 C-1).
        On any exception after the exclusive open succeeded the ``.part``
        file is removed and the error re-raised. A ``.part`` file this run did
        not create is never touched.

    Args:
        target (Path): Final report path.
        text (str): The whole report text.

    Returns:
        None

    Raises:
        OSError: Any write or rename failure.

    Dependencies:
        Used by:
            - generate_diff_report
            - generate_diff_report_html
    """
    part = target.with_name(f"{target.name}.{secrets.token_hex(8)}.part")
    handle = open(part, "x", encoding="utf-8")
    try:
        with handle:
            handle.write(text)
        os.replace(part, target)
    except BaseException:
        part.unlink(missing_ok=True)
        raise


def _md_cell(value: object) -> str:
    """
    Summary:
        Sanitize one parsed-artifact value for embedding in a Markdown table
        cell (S-F2, LLR-038.1): strip control characters via
        :func:`_strip_ctl` and escape ``|`` so a pipe-bearing A2L/MAC symbol
        cannot break the table structure.

    Args:
        value (object): The raw value (symbol, path, entry field); rendered
            via ``str()``.

    Returns:
        str: The cell-safe text — no control characters, every ``|`` escaped
        as ``\\|``.

    Dependencies:
        Uses:
            - _strip_ctl
        Used by:
            - _provenance_lines
            - _linkage_table_lines
    """
    return _strip_ctl(value).replace("|", "\\|")


def _md_table_cell(value: object) -> str:
    """
    Summary:
        Sanitize a FILE-BYTE-derived value for a Markdown table cell
        (batch-34 B-10, security F1): like :func:`_md_cell` but escaping
        the backslash FIRST — adjacent ``\\|`` bytes under plain
        :func:`_md_cell` become ``\\\\|`` where Markdown reads a literal
        backslash followed by a LIVE cell delimiter, silently shifting the
        row's columns. Scoped to the Before/After byte cells only:
        :func:`_provenance_lines` keeps :func:`_md_cell` because its output
        is backtick-wrapped, where doubled backslashes would corrupt
        Windows paths.

    Args:
        value (object): The raw cell text (hex + ASCII rendering).

    Returns:
        str: Cell-safe text — control characters stripped, ``\\`` doubled,
        every ``|`` escaped.

    Dependencies:
        Uses:
            - _strip_ctl
        Used by:
            - _linkage_table_lines (Before/After cells)
    """
    return (
        _strip_ctl(value).replace("\\", "\\\\").replace("|", "\\|")
    )


def _bytes_cell(values: Optional[Sequence[int]]) -> str:
    """
    Summary:
        Render an entry's before/after byte run for a linkage-table cell —
        hex tokens PLUS the ASCII companion (batch-34 B-10, operator ask:
        text-valued patches readable at a glance). ``None`` (a
        create-into-hole entry — no prior bytes were read) renders the
        explicit marker, never fabricated bytes (LLR-038.1).

    Args:
        values (Optional[Sequence[int]]): ``ChangeSummaryEntry.before_bytes``
            / ``after_bytes``; ``None`` only for the before side of a
            non-``applied`` or hole-creating entry.

    Returns:
        str: ``"41 42 43 |ABC|"`` — space-separated uppercase hex bytes
        followed by the pipe-delimited ASCII rendering
        (``changes.display.format_memory_value``; non-printables as ``.``);
        ``(none - created into hole)`` for ``None``; ``-`` for an empty
        run. RAW text — the Markdown caller escapes via
        :func:`_md_table_cell`, the HTML caller via :func:`_esc`.

    Dependencies:
        Uses:
            - changes.display.format_memory_value
        Used by:
            - _linkage_table_lines
            - _html_linkage
    """
    if values is None:
        return "(none - created into hole)"
    if not values:
        return "-"
    rendering = format_memory_value(values)
    return f"{rendering.hex} |{rendering.ascii}|"


def _filter_display_name(report_filter: "ReportFilterMatcher") -> str:
    """
    Summary:
        The filter file name the audit header renders (LLR-054.3). Read as
        the duck-typed ``source_name`` attribute on the matcher — the Inc-2
        in-cap carrier for the display name (a later increment promotes it
        to a declared ``ReportFilterMatcher`` field; this reader then needs
        no change). RAW text — callers sanitize (``_strip_ctl`` / ``_esc``).

    Args:
        report_filter (ReportFilterMatcher): The resolved matcher.

    Returns:
        str: The attached display name, or ``(unnamed filter)`` when the
        attribute is absent or not a non-empty string.

    Dependencies:
        Used by:
            - generate_diff_report
            - generate_diff_report_html
    """
    name = getattr(report_filter, "source_name", None)
    return name if isinstance(name, str) and name else "(unnamed filter)"


def _zero_match_notice(total: int) -> str:
    """
    Summary:
        The LLR-054.3 zero-match notice replacing a filtered section's body.
        Wording deliberately shares no prefix token with the LLR-053.5
        refusal wordings (``report filter ...``) so "valid filter, matched
        nothing" is never confusable with "filter invalid" (Q-12).

    Args:
        total (int): The section's PRE-FILTER item count.

    Returns:
        str: ``filter matched 0 of {total} items``.

    Dependencies:
        Used by:
            - generate_diff_report
            - generate_diff_report_html
    """
    return f"filter matched 0 of {total} items"


def _apply_report_filter(
    comparison: ComparisonResult,
    linkage_entries: Optional[Sequence["ChangeSummaryEntry"]],
    report_filter: Optional["ReportFilterMatcher"],
) -> Tuple[
    Optional[List[DiffRun]],
    Optional[Sequence["ChangeSummaryEntry"]],
    bool,
    bool,
]:
    """
    Summary:
        Classify the report items against the resolved filter (LLR-054.2,
        shared by both output formats): linkage entries match per LLR-053.4
        (symbol OR range), runs match when ``[start, end)`` intersects the
        matched address set. ``report_filter=None`` is the identity — the
        unfiltered inputs pass through untouched (byte-identity,
        LLR-054.4).

    Args:
        comparison (ComparisonResult): The completed comparison whose runs
            are classified.
        linkage_entries (Optional[Sequence[ChangeSummaryEntry]]): The
            summary entries, or ``None`` when no linkage section renders.
        report_filter (Optional[ReportFilterMatcher]): The resolved matcher
            (LLR-053.7); ``None`` = no filtering.

    Returns:
        Tuple[Optional[List[DiffRun]], Optional[Sequence[ChangeSummaryEntry]],
        bool, bool]: ``(filtered_runs, filtered_entries, zero_runs,
        zero_entries)`` — ``filtered_runs`` is ``None`` when unfiltered;
        the two flags mark a non-empty pre-filter set whose filtered form
        is empty (the D-3 loud zero-match path).

    Data Flow:
        - Runs: ``matcher.matches_range(run.start, run.end)`` BEFORE any
          window computation (D-5 filter-then-merge).
        - Entries: ``matcher.matches_item(linkage_symbol, address_start,
          address_end)``.

    Dependencies:
        Uses:
            - ReportFilterMatcher.matches_range / matches_item (never-raise)
        Used by:
            - generate_diff_report
            - generate_diff_report_html
    """
    if report_filter is None:
        return None, linkage_entries, False, False
    filtered_runs = [
        run
        for run in comparison.runs
        if report_filter.matches_range(run.start, run.end)
    ]
    filtered_entries = linkage_entries
    if linkage_entries is not None:
        filtered_entries = [
            entry
            for entry in linkage_entries
            if report_filter.matches_item(
                entry.linkage_symbol, entry.address_start, entry.address_end
            )
        ]
    zero_runs = bool(comparison.runs) and not filtered_runs
    zero_entries = bool(linkage_entries) and not filtered_entries
    return filtered_runs, filtered_entries, zero_runs, zero_entries


def _audit_header_lines(
    filter_name: str,
    linkage_counts: Optional[Tuple[int, int]],
    run_counts: Tuple[int, int],
) -> List[str]:
    """
    Summary:
        Build the Markdown audit header block (LLR-054.3) — the FIRST block
        after the report title in every FILTERED report (S-F6): the applied
        filter file name, the per-section shown/hidden counts (F-07:
        before/after counts linkage entries and runs), and the F-03
        informative merged-context note. The name passes ``_strip_ctl``
        (LLR-055.4 non-cell minimum — newline stripping means a hostile
        name cannot forge header lines).

    Args:
        filter_name (str): The filter display name (raw; ctl-stripped here).
        linkage_counts (Optional[Tuple[int, int]]): ``(shown, total)`` for
            the linkage table, or ``None`` when no linkage section renders.
        run_counts (Tuple[int, int]): ``(shown, total)`` for the run
            sections.

    Returns:
        List[str]: Markdown lines, trailing blank included; shown + hidden
        equals the pre-filter count per section.

    Dependencies:
        Uses:
            - _strip_ctl
        Used by:
            - generate_diff_report
    """
    lines = [
        "## Report filter applied",
        "",
        f"- Filter file: {_md_text(filter_name)}",
    ]
    if linkage_counts is not None:
        shown, total = linkage_counts
        lines.append(
            f"- Linkage entries: shown {shown} of {total} "
            f"(hidden {total - shown})"
        )
    shown, total = run_counts
    lines.append(f"- Runs: shown {shown} of {total} (hidden {total - shown})")
    lines.append(
        "- Note: windows seeded by matched runs may include excluded "
        "addresses as merged context."
    )
    lines.append("")
    return lines


def _provenance_lines(provenance: BeforeAfterProvenance) -> List[str]:
    """
    Summary:
        Build the Markdown before/after provenance header section
        (LLR-038.1): original path, saved (post-dedup) path, apply instant,
        and change-document origin. Paths pass :func:`_md_path`, the instant
        :func:`_md_cell` (S-F2).

    Args:
        provenance (BeforeAfterProvenance): The composer-built identities.

    Returns:
        List[str]: Markdown lines, trailing blank included.

    Dependencies:
        Uses:
            - _md_cell
        Used by:
            - generate_diff_report
    """
    doc = (
        f"`{_md_path(provenance.change_doc_path)}`"
        if provenance.change_doc_path is not None
        else "(in-memory document)"
    )
    return [
        "## Before/after provenance",
        "",
        f"- Original image (before): `{_md_path(provenance.original_path)}`",
        f"- Saved patched image (after): `{_md_path(provenance.saved_path)}`",
        f"- Applied (UTC): {_md_cell(provenance.applied_at_utc)}",
        f"- Change document: {doc}",
        "",
    ]


def _linkage_table_lines(
    entries: Sequence["ChangeSummaryEntry"],
) -> List[str]:
    """
    Summary:
        Build the Markdown per-entry change-linkage table (LLR-038.1): one row
        per summary entry — ALL dispositions, not only ``applied`` — with the
        addressed range, disposition, linkage classification/symbol, and the
        before/after byte runs. Every parsed-artifact value passes
        :func:`_md_cell` (S-F2); a ``before_bytes=None`` entry renders the
        explicit no-prior-bytes marker (never fabricated bytes).

    Args:
        entries (Sequence[ChangeSummaryEntry]): ``ChangeSummary.entries`` in
            document order; may be empty.

    Returns:
        List[str]: Markdown lines, trailing blank included; the empty case
        states ``No entries.``

    Dependencies:
        Uses:
            - _md_cell / _bytes_cell
        Used by:
            - generate_diff_report
    """
    lines = ["## Change-entry linkage", ""]
    if not entries:
        lines.extend(["No entries.", ""])
        return lines
    lines.extend(
        [
            "| # | Type | Start | End | Disposition | Linkage | Symbol "
            "| Before | After |",
            "|---|---|---|---|---|---|---|---|---|",
        ]
    )
    for index, entry in enumerate(entries, start=1):
        # batch-95 inc-004b (LLR-143.1): the change's OWN A2L symbol (the
        # change-5 forward reference) wins over the best-effort reverse
        # linkage — attribution names the symbol when present, the address
        # always (the Start/End columns).
        entry_symbol = entry.symbol or entry.linkage_symbol
        symbol = _md_text(entry_symbol) if entry_symbol is not None else "-"
        lines.append(
            f"| {index} | {_md_cell(entry.entry_type)} "
            f"| 0x{entry.address_start:08X} | 0x{entry.address_end:08X} "
            f"| {_md_cell(entry.disposition)} | {_md_cell(entry.linkage)} "
            f"| {symbol} "
            f"| {_md_table_cell(_bytes_cell(entry.before_bytes))} "
            f"| {_md_table_cell(_bytes_cell(entry.after_bytes))} |"
        )
    lines.append("")
    return lines


def _diff_report_filename(
    dest_dir: Path, timestamp: datetime, suffix: str, stem: str = "diff-report"
) -> str:
    """
    Summary:
        Build a diff-report filename for ``timestamp`` with the given file
        ``suffix`` (``.md`` or ``.html``), resolving a same-second collision
        with a zero-padded two-digit counter (LLR-004.1 / M-5:
        ``<ts>-diff-report<suffix>``, then ``<ts>-01-diff-report<suffix>`` ..
        ``<ts>-99-diff-report<suffix>``) — the
        ``report_service._report_filename`` pattern with the diff kind suffix,
        applied unchanged in both the project and no-project destinations and
        for both output formats.

    Args:
        dest_dir (Path): The resolved destination directory.
        timestamp (datetime): The (UTC) generation instant from the injectable
            clock.
        suffix (str): The file extension including the dot — ``".md"`` for the
            Markdown report, ``".html"`` for the HTML report.
        stem (str): The filename kind stem between the counter and the suffix
            (LLR-038.1) — default ``"diff-report"`` (unchanged scheme); the
            before/after composer (I4) passes its own stem.

    Returns:
        str: A filename matching :data:`DIFF_REPORT_FILENAME_REGEX` (``.md``)
        or :data:`DIFF_REPORT_HTML_FILENAME_REGEX` (``.html``) that does not
        yet exist inside ``dest_dir``.

    Raises:
        FileExistsError: When the base name and all 99 counter slots for this
            second are taken — never a silent overwrite (M-5).

    Data Flow:
        - Format the UTC timestamp, probe the un-suffixed base name, then
          ``-01`` .. ``-99`` in order; first free slot wins.

    Dependencies:
        Used by:
            - generate_diff_report
            - generate_diff_report_html
    """
    base = timestamp.strftime(REPORT_TIMESTAMP_FORMAT)
    candidate = f"{base}-{stem}{suffix}"
    if not (dest_dir / candidate).exists():
        return candidate
    for counter in range(1, 100):
        candidate = f"{base}-{counter:02d}-{stem}{suffix}"
        if not (dest_dir / candidate).exists():
            return candidate
    raise FileExistsError(
        f"100 diff reports already exist for second {base}{suffix} - refusing "
        f"to overwrite an existing report"
    )


def list_diff_reports(directory: Path) -> List[Path]:
    """
    Summary:
        List ``*.md`` diff reports in ``directory`` newest-first (LLR-004.2,
        G-4) — files matching :data:`DIFF_REPORT_FILENAME_REGEX` sort by the
        parsed key ``(timestamp, NN)`` descending, with a missing ``-NN``
        counter sorting as ``00``; non-matching ``.md`` files list LAST,
        unsorted-as-found. Owned here so ``report_service.list_project_reports``
        is never edited.

    Args:
        directory (Path): The directory holding the diff reports — a project's
            ``reports/`` directory or an operator-supplied destination.

    Returns:
        List[Path]: Diff-report paths, newest first, foreign ``.md`` files at
        the end. Empty when ``directory`` does not exist or holds no matching
        file.

    Data Flow:
        - The parsed sort key is REQUIRED inside a same-second collision group:
          raw filename-descending would put the un-suffixed base AFTER its
          ``-NN`` siblings, but the base is the group's FIRST (oldest) report —
          ``NN=00`` keys it correctly (the ``list_project_reports`` precedent).

    Dependencies:
        Uses:
            - DIFF_REPORT_FILENAME_REGEX
        Used by:
            - tests/test_diff_report_service.py

    Example:
        >>> list_diff_reports(Path("missing"))
        []
    """
    directory = Path(directory)
    if not directory.is_dir():
        return []
    timestamp_length = len("00000000T000000Z")
    keyed: List[Tuple[Tuple[str, int], Path]] = []
    foreign: List[Path] = []
    for path in directory.iterdir():
        if not path.is_file() or path.suffix.lower() != ".md":
            continue
        match = DIFF_REPORT_FILENAME_REGEX.match(path.name)
        if match is None:
            foreign.append(path)
            continue
        counter = int(match.group(1)[1:]) if match.group(1) else 0
        keyed.append(((path.name[:timestamp_length], counter), path))
    keyed.sort(key=lambda item: item[0], reverse=True)
    return [path for _key, path in keyed] + foreign


def _resolve_destination(
    project_dir: Optional[Path], dest_input: Optional[str]
) -> Tuple[Optional[Path], List[str]]:
    """
    Summary:
        Resolve and validate the report's destination directory (LLR-004.6,
        G-8 + M-4). While a project is active the destination is
        ``<project_dir>/reports/`` (created on demand) inside ``.s19tool/``;
        while no project is active it is the operator-supplied directory,
        normalized via ``Path(operator_input).expanduser().resolve()`` and
        required to be an existing directory — there is NO implicit default.

    Args:
        project_dir (Optional[Path]): The active project work area, or ``None``
            when no project is active.
        dest_input (Optional[str]): The operator-supplied destination directory
            (the no-project branch); ignored when ``project_dir`` is given.

    Returns:
        Tuple[Optional[Path], List[str]]: ``(dest_dir, diagnostics)``.
        ``dest_dir`` is ``None`` when the no-project path failed validation,
        and ``diagnostics`` then names the rejected input.

    Data Flow:
        - Project branch: ``project_dir / REPORTS_DIR_NAME``, ``mkdir`` on
          demand; never refuses (the dir lives under the gitignored tree).
        - No-project branch: empty input -> refuse; else
          ``Path(dest_input).expanduser().resolve()`` (collapses ``..`` +
          symlinks; a relative path resolves against the app cwd) -> require
          ``dest.is_dir()`` else refuse naming the input. The single-token
          name cleaner is deliberately NOT used (M-4 — it cannot validate a
          path; see the module docstring).

    Dependencies:
        Used by:
            - generate_diff_report
            - generate_diff_report_html
    """
    if project_dir is not None:
        dest_dir = Path(project_dir) / REPORTS_DIR_NAME
        dest_dir.mkdir(parents=True, exist_ok=True)
        return dest_dir, []

    raw = (dest_input or "").strip()
    if not raw:
        return None, [
            "No destination directory supplied for a no-project diff report - "
            "refusing to write (no implicit default)."
        ]
    resolved = Path(raw).expanduser().resolve()
    if not resolved.is_dir():
        return None, [
            f"Destination is not an existing directory: {raw!r} "
            f"(resolved to {resolved}) - refusing to write."
        ]
    return resolved, []


def _kind_label(kind: str) -> str:
    """Map a :data:`DIFF_KIND_DOMAIN` token to its display label."""
    return {
        KIND_CHANGED: "changed",
        KIND_ONLY_A: "only in A",
        KIND_ONLY_B: "only in B",
    }.get(kind, kind)


def _artifact_addresses_with_names(
    artifact_data: object, address_key: str = "address", name_key: str = "name"
) -> List[Tuple[int, str]]:
    """
    Summary:
        Extract ``(address, name)`` pairs from a list of artifact records that
        carry an integer address — the membership input for best-effort run
        annotation (LLR-004.4). Accepts MAC records (``record['address']`` /
        ``record['name']``, mac.py) and enriched A2L tags
        (``tag['address']`` / ``tag['name']``, a2l.py).

    Args:
        artifact_data (object): A sequence of record dicts, or ``None``.
        address_key (str): The integer-address key on each record.
        name_key (str): The symbol-name key on each record.

    Returns:
        List[Tuple[int, str]]: One pair per record carrying an int address;
        empty when no artifact context exists (non-gating — LLR-004.4).

    Dependencies:
        Used by:
            - _annotate_run
    """
    if not artifact_data:
        return []
    pairs: List[Tuple[int, str]] = []
    for record in artifact_data:
        if not isinstance(record, dict):
            continue
        addr = record.get(address_key)
        if isinstance(addr, int):
            name = record.get(name_key)
            pairs.append((addr, str(name) if name is not None else "?"))
    return pairs


def _artifact_spans_with_names(
    artifact_data: object, address_key: str = "address", name_key: str = "name"
) -> List[Tuple[int, int, str]]:
    """Extract ``(start, end, name)`` half-open spans from artifact records (R-BE.13)."""
    if not artifact_data:
        return []
    spans: List[Tuple[int, int, str]] = []
    for record in artifact_data:
        if not isinstance(record, dict):
            continue
        addr = record.get(address_key)
        if isinstance(addr, int) and not isinstance(addr, bool):
            raw_len = record.get("length")
            if not (
                isinstance(raw_len, int)
                and not isinstance(raw_len, bool)
                and raw_len > 0
            ):
                raw_len = record.get("byte_size")
            length = (
                raw_len
                if isinstance(raw_len, int)
                and not isinstance(raw_len, bool)
                and raw_len > 0
                else 1
            )
            name = record.get(name_key)
            spans.append(
                (addr, addr + length, str(name) if name is not None else "?")
            )
    return spans


def _run_symbol_names(
    run: DiffRun, symbol_addresses: Sequence[Tuple[int, ...]]
) -> List[str]:
    """
    Summary:
        The names of every artifact symbol intersecting ``[run.start, run.end)``,
        in ``symbol_addresses`` order (LLR-004.4, R-CMP-004.5, R-BE.13); accepts
        both 2-tuple ``(addr, name)`` start-address pairs and 3-tuple
        ``(start, end, name)`` full spans; empty when none.
    """
    if not symbol_addresses:
        return []
    has_spans = any(len(item) == 3 for item in symbol_addresses)
    if not has_spans:
        index = build_sorted_range_index([(run.start, run.end)])
        return [
            name
            for addr, name in symbol_addresses
            if address_in_sorted_ranges(addr, index)
        ]
    names: List[str] = []
    seen: set[str] = set()
    for item in symbol_addresses:
        if len(item) == 3:
            s_start, s_end, name = item
            matched = s_start < run.end and s_end > run.start
        else:
            addr, name = item
            matched = run.start <= addr < run.end
        if matched and name not in seen:
            seen.add(name)
            names.append(name)
    return names


def _annotate_run(
    run: DiffRun, symbol_addresses: Sequence[Tuple[int, ...]]
) -> str:
    """
    Summary:
        Best-effort, non-gating annotation of one run with the names of every
        artifact symbol whose address falls inside ``[run.start, run.end)``
        (LLR-004.4, G-2). A run that intersects no symbol — or any run when no
        artifact context exists — annotates as ``-`` and is still reported as a
        raw binary run.

    Args:
        run (DiffRun): The differing run to annotate.
        symbol_addresses (Sequence[Tuple[int, str]]): ``(address, name)`` pairs
            from the shared A2L tags and MAC records; empty when no context.

    Returns:
        str: A comma-separated symbol-name list, or ``-`` when the run
        intersects no symbol.

    Data Flow:
        - Membership uses ``address_in_sorted_ranges`` over a one-range index
          built from the run (``range_index.py``), per LLR-004.4; the
          annotation never alters or gates the binary run.

    Dependencies:
        Uses:
            - build_sorted_range_index / address_in_sorted_ranges
        Used by:
            - _run_table_lines
            - _html_run_rows
    """
    return ", ".join(_run_symbol_names(run, symbol_addresses)) or "-"


def _image_line(label: str, image) -> str:
    """Render one image-identity header bullet (label, source, path, errors)."""
    variant = f" variant={_md_text(image.variant_id)}" if image.variant_id else ""
    return (
        f"- Image {label}: {_md_text(image.label) if image.label else '(unnamed)'} "
        f"[{image.source_kind}{variant}] path=`{_md_path(image.path)}` "
        f"parse-errors={image.parse_error_count}"
    )


def _usage_line(label: str, usage) -> str:
    """Render one image's artifact-usage header bullet from its ArtifactUsage."""
    if usage is None:
        return f"- Image {label} artifacts: none"

    def _note(note) -> str:
        if note.status == "absent":
            return "absent"
        return f"{note.status} ({note.covered}/{note.total})"

    return (
        f"- Image {label} artifacts: summary={usage.summary}; "
        f"a2l={_note(usage.a2l)}; mac={_note(usage.mac)}"
    )


def _header_lines(
    comparison: ComparisonResult, generated_at: datetime, title: str
) -> List[str]:
    """
    Summary:
        Build the report header (LLR-004.3): the two image identities/sources,
        the per-image artifact-usage notes, the generation UTC instant, and the
        tool version.

    Args:
        comparison (ComparisonResult): The completed comparison.
        generated_at (datetime): The clock's generation instant.
        title (str): First-line title (R-BEFORE-AFTER-REPORT-001.32).

    Returns:
        List[str]: Markdown lines, trailing blank included.

    Dependencies:
        Used by:
            - generate_diff_report
    """
    return [
        f"# {title}",
        "",
        f"- Generated (UTC): {generated_at.isoformat()}",
        f"- Tool version: {__version__}",
        _image_line("A", comparison.image_a),
        _image_line("B", comparison.image_b),
        _usage_line("A", comparison.notes.get("image_a")),
        _usage_line("B", comparison.notes.get("image_b")),
        "",
    ]


def _stats_lines(comparison: ComparisonResult) -> List[str]:
    """
    Summary:
        Build the statistics table (LLR-004.3): per-classification run count
        and byte count over the canonical :data:`DIFF_KIND_DOMAIN` order.

    Args:
        comparison (ComparisonResult): The completed comparison.

    Returns:
        List[str]: Markdown lines, trailing blank included.

    Dependencies:
        Used by:
            - generate_diff_report
    """
    stats = comparison.stats
    lines = [
        "## Statistics",
        "",
        "| Classification | Runs | Bytes |",
        "|---|---|---|",
    ]
    for kind in DIFF_KIND_DOMAIN:
        lines.append(
            f"| {_kind_label(kind)} "
            f"| {stats.run_counts.get(kind, 0)} "
            f"| {stats.byte_counts.get(kind, 0)} |"
        )
    lines.append("")
    return lines


def _run_table_lines(
    comparison: ComparisonResult,
    symbol_addresses: Sequence[Tuple[int, ...]],
    runs: Optional[Sequence[DiffRun]] = None,
) -> List[str]:
    """
    Summary:
        Build the run table (LLR-004.3 / LLR-004.4): one row per run with
        start, end, length, classification, and best-effort symbol annotation.
        Every run in scope is listed — the whole comparison by default, or
        the filter-matched subset when the caller passes ``runs``
        (LLR-054.2 (b)).

    Args:
        comparison (ComparisonResult): The completed comparison.
        symbol_addresses (Sequence[Tuple[int, str]]): Shared artifact
            ``(address, name)`` pairs; empty when no context (annotation ``-``).
        runs (Optional[Sequence[DiffRun]]): The run subset to list;
            ``None`` (the default) lists ``comparison.runs`` unchanged
            (byte-identity, LLR-054.4).

    Returns:
        List[str]: Markdown lines, trailing blank included.

    Dependencies:
        Uses:
            - _run_symbol_names / _md_text
        Used by:
            - generate_diff_report
    """
    runs = comparison.runs if runs is None else runs
    lines = ["## Runs", ""]
    if not runs:
        lines.extend(["No differing runs - the images are identical.", ""])
        return lines
    lines.extend(
        [
            "| Start | End | Length | Classification | Symbols |",
            "|---|---|---|---|---|",
        ]
    )
    for run in runs:
        names = _run_symbol_names(run, symbol_addresses)
        symbols = ", ".join(_md_text(name) for name in names) or "-"
        lines.append(
            f"| 0x{run.start:08X} | 0x{run.end:08X} | {run.length} "
            f"| {_kind_label(run.kind)} "
            f"| {symbols} |"
        )
    lines.append("")
    return lines


# ---------------------------------------------------------------------------
# batch-95 inc-004b — the flow-change attribution (LLR-143.2): an A2B diff
# whose input B an s19 tool flow produced references ALL the flow's changes.
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class FlowChangeAttribution:
    """What a flow run did — its OWN record, projected for the A2B diff census.

    Summary:
        The plain-data input of the flow-change attribution section: every
        per-entry change record the run retained (``FlowRunResult.
        change_records``) plus every named refusal (``FlowRunResult.
        refusals``). A diff caller passes this — built by
        :func:`flow_change_attribution` from the run that produced image B —
        and the diff block then references 100% of the flow's changes: each
        differing run is attributed to the change entry/entries that produced
        it (by half-open address-range intersection, the shipped linkage idiom
        extended forward), an entry whose bytes produced no differing run
        appears as an explicit ``(no diff)`` reference, and a named refusal is
        still an attribution line — never silently dropped. ``None`` (the
        shipped default) renders the report byte-identical to the pre-change
        output — a B that is NOT a flow product (the LLR-143.2 boundary).

    Args:
        records (Tuple[FlowChangeRecord, ...]): The flow's per-entry change
            identities, in arm then document order.
        refusals (Tuple[FlowRefusal, ...]): The flow's named refusals.

    Returns:
        None: Frozen dataclass container.

    Data Flow:
        - Built by :func:`flow_change_attribution` from a
          :class:`FlowRunResult`; consumed by :func:`generate_diff_report` /
          :func:`generate_diff_report_html` and by
          :func:`flow_change_census_complete` (the census predicate).

    Dependencies:
        Used by:
            - generate_diff_report / generate_diff_report_html
            - flow_change_census_complete
    """

    records: Tuple[FlowChangeRecord, ...] = ()
    refusals: Tuple[FlowRefusal, ...] = ()


def flow_change_attribution(run: FlowRunResult) -> FlowChangeAttribution:
    """Project a flow run's OWN record onto the diff's census input.

    Summary:
        Tuple-copy ``run.change_records`` / ``run.refusals`` into the frozen
        :class:`FlowChangeAttribution` — the single construction point so the
        diff generators never read the run record's mutable lists mid-render.

    Args:
        run (FlowRunResult): The run that produced the diff's image B.

    Returns:
        FlowChangeAttribution: The census input (empty tuples on a run whose
        PATCH arms produced nothing — the section then states that explicitly).

    Dependencies:
        Used by:
            - s19_app.tui.app (the A2B diff report trigger, batch-95 inc-004b)
            - tests/test_changes_symbol_entries.py (TC-717)
    """
    return FlowChangeAttribution(
        records=tuple(run.change_records),
        refusals=tuple(run.refusals),
    )


def _record_produced_runs(
    record: FlowChangeRecord, runs: Sequence[DiffRun]
) -> List[DiffRun]:
    """Return every differing run whose half-open range intersects the entry's.

    The exactness law (LLR-143.2): a run names an entry IFF the entry's
    address range produced run bytes — ``run.start < record.address_end and
    record.address_start < run.end`` on the half-open spans.
    """
    return [
        run
        for run in runs
        if run.start < record.address_end and record.address_start < run.end
    ]


def _flow_change_attribution_lines(
    attribution: FlowChangeAttribution,
    runs: Sequence[DiffRun],
) -> List[str]:
    """Render the ``## Flow change attribution`` section (LLR-143.2).

    Summary:
        One table row per retained change record: the change document, the
        symbol when present (the address always), the length, the disposition
        (a refused/blocked record reads as such — never silently dropped) and
        the differing runs the entry produced — ``(no diff)`` when an applied
        entry's bytes produced none, ``—`` for a record that never wrote.
        Runs NO change produced (a CRC region, an out-of-flow edit) are listed
        explicitly, and every named refusal becomes a bullet naming the change
        document, the symbol/address it refused and its code. File-derived
        cells pass :func:`_md_cell` (S-F2); addresses/lengths are int-derived.

    Args:
        attribution (FlowChangeAttribution): The flow's own record.
        runs (Sequence[DiffRun]): The differing runs in scope (the
            filter-matched subset when a report filter is active, so the
            attribution can never contradict the run table it follows).

    Returns:
        List[str]: Markdown lines, trailing blank included; the empty case
        (no records and no refusals) states ``- (no flow changes recorded)``.

    Dependencies:
        Uses:
            - _record_produced_runs / _md_cell / _kind_label
        Used by:
            - generate_diff_report
    """
    lines = ["## Flow change attribution", ""]
    if not attribution.records and not attribution.refusals:
        lines.extend(["- (no flow changes recorded)", ""])
        return lines
    if attribution.records:
        lines.extend(
            [
                "| Change document | Symbol | Address | Length | Disposition "
                "| Diff runs |",
                "|---|---|---|---|---|---|",
            ]
        )
        for record in attribution.records:
            symbol_cell = _md_text(record.symbol) if record.symbol else "-"
            produced = _record_produced_runs(record, runs)
            if produced:
                runs_cell = ", ".join(
                    f"0x{run.start:08X}–0x{run.end:08X}" for run in produced
                )
            elif record.disposition == DISPOSITION_APPLIED:
                runs_cell = "(no diff)"
            else:
                runs_cell = "—"
            lines.append(
                f"| {_md_text(record.change_doc_ref)} | {symbol_cell} "
                f"| 0x{record.address_start:08X} "
                f"| {record.address_end - record.address_start} "
                f"| {_md_cell(record.disposition)} | {runs_cell} |"
            )
        lines.append("")
    unattributed = [
        run
        for run in runs
        if not _record_produced_runs_any(run, attribution.records)
    ]
    for run in unattributed:
        lines.append(
            f"- 0x{run.start:08X}–0x{run.end:08X} "
            f"{_kind_label(run.kind)}: no flow change"
        )
    for refusal in attribution.refusals:
        symbol_part = (
            f" symbol '{_md_text(refusal.symbol)}'" if refusal.symbol else ""
        )
        address_part = (
            f" @ 0x{refusal.address:08X}" if refusal.address is not None else ""
        )
        lines.append(
            f"- refused: {_md_text(refusal.change_doc_ref)}{symbol_part}"
            f"{address_part} [{_md_cell(refusal.code)}] "
            f"{_md_text(refusal.message, 500)}"
        )
    if unattributed or attribution.refusals:
        lines.append("")
    return lines


def _record_produced_runs_any(
    run: DiffRun, records: Sequence[FlowChangeRecord]
) -> bool:
    """Whether ANY retained change record intersects ``run``."""
    return any(
        run.start < record.address_end and record.address_start < run.end
        for record in records
    )


def flow_change_census_complete(
    attribution: FlowChangeAttribution, lines: Sequence[str]
) -> bool:
    """The census predicate: every flow change the attribution enumerates is
    referenced by the rendered section (LLR-143.2's 100% law, checkable).

    Summary:
        True when each retained record is named — its change document AND its
        resolved address both appear — and each named refusal appears with its
        document and code. The TC-718 battery arm drives this against a
        section rendered from an attribution that DROPPED one flow change: the
        predicate goes False — a census that cannot fail is not a census.

    Args:
        attribution (FlowChangeAttribution): The full enumeration the flow
            run retained (the reference population).
        lines (Sequence[str]): A rendered ``## Flow change attribution``
            section — from any attribution input.

    Returns:
        bool: ``True`` when the section references 100% of the population.

    Dependencies:
        Used by:
            - tests/test_changes_symbol_entries.py (TC-717 / TC-718 arm)
    """
    body = "\n".join(lines)
    rows = [ln for ln in lines if ln.startswith("| ")]
    for record in attribution.records:
        # Row-scoped, not substring-scoped: an address can legitimately recur
        # inside ANOTHER row's run-range cell (``0x00001000–0x00001002`` ends
        # where the next entry starts), so the identity check pins the row's
        # own Change-document and Address CELLS.
        address_cell = f"0x{record.address_start:08X}"
        doc_cell = _md_text(record.change_doc_ref)
        if not any(
            doc_cell in row
            and address_cell in [cell.strip() for cell in row.split("|")]
            for row in rows
        ):
            return False
    for refusal in attribution.refusals:
        if _md_text(refusal.change_doc_ref) not in body:
            return False
        if f"[{_md_cell(refusal.code)}]" not in body:
            return False
    return True


def _window_rows(mem_map: Dict[int, int], low: int, high: int) -> List[str]:
    """
    Summary:
        Render the plain-string hex+ASCII rows for the window ``[low, high)`` of
        ``mem_map`` (LLR-004.3, R-CMP-004.14) — the shared row source for the
        Markdown ```text / ```diff blocks and the HTML ``<pre>`` windows.
        EVERY row is written: no row cap and no byte cap (G-9). The row format
        is the one ``hexview.render_hex_view`` writes (I-5).

    Args:
        mem_map (Dict[int, int]): The image memory map to render.
        low (int): Inclusive window start (row-aligned by the caller).
        high (int): Exclusive window end.

    Returns:
        List[str]: One string per row of the window.

    Dependencies:
        Used by:
            - _hex_windows_lines
            - _diff_block_lines
            - _html_hex_windows
    """
    rows: List[str] = []
    for base in range(low, high, HEX_WIDTH):
        cells: List[str] = []
        ascii_cells: List[str] = []
        for addr in range(base, base + HEX_WIDTH):
            value = mem_map.get(addr)
            cells.append(f"{value:02X}" if value is not None else "  ")
            ascii_cells.append(
                chr(value) if value is not None and 32 <= value <= 126 else "."
            )
        rows.append(f"0x{base:08X}  {' '.join(cells)}  |{''.join(ascii_cells)}|")
    return rows


#: batch-34 (B-08, operator spec): run windows in the diff/before-after
#: reports merge when separated by at most this many hex rows — the
#: "current window plus 5 lines" limit, realized as a 5-row merge bridge so
#: contiguous changes share ONE window instead of near-identical repeats.
MERGE_GAP_ROWS: int = 5


def _clamp_window(low: int, high: int, image_top: int) -> Tuple[int, int]:
    """
    Summary:
        Clamp a merged window's exclusive upper bound at an image's aligned
        top (batch-34 B-08) — the per-image half of the old per-run
        ``compute_hexdump_windows(..., image_top)`` clamp, applied at
        emission time now that windows are computed once over BOTH images.

    Args:
        low (int): Inclusive row-aligned window start.
        high (int): Exclusive row-aligned window end (pre-clamp).
        image_top (int): One-past-the-last mapped address of the image.

    Returns:
        Tuple[int, int]: ``(low, min(high, align16_up(image_top)))``; the
        caller skips emission when the clamped range is empty.

    Dependencies:
        Used by:
            - _diff_block_lines / _hex_windows_lines / _html_hex_windows
    """
    top_aligned = image_top + (-image_top % HEX_WIDTH)
    return low, min(high, top_aligned)


def _diff_block_lines(
    low: int,
    high: int,
    mem_map_a: Dict[int, int],
    mem_map_b: Dict[int, int],
    top_a: int,
    top_b: int,
) -> List[str]:
    """
    Summary:
        Build the fenced ```diff block for one (possibly merged) changed
        window (LLR-004.3, batch-34 B-08): image A's window rows as
        ``-``-prefixed lines, image B's window rows as ``+``-prefixed lines,
        so the block renders red/green on GitHub/VS Code/Obsidian and
        degrades to plain text elsewhere. One block per MERGED window —
        contiguous changed runs no longer repeat their shared context rows.

    Args:
        low (int): Inclusive row-aligned window start (merged over runs).
        high (int): Exclusive row-aligned window end.
        mem_map_a (Dict[int, int]): Image A's memory map.
        mem_map_b (Dict[int, int]): Image B's memory map.
        top_a (int): One-past-the-last mapped address of A (window clamp).
        top_b (int): One-past-the-last mapped address of B (window clamp).

    Returns:
        List[str]: Markdown lines for the ```diff block, trailing blank
        included.

    Dependencies:
        Uses:
            - _clamp_window / _window_rows
        Used by:
            - _hex_windows_lines
    """
    out: List[str] = ["```diff"]
    low_a, high_a = _clamp_window(low, high, top_a)
    if high_a > low_a:
        for row in _window_rows(mem_map_a, low_a, high_a):
            out.append(f"-{row}")
    low_b, high_b = _clamp_window(low, high, top_b)
    if high_b > low_b:
        for row in _window_rows(mem_map_b, low_b, high_b):
            out.append(f"+{row}")
    out.extend(["```", ""])
    return out


def _hex_windows_lines(
    comparison: ComparisonResult,
    mem_map_a: Dict[int, int],
    mem_map_b: Dict[int, int],
    context_bytes: int,
    runs: Optional[Sequence[DiffRun]] = None,
) -> List[str]:
    """
    Summary:
        Build per-run bounded hex windows for image A and image B (LLR-004.3),
        rendered through the plain ``render_hex_view`` over windows from
        ``compute_hexdump_windows``. The written file is COMPLETE (G-9): every
        run in scope is dumped, there is no run cap, no byte budget, and no
        ``TRUNCATED`` marker. Each ``changed`` run additionally carries a
        fenced ```diff block (A bytes as ``-`` lines, B bytes as ``+`` lines).

    Args:
        comparison (ComparisonResult): The completed comparison.
        mem_map_a (Dict[int, int]): Image A's memory map.
        mem_map_b (Dict[int, int]): Image B's memory map.
        context_bytes (int): ± surrounding bytes per run window.
        runs (Optional[Sequence[DiffRun]]): The run subset to dump;
            ``None`` (the default) dumps ``comparison.runs`` unchanged.
            A filtered subset (LLR-054.2 (c)) is applied BEFORE
            ``compute_hexdump_windows`` — merged windows and grouped
            headings are computed over the filtered list ONLY (D-5), so an
            excluded run seeds no window and no heading member; its bytes
            may still appear as merged context of matched-seeded windows
            (F-03/Q-2, disclosed by the audit-header note).

    Returns:
        List[str]: Markdown lines, trailing blank included.

    Data Flow:
        - Windows are computed ONCE over the in-scope runs with the
          :data:`MERGE_GAP_ROWS` bridge (batch-34 B-08) — contiguous runs
          share one merged window instead of repeating context rows. Per
          merged window: one grouped heading naming every member run, one
          ```diff block when any member is ``changed``, then the A and B
          ```text windows (each clamped at its image's top). No omission,
          no marker (G-9).

    Dependencies:
        Uses:
            - compute_hexdump_windows (merge_gap_bytes) / _clamp_window /
              _window_rows / _diff_block_lines
        Used by:
            - generate_diff_report
    """
    out: List[str] = ["## Hex windows", ""]

    runs = comparison.runs if runs is None else runs
    if not runs:
        out.extend(["No differing runs to dump.", ""])
        return out
    if not mem_map_a and not mem_map_b:
        out.extend(["Memory maps unavailable - hex windows omitted.", ""])
        return out

    top_a = max(mem_map_a) + 1 if mem_map_a else 0
    top_b = max(mem_map_b) + 1 if mem_map_b else 0

    def _block(mem_map: Dict[int, int], low: int, high: int, who: str) -> List[str]:
        return [
            f"Image {who} window 0x{low:08X}-0x{high:08X}:",
            "",
            "```text",
            *_window_rows(mem_map, low, high),
            "```",
            "",
        ]

    merged_windows = compute_hexdump_windows(
        [(run.start, run.end) for run in runs],
        context_bytes,
        max(top_a, top_b),
        merge_gap_bytes=MERGE_GAP_ROWS * HEX_WIDTH,
    )
    for low, high in merged_windows:
        members = [run for run in runs if run.start < high and low < run.end]
        labels = ", ".join(
            f"0x{run.start:08X}-0x{run.end:08X} ({_kind_label(run.kind)})"
            for run in members
        )
        noun = "Run" if len(members) == 1 else "Runs"
        out.append(f"### {noun} {labels}")
        out.append("")
        if any(run.kind == KIND_CHANGED for run in members):
            out.extend(
                _diff_block_lines(low, high, mem_map_a, mem_map_b, top_a, top_b)
            )
        for who, mem_map, top in (("A", mem_map_a, top_a), ("B", mem_map_b, top_b)):
            low_x, high_x = _clamp_window(low, high, top)
            if high_x > low_x:
                out.extend(_block(mem_map, low_x, high_x, who))

    return out


#: Maximum byte span decoded per run/check entry in multi-base breakdowns (R-E3-7).
_DIFF_BREAKDOWN_MAX_BYTES = 4096
_DIFF_BREAKDOWN_NO_A2L_MAX_BYTES = 64
_MAX_ARRAY_DIFF_SHOW = 64
_INLINE_ELEM_DIFF_ROWS = 8
_INLINE_HEX_LIMIT = 16
_INLINE_ARRAY_COMPACT_MAX_ELEMS = 4
_INLINE_ARRAY_COMPACT_MAX_CHARS = 44
_MAX_MD_ELEM_DIFFS = 6


@dataclass(frozen=True, slots=True)
class _ElementDiff:
    """One changed element inside an array / curve / map calibration symbol."""

    label: str
    before: str
    after: str
    delta: str = ""
    tone: str = ""


@dataclass(frozen=True, slots=True)
class _RunBreakdownRow:
    """Structured A2L & 4-base Before/After row shared by MD and HTML (R-BE.13)."""

    index: int
    start: int
    end: int
    length: int
    kind: str
    symbol: str
    a2l_summary: str
    scope_note: str
    before_text: str
    after_text: str
    dec_a: Optional[MultiBaseDecoded] = None
    dec_b: Optional[MultiBaseDecoded] = None
    bytes_a: Optional[Tuple[int, ...]] = None
    bytes_b: Optional[Tuple[int, ...]] = None
    value_kind: str = ""
    unit: str = ""
    run_count: int = 1
    changed_bytes: int = 0
    change_summary: str = ""
    elem_diffs: Tuple[_ElementDiff, ...] = ()
    elem_diffs_omitted: int = 0
    axis_note: str = ""
    note_a: str = ""
    note_b: str = ""


@dataclass(frozen=True, slots=True)
class _CheckDeclaredRow:
    index: int
    field_name: str
    address: int
    expected_hex: str


@dataclass(frozen=True, slots=True)
class _CheckLiveRow:
    index: int
    field_name: str
    address: int
    expected_text: str
    image_a_text: str
    verdict_a: str
    image_b_text: str
    verdict_b: str
    a2l_summary: str


@dataclass(frozen=True, slots=True)
class _PreparedCheckAddendum:
    spec_display: str
    entry_count: int
    declared_rows: Tuple[_CheckDeclaredRow, ...]
    live_rows: Tuple[_CheckLiveRow, ...]
    summary_a: Tuple[int, int, int]
    summary_b: Tuple[int, int, int]


def _extract_contiguous(
    mem_map: Optional[Dict[int, int]], start: int, length: int
) -> Optional[Tuple[int, ...]]:
    """Read ``[start, start + length)`` contiguously without mutating ``mem_map``."""
    if mem_map is None or length <= 0:
        return None
    out: List[int] = []
    for off in range(length):
        val = mem_map.get(start + off)
        if val is None:
            return None
        out.append(int(val) & 0xFF)
    return tuple(out)


def _extract_present_prefix(
    mem_map: Optional[Dict[int, int]], start: int, length: int, cap: int
) -> Optional[Tuple[int, ...]]:
    """Read up to ``min(length, cap)`` mapped bytes starting at ``start``."""
    if mem_map is None or length <= 0 or cap <= 0:
        return None
    take = min(length, cap)
    out = [
        int(mem_map[addr]) & 0xFF
        for addr in range(start, start + take)
        if addr in mem_map
    ]
    return tuple(out) if out else None


def _format_a2l_meta_summary(meta: Optional[A2lMeta]) -> str:
    """Compact human-readable A2L metadata string."""
    if meta is None:
        return "-"
    parts: List[str] = []
    if meta.description:
        parts.append(meta.description)
    if meta.compu_description and meta.compu_description != meta.description:
        parts.append(meta.compu_description)
    if meta.datatype and meta.datatype != "-":
        parts.append(f"{meta.datatype} ({meta.byte_order})")
    if meta.formula:
        parts.append(meta.formula)
    if meta.unit and meta.unit not in (meta.formula or ""):
        parts.append(f"unit={meta.unit}")
    if meta.limits and meta.limits != "-":
        parts.append(f"limits={meta.limits}")
    if meta.bit_mask:
        parts.append(f"mask={meta.bit_mask}")
    return "; ".join(parts) if parts else "-"


def _format_multibase_compact(
    decoded: Optional[MultiBaseDecoded],
    *,
    extra_note: str = "",
    value_kind: str = "",
) -> str:
    """Format a :class:`MultiBaseDecoded` into one readable summary cell."""
    if decoded is None or (
        decoded.hex_str == "-"
        and decoded.dec_str == "-"
        and decoded.phys_str == "-"
        and decoded.utf8_str == "-"
    ):
        return "-"
    parts: List[str] = []
    if value_kind == "text":
        text_val = decoded.phys_str if decoded.phys_str and decoded.phys_str != "-" else decoded.utf8_str
        if text_val and text_val != "-":
            parts.append(f"Text: {text_val}")
        if decoded.hex_str and decoded.hex_str != "-":
            parts.append(f"Hex: {decoded.hex_str}")
    elif value_kind in ("number", "enum", "array", "curve", "map"):
        if decoded.phys_str and decoded.phys_str != "-":
            parts.append(f"Phys: {decoded.phys_str}")
        if decoded.dec_str and decoded.dec_str != "-" and decoded.dec_str != decoded.phys_str:
            parts.append(f"Dec: {decoded.dec_str}")
        if decoded.hex_str and decoded.hex_str != "-":
            parts.append(f"Hex: {decoded.hex_str}")
    else:
        parts = [f"Hex: {decoded.hex_str}", f"Dec: {decoded.dec_str}"]
        if decoded.phys_str and decoded.phys_str != "-":
            parts.append(f"Phys: {decoded.phys_str}")
        if decoded.utf8_str and decoded.utf8_str != "-":
            parts.append(f"Text: {decoded.utf8_str}")
    if extra_note:
        parts.append(f"({extra_note})")
    return "; ".join(parts) if parts else "-"


def _format_numeric_delta_parts(
    val_a: Optional[float], val_b: Optional[float]
) -> Tuple[str, str]:
    """Return ``(delta_text, tone)`` where tone is ``pos``, ``neg``, ``mod``, or ``''``."""
    if val_a is None or val_b is None:
        return ("", "")
    if not (math.isfinite(val_a) and math.isfinite(val_b)):
        return ("", "")
    delta = val_b - val_a
    if not math.isfinite(delta):
        return ("", "")
    if abs(delta) <= 1e-12:
        return ("0", "mod")
    tone = "pos" if delta > 0 else "neg"
    sign = "+" if delta > 0 else "-"
    delta_str = f"{sign}{abs(delta):.6g}"
    if val_a != 0.0:
        pct = (delta / abs(val_a)) * 100.0
        if math.isfinite(pct):
            delta_str = f"{delta_str} ({pct:+.1f}%)"
    return (delta_str, tone)


def _extract_array_element_diffs(
    bytes_a: Optional[Tuple[int, ...]],
    bytes_b: Optional[Tuple[int, ...]],
    definition: Optional[Definition],
    a2l_data: Optional[dict],
    decode_addr: int,
) -> Tuple[Tuple[_ElementDiff, ...], int, int, int, str]:
    """Compute per-element A → B differences for array/curve/map symbols."""
    if (
        definition is None
        or definition.kind not in ("array", "curve", "map")
        or bytes_a is None
        or bytes_b is None
        or len(bytes_a) != len(bytes_b)
        or definition.refusal is not None
        or definition.address is None
        or decode_addr != definition.address
    ):
        return ((), 0, 0, 0, "")
    elem_sz = _elem_size(definition.datatype)
    if elem_sz <= 0:
        return ((), 0, 0, 0, "")
    val_offset = max(0, int(definition.values_offset or 0))
    val_count = definition.element_count
    val_bytes = (
        val_count * elem_sz
        if isinstance(val_count, int) and val_count > 0
        else None
    )
    raw_a = bytes(bytes_a)
    raw_b = bytes(bytes_b)
    if len(raw_a) <= val_offset:
        return ((), 0, 0, 0, "")
    tail_a = raw_a[val_offset:]
    tail_b = raw_b[val_offset:]
    slice_a = tail_a[:val_bytes] if val_bytes is not None else tail_a
    slice_b = tail_b[:val_bytes] if val_bytes is not None else tail_b
    if len(slice_a) < elem_sz or len(slice_a) % elem_sz != 0:
        return ((), 0, 0, 0, "")

    val_end = val_offset + len(slice_a)
    axis_changed = raw_a[:val_offset] != raw_b[:val_offset] or raw_a[val_end:] != raw_b[val_end:]

    total_elems = len(slice_a) // elem_sz
    shape = definition.shape or ()
    use_2d = (
        len(shape) == 2
        and isinstance(shape[0], int)
        and isinstance(shape[1], int)
        and shape[0] > 0
        and shape[1] > 0
        and shape[0] * shape[1] == total_elems
    )
    elem_kind = "enum" if definition.conversion_type == "TAB_VERB" else "number"
    elem_def = replace(
        definition,
        kind=elem_kind,
        address=0,
        byte_length=elem_sz,
        refusal=None,
        shape=(),
        element_count=1,
        values_offset=0,
        axes=(),
    )
    kept: List[_ElementDiff] = []
    total_changed = 0
    for idx in range(total_elems):
        chunk_a = slice_a[idx * elem_sz : (idx + 1) * elem_sz]
        chunk_b = slice_b[idx * elem_sz : (idx + 1) * elem_sz]
        if chunk_a == chunk_b:
            continue
        total_changed += 1
        if len(kept) >= _MAX_ARRAY_DIFF_SHOW:
            continue
        lbl = f"[{idx // shape[1]},{idx % shape[1]}]" if use_2d else f"[{idx}]"
        d_a = decode_definition(elem_def, a2l_data or {}, {o: b for o, b in enumerate(chunk_a)})
        d_b = decode_definition(elem_def, a2l_data or {}, {o: b for o, b in enumerate(chunk_b)})
        txt_a = _normalise(d_a.text) if isinstance(d_a, Decoded) else chunk_a.hex().upper()
        txt_b = _normalise(d_b.text) if isinstance(d_b, Decoded) else chunk_b.hex().upper()
        delta_s = ""
        tone = ""
        if elem_kind == "number" and isinstance(d_a, Decoded) and isinstance(d_b, Decoded):
            va = float(d_a.value) if isinstance(d_a.value, (int, float)) and not isinstance(d_a.value, bool) else None
            vb = float(d_b.value) if isinstance(d_b.value, (int, float)) and not isinstance(d_b.value, bool) else None
            delta_s, tone = _format_numeric_delta_parts(va, vb)
        kept.append(_ElementDiff(label=lbl, before=txt_a, after=txt_b, delta=delta_s, tone=tone))
    omitted = max(0, total_changed - len(kept))
    axis_note = ""
    if axis_changed:
        axis_note = "axis/header bytes also changed" if total_changed else "axis/header bytes changed"
    return (tuple(kept), omitted, total_changed, total_elems, axis_note)


def _strip_outer_quotes(text: str) -> str:
    s = str(text or "")
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        return s[1:-1]
    return s


def _count_text_char_changes(text_a: str, text_b: str) -> Tuple[int, int]:
    """Return ``(changed_chars, total_chars)`` between two text representations."""
    sa = _normalise(_strip_outer_quotes(text_a))
    sb = _normalise(_strip_outer_quotes(text_b))
    total = max(len(sa), len(sb))
    if total == 0:
        return (0, 0)
    changed = sum(
        1 for i in range(total) if (sa[i] if i < len(sa) else None) != (sb[i] if i < len(sb) else None)
    )
    return (changed, total)


def _prepare_run_breakdown(
    runs: Sequence[DiffRun],
    mem_map_a: Dict[int, int],
    mem_map_b: Dict[int, int],
    symbol_addresses: Sequence[Tuple[int, ...]],
    a2l_data: dict,
) -> List[_RunBreakdownRow]:
    """Build deduplicated, symbol-expanded A2L & 4-base Before/After rows (R-BE.13)."""
    a2l_index: A2lLookupIndex = build_a2l_lookup_index(a2l_data)
    candidate_names: List[str] = []
    run_names_list: List[List[str]] = []
    for run in runs:
        names = _run_symbol_names(run, symbol_addresses)
        run_names_list.append(names)
        candidate_names.extend(names)
    preload_definitions(a2l_index, candidate_names)

    # Expand multi-symbol runs and deduplicate repeated sub-runs touching the same full symbol.
    rows: List[_RunBreakdownRow] = []
    merged_full_index: Dict[Tuple[str, int, int, str], int] = {}

    for run, run_names in zip(runs, run_names_list):
        targets: Sequence[Optional[str]] = run_names if run_names else (None,)
        for target_name in targets:
            meta, definition = resolve_a2l_meta(
                a2l_index,
                symbol=target_name,
                address=run.start,
                length=max(1, run.length),
            )
            sym_start = (
                definition.address
                if (definition is not None and isinstance(definition.address, int))
                else None
            )
            sym_len = (
                definition.byte_length
                if (
                    definition is not None
                    and isinstance(definition.byte_length, int)
                    and not isinstance(definition.byte_length, bool)
                    and 0 < definition.byte_length <= _DIFF_BREAKDOWN_MAX_BYTES
                )
                else None
            )
            use_full_symbol = (
                meta is not None
                and sym_start is not None
                and sym_len is not None
                and sym_start < run.end
                and run.start < sym_start + sym_len
            )
            touched_start = max(run.start, sym_start) if use_full_symbol and sym_start is not None else run.start
            touched_end = min(run.end, sym_start + sym_len) if use_full_symbol and sym_start is not None and sym_len is not None else run.end
            touched_len = max(1, touched_end - touched_start)

            if use_full_symbol and meta is not None and sym_start is not None and sym_len is not None:
                merge_key = (meta.symbol, sym_start, sym_len, run.kind)
                if merge_key in merged_full_index:
                    prev_idx = merged_full_index[merge_key]
                    prev = rows[prev_idx]
                    new_start = min(prev.start, touched_start)
                    new_end = max(prev.end, touched_end)
                    new_changed = prev.changed_bytes + touched_len
                    new_runs = prev.run_count + 1
                    rows[prev_idx] = replace(
                        prev,
                        start=new_start,
                        end=new_end,
                        length=new_changed,
                        changed_bytes=new_changed,
                        run_count=new_runs,
                    )
                    continue

            scope_note = ""
            bytes_a: Optional[Tuple[int, ...]] = None
            bytes_b: Optional[Tuple[int, ...]] = None
            decode_addr = touched_start
            if use_full_symbol and definition is not None and sym_start is not None and sym_len is not None:
                cand_a = (
                    _extract_contiguous(mem_map_a, sym_start, sym_len)
                    if run.kind != KIND_ONLY_B
                    else None
                )
                cand_b = (
                    _extract_contiguous(mem_map_b, sym_start, sym_len)
                    if run.kind != KIND_ONLY_A
                    else None
                )
                a_ok = run.kind == KIND_ONLY_B or cand_a is not None
                b_ok = run.kind == KIND_ONLY_A or cand_b is not None
                if a_ok and b_ok:
                    bytes_a = cand_a
                    bytes_b = cand_b
                    decode_addr = sym_start
                    if touched_start != sym_start or touched_end != sym_start + sym_len:
                        scope_note = f"full symbol 0x{sym_start:08X}..0x{sym_start + sym_len:08X}"
                else:
                    use_full_symbol = False

            note_a = ""
            note_b = ""
            if not use_full_symbol:
                cap = (
                    _DIFF_BREAKDOWN_MAX_BYTES
                    if definition is not None
                    else _DIFF_BREAKDOWN_NO_A2L_MAX_BYTES
                )
                bytes_a = (
                    _extract_present_prefix(mem_map_a, touched_start, touched_len, cap)
                    if run.kind != KIND_ONLY_B
                    else None
                )
                bytes_b = (
                    _extract_present_prefix(mem_map_b, touched_start, touched_len, cap)
                    if run.kind != KIND_ONLY_A
                    else None
                )
                if touched_len > cap:
                    if bytes_a is not None:
                        note_a = f"first {len(bytes_a)} of {touched_len} B"
                    if bytes_b is not None:
                        note_b = f"first {len(bytes_b)} of {touched_len} B"

            dec_a = (
                decode_bytes_multi_base(
                    bytes_a, definition, a2l_data=a2l_data, entry_address=decode_addr
                )
                if bytes_a is not None
                else None
            )
            dec_b = (
                decode_bytes_multi_base(
                    bytes_b, definition, a2l_data=a2l_data, entry_address=decode_addr
                )
                if bytes_b is not None
                else None
            )
            val_kind = definition.kind if definition is not None else ""
            unit = (meta.unit if meta is not None else "") or ""
            sym_label = (
                meta.symbol
                if meta is not None
                else (target_name if target_name else "-")
            )
            a2l_summary = _format_a2l_meta_summary(meta)
            if scope_note:
                a2l_summary = (
                    f"{a2l_summary} [{scope_note}]"
                    if a2l_summary != "-"
                    else f"[{scope_note}]"
                )

            elem_diffs: Tuple[_ElementDiff, ...] = ()
            elem_omitted = 0
            axis_note = ""
            change_summary = ""
            if val_kind in ("array", "curve", "map"):
                elem_diffs, elem_omitted, n_chg, n_tot, axis_note = _extract_array_element_diffs(
                    bytes_a, bytes_b, definition, a2l_data, decode_addr
                )
                if n_chg > 0 and n_tot > 0:
                    change_summary = f"{n_chg}/{n_tot} elems"
                elif axis_note:
                    change_summary = "axis/header"
            elif val_kind == "text" and dec_a is not None and dec_b is not None:
                ta = dec_a.phys_str if dec_a.phys_str != "-" else dec_a.utf8_str
                tb = dec_b.phys_str if dec_b.phys_str != "-" else dec_b.utf8_str
                n_chg, n_tot = _count_text_char_changes(ta, tb)
                if n_chg > 0 and n_tot > 0:
                    change_summary = f"{n_chg}/{n_tot} chars"

            if use_full_symbol and meta is not None and sym_start is not None and sym_len is not None:
                merged_full_index[(meta.symbol, sym_start, sym_len, run.kind)] = len(rows)

            rows.append(
                _RunBreakdownRow(
                    index=len(rows) + 1,
                    start=touched_start,
                    end=touched_end,
                    length=touched_len,
                    kind=_kind_label(run.kind),
                    symbol=sym_label,
                    a2l_summary=a2l_summary,
                    scope_note=scope_note,
                    before_text=_format_multibase_compact(dec_a, extra_note=note_a, value_kind=val_kind),
                    after_text=_format_multibase_compact(dec_b, extra_note=note_b, value_kind=val_kind),
                    dec_a=dec_a,
                    dec_b=dec_b,
                    bytes_a=bytes_a,
                    bytes_b=bytes_b,
                    value_kind=val_kind,
                    unit=unit,
                    run_count=1,
                    changed_bytes=touched_len,
                    change_summary=change_summary,
                    elem_diffs=elem_diffs,
                    elem_diffs_omitted=elem_omitted,
                    axis_note=axis_note,
                    note_a=note_a,
                    note_b=note_b,
                )
            )
    return rows


def _format_scalar_delta_plain(
    before_text: str,
    after_text: str,
    *,
    a2l_summary: str = "",
) -> Tuple[str, str]:
    """Compute ``(plain_delta, css_class)`` for same-base scalar changes."""
    if "TAB_VERB" in str(a2l_summary or ""):
        return ("", "")
    phys_a = _extract_field_value(before_text, "Phys:")
    phys_b = _extract_field_value(after_text, "Phys:")
    if phys_a is not None or phys_b is not None:
        val_a = _parse_scalar_field(phys_a, allow_unit=True)
        val_b = _parse_scalar_field(phys_b, allow_unit=True)
    else:
        dec_a = _extract_field_value(before_text, "Dec:")
        dec_b = _extract_field_value(after_text, "Dec:")
        val_a = _parse_scalar_field(dec_a, allow_unit=False)
        val_b = _parse_scalar_field(dec_b, allow_unit=False)
    delta_str, tone = _format_numeric_delta_parts(val_a, val_b)
    if not delta_str:
        return ("", "")
    css_cls = {"pos": "delta-pos", "neg": "delta-neg", "mod": "delta-mod"}.get(tone, "delta-mod")
    return (delta_str, css_cls)


#: Report-local extra CSS for the A2L symbol diff breakdown (pure CSS custom properties; zero hex literals).
_DIFF_BREAKDOWN_EXTRA_CSS: str = (
    "#runs table.data th,#runs table.data td{padding:4px 8px;font-size:12px}"
    "#a2l-breakdown table.data{table-layout:fixed;width:100%}"
    "#a2l-breakdown table.data th,#a2l-breakdown table.data td{padding:5px 8px;vertical-align:top}"
    "#a2l-breakdown table.data>thead>tr>th:nth-child(1){width:34px}"
    "#a2l-breakdown table.data>thead>tr>th:nth-child(2){width:26%}"
    "#a2l-breakdown table.data>thead>tr>th:nth-child(3){width:29%}"
    "#a2l-breakdown table.data>thead>tr>th:nth-child(4){width:29%}"
    "#a2l-breakdown table.data>thead>tr>th:nth-child(5){width:13%}"
    ".sym-meta{font-size:11px;color:var(--muted);margin-top:2px;line-height:1.35;overflow-wrap:anywhere}"
    ".sym-sub{font:11px var(--font-mono);color:var(--muted);margin-top:2px}"
    ".ab-grid{display:grid;grid-template-columns:38px minmax(0,1fr);gap:2px 6px;font:11.5px/1.4 var(--font-mono);align-items:baseline;font-variant-ligatures:none}"
    ".ab-k{color:var(--muted);font-size:10px;text-transform:uppercase;white-space:nowrap}"
    ".ab-v{color:var(--text);overflow-wrap:anywhere}"
    ".ab-pri-a{font-weight:700;color:var(--err)}.ab-pri-b{font-weight:700;color:var(--ok)}"
    ".ab-sum{font:11.5px/1.4 var(--font-mono);color:var(--text)}"
    ".ab-sum-meta{color:var(--muted);font-size:10.5px;margin-top:1px}"
    ".ab-raw{margin-top:3px}"
    ".ab-raw summary{cursor:pointer;font:11px var(--font-sans);color:var(--accent);list-style:none}"
    ".ab-raw summary::-webkit-details-marker{display:none}"
    ".ab-raw summary::before{content:\"▸ \";font-size:10px}"
    ".ab-raw[open] summary::before{content:\"▾ \"}"
    ".ab-raw-body{margin-top:4px;padding:4px 6px;background:var(--surface-alt);border:1px solid var(--border);border-radius:4px}"
    ".elem-diff-tr td{background:var(--surface-alt) !important;padding:6px 10px 8px !important;border-bottom:1px solid var(--border-strong)}"
    ".elem-diffs-top{display:flex;flex-wrap:wrap;align-items:baseline;gap:6px 10px;margin-bottom:5px}"
    ".elem-diffs-hdr{color:var(--muted);font-weight:700;font-size:10.5px;text-transform:uppercase;letter-spacing:.03em}"
    "#a2l-breakdown table.elem-tbl{width:100%;max-width:680px;table-layout:auto;border-collapse:collapse;font:11.5px/1.35 var(--font-mono);font-variant-numeric:tabular-nums;background:var(--surface);border:1px solid var(--border);border-radius:4px}"
    "#a2l-breakdown table.elem-tbl th{background:var(--surface-alt);color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.03em;padding:3px 10px;border-bottom:1px solid var(--border);text-align:right;font-weight:700}"
    "#a2l-breakdown table.elem-tbl th:first-child,#a2l-breakdown table.elem-tbl td:first-child{text-align:left;width:88px}"
    "#a2l-breakdown table.elem-tbl td{padding:3px 10px;border-bottom:1px solid var(--border);text-align:right;white-space:nowrap}"
    "#a2l-breakdown table.elem-tbl tr:last-child td{border-bottom:none}"
    ".elem-idx{color:var(--accent);font-weight:700}.elem-a{color:var(--err)}.elem-b{color:var(--ok)}.elem-d{font-weight:600}"
    ".elem-more{margin-top:5px}"
    ".elem-more summary{cursor:pointer;font:11.5px var(--font-sans);color:var(--accent);padding:2px 0}"
    ".elem-more[open] summary{margin-bottom:5px}"
    ".elem-foot{font:11px var(--font-sans);color:var(--muted);margin-top:4px}"
)

#: Report-local extra CSS for multi-run merged hex window headers (pure CSS custom properties; zero hex literals).
_HEX_WINDOW_CHIPS_EXTRA_CSS: str = (
    ".win-syms{font:11.5px/1.45 var(--font-mono);color:var(--muted);margin:-4px 0 6px}"
    ".win-syms strong{color:var(--text);font-weight:600}"
    ".run-chips{display:flex;flex-wrap:wrap;gap:5px 6px;margin:0 0 8px}"
    ".run-chip{display:inline-flex;align-items:baseline;gap:5px;padding:2px 7px;border-radius:4px;"
    "border:1px solid var(--border);background:var(--surface-alt);font:11px/1.4 var(--font-mono);color:var(--text);white-space:nowrap}"
    ".run-chip-warn{border-left:3px solid var(--warn)}"
    ".run-chip-err{border-left:3px solid var(--err)}"
    ".run-chip-info{border-left:3px solid var(--info)}"
    ".run-chip-meta{color:var(--muted);font-size:10.5px}"
    ".run-chips-more{margin:0 0 8px}"
    ".run-chips-more summary{cursor:pointer;font:11.5px var(--font-sans);color:var(--accent);padding:2px 0}"
    ".run-chips-more[open] summary{margin-bottom:6px}"
)

_MAX_INLINE_WINDOW_RUN_CHIPS = 12
_INLINE_WINDOW_RUN_CHIPS_HEAD = 8


def _format_row_delta_md(row: _RunBreakdownRow) -> str:
    """Format a concise Markdown delta summary for one A2L breakdown row."""
    delta_s, _cls = _format_scalar_delta_plain(
        row.before_text, row.after_text, a2l_summary=row.a2l_summary
    )
    if delta_s:
        return delta_s
    if row.elem_diffs:
        shown = row.elem_diffs[:_MAX_MD_ELEM_DIFFS]
        chunks = [
            f"{ed.label} {ed.before}->{ed.after}" + (f" {ed.delta}" if ed.delta else "")
            for ed in shown
        ]
        more = (len(row.elem_diffs) - len(shown)) + row.elem_diffs_omitted
        suffix = f" (+{more} more)" if more > 0 else ""
        head = f"{row.change_summary}: " if row.change_summary else ""
        return head + "; ".join(chunks) + suffix
    if row.change_summary:
        return row.change_summary
    return "-"


def _a2l_run_breakdown_lines(rows: Sequence[_RunBreakdownRow]) -> List[str]:
    """Render Markdown ``## A2L & multi-base run breakdown`` table (R-BE.13)."""
    if not rows:
        return []
    out = [
        "## A2L & multi-base run breakdown",
        "",
        "| # | Range | Kind | Symbol | A2L metadata | Before (A) | After (B) | Delta |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        rng_detail = (
            f"0x{row.start:08X}-0x{row.end:08X} ({row.length} B, {row.run_count} runs)"
            if row.run_count > 1
            else f"0x{row.start:08X}-0x{row.end:08X} ({row.length} B)"
        )
        out.append(
            f"| {row.index} "
            f"| {rng_detail} "
            f"| {md_safe(row.kind, limit=40)} "
            f"| {md_safe(row.symbol, limit=120)} "
            f"| {md_safe(row.a2l_summary, limit=240)} "
            f"| {md_safe(row.before_text, limit=240)} "
            f"| {md_safe(row.after_text, limit=240)} "
            f"| {md_safe(_format_row_delta_md(row), limit=200)} |"
        )
    out.append("")
    return out


def _extract_field_value(text: str, prefix: str) -> Optional[str]:
    """Return the semicolon-delimited field value starting with ``prefix`` before any ``Text:`` segment."""
    for part in str(text or "").split(";"):
        stripped = part.strip()
        if stripped.startswith("Text:"):
            break
        if stripped.startswith(prefix):
            return stripped[len(prefix) :].strip()
    return None


def _parse_scalar_field(raw: Optional[str], *, allow_unit: bool) -> Optional[float]:
    """Parse one finite scalar value, rejecting strings, arrays, enums, and multi-token cells."""
    if not raw:
        return None
    if any(ch in raw for ch in ('"', "[", "]", ",", "(", ")", "=")):
        return None
    pattern = _PHYS_SCALAR_RE if allow_unit else _DEC_SCALAR_RE
    match = pattern.fullmatch(raw)
    if not match:
        return None
    try:
        val = float(match.group(1))
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) else None


def _format_scalar_delta_html(
    before_text: str,
    after_text: str,
    *,
    a2l_summary: str = "",
) -> str:
    """Compute same-base signed numeric delta and percent change for HTML A2L rows."""
    delta_str, css_cls = _format_scalar_delta_plain(
        before_text, after_text, a2l_summary=a2l_summary
    )
    if not delta_str:
        return "—"
    return f'<span class="{css_cls}">{escape_html(delta_str)}</span>'


def _html_inline_hex_diff(
    own: Optional[Tuple[int, ...]],
    other: Optional[Tuple[int, ...]],
    diff_cls: str,
    *,
    limit: int = 32,
) -> str:
    """Highlight differing byte tokens in rose/teal with zero raw HTML injection."""
    if not own:
        return "—"
    safe_cls = diff_cls if diff_cls in _VALID_DIFF_BYTE_CLASSES else "byte-del"
    parts: List[str] = []
    for i, b in enumerate(own[:limit]):
        tok = f"{int(b) & 0xFF:02X}"
        differs = other is None or i >= len(other) or (int(other[i]) & 0xFF) != (int(b) & 0xFF)
        parts.append(f'<span class="{safe_cls}">{tok}</span>' if differs else tok)
    out = " ".join(parts)
    if len(own) > limit:
        out += f' <span class="muted">… ({len(own)} B)</span>'
    return out


def _html_inline_text_diff(
    own_text: str, other_text: Optional[str], diff_cls: str
) -> str:
    """Highlight contiguous changed character spans in quoted text values."""
    safe_cls = diff_cls if diff_cls in _VALID_DIFF_BYTE_CLASSES else "byte-del"
    sa = _normalise(_strip_outer_quotes(own_text))
    if other_text is None:
        return f'&quot;<span class="{safe_cls}">{_esc(sa)}</span>&quot;'
    sb = _normalise(_strip_outer_quotes(other_text))
    chunks: List[str] = []
    run_chars: List[str] = []
    run_diff: Optional[bool] = None

    def _flush() -> None:
        if not run_chars:
            return
        escaped = _esc("".join(run_chars))
        chunks.append(f'<span class="{safe_cls}">{escaped}</span>' if run_diff else escaped)
        run_chars.clear()

    for idx, ch in enumerate(sa):
        is_diff = idx >= len(sb) or sb[idx] != ch
        if run_diff is not None and is_diff != run_diff:
            _flush()
        run_diff = is_diff
        run_chars.append(ch)
    _flush()
    return "&quot;" + "".join(chunks) + "&quot;"


def _split_bracket_items(text: str) -> Optional[Tuple[List[str], str]]:
    """Split ``"[a, b, c] unit"`` into ``(["a", "b", "c"], " unit")`` when balanced."""
    s = str(text or "").strip()
    if not s.startswith("["):
        return None
    close = s.rfind("]")
    if close <= 0:
        return None
    inner = s[1:close]
    suffix = s[close + 1 :]
    items = [part.strip() for part in inner.split(",")]
    return (items, suffix)


def _html_inline_array_diff(
    own_text: str, other_text: Optional[str], diff_cls: str
) -> str:
    """Highlight differing array elements inside ``[a, b, c]`` representations."""
    safe_cls = diff_cls if diff_cls in _VALID_DIFF_BYTE_CLASSES else "byte-del"
    parsed_own = _split_bracket_items(_normalise(own_text))
    if parsed_own is None:
        return _esc(_normalise(own_text))
    items_own, suffix_own = parsed_own
    parsed_other = _split_bracket_items(_normalise(other_text)) if other_text is not None else None
    items_other = parsed_other[0] if parsed_other is not None else None
    rendered: List[str] = []
    for idx, item in enumerate(items_own):
        esc_item = _esc(item)
        if item.startswith("…"):
            rendered.append(f'<span class="muted">{esc_item}</span>')
            continue
        differs = items_other is None or idx >= len(items_other) or items_other[idx] != item
        rendered.append(f'<span class="{safe_cls}">{esc_item}</span>' if differs else esc_item)
    return "[" + ", ".join(rendered) + "]" + _esc(suffix_own)


def _is_readable_ascii(data: Optional[Tuple[int, ...]]) -> bool:
    """Return True only when raw bytes resemble readable ASCII (>=3 bytes, >=75% printable)."""
    if not data:
        return False
    sample = [int(b) & 0xFF for b in data[:48]]
    while sample and sample[-1] == 0x00:
        sample.pop()
    if len(sample) < 3:
        return False
    printable = sum(1 for b in sample if 0x20 <= b <= 0x7E)
    return (printable / len(sample)) >= 0.75


def _parse_total_elems_from_summary(summary: str) -> Optional[int]:
    """Extract total element count from summaries like ``'18/64 elems'``."""
    parts = str(summary or "").strip().split()
    if len(parts) >= 2 and parts[1].startswith("elem") and "/" in parts[0]:
        try:
            total = int(parts[0].split("/", 1)[1])
            return total if total > 0 else None
        except ValueError:
            return None
    return None


def _html_array_value_cell(
    row: _RunBreakdownRow,
    dec_own: MultiBaseDecoded,
    dec_other: Optional[MultiBaseDecoded],
    bytes_own: Optional[Tuple[int, ...]],
    bytes_other: Optional[Tuple[int, ...]],
    diff_cls: str,
    note_own: str,
) -> str:
    """Render a compact Before (A) or After (B) cell for array / curve / map symbols."""
    has_phys = bool(dec_own.phys_str and dec_own.phys_str != "-")
    has_dec = bool(dec_own.dec_str and dec_own.dec_str != "-" and dec_own.dec_str != dec_own.phys_str)
    primary_label = "Phys" if has_phys else "Dec"
    primary_own = dec_own.phys_str if has_phys else dec_own.dec_str
    primary_other = (
        (dec_other.phys_str if has_phys else dec_other.dec_str)
        if dec_other is not None
        else None
    )
    norm_primary = _normalise(primary_own) if primary_own and primary_own != "-" else ""
    parsed = _split_bracket_items(norm_primary) if norm_primary else None
    n_bytes = len(bytes_own) if bytes_own else 0

    is_short = (
        parsed is not None
        and len(parsed[0]) <= _INLINE_ARRAY_COMPACT_MAX_ELEMS
        and not any(it.startswith("…") for it in parsed[0])
        and len(norm_primary) <= _INLINE_ARRAY_COMPACT_MAX_CHARS
    )

    if is_short:
        items: List[Tuple[str, str]] = [
            (primary_label, _html_inline_array_diff(primary_own, primary_other, diff_cls))
        ]
        if n_bytes and n_bytes <= 8:
            items.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=8)))
        if note_own:
            items.append(("Note", f'<span class="muted">{_esc(_normalise(note_own))}</span>'))
        cells = "".join(
            f'<span class="ab-k">{_esc(k)}:</span><span class="ab-v">{v_html}</span>'
            for k, v_html in items
        )
        raw_html = ""
        if n_bytes > 8 or has_dec:
            raw_items: List[Tuple[str, str]] = []
            if has_dec:
                d_other = dec_other.dec_str if dec_other is not None else None
                raw_items.append(("Dec", _html_inline_array_diff(dec_own.dec_str, d_other, diff_cls)))
            if n_bytes > 8:
                raw_items.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=_INLINE_HEX_LIMIT)))
            if raw_items:
                raw_cells = "".join(
                    f'<span class="ab-k">{_esc(k)}:</span><span class="ab-v">{v_html}</span>'
                    for k, v_html in raw_items
                )
                raw_html = (
                    f'<details class="ab-raw"><summary>Raw &amp; hex ({n_bytes} B)</summary>'
                    f'<div class="ab-raw-body"><div class="ab-grid">{raw_cells}</div></div></details>'
                )
        return f'<div class="ab-grid">{cells}</div>{raw_html}'

    # Long array / curve / map: concise 1-line summary + collapsible raw/hex details.
    total_elems = _parse_total_elems_from_summary(row.change_summary)
    headline = ""
    if parsed is not None:
        items_own, suffix_own = parsed
        clean_items = [it for it in items_own if not it.startswith("…")]
        truncated = len(clean_items) < len(items_own)
        if not truncated and total_elems is None:
            total_elems = len(clean_items)
        parsed_nums: List[float] = []
        if not truncated and clean_items:
            all_num = True
            for it in clean_items:
                try:
                    val = float(it)
                except ValueError:
                    all_num = False
                    break
                if not math.isfinite(val):
                    all_num = False
                    break
                parsed_nums.append(val)
            if all_num and parsed_nums:
                lo, hi = min(parsed_nums), max(parsed_nums)
                headline = f"range {lo:g}..{hi:g}{suffix_own}"
        if not headline:
            head_preview = ", ".join(clean_items[:3]) if clean_items else norm_primary[:36]
            ellipsis = ", …" if (truncated or len(clean_items) > 3) else ""
            headline = f"[{head_preview}{ellipsis}]{suffix_own}"
    elif norm_primary:
        headline = norm_primary[:40] + ("…" if len(norm_primary) > 40 else "")
    else:
        headline = f"{n_bytes} B"

    meta_bits: List[str] = []
    if total_elems is not None:
        meta_bits.append(f"{total_elems} elems")
    if n_bytes:
        meta_bits.append(f"{n_bytes} B")
    if note_own:
        meta_bits.append(_normalise(note_own))
    meta_html = (
        f'<div class="ab-sum-meta">{_esc(" · ".join(meta_bits))}</div>'
        if meta_bits
        else ""
    )

    raw_items_long: List[Tuple[str, str]] = []
    if has_phys:
        p_other = dec_other.phys_str if dec_other is not None else None
        raw_items_long.append(("Phys", _html_inline_array_diff(dec_own.phys_str, p_other, diff_cls)))
    if has_dec:
        d_other = dec_other.dec_str if dec_other is not None else None
        raw_items_long.append(("Dec", _html_inline_array_diff(dec_own.dec_str, d_other, diff_cls)))
    if bytes_own:
        raw_items_long.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=_INLINE_HEX_LIMIT)))
    raw_details = ""
    if raw_items_long:
        raw_cells = "".join(
            f'<span class="ab-k">{_esc(k)}:</span><span class="ab-v">{v_html}</span>'
            for k, v_html in raw_items_long
        )
        raw_details = (
            f'<details class="ab-raw"><summary>Values &amp; hex ({n_bytes} B)</summary>'
            f'<div class="ab-raw-body"><div class="ab-grid">{raw_cells}</div></div></details>'
        )
    return (
        f'<div class="ab-sum"><div>{_esc(headline)}</div>{meta_html}</div>'
        f"{raw_details}"
    )


def _html_ab_value_cell(row: _RunBreakdownRow, *, side: str) -> str:
    """Render an aligned multi-base Before (A) or After (B) cell."""
    is_a = side == "a"
    diff_cls = "byte-del" if is_a else "byte-add"
    pri_cls = "ab-pri-a" if is_a else "ab-pri-b"
    dec_own = row.dec_a if is_a else row.dec_b
    dec_other = row.dec_b if is_a else row.dec_a
    bytes_own = row.bytes_a if is_a else row.bytes_b
    bytes_other = row.bytes_b if is_a else row.bytes_a
    note_own = row.note_a if is_a else row.note_b
    raw_text = row.before_text if is_a else row.after_text

    if dec_own is None and dec_other is None:
        # Legacy 10-arg _RunBreakdownRow fallback (preserves exact text & tests).
        clean = _normalise(raw_text)
        if not clean or clean == "-":
            return '<span class="muted">—</span>'
        grid_parts: List[str] = []
        for seg in clean.split("; "):
            if ": " in seg:
                k, v = seg.split(": ", 1)
                grid_parts.append(
                    f'<span class="ab-k">{_esc(k)}:</span>'
                    f'<span class="ab-v">{_esc(v)}</span>'
                )
            else:
                grid_parts.append(
                    f'<span class="ab-k"></span><span class="ab-v">{_esc(seg)}</span>'
                )
        return '<div class="ab-grid">' + "".join(grid_parts) + "</div>"

    if dec_own is None:
        return '<span class="muted">(absent)</span>'

    vk = row.value_kind
    if vk in ("array", "curve", "map"):
        return _html_array_value_cell(
            row, dec_own, dec_other, bytes_own, bytes_other, diff_cls, note_own
        )

    items: List[Tuple[str, str]] = []
    raw_dec_details = ""
    if vk == "text":
        t_own = dec_own.phys_str if dec_own.phys_str != "-" else dec_own.utf8_str
        t_oth = (
            (dec_other.phys_str if dec_other.phys_str != "-" else dec_other.utf8_str)
            if dec_other is not None
            else None
        )
        items.append(("Text", _html_inline_text_diff(t_own, t_oth, diff_cls)))
        items.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=_INLINE_HEX_LIMIT)))
    elif vk in ("number", "enum"):
        if dec_own.phys_str and dec_own.phys_str != "-":
            p_other = dec_other.phys_str if dec_other is not None else None
            changed_p = p_other is None or p_other != dec_own.phys_str
            p_html = (
                f'<span class="{pri_cls}">{_esc(_normalise(dec_own.phys_str))}</span>'
                if changed_p
                else _esc(_normalise(dec_own.phys_str))
            )
            items.append(("Phys", p_html))
        if dec_own.dec_str and dec_own.dec_str != "-" and dec_own.dec_str != dec_own.phys_str:
            items.append(("Dec", _esc(_normalise(dec_own.dec_str))))
        items.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=_INLINE_HEX_LIMIT)))
    else:
        items.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=_INLINE_HEX_LIMIT)))
        if dec_own.dec_str and dec_own.dec_str != "-":
            if bytes_own is None or len(bytes_own) <= 8:
                items.append(("Dec", _esc(_normalise(dec_own.dec_str))))
            else:
                raw_dec_details = (
                    '<details class="ab-raw"><summary>Raw decimal</summary>'
                    '<div class="ab-raw-body"><div class="ab-grid">'
                    f'<span class="ab-k">Dec:</span><span class="ab-v">{_esc(_normalise(dec_own.dec_str))}</span>'
                    "</div></div></details>"
                )
        if dec_own.phys_str and dec_own.phys_str != "-":
            items.append(("Phys", _esc(_normalise(dec_own.phys_str))))
        if dec_own.utf8_str and dec_own.utf8_str != "-" and _is_readable_ascii(bytes_own):
            items.append(("Text", _esc(_normalise(dec_own.utf8_str))))

    if note_own:
        items.append(("Note", f'<span class="muted">{_esc(_normalise(note_own))}</span>'))

    cells = "".join(
        f'<span class="ab-k">{_esc(k)}:</span><span class="ab-v">{v_html}</span>'
        for k, v_html in items
    )
    return f'<div class="ab-grid">{cells}</div>{raw_dec_details}'


def _html_elem_diff_rows(diffs: Sequence[_ElementDiff]) -> str:
    """Render aligned ``<tr>`` rows for an ordered element-diff sub-table."""
    out: List[str] = []
    for ed in diffs:
        if ed.delta:
            d_cls = {"pos": "delta-pos", "neg": "delta-neg", "mod": "delta-mod"}.get(ed.tone, "delta-mod")
            delta_cell = f'<span class="{d_cls}">{_esc(ed.delta)}</span>'
        else:
            delta_cell = '<span class="muted">—</span>'
        out.append(
            "<tr>"
            f'<td class="elem-idx">{_esc(ed.label)}</td>'
            f'<td class="elem-a">{_esc(ed.before)}</td>'
            f'<td class="elem-b">{_esc(ed.after)}</td>'
            f'<td class="elem-d">{delta_cell}</td>'
            "</tr>"
        )
    return "".join(out)


def _html_elem_diff_subrow(row: _RunBreakdownRow) -> str:
    """Render an ordered, column-aligned changed-element table beneath a curve/map/array row."""
    hdr_bits = ['<span class="elem-diffs-hdr">Changed elements (A → B)</span>']
    if row.change_summary:
        hdr_bits.append(f'<span class="muted">{_esc(_normalise(row.change_summary))}</span>')
    if row.axis_note:
        hdr_bits.append(f'<span class="muted">({_esc(row.axis_note)})</span>')
    parts: List[str] = [f'<div class="elem-diffs-top">{"".join(hdr_bits)}</div>']

    if row.elem_diffs:
        head = row.elem_diffs[:_INLINE_ELEM_DIFF_ROWS]
        tail = row.elem_diffs[_INLINE_ELEM_DIFF_ROWS:]
        parts.append(
            '<table class="elem-tbl">'
            "<thead><tr><th>Index</th><th>Before (A)</th><th>After (B)</th><th>Delta</th></tr></thead>"
            f"<tbody>{_html_elem_diff_rows(head)}</tbody>"
            "</table>"
        )
        if tail:
            parts.append(
                '<details class="elem-more">'
                f"<summary>+{len(tail)} more changed elements ({len(row.elem_diffs)} listed)</summary>"
                f'<table class="elem-tbl"><tbody>{_html_elem_diff_rows(tail)}</tbody></table>'
                "</details>"
            )
    if row.elem_diffs_omitted > 0:
        parts.append(
            f'<div class="elem-foot">… +{row.elem_diffs_omitted} additional changed elements '
            f"(showing first {len(row.elem_diffs)}).</div>"
        )
    return '<tr class="elem-diff-tr"><td></td><td colspan="4">' + "".join(parts) + "</td></tr>"


def _html_a2l_run_breakdown(rows: Sequence[_RunBreakdownRow]) -> List[str]:
    """Render HTML ``A2L & multi-base run breakdown`` table with aligned A → B diffs."""
    if not rows:
        return []
    out = [
        '<section id="a2l-breakdown">',
        "<h2>A2L &amp; multi-base run breakdown</h2>",
        '<div class="table-wrap">',
        '<table class="data">',
        "<thead><tr><th>#</th><th>Symbol &amp; Range</th>"
        "<th>Before (A)</th><th>After (B)</th><th>Delta</th></tr></thead>",
        "<tbody>",
    ]
    for row in rows:
        tone = _HTML_KIND_TONE.get(row.kind, "neutral")
        delta_html = _format_scalar_delta_html(
            row.before_text, row.after_text, a2l_summary=row.a2l_summary
        )
        if delta_html == "—" and row.change_summary:
            delta_html = f'<span class="delta-mod">{_esc(_normalise(row.change_summary))}</span>'
        len_label = (
            f"{row.length} B · {row.run_count} runs"
            if row.run_count > 1
            else f"{row.length} B"
        )
        meta_html = (
            f'<div class="sym-meta">{_esc(_normalise(row.a2l_summary))}</div>'
            if row.a2l_summary and row.a2l_summary != "-"
            else ""
        )
        sym_cell = (
            f'<div class="sym">{_esc(_normalise(row.symbol))}</div>'
            f'<div class="sym-sub">{render_pill(_kind_label(row.kind), tone)} '
            f'<span class="addr">0x{row.start:08X}-0x{row.end:08X}</span> ({len_label})</div>'
            f"{meta_html}"
        )
        out.append(
            f"<tr><td>{row.index}</td>"
            f"<td>{sym_cell}</td>"
            f"<td>{_html_ab_value_cell(row, side='a')}</td>"
            f"<td>{_html_ab_value_cell(row, side='b')}</td>"
            f"<td>{delta_html}</td></tr>"
        )
        if row.elem_diffs or row.axis_note:
            out.append(_html_elem_diff_subrow(row))
    out.extend(["</tbody>", "</table>", "</div>", "</section>"])
    return out


def _prepare_check_addendum(
    check_spec: ChangeDocument,
    check_spec_name: str,
    symbol_addresses: Sequence[Tuple[int, ...]],
    *,
    mem_map_a: Optional[Dict[int, int]] = None,
    mem_map_b: Optional[Dict[int, int]] = None,
    a2l_data: Optional[dict] = None,
) -> _PreparedCheckAddendum:
    """Shared structured builder for Markdown & HTML ``## Checks`` (R-BE.14, R-E3-4/8)."""
    spec_display = check_spec_name if check_spec_name else "(unnamed check spec)"
    entries = check_spec.entries
    if not entries:
        return _PreparedCheckAddendum(
            spec_display=spec_display,
            entry_count=0,
            declared_rows=(),
            live_rows=(),
            summary_a=(0, 0, 0),
            summary_b=(0, 0, 0),
        )

    names_by_address: Dict[int, str] = {}
    spans: List[Tuple[int, int, str]] = []
    for item in symbol_addresses:
        if len(item) == 3:
            s_start, s_end, nm = item
            names_by_address[s_start] = nm
            spans.append((s_start, s_end, nm))
        else:
            addr, nm = item
            names_by_address[addr] = nm

    def _resolve_field_name(entry, index: int) -> str:
        nm = names_by_address.get(entry.address)
        if nm is not None:
            return nm
        sym = getattr(entry, "symbol", None)
        if isinstance(sym, str) and sym.strip():
            return sym.strip()
        for s_start, s_end, s_name in spans:
            if s_start <= entry.address < s_end:
                return s_name
        return f"entry {index}"

    declared: List[_CheckDeclaredRow] = []
    field_names: List[str] = []
    for index, entry in enumerate(entries, start=1):
        fname = _resolve_field_name(entry, index)
        field_names.append(fname)
        expected = " ".join(f"{byte:02X}" for byte in entry.encoded_bytes)
        declared.append(
            _CheckDeclaredRow(
                index=index,
                field_name=fname,
                address=entry.address,
                expected_hex=expected,
            )
        )

    live_rows: List[_CheckLiveRow] = []
    pass_a = fail_a = unchk_a = 0
    pass_b = fail_b = unchk_b = 0
    if mem_map_a is not None or mem_map_b is not None:
        a2l_index: Optional[A2lLookupIndex] = (
            build_a2l_lookup_index(a2l_data) if isinstance(a2l_data, dict) else None
        )
        if a2l_index is not None:
            preload_definitions(
                a2l_index,
                [
                    getattr(e, "symbol", None) or fn
                    for e, fn in zip(entries, field_names)
                ],
            )
        for index, (entry, fname) in enumerate(zip(entries, field_names), start=1):
            exp_bytes = tuple(int(b) & 0xFF for b in entry.encoded_bytes)
            n = len(exp_bytes)
            actual_a = (
                _extract_contiguous(mem_map_a, entry.address, n)
                if mem_map_a is not None and n > 0
                else None
            )
            actual_b = (
                _extract_contiguous(mem_map_b, entry.address, n)
                if mem_map_b is not None and n > 0
                else None
            )
            if actual_a is None:
                verdict_a = "UNCHECKABLE"
                unchk_a += 1
            elif actual_a == exp_bytes:
                verdict_a = "PASS"
                pass_a += 1
            else:
                verdict_a = "FAIL"
                fail_a += 1
            if actual_b is None:
                verdict_b = "UNCHECKABLE"
                unchk_b += 1
            elif actual_b == exp_bytes:
                verdict_b = "PASS"
                pass_b += 1
            else:
                verdict_b = "FAIL"
                fail_b += 1

            meta: Optional[A2lMeta] = None
            definition = None
            if a2l_index is not None:
                meta, definition = resolve_a2l_meta(
                    a2l_index,
                    symbol=getattr(entry, "symbol", None) or fname,
                    address=entry.address,
                    length=max(1, n),
                )
            exp_slice = exp_bytes[:_DIFF_BREAKDOWN_MAX_BYTES]
            a_slice = (
                actual_a[:_DIFF_BREAKDOWN_MAX_BYTES] if actual_a is not None else None
            )
            b_slice = (
                actual_b[:_DIFF_BREAKDOWN_MAX_BYTES] if actual_b is not None else None
            )
            dec_exp = decode_bytes_multi_base(
                exp_slice, definition, a2l_data=a2l_data, entry_address=entry.address
            )
            dec_a = (
                decode_bytes_multi_base(
                    a_slice, definition, a2l_data=a2l_data, entry_address=entry.address
                )
                if a_slice is not None
                else None
            )
            dec_b = (
                decode_bytes_multi_base(
                    b_slice, definition, a2l_data=a2l_data, entry_address=entry.address
                )
                if b_slice is not None
                else None
            )
            live_rows.append(
                _CheckLiveRow(
                    index=index,
                    field_name=meta.symbol if meta is not None else fname,
                    address=entry.address,
                    expected_text=_format_multibase_compact(dec_exp),
                    image_a_text=_format_multibase_compact(dec_a),
                    verdict_a=verdict_a,
                    image_b_text=_format_multibase_compact(dec_b),
                    verdict_b=verdict_b,
                    a2l_summary=_format_a2l_meta_summary(meta),
                )
            )

    return _PreparedCheckAddendum(
        spec_display=spec_display,
        entry_count=len(entries),
        declared_rows=tuple(declared),
        live_rows=tuple(live_rows),
        summary_a=(pass_a, fail_a, unchk_a),
        summary_b=(pass_b, fail_b, unchk_b),
    )


def _check_addendum_lines(
    check_spec: ChangeDocument,
    check_spec_name: str,
    symbol_addresses: Sequence[Tuple[int, ...]],
    *,
    mem_map_a: Optional[Dict[int, int]] = None,
    mem_map_b: Optional[Dict[int, int]] = None,
    a2l_data: Optional[dict] = None,
) -> List[str]:
    """Build the check-spec addendum of the A2B diff report (LLR-010.2, R-BE.14)."""
    prepared = _prepare_check_addendum(
        check_spec,
        check_spec_name,
        symbol_addresses,
        mem_map_a=mem_map_a,
        mem_map_b=mem_map_b,
        a2l_data=a2l_data,
    )
    out = ["## Checks", ""]
    name = (
        md_safe(check_spec_name, limit=120)
        if check_spec_name
        else "(unnamed check spec)"
    )
    out.append(f"- Check spec: `{name}`")
    out.append(
        f"- Declared fields: {prepared.entry_count} "
        f"(0 byte changes — image never modified)"
    )
    out.append("")
    if not prepared.declared_rows:
        out.append("No declared fields.")
        out.append("")
        return out
    # R-E3-2: preserve leading 6 lines + 4-column declared-fields table for TC-B94-16.
    out.append("| # | Field | Address | Expected |")
    out.append("|---|---|---|---|")
    for row in prepared.declared_rows:
        out.append(
            f"| {row.index} "
            f"| {md_safe(row.field_name, limit=120)} "
            f"| 0x{row.address:08X} "
            f"| {row.expected_hex} |"
        )
    out.append("")
    if prepared.live_rows:
        pa, fa, ua = prepared.summary_a
        pb, fb, ub = prepared.summary_b
        out.extend(
            [
                "### Live A / B evaluation",
                "",
                f"- Image A: {pa} PASS / {fa} FAIL / {ua} UNCHECKABLE; "
                f"Image B: {pb} PASS / {fb} FAIL / {ub} UNCHECKABLE",
                "",
                "| # | Field | Address | Expected (4-base) | Image A | Verdict A "
                "| Image B | Verdict B | A2L |",
                "|---|---|---|---|---|---|---|---|---|",
            ]
        )
        for row in prepared.live_rows:
            out.append(
                f"| {row.index} "
                f"| {md_safe(row.field_name, limit=120)} "
                f"| 0x{row.address:08X} "
                f"| {md_safe(row.expected_text, limit=240)} "
                f"| {md_safe(row.image_a_text, limit=240)} "
                f"| {row.verdict_a} "
                f"| {md_safe(row.image_b_text, limit=240)} "
                f"| {row.verdict_b} "
                f"| {md_safe(row.a2l_summary, limit=240)} |"
            )
        out.append("")
    return out


def generate_diff_report(
    comparison: ComparisonResult,
    *,
    mem_map_a: Dict[int, int],
    mem_map_b: Dict[int, int],
    project_dir: Optional[Path] = None,
    dest_input: Optional[str] = None,
    a2l_records: Optional[Sequence[dict]] = None,
    mac_records: Optional[Sequence[dict]] = None,
    a2l_data: Optional[dict] = None,
    context_bytes: int = REPORT_CONTEXT_BYTES_DEFAULT,
    now_fn: Optional[NowFn] = None,
    provenance: Optional[BeforeAfterProvenance] = None,
    linkage_entries: Optional[Sequence["ChangeSummaryEntry"]] = None,
    filename_stem: Optional[str] = None,
    report_filter: Optional["ReportFilterMatcher"] = None,
    flow_changes: Optional["FlowChangeAttribution"] = None,
    check_spec: Optional[ChangeDocument] = None,
    check_spec_name: str = "",
) -> DiffReportResult:
    """
    Summary:
        Generate one COMPLETE Markdown diff report for a completed comparison
        (HLR-004 / LLR-004.3) and return a :class:`DiffReportResult` carrying
        the written path, or a diagnostic-bearing refusal when the no-project
        destination fails validation (LLR-004.6). The written file is complete
        — every run present, no cap, no byte truncation, no ``TRUNCATED`` marker
        (G-9) — unless a ``report_filter`` restricts the item scope under the
        LLR-054.3 audit header. Headless; performs no logging (LLR-004.5).

    Args:
        comparison (ComparisonResult): The §6.2 C-9 result from
            ``compare_service`` (increment I2). A refused comparison is still
            reportable (its run table states the images are identical / empty).
        mem_map_a (Dict[int, int]): Image A's memory map (the engine input);
            the hex-window source for image A.
        mem_map_b (Dict[int, int]): Image B's memory map; the hex-window source
            for image B.
        project_dir (Optional[Path]): The active project work area — when given
            the report is written to ``<project_dir>/reports/`` inside
            ``.s19tool/`` (LLR-004.1).
        dest_input (Optional[str]): The operator-supplied destination directory
            for the no-project branch (LLR-004.6, G-8). Required when
            ``project_dir`` is ``None``; ignored otherwise. There is NO
            implicit default.
        a2l_records (Optional[Sequence[dict]]): Enriched A2L tags for
            best-effort run annotation (LLR-004.4); ``None`` -> no A2L
            annotation (non-gating).
        mac_records (Optional[Sequence[dict]]): MAC records for best-effort run
            annotation; ``None`` -> no MAC annotation (non-gating).
        context_bytes (int): ± surrounding bytes per run hex window.
        now_fn (Optional[NowFn]): Injectable UTC clock; ``None`` resolves to
            ``datetime.now(timezone.utc)``.
        provenance (Optional[BeforeAfterProvenance]): The before/after
            save-back identities (LLR-038.1, batch-24); when given a
            ``## Before/after provenance`` section renders after the header.
            When omitted the written output is BYTE-IDENTICAL to the
            pre-batch-24 behavior.
        linkage_entries (Optional[Sequence[ChangeSummaryEntry]]): The applied
            summary's per-entry records (LLR-038.1); when given (even empty)
            a ``## Change-entry linkage`` table renders after the provenance
            slot — cells ``_md_cell``-sanitized (S-F2), ``before_bytes=None``
            as an explicit marker. Omitted -> no section, output unchanged.
        filename_stem (Optional[str]): Filename kind-stem override
            (LLR-038.1) for the before/after composer's own scheme (I4);
            ``None`` keeps the ``diff-report`` scheme unchanged.
        report_filter (Optional[ReportFilterMatcher]): The resolved report
            filter (LLR-053.7 / LLR-054.1, batch-35) — the ONLY filter
            object crossing this boundary. When given: linkage rows and run
            sections restrict to matching items (LLR-054.2, D-5
            filter-then-merge), the LLR-054.3 audit header renders as the
            first block after the title (S-F6), and a zero-match section
            body becomes the loud notice. ``None`` (the default) leaves the
            output BYTE-IDENTICAL to the pre-batch-35 behavior (LLR-054.4).
        flow_changes (Optional[FlowChangeAttribution]): batch-95 inc-004b
            (LLR-143.2) — the OWN record of the flow run that produced this
            diff's image B (:func:`flow_change_attribution`). When given, a
            ``## Flow change attribution`` section renders after the run
            sections: every flow change is referenced (each differing run
            attributed to the entries that produced it by address-range
            intersection; applied entries with no diff appear as ``(no
            diff)``; skipped/blocked records and named refusals are listed
            as such — never silently dropped), attributed against the
            FILTER-MATCHED runs so it can never contradict the run table.
            ``None`` (the shipped default) leaves the output BYTE-IDENTICAL
            to the pre-change-5c behavior — a B that is NOT a flow product.
        check_spec (Optional[ChangeDocument]): The check spec loaded into
            the A2B Diff (batch-94, LLR-010.2) — when given, a ``## Checks``
            addendum appends the declared fields to the report (file-derived
            values md_safe-scrubbed). ``None`` (the default) leaves the
            output BYTE-IDENTICAL to the pre-batch-94 behavior.
        check_spec_name (str): The bare spec file name for the addendum
            header (file-derived — scrubbed by the addendum builder).

    Returns:
        DiffReportResult: ``written=True`` with the path on success, or
        ``written=False`` with diagnostics naming the rejected no-project
        destination (LLR-004.6). Never raises for a bad destination.

    Raises:
        FileExistsError: When 100 diff reports already exist for the same
            second in the resolved directory — never a silent overwrite (M-5).

    Data Flow:
        - Resolve the destination (:func:`_resolve_destination`): project ->
          ``reports/`` under ``.s19tool/``; no-project -> validate the
          operator directory, refusing (no write) on an empty/invalid/missing
          path (LLR-004.6).
        - Build the filename with the no-silent-overwrite collision counter
          (:func:`_diff_report_filename`, M-5) in the resolved directory.
        - Classify items once (:func:`_apply_report_filter`, LLR-054.2) —
          the identity when ``report_filter`` is ``None``.
        - Emit header (+ audit header when filtered, S-F6) -> optional
          provenance/linkage sections (LLR-038.1) -> stats (always COMPLETE,
          D-2) -> run table -> hex windows over the in-scope runs +
          ```diff cue, then write once.

    Dependencies:
        Uses:
            - _resolve_destination / _diff_report_filename
            - _header_lines / _provenance_lines / _linkage_table_lines
            - _stats_lines / _run_table_lines / _hex_windows_lines
            - _apply_report_filter / _audit_header_lines /
              _filter_display_name / _zero_match_notice (batch-35)
        Used by:
            - s19_app.tui.app.S19TuiApp (increment I4)
            - s19_app.tui.services.before_after_service
            - tests/test_diff_report_service.py

    Example:
        >>> # see tests/test_diff_report_service.py for executable usage
    """
    dest_dir, diagnostics = _resolve_destination(project_dir, dest_input)
    if dest_dir is None:
        return DiffReportResult(path=None, written=False, diagnostics=diagnostics)

    clock = now_fn if now_fn is not None else _default_now
    generated_at = clock()
    filename = _diff_report_filename(
        dest_dir,
        generated_at,
        ".md",
        stem=filename_stem if filename_stem is not None else "diff-report",
    )

    if a2l_data is not None:
        a2l_source = (
            a2l_records
            if a2l_records is not None
            else (a2l_data.get("tags") if isinstance(a2l_data, dict) else None)
        )
        symbol_addresses: Sequence[Tuple[int, ...]] = _artifact_spans_with_names(
            a2l_source
        ) + _artifact_spans_with_names(mac_records)
    else:
        symbol_addresses = _artifact_addresses_with_names(
            a2l_records
        ) + _artifact_addresses_with_names(mac_records)

    filtered_runs, filtered_entries, zero_runs, zero_entries = (
        _apply_report_filter(comparison, linkage_entries, report_filter)
    )

    lines: List[str] = []
    title = "Before/after report" if provenance is not None else "Diff report"
    header = _header_lines(comparison, generated_at, title)
    if report_filter is None:
        lines.extend(header)
    else:
        lines.extend(header[:2])  # title + blank — audit header follows (S-F6)
        lines.extend(
            _audit_header_lines(
                _filter_display_name(report_filter),
                (len(filtered_entries), len(linkage_entries))
                if linkage_entries is not None
                else None,
                (len(filtered_runs), len(comparison.runs)),
            )
        )
        lines.extend(header[2:])
    if provenance is not None:
        lines.extend(_provenance_lines(provenance))
    if linkage_entries is not None:
        if zero_entries:
            lines.extend(
                [
                    "## Change-entry linkage",
                    "",
                    _zero_match_notice(len(linkage_entries)),
                    "",
                ]
            )
        else:
            lines.extend(_linkage_table_lines(filtered_entries))
    lines.extend(_stats_lines(comparison))
    if zero_runs:
        notice = _zero_match_notice(len(comparison.runs))
        lines.extend(["## Runs", "", notice, ""])
        lines.extend(["## Hex windows", "", notice, ""])
    else:
        lines.extend(
            _run_table_lines(comparison, symbol_addresses, runs=filtered_runs)
        )
        if a2l_data is not None:
            active_runs = (
                filtered_runs if filtered_runs is not None else comparison.runs
            )
            if active_runs:
                breakdown_rows = _prepare_run_breakdown(
                    active_runs, mem_map_a, mem_map_b, symbol_addresses, a2l_data
                )
                lines.extend(_a2l_run_breakdown_lines(breakdown_rows))
        lines.extend(
            _hex_windows_lines(
                comparison, mem_map_a, mem_map_b, context_bytes,
                runs=filtered_runs,
            )
        )
    if flow_changes is not None:
        # batch-95 inc-004b (LLR-143.2): the flow-change census rides the
        # filtered runs — the attribution of a run the table does not show
        # would contradict the document it sits in. Unfiltered, ``None``
        # passes through (:func:`_apply_report_filter`'s byte-identity), so
        # resolve it to the whole comparison exactly like the run table does.
        census_runs = (
            filtered_runs if filtered_runs is not None else comparison.runs
        )
        lines.extend(_flow_change_attribution_lines(flow_changes, census_runs))
    if check_spec is not None:
        # batch-94 (LLR-010.2): the check-spec addendum rides the report end,
        # after the run table / hex windows and the flow-change attribution,
        # independent of the run scope.
        lines.extend(
            _check_addendum_lines(
                check_spec,
                check_spec_name,
                symbol_addresses,
                mem_map_a=mem_map_a,
                mem_map_b=mem_map_b,
                a2l_data=a2l_data,
            )
        )

    target = dest_dir / filename
    _write_report(target, "\n".join(lines))
    return DiffReportResult(path=target, written=True, diagnostics=[])


# ---------------------------------------------------------------------------
# HTML export (LLR-004.7, G-9) — self-contained, html.escape-d, no script /
# external resource; COMPLETE (no cap / truncation).
# ---------------------------------------------------------------------------


def _esc(value: object) -> str:
    """Escape ``value`` for safe HTML embedding via stdlib ``html.escape``."""
    return html.escape(str(value), quote=True)


def _html_header(
    comparison: ComparisonResult, generated_at: datetime, title: str
) -> List[str]:
    """Build executive HTML header (index 0) and Image A/B provenance cards (index 1)."""
    ts_str = format_report_utc(generated_at)
    stats = comparison.stats
    total_runs = sum(stats.run_counts.get(k, 0) for k in DIFF_KIND_DOMAIN)
    total_bytes = sum(stats.byte_counts.get(k, 0) for k in DIFF_KIND_DOMAIN)
    stamp_text = (
        "IDENTICAL · 0 B DELTA"
        if total_runs == 0
        else f"{total_runs} RUNS · {total_bytes} B DELTA"
    )
    stamp_tone = "ok" if total_runs == 0 else "warn"
    eyebrow = "Before / After Save-Back Report" if "Before/after" in title else "A2B Image Diff Report"

    header_html = render_report_header(
        eyebrow=eyebrow,
        title=title,
        meta_items=[
            ("Generated (UTC)", ts_str),
            ("Runs", str(total_runs)),
            ("Delta bytes", f"{total_bytes} B"),
        ],
        stamp_text=stamp_text,
        stamp_tone=stamp_tone,
    )

    def _usage_text(usage) -> str:
        if usage is None:
            return "none"

        def _note(note) -> str:
            if note.status == "absent":
                return "absent"
            return f"{note.status} ({note.covered}/{note.total})"

        return f"summary={usage.summary}; a2l={_note(usage.a2l)}; mac={_note(usage.mac)}"

    def _image_card(label: str, image, usage) -> str:
        variant = f" variant={_strip_ctl(image.variant_id)}" if image.variant_id else ""
        shown = _strip_ctl(image.label) if image.label else "(unnamed)"
        ident = f"Image {label}: {shown} [{image.source_kind}{variant}]"
        art_line = f"Image {label} artifacts: {_usage_text(usage)}"
        return (
            '<div class="prov-card">'
            f'<div class="prov-card-title"><span>{_esc(ident)}</span></div>'
            '<div class="prov-row"><span class="prov-k">Path</span>'
            f'<span class="prov-v"><code>{_esc(_strip_ctl(image.path))}</code></span></div>'
            '<div class="prov-row"><span class="prov-k">Parse errors</span>'
            f'<span class="prov-v">parse-errors={_esc(image.parse_error_count)}</span></div>'
            '<div class="prov-row"><span class="prov-k">Artifacts</span>'
            f'<span class="prov-v">{_esc(art_line)}</span></div>'
            "</div>"
        )

    prov_grid = (
        '<div class="prov-grid">'
        + _image_card("A", comparison.image_a, comparison.notes.get("image_a"))
        + _image_card("B", comparison.image_b, comparison.notes.get("image_b"))
        + "</div>"
    )
    return [header_html, prov_grid]


def _html_audit_header(
    filter_name: str,
    linkage_counts: Optional[Tuple[int, int]],
    run_counts: Tuple[int, int],
) -> List[str]:
    """Build the S-F6 HTML audit callout rendered immediately after ``<header>``."""
    items = [f"<li>Filter file: {_esc(_strip_ctl(filter_name))}</li>"]
    if linkage_counts is not None:
        shown, total = linkage_counts
        items.append(
            f"<li>Linkage entries: shown {shown} of {total} (hidden {total - shown})</li>"
        )
    shown, total = run_counts
    items.append(f"<li>Runs: shown {shown} of {total} (hidden {total - shown})</li>")
    items.append("<li>Context note: matched windows may include adjacent context addresses.</li>")
    return [render_callout("Report filter applied", "<ul>" + "".join(items) + "</ul>", tone="info")]


def _html_provenance(provenance: BeforeAfterProvenance) -> List[str]:
    """Build the HTML before/after provenance section with verbatim caller ``applied_at_utc``."""
    doc = (
        f"<code>{_esc(_strip_ctl(provenance.change_doc_path))}</code>"
        if provenance.change_doc_path is not None
        else "(in-memory document)"
    )
    return [
        '<section id="provenance">',
        "<h2>Before/after provenance</h2>",
        '<div class="prov-card">',
        '<div class="prov-row"><span class="prov-k">Original image (before)</span>'
        f'<span class="prov-v"><code>{_esc(_strip_ctl(provenance.original_path))}</code></span></div>',
        '<div class="prov-row"><span class="prov-k">Saved patched image (after)</span>'
        f'<span class="prov-v"><code>{_esc(_strip_ctl(provenance.saved_path))}</code></span></div>',
        '<div class="prov-row"><span class="prov-k">Applied (UTC)</span>'
        f'<span class="prov-v">{_esc(_strip_ctl(provenance.applied_at_utc))}</span></div>',
        f'<div class="prov-row"><span class="prov-k">Change document</span><span class="prov-v">{doc}</span></div>',
        "</div>",
        "</section>",
    ]


def _disposition_pill(disposition: str) -> str:
    clean = _strip_ctl(disposition)
    low = clean.lower()
    tone = "ok" if low == "applied" else ("err" if low in ("refused", "failed", "error") else "warn")
    return render_pill(clean, tone)


def _html_linkage(entries: Sequence["ChangeSummaryEntry"]) -> List[str]:
    """Build the HTML per-entry change-linkage table with semantic disposition pills."""
    lines = ['<section id="linkage">', "<h2>Change-entry linkage</h2>"]
    if not entries:
        lines.extend(["<p>No entries.</p>", "</section>"])
        return lines
    lines.extend(
        [
            '<div class="table-wrap">',
            '<table class="data">',
            "<thead><tr><th>#</th><th>Type</th><th>Start</th><th>End</th>"
            "<th>Disposition</th><th>Linkage</th><th>Symbol</th>"
            "<th>Before</th><th>After</th></tr></thead>",
            "<tbody>",
        ]
    )
    for index, entry in enumerate(entries, start=1):
        entry_symbol = entry.symbol or entry.linkage_symbol
        symbol = (
            _esc(_strip_ctl(entry_symbol))
            if entry_symbol is not None
            else "-"
        )
        lines.append(
            f"<tr><td>{index}</td><td>{_esc(_strip_ctl(entry.entry_type))}</td>"
            f"<td>0x{entry.address_start:08X}</td>"
            f"<td>0x{entry.address_end:08X}</td>"
            f"<td>{_disposition_pill(entry.disposition)}</td>"
            f"<td>{_esc(_strip_ctl(entry.linkage))}</td>"
            f"<td>{symbol}</td>"
            f"<td>{_esc(_bytes_cell(entry.before_bytes))}</td>"
            f"<td>{_esc(_bytes_cell(entry.after_bytes))}</td></tr>"
        )
    lines.extend(["</tbody>", "</table>", "</div>", "</section>"])
    return lines


def _html_stats(comparison: ComparisonResult) -> List[str]:
    """Build HTML statistics KPI strip, SVG diff-classification bar, and table."""
    stats = comparison.stats
    ch_b = stats.byte_counts.get(KIND_CHANGED, 0)
    oa_b = stats.byte_counts.get(KIND_ONLY_A, 0)
    ob_b = stats.byte_counts.get(KIND_ONLY_B, 0)
    ch_r = stats.run_counts.get(KIND_CHANGED, 0)
    oa_r = stats.run_counts.get(KIND_ONLY_A, 0)
    ob_r = stats.run_counts.get(KIND_ONLY_B, 0)
    total_r = ch_r + oa_r + ob_r
    total_b = ch_b + oa_b + ob_b

    lines = [
        '<section id="statistics">',
        "<h2>Statistics</h2>",
        render_kpi_strip(
            [
                KpiCard("Changed bytes", f"{ch_b} B", f"{ch_r} runs", "warn" if ch_b else "neutral"),
                KpiCard("Only in A", f"{oa_b} B", f"{oa_r} runs", "err" if oa_b else "neutral"),
                KpiCard("Only in B", f"{ob_b} B", f"{ob_r} runs", "info" if ob_b else "neutral"),
                KpiCard("Total runs", str(total_r), f"{total_b} B total", "ok" if total_r == 0 else "accent"),
            ]
        ),
        render_stacked_bar_svg(
            [
                BarSegment("Changed", ch_b, "svg-warn"),
                BarSegment("Only in A", oa_b, "svg-err"),
                BarSegment("Only in B", ob_b, "svg-info"),
            ],
            total_label=f"{total_b} B across {total_r} runs",
            aria_label="Diff byte breakdown",
        ),
        '<div class="table-wrap">',
        '<table class="data">',
        "<thead><tr><th>Classification</th><th>Runs</th><th>Bytes</th></tr></thead>",
        "<tbody>",
    ]
    for kind in DIFF_KIND_DOMAIN:
        tone = _HTML_KIND_TONE.get(kind, "neutral")
        lines.append(
            f"<tr><td>{render_pill(_kind_label(kind), tone)}</td>"
            f"<td>{_esc(stats.run_counts.get(kind, 0))}</td>"
            f"<td>{_esc(stats.byte_counts.get(kind, 0))}</td></tr>"
        )
    lines.extend(["</tbody>", "</table>", "</div>", "</section>"])
    return lines


def _html_run_rows(
    comparison: ComparisonResult,
    symbol_addresses: Sequence[Tuple[int, ...]],
    runs: Optional[Sequence[DiffRun]] = None,
) -> List[str]:
    """Build the HTML run table with semantic pills and plain ``<td>`` address/symbol cells."""
    runs = comparison.runs if runs is None else runs
    lines = ['<section id="runs">', "<h2>Runs</h2>"]
    if not runs:
        lines.extend(["<p>No differing runs. Images are identical.</p>", "</section>"])
        return lines
    lines.extend(
        [
            '<div class="table-wrap">',
            '<table class="data">',
            "<thead><tr><th>Start</th><th>End</th><th>Length</th>"
            "<th>Classification</th><th>Symbols</th></tr></thead>",
            "<tbody>",
        ]
    )
    for run in runs:
        tone = _HTML_KIND_TONE.get(run.kind, "neutral")
        lines.append(
            f"<tr><td>0x{run.start:08X}</td><td>0x{run.end:08X}</td>"
            f"<td>{_esc(run.length)}</td>"
            f"<td>{render_pill(_kind_label(run.kind), tone)}</td>"
            f"<td>{_esc(_strip_ctl(_annotate_run(run, symbol_addresses)))}</td></tr>"
        )
    lines.extend(["</tbody>", "</table>", "</div>", "</section>"])
    return lines


def _verdict_pill_html(verdict: str) -> str:
    low = str(verdict or "").strip().lower()
    if low == "pass":
        return render_pill("PASS", "ok", glyph="✓")
    if low == "fail":
        return render_pill("FAIL", "err", glyph="✗")
    return render_pill("UNCHECKABLE", "warn", glyph="▲")


def _html_check_addendum(
    check_spec: ChangeDocument,
    check_spec_name: str,
    symbol_addresses: Sequence[Tuple[int, ...]],
    *,
    mem_map_a: Optional[Dict[int, int]] = None,
    mem_map_b: Optional[Dict[int, int]] = None,
    a2l_data: Optional[dict] = None,
) -> List[str]:
    """Build strictly well-formed HTML ``Checks`` addendum from structured rows."""
    prepared = _prepare_check_addendum(
        check_spec,
        check_spec_name,
        symbol_addresses,
        mem_map_a=mem_map_a,
        mem_map_b=mem_map_b,
        a2l_data=a2l_data,
    )
    out: List[str] = [
        '<section id="checks">',
        "<h2>Checks</h2>",
        "<ul>",
        f"<li>Check spec: <code>{_esc(_normalise(prepared.spec_display))}</code></li>",
        f"<li>Declared fields: {prepared.entry_count} (0 byte changes. Image unchanged.)</li>",
        "</ul>",
    ]
    if not prepared.declared_rows:
        out.extend(["<p>No declared fields.</p>", "</section>"])
        return out
    out.extend(
        [
            '<div class="table-wrap">',
            '<table class="data">',
            "<thead><tr><th>#</th><th>Field</th><th>Address</th><th>Expected</th></tr></thead>",
            "<tbody>",
        ]
    )
    for row in prepared.declared_rows:
        out.append(
            f"<tr><td>{row.index}</td>"
            f"<td>{_esc(_normalise(row.field_name))}</td>"
            f"<td>0x{row.address:08X}</td>"
            f"<td>{_esc(row.expected_hex)}</td></tr>"
        )
    out.extend(["</tbody>", "</table>", "</div>"])
    if prepared.live_rows:
        pa, fa, ua = prepared.summary_a
        pb, fb, ub = prepared.summary_b
        out.extend(
            [
                "<h3>Live A / B evaluation</h3>",
                f"<p>Image A: {pa} PASS / {fa} FAIL / {ua} UNCHECKABLE; "
                f"Image B: {pb} PASS / {fb} FAIL / {ub} UNCHECKABLE</p>",
                '<div class="table-wrap">',
                '<table class="data">',
                "<thead><tr><th>#</th><th>Field</th><th>Address</th>"
                "<th>Expected (4-base)</th><th>Image A</th><th>Verdict A</th>"
                "<th>Image B</th><th>Verdict B</th><th>A2L</th></tr></thead>",
                "<tbody>",
            ]
        )
        for row in prepared.live_rows:
            out.append(
                f"<tr><td>{row.index}</td>"
                f"<td>{_esc(_normalise(row.field_name))}</td>"
                f"<td>0x{row.address:08X}</td>"
                f"<td>{_esc(_normalise(row.expected_text))}</td>"
                f"<td>{_esc(_normalise(row.image_a_text))}</td>"
                f"<td>{_verdict_pill_html(row.verdict_a)}</td>"
                f"<td>{_esc(_normalise(row.image_b_text))}</td>"
                f"<td>{_verdict_pill_html(row.verdict_b)}</td>"
                f"<td>{_esc(_normalise(row.a2l_summary))}</td></tr>"
            )
        out.extend(["</tbody>", "</table>", "</div>"])
    out.append("</section>")
    return out


def _html_flow_change_attribution(
    attribution: FlowChangeAttribution,
    runs: Sequence[DiffRun],
) -> List[str]:
    """Build the HTML flow-change attribution section with styled table and refusal callouts."""
    lines = ['<section id="flow-attribution">', "<h2>Flow change attribution</h2>"]
    if not attribution.records and not attribution.refusals:
        lines.extend(["<p>No flow changes recorded.</p>", "</section>"])
        return lines
    if attribution.records:
        lines.extend(
            [
                '<div class="table-wrap">',
                '<table class="data">',
                "<thead><tr><th>Change document</th><th>Symbol</th><th>Address</th>"
                "<th>Length</th><th>Disposition</th><th>Diff runs</th></tr></thead>",
                "<tbody>",
            ]
        )
        for record in attribution.records:
            symbol = (
                _esc(_strip_ctl(record.symbol)) if record.symbol else "-"
            )
            produced = _record_produced_runs(record, runs)
            if produced:
                runs_cell = ", ".join(
                    f"0x{run.start:08X}–0x{run.end:08X}" for run in produced
                )
            elif record.disposition == DISPOSITION_APPLIED:
                runs_cell = "(no diff)"
            else:
                runs_cell = "—"
            lines.append(
                f"<tr><td>{_esc(_strip_ctl(record.change_doc_ref))}</td>"
                f"<td>{symbol}</td>"
                f"<td>0x{record.address_start:08X}</td>"
                f"<td>{record.address_end - record.address_start}</td>"
                f"<td>{_disposition_pill(record.disposition)}</td>"
                f"<td>{_esc(runs_cell)}</td></tr>"
            )
        lines.extend(["</tbody>", "</table>", "</div>"])
    unattributed = [
        run
        for run in runs
        if not _record_produced_runs_any(run, attribution.records)
    ]
    for run in unattributed:
        lines.append(
            f"<p>0x{run.start:08X}–0x{run.end:08X} "
            f"{_esc(_kind_label(run.kind))}: no flow change</p>"
        )
    if attribution.refusals:
        ref_items = []
        for refusal in attribution.refusals:
            symbol_part = (
                f" symbol '{_esc(_strip_ctl(refusal.symbol))}'"
                if refusal.symbol
                else ""
            )
            address_part = (
                f" @ 0x{refusal.address:08X}" if refusal.address is not None else ""
            )
            ref_items.append(
                f"<li>refused: {_esc(_strip_ctl(refusal.change_doc_ref))}"
                f"{symbol_part}{address_part} "
                f"[{_esc(_strip_ctl(refusal.code))}] "
                f"{_esc(_strip_ctl(refusal.message))}</li>"
            )
        lines.append(render_callout("Flow refusals", "<ul>" + "".join(ref_items) + "</ul>", tone="err"))
    lines.append("</section>")
    return lines


def _html_hex_windows(
    comparison: ComparisonResult,
    mem_map_a: Dict[int, int],
    mem_map_b: Dict[int, int],
    context_bytes: int,
    runs: Optional[Sequence[DiffRun]] = None,
    symbol_addresses: Sequence[Tuple[int, ...]] = (),
) -> List[str]:
    """Build HTML per-run hex windows with rose Before and teal After highlight panes."""
    lines = ['<section id="hex-windows">', "<h2>Hex windows</h2>"]
    runs = comparison.runs if runs is None else runs
    if not runs:
        lines.extend(["<p>No differing runs.</p>", "</section>"])
        return lines
    if not mem_map_a and not mem_map_b:
        lines.extend(["<p>Memory maps unavailable. Hex windows omitted.</p>", "</section>"])
        return lines

    top_a = max(mem_map_a) + 1 if mem_map_a else 0
    top_b = max(mem_map_b) + 1 if mem_map_b else 0

    merged_windows = compute_hexdump_windows(
        [(run.start, run.end) for run in runs],
        context_bytes,
        max(top_a, top_b),
        merge_gap_bytes=MERGE_GAP_ROWS * HEX_WIDTH,
    )
    for low, high in merged_windows:
        members = [run for run in runs if run.start < high and low < run.end]
        if len(members) == 1:
            only = members[0]
            tone = _HTML_KIND_TONE.get(only.kind, "neutral")
            lines.append(
                f"<h3>{render_pill(_kind_label(only.kind), tone)} "
                f"Run 0x{only.start:08X}-0x{only.end:08X} ({_esc(_kind_label(only.kind))})</h3>"
            )
        else:
            distinct_kinds = [
                k for k in DIFF_KIND_DOMAIN if any(r.kind == k for r in members)
            ] or [members[0].kind]
            pills = " ".join(
                render_pill(_kind_label(k), _HTML_KIND_TONE.get(k, "neutral"))
                for k in distinct_kinds
            )
            span_start = min(r.start for r in members)
            span_end = max(r.end for r in members)
            total_bytes = sum(r.length for r in members)
            lines.append(
                f"<h3>{pills} Merged window · {len(members)} runs · {total_bytes} B "
                f"(0x{span_start:08X}–0x{span_end:08X})</h3>"
            )
            if symbol_addresses:
                win_syms: List[str] = []
                seen_syms: set[str] = set()
                for run in members:
                    for nm in _run_symbol_names(run, symbol_addresses):
                        if nm not in seen_syms:
                            seen_syms.add(nm)
                            win_syms.append(nm)
                if win_syms:
                    shown_syms = ", ".join(_esc(_strip_ctl(s)) for s in win_syms[:8])
                    if len(win_syms) > 8:
                        shown_syms += f" (+{len(win_syms) - 8} more)"
                    lines.append(
                        f'<div class="win-syms"><strong>Symbols:</strong> {shown_syms}</div>'
                    )
            mixed_kinds = len(distinct_kinds) > 1

            def _run_chip_html(r: DiffRun, _mixed: bool = mixed_kinds) -> str:
                r_tone = _HTML_KIND_TONE.get(r.kind, "neutral")
                kind_part = f" · {_esc(_kind_label(r.kind))}" if _mixed else ""
                return (
                    f'<span class="run-chip run-chip-{r_tone}">'
                    f"0x{r.start:08X}–0x{r.end:08X}"
                    f'<span class="run-chip-meta">{r.length} B{kind_part}</span>'
                    "</span>"
                )

            if len(members) <= _MAX_INLINE_WINDOW_RUN_CHIPS:
                lines.append(
                    '<div class="run-chips">'
                    + "".join(_run_chip_html(r) for r in members)
                    + "</div>"
                )
            else:
                head = members[:_INLINE_WINDOW_RUN_CHIPS_HEAD]
                tail = members[_INLINE_WINDOW_RUN_CHIPS_HEAD:]
                lines.append(
                    '<div class="run-chips">'
                    + "".join(_run_chip_html(r) for r in head)
                    + "</div>"
                )
                lines.append(
                    '<details class="run-chips-more">'
                    f"<summary>+{len(tail)} more runs in this window ({len(members)} total)</summary>"
                    '<div class="run-chips">'
                    + "".join(_run_chip_html(r) for r in tail)
                    + "</div></details>"
                )
        if any(run.kind == KIND_CHANGED for run in members):
            lines.extend(
                _html_side_by_side_pane(
                    mem_map_a, mem_map_b, low, high, top_a, top_b
                )
            )
            continue
        for who, mem_map, top, pane_cls in (
            ("A", mem_map_a, top_a, "pane-del"),
            ("B", mem_map_b, top_b, "pane-add"),
        ):
            low_x, high_x = _clamp_window(low, high, top)
            if high_x <= low_x:
                continue
            body = "\n".join(_window_rows(mem_map, low_x, high_x))
            escaped_body = escape_html(body, preserve_newlines=True)
            lines.append(
                f'<div class="hex-pane {pane_cls}">'
                f'<div class="hex-pane-bar"><span>Image {who} window 0x{low_x:08X}-0x{high_x:08X}</span></div>'
                f"<pre>{escaped_body}</pre>"
                "</div>"
            )
    lines.append("</section>")
    return lines


_VALID_DIFF_BYTE_CLASSES = frozenset({"byte-del", "byte-add"})


def _html_hex_row(
    mem_map: Dict[int, int],
    other_map: Dict[int, int],
    base: int,
    diff_class: str = "byte-del",
) -> str:
    """Build one 16-byte highlighted HTML hex row escaping each token before span wrapping."""
    safe_cls = diff_class if diff_class in _VALID_DIFF_BYTE_CLASSES else "byte-del"
    hex_parts: List[str] = []
    ascii_parts: List[str] = []
    for offset in range(HEX_WIDTH):
        addr = base + offset
        present = addr in mem_map
        changed = mem_map.get(addr) != other_map.get(addr)
        token = f"{mem_map[addr]:02X}" if present else "  "
        char = "  "
        if present:
            value = mem_map[addr]
            char = chr(value) if 0x20 <= value <= 0x7E else "."
        token_html = _esc(token)
        char_html = _esc(char)
        if changed and present:
            token_html = f'<span class="{safe_cls}">{token_html}</span>'
            char_html = f'<span class="{safe_cls}">{char_html}</span>'
        hex_parts.append(token_html)
        ascii_parts.append(char_html if present else _esc(" "))
    return (
        f"0x{base:08X}  " + " ".join(hex_parts) + "  |" + "".join(ascii_parts) + "|"
    )


def _html_side_by_side_pane(
    mem_map_a: Dict[int, int],
    mem_map_b: Dict[int, int],
    low: int,
    high: int,
    top_a: int,
    top_b: int,
) -> List[str]:
    """Build side-by-side rose Before (A) and teal After (B) diff panes."""

    def _pane(mem_map: Dict[int, int], other: Dict[int, int], top: int, diff_cls: str) -> str:
        low_x, high_x = _clamp_window(low, high, top)
        if high_x <= low_x:
            return '<pre><em>(window beyond this image)</em></pre>'
        rows = [
            _html_hex_row(mem_map, other, base, diff_class=diff_cls)
            for base in range(low_x, high_x, HEX_WIDTH)
        ]
        return "<pre>" + "\n".join(rows) + "</pre>"

    return [
        f"<p class=\"muted mono\">Window 0x{low:08X}-0x{high:08X} (differing bytes highlighted)</p>",
        '<div class="diff-panes">',
        '<div class="hex-pane pane-del">'
        '<div class="hex-pane-bar"><span>Before (A)</span><span>Removed / Prior</span></div>'
        + _pane(mem_map_a, mem_map_b, top_a, "byte-del")
        + "</div>",
        '<div class="hex-pane pane-add">'
        '<div class="hex-pane-bar"><span>After (B)</span><span>Added / New</span></div>'
        + _pane(mem_map_b, mem_map_a, top_b, "byte-add")
        + "</div>",
        "</div>",
    ]


def generate_diff_report_html(
    comparison: ComparisonResult,
    *,
    mem_map_a: Dict[int, int],
    mem_map_b: Dict[int, int],
    project_dir: Optional[Path] = None,
    dest_input: Optional[str] = None,
    a2l_records: Optional[Sequence[dict]] = None,
    mac_records: Optional[Sequence[dict]] = None,
    a2l_data: Optional[dict] = None,
    context_bytes: int = REPORT_CONTEXT_BYTES_DEFAULT,
    now_fn: Optional[NowFn] = None,
    provenance: Optional[BeforeAfterProvenance] = None,
    linkage_entries: Optional[Sequence["ChangeSummaryEntry"]] = None,
    filename_stem: Optional[str] = None,
    report_filter: Optional["ReportFilterMatcher"] = None,
    flow_changes: Optional["FlowChangeAttribution"] = None,
    check_spec: Optional[ChangeDocument] = None,
    check_spec_name: str = "",
) -> DiffReportResult:
    """
    Summary:
        Generate one COMPLETE, self-contained HTML diff report for a completed
        comparison (HLR-004 / LLR-004.7) and return a :class:`DiffReportResult`.
        The HTML carries the same content as the Markdown report (identities,
        artifact-usage notes, statistics, run table with best-effort
        annotation, per-run hex windows for A and B), uses inline CSS ONLY with
        the three run kinds in distinct colours, escapes every embedded value
        via ``html.escape``, and contains NO ``<script>`` / external resource /
        font / CDN / network reference. The written file is COMPLETE — no cap,
        no byte truncation, no ``TRUNCATED`` marker (G-9). Headless; performs no
        logging (LLR-004.5).

    Args:
        comparison (ComparisonResult): The §6.2 C-9 result from
            ``compare_service`` (increment I2).
        mem_map_a (Dict[int, int]): Image A's memory map; the hex-window source.
        mem_map_b (Dict[int, int]): Image B's memory map; the hex-window source.
        project_dir (Optional[Path]): Active project work area — report written
            to ``<project_dir>/reports/`` inside ``.s19tool/`` (LLR-004.1).
        dest_input (Optional[str]): Operator-supplied destination directory for
            the no-project branch (LLR-004.6, G-8). Required when ``project_dir``
            is ``None``; ignored otherwise. There is NO implicit default.
        a2l_records (Optional[Sequence[dict]]): Enriched A2L tags for best-effort
            run annotation (LLR-004.4); ``None`` -> no A2L annotation.
        mac_records (Optional[Sequence[dict]]): MAC records for best-effort run
            annotation; ``None`` -> no MAC annotation.
        context_bytes (int): ± surrounding bytes per run hex window.
        now_fn (Optional[NowFn]): Injectable UTC clock; ``None`` resolves to
            ``datetime.now(timezone.utc)``.
        provenance (Optional[BeforeAfterProvenance]): The before/after
            save-back identities (LLR-038.1, batch-24); when given a
            ``Before/after provenance`` section renders after the header,
            values ``_esc``-d. Omitted -> output BYTE-IDENTICAL to the
            pre-batch-24 behavior.
        linkage_entries (Optional[Sequence[ChangeSummaryEntry]]): The applied
            summary's per-entry records (LLR-038.1); when given (even empty)
            a ``Change-entry linkage`` table renders after the provenance
            slot, values ``_esc``-d, ``before_bytes=None`` as an explicit
            marker. Omitted -> no section, output unchanged.
        filename_stem (Optional[str]): Filename kind-stem override
            (LLR-038.1); ``None`` keeps the ``diff-report`` scheme unchanged.
        report_filter (Optional[ReportFilterMatcher]): The resolved report
            filter (LLR-053.7 / LLR-054.1, batch-35) — same semantics as
            :func:`generate_diff_report`: filtered linkage rows and run
            sections (D-5 filter-then-merge), audit header first after the
            title (S-F6), loud zero-match notice, filter name ``_esc``-d
            (LLR-055.4). ``None`` (the default) leaves the output
            BYTE-IDENTICAL to the pre-batch-35 behavior (LLR-054.4).
        flow_changes (Optional[FlowChangeAttribution]): batch-95 inc-004b
            (LLR-143.2) — same semantics as :func:`generate_diff_report`:
            the flow run's own record when image B is a flow product; a
            ``Flow change attribution`` section renders after the run
            sections (escaped, md/html pair consistent). ``None`` leaves
            the output BYTE-IDENTICAL to the pre-change-5c behavior.
        check_spec (Optional[ChangeDocument]): batch-94 (LLR-010.2) — same
            semantics as :func:`generate_diff_report`: the stashed check
            spec rides the report as the ``Checks`` section (the
            :func:`_check_addendum_lines` content rendered in HTML form,
            md/html pair consistent). ``None`` (the default) leaves the
            output BYTE-IDENTICAL to the pre-batch-94 behavior.
        check_spec_name (str): The bare spec file name (file-derived —
            md_safe-scrubbed by the shared addendum builder).

    Returns:
        DiffReportResult: ``written=True`` with the ``.html`` path on success,
        or ``written=False`` with diagnostics naming the rejected no-project
        destination (LLR-004.6). Never raises for a bad destination.

    Raises:
        FileExistsError: When 100 HTML diff reports already exist for the same
            second in the resolved directory — never a silent overwrite (M-5).

    Data Flow:
        - Same destination resolution (:func:`_resolve_destination`) and
          collision counter (:func:`_diff_report_filename`, ``.html`` suffix)
          as the Markdown report.
        - Classify items once (:func:`_apply_report_filter`, LLR-054.2) —
          the identity when ``report_filter`` is ``None``.
        - Emit a self-contained ``<html>`` document: inline ``<style>`` ->
          escaped header (+ audit header when filtered) / stats / run table /
          hex windows over the in-scope runs, then write once (COMPLETE —
          G-9 — within the filtered item scope).

    Dependencies:
        Uses:
            - _resolve_destination / _diff_report_filename
            - _html_header / _html_provenance / _html_linkage
            - _html_stats / _html_run_rows / _html_hex_windows
            - _apply_report_filter / _html_audit_header /
              _filter_display_name / _zero_match_notice (batch-35)
            - _html_check_addendum (batch-94)
        Used by:
            - s19_app.tui.app.S19TuiApp (increment I4)
            - s19_app.tui.services.before_after_service
            - tests/test_diff_report_service.py

    Example:
        >>> # see tests/test_diff_report_service.py for executable usage
    """
    dest_dir, diagnostics = _resolve_destination(project_dir, dest_input)
    if dest_dir is None:
        return DiffReportResult(path=None, written=False, diagnostics=diagnostics)

    clock = now_fn if now_fn is not None else _default_now
    generated_at = clock()
    filename = _diff_report_filename(
        dest_dir,
        generated_at,
        ".html",
        stem=filename_stem if filename_stem is not None else "diff-report",
    )

    if a2l_data is not None:
        a2l_source = (
            a2l_records
            if a2l_records is not None
            else (a2l_data.get("tags") if isinstance(a2l_data, dict) else None)
        )
        symbol_addresses: Sequence[Tuple[int, ...]] = _artifact_spans_with_names(
            a2l_source
        ) + _artifact_spans_with_names(mac_records)
    else:
        symbol_addresses = _artifact_addresses_with_names(
            a2l_records
        ) + _artifact_addresses_with_names(mac_records)

    filtered_runs, filtered_entries, zero_runs, zero_entries = (
        _apply_report_filter(comparison, linkage_entries, report_filter)
    )

    title = "Before/after report" if provenance is not None else "Diff report"
    header = _html_header(comparison, generated_at, title)
    active_runs = (
        filtered_runs if filtered_runs is not None else comparison.runs
    )
    has_a2l_breakdown = (not zero_runs) and (a2l_data is not None) and bool(active_runs)

    # Build TOC links (audit callout is deliberately omitted so "Report filter applied" appears once).
    toc_items: List[Tuple[str, str]] = []
    if provenance is not None:
        toc_items.append(("provenance", "Provenance"))
    if linkage_entries is not None:
        toc_items.append(("linkage", "Linkage"))
    toc_items.append(("statistics", "Statistics"))
    toc_items.append(("runs", "Runs"))
    if has_a2l_breakdown:
        toc_items.append(("a2l-breakdown", "A2L Breakdown"))
    toc_items.append(("hex-windows", "Hex Windows"))
    if flow_changes is not None:
        toc_items.append(("flow-attribution", "Flow Attribution"))
    if check_spec is not None:
        toc_items.append(("checks", "Checks"))

    body_lines: List[str] = [header[0]]
    if report_filter is not None:
        # S-F6: filter audit callout is the first block after <header>.
        body_lines.extend(
            _html_audit_header(
                _filter_display_name(report_filter),
                (len(filtered_entries), len(linkage_entries))
                if linkage_entries is not None
                else None,
                (len(filtered_runs), len(comparison.runs)),
            )
        )
    body_lines.append(render_toc(toc_items))
    body_lines.extend(header[1:])
    if provenance is not None:
        body_lines.extend(_html_provenance(provenance))
    if linkage_entries is not None:
        if zero_entries:
            body_lines.extend(
                [
                    '<section id="linkage">',
                    "<h2>Change-entry linkage</h2>",
                    f"<p>{_esc(_zero_match_notice(len(linkage_entries)))}</p>",
                    "</section>",
                ]
            )
        else:
            body_lines.extend(_html_linkage(filtered_entries))
    body_lines.extend(_html_stats(comparison))
    has_multi_run_window = False
    if zero_runs:
        notice = _esc(_zero_match_notice(len(comparison.runs)))
        body_lines.extend(['<section id="runs">', "<h2>Runs</h2>", f"<p>{notice}</p>", "</section>"])
        body_lines.extend(['<section id="hex-windows">', "<h2>Hex windows</h2>", f"<p>{notice}</p>", "</section>"])
    else:
        body_lines.extend(
            _html_run_rows(comparison, symbol_addresses, runs=filtered_runs)
        )
        if has_a2l_breakdown:
            breakdown_rows = _prepare_run_breakdown(
                active_runs, mem_map_a, mem_map_b, symbol_addresses, a2l_data
            )
            body_lines.extend(_html_a2l_run_breakdown(breakdown_rows))
        hex_win_lines = _html_hex_windows(
            comparison,
            mem_map_a,
            mem_map_b,
            context_bytes,
            runs=filtered_runs,
            symbol_addresses=symbol_addresses,
        )
        has_multi_run_window = any('class="run-chips"' in ln for ln in hex_win_lines)
        body_lines.extend(hex_win_lines)
    if flow_changes is not None:
        body_lines.extend(_html_flow_change_attribution(flow_changes, active_runs))
    if check_spec is not None:
        body_lines.extend(
            _html_check_addendum(
                check_spec,
                check_spec_name,
                symbol_addresses,
                mem_map_a=mem_map_a,
                mem_map_b=mem_map_b,
                a2l_data=a2l_data,
            )
        )
    body_lines.append(
        render_footer([f"Tool version: {__version__}", format_report_utc(generated_at)])
    )

    extra_css_parts: List[str] = []
    if has_a2l_breakdown:
        extra_css_parts.append(_DIFF_BREAKDOWN_EXTRA_CSS)
    if has_multi_run_window:
        extra_css_parts.append(_HEX_WINDOW_CHIPS_EXTRA_CSS)

    doc_html = render_html_document(
        title=title,
        body_html="\n".join(body_lines),
        extra_css="".join(extra_css_parts),
    )
    target = dest_dir / filename
    _write_report(target, doc_html)
    return DiffReportResult(path=target, written=True, diagnostics=[])
