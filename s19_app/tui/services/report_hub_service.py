"""Unified Reports Hub service — catalog, batch generation, and recent-report scan.

Pure headless service coordinating all ten session report families behind one
deterministic contract:

- ``project`` — Markdown + HTML project summary report (``report_service``)
- ``before_after`` — Markdown + HTML before/after save-back diff report
- ``ab_diff`` — Markdown + HTML A2B image comparison report
- ``check_report`` — Markdown + HTML check verification report (``check_report_service``)
- ``mac_diff`` — Markdown + HTML MAC address-map comparison report
- ``a2l_diff`` — Markdown + HTML A2L symbol/block comparison report
- ``full_cal_compare`` — Markdown + HTML full calibration release dossier
- ``cdfx_import`` — Markdown + HTML CDFX calibration import report
- ``flow_run`` — Markdown + HTML flow-execution report (``flow_report_service``)
- ``integrity_audit`` — Markdown + HTML Integrity Audit v2 report (``integrity_audit_report_service``)

Security, purity, and reliability guarantees:
- **Zero UI / logging imports (``R-RPT-HUB.7``):** never imports any Textual,
  Rich, theme, or Python logging module anywhere in this file.
- **Fail-closed availability (``R-RPT-HUB.1``):** refused artifacts never report
  ``available=True``; every entry carries an explicit non-empty ``reason``.
- **Destination discipline (``R-RPT-HUB.4``):** refuses empty selections, invalid
  format tokens, NUL bytes, symlinks (via ``os.lstat``), missing/non-directory
  explicit destinations, and missing destinations when no project is active,
  with zero files written.
- **Per-item isolation (``R-RPT-HUB.3``, ``R-RPT-HUB.6``):** unavailable or
  unknown IDs are recorded as skipped, and unexpected writer exceptions are
  isolated into failed item outcomes so sibling reports still complete.
- **No silent overwrites (``R-RPT-HUB.2``):** threads an injectable UTC clock
  into every underlying writer and uses atomic ``-01..-99`` collision counters.
"""

from __future__ import annotations

import inspect
import os
import re
import secrets
import stat
import tempfile
from collections.abc import Mapping as AbcMapping, Sequence as AbcSequence
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from .artifact_diff_report_service import (
    _next_report_filename,
    _write_report_atomic,
    generate_a2l_diff_report,
    generate_a2l_diff_report_html,
    generate_cdfx_import_report,
    generate_cdfx_import_report_html,
    generate_full_cal_compare_report,
    generate_full_cal_compare_report_html,
    generate_mac_diff_report,
    generate_mac_diff_report_html,
)
from .before_after_service import _BEFORE_AFTER_REPORT_STEM, _load_map
from .check_report_service import (
    generate_check_report_html,
    generate_check_report_md,
)
from .compare_service import SOURCE_EXTERNAL, ImageSource, compare_images
from .diff_report_service import (
    BeforeAfterProvenance,
    generate_diff_report,
    generate_diff_report_html,
)
from .flow_model import FLOW_STATUS_ERROR, FLOW_STATUS_PAUSED
from .flow_report_service import (
    FlowReportState,
    compose_flow_report,
    compose_flow_report_html,
)
from .integrity_audit_report_service import (
    INTEGRITY_AUDIT_REPORT_STEM,
    write_integrity_audit_html_atomic,
    write_integrity_audit_md_atomic,
)
from .report_service import (
    EXECUTION_SCOPE_TO_REPORT_MODE,
    REPORT_ASSIGNMENT_SOURCES,
    REPORT_EXECUTION_MODES,
    REPORT_MODE_BATCH,
    REPORT_SOURCE_DEFAULT,
    REPORTS_DIR_NAME,
    ReportOptions,
    generate_project_report,
    generate_project_report_html,
)

#: Deterministic order of all ten report families exposed by the Reports Hub.
REPORT_HUB_IDS: Tuple[str, ...] = (
    "project",
    "before_after",
    "ab_diff",
    "check_report",
    "mac_diff",
    "a2l_diff",
    "full_cal_compare",
    "cdfx_import",
    "flow_run",
    "integrity_audit",
)

#: Allowed batch output format tokens (``R-RPT-HUB.2``, ``R-RPT-HUB.4``).
VALID_REPORT_FORMATS: frozenset[str] = frozenset({"md", "html", "both"})

#: Filename stem for hub-generated flow execution reports.
FLOW_REPORT_STEM = "flow-report"

#: Filename stem for hub-generated check verification reports.
CHECK_REPORT_STEM = "check-report"

#: Canonical report filename pattern across all report families (.md and .html).
REPORT_HUB_FILENAME_REGEX = re.compile(
    r"^(\d{8}T\d{6}Z)(?:-(\d{2}))?-"
    r"(?:report|diff-report|before-after-report|check-report|mac-diff-report|"
    r"a2l-diff-report|full-cal-compare-report|cdfx-import-report|"
    r"flow-report|flow-a2b|chain-set-report|integrity-audit-report)"
    r"\.(?:md|html)\Z"
)

#: Injectable UTC clock callable type.
Clock = Callable[[], datetime]


@dataclass(frozen=True)
class ReportSessionSnapshot:
    """
    Summary:
        Immutable snapshot of live session artifacts evaluated by the Reports
        Hub catalog and batch generator.

    Args:
        project_dir (Optional[Path]): Active project work area, or ``None``.
        workarea (Optional[Path]): Active workspace root for before/after
            containment validation, or ``None``.
        loaded_file (Any): Currently loaded image object (or ``Path``), or
            ``None``.
        variant_set (Any): Active ``ProjectVariantSet`` inventory, or ``None``.
        last_execution (Any): Retained execution tuple
            ``(project_dir, scope, assignment_source, variant_results)`` or
            sequence of ``VariantExecutionResult``, or ``None``.
        declared_regions (Tuple[Any, ...]): Operator-declared memory regions
            forwarded into project report ``ReportOptions``.
        change_summary (Any): Latest ``ChangeSummary`` from patch apply/save,
            or ``None``.
        a2l_data (Optional[dict]): Loaded A2L parsed payload, or ``None``.
        a2l_records (Any): Enriched A2L records for diff annotation, or ``None``.
        mac_records (Any): Loaded MAC records for diff annotation, or ``None``.
        ab_diff_result (Any): Latest A2B ``ComparisonResult``, or ``None``.
        ab_diff_mem_map_a (Optional[Mapping[int, int]]): Image A memory map for
            A2B diff report rendering, or ``None``.
        ab_diff_mem_map_b (Optional[Mapping[int, int]]): Image B memory map for
            A2B diff report rendering, or ``None``.
        ab_diff_check_spec (Any): Optional check document attached to A2B diff.
        ab_diff_check_spec_name (str): Bare filename of ``ab_diff_check_spec``.
        mac_compare_result (Any): Latest ``MacCompareResult``, or ``None``.
        a2l_compare_result (Any): Latest ``A2lCompareResult``, or ``None``.
        cdfx_import_plan (Any): Latest ``CdfxImportPlan``, or ``None``.
        flow_run_result (Any): Latest ``FlowRunResult`` (or ``FlowReportState``),
            or ``None``.
        flow_run_name (str): Display name of the last executed flow.
        recent_reports (Tuple[Path, ...]): Cached recent report paths for UI
            presentation.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Constructed from live ``S19TuiApp`` session state or test fixtures.
        - Consumed read-only by :func:`build_report_catalog` and
          :func:`generate_selected_reports`.

    Dependencies:
        Uses:
            - None (pure data carrier).
        Used by:
            - :func:`build_report_catalog`
            - :func:`generate_selected_reports`
            - ``s19_app.tui.app.reports`` (Wave 4 Inc 7b)

    Example:
        >>> ReportSessionSnapshot().project_dir is None
        True
    """

    project_dir: Optional[Path] = None
    workarea: Optional[Path] = None
    loaded_file: Any = None
    variant_set: Any = None
    last_execution: Any = None
    declared_regions: Tuple[Any, ...] = ()
    change_summary: Any = None
    a2l_data: Optional[dict] = None
    a2l_records: Any = None
    mac_records: Any = None
    ab_diff_result: Any = None
    ab_diff_mem_map_a: Optional[Mapping[int, int]] = None
    ab_diff_mem_map_b: Optional[Mapping[int, int]] = None
    ab_diff_check_spec: Any = None
    ab_diff_check_spec_name: str = ""
    mac_compare_result: Any = None
    a2l_compare_result: Any = None
    full_cal_compare_result: Any = None
    cdfx_import_plan: Any = None
    flow_run_result: Any = None
    flow_run_name: str = "flow"
    recent_reports: Tuple[Path, ...] = ()
    check_run_result: Any = None
    check_document: Any = None
    check_spec_name: str = ""
    a2l_name: str = ""
    validation_report: Any = None


@dataclass(frozen=True)
class ReportCatalogEntry:
    """
    Summary:
        Availability and capability metadata for one report family in the
        Unified Reports Hub catalog.

    Args:
        report_id (str): Canonical report identifier from :data:`REPORT_HUB_IDS`.
        title (str): Human-readable report title.
        category (str): Grouping category (``Session``, ``Patch``, ``Compare``,
            ``Calibration``, or ``Automation``).
        available (bool): True only when all required session artifacts are
            present and non-refused.
        reason (str): Non-empty explanation of current availability or what
            artifact is missing/refused.
        supports_md (bool): True when Markdown output is supported.
        supports_html (bool): True when self-contained HTML output is supported.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Produced by :func:`build_report_catalog`.
        - Rendered by the Reports Hub TUI table and inspected by
          :func:`generate_selected_reports`.

    Dependencies:
        Uses:
            - None (pure data carrier).
        Used by:
            - :func:`build_report_catalog`
            - :func:`generate_selected_reports`

    Example:
        >>> ReportCatalogEntry(
        ...     "mac_diff", "MAC Compare Report", "Compare",
        ...     False, "Unavailable", True, True,
        ... ).available
        False
    """

    report_id: str
    title: str
    category: str
    available: bool
    reason: str
    supports_md: bool
    supports_html: bool


@dataclass(frozen=True)
class ReportBatchItemOutcome:
    """
    Summary:
        Per-report execution outcome returned inside :class:`BatchReportOutcome`.

    Args:
        report_id (str): Requested report identifier.
        ok (bool): True when every requested supported format wrote cleanly.
        skipped (bool): True when the report was unavailable, unknown, or does
            not support the requested single format.
        paths (Tuple[Path, ...]): Paths written on disk for this report item.
        diagnostics (Tuple[str, ...]): Informational notes, skip explanations,
            or failure diagnostics for this item.
        reason (str): Primary human-readable skip or failure summary (empty on
            clean success).

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Built per requested report ID inside :func:`generate_selected_reports`.
        - Aggregated into :class:`BatchReportOutcome`.

    Dependencies:
        Uses:
            - None (pure data carrier).
        Used by:
            - :func:`generate_selected_reports`
            - :class:`BatchReportOutcome`

    Example:
        >>> ReportBatchItemOutcome("mac_diff", True, False, (), ()).ok
        True
    """

    report_id: str
    ok: bool
    skipped: bool
    paths: Tuple[Path, ...]
    diagnostics: Tuple[str, ...]
    reason: str = ""


@dataclass(frozen=True)
class BatchReportOutcome:
    """
    Summary:
        Aggregate outcome of a Unified Reports Hub batch generation call.

    Args:
        refused (bool): True when whole-batch preflight validation rejected the
            request before writing any file.
        items (Tuple[ReportBatchItemOutcome, ...]): Ordered per-report outcomes
            matching the deduplicated selection (empty when ``refused=True``).
        written_paths (Tuple[Path, ...]): Flattened tuple of all files written
            during the batch run.
        diagnostics (Tuple[str, ...]): Whole-batch refusal diagnostics or
            aggregated per-item notices/errors.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Returned by :func:`generate_selected_reports`.
        - Consumed by the Reports Hub TUI controller and headless callers.

    Dependencies:
        Uses:
            - :class:`ReportBatchItemOutcome`
        Used by:
            - :func:`generate_selected_reports`

    Example:
        >>> BatchReportOutcome(True, (), (), ("No reports selected.",)).refused
        True
    """

    refused: bool
    items: Tuple[ReportBatchItemOutcome, ...]
    written_paths: Tuple[Path, ...]
    diagnostics: Tuple[str, ...]


def _utc_now() -> datetime:
    """Return the current UTC datetime."""
    return datetime.now(timezone.utc)


def _resolve_loaded_path(loaded_file: Any) -> Optional[Path]:
    """Extract a ``Path`` from a ``LoadedFile``-like object or path value."""
    if loaded_file is None:
        return None
    if isinstance(loaded_file, Path):
        return loaded_file
    if isinstance(loaded_file, os.PathLike):
        return Path(loaded_file)
    if isinstance(loaded_file, str):
        return Path(loaded_file) if loaded_file.strip() else None
    path_attr = getattr(loaded_file, "path", None)
    if path_attr is None:
        return None
    return Path(path_attr)


def _extract_project_execution(
    snapshot: ReportSessionSnapshot,
) -> Tuple[Optional[Tuple[str, str, Sequence[Any]]], str]:
    """
    Summary:
        Validate and unpack ``snapshot.last_execution`` against
        ``snapshot.project_dir`` and ``snapshot.variant_set``.

    Args:
        snapshot (ReportSessionSnapshot): Live session snapshot.

    Returns:
        Tuple[Optional[Tuple[str, str, Sequence[Any]]], str]:
        ``((execution_mode, assignment_source, variant_results), reason)`` when
        available, or ``(None, reason)`` when unavailable.
    """
    if snapshot.project_dir is None:
        return None, "No active project directory in current session."
    if snapshot.variant_set is None:
        return None, "No project variant inventory loaded."
    last = snapshot.last_execution
    if last is None:
        return None, "No executed project run in current session."

    scope = REPORT_MODE_BATCH
    assignment_source = REPORT_SOURCE_DEFAULT
    variant_results: Any = None

    if (
        isinstance(last, tuple)
        and len(last) >= 2
        and isinstance(last[0], (Path, os.PathLike))
    ):
        exec_dir = Path(last[0])
        if exec_dir != Path(snapshot.project_dir):
            return (
                None,
                "Retained project execution belongs to a different project directory.",
            )
        if len(last) >= 4:
            scope = str(last[1])
            assignment_source = str(last[2])
            variant_results = last[3]
        else:
            variant_results = last[-1]
    elif isinstance(last, Sequence) and not isinstance(last, (str, bytes)):
        variant_results = last
    else:
        return None, "Project execution state has an unrecognized format."

    if (
        not isinstance(variant_results, Sequence)
        or isinstance(variant_results, (str, bytes))
        or len(variant_results) == 0
    ):
        return None, "Last project execution contains zero variant results."

    execution_mode = EXECUTION_SCOPE_TO_REPORT_MODE.get(
        scope,
        scope if scope in REPORT_EXECUTION_MODES else REPORT_MODE_BATCH,
    )
    if assignment_source not in REPORT_ASSIGNMENT_SOURCES:
        assignment_source = REPORT_SOURCE_DEFAULT

    project_name = Path(snapshot.project_dir).name or str(snapshot.project_dir)
    reason = f"Ready — {len(variant_results)} executed variant(s) in {project_name}."
    return (execution_mode, assignment_source, variant_results), reason


def _evaluate_project_entry(snapshot: ReportSessionSnapshot) -> ReportCatalogEntry:
    """Build the catalog entry for ``project``."""
    extracted, reason = _extract_project_execution(snapshot)
    return ReportCatalogEntry(
        report_id="project",
        title="Project Summary Report",
        category="Session",
        available=extracted is not None,
        reason=reason,
        supports_md=True,
        supports_html=True,
    )


def _evaluate_before_after_entry(
    snapshot: ReportSessionSnapshot,
) -> ReportCatalogEntry:
    """Build the catalog entry for ``before_after``."""
    available = False
    if snapshot.project_dir is None:
        reason = "No active project directory (before/after requires an active project)."
    elif snapshot.workarea is None:
        reason = "No active work area available for before/after containment check."
    elif _resolve_loaded_path(snapshot.loaded_file) is None:
        reason = "No loaded source image available for before/after comparison."
    elif snapshot.change_summary is None:
        reason = "No applied change summary in current session."
    elif not str(getattr(snapshot.change_summary, "saved_path", "") or "").strip():
        reason = "No saved patched image recorded in current change summary."
    else:
        available = True
        saved_name = Path(snapshot.change_summary.saved_path).name
        reason = f"Ready — patched image saved as {saved_name}."
    return ReportCatalogEntry(
        report_id="before_after",
        title="Before / After Patch Report",
        category="Patch",
        available=available,
        reason=reason,
        supports_md=True,
        supports_html=True,
    )


def _evaluate_ab_diff_entry(snapshot: ReportSessionSnapshot) -> ReportCatalogEntry:
    """Build the catalog entry for ``ab_diff``."""
    result = snapshot.ab_diff_result
    available = False
    if result is None:
        reason = "No A2B image comparison result in current session."
    elif getattr(result, "refused", False):
        reason = "Latest A2B image comparison was refused."
    elif snapshot.ab_diff_mem_map_a is None or snapshot.ab_diff_mem_map_b is None:
        reason = "A2B image memory maps are unavailable for report rendering."
    else:
        available = True
        run_count = len(getattr(result, "runs", ()))
        reason = f"Ready — A2B image comparison ({run_count} diff run(s))."
    return ReportCatalogEntry(
        report_id="ab_diff",
        title="A2B Image Diff Report",
        category="Compare",
        available=available,
        reason=reason,
        supports_md=True,
        supports_html=True,
    )


def _evaluate_check_report_entry(snapshot: ReportSessionSnapshot) -> ReportCatalogEntry:
    """Build the catalog entry for ``check_report``."""
    result = snapshot.check_run_result
    available = False
    if result is None:
        reason = "No current check run result in current session."
    elif getattr(result, "refused", False):
        reason = "Latest check run was refused."
    elif getattr(result, "run_blocked_reason", None) or getattr(
        result, "run_blocked_reason_code", None
    ):
        blocked = (
            getattr(result, "run_blocked_reason", None)
            or getattr(result, "run_blocked_reason_code", None)
        )
        reason = f"Latest check run was blocked: {blocked}"
    else:
        agg = getattr(result, "aggregates", None)
        entries = getattr(result, "entries", None)
        if (
            not isinstance(agg, AbcMapping)
            or not isinstance(entries, AbcSequence)
            or isinstance(entries, (str, bytes))
        ):
            reason = "Check run result has an unrecognized format."
        else:
            try:
                passed = int(agg.get("passed", 0))
                failed = int(agg.get("failed", 0))
                unc = int(agg.get("uncheckable", 0))
            except (TypeError, ValueError):
                reason = "Check run result has an unrecognized format."
            else:
                available = True
                reason = (
                    f"Ready — Check run ({passed} pass, {failed} fail, {unc} uncheckable)."
                )
    return ReportCatalogEntry(
        report_id="check_report",
        title="Check Verification Report",
        category="Verification",
        available=available,
        reason=reason,
        supports_md=True,
        supports_html=True,
    )


def _evaluate_mac_diff_entry(snapshot: ReportSessionSnapshot) -> ReportCatalogEntry:
    """Build the catalog entry for ``mac_diff``."""
    result = snapshot.mac_compare_result
    available = False
    if result is None:
        reason = "No MAC comparison result in current session."
    elif getattr(result, "refused", False):
        reason = "Latest MAC comparison was refused."
    else:
        available = True
        row_count = len(getattr(result, "rows", ()))
        reason = f"Ready — MAC comparison ({row_count} symbol row(s))."
    return ReportCatalogEntry(
        report_id="mac_diff",
        title="MAC Compare Report",
        category="Compare",
        available=available,
        reason=reason,
        supports_md=True,
        supports_html=True,
    )


def _evaluate_a2l_diff_entry(snapshot: ReportSessionSnapshot) -> ReportCatalogEntry:
    """Build the catalog entry for ``a2l_diff``."""
    result = snapshot.a2l_compare_result
    available = False
    if result is None:
        reason = "No A2L comparison result in current session."
    elif getattr(result, "refused", False):
        reason = "Latest A2L comparison was refused."
    else:
        available = True
        row_count = len(getattr(result, "rows", ()))
        reason = f"Ready — A2L comparison ({row_count} symbol row(s))."
    return ReportCatalogEntry(
        report_id="a2l_diff",
        title="A2L Compare Report",
        category="Compare",
        available=available,
        reason=reason,
        supports_md=True,
        supports_html=True,
    )


def _evaluate_full_cal_compare_entry(
    snapshot: ReportSessionSnapshot,
) -> ReportCatalogEntry:
    """Build the catalog entry for ``full_cal_compare``."""
    result = snapshot.full_cal_compare_result
    available = False
    if result is None:
        reason = "No Full Calibration Set Compare result in current session."
    elif getattr(result, "refused", False):
        reason = "Latest Full Calibration Set Compare result was refused."
    else:
        available = True
        row_count = len(getattr(result, "rows", ()))
        counts = getattr(result, "counts", {}) or {}
        val_changed = counts.get("val_changed", 0)
        reason = (
            f"Ready — Full Cal Compare ({row_count} symbol(s), {val_changed} value delta(s))."
        )
    return ReportCatalogEntry(
        report_id="full_cal_compare",
        title="Full Calibration Set Compare Dossier (H2)",
        category="Compare",
        available=available,
        reason=reason,
        supports_md=True,
        supports_html=True,
    )


def _evaluate_cdfx_import_entry(
    snapshot: ReportSessionSnapshot,
) -> ReportCatalogEntry:
    """Build the catalog entry for ``cdfx_import``."""
    plan = snapshot.cdfx_import_plan
    available = False
    if plan is None:
        reason = "No reconciled CDFX import plan in current session."
    elif getattr(plan, "refused", False):
        reason = "Latest CDFX import plan was refused."
    else:
        available = True
        item_count = len(getattr(plan, "items", ()))
        reason = f"Ready — CDFX import plan ({item_count} calibration item(s))."
    return ReportCatalogEntry(
        report_id="cdfx_import",
        title="CDFX Import Report",
        category="Calibration",
        available=available,
        reason=reason,
        supports_md=True,
        supports_html=True,
    )


def _evaluate_flow_run_entry(snapshot: ReportSessionSnapshot) -> ReportCatalogEntry:
    """Build the catalog entry for ``flow_run``."""
    result = snapshot.flow_run_result
    available = result is not None
    if not available:
        reason = "No Flow execution result in current session."
    else:
        flow_name = snapshot.flow_run_name or "flow"
        status = getattr(result, "status", "completed")
        reason = f"Ready — Flow '{flow_name}' ({status})."
    return ReportCatalogEntry(
        report_id="flow_run",
        title="Flow Execution Report",
        category="Automation",
        available=available,
        reason=reason,
        supports_md=True,
        supports_html=True,
    )


def _evaluate_integrity_audit_entry(
    snapshot: ReportSessionSnapshot,
) -> ReportCatalogEntry:
    """Build the catalog entry for ``integrity_audit`` (10th Reports Hub family)."""
    report = snapshot.validation_report
    available = False
    if report is None:
        reason = "No integrity validation report in current session."
    elif getattr(report, "refused", False):
        reason = "Latest integrity validation report was refused."
    else:
        issues = getattr(report, "issues", None)
        coverage = getattr(report, "coverage", None)
        if (
            not isinstance(issues, AbcSequence)
            or isinstance(issues, (str, bytes))
            or coverage is None
        ):
            reason = "Integrity validation report has an unrecognized format."
        else:
            available = True
            summary = getattr(report, "audit_summary", None)
            if summary is not None and hasattr(summary, "overall_verdict"):
                verdict = str(getattr(summary, "overall_verdict", "PASS"))
                raw_e = int((getattr(summary, "raw_counts_by_severity", {}) or {}).get("ERROR", 0))
                raw_w = int((getattr(summary, "raw_counts_by_severity", {}) or {}).get("WARNING", 0))
                n_cl = len(getattr(summary, "island_clusters", ()) or ())
                reason = (
                    f"Ready — Audit v2 {verdict} ({raw_e} E, {raw_w} W, {n_cl} cluster(s))."
                )
            else:
                reason = f"Ready — Integrity Audit ({len(issues)} finding(s))."
    return ReportCatalogEntry(
        report_id="integrity_audit",
        title="Integrity Audit Report (A2L + Firmware)",
        category="Verification",
        available=available,
        reason=reason,
        supports_md=True,
        supports_html=True,
    )


def build_report_catalog(
    snapshot: ReportSessionSnapshot,
) -> Tuple[ReportCatalogEntry, ...]:
    """
    Summary:
        Evaluate live session state and return the deterministic 10-entry
        Reports Hub catalog with fail-closed availability and explicit reasons.

    Args:
        snapshot (ReportSessionSnapshot): Immutable snapshot of current session
            artifacts.

    Returns:
        Tuple[ReportCatalogEntry, ...]: Ten entries in exact
        :data:`REPORT_HUB_IDS` order, every entry carrying a non-empty
        ``reason``.

    Raises:
        None.

    Data Flow:
        - Inspects each report family's required session artifact in order.
        - Rejects missing, refused, or malformed artifacts (``available=False``).
        - Returns a deterministic tuple of :class:`ReportCatalogEntry` items.

    Dependencies:
        Uses:
            - :func:`_evaluate_project_entry`
            - :func:`_evaluate_before_after_entry`
            - :func:`_evaluate_ab_diff_entry`
            - :func:`_evaluate_check_report_entry`
            - :func:`_evaluate_mac_diff_entry`
            - :func:`_evaluate_a2l_diff_entry`
            - :func:`_evaluate_full_cal_compare_entry`
            - :func:`_evaluate_cdfx_import_entry`
            - :func:`_evaluate_flow_run_entry`
            - :func:`_evaluate_integrity_audit_entry`
        Used by:
            - :func:`generate_selected_reports`
            - ``s19_app.tui.app.reports`` (Wave 4 Inc 7b)

    Example:
        >>> len(build_report_catalog(ReportSessionSnapshot()))
        10
    """
    return (
        _evaluate_project_entry(snapshot),
        _evaluate_before_after_entry(snapshot),
        _evaluate_ab_diff_entry(snapshot),
        _evaluate_check_report_entry(snapshot),
        _evaluate_mac_diff_entry(snapshot),
        _evaluate_a2l_diff_entry(snapshot),
        _evaluate_full_cal_compare_entry(snapshot),
        _evaluate_cdfx_import_entry(snapshot),
        _evaluate_flow_run_entry(snapshot),
        _evaluate_integrity_audit_entry(snapshot),
    )


def _resolve_batch_destination(
    project_dir: Optional[Path],
    dest_input: Optional[str],
) -> Tuple[Optional[Path], bool, Tuple[str, ...]]:
    """
    Summary:
        Validate explicit ``dest_input`` or active ``project_dir`` before any
        report is written (``R-RPT-HUB.4``).

    Args:
        project_dir (Optional[Path]): Active project directory, or ``None``.
        dest_input (Optional[str]): Optional operator-supplied destination path.

    Returns:
        Tuple[Optional[Path], bool, Tuple[str, ...]]:
        ``(dest_dir, use_explicit_dest, diagnostics)``. ``dest_dir`` is ``None``
        with non-empty ``diagnostics`` when validation fails.
    """
    if dest_input is not None:
        if not isinstance(dest_input, str):
            return (
                None,
                False,
                ("Destination path must be a string — refusing to write.",),
            )
        if "\x00" in dest_input:
            return (
                None,
                False,
                ("Destination path contains an embedded NUL byte — refusing to write.",),
            )
        stripped = dest_input.strip()
        if stripped:
            try:
                candidate = Path(stripped).expanduser()
                st = os.lstat(candidate)
            except (OSError, ValueError, RuntimeError) as exc:
                return (
                    None,
                    False,
                    (
                        f"Destination directory does not exist or is invalid: "
                        f"{stripped!r} ({type(exc).__name__}) — refusing to write.",
                    ),
                )
            if stat.S_ISLNK(st.st_mode):
                return (
                    None,
                    False,
                    (
                        f"Destination path is a symbolic link: {stripped!r} — "
                        "refusing to write.",
                    ),
                )
            if not stat.S_ISDIR(st.st_mode):
                return (
                    None,
                    False,
                    (
                        f"Destination path is not a directory: {stripped!r} — "
                        "refusing to write.",
                    ),
                )
            try:
                resolved = candidate.resolve()
                is_dir = resolved.is_dir()
            except (OSError, ValueError, RuntimeError) as exc:
                return (
                    None,
                    False,
                    (
                        f"Destination path could not be resolved: {stripped!r} "
                        f"({type(exc).__name__}) — refusing to write.",
                    ),
                )
            if not is_dir:
                return (
                    None,
                    False,
                    (
                        f"Destination is not an existing directory: {stripped!r} — "
                        "refusing to write.",
                    ),
                )
            return resolved, True, ()

    if project_dir is None:
        return (
            None,
            False,
            (
                "No destination directory supplied and no active project — "
                "refusing to write.",
            ),
        )

    proj_str = str(project_dir)
    if "\x00" in proj_str:
        return (
            None,
            False,
            ("Active project path contains an embedded NUL byte — refusing to write.",),
        )
    proj_path = Path(project_dir)
    try:
        proj_st = os.lstat(proj_path)
    except (OSError, ValueError, RuntimeError) as exc:
        return (
            None,
            False,
            (
                f"Active project directory does not exist: {proj_path} "
                f"({type(exc).__name__}) — refusing to write.",
            ),
        )
    if stat.S_ISLNK(proj_st.st_mode) or not stat.S_ISDIR(proj_st.st_mode):
        return (
            None,
            False,
            (
                f"Active project directory is invalid or a symbolic link: "
                f"{proj_path} — refusing to write.",
            ),
        )

    reports_dir = proj_path / REPORTS_DIR_NAME
    try:
        rep_st = os.lstat(reports_dir)
    except FileNotFoundError:
        return reports_dir, False, ()
    except (OSError, ValueError, RuntimeError) as exc:
        return (
            None,
            False,
            (
                f"Cannot inspect project reports directory: {reports_dir} "
                f"({type(exc).__name__}) — refusing to write.",
            ),
        )
    if stat.S_ISLNK(rep_st.st_mode):
        return (
            None,
            False,
            (
                f"Project reports destination is a symbolic link: {reports_dir} — "
                "refusing to write.",
            ),
        )
    if not stat.S_ISDIR(rep_st.st_mode):
        return (
            None,
            False,
            (
                f"Project reports path exists and is not a directory: "
                f"{reports_dir} — refusing to write.",
            ),
        )
    return reports_dir, False, ()


def _invoke_whole_report_override(
    fn: Callable[..., Any],
    snapshot: ReportSessionSnapshot,
    fmt: str,
    dest_dir: Path,
    clock: Clock,
) -> Any:
    """Invoke a whole-report writer override adapting cleanly to its signature."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(snapshot, fmt=fmt, dest_dir=dest_dir, clock=clock)
    params = sig.parameters
    if not params:
        return fn()
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    has_var_pos = any(
        p.kind == inspect.Parameter.VAR_POSITIONAL for p in params.values()
    )
    if has_var_kw and has_var_pos:
        return fn(snapshot, fmt=fmt, dest_dir=dest_dir, clock=clock)
    if has_var_kw:
        if "snapshot" in params:
            return fn(snapshot=snapshot, fmt=fmt, dest_dir=dest_dir, clock=clock)
        return fn(snapshot, fmt=fmt, dest_dir=dest_dir, clock=clock)

    available_kw: Dict[str, Any] = {
        "snapshot": snapshot,
        "fmt": fmt,
        "dest_dir": dest_dir,
        "dest_input": str(dest_dir),
        "project_dir": snapshot.project_dir,
        "clock": clock,
        "now_fn": clock,
    }
    if all(
        name in available_kw or p.default is not inspect.Parameter.empty
        for name, p in params.items()
        if p.kind != inspect.Parameter.VAR_POSITIONAL
    ):
        pos_only = [
            available_kw[name]
            for name, p in params.items()
            if name in available_kw and p.kind == inspect.Parameter.POSITIONAL_ONLY
        ]
        kwargs = {
            name: available_kw[name]
            for name, p in params.items()
            if name in available_kw and p.kind != inspect.Parameter.POSITIONAL_ONLY
        }
        return fn(*pos_only, **kwargs)

    pos_args = (snapshot, fmt, dest_dir, clock)
    if has_var_pos:
        return fn(*pos_args)
    pos_count = sum(
        1
        for p in params.values()
        if p.kind
        in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
        )
    )
    return fn(*pos_args[:pos_count])


def _invoke_format_writer(
    fn: Callable[..., Any],
    *args: Any,
    **kwargs: Any,
) -> Any:
    """Invoke a per-format writer, supporting zero-arg test doubles cleanly."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(*args, **kwargs)
    if not sig.parameters:
        return fn()
    return fn(*args, **kwargs)


def _extract_outcome_paths(
    raw_result: Any,
) -> Tuple[bool, Tuple[Path, ...], Tuple[str, ...]]:
    """Normalize a single-writer return value into ``(ok, paths, diagnostics)``."""
    if isinstance(raw_result, Path):
        return True, (raw_result,), ()
    if hasattr(raw_result, "refused"):
        diags = tuple(str(d) for d in getattr(raw_result, "diagnostics", ()))
        path = getattr(raw_result, "path", None)
        if getattr(raw_result, "refused", False) or path is None:
            return False, (), diags or ("Report writer refused the request.",)
        return True, (Path(path),), diags
    if hasattr(raw_result, "written"):
        diags = tuple(str(d) for d in getattr(raw_result, "diagnostics", ()))
        if not getattr(raw_result, "written", False):
            return False, (), diags or ("Report writer did not write output.",)
        found: List[Path] = []
        for attr in ("path", "md_path", "html_path"):
            val = getattr(raw_result, attr, None)
            if val is not None:
                found.append(Path(val))
        if not found:
            return False, (), diags or ("Report writer reported no output path.",)
        return True, tuple(found), diags
    if isinstance(raw_result, Sequence) and not isinstance(raw_result, (str, bytes)):
        paths = tuple(Path(p) for p in raw_result if p is not None)
        if paths:
            return True, paths, ()
        return False, (), ("Report writer returned an empty path sequence.",)
    return False, (), ("Report writer returned an unrecognized result.",)


def _coerce_whole_override_outcome(
    report_id: str,
    raw_result: Any,
) -> ReportBatchItemOutcome:
    """Convert the return value of a whole-report override into an item outcome."""
    if isinstance(raw_result, ReportBatchItemOutcome):
        return raw_result
    ok, paths, diags = _extract_outcome_paths(raw_result)
    reason = "" if ok else (diags[0] if diags else "Report writer failed.")
    return ReportBatchItemOutcome(
        report_id=report_id,
        ok=ok,
        skipped=False,
        paths=paths,
        diagnostics=diags,
        reason=reason,
    )


def _run_dual_format_writers(
    report_id: str,
    fmt: str,
    md_call: Callable[[], Any],
    html_call: Callable[[], Any],
    written_paths: List[Path],
) -> ReportBatchItemOutcome:
    """Run requested MD and/or HTML writers and merge into one item outcome."""
    diagnostics: List[str] = []
    all_ok = True
    if fmt in ("md", "both"):
        ok, paths, diags = _extract_outcome_paths(md_call())
        written_paths.extend(paths)
        diagnostics.extend(diags)
        all_ok = all_ok and ok
    if fmt in ("html", "both"):
        ok, paths, diags = _extract_outcome_paths(html_call())
        written_paths.extend(paths)
        diagnostics.extend(diags)
        all_ok = all_ok and ok
    reason = "" if all_ok else (diagnostics[0] if diagnostics else "Report generation failed.")
    return ReportBatchItemOutcome(
        report_id=report_id,
        ok=all_ok,
        skipped=False,
        paths=tuple(written_paths),
        diagnostics=tuple(diagnostics),
        reason=reason,
    )


def _generate_project_item(
    snapshot: ReportSessionSnapshot,
    fmt: str,
    dest_dir: Path,
    use_explicit_dest: bool,
    clock: Clock,
    writers: Mapping[str, Callable[..., Any]],
    written_paths: List[Path],
) -> ReportBatchItemOutcome:
    """Generate the Markdown and/or HTML project summary report."""
    extracted, reason = _extract_project_execution(snapshot)
    if extracted is None or snapshot.project_dir is None:
        return ReportBatchItemOutcome(
            report_id="project",
            ok=False,
            skipped=True,
            paths=(),
            diagnostics=(reason,),
            reason=reason,
        )
    execution_mode, assignment_source, variant_results = extracted
    options = ReportOptions(
        execution_mode=execution_mode,
        assignment_source=assignment_source,
        declared_regions=tuple(snapshot.declared_regions),
    )

    def _run_staged_or_direct(
        key: str,
        default_writer: Callable[..., Path],
        ext: str,
    ) -> Any:
        if use_explicit_dest and key not in writers:
            generated_at = clock()
            with tempfile.TemporaryDirectory(prefix="s19-rpt-proj-") as tmp_root:
                staged_path = default_writer(
                    Path(tmp_root),
                    variant_results,
                    options,
                    variant_set=snapshot.variant_set,
                    now_fn=lambda: generated_at,
                )
                payload = staged_path.read_bytes()
            filename = _next_report_filename(dest_dir, generated_at, ext, "report")
            target = dest_dir / filename
            _write_bytes_atomic(target, payload)
            return target
        writer = writers.get(key, default_writer)
        return _invoke_format_writer(
            writer,
            Path(snapshot.project_dir),
            variant_results,
            options,
            variant_set=snapshot.variant_set,
            now_fn=clock,
        )

    return _run_dual_format_writers(
        "project",
        fmt,
        lambda: _run_staged_or_direct("project:md", generate_project_report, ".md"),
        lambda: _run_staged_or_direct("project:html", generate_project_report_html, ".html"),
        written_paths,
    )


def _generate_before_after_item(
    snapshot: ReportSessionSnapshot,
    fmt: str,
    dest_dir: Path,
    use_explicit_dest: bool,
    clock: Clock,
    writers: Mapping[str, Callable[..., Any]],
    written_paths: List[Path],
) -> ReportBatchItemOutcome:
    """Generate before/after patch report strictly honoring ``fmt``."""
    summary = snapshot.change_summary
    saved_raw = getattr(summary, "saved_path", None)
    original_path = _resolve_loaded_path(snapshot.loaded_file)
    if summary is None or saved_raw is None or original_path is None:
        msg = "Before/after prerequisites are incomplete."
        return ReportBatchItemOutcome(
            report_id="before_after",
            ok=False,
            skipped=False,
            paths=(),
            diagnostics=(msg,),
            reason=msg,
        )
    saved_path = Path(saved_raw)
    if not original_path.is_file():
        msg = f"Original image no longer on disk: {original_path}"
        return ReportBatchItemOutcome(
            report_id="before_after",
            ok=False,
            skipped=False,
            paths=(),
            diagnostics=(msg,),
            reason=msg,
        )
    if not saved_path.is_file():
        msg = f"Saved patched image no longer on disk: {saved_path}"
        return ReportBatchItemOutcome(
            report_id="before_after",
            ok=False,
            skipped=False,
            paths=(),
            diagnostics=(msg,),
            reason=msg,
        )
    stamped = getattr(summary, "source_image_path", None)
    if stamped is None or Path(stamped).resolve() != original_path.resolve():
        msg = (
            f"Stale change summary: loaded image ({original_path}) does not "
            f"match summary source ({stamped if stamped is not None else 'unknown'})."
        )
        return ReportBatchItemOutcome(
            report_id="before_after",
            ok=False,
            skipped=False,
            paths=(),
            diagnostics=(msg,),
            reason=msg,
        )
    containment_root = (
        Path(snapshot.project_dir)
        if snapshot.project_dir is not None
        else Path(snapshot.workarea)
    )
    if not saved_path.resolve().is_relative_to(containment_root.resolve()):
        msg = (
            f"Stale change summary: saved patched image {saved_path} lies "
            f"outside {containment_root}."
        )
        return ReportBatchItemOutcome(
            report_id="before_after",
            ok=False,
            skipped=False,
            paths=(),
            diagnostics=(msg,),
            reason=msg,
        )

    comparison = compare_images(
        ImageSource(
            kind=SOURCE_EXTERNAL,
            raw_path=str(original_path),
            label=original_path.name,
        ),
        ImageSource(
            kind=SOURCE_EXTERNAL,
            raw_path=str(saved_path),
            label=saved_path.name,
        ),
        a2l_data=snapshot.a2l_data,
        mac_records=snapshot.mac_records,
    )
    if comparison.refused:
        diags = tuple(str(d) for d in comparison.diagnostics)
        msg = diags[0] if diags else "Before/after comparison was refused."
        return ReportBatchItemOutcome(
            report_id="before_after",
            ok=False,
            skipped=False,
            paths=(),
            diagnostics=diags or (msg,),
            reason=msg,
        )

    provenance = BeforeAfterProvenance(
        original_path=original_path,
        saved_path=saved_path,
        applied_at_utc=summary.timestamp_utc,
        change_doc_path=summary.source_path,
    )
    kwargs: Dict[str, Any] = {
        "mem_map_a": _load_map(original_path),
        "mem_map_b": _load_map(saved_path),
        "project_dir": None if use_explicit_dest else Path(snapshot.project_dir),
        "dest_input": str(dest_dir) if use_explicit_dest else None,
        "provenance": provenance,
        "linkage_entries": summary.entries,
        "filename_stem": _BEFORE_AFTER_REPORT_STEM,
        "now_fn": clock,
    }
    if snapshot.a2l_data is not None:
        kwargs["a2l_data"] = snapshot.a2l_data
    if snapshot.a2l_records is not None:
        kwargs["a2l_records"] = snapshot.a2l_records
    if snapshot.mac_records is not None:
        kwargs["mac_records"] = snapshot.mac_records

    md_writer = writers.get("before_after:md", generate_diff_report)
    html_writer = writers.get("before_after:html", generate_diff_report_html)
    return _run_dual_format_writers(
        "before_after",
        fmt,
        lambda: _invoke_format_writer(md_writer, comparison, **kwargs),
        lambda: _invoke_format_writer(html_writer, comparison, **kwargs),
        written_paths,
    )


def _generate_ab_diff_item(
    snapshot: ReportSessionSnapshot,
    fmt: str,
    dest_dir: Path,
    use_explicit_dest: bool,
    clock: Clock,
    writers: Mapping[str, Callable[..., Any]],
    written_paths: List[Path],
) -> ReportBatchItemOutcome:
    """Generate A2B image diff report in requested format(s)."""
    kwargs: Dict[str, Any] = {
        "mem_map_a": dict(snapshot.ab_diff_mem_map_a or {}),
        "mem_map_b": dict(snapshot.ab_diff_mem_map_b or {}),
        "project_dir": None if use_explicit_dest else Path(snapshot.project_dir),
        "dest_input": str(dest_dir) if use_explicit_dest else None,
        "a2l_records": snapshot.a2l_records,
        "mac_records": snapshot.mac_records,
        "now_fn": clock,
        "check_spec": snapshot.ab_diff_check_spec,
        "check_spec_name": snapshot.ab_diff_check_spec_name,
    }
    if snapshot.a2l_data is not None:
        kwargs["a2l_data"] = snapshot.a2l_data
    md_writer = writers.get("ab_diff:md", generate_diff_report)
    html_writer = writers.get("ab_diff:html", generate_diff_report_html)
    return _run_dual_format_writers(
        "ab_diff",
        fmt,
        lambda: _invoke_format_writer(md_writer, snapshot.ab_diff_result, **kwargs),
        lambda: _invoke_format_writer(html_writer, snapshot.ab_diff_result, **kwargs),
        written_paths,
    )


def _generate_artifact_item(
    report_id: str,
    artifact: Any,
    default_md_writer: Callable[..., Any],
    default_html_writer: Callable[..., Any],
    snapshot: ReportSessionSnapshot,
    fmt: str,
    dest_dir: Path,
    use_explicit_dest: bool,
    clock: Clock,
    writers: Mapping[str, Callable[..., Any]],
    written_paths: List[Path],
    *,
    html_extra_kwargs: Optional[Mapping[str, Any]] = None,
) -> ReportBatchItemOutcome:
    """Generate a MAC, A2L, or CDFX artifact report in requested format(s)."""
    kwargs: Dict[str, Any] = {
        "project_dir": None if use_explicit_dest else Path(snapshot.project_dir),
        "dest_input": str(dest_dir) if use_explicit_dest else None,
        "clock": clock,
    }
    html_kwargs: Dict[str, Any] = dict(kwargs)
    if html_extra_kwargs:
        html_kwargs.update(html_extra_kwargs)
    md_writer = writers.get(f"{report_id}:md", default_md_writer)
    html_writer = writers.get(f"{report_id}:html", default_html_writer)
    return _run_dual_format_writers(
        report_id,
        fmt,
        lambda: _invoke_format_writer(md_writer, artifact, **kwargs),
        lambda: _invoke_format_writer(html_writer, artifact, **html_kwargs),
        written_paths,
    )


def _resolve_snapshot_a2l_name(snapshot: ReportSessionSnapshot) -> str:
    if snapshot.a2l_name.strip():
        return snapshot.a2l_name.strip()
    if isinstance(snapshot.a2l_data, dict):
        raw_path = snapshot.a2l_data.get("path")
        if raw_path:
            return Path(str(raw_path)).name
    return ""


def _write_check_report_md_atomic(
    result: Any,
    dest_dir: Path,
    clock: Clock,
    *,
    document: Any = None,
    a2l_data: Optional[dict] = None,
    spec_name: str = "",
    image_name: str = "",
    a2l_name: str = "",
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    generated_at = clock()
    filename = _next_report_filename(dest_dir, generated_at, ".md", CHECK_REPORT_STEM)
    target = dest_dir / filename
    text = generate_check_report_md(
        result,
        document=document,
        a2l_data=a2l_data,
        spec_name=spec_name,
        image_name=image_name,
        a2l_name=a2l_name,
        generated_at=generated_at,
    )
    _write_bytes_atomic(target, text.replace("\r\n", "\n").encode("utf-8"))
    return target


def _write_check_report_html_atomic(
    result: Any,
    dest_dir: Path,
    clock: Clock,
    *,
    document: Any = None,
    a2l_data: Optional[dict] = None,
    spec_name: str = "",
    image_name: str = "",
    a2l_name: str = "",
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    generated_at = clock()
    filename = _next_report_filename(dest_dir, generated_at, ".html", CHECK_REPORT_STEM)
    target = dest_dir / filename
    text = generate_check_report_html(
        result,
        document=document,
        a2l_data=a2l_data,
        spec_name=spec_name,
        image_name=image_name,
        a2l_name=a2l_name,
        generated_at=generated_at,
    )
    _write_bytes_atomic(target, text.replace("\r\n", "\n").encode("utf-8"))
    return target


def _generate_check_report_item(
    snapshot: ReportSessionSnapshot,
    fmt: str,
    dest_dir: Path,
    use_explicit_dest: bool,
    clock: Clock,
    writers: Mapping[str, Callable[..., Any]],
    written_paths: List[Path],
) -> ReportBatchItemOutcome:
    """Generate Check Verification Markdown and/or HTML report atomically."""
    del use_explicit_dest  # dest_dir is already resolved (explicit or project/reports)
    loaded_path = _resolve_loaded_path(snapshot.loaded_file)
    image_name = loaded_path.name if loaded_path is not None else ""
    spec_name = snapshot.check_spec_name.strip()
    if not spec_name:
        src = getattr(snapshot.check_run_result, "source_path", None)
        if src is not None:
            spec_name = Path(src).name
    a2l_name = _resolve_snapshot_a2l_name(snapshot)
    extra_kw: Dict[str, Any] = {
        "document": snapshot.check_document,
        "a2l_data": snapshot.a2l_data,
        "spec_name": spec_name,
        "image_name": image_name,
        "a2l_name": a2l_name,
    }
    md_writer = writers.get("check_report:md", _write_check_report_md_atomic)
    html_writer = writers.get("check_report:html", _write_check_report_html_atomic)
    return _run_dual_format_writers(
        "check_report",
        fmt,
        lambda: _invoke_format_writer(
            md_writer, snapshot.check_run_result, dest_dir, clock, **extra_kw
        ),
        lambda: _invoke_format_writer(
            html_writer, snapshot.check_run_result, dest_dir, clock, **extra_kw
        ),
        written_paths,
    )


def _build_flow_report_state(snapshot: ReportSessionSnapshot) -> FlowReportState:
    """Convert ``snapshot.flow_run_result`` into a :class:`FlowReportState`."""
    res = snapshot.flow_run_result
    if isinstance(res, FlowReportState):
        if res.a2l_data is None and snapshot.a2l_data is not None:
            return replace(res, a2l_data=snapshot.a2l_data)
        return res
    status_val = getattr(res, "status", "")
    return FlowReportState(
        flow_name=snapshot.flow_run_name or "flow",
        block_results=list(getattr(res, "block_results", ())),
        aborted=status_val == FLOW_STATUS_ERROR,
        image_ranges=getattr(res, "image_ranges", None),
        pre_crc_ranges=tuple(getattr(res, "pre_crc_ranges", ())),
        written_paths=tuple(getattr(res, "written_paths", ())),
        project_dir=(
            Path(snapshot.project_dir) if snapshot.project_dir is not None else None
        ),
        change_records=tuple(getattr(res, "change_records", ())),
        refusals=tuple(getattr(res, "refusals", ())),
        source_records=tuple(getattr(res, "source_records", ())),
        check_records=tuple(getattr(res, "check_records", ())),
        crc_records=tuple(getattr(res, "crc_records", ())),
        a2b_records=tuple(getattr(res, "a2b_records", ())),
        external_records=tuple(getattr(res, "external_records", ())),
        write_records=tuple(getattr(res, "write_records", ())),
        paused=status_val == FLOW_STATUS_PAUSED,
        a2l_data=snapshot.a2l_data,
    )


def _write_bytes_atomic(target: Path, payload: bytes) -> None:
    """Write ``payload`` to ``target`` via an exclusive temp file + atomic replace."""
    part = target.with_name(f".{target.name}.{secrets.token_hex(6)}.part")
    try:
        with open(part, "xb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(part, target)
    except Exception:
        try:
            part.unlink()
        except OSError:
            pass
        raise


def _write_flow_report_atomic(
    state: FlowReportState,
    dest_dir: Path,
    clock: Clock,
) -> Path:
    """Compose and atomically write a Markdown flow report as UTF-8 LF bytes."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    generated_at = clock()
    filename = _next_report_filename(dest_dir, generated_at, ".md", FLOW_REPORT_STEM)
    target = dest_dir / filename
    _write_bytes_atomic(target, compose_flow_report(state, generated_at).encode("utf-8"))
    return target


def _write_flow_report_html_atomic(
    state: FlowReportState,
    dest_dir: Path,
    clock: Clock,
) -> Path:
    """Compose and atomically write a self-contained HTML flow report as UTF-8 LF bytes."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    generated_at = clock()
    filename = _next_report_filename(dest_dir, generated_at, ".html", FLOW_REPORT_STEM)
    target = dest_dir / filename
    _write_bytes_atomic(
        target, compose_flow_report_html(state, generated_at).encode("utf-8")
    )
    return target


def _generate_flow_run_item(
    snapshot: ReportSessionSnapshot,
    fmt: str,
    dest_dir: Path,
    clock: Clock,
    writers: Mapping[str, Callable[..., Any]],
    written_paths: List[Path],
) -> ReportBatchItemOutcome:
    """Generate the Markdown and/or HTML flow execution report atomically."""
    state = _build_flow_report_state(snapshot)
    md_writer = writers.get("flow_run:md", _write_flow_report_atomic)
    html_writer = writers.get("flow_run:html", _write_flow_report_html_atomic)
    return _run_dual_format_writers(
        "flow_run",
        fmt,
        lambda: _invoke_format_writer(md_writer, state, dest_dir, clock),
        lambda: _invoke_format_writer(html_writer, state, dest_dir, clock),
        written_paths,
    )


def _generate_integrity_audit_item(
    snapshot: ReportSessionSnapshot,
    fmt: str,
    dest_dir: Path,
    clock: Clock,
    writers: Mapping[str, Callable[..., Any]],
    written_paths: List[Path],
) -> ReportBatchItemOutcome:
    """Generate the Markdown and/or HTML Integrity Audit v2 report atomically."""
    loaded_path = _resolve_loaded_path(snapshot.loaded_file)
    fw_name = loaded_path.name if loaded_path is not None else ""
    mac_path = getattr(snapshot.loaded_file, "mac_path", None)
    mac_name = Path(mac_path).name if mac_path is not None else ""
    a2l_name = _resolve_snapshot_a2l_name(snapshot)
    extra_kw: Dict[str, Any] = {
        "a2l_data": snapshot.a2l_data,
        "a2l_records": snapshot.a2l_records,
        "loaded_file": snapshot.loaded_file,
        "firmware_name": fw_name,
        "a2l_name": a2l_name,
        "mac_name": mac_name,
    }
    md_writer = writers.get("integrity_audit:md", write_integrity_audit_md_atomic)
    html_writer = writers.get("integrity_audit:html", write_integrity_audit_html_atomic)
    return _run_dual_format_writers(
        "integrity_audit",
        fmt,
        lambda: _invoke_format_writer(
            md_writer, snapshot.validation_report, dest_dir, clock, **extra_kw
        ),
        lambda: _invoke_format_writer(
            html_writer, snapshot.validation_report, dest_dir, clock, **extra_kw
        ),
        written_paths,
    )


def _dispatch_single_report(
    report_id: str,
    snapshot: ReportSessionSnapshot,
    fmt: str,
    dest_dir: Path,
    use_explicit_dest: bool,
    clock: Clock,
    writers: Mapping[str, Callable[..., Any]],
    written_paths: List[Path],
) -> ReportBatchItemOutcome:
    """Dispatch one validated, available report family to its writer(s)."""
    if report_id in writers:
        raw = _invoke_whole_report_override(
            writers[report_id], snapshot, fmt, dest_dir, clock
        )
        outcome = _coerce_whole_override_outcome(report_id, raw)
        written_paths.extend(outcome.paths)
        return outcome

    if report_id == "project":
        return _generate_project_item(
            snapshot, fmt, dest_dir, use_explicit_dest, clock, writers, written_paths
        )
    if report_id == "before_after":
        return _generate_before_after_item(
            snapshot, fmt, dest_dir, use_explicit_dest, clock, writers, written_paths
        )
    if report_id == "ab_diff":
        return _generate_ab_diff_item(
            snapshot, fmt, dest_dir, use_explicit_dest, clock, writers, written_paths
        )
    if report_id == "check_report":
        return _generate_check_report_item(
            snapshot, fmt, dest_dir, use_explicit_dest, clock, writers, written_paths
        )
    if report_id == "mac_diff":
        return _generate_artifact_item(
            "mac_diff",
            snapshot.mac_compare_result,
            generate_mac_diff_report,
            generate_mac_diff_report_html,
            snapshot,
            fmt,
            dest_dir,
            use_explicit_dest,
            clock,
            writers,
            written_paths,
        )
    if report_id == "a2l_diff":
        return _generate_artifact_item(
            "a2l_diff",
            snapshot.a2l_compare_result,
            generate_a2l_diff_report,
            generate_a2l_diff_report_html,
            snapshot,
            fmt,
            dest_dir,
            use_explicit_dest,
            clock,
            writers,
            written_paths,
        )
    if report_id == "full_cal_compare":
        return _generate_artifact_item(
            "full_cal_compare",
            snapshot.full_cal_compare_result,
            generate_full_cal_compare_report,
            generate_full_cal_compare_report_html,
            snapshot,
            fmt,
            dest_dir,
            use_explicit_dest,
            clock,
            writers,
            written_paths,
        )
    if report_id == "cdfx_import":
        cdfx_html_extra = (
            {"a2l_data": snapshot.a2l_data}
            if snapshot.a2l_data is not None
            else None
        )
        return _generate_artifact_item(
            "cdfx_import",
            snapshot.cdfx_import_plan,
            generate_cdfx_import_report,
            generate_cdfx_import_report_html,
            snapshot,
            fmt,
            dest_dir,
            use_explicit_dest,
            clock,
            writers,
            written_paths,
            html_extra_kwargs=cdfx_html_extra,
        )
    if report_id == "integrity_audit":
        return _generate_integrity_audit_item(
            snapshot, fmt, dest_dir, clock, writers, written_paths
        )
    return _generate_flow_run_item(
        snapshot, fmt, dest_dir, clock, writers, written_paths
    )


def generate_selected_reports(
    snapshot: ReportSessionSnapshot,
    report_ids: Sequence[str],
    *,
    fmt: str = "both",
    dest_input: Optional[str] = None,
    clock: Optional[Clock] = None,
    writers: Optional[Mapping[str, Callable[..., Any]]] = None,
) -> BatchReportOutcome:
    """
    Summary:
        Generate all selected available reports in the requested format(s) into
        ``<project_dir>/reports/`` or an explicit destination directory with
        per-item skip handling and exception isolation.

    Args:
        snapshot (ReportSessionSnapshot): Live session artifact snapshot.
        report_ids (Sequence[str]): Ordered report identifiers to generate
            (deduplicated preserving first-seen order).
        fmt (str): Output format token — one of ``"md"``, ``"html"``, or
            ``"both"`` (default ``"both"``).
        dest_input (Optional[str]): Optional explicit existing non-symlink
            destination directory; when empty/``None``, writes into
            ``<snapshot.project_dir>/reports/``.
        clock (Optional[Clock]): Injectable UTC clock forwarded to every writer
            for deterministic timestamps and collision suffixing.
        writers (Optional[Mapping[str, Callable[..., Any]]]): Optional test/DI
            override mapping keyed by ``report_id`` or ``"{report_id}:{ext}"``.

    Returns:
        BatchReportOutcome: Refusal diagnostics with zero files written when
        whole-batch preflight fails, or ordered per-item outcomes and all
        written paths.

    Raises:
        None: Unexpected per-report writer exceptions are caught and isolated
        into failed :class:`ReportBatchItemOutcome` records (``R-RPT-HUB.6``).

    Data Flow:
        - Deduplicate ``report_ids`` and validate selection, ``fmt``, and
          destination before creating any directory or file (``R-RPT-HUB.4``).
        - Build live catalog via :func:`build_report_catalog`.
        - For each ID: skip unknown, unavailable, or format-unsupported entries
          with explicit reasons (``R-RPT-HUB.3``); dispatch available items
          inside a per-item ``try/except`` isolation boundary (``R-RPT-HUB.6``).
        - Collect all written paths and diagnostics into a
          :class:`BatchReportOutcome`.

    Dependencies:
        Uses:
            - :func:`build_report_catalog`
            - :func:`_resolve_batch_destination`
            - :func:`_dispatch_single_report`
        Used by:
            - ``s19_app.tui.app.reports`` (Wave 4 Inc 7b)
            - ``tests/test_report_hub_service.py``

    Example:
        >>> generate_selected_reports(ReportSessionSnapshot(), []).refused
        True
    """
    if not report_ids or isinstance(report_ids, (str, bytes)):
        return BatchReportOutcome(
            refused=True,
            items=(),
            written_paths=(),
            diagnostics=(
                "No reports selected — select at least one report to generate.",
            ),
        )

    deduped_ids: List[str] = []
    seen: set[str] = set()
    for rid in report_ids:
        if not isinstance(rid, str):
            return BatchReportOutcome(
                refused=True,
                items=(),
                written_paths=(),
                diagnostics=(
                    f"Invalid report identifier type {type(rid).__name__} — expected str.",
                ),
            )
        if rid not in seen:
            seen.add(rid)
            deduped_ids.append(rid)

    if not isinstance(fmt, str) or fmt not in VALID_REPORT_FORMATS:
        return BatchReportOutcome(
            refused=True,
            items=(),
            written_paths=(),
            diagnostics=(
                f"Invalid report format {fmt!r} — expected one of 'md', 'html', "
                "or 'both'.",
            ),
        )

    dest_dir, use_explicit_dest, dest_diags = _resolve_batch_destination(
        snapshot.project_dir, dest_input
    )
    if dest_dir is None:
        return BatchReportOutcome(
            refused=True,
            items=(),
            written_paths=(),
            diagnostics=dest_diags,
        )

    catalog_by_id: Dict[str, ReportCatalogEntry] = {
        entry.report_id: entry for entry in build_report_catalog(snapshot)
    }
    active_clock: Clock = clock if clock is not None else _utc_now
    active_writers: Mapping[str, Callable[..., Any]] = writers or {}

    outcomes: List[ReportBatchItemOutcome] = []
    all_written: List[Path] = []
    batch_diagnostics: List[str] = []

    for rid in deduped_ids:
        entry = catalog_by_id.get(rid)
        if entry is None:
            reason = f"Unknown report ID: {rid!r}."
            item = ReportBatchItemOutcome(
                report_id=rid,
                ok=False,
                skipped=True,
                paths=(),
                diagnostics=(reason,),
                reason=reason,
            )
            outcomes.append(item)
            batch_diagnostics.append(reason)
            continue

        if not entry.available:
            item = ReportBatchItemOutcome(
                report_id=rid,
                ok=False,
                skipped=True,
                paths=(),
                diagnostics=(entry.reason,),
                reason=entry.reason,
            )
            outcomes.append(item)
            batch_diagnostics.append(f"{rid}: {entry.reason}")
            continue

        if fmt == "html" and not entry.supports_html:
            reason = (
                f"HTML format not supported for {entry.title} (Markdown only)."
            )
            item = ReportBatchItemOutcome(
                report_id=rid,
                ok=False,
                skipped=True,
                paths=(),
                diagnostics=(reason,),
                reason=reason,
            )
            outcomes.append(item)
            batch_diagnostics.append(f"{rid}: {reason}")
            continue

        written_for_item: List[Path] = []
        try:
            item = _dispatch_single_report(
                rid,
                snapshot,
                fmt,
                dest_dir,
                use_explicit_dest,
                active_clock,
                active_writers,
                written_for_item,
            )
        except Exception as exc:  # noqa: BLE001 — R-RPT-HUB.6 per-item isolation
            err = f"{type(exc).__name__}: {exc}"
            item = ReportBatchItemOutcome(
                report_id=rid,
                ok=False,
                skipped=False,
                paths=tuple(written_for_item),
                diagnostics=(err,),
                reason=err,
            )
        outcomes.append(item)
        all_written.extend(item.paths)
        for diag in item.diagnostics:
            batch_diagnostics.append(f"{rid}: {diag}")

    return BatchReportOutcome(
        refused=False,
        items=tuple(outcomes),
        written_paths=tuple(all_written),
        diagnostics=tuple(batch_diagnostics),
    )


def collect_recent_reports(
    directory: Optional[Path],
    *,
    limit: int = 50,
) -> Tuple[Path, ...]:
    """
    Summary:
        Scan ``directory`` in a single pass and return recent canonical
        Markdown and HTML reports across all report families sorted newest-first,
        excluding symbolic links and non-regular files (``R-RPT-HUB.5``).

    Args:
        directory (Optional[Path]): Reports directory to scan, or ``None``.
        limit (int): Maximum number of report paths to return (default ``50``).

    Returns:
        Tuple[Path, ...]: Matching regular report paths sorted newest-first by
        ``(timestamp_str, counter_int, filename)`` and sliced to ``[:limit]``.
        Returns ``()`` when ``directory`` is missing, invalid, symlinked, or
        ``limit <= 0``.

    Raises:
        None.

    Data Flow:
        - Reject ``None``, NUL-bearing, missing, symlinked, or non-directory
          inputs via ``os.lstat``.
        - Iterate ``directory.iterdir()`` once, filtering each entry through
          ``os.lstat`` (rejecting symlinks and non-regular files) and
          :data:`REPORT_HUB_FILENAME_REGEX`.
        - Sort descending by parsed ``(timestamp_str, counter_int, name)`` and
          return at most ``limit`` paths.

    Dependencies:
        Uses:
            - :data:`REPORT_HUB_FILENAME_REGEX`
            - ``os.lstat`` / ``stat.S_ISLNK`` / ``stat.S_ISREG``
        Used by:
            - ``s19_app.tui.app.reports`` (Wave 4 Inc 7b)
            - ``tests/test_report_hub_service.py``

    Example:
        >>> collect_recent_reports(None)
        ()
    """
    if directory is None or limit <= 0:
        return ()
    dir_str = str(directory)
    if "\x00" in dir_str:
        return ()
    target_dir = Path(directory)
    try:
        dir_st = os.lstat(target_dir)
    except (OSError, ValueError):
        return ()
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        return ()

    keyed: List[Tuple[Tuple[str, int, str], Path]] = []
    try:
        entries = list(target_dir.iterdir())
    except OSError:
        return ()

    for entry in entries:
        try:
            st = os.lstat(entry)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            continue
        match = REPORT_HUB_FILENAME_REGEX.match(entry.name)
        if match is None:
            continue
        ts_str = match.group(1)
        counter = int(match.group(2)) if match.group(2) is not None else 0
        keyed.append(((ts_str, counter, entry.name), entry))

    keyed.sort(key=lambda pair: pair[0], reverse=True)
    return tuple(path for _key, path in keyed[:limit])
