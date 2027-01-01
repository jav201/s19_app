"""Independent acceptance & contract tests for Unified Reports Hub Service (INC 7a).

Covers requirements ``R-RPT-HUB.1`` through ``R-RPT-HUB.7`` from
``.dev-flow/2026-12-07-compare-cdfx-reports/inc-7a/01-requirements.md`` and
``interfaces.md`` §6 against ``s19_app.tui.services.report_hub_service``.
"""

from __future__ import annotations

import ast
from datetime import datetime, timezone
from pathlib import Path
from typing import Tuple

from s19_app.core import S19File
from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.changes.model import ChangeSummary
from s19_app.tui.models import ProjectVariantSet, VariantDescriptor
from s19_app.tui.services.a2l_compare_service import (
    A2lCompareResult,
    compare_a2l_files,
)
from s19_app.tui.services.before_after_service import build_loaded_s19
from s19_app.tui.services.cdfx_import_service import (
    CdfxImportPlan,
    reconcile_cdfx_with_a2l,
)
from s19_app.tui.services.cdfx_reader import parse_cdfx_file
from s19_app.tui.services.compare_service import (
    SOURCE_EXTERNAL,
    ImageSource,
    compare_images,
)
from s19_app.tui.services.diff_report_service import FlowRunResult
from s19_app.tui.services.flow_report_service import BLOCK_STATUS_OK, BlockResult
from s19_app.tui.services.mac_compare_service import (
    MacCompareResult,
    compare_mac_files,
)
from s19_app.tui.services.report_hub_service import (
    REPORT_HUB_IDS,
    BatchReportOutcome,
    ReportBatchItemOutcome,
    ReportCatalogEntry,
    ReportSessionSnapshot,
    build_report_catalog,
    collect_recent_reports,
    generate_selected_reports,
)
from s19_app.tui.services.report_service import (
    REPORT_SOURCE_DEFAULT,
    SCOPE_ACTIVE,
    VariantExecutionResult,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
A2L_V161 = REPO_ROOT / "examples" / "case_00_public" / "ASAP2_Demo_V161.a2l"
A2L_V171 = REPO_ROOT / "examples" / "case_00_public" / "ASAP2_Demo_V171.a2l"
HUB_SERVICE_PATH = REPO_ROOT / "s19_app" / "tui" / "services" / "report_hub_service.py"

_S19_ORIGINAL = "S0030000FC\nS10510001122B7\nS9030000FC\n"
_S19_PATCHED = "S0030000FC\nS10510001133A6\nS9030000FC\n"

_DEMO_CDFX_XML = """<?xml version="1.0" encoding="UTF-8"?>
<MSRSW>
  <SHORT-NAME>DemoCal</SHORT-NAME>
  <CATEGORY>CDF20</CATEGORY>
  <SW-SYSTEMS>
    <SW-SYSTEM>
      <SW-INSTANCE-SPEC>
        <SW-INSTANCE-TREE>
          <SW-INSTANCE-TREE-ORIGIN>
            <SYMBOLIC-FILE>ASAP2_Demo_V161.a2l</SYMBOLIC-FILE>
            <DATA-FILE>demo.s19</DATA-FILE>
          </SW-INSTANCE-TREE-ORIGIN>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.SCALAR.UBYTE.IDENTICAL</SHORT-NAME>
            <LONG-NAME>Scalar UBYTE</LONG-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <SW-VALUES-PHYS>
                <V>42</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
        </SW-INSTANCE-TREE>
      </SW-INSTANCE-SPEC>
    </SW-SYSTEM>
  </SW-SYSTEMS>
</MSRSW>
"""


def _fixed_clock(
    hour: int = 14, minute: int = 0, second: int = 0
):
    """Return a deterministic UTC clock callable for report timestamping."""
    instant = datetime(2026, 12, 7, hour, minute, second, tzinfo=timezone.utc)
    return lambda: instant


def _build_mac_compare(base_dir: Path) -> Tuple[MacCompareResult, Path]:
    """Build a real non-refused ``MacCompareResult`` from two temporary MAC files."""
    mac_dir = base_dir / "_mac_inputs"
    mac_dir.mkdir(parents=True, exist_ok=True)
    mac_a = mac_dir / "baseline.mac"
    mac_b = mac_dir / "candidate.mac"
    mac_a.write_text("Tag_Alpha=0x1000\nTag_Beta=0x1004\n", encoding="utf-8")
    mac_b.write_text("Tag_Alpha=0x1010\nTag_Gamma=0x1020\n", encoding="utf-8")
    result = compare_mac_files(mac_a, mac_b)
    assert result.refused is False
    return result, mac_a


def _build_a2l_compare() -> A2lCompareResult:
    """Build a real non-refused ``A2lCompareResult`` from public ASAP2 demos."""
    result = compare_a2l_files(A2L_V161, A2L_V171)
    assert result.refused is False
    return result


def _build_cdfx_plan(base_dir: Path) -> CdfxImportPlan:
    """Build a real non-refused ``CdfxImportPlan`` reconciled against V161 A2L."""
    cdfx_dir = base_dir / "_cdfx_inputs"
    cdfx_dir.mkdir(parents=True, exist_ok=True)
    cdfx_path = cdfx_dir / "demo_cal.cdfx"
    cdfx_path.write_text(_DEMO_CDFX_XML, encoding="utf-8")
    doc = parse_cdfx_file(cdfx_path)
    assert doc.refused is False
    a2l_data = parse_a2l_file(A2L_V161)
    plan = reconcile_cdfx_with_a2l(doc, a2l_data)
    assert plan.refused is False
    return plan


def test_r_rpt_hub_1_catalog_availability_and_reasons(tmp_path: Path) -> None:
    """R-RPT-HUB.1: catalog evaluates all 8 kinds, format flags, availability, and refusals."""
    from s19_app.tui.services.full_calibration_compare_service import (
        CalibrationSetSpec,
        compare_full_calibration_sets,
    )

    expected_ids = (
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
    assert REPORT_HUB_IDS == expected_ids

    # 1. Empty snapshot -> 10 entries in canonical order, all unavailable with reasons.
    empty_catalog = build_report_catalog(ReportSessionSnapshot())
    assert isinstance(empty_catalog, tuple)
    assert len(empty_catalog) == 10
    assert tuple(entry.report_id for entry in empty_catalog) == REPORT_HUB_IDS

    for entry in empty_catalog:
        assert isinstance(entry, ReportCatalogEntry)
        assert entry.available is False
        assert isinstance(entry.reason, str) and entry.reason.strip()
        assert isinstance(entry.title, str) and entry.title.strip()
        assert isinstance(entry.category, str) and entry.category.strip()

    by_id = {entry.report_id: entry for entry in empty_catalog}
    for dual_fmt_id in REPORT_HUB_IDS:
        assert by_id[dual_fmt_id].supports_md is True
        assert by_id[dual_fmt_id].supports_html is True

    # 2. Fully populated snapshot with all 7 live artifacts -> all 7 available.
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()
    orig_s19 = proj_dir / "original.s19"
    patched_s19 = proj_dir / "patched.s19"
    orig_s19.write_text(_S19_ORIGINAL, encoding="utf-8")
    patched_s19.write_text(_S19_PATCHED, encoding="utf-8")

    loaded_orig = build_loaded_s19(orig_s19, S19File(str(orig_s19)), None, None)
    loaded_patched = build_loaded_s19(patched_s19, S19File(str(patched_s19)), None, None)

    variant_set = ProjectVariantSet(
        project_name="demo_project",
        variants=(
            VariantDescriptor(variant_id="v1", path=orig_s19, file_type="s19"),
        ),
        active_id="v1",
    )
    variant_result = VariantExecutionResult(
        variant_id="v1",
        status="ok",
        mem_map=dict(loaded_orig.mem_map),
    )
    last_execution = (
        proj_dir,
        SCOPE_ACTIVE,
        REPORT_SOURCE_DEFAULT,
        [variant_result],
    )
    change_summary = ChangeSummary(
        source_path=proj_dir / "demo.chg.json",
        kind="change",
        encoding="utf-8",
        value_mode="text",
        timestamp_utc=datetime(2026, 12, 7, 14, 0, 0, tzinfo=timezone.utc),
        variant_id="v1",
        counts={"applied": 1},
        entries=[],
        issues=[],
        saved_path=patched_s19,
        verify_result=None,
        source_image_path=orig_s19,
    )
    ab_diff_result = compare_images(
        ImageSource(kind=SOURCE_EXTERNAL, raw_path=str(orig_s19), label=orig_s19.name),
        ImageSource(
            kind=SOURCE_EXTERNAL, raw_path=str(patched_s19), label=patched_s19.name
        ),
    )
    assert ab_diff_result.refused is False

    mac_res, mac_a = _build_mac_compare(tmp_path)
    a2l_res = _build_a2l_compare()
    cdfx_plan = _build_cdfx_plan(tmp_path)
    flow_res = FlowRunResult(
        status=BLOCK_STATUS_OK,
        block_results=[
            BlockResult(
                index=0,
                kind="source",
                status=BLOCK_STATUS_OK,
                summary="loaded original.s19",
            )
        ],
        image_ranges=[(0x1000, 0x1001)],
    )

    full_cal_res = compare_full_calibration_sets(
        CalibrationSetSpec(orig_s19, A2L_V161),
        CalibrationSetSpec(patched_s19, A2L_V171),
        base_dir=tmp_path,
    )
    assert not full_cal_res.refused, full_cal_res.diagnostics

    from s19_app.tui.changes.model import CheckRunEntry, CheckRunResult

    from s19_app.validation import CoverageMetrics, ValidationReport

    chk_res = CheckRunResult(
        source_path=proj_dir / "demo.chk.json",
        timestamp_utc="2026-12-07T14:00:00Z",
        variant_id="v1",
        aggregates={"passed": 1, "failed": 0, "uncheckable": 0},
        entries=[CheckRunEntry("bytes", 0x1000, 0x1002, (0x01, 0x02), (0x01, 0x02), "pass", "direct", None)],
        issues=[],
    )
    val_report = ValidationReport(issues=[], coverage=CoverageMetrics())
    full_snapshot = ReportSessionSnapshot(
        project_dir=proj_dir,
        workarea=tmp_path,
        loaded_file=loaded_orig,
        variant_set=variant_set,
        last_execution=last_execution,
        change_summary=change_summary,
        ab_diff_result=ab_diff_result,
        ab_diff_mem_map_a=dict(loaded_orig.mem_map),
        ab_diff_mem_map_b=dict(loaded_patched.mem_map),
        mac_compare_result=mac_res,
        a2l_compare_result=a2l_res,
        full_cal_compare_result=full_cal_res,
        cdfx_import_plan=cdfx_plan,
        flow_run_result=flow_res,
        flow_run_name="demo_flow",
        check_run_result=chk_res,
        check_spec_name="demo.chk.json",
        validation_report=val_report,
    )
    full_catalog = build_report_catalog(full_snapshot)
    assert tuple(entry.report_id for entry in full_catalog) == REPORT_HUB_IDS
    for entry in full_catalog:
        assert entry.available is True, (
            f"Expected {entry.report_id!r} to be available, got reason={entry.reason!r}"
        )
        assert isinstance(entry.reason, str) and entry.reason.strip()

    # 3. Refused compare/import results must be marked unavailable.
    refused_mac = compare_mac_files(mac_a, mac_a)
    refused_a2l = compare_a2l_files(A2L_V161, A2L_V161)
    refused_cdfx = reconcile_cdfx_with_a2l(
        parse_cdfx_file(tmp_path / "missing.cdfx"),
        None,
    )
    refused_ab = compare_images(
        ImageSource(
            kind=SOURCE_EXTERNAL,
            raw_path=str(tmp_path / "missing_a.s19"),
            label="missing_a.s19",
        ),
        ImageSource(
            kind=SOURCE_EXTERNAL,
            raw_path=str(tmp_path / "missing_b.s19"),
            label="missing_b.s19",
        ),
    )
    refused_full_cal = compare_full_calibration_sets(
        CalibrationSetSpec(tmp_path / "missing_a.s19", A2L_V161),
        CalibrationSetSpec(tmp_path / "missing_b.s19", A2L_V171),
        base_dir=tmp_path,
    )
    assert refused_mac.refused is True
    assert refused_a2l.refused is True
    assert refused_full_cal.refused is True
    assert refused_cdfx.refused is True
    assert refused_ab.refused is True

    blocked_chk = CheckRunResult(
        source_path=proj_dir / "blocked.chk.json",
        timestamp_utc="2026-12-07T14:00:00Z",
        variant_id="",
        aggregates={"passed": 0, "failed": 0, "uncheckable": 0},
        entries=[],
        issues=[],
        run_blocked_reason_code="NO_IMAGE",
        run_blocked_reason="No image loaded.",
    )
    refused_snapshot = ReportSessionSnapshot(
        ab_diff_result=refused_ab,
        ab_diff_mem_map_a={},
        ab_diff_mem_map_b={},
        mac_compare_result=refused_mac,
        a2l_compare_result=refused_a2l,
        full_cal_compare_result=refused_full_cal,
        cdfx_import_plan=refused_cdfx,
        check_run_result=blocked_chk,
    )
    refused_by_id = {
        entry.report_id: entry for entry in build_report_catalog(refused_snapshot)
    }
    for rid in ("mac_diff", "a2l_diff", "full_cal_compare", "cdfx_import", "ab_diff", "check_report"):
        assert refused_by_id[rid].available is False
        assert refused_by_id[rid].reason.strip()


def test_r_rpt_hub_2_batch_generation_formats_and_no_overwrite(tmp_path: Path) -> None:
    """R-RPT-HUB.2: md-only, html-only, both into project reports/, and -01 no-overwrite."""
    mac_res, _ = _build_mac_compare(tmp_path)
    a2l_res = _build_a2l_compare()
    cdfx_plan = _build_cdfx_plan(tmp_path)
    selected = ("mac_diff", "a2l_diff", "cdfx_import")
    clock = _fixed_clock(14, 0, 0)

    snap_no_proj = ReportSessionSnapshot(
        mac_compare_result=mac_res,
        a2l_compare_result=a2l_res,
        cdfx_import_plan=cdfx_plan,
    )

    # 1. fmt="md" -> 3 .md files written, 0 .html files.
    dir_md = tmp_path / "out_md"
    dir_md.mkdir()
    out_md = generate_selected_reports(
        snap_no_proj,
        selected,
        fmt="md",
        dest_input=str(dir_md),
        clock=clock,
    )
    assert isinstance(out_md, BatchReportOutcome)
    assert out_md.refused is False
    assert len(out_md.items) == 3
    for item in out_md.items:
        assert isinstance(item, ReportBatchItemOutcome)
        assert item.ok is True
        assert item.skipped is False
        assert len(item.paths) == 1
        assert item.paths[0].suffix == ".md"
        assert item.paths[0].is_file() and item.paths[0].stat().st_size > 0
    md_files = sorted(dir_md.glob("*.md"))
    html_files = sorted(dir_md.glob("*.html"))
    assert len(md_files) == 3
    assert len(html_files) == 0
    assert {p.resolve() for p in out_md.written_paths} == {p.resolve() for p in md_files}

    # 2. fmt="html" -> 3 .html files written, 0 .md files.
    dir_html = tmp_path / "out_html"
    dir_html.mkdir()
    out_html = generate_selected_reports(
        snap_no_proj,
        selected,
        fmt="html",
        dest_input=str(dir_html),
        clock=clock,
    )
    assert out_html.refused is False
    assert len(out_html.items) == 3
    for item in out_html.items:
        assert item.ok is True
        assert item.skipped is False
        assert len(item.paths) == 1
        assert item.paths[0].suffix == ".html"
        assert item.paths[0].is_file() and item.paths[0].stat().st_size > 0
    html_only_files = sorted(dir_html.glob("*.html"))
    md_leak_files = sorted(dir_html.glob("*.md"))
    assert len(html_only_files) == 3
    assert len(md_leak_files) == 0
    assert {p.resolve() for p in out_html.written_paths} == {
        p.resolve() for p in html_only_files
    }

    # 3. fmt="both" into project_dir/reports -> 3 .md + 3 .html (6 files total).
    proj_dir = tmp_path / "proj_reports"
    proj_dir.mkdir()
    snap_proj = ReportSessionSnapshot(
        project_dir=proj_dir,
        mac_compare_result=mac_res,
        a2l_compare_result=a2l_res,
        cdfx_import_plan=cdfx_plan,
    )
    out_both_1 = generate_selected_reports(
        snap_proj,
        selected,
        fmt="both",
        dest_input=None,
        clock=clock,
    )
    assert out_both_1.refused is False
    assert len(out_both_1.items) == 3
    for item in out_both_1.items:
        assert item.ok is True
        assert item.skipped is False
        assert len(item.paths) == 2
        assert {p.suffix for p in item.paths} == {".md", ".html"}

    reports_dir = proj_dir / "reports"
    assert reports_dir.is_dir()
    assert len(out_both_1.written_paths) == 6
    first_paths = {p.resolve() for p in out_both_1.written_paths}
    assert all(p.parent.resolve() == reports_dir.resolve() for p in first_paths)
    assert all(p.is_file() and p.stat().st_size > 0 for p in first_paths)
    first_snapshots = {p: p.read_bytes() for p in first_paths}

    # 4. Re-run fmt="both" with the SAME clock -> 6 distinct -01 files, zero overwrite.
    out_both_2 = generate_selected_reports(
        snap_proj,
        selected,
        fmt="both",
        dest_input=None,
        clock=clock,
    )
    assert out_both_2.refused is False
    assert len(out_both_2.written_paths) == 6
    second_paths = {p.resolve() for p in out_both_2.written_paths}
    assert first_paths.isdisjoint(second_paths)
    assert all("-01-" in p.name for p in second_paths)
    assert all(p.is_file() and p.stat().st_size > 0 for p in second_paths)

    all_on_disk = list(reports_dir.iterdir())
    assert len(all_on_disk) == 12
    assert len(list(reports_dir.glob("*.md"))) == 6
    assert len(list(reports_dir.glob("*.html"))) == 6
    for orig_path, orig_bytes in first_snapshots.items():
        assert orig_path.read_bytes() == orig_bytes

    # 5. All remaining real writers: project, before_after, ab_diff, flow_run (MAJOR-1 & BLOCKER-1)
    full_proj = tmp_path / "full_proj"
    full_proj.mkdir()
    orig_s19 = full_proj / "orig.s19"
    patched_s19 = full_proj / "patched.s19"
    orig_s19.write_text(_S19_ORIGINAL, encoding="utf-8")
    patched_s19.write_text(_S19_PATCHED, encoding="utf-8")
    loaded_orig = build_loaded_s19(orig_s19, S19File(str(orig_s19)), None, None)
    loaded_patched = build_loaded_s19(patched_s19, S19File(str(patched_s19)), None, None)
    variant_set = ProjectVariantSet(
        project_name="hub_proj",
        variants=(VariantDescriptor(variant_id="v1", path=orig_s19, file_type="s19"),),
        active_id="v1",
    )
    last_execution = (
        full_proj,
        SCOPE_ACTIVE,
        REPORT_SOURCE_DEFAULT,
        [VariantExecutionResult(variant_id="v1", status="ok", mem_map=dict(loaded_orig.mem_map))],
    )
    change_summary = ChangeSummary(
        source_path=full_proj / "demo.chg.json",
        kind="change",
        encoding="utf-8",
        value_mode="text",
        timestamp_utc=datetime(2026, 12, 7, 14, 0, 0, tzinfo=timezone.utc),
        variant_id="v1",
        counts={"applied": 1},
        entries=[],
        issues=[],
        saved_path=patched_s19,
        verify_result=None,
        source_image_path=orig_s19,
    )
    ab_res = compare_images(
        ImageSource(kind=SOURCE_EXTERNAL, raw_path=str(orig_s19), label=orig_s19.name),
        ImageSource(kind=SOURCE_EXTERNAL, raw_path=str(patched_s19), label=patched_s19.name),
    )
    flow_res = FlowRunResult(
        status=BLOCK_STATUS_OK,
        block_results=[BlockResult(index=0, kind="source", status=BLOCK_STATUS_OK, summary="ok")],
        image_ranges=[(0x1000, 0x1001)],
    )
    full_snap = ReportSessionSnapshot(
        project_dir=full_proj,
        workarea=tmp_path,
        loaded_file=loaded_orig,
        variant_set=variant_set,
        last_execution=last_execution,
        change_summary=change_summary,
        ab_diff_result=ab_res,
        ab_diff_mem_map_a=dict(loaded_orig.mem_map),
        ab_diff_mem_map_b=dict(loaded_patched.mem_map),
        flow_run_result=flow_res,
        flow_run_name="release_flow",
    )

    # 5a. before_after strict format fidelity (md-only never leaks .html; html-only never leaks .md)
    ba_md_dir = tmp_path / "ba_md"
    ba_md_dir.mkdir()
    ba_md = generate_selected_reports(
        full_snap, ["before_after"], fmt="md", dest_input=str(ba_md_dir), clock=clock
    )
    assert ba_md.refused is False and ba_md.items[0].ok is True
    assert len(list(ba_md_dir.glob("*-before-after-report.md"))) == 1
    assert len(list(ba_md_dir.glob("*.html"))) == 0

    ba_html_dir = tmp_path / "ba_html"
    ba_html_dir.mkdir()
    ba_html = generate_selected_reports(
        full_snap, ["before_after"], fmt="html", dest_input=str(ba_html_dir), clock=clock
    )
    assert ba_html.refused is False and ba_html.items[0].ok is True
    assert len(list(ba_html_dir.glob("*-before-after-report.html"))) == 1
    assert len(list(ba_html_dir.glob("*.md"))) == 0

    # 5b. ab_diff, project, and flow_run all support fmt="html" (R-RPT-THEME.37)
    ab_dir = tmp_path / "ab_both"
    ab_dir.mkdir()
    ab_out = generate_selected_reports(
        full_snap, ["ab_diff", "project", "flow_run"], fmt="html", dest_input=str(ab_dir), clock=clock
    )
    assert ab_out.refused is False
    by_id = {it.report_id: it for it in ab_out.items}
    assert by_id["ab_diff"].ok is True and len(by_id["ab_diff"].paths) == 1
    assert by_id["project"].ok is True and by_id["project"].skipped is False
    assert len(by_id["project"].paths) == 1 and by_id["project"].paths[0].suffix == ".html"
    assert by_id["flow_run"].ok is True and len(by_id["flow_run"].paths) == 1
    assert by_id["flow_run"].paths[0].suffix == ".html"

    # 5c. BLOCKER-1 regression: project + flow_run with explicit dest_input honor dest_input
    #     for both MD and HTML and NEVER write through a symlinked project_dir/reports!
    victim_dir = tmp_path / "victim_reports"
    victim_dir.mkdir()
    (full_proj / "reports").symlink_to(victim_dir)
    safe_explicit = tmp_path / "safe_explicit"
    safe_explicit.mkdir()
    proj_flow = generate_selected_reports(
        full_snap,
        ["project", "flow_run"],
        fmt="both",
        dest_input=str(safe_explicit),
        clock=clock,
    )
    assert proj_flow.refused is False
    assert all(it.ok is True for it in proj_flow.items)
    assert list(victim_dir.iterdir()) == [], "project writer bypassed dest_input via symlink!"
    assert (safe_explicit / "20261207T140000Z-report.md").is_file()
    assert (safe_explicit / "20261207T140000Z-report.html").is_file()
    assert (safe_explicit / "20261207T140000Z-flow-report.md").is_file()
    assert (safe_explicit / "20261207T140000Z-flow-report.html").is_file()


def test_r_rpt_hub_3_6_skips_unavailable_and_isolates_writer_errors(
    tmp_path: Path,
) -> None:
    """R-RPT-HUB.3 & R-RPT-HUB.6: skip unavailable/unknown IDs and isolate writer exceptions."""
    mac_res, _ = _build_mac_compare(tmp_path)
    a2l_res = _build_a2l_compare()
    clock = _fixed_clock(14, 5, 0)

    snap = ReportSessionSnapshot(
        mac_compare_result=mac_res,
        a2l_compare_result=a2l_res,
        flow_run_result=None,
    )

    # R-RPT-HUB.3: unavailable flow_run & nonexistent_kind skipped while mac_diff succeeds.
    out_skip = tmp_path / "out_skip"
    out_skip.mkdir()
    res_skip = generate_selected_reports(
        snap,
        ["mac_diff", "flow_run", "nonexistent_kind"],
        fmt="md",
        dest_input=str(out_skip),
        clock=clock,
    )
    assert res_skip.refused is False
    assert len(res_skip.items) == 3
    skip_by_id = {item.report_id: item for item in res_skip.items}

    mac_item = skip_by_id["mac_diff"]
    assert mac_item.ok is True
    assert mac_item.skipped is False
    assert len(mac_item.paths) == 1
    assert mac_item.paths[0].suffix == ".md"
    assert mac_item.paths[0].is_file() and mac_item.paths[0].stat().st_size > 0

    for missing_id in ("flow_run", "nonexistent_kind"):
        skipped_item = skip_by_id[missing_id]
        assert skipped_item.ok is False
        assert skipped_item.skipped is True
        assert skipped_item.paths == ()
        assert skipped_item.reason.strip() or any(
            d.strip() for d in skipped_item.diagnostics
        )

    assert len(res_skip.written_paths) == 1
    assert res_skip.written_paths[0].resolve() == mac_item.paths[0].resolve()

    # R-RPT-HUB.6: raising writer isolated into failed item while sibling a2l_diff succeeds.
    out_err = tmp_path / "out_err"
    out_err.mkdir()

    def _boom(*args, **kwargs):
        raise RuntimeError("disk full")

    res_err = generate_selected_reports(
        snap,
        ["mac_diff", "a2l_diff"],
        fmt="md",
        dest_input=str(out_err),
        clock=clock,
        writers={"mac_diff": _boom},
    )
    assert res_err.refused is False
    assert len(res_err.items) == 2
    err_by_id = {item.report_id: item for item in res_err.items}

    failed_item = err_by_id["mac_diff"]
    assert failed_item.ok is False
    assert failed_item.skipped is False
    assert failed_item.paths == ()
    failed_diag_text = " ".join(failed_item.diagnostics)
    assert failed_diag_text.strip()
    assert "RuntimeError" in failed_diag_text or "disk full" in failed_diag_text

    sibling_item = err_by_id["a2l_diff"]
    assert sibling_item.ok is True
    assert sibling_item.skipped is False
    assert len(sibling_item.paths) == 1
    assert sibling_item.paths[0].suffix == ".md"
    assert sibling_item.paths[0].is_file() and sibling_item.paths[0].stat().st_size > 0
    assert len(res_err.written_paths) == 1
    assert res_err.written_paths[0].resolve() == sibling_item.paths[0].resolve()
    assert len(list(out_err.iterdir())) == 1


def test_r_rpt_hub_4_refuses_empty_invalid_format_and_bad_dest(tmp_path: Path) -> None:
    """R-RPT-HUB.4: empty selection, invalid format, and missing/bad destinations refuse cleanly."""
    mac_res, _ = _build_mac_compare(tmp_path)
    valid_dir = tmp_path / "valid_dest"
    valid_dir.mkdir()
    snap = ReportSessionSnapshot(project_dir=None, mac_compare_result=mac_res)

    # 1. Empty report_ids.
    res_empty = generate_selected_reports(
        snap, [], fmt="md", dest_input=str(valid_dir)
    )
    assert res_empty.refused is True
    assert res_empty.written_paths == ()
    assert any(d.strip() for d in res_empty.diagnostics)
    assert list(valid_dir.iterdir()) == []

    # 2. Invalid format token outside {"md", "html", "both"}.
    res_fmt = generate_selected_reports(
        snap, ["mac_diff"], fmt="pdf", dest_input=str(valid_dir)
    )
    assert res_fmt.refused is True
    assert res_fmt.written_paths == ()
    assert any(d.strip() for d in res_fmt.diagnostics)
    assert list(valid_dir.iterdir()) == []

    # 3. project_dir=None and dest_input=None or "".
    for empty_dest in (None, "", "   "):
        res_no_dest = generate_selected_reports(
            snap, ["mac_diff"], fmt="md", dest_input=empty_dest
        )
        assert res_no_dest.refused is True
        assert res_no_dest.written_paths == ()
        assert any(d.strip() for d in res_no_dest.diagnostics)

    # 4. Non-existent dest_input directory.
    missing_dir = tmp_path / "does_not_exist"
    res_missing = generate_selected_reports(
        snap, ["mac_diff"], fmt="md", dest_input=str(missing_dir)
    )
    assert res_missing.refused is True
    assert res_missing.written_paths == ()
    assert any(d.strip() for d in res_missing.diagnostics)
    assert not missing_dir.exists()

    # 5. Embedded NUL byte in dest_input.
    res_nul = generate_selected_reports(
        snap, ["mac_diff"], fmt="md", dest_input=str(valid_dir) + "\x00evil"
    )
    assert res_nul.refused is True
    assert res_nul.written_paths == ()
    assert any(d.strip() for d in res_nul.diagnostics)
    assert list(valid_dir.iterdir()) == []

    # 6. Symlink dest_input, regular-file dest_input, symlinked project/reports, unhashable ID, zero dir creation.
    sym_dest = tmp_path / "sym_dest"
    sym_dest.symlink_to(valid_dir)
    res_sym = generate_selected_reports(
        snap, ["mac_diff"], fmt="md", dest_input=str(sym_dest)
    )
    assert res_sym.refused is True and res_sym.written_paths == ()
    assert list(valid_dir.iterdir()) == []

    reg_file = tmp_path / "not_a_dir.txt"
    reg_file.write_text("x", encoding="utf-8")
    res_file = generate_selected_reports(
        snap, ["mac_diff"], fmt="md", dest_input=str(reg_file)
    )
    assert res_file.refused is True and res_file.written_paths == ()

    proj_sym = tmp_path / "proj_sym_reports"
    proj_sym.mkdir()
    (proj_sym / "reports").symlink_to(valid_dir)
    res_proj_sym = generate_selected_reports(
        ReportSessionSnapshot(project_dir=proj_sym, mac_compare_result=mac_res),
        ["mac_diff"],
        fmt="md",
        dest_input=None,
    )
    assert res_proj_sym.refused is True and res_proj_sym.written_paths == ()
    assert list(valid_dir.iterdir()) == []

    fresh_proj = tmp_path / "fresh_proj_no_reports"
    fresh_proj.mkdir()
    res_bad_id = generate_selected_reports(
        ReportSessionSnapshot(project_dir=fresh_proj, mac_compare_result=mac_res),
        [["mac_diff"]],  # type: ignore[list-item]
        fmt="md",
    )
    assert res_bad_id.refused is True and res_bad_id.written_paths == ()
    assert not (fresh_proj / "reports").exists()


def test_r_rpt_hub_5_7_recent_reports_and_ast_purity(tmp_path: Path) -> None:
    """R-RPT-HUB.5 & R-RPT-HUB.7: recent-reports aggregation/sorting/symlink exclusion and AST purity."""
    # R-RPT-HUB.5: mixed families, timestamps, collision counters, symlink, and unrelated file.
    rdir = tmp_path / "recent_reports"
    rdir.mkdir()

    mac_res, _ = _build_mac_compare(tmp_path)
    cdfx_plan = _build_cdfx_plan(tmp_path)
    snap = ReportSessionSnapshot(
        mac_compare_result=mac_res,
        cdfx_import_plan=cdfx_plan,
    )

    # Generate canonical artifact reports at 10:00:00 and 12:00:00 so the test uses the
    # exact canonical timestamp spelling emitted by the real writers.
    out_10 = generate_selected_reports(
        snap,
        ["mac_diff"],
        fmt="md",
        dest_input=str(rdir),
        clock=_fixed_clock(10, 0, 0),
    )
    assert out_10.refused is False and len(out_10.written_paths) == 1
    f_10_base = out_10.written_paths[0]
    assert f_10_base.name.endswith("-mac-diff-report.md")
    ts_10 = f_10_base.name[: -len("-mac-diff-report.md")]
    assert "100000" in ts_10

    out_12 = generate_selected_reports(
        snap,
        ["cdfx_import"],
        fmt="html",
        dest_input=str(rdir),
        clock=_fixed_clock(12, 0, 0),
    )
    assert out_12.refused is False and len(out_12.written_paths) == 1
    f_12 = out_12.written_paths[0]
    assert f_12.name.endswith("-cdfx-import-report.html")

    # Add same-second collision counter reports (-02 and -10) and an earlier canonical project report.
    f_10_02 = rdir / f"{ts_10}-02-mac-diff-report.html"
    f_10_02.write_text("<html><body>mac diff 02</body></html>\n", encoding="utf-8")

    f_10_10 = rdir / f"{ts_10}-10-a2l-diff-report.md"
    f_10_10.write_text("# A2L Diff Report (10)\n", encoding="utf-8")

    f_09 = rdir / "20261207T090000Z-report.md"
    f_09.write_text("# Project Report\n", encoding="utf-8")

    # Add a symlink with the newest timestamp (23:59:59) and an unrelated text file.
    external_target = tmp_path / "external_target.md"
    external_target.write_text("# External Target\n", encoding="utf-8")
    f_symlink = rdir / f"{ts_10.replace('100000', '235959')}-mac-diff-report.md"
    f_symlink.symlink_to(external_target)

    unrelated = rdir / "notes.txt"
    unrelated.write_text("not a report\n", encoding="utf-8")

    recent = collect_recent_reports(rdir)
    assert isinstance(recent, tuple)
    recent_names = [p.name for p in recent]
    assert f_symlink.name not in recent_names
    assert unrelated.name not in recent_names
    assert recent_names == [
        f_12.name,
        f_10_10.name,
        f_10_02.name,
        f_10_base.name,
        f_09.name,
    ]
    assert [p.resolve() for p in recent] == [
        f_12.resolve(),
        f_10_10.resolve(),
        f_10_02.resolve(),
        f_10_base.resolve(),
        f_09.resolve(),
    ]

    # Limit and absent-directory edge cases.
    assert [p.name for p in collect_recent_reports(rdir, limit=2)] == [
        f_12.name,
        f_10_10.name,
    ]
    assert collect_recent_reports(None) == ()
    assert collect_recent_reports(tmp_path / "nonexistent_reports_dir") == ()

    # R-RPT-HUB.7: AST purity check (zero textual, rich, insight_style, logging imports).
    forbidden = frozenset({"textual", "rich", "insight_style", "logging"})
    assert HUB_SERVICE_PATH.is_file(), f"Missing service module: {HUB_SERVICE_PATH}"
    tree = ast.parse(
        HUB_SERVICE_PATH.read_text(encoding="utf-8"),
        filename=str(HUB_SERVICE_PATH),
    )
    offenders = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if any(part in forbidden for part in parts):
                    offenders.append(f"line {node.lineno}: import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            mod_parts = node.module.split(".") if node.module else []
            if any(part in forbidden for part in mod_parts):
                offenders.append(
                    f"line {node.lineno}: from {node.module} import ..."
                )
            for alias in node.names:
                name_parts = alias.name.split(".")
                if any(part in forbidden for part in name_parts):
                    offenders.append(
                        f"line {node.lineno}: from {node.module or ''} import {alias.name}"
                    )
    assert offenders == [], (
        f"Forbidden UI/logging imports in {HUB_SERVICE_PATH}: {offenders}"
    )


# ---------------------------------------------------------------------------
# R-RPT-THEME.35 / .36 / .37 — Hub A2L forwarding, immutable FlowReportState,
# 9-entry catalog with check_report & project HTML, regex, and snapshot gating
# ---------------------------------------------------------------------------


def test_r_rpt_theme_35_hub_forwards_a2l_data_for_diff_ba_and_cdfx(
    tmp_path: Path,
) -> None:
    """R-RPT-THEME.35/1: Hub forwards non-None a2l_data into before_after,
    ab_diff, and cdfx_import HTML writers (omitting the kwarg when None)."""
    from s19_app.core import S19File
    from s19_app.tui.a2l_parse import parse_a2l_file
    from s19_app.tui.changes.model import ChangeSummary
    from s19_app.tui.services.compare_service import SOURCE_EXTERNAL, ImageSource, compare_images
    from s19_app.tui.services.load_service import build_loaded_s19

    proj = tmp_path / "proj_a2l"
    proj.mkdir()
    orig_s19 = proj / "orig.s19"
    patched_s19 = proj / "patched.s19"
    orig_s19.write_text(_S19_ORIGINAL, encoding="utf-8")
    patched_s19.write_text(_S19_PATCHED, encoding="utf-8")
    loaded_orig = build_loaded_s19(orig_s19, S19File(str(orig_s19)), None, None)
    loaded_patched = build_loaded_s19(patched_s19, S19File(str(patched_s19)), None, None)
    a2l_data = parse_a2l_file(A2L_V161)
    summary = ChangeSummary(
        source_path=proj / "p.chg.json",
        kind="change",
        encoding="utf-8",
        value_mode="text",
        timestamp_utc=datetime(2026, 12, 7, 14, 0, 0, tzinfo=timezone.utc),
        variant_id="v1",
        counts={"applied": 1},
        entries=[],
        issues=[],
        saved_path=patched_s19,
        verify_result=None,
        source_image_path=orig_s19,
    )
    ab_res = compare_images(
        ImageSource(kind=SOURCE_EXTERNAL, raw_path=str(orig_s19), label=orig_s19.name),
        ImageSource(kind=SOURCE_EXTERNAL, raw_path=str(patched_s19), label=patched_s19.name),
    )
    cdfx_plan = _build_cdfx_plan(tmp_path)

    captured: dict[str, dict] = {}

    def _spy(key: str):
        def _fn(*args, **kwargs):
            captured[key] = dict(kwargs)
            p = tmp_path / f"{key.replace(':', '_')}.out"
            p.write_text("ok", encoding="utf-8")
            return p
        return _fn

    snap_with = ReportSessionSnapshot(
        project_dir=proj,
        workarea=tmp_path,
        loaded_file=loaded_orig,
        change_summary=summary,
        a2l_data=a2l_data,
        ab_diff_result=ab_res,
        ab_diff_mem_map_a=dict(loaded_orig.mem_map),
        ab_diff_mem_map_b=dict(loaded_patched.mem_map),
        cdfx_import_plan=cdfx_plan,
    )
    out = generate_selected_reports(
        snap_with,
        ["before_after", "ab_diff", "cdfx_import"],
        fmt="both",
        dest_input=str(tmp_path),
        clock=_fixed_clock(14, 10, 0),
        writers={
            "before_after:md": _spy("ba:md"),
            "before_after:html": _spy("ba:html"),
            "ab_diff:md": _spy("ab:md"),
            "ab_diff:html": _spy("ab:html"),
            "cdfx_import:md": _spy("cdfx:md"),
            "cdfx_import:html": _spy("cdfx:html"),
        },
    )
    assert not out.refused and all(i.ok for i in out.items)
    for k in ("ba:md", "ba:html", "ab:md", "ab:html", "cdfx:html"):
        assert captured[k].get("a2l_data") is a2l_data, k
    assert "a2l_data" not in captured["cdfx:md"]

    # When snapshot.a2l_data is None, a2l_data kwarg is omitted
    captured.clear()
    snap_none = ReportSessionSnapshot(
        project_dir=proj,
        workarea=tmp_path,
        loaded_file=loaded_orig,
        change_summary=summary,
        a2l_data=None,
        ab_diff_result=ab_res,
        ab_diff_mem_map_a=dict(loaded_orig.mem_map),
        ab_diff_mem_map_b=dict(loaded_patched.mem_map),
        cdfx_import_plan=cdfx_plan,
    )
    out_none = generate_selected_reports(
        snap_none,
        ["before_after", "ab_diff", "cdfx_import"],
        fmt="both",
        dest_input=str(tmp_path),
        clock=_fixed_clock(14, 11, 0),
        writers={
            "before_after:md": _spy("ba:md"),
            "before_after:html": _spy("ba:html"),
            "ab_diff:md": _spy("ab:md"),
            "ab_diff:html": _spy("ab:html"),
            "cdfx_import:md": _spy("cdfx:md"),
            "cdfx_import:html": _spy("cdfx:html"),
        },
    )
    assert not out_none.refused and all(i.ok for i in out_none.items)
    for k in ("ba:md", "ba:html", "ab:md", "ab:html", "cdfx:html"):
        assert "a2l_data" not in captured[k], k

    # End-to-end real Hub dispatch (no writer spies) with real parsed A2L proves A2L enrichment reaches HTML
    from s19_app.tui.a2l_parse import parse_a2l_file
    from s19_app.tui.changes.model import ChangeSummary, ChangeSummaryEntry, DISPOSITION_APPLIED

    real_a2l = parse_a2l_file(
        Path(__file__).resolve().parent.parent / "examples" / "case_00_public" / "ASAP2_Demo_V161.a2l"
    )
    e2e_dir = tmp_path / "e2e_a2l_hub"
    e2e_dir.mkdir()
    e2e_orig_s19 = e2e_dir / "orig_a2l.s19"
    e2e_new_s19 = e2e_dir / "new_a2l.s19"
    # ASAM.M.SCALAR.UBYTE.IDENTICAL resides at 0x00013A00 (1 byte)
    e2e_orig_s19.write_text("S205013A0010AF\nS804000000FB\n", encoding="utf-8")
    e2e_new_s19.write_text("S205013A00259A\nS804000000FB\n", encoding="utf-8")
    loaded_a = build_loaded_s19(e2e_orig_s19, S19File(str(e2e_orig_s19)), None, None)
    loaded_b = build_loaded_s19(e2e_new_s19, S19File(str(e2e_new_s19)), None, None)
    e2e_ab = compare_images(
        ImageSource(SOURCE_EXTERNAL, "orig_a2l.s19", e2e_orig_s19),
        ImageSource(SOURCE_EXTERNAL, "new_a2l.s19", e2e_new_s19),
    )
    e2e_summary = ChangeSummary(
        source_path=e2e_dir / "cal.chg.json",
        kind="change",
        encoding="utf-8",
        value_mode="text",
        timestamp_utc="2026-12-07T14:12:00Z",
        variant_id="v1",
        counts={DISPOSITION_APPLIED: 1},
        entries=[
            ChangeSummaryEntry(
                entry_type="bytes",
                address_start=0x013A00,
                address_end=0x013A01,
                before_bytes=(0x10,),
                after_bytes=(0x25,),
                disposition=DISPOSITION_APPLIED,
                linkage="direct",
                linkage_symbol=None,
            )
        ],
        issues=[],
        saved_path=e2e_new_s19,
        source_image_path=e2e_orig_s19,
    )
    out_real_a2l = generate_selected_reports(
        ReportSessionSnapshot(
            project_dir=e2e_dir,
            workarea=tmp_path,
            loaded_file=loaded_a,
            change_summary=e2e_summary,
            a2l_data=real_a2l,
            ab_diff_result=e2e_ab,
            ab_diff_mem_map_a=dict(loaded_a.mem_map),
            ab_diff_mem_map_b=dict(loaded_b.mem_map),
            cdfx_import_plan=cdfx_plan,
        ),
        ["before_after", "ab_diff", "cdfx_import"],
        fmt="html",
        dest_input=str(e2e_dir),
        clock=_fixed_clock(14, 12, 0),
    )
    assert not out_real_a2l.refused and all(i.ok for i in out_real_a2l.items)
    real_by_id = {i.report_id: i.paths[0].read_text(encoding="utf-8") for i in out_real_a2l.items}
    assert "ASAM.M.SCALAR.UBYTE.IDENTICAL" in real_by_id["before_after"] and "Phys:" in real_by_id["before_after"]
    assert "ASAM.M.SCALAR.UBYTE.IDENTICAL" in real_by_id["ab_diff"] and "<th>Delta</th>" in real_by_id["ab_diff"] and "Phys:" in real_by_id["ab_diff"]
    assert "svg-rail" in real_by_id["cdfx_import"]
    # Also verify None and empty {} a2l_data succeed cleanly through real writers
    for extra_a2l, sec in ((None, 1), ({}, 2)):
        out_clean = generate_selected_reports(
            ReportSessionSnapshot(
                project_dir=e2e_dir,
                workarea=tmp_path,
                loaded_file=loaded_a,
                change_summary=e2e_summary,
                a2l_data=extra_a2l,
                ab_diff_result=e2e_ab,
                ab_diff_mem_map_a=dict(loaded_a.mem_map),
                ab_diff_mem_map_b=dict(loaded_b.mem_map),
                cdfx_import_plan=cdfx_plan,
            ),
            ["before_after", "ab_diff", "cdfx_import"],
            fmt="html",
            dest_input=str(e2e_dir),
            clock=_fixed_clock(14, 12, sec),
        )
        assert not out_clean.refused and all(i.ok for i in out_clean.items)


def test_r_rpt_theme_36_hub_flow_state_forwards_a2l_immutably(tmp_path: Path) -> None:
    """R-RPT-THEME.36/1: _build_flow_report_state attaches snapshot.a2l_data
    onto constructed states and copies pre-built FlowReportState immutably."""
    from s19_app.tui.services import report_hub_service as rhs
    from s19_app.tui.services.flow_model import BLOCK_STATUS_OK, BlockResult, FlowRunResult
    from s19_app.tui.services.flow_report_service import FlowReportState

    sample_a2l = {"characteristics": [{"name": "K_GAIN", "address": 0x1000}]}
    res = FlowRunResult(
        status=BLOCK_STATUS_OK,
        block_results=[BlockResult(0, "source", BLOCK_STATUS_OK, "ok")],
    )
    st_from_run = rhs._build_flow_report_state(
        ReportSessionSnapshot(flow_run_result=res, flow_run_name="f1", a2l_data=sample_a2l)
    )
    assert st_from_run.a2l_data is sample_a2l

    # Pre-built FlowReportState with a2l_data=None -> non-mutating copy
    orig_none = FlowReportState(flow_name="prebuilt_none", a2l_data=None)
    st_copy = rhs._build_flow_report_state(
        ReportSessionSnapshot(flow_run_result=orig_none, a2l_data=sample_a2l)
    )
    assert st_copy is not orig_none
    assert st_copy.a2l_data is sample_a2l
    assert orig_none.a2l_data is None

    # Pre-built FlowReportState with empty {} -> preserved (is None check, not truthiness)
    orig_empty = FlowReportState(flow_name="prebuilt_empty", a2l_data={})
    st_keep = rhs._build_flow_report_state(
        ReportSessionSnapshot(flow_run_result=orig_empty, a2l_data=sample_a2l)
    )
    assert st_keep.a2l_data == {}

    # Pre-built FlowReportState with distinct non-empty a2l_data -> preserved untouched
    distinct_a2l = {"characteristics": [{"name": "K_OTHER", "address": 0x2000}]}
    orig_distinct = FlowReportState(flow_name="prebuilt_distinct", a2l_data=distinct_a2l)
    st_distinct = rhs._build_flow_report_state(
        ReportSessionSnapshot(flow_run_result=orig_distinct, a2l_data=sample_a2l)
    )
    assert st_distinct.a2l_data is distinct_a2l

    # End-to-end Hub flow_run HTML dispatch forwards snapshot.a2l_data into flow HTML output
    from s19_app.tui.a2l_parse import parse_a2l_file
    from s19_app.tui.changes.model import CheckRunEntry
    from s19_app.tui.services.flow_report_service import FlowCheckRecord

    real_a2l = parse_a2l_file(
        Path(__file__).resolve().parent.parent / "examples" / "case_00_public" / "ASAP2_Demo_V161.a2l"
    )
    flow_dir = tmp_path / "e2e_flow_a2l"
    flow_dir.mkdir()
    prebuilt_state = FlowReportState(
        flow_name="e2e_flow",
        block_results=[BlockResult(0, "check", BLOCK_STATUS_OK, "1/1 pass")],
        check_records=[
            FlowCheckRecord(
                block_index=0,
                check_doc_ref="gate.chk.json",
                gating=True,
                a2l_ref="ASAP2_Demo_V161.a2l",
                passed=1,
                failed=0,
                uncheckable=0,
                entries=[
                    CheckRunEntry("bytes", 0x013A00, 0x013A01, (0x10,), (0x10,), "pass", "direct", None)
                ],
            )
        ],
        a2l_data=None,
    )
    out_flow = generate_selected_reports(
        ReportSessionSnapshot(
            project_dir=flow_dir,
            flow_run_result=prebuilt_state,
            flow_run_name="e2e_flow",
            a2l_data=real_a2l,
        ),
        ["flow_run"],
        fmt="html",
        dest_input=str(flow_dir),
        clock=_fixed_clock(14, 15, 0),
    )
    assert not out_flow.refused and out_flow.items[0].ok
    assert prebuilt_state.a2l_data is None  # non-mutating copy via Hub
    flow_html = out_flow.items[0].paths[0].read_text(encoding="utf-8")
    assert "ASAM.M.SCALAR.UBYTE." in flow_html and "Dec: 16" in flow_html and "unit=rpm" in flow_html


def test_r_rpt_theme_37_hub_9_reports_check_project_html_regex_and_snapshot(
    tmp_path: Path,
) -> None:
    """R-RPT-THEME.37/1: 9-entry catalog, fail-closed check_report, atomic
    check & project HTML dispatch, regex discovery, and check_run_is_current gating."""
    from types import SimpleNamespace
    from s19_app.core import S19File
    from s19_app.tui.app.reports import ReportsMixin
    from s19_app.tui.changes.model import CheckRunEntry, CheckRunResult
    from s19_app.tui.models import ProjectVariantSet, VariantDescriptor
    from s19_app.tui.services.change_service import ChangeService
    from s19_app.tui.services.load_service import build_loaded_s19
    from s19_app.tui.services.report_service import REPORT_SOURCE_DEFAULT
    from s19_app.tui.services.variant_execution_service import SCOPE_ACTIVE, VariantExecutionResult

    assert len(REPORT_HUB_IDS) == 10
    assert "check_report" in REPORT_HUB_IDS
    assert "integrity_audit" in REPORT_HUB_IDS
    empty_cat = build_report_catalog(ReportSessionSnapshot())
    assert len(empty_cat) == 10
    assert all(e.supports_md and e.supports_html for e in empty_cat)

    # Fail-closed check_report availability on None, refused, blocked (reason or code), malformed (F-9)
    for bad_chk in (
        None,
        SimpleNamespace(refused=True, aggregates={"passed": 0, "failed": 0, "uncheckable": 0}, entries=()),
        CheckRunResult(
            source_path=tmp_path / "b.chk.json",
            timestamp_utc="2026-12-07T14:00:00Z",
            variant_id="",
            aggregates={"passed": 0, "failed": 0, "uncheckable": 0},
            entries=[],
            issues=[],
            run_blocked_reason_code="NO_IMAGE",
            run_blocked_reason="No image loaded.",
        ),
        SimpleNamespace(
            run_blocked_reason_code="NO_IMAGE",
            run_blocked_reason="",
            aggregates={"passed": 0, "failed": 0, "uncheckable": 0},
            entries=(),
        ),
        SimpleNamespace(unexpected=True),
        SimpleNamespace(aggregates="not-a-dict", entries=()),
        SimpleNamespace(aggregates=42, entries=()),
        SimpleNamespace(aggregates=None, entries=()),
        SimpleNamespace(aggregates={"passed": "NaN"}, entries=()),
        SimpleNamespace(aggregates={"passed": 1}, entries=None),
        SimpleNamespace(aggregates={"passed": 1}, entries="not-a-sequence"),
    ):
        cat = {e.report_id: e for e in build_report_catalog(ReportSessionSnapshot(check_run_result=bad_chk))}
        assert cat["check_report"].available is False, bad_chk

    good_chk = CheckRunResult(
        source_path=tmp_path / "gate.chk.json",
        timestamp_utc="2026-12-07T14:00:00Z",
        variant_id="v1",
        aggregates={"passed": 1, "failed": 0, "uncheckable": 0},
        entries=[CheckRunEntry("bytes", 0x1000, 0x1002, (0x01, 0x02), (0x01, 0x02), "pass", "direct", None)],
        issues=[],
    )
    proj = tmp_path / "proj_9"
    proj.mkdir()
    orig_s19 = proj / "orig.s19"
    orig_s19.write_text(_S19_ORIGINAL, encoding="utf-8")
    loaded_orig = build_loaded_s19(orig_s19, S19File(str(orig_s19)), None, None)
    vset = ProjectVariantSet(
        project_name="hub9",
        variants=(VariantDescriptor(variant_id="v1", path=orig_s19, file_type="s19"),),
        active_id="v1",
    )
    snap = ReportSessionSnapshot(
        project_dir=proj,
        loaded_file=loaded_orig,
        variant_set=vset,
        last_execution=(proj, SCOPE_ACTIVE, REPORT_SOURCE_DEFAULT, [VariantExecutionResult("v1", "ok", mem_map=dict(loaded_orig.mem_map))]),
        check_run_result=good_chk,
        check_spec_name="gate.chk.json",
        a2l_name="ecu_cal.a2l",
    )
    cat_ready = {e.report_id: e for e in build_report_catalog(snap)}
    assert cat_ready["check_report"].available is True
    assert cat_ready["project"].available is True and "Markdown only" not in cat_ready["project"].reason

    # Dispatch check_report + project (both) into explicit dest with symlinked project/reports untouched
    victim = tmp_path / "victim_symlink"
    victim.mkdir()
    (proj / "reports").symlink_to(victim)
    explicit = tmp_path / "explicit_out"
    explicit.mkdir()
    res = generate_selected_reports(
        snap,
        ["project", "check_report"],
        fmt="both",
        dest_input=str(explicit),
        clock=_fixed_clock(14, 20, 0),
    )
    assert not res.refused
    by_id = {it.report_id: it for it in res.items}
    assert by_id["project"].ok and {p.suffix for p in by_id["project"].paths} == {".md", ".html"}
    assert by_id["check_report"].ok and {p.suffix for p in by_id["check_report"].paths} == {".md", ".html"}
    assert not any("Markdown only" in d for d in by_id["project"].diagnostics)
    assert list(victim.iterdir()) == []
    chk_html = next(p for p in by_id["check_report"].paths if p.suffix == ".html").read_text(encoding="utf-8")
    assert "#0a0e1b" in chk_html and "@media print" in chk_html and "ecu_cal.a2l" in chk_html
    proj_html = next(p for p in by_id["project"].paths if p.suffix == ".html").read_text(encoding="utf-8")
    assert "#0a0e1b" in proj_html and "@media print" in proj_html

    # collect_recent_reports discovers check-report, flow-a2b, chain-set-report, report (.md & .html)
    (explicit / "20261207T142001Z-flow-a2b.md").write_text("# a2b\n", encoding="utf-8")
    (explicit / "20261207T142001Z-flow-a2b.html").write_text("<html></html>\n", encoding="utf-8")
    (explicit / "20261207T142002Z-chain-set-report.html").write_text("<html></html>\n", encoding="utf-8")
    recent_names = {p.name for p in collect_recent_reports(explicit)}
    assert "20261207T142000Z-check-report.md" in recent_names
    assert "20261207T142000Z-check-report.html" in recent_names
    assert "20261207T142000Z-report.html" in recent_names
    assert "20261207T142001Z-flow-a2b.md" in recent_names
    assert "20261207T142001Z-flow-a2b.html" in recent_names
    assert "20261207T142002Z-chain-set-report.html" in recent_names

    # check_report fmt="md"-only, fmt="html"-only, and dangling symlink skip (-01)
    chk_only_dir = tmp_path / "chk_only_modes"
    chk_only_dir.mkdir()
    res_md = generate_selected_reports(snap, ["check_report"], fmt="md", dest_input=str(chk_only_dir), clock=_fixed_clock(14, 21, 0))
    assert not res_md.refused and [p.suffix for p in res_md.items[0].paths] == [".md"]
    dangling = chk_only_dir / "20261207T142200Z-check-report.html"
    dangling.symlink_to(tmp_path / "nonexistent_outside_chk.html")
    res_html = generate_selected_reports(snap, ["check_report"], fmt="html", dest_input=str(chk_only_dir), clock=_fixed_clock(14, 22, 0))
    assert not res_html.refused and res_html.items[0].paths[0].name == "20261207T142200Z-01-check-report.html"
    assert not (tmp_path / "nonexistent_outside_chk.html").exists()

    # Module doctests stay green (F-13b)
    import doctest
    from s19_app.tui.services import report_hub_service as rhs_mod
    dt_res = doctest.testmod(rhs_mod)
    assert dt_res.failed == 0, dt_res

    # ReportsMixin._build_report_session_snapshot strictly gates on check_run_is_current() & populates spec name (F-10)
    from dataclasses import replace as dc_replace
    cs = ChangeService()
    cs.document = dc_replace(cs.document, source_path=proj / "live_spec.chk.json")
    cs.check_runner = lambda *a, **kw: good_chk
    cs.set_image_generation(1)
    cs.run_checks({0x1000: 0x01, 0x1001: 0x02}, [(0x1000, 0x1002)])
    assert cs.check_run_is_current() is True

    class _FakeApp(ReportsMixin):
        def __init__(self) -> None:
            self.workarea = tmp_path
            self.current_file = loaded_orig
            self._change_service = cs
            self.current_a2l_data = None
            self.current_a2l_path = proj / "ecu_live.a2l"
            self._variant_set = None
            self._last_execution = None
            self._declared_regions = ()
            self._diff_last_result = None
            self._diff_check_spec = None
            self._diff_check_spec_name = ""
            self._mac_diff_last_result = None
            self._a2l_diff_last_result = None
            self._full_cal_compare_last_result = None
            self._cdfx_last_plan = None
            self._last_flow_run = None
        def _active_project_dir(self):
            return proj
        def _compute_a2l_enriched_tags(self):
            return None
        def query_one(self, *args, **kwargs):
            raise LookupError("unmounted")

    fake_app = _FakeApp()
    snap_live = fake_app._build_report_session_snapshot()
    assert snap_live.check_run_result is good_chk
    assert snap_live.check_document is cs.document
    assert snap_live.check_spec_name == "live_spec.chk.json"
    assert snap_live.a2l_name == "ecu_live.a2l"
    assert {e.report_id: e for e in build_report_catalog(snap_live)}["check_report"].available is True

    # Loading a new image makes last_check_result stale -> snapshot MUST drop it (fail-closed)
    cs.set_image_generation(2)
    assert cs.last_check_result is good_chk and cs.check_run_is_current() is False
    snap_stale = fake_app._build_report_session_snapshot()
    assert snap_stale.check_run_result is None
    assert snap_stale.check_document is None
    assert snap_stale.check_spec_name == ""
    assert {e.report_id: e for e in build_report_catalog(snap_stale)}["check_report"].available is False

