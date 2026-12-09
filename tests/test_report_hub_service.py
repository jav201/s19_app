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
        "mac_diff",
        "a2l_diff",
        "full_cal_compare",
        "cdfx_import",
        "flow_run",
    )
    assert REPORT_HUB_IDS == expected_ids

    # 1. Empty snapshot -> 8 entries in canonical order, all unavailable with reasons.
    empty_catalog = build_report_catalog(ReportSessionSnapshot())
    assert isinstance(empty_catalog, tuple)
    assert len(empty_catalog) == 8
    assert tuple(entry.report_id for entry in empty_catalog) == REPORT_HUB_IDS

    for entry in empty_catalog:
        assert isinstance(entry, ReportCatalogEntry)
        assert entry.available is False
        assert isinstance(entry.reason, str) and entry.reason.strip()
        assert isinstance(entry.title, str) and entry.title.strip()
        assert isinstance(entry.category, str) and entry.category.strip()

    by_id = {entry.report_id: entry for entry in empty_catalog}
    for md_only_id in ("project",):
        assert by_id[md_only_id].supports_md is True
        assert by_id[md_only_id].supports_html is False
    for dual_fmt_id in (
        "before_after",
        "ab_diff",
        "mac_diff",
        "a2l_diff",
        "full_cal_compare",
        "cdfx_import",
        "flow_run",
    ):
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

    refused_snapshot = ReportSessionSnapshot(
        ab_diff_result=refused_ab,
        ab_diff_mem_map_a={},
        ab_diff_mem_map_b={},
        mac_compare_result=refused_mac,
        a2l_compare_result=refused_a2l,
        full_cal_compare_result=refused_full_cal,
        cdfx_import_plan=refused_cdfx,
    )
    refused_by_id = {
        entry.report_id: entry for entry in build_report_catalog(refused_snapshot)
    }
    for rid in ("mac_diff", "a2l_diff", "full_cal_compare", "cdfx_import", "ab_diff"):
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

    # 5b. ab_diff both formats + flow_run & project MD-only skipping on fmt="html"
    ab_dir = tmp_path / "ab_both"
    ab_dir.mkdir()
    ab_out = generate_selected_reports(
        full_snap, ["ab_diff", "project", "flow_run"], fmt="html", dest_input=str(ab_dir), clock=clock
    )
    assert ab_out.refused is False
    by_id = {it.report_id: it for it in ab_out.items}
    assert by_id["ab_diff"].ok is True and len(by_id["ab_diff"].paths) == 1
    assert by_id["project"].skipped is True and by_id["project"].ok is False
    assert by_id["flow_run"].ok is True and len(by_id["flow_run"].paths) == 1
    assert by_id["flow_run"].paths[0].suffix == ".html"

    # 5c. BLOCKER-1 regression: project + flow_run with explicit dest_input honor dest_input
    #     and NEVER write through a symlinked project_dir/reports!
    victim_dir = tmp_path / "victim_reports"
    victim_dir.mkdir()
    (full_proj / "reports").symlink_to(victim_dir)
    safe_explicit = tmp_path / "safe_explicit"
    safe_explicit.mkdir()
    proj_flow = generate_selected_reports(
        full_snap,
        ["project", "flow_run"],
        fmt="md",
        dest_input=str(safe_explicit),
        clock=clock,
    )
    assert proj_flow.refused is False
    assert all(it.ok is True for it in proj_flow.items)
    assert list(victim_dir.iterdir()) == [], "project writer bypassed dest_input via symlink!"
    assert (safe_explicit / "20261207T140000Z-report.md").is_file()
    assert (safe_explicit / "20261207T140000Z-flow-report.md").is_file()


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
