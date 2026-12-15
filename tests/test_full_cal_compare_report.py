"""Inc 2 tests — Option H2 Print-First ECU Calibration Release Dossier HTML/MD Reports
& Reports Hub Integration (R-FULL-CMP.9..R-FULL-CMP.13)."""
from __future__ import annotations

import ast
import re
from datetime import datetime, timezone
from pathlib import Path

from tests.test_full_calibration_compare import _build_two_release_sets

from s19_app.tui.services import full_calibration_compare_service as cmp_svc

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXED_UTC = datetime(2026, 12, 9, 18, 30, 0, tzinfo=timezone.utc)


def _sample_compare_result(
    tmp_path: Path,
    *,
    label_a: str = "eu6_v1",
    label_b: str = "eu6_v2",
) -> cmp_svc.FullCalCompareResult:
    fx = _build_two_release_sets(tmp_path)
    res = cmp_svc.compare_full_calibration_sets(
        cmp_svc.CalibrationSetSpec(fx["s19_a"], fx["a2l_a"], fx["mac_a"], label=label_a),
        cmp_svc.CalibrationSetSpec(fx["s19_b"], fx["a2l_b"], fx["mac_b"], label=label_b),
        base_dir=tmp_path,
    )
    assert not res.refused, res.diagnostics
    return res


def test_r_full_cmp_9_h2_html_dossier_structure_svgs_and_refusals(tmp_path: Path) -> None:
    """R-FULL-CMP.9: Option H2 print-first HTML dossier contains SHA-256 provenance,
    inline SVG coverage bar, scalar limits gauges, 2D Map heatmap, 1D Curve SVG overlay,
    MAC drift & unattributed spans, collapsed relocated-only <details>, Sign-Off block,
    @media print, collision counter, and fail-closed refusals."""
    from s19_app.tui.services.artifact_diff_report_service import (
        FULL_CAL_COMPARE_REPORT_HTML_REGEX,
        generate_full_cal_compare_report_html,
    )

    res = _sample_compare_result(tmp_path / "fx")
    proj = tmp_path / "proj"
    proj.mkdir()

    out1 = generate_full_cal_compare_report_html(
        res, project_dir=proj, clock=lambda: FIXED_UTC
    )
    assert not out1.refused and out1.path is not None and out1.path.is_file()
    assert FULL_CAL_COMPARE_REPORT_HTML_REGEX.match(out1.path.name)

    # Collision counter (-01) on same UTC second — never overwrites
    out2 = generate_full_cal_compare_report_html(
        res, project_dir=proj, clock=lambda: FIXED_UTC
    )
    assert not out2.refused and out2.path is not None and out2.path != out1.path
    assert "-01-full-cal-compare-report.html" in out2.path.name

    html_text = out1.path.read_text(encoding="utf-8")
    assert "@media print" in html_text
    assert "ECU Calibration Comparison" in html_text
    assert res.set_a.image_sha256[:12] in html_text
    assert res.set_b.image_sha256[:12] in html_text
    assert "aria-label=\"Binary diff coverage bar\"" in html_text
    assert "aria-label=\"Limit gauge for TRQ_MAX_LIM\"" in html_text
    assert "BOOST_MAP_2D" in html_text and "hm-tbl" in html_text
    assert "IGN_ADV_CURVE" in html_text and "<polyline" in html_text
    assert "MAC DRIFT" in html_text and "BOOST_GAIN" in html_text
    assert "UNATTRIB" in html_text and "0x00808F00" in html_text
    assert "<details" in html_text and "IDLE_RPM_TGT" in html_text
    assert "Calibration Engineer" in html_text and "Release Disposition" in html_text

    # Refused result writes 0 files
    bad_res = cmp_svc.compare_full_calibration_sets(
        cmp_svc.CalibrationSetSpec(tmp_path / "missing.s19", tmp_path / "missing.a2l"),
        cmp_svc.CalibrationSetSpec(tmp_path / "missing2.s19", tmp_path / "missing2.a2l"),
        base_dir=tmp_path,
    )
    empty_dir = tmp_path / "empty_out"
    empty_dir.mkdir()
    refused_out = generate_full_cal_compare_report_html(
        bad_res, dest_input=str(empty_dir), clock=lambda: FIXED_UTC
    )
    assert refused_out.refused is True and refused_out.path is None
    assert list(empty_dir.iterdir()) == []

    # Missing destination when no project active refuses cleanly
    no_dest = generate_full_cal_compare_report_html(
        res, project_dir=None, dest_input=None, clock=lambda: FIXED_UTC
    )
    assert no_dest.refused is True and no_dest.path is None


def test_r_full_cmp_10_h2_html_zero_script_zero_cdn_and_c17_escaping(tmp_path: Path) -> None:
    """R-FULL-CMP.10: Zero <script> tags, zero external http/https URLs, and full HTML
    escaping of hostile payloads in labels/notes."""
    from s19_app.tui.services.artifact_diff_report_service import (
        generate_full_cal_compare_report_html,
    )

    hostile_a = '<script>alert("A")</script>&"onclick=evil'
    hostile_b = '<img src=x onerror=alert(1)>'
    res = _sample_compare_result(tmp_path / "fx", label_a=hostile_a, label_b=hostile_b)
    proj = tmp_path / "proj"
    proj.mkdir()

    out = generate_full_cal_compare_report_html(
        res, project_dir=proj, clock=lambda: FIXED_UTC
    )
    assert not out.refused and out.path is not None
    html_text = out.path.read_text(encoding="utf-8")

    assert re.search(r"<\s*script\b", html_text, re.IGNORECASE) is None
    assert re.search(r"https?://", html_text, re.IGNORECASE) is None
    assert "<img src=x" not in html_text
    assert '&lt;script&gt;alert(&quot;A&quot;)&lt;/script&gt;' in html_text
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_text


def test_r_full_cmp_11_markdown_report_complete_and_sanitized(tmp_path: Path) -> None:
    """R-FULL-CMP.11: Markdown report contains SHA-256 provenance, coverage metrics,
    4-base symbol diffs, multi-element summaries, MAC drift, unattributed spans, and
    sanitizes Markdown table delimiters."""
    from s19_app.tui.services.artifact_diff_report_service import (
        FULL_CAL_COMPARE_REPORT_MD_REGEX,
        generate_full_cal_compare_report,
    )

    res = _sample_compare_result(
        tmp_path / "fx", label_a="v1|pipe\nbreak", label_b="v2|target"
    )
    proj = tmp_path / "proj"
    proj.mkdir()

    out = generate_full_cal_compare_report(
        res, project_dir=proj, clock=lambda: FIXED_UTC
    )
    assert not out.refused and out.path is not None and out.path.is_file()
    assert FULL_CAL_COMPARE_REPORT_MD_REGEX.match(out.path.name)

    md = out.path.read_text(encoding="utf-8")
    assert res.set_a.image_sha256 in md
    assert res.set_b.image_sha256 in md
    assert "Binary Diff Coverage" in md
    assert "TRQ_MAX_LIM" in md and "02 80" in md and "03 02" in md
    assert "BOOST_MAP_2D" in md and "IGN_ADV_CURVE" in md
    assert "BOOST_GAIN" in md and "+0x4" in md
    assert "0x00808F00" in md and "MAC_ONLY_FLAG" in md
    assert "IDLE_RPM_TGT" in md
    # Newline inside label was normalized — no raw broken header line
    assert "v1|pipe\nbreak" not in md

    # Refused result refuses cleanly
    bad_res = cmp_svc.compare_full_calibration_sets(
        cmp_svc.CalibrationSetSpec(tmp_path / "nope.s19", tmp_path / "nope.a2l"),
        cmp_svc.CalibrationSetSpec(tmp_path / "nope2.s19", tmp_path / "nope2.a2l"),
        base_dir=tmp_path,
    )
    bad_out = generate_full_cal_compare_report(
        bad_res, project_dir=proj, clock=lambda: FIXED_UTC
    )
    assert bad_out.refused is True and bad_out.path is None


def test_r_full_cmp_12_reports_hub_catalog_batch_and_recent_scan(tmp_path: Path) -> None:
    """R-FULL-CMP.12: Reports Hub registers full_cal_compare, enforces fail-closed
    availability, generates MD + H2 HTML batch outputs, and discovers them via
    collect_recent_reports."""
    from s19_app.tui.services.report_hub_service import (
        REPORT_HUB_FILENAME_REGEX,
        REPORT_HUB_IDS,
        ReportSessionSnapshot,
        build_report_catalog,
        collect_recent_reports,
        generate_selected_reports,
    )

    assert "full_cal_compare" in REPORT_HUB_IDS

    # Unavailable when absent or refused
    empty_map = {e.report_id: e for e in build_report_catalog(ReportSessionSnapshot())}
    assert empty_map["full_cal_compare"].available is False
    assert empty_map["full_cal_compare"].supports_md is True
    assert empty_map["full_cal_compare"].supports_html is True

    bad_res = cmp_svc.compare_full_calibration_sets(
        cmp_svc.CalibrationSetSpec(tmp_path / "g1.s19", tmp_path / "g1.a2l"),
        cmp_svc.CalibrationSetSpec(tmp_path / "g2.s19", tmp_path / "g2.a2l"),
        base_dir=tmp_path,
    )
    refused_map = {
        e.report_id: e
        for e in build_report_catalog(ReportSessionSnapshot(full_cal_compare_result=bad_res))
    }
    assert refused_map["full_cal_compare"].available is False

    # Available & generates both .md and .html when valid
    res = _sample_compare_result(tmp_path / "fx")
    proj = tmp_path / "proj"
    proj.mkdir()
    snap = ReportSessionSnapshot(project_dir=proj, full_cal_compare_result=res)
    avail_map = {e.report_id: e for e in build_report_catalog(snap)}
    assert avail_map["full_cal_compare"].available is True

    batch = generate_selected_reports(
        snap, ["full_cal_compare"], fmt="both", clock=lambda: FIXED_UTC
    )
    assert not batch.refused
    assert len(batch.written_paths) == 2
    suffixes = {p.suffix for p in batch.written_paths}
    assert suffixes == {".md", ".html"}
    for p in batch.written_paths:
        assert REPORT_HUB_FILENAME_REGEX.match(p.name)

    recent = collect_recent_reports(proj / "reports")
    assert set(batch.written_paths).issubset(set(recent))


def test_r_full_cmp_13_c7_purity_report_services() -> None:
    """R-FULL-CMP.13: artifact_diff_report_service.py and report_hub_service.py keep
    zero UI or logging imports (C-7)."""
    for rel in (
        "s19_app/tui/services/artifact_diff_report_service.py",
        "s19_app/tui/services/report_hub_service.py",
    ):
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for bad in ("textual", "rich", "insight_style", "logging"):
                        assert bad not in alias.name, f"Forbidden import {alias.name} in {rel}"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for bad in ("textual", "rich", "insight_style", "logging"):
                    assert bad not in mod, f"Forbidden from-import {mod} in {rel}"


def test_r_rpt_theme_24_h2_print_first_shared_tokens_and_structure(tmp_path: Path) -> None:
    """R-RPT-THEME.24: H2 Full Cal Dossier uses light_default=True shared tokens, no duplicate .sheet, intact SVGs."""
    from s19_app.tui.services import artifact_diff_report_service as adrs
    from s19_app.tui.services.report_style import REPORT_LIGHT_ROOT_CSS

    src = Path(adrs.__file__).read_text(encoding="utf-8")
    assert "_H2_HTML_CSS" not in src
    assert "--paper:" not in src and "--ink:" not in src and "--line:" not in src

    res = _sample_compare_result(tmp_path / "fx24")
    out = adrs.generate_full_cal_compare_report_html(
        res, project_dir=tmp_path, clock=lambda: FIXED_UTC
    )
    assert not out.refused and out.path is not None
    html_text = out.path.read_text(encoding="utf-8")

    # Shared Print-First Paper Light screen default precedes @media print
    assert REPORT_LIGHT_ROOT_CSS in html_text
    assert html_text.index(REPORT_LIGHT_ROOT_CSS) < html_text.index("@media print {")
    assert '<main class="report-sheet">' in html_text
    assert 'class="sheet"' not in html_text
    # No :root duplication and no !important overrides in H2 extra CSS after shared base CSS
    style_text = html_text.split("<style>\n", 1)[1].split("</style>", 1)[0]
    from s19_app.tui.services.report_style import REPORT_BASE_CSS
    _, base_after = REPORT_BASE_CSS.split("@media print {", 1)
    assert base_after in style_text
    extra_block = style_text.split(base_after, 1)[1]
    assert "table.hm-tbl th" in extra_block
    assert ":root" not in extra_block
    assert "!important" not in extra_block
    # Raw title single-escaping verified on hostile labels (kills double-escape mutants)
    from dataclasses import replace as dc_replace
    hostile_res = dc_replace(
        res,
        set_a=dc_replace(res.set_a, label='A<x>&"1'),
        set_b=dc_replace(res.set_b, label="B>y"),
    )
    hostile_html = adrs._render_full_cal_html(hostile_res, FIXED_UTC)
    title_line = [ln for ln in hostile_html.splitlines() if ln.startswith("<title>")][0]
    assert "&lt;x&gt;&amp;&quot;1" in title_line and "B&gt;y" in title_line
    assert "&amp;lt;" not in title_line and "&amp;quot;" not in title_line
    # All shipped H2 visual components preserved
    assert 'aria-label="Binary diff coverage bar"' in html_text
    assert 'aria-label="Limit gauge for TRQ_MAX_LIM"' in html_text
    assert "hm-tbl" in html_text
    assert "<polyline" in html_text
    assert "MAC DRIFT" in html_text and "UNATTRIB" in html_text
    assert "<details" in html_text
    assert "Calibration Engineer" in html_text and "Release Disposition" in html_text
    assert "<script" not in html_text.lower()
    assert "http://" not in html_text.lower() and "https://" not in html_text.lower()

