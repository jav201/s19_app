"""Batch E Increment 4 — Rich A2L & multi-base Check Reports and Check Editor Report button (R-BE.10, R-BE.11)."""

from __future__ import annotations

import ast
import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import struct

import pytest
from textual.widgets import Button, Input, Label, Static

from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.a2l_definition import describe_definition
from s19_app.tui.app import S19TuiApp
from s19_app.tui.changes.check import run_check_document
from s19_app.tui.changes.model import ChangeDocument, ChangeEntry
from s19_app.tui.models import LoadedFile
from s19_app.tui.screens_directionb import CheckEditorPanel
from s19_app.tui.window_help import WINDOW_HELP_SECTIONS


def _write_rich_a2l(path: Path) -> Path:
    content = """ASAP2_VERSION 1 71
/begin PROJECT Demo ""
  /begin MODULE M ""
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON
    /begin RECORD_LAYOUT RL_U8
      FNC_VALUES 1 UBYTE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_F32
      FNC_VALUES 1 FLOAT32_IEEE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_CURVE_TRAIL
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_RPM "Engine speed linear scale"
      LINEAR "%6.2" "rpm"
      COEFFS_LINEAR 0.5 10.0
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_DEG "Ignition angle scale"
      LINEAR "%5.1" "deg"
      COEFFS_LINEAR 0.1 0.0
    /end COMPU_METHOD
    /begin COMPU_VTAB VT_MODE "Mode names"
      TAB_VERB 3
      0 "OFF"
      1 "ECO"
      2 "SPORT"
    /end COMPU_VTAB
    /begin COMPU_METHOD CM_MODE "Mode enum conversion"
      TAB_VERB "%s" ""
      COMPU_TAB_REF VT_MODE
    /end COMPU_METHOD
    /begin CHARACTERISTIC P_GAIN "Engine idle target gain"
      VALUE 0x8000 RL_U16 0 CM_RPM 0 1000
    /end CHARACTERISTIC
    /begin CHARACTERISTIC P_MODE "Drive mode selector"
      VALUE 0x8002 RL_U8 0 CM_MODE 0 2
    /end CHARACTERISTIC
    /begin CHARACTERISTIC P_VIN "Calibration tag"
      ASCII 0x8010 RL_U8 0 NO_COMPU_METHOD 0 255
      NUMBER 6
    /end CHARACTERISTIC
    /begin CHARACTERISTIC P_ARRAY "Spark offsets"
      VAL_BLK 0x8020 RL_U16 0 CM_DEG 0 100
      NUMBER 3
    /end CHARACTERISTIC
    /begin CHARACTERISTIC P_FLOAT "Float threshold"
      VALUE 0x8030 RL_F32 0 NO_COMPU_METHOD -1000 1000
    /end CHARACTERISTIC
    /begin CHARACTERISTIC P_HOSTILE "Bad <script>alert(1)</script> | [x](http://evil.com) \u202e"
      VALUE 0x8040 RL_U8 0 NO_COMPU_METHOD 0 255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC P_CURVE_T "Trailing axis curve"
      CURVE 0x8060 RL_CURVE_TRAIL 0 CM_RPM 0 1000
      /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 2 0 100
      /end AXIS_DESCR
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    path.write_text(content, encoding="utf-8")
    return path


def _make_project(workarea: Path, name: str = "proj_inc4") -> Path:
    proj = workarea / name
    proj.mkdir(parents=True, exist_ok=True)
    (proj / "project.json").write_text(
        json.dumps({"schema_version": 1, "active_variant": None, "files": {}}, indent=2),
        encoding="utf-8",
    )
    return proj


def _safe_symlink(target: Path, link_path: Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(target, link_path)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink creation unavailable on this platform: {exc}")


def test_r_be_10_multi_base_a2l_decoding_and_reports(tmp_path: Path) -> None:
    """R-BE.10/1: Pure headless check_report_service resolves A2L metadata (exact symbol & mid-symbol span), decodes Hex/Raw Dec/Physical/UTF-8 (including LINEAR, TAB_VERB, ASCII, VAL_BLK, float NaN/Inf, no-A2L), escapes hostile payloads, enforces symlink/reparse safety and collision-safe -01 slots, and imports zero Textual/Rich/logging/safe_text."""
    from s19_app.tui.services import check_report_service as crs

    # 1. Pure service AST boundary check
    src = Path("s19_app/tui/services/check_report_service.py").read_text(encoding="utf-8")
    tree = ast.parse(src, feature_version=(3, 11))
    forbidden_roots = {"textual", "rich", "logging"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_roots, alias.name
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert mod.split(".")[0] not in forbidden_roots, mod
            assert "patch_four_base" not in mod, mod
            assert "insight_style" not in mod, mod
            if mod.endswith("utils"):
                assert not any(a.name == "safe_text" for a in node.names)

    a2l_path = _write_rich_a2l(tmp_path / "rich.a2l")
    a2l_data = parse_a2l_file(a2l_path)

    # Image bytes:
    # 0x8000..0x8001: P_GAIN = raw 100 (0x64 0x00 LE) -> phys 0.5*100+10 = 60 rpm
    # 0x8002: P_MODE = 2 ("SPORT"), expected 1 ("ECO") -> FAIL
    # 0x8010..0x8015: P_VIN = b"CAL01\x00" -> PASS
    # 0x8020..0x8025: P_ARRAY = [10, 20, 30] LE -> phys [1.0, 2.0, 3.0] deg; check mid-symbol at 0x8022 (20 -> 2 deg)
    # 0x8040: P_HOSTILE = 0x5A -> PASS
    # 0x8050..0x8051: Raw no-A2L bytes 0x12 0x34 -> PASS
    mem_map = {
        0x8000: 0x64,
        0x8001: 0x00,
        0x8002: 0x02,
        0x8010: ord("C"),
        0x8011: ord("A"),
        0x8012: ord("L"),
        0x8013: ord("0"),
        0x8014: ord("1"),
        0x8015: 0x00,
        0x8020: 10,
        0x8021: 0,
        0x8022: 20,
        0x8023: 0,
        0x8024: 30,
        0x8025: 0,
        0x8040: 0x5A,
        0x8050: 0x12,
        0x8051: 0x34,
    }
    ranges = [
        (0x8000, 0x8003),
        (0x8010, 0x8016),
        (0x8020, 0x8026),
        (0x8040, 0x8041),
        (0x8050, 0x8052),
    ]

    doc = ChangeDocument(
        format="s19app-changeset",
        version="2.0",
        kind="check",
        encoding="utf-8",
        value_mode="text",
        entries=[
            ChangeEntry("bytes", 0x8000, (0x64, 0x00), value=None, symbol="P_GAIN"),
            ChangeEntry("bytes", 0x8002, (0x01,), value=None, symbol="P_MODE"),
            ChangeEntry("bytes", 0x8010, tuple(b"CAL01\x00"), value=None, symbol="P_VIN"),
            # Mid-symbol entry inside P_ARRAY (offset +2, 2 bytes) with no explicit symbol
            ChangeEntry("bytes", 0x8022, (20, 0), value=None),
            ChangeEntry("bytes", 0x8040, (0x5A,), value=None, symbol="P_HOSTILE"),
            ChangeEntry("bytes", 0x8050, (0x12, 0x34), value=None),
            # Uncheckable outside image
            ChangeEntry("bytes", 0x9990, (0xFF,), value=None),
        ],
    )
    check_res = run_check_document(doc, mem_map, ranges, None, a2l_data.get("tags"))
    assert check_res.aggregates == {"passed": 5, "failed": 1, "uncheckable": 1}

    # Float NaN/Inf decode safety
    f_def = describe_definition("P_FLOAT", a2l_data)
    nan_bytes = tuple(struct.pack("<f", float("nan")))
    inf_bytes = tuple(struct.pack("<f", float("inf")))
    dec_nan = crs.decode_bytes_multi_base(nan_bytes, f_def, a2l_data=a2l_data, entry_address=0x8030)
    dec_inf = crs.decode_bytes_multi_base(inf_bytes, f_def, a2l_data=a2l_data, entry_address=0x8030)
    assert dec_nan.hex_str and dec_nan.dec_str
    assert dec_inf.hex_str and dec_inf.dec_str

    # Direct mid-symbol lookup without pre-computed linkage_symbol (R-BE.10)
    idx = crs.build_a2l_lookup_index(a2l_data)
    mid_meta, _mid_def = crs.resolve_a2l_meta(idx, symbol=None, address=0x8022, length=2)
    assert mid_meta is not None and mid_meta.symbol == "P_ARRAY"

    # Full-array decode check (VAL_BLK)
    arr_def = describe_definition("P_ARRAY", a2l_data)
    arr_decoded = crs.decode_bytes_multi_base(
        (10, 0, 20, 0, 30, 0), arr_def, a2l_data=a2l_data, entry_address=0x8020
    )
    assert "10" in arr_decoded.dec_str and "20" in arr_decoded.dec_str and "30" in arr_decoded.dec_str
    assert "deg" in arr_decoded.phys_str

    # M-3: CURVE with trailing AXIS_PTS_X must NOT decode trailing axis bytes as values
    curve_def = describe_definition("P_CURVE_T", a2l_data)
    curve_bytes = tuple(struct.pack("<HHHH", 100, 200, 1, 2))
    curve_dec = crs.decode_bytes_multi_base(
        curve_bytes, curve_def, a2l_data=a2l_data, entry_address=0x8060
    )
    assert curve_dec.dec_str == "[100, 200]", curve_dec
    assert "60.00" in curve_dec.phys_str and "110.00" in curve_dec.phys_str
    assert "10.50" not in curve_dec.phys_str  # axis value 1 must not be decoded as RPM
    # Mid-symbol read inside trailing axis bytes must NOT decode as values
    axis_only_dec = crs.decode_bytes_multi_base(
        tuple(struct.pack("<HH", 1, 2)), curve_def, a2l_data=a2l_data, entry_address=0x8064
    )
    assert axis_only_dec.phys_str == "-", axis_only_dec

    # m-1: >256B text with 0 NULs must not fabricate bogus (+N NUL)
    long_txt = crs._format_utf8_ascii([ord("A")] * 300, is_text=True)
    assert "NUL" not in long_txt and "(300 B)" in long_txt, long_txt

    fixed_ts = datetime(2026, 12, 11, 18, 30, 0, tzinfo=timezone.utc)
    trust_root = tmp_path / "proj"
    dest_dir = trust_root / "reports"
    trust_root.mkdir()

    r1 = crs.write_check_report(
        check_res,
        dest_dir=dest_dir,
        trust_root=trust_root,
        document=doc,
        a2l_data=a2l_data,
        spec_name="audit.chk.json",
        image_name="ecu.s19",
        a2l_name="rich.a2l",
        now_fn=lambda: fixed_ts,
    )
    assert r1.written is True, r1.diagnostics
    assert r1.md_path is not None and r1.html_path is not None
    assert r1.md_path.name == "20261211T183000Z-check-report.md"
    assert r1.html_path.name == "20261211T183000Z-check-report.html"

    # Same-second collision -> -01 suffix without overwriting first files
    r2 = crs.write_check_report(
        check_res,
        dest_dir=dest_dir,
        trust_root=trust_root,
        document=doc,
        a2l_data=a2l_data,
        spec_name="audit.chk.json",
        image_name="ecu.s19",
        a2l_name="rich.a2l",
        now_fn=lambda: fixed_ts,
    )
    assert r2.written is True
    assert r2.md_path is not None and r2.md_path.name == "20261211T183000Z-01-check-report.md"
    assert r2.html_path is not None and r2.html_path.name == "20261211T183000Z-01-check-report.html"
    assert r1.md_path.exists() and r1.html_path.exists()

    md_text = r1.md_path.read_text(encoding="utf-8")
    html_text = r1.html_path.read_text(encoding="utf-8")

    # Verify rich A2L metadata & 4-base decoding in BOTH Markdown and HTML
    for body in (md_text, html_text):
        assert "0 byte changes" in body
        assert "Engine idle target gain" in body
        assert "Engine speed linear scale" in body  # M-1: compu_description live!
        assert "UWORD" in body
        assert "LINEAR" in body
        assert "rpm" in body
        assert "60" in body
        assert "64 00" in body
        assert "Drive mode selector" in body
        assert "ECO" in body and "SPORT" in body
        assert "Calibration tag" in body
        assert "CAL01" in body
        assert "Spark offsets" in body
        assert "12 34" in body
        # Hostile payload neutralized
        assert "<script>" not in body.lower()
        assert "\u202e" not in body

    assert "P\\_ARRAY" in md_text and "P_ARRAY" in html_text
    assert "`60\\.00" not in md_text  # M-2: no Mode A escapes trapped inside backticks
    assert 'utf8="' not in md_text  # binary NUL bytes must not trigger bogus utf8="" suffix
    assert "<meta charset=\"utf-8\">" in html_text.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "[x](http://evil.com)" not in md_text

    # Symlink refusal on reports/ destination (both outside and intermediate in-root link)
    outside = tmp_path / "outside"
    outside.mkdir()
    sym_root = tmp_path / "sym_proj"
    sym_root.mkdir()
    _safe_symlink(outside, sym_root / "reports")
    r_refused = crs.write_check_report(
        check_res,
        dest_dir=sym_root / "reports",
        trust_root=sym_root,
        document=doc,
        a2l_data=a2l_data,
        now_fn=lambda: fixed_ts,
    )
    assert r_refused.written is False
    assert r_refused.diagnostics
    assert list(outside.iterdir()) == []

    # Intermediate in-root symlink component inside trust_root must also be refused
    # (even when trust_root is passed as a relative path — B-1 regression)
    in_root_real = sym_root / "real_sub"
    in_root_real.mkdir()
    _safe_symlink(in_root_real, sym_root / "link_sub")
    rel_root = Path(os.path.relpath(sym_root, Path.cwd()))
    for root_variant in (sym_root, rel_root):
        r_mid_refused = crs.write_check_report(
            check_res,
            dest_dir=sym_root / "link_sub" / "reports",
            trust_root=root_variant,
            document=doc,
            a2l_data=a2l_data,
            now_fn=lambda: fixed_ts,
        )
        assert r_mid_refused.written is False
        assert not (in_root_real / "reports").exists()

    # B-1: escape paths & '..' traversal must fail BEFORE creating any directory on disk
    outside_new = tmp_path / "outside_new" / "reports"
    r_esc = crs.write_check_report(
        check_res, dest_dir=outside_new, trust_root=sym_root, document=doc, now_fn=lambda: fixed_ts
    )
    assert r_esc.written is False and not outside_new.exists()

    dotdot_new = sym_root / ".." / "dotdot_new" / "reports"
    r_dd = crs.write_check_report(
        check_res, dest_dir=dotdot_new, trust_root=sym_root, document=doc, now_fn=lambda: fixed_ts
    )
    assert r_dd.written is False and not (tmp_path / "dotdot_new").exists()

    # Embedded NUL refusal
    r_nul = crs.write_check_report(
        check_res, dest_dir=Path(str(sym_root) + "/rep\x00orts"), trust_root=sym_root, document=doc
    )
    assert r_nul.written is False


def test_r_be_11_check_editor_report_button_and_enriched_validate(tmp_path: Path) -> None:
    """R-BE.11/1: Check Editor Report button writes paired MD+HTML reports (project and no-project), keeps canonical 1-row #check_results verdicts while showing rich A2L/4-base details in #check_results_detail, clears detail on clear_check_results(), keeps 0 apply actions & 0 overflow, and documents Report in window_help."""

    async def _run() -> None:
        base_dir = tmp_path / "base"
        base_dir.mkdir()
        a2l_path = _write_rich_a2l(tmp_path / "ui_rich.a2l")
        a2l_data = parse_a2l_file(a2l_path)

        app = S19TuiApp(base_dir=base_dir)
        proj = _make_project(app.workarea, "proj_ui4")
        mem_orig = {
            0x8000: 0x64,
            0x8001: 0x00,
            0x8002: 0x01,
            0x8050: 0x12,
            0x8051: 0x34,
        }

        async with app.run_test(size=(118, 54)) as pilot:
            app.current_project = "proj_ui4"
            app.current_file = LoadedFile(
                path=tmp_path / "ecu.s19",
                file_type="s19",
                mem_map=dict(mem_orig),
                row_bases=[0x8000, 0x8050],
                ranges=[(0x8000, 0x8003), (0x8050, 0x8052)],
                range_validity=[True, True],
                errors=[],
                a2l_path=a2l_path,
                a2l_data=a2l_data,
            )
            app.current_a2l_data = a2l_data
            app.current_a2l_path = a2l_path
            app.action_show_screen("check_editor")
            await pilot.pause()

            panel = app.query_one("#check_editor_panel", CheckEditorPanel)
            report_btn = panel.query_one("#check_report_button", Button)
            assert report_btn.has_class("patch-chip")
            assert not report_btn.has_class("fill-accent")
            assert report_btn.region.right <= panel.region.right
            assert not any(
                "apply" in (b.id or "").lower() for b in panel.query(Button)
            )

            # Include P_GAIN and add memory row 0x8050 (2B)
            panel._picker.include_names(["P_GAIN"])
            panel._memory_rows.append((0x8050, "RawWord", 2, None))
            panel._rebuild_memory_table()
            panel._refresh_preview()
            await pilot.pause()

            # 1. Validate -> canonical 1 Static per entry + rich #check_results_detail
            panel.query_one("#check_validate_button", Button).press()
            await pilot.pause()
            rows = [str(w.render()) for w in panel.query("#check_results Static")]
            assert len(rows) == 2, rows
            assert rows[0] == "0x8000-0x8001 expected [64 00] actual [64 00] -> pass"
            assert rows[1] == "0x8050-0x8051 expected [12 34] actual [12 34] -> pass"
            detail_text = str(panel.query_one("#check_results_detail", Static).render())
            assert "P_GAIN" in detail_text, detail_text
            assert "rpm" in detail_text and "60" in detail_text, detail_text
            assert "64 00" in detail_text and "12 34" in detail_text, detail_text

            # 2. Report (active project) -> writes MD + HTML under <project>/reports/
            panel.query_one("#check_file_name_input", Input).value = "idle_audit.chk.json"
            report_btn.press()
            await pilot.pause()
            proj_reports = proj / "reports"
            md_files = list(proj_reports.glob("*-check-report.md"))
            html_files = list(proj_reports.glob("*-check-report.html"))
            assert len(md_files) == 1 and len(html_files) == 1
            st_text = str(panel.query_one("#check_status", Label).render())
            assert md_files[0].name in st_text, st_text
            assert "Engine idle target gain" in md_files[0].read_text(encoding="utf-8")
            assert "Engine idle target gain" in html_files[0].read_text(encoding="utf-8")
            # No-apply doctrine: image memory map untouched
            assert app.current_file.mem_map == mem_orig

            # 3. Report (no active project) -> writes MD + HTML under <workarea>/reports/
            app.current_project = None
            report_btn.press()
            await pilot.pause()
            wa_reports = app.workarea / "reports"
            assert len(list(wa_reports.glob("*-check-report.md"))) == 1
            assert len(list(wa_reports.glob("*-check-report.html"))) == 1

            # 4. clear_check_results() clears #check_results_detail too
            panel.clear_check_results()
            await pilot.pause()
            assert str(panel.query_one("#check_results_detail", Static).render()) == ""

    asyncio.run(_run())

    steps_text = "\n".join(WINDOW_HELP_SECTIONS["check_editor"]["steps"])
    assert "Report —" in steps_text


def test_r_rpt_theme_16_check_html_calm_dark_kpi_svg_and_safety(tmp_path: Path) -> None:
    """R-RPT-THEME.16: Check Report HTML uses Calm Dark + print CSS, KPIs, SVG bar, blocked/issues escaping."""
    from dataclasses import replace as dc_replace
    from s19_app.tui.services import check_report_service as crs
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    # Source-level check (code + comments) for retired GitHub-Dark hexes
    src_text = Path(crs.__file__).read_text(encoding="utf-8").lower()
    retired_gh = (
        "#0f131a", "#e6edf3", "#58d1eb", "#161b24", "#2b3445",
        "#1b2230", "#9ccfd8", "#141922", "#ff6b81", "#f5c542", "#2d2210",
    )
    for retired in retired_gh:
        assert retired not in src_text, f"retired GitHub-Dark hex {retired} in source/comments"

    a2l_path = _write_rich_a2l(tmp_path / "rich.a2l")
    a2l_data = parse_a2l_file(a2l_path)
    mem_map = {0x8000: 0x64, 0x8001: 0x00, 0x8002: 0x02}
    ranges = [(0x8000, 0x8003)]
    doc = ChangeDocument(
        format="s19app-changeset",
        version="2.0",
        kind="check",
        encoding="utf-8",
        value_mode="text",
        entries=[
            ChangeEntry("bytes", 0x8000, (0x64, 0x00), value=None, symbol="P_GAIN"),
            ChangeEntry("bytes", 0x8002, (0x01,), value=None, symbol="P_MODE"),
            ChangeEntry("bytes", 0x9990, (0xFF,), value=None),
        ],
    )
    check_res = run_check_document(doc, mem_map, ranges, None, a2l_data.get("tags"))
    # Exercise run_blocked_reason and declaration issues with hostile payloads
    check_res = dc_replace(
        check_res,
        run_blocked_reason='Blocked <script>alert(1)</script> reason',
        issues=[
            ValidationIssue(
                code="CHK_<1>",
                severity=ValidationSeverity.ERROR,
                message='<img src=x onerror=alert(2)> bad decl',
                artifact="change",
            )
        ],
    )
    ts = datetime(2026, 12, 11, 18, 30, 0, tzinfo=timezone.utc)
    html_text = crs.generate_check_report_html(
        check_res,
        document=doc,
        a2l_data=a2l_data,
        spec_name="audit.chk.json",
        image_name="ecu.s19",
        a2l_name="rich.a2l",
        generated_at=ts,
    )
    assert "#0a0e1b" in html_text
    assert "@media print" in html_text
    assert "#ffffff" in html_text
    assert "#0f172a" in html_text
    for retired in retired_gh:
        assert retired not in html_text.lower(), f"retired GitHub-Dark hex {retired} found"
    assert '<header class="report-header">' in html_text
    assert '<nav class="toc"' in html_text
    assert html_text.count('class="kpi-card ') == 4
    for kpi_lbl in ("Passed", "Failed", "Uncheckable", "Total"):
        assert f'<div class="kpi-label">{kpi_lbl}</div>' in html_text
    assert '<svg role="img"' in html_text
    for seg_cls in ("svg-ok", "svg-err", "svg-warn"):
        assert seg_cls in html_text
    assert 'class="pill pill-ok"' in html_text
    assert 'class="pill pill-err"' in html_text
    assert 'class="pill pill-warn"' in html_text
    # Blocked callout & Declaration issues pre-escaped
    assert '<div class="callout-title">Run blocked</div>' in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text
    assert "<h2>Declaration issues</h2>" in html_text
    assert "CHK_&lt;1&gt;" in html_text
    assert "&lt;img src=x onerror=alert(2)&gt;" in html_text
    # Whole-document security checks
    assert "<script" not in html_text.lower()
    assert "<img src=x" not in html_text.lower()
    assert "http://" not in html_text.lower() and "https://" not in html_text.lower()


def test_r_rpt_theme_17_check_html_filter_and_details_disclosure(tmp_path: Path) -> None:
    """R-RPT-THEME.17: Check HTML renders CSS filter bar, verdict allowlist, and escaped <details> disclosure."""
    from s19_app.tui.changes.model import CheckRunEntry, CheckRunResult
    from s19_app.tui.services import check_report_service as crs

    a2l_path = _write_rich_a2l(tmp_path / "rich.a2l")
    a2l_data = parse_a2l_file(a2l_path)
    mem_map = {0x8000: 0x64, 0x8001: 0x00, 0x8002: 0x02}
    ranges = [(0x8000, 0x8003)]
    doc = ChangeDocument(
        format="s19app-changeset",
        version="2.0",
        kind="check",
        encoding="utf-8",
        value_mode="text",
        entries=[
            ChangeEntry("bytes", 0x8000, (0x64, 0x00), value=None, symbol="P_GAIN"),
            ChangeEntry("bytes", 0x8002, (0x01,), value=None, symbol="P_MODE"),
            ChangeEntry("bytes", 0x9990, (0xFF,), value=None),
        ],
    )
    check_res = run_check_document(doc, mem_map, ranges, None, a2l_data.get("tags"))
    html_text = crs.generate_check_report_html(
        check_res, document=doc, a2l_data=a2l_data, generated_at=datetime(2026, 12, 11, 18, 30, 0, tzinfo=timezone.utc)
    )
    assert 'class="filter-group"' in html_text
    for lbl in ("All", "Action Needed", "Failed", "Uncheckable", "Passed"):
        assert lbl in html_text
    assert 'id="flt-check-rows-all" checked>' in html_text
    # Generated zero-JS radio CSS hide rules exist in <style>
    style = html_text.split("<style>", 1)[1].split("</style>", 1)[0]
    assert "#flt-check-rows-fail:checked" in style
    assert "display:none" in style
    assert '<tr data-status="pass">' in html_text
    assert '<tr data-status="fail">' in html_text
    assert '<tr data-status="uncheckable">' in html_text
    # P_GAIN is pass -> collapsed <details>; P_MODE is fail -> open <details>
    assert '<details class="item-card card-ok" data-status="pass">' in html_text
    assert '<details class="item-card card-err" open data-status="fail">' in html_text

    # Hostile / unknown verdict + hostile A2L metadata inside <details> summary/body fail closed & pre-escape
    hostile_meta = crs.A2lMeta(
        symbol="SYM_<script>x</script>",
        description='<img src=x onerror="bad()"> desc',
        compu_description="<b>conv</b>",
        section="CHARACTERISTIC",
        kind="VALUE",
        datatype="UBYTE",
        byte_order="little",
        byte_length=1,
        formula="LINEAR: <b>raw</b>",
        unit="rpm<x>",
        limits="0..100",
        bit_mask="0xFF",
    )
    hostile_dec = crs.MultiBaseDecoded(hex_str="64", dec_str="100", phys_str="100", utf8_str="d")
    hostile_row = crs._RenderedCheckRow(
        index=1,
        verdict='fail" onclick="alert(1)',
        symbol="SYM_<script>x</script>",
        address_span="0x00008000..0x00008001",
        length=1,
        exp=hostile_dec,
        act=hostile_dec,
        meta=hostile_meta,
        reason="<b>bad verdict</b>",
    )
    hostile_res = CheckRunResult(
        variant_id="",
        source_path=None,
        timestamp_utc="2026-12-11T18:30:00+00:00",
        entries=[
            CheckRunEntry(
                entry_type="bytes",
                address_start=0x8000,
                address_end=0x8001,
                expected_bytes=(0x64,),
                actual_bytes=(0x64,),
                result='fail" onclick="alert(1)',
                linkage="a2l",
                linkage_symbol="P_GAIN",
                reason="bad verdict",
            ),
        ],
        aggregates={"passed": 0, "failed": 0, "uncheckable": 1},
        issues=[],
    )
    hostile_html = crs.generate_check_report_html(
        hostile_res,
        a2l_data=a2l_data,
        generated_at=datetime(2026, 12, 11, 18, 30, 0, tzinfo=timezone.utc),
        _prepared_rows=[hostile_row],
    )
    assert "onclick" not in hostile_html.lower()
    assert "<img " not in hostile_html.lower()
    assert "<script" not in hostile_html.lower()
    assert "&lt;img src=x onerror=&quot;bad()&quot;&gt;" in hostile_html
    assert "SYM_&lt;script&gt;x&lt;/script&gt;" in hostile_html
    assert "&lt;b&gt;conv&lt;/b&gt;" in hostile_html
    assert '<tr data-status="uncheckable">' in hostile_html
    assert '<details class="item-card card-warn" open data-status="uncheckable">' in hostile_html

    # Empty check result omits filter bar
    empty_res = CheckRunResult(
        variant_id="",
        source_path=None,
        timestamp_utc="2026-12-11T18:30:00+00:00",
        entries=[],
        aggregates={"passed": 0, "failed": 0, "uncheckable": 0},
        issues=[],
    )
    empty_html = crs.generate_check_report_html(
        empty_res, generated_at=datetime(2026, 12, 11, 18, 30, 0, tzinfo=timezone.utc)
    )
    assert 'class="filter-group"' not in empty_html

