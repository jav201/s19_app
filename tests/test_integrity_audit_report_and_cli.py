"""Tests for s19_app Inc 2: 10th Reports Hub family ``integrity_audit``,
offline zero-script Variant C+ HTML/MD/JSON renderer, and CLI ``audit`` subcommand.
"""

from __future__ import annotations

import ast
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from types import SimpleNamespace

from s19_app.cli import STRICT_VERIFY_EXIT_CODE, build_parser, main as cli_main
from s19_app.core import S19File
from s19_app.tui.a2l import parse_a2l_file
from s19_app.render.hexview import build_mem_map_s19
from s19_app.tui.services.integrity_audit_report_service import (
    INTEGRITY_AUDIT_HTML_REGEX,
    INTEGRITY_AUDIT_MD_REGEX,
    render_integrity_audit_html,
    render_integrity_audit_json,
    render_integrity_audit_md,
)
from s19_app.tui.services.load_service import build_loaded_s19
from s19_app.tui.services.report_hub_service import (
    REPORT_HUB_FILENAME_REGEX,
    REPORT_HUB_IDS,
    ReportSessionSnapshot,
    build_report_catalog,
    collect_recent_reports,
    generate_selected_reports,
)
from s19_app.validation import (
    AUDIT_DOMAIN_ORDER,
    CoverageMetrics,
    ValidationIssue,
    ValidationReport,
    ValidationSeverity,
    validate_artifact_consistency,
)


def _srec_line(rtype: str, addr: int, data: bytes) -> str:
    addr_bytes = addr.to_bytes(4, "big") if rtype == "S3" else addr.to_bytes(2, "big")
    count = len(addr_bytes) + len(data) + 1
    body = bytes([count]) + addr_bytes + data
    chk = (~sum(body)) & 0xFF
    return f"{rtype}{body.hex().upper()}{chk:02X}"


def _build_fixture_s19_and_a2l(tmp_path: Path) -> tuple[Path, Path]:
    """Create a real S19 + A2L pair triggering Cause 2 (1736B vs 1728B FIX_AXIS+NO_AXIS_PTS),
    UNALIGNED_ADDRESS, ALL_FF_ERASED, and a hostile XSS symbol name."""
    s19_path = tmp_path / "ecu_cal.s19"
    # Build S3 records covering 0xA03EDB74..0xA03EE900 (3468 bytes) + 0xA03EF000 (4B all-FF)
    lines = ["S00600004844521B"]
    base = 0xA03EDB74
    payload = b"\x00\x01\x00\x02\x00\x03\x00\x04" + (b"\x12" * (1728 + 1728))
    for off in range(0, len(payload), 32):
        lines.append(_srec_line("S3", base + off, payload[off : off + 32]))
    lines.append(_srec_line("S3", 0xA03EF000, b"\xFF\xFF\xFF\xFF"))
    lines.append(_srec_line("S3", 0xA03EF010, b"\x01\x02\x03\x04"))
    lines.append("S705A03EDB740E")
    s19_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    a2l_path = tmp_path / "ecu_cal.a2l"
    a2l_path.write_text(
        """/begin PROJECT ECU_TEST ""
/begin MODULE M0 ""
/begin MOD_PAR ""
  /begin MEMORY_SEGMENT _CAL_FL "" DATA FLASH INTERN 0xA03E0000 0x20000 -1 -1 -1 -1 -1
  /end MEMORY_SEGMENT
/end MOD_PAR
/begin RECORD_LAYOUT RL_FIX_HDR
  NO_AXIS_PTS_X 1 ULONG
  NO_AXIS_PTS_Y 2 ULONG
  FNC_VALUES 3 UWORD ROW_DIR DIRECT
/end RECORD_LAYOUT
/begin RECORD_LAYOUT RL_U16
  FNC_VALUES 1 UWORD ROW_DIR DIRECT
/end RECORD_LAYOUT
/begin RECORD_LAYOUT RL_U32
  FNC_VALUES 1 ULONG ROW_DIR DIRECT
/end RECORD_LAYOUT
/begin CHARACTERISTIC P_MatrixA "Safe <script>alert(1)</script> desc" MAP 0xA03EDB74 RL_FIX_HDR 0 NO_COMPU_METHOD 0 65535
  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 36 0 35
  /end AXIS_DESCR
  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 24 0 23
  /end AXIS_DESCR
/end CHARACTERISTIC
/begin CHARACTERISTIC P_MatrixB "" MAP 0xA03EE234 RL_U16 0 NO_COMPU_METHOD 0 65535
  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 36 0 35
  /end AXIS_DESCR
  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 24 0 23
  /end AXIS_DESCR
/end CHARACTERISTIC
/begin CHARACTERISTIC P_ErasedCal "" VALUE 0xA03EF000 RL_U32 0 NO_COMPU_METHOD 0 100
/end CHARACTERISTIC
/begin CHARACTERISTIC P_UnalignedVal "" VALUE 0xA03EF011 RL_U16 0 NO_COMPU_METHOD 0 100
/end CHARACTERISTIC
/end MODULE
/end PROJECT
""",
        encoding="utf-8",
    )
    return s19_path, a2l_path


def test_r_rpt_hub_7_purity_integrity_audit_service_zero_ui_or_logging_imports() -> None:
    """R-RPT-HUB.7: integrity_audit_report_service.py must import zero Textual/Rich/logging/folio_a2l."""
    src = (
        Path(__file__).resolve().parents[1]
        / "s19_app"
        / "tui"
        / "services"
        / "integrity_audit_report_service.py"
    )
    tree = ast.parse(src.read_text(encoding="utf-8"))
    forbidden = ("textual", "rich", "logging", "folio_a2l")
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            names = [node.module]
        for mod in names:
            for bad in forbidden:
                assert not (mod == bad or mod.startswith(bad + ".")), f"Forbidden import {mod}"


def test_integrity_audit_html_md_json_offline_zero_script_and_proof_rendering(
    tmp_path: Path,
) -> None:
    """Verify Variant C+ HTML (zero <script>/CDN/on*=), Mode-A MD, and strict JSON rendering."""
    s19_path, a2l_path = _build_fixture_s19_and_a2l(tmp_path)
    s19 = S19File(str(s19_path))
    a2l_data = parse_a2l_file(a2l_path)
    report = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=a2l_data["tags"],
        a2l_data=a2l_data,
        s19_ranges=s19.get_memory_ranges(),
        overlapped_addresses=set(s19.get_overlap_addresses()),
        firmware_findings=s19.get_validation_findings(),
        firmware_mem_map=build_mem_map_s19(s19),
        firmware_filename=s19_path.name,
    )

    # Inject a hostile symbol issue to verify escaping
    report.issues.append(
        ValidationIssue(
            code="A2L_HOSTILE_TEST",
            severity=ValidationSeverity.WARNING,
            message='Bad <script>alert("xss")</script> onclick=evil()',
            artifact="a2l",
            symbol='<script>sym</script>',
        )
    )

    fixed_ts = datetime(2026, 12, 31, 15, 0, 0, tzinfo=timezone.utc)
    html_doc = render_integrity_audit_html(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_data["tags"],
        firmware_name=s19_path.name,
        a2l_name=a2l_path.name,
        generated_at=fixed_ts,
    )
    md_doc = render_integrity_audit_md(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_data["tags"],
        firmware_name=s19_path.name,
        a2l_name=a2l_path.name,
        generated_at=fixed_ts,
    )
    json_doc = render_integrity_audit_json(
        report,
        a2l_data=a2l_data,
        a2l_records=a2l_data["tags"],
        firmware_name=s19_path.name,
        a2l_name=a2l_path.name,
        generated_at=fixed_ts,
    )

    # Zero <script>, zero external URLs, zero inline on*= event handler attributes on HTML tags
    low_html = html_doc.lower()
    assert "<script" not in low_html
    assert "http://" not in low_html and "https://" not in low_html
    assert not re.search(r"<[^>]+\bon[a-z]+\s*=", low_html)
    assert "\r" not in html_doc
    assert "&lt;script&gt;" in html_doc

    # Guided Triage 4-step sections, 33-rule criticality map, VS cards, delimited memory blocks, Quick Guide
    for marker in (
        'id="step-1"',
        'id="step-2"',
        'id="step-3"',
        'id="step-4"',
        "Release Decision &amp; Criticality Summary",
        "Prioritized Action Queue",
        "Complete 33-Rule Coverage Matrix",
        "Criticality Quick Guide &amp; Error Index (33 Rules)",
        "PROVEN_NO_INLINE_HEADER",
        "vs-grid",
        "mem-diag",
        "mem-fence",
        "mblk ov",
        "p3-rollup",
        "deploy-btn",
        "CROSS_S19_ALL_FF_ERASED",
        "A2L_UNALIGNED_ADDRESS",
        "A2L_FIX_AXIS_WITH_NO_AXIS_PTS",
        "flt-coverage-triggered",
        "flt-guide-p0",
        "@media print",
    ):
        assert marker in html_doc, f"Missing marker in HTML: {marker}"

    # Every href="#rule-..." resolves to an id="rule-..." across all 33 rules
    hrefs = set(re.findall(r'href="#(rule-[A-Z0-9-]+)"', html_doc))
    ids = set(re.findall(r'id="(rule-[A-Z0-9-]+)"', html_doc))
    assert len(ids) == 33
    assert hrefs and not (hrefs - ids)

    # Markdown structure
    assert "## 1. Verification Gates (5 Domains)" in md_doc
    assert "## 2. Untruncated Code Accounting" in md_doc
    assert "## 3. Spatial Memory Atlas" in md_doc
    assert "## 4. Actionable Root-Cause Clusters" in md_doc
    assert "PROVEN_NO_INLINE_HEADER" in md_doc
    assert "OVL-001" in md_doc

    # Strict RFC 8259 JSON
    parsed = json.loads(json_doc)
    assert parsed["schema_version"] == "2.0"
    assert parsed["audit_summary"]["overall_verdict"] == "BLOCK"
    assert parsed["audit_summary"]["rule_coverage"]["total_rules"] == 33
    assert len(parsed["audit_summary"]["rule_catalog"]) == 33
    assert tuple(g["domain"] for g in parsed["audit_summary"]["gates"]) == AUDIT_DOMAIN_ORDER


def test_reports_hub_10th_family_integrity_audit_dispatch_and_recent_discovery(
    tmp_path: Path,
) -> None:
    """Verify integrity_audit in REPORT_HUB_IDS, fail-closed gating, atomic write,
    collision suffixing, and collect_recent_reports discovery."""
    assert len(REPORT_HUB_IDS) == 10
    assert REPORT_HUB_IDS[-1] == "integrity_audit"

    # Fail-closed on None / refused / malformed validation_report
    for bad in (None, SimpleNamespace(refused=True, issues=[], coverage=CoverageMetrics()), SimpleNamespace(issues="bad", coverage=None)):
        cat = {e.report_id: e for e in build_report_catalog(ReportSessionSnapshot(validation_report=bad))}
        assert cat["integrity_audit"].available is False
        assert cat["integrity_audit"].reason.strip() != ""

    s19_path, a2l_path = _build_fixture_s19_and_a2l(tmp_path)
    loaded = build_loaded_s19(s19_path, S19File(str(s19_path)), None, None)
    a2l_data = parse_a2l_file(a2l_path)
    # Build a legacy-style ValidationReport without firmware_mem_map to prove live enrichment on export!
    base_report = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=a2l_data["tags"],
        a2l_data=a2l_data,
        s19_ranges=loaded.ranges,
    )
    snap = ReportSessionSnapshot(
        loaded_file=loaded,
        a2l_data=a2l_data,
        a2l_records=a2l_data["tags"],
        a2l_name=a2l_path.name,
        validation_report=base_report,
    )
    cat = {e.report_id: e for e in build_report_catalog(snap)}
    assert cat["integrity_audit"].available is True
    assert "BLOCK" in cat["integrity_audit"].reason

    out_dir = tmp_path / "hub_out"
    out_dir.mkdir()
    fixed_clock = lambda: datetime(2026, 12, 31, 16, 0, 0, tzinfo=timezone.utc)

    res1 = generate_selected_reports(
        snap, ["integrity_audit"], fmt="both", dest_input=str(out_dir), clock=fixed_clock
    )
    assert not res1.refused
    assert res1.items[0].ok
    written = res1.items[0].paths
    assert len(written) == 2
    md_file = next(p for p in written if p.suffix == ".md")
    html_file = next(p for p in written if p.suffix == ".html")
    assert INTEGRITY_AUDIT_MD_REGEX.match(md_file.name)
    assert INTEGRITY_AUDIT_HTML_REGEX.match(html_file.name)
    assert REPORT_HUB_FILENAME_REGEX.match(md_file.name)
    assert REPORT_HUB_FILENAME_REGEX.match(html_file.name)
    # Live enrichment from loaded_file.mem_map ran during hub report generation!
    html_txt = html_file.read_text(encoding="utf-8")
    assert "PROVEN_NO_INLINE_HEADER" in html_txt
    assert "CROSS_S19_ALL_FF_ERASED" in html_txt

    # Collision -01 suffix on identical timestamp
    res2 = generate_selected_reports(
        snap, ["integrity_audit"], fmt="html", dest_input=str(out_dir), clock=fixed_clock
    )
    assert not res2.refused
    assert res2.items[0].paths[0].name == "20261231T160000Z-01-integrity-audit-report.html"

    # collect_recent_reports discovers all 3 files
    recent_names = {p.name for p in collect_recent_reports(out_dir)}
    assert md_file.name in recent_names
    assert html_file.name in recent_names
    assert "20261231T160000Z-01-integrity-audit-report.html" in recent_names


def test_cli_audit_subcommand_exports_html_md_json_and_strict_exit_codes(
    tmp_path: Path, capsys
) -> None:
    """Verify CLI ``audit`` subcommand argument parsing, report writing, JSON summary, and exit codes."""
    s19_path, a2l_path = _build_fixture_s19_and_a2l(tmp_path)

    args = build_parser().parse_args(
        ["audit", str(s19_path), "--a2l", str(a2l_path), "--format", "both", "--out", str(tmp_path / "out")]
    )
    assert args.command == "audit"
    assert args.report_format == "both"

    # 1. Blocking A2L+S19 fixture -> exit code 1, writes .md + .html
    out_stem = tmp_path / "audit_out"
    rc = cli_main(
        ["audit", str(s19_path), "--a2l", str(a2l_path), "--format", "both", "--out", str(out_stem)]
    )
    assert rc == 1
    assert out_stem.with_suffix(".html").is_file()
    assert out_stem.with_suffix(".md").is_file()
    assert "PROVEN_NO_INLINE_HEADER" in out_stem.with_suffix(".html").read_text(encoding="utf-8")

    # 2. JSON summary stdout + JSON file export
    capsys.readouterr()
    json_out = tmp_path / "audit_out.json"
    rc_json = cli_main(
        [
            "audit",
            "--fw",
            str(s19_path),
            "--a2l",
            str(a2l_path),
            "--format",
            "json",
            "--out",
            str(json_out),
            "--json-summary",
        ]
    )
    assert rc_json == 1
    captured = capsys.readouterr().out
    data = json.loads(captured)
    assert data["audit_summary"]["overall_verdict"] == "BLOCK"
    assert json.loads(json_out.read_text(encoding="utf-8"))["audit_summary"]["overall_verdict"] == "BLOCK"

    # 3. Warning-only A2L -> exit 0 without --strict, exit 3 with --strict
    warn_a2l = tmp_path / "warn_only.a2l"
    warn_a2l.write_text(
        """/begin PROJECT P ""
/begin MODULE M ""
/begin MOD_PAR ""
  /begin MEMORY_SEGMENT _CAL "" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1
  /end MEMORY_SEGMENT
/end MOD_PAR
/begin RECORD_LAYOUT RL_U16
  FNC_VALUES 1 UWORD ROW_DIR DIRECT
/end RECORD_LAYOUT
/begin CHARACTERISTIC P_Odd "" VALUE 0x80000001 RL_U16 0 NO_COMPU_METHOD 0 100
/end CHARACTERISTIC
/end MODULE
/end PROJECT
""",
        encoding="utf-8",
    )
    assert cli_main(["audit", "--a2l", str(warn_a2l)]) == 0
    assert cli_main(["audit", "--a2l", str(warn_a2l), "--strict"]) == STRICT_VERIFY_EXIT_CODE

    # 4. Clean A2L -> exit 0 even under --strict
    clean_a2l = tmp_path / "clean.a2l"
    clean_a2l.write_text(
        """/begin PROJECT P ""
/begin MODULE M ""
/begin MOD_PAR ""
  /begin MEMORY_SEGMENT _CAL "" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1
  /end MEMORY_SEGMENT
/end MOD_PAR
/begin RECORD_LAYOUT RL_U16
  FNC_VALUES 1 UWORD ROW_DIR DIRECT
/end RECORD_LAYOUT
/begin CHARACTERISTIC P_Clean "" VALUE 0x80000000 RL_U16 0 NO_COMPU_METHOD 0 100
/end CHARACTERISTIC
/end MODULE
/end PROJECT
""",
        encoding="utf-8",
    )
    assert cli_main(["audit", "--a2l", str(clean_a2l), "--strict"]) == 0


def test_rule_catalog_33_rules_purity_and_p3_rollup_non_bloat() -> None:
    """Verify 33-rule catalog invariants, zero UI/folio imports, and that 520 P3 RAM aliases
    roll into ONE quiet p3-rollup strip without emitting 520 individual cluster cards."""
    from s19_app.validation import CRITICALITY_ORDER, RULE_CATALOG, resolve_rule

    assert len(RULE_CATALOG) == 33
    rule_ids = [r.rule_id for r in RULE_CATALOG]
    assert len(set(rule_ids)) == 33
    assert all(r.criticality in CRITICALITY_ORDER for r in RULE_CATALOG)
    assert resolve_rule("A2L_OVERLAP_CONFLICT", "ERROR").rule_id == "OVL-001"
    assert resolve_rule("A2L_OVERLAP_ALIAS", "INFO").criticality == "P3"

    # Purity check on rule_catalog.py
    cat_src = Path(__file__).resolve().parents[1] / "s19_app" / "validation" / "rule_catalog.py"
    tree = ast.parse(cat_src.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        mods: list[str] = []
        if isinstance(node, ast.Import):
            mods = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods = [node.module]
        for m in mods:
            for bad in ("textual", "rich", "logging", "folio_a2l"):
                assert not (m == bad or m.startswith(bad + ".")), f"Forbidden import {m}"

    # 520 P3 alias findings must roll up in O(1) DOM size with 0 P3 tcards emitted!
    p3_1 = ValidationReport(
        issues=[
            ValidationIssue(
                code="A2L_OVERLAP_ALIAS",
                severity=ValidationSeverity.INFO,
                message="Exact RAM alias pair #0",
                artifact="a2l",
                symbol="M_Alias_000",
                address=0x70000000,
            )
        ],
        coverage=CoverageMetrics(),
    )
    p3_520 = ValidationReport(
        issues=[
            ValidationIssue(
                code="A2L_OVERLAP_ALIAS",
                severity=ValidationSeverity.INFO,
                message=f"Exact RAM alias pair #{idx}",
                artifact="a2l",
                symbol=f"M_Alias_{idx:03d}",
                address=0x70000000 + idx * 4,
            )
            for idx in range(520)
        ],
        coverage=CoverageMetrics(),
    )
    ts = datetime(2026, 12, 31, 15, 0, 0, tzinfo=timezone.utc)
    html_1 = render_integrity_audit_html(p3_1, firmware_name="ecu.s19", a2l_name="ecu.a2l", generated_at=ts)
    html_520 = render_integrity_audit_html(p3_520, firmware_name="ecu.s19", a2l_name="ecu.a2l", generated_at=ts)
    assert "p3-rollup" in html_520
    assert "520" in html_520
    assert 'class="tcard ' not in html_520
    # Scaling 1 -> 520 P3 aliases must remain O(1) (< 2 KB delta, < 130 KB total)
    assert abs(len(html_520.encode("utf-8")) - len(html_1.encode("utf-8"))) < 2_000
    assert len(html_520.encode("utf-8")) < 130_000

