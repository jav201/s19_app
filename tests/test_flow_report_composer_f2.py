"""Batch 2026-12-08-flow-report-block Inc 2 — Structured Flow Report Composer (MD + HTML + Fused + Hub).

Covers strict EARS requirements R-FLOW-RPTB.9..R-FLOW-RPTB.16 under US-FLOW-RPT-2.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from markdown_it import MarkdownIt

from s19_app.tui.models import VariantDescriptor
from s19_app.tui.services import flow_report_service as frs
from s19_app.tui.services.flow_execution_service import (
    run_flow,
    run_flow_over_variants,
)
from s19_app.tui.services.flow_fused_report_service import (
    build_fused_report_state,
    compose_fused_flow_report,
    compose_fused_flow_report_html,
    write_fused_flow_report_outputs,
)
from s19_app.tui.services.flow_model import (
    A2B_INPUT_FLOW,
    A2BBlock,
    A2BInputBinding,
    BLOCK_STATUS_NOTICES,
    BLOCK_STATUS_OK,
    EXTERNAL_MODE_TERMINAL,
    FLOW_STATUS_OK,
    FLOW_STATUS_PAUSED,
    REPORT_FMT_BOTH,
    REPORT_FMT_HTML,
    REPORT_FMT_MD,
    WRITE_FMT_S19,
    BlockResult,
    CheckBlock,
    CrcBlock,
    ExternalStepBlock,
    ExternalStepConfirmation,
    Finding,
    Flow,
    FlowCheckEntryRecord,
    FlowCheckRecord,
    FlowContext,
    PatchBlock,
    ReportBlock,
    SourceBlock,
    WriteOutBlock,
    apply_report_preset,
)
from s19_app.tui.services.flow_report_service import (
    MAX_REPORT_CHECK_ENTRIES_PER_BLOCK,
    STATUS_PAUSED,
    FlowReportState,
    compose_flow_report,
    compose_flow_report_html,
    write_flow_report_outputs,
)
from s19_app.tui.services.report_hub_service import (
    ReportSessionSnapshot,
    build_report_catalog,
    generate_selected_reports,
)

_FIXED_AT = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
_S19_CLEAN = "S107100001020304DE\nS9030000FC\n"
_LIVE_TOKENS = {
    "link_open",
    "s_open",
    "code_inline",
    "html_inline",
    "html_block",
    "image",
}


def _changeset_json(entries: list[dict], kind: str = "change") -> str:
    return json.dumps(
        {
            "format": "s19app-changeset",
            "version": "2.0",
            "kind": kind,
            "encoding": "utf-8",
            "value_mode": "text",
            "entries": entries,
        }
    )


def _crc_json() -> str:
    return json.dumps(
        {
            "polynomial": "0x04C11DB7",
            "init": "0xFFFFFFFF",
            "reverse": True,
            "final_xor": "0xFFFFFFFF",
            "regions": [
                {"start": "0x1000", "end": "0x1004", "output_address": "0x2000"}
            ],
        }
    )


def _make_project(tmp_path: Path, files: dict[str, str]) -> Path:
    project = tmp_path / ".s19tool" / "workarea" / "rpt_inc2"
    project.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = project / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return project


def _live_md_structures(markdown: str) -> set[str]:
    md = MarkdownIt("gfm-like")
    found: set[str] = set()
    for token in md.parse(markdown):
        if token.type in _LIVE_TOKENS:
            found.add(token.type)
        for child in token.children or []:
            if child.type in _LIVE_TOKENS:
                found.add(child.type)
    return found


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.9 — Check-Only structured Check verdicts section & cap
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_9_check_only_flow_emits_verdict_table_and_bounds_cap(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.9/1: Check-Only flow reports per-entry verdicts by default and enforces cap."""
    project = _make_project(
        tmp_path,
        {
            "prg.s19": _S19_CLEAN,
            "gate.chk.json": _changeset_json(
                [
                    {"type": "bytes", "address": "0x1000", "bytes": "01"},
                    {"type": "bytes", "address": "0x1001", "bytes": "FF"},
                    {"type": "bytes", "address": "0x5000", "bytes": "AA"},
                ],
                kind="check",
            ),
        },
    )
    flow = Flow(
        name="check-only-audit",
        blocks=[
            SourceBlock("prg.s19", file_type=WRITE_FMT_S19),
            CheckBlock("gate.chk.json"),
            ReportBlock(),
        ],
    )
    res = run_flow(flow, FlowContext(project_dir=project))
    assert len(res.report_paths) == 1
    md_text = res.report_paths[0].read_text(encoding="utf-8")

    assert "## Source provenance" in md_text
    assert "## Check verdicts" in md_text
    chk_sec = md_text.split("## Check verdicts")[1].split("## Change attribution")[0]
    assert "passed=1 failed=1 uncheckable=1" in chk_sec
    assert "0x00001000" in chk_sec and "pass" in chk_sec
    assert "0x00001001" in chk_sec and "FF" in chk_sec and "02" in chk_sec and "fail" in chk_sec
    assert "0x00005000" in chk_sec and "uncheckable" in chk_sec and "outside" in chk_sec

    # Cap boundary: MAX_REPORT_CHECK_ENTRIES_PER_BLOCK + 3 entries emits omission notice.
    many_entries = tuple(
        FlowCheckEntryRecord(
            entry_type="bytes",
            address_start=0x1000 + i,
            address_end=0x1001 + i,
            expected_bytes=(0x01,),
            actual_bytes=(0x01,),
            result="pass",
            linkage="standalone",
            linkage_symbol=None,
        )
        for i in range(MAX_REPORT_CHECK_ENTRIES_PER_BLOCK + 3)
    )
    capped_state = FlowReportState(
        flow_name="cap-check",
        block_results=[BlockResult(0, "check", BLOCK_STATUS_OK, "ok")],
        check_records=(
            FlowCheckRecord(
                block_index=0,
                check_doc_ref="huge.chk.json",
                gating="advisory",
                a2l_ref=None,
                passed=len(many_entries),
                failed=0,
                uncheckable=0,
                entries=many_entries,
            ),
        ),
    )
    capped_md = compose_flow_report(capped_state, _FIXED_AT)
    assert "3 more check entries omitted" in capped_md


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.10 — Structured sections for all 7 ops, PAUSED status & MD safety
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_10_all_operations_and_paused_status_render_in_markdown(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.10/1: full pipeline emits every operation section safely; paused run reports PAUSED."""
    ext_log = tmp_path / "ext.log"
    ext_log.write_text("ok\n", encoding="utf-8")
    ext_out = tmp_path / "ext_artifact.bin"
    ext_out.write_text("data\n", encoding="utf-8")

    project = _make_project(
        tmp_path,
        {
            "prg.s19": _S19_CLEAN,
            "patch.json": _changeset_json(
                [{"type": "bytes", "address": "0x1000", "bytes": "${BOOST}"}],
                kind="change",
            ),
            "check.json": _changeset_json(
                [{"type": "bytes", "address": "0x1000", "bytes": "AA"}],
                kind="check",
            ),
            "crc.json": _crc_json(),
        },
    )
    flow = Flow(
        name="full-release",
        funnel=(("BOOST", "AA"),),
        blocks=[
            SourceBlock("prg.s19", file_type=WRITE_FMT_S19),
            PatchBlock("patch.json"),
            CheckBlock("check.json"),
            CrcBlock("crc.json"),
            A2BBlock(
                image_a=A2BInputBinding(A2B_INPUT_FLOW, "0"),
                image_b=A2BInputBinding(A2B_INPUT_FLOW, "3"),
            ),
            ExternalStepBlock(
                mode=EXTERNAL_MODE_TERMINAL,
                instruction="sign.sh http://evil.example <script>x</script>",
                log_ref=str(ext_log),
                output_path=str(ext_out),
            ),
            WriteOutBlock("release.s19", fmt=WRITE_FMT_S19),
            ReportBlock(),
        ],
    )
    ctx = FlowContext(
        project_dir=project,
        external_confirmations={
            5: ExternalStepConfirmation(5, str(ext_log), str(ext_out))
        },
    )
    res = run_flow(flow, ctx)
    assert res.status == FLOW_STATUS_OK
    md_text = res.report_paths[0].read_text(encoding="utf-8")

    for heading in (
        "## Pipeline ledger",
        "## Source provenance",
        "## Check verdicts",
        "## Change attribution",
        "## CRC computation",
        "## A2B image delta",
        "## External step evidence",
        "## Image footprint",
        "## Written files",
    ):
        assert heading in md_text, f"missing {heading}"

    assert "BOOST" in md_text
    assert "0x00002000" in md_text  # CRC target
    assert "changed=" in md_text    # A2B delta summary
    assert "confirmed" in md_text   # External step verdict
    assert "verified" in md_text    # Write-out verification
    assert _live_md_structures(md_text) == set()

    # Unconfirmed external step + trailing ReportBlock emits Status: PAUSED.
    paused_res = run_flow(flow, FlowContext(project_dir=project))
    assert paused_res.status == FLOW_STATUS_PAUSED
    paused_md = paused_res.report_paths[0].read_text(encoding="utf-8")
    assert f"- **Status:** {STATUS_PAUSED}" in paused_md
    assert "pending confirmation" in paused_md


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.11 — F2 exclusions, facet toggles, presets & custom title
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_11_exclusions_facets_presets_and_title_filter_output(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.11/1: excluded_blocks, facet_overrides, presets, and title control MD & HTML."""
    project = _make_project(
        tmp_path,
        {
            "prg.s19": _S19_CLEAN,
            "patch.json": _changeset_json(
                [{"type": "bytes", "address": "0x1000", "bytes": "AA"}],
                kind="change",
            ),
            "check.json": _changeset_json(
                [{"type": "bytes", "address": "0x1000", "bytes": "AA"}],
                kind="check",
            ),
            "crc.json": _crc_json(),
        },
    )
    upstream = [
        SourceBlock("prg.s19", file_type=WRITE_FMT_S19),
        PatchBlock("patch.json"),
        CheckBlock("check.json"),
        CrcBlock("crc.json"),
    ]

    # 1. checks_only preset excludes PATCH (#2) and CRC (#4), keeps SOURCE (#1) and CHECK (#3).
    checks_only_rb = apply_report_preset(
        "checks_only",
        upstream,
        base=ReportBlock(report_format=REPORT_FMT_BOTH, title="Gate Checks Only"),
    )
    res_chk = run_flow(
        Flow(name="f-chk", blocks=[*upstream, checks_only_rb]),
        FlowContext(project_dir=project),
    )
    md_path = next(p for p in res_chk.report_paths if p.suffix == ".md")
    html_path = next(p for p in res_chk.report_paths if p.suffix == ".html")
    md_chk = md_path.read_text(encoding="utf-8")
    html_chk = html_path.read_text(encoding="utf-8")

    assert "# Flow report — Gate Checks Only" in md_chk
    assert "Gate Checks Only" in html_chk
    assert "## Source provenance" in md_chk
    assert "## Check verdicts" in md_chk
    assert "## CRC computation" not in md_chk
    assert "CRC computation" not in html_chk
    # Patch (#2) excluded -> neither ledger row #2 nor applied patch row appears.
    assert "| 2 | PATCH |" not in md_chk
    assert "- (no changes applied)" in md_chk

    # 2. exec_summary preset disables details & bytes facets across blocks:
    #    Check verdicts omits Expected/Actual byte columns; findings toggle off hides Findings.
    exec_rb = apply_report_preset("exec_summary", upstream)
    no_bytes_no_findings_rb = ReportBlock(
        excluded_blocks=exec_rb.excluded_blocks,
        facet_overrides=exec_rb.facet_overrides + ((2, "findings", False),),
    )
    state_exec = FlowReportState(
        flow_name="exec",
        block_results=[
            BlockResult(0, "source", BLOCK_STATUS_OK, "loaded"),
            BlockResult(1, "patch", BLOCK_STATUS_OK, "applied"),
            BlockResult(
                2,
                "check",
                BLOCK_STATUS_NOTICES,
                "failed=1",
                findings=[Finding("warn", "SECRET_FINDING_TOKEN")],
            ),
            BlockResult(3, "crc", BLOCK_STATUS_OK, "crc"),
        ],
        check_records=(
            FlowCheckRecord(
                block_index=2,
                check_doc_ref="check.json",
                gating="advisory",
                a2l_ref=None,
                passed=0,
                failed=1,
                uncheckable=0,
                entries=(
                    FlowCheckEntryRecord(
                        entry_type="bytes",
                        address_start=0x1000,
                        address_end=0x1001,
                        expected_bytes=(0xDE, 0xAD),
                        actual_bytes=(0xBE, 0xEF),
                        result="fail",
                        linkage="standalone",
                        linkage_symbol=None,
                    ),
                ),
            ),
        ),
        report_block=no_bytes_no_findings_rb,
        upstream_blocks=tuple(upstream),
    )
    md_exec = compose_flow_report(state_exec, _FIXED_AT)
    assert "0x00001000" in md_exec and "fail" in md_exec
    assert "DE AD" not in md_exec and "BE EF" not in md_exec  # bytes=False
    assert "SECRET_FINDING_TOKEN" not in md_exec               # findings=False


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.12 — HTML self-contained, XSS-safe, path-redacted & byte-bounded
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_12_html_composer_is_self_contained_xss_safe_and_bounded() -> None:
    """R-FLOW-RPTB.12/1: HTML escapes XSS, has 0 external links, redacts paths, honors budget."""
    xss = '<script>alert("xss")</script>" onload="evil()'
    leaky = r"PermissionError: '/home/secretuser/private/ ecu.s19'"
    state = FlowReportState(
        flow_name=xss,
        block_results=[
            BlockResult(
                0,
                "check",
                BLOCK_STATUS_NOTICES,
                f"summary {xss}",
                diagnostics=[leaky],
                findings=[Finding("warn", xss)],
            )
        ],
        check_records=(
            FlowCheckRecord(
                block_index=0,
                check_doc_ref=xss,
                gating="advisory",
                a2l_ref=None,
                passed=1,
                failed=0,
                uncheckable=0,
                entries=(
                    FlowCheckEntryRecord(
                        entry_type="bytes",
                        address_start=0x1000,
                        address_end=0x1001,
                        expected_bytes=(0xAA,),
                        actual_bytes=(0xAA,),
                        result="pass",
                        linkage="a2l",
                        linkage_symbol=xss,
                    ),
                ),
            ),
        ),
        report_block=ReportBlock(report_format=REPORT_FMT_HTML, title=xss),
    )
    html_doc = compose_flow_report_html(state, _FIXED_AT)
    assert html_doc.startswith("<!DOCTYPE html>")
    assert "<script>alert" not in html_doc
    assert "&lt;script&gt;" in html_doc
    assert "http://" not in html_doc and "https://" not in html_doc
    assert "secretuser" not in html_doc
    assert "PermissionError" in html_doc

    # Byte-budget cap check under tiny budget.
    many_blocks = [
        BlockResult(
            i,
            "source",
            BLOCK_STATUS_NOTICES,
            "x" * 180,
            findings=[Finding("warn", "y" * 180) for _ in range(30)],
        )
        for i in range(40)
    ]
    orig_cap = frs.FLOW_REPORT_MAX_TOTAL_BYTES
    try:
        frs.FLOW_REPORT_MAX_TOTAL_BYTES = 16_384
        bounded_html = compose_flow_report_html(
            FlowReportState(flow_name="big", block_results=many_blocks), _FIXED_AT
        )
        assert len(bounded_html.encode("utf-8")) <= 16_384
        assert "Truncated" in bounded_html
        assert bounded_html.rstrip().endswith("</html>")
    finally:
        frs.FLOW_REPORT_MAX_TOTAL_BYTES = orig_cap


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.13 — Multi-format writing (md / html / both) & collision safety
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_13_run_flow_writes_md_html_and_both_formats(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FLOW-RPTB.13/1: run_flow writes .md, .html, or both without collisions; written_paths stays pure."""
    monkeypatch.setattr(frs, "_default_now", lambda: _FIXED_AT)
    project = _make_project(tmp_path, {"prg.s19": _S19_CLEAN})

    res_html = run_flow(
        Flow(
            name="only-html",
            blocks=[SourceBlock("prg.s19"), ReportBlock(report_format=REPORT_FMT_HTML)],
        ),
        FlowContext(project_dir=project),
    )
    assert [p.suffix for p in res_html.report_paths] == [".html"]
    assert res_html.report_paths[0].is_file()
    assert res_html.written_paths == []

    res_both = run_flow(
        Flow(
            name="both-fmts",
            blocks=[SourceBlock("prg.s19"), ReportBlock(report_format=REPORT_FMT_BOTH)],
        ),
        FlowContext(project_dir=project),
    )
    assert [p.suffix for p in res_both.report_paths] == [".md", ".html"]
    assert all(p.is_file() for p in res_both.report_paths)
    # Second HTML at same pinned timestamp received -01-report.html without overwriting first.
    assert res_both.report_paths[1] != res_html.report_paths[0]
    assert "-01-report.html" in res_both.report_paths[1].name
    assert res_both.written_paths == []

    direct = write_flow_report_outputs(
        FlowReportState(
            flow_name="direct",
            block_results=[BlockResult(0, "source", BLOCK_STATUS_OK, "ok")],
            report_block=ReportBlock(report_format=REPORT_FMT_MD),
        ),
        project,
        now_fn=lambda: _FIXED_AT,
    )
    assert len(direct) == 1 and direct[0].suffix == ".md"


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.14 — Positional structured slicing (D-2) for mid-flow ReportBlock
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_14_mid_flow_report_slices_structured_records_positionally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FLOW-RPTB.14/1: mid-flow ReportBlock sees only upstream Check/CRC/Write records."""
    monkeypatch.setattr(frs, "_default_now", lambda: _FIXED_AT)
    project = _make_project(
        tmp_path,
        {
            "prg.s19": _S19_CLEAN,
            "early.chk.json": _changeset_json(
                [{"type": "bytes", "address": "0x1000", "bytes": "01"}],
                kind="check",
            ),
            "late.chk.json": _changeset_json(
                [{"type": "bytes", "address": "0x1001", "bytes": "02"}],
                kind="check",
            ),
            "crc.json": _crc_json(),
        },
    )
    flow = Flow(
        name="positional",
        blocks=[
            SourceBlock("prg.s19"),
            CheckBlock("early.chk.json"),
            ReportBlock(),
            CheckBlock("late.chk.json"),
            CrcBlock("crc.json"),
            ReportBlock(),
        ],
    )
    res = run_flow(flow, FlowContext(project_dir=project))
    assert len(res.report_paths) == 2
    early_md = res.report_paths[0].read_text(encoding="utf-8")
    final_md = res.report_paths[1].read_text(encoding="utf-8")

    assert "early" in early_md
    assert "late" not in early_md
    assert "## CRC computation" not in early_md

    assert "early" in final_md
    assert "late" in final_md
    assert "## CRC computation" in final_md


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.15 — Fused report structured summaries, variant filter & HTML
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_15_fused_report_carries_structured_summaries_filter_and_html(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.15/1: fused report carries check/CRC summaries, honors included_variants, emits HTML."""
    project = _make_project(
        tmp_path,
        {
            "v1.s19": _S19_CLEAN,
            "v2.s19": _S19_CLEAN,
            "check.json": _changeset_json(
                [{"type": "bytes", "address": "0x1000", "bytes": "01"}],
                kind="check",
            ),
            "crc.json": _crc_json(),
        },
    )
    flow = Flow(
        name="fused-f2",
        blocks=[
            SourceBlock("v1.s19"),
            CheckBlock("check.json"),
            CrcBlock("crc.json"),
            ReportBlock(report_format=REPORT_FMT_BOTH),
        ],
    )
    variants = [
        VariantDescriptor(variant_id="v1", path=project / "v1.s19", file_type=WRITE_FMT_S19),
        VariantDescriptor(variant_id="v2", path=project / "v2.s19", file_type=WRITE_FMT_S19),
    ]
    fused = run_flow_over_variants(flow, FlowContext(project_dir=project), plan=variants)

    full_state = build_fused_report_state("fused-f2", fused, project)
    md_doc = compose_fused_flow_report(full_state, _FIXED_AT)
    assert "Checks:" in md_doc and "passed=1" in md_doc
    assert "CRC:" in md_doc and "0x00002000" in md_doc

    filtered_state = build_fused_report_state(
        "fused-f2", fused, project, included_variants={"v2"}
    )
    assert [s.variant_id for s in filtered_state.sections] == ["v2"]
    assert (filtered_state.n_ok, filtered_state.n_issues, filtered_state.n_error) == (0, 1, 0)

    html_doc = compose_fused_flow_report_html(filtered_state, _FIXED_AT)
    assert html_doc.startswith("<!DOCTYPE html>")
    assert "v2" in html_doc and "v1" not in html_doc

    written = write_fused_flow_report_outputs(
        filtered_state, project, report_format=REPORT_FMT_BOTH, now_fn=lambda: _FIXED_AT
    )
    assert [p.suffix for p in written] == [".md", ".html"]
    assert all(p.is_file() for p in written)


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.16 — Unified Reports Hub dual-format flow_run generation
# --------------------------------------------------------------------------- #

def test_r_flow_rptb_16_reports_hub_generates_dual_format_structured_flow_report(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.16/1: Reports Hub advertises supports_html=True for flow_run and writes MD+HTML."""
    project = _make_project(
        tmp_path,
        {
            "prg.s19": _S19_CLEAN,
            "check.json": _changeset_json(
                [{"type": "bytes", "address": "0x1000", "bytes": "01"}],
                kind="check",
            ),
        },
    )
    flow = Flow(
        name="hub-check-only",
        blocks=[SourceBlock("prg.s19"), CheckBlock("check.json")],
    )
    flow_res = run_flow(flow, FlowContext(project_dir=project))
    snap = ReportSessionSnapshot(
        project_dir=project,
        flow_run_result=flow_res,
        flow_run_name="hub-check-only",
    )

    catalog = {e.report_id: e for e in build_report_catalog(snap)}
    assert catalog["flow_run"].available is True
    assert catalog["flow_run"].supports_md is True
    assert catalog["flow_run"].supports_html is True

    dest = tmp_path / "hub_out"
    dest.mkdir()
    outcome = generate_selected_reports(
        snap,
        ["flow_run"],
        fmt="both",
        dest_input=str(dest),
        clock=lambda: _FIXED_AT,
    )
    assert outcome.refused is False
    item = outcome.items[0]
    assert item.ok is True and item.skipped is False
    assert [p.suffix for p in item.paths] == [".md", ".html"]
    assert "## Check verdicts" in item.paths[0].read_text(encoding="utf-8")
    assert "Check verdicts" in item.paths[1].read_text(encoding="utf-8")
