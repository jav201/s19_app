"""Batch E Increment 5 — A/B Diff stuck paths, mid-symbol A2L, rich Diff & Flow reports (R-BE.12, R-BE.13, R-BE.14)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from html.parser import HTMLParser
import json
from pathlib import Path

from textual.widgets import Button, Input, Select

from s19_app.compare import ComparisonResult, DiffRun, DiffStats, ImageRef, KIND_CHANGED, KIND_ONLY_A, KIND_ONLY_B
from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.app import S19TuiApp
from s19_app.tui.changes.model import (
    CHECK_FAIL,
    CHECK_PASS,
    ChangeDocument,
    ChangeEntry,
    CheckRunEntry,
)
from s19_app.tui.screens_directionb import AbDiffPanel
from s19_app.tui.services.diff_report_service import (
    generate_diff_report,
    generate_diff_report_html,
)
from s19_app.tui.services.flow_model import (
    BLOCK_CHECK,
    BLOCK_STATUS_OK,
    BlockResult,
    FlowCheckRecord,
)
from s19_app.tui.services.flow_report_service import (
    FlowReportState,
    compose_flow_report,
    compose_flow_report_html,
)


def _s1(addr: int, data: bytes) -> str:
    body = bytes([len(data) + 3, (addr >> 8) & 0xFF, addr & 0xFF]) + data
    ck = (~sum(body)) & 0xFF
    return f"S1{body.hex().upper()}{ck:02X}"


def _write_s19(path: Path, addr: int, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "\n".join(["S0030000FC", _s1(addr, data), "S9030000FC"]) + "\n",
        encoding="ascii",
    )
    return path


def _write_a2l(path: Path) -> Path:
    path.write_text(
        """ASAP2_VERSION 1 71
/begin PROJECT Demo ""
  /begin MODULE M ""
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_RPM "Engine idle scale"
      LINEAR "%6.2" "rpm"
      COEFFS_LINEAR 0.5 10.0
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_DEG "Spark timing scale"
      LINEAR "%5.1" "deg"
      COEFFS_LINEAR 0.1 0.0
    /end COMPU_METHOD
    /begin CHARACTERISTIC P_GAIN "Idle gain"
      VALUE 0x8000 RL_U16 0 CM_RPM 0 1000
    /end CHARACTERISTIC
    /begin CHARACTERISTIC P_ARRAY "Spark offsets"
      VAL_BLK 0x8020 RL_U16 0 CM_DEG 0 100
      NUMBER 3
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
""",
        encoding="utf-8",
    )
    return path


class _StrictHtmlNestingChecker(HTMLParser):
    VOID = frozenset({"meta", "br", "hr", "img", "input", "link"})

    def __init__(self) -> None:
        super().__init__()
        self.stack: list[str] = []
        self.errors: list[str] = []
        self.in_li_texts: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag == "table" and "ul" in self.stack:
            self.errors.append("<table> opened inside <ul>")
        if tag == "script":
            self.errors.append("<script> forbidden")
        if tag not in self.VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if tag in self.VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"Mismatched </{tag}> with stack {self.stack!r}")
            return
        self.stack.pop()

    def handle_data(self, data: str) -> None:
        if self.stack and self.stack[-1] == "li":
            self.in_li_texts.append(data)


def test_r_be_12_ab_diff_no_stuck_paths_and_refusal_invalidation(tmp_path: Path) -> None:
    """R-BE.12/1: Typing external paths auto-selects _EXTERNAL_OPTION and invalidates stale comparisons; screen switches preserve external selection; consecutive compares compare the new pair (not stuck on previous); refused compares clear has_comparison so Report writes 0 files."""

    async def _run() -> None:
        base_dir = tmp_path / "base"
        base_dir.mkdir()
        p1a = _write_s19(tmp_path / "p1a.s19", 0x8000, bytes([0x10, 0x00, 0x00, 0x00, 0x00, 0x00]))
        p1b = _write_s19(tmp_path / "p1b.s19", 0x8000, bytes([0x20, 0x00, 0x00, 0x00, 0x00, 0x00]))
        p2a = _write_s19(tmp_path / "p2a.s19", 0x8000, bytes([0x00, 0x00, 0x00, 0x00, 0x33, 0x00]))
        p2b = _write_s19(tmp_path / "p2b.s19", 0x8000, bytes([0x00, 0x00, 0x00, 0x00, 0x44, 0x00]))
        out_dir = tmp_path / "out_reports"
        out_dir.mkdir()

        app = S19TuiApp(base_dir=base_dir)
        async with app.run_test(size=(140, 44)) as pilot:
            app.action_show_screen("diff")
            await pilot.pause()

            panel = app.query_one("#ab_diff_panel", AbDiffPanel)
            # Simulate active project with 2 variants -> initial empty inputs select v1
            panel.set_variants([("v1", "v1"), ("v2", "v2")])
            await pilot.pause()
            sel_a = panel.query_one("#diff_select_a", Select)
            sel_b = panel.query_one("#diff_select_b", Select)
            inp_a = panel.query_one("#diff_path_a", Input)
            inp_b = panel.query_one("#diff_path_b", Input)
            assert sel_a.value == "v1" and sel_b.value == "v1"

            # 1. Type pair 1 without manually changing selects -> auto-switches to external
            inp_a.value = str(p1a)
            inp_b.value = str(p1b)
            await pilot.pause()
            assert sel_a.value == AbDiffPanel._EXTERNAL_OPTION
            assert sel_b.value == AbDiffPanel._EXTERNAL_OPTION

            # Compare pair 1 -> diff at 0x8000
            panel.query_one("#diff_compare_button", Button).press()
            await pilot.pause()
            await pilot.pause()
            assert panel.has_comparison() is True
            assert app._diff_last_result is not None
            assert app._diff_last_result.runs[0].start == 0x8000

            # 2. Screen switch / set_variants refresh preserves external selection AND comparison
            panel.set_variants([("v1", "v1"), ("v2", "v2")])
            await pilot.pause()
            assert sel_a.value == AbDiffPanel._EXTERNAL_OPTION
            assert sel_b.value == AbDiffPanel._EXTERNAL_OPTION
            assert panel.has_comparison() is True
            assert app._diff_last_result is not None

            # 3. Type pair 2 -> immediately invalidates stale pair 1 comparison
            inp_a.value = str(p2a)
            inp_b.value = str(p2b)
            await pilot.pause()
            assert panel.has_comparison() is False
            assert app._diff_last_result is None

            # Compare pair 2 -> diff at 0x8004 (NOT stuck on pair 1's 0x8000!)
            panel.query_one("#diff_compare_button", Button).press()
            await pilot.pause()
            await pilot.pause()
            assert panel.has_comparison() is True
            assert app._diff_last_result is not None
            assert app._diff_last_result.runs[0].start == 0x8004

            # 4. Re-compare WITHOUT editing inputs after removing p2b on disk ->
            #    _apply_compare_request entry invalidation clears stale result ->
            #    Report refuses and writes 0 files!
            p2b.unlink()
            panel.query_one("#diff_compare_button", Button).press()
            await pilot.pause()
            await pilot.pause()
            assert panel.has_comparison() is False
            assert app._diff_last_result is None

            panel.query_one("#diff_report_dest", Input).value = str(out_dir)
            panel.query_one("#diff_report_button", Button).press()
            await pilot.pause()
            assert list(out_dir.iterdir()) == []

            # 5. Identical-file refused compare also clears state -> Report writes 0 files
            inp_b.value = str(p2a)
            await pilot.pause()
            panel.query_one("#diff_compare_button", Button).press()
            await pilot.pause()
            await pilot.pause()
            assert panel.has_comparison() is False
            assert app._diff_last_result is None
            panel.query_one("#diff_report_button", Button).press()
            await pilot.pause()
            assert list(out_dir.iterdir()) == []

    asyncio.run(_run())


def test_r_be_13_mid_symbol_a2l_and_multibase_diff_reports(tmp_path: Path) -> None:
    """R-BE.13/1: Mid-symbol diffs annotate full [addr, addr+len) A2L symbols when a2l_data is supplied, emit rich A2L & 4-base Before/After breakdown in both MD and HTML (decoding full symbol span for mid-byte edits), preserve byte-identical output when a2l_data is None, and wire a2l_data through TUI Report."""
    a2l_path = _write_a2l(tmp_path / "cal.a2l")
    a2l_data = parse_a2l_file(a2l_path)

    # P_GAIN at 0x8000..0x8001: A=0x0064 (100 -> 60.00 rpm), B=0x0164 (356 -> 188.00 rpm) -> ONLY 0x8001 changed!
    # P_ARRAY at 0x8020..0x8025: A=[10, 20, 30], B=[10, 40, 30] -> ONLY 0x8022 changed!
    mem_a = {
        0x8000: 0x64,
        0x8001: 0x00,
        0x8020: 10,
        0x8021: 0,
        0x8022: 20,
        0x8023: 0,
        0x8024: 30,
        0x8025: 0,
    }
    mem_b = dict(mem_a)
    mem_b[0x8001] = 0x01
    mem_b[0x8022] = 40

    runs = [
        DiffRun(start=0x8001, end=0x8002, kind=KIND_CHANGED),
        DiffRun(start=0x8022, end=0x8023, kind=KIND_CHANGED),
    ]
    comp = ComparisonResult(
        image_a=ImageRef(label="imgA.s19", path=tmp_path / "imgA.s19", source_kind="external"),
        image_b=ImageRef(label="imgB.s19", path=tmp_path / "imgB.s19", source_kind="external"),
        runs=runs,
        stats=DiffStats(
            run_counts={KIND_CHANGED: 2, KIND_ONLY_A: 0, KIND_ONLY_B: 0},
            byte_counts={KIND_CHANGED: 2, KIND_ONLY_A: 0, KIND_ONLY_B: 0},
        ),
    )

    ts = datetime(2026, 12, 11, 20, 0, 0, tzinfo=timezone.utc)
    dir_rich = tmp_path / "rich"
    dir_plain = tmp_path / "plain"
    dir_rich.mkdir()
    dir_plain.mkdir()

    r_md = generate_diff_report(
        comp, mem_map_a=mem_a, mem_map_b=mem_b, dest_input=str(dir_rich),
        a2l_records=a2l_data["tags"], a2l_data=a2l_data, now_fn=lambda: ts,
    )
    r_html = generate_diff_report_html(
        comp, mem_map_a=mem_a, mem_map_b=mem_b, dest_input=str(dir_rich),
        a2l_records=a2l_data["tags"], a2l_data=a2l_data, now_fn=lambda: ts,
    )
    assert r_md.written and r_md.path is not None
    assert r_html.written and r_html.path is not None

    md_body = r_md.path.read_text(encoding="utf-8")
    html_body = r_html.path.read_text(encoding="utf-8")

    # Mid-symbol runs annotated specifically inside the ## Runs table (NOT '-')
    md_runs_sec = md_body[md_body.index("## Runs") : md_body.index("## A2L & multi-base run breakdown")]
    assert "| 0x00008001 | 0x00008002 | 1 | changed | P\\_GAIN |" in md_runs_sec
    assert "| 0x00008022 | 0x00008023 | 1 | changed | P\\_ARRAY |" in md_runs_sec
    html_runs_sec = html_body[html_body.index("<h2>Runs</h2>") : html_body.index("<h2>A2L &amp; multi-base run breakdown</h2>")]
    assert "P_GAIN" in html_runs_sec and "P_ARRAY" in html_runs_sec
    for body in (md_body, html_body):
        assert "A2L &amp; multi-base run breakdown" in body or "A2L & multi-base run breakdown" in body
        assert "Idle gain" in body
        assert "Spark offsets" in body
        assert "rpm" in body and "deg" in body
        assert "60" in body and "188" in body
        assert "TRUNCATED" not in body
        assert "window limited to" not in body

    # Without a2l_data -> legacy start-address-only behavior & no breakdown section
    r_plain = generate_diff_report(
        comp, mem_map_a=mem_a, mem_map_b=mem_b, dest_input=str(dir_plain),
        a2l_records=a2l_data["tags"], now_fn=lambda: ts,
    )
    assert r_plain.written and r_plain.path is not None
    plain_body = r_plain.path.read_text(encoding="utf-8")
    assert "A2L & multi-base run breakdown" not in plain_body
    assert "| 0x00008001 | 0x00008002 | 1 | changed | - |" in plain_body

    # TUI end-to-end Report wiring: app.current_a2l_data flows into diff report
    async def _run_tui_report() -> None:
        base_dir = tmp_path / "tui_base"
        base_dir.mkdir()
        sa = _write_s19(tmp_path / "tui_a.s19", 0x8000, bytes([0x64, 0x00]))
        sb = _write_s19(tmp_path / "tui_b.s19", 0x8000, bytes([0x64, 0x01]))
        tui_out = tmp_path / "tui_out"
        tui_out.mkdir()
        app = S19TuiApp(base_dir=base_dir)
        async with app.run_test(size=(140, 44)) as pilot:
            app.current_a2l_data = a2l_data
            app.action_show_screen("diff")
            await pilot.pause()
            panel = app.query_one("#ab_diff_panel", AbDiffPanel)
            panel.query_one("#diff_path_a", Input).value = str(sa)
            panel.query_one("#diff_path_b", Input).value = str(sb)
            await pilot.pause()
            panel.query_one("#diff_compare_button", Button).press()
            await pilot.pause()
            await pilot.pause()
            panel.query_one("#diff_report_dest", Input).value = str(tui_out)
            panel.query_one("#diff_report_button", Button).press()
            for _ in range(40):
                await pilot.pause(0.05)
                if len(list(tui_out.glob("*-diff-report.*"))) >= 2:
                    break
        mds = list(tui_out.glob("*-diff-report.md"))
        htmls = list(tui_out.glob("*-diff-report.html"))
        assert len(mds) == 1 and len(htmls) == 1
        tui_md = mds[0].read_text(encoding="utf-8")
        tui_html = htmls[0].read_text(encoding="utf-8")
        assert "P\\_GAIN" in tui_md and "Idle gain" in tui_md and "188" in tui_md
        assert "P_GAIN" in tui_html and "Idle gain" in tui_html and "188" in tui_html

    asyncio.run(_run_tui_report())


def test_r_be_14_live_checks_addendum_valid_html_and_flow_enrichment(tmp_path: Path) -> None:
    """R-BE.14/1: Diff Report ## Checks preserves lines[:6], adds live A/B evaluation with A2L/4-base values, emits strictly well-formed HTML (</ul> closed before <table>, 0 literal backticks in <li>); Flow report enriches MD+HTML ## Check verdicts when a2l_data is set (0 backticks, 0 'variant' token) and keeps a2l_data=None unchanged."""
    a2l_path = _write_a2l(tmp_path / "cal2.a2l")
    a2l_data = parse_a2l_file(a2l_path)

    mem_a = {0x8000: 0x64, 0x8001: 0x00}  # 100 -> 60.00 rpm
    mem_b = {0x8000: 0xC8, 0x8001: 0x00}  # 200 -> 110.00 rpm
    comp = ComparisonResult(
        image_a=ImageRef(label="a.s19", path=tmp_path / "a.s19", source_kind="external"),
        image_b=ImageRef(label="b.s19", path=tmp_path / "b.s19", source_kind="external"),
        runs=[DiffRun(start=0x8000, end=0x8001, kind=KIND_CHANGED)],
        stats=DiffStats(
            run_counts={KIND_CHANGED: 1, KIND_ONLY_A: 0, KIND_ONLY_B: 0},
            byte_counts={KIND_CHANGED: 1, KIND_ONLY_A: 0, KIND_ONLY_B: 0},
        ),
    )
    check_spec = ChangeDocument(
        format="s19app-changeset",
        version="2.0",
        kind="check",
        encoding="utf-8",
        value_mode="text",
        entries=[
            # PASS on A (0x64 0x00), FAIL on B (0xC8 0x00)
            ChangeEntry("bytes", 0x8000, (0x64, 0x00), value=None, symbol="P_GAIN"),
            # Outside both images -> UNCHECKABLE on A and B
            ChangeEntry("bytes", 0x9990, (0xFF,), value=None),
        ],
    )
    ts = datetime(2026, 12, 11, 20, 5, 0, tzinfo=timezone.utc)
    out = tmp_path / "chk_diff"
    out.mkdir()

    r_md = generate_diff_report(
        comp, mem_map_a=mem_a, mem_map_b=mem_b, dest_input=str(out),
        a2l_records=a2l_data["tags"], a2l_data=a2l_data,
        check_spec=check_spec, check_spec_name="gate.chk.json", now_fn=lambda: ts,
    )
    r_html = generate_diff_report_html(
        comp, mem_map_a=mem_a, mem_map_b=mem_b, dest_input=str(out),
        a2l_records=a2l_data["tags"], a2l_data=a2l_data,
        check_spec=check_spec, check_spec_name="gate.chk.json", now_fn=lambda: ts,
    )
    assert r_md.written and r_md.path is not None
    assert r_html.written and r_html.path is not None

    md_text = r_md.path.read_text(encoding="utf-8")
    html_text = r_html.path.read_text(encoding="utf-8")

    # Preserves TC-B94-16 leading 6 lines AND adds live A/B evaluation
    chk_idx = md_text.index("## Checks")
    chk_lines = md_text[chk_idx:].splitlines()
    assert chk_lines[5] == "| # | Field | Address | Expected |", chk_lines[:7]
    assert "### Live A / B evaluation" in md_text
    assert "PASS" in md_text[chk_idx:] and "FAIL" in md_text[chk_idx:] and "UNCHECKABLE" in md_text[chk_idx:]
    assert "60" in md_text[chk_idx:] and "110" in md_text[chk_idx:]

    # Strict HTML nesting check: <ul> closed before <table>, 0 mismatched tags, 0 backticks in <li>
    checker = _StrictHtmlNestingChecker()
    checker.feed(html_text)
    assert checker.errors == [], checker.errors
    assert checker.stack == [], checker.stack
    assert all("`" not in t for t in checker.in_li_texts), checker.in_li_texts
    assert "Live A / B evaluation" in html_text
    assert "PASS" in html_text and "FAIL" in html_text and "UNCHECKABLE" in html_text

    # Flow report enrichment (MD + HTML) when a2l_data provided vs unchanged when None
    chk_rec = FlowCheckRecord(
        block_index=0,
        check_doc_ref="checks/gate.chk.json",
        gating="stop",
        a2l_ref="cal2.a2l",
        passed=1,
        failed=1,
        uncheckable=0,
        entries=(
            CheckRunEntry("bytes", 0x8000, 0x8002, (0x64, 0x00), (0x64, 0x00), CHECK_PASS, "a2l", "P_GAIN"),
            CheckRunEntry("bytes", 0x8000, 0x8002, (0x64, 0x00), (0xC8, 0x00), CHECK_FAIL, "a2l", "P_GAIN"),
        ),
    )
    blk = BlockResult(index=0, kind=BLOCK_CHECK, status=BLOCK_STATUS_OK, summary="1/2 pass")
    state_plain = FlowReportState(flow_name="AuditFlow", block_results=[blk], check_records=(chk_rec,))
    state_rich = FlowReportState(flow_name="AuditFlow", block_results=[blk], check_records=(chk_rec,), a2l_data=a2l_data)

    flow_md_plain = compose_flow_report(state_plain, ts)
    flow_md_rich = compose_flow_report(state_rich, ts)
    flow_html_plain = compose_flow_report_html(state_plain, ts)
    flow_html_rich = compose_flow_report_html(state_rich, ts)

    assert "Idle gain" not in flow_md_plain
    assert "Idle gain" in flow_md_rich and "60" in flow_md_rich and "110" in flow_md_rich and "rpm" in flow_md_rich
    assert "`" not in flow_md_rich  # test_flow_report_composer_f2 forbids code_inline backticks
    assert "variant" not in flow_md_rich.lower()  # test_flow_report_fusion forbids 'variant'

    assert "Idle gain" not in flow_html_plain
    assert "Idle gain" in flow_html_rich and "60" in flow_html_rich and "110" in flow_html_rich and "rpm" in flow_html_rich
