"""Tests for Wave 1 Inc 1.1: mac_compare_service & artifact_diff_report_service (MAC)."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

import pytest

from s19_app.tui.services.artifact_diff_report_service import (
    MAC_DIFF_REPORT_HTML_REGEX,
    MAC_DIFF_REPORT_MD_REGEX,
    generate_mac_diff_report,
    generate_mac_diff_report_html,
    list_mac_diff_reports,
)
from s19_app.tui.services.mac_compare_service import (
    MAC_STATUS_ADDED,
    MAC_STATUS_ALIAS_CHANGED,
    MAC_STATUS_MOVED,
    MAC_STATUS_ORDER,
    MAC_STATUS_PARSE_ERROR,
    MAC_STATUS_REMOVED,
    MAC_STATUS_UNCHANGED,
    compare_mac_files,
    format_signed_hex_offset,
)


def _fixed_clock() -> datetime:
    return datetime(2026, 12, 7, 14, 30, 0, tzinfo=timezone.utc)


def _write_mac(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# 1. Classification, signed offsets, aliases, duplicates, parse errors
# ---------------------------------------------------------------------------


def test_compare_mac_classifies_all_states_and_orders_by_triage_risk(tmp_path: Path) -> None:
    """R-MAC-CMP.1, R-MAC-CMP.2: Every MAC delta class is detected with exact offsets, aliases, and deterministic ordering."""
    mac_a = _write_mac(
        tmp_path / "build_a.mac",
        "# baseline\n"
        "UNCHANGED_TAG=0x80040000\n"
        "MOVED_UP=0x80040100\n"
        "MOVED_DOWN=0x80040200\n"
        "ALIAS_BASE=0x80040300\n"
        "ALIAS_PEER=0x80040300\n"
        "REMOVED_TAG=0x80040400\n"
        "BAD_A_LINE\n",
    )
    mac_b = _write_mac(
        tmp_path / "build_b.mac",
        "# candidate\n"
        "UNCHANGED_TAG=0x80040000\n"
        "MOVED_UP=0x80040140\n"
        "MOVED_DOWN=0x800401E0\n"
        "ALIAS_BASE=0x80040300\n"
        "ALIAS_PEER=0x80040304\n"
        "ADDED_TAG=0x80040500\n"
        "BAD_HEX=0xZZZZ\n",
    )

    res = compare_mac_files(mac_a, mac_b, base_dir=tmp_path)
    assert res.refused is False
    assert res.mac_a.label == "build_a.mac"
    assert res.mac_b.label == "build_b.mac"
    assert res.counts == {
        MAC_STATUS_PARSE_ERROR: 2,
        MAC_STATUS_MOVED: 3,  # MOVED_UP, MOVED_DOWN, ALIAS_PEER
        MAC_STATUS_ALIAS_CHANGED: 1,  # ALIAS_BASE lost its peer at 0x80040300
        MAC_STATUS_REMOVED: 1,
        MAC_STATUS_ADDED: 1,
        MAC_STATUS_UNCHANGED: 1,
    }

    # Ordering matches MAC_STATUS_ORDER strictly
    ranks = [MAC_STATUS_ORDER.index(r.status) for r in res.rows]
    assert ranks == sorted(ranks)

    by_name = {r.name: r for r in res.rows}
    assert by_name["MOVED_UP"].offset == 0x40
    assert format_signed_hex_offset(by_name["MOVED_UP"].offset) == "+0x40"
    assert by_name["MOVED_DOWN"].offset == -0x20
    assert format_signed_hex_offset(by_name["MOVED_DOWN"].offset) == "-0x20"
    assert by_name["UNCHANGED_TAG"].offset == 0
    assert format_signed_hex_offset(0) == "0"
    assert by_name["ALIAS_BASE"].status == MAC_STATUS_ALIAS_CHANGED
    assert by_name["ALIAS_BASE"].aliases_a == ("ALIAS_PEER",)
    assert by_name["ALIAS_BASE"].aliases_b == ()
    assert by_name["REMOVED_TAG"].addr_a == 0x80040400 and by_name["REMOVED_TAG"].addr_b is None
    assert by_name["ADDED_TAG"].addr_a is None and by_name["ADDED_TAG"].addr_b == 0x80040500
    assert len(res.diags_a) == 1
    assert len(res.diags_b) == 1


def test_compare_mac_flags_duplicate_names_within_single_file(tmp_path: Path) -> None:
    """R-MAC-CMP.3: Duplicate tag names inside one MAC file are surfaced in diagnostics instead of silent overwrite."""
    mac_a = _write_mac(tmp_path / "a.mac", "DUP_TAG=0x100\nDUP_TAG=0x120\n")
    mac_b = _write_mac(tmp_path / "b.mac", "DUP_TAG=0x120\n")

    res = compare_mac_files(mac_a, mac_b, base_dir=tmp_path)
    assert res.refused is False
    assert res.mac_a.duplicate_names == ("DUP_TAG",)
    assert any("DUP_TAG" in msg for msg in res.diagnostics)


def test_compare_mac_cross_checks_a2l_and_memory_ranges(tmp_path: Path) -> None:
    """R-MAC-CMP.4: Optional A2L tags and firmware image ranges annotate each diff row via binary search."""
    mac_a = _write_mac(
        tmp_path / "a.mac",
        "FUEL_GAIN=0x80040000\nSTATIC_MISMATCH=0x80040020\nORPHAN_TAG=0x90000000\n",
    )
    mac_b = _write_mac(
        tmp_path / "b.mac",
        "FUEL_GAIN=0x80040010\nSTATIC_MISMATCH=0x80040020\nADDED_MISMATCH=0x80040030\nORPHAN_TAG=0x90000000\n",
    )

    a2l_tags = [
        {"name": "FUEL_GAIN", "address": 0x80040008},
        {"name": "STATIC_MISMATCH", "address": 0x80040028},
        {"name": "ADDED_MISMATCH", "address": 0x80040038},
    ]
    image_ranges = [(0x80040000, 0x80041000)]

    res = compare_mac_files(
        mac_a,
        mac_b,
        base_dir=tmp_path,
        a2l_tags=a2l_tags,
        image_ranges=image_ranges,
    )
    assert res.a2l_checked is True
    assert res.mem_checked is True

    by_name = {r.name: r for r in res.rows}
    fg = by_name["FUEL_GAIN"]
    assert fg.in_a2l is True
    assert fg.a2l_addr == 0x80040008
    assert fg.in_mem_a is True and fg.in_mem_b is True
    assert "A2L expects 0x80040008" in fg.note
    # F-E5-04: UNCHANGED and ADDED rows also report A2L address mismatches
    assert "A2L expects 0x80040028" in by_name["STATIC_MISMATCH"].note
    assert "A2L expects 0x80040038" in by_name["ADDED_MISMATCH"].note

    orphan = by_name["ORPHAN_TAG"]
    assert orphan.in_a2l is False
    assert orphan.in_mem_a is False and orphan.in_mem_b is False


# ---------------------------------------------------------------------------
# 2. Refusal isolation boundaries (missing, same-file, parser exception)
# ---------------------------------------------------------------------------


def test_compare_mac_refuses_missing_and_same_file_and_parser_error(tmp_path: Path) -> None:
    """R-MAC-CMP.5: Unresolved paths, identical files, and parser exceptions produce refused results, never raises."""
    mac_a = _write_mac(tmp_path / "same.mac", "TAG_A=0x10\n")

    # Missing file
    r_missing = compare_mac_files(mac_a, tmp_path / "nope.mac", base_dir=tmp_path)
    assert r_missing.refused is True
    assert any("MAC B" in d for d in r_missing.diagnostics)

    # Same file (stale clipboard paste protection)
    r_same = compare_mac_files(mac_a, mac_a, base_dir=tmp_path)
    assert r_same.refused is True
    assert any("same file" in d.lower() for d in r_same.diagnostics)

    # F-E5-02: Embedded NUL byte and directory path refuse cleanly without raising ValueError
    r_nul = compare_mac_files("bad\x00.mac", mac_a, base_dir=tmp_path)
    assert r_nul.refused is True and any("NUL" in d for d in r_nul.diagnostics)
    r_dir = compare_mac_files(tmp_path, mac_a, base_dir=tmp_path)
    assert r_dir.refused is True and any("regular file" in d for d in r_dir.diagnostics)

    # Parser exception isolation
    mac_b = _write_mac(tmp_path / "other.mac", "TAG_B=0x20\n")

    def boom(_path: Path) -> Dict[str, Any]:
        raise RuntimeError("corrupt stream")

    r_err = compare_mac_files(mac_a, mac_b, base_dir=tmp_path, parser=boom)
    assert r_err.refused is True
    assert any("RuntimeError: corrupt stream" in d for d in r_err.diagnostics)


# ---------------------------------------------------------------------------
# 3. Markdown + Self-Contained HTML Reports (completeness, destination, C-17)
# ---------------------------------------------------------------------------


def test_mac_diff_reports_complete_and_no_overwrite_and_listing_order(tmp_path: Path) -> None:
    """R-MAC-CMP.6: Reports write all 220 rows without truncation, obey -NN collision counters, and list newest-first."""
    lines_a = [f"TAG_{i:04d}=0x{0x80000000 + i * 4:08X}" for i in range(220)]
    lines_b = [f"TAG_{i:04d}=0x{0x80000000 + i * 4 + (4 if i < 20 else 0):08X}" for i in range(220)]
    mac_a = _write_mac(tmp_path / "a.mac", "\n".join(lines_a) + "\n")
    mac_b = _write_mac(tmp_path / "b.mac", "\n".join(lines_b) + "\n")

    res = compare_mac_files(mac_a, mac_b, base_dir=tmp_path)
    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()

    out_md_1 = generate_mac_diff_report(res, project_dir=proj_dir, clock=_fixed_clock)
    out_md_2 = generate_mac_diff_report(res, project_dir=proj_dir, clock=_fixed_clock)
    out_html = generate_mac_diff_report_html(res, project_dir=proj_dir, clock=_fixed_clock)

    assert out_md_1.refused is False and out_md_1.path is not None
    assert out_md_2.refused is False and out_md_2.path is not None
    assert out_html.refused is False and out_html.path is not None

    assert MAC_DIFF_REPORT_MD_REGEX.match(out_md_1.path.name)
    assert out_md_2.path.name.endswith("-01-mac-diff-report.md")
    assert MAC_DIFF_REPORT_HTML_REGEX.match(out_html.path.name)

    # Newest-first listing puts -01 ahead of un-suffixed base for same second
    listed = list_mac_diff_reports(proj_dir / "reports")
    assert listed == [out_md_2.path, out_md_1.path]

    md_text = out_md_1.path.read_text(encoding="utf-8")
    html_text = out_html.path.read_text(encoding="utf-8")
    assert "TAG\\_0000" in md_text and "TAG\\_0219" in md_text
    assert "TAG_0000" in html_text and "TAG_0219" in html_text
    assert "TRUNCATED" not in md_text
    assert "<script" not in html_text.lower()
    assert "http://" not in html_text and "https://" not in html_text


def test_mac_diff_reports_refuse_invalid_dest_and_refused_compare(tmp_path: Path) -> None:
    """R-MAC-CMP.7: No-project reports require an existing destination directory; refused comparisons write nothing."""
    mac_a = _write_mac(tmp_path / "a.mac", "X=0x10\n")
    mac_b = _write_mac(tmp_path / "b.mac", "X=0x20\n")
    res = compare_mac_files(mac_a, mac_b, base_dir=tmp_path)

    # Empty dest without project -> refused
    r_empty = generate_mac_diff_report(res, project_dir=None, dest_input="")
    assert r_empty.refused is True and r_empty.path is None

    # Non-existent dest without project -> refused
    r_missing = generate_mac_diff_report_html(
        res, project_dir=None, dest_input=str(tmp_path / "no_such_dir")
    )
    assert r_missing.refused is True and r_missing.path is None

    # F-E5-02: NUL byte and regular-file destination refuse cleanly without raising
    assert generate_mac_diff_report(res, project_dir=None, dest_input="bad\x00dir").refused is True
    assert generate_mac_diff_report_html(res, project_dir=None, dest_input=str(mac_a)).refused is True

    # Valid explicit dest without project -> succeeds
    explicit = tmp_path / "exports"
    explicit.mkdir()
    r_ok = generate_mac_diff_report(res, project_dir=None, dest_input=str(explicit), clock=_fixed_clock)
    assert r_ok.refused is False and r_ok.path is not None and r_ok.path.parent == explicit

    # Refused comparison -> refused report
    refused_cmp = compare_mac_files(mac_a, mac_a, base_dir=tmp_path)
    assert generate_mac_diff_report(refused_cmp, project_dir=tmp_path).refused is True
    assert generate_mac_diff_report_html(refused_cmp, project_dir=tmp_path).refused is True


def test_mac_diff_reports_escape_hostile_markdown_and_html_payloads(tmp_path: Path) -> None:
    """R-MAC-CMP.8: Hostile parse-error lines cannot inject HTML scripts, break Markdown tables, or close diff fences."""
    hostile_line = '<script>alert("xss")</script>|[link](http://evil.example)```\u202e\u200b=0x10'
    mac_a = _write_mac(tmp_path / "a.mac", "OK_TAG=0x10\n")
    mac_b = _write_mac(tmp_path / "b.mac", f"OK_TAG=0x10\n{hostile_line}\n")

    res = compare_mac_files(mac_a, mac_b, base_dir=tmp_path)
    out_md = generate_mac_diff_report(res, project_dir=tmp_path, clock=_fixed_clock)
    out_html = generate_mac_diff_report_html(res, project_dir=tmp_path, clock=_fixed_clock)

    assert out_md.path is not None and out_html.path is not None
    html_text = out_html.path.read_text(encoding="utf-8")
    assert "\u202e" not in html_text and "\u200b" not in html_text
    md_text = out_md.path.read_text(encoding="utf-8")
    html_text = out_html.path.read_text(encoding="utf-8")

    # HTML has zero raw <script> tags and escaped entities instead
    assert "<script>" not in html_text
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_text
    # Markdown table cell escaped pipe, brackets, and URL; fenced diff neutralized triple backticks
    assert "http:\\/\\/evil\\.example" in md_text
    assert "\\|\\[link\\]" in md_text
    assert "```=" not in md_text


def test_r_rpt_theme_20_mac_html_calm_dark_filter_details_and_safety(tmp_path: Path) -> None:
    """R-RPT-THEME.20: MAC HTML renders Calm Dark + print CSS, KPIs, SVG bar, CSS filter, fail-closed status, details."""
    from dataclasses import replace as dc_replace
    from s19_app.tui.services import artifact_diff_report_service as adrs
    from s19_app.tui.services.mac_compare_service import MacCompareResult, MacDiffRow, MacFileRef
    from s19_app.version import __version__

    mac_a = _write_mac(
        tmp_path / "m_a.mac",
        "KEEP_TAG=0x1000\nMOVE_TAG=0x2000\nREM_TAG=0x3000\n",
    )
    mac_b = _write_mac(
        tmp_path / "m_b.mac",
        "KEEP_TAG=0x1000\nMOVE_TAG=0x2010\nADD_TAG=0x4000\nBAD_LINE_NO_ADDR\n",
    )
    res = compare_mac_files(mac_a, mac_b, base_dir=tmp_path)
    out = generate_mac_diff_report_html(res, project_dir=tmp_path, clock=_fixed_clock)
    assert not out.refused and out.path is not None
    html_text = out.path.read_text(encoding="utf-8")

    assert "#0a0e1b" in html_text
    assert "@media print" in html_text
    assert "#ffffff" in html_text and "#0f172a" in html_text
    assert "#98a9c8" not in html_text.lower()
    assert '<header class="report-header">' in html_text
    assert '<nav class="toc"' in html_text
    assert 'class="prov-grid"' in html_text
    assert html_text.count('class="kpi-card ') == 4
    assert '<svg role="img"' in html_text
    assert "svg-shift" in html_text
    assert 'class="pill pill-shift"' in html_text
    assert 'class="filter-group"' in html_text
    for lbl in ("All", "Changed", "Parse Error", "Moved", "Alias Changed", "Removed", "Added", "Unchanged"):
        assert lbl in html_text
    assert 'id="flt-mac-rows-all" checked>' in html_text
    assert '<tr data-status="moved">' in html_text
    assert '<tr data-status="unchanged">' in html_text
    assert '<details class="item-card ' in html_text
    assert 'class="byte-del"' in html_text and 'class="byte-add"' in html_text
    # Valid HTML5 nesting: never emit <div> inside <pre>
    assert "<pre><div" not in html_text
    assert f"Tool version: {__version__}" in html_text
    assert "<script" not in html_text.lower()
    assert "http://" not in html_text.lower() and "https://" not in html_text.lower()

    # Unknown/hostile MAC status fails closed to parse_error with filter counts recomputed from normalized rows
    hostile_row = MacDiffRow(
        name="SYM_<x>",
        status='bogus" onclick="alert(1)',
        addr_a=0x10,
        addr_b=0x20,
        line_a=0,
        line_b=1,
        raw_a="<b>old</b>",
        raw_b="<script>new</script>",
        note="note <y>",
    )
    hostile_cmp = dc_replace(
        res, rows=(hostile_row,), counts={"unchanged": 99}, diagnostics=("<img src=x onerror=1>",)
    )
    hostile_html = adrs._render_mac_html(hostile_cmp, _fixed_clock())
    assert "onclick" not in hostile_html.lower()
    assert "<img src=x" not in hostile_html.lower()
    assert "<script" not in hostile_html.lower()
    assert '<tr data-status="parse_error">' in hostile_html
    assert "All (1)" in hostile_html and "Parse Error (1)" in hostile_html and "Unchanged (0)" in hostile_html
    assert "- L0:" in hostile_html
    assert 'class="callout callout-warn"' in hostile_html

    # Empty MAC comparison omits the filter bar
    empty_meta = MacFileRef(label="empty.mac", path=None, total_records=0, valid_records=0, diagnostic_count=0)
    empty_cmp = MacCompareResult(
        mac_a=empty_meta,
        mac_b=empty_meta,
        rows=(),
        counts={},
        diagnostics=(),
        diags_a=(),
        diags_b=(),
        a2l_checked=False,
        mem_checked=False,
        refused=False,
    )
    empty_html = adrs._render_mac_html(empty_cmp, _fixed_clock())
    assert 'class="filter-group"' not in empty_html

