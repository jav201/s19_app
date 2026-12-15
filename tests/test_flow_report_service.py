"""FB-P1b (batch-60) flow-run report generation — composer tests (Inc-1).

Layer-A tests over the Textual-free ``flow_report_service`` composer.

The load-bearing test is the markup oracle (AMD-1/AMD-2): rather than asserting a
list of escaped characters — a moving target against a parser we do not own — the
composed report is **rendered through the real parser** (``MarkdownIt("gfm-like")``,
the grammar ``textual.widgets.Markdown`` builds) and the **token stream** is
asserted to carry no live structure. That assertion stays true even when the
escape set is wrong in a way nobody predicted, which is exactly how the Phase-2
review caught the original CommonMark-only escape set (bare URLs autolinked and
``~~x~~`` struck through in a ledger cell).
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import List

import pytest
from markdown_it import MarkdownIt

from s19_app.tui.services import flow_report_service as frs
from s19_app.tui.services.flow_model import (
    BLOCK_STATUS_ERROR,
    BLOCK_STATUS_NOTICES,
    BLOCK_STATUS_OK,
    BlockResult,
    Finding,
)
from s19_app.tui.services.flow_report_service import (
    MAX_REPORT_CELL_CHARS,
    MAX_REPORT_FINDINGS_PER_BLOCK,
    SECTION_HEADINGS,
    STATUS_CLEAN,
    STATUS_FAILED,
    STATUS_ISSUES,
    FlowReportState,
    _md_safe,
    compose_flow_report,
)

_AT = datetime(2026, 7, 24, 22, 40, 0, tzinfo=timezone.utc)

#: Live-structure token types — the markup oracle's reject set (AMD-2).
_LIVE_TOKENS = {"link_open", "s_open", "code_inline", "heading_open", "html_inline",
                "html_block", "image"}


def _render_tokens(markdown: str) -> List[str]:
    """Flatten the real parser's token stream (inline children included)."""
    md = MarkdownIt("gfm-like")
    types: List[str] = []
    for token in md.parse(markdown):
        types.append(token.type)
        for child in token.children or []:
            types.append(child.type)
    return types


def _live_structures(markdown: str) -> set:
    """Live markdown structures in ``markdown``, EXCLUDING headings.

    Headings are handled separately by :func:`_heading_count`: the report has its
    own ``#``/``##`` lines, so their mere presence proves nothing — an INJECTED
    heading is detected as a heading COUNT above the benign baseline. Discarding
    the token type outright (the first version of this helper) made the
    ``# INJECTED heading`` payload assert nothing at all.
    """
    return (set(_render_tokens(markdown)) & _LIVE_TOKENS) - {"heading_open"}


def _heading_count(markdown: str) -> int:
    """How many headings the parser sees — the injected-heading discriminator."""
    return _render_tokens(markdown).count("heading_open")


def _state(**kwargs) -> FlowReportState:
    base = dict(
        flow_name="nightly-release",
        block_results=[
            BlockResult(0, "source", BLOCK_STATUS_OK, "loaded prg.s19"),
            BlockResult(1, "write-out", BLOCK_STATUS_OK, "wrote prg_patched.s19"),
        ],
        image_ranges=[(0x8000, 0x8FFF)],
    )
    base.update(kwargs)
    return FlowReportState(**base)


# --------------------------------------------------------------------------- #
# TC-001u — structure, determinism, one row per block
# --------------------------------------------------------------------------- #

def test_tc001u_sections_present_in_order() -> None:
    """All five sections present, in the declared order. Driven with a finding so
    the conditional Findings section is materialised (its omission when empty is
    pinned separately by test_tc001u_findings_section_omitted_when_none)."""
    state = _state(block_results=[
        BlockResult(0, "source", BLOCK_STATUS_NOTICES, "loaded prg.s19",
                    findings=[Finding("warning", "unresolved region")]),
    ])
    report = compose_flow_report(state, _AT)
    positions = [report.find(h) for h in SECTION_HEADINGS]
    assert all(p >= 0 for p in positions), positions       # every section present
    assert positions == sorted(positions)                  # in the declared order
    assert report.startswith("# Flow report")              # header first


def test_tc001u_one_ledger_row_per_block_derived() -> None:
    """The row count is DERIVED from block_results — a fixed template fails this."""
    blocks = [BlockResult(i, f"k{i}", BLOCK_STATUS_OK, f"s{i}") for i in range(5)]
    report = compose_flow_report(_state(block_results=blocks), _AT)
    body_rows = [ln for ln in report.splitlines()
                 if ln.startswith("| ") and not ln.startswith("| # ")
                 and not ln.startswith("|---")]
    assert len(body_rows) == 5
    for i in range(5):
        assert f"K{i}" in report


def test_tc001u_composition_is_deterministic() -> None:
    """HLR-001 says deterministic — same state + same instant ⇒ byte-identical.

    Traces: R-FLOW-RPT.15.
    """
    assert compose_flow_report(_state(), _AT) == compose_flow_report(_state(), _AT)


def test_tc001u_findings_section_omitted_when_none() -> None:
    report = compose_flow_report(_state(), _AT)
    assert "## Findings" not in report


# --------------------------------------------------------------------------- #
# TC-013a/b — status oracle keyed on the EXPLICIT aborted flag (AMD-4)
# --------------------------------------------------------------------------- #

def test_tc013a_record_error_shaped_abort_is_failed() -> None:
    """All 9 abort sites yield FAILED — including the 8 `_record_error` shapes
    whose summaries are NOT the literal "error" (the proxy the review killed)."""
    for summary in ("source unresolved", "no source", "change doc unresolved",
                    "no image", "write failed", "config unresolved",
                    "config malformed", "unknown block", "error"):
        state = _state(
            block_results=[BlockResult(0, "source", BLOCK_STATUS_ERROR, summary)],
            aborted=True,
        )
        assert f"**Status:** {STATUS_FAILED}" in compose_flow_report(state, _AT), summary


def test_tc013b_non_aborting_error_is_issues_not_failed() -> None:
    """NEGATIVE CONTROL: a CHECK own-op error is `error` but does NOT abort —
    it must read COMPLETED WITH ISSUES, proving the rule is not "any error".

    # TC-013b
    """
    state = _state(
        block_results=[BlockResult(0, "check", BLOCK_STATUS_ERROR,
                                   "check operation invalid")],
        aborted=False,
    )
    report = compose_flow_report(state, _AT)
    assert f"**Status:** {STATUS_ISSUES}" in report
    assert STATUS_FAILED not in report


def test_tc013_clean_and_issues_labels() -> None:
    assert f"**Status:** {STATUS_CLEAN}" in compose_flow_report(_state(), _AT)
    noticed = _state(block_results=[BlockResult(0, "source", BLOCK_STATUS_NOTICES, "x")])
    assert f"**Status:** {STATUS_ISSUES}" in compose_flow_report(noticed, _AT)
    found = _state(block_results=[
        BlockResult(0, "source", BLOCK_STATUS_OK, "x", findings=[Finding("warning", "w")])
    ])
    assert f"**Status:** {STATUS_ISSUES}" in compose_flow_report(found, _AT)


# --------------------------------------------------------------------------- #
# TC-004 — the MARKUP ORACLE: no live structure under the real parser (AMD-1/2)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("payload", [
    "http://evil.example/x",            # linkify: scheme
    "https://evil.example/x",
    "//evil.example/x",                 # linkify: protocol-relative
    # linkify: FUZZY — no scheme, no slash. The final-gate F1 gap: the first
    # battery had 11 payloads and not one of them exercised this branch, so the
    # oracle was correct while the INPUT SET was blind (C-31 on ourselves).
    "www.evil.com",
    "evil.com",
    "ops@evil.example",                 # fuzzy email → mailto:
    "банк.рф",                          # IDN fuzzy link
    "a.b.c@d.co.uk",
    "~~approved~~ rejected.json",       # strikethrough = deception in an audit record
    "calib`code`.json",                 # code span
    "# INJECTED heading",               # heading
    "[link](http://evil.example)",      # inline link
    "![img](http://evil.example/i.png)",  # image
    "<script>alert(1)</script>",        # raw HTML (html=True in gfm-like)
    "a | b | c",                        # table-structure break
    "*em* _em_ **strong**",             # emphasis
])
def test_tc004_hostile_payload_injects_no_live_structure(payload: str) -> None:
    """Per-branch battery (C-31): each payload targets ONE grammar feature, so a
    regression dropping any single escape goes RED (the batch-53 M-1 lesson)."""
    def _compose(text: str) -> str:
        return compose_flow_report(_state(
            flow_name=text,
            block_results=[
                BlockResult(0, "patch", BLOCK_STATUS_NOTICES, f"applied {text}",
                            findings=[Finding("warning", f"unresolved in {text}")]),
            ],
            written_paths=[Path(text)],
        ), _AT)

    report = _compose(payload)
    assert _live_structures(report) == set(), payload
    # An injected heading is a heading COUNT above the benign baseline — the
    # report's own headings are constant, so this is falsifiable (F4).
    assert _heading_count(report) == _heading_count(_compose("benign.txt")), payload


def test_tc004_ledger_row_column_count_preserved_under_hostile_summary() -> None:
    """A pipe-bearing summary must not break the row into extra cells."""
    md = MarkdownIt("gfm-like")
    benign = compose_flow_report(_state(), _AT)
    hostile = compose_flow_report(
        _state(block_results=[
            BlockResult(0, "patch", BLOCK_STATUS_OK, "a | b | c | d | e"),
            BlockResult(1, "write-out", BLOCK_STATUS_OK, "ok"),
        ]), _AT)
    assert sum(t.type == "td_open" for t in md.parse(hostile)) == \
           sum(t.type == "td_open" for t in md.parse(benign))


def test_tc006_benign_text_stays_readable() -> None:
    """NEGATIVE CONTROL — `_md_safe` must not blanket-mangle ordinary text: the
    escapes render INVISIBLY, so the reader sees the original string."""
    md = MarkdownIt("gfm-like")
    state = _state(block_results=[
        BlockResult(0, "source", BLOCK_STATUS_OK, "loaded out/prg_patched.s19 (2 ranges)")
    ])
    rendered = md.render(compose_flow_report(state, _AT))
    assert "loaded out/prg_patched.s19 (2 ranges)" in rendered
    assert "\\" not in rendered  # no stray backslash reaches the reader


# --------------------------------------------------------------------------- #
# TC-014 — written paths are NOT backtick-wrapped (AMD-5 code-span context)
# --------------------------------------------------------------------------- #

def test_tc014_backtick_bearing_written_path_is_inert_and_clean() -> None:
    state = _state(written_paths=[Path("a`b`c.s19")])
    report = compose_flow_report(state, _AT)
    assert "code_inline" not in _render_tokens(report)   # no span opened at all
    assert _live_structures(report) == set()


def test_tc014_benign_written_path_round_trips_character_identical() -> None:
    """The fidelity half: a normal path renders with no stray backslash."""
    md = MarkdownIt("gfm-like")
    state = _state(written_paths=[Path("out/prg_patched.s19")],
                   project_dir=None)
    rendered = md.render(compose_flow_report(state, _AT))
    assert "prg_patched.s19" in rendered
    assert "\\" not in rendered


# --------------------------------------------------------------------------- #
# TC-015 — size policy boundary PAIR (AMD-7)
# --------------------------------------------------------------------------- #

def test_tc015_cell_truncation_boundary_pair() -> None:
    exact = "x" * MAX_REPORT_CELL_CHARS
    over = "x" * (MAX_REPORT_CELL_CHARS + 1)
    assert "truncated" not in _md_safe(exact)      # exactly at cap: untouched
    assert "truncated" in _md_safe(over)           # one over: marked


def test_tc015_findings_cap_suppresses_with_a_visible_note() -> None:
    many = [Finding("warning", f"err {i}") for i in range(MAX_REPORT_FINDINGS_PER_BLOCK + 5)]
    state = _state(block_results=[
        BlockResult(0, "source", BLOCK_STATUS_NOTICES, "loaded", findings=many)
    ])
    report = compose_flow_report(state, _AT)
    assert "5 more findings omitted" in report


def test_tc015_budget_actually_fires_and_reports_the_truncation() -> None:
    """The OTHER half of AMD-7's boundary pair (final-gate M-1): the cell cap had
    a pair, the WHOLE-DOCUMENT budget had none — deleting the `budget.fits()`
    guard left every test green because the largest fixture sat ~2.8x under the
    limit. This forces the budget to fire and pins the truncation notice."""
    blocks = [
        BlockResult(i, "source", BLOCK_STATUS_NOTICES, "x" * 200,
                    findings=[Finding("warning", "y" * 200) for _ in range(50)])
        for i in range(64)
    ]
    tiny = 2_000  # smaller than the ledger alone → later sections must drop
    original = frs.FLOW_REPORT_MAX_TOTAL_BYTES
    try:
        frs.FLOW_REPORT_MAX_TOTAL_BYTES = tiny
        report = compose_flow_report(_state(block_results=blocks), _AT)
    finally:
        frs.FLOW_REPORT_MAX_TOTAL_BYTES = original

    assert "**Truncated:**" in report            # the notice is emitted
    assert "omitted section(s)" in report        # and names what was dropped
    # Still a well-formed document: header and footer survive.
    assert report.startswith("# Flow report")
    assert report.rstrip().endswith("*Generated by the s19_app Flow Builder (FB-P1b).*")


def test_tc015_large_run_stays_within_the_viewer_cap() -> None:
    """A 64-block run with many findings must stay under the budget — otherwise
    the report is refused by the very viewer US-002 promises."""
    blocks = [
        BlockResult(i, "source", BLOCK_STATUS_NOTICES, "x" * 200,
                    findings=[Finding("warning", "y" * 200) for _ in range(50)])
        for i in range(64)
    ]
    report = compose_flow_report(_state(block_results=blocks), _AT)
    assert len(report.encode("utf-8")) <= frs.FLOW_REPORT_MAX_TOTAL_BYTES


# --------------------------------------------------------------------------- #
# TC-016 — no absolute host path leaks into a shareable record (AMD-8)
# --------------------------------------------------------------------------- #

def test_tc016_written_paths_render_relative_not_absolute(tmp_path: Path) -> None:
    project = tmp_path / ".s19tool" / "workarea" / "proj"
    project.mkdir(parents=True)
    written = project / "out" / "prg_patched.s19"
    written.parent.mkdir(parents=True)
    written.write_text("x", encoding="utf-8")

    report = compose_flow_report(
        _state(written_paths=[written], project_dir=project), _AT)
    # Assert on the RENDERED text: the path is escaped in the source markdown
    # (out\/prg\_patched.s19) but renders as the readable relative path.
    rendered = MarkdownIt("gfm-like").render(report)
    assert "out/prg_patched.s19" in rendered
    # The leak assertions hold on the raw markdown too — nothing absolute is in it.
    assert "Users" not in report
    assert ":\\" not in report and str(tmp_path) not in report


def test_diagnostics_are_reported_so_a_failed_run_says_why() -> None:
    """final-gate M-4: every abort site records its REASON in `diagnostics`, not
    `findings`. Without rendering them a FAILED report says "source unresolved"
    and never says why — the opposite of the honest record this batch promises."""
    state = _state(
        block_results=[BlockResult(0, "source", BLOCK_STATUS_ERROR,
                                   "source unresolved",
                                   ["image_ref 'missing.s19' not found"])],
        aborted=True,
    )
    report = compose_flow_report(state, _AT)
    assert "## Findings" in report                      # section materialises
    assert "(diagnostic)" in report
    # Rendered, not raw: `.` is escaped in the source (`missing\.s19`) to defuse
    # fuzzy linkify, and renders back to the readable filename.
    rendered = MarkdownIt("gfm-like").render(report)
    assert "missing.s19" in rendered                    # the actual reason


# CI-green inc-5 (R-FLOW-RPT.7, R-TST.221): a synthetic account planted in a
# Windows and a POSIX absolute path; nothing is read from the machine.
_PLANTED_ACCOUNT = "zq9PlantedAcct"
_PLANTED_DIAGNOSTICS = {
    "windows": (r"FileExistsError: [WinError 183] Cannot create a file when that "
                r"file already exists: 'C:\Users\{0}\AppData\Local\Temp\x\reports'"
                ).format(_PLANTED_ACCOUNT),
    "posix": "FileExistsError: [Errno 17] File exists: '/home/{0}/.cache/x/reports'".format(
        _PLANTED_ACCOUNT),
}
# The machines the verdict must not depend on: (home folder's last part, login).
_MACHINES = {
    "running-machine": None,
    "home-named-h": ("h", None),
    "home-named-home": ("home", "home"),
}


@pytest.mark.parametrize("machine", list(_MACHINES.values()), ids=list(_MACHINES))
@pytest.mark.parametrize("leaky", list(_PLANTED_DIAGNOSTICS.values()), ids=list(_PLANTED_DIAGNOSTICS))
def test_tc016b_exception_diagnostics_do_not_leak_absolute_paths(
    leaky, machine, monkeypatch, tmp_path
) -> None:
    """F2: `_display_path` guards `written_paths`, but an OSError message reaches
    the report through a block's FINDINGS and carries the full host path
    (username + local layout) into a document meant to be shareable.

    R-FLOW-RPT.7 (T-22, T-23): a Windows and a POSIX absolute path holding a
    planted account reach the report with 0 occurrences of the account,
    ``C:``, ``Users`` and ``/home/``, and keep ``FileExistsError`` and
    ``reports``. R-TST.221 (T-24): the same verdict on the running machine,
    with the home folder named ``h``, and named ``home`` with the login ``home``.

    # TC-16b
    """
    if machine is not None:
        home_name, login = machine
        home = tmp_path / home_name
        home.mkdir()
        monkeypatch.setenv("HOME", str(home))
        monkeypatch.setenv("USERPROFILE", str(home))
        if login is not None:
            for variable in ("USER", "USERNAME", "LOGNAME"):
                monkeypatch.setenv(variable, login)
    # BOTH channels: run_flow puts exception text in `diagnostics` (the real
    # vector — 5th positional of BlockResult), and a rule may put it in
    # `findings`. Redaction must hold on either.
    state = _state(block_results=[
        BlockResult(0, "report", BLOCK_STATUS_ERROR, "report write failed",
                    [leaky], [Finding("error", leaky)]),
    ])
    assert _PLANTED_ACCOUNT in leaky
    report = compose_flow_report(state, _AT)
    assert "(diagnostic)" in report          # the vector is actually rendered
    assert _PLANTED_ACCOUNT not in report
    assert "Users" not in report
    assert "C:" not in report
    assert "/home/" not in report
    # The useful part survives — this is redaction, not deletion.
    assert "FileExistsError" in report and "reports" in report


# --------------------------------------------------------------------------- #
# Image footprint sources + the pre-CRC asymmetry (AMD-9, composer half)
# --------------------------------------------------------------------------- #

def test_footprint_omits_before_crc_until_a_crc_has_run() -> None:
    pre = compose_flow_report(_state(pre_crc_ranges=()), _AT)
    assert "Before CRC" not in pre
    post = compose_flow_report(
        _state(pre_crc_ranges=[(0x8000, 0x8FFF)], image_ranges=[(0x8000, 0x9FFF)]), _AT)
    assert "Before CRC" in post
    assert "8,192 bytes" in post   # the grown Final total


def test_footprint_none_when_no_image() -> None:
    assert "**Final:** (none)" in compose_flow_report(_state(image_ranges=None), _AT)


# --------------------------------------------------------------------------- #
# Unicode + empty-name edge cases (m-4 / m-5)
# --------------------------------------------------------------------------- #

def test_unicode_survives_composition() -> None:
    state = _state(block_results=[
        BlockResult(0, "source", BLOCK_STATUS_OK, "cargó 校验 ✅ prg​.s19")
    ])
    report = compose_flow_report(state, _AT)
    assert "校验" in report and "✅" in report


def test_name_that_sanitises_to_nothing_renders_empty_marker() -> None:
    """A value with nothing left after normalisation renders the empty marker.

    §6.5 A-13 re-baseline (batch-62). BEFORE: the second assertion used
    ``flow_name="```"`` and expected ``"(empty)"``, because Mode A REMOVED
    backticks, so a name made only of backticks sanitised to nothing. AFTER:
    backticks are ESCAPED, so that name survives as ``\\`\\`\\``` and the case no
    longer exercises the empty path at all — it was measuring backtick deletion,
    not emptiness. Whitespace is now the input that actually reaches the marker.

    Backtick PRESERVATION is asserted separately below, so the coverage this
    edit removes is replaced rather than dropped.
    """
    assert _md_safe("   ") == "(empty)"
    assert "(empty)" in compose_flow_report(_state(flow_name="   "), _AT)


def test_backtick_only_name_is_preserved_not_deleted() -> None:
    """The behaviour that replaced the case above: escape, never delete.

    A report is an evidentiary record. Deleting a backtick rewrites one name as
    a different one silently — ``FOO`BAR`` was recorded as ``FOOBAR``. The
    escaped form is inert (no ``code_inline`` opens) AND faithful.
    """
    report = compose_flow_report(_state(flow_name="a`b"), _AT)
    assert "a\\`b" in report
    assert "code_inline" not in _render_tokens(report)
    assert _live_structures(report) == set()


# --------------------------------------------------------------------------
# batch-63 D3 (R-TUI-097 / LLR-102.1) — the flow writer shares the one encoder
# --------------------------------------------------------------------------


def test_at173_replacing_the_encoder_changes_what_write_flow_report_writes(
    tmp_path, monkeypatch
) -> None:
    """AT-173 / TC-472 — mutate the encoder, observe the file the flow writer produced.

    ``flow_report_service`` imports ``_ByteBudget`` / ``_line_bytes`` FROM
    ``report_service`` and gates whether a section is emitted at all on that shared
    budget (``put`` -> ``budget.fits``). So the accounting undercount D3 fixes
    decides *emission* here, not merely a cap — which is why this module is in
    scope alongside the project report.

    **The patch target is load-bearing, though not for the reason first written
    here.** That import is a ``from .report_service import (...)``, so rebinding
    ``report_service.document_bytes`` would leave the name this module already
    holds untouched. Measured at the PR gate: the wrong target yields a
    **false-NEGATIVE** — it is RED against a *correct* writer, not green against a
    broken one — so it would block a good change rather than pass a bad one. It
    patches the binding in the module under test, the standard
    patch-where-it-is-used rule. Pre-fix this test is RED on every platform
    including CI, because ``write_flow_report`` reached ``Path.write_text``.

    Note this is also the first test of ``write_flow_report`` at all: every other
    case in this file exercises the pure ``compose_flow_report``.
    """
    import s19_app.tui.services.flow_report_service as frs

    sentinel = b"SENTINEL-FLOW-ENCODER"
    monkeypatch.setattr(frs, "document_bytes", lambda text: sentinel)

    target = frs.write_flow_report(_state(), tmp_path, now_fn=lambda: _AT)

    assert target.read_bytes() == sentinel, (
        "write_flow_report did not obtain its bytes from the shared encoder"
    )


def test_at173b_flow_report_bytes_equal_the_encoder_output(tmp_path) -> None:
    """AT-173 / TC-475 — the written flow report is exactly the encoder's output.

    Platform-independent: it never consults ``os.linesep``. On a CRLF host the
    text-mode writer expanded every newline, so the file differed from what the
    shared budget had been charged for it.

    # AT-173b
    """
    import s19_app.tui.services.flow_report_service as frs

    target = frs.write_flow_report(_state(), tmp_path, now_fn=lambda: _AT)
    raw = target.read_bytes()

    assert raw == frs.document_bytes(raw.decode("utf-8"))
    assert raw == frs.document_bytes(compose_flow_report(_state(), _AT))


# ---------------------------------------------------------------------------
# R-RPT-THEME.27 / .28 / .32 / .33 — Flow HTML Calm Dark, Bug #1 parity,
# strict budget, canonical UTC, ASD-STE100 copy, and retired hex removal
# ---------------------------------------------------------------------------


def test_r_rpt_theme_27_flow_html_theme_budget_pills_and_escaping(
    monkeypatch, tmp_path: Path
) -> None:
    """R-RPT-THEME.27/1: Flow HTML uses compact Calm Dark + print CSS, bounded
    titles, 4 KPI cards, exact verdict pills, strict byte cap, and U+FFFD scrub."""
    import re
    from s19_app.version import __version__
    from s19_app.tui.services import flow_report_service as frs
    from s19_app.tui.services.flow_model import (
        BLOCK_STATUS_ERROR,
        BLOCK_STATUS_OK,
        BlockResult,
        FlowCheckEntryRecord,
        FlowCheckRecord,
        ReportBlock,
    )

    assert frs._h("<script>\u202e</script>") == "&lt;script&gt;\ufffd&lt;/script&gt;"
    assert "\u202e" not in frs._h("<script>\u202e</script>")
    assert frs._h(None) == ""
    assert frs._h("a" * 300, limit=20) == "a" * 20 + frs._TRUNCATION_MARKER

    hostile_title = '"' * 500 + "<script>alert(1)</script>"
    state = FlowReportState(
        flow_name="calib_flow",
        block_results=[
            BlockResult(index=0, kind="source", status=BLOCK_STATUS_OK, summary="loaded base.s19"),
            BlockResult(index=1, kind="check", status=BLOCK_STATUS_ERROR, summary="1 check failed"),
        ],
        check_records=[
            FlowCheckRecord(
                block_index=1,
                check_doc_ref="gate.chk.json",
                gating="block_chain",
                a2l_ref=None,
                passed=1,
                failed=1,
                uncheckable=1,
                entries=(
                    FlowCheckEntryRecord(
                        entry_type="bytes", address_start=0x1000, address_end=0x1002,
                        expected_bytes=(0x01, 0x02), actual_bytes=(0x01, 0x02),
                        result="pass", linkage="symbol", linkage_symbol="SYM_OK",
                    ),
                    FlowCheckEntryRecord(
                        entry_type="bytes", address_start=0x1004, address_end=0x1006,
                        expected_bytes=(0xAA, 0xBB), actual_bytes=(0xAA, 0xCC),
                        result="fail", linkage="symbol", linkage_symbol="SYM_FAIL",
                        reason_code="MISMATCH", reason="byte mismatch",
                    ),
                    FlowCheckEntryRecord(
                        entry_type="bytes", address_start=0x1008, address_end=0x100A,
                        expected_bytes=(0x00, 0x00), actual_bytes=None,
                        result="uncheckable", linkage="symbol", linkage_symbol="SYM_UNC",
                        reason_code="ABSENT", reason="missing",
                    ),
                    FlowCheckEntryRecord(
                        entry_type="bytes", address_start=0x100C, address_end=0x100E,
                        expected_bytes=(0x11, 0x22), actual_bytes=(0x11, 0x22),
                        result="unpassed", linkage="symbol", linkage_symbol="SYM_CUST",
                    ),
                ),
            )
        ],
        report_block=ReportBlock(title=hostile_title),
        project_dir=tmp_path,
    )
    md_before = compose_flow_report(state, _AT)
    html_out = frs.compose_flow_report_html(state, _AT)

    assert "#0a0e1b" in html_out
    assert "@media print" in html_out
    assert "<header" in html_out
    for label in ("Blocks", "Checks", "Applied", "Findings"):
        assert label in html_out
    assert '<span class="pill pill-ok">PASS</span>' in html_out
    assert '<span class="pill pill-err">FAIL</span>' in html_out
    assert '<span class="pill pill-warn">UNCHECKABLE</span>' in html_out
    assert '<span class="pill pill-neutral">UNPASSED</span>' in html_out
    assert '<span class="pill pill-err">✗ error</span>' in html_out
    assert f"Tool version: {__version__}" in html_out
    assert "<script" not in html_out.lower()
    assert "http://" not in html_out and "https://" not in html_out
    assert "\u2716" not in html_out
    assert "&amp;quot;" not in html_out
    title_match = re.search(r"<title>(.*?)</title>", html_out, flags=re.S)
    assert title_match is not None and len(title_match.group(1)) < 2000
    assert compose_flow_report(state, _AT) == md_before

    # Strict 16 KiB budget enforcement even under quote-heavy payloads
    heavy_entries = tuple(
        FlowCheckEntryRecord(
            entry_type="bytes",
            address_start=0x2000 + i * 4,
            address_end=0x2004 + i * 4,
            expected_bytes=(0xAA, 0xBB, 0xCC, 0xDD),
            actual_bytes=(0x11, 0x22, 0x33, 0x44),
            result="fail",
            linkage="symbol",
            linkage_symbol=f'SYM_"{i}"_' + '"' * 40,
            reason_code="DIFF",
            reason='"' * 120,
        )
        for i in range(80)
    )
    heavy_state = FlowReportState(
        flow_name='"' * 300,
        block_results=[
            BlockResult(index=i, kind="check", status=BLOCK_STATUS_ERROR, summary='"' * 180)
            for i in range(40)
        ],
        check_records=[
            FlowCheckRecord(
                block_index=0,
                check_doc_ref='"' * 120,
                gating="block_chain",
                a2l_ref=None,
                passed=0,
                failed=80,
                uncheckable=0,
                entries=heavy_entries,
            )
        ],
        project_dir=tmp_path,
    )
    monkeypatch.setattr(frs, "FLOW_REPORT_MAX_TOTAL_BYTES", 16_384)
    bounded = frs.compose_flow_report_html(heavy_state, _AT)
    assert len(bounded.encode("utf-8")) <= 16_384, len(bounded.encode("utf-8"))
    assert "callout-warn" in bounded
    assert "Truncated" in bounded or "truncated" in bounded
    assert bounded.rstrip().endswith("</html>")

    # Tight boundary state (~11.5 KiB body): catches any omission of shell+CSS+footer+trunc reserve
    boundary_state = FlowReportState(
        flow_name="tight_cap",
        block_results=[
            BlockResult(index=i, kind="patch", status=BLOCK_STATUS_OK, summary="B" * 200)
            for i in range(42)
        ],
        project_dir=tmp_path,
    )
    bounded_tight = frs.compose_flow_report_html(boundary_state, _AT)
    assert len(bounded_tight.encode("utf-8")) <= 16_384, len(bounded_tight.encode("utf-8"))
    assert bounded_tight.rstrip().endswith("</html>")


def test_r_rpt_theme_28_flow_html_bug1_and_md_parity(tmp_path: Path) -> None:
    """R-RPT-THEME.28/1: Bug #1 parity (Not applied, Refusals, Written files
    metadata + external exclusion) plus all 6 residual Flow HTML/MD parity items."""
    from s19_app.tui.services import flow_report_service as frs
    from s19_app.tui.changes.model import (
        DISPOSITION_APPLIED,
        DISPOSITION_BLOCKED,
        DISPOSITION_SKIPPED_PARTIAL,
    )
    from s19_app.tui.services.flow_model import (
        BLOCK_A2B,
        BLOCK_EXTERNAL_STEP,
        BLOCK_PATCH,
        BLOCK_WRITE_OUT,
        BLOCK_STATUS_NOTICES,
        BLOCK_STATUS_OK,
        BlockResult,
        FINDING_WARN,
        Finding,
        FlowA2BRecord,
        FlowChangeRecord,
        FlowCheckRecord,
        FlowExternalRecord,
        FlowRefusal,
        FlowSourceRecord,
        FlowWriteRecord,
        REPORT_FACET_BYTES,
        REPORT_FACET_DETAILS,
        REPORT_FACET_VERDICTS,
        ReportBlock,
    )

    clean_html = frs.compose_flow_report_html(FlowReportState(flow_name="clean"), _AT)
    assert "<h2>Not applied</h2>" in clean_html
    assert "<h2>Refusals</h2>" in clean_html
    assert clean_html.count("none") >= 2

    many_findings = [
        Finding(FINDING_WARN, f"warn #{i} at /home/alice/secret_{i}.s19")
        for i in range(frs.MAX_REPORT_FINDINGS_PER_BLOCK + 5)
    ]
    rich = FlowReportState(
        flow_name="parity_flow",
        block_results=[
            BlockResult(index=0, kind="source", status=BLOCK_STATUS_OK, summary="loaded"),
            BlockResult(index=1, kind="patch", status=BLOCK_STATUS_NOTICES, summary="partial", findings=many_findings),
            BlockResult(index=2, kind="patch", status=BLOCK_STATUS_OK, summary="excluded patch"),
            BlockResult(index=3, kind="check", status=BLOCK_STATUS_NOTICES, summary="blocked"),
            BlockResult(index=4, kind="a2b", status=BLOCK_STATUS_OK, summary="diffed"),
            BlockResult(index=5, kind="external_step", status=BLOCK_STATUS_OK, summary="ext ok"),
            BlockResult(index=6, kind="external_step", status=BLOCK_STATUS_OK, summary="ext excluded"),
            BlockResult(index=7, kind="write_out", status=BLOCK_STATUS_OK, summary="wrote verified"),
            BlockResult(index=8, kind="write_out", status=BLOCK_STATUS_NOTICES, summary="wrote mismatch"),
            BlockResult(index=9, kind="write_out", status=BLOCK_STATUS_OK, summary="wrote excluded"),
        ],
        source_records=[
            FlowSourceRecord(
                block_index=0,
                image_ref="base.s19",
                file_type="S19",
                resolved_name="base.s19",
                range_count=2,
                total_bytes=64,
                integrity_notice_count=3,
            )
        ],
        check_records=[
            FlowCheckRecord(
                block_index=3,
                check_doc_ref="gate.chk.json",
                gating="block_chain",
                a2l_ref=None,
                passed=0,
                failed=0,
                uncheckable=0,
                run_blocked_reason="precondition missing",
            )
        ],
        change_records=[
            FlowChangeRecord(
                block_index=1, change_doc_ref="applied.json", a2l_ref="a.a2l",
                entry_type="bytes", symbol="SYM_A", address_start=0x1000, address_end=0x1002,
                disposition=DISPOSITION_APPLIED, before_bytes=(0x01, 0x02), after_bytes=(0x03, 0x04),
            ),
            FlowChangeRecord(
                block_index=1, change_doc_ref="skip.json", a2l_ref=None,
                entry_type="bytes", symbol="SYM_B", address_start=0x1010, address_end=0x1012,
                disposition=DISPOSITION_SKIPPED_PARTIAL, before_bytes=None, after_bytes=(0x07, 0x08),
            ),
            FlowChangeRecord(
                block_index=2, change_doc_ref="excl.json", a2l_ref=None,
                entry_type="bytes", symbol="SYM_C", address_start=0x1020, address_end=0x1022,
                disposition=DISPOSITION_BLOCKED, before_bytes=None, after_bytes=(0x0B, 0x0C),
            ),
        ],
        refusals=[
            FlowRefusal(
                block_index=1, change_doc_ref="skip.json", a2l_ref=None,
                code="REF_01", symbol=None, address=None,
                message="refused at /home/alice/private/file.s19",
            ),
            FlowRefusal(
                block_index=2, change_doc_ref="excl.json", a2l_ref=None,
                code="REF_EXCL", symbol=None, address=None,
                message="must stay excluded",
            ),
        ],
        a2b_records=[
            FlowA2BRecord(
                block_index=4,
                image_a_label="A",
                image_a_source="file",
                image_b_label="B",
                image_b_source="flow",
                changed_runs=2,
                changed_bytes=16,
                only_a_runs=1,
                only_a_bytes=4,
                only_b_runs=0,
                only_b_bytes=0,
                report_name="20261207T190000Z-flow-a2b.md",
            )
        ],
        external_records=[
            FlowExternalRecord(
                block_index=5,
                mode="manual",
                instruction="sign firmware",
                confirmed=True,
                log_name="ext5.log",
                copied_output_name="signed_inc.s19",
            ),
            FlowExternalRecord(
                block_index=6,
                mode="manual",
                instruction="hidden step",
                confirmed=True,
                log_name="ext6.log",
                copied_output_name="secret_ext_excluded.s19",
            ),
        ],
        write_records=[
            FlowWriteRecord(7, "verified_out.s19", "verified_out.s19", "S19", 2, 128, True),
            FlowWriteRecord(8, "mismatch_out.s19", "mismatch_out.s19", "HEX", 1, 64, False),
            FlowWriteRecord(9, "excluded_out.s19", "excluded_out.s19", "S19", 1, 32, True),
        ],
        written_paths=[
            tmp_path / "verified_out.s19",
            tmp_path / "mismatch_out.s19",
            tmp_path / "excluded_out.s19",
            tmp_path / "secret_ext_excluded.s19",
            tmp_path / "signed_inc.s19",
        ],
        report_block=ReportBlock(
            excluded_blocks=(2, 6, 9),
            facet_overrides=(
                (1, REPORT_FACET_DETAILS, False),
                (4, REPORT_FACET_BYTES, False),
                (5, REPORT_FACET_DETAILS, False),
            ),
        ),
        project_dir=tmp_path,
    )
    html_out = frs.compose_flow_report_html(rich, _AT)

    # Not applied & Refusals parity (Bug #1)
    assert "<h2>Not applied</h2>" in html_out
    assert "callout-warn" in html_out
    assert "0x00001010" in html_out and "skipped-partial" in html_out
    assert "0x00001020" not in html_out
    assert "<h2>Refusals</h2>" in html_out
    assert "callout-err" in html_out
    assert "REF_01" in html_out
    assert "/home/alice" not in html_out
    assert "REF_EXCL" not in html_out

    # Written files enrichment + excluded write/external filtering (Bug #1)
    assert "verified_out.s19" in html_out
    assert "128 bytes" in html_out and "2 ranges" in html_out
    assert '<span class="pill pill-ok">verified</span>' in html_out
    assert "mismatch_out.s19" in html_out
    assert '<span class="pill pill-err">read-back mismatch</span>' in html_out
    assert "signed_inc.s19" in html_out
    assert "excluded_out.s19" not in html_out
    assert "secret_ext_excluded.s19" not in html_out

    # 6 residual MD parity items
    assert "details hidden by facet configuration" in html_out
    assert "precondition missing" in html_out
    assert "3 load notice(s)" in html_out
    assert "5 more findings omitted" in html_out
    assert "reports/20261207T190000Z-flow-a2b.md" in html_out
    assert "16B" not in html_out  # A2B bytes facet off
    assert "sign firmware" not in html_out  # EXT details facet off
    assert "session output" in html_out and "signed_inc.s19" in html_out


def test_r_rpt_theme_32_flow_utc_ste100_and_ac6_golden(
    monkeypatch, tmp_path: Path
) -> None:
    """R-RPT-THEME.32/1: Canonical UTC timestamps, active-voice STE100 copy
    (<= 20 words/sentence), and byte-identical pinned AC-6 Flow Markdown golden."""
    import re
    from tests.conftest import canonical_report_bytes
    from tests import test_flow_report_ac6_golden as ac6_mod
    from s19_app.tui.services import flow_execution_service as fes
    from s19_app.tui.services import flow_fused_report_service as ffrs
    from s19_app.tui.services import flow_report_service as frs
    from s19_app.tui.services.flow_model import FLOW_STATUS_OK, FlowContext

    flow_html = frs.compose_flow_report_html(FlowReportState(flow_name="ste_flow"), _AT)
    fused_html = ffrs.compose_fused_flow_report_html(
        ffrs.FusedFlowReportState(flow_name="ste_fused", status=FLOW_STATUS_OK, sections=[]),
        _AT,
    )
    cs_html = fes.compose_chain_set_report_html(
        fes.ChainSetRunRecord(mode="sequential", outcomes=[]),
        "ste_set",
        _AT,
    )
    iso_re = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\b")
    expected_utc = _AT.strftime("%Y-%m-%d %H:%M:%S UTC")
    for label, doc in (("flow", flow_html), ("fused", fused_html), ("chain_set", cs_html)):
        assert expected_utc in doc, label
        assert not iso_re.search(doc), f"ISO T..Z leaked in {label}"
        for tag in ("h1", "h2", "p"):
            for text in re.findall(rf"<{tag}[^>]*>(.*?)</{tag}>", doc, flags=re.S):
                clean = re.sub(r"<[^>]+>", " ", text).strip()
                if not clean:
                    continue
                for sentence in re.split(r"[.!?]+", clean):
                    words = [w for w in sentence.strip().split() if w]
                    assert len(words) <= 20, f"{label} <{tag}> exceeds 20 words: {sentence!r}"

    # Verify pinned AC-6 golden remains byte-identical end-to-end
    monkeypatch.setattr(frs, "_default_now", lambda: ac6_mod._FIXED_INSTANT)
    project = ac6_mod._build_fixture(tmp_path)
    run_res = fes.run_flow(ac6_mod._build_flow(), FlowContext(project_dir=project))
    assert run_res.status == FLOW_STATUS_OK
    reports = sorted((project / "reports").glob("*.md"))
    assert len(reports) == 1
    produced = canonical_report_bytes(reports[0].read_bytes(), run_root=tmp_path)
    golden = canonical_report_bytes(ac6_mod._AC6_GOLDEN.read_bytes())
    assert produced == golden


def test_r_rpt_theme_33_flow_retired_hexes_and_invariants() -> None:
    """R-RPT-THEME.33/1: Legacy flow CSS, _status_css_class, unused html import,
    and all 8 retired hex literals removed cleanly with pure LF endings."""
    import ast
    from tests import test_tui_patch_json
    from s19_app.tui.services import flow_report_service as frs

    assert not hasattr(frs, "_HTML_STYLESHEET")
    assert not hasattr(frs, "_status_css_class")

    root = Path(__file__).resolve().parent.parent
    frs_path = root / "s19_app" / "tui" / "services" / "flow_report_service.py"
    raw_bytes = frs_path.read_bytes()
    assert b"\r\n" not in raw_bytes, "flow_report_service.py must keep pure LF endings"

    tree = ast.parse(raw_bytes.decode("utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(alias.name != "html" for alias in node.names)

    retired = {
        "#111829", "#123829", "#1c2c48", "#3b3012",
        "#3d1820", "#72c7ff", "#f2c94c", "#ff6b6b",
    }
    for rel in (
        "s19_app/tui/services/flow_report_service.py",
        "s19_app/tui/services/flow_fused_report_service.py",
        "s19_app/tui/services/flow_execution_service.py",
    ):
        text = (root / rel).read_text(encoding="utf-8").lower()
        for hx in retired:
            assert hx not in text, f"Retired hex {hx} still present in {rel}"
    assert retired.isdisjoint(test_tui_patch_json._EXCLUDED_LITERALS)
    from tests import test_b99_staging
    assert "write_chain_set_report_outputs" in test_b99_staging._FINAL_NAME_ALLOWLIST[
        "s19_app/tui/services/flow_execution_service.py"
    ]

