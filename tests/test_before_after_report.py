"""
Before/after save-back report tests — s19_app batch-24, increment I4
(US-034 / HLR-038, LLR-038.2/.3/.4/.5).

Layer B (black-box, Textual Pilot over the shipped chain):

- **AT-038a** (GATE, C-10 + C-12, Q-M1 observation chain) — apply → save-back
  with a COLLIDING typed name → offered trigger (key ``b``) → the surfaced
  status path equals the single new file in the reports-directory diff → that
  file is re-read from disk: ``-``/``+`` bytes at the patched address, linkage
  row, provenance header whose "after" is the pinned dedup literal
  ``img-patched_1.s19`` (never the typed-name echo). The US-034 counterfactual
  carrier: pre-implementation the key is unbound and no file appears.
- **AT-038b/c/d** (GUARD-class, Q-m1) — declined save / missing original /
  stale cross-project summary each surface a POSITIVE refusal diagnostic and
  write 0 files.

Layer A (white-box on the composer seam, ``before_after_service`` imported
lazily so this file COLLECTS on the pre-implementation tree — the AT-038a RED
capture requirement):

- **TC-038.3** — composer happy path, own-filename-regex ownership, symlink
  destination refusal (S-F4), ctl-bearing symbol md/html pair consistency
  (the ``_strip_ctl`` factoring).
- **TC-038.4** — all four LLR-038.4 refusal classes + the no-project D-3
  refusal naming the manual A<->B path; every class writes 0 files.
- **TC-038.5** — inspection: no ``logging``/``textual`` import in the module
  (LLR-038.5 / V-4) and destination construction via ``REPORTS_DIR_NAME``.

Fixtures are synthetic (public data only). No pytest-asyncio: every Pilot AT
is a sync test wrapping ``asyncio.run`` (idiom ``test_tui_patch_layout.py``).
"""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from s19_app.core import S19File
from s19_app.tui.app import S19TuiApp
from s19_app.tui.changes import DISPOSITION_DOMAIN, emit_s19_from_mem_map
from s19_app.tui.changes.model import ChangeSummary, ChangeSummaryEntry
from s19_app.tui.screens_directionb import PatchEditorPanel
from s19_app.tui.services.load_service import build_loaded_s19

from tests.conftest import canonical_report_bytes

#: Black-box pin of the LLR-038.2 filename scheme (module-independent so the
#: AT never imports the composer; ownership is asserted in TC-038.3).
_MD_NAME = re.compile(r"^\d{8}T\d{6}Z(-\d{2})?-before-after-report\.md$")
_HTML_NAME = re.compile(r"^\d{8}T\d{6}Z(-\d{2})?-before-after-report\.html$")

_PROVENANCE_BEFORE = re.compile(r"- Original image \(before\): `(.*)`")
_PROVENANCE_AFTER = re.compile(r"- Saved patched image \(after\): `(.*)`")


def _bas():
    """Import the composer module lazily (absent on the pre-fix tree)."""
    from s19_app.tui.services import before_after_service

    return before_after_service


def _fixed_clock() -> datetime:
    """Deterministic UTC clock for filename asserts."""
    return datetime(2026, 7, 2, 12, 0, 0, tzinfo=timezone.utc)


def _make_s19_image(
    directory: Path, name: str = "img.s19", patched: bool = False
) -> Path:
    """Emit a 16-byte synthetic S19 at 0x100 (``AA BB`` head when patched)."""
    mem_map = {0x100 + offset: 0x00 for offset in range(16)}
    if patched:
        mem_map[0x100] = 0xAA
        mem_map[0x101] = 0xBB
    text = emit_s19_from_mem_map(mem_map, [(0x100, 0x110)])
    path = directory / name
    path.write_text(text, encoding="ascii")
    return path


def _load_image(app: S19TuiApp, s19_path: Path) -> None:
    """Install an S19 ``LoadedFile`` snapshot on the app (ratified shortcut)."""
    s19 = S19File(str(s19_path))
    app.current_file = build_loaded_s19(s19_path, s19, a2l_path=None, a2l_data=None)


def _set_entry_inputs(app: S19TuiApp, address: str, bytes_text: str) -> None:
    """Fill the Patch Editor entry inputs (TC-051 idiom)."""
    from textual.widgets import Input

    app.query_one("#patch_entry_address_input", Input).value = address
    app.query_one("#patch_entry_value_input", Input).value = ""
    app.query_one("#patch_entry_bytes_input", Input).value = bytes_text


def _notices(app: S19TuiApp) -> list[tuple[str, str, str]]:
    """Capture ``(title, message, severity)`` for every ``notify`` call."""
    captured: list[tuple[str, str, str]] = []
    original = app.notify

    def _patched(message: str, *, title: str = "", severity: str = "information", **kwargs):
        captured.append((title, str(message), severity))
        return original(message, title=title, severity=severity, **kwargs)

    app.notify = _patched  # type: ignore[method-assign]
    return captured


def _statuses(app: S19TuiApp) -> list[str]:
    """Capture every ``set_status`` message into the returned list."""
    captured: list[str] = []
    original = app.set_status
    app.set_status = lambda message: (captured.append(message), original(message))[1]  # type: ignore[method-assign]
    return captured


def _report_names(reports_dir: Path) -> set[str]:
    """Directory listing snapshot (empty when the dir does not exist)."""
    if not reports_dir.is_dir():
        return set()
    return {p.name for p in reports_dir.iterdir() if p.is_file()}


def _summary_entry(symbol: str | None = None) -> ChangeSummaryEntry:
    """One applied 2-byte entry at 0x100 (before ``00 00`` -> after ``AA BB``)."""
    return ChangeSummaryEntry(
        entry_type="bytes",
        address_start=0x100,
        address_end=0x102,
        before_bytes=(0x00, 0x00),
        after_bytes=(0xAA, 0xBB),
        disposition="applied",
        linkage="standalone",
        linkage_symbol=symbol,
    )


def _summary(
    saved_path: Path | None,
    source_image_path: Path | None,
    entries: list[ChangeSummaryEntry] | None = None,
) -> ChangeSummary:
    """A minimal applied ``ChangeSummary`` carrying the B-2 provenance stamp."""
    return ChangeSummary(
        source_path=None,
        kind="change",
        encoding="utf-8",
        value_mode="text",
        timestamp_utc="2026-07-02T10:00:00+00:00",
        variant_id=None,
        counts={token: 0 for token in DISPOSITION_DOMAIN},
        entries=list(entries or [_summary_entry()]),
        saved_path=saved_path,
        source_image_path=source_image_path,
    )


async def _drive_apply(app, pilot, address: str = "0x100", bytes_text: str = "AA BB") -> None:
    """Add one entry and apply the document through the shipped panel chain."""
    panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
    _set_entry_inputs(app, address=address, bytes_text=bytes_text)
    panel.request_action("add_entry")
    await pilot.pause()
    panel.request_action("apply_doc")
    await pilot.pause()


# ===========================================================================
# AT-038a — GATE (C-10 + C-12) — save-back -> trigger -> surfaced path ->
# dir-diff -> re-read from disk
# ===========================================================================


def test_at_038a_saveback_trigger_report_pair_reread_from_surfaced_path(
    tmp_path: Path,
) -> None:
    """Apply -> collide-save -> key ``b`` -> surfaced path == dir-diff file ->
    re-read shows -/+ bytes, linkage row, pinned dedup "after" identity.

    Intent: HLR-038 acceptance (Q-M1 chain): the AT snapshots the reports
    listing BEFORE the trigger, captures the surfaced status text, asserts the
    surfaced md/html paths equal the exactly-two new files, then re-reads THE
    SURFACED md path for the content asserts. C-10: the typed save-back name
    collides with a pre-planted file so the header's "after" MUST be the
    dedup-suffixed ``img-patched_1.s19`` — a typed-name echo fails.
    Counterfactual: pre-implementation key ``b`` is unbound -> no new file ->
    the dir-diff assert fails (the RED captured in increment-4.md).
    """
    from textual.widgets import Button

    image_path = _make_s19_image(tmp_path)

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        project_dir = tmp_path / ".s19tool" / "workarea" / "proj"
        reports_dir = project_dir / "reports"
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            project_dir.mkdir(parents=True, exist_ok=True)
            app.current_project = "proj"
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            await _drive_apply(app, pilot)

            # C-10 collision drive: plant the suggested name BEFORE confirming.
            (project_dir / "img-patched.s19").write_text(
                "S00600004844521B\nS9030000FC\n", encoding="ascii"
            )
            notices = _notices(app)
            statuses = _statuses(app)
            app.query_one("#patch_saveback_confirm_button", Button).press()
            await pilot.pause()
            outcomes["offer_notices"] = list(notices)
            # Failure DIAGNOSTIC only — never an expected operand (Q-M2):
            outcomes["saved_path_diag"] = app._change_service.last_summary.saved_path

            before = _report_names(reports_dir)
            statuses.clear()
            progress: list[int] = []
            _original_progress = type(app).set_progress
            app.set_progress = (  # type: ignore[method-assign]
                lambda value, message=None: (
                    progress.append(value),
                    _original_progress(app, value, message),
                )[1]
            )
            app.set_focus(None)
            await pilot.press("b")
            # batch-68 N5: the composer now runs on a worker thread, so the
            # report pair does NOT exist when the key handler returns. Waiting
            # on the worker makes this deterministic; a bare `pause()` passed
            # only because the composition happened to be fast, which is a race
            # this suite must not depend on.
            await app.workers.wait_for_complete()
            await pilot.pause()
            outcomes["progress"] = list(progress)
            outcomes["new_files"] = sorted(_report_names(reports_dir) - before)
            outcomes["statuses"] = list(statuses)
            outcomes["notices_all"] = list(notices)
            outcomes["reports_dir"] = reports_dir
        return outcomes

    outcomes = asyncio.run(_drive())

    # --- dir-diff: exactly one new md + one new html -----------------------
    new_files = outcomes["new_files"]
    md_new = [n for n in new_files if n.endswith(".md")]
    html_new = [n for n in new_files if n.endswith(".html")]
    assert len(new_files) == 2 and len(md_new) == 1 and len(html_new) == 1, (
        f"AT-038a: expected exactly one new md + one new html under reports/, "
        f"got {new_files}; saved_path diagnostic: {outcomes['saved_path_diag']}; "
        f"statuses: {outcomes['statuses']}"
    )
    assert _MD_NAME.match(md_new[0]), md_new[0]
    assert _HTML_NAME.match(html_new[0]), html_new[0]

    # --- surfaced path equals the dir-diff file (Q-M1) ----------------------
    # batch-68 AC-3 (success arm): the bar must never stick mid-fill on a
    # written report (Inc 12a: it ends cleared, see the re-pin below).
    # Asserted here rather than in tests/test_report_off_ui_thread.py because
    # this is the only place with a real save-back that makes the composer
    # succeed; the standalone AC-3 test can only reach the refusal arm.
    # Inc 12a re-pin (census A4; LLR-176.1k, A12-63): the written report
    # still never leaves the bar mid-fill, but the end now CLEARS it — the
    # 1-step before/after run begins at 0 and ends at 0 (the old pin, 100,
    # encoded the stale-100 defect HLR-176c removes).
    progress = outcomes["progress"]
    assert progress and progress[0] == 0 and progress[-1] == 0, (
        f"a successfully written before/after report must begin the bar at 0 "
        f"and leave it cleared, not mid-fill. Sequence: {progress}"
    )
    assert all(value in (0, 100) for value in progress), progress

    written = [s for s in outcomes["statuses"] if "Before/after report written" in s]
    assert len(written) == 1, (
        f"AT-038a: expected exactly one surfaced written-status line, "
        f"got {outcomes['statuses']}"
    )
    surfaced = written[0].split("Before/after report written:", 1)[1]
    surfaced_md, surfaced_html = [p.strip() for p in surfaced.split("|")]
    assert Path(surfaced_md).name == md_new[0], (
        f"surfaced md path {surfaced_md!r} != new file {md_new[0]!r}"
    )
    assert Path(surfaced_html).name == html_new[0]

    # --- re-read THE SURFACED path (C-12) -----------------------------------
    text = Path(surfaced_md).read_text(encoding="utf-8")

    # Provenance header: before = the original; after = the PINNED dedup
    # literal (typed-name-echo discriminator, Q-M2).
    before_match = _PROVENANCE_BEFORE.search(text)
    after_match = _PROVENANCE_AFTER.search(text)
    assert before_match is not None and after_match is not None, text[:800]
    assert Path(before_match.group(1)) == image_path
    assert Path(after_match.group(1)).name == "img-patched_1.s19", (
        f"AT-038a C-10: the 'after' identity must be the dedup-suffixed "
        f"saved_path basename, got {after_match.group(1)!r}"
    )

    # Linkage table row for the applied entry.
    assert (
        "| 1 | bytes | 0x00000100 | 0x00000102 | applied | standalone | - "
        "| 00 00 \\|..\\| | AA BB \\|..\\| |" in text
    ), "AT-038a: linkage row for the applied entry missing"

    # Diff fence: pre-patch bytes as '-' lines, after_bytes as '+' lines.
    heading = "### Run 0x00000100-0x00000102 (changed)"
    assert heading in text
    fence = text[text.index("```diff", text.index(heading)) + len("```diff"):]
    fence = fence[: fence.index("```")]
    minus = [ln for ln in fence.splitlines() if ln.startswith("-")]
    plus = [ln for ln in fence.splitlines() if ln.startswith("+")]
    assert any("00 00" in ln for ln in minus), minus
    assert any("AA BB" in ln for ln in plus), plus

    # Offer notify (LLR-038.3): information severity, names action + key b.
    offers = [
        (title, msg, sev)
        for title, msg, sev in outcomes["offer_notices"]
        if title == "Before/after report"
    ]
    assert offers and offers[0][2] == "information", outcomes["offer_notices"]
    assert "press b" in offers[0][1].lower()
    assert offers[0][1] == (
        "Before/after report ready - press b to write it to the project reports directory."
    ), offers[0][1]

    # S-F5: surfaced text carries paths/diagnostics only — no entry bytes.
    for message in outcomes["statuses"] + [m for _t, m, _s in outcomes["notices_all"]]:
        assert "AA BB" not in message, (
            f"S-F5: entry byte content leaked into a surfaced message: {message!r}"
        )


# ===========================================================================
# AT-038b/c/d — GUARD-class refusals (positive diagnostic + 0 files)
# ===========================================================================


def test_at_038b_declined_saveback_trigger_refuses_and_writes_nothing(
    tmp_path: Path,
) -> None:
    """Decline the save-back, invoke ``b`` -> surfaced refusal, 0 files.

    Intent: LLR-038.4 class 2 (``saved_path`` is ``None``). GUARD-class: the
    positive surfaced-refusal-diagnostic assert is load-bearing (Q-m1) — the
    0-file listing alone would pass vacuously pre-implementation.
    """
    from textual.widgets import Button

    image_path = _make_s19_image(tmp_path)

    async def _drive() -> tuple[list[str], set[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        project_dir = tmp_path / ".s19tool" / "workarea" / "proj"
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            project_dir.mkdir(parents=True, exist_ok=True)
            app.current_project = "proj"
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            await _drive_apply(app, pilot)
            app.query_one("#patch_saveback_decline_button", Button).press()
            await pilot.pause()
            statuses = _statuses(app)
            app.set_focus(None)
            await pilot.press("b")
            await pilot.pause()
            return list(statuses), _report_names(project_dir / "reports")

    statuses, report_files = asyncio.run(_drive())
    refusals = [s for s in statuses if "Before/after report refused" in s]
    assert refusals, f"AT-038b: no surfaced refusal diagnostic; statuses: {statuses}"
    assert "no saved patched image" in refusals[0].lower()
    assert report_files == set(), "AT-038b: a refusal must write no file"


def test_at_038c_missing_original_trigger_refuses_and_writes_nothing(
    tmp_path: Path,
) -> None:
    """Delete the original between save-back and trigger -> refusal, 0 files.

    Intent: LLR-038.4 class 3 (source path no longer on disk). GUARD-class:
    positive diagnostic assert load-bearing; the app keeps running (the
    follow-up listing read proves no crash).
    """
    from textual.widgets import Button

    image_path = _make_s19_image(tmp_path)

    async def _drive() -> tuple[list[str], set[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        project_dir = tmp_path / ".s19tool" / "workarea" / "proj"
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            project_dir.mkdir(parents=True, exist_ok=True)
            app.current_project = "proj"
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            await _drive_apply(app, pilot)
            app.query_one("#patch_saveback_confirm_button", Button).press()
            await pilot.pause()
            image_path.unlink()
            statuses = _statuses(app)
            app.set_focus(None)
            await pilot.press("b")
            await pilot.pause()
            return list(statuses), _report_names(project_dir / "reports")

    statuses, report_files = asyncio.run(_drive())
    refusals = [s for s in statuses if "Before/after report refused" in s]
    assert refusals, f"AT-038c: no surfaced refusal diagnostic; statuses: {statuses}"
    assert "img.s19" in refusals[0] and "no longer on disk" in refusals[0].lower()
    assert report_files == set(), "AT-038c: a refusal must write no file"


def test_at_038d_stale_summary_cross_project_refusal_writes_nothing(
    tmp_path: Path,
) -> None:
    """Apply+save in project A, switch to project B -> stale refusal, 0 files.

    Intent: LLR-038.2 preconditions 4-5 / LLR-038.4 class 4 (B-2): a
    ``last_summary`` surviving the project switch must NOT pair B's loaded
    image against A's patched file. The refusal diagnostic names the mismatch
    (both image identities); B's ``reports/`` stays empty by directory
    listing. GUARD-class per Q-m1.
    """
    from textual.widgets import Button

    image_a = _make_s19_image(tmp_path, name="img.s19")
    image_b = _make_s19_image(tmp_path, name="imgB.s19")

    async def _drive() -> tuple[list[str], set[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        workarea = tmp_path / ".s19tool" / "workarea"
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            (workarea / "projA").mkdir(parents=True, exist_ok=True)
            app.current_project = "projA"
            _load_image(app, image_a)
            app.action_show_screen("patch")
            await pilot.pause()
            await _drive_apply(app, pilot)
            app.query_one("#patch_saveback_confirm_button", Button).press()
            await pilot.pause()

            # Switch to project B and load B's image (shipped-state switch).
            (workarea / "projB").mkdir(parents=True, exist_ok=True)
            app.current_project = "projB"
            _load_image(app, image_b)
            await pilot.pause()

            statuses = _statuses(app)
            app.set_focus(None)
            await pilot.press("b")
            await pilot.pause()
            return list(statuses), _report_names(workarea / "projB" / "reports")

    statuses, report_files = asyncio.run(_drive())
    refusals = [s for s in statuses if "Before/after report refused" in s]
    assert refusals, f"AT-038d: no surfaced refusal diagnostic; statuses: {statuses}"
    assert "stale" in refusals[0].lower(), refusals[0]
    assert "imgB.s19" in refusals[0], (
        f"AT-038d: the stale diagnostic must name the mismatch: {refusals[0]!r}"
    )
    assert report_files == set(), (
        "AT-038d: a stale cross-project summary must write nothing into B"
    )


# ===========================================================================
# TC-038.3 — composer happy path + regex ownership + symlink refusal +
# ctl-symbol md/html pair consistency (LLR-038.2, S-F4, S-F2 factoring)
# ===========================================================================


def test_tc_038_3_composer_happy_path_and_regex_ownership(tmp_path: Path) -> None:
    """The composer writes the md+html pair under ``<project>/reports/`` with
    its OWN filename scheme; the shared/diff regexes never match it.

    Intent: LLR-038.2 — preconditions pass, ``compare_images`` over two
    SOURCE_EXTERNAL paths, both generators invoked with provenance/linkage +
    the ``before-after-report`` stem; regex ownership mirrors the diff-report
    precedent.
    """
    bas = _bas()
    from s19_app.tui.services.diff_report_service import (
        DIFF_REPORT_FILENAME_REGEX,
        DIFF_REPORT_HTML_FILENAME_REGEX,
    )
    from s19_app.tui.services.report_service import REPORT_FILENAME_REGEX

    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    original = _make_s19_image(tmp_path)
    patched = _make_s19_image(project_dir, name="img-patched_1.s19", patched=True)

    result = bas.compose_before_after_report(
        _summary(saved_path=patched, source_image_path=original),
        original,
        project_dir=project_dir,
        workarea=tmp_path / "wa",
        now_fn=_fixed_clock,
    )

    assert result.written, result.diagnostics
    assert result.md_path.parent == project_dir / "reports"
    assert result.html_path.parent == project_dir / "reports"
    assert result.md_path.name == "20260702T120000Z-before-after-report.md"
    assert result.html_path.name == "20260702T120000Z-before-after-report.html"
    assert bas.BEFORE_AFTER_REPORT_FILENAME_REGEX.match(result.md_path.name)
    assert bas.BEFORE_AFTER_REPORT_HTML_FILENAME_REGEX.match(result.html_path.name)
    # Ownership: the shared and diff-report schemes never match these names.
    assert not DIFF_REPORT_FILENAME_REGEX.match(result.md_path.name)
    assert not DIFF_REPORT_HTML_FILENAME_REGEX.match(result.html_path.name)
    assert not REPORT_FILENAME_REGEX.match(result.md_path.name)

    text = result.md_path.read_text(encoding="utf-8")
    assert "## Before/after provenance" in text
    assert str(original) in text and str(patched) in text
    assert (
        "| 1 | bytes | 0x00000100 | 0x00000102 | applied | standalone | - "
        "| 00 00 \\|..\\| | AA BB \\|..\\| |" in text
    )
    assert "```diff" in text


def test_tc_038_3_symlink_reports_destination_refused(tmp_path: Path) -> None:
    """A symlinked ``reports/`` destination is refused; nothing is written.

    Intent: LLR-038.2 acceptance (S-F4) — cheap containment hardening on the
    write side.
    """
    bas = _bas()
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    try:
        (project_dir / "reports").symlink_to(elsewhere, target_is_directory=True)
    except OSError:
        pytest.skip("symlink creation not permitted on this platform/user")
    original = _make_s19_image(tmp_path)
    patched = _make_s19_image(project_dir, name="p.s19", patched=True)

    result = bas.compose_before_after_report(
        _summary(saved_path=patched, source_image_path=original),
        original,
        project_dir=project_dir,
        workarea=tmp_path / "wa",
    )

    assert not result.written
    assert any("symbolic link" in d.lower() for d in result.diagnostics), (
        result.diagnostics
    )
    assert list(elsewhere.iterdir()) == [], "S-F4: nothing may cross the symlink"


def test_tc_038_3_ctl_symbol_renders_identically_in_md_and_html_pair(
    tmp_path: Path,
) -> None:
    """A ctl-bearing linkage symbol is stripped in BOTH written formats.

    Intent: the increment-3 reviewer recommendation — ``_strip_ctl`` factored
    out of ``_md_cell`` and applied inside the two before/after HTML helpers:
    the md and html files render the same symbol, and the raw control
    character reaches neither file. batch-101 Inc 7 (R-BEFORE-AFTER-REPORT-
    001.21, changed): the control character is no longer removed, it is
    replaced by a visible U+FFFD in BOTH files.
    """
    bas = _bas()
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    original = _make_s19_image(tmp_path)
    patched = _make_s19_image(project_dir, name="p.s19", patched=True)
    summary = _summary(
        saved_path=patched,
        source_image_path=original,
        entries=[_summary_entry(symbol="CTL\x01SYM")],
    )

    result = bas.compose_before_after_report(
        summary,
        original,
        project_dir=project_dir,
        workarea=tmp_path / "wa",
    )

    assert result.written, result.diagnostics
    md_text = result.md_path.read_text(encoding="utf-8")
    html_text = result.html_path.read_text(encoding="utf-8")
    assert "\x01" not in md_text and "\x01" not in html_text
    assert "CTL\ufffdSYM" in md_text and "CTL\ufffdSYM" in html_text
    assert "CTLSYM" not in md_text and "CTLSYM" not in html_text


# ===========================================================================
# TC-038.4 — refusal classes 1-4 + no-project D-3 (LLR-038.4)
# ===========================================================================


def test_tc_038_4_all_refusal_classes_write_no_files(tmp_path: Path) -> None:
    """Every LLR-038.4 refusal class surfaces one diagnostic and writes 0 files.

    Intent: classes (1) no summary, (2) ``saved_path`` ``None``, (3) either
    source missing on disk, (4) stale summary — provenance mismatch and
    out-of-project containment. Never raises; ``reports/`` stays absent/empty.
    """
    bas = _bas()
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    original = _make_s19_image(tmp_path)
    patched = _make_s19_image(project_dir, name="p.s19", patched=True)
    kwargs = dict(project_dir=project_dir, workarea=tmp_path / "wa")

    cases: list[tuple[str, object, Path | None, str]] = [
        ("class 1", None, original, "no applied change summary"),
        (
            "class 2",
            _summary(saved_path=None, source_image_path=original),
            original,
            "no saved patched image",
        ),
        (
            "class 3 (original gone)",
            _summary(saved_path=patched, source_image_path=tmp_path / "gone.s19"),
            tmp_path / "gone.s19",
            "no longer on disk",
        ),
        (
            "class 3 (saved gone)",
            _summary(
                saved_path=project_dir / "gone-patched.s19",
                source_image_path=original,
            ),
            original,
            "no longer on disk",
        ),
        (
            "class 4 (provenance mismatch)",
            _summary(saved_path=patched, source_image_path=patched),
            original,
            "stale",
        ),
    ]
    for label, summary, loaded_path, needle in cases:
        result = bas.compose_before_after_report(summary, loaded_path, **kwargs)
        assert not result.written, label
        assert result.md_path is None and result.html_path is None, label
        assert any(needle in d.lower() for d in result.diagnostics), (
            f"{label}: expected a diagnostic containing {needle!r}, "
            f"got {result.diagnostics}"
        )
        assert _report_names(project_dir / "reports") == set(), label

    # class 4 (containment): saved_path outside the current project dir.
    outside = _make_s19_image(tmp_path, name="outside-patched.s19", patched=True)
    result = bas.compose_before_after_report(
        _summary(saved_path=outside, source_image_path=original),
        original,
        **kwargs,
    )
    assert not result.written
    assert any("outside" in d.lower() for d in result.diagnostics), result.diagnostics
    assert _report_names(project_dir / "reports") == set()


def test_tc_038_4_no_project_refusal_names_manual_ab_path(tmp_path: Path) -> None:
    """No active project -> refusal naming the manual A<->B report path (D-3).

    Intent: LLR-038.4 acceptance / §6.2 D-3 — the workarea save-back survivor
    refuses (no destination) and points the operator at the manual A<->B Diff
    report; nothing is written anywhere under the workarea.
    """
    bas = _bas()
    workarea = tmp_path / ".s19tool" / "workarea"
    workarea.mkdir(parents=True)
    original = _make_s19_image(tmp_path)
    patched = _make_s19_image(workarea, name="img-patched.s19", patched=True)

    result = bas.compose_before_after_report(
        _summary(saved_path=patched, source_image_path=original),
        original,
        project_dir=None,
        workarea=workarea,
    )

    assert not result.written
    assert any(
        "a<->b" in d.lower() and "no active project" in d.lower()
        for d in result.diagnostics
    ), result.diagnostics
    assert list(workarea.rglob("*-before-after-report.*")) == []


# ===========================================================================
# TC-038.5 — inspection: module purity + destination construction
# (LLR-038.5, V-4, S-F3)
# ===========================================================================


def test_tc_038_5_module_imports_no_textual_and_no_logging() -> None:
    """The composer module imports no Textual symbol and performs no logging.

    Intent: LLR-038.2 service purity (V-4 probe form) + LLR-038.5 (F-S-07
    discipline: report body content can never reach the rotating log); the
    destination is constructed from ``REPORTS_DIR_NAME`` under the project
    dir (S-F3 — construction is asserted, not gitignoredness).
    """
    import inspect

    bas = _bas()
    source = inspect.getsource(bas)
    assert "import textual" not in source
    assert "from textual" not in source
    assert "import logging" not in source
    assert "getLogger" not in source
    assert "REPORTS_DIR_NAME" in source, (
        "S-F3: the reports destination must be constructed from the shared "
        "REPORTS_DIR_NAME constant under the active project dir"
    )


# ===========================================================================
# AT-054b — batch-35 Inc-0 byte-identity guard golden (LLR-054.4 / HLR-054)
# ===========================================================================

#: Golden fixtures for the batch-35 byte-identity guards, captured at the
#: batch base revision ``79699a5`` by driving the shipped ``b``-key flow
#: under the environment pin declared in :func:`_drive_bkey_report_pair`
#: (golden home: ``tests/goldens/batch35/`` — canonical form, see
#: :func:`canonical_report_bytes`).
_GOLDEN_DIR = Path(__file__).parent / "goldens" / "batch35"
_AT054B_MD_GOLDEN = _GOLDEN_DIR / "at054b-before-after-report.md"
_AT054B_HTML_GOLDEN = _GOLDEN_DIR / "at054b-before-after-report.html"

#: The LLR-054.4 fixed-clock environment-pin instant (UTC).
_FIXED_REPORT_INSTANT = datetime(2026, 7, 10, 12, 0, 0, tzinfo=timezone.utc)


class _FixedApplyDatetime(datetime):
    """
    Summary:
        ``datetime`` stand-in pinning the ``changes.apply`` stamp clock —
        ``apply_change_document`` defaults to an inline
        ``datetime.now(timezone.utc)`` lambda (``changes/apply.py:313-314``)
        with no module-level ``_default_now`` seam, so the environment pin
        monkeypatches the module's ``datetime`` attribute with this subclass
        (instances stay real ``datetime`` objects, so ``isoformat`` and any
        isinstance check behave identically).

    Args:
        None (classmethod override only).

    Returns:
        None: Class definition.

    Data Flow:
        - ``apply.py:359`` ``timestamp_utc=clock().isoformat()`` ->
          ``ChangeSummary.timestamp_utc`` -> ``BeforeAfterProvenance.
          applied_at_utc`` -> the ``Applied (UTC)`` line in both report
          formats (``diff_report_service.py:378`` / ``:1257``).

    Dependencies:
        Used by:
            - _drive_bkey_report_pair
    """

    @classmethod
    def now(cls, tz=None):  # noqa: ANN001 - datetime.now signature
        """Return the pinned instant (tz-aware when ``tz`` is given)."""
        if tz is None:
            return cls(2026, 7, 10, 12, 0, 0)
        return cls(2026, 7, 10, 12, 0, 0, tzinfo=tz)


def _drive_bkey_report_pair(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> dict[str, bytes]:
    """
    Summary:
        Drive the SHIPPED before/after surface (the AT-038a chain: load
        image, apply one entry through the patch panel, confirm the
        save-back, press key ``b``) under the LLR-054.4 environment pin and
        return the written report files' raw bytes keyed by filename.

    Args:
        tmp_path (Path): Per-test root (app ``base_dir``); the project lives
            at ``.s19tool/workarea/proj`` beneath it.
        monkeypatch (pytest.MonkeyPatch): Applies the environment pin on
            SERVICE module attributes (auto-undone per test):
            ``diff_report_service._default_now`` (the default-clock seam
            BOTH generators resolve when the handler passes no ``now_fn`` —
            ``generate_diff_report``/``generate_diff_report_html``) and
            ``changes.apply.datetime`` (:class:`_FixedApplyDatetime`, the
            apply-stamp clock).

    Returns:
        dict[str, bytes]: ``{filename: raw bytes}`` for every file under
        ``<project>/reports/`` after the ``b`` press.

    Data Flow:
        - pin clocks -> pilot drive (patch apply -> save-back confirm ->
          key ``b``) -> handler writes MD+HTML pair -> raw bytes read back
          from disk for the golden comparison.

    Dependencies:
        Uses:
            - _make_s19_image / _load_image / _drive_apply
            - _FixedApplyDatetime / _FIXED_REPORT_INSTANT
        Used by:
            - test_at_054b_no_filter_bkey_report_pair_byte_identical_to_golden
            - the batch-35 golden-capture procedure (increment-000)
    """
    import s19_app.tui.changes.apply as apply_module
    from s19_app.tui.services import diff_report_service

    monkeypatch.setattr(
        diff_report_service, "_default_now", lambda: _FIXED_REPORT_INSTANT
    )
    monkeypatch.setattr(apply_module, "datetime", _FixedApplyDatetime)

    from textual.widgets import Button

    image_path = _make_s19_image(tmp_path)

    async def _drive() -> dict[str, bytes]:
        app = S19TuiApp(base_dir=tmp_path)
        project_dir = tmp_path / ".s19tool" / "workarea" / "proj"
        reports_dir = project_dir / "reports"
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            project_dir.mkdir(parents=True, exist_ok=True)
            app.current_project = "proj"
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            await _drive_apply(app, pilot)
            app.query_one("#patch_saveback_confirm_button", Button).press()
            await pilot.pause()
            app.set_focus(None)
            await pilot.press("b")
            await pilot.pause()
            return {
                p.name: p.read_bytes()
                for p in reports_dir.iterdir()
                if p.is_file()
            }

    return asyncio.run(_drive())


def test_at_054b_no_filter_bkey_report_pair_byte_identical_to_golden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AT-054b / LLR-054.4 (HLR-054): with NO filter selected, the shipped
    ``b``-key flow writes an MD+HTML pair byte-identical to the goldens
    captured at the batch base revision ``79699a5`` under the declared
    environment pin.

    Intent: the batch-35 guard golden — every later increment must keep the
    unfiltered before/after output byte-for-byte untouched; any generator
    byte drift flips this equality RED.

    Environment pin (test-side monkeypatch on SERVICE module attributes,
    never a shipped-path change):
    - ``s19_app.tui.services.diff_report_service._default_now`` -> fixed
      2026-07-10T12:00:00Z — the default-clock seam BOTH generators resolve
      when the handler passes no ``now_fn`` (``app.py`` passes none;
      ``before_after_service`` forwards ``now_fn=None`` untouched).
    - ``s19_app.tui.changes.apply.datetime`` -> :class:`_FixedApplyDatetime`
      — the apply-stamp clock (inline default at ``apply.py:313-314``, no
      ``_default_now`` symbol exists there) whose stamp is printed as the
      ``Applied (UTC)`` report line.
    Comparison runs on :func:`canonical_report_bytes` (CRLF undo +
    per-run tmp-root tokenization); all other bytes are compared exact.
    Goldens: ``tests/goldens/batch35/at054b-before-after-report.{md,html}``.
    Double-proof (batch-24 control): a one-byte golden perturbation makes
    this AT RED — captured in increment-000.md.
    """
    written = _drive_bkey_report_pair(tmp_path, monkeypatch)

    md_name = "20260710T120000Z-before-after-report.md"
    html_name = "20260710T120000Z-before-after-report.html"
    assert sorted(written) == [html_name, md_name], (
        f"AT-054b: expected exactly the pinned-clock MD+HTML pair, "
        f"got {sorted(written)}"
    )

    for label, name, golden_path in (
        ("md", md_name, _AT054B_MD_GOLDEN),
        ("html", html_name, _AT054B_HTML_GOLDEN),
    ):
        assert golden_path.is_file(), (
            f"AT-054b: golden fixture missing: {golden_path} (captured in "
            f"batch-35 increment-000 at base revision 79699a5)"
        )
        observed = canonical_report_bytes(written[name], tmp_path)
        golden = canonical_report_bytes(golden_path.read_bytes())
        assert observed == golden, (
            f"AT-054b: unfiltered {label} report bytes drifted from golden "
            f"{golden_path.name} (LLR-054.4 byte-identity, canonical form)"
        )


# ===========================================================================
# TC-311 — batch-35 Inc-2 composer plumbing (LLR-054.1)
# ===========================================================================


def _resolved_matcher(symbols=(), addresses=(), name="cal-filter.json"):
    """Resolved ``ReportFilterMatcher`` via the public parse+resolve API.

    ``name`` is passed to ``resolve_report_filter(..., source_name=name)``,
    which stamps the declared ``ReportFilterMatcher.source_name`` field the
    audit header reads (batch-41 retired the earlier frozen-dataclass
    attribute bypass now that the field and the resolver param exist).
    """
    import json

    from s19_app.tui.services.report_filter import (
        parse_report_filter,
        resolve_report_filter,
    )

    doc = json.dumps(
        {
            "format": "s19app-report-filter",
            "version": "1.0",
            "include": {
                "symbols": list(symbols),
                "addresses": [
                    {"start": start, "end": end} for start, end in addresses
                ],
            },
        }
    )
    flt, errors = parse_report_filter(doc)
    assert errors == []
    return resolve_report_filter(flt, [], [], source_name=name)


def test_tc311_composer_forwards_matcher_filtered_output_both_formats(
    tmp_path: Path,
) -> None:
    """TC-311 / LLR-054.1: ``compose_before_after_report`` forwards the
    resolved matcher into BOTH generators — the written MD and HTML each
    carry the audit header, keep the matching linkage row, and drop the
    non-matching one.

    Threshold: audit header + filter name + matching symbol present in both
    formats; the non-matching symbol absent from both.
    """
    bas = _bas()
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    original = _make_s19_image(tmp_path)
    patched = _make_s19_image(project_dir, name="img-patched_1.s19", patched=True)
    summary = _summary(
        saved_path=patched,
        source_image_path=original,
        entries=[
            _summary_entry(symbol="CAL_KEEP"),
            ChangeSummaryEntry(
                entry_type="bytes",
                address_start=0x900,
                address_end=0x902,
                before_bytes=(0x00, 0x00),
                after_bytes=(0xCC, 0xDD),
                disposition="applied",
                linkage="standalone",
                linkage_symbol="OTHER_DROP",
            ),
        ],
    )
    matcher = _resolved_matcher(
        symbols=["CAL_KEEP"], addresses=[(0x100, 0x102)]
    )

    result = bas.compose_before_after_report(
        summary,
        original,
        project_dir=project_dir,
        workarea=tmp_path / "wa",
        now_fn=_fixed_clock,
        report_filter=matcher,
    )

    assert result.written, result.diagnostics
    md_text = result.md_path.read_text(encoding="utf-8")
    html_text = result.html_path.read_text(encoding="utf-8")
    # batch-101 Inc 7 (R-CMP-004.9.1): the Markdown file writes the filter
    # name and the symbols as report-safe text; the HTML file keeps the raw
    # spelling (R-CMP-004.8). Every negative checks BOTH spellings (F-E3-2).
    for text, spelling in ((md_text, "md"), (html_text, "html")):
        escaped = spelling == "md"
        assert "Report filter applied" in text
        assert ("cal-filter\\.json" if escaped else "cal-filter.json") in text
        assert ("CAL\\_KEEP" if escaped else "CAL_KEEP") in text
        assert "OTHER_DROP" not in text and "OTHER\\_DROP" not in text


def test_tc311_no_filter_generator_kwargs_shape_is_todays(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-311 / LLR-054.1 (F-01 kwargs pin): without the kwarg the composer
    calls both generators with EXACTLY today's kwargs shape — no
    ``report_filter`` key, no ``a2l_records``/``mac_records`` ever; with a
    matcher, ``report_filter`` is the ONLY added key on both calls.

    Byte-level no-filter arm: AT-054b (the Inc-0 golden) IS the byte pin —
    this node pins the call shape at the composer seam.
    """
    from s19_app.tui.services.diff_report_service import DiffReportResult

    bas = _bas()
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    original = _make_s19_image(tmp_path)
    patched = _make_s19_image(project_dir, name="p.s19", patched=True)
    summary = _summary(saved_path=patched, source_image_path=original)

    captured: list[tuple[str, dict]] = []

    def _fake(fmt: str):
        def _generator(comparison, **kwargs):
            captured.append((fmt, kwargs))
            return DiffReportResult(
                path=project_dir / "reports" / f"fake.{fmt}",
                written=True,
                diagnostics=[],
            )

        return _generator

    monkeypatch.setattr(bas, "generate_diff_report", _fake("md"))
    monkeypatch.setattr(bas, "generate_diff_report_html", _fake("html"))

    todays_keys = {
        "mem_map_a",
        "mem_map_b",
        "project_dir",
        "provenance",
        "linkage_entries",
        "filename_stem",
        "now_fn",
    }

    result = bas.compose_before_after_report(
        summary,
        original,
        project_dir=project_dir,
        workarea=tmp_path / "wa",
    )
    assert result.written
    assert [fmt for fmt, _ in captured] == ["md", "html"]
    for fmt, kwargs in captured:
        assert set(kwargs) == todays_keys, (
            f"no-filter {fmt} kwargs drifted from today's shape: {set(kwargs)}"
        )
        assert kwargs["filename_stem"] == "before-after-report"

    captured.clear()
    matcher = _resolved_matcher(addresses=[(0x100, 0x102)])
    result = bas.compose_before_after_report(
        summary,
        original,
        project_dir=project_dir,
        workarea=tmp_path / "wa",
        report_filter=matcher,
    )
    assert result.written
    for fmt, kwargs in captured:
        assert set(kwargs) == todays_keys | {"report_filter"}, fmt
        assert kwargs["report_filter"] is matcher


# ===========================================================================
# AT-061a — persistent before/after-report control (US-061, HLR-061)
# ===========================================================================


def test_at_061a_persistent_control_survives_then_writes_pair_and_clears(
    tmp_path: Path,
) -> None:
    """Save-back reveals a persistent report control that survives an unrelated
    action, writes the same report pair on activation, and hides on a new load.

    Intent: HLR-061 / LLR-061.1-.3 acceptance through the shipped Patch Editor
    surface. After a successful save-back (the path that today fires only the
    transient ``notify``), a persistent, queryable control
    (``#patch_before_after_button`` inside the revealed ``#patch_before_after_row``)
    is shown. Activating it routes to the EXISTING ``action_before_after_report``
    writer — the same ``reports/*.md`` + ``*.html`` pair the ``b`` accelerator
    produces — and the reread ``*.md`` carries real before/after CONTENT (a Run
    diff heading + the provenance header), not merely "a file was written" (C-10).

    Persistence proxy (Q-06): persistence is proven STRUCTURALLY — the control is
    a durable ``.hidden``-reveal widget that stays queryable and un-hidden across
    an unrelated action + re-render, distinguishing it from a ``notify`` Toast.
    This proxy asserts widget durability, NOT the notify wall-clock TTL.

    Activation mechanism: the control is activated through the real button-press
    dispatch (``Button.press`` → ``on_button_pressed`` → ``BeforeAfterReportRequested``
    → ``action_before_after_report``) — the codebase-wide button idiom (there is no
    ``pilot.click`` precedent in the suite). It is NOT a direct proxy call to
    ``action_before_after_report``; the message routing is exercised end-to-end.

    Boundary arm (LLR-061.3 / A-04): after a subsequent document load the control
    is re-hidden — a stale "report ready" offer must not persist once the editing
    context (``last_summary``) has cleared.

    Counterfactual (RED, C-20): pre-implementation there is no
    ``#patch_before_after_row`` widget — the queryable-present assert fails, so
    the transient-only notify cannot satisfy this node.
    """
    from textual.css.query import NoMatches
    from textual.widgets import Button, Input

    image_path = _make_s19_image(tmp_path)

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        project_dir = tmp_path / ".s19tool" / "workarea" / "proj"
        reports_dir = project_dir / "reports"
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            project_dir.mkdir(parents=True, exist_ok=True)
            app.current_project = "proj"
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            await _drive_apply(app, pilot)

            # Before the save-back the persistent control must be hidden.
            row = panel.query_one("#patch_before_after_row")
            outcomes["hidden_before_saveback"] = row.has_class("hidden")

            app.query_one("#patch_saveback_confirm_button", Button).press()
            await pilot.pause()
            outcomes["revealed_after_saveback"] = not panel.query_one(
                "#patch_before_after_row"
            ).has_class("hidden")

            # Persistence proxy: an unrelated action + re-render must NOT drop
            # the control (a notify Toast would be gone).
            _set_entry_inputs(app, address="0x108", bytes_text="CC DD")
            panel.request_action("add_entry")
            await pilot.pause()
            button = panel.query_one("#patch_before_after_button", Button)
            outcomes["queryable_after_unrelated_action"] = not panel.query_one(
                "#patch_before_after_row"
            ).has_class("hidden")

            # Activate through the real button-press dispatch (not a proxy call).
            statuses = _statuses(app)
            before = _report_names(reports_dir)
            button.press()
            await pilot.pause()
            outcomes["new_files"] = sorted(_report_names(reports_dir) - before)
            outcomes["statuses"] = list(statuses)

            # Clear-on-context boundary: a new load re-hides the control.
            (tmp_path / "changes.json").write_text(
                '{"version": 2, "changes": []}', encoding="utf-8"
            )
            app.query_one("#patch_doc_path_input", Input).value = str(
                tmp_path / "changes.json"
            )
            panel.request_action("load_doc")
            await pilot.pause()
            try:
                outcomes["hidden_after_new_load"] = panel.query_one(
                    "#patch_before_after_row"
                ).has_class("hidden")
            except NoMatches:  # pragma: no cover - row must persist as a widget
                outcomes["hidden_after_new_load"] = True
        return outcomes

    outcomes = asyncio.run(_drive())

    assert outcomes["hidden_before_saveback"], (
        "AT-061a: the report control must be hidden before any save-back"
    )
    assert outcomes["revealed_after_saveback"], (
        "AT-061a: a successful save-back must reveal the persistent control"
    )
    assert outcomes["queryable_after_unrelated_action"], (
        "AT-061a: the control must survive an unrelated action (persistence "
        "proxy) — a transient notify would be gone"
    )

    new_files = outcomes["new_files"]
    md_new = [n for n in new_files if n.endswith(".md")]
    html_new = [n for n in new_files if n.endswith(".html")]
    assert len(new_files) == 2 and len(md_new) == 1 and len(html_new) == 1, (
        f"AT-061a: activating the control must write one md + one html pair, "
        f"got {new_files}; statuses: {outcomes['statuses']}"
    )
    assert _MD_NAME.match(md_new[0]) and _HTML_NAME.match(html_new[0])

    written = [
        s for s in outcomes["statuses"] if "Before/after report written" in s
    ]
    assert len(written) == 1, (
        f"AT-061a: exactly one surfaced written-status line expected, "
        f"got {outcomes['statuses']}"
    )
    surfaced_md = written[0].split("Before/after report written:", 1)[1].split(
        "|", 1
    )[0].strip()

    # C-12: re-read the HANDLER-PRODUCED md off disk and assert real content.
    text = Path(surfaced_md).read_text(encoding="utf-8")
    assert _PROVENANCE_BEFORE.search(text) is not None, text[:800]
    assert "### Run 0x00000100-0x00000102 (changed)" in text, (
        "AT-061a: the reread report must carry the before/after Run diff heading"
    )

    assert outcomes["hidden_after_new_load"], (
        "AT-061a: a subsequent document load must re-hide the control "
        "(clear-on-context, LLR-061.3)"
    )


# ===========================================================================
# TC-330 — reveal/hide state machine for the persistent control (LLR-061.1)
# ===========================================================================


def test_tc330_before_after_row_reveal_hide_state_machine(
    tmp_path: Path,
) -> None:
    """White-box: the ``#patch_before_after_row`` starts hidden, reveals via
    ``show_before_after_prompt`` and re-hides via ``hide_before_after_prompt``,
    and its button posts a routed ``BeforeAfterReportRequested`` message.

    Intent: LLR-061.1 state machine — the control is a persistent
    ``.hidden``-reveal widget (mirroring ``show_save_prompt`` /
    ``hide_save_prompt``), and pressing its button routes to
    ``action_before_after_report`` (asserted by capturing the invocation).
    """
    from textual.widgets import Button

    image_path = _make_s19_image(tmp_path)

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        (tmp_path / ".s19tool" / "workarea" / "proj").mkdir(
            parents=True, exist_ok=True
        )
        app.current_project = "proj"
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            row = panel.query_one("#patch_before_after_row")
            outcomes["hidden_default"] = row.has_class("hidden")

            panel.show_before_after_prompt()
            await pilot.pause()
            outcomes["revealed"] = not row.has_class("hidden")

            panel.hide_before_after_prompt()
            await pilot.pause()
            outcomes["hidden_again"] = row.has_class("hidden")

            # Button press routes to the single report writer (not duplicated).
            calls: list[int] = []
            original = app.action_before_after_report
            app.action_before_after_report = lambda: (  # type: ignore[method-assign]
                calls.append(1),
                original(),
            )[1]
            panel.show_before_after_prompt()
            await pilot.pause()
            panel.query_one("#patch_before_after_button", Button).press()
            await pilot.pause()
            outcomes["routed_calls"] = len(calls)
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["hidden_default"], "TC-330: row must be hidden by default"
    assert outcomes["revealed"], "TC-330: show_before_after_prompt must reveal"
    assert outcomes["hidden_again"], "TC-330: hide_before_after_prompt must hide"
    assert outcomes["routed_calls"] == 1, (
        "TC-330: pressing the button must invoke action_before_after_report once"
    )


# ===========================================================================
# batch-101 Inc 7 - the before/after report names itself and its inputs
# (F-42), carries whole hex windows (F6-1), writes atomically (S-3).
# Written from the approved requirements and test cases only (independent
# tester). Expected values are literals spelled out from the requirement text.
# ===========================================================================

#: The canon text of R-BEFORE-AFTER-REPORT-001.11 (the no-project refusal).
_NO_PROJECT_REASON = (
    "No active project - the before/after report needs a project reports/ "
    "destination; use the manual A<->B Diff report (key 7) with an explicit "
    "destination instead."
)

#: A 2-tag A2L payload: CAL_A at 0x100 (inside the 16-byte test image) and
#: CAL_B at 0x9000 (outside it).
_TWO_TAG_A2L = {
    "sections": [],
    "errors": [],
    "tags": [
        {"name": "CAL_A", "address": 0x100, "length": 1},
        {"name": "CAL_B", "address": 0x9000, "length": 1},
    ],
}


def _compose_texts(tmp_path: Path, **kwargs) -> tuple:
    """Run the composer over the standard fixture; return ``(result,
    md_text, html_text)`` (texts are ``""`` when nothing was written)."""
    bas = _bas()
    project_dir = tmp_path / "proj"
    project_dir.mkdir(exist_ok=True)
    original = _make_s19_image(tmp_path)
    patched = _make_s19_image(project_dir, name="img-patched.s19", patched=True)
    result = bas.compose_before_after_report(
        _summary(saved_path=patched, source_image_path=original),
        original,
        project_dir=project_dir,
        workarea=tmp_path / "wa",
        now_fn=_fixed_clock,
        **kwargs,
    )
    if not result.written:
        return result, "", ""
    return (
        result,
        result.md_path.read_text(encoding="utf-8"),
        result.html_path.read_text(encoding="utf-8"),
    )


def _drive_bkey_texts(
    tmp_path: Path, *, a2l_tags=None, project: bool = True, mac_text=None
) -> dict:
    """Drive the shipped chain (load, apply, confirm save-back, key ``b``)
    and return the written ``{file name: text}`` pairs, the captured status
    lines, the four painted status-log lines and every before/after file
    found anywhere under ``tmp_path``. ``a2l_tags`` loads an A2L payload with
    those tags; ``mac_text`` writes a ``.mac`` file and loads it over the
    image through the app's own MAC loader (E5 C-4); ``project=False``
    leaves no project open."""
    from textual.widgets import Button

    image_path = _make_s19_image(tmp_path)

    async def _drive() -> dict:
        app = S19TuiApp(base_dir=tmp_path)
        project_dir = tmp_path / ".s19tool" / "workarea" / "proj"
        reports_dir = project_dir / "reports"
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            if project:
                project_dir.mkdir(parents=True, exist_ok=True)
                app.current_project = "proj"
            _load_image(app, image_path)
            if mac_text is not None:
                mac_path = tmp_path / "tags.mac"
                mac_path.write_text(mac_text, encoding="utf-8")
                app.current_file = app._merge_mac_with_existing_primary(
                    app._load_mac_file(mac_path), app.current_file
                )
            if a2l_tags is not None:
                app.current_a2l_data = {
                    "sections": [], "errors": [], "tags": list(a2l_tags),
                }
            app.action_show_screen("patch")
            await pilot.pause()
            await _drive_apply(app, pilot)
            app.query_one("#patch_saveback_confirm_button", Button).press()
            await pilot.pause()
            statuses = _statuses(app)
            app.set_focus(None)
            await pilot.press("b")
            await app.workers.wait_for_complete()
            await pilot.pause()
            files = {}
            if reports_dir.is_dir():
                files = {
                    p.name: p.read_text(encoding="utf-8")
                    for p in reports_dir.iterdir()
                    if p.is_file()
                }
            return {
                "files": files,
                "statuses": list(statuses),
                "listing": (
                    sorted(p.name for p in reports_dir.iterdir())
                    if reports_dir.is_dir()
                    else None
                ),
                "painted": [
                    str(app.query_one(f"#log_line_{index}").render())
                    for index in range(1, 5)
                ],
                "found": sorted(
                    p.name for p in tmp_path.rglob("*-before-after-report.*")
                ),
            }

    return asyncio.run(_drive())


def _bkey_md(outcome: dict) -> str:
    names = [n for n in outcome["files"] if n.endswith(".md")]
    assert len(names) == 1, (sorted(outcome["files"]), outcome["statuses"])
    return outcome["files"][names[0]]


# ----- F-42: the title ------------------------------------------------------


def test_r_before_after_report_001_32_1_markdown_title(tmp_path: Path) -> None:
    """The composer's Markdown file starts with ``# Before/after report``."""
    result, md_text, _ = _compose_texts(tmp_path)
    assert result.written, result.diagnostics
    assert md_text.splitlines()[0] == "# Before/after report"
    assert "# Diff report" not in md_text


def test_r_before_after_report_001_33_1_html_page_title(tmp_path: Path) -> None:
    """The HTML head holds exactly one ``<title>Before/after report</title>``
    and no ``<title>Diff report</title>``."""
    result, _, html_text = _compose_texts(tmp_path)
    assert result.written, result.diagnostics
    assert html_text.count("<title>Before/after report</title>") == 1
    assert html_text.count("<title>Diff report</title>") == 0


def test_r_before_after_report_001_34_1_html_heading(tmp_path: Path) -> None:
    """The first ``<h1>`` of the HTML file is ``Before/after report``."""
    result, _, html_text = _compose_texts(tmp_path)
    assert result.written, result.diagnostics
    h1_matches = re.findall(r"<h1>(.*?)</h1>", html_text)
    assert h1_matches and h1_matches[0] == "Before/after report"
    assert "<h1>Diff report</h1>" not in html_text


# ----- F-42: the artifact lines and the Symbols column ----------------------


def test_r_before_after_report_001_35_1_artifact_lines_use_loaded_a2l_and_mac(
    tmp_path: Path,
) -> None:
    """With the loaded A2L and MAC handed to the composer, both images'
    artifact lines read ``summary=both; a2l=used (1/2); mac=used (1/1)`` in
    both files (2/2 lines each)."""
    result, md_text, html_text = _compose_texts(
        tmp_path,
        a2l_data=_TWO_TAG_A2L,
        a2l_records=[{"name": "CAL_A", "address": 0x100}],
        mac_records=[{"name": "CAL_M", "address": 0x102}],
    )
    assert result.written, result.diagnostics
    tail = "summary=both; a2l=used (1/2); mac=used (1/1)"
    for who in ("A", "B"):
        assert f"- Image {who} artifacts: {tail}" in md_text.splitlines()
        assert f'<span class="prov-v">Image {who} artifacts: {tail}</span>' in html_text


def test_r_cmp_003_2_2_composer_without_a2l_is_absent(tmp_path: Path) -> None:
    """Nothing loaded: both artifact lines of both files read ``a2l=absent;
    mac=absent`` (an absent artifact is not an unused one)."""
    result, md_text, html_text = _compose_texts(tmp_path)
    assert result.written, result.diagnostics
    tail = "summary=none; a2l=absent; mac=absent"
    for who in ("A", "B"):
        assert f"- Image {who} artifacts: {tail}" in md_text.splitlines()
        assert f'<span class="prov-v">Image {who} artifacts: {tail}</span>' in html_text


def test_r_before_after_report_001_24_1_symbols_from_loaded_a2l(
    tmp_path: Path,
) -> None:
    """The run row of the patched bytes names the A2L tag whose address lies
    in the run: Markdown ``CAL\\_A`` (escaped), HTML ``CAL_A``."""
    result, md_text, html_text = _compose_texts(
        tmp_path, a2l_records=[{"name": "CAL_A", "address": 0x100}]
    )
    assert result.written, result.diagnostics
    assert "| 0x00000100 | 0x00000102 | 2 | changed | CAL\\_A |" in md_text
    html_row = next(
        ln for ln in html_text.splitlines() if "<td>0x00000100</td>" in ln
        and "changed" in ln
    )
    assert html_row.endswith("<td>CAL_A</td></tr>")


def test_r_before_after_report_001_24_2_a2l_and_mac_names_share_the_cell(
    tmp_path: Path,
) -> None:
    """A tag and a MAC record that both lie in the run are listed in one
    cell, A2L first."""
    result, md_text, html_text = _compose_texts(
        tmp_path,
        a2l_records=[{"name": "CAL_A", "address": 0x100}],
        mac_records=[{"name": "CAL_M", "address": 0x101}],
    )
    assert result.written, result.diagnostics
    assert (
        "| 0x00000100 | 0x00000102 | 2 | changed | CAL\\_A, CAL\\_M |" in md_text
    )
    assert "<td>CAL_A, CAL_M</td>" in html_text


def test_r_before_after_report_001_35_2_bkey_artifact_lines(
    tmp_path: Path,
) -> None:
    """Key ``b`` with an A2L loaded: both Markdown artifact lines read
    ``a2l=used (k/2)`` with k >= 1, n = 2 being the loaded A2L's tags with an
    address (the composer is fed the session's A2L)."""
    outcome = _drive_bkey_texts(tmp_path, a2l_tags=_TWO_TAG_A2L["tags"])
    md_text = _bkey_md(outcome)
    for who in ("A", "B"):
        line = next(
            ln for ln in md_text.splitlines()
            if ln.startswith(f"- Image {who} artifacts:")
        )
        match = re.search(r"a2l=used \((\d+)/2\)", line)
        assert match and int(match.group(1)) >= 1, line


def test_r_cmp_003_2_1_bkey_no_mac_is_absent(tmp_path: Path) -> None:
    """Key ``b`` with an A2L but no MAC file loaded: both artifact lines read
    ``mac=absent`` (never ``mac=unused (0/0)``) while the A2L is used."""
    outcome = _drive_bkey_texts(tmp_path, a2l_tags=_TWO_TAG_A2L["tags"])
    md_text = _bkey_md(outcome)
    lines = [
        ln for ln in md_text.splitlines() if "artifacts: summary=" in ln
    ]
    assert len(lines) == 2, lines
    for line in lines:
        assert "mac=absent" in line, line
        assert "mac=unused" not in line, line
        assert "a2l=used" in line, line


def test_r_before_after_report_001_24_3_bkey_symbols(tmp_path: Path) -> None:
    """Key ``b`` with an A2L loaded: the Symbols cell of the run that holds
    the tag's address names it."""
    outcome = _drive_bkey_texts(tmp_path, a2l_tags=_TWO_TAG_A2L["tags"])
    md_text = _bkey_md(outcome)
    assert "| 0x00000100 | 0x00000102 | 2 | changed | CAL\\_A |" in md_text


# ----- R-BEFORE-AFTER-REPORT-001.11: the exact no-project reason ------------


def test_r_before_after_report_001_11_1_no_project_reason_exact_text(
    tmp_path: Path,
) -> None:
    """No project open: the composer refuses with exactly the canon reason
    and writes nothing."""
    bas = _bas()
    workarea = tmp_path / ".s19tool" / "workarea"
    workarea.mkdir(parents=True)
    original = _make_s19_image(tmp_path)
    patched = _make_s19_image(workarea, name="img-patched.s19", patched=True)

    result = bas.compose_before_after_report(
        _summary(saved_path=patched, source_image_path=original),
        original,
        project_dir=None,
        workarea=workarea,
    )

    assert result.written is False
    assert result.diagnostics == [_NO_PROJECT_REASON]
    assert list(tmp_path.rglob("*-before-after-report.*")) == []


def test_r_before_after_report_001_11_2_bkey_no_project_status(
    tmp_path: Path,
) -> None:
    """Key ``b`` with no project open: the status is ``Before/after report
    refused: `` followed by the whole canon reason, and no report file
    exists anywhere."""
    outcome = _drive_bkey_texts(tmp_path, project=False)
    assert "Before/after report refused: " + _NO_PROJECT_REASON in (
        outcome["statuses"]
    ), outcome["statuses"]
    assert outcome["found"] == []


# ----- R-CMP-004.14/5: the before/after report is whole too -----------------


def test_r_cmp_004_14_5_before_after_report_whole(tmp_path: Path) -> None:
    """A fully changed 8,960-byte run (0x100 .. 0x23FF): window 0xC0 .. 0x2400
    holds 564 rows in the diff block (``-`` and ``+``), in the A block and in
    the B block of the Markdown file and in both HTML panes, with no cap
    line in either file."""
    from tests.test_diff_report_service import (
        _cap_lines, _html_pre_blocks, _md_fences, _oracle_rows,
        _rows_with_prefix,
    )

    bas = _bas()
    project_dir = tmp_path / "proj"
    project_dir.mkdir()
    length = 0x2300
    before = {0x100 + i: 0x11 for i in range(length)}
    after = {0x100 + i: 0x22 for i in range(length)}
    original = tmp_path / "big.s19"
    original.write_text(
        emit_s19_from_mem_map(before, [(0x100, 0x100 + length)]), encoding="ascii"
    )
    patched = project_dir / "big-patched.s19"
    patched.write_text(
        emit_s19_from_mem_map(after, [(0x100, 0x100 + length)]), encoding="ascii"
    )

    result = bas.compose_before_after_report(
        _summary(saved_path=patched, source_image_path=original),
        original,
        project_dir=project_dir,
        workarea=tmp_path / "wa",
        now_fn=_fixed_clock,
    )

    assert result.written, result.diagnostics
    md_text = result.md_path.read_text(encoding="utf-8")
    html_text = result.html_path.read_text(encoding="utf-8")
    expected_a = _oracle_rows(before, 0xC0, 0x2400)
    expected_b = _oracle_rows(after, 0xC0, 0x2400)
    assert len(expected_a) == 564
    blocks = _md_fences(md_text)
    assert [opener for opener, _ in blocks] == ["```diff", "```text", "```text"]
    assert _rows_with_prefix(blocks[0][1], "-") == expected_a
    assert _rows_with_prefix(blocks[0][1], "+") == expected_b
    assert blocks[1][1] == expected_a
    assert blocks[2][1] == expected_b
    panes = _html_pre_blocks(html_text)
    assert [len(p) for p in panes] == [564, 564]
    assert _cap_lines(md_text) == [] and _cap_lines(html_text) == []


# ----- R-CMP-005.16 / .17: the composer leaves no partial or orphan file ----


def test_r_cmp_005_16_4_before_after_failed_write_leaves_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The composer's HTML write failing half way: the error propagates and
    ``reports/`` holds no ``.md``, no ``.html`` and no ``.part`` file."""
    from tests.test_diff_report_service import _inject_half_write

    hit = _inject_half_write(monkeypatch, "-before-after-report.html")
    with pytest.raises(OSError, match="disk full"):
        _compose_texts(tmp_path)

    assert hit, "the injected failure was never reached (write path changed)"
    reports = tmp_path / "proj" / "reports"
    assert sorted(p.name for p in reports.iterdir()) == []


def test_r_cmp_005_17_2_before_after_html_failure_removes_markdown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The HTML generator raising, then refusing, after the Markdown file was
    written: the raise propagates / the refusal is returned, and in both
    arms no ``-before-after-report.md`` is left."""
    from s19_app.tui.services.diff_report_service import DiffReportResult

    bas = _bas()
    reports = tmp_path / "proj" / "reports"

    def _raising(*_a, **_k):
        raise RuntimeError("x")

    monkeypatch.setattr(bas, "generate_diff_report_html", _raising)
    with pytest.raises(RuntimeError, match="x"):
        _compose_texts(tmp_path)
    assert sorted(p.name for p in reports.iterdir()) == []

    def _refusing(*_a, **_k):
        return DiffReportResult(path=None, written=False, diagnostics=["nope"])

    monkeypatch.setattr(bas, "generate_diff_report_html", _refusing)
    result, _, _ = _compose_texts(tmp_path)
    assert result.written is False
    assert "nope" in " ".join(result.diagnostics)
    assert sorted(p.name for p in reports.iterdir()) == []


# ----- E5 corrective pass (C-3, C-4): black-box key-``b`` cases ---------------

#: A MAC file with one record inside the 16-byte test image (``CAL_M`` at
#: 0x101) and one outside it (``CAL_N`` at 0x9000).
_TWO_RECORD_MAC = "; E5 C-4\nCAL_M=101\nCAL_N=9000\n"

#: The width of the ``run_test`` terminal used by ``_drive_bkey_texts``; a
#: status-log line is painted cut to this width.
_BKEY_WIDTH = 120


def test_r_before_after_report_001_35_3_bkey_loaded_mac_is_used(
    tmp_path: Path,
) -> None:
    """Key ``b`` with an A2L and a MAC file loaded (E5 C-3 / C-4 R-1): the
    app forwards the loaded MAC, so both artifact lines of both files read
    ``summary=both; a2l=used (1/2); mac=used (1/2)``, the run's Symbols cell
    names the A2L tag and the MAC record, and the painted status is the
    written-pair line.

    Traces: US-BAR-1.
    """
    outcome = _drive_bkey_texts(
        tmp_path, a2l_tags=_TWO_TAG_A2L["tags"], mac_text=_TWO_RECORD_MAC
    )
    names = outcome["listing"]
    assert names is not None and len(names) == 2, names
    md_name, html_name = sorted(names, key=lambda n: not n.endswith(".md"))
    assert _MD_NAME.match(md_name) and _HTML_NAME.match(html_name), names
    md_text = outcome["files"][md_name]
    html_text = outcome["files"][html_name]
    tail = "summary=both; a2l=used (1/2); mac=used (1/2)"
    for who in ("A", "B"):
        assert f"- Image {who} artifacts: {tail}" in md_text.splitlines()
        assert f'<span class="prov-v">Image {who} artifacts: {tail}</span>' in html_text
    assert (
        "| 0x00000100 | 0x00000102 | 2 | changed | CAL\\_A, CAL\\_M |" in md_text
    )
    assert "<td>CAL_A, CAL_M</td>" in html_text
    reports =tmp_path / ".s19tool" / "workarea" / "proj" / "reports"
    status = (
        f"Before/after report written: {reports / md_name} "
        f"| {reports / html_name}"
    )
    assert status in outcome["statuses"], outcome["statuses"]
    assert status[:_BKEY_WIDTH] in outcome["painted"], outcome["painted"]


def test_r_cmp_005_16_3_bkey_failed_write_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Key ``b`` with the HTML file's write failing half way (E5 C-3 / C-4,
    R-CMP-005.16 status clause): the painted status is exactly
    ``Before/after report failed: OSError: disk full`` and ``reports/`` holds
    no report and no ``.part`` file (the Markdown file was written and
    removed, so the folder exists)."""
    from tests.test_diff_report_service import _inject_half_write

    hit = _inject_half_write(monkeypatch, "-before-after-report.html")
    outcome = _drive_bkey_texts(tmp_path)

    assert hit, "the injected failure was never reached (write path changed)"
    status = "Before/after report failed: OSError: disk full"
    assert status in outcome["statuses"], outcome["statuses"]
    assert status in outcome["painted"], outcome["painted"]
    assert outcome["listing"] == []
    assert outcome["found"] == []


@pytest.mark.parametrize("arm", ["raise", "refuse"])
def test_r_cmp_005_17_3_bkey_html_failure_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arm: str
) -> None:
    """Key ``b`` with the HTML generator raising, then refusing, after the
    Markdown file was written (E5 C-3 / C-4 R-3, R-CMP-005.17 and
    R-BEFORE-AFTER-REPORT-001.17): the painted status is exactly
    ``Before/after report failed: RuntimeError: x`` / ``Before/after report
    refused: nope`` and no ``.md`` or ``.html`` is left in ``reports/``."""
    from s19_app.tui.services.diff_report_service import DiffReportResult

    bas = _bas()

    def _raising(*_a, **_k):
        raise RuntimeError("x")

    def _refusing(*_a, **_k):
        return DiffReportResult(path=None, written=False, diagnostics=["nope"])

    monkeypatch.setattr(
        bas, "generate_diff_report_html", _raising if arm == "raise" else _refusing
    )
    outcome = _drive_bkey_texts(tmp_path)

    status = {
        "raise": "Before/after report failed: RuntimeError: x",
        "refuse": "Before/after report refused: nope",
    }[arm]
    assert status in outcome["statuses"], outcome["statuses"]
    assert status in outcome["painted"], outcome["painted"]
    assert outcome["listing"] == []
    assert outcome["found"] == []


def test_r_rpt_theme_15_before_after_forwards_a2l_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-RPT-THEME.15: compose_before_after_report forwards a2l_data when present and omits it when None."""
    workarea = tmp_path / ".s19tool" / "workarea"
    proj = workarea / "proj"
    proj.mkdir(parents=True)
    orig = _make_s19_image(proj, "orig.s19", patched=False)
    saved = _make_s19_image(proj, "patched.s19", patched=True)
    summary = _summary(saved, orig, [_summary_entry("CAL_A")])
    bas = _bas()
    res_with = bas.compose_before_after_report(
        summary,
        orig,
        project_dir=proj,
        workarea=workarea,
        a2l_data=_TWO_TAG_A2L,
        a2l_records=_TWO_TAG_A2L["tags"],
        now_fn=lambda: datetime(2026, 7, 2, 10, 0, 0, tzinfo=timezone.utc),
    )
    assert res_with.written and res_with.md_path and res_with.html_path
    md_with = res_with.md_path.read_text(encoding="utf-8")
    html_with = res_with.html_path.read_text(encoding="utf-8")
    assert "## A2L & multi-base run breakdown" in md_with
    assert "<h2>A2L &amp; multi-base run breakdown</h2>" in html_with
    assert "2026-07-02 10:00:00 UTC" in html_with

    # Spy generator kwargs to prove a2l_data is OMITTED (not passed as None) when absent
    seen_kwargs: list[dict] = []
    real_md = bas.generate_diff_report
    real_html = bas.generate_diff_report_html

    def _spy_md(*a, **kw):
        seen_kwargs.append(dict(kw))
        return real_md(*a, **kw)

    def _spy_html(*a, **kw):
        seen_kwargs.append(dict(kw))
        return real_html(*a, **kw)

    monkeypatch.setattr(bas, "generate_diff_report", _spy_md)
    monkeypatch.setattr(bas, "generate_diff_report_html", _spy_html)

    res_without = bas.compose_before_after_report(
        summary,
        orig,
        project_dir=proj,
        workarea=workarea,
        a2l_data=None,
        now_fn=lambda: datetime(2026, 7, 2, 10, 0, 1, tzinfo=timezone.utc),
    )
    assert res_without.written and res_without.md_path and res_without.html_path
    assert len(seen_kwargs) == 2
    assert all("a2l_data" not in kw for kw in seen_kwargs), seen_kwargs
    md_without = res_without.md_path.read_text(encoding="utf-8")
    assert "## A2L & multi-base run breakdown" not in md_without
    assert "<h2>A2L &amp; multi-base run breakdown</h2>" not in res_without.html_path.read_text(encoding="utf-8")
    # Re-run without monkeypatch and assert identical no-A2L Markdown bytes (deterministic parity)
    monkeypatch.undo()
    res_repeat = bas.compose_before_after_report(
        summary,
        orig,
        project_dir=proj,
        workarea=workarea,
        a2l_data=None,
        now_fn=lambda: datetime(2026, 7, 2, 10, 0, 1, tzinfo=timezone.utc),
    )
    assert res_repeat.written and res_repeat.md_path
    assert res_repeat.md_path.read_bytes() == res_without.md_path.read_bytes()

