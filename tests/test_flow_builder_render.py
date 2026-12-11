"""Flow Builder Direction-A "Pipeline Ledger" render — batch-51 Inc-2 (R-TUI-088).

Black-box ATs drive the SHIPPED panel surface (the rail-8 ``#screen_flow`` Run
button → ``run_flow`` → ``FlowBuilderPanel.render_result``) through a Textual
``Pilot``; white-box TCs pin the LLR-088.* mechanisms. The engine keel is Inc-1
(``test_flow_execution_service.py``); this file observes the RENDER.

Reuses the Inc-1 fixture helpers (``_make_project`` / ``_S19_CLEAN`` /
``_S19_ONE_ERROR`` / ``_check_doc``) so the panel renders exactly the runs the
engine tests exercise. Rail-nav Pilot idiom mirrors ``test_tui_checks_screen``.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import textwrap
from pathlib import Path

from rich.text import Text
from textual.content import Content
from textual.widgets import Button, Select, Static

from s19_app.tui.app import S19TuiApp
from s19_app.tui.flow_screens import (
    FlowBuilderPanel,
    _BLOCK_STATUS_SEV_CLASS,
    _make_flow_block,
    _memory_ribbon_text,
    pipeline_text,
)
from s19_app.tui.insight_style import VALUE
from s19_app.tui.services.flow_execution_service import run_flow
from s19_app.tui.services.flow_model import (
    BLOCK_CHECK,
    BLOCK_SOURCE,
    BLOCK_STATUS_ERROR,
    BLOCK_STATUS_NOTICES,
    BLOCK_STATUS_OK,
    BLOCK_STATUS_SKIPPED,
    CHECK_GATING_BLOCK_OWN,
    FLOW_STATUS_ERROR,
    FLOW_STATUS_ISSUES,
    FLOW_STATUS_OK,
    BlockResult,
    CheckBlock,
    Finding,
    Flow,
    FlowContext,
    FlowRunResult,
    PatchBlock,
    SourceBlock,
    WriteOutBlock,
)
from tests.test_flow_execution_service import (
    _S19_CLEAN,
    _S19_ONE_ERROR,
    _check_doc,
    _make_project,
)

_HOSTILE = "[bold red]sensor\x1b[31m[/]x[link=file:///etc/passwd]"

#: batch-77 Inc-2 (LLR-116.7): ``safe_text`` now deletes the C0/DEL/C1 byte
#: class, so a sink's expected plain is the payload's NON-CONTROL projection.
#: The markup half of the payload — the part these nodes exist to prove is
#: rendered literally — is unaffected and still asserted character-for-character.
_CONTROL = frozenset(range(0x00, 0x20)) | frozenset(range(0x7F, 0xA0))


def _scrub(value: str) -> str:
    """Project ``value`` onto its non-control characters, preserving order."""
    return "".join(ch for ch in value if ord(ch) not in _CONTROL)


_HOSTILE_SCRUBBED = _scrub(_HOSTILE)


# ---------------------------------------------------------------------------
# Pilot driver: mount the app, activate rail-8, set the project, run a flow
# through the REAL #flow_run button, return the mounted app for querying.
# ---------------------------------------------------------------------------


async def _run_in_panel(app: S19TuiApp, pilot, project: Path, blocks) -> None:
    """Compose ``blocks`` into the panel and press the real Run button."""
    app.current_project_dir = project
    await pilot.press("8")
    await pilot.pause()
    panel = app.query_one("#flow_panel", FlowBuilderPanel)
    panel._blocks = list(blocks)
    app.query_one("#flow_run", Button).press()  # the real Run button
    await pilot.pause()
    await pilot.pause()


def _nodes(app: S19TuiApp):
    return list(app.query("#flow_result .flow-node"))


def _seps(app: S19TuiApp):
    return list(app.query("#flow_result .flow-sep"))


async def _choose_kind_chip(app: S19TuiApp, pilot, kind: str) -> None:
    """Press the kind's chip and wait for its ``chip-selected`` mark."""
    chip = app.query_one(f"#flow_palette_{kind}", Button)
    chip.press()
    for _ in range(25):
        await pilot.pause()
        if chip.has_class("chip-selected"):
            return
    raise AssertionError(f"the {kind} chip did not become selected")


# ===========================================================================
# LLR-088.1 — block-status → sev-* class map (unit, no app)
# ===========================================================================


def test_tc088_1_status_class_map_covers_every_status() -> None:
    """TC-088.1 (LLR-088.1): every ``BLOCK_STATUS_*`` token maps to an existing
    frozen ``.sev-*`` class; the map lives in ``screens_directionb`` (not the
    frozen ``color_policy.py``)."""
    frozen_sev = {"sev-ok", "sev-warning", "sev-error", "sev-neutral"}
    for status in (
        BLOCK_STATUS_OK,
        BLOCK_STATUS_NOTICES,
        BLOCK_STATUS_ERROR,
        BLOCK_STATUS_SKIPPED,
    ):
        assert status in _BLOCK_STATUS_SEV_CLASS, status
        assert _BLOCK_STATUS_SEV_CLASS[status] in frozen_sev
    assert _BLOCK_STATUS_SEV_CLASS[BLOCK_STATUS_OK] == "sev-ok"
    assert _BLOCK_STATUS_SEV_CLASS[BLOCK_STATUS_NOTICES] == "sev-warning"
    assert _BLOCK_STATUS_SEV_CLASS[BLOCK_STATUS_ERROR] == "sev-error"
    assert _BLOCK_STATUS_SEV_CLASS[BLOCK_STATUS_SKIPPED] == "sev-neutral"


# ===========================================================================
# AT-088a — full Direction-A structure over a real run, all 3 banner states
# ===========================================================================


def test_at088a_pipeline_ledger_structure_all_three_banners(tmp_path: Path) -> None:
    """AT-088a (black-box, US-088): over a real run the panel renders one node
    per BlockResult (count derived from ``block_results``, C-31), an ``N-1``
    separator run, each node's correct ``sev-*`` gutter class, the ribbon, and a
    banner whose text + class match the run status — driven for CLEAN, ISSUES
    (LOAD→CHECK→WRITE-OUT), and FAILED (LLR-088.2/.3/.4/.5).
    """
    project = _make_project(
        tmp_path,
        {
            "clean.s19": _S19_CLEAN,
            "warn.s19": _S19_ONE_ERROR,
            "checks.json": _check_doc(
                [{"type": "bytes", "address": "0x9000", "bytes": "AA"}]
            ),
        },
    )

    cases = {
        FLOW_STATUS_OK: (
            [SourceBlock("clean.s19"), WriteOutBlock("out_ok.s19")],
            "CLEAN",
            "sev-ok",
        ),
        FLOW_STATUS_ISSUES: (
            [
                SourceBlock("warn.s19"),
                CheckBlock("missing.json", gating=CHECK_GATING_BLOCK_OWN),
                WriteOutBlock("out_iss.s19"),
            ],
            "ISSUES",
            "sev-warning",
        ),
        FLOW_STATUS_ERROR: (
            [
                SourceBlock("clean.s19"),
                PatchBlock("missing.json"),
                WriteOutBlock("out_fail.s19"),
            ],
            "FAILED",
            "sev-error",
        ),
    }

    async def _drive(blocks):
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await _run_in_panel(app, pilot, project, blocks)
            nodes = _nodes(app)
            node_sev = [
                next(
                    (c for c in n.classes if c.startswith("sev-")), None
                )
                for n in nodes
            ]
            sep_count = len(_seps(app))
            banner = app.query_one("#flow_result .flow-banner", Static)
            banner_text = banner.render().plain
            banner_sev = next(
                (c for c in banner.classes if c.startswith("sev-")), None
            )
            ribbon = app.query("#flow_result .flow-ribbon")
            return (
                len(nodes),
                node_sev,
                sep_count,
                banner_text,
                banner_sev,
                len(ribbon),
            )

    for status, (blocks, want_text, want_class) in cases.items():
        expected = run_flow(
            Flow(name="e", blocks=blocks), FlowContext(project_dir=project)
        )
        assert expected.status == status  # fixture sanity — the intended run
        (
            node_count,
            node_sev,
            sep_count,
            banner_text,
            banner_sev,
            ribbon_count,
        ) = asyncio.run(_drive(blocks))

        # LLR-088.2 — one node per BlockResult (count derived, not hand-typed).
        assert node_count == len(expected.block_results), status
        # LLR-088.3 — exactly N-1 separators.
        assert sep_count == len(expected.block_results) - 1, status
        # LLR-088.1/.2 — each node's gutter carries the mapped sev-* class.
        want_node_sev = [
            _BLOCK_STATUS_SEV_CLASS[br.status] for br in expected.block_results
        ]
        assert node_sev == want_node_sev, status
        # LLR-088.4 — the single ribbon renders.
        assert ribbon_count == 1, status
        # LLR-088.5 — banner text + class match the run status.
        assert banner_text == want_text, status
        assert banner_sev == want_class, status


def test_at088a_single_block_has_no_dangling_separator(tmp_path: Path) -> None:
    """AT-088a boundary (LLR-088.3): a single-block flow renders one node and
    ZERO separators (no trailing separator after the last node)."""
    project = _make_project(tmp_path, {"prg.s19": _S19_CLEAN})

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await _run_in_panel(app, pilot, project, [SourceBlock("prg.s19")])
            return len(_nodes(app)), len(_seps(app))

    node_count, sep_count = asyncio.run(_drive())
    assert node_count == 1
    assert sep_count == 0


def test_at085a_notices_load_shows_warning_gutter(tmp_path: Path) -> None:
    """AT-085a re-observed THROUGH the render (US-085): a LOAD over an
    integrity-flagged image shows the LOAD node with the ``sev-warning`` gutter
    and a finding line carrying the WARN text — the notices cue is visible."""
    project = _make_project(tmp_path, {"warn.s19": _S19_ONE_ERROR})

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await _run_in_panel(
                app,
                pilot,
                project,
                [SourceBlock("warn.s19"), WriteOutBlock("out.s19")],
            )
            load_node = _nodes(app)[0]
            findings = list(
                load_node.query(".flow-finding")
            )
            finding_text = findings[0].render().plain if findings else ""
            banner = app.query_one("#flow_result .flow-banner", Static)
            return (
                load_node.has_class("sev-warning"),
                len(findings),
                finding_text,
                banner.render().plain,
            )

    warn_gutter, n_findings, finding_text, banner_text = asyncio.run(_drive())
    assert warn_gutter, "the notices LOAD node must carry sev-warning"
    assert n_findings >= 1
    assert "line" in finding_text  # the WARN message names the numeric line
    # batch-97 named supersession (LED-2026-10-19-batch-97.27, LLR-088.5): a
    # finished run whose blocks carry notices only reads NOTICES; ISSUES stays
    # for a finished run with a block in error (AT-088a above).
    assert banner_text == "NOTICES"  # AT-087a observation surface


# ===========================================================================
# LLR-088.4 — ribbon geometry, MEASURED at 80×24 and wide (C-13/C-23/C-29)
# ===========================================================================


def test_ribbon_geometry_measured_no_overflow(tmp_path: Path) -> None:
    """LLR-088.4 (C-29): the ribbon strip fits the MEASURED ``#flow_result``
    content width at the 80×24 floor AND a wide regime with no horizontal
    overflow — re-measured in the mounted panel, not inherited (C-16)."""
    project = _make_project(tmp_path, {"prg.s19": _S19_CLEAN})

    async def _drive(size):
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            await _run_in_panel(
                app,
                pilot,
                project,
                [SourceBlock("prg.s19"), WriteOutBlock("out.s19")],
            )
            box = app.query_one("#flow_result")
            ribbon = app.query_one("#flow_result .flow-ribbon", Static)
            return box.content_size.width, ribbon.region.width

    for size in ((80, 24), (120, 30)):
        content_w, ribbon_w = asyncio.run(_drive(size))
        assert ribbon_w <= content_w, (size, ribbon_w, content_w)
        assert ribbon_w > 0, size


def test_tc088_4_ribbon_encodes_footprint() -> None:
    """TC-088.4 (LLR-088.4): the ribbon strip is the measured cell width, is all
    filled for one contiguous range, and is empty for no image (int-derived —
    no markup sink)."""
    full = _memory_ribbon_text([(0x1000, 0x2000)], cells=48)
    assert len(full.plain) == 48
    assert set(full.plain) == {"█"}  # one contiguous range → fully mapped
    assert full.spans == []
    # a gap between two ranges shows at least one gap glyph.
    gapped = _memory_ribbon_text([(0x0, 0x10), (0xF000, 0xF010)], cells=48)
    assert "░" in gapped.plain
    # no image → empty strip.
    assert _memory_ribbon_text([], cells=48).plain == ""


# ===========================================================================
# AT-088b — per-sink markup safety (C-17 / C-31), spans==[] AND plain verbatim
# ===========================================================================


def test_at088b_every_render_sink_renders_hostile_literally(tmp_path: Path) -> None:
    """AT-088b (black-box, US-088, C-17): a hostile bracket/ANSI payload placed
    in EACH file-derived render sink renders literally — every NON-CONTROL
    character of ``plain`` verbatim AND ``spans == []`` per sink. The sink set
    is CODE-DERIVED (C-31): the number of ``# SINK:`` call-site markers in
    ``render_result`` must equal the number of sink categories this test
    exercises, so a new unswept sink fails the count.

    **PORTED, batch-77 Inc-2 (LLR-116.7).** This node asserted
    ``plain == _HOSTILE`` — the ANSI bytes preserved *verbatim* alongside the
    brackets. ``LLR-116.7`` supersedes the ANSI half and **removes** the C0/C1
    class; the bracket half is untouched. Every observable survives: each sink's
    plain is still compared character-for-character (against the non-control
    projection), ``spans == []`` is unchanged, and the three C-31 sink-set
    guards are unchanged. The absence claim added below is paired with that
    equality, which is the positive co-assertion — "no control byte" alone is
    green on an empty render.
    """
    # crafted result carrying the payload in every file-derived sink at once.
    # The written-path sink renders ``str(Path(...))``; on Windows ``Path``
    # normalises the separators, so its EXPECTED plain is the stringified path
    # (the markup chars — brackets + ANSI — still survive, so the spans==[]
    # neutralisation is what that sink proves).
    hostile_path = Path(_HOSTILE)
    # Batch D Inc 2 (R-BD.7a, R-E3-2): `Path(_HOSTILE).name` strips every
    # hostile byte because `_HOSTILE` contains `/`. Use a slash-free and
    # backslash-free filename so `.name` carries live ANSI + markup tokens.
    hostile_report_path = Path(_HOSTILE.replace("/", "_").replace("\\", "_"))
    assert "\x1b" in hostile_report_path.name and "[bold red]" in hostile_report_path.name, (
        hostile_report_path.name
    )
    expected = {
        "summary": _HOSTILE_SCRUBBED,
        "finding": _HOSTILE_SCRUBBED,
        "diagnostic": _HOSTILE_SCRUBBED,
        # batch-97 named supersession (LED-2026-10-19-batch-97.25, ux M1): the
        # written-path line reads ``wrote <path>`` on one row (tail kept when
        # it is wider than the result area; this payload fits).
        "written-path": "wrote " + _scrub(str(hostile_path)),
        "flow-diagnostic": _HOSTILE_SCRUBBED,
        "auto-report": "no image loaded · report: reports/" + _scrub(hostile_report_path.name),
    }
    # The expectation must not be able to degenerate to "" — an empty expected
    # would make the per-sink equality below a tautology.
    assert all(len(v) > 20 for v in expected.values()), expected
    result = FlowRunResult(
        status=FLOW_STATUS_ISSUES,
        block_results=[
            BlockResult(
                index=0,
                kind="check",
                status=BLOCK_STATUS_NOTICES,
                summary=_HOSTILE,  # SINK: summary (the CHECK-report node)
                diagnostics=[_HOSTILE],  # SINK: diagnostic
                findings=[Finding("warn", _HOSTILE)],  # SINK: finding message
            )
        ],
        written_paths=[hostile_path],  # SINK: written path
        diagnostics=[_HOSTILE],  # SINK: flow-diagnostic
        report_paths=[hostile_report_path],  # SINK: auto report path
    )

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("8")
            await pilot.pause()
            panel = app.query_one("#flow_panel", FlowBuilderPanel)
            panel.render_result(result)
            await pilot.pause()
            await pilot.pause()
            sinks = {
                "summary": ".flow-node-summary",
                "finding": ".flow-finding",
                "diagnostic": ".flow-diag",
                "written-path": ".flow-wrote",
                "flow-diagnostic": ".flow-run-diag",
                "auto-report": ".flow-ribbon-cap",
            }
            out = {}
            for name, selector in sinks.items():
                widget = app.query_one(f"#flow_result {selector}", Static)
                out[name] = (widget.render().plain, list(widget.render().spans))
            return out

    rendered = asyncio.run(_drive())

    # C-31 sink-completeness — THREE guards so NEITHER a marked-but-untested sink
    # NOR an unmarked-AND-unwrapped injection sink can ship (the batch-33/43/48
    # miss). Guard A alone (count of markers) misses a future
    # `Static(block_result.summary)` added with no marker AND no safe_text — the
    # count stays 5, A stays green, an injection sink ships. Guards B+C close it.
    src = inspect.getsource(FlowBuilderPanel.render_result)
    tree = ast.parse(textwrap.dedent(src))
    render_fn = tree.body[0]

    # (A) every MARKED sink is exercised by this test.
    assert src.count("# SINK:") == len(rendered), (
        src.count("# SINK:"),
        len(rendered),
    )
    # (B) every real `safe_text(...)` CALL carries a `# SINK:` marker. Count the
    #     CALLS via AST (which ignores the docstring's prose `safe_text(...)`
    #     reference — a raw string count would over-count it) and compare with
    #     the marker count in the raw source; a wrapped-but-unmarked sink fails.
    safe_text_calls = [
        n
        for n in ast.walk(render_fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "safe_text"
    ]
    assert len(safe_text_calls) == src.count("# SINK:"), (
        len(safe_text_calls),
        src.count("# SINK:"),
    )
    # (C) the STRONG guard (AST): no `Static(...)` in the render body may pass a
    #     FILE-DERIVED value that is NOT wrapped in `safe_text` — this catches an
    #     unmarked AND unwrapped sink that A+B would both miss. File-derived =
    #     the arg subtree references a run-derived attribute (summary/message/
    #     diagnostic(s)) or the `path`/`diagnostic` loop names; enum/int-derived
    #     args (banner text, `head`, the ribbon calls over `image_ranges`) are
    #     correctly NOT flagged.
    risky_attrs = {"summary", "message", "diagnostics", "report_paths"}
    risky_names = {"path", "diagnostic", "auto_rpt_suffix", "rpt_names"}
    static_calls = [
        n
        for n in ast.walk(render_fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Name)
        and n.func.id == "Static"
        and n.args
    ]
    assert static_calls, "no Static() calls found in render_result — parse broke"
    for call in static_calls:
        arg = call.args[0]
        attrs = {a.attr for a in ast.walk(arg) if isinstance(a, ast.Attribute)}
        names = {a.id for a in ast.walk(arg) if isinstance(a, ast.Name)}
        file_derived = bool(attrs & risky_attrs) or bool(names & risky_names)
        wrapped = (
            isinstance(arg, ast.Call)
            and isinstance(arg.func, ast.Name)
            and arg.func.id == "safe_text"
        )
        assert not (file_derived and not wrapped), (
            "file-derived Static() arg not wrapped in safe_text: "
            f"{ast.dump(arg)}"
        )

    # per-sink: literal plain AND no injected markup span (crash-only is
    # insufficient — the batch-33/43/48 miss).
    assert set(rendered) == set(expected)
    for name, (plain, spans) in rendered.items():
        # Presence: the non-control payload is there, character for character.
        assert plain == expected[name], (name, plain)
        assert spans == [], (name, spans)
        # Absence (LLR-116.7), co-asserted with the equality above.
        assert not any(ord(ch) in _CONTROL for ch in plain), (
            f"{name}: a control byte reached the sink: {plain!r}"
        )


def test_at088b_check_ref_label_renders_literally(tmp_path: Path) -> None:
    """AT-088b (LLR-088.6): the pipeline card's ref sink (``#flow_pipeline``,
    which scrubs each ref with ``safe_text``) neutralises a hostile CHECK
    ``check_doc_ref`` — the payload appears literally and injects no span.

    **RE-POINTED, batch-101 Inc 12b (E3 S-2, S2-2).** Read the removed
    compose-list label; reads the card now. The whole hostile payload fits the
    card at 80x24 (one card takes the rail), so the node keeps it whole: the
    markup tags, the ESC byte (deleted on the way to the card) and the literal
    brackets. The "no injected span" clause reads the spans at the input's
    text in the card (rules and colours are legitimate card spans, so an empty
    span list is no longer the oracle): no span cuts the text and exactly one
    covers it, the card's value style, never one parsed out of the brackets.

    **PORTED, batch-77 Inc-2 (LLR-116.7).** Was ``_HOSTILE in plain``; the
    subject is now the payload's non-control projection, because the C0/C1
    class is removed at ``safe_text``. The containment observable and the
    ``spans == []`` observable are both unchanged.
    """

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("8")
            await pilot.pause()
            await _choose_kind_chip(app, pilot, BLOCK_CHECK)
            app.query_one("#flow_ref").value = _HOSTILE
            app.query_one("#flow_add", Button).press()
            await pilot.pause()
            chain = app.query_one("#flow_pipeline", Static)
            # The card value rows' style (``VALUE``, the default of the card's
            # ``row()``) as a rendered span holds it: appended as a span, as
            # ``row()`` appends a value, and converted the same way.
            value_style = Content.from_rich_text(Text().append("x", style=VALUE)).spans[0].style
            return chain.render().plain, list(chain.render().spans), value_style

    plain, spans, value_style = asyncio.run(_drive())
    # Presence: the hostile label reached the card's own ``in · doc`` value
    # row with its markup intact. The origin note under the card's inputs
    # repeats the ref through its own sink, so a containment in the whole
    # pipeline passes on that note alone when the card row interprets the
    # markup (Inc 12b E4 integration, I-D5).
    rows = plain.split("\n")
    doc_row = next(i for i, row in enumerate(rows) if "in · doc" in row) + 1
    assert _HOSTILE_SCRUBBED in rows[doc_row], rows[doc_row]
    # No injected span: the input's own text sits under exactly one style.
    start = sum(len(row) + 1 for row in rows[:doc_row]) + rows[doc_row].index(_HOSTILE_SCRUBBED)
    stop = start + len(_HOSTILE_SCRUBBED)
    cutting = [s for s in spans if start < s.start < stop or start < s.end < stop]
    exact = [s for s in spans if (s.start, s.end) == (start, stop)]
    assert cutting == [] and len(exact) == 1, (cutting, exact)
    assert exact[0].style == value_style, (exact[0].style, value_style)
    # Absence (LLR-116.7), co-asserted with the containment above. Scoped to
    # exclude U+000A: this sink is a MULTI-ROW painting and the pipeline
    # composes the row separator itself, so a newline here is developer
    # formatting, not file-derived. It cannot come from the payload — the
    # payload passes through ``safe_text``, which deletes U+000A along with the
    # rest of the class. (The single-row sinks in the node above carry no
    # developer newline and are asserted against the full class.)
    residual = {ord(ch) for ch in plain if ord(ch) in _CONTROL}
    assert residual <= {0x0A}, (
        f"a file-derived control byte reached the block-label sink: "
        f"{sorted(hex(c) for c in residual)} in {plain!r}"
    )


# ===========================================================================
# LLR-088.7 — CHECK/LOAD dropdown + _make_flow_block; gating UI setter
# ===========================================================================


def test_tc088_7_dropdown_offers_check_and_load_keeps_source_tag() -> None:
    """TC-088.7 (LLR-088.7): the dropdown offers CHECK and surfaces SOURCE as
    "Load", while the SOURCE discriminator string stays ``"source"`` (batch-53
    JSON tag preserved)."""
    labels = {label for label, _ in FlowBuilderPanel._KIND_OPTIONS}
    kinds = {kind for _, kind in FlowBuilderPanel._KIND_OPTIONS}
    assert "Load (image)" in labels  # SOURCE relabelled LOAD
    assert not any(label.startswith("Source") for label in labels)
    assert BLOCK_CHECK in kinds  # CHECK added
    assert BLOCK_SOURCE == "source"  # discriminator unchanged
    # _make_flow_block builds a CheckBlock and honours the gating flag.
    block = _make_flow_block(BLOCK_CHECK, "c.json", CHECK_GATING_BLOCK_OWN)
    assert isinstance(block, CheckBlock)
    assert block.gating == CHECK_GATING_BLOCK_OWN
    assert block.kind == "check"
    # SOURCE stays a SourceBlock with the "source" discriminator.
    src = _make_flow_block(BLOCK_SOURCE, "img.s19")
    assert isinstance(src, SourceBlock)
    assert src.kind == "source"


def test_at088_gating_selector_appends_block_own_op_check(tmp_path: Path) -> None:
    """Gating UI (the OPEN flag, LLR-086.1): selecting CHECK + gating
    ``block-own-op`` through the panel Add surface appends a ``CheckBlock`` whose
    gating is the non-default value — the user-visible gating setter works.

    # AT-88
    """

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            await pilot.press("8")
            await pilot.pause()
            panel = app.query_one("#flow_panel", FlowBuilderPanel)
            await _choose_kind_chip(app, pilot, BLOCK_CHECK)
            app.query_one("#flow_gating", Select).value = CHECK_GATING_BLOCK_OWN
            app.query_one("#flow_ref").value = "gaps.json"
            app.query_one("#flow_add", Button).press()
            await pilot.pause()
            return list(panel._blocks)

    blocks = asyncio.run(_drive())
    assert len(blocks) == 1
    assert isinstance(blocks[0], CheckBlock)
    assert blocks[0].gating == CHECK_GATING_BLOCK_OWN


def test_flow_block_label_covers_check(tmp_path: Path) -> None:
    """The pipeline card handles CheckBlock (was ``"?"`` pre-Inc-2) and labels
    SOURCE as LOAD.

    **RE-POINTED, batch-101 Inc 12b.** Read the removed one-line block label;
    reads the card text of ``pipeline_text`` now: the CHECK card is headed
    ``CHECK`` and holds its doc ref, the SOURCE card is headed ``LOAD`` and
    holds its image ref. (No hostile input here; the hostile CHECK ref is
    AT-088b's.)"""
    check_card = pipeline_text([CheckBlock("c.json")], 24).plain.splitlines()
    source_card = pipeline_text([SourceBlock("img.s19")], 24).plain.splitlines()
    assert "✓ CHECK" in check_card[1] and any("c.json" in line for line in check_card)
    assert "◉ LOAD" in source_card[1] and any("img.s19" in line for line in source_card)
