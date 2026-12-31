"""TC-FB-A2L-00 through TC-FB-A2L-18 — Flow Builder A2L reference input (Variant C), unit/UI.

Independent Tester (E4) for increment 1 of batch ``2026-12-06-flow-a2l-ref``
on product base ``b5ebdb0d``. Requirements: ``01-requirements.md``
(``R-FB-ADD.17`` + ``R-FB-A2L.1`` … ``R-FB-A2L.18``); interfaces:
``interfaces.md``; rulings: ``E3-review-and-rulings.md``.

Each case row of ``02-test-cases-ui.md`` is one test arm here. Expected copy
and colours are never retyped: the labels/role strings come from
``interfaces.md`` and every colour from ``s19_app.tui.insight_style``
(``CYAN`` / ``PURPLE`` / ``LBLUE`` / ``RED``); refs come from committed
fixtures (``examples/case_00_public``) or are computed through the shipped
``resolve_symbol_entry`` / ``parse_a2l_file`` seams.

RED-phase discipline (roles/tester.md §5): every symbol this increment adds
(``#flow_a2l_row`` / ``#flow_a2l_label`` / ``#flow_a2l_ref`` /
``#flow_a2l_browse``, ``#flow_edit_a2l_ref`` / ``#flow_edit_a2l_browse``, the
``a2l_ref`` keyword of ``_make_flow_block``, ``_nearest_upstream_source_a2l``,
``_card_annotations``, ``_fx_card_a2l_text``, the ``.fx-card-a2l`` class) is
reached lazily — a ``need()`` assertion, a ``getattr`` on the module, or a
bounded screen poll — so this module still COLLECTS on the pre-increment tree
and each test fails RED on its own behavioural reason, never on an import.

Stale-row note: ``02-test-cases-ui.md`` row ``R-FB-A2L.10/2`` still reads
"no inherit row on PATCH #4 (reset)"; E3 ruling E3-R1 supersedes it — a LOAD
carrying no ``a2l_ref`` does NOT clear the declared reference (matching the
frozen ``flow_execution_service``), so PATCH #4 keeps inheriting LOAD #1.
The arm below pins the ruling, not the stale row.
"""
from __future__ import annotations

import asyncio
import importlib
import re
from pathlib import Path

import pytest
from rich.style import Style as RichStyle
from textual.widgets import Button, Input, Label, ListItem, ListView, Static

from s19_app.tui import insight_style as st
from s19_app.tui.app import S19TuiApp
from s19_app.tui.services import flow_persistence_service as fps
from s19_app.tui.services.flow_model import (
    A2B_INPUT_FILE,
    A2BBlock,
    A2BInputBinding,
    BLOCK_A2B,
    BLOCK_CHECK,
    BLOCK_CRC,
    BLOCK_EXTERNAL_STEP,
    BLOCK_PATCH,
    BLOCK_SOURCE,
    BLOCK_WRITE_OUT,
    EXTERNAL_MODE_TERMINAL,
    CheckBlock,
    CrcBlock,
    ExternalStepBlock,
    Flow,
    PatchBlock,
    ReportBlock,
    SourceBlock,
    WriteOutBlock,
)
from tests.b97_fixtures import (
    DEMO_A2L,
    HOSTILE_C1,
    HOSTILE_CONTENT,
    flow_project,
    open_flow_builder,
    open_flow_execution,
    write_flow,
)
from tests.b97_probes import (
    hue_distance,
    hue_matches,
    is_displayed,
    painted_rows,
    painted_style,
    settle,
    span_colours,
)

SIZE = (118, 54)
CHOOSER = "FileRefChooserScreen"

#: The three chooser section headers (the batch-102 Inc-7 vocabulary).
SECTIONS = ("Project", "Temp / workarea", "Loaded artifacts")

#: The role labels pinned by ``interfaces.md`` §1/§3.
LABEL_LOAD = "A2L default"
LABEL_PATCH = "A2L override"

#: The card row labels pinned by ``interfaces.md`` §2.
ROW_LOAD = "in · a2l default"
ROW_PATCH = "in · a2l override"
ROW_INHERIT = "in · a2l inherit"

#: Rich-markup artefacts no literal render may carry: a link/click style or
#: Rich's own named ``red`` (``#800000``) — the product's RED is ``#fd8383``.
MARKUP_ARTEFACT_RE = re.compile(r"link|click")
RICH_NAMED_RED = "#800000"

#: The C0/C1 control bytes that must never reach the terminal.
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


# --------------------------------------------------------------------------- #
# Drivers
# --------------------------------------------------------------------------- #


def run(tmp_path: Path, body, *, project: bool = True, size=SIZE):
    """Open the Flow Builder at ``size`` and return ``await body(...)``."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app) if project else None
            panel = await open_flow_builder(app, pilot)
            return await body(app, pilot, panel, project_dir)

    return asyncio.run(_drive())


def run_fx(tmp_path: Path, body, *, size=(160, 60)):
    """Open Flow Execution at ``size`` and return ``await body(...)``."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            panel = await open_flow_execution(app, pilot)
            return await body(app, pilot, panel, project_dir)

    return asyncio.run(_drive())


# --------------------------------------------------------------------------- #
# Readers
# --------------------------------------------------------------------------- #


def need(root, selector: str, kind=None):
    """The one widget ``selector`` names, or a named assertion failure."""
    found = list(root.query(selector))
    assert len(found) == 1, f"{selector}: expected exactly 1 widget, found {len(found)}"
    widget = found[0]
    if kind is not None:
        assert isinstance(widget, kind), (
            f"{selector}: expected {kind.__name__}, got {type(widget).__name__}"
        )
    return widget


def _plain(widget) -> str:
    """A widget's text as plain ``str`` (Button label / Static / Label render)."""
    if isinstance(widget, Button):
        return str(widget.label)
    rendered = widget.render()
    return rendered.plain if hasattr(rendered, "plain") else str(rendered)


def _module(name: str):
    return importlib.import_module(name)


def _attr(module_name: str, name: str):
    """A module-level symbol, or a named assertion (collects on base)."""
    value = getattr(_module(module_name), name, None)
    assert value is not None, f"{module_name}.{name} does not ship"
    return value


def _colour_hex(color):
    if color is None:
        return None
    triplet = color.get_truecolor() if hasattr(color, "get_truecolor") else None
    return triplet.hex if triplet is not None else None


def _spans(text):
    """``(painted text, #rrggbb or None, bold)`` for every span of a Text."""
    out = []
    for span in getattr(text, "spans", []):
        style = span.style
        if isinstance(style, str):
            style = RichStyle.parse(style)
        elif not isinstance(style, RichStyle):
            style = getattr(style, "rich_style", None) or RichStyle()
        out.append(
            (text.plain[span.start : span.end], _colour_hex(style.color), bool(style.bold))
        )
    return out


def _strip_runs(app, widget) -> list:
    """The compositor runs painted over ``widget`` (what the terminal shows)."""
    return [run for run in span_colours(app, widget) if run.source == "strip"]


def _runs_with(app, widget, needle: str) -> list:
    return [run for run in _strip_runs(app, widget) if needle in run.text]


def _hue_ok(colour, target: str, *, min_saturation: float = 0.30) -> bool:
    """``colour`` carries ``target``'s hue (within the probe's 4 degrees).

    ``LBLUE`` (``insight_style``) sits below the shared probe's
    ``MIN_SATURATION`` gate, so the light-blue claims pass
    ``min_saturation=0.0``: its own hue distance still rejects ``DGRAY``
    (6.9 degrees) and the white ``VALUE`` (137 degrees).
    """
    if colour is None:
        return False
    if min_saturation and not hue_matches(colour, target):
        return False
    return hue_distance(colour, target) <= 4.0


def _assert_role_colour(app, widget, target: str, description: str, *, min_saturation=0.30) -> None:
    runs = _strip_runs(app, widget)
    hits = [run for run in runs if _hue_ok(run.fg, target, min_saturation=min_saturation)]
    assert hits, (
        f"{description}: no painted run carries hue {target} — "
        f"painted: {[(run.text, run.fg) for run in runs]!r}"
    )


def _edge_colour(app, widget):
    """The painted colour of the widget's leftmost cell (its role border)."""
    runs = [run for run in _strip_runs(app, widget) if run.x == widget.region.x]
    return runs[0].fg if runs else None


def _pipeline_widget(panel) -> Static:
    return need(panel, "#flow_pipeline", Static)


def _pipeline_plain(panel) -> str:
    return _plain(_pipeline_widget(panel))


def _notice(panel):
    widget = need(panel, "#flow_wiring_notice", Static)
    return _plain(widget), widget.display


def _chain(panel) -> list:
    return list(panel._blocks)


async def _choose_kind(panel, pilot, kind: str) -> None:
    need(panel, f"#flow_palette_{kind}", Button).press()
    await settle(pilot, 3)


async def _wait_modal(app, pilot, class_name: str, attempts: int = 150):
    for _ in range(attempts):
        await pilot.pause()
        if type(app.screen).__name__ == class_name:
            return app.screen
    raise AssertionError(f"{class_name} never topped")


async def _wait_modal_closed(app, pilot, class_name: str, attempts: int = 150) -> None:
    for _ in range(attempts):
        await pilot.pause()
        if type(app.screen).__name__ != class_name:
            return
    raise AssertionError(f"{class_name} never dismissed")


async def _open_chooser(app, pilot, host, chip_id: str):
    need(host, f"#{chip_id}", Button).press()
    await settle(pilot, 3)
    return await _wait_modal(app, pilot, CHOOSER)


def _header_widgets(modal) -> list:
    headers = [
        w
        for w in list(modal.query(Static)) + list(modal.query(Label))
        if _plain(w).strip() in SECTIONS
    ]
    return sorted(headers, key=lambda w: (w.region.y, w.region.x))


async def _pick_in_chooser(pilot, modal, section: str, name: str) -> None:
    """Pick candidate ``name`` in chooser ``section`` (section-banded)."""
    headers = _header_widgets(modal)
    tops = [w.region.y for w in headers if _plain(w).strip() == section]
    assert len(tops) == 1, f"{section!r}: expected 1 section header, found {len(tops)}"
    top = tops[0]
    lower = [w.region.y for w in headers if w.region.y > top]
    bottom = min(lower) if lower else top + 10 ** 6

    def in_band(w) -> bool:
        return bool(w.display) and top < w.region.y < bottom and name in _plain(w)

    buttons = [w for w in modal.query(Button) if in_band(w)]
    items = [w for w in modal.query(ListItem) if in_band(w)]
    assert len(buttons) + len(items) == 1, (
        f"{section}/{name!r}: expected exactly 1 candidate, found "
        f"{len(buttons)} button(s) + {len(items)} item(s)"
    )
    if buttons:
        buttons[0].press()
    else:
        view = items[0].parent
        while view is not None and not isinstance(view, ListView):
            view = view.parent
        assert isinstance(view, ListView), f"{name!r}: not inside a ListView"
        view.index = list(view.query(ListItem)).index(items[0])
        view.focus()
        await settle(pilot, 2)
        await pilot.press("enter")
    await settle(pilot, 3)


async def _press_labeled(root, pilot, label_prefix: str) -> None:
    prefix = label_prefix.lower()
    matches = [
        b for b in root.query(Button) if str(b.label).strip().lower().startswith(prefix)
    ]
    assert len(matches) == 1, f"{label_prefix!r}: expected 1 button, found {len(matches)}"
    matches[0].press()
    await settle(pilot, 3)


async def _open_edit(app, pilot, panel, ledger: str):
    need(panel, "#flow_pick", Input).value = ledger
    need(panel, "#flow_edit", Button).press()
    await settle(pilot, 3)
    return await _wait_modal(app, pilot, "FlowBlockEditScreen")


def _plant_a2l(project_dir: Path, name: str) -> Path:
    """Copy the committed demo A2L into the project under ``name``."""
    dest = project_dir / name
    dest.write_bytes(DEMO_A2L.read_bytes())
    return dest


def _assert_literal_tail(text: str, ref: str, surface: str) -> None:
    """The hostile ref paints literally: its scrubbed tail survives the clip.

    Cards and lane badges clip the reference with ``clip_tail``, so the TAIL of
    the scrubbed literal is what the terminal must show; the full-literal
    equality claim is made on the modal's unclipped prefill.
    """
    safe_text = _attr("s19_app.utils", "safe_text")

    literal = safe_text(ref).plain
    assert literal[-24:] in text, (
        f"{surface}: the A2L ref must paint literally; expected the tail "
        f"{literal[-24:]!r} in the painted text"
    )
    offenders = CONTROL_CHARS_RE.findall(text)
    assert offenders == [], f"{surface}: control bytes painted: {offenders!r}"


#: Closed foreground palette allowed in Flow Builder / Execution spans (E5-1).
_ALLOWED_SPAN_COLOURS = {
    st.VALUE, st.DGRAY, st.CYAN, st.DEPTH_BORDER, st.HILITE, st.GREEN,
    st.CRC_FAMILY, st.PURPLE, st.LBLUE, st.RED, "#56e0d6",
}


def _assert_no_foreign_spans(text, surface: str) -> None:
    """No span carries foreign colour, link, click handler, or meta action (E5-1)."""
    offenders = []
    for span in getattr(text, "spans", []):
        raw_style = span.style
        if isinstance(raw_style, str):
            parsed = RichStyle.parse(raw_style)
        elif isinstance(raw_style, RichStyle):
            parsed = raw_style
        else:
            parsed = getattr(raw_style, "rich_style", None) or RichStyle()
        colour = _colour_hex(parsed.color)
        raw_s = str(raw_style)
        bad_colour = colour is not None and colour.lower() not in _ALLOWED_SPAN_COLOURS
        bad_meta = bool(parsed.link) or bool(getattr(parsed, "meta", None))
        bad_token = any(tok in raw_s for tok in ("link", "click", "@", "meta"))
        if bad_colour or bad_meta or bad_token:
            offenders.append((text.plain[span.start : span.end], colour, raw_s))
    assert offenders == [], f"{surface}: foreign markup spans painted: {offenders!r}"


# --------------------------------------------------------------------------- #
# TC-FB-A2L-00 — R-FB-ADD.17: the row exists for exactly LOAD and PATCH
# --------------------------------------------------------------------------- #

VISIBILITY_ARMS = [
    (BLOCK_SOURCE, True),
    (BLOCK_PATCH, True),
    (BLOCK_CHECK, False),
    (BLOCK_CRC, False),
    (BLOCK_WRITE_OUT, False),
    (BLOCK_A2B, False),
    (BLOCK_EXTERNAL_STEP, False),
]


@pytest.mark.parametrize(
    "kind,shown", VISIBILITY_ARMS, ids=[arm[0] for arm in VISIBILITY_ARMS]
)
def test_tc_fb_a2l_00_a2l_row_shown_only_for_source_and_patch(
    tmp_path: Path, kind: str, shown: bool
) -> None:
    """TC-FB-A2L-00 (R-FB-ADD.17): the Flow Builder add form offers the A2L
    reference input for LOAD and PATCH (2/2) and hides it for CHECK, CRC,
    WRITE-OUT, A2B-DIFF and EXT-STEP (5/5) — 7/7 block kinds.

    Mutant control: hiding the row always, or showing it for CHECK, turns the
    kind matrix RED. RED on base: ``#flow_a2l_row`` / ``#flow_a2l_ref`` do not
    ship.
    """

    async def body(app, pilot, panel, project_dir):
        await _choose_kind(panel, pilot, kind)
        row = need(panel, "#flow_a2l_row")
        field = need(panel, "#flow_a2l_ref", Input)
        return is_displayed(row), is_displayed(field)

    row_shown, field_shown = run(tmp_path, body)
    assert row_shown is shown, f"#flow_a2l_row displayed={row_shown} for {kind}"
    assert field_shown is shown, f"#flow_a2l_ref displayed={field_shown} for {kind}"


# --------------------------------------------------------------------------- #
# TC-FB-A2L-01 / -02 — the LOAD default and the PATCH override role rows
# --------------------------------------------------------------------------- #


def test_tc_fb_a2l_01_source_shows_a2l_default_label_in_cyan(tmp_path: Path) -> None:
    """TC-FB-A2L-01 (R-FB-A2L.1): on LOAD the row is labeled ``A2L default``,
    painted cyan (``insight_style.CYAN``) on the label AND on the input's role
    border, and the A2L Browse chip is visible — 3/3 checks.

    Mutant control: the label left as ``A2L override``, or no cyan style,
    turns the text/hue assertions RED. RED on base: the row does not ship.
    """

    async def body(app, pilot, panel, project_dir):
        await _choose_kind(panel, pilot, BLOCK_SOURCE)
        await settle(pilot, 2)
        label = need(panel, "#flow_a2l_label", Label)
        field = need(panel, "#flow_a2l_ref", Input)
        browse = need(panel, "#flow_a2l_browse", Button)
        assert _plain(label) == LABEL_LOAD, f"the LOAD role label reads {_plain(label)!r}"
        _assert_role_colour(app, label, st.CYAN, "the LOAD A2L role label")
        assert is_displayed(browse), "#flow_a2l_browse must be visible on LOAD"
        edge = _edge_colour(app, field)
        assert _hue_ok(edge, st.CYAN, min_saturation=0.0), (
            f"the LOAD A2L input's role border must paint cyan: got {edge!r}"
        )
        return True

    assert run(tmp_path, body)


def test_tc_fb_a2l_02_patch_shows_a2l_override_label_in_purple(tmp_path: Path) -> None:
    """TC-FB-A2L-02 (R-FB-A2L.2): on PATCH the row is labeled ``A2L override``,
    painted purple (``insight_style.PURPLE``) on the label AND on the input's
    role border, and the A2L Browse chip is visible — 3/3 checks.

    Mutant control: keeping LOAD's ``A2L default`` / cyan on PATCH turns the
    text/hue assertions RED. RED on base: the row does not ship.
    """

    async def body(app, pilot, panel, project_dir):
        await _choose_kind(panel, pilot, BLOCK_PATCH)
        await settle(pilot, 2)
        label = need(panel, "#flow_a2l_label", Label)
        field = need(panel, "#flow_a2l_ref", Input)
        browse = need(panel, "#flow_a2l_browse", Button)
        assert _plain(label) == LABEL_PATCH, f"the PATCH role label reads {_plain(label)!r}"
        _assert_role_colour(app, label, st.PURPLE, "the PATCH A2L role label")
        assert is_displayed(browse), "#flow_a2l_browse must be visible on PATCH"
        edge = _edge_colour(app, field)
        assert _hue_ok(edge, st.PURPLE, min_saturation=0.0), (
            f"the PATCH A2L input's role border must paint purple: got {edge!r}"
        )
        return True

    assert run(tmp_path, body)


# --------------------------------------------------------------------------- #
# TC-FB-A2L-03 / -04 — the trimmed store and the blank → None normalisation
# --------------------------------------------------------------------------- #

KIND_ARMS = [(BLOCK_SOURCE, SourceBlock), (BLOCK_PATCH, PatchBlock)]


@pytest.mark.parametrize("kind,cls", KIND_ARMS, ids=[arm[0] for arm in KIND_ARMS])
def test_tc_fb_a2l_03_make_flow_block_trims_the_a2l_ref(kind: str, cls) -> None:
    """TC-FB-A2L-03 (R-FB-A2L.3): a LOAD and a PATCH added with
    ``"  firmware.a2l  "`` store the trimmed reference on the created block
    (2/2 kinds).

    Mutant control: passing ``a2l_ref=None`` through ``_make_flow_block``
    leaves ``block.a2l_ref`` ``None`` → RED. RED on base: the keyword does not
    ship.
    """
    make = _attr("s19_app.tui.flow_screens", "_make_flow_block")
    ref = "firmware.a2l" if cls is SourceBlock else "changes.json"
    block = make(kind, ref, a2l_ref="  firmware.a2l  ")
    assert isinstance(block, cls), f"{kind}: expected {cls.__name__}, got {type(block).__name__}"
    assert block.a2l_ref == "firmware.a2l", f"{kind}: a2l_ref={block.a2l_ref!r}"


@pytest.mark.parametrize("kind,cls", KIND_ARMS, ids=[arm[0] for arm in KIND_ARMS])
@pytest.mark.parametrize("raw", ["", "   "], ids=["empty", "spaces"])
def test_tc_fb_a2l_04_make_flow_block_stores_none_for_a_blank_a2l_ref(
    kind: str, cls, raw: str
) -> None:
    """TC-FB-A2L-04 (R-FB-A2L.4): a blank or whitespace-only add stores
    ``None`` and ``flow_to_dict`` omits ``a2l_ref`` (2/2 kinds × 2 blank
    forms). Paired with ``TC-FB-A2L-03`` this is what makes the whitespace
    normalisation discriminating (it passes trivially otherwise).

    Mutant control: storing the raw ``""`` instead of ``None`` makes the wire
    carry an empty ``a2l_ref`` that ``dict_to_flow`` refuses → RED.
    """
    make = _attr("s19_app.tui.flow_screens", "_make_flow_block")
    ref = "firmware.s19" if cls is SourceBlock else "changes.json"
    block = make(kind, ref, a2l_ref=raw)
    assert isinstance(block, cls), f"{kind}: expected {cls.__name__}, got {type(block).__name__}"
    assert block.a2l_ref is None, f"{kind}/{raw!r}: a2l_ref={block.a2l_ref!r}"
    wire = fps.flow_to_dict(Flow(name="blank", blocks=[block]))["blocks"][0]
    assert "a2l_ref" not in wire, f"{kind}/{raw!r}: the wire carries {wire!r}"


# --------------------------------------------------------------------------- #
# TC-FB-A2L-05 — the add form clears the A2L input
# --------------------------------------------------------------------------- #

ADD_ARMS = [
    (BLOCK_SOURCE, ("#flow_ref", "prg.s19"), {"#flow_a2l_ref": "firmware.a2l"}),
    (BLOCK_PATCH, ("#flow_ref", "calib_hotfix.json"), {"#flow_a2l_ref": "firmware.a2l"}),
]


@pytest.mark.parametrize("kind,primary,a2l", ADD_ARMS, ids=[arm[0] for arm in ADD_ARMS])
def test_tc_fb_a2l_05_add_clears_the_a2l_input(tmp_path: Path, kind, primary, a2l) -> None:
    """TC-FB-A2L-05 (R-FB-A2L.5): right after a successful Add of a LOAD and
    of a PATCH (2/2 kinds) ``#flow_a2l_ref.value`` is ``""``.

    Mutant control: omitting the clear leaves the previous reference in the
    input → RED. RED on base: the input does not ship.
    """

    async def body(app, pilot, panel, project_dir):
        await _choose_kind(panel, pilot, kind)
        need(panel, primary[0], Input).value = primary[1]
        for input_id, value in a2l.items():
            need(panel, input_id, Input).value = value
        before = len(_chain(panel))
        need(panel, "#flow_add", Button).press()
        await settle(pilot, 4)
        return (
            before,
            len(_chain(panel)),
            need(panel, "#flow_a2l_ref", Input).value,
            _chain(panel)[-1].a2l_ref if _chain(panel) else None,
        )

    before, after, cleared, stored = run(tmp_path, body)
    assert after == before + 1, "the Add must append exactly one block"
    assert stored == "firmware.a2l", f"the added {kind} stored a2l_ref={stored!r}"
    assert cleared == "", f"#flow_a2l_ref must be cleared after Add: {cleared!r}"


# --------------------------------------------------------------------------- #
# TC-FB-A2L-06 — a NUL in the A2L add input refuses the Add
# --------------------------------------------------------------------------- #

NUL_ARMS = [
    (BLOCK_SOURCE, "LOAD", LABEL_LOAD),
    (BLOCK_PATCH, "PATCH", LABEL_PATCH),
]


@pytest.mark.parametrize("kind,kind_label,role", NUL_ARMS, ids=[arm[0] for arm in NUL_ARMS])
def test_tc_fb_a2l_06_nul_a2l_in_the_add_form_refuses(
    tmp_path: Path, kind, kind_label, role
) -> None:
    """TC-FB-A2L-06 (R-FB-A2L.6): a NUL in ``#flow_a2l_ref`` refuses the Add
    for LOAD and PATCH (2/2) with the exact
    ``Add refused: [FLOW-UNSAFE-REF] <KIND> <ROLE> holds a NUL character - not
    a path`` line, chain length unchanged, the raw payload never echoed.

    Mutant control: omitting ``#flow_a2l_ref`` from ``_ADD_PATH_INPUTS`` adds
    the block (or paints the wrong notice) → RED. RED on base: the input is
    not checked and does not ship.
    """
    payload = "bad\x00.a2l"
    expected = (
        f"Add refused: [{fps.FLOW_UNSAFE_REF}] {kind_label} {role} "
        "holds a NUL character - not a path"
    )

    async def body(app, pilot, panel, project_dir):
        await _choose_kind(panel, pilot, kind)
        need(panel, "#flow_ref", Input).value = "prg.s19"
        need(panel, "#flow_a2l_ref", Input).value = payload
        before = len(_chain(panel))
        need(panel, "#flow_add", Button).press()
        await settle(pilot, 4)
        return before, len(_chain(panel)), _notice(panel)

    before, after, (notice, shown) = run(tmp_path, body)
    assert after == before, f"the NUL add appended a block ({before} → {after})"
    assert shown, "the refusal notice must be displayed"
    assert notice == expected, f"the refusal reads {notice!r}"
    assert "\x00" not in notice and "bad" not in notice, (
        f"the raw NUL payload must never be echoed: {notice!r}"
    )


# --------------------------------------------------------------------------- #
# TC-FB-A2L-07 — Browse writes the pick into the A2L input, chain untouched
# --------------------------------------------------------------------------- #


def test_tc_fb_a2l_07_browse_writes_the_picked_ref_without_mutating_the_chain(
    tmp_path: Path,
) -> None:
    """TC-FB-A2L-07 (R-FB-A2L.7): on both surfaces (add form
    ``#flow_a2l_browse`` and Edit Block ``#flow_edit_a2l_browse``) the chooser
    opens, the picked reference lands in the target A2L input, and the chain
    block count is unchanged until Add / Save (2/2 surfaces).

    Mutant control: omitting ``flow_a2l_browse`` from ``_BROWSE_INPUTS`` (or
    from the modal's explicit branch) never opens the chooser / never fills
    the input → RED. RED on base: neither chip ships.
    """

    async def body(app, pilot, panel, project_dir):
        picked_default = "browsed_default.a2l"
        picked_override = "browsed_override.a2l"
        _plant_a2l(project_dir, picked_default)
        _plant_a2l(project_dir, picked_override)

        # -- add form arm --
        await _choose_kind(panel, pilot, BLOCK_SOURCE)
        before_add = len(_chain(panel))
        await _open_chooser(app, pilot, panel, "flow_a2l_browse")
        await _pick_in_chooser(pilot, app.screen, "Project", picked_default)
        await _wait_modal_closed(app, pilot, CHOOSER)
        add_value = need(panel, "#flow_a2l_ref", Input).value
        add_chain = len(_chain(panel))

        # -- edit modal arm --
        panel.set_blocks(
            Flow(name="browse_case", blocks=[PatchBlock("calib_hotfix.json")])
        )
        await settle(pilot, 3)
        modal = await _open_edit(app, pilot, panel, "1")
        await settle(pilot, 2)
        before_edit = [block for block in _chain(panel)]
        await _open_chooser(app, pilot, modal, "flow_edit_a2l_browse")
        await _pick_in_chooser(pilot, app.screen, "Project", picked_override)
        await _wait_modal_closed(app, pilot, CHOOSER)
        await settle(pilot, 2)
        edit_value = need(modal, "#flow_edit_a2l_ref", Input).value
        edit_chain = [block for block in _chain(panel)]
        await _press_labeled(modal, pilot, "cancel")
        await _wait_modal_closed(app, pilot, "FlowBlockEditScreen")
        return (
            (before_add, add_value, add_chain),
            (picked_default, picked_override),
            (before_edit, edit_value, edit_chain),
        )

    (before_add, add_value, add_chain), picks, (before_edit, edit_value, edit_chain) = run(
        tmp_path, body
    )
    picked_default, picked_override = picks
    assert add_value == picked_default, f"the add-form pick landed as {add_value!r}"
    assert add_chain == before_add, "a browse pick must not add a block"
    assert edit_value == picked_override, f"the modal pick landed as {edit_value!r}"
    assert edit_chain == before_edit, "a browse pick must not edit the chain"


# --------------------------------------------------------------------------- #
# TC-FB-A2L-08 / -09 — the card rows and their role colours
# --------------------------------------------------------------------------- #


def test_tc_fb_a2l_08_source_card_paints_a2l_default_in_cyan(tmp_path: Path) -> None:
    """TC-FB-A2L-08 (R-FB-A2L.8): a LOAD carrying ``a2l_ref`` paints the
    ``in · a2l default`` row, the reference text, and both in cyan
    (``insight_style.CYAN``); with ``a2l_ref is None`` the row is absent and
    the chain keeps the shipped height (0 growth) — 3/3 checks.

    Mutant control: omitting the row, or painting it in ``VALUE`` white, turns
    the text / hue assertion RED. RED on base: ``_card_rows`` ignores
    ``SourceBlock.a2l_ref``.
    """
    ref = "firmware.a2l"

    async def body(app, pilot, panel, project_dir):
        panel.set_blocks(
            Flow(name="card_default", blocks=[SourceBlock("prg.s19", a2l_ref=ref)])
        )
        await settle(pilot, 3)
        widget = _pipeline_widget(panel)
        return _plain(widget), _strip_runs(app, widget)

    painted, runs = run(tmp_path, body)
    assert ROW_LOAD in painted, f"the LOAD card must paint {ROW_LOAD!r}:\n{painted}"
    assert ref in painted, f"the LOAD card must paint the ref {ref!r}:\n{painted}"
    label_runs = [run for run in runs if ROW_LOAD in run.text]
    assert label_runs and all(_hue_ok(run.fg, st.CYAN) for run in label_runs), (
        f"{ROW_LOAD!r} must paint cyan: {[(r.text, r.fg) for r in label_runs]!r}"
    )
    value_y = label_runs[0].y + 1
    value_runs = [run for run in runs if run.y == value_y and run.text.strip() == ref]
    assert value_runs, f"the ref must paint on row y={value_y}: {[(r.y, r.text, r.fg) for r in runs]!r}"
    assert all(_hue_ok(run.fg, st.CYAN) for run in value_runs), (
        f"the ref must paint cyan: {[(r.text, r.fg) for r in value_runs]!r}"
    )

    # zero height growth with no a2l_ref: a SOURCE and a PATCH card (the same
    # two input slots) stay the same height — no phantom row is reserved.
    make_text = _attr("s19_app.tui.flow_screens", "pipeline_text")
    with_a2l = make_text([SourceBlock("prg.s19", a2l_ref=ref)], 40)
    without = make_text([SourceBlock("prg.s19")], 40)
    plain_peer = make_text([PatchBlock("calib_hotfix.json")], 40)
    assert "a2l" not in without.plain, f"a card without a2l_ref paints {without.plain!r}"
    assert len(without.plain.splitlines()) == len(plain_peer.plain.splitlines()), (
        "a card without a2l_ref must keep the shipped height"
    )
    assert len(with_a2l.plain.splitlines()) > len(without.plain.splitlines()), (
        "a card with a2l_ref must paint its own row(s)"
    )


def test_tc_fb_a2l_09_patch_card_paints_a2l_override_in_purple(tmp_path: Path) -> None:
    """TC-FB-A2L-09 (R-FB-A2L.9): a PATCH carrying its own ``a2l_ref`` paints
    the ``in · a2l override`` row, the reference text, and both in purple
    (``insight_style.PURPLE``) — 3/3 checks.

    Mutant control: painting the override in cyan, or omitting the row, turns
    the text / hue assertion RED. RED on base: ``_card_rows`` ignores
    ``PatchBlock.a2l_ref``.
    """
    ref = "cal_override.a2l"

    async def body(app, pilot, panel, project_dir):
        panel.set_blocks(
            Flow(
                name="card_override",
                blocks=[
                    SourceBlock("prg.s19"),
                    PatchBlock("calib_hotfix.json", a2l_ref=ref),
                ],
            )
        )
        await settle(pilot, 3)
        widget = _pipeline_widget(panel)
        return _plain(widget), _strip_runs(app, widget)

    painted, runs = run(tmp_path, body)
    assert ROW_PATCH in painted, f"the PATCH card must paint {ROW_PATCH!r}:\n{painted}"
    assert ref in painted, f"the PATCH card must paint the ref {ref!r}:\n{painted}"
    label_runs = [run for run in runs if ROW_PATCH in run.text]
    assert label_runs and all(_hue_ok(run.fg, st.PURPLE) for run in label_runs), (
        f"{ROW_PATCH!r} must paint purple: {[(r.text, r.fg) for r in label_runs]!r}"
    )
    value_y = label_runs[0].y + 1
    value_runs = [run for run in runs if run.y == value_y and run.text.strip() == ref]
    assert value_runs and all(_hue_ok(run.fg, st.PURPLE) for run in value_runs), (
        f"the override ref must paint purple: {[(r.text, r.fg) for r in runs]!r}"
    )


# --------------------------------------------------------------------------- #
# TC-FB-A2L-10 — inheritance from the nearest upstream LOAD (E3-R1 / E3-R5)
# --------------------------------------------------------------------------- #


def test_tc_fb_a2l_10_patch_inherits_the_nearest_upstream_load_a2l(tmp_path: Path) -> None:
    """TC-FB-A2L-10 (R-FB-A2L.10): inheritance arms 1..4.

    1. LOAD #1 ``firmware.a2l`` → PATCH #2 with none paints
       ``in · a2l inherit`` plus ``← #1 firmware.a2l`` in light blue
       (``insight_style.LBLUE``).
    2. E3-R1 (supersedes the stale case row): LOAD #1 (a2l),
       LOAD #3 (``a2l_ref=None``), PATCH #4 (none) still resolves to LOAD #1 —
       the frozen execution service never clears ``declared_a2l`` on a LOAD
       without a reference.
    3. Narrow ``inner=17`` (``CARD_MIN_W=21``) preserves the ``← #1 `` prefix.
    4. A PATCH with its own override paints ``in · a2l override``, never
       ``in · a2l inherit``.

    Mutant control: looking up only the immediately preceding LOAD, or
    clipping the whole string with ``clip_tail`` (losing ``← #1``), turns an
    arm RED. RED on base: no inheritance row ships.
    """
    ref = "firmware.a2l"
    upstream = _attr("s19_app.tui.flow_screens", "_nearest_upstream_source_a2l")

    # arm 2 — the E3-R1 multi-LOAD chain (pure helper).
    multi = [
        SourceBlock("prg.s19", a2l_ref=ref),
        PatchBlock("calib_hotfix.json"),
        SourceBlock("prg_v2.s19"),
        PatchBlock("calib_hotfix.json"),
    ]
    assert upstream(multi, 3) == (1, ref), (
        f"PATCH #4 must still inherit LOAD #1: got {upstream(multi, 3)!r}"
    )
    assert upstream(multi, 1) == (1, ref), (
        f"PATCH #2 must inherit LOAD #1: got {upstream(multi, 1)!r}"
    )
    assert upstream([SourceBlock("prg.s19"), PatchBlock("c.json")], 1) is None, (
        "a LOAD without a2l_ref declares nothing to inherit"
    )

    # arm 3 — narrow prefix preservation (E3-R5 / E5-2: ref > 12 chars forces real clipping at inner=17).
    make_text = _attr("s19_app.tui.flow_screens", "pipeline_text")
    long_ref = "very_long_firmware_name.a2l"
    narrow = make_text(
        [SourceBlock("prg.s19", a2l_ref=long_ref), PatchBlock("calib_hotfix.json")],
        21,
    )
    assert "← #1 " in narrow.plain, (
        f"the narrow card must keep the '← #1 ' prefix:\n{narrow.plain}"
    )
    assert "← #1 …" in narrow.plain, (
        f"the narrow card must clip the ref tail after '← #1 ':\n{narrow.plain}"
    )
    assert all(len(row) == 21 + 4 + 21 for row in narrow.plain.splitlines()), (
        f"narrow 2-card pipeline row width drifted:\n{narrow.plain}"
    )

    # arms 1 and 4 — the painted chain.
    async def body(app, pilot, panel, project_dir):
        panel.set_blocks(
            Flow(
                name="inherit_case",
                blocks=[
                    SourceBlock("prg.s19", a2l_ref=ref),
                    PatchBlock("calib_hotfix.json"),
                ],
            )
        )
        await settle(pilot, 3)
        widget = _pipeline_widget(panel)
        inherited = (_plain(widget), _strip_runs(app, widget))
        panel.set_blocks(
            Flow(
                name="override_case",
                blocks=[
                    SourceBlock("prg.s19", a2l_ref=ref),
                    PatchBlock("calib_hotfix.json", a2l_ref="cal_override.a2l"),
                ],
            )
        )
        await settle(pilot, 3)
        widget = _pipeline_widget(panel)
        return inherited, (_plain(widget), _strip_runs(app, widget))

    (painted, runs), (override_painted, _override_runs) = run(tmp_path, body)
    assert ROW_INHERIT in painted, f"the PATCH card must paint {ROW_INHERIT!r}:\n{painted}"
    inherited_text = f"← #1 {ref}"
    assert inherited_text in painted, (
        f"the inherit row must paint {inherited_text!r}:\n{painted}"
    )
    value_runs = [run for run in runs if inherited_text in run.text]
    assert value_runs, (
        f"the inherit value must paint as its own run: {[(r.text, r.fg) for r in runs]!r}"
    )
    assert all(
        _hue_ok(run.fg, st.LBLUE, min_saturation=0.0) for run in value_runs
    ), f"the inherit value must paint light blue: {[(r.text, r.fg) for r in value_runs]!r}"

    # arm 4 — the override wins over inheritance.
    assert ROW_PATCH in override_painted, override_painted
    assert ROW_INHERIT not in override_painted, (
        "a PATCH carrying its own A2L must not paint the inherit row"
    )


# --------------------------------------------------------------------------- #
# TC-FB-A2L-11 — one origin line per read reference (E3-R4)
# --------------------------------------------------------------------------- #


def test_tc_fb_a2l_11_card_origin_lines_stack_one_per_read_ref() -> None:
    """TC-FB-A2L-11 (R-FB-A2L.11): with a resolver active each read reference
    paints on its own card line — the image/doc origin and
    ``↳ a2l project: <ref>`` are distinct rows (never one concatenated line),
    each strictly inside the card's inner width at 118 and 96 columns; a card
    with no A2L stays single-line (2/2 kinds).

    Mutant control: concatenating both references onto one line turns the
    distinct-row assertion RED. RED on base: no ``_card_annotations`` and no
    A2L origin line.
    """
    annotate = _attr("s19_app.tui.flow_screens", "_card_annotations")
    resolver = lambda ref: "project"  # noqa: E731 - a fixed classifier

    load_lines = [line.plain for line in annotate(
        SourceBlock("firmware.s19", a2l_ref="firmware.a2l"), resolver, 114
    )]
    assert load_lines == [
        "↳ project: firmware.s19",
        "↳ a2l project: firmware.a2l",
    ], f"the LOAD origin lines read {load_lines!r}"

    patch_lines = [line.plain for line in annotate(
        PatchBlock("calib_hotfix.json", a2l_ref="cal_override.a2l"), resolver, 114
    )]
    assert patch_lines == [
        "↳ project: calib_hotfix.json",
        "↳ a2l project: cal_override.a2l",
    ], f"the PATCH origin lines read {patch_lines!r}"

    for width in (114, 92):
        for block in (
            SourceBlock("firmware.s19", a2l_ref="firmware.a2l"),
            PatchBlock("calib_hotfix.json", a2l_ref="cal_override.a2l"),
        ):
            lines = annotate(block, resolver, width)
            assert len(lines) == 2, f"{block.kind}: expected 2 origin lines at {width}"
            for line in lines:
                assert len(line.plain) <= width, (
                    f"{block.kind}: origin line {line.plain!r} overflows {width}"
                )
            assert any("a2l" in line.plain for line in lines), lines

    # a card without an A2L reference keeps the shipped single-line shape.
    single = annotate(SourceBlock("firmware.s19"), resolver, 114)
    assert len(single) == 1, f"a card without a2l_ref must stay single-line: {single!r}"
    assert "a2l" not in single[0].plain, single[0].plain


# --------------------------------------------------------------------------- #
# TC-FB-A2L-12 — the missing A2L line is bold red and clamped (E3-R4)
# --------------------------------------------------------------------------- #


def test_tc_fb_a2l_12_missing_a2l_paints_bold_red() -> None:
    """TC-FB-A2L-12 (R-FB-A2L.12): a missing A2L reference paints
    ``✗ missing a2l: <ref>`` in bold red (``insight_style.RED``) and stays
    strictly inside the card's inner width — LOAD, PATCH, and the narrow
    ``CARD_MIN_W=21`` clamp (``inner=17``) — 3/3 checks.

    Mutant control: painting missing A2L dim grey / yellow, or letting the
    line exceed ``inner`` at 21 columns, turns the hue or width arm RED. RED
    on base: ``_card_annotation`` ignores ``a2l_ref``.
    """
    annotate = _attr("s19_app.tui.flow_screens", "_card_annotations")
    resolver = lambda ref: "missing"  # noqa: E731 - every ref is missing

    def a2l_line(lines):
        matches = [line for line in lines if "missing a2l" in line.plain]
        assert len(matches) == 1, f"expected one missing-A2L line: {[l.plain for l in lines]!r}"
        return matches[0]

    load = annotate(SourceBlock("firmware.s19", a2l_ref="missing_cal.a2l"), resolver, 114)
    line = a2l_line(load)
    assert line.plain.startswith("✗ missing a2l: "), line.plain
    assert "missing_cal.a2l" in line.plain, line.plain
    spans = [span for span in _spans(line) if "missing a2l" in span[0]]
    assert spans, f"the missing-A2L token must be its own span: {_spans(line)!r}"
    assert all(_hue_ok(colour, st.RED) and bold for _text, colour, bold in spans), (
        f"the missing-A2L line must be bold red: {spans!r}"
    )
    for painted in load:
        assert len(painted.plain) <= 114, painted.plain

    patch = annotate(PatchBlock("calib_hotfix.json", a2l_ref="gone.a2l"), resolver, 114)
    patch_line = a2l_line(patch)
    assert patch_line.plain.startswith("✗ missing a2l: "), patch_line.plain
    patch_spans = [span for span in _spans(patch_line) if "missing a2l" in span[0]]
    assert patch_spans and all(
        _hue_ok(colour, st.RED) and bold for _text, colour, bold in patch_spans
    ), patch_spans

    # the narrow clamp: CARD_MIN_W=21 -> inner 17.
    narrow = annotate(
        SourceBlock("firmware.s19", a2l_ref="missing_cal.a2l"), resolver, 17
    )
    narrow_line = a2l_line(narrow)
    assert len(narrow_line.plain) <= 17, (
        f"the missing-A2L line overflows inner=17: {narrow_line.plain!r}"
    )
    assert "✗" in narrow_line.plain, (
        f"the missing marker must survive the narrow clamp: {narrow_line.plain!r}"
    )
    for painted in narrow:
        assert len(painted.plain) <= 17, painted.plain


# --------------------------------------------------------------------------- #
# TC-FB-A2L-13 — Edit Block prefill / save / unexposed-field preservation
# --------------------------------------------------------------------------- #

EDIT_ARMS = [
    (SourceBlock("img.s19", file_type="hex", a2l_ref="firmware.a2l"), LABEL_LOAD, st.CYAN),
    (PatchBlock("calib_hotfix.json", a2l_ref="firmware.a2l"), LABEL_PATCH, st.PURPLE),
]


@pytest.mark.parametrize("block,role,colour", EDIT_ARMS, ids=["source", "patch"])
def test_tc_fb_a2l_13_edit_prefills_saves_and_preserves_unexposed_fields(
    tmp_path: Path, block, role, colour
) -> None:
    """TC-FB-A2L-13 (R-FB-A2L.13): Edit Block on a LOAD and on a PATCH
    (2/2 kinds) shows one A2L input prefilled with the block's current
    reference, labeled ``A2L default`` cyan / ``A2L override`` purple, and
    saves a valid edited reference while preserving the unexposed fields
    (the LOAD's ``file_type="hex"``).

    Mutant control: dropping ``a2l_ref`` or overwriting ``file_type`` in
    ``_candidate_wire`` turns the saved-block assertion RED. RED on base: the
    modal has one input and never exposes ``a2l_ref``.
    """

    async def body(app, pilot, panel, project_dir):
        panel.set_blocks(Flow(name="edit_case", blocks=[block]))
        await settle(pilot, 3)
        modal = await _open_edit(app, pilot, panel, "1")
        await settle(pilot, 2)
        field = need(modal, "#flow_edit_a2l_ref", Input)
        before = field.value
        labels = [
            widget
            for widget in modal.query(Label)
            if _plain(widget).strip() == role
        ]
        assert len(labels) == 1, (
            f"the modal must label the A2L row {role!r}: "
            f"{[_plain(w) for w in modal.query(Label)]!r}"
        )
        _assert_role_colour(app, labels[0], colour, f"the {role} edit label")
        field.value = "new.a2l"
        await _press_labeled(modal, pilot, "save")
        await _wait_modal_closed(app, pilot, "FlowBlockEditScreen")
        return before, _chain(panel)

    before, blocks = run(tmp_path, body)
    assert before == "firmware.a2l", f"the prefill reads {before!r}"
    saved = blocks[0]
    assert saved.a2l_ref == "new.a2l", f"the saved block carries {saved.a2l_ref!r}"
    if isinstance(block, SourceBlock):
        assert saved.file_type == "hex", (
            f"the unexposed file_type must survive the edit: {saved.file_type!r}"
        )


# --------------------------------------------------------------------------- #
# TC-FB-A2L-14 — clearing the A2L input removes the field
# --------------------------------------------------------------------------- #

CLEAR_ARMS = [
    (SourceBlock("prg.s19", a2l_ref="firmware.a2l"), ""),
    (SourceBlock("prg.s19", a2l_ref="firmware.a2l"), "   "),
    (PatchBlock("calib_hotfix.json", a2l_ref="firmware.a2l"), ""),
    (PatchBlock("calib_hotfix.json", a2l_ref="firmware.a2l"), "   "),
]


@pytest.mark.parametrize(
    "block,raw",
    CLEAR_ARMS,
    ids=["source-empty", "source-spaces", "patch-empty", "patch-spaces"],
)
def test_tc_fb_a2l_14_edit_blank_removes_a2l_ref(tmp_path: Path, block, raw: str) -> None:
    """TC-FB-A2L-14 (R-FB-A2L.14): clearing the A2L input to ``""`` or
    ``"   "`` in Edit Block and pressing Save (2/2 kinds × 2 blank forms)
    saves cleanly with ``block.a2l_ref is None`` and ``"a2l_ref"`` absent from
    the serialised wire.

    Mutant control: writing ``candidate["a2l_ref"] = ""`` instead of popping
    makes ``dict_to_flow`` refuse the Save → RED. RED on base: the A2L input
    does not ship.
    """

    async def body(app, pilot, panel, project_dir):
        panel.set_blocks(Flow(name="clear_case", blocks=[block]))
        await settle(pilot, 3)
        modal = await _open_edit(app, pilot, panel, "1")
        await settle(pilot, 2)
        need(modal, "#flow_edit_a2l_ref", Input).value = raw
        await _press_labeled(modal, pilot, "save")
        await _wait_modal_closed(app, pilot, "FlowBlockEditScreen")
        blocks = _chain(panel)
        return blocks[0], fps.flow_to_dict(Flow(name="w", blocks=blocks))["blocks"][0]

    saved, wire = run(tmp_path, body)
    assert saved.a2l_ref is None, f"the saved block carries {saved.a2l_ref!r}"
    assert "a2l_ref" not in wire, f"the wire still carries {wire!r}"


# --------------------------------------------------------------------------- #
# TC-FB-A2L-15 — hostile A2L paths are refused inside the modal (E3-R7)
# --------------------------------------------------------------------------- #

HOSTILE_ARMS = ["bad\x00.a2l", "../escape.a2l", "C:drive.a2l"]


@pytest.mark.parametrize("raw", HOSTILE_ARMS, ids=["nul", "escape", "drive"])
def test_tc_fb_a2l_15_edit_refuses_hostile_a2l_paths(tmp_path: Path, raw: str) -> None:
    """TC-FB-A2L-15 (R-FB-A2L.15): a NUL, an escaping path and a
    drive-relative path in ``#flow_edit_a2l_ref`` (3/3 hostile inputs) all
    refuse the Save INSIDE the modal — the modal stays open,
    ``#block_edit_refusal`` is non-empty, and the chain is unchanged.

    Mutant control: skipping the NUL check or skipping ``dict_to_flow``'s
    ``a2l_ref`` validation dismisses the modal / mutates the chain → RED.
    E3-R7 pins the ``Edit refused: [FLOW-UNSAFE-REF]`` prefix for the NUL arm.
    RED on base: there is no A2L input.
    """

    async def body(app, pilot, panel, project_dir):
        block = SourceBlock("prg.s19", a2l_ref="firmware.a2l")
        panel.set_blocks(Flow(name="hostile_edit", blocks=[block]))
        await settle(pilot, 3)
        modal = await _open_edit(app, pilot, panel, "1")
        await settle(pilot, 2)
        need(modal, "#flow_edit_a2l_ref", Input).value = raw
        await _press_labeled(modal, pilot, "save")
        await settle(pilot, 3)
        topped = type(app.screen).__name__
        refusal = need(modal, "#block_edit_refusal", Static)
        return topped, _plain(refusal), _chain(panel)

    topped, refusal, blocks = run(tmp_path, body)
    assert topped == "FlowBlockEditScreen", "the modal must stay open on a refused Save"
    assert refusal.strip(), "the in-modal refusal must paint"
    assert refusal.startswith("Edit refused:"), refusal
    if "\x00" in raw:
        assert refusal.startswith(f"Edit refused: [{fps.FLOW_UNSAFE_REF}]"), refusal
    assert blocks == [SourceBlock("prg.s19", a2l_ref="firmware.a2l")], (
        f"the chain must stay unchanged: {blocks!r}"
    )


# --------------------------------------------------------------------------- #
# TC-FB-A2L-16 — Flow Execution badges and the lane height (E3-R5 / E3-R6)
# --------------------------------------------------------------------------- #


def test_tc_fb_a2l_16_execution_lane_paints_a2l_badges_and_grows_height(
    tmp_path: Path,
) -> None:
    """TC-FB-A2L-16 (R-FB-A2L.16): across parallel lanes Flow Execution paints
    a read-only colored A2L line — ``a2l <ref>`` cyan for a LOAD default,
    purple for a PATCH override, light blue ``a2l ← #<n> <ref>`` for a PATCH
    inherit — grows the lane by one row so the status line is never clipped,
    and leaves a lane with no A2L at the base height (4/4 states).

    The ``_fx_card_a2l_text`` prefix-preserving clamp (E3-R5) is pinned at
    ``inner=17``; the ``_repaint_lane`` / ``.fx-card-a2l`` sync (E3-R6) is
    pinned by resizing the terminal and re-reading both the widget and
    ``lane_paint_plain``.

    Mutant control: omitting ``_lane_height``'s +1 or omitting the badge
    turns the height / visibility arm RED. RED on base: the panel never reads
    ``a2l_ref``.
    """

    async def body(app, pilot, panel, project_dir):
        default_ref = "firmware.a2l"
        override_ref = "cal_override.a2l"
        long_ref = "very_long_firmware_name.a2l"
        panel.add_lane(
            "pn_default",
            Flow(name="pn_default", blocks=[SourceBlock("prg.s19", a2l_ref=default_ref)]),
        )
        panel.add_lane(
            "pn_override",
            Flow(
                name="pn_override",
                blocks=[PatchBlock("calib_hotfix.json", a2l_ref=override_ref)],
            ),
        )
        panel.add_lane(
            "pn_inherit",
            Flow(
                name="pn_inherit",
                blocks=[
                    SourceBlock("prg.s19", a2l_ref=long_ref),
                    PatchBlock("calib_hotfix.json"),
                ],
            ),
        )
        panel.add_lane(
            "pn_none",
            Flow(name="pn_none", blocks=[SourceBlock("prg.s19")]),
        )
        await settle(pilot, 6)
        heights = [panel._lane_height(index) for index in range(4)]
        badges = []
        for index in range(4):
            badges.append(
                [
                    _plain(widget)
                    for widget in panel.query(f"#fx_lane_{index} .fx-card-a2l")
                ]
            )
        paints = [panel.lane_paint_plain(index) for index in range(4)]
        # E3-R6 / E5-3: collect wide compositor runs first, then resize across a
        # real clipping threshold ((160, 60) -> (54, 60)) so _repaint_lane MUST
        # update .fx-card-a2l widgets to stay synced with lane_paint_plain.
        runs = []
        for index in range(4):
            for widget in panel.query(f"#fx_lane_{index} .fx-card-a2l"):
                runs.extend(_strip_runs(app, widget))
        await pilot.resize_terminal(54, 60)
        await settle(pilot, 6)
        resized = [
            [_plain(widget) for widget in panel.query(f"#fx_lane_{index} .fx-card-a2l")]
            for index in range(4)
        ]
        resized_paints = [panel.lane_paint_plain(index) for index in range(4)]
        return heights, badges, paints, resized, resized_paints, runs

    heights, badges, paints, resized, resized_paints, runs = run_fx(tmp_path, body)
    base_height = heights[3]
    assert heights[0] == base_height + 1, (
        f"an A2L LOAD lane must grow by one row: {heights!r}"
    )
    assert heights[1] == base_height + 1, (
        f"a PATCH-only A2L override lane must grow by one row (E5-3): {heights!r}"
    )
    assert heights[2] == base_height + 1, heights
    assert heights[3] == base_height, "the no-A2L lane keeps the base height"

    assert badges[0] == ["a2l firmware.a2l"], badges[0]
    assert badges[1] == ["a2l cal_override.a2l"], badges[1]
    assert len(badges[2]) == 2, f"the inherit lane carries two badges: {badges[2]!r}"
    assert badges[2][1].startswith("a2l ← #1 "), badges[2]
    assert badges[3] == [], "a lane with no A2L must carry no badge"

    assert "a2l firmware.a2l" in paints[0], paints[0]
    assert "a2l cal_override.a2l" in paints[1], paints[1]
    assert "a2l ← #1 " in paints[2], paints[2]
    assert "a2l " not in paints[3], paints[3]

    # the badges carry their role colours (cyan / purple / light blue);
    # Textual splits non-bold "a2l " and bold "<ref>" into adjacent runs.
    cyan = [run for run in runs if "firmware.a2l" in run.text]
    assert cyan and all(_hue_ok(run.fg, st.CYAN) for run in cyan), (
        [(r.text, r.fg) for r in runs]
    )
    purple = [run for run in runs if "cal_override.a2l" in run.text]
    assert purple and all(_hue_ok(run.fg, st.PURPLE) for run in purple), (
        [(r.text, r.fg) for r in runs]
    )
    inherited = [run for run in runs if "a2l ← #1" in run.text]
    assert inherited and all(
        _hue_ok(run.fg, st.LBLUE, min_saturation=0.0) for run in inherited
    ), [(r.text, r.fg) for r in inherited]

    # E3-R6 / E5-3: shrinking to 54 cols genuinely clips long_ref in lane 2 and
    # _repaint_lane keeps every .fx-card-a2l widget synced with lane_paint_plain.
    assert resized[2] != badges[2], (
        f"resize to 54 cols must re-clip lane 2 badges (E5-3): {resized[2]!r} == {badges[2]!r}"
    )
    assert all("…" in b for b in resized[2]), resized[2]
    for index in range(4):
        for badge in resized[index]:
            assert badge in resized_paints[index], (
                f"lane {index}: {badge!r} missing from lane_paint_plain"
            )

    # E3-R5: the badge clamps to the card's inner width, prefix preserved.
    cell = _attr("s19_app.tui.flow_screens", "_fx_card_a2l_text")
    narrow = cell([SourceBlock("prg.s19", a2l_ref="firmware.a2l")], 0, 17)
    assert narrow is not None, "a LOAD with a2l_ref must build an execution badge"
    assert narrow.plain == "a2l firmware.a2l", narrow.plain
    narrow_inherit = cell(
        [SourceBlock("prg.s19", a2l_ref="very_long_firmware_name.a2l"),
         PatchBlock("calib_hotfix.json")],
        1,
        17,
    )
    assert narrow_inherit is not None, "an inheriting PATCH must build a badge"
    assert narrow_inherit.plain.startswith("a2l ← #1 "), narrow_inherit.plain
    assert len(narrow_inherit.plain) <= 17, narrow_inherit.plain
    assert cell([SourceBlock("prg.s19")], 0, 17) is None, (
        "a block with no explicit or inherited A2L builds no badge"
    )


# --------------------------------------------------------------------------- #
# TC-FB-A2L-17 — hostile A2L content paints literally on every surface
# --------------------------------------------------------------------------- #


def test_tc_fb_a2l_17_hostile_a2l_renders_literally_on_all_surfaces(
    tmp_path: Path,
) -> None:
    """TC-FB-A2L-17 (R-FB-A2L.17): a reference carrying ``HOSTILE_CONTENT +
    HOSTILE_C1`` (markup brackets, link, click action and C0/C1 bytes)
    renders literally on all 3 surfaces — ``FlowBuilderPanel`` card,
    ``FlowBlockEditScreen`` prefill and ``FlowExecutionPanel`` badge — with 0
    ``MarkupError``, 0 foreign span colours/links/actions and 0 control
    characters painted.

    Mutant control: passing ``block.a2l_ref`` through ``Text.from_markup``
    without ``safe_text`` raises ``MarkupError`` or paints a foreign span →
    RED. RED on base: no surface paints ``a2l_ref``.
    """
    hostile = HOSTILE_CONTENT + HOSTILE_C1

    async def body(app, pilot, panel, project_dir):
        panel.set_blocks(
            Flow(name="hostile_a2l", blocks=[SourceBlock("prg.s19", a2l_ref=hostile)])
        )
        await settle(pilot, 4)
        pipeline = _pipeline_widget(panel)
        builder = (_plain(pipeline), pipeline.render())

        modal = await _open_edit(app, pilot, panel, "1")
        await settle(pilot, 3)
        prefilled = need(modal, "#flow_edit_a2l_ref", Input).value
        modal_render = need(modal, "#flow_edit_a2l_ref", Input).render()
        modal_text = prefilled
        await _press_labeled(modal, pilot, "cancel")
        await _wait_modal_closed(app, pilot, "FlowBlockEditScreen")

        fx = await open_flow_execution(app, pilot)
        fx.add_lane(
            "hostile_lane",
            Flow(name="hostile_lane", blocks=[SourceBlock("prg.s19", a2l_ref=hostile)]),
        )
        await settle(pilot, 6)
        lane_text = fx.lane_paint_plain(0)
        badge_widgets = list(fx.query("#fx_lane_0 .fx-card-a2l"))
        badge_renders = [widget.render() for widget in badge_widgets]
        return builder, prefilled, modal_text, modal_render, lane_text, badge_renders

    builder, prefilled, modal_text, modal_render, lane_text, badge_renders = run(
        tmp_path, body, size=(220, 60)
    )
    painted, rendered = builder
    _assert_literal_tail(painted, hostile, "FlowBuilderPanel card")
    _assert_no_foreign_spans(rendered, "FlowBuilderPanel card")

    safe_text = _attr("s19_app.utils", "safe_text")

    expected = safe_text(hostile).plain
    assert prefilled == expected, (
        f"the Edit Block prefill must scrub to the literal text: {prefilled!r}"
    )
    assert CONTROL_CHARS_RE.findall(modal_text) == [], (
        f"the modal paints control bytes: {CONTROL_CHARS_RE.findall(modal_text)!r}"
    )
    _assert_no_foreign_spans(modal_render, "FlowBlockEditScreen")

    _assert_literal_tail(lane_text, hostile, "FlowExecutionPanel lane")
    assert badge_renders, "the hostile lane must still paint its A2L badge"
    for rendered_badge in badge_renders:
        _assert_no_foreign_spans(rendered_badge, "FlowExecutionPanel badge")


# --------------------------------------------------------------------------- #
# TC-FB-A2L-18 — the help copy and the one-row edit inputs
# --------------------------------------------------------------------------- #


def test_tc_fb_a2l_18_help_documents_a2l_and_edit_inputs_paint_unclipped(
    tmp_path: Path,
) -> None:
    """TC-FB-A2L-18 (R-FB-A2L.18): ``WINDOW_HELP_SECTIONS["flow"]`` documents
    ``A2L default`` and ``A2L override`` as TWO separate steps after step 19,
    and the single-row Edit Block inputs (``#flow_edit_ref`` and
    ``#flow_edit_a2l_ref``) paint their value text on a one-row line (region
    height 1, zero ``╭`` clipping) with a visible focus background — 3/3
    checks.

    Mutant control: combining both labels into one step, inserting them
    before step 19, or keeping the default 3-row bordered ``Input`` inside
    ``height: 1`` turns the help / paint assertions RED.
    """
    from s19_app.tui.window_help import WINDOW_HELP_SECTIONS

    steps = WINDOW_HELP_SECTIONS["flow"]["steps"]
    labels = [step.split(" — ")[0].strip() for step in steps]
    assert LABEL_LOAD in labels, f"the flow help must document {LABEL_LOAD!r}: {labels!r}"
    assert LABEL_PATCH in labels, f"the flow help must document {LABEL_PATCH!r}: {labels!r}"
    load_at = labels.index(LABEL_LOAD)
    patch_at = labels.index(LABEL_PATCH)
    assert load_at != patch_at, "the two A2L entries must be separate steps"
    external = [index for index, label in enumerate(labels) if label == "External path"]
    assert external, f"the flow help must keep the 'External path' step: {labels!r}"
    assert load_at > external[0] and patch_at > external[0], (
        f"the A2L steps must follow step 19 (External path at {external[0]}): "
        f"{load_at}/{patch_at}"
    )
    assert steps[load_at].split(" — ", 1)[1].strip(), steps[load_at]
    assert steps[patch_at].split(" — ", 1)[1].strip(), steps[patch_at]

    async def body(app, pilot, panel, project_dir):
        panel.set_blocks(
            Flow(name="paint_case", blocks=[SourceBlock("prg.s19", a2l_ref="firmware.a2l")])
        )
        await settle(pilot, 3)
        modal = await _open_edit(app, pilot, panel, "1")
        await settle(pilot, 3)
        reads = {}
        for widget_id in ("#flow_edit_ref", "#flow_edit_a2l_ref"):
            widget = need(modal, widget_id, Input)
            widget.focus()
            await settle(pilot, 4)
            value = widget.value
            rows = painted_rows(app, widget)
            focused_bg = _value_bg(app, widget, value)
            need(modal, "#flow_edit_cancel", Button).focus()
            await settle(pilot, 4)
            blurred_bg = _value_bg(app, widget, value)
            reads[widget_id] = (widget.region.height, value, rows, focused_bg, blurred_bg)
        return reads

    reads = run(tmp_path, body)
    for widget_id, (height, value, rows, focused_bg, blurred_bg) in reads.items():
        assert height == 1, f"{widget_id}: the single-row input is {height} rows tall"
        assert any(value in row for row in rows), (
            f"{widget_id}: the value {value!r} must paint, got {rows!r}"
        )
        assert not any("╭" in row for row in rows), (
            f"{widget_id}: the clipped input border paints instead of the value: {rows!r}"
        )
        assert focused_bg is not None and blurred_bg is not None, (
            f"{widget_id}: no value background painted ({focused_bg!r}/{blurred_bg!r})"
        )
        assert focused_bg != blurred_bg, (
            f"{widget_id}: the focus background must differ from the unfocused one "
            f"({focused_bg!r})"
        )


def _value_bg(app, widget, value: str):
    """The painted background behind ``widget``'s value text."""
    runs = [run for run in _strip_runs(app, widget) if value in run.text]
    return runs[0].bg if runs else None
