"""AT-FB-A2L-01, AT-FB-A2L-02, AT-FB-A2L-03 — Flow Builder A2L Reference Input (Variant C): black-box ATs.

Drives ``S19TuiApp`` under Textual's Pilot across Flow Builder (``8``),
``FileRefChooserScreen``, ``FlowBlockEditScreen``, and Flow Execution (``]``).
Every top-level import exists on clean base ``b5ebdb0d`` so pytest collects
cleanly and fails RED on missing Inc-1 behaviour.
"""
from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Optional

from textual.widgets import Button, Input, Label, ListItem, ListView, Static

from s19_app.core import S19File
from s19_app.tui import insight_style as st
from s19_app.tui.app import S19TuiApp
from s19_app.tui.services.flow_model import (
    BLOCK_PATCH, BLOCK_SOURCE, BLOCK_WRITE_OUT, Flow, PatchBlock, SourceBlock, WriteOutBlock,
)
from s19_app.tui.services.flow_persistence_service import FLOW_UNSAFE_REF, FLOWS_SUBDIR
import importlib
from tests.b97_fixtures import (
    HOSTILE_C1, HOSTILE_CONTENT, flow_project, import_flow, load_flow,
    open_flow_builder, open_flow_execution, run_lanes, write_flow,
)
from tests.b97_probes import hue_matches, is_displayed, painted_rows, settle, settled, span_colours

SIZE = (140, 60)
_S19_CLEAN = "S107100001020304DE\nS9030000FC\n"
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_CHOOSER_SECTIONS = ("Project", "Temp / workarea", "Loaded artifacts")
ALLOWED_COLOURS = frozenset(
    c.lower() for c in (
        st.VALUE, st.DGRAY, st.CYAN, st.DEPTH_BORDER, st.HILITE, st.GREEN,
        st.CRC_FAMILY, st.PURPLE, st.LBLUE, st.RED, st.YELLOW, "#56e0d6",
    )
)


def _a2l_text(address: int) -> str:
    return (
        "/begin PROJECT P\n/begin MODULE M\n/begin MEASUREMENT RawByte\n"
        f"UBYTE NO_COMPU_METHOD 0 0 0 255\nECU_ADDRESS 0x{address:08X}\n"
        "/end MEASUREMENT\n/end MODULE\n/end PROJECT\n"
    )


def _changeset_json(entries: list[dict]) -> str:
    return json.dumps({
        "format": "s19app-changeset", "version": "2.0", "kind": "change",
        "encoding": "utf-8", "value_mode": "text", "entries": entries,
    })


def _plant_a2l_fixtures(project_dir: Path) -> None:
    files = {
        "base.s19": _S19_CLEAN,
        "firmware.a2l": _a2l_text(0x1001),
        "cal_override.a2l": _a2l_text(0x1002),
        "sym_funnel.json": _changeset_json(
            [{"type": "bytes", "address": "0x00001001", "bytes": "${VAL}", "symbol": "RawByte"}]
        ),
        "sym_patch_inh.json": _changeset_json(
            [{"type": "bytes", "address": "0x00001001", "bytes": "5A", "symbol": "RawByte"}]
        ),
        "sym_patch_ovr.json": _changeset_json(
            [{"type": "bytes", "address": "0x00001002", "bytes": "5A", "symbol": "RawByte"}]
        ),
        "addr_patch.json": _changeset_json(
            [{"type": "bytes", "address": "0x00001000", "bytes": "AA"}]
        ),
    }
    for name, body in files.items():
        (project_dir / name).write_text(body, encoding="utf-8")


def _read_s19_bytes(path: Path) -> dict[int, int]:
    return S19File(str(path)).get_memory_map()


def _need(root, selector: str, kind=None):
    found = list(root.query(selector))
    assert len(found) == 1, f"{selector}: expected 1 widget, found {len(found)}"
    if kind is not None:
        assert isinstance(found[0], kind), f"{selector}: expected {kind.__name__}, got {type(found[0]).__name__}"
    return found[0]


def _plain(widget) -> str:
    if isinstance(widget, Button):
        return str(widget.label)
    rendered = widget.render()
    return rendered.plain if hasattr(rendered, "plain") else str(rendered)


async def _wait_modal(app, pilot, class_name: str, attempts: int = 150):
    for _ in range(attempts):
        await pilot.pause()
        if type(app.screen).__name__ == class_name:
            await settle(pilot, 2)
            return app.screen
    raise AssertionError(f"{class_name} never topped (active: {type(app.screen).__name__})")


async def _wait_modal_closed(app, pilot, class_name: str, attempts: int = 150) -> None:
    for _ in range(attempts):
        await pilot.pause()
        if type(app.screen).__name__ != class_name:
            return
    raise AssertionError(f"{class_name} never dismissed")


async def _pick_chooser(pilot, modal, section: str, name: str) -> None:
    headers = sorted(
        [w for w in list(modal.query(Static)) + list(modal.query(Label)) if _plain(w).strip() in _CHOOSER_SECTIONS],
        key=lambda w: (w.region.y, w.region.x),
    )
    tops = [w.region.y for w in headers if _plain(w).strip() == section]
    assert len(tops) == 1, f"{section!r}: expected 1 header, found {len(tops)}"
    top = tops[0]
    bottom = min((w.region.y for w in headers if w.region.y > top), default=top + 10**6)
    in_band = lambda w: bool(w.display) and top < w.region.y < bottom and name in _plain(w)
    buttons = [w for w in modal.query(Button) if in_band(w)]
    items = [w for w in modal.query(ListItem) if in_band(w)]
    assert len(buttons) + len(items) == 1, f"{section}/{name!r}: found {len(buttons)} btn + {len(items)} item"
    if buttons:
        buttons[0].press()
    else:
        view = items[0].parent
        while view is not None and not isinstance(view, ListView):
            view = view.parent
        assert isinstance(view, ListView)
        view.index = list(view.query(ListItem)).index(items[0])
        view.focus()
        await settle(pilot, 2)
        await pilot.press("enter")
    await settle(pilot, 3)


async def _open_edit(app, pilot, panel, block_num: str):
    _need(panel, "#flow_pick", Input).value = block_num
    _need(panel, "#flow_edit", Button).press()
    return await _wait_modal(app, pilot, "FlowBlockEditScreen")


async def _browse_pick(app, pilot, host, button_id: str, name: str) -> None:
    _need(host, f"#{button_id}", Button).press()
    chooser = await _wait_modal(app, pilot, "FileRefChooserScreen")
    await _pick_chooser(pilot, chooser, "Project", name)
    await _wait_modal_closed(app, pilot, "FileRefChooserScreen")


async def _choose_kind(pilot, panel, kind: str) -> None:
    _need(panel, f"#flow_palette_{kind}", Button).press()
    await settled(pilot, lambda: panel._kind == kind, f"kind chip {kind} selected")


def _fg_matches(fg: Optional[str], target: str) -> bool:
    """Match painted hex: 4-deg hue window for saturated accents, RGB proximity
    for pastel ``LBLUE`` (sat 0.194 < ``b97_probes.MIN_SATURATION``)."""
    if not fg:
        return False
    if target.lower() == st.LBLUE.lower():
        r1, g1, b1 = (int(fg[i : i + 2], 16) for i in (1, 3, 5))
        r2, g2, b2 = (int(target[i : i + 2], 16) for i in (1, 3, 5))
        return max(abs(r1 - r2), abs(g1 - g2), abs(b1 - b2)) <= 12
    return hue_matches(fg, target)


def _strip_runs_matching(
    app, widget, needle: str, target_fg: str, *, bold: Optional[bool] = None
) -> list[tuple[int, str, Optional[str], bool]]:
    merged: list[tuple[int, str, Optional[str], bool]] = []
    strips = app.screen._compositor.render_strips()
    region = widget.region
    for y in range(region.y, min(region.y + region.height, len(strips))):
        for seg in strips[y].crop(region.x, region.x + region.width):
            if not seg.text or seg.style is None:
                continue
            color = seg.style.color
            triplet = color.get_truecolor() if (color is not None and hasattr(color, "get_truecolor")) else None
            fg = triplet.hex if triplet is not None else None
            bld = bool(seg.style.bold)
            if merged and merged[-1][0] == y and merged[-1][2] == fg and (bold is None or merged[-1][3] == bld):
                ry, txt, rfg, rbld = merged[-1]
                merged[-1] = (ry, txt + seg.text, rfg, rbld or bld)
            else:
                merged.append((y, seg.text, fg, bld))
    return [
        r for r in merged
        if needle in r[1] and _fg_matches(r[2], target_fg) and (bold is None or r[3] is bold)
    ]


def _foreign_spans(app, widget) -> list[str]:
    spans = getattr(widget.render(), "spans", None)
    if not spans:
        return []
    span_runs = [r for r in span_colours(app, widget) if r.source == "span"]
    offenders: list[str] = []
    for run, span in zip(span_runs, spans):
        style_text = str(span.style).strip()
        if run.fg is not None and run.fg.lower() not in ALLOWED_COLOURS:
            offenders.append(f"{run.fg} | {style_text}")
        elif style_text in ("bold", "red") or any(tok in style_text for tok in ("link", "click", "@", "meta")):
            offenders.append(f"{run.fg} | {style_text}")
    return offenders


def test_at_fb_a2l_01_full_symbol_funnel_flow_end_to_end(tmp_path: Path) -> None:
    """AT-FB-A2L-01 (US-FB-A2L-01): end-to-end Flow Builder journey proving
    R-FB-ADD.17, R-FB-A2L.1, R-FB-A2L.2, R-FB-A2L.3, R-FB-A2L.5, R-FB-A2L.7,
    R-FB-A2L.8, R-FB-A2L.9, R-FB-A2L.10, R-FB-A2L.11, R-FB-A2L.13, R-FB-A2L.14.
    """

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=SIZE) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            _plant_a2l_fixtures(project_dir)
            panel = await open_flow_builder(app, pilot)
            pipeline = _need(panel, "#flow_pipeline", Static)
            assert len(panel._blocks) == 0 and "in · a2l" not in _plain(pipeline)

            # (a) LOAD -> Browse firmware.a2l -> Add (cyan default + origin).
            await _choose_kind(pilot, panel, BLOCK_SOURCE)
            assert is_displayed(_need(panel, "#flow_a2l_row"))
            a2l_label = _need(panel, "#flow_a2l_label", Label)
            assert _plain(a2l_label).strip() == "A2L default"
            assert _strip_runs_matching(app, a2l_label, "A2L default", st.CYAN)

            _need(panel, "#flow_ref", Input).value = "base.s19"
            await _browse_pick(app, pilot, panel, "flow_a2l_browse", "firmware.a2l")
            assert _need(panel, "#flow_a2l_ref", Input).value == "firmware.a2l" and len(panel._blocks) == 0

            _need(panel, "#flow_add", Button).press()
            await settled(pilot, lambda: len(panel._blocks) == 1, "LOAD block added")
            await settle(pilot, 2)
            assert _need(panel, "#flow_a2l_ref", Input).value == "" and panel._blocks[0].a2l_ref == "firmware.a2l"
            pipe_text = _plain(pipeline)
            assert "in · a2l default" in pipe_text and "↳ a2l project: firmware.a2l" in pipe_text
            assert _strip_runs_matching(app, pipeline, "in · a2l default", st.CYAN)
            assert _strip_runs_matching(app, pipeline, "firmware.a2l", st.CYAN, bold=True)

            # (b) PATCH with blank A2L inherits from LOAD #1 (light blue).
            await _choose_kind(pilot, panel, BLOCK_PATCH)
            assert is_displayed(_need(panel, "#flow_a2l_row"))
            assert _plain(a2l_label).strip() == "A2L override"
            assert _strip_runs_matching(app, a2l_label, "A2L override", st.PURPLE)
            _need(panel, "#flow_ref", Input).value = "sym_funnel.json"
            _need(panel, "#flow_a2l_ref", Input).value = ""
            _need(panel, "#flow_add", Button).press()
            await settled(pilot, lambda: len(panel._blocks) == 2, "PATCH block added")
            await settle(pilot, 2)
            assert panel._blocks[1].a2l_ref is None
            pipe_text = _plain(pipeline)
            assert "in · a2l inherit" in pipe_text and "← #1 firmware.a2l" in pipe_text
            assert _strip_runs_matching(app, pipeline, "← #1 firmware.a2l", st.LBLUE)

            # (c) Edit Block #2 -> Browse cal_override.a2l -> Save (purple override + origin).
            modal = await _open_edit(app, pilot, panel, "2")
            assert any("A2L override" in _plain(lbl) for lbl in modal.query(Label))
            assert _need(modal, "#flow_edit_a2l_ref", Input).value == ""
            await _browse_pick(app, pilot, modal, "flow_edit_a2l_browse", "cal_override.a2l")
            assert _need(modal, "#flow_edit_a2l_ref", Input).value == "cal_override.a2l"
            _need(modal, "#flow_edit_save", Button).press()
            await _wait_modal_closed(app, pilot, "FlowBlockEditScreen")
            await settle(pilot, 2)
            assert panel._blocks[1].a2l_ref == "cal_override.a2l" and panel._blocks[0].file_type == "s19"
            pipe_text = _plain(pipeline)
            assert "in · a2l override" in pipe_text and "↳ a2l project: cal_override.a2l" in pipe_text
            assert "in · a2l inherit" not in pipe_text
            assert _strip_runs_matching(app, pipeline, "in · a2l override", st.PURPLE)
            assert _strip_runs_matching(app, pipeline, "cal_override.a2l", st.PURPLE, bold=True)

            # (d) Edit Block #2 -> prefill -> clear -> Save restores inherit.
            modal = await _open_edit(app, pilot, panel, "2")
            assert _need(modal, "#flow_edit_a2l_ref", Input).value == "cal_override.a2l"
            _need(modal, "#flow_edit_a2l_ref", Input).value = ""
            _need(modal, "#flow_edit_save", Button).press()
            await _wait_modal_closed(app, pilot, "FlowBlockEditScreen")
            await settle(pilot, 2)
            assert panel._blocks[1].a2l_ref is None
            pipe_text = _plain(pipeline)
            assert "in · a2l inherit" in pipe_text and "← #1 firmware.a2l" in pipe_text
            assert "in · a2l override" not in pipe_text
            assert _strip_runs_matching(app, pipeline, "← #1 firmware.a2l", st.LBLUE)

            # (e) Add WRITE-OUT, add funnel VAL=5A (0x5A == 90), Save, Run, verify S19 bytes.
            await _choose_kind(pilot, panel, BLOCK_WRITE_OUT)
            assert not is_displayed(_need(panel, "#flow_a2l_row"))
            _need(panel, "#flow_ref", Input).value = "patched.s19"
            _need(panel, "#flow_add", Button).press()
            await settled(pilot, lambda: len(panel._blocks) == 3, "WRITE-OUT block added")

            _need(panel, "#flow_funnel_toggle", Button).press()
            await settled(pilot, lambda: is_displayed(_need(panel, "#flow_funnel_editor")), "funnel visible")
            _need(panel, "#flow_funnel_name", Input).value = "VAL"
            _need(panel, "#flow_funnel_value", Input).value = "5A"
            _need(panel, "#flow_funnel_add", Button).press()
            await settled(pilot, lambda: ("VAL", "5A") in panel._funnel, "VAL funnel added")

            _need(panel, "#flow_save", Button).press()
            save_modal = await _wait_modal(app, pilot, "SaveFlowScreen")
            _need(save_modal, "#flow_save_name", Input).value = "sym_funnel"
            _need(save_modal, "#flow_save_ok", Button).press()
            await _wait_modal_closed(app, pilot, "SaveFlowScreen")
            saved_path = project_dir / FLOWS_SUBDIR / "sym_funnel.json"
            await settled(pilot, saved_path.is_file, "sym_funnel.json saved")
            wire = json.loads(saved_path.read_text(encoding="utf-8"))
            assert wire["blocks"][0]["a2l_ref"] == "firmware.a2l"
            assert "a2l_ref" not in wire["blocks"][1] and wire["funnel"] == [["VAL", "5A"]]

            out_path = project_dir / "patched.s19"
            assert not out_path.exists()
            _need(panel, "#flow_run", Button).press()
            await settled(
                pilot,
                lambda: out_path.is_file() and bool(panel.query("#flow_result .flow-banner")),
                "flow run wrote patched.s19",
            )
            mem = _read_s19_bytes(out_path)
            assert mem[0x1001] == 0x5A and mem[0x1002] == 0x03
            assert mem[0x1000] == 0x01 and mem[0x1003] == 0x04

    asyncio.run(_drive())


def test_at_fb_a2l_02_flow_execution_parallel_lanes_with_a2l(tmp_path: Path) -> None:
    """AT-FB-A2L-02 (US-FB-A2L-01): parallel Flow Execution lanes verifying
    R-FB-A2L.10, R-FB-A2L.16.
    """

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=SIZE) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            _plant_a2l_fixtures(project_dir)
            write_flow(project_dir, "lane_inherit", [
                SourceBlock("base.s19", a2l_ref="firmware.a2l"),
                PatchBlock("sym_patch_inh.json"), WriteOutBlock("out_inh.s19"),
            ])
            write_flow(project_dir, "lane_override", [
                SourceBlock("base.s19", a2l_ref="firmware.a2l"),
                PatchBlock("sym_patch_ovr.json", a2l_ref="cal_override.a2l"), WriteOutBlock("out_ovr.s19"),
            ])
            write_flow(project_dir, "lane_baseline", [
                SourceBlock("base.s19"), PatchBlock("addr_patch.json"), WriteOutBlock("out_base.s19"),
            ])

            panel = await open_flow_execution(app, pilot)
            assert panel.lane_count() == 0
            for stem in ("lane_inherit", "lane_override", "lane_baseline"):
                await import_flow(app, pilot, stem)
            await settled(pilot, lambda: all(app.query_one(f"#fx_lane_{i}").region.width > 0 for i in range(3)), "lanes laid out")
            await settle(pilot, 3)

            h0, h1, h2 = panel._lane_height(0), panel._lane_height(1), panel._lane_height(2)
            assert h0 == h2 + 1 and h1 == h2 + 1, f"heights: {(h0, h1, h2)}"

            b0 = list(panel.query("#fx_lane_0 .fx-card-a2l"))
            b1 = list(panel.query("#fx_lane_1 .fx-card-a2l"))
            assert len(b0) == 2 and len(b1) == 2 and list(panel.query("#fx_lane_2 .fx-card-a2l")) == []
            assert all(isinstance(w, Static) and not isinstance(w, (Input, Button)) for w in b0 + b1)
            assert list(panel.query("#fx_card_0_2 .fx-card-a2l")) == []
            assert list(panel.query("#fx_card_1_2 .fx-card-a2l")) == []

            assert _strip_runs_matching(app, _need(panel, "#fx_card_0_0 .fx-card-a2l", Static), "a2l firmware.a2l", st.CYAN)
            assert _strip_runs_matching(app, _need(panel, "#fx_card_0_1 .fx-card-a2l", Static), "a2l ← #1", st.LBLUE)
            assert _strip_runs_matching(app, _need(panel, "#fx_card_1_0 .fx-card-a2l", Static), "a2l firmware.a2l", st.CYAN)
            assert _strip_runs_matching(app, _need(panel, "#fx_card_1_1 .fx-card-a2l", Static), "a2l cal_override.a2l", st.PURPLE)

            p0, p1, p2 = panel.lane_paint_plain(0), panel.lane_paint_plain(1), panel.lane_paint_plain(2)
            assert "a2l firmware.a2l" in p0 and "a2l ← #1" in p0
            assert "a2l firmware.a2l" in p1 and "a2l cal_override.a2l" in p1 and "a2l" not in p2
            assert all(not (project_dir / f).exists() for f in ("out_inh.s19", "out_ovr.s19", "out_base.s19"))

            await run_lanes(app, pilot, panel)
            await settle(pilot, 3)
            for lane_i in range(3):
                for card_j in range(3):
                    assert _need(panel, f"#fx_card_{lane_i}_{card_j} .fx-card-status", Static).region.height >= 1
                painted_lane = panel.lane_paint_plain(lane_i)
                assert "▓ done" in painted_lane, painted_lane

            mem_inh, mem_ovr, mem_base = (
                _read_s19_bytes(project_dir / f) for f in ("out_inh.s19", "out_ovr.s19", "out_base.s19")
            )
            assert mem_inh[0x1001] == 0x5A and mem_inh[0x1002] == 0x03
            assert mem_ovr[0x1002] == 0x5A and mem_ovr[0x1001] == 0x02
            assert mem_base[0x1000] == 0xAA and mem_base[0x1001] == 0x02 and mem_base[0x1002] == 0x03

    asyncio.run(_drive())


def test_at_fb_a2l_03_hostile_a2l_inputs_across_all_surfaces(tmp_path: Path) -> None:
    """AT-FB-A2L-03 (US-FB-A2L-01): hostile A2L inputs across every shipped
    surface verifying R-FB-A2L.6, R-FB-A2L.12, R-FB-A2L.15, R-FB-A2L.17.
    """
    hostile = HOSTILE_CONTENT + HOSTILE_C1
    _safe_text = getattr(importlib.import_module("s19_app.utils"), "safe_text")
    assert "[" in _safe_text(hostile).plain

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=SIZE) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            _plant_a2l_fixtures(project_dir)
            panel = await open_flow_builder(app, pilot)
            notice = _need(panel, "#flow_wiring_notice", Static)
            pipeline = _need(panel, "#flow_pipeline", Static)

            # (a) Add-form NUL refusal on LOAD and PATCH (chain stays empty).
            assert len(panel._blocks) == 0
            for kind, ref_val, expected in (
                (BLOCK_SOURCE, "base.s19", f"Add refused: [{FLOW_UNSAFE_REF}] LOAD A2L default holds a NUL character - not a path"),
                (BLOCK_PATCH, "sym_patch_inh.json", f"Add refused: [{FLOW_UNSAFE_REF}] PATCH A2L override holds a NUL character - not a path"),
            ):
                await _choose_kind(pilot, panel, kind)
                _need(panel, "#flow_ref", Input).value = ref_val
                a2l_in = _need(panel, "#flow_a2l_ref", Input)
                a2l_in.value = "bad\x00.a2l"
                assert "\x00" in a2l_in.value
                _need(panel, "#flow_add", Button).press()
                await settled(pilot, lambda: is_displayed(notice) and bool(_plain(notice).strip()), f"{kind} NUL refusal")
                assert len(panel._blocks) == 0 and _plain(notice).strip() == expected and "\x00" not in _plain(notice)

            # (b) Edit Block refuses NUL, path escape, and drive-relative refs.
            originals = [SourceBlock("base.s19", a2l_ref="firmware.a2l"), PatchBlock("sym_patch_inh.json")]
            panel.set_blocks(Flow(name="edit_guard", blocks=list(originals)))
            await settle(pilot, 3)
            modal = await _open_edit(app, pilot, panel, "2")
            refusal_w = _need(modal, "#block_edit_refusal", Static)
            nul_refusal = f"Edit refused: [{FLOW_UNSAFE_REF}] PATCH A2L override holds a NUL character - not a path"
            for bad_ref in ("bad\x00.a2l", "../escape.a2l", "C:drive.a2l"):
                _need(modal, "#flow_edit_a2l_ref", Input).value = bad_ref
                _need(modal, "#flow_edit_save", Button).press()
                await settle(pilot, 3)
                assert type(app.screen).__name__ == "FlowBlockEditScreen" and is_displayed(refusal_w)
                refusal_text = _plain(refusal_w).strip()
                assert refusal_text.startswith("Edit refused:") and "\x00" not in refusal_text
                assert (refusal_text == nul_refusal) if "\x00" in bad_ref else (refusal_text != nul_refusal)
                assert list(panel._blocks) == originals
            _need(modal, "#flow_edit_cancel", Button).press()
            await _wait_modal_closed(app, pilot, "FlowBlockEditScreen")
            assert list(panel._blocks) == originals

            # (c) Missing explicit a2l_ref paints bold RED (#fd8383) on LOAD & PATCH.
            panel.set_blocks(Flow(name="missing_a2l", blocks=[
                SourceBlock("base.s19", a2l_ref="ghost_load.a2l"),
                PatchBlock("sym_patch_inh.json", a2l_ref="ghost_patch.a2l"),
            ]))
            await settle(pilot, 4)
            pipe_text = _plain(pipeline)
            assert "✗ missing a2l: ghost_load.a2l" in pipe_text and "✗ missing a2l: ghost_patch.a2l" in pipe_text
            assert _strip_runs_matching(app, pipeline, "✗ missing a2l: ghost_load.a2l", st.RED, bold=True)
            assert _strip_runs_matching(app, pipeline, "✗ missing a2l: ghost_patch.a2l", st.RED, bold=True)

            # (d) HOSTILE_CONTENT + HOSTILE_C1 across Builder, Edit Block, Execution.
            write_flow(project_dir, "hostile_a2l", [
                SourceBlock("base.s19", a2l_ref=hostile), PatchBlock("sym_patch_inh.json", a2l_ref=hostile),
                PatchBlock("sym_patch_inh.json"), WriteOutBlock("out_hostile.s19"),
            ])
            await load_flow(app, pilot, "hostile_a2l")
            await settle(pilot, 3)
            assert panel._flow_name == "hostile_a2l" and len(panel._blocks) == 4
            builder_rows = "\n".join(painted_rows(app, pipeline))
            assert "[" in builder_rows and not CONTROL_CHARS_RE.search(builder_rows)
            assert _foreign_spans(app, pipeline) == []

            modal = await _open_edit(app, pilot, panel, "1")
            assert "[" in _need(modal, "#flow_edit_a2l_ref", Input).value
            modal_rows = "\n".join(painted_rows(app, modal.query_one("#block_edit_dialog")))
            assert "[" in modal_rows and not CONTROL_CHARS_RE.search(modal_rows)
            for w in list(modal.query(Static)) + list(modal.query(Label)):
                assert _foreign_spans(app, w) == [], f"foreign span on {w.id!r}"
            _need(modal, "#flow_edit_cancel", Button).press()
            await _wait_modal_closed(app, pilot, "FlowBlockEditScreen")

            fx_panel = await open_flow_execution(app, pilot)
            await import_flow(app, pilot, "hostile_a2l")
            await settled(pilot, lambda: fx_panel.lane_count() == 1 and app.query_one("#fx_lane_0").region.width > 0, "hostile lane laid out")
            await settle(pilot, 3)
            fx_badges = list(fx_panel.query("#fx_lane_0 .fx-card-a2l"))
            assert len(fx_badges) == 3
            lane_rows = "\n".join(painted_rows(app, fx_panel.query_one("#fx_lane_0")))
            assert "[" in fx_panel.lane_paint_plain(0) and not CONTROL_CHARS_RE.search(lane_rows)
            for badge in fx_badges:
                assert _foreign_spans(app, badge) == []

    asyncio.run(_drive())
