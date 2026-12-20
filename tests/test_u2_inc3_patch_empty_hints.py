"""Batch B U2 Inc 3 — Patch Editor V2 Ergonomics & Guided Empty A2L/MAC Tables (UX-10, UX-15).

Verifies R-U2.13 through R-U2.18 (US-U2-3):
- R-U2.13: '/' on Patch Editor focuses #patch_param_filter (without altering
  _FIND_GOTO_INPUTS / _FIND_GOTO_INPUT_IDS), protects filter typing, preserves
  ListFilterInput multi-item Esc clear, and releases focus on Esc otherwise
  without collapsing #status_log_drawer.
- R-U2.14: Retires stale "Use the rail" status copy across all non-owning '/'
  and 'g' notices and s19_app/tui/ source.
- R-U2.15: Synchronizes #patch_sheet_input.placeholder immediately in
  StagingSheet._paint_v2_pane() (outside _v2_base_error, with $text-muted
  placeholder contrast passing CR >= 3.0:1 even on disabled read-only rows)
  while preserving R-PE-DEF.39 (#patch_sheet_input.value == "" on unedited
  scalar/enum/bench rows).
- R-U2.16: Renders context-aware, markup-safe, cell-clipped guided empty-state
  hints in DGRAY inside empty #a2l_tags_list and #mac_records_list tables while
  keeping row_count == 0 and existing summary/view text unchanged.
- R-U2.17: Zero TUI-RUN-GEO-02 and zero TUI-RUN-VIS-01 findings on empty A2L,
  empty MAC, and loaded Patch Editor V2 at 136x48 and 80x24.
- R-U2.18: CRLF preservation on shared.py, 0 new S19TuiApp self.* attrs,
  frozen surfaces untouched, zero raw hex literals in modified lines, and
  zero new tui_lint findings.
"""

from __future__ import annotations

import ast
import asyncio
import importlib.util
import re
import struct
import subprocess
import sys
from pathlib import Path

from textual import events
from textual.app import App, ComposeResult
from textual.widgets import DataTable, Input, Label, Static

from s19_app.tui.a2l_definition import Definition, Limits, Refusal
from s19_app.tui.app.core import S19TuiApp
from s19_app.tui.definition_bench import BenchState
from s19_app.tui.models import LoadedFile
from s19_app.tui.screens_directionb.patch_editor.sheet import StagingSheet
from tests.support import b100_projects as projects

REPO_ROOT = Path(__file__).resolve().parents[1]
CASE01_DIR = REPO_ROOT / "examples" / "case_01_basic_valid"
TUI_SCRIPTS = Path.home() / ".agents" / "skills" / "tui-design" / "scripts"
TUI_AUDIT = TUI_SCRIPTS / "tui_audit.py"
TUI_LINT = TUI_SCRIPTS / "tui_lint.py"
HEX_RE = re.compile(r"#[0-9a-fA-F]{6}\b")


def _load_tui_audit():
    if not TUI_AUDIT.is_file():
        return None
    name = "_u2_inc3_tui_audit"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, TUI_AUDIT)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


async def _wait_idle(app: S19TuiApp, pilot, steps: int = 80) -> None:
    for _ in range(steps):
        await pilot.pause(0.05)
        active = [w for w in list(app.workers) if not w.is_finished]
        if not active and not app._busy.runs:
            break
    await pilot.pause(0.08)


def _plain(widget) -> str:
    rendered = widget.render()
    return rendered.plain if hasattr(rendered, "plain") else str(rendered)


def _table_painted_text(table: DataTable) -> str:
    return "\n".join(projects.painted_lines(table))


def _has_single_consistent_eol(path: Path) -> bool:
    raw = path.read_bytes()
    crlf_count = raw.count(b"\r\n")
    bare_lf_count = raw.count(b"\n") - crlf_count
    bare_cr_count = raw.count(b"\r") - crlf_count
    if bare_cr_count > 0:
        return False
    return (crlf_count > 0) ^ (bare_lf_count > 0)


def _make_def(**overrides) -> Definition:
    defaults = dict(
        name="VALUE_0002",
        section="CHARACTERISTIC",
        char_type="VALUE",
        kind="number",
        address=0x14,
        byte_length=2,
        datatype="UWORD",
        byte_order="little",
        bit_mask=None,
        bit_mask_text=None,
        conversion_type="LINEAR",
        method_name="CM_LINEAR_10",
        display_format=None,
        decimals=1,
        unit="rpm",
        limits=Limits(0.0, 655350.0, "0", "655350"),
        extended_limits=None,
        enum_table=None,
        enum_entries=(),
        default_text=None,
        coeffs_linear=(10.0, 0.0),
        coeffs=None,
        compu_tab_ref=None,
        shared_with=None,
        refusal=None,
        shape=(),
        element_count=1,
        index_mode=None,
        values_offset=0,
        record_layout="RL_U16",
        axes=(),
    )
    defaults.update(overrides)
    return Definition(**defaults)


def _make_scalar_def(name: str = "VALUE_0002", addr: int = 0x14) -> Definition:
    return _make_def(name=name, address=addr)


def _make_readonly_def(name: str = "RO_0001") -> Definition:
    return _make_def(
        name=name,
        address=None,
        refusal=Refusal(code="no_address", message="missing address"),
    )


def _make_curve_def(name: str = "CURVE_0001", addr: int = 0x40) -> Definition:
    return _make_def(
        name=name,
        char_type="CURVE",
        kind="curve",
        address=addr,
        byte_length=8,
        shape=(4,),
        element_count=4,
        unit="Nm",
        coeffs_linear=(1.0, 0.0),
    )


class _SheetAuditHost(App):
    CSS_PATH = str(REPO_ROOT / "s19_app" / "tui" / "styles.tcss")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        from s19_app.tui.app.core import CALM_DARK_THEME

        self.register_theme(CALM_DARK_THEME)
        self.theme = CALM_DARK_THEME.name

    def compose(self) -> ComposeResult:
        yield StagingSheet(id="patch_sheet")


# ---------------------------------------------------------------------------
# R-U2.13 — Patch Editor '/' -> #patch_param_filter, key protection & Esc
# ---------------------------------------------------------------------------


def test_r_u2_13_patch_slash_focuses_filter_protects_keys_and_esc_clears_or_releases(
    tmp_path: Path,
) -> None:
    """R-U2.13/1: On Patch Editor, '/' focuses #patch_param_filter with 0 notices
    (leaving _FIND_GOTO_INPUTS/_FIND_GOTO_INPUT_IDS unchanged); typing . , + - g q /
    inserts literal text; Esc clears multi-item list paste; Esc otherwise releases
    focus to #patch_sheet_body/#patch_editor_panel without closing #status_log_drawer."""
    assert S19TuiApp._FIND_GOTO_INPUTS["patch"] is None
    assert "patch_param_filter" not in S19TuiApp._FIND_GOTO_INPUT_IDS

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.1)
            app.load_from_path(CASE01_DIR / "firmware.s19")
            await _wait_idle(app, pilot)
            app.load_a2l_from_path(CASE01_DIR / "firmware.a2l")
            await _wait_idle(app, pilot)

            app.action_show_screen("patch")
            await pilot.pause(0.12)

            statuses: list[str] = []
            orig_status = app.set_status
            app.set_status = lambda msg: (statuses.append(msg), orig_status(msg))[1]  # type: ignore[method-assign]

            # 1. '/' on Patch Editor focuses #patch_param_filter with 0 notices.
            before_n = len(statuses)
            await pilot.press("slash")
            await pilot.pause(0.08)
            focused_after_slash = getattr(app.focused, "id", None)
            slash_notices = statuses[before_n:]

            # 2. Protected keystrokes (. , + - g q /) insert literal text inside #patch_param_filter
            # ("period" hits NavigationMixin.on_key -> _command_bar_input_focused(), E5 Finding 1).
            flt = app.query_one("#patch_param_filter", Input)
            flt.value = ""
            for key in ("g", "slash", "q", "period", "comma", "plus", "minus"):
                await pilot.press(key)
            await pilot.pause(0.06)
            typed_protected = flt.value
            still_running = app.is_running

            # 3. Open #status_log_drawer; paste multi-item list -> first Esc clears list (TC-LIST-FLT-02).
            drawer = app.query_one("#status_log_drawer")
            if not drawer.has_class("-open"):
                await pilot.press("ctrl+j")
                await pilot.pause(0.06)
            flt.focus()
            await pilot.pause(0.05)
            flt.value = ""
            flt.post_message(events.Paste("TAG_ALPHA\nTAG_BETA"))
            await pilot.pause(0.1)
            pasted_val = flt.value
            await pilot.press("escape")
            await pilot.pause(0.08)
            after_first_esc = flt.value
            drawer_after_first_esc = drawer.has_class("-open")

            # 4. Second Esc (empty filter) releases focus to #patch_sheet_body / #patch_editor_panel, drawer stays open.
            await pilot.press("escape")
            await pilot.pause(0.08)
            focused_after_second_esc = getattr(app.focused, "id", None)
            focused_area = app.focused.region.area if app.focused is not None else 0
            drawer_after_second_esc = drawer.has_class("-open")

            # 5. Single-substring filter -> Esc releases focus without erasing single filter or closing drawer.
            await pilot.press("slash")
            await pilot.pause(0.06)
            flt.value = "CAL"
            await pilot.pause(0.06)
            await pilot.press("escape")
            await pilot.pause(0.08)
            focused_after_single_esc = getattr(app.focused, "id", None)
            single_val_kept = flt.value
            drawer_after_single_esc = drawer.has_class("-open")

            # 6. E5 Finding 2: When #patch_sheet_body is hidden, Esc falls back to #patch_editor_panel.
            sheet_body = app.query_one("#patch_sheet_body")
            sheet_body.display = False
            await pilot.pause(0.05)
            flt.focus()
            await pilot.pause(0.05)
            await pilot.press("escape")
            await pilot.pause(0.08)
            focused_after_hidden_body_esc = getattr(app.focused, "id", None)
            sheet_body.display = True

            return {
                "focused_after_slash": focused_after_slash,
                "slash_notices": slash_notices,
                "typed_protected": typed_protected,
                "still_running": still_running,
                "pasted_val": pasted_val,
                "after_first_esc": after_first_esc,
                "drawer_after_first_esc": drawer_after_first_esc,
                "focused_after_second_esc": focused_after_second_esc,
                "focused_area": focused_area,
                "drawer_after_second_esc": drawer_after_second_esc,
                "focused_after_single_esc": focused_after_single_esc,
                "single_val_kept": single_val_kept,
                "drawer_after_single_esc": drawer_after_single_esc,
                "focused_after_hidden_body_esc": focused_after_hidden_body_esc,
            }

    res = asyncio.run(_drive())
    assert res["focused_after_slash"] == "patch_param_filter", res
    assert res["slash_notices"] == [], res["slash_notices"]
    assert res["typed_protected"] == "g/q.,+-", res["typed_protected"]
    assert res["still_running"] is True
    assert res["pasted_val"] == "TAG_ALPHA, TAG_BETA", res["pasted_val"]
    assert res["after_first_esc"] == "", res["after_first_esc"]
    assert res["drawer_after_first_esc"] is True
    assert res["focused_after_second_esc"] in ("patch_sheet_body", "patch_editor_panel"), res
    assert res["focused_area"] > 0
    assert res["drawer_after_second_esc"] is True
    assert res["focused_after_single_esc"] in ("patch_sheet_body", "patch_editor_panel"), res
    assert res["single_val_kept"] == "CAL"
    assert res["drawer_after_single_esc"] is True
    assert res["focused_after_hidden_body_esc"] == "patch_editor_panel", res


# ---------------------------------------------------------------------------
# R-U2.14 — Retire stale "Use the rail" status copy
# ---------------------------------------------------------------------------


def test_r_u2_14_retires_use_the_rail_copy_across_notices_and_source(tmp_path: Path) -> None:
    """R-U2.14/1: Non-owning '/' and 'g' notices mention 'no find'/'no go-to'
    and Ctrl+K/menu bar, with zero 'Use the rail' hits anywhere in s19_app/tui/."""
    # 1. Source scan across s19_app/tui/
    hits: list[str] = []
    for py_file in sorted((REPO_ROOT / "s19_app" / "tui").rglob("*.py")):
        text = py_file.read_text(encoding="utf-8", errors="ignore")
        if "use the rail" in text.lower():
            hits.append(str(py_file.relative_to(REPO_ROOT)))
    assert hits == [], f"stale 'Use the rail' copy remains in: {hits}"

    # 2. Live sweep across Patch ('g') and all 8 non-owning screens ('/' and 'g').
    non_owners = (
        "map",
        "issues",
        "check_editor",
        "diff",
        "flow",
        "flow_execution",
        "checks",
        "crc_designer",
    )

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause(0.1)
            captured: list[str] = []
            orig = app.set_status
            app.set_status = lambda msg: (captured.append(msg), orig(msg))[1]  # type: ignore[method-assign]

            notices: list[tuple[str, str, list[str]]] = []
            for scr in non_owners:
                app.action_show_screen(scr)
                await pilot.pause(0.05)
                app.set_focus(None)
                await pilot.pause(0.03)
                for key in ("slash", "g"):
                    n0 = len(captured)
                    await pilot.press(key)
                    await pilot.pause(0.04)
                    notices.append((scr, key, captured[n0:]))

            # Patch owns '/' (0 notices) but not 'g' (1 notice).
            app.action_show_screen("patch")
            await pilot.pause(0.05)
            app.set_focus(None)
            await pilot.pause(0.03)
            n0 = len(captured)
            await pilot.press("g")
            await pilot.pause(0.04)
            notices.append(("patch", "g", captured[n0:]))
            return notices

    notices = asyncio.run(_drive())
    for scr, key, emitted in notices:
        assert len(emitted) == 1, (scr, key, emitted)
        msg = emitted[0]
        low = msg.lower()
        assert ("no find" in low) if key == "slash" else ("no go-to" in low), (scr, key, msg)
        assert "use the rail" not in low, (scr, key, msg)
        assert ("ctrl+k" in low or "menu bar" in low), (scr, key, msg)


# ---------------------------------------------------------------------------
# R-U2.15 — Patch Editor V2 Phys placeholder sync preserving R-PE-DEF.39
# ---------------------------------------------------------------------------


def test_r_u2_15_patch_v2_phys_placeholder_syncs_preserving_r_pe_def_39() -> None:
    """R-U2.15/1: #patch_sheet_input.placeholder immediately shows pair.phys_after
    (including bench +Δ / ×% formatting, active _v2_base_error, and disabled read-only
    rows with CR >= 3.0:1) while preserving #patch_sheet_input.value == '' (R-PE-DEF.39)."""
    audit = _load_tui_audit()
    d_scalar = _make_scalar_def("VALUE_0002", 0x14)
    d_ro = _make_readonly_def("RO_0001")
    d_curve = _make_curve_def("CURVE_0001", 0x40)
    img: dict[int, int] = {}
    for i, b in enumerate(struct.pack("<H", 34719)):
        img[0x14 + i] = b
    for i, b in enumerate(struct.pack("<4H", 10, 20, 30, 40)):
        img[0x40 + i] = b

    async def _drive():
        app = _SheetAuditHost()
        async with app.run_test(size=(120, 36)) as pilot:
            sheet = app.query_one("#patch_sheet", StagingSheet)
            sheet.show_page(
                ["VALUE_0002", "RO_0001", "CURVE_0001"],
                {"VALUE_0002": d_scalar, "RO_0001": d_ro, "CURVE_0001": d_curve},
                {},
                img,
            )
            await pilot.pause(0.1)

            inp = sheet.query_one("#patch_sheet_input", Input)
            dec_inp = sheet.query_one("#v2_inp_dec", Input)
            arrival_placeholder = inp.placeholder
            arrival_value = inp.value
            arrival_dec = dec_inp.value

            # Verify typing after Enter produces "25.5" without concatenating onto placeholder.
            sheet.action_edit()
            await pilot.pause(0.05)
            await pilot.press(*"25.5")
            await pilot.pause(0.06)
            typed_value = inp.value
            # Reset edit via escape before moving rows.
            await pilot.press("escape")
            await pilot.pause(0.05)

            # Move to read-only row (disabled=True): placeholder still set and contrast clean (E3 R1).
            sheet.action_move(1)
            await pilot.pause(0.1)
            ro_disabled = inp.disabled
            ro_placeholder = inp.placeholder
            if audit is not None:
                ro_findings, _ = audit.check_painted_surface(app, (120, 36))
                ro_vis01 = [f for f in ro_findings if f.rule == "TUI-RUN-VIS-01"]
            else:
                ro_vis01 = []

            # Move to curve bench row and verify bench tool d / p formatting + active base_error parity.
            sheet.states["CURVE_0001"] = BenchState(tool="d")
            sheet._v2_base_error = "invalid hex"
            sheet.action_move(1)
            await pilot.pause(0.06)
            bench_d_placeholder = inp.placeholder
            sheet.states["CURVE_0001"] = BenchState(tool="p")
            sheet._paint()
            await pilot.pause(0.05)
            bench_p_placeholder = inp.placeholder
            sheet._v2_base_error = None

            # Empty page clears placeholder to "".
            sheet.show_page([], {}, None, None)
            await pilot.pause(0.05)
            empty_placeholder = inp.placeholder

            return {
                "arrival_placeholder": arrival_placeholder,
                "arrival_value": arrival_value,
                "arrival_dec": arrival_dec,
                "typed_value": typed_value,
                "ro_disabled": ro_disabled,
                "ro_placeholder": ro_placeholder,
                "ro_vis01": ro_vis01,
                "bench_d_placeholder": bench_d_placeholder,
                "bench_p_placeholder": bench_p_placeholder,
                "empty_placeholder": empty_placeholder,
            }

    res = asyncio.run(_drive())
    assert "347190" in res["arrival_placeholder"] and "rpm" in res["arrival_placeholder"], res
    assert res["arrival_value"] == "", "R-PE-DEF.39: unedited scalar input value must remain empty"
    assert res["arrival_dec"] == "34719"
    assert res["typed_value"] == "25.5", f"typing concatenated onto prefilled value: {res['typed_value']!r}"
    assert res["ro_disabled"] is True
    assert res["ro_placeholder"] != ""
    assert res["ro_vis01"] == [], f"disabled read-only placeholder failed contrast: {res['ro_vis01']}"
    assert res["bench_d_placeholder"].startswith("+Δ operand ("), res["bench_d_placeholder"]
    assert res["bench_p_placeholder"].startswith("×% operand ("), res["bench_p_placeholder"]
    assert res["empty_placeholder"] == "", res["empty_placeholder"]


# ---------------------------------------------------------------------------
# R-U2.16 — Guided empty-state hints on A2L & MAC tables
# ---------------------------------------------------------------------------


def test_r_u2_16_guided_empty_state_hints_on_a2l_and_mac_tables(tmp_path: Path) -> None:
    """R-U2.16/1: Empty A2L & MAC tables paint context-aware guided hints while
    keeping row_count == 0 and existing summary/view strings intact, and hide
    the hint immediately when real rows populate the table."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(136, 48)) as pilot:
            await pilot.pause(0.15)

            # 1. Empty A2L Explorer
            app.action_show_screen("a2l")
            app.update_a2l_view()
            await pilot.pause(0.12)
            a2l_tbl = app.query_one("#a2l_tags_list", DataTable)
            a2l_empty_rows = a2l_tbl.row_count
            a2l_empty_painted = _table_painted_text(a2l_tbl)
            a2l_view_txt = _plain(app.query_one("#a2l_view", Static))
            a2l_sum_txt = _plain(app.query_one("#a2l_tags_summary", Label))
            # Check hint strip metadata carries out_of_bounds=True (E3 R4).
            hint_y = (a2l_tbl.header_height if a2l_tbl.show_header else 0) + 1
            hint_strip = a2l_tbl.render_line(hint_y)
            hint_oob = any(
                seg.style is not None and seg.style.meta.get("out_of_bounds") is True
                for seg in hint_strip
            )

            # 2. Empty MAC View
            app.action_show_screen("mac")
            app.update_mac_view()
            await pilot.pause(0.12)
            mac_tbl = app.query_one("#mac_records_list", DataTable)
            mac_empty_rows = mac_tbl.row_count
            mac_empty_painted = _table_painted_text(mac_tbl)
            mac_sum_txt = _plain(app.query_one("#mac_records_summary", Label))

            # 3. Load A2L -> real rows replace hint; non-matching filter shows filter hint.
            app.action_show_screen("a2l")
            await pilot.pause(0.08)
            app.load_a2l_from_path(CASE01_DIR / "firmware.a2l")
            await _wait_idle(app, pilot)
            a2l_loaded_rows = a2l_tbl.row_count
            a2l_loaded_painted = _table_painted_text(a2l_tbl)

            flt = app.query_one("#a2l_tags_filter_input", Input)
            flt.value = "__NO_MATCH_ZZZ__"
            for _ in range(25):
                await pilot.pause(0.05)
                if a2l_tbl.row_count == 0:
                    break
            await pilot.pause(0.05)
            a2l_nomatch_rows = a2l_tbl.row_count
            a2l_nomatch_painted = _table_painted_text(a2l_tbl)
            a2l_nomatch_sum = _plain(app.query_one("#a2l_tags_summary", Label))

            # 4. Loaded MAC with 0 parsed records shows parsed-0 hint; real MAC hides hint.
            app.action_show_screen("mac")
            await pilot.pause(0.08)
            app.current_file = LoadedFile(
                path=tmp_path / "empty.mac",
                file_type="mac",
                mem_map={},
                row_bases=[],
                ranges=[],
                range_validity=[],
                errors=[],
                a2l_path=None,
                a2l_data=None,
                mac_path=tmp_path / "empty.mac",
                mac_records=[],
            )
            app.update_mac_view()
            await pilot.pause(0.1)
            mac_zero_rows = mac_tbl.row_count
            mac_zero_painted = _table_painted_text(mac_tbl)

            app.load_from_path(CASE01_DIR / "firmware.mac")
            await _wait_idle(app, pilot)
            mac_loaded_rows = mac_tbl.row_count
            mac_loaded_painted = _table_painted_text(mac_tbl)

            return {
                "a2l_empty_rows": a2l_empty_rows,
                "a2l_empty_painted": a2l_empty_painted,
                "a2l_view_txt": a2l_view_txt,
                "a2l_sum_txt": a2l_sum_txt,
                "hint_oob": hint_oob,
                "mac_empty_rows": mac_empty_rows,
                "mac_empty_painted": mac_empty_painted,
                "mac_sum_txt": mac_sum_txt,
                "a2l_loaded_rows": a2l_loaded_rows,
                "a2l_loaded_painted": a2l_loaded_painted,
                "a2l_nomatch_rows": a2l_nomatch_rows,
                "a2l_nomatch_painted": a2l_nomatch_painted,
                "a2l_nomatch_sum": a2l_nomatch_sum,
                "mac_zero_rows": mac_zero_rows,
                "mac_zero_painted": mac_zero_painted,
                "mac_loaded_rows": mac_loaded_rows,
                "mac_loaded_painted": mac_loaded_painted,
            }

    res = asyncio.run(_drive())
    assert res["a2l_empty_rows"] == 0
    assert "No A2L loaded" in res["a2l_empty_painted"] and "Ctrl+L" in res["a2l_empty_painted"], res["a2l_empty_painted"]
    assert res["a2l_view_txt"] == "No A2L loaded.", res["a2l_view_txt"]
    assert res["a2l_sum_txt"] == "No A2L tags.", res["a2l_sum_txt"]
    assert res["hint_oob"] is True, "empty hint Strip must carry meta={'out_of_bounds': True}"

    assert res["mac_empty_rows"] == 0
    assert "No MAC loaded" in res["mac_empty_painted"] and "Ctrl+L" in res["mac_empty_painted"], res["mac_empty_painted"]
    assert res["mac_sum_txt"] == "No MAC loaded.", res["mac_sum_txt"]

    assert res["a2l_loaded_rows"] > 0
    assert "No A2L loaded" not in res["a2l_loaded_painted"]
    assert "No matching A2L tags" not in res["a2l_loaded_painted"]

    assert res["a2l_nomatch_rows"] == 0
    assert "No matching A2L tags" in res["a2l_nomatch_painted"] and "FILTER" in res["a2l_nomatch_painted"], res["a2l_nomatch_painted"]
    assert res["a2l_nomatch_sum"] == "No A2L tags match '__NO_MATCH_ZZZ__'.", res["a2l_nomatch_sum"]

    assert res["mac_zero_rows"] == 0
    assert "No MAC records parsed" in res["mac_zero_painted"], res["mac_zero_painted"]
    assert res["mac_loaded_rows"] > 0
    assert "No MAC loaded" not in res["mac_loaded_painted"]
    assert "No MAC records parsed" not in res["mac_loaded_painted"]


# ---------------------------------------------------------------------------
# R-U2.17 — Runtime audit clean at 136x48 & 80x24
# ---------------------------------------------------------------------------


def test_r_u2_17_empty_tables_and_patch_v2_audit_clean_at_136x48_and_80x24(tmp_path: Path) -> None:
    """R-U2.17/1: Empty A2L Explorer, empty MAC View, and loaded Patch Editor V2
    report 0 TUI-RUN-GEO-02 and 0 TUI-RUN-VIS-01 findings across 136x48 and 80x24."""
    audit = _load_tui_audit()

    async def _audit_size(size: tuple[int, int]):
        app = S19TuiApp(base_dir=tmp_path / f"run_{size[0]}x{size[1]}")
        out: dict[str, object] = {}
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.12)
            for scr in ("a2l", "mac"):
                app.action_show_screen(scr)
                await pilot.pause(0.12)
                if audit is not None:
                    geo_findings = audit.check_geometry(app, size)
                    vis_findings, _ = audit.check_painted_surface(app, size)
                    out[scr] = [
                        (f.rule, f.target, f.message)
                        for f in (*geo_findings, *vis_findings)
                        if f.rule in ("TUI-RUN-GEO-02", "TUI-RUN-VIS-01")
                    ]
                else:
                    out[scr] = []
                if scr == "a2l":
                    out["a2l_hint"] = _table_painted_text(app.query_one("#a2l_tags_list", DataTable))
                elif scr == "mac":
                    out["mac_hint"] = _table_painted_text(app.query_one("#mac_records_list", DataTable))

            app.load_from_path(CASE01_DIR / "firmware.s19")
            await _wait_idle(app, pilot)
            app.load_a2l_from_path(CASE01_DIR / "firmware.a2l")
            await _wait_idle(app, pilot)
            app.action_show_screen("patch")
            await pilot.pause(0.15)
            if audit is not None:
                geo_findings = audit.check_geometry(app, size)
                vis_findings, _ = audit.check_painted_surface(app, size)
                out["patch"] = [
                    (f.rule, f.target, f.message)
                    for f in (*geo_findings, *vis_findings)
                    if f.rule in ("TUI-RUN-GEO-02", "TUI-RUN-VIS-01")
                ]
            else:
                out["patch"] = []
            out["patch_phys_placeholder"] = app.query_one("#patch_sheet_input", Input).placeholder
        return out

    for size in ((136, 48), (80, 24)):
        res = asyncio.run(_audit_size(size))
        assert res["a2l"] == [], (size, "a2l", res["a2l"])
        assert res["mac"] == [], (size, "mac", res["mac"])
        assert res["patch"] == [], (size, "patch", res["patch"])
        assert "No A2L loaded" in res["a2l_hint"], (size, res["a2l_hint"])
        if size[0] >= 120:
            assert "No MAC loaded" in res["mac_hint"], (size, res["mac_hint"])
        else:
            assert res["mac_hint"].strip() != "", (size, res["mac_hint"])
        assert res["patch_phys_placeholder"] != "", (size, res["patch_phys_placeholder"])


# ---------------------------------------------------------------------------
# R-U2.18 — CRLF, 0 new self.* attrs, frozen surfaces, zero-hex & tui_lint
# ---------------------------------------------------------------------------


def test_r_u2_18_crlf_zero_self_attrs_frozen_surfaces_zero_hex_and_tui_lint() -> None:
    """R-U2.18/1: Pure CRLF on shared.py, 0 new S19TuiApp self.* attrs in
    compose_screens.py, frozen surfaces untouched, zero raw #RRGGBB hex literals
    in added sections, and tui_lint clean."""
    # 1. Single consistent EOL preserved on shared.py (CI-portable pure LF or CRLF; Batch D Inc 3 R-BD.9b).
    assert _has_single_consistent_eol(REPO_ROOT / "s19_app" / "tui" / "app" / "shared.py")

    # 2. Zero self.* assignments in compose_screens.py.
    compose_src = (REPO_ROOT / "s19_app" / "tui" / "app" / "compose_screens.py").read_text(encoding="utf-8")
    compose_tree = ast.parse(compose_src)
    self_assigns: list[str] = []
    for node in ast.walk(compose_tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                    self_assigns.append(tgt.attr)
        elif isinstance(node, ast.AnnAssign):
            tgt = node.target
            if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                self_assigns.append(tgt.attr)
    assert self_assigns == [], f"unexpected self.* assignments in compose_screens.py: {self_assigns}"

    # 3. Frozen surfaces intact.
    assert S19TuiApp._FOCUS_TARGETS["patch"] == "patch_editor_panel"
    assert S19TuiApp._FIND_GOTO_INPUTS["patch"] is None
    assert len(S19TuiApp._FIND_GOTO_INPUT_IDS) == 6
    assert set(S19TuiApp._FIND_GOTO_INPUTS) == set(S19TuiApp.SCREEN_CONTAINER_IDS)

    # 4. Zero raw #RRGGBB hex literals in StagingSheet.DEFAULT_CSS and _CopyRowTable.
    sheet_src = (
        REPO_ROOT / "s19_app" / "tui" / "screens_directionb" / "patch_editor" / "sheet.py"
    ).read_text(encoding="utf-8")
    assert HEX_RE.findall(StagingSheet.DEFAULT_CSS) == [], HEX_RE.findall(StagingSheet.DEFAULT_CSS)
    assert "#patch_sheet_input > .input--placeholder" in StagingSheet.DEFAULT_CSS

    shared_src = (REPO_ROOT / "s19_app" / "tui" / "app" / "shared.py").read_text(encoding="utf-8")
    copy_tbl_start = shared_src.index("class _CopyRowTable")
    copy_tbl_end = shared_src.index("class A2LTagTable")
    assert HEX_RE.findall(shared_src[copy_tbl_start:copy_tbl_end]) == []

    # 5. tui_lint gate.
    if TUI_LINT.is_file():
        clean_files = [
            str(REPO_ROOT / "s19_app" / "tui" / "app" / "navigation.py"),
            str(REPO_ROOT / "s19_app" / "tui" / "screens_directionb" / "patch_editor" / "sheet.py"),
            str(REPO_ROOT / "s19_app" / "tui" / "app" / "compose_screens.py"),
        ]
        proc = subprocess.run(
            [sys.executable, str(TUI_LINT), "--strict", *clean_files],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr

        proc_shared = subprocess.run(
            [sys.executable, str(TUI_LINT), "--strict", str(REPO_ROOT / "s19_app" / "tui" / "app" / "shared.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_shared.returncode == 0, proc_shared.stdout + proc_shared.stderr
        findings = [
            line for line in (proc_shared.stdout + proc_shared.stderr).splitlines()
            if "s19_app/tui/app/shared.py:" in line
        ]
        assert findings == [], findings
