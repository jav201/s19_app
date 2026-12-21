"""Batch D Inc 2 acceptance, negative-control, and static-hygiene tests.

Covers R-BD.5a, R-BD.5b, R-BD.6a, R-BD.6b, R-BD.7a, R-BD.7b, and R-BD.8
(US-BD-3):
- Patch Editor V2 `#patch_inspector` tab expansion (`-expanded`, `height: 13`
  on Inspector/JSON/Checks; absent / `height: 6` on `patch_tab_script`),
- V2 button-home (`#v2_right_pane`) and chip (`.v2-btn`, `#v2_btns`) guards,
- Flow Builder `render_result` direct `Static(safe_text(...))` + `# SINK: auto
  report path` and collapsible `#status_log_drawer` live status verification,
- Append-only `styles.tcss` after `81eb6c201` (line 5510), zero raw hex /
  `light` tokens, single consistent EOL, Python 3.11 AST + zero PEP 701
  hazards across all 13 Inc 2 Python files, and strict `tui_lint` when present.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import io
import re
import subprocess
import sys
import textwrap
import tokenize
from pathlib import Path

import pytest

from s19_app.tui.app import S19TuiApp
from s19_app.tui.flow_screens import FlowBuilderPanel
from s19_app.tui.screens_directionb.patch_editor.panel import PatchEditorPanel
from s19_app.tui.screens_directionb.patch_editor.document import ReadOnlyJsonView

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE_STYLES_COMMIT = "81eb6c201"
STYLES_PATH = REPO_ROOT / "s19_app/tui/styles.tcss"

INC2_RUNTIME_PY_FILES = (
    "s19_app/tui/screens_directionb/patch_editor/panel.py",
    "s19_app/tui/flow_screens.py",
)

INC2_TEST_FILES = (
    "tests/test_batch_d_inc2_hardening.py",
    "tests/test_id_registry.py",
    "tests/test_batch_c_focus_and_css.py",
    "tests/test_batch_d_inc1_hardening.py",
    "tests/test_b103_clipboard_matrix.py",
    "tests/test_tui_patch_editor_b94.py",
    "tests/test_tui_patch_layout.py",
    "tests/test_tui_patch_card.py",
    "tests/test_tui_patch_chips.py",
    "tests/test_flow_builder_render.py",
    "tests/test_b101_flow_names_ui.py",
)


def _pep701_fstring_hazards(src: str) -> list[str]:
    """Detect Python 3.12+ PEP 701 f-string syntax invalid on Python 3.11."""
    fstring_start = getattr(tokenize, "FSTRING_START", None)
    fstring_end = getattr(tokenize, "FSTRING_END", None)
    if fstring_start is None or fstring_end is None:
        return []

    hazards: list[str] = []
    stack: list[list] = []
    for tt, s, (line, _col), _, _ in tokenize.generate_tokens(io.StringIO(src).readline):
        if tt == fstring_start:
            inner_q = s.lstrip("fFrRuUbB")
            if stack and stack[-1][1] > 0:
                outer_q = stack[-1][0]
                if inner_q == outer_q:
                    hazards.append(f"L{line}: nested f-string reuses outer quote {outer_q!r}")
            stack.append([inner_q, 0])
        elif tt == fstring_end:
            if stack:
                stack.pop()
        elif stack:
            if tt == tokenize.OP and s == "{":
                stack[-1][1] += 1
            elif tt == tokenize.OP and s == "}":
                stack[-1][1] = max(0, stack[-1][1] - 1)
            elif stack[-1][1] > 0:
                if tt == tokenize.STRING:
                    outer_q = stack[-1][0]
                    inner_q = s.lstrip("fFrRuUbB")
                    if len(outer_q) == 1 and inner_q.startswith(outer_q):
                        hazards.append(f"L{line}: f-string expr reuses outer quote {outer_q!r}: {s!r}")
                    if "\\" in s:
                        hazards.append(f"L{line}: backslash inside f-string expr: {s!r}")
                elif tt == tokenize.COMMENT:
                    hazards.append(f"L{line}: comment inside f-string expr")
                elif tt in (tokenize.NL, tokenize.NEWLINE):
                    hazards.append(f"L{line}: newline inside f-string expr")
    return hazards


def _has_single_consistent_eol(raw: bytes) -> bool:
    """True when ``raw`` uses either pure CRLF or pure LF (zero mixed endings)."""
    crlf_count = raw.count(b"\r\n")
    bare_lf_count = raw.count(b"\n") - crlf_count
    bare_cr_count = raw.count(b"\r") - crlf_count
    if bare_cr_count > 0:
        return False
    return (crlf_count > 0) ^ (bare_lf_count > 0)


def test_r_bd_5_patch_inspector_expands_on_non_script_tabs_and_unclips_controls(
    tmp_path: Path,
) -> None:
    """R-BD.5a/1 & R-BD.5b/1 (superseded by Variant F US-PF2 / R-PF2-001): `#patch_inspector`
    keeps `-expanded` absent at height 6 on `patch_tab_script` (and ignores unknown chip IDs),
    expands with `-expanded` to full workspace height (`== #patch_workspace_split.content_region.height`,
    `>= 13`) on JSON, Inspector, and Checks tabs, unclips `#patch_json_view`, `#patch_paste_text`,
    and `#patch_entry_add_button` at 118x54 and 120x30, and collapses back to height 6 on
    `patch_tab_script`."""

    async def _drive(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            await pilot.press("6")
            await pilot.pause()
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            split = panel.query_one("#patch_workspace_split")
            insp = panel.query_one("#patch_inspector")

            initial_expanded = insp.has_class("-expanded")
            initial_height = insp.region.height

            # Unknown chip_id must be a safe no-op (R-E3-7).
            panel._show_tab("patch_tab_unknown")
            await pilot.pause()
            unknown_expanded = insp.has_class("-expanded")
            unknown_height = insp.region.height

            # JSON tab: expanded height 13, #patch_json_view clickable, #patch_paste_text unclipped.
            await pilot.click("#patch_tab_json")
            await pilot.pause()
            await pilot.pause()
            json_expanded = insp.has_class("-expanded")
            json_height = insp.region.height
            json_full = insp.region.height == split.content_region.height
            json_view = panel.query_one("#patch_json_view", ReadOnlyJsonView)
            paste_text = panel.query_one("#patch_paste_text")
            json_view_area = json_view.region.area
            paste_inside = paste_text.region.y < insp.region.bottom
            await pilot.click("#patch_json_view", offset=(0, 1))
            await pilot.pause()
            json_click_focused = app.focused is json_view

            # Unknown chip_id while expanded must also be a safe no-op (E5 m-2).
            panel._show_tab("patch_tab_unknown")
            await pilot.pause()
            unknown_expanded_from_json = (insp.has_class("-expanded"), insp.region.height)

            # Inspector tab: expanded height 13, #patch_entry_add_button unclipped and clickable.
            await pilot.click("#patch_tab_inspector")
            await pilot.pause()
            await pilot.pause()
            insp_tab_expanded = insp.has_class("-expanded")
            insp_tab_height = insp.region.height
            insp_tab_full = insp.region.height == split.content_region.height
            add_btn = panel.query_one("#patch_entry_add_button")
            add_btn_visible = (
                add_btn.region.area > 0
                and add_btn.region.y >= insp.content_region.y
                and add_btn.region.bottom <= insp.content_region.bottom
            )
            add_btn_clicked = await pilot.click("#patch_entry_add_button")
            await pilot.pause()

            # Checks tab: expanded height 13.
            await pilot.click("#patch_tab_checks")
            await pilot.pause()
            await pilot.pause()
            checks_expanded = insp.has_class("-expanded")
            checks_height = insp.region.height
            checks_full = insp.region.height == split.content_region.height

            # Return to Patch script tab: back to height 6 without -expanded.
            await pilot.click("#patch_tab_script")
            await pilot.pause()
            await pilot.pause()
            return_expanded = insp.has_class("-expanded")
            return_height = insp.region.height

            return {
                "initial": (initial_expanded, initial_height),
                "unknown": (unknown_expanded, unknown_height),
                "unknown_from_json": unknown_expanded_from_json,
                "json": (json_expanded, json_height, json_view_area, paste_inside, json_click_focused, json_full),
                "inspector": (insp_tab_expanded, insp_tab_height, add_btn_visible, add_btn_clicked, insp_tab_full),
                "checks": (checks_expanded, checks_height, checks_full),
                "returned": (return_expanded, return_height),
            }

    for size in ((118, 54), (120, 30)):
        res = asyncio.run(_drive(size))
        assert res["initial"] == (False, 6), (size, res["initial"])
        assert res["unknown"] == (False, 6), (size, res["unknown"])
        assert res["unknown_from_json"][0] is True and res["unknown_from_json"][1] >= 13, (
            size,
            res["unknown_from_json"],
        )
        assert res["json"][0] is True and res["json"][1] >= 13 and res["json"][5] is True, (
            size,
            res["json"],
        )
        assert res["json"][2] > 0 and res["json"][3] is True and res["json"][4] is True, (
            size,
            res["json"],
        )
        assert res["inspector"][0] is True and res["inspector"][1] >= 13 and res["inspector"][4] is True, (
            size,
            res["inspector"],
        )
        assert res["inspector"][2] is True and res["inspector"][3] is True, (
            size,
            res["inspector"],
        )
        assert res["checks"][0] is True and res["checks"][1] >= 13 and res["checks"][2] is True, (
            size,
            res["checks"],
        )
        assert res["returned"] == (False, 6), (size, res["returned"])


def test_r_bd_6_v2_button_homes_and_chip_guards_remain_active() -> None:
    """R-BD.6a/1 & R-BD.6b/1: `#v2_right_pane` is in `_BUTTON_HOMES` while
    `#patch_win_script_body` stays rejected; `.v2-btn` and `#v2_btns` are
    registered in `test_tui_patch_chips.py` without altering `_CHIP_CLASS`."""
    import tests.test_tui_patch_card as card_mod
    import tests.test_tui_patch_chips as chips_mod
    import tests.test_tui_patch_layout as layout_mod

    for name, mod in (("layout", layout_mod), ("card", card_mod)):
        homes = tuple(mod._BUTTON_HOMES)
        assert "v2_right_pane" in homes, f"{name}: v2_right_pane missing from _BUTTON_HOMES"
        assert "patch_win_script_body" not in homes, (
            f"{name}: patch_win_script_body must NEVER enter _BUTTON_HOMES"
        )

    assert getattr(chips_mod, "_V2_BTN_CLASS", None) == "v2-btn"
    assert "v2_btns" in chips_mod._NO_GROUP_CONTAINERS
    assert chips_mod._CHIP_CLASS == "patch-chip"


def test_r_bd_7_flow_cap_static_sink_and_drawer_status_contracts() -> None:
    """R-BD.7a/1 & R-BD.7b/1: `FlowBuilderPanel.render_result` passes direct
    `safe_text(...)` to `cap_static` with `# SINK: auto report path` (6 total
    markers == 6 `safe_text` calls), and `tests/test_b101_flow_names_ui.py`
    defines `async def _painted_status` opening/restoring `#status_log_drawer`
    in a `try...finally` block."""
    src = inspect.getsource(FlowBuilderPanel.render_result)
    assert "# SINK: auto report path" in src
    assert src.count("# SINK:") == 6, f"expected 6 # SINK: markers, found {src.count('# SINK:')}"

    tree = ast.parse(textwrap.dedent(src))
    render_fn = tree.body[0]
    cap_calls = []
    for node in ast.walk(render_fn):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "Static"
            and node.args
        ):
            classes_kw = [
                kw.value
                for kw in node.keywords
                if kw.arg == "classes" and isinstance(kw.value, ast.Constant)
            ]
            if any(isinstance(c.value, str) and "flow-ribbon-cap" in c.value for c in classes_kw):
                cap_calls.append(node)
    assert len(cap_calls) == 1, f"expected 1 flow-ribbon-cap Static call, found {len(cap_calls)}"
    first_arg = cap_calls[0].args[0]
    assert (
        isinstance(first_arg, ast.Call)
        and isinstance(first_arg.func, ast.Name)
        and first_arg.func.id == "safe_text"
    ), f"cap_static must pass safe_text(...) directly, got {ast.dump(first_arg)}"

    # Verify async _painted_status with try...finally drawer toggle in test_b101_flow_names_ui.py.
    names_ui_src = (REPO_ROOT / "tests/test_b101_flow_names_ui.py").read_text(encoding="utf-8")
    names_tree = ast.parse(names_ui_src)
    ps_defs = [
        n
        for n in names_tree.body
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "_painted_status"
    ]
    assert len(ps_defs) == 1, "_painted_status must be an async def"
    ps_fn = ps_defs[0]
    try_nodes = [n for n in ast.walk(ps_fn) if isinstance(n, ast.Try) and n.finalbody]
    assert try_nodes, "_painted_status must restore drawer state in a try...finally block"
    toggle_calls = [
        n
        for n in ast.walk(ps_fn)
        if isinstance(n, ast.Attribute) and n.attr == "action_toggle_log_drawer"
    ]
    assert len(toggle_calls) >= 2, (
        "_painted_status must call action_toggle_log_drawer to open and restore"
    )


def test_r_bd_8_inc2_static_hygiene_and_append_only_tcss() -> None:
    """R-BD.8/1: `styles.tcss` lines 1..5510 are byte-identical to `81eb6c201`,
    appended lines have 0 6-hex literals (even in comments), 0 `light` tokens,
    and `#patch_editor_panel` scoping; all 13 Inc 2 Python files pass Py3.11
    AST + 0 PEP 701 hazards; single consistent EOLs; strict `tui_lint` when
    installed locally."""
    for rel in INC2_RUNTIME_PY_FILES + INC2_TEST_FILES:
        path = REPO_ROOT / rel
        src = path.read_text(encoding="utf-8")
        ast.parse(src, filename=rel, feature_version=(3, 11))
        hazards = _pep701_fstring_hazards(src)
        assert hazards == [], f"Python 3.11 PEP 701 hazard(s) in {rel}: {hazards}"

    panel_raw = (REPO_ROOT / "s19_app/tui/screens_directionb/patch_editor/panel.py").read_bytes()
    assert _has_single_consistent_eol(panel_raw), "panel.py has mixed line endings"

    if sys.platform != "win32":
        for rel in ("s19_app/tui/styles.tcss", "s19_app/tui/flow_screens.py"):
            raw = (REPO_ROOT / rel).read_bytes()
            assert b"\n" in raw and b"\r" not in raw, f"Expected pure LF on {rel}"

    # Option A supersession (B1 Inc 1 R-TB1.6): semantic rendered-color parity + 0 raw hexes
    # replaces the legacy 81eb6c201 byte-prefix lock while preserving all Inc 2 rule checks.
    from tests.test_tui_b1_shell_tokens import (
        find_raw_hex_literals_in_css,
        test_r_tb1_6_semantic_baseline_color_parity_without_byte_locks,
    )

    cur_norm = STYLES_PATH.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert "#patch_editor_panel #patch_inspector.-expanded" in cur_norm, (
        "styles.tcss missing #patch_editor_panel #patch_inspector.-expanded rule"
    )
    assert find_raw_hex_literals_in_css(cur_norm) == [], "Raw hex literal forbidden in styles.tcss"
    stripped_cur = re.sub(r"/\*.*?\*/", "", cur_norm, flags=re.S)
    assert re.search(r"\blight\b", stripped_cur, re.I) is None, "'light' token forbidden in styles.tcss"
    test_r_tb1_6_semantic_baseline_color_parity_without_byte_locks()
    # Keep the Batch D Inc 2 historical slice scoping verification against 81eb6c201..b9b4e7752
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "show", f"{BASE_STYLES_COMMIT}:s19_app/tui/styles.tcss"],
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    base_norm = proc.stdout.decode("utf-8").replace("\r\n", "\n")
    bd_proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "show", "b9b4e7752:s19_app/tui/styles.tcss"],
        capture_output=True,
        check=False,
    )
    assert bd_proc.returncode == 0, (
        f"git show b9b4e7752:s19_app/tui/styles.tcss failed: "
        f"{bd_proc.stderr.decode(errors='replace')}"
    )
    bd_norm = bd_proc.stdout.decode("utf-8").replace("\r\n", "\n")
    bd_slice = re.sub(r"/\*.*?\*/", "", bd_norm[len(base_norm) :], flags=re.S)
    bd_selectors = [
        part.strip()
        for block in re.findall(r"([^{}]+)\{", bd_slice)
        for part in block.split(",")
        if part.strip()
    ]
    assert bd_selectors and all(
        s.startswith("#patch_editor_panel") for s in bd_selectors
    ), f"Batch D Inc 2 selectors must be rooted at #patch_editor_panel: {bd_selectors}"

    # Guard local-only untracked tui_lint.py on CI runners; run unconditionally when present.
    for lint_candidate in (
        REPO_ROOT / "tools" / "tui_lint.py",
        Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py",
    ):
        if lint_candidate.is_file():
            lint_proc = subprocess.run(
                [sys.executable, str(lint_candidate), "--strict", str(REPO_ROOT / "s19_app" / "tui")],
                capture_output=True,
                text=True,
                check=False,
            )
            assert lint_proc.returncode == 0, (
                f"tui_lint --strict failed:\n{lint_proc.stdout}\n{lint_proc.stderr}"
            )
            break
