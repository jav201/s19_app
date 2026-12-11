"""Batch C Inc 1 & Inc 2 acceptance & static guards (R-BC.1..R-BC.5, R-BC.9).

Verifies:
- R-BC.1: Switching to A2L Explorer (``2``) lands focus on ``#a2l_page_prev_button``
  and scrolls it visibly into ``#a2l_filter_row_secondary.content_region`` at
  both ``120x36`` and narrow ``80x24`` (``-short``) viewports.
- R-BC.2: Immediate ``PgDn`` / ``PgUp`` paging on a multi-page (>200 tags) A2L
  right after switching with ``2``, plus 2-Tab traversal onto ``#a2l_tags_list``.
- R-BC.3a / R-BC.3b: Unload+switch burst preserves ``#a2l_page_prev_button``;
  Unload All (``U``) re-homes zero-area hidden ``#rail_item_workspace`` focus
  onto visible ``#empty_state_panel`` outside ``#screen_split_join``.
- R-BC.4: ``s19_app/tui/styles.tcss`` stays byte-identical to ``ba22a9f6a``
  (fail-loud, never skipped) and Flow Builder CSS isolation enforces strict
  AST-verified ``FlowBlockEditScreen.compose()`` modal-ID scoping with 7
  negative controls rejecting unscoped, invented, compound, hyphenated,
  prefix-collision, and non-root selectors.
- R-BC.5: ``core.py`` and ``navigation.py`` pass Python 3.11 AST parsing,
  preserve frozen bindings/targets and zero new ``S19TuiApp`` ``self.*`` attrs.
- R-BC.9: ``tools/mutation_harness.py`` and all Inc 2 modified test files parse
  cleanly under Python 3.11 AST with zero PEP 701 f-string syntax hazards.
"""
from __future__ import annotations

import ast
import asyncio
import re
import subprocess
import time
from pathlib import Path

from textual.widgets import Button, DataTable, Label

REPO_ROOT = Path(__file__).resolve().parents[1]
STYLES_PATH = REPO_ROOT / "s19_app" / "tui" / "styles.tcss"
SCREENS_PATH = REPO_ROOT / "s19_app" / "tui" / "screens.py"
CORE_PATH = REPO_ROOT / "s19_app" / "tui" / "app" / "core.py"
NAV_PATH = REPO_ROOT / "s19_app" / "tui" / "app" / "navigation.py"
BASE_STYLES_COMMIT = "ba22a9f6a"
CASE07_DIR = REPO_ROOT / "examples" / "case_07_stress_smoke"


def _write_multipage_a2l_and_s19(folder: Path, tag_count: int = 250) -> tuple[Path, Path]:
    """Generate a deterministic synthetic S19 + >200-tag A2L pair (R-E3-6)."""
    folder.mkdir(parents=True, exist_ok=True)
    # 512 bytes at 0x08000000..0x080001FF using valid S315 records
    lines = ["S00600004844521B"]
    for row in range(32):
        addr = 0x08000000 + row * 16
        payload = bytes((row + i) & 0xFF for i in range(16))
        body = bytes([16 + 4 + 1]) + addr.to_bytes(4, "big") + payload
        cksum = (~sum(body)) & 0xFF
        lines.append("S3" + body.hex().upper() + f"{cksum:02X}")
    lines.append("S70508000000F2")
    s19_path = folder / "synth_multi.s19"
    s19_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    a2l_lines = [
        'ASAP2_VERSION 1 71',
        '/begin PROJECT SynthMulti ""',
        '  /begin MODULE M ""',
    ]
    for i in range(tag_count):
        addr = 0x08000000 + (i * 2)
        a2l_lines.extend([
            f'    /begin MEASUREMENT TAG_{i:04d} "Synthetic measurement {i}"',
            "      UBYTE NO_COMPU_METHOD 0 0 0 255",
            f"      ECU_ADDRESS 0x{addr:08X}",
            "      DATA_SIZE 2",
            "    /end MEASUREMENT",
        ])
    a2l_lines.extend(["  /end MODULE", "/end PROJECT"])
    a2l_path = folder / "synth_multi.a2l"
    a2l_path.write_text("\n".join(a2l_lines) + "\n", encoding="utf-8")
    return s19_path, a2l_path


def _install_s19_a2l(app, s19_path: Path, a2l_path: Path) -> None:
    from s19_app.core import S19File
    from s19_app.tui.a2l import parse_a2l_file
    from s19_app.tui.app import PreparedLoad
    from s19_app.tui.services.load_service import build_loaded_s19

    a2l_data = parse_a2l_file(a2l_path)
    s19 = S19File(str(s19_path))
    loaded = build_loaded_s19(s19_path, s19, a2l_path=a2l_path, a2l_data=a2l_data)
    app.current_a2l_path = a2l_path
    app.current_a2l_data = a2l_data
    app._apply_prepared_load(PreparedLoad(loaded=loaded), s19_path, time.perf_counter())


def _extract_flow_edit_rpt_modal_ids() -> frozenset[str]:
    """AST-extract literal ``id="flow_edit_rpt_*"`` kwargs from ``FlowBlockEditScreen.compose`` (R-E3-3)."""
    tree = ast.parse(SCREENS_PATH.read_text(encoding="utf-8"), filename=str(SCREENS_PATH))
    cls = next(
        (n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "FlowBlockEditScreen"),
        None,
    )
    assert cls is not None, "FlowBlockEditScreen class not found in s19_app/tui/screens.py"
    compose_fn = next(
        (n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "compose"),
        None,
    )
    assert compose_fn is not None, "FlowBlockEditScreen.compose() not found"
    ids: set[str] = set()
    for node in ast.walk(compose_fn):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if (
                    kw.arg == "id"
                    and isinstance(kw.value, ast.Constant)
                    and isinstance(kw.value.value, str)
                    and kw.value.value.startswith("flow_edit_rpt_")
                ):
                    ids.add(kw.value.value)
    assert len(ids) >= 9, f"Expected >= 9 flow_edit_rpt_* IDs in FlowBlockEditScreen.compose(), got {sorted(ids)}"
    return frozenset(ids)


_ROOTED_FLOW_RX = re.compile(r"^#(?:flow_panel|screen_flow)(?=$|[\s.:>#~+\[])")
_MODAL_ROOT_RX = re.compile(r"^#(flow_edit_rpt_[A-Za-z0-9_]+)(?=$|[\s.:>#~+\[])")
_ANY_FLOW_ID_RX = re.compile(r"#(flow_[A-Za-z0-9_-]+)")


def _css_rules(text: str) -> list[tuple[list[str], str]]:
    clean = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return [
        ([s.strip() for s in m.group(1).split(",") if s.strip()], m.group(2))
        for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", clean)
    ]


def _stray_flow_selectors(css_text: str, modal_rpt_ids: frozenset[str]) -> list[str]:
    """Return every selector referencing ``#flow_*`` outside ``#flow_panel``/``#screen_flow``
    and outside the strict AST-verified ``FlowBlockEditScreen`` modal allowlist (R-E3-3, E5-F3)."""
    stray: list[str] = []
    for sels, _body in _css_rules(css_text):
        for sel in sels:
            if "#flow_" not in sel or _ROOTED_FLOW_RX.match(sel):
                continue
            lead = _MODAL_ROOT_RX.match(sel)
            all_flow_ids = _ANY_FLOW_ID_RX.findall(sel)
            if (
                lead is not None
                and lead.group(1) in modal_rpt_ids
                and all_flow_ids
                and all(fid in modal_rpt_ids for fid in all_flow_ids)
            ):
                continue
            stray.append(sel)
    return stray


def test_r_bc_1_a2l_switch_lands_on_page_prev(tmp_path: Path) -> None:
    """R-BC.1/1: Switching to A2L Explorer (``2``) at ``120x36`` lands focus visibly on ``#a2l_page_prev_button``."""
    from s19_app.tui.app import S19TuiApp

    async def _run() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            _install_s19_a2l(app, CASE07_DIR / "firmware.s19", CASE07_DIR / "firmware.a2l")
            for _ in range(8):
                await pilot.pause()
            await pilot.press("2")
            for _ in range(10):
                await pilot.pause()
            focused = app.default_screen.focused
            assert focused is not None and focused.id == "a2l_page_prev_button", (
                f"Expected #a2l_page_prev_button focus, got {focused!r}"
            )
            screen_a2l = app.query_one("#screen_a2l")
            assert screen_a2l in focused.ancestors
            prev = app.query_one("#a2l_page_prev_button", Button)
            row2 = app.query_one("#a2l_filter_row_secondary")
            assert prev.region.area > 0
            assert prev.region.intersection(row2.content_region).area == prev.region.area
            assert row2.scroll_x == 0, f"Expected no-op scroll_x==0 at 120x36, got {row2.scroll_x}"

    asyncio.run(_run())


def test_r_bc_1_a2l_switch_lands_on_page_prev_narrow(tmp_path: Path) -> None:
    """R-BC.1/2: At narrow ``80x24`` (``-short``), switching to ``2`` focuses ``#a2l_page_prev_button``
    AND scrolls ``#a2l_filter_row_secondary`` so all 13/13 cells intersect ``row2.content_region`` (R-E3-1)."""
    from s19_app.tui.app import S19TuiApp

    async def _run() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            _install_s19_a2l(app, CASE07_DIR / "firmware.s19", CASE07_DIR / "firmware.a2l")
            for _ in range(8):
                await pilot.pause()
            await pilot.press("2")
            for _ in range(10):
                await pilot.pause()
            focused = app.default_screen.focused
            assert focused is not None and focused.id == "a2l_page_prev_button", (
                f"Expected #a2l_page_prev_button at 80x24, got {focused!r}"
            )
            prev = app.query_one("#a2l_page_prev_button", Button)
            row2 = app.query_one("#a2l_filter_row_secondary")
            inter = prev.region.intersection(row2.content_region)
            assert prev.region.area > 0
            assert inter.area == prev.region.area, (
                f"#a2l_page_prev_button clipped at 80x24: prev={prev.region} row2={row2.content_region} "
                f"scroll_x={row2.scroll_x} inter={inter}"
            )

    asyncio.run(_run())


def test_r_bc_2_a2l_pgdn_pgup_immediate_paging(tmp_path: Path) -> None:
    """R-BC.2/2: With >200 tags (250 synthetic tags, R-E3-6), pressing ``2`` then ``PgDn`` advances
    to Page 2/2 immediately, ``PgUp`` restores Page 1/2, and 2 ``Tab`` presses focus ``#a2l_tags_list``."""
    from s19_app.tui.app import S19TuiApp

    s19_path, a2l_path = _write_multipage_a2l_and_s19(tmp_path / "synth", tag_count=250)

    async def _run() -> None:
        app = S19TuiApp(base_dir=tmp_path / "ws")
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            _install_s19_a2l(app, s19_path, a2l_path)
            for _ in range(8):
                await pilot.pause()
            await pilot.press("2")
            for _ in range(10):
                await pilot.pause()
            table = app.query_one("#a2l_tags_list", DataTable)
            assert table.row_count == 200, f"Expected page 1 to hold 200 rows, got {table.row_count}"
            page1_first = table.coordinate_to_cell_key((0, 0))
            assert app.default_screen.focused is not None
            assert app.default_screen.focused.id == "a2l_page_prev_button"

            await pilot.press("pagedown")
            for _ in range(10):
                await pilot.pause()
            page2_first = table.coordinate_to_cell_key((0, 0))
            summary = str(app.query_one("#a2l_tags_summary", Label).render())
            assert page2_first != page1_first, "PgDn did not advance A2L Explorer page"
            assert table.row_count == 50, f"Expected page 2 to hold 50 rows, got {table.row_count}"
            assert "Page 2/2" in summary, summary

            await pilot.press("pageup")
            for _ in range(10):
                await pilot.pause()
            assert table.coordinate_to_cell_key((0, 0)) == page1_first, "PgUp did not return to Page 1/2"
            assert table.row_count == 200

            # 2 Tab presses from #a2l_page_prev_button -> #a2l_page_next_button -> #a2l_tags_list
            await pilot.press("tab")
            await pilot.press("tab")
            for _ in range(4):
                await pilot.pause()
            assert app.default_screen.focused is table, (
                f"Expected #a2l_tags_list after 2 Tabs, got {app.default_screen.focused!r}"
            )

    asyncio.run(_run())


def test_r_bc_3a_and_3b_burst_and_unload_all_rehome(tmp_path: Path) -> None:
    """R-BC.3a & R-BC.3b: Burst unload+switch settles on ``#a2l_page_prev_button``;
    Unload All from zero-area ``#rail_item_workspace`` re-homes onto visible ``#empty_state_panel``."""
    from s19_app.tui.app import S19TuiApp
    from s19_app.tui.mac import parse_mac_file

    async def _run() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 36)) as pilot:
            await pilot.pause()
            _install_s19_a2l(app, CASE07_DIR / "firmware.s19", CASE07_DIR / "firmware.a2l")
            mac = parse_mac_file(CASE07_DIR / "firmware.mac")
            app.current_file.mac_path = CASE07_DIR / "firmware.mac"
            app.current_file.mac_records = mac.get("records", [])
            for _ in range(8):
                await pilot.pause()

            # R-BC.3a: unload MAC + switch to A2L in one burst
            app._apply_unload("mac")
            app.action_show_screen("a2l")
            for _ in range(12):
                await pilot.pause()
            focused = app.default_screen.focused
            assert focused is not None and focused.id == "a2l_page_prev_button", focused

            # R-BC.3b: switch back to workspace, focus hidden zero-area rail item, press U
            await pilot.press("1")
            for _ in range(8):
                await pilot.pause()
            rail_item = app.query_one("#rail_item_workspace")
            assert rail_item.region.area == 0
            app.default_screen.set_focus(rail_item)
            await pilot.press("U")
            for _ in range(12):
                await pilot.pause()
            after_u = app.default_screen.focused
            assert after_u is not None and after_u.id == "empty_state_panel", after_u
            assert after_u.region.area > 0
            assert app.query_one("#screen_split_join") not in after_u.ancestors

    asyncio.run(_run())


def test_r_bc_4_flow_css_isolation_and_prefix_guards() -> None:
    """R-BC.4/1: ``styles.tcss`` preserves ``ba22a9f6a`` as an append-only prefix
    (Batch D Inc 2 named supersession R-E3-1; zero raw 6-hex literals in any
    appended tail; fail-loud, no skip) and ``_stray_flow_selectors`` admits only
    AST-verified ``FlowBlockEditScreen`` modal IDs while rejecting unscoped,
    invented, compound, and prefix-collision selectors (M4a/M4b/M4c)."""
    base_bytes = subprocess.run(
        ["git", "show", f"{BASE_STYLES_COMMIT}:s19_app/tui/styles.tcss"],
        cwd=REPO_ROOT,
        capture_output=True,
        check=True,
    ).stdout
    cur_norm = STYLES_PATH.read_bytes().replace(b"\r\n", b"\n")
    base_norm = base_bytes.replace(b"\r\n", b"\n")
    assert cur_norm.startswith(base_norm), (
        f"s19_app/tui/styles.tcss lines 1..5510 drifted from {BASE_STYLES_COMMIT}"
    )
    appended = cur_norm[len(base_norm) :].decode("utf-8")
    assert re.search(r"#[0-9a-fA-F]{6}\b", appended) is None, (
        f"Raw 6-hex literal in styles.tcss tail appended after {BASE_STYLES_COMMIT}: {appended!r}"
    )

    modal_ids = _extract_flow_edit_rpt_modal_ids()
    live_css = STYLES_PATH.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert _stray_flow_selectors(live_css, modal_ids) == []

    # Negative controls (M4a, M4b, M4c-compound, M4c-prefix, M4c-hyphen, non-root, rooted-prefix)
    assert _stray_flow_selectors("#flow_result { color: red; }", modal_ids) == ["#flow_result"]
    assert _stray_flow_selectors("#flow_edit_rpt_fake { height: 1; }", modal_ids) == ["#flow_edit_rpt_fake"]
    assert _stray_flow_selectors("#flow_edit_rpt_zones #flow_result { color: red; }", modal_ids) == [
        "#flow_edit_rpt_zones #flow_result"
    ]
    assert _stray_flow_selectors("#flow_edit_rpt_zones_extra { height: 1; }", modal_ids) == [
        "#flow_edit_rpt_zones_extra"
    ]
    assert _stray_flow_selectors("#flow_edit_rpt_zones #flow_edit_rpt_left-evil { color: red; }", modal_ids) == [
        "#flow_edit_rpt_zones #flow_edit_rpt_left-evil"
    ]
    assert _stray_flow_selectors("#flow_result #flow_edit_rpt_zones { color: red; }", modal_ids) == [
        "#flow_result #flow_edit_rpt_zones"
    ]
    assert _stray_flow_selectors("#flow_panel_fake { color: red; }", modal_ids) == ["#flow_panel_fake"]


def _pep701_fstring_hazards(src: str, filename: str) -> list[str]:
    """Detect Python 3.12+ PEP 701 f-string syntax invalid on Python 3.11 (E5-F1, E5-F7)."""
    import io
    import tokenize

    fstring_start = getattr(tokenize, "FSTRING_START", None)
    fstring_end = getattr(tokenize, "FSTRING_END", None)
    if fstring_start is None or fstring_end is None:
        # On Python 3.11, ast.parse(..., feature_version=(3, 11)) natively rejects PEP 701.
        return []

    hazards: list[str] = []
    stack: list[list] = []
    for tt, s, (line, _col), _, _ in tokenize.generate_tokens(io.StringIO(src).readline):
        if tt == fstring_start:
            inner_q = s.lstrip("fFrRuUbB")
            if stack and stack[-1][1] > 0:
                outer_q = stack[-1][0]
                if inner_q.startswith(outer_q) or (len(outer_q) == 1 and inner_q[:1] == outer_q):
                    hazards.append(f"{filename}:{line}: nested f-string reuses quote {outer_q!r}: {s!r}")
            stack.append([inner_q, 0, line])
        elif tt == fstring_end:
            if stack:
                stack.pop()
        elif stack:
            if tt == tokenize.OP and s == "{":
                stack[-1][1] += 1
            elif tt == tokenize.OP and s == "}":
                if stack[-1][1] > 0:
                    stack[-1][1] -= 1
            elif stack[-1][1] > 0:
                q = stack[-1][0]
                if tt == tokenize.COMMENT:
                    hazards.append(f"{filename}:{line}: comment in f-string expr")
                if tt == tokenize.NL and len(q) == 1:
                    hazards.append(f"{filename}:{line}: newline in single-quoted f-string expr")
                if "\\" in s:
                    hazards.append(f"{filename}:{line}: backslash in f-string expr: {s!r}")
                if tt == tokenize.STRING:
                    inner_q = s.lstrip("fFrRuUbB")
                    if inner_q.startswith(q) or (len(q) == 1 and inner_q[:1] == q):
                        hazards.append(f"{filename}:{line}: reused quote {q!r} in f-string expr: {s!r}")
    return hazards


def _self_attr_names(src: str) -> set[str]:
    """Return every ``self.<attr>`` assignment target in ``src`` (TC-B100-09)."""
    tree = ast.parse(src)
    attrs: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                    attrs.add(tgt.attr)
        elif isinstance(node, ast.AnnAssign):
            tgt = node.target
            if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                attrs.add(tgt.attr)
    return attrs


def _class_attr_ast_dump(src: str, class_name: str, attr_name: str) -> str:
    """Return ``ast.dump`` of ``class_name.attr_name`` assignment value."""
    tree = ast.parse(src)
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == class_name)
    for stmt in cls.body:
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name) and tgt.id == attr_name:
                    return ast.dump(stmt.value)
        elif isinstance(stmt, ast.AnnAssign):
            if isinstance(stmt.target, ast.Name) and stmt.target.id == attr_name and stmt.value is not None:
                return ast.dump(stmt.value)
    raise AssertionError(f"{class_name}.{attr_name} not found")


def test_r_bc_5_static_hygiene_and_py311_ast() -> None:
    """R-BC.5/1 (E5-F1, E5-F2): ``core.py`` and ``navigation.py`` parse cleanly under
    Python 3.11 AST + PEP 701 scan, add zero new ``self.*`` attrs vs ``ba22a9f6a``
    (``TC-B100-09``), preserve frozen ``BINDINGS``/``SCREEN_CONTAINER_IDS``/``_FOCUS_TARGETS``
    and ``WINDOW_KEYS``, and pass ``tui_lint.py --strict`` when available."""
    import sys
    from s19_app.tui.app import S19TuiApp

    for rel, path in (("s19_app/tui/app/core.py", CORE_PATH), ("s19_app/tui/app/navigation.py", NAV_PATH)):
        src = path.read_text(encoding="utf-8")
        ast.parse(src, filename=str(path), feature_version=(3, 11))
        hazards = _pep701_fstring_hazards(src, str(path))
        assert hazards == [], f"Python 3.11 PEP 701 hazards: {hazards}"

        base_src = subprocess.run(
            ["git", "show", f"{BASE_STYLES_COMMIT}:{rel}"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        added_attrs = _self_attr_names(src) - _self_attr_names(base_src)
        assert added_attrs == set(), f"New self.* attrs in {rel}: {sorted(added_attrs)}"

    base_core = subprocess.run(
        ["git", "show", f"{BASE_STYLES_COMMIT}:s19_app/tui/app/core.py"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    cur_core = CORE_PATH.read_text(encoding="utf-8")
    for frozen_attr in ("BINDINGS", "SCREEN_CONTAINER_IDS", "_FOCUS_TARGETS"):
        assert _class_attr_ast_dump(cur_core, "S19TuiApp", frozen_attr) == _class_attr_ast_dump(
            base_core, "S19TuiApp", frozen_attr
        ), f"S19TuiApp.{frozen_attr} changed vs {BASE_STYLES_COMMIT}"

    assert S19TuiApp._SWITCH_LANDING_TARGETS == {
        "a2l": "a2l_page_prev_button",
        "mac": "mac_page_prev_button",
    }
    assert S19TuiApp.ENABLE_COMMAND_PALETTE is True

    tui_lint = Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py"
    if tui_lint.is_file():
        lint_proc = subprocess.run(
            [sys.executable, str(tui_lint), "--strict", str(REPO_ROOT / "s19_app" / "tui")],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        assert lint_proc.returncode == 0, f"tui_lint --strict failed:\n{lint_proc.stdout}\n{lint_proc.stderr}"


def test_r_bc_9_tools_and_inc2_tests_py311_clean() -> None:
    """R-BC.9/1 (Batch C Inc 2): ``tools/mutation_harness.py`` and every Inc 2 modified
    test file parse cleanly under Python 3.11 AST with zero PEP 701 f-string hazards."""
    targets = (
        REPO_ROOT / "tools" / "mutation_harness.py",
        REPO_ROOT / "tests" / "test_b101_inc11_acceptance.py",
        REPO_ROOT / "tests" / "test_b103_a2l_list_view.py",
        REPO_ROOT / "tests" / "test_b103_inc8_at.py",
        REPO_ROOT / "tests" / "test_b97_flow_builder.py",
        REPO_ROOT / "tests" / "b97_fixtures.py",
        REPO_ROOT / "tests" / "test_b97_flow_execution.py",
        REPO_ROOT / "tests" / "test_batch_c_focus_and_css.py",
    )
    for path in targets:
        src = path.read_text(encoding="utf-8")
        ast.parse(src, filename=str(path), feature_version=(3, 11))
        hazards = _pep701_fstring_hazards(src, str(path))
        assert hazards == [], f"Python 3.11 PEP 701 hazards in {path}: {hazards}"
