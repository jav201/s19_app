"""CI-green batch, increment 3, group G2 (E4 tester): main windows without chips, the
project-close announcement of the two flow chips, and the Flow Builder ``block #`` help line.

Cases: ``.dev-flow/2026-12-12-ci-green/inc-3/02-test-cases-g2.md``. Requirements verified:
R-NAV-N1.14, R-CHIP-001.5, R-WHELP.27 (``inc-3/01-requirements.md``).

Every expected text is read from the committed example data, never retyped: the backticked
text of a ``graph.md`` example (T-41, T-42, T-57) and two facts of the requirement
Definitions (the main-window count, the label glyph). The surfaces read are the app's own:
the widget tree the app composes at start, the status lines it writes, and the help modal a
click on the top menu's help entry pushes. The file manager is stood in (no test opens a
folder) and ``HOME`` / ``XDG_CONFIG_HOME`` / ``XDG_DATA_HOME`` point at a temporary folder.
"""
from __future__ import annotations

import asyncio
import importlib
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pytest
from textual.widget import Widget

from s19_app.tui.app import S19TuiApp
from s19_app.tui.open_folder_chip import OpenFolderChip
from s19_app.tui.services import folder_open_service as fos
from s19_app.tui.window_help import WindowHelpChip, WindowHelpScreen
from tests.b97_fixtures import load_project, make_project, unload_project
from tests.b97_probes import CHIP_TEST_SIZE, record_statuses, settle

REPO_ROOT = Path(__file__).resolve().parent.parent
INC3 = REPO_ROOT / ".dev-flow" / "2026-12-12-ci-green" / "inc-3"
GRAPH = INC3 / "graph.md"
REQUIREMENTS = INC3 / "01-requirements.md"

#: The container the app composes the Split / Join / Export window in; the other twelve
#: main windows are the values of ``S19TuiApp.SCREEN_CONTAINER_IDS``.
SPLIT_JOIN_CONTAINER = "screen_split_join"

#: The size the help modal is read at (the help entry reads ``? Help`` at 100 columns or more).
HELP_SIZE = (120, 34)


# --------------------------------------------------------------------------- #
# Example data, read from the committed increment files
# --------------------------------------------------------------------------- #


def graph_example(tag: str) -> List[str]:
    """The backticked values right of ``->`` in the ``graph.md`` example line ``(tag)``."""
    lines = [line for line in GRAPH.read_text(encoding="utf-8").splitlines() if f"({tag})" in line]
    assert len(lines) == 1, f"{tag}: expected one example line in {GRAPH}, found {len(lines)}"
    outcome = lines[0].split("->", 1)[1]
    return re.findall(r"`([^`]*)`", outcome)


def definition(term: str) -> str:
    """The text of one entry of the ``text`` Definitions block of ``01-requirements.md``."""
    text = REQUIREMENTS.read_text(encoding="utf-8")
    block = text.split("## Definitions", 1)[1].split("```text", 1)[1].split("```", 1)[0]
    entries: Dict[str, str] = {}
    current: Optional[str] = None
    for line in block.splitlines():
        if line[:1].strip():
            current = line.split("  ", 1)[0].strip()
            entries[current] = line[len(current):].strip()
        elif current is not None:
            entries[current] += " " + line.strip()
    return entries[term]


def main_window_count() -> int:
    """The count the ``main window`` definition states in parentheses."""
    counts = re.findall(r"\((\d+)\)", definition("main window"))
    assert len(counts) == 1, counts
    return int(counts[0])


def label_glyph() -> str:
    """The folder glyph the ``label`` definition names by its code point."""
    points = re.findall(r"U\+([0-9A-Fa-f]{4,6})", definition("label"))
    assert len(points) == 1, points
    return chr(int(points[0], 16))


# --------------------------------------------------------------------------- #
# Isolation: the operator's home folders and the system file manager
# --------------------------------------------------------------------------- #


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """Point ``HOME`` and the XDG config/data folders at a temporary folder (outside ``tmp_path``)."""
    home = tmp_path_factory.mktemp("g2-home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local" / "share"))


@pytest.fixture
def file_manager(monkeypatch: pytest.MonkeyPatch) -> List[Tuple[Path, str]]:
    """Stand in for the one file-manager seam, wherever a product module holds its name.

    Returns the recorded calls; every test here expects none (no test presses a chip).
    """
    calls: List[Tuple[Path, str]] = []

    def _record(path, *, set_status=None, label: str = "folder") -> bool:
        calls.append((Path(path), label))
        return True

    monkeypatch.setattr(fos, "open_folder_in_file_manager", _record)
    for name in ("s19_app.tui.open_folder_chip", "s19_app.tui.app.navigation", "s19_app.tui.app.deps"):
        module = importlib.import_module(name)
        if hasattr(module, "open_folder_in_file_manager"):
            monkeypatch.setattr(module, "open_folder_in_file_manager", _record)
    return calls


# --------------------------------------------------------------------------- #
# Main windows hold no chip
# --------------------------------------------------------------------------- #


def main_window_containers() -> List[str]:
    """The container ids of the main windows, checked against the count the definition states."""
    containers = sorted(set(S19TuiApp.SCREEN_CONTAINER_IDS.values()) | {SPLIT_JOIN_CONTAINER})
    assert len(containers) == main_window_count(), containers
    return containers


def chips_in_windows(app, kind: type, id_prefix: str) -> Dict[str, int]:
    """Per main-window container: how many ``kind`` widgets, or widgets whose id starts
    ``id_prefix``, it holds anywhere below it (shown or hidden)."""
    counts: Dict[str, int] = {}
    for container_id in main_window_containers():
        window = app.query_one(f"#{container_id}")
        counts[container_id] = sum(
            1
            for widget in window.query(Widget)
            if isinstance(widget, kind) or (widget.id or "").startswith(id_prefix)
        )
    return counts


def _drive_chip_census(tmp_path: Path, kind: type, id_prefix: str, seat) -> Tuple[Dict[str, int], Dict[str, int]]:
    """Start the app and count ``kind`` chips per main window; then seat one chip in
    ``#screen_flow`` (the requirement's negative control) and count again."""

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=HELP_SIZE) as pilot:
            await settle(pilot, 6)
            shipped = chips_in_windows(app, kind, id_prefix)
            await app.query_one("#screen_flow").mount(seat())
            await settle(pilot, 4)
            seated = chips_in_windows(app, kind, id_prefix)
            return shipped, seated

    return asyncio.run(_drive())


def test_r_nav_n1_14_no_main_window_holds_a_help_chip(tmp_path: Path, file_manager) -> None:
    """R-NAV-N1.14/1 (T-47 to T-56): each of the 13 main windows the app composes holds
    0 help chips. Control: the same census counts 1 in ``#screen_flow`` once a
    ``WindowHelpChip("flow")`` is seated there, so the probe can see a help chip.

    RED on base ``6e01d9219``: every window that seated a ``?`` chip in its hidden title row.
    """
    shipped, seated = _drive_chip_census(tmp_path, WindowHelpChip, "window_help_", lambda: WindowHelpChip("flow"))
    assert shipped == {container: 0 for container in shipped}, shipped
    assert seated == {**shipped, "screen_flow": 1}, seated
    assert file_manager == []


def test_r_nav_n1_14_no_main_window_holds_a_folder_chip(tmp_path: Path, file_manager) -> None:
    """R-NAV-N1.14/2 (T-47, T-48, T-50 to T-54): each of the 13 main windows holds 0
    folder chips. Control (the requirement's negative control): the Flow Builder folder
    chip seated in ``#screen_flow`` again is counted, 1.

    RED on base ``6e01d9219``: the six chip windows each held their ``📂`` chip.
    """
    shipped, seated = _drive_chip_census(
        tmp_path, OpenFolderChip, "open_folder_", lambda: OpenFolderChip("flows", id_suffix="g2probe")
    )
    assert shipped == {container: 0 for container in shipped}, shipped
    assert seated == {**shipped, "screen_flow": 1}, seated
    assert file_manager == []


# --------------------------------------------------------------------------- #
# The project-close announcement of the Flow Builder and Flow Execution chips
# --------------------------------------------------------------------------- #


def closing_statuses() -> Tuple[set, str]:
    """(the two statuses T-41 expects, their shared tail): the label (glyph, one space,
    entry name) followed by each T-41 ending."""
    endings = graph_example("T-41")
    assert len(endings) == 2, endings
    tails = {ending[ending.index(":"):] for ending in endings}
    assert len(tails) == 1, tails
    return {f"{label_glyph()} {ending}" for ending in endings}, tails.pop()


def test_r_chip_001_5_closing_the_project_announces_both_flow_chips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, file_manager
) -> None:
    """R-CHIP-001.5/1 (T-41, T-46): with project ``proj1`` loaded through the app's own
    load and then closed, the statuses written after the close are exactly the two T-41
    statuses among those ending with the no-project tail.

    Partial: the app has no close-project action; the close clears the two project
    fields and calls ``update_project_labels`` (``tests/b97_fixtures.py::unload_project``).
    GREEN on base ``6e01d9219`` as well (the hidden header chips announced it there): this
    arm keeps the announcement once no chip is mounted in a main window.
    """
    expected, tail = closing_statuses()
    statuses = record_statuses(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot, 4)
            await load_project(app)
            await settle(pilot, 3)
            seen = len(statuses)
            unload_project(app)
            await settle(pilot, 4)
            return list(statuses[seen:])

    after = asyncio.run(_drive())
    announced = [line for line in after if line.endswith(tail)]
    assert set(announced) == expected, after
    assert file_manager == []


def test_r_chip_001_5_a_start_with_no_project_announces_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, file_manager
) -> None:
    """R-CHIP-001.5/2 (T-42): a start with a project folder on disk and none loaded writes
    no status containing the T-42 text. The recorder is the one the /1 arm reads the
    close statuses through, so it is shown to see a status when one is written.

    GREEN on base ``6e01d9219`` as well: the start announced nothing there either; this
    arm guards the new refresh route (the menu bar's first targets call) against a
    spurious announcement.
    """
    (absent_text,) = graph_example("T-42")
    statuses = record_statuses(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot, 8)
            assert app.active_project_dir() is None
            return list(statuses)

    at_start = asyncio.run(_drive())
    assert [line for line in at_start if absent_text in line] == [], at_start
    assert file_manager == []


# --------------------------------------------------------------------------- #
# The Flow Builder help line for `block #`
# --------------------------------------------------------------------------- #


def _plain(widget) -> str:
    rendered = widget.render()
    return getattr(rendered, "plain", None) or str(rendered)


def help_steps(text: str) -> List[str]:
    """The numbered steps of the rendered help body, the ``N. `` number removed."""
    steps = []
    for raw in text.split("\n"):
        line = raw.strip()
        number, dot, rest = line.partition(". ")
        if dot and number.isdigit():
            steps.append(rest)
    return steps


def test_r_whelp_27_flow_help_names_the_block_field_by_its_label(tmp_path: Path, file_manager) -> None:
    """R-WHELP.27/1, /2 (T-57): with the Flow Builder active, a click on the top menu's
    help entry opens the ``flow`` help window; the steps ``#window_help_body`` renders hold
    exactly 1 step starting ``block # — `` (the rendered label of ``#flow_clip_row`` and
    `` — ``) and 0 steps starting ``copy block #``. Read from the widget's rendered text,
    not compositor rows: the body scrolls, so rows below the fold are not painted.

    RED on base ``6e01d9219``: the step read ``copy block # — …``.
    """
    new_prefix, old_prefix = graph_example("T-57")

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=HELP_SIZE) as pilot:
            await settle(pilot, 4)
            app.action_show_screen("flow")
            await settle(pilot, 6)
            field_label = _plain(app.query_one("#flow_clip_row").query(".flow-field-label").first()).strip()
            await pilot.click("#n1_help")
            await settle(pilot, 6)
            modal = app.screen
            section = getattr(modal, "section_key", None)
            body = _plain(modal.query_one("#window_help_body")) if isinstance(modal, WindowHelpScreen) else ""
            return field_label, type(modal).__name__, section, body

    field_label, modal_type, section, body = asyncio.run(_drive())
    assert (modal_type, section) == ("WindowHelpScreen", "flow")
    assert new_prefix == f"{field_label} — ", (new_prefix, field_label)
    steps = help_steps(body)
    assert steps, "the help body rendered no numbered step"
    assert len([step for step in steps if step.startswith(new_prefix)]) == 1, steps
    assert [step for step in steps if step.startswith(old_prefix)] == [], steps
    assert file_manager == []
