"""Batch-97 folder chips and help chips (HLR-148).

Inc-1 arms only: the ``flows`` / ``session`` families (LLR-148.1, 148.2), the
per-family no-project message (LLR-148.3), the ``id_suffix`` mechanism of
LLR-148.4, the real-directory guard (LLR-148.8) and the folder labels over the
four shipped chip instances plus the no-project arm (LLR-148.10). Inc-3 adds the
Check Editor arms of LLR-148.4 (the mounted ``open_folder_checks_editor``),
148.5, 148.6, 148.7 and 148.9; Inc-4 the Patch Editor arms; Inc-5 the Flow
Builder arms (the ``flows`` header chip, the ``flow`` help body, the Builder
vocabularies and their WT widths, the region states); the Execution arms and
AT-B97-12/13/14/23 land with Inc-6.

Every test opens with a clause that is observable on ``main`` (a family
membership, a signature, an attribute) so a run on the base tree fails at a
named assertion, never at an import or a widget lookup (PDR condition PC-11).
New service names are reached as ``fos.<name>`` inside the tests for the same
reason. The OS boundary is spied with the ``SeamSpy`` idiom; everything else
is read from the shipped surface: the chip and the status line.
"""
from __future__ import annotations

import ast
import asyncio
import inspect
import shutil
from pathlib import Path
from typing import List

import pytest

from s19_app.tui import open_folder_chip as ofc
from s19_app.tui.app import S19TuiApp
from s19_app.tui.open_folder_chip import OpenFolderChip
from s19_app.tui.screens import ReportViewerScreen
from s19_app.tui.services import folder_open_service as fos
from s19_app.tui.services.flow_persistence_service import FLOWS_SUBDIR
from s19_app.tui.services.project_gather_service import (
    PROJECT_CHECKS_DIR,
    PROJECT_PATCHES_DIR,
    PROJECT_TEMPLATES_DIR,
)
from s19_app.tui.services.report_service import REPORTS_DIR_NAME
from s19_app.tui.workspace import (
    WORKAREA_DIRNAME,
    WORKAREA_PATCHES,
    WORKAREA_SUBDIR,
    WORKAREA_TEMPLATES,
)
from tests.b97_fixtures import load_project, make_junction, make_project, unload_project
from tests.b97_probes import CHIP_TEST_SIZE, chip_label, last_status, mount_chip, record_statuses, settle
from tests.test_open_folder_chips import SeamSpy

NO_PROJECT_TAIL = ": no active project — load a project first."


def _workarea(base: Path) -> Path:
    return base / WORKAREA_DIRNAME / WORKAREA_SUBDIR


# --------------------------------------------------------------------------- #
# TC-B97-27 — LLR-148.1, the `flows` family
# --------------------------------------------------------------------------- #


def test_tc_b97_27_flows_family_targets_project_flows_dir(tmp_path: Path) -> None:
    """TC-B97-27 (LLR-148.1, layer 0): ``flows`` is a chip family whose target
    is ``<project>/flows`` with a project and ``None`` without one.

    Why: the Flow Builder chip must open the folder flows are saved in
    (``FLOWS_SUBDIR``), and must have nothing to open with no project.
    RED on main: ``"flows" not in CHIP_FAMILIES``. Mutation: target
    ``project_dir`` instead of ``project_dir / FLOWS_SUBDIR``.
    """
    assert "flows" in fos.CHIP_FAMILIES
    project = tmp_path / "p"
    kwargs = dict(family="flows", workarea=_workarea(tmp_path), base_dir=tmp_path)
    assert fos.resolve_chip_target(project, **kwargs) == project / "flows"
    assert fos.resolve_chip_target(None, **kwargs) is None


def test_tc_b97_27_flows_folder_name_imported_never_redeclared() -> None:
    """TC-B97-27 (LLR-148.1, source arm): ``folder_open_service`` imports
    ``FLOWS_SUBDIR`` from ``flow_persistence_service`` and holds no ``"flows"``
    string literal, so the chip and the flow saver cannot disagree on the
    folder (R15).

    RED on main: no import. Mutation: ``CHIP_FAMILY_FLOWS = "flows"``.
    """
    tree = ast.parse(Path(fos.__file__).read_text(encoding="utf-8"))
    imports = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        and (node.module or "").endswith("flow_persistence_service")
        and any(alias.name == "FLOWS_SUBDIR" for alias in node.names)
    ]
    literals = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and node.value == "flows"
    ]
    assert len(imports) == 1, "FLOWS_SUBDIR must be imported exactly once"
    assert literals == [], f'"flows" re-declared at lines {literals}'


def test_tc_b97_27_missing_flows_created_inside_project_then_opened(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-27 (LLR-148.1, boundary): pressing the ``flows`` chip while
    ``flows`` is missing creates it inside the resolved project, then opens it
    with one seam call.

    RED on main: ``"flows" not in CHIP_FAMILIES``. Mutation: skip the
    create-on-press for ``flows`` (the guard then refuses a missing folder,
    0 seam calls).
    """
    assert "flows" in fos.CHIP_FAMILIES
    spy = SeamSpy(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            project_dir = await load_project(app)
            chip = await mount_chip(app, pilot, "flows")
            dimmed_before = chip.has_class("-dimmed")
            chip.press()
            await settle(pilot)
            return project_dir, dimmed_before, list(spy.calls)

    project_dir, dimmed_before, calls = asyncio.run(_drive())
    created = project_dir / FLOWS_SUBDIR
    assert dimmed_before, "a missing flows folder renders the chip dimmed"
    assert created.is_dir(), "the press must create <project>/flows"
    assert created.resolve().is_relative_to(project_dir.resolve())
    assert [path for path, _ in calls] == [created], "created, guarded, then opened once"


# --------------------------------------------------------------------------- #
# TC-B97-28 — LLR-148.2, the `session` family
# --------------------------------------------------------------------------- #


def test_tc_b97_28_session_family_targets_project_dir(tmp_path: Path) -> None:
    """TC-B97-28 (LLR-148.2, layer 0): ``session`` targets the project
    directory itself (the value the flow panels show as their session dir)
    and ``None`` without a project.

    RED on main: ``"session" not in CHIP_FAMILIES``. Mutation: target
    ``project_dir / "session"``.
    """
    assert "session" in fos.CHIP_FAMILIES
    project = tmp_path / "p"
    kwargs = dict(family="session", workarea=_workarea(tmp_path), base_dir=tmp_path)
    assert fos.resolve_chip_target(project, **kwargs) == project
    assert fos.resolve_chip_target(None, **kwargs) is None


def test_tc_b97_28_session_never_creates_a_removed_project_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-28 (LLR-148.2, boundary): with the project directory removed
    under the app, a ``session`` press calls ``create_chip_home`` 0 times,
    opens nothing and refuses on the status line naming the folder.

    Why: re-creating a deleted project directory from a chip would fabricate
    an empty project. RED on main: ``"session" not in CHIP_FAMILIES``.
    Mutation: drop the ``session`` exclusion from the create-on-press branch.
    """
    assert "session" in fos.CHIP_FAMILIES
    spy = SeamSpy(monkeypatch)
    creates: List[str] = []
    real_create = fos.create_chip_home

    def _recording_create(*args, **kwargs):
        creates.append(kwargs.get("family", "?"))
        return real_create(*args, **kwargs)

    monkeypatch.setattr(fos, "create_chip_home", _recording_create)
    monkeypatch.setattr(ofc, "create_chip_home", _recording_create)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            project_dir = await load_project(app)
            chip = await mount_chip(app, pilot, "session")
            enabled_before = not chip.disabled
            shutil.rmtree(project_dir)
            chip.press()
            await settle(pilot)
            return project_dir, enabled_before, last_status(app), chip.tooltip

    project_dir, enabled_before, status, tooltip = asyncio.run(_drive())
    assert enabled_before, "with a project the session chip is enabled"
    # The create-offer tooltip would promise a press the chip refuses
    # (gate F2). Mutation: drop the session tooltip branch.
    assert tooltip == "project folder is missing", tooltip
    assert creates == [], "the session chip never creates a folder"
    assert spy.calls == [], "a removed project dir is not opened"
    assert not project_dir.exists(), "the project dir must not be re-created"
    assert status.startswith("Refused to open "), status
    assert str(project_dir) in status, "the refusal names the folder"


# --------------------------------------------------------------------------- #
# TC-B97-29 — LLR-148.3, the no-project message names the family's folder
# --------------------------------------------------------------------------- #

#: The folder each project-only family's message must name.
_NO_PROJECT_FOLDER = {"reports": "reports/", "flows": "flows/", "session": "session"}


def test_tc_b97_29_no_project_reason_names_each_family_folder() -> None:
    """TC-B97-29 (LLR-148.3, layer 0): ``no_project_reason(family)`` names
    that family's folder and the Reports constant is its ``reports`` value.

    RED on main: ``CHIP_FAMILIES`` holds 4 families. Mutation: return
    ``REPORTS_NO_PROJECT_REASON`` for every family.
    """
    assert len(fos.CHIP_FAMILIES) >= 6
    assert fos.REPORTS_NO_PROJECT_REASON == fos.no_project_reason("reports")
    for family, folder in _NO_PROJECT_FOLDER.items():
        reason = fos.no_project_reason(family)
        assert folder in reason and reason.endswith(NO_PROJECT_TAIL), (family, reason)
        if family != "reports":
            assert "reports" not in reason.lower(), (family, reason)


def test_tc_b97_29_no_project_chips_disabled_with_their_own_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-29 (LLR-148.3, integration): with no project, every family
    whose target is ``None`` (read from ``CHIP_FAMILIES`` at test time) mounts
    with no target and writes no status line at mount (gate fold, operator
    decision 1, LED-…97.24); after a project is loaded and then dropped, the
    status line names the folder of the Flow Builder and Flow Execution
    families and never Reports; a press of a chip with no target opens
    nothing.

    CI-green inc-3: a chip with no target is shown dimmed, not disabled, with
    the tooltip ``Load or save a project to open its folder`` (R-CHIP-001.4,
    .14), and its press opens nothing and answers with a toast
    (R-CHIP-001.16); the close-project status is written for the two flow
    families only (R-CHIP-001.5 amended: the app's folder-entry refresh
    announces it, not a mounted chip).

    Why: a dimmed Flow chip that says "(Reports)" sends the user to the wrong
    screen, and a reason printed at startup for a chip nobody touched reads
    as an error. RED on main: ``len(CHIP_FAMILIES) == 4``; the shipped chip
    sets ``REPORTS_NO_PROJECT_REASON`` for any ``None`` target (P-18). RED on
    the pre-fold Inc-5 tree: the reason is written at mount. Mutation:
    restore that single reason; announce on the first refresh.
    """
    from s19_app.tui.open_folder_chip import TOOLTIP_NO_TARGET

    assert len(fos.CHIP_FAMILIES) >= 6
    spy = SeamSpy(monkeypatch)
    none_families = [
        family
        for family in fos.CHIP_FAMILIES
        if fos.resolve_chip_target(
            None, family=family, workarea=_workarea(tmp_path), base_dir=tmp_path
        )
        is None
    ]
    assert set(none_families) == set(_NO_PROJECT_FOLDER), none_families
    statuses = record_statuses(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        observed = {}
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            for family in none_families:
                seen = len(statuses)
                chip = await mount_chip(app, pilot, family, id_suffix="tc29")
                at_mount = [line for line in statuses[seen:] if NO_PROJECT_TAIL in line]
                state = (chip.disabled, chip.has_class("-dimmed"), chip.tooltip)
                chip.press()
                await settle(pilot)
                observed[family] = (state, at_mount)
                await chip.remove()
                await settle(pilot)
            await load_project(app)
            await settle(pilot)
            seen = len(statuses)
            unload_project(app)
            await settle(pilot)
            after = [line for line in statuses[seen:] if NO_PROJECT_TAIL in line]
        return observed, after

    observed, after = asyncio.run(_drive())
    assert len(observed) >= 3
    for family, ((disabled, dimmed, tooltip), at_mount) in observed.items():
        assert not disabled and dimmed, f"{family}: a None target dims the chip (R-CHIP-001.4)"
        assert tooltip == TOOLTIP_NO_TARGET, (family, tooltip)
        assert at_mount == [], (family, at_mount)
        assert _NO_PROJECT_FOLDER[family] in fos.no_project_reason(family)
    assert sorted(after) == sorted(fos.no_project_reason(family) for family in ("flows", "session")), after
    assert all("reports" not in line.lower() for line in after), after
    assert spy.calls == [], "a chip with no target opens nothing"


def test_tc_b97_29_no_status_line_at_startup_without_a_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-29 (LLR-148.3 as amended by LED-…97.24, startup arm): an app
    started with no project writes no chip status line — on the workspace
    and after the Flow Builder is shown.

    CI-green inc-3: the Flow Builder's folder control is the folder entry of
    the top menu bar (R-NAV-N1.10), dimmed with no project (R-CHIP-001.4);
    0 no-project statuses at a start with no project (R-CHIP-001.5).

    RED on the pre-fold Inc-5 tree: ``📂 Open flows/: no active project —
    load a project first.`` on the status log at startup (PC-10, 29 of 29
    snapshot cells). Mutation: announce on the first refresh.
    """

    statuses = record_statuses(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            at_start = [line for line in statuses if NO_PROJECT_TAIL in line]
            app.action_show_screen("flow")
            await settle(pilot)
            entry = app.query_one("#n1_folder")
            shown = [line for line in statuses if NO_PROJECT_TAIL in line]
            return at_start, shown, entry.region.width > 0 and entry.has_class("-dimmed")

    at_start, shown, dimmed = asyncio.run(_drive())
    assert dimmed, "the no-project flows entry is shown dimmed"
    assert at_start == [] and shown == [], (at_start, shown)


# --------------------------------------------------------------------------- #
# TC-B97-30 — LLR-148.4, chip ids unique; the Check Editor chip mounted (Inc-3)
# --------------------------------------------------------------------------- #


def test_tc_b97_30_check_editor_chip_unique_and_opens_checks_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-30 (LLR-148.4): the Checks screen and the Check Editor each
    open the same ``checks`` home, and no chip id is mounted twice.

    CI-green inc-3: no main window mounts a folder chip (R-NAV-N1.14), so
    the app holds 0 ``OpenFolderChip`` widgets; each window's folder control
    is the folder entry of the top menu bar, painted on both windows
    (R-NAV-N1.10), and a click on it opens the checks home once per window
    (R-CHIP-001.3, .15; CTX-CHIPS: Checks and Check Editor -> ``checks/``).
    The ``id_suffix`` signature clause is kept for the Reports chip class.

    RED on main (P-19): no Check Editor chip. Mutation: the Check Editor
    entry mapped to another family.
    """
    assert "id_suffix" in inspect.signature(OpenFolderChip.__init__).parameters
    spy = SeamSpy(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            project_dir = await load_project(app)
            (project_dir / PROJECT_CHECKS_DIR).mkdir()
            chips = len(app.query(OpenFolderChip))
            entry = app.query_one("#n1_folder")
            painted = []
            for screen in ("checks", "check_editor"):
                app.action_show_screen(screen)
                await settle(pilot)
                await _poll(pilot, lambda: entry.region.width > 0)
                painted.append(entry.region.width > 0)
                calls = len(spy.calls)
                await pilot.click("#n1_folder")
                await _poll(pilot, lambda: len(spy.calls) == calls + 1)
            return project_dir, chips, painted, list(spy.calls)

    project_dir, chips, painted, calls = asyncio.run(_drive())
    assert chips == 0, f"no folder chip mounted in a main window: {chips}"
    assert painted == [True, True]
    home = (project_dir / PROJECT_CHECKS_DIR).resolve()
    assert [path for path, _ in calls] == [home, home], "both windows open the checks home"


# --------------------------------------------------------------------------- #
# TC-B97-57 — LLR-148.8, a chip opens only a real directory inside its root
# --------------------------------------------------------------------------- #


def test_tc_b97_57_family_root_is_project_dir_else_tool_root(tmp_path: Path) -> None:
    """TC-B97-57 (LLR-148.8, layer 0): the guard's trust anchor has one
    producer — the project dir, else ``<base>/.s19tool`` (§1.3 family root).

    Why: a root of ``workarea`` would refuse the no-project templates chip
    (``.s19tool/templates`` lies outside it, H-C3). RED on main: no producer.
    Mutation: return ``base_dir / WORKAREA_DIRNAME / WORKAREA_SUBDIR``.
    """
    assert hasattr(fos, "chip_family_root")
    project = tmp_path / "p"
    assert fos.chip_family_root(project, tmp_path) == project
    assert fos.chip_family_root(None, tmp_path) == tmp_path / WORKAREA_DIRNAME


def test_tc_b97_57_guard_unit_arms(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC-B97-57 (LLR-148.8, layer 0): ``is_openable_chip_dir`` is True only
    for a real directory, reached through no reparse point below the root,
    whose resolved form lies inside the resolved root.

    Mutations, one per conjunct: drop ``is_dir()`` (the file arm reddens);
    drop the reparse walk (the leaf junction pointing INSIDE the root and
    the intermediate junction redden — containment alone passes them);
    drop the containment (the outside-directory arm reddens); let
    ``OSError`` / ``ValueError`` escape (the raising arms redden).
    """
    assert hasattr(fos, "is_openable_chip_dir")
    guard = fos.is_openable_chip_dir
    root = tmp_path / "root"
    real = root / "real"
    real.mkdir(parents=True)
    a_file = root / "file"
    a_file.write_text("x", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    leaf_in = root / "leaf_in"
    make_junction(leaf_in, root / "elsewhere_inside")
    leaf_out = root / "leaf_out"
    make_junction(leaf_out, outside / "target")
    mid = root / "mid"
    make_junction(mid, root / "mid_target")
    (root / "mid_target" / "child").mkdir()

    assert guard(real, root) is True, "a real directory inside the root opens"
    assert guard(root, root) is True, "the root itself (the session target) opens"
    assert guard(a_file, root) is False, "a file is not a directory"
    assert guard(root / "missing", root) is False, "a missing target is refused"
    assert guard(leaf_in, root) is False, "a leaf junction is refused even pointing inside"
    assert guard(leaf_out, root) is False, "a leaf junction pointing outside is refused"
    assert guard(mid / "child", root) is False, "a junction between target and root is refused"
    assert guard(outside, root) is False, "a real directory outside the root is refused"
    assert guard(root / "a\x00b", root) is False, "a NUL path is refused, never raised"

    def _raise(self, *args, **kwargs):
        raise OSError("target vanished")

    monkeypatch.setattr(Path, "resolve", _raise)
    assert guard(real, root) is False, "an OSError while resolving is a refusal"


@pytest.mark.parametrize("family", ["checks", "flows"])
@pytest.mark.parametrize("case", ["file", "junction", "real", "missing"])
def test_tc_b97_57_chip_press_guarded_in_a_loaded_project(
    family: str, case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-57 (LLR-148.8, integration): in a project opened through the
    app's own load, the family folder as a file or a junction to a directory
    outside the project → 0 seam calls and a refusal naming it; a real
    directory → 1 call; a missing one → created inside the project, guarded,
    1 call. The ``checks`` arms run the shipped Checks chip.

    CI-green inc-3: the Checks window's folder control is the folder entry of
    the top menu bar (R-NAV-N1.10, R-CHIP-001.3), clicked; the ``flows`` arms
    keep the mounted chip class (the one the Reports dialog uses). The
    refusal names the resolved path the real-folder check examined, and the
    open call carries the resolved path (R-CHIP-001.9, .22).

    RED on main (P-34): the shipped guard is ``exists()``, so the ``checks``
    file and junction arms call the seam; the ``flows`` arms stop at the
    membership clause. Mutation: reduce the guard to ``exists()``.
    """
    assert family in fos.CHIP_FAMILIES
    spy = SeamSpy(monkeypatch)
    subdir = {"checks": PROJECT_CHECKS_DIR, "flows": FLOWS_SUBDIR}[family]

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            project_dir = await load_project(app)
            folder = project_dir / subdir
            if case == "file":
                folder.write_text("not a folder", encoding="utf-8")
            elif case == "junction":
                make_junction(folder, tmp_path / "outside")
            elif case == "real":
                folder.mkdir()
            if family == "checks":
                app.action_show_screen("checks")
                await settle(pilot)
                await pilot.click("#n1_folder")
            else:
                chip = await mount_chip(app, pilot, family)
                chip.press()
            await settle(pilot)
            return folder, last_status(app)

    folder, status = asyncio.run(_drive())
    if case in ("file", "junction"):
        assert spy.calls == [], f"{case}: the seam must not be called"
        assert status.startswith("Refused to open "), status
        assert str(folder.resolve()) in status, "the refusal names the resolved folder"
    else:
        assert [path for path, _ in spy.calls] == [folder.resolve()], f"{case}: one open"
        assert folder.is_dir() and not folder.is_symlink()


def test_tc_b97_57_no_project_patch_common_home_opens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-57 (LLR-148.8, no-project arm): with no project the root is the
    tool root, so the real COMMON ``workarea/patches`` home opens (1 call)
    and so does the COMMON templates library outside ``workarea``.

    Mutation: root = ``base_dir / .s19tool / workarea`` (the templates arm
    reddens, H-C3); a guard that refuses everything (both arms redden).

    CI-green inc-3: each window's folder control is the folder entry of the
    top menu bar, clicked (R-NAV-N1.10, R-CHIP-001.3,
    R-CRC-TEMPLATE-001.17).
    """
    spy = SeamSpy(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            for screen in ("patch", "crc_designer"):
                app.action_show_screen(screen)
                await settle(pilot)
                await pilot.click("#n1_folder")
                await settle(pilot)
        return list(spy.calls)

    calls = asyncio.run(_drive())
    assert [path for path, _ in calls] == [
        _workarea(tmp_path) / WORKAREA_PATCHES,
        tmp_path / WORKAREA_DIRNAME / WORKAREA_TEMPLATES,
    ]


async def _press_no_project_patch_chip(base: Path, spy: SeamSpy):
    """Click the Patch Editor's folder entry with no project (CI-green
    inc-3: the entry of the top menu bar, R-NAV-N1.10, R-CHIP-001.3)."""
    app = S19TuiApp(base_dir=base)
    async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
        await settle(pilot)
        app.action_show_screen("patch")
        await settle(pilot)
        await pilot.click("#n1_folder")
        await settle(pilot)
        return list(spy.calls), last_status(app)


def test_tc_b97_57_reparse_point_above_the_root_is_not_the_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-57 (LLR-148.8 boundary, gate F1a): with no project, a junction
    ABOVE the tool root (here the base dir itself) is not the guard's — the
    walk stops at ``root.parent`` — so the COMMON patches home opens.

    Why: a workspace under a redirected folder must not lose every
    no-project chip. Mutation: ``stop_at=None`` (the walk reaches the
    junctioned base dir and refuses).

    CI-green inc-3: the open call carries the resolved path the check
    accepted, here under ``real_base`` (R-CHIP-001.22, whose threshold is
    this very link above the parent of the chip root).
    """
    real_base = tmp_path / "real_base"
    base = tmp_path / "linked_base"
    make_junction(base, real_base)
    spy = SeamSpy(monkeypatch)
    calls, status = asyncio.run(_press_no_project_patch_chip(base, spy))
    assert [path for path, _ in calls] == [(_workarea(base) / WORKAREA_PATCHES).resolve()], status


def test_tc_b97_57_reparse_point_at_the_root_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-57 (LLR-148.8 boundary, gate F1b): with no project, a tool root
    ``.s19tool`` that is itself a junction is refused — the walk checks the
    root and everything below it — with 0 seam calls.

    Mutation: ``stop_at=root`` (the walk stops before the root, and the
    containment check passes because both sides resolve through it).
    """
    base = tmp_path / "base"
    base.mkdir()
    make_junction(base / WORKAREA_DIRNAME, tmp_path / "real_tool")
    spy = SeamSpy(monkeypatch)
    calls, status = asyncio.run(_press_no_project_patch_chip(base, spy))
    assert calls == [], "a junctioned tool root must not be opened through"
    assert status.startswith("Refused to open "), status


# --------------------------------------------------------------------------- #
# TC-B97-65 — LLR-148.10, chips labelled with their folder
# --------------------------------------------------------------------------- #


def test_tc_b97_65_shipped_chips_labelled_with_folder_and_status_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-65 (LLR-148.10, Inc-1: the 4 shipped instances): with a loaded
    project the Patch, Checks, CRC Designer and Reports chips read
    ``📂 Open <folder>/`` from the family constants, and each press paints a
    status line ending with the opened folder's full path.

    Why: four identical ``📂 Open folder`` chips do not say where they go.
    RED on main: every label is ``📂 Open folder`` (P-46). Mutation:
    ``chip_label`` returning the shipped ``📂 Open folder``. (A label never
    recomputed by ``refresh_target`` survives here, because the
    construction-time label already equals the project folder; the
    no-project Checks arm below is the node that kills it.)

    CI-green inc-3: the Patch, Checks and CRC Designer controls are the
    folder entry of the top menu bar, labelled ``Open <folder>/`` with no
    glyph (R-NAV-N1.10, R-CHIP-001.1) and clicked (R-CHIP-001.3); the status
    line ends with the resolved path (R-CHIP-001.10, .19, .22). The Reports
    dialog keeps its ``📂 Open reports/`` chip (R-NAV-N1.13).
    """
    from tests.ci_green_inc3_probes import entry_painted_text

    spy = SeamSpy(monkeypatch)
    expected = {
        "patch": PROJECT_PATCHES_DIR,
        "checks": PROJECT_CHECKS_DIR,
        "templates": PROJECT_TEMPLATES_DIR,
        "reports": REPORTS_DIR_NAME,
    }

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        observed = {}
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            project_dir = await load_project(app)
            entry = app.query_one("#n1_folder")
            for family, screen in (("patch", "patch"), ("checks", "checks"), ("templates", "crc_designer")):
                app.action_show_screen(screen)
                await settle(pilot)
                want = f"Open {expected[family]}/"
                await _poll(pilot, lambda: entry.region.width > 0 and entry_painted_text(app) == want)
                label = entry_painted_text(app)
                await pilot.click("#n1_folder")
                await settle(pilot)
                observed[family] = (label, last_status(app))
            modal = ReportViewerScreen("proj1", [])
            app.push_screen(modal)
            await settle(pilot)
            chip = modal.query_one("#open_folder_reports", OpenFolderChip)
            label = chip_label(chip)
            chip.press()
            await settle(pilot)
            observed["reports"] = (label, last_status(app))
        return project_dir, observed

    project_dir, observed = asyncio.run(_drive())
    for family, folder in expected.items():
        label, status = observed[family]
        glyph = "📂 " if family == "reports" else ""
        assert label == f"{glyph}Open {folder}/", (family, label)
        assert status.endswith(str((project_dir / folder).resolve())), (family, status)
    assert len(spy.calls) == 4


def test_tc_b97_65_no_project_checks_chip_names_the_folder_it_opens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-65 (LLR-148.10, no-project arm, LED-.6): without a project the
    Checks chip opens the COMMON ``workarea/patches`` home, so it reads
    ``📂 Open patches/``; after a project load it reads ``📂 Open checks/``.

    Why: the label must name the folder the press opens (H-C1). RED on main:
    ``📂 Open folder``. Mutation: label from the family constant instead of
    the resolved target's leaf (``📂 Open checks/`` with no project).

    CI-green inc-3: the Checks control is the folder entry of the top menu
    bar, labelled without the glyph (R-NAV-N1.10, R-CHIP-001.1) and clicked
    (R-CHIP-001.3); the open call carries the resolved path (R-CHIP-001.22).
    """
    from tests.ci_green_inc3_probes import entry_painted_text

    spy = SeamSpy(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            app.action_show_screen("checks")
            await settle(pilot)
            no_project_label = entry_painted_text(app)
            await pilot.click("#n1_folder")
            await settle(pilot)
            await load_project(app)
            await settle(pilot)
            return no_project_label, entry_painted_text(app), list(spy.calls)

    no_project_label, project_label, calls = asyncio.run(_drive())
    assert no_project_label == f"Open {WORKAREA_PATCHES}/"
    assert [path for path, _ in calls] == [(_workarea(tmp_path) / WORKAREA_PATCHES).resolve()]
    assert project_label == f"Open {PROJECT_CHECKS_DIR}/", "label recomputed on refresh"


def test_tc_b97_65_no_project_session_chip_disabled_with_exact_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-65 (LLR-148.10, no-project arm, LED-.6; LLR-148.3 as amended by
    LED-…97.24): the ``session`` chip reads ``📂 Open session``, is disabled
    with no project and writes no status line at mount; after a project is
    loaded and dropped, the status reads ``📂 Open session: no active project
    — load a project first.``; the ``flows`` chip reads ``📂 Open flows/``.

    RED on main: ``"session" not in CHIP_FAMILIES``. RED on the pre-fold
    Inc-5 tree: the reason is written at mount. Mutation: ``📂 Open
    session/`` (the folder-suffix rule applied to ``session``).

    CI-green inc-3: a chip with no target is dimmed, not disabled
    (R-CHIP-001.4), and its press opens nothing (R-CHIP-001.16); the
    close-project status is R-CHIP-001.5 (amended).
    """
    assert "session" in fos.CHIP_FAMILIES
    spy = SeamSpy(monkeypatch)
    statuses = record_statuses(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            flows = await mount_chip(app, pilot, "flows")
            flows_label = chip_label(flows)
            seen = len(statuses)
            session = await mount_chip(app, pilot, "session")
            at_mount = list(statuses[seen:])
            state = (chip_label(session), not session.disabled and session.has_class("-dimmed"))
            session.press()
            await settle(pilot)
            await load_project(app)
            await settle(pilot)
            seen = len(statuses)
            unload_project(app)
            await settle(pilot)
            after = list(statuses[seen:])
            return flows_label, state, at_mount, after, not session.disabled and session.has_class("-dimmed")

    flows_label, (label, dimmed), at_mount, after, dimmed_again = asyncio.run(_drive())
    assert flows_label == f"📂 Open {FLOWS_SUBDIR}/"
    assert label == "📂 Open session"
    assert dimmed and dimmed_again
    assert [line for line in at_mount if NO_PROJECT_TAIL in line] == [], at_mount
    assert "📂 Open session: no active project — load a project first." in after, after
    assert spy.calls == []


# --------------------------------------------------------------------------- #
# Inc-3 — the Check Editor arms of LLR-148.5, 148.6, 148.7, 148.9
# --------------------------------------------------------------------------- #

CHECK_TABS = ("check_tab_fields", "check_tab_json", "check_tab_addendum")


async def _menu_entries_then_two_clicks(app, pilot, screen_key: str, spy) -> tuple:
    """CI-green inc-3: with ``screen_key`` active, read what replaced the two
    header chips and click the folder entry twice.

    Returns ``(chips, folder_label, help_label, calls)``: the folder and help
    chips mounted inside the window (R-NAV-N1.14 wants ``(0, 0)``), the
    painted label of ``#n1_folder`` (R-NAV-N1.10, R-CHIP-001.1/.2), the
    painted label of ``#n1_help`` (R-WHELP.2) and the seam calls after two
    clicks on ``#n1_folder`` (R-CHIP-001.3, .15: one call per click). The
    folder entry takes no focus (R-U1.8.1), so the old ``enter`` press of
    the header chip is a second click.
    """
    from s19_app.tui.window_help import WindowHelpChip
    from tests.b97_probes import painted_rows

    screen = app.query_one(f"#screen_{screen_key}")
    chips = (len(screen.query(OpenFolderChip)), len(screen.query(WindowHelpChip)))
    entry = app.query_one("#n1_folder")
    help_entry = app.query_one("#n1_help")
    await _poll(pilot, lambda: entry.region.width > 0 and not entry.has_class("-dimmed"))
    folder_rows = painted_rows(app, entry) if entry.region.width else []
    help_rows = painted_rows(app, help_entry) if help_entry.region.width else []
    folder_label = folder_rows[0].strip() if folder_rows else ""
    help_label = help_rows[0].strip() if help_rows else ""
    for count in (1, 2):
        await pilot.click("#n1_folder")
        await _poll(pilot, lambda: len(spy.calls) == count)
    return chips, folder_label, help_label, list(spy.calls)


def test_tc_b97_31_check_editor_header_carries_both_chips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-31 (LLR-148.5, Check arm): with a project, a click on the Check
    Editor's folder control makes exactly one seam call with
    ``resolve_chip_target``'s target, twice.

    CI-green inc-3: the header chips moved to the top menu bar. The Check
    Editor holds 0 folder chips and 0 help chips (R-NAV-N1.14); the menu bar
    paints the folder entry ``Open checks/`` (R-NAV-N1.10, R-CHIP-001.1) and
    the help entry ``? Help`` (R-WHELP.2); two clicks on the folder entry make
    two seam calls with the resolved target (R-CHIP-001.3, .15, .22).

    RED on main (P-20): the header is a bare ``Label`` — 0 chips.
    """
    spy = SeamSpy(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            project_dir = await load_project(app)
            (project_dir / PROJECT_CHECKS_DIR).mkdir()
            app.action_show_screen("check_editor")
            await settle(pilot)
            seen = await _menu_entries_then_two_clicks(app, pilot, "check_editor", spy)
            target = fos.resolve_chip_target(
                project_dir, family="checks", workarea=app.workarea, base_dir=tmp_path
            )
            return seen, target

    (chips, folder_label, help_label, calls), target = asyncio.run(_drive())
    assert chips == (0, 0), f"no folder chip and no help chip inside the window: {chips}"
    assert folder_label == f"Open {PROJECT_CHECKS_DIR}/", folder_label
    assert help_label == "? Help", help_label
    assert [path for path, _ in calls] == [target.resolve(), target.resolve()]


def window_keys_text(app, key: str) -> str:
    """The help modal's generated keys block (Inc-8, D27), imported at call
    time so the module still collects on a tree without it."""
    from s19_app.tui.window_help import window_keys_text as generated

    return generated(app, key)


def _check_help_lines(keys_text: str = "") -> dict:
    """The ``label — effect`` lines of the check_editor help: its steps, then
    (since Inc-8, D27) the generated keys block ``keys_text``."""
    from s19_app.tui.window_help import section_body_text

    lines = {}
    for raw in (section_body_text("check_editor") + "\n" + keys_text).split("\n"):
        text = raw.strip()
        text = text.split(". ", 1)[1] if text[:1].isdigit() and ". " in text else text
        if " — " in text:
            label, effect = text.split(" — ", 1)
            lines[label.strip()] = effect.strip()
    return lines


def _strip_glyph(label: str) -> str:
    """A button label without its leading glyph prefix (``📂 Open checks/``)."""
    text = label.strip()
    while text and not (text[0].isalnum() or text[0] in "?."):
        text = text[1:].lstrip()
    return text


def test_tc_b97_32_check_editor_help_names_every_label(tmp_path: Path) -> None:
    """TC-B97-32 (LLR-148.6, Check arm): the ``check_editor`` help body holds one
    ``label — effect`` line, effect non-empty, for every button, tab chip, input
    and select label the screen renders over its three tab states, every key it
    binds (``space``, ``enter``, ``?``) and every glyph of ``CHECK_GLYPHS``; the
    control subset counts >= 12.

    RED on main (P-21): no ``check_editor`` section (0 of 6 buttons named).
    Mutation: a body listing labels without `` — effect``; coverage read from
    the Fields tab only.
    """
    from textual.widgets import Button, Input as _Input, Label as _Label, Select as _Select

    from s19_app.tui import screens_directionb as sdb
    from s19_app.tui.window_help import WINDOW_HELP_SECTIONS

    assert "check_editor" in WINDOW_HELP_SECTIONS, "a check_editor help section exists"

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            app.action_show_screen("check_editor")
            await settle(pilot)
            screen = app.query_one("#screen_check_editor")
            controls, keys = set(), set()
            for tab in CHECK_TABS:
                app.query_one(f"#{tab}").press()
                await settle(pilot)
                for widget in screen.query("*"):
                    if not widget.display or widget.region.width == 0:
                        continue
                    if isinstance(widget, Button):
                        controls.add(_strip_glyph(str(widget.label)))
                    elif isinstance(widget, (_Input, _Select)):
                        row = [
                            str(lab.render()).strip()
                            for lab in screen.query(_Label)
                            if lab.display and lab.region.y == widget.region.y and lab.region.right <= widget.region.x
                        ]
                        controls.add(row[-1] if row else getattr(widget, "placeholder", ""))
                    for binding in getattr(type(widget), "BINDINGS", []):
                        key = binding.key if hasattr(binding, "key") else binding[0]
                        keys.add({"question_mark": "?"}.get(key, key))
            return controls, keys, window_keys_text(app, "check_editor")

    controls, keys, keys_text = asyncio.run(_drive())
    keys &= {"space", "enter", "?"}
    keys.add("enter")
    glyphs = set(sdb.CHECK_GLYPHS)
    lines = _check_help_lines(keys_text)
    assert len(controls) >= 12, sorted(controls)
    missing = sorted((controls | keys | glyphs) - set(lines))
    assert missing == [], f"labels with no `label — effect` line: {missing}"
    assert all(lines[label] for label in controls | keys | glyphs)


def test_tc_b97_33_check_glyphs_closed_and_in_the_legend(tmp_path: Path) -> None:
    """TC-B97-33 (LLR-148.7, Check arm): the glyphs painted in the ledger's mark
    column and at the head of each REPORT FIELDS line belong to
    ``CHECK_GLYPHS`` (>= 2 painted), every vocabulary glyph is named in the
    one-row ``#check_legend``, and no painted text says ``issues``.

    RED on main: no ``CHECK_GLYPHS``. Mutation: a renderer painting a glyph
    outside the vocabulary.
    """
    from s19_app.tui import screens_directionb as sdb
    from tests.b97_fixtures import DEMO_A2L, open_check_editor
    from tests.b97_probes import painted_rows

    vocabulary = getattr(sdb, "CHECK_GLYPHS", None)
    assert vocabulary, "the Check Editor's closed glyph vocabulary exists"

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            panel = await open_check_editor(app, pilot, a2l=DEMO_A2L)
            table = panel.query_one("#check_param_table")
            for row in (0, 2):
                table.move_cursor(row=row)
                await settle(pilot)
                panel.query_one("#check_param_include_button").press()
                await settle(pilot)
            panel.query_one("#check_mem_address_input").value = "0x100"
            panel.query_one("#check_mem_size_input").value = "1"
            panel.query_one("#check_mem_add_button").press()
            await settle(pilot)
            cols = table.ordered_columns
            x0 = table.cell_padding
            marks = [row[x0:x0 + cols[0].width] for row in painted_rows(app, table)[1:]]
            fields = [row[:1] for row in painted_rows(app, panel.query_one("#check_fields_lines"))[1:] if row.strip()]
            legend = panel.query_one("#check_legend")
            legend_rows = [r for r in painted_rows(app, legend) if r.strip()]
            panel_text = "\n".join(painted_rows(app, panel))
            return marks, fields, legend_rows, legend.region.height, panel_text

    marks, fields, legend_rows, legend_h, panel_text = asyncio.run(_drive())
    painted = {c for text in marks + fields for c in text if not c.isalnum() and not c.isspace()}
    assert painted <= set(vocabulary), painted - set(vocabulary)
    assert len(painted) >= 2, painted
    assert legend_h <= 2 and 1 <= len(legend_rows) <= 2
    assert all(glyph in "".join(legend_rows) for glyph in vocabulary), legend_rows
    assert "issues" not in panel_text


#: Glyphs seen painted ONE cell wide in a real Windows Terminal capture (the
#: headless compositor counts every one of them as 1 cell, so only a real
#: terminal can tell). Source: ``.dev-flow/2026-10-19-batch-97/evidence/inc-3/
#: png/impl.check-editor.png`` (Inc-3 gate fold, 2026-10-21), read at the
#: Fields lines — ``◆ 0x…`` and ``▪ 0x…`` start their addresses in the same
#: column — and the legend row; the SHA-256 is in the Inc-3 packet §4. ``☑`` is
#: deliberately absent: the first Inc-3 capture painted it two cells wide,
#: glued to the address (LED-2026-10-19-batch-97.12).
#: Inc-5 extension (design D7, PDR delta 2026-10-21 (b)): the Flow Builder
#: glyphs seen ONE cell wide in the real Windows Terminal ruler capture
#: ``evidence/pc-before-inc5-2026-10-21/png/glyph-ruler-wt*.png`` (SHA-256 in
#: its ``png/SHA256SUMS.txt``), re-confirmed on Inc-5's own captures
#: ``evidence/inc-5/png/impl.flow-builder*.png``. ``✖`` ``⚠`` ``✔`` ``☑``
#: ``⏸`` painted two cells in that capture and are absent on purpose.
WT_NARROW_GLYPHS = (
    "✓", "◆", "▪",
    "◉", "▣", "⊕", "▼", "⏚", "»", "≡", "─", "▶", "●", "◈", "○", "□", "✗",
    # batch-97 Inc-6 (D7): the Execution cable vocabulary's three newcomers,
    # one cell in the WT ruler (`glyph-ruler-readings.txt`) and re-confirmed
    # on `evidence/inc-6/png/impl.flow-execution*.png`.
    "▓", "░", "◇",
)


def test_tc_b97_33_check_glyphs_are_narrow_in_windows_terminal() -> None:
    """TC-B97-33 (LLR-148.7 / LLR-145.6, WT width arm): every Check Editor
    glyph is one the real-terminal capture showed one cell wide, so no mark
    glues itself to the address after it.

    Why: the headless tests cannot see a double-width glyph; the operator saw
    ``☑0x00013A00`` in Windows Terminal. RED on the pre-fold tree (``☑`` in
    the vocabulary); mutation: the vocabulary back to ``☑``.
    """
    from s19_app.tui import screens_directionb as sdb

    assert set(sdb.CHECK_GLYPHS) <= set(WT_NARROW_GLYPHS), sorted(set(sdb.CHECK_GLYPHS) - set(WT_NARROW_GLYPHS))
    assert sdb.CHECK_GLYPHS.get("◆") == "parameter field"


@pytest.mark.parametrize("arm", ["no_a2l", "nothing_included", "write_dir", "write_readonly"])
def test_tc_b97_58_check_editor_region_states(tmp_path: Path, arm: str) -> None:
    """TC-B97-58 (LLR-148.9, Check arms): the parameter ledger with no A2L, the
    REPORT FIELDS card with nothing included, and a Write refused at the
    staging path (a directory, then a read-only file, P-51) each paint exactly
    one English line in their region, and no traceback.

    RED on main: no ledger empty line; a refused Write paints nothing in the
    card (the refusal only reaches the app status line).
    """
    import os

    from tests.b97_fixtures import DEMO_A2L, ES_MARKER_RE, open_check_editor, staging_block
    from tests.b97_probes import painted_rows

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            panel = await open_check_editor(app, pilot, a2l=None if arm == "no_a2l" else DEMO_A2L)
            if arm == "no_a2l":
                holder = panel.query("#check_full_name_line")
                rows = painted_rows(app, holder.first()) if holder else []
                return [r.strip() for r in rows if r.strip()]
            if arm == "nothing_included":
                holder = panel.query("#check_fields_lines")
                rows = painted_rows(app, holder.first()) if holder else []
                return [r.strip() for r in rows[1:] if r.strip()]
            # batch-99 Inc-3a re-pin: the blocker plants at the private
            # staging home AFTER the A2L load (the load itself rides the
            # same placement and must not be blocked — HLR-155).
            blocker = staging_block(
                tmp_path,
                "spec.chk.json",
                "dir" if arm == "write_dir" else "readonly",
            )
            try:
                panel.query_one("#check_write_button").press()
                await settle(pilot, 6)
                status = panel.query_one("#check_status")
                return [r.strip() for r in painted_rows(app, status) if r.strip()]
            finally:
                if blocker.is_file():
                    os.chmod(blocker, 0o666)

    lines = asyncio.run(_drive())
    assert len(lines) == 1, (arm, lines)
    assert not ES_MARKER_RE.search(lines[0]), lines[0]
    assert "Traceback" not in lines[0]
    if arm.startswith("write_"):
        assert "refused" in lines[0].lower() and "MF-WRITE-CONTAINMENT" in lines[0], lines[0]


# --------------------------------------------------------------------------- #
# Inc-4 — the Patch Editor arms of LLR-148.6, 148.7, 148.9
# --------------------------------------------------------------------------- #

# batch-102 Inc 5 (E3 ruling 8): the Patch A2L tab joins the census; the
# guarded presses keep this green on the pre-integration tree and exercise the
# tab (and its controls' help lines) once it ships.
# Inc 8 R-TUI-063.3: ("patch_tab_inspector", "patch_tab_json", "patch_tab_checks", "patch_tab_a2l")
# -> the chips Patch script, Inspector, JSON, Checks (the A2L chip leaves; TC-B97-32 stays as is).
PATCH_TABS = ("patch_tab_script", "patch_tab_inspector", "patch_tab_json", "patch_tab_checks")


def _help_lines(key: str, keys_text: str = "") -> dict:
    """The ``label — effect`` lines of a help modal: the section's steps, then
    (since Inc-8, D27) its generated keys block ``keys_text``."""
    from s19_app.tui.window_help import section_body_text

    lines = {}
    for raw in (section_body_text(key) + "\n" + keys_text).split("\n"):
        text = raw.strip()
        text = text.split(". ", 1)[1] if text[:1].isdigit() and ". " in text else text
        if " — " in text:
            label, effect = text.split(" — ", 1)
            lines[label.strip()] = effect.strip()
    return lines


#: Canon names of the compact picker's glyph-only page buttons, keyed on the
#: raw label text. Used ONLY when the stripped label is empty (REQUIREMENTS.md
#: CTX "filter row" ~:4943-4945: "the compact filter row paints Prev, Next and
#: Include parameter `<`, `>` and `▽ Pick`"). Any other glyph-only button
#: still yields `''` (stays RED).
_COMPACT_GLYPH_NAMES = {"<": "Prev", ">": "Next"}

#: Variant F (R-PF2-005, R-PF2-007, R-PF3-005): canonical window_help.py names
#: for compact drawer/narrow button abbreviations, keyed strictly by
#: (widget.id, compact_label) so any undocumented widget or label stays RED.
_COMPACT_BUTTON_CANON = {
    ("patch_tab_script", "Script"): "Patch script",
    ("patch_tab_inspector", "Insp"): "Inspector",
    ("patch_tab_checks", "Chk"): "Checks",
    ("patch_paste_parse_button", "Parse"): "Parse pasted",
    ("patch_whole_bytes_button", "Bytes"): "Whole Bytes",
    ("patch_whole_bytes_button", "Sheet"): "Back to Sheet",
    ("patch_funnel_button", "${VAR}"): "Funnel",
    ("patch_funnel_button", "Sheet"): "Back to Sheet",
}


#: Widget ids whose derived label is empty because the widget is labelled by
#: its row kind (the ``new =`` / ``field =`` / ``text =`` ``label — effect``
#: help lines in ``s19_app/tui/window_help.py``), not by a row-adjacent
#: ``Label``: the staging-sheet formula input (REQUIREMENTS.md CTX
#: "staging sheet" :4946 — "the formula bar on its last line" — and CTX
#: "formula bar" :5092-5093: "label: number and enum `new =`, bit mask
#: `field =`, text `text =`"). With no A2L loaded the staging sheet has no
#: rows (CTX "row fill" :5007 exists only for a selected row), so the input
#: paints no label. The harvest skips a widget ONLY when its id is in this
#: set AND its derived label is `''`; every other empty label is still
#: collected (RED).
_ROW_LABELLED_INPUTS = frozenset({"patch_sheet_input"})


def _control_label(screen, widget) -> str:
    """D20 normalisation: a button up to its first ``:``; an input or select by
    the ``Label`` on its own row to its left (``:`` stripped), else its
    placeholder."""
    from textual.widgets import Button, Label as _Label

    if isinstance(widget, Button):
        raw_btn = _re.sub(r"\s*\(\d+\)$", "", str(widget.label).strip())
        canon = _COMPACT_BUTTON_CANON.get((widget.id, raw_btn))
        if canon is not None:
            return canon
        label = _re.sub(
            r"\s*\(\d+\)$", "", _strip_glyph(str(widget.label)).split(":", 1)[0].strip()
        )
        if not label:
            label = _COMPACT_GLYPH_NAMES.get(str(widget.label), "")
        return label
    row = [
        str(lab.render()).strip()
        for lab in screen.query(_Label)
        if lab.display and lab.region.width and lab.region.y == widget.region.y
        and lab.region.right <= widget.region.x
    ]
    return (row[-1] if row else getattr(widget, "placeholder", "")).rstrip(":").strip()


def test_tc_b97_32_patch_help_names_every_label(tmp_path: Path) -> None:
    """TC-B97-32 (LLR-148.6, Patch arm, D20): the ``patch`` help body holds one
    ``label — effect`` line, effect non-empty, for every button, tab chip,
    input and select label the screen renders over its driven states
    (Inspector, JSON and Checks tabs; the save-back prompt and the
    before/after report offered), every key it binds and every glyph of
    ``PATCH_GLYPHS``. The floor is derived over ``PE_IDS_9C7BEAF`` by the type
    tuple Button · Input · Select and equals 26; the count of covered control
    WIDGETS is at least that floor; the one ``Edit JSON`` line names both tabs.
    The formula input's ``new =`` / ``field =`` / ``text =`` row labels paint
    only with a loaded A2L (a sheet row selected) and are verified there by
    ``test_r_pe_def_37_n_the_bar_shows_the_row_name_and_its_kind_label``
    (tests/test_b103_inc8_s2_sheet_formula.py).

    RED on main (P-21): 6 of 19 labels named. Mutation: a body line without
    `` — effect``; coverage from one tab only; the ``TextArea`` put back in
    the tuple (derived 27 ≠ 26).
    """
    from textual.widgets import Button, Input as _Input, Select as _Select

    from s19_app.tui import screens_directionb as sdb
    from tests.b97_fixtures import PE_IDS_9C7BEAF, calib_hotfix, load_change_file, open_patch_editor

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            panel = await open_patch_editor(app, pilot)
            screen = app.query_one("#screen_patch")
            derived = {
                i for i in PE_IDS_9C7BEAF
                if isinstance(app.query_one(f"#{i}"), (Button, _Input, _Select))
            }
            await load_change_file(app, pilot, panel, calib_hotfix(tmp_path))
            seen = {}

            def harvest():
                for widget in screen.query("*"):
                    if not isinstance(widget, (Button, _Input, _Select)):
                        continue
                    if not widget.display or widget.region.width == 0:
                        continue
                    if any(not a.display for a in widget.ancestors if hasattr(a, "display")):
                        continue
                    label = _control_label(screen, widget)
                    if widget.id in _ROW_LABELLED_INPUTS and label == "":
                        continue
                    seen[widget] = label

            for tab in PATCH_TABS:
                if panel.query(f"#{tab}"):
                    panel.query_one(f"#{tab}").press()
                    await settle(pilot, 3)
                harvest()
            if panel.query("#patch_tab_json"):
                panel.query_one("#patch_tab_json").press()
                await settle(pilot, 2)
            panel.query_one("#patch_doc_apply_button").press()
            await settle(pilot, 6)
            harvest()
            panel.query_one("#patch_saveback_confirm_button").press()
            await settle(pilot, 8)
            harvest()
            in_panel = {w: label for w, label in seen.items() if panel in w.ancestors}
            return derived, in_panel, set(seen.values()), window_keys_text(app, "patch")

    derived, in_panel, labels, keys_text = asyncio.run(_drive())
    from s19_app.tui import screens_directionb as sdb

    lines = _help_lines("patch", keys_text)
    # Inc-8 (D27): ^z / ^y are lines of the generated keys block, keyed by the
    # key bar's display (`^z`), no longer the hand-typed `ctrl+z`.
    keys = {"^z", "^y", "space", "enter", "?"}
    glyphs = set(getattr(sdb, "PATCH_GLYPHS", {}) or {"(no PATCH_GLYPHS)"})
    assert len(derived) == 26, sorted(derived)
    missing = sorted((labels | keys | glyphs) - set(lines))
    assert missing == [], f"labels with no `label — effect` line: {missing}"
    assert all(lines[label] for label in labels | keys | glyphs)
    covered = [w for w, label in in_panel.items() if label in lines]
    assert len(covered) >= len(derived), (len(covered), len(derived))
    assert "Inspector" in lines["Edit JSON"] and "JSON tab" in lines["Edit JSON"], lines["Edit JSON"]


def test_tc_b97_33_patch_glyphs_closed_and_in_the_legend(tmp_path: Path) -> None:
    """TC-B97-33 (LLR-148.7, Patch arm): the glyphs painted at the head of each
    ledger Kind cell and as tokens in the before→after strip belong to
    ``PATCH_GLYPHS`` (>= 2 painted: ``·`` and the unmapped ``--`` of an entry
    outside the image), every vocabulary glyph is named in the one-row
    ``#patch_legend``, and no painted text says ``issues``.

    RED on main: no ``PATCH_GLYPHS``. Mutation: the strip painting ``??`` for an
    unmapped byte (M27).
    """
    from s19_app.tui import screens_directionb as sdb
    from tests.b97_fixtures import (
        CALIB_ENTRIES,
        _bytes_entry,
        load_change_file,
        open_patch_editor,
        write_changeset,
    )
    from tests.b97_probes import painted_rows

    vocabulary = getattr(sdb, "PATCH_GLYPHS", None)
    assert vocabulary, "the Patch Editor's closed glyph vocabulary exists"
    entries = [_bytes_entry(a, r) for a, r in CALIB_ENTRIES] + [_bytes_entry(0x7FFF0, (1, 2))]
    path = write_changeset(tmp_path / "with_outside.json", entries)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            panel = await open_patch_editor(app, pilot)
            await load_change_file(app, pilot, panel, path)
            table = panel.query_one("#patch_doc_entries_table")
            x0 = table.cell_padding
            kinds = [row[x0:x0 + 1] for row in painted_rows(app, table)[1:] if row.strip()]
            table.move_cursor(row=6)
            await settle(pilot, 3)
            # Inc 8 R-PE-DEF.1.1: the 9-row landing pane paints 5 ledger rows; the cursor's move
            # scrolls row 6 in, so its Kind cell is read too.
            kinds += [row[x0:x0 + 1] for row in painted_rows(app, table)[1:] if row.strip()]
            # Inc 8 R-TUI-063.3 / R-TUI-063.4: the strip is on the Inspector tab (F-P1), not beside
            # the ledger; it still follows the ledger's highlighted row.
            if panel.query("#patch_tab_inspector"):
                panel.query_one("#patch_tab_inspector").press()
                await settle(pilot, 3)
            card = panel.query_one("#patch_before_after_card")
            strip = [row[10:] for row in painted_rows(app, card) if row[3:6] in ("was", "now")]
            tokens = {tok for row in strip for tok in row.split()}
            legend = panel.query_one("#patch_legend")
            legend_rows = [r for r in painted_rows(app, legend) if r.strip()]
            texts = []
            for tab in PATCH_TABS:
                if panel.query(f"#{tab}"):
                    panel.query_one(f"#{tab}").press()
                    await settle(pilot, 3)
                    texts.append("\n".join(painted_rows(app, panel)))
            return kinds, tokens, legend_rows, legend.region.height, "\n".join(texts)

    kinds, tokens, legend_rows, legend_h, panel_text = asyncio.run(_drive())
    hexes = {t for t in tokens if len(t) == 2 and all(c in "0123456789ABCDEF" for c in t)}
    painted = {k for k in kinds if k.strip()} | (tokens - hexes)
    assert painted <= set(vocabulary), painted - set(vocabulary)
    assert {"·", "--"} <= painted, painted
    assert legend_h <= 2 and 1 <= len(legend_rows) <= 2
    assert all(glyph in "".join(legend_rows) for glyph in vocabulary), legend_rows
    assert "issues" not in panel_text


@pytest.mark.parametrize(
    "arm", ["ledger_empty", "ledger_refused", "strip_no_image", "strip_no_entries", "json_no_document", "checks_no_run"]
)
def test_tc_b97_58_patch_editor_region_states(tmp_path: Path, arm: str) -> None:
    """TC-B97-58 (LLR-148.9, Patch arms): the ledger with no document and after
    a refused load (its finding), the before→after strip with no image and
    with no entry, the JSON view before any document and the Checks tab before
    a run each paint exactly one English line in their region, and no
    traceback.

    RED on main: the empty ledger line wraps (3 rows at 118 columns); a
    refused load paints nothing in the ledger; no JSON view exists.
    """
    from tests.b97_fixtures import ES_MARKER_RE, legacy_v1, load_change_file, open_patch_editor
    from tests.b97_probes import painted_rows

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            # With an image, its install pushes the (empty) draft document to the
            # JSON view, so the no-document arm runs before any image.
            panel = await open_patch_editor(
                app, pilot, image=arm not in ("strip_no_image", "json_no_document")
            )
            if arm == "ledger_refused":
                await load_change_file(app, pilot, panel, legacy_v1(tmp_path))
            if arm == "strip_no_image":
                panel.query_one("#patch_entry_address_input").value = "0xEB10"
                panel.query_one("#patch_entry_bytes_input").value = "01 02"
                panel.query_one("#patch_entry_add_button").press()
                await settle(pilot, 4)
            region = {
                "ledger_empty": "#patch_doc_empty_state",
                "ledger_refused": "#patch_doc_empty_state",
                "strip_no_image": "#patch_before_after_card",
                "strip_no_entries": "#patch_before_after_card",
                "json_no_document": "#patch_json_view",
                "checks_no_run": "#patch_checks_status",
            }[arm]
            # Inc 8 R-TUI-063.3 / R-TUI-063.4: the strip is on the Inspector tab (F-P1), and the
            # Patch Editor opens on the Patch script tab (was: the Inspector tab, so no chip press).
            tab = {
                "json_no_document": "patch_tab_json",
                "checks_no_run": "patch_tab_checks",
                "strip_no_image": "patch_tab_inspector",
                "strip_no_entries": "patch_tab_inspector",
            }.get(arm)
            if tab and panel.query(f"#{tab}"):
                panel.query_one(f"#{tab}").press()
                await settle(pilot, 3)
            holder = panel.query(region)
            if not holder:
                return []
            rows = painted_rows(app, holder.first())
            if region == "#patch_before_after_card":
                rows = rows[1:]  # the border-top row carries the title
            return [r.strip() for r in rows if r.strip()]

    lines = asyncio.run(_drive())
    assert len(lines) == 1, (arm, lines)
    assert not ES_MARKER_RE.search(lines[0]), lines[0]
    assert "Traceback" not in lines[0]
    if arm == "ledger_refused":
        assert lines[0].startswith("Refused: [CHG-V1-FORMAT]") or "Refused:" in lines[0], lines[0]
    # Inc-4 gate (code-reviewer L1): the two fixed lines are compared whole, as
    # literals, so a rewritten constant fails here directly (M34).
    if arm == "ledger_empty":
        assert lines[0] == "No entries yet: Add one, paste a change-set or Load a file.", lines[0]
    if arm == "json_no_document":
        assert lines[0] == "No document yet: Load, paste or Add.", lines[0]



# --------------------------------------------------------------------------- #
# Inc-5 — the Flow Builder arms of LLR-148.5, 148.6, 148.7, 148.9
# --------------------------------------------------------------------------- #

import re as _re  # noqa: E402
import string as _string  # noqa: E402

FLOW_KINDS = ("source", "patch", "check", "crc", "write_out", "a2b", "external_step")


async def _poll(pilot, predicate, attempts: int = 60) -> bool:
    for _ in range(attempts):
        await pilot.pause()
        if predicate():
            return True
    return False


def test_tc_b97_31_flow_builder_header_carries_both_chips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-31 (LLR-148.5, Builder arm): with a project, a click on the Flow
    Builder's folder control (family ``flows``) makes exactly one seam call
    with ``resolve_chip_target``'s target, twice.

    CI-green inc-3: the header chips moved to the top menu bar. The Flow
    Builder holds 0 folder chips and 0 help chips (R-NAV-N1.14); the menu bar
    paints the folder entry ``Open flows/`` (R-NAV-N1.10, R-CHIP-001.1) and
    the help entry ``? Help`` (R-WHELP.2); two clicks on the folder entry make
    two seam calls with the resolved target (R-CHIP-001.3, .15, .22).

    RED on HEAD: the header carries the help chip only (0 folder chips).
    """
    from tests.b97_fixtures import flow_project

    spy = SeamSpy(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            app.action_show_screen("flow")
            await _poll(pilot, lambda: app.query_one("#flow_panel").region.height > 0)
            seen = await _menu_entries_then_two_clicks(app, pilot, "flow", spy)
            target = fos.resolve_chip_target(
                project_dir, family="flows", workarea=app.workarea, base_dir=tmp_path
            )
            return seen, target

    (chips, folder_label, help_label, calls), target = asyncio.run(_drive())
    assert chips == (0, 0), f"no folder chip and no help chip inside the window: {chips}"
    assert folder_label == f"Open {FLOWS_SUBDIR}/", folder_label
    assert help_label == "? Help", help_label
    assert [path for path, _ in calls] == [target.resolve(), target.resolve()]


def _flow_label(screen, widget) -> str:
    """A button label without its glyph prefix or its trailing count; an input
    or select by the ``Label`` on its own row to its left, else its
    placeholder."""
    from textual.widgets import Button, Label as _Label

    if isinstance(widget, Button):
        return _re.sub(r"\s*\(\d+\)$", "", _strip_glyph(str(widget.label)))
    row = [
        str(lab.render()).strip()
        for lab in screen.query(_Label)
        if lab.display and lab.region.width and lab.region.y == widget.region.y
        and lab.region.right <= widget.region.x
    ]
    return (row[-1] if row else getattr(widget, "placeholder", "")).rstrip(":").strip()


def test_tc_b97_32_flow_help_names_every_label(tmp_path: Path) -> None:
    """TC-B97-32 (LLR-148.6, Builder arm): the ``flow`` help body holds one
    ``label — effect`` line, effect non-empty, for every button, chip, input
    and select label the screen renders over the driven states (each of the 7
    kinds, both EXT-STEP modes, the funnel editor open), every key it binds
    (``space``, ``enter``, ``?``) and every glyph of ``FLOW_KIND_GLYPHS``,
    ``FLOW_CABLE_GLYPHS`` and the result's status glyphs; the control subset
    counts >= 21 (13 + the 8 add inputs of LLR-146.3). batch-102 Inc 7 adds
    the Browse chip's ``Browse`` label to the required set (E4): the flow
    help body must name it with a ``Browse — effect`` line.

    RED on HEAD (P-21): 2 of 13 labels named. Mutation: a body line without
    `` — effect``; coverage read from one kind only. RED on the pre-Inc-7
    tree: the help names no Browse line.
    """
    from textual.widgets import Button, Input as _Input, Select as _Select

    from s19_app.tui import flow_screens as fs
    from tests.b97_fixtures import flow_project

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            await flow_project(app)
            app.action_show_screen("flow")
            panel = app.query_one("#flow_panel")
            await _poll(pilot, lambda: panel.region.height > 0)
            screen = app.query_one("#screen_flow")
            controls, keys = set(), set()

            def harvest():
                for widget in screen.query("*"):
                    if not widget.display or widget.region.width == 0:
                        continue
                    if any(not a.display for a in widget.ancestors if hasattr(a, "display")):
                        continue
                    if isinstance(widget, (Button, _Input, _Select)):
                        controls.add(_flow_label(screen, widget))
                    for binding in getattr(type(widget), "BINDINGS", []):
                        key = binding.key if hasattr(binding, "key") else binding[0]
                        keys.add({"question_mark": "?"}.get(key, key))

            panel.query_one("#flow_funnel_toggle").press()
            await _poll(pilot, lambda: panel.query_one("#flow_funnel_editor").display)
            for kind in FLOW_KINDS:
                if panel.query(f"#flow_palette_{kind}"):
                    panel.query_one(f"#flow_palette_{kind}").press()
                    await _poll(pilot, lambda: panel.query_one(f"#flow_palette_{kind}").has_class("chip-selected"))
                    await settle(pilot, 2)
                harvest()
            mode = panel.query_one("#flow_ext_mode", _Select)
            mode.value = "manual"
            await _poll(pilot, lambda: str(mode.value) == "manual")
            await settle(pilot, 2)
            harvest()
            return controls, keys

    controls, keys = asyncio.run(_drive())
    keys &= {"space", "enter", "?"}
    keys.add("enter")
    # batch-102 Inc 7 (E4): the Browse chip beside the ref field must be named
    # by the flow help body — the harvest only sees controls that ship, so the
    # expected label is added explicitly: RED on the pre-Inc-7 tree (no
    # ``Browse — effect`` line), green once both the chip and the help line
    # ship (the Inc-4 census idiom).
    controls.add("Browse")
    glyphs = set(getattr(fs, "FLOW_KIND_GLYPHS", {}) or {"(no FLOW_KIND_GLYPHS)"})
    glyphs |= set(getattr(fs, "FLOW_CABLE_GLYPHS", {}))
    glyphs |= set(fs._BLOCK_STATUS_GLYPH.values())
    lines = _help_lines("flow")
    assert len(controls) >= 21, sorted(controls)
    missing = sorted((controls | keys | glyphs) - set(lines))
    assert missing == [], f"labels with no `label — effect` line: {missing}"
    assert all(lines[label] for label in controls | keys | glyphs)


#: Characters the Builder paints as card frame and text structure, outside the
#: three vocabularies (design D7: frame ``╭ ╮ ╰ ╯ │``, ``←`` input from block
#: #n, ``…``, ``·``, batch-102 Inc 7's origin annotation ``↳``, plus ASCII
#: punctuation of file names and ``#n``).
_FLOW_STRUCTURE = set("╭╮╰╯│←…·—→↳") | set(_string.punctuation)


def _vocabulary_glyphs(text: str) -> set:
    return {c for c in text if not c.isalnum() and not c.isspace() and c not in _FLOW_STRUCTURE}


@pytest.mark.parametrize("arm", ["patch_chain", "report_block"])
def test_tc_b97_33_flow_glyphs_closed_and_in_the_legend(tmp_path: Path, arm: str) -> None:
    """TC-B97-33 (LLR-148.7, Builder arm): the glyphs painted in the pipeline
    and the legend before a run, and at the head of each ``#flow_result``
    block line after the run, belong to ``FLOW_KIND_GLYPHS`` ∪
    ``FLOW_CABLE_GLYPHS`` ∪ the status glyphs; the three sets are pairwise
    disjoint; the one-row legend is generated from the first two (``≡``
    only when the chain carries a report block — at 220x60, where the
    10-pair legend fits); no painted text says ``issues``.

    RED on HEAD: no ``FLOW_KIND_GLYPHS``. Mutation: a card painting a glyph
    outside its vocabulary.
    """
    from s19_app.tui import flow_screens as fs
    from s19_app.tui.services.flow_model import ReportBlock
    from tests.b97_fixtures import flow_project, load_flow, patch_chain_demo, write_flow
    from tests.b97_probes import painted_rows

    kinds = getattr(fs, "FLOW_KIND_GLYPHS", None)
    cables = getattr(fs, "FLOW_CABLE_GLYPHS", None)
    assert kinds and cables, "the Builder's closed glyph vocabularies exist"
    statuses = set(fs._BLOCK_STATUS_GLYPH.values())
    size = (118, 54) if arm == "patch_chain" else (220, 60)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app)
            stem = "patch_chain"
            if arm == "report_block":
                stem = "with_report"
                write_flow(project_dir, stem, patch_chain_demo() + [ReportBlock()])
            app.action_show_screen("flow")
            panel = app.query_one("#flow_panel")
            await _poll(pilot, lambda: panel.region.height > 0)
            await load_flow(app, pilot, stem)
            await settle(pilot, 2)
            pipeline = "\n".join(painted_rows(app, panel.query_one("#flow_pipeline")))
            legend = panel.query_one("#flow_legend")
            legend_rows = [r for r in painted_rows(app, legend) if r.strip()]
            panel.query_one("#flow_run").press()
            await _poll(pilot, lambda: bool(panel.query("#flow_result .flow-node-head")))
            await settle(pilot, 2)
            heads = [
                r.strip()[:1] for h in panel.query("#flow_result .flow-node-head") for r in painted_rows(app, h) if r.strip()
            ]
            text = "\n".join(painted_rows(app, panel))
            return pipeline, legend_rows, legend.region.height, heads, text

    pipeline, legend_rows, legend_h, heads, text = asyncio.run(_drive())
    union = set(kinds) | set(cables) | statuses
    assert set(kinds).isdisjoint(cables) and set(kinds).isdisjoint(statuses) and set(cables).isdisjoint(statuses)
    painted = _vocabulary_glyphs(pipeline) | _vocabulary_glyphs("".join(legend_rows)) | set(heads)
    assert painted <= union, painted - union
    assert set(heads) <= statuses and heads, heads
    assert legend_h == 1 and len(legend_rows) == 1, legend_rows
    expected = (set(kinds) - ({"≡"} if arm == "patch_chain" else set())) | set(cables)
    assert _vocabulary_glyphs(legend_rows[0]) == expected, (legend_rows, expected)
    assert "issues" not in text


def test_tc_b97_33_flow_glyphs_are_narrow_in_windows_terminal() -> None:
    """TC-B97-33 (LLR-148.7, Builder WT width arm): every glyph of the three
    Builder vocabularies is one the real-terminal capture showed one cell
    wide, so no card or result line glues a glyph to the next cell.

    Why: the headless compositor counts ``✖`` as one cell; Windows Terminal
    paints it as a two-cell emoji over the next cell. RED on HEAD: the result
    error mark is ``✖``. Mutation: ``_BLOCK_STATUS_GLYPH`` error back to ``✖``.
    """
    from s19_app.tui import flow_screens as fs

    union = set(getattr(fs, "FLOW_KIND_GLYPHS", {})) | set(getattr(fs, "FLOW_CABLE_GLYPHS", {}))
    union |= set(fs._BLOCK_STATUS_GLYPH.values())
    assert union - set(WT_NARROW_GLYPHS) == set(), sorted(union - set(WT_NARROW_GLYPHS))
    assert len(union) == 15, sorted(union)


@pytest.mark.parametrize("arm", ["pipeline_empty", "ribbon_no_session", "load_refused"])
def test_tc_b97_58_flow_builder_region_states(tmp_path: Path, arm: str) -> None:
    """TC-B97-58 (LLR-148.9, Builder arms): the pipeline with no blocks, the
    ribbon with no session and the pipeline after a refused load (a NUL ref,
    ``nul_flow``) each paint exactly one English line naming the state in
    their region — the refused load on the frame's bottom border row, the
    chain kept — and no traceback.

    RED on main: no pipeline exists, so the Builder has no empty line.
    """
    from tests.b97_fixtures import ES_MARKER_RE, flow_project, load_flow, nul_flow
    from tests.b97_probes import painted_rows

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            project_dir = await flow_project(app) if arm != "ribbon_no_session" else None
            app.action_show_screen("flow")
            panel = app.query_one("#flow_panel")
            await _poll(pilot, lambda: panel.region.height > 0)
            if arm == "ribbon_no_session":
                holder = panel.query("#flow_ribbon")
                rows = painted_rows(app, holder.first()) if holder else []
                return [r.strip() for r in rows if r.strip()]
            holder = panel.query("#flow_pipeline_scroll")
            if not holder:
                return []
            scroll = holder.first()
            if arm == "pipeline_empty":
                rows = painted_rows(app, scroll, scroll.scrollable_content_region)
                return [r.strip() for r in rows if r.strip()]
            nul_flow(project_dir)
            await load_flow(app, pilot, "nul_flow")
            await _poll(pilot, lambda: "refused" in "".join(painted_rows(app, scroll)))
            return [r.strip() for r in painted_rows(app, scroll) if "refused" in r]

    lines = asyncio.run(_drive())
    assert len(lines) == 1, (arm, lines)
    assert not ES_MARKER_RE.search(lines[0]), lines[0]
    assert "Traceback" not in lines[0]
    if arm == "pipeline_empty":
        assert lines[0].startswith("No blocks yet"), lines[0]
    if arm == "ribbon_no_session":
        assert lines[0].endswith("(no active project)"), lines[0]
    if arm == "load_refused":
        assert "nul_flow" in lines[0] and "kept" in lines[0], lines[0]


# --------------------------------------------------------------------------- #
# Inc-6 — the Flow Execution arms of LLR-148.4, 148.5, 148.6, 148.7, 148.9,
# 148.10 and AT-B97-12, -13, -14, -23 (the four screens)
# --------------------------------------------------------------------------- #

#: Every open-folder chip instance of the app (LLR-148.10's 7: six composed
#: plus the Reports modal's).
CHIP_IDS = (
    "open_folder_patch",
    "open_folder_checks",
    "open_folder_checks_editor",
    "open_folder_templates",
    "open_folder_flows",
    "open_folder_session",
    "open_folder_reports",
)
FX_THREE = ("patch_chain", "flash_chain", "err_chain")


def test_tc_b97_29_session_chip_silent_at_startup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """TC-B97-29 (LLR-148.3 as amended by LED-…97.24, Execution startup arm):
    an app started with no project shows the Flow Execution ``Open session``
    control with no target and writes no chip status line — on the workspace
    and after Flow Execution is shown.

    CI-green inc-3: the control is the folder entry of the top menu bar
    (R-NAV-N1.10), shown dimmed with no target, never disabled
    (R-CHIP-001.4); 0 no-project statuses at a start with no project
    (R-CHIP-001.5).

    Why: a reason printed at startup for a chip nobody touched reads as an
    error (PC-10: it would add a status row to all 29 snapshot cells). RED on
    HEAD ``b514b07``: no session chip on the screen. Mutation: announce on the
    first refresh.
    """
    from tests.ci_green_inc3_probes import entry_painted_text

    statuses = record_statuses(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            app.action_show_screen("flow_execution")
            await settle(pilot)
            entry = app.query_one("#n1_folder")
            state = [(entry_painted_text(app), not entry.disabled and entry.has_class("-dimmed"))]
            return [line for line in statuses if NO_PROJECT_TAIL in line], state

    shown, dimmed = asyncio.run(_drive())
    assert dimmed == [("Open session", True)], dimmed
    assert shown == [], shown


def test_tc_b97_30_every_chip_id_unique_with_the_reports_modal_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-30 (LLR-148.4, closed at Inc-6): with a project loaded and the
    Reports modal open at the same time, the app mounts the seven chip ids of
    the four screens, the Checks and CRC Designer windows and the modal —
    each exactly once (six composed + the modal's).

    RED on HEAD ``b514b07``: no ``open_folder_session`` (Flow Execution's
    header). Mutation: the Execution header mounting a second ``flows`` chip.

    CI-green inc-3: no main window mounts a folder chip (R-NAV-N1.14), so the
    main screen holds 0 chips; the Reports dialog holds its one
    ``open_folder_reports`` (R-NAV-N1.13). Every chip id stays unique.
    """
    import collections

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            await load_project(app)
            app.push_screen(ReportViewerScreen("proj1", []))
            await settle(pilot)
            composed = collections.Counter(w.id for w in app.query(OpenFolderChip))
            modal = collections.Counter(w.id for w in app.screen.query(OpenFolderChip))
            return composed, modal

    composed, modal = asyncio.run(_drive())
    assert composed == collections.Counter(), f"no chip in a main window: {composed}"
    assert modal == collections.Counter({"open_folder_reports": 1}), modal
    assert "open_folder_reports" in CHIP_IDS


def test_tc_b97_31_flow_execution_header_carries_both_chips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-31 (LLR-148.5, Execution arm — 4 of 4 screens): with a project,
    a click on the Flow Execution's folder control (family ``session``) makes
    exactly one seam call with ``resolve_chip_target``'s target (the project
    folder), twice.

    CI-green inc-3: the header chips moved to the top menu bar. Flow
    Execution holds 0 folder chips and 0 help chips (R-NAV-N1.14); the menu
    bar paints the folder entry ``Open session`` (R-NAV-N1.10, R-CHIP-001.2)
    and the help entry ``? Help`` (R-WHELP.2); two clicks on the folder entry
    make two seam calls with the resolved target (R-CHIP-001.3, .15, .22).

    RED on HEAD ``b514b07``: a plain title, 0 chips.
    """
    spy = SeamSpy(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            project_dir = await load_project(app)
            app.action_show_screen("flow_execution")
            await _poll(pilot, lambda: app.query_one("#fx_panel").region.height > 0)
            seen = await _menu_entries_then_two_clicks(app, pilot, "flow_execution", spy)
            target = fos.resolve_chip_target(
                project_dir, family="session", workarea=app.workarea, base_dir=tmp_path
            )
            return seen, target

    (chips, folder_label, help_label, calls), target = asyncio.run(_drive())
    assert chips == (0, 0), f"no folder chip and no help chip inside the window: {chips}"
    assert folder_label == "Open session", folder_label
    assert help_label == "? Help", help_label
    assert [path for path, _ in calls] == [target.resolve(), target.resolve()]


def _fx_label(screen, widget) -> List[str]:
    """Execution control labels: the mode toggle by its two words, every
    other control by ``_control_label`` (a button up to its first ``:``, an
    input or select by the ``Label`` on its row, else its placeholder)."""
    from s19_app.tui.flow_screens import ModeToggle

    if isinstance(widget, ModeToggle):
        return [word.strip() for word in str(widget.label).split("·")]
    return [_re.sub(r"\s*\(\d+\)$", "", _control_label(screen, widget))]


def test_tc_b97_32_flow_execution_help_names_every_label(tmp_path: Path) -> None:
    """TC-B97-32 (LLR-148.6, Execution arm): the ``flow_execution`` help body
    holds one ``label — effect`` line, effect non-empty, for every button,
    input, select and mode word the screen renders with no lanes and over the
    paused 3-lane run, every key it binds (``space``, ``enter``, ``?``, ``c``)
    and every glyph of ``FX_CABLE_GLYPHS``, ``FX_PENDING_GLYPH``,
    ``FLOW_KIND_GLYPHS`` and ``FLOW_CABLE_GLYPHS``; the control subset counts
    >= 6.

    RED on HEAD ``b514b07``: no ``flow_execution`` section (P-21: 0 of 4).
    Mutation: a body line without `` — effect``; coverage from the no-lanes
    state only.
    """
    from textual.widgets import Button, Input as _Input, Select as _Select

    from s19_app.tui import flow_screens as fs
    from tests.b97_fixtures import flash_evidence, fx_project, import_lanes, run_lanes

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            project_dir = await fx_project(app)
            flash_evidence(project_dir)
            app.action_show_screen("flow_execution")
            panel = app.query_one("#fx_panel")
            await _poll(pilot, lambda: panel.region.height > 0)
            screen = app.query_one("#screen_flow_execution")
            controls, keys = set(), set()

            def harvest():
                for widget in screen.query("*"):
                    if not widget.display or widget.region.width == 0:
                        continue
                    if any(not a.display for a in widget.ancestors if hasattr(a, "display")):
                        continue
                    if isinstance(widget, (Button, _Input, _Select)):
                        controls.update(_fx_label(screen, widget))
                    for binding in getattr(type(widget), "BINDINGS", []):
                        key = binding.key if hasattr(binding, "key") else binding[0]
                        keys.add({"question_mark": "?"}.get(key, key))

            harvest()
            await import_lanes(app, pilot, *FX_THREE)
            await run_lanes(app, pilot, panel, key=True)
            await settle(pilot, 4)
            harvest()
            return controls, keys, window_keys_text(app, "flow_execution")

    controls, keys, keys_text = asyncio.run(_drive())
    keys &= {"space", "enter", "?"}
    keys |= {"enter", "c"}
    glyphs = set(getattr(fs, "FX_CABLE_GLYPHS", {}) or {"(no FX_CABLE_GLYPHS)"})
    glyphs |= {getattr(fs, "FX_PENDING_GLYPH", "(no FX_PENDING_GLYPH)")}
    glyphs |= set(fs.FLOW_KIND_GLYPHS) | set(fs.FLOW_CABLE_GLYPHS)
    lines = _help_lines("flow_execution", keys_text) if "flow_execution" in _help_keys() else {}
    assert len(controls) >= 6, sorted(controls)
    missing = sorted((controls | keys | glyphs) - set(lines))
    assert missing == [], f"labels with no `label — effect` line: {missing}"
    assert all(lines[label] for label in controls | keys | glyphs)


def _help_keys() -> set:
    from s19_app.tui.window_help import WINDOW_HELP_SECTIONS

    return set(WINDOW_HELP_SECTIONS)


#: Characters Flow Execution paints as card frame and text structure, outside
#: its vocabularies (D7: frame, ``→``, ``…``, ``·``, ``—``, ASCII punctuation).
_FX_STRUCTURE = set("╭╮╰╯│→…·—") | set(_string.punctuation)


def test_tc_b97_33_flow_execution_glyphs_closed_and_in_the_legend(tmp_path: Path) -> None:
    """TC-B97-33 (LLR-148.7, Execution arm): over the paused 3-lane run (so
    ``▓ ░ ✗ ◇ □`` and the pending ``▪`` are all painted) the glyphs painted in
    the lanes, the pending lines, the REQUIRED line, the run log and the
    legend belong to ``FLOW_KIND_GLYPHS`` ∪ ``FX_CABLE_GLYPHS`` ∪
    ``FLOW_CABLE_GLYPHS`` ∪ ``{FX_PENDING_GLYPH}``; the painted set holds all
    six status / mark glyphs; the one-row legend names exactly the cable
    vocabulary and the pending mark; no ``⚠ ✖ ✔ ☑ ⏸`` and no ``issues`` are
    painted.

    RED on HEAD ``b514b07``: no legend in ``#fx_panel``; ``⚠`` in the pending
    rows. Mutation: a renderer painting a glyph outside its vocabulary.

    CI-green inc-3: the panel now always paints its focus column, the left
    border column (R-U1.24 to R-U1.26); that column is frame, not content, so
    the vocabulary census reads the panel right of it, and the column itself
    paints only the focus-column glyph.
    """
    from textual.geometry import Region

    from s19_app.tui import flow_screens as fs
    from tests.b97_fixtures import fx_project, import_lanes, run_lanes
    from tests.b97_probes import painted_rows

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            await fx_project(app)
            panel = await import_lanes(app, pilot, *FX_THREE)
            await run_lanes(app, pilot, panel, key=True)
            await settle(pilot, 4)
            legends = list(panel.query("#fx_legend"))
            legend_rows = [r for r in painted_rows(app, legends[0]) if r.strip()] if legends else []
            r = panel.region
            body = "\n".join(painted_rows(app, panel, Region(r.x + 1, r.y, r.width - 1, r.height)))
            column = {row for row in painted_rows(app, panel, Region(r.x, r.y, 1, r.height))}
            return legend_rows, body, column

    legend_rows, body, column = asyncio.run(_drive())
    assert len(column) == 1 and len(next(iter(column)).strip()) == 1, f"one focus-column glyph: {column}"
    assert len(legend_rows) == 1, f"one legend row in #fx_panel: {legend_rows}"
    cables = set(getattr(fs, "FX_CABLE_GLYPHS", {}))
    pending = {getattr(fs, "FX_PENDING_GLYPH", "")}
    union = set(fs.FLOW_KIND_GLYPHS) | cables | set(fs.FLOW_CABLE_GLYPHS) | pending
    painted = {c for c in body if not c.isalnum() and not c.isspace() and c not in _FX_STRUCTURE}
    assert painted <= union, painted - union
    assert cables | pending <= painted, (cables | pending) - painted
    assert {c for c in "⚠✖✔☑⏸"} & painted == set()
    assert {c for c in legend_rows[0] if c in union} == cables | pending, legend_rows
    # Gate fold (ux L1): the legend words are the cards' words.
    assert "▓ done" in legend_rows[0] and "░ not run / skipped" in legend_rows[0], legend_rows
    assert "issues" not in body


def test_tc_b97_33_flow_execution_glyphs_are_narrow_in_windows_terminal() -> None:
    """TC-B97-33 (LLR-148.7, Execution WT width arm, D7): every glyph the
    Execution screen may paint — the kind, cable and pending vocabularies —
    is one a real Windows Terminal capture showed one cell wide
    (``WT_NARROW_GLYPHS``, extended at Inc-6 with ``▓ ░ ◇`` from the ruler
    and re-confirmed on ``png/impl.flow-execution*.png``).

    Why: the headless compositor counts ``⚠`` as one cell; Windows Terminal
    paints it two cells wide over its neighbour. RED on HEAD: no
    ``FX_CABLE_GLYPHS``. Mutation: ``⚠`` back as the pending glyph.
    """
    from s19_app.tui import flow_screens as fs

    union = set(getattr(fs, "FX_CABLE_GLYPHS", {}) or {"(none)"})
    union |= {getattr(fs, "FX_PENDING_GLYPH", "(none)")}
    union |= set(fs.FLOW_KIND_GLYPHS) | set(fs.FLOW_CABLE_GLYPHS)
    assert union - set(WT_NARROW_GLYPHS) == set(), sorted(union - set(WT_NARROW_GLYPHS))
    assert len(union) == 16, sorted(union)


@pytest.mark.parametrize(
    "arm", ["lanes_empty", "log_empty", "run_raised", "import_refused", "set_refused", "nul_bind"]
)
def test_tc_b97_58_flow_execution_region_states(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, arm: str) -> None:
    """TC-B97-58 (LLR-148.9, Execution arms): the lanes area with no lanes,
    the run log before a run, a run that raised, an import refused
    (``nul_flow``), a set load refused (``nul_set``) and a NUL ref pasted into
    ``#fx_in_0_0``, bound and run (``nul_bind``, P-50) each paint exactly one
    English state line in their region (the refusals naming the loader's
    code; ``nul_bind`` naming ``MANIFEST-PATH-ESCAPE``), and no traceback.

    RED on HEAD ``b514b07``: the empty lines are Spanish-free but the refusal
    lines name no code, and the bound NUL ref's line names the template's
    ``prg.s19`` instead of the refused ref.
    """
    from textual import events

    from s19_app.tui.services import flow_execution_service as fes
    from tests.b97_fixtures import ES_MARKER_RE, fx_project, import_flow, import_lanes, nul_flow, nul_set, run_lanes
    from tests.b97_probes import painted_rows

    if arm == "run_raised":
        def boom(*args, **kwargs):
            raise RuntimeError("boom")

        monkeypatch.setattr(fes, "run_chain_set", boom)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            project_dir = await fx_project(app)
            nul_flow(project_dir)
            nul_set(project_dir)
            stems = () if arm in ("lanes_empty", "log_empty") else ("patch_chain",)
            panel = await import_lanes(app, pilot, *stems)
            if arm == "lanes_empty":
                scroll = panel.query_one("#fx_lanes_scroll")
                return painted_rows(app, scroll, scroll.scrollable_content_region)
            if arm == "log_empty":
                return painted_rows(app, panel.query_one("#fx_log"))
            if arm == "run_raised":
                panel.query_one("#fx_run").press()
                await _poll(pilot, lambda: "boom" in panel.run_log_plain(), 120)
                return painted_rows(app, panel.query_one("#fx_log"))
            if arm == "import_refused":
                await import_flow(app, pilot, "nul_flow")
                return painted_rows(app, panel.query_one("#fx_notice"))
            if arm == "set_refused":
                app._prefill_flow_execution_sets()
                select = panel.query_one("#fx_set_select")
                select.value = "nul_set"
                await _poll(pilot, lambda: select.value == "nul_set")
                panel.query_one("#fx_load").press()
                await _poll(pilot, lambda: panel.query_one("#fx_notice").display)
                return painted_rows(app, panel.query_one("#fx_notice"))
            field = panel.query_one("#fx_in_0_0")
            field.focus()
            field.value = ""
            await _poll(pilot, lambda: app.focused is field)
            field.post_message(events.Paste("base\x00.s19"))
            await _poll(pilot, lambda: "\x00" in field.value)
            panel.query_one("#fx_bind_0_0").press()
            await settle(pilot, 2)
            await run_lanes(app, pilot, panel)
            await settle(pilot, 4)
            return [r for r in painted_rows(app, panel.query_one("#fx_log")) if "✗" in r]

    try:
        rows = [r.strip() for r in asyncio.run(_drive()) if r.strip()]
    except Exception as exc:  # noqa: BLE001 - the main-RED arm: the raise escapes
        rows = [f"escaped: {exc!r}"]
    assert not (rows and rows[0].startswith("escaped:")), (arm, rows)
    assert len(rows) == 1, (arm, rows)
    assert not ES_MARKER_RE.search(rows[0]), rows[0]
    assert "Traceback" not in rows[0]
    expected = {
        "lanes_empty": "No chains yet",
        "log_empty": "No run yet",
        "run_raised": "✗ run failed - RuntimeError: boom",
        "import_refused": "[FLOW-UNSAFE-REF]",
        "set_refused": "[CHAIN-SET-UNSAFE-REF]",
        "nul_bind": "[MANIFEST-PATH-ESCAPE]",
    }[arm]
    assert expected in rows[0], (arm, rows[0])


def test_tc_b97_65_seven_chips_labelled_and_the_four_screen_chips_open_their_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-65 (LLR-148.10, closed at Inc-6: 7 instances): with a project the
    seven folder controls read ``patches/``, ``checks/`` (×2), ``templates/``,
    ``flows/``, ``reports/`` and ``session``; a press of each of the four
    screens' controls (Patch, Check Editor, Flow Builder, Flow Execution)
    paints a status line ending with the opened folder's full path.

    CI-green inc-3: the six window controls are the folder entry of the top
    menu bar, painted while each window is active with no glyph —
    ``Open <folder>/`` (R-NAV-N1.10, R-CHIP-001.1) and ``Open session``
    (R-CHIP-001.2) — and clicked (R-CHIP-001.3, .15); the status line ends
    with the resolved target (R-CHIP-001.10, .19, .22). The Reports dialog
    keeps its ``📂 Open reports/`` chip (R-NAV-N1.13).

    RED on HEAD ``b514b07``: no ``📂 Open session`` chip (6 of 7).
    """
    from tests.ci_green_inc3_probes import entry_painted_text

    spy = SeamSpy(monkeypatch)
    expected = {
        "patch": f"Open {PROJECT_PATCHES_DIR}/",
        "checks": f"Open {PROJECT_CHECKS_DIR}/",
        "check_editor": f"Open {PROJECT_CHECKS_DIR}/",
        "crc_designer": f"Open {PROJECT_TEMPLATES_DIR}/",
        "flow": f"Open {FLOWS_SUBDIR}/",
        "flow_execution": "Open session",
        "reports": f"📂 Open {REPORTS_DIR_NAME}/",
    }

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            project_dir = await load_project(app)
            for folder in (PROJECT_PATCHES_DIR, PROJECT_CHECKS_DIR, PROJECT_TEMPLATES_DIR, FLOWS_SUBDIR):
                (project_dir / folder).mkdir(exist_ok=True)
            entry = app.query_one("#n1_folder")
            labels = {}
            for screen in ("patch", "checks", "check_editor", "crc_designer", "flow", "flow_execution"):
                app.action_show_screen(screen)
                await settle(pilot)
                await _poll(pilot, lambda: entry.region.width > 0 and entry_painted_text(app) == expected[screen])
                labels[screen] = entry_painted_text(app)
            modal = ReportViewerScreen("proj1", [])
            app.push_screen(modal)
            await settle(pilot)
            labels["reports"] = chip_label(modal.query_one("#open_folder_reports", OpenFolderChip))
            modal.dismiss()
            await settle(pilot)
            statuses = {}
            for screen in ("patch", "check_editor", "flow", "flow_execution"):
                app.action_show_screen(screen)
                await settle(pilot)
                await _poll(pilot, lambda: entry.region.width > 0 and entry_painted_text(app) == expected[screen])
                await pilot.click("#n1_folder")
                await settle(pilot)
                statuses[screen] = last_status(app)
            return project_dir, labels, statuses

    project_dir, labels, statuses = asyncio.run(_drive())
    assert labels == expected, labels
    targets = {
        "patch": project_dir / PROJECT_PATCHES_DIR,
        "check_editor": project_dir / PROJECT_CHECKS_DIR,
        "flow": project_dir / FLOWS_SUBDIR,
        "flow_execution": project_dir,
    }
    for screen, target in targets.items():
        assert statuses[screen].endswith(str(target.resolve())), (screen, statuses[screen])
    assert len(spy.calls) == 4


def test_tc_b97_65_session_header_chip_names_its_reason_after_a_drop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B97-65 / TC-B97-29 (LLR-148.10, LLR-148.3 as amended by
    LED-…97.24): Flow Execution's ``Open session`` control has a target
    while a project is loaded; when the project is dropped it has none and
    the status line reads ``📂 Open session: no active project — load a
    project first.``; a press then opens nothing.

    CI-green inc-3: the control is the folder entry of the top menu bar
    (R-NAV-N1.10): undimmed with a project, dimmed with the tooltip ``Load or
    save a project to open its folder`` once it is dropped (R-CHIP-001.4,
    .14); the drop's status is R-CHIP-001.5; the click opens nothing and
    answers with the toast (R-CHIP-001.16).

    RED on HEAD ``b514b07``: no session chip on the screen.
    """
    from s19_app.tui.open_folder_chip import TOOLTIP_NO_TARGET

    spy = SeamSpy(monkeypatch)
    statuses = record_statuses(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            app.action_show_screen("flow_execution")
            await settle(pilot)
            entry = app.query_one("#n1_folder")
            await load_project(app)
            await _poll(pilot, lambda: not entry.has_class("-dimmed"))
            enabled = entry.region.width > 0 and not entry.has_class("-dimmed")
            seen = len(statuses)
            unload_project(app)
            await _poll(pilot, lambda: entry.has_class("-dimmed"))
            dropped = (not entry.disabled and entry.has_class("-dimmed"), entry.tooltip)
            await pilot.click("#n1_folder")
            await settle(pilot)
            return enabled, dropped, list(statuses[seen:])

    enabled, dropped, after = asyncio.run(_drive())
    assert enabled
    assert dropped == (True, TOOLTIP_NO_TARGET), dropped
    assert "📂 Open session: no active project — load a project first." in after, after
    assert spy.calls == []


# --------------------------------------------------------------------------- #
# AT-B97-12, -13, -14, -23 — HLR-148 across the four screens (black-box)
# --------------------------------------------------------------------------- #

#: The four screens' header chips: (screen key, chip id, family).
FOUR_CHIPS = (
    ("patch", "open_folder_patch", "patch"),
    ("check_editor", "open_folder_checks_editor", "checks"),
    ("flow", "open_folder_flows", "flows"),
    ("flow_execution", "open_folder_session", "session"),
)


#: AT-B97-12's painted folder entry name per family (R-CHIP-001.1, .2).
_AT12_NAMES = {
    "patch": f"Open {PROJECT_PATCHES_DIR}/",
    "checks": f"Open {PROJECT_CHECKS_DIR}/",
    "flows": f"Open {FLOWS_SUBDIR}/",
    "session": "Open session",
}


@pytest.mark.parametrize("flows_case", ["real", "absent", "file", "junction", "seam_raises"])
def test_at_b97_12_four_chips_open_their_folder_or_refuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flows_case: str
) -> None:
    """AT-B97-12 (US-138 / HLR-148, black-box): in a project opened through
    the app's own load, a click on each of the four screens' folder chips
    opens its folder — 4 seam calls with the targets ``patches/``,
    ``checks/``, ``flows/`` and the project folder, labels ``📂 Open
    patches/`` … ``📂 Open session``, each status line ending with the full
    path; ``flows`` absent is created inside the project and then opened; a
    ``flows`` that is a file or a junction out of the project opens nothing
    and the status line refuses; a raising seam paints a status line, no
    traceback.

    CI-green inc-3: no main window mounts a chip (R-NAV-N1.14); each click
    goes to the folder entry of the top menu bar with that window active
    (R-NAV-N1.10, R-CHIP-001.3, .15), labelled without the glyph
    (R-CHIP-001.1: ``Open patches/`` …; R-CHIP-001.2: ``Open session``); the
    status line ends with the resolved target (R-CHIP-001.10, .19, .22); the
    file and the junction are refused (R-CHIP-001.9); the raising seam is
    R-CHIP-001.11.

    RED on main: ``OpenFolderChip("flows")`` raises ``ValueError``.
    """
    from tests.ci_green_inc3_probes import entry_painted_text

    if flows_case == "seam_raises":
        def raising(*args, **kwargs):
            raise OSError("no file manager")

        # The real seam runs and its OS launch raises (the boundary below it).
        monkeypatch.setattr(fos.subprocess, "Popen", raising)
        spy = type("NoSpy", (), {"calls": []})()
    else:
        spy = SeamSpy(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            project_dir = await load_project(app)
            for folder in (PROJECT_PATCHES_DIR, PROJECT_CHECKS_DIR):
                (project_dir / folder).mkdir(exist_ok=True)
            flows = project_dir / FLOWS_SUBDIR
            if flows_case in ("real", "seam_raises"):
                flows.mkdir()
            elif flows_case == "file":
                flows.write_text("not a folder", encoding="utf-8")
            elif flows_case == "junction":
                make_junction(flows, tmp_path / "outside")
            observed = {}
            entry = app.query_one("#n1_folder")
            for screen, _chip_id, family in FOUR_CHIPS:
                app.action_show_screen(screen)
                await settle(pilot)
                # CI-green inc-3: the folder entry of the top menu bar replaces
                # the window's chip (R-NAV-N1.10); wait for its label.
                await _poll(pilot, lambda: entry.region.width > 0 and entry_painted_text(app) == _AT12_NAMES[family])
                label = entry_painted_text(app)
                calls = len(spy.calls)
                await pilot.click("#n1_folder")
                await settle(pilot, 3)
                observed[family] = (label, len(spy.calls) - calls, last_status(app))
            return project_dir, observed, [path for path, _ in spy.calls]

    project_dir, observed, calls = asyncio.run(_drive())
    labels = {family: label for family, (label, _, _) in observed.items()}
    assert labels == _AT12_NAMES, labels
    targets = {
        "patch": project_dir / PROJECT_PATCHES_DIR,
        "checks": project_dir / PROJECT_CHECKS_DIR,
        "flows": project_dir / FLOWS_SUBDIR,
        "session": project_dir,
    }
    targets = {family: path.resolve() for family, path in targets.items()}
    if flows_case != "seam_raises":
        for family in ("patch", "checks", "session"):
            assert observed[family][1] == 1, (family, observed[family])
            assert observed[family][2].endswith(str(targets[family])), (family, observed[family][2])
    _label, flow_calls, flow_status = observed["flows"]
    if flows_case in ("real", "absent"):
        assert flow_calls == 1 and flow_status.endswith(str(targets["flows"])), (flow_calls, flow_status)
        assert (project_dir / FLOWS_SUBDIR).is_dir()
    if flows_case in ("file", "junction"):
        assert flow_calls == 0 and flow_status, (flow_calls, flow_status)
        assert "Traceback" not in flow_status
    if flows_case == "seam_raises":
        assert all("Traceback" not in status for _, _, status in observed.values())
        assert all(status for _, _, status in observed.values())


def test_at_b97_13_no_project_flow_chips_disabled_and_name_their_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """AT-B97-13 (US-138 / HLR-148, black-box): with no project, walk the
    rail through the four screens: the ``flows`` and ``session`` chips are
    disabled, a press opens nothing (0 seam calls) and nothing is announced at
    startup; once a loaded project is dropped, each status line names its own
    family's folder — never "Reports".

    RED on main (P-18): the ``(Reports)`` message for every family.

    CI-green inc-3: each window's folder control is the folder entry of the
    top menu bar (R-NAV-N1.10); with no project the ``flows`` and ``session``
    entries are dimmed, not disabled (R-CHIP-001.4), and a click opens
    nothing (R-CHIP-001.16); the close-project status is R-CHIP-001.5.
    """
    spy = SeamSpy(monkeypatch)
    statuses = record_statuses(monkeypatch)

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        make_project(app)
        async with app.run_test(size=CHIP_TEST_SIZE) as pilot:
            await settle(pilot)
            dimmed = {}
            entry = app.query_one("#n1_folder")
            for screen, _chip_id, family in FOUR_CHIPS:
                app.action_show_screen(screen)
                await settle(pilot)
                if family in ("flows", "session") and entry.region.width > 0:
                    dimmed[family] = not entry.disabled and entry.has_class("-dimmed")
                    await pilot.click("#n1_folder")
                    await settle(pilot)
            at_start = [line for line in statuses if NO_PROJECT_TAIL in line]
            await load_project(app)
            await settle(pilot, 3)
            seen = len(statuses)
            unload_project(app)
            await settle(pilot, 3)
            return dimmed, at_start, list(statuses[seen:])

    dimmed, at_start, after = asyncio.run(_drive())
    assert dimmed == {"flows": True, "session": True}, dimmed
    assert spy.calls == []
    assert at_start == [], at_start
    assert fos.no_project_reason("flows") in after and fos.no_project_reason("session") in after, after
    assert all("reports" not in line.lower() for line in after if NO_PROJECT_TAIL in line), after


#: Each screen's driven states (AT-B97-14) and its control-label guard
#: (LLR-148.6: 26 / 12 / 21 / 6).
HELP_GUARD = {"patch": 26, "check_editor": 12, "flow": 21, "flow_execution": 6}


async def _drive_states(app, pilot, screen_key: str, harvest) -> None:
    """Drive one screen through its AT-B97-14 states, harvesting after each:
    Patch — its three tab chips; Check — its three card chips; Builder — the
    seven kind chips and ``Variables (n)``; Execution — Import… ×3, Run to the
    pause."""
    from tests.b97_fixtures import (
        DEMO_A2L,
        calib_hotfix,
        import_lanes,
        load_change_file,
        load_flow,
        open_check_editor,
        open_flow_builder,
        open_patch_editor,
        run_lanes,
    )

    if screen_key == "patch":
        panel = await open_patch_editor(app, pilot)
        await load_change_file(app, pilot, panel, calib_hotfix(app.base_dir))
        for tab in PATCH_TABS:
            if panel.query(f"#{tab}"):
                panel.query_one(f"#{tab}").press()
                await settle(pilot, 3)
                harvest()
        # The save-back prompt and the before/after report row are offered
        # after Apply (the D20 states of TC-B97-32's Patch arm).
        panel.query_one("#patch_tab_json").press()
        await settle(pilot, 2)
        panel.query_one("#patch_doc_apply_button").press()
        await settle(pilot, 6)
        harvest()
        panel.query_one("#patch_saveback_confirm_button").press()
        await settle(pilot, 8)
        harvest()
    elif screen_key == "check_editor":
        panel = await open_check_editor(app, pilot, a2l=DEMO_A2L)
        for tab in CHECK_TABS:
            panel.query_one(f"#{tab}").press()
            await settle(pilot, 3)
            harvest()
    elif screen_key == "flow":
        panel = await open_flow_builder(app, pilot)
        await load_flow(app, pilot, "patch_chain")
        panel.query_one("#flow_funnel_toggle").press()
        await _poll(pilot, lambda: panel.query_one("#flow_funnel_editor").display)
        for kind in FLOW_KINDS:
            panel.query_one(f"#flow_palette_{kind}").press()
            await _poll(pilot, lambda: panel.query_one(f"#flow_palette_{kind}").has_class("chip-selected"))
            await settle(pilot, 2)
            harvest()
    else:
        app.action_show_screen("flow_execution")
        await settle(pilot, 2)
        harvest()
        panel = await import_lanes(app, pilot, *FX_THREE)
        await run_lanes(app, pilot, panel, key=True)
        await settle(pilot, 4)
        harvest()


@pytest.mark.parametrize("screen_key", ["patch", "check_editor", "flow", "flow_execution"])
def test_at_b97_14_help_chip_opens_a_body_covering_the_screen(tmp_path: Path, screen_key: str) -> None:
    """AT-B97-14 (US-138 / HLR-148, black-box): after each screen is driven
    through its states, the ``? Help`` entry of the top menu bar — clicked
    twice (CI-green inc-3: R-WHELP.4.1; the entry takes no focus, R-U1.8.1, so
    the old ``enter`` opening is a second click) — opens the help modal; the modal body, read as painted,
    parsed into ``label — effect`` lines covers every control label the
    screen painted over those states (inputs included), with the control
    guard 26 / 12 / 21 / 6.

    RED on main (P-21): 6/19 · 0/6 · 2/13 · 0/4 covered.
    """
    from textual.widgets import Button, Input as _Input, Select as _Select

    from tests.b97_fixtures import fx_project
    from tests.b97_probes import painted_rows

    screen_ids = {"patch": "screen_patch", "check_editor": "screen_check_editor", "flow": "screen_flow", "flow_execution": "screen_flow_execution"}

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            await fx_project(app)
            screen = app.query_one(f"#{screen_ids[screen_key]}")
            labels = {}

            def harvest():
                for widget in screen.query("*"):
                    if not isinstance(widget, (Button, _Input, _Select)):
                        continue
                    if not widget.display or widget.region.width == 0:
                        continue
                    if any(not a.display for a in widget.ancestors if hasattr(a, "display")):
                        continue
                    labels.setdefault(widget, set()).update(_fx_label(screen, widget))

            await _drive_states(app, pilot, screen_key, harvest)
            bodies = []
            # CI-green inc-3: the help entry of the top menu bar replaces the
            # window's ``?`` chip (R-WHELP.2, R-WHELP.4.1); it takes no focus
            # (R-U1.8.1), so both openings are clicks.
            for _how in ("click", "click again"):
                await pilot.click("#n1_help")
                opened = await _poll(pilot, lambda: type(app.screen).__name__ == "WindowHelpScreen", 120)
                if opened:
                    await settle(pilot, 2)
                    modal_text = "\n".join(
                        str(w.render()) for w in app.screen.query("Static") if w.display
                    )
                    bodies.append(modal_text)
                    app.screen.dismiss()
                    await _poll(pilot, lambda: type(app.screen).__name__ != "WindowHelpScreen")
            return labels, bodies

    labels, bodies = asyncio.run(_drive())
    assert len(bodies) == 2, "the help entry opens the help on each of two clicks"
    lines = {}
    for raw in bodies[0].split("\n"):
        text = raw.strip()
        text = text.split(". ", 1)[1] if text[:1].isdigit() and ". " in text else text
        if " — " in text:
            label, effect = text.split(" — ", 1)
            lines[label.strip()] = effect.strip()
    controls = {label for names in labels.values() for label in names if label}
    covered = [w for w, names in labels.items() if names and names <= set(lines)]
    # D20: the guard counts control WIDGETS whose labels the body covers.
    assert len(covered) >= HELP_GUARD[screen_key], (screen_key, len(covered), sorted(controls))
    missing = sorted(controls - set(lines))
    assert missing == [], f"{screen_key}: painted labels with no help line: {missing}"
    assert bodies[0] == bodies[1]


@pytest.mark.parametrize(
    "arm", ["patch_missing_load", "check_write_dir", "check_write_readonly", "flow_refused", "fx_import_refused", "fx_nul_bind"]
)
def test_at_b97_23_each_failed_region_says_so_in_one_line(tmp_path: Path, arm: str) -> None:
    """AT-B97-23 (US-138 / HLR-148, black-box): each region state of LLR-148.9
    driven through its own control paints one English line and no traceback —
    a Load of a missing change file (Patch ledger), Write .chk.json against a
    staging directory and a read-only file (Check card, P-51), a refused flow
    load (Builder pipeline), a refused import (Execution notice) and a NUL ref
    bound and run (Execution log, naming ``MANIFEST-PATH-ESCAPE``).

    RED on main (P-50): the ``nul_bind`` run raises ``ValueError`` at
    ``variant_execution_service.py:273``; the Builder empty pipeline has no
    line.
    """
    import os

    from textual import events

    from tests.b97_fixtures import (
        DEMO_A2L,
        ES_MARKER_RE,
        fx_project,
        import_flow,
        import_lanes,
        load_change_file,
        load_flow,
        nul_flow,
        open_check_editor,
        open_flow_builder,
        open_patch_editor,
        run_lanes,
        staging_block,
    )
    from tests.b97_probes import painted_rows

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(118, 54)) as pilot:
            await settle(pilot)
            if arm == "patch_missing_load":
                panel = await open_patch_editor(app, pilot)
                await load_change_file(app, pilot, panel, tmp_path / "missing.json")
                return painted_rows(app, panel.query_one("#patch_doc_empty_state"))
            if arm.startswith("check_write_"):
                panel = await open_check_editor(app, pilot, a2l=DEMO_A2L)
                # batch-99 Inc-3a re-pin: the blocker plants at the private
                # staging home AFTER the A2L load (the load itself rides the
                # same placement and must not be blocked — HLR-155).
                blocker = staging_block(
                    tmp_path,
                    "spec.chk.json",
                    "dir" if arm == "check_write_dir" else "readonly",
                )
                try:
                    panel.query_one("#check_write_button").press()
                    await settle(pilot, 6)
                    return painted_rows(app, panel.query_one("#check_status"))
                finally:
                    if blocker.is_file():
                        os.chmod(blocker, 0o666)
            project_dir = await fx_project(app)
            nul_flow(project_dir)
            if arm == "flow_refused":
                panel = await open_flow_builder(app, pilot)
                await load_flow(app, pilot, "nul_flow")
                scroll = panel.query_one("#flow_pipeline_scroll")
                await _poll(pilot, lambda: "refused" in "".join(painted_rows(app, scroll)))
                return [r for r in painted_rows(app, scroll) if "refused" in r]
            panel = await import_lanes(app, pilot, "patch_chain")
            if arm == "fx_import_refused":
                await import_flow(app, pilot, "nul_flow")
                return painted_rows(app, panel.query_one("#fx_notice"))
            field = panel.query_one("#fx_in_0_0")
            field.focus()
            field.value = ""
            await _poll(pilot, lambda: app.focused is field)
            field.post_message(events.Paste("base\x00.s19"))
            await _poll(pilot, lambda: "\x00" in field.value)
            panel.query_one("#fx_bind_0_0").press()
            await settle(pilot, 2)
            await run_lanes(app, pilot, panel)
            await settle(pilot, 4)
            return [r for r in painted_rows(app, panel.query_one("#fx_log")) if "✗" in r]

    escaped = None
    try:
        rows = [r.strip() for r in asyncio.run(_drive()) if r.strip()]
    except Exception as exc:  # noqa: BLE001 - the main-RED arm: the raise escapes
        escaped, rows = exc, []
    assert escaped is None, f"{arm}: the failure escaped as {escaped!r}"
    assert len(rows) == 1, (arm, rows)
    assert not ES_MARKER_RE.search(rows[0]) and "Traceback" not in rows[0], rows[0]
    if arm == "fx_nul_bind":
        assert "MANIFEST-PATH-ESCAPE" in rows[0], rows[0]
