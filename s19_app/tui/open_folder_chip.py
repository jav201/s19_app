"""The folder entry state and the Reports dialog ``📂 Open <folder>/`` chip.

Since the top-menu design (CI-green inc-3) no main window mounts a folder
chip: the folder entry of the top menu bar opens the chip target of the active
chip window, and the only mounted ``OpenFolderChip`` is the one in the Reports
dialog title row. This module owns the shared pieces: ``folder_entry_state``
(name, target, dimmed, tooltip), ``open_chip_target`` (create, refuse a target
that is not a real folder inside the chip root, open once on the one seam in
``services.folder_open_service``) and ``announce_no_target`` (the plain-text
warning toast). A chip is never ``disabled``: a press with no target answers
with the toast instead of doing nothing.
"""
from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, List, NamedTuple, Optional

from textual.containers import Horizontal
from textual.widget import Widget
from textual.widgets import Button, Label

from ..utils import safe_text
from .services import folder_open_service
from .services.folder_open_service import (
    CHIP_FAMILIES,
    CHIP_FAMILY_SESSION,
    TOOLTIP_MISSING_FOLDER,
    TOOLTIP_NO_PROJECT,
    TOOLTIP_PROJECT_MISSING,
    chip_family_root,
    chip_label,
    create_chip_home,
    is_openable_chip_dir,
    resolve_chip_target,
)

if TYPE_CHECKING:
    from .app import S19TuiApp

#: The chip's base CSS class (styles.tcss) — the compact 1-tall borderless
#: ghost idiom the shipped chip buttons use.
CHIP_CLASS = "open-folder-chip"

#: The CSS class marking the dimmed (but still pressable) missing-target
#: state, and the disabled Reports-no-project look.
DIMMED_CLASS = "-dimmed"

#: The header-row container class seating the window title left and the
#: chip at the header-right (LLR-139.1's placement).
HEADER_ROW_CLASS = "db-screen-header"


#: The tooltip of a folder entry with no target (R-CHIP-001.14).
TOOLTIP_NO_TARGET = "Load or save a project to open its folder"


class FolderEntryState(NamedTuple):
    """What the folder entry and the Reports chip show for one family.

    Args:
        name (str): The entry name, without the folder glyph (``Open flows/``).
        target (Optional[Path]): The resolved chip target, or ``None``.
        dimmed (bool): True when the target is None or missing.
        tooltip (Optional[str]): The tooltip, or ``None`` when the target exists.
    """

    name: str
    target: Optional[Path]
    dimmed: bool
    tooltip: Optional[str]


def _glyphless(label: str) -> str:
    """Return ``label`` without the folder glyph and its space."""
    idx = label.find("Open ")
    return label[idx:] if idx >= 0 else label


def _resolve_family_target(app: "S19TuiApp", family: str) -> Optional[Path]:
    """Resolve ``family``'s chip target from the app's project, work area and base."""
    return resolve_chip_target(
        app.active_project_dir(),
        family=family,
        workarea=app.workarea,
        base_dir=app.base_dir,
    )


def folder_entry_state(app: "S19TuiApp", family: str) -> FolderEntryState:
    """
    Summary:
        The state of the folder entry (and the Reports chip) of one family:
        its name, target, dimmed flag and tooltip (R-CHIP-001.1, .2, .4, .6,
        .12, .13, .14).

    Args:
        app (S19TuiApp): The app holding the project, work area and base folder.
        family (str): One of ``folder_open_service.CHIP_FAMILIES``.

    Returns:
        FolderEntryState: ``dimmed`` when the target is None or missing; the
            tooltip is ``TOOLTIP_NO_TARGET`` for None, the project-missing,
            no-project or missing-folder text for a missing target, else None.

    Raises:
        None.

    Data Flow:
        - ``resolve_chip_target`` -> ``chip_label`` (glyph stripped) -> tooltip rules.

    Dependencies:
        Uses:
            - folder_open_service.resolve_chip_target / chip_label
        Used by:
            - OpenFolderChip.refresh_target
            - NavigationMixin._n1_folder_state / _refresh_folder_entry

    Example:
        >>> folder_entry_state(app, "flows").dimmed  # no project
        True
    """
    target = _resolve_family_target(app, family)
    name = _glyphless(chip_label(family, target))
    if target is None:
        return FolderEntryState(name, None, True, TOOLTIP_NO_TARGET)
    if _target_exists(target):
        return FolderEntryState(name, target, False, None)
    if family == CHIP_FAMILY_SESSION:
        tooltip = TOOLTIP_PROJECT_MISSING
    elif app.active_project_dir() is None:
        tooltip = TOOLTIP_NO_PROJECT
    else:
        tooltip = TOOLTIP_MISSING_FOLDER
    return FolderEntryState(name, target, True, tooltip)


def _target_exists(target: Path) -> bool:
    """
    Summary:
        Whether ``target`` exists, with a file-system error of the check
        counted as missing (R-CHIP-001.23, .24; E5 F-12). On Python 3.11
        ``Path.exists`` re-raises every ``OSError`` but ENOENT, ENOTDIR, EBADF
        and ELOOP, so an unsearchable project or a dropped network share
        would otherwise end the app on a window switch.

    Args:
        target (Path): The chip target to check.

    Returns:
        bool: ``True`` when the check succeeds and the path exists.

    Raises:
        None.

    Data Flow:
        - ``Path.exists`` -> ``False`` on ``OSError``.

    Dependencies:
        Uses:
            - pathlib.Path.exists
        Used by:
            - folder_entry_state, open_chip_target

    Example:
        >>> _target_exists(Path("/nonexistent"))
        False
    """
    try:
        return target.exists()
    except OSError:
        return False


def _toast(app: "S19TuiApp", text: str, severity: str = "information") -> None:
    """Post ``text`` as a plain-text toast and write it on the status line,
    control characters removed (R-CHIP-001.25; E5 F-13)."""
    text = safe_text(text).plain
    app.set_status(text)
    app.notify(text, severity=severity, markup=False)


def announce_no_target(app: "S19TuiApp", name: str) -> None:
    """
    Summary:
        Tell the operator that an entry has no target: the warning toast
        ``<name>: no active project — load a project first (p).`` as plain
        text, then the same text on the status line (R-CHIP-001.16, .18, .19).

    Args:
        app (S19TuiApp): The app that shows the toast and the status line.
        name (str): The entry name (``Open flows/``, ``Open project folder``).

    Returns:
        None

    Raises:
        None.

    Data Flow:
        - ``app.notify(..., severity="warning", markup=False)`` then ``app.set_status``.

    Dependencies:
        Uses:
            - S19TuiApp.notify / set_status
        Used by:
            - OpenFolderChip._open_target
            - NavigationMixin.on_top_menu_bar_folder_requested / action_open_project_folder

    Example:
        >>> announce_no_target(app, "Open flows/")
    """
    text = safe_text(f"{name}: no active project \u2014 load a project first (p).").plain
    app.notify(text, severity="warning", markup=False)
    app.set_status(text)


def _resolved(path: Path) -> Path:
    """Return ``path`` resolved, or ``path`` itself when it cannot be."""
    try:
        return path.resolve()
    except (OSError, RuntimeError):
        return path


def open_chip_target(app: "S19TuiApp", family: str) -> int:
    """
    Summary:
        The press path of a chip or folder entry: resolve the target, create
        a missing one (never for ``session``), refuse what is not a real
        folder inside the chip root, then make one call of the open seam with
        the resolved path the check accepted (R-CHIP-001.3, .7 to .11, .19,
        .22). Opened text and refusal go to the status line and to a plain
        toast; every failure lands on the status line.

    Args:
        app (S19TuiApp): The app holding the project, work area and base folder.
        family (str): One of ``folder_open_service.CHIP_FAMILIES``.

    Returns:
        int: ``1`` when the file manager was started, else ``0`` (a None
            target opens nothing and posts nothing: the caller answers).

    Raises:
        None: failures are shown on the status line.

    Data Flow:
        - ``resolve_chip_target`` -> ``create_chip_home`` (missing, not session)
          -> ``is_openable_chip_dir`` -> ``open_folder_in_file_manager(resolved,
          set_status=sink)`` where the sink writes the status line and the toast.

    Dependencies:
        Uses:
            - folder_open_service (resolve_chip_target, create_chip_home,
              chip_family_root, is_openable_chip_dir, open_folder_in_file_manager)
        Used by:
            - OpenFolderChip._open_target
            - NavigationMixin.on_top_menu_bar_folder_requested / action_open_project_folder

    Example:
        >>> open_chip_target(app, "flows")
        1
    """
    project_dir = app.active_project_dir()
    target = _resolve_family_target(app, family)
    if target is None:
        return 0
    if not _target_exists(target) and family != CHIP_FAMILY_SESSION:
        try:
            target = create_chip_home(
                project_dir,
                family=family,
                workarea=app.workarea,
                base_dir=app.base_dir,
            )
        except Exception as exc:
            app.set_status(f"Failed to create folder: {exc}")
            return 0
    root = chip_family_root(project_dir, app.base_dir)
    if not is_openable_chip_dir(target, root):
        _toast(
            app,
            f"Refused to open {_resolved(target)}: not a real folder inside {root.name}/",
            "warning",
        )
        return 0

    def sink(text: str) -> None:
        _toast(app, text, "warning" if text.startswith("Failed") else "information")

    try:
        opened = folder_open_service.open_folder_in_file_manager(
            _resolved(target),
            set_status=sink,
        )
    except Exception as exc:
        app.set_status(f"Failed to open folder: {exc}")
        return 0
    return 1 if opened else 0


class OpenFolderChip(Button):
    """One ``📂 Open <folder>/`` chip bound to an artifact family.

    Args:
        family (str): One of :data:`folder_open_service.CHIP_FAMILIES` —
            the window's artifact family (also the chip id suffix,
            ``#open_folder_<family>``).
        id_suffix (Optional[str]): Appended as ``_<suffix>`` to the id, for
            a second chip of a family already mounted elsewhere (the Check
            Editor's ``checks`` chip, D9 / LLR-148.4).

    The chip resolves its target and label on mount and on every
    project-context refresh (``S19TuiApp.update_project_labels``), so the
    dimmed state tracks project load/save without any per-screen wiring.
    """

    def __init__(self, family: str, *, id_suffix: Optional[str] = None) -> None:
        if family not in CHIP_FAMILIES:
            raise ValueError(f"unknown open-folder chip family: {family!r}")
        chip_id = f"open_folder_{family}"
        if id_suffix is not None:
            chip_id = f"{chip_id}_{id_suffix}"
        super().__init__(
            chip_label(family, None),
            id=chip_id,
            classes=CHIP_CLASS,
        )
        #: The artifact family this chip opens (one of ``CHIP_FAMILIES``).
        self.family = family

    # ------------------------------------------------------------------ #
    # Rendering state
    # ------------------------------------------------------------------ #

    def on_mount(self) -> None:
        """Resolve the target so the initial dimmed/tooltip state renders."""
        self.refresh_target()

    def refresh_target(self) -> None:
        """Re-read the family's folder entry state and re-render the chip.

        The label is the folder glyph plus the entry name, the ``-dimmed``
        class and the tooltip come from ``folder_entry_state``. The chip is
        never ``disabled``, so a press with no target reaches
        ``announce_no_target`` (R-CHIP-001.16).
        """
        state = folder_entry_state(self.app, self.family)
        self.label = f"\U0001F4C2 {state.name}"
        self.disabled = False
        self.set_class(state.dimmed, DIMMED_CLASS)
        self.tooltip = state.tooltip

    # ------------------------------------------------------------------ #
    # The press — resolve (create on offer) → open on the one seam
    # ------------------------------------------------------------------ #

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle this chip's own press (the message bubbles no further)."""
        if event.button is not self:
            return
        self._open_target()

    def _open_target(self) -> None:
        """Open the family's target, or answer that there is none.

        A target goes through ``open_chip_target``; no target goes through
        ``announce_no_target``; then the chip re-reads its state.
        """
        app = self.app
        state = folder_entry_state(app, self.family)
        if state.target is None:
            announce_no_target(app, state.name)
        else:
            open_chip_target(app, self.family)
        self.refresh_target()


def titled_header(
    title: str,
    chip: Optional[OpenFolderChip] = None,
    *,
    title_classes: str = "db-screen-title",
    help_button: Optional[Button] = None,
) -> Horizontal:
    """Build the window header row: the title left, the chip header-right.

    Args:
        title (str): The window title (author-constant chrome, never
            file-derived — C-17).
        chip (OpenFolderChip): The window's open-folder chip. ``None``
            for the windows without one (Memory Map / Flow Builder /
            A2L Explorer / Workspace) — the title row ships without it
            (batch-95 change 3).
        title_classes (str): The title label's classes — ``modal-title``
            for the Reports modal, ``db-screen-title`` (the default)
            everywhere else.
        help_button (Optional[Button]): The per-window ``?`` usage-help
            chip (batch-95 change 3, HLR-140) — seated BETWEEN the title
            label and the chip, so the chip stays the rightmost child
            (TC-703's placement assertion is unchanged).

    Returns:
        Horizontal: The ``.db-screen-header`` row seating all parts.
    """
    children: List[Widget] = [Label(title, classes=title_classes)]
    if help_button is not None:
        children.append(help_button)
    if chip is not None:
        children.append(chip)
    return Horizontal(
        *children,
        classes=HEADER_ROW_CLASS,
    )
