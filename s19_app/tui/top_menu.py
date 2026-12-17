"""Grouped 1-row top menubar and floating overlay dropdown widget (Navigation N1).

Presentational widget layer (C-7 pure: no engine or service imports, no raw
``#RRGGBB`` hex literals). Defines the canonical 4-group, 12-screen taxonomy
matching ``S19TuiApp.SCREEN_CONTAINER_IDS`` 1-to-1:

  - ``Work``      (Alt+1): Workspace [1], Issues Report [5]
  - ``Inspect``   (Alt+2): A2L Explorer [2], MAC View [3], Memory Map [4], A2B Diff [7]
  - ``Calibrate`` (Alt+3): Patch Editor [6], Check Editor [=], Checks [9], CRC Designer [0]
  - ``Flows``     (Alt+4): Flow Builder [8], Flow Execution
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Mapping, Optional

from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.widgets import Button, Static

from .insight_style import CYAN, DGRAY, GREEN, VALUE

_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]")

#: Compact menubar threshold (viewport columns; < 100 switches to 80-col compact layout).
_COMPACT_WIDTH_THRESHOLD = 100

#: Compact group button labels used below ``_COMPACT_WIDTH_THRESHOLD`` cols (R-U1.8.2).
_COMPACT_GROUP_LABELS: dict[str, str] = {
    "work": "Work",
    "inspect": "Inspect",
    "calibrate": "Calib",
    "flows": "Flows",
}

#: Horizontal offset (columns) for anchoring each group's floating dropdown.
GROUP_DROPDOWN_OFFSETS: dict[str, int] = {
    "work": 1,
    "inspect": 13,
    "calibrate": 27,
    "flows": 43,
}


def _scrub_plain(raw: str) -> str:
    """Strip ANSI OSC, 7-bit/8-bit CSI sequences, and C0/DEL/C1 controls (C-17)."""
    cleaned = _ANSI_OSC_RE.sub("", str(raw))
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    return "".join(
        ch for ch in cleaned if ord(ch) >= 32 and ord(ch) != 127 and not (0x80 <= ord(ch) <= 0x9F)
    )


#: Usable inner cells of a ``TopDropdown`` button row (width 44 - border 2 - padding 2 - Button line-pad 2).
_DROPDOWN_ROW_WIDTH = 38


def _fit_cells(raw: str, max_cells: int) -> str:
    """Clamp ``raw`` to at most ``max_cells`` terminal cells using ``cell_len``."""
    if max_cells <= 0:
        return ""
    if cell_len(raw) <= max_cells:
        return raw
    if max_cells == 1:
        return "…"
    budget = max_cells - 1
    out: list[str] = []
    used = 0
    for ch in raw:
        w = cell_len(ch)
        if used + w > budget:
            break
        out.append(ch)
        used += w
    return "".join(out) + "…"


@dataclass(frozen=True)
class NavScreen:
    """Immutable metadata for one navigable Direction B screen in the N1 menubar."""

    key: str
    glyph: str
    label: str
    short: str
    shortcut: str
    group: str
    badge: str = ""


@dataclass(frozen=True)
class NavGroup:
    """Immutable metadata for one top-level N1 menubar group."""

    id: str
    label: str
    glyph: str
    hotkey: str
    screens: tuple[NavScreen, ...]


@dataclass(frozen=True)
class NavAction:
    """Immutable metadata for a sub-view quick-action exposed in a group dropdown."""

    action_id: str
    group: str
    glyph: str
    label: str
    hint: str = ""


#: Canonical 4-group taxonomy matching S19TuiApp.SCREEN_CONTAINER_IDS 1-to-1 (R-NAV-N1.1).
NAV_GROUPS: tuple[NavGroup, ...] = (
    NavGroup(
        id="work",
        label="Work",
        glyph="◫",
        hotkey="Alt+1",
        screens=(
            NavScreen("workspace", "◫", "Workspace", "Workspace", "1", "work"),
            NavScreen("issues", "!", "Issues Report", "Issues", "5", "work"),
        ),
    ),
    NavGroup(
        id="inspect",
        label="Inspect",
        glyph="≡",
        hotkey="Alt+2",
        screens=(
            NavScreen("a2l", "≡", "A2L Explorer", "A2L", "2", "inspect"),
            NavScreen("mac", "◉", "MAC View", "MAC", "3", "inspect"),
            NavScreen("map", "▤", "Memory Map", "Mem Map", "4", "inspect"),
            NavScreen("diff", "⏚", "A2B Diff", "A2B Diff", "7", "inspect"),
        ),
    ),
    NavGroup(
        id="calibrate",
        label="Calibrate",
        glyph="✎",
        hotkey="Alt+3",
        screens=(
            NavScreen("patch", "✎", "Patch Editor", "Patch Editor", "6", "calibrate"),
            NavScreen("check_editor", "✓", "Check Editor", "Check Editor", "=", "calibrate"),
            NavScreen("checks", "▪", "Checks", "Checks", "9", "calibrate"),
            NavScreen("crc_designer", "⊕", "CRC Designer", "CRC", "0", "calibrate"),
        ),
    ),
    NavGroup(
        id="flows",
        label="Flows",
        glyph="✦",
        hotkey="Alt+4",
        screens=(
            NavScreen("flow", "✦", "Flow Builder", "Flow Builder", "8", "flows"),
            NavScreen("flow_execution", "▸", "Flow Execution", "Flow Exec", "]", "flows"),
        ),
    ),
)

SCREEN_BY_KEY: dict[str, NavScreen] = {
    sc.key: sc for grp in NAV_GROUPS for sc in grp.screens
}
GROUP_BY_ID: dict[str, NavGroup] = {grp.id: grp for grp in NAV_GROUPS}
ALL_SCREENS: tuple[NavScreen, ...] = tuple(sc for grp in NAV_GROUPS for sc in grp.screens)

#: Quick sub-view actions exposed inside N1 group dropdowns without altering NAV_GROUPS 1:1 parity.
NAV_GROUP_ACTIONS: tuple[NavAction, ...] = (
    NavAction("operations", "work", "◈", "Operations", "Bulk ops"),
    NavAction("viewer_settings", "work", "≡", "Viewer settings", "Page sizes"),
    NavAction("full_cal_compare", "inspect", "★", "Full Cal Set", "S19+A2L+MAC"),
    NavAction("import_cdfx", "calibrate", "⇩", "Import CDFX", "CDFX->Patch"),
    NavAction("split_join", "calibrate", "⊞", "Split / Join", "Export ranges"),
    NavAction("reports_hub", "flows", "▤", "Reports Hub", "9 reports"),
)


def format_dropdown_screen_row(
    sc: NavScreen,
    *,
    is_current: bool,
    badge: str = "",
    inner_width: int = _DROPDOWN_ROW_WIDTH,
) -> Text:
    """Build a C-17-safe flush-left / right-key ``Text`` row for a ``TopDropdown`` screen item.

    Uses weight hierarchy only (bold label, regular inherited fg on badge/key) so
    focused and hovered buttons preserve >= 4.5:1 WCAG contrast on ``$accent-calm``.
    """
    width = max(0, int(inner_width))
    mark = "▸ " if is_current else "  "
    clean_glyph = _scrub_plain(sc.glyph)
    clean_label = _scrub_plain(sc.label)
    clean_key = _scrub_plain(sc.shortcut).strip()
    clean_badge = _scrub_plain(badge).strip() if badge else ""
    key_token = f"[{clean_key}]" if clean_key else ""

    row = Text(no_wrap=True, overflow="crop", end="")
    if width == 0:
        return row

    prefix = f"{mark}{clean_glyph} "
    right_w = cell_len(key_token)
    left_budget = max(0, width - right_w - (1 if right_w else 0))
    prefix_fit = _fit_cells(prefix, left_budget)
    rem_left = max(0, left_budget - cell_len(prefix_fit))
    label_fit = _fit_cells(clean_label, rem_left)
    rem_badge = max(0, rem_left - cell_len(label_fit))

    badge_part = ""
    if clean_badge and rem_badge >= 4:
        badge_part = " · " + _fit_cells(clean_badge, rem_badge - 3)

    row.append(prefix_fit)
    row.append(label_fit, style="bold")
    if badge_part:
        row.append(badge_part)

    used = cell_len(prefix_fit) + cell_len(label_fit) + cell_len(badge_part)
    if key_token and width > used:
        gap = max(1, width - used - right_w)
        if used + gap + right_w <= width:
            row.append(" " * gap)
            row.append(key_token)
        else:
            row.append(" " * max(0, width - used))
    elif width > used:
        row.append(" " * (width - used))
    return row


def format_dropdown_action_row(
    act: NavAction,
    *,
    hint_override: Optional[str] = None,
    inner_width: int = _DROPDOWN_ROW_WIDTH,
) -> Text:
    """Build a C-17-safe flush-left / right-hint ``Text`` row for a ``TopDropdown`` action item.

    Uses weight hierarchy only (bold action name, regular inherited fg on hint) so
    focused and hovered buttons preserve >= 4.5:1 WCAG contrast on ``$accent-calm``.
    """
    width = max(0, int(inner_width))
    clean_glyph = _scrub_plain(act.glyph)
    clean_label = _scrub_plain(act.label)
    raw_hint = act.hint if hint_override is None else hint_override
    clean_hint = _scrub_plain(raw_hint).strip() if raw_hint else ""

    row = Text(no_wrap=True, overflow="crop", end="")
    if width == 0:
        return row

    prefix = f"  {clean_glyph} "
    max_hint = max(0, width - cell_len(prefix) - min(cell_len(clean_label), 12) - 2)
    hint_fit = _fit_cells(clean_hint, max_hint) if (clean_hint and max_hint > 0) else ""
    right_w = cell_len(hint_fit)
    left_budget = max(0, width - right_w - (1 if right_w else 0))
    prefix_fit = _fit_cells(prefix, left_budget)
    label_fit = _fit_cells(clean_label, max(0, left_budget - cell_len(prefix_fit)))

    row.append(prefix_fit)
    row.append(label_fit, style="bold")
    used = cell_len(prefix_fit) + cell_len(label_fit)
    if hint_fit and used + 1 + right_w <= width:
        row.append(" " * (width - used - right_w))
        row.append(hint_fit)
    elif width > used:
        row.append(" " * (width - used))
    return row


def group_for_screen(screen_key: str) -> NavGroup:
    """Return the ``NavGroup`` owning ``screen_key`` (falling back to Work)."""
    sc = SCREEN_BY_KEY.get(screen_key)
    if sc is not None:
        return GROUP_BY_ID[sc.group]
    return NAV_GROUPS[0]


class TopMenuBar(Horizontal):
    """Single-row grouped top menubar replacing the 22-col left rail and title banner."""

    DEFAULT_CSS = """
    TopMenuBar {
        height: 1;
        width: 100%;
        padding: 0 1;
    }
    TopMenuBar .n1-menu-btn {
        width: auto;
        min-width: 8;
        height: 1;
        border: none;
        padding: 0 1;
        margin-right: 1;
    }
    TopMenuBar #n1_crumb {
        width: 1fr;
        height: 1;
        padding: 0 1;
        text-wrap: nowrap;
        text-overflow: ellipsis;
    }
    TopMenuBar .n1-util {
        width: auto;
        min-width: 3;
        height: 1;
        border: none;
        padding: 0 1;
        margin-left: 1;
    }
    TopMenuBar.-compact {
        padding: 0;
    }
    TopMenuBar.-compact .n1-menu-btn {
        min-width: 0;
        padding: 0 1;
        margin-right: 0;
    }
    TopMenuBar.-compact .n1-util {
        min-width: 0;
        padding: 0 1;
        margin-left: 0;
    }
    """

    class GroupToggled(Message):
        """Posted when a top-level menu group button is pressed."""

        def __init__(self, group_id: str) -> None:
            super().__init__()
            self.group_id = group_id

    class HelpRequested(Message):
        """Posted when the ``? Help`` utility button is pressed."""

    class FolderRequested(Message):
        """Posted when the active screen's ``Open <folder>/`` button is pressed."""

    def compose(self) -> ComposeResult:
        for grp in NAV_GROUPS:
            btn = Button(
                Text(f"{grp.glyph} {grp.label} ▾"),
                id=f"n1_grp_{grp.id}",
                classes="n1-menu-btn",
                compact=True,
            )
            btn.can_focus = False
            yield btn
        yield Static("", id="n1_crumb", markup=False)
        help_btn = Button(Text("? Help"), id="n1_help", classes="n1-util", compact=True)
        help_btn.can_focus = False
        yield help_btn
        folder_btn = Button(Text(""), id="n1_folder", classes="n1-util", compact=True)
        folder_btn.can_focus = False
        folder_btn.display = False
        yield folder_btn

    def _is_compact_width(self, width_override: Optional[int] = None) -> bool:
        """Return True when padding-invariant bar width is strictly below 100 cols (E3 F3)."""
        width = width_override if (width_override is not None and width_override > 0) else self.outer_size.width
        if width <= 0 and self.is_attached:
            width = self.app.size.width
        return 0 < width < _COMPACT_WIDTH_THRESHOLD

    def on_resize(self, event: events.Resize) -> None:
        """Re-sync compact vs wide labels when crossing the 100-col threshold (E3 F3)."""
        if not hasattr(self, "_last_active"):
            return
        open_grp = getattr(self, "_last_open", None)
        if open_grp and self.is_attached and event.size.width > 0:
            base_x = min(
                GROUP_DROPDOWN_OFFSETS.get(open_grp, 1),
                max(0, event.size.width - 44),
            )
            for dd in self.app.query("#n1_dropdown"):
                if dd.has_class("-open"):
                    dd.styles.offset = (base_x, 1)
        want_compact = self._is_compact_width(event.size.width)
        if want_compact != self.has_class("-compact"):
            self.sync(
                self._last_active,
                getattr(self, "_last_open", None),
                badges=getattr(self, "_last_badges", None),
                folder_label=getattr(self, "_last_folder", None),
                subview=getattr(self, "_last_subview", None),
                _width_override=event.size.width,
            )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid.startswith("n1_grp_"):
            event.stop()
            self.post_message(self.GroupToggled(bid[len("n1_grp_"):]))
        elif bid == "n1_help":
            event.stop()
            self.post_message(self.HelpRequested())
        elif bid == "n1_folder":
            event.stop()
            self.post_message(self.FolderRequested())

    def sync(
        self,
        active_screen: str,
        open_group: Optional[str],
        badges: Optional[Mapping[str, str]] = None,
        folder_label: Optional[str] = None,
        subview: Optional[str] = None,
        *,
        _width_override: Optional[int] = None,
    ) -> None:
        """Synchronize active/open group highlights, breadcrumb, sub-view, live badge, and folder chip."""
        self._last_active = active_screen
        self._last_open = open_group
        self._last_badges = dict(badges) if badges else None
        self._last_folder = folder_label
        self._last_subview = subview

        compact = self._is_compact_width(_width_override)
        self.set_class(compact, "-compact")

        clean_sub = _scrub_plain(subview).strip() if subview else ""
        if clean_sub == "Reports Hub":
            act_grp = GROUP_BY_ID["flows"]
        elif active_screen == "split_join":
            act_grp = GROUP_BY_ID["calibrate"]
        else:
            act_grp = group_for_screen(active_screen)
        sc = SCREEN_BY_KEY.get(active_screen)
        for grp in NAV_GROUPS:
            grp_lbl = (
                _COMPACT_GROUP_LABELS.get(grp.id, grp.label)
                if compact
                else f"{grp.glyph} {grp.label} ▾"
            )
            for btn in self.query(f"#n1_grp_{grp.id}"):
                btn.label = Text(grp_lbl)
                btn.set_class(grp.id == act_grp.id and open_group != grp.id, "-active-grp")
                btn.set_class(open_group == grp.id, "-open-grp")

        crumb = Text()
        crumb.append("│ ", style=DGRAY)
        if clean_sub == "Reports Hub":
            crumb.append("▤ Reports Hub", style=f"bold {VALUE}")
        elif active_screen == "split_join":
            sj_name = "Split / Join" if compact else "Split / Join / Export"
            crumb.append(f"⊞ {sj_name}", style=f"bold {VALUE}")
        elif sc is not None:
            sc_name = sc.short if compact else sc.label
            crumb.append(f"{sc.glyph} {sc_name}", style=f"bold {VALUE}")
            if clean_sub:
                crumb.append(" › ", style=DGRAY)
                crumb.append(clean_sub, style=f"bold {CYAN}")
            if not compact:
                raw_badge = (badges or {}).get(sc.key, "")
                clean_badge = _scrub_plain(raw_badge).strip() if raw_badge else ""
                if clean_badge:
                    badge_style = GREEN if "staged" in clean_badge.lower() else CYAN
                    crumb.append("  · ", style=DGRAY)
                    crumb.append(clean_badge, style=badge_style)
        if not compact:
            crumb.append("   Alt+1..4 · ^K", style=DGRAY)
        for c in self.query("#n1_crumb"):
            c.update(crumb)

        help_lbl = "?" if compact else "? Help"
        for btn in self.query("#n1_help"):
            btn.label = Text(help_lbl)

        clean_folder = _scrub_plain(folder_label).strip() if folder_label else ""
        if compact and clean_folder:
            clean_folder = clean_folder.removeprefix("Open ").strip() or clean_folder
        for btn in self.query("#n1_folder"):
            if clean_folder:
                if btn.label.plain != clean_folder:
                    # Button.label repaints without a relayout: re-measure the width.
                    btn.label = Text(clean_folder)
                    btn.refresh(layout=True)
                btn.display = True
            else:
                btn.display = False

    def set_folder_state(self, dimmed: bool, tooltip: Optional[str]) -> None:
        """
        Summary:
            Set or clear the ``-dimmed`` class and the tooltip of ``#n1_folder``
            (R-CHIP-001.4, R-CHIP-001.14). ``sync`` leaves both alone, so a
            resize re-sync keeps them.

        Args:
            dimmed (bool): Whether the folder entry shows the dimmed style.
            tooltip (Optional[str]): The tooltip text, or ``None`` for none.

        Returns:
            None

        Raises:
            None.

        Data Flow:
            - ``#n1_folder`` ``set_class("-dimmed")`` and ``tooltip``.

        Dependencies:
            Used by:
                - ``NavigationMixin._sync_top_menu``

        Example:
            >>> bar.set_folder_state(True, "Load or save a project to open its folder")
        """
        for btn in self.query("#n1_folder"):
            btn.set_class(dimmed, "-dimmed")
            btn.tooltip = tooltip

    def note_folder_targets(self, has_target: Mapping[str, bool]) -> tuple[str, ...]:
        """
        Summary:
            Keep the last family -> has-target mapping on the widget and give
            the families whose target was there on the last call and is gone
            now (R-CHIP-001.5). The first call gives an empty tuple.

        Args:
            has_target (Mapping[str, bool]): Whether each family has a target now.

        Returns:
            tuple[str, ...]: The families that lost their target, in the order
                of ``has_target``.

        Raises:
            None.

        Data Flow:
            - Compares ``has_target`` with ``self._last_folder_targets``, then stores it.

        Dependencies:
            Used by:
                - ``NavigationMixin._refresh_folder_entry``

        Example:
            >>> bar.note_folder_targets({"flows": True})
            ()
        """
        previous = getattr(self, "_last_folder_targets", None)
        self._last_folder_targets = dict(has_target)
        if previous is None:
            return ()
        return tuple(
            family for family, present in has_target.items()
            if not present and previous.get(family, False)
        )

    def set_subview(self, subview: Optional[str]) -> None:
        """Update only the active sub-view segment in the live breadcrumb."""
        self.sync(
            getattr(self, "_last_active", "workspace"),
            getattr(self, "_last_open", None),
            badges=getattr(self, "_last_badges", None),
            folder_label=getattr(self, "_last_folder", None),
            subview=subview,
        )


class TopDropdown(Vertical):
    """Floating overlay dropdown menu anchored beneath the open menubar group."""

    DEFAULT_CSS = """
    TopDropdown {
        layer: overlay;
        display: none;
        width: 44;
        height: auto;
        padding: 0 1;
        offset: 1 1;
    }
    TopDropdown.-open {
        display: block;
    }
    TopDropdown .n1-hidden {
        display: none;
    }
    TopDropdown .n1-drop-item {
        width: 100%;
        height: 1;
        border: none;
        content-align: left middle;
        text-align: left;
        text-wrap: nowrap;
        text-overflow: clip;
        padding: 0;
    }
    """

    class ScreenSelected(Message):
        """Posted when a screen item inside the floating dropdown is pressed."""

        def __init__(self, screen_key: str) -> None:
            super().__init__()
            self.screen_key = screen_key

    class ActionSelected(Message):
        """Posted when a quick sub-view action inside the floating dropdown is pressed."""

        def __init__(self, action_id: str) -> None:
            super().__init__()
            self.action_id = action_id

    class DismissRequested(Message):
        """Posted when Escape dismisses the open floating dropdown."""

    def compose(self) -> ComposeResult:
        for grp in NAV_GROUPS:
            for sc in grp.screens:
                yield Button(
                    format_dropdown_screen_row(sc, is_current=False),
                    id=f"n1_go_{sc.key}",
                    classes="n1-drop-item n1-hidden",
                    compact=True,
                )
            for act in NAV_GROUP_ACTIONS:
                if act.group == grp.id:
                    yield Button(
                        format_dropdown_action_row(act),
                        id=f"n1_act_{act.action_id}",
                        classes="n1-drop-item n1-drop-action n1-hidden",
                        compact=True,
                    )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid.startswith("n1_go_"):
            event.stop()
            self.post_message(self.ScreenSelected(bid[len("n1_go_"):]))
        elif bid.startswith("n1_act_"):
            event.stop()
            self.post_message(self.ActionSelected(bid[len("n1_act_"):]))

    def _visible_items(self) -> list[Button]:
        return [
            btn
            for btn in self.query(".n1-drop-item")
            if isinstance(btn, Button) and not btn.has_class("n1-hidden")
        ]

    def focus_active_or_first(self) -> None:
        """Focus the active screen's item if visible, otherwise the first visible item."""
        visible = self._visible_items()
        if not visible:
            return
        for btn in visible:
            if btn.has_class("-cur"):
                btn.focus()
                return
        visible[0].focus()

    def on_key(self, event: events.Key) -> None:
        if not self.has_class("-open"):
            return
        if event.key == "escape":
            event.stop()
            event.prevent_default()
            self.post_message(self.DismissRequested())
            return
        if event.key in ("down", "up"):
            visible = self._visible_items()
            if not visible:
                return
            event.stop()
            event.prevent_default()
            focused = self.app.focused if self.is_attached else None
            try:
                idx = visible.index(focused)  # type: ignore[arg-type]
            except ValueError:
                idx = -1 if event.key == "down" else 0
            delta = 1 if event.key == "down" else -1
            visible[(idx + delta) % len(visible)].focus()

    def sync_group(
        self,
        group_id: str,
        active_screen: str,
        badges: Optional[Mapping[str, str]] = None,
        action_hints: Optional[Mapping[str, str]] = None,
    ) -> None:
        """Update visible items, anchor offset, title, live badges, and action hints for ``group_id``."""
        grp = GROUP_BY_ID[group_id]
        base_x = GROUP_DROPDOWN_OFFSETS.get(group_id, 1)
        if self.is_attached and self.app.size.width > 0:
            base_x = min(base_x, max(0, self.app.size.width - 44))
        self.styles.offset = (base_x, 1)
        self.border_title = f"{grp.glyph} {grp.label.upper()} ({grp.hotkey})"
        self.border_subtitle = "Esc close · 1..0 direct"
        for g in NAV_GROUPS:
            for sc in g.screens:
                for btn in self.query(f"#n1_go_{sc.key}"):
                    show = g.id == group_id
                    is_cur = sc.key == active_screen
                    btn.set_class(not show, "n1-hidden")
                    btn.set_class(is_cur, "-cur")
                    raw_badge = (badges or {}).get(sc.key, "")
                    btn.label = format_dropdown_screen_row(
                        sc, is_current=is_cur, badge=raw_badge
                    )
        for act in NAV_GROUP_ACTIONS:
            for btn in self.query(f"#n1_act_{act.action_id}"):
                btn.set_class(act.group != group_id, "n1-hidden")
                hint_override = (action_hints or {}).get(act.action_id)
                btn.label = format_dropdown_action_row(
                    act, hint_override=hint_override
                )
