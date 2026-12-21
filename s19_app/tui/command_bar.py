"""Top command-bar widget for the s19tui Direction B "Rail + Command" view.

This module is the home for the Direction B command bar introduced by
batch-02-direction-b-restyle, increment 4:

  - ``PaletteEntry`` — the immutable description of one command-palette
    command (visible label + the ``S19TuiApp`` action id it dispatches);
  - ``CommandBar`` — now the PALETTE HOST and nothing else: a type-to-filter
    command palette (``Ctrl+K``, LLR-003.2 / LLR-003.3). batch-79 Inc-10
    (``HLR-118``) deleted ``#command_bar_row`` and with it the context labels,
    the find input (``/``) and the go-to input (``g``). The labels live on
    ``#status_context`` and the Loaded panel's project row (``HLR-120``); the
    keys act on the ACTIVE screen's own inputs (``HLR-119``).

The command bar is a presentational widget (s19_app CLAUDE.md TUI
architecture): it composes the palette and emits ``CommandBar.PaletteAction``
— and never calls the engine, parses an address, decodes a search string, or
writes to the log (LLR-004.6 / LLR-013.3). ``S19TuiApp`` owns the routing and
dispatches palette actions via ``run_action``. The ``Find`` / ``Goto`` messages
and their app-side adapters were deleted at batch-79 Inc-11 (``HLR-121``) once
Inc-9 re-homed the keys and Inc-10 deleted the inputs that posted them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.fuzzy import Matcher
from textual.message import Message
from textual.widgets import Input, Label, ListItem, ListView

from .insight_style import CYAN, DGRAY, VALUE
from .os_clipboard_input import OsClipboardInput

_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]")
_PALETTE_ROW_WIDTH = 58


def _scrub_plain(raw: str) -> str:
    """Strip 7-bit/8-bit CSI, OSC, and C0/DEL/C1 control sequences (C-17)."""
    cleaned = _ANSI_OSC_RE.sub("", str(raw))
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    return "".join(
        ch for ch in cleaned if ord(ch) >= 32 and ord(ch) != 127 and not (0x80 <= ord(ch) <= 0x9F)
    )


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
class PaletteEntry:
    """Immutable description of a single command-palette command.

    Summary:
        Pairs a human-readable command label with the ``S19TuiApp`` action
        id it dispatches, plus optional shortcut and group hints rendered in
        the palette row (LLR-003.2 parity, B1 Inc 2 R-TB1.9).

    Args:
        label (str): The text shown in the palette list and matched by the
            type-to-filter matcher.
        action (str): The action id passed to ``S19TuiApp.run_action``
            (e.g. ``"load_file"``, ``"show_screen('a2l')"``).
        shortcut (str): Optional keyboard shortcut hint (empty omits brackets).
        group (str): Optional concise category hint.

    Returns:
        None

    Data Flow:
        - Static data only; reads no engine state.

    Dependencies:
        Used by:
            - ``CommandBar`` (palette population and dispatch)

    Example:
        >>> PaletteEntry("Load file", "load_file").action
        'load_file'
    """

    label: str
    action: str
    shortcut: str = ""
    group: str = ""


def format_palette_row(entry: PaletteEntry, inner_width: int = _PALETTE_ROW_WIDTH) -> Text:
    """Build a C-17-safe single-line ``Text`` row for a palette command (R-TB1.9, R-TB1.12)."""
    width = max(0, int(inner_width))
    clean_label = _scrub_plain(entry.label)
    clean_group = _scrub_plain(entry.group).strip()
    clean_key = _scrub_plain(entry.shortcut).strip()
    key_token = f"[{clean_key}]" if clean_key else ""

    row = Text(no_wrap=True, overflow="crop", end="")
    if width == 0:
        return row

    if key_token and clean_group:
        right_parts = [(clean_group, DGRAY), ("  ", ""), (key_token, CYAN)]
    elif key_token:
        right_parts = [(key_token, CYAN)]
    elif clean_group:
        right_parts = [(clean_group, DGRAY)]
    else:
        right_parts = []

    right_width = sum(cell_len(part) for part, _ in right_parts)
    if right_parts and right_width + 2 < width:
        left_budget = width - right_width - 1
        left_fit = _fit_cells(clean_label, left_budget)
        gap = max(1, width - cell_len(left_fit) - right_width)
        row.append(left_fit, style=VALUE)
        row.append(" " * gap)
        for part, style in right_parts:
            if style:
                row.append(part, style=style)
            else:
                row.append(part)
        return row

    if key_token and cell_len(key_token) + 2 < width:
        left_budget = width - cell_len(key_token) - 1
        left_fit = _fit_cells(clean_label, left_budget)
        gap = max(1, width - cell_len(left_fit) - cell_len(key_token))
        row.append(left_fit, style=VALUE)
        row.append(" " * gap)
        row.append(key_token, style=CYAN)
        return row

    row.append(_fit_cells(clean_label, width), style=VALUE)
    return row


class CommandBar(Vertical):
    """Persistent top command bar — the command palette's host.

    Summary:
        Hosts the type-to-filter command palette (a trigger ``Input`` plus a
        ``ListView``), mounted above the rail and the workspace body and hidden
        until ``Ctrl+K`` opens it (LLR-003.1). The widget is presentational — it
        emits messages and never touches the engine.

        batch-79 Inc-10 (``HLR-118``) deleted the bar ROW this widget used to
        carry — the ``"›"`` prompt, the context labels, the find and go-to
        inputs — because each duplicated a per-screen surface, and the find in
        particular wrote into the workspace pane whatever screen was active.
        The widget itself and ``#command_bar_slot`` survive: the palette is the
        one surface with no per-screen equivalent.

    Args:
        palette_entries (tuple[PaletteEntry, ...]): The ordered command
            list shown in the palette. ``S19TuiApp`` builds this 1:1 from
            its ``BINDINGS`` so every action has a palette entry by
            construction (LLR-003.2).

    Returns:
        None

    Data Flow:
        - ``compose`` yields the hidden palette dropdown (trigger input +
          list). The bar row it used to yield is deleted (Inc-10).
        - Typing in the palette trigger filters the listed commands via tiered
          fuzzy matching (exact/prefix/substring ahead of looser subsequence
          hits, LLR-003.3 / R-U1.13) — pure view-side string matching.
        - Selecting or submitting a palette command posts
          ``CommandBar.PaletteAction``; the app does the routing.

    Dependencies:
        Uses:
            - ``PaletteEntry``
        Used by:
            - ``S19TuiApp.compose`` (mounted into ``#command_bar_slot``)

    Example:
        >>> bar = CommandBar((PaletteEntry("Quit", "quit"),))
        >>> bar.id
        'command_bar'
    """

    class PaletteAction(Message):
        """Posted when a palette command is chosen; carries its action id."""

        def __init__(self, action: str) -> None:
            super().__init__()
            self.action = action

    class PaletteDismissed(Message):
        """Posted when Escape dismisses ``#command_palette`` (R-U1.13)."""

    def __init__(self, palette_entries: tuple[PaletteEntry, ...]) -> None:
        super().__init__(id="command_bar")
        self._palette_entries = palette_entries
        #: The entries currently listed in the palette after the active
        #: type-to-filter (LLR-003.3); the full set until the user filters.
        self._visible_entries: tuple[PaletteEntry, ...] = palette_entries

    def compose(self) -> ComposeResult:
        # batch-79 Inc-10 (HLR-118): `#command_bar_row` is DELETED. It carried a
        # prompt glyph, the two context labels and a find/go-to input pair that
        # duplicated what each screen already owns — and worse than duplicated:
        # the bar's find wrote into the WORKSPACE pane regardless of which
        # screen was active (fixed at Inc-9, HLR-119).
        #
        # Nothing here was deleted before its replacement existed AND was
        # observed: the context labels moved to `#status_context` and the Loaded
        # panel's project row at Inc-7, the keys re-homed onto each screen's own
        # inputs at Inc-9, and the 14 test readers re-pointed at Inc-8 while all
        # three surfaces were live.
        #
        # `#command_palette` SURVIVES, and so do this widget and
        # `#command_bar_slot` — they exist to host it. That is why the CSS
        # deletion is `:66-103` and not `:55-102`: the two container rules sit
        # ABOVE the span and stay.
        with Vertical(id="command_palette", classes="hidden"):
            yield OsClipboardInput(
                placeholder="Command palette  (Esc close)",
                id="palette_input",
                compact=True,
            )
            yield ListView(id="palette_list")

    def on_mount(self) -> None:
        """Populate the palette list with the full command set on mount."""
        self._render_palette(self._palette_entries)

    def set_entries(self, entries: tuple[PaletteEntry, ...]) -> None:
        """Replace the command set dynamically, preserving any active filter when mounted (R-TB1.9)."""
        self._palette_entries = tuple(entries)
        if not self.is_mounted:
            self._visible_entries = self._palette_entries
            return
        try:
            current_filter = self.query_one("#palette_input", Input).value
        except Exception:
            current_filter = ""
        self._render_palette(self._current_filtered_entries(current_filter))

    def _render_palette(self, entries: tuple[PaletteEntry, ...]) -> None:
        """Rebuild the palette ``ListView`` rows synchronously from ``entries`` (R-U1.13, E3 F2).

        Args:
            entries (tuple[PaletteEntry, ...]): The (already filtered)
                commands to show, in order.

        Returns:
            None

        Data Flow:
            - Builds ``new_items`` first with row 0 highlighted when non-empty,
              or one disabled non-dispatchable ``"No matching commands"`` item
              when empty; clears and extends ``#palette_list``, then schedules
              ``_sync_palette_highlight`` after refresh so Textual's async
              ``AwaitRemove`` leaves row 0 highlighted cleanly.
        """
        palette_list = self.query_one("#palette_list", ListView)
        new_items: list[ListItem] = []
        if entries:
            for idx, entry in enumerate(entries):
                item = ListItem(Label(format_palette_row(entry), markup=False))
                item.data = entry.action
                if idx == 0:
                    item.highlighted = True
                new_items.append(item)
        else:
            empty_item = ListItem(
                Label("No matching commands", markup=False),
                disabled=True,
            )
            empty_item.data = None
            new_items.append(empty_item)
        palette_list.clear()
        palette_list.extend(new_items)
        self._visible_entries = entries
        self.call_after_refresh(self._sync_palette_highlight)

    def _sync_palette_highlight(self, waits: int = 4) -> None:
        """Reconcile ``#palette_list`` index and visual highlight after async clear (E3 F2)."""
        try:
            palette_list = self.query_one("#palette_list", ListView)
        except Exception:
            return
        if not self._visible_entries:
            palette_list.index = None
            return
        nodes = [n for n in palette_list.children if not n.disabled]
        if len(nodes) != len(self._visible_entries):
            if waits > 0:
                self.call_after_refresh(self._sync_palette_highlight, waits - 1)
            return
        idx = palette_list.index
        if idx is None or idx < 0 or idx >= len(nodes):
            idx = 0
            palette_list.index = 0
        for i, node in enumerate(nodes):
            node.highlighted = i == idx

    def open_palette(self) -> None:
        """Show the palette dropdown and focus its filter input (LLR-004.3, E5-2)."""
        self.query_one("#command_palette").remove_class("hidden")
        palette_input = self.query_one("#palette_input", Input)
        with palette_input.prevent(Input.Changed):
            palette_input.value = ""
        self._render_palette(self._palette_entries)
        palette_input.focus()

    def close_palette(self) -> None:
        """Hide the palette dropdown."""
        self.query_one("#command_palette").add_class("hidden")

    @property
    def palette_is_open(self) -> bool:
        """Return True while the palette dropdown is visible."""
        return not self.query_one("#command_palette").has_class("hidden")

    def visible_palette_labels(self) -> list[str]:
        """Return the labels currently listed in the palette (post-filter)."""
        return [entry.label for entry in self._visible_entries]

    def visible_palette_actions(self) -> list[str]:
        """Return the action ids currently listed in the palette (post-filter)."""
        return [entry.action for entry in self._visible_entries]

    def on_key(self, event: events.Key) -> None:
        """Handle Escape dismiss and Down/Up list highlight stepping while open (R-U1.13, E3 F9)."""
        if not self.palette_is_open:
            return
        if event.key == "escape":
            event.stop()
            event.prevent_default()
            self.close_palette()
            self.post_message(self.PaletteDismissed())
            return
        if event.key in ("down", "up"):
            event.stop()
            event.prevent_default()
            count = len(self._visible_entries)
            if count == 0:
                return
            palette_list = self.query_one("#palette_list", ListView)
            cur = palette_list.index
            if cur is None or cur < 0 or cur >= count:
                cur = 0
            step = 1 if event.key == "down" else -1
            nxt = (cur + step) % count
            palette_list.index = nxt
            nodes = [n for n in palette_list.children if not n.disabled]
            if len(nodes) == count:
                for i, node in enumerate(nodes):
                    node.highlighted = i == nxt

    def on_input_changed(self, event: Input.Changed) -> None:
        """Filter the palette command list as the user types (LLR-003.3 / R-U1.13)."""
        if event.input.id != "palette_input":
            return
        event.stop()
        self._render_palette(self._current_filtered_entries(event.value))

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Route a submitted palette input to an app message (R-U1.13, E3 F8).

        batch-79 Inc-11 (``HLR-121``): the ``#find_input`` and
        ``#cmdbar_goto_input`` branches are gone with the inputs themselves
        (Inc-10) and the ``Find`` / ``Goto`` messages they posted. Only the
        palette branch remains, because only the palette survived.
        """
        if event.input.id == "palette_input":
            event.stop()
            visible = self._current_filtered_entries(event.value)
            if not visible:
                return
            idx = 0
            if visible == self._visible_entries:
                cur = self.query_one("#palette_list", ListView).index
                if isinstance(cur, int) and 0 <= cur < len(visible):
                    idx = cur
            self._dispatch_palette_entry(visible[idx])

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        """Dispatch the chosen palette command via a ``PaletteAction`` message."""
        if event.list_view.id != "palette_list":
            return
        event.stop()
        if event.item is None:
            return
        action = getattr(event.item, "data", None)
        if isinstance(action, str):
            self.close_palette()
            self.post_message(self.PaletteAction(action))

    @staticmethod
    def _score_palette_entry(
        needle_low: str,
        matcher: Matcher,
        entry: PaletteEntry,
        index: int,
    ) -> tuple[int, float, int] | None:
        """Score one palette entry deterministically by (tier, -score, index) (E3 F7/F8/F12)."""
        lbl_low = entry.label.lower()
        if lbl_low == needle_low:
            return (0, 0.0, index)
        if lbl_low.startswith(needle_low):
            return (1, 0.0, index)
        if needle_low in lbl_low:
            return (2, 0.0, index)
        score = matcher.match(entry.label)
        if score > 0:
            return (3, -float(score), index)
        return None

    def _current_filtered_entries(self, filter_text: str) -> tuple[PaletteEntry, ...]:
        """Return palette entries matching ``filter_text`` via tiered fuzzy ranking (E3 F7/F12)."""
        needle = filter_text.strip()
        if not needle:
            return self._palette_entries
        needle_low = needle.lower()
        matcher = Matcher(needle, case_sensitive=False)
        ranked: list[tuple[tuple[int, float, int], PaletteEntry]] = []
        for idx, entry in enumerate(self._palette_entries):
            key = self._score_palette_entry(needle_low, matcher, entry, idx)
            if key is not None:
                ranked.append((key, entry))
        ranked.sort(key=lambda pair: pair[0])
        return tuple(entry for _, entry in ranked)

    def _dispatch_palette_entry(self, entry: PaletteEntry) -> None:
        """Close the palette and post the entry's action for the app to run."""
        self.close_palette()
        self.post_message(self.PaletteAction(entry.action))
