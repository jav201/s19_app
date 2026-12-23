"""Presentational Compare Hub header and M3 Synced Side-by-Side MAC Compare panel.

Wave 1, Increment 1.2 (verdict M3):
  - :class:`DiffHubHeader` — zero-extra-row header bar for ``#screen_diff``
    hosting the ``A2B Diff`` title beside three mode chips
    (``Images`` | ``A2L`` | ``MAC``), preserving ``AbDiffPanel``'s exact
    vertical row budget (``_DIFF_MIN_H = 29``).
  - :class:`MacComparePanel` — presentational M3 Synced Side-by-Side MAC
    comparison workbench. Uses :class:`OsClipboardInput` for all inputs
    (cross-platform Windows + Linux clipboard parity), lockstep synchronized
    ``DataTable`` panes for MAC A and MAC B with gap markers and offset delta
    column, a proportional status bar hero, a filter chip bar, and an inline
    raw-line/note footer.

Purity constraint (C-7): this module imports nothing from
``s19_app.tui.services`` or ``s19_app.tui.mac``. All parsing, comparison,
report generation, and OS clipboard writes are delegated to ``S19TuiApp`` via
messages (:class:`CompareRequested`, :class:`ReportRequested`,
:class:`CopyRequested`).
"""

from __future__ import annotations

from typing import Any, List, Optional, Sequence, Tuple

from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.message import Message
from textual.widgets import Button, DataTable, Label, Static

from ...utils import safe_text
from ..insight_style import (
    CYAN,
    DGRAY,
    GREEN,
    HILITE,
    LABEL,
    PURPLE,
    RED,
    VALUE,
    YELLOW,
)
from ..a2l_parameter_picker import ListFilterInput, filter_rows_by_query
from ..os_clipboard_input import OsClipboardInput
from .shared import TabChip

#: Mode keys for :class:`DiffHubHeader` (Images | A2L | MAC | Full Cal Set).
DIFF_HUB_MODES: Tuple[Tuple[str, str, str], ...] = (
    ("images", "diff_mode_images", "Images"),
    ("a2l", "diff_mode_a2l", "A2L"),
    ("mac", "diff_mode_mac", "MAC"),
    ("full_cal", "diff_mode_full_cal", "★ Full Cal Set"),
)

#: Panel width breakpoint below which compact borderless M3 mode activates.
_MAC_COMPARE_NARROW_COLS = 85

#: Panel width breakpoint below which MAC A/B tables stack vertically (R-TB3.9, E3 F-2).
_MAC_COMPARE_COMPACT_SPLIT_COLS = 110

#: Pairwise-distinct 1-cell greyscale-safe ramp glyphs across all 6 MAC classes (E3 F-6).
_MAC_HERO_GLYPH = {
    "parse_error": "█",
    "removed": "▀",
    "moved": "▓",
    "alias_changed": "▒",
    "added": "░",
    "unchanged": "·",
}

#: Filter keys in chip order.
_MAC_FILTER_CHIPS: Tuple[Tuple[str, str], ...] = (
    ("all", "All"),
    ("diffs", "Diffs"),
    ("moved", "Moved"),
    ("added", "Added"),
    ("removed", "Removed"),
    ("parse_error", "Errors"),
)

#: Status token -> (narrow 1-cell badge, Rich colour) — obeys TUI-GLYPH-01.
_STATUS_BADGE = {
    "parse_error": ("✗ ERR", f"bold {RED}"),
    "moved": ("◆ MOVE", f"bold {PURPLE}"),
    "alias_changed": ("▲ ALIAS", f"bold {YELLOW}"),
    "removed": ("✗ REM", f"bold {RED}"),
    "added": ("+ ADD", f"bold {GREEN}"),
    "unchanged": ("· SAME", LABEL),
}


def _fmt_addr(value: Optional[int]) -> str:
    return f"0x{value:08X}" if isinstance(value, int) else "-"


def _fmt_offset(offset: Optional[int]) -> str:
    if offset is None:
        return "-"
    if offset == 0:
        return "0"
    sign = "+" if offset > 0 else "-"
    return f"{sign}0x{abs(offset):X}"


def _clip(text: str, max_len: int) -> str:
    clean = safe_text(text).plain
    return clean if len(clean) <= max_len else clean[: max_len - 1] + "…"


class DiffHubHeader(Horizontal):
    """
    Summary:
        Zero-extra-row Compare Hub header for ``#screen_diff`` carrying the
        ``A2B Diff`` title beside three mode-switching :class:`TabChip`s
        (``Images`` | ``A2L`` | ``MAC``).

    Args:
        initial_mode (str): Active mode at startup (default ``"images"``).

    Returns:
        None

    Raises:
        None

    Data Flow:
        - Pressing a chip stops the ``Button.Pressed`` event and posts
          :class:`DiffHubHeader.ModeSelected` to ``S19TuiApp``.
        - ``S19TuiApp`` toggles visibility across the three mode panes and
          calls :meth:`set_active_mode` to update chip highlighting.

    Dependencies:
        Uses:
            - :class:`TabChip`
        Used by:
            - ``S19TuiApp._compose_screen_diff``
            - ``ChecksDiffMixin.on_diff_hub_header_mode_selected``

    Example:
        >>> hdr = DiffHubHeader()
        >>> hdr.active_mode
        'images'
    """

    class ModeSelected(Message):
        """Posted when the operator selects a Compare Hub mode chip."""

        def __init__(self, mode: str) -> None:
            super().__init__()
            self.mode = mode

    def __init__(self, initial_mode: str = "images") -> None:
        super().__init__(id="diff_hub_header", classes="diff-hub-bar")
        self.active_mode = initial_mode

    def compose(self) -> ComposeResult:
        """Yield the screen title label alongside the three Compare Hub mode chips."""
        yield Label("A2B Diff", classes="db-screen-title")
        for mode_key, chip_id, label in DIFF_HUB_MODES:
            cls = (
                "diff-mode-chip chip-selected"
                if mode_key == self.active_mode
                else "diff-mode-chip"
            )
            yield TabChip(label, id=chip_id, classes=cls, compact=True)

    def set_active_mode(self, mode: str) -> None:
        """
        Summary:
            Highlight the active mode chip without wiping Textual's internal
            ``-textual-compact`` class (``TUI-PY-01``).

        Args:
            mode (str): One of ``"images"``, ``"a2l"``, ``"mac"``.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Updates ``self.active_mode`` and toggles ``chip-selected`` on
              each of the three mode chips.

        Dependencies:
            Used by:
                - ``ChecksDiffMixin._set_diff_hub_mode``

        Example:
            >>> # header.set_active_mode("mac")
        """
        self.active_mode = mode
        for mode_key, chip_id, _label in DIFF_HUB_MODES:
            try:
                chip = self.query_one(f"#{chip_id}", TabChip)
            except Exception:
                continue
            chip.set_class(mode_key == mode, "chip-selected")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Translate a mode-chip press into :class:`ModeSelected`."""
        bid = event.button.id or ""
        for mode_key, chip_id, _label in DIFF_HUB_MODES:
            if bid == chip_id:
                event.stop()
                self.post_message(self.ModeSelected(mode_key))
                return


class MacComparePanel(Container):
    """
    Summary:
        Presentational **M3 Synced Side-by-Side** MAC comparison panel for the
        Rail #7 Compare Hub (``MAC`` tab). Composes two ``OsClipboardInput``
        source fields, Compare / Report / Copy-row controls, a 1-row filter
        chip strip, a proportional status-bar hero, lockstep synchronized
        ``MAC A`` and ``MAC B`` ``DataTable`` panes, and a 1-line raw-line
        diff bar.

    Args:
        None

    Returns:
        None

    Raises:
        None

    Data Flow:
        - Compare button -> :class:`CompareRequested` -> ``ChecksDiffMixin``
          calls ``mac_compare_service.compare_mac_files`` -> calls
          :meth:`render_comparison` (or :meth:`set_status` on refusal).
        - Report button -> :class:`ReportRequested` -> ``ChecksDiffMixin``
          calls ``artifact_diff_report_service.generate_mac_diff_report`` and
          ``generate_mac_diff_report_html``.
        - Copy row button / ``ctrl+c`` inside tables -> :class:`CopyRequested`
          -> ``ChecksDiffMixin`` routes to ``S19TuiApp.copy_to_clipboard``.

    Dependencies:
        Uses:
            - :class:`OsClipboardInput`
            - :func:`safe_text`
        Used by:
            - ``S19TuiApp._compose_screen_diff``
            - ``ChecksDiffMixin``

    Example:
        >>> panel = MacComparePanel()
        >>> panel.id
        'mac_compare_panel'
    """

    BINDINGS = [
        Binding("ctrl+c", "copy_highlighted_row", "Copy row", show=False),
    ]

    class CompareRequested(Message):
        """Posted when the operator presses Compare with MAC A / MAC B paths."""

        def __init__(self, path_a: str, path_b: str) -> None:
            super().__init__()
            self.path_a = path_a
            self.path_b = path_b

    class ReportRequested(Message):
        """Posted when the operator asks to export detailed MD + HTML MAC diff reports."""

        def __init__(self, dest_input: str) -> None:
            super().__init__()
            self.dest_input = dest_input

    class CopyRequested(Message):
        """Posted when the operator copies the highlighted MAC diff row."""

        def __init__(self, text: str) -> None:
            super().__init__()
            self.text = text

    def __init__(self) -> None:
        super().__init__(id="mac_compare_panel", classes="hidden")
        self._result: Any = None
        self._filter_key: str = "all"
        self._search_query: str = ""
        self._visible_rows: List[Any] = []
        self._selected_index: int = -1
        self._last_prefilled_a: Optional[str] = None
        self._syncing_cursor: bool = False
        self._panel_width: int = 0
        self._tag_clip_tier: int = 24
        self._pending_sync_rows: dict[str, List[int]] = {
            "mac_cmp_table_a": [],
            "mac_cmp_table_b": [],
        }

    def compose(self) -> ComposeResult:
        """Lay out the inline controls, filter chips, hero bar, and M3 synced tables."""
        yield Horizontal(
            Label("MAC A:", classes="mac-cmp-field-label"),
            OsClipboardInput(
                placeholder="path to baseline .mac",
                id="mac_cmp_path_a",
                compact=True,
            ),
            id="mac_cmp_row_a",
            classes="mac-cmp-input-row",
        )
        yield Horizontal(
            Label("MAC B:", classes="mac-cmp-field-label"),
            OsClipboardInput(
                placeholder="path to candidate .mac",
                id="mac_cmp_path_b",
                compact=True,
            ),
            id="mac_cmp_row_b",
            classes="mac-cmp-input-row",
        )
        yield Horizontal(
            Button("Compare", id="mac_cmp_run_button", compact=True),
            Button("Report", id="mac_cmp_report_button", compact=True),
            Button("Copy row", id="mac_cmp_copy_button", compact=True),
            OsClipboardInput(
                placeholder="report dir (no-project only)",
                id="mac_cmp_report_dest",
                compact=True,
            ),
            id="mac_cmp_action_row",
            classes="mac-cmp-action-row",
        )
        yield Horizontal(
            *[
                Button(
                    label,
                    id=f"mac_cmp_f_{key}",
                    classes=(
                        "mac-cmp-filter-chip -selected"
                        if key == self._filter_key
                        else "mac-cmp-filter-chip"
                    ),
                    compact=True,
                )
                for key, label in _MAC_FILTER_CHIPS
            ],
            ListFilterInput(
                placeholder="filter symbol or paste list",
                id="mac_cmp_search",
                compact=True,
            ),
            id="mac_cmp_filter_row",
        )
        hero = Static(
            "Enter two .mac file paths above and press Compare.",
            id="mac_cmp_hero",
            markup=False,
        )
        hero.border_title = "MAC COMPARE — SYNCED SIDE-BY-SIDE"
        yield hero
        yield Static(
            "Select two .mac files and press Compare.",
            id="mac_cmp_status",
            classes="sev-info",
            markup=False,
        )
        pane_a = Container(
            DataTable(id="mac_cmp_table_a", cursor_type="row"),
            id="mac_cmp_pane_a",
            classes="mac-cmp-pane",
        )
        pane_a.border_title = "MAC A (BASELINE)"
        pane_b = Container(
            DataTable(id="mac_cmp_table_b", cursor_type="row"),
            id="mac_cmp_pane_b",
            classes="mac-cmp-pane",
        )
        pane_b.border_title = "MAC B (CANDIDATE) + OFFSET"
        yield Horizontal(pane_a, pane_b, id="mac_cmp_split")
        yield Static(
            "Highlight a row to inspect raw MAC A / MAC B lines and notes.",
            id="mac_cmp_row_note",
            markup=False,
        )

    def on_mount(self) -> None:
        """Install fixed DataTable columns once at mount."""
        table_a = self.query_one("#mac_cmp_table_a", DataTable)
        if not table_a.columns:
            table_a.add_columns("Line", "Tag", "Address A")
        table_b = self.query_one("#mac_cmp_table_b", DataTable)
        if not table_b.columns:
            table_b.add_columns("Line", "Tag", "Address B", "Offset")
        self._apply_width_class(self.size.width)

    def on_resize(self, event: events.Resize) -> None:
        """Toggle compact/narrow regimes, repaint hero, and refresh table clip on tier change."""
        prev_tier = self._tag_clip_tier
        self._apply_width_class(event.size.width)
        if self._result is not None:
            self.query_one("#mac_cmp_hero", Static).update(self._render_hero(self._result))
            if self._tag_clip_tier != prev_tier:
                self._populate_tables()

    def _apply_width_class(self, width: int) -> None:
        if width <= 0:
            return
        self._panel_width = width
        self._tag_clip_tier = 20 if _MAC_COMPARE_COMPACT_SPLIT_COLS <= width < 140 else 24
        self.set_class(width < _MAC_COMPARE_NARROW_COLS, "mac-cmp-narrow")
        self.set_class(width < _MAC_COMPARE_COMPACT_SPLIT_COLS, "-compact-split")

    def prefill_path_a(self, path_text: Optional[str]) -> None:
        """
        Summary:
            Synchronize the MAC A input with the active loaded MAC path.
            Blank inputs and inputs still holding the previous auto-prefilled
            path update on reload and clear on unload; operator-typed paths
            stay untouched.

        Args:
            path_text (Optional[str]): Active ``.mac`` path, or ``None`` when
                no MAC is loaded.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Called by ``ChecksDiffMixin._sync_compare_hub_prefills`` on tab
              activation and artifact load/unload.

        Dependencies:
            Used by:
                - ``ChecksDiffMixin._sync_compare_hub_prefills``

        Example:
            >>> # panel.prefill_path_a("examples/case_01_basic_valid/firmware.mac")
        """
        inp = self.query_one("#mac_cmp_path_a", OsClipboardInput)
        cleaned = path_text.strip() if isinstance(path_text, str) else ""
        cur = inp.value.strip()
        if cleaned:
            if not cur or (
                self._last_prefilled_a is not None and cur == self._last_prefilled_a
            ):
                inp.value = cleaned
                self._last_prefilled_a = cleaned
        elif self._last_prefilled_a is not None and cur == self._last_prefilled_a:
            inp.value = ""
            self._last_prefilled_a = None

    def has_comparison(self) -> bool:
        """Return True when a non-refused MAC comparison result is currently rendered."""
        return self._result is not None and not getattr(self._result, "refused", True)

    def set_status(self, message: str, css_class: str = "sev-info") -> None:
        """
        Summary:
            Update the untruncated status bar with ``message`` and severity class.

        Args:
            message (str): Diagnostic or status line (rendered with ``markup=False``).
            css_class (str): One of the ``sev-*`` CSS classes.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Sets plain text via ``safe_text`` and toggles only the ``sev-*``
              class without wiping unrelated classes.

        Dependencies:
            Used by:
                - ``ChecksDiffMixin.on_mac_compare_panel_*``

        Example:
            >>> # panel.set_status("Refused: same file", "sev-warning")
        """
        status = self.query_one("#mac_cmp_status", Static)
        status.update(safe_text(message).plain)
        for cls in ("sev-info", "sev-ok", "sev-warning", "sev-error", "sev-neutral"):
            status.set_class(cls == css_class, cls)

    def render_comparison(self, result: Any) -> None:
        """
        Summary:
            Render a completed ``MacCompareResult`` into the proportional hero
            bar and lockstep side-by-side ``MAC A`` / ``MAC B`` tables.

        Args:
            result (Any): ``MacCompareResult`` produced by
                ``mac_compare_service.compare_mac_files``.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Stores ``result``, updates pane titles with safe basenames,
              repaints the proportional hero strip, filters rows by the active
              chip, and fills both synced ``DataTable``s.

        Dependencies:
            Uses:
                - :meth:`_render_hero` / :meth:`_populate_tables`
            Used by:
                - ``ChecksDiffMixin.on_mac_compare_panel_compare_requested``

        Example:
            >>> # panel.render_comparison(result)
        """
        self._result = result
        self._selected_index = 0 if result.rows else -1
        pane_a = self.query_one("#mac_cmp_pane_a", Container)
        pane_b = self.query_one("#mac_cmp_pane_b", Container)
        pane_a.border_title = Text(f"MAC A: {_clip(result.mac_a.label, 28)}")
        pane_b.border_title = Text(f"MAC B: {_clip(result.mac_b.label, 24)} + Δ")
        self.query_one("#mac_cmp_hero", Static).update(self._render_hero(result))
        self._populate_tables()
        c = result.counts
        changed_total = (
            c.get("parse_error", 0)
            + c.get("moved", 0)
            + c.get("alias_changed", 0)
            + c.get("removed", 0)
            + c.get("added", 0)
        )
        sev = "sev-warning" if changed_total > 0 else "sev-ok"
        summary = (
            f"Compared {result.mac_a.label} vs {result.mac_b.label}: "
            f"{changed_total} difference(s), {c.get('unchanged', 0)} unchanged."
        )
        if result.diagnostics:
            summary += f" Note: {result.diagnostics[0]}"
        self.set_status(summary, sev)

    def _render_hero(self, result: Any) -> Text:
        """Render width-bounded MAC summary hero with 6 distinct greyscale glyphs (R-TB3.9, E3 F-6)."""
        panel_w = self._panel_width or self.size.width or 92
        narrow = panel_w < _MAC_COMPARE_NARROW_COLS
        try:
            hero_cw = self.query_one("#mac_cmp_hero", Static).content_region.width
        except Exception:
            hero_cw = 0
        avail_w = hero_cw if hero_cw > 0 else max(20, panel_w - 2)

        c = result.counts
        segments = [
            ("parse_error", "Err", "E", c.get("parse_error", 0), RED),
            ("removed", "Rem", "R", c.get("removed", 0), RED),
            ("moved", "Move", "M", c.get("moved", 0), PURPLE),
            ("alias_changed", "Alias", "Al", c.get("alias_changed", 0), YELLOW),
            ("added", "Add", "+", c.get("added", 0), GREEN),
            ("unchanged", "Same", "=", c.get("unchanged", 0), LABEL),
        ]
        total = sum(cnt for _, _, _, cnt, _ in segments)
        non_zero = [seg for seg in segments if seg[3] > 0]

        def _build_bar_line(short_lbls: bool, prune_zeros: bool) -> Text:
            shown_segs = [s for s in segments if (not prune_zeros or s[3] > 0)] or segments
            legend = Text()
            for idx, (_key, long_l, short_l, cnt, col) in enumerate(shown_segs):
                if idx:
                    legend.append(" " if short_lbls else " · ", style=LABEL)
                if short_lbls:
                    legend.append(f"{short_l}{cnt}", style=f"bold {col}")
                else:
                    legend.append(f"{long_l} ", style=LABEL)
                    legend.append(str(cnt), style=f"bold {col}")
            gap_str = " " if short_lbls else "  "
            prefix_str = "MAC " if short_lbls else ""
            min_bar = max(6, len(non_zero))
            bar_w = max(min_bar, min(28, avail_w - cell_len(prefix_str) - cell_len(gap_str) - cell_len(legend.plain)))
            line = Text()
            if prefix_str:
                line.append(prefix_str, style=f"bold {HILITE}")
            if total <= 0:
                line.append("·" * bar_w, style=DGRAY)
            else:
                alloc = [max(1, int(round((cnt / total) * bar_w))) for _, _, _, cnt, _ in non_zero]
                while sum(alloc) > bar_w:
                    donor = max(range(len(alloc)), key=lambda i: alloc[i])
                    if alloc[donor] <= 1:
                        break
                    alloc[donor] -= 1
                while sum(alloc) < bar_w:
                    target = max(range(len(alloc)), key=lambda i: non_zero[i][3])
                    alloc[target] += 1
                for (key, _ll, _sl, _cnt, col), cells in zip(non_zero, alloc):
                    line.append(_MAC_HERO_GLYPH[key] * cells, style=col)
            line.append(gap_str, style=LABEL)
            line.append_text(legend)
            return line

        def _pick_bar_line(prefer_short: bool) -> Text:
            order = (
                ((True, False), (True, True))
                if prefer_short
                else ((False, False), (True, False), (True, True))
            )
            chosen = _build_bar_line(*order[-1])
            for args in order:
                cand = _build_bar_line(*args)
                if cell_len(cand.plain) <= avail_w:
                    chosen = cand
                    break
            if cell_len(chosen.plain) > avail_w:
                chosen = Text(chosen.plain[: max(1, avail_w - 1)] + "…", style=LABEL)
            return chosen

        if narrow:
            return _pick_bar_line(prefer_short=True)

        # Wide 2-line hero: dynamically cap MAC A / MAC B labels so Line 1 never wraps (E3 F-6)
        cross_parts: List[str] = []
        if result.a2l_checked:
            cross_parts.append("A2L")
        if result.mem_checked:
            cross_parts.append("Mem")
        cross_suffix = f"  |  Cross: {'+'.join(cross_parts)}" if cross_parts else ""
        fixed_overhead = (
            cell_len("MAC A: ")
            + cell_len(f" ({result.mac_a.total_records})  →  MAC B: ")
            + cell_len(f" ({result.mac_b.total_records})")
            + cell_len(cross_suffix)
        )
        label_cap = max(8, min(28, (avail_w - fixed_overhead) // 2))
        line1 = Text()
        line1.append("MAC A: ", style=LABEL)
        line1.append(_clip(result.mac_a.label, label_cap), style=f"bold {CYAN}")
        line1.append(f" ({result.mac_a.total_records})  →  MAC B: ", style=LABEL)
        line1.append(_clip(result.mac_b.label, label_cap), style=f"bold {HILITE}")
        line1.append(f" ({result.mac_b.total_records})", style=LABEL)
        if cross_suffix and cell_len(line1.plain) + cell_len(cross_suffix) <= avail_w:
            line1.append("  |  Cross: ", style=LABEL)
            line1.append("+".join(cross_parts), style=GREEN)
        if cell_len(line1.plain) > avail_w:
            line1 = Text(line1.plain[: max(1, avail_w - 1)] + "…", style=LABEL)

        line2 = _pick_bar_line(prefer_short=False)
        out = Text()
        out.append_text(line1)
        out.append("\n")
        out.append_text(line2)
        return out

    def _filtered_rows(self) -> List[Any]:
        if self._result is None:
            return []
        rows: Sequence[Any] = self._result.rows
        if self._filter_key == "all":
            matched = list(rows)
        elif self._filter_key == "diffs":
            matched = [r for r in rows if r.status != "unchanged"]
        else:
            matched = [r for r in rows if r.status == self._filter_key]
        return filter_rows_by_query(
            matched,
            self._search_query,
            primary_key=lambda r: str(getattr(r, "name", "") or ""),
        )

    def _populate_tables(self) -> None:
        self._visible_rows = self._filtered_rows()
        table_a = self.query_one("#mac_cmp_table_a", DataTable)
        table_b = self.query_one("#mac_cmp_table_b", DataTable)
        self._syncing_cursor = True
        self._pending_sync_rows["mac_cmp_table_a"].clear()
        self._pending_sync_rows["mac_cmp_table_b"].clear()
        try:
            table_a.clear()
            table_b.clear()
            tag_cap = self._tag_clip_tier
            for idx, row in enumerate(self._visible_rows):
                _badge, bstyle = _STATUS_BADGE.get(row.status, ("· ?", LABEL))
                tag_a = _clip(row.name, tag_cap) if row.line_a is not None else "─── (absent)"
                tag_b = _clip(row.name, tag_cap) if row.line_b is not None else "─── (removed)"
                table_a.add_row(
                    Text(str(row.line_a) if row.line_a is not None else "-", style=LABEL),
                    Text(tag_a, style=VALUE if row.line_a is not None else LABEL),
                    Text(
                        _fmt_addr(row.addr_a),
                        style=CYAN if row.addr_a is not None else LABEL,
                    ),
                    key=str(idx),
                )
                table_b.add_row(
                    Text(str(row.line_b) if row.line_b is not None else "-", style=LABEL),
                    Text(tag_b, style=bstyle if row.status != "unchanged" else VALUE),
                    Text(
                        _fmt_addr(row.addr_b),
                        style=PURPLE
                        if row.offset not in (None, 0)
                        else (GREEN if row.status == "added" else VALUE),
                    ),
                    Text(_fmt_offset(row.offset), style=bstyle),
                    key=str(idx),
                )
        finally:
            self._syncing_cursor = False

        if self._visible_rows:
            self._selected_index = 0
            self._update_row_note(self._visible_rows[0])
        else:
            self._selected_index = -1
            self.query_one("#mac_cmp_row_note", Static).update(
                "No rows match the active filter."
            )

    def _update_row_note(self, row: Any) -> None:
        badge, bstyle = _STATUS_BADGE.get(row.status, ("· ?", LABEL))
        note = Text()
        note.append(badge + "  ", style=bstyle)
        note.append(_clip(row.name, 30), style=f"bold {VALUE}")
        note.append("  |  A: ", style=LABEL)
        note.append(_clip(row.raw_a or "(absent)", 30), style=CYAN)
        note.append("  |  B: ", style=LABEL)
        note.append(_clip(row.raw_b or "(absent)", 30), style=HILITE)
        if row.note:
            note.append("  |  ", style=LABEL)
            note.append(_clip(row.note, 40), style=YELLOW if row.status != "unchanged" else LABEL)
        self.query_one("#mac_cmp_row_note", Static).update(note)

    def _format_selected_row_for_copy(self) -> Optional[str]:
        if not (0 <= self._selected_index < len(self._visible_rows)):
            return None
        row = self._visible_rows[self._selected_index]
        return "\t".join(
            [
                str(row.status),
                str(row.name),
                _fmt_addr(row.addr_a),
                _fmt_addr(row.addr_b),
                _fmt_offset(row.offset),
                str(row.note or ""),
            ]
        )

    def action_copy_highlighted_row(self) -> None:
        """Copy the currently highlighted MAC diff row through the OS clipboard seam."""
        payload = self._format_selected_row_for_copy()
        if payload is None:
            self.set_status("No row highlighted to copy.", "sev-warning")
            return
        self.post_message(self.CopyRequested(payload))

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Keep MAC A and MAC B tables scrolled/selected in lockstep without async bounce."""
        tid = event.data_table.id or ""
        if tid not in ("mac_cmp_table_a", "mac_cmp_table_b"):
            return
        if self._syncing_cursor:
            return
        idx = event.cursor_row
        if not (0 <= idx < len(self._visible_rows)):
            return
        pending = self._pending_sync_rows[tid]
        if pending and idx in pending:
            pos = pending.index(idx)
            del pending[: pos + 1]
            return
        pending.clear()
        self._selected_index = idx
        self._update_row_note(self._visible_rows[idx])
        other_tid = "mac_cmp_table_b" if tid == "mac_cmp_table_a" else "mac_cmp_table_a"
        other = self.query_one(f"#{other_tid}", DataTable)
        if other.cursor_row != idx and idx < other.row_count:
            self._pending_sync_rows[other_tid].append(idx)
            other.move_cursor(row=idx)

    def on_input_changed(self, event: OsClipboardInput.Changed) -> None:
        """Live-filter both MAC Compare tables as ``#mac_cmp_search`` changes (R-LIST-FLT.7)."""
        if (event.input.id or "") != "mac_cmp_search":
            return
        event.stop()
        self._search_query = event.value
        if self._result is not None:
            self._populate_tables()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Dispatch Compare, Report, Copy-row, and filter-chip presses."""
        bid = event.button.id or ""
        if bid == "mac_cmp_run_button":
            event.stop()
            path_a = self.query_one("#mac_cmp_path_a", OsClipboardInput).value
            path_b = self.query_one("#mac_cmp_path_b", OsClipboardInput).value
            self.post_message(self.CompareRequested(path_a, path_b))
            return
        if bid == "mac_cmp_report_button":
            event.stop()
            dest = self.query_one("#mac_cmp_report_dest", OsClipboardInput).value
            self.post_message(self.ReportRequested(dest))
            return
        if bid == "mac_cmp_copy_button":
            event.stop()
            self.action_copy_highlighted_row()
            return
        if bid.startswith("mac_cmp_f_"):
            event.stop()
            self._filter_key = bid.removeprefix("mac_cmp_f_")
            for key, _label in _MAC_FILTER_CHIPS:
                btn = self.query_one(f"#mac_cmp_f_{key}", Button)
                btn.set_class(key == self._filter_key, "-selected")
            if self._result is not None:
                self._populate_tables()
