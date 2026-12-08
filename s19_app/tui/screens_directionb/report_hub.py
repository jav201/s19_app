"""Presentational R2 Unified Reports Hub panel.

Wave 4, Increment 7b (verdict R2):
  - :class:`ReportHubPanel` — presentational **R2 Live Session Catalog +
    Selection & Recent History Split** workbench mounted inside
    ``#screen_reports_hub``. Uses :class:`OsClipboardInput` exclusively for the
    destination folder input (Windows + Linux clipboard parity), format chips
    (``Both`` / ``MD`` / ``HTML``), selection and batch controls (``Toggle``,
    ``Select All``, ``Clear``, ``Generate Selected``, ``Generate All``,
    ``Refresh``, ``Close``), a 1-row status strip, a left 3fr catalog
    ``DataTable``, and a right 2fr Selection Detail + Recent Reports split.

Purity constraint (C-7): this module imports nothing from
``s19_app.tui.services``, ``report_hub_service``, ``report_service``,
``artifact_diff_report_service``, ``diff_report_service``,
``before_after_service``, or ``flow_report_service``. All session snapshotting,
catalog construction, batch report generation, and recent-report scanning are
delegated to ``S19TuiApp`` (``ReportsMixin``) via messages
(:class:`GenerateRequested`, :class:`RefreshRequested`,
:class:`CloseRequested`).

Markup safety constraint (C-17): every session- or file-derived string flows
through :func:`safe_text` or ``rich.text.Text(...)``; pane ``border_title``
and ``border_subtitle`` are ALWAYS assigned ``rich.text.Text`` instances and
all ``Static`` widgets set ``markup=False``, so hostile report reasons or
recent filenames can never inject Rich markup or ``@click`` actions.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
from textual.coordinate import Coordinate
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
    VALUE,
)
from ..os_clipboard_input import OsClipboardInput

#: Panel width breakpoint below which compact borderless R2 mode activates.
_REPORT_HUB_NARROW_COLS: int = 85

#: Output format chip definitions in toolbar order (IDs: ``#rpt_hub_fmt_<key>``).
_FORMAT_CHIPS: Tuple[Tuple[str, str], ...] = (
    ("both", "Both"),
    ("md", "MD"),
    ("html", "HTML"),
)

#: Human-readable labels for the active batch output format.
_FORMAT_LABELS: Dict[str, str] = {
    "both": "MD + HTML",
    "md": "Markdown (.md)",
    "html": "HTML (.html)",
}

#: Supported ``set_status`` severity aliases mapped to canonical ``sev-*`` classes.
_SEVERITY_CLASS_MAP: Dict[str, str] = {
    "": "sev-info",
    "info": "sev-info",
    "ok": "sev-ok",
    "warning": "sev-warning",
    "warn": "sev-warning",
    "error": "sev-error",
    "err": "sev-error",
    "neutral": "sev-neutral",
    "sev-info": "sev-info",
    "sev-ok": "sev-ok",
    "sev-warning": "sev-warning",
    "sev-error": "sev-error",
    "sev-neutral": "sev-neutral",
}

#: Maximum number of recent report filenames listed in ``#rpt_hub_recent``.
_MAX_RECENT_DISPLAY: int = 20


def _clip(text: str, max_len: int) -> str:
    """Scrub control characters via :func:`safe_text` and cap length."""
    clean = safe_text(str(text)).plain
    return clean if len(clean) <= max_len else clean[: max(1, max_len - 1)] + "…"


def _entry_fmt_short(entry: Any) -> str:
    """Return compact format capability tag for a catalog row."""
    md = bool(getattr(entry, "supports_md", False))
    html = bool(getattr(entry, "supports_html", False))
    if md and html:
        return "MD+HTML"
    if md:
        return "MD"
    if html:
        return "HTML"
    return "-"


def _entry_fmt_verbose(entry: Any) -> str:
    """Return human-readable format support line for the detail pane."""
    md = bool(getattr(entry, "supports_md", False))
    html = bool(getattr(entry, "supports_html", False))
    if md and html:
        return "Markdown (.md) + HTML (.html)"
    if md:
        return "Markdown (.md) only"
    if html:
        return "HTML (.html) only"
    return "None"


class ReportHubPanel(Container):
    """
    Summary:
        Presentational **R2 Live Session Catalog + Selection & Recent History
        Split** Unified Reports Hub panel mounted inside
        ``#screen_reports_hub``. Composes a destination + format chip bar, a
        selection/batch-generation action row, a 1-row status strip, a left
        3fr catalog ``DataTable`` showing all 7 session reports with
        ``[x]``/``[ ]`` toggles and ``READY``/``N/A`` badges, and a right 2fr
        detail + recent-reports split.

    Args:
        classes (str): Optional initial CSS class list.

    Returns:
        None

    Raises:
        None

    Data Flow:
        - ``ReportsMixin._refresh_reports_hub`` pushes live catalog entries
          and recent report paths into :meth:`render_catalog`.
        - Toggling rows (``Toggle`` button or ``space``), ``Select All``, and
          ``Clear`` update local selection state and table cells in place.
        - ``Generate Selected`` / ``Generate All`` post
          :class:`GenerateRequested`; ``Refresh`` / destination Enter posts
          :class:`RefreshRequested`; ``Close`` posts :class:`CloseRequested`.

    Dependencies:
        Uses:
            - :class:`OsClipboardInput`
            - :func:`safe_text`
            - ``s19_app.tui.insight_style`` palette constants
        Used by:
            - ``S19TuiApp.compose`` (``core.py``)
            - ``NavigationMixin.action_open_reports_hub`` (``navigation.py``)
            - ``ReportsMixin`` (``reports.py``)

    Example:
        >>> panel = ReportHubPanel()
        >>> panel.id
        'report_hub_panel'
    """

    DEFAULT_CSS = """
    ReportHubPanel {
        layout: vertical;
        width: 100%;
        height: 1fr;
        background: #0f1525;
        color: #e9e9e9;
    }

    ReportHubPanel.hidden {
        display: none;
    }

    ReportHubPanel #rpt_hub_dest_row,
    ReportHubPanel #rpt_hub_action_row {
        height: 1;
        width: 100%;
        background: #0f1525;
        margin-bottom: 0;
    }

    ReportHubPanel .rpt-hub-field-label {
        width: 6;
        height: 1;
        color: #91abec;
        background: #0f1525;
    }

    ReportHubPanel #rpt_hub_dest {
        width: 1fr;
        height: 1;
        border: none;
        background: #131a2c;
        color: #e9e9e9;
        padding: 0 1;
    }

    ReportHubPanel #rpt_hub_dest:focus {
        background: #1b233a;
        color: #e9e9e9;
    }

    ReportHubPanel .rpt-hub-fmt-chip {
        height: 1;
        min-width: 4;
        width: auto;
        border: none;
        background: #131a2c;
        color: #e9e9e9;
        padding: 0 1;
        margin-left: 1;
    }

    ReportHubPanel .rpt-hub-fmt-chip.-selected {
        background: #1b233a;
        color: #91abec;
        text-style: bold;
    }

    ReportHubPanel .rpt-hub-fmt-chip:focus {
        background: #91abec;
        color: #0a0e1b;
        text-style: bold underline;
    }

    ReportHubPanel .rpt-hub-btn {
        height: 1;
        min-width: 5;
        width: auto;
        border: none;
        background: #131a2c;
        color: #91abec;
        padding: 0 1;
        margin-left: 1;
    }

    ReportHubPanel .rpt-hub-action-btn {
        height: 1;
        min-width: 5;
        width: auto;
        border: none;
        background: #131a2c;
        color: #91abec;
        padding: 0 1;
        margin-right: 1;
    }

    ReportHubPanel .rpt-hub-btn:focus,
    ReportHubPanel .rpt-hub-action-btn:focus {
        background: #91abec;
        color: #0a0e1b;
        text-style: bold;
    }

    ReportHubPanel.rpt-hub-narrow .rpt-hub-fmt-chip,
    ReportHubPanel.rpt-hub-narrow .rpt-hub-btn {
        padding: 0;
        margin-left: 1;
    }

    ReportHubPanel.rpt-hub-narrow .rpt-hub-action-btn {
        padding: 0;
        margin-right: 1;
    }

    ReportHubPanel #rpt_hub_status {
        height: 1;
        width: 100%;
        background: #131a2c;
        color: #7dd3fc;
        padding: 0 1;
    }

    ReportHubPanel #rpt_hub_status.sev-ok {
        color: #54efae;
    }

    ReportHubPanel #rpt_hub_status.sev-warning {
        color: #f6ff8f;
    }

    ReportHubPanel #rpt_hub_status.sev-error {
        color: #fd8383;
    }

    ReportHubPanel #rpt_hub_status.sev-info {
        color: #7dd3fc;
    }

    ReportHubPanel #rpt_hub_status.sev-neutral {
        color: #969aad;
    }

    ReportHubPanel #rpt_hub_split {
        layout: horizontal;
        width: 100%;
        height: 1fr;
    }

    ReportHubPanel .rpt-hub-pane {
        height: 1fr;
        background: #0f1525;
        color: #e9e9e9;
        border: round #223050;
        border-title-color: #91abec;
        border-subtitle-color: #e9e9e9;
        padding: 0 1;
    }

    ReportHubPanel .rpt-hub-catalog-pane {
        width: 3fr;
    }

    ReportHubPanel .rpt-hub-detail-pane {
        width: 2fr;
        layout: vertical;
    }

    ReportHubPanel .rpt-hub-pane:focus-within {
        border: round #91abec;
    }

    ReportHubPanel.rpt-hub-narrow .rpt-hub-pane {
        border: none;
        padding: 0;
    }

    ReportHubPanel.rpt-hub-narrow .rpt-hub-catalog-pane {
        margin-right: 1;
    }

    ReportHubPanel #rpt_hub_table {
        width: 100%;
        height: 1fr;
        background: #0f1525;
        color: #e9e9e9;
    }

    ReportHubPanel #rpt_hub_table:focus {
        background: #131a2c;
    }

    ReportHubPanel .rpt-hub-detail-scroll {
        width: 100%;
        height: 1fr;
        background: #0f1525;
    }

    ReportHubPanel .rpt-hub-detail-scroll:focus {
        background: #131a2c;
    }

    ReportHubPanel #rpt_hub_detail,
    ReportHubPanel #rpt_hub_recent {
        width: 100%;
        height: auto;
        color: #e9e9e9;
    }

    ReportHubPanel #rpt_hub_recent_scroll {
        border-top: solid #223050;
    }

    ReportHubPanel.rpt-hub-narrow #rpt_hub_recent_scroll {
        border-top: none;
    }
    """

    BINDINGS = [
        Binding("space", "toggle_selection", "Toggle selection", show=False),
    ]

    class GenerateRequested(Message):
        """Posted when the operator requests batch report generation."""

        def __init__(
            self,
            report_ids: Tuple[str, ...],
            fmt: str,
            dest_input: str,
        ) -> None:
            super().__init__()
            self.report_ids = report_ids
            self.fmt = fmt
            self.dest_input = dest_input

    class RefreshRequested(Message):
        """Posted when the operator refreshes the catalog and recent list."""

        def __init__(self, dest_input: str) -> None:
            super().__init__()
            self.dest_input = dest_input

    class CloseRequested(Message):
        """Posted when the operator closes the Unified Reports Hub."""

        def __init__(self) -> None:
            super().__init__()

    def __init__(self, *, classes: str = "") -> None:
        super().__init__(id="report_hub_panel", classes=classes)
        self._entries: List[Any] = []
        self._recent_reports: Tuple[Any, ...] = ()
        self._selected_ids: Set[str] = set()
        self._selection_initialized: bool = False
        self._manually_cleared: bool = False
        self._known_available_ids: Set[str] = set()
        self._highlighted_index: int = -1
        self._fmt: str = "both"

    def compose(self) -> ComposeResult:
        """
        Summary:
            Compose the destination + format chip bar, selection and batch
            generation action bar, 1-row status strip, left 3fr catalog
            ``DataTable``, and right 2fr detail + recent reports pane.

        Args:
            None

        Returns:
            ComposeResult: Child widgets forming ``#report_hub_panel``.

        Raises:
            None

        Data Flow:
            - Assigns all pane ``border_title`` / ``border_subtitle`` labels
              via ``rich.text.Text`` (C-17).
            - Mounts only :class:`OsClipboardInput` for destination entry.

        Dependencies:
            Uses:
                - :class:`OsClipboardInput`
                - ``DataTable``, ``Static``, ``VerticalScroll``
            Used by:
                - Textual DOM mounting when ``S19TuiApp`` composes
                  ``#screen_reports_hub``

        Example:
            >>> panel = ReportHubPanel()
            >>> panel.id
            'report_hub_panel'
        """
        yield Horizontal(
            Label("Dest:", classes="rpt-hub-field-label"),
            OsClipboardInput(
                placeholder="<project>/reports/ (or explicit folder)",
                id="rpt_hub_dest",
                compact=True,
            ),
            *[
                Button(
                    label,
                    id=f"rpt_hub_fmt_{key}",
                    classes=(
                        "rpt-hub-fmt-chip -selected"
                        if key == self._fmt
                        else "rpt-hub-fmt-chip"
                    ),
                    compact=True,
                )
                for key, label in _FORMAT_CHIPS
            ],
            Button(
                "Close",
                id="rpt_hub_close_button",
                classes="rpt-hub-btn",
                compact=True,
            ),
            id="rpt_hub_dest_row",
        )
        yield Horizontal(
            Button(
                "Toggle",
                id="rpt_hub_toggle_button",
                classes="rpt-hub-action-btn",
                compact=True,
            ),
            Button(
                "Select All",
                id="rpt_hub_select_all_button",
                classes="rpt-hub-action-btn",
                compact=True,
            ),
            Button(
                "Clear",
                id="rpt_hub_clear_button",
                classes="rpt-hub-action-btn",
                compact=True,
            ),
            Button(
                "Generate Selected",
                id="rpt_hub_gen_selected_button",
                classes="rpt-hub-action-btn",
                compact=True,
            ),
            Button(
                "Generate All",
                id="rpt_hub_gen_all_button",
                classes="rpt-hub-action-btn",
                compact=True,
            ),
            Button(
                "Refresh",
                id="rpt_hub_refresh_button",
                classes="rpt-hub-action-btn",
                compact=True,
            ),
            id="rpt_hub_action_row",
        )
        yield Static(
            "Reports Hub ready — select reports and click Generate.",
            id="rpt_hub_status",
            classes="sev-info",
            markup=False,
        )

        catalog_pane = Container(
            DataTable(id="rpt_hub_table", cursor_type="row"),
            id="rpt_hub_catalog_pane",
            classes="rpt-hub-pane rpt-hub-catalog-pane",
        )
        catalog_pane.border_title = Text("SESSION REPORT CATALOG")
        catalog_pane.border_subtitle = Text("Format: MD + HTML")

        detail_pane = Container(
            VerticalScroll(
                Static(
                    "Select a report row to inspect availability, formats, and reason.",
                    id="rpt_hub_detail",
                    markup=False,
                ),
                id="rpt_hub_detail_scroll",
                classes="rpt-hub-detail-scroll",
            ),
            VerticalScroll(
                Static(
                    "RECENT REPORTS (0)\n  (none in destination yet)",
                    id="rpt_hub_recent",
                    markup=False,
                ),
                id="rpt_hub_recent_scroll",
                classes="rpt-hub-detail-scroll",
            ),
            id="rpt_hub_detail_pane",
            classes="rpt-hub-pane rpt-hub-detail-pane",
        )
        detail_pane.border_title = Text("SELECTION & RECENT HISTORY")

        yield Horizontal(catalog_pane, detail_pane, id="rpt_hub_split")

    def on_mount(self) -> None:
        """Install fixed ``DataTable`` columns once at mount and apply width regime."""
        table = self.query_one("#rpt_hub_table", DataTable)
        if not table.columns:
            table.add_columns("Sel", "Report", "Cat", "Status", "Fmt")
        self._apply_width_class(self.size.width)

    def on_resize(self, event: events.Resize) -> None:
        """Toggle compact narrow mode below ``_REPORT_HUB_NARROW_COLS``."""
        self._apply_width_class(event.size.width)

    def _apply_width_class(self, width: int) -> None:
        """Apply or clear ``rpt-hub-narrow`` according to panel column width."""
        if width <= 0:
            return
        self.set_class(width < _REPORT_HUB_NARROW_COLS, "rpt-hub-narrow")

    def selected_report_ids(self) -> Tuple[str, ...]:
        """
        Summary:
            Return the currently selected report identifiers in catalog order.

        Args:
            None

        Returns:
            Tuple[str, ...]: Ordered ``report_id`` values checked in the table.

        Raises:
            None

        Data Flow:
            - Filters ``self._entries`` by membership in ``self._selected_ids``.

        Dependencies:
            Uses:
                - None
            Used by:
                - :meth:`on_button_pressed` (``#rpt_hub_gen_selected_button``)
                - External tests / diagnostics

        Example:
            >>> panel = ReportHubPanel()
            >>> panel.selected_report_ids()
            ()
        """
        ordered: List[str] = []
        for entry in self._entries:
            rid = str(getattr(entry, "report_id", "") or "")
            if rid and rid in self._selected_ids:
                ordered.append(rid)
        return tuple(ordered)

    def set_status(self, message: str, severity: str = "") -> None:
        """
        Summary:
            Update ``#rpt_hub_status`` with control-scrubbed plain text and
            the matching ``sev-*`` CSS class without wiping unrelated classes.

        Args:
            message (str): Status or refusal text (rendered with ``markup=False``).
            severity (str): Short severity token (``""``, ``"info"``, ``"ok"``,
                ``"warning"``, ``"error"``, ``"neutral"``) or ``"sev-*"`` class.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Scrubs ``message`` via :func:`safe_text` and toggles only the
              five ``sev-*`` classes via ``set_class`` (``TUI-PY-01``).

        Dependencies:
            Uses:
                - :func:`safe_text`
            Used by:
                - ``ReportsMixin.on_report_hub_panel_*``

        Example:
            >>> # panel.set_status("Reports Hub: wrote 4 file(s)", "ok")
        """
        css_class = _SEVERITY_CLASS_MAP.get(
            (severity or "").strip().lower(), "sev-info"
        )
        status = self.query_one("#rpt_hub_status", Static)
        status.update(safe_text(str(message)))
        for cls in ("sev-info", "sev-ok", "sev-warning", "sev-error", "sev-neutral"):
            status.set_class(cls == css_class, cls)

    def render_catalog(
        self,
        catalog: Sequence[Any],
        recent_reports: Sequence[Any] = (),
    ) -> None:
        """
        Summary:
            Render the live 7-report catalog and recent-reports list into the
            left ``DataTable`` and right detail/history panes while reconciling
            selection toggles cleanly across refreshes.

        Args:
            catalog (Sequence[Any]): Ordered ``ReportCatalogEntry``-like objects.
            recent_reports (Sequence[Any]): Ordered recent report ``Path`` or
                filename items (newest first).

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Auto-selects all ``available=True`` entries on initial load; on
              subsequent refreshes intersects with currently available IDs and
              includes newly available items unless the operator clicked Clear.
            - Populates ``#rpt_hub_table`` with markup-safe ``Text`` cells and
              synchronizes ``#rpt_hub_detail`` and ``#rpt_hub_recent``.

        Dependencies:
            Uses:
                - :func:`safe_text`
                - :meth:`_render_detail`
                - :meth:`_render_recent`
            Used by:
                - ``ReportsMixin._refresh_reports_hub``

        Example:
            >>> # panel.render_catalog(catalog, recent_reports)
        """
        self._entries = list(catalog)
        self._recent_reports = tuple(recent_reports)

        avail_ids: Set[str] = {
            str(getattr(entry, "report_id", "") or "")
            for entry in self._entries
            if bool(getattr(entry, "available", False))
            and str(getattr(entry, "report_id", "") or "")
        }

        if not self._selection_initialized:
            self._selected_ids = set(avail_ids)
            self._selection_initialized = True
            self._manually_cleared = False
        else:
            newly_available = avail_ids - self._known_available_ids
            self._selected_ids = self._selected_ids & avail_ids
            if not self._manually_cleared:
                self._selected_ids |= newly_available
        self._known_available_ids = set(avail_ids)

        prev_idx = self._highlighted_index
        table = self.query_one("#rpt_hub_table", DataTable)
        if not table.columns:
            table.add_columns("Sel", "Report", "Cat", "Status", "Fmt")
        table.clear()

        for idx, entry in enumerate(self._entries):
            rid = str(getattr(entry, "report_id", "") or "")
            title = str(getattr(entry, "title", "") or rid or "-")
            category = str(getattr(entry, "category", "") or "-")
            avail = bool(getattr(entry, "available", False))
            status_cell = (
                Text("READY", style=f"bold {GREEN}")
                if avail
                else Text("N/A", style=LABEL)
            )
            fmt_short = _entry_fmt_short(entry)
            fmt_style = PURPLE if fmt_short == "MD+HTML" else LABEL
            table.add_row(
                self._sel_cell_text(rid),
                safe_text(_clip(title, 28), style=VALUE if avail else LABEL),
                safe_text(_clip(category, 12), style=CYAN if avail else DGRAY),
                status_cell,
                Text(fmt_short, style=fmt_style),
                key=str(idx),
            )

        self._update_catalog_headers()

        if self._entries:
            target_idx = prev_idx if 0 <= prev_idx < len(self._entries) else 0
            self._highlighted_index = target_idx
            try:
                table.move_cursor(row=target_idx, animate=False)
            except Exception:
                pass
            self._render_detail(self._entries[target_idx])
        else:
            self._highlighted_index = -1
            self._render_detail(None)

        self._render_recent()

    def action_toggle_selection(self) -> None:
        """
        Summary:
            Toggle the highlighted report row between selected (``[x]``) and
            unselected (``[ ]``), updating the table cell, catalog subtitle,
            and right detail card immediately.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Resolves the highlighted row index from ``#rpt_hub_table``
              cursor (falling back to ``self._highlighted_index``).
            - Flips ``report_id`` in ``self._selected_ids`` and repaints cell
              column 0 plus ``#rpt_hub_detail``.

        Dependencies:
            Uses:
                - :meth:`_sel_cell_text`
                - :meth:`_update_catalog_headers`
                - :meth:`_render_detail`
            Used by:
                - ``space`` keybinding on :class:`ReportHubPanel`
                - ``#rpt_hub_toggle_button`` press

        Example:
            >>> # panel.action_toggle_selection()
        """
        if not self._entries:
            return
        table = self.query_one("#rpt_hub_table", DataTable)
        idx = table.cursor_row
        if not (0 <= idx < len(self._entries)):
            idx = self._highlighted_index
        if not (0 <= idx < len(self._entries)):
            return
        self._highlighted_index = idx
        entry = self._entries[idx]
        rid = str(getattr(entry, "report_id", "") or "")
        if not rid:
            return
        if rid in self._selected_ids:
            self._selected_ids.remove(rid)
        else:
            self._selected_ids.add(rid)
            self._manually_cleared = False
        table.update_cell_at(Coordinate(idx, 0), self._sel_cell_text(rid))
        self._update_catalog_headers()
        self._render_detail(entry)

    def _sel_cell_text(self, report_id: str) -> Text:
        """Build the 1-cell-glyph selection toggle ``Text`` for ``report_id``."""
        if report_id and report_id in self._selected_ids:
            return Text("[x]", style=f"bold {GREEN}")
        return Text("[ ]", style=DGRAY)

    def _update_catalog_headers(self) -> None:
        """Update ``#rpt_hub_catalog_pane`` ``Text`` border title and subtitle."""
        ready_count = sum(
            1 for entry in self._entries if bool(getattr(entry, "available", False))
        )
        selected_count = len(self.selected_report_ids())
        fmt_label = _FORMAT_LABELS.get(self._fmt, self._fmt)
        catalog_pane = self.query_one("#rpt_hub_catalog_pane", Container)
        catalog_pane.border_title = Text(
            f"SESSION REPORT CATALOG ({ready_count}/{len(self._entries)} Ready)"
        )
        catalog_pane.border_subtitle = Text(
            f"Selected: {selected_count} · Format: {fmt_label}"
        )

    def _refresh_all_selection_cells(self) -> None:
        """Sync column-0 selection markers across all table rows and detail pane."""
        table = self.query_one("#rpt_hub_table", DataTable)
        for idx, entry in enumerate(self._entries):
            rid = str(getattr(entry, "report_id", "") or "")
            if idx < table.row_count:
                table.update_cell_at(Coordinate(idx, 0), self._sel_cell_text(rid))
        self._update_catalog_headers()
        if 0 <= self._highlighted_index < len(self._entries):
            self._render_detail(self._entries[self._highlighted_index])
        else:
            self._render_detail(None)

    def _render_detail(self, entry: Optional[Any]) -> None:
        """Update ``#rpt_hub_detail`` and detail pane ``Text`` border title."""
        detail_pane = self.query_one("#rpt_hub_detail_pane", Container)
        detail_widget = self.query_one("#rpt_hub_detail", Static)
        if entry is None:
            detail_pane.border_title = Text("SELECTION & RECENT HISTORY")
            detail_widget.update(
                Text("Select a report row to inspect availability and reason.", style=LABEL)
            )
            return

        rid = str(getattr(entry, "report_id", "") or "")
        title = str(getattr(entry, "title", "") or rid or "-")
        category = str(getattr(entry, "category", "") or "-")
        avail = bool(getattr(entry, "available", False))
        reason = str(getattr(entry, "reason", "") or "-")
        is_selected = rid in self._selected_ids

        detail_pane.border_title = Text(f"DETAIL: {_clip(title, 26)}")

        out = Text()
        out.append("Report   ", style=LABEL)
        out.append_text(safe_text(title, style=f"bold {VALUE}"))
        out.append("\nCategory ", style=LABEL)
        out.append_text(safe_text(category, style=CYAN))
        out.append("\nStatus   ", style=LABEL)
        if avail:
            out.append("READY", style=f"bold {GREEN}")
        else:
            out.append("N/A", style=LABEL)
        out.append("  Selected ", style=LABEL)
        out.append(
            "Yes" if is_selected else "No",
            style=f"bold {GREEN}" if is_selected else DGRAY,
        )
        out.append("\nFormats  ", style=LABEL)
        out.append(_entry_fmt_verbose(entry), style=PURPLE)
        out.append("\nActive   ", style=LABEL)
        out.append(_FORMAT_LABELS.get(self._fmt, self._fmt), style=HILITE)
        out.append("\nReason   ", style=LABEL)
        out.append_text(safe_text(reason, style=VALUE))
        detail_widget.update(out)

    def _render_recent(self) -> None:
        """Update ``#rpt_hub_recent`` with markup-safe recent report filenames."""
        recent_widget = self.query_one("#rpt_hub_recent", Static)
        out = Text()
        out.append(
            f"RECENT REPORTS ({len(self._recent_reports)})\n",
            style=f"bold {HILITE}",
        )
        if not self._recent_reports:
            out.append("  (none in destination yet)", style=DGRAY)
            recent_widget.update(out)
            return

        for item in self._recent_reports[:_MAX_RECENT_DISPLAY]:
            name = str(getattr(item, "name", "") or str(item))
            out.append("  · ", style=LABEL)
            out.append_text(safe_text(name, style=VALUE))
            out.append("\n")

        overflow = len(self._recent_reports) - _MAX_RECENT_DISPLAY
        if overflow > 0:
            out.append(f"  … (+{overflow} more)", style=DGRAY)
        recent_widget.update(out)

    def on_data_table_row_highlighted(
        self, event: DataTable.RowHighlighted
    ) -> None:
        """Synchronize the right detail pane when cursor moves across rows."""
        if (event.data_table.id or "") != "rpt_hub_table":
            return
        idx = event.cursor_row
        if not (0 <= idx < len(self._entries)):
            return
        self._highlighted_index = idx
        self._render_detail(self._entries[idx])

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Keep detail pane synced when a catalog row is explicitly selected."""
        if (event.data_table.id or "") != "rpt_hub_table":
            return
        idx = event.cursor_row
        if not (0 <= idx < len(self._entries)):
            return
        self._highlighted_index = idx
        self._render_detail(self._entries[idx])

    def on_input_submitted(self, event: OsClipboardInput.Submitted) -> None:
        """Refresh recent reports when the operator submits ``#rpt_hub_dest``."""
        if (event.input.id or "") != "rpt_hub_dest":
            return
        event.stop()
        self.post_message(self.RefreshRequested(event.value))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Dispatch format chips, selection toggles, batch generate, Refresh, and Close."""
        bid = event.button.id or ""
        if bid.startswith("rpt_hub_fmt_"):
            event.stop()
            fmt_key = bid.removeprefix("rpt_hub_fmt_")
            if fmt_key in _FORMAT_LABELS:
                self._fmt = fmt_key
                for key, _label in _FORMAT_CHIPS:
                    btn = self.query_one(f"#rpt_hub_fmt_{key}", Button)
                    btn.set_class(key == self._fmt, "-selected")
                self._update_catalog_headers()
                if 0 <= self._highlighted_index < len(self._entries):
                    self._render_detail(self._entries[self._highlighted_index])
            return
        if bid == "rpt_hub_toggle_button":
            event.stop()
            self.action_toggle_selection()
            return
        if bid == "rpt_hub_select_all_button":
            event.stop()
            self._selected_ids = {
                str(getattr(entry, "report_id", "") or "")
                for entry in self._entries
                if bool(getattr(entry, "available", False))
                and str(getattr(entry, "report_id", "") or "")
            }
            self._manually_cleared = False
            self._refresh_all_selection_cells()
            return
        if bid == "rpt_hub_clear_button":
            event.stop()
            self._selected_ids.clear()
            self._manually_cleared = True
            self._refresh_all_selection_cells()
            return
        if bid == "rpt_hub_gen_selected_button":
            event.stop()
            dest = self.query_one("#rpt_hub_dest", OsClipboardInput).value
            self.post_message(
                self.GenerateRequested(self.selected_report_ids(), self._fmt, dest)
            )
            return
        if bid == "rpt_hub_gen_all_button":
            event.stop()
            dest = self.query_one("#rpt_hub_dest", OsClipboardInput).value
            avail_ids = tuple(
                str(getattr(entry, "report_id", "") or "")
                for entry in self._entries
                if bool(getattr(entry, "available", False))
                and str(getattr(entry, "report_id", "") or "")
            )
            self.post_message(self.GenerateRequested(avail_ids, self._fmt, dest))
            return
        if bid == "rpt_hub_refresh_button":
            event.stop()
            dest = self.query_one("#rpt_hub_dest", OsClipboardInput).value
            self.post_message(self.RefreshRequested(dest))
            return
        if bid == "rpt_hub_close_button":
            event.stop()
            self.post_message(self.CloseRequested())
            return
