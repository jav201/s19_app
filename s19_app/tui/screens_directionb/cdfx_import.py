"""Presentational C2 Category & Feature Explorer CDFX Import panel.

Wave 3, Increment 6 (verdict C2):
  - :class:`CdfxImportPanel` — presentational **C2 Category & Feature
    Explorer** ASAM CDFX calibration import workbench mounted inside
    ``#screen_patch``. Uses :class:`OsClipboardInput` exclusively for all text
    entry (Windows + Linux clipboard parity), category filter chips
    (``All`` / ``Value`` / ``Curve`` / ``Map`` / ``ValBlk`` / ``ASCII``) plus
    live symbol/feature search, a left instance ``DataTable``, and a right
    Visual Preview (scalar limits ruler, 1D curve/val-block sparkline, or
    compact 2D map grid) stacked above an Origin / Flags / Warnings / History
    provenance card, together with Patch, Check, Watchlist, Export Report,
    Copy Row, and Close controls.

Purity constraint (C-7): this module imports nothing from
``s19_app.tui.services``, ``cdfx_reader``, ``cdfx_import_service``,
``s19_app.tui.a2l``, or ``s19_app.tui.changes``. All parsing, reconciliation,
target building, report generation, and OS clipboard writes are delegated to
``S19TuiApp`` via messages (:class:`LoadRequested`,
:class:`ApplyTargetRequested`, :class:`ReportRequested`,
:class:`CopyRequested`, :class:`CloseRequested`).

Markup safety constraint (C-17): every file- or CDFX-derived string flows
through :func:`safe_text` or ``rich.text.Text(...)``; pane ``border_title``
and ``border_subtitle`` are ALWAYS assigned ``rich.text.Text`` instances and
all ``Static`` widgets set ``markup=False``, so hostile filenames, feature
refs, or history remarks can never inject Rich markup or ``@click`` actions.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Mapping, Optional, Self, Sequence, Tuple

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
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

#: Panel width breakpoint below which compact borderless C2 mode activates.
_CDFX_IMPORT_NARROW_COLS: int = 85

#: Panel width breakpoint below which table stacks above detail panes (R-TB3.13, E3 F-1).
_CDFX_IMPORT_COMPACT_SPLIT_COLS: int = 110

#: Status filter pills in bar order (IDs: ``#cdfx_imp_st_<key>``).
_CDFX_STATUS_PILLS: Tuple[Tuple[str, str], ...] = (
    ("all", "All"),
    ("ready", "Ready"),
    ("warning", "Warn"),
    ("blocked", "Blocked"),
)

#: Category filter chips in bar order (IDs: ``#cdfx_imp_cat_<key>``).
_CDFX_CATEGORY_CHIPS: Tuple[Tuple[str, str], ...] = (
    ("all", "All"),
    ("value", "Value"),
    ("curve", "Curve"),
    ("map", "Map"),
    ("val_blk", "ValBlk"),
    ("ascii", "ASCII"),
)

#: Reconciliation status -> (1-cell badge text, Rich style) — obeys TUI-GLYPH-01.
_STATUS_BADGE: Dict[str, Tuple[str, str]] = {
    "ready": ("✓ RDY", f"bold {GREEN}"),
    "warning": ("▲ WRN", f"bold {YELLOW}"),
    "blocked": ("✗ BLK", f"bold {RED}"),
    "unchanged": ("· EQ", LABEL),
}

#: Compact category abbreviations for the instance table.
_CAT_ABBR: Dict[str, str] = {
    "VALUE": "VAL",
    "BOOLEAN": "BOOL",
    "CURVE": "CRV",
    "MAP": "MAP",
    "VAL_BLK": "VBLK",
    "ASCII": "ASC",
    "COM_AXIS": "AXIS",
    "UNSUPPORTED": "UNS",
}

#: 1-cell Unicode sparkline ramp for 1D CURVE / VAL_BLK previews.
_SPARK_BLOCKS: str = "▁▂▃▄▅▆▇█"

#: Regex parsing ``RxC`` matrix headers emitted in ``CdfxImportItem.values_preview``.
_MATRIX_HEADER_RE = re.compile(r"^\s*(\d+)x(\d+)\b")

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


def _fmt_addr(value: Optional[int]) -> str:
    """Format an optional unsigned ECU address as 8-digit uppercase hex."""
    return (
        f"0x{value:08X}"
        if isinstance(value, int) and not isinstance(value, bool)
        else "-"
    )


def _clip(text: str, max_len: int) -> str:
    """Scrub control characters via :func:`safe_text` and cap length."""
    clean = safe_text(str(text)).plain
    return clean if len(clean) <= max_len else clean[: max(1, max_len - 1)] + "…"


def _parse_numeric_values(values: Sequence[Any]) -> List[float]:
    """Parse finite numeric floats from raw CDFX string tokens."""
    parsed: List[float] = []
    for tok in values:
        try:
            num = float(str(tok).strip())
        except (TypeError, ValueError):
            continue
        if num == num and num not in (float("inf"), float("-inf")):
            parsed.append(num)
    return parsed


def _build_sparkline(numbers: Sequence[float], max_width: int = 32) -> str:
    """Render a compact 1-cell Unicode sparkline over ``numbers``."""
    if not numbers:
        return ""
    if len(numbers) > max_width:
        step = (len(numbers) - 1) / max(1, max_width - 1)
        sampled = [numbers[int(round(i * step))] for i in range(max_width)]
    else:
        sampled = list(numbers)
    lo = min(sampled)
    hi = max(sampled)
    if hi <= lo:
        return _SPARK_BLOCKS[len(_SPARK_BLOCKS) // 2] * len(sampled)
    span = hi - lo
    last_idx = len(_SPARK_BLOCKS) - 1
    return "".join(
        _SPARK_BLOCKS[max(0, min(last_idx, int(round(((v - lo) / span) * last_idx))))]
        for v in sampled
    )


def _format_hex_preview(encoded: Sequence[int], limit: int = 16) -> str:
    """Format encoded ECU bytes as uppercase hex pairs with compact tail note."""
    if not encoded:
        return "-"
    head = " ".join(f"{int(b) & 0xFF:02X}" for b in encoded[:limit])
    if len(encoded) > limit:
        return f"{head} … (+{len(encoded) - limit}B)"
    return head


def _derive_map_shape(item: Any, total_values: int) -> Tuple[int, int]:
    """Derive ``(n_rows, n_cols)`` for a MAP item from verified item fields only."""
    if total_values <= 0:
        return (0, 0)
    axis_x = getattr(item, "axis_x", None)
    axis_y = getattr(item, "axis_y", None)
    x_pts = getattr(axis_x, "points", ()) if axis_x is not None else ()
    y_pts = getattr(axis_y, "points", ()) if axis_y is not None else ()
    nx = len(x_pts)
    ny = len(y_pts)
    if nx > 0 and ny > 0 and nx * ny == total_values:
        return (ny, nx)
    preview = str(getattr(item, "values_preview", "") or "")
    match = _MATRIX_HEADER_RE.match(preview)
    if match:
        n_rows = int(match.group(1))
        n_cols = int(match.group(2))
        if n_rows > 0 and n_cols > 0:
            return (n_rows, n_cols)
    if nx > 0 and total_values % nx == 0:
        return (total_values // nx, nx)
    if ny > 0 and total_values % ny == 0:
        return (ny, total_values // ny)
    n_cols = min(4, total_values)
    n_rows = (total_values + n_cols - 1) // n_cols
    return (n_rows, n_cols)


def _matches_category(item: Any, category_filter: str) -> bool:
    """Return True when ``item.category`` belongs to ``category_filter``."""
    if category_filter == "all":
        return True
    cat = str(getattr(item, "category", "") or "").upper()
    if category_filter == "value":
        return cat in ("VALUE", "BOOLEAN")
    return cat == category_filter.upper()


class CdfxImportPanel(Container):
    """
    Summary:
        Presentational **C2 Category & Feature Explorer** CDFX calibration
        import workbench mounted inside ``#screen_patch``. Composes a path
        bar with Load/Close controls, category filter chips (``All`` /
        ``Value`` / ``Curve`` / ``Map`` / ``ValBlk`` / ``ASCII``) with live
        symbol/feature search, target action buttons (``Stage Patch``,
        ``Create Check``, ``Watchlist``) plus Report/Copy controls, a status
        line, a left instance ``DataTable``, and a right split showing a
        category-aware Visual Preview (scalar limits ruler, curve/val-block
        sparkline, or 2D map grid) above an Origin/Flags/History provenance
        card.

    Args:
        classes (str): Optional initial CSS class list (e.g. ``"hidden"``).

    Returns:
        None

    Raises:
        None

    Data Flow:
        - Load button / Enter -> :class:`LoadRequested` -> ``PatchMixin``
          parses & reconciles via headless services -> calls
          :meth:`render_plan` (or :meth:`set_status` on refusal without
          clearing a prior valid plan).
        - Target buttons -> :class:`ApplyTargetRequested` -> ``PatchMixin``
          stages Patch, writes/loads Check, or updates A2L Explorer watchlist.
        - Export Report -> :class:`ReportRequested` -> ``PatchMixin`` writes
          MD + HTML CDFX import reports.
        - Copy Row / ``ctrl+c`` -> :class:`CopyRequested` -> ``PatchMixin``
          routes TSV text through ``S19TuiApp.copy_to_clipboard``.
        - Close -> :class:`CloseRequested` -> ``PatchMixin`` restores
          ``#patch_editor_panel``.

    Dependencies:
        Uses:
            - :class:`OsClipboardInput`
            - :func:`safe_text`
            - ``s19_app.tui.insight_style`` palette constants
        Used by:
            - ``S19TuiApp._compose_screen_patch``
            - ``PatchMixin``

    Example:
        >>> panel = CdfxImportPanel(classes="hidden")
        >>> panel.id
        'cdfx_import_panel'
    """

    BINDINGS = [
        Binding("ctrl+c", "copy_highlighted_row", "Copy row", show=False),
        Binding("ctrl+e", "export_json", "Export JSON", show=False),
        Binding("m", "toggle_more_actions", "More actions", show=False),
    ]

    class LoadRequested(Message):
        """Posted when the operator requests loading and reconciling a ``.cdfx`` file."""

        def __init__(self, path: str) -> None:
            super().__init__()
            self.path = path

    class ApplyTargetRequested(Message):
        """Posted when the operator applies visible CDFX items to a target surface."""

        def __init__(self, target: str, selected_names: Tuple[str, ...]) -> None:
            super().__init__()
            self.target = target
            self.selected_names = selected_names

    class ExportJsonRequested(Message):
        """Posted when the operator requests the validated Patch JSON export modal."""

        def __init__(self, selected_names: Tuple[str, ...]) -> None:
            super().__init__()
            self.selected_names = selected_names

    class ReportRequested(Message):
        """Posted when the operator requests Markdown + HTML CDFX import reports."""

        def __init__(self, dest_input: str) -> None:
            super().__init__()
            self.dest_input = dest_input

    class CopyRequested(Message):
        """Posted when the operator copies the highlighted CDFX item row."""

        def __init__(self, text: str) -> None:
            super().__init__()
            self.text = text

    class CloseRequested(Message):
        """Posted when the operator closes the CDFX import workbench."""

        def __init__(self) -> None:
            super().__init__()

    class OpenPatchRequested(Message):
        """Posted when the operator clicks the post-export ``Open Patch →`` handoff chip."""

        def __init__(self, written_path: str) -> None:
            super().__init__()
            self.written_path = written_path

    class CopyFunnelRequested(Message):
        """Posted when the operator clicks ``Copy Funnel → Flow`` after a Funnel export."""

        def __init__(self, funnel_snippet: str) -> None:
            super().__init__()
            self.funnel_snippet = funnel_snippet

    def __init__(self, *, classes: str = "") -> None:
        super().__init__(id="cdfx_import_panel", classes=classes)
        self._plan: Any = None
        self._category_filter: str = "all"
        self._status_filter: str = "all"
        self._search_query: str = ""
        self._visible_rows: List[Any] = []
        self._selected_index: int = -1
        self._last_exported_path: str = ""
        self._last_funnel_snippet: str = ""
        self._more_open_override: Optional[bool] = None
        self._limits_by_symbol: Dict[str, Tuple[Optional[float], Optional[float]]] = {}
        self._load_seq: int = 0
        self._panel_width: int = 0

    def compose(self) -> ComposeResult:
        """
        Summary:
            Compose the CDFX path bar, category filter chip strip + search box,
            target/export action bar, status strip, left instance table pane,
            and right visual-preview + provenance pane.

        Args:
            None

        Returns:
            ComposeResult: Child widgets forming ``#cdfx_import_panel``.

        Raises:
            None

        Data Flow:
            - Assigns all pane ``border_title`` labels via ``rich.text.Text`` (C-17).
            - Mounts only :class:`OsClipboardInput` instances for text entry.

        Dependencies:
            Uses:
                - :class:`OsClipboardInput`
                - ``DataTable``, ``Static``, ``VerticalScroll``
            Used by:
                - Textual DOM mounting when ``S19TuiApp`` composes ``#screen_patch``

        Example:
            >>> panel = CdfxImportPanel(classes="hidden")
            >>> panel.has_class("hidden")
            True
        """
        yield Horizontal(
            Label("CDFX:", classes="cdfx-imp-field-label"),
            OsClipboardInput(
                placeholder="path to .cdfx file",
                id="cdfx_imp_path",
                compact=True,
            ),
            Button("Load", id="cdfx_imp_load_button", classes="cdfx-imp-btn -primary", compact=True),
            Button("Close", id="cdfx_imp_close_button", classes="cdfx-imp-btn", compact=True),
            id="cdfx_imp_path_row",
        )
        yield Horizontal(
            *[
                Button(
                    label,
                    id=f"cdfx_imp_cat_{key}",
                    classes=(
                        "cdfx-imp-cat-chip -selected"
                        if key == self._category_filter
                        else "cdfx-imp-cat-chip"
                    ),
                    compact=True,
                )
                for key, label in _CDFX_CATEGORY_CHIPS
            ],
            ListFilterInput(
                placeholder="filter symbol / feature or paste list",
                id="cdfx_imp_search",
                compact=True,
            ),
            id="cdfx_imp_filter_row",
        )
        yield Horizontal(
            *[
                Button(
                    label,
                    id=f"cdfx_imp_st_{key}",
                    classes=(
                        "cdfx-imp-status-chip -selected"
                        if key == self._status_filter
                        else "cdfx-imp-status-chip"
                    ),
                    compact=True,
                )
                for key, label in _CDFX_STATUS_PILLS
            ],
            id="cdfx_imp_status_row",
        )
        yield Vertical(
            Horizontal(
                Button(
                    "Stage Patch",
                    id="cdfx_imp_apply_patch",
                    classes="cdfx-imp-action-btn -primary",
                    compact=True,
                ),
                Button(
                    "Export JSON…",
                    id="cdfx_imp_export_json_button",
                    classes="cdfx-imp-action-btn",
                    compact=True,
                ),
                Button(
                    "Create Check",
                    id="cdfx_imp_apply_check",
                    classes="cdfx-imp-action-btn",
                    compact=True,
                ),
                Button(
                    "Watchlist",
                    id="cdfx_imp_apply_watchlist",
                    classes="cdfx-imp-action-btn",
                    compact=True,
                ),
                Button(
                    "⋯ More",
                    id="cdfx_imp_more_button",
                    classes="cdfx-imp-action-btn",
                    compact=True,
                ),
                id="cdfx_imp_action_row_primary",
            ),
            Horizontal(
                Button(
                    "Export Report",
                    id="cdfx_imp_report_button",
                    classes="cdfx-imp-action-btn",
                    compact=True,
                ),
                Button(
                    "Copy Row",
                    id="cdfx_imp_copy_button",
                    classes="cdfx-imp-action-btn",
                    compact=True,
                ),
                Button(
                    "Open Patch →",
                    id="cdfx_handoff_open_patch",
                    classes="cdfx-imp-action-btn",
                    compact=True,
                ),
                Button(
                    "Copy Funnel → Flow",
                    id="cdfx_handoff_copy_funnel",
                    classes="cdfx-imp-action-btn",
                    compact=True,
                ),
                OsClipboardInput(
                    placeholder="report dir (optional)",
                    id="cdfx_imp_report_dest",
                    compact=True,
                ),
                id="cdfx_imp_action_row_secondary",
            ),
            id="cdfx_imp_action_row",
        )
        yield Static(
            "Enter a .cdfx file path and press Load (requires a loaded A2L).",
            id="cdfx_imp_status",
            classes="sev-info",
            markup=False,
        )

        list_pane = Container(
            DataTable(id="cdfx_imp_table", cursor_type="row"),
            id="cdfx_imp_list_pane",
            classes="cdfx-imp-pane cdfx-imp-list-pane",
        )
        list_pane.border_title = Text("INSTANCES")

        detail_pane = Container(
            VerticalScroll(
                Static(
                    "Visual preview appears here once a .cdfx plan is loaded.",
                    id="cdfx_imp_preview",
                    markup=False,
                ),
                id="cdfx_imp_preview_scroll",
                classes="cdfx-imp-detail-scroll",
            ),
            VerticalScroll(
                Static(
                    "Origin, feature, flags, warnings, and calibration history appear here.",
                    id="cdfx_imp_provenance",
                    markup=False,
                ),
                id="cdfx_imp_provenance_scroll",
                classes="cdfx-imp-detail-scroll",
            ),
            id="cdfx_imp_detail_pane",
            classes="cdfx-imp-pane cdfx-imp-detail-pane",
        )
        detail_pane.border_title = Text("PREVIEW & PROVENANCE")

        yield Horizontal(list_pane, detail_pane, id="cdfx_imp_split")

    def on_mount(self) -> None:
        """Install fixed ``DataTable`` columns once at mount and apply width regime."""
        table = self.query_one("#cdfx_imp_table", DataTable)
        if not table.columns:
            table.add_columns("Status", "Cat", "Symbol", "Feature")
        self.query_one("#cdfx_handoff_open_patch", Button).display = False
        self.query_one("#cdfx_handoff_copy_funnel", Button).display = False
        self._apply_width_class(self.size.width)

    def set_exported_patch(self, written_path: str, funnel_snippet: str = "") -> None:
        """Record the last exported Patch JSON path / Funnel snippet and reveal handoff chips."""
        self._last_exported_path = safe_text(str(written_path or "")).plain
        self._last_funnel_snippet = str(funnel_snippet or "").strip()
        self.query_one("#cdfx_handoff_open_patch", Button).display = bool(self._last_exported_path)
        self.query_one("#cdfx_handoff_copy_funnel", Button).display = bool(self._last_funnel_snippet)
        if self._last_exported_path or self._last_funnel_snippet:
            self._more_open_override = True
            self._sync_secondary_action_row()

    def invalidate_load(self) -> None:
        """Bump monotonic load sequence so any in-flight off-thread load discards stale results."""
        self._load_seq += 1

    def on_resize(self, event: events.Resize) -> None:
        """Toggle compact narrow/split regimes and sync secondary overflow bar."""
        self._apply_width_class(event.size.width)

    def _sync_secondary_action_row(self) -> None:
        """Show/hide secondary action row cleanly (unloaded stays visible for R-U2.2, E3 F-1)."""
        try:
            sec_row = self.query_one("#cdfx_imp_action_row_secondary")
            more_btn = self.query_one("#cdfx_imp_more_button", Button)
        except Exception:
            return
        if self._more_open_override is not None:
            show_sec = self._more_open_override
        elif self._plan is None:
            show_sec = True
        else:
            width = self._panel_width or self.size.width or 120
            show_sec = width >= _CDFX_IMPORT_COMPACT_SPLIT_COLS
        sec_row.display = show_sec
        more_btn.label = "⋯ Less" if show_sec else "⋯ More"
        more_btn.refresh(layout=True)

    def _apply_width_class(self, width: int) -> None:
        """Apply ``cdfx-imp-narrow`` (<85) and ``-compact-split`` (<110) regimes."""
        if width <= 0:
            return
        self._panel_width = width
        self.set_class(width < _CDFX_IMPORT_NARROW_COLS, "cdfx-imp-narrow")
        self.set_class(width < _CDFX_IMPORT_COMPACT_SPLIT_COLS, "-compact-split")
        self._sync_secondary_action_row()

    def remove_class(self, *class_names: str, update: bool = True) -> Self:
        """Focus ``#cdfx_imp_path`` when revealed with no loaded CDFX plan (R-U2.2)."""
        was_hidden = self.has_class("hidden")
        result = super().remove_class(*class_names, update=update)
        if was_hidden and not self.has_class("hidden") and self.is_mounted and self._plan is None:
            self.call_after_refresh(self._focus_path_on_open, 1)
        return result

    def _focus_path_on_open(self, waits: int = 1) -> None:
        """Land focus directly on ``#cdfx_imp_path`` without stealing modal/dropdown focus."""
        if not self.is_mounted or self.has_class("hidden") or not self.display:
            return
        if self._plan is not None:
            return
        try:
            app = self.app
            if app.screen is not app.default_screen:
                return
            if getattr(app, "_n1_open_group", None):
                return
            for dd in app.query("#n1_dropdown.-open"):
                if dd.display:
                    return
            for pal in app.query("#command_palette"):
                if not pal.has_class("hidden") and pal.display:
                    return
            inp = self.query_one("#cdfx_imp_path", OsClipboardInput)
        except Exception:
            return
        if not inp.focusable:
            return
        if inp.region.area <= 0:
            if waits > 0:
                self.call_after_refresh(self._focus_path_on_open, waits - 1)
            return
        try:
            app.default_screen.set_focus(inp)
        except Exception:
            pass

    def has_plan(self) -> bool:
        """
        Summary:
            Report whether a non-refused ``CdfxImportPlan`` is currently loaded
            and rendered in this panel.

        Args:
            None

        Returns:
            bool: ``True`` when a valid non-refused import plan is rendered.

        Raises:
            None

        Data Flow:
            - Inspects ``self._plan`` and its ``refused`` attribute.

        Dependencies:
            Used by:
                - ``PatchMixin.on_cdfx_import_panel_report_requested``
                - :meth:`on_button_pressed`

        Example:
            >>> panel = CdfxImportPanel()
            >>> panel.has_plan()
            False
        """
        return self._plan is not None and not getattr(self._plan, "refused", True)

    def selected_item(self) -> Any:
        """
        Summary:
            Return the currently highlighted ``CdfxImportItem`` in the filtered
            instance table, or ``None`` when no item is visible/highlighted.

        Args:
            None

        Returns:
            Any: Highlighted ``CdfxImportItem``, or ``None``.

        Raises:
            None

        Data Flow:
            - Indexes ``self._visible_rows`` using ``self._selected_index``.

        Dependencies:
            Used by:
                - :meth:`action_copy_highlighted_row`
                - External inspection / tests

        Example:
            >>> panel = CdfxImportPanel()
            >>> panel.selected_item() is None
            True
        """
        if 0 <= self._selected_index < len(self._visible_rows):
            return self._visible_rows[self._selected_index]
        return None

    def set_status(self, message: str, severity: str = "") -> None:
        """
        Summary:
            Update ``#cdfx_imp_status`` with control-scrubbed plain text and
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
                - ``PatchMixin.on_cdfx_import_panel_*``
                - :meth:`render_plan`

        Example:
            >>> # panel.set_status("CDFX load refused: no A2L loaded", "warning")
        """
        css_class = _SEVERITY_CLASS_MAP.get(
            (severity or "").strip().lower(), "sev-info"
        )
        status = self.query_one("#cdfx_imp_status", Static)
        status.update(safe_text(str(message)).plain)
        for cls in ("sev-info", "sev-ok", "sev-warning", "sev-error", "sev-neutral"):
            status.set_class(cls == css_class, cls)

    def render_plan(
        self,
        plan: Any,
        *,
        limits_by_symbol: Optional[Mapping[str, Tuple[Optional[float], Optional[float]]]] = None,
    ) -> None:
        """Render a completed ``CdfxImportPlan`` with optional A2L limits bounds (R-TB3.12)."""
        self._plan = plan
        self._limits_by_symbol = (
            dict(limits_by_symbol) if limits_by_symbol is not None else {}
        )
        label = str(getattr(plan, "source_label", "") or "cdfx")
        list_pane = self.query_one("#cdfx_imp_list_pane", Container)
        list_pane.border_subtitle = Text(_clip(label, 48))

        self._update_status_pill_labels(plan)
        self._sync_secondary_action_row()
        self._populate_table()

        counts = getattr(plan, "counts", None) or {}
        ready = int(counts.get("ready", 0))
        warning = int(counts.get("warning", 0))
        blocked = int(counts.get("blocked", 0))
        unchanged = int(counts.get("unchanged", 0))
        total = len(getattr(plan, "items", ()) or ())
        sev = "error" if (blocked > 0 and ready == 0 and warning == 0) else (
            "warning" if (blocked > 0 or warning > 0) else "ok"
        )
        summary = (
            f"Loaded {label}: {total} item(s) — "
            f"{ready} ready, {warning} warn, {blocked} blocked, {unchanged} unchanged."
        )
        diags = getattr(plan, "diagnostics", ()) or ()
        if diags:
            summary += f" Note: {diags[0]}"
        self.set_status(summary, sev)

    def _update_status_pill_labels(self, plan: Any) -> None:
        """Update live status pill counts directly from ``plan.items`` (E3 F-8)."""
        items: Sequence[Any] = getattr(plan, "items", ()) or ()
        st_counts = {
            "all": len(items),
            "ready": sum(1 for it in items if str(getattr(it, "status", "")) == "ready"),
            "warning": sum(1 for it in items if str(getattr(it, "status", "")) == "warning"),
            "blocked": sum(1 for it in items if str(getattr(it, "status", "")) == "blocked"),
        }
        for key, base_lbl in _CDFX_STATUS_PILLS:
            try:
                pill = self.query_one(f"#cdfx_imp_st_{key}", Button)
            except Exception:
                continue
            pill.label = f"{base_lbl} {st_counts[key]}"
            pill.set_class(key == self._status_filter, "-selected")
            pill.refresh(layout=True)

    def _filtered_items(self) -> List[Any]:
        """Filter ``self._plan.items`` by category chip, status pill, and search query."""
        if self._plan is None:
            return []
        items: Sequence[Any] = getattr(self._plan, "items", ()) or ()
        matched = [it for it in items if _matches_category(it, self._category_filter)]
        if self._status_filter != "all":
            matched = [
                it
                for it in matched
                if str(getattr(it, "status", "") or "") == self._status_filter
            ]
        return filter_rows_by_query(
            matched,
            self._search_query,
            primary_key=lambda it: str(getattr(it, "short_name", "") or ""),
            secondary_keys=lambda it: (
                str(getattr(it, "feature_ref", "") or ""),
                str(getattr(it, "long_name", "") or ""),
                str(getattr(it, "variant_id", "") or ""),
            ),
        )

    def _populate_table(self) -> None:
        """
        Summary:
            Rebuild ``#cdfx_imp_table`` from :meth:`_filtered_items`, refresh
            the ``INSTANCES`` pane ``Text`` border title, and synchronize the
            right-hand visual preview and provenance card to row 0.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Adds every table cell as a markup-safe ``rich.text.Text``.
            - Updates ``self._selected_index`` and invokes :meth:`_render_detail`.

        Dependencies:
            Uses:
                - :meth:`_filtered_items`
                - :meth:`_render_detail`
            Used by:
                - :meth:`render_plan`
                - :meth:`on_button_pressed`
                - :meth:`on_input_changed`

        Example:
            >>> # panel._populate_table()
        """
        self._visible_rows = self._filtered_items()
        table = self.query_one("#cdfx_imp_table", DataTable)
        table.clear()
        for idx, item in enumerate(self._visible_rows):
            status = str(getattr(item, "status", "blocked") or "blocked")
            badge, bstyle = _STATUS_BADGE.get(status, ("· ?", LABEL))
            cat = str(getattr(item, "category", "") or "")
            cat_abbr = _CAT_ABBR.get(cat.upper(), _clip(cat, 4))
            sym_txt = _clip(str(getattr(item, "short_name", "") or "-"), 24)
            feat_txt = _clip(str(getattr(item, "feature_ref", "") or "-"), 18)
            table.add_row(
                Text(badge, style=bstyle),
                Text(cat_abbr, style=CYAN),
                Text(sym_txt, style=VALUE if status == "unchanged" else bstyle),
                Text(feat_txt, style=LABEL),
                key=str(idx),
            )

        total_items = (
            len(getattr(self._plan, "items", ()) or ())
            if self._plan is not None
            else 0
        )
        list_pane = self.query_one("#cdfx_imp_list_pane", Container)
        list_pane.border_title = Text(
            f"INSTANCES ({len(self._visible_rows)}/{total_items})"
        )

        if self._visible_rows:
            self._selected_index = 0
            self._render_detail(self._visible_rows[0])
        else:
            self._selected_index = -1
            self._render_detail(None)

    def _build_preview_text(self, item: Any) -> Text:
        """
        Summary:
            Build the category-aware C2 Visual Preview ``Text`` for ``item``
            using only verified ``CdfxImportItem`` attributes (scalar limits
            ruler, 1D curve/val-block sparkline, or compact 2D map grid).

        Args:
            item (Any): Highlighted ``CdfxImportItem``.

        Returns:
            Text: Markup-safe Rich ``Text`` for ``#cdfx_imp_preview``.

        Raises:
            None

        Data Flow:
            - Renders badge, symbol name, category, optional long name,
              resolved address/length/line, and category-specific visualization
              plus encoded byte preview.

        Dependencies:
            Uses:
                - :func:`safe_text`
                - :func:`_build_sparkline`
                - :func:`_derive_map_shape`
                - :func:`_format_hex_preview`
            Used by:
                - :meth:`_render_detail`

        Example:
            >>> # text = panel._build_preview_text(item)
        """
        out = Text()
        status = str(getattr(item, "status", "blocked") or "blocked")
        badge, bstyle = _STATUS_BADGE.get(status, ("· ?", LABEL))
        cat = str(getattr(item, "category", "") or "").upper()
        short_name = str(getattr(item, "short_name", "") or "-")
        long_name = str(getattr(item, "long_name", "") or "")
        address = getattr(item, "address", None)
        byte_len = getattr(item, "byte_length", None)
        line_no = getattr(item, "line_no", 0)
        cdfx_unit = str(getattr(item, "cdfx_unit", "") or "-")
        a2l_unit = str(getattr(item, "a2l_unit", "") or "-")
        values_preview = str(getattr(item, "values_preview", "") or "-")
        values_raw: Sequence[str] = getattr(item, "values_raw", ()) or ()
        encoded_bytes: Sequence[int] = getattr(item, "encoded_bytes", ()) or ()
        warnings: Sequence[str] = getattr(item, "warnings", ()) or ()

        out.append(badge + " ", style=bstyle)
        out.append_text(safe_text(short_name, style=f"bold {VALUE}"))
        out.append("  [", style=CYAN)
        out.append_text(safe_text(cat or "-", style=CYAN))
        out.append("]\n", style=CYAN)
        if long_name:
            out.append_text(safe_text(long_name, style=LABEL))
            out.append("\n")

        len_str = f"{byte_len}B" if byte_len is not None else "-"
        out.append("Addr ", style=LABEL)
        out.append(_fmt_addr(address), style=PURPLE if address is not None else DGRAY)
        out.append("  Len ", style=LABEL)
        out.append(len_str, style=VALUE)
        out.append("  Unit ", style=LABEL)
        out.append_text(safe_text(f"{cdfx_unit} / {a2l_unit}", style=VALUE))
        if line_no:
            out.append(f"  L{line_no}", style=DGRAY)
        out.append("\n")

        if cat in ("CURVE", "VAL_BLK") or (cat == "COM_AXIS" and len(values_raw) > 1):
            nums = _parse_numeric_values(values_raw)
            if nums:
                spark = _build_sparkline(nums, max_width=28)
                out.append_text(safe_text(f"{cat} ({len(nums)} pts) ", style=LABEL))
                out.append(f"[{min(nums):g} .. {max(nums):g}]\n", style=VALUE)
                out.append("Spark  ", style=LABEL)
                out.append(spark + "\n", style=f"bold {CYAN}")
            else:
                out.append("Values ", style=LABEL)
                out.append_text(safe_text(values_preview, style=VALUE))
                out.append("\n")
            axis_x = getattr(item, "axis_x", None)
            if axis_x is not None:
                pts = getattr(axis_x, "points", ()) or ()
                a_cat = str(getattr(axis_x, "category", "") or "AXIS")
                a_unit = str(getattr(axis_x, "unit", "") or "")
                a_ref = str(getattr(axis_x, "instance_ref", "") or "")
                out.append("Axis X ", style=LABEL)
                if pts:
                    span_txt = f"{pts[0]} .. {pts[-1]} ({len(pts)} pts)"
                elif a_ref:
                    span_txt = f"ref={a_ref}"
                else:
                    span_txt = "-"
                unit_suffix = f" [{a_unit}]" if a_unit else ""
                out.append_text(safe_text(f"{a_cat}{unit_suffix}: {span_txt}", style=VALUE))
                out.append("\n")
        elif cat == "MAP":
            n_rows, n_cols = _derive_map_shape(item, len(values_raw))
            out.append(f"MAP Grid ({n_rows}x{n_cols}, {len(values_raw)} cells)\n", style=f"bold {HILITE}")
            if n_rows > 0 and n_cols > 0 and values_raw:
                show_r = min(n_rows, 5)
                show_c = min(n_cols, 5)
                for r_idx in range(show_r):
                    start = r_idx * n_cols
                    row_slice = values_raw[start : start + show_c]
                    cells = "  ".join(f"{_clip(tok, 7):>7}" for tok in row_slice)
                    if n_cols > show_c:
                        cells += "  …"
                    out.append(f"  r{r_idx}: ", style=LABEL)
                    out.append_text(safe_text(cells, style=CYAN if r_idx % 2 == 0 else VALUE))
                    out.append("\n")
                if n_rows > show_r:
                    out.append(f"  … (+{n_rows - show_r} more row(s))\n", style=DGRAY)
            else:
                out.append("Values ", style=LABEL)
                out.append_text(safe_text(values_preview, style=VALUE))
                out.append("\n")
            for axis_lbl, axis_obj in (("Axis X", getattr(item, "axis_x", None)), ("Axis Y", getattr(item, "axis_y", None))):
                if axis_obj is None:
                    continue
                pts = getattr(axis_obj, "points", ()) or ()
                a_ref = str(getattr(axis_obj, "instance_ref", "") or "")
                if pts:
                    summary_txt = f"{pts[0]} .. {pts[-1]} ({len(pts)} pts)"
                elif a_ref:
                    summary_txt = f"ref={a_ref}"
                else:
                    continue
                out.append(f"{axis_lbl} ", style=LABEL)
                out.append_text(safe_text(summary_txt, style=VALUE))
                out.append("\n")
        else:
            scalar_val = values_preview if values_preview != "-" else (
                values_raw[0] if values_raw else "-"
            )
            out.append("Value  ", style=LABEL)
            out.append_text(safe_text(scalar_val, style=f"bold {VALUE}"))
            out.append("\n")
            joined_warn = " ".join(str(w) for w in warnings).lower()
            has_limit_warn = any(
                kw in joined_warn for kw in ("limit", "below", "above", "range", "bound")
            )
            out.append("Limits ", style=LABEL)
            lo_hi = self._limits_by_symbol.get(short_name)
            if lo_hi is None:
                raw_lo = getattr(item, "lower_limit", None)
                raw_hi = getattr(item, "upper_limit", None)
                if raw_lo is not None or raw_hi is not None:
                    lo_hi = (raw_lo, raw_hi)
            lo_val: Optional[float] = None
            hi_val: Optional[float] = None
            if lo_hi is not None:
                for idx_b, raw_b in enumerate(lo_hi[:2]):
                    if raw_b is None or isinstance(raw_b, bool):
                        continue
                    try:
                        parsed_b = float(raw_b)
                    except (TypeError, ValueError):
                        continue
                    if math.isfinite(parsed_b):
                        if idx_b == 0:
                            lo_val = parsed_b
                        else:
                            hi_val = parsed_b
            scalar_num: Optional[float] = None
            if cat != "ASCII":
                for cand_tok in (values_raw[0] if values_raw else None, scalar_val):
                    if cand_tok is None or isinstance(cand_tok, bool):
                        continue
                    try:
                        parsed_v = float(str(cand_tok).strip())
                    except (TypeError, ValueError):
                        continue
                    if math.isfinite(parsed_v):
                        scalar_num = parsed_v
                        break
            if cat != "ASCII" and (lo_val is not None or hi_val is not None):
                lo_s = f"{lo_val:g}" if lo_val is not None else "-inf"
                hi_s = f"{hi_val:g}" if hi_val is not None else "+inf"
                out.append(f"[{lo_s}..{hi_s}] ", style=LABEL)

            if status == "blocked":
                out.append("├──────✗──────┤ BLOCKED\n", style=f"bold {RED}")
            elif (
                scalar_num is not None
                and lo_val is not None
                and hi_val is not None
                and lo_val < hi_val
            ):
                if scalar_num < lo_val:
                    out.append("▲├────────────┤ LIMIT WARN\n", style=f"bold {YELLOW}")
                elif scalar_num > hi_val:
                    out.append("├────────────┤▲ LIMIT WARN\n", style=f"bold {YELLOW}")
                else:
                    pos = max(0, min(12, int(round(((scalar_num - lo_val) / (hi_val - lo_val)) * 12))))
                    marker = "▲" if (has_limit_warn or warnings) else "●"
                    bar = "─" * pos + marker + "─" * (12 - pos)
                    tag = "LIMIT WARN" if has_limit_warn else ("WARN" if warnings else "OK")
                    st_col = f"bold {YELLOW}" if (has_limit_warn or warnings) else f"bold {GREEN}"
                    out.append(f"├{bar}┤ {tag}\n", style=st_col)
            elif has_limit_warn:
                if "below" in joined_warn or "lower" in joined_warn:
                    out.append("▲├────────────┤ LIMIT WARN\n", style=f"bold {YELLOW}")
                elif "above" in joined_warn or "upper" in joined_warn:
                    out.append("├────────────┤▲ LIMIT WARN\n", style=f"bold {YELLOW}")
                else:
                    out.append("├──────▲──────┤ LIMIT WARN\n", style=f"bold {YELLOW}")
            elif warnings:
                out.append("├──────▲──────┤ WARN\n", style=f"bold {YELLOW}")
            else:
                out.append("├──────●──────┤ OK\n", style=f"bold {GREEN}")

        out.append("Bytes  ", style=LABEL)
        out.append(
            _format_hex_preview(encoded_bytes),
            style=GREEN if encoded_bytes else DGRAY,
        )
        return out

    def _build_provenance_text(self, item: Any) -> Text:
        """
        Summary:
            Build the Origin / Feature / Variant / Flags / Warnings / History
            provenance card ``Text`` for ``item`` with all untrusted strings
            escaped via :func:`safe_text`.

        Args:
            item (Any): Highlighted ``CdfxImportItem``.

        Returns:
            Text: Markup-safe Rich ``Text`` for ``#cdfx_imp_provenance``.

        Raises:
            None

        Data Flow:
            - Reads ``self._plan.origin`` and ``self._plan.source_label`` plus
              ``item.feature_ref``, ``item.variant_id``, ``item.flags``,
              ``item.block_reason``, ``item.warnings``, and ``item.history``.

        Dependencies:
            Uses:
                - :func:`safe_text`
            Used by:
                - :meth:`_render_detail`

        Example:
            >>> # prov = panel._build_provenance_text(item)
        """
        out = Text()
        out.append("PROVENANCE & HISTORY\n", style=f"bold {HILITE}")

        if self._plan is not None:
            src_label = str(getattr(self._plan, "source_label", "") or "-")
            out.append("Source  ", style=LABEL)
            out.append_text(safe_text(src_label, style=VALUE))
            out.append("\n")

            origin = getattr(self._plan, "origin", None)
            if origin is not None:
                sym_file = (
                    getattr(origin, "symbolic_file_name", "")
                    or getattr(origin, "symbolic_file_posix", "")
                    or getattr(origin, "symbolic_file_raw", "")
                    or getattr(origin, "symbolic_file", "")
                    or "-"
                )
                data_file = (
                    getattr(origin, "data_file_name", "")
                    or getattr(origin, "data_file_posix", "")
                    or getattr(origin, "data_file_raw", "")
                    or getattr(origin, "data_file", "")
                    or "-"
                )
                out.append("Origin  ", style=LABEL)
                out.append("sym=", style=DGRAY)
                out.append_text(safe_text(str(sym_file), style=VALUE))
                out.append("  data=", style=DGRAY)
                out.append_text(safe_text(str(data_file), style=VALUE))
                if getattr(origin, "traversal_flagged", False):
                    out.append(" [traversal neutralized]", style=f"bold {YELLOW}")
                out.append("\n")

        feature_ref = str(getattr(item, "feature_ref", "") or "-")
        variant_id = str(getattr(item, "variant_id", "") or "-")
        flags: Sequence[str] = getattr(item, "flags", ()) or ()
        out.append("Feature ", style=LABEL)
        out.append_text(safe_text(feature_ref, style=CYAN))
        out.append("  Variant ", style=LABEL)
        out.append_text(safe_text(variant_id, style=VALUE))
        out.append("\n")

        out.append("Flags   ", style=LABEL)
        if flags:
            flag_style = (
                f"bold {YELLOW}"
                if any(str(f).upper() == "LOCKED" for f in flags)
                else VALUE
            )
            out.append_text(safe_text(", ".join(str(f) for f in flags), style=flag_style))
        else:
            out.append("none", style=DGRAY)
        out.append("\n")

        block_reason = str(getattr(item, "block_reason", "") or "")
        if block_reason:
            out.append("Blocked ", style=f"bold {RED}")
            out.append_text(safe_text(block_reason, style=RED))
            out.append("\n")

        warnings: Sequence[str] = getattr(item, "warnings", ()) or ()
        for warn in warnings:
            out.append("Warn    ", style=f"bold {YELLOW}")
            out.append_text(safe_text(str(warn), style=YELLOW))
            out.append("\n")

        history: Sequence[Any] = getattr(item, "history", ()) or ()
        if history:
            out.append(f"History ({len(history)}):\n", style=LABEL)
            for entry in history:
                h_state = str(getattr(entry, "state", "") or "-")
                h_date = str(getattr(entry, "date", "") or "-")
                h_author = str(
                    getattr(entry, "author", "")
                    or getattr(entry, "user", "")
                    or "-"
                )
                h_remark = str(getattr(entry, "remark", "") or "-")
                out.append("  ", style=LABEL)
                out.append_text(
                    safe_text(f"{h_date} | {h_author} | {h_state} | {h_remark}", style=VALUE)
                )
                out.append("\n")
        else:
            out.append("History ", style=LABEL)
            out.append("none", style=DGRAY)
        return out

    def _render_detail(self, item: Optional[Any]) -> None:
        """
        Summary:
            Update ``#cdfx_imp_preview``, ``#cdfx_imp_provenance``, and the
            detail pane's ``Text`` border title for ``item`` (or empty state).

        Args:
            item (Optional[Any]): Highlighted ``CdfxImportItem``, or ``None``.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Delegates formatting to :meth:`_build_preview_text` and
              :meth:`_build_provenance_text`.

        Dependencies:
            Uses:
                - :meth:`_build_preview_text`
                - :meth:`_build_provenance_text`
            Used by:
                - :meth:`_populate_table`
                - :meth:`on_data_table_row_highlighted`
                - :meth:`on_data_table_row_selected`

        Example:
            >>> # panel._render_detail(item)
        """
        detail_pane = self.query_one("#cdfx_imp_detail_pane", Container)
        preview_widget = self.query_one("#cdfx_imp_preview", Static)
        prov_widget = self.query_one("#cdfx_imp_provenance", Static)
        if item is None:
            detail_pane.border_title = Text("PREVIEW & PROVENANCE")
            preview_widget.update(Text("No CDFX items match the active filter.", style=LABEL))
            prov_widget.update(Text("Select or load a CDFX item to inspect provenance.", style=LABEL))
            return
        detail_pane.border_title = Text(
            f"PREVIEW: {_clip(str(getattr(item, 'short_name', '') or '-'), 32)}"
        )
        preview_widget.update(self._build_preview_text(item))
        prov_widget.update(self._build_provenance_text(item))

    def _format_selected_row_for_copy(self) -> Optional[str]:
        """Format the highlighted ``CdfxImportItem`` as a tab-separated line."""
        item = self.selected_item()
        if item is None:
            return None
        flags_txt = ",".join(str(f) for f in (getattr(item, "flags", ()) or ())) or "-"
        note = str(getattr(item, "block_reason", "") or "")
        if not note:
            warnings = getattr(item, "warnings", ()) or ()
            note = "; ".join(str(w) for w in warnings)
        byte_len = getattr(item, "byte_length", None)
        def _tsv_cell(val: object) -> str:
            return " ".join(str(val).replace("\t", " ").splitlines()) or "-"

        return "\t".join(
            [
                _tsv_cell(getattr(item, "status", "")),
                _tsv_cell(getattr(item, "category", "")),
                _tsv_cell(getattr(item, "short_name", "")),
                _tsv_cell(getattr(item, "feature_ref", "") or "-"),
                _fmt_addr(getattr(item, "address", None)),
                str(byte_len) if byte_len is not None else "-",
                _tsv_cell(getattr(item, "cdfx_unit", "") or "-"),
                _tsv_cell(getattr(item, "a2l_unit", "") or "-"),
                _tsv_cell(getattr(item, "values_preview", "") or "-"),
                _tsv_cell(flags_txt),
                _tsv_cell(note or "-"),
            ]
        )

    def action_copy_highlighted_row(self) -> None:
        """
        Summary:
            Post :class:`CopyRequested` with tab-separated fields for the
            currently highlighted CDFX item row.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Formats the selected item via :meth:`_format_selected_row_for_copy`
              and posts :class:`CopyRequested` to ``PatchMixin``.

        Dependencies:
            Uses:
                - :meth:`_format_selected_row_for_copy`
                - :class:`CopyRequested`
            Used by:
                - ``ctrl+c`` keybinding
                - ``#cdfx_imp_copy_button`` press

        Example:
            >>> # panel.action_copy_highlighted_row()
        """
        payload = self._format_selected_row_for_copy()
        if payload is None:
            self.set_status("No CDFX row highlighted to copy.", "warning")
            return
        self.post_message(self.CopyRequested(payload))

    def _emit_apply_target(self, target: str) -> None:
        """Post :class:`ApplyTargetRequested` for the currently visible items."""
        if not self.has_plan():
            self.set_status("Load a valid .cdfx file before applying targets.", "warning")
            return
        if not self._visible_rows:
            self.set_status("No visible CDFX items match the active filter.", "warning")
            return
        selected_names = tuple(
            str(getattr(it, "short_name", ""))
            for it in self._visible_rows
            if getattr(it, "short_name", "")
        )
        self.post_message(self.ApplyTargetRequested(target, selected_names))

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Synchronize the right preview and provenance panes when cursor moves."""
        if (event.data_table.id or "") != "cdfx_imp_table":
            return
        idx = event.cursor_row
        if not (0 <= idx < len(self._visible_rows)):
            return
        self._selected_index = idx
        self._render_detail(self._visible_rows[idx])

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Keep detail panes synced when a table row is explicitly selected."""
        if (event.data_table.id or "") != "cdfx_imp_table":
            return
        idx = event.cursor_row
        if not (0 <= idx < len(self._visible_rows)):
            return
        self._selected_index = idx
        self._render_detail(self._visible_rows[idx])

    def on_input_changed(self, event: OsClipboardInput.Changed) -> None:
        """Live-filter the instance table as ``#cdfx_imp_search`` changes."""
        if (event.input.id or "") != "cdfx_imp_search":
            return
        event.stop()
        self._search_query = event.value
        if self._plan is not None:
            self._populate_table()

    def on_input_submitted(self, event: OsClipboardInput.Submitted) -> None:
        """Submit ``#cdfx_imp_path`` directly into :class:`LoadRequested`."""
        if (event.input.id or "") != "cdfx_imp_path":
            return
        event.stop()
        self.post_message(self.LoadRequested(event.value))

    def _toggle_more_actions(self) -> None:
        """Unconditionally flip secondary action row visibility (used by button press & `m`)."""
        try:
            cur_vis = bool(self.query_one("#cdfx_imp_action_row_secondary").display)
        except Exception:
            cur_vis = True
        self._more_open_override = not cur_vis
        self._sync_secondary_action_row()

    def action_toggle_more_actions(self) -> None:
        """Keyboard `m` action to toggle secondary overflow bar (suppressed in text inputs)."""
        focused = self.app.focused if self.is_mounted else None
        if isinstance(focused, OsClipboardInput) or (
            focused is not None and focused.check_consume_key("m", "m")
        ):
            return
        self._toggle_more_actions()

    def _emit_export_json(self) -> None:
        """Emit ``ExportJsonRequested`` honoring category, status, and search filters (E3 F-6)."""
        if not self.has_plan():
            self.set_status(
                "Load a valid .cdfx file before exporting Patch JSON.",
                "warning",
            )
            return
        is_filtered = (
            self._category_filter != "all"
            or self._status_filter != "all"
            or bool(self._search_query.strip())
        )
        if is_filtered and not self._visible_rows:
            self.set_status("No visible CDFX items match the active filter.", "warning")
            return
        selected_names: Tuple[str, ...] = (
            tuple(
                str(getattr(it, "short_name", ""))
                for it in self._visible_rows
                if getattr(it, "short_name", "")
            )
            if is_filtered
            else ()
        )
        self.post_message(self.ExportJsonRequested(selected_names))

    def action_export_json(self) -> None:
        """Keyboard `ctrl+e` action opening validated CDFX Patch JSON export modal."""
        self._emit_export_json()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Dispatch Load, Close, More overflow, category/status filters, targets, Report, and Copy."""
        bid = event.button.id or ""
        if bid == "cdfx_imp_load_button":
            event.stop()
            path_text = self.query_one("#cdfx_imp_path", OsClipboardInput).value
            self.post_message(self.LoadRequested(path_text))
            return
        if bid == "cdfx_imp_close_button":
            event.stop()
            self.post_message(self.CloseRequested())
            return
        if bid == "cdfx_imp_more_button":
            event.stop()
            self._toggle_more_actions()
            return
        if bid == "cdfx_imp_apply_patch":
            event.stop()
            self._emit_apply_target("patch")
            return
        if bid == "cdfx_imp_export_json_button":
            event.stop()
            self._emit_export_json()
            return
        if bid == "cdfx_imp_apply_check":
            event.stop()
            self._emit_apply_target("check")
            return
        if bid == "cdfx_imp_apply_watchlist":
            event.stop()
            self._emit_apply_target("watchlist")
            return
        if bid == "cdfx_imp_report_button":
            event.stop()
            dest = self.query_one("#cdfx_imp_report_dest", OsClipboardInput).value
            self.post_message(self.ReportRequested(dest))
            return
        if bid == "cdfx_imp_copy_button":
            event.stop()
            self.action_copy_highlighted_row()
            return
        if bid == "cdfx_handoff_open_patch":
            event.stop()
            if self._last_exported_path:
                self.post_message(self.OpenPatchRequested(self._last_exported_path))
            return
        if bid == "cdfx_handoff_copy_funnel":
            event.stop()
            if self._last_funnel_snippet:
                self.post_message(self.CopyFunnelRequested(self._last_funnel_snippet))
            return
        if bid.startswith("cdfx_imp_cat_"):
            event.stop()
            self._category_filter = bid.removeprefix("cdfx_imp_cat_")
            for key, _label in _CDFX_CATEGORY_CHIPS:
                btn = self.query_one(f"#cdfx_imp_cat_{key}", Button)
                btn.set_class(key == self._category_filter, "-selected")
            if self._plan is not None:
                self._populate_table()
            return
        if bid.startswith("cdfx_imp_st_"):
            event.stop()
            self._status_filter = bid.removeprefix("cdfx_imp_st_")
            for key, _label in _CDFX_STATUS_PILLS:
                btn = self.query_one(f"#cdfx_imp_st_{key}", Button)
                btn.set_class(key == self._status_filter, "-selected")
            if self._plan is not None:
                self._populate_table()
