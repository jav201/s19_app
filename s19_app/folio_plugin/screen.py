"""Interactive read-only S19 / Intel HEX Classic Workbench Inspector screen.

This module owns the top-level Textual ``ModalScreen[bool]`` launched lazily by
:meth:`s19_app.folio_plugin.S19FolioPlugin.open_screen`. It integrates the Top
Flash Heatmap, Multi-Line Unified Query List, inline notation cheat strip,
Master Hit Table, Live Hit Lens, Stacked Nearby Region Cards, Notation Guide
modal, and sibling/manual A2L picker with off-UI-thread workers and monotonic
generation gating. Zero ``folio`` dependency and zero file writes.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, TypeVar

from rich.style import Style
from rich.text import Text
from textual import events
from textual._context import NoActiveAppError
from textual.app import ComposeResult, ScreenStackError
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.dom import NoScreen
from textual.screen import ModalScreen
from textual.widget import Widget
from textual.widgets import Button, DataTable, Static
from textual.worker import get_current_worker

from .dossier import compute_snapshot_status_badge, resolve_palette
from .engine import (
    A2LIndex,
    DEFAULT_NEARBY_RADIUS,
    HeatmapBin,
    ImageSnapshot,
    NearbyRegion,
    QueryRunResult,
    build_heatmap_bins,
    extract_nearby_region,
    load_a2l_index,
    load_image_snapshot,
    run_query_list,
)
from .query import parse_query_lines, sanitize_query_label
from .widgets import (
    A2LPickerModal,
    FlashHeatmapBar,
    MAX_NEARBY_CARDS_RENDERED,
    MAX_SIBLING_A2L_CANDIDATES,
    NEARBY_RADIUS_PRESETS,
    NotationCheatStrip,
    NotationGuideModal,
    QueryEditor,
    discover_sibling_a2l_files,
    render_nearby_card_text,
)

__all__ = ["S19InspectorScreen"]

_WidgetT = TypeVar("_WidgetT", bound=Widget)

_UI_GUARD_ERRORS = (
    NoActiveAppError,
    NoScreen,
    NoMatches,
    ScreenStackError,
    RuntimeError,
)
_DEFAULT_CARD_WIDTH: int = 72
_MIN_CARD_WIDTH: int = 28
_MAX_DIAG_LEN: int = 160
_MAX_FILENAME_LEN: int = 64


# ---------------------------------------------------------------------------
# Private pure formatting and sanitization helpers
# ---------------------------------------------------------------------------


def _safe_path_name(path: Path) -> str:
    """Extract and sanitize the basename of ``path`` without raising on hostile subclasses."""
    try:
        raw_name = path.name
        name_text = (
            str.__str__(raw_name)
            if issubclass(type(raw_name), str)
            else str(raw_name)
        )
    except Exception:
        name_text = ""
    return sanitize_query_label(name_text, max_len=_MAX_FILENAME_LEN) or "(unnamed)"


def _format_byte_size(num_bytes: int) -> str:
    """Format a non-negative byte count compactly using binary KiB/MiB/GiB units."""
    size = max(0, num_bytes)
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        if size % 1024 == 0:
            return f"{size // 1024} KiB"
        return f"{size / 1024:.1f} KiB"
    if size < 1024 * 1024 * 1024:
        if size % (1024 * 1024) == 0:
            return f"{size // (1024 * 1024)} MiB"
        return f"{size / (1024 * 1024):.1f} MiB"
    if size % (1024 * 1024 * 1024) == 0:
        return f"{size // (1024 * 1024 * 1024)} GiB"
    return f"{size / (1024 * 1024 * 1024):.1f} GiB"


def _compute_crc_badge(snapshot: ImageSnapshot) -> tuple[str, str, int, int]:
    """
    Summary:
        Delegate to ``compute_snapshot_status_badge`` and return the 4-tuple
        header badge payload for interactive inspector parity with the compact
        Dossier.

    Args:
        snapshot (ImageSnapshot): Loaded firmware image snapshot.

    Returns:
        tuple[str, str, int, int]: ``(status_label, status_role, other_errs, integrity_errs)``
            where ``status_label`` is ``"CRC OK"``, ``"IMG ERR"``, ``"CRC N/A"``,
            or ``"CRC <n> ERR"``, and ``status_role`` is ``"ready"``,
            ``"alert"``, or ``"dim"``.

    Raises:
        None: Delegates to pure non-negative arithmetic in
            ``compute_snapshot_status_badge``.

    Data Flow:
        - Invoke ``compute_snapshot_status_badge(snapshot)``.
        - Return the leading 4-tuple ``(label, role, other_errs, integrity_errs)``.

    Dependencies:
        Uses:
            - ``compute_snapshot_status_badge``, ``ImageSnapshot``
        Used by:
            - ``S19InspectorScreen._build_header_text``

    Example:
        >>> # Non-CRC parse error -> ('IMG ERR', 'alert', 1, 0)
        >>> callable(_compute_crc_badge)
        True
    """
    label, role, other_errs, integrity_errs, _conflict_count = (
        compute_snapshot_status_badge(snapshot)
    )
    return label, role, other_errs, integrity_errs


# ---------------------------------------------------------------------------
# Public Interactive Inspector Screen
# ---------------------------------------------------------------------------


class S19InspectorScreen(ModalScreen[bool]):
    """
    Summary:
        Read-only Classic Workbench ``ModalScreen[bool]`` for exploring
        Motorola S19 and Intel HEX firmware images alongside optional ASAP2
        ``.a2l`` symbol definitions.

    Args:
        path (Path): Target local firmware image path to inspect read-only.
        pal (Mapping[str, str] | None): Optional host theme palette mapping;
            resolved without mutating the caller mapping.
        initial_query (str): Optional multi-line Design 1 query text seeded
            into ``#s19-query-editor`` and executed automatically once the
            image finishes loading.

    Returns:
        S19InspectorScreen: Interactive Textual modal screen that dismisses
            with strict ``bool`` ``False`` (read-only contract).

    Raises:
        None: Image load errors, A2L load errors, syntax errors, and worker
            teardown races are surfaced cleanly inside the modal.

    Data Flow:
        - Mount the workbench layout (header, Flash Heatmap, query editor,
          toolbar, cheat strip, status strip, hit table, Live Hit Lens,
          Stacked Nearby Region Cards, footer) and apply resolved host palette
          inline styles.
        - Load ``load_image_snapshot`` and sibling ``.a2l`` discovery off the
          UI thread under monotonic ``_load_gen`` gating; auto-load a single
          sibling ``.a2l`` or report multi-sibling counts without guessing.
        - Execute ``parse_query_lines``, ``run_query_list``, and
          ``extract_nearby_region`` off the UI thread under monotonic
          ``_query_gen`` gating; update heatmap, Rich-Text hit table, Live Hit
          Lens, and asynchronously refreshed stacked nearby cards.
        - Dismiss with strict ``False`` on ``Esc`` or Close without writing to
          disk or exposing any export action.

    Dependencies:
        Uses:
            - ``resolve_palette``, ``parse_query_lines``, ``sanitize_query_label``
            - ``load_image_snapshot``, ``load_a2l_index``, ``run_query_list``
            - ``extract_nearby_region``, ``build_heatmap_bins``
            - ``QueryEditor``, ``FlashHeatmapBar``, ``NotationCheatStrip``
            - ``NotationGuideModal``, ``A2LPickerModal``
            - ``discover_sibling_a2l_files``, ``render_nearby_card_text``
        Used by:
            - ``S19FolioPlugin.open_screen``

    Example:
        >>> screen = S19InspectorScreen(Path("firmware.s19"))
        >>> screen.active_radius
        32
    """

    DEFAULT_CSS = """
    S19InspectorScreen {
        align: center middle;
        background: rgba(0, 0, 0, 0.55);
    }

    #s19-modal-box {
        width: 96%;
        height: 94%;
        min-width: 60;
        min-height: 18;
        padding: 0 1;
        border: solid #3A3A3A;
    }

    #s19-header {
        height: 1;
        width: 100%;
    }

    #s19-heatmap {
        height: 2;
        width: 100%;
    }

    #s19-query-band {
        height: auto;
        width: 100%;
    }

    #s19-workbench {
        height: 1fr;
        width: 100%;
    }

    #s19-left-pane {
        width: 48%;
        height: 100%;
        padding-right: 1;
    }

    #s19-right-pane {
        width: 52%;
        height: 100%;
    }

    #s19-query-editor {
        height: 4;
        min-height: 3;
        width: 100%;
        border: solid #3A3A3A;
    }

    #s19-toolbar {
        height: 1;
        width: 100%;
        overflow-x: auto;
    }

    #s19-toolbar Button {
        margin-right: 1;
        min-width: 3;
    }

    #s19-btn-close {
        margin-right: 0;
    }

    #s19-cheat-strip {
        height: 1;
        width: 100%;
    }

    #s19-status-strip {
        height: 1;
        width: 100%;
    }

    #s19-hit-table {
        height: 1fr;
        min-height: 4;
        width: 100%;
        border: solid #3A3A3A;
    }

    #s19-hit-lens {
        height: 1fr;
        min-height: 4;
        width: 100%;
        overflow-y: auto;
        border: solid #3A3A3A;
    }

    #s19-nearby-scroll {
        height: 1fr;
        width: 100%;
        border: solid #3A3A3A;
    }

    #s19-nearby-empty {
        width: 100%;
        padding: 1 1;
    }

    .s19-nearby-card {
        width: 100%;
        height: auto;
        margin-bottom: 1;
        border: solid #3A3A3A;
    }

    #s19-footer {
        height: 1;
        width: 100%;
    }
    """

    BINDINGS = [
        Binding("escape", "close_inspector", "Close", priority=True),
        Binding("f5", "run_query", "Run", priority=True),
        Binding("ctrl+r", "run_query", "Run", priority=True),
        Binding("ctrl+enter", "run_query", "Run", priority=True),
        Binding("ctrl+j", "run_query", "Run", priority=True, show=False),
        Binding("f1", "show_guide", "Guide", priority=True),
        Binding("ctrl+l", "open_a2l_picker", "A2L", priority=True),
        Binding("ctrl+b", "cycle_radius", "Radius", priority=True),
        Binding("question_mark", "show_guide", "Guide", show=False),
        Binding("r", "cycle_radius", "Radius", show=False),
        Binding("a", "open_a2l_picker", "A2L", show=False),
    ]

    def __init__(
        self,
        path: Path,
        pal: Mapping[str, str] | None = None,
        *,
        initial_query: str = "",
    ) -> None:
        """
        Summary:
            Initialize inspector state, resolved host palette, and monotonic
            worker generation counters without performing filesystem I/O.

        Args:
            path (Path): Local firmware image path to inspect read-only.
            pal (Mapping[str, str] | None): Optional host theme palette mapping
                (never mutated).
            initial_query (str): Optional multi-line Design 1 query text to
                seed into ``#s19-query-editor``.

        Returns:
            None.

        Raises:
            None: Palette and query normalization degrade cleanly.

        Data Flow:
            - Resolve ``pal`` into an immutable 12-key palette via
              ``resolve_palette``.
            - Initialize snapshot, A2L index, query result, radius, and
              generation counters to clean defaults.

        Dependencies:
            Uses:
                - ``resolve_palette``, ``DEFAULT_NEARBY_RADIUS``
            Used by:
                - ``S19FolioPlugin.open_screen``

        Example:
            >>> screen = S19InspectorScreen(Path("fw.s19"), {"accent": "#112233"})
            >>> screen.snapshot is None
            True
        """
        super().__init__()
        self._path: Path = path
        self._pal: Mapping[str, str] = resolve_palette(pal)
        self._initial_query: str = (
            initial_query if isinstance(initial_query, str) else ""
        )
        self._radius: int = DEFAULT_NEARBY_RADIUS

        self._snapshot: ImageSnapshot | None = None
        self._load_error: str | None = None
        self._a2l_index: A2LIndex | None = None
        self._a2l_error: str | None = None
        self._a2l_loading: bool = False
        self._pending_a2l_path: Path | None = None
        self._sibling_a2l_candidates: tuple[Path, ...] = ()
        self._last_result: QueryRunResult | None = None
        self._selected_hit_index: int | None = None
        self._active_hit_region: NearbyRegion | None = None
        self._initial_load_done: bool = False
        self._pending_query_run: bool = False
        self._unmounted: bool = False
        self._host_app: Any = None

        self._load_gen: int = 0
        self._query_gen: int = 0
        self._a2l_gen: int = 0
        self._cards_render_gen: int = 0

    # ------------------------------------------------------------------
    # Public read-only state properties
    # ------------------------------------------------------------------

    @property
    def snapshot(self) -> ImageSnapshot | None:
        """
        Summary:
            Return the currently loaded immutable firmware image snapshot, or
            ``None`` while loading or after a load failure.

        Args:
            None.

        Returns:
            ImageSnapshot | None: Active loaded snapshot or ``None``.

        Raises:
            None.

        Data Flow:
            - Return internal ``self._snapshot`` reference without copying.

        Dependencies:
            Uses:
                - ``ImageSnapshot``
            Used by:
                - Host tests and inspector diagnostics
        """
        return self._snapshot

    @property
    def a2l_index(self) -> A2LIndex | None:
        """
        Summary:
            Return the currently attached immutable A2L symbol index, or
            ``None`` when no ``.a2l`` file is attached.

        Args:
            None.

        Returns:
            A2LIndex | None: Active enriched A2L index or ``None``.

        Raises:
            None.

        Data Flow:
            - Return internal ``self._a2l_index`` reference without copying.

        Dependencies:
            Uses:
                - ``A2LIndex``
            Used by:
                - Host tests and inspector diagnostics
        """
        return self._a2l_index

    @property
    def last_result(self) -> QueryRunResult | None:
        """
        Summary:
            Return the most recently applied :class:`QueryRunResult`, or
            ``None`` before any query has completed.

        Args:
            None.

        Returns:
            QueryRunResult | None: Latest applied query outcome or ``None``.

        Raises:
            None.

        Data Flow:
            - Return internal ``self._last_result`` reference without copying.

        Dependencies:
            Uses:
                - ``QueryRunResult``
            Used by:
                - Host tests and radius re-extraction
        """
        return self._last_result

    @property
    def active_radius(self) -> int:
        """
        Summary:
            Return the active nearby context radius in bytes.

        Args:
            None.

        Returns:
            int: Current byte radius from ``NEARBY_RADIUS_PRESETS``
                (starts at ``DEFAULT_NEARBY_RADIUS`` = 32).

        Raises:
            None.

        Data Flow:
            - Return internal ``self._radius`` integer.

        Dependencies:
            Uses:
                - ``NEARBY_RADIUS_PRESETS``
            Used by:
                - ``action_cycle_radius``, host tests
        """
        return self._radius

    # ------------------------------------------------------------------
    # Composition & lifecycle
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        """
        Summary:
            Compose the Classic Workbench modal hierarchy with all pinned
            widget IDs and Rich ``Text`` labels.

        Args:
            None.

        Returns:
            ComposeResult: Mounted widget tree rooted at ``#s19-modal-box``.

        Raises:
            None.

        Data Flow:
            - Yield ``#s19-header`` and ``#s19-heatmap`` above the two-column
              workbench container.
            - Populate the left pane with ``#s19-query-editor``,
              ``#s19-toolbar`` action buttons, ``#s19-cheat-strip``,
              ``#s19-status-strip``, ``#s19-hit-table``, and ``#s19-hit-lens``.
            - Populate the right pane with ``#s19-nearby-scroll`` holding the
              permanently mounted ``#s19-nearby-empty`` placeholder.
            - Yield ``#s19-footer`` at the bottom of the modal.

        Dependencies:
            Uses:
                - ``FlashHeatmapBar``, ``QueryEditor``, ``NotationCheatStrip``
                - ``Button``, ``DataTable``, ``Static``, ``VerticalScroll``
            Used by:
                - Textual screen mounting lifecycle
        """
        with Vertical(id="s19-modal-box"):
            yield Static(self._build_header_text(), id="s19-header")
            yield FlashHeatmapBar(pal=self._pal, id="s19-heatmap")
            with Vertical(id="s19-query-band"):
                yield QueryEditor(self._initial_query, id="s19-query-editor")
                with Horizontal(id="s19-toolbar"):
                    yield Button(
                        Text(
                            "Run",
                            style=Style(color=self._pal["accent"], bold=True),
                            no_wrap=True,
                        ),
                        id="s19-btn-run",
                        compact=True,
                    )
                    yield Button(
                        self._build_radius_button_label(),
                        id="s19-btn-radius",
                        compact=True,
                    )
                    yield Button(
                        Text("A2L", no_wrap=True),
                        id="s19-btn-a2l",
                        compact=True,
                    )
                    yield Button(
                        Text("Guide", no_wrap=True),
                        id="s19-btn-guide",
                        compact=True,
                    )
                    yield Button(
                        Text("Close", no_wrap=True),
                        id="s19-btn-close",
                        compact=True,
                    )
                yield NotationCheatStrip(self._pal, id="s19-cheat-strip")
                yield Static(
                    Text(
                        "Loading image...",
                        style=Style(color=self._pal["dim"]),
                        no_wrap=True,
                    ),
                    id="s19-status-strip",
                )
            with Horizontal(id="s19-workbench"):
                with Vertical(id="s19-left-pane"):
                    yield DataTable(id="s19-hit-table", cursor_type="row")
                    yield Static(
                        Text(
                            "No hit selected.",
                            style=Style(color=self._pal["dim"]),
                            no_wrap=True,
                        ),
                        id="s19-hit-lens",
                    )
                with Vertical(id="s19-right-pane"):
                    with VerticalScroll(id="s19-nearby-scroll"):
                        yield Static(
                            Text(
                                "Loading image...",
                                style=Style(color=self._pal["dim"]),
                                no_wrap=True,
                            ),
                            id="s19-nearby-empty",
                        )
            yield Static(self._build_footer_text(), id="s19-footer")

    def on_mount(self) -> None:
        """
        Summary:
            Capture the host app reference, apply resolved host palette styling,
            initialize table columns and cheat strip, and start the off-UI-thread
            image snapshot and sibling A2L discovery worker.

        Args:
            None.

        Returns:
            None.

        Raises:
            None: Widget queries and worker launches guard teardown races.

        Data Flow:
            - Store ``self._host_app = self.app`` for safe off-thread callbacks.
            - Apply inline host-palette styles to containers, panes, buttons,
              and borders.
            - Configure ``#s19-hit-table`` columns, render ``#s19-cheat-strip``
              via ``compose_strip()``, and initialize ``#s19-heatmap``.
            - Mark ``_pending_query_run`` when ``initial_query`` is non-blank.
            - Increment ``_load_gen`` and launch ``_load_initial_worker`` off
              the UI thread.

        Dependencies:
            Uses:
                - ``NotationCheatStrip.compose_strip``
                - ``FlashHeatmapBar.update_heatmap``
                - ``_load_initial_worker``
            Used by:
                - Textual screen mounting lifecycle
        """
        self._unmounted = False
        self._host_app = self.app
        self._apply_theme_styles()

        table = self._safe_query_one("#s19-hit-table", DataTable)
        if table is not None and not table.columns:
            table.add_columns("Ln", "Kind", "Address", "Label", "Match", "Context")

        cheat_strip = self._safe_query_one("#s19-cheat-strip", NotationCheatStrip)
        if cheat_strip is not None:
            cheat_strip.update(cheat_strip.compose_strip())

        heatmap = self._safe_query_one("#s19-heatmap", FlashHeatmapBar)
        if heatmap is not None:
            heatmap.update_heatmap(None, (), hit_count=0, pin_count=0)

        self._refresh_header()
        self._refresh_footer()

        editor = self._safe_query_one("#s19-query-editor", QueryEditor)
        if editor is not None:
            editor.focus()

        if self._initial_query.strip():
            self._pending_query_run = True

        self._load_gen += 1
        load_gen = self._load_gen
        self.run_worker(
            lambda: self._load_initial_worker(load_gen),
            thread=True,
            exclusive=True,
            group="s19-load",
        )

    def on_unmount(self) -> None:
        """
        Summary:
            Invalidate all generation counters, cancel screen-owned background
            workers, and release the captured host app reference cleanly.

        Args:
            None.

        Returns:
            None.

        Raises:
            None: App/worker teardown errors are caught cleanly.

        Data Flow:
            - Increment ``_load_gen``, ``_query_gen``, ``_a2l_gen``, and
              ``_cards_render_gen`` so any queued UI callback becomes a no-op.
            - Cancel only workers attached to ``self`` via
              ``host.workers.cancel_node(self)`` so host ``folio`` workers are
              never disturbed.
            - Clear ``self._host_app``.

        Dependencies:
            Uses:
                - ``WorkerManager.cancel_node``
            Used by:
                - Textual screen unmount lifecycle
        """
        self._unmounted = True
        self._load_gen += 1
        self._query_gen += 1
        self._a2l_gen += 1
        self._cards_render_gen += 1
        host = self._host_app
        if host is not None:
            try:
                host.workers.cancel_node(self)
            except _UI_GUARD_ERRORS:
                pass
        self._host_app = None

    def on_resize(self, _event: events.Resize) -> None:
        """
        Summary:
            Re-render the Live Hit Lens and mounted Stacked Nearby Region Cards
            in place at the updated viewport width.

        Args:
            _event (events.Resize): Textual resize notification.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            - Re-render ``#s19-hit-lens`` when an active hit region is cached.
            - Update each mounted ``.s19-nearby-card`` in place with the new
              measured card width when ``last_result`` carries nearby regions.

        Dependencies:
            Uses:
                - ``_render_hit_lens``, ``render_nearby_card_text``
            Used by:
                - Textual resize event dispatch
        """
        if not self._is_active():
            return
        if self._active_hit_region is not None:
            self._render_hit_lens(self._active_hit_region)
        if self._last_result is not None and self._last_result.nearby_regions:
            scroll = self._safe_query_one("#s19-nearby-scroll", VerticalScroll)
            if scroll is None:
                return
            card_width = self._measure_nearby_card_width(scroll)
            regions = self._last_result.nearby_regions[:MAX_NEARBY_CARDS_RENDERED]
            try:
                cards = list(scroll.query(".s19-nearby-card"))
            except _UI_GUARD_ERRORS:
                return
            for card, region in zip(cards, regions):
                if isinstance(card, Static):
                    card.update(
                        render_nearby_card_text(region, self._pal, width=card_width)
                    )

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """
        Summary:
            Dispatch toolbar button presses to their corresponding inspector
            actions.

        Args:
            event (Button.Pressed): Button activation event from ``#s19-toolbar``.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            - Match ``event.button.id`` against the five pinned toolbar IDs,
              stop propagation, and invoke the corresponding action method.

        Dependencies:
            Uses:
                - ``action_run_query``, ``action_cycle_radius``
                - ``action_open_a2l_picker``, ``action_show_guide``
                - ``action_close_inspector``
            Used by:
                - Textual button message dispatch
        """
        btn_id = event.button.id
        if btn_id == "s19-btn-run":
            event.stop()
            self.action_run_query()
        elif btn_id == "s19-btn-radius":
            event.stop()
            self.action_cycle_radius()
        elif btn_id == "s19-btn-a2l":
            event.stop()
            self.action_open_a2l_picker()
        elif btn_id == "s19-btn-guide":
            event.stop()
            self.action_show_guide()
        elif btn_id == "s19-btn-close":
            event.stop()
            self.action_close_inspector()

    def on_query_editor_run_requested(
        self,
        event: QueryEditor.RunRequested,
    ) -> None:
        """
        Summary:
            Execute the active query list when ``QueryEditor.RunRequested`` is
            posted directly.

        Args:
            event (QueryEditor.RunRequested): Run request message from
                ``#s19-query-editor``.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            - Stop event bubbling and delegate directly to ``action_run_query``.

        Dependencies:
            Uses:
                - ``action_run_query``
            Used by:
                - Textual message dispatch for ``QueryEditor.RunRequested``
        """
        event.stop()
        self.action_run_query()

    def on_data_table_row_highlighted(
        self,
        event: DataTable.RowHighlighted,
    ) -> None:
        """
        Summary:
            Update the Live Hit Lens whenever the highlighted row changes in
            the Master Hit Table.

        Args:
            event (DataTable.RowHighlighted): Row highlight event emitted by
                ``#s19-hit-table``.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            - Ignore events from unrelated tables; extract and render the
              nearby region for ``event.cursor_row``.

        Dependencies:
            Uses:
                - ``_update_hit_lens_for_row``
            Used by:
                - Textual ``DataTable`` event dispatch
        """
        if event.data_table.id != "s19-hit-table":
            return
        self._update_hit_lens_for_row(event.cursor_row)

    def on_data_table_row_selected(
        self,
        event: DataTable.RowSelected,
    ) -> None:
        """
        Summary:
            Update the Live Hit Lens when the user selects a row in the Master
            Hit Table.

        Args:
            event (DataTable.RowSelected): Row selection event emitted by
                ``#s19-hit-table``.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            - Ignore events from unrelated tables; extract and render the
              nearby region for ``event.cursor_row``.

        Dependencies:
            Uses:
                - ``_update_hit_lens_for_row``
            Used by:
                - Textual ``DataTable`` event dispatch
        """
        if event.data_table.id != "s19-hit-table":
            return
        self._update_hit_lens_for_row(event.cursor_row)

    # ------------------------------------------------------------------
    # Public actions
    # ------------------------------------------------------------------

    def action_run_query(self) -> None:
        """
        Summary:
            Parse and execute the active Multi-Line Query List off the UI
            thread under monotonic ``_query_gen`` gating.

        Args:
            None.

        Returns:
            None.

        Raises:
            None: Pre-load calls queue cleanly; load-failure states preserve
                their sanitized error without invoking ``run_query_list``.

        Data Flow:
            - If the initial image load is still in flight, set
              ``_pending_query_run = True`` and show ``Loading image...``.
            - If the initial image load failed, keep the sanitized load error
              and return without running queries.
            - Increment ``_query_gen``, snapshot editor text, image, A2L index,
              and active radius, and launch ``_run_query_worker`` off the UI
              thread.

        Dependencies:
            Uses:
                - ``parse_query_lines``, ``run_query_list``, ``extract_nearby_region``
                - ``_apply_query_result``
            Used by:
                - Keybindings (``F5``, ``Ctrl+R``, ``Ctrl+Enter``, ``Ctrl+J``)
                - Toolbar ``#s19-btn-run``, auto-A2L/picker re-runs
        """
        if self._snapshot is None:
            if not self._initial_load_done:
                self._pending_query_run = True
                self._set_status_text(
                    Text(
                        "Loading image...",
                        style=Style(color=self._pal["dim"]),
                        no_wrap=True,
                    )
                )
            return

        self._pending_query_run = False
        editor = self._safe_query_one("#s19-query-editor", QueryEditor)
        query_text = editor.text if editor is not None else self._initial_query

        self._query_gen += 1
        qgen = self._query_gen
        snapshot = self._snapshot
        a2l_index = self._a2l_index
        radius = self._radius

        self._set_status_text(
            Text(
                "Running query...",
                style=Style(color=self._pal["dim"]),
                no_wrap=True,
            )
        )

        self.run_worker(
            lambda: self._run_query_worker(qgen, snapshot, query_text, a2l_index, radius),
            thread=True,
            exclusive=True,
            group="s19-query",
        )

    def action_cycle_radius(self) -> None:
        """
        Summary:
            Cycle the active nearby context radius deterministically through
            ``(16, 32, 64, 128)`` bytes, update toolbar and footer labels
            immediately, and re-extract existing nearby cards and the Live Hit
            Lens off the UI thread.

        Args:
            None.

        Returns:
            None.

        Raises:
            None: Operates cleanly both before and after initial load or query
                execution.

        Data Flow:
            - Advance ``self._radius`` to the next value in
              ``NEARBY_RADIUS_PRESETS``.
            - Update ``#s19-btn-radius`` (via Rich ``Text``) and
              ``#s19-footer`` immediately.
            - When ``snapshot`` and ``last_result`` are present, increment
              ``_query_gen`` and re-extract every existing nearby region and
              the active hit lens off the UI thread via ``extract_nearby_region``.

        Dependencies:
            Uses:
                - ``NEARBY_RADIUS_PRESETS``, ``extract_nearby_region``
                - ``_apply_radius_refresh``
            Used by:
                - Keybindings (``Ctrl+B``, ``r`` outside text input)
                - Toolbar ``#s19-btn-radius``
        """
        try:
            idx = NEARBY_RADIUS_PRESETS.index(self._radius)
            self._radius = NEARBY_RADIUS_PRESETS[
                (idx + 1) % len(NEARBY_RADIUS_PRESETS)
            ]
        except ValueError:
            self._radius = NEARBY_RADIUS_PRESETS[0]

        radius_btn = self._safe_query_one("#s19-btn-radius", Button)
        if radius_btn is not None:
            radius_btn.label = self._build_radius_button_label()
        self._refresh_footer()

        if self._snapshot is None or self._last_result is None:
            return

        self._query_gen += 1
        qgen = self._query_gen
        snapshot = self._snapshot
        prev_result = self._last_result
        radius = self._radius
        hit_idx = self._selected_hit_index

        self.run_worker(
            lambda: self._reextract_radius_worker(
                qgen, snapshot, prev_result, radius, hit_idx
            ),
            thread=True,
            exclusive=True,
            group="s19-query",
        )

    def action_show_guide(self) -> None:
        """
        Summary:
            Open the centered :class:`NotationGuideModal` themed with the
            resolved host palette.

        Args:
            None.

        Returns:
            None.

        Raises:
            None: App stack errors are caught safely.

        Data Flow:
            - Push ``NotationGuideModal(pal=self._pal)`` onto the active app
              screen stack.

        Dependencies:
            Uses:
                - ``NotationGuideModal``
            Used by:
                - Keybindings (``F1``, ``?`` outside text input)
                - Toolbar ``#s19-btn-guide``
        """
        try:
            self.app.push_screen(NotationGuideModal(pal=self._pal))
        except _UI_GUARD_ERRORS:
            pass

    def action_open_a2l_picker(self) -> None:
        """
        Summary:
            Refresh safe sibling non-symlink ``.a2l`` candidates and open
            :class:`A2LPickerModal` for attaching or detaching an A2L file.

        Args:
            None.

        Returns:
            None.

        Raises:
            None: Scan and screen-stack errors degrade cleanly.

        Data Flow:
            - Discover up to ``MAX_SIBLING_A2L_CANDIDATES`` regular sibling
              ``.a2l`` files via ``discover_sibling_a2l_files``.
            - Push ``A2LPickerModal`` with ``_on_a2l_picker_result`` as the
              dismiss callback.

        Dependencies:
            Uses:
                - ``discover_sibling_a2l_files``, ``A2LPickerModal``
                - ``_on_a2l_picker_result``
            Used by:
                - Keybindings (``Ctrl+L``, ``a`` outside text input)
                - Toolbar ``#s19-btn-a2l``
        """
        candidates = discover_sibling_a2l_files(
            self._path, limit=MAX_SIBLING_A2L_CANDIDATES
        )
        self._sibling_a2l_candidates = candidates
        current_a2l = self._a2l_index.path if self._a2l_index is not None else None
        try:
            self.app.push_screen(
                A2LPickerModal(
                    self._path,
                    candidates,
                    current_a2l=current_a2l,
                    pal=self._pal,
                ),
                callback=self._on_a2l_picker_result,
            )
        except _UI_GUARD_ERRORS:
            pass

    def action_close_inspector(self) -> None:
        """
        Summary:
            Dismiss the inspector modal returning strict ``bool`` ``False`` to
            confirm read-only behavior with zero file mutations.

        Args:
            None.

        Returns:
            None.

        Raises:
            None: Screen-stack errors during shutdown are ignored safely.

        Data Flow:
            - Invoke ``self.dismiss(False)`` cleanly.

        Dependencies:
            Uses:
                - ``ModalScreen.dismiss``
            Used by:
                - ``Esc`` priority binding, toolbar ``#s19-btn-close``
        """
        try:
            self.dismiss(False)
        except _UI_GUARD_ERRORS:
            pass

    # ------------------------------------------------------------------
    # Private off-UI-thread workers and marshaling
    # ------------------------------------------------------------------

    def _is_active(self) -> bool:
        """Return ``True`` only while this screen is mounted, attached, and not unmounted."""
        return (not self._unmounted) and self.is_attached

    def _post_to_ui(self, fn: Callable[[], None]) -> None:
        """Marshal ``fn`` onto the UI thread safely if the screen and host app are alive."""
        host = self._host_app
        if host is None or self._unmounted:
            return
        try:
            host.call_from_thread(fn)
        except _UI_GUARD_ERRORS:
            pass

    def _safe_query_one(
        self,
        selector: str,
        widget_type: type[_WidgetT],
    ) -> _WidgetT | None:
        """Query one child widget safely, returning ``None`` if unmounted or missing."""
        if self._unmounted:
            return None
        try:
            return self.query_one(selector, widget_type)
        except _UI_GUARD_ERRORS:
            return None

    def _load_initial_worker(self, load_gen: int) -> None:
        """Load the firmware snapshot, initial heatmap bins, and sibling A2L list off-thread."""
        worker = get_current_worker()
        try:
            load_result = load_image_snapshot(self._path)
        except Exception as exc:
            snapshot: ImageSnapshot | None = None
            error: str | None = sanitize_query_label(
                f"Failed to load image: {exc}", max_len=_MAX_DIAG_LEN
            )
        else:
            snapshot = load_result.snapshot
            error = load_result.error

        if worker.is_cancelled or load_gen != self._load_gen:
            return

        if snapshot is not None and error is None:
            candidates = discover_sibling_a2l_files(
                self._path, limit=MAX_SIBLING_A2L_CANDIDATES
            )
            initial_bins = build_heatmap_bins(snapshot)
        else:
            candidates = ()
            initial_bins = ()

        if worker.is_cancelled or load_gen != self._load_gen:
            return

        self._post_to_ui(
            lambda: self._on_initial_load_complete(
                load_gen, snapshot, error, candidates, initial_bins
            )
        )

    def _on_initial_load_complete(
        self,
        load_gen: int,
        snapshot: ImageSnapshot | None,
        error: str | None,
        candidates: tuple[Path, ...],
        initial_bins: tuple[HeatmapBin, ...],
    ) -> None:
        """
        Summary:
            Apply the initial firmware load outcome on the UI thread under
            ``_load_gen`` gating and surface offending image diagnostics in the
            status strip when no pending query overrides it.

        Args:
            load_gen (int): Monotonic generation token for the completed load.
            snapshot (ImageSnapshot | None): Loaded firmware snapshot, or
                ``None`` on load failure.
            error (str | None): Sanitized load error message when ``snapshot``
                is ``None``.
            candidates (tuple[Path, ...]): Discovered sibling ``.a2l`` files.
            initial_bins (tuple[HeatmapBin, ...]): Initial flash heatmap bins.

        Returns:
            None: Updates mounted header, heatmap, nearby placeholder, and
                status strip widgets in place.

        Raises:
            None: Stale generations and unmounted widget states are ignored.

        Data Flow:
            - Ignore stale ``load_gen`` or inactive screens.
            - On load failure, surface the sanitized error in header, status
              strip, lens, and nearby placeholder.
            - On success, attach snapshot, update heatmap, kick off queued or
              single-sibling A2L loading, refresh header, and either run a
              pending query or surface ``_build_load_diagnostic_status`` before
              falling back to multi-sibling/ready hints.

        Dependencies:
            Uses:
                - ``_build_load_diagnostic_status``, ``_start_a2l_load``
                - ``_refresh_header``, ``_set_status_text``, ``action_run_query``
            Used by:
                - ``_load_initial_worker``
        """
        if not self._is_active() or load_gen != self._load_gen:
            return

        self._initial_load_done = True

        if snapshot is None:
            self._snapshot = None
            self._pending_query_run = False
            self._pending_a2l_path = None
            self._sibling_a2l_candidates = ()
            clean_err = (
                sanitize_query_label(
                    error or "Failed to load firmware image",
                    max_len=_MAX_DIAG_LEN,
                )
                or "Failed to load firmware image"
            )
            self._load_error = clean_err
            self._refresh_header()

            heatmap = self._safe_query_one("#s19-heatmap", FlashHeatmapBar)
            if heatmap is not None:
                heatmap.update_heatmap(None, (), hit_count=0, pin_count=0)

            self._set_status_text(
                Text(
                    f"Load error: {clean_err}",
                    style=Style(color=self._pal["alert"]),
                    no_wrap=True,
                )
            )

            lens = self._safe_query_one("#s19-hit-lens", Static)
            if lens is not None:
                lens.update(
                    Text(
                        "Image failed to load.",
                        style=Style(color=self._pal["alert"]),
                        no_wrap=True,
                    )
                )

            empty = self._safe_query_one("#s19-nearby-empty", Static)
            if empty is not None:
                err_body = Text("\n", no_wrap=True).join(
                    [
                        Text(
                            f"Load error: {clean_err}",
                            style=Style(color=self._pal["alert"]),
                            no_wrap=True,
                        ),
                        Text(
                            "Press Esc to close.",
                            style=Style(color=self._pal["dim"]),
                            no_wrap=True,
                        ),
                    ]
                )
                empty.update(err_body)
                empty.display = True
            return

        self._snapshot = snapshot
        self._load_error = None
        self._sibling_a2l_candidates = tuple(candidates)

        heatmap = self._safe_query_one("#s19-heatmap", FlashHeatmapBar)
        if heatmap is not None:
            heatmap.update_heatmap(snapshot, initial_bins, hit_count=0, pin_count=0)

        empty = self._safe_query_one("#s19-nearby-empty", Static)
        if empty is not None:
            empty.update(self._build_nearby_empty_text(has_no_a2l=False))
            empty.display = True

        # Honor any manual A2L attachment selected while the image was still loading;
        # otherwise auto-load a single sibling .a2l if the user has not touched A2L.
        if self._pending_a2l_path is not None:
            pending_a2l = self._pending_a2l_path
            self._pending_a2l_path = None
            self._start_a2l_load(pending_a2l, agen=self._a2l_gen)
        elif (
            len(candidates) == 1
            and self._a2l_gen == 0
            and self._a2l_index is None
        ):
            self._start_a2l_load(candidates[0], agen=self._a2l_gen)

        self._refresh_header()

        if self._pending_query_run:
            self.action_run_query()
        elif not self._a2l_loading:
            diag = self._build_load_diagnostic_status(snapshot)
            if diag is not None:
                self._set_status_text(diag)
            elif len(candidates) > 1:
                self._set_status_text(
                    Text(
                        f"Ready · {len(candidates)} sibling .a2l files found (Ctrl+L to attach)",
                        style=Style(color=self._pal["warn"]),
                        no_wrap=True,
                    )
                )
            else:
                self._set_status_text(
                    Text(
                        "Ready · enter query lines and press F5 / Ctrl+R / Ctrl+Enter",
                        style=Style(color=self._pal["dim"]),
                        no_wrap=True,
                    )
                )

    def _start_a2l_load(self, a2l_path: Path, *, agen: int) -> None:
        """Start loading ``a2l_path`` off the UI thread under monotonic ``_a2l_gen`` gating."""
        if not self._is_active():
            return
        if self._snapshot is None:
            if not self._initial_load_done:
                self._pending_a2l_path = a2l_path
                self._set_status_text(
                    Text(
                        f"Queued A2L: {_safe_path_name(a2l_path)} (waiting for image...)",
                        style=Style(color=self._pal["dim"]),
                        no_wrap=True,
                    )
                )
            else:
                self._a2l_error = "Cannot load A2L without a loaded firmware image"
                self._refresh_header()
                self._set_status_text(
                    Text(
                        f"A2L error: {self._a2l_error}",
                        style=Style(color=self._pal["alert"]),
                        no_wrap=True,
                    )
                )
            return

        self._a2l_error = None
        self._a2l_loading = True
        snapshot = self._snapshot
        self._refresh_header()
        self._set_status_text(
            Text(
                f"Loading A2L: {_safe_path_name(a2l_path)}...",
                style=Style(color=self._pal["dim"]),
                no_wrap=True,
            )
        )

        self.run_worker(
            lambda: self._load_a2l_worker(agen, a2l_path, snapshot),
            thread=True,
            exclusive=True,
            group="s19-a2l",
        )

    def _load_a2l_worker(
        self,
        agen: int,
        a2l_path: Path,
        snapshot: ImageSnapshot,
    ) -> None:
        """Execute ``load_a2l_index`` off the UI thread and post result under ``agen``."""
        worker = get_current_worker()
        try:
            a2l_res = load_a2l_index(a2l_path, snapshot=snapshot)
        except Exception as exc:
            index: A2LIndex | None = None
            error: str | None = sanitize_query_label(
                f"Failed to load A2L: {exc}", max_len=_MAX_DIAG_LEN
            )
        else:
            index = a2l_res.index
            error = a2l_res.error

        if worker.is_cancelled or agen != self._a2l_gen:
            return

        self._post_to_ui(
            lambda: self._on_a2l_load_complete(agen, a2l_path, index, error)
        )

    def _on_a2l_load_complete(
        self,
        agen: int,
        a2l_path: Path,
        index: A2LIndex | None,
        error: str | None,
    ) -> None:
        """
        Summary:
            Apply the A2L load outcome on the UI thread under ``_a2l_gen``
            gating while preserving offending image snapshot diagnostics in
            ``#s19-status-strip`` when no query is active.

        Args:
            agen (int): Monotonic generation token for the completed A2L load.
            a2l_path (Path): Path to the requested ``.a2l`` file.
            index (A2LIndex | None): Enriched A2L symbol index, or ``None`` on
                load failure.
            error (str | None): Sanitized A2L error message when ``index`` is
                ``None``.

        Returns:
            None: Updates attached A2L state, header, and status strip in place.

        Raises:
            None: Stale generations and teardown races are ignored safely.

        Data Flow:
            - Ignore stale ``agen`` or inactive screens and clear
              ``_a2l_loading``.
            - On failure, keep ``_snapshot`` intact and report sanitized A2L
              error in header and status strip.
            - On success, attach ``index``, refresh header (showing attached
              A2L), and either re-run an active/pending query or surface
              ``_build_load_diagnostic_status(self._snapshot)`` before falling
              back to ``A2L attached: ...``.

        Dependencies:
            Uses:
                - ``_build_load_diagnostic_status``, ``_refresh_header``
                - ``_set_status_text``, ``action_run_query``, ``_safe_path_name``
            Used by:
                - ``_load_a2l_worker``
        """
        if not self._is_active() or agen != self._a2l_gen:
            return

        self._a2l_loading = False

        if index is None:
            clean_err = (
                sanitize_query_label(
                    error or f"Failed to load A2L: {_safe_path_name(a2l_path)}",
                    max_len=_MAX_DIAG_LEN,
                )
                or "Failed to load A2L"
            )
            self._a2l_error = clean_err
            self._refresh_header()
            self._set_status_text(
                Text(
                    f"A2L error: {clean_err}",
                    style=Style(color=self._pal["alert"]),
                    no_wrap=True,
                )
            )
            return

        self._a2l_index = index
        self._a2l_error = None
        self._refresh_header()

        editor = self._safe_query_one("#s19-query-editor", QueryEditor)
        editor_text = editor.text if editor is not None else self._initial_query
        if self._snapshot is not None and (
            self._pending_query_run
            or bool(editor_text.strip())
            or self._last_result is not None
        ):
            self.action_run_query()
        else:
            diag = (
                self._build_load_diagnostic_status(self._snapshot)
                if self._snapshot is not None
                else None
            )
            if diag is not None:
                self._set_status_text(diag)
            else:
                self._set_status_text(
                    Text(
                        f"A2L attached: {_safe_path_name(index.path)} ({index.tag_count} sym)",
                        style=Style(color=self._pal["ready"]),
                        no_wrap=True,
                    )
                )

    def _on_a2l_picker_result(
        self,
        payload: tuple[str, Path | None] | None,
    ) -> None:
        """Handle the dismiss tuple returned by :class:`A2LPickerModal`."""
        if not self._is_active() or payload is None:
            return
        action, chosen_path = payload
        if action == "cancel":
            return

        if action == "detach":
            self._a2l_gen += 1
            self._a2l_loading = False
            self._pending_a2l_path = None
            self._a2l_index = None
            self._a2l_error = None
            host = self._host_app
            if host is not None:
                try:
                    host.workers.cancel_group(self, "s19-a2l")
                except _UI_GUARD_ERRORS:
                    pass
            self._refresh_header()
            if self._snapshot is not None:
                editor = self._safe_query_one("#s19-query-editor", QueryEditor)
                editor_text = editor.text if editor is not None else ""
                if editor_text.strip() or self._last_result is not None:
                    self.action_run_query()
                else:
                    self._set_status_text(
                        Text(
                            "A2L detached.",
                            style=Style(color=self._pal["dim"]),
                            no_wrap=True,
                        )
                    )
            return

        if action == "attach" and chosen_path is not None:
            self._a2l_gen += 1
            agen = self._a2l_gen
            self._start_a2l_load(chosen_path, agen=agen)

    def _run_query_worker(
        self,
        qgen: int,
        snapshot: ImageSnapshot,
        query_text: str,
        a2l_index: A2LIndex | None,
        radius: int,
    ) -> None:
        """Parse and execute the query list plus initial Live Hit Lens off the UI thread."""
        worker = get_current_worker()
        spec = parse_query_lines(query_text)
        if worker.is_cancelled or qgen != self._query_gen:
            return

        result = run_query_list(
            snapshot,
            spec,
            a2l_index=a2l_index,
            radius=radius,
        )
        if worker.is_cancelled or qgen != self._query_gen:
            return

        first_lens: NearbyRegion | None = None
        if result.hits:
            hit0 = result.hits[0]
            first_lens = extract_nearby_region(
                snapshot,
                target_addr=hit0.address,
                target_len=hit0.length,
                radius=radius,
                rule_line=hit0.rule_line,
                source_kind="hit",
                label=hit0.label or hit0.matched_text,
            )

        if worker.is_cancelled or qgen != self._query_gen:
            return

        self._post_to_ui(lambda: self._apply_query_result(qgen, result, first_lens))

    def _apply_query_result(
        self,
        qgen: int,
        result: QueryRunResult,
        first_lens: NearbyRegion | None,
    ) -> None:
        """Apply a query run outcome on the UI thread, discarding stale generations."""
        if not self._is_active() or qgen != self._query_gen:
            return

        self._last_result = result
        self._selected_hit_index = 0 if result.hits else None
        self._active_hit_region = first_lens

        heatmap = self._safe_query_one("#s19-heatmap", FlashHeatmapBar)
        if heatmap is not None:
            heatmap.update_heatmap(
                self._snapshot,
                result.heatmap_bins,
                hit_count=result.total_hits,
                pin_count=len(result.pinned_addresses),
            )

        table = self._safe_query_one("#s19-hit-table", DataTable)
        if table is not None:
            if not table.columns:
                table.add_columns("Ln", "Kind", "Address", "Label", "Match", "Context")
            table.clear(columns=False)
            for idx, hit in enumerate(result.hits):
                addr_color = (
                    self._pal["alert"] if hit.has_overlap else self._pal["source"]
                )
                table.add_row(
                    Text(
                        str(hit.rule_line),
                        style=Style(color=self._pal["dim"]),
                        no_wrap=True,
                    ),
                    Text(
                        sanitize_query_label(str(hit.kind), max_len=16),
                        style=Style(color=self._pal["accent"]),
                        no_wrap=True,
                    ),
                    Text(
                        f"0x{max(0, hit.address):08X}",
                        style=Style(color=addr_color),
                        no_wrap=True,
                    ),
                    Text(
                        sanitize_query_label(hit.label),
                        style=Style(color=self._pal["ink"]),
                        no_wrap=True,
                    ),
                    Text(
                        sanitize_query_label(hit.matched_text, max_len=128),
                        style=Style(color=self._pal["ready"]),
                        no_wrap=True,
                    ),
                    Text(
                        sanitize_query_label(hit.context_ascii, max_len=128),
                        style=Style(color=self._pal["dim"]),
                        no_wrap=True,
                    ),
                    key=str(idx),
                )

        self._render_hit_lens(first_lens)
        self._schedule_nearby_cards_refresh(qgen, result.nearby_regions)
        self._set_status_text(self._build_query_status_text(result))

    def _reextract_radius_worker(
        self,
        qgen: int,
        snapshot: ImageSnapshot,
        prev_result: QueryRunResult,
        radius: int,
        hit_idx: int | None,
    ) -> None:
        """Re-extract cached nearby regions and the active hit lens at ``radius`` off-thread."""
        worker = get_current_worker()
        new_regions: list[NearbyRegion] = []
        for reg in prev_result.nearby_regions:
            if worker.is_cancelled or qgen != self._query_gen:
                return
            new_regions.append(
                extract_nearby_region(
                    snapshot,
                    target_addr=reg.target_addr,
                    target_len=reg.target_len,
                    radius=radius,
                    rule_line=reg.rule_line,
                    source_kind=reg.source_kind,
                    label=reg.label,
                    a2l_symbol=reg.a2l_symbol,
                )
            )

        active_lens: NearbyRegion | None = None
        resolved_hit_idx: int | None = None
        if prev_result.hits:
            safe_idx = (
                hit_idx
                if hit_idx is not None and 0 <= hit_idx < len(prev_result.hits)
                else 0
            )
            resolved_hit_idx = safe_idx
            hit = prev_result.hits[safe_idx]
            active_lens = extract_nearby_region(
                snapshot,
                target_addr=hit.address,
                target_len=hit.length,
                radius=radius,
                rule_line=hit.rule_line,
                source_kind="hit",
                label=hit.label or hit.matched_text,
            )

        if worker.is_cancelled or qgen != self._query_gen:
            return

        updated_result = QueryRunResult(
            query_spec=prev_result.query_spec,
            hits=prev_result.hits,
            nearby_regions=tuple(new_regions),
            heatmap_bins=prev_result.heatmap_bins,
            pinned_addresses=prev_result.pinned_addresses,
            rule_summaries=prev_result.rule_summaries,
            total_hits=prev_result.total_hits,
            truncated=prev_result.truncated,
            regions_truncated=prev_result.regions_truncated,
        )
        self._post_to_ui(
            lambda: self._apply_radius_refresh(
                qgen, updated_result, active_lens, resolved_hit_idx
            )
        )

    def _apply_radius_refresh(
        self,
        qgen: int,
        updated_result: QueryRunResult,
        active_lens: NearbyRegion | None,
        resolved_hit_idx: int | None = None,
    ) -> None:
        """Apply re-extracted nearby cards and hit lens on the UI thread under ``qgen``."""
        if not self._is_active() or qgen != self._query_gen:
            return
        self._last_result = updated_result
        if resolved_hit_idx is None or self._selected_hit_index == resolved_hit_idx:
            self._active_hit_region = active_lens
            self._render_hit_lens(active_lens)
        self._schedule_nearby_cards_refresh(qgen, updated_result.nearby_regions)
        self._set_status_text(self._build_query_status_text(updated_result))

    def _schedule_nearby_cards_refresh(
        self,
        qgen: int,
        regions: tuple[NearbyRegion, ...],
    ) -> None:
        """Launch an exclusive async DOM worker refreshing ``.s19-nearby-card`` widgets."""
        self._cards_render_gen += 1
        cgen = self._cards_render_gen
        self.run_worker(
            self._refresh_nearby_cards_async(qgen, cgen, regions),
            exclusive=True,
            group="s19-cards",
        )

    async def _refresh_nearby_cards_async(
        self,
        qgen: int,
        cgen: int,
        regions: tuple[NearbyRegion, ...],
    ) -> None:
        """Remove old nearby cards and batch-mount replacement cards without DuplicateIds."""
        if not self._is_active() or qgen != self._query_gen or cgen != self._cards_render_gen:
            return

        scroll = self._safe_query_one("#s19-nearby-scroll", VerticalScroll)
        empty = self._safe_query_one("#s19-nearby-empty", Static)
        if scroll is None or empty is None:
            return

        try:
            await scroll.query(".s19-nearby-card").remove()
        except _UI_GUARD_ERRORS:
            return

        if not self._is_active() or qgen != self._query_gen or cgen != self._cards_render_gen:
            return

        if not regions:
            has_no_a2l = bool(
                self._last_result is not None
                and any(
                    s.status_code == "NO_A2L"
                    for s in self._last_result.rule_summaries
                )
            )
            empty.update(self._build_nearby_empty_text(has_no_a2l=has_no_a2l))
            empty.display = True
            return

        empty.display = False
        card_width = self._measure_nearby_card_width(scroll)
        cards: list[Static] = []
        for region in regions[:MAX_NEARBY_CARDS_RENDERED]:
            card = Static(
                render_nearby_card_text(region, self._pal, width=card_width),
                classes="s19-nearby-card",
            )
            card.styles.background = self._pal["elevated"]
            card.styles.color = self._pal["ink"]
            card.styles.border = ("solid", self._pal["track"])
            cards.append(card)

        if not self._is_active() or qgen != self._query_gen or cgen != self._cards_render_gen:
            return

        try:
            await scroll.mount(*cards)
        except _UI_GUARD_ERRORS:
            return

    def _update_hit_lens_for_row(self, row_index: int) -> None:
        """Extract and render the Live Hit Lens for ``row_index`` in ``last_result.hits``."""
        if self._snapshot is None or self._last_result is None:
            return
        hits = self._last_result.hits
        if row_index < 0 or row_index >= len(hits):
            return
        self._selected_hit_index = row_index
        hit = hits[row_index]
        region = extract_nearby_region(
            self._snapshot,
            target_addr=hit.address,
            target_len=hit.length,
            radius=self._radius,
            rule_line=hit.rule_line,
            source_kind="hit",
            label=hit.label or hit.matched_text,
        )
        self._active_hit_region = region
        self._render_hit_lens(region)

    def _render_hit_lens(self, region: NearbyRegion | None) -> None:
        """Render ``region`` (or empty placeholder) into ``#s19-hit-lens``."""
        lens = self._safe_query_one("#s19-hit-lens", Static)
        if lens is None:
            return
        if region is None:
            lens.update(
                Text(
                    "No hit selected.",
                    style=Style(color=self._pal["dim"]),
                    no_wrap=True,
                )
            )
            return
        width = self._measure_widget_width(lens, padding_allowance=2)
        lens.update(render_nearby_card_text(region, self._pal, width=width))

    # ------------------------------------------------------------------
    # Private Rich Text builders & inline styling helpers
    # ------------------------------------------------------------------

    def _apply_theme_styles(self) -> None:
        """Apply resolved host palette colors via ``.styles`` without folio CSS variables."""
        pal = self._pal

        modal_box = self._safe_query_one("#s19-modal-box", Vertical)
        if modal_box is not None:
            modal_box.styles.background = pal["ground"]
            modal_box.styles.color = pal["ink"]
            modal_box.styles.border = ("solid", pal["accent"])

        for sel, bg_key, fg_key, border_key in (
            ("#s19-header", "panel", "ink", None),
            ("#s19-heatmap", "panel", "ink", None),
            ("#s19-query-editor", "elevated", "ink", "track"),
            ("#s19-toolbar", "ground", "ink", None),
            ("#s19-cheat-strip", "panel", "dim", None),
            ("#s19-status-strip", "panel", "ink", None),
            ("#s19-hit-table", "panel", "ink", "track"),
            ("#s19-hit-lens", "panel", "ink", "track"),
            ("#s19-nearby-scroll", "panel", "ink", "track"),
            ("#s19-nearby-empty", "panel", "dim", None),
            ("#s19-footer", "panel", "dim", None),
        ):
            widget = self._safe_query_one(sel, Widget)
            if widget is None:
                continue
            widget.styles.background = pal[bg_key]
            widget.styles.color = pal[fg_key]
            if border_key is not None:
                widget.styles.border = ("solid", pal[border_key])

        for btn_id, fg_key in (
            ("#s19-btn-run", "accent"),
            ("#s19-btn-radius", "ink"),
            ("#s19-btn-a2l", "ink"),
            ("#s19-btn-guide", "ink"),
            ("#s19-btn-close", "ink"),
        ):
            btn = self._safe_query_one(btn_id, Button)
            if btn is not None:
                btn.styles.background = pal["elevated"]
                btn.styles.color = pal[fg_key]

    def _measure_widget_width(
        self,
        widget: Widget,
        *,
        padding_allowance: int = 0,
    ) -> int:
        """Return a safe integer render width for ``widget`` clamped to ``>= 28``."""
        raw_width = widget.content_size.width or widget.size.width
        if type(raw_width) is not int or raw_width <= 0:
            screen_w = self.size.width if type(self.size.width) is int else 0
            if screen_w > 0:
                return max(_MIN_CARD_WIDTH, (screen_w // 2) - 6)
            return _DEFAULT_CARD_WIDTH
        return max(_MIN_CARD_WIDTH, raw_width - padding_allowance)

    def _measure_nearby_card_width(self, scroll: VerticalScroll) -> int:
        """Return a safe integer card text width inside ``#s19-nearby-scroll``."""
        return self._measure_widget_width(scroll, padding_allowance=4)

    def _build_radius_button_label(self) -> Text:
        """Build the dynamic Rich ``Text`` label for ``#s19-btn-radius``."""
        return Text(
            f"±{self._radius}B",
            style=Style(color=self._pal["source"]),
            no_wrap=True,
        )

    def _build_header_text(self) -> Text:
        """
        Summary:
            Build the single-line truthful Rich ``Text`` summary for
            ``#s19-header`` matching compact Dossier 4-tier badge semantics.

        Args:
            None.

        Returns:
            Text: Single-line ``Text(no_wrap=True)`` displaying image format,
                record count, truthful status badge, alert parse/conflict
                badges, warning integrity/duplicate/warning badges, dim INFO
                out-of-order badge, decoded byte size, and A2L state.

        Raises:
            None: Pure in-memory Rich ``Text`` composition.

        Data Flow:
            - Emit loading or load-error header when ``self._snapshot`` is
              ``None``.
            - Call ``_compute_crc_badge(snap)`` for primary status badge parity
              with ``dossier.compute_snapshot_status_badge``.
            - Append non-zero ``parse err`` and ``ovl conflict`` in ``alert``,
              ``integrity``, ``dup ovl``, and ``warn`` in ``warn``, and
              ``out-of-order`` in ``dim``, followed by decoded size and A2L
              attachment status.

        Dependencies:
            Uses:
                - ``_compute_crc_badge``, ``_safe_path_name``, ``_format_byte_size``
                - ``sanitize_query_label``
            Used by:
                - ``compose``, ``_refresh_header``
        """
        pal = self._pal
        dim_style = Style(color=pal["dim"])
        ink_style = Style(color=pal["ink"])
        accent_bold = Style(color=pal["accent"], bold=True)
        safe_name = _safe_path_name(self._path)

        line = Text(no_wrap=True)
        line.append("S19 INSPECTOR", style=accent_bold)
        line.append(" · ", style=dim_style)
        line.append(safe_name, style=ink_style)

        if self._snapshot is None:
            line.append(" · ", style=dim_style)
            if self._load_error is not None:
                line.append("Load error", style=Style(color=pal["alert"], bold=True))
            else:
                line.append("Loading...", style=dim_style)
            return line

        snap = self._snapshot
        fmt = sanitize_query_label(str(snap.format_name), max_len=8) or "IMG"
        record_count = max(0, snap.record_count)
        crc_label, crc_role, other_errs, integrity_errs = _compute_crc_badge(snap)
        conflict_count = len(snap.conflict_overlap_addresses)
        identical_count = len(snap.identical_overlap_addresses)
        other_warnings = max(0, max(0, snap.warning_count) - identical_count)
        ooo_count = max(0, snap.out_of_order_count)
        byte_label = _format_byte_size(max(0, snap.byte_count))

        line.append(" · ", style=dim_style)
        line.append(fmt, style=Style(color=pal["accent"]))
        line.append(" · ", style=dim_style)
        line.append(f"{record_count} rec", style=ink_style)
        line.append(" · ", style=dim_style)
        line.append(crc_label, style=Style(color=pal[crc_role]))

        if other_errs > 0:
            line.append(" · ", style=dim_style)
            line.append(
                f"{other_errs} parse err",
                style=Style(color=pal["alert"]),
            )
        if conflict_count > 0:
            line.append(" · ", style=dim_style)
            line.append(
                f"{conflict_count} ovl conflict",
                style=Style(color=pal["alert"]),
            )
        if integrity_errs > 0:
            line.append(" · ", style=dim_style)
            line.append(
                f"{integrity_errs} integrity",
                style=Style(color=pal["warn"]),
            )
        if identical_count > 0:
            line.append(" · ", style=dim_style)
            line.append(
                f"{identical_count} dup ovl",
                style=Style(color=pal["warn"]),
            )
        if other_warnings > 0:
            line.append(" · ", style=dim_style)
            line.append(
                f"{other_warnings} warn",
                style=Style(color=pal["warn"]),
            )
        if ooo_count > 0:
            line.append(" · ", style=dim_style)
            line.append(
                f"{ooo_count} out-of-order",
                style=dim_style,
            )

        line.append(" · ", style=dim_style)
        line.append(byte_label, style=Style(color=pal["source"]))
        line.append(" · ", style=dim_style)

        if self._a2l_index is not None:
            a2l_name = _safe_path_name(self._a2l_index.path)
            if self._a2l_error is not None:
                line.append(
                    f"A2L: {a2l_name} ({self._a2l_index.tag_count} sym) [attach err]",
                    style=Style(color=pal["warn"]),
                )
            else:
                line.append(
                    f"A2L: {a2l_name} ({self._a2l_index.tag_count} sym)",
                    style=Style(color=pal["ready"]),
                )
        elif self._a2l_error is not None:
            line.append("A2L: error", style=Style(color=pal["alert"]))
        elif self._a2l_loading:
            line.append("A2L: loading...", style=dim_style)
        elif len(self._sibling_a2l_candidates) > 1:
            line.append(
                f"A2L: {len(self._sibling_a2l_candidates)} siblings (Ctrl+L)",
                style=Style(color=pal["warn"]),
            )
        else:
            line.append("A2L: none", style=dim_style)

        return line

    def _build_load_diagnostic_status(
        self,
        snapshot: ImageSnapshot,
    ) -> Text | None:
        """
        Summary:
            Build a sanitized single-line status strip ``Text`` surfacing the
            leading non-empty snapshot error or warning sample with remaining
            count, or ``None`` when no diagnostic samples are present.

        Args:
            snapshot (ImageSnapshot): Loaded firmware image snapshot.

        Returns:
            Text | None: Literal ``Text(no_wrap=True)`` styled in ``alert`` for
                error samples or ``warn`` for warning samples, or ``None`` when
                both sample tuples are empty after sanitization.

        Raises:
            None: Uses literal ``Text(...)`` construction (never markup
                parsing) so hostile brackets and escape sequences never raise.

        Data Flow:
            - Pre-sanitize all ``snapshot.error_samples`` via
              ``sanitize_query_label`` and drop empty-after-sanitization items.
            - If non-empty, return ``! <first>`` plus `` (+<k> more)`` in
              ``alert`` style.
            - Otherwise pre-sanitize ``snapshot.warning_samples`` and drop
              empties; if non-empty, return ``~ <first>`` plus `` (+<k> more)``
              in ``warn`` style.
            - Return ``None`` when no non-empty diagnostic samples exist.

        Dependencies:
            Uses:
                - ``sanitize_query_label``, ``_MAX_DIAG_LEN``
                - ``rich.style.Style``, ``rich.text.Text``
            Used by:
                - ``_on_initial_load_complete``
                - ``_on_a2l_load_complete``

        Example:
            >>> # Clean snapshot -> None; 2 error samples -> Text('! <s1> (+1 more)')
            >>> callable(S19InspectorScreen._build_load_diagnostic_status)
            True
        """
        clean_errors = [
            cleaned
            for raw in snapshot.error_samples
            if (cleaned := sanitize_query_label(str(raw), max_len=_MAX_DIAG_LEN))
        ]
        if clean_errors:
            suffix = (
                f" (+{len(clean_errors) - 1} more)"
                if len(clean_errors) > 1
                else ""
            )
            return Text(
                f"! {clean_errors[0]}{suffix}",
                style=Style(color=self._pal["alert"]),
                no_wrap=True,
            )

        if (
            snapshot.error_count > 0
            or snapshot.checksum_error_count > 0
            or snapshot.integrity_notice_count > 0
            or snapshot.conflict_overlap_addresses
        ):
            return None

        clean_warnings = [
            cleaned
            for raw in snapshot.warning_samples
            if (cleaned := sanitize_query_label(str(raw), max_len=_MAX_DIAG_LEN))
        ]
        if clean_warnings:
            suffix = (
                f" (+{len(clean_warnings) - 1} more)"
                if len(clean_warnings) > 1
                else ""
            )
            return Text(
                f"~ {clean_warnings[0]}{suffix}",
                style=Style(color=self._pal["warn"]),
                no_wrap=True,
            )

        return None

    def _build_footer_text(self) -> Text:
        """Build the 1-row Rich ``Text`` keybinding footer for ``#s19-footer``."""
        pal = self._pal
        key_style = Style(color=pal["accent"])
        dim_style = Style(color=pal["dim"])
        rad_style = Style(color=pal["source"])

        line = Text(no_wrap=True)
        items: tuple[tuple[str, str, Style | None], ...] = (
            ("F5/Ctrl+R/Ctrl+Enter", " Run", None),
            ("Ctrl+B/r", f" Radius ±{self._radius}B", rad_style),
            ("Ctrl+L/a", " A2L", None),
            ("F1/?", " Guide", None),
            ("Esc", " Close", None),
        )
        for idx, (keys, label, label_style) in enumerate(items):
            if idx > 0:
                line.append(" · ", style=dim_style)
            line.append(keys, style=key_style)
            line.append(label, style=label_style or dim_style)
        return line

    def _build_query_status_text(self, result: QueryRunResult) -> Text:
        """Build the 1-row Rich ``Text`` summary and diagnostics for ``#s19-status-strip``."""
        pal = self._pal
        dim_style = Style(color=pal["dim"])
        ink_style = Style(color=pal["ink"])
        alert_style = Style(color=pal["alert"])
        warn_style = Style(color=pal["warn"])
        ready_style = Style(color=pal["ready"])

        hit_word = "hit" if result.total_hits == 1 else "hits"
        card_count = len(result.nearby_regions)
        card_word = "card" if card_count == 1 else "cards"

        line = Text(no_wrap=True)
        line.append(f"{result.total_hits} {hit_word}", style=ink_style)
        line.append(" · ", style=dim_style)
        line.append(f"{card_count} {card_word}", style=ink_style)

        syntax_errs = [
            s for s in result.rule_summaries if s.status_code == "SYNTAX_ERROR"
        ]
        no_a2l_errs = [
            s for s in result.rule_summaries if s.status_code == "NO_A2L"
        ]
        trunc_summaries = [
            s for s in result.rule_summaries if s.status_code == "TRUNCATED"
        ]

        has_diag = False
        if syntax_errs:
            has_diag = True
            first = syntax_errs[0]
            diag = sanitize_query_label(
                first.diagnostic or "Syntax error", max_len=_MAX_DIAG_LEN
            )
            suffix = f" (+{len(syntax_errs) - 1} more)" if len(syntax_errs) > 1 else ""
            line.append(" · ", style=dim_style)
            line.append(
                f"L{first.line_number} SYNTAX_ERROR: {diag}{suffix}",
                style=alert_style,
            )

        if no_a2l_errs:
            has_diag = True
            first = no_a2l_errs[0]
            diag = sanitize_query_label(
                first.diagnostic or "No A2L file attached", max_len=_MAX_DIAG_LEN
            )
            line.append(" · ", style=dim_style)
            line.append(
                f"L{first.line_number} NO_A2L: {diag} (Ctrl+L)",
                style=warn_style,
            )

        if (
            result.truncated
            or result.regions_truncated
            or result.query_spec.truncated
            or trunc_summaries
        ):
            has_diag = True
            reasons: list[str] = []
            if result.query_spec.truncated:
                reasons.append("query lines capped")
            if result.truncated:
                reasons.append("hits capped")
            if result.regions_truncated:
                reasons.append("cards capped")
            if not reasons and trunc_summaries:
                reasons.append(
                    sanitize_query_label(
                        trunc_summaries[0].diagnostic or "cap reached",
                        max_len=80,
                    )
                )
            line.append(" · ", style=dim_style)
            line.append(
                f"TRUNCATED: {', '.join(reasons)}",
                style=warn_style,
            )

        if not has_diag and result.query_spec.warnings:
            has_diag = True
            first_warn = sanitize_query_label(
                result.query_spec.warnings[0], max_len=_MAX_DIAG_LEN
            )
            if first_warn:
                line.append(" · ", style=dim_style)
                line.append(first_warn, style=warn_style)

        if not has_diag:
            line.append(" · ", style=dim_style)
            if not result.query_spec.lines:
                line.append("Ready", style=dim_style)
            elif result.total_hits == 0 and card_count == 0:
                line.append("No matches", style=dim_style)
            else:
                line.append("OK", style=ready_style)

        return line

    def _build_nearby_empty_text(self, *, has_no_a2l: bool) -> Text:
        """Build the placeholder Rich ``Text`` displayed inside ``#s19-nearby-empty``."""
        pal = self._pal
        if has_no_a2l:
            return Text(
                "No A2L attached. Press Ctrl+L to attach an .a2l file and resolve a: rules.",
                style=Style(color=pal["warn"]),
                no_wrap=True,
            )
        return Text(
            "Pin an address (0xADDR) or A2L symbol (a:NAME) to inspect nearby memory cards.",
            style=Style(color=pal["dim"]),
            no_wrap=True,
        )

    def _refresh_header(self) -> None:
        """Update ``#s19-header`` with the latest truthful summary Rich ``Text``."""
        header = self._safe_query_one("#s19-header", Static)
        if header is not None:
            header.update(self._build_header_text())

    def _refresh_footer(self) -> None:
        """Update ``#s19-footer`` with the latest keybinding Rich ``Text``."""
        footer = self._safe_query_one("#s19-footer", Static)
        if footer is not None:
            footer.update(self._build_footer_text())

    def _set_status_text(self, text: Text) -> None:
        """Update ``#s19-status-strip`` with a pre-built Rich ``Text`` renderable."""
        status = self._safe_query_one("#s19-status-strip", Static)
        if status is not None:
            status.update(text)
