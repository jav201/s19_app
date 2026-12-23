"""Presentational A3 Address-Space Map + Dual Mirror A2L Compare panel.

Wave 2, Increment 4 (verdict A3):
  - :class:`A2lComparePanel` — presentational **A3 Address-Space Map & Dual
    Mirror** A2L comparison workbench mounted inside Compare Hub
    (``#screen_diff``). Uses :class:`OsClipboardInput` exclusively for all
    text entry (Windows + Linux clipboard parity), a top half-block ECU
    address-space shift map across ``[addr_min, addr_max]``, a risk-tier
    filter chip bar plus live symbol search input, a symbol picker
    ``DataTable``, and side-by-side **Baseline A** vs **Candidate B**
    attribute mirror panes highlighting every differing field.

Purity constraint (C-7): this module imports nothing from
``s19_app.tui.services`` or ``s19_app.tui.a2l``. All parsing, comparison,
report generation, and OS clipboard writes are delegated to ``S19TuiApp`` via
messages (:class:`CompareRequested`, :class:`ReportRequested`,
:class:`CopyRequested`).

Markup safety constraint (C-17): every file-derived string flows through
:func:`safe_text` or ``rich.text.Text(...)``; pane ``border_title`` and
``border_subtitle`` are ALWAYS assigned ``rich.text.Text`` instances so
hostile filenames or symbol names can never inject Rich markup or ``@click``
actions.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, VerticalScroll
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

#: Panel width breakpoint below which compact borderless A3 mode activates.
_A2L_COMPARE_NARROW_COLS: int = 85

#: Panel width breakpoint below which picker stacks above mirrors (R-TB3.10, E3 F-2).
_A2L_COMPARE_COMPACT_SPLIT_COLS: int = 110

#: Address gap above which consecutive ECU symbols split into separate banks (64 KiB).
_ECU_BANK_GAP_THRESHOLD: int = 0x10000

#: Severity priority for bank minimap bin painting (higher wins within a bin).
_MINIMAP_SEV_RANK: Dict[str, int] = {
    "unchanged": 0,
    "meta": 1,
    "added": 2,
    "limits": 3,
    "def": 3,
    "def_changed": 3,
    "address": 4,
    "relocated_only": 4,
    "val": 4,
    "val_changed": 4,
    "mac": 4,
    "mac_drift": 4,
    "mac_only": 4,
    "raw": 3,
    "unattributed": 3,
    "removed": 5,
    "breaking": 6,
}


@dataclass(frozen=True)
class EcuBankCluster:
    """Immutable descriptor for one detected ECU memory bank cluster (R-TB3.8, C-7 pure)."""

    label: str
    lo: int
    hi: int
    count: int
    diff_count: int
    breaking_count: int


def _classify_bank_base(base: int) -> str:
    """Classify an ECU bank base address with Flash checked before bounded RAM (E3 F-3)."""
    if base < 0x10000000 or 0x80000000 <= base <= 0xAFFFFFFF:
        return "FLASH"
    if (
        0x70000000 <= base < 0x80000000
        or 0x20000000 <= base <= 0x3FFFFFFF
        or 0xD0000000 <= base <= 0xDFFFFFFF
    ):
        return "RAM"
    return "BANK"


def _fmt_short_addr(addr: int) -> str:
    """Format an integer address compactly for narrow bank labels."""
    return f"0x{addr:X}" if addr <= 0xFFFF else f"0x{addr:08X}"


def build_ecu_bank_minimap(
    entries: Sequence[Tuple[Optional[int], Optional[int], str]],
    *,
    width: int = 80,
    active_bank: int = 0,
    compact: bool = False,
) -> Tuple[Text, Tuple[EcuBankCluster, ...]]:
    """Build a strictly 1-line C-7-pure bank-clustered ECU address minimap (R-TB3.8).

    Clusters integer addresses separated by more than ``_ECU_BANK_GAP_THRESHOLD``
    so a distant RAM outlier never crushes Flash density into 1 bin, disambiguates
    duplicate bank class names (``FLASH1``/``FLASH2``) only when > 1 cluster shares
    a class, highlights ``active_bank`` with ``*``, and guarantees
    ``cell_len(out.plain) <= width``.
    """
    max_w = max(1, int(width))
    # Collect deduplicated valid non-bool integer addresses per entry.
    norm_entries: List[Tuple[Tuple[int, ...], str]] = []
    all_addrs: Set[int] = set()
    for a_addr, b_addr, sev in entries:
        pts: List[int] = []
        for candidate in (a_addr, b_addr):
            if isinstance(candidate, int) and not isinstance(candidate, bool) and candidate >= 0:
                if candidate not in pts:
                    pts.append(candidate)
                    all_addrs.add(candidate)
        if pts:
            norm_entries.append((tuple(pts), str(sev or "unchanged")))

    if not all_addrs:
        empty_txt = "ECU Banks: none"
        if cell_len(empty_txt) > max_w:
            empty_txt = "…" if max_w == 1 else empty_txt[: max_w - 1] + "…"
        return Text(empty_txt, style=LABEL), ()

    sorted_addrs = sorted(all_addrs)
    raw_spans: List[List[int]] = [[sorted_addrs[0], sorted_addrs[0]]]
    for addr in sorted_addrs[1:]:
        if addr - raw_spans[-1][1] > _ECU_BANK_GAP_THRESHOLD:
            raw_spans.append([addr, addr])
        else:
            raw_spans[-1][1] = addr

    base_classes = [_classify_bank_base(lo) for lo, _hi in raw_spans]
    class_totals: Dict[str, int] = {}
    for cls in base_classes:
        class_totals[cls] = class_totals.get(cls, 0) + 1
    class_seen: Dict[str, int] = {}
    labels: List[str] = []
    for cls in base_classes:
        class_seen[cls] = class_seen.get(cls, 0) + 1
        if cls == "BANK" or class_totals[cls] > 1:
            labels.append(f"{cls}{class_seen[cls]}")
        else:
            labels.append(cls)

    bank_hits: List[List[Tuple[int, str]]] = [[] for _ in raw_spans]
    bank_counts = [0] * len(raw_spans)
    bank_diffs = [0] * len(raw_spans)
    bank_brks = [0] * len(raw_spans)

    def _find_bank(addr: int) -> int:
        for bi, (blo, bhi) in enumerate(raw_spans):
            if blo <= addr <= bhi:
                return bi
        return 0

    for pts, sev in norm_entries:
        touched_banks: Set[int] = set()
        for pt in pts:
            bi = _find_bank(pt)
            bank_hits[bi].append((pt, sev))
            touched_banks.add(bi)
        rank = _MINIMAP_SEV_RANK.get(sev, 0)
        for bi in touched_banks:
            bank_counts[bi] += 1
            if rank >= 1:
                bank_diffs[bi] += 1
            if rank >= 5:
                bank_brks[bi] += 1

    clusters = tuple(
        EcuBankCluster(
            label=labels[i],
            lo=raw_spans[i][0],
            hi=raw_spans[i][1],
            count=bank_counts[i],
            diff_count=bank_diffs[i],
            breaking_count=bank_brks[i],
        )
        for i in range(len(raw_spans))
    )

    n_banks = len(clusters)
    clamped_active = active_bank % n_banks if n_banks > 0 else 0

    # Window displayed banks to at most 3 centered on active_bank so narrow bars keep bins.
    max_shown = 2 if (compact and max_w < 68) else 3
    if n_banks <= max_shown:
        shown_indices = list(range(n_banks))
    else:
        start_i = max(0, min(clamped_active - max_shown // 2, n_banks - max_shown))
        shown_indices = list(range(start_i, start_i + max_shown))

    def _paint_bank_cells(bi: int, bins: int) -> List[Tuple[str, str]]:
        cl = clusters[bi]
        span = max(1, cl.hi - cl.lo)
        counts = [0] * bins
        top_rank = [-1] * bins
        for addr, sev in bank_hits[bi]:
            pos = 0 if cl.hi == cl.lo else int(((addr - cl.lo) / span) * (bins - 1))
            pos = max(0, min(bins - 1, pos))
            counts[pos] += 1
            rk = _MINIMAP_SEV_RANK.get(sev, 0)
            if rk > top_rank[pos]:
                top_rank[pos] = rk
        cells: List[Tuple[str, str]] = []
        for idx in range(bins):
            if counts[idx] == 0:
                cells.append(("·", DGRAY))
            elif top_rank[idx] >= 5:
                cells.append(("█", RED))
            elif top_rank[idx] >= 4:
                cells.append(("▓", PURPLE))
            elif top_rank[idx] >= 3:
                cells.append(("▒", YELLOW))
            elif top_rank[idx] >= 2:
                cells.append(("▄", GREEN))
            elif counts[idx] <= 1:
                cells.append(("▄", CYAN))
            else:
                cells.append(("▓", HILITE))
        return cells

    def _render_variant(indices: Sequence[int], mode: str) -> Text:
        out = Text()
        prefix = f"BANKS {clamped_active + 1}/{n_banks} " if (n_banks > len(indices)) else ""
        if prefix:
            out.append(prefix, style=LABEL)

        tags: List[str] = []
        for bi in indices:
            cl = clusters[bi]
            star = "*" if bi == clamped_active else ""
            if mode == "range":
                tags.append(f"{star}{cl.label} {_fmt_short_addr(cl.lo)}..{_fmt_short_addr(cl.hi)} ")
            elif mode == "base":
                tags.append(f"{star}{cl.label} {_fmt_short_addr(cl.lo)} ")
            else:
                tags.append(f"{star}{cl.label} ")

        sep = " │ "
        chrome_len = cell_len(prefix) + sum(cell_len(tg) for tg in tags) + cell_len(sep) * max(0, len(indices) - 1)
        avail_bins = max_w - chrome_len
        if avail_bins < len(indices):
            return Text("X" * (max_w + 1))

        # Proportional bin allocation guaranteeing >= 4 bins to multi-symbol banks when budget allows.
        weights = [max(1, min(clusters[bi].count, 16)) for bi in indices]
        total_w = sum(weights)
        alloc = [max(1, int(round(avail_bins * w / total_w))) for w in weights]
        for k, bi in enumerate(indices):
            if clusters[bi].count >= 2 and alloc[k] < 4 and avail_bins >= len(indices) + 3:
                alloc[k] = 4
        while sum(alloc) > avail_bins:
            donor = max(range(len(alloc)), key=lambda i: alloc[i])
            if alloc[donor] <= 1:
                break
            alloc[donor] -= 1
        while sum(alloc) < avail_bins:
            target = max(range(len(alloc)), key=lambda i: weights[i])
            alloc[target] += 1

        for k, bi in enumerate(indices):
            if k > 0:
                out.append(sep, style=DGRAY)
            lbl_style = f"bold {HILITE}" if bi == clamped_active else LABEL
            out.append(tags[k], style=lbl_style)
            _append_coalesced_runs(out, _paint_bank_cells(bi, alloc[k]))
        return out

    mode_order = ("base", "label") if compact else ("range", "base", "label")
    for candidate_indices in (shown_indices, [clamped_active]):
        for mode in mode_order:
            cand = _render_variant(candidate_indices, mode)
            if cell_len(cand.plain) <= max_w:
                return cand, clusters

    # Final ultra-tight fallback strictly <= max_w
    cl = clusters[clamped_active]
    fallback = f"*{cl.label} ({cl.count})"
    if cell_len(fallback) > max_w:
        fallback = "…" if max_w == 1 else fallback[: max_w - 1] + "…"
    return Text(fallback, style=f"bold {HILITE}"), clusters

#: Risk-tier filter chips in bar order (IDs: ``#a2l_cmp_f_<key>``).
_A2L_FILTER_CHIPS: Tuple[Tuple[str, str], ...] = (
    ("all", "All"),
    ("diffs", "Diffs"),
    ("breaking", "Breaking"),
    ("removed", "Removed"),
    ("address", "Address"),
    ("limits", "Limits"),
    ("added", "Added"),
)

#: Risk tier -> (1-cell badge text, Rich style) — obeys TUI-GLYPH-01.
_RISK_BADGE: Dict[str, Tuple[str, str]] = {
    "breaking": ("✗ BRK", f"bold {RED}"),
    "removed": ("✗ REM", f"bold {RED}"),
    "address": ("◆ ADR", f"bold {PURPLE}"),
    "limits": ("▲ LIM", f"bold {YELLOW}"),
    "meta": ("● MET", CYAN),
    "added": ("+ ADD", f"bold {GREEN}"),
    "unchanged": ("· EQ", LABEL),
}

#: Compact 4-char section kind abbreviations for the symbol picker table.
_KIND_ABBR: Dict[str, str] = {
    "CHARACTERISTIC": "CHAR",
    "MEASUREMENT": "MEAS",
    "AXIS_PTS": "AXIS",
}

#: Ordered attribute catalog matching ``a2l_compare_service``'s 19 normalized keys.
_MIRROR_ATTR_ORDER: Tuple[Tuple[str, str], ...] = (
    ("Section", "section"),
    ("CharType", "char_type"),
    ("Address", "address"),
    ("Datatype", "datatype"),
    ("Length", "length"),
    ("Deposit", "deposit"),
    ("Layout", "record_layout_name"),
    ("Compu", "conversion"),
    ("Endian", "effective_byte_order"),
    ("BitOrg", "bit_org"),
    ("Matrix", "matrix_dim"),
    ("AxisMeta", "axis_meta"),
    ("Lower", "lower_limit"),
    ("Upper", "upper_limit"),
    ("Unit", "unit"),
    ("Desc", "description"),
    ("Display", "display_identifier"),
    ("FuncGrp", "function_group"),
    ("Access", "access"),
)

#: Core fields always shown in aligned Baseline A / Candidate B mirrors.
_MIRROR_CORE_KEYS: frozenset[str] = frozenset(
    {
        "section",
        "char_type",
        "address",
        "datatype",
        "length",
        "record_layout_name",
        "conversion",
        "effective_byte_order",
        "lower_limit",
        "upper_limit",
        "unit",
        "description",
    }
)

#: Breaking-tier attribute keys highlighted in red when differing.
_BREAKING_ATTR_KEYS: frozenset[str] = frozenset(
    {
        "section",
        "char_type",
        "datatype",
        "deposit",
        "record_layout_name",
        "length",
        "conversion",
        "effective_byte_order",
        "bit_org",
        "matrix_dim",
        "axis_meta",
    }
)


def _fmt_addr(value: Optional[int]) -> str:
    """Format an optional unsigned integer ECU address as 8-digit uppercase hex."""
    return f"0x{value:08X}" if isinstance(value, int) and not isinstance(value, bool) else "-"


def _fmt_offset(offset: Optional[int]) -> str:
    """Format an optional signed byte delta as ``+0x...`` / ``-0x...`` / ``0``."""
    if offset is None or isinstance(offset, bool):
        return "-"
    if offset == 0:
        return "0"
    sign = "+" if offset > 0 else "-"
    return f"{sign}0x{abs(offset):X}"


def _clip(text: str, max_len: int) -> str:
    """Scrub control characters via :func:`safe_text` and cap to ``max_len`` chars."""
    clean = safe_text(str(text)).plain
    return clean if len(clean) <= max_len else clean[: max(1, max_len - 1)] + "…"


def _append_coalesced_runs(out: Text, cells: Sequence[Tuple[str, str]]) -> None:
    """Append ``(glyph, style)`` cells while merging adjacent identical-style runs.

    Summary:
        Minimises compositor segment fragmentation (``runs_per_cell``) when
        painting half-block shift maps by emitting one ``Text.append`` per
        contiguous style run instead of one span per character.

    Args:
        out (Text): Destination Rich ``Text`` object mutated in place.
        cells (Sequence[Tuple[str, str]]): Ordered ``(glyph, style)`` cells.

    Returns:
        None

    Raises:
        None

    Data Flow:
        - Accumulates glyphs while ``style`` stays constant and flushes each
          maximal run via ``out.append``.

    Dependencies:
        Uses:
            - ``rich.text.Text``
        Used by:
            - :meth:`A2lComparePanel._render_address_map`

    Example:
        >>> t = Text()
        >>> _append_coalesced_runs(t, [("█", "red"), ("█", "red"), ("·", "white")])
        >>> t.plain
        '██·'
    """
    if not cells:
        return
    run_chars: List[str] = [cells[0][0]]
    run_style = cells[0][1]
    for glyph, style in cells[1:]:
        if style == run_style:
            run_chars.append(glyph)
        else:
            out.append("".join(run_chars), style=run_style)
            run_chars = [glyph]
            run_style = style
    out.append("".join(run_chars), style=run_style)


class A2lComparePanel(Container):
    """
    Summary:
        Presentational **A3 Address-Space Map & Dual Mirror** A2L comparison
        panel for the Rail #7 Compare Hub (``A2L`` tab). Composes two
        ``OsClipboardInput`` file-path fields, Compare / Report / Copy-row
        controls, a risk-tier filter chip bar, a live symbol search
        ``OsClipboardInput``, a top half-block ECU address-space shift map
        across ``[addr_min, addr_max]``, a symbol picker ``DataTable``, and
        synchronized side-by-side **Baseline A** and **Candidate B** attribute
        mirror panes.

    Args:
        None

    Returns:
        None

    Raises:
        None

    Data Flow:
        - Compare button -> :class:`CompareRequested` -> ``ChecksDiffMixin``
          calls ``a2l_compare_service.compare_a2l_files`` -> calls
          :meth:`render_comparison` (or :meth:`set_status` on refusal without
          clearing any prior valid comparison).
        - Report button -> :class:`ReportRequested` -> ``ChecksDiffMixin``
          calls ``artifact_diff_report_service.generate_a2l_diff_report`` and
          ``generate_a2l_diff_report_html``.
        - Copy row button / ``ctrl+c`` -> :class:`CopyRequested` ->
          ``ChecksDiffMixin`` routes TSV text through
          ``S19TuiApp.copy_to_clipboard``.

    Dependencies:
        Uses:
            - :class:`OsClipboardInput`
            - :func:`safe_text`
            - ``s19_app.tui.insight_style`` palette constants
        Used by:
            - ``S19TuiApp._compose_screen_diff``
            - ``ChecksDiffMixin``

    Example:
        >>> panel = A2lComparePanel()
        >>> panel.id
        'a2l_compare_panel'
    """

    BINDINGS = [
        Binding("ctrl+c", "copy_highlighted_row", "Copy row", show=False),
        Binding("left_square_bracket", "prev_bank", "Prev bank", show=False),
        Binding("right_square_bracket", "next_bank", "Next bank", show=False),
    ]

    class CompareRequested(Message):
        """Posted when the operator presses Compare with A2L A / A2L B paths."""

        def __init__(self, path_a: str, path_b: str) -> None:
            super().__init__()
            self.path_a = path_a
            self.path_b = path_b

    class ReportRequested(Message):
        """Posted when the operator requests Markdown + HTML A2L diff reports."""

        def __init__(self, dest_input: str) -> None:
            super().__init__()
            self.dest_input = dest_input

    class CopyRequested(Message):
        """Posted when the operator copies the highlighted A2L diff row."""

        def __init__(self, text: str) -> None:
            super().__init__()
            self.text = text

    def __init__(self) -> None:
        super().__init__(id="a2l_compare_panel", classes="hidden")
        self._result: Any = None
        self._filter_key: str = "all"
        self._search_query: str = ""
        self._visible_rows: List[Any] = []
        self._selected_index: int = -1
        self._last_prefilled_a: Optional[str] = None
        self._active_bank: int = 0
        self._banks: Tuple[EcuBankCluster, ...] = ()
        self._panel_width: int = 0

    def compose(self) -> ComposeResult:
        """
        Summary:
            Compose the inline source-path controls, action row, risk-tier
            filter chips, symbol search input, top ECU address-space shift
            map, status line, and A3 picker + dual-mirror split.

        Args:
            None

        Returns:
            ComposeResult: Child widgets forming ``#a2l_compare_panel``.

        Raises:
            None

        Data Flow:
            - Assigns all initial pane titles via ``rich.text.Text`` (C-17).
            - Mounts only :class:`OsClipboardInput` instances for text entry.

        Dependencies:
            Uses:
                - :class:`OsClipboardInput`
                - ``DataTable``, ``Static``, ``VerticalScroll``
            Used by:
                - Textual DOM mounting when ``S19TuiApp`` composes ``#screen_diff``

        Example:
            >>> panel = A2lComparePanel()
            >>> panel.has_class("hidden")
            True
        """
        yield Horizontal(
            Label("A2L A:", classes="a2l-cmp-field-label"),
            OsClipboardInput(
                placeholder="path to baseline .a2l",
                id="a2l_cmp_path_a",
                compact=True,
            ),
            Label("A2L B:", classes="a2l-cmp-field-label a2l-cmp-field-label-b"),
            OsClipboardInput(
                placeholder="path to candidate .a2l",
                id="a2l_cmp_path_b",
                compact=True,
            ),
            id="a2l_cmp_paths_row",
            classes="a2l-cmp-input-row",
        )
        yield Horizontal(
            Button("Compare", id="a2l_cmp_run_button", compact=True),
            Button("Report", id="a2l_cmp_report_button", compact=True),
            Button("Copy row", id="a2l_cmp_copy_button", compact=True),
            OsClipboardInput(
                placeholder="report dir (no-project only)",
                id="a2l_cmp_report_dest",
                compact=True,
            ),
            id="a2l_cmp_action_row",
            classes="a2l-cmp-action-row",
        )
        yield Horizontal(
            *[
                Button(
                    label,
                    id=f"a2l_cmp_f_{key}",
                    classes=(
                        "a2l-cmp-filter-chip -selected"
                        if key == self._filter_key
                        else "a2l-cmp-filter-chip"
                    ),
                    compact=True,
                )
                for key, label in _A2L_FILTER_CHIPS
            ],
            ListFilterInput(
                placeholder="filter symbol or paste list",
                id="a2l_cmp_search",
                compact=True,
            ),
            id="a2l_cmp_filter_row",
        )
        yield Static(
            "Enter two .a2l file paths above and press Compare to map ECU address shifts.",
            id="a2l_cmp_map",
            markup=False,
        )
        yield Static(
            "Select two .a2l files and press Compare.",
            id="a2l_cmp_status",
            classes="sev-info",
            markup=False,
        )

        picker_pane = Container(
            DataTable(id="a2l_cmp_table", cursor_type="row"),
            id="a2l_cmp_picker_pane",
            classes="a2l-cmp-pane a2l-cmp-picker",
        )
        picker_pane.border_title = Text("SYMBOLS")

        pane_a = Container(
            VerticalScroll(
                Static(
                    "Baseline A attributes appear here.",
                    id="a2l_cmp_mirror_a",
                    classes="a2l-cmp-mirror-body",
                    markup=False,
                ),
                id="a2l_cmp_scroll_a",
                classes="a2l-cmp-mirror-scroll",
            ),
            id="a2l_cmp_pane_a",
            classes="a2l-cmp-pane",
        )
        pane_a.border_title = Text("BASELINE A")

        pane_b = Container(
            VerticalScroll(
                Static(
                    "Candidate B attributes appear here.",
                    id="a2l_cmp_mirror_b",
                    classes="a2l-cmp-mirror-body",
                    markup=False,
                ),
                id="a2l_cmp_scroll_b",
                classes="a2l-cmp-mirror-scroll",
            ),
            id="a2l_cmp_pane_b",
            classes="a2l-cmp-pane",
        )
        pane_b.border_title = Text("CANDIDATE B")

        mirrors = Horizontal(pane_a, pane_b, id="a2l_cmp_mirrors")
        yield Horizontal(picker_pane, mirrors, id="a2l_cmp_split")

    def on_key(self, event: events.Key) -> None:
        """Handle '[' and ']' bank jumps before S19TuiApp.on_key swallows ']' (E3 F-1)."""
        if self.has_class("hidden") or len(self.app.screen_stack) > 1:
            return
        focused = self.app.focused
        if focused is not None and focused.check_consume_key(event.key, event.character):
            return
        if event.key == "left_square_bracket":
            event.stop()
            event.prevent_default()
            self.action_prev_bank()
        elif event.key == "right_square_bracket":
            event.stop()
            event.prevent_default()
            self.action_next_bank()

    def on_mount(self) -> None:
        """Install fixed ``DataTable`` columns once at mount and apply width regime."""
        table = self.query_one("#a2l_cmp_table", DataTable)
        if not table.columns:
            table.add_columns("Risk", "Kind", "Symbol", "Delta")
        self._apply_width_class(self.size.width)

    def on_resize(self, event: events.Resize) -> None:
        """Toggle compact narrow mode below ``_A2L_COMPARE_NARROW_COLS`` and repaint map."""
        self._apply_width_class(event.size.width)
        if self._result is not None:
            self.query_one("#a2l_cmp_map", Static).update(
                self._render_address_map(self._result)
            )

    def _apply_width_class(self, width: int) -> None:
        """Apply or clear ``a2l-cmp-narrow`` (<85) and ``-compact-split`` (<110)."""
        if width <= 0:
            return
        self._panel_width = width
        self.set_class(width < _A2L_COMPARE_NARROW_COLS, "a2l-cmp-narrow")
        self.set_class(width < _A2L_COMPARE_COMPACT_SPLIT_COLS, "-compact-split")

    def prefill_path_a(self, path_text: Optional[str]) -> None:
        """
        Summary:
            Synchronize the A2L A input with the active loaded A2L path.
            Blank inputs and inputs still holding the previous auto-prefilled
            path update on reload and clear on unload; operator-typed paths
            stay untouched.

        Args:
            path_text (Optional[str]): Active ``.a2l`` path, or ``None`` when
                no A2L is loaded.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Called by ``ChecksDiffMixin._sync_compare_hub_prefills`` on tab
              activation and artifact load/unload; leaves any operator-entered
              value intact.

        Dependencies:
            Uses:
                - ``#a2l_cmp_path_a`` (:class:`OsClipboardInput`)
            Used by:
                - ``ChecksDiffMixin._sync_compare_hub_prefills``

        Example:
            >>> # panel.prefill_path_a("examples/case_00_public/ASAP2_Demo_V161.a2l")
        """
        inp = self.query_one("#a2l_cmp_path_a", OsClipboardInput)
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
        """Return True when a non-refused A2L comparison result is currently rendered."""
        return self._result is not None and not getattr(self._result, "refused", True)

    def set_status(self, message: str, css_class: str = "sev-info") -> None:
        """
        Summary:
            Update ``#a2l_cmp_status`` with control-scrubbed plain text and
            severity class without wiping unrelated classes.

        Args:
            message (str): Status or refusal text (rendered with ``markup=False``).
            css_class (str): One of the ``sev-*`` CSS classes.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Scrubs ``message`` via :func:`safe_text` and toggles only the
              five ``sev-*`` classes via ``set_class``.

        Dependencies:
            Uses:
                - :func:`safe_text`
            Used by:
                - ``ChecksDiffMixin.on_a2l_compare_panel_*``
                - :meth:`render_comparison`

        Example:
            >>> # panel.set_status("A2L compare refused: identical paths", "sev-warning")
        """
        status = self.query_one("#a2l_cmp_status", Static)
        status.update(safe_text(message).plain)
        for cls in ("sev-info", "sev-ok", "sev-warning", "sev-error", "sev-neutral"):
            status.set_class(cls == css_class, cls)

    def render_comparison(self, result: Any) -> None:
        """
        Summary:
            Render a completed ``A2lCompareResult`` into the ECU address-space
            shift map, symbol picker ``DataTable``, and dual Baseline A vs
            Candidate B mirror panes.

        Args:
            result (Any): ``A2lCompareResult`` produced by
                ``a2l_compare_service.compare_a2l_files``.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Stores ``result``.
            - Updates pane ``border_title`` and ``border_subtitle`` using
              ``rich.text.Text`` (C-17 markup safety).
            - Repaints ``#a2l_cmp_map``, populates ``#a2l_cmp_table`` under the
              active filter chip and search query, synchronizes
              ``#a2l_cmp_mirror_a`` / ``#a2l_cmp_mirror_b``, and updates
              ``#a2l_cmp_status``.

        Dependencies:
            Uses:
                - :meth:`_render_address_map`
                - :meth:`_populate_table`
                - :meth:`set_status`
            Used by:
                - ``ChecksDiffMixin.on_a2l_compare_panel_compare_requested``

        Example:
            >>> # panel.render_comparison(result)
        """
        self._result = result
        self._active_bank = 0
        pane_a = self.query_one("#a2l_cmp_pane_a", Container)
        pane_b = self.query_one("#a2l_cmp_pane_b", Container)
        pane_a.border_title = Text(f"A: {_clip(result.a2l_a.label, 30)}")
        pane_a.border_subtitle = Text(f"{result.a2l_a.total_symbols} syms")
        pane_b.border_title = Text(f"B: {_clip(result.a2l_b.label, 30)}")
        pane_b.border_subtitle = Text(f"{result.a2l_b.total_symbols} syms")

        self.query_one("#a2l_cmp_map", Static).update(
            self._render_address_map(result)
        )
        self._populate_table()

        counts = result.counts or {}
        changed_total = (
            counts.get("breaking", 0)
            + counts.get("removed", 0)
            + counts.get("address", 0)
            + counts.get("limits", 0)
            + counts.get("meta", 0)
            + counts.get("added", 0)
        )
        blk_count = len(getattr(result, "block_diffs", ()) or ())
        sev = (
            "sev-error"
            if (counts.get("breaking", 0) or counts.get("removed", 0))
            else ("sev-warning" if changed_total > 0 or blk_count > 0 else "sev-ok")
        )
        summary = (
            f"Compared {result.a2l_a.label} vs {result.a2l_b.label}: "
            f"{changed_total} diff(s), {counts.get('unchanged', 0)} unchanged"
        )
        if blk_count:
            summary += f", {blk_count} block diff(s)"
        summary += "."
        if result.diagnostics:
            summary += f" Note: {result.diagnostics[0]}"
        self.set_status(summary, sev)

    def _render_address_map(self, result: Any) -> Text:
        """Build the bank-clustered ECU address-space shift map (R-TB3.8, E3 F-3/F-5)."""
        entries = [
            (
                row.addr_a,
                row.addr_b,
                "address"
                if (row.risk_tier == "unchanged" and row.addr_offset not in (None, 0))
                else str(row.risk_tier or "unchanged"),
            )
            for row in result.rows
        ]
        has_any_addr = any(
            (isinstance(a, int) and not isinstance(a, bool))
            or (isinstance(b, int) and not isinstance(b, bool))
            for a, b, _ in entries
        )
        c = result.counts or {}
        if not has_any_addr:
            self._banks = ()
            out = Text()
            out.append("ECU Map: no integer symbol addresses in either A2L.\n", style=LABEL)
            out.append(
                f"Brk {c.get('breaking', 0)} · Rem {c.get('removed', 0)} · "
                f"Adr {c.get('address', 0)} · Lim {c.get('limits', 0)} · "
                f"Add {c.get('added', 0)} · Eq {c.get('unchanged', 0)}",
                style=VALUE,
            )
            return out

        panel_w = self._panel_width or self.size.width or 92
        narrow = panel_w < _A2L_COMPARE_NARROW_COLS
        try:
            map_cw = self.query_one("#a2l_cmp_map", Static).content_region.width
        except Exception:
            map_cw = 0
        avail_w = map_cw if map_cw > 0 else max(20, panel_w - 2)

        line1, banks = build_ecu_bank_minimap(
            entries,
            width=avail_w,
            active_bank=self._active_bank,
            compact=narrow,
        )
        self._banks = banks
        if banks:
            self._active_bank = self._active_bank % len(banks)
        if narrow or not banks:
            return line1

        active = banks[self._active_bank]
        brk_cnt = c.get("breaking", 0) + c.get("removed", 0)
        adr_cnt = c.get("address", 0)
        lim_cnt = c.get("limits", 0)
        add_cnt = c.get("added", 0)

        def _build_line2(verbose: bool) -> Text:
            l2 = Text()
            if verbose:
                l2.append(
                    f"[{self._active_bank + 1}/{len(banks)}] {active.label} "
                    f"{_fmt_addr(active.lo)}..{_fmt_addr(active.hi)} ({active.count})  [/] bank  ",
                    style=LABEL,
                )
            else:
                l2.append(
                    f"[{self._active_bank + 1}/{len(banks)}] {active.label} ({active.count}) [/] ",
                    style=LABEL,
                )
            l2.append(f"✗{brk_cnt} ", style=f"bold {RED}")
            l2.append(f"◆{adr_cnt} ", style=f"bold {PURPLE}")
            l2.append(f"▲{lim_cnt} ", style=f"bold {YELLOW}")
            l2.append(f"+{add_cnt}", style=f"bold {GREEN}")
            return l2

        line2 = _build_line2(True)
        if cell_len(line2.plain) > avail_w:
            line2 = _build_line2(False)
        if cell_len(line2.plain) > avail_w:
            line2 = Text(line2.plain[: max(1, avail_w - 1)] + "…", style=LABEL)

        out = Text()
        out.append_text(line1)
        out.append("\n")
        out.append_text(line2)
        return out

    def _jump_to_active_bank(self) -> None:
        """Repaint bank minimap and jump table cursor to first visible symbol in active bank."""
        if self._result is None or not self._banks:
            return
        self.query_one("#a2l_cmp_map", Static).update(self._render_address_map(self._result))
        bank = self._banks[self._active_bank]
        for idx, row in enumerate(self._visible_rows):
            for addr in (row.addr_a, row.addr_b):
                if isinstance(addr, int) and not isinstance(addr, bool) and bank.lo <= addr <= bank.hi:
                    self._selected_index = idx
                    table = self.query_one("#a2l_cmp_table", DataTable)
                    table.move_cursor(row=idx, animate=False)
                    self._render_mirror(row)
                    return

    def action_prev_bank(self) -> None:
        """Cycle to previous ECU memory bank cluster (`[`, R-TB3.8)."""
        if len(self._banks) > 1:
            self._active_bank = (self._active_bank - 1) % len(self._banks)
            self._jump_to_active_bank()

    def action_next_bank(self) -> None:
        """Cycle to next ECU memory bank cluster (`]`, R-TB3.8)."""
        if len(self._banks) > 1:
            self._active_bank = (self._active_bank + 1) % len(self._banks)
            self._jump_to_active_bank()

    def _filtered_rows(self) -> List[Any]:
        """
        Summary:
            Filter ``self._result.rows`` by the active risk-tier chip
            (``self._filter_key``) and case-insensitive symbol-name query
            (``self._search_query``).

        Args:
            None

        Returns:
            List[Any]: Subset of ``A2lCompareRow`` objects matching both filters.

        Raises:
            None

        Data Flow:
            - Applies ``self._filter_key`` first (``"all"``, ``"diffs"``, or
              exact ``risk_tier`` match).
            - Narrows further by substring match on ``row.name`` when
              ``self._search_query`` is non-blank.

        Dependencies:
            Used by:
                - :meth:`_populate_table`

        Example:
            >>> panel = A2lComparePanel()
            >>> panel._filtered_rows()
            []
        """
        if self._result is None:
            return []
        rows: Sequence[Any] = self._result.rows
        if self._filter_key == "all":
            matched = list(rows)
        elif self._filter_key == "diffs":
            matched = [r for r in rows if r.risk_tier != "unchanged"]
        else:
            matched = [r for r in rows if r.risk_tier == self._filter_key]

        return filter_rows_by_query(
            matched,
            self._search_query,
            primary_key=lambda r: str(getattr(r, "name", "") or ""),
        )

    def _format_row_delta(self, row: Any) -> Tuple[str, str]:
        """Return compact ``(delta_text, rich_style)`` cell for the picker table."""
        if row.addr_offset not in (None, 0):
            return _fmt_offset(row.addr_offset), f"bold {PURPLE}"
        changed = getattr(row, "changed_fields", None) or ()
        if changed:
            first_field = _clip(str(changed[0][0]), 10)
            label = f"{first_field}+{len(changed) - 1}" if len(changed) > 1 else first_field
            _, bstyle = _RISK_BADGE.get(row.risk_tier, ("· ?", LABEL))
            return label, bstyle
        if row.risk_tier == "added":
            return "+new", GREEN
        if row.risk_tier == "removed":
            return "-del", RED
        return "-", LABEL

    def _populate_table(self) -> None:
        """
        Summary:
            Rebuild ``#a2l_cmp_table`` from :meth:`_filtered_rows`, update the
            picker pane title with visible/total counts, and synchronize the
            dual mirror panes to the newly highlighted row.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Refreshes ``self._visible_rows`` and repopulates ``DataTable``
              rows with C-17-safe ``rich.text.Text`` cells.
            - Resets selection to row 0 (or -1 when empty) and invokes
              :meth:`_render_mirror`.

        Dependencies:
            Uses:
                - :meth:`_filtered_rows`
                - :meth:`_format_row_delta`
                - :meth:`_render_mirror`
            Used by:
                - :meth:`render_comparison`
                - :meth:`on_button_pressed`
                - :meth:`on_input_changed`

        Example:
            >>> # panel._populate_table()
        """
        self._visible_rows = self._filtered_rows()
        table = self.query_one("#a2l_cmp_table", DataTable)
        table.clear()
        for idx, row in enumerate(self._visible_rows):
            badge, bstyle = _RISK_BADGE.get(row.risk_tier, ("· ?", LABEL))
            kind_txt = _KIND_ABBR.get(row.kind, _clip(row.kind, 4))
            sym_txt = _clip(row.name, 24)
            delta_txt, delta_style = self._format_row_delta(row)
            table.add_row(
                Text(badge, style=bstyle),
                Text(kind_txt, style=LABEL),
                Text(sym_txt, style=VALUE if row.risk_tier == "unchanged" else bstyle),
                Text(delta_txt, style=delta_style),
                key=str(idx),
            )

        total_rows = len(self._result.rows) if self._result is not None else 0
        picker_pane = self.query_one("#a2l_cmp_picker_pane", Container)
        picker_pane.border_title = Text(f"SYMBOLS ({len(self._visible_rows)}/{total_rows})")

        if self._visible_rows:
            self._selected_index = 0
            self._render_mirror(self._visible_rows[0])
        else:
            self._selected_index = -1
            self._render_mirror(None)

    def _build_mirror_side(self, row: Any, *, side: str) -> Text:
        """Render Baseline A or Candidate B inspector with lockstep vertical parity (R-TB3.10, E3 F-4)."""
        out = Text()
        badge, bstyle = _RISK_BADGE.get(row.risk_tier, ("· ?", LABEL))
        attrs_a_raw: Mapping[str, str] = getattr(row, "attrs_a", None) or {}
        attrs_b_raw: Mapping[str, str] = getattr(row, "attrs_b", None) or {}
        changed_fields: Sequence[Tuple[str, str, str]] = getattr(row, "changed_fields", None) or ()

        norm_a: Dict[str, str] = dict(attrs_a_raw)
        norm_b: Dict[str, str] = dict(attrs_b_raw)
        if not norm_a and changed_fields:
            for cf in changed_fields:
                if len(cf) >= 3:
                    norm_a[str(cf[0])] = str(cf[1])
        if not norm_b and changed_fields:
            for cf in changed_fields:
                if len(cf) >= 3:
                    norm_b[str(cf[0])] = str(cf[2])

        attrs: Dict[str, str] = norm_a if side == "a" else norm_b
        other: Dict[str, str] = norm_b if side == "a" else norm_a

        # Line 0: inline absence badge keeps every subsequent field line aligned 1:1 (E3 F-4)
        out.append(badge + " ", style=bstyle)
        out.append_text(safe_text(str(row.name), style=f"bold {VALUE}"))
        if not attrs:
            if side == "a":
                out.append("  (absent in A)", style=f"bold {GREEN}")
            else:
                out.append("  (removed in B)", style=f"bold {RED}")
        out.append("\n")

        changed_keys: Set[str] = {str(cf[0]) for cf in changed_fields if len(cf) >= 1}
        if norm_a and norm_b:
            for key in set(norm_a) | set(norm_b):
                if norm_a.get(key, "") != norm_b.get(key, ""):
                    changed_keys.add(key)

        known_keys = {key for _lbl, key in _MIRROR_ATTR_ORDER}
        display_fields: List[Tuple[str, str]] = []
        for label, key in _MIRROR_ATTR_ORDER:
            if (
                key in _MIRROR_CORE_KEYS
                or key in changed_keys
                or bool(norm_a.get(key))
                or bool(norm_b.get(key))
            ):
                display_fields.append((label, key))
        for extra_key in sorted((set(norm_a) | set(norm_b)) - known_keys):
            display_fields.append((safe_text(extra_key).plain[:8], extra_key))

        for label, key in display_fields:
            is_changed = key in changed_keys
            raw_val = attrs.get(key, "")
            if key == "address" and not raw_val and attrs:
                raw_val = _fmt_addr(row.addr_a if side == "a" else row.addr_b)
            val_text = str(raw_val) if raw_val else "-"

            if is_changed:
                if key in _BREAKING_ATTR_KEYS:
                    val_style = f"bold {RED}"
                    marker_style = f"bold {RED}"
                elif key == "address":
                    val_style = f"bold {PURPLE}"
                    marker_style = f"bold {PURPLE}"
                else:
                    val_style = f"bold {YELLOW}"
                    marker_style = f"bold {YELLOW}"
                out.append("*", style=marker_style)
            else:
                if not attrs:
                    val_style = DGRAY
                elif not other and side == "b":
                    val_style = GREEN
                elif not other and side == "a":
                    val_style = RED
                else:
                    val_style = VALUE
                out.append(" ", style=LABEL)

            out.append(f"{label:<8} ", style=LABEL)
            out.append_text(safe_text(val_text, style=val_style))
            if key == "address" and side == "b" and row.addr_offset not in (None, 0):
                out.append(f" ({_fmt_offset(row.addr_offset)})", style=f"bold {PURPLE}")
            out.append("\n")

        if row.note:
            out.append(" Note     ", style=LABEL)
            out.append_text(
                safe_text(
                    str(row.note),
                    style=YELLOW if row.risk_tier != "unchanged" else LABEL,
                )
            )
            out.append("\n")

        block_diffs: Sequence[Any] = (
            getattr(self._result, "block_diffs", ()) or ()
            if self._result is not None
            else ()
        )
        if block_diffs:
            refs = {
                norm_a.get("conversion", ""),
                norm_a.get("record_layout_name", ""),
                norm_b.get("conversion", ""),
                norm_b.get("record_layout_name", ""),
            } - {""}
            matched_blocks = [b for b in block_diffs if b.name in refs]
            shown_blocks = matched_blocks[:3] if matched_blocks else list(block_diffs[:3])
            if shown_blocks:
                heading = "Ref Block Δ" if matched_blocks else f"Blocks Δ ({len(block_diffs)})"
                out.append(f"\n {heading}\n", style=f"bold {HILITE}")
                for blk in shown_blocks:
                    b_col = (
                        GREEN
                        if blk.status == "added"
                        else (RED if blk.status == "removed" else YELLOW)
                    )
                    sym = "+" if blk.status == "added" else ("-" if blk.status == "removed" else "~")
                    out.append(f" {sym} ", style=f"bold {b_col}")
                    out.append_text(safe_text(f"[{blk.block_type}] {blk.name}", style=VALUE))
                    blk_sum = blk.summary_a if side == "a" else blk.summary_b
                    out.append(": ", style=LABEL)
                    out.append_text(safe_text(_clip(blk_sum or "-", 48), style=LABEL))
                    out.append("\n")
        return out

    def _render_mirror(self, row: Optional[Any]) -> None:
        """
        Summary:
            Synchronize both Baseline A (``#a2l_cmp_mirror_a``) and Candidate B
            (``#a2l_cmp_mirror_b``) mirror panes to ``row``.

        Args:
            row (Optional[Any]): Selected ``A2lCompareRow``, or ``None`` when
                no row matches the active filter/search query.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Updates ``#a2l_cmp_mirror_a`` and ``#a2l_cmp_mirror_b`` in tandem
              using C-17-safe ``rich.text.Text`` instances.

        Dependencies:
            Uses:
                - :meth:`_build_mirror_side`
            Used by:
                - :meth:`_populate_table`
                - :meth:`on_data_table_row_highlighted`

        Example:
            >>> # panel._render_mirror(row)
        """
        mirror_a = self.query_one("#a2l_cmp_mirror_a", Static)
        mirror_b = self.query_one("#a2l_cmp_mirror_b", Static)
        if row is None:
            empty = Text("No symbols match the active filter.", style=LABEL)
            mirror_a.update(empty)
            mirror_b.update(empty)
            return
        mirror_a.update(self._build_mirror_side(row, side="a"))
        mirror_b.update(self._build_mirror_side(row, side="b"))

    def _format_selected_row_for_copy(self) -> Optional[str]:
        """Format the highlighted ``A2lCompareRow`` as a tab-separated line."""
        if not (0 <= self._selected_index < len(self._visible_rows)):
            return None
        row = self._visible_rows[self._selected_index]
        changed_summary = (
            ",".join(str(cf[0]) for cf in (getattr(row, "changed_fields", None) or ()))
            or "-"
        )
        return "\t".join(
            [
                str(row.risk_tier),
                str(row.kind),
                str(row.name),
                _fmt_addr(row.addr_a),
                _fmt_addr(row.addr_b),
                _fmt_offset(row.addr_offset),
                changed_summary,
                str(row.note or ""),
            ]
        )

    def action_copy_highlighted_row(self) -> None:
        """
        Summary:
            Post :class:`CopyRequested` with tab-separated data for the
            currently highlighted A2L diff row.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Formats the selected row via :meth:`_format_selected_row_for_copy`
              and posts :class:`CopyRequested` to ``ChecksDiffMixin``.

        Dependencies:
            Uses:
                - :meth:`_format_selected_row_for_copy`
                - :class:`CopyRequested`
            Used by:
                - ``ctrl+c`` keybinding
                - ``#a2l_cmp_copy_button`` press

        Example:
            >>> # panel.action_copy_highlighted_row()
        """
        payload = self._format_selected_row_for_copy()
        if payload is None:
            self.set_status("No row highlighted to copy.", "sev-warning")
            return
        self.post_message(self.CopyRequested(payload))

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Synchronize the dual A/B mirror panes when the picker cursor moves."""
        if (event.data_table.id or "") != "a2l_cmp_table":
            return
        idx = event.cursor_row
        if not (0 <= idx < len(self._visible_rows)):
            return
        self._selected_index = idx
        self._render_mirror(self._visible_rows[idx])

    def on_input_changed(self, event: OsClipboardInput.Changed) -> None:
        """Live-filter the symbol picker and dual mirrors as ``#a2l_cmp_search`` changes."""
        if (event.input.id or "") != "a2l_cmp_search":
            return
        event.stop()
        self._search_query = event.value
        if self._result is not None:
            self._populate_table()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Dispatch Compare, Report, Copy-row, and risk-tier filter-chip presses."""
        bid = event.button.id or ""
        if bid == "a2l_cmp_run_button":
            event.stop()
            path_a = self.query_one("#a2l_cmp_path_a", OsClipboardInput).value
            path_b = self.query_one("#a2l_cmp_path_b", OsClipboardInput).value
            self.post_message(self.CompareRequested(path_a, path_b))
            return
        if bid == "a2l_cmp_report_button":
            event.stop()
            dest = self.query_one("#a2l_cmp_report_dest", OsClipboardInput).value
            self.post_message(self.ReportRequested(dest))
            return
        if bid == "a2l_cmp_copy_button":
            event.stop()
            self.action_copy_highlighted_row()
            return
        if bid.startswith("a2l_cmp_f_"):
            event.stop()
            self._filter_key = bid.removeprefix("a2l_cmp_f_")
            for key, _label in _A2L_FILTER_CHIPS:
                btn = self.query_one(f"#a2l_cmp_f_{key}", Button)
                btn.set_class(key == self._filter_key, "-selected")
            if self._result is not None:
                self._populate_table()
