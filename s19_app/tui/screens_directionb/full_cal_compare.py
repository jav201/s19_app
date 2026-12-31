"""Option C2 Full Calibration Set Compare TUI Workbench (presentational, C-7 pure).

Renders Set A (``S19/HEX + A2L [+ MAC]``) vs Set B (``S19/HEX + A2L [+ MAC]``)
comparison results in the operator-approved Option C2 layout:

  1. Compact 2-row Set A / Set B input bar (``OsClipboardInput``) + Swap / Compare / Report / Copy.
  2. Executive proportional Binary Diff Coverage Attribution Ribbon (``▓▓▓▒▒▒░░░``).
  3. Category filter chip bar (``All``, ``Val Δ``, ``Reloc``, ``Def Δ``, ``Add/Rem``, ``MAC``, ``Raw``)
     + live ``ListFilterInput`` search.
  4. Full-width 7-column Multi-Base Calibration Delta Matrix (``DataTable``).
  5. Bottom 2-card deck:
     - Left card: dynamic Active Inspector (2D Map cell deltas, 1D Curve delta overlay,
       VAL_BLK deltas, 4-Base scalar Physical/Dec/Hex/UTF-8, MAC drift, or raw span hex).
     - Right card: 3-Layer Audit summary + Bidirectional ``Port A->B`` / ``Port B->A``
       Delta Patch JSON export (+ optional Funnel variable) + 1-click ``Open Patch →`` handoff.

Purity (C-7): zero imports from ``s19_app.tui.services``, ``core``, ``hexfile``,
``a2l``, or ``mac``; zero raw ``#RRGGBB`` hex literals; ``markup=False`` +
``safe_text(...).plain`` everywhere (C-17); 1-cell safe glyphs (TUI-GLYPH-01).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, List, Optional, Tuple

from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.widgets import Button, DataTable, Input, Static

from ...utils import safe_text
from ..a2l_parameter_picker import ListFilterInput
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
from ..os_clipboard_input import OsClipboardInput
from .a2l_compare import EcuBankCluster, build_ecu_bank_minimap
from .shared import TabChip

#: Category filter chip definitions: (filter_key, widget_id, base_label).
_FCC_FILTERS: Tuple[Tuple[str, str, str], ...] = (
    ("all", "fcc_f_all", "All"),
    ("val", "fcc_f_val", "◆ Val Δ"),
    ("reloc", "fcc_f_reloc", "⇄ Reloc"),
    ("def", "fcc_f_def", "▲ Def Δ"),
    ("addrem", "fcc_f_addrem", "± Add/Rem"),
    ("mac", "fcc_f_mac", "◉ MAC"),
    ("raw", "fcc_f_raw", "? Raw"),
)

#: Status badge tokens (strictly 1-cell glyphs, TUI-GLYPH-01).
_ROW_BADGE = {
    "val_changed": ("◆ VAL Δ", CYAN),
    "def_changed": ("▲ DEF Δ", YELLOW),
    "mac_drift": ("◉ DRIFT", PURPLE),
    "added": ("+ ADD", GREEN),
    "removed": ("✗ REM", RED),
    "relocated_only": ("⇄ RELOC", DGRAY),
    "unchanged": ("· SAME", DGRAY),
    "mac_only": ("◉ MAC", PURPLE),
    "unattributed": ("? RAW", YELLOW),
}


def _clean(value: object) -> str:
    return safe_text(str(value if value is not None else "")).plain


def _clip(value: object, max_len: int) -> str:
    txt = _clean(value)
    return txt if len(txt) <= max_len else txt[: max_len - 1] + "…"


def _fmt_addr(addr: Optional[int]) -> str:
    return f"0x{addr:08X}" if isinstance(addr, int) else "-"


def _fmt_off(offset: Optional[int]) -> str:
    if offset is None:
        return "-"
    if offset == 0:
        return "0"
    return f"{'+' if offset > 0 else '-'}0x{abs(offset):X}"


def _fmt_bytes(raw: Tuple[int, ...]) -> str:
    if not raw:
        return "-"
    parts = ["--" if b < 0 else f"{b & 0xFF:02X}" for b in raw[:12]]
    suffix = f" …({len(raw)}B)" if len(raw) > 12 else ""
    return " ".join(parts) + suffix


@dataclass(frozen=True)
class _MatrixItem:
    """Unified presentational row covering A2L symbols, MAC-only tags, and raw spans."""

    entry_kind: str  # "cal" | "mac_only" | "raw"
    filter_bucket: str  # "val" | "reloc" | "def" | "addrem" | "mac" | "raw" | "unchanged"
    status_key: str
    symbol: str
    kind_label: str
    phys_col: str
    hex_col: str
    addr_col: str
    mac_col: str
    search_blob: str
    payload: Any


class FullCalComparePanel(Container):
    """Option C2 Full Calibration Set Compare workbench for Compare Hub mode ``full_cal``."""

    BINDINGS = [
        Binding("left_square_bracket", "prev_bank", "Prev bank", show=False),
        Binding("right_square_bracket", "next_bank", "Next bank", show=False),
        Binding("ctrl+c", "copy_highlighted_row", "Copy row", show=False),
    ]

    class CompareRequested(Message):
        """Posted when the operator submits Set A and Set B paths for comparison."""

        def __init__(
            self,
            img_a: str,
            a2l_a: str,
            mac_a: str,
            img_b: str,
            a2l_b: str,
            mac_b: str,
        ) -> None:
            super().__init__()
            self.img_a = img_a
            self.a2l_a = a2l_a
            self.mac_a = mac_a
            self.img_b = img_b
            self.a2l_b = a2l_b
            self.mac_b = mac_b

    class ExportPatchRequested(Message):
        """Posted when the operator requests target-A2L-validated delta Patch JSON export."""

        def __init__(
            self,
            direction: str,
            selected_symbols: Tuple[str, ...],
            funnel_var: str,
            file_name: str,
        ) -> None:
            super().__init__()
            self.direction = direction
            self.selected_symbols = selected_symbols
            self.funnel_var = funnel_var
            self.file_name = file_name

    class OpenPatchRequested(Message):
        """Posted when the operator presses the post-export ``Open Patch →`` handoff chip."""

        def __init__(self, written_path: str) -> None:
            super().__init__()
            self.written_path = written_path

    class ReportRequested(Message):
        """Posted when the operator requests Option H2 HTML + Markdown comparison reports."""

        def __init__(self, dest_input: Optional[str] = None) -> None:
            super().__init__()
            self.dest_input = dest_input

    class CopyRequested(Message):
        """Posted when the operator copies the active row summary."""

        def __init__(self, text: str) -> None:
            super().__init__()
            self.text = text

    def __init__(self) -> None:
        super().__init__(id="full_cal_compare_panel", classes="hidden")
        self._result: Any = None
        self._all_items: List[_MatrixItem] = []
        self._visible_items: List[_MatrixItem] = []
        self._active_filter: str = "all"
        self._search_query: str = ""
        self._port_direction: str = "a_to_b"
        self._selected_index: int = -1
        self._last_exported_path: str = ""
        self._last_prefilled: dict[str, Optional[str]] = {
            "#fcc_img_a": None,
            "#fcc_a2l_a": None,
            "#fcc_mac_a": None,
        }
        self._compare_seq: int = 0
        self._panel_width: int = 0
        self._active_bank: int = 0
        self._banks: Tuple[EcuBankCluster, ...] = ()

    def compose(self) -> ComposeResult:
        with Horizontal(id="fcc_row_a", classes="fcc-input-row"):
            yield Static("SET A", classes="fcc-set-lbl -a", markup=False)
            yield OsClipboardInput(
                placeholder="S19/HEX A path",
                id="fcc_img_a",
                classes="fcc-path-input",
            )
            yield OsClipboardInput(
                placeholder="A2L A path",
                id="fcc_a2l_a",
                classes="fcc-path-input",
            )
            yield OsClipboardInput(
                placeholder="MAC A (optional)",
                id="fcc_mac_a",
                classes="fcc-mac-input",
            )
            yield Button("⇄ Swap", id="fcc_swap_btn", classes="fcc-btn", compact=True)
            yield Button("Compare ⏎", id="fcc_run_btn", classes="fcc-btn -primary", compact=True)

        with Horizontal(id="fcc_row_b", classes="fcc-input-row"):
            yield Static("SET B", classes="fcc-set-lbl -b", markup=False)
            yield OsClipboardInput(
                placeholder="S19/HEX B path",
                id="fcc_img_b",
                classes="fcc-path-input",
            )
            yield OsClipboardInput(
                placeholder="A2L B path",
                id="fcc_a2l_b",
                classes="fcc-path-input",
            )
            yield OsClipboardInput(
                placeholder="MAC B (optional)",
                id="fcc_mac_b",
                classes="fcc-mac-input",
            )
            yield Button("H2 Report", id="fcc_report_btn", classes="fcc-btn", compact=True)
            yield Button("Copy", id="fcc_copy_btn", classes="fcc-btn", compact=True)

        yield Static(
            Text("BINARY DIFF COVERAGE  Select Set A & Set B (S19/HEX + A2L [+ MAC]) and press Compare ⏎", style=DGRAY),
            id="fcc_coverage_bar",
            markup=False,
        )
        minimap = Static("", id="fcc_bank_minimap", classes="fcc-minimap", markup=False)
        minimap.display = False
        yield minimap

        with Horizontal(id="fcc_filter_bar", classes="fcc-filter-row"):
            for fkey, fid, flbl in _FCC_FILTERS:
                cls = "fcc-chip chip-selected" if fkey == "all" else "fcc-chip"
                yield TabChip(flbl, id=fid, classes=cls, compact=True)
            yield ListFilterInput(
                placeholder="filter symbol / address / hex",
                id="fcc_search",
                classes="fcc-search",
            )

        mat = Vertical(id="fcc_matrix_box", classes="fcc-matrix-box")
        mat.border_title = Text("FULL-WIDTH MULTI-BASE CALIBRATION DELTA MATRIX", style=f"bold {HILITE}")
        mat.border_subtitle = Text("Relocation-aware · Physical, Hex, Address Shift & MAC", style=DGRAY)
        with mat:
            tbl = DataTable(id="fcc_table", cursor_type="row")
            tbl.show_horizontal_scrollbar = False
            yield tbl

        with Horizontal(id="fcc_deck", classes="fcc-deck"):
            left = Vertical(id="fcc_inspector_card", classes="fcc-deck-left")
            left.border_title = Text("ACTIVE INSPECTOR", style=f"bold {HILITE}")
            left.border_subtitle = Text("Select a row to inspect 2D Map / 1D Curve / 4-Base values", style=DGRAY)
            with left:
                with VerticalScroll(id="fcc_inspector_scroll", classes="fcc-deck-scroll"):
                    yield Static(
                        Text("Run a comparison to inspect scalar 4-base values, 2D Maps, 1D Curves, MAC drifts, and raw bytes.", style=DGRAY),
                        id="fcc_inspector_body",
                        markup=False,
                    )

            right = Vertical(id="fcc_port_card", classes="fcc-deck-right")
            right.border_title = Text("3-LAYER AUDIT & PATCH PORT", style=f"bold {HILITE}")
            right.border_subtitle = Text("Target A2L rule + cross-symbol overlap guard", style=DGRAY)
            with right:
                with VerticalScroll(id="fcc_audit_scroll", classes="fcc-deck-scroll"):
                    yield Static(
                        Text("Load Set A & Set B to compute 3-layer audit and bidirectional patch export.", style=DGRAY),
                        id="fcc_audit_body",
                        markup=False,
                    )
                with Horizontal(classes="fcc-port-row"):
                    yield TabChip("Port A->B", id="fcc_dir_a2b", classes="fcc-chip chip-selected", compact=True)
                    yield TabChip("Port B->A", id="fcc_dir_b2a", classes="fcc-chip", compact=True)
                    yield OsClipboardInput(
                        placeholder="Funnel var (opt)",
                        id="fcc_funnel_input",
                        classes="fcc-funnel",
                    )
                with Horizontal(classes="fcc-port-row"):
                    yield Button(
                        "Export Δ JSON",
                        id="fcc_export_json_btn",
                        classes="fcc-btn -primary",
                        compact=True,
                    )
                    open_btn = Button(
                        "Open Patch →",
                        id="fcc_open_patch_btn",
                        classes="fcc-btn -ok",
                        compact=True,
                    )
                    open_btn.display = False
                    yield open_btn
                    report_dest = OsClipboardInput(
                        placeholder="Report folder (no project)",
                        id="fcc_report_dest",
                        classes="fcc-dest-input",
                    )
                    report_dest.tooltip = (
                        "Destination folder for Full Cal H2 report when no project is open"
                    )
                    yield report_dest

        yield Static("", id="fcc_status", markup=False)

    def on_mount(self) -> None:
        tbl = self.query_one("#fcc_table", DataTable)
        tbl.add_columns(
            "STAT",
            "SYMBOL",
            "TYPE",
            "PHYS A -> B",
            "HEX A -> B",
            "ADDR A -> B (Δ)",
            "MAC",
        )
        if self.size.width > 0:
            self._panel_width = self.size.width
            self.set_class(self._panel_width < 110, "-narrow")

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

    def on_resize(self, event: events.Resize) -> None:
        """Adapt narrow regime, coverage ribbon, and bank minimap budget on resize."""
        self._panel_width = event.size.width
        self.set_class(self._panel_width < 110, "-narrow")
        if self._result is not None:
            self._render_coverage_ribbon(self._result)
            self._render_bank_minimap(self._result)

    def has_comparison(self) -> bool:
        return self._result is not None and not getattr(self._result, "refused", True)

    def prefill_set_a(
        self,
        img_path: Optional[str] = None,
        a2l_path: Optional[str] = None,
        mac_path: Optional[str] = None,
    ) -> None:
        """Synchronize auto-prefilled Set A inputs with active session artifacts.

        Blank inputs and inputs still holding the previous auto-prefilled path
        update when a new file loads and clear when an artifact is unloaded;
        any custom path typed by the operator is preserved intact.
        """
        pairs = (
            ("#fcc_img_a", img_path),
            ("#fcc_a2l_a", a2l_path),
            ("#fcc_mac_a", mac_path),
        )
        for sel, val in pairs:
            try:
                inp = self.query_one(sel, OsClipboardInput)
            except Exception:
                continue
            cleaned = _clean(val) if val else ""
            cur = inp.value.strip()
            prev_auto = self._last_prefilled.get(sel)
            if cleaned:
                if not cur or (prev_auto is not None and cur == prev_auto):
                    inp.value = cleaned
                    self._last_prefilled[sel] = cleaned

                    def _scroll_tail(w: OsClipboardInput = inp) -> None:
                        if not w.is_mounted:
                            return
                        w.cursor_position = len(w.value)
                        w.scroll_to(x=w.max_scroll_x, animate=False)

                    inp.call_after_refresh(_scroll_tail)
            elif prev_auto is not None and cur == prev_auto:
                inp.value = ""
                self._last_prefilled[sel] = None

    def set_status(self, message: str, severity_class: str = "sev-info") -> None:
        st = self.query_one("#fcc_status", Static)
        color = {
            "sev-ok": GREEN,
            "sev-warning": YELLOW,
            "sev-error": RED,
        }.get(severity_class, CYAN)
        st.update(Text(_clean(message), style=color))

    def set_exported_patch(self, written_path: str, funnel_snippet: str = "") -> None:
        """Record the latest exported Patch JSON path and reveal the 1-click Patch Editor handoff."""
        self._last_exported_path = _clean(written_path)
        btn = self.query_one("#fcc_open_patch_btn", Button)
        btn.display = bool(self._last_exported_path)
        extra = f" · Funnel: {_clean(funnel_snippet)}" if funnel_snippet else ""
        self.set_status(
            f"Patch JSON exported: {self._last_exported_path}{extra}",
            "sev-ok",
        )

    def _build_items(self, result: Any) -> List[_MatrixItem]:
        items: List[_MatrixItem] = []
        for row in getattr(result, "rows", ()):
            status = str(getattr(row, "status", "unchanged"))
            if status == "val_changed":
                bucket = "val"
            elif status == "relocated_only":
                bucket = "reloc"
            elif status == "def_changed":
                bucket = "def"
            elif status in ("added", "removed"):
                bucket = "addrem"
            elif status == "mac_drift":
                bucket = "mac"
            else:
                bucket = "unchanged"

            kind = _clean(getattr(row, "kind", "VALUE"))
            if kind == "ASCII":
                phys_col = f"{_clip(row.utf_a or '-', 14)} -> {_clip(row.utf_b or '-', 14)}"
            elif status == "added":
                phys_col = f"(new) {_clip(row.phys_b or '-', 22)}"
            elif status == "removed":
                phys_col = f"(removed) {_clip(row.phys_a or '-', 18)}"
            else:
                phys_col = f"{_clip(row.phys_a or '-', 14)} -> {_clip(row.phys_b or '-', 14)}"

            hex_col = f"{_clip(row.hex_a or '-', 8)} -> {_clip(row.hex_b or '-', 8)}"
            off_s = _fmt_off(row.addr_offset)
            addr_ref = _fmt_addr(row.addr_b if row.addr_b is not None else row.addr_a)
            addr_col = f"{addr_ref} ({off_s})"

            mac_st = str(getattr(row, "mac_status", "none"))
            if mac_st == "drift":
                mac_col = f"✗ DRIFT {_fmt_off(row.mac_drift_bytes)}"
            elif mac_st == "synced":
                mac_col = "✓ synced"
            elif mac_st in ("a_only", "b_only"):
                mac_col = mac_st
            else:
                mac_col = "-"

            blob = " ".join(
                [
                    _clean(row.symbol),
                    kind,
                    status,
                    _clean(row.phys_a),
                    _clean(row.phys_b),
                    _clean(row.hex_a),
                    _clean(row.hex_b),
                    _clean(row.utf_a),
                    _clean(row.utf_b),
                    addr_col,
                    mac_col,
                    _clean(row.note),
                ]
            ).lower()
            items.append(
                _MatrixItem(
                    entry_kind="cal",
                    filter_bucket=bucket,
                    status_key=status,
                    symbol=_clean(row.symbol),
                    kind_label=kind,
                    phys_col=phys_col,
                    hex_col=hex_col,
                    addr_col=addr_col,
                    mac_col=mac_col,
                    search_blob=blob,
                    payload=row,
                )
            )

        for mr in getattr(result, "mac_only_rows", ()):
            name = _clean(getattr(mr, "name", ""))
            st = _clean(getattr(mr, "status", ""))
            addr_col = f"{_fmt_addr(mr.addr_a)} -> {_fmt_addr(mr.addr_b)} ({_fmt_off(mr.offset)})"
            items.append(
                _MatrixItem(
                    entry_kind="mac_only",
                    filter_bucket="mac",
                    status_key="mac_only",
                    symbol=name,
                    kind_label="MAC_ONLY",
                    phys_col=f"MAC {st}",
                    hex_col="-",
                    addr_col=addr_col,
                    mac_col=f"◉ {st}",
                    search_blob=f"{name} mac_only {st} {addr_col}".lower(),
                    payload=mr,
                )
            )

        for sp in getattr(result, "unattributed_spans", ()):
            sym = f"{_fmt_addr(sp.start)} ({sp.length} B)"
            hex_col = f"{_fmt_bytes(sp.bytes_a)} -> {_fmt_bytes(sp.bytes_b)}"
            addr_col = f"{_fmt_addr(sp.start)}..{_fmt_addr(sp.end)}"
            items.append(
                _MatrixItem(
                    entry_kind="raw",
                    filter_bucket="raw",
                    status_key="unattributed",
                    symbol=sym,
                    kind_label="RAW_S19",
                    phys_col=f"{sp.length} unattributed B",
                    hex_col=_clip(hex_col, 25),
                    addr_col=addr_col,
                    mac_col="-",
                    search_blob=f"{sym} raw unattributed {hex_col} {addr_col}".lower(),
                    payload=sp,
                )
            )
        return items

    def render_comparison(self, result: Any) -> None:
        """Render a completed :class:`FullCalCompareResult` across all Option C2 regions."""
        self._result = result
        self._active_bank = 0
        self._last_exported_path = ""
        try:
            self.query_one("#fcc_open_patch_btn", Button).display = False
        except Exception:
            pass
        self._all_items = self._build_items(result)
        self._render_coverage_ribbon(result)
        self._render_bank_minimap(result)
        self._update_filter_chip_labels()
        self._render_audit_card(result)
        self._populate_table()
        sa = _clean(result.set_a.label)
        sb = _clean(result.set_b.label)
        self.set_status(
            f"Compared {sa} vs {sb}: {len(result.rows)} symbol(s), "
            f"{len(result.mac_drifts)} MAC drift(s), {len(result.unattributed_spans)} raw span(s).",
            "sev-ok",
        )

    def _render_coverage_ribbon(self, result: Any) -> None:
        cov = result.coverage
        cov_widget = self.query_one("#fcc_coverage_bar", Static)
        avail = cov_widget.content_region.width or self._panel_width or self.size.width
        if avail <= 0:
            avail = 120
        if avail < 110:
            bar_len = 8
        elif avail < 135:
            bar_len = 14
        else:
            bar_len = 27
        total = int(cov.total_changed_bytes)
        if total > 0:
            raw_vals = [
                max(0, int(cov.a2l_changed_bytes)),
                max(0, int(cov.mac_only_changed_bytes)),
                max(0, int(cov.unattributed_changed_bytes)),
            ]
            widths = [int(round(bar_len * v / total)) for v in raw_vals]
            # Floor every positive bucket to >= 1 cell while preserving sum == bar_len
            for idx, v in enumerate(raw_vals):
                if v > 0 and widths[idx] == 0:
                    widths[idx] = 1
            while sum(widths) > bar_len:
                donor = max(range(3), key=lambda i: widths[i])
                if widths[donor] <= 1:
                    break
                widths[donor] -= 1
            while sum(widths) < bar_len:
                target = max(range(3), key=lambda i: raw_vals[i])
                widths[target] += 1
            w_a2l, w_mac, w_raw = widths
        else:
            w_a2l = w_mac = w_raw = 0

        def _build_ribbon(mode: str) -> Text:
            t = Text()
            if mode == "wide":
                t.append("BINARY DIFF COVERAGE  ", style=f"bold {HILITE}")
            elif mode == "med":
                t.append("COVERAGE  ", style=f"bold {HILITE}")
            else:
                t.append("COV ", style=f"bold {HILITE}")
            if total > 0:
                t.append("▓" * w_a2l, style=CYAN)
                t.append("▒" * w_mac, style=PURPLE)
                t.append("░" * w_raw, style=YELLOW)
            else:
                t.append("·" * bar_len, style=DGRAY)
            if mode == "wide":
                t.append("  A2L Cal ", style=DGRAY)
                t.append(f"{cov.a2l_pct:.1f}% ({cov.a2l_changed_bytes}B)", style=f"bold {CYAN}")
                t.append(" · MAC ", style=DGRAY)
                t.append(f"{cov.mac_pct:.1f}% ({cov.mac_only_changed_bytes}B)", style=f"bold {PURPLE}")
                t.append(" · Raw ", style=DGRAY)
                t.append(f"{cov.unattributed_pct:.1f}% ({cov.unattributed_changed_bytes}B)", style=f"bold {YELLOW}")
                if total > 0:
                    t.append(f"  │  100% of {total}B accounted", style=GREEN)
                else:
                    t.append("  │  0 changed bytes", style=GREEN)
            elif mode == "med":
                t.append(" A2L ", style=DGRAY)
                t.append(f"{cov.a2l_pct:.1f}%({cov.a2l_changed_bytes}B)", style=f"bold {CYAN}")
                t.append(" MAC ", style=DGRAY)
                t.append(f"{cov.mac_pct:.1f}%({cov.mac_only_changed_bytes}B)", style=f"bold {PURPLE}")
                t.append(" Raw ", style=DGRAY)
                t.append(f"{cov.unattributed_pct:.1f}%({cov.unattributed_changed_bytes}B)", style=f"bold {YELLOW}")
                t.append(f" │ 100% {total}B" if total > 0 else " │ 0B", style=GREEN)
            elif mode == "compact":
                t.append(" A2L ", style=DGRAY)
                t.append(f"{cov.a2l_pct:.0f}%({cov.a2l_changed_bytes}B)", style=f"bold {CYAN}")
                t.append(" MAC ", style=DGRAY)
                t.append(f"{cov.mac_pct:.0f}%", style=f"bold {PURPLE}")
                t.append(" Raw ", style=DGRAY)
                t.append(f"{cov.unattributed_pct:.0f}%({cov.unattributed_changed_bytes}B)", style=f"bold {YELLOW}")
                t.append(f" │ 100% {total}B" if total > 0 else " │ 0B", style=GREEN)
            else:
                t.append(" A2L ", style=DGRAY)
                t.append(f"{cov.a2l_pct:.0f}%", style=f"bold {CYAN}")
                t.append(" MAC ", style=DGRAY)
                t.append(f"{cov.mac_pct:.0f}%", style=f"bold {PURPLE}")
                t.append(" Raw ", style=DGRAY)
                t.append(f"{cov.unattributed_pct:.0f}%", style=f"bold {YELLOW}")
                t.append(" 100%" if total > 0 else " 0B", style=GREEN)
            return t

        order = (
            ("wide", "med", "compact", "tight")
            if avail >= 135
            else (("med", "compact", "tight") if avail >= 110 else ("compact", "tight"))
        )
        chosen = _build_ribbon(order[-1])
        for candidate_mode in order:
            cand = _build_ribbon(candidate_mode)
            if cell_len(cand.plain) <= avail:
                chosen = cand
                break
        cov_widget.update(chosen)

    def _render_bank_minimap(self, result: Any) -> None:
        """Render Upgrade U3 1-line bank-clustered ECU minimap (R-TB3.8, E3 F-3/F-5)."""
        entries: List[Tuple[Optional[int], Optional[int], str]] = []
        for row in getattr(result, "rows", ()):
            entries.append((row.addr_a, row.addr_b, str(getattr(row, "status", "unchanged"))))
        for mrow in getattr(result, "mac_only_rows", ()):
            entries.append((mrow.addr_a, mrow.addr_b, "mac_only"))
        for drift in getattr(result, "mac_drifts", ()):
            entries.append((drift.mac_addr_a, drift.mac_addr_b, "mac_drift"))
        for span in getattr(result, "unattributed_spans", ()):
            entries.append((span.start, span.end, "unattributed"))

        mm = self.query_one("#fcc_bank_minimap", Static)
        cov_cw = self.query_one("#fcc_coverage_bar", Static).content_region.width
        avail_w = mm.content_region.width or cov_cw or max(20, (self._panel_width or self.size.width or 120) - 4)
        line, banks = build_ecu_bank_minimap(
            entries,
            width=avail_w,
            active_bank=self._active_bank,
            compact=True,
        )
        self._banks = banks
        if banks:
            self._active_bank = self._active_bank % len(banks)
            mm.update(line)
            mm.display = True
        else:
            mm.display = False

    def _jump_to_active_bank(self) -> None:
        """Repaint minimap and jump #fcc_table cursor to first visible row inside active bank."""
        if self._result is None or not self._banks:
            return
        self._render_bank_minimap(self._result)
        bank = self._banks[self._active_bank]
        for idx, it in enumerate(self._visible_items):
            p = it.payload
            candidates = (
                getattr(p, "addr_a", None),
                getattr(p, "addr_b", None),
                getattr(p, "mac_addr_a", None),
                getattr(p, "mac_addr_b", None),
                getattr(p, "start", None),
            )
            if any(
                isinstance(a, int) and not isinstance(a, bool) and bank.lo <= a <= bank.hi
                for a in candidates
            ):
                self._selected_index = idx
                tbl = self.query_one("#fcc_table", DataTable)
                tbl.move_cursor(row=idx, animate=False)
                self._render_inspector(it)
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

    def action_copy_highlighted_row(self) -> None:
        """Copy the highlighted calibration delta matrix row as TSV (`ctrl+c` / Copy button)."""
        if 0 <= self._selected_index < len(self._visible_items):
            it = self._visible_items[self._selected_index]
            payload = "\t".join([it.status_key, it.symbol, it.kind_label, it.phys_col, it.hex_col, it.addr_col, it.mac_col])
            self.post_message(self.CopyRequested(payload))
            self.set_status(f"Copied row '{it.symbol}' to clipboard.", "sev-ok")
        else:
            self.set_status("No active row to copy.", "sev-warning")

    def _update_filter_chip_labels(self) -> None:
        counts = {
            "all": len(self._all_items),
            "val": sum(1 for it in self._all_items if it.filter_bucket == "val"),
            "reloc": sum(1 for it in self._all_items if it.filter_bucket == "reloc"),
            "def": sum(1 for it in self._all_items if it.filter_bucket == "def"),
            "addrem": sum(1 for it in self._all_items if it.filter_bucket == "addrem"),
            "mac": sum(
                1
                for it in self._all_items
                if it.filter_bucket == "mac"
                or (it.entry_kind == "cal" and getattr(it.payload, "mac_status", "") == "drift")
            ),
            "raw": sum(1 for it in self._all_items if it.filter_bucket == "raw"),
        }
        for fkey, fid, base_lbl in _FCC_FILTERS:
            try:
                chip = self.query_one(f"#{fid}", TabChip)
            except Exception:
                continue
            chip.label = f"{base_lbl} {counts[fkey]}"
            chip.set_class(fkey == self._active_filter, "chip-selected")
            chip.refresh(layout=True)

    def _matches_filter(self, item: _MatrixItem) -> bool:
        if self._active_filter != "all":
            if self._active_filter == "mac":
                is_drift = item.entry_kind == "cal" and getattr(item.payload, "mac_status", "") == "drift"
                if item.filter_bucket != "mac" and not is_drift:
                    return False
            elif item.filter_bucket != self._active_filter:
                return False
        q = self._search_query.strip().lower()
        if q and q not in item.search_blob:
            return False
        return True

    def _populate_table(self) -> None:
        tbl = self.query_one("#fcc_table", DataTable)
        tbl.clear()
        self._visible_items = [it for it in self._all_items if self._matches_filter(it)]
        for it in self._visible_items:
            badge_txt, badge_col = _ROW_BADGE.get(it.status_key, (it.status_key.upper(), VALUE))
            sym_style = DGRAY if it.status_key in ("relocated_only", "unchanged") else VALUE
            val_style = badge_col if it.status_key in ("val_changed", "def_changed", "added", "removed", "mac_drift", "unattributed") else DGRAY
            mac_style = RED if "DRIFT" in it.mac_col else (GREEN if "✓" in it.mac_col else PURPLE if "◉" in it.mac_col else DGRAY)
            tbl.add_row(
                Text(badge_txt, style=f"bold {badge_col}"),
                Text(_clip(it.symbol, 18), style=sym_style),
                Text(it.kind_label, style=LABEL),
                Text(_clip(it.phys_col, 24), style=val_style),
                Text(_clip(it.hex_col, 20), style=DGRAY),
                Text(_clip(it.addr_col, 21), style=PURPLE if "+0x" in it.addr_col or "-0x" in it.addr_col else DGRAY),
                Text(_clip(it.mac_col, 14), style=mac_style),
            )

        mat = self.query_one("#fcc_matrix_box", Vertical)
        mat.border_title = Text(
            f"FULL-WIDTH MULTI-BASE CALIBRATION DELTA MATRIX ({len(self._visible_items)} / {len(self._all_items)} ITEMS)",
            style=f"bold {HILITE}",
        )
        if self._visible_items:
            self._selected_index = 0
            self._render_inspector(self._visible_items[0])
        else:
            self._selected_index = -1
            self._render_inspector(None)

    def _render_inspector(self, item: Optional[_MatrixItem]) -> None:
        card = self.query_one("#fcc_inspector_card", Vertical)
        body = self.query_one("#fcc_inspector_body", Static)
        if item is None:
            card.border_title = Text("ACTIVE INSPECTOR", style=f"bold {HILITE}")
            card.border_subtitle = Text("No matching rows", style=DGRAY)
            body.update(Text("Adjust filter chips or search query to inspect a symbol or span.", style=DGRAY))
            return

        if item.entry_kind == "raw":
            sp = item.payload
            card.border_title = Text(f"ACTIVE INSPECTOR  |  UNATTRIBUTED RAW SPAN ({sp.length} B)", style=f"bold {HILITE}")
            card.border_subtitle = Text(f"{_fmt_addr(sp.start)} .. {_fmt_addr(sp.end)}", style=DGRAY)
            t = Text()
            t.append("Range     ", style=DGRAY)
            t.append(f"{_fmt_addr(sp.start)} .. {_fmt_addr(sp.end)} ({sp.length} bytes)\n", style=YELLOW)
            t.append("Set A Hex ", style=DGRAY)
            t.append(f"{_fmt_bytes(sp.bytes_a)}\n", style=VALUE)
            t.append("Set B Hex ", style=DGRAY)
            t.append(f"{_fmt_bytes(sp.bytes_b)}\n", style=CYAN)
            t.append("Audit     ", style=DGRAY)
            t.append("Outside all A2L CHARACTERISTIC & MAC spans (check CRC/code/padding).", style=YELLOW)
            body.update(t)
            return

        if item.entry_kind == "mac_only":
            mr = item.payload
            card.border_title = Text(f"ACTIVE INSPECTOR  |  MAC-ONLY TAG {_clean(mr.name)}", style=f"bold {HILITE}")
            card.border_subtitle = Text(f"{_fmt_addr(mr.addr_a)} -> {_fmt_addr(mr.addr_b)} ({_fmt_off(mr.offset)})", style=DGRAY)
            t = Text()
            t.append("Status    ", style=DGRAY)
            t.append(f"{_clean(mr.status)}\n", style=PURPLE)
            t.append("MAC A     ", style=DGRAY)
            t.append(f"{_fmt_addr(mr.addr_a)}  {_clean(mr.raw_a)}\n", style=VALUE)
            t.append("MAC B     ", style=DGRAY)
            t.append(f"{_fmt_addr(mr.addr_b)}  {_clean(mr.raw_b)}\n", style=CYAN)
            t.append("Note      ", style=DGRAY)
            t.append(_clean(mr.note or "Tag not declared in A2L."), style=DGRAY)
            body.update(t)
            return

        row = item.payload
        multi = getattr(row, "multi", None)
        off_s = _fmt_off(row.addr_offset)
        card.border_subtitle = Text(f"Set A {_fmt_addr(row.addr_a)} -> Set B {_fmt_addr(row.addr_b)} ({off_s})", style=DGRAY)

        if multi is not None and row.kind == "MAP" and len(multi.shape) >= 2:
            nx, ny = multi.shape[0], multi.shape[1]
            card.border_title = Text(
                f"ACTIVE INSPECTOR  |  {_clean(row.symbol)} [MAP {nx}x{ny} · {multi.changed_cells} CELLS Δ]",
                style=f"bold {HILITE}",
            )
            t = Text()
            x_hdrs = [f"{v:g}" for v in multi.x_axis_b[:nx]] if len(multi.x_axis_b) >= nx else [f"X{i}" for i in range(nx)]
            y_hdrs = [f"{v:g}" for v in multi.y_axis_b[:ny]] if len(multi.y_axis_b) >= ny else [f"Y{i}" for i in range(ny)]
            show_nx = min(nx, 5)
            show_ny = min(ny, 4)
            axis_corner = "Y\\X"
            t.append(f"{axis_corner:<7}", style=f"bold {DGRAY}")
            for xi in range(show_nx):
                t.append(f"{x_hdrs[xi]:>11}", style=f"bold {DGRAY}")
            t.append("\n")
            for yi in range(show_ny):
                t.append(f"{y_hdrs[yi]:<7}", style=DGRAY)
                for xi in range(show_nx):
                    idx = yi * nx + xi
                    vb = multi.values_b[idx] if idx < len(multi.values_b) else None
                    dv = multi.deltas[idx] if idx < len(multi.deltas) else None
                    v_s = f"{vb:g}" if vb is not None else "-"
                    if dv is not None and abs(dv) > 1e-12:
                        cell_s = f"{dv:+g} {v_s}"
                        col = GREEN if abs(dv) >= 0.7 * (multi.max_abs_delta or 1.0) else CYAN
                        t.append(f"{cell_s:>11}", style=f"bold {col}")
                    else:
                        t.append(f"{'· ' + v_s:>11}", style=DGRAY)
                t.append("\n")
            t.append(
                f"Changed {multi.changed_cells}/{multi.total_cells} cells · max |Δ| = {multi.max_abs_delta:g}",
                style=VALUE,
            )
            body.update(t)
            return

        if multi is not None and row.kind in ("CURVE", "VAL_BLK"):
            card.border_title = Text(
                f"ACTIVE INSPECTOR  |  {_clean(row.symbol)} [{_clean(row.kind)} · {multi.changed_cells}/{multi.total_cells} Δ]",
                style=f"bold {HILITE}",
            )
            t = Text()
            n_show = min(len(multi.values_b), 8)
            x_src = multi.x_axis_b if len(multi.x_axis_b) >= n_show else tuple(float(i) for i in range(n_show))
            t.append("Idx/X   ", style=f"bold {DGRAY}")
            for i in range(n_show):
                t.append(f"{x_src[i]:>7g}", style=DGRAY)
            t.append("\nSet A   ", style=DGRAY)
            for i in range(n_show):
                va = multi.values_a[i] if i < len(multi.values_a) else None
                t.append(f"{(f'{va:g}' if va is not None else '-'):>7}", style=VALUE)
            t.append("\nSet B   ", style=DGRAY)
            for i in range(n_show):
                vb = multi.values_b[i] if i < len(multi.values_b) else None
                dv = multi.deltas[i] if i < len(multi.deltas) else None
                st_c = f"bold {GREEN}" if (dv is not None and abs(dv) > 1e-12) else DGRAY
                t.append(f"{(f'{vb:g}' if vb is not None else '-'):>7}", style=st_c)
            t.append("\nDelta   ", style=DGRAY)
            for i in range(n_show):
                dv = multi.deltas[i] if i < len(multi.deltas) else None
                d_s = f"{dv:+g}" if (dv is not None and abs(dv) > 1e-12) else "·"
                t.append(f"{d_s:>7}", style=CYAN if d_s != "·" else DGRAY)
            t.append(f"\nmax |Δ| = {multi.max_abs_delta:g}", style=VALUE)
            body.update(t)
            return

        # 4-Base Scalar / Enum / ASCII Inspector
        card.border_title = Text(f"ACTIVE INSPECTOR  |  {_clean(row.symbol)} [{_clean(row.kind)}]", style=f"bold {HILITE}")
        t = Text()
        t.append("Physical  ", style=DGRAY)
        t.append(f"{_clean(row.phys_a or '-')}  ->  {_clean(row.phys_b or '-')}\n", style=f"bold {CYAN}")
        t.append("Raw Dec   ", style=DGRAY)
        t.append(f"{_clean(row.dec_a or '-')}  ->  {_clean(row.dec_b or '-')}\n", style=VALUE)
        t.append("Raw Hex   ", style=DGRAY)
        t.append(f"{_clean(row.hex_a or '-')}  ->  {_clean(row.hex_b or '-')}\n", style=VALUE)
        t.append("UTF-8     ", style=DGRAY)
        t.append(f"{_clean(row.utf_a or '-')}  ->  {_clean(row.utf_b or '-')}\n", style=LABEL)
        lim_b = (
            f"[{row.lower_limit_b:g}..{row.upper_limit_b:g}]"
            if row.lower_limit_b is not None and row.upper_limit_b is not None
            else "-"
        )
        gate = "✓ IN LIMITS" if row.in_limits_b is True else ("✗ OUT OF LIMITS" if row.in_limits_b is False else "-")
        gate_col = GREEN if row.in_limits_b is True else (RED if row.in_limits_b is False else DGRAY)
        t.append("Limits B  ", style=DGRAY)
        t.append(f"{lim_b}  ", style=VALUE)
        t.append(f"{gate}", style=f"bold {gate_col}")
        if row.a2l_risk:
            t.append(f"  · A2L:{_clean(row.a2l_risk)}", style=YELLOW)
        body.update(t)

    def _render_audit_card(self, result: Any) -> None:
        val_n = result.counts.get("val_changed", 0)
        rel_n = result.counts.get("relocated_only", 0)
        def_n = result.counts.get("def_changed", 0)
        drift_n = len(result.mac_drifts)
        raw_n = len(result.unattributed_spans)
        raw_b = result.coverage.unattributed_changed_bytes
        sa_lbl = _clean(result.set_a.label)
        sb_lbl = _clean(result.set_b.label)
        port_lbl = f"{sa_lbl} -> {sb_lbl}" if self._port_direction == "a_to_b" else f"{sb_lbl} -> {sa_lbl}"

        t = Text()
        t.append("Calibrated  ", style=DGRAY)
        t.append(f"{val_n} value Δ · {rel_n} reloc-only\n", style=CYAN)
        t.append("Schema/MAC  ", style=DGRAY)
        t.append(f"{def_n} A2L def Δ · {drift_n} MAC drift\n", style=YELLOW if (def_n or drift_n) else GREEN)
        t.append("Raw Bytes   ", style=DGRAY)
        t.append(f"{raw_n} unattributed span(s) ({raw_b} B)\n", style=YELLOW if raw_n else GREEN)
        t.append("Port Mode   ", style=DGRAY)
        t.append(f"{port_lbl} (target A2L validated)", style=GREEN)
        self.query_one("#fcc_audit_body", Static).update(t)

    def _eligible_export_symbols(self) -> Tuple[str, ...]:
        syms = [
            it.symbol
            for it in self._visible_items
            if it.entry_kind == "cal"
            and it.status_key in ("val_changed", "def_changed", "mac_drift", "relocated_only")
        ]
        if syms:
            return tuple(syms)
        if self._result is None:
            return ()
        return tuple(
            r.symbol
            for r in getattr(self._result, "rows", ())
            if r.status in ("val_changed", "def_changed")
        )

    def _swap_sets(self) -> None:
        for a_sel, b_sel in (
            ("#fcc_img_a", "#fcc_img_b"),
            ("#fcc_a2l_a", "#fcc_a2l_b"),
            ("#fcc_mac_a", "#fcc_mac_b"),
        ):
            ia = self.query_one(a_sel, OsClipboardInput)
            ib = self.query_one(b_sel, OsClipboardInput)
            ia.value, ib.value = ib.value, ia.value

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if (event.data_table.id or "") != "fcc_table":
            return
        idx = event.cursor_row
        if 0 <= idx < len(self._visible_items):
            self._selected_index = idx
            self._render_inspector(self._visible_items[idx])

    def on_input_changed(self, event: Input.Changed) -> None:
        if (event.input.id or "") != "fcc_search":
            return
        event.stop()
        self._search_query = event.value
        if self._result is not None:
            self._populate_table()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        for fkey, fid, _lbl in _FCC_FILTERS:
            if bid == fid:
                event.stop()
                self._active_filter = fkey
                self._update_filter_chip_labels()
                if self._result is not None:
                    self._populate_table()
                return

        if bid == "fcc_dir_a2b":
            event.stop()
            self._port_direction = "a_to_b"
            self.query_one("#fcc_dir_a2b", TabChip).set_class(True, "chip-selected")
            self.query_one("#fcc_dir_b2a", TabChip).set_class(False, "chip-selected")
            if self._result is not None:
                self._render_audit_card(self._result)
            return

        if bid == "fcc_dir_b2a":
            event.stop()
            self._port_direction = "b_to_a"
            self.query_one("#fcc_dir_a2b", TabChip).set_class(False, "chip-selected")
            self.query_one("#fcc_dir_b2a", TabChip).set_class(True, "chip-selected")
            if self._result is not None:
                self._render_audit_card(self._result)
            return

        if bid == "fcc_swap_btn":
            event.stop()
            self._swap_sets()
            self.set_status("Swapped Set A <-> Set B paths.", "sev-info")
            return

        if bid == "fcc_run_btn":
            event.stop()
            self.post_message(
                self.CompareRequested(
                    img_a=self.query_one("#fcc_img_a", OsClipboardInput).value.strip(),
                    a2l_a=self.query_one("#fcc_a2l_a", OsClipboardInput).value.strip(),
                    mac_a=self.query_one("#fcc_mac_a", OsClipboardInput).value.strip(),
                    img_b=self.query_one("#fcc_img_b", OsClipboardInput).value.strip(),
                    a2l_b=self.query_one("#fcc_a2l_b", OsClipboardInput).value.strip(),
                    mac_b=self.query_one("#fcc_mac_b", OsClipboardInput).value.strip(),
                )
            )
            return

        if bid == "fcc_export_json_btn":
            event.stop()
            if not self.has_comparison():
                self.set_status("Run a Full Calibration comparison before exporting Patch JSON.", "sev-warning")
                return
            funnel_var = self.query_one("#fcc_funnel_input", OsClipboardInput).value.strip()
            self.post_message(
                self.ExportPatchRequested(
                    direction=self._port_direction,
                    selected_symbols=self._eligible_export_symbols(),
                    funnel_var=funnel_var,
                    file_name=f"full_cal_delta_{self._port_direction}.json",
                )
            )
            return

        if bid == "fcc_open_patch_btn":
            event.stop()
            if self._last_exported_path:
                self.post_message(self.OpenPatchRequested(self._last_exported_path))
            return

        if bid == "fcc_report_btn":
            event.stop()
            dest_val = self.query_one("#fcc_report_dest", OsClipboardInput).value.strip() or None
            self.post_message(self.ReportRequested(dest_input=dest_val))
            return

        if bid == "fcc_copy_btn":
            event.stop()
            self.action_copy_highlighted_row()
            return
