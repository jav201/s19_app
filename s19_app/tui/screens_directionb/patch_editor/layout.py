"""s19_app.tui.screens_directionb.patch_editor.layout - LayoutMixin (methods moved verbatim from patch_editor.py at 2dbd7d5a)."""
from __future__ import annotations

from typing import Mapping, Optional, Sequence
from rich.cells import cell_len
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.widgets import ContentSwitcher, DataTable, Input, Label, Static
from ...insight_style import CYAN, DGRAY, GREEN, PURPLE, RED, VALUE, YELLOW
from ...os_clipboard_input import OsClipboardInput
from ...patch_raw_packer import (
    RAW_ENDIANS,
    RAW_KINDS,
    RawPackResult,
    format_raw_entry_reload,
    pack_raw_target,
    placeholder_for_kind,
)
from ....utils import safe_text
from ..shared import _clip_to_cells, TabChip
from .shared import PATCH_GLYPHS, PatchLayout, patch_layout


class RawTargetPane(Container):
    """Adaptive Top Target multi-byte LE/BE Raw Packer (Track 3 inc-3, D1-A).

    Uses zero Button widgets and exact ``Address`` / ``Bytes`` row labels so
    ``_BUTTON_HOMES``, ``AT-076a``, and ``TC-B97-32`` remain green at every
    viewport size. Theme tokens stay strictly Textual built-ins for standalone
    safety and ``tui_lint --strict`` compliance.
    """

    DEFAULT_CSS = """
    RawTargetPane {
        width: 100%;
        height: 1fr;
        layout: vertical;
        padding: 0 1;
        background: $surface;
        overflow-y: auto;
    }
    RawTargetPane #patch_raw_mode_bar,
    RawTargetPane #patch_raw_verdict {
        height: 1;
        text-wrap: nowrap;
        text-overflow: ellipsis;
    }
    RawTargetPane .raw-row {
        layout: horizontal;
        height: 1;
        width: 100%;
        padding: 0;
    }
    RawTargetPane .raw-row Label {
        width: 8;
        height: 1;
        color: $text-muted;
    }
    RawTargetPane Input {
        width: 1fr;
        height: 1;
        border: none;
        padding: 0 1;
        background: $panel;
        color: $text;
    }
    RawTargetPane Input:focus {
        border: none;
        background: $boost;
        color: $text;
        text-style: bold;
    }
    RawTargetPane #patch_raw_mem_preview {
        height: auto;
        max-height: 5;
        margin-top: 1;
        padding: 0;
        color: $text;
    }
    """

    BINDINGS = [
        Binding("alt+t", "cycle_raw_kind", "Type", show=False),
        Binding("alt+e", "cycle_raw_endian", "Endian", show=False),
    ]

    class RawTargetSubmitted(Message):
        """Posted when the operator submits a valid packed raw target via Enter."""

        def __init__(
            self,
            *,
            address: int,
            address_text: str,
            bytes_text: str,
            value_text: str = "",
        ) -> None:
            super().__init__()
            self.address = address
            self.address_text = address_text
            self.bytes_text = bytes_text
            self.value_text = value_text

    def __init__(self, *, id: Optional[str] = None) -> None:
        super().__init__(id=id)
        self._kind: str = RAW_KINDS[0]
        self._byte_order: str = RAW_ENDIANS[0]
        self._mem_map: Optional[Mapping[int, int]] = None

    def compose(self) -> ComposeResult:
        yield Static("", id="patch_raw_mode_bar", markup=False)
        with Horizontal(classes="raw-row"):
            yield Label("Address", classes="pe-label")
            yield OsClipboardInput(
                placeholder="0x1000",
                id="patch_raw_addr_input",
                compact=True,
                max_length=32,
            )
        with Horizontal(classes="raw-row"):
            yield Label("Bytes", classes="pe-label")
            yield OsClipboardInput(
                placeholder=placeholder_for_kind(self._kind),
                id="patch_raw_value_input",
                compact=True,
                max_length=1024,
            )
        yield Static("", id="patch_raw_verdict", markup=False)
        yield Static("", id="patch_raw_mem_preview", markup=False)

    def on_mount(self) -> None:
        self._refresh_preview()

    def set_mem_map(self, mem_map: Optional[Mapping[int, int]]) -> None:
        """Update the retained image memory map and repaint the live 16-byte slice."""
        self._mem_map = mem_map
        if self.is_mounted:
            self._refresh_preview()

    def action_cycle_raw_kind(self) -> None:
        """Pane-local Alt+T: cycle raw -> u8 -> u16 -> u32 -> f32 -> utf8."""
        idx = RAW_KINDS.index(self._kind)
        self._kind = RAW_KINDS[(idx + 1) % len(RAW_KINDS)]
        if self.is_mounted:
            self.query_one("#patch_raw_value_input", Input).placeholder = placeholder_for_kind(
                self._kind
            )
            self._refresh_preview()

    def action_cycle_raw_endian(self) -> None:
        """Pane-local Alt+E: toggle LE <-> BE byte order."""
        self._byte_order = "big" if self._byte_order == "little" else "little"
        if self.is_mounted:
            self._refresh_preview()

    def load_entry(
        self,
        address: int,
        encoded_bytes: Sequence[int],
        *,
        focus: bool = True,
    ) -> None:
        """Reload a ledger row into the raw packer inputs for editing."""
        self._kind = "raw"
        addr_text, bytes_hex = format_raw_entry_reload(address, encoded_bytes)
        if not self.is_mounted:
            return
        addr_inp = self.query_one("#patch_raw_addr_input", Input)
        val_inp = self.query_one("#patch_raw_value_input", Input)
        val_inp.placeholder = placeholder_for_kind("raw")
        with addr_inp.prevent(Input.Changed):
            addr_inp.value = addr_text
        with val_inp.prevent(Input.Changed):
            val_inp.value = bytes_hex
        self._refresh_preview()
        if focus:
            val_inp.focus()
            val_inp.action_select_all()

    def _refresh_preview(self) -> RawPackResult:
        """Pack current inputs and repaint mode bar, verdict, and live 16-byte WAS/NOW slice."""
        addr_val = self.query_one("#patch_raw_addr_input", Input).value
        val_text = self.query_one("#patch_raw_value_input", Input).value
        result = pack_raw_target(
            addr_val,
            val_text,
            kind=self._kind,
            byte_order=self._byte_order,
            mem_map=self._mem_map,
        )
        endian_tok = "LE" if self._byte_order == "little" else "BE"
        width = self.content_region.width
        mode = Text()
        mode.append("Type ", style=DGRAY)
        mode.append(self._kind, style=f"bold {PURPLE}")
        mode.append(" [Alt+T] · ", style=DGRAY)
        mode.append("Endian ", style=DGRAY)
        mode.append(endian_tok, style=f"bold {CYAN}")
        mode.append(" [Alt+E]", style=DGRAY)
        if result.word_hex:
            mode.append(" · Word ", style=DGRAY)
            mode.append(result.word_hex, style=VALUE)
        if width == 0 or width >= 78:
            mode.append(" · Enter stage · Alt+R sheet", style=DGRAY)
        self.query_one("#patch_raw_mode_bar", Static).update(mode)

        verdict = Text()
        if result.ok:
            if result.out_of_range:
                verdict.append(
                    f"Out of image ({result.in_image_count}/{len(result.packed)} B in image) · ",
                    style=f"bold {YELLOW}",
                )
            else:
                verdict.append(f"Ready · {len(result.packed)} B -> ", style=f"bold {GREEN}")
            preview_hex = (
                result.bytes_hex
                if len(result.bytes_hex) <= 44
                else result.bytes_hex[:43] + "…"
            )
            verdict.append(preview_hex, style=VALUE)
        elif not addr_val.strip() and not val_text.strip():
            verdict.append(
                "Type target address (0x...) and payload, then press Enter to stage.",
                style=DGRAY,
            )
        else:
            verdict.append(safe_text(result.error or "Invalid raw target").plain, style=RED)
        self.query_one("#patch_raw_verdict", Static).update(verdict)

        mem_box = Text()
        if result.was_slice.plain:
            mem_box.append_text(result.was_slice)
            mem_box.append("\n")
            mem_box.append_text(result.now_slice)
        elif self._mem_map is None:
            mem_box.append("No image loaded — memory context unavailable.", style=DGRAY)
        else:
            mem_box.append("Enter an address to inspect 16-byte S19 context.", style=DGRAY)
        self.query_one("#patch_raw_mem_preview", Static).update(mem_box)
        return result

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id in ("patch_raw_addr_input", "patch_raw_value_input"):
            event.stop()
            self._refresh_preview()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        iid = event.input.id or ""
        if iid == "patch_raw_addr_input":
            event.stop()
            self.query_one("#patch_raw_value_input", Input).focus()
            return
        if iid == "patch_raw_value_input":
            event.stop()
            result = self._refresh_preview()
            if result.ok and result.address is not None:
                self.post_message(
                    self.RawTargetSubmitted(
                        address=result.address,
                        address_text=result.address_text,
                        bytes_text=result.bytes_hex,
                        value_text="",
                    )
                )
            return


class LayoutMixin:
    """Mixin: the panel's layout: compose and the width derivation."""

    def compose(self) -> ComposeResult:
        """Lay out the Patch Editor as a staging sheet over a landing pane.

        Summary:
            batch-103 Inc 8 (R-TUI-063.1, CTX-PE-DEF), top to bottom: the
            identity ribbon; the filter row (the shared picker in pick mode,
            its table hidden, R-PE-DEF.2); the STAGING SHEET window, which
            takes every row the other regions leave (R-PE-DEF.1.1, at least
            12, R-PE-DEF.74); the LANDS IN landing pane, whose Patch script /
            Inspector / JSON / Checks chips switch one ``ContentSwitcher``
            (Patch script first, R-TUI-063.3, .4); the file row; the
            document controls (Inc 10's dock rides inside them, I-8.3); the
            glyph legend. ``#patch_main`` and ``#patch_win_a2l`` left; every
            other shipped id is kept (LLR-144.1) and each ``patch_win_*`` /
            ``patch_saveback_row`` / ``patch_before_after_row`` /
            ``patch_checks_results`` id keeps its ``Container`` type.
            Geometry lives in ``styles.tcss`` (one scoped section, D23);
            Python sizes only the ledger columns and the strip's bytes per
            row (D21).

        Returns:
            ComposeResult: The widget tree.
        """
        yield Static(
            "", id="patch_identity_ribbon", classes="nowrap-ribbon", markup=False
        )
        with Horizontal(id="patch_filter_row"):
            yield from self._compose_filter_row()
        with Container(id="patch_sheet_win") as sheet_win:
            sheet_win.border_title = "STAGING SHEET"
            sheet_win.border_subtitle = "enter edit · ↑↓ row · arrays open the bench"
            switcher = ContentSwitcher(initial="patch_sheet", id="patch_sheet_switcher")
            switcher.styles.height = "1fr"
            with switcher:
                yield self._sheet
                yield RawTargetPane(id="patch_raw_target_pane")
        with Vertical(id="patch_inspector") as inspector:
            inspector.border_title = self._TABS[0][3]
            with Horizontal(id="patch_tabs"):
                for chip_id, label, _pane, _title in self._TABS:
                    yield TabChip(
                        label,
                        id=chip_id,
                        classes="tab-chip chip-selected"
                        if chip_id == "patch_tab_script"
                        else "tab-chip",
                    )
            with ContentSwitcher(
                initial="patch_win_script", id="patch_tab_switcher"
            ):
                with Container(id="patch_win_script") as script:
                    script.border_title = self._WINDOW_BORDER_TITLES["patch_win_script"]
                    with VerticalScroll(id="patch_win_script_body") as script_body:
                        script_body.can_focus = False
                        with Container(id="patch_pane_entries"):
                            yield from self._compose_ledger()
                with VerticalScroll(id="patch_pane_inspector") as pane:
                    pane.can_focus = False
                    yield from self._compose_entry_form()
                    yield from self._compose_use_row()
                    yield from self._compose_tally()
                with Container(id="patch_win_json"):
                    yield from self._compose_json_view()
                    yield from self._compose_paste_buffer()
                    yield from self._compose_action_bar()
                with Container(id="patch_win_checks"):
                    yield from self._compose_checks_pane()
        yield from self._compose_file_row()
        yield from self._compose_doc_controls()
        yield Static(
            "   ".join(f"{glyph} {meaning}" for glyph, meaning in PATCH_GLYPHS.items()),
            id="patch_legend",
            classes="glyph-legend nowrap-legend",
            markup=False,
        )

    # ------------------------------------------------------------------
    # Width derivation (D21: mount, resize, show)
    # ------------------------------------------------------------------

    def _widths(self) -> "PatchLayout":
        """The current layout, or the 118-column reading before the first measure."""
        return self._layout or patch_layout(65, 41, self._status_longest(), 110)

    def _status_longest(self) -> int:
        return max((cell_len(str(row.status_text)) for row in self._entry_rows), default=0)

    def _ledger_cells(self, row: object, layout: "PatchLayout") -> tuple:
        """The five cells of one ledger row, every one a literal ``Text`` (C-17)."""
        return (
            self._kind_cell(row),
            safe_text(str(row.address_text), CYAN),
            safe_text(_clip_to_cells(safe_text(str(row.value_text)).plain, layout.value), VALUE),
            safe_text(_clip_to_cells(safe_text(str(row.status_text)).plain, layout.status)),
            safe_text(_clip_to_cells(safe_text(str(row.linkage_text)).plain, layout.linkage)),
        )

    def _apply_layout(self) -> None:
        """Re-derive the widths and repaint every width-dependent text (D21).

        Reads the measured content widths of ``#patch_win_script`` (the
        ledger's frame, which the table fills), ``#patch_inspector`` and the
        ribbon — never the terminal width. An unchanged layout repaints
        nothing. Otherwise it sets each column's width and rewrites the
        Value / Status / Linkage cells with ``update_cell`` (the first call
        ``update_width=True``, the PC-8 path), re-renders the strip at its new
        bytes per row and repaints the ribbon. It never adds a column.
        batch-103 Inc 8: the borderless ledger fills the landing pane, so
        while another tab hides it the pane's content width stands for it.
        """
        ledger = self.query_one("#patch_win_script")
        inspector = self.query_one("#patch_inspector")
        ribbon = self.query_one("#patch_identity_ribbon")
        ledger_w = ledger.content_region.width or inspector.content_region.width
        if ledger_w == 0 or inspector.content_region.width == 0:
            return
        layout = patch_layout(
            ledger_w,
            inspector.content_region.width,
            self._status_longest(),
            ribbon.content_region.width,
        )
        if layout == self._layout:
            return
        self._layout = layout
        table = self.query_one("#patch_doc_entries_table", DataTable)
        columns = table.ordered_columns
        widths = (layout.kind, layout.address, layout.value, layout.status, layout.linkage)
        for column, width in zip(columns, widths):
            column.width = width
            column.auto_width = False
        keys = [column.key for column in columns]
        if not self._entry_rows:
            # D21 (5): with no rows the pass is ``clear()`` (rows only).
            table.clear()
        for index, row in enumerate(self._entry_rows):
            cells = self._ledger_cells(row, layout)
            for column in (2, 3, 4):
                table.update_cell(
                    str(index), keys[column], cells[column],
                    update_width=(index == 0 and column == 2),
                )
        self._render_before_after_card()
        self._refresh_ribbon()
        # batch-102 Inc 5: the A2L tab's ledger follows the same D21 pass.
        self._apply_a2l_layout()
