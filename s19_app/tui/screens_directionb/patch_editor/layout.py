"""s19_app.tui.screens_directionb.patch_editor.layout - LayoutMixin (methods moved verbatim from patch_editor.py at 2dbd7d5a)."""
from __future__ import annotations

from typing import Mapping, Optional, Sequence, Tuple, Union
from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.widgets import ContentSwitcher, DataTable, Input, Label, Static
from ...insight_style import CYAN, DGRAY, GREEN, PURPLE, RED, VALUE, YELLOW
from ...os_clipboard_input import OsClipboardInput
from ...patch_raw_packer import (
    FiveBaseReadout,
    RAW_ENDIANS,
    RAW_KINDS,
    TYPEOVER_KINDS,
    RawPackResult,
    TypeOverResult,
    _sanitize_raw_token,
    format_raw_entry_reload,
    pack_raw_target,
    pack_typeover,
    placeholder_for_kind,
    placeholder_for_typeover_kind,
    resolve_typeover_layout,
)
from ....utils import safe_text
from ..shared import _clip_to_cells, TabChip
from .shared import PATCH_GLYPHS, PatchLayout, patch_layout


class _RawModePill(Static):
    """Non-focusable clickable mode/action chip inside RawTargetPane (zero Button widgets)."""

    def __init__(
        self,
        label: str,
        *,
        pill_action: str,
        pill_value: str = "",
        id: Optional[str] = None,
        classes: str = "raw-pill",
    ) -> None:
        super().__init__(label, id=id, classes=classes, markup=False)
        self.can_focus = False
        self.pill_action = pill_action
        self.pill_value = pill_value

    def on_click(self, event: events.Click) -> None:
        event.stop()
        for ancestor in self.ancestors:
            if isinstance(ancestor, RawTargetPane):
                ancestor._handle_pill_click(self.pill_action, self.pill_value)
                return


class RawTargetPane(Container):
    """Adaptive Top Target Raw Packer & Whole-Bytes Type-Over Editor (Track 3 inc-3, US-PUX3).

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
    RawTargetPane #patch_raw_context_bar {
        layout: horizontal;
        height: 1;
        width: 100%;
        padding: 0;
    }
    RawTargetPane #patch_raw_context_text {
        width: 1fr;
        height: 1;
        text-wrap: nowrap;
        text-overflow: ellipsis;
    }
    RawTargetPane #patch_raw_mode_bar {
        layout: horizontal;
        height: 1;
        width: 100%;
        padding: 0;
    }
    RawTargetPane #patch_raw_detached_mode,
    RawTargetPane #patch_raw_verdict {
        width: 1fr;
        height: 1;
        text-wrap: nowrap;
        text-overflow: ellipsis;
    }
    RawTargetPane .raw-pill {
        width: auto;
        height: 1;
        padding: 0 1;
        margin-right: 1;
        background: $panel;
        color: $text-muted;
        text-wrap: nowrap;
    }
    RawTargetPane .raw-pill:hover {
        background: $boost;
        color: $text;
    }
    RawTargetPane .raw-pill.-pill-active {
        background: $accent;
        color: $text;
        text-style: bold;
    }
    RawTargetPane .raw-pill.-pill-stage {
        background: $boost;
        color: $text;
        text-style: bold;
        margin-right: 0;
    }
    RawTargetPane .raw-pill.-pill-back {
        background: $panel;
        color: $text;
        margin-right: 0;
    }
    RawTargetPane.-compact-pills .raw-pill {
        padding: 0;
        margin-right: 1;
    }
    RawTargetPane.-compact-pills .raw-pill.-pill-stage,
    RawTargetPane.-compact-pills .raw-pill.-pill-back {
        margin-right: 0;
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
    RawTargetPane #patch_raw_offset_label {
        width: 4;
        height: 1;
        padding-left: 1;
        color: $text-muted;
    }
    RawTargetPane #patch_raw_offset_input {
        width: 7;
        min-width: 7;
        max-width: 7;
        padding: 0 1;
    }
    RawTargetPane #patch_raw_mem_preview {
        height: auto;
        max-height: 5;
        margin-top: 1;
        padding: 0;
        color: $text;
    }
    RawTargetPane.-typeover-mode #patch_raw_mem_preview {
        height: 4;
        max-height: 4;
        margin-top: 0;
    }
    RawTargetPane #patch_raw_five_base {
        height: 2;
        max-height: 2;
        margin-top: 0;
        padding: 0;
        color: $text;
    }
    """

    BINDINGS = [
        Binding("alt+t", "cycle_raw_kind", "Type", show=False),
        Binding("alt+e", "cycle_raw_endian", "Endian", show=False),
        Binding("escape", "close_raw_target", "Back to sheet", show=False),
    ]

    class RawTargetSubmitted(Message):
        """Posted when the operator submits a valid detached raw target via Enter."""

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

    class SymbolTypeOverSubmitted(Message):
        """Posted when the operator submits a valid Whole-Bytes Type-Over edit (F-1, F-2)."""

        def __init__(
            self,
            *,
            symbol: str,
            address: int,
            span_length: int,
            offset: int,
            written_bytes: Tuple[int, ...],
            kind: str,
        ) -> None:
            super().__init__()
            self.symbol = symbol
            self.address = address
            self.span_length = span_length
            self.offset = offset
            self.written_bytes = tuple(written_bytes)
            self.kind = kind

    class RawTargetClosed(Message):
        """Posted when the operator exits RawTargetPane via Escape or Back to Sheet."""

    class RawTargetModeChanged(Message):
        """Posted when RawTargetPane transitions between Symbol Type-Over and detached mode (F-7)."""

    _PILL_IDS = (
        "patch_raw_pill_hex",
        "patch_raw_pill_int",
        "patch_raw_pill_bool",
        "patch_raw_pill_ascii",
        "patch_raw_pill_utf",
        "patch_raw_pill_endian",
        "patch_raw_pill_stage",
    )

    def __init__(self, *, id: Optional[str] = None) -> None:
        super().__init__(id=id)
        self._kind: str = RAW_KINDS[0]
        self._typeover_kind: str = TYPEOVER_KINDS[0]
        self._byte_order: str = RAW_ENDIANS[0]
        self._mem_map: Optional[Mapping[int, int]] = None
        self._symbol_ctx: Optional[dict] = None
        self._submit_attempted: bool = False

    @property
    def is_symbol_mode(self) -> bool:
        """True while Whole-Bytes Type-Over mode holds an active A2L symbol context."""
        return self._symbol_ctx is not None

    @property
    def symbol_context(self) -> Optional[dict]:
        """Active A2L symbol metadata dict when in Symbol Type-Over mode, else None."""
        return self._symbol_ctx

    def compose(self) -> ComposeResult:
        ctx_bar = Horizontal(id="patch_raw_context_bar")
        ctx_bar.display = False
        with ctx_bar:
            yield Static("", id="patch_raw_context_text", markup=False)
            yield _RawModePill(
                "Back to Sheet",
                pill_action="back",
                pill_value="close",
                id="patch_raw_pill_back",
                classes="raw-pill -pill-back",
            )

        with Horizontal(id="patch_raw_mode_bar"):
            yield Static("", id="patch_raw_detached_mode", markup=False)
            for pill_id, label, action, value, extra_cls in (
                ("patch_raw_pill_hex", "Hex", "kind", "hex", "raw-pill"),
                ("patch_raw_pill_int", "Int", "kind", "int", "raw-pill"),
                ("patch_raw_pill_bool", "Bool", "kind", "bool", "raw-pill"),
                ("patch_raw_pill_ascii", "ASCII", "kind", "ascii", "raw-pill"),
                ("patch_raw_pill_utf", "UTF-8", "kind", "utf", "raw-pill"),
                ("patch_raw_pill_endian", "LE", "endian", "toggle", "raw-pill"),
                (
                    "patch_raw_pill_stage",
                    "Stage Overwrite",
                    "stage",
                    "submit",
                    "raw-pill -pill-stage",
                ),
            ):
                pill = _RawModePill(
                    label,
                    pill_action=action,
                    pill_value=value,
                    id=pill_id,
                    classes=extra_cls,
                )
                pill.display = False
                yield pill

        with Horizontal(id="patch_raw_addr_row", classes="raw-row"):
            yield Label("Address", classes="pe-label")
            yield OsClipboardInput(
                placeholder="0x1000",
                id="patch_raw_addr_input",
                compact=True,
                max_length=32,
            )

        with Horizontal(id="patch_raw_value_row", classes="raw-row"):
            yield Label("Bytes", classes="pe-label")
            yield OsClipboardInput(
                placeholder=placeholder_for_kind(self._kind),
                id="patch_raw_value_input",
                compact=True,
                max_length=1024,
            )
            off_lbl = Static("Off", id="patch_raw_offset_label", markup=False)
            off_lbl.display = False
            yield off_lbl
            off_inp = OsClipboardInput(
                value="0",
                placeholder="0",
                id="patch_raw_offset_input",
                compact=True,
                max_length=12,
            )
            off_inp.display = False
            yield off_inp

        yield Static("", id="patch_raw_verdict", markup=False)
        yield Static("", id="patch_raw_mem_preview", markup=False)
        five_base = Static("", id="patch_raw_five_base", markup=False)
        five_base.display = False
        yield five_base

    def on_mount(self) -> None:
        self._apply_mode_visibility()
        self._refresh_preview()

    def on_resize(self, event: events.Resize) -> None:
        if self.is_mounted:
            self._refresh_preview()

    def _apply_mode_visibility(self) -> None:
        """Toggle detached vs Symbol Type-Over widget visibility for 80x24 fit (F-3)."""
        if not self.is_mounted:
            return
        sym_mode = self._symbol_ctx is not None
        self.set_class(sym_mode, "-typeover-mode")
        self.query_one("#patch_raw_context_bar").display = sym_mode
        self.query_one("#patch_raw_detached_mode").display = not sym_mode
        for pill_id in self._PILL_IDS:
            self.query_one(f"#{pill_id}").display = sym_mode
        self.query_one("#patch_raw_addr_row").display = not sym_mode
        addr_inp = self.query_one("#patch_raw_addr_input", Input)
        addr_inp.disabled = False
        self.query_one("#patch_raw_offset_label").display = sym_mode
        self.query_one("#patch_raw_offset_input").display = sym_mode
        self.query_one("#patch_raw_five_base").display = sym_mode
        val_inp = self.query_one("#patch_raw_value_input", Input)
        val_inp.placeholder = (
            placeholder_for_typeover_kind(self._typeover_kind)
            if sym_mode
            else placeholder_for_kind(self._kind)
        )

    def _focus_value_input(self) -> None:
        if not self.is_mounted or not self.display:
            return
        val_inp = self.query_one("#patch_raw_value_input", Input)
        if val_inp.display and not val_inp.disabled:
            val_inp.focus()

    def _handle_pill_click(self, action: str, value: str) -> None:
        if action == "kind":
            self.set_overwrite_kind(value)
            self._focus_value_input()
        elif action == "endian":
            self.action_cycle_raw_endian()
            self._focus_value_input()
        elif action == "stage":
            self.submit_current()
            self._focus_value_input()
        elif action == "back":
            self.action_close_raw_target()

    def set_mem_map(self, mem_map: Optional[Mapping[int, int]]) -> None:
        """Update the retained image memory map and repaint preview."""
        self._mem_map = mem_map
        if self.is_mounted:
            self._refresh_preview()

    def load_symbol_context(
        self,
        symbol: str,
        address: int,
        span_length: int,
        datatype: str,
        char_type: str,
        row_kind: str,
        byte_order: str,
        base_bytes: Sequence[Optional[int]],
        image_bytes: Optional[Sequence[Optional[int]]] = None,
        existing_ranges: Optional[Sequence[Tuple[int, int]]] = None,
        *,
        focus: bool = True,
    ) -> None:
        """Activate Whole-Bytes Type-Over mode prefilled from an editable A2L symbol (R-PUX3-002)."""
        default_kind, elem_width, signed = resolve_typeover_layout(
            datatype, char_type, row_kind, span_length
        )
        bo = byte_order if byte_order in RAW_ENDIANS else "little"
        base_tuple = tuple(base_bytes)
        img_tuple = tuple(image_bytes) if image_bytes is not None else base_tuple
        self._symbol_ctx = {
            "symbol": symbol,
            "address": int(address),
            "span_length": int(span_length),
            "datatype": datatype or "",
            "char_type": char_type or "",
            "row_kind": row_kind or "",
            "elem_width": elem_width,
            "signed": signed,
            "base_bytes": base_tuple,
            "image_bytes": img_tuple,
            "existing_ranges": tuple(existing_ranges or ()),
        }
        self._typeover_kind = default_kind
        self._byte_order = bo
        self._submit_attempted = False
        if not self.is_mounted:
            return
        self._apply_mode_visibility()
        addr_inp = self.query_one("#patch_raw_addr_input", Input)
        val_inp = self.query_one("#patch_raw_value_input", Input)
        off_inp = self.query_one("#patch_raw_offset_input", Input)
        with addr_inp.prevent(Input.Changed):
            addr_inp.value = f"0x{int(address):X}"
        with val_inp.prevent(Input.Changed):
            val_inp.value = ""
        with off_inp.prevent(Input.Changed):
            off_inp.value = "0"
        self._refresh_preview()
        if focus:
            self.call_after_refresh(self._focus_value_input)

    def update_symbol_bytes(
        self,
        base_bytes: Sequence[Optional[int]],
        image_bytes: Optional[Sequence[Optional[int]]],
        existing_ranges: Optional[Sequence[Tuple[int, int]]] = None,
        *,
        clear_input: bool = False,
    ) -> None:
        """Refresh active symbol base/image bytes without resetting mode or offset (F-5)."""
        if self._symbol_ctx is None:
            return
        base_tuple = tuple(base_bytes)
        self._symbol_ctx["base_bytes"] = base_tuple
        self._symbol_ctx["image_bytes"] = (
            tuple(image_bytes) if image_bytes is not None else base_tuple
        )
        if existing_ranges is not None:
            self._symbol_ctx["existing_ranges"] = tuple(existing_ranges)
        if not self.is_mounted:
            return
        if clear_input:
            val_inp = self.query_one("#patch_raw_value_input", Input)
            with val_inp.prevent(Input.Changed):
                val_inp.value = ""
        self._refresh_preview()

    def clear_payload_input(self) -> None:
        """Clear #patch_raw_value_input after a successful stage and repaint."""
        self._submit_attempted = False
        if not self.is_mounted:
            return
        val_inp = self.query_one("#patch_raw_value_input", Input)
        with val_inp.prevent(Input.Changed):
            val_inp.value = ""
        self._refresh_preview()

    def clear_symbol_context(self) -> None:
        """Exit Symbol Type-Over mode and restore detached S19-only Raw Target mode (R-PUX3-011, F-12)."""
        was_symbol = self._symbol_ctx is not None
        self._symbol_ctx = None
        self._submit_attempted = False
        if not self.is_mounted:
            return
        if was_symbol:
            # F-12: clear symbol address, payload, and offset so detached RAW TARGET PACKER
            # never silently reinterprets an unloaded symbol's ASCII input as raw hex bytes.
            addr_inp = self.query_one("#patch_raw_addr_input", Input)
            val_inp = self.query_one("#patch_raw_value_input", Input)
            off_inp = self.query_one("#patch_raw_offset_input", Input)
            with addr_inp.prevent(Input.Changed):
                addr_inp.value = ""
            with val_inp.prevent(Input.Changed):
                val_inp.value = ""
            with off_inp.prevent(Input.Changed):
                off_inp.value = "0"
        self._apply_mode_visibility()
        self._refresh_preview()

    def set_overwrite_kind(self, kind: str) -> None:
        """Select one Whole-Bytes Type-Over datatype pill and repaint immediately (R-PUX3-007)."""
        if self._symbol_ctx is None or kind not in TYPEOVER_KINDS:
            return
        self._typeover_kind = kind
        self._submit_attempted = False
        if self.is_mounted:
            self.query_one("#patch_raw_value_input", Input).placeholder = (
                placeholder_for_typeover_kind(kind)
            )
            self._refresh_preview()

    def action_cycle_raw_kind(self) -> None:
        """Pane-local Alt+T: cycle TYPEOVER_KINDS in symbol mode or RAW_KINDS in detached mode."""
        if self._symbol_ctx is not None:
            idx = TYPEOVER_KINDS.index(self._typeover_kind)
            self.set_overwrite_kind(TYPEOVER_KINDS[(idx + 1) % len(TYPEOVER_KINDS)])
            return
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

    def action_close_raw_target(self) -> None:
        """Pane-local Escape or Back to Sheet click: notify PatchEditorPanel to return to sheet."""
        self.post_message(self.RawTargetClosed())

    def load_entry(
        self,
        address: int,
        encoded_bytes: Sequence[int],
        *,
        focus: bool = True,
    ) -> None:
        """Clear any symbol context and reload a ledger row into detached raw mode (F-7)."""
        self.clear_symbol_context()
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
        self.post_message(self.RawTargetModeChanged())
        if focus:
            val_inp.focus()
            val_inp.action_select_all()

    @staticmethod
    def _render_five_base_lines(readout: FiveBaseReadout, width: int) -> Text:
        """Build 2 bounded readout lines fitting strictly within ``width`` cells (all 5 labels visible)."""
        budget = max(44, width)
        # Line 1: "Hex <h> · Int <i> · Bin <b>" -> fixed chrome = 18 cells
        avail1 = max(24, budget - 18)
        hex_cap = max(8, avail1 * 36 // 100)
        hex_s = _clip_to_cells(readout.hex_text, hex_cap)
        spare_hex = max(0, hex_cap - cell_len(hex_s))
        int_cap = max(8, avail1 * 24 // 100 + spare_hex)
        int_s = _clip_to_cells(readout.int_text, int_cap)
        bin_cap = max(8, avail1 - cell_len(hex_s) - cell_len(int_s))
        bin_s = _clip_to_cells(readout.bool_bin_text, bin_cap)

        # Line 2: "ASCII <a> · UTF-8 <u>" -> fixed chrome = 15 cells
        avail2 = max(24, budget - 15)
        asc_cap = max(10, avail2 // 2)
        asc_s = _clip_to_cells(readout.ascii_text, asc_cap)
        utf_cap = max(10, avail2 - cell_len(asc_s))
        utf_s = _clip_to_cells(readout.utf8_text or "--", utf_cap)

        out = Text()
        out.append("Hex ", style=DGRAY)
        out.append(hex_s, style=VALUE)
        out.append(" · Int ", style=DGRAY)
        out.append(int_s, style=CYAN)
        out.append(" · Bin ", style=DGRAY)
        out.append(bin_s, style=VALUE)
        out.append("\n")
        out.append("ASCII ", style=DGRAY)
        out.append(asc_s, style=VALUE)
        out.append(" · UTF-8 ", style=DGRAY)
        out.append(utf_s, style=VALUE)
        return out

    def _sync_pill_labels(self, compact: bool) -> None:
        self.set_class(compact, "-compact-pills")
        endian_tok = "LE" if self._byte_order == "little" else "BE"
        labels = {
            "patch_raw_pill_hex": "Hex",
            "patch_raw_pill_int": "Int",
            "patch_raw_pill_bool": "Bool",
            "patch_raw_pill_ascii": "ASC" if compact else "ASCII",
            "patch_raw_pill_utf": "UTF" if compact else "UTF-8",
            "patch_raw_pill_endian": endian_tok,
            "patch_raw_pill_stage": "Stage" if compact else "Stage Overwrite",
            "patch_raw_pill_back": "Back" if compact else "Back to Sheet",
        }
        for pill_id, text in labels.items():
            pill = self.query_one(f"#{pill_id}", _RawModePill)
            pill.update(text)
        for kind_name, pill_id in (
            ("hex", "patch_raw_pill_hex"),
            ("int", "patch_raw_pill_int"),
            ("bool", "patch_raw_pill_bool"),
            ("ascii", "patch_raw_pill_ascii"),
            ("utf", "patch_raw_pill_utf"),
        ):
            self.query_one(f"#{pill_id}").set_class(
                self._typeover_kind == kind_name, "-pill-active"
            )

    def _refresh_preview(self) -> Union[RawPackResult, TypeOverResult]:
        """Pack current inputs and repaint context, mode bar, verdict, byte map, and 5-base readout."""
        width = self.content_region.width or self.size.width
        compact = 0 < width < 92
        endian_tok = "LE" if self._byte_order == "little" else "BE"

        if self._symbol_ctx is not None:
            ctx = self._symbol_ctx
            self._sync_pill_labels(compact)
            val_text = self.query_one("#patch_raw_value_input", Input).value
            off_text = self.query_one("#patch_raw_offset_input", Input).value
            result = pack_typeover(
                ctx["symbol"],
                ctx["address"],
                ctx["span_length"],
                ctx["base_bytes"],
                val_text,
                kind=self._typeover_kind,
                offset_text=off_text,
                byte_order=self._byte_order,
                elem_width=ctx["elem_width"],
                signed=ctx["signed"],
                image_bytes=ctx["image_bytes"],
                existing_ranges=ctx["existing_ranges"],
            )

            ctx_line = Text()
            ctx_line.append(result.display_symbol, style=f"bold {PURPLE}")
            ctx_line.append(" · ", style=DGRAY)
            ctx_line.append(result.address_text, style=CYAN)
            ctx_line.append(f" · {result.span_length} B · ", style=DGRAY)
            ctx_line.append(endian_tok, style=f"bold {CYAN}")
            if any(b is None for b in ctx["image_bytes"]):
                ctx_line.append(" · no image", style=YELLOW)
            self.query_one("#patch_raw_context_text", Static).update(ctx_line)

            verdict = Text()
            if result.ok:
                written_n = len(result.written_bytes)
                kept_n = result.span_length - written_n
                end_off = result.offset + written_n - 1
                span_lbl = (
                    f"+{result.offset}"
                    if written_n == 1
                    else f"+{result.offset}..+{end_off}"
                )
                if result.partial_stage:
                    verdict.append(
                        f"! Slice {written_n} B @ 0x{result.stage_address:X} ({span_lbl}, address-only) · ",
                        style=f"bold {YELLOW}",
                    )
                else:
                    verdict.append(
                        f"✓ Ready · {written_n} B ({span_lbl}), {kept_n} B kept · ",
                        style=f"bold {GREEN}",
                    )
                preview_hex = (
                    result.bytes_hex
                    if len(result.bytes_hex) <= 28
                    else result.bytes_hex[:27] + "…"
                )
                verdict.append(preview_hex, style=VALUE)
            elif (
                not val_text
                and not self._submit_attempted
                and not (result.error or "").startswith(
                    ("Offset", "Invalid offset", "Overlaps")
                )
            ):
                avail = max(1, result.span_length - result.offset)
                verdict.append(
                    f"Type {self._typeover_kind} at +{result.offset} ({avail} B avail) · Enter stage · Esc sheet",
                    style=DGRAY,
                )
            else:
                verdict.append(
                    f"✗ {_sanitize_raw_token(result.error or 'Invalid overwrite', 96)}",
                    style=RED,
                )
            self.query_one("#patch_raw_verdict", Static).update(verdict)
            self.query_one("#patch_raw_mem_preview", Static).update(result.byte_map)
            five_width = width if width > 0 else 74
            self.query_one("#patch_raw_five_base", Static).update(
                self._render_five_base_lines(result.five_base, five_width)
            )
            return result

        addr_val = self.query_one("#patch_raw_addr_input", Input).value
        val_text = self.query_one("#patch_raw_value_input", Input).value
        raw_res = pack_raw_target(
            addr_val,
            val_text,
            kind=self._kind,
            byte_order=self._byte_order,
            mem_map=self._mem_map,
        )
        mode = Text()
        mode.append("Type ", style=DGRAY)
        mode.append(self._kind, style=f"bold {PURPLE}")
        mode.append(" [Alt+T] · ", style=DGRAY)
        mode.append("Endian ", style=DGRAY)
        mode.append(endian_tok, style=f"bold {CYAN}")
        mode.append(" [Alt+E]", style=DGRAY)
        if raw_res.word_hex:
            mode.append(" · Word ", style=DGRAY)
            mode.append(raw_res.word_hex, style=VALUE)
        if width == 0 or width >= 78:
            mode.append(" · Enter stage · Alt+R sheet", style=DGRAY)
        self.query_one("#patch_raw_detached_mode", Static).update(mode)

        verdict = Text()
        if raw_res.ok:
            if raw_res.out_of_range:
                verdict.append(
                    f"Out of image ({raw_res.in_image_count}/{len(raw_res.packed)} B in image) · ",
                    style=f"bold {YELLOW}",
                )
            else:
                verdict.append(f"Ready · {len(raw_res.packed)} B -> ", style=f"bold {GREEN}")
            preview_hex = (
                raw_res.bytes_hex
                if len(raw_res.bytes_hex) <= 44
                else raw_res.bytes_hex[:43] + "…"
            )
            verdict.append(preview_hex, style=VALUE)
        elif not addr_val.strip() and not val_text.strip():
            verdict.append(
                "Type target address (0x...) and payload, then press Enter to stage.",
                style=DGRAY,
            )
        else:
            verdict.append(
                _sanitize_raw_token(raw_res.error or "Invalid raw target", 96),
                style=RED,
            )
        self.query_one("#patch_raw_verdict", Static).update(verdict)

        mem_box = Text()
        if raw_res.was_slice.plain:
            mem_box.append_text(raw_res.was_slice)
            mem_box.append("\n")
            mem_box.append_text(raw_res.now_slice)
        elif self._mem_map is None:
            mem_box.append("No image loaded — memory context unavailable.", style=DGRAY)
        else:
            mem_box.append("Enter an address to inspect 16-byte S19 context.", style=DGRAY)
        self.query_one("#patch_raw_mem_preview", Static).update(mem_box)
        return raw_res

    def submit_current(self) -> bool:
        """Validate and submit the active Whole-Bytes Type-Over or detached raw target (F-1, F-2, F-14)."""
        self._submit_attempted = True
        result = self._refresh_preview()
        if self._symbol_ctx is not None:
            if not isinstance(result, TypeOverResult) or not result.ok:
                return False
            self._submit_attempted = False
            self.post_message(
                self.SymbolTypeOverSubmitted(
                    symbol=self._symbol_ctx["symbol"],
                    address=self._symbol_ctx["address"],
                    span_length=self._symbol_ctx["span_length"],
                    offset=result.offset,
                    written_bytes=result.written_bytes,
                    kind=result.overwrite_kind,
                )
            )
            return True
        if isinstance(result, RawPackResult) and result.ok and result.address is not None:
            self._submit_attempted = False
            self.post_message(
                self.RawTargetSubmitted(
                    address=result.address,
                    address_text=result.address_text,
                    bytes_text=result.bytes_hex,
                    value_text="",
                )
            )
            return True
        return False

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id in (
            "patch_raw_addr_input",
            "patch_raw_value_input",
            "patch_raw_offset_input",
        ):
            event.stop()
            self._submit_attempted = False
            self._refresh_preview()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        iid = event.input.id or ""
        if iid == "patch_raw_addr_input":
            event.stop()
            self.query_one("#patch_raw_value_input", Input).focus()
            return
        if iid in ("patch_raw_value_input", "patch_raw_offset_input"):
            event.stop()
            self.submit_current()
            return


class _InspectorPane(Vertical):
    """Responsive landing pane notifying PatchEditorPanel on settled resize (R-PF2-006)."""

    def on_resize(self, event: events.Resize) -> None:
        for ancestor in self.ancestors:
            handler = getattr(ancestor, "_on_inspector_resized", None)
            if callable(handler):
                handler()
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
        # R-PF2-001
        with Container(id="patch_workspace_split"):
            with Container(id="patch_sheet_win") as sheet_win:
                sheet_win.border_title = "STAGING SHEET"
                sheet_win.border_subtitle = "enter edit · ↑↓ row · Alt+R whole bytes"
                switcher = ContentSwitcher(initial="patch_sheet", id="patch_sheet_switcher")
                switcher.styles.height = "1fr"
                with switcher:
                    yield self._sheet
                    yield RawTargetPane(id="patch_raw_target_pane")
            with _InspectorPane(id="patch_inspector") as inspector:
                inspector.border_title = self._TABS[0][3]
                # R-PF2-005
                yield Static(
                    "",
                    id="patch_drawer_breadcrumb",
                    markup=False,
                )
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
        splits = self.query("#patch_workspace_split")
        drawer_open = bool(splits) and splits.first().has_class("-drawer-open")
        # R-PF2-006
        if drawer_open and ledger.content_region.width == 0:
            if self._layout is not None:
                self._layout = self._layout._replace(strip_bytes=self._live_strip_bytes())
            self._render_before_after_card()
            self._refresh_ribbon()
            return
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
