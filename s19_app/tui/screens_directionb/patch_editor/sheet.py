"""s19_app.tui.screens_directionb.patch_editor.sheet - the StagingSheet widget (batch-103 Inc 8, interface I-8.4).

The widget paints the rows of the model in ``definition_sheet`` (pure, no toolkit) and owns the
selection, the row window, the pending formula text and the formula bar. Inc 9 subclasses it and
overrides only the methods named in I-8.4; every repaint goes through ``_paint``.
"""
from __future__ import annotations

from collections import deque
from dataclasses import replace
from typing import Mapping, Optional, Sequence

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.widgets import Button, Input, Label, Static, TextArea

from ...definition_sheet import (
    GRID_WIDTH,
    StagedOverlay,
    build_row,
    clip,
    formula_fill,
    formula_tail,
    name_echo,
    ops_for,
    plain,
    row_window,
)
from ...insight_style import CYAN, DGRAY, PURPLE, RED, VALUE
from ...os_clipboard_input import OsClipboardInput
from ...patch_four_base import (
    _matrix_scrub,
    decode_base_input,
    delta_lines,
    fit_v2_widths as sheet_widths,
    four_base_for_row,
    render_diff_matrix,
    render_memory_context,
    v2_detail_lines as detail_lines,
    v2_header_line as header_line,
    v2_header_rule as header_rule,
    v2_row_line as row_line,
)

#: The longest formula text (R-PE-DEF.42); the input refuses an insert that would pass it.
FORMULA_MAX = 4096

_NO_A2L = "Load an A2L file to edit parameters by definition."
_NO_ROWS = "No parameters on this page: type a filter above."
_NO_STAGED_ROWS = "No staged parameters yet — edit a row or press Alt+G to show all."

_FALLBACK_WIDTH = 118
_FALLBACK_HEIGHT = 20


class _SheetBody(Static, can_focus=True):
    """The focusable body: the header line, the row window and the detail under the selected row."""

    def on_resize(self, event: events.Resize) -> None:
        for ancestor in self.ancestors:
            if isinstance(ancestor, StagingSheet):
                ancestor._paint()
                return


class StagingSheet(Vertical):
    """One sheet row per picker-page parameter, a detail under the selected row and a formula bar.

    Summary:
        ``show_page`` and ``set_document`` rebuild the rows (never an A2L describe: the picker's
        population describe is passed in); up/down move the selection, Enter focuses the formula
        input, left/right choose an enum entry, Enter in the input posts ``StageRequested``.
    """

    DEFAULT_CSS = """
    StagingSheet { height: 1fr; layout: horizontal; }
    StagingSheet > #v2_left_col { width: 1fr; height: 1fr; }
    StagingSheet #patch_sheet_grid {
        height: 1fr; overflow-x: hidden; overflow-y: hidden;
    }
    #patch_sheet_grid > #patch_sheet_body { height: 1fr; width: 100%; }
    StagingSheet #patch_sheet_bar { display: none; height: 1; }
    StagingSheet #patch_sheet_name { width: auto; max-width: 28; }
    StagingSheet #patch_sheet_label { width: auto; padding: 0 1; }
    StagingSheet #patch_sheet_input { width: 1fr; height: 1; border: none; padding: 0 1; }
    #patch_sheet_input > .input--placeholder { color: $text-muted; }
    StagingSheet #patch_sheet_tail { width: 1fr; height: 1; }
    StagingSheet > #v2_right_pane {
        width: 46%; max-width: 68; height: 1fr; padding: 0 1;
        scrollbar-size-vertical: 1; scrollbar-size-horizontal: 0;
    }
    StagingSheet #v2_hdr { height: auto; }
    StagingSheet #v2_diff_matrix { height: auto; margin-bottom: 0; }
    StagingSheet .v2-field-row { height: 1; }
    StagingSheet .v2-flbl { width: 7; height: 1; }
    StagingSheet .v2-inp { width: 1fr; height: 1; border: none; padding: 0 1; }
    StagingSheet .v2-was { display: none; width: auto; max-width: 14; height: 1; padding-left: 1; }
    StagingSheet #v2_verdict { height: auto; margin-top: 0; }
    StagingSheet #v2_mem { height: auto; margin-top: 0; margin-bottom: 1; }
    StagingSheet #v2_btns { dock: bottom; height: 1; margin-top: 0; }
    StagingSheet .v2-btn { height: 1; min-width: 7; border: none; padding: 0; margin-right: 1; }
    StagingSheet #v2_btns.-narrow-btns .v2-btn { min-width: 4; padding: 0; margin-right: 0; }
    StagingSheet #v2_btn_snap { margin-right: 0; }
    """

    BINDINGS = [
        Binding("up", "move(-1)", "Row up", show=False),
        Binding("down", "move(1)", "Row down", show=False),
        Binding("enter", "edit", "Edit", show=False),
        Binding("left", "choose(-1)", "Previous entry", show=False),
        Binding("right", "choose(1)", "Next entry", show=False),
        Binding("home", "scroll_grid('home')", "Grid start", show=False),
        Binding("end", "scroll_grid('end')", "Grid end", show=False),
        Binding("alt+p", "focus_base('phys')", "Focus Phys", show=False),
        Binding("alt+d", "focus_base('dec')", "Focus Dec", show=False),
        Binding("alt+x", "focus_base('hex')", "Focus Hex", show=False),
        Binding("alt+u", "focus_base('utf')", "Focus UTF-8", show=False),
        Binding("alt+n", "snap_precision", "Snap nearest", show=False),
        Binding("delete", "unstage_selected", "Unstage", show=False),
    ]

    #: Class-level defaults keep ``StagingSheet.__new__`` unit tests safe.
    _staged_only_empty_hint: bool = False
    _staged_only_empty_msg: Optional[str] = None
    _entry_records: Optional[list[tuple[int, int, Optional[str]]]] = None
    _v2_base_error_msg: Optional[str] = None
    _v2_base_error_base: Optional[str] = None

    @property
    def _v2_base_error(self) -> Optional[str]:
        """Current secondary-base decode error message, if any."""
        return self._v2_base_error_msg

    @_v2_base_error.setter
    def _v2_base_error(self, value: Optional[str]) -> None:
        # R-PF1-004
        self._v2_base_error_msg = value
        if value is None:
            self._v2_base_error_base = None

    class StageRequested(Message):
        """Enter in the formula input: stage ``text`` for the row ``name``."""

        def __init__(self, name: str, text: str) -> None:
            super().__init__()
            self.name = name
            self.text = text

    class SelectionChanged(Message):
        """The selected row is now the one named ``name``."""

        def __init__(self, name: str) -> None:
            super().__init__()
            self.name = name

    class UnstageRequested(Message):
        """Unstage every staged entry covering ``name``'s declared byte span."""

        def __init__(self, name: str, address: int, byte_length: int) -> None:
            super().__init__()
            self.name = name
            self.address = address
            self.byte_length = byte_length

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.rows: list = []
        self.selected = 0
        self.top = 0
        self.pending: dict[str, str] = {}
        self.a2l_data: Optional[dict] = None
        self.states: dict[str, object] = {}
        self._image: Optional[Mapping[int, int]] = None
        self._entries: list = []
        self._entry_records: Optional[list[tuple[int, int, Optional[str]]]] = None
        self._overlay = StagedOverlay(None, ())
        self._previews: dict = {}
        self._programmatic: deque = deque()
        self._body: Optional[_SheetBody] = None
        self._grid: Optional[Container] = None
        self._input: Optional[OsClipboardInput] = None
        self._name_label: Optional[Label] = None
        self._label_label: Optional[Label] = None
        self._tail: Optional[Static] = None
        self._v2_dec: Optional[OsClipboardInput] = None
        self._v2_hex: Optional[OsClipboardInput] = None
        self._v2_utf: Optional[OsClipboardInput] = None
        self._v2_syncing: bool = False
        self._v2_base_error_msg: Optional[str] = None
        self._v2_base_error_base: Optional[str] = None
        self._v2_force_sync: bool = False
        self._staged_only_empty_hint: bool = False
        self._staged_only_empty_msg: Optional[str] = None

    # ------------------------------------------------------------------
    # Composition and lifecycle
    # ------------------------------------------------------------------

    def compose(self) -> ComposeResult:
        self._body = _SheetBody(Text(""), id="patch_sheet_body")
        self._name_label = Label(Text(""), id="patch_sheet_name")
        self._label_label = Label(Text(""), id="patch_sheet_label")
        self._input = OsClipboardInput(
            max_length=FORMULA_MAX, id="patch_sheet_input", classes="v2-inp", compact=True
        )
        self._tail = Static(Text(""), id="patch_sheet_tail", markup=False)
        self._grid = Container(self._body, id="patch_sheet_grid")
        self._v2_dec = OsClipboardInput(
            id="v2_inp_dec", classes="v2-inp", compact=True, max_length=16384
        )
        self._v2_hex = OsClipboardInput(
            id="v2_inp_hex", classes="v2-inp", compact=True, max_length=16384
        )
        self._v2_utf = OsClipboardInput(
            id="v2_inp_utf", classes="v2-inp", compact=True, max_length=FORMULA_MAX
        )

        with Vertical(id="v2_left_col"):
            yield self._grid
            with Horizontal(id="patch_sheet_bar"):
                yield self._name_label
                yield self._label_label
                yield self._tail

        delta = Static("", id="v2_delta", markup=False)
        delta.display = False
        snap_btn = Button("Snap", id="v2_btn_snap", classes="v2-btn", compact=True)
        snap_btn.display = False

        was_phys = Static("", id="v2_was_phys", classes="v2-was", markup=False)
        was_dec = Static("", id="v2_was_dec", classes="v2-was", markup=False)
        was_hex = Static("", id="v2_was_hex", classes="v2-was", markup=False)
        was_utf = Static("", id="v2_was_utf", classes="v2-was", markup=False)
        for hidden_was in (was_phys, was_dec, was_hex, was_utf):
            hidden_was.display = False

        with VerticalScroll(id="v2_right_pane", can_focus=False):
            yield Static("", id="v2_hdr", markup=False)
            yield delta
            yield Static("", id="v2_diff_matrix", markup=False)
            with Horizontal(classes="v2-field-row"):
                yield Label("Phys", id="v2_lbl_phys", classes="v2-flbl -active")
                yield self._input
                yield was_phys

            with Horizontal(classes="v2-field-row"):
                yield Label("Dec", id="v2_lbl_dec", classes="v2-flbl")
                yield self._v2_dec
                yield was_dec

            with Horizontal(classes="v2-field-row"):
                yield Label("Hex", id="v2_lbl_hex", classes="v2-flbl")
                yield self._v2_hex
                yield was_hex

            with Horizontal(classes="v2-field-row"):
                yield Label("UTF-8", id="v2_lbl_utf", classes="v2-flbl")
                yield self._v2_utf
                yield was_utf

            yield Static("", id="v2_verdict", markup=False)
            yield Static("", id="v2_mem", markup=False)
            with Horizontal(id="v2_btns"):
                yield Button("Stage", id="v2_btn_stage", classes="v2-btn -stage", compact=True)
                yield Button("Revert", id="v2_btn_revert", classes="v2-btn", compact=True)
                yield snap_btn

    def on_mount(self) -> None:
        self._fill_input()
        self._paint()

    @property
    def selected_name(self) -> Optional[str]:
        row = self._row()
        return row.name if row is not None else None

    # ------------------------------------------------------------------
    # Page and document
    # ------------------------------------------------------------------

    def show_page(
        self,
        names: Sequence[str],
        definitions: Mapping[str, object],
        a2l_data: Optional[dict],
        image: Optional[Mapping[int, int]],
    ) -> None:
        """Rebuild the rows of one picker page from the picker's own describe (0 describes)."""
        before = self.selected_name
        self.a2l_data = a2l_data
        self._image = image
        self._overlay = StagedOverlay(image, self._entries)
        self._previews = {}
        self._v2_base_error = None
        self._v2_force_sync = True
        rows = []
        if a2l_data is not None:
            for name in names:
                definition = definitions.get(name)
                if definition is not None:
                    rows.append(build_row(definition, a2l_data, image, self._overlay))
        self.rows = rows
        shown = {row.name for row in rows}
        self.pending = {k: v for k, v in self.pending.items() if k in shown}
        index = next((i for i, row in enumerate(rows) if row.name == before), 0)
        self.selected = index
        self.top = 0
        self._fit_window()
        self._fill_input()
        self._paint()
        self._announce()

    def set_entry_records(
        self, records: Sequence[tuple[int, int, Optional[str]]]
    ) -> None:
        """Cache ``(address, byte_length, symbol)`` entry metadata for ``_row_is_staged`` (R-PUX1-005, F-13)."""
        self._entry_records = [
            (int(addr), int(length), sym if isinstance(sym, str) else None)
            for addr, length, sym in records
        ]

    def set_document(
        self,
        entries: Sequence[tuple[int, Sequence[int]]],
        image: Optional[Mapping[int, int]],
    ) -> None:
        """Rebuild every row's current and staged state over the new document, same definitions."""
        self._entries = [(address, tuple(data)) for address, data in entries]
        if self._entry_records is not None:
            if len(self._entry_records) != len(self._entries) or any(
                rec[0] != addr or rec[1] != len(data)
                for rec, (addr, data) in zip(self._entry_records, self._entries)
            ):
                self._entry_records = None
        self._image = image
        self._overlay = StagedOverlay(image, self._entries)
        self._previews = {}
        self._v2_base_error = None
        self._v2_force_sync = True
        if self.rows:
            self.rows = [
                build_row(row.definition, self.a2l_data, image, self._overlay)
                for row in self.rows
            ]
        self._fit_window()
        self._fill_input()
        self._paint()

    def set_staged_only_empty_hint(
        self, active: bool, message: Optional[str] = None
    ) -> None:
        """Toggle staged-only empty-sheet copy while keeping ``_NO_A2L`` precedence (R-PUX1-004)."""
        self._staged_only_empty_hint = bool(active)
        self._staged_only_empty_msg = message if active else None
        if (
            getattr(self, "_body", None) is not None
            and getattr(self, "_is_mounted", False)
            and not getattr(self, "rows", ())
        ):
            self._paint()

    def select_by_name(self, name: str, focus_body: bool = True) -> bool:
        """Select the row matching ``name`` if present and optionally focus ``#patch_sheet_body``."""
        index = next((i for i, row in enumerate(self.rows) if row.name == name), None)
        if index is None:
            return False
        self._select(index)
        if focus_body and self._body is not None and self._body.is_mounted:
            self._body.focus()
        return True

    # ------------------------------------------------------------------
    # Selection
    # ------------------------------------------------------------------

    def action_move(self, delta: int) -> None:
        """Select the row ``delta`` below (negative: above); no wrap."""
        if self._input_has_focus() or not self.rows:
            return
        self._select(min(len(self.rows) - 1, max(0, self.selected + int(delta))))

    def select_after(self, name: str) -> None:
        """Drop ``name``'s pending text; select the row after it and select text if a base input holds focus."""
        self.pending.pop(name, None)
        self._previews.pop(name, None)
        index = next((i for i, row in enumerate(self.rows) if row.name == name), None)
        if index is None:
            self._fill_input()
            self._paint()
            return
        self._select(min(len(self.rows) - 1, index + 1))
        if self.is_attached:
            focused = self.app.focused
            if focused is not None and focused in self._base_inputs() and not focused.disabled:
                focused.action_select_all()

    def _select(self, index: int) -> None:
        before = self.selected_name
        self.selected = index
        self._v2_base_error = None
        self._v2_force_sync = True
        self._fit_window()
        self._fill_input()
        self._paint()
        if self.selected_name != before:
            self._announce()

    def _announce(self) -> None:
        name = self.selected_name
        if name is not None and self.is_mounted:
            self.post_message(self.SelectionChanged(name))

    # ------------------------------------------------------------------
    # Editing
    # ------------------------------------------------------------------

    def action_edit(self) -> None:
        """Enter on the body: focus the formula input (a row with an editor only)."""
        row = self._row()
        if self._input_has_focus() or row is None or self._input is None:
            return
        if ops_for(row.kind).editable(row.definition):
            self._input.disabled = False
            self._input.focus()

    def action_choose(self, delta: int) -> None:
        """Enum rows: the previous or next table entry as the formula text (no wrap)."""
        row = self._row()
        if self._input_has_focus() or row is None or row.kind != "enum":
            return
        texts = [entry.text for entry in row.definition.enum_entries]
        if not texts:
            return
        here = formula_fill(row, self.pending.get(row.name))
        if here in texts:
            index = texts.index(here)
        else:
            value = getattr(row.current, "value", None)
            index = texts.index(value) if value in texts else -1
        target = texts[min(len(texts) - 1, max(0, index + int(delta)))]
        self._set_formula_text(row, target[:FORMULA_MAX])
        self._set_input_value(formula_fill(row, self.pending.get(row.name)))
        self._paint()

    def on_resize(self, event: events.Resize) -> None:
        """A width-only resize leaves the body at 143 x h and sends it no event: repaint here."""
        self._paint()

    def action_scroll_grid(self, where: str) -> None:
        """Home / End: scroll the grid to its first or last view position, with no animation."""
        if self._grid is None:
            return
        x = 0 if where == "home" else max(0, GRID_WIDTH - self._view_width())
        self._grid.scroll_to(x=x, animate=False, immediate=True)

    def on_input_changed(self, event: Input.Changed) -> None:
        event.stop()
        if self._v2_syncing:
            return
        iid = event.input.id or ""
        if iid in ("v2_inp_dec", "v2_inp_hex", "v2_inp_utf"):
            row = self._row()
            if row is None:
                return
            base = iid.replace("v2_inp_", "")
            self._v2_base_error_base = base
            self._on_secondary_base_input(row, event.value, base)
            if self._v2_base_error is None:
                self._v2_base_error_base = None
            return
        if self._programmatic and self._programmatic[0] == event.value:
            self._programmatic.popleft()
            return
        row = self._row()
        if row is None:
            return
        self._v2_base_error = None
        self._v2_base_error_base = None
        self._set_formula_text(row, event.value)
        self._paint()

    def action_focus_base(self, base: str) -> None:
        """Panel-local Alt+P/D/X/U shortcut to focus and select a base input (R-PE-V2.21)."""
        self._focus_base(base)

    def _focus_base(self, base: str) -> bool:
        """Enable, focus, and select all text in the target base input for editable rows (R-PE-V2.21)."""
        row = self._row()
        if row is None or not ops_for(row.kind).editable(row.definition):
            return False
        target = {
            "phys": self._input,
            "dec": self._v2_dec,
            "hex": self._v2_hex,
            "utf": self._v2_utf,
        }.get(base)
        if target is None or not target.is_mounted:
            return False
        target.disabled = False
        target.focus()
        target.action_select_all()
        return True

    def action_snap_precision(self) -> None:
        """Alt+N / Snap button: replace refused scalar text with nearest representable candidate (R-PE-V2.17)."""
        row = self._row()
        if row is None or self._input is None:
            return
        pair = four_base_for_row(
            row,
            self._preview_of(row),
            self.states.get(row.name),
            live_draft=self._live_bench_draft(row),
            a2l_data=self.a2l_data,
        )
        cand = pair.snap_candidate
        if not cand:
            return
        self._v2_base_error = None
        self._v2_force_sync = True
        self._set_formula_text(row, cand)
        self._set_input_value(cand)
        self._input.disabled = False
        self._input.focus()
        self._paint()

    def _live_bench_draft(self, row) -> Optional[str]:
        """Base stub for unsaved bench draft text (overridden on ArrayBenchSheet, R-PE-V2.19)."""
        return None

    def _on_secondary_base_input(self, row, value: str, base: str) -> None:
        """Decode secondary-base input for a scalar/text row (overridden on ArrayBenchSheet)."""
        phys_text, err = decode_base_input(row, value, base, a2l_data=self.a2l_data)
        if err is not None:
            self._v2_base_error = err
            self._v2_base_error_base = base
            self._paint()
            return
        self._v2_base_error = None
        self._v2_base_error_base = None
        self._on_secondary_base_changed(row, phys_text)

    def _on_secondary_base_changed(self, row, phys_text: str) -> None:
        """Apply a valid decoded secondary-base value into the row's pending formula text."""
        self._set_formula_text(row, phys_text)
        self._set_input_value(phys_text)
        self._paint()

    def _submit_active_row(self) -> None:
        """Post the active row's stage/apply message unless a secondary-base decode error blocks it."""
        if self._v2_base_error is not None:
            return
        row = self._row()
        if row is None or self._input is None:
            return
        ops = ops_for(row.kind)
        if ops.editable(row.definition):
            self.post_message(ops.submit(row.name, self._input.value))

    def _stage_button_pressed(self) -> None:
        """Handle clicking ``#v2_btn_stage`` (overridden on ArrayBenchSheet for bench staging)."""
        self._submit_active_row()

    def _revert_button_pressed(self) -> None:
        """Handle clicking ``#v2_btn_revert`` (overridden on ArrayBenchSheet to clear bench edits)."""
        self._on_formula_escape()

    def _row_is_staged(self, row: object) -> bool:
        """True when ``row`` has an unstage-eligible staged entry matching ChangeService.unstage_span (R-PUX1-005, F-13)."""
        if row is None:
            return False
        records = getattr(self, "_entry_records", None)
        entries = getattr(self, "_entries", None)
        if records is None and not entries:
            return bool(getattr(row, "is_staged", False))
        definition = getattr(row, "definition", None)
        if definition is None:
            return False
        address = getattr(definition, "address", None)
        byte_length = getattr(definition, "byte_length", None)
        if (
            isinstance(address, bool)
            or not isinstance(address, int)
            or address < 0
            or isinstance(byte_length, bool)
            or not isinstance(byte_length, int)
            or byte_length <= 0
        ):
            return False
        end = address + byte_length
        raw_name = getattr(row, "name", None)
        norm_sym = (
            raw_name.strip().lower()
            if isinstance(raw_name, str) and raw_name.strip()
            else None
        )
        candidate_records: Sequence[tuple[int, int, Optional[str]]] = (
            records
            if records is not None
            else [(addr, len(data), None) for addr, data in (entries or ())]
        )
        for low, data_len, raw_esym in candidate_records:
            if isinstance(low, bool) or not isinstance(low, int) or low < 0:
                continue
            if isinstance(data_len, bool) or not isinstance(data_len, int) or data_len <= 0:
                continue
            high = low + data_len
            entry_sym = (
                raw_esym.strip().lower()
                if isinstance(raw_esym, str) and raw_esym.strip()
                else None
            )
            symbol_matches = norm_sym is not None and entry_sym == norm_sym
            overlaps = high > address and low < end
            contained = low >= address and high <= end
            no_conflict = entry_sym is None or symbol_matches
            if (symbol_matches and overlaps) or (contained and no_conflict):
                return True
        return False

    def _has_pending_draft(self, row: object) -> bool:
        """True when ``row`` holds local unsaved scalar, base-error, or bench draft state."""
        if row is None:
            return False
        if getattr(self, "_v2_base_error", None) is not None:
            return True
        if bool(getattr(self, "_inline_editing", False)):
            return True
        name = getattr(row, "name", None)
        if name is None:
            return False
        pending = getattr(self, "pending", None)
        if pending and name in pending:
            if getattr(row, "kind", None) in ("array", "curve", "map"):
                if str(pending.get(name, "")).strip():
                    return True
            else:
                return True
        pending_operands = getattr(self, "_pending_bench_operands", None)
        if pending_operands and name in pending_operands:
            return True
        dirty_inputs = getattr(self, "_bench_input_dirty", None)
        if dirty_inputs and name in dirty_inputs:
            return True
        states = getattr(self, "states", None)
        state = states.get(name) if states else None
        if state is not None:
            if getattr(state, "edit", None) or getattr(state, "axis_edit", None):
                return True
        return False

    def _sync_revert_button_label(self, row: object) -> str:
        """Set ``#v2_btn_revert`` label to Discard, Unstage, or Revert and return it."""
        if row is None:
            label = "Revert"
        elif self._has_pending_draft(row):
            label = "Discard"
        elif self._row_is_staged(row):
            label = "Unstage"
        else:
            label = "Revert"
        if getattr(self, "_is_mounted", False):
            for btn in self.query("#v2_btn_revert"):
                if str(btn.label) != label:
                    btn.label = label
                    btn.refresh(layout=True)
        return label

    def _is_sheet_active(self) -> bool:
        """True when this sheet is visible on the active screen (panel/modal guard)."""
        if not self.is_attached:
            return True
        if self.region.area <= 0:
            return False
        try:
            if not self.screen.is_active:
                return False
        except Exception:
            return False
        for anc in self.ancestors_with_self:
            if anc.has_class("hidden") or not anc.display:
                return False
            check = getattr(anc, "_is_panel_active", None)
            if callable(check) and not check():
                return False
        return True

    def _clear_row_draft(self, name: str) -> None:
        """Drop any residual local scalar or bench draft for ``name`` before unstaging."""
        self._v2_base_error = None
        pending = getattr(self, "pending", None)
        if isinstance(pending, dict):
            pending.pop(name, None)
        previews = getattr(self, "_previews", None)
        if isinstance(previews, dict):
            previews.pop(name, None)
        pending_ops = getattr(self, "_pending_bench_operands", None)
        if isinstance(pending_ops, dict):
            pending_ops.pop(name, None)
        dirty_inputs = getattr(self, "_bench_input_dirty", None)
        if isinstance(dirty_inputs, set):
            dirty_inputs.discard(name)
        end_inline = getattr(self, "_end_inline_edit", None)
        if callable(end_inline):
            end_inline()
        states = getattr(self, "states", None)
        state = states.get(name) if isinstance(states, dict) else None
        if state is not None and (
            getattr(state, "edit", None) or getattr(state, "axis_edit", None)
        ):
            fields_to_clear: dict[str, object] = {
                "edit": {},
                "preview": None,
                "runs": (),
                "status": None,
            }
            if hasattr(state, "axis_edit"):
                fields_to_clear["axis_edit"] = {}
            if hasattr(state, "axis_undo"):
                fields_to_clear["axis_undo"] = ()
            if getattr(state, "job", None) == "preview":
                fields_to_clear["job"] = None
            states[name] = replace(state, **fields_to_clear)
            slot = getattr(self, "_slot", None)
            if isinstance(slot, list):
                self._slot = [item for item in slot if item != ("preview", name)]

    def action_unstage_selected(self, from_button: bool = False) -> bool:
        """Unstage the selected staged row or discard its local draft when triggered from button."""
        if not from_button:
            if bool(getattr(self, "_inline_editing", False)):
                return False
            if not self._is_sheet_active():
                return False
            if self.is_attached and isinstance(self.app.focused, (Input, TextArea)):
                return False
        row = self._row()
        if row is None:
            return False
        if from_button and self._has_pending_draft(row):
            self._revert_button_pressed()
            return False
        if not self._row_is_staged(row):
            if from_button:
                self._revert_button_pressed()
            return False
        definition = getattr(row, "definition", None)
        address = getattr(definition, "address", None)
        byte_length = getattr(definition, "byte_length", None)
        if (
            isinstance(address, bool)
            or not isinstance(address, int)
            or address < 0
            or isinstance(byte_length, bool)
            or not isinstance(byte_length, int)
            or byte_length <= 0
        ):
            return False
        self.post_message(self.UnstageRequested(row.name, address, byte_length))
        return True

    def _v2_pane_has_focus(self) -> bool:
        """True when focus sits inside ``#v2_right_pane`` (buttons or base inputs, R-BE.6b)."""
        if not self.is_attached:
            return False
        focused = self.app.focused
        if focused is None:
            return False
        if focused.id == "v2_right_pane":
            return True
        return any(getattr(anc, "id", None) == "v2_right_pane" for anc in focused.ancestors)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self._submit_active_row()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "v2_btn_stage":
            event.stop()
            self._stage_button_pressed()
        elif bid == "v2_btn_revert":
            event.stop()
            self.action_unstage_selected(from_button=True)
        elif bid == "v2_btn_snap":
            event.stop()
            self.action_snap_precision()

    def on_key(self, event: events.Key) -> None:
        if event.key == "escape" and self._input_has_focus():
            event.stop()
            event.prevent_default()
            self._on_formula_escape()

    def _on_formula_escape(self) -> None:
        """Escape in any base input or Revert button: clear pending edits and return focus to body."""
        self._v2_base_error = None
        self._v2_force_sync = True
        row = self._row()
        if row is not None:
            self.pending.pop(row.name, None)
            self._previews.pop(row.name, None)
        self._fill_input()
        if self._body is not None:
            self._body.focus()
        self._paint()

    def _set_formula_text(self, row, text: str) -> None:
        """The formula text becomes the row's pending text while it differs from the base text."""
        base = formula_fill(row, None)
        self._previews.pop(row.name, None)
        if text != base:
            self.pending[row.name] = text
        else:
            self.pending.pop(row.name, None)

    # ------------------------------------------------------------------
    # Painting
    # ------------------------------------------------------------------

    def _paint(self) -> None:
        """The one repaint entry: the body (row window) and the formula bar."""
        if self._body is None or not self.is_mounted:
            return
        width = self._view_width()
        row = self._row()
        if row is None:
            if self.a2l_data is None:
                empty_text = Text(_NO_A2L, no_wrap=True)
            elif self._staged_only_empty_hint:
                empty_text = Text(
                    self._staged_only_empty_msg or _NO_STAGED_ROWS,
                    no_wrap=False,
                )
            else:
                empty_text = Text(_NO_ROWS, no_wrap=True)
            self._body.update(empty_text)
            self._paint_bar(None, width)
            self._paint_v2_pane(None, None)
            return
        _, room = self._detail_geometry()
        visible = room + 1
        widths = sheet_widths(width)
        preview = self._preview_of(row)
        detail = detail_lines(row, preview, width, self.states.get(row.name), room)
        self.top, painted = row_window(self.selected, self.top, visible, len(detail))
        detail = detail[:painted]
        need = 1 + painted
        lines = [header_line(widths), header_rule(widths)]
        last = min(len(self.rows) - 1, self.top + visible - need)
        for position in range(self.top, last + 1):
            item = self.rows[position]
            shown = position == self.selected
            lines.append(
                row_line(
                    item,
                    widths,
                    shown,
                    self.pending.get(item.name),
                    self._preview_of(item),
                    self.states.get(item.name),
                    odd=bool(position % 2),
                )
            )
            if shown:
                lines.extend(detail)
        body = Text("\n").join(lines)
        body.no_wrap = True
        body.overflow = "crop"
        self._body.update(body)
        self._paint_bar(row, width, preview)
        self._paint_v2_pane(row, preview)

    def _paint_v2_pane(self, row, preview) -> None:
        """Paint the right-hand V2 simultaneous 4-Base Live Editor and S19 memory context."""
        if not self.is_mounted:
            return
        if row is None:
            self._paint_delta([])
            for w in self.query("#v2_hdr"):
                w.update(Text("No parameter selected", style=DGRAY))
            for w in self.query("#v2_lbl_hex"):
                w.update("Hex")
            for btn in self.query("#v2_btn_snap"):
                btn.display = False
            for qid in ("#v2_diff_matrix", "#v2_was_phys", "#v2_was_dec", "#v2_was_hex", "#v2_was_utf", "#v2_verdict", "#v2_mem"):
                for w in self.query(qid):
                    w.update(Text(""))
                    if qid.startswith("#v2_was_"):
                        w.display = False
            self._v2_syncing = True
            try:
                if self._input is not None and self._input.is_mounted and self._input.placeholder != "":
                    self._input.placeholder = ""
                for inp in (self._v2_dec, self._v2_hex, self._v2_utf):
                    if inp is not None and inp.is_mounted:
                        with inp.prevent(Input.Changed):
                            inp.value = ""
                        inp.disabled = True
            finally:
                self._v2_syncing = False
            self._sync_revert_button_label(None)
            return

        state = self.states.get(row.name)
        pair = four_base_for_row(
            row,
            preview,
            state,
            live_draft=self._live_bench_draft(row),
            a2l_data=self.a2l_data,
        )

        pane_w = 36
        for pane in self.query("#v2_right_pane"):
            if pane.content_size.width > 10:
                pane_w = pane.content_size.width

        compact_vp = self.is_attached and self.app.size.height < 30
        addr_s = f"0x{pair.address:08X}" if pair.address is not None else "--------"
        clean_target = _matrix_scrub(pair.target_label, max_cells=128)
        clean_formula = _matrix_scrub(pair.formula, max_cells=128)
        hdr = Text(no_wrap=True, overflow="ellipsis")
        if compact_vp:
            # R-PF1-007
            short_addr = f"0x{pair.address:04X}" if pair.address is not None else "----"
            hdr.append(clip(clean_target, max(12, pane_w - 16)), style=f"bold {VALUE}")
            hdr.append(f" · {short_addr} · {pair.type_tag}", style=CYAN)
        else:
            hdr.append(clip(clean_target, max(16, pane_w)), style=f"bold {VALUE}")
            meta_parts = [addr_s, pair.type_tag]
            if pair.hex_word:
                meta_parts.append(f"Word {pair.hex_word}")
            meta_parts.append(clean_formula)
            meta_line = " · ".join(meta_parts)
            hdr.append(f"\n{clip(meta_line, max(16, pane_w))}", style=CYAN)
        for w in self.query("#v2_hdr"):
            w.update(hdr)
        self._paint_delta(delta_lines(row, self.pending.get(row.name), preview, state))

        lbl1 = "Phys"
        phys_hint = pair.phys_after
        if pair.bench_tool == "d":
            lbl1 = "+Δ op"
            phys_hint = f"+Δ operand ({pair.phys_after})"
        elif pair.bench_tool == "p":
            lbl1 = "×% op"
            phys_hint = f"×% operand ({pair.phys_after})"
        for w in self.query("#v2_lbl_phys"):
            w.update(lbl1)
        hex_lbl = "Hex"
        if row.kind != "text" and pair.byte_length > 1:
            hex_lbl = "Hex BE" if row.definition.byte_order == "big" else "Hex LE"
        for w in self.query("#v2_lbl_hex"):
            w.update(hex_lbl)
        if self._input is not None and self._input.is_mounted and self._input.placeholder != phys_hint:
            self._input.placeholder = phys_hint

        matrix_w = max(24, pane_w - (0 if compact_vp else 2))
        matrix_text = render_diff_matrix(
            pair,
            matrix_w,
            base_error=self._v2_base_error,
            error_base=getattr(self, "_v2_base_error_base", None),
            hex_label=hex_lbl,
            phys_label=lbl1,
        )
        for mat in self.query("#v2_diff_matrix"):
            mat.set_class(compact_vp, "-compact-matrix")
            mat.update(matrix_text)

        if self._v2_base_error is None:
            self._v2_syncing = True
            force = self._v2_force_sync
            self._v2_force_sync = False
            try:
                dec_val = pair.dec_input if pair.dec_input else pair.dec_after.split(" (")[0]
                hex_val = pair.hex_input if pair.hex_input else pair.hex_after.split(" …")[0]
                utf_val = (
                    pair.utf_input
                    if (row.kind == "text" or pair.utf_input)
                    else pair.utf_after.split(" (")[0].strip('"')
                )
                focused = self.app.focused if self.is_attached else None
                for inp, val in (
                    (self._v2_dec, dec_val),
                    (self._v2_hex, hex_val),
                    (self._v2_utf, utf_val),
                ):
                    if inp is not None and inp.is_mounted and (force or focused is not inp) and inp.value != val:
                        with inp.prevent(Input.Changed):
                            inp.value = val
            finally:
                self._v2_syncing = False

        def _was_line(before_s: str, after_s: str) -> Text:
            t = Text(no_wrap=True, overflow="ellipsis")
            if before_s != after_s:
                t.append("◆ ", style=f"bold {PURPLE}")
            t.append("was ", style=DGRAY)
            t.append(clip(before_s, 26), style=DGRAY)
            return t

        phys_was = (
            f"{pair.phys_before} → {pair.phys_after}"
            if pair.bench_tool in ("d", "p")
            else pair.phys_before
        )
        for qid, b_s, a_s in (
            ("#v2_was_phys", phys_was, pair.phys_after),
            ("#v2_was_dec", pair.dec_before, pair.dec_after),
            ("#v2_was_hex", pair.hex_before, pair.hex_after),
            ("#v2_was_utf", pair.utf_before, pair.utf_after),
        ):
            for w in self.query(qid):
                w.update(_was_line(b_s, a_s))
                w.display = False

        ver = Text()
        if self._v2_base_error is not None:
            ver.append(f"✗ {_matrix_scrub(self._v2_base_error, max_cells=128)}", style=f"bold {RED}")
        else:
            ver.append(pair.verdict_text, style=f"bold {pair.verdict_style}")
            ver.append(f" · {pair.delta_note}", style=DGRAY)
        for w in self.query("#v2_verdict"):
            w.update(ver)

        mem_lines = render_memory_context(pair, pane_w)
        for w in self.query("#v2_mem"):
            w.update(Text("\n").join(mem_lines))
        self._sync_action_buttons(pane_w, pair, row)

    def _sync_action_buttons(self, pane_w: int, pair, row) -> None:
        """Adapt Stage, Revert/Discard/Unstage, and Snap button labels to fit ``pane_w`` without right clip."""
        # R-PF1-006
        revert_label = self._sync_revert_button_label(row)
        usable_w = max(18, pane_w - 1)
        narrow_btns = usable_w < 28
        for btns_row in self.query("#v2_btns"):
            btns_row.set_class(narrow_btns, "-narrow-btns")
        wide_stage = usable_w >= 46
        stage_lbl = "Stage (Alt+S)" if wide_stage else "Stage"
        for btn in self.query("#v2_btn_stage"):
            if str(btn.label) != stage_lbl:
                btn.label = Text(stage_lbl)
                btn.refresh(layout=True)
        for btn in self.query("#v2_btn_snap"):
            if pair.snap_candidate and self._v2_base_error is None:
                stage_w = len(stage_lbl) + (1 if narrow_btns else 3)
                revert_w = len(revert_label) + (1 if narrow_btns else 3)
                rem = usable_w - (stage_w + revert_w)
                snap_budget = min(7, rem - 8)
                if snap_budget < 3 or narrow_btns:
                    snap_lbl = "Snap"
                else:
                    snap_lbl = f"Snap {clip(plain(pair.snap_candidate), snap_budget)}"
                btn.label = Text(snap_lbl)
                btn.display = True
            else:
                btn.display = False

    def _paint_delta(self, lines: list[Text]) -> None:
        """Write the Delta lines into ``#v2_delta``; with none, empty it and hide it so it reserves no row (R-PE-DEF.123)."""
        for w in self.query("#v2_delta"):
            w.update(Text("\n").join(lines) if lines else Text(""))
            w.display = bool(lines)

    def _paint_bar(self, row, width: int, preview=None) -> None:
        if self._name_label is None or self._label_label is None or self._tail is None:
            return
        if row is None:
            self._name_label.update(Text(""))
            self._label_label.update(Text(""))
            self._tail.update(Text(""))
            if self._input is not None:
                self._set_input_value("")
                self._disable_input()
            return
        ops = ops_for(row.kind)
        tail_width = self._tail.content_size.width or max(10, self.content_size.width or width)
        if ops.bar is not None:
            name_text, tail = ops.bar(row, self.states.get(row.name), tail_width)
        else:
            name_text, tail = name_echo(row.name), formula_tail(row, preview, tail_width)
        self._name_label.update(Text(plain(name_text), no_wrap=True, overflow="ellipsis"))
        self._label_label.update(Text(ops.label, no_wrap=True))
        self._tail.update(tail)

    def _preview_of(self, row):
        """The preview of a pending row's formula text (cached until the document or text changes)."""
        text = self.pending.get(row.name)
        if text is None:
            return None
        cached = self._previews.get(row.name)
        if cached is not None and cached[0] == text:
            return cached[1]
        ops = ops_for(row.kind)
        if not ops.editable(row.definition):
            return None
        preview = ops.preview(row.definition, self.a2l_data, text, self._overlay)
        self._previews[row.name] = (text, preview)
        return preview

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _view_width(self) -> int:
        """The grid scroller's visible content width (111 before the first layout)."""
        if self._grid is not None and self._grid.content_size.width > 0:
            return self._grid.content_size.width
        return _FALLBACK_WIDTH - 7

    def _detail_geometry(self) -> tuple[int, int]:
        """The (width, room) the selected row's detail is laid out for; one source for the paint,
        the window fit and the bench canvas (R-PE-BENCH.36)."""
        height = _FALLBACK_HEIGHT
        if self._body is not None and self._body.content_size.height > 0:
            height = self._body.content_size.height
        visible = max(1, height - 2)
        return self._view_width() - 4, visible - 1

    def _row(self):
        if 0 <= self.selected < len(self.rows):
            return self.rows[self.selected]
        return None

    def _base_inputs(self) -> tuple[Input, ...]:
        return tuple(
            inp
            for inp in (self._input, self._v2_dec, self._v2_hex, self._v2_utf)
            if inp is not None
        )

    def _input_has_focus(self) -> bool:
        if not self.is_attached:
            return False
        focused = self.app.focused
        return focused is not None and focused in self._base_inputs()

    def _fit_window(self) -> None:
        """Keep ``top`` inside the rows and the selected row painted (needs the body size)."""
        self.selected = min(max(0, self.selected), max(0, len(self.rows) - 1))
        if not self.rows:
            self.top = 0
            return
        _, room = self._detail_geometry()
        visible = room + 1
        row = self.rows[self.selected]
        detail = detail_lines(
            row, self._preview_of(row), self._view_width(), self.states.get(row.name), room
        )
        self.top, _ = row_window(self.selected, self.top, visible, len(detail))

    def _fill_input(self) -> None:
        """The input takes the selected row's fill; it is disabled for a row with no editor."""
        if self._input is None or not self.is_mounted:
            return
        row = self._row()
        if row is None:
            self._set_input_value("")
            self._disable_input()
            return
        self._set_input_value(formula_fill(row, self.pending.get(row.name)))
        if ops_for(row.kind).editable(row.definition):
            for inp in self._base_inputs():
                inp.disabled = False
        else:
            self._disable_input()

    def _disable_input(self) -> None:
        """Disable all four base inputs; focus held by any falls to the body (R-PE-DEF.45)."""
        if self._input is None:
            return
        if self._input_has_focus() and self._body is not None:
            self._body.focus()
        for inp in self._base_inputs():
            inp.disabled = True

    def _set_input_value(self, value: str) -> None:
        """A programmatic value: its queued Changed event is not a typed edit."""
        if self._input is None or self._input.value == value:
            return
        if self._input.is_mounted:
            self._programmatic.append(value)
        self._input.value = value
