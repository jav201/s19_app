"""2D Bulk Paste preview and confirmation modal for Patch Editor bench rows (R-PE-V2.41).

Uses ``CappedTextArea`` (R-PASTE.18 compliant), ``plain``/``name_echo`` for C-17 markup safety
(zero ``safe_text`` import drift), Calm Dark ``$tokens`` via ``styles.tcss``, and zero raw hex literals.
"""
from __future__ import annotations

from typing import Optional

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, Static, TextArea

from ...a2l_definition import Definition
from ...capped_text_area import CappedTextArea
from ...definition_bench import (
    BENCH_PASTE_MAX_CHARS,
    BenchPastePlan,
    BenchState,
    BenchValues,
    Grid,
    parse_2d_paste,
)
from ...definition_sheet import name_echo, plain, short_number
from ...insight_style import CYAN, DGRAY, GREEN, PURPLE, RED, VALUE


class BenchPasteModal(ModalScreen[Optional[BenchPastePlan]]):
    """Modal previewing a rectangular TSV/CSV/hex 2D paste before atomic bench insertion."""

    BINDINGS = [
        Binding("alt+i", "confirm_paste", "Insert", show=False, priority=True),
        Binding("alt+t", "toggle_base", "Toggle base", show=False, priority=True),
        Binding("escape", "cancel_paste", "Cancel", show=False),
    ]

    def __init__(
        self,
        name: str,
        definition: Definition,
        grid: Grid,
        values: BenchValues,
        state: BenchState,
        *,
        initial_text: str = "",
        a2l_data: Optional[dict] = None,
        initial_base: str = "phys",
    ) -> None:
        super().__init__()
        self._param_name = name
        self._definition = definition
        self._grid = grid
        self._values = values
        self._state = state
        # Clamp to cap + 1: bounds UI memory while ensuring >65536 chars still refuses fail-closed (F-6).
        self._initial_text = (initial_text or "")[: BENCH_PASTE_MAX_CHARS + 1]
        self._a2l_data = a2l_data
        self._base = "hex" if initial_base == "hex" else "phys"
        self._plan: Optional[BenchPastePlan] = None

    def compose(self) -> ComposeResult:
        title = Text(no_wrap=True, overflow="ellipsis")
        title.append("2D Bulk Paste · ", style=f"bold {CYAN}")
        title.append(name_echo(self._param_name), style=f"bold {VALUE}")
        title.append(f" ({self._grid.nx}x{self._grid.ny})", style=DGRAY)
        with Vertical(id="bench_paste_dialog"):
            yield Static(title, id="bench_paste_title", markup=False)
            yield Static("", id="bench_paste_mode", markup=False)
            yield CappedTextArea("", id="bench_paste_textarea")
            yield Static("", id="bench_paste_summary", markup=False)
            with Horizontal(id="bench_paste_footer"):
                yield Button("Insert (Alt+I)", id="bench_paste_insert", compact=True)
                yield Button("Cancel (Esc)", id="bench_paste_cancel", compact=True)
            yield Static(
                "Alt+T Base · Alt+I Insert · Esc Cancel",
                id="bench_paste_keybar",
                classes="modal-keybar",
                markup=False,
            )

    def on_mount(self) -> None:
        ta = self.query_one("#bench_paste_textarea", CappedTextArea)
        if self._initial_text:
            ta.text = self._initial_text
        self._refresh_plan()
        ta.focus()

    def _refresh_plan(self) -> BenchPastePlan:
        ta = self.query_one("#bench_paste_textarea", CappedTextArea)
        raw = ta.text[: BENCH_PASTE_MAX_CHARS + 1]
        plan = parse_2d_paste(
            raw,
            self._base,
            self._definition,
            self._grid,
            self._values,
            self._state,
            a2l_data=self._a2l_data,
        )
        self._plan = plan

        mode = Text(no_wrap=True, overflow="ellipsis")
        mode.append("Base ", style=DGRAY)
        mode.append("Hex" if self._base == "hex" else "Phys", style=f"bold {PURPLE}")
        self.query_one("#bench_paste_mode", Static).update(mode)

        summary = Text(no_wrap=True, overflow="ellipsis")
        if plan.ok:
            summary.append(f"Ready · {plan.cols}×{plan.rows} ({plan.cell_count} cells)", style=f"bold {GREEN}")
            tgt = "matches selection" if plan.target_matches_selection else f"from ({plan.origin[0]},{plan.origin[1]})"
            summary.append(f" · {tgt}", style=VALUE)
            if plan.max_delta is not None:
                summary.append(f" · max |Δ| {short_number(plan.max_delta)}", style=CYAN)
        elif not raw.strip():
            summary.append("Paste TSV, CSV, or hex table above, then press Alt+I to insert.", style=DGRAY)
        else:
            summary.append(f"✗ {plain(plan.error or 'Invalid 2D paste.')}", style=f"bold {RED}")
        self.query_one("#bench_paste_summary", Static).update(summary)
        self.query_one("#bench_paste_insert", Button).disabled = not plan.ok
        return plan

    def on_text_area_changed(self, event: TextArea.Changed) -> None:
        event.stop()
        self._refresh_plan()

    def action_toggle_base(self) -> None:
        self._base = "hex" if self._base == "phys" else "phys"
        self._refresh_plan()

    def action_confirm_paste(self) -> None:
        plan = self._refresh_plan()
        if plan.ok:
            self.dismiss(plan)

    def action_cancel_paste(self) -> None:
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        bid = event.button.id or ""
        if bid == "bench_paste_insert":
            self.action_confirm_paste()
        elif bid == "bench_paste_cancel":
            self.action_cancel_paste()
