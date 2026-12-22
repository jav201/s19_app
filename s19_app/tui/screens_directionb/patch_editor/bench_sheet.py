"""The bench widget of the Patch Editor (batch-103 Inc 9, interface I-9.1): the StagingSheet subclass that paints and edits the array, curve and map benches over the pure model in definition_bench and the pure render in definition_bench_view, keeping each bench row's BenchState and running its decode, preview, summary, staged and record jobs off the UI thread."""
from __future__ import annotations

import asyncio
import time
from dataclasses import replace

from textual import events, work
from textual.binding import Binding
from textual.message import Message
from textual.widgets import Input

from ...a2l_definition import Decoded, DecodedAxis, Definition, Refusal, decode_values, encode_values
from ...definition_bench import (
    BenchPastePlan,
    BenchState,
    BenchValues,
    apply_2d_paste,
    apply_multi_set,
    apply_tool,
    bench_grid,
    bench_preview,
    finite_range,
    move_cursor,
    page_cursor,
    parse_operand,
    staged_delta,
    summary_strip,
    undo,
    window_for,
)
from ...definition_bench_view import (
    BUSY_COLOR,
    AxisBenchState,
    axis_bench_cells,
    axis_bench_mark,
    axis_labels,
    bench_detail,
    busy_title,
    canvas_shape,
    editable_std_axes,
    op_line,
)
from ...definition_sheet import (
    KindOps,
    StagedOverlay,
    _FALLBACK_OPS,
    _KIND_OPS,
    name_echo,
    plain,
)
from ...os_clipboard_input import read_os_clipboard
from ...patch_four_base import (
    _bench_cell_index,
    decode_bench_base_input,
    fit_v2_widths as sheet_widths,
    four_base_for_row,
)
from .bench_paste_modal import BenchPasteModal
from .sheet import StagingSheet

_INLINE_STEP_KEYS: dict[str, tuple[int, int, bool]] = {
    "left": (-1, 0, False),
    "right": (1, 0, False),
    "up": (0, -1, False),
    "down": (0, 1, False),
    "shift+left": (-1, 0, True),
    "shift+right": (1, 0, True),
    "shift+up": (0, -1, True),
    "shift+down": (0, 1, True),
}

BENCH_KINDS = ("curve", "map", "array")
BENCH_LARGE = 4096
BUSY_GRACE_S = 0.2
BUSY_TICK_S = 0.1
BENCH_PAINT_INTERVAL_S = 0.25


def busy_job(name, state, stage_name):
    """The busy job of the cue: a record stage, else the selected bench row's decode or preview, else None."""
    if stage_name is not None:
        return ("stage", stage_name)
    if state is not None and state.job in ("decode", "preview"):
        return (state.job, name)
    return None


class ArrayBenchSheet(StagingSheet):
    """The staging sheet with the array, curve and map benches (Inc 9)."""

    BINDINGS = [
        Binding("shift+left", "cursor(-1, 0)", "Cursor left", show=False),
        Binding("shift+right", "cursor(1, 0)", "Cursor right", show=False),
        Binding("shift+up", "cursor(0, -1)", "Cursor up", show=False),
        Binding("shift+down", "cursor(0, 1)", "Cursor down", show=False),
        Binding("pageup", "page(-1)", "Page up", show=False),
        Binding("pagedown", "page(1)", "Page down", show=False),
        Binding("s", "tool('s')", "Set", show=False),
        Binding("d", "tool('d')", "Δ", show=False),
        Binding("p", "tool('p')", "×%", show=False),
        Binding("i", "tool('i')", "Interpolate", show=False),
        Binding("m", "tool('m')", "Smooth", show=False),
        Binding("u", "tool('u')", "Undo", show=False),
        Binding("a", "toggle_axis", "Axis edit", show=False),
        Binding("escape", "leave_bench", "Leave bench", show=False),
        Binding("alt+s", "stage_record", "Stage record", show=False),
        Binding("alt+b", "open_bulk_paste", "2D bulk paste", show=False),
        Binding("ctrl+v", "paste_clipboard", "Paste 2D", show=False),
    ]

    _inline_editing: bool = False

    class BenchApplyRequested(Message):
        """Enter in a bench row's op input: apply ``name``'s tool with operand ``text``."""

        def __init__(self, name: str, text: str) -> None:
            super().__init__()
            self.name = name
            self.text = text

    class RecordStageRequested(Message):
        """alt+s on a bench row: stage the encoded record of ``name``."""

        def __init__(self, name, definition, count, outcome, generation, edit) -> None:
            super().__init__()
            self.name = name
            self.definition = definition
            self.count = count
            self.outcome = outcome
            self.generation = generation
            self.edit = edit

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.generation: int = 0
        self._view: int = 0
        self._pages: int = 0
        self._last_selected: str | None = None
        self._strip_width: int = 12
        self._strip_widths: dict[str, int] = {}
        self._records: dict[str, tuple] = {}
        self._slot: list[tuple[str, str]] = []
        self._page: list[tuple[str, str]] = []
        self._active_job: tuple | None = None
        self._active_box: list | None = None
        self._held: bool = False
        self._busy_asked: dict[tuple[str, str], float] = {}
        self._stage_name: str | None = None
        self._busy_timer = None
        self._busy_frame: int = 0
        self._busy_idle_title = None
        self._painted_at: float = 0.0
        self._window_timer = None
        self._pending_bench_operands: dict[str, tuple[int, list[str]]] = {}
        self._bench_input_dirty: set[str] = set()
        self._inline_editing: bool = False

    def on_mount(self) -> None:
        self._busy_timer = self.set_interval(BUSY_TICK_S, self._busy_tick, pause=True)
        for inp, base in (
            (self._input, "phys"),
            (self._v2_dec, "phys"),
            (self._v2_hex, "hex"),
            (self._v2_utf, "phys"),
        ):
            if inp is not None:
                inp._take_paste = self._make_input_paste_hook(base)

    def _make_input_paste_hook(self, default_base: str):
        """Return an OsClipboardInput ``_take_paste`` hook routing 2D/tabbed pastes to BenchPasteModal (F-2)."""
        def _hook(text: str) -> bool:
            if not text or not any(ch in text for ch in ("\n", "\r", "\t")):
                return False
            if self._bench_row() is None:
                return False
            self._open_paste_modal(text, default_base)
            return True

        return _hook

    def _paint(self) -> None:
        row = self._bench_row()
        if row is not None:
            self._state_for(row.name)
        cur_w = sheet_widths(self._view_width()).current
        self._strip_width = cur_w
        for item in self.rows:
            st = self.states.get(item.name)
            if st is not None and st.values is not None and st.strip is not None:
                grid = bench_grid(item.definition)
                want = cur_w - len(str(grid.count)) - 2
                if self._strip_widths.get(item.name) != want:
                    self.states[item.name] = replace(st, strip=summary_strip(st.values, grid, want))
                    self._strip_widths[item.name] = want
        super()._paint()
        if row is not None and self.is_mounted:
            st_cur = self._state_for(row.name)
            if st_cur.axis_cursor is not None:
                letter, k = st_cur.axis_cursor
                axis_def = next((a for a in row.definition.axes if a.letter == letter), None)
                axis_unit = (
                    plain(axis_def.points.unit)
                    if axis_def is not None and axis_def.points is not None
                    else ""
                )
                cur_txt = self._axis_point_text(row, st_cur, letter, k)
                ph = (
                    f"{letter}[{k}] = {cur_txt}" + (f" {axis_unit}" if axis_unit else "")
                    if cur_txt
                    else f"{letter}[{k}]"
                )
                for w in self.query("#v2_lbl_phys"):
                    w.update(f"Axis {letter}")
                if self._input is not None and self._input.is_mounted and self._input.placeholder != ph:
                    self._input.placeholder = ph
        self._painted_at = time.monotonic()
        if self._window_timer is not None:
            self._window_timer.stop()
            self._window_timer = None

    def _page_decodes_pending(self) -> bool:
        active = self._active_job
        return bool(self._page) or (active is not None and active[0] in ("summary", "staged"))

    def _paint_after_page_result(self) -> bool:
        """Paint a page result when the batch has drained or a paint window has passed; else arm one deferred paint."""
        if not self.is_attached:
            return False
        elapsed = time.monotonic() - self._painted_at
        if not self._page_decodes_pending() or elapsed >= BENCH_PAINT_INTERVAL_S:
            self._paint()
            return True
        if self._window_timer is None:
            self._window_timer = self.set_timer(BENCH_PAINT_INTERVAL_S - elapsed, self._paint_window_end)
        return False

    def _paint_window_end(self) -> None:
        self._window_timer = None
        self._paint()

    def on_unmount(self) -> None:
        if self._window_timer is not None:
            self._window_timer.stop()
            self._window_timer = None
        if self._active_box is not None:
            self._active_box.clear()
            self._active_box = None
        if self._active_job is not None:
            self._active_job = (*self._active_job[:3], None, self._active_job[4])

    def _status(self, text: str) -> None:
        if self.is_attached:
            set_status = getattr(self.app, "set_status", None)
            if set_status is not None:
                set_status(text)

    def _as_axis_state(self, state: BenchState) -> AxisBenchState:
        """Upgrade any plain BenchState (e.g. externally seeded test state) to AxisBenchState safely (F-3)."""
        if isinstance(state, AxisBenchState):
            return state
        return AxisBenchState(
            cursor=state.cursor,
            anchor=state.anchor,
            tool=state.tool,
            edit=state.edit,
            undo=state.undo,
            origin=state.origin,
            focus=state.focus,
            values=state.values,
            staged=state.staged,
            axes=state.axes,
            preview=state.preview,
            job=state.job,
            runs=state.runs,
            lo=state.lo,
            hi=state.hi,
            strip=state.strip,
            labels=state.labels,
            status=state.status,
            refusal=state.refusal,
            staged_delta=state.staged_delta,
        )

    def _state_for(self, name: str) -> AxisBenchState:
        state = self.states.get(name)
        if state is None:
            state = AxisBenchState()
            self.states[name] = state
            return state
        if not isinstance(state, AxisBenchState):
            state = self._as_axis_state(state)
            self.states[name] = state
        return state

    def _combined_edit(self, state: BenchState | None) -> dict[tuple, str]:
        """Merge value edits and inline STD_AXIS edits for canonical encode_values (R-PE-V2.44)."""
        if state is None:
            return {}
        axis_edit = getattr(state, "axis_edit", None)
        if not axis_edit:
            return dict(state.edit)
        merged: dict[tuple, str] = dict(state.edit)
        merged.update(axis_edit)
        return merged

    def _axis_point_text(self, row, state: AxisBenchState, letter: str, index: int) -> str:
        """Return pending, staged, or base text for one axis point (never raising on Refusal)."""
        if (letter, index) in state.axis_edit:
            return plain(state.axis_edit[(letter, index)])
        for ax_tuple in (state.staged_axes, state.axes):
            for ax in ax_tuple:
                if ax.letter == letter and ax.points is not None and 0 <= index < len(ax.points):
                    pt = ax.points[index]
                    if isinstance(pt, Decoded):
                        return plain(pt.text)
        return ""

    def _bench_row(self):
        row = self._row()
        return row if row is not None and row.kind in BENCH_KINDS else None

    def _enqueue(self, kind: str, name: str, edit: tuple | None = None) -> None:
        if kind == "record":
            self._records[name] = edit
        elif kind in ("decode", "preview"):
            self._slot = [(k, n) for k, n in self._slot if k != kind]
            self._slot.append((kind, name))
        elif kind in ("summary", "staged"):
            if (kind, name) not in self._page:
                self._page.append((kind, name))
        if kind in ("record", "decode", "preview"):
            word = "stage" if kind == "record" else kind
            self._busy_asked.setdefault((word, name), time.monotonic())
            if self._busy_timer is not None:
                self._busy_timer.resume()
        self._start_next()

    def _start_next(self) -> None:
        if self._active_job is not None or self._held:
            return
        if self._body is not None:
            self._strip_width = sheet_widths(self._view_width()).current
        while True:
            if self._records:
                name = next(iter(self._records))
                edit = self._records.pop(name)
                kind = "record"
            elif self._slot:
                kind, name = self._slot.pop(0)
                edit = None
            elif self._page:
                kind, name = self._page.pop(0)
                edit = None
            else:
                return
            row = next((r for r in self.rows if r.name == name), None)
            if row is None:
                continue
            definition = row.definition
            token = self._pages if kind in ("summary", "staged") else self._view
            if kind == "preview":
                edit = tuple(self._combined_edit(self.states.get(name)).items())
            snapshot = tuple((address, tuple(data)) for address, data in self._entries)
            self._active_job = (kind, name, token, definition, edit)
            box = [definition]
            self._active_box = box
            generation = self.generation
            self._run_job(kind, name, generation, box, snapshot, edit)
            return

    @work(thread=True, group="bench", exit_on_error=False)
    def _run_job(self, kind, name, generation, definition_box, snapshot, edit):
        if isinstance(definition_box, list):
            try:
                definition = definition_box.pop()
            except IndexError:
                definition = None
        else:
            definition = definition_box
        result, derived = None, {}
        try:
            if definition is not None:
                overlay = StagedOverlay(self._image, snapshot)
                if kind == "summary":
                    decoded = decode_values(definition, self.a2l_data, self._image)
                    if isinstance(decoded, Refusal):
                        result = decoded
                    else:
                        result = BenchValues.from_decoded(decoded)
                        derived = self._derive(definition, decoded, result)
                elif kind == "staged":
                    decoded = decode_values(definition, self.a2l_data, overlay)
                    result = decoded if isinstance(decoded, Refusal) else BenchValues.from_decoded(decoded)
                    values = getattr(self.states.get(name), "values", None)
                    if not isinstance(decoded, Refusal):
                        derived["staged_axes"] = decoded.axes
                        if values is not None and isinstance(result, BenchValues):
                            derived["staged_delta"] = staged_delta(values, result)
                elif kind == "decode":
                    current = decode_values(definition, self.a2l_data, self._image)
                    cur = current if isinstance(current, Refusal) else BenchValues.from_decoded(current)
                    staged_vals, staged_axes = self._staged_pair(definition, overlay, snapshot, cur)
                    result = (cur, staged_vals)
                    if not isinstance(current, Refusal):
                        derived = self._derive(definition, current, cur)
                        derived["staged_axes"] = staged_axes
                        if isinstance(staged_vals, BenchValues):
                            derived["staged_delta"] = staged_delta(cur, staged_vals)
                else:
                    result = encode_values(definition, self.a2l_data, dict(edit), overlay)
                    if kind == "preview" and not isinstance(result, Refusal):
                        old = tuple(overlay.get(definition.address + i, 0) for i in range(definition.byte_length))
                        runs = []
                        for i, (o, n) in enumerate(zip(old, result.data)):
                            if o != n:
                                if runs and runs[-1][0] + len(runs[-1][1]) == i:
                                    off, po, pn = runs[-1]
                                    runs[-1] = (off, po + bytes((o,)), pn + bytes((n,)))
                                else:
                                    runs.append((i, bytes((o,)), bytes((n,))))
                        derived = {"runs": tuple(runs)}
        except Exception:
            result, derived = None, {}
        finally:
            if isinstance(definition_box, list):
                definition_box.clear()
        self.app.call_from_thread(self._job_done, kind, name, generation, result, derived)

    def _staged_pair(self, definition, overlay, snapshot, current) -> tuple[object, tuple[DecodedAxis, ...]]:
        """The staged values and staged axes of a decode job: a second I-2 decode only when an entry
        of the snapshot falls inside the record; otherwise the staged values are the current ones."""
        start = definition.address
        end = (start or 0) + (definition.byte_length or 0)
        if start is None or not any(a < end and a + len(d) > start for a, d in snapshot):
            return current, ()
        staged = decode_values(definition, self.a2l_data, overlay)
        if isinstance(staged, Refusal):
            return staged, ()
        return BenchValues.from_decoded(staged), staged.axes

    def _job_done(self, kind, name, generation, result, derived):
        running = self._active_job
        self._active_job = None
        if self._active_box is not None:
            self._active_box.clear()
            self._active_box = None
        if running is None or running[0] != kind or running[1] != name:
            self._start_next()
            return
        token = running[2]
        current = self._pages if kind in ("summary", "staged") else self._view
        stale = generation != self.generation or (kind != "record" and token != current)
        if stale:
            if kind == "record":
                self._status(
                    f"Patch Editor: the change document or the image changed while "
                    f"{name_echo(name)} was encoding — stage it again."
                )
            elif kind == "summary" and token == self._pages:
                self._page.insert(0, ("summary", name))
            elif kind == "decode" and name == self.selected_name:
                if not any(k == "decode" for k, _ in self._slot):
                    self._slot.insert(0, ("decode", name))
            self._start_next()
            return
        if kind == "record":
            if running[3] is None or not self.is_attached:
                self._start_next()
                return
            edit = running[4]
            self._held = True
            self._stage_name = name
            self.post_message(
                self.RecordStageRequested(name, running[3], len(edit), result, generation, edit)
            )
            return
        state = self._state_for(name)
        if kind == "preview" and tuple(self._combined_edit(state).items()) != running[4]:
            self._start_next()
            return
        self.states[name] = self._assign_result(kind, state, result, derived)
        if "strip_width" in derived:
            self._strip_widths[name] = derived["strip_width"]
        if kind == "decode" and name == self.selected_name:
            self._v2_force_sync = True
        if kind in ("summary", "staged"):
            self._start_next()
            self._paint_after_page_result()
            return
        self._paint()
        self._start_next()

    def _assign_result(self, kind, state, result, derived) -> AxisBenchState:
        state = self._as_axis_state(state)
        if result is None:
            return replace(state, job=None) if state.job == kind else state
        if kind in ("summary", "decode"):
            current = result[0] if kind == "decode" else result
            staged = result[1] if kind == "decode" else None
            if isinstance(current, BenchValues):
                new = replace(
                    state,
                    values=current,
                    axes=derived["axes"],
                    lo=derived["lo"],
                    hi=derived["hi"],
                    strip=derived["strip"],
                    labels=derived["labels"],
                    refusal=None,
                )
            else:
                new = replace(state, values=None, refusal=current)
            if kind == "decode":
                staged = staged if isinstance(staged, BenchValues) else None
                new = replace(
                    new,
                    staged=staged,
                    staged_axes=derived.get("staged_axes", ()),
                    staged_delta=derived.get("staged_delta"),
                )
            return replace(new, job=None) if state.job == kind else new
        if kind == "staged":
            staged = result if isinstance(result, BenchValues) else None
            return replace(
                state,
                staged=staged,
                staged_axes=derived.get("staged_axes", ()),
                staged_delta=derived.get("staged_delta"),
            )
        return replace(
            state,
            preview=result,
            runs=derived.get("runs", ()),
            job=None if state.job == "preview" else state.job,
        )

    def _derive(self, definition, decoded, values) -> dict:
        grid = bench_grid(definition)
        lo, hi = finite_range(values.numbers, values.missing)
        strip_width = self._strip_width - len(str(grid.count)) - 2
        strip = summary_strip(values, grid, strip_width)
        axes = decoded.axes
        labels = axis_labels(definition, axes, grid)
        return {"axes": axes, "lo": lo, "hi": hi, "strip": strip, "labels": labels, "strip_width": strip_width}

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        row = self._bench_row()
        state = self.states.get(row.name) if row is not None else None
        if action in ("cursor", "page", "tool", "leave_bench"):
            return bool(state is not None and state.focus)
        if action == "toggle_axis":
            return bool(state is not None and state.focus and not self._input_has_focus())
        if action == "stage_record":
            return bool(
                row is not None
                and (
                    (state is not None and state.focus)
                    or self._input_has_focus()
                    or self._v2_pane_has_focus()
                )
            )
        if action == "open_bulk_paste":
            return bool(row is not None and self.has_focus_within)
        if action == "paste_clipboard":
            return bool(row is not None and not self._input_has_focus() and self.has_focus_within)
        return True

    def _end_inline_edit(self) -> None:
        """Clear direct spreadsheet inline-edit state and restore default Input select_on_focus (F-1, F-8)."""
        self._inline_editing = False
        if self._input is not None:
            self._input.select_on_focus = True

    def on_descendant_blur(self, event: events.DescendantBlur) -> None:
        if self._inline_editing and event.widget is self._input:
            self._end_inline_edit()

    def _bench_geometry(self, state, grid) -> tuple[int, int]:
        """The (rows shown, columns shown) of the bench canvas, as bench_detail computes them."""
        width, room = self._detail_geometry()
        _, rows_shown, cols_shown = canvas_shape(width, grid, state.origin, room)
        return rows_shown, cols_shown

    def _reveal(self, name, state, grid) -> None:
        """Move the window so the cursor shows, store the state and repaint."""
        self._pending_bench_operands.pop(name, None)
        self._bench_input_dirty.discard(name)
        rows_shown, cols_shown = self._bench_geometry(state, grid)
        origin = window_for(state, grid, rows_shown, cols_shown)
        self.states[name] = replace(state, origin=origin)
        self._paint()

    def action_edit(self) -> None:
        """Enter on the body: turn bench focus on, then focus the op input."""
        row = self._bench_row()
        if row is None:
            super().action_edit()
            return
        if self._input_has_focus():
            return
        state = self._state_for(row.name)
        if not state.focus:
            self.states[row.name] = replace(state, focus=True)
            self._paint()
            return
        self._end_inline_edit()
        if state.axis_cursor is not None:
            cur_txt = self._axis_point_text(row, state, *state.axis_cursor)
            self._set_input_value(cur_txt)
        self._input.disabled = False
        self._input.focus()

    def action_toggle_axis(self) -> None:
        """Panel-local `a` in bench focus: cycle inline STD_AXIS cursor or refuse fail-closed (R-PE-V2.43/.45)."""
        if self._input_has_focus():
            return
        row = self._bench_row()
        if row is None:
            return
        state = self._state_for(row.name)
        if not state.focus:
            return
        if state.refusal is not None and state.job != "decode":
            self._status(
                f"Patch Editor: {name_echo(row.name)} refused — {plain(state.refusal.message)}"
            )
            return
        if state.values is None or state.job == "decode":
            self._status(
                f"Patch Editor: {name_echo(row.name)} is still decoding — "
                "try again when its values show."
            )
            return
        axes = editable_std_axes(row.definition)
        if not axes:
            if row.definition.axes:
                self._status(
                    f"Patch Editor: {name_echo(row.name)} has no editable STD_AXIS "
                    "(FIX_AXIS/COM_AXIS breakpoints are read-only)."
                )
            else:
                self._status(
                    f"Patch Editor: {name_echo(row.name)} has no axis breakpoints to edit."
                )
            return
        grid = bench_grid(row.definition)
        next_axis = None
        if state.axis_cursor is None:
            next_axis = axes[0]
        else:
            cur_letter = state.axis_cursor[0]
            cur_idx = next((i for i, ax in enumerate(axes) if ax.letter == cur_letter), -1)
            if 0 <= cur_idx + 1 < len(axes):
                next_axis = axes[cur_idx + 1]
        self._end_inline_edit()
        self._v2_base_error = None
        self._pending_bench_operands.pop(row.name, None)
        self._bench_input_dirty.discard(row.name)
        self._set_input_value("")
        if next_axis is None:
            new_state = replace(state, axis_cursor=None, status=None)
        else:
            pt_count = next_axis.point_count or 1
            raw_k = state.cursor[0] if next_axis.letter == "X" else state.cursor[1]
            k = max(0, min(pt_count - 1, raw_k))
            c = min(k, grid.nx - 1) if next_axis.letter == "X" else min(state.cursor[0], grid.nx - 1)
            r = min(k, grid.ny - 1) if next_axis.letter == "Y" else min(state.cursor[1], grid.ny - 1)
            new_state = replace(
                state,
                axis_cursor=(next_axis.letter, k),
                cursor=(c, r),
                anchor=(c, r),
                status=None,
            )
        self._reveal(row.name, new_state, grid)

    def _step_axis(self, row, state: AxisBenchState, delta: int) -> None:
        """Clamp-step active STD_AXIS cursor along its axis and scroll viewport (R-PE-V2.43, F-6)."""
        if state.axis_cursor is None:
            return
        letter, k = state.axis_cursor
        axis = next((a for a in editable_std_axes(row.definition) if a.letter == letter), None)
        if axis is None:
            return
        pt_count = axis.point_count or 1
        nk = max(0, min(pt_count - 1, k + int(delta)))
        grid = bench_grid(row.definition)
        c = min(nk, grid.nx - 1) if letter == "X" else min(state.cursor[0], grid.nx - 1)
        r = min(nk, grid.ny - 1) if letter == "Y" else min(state.cursor[1], grid.ny - 1)
        self._reveal(
            row.name,
            replace(state, axis_cursor=(letter, nk), cursor=(c, r), anchor=(c, r), status=None),
            grid,
        )

    def _apply_axis_input(self, row, state: AxisBenchState, text: str) -> AxisBenchState | None:
        """Validate strict ASCII numeric axis breakpoint text and commit into axis_edit (R-PE-V2.43/.44/.45, F-6)."""
        if state.axis_cursor is None:
            return None
        letter, k = state.axis_cursor
        axis = next((a for a in editable_std_axes(row.definition) if a.letter == letter), None)
        if axis is None or axis.point_count is None or not (0 <= k < axis.point_count):
            self._status(f"Patch Editor: {name_echo(row.name)} axis {letter}[{k}] is not editable.")
            return None
        if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in text):
            self._status(f"Patch Editor: '{name_echo(text)}' is not a valid axis breakpoint number.")
            return None
        body = text.strip(" ")
        if not body or "," in body or " " in body or parse_operand(body) is None:
            self._status(f"Patch Editor: '{name_echo(text)}' is not a valid axis breakpoint number.")
            return None
        base_text = None
        base_ax = next((a for a in state.axes if a.letter == letter), None)
        if base_ax is not None and base_ax.points is not None and 0 <= k < len(base_ax.points):
            pt = base_ax.points[k]
            if isinstance(pt, Decoded):
                base_text = pt.text
        new_axis_edit = dict(state.axis_edit)
        if base_text is not None and body == base_text:
            new_axis_edit.pop((letter, k), None)
        else:
            new_axis_edit[(letter, k)] = body
        self._v2_base_error = None
        self._pending_bench_operands.pop(row.name, None)
        self._bench_input_dirty.discard(row.name)
        if new_axis_edit == dict(state.axis_edit):
            new = replace(state, status=None)
        else:
            new_undo = (state.axis_undo + (state.axis_edit,))[-32:]
            new = replace(state, axis_edit=new_axis_edit, axis_undo=new_undo, status=None)
        self._edit_changed(row.name, state, new)
        return self._as_axis_state(self.states.get(row.name, new))

    def _undo_axis(self, state: AxisBenchState) -> AxisBenchState:
        """Pop the previous axis_edit snapshot from axis_undo without crossing value undo (R-PE-V2.43)."""
        if not state.axis_undo:
            return replace(state, status="Patch Editor: nothing to undo on axis.")
        return replace(
            state,
            axis_edit=state.axis_undo[-1],
            axis_undo=state.axis_undo[:-1],
            status=None,
        )

    @staticmethod
    def _valid_inline_numeric(text: str) -> bool:
        s = text.strip()
        if not s:
            return False
        if "," in s:
            segments = [seg.strip() for seg in s.split(",")]
            if any(not seg for seg in segments):
                return False
            tokens = [tok for seg in segments for tok in seg.split()]
            return bool(tokens) and all(parse_operand(tok) is not None for tok in tokens)
        tokens = s.split()
        if len(tokens) == 1:
            return parse_operand(s) is not None
        return bool(tokens) and all(parse_operand(tok) is not None for tok in tokens)

    def _start_inline_edit(self, row, state: BenchState, char: str) -> None:
        """Start direct spreadsheet cell edit on a decoded numeric bench row (F-1, R-PE-V2.38/.40)."""
        if self._input is None or not self._input.is_mounted:
            return
        self._pending_bench_operands.pop(row.name, None)
        self._v2_base_error = None
        self.states[row.name] = replace(state, tool="s", status=None)
        self._inline_editing = True
        self._bench_input_dirty.add(row.name)
        self._input.disabled = False
        self._input.select_on_focus = False
        with self._input.prevent(Input.Changed):
            self._input.value = char
        self._input.cursor_position = len(char)
        self._input.focus()
        self._paint()

    def _commit_inline_step(
        self, row, state: BenchState, dx: int, dy: int, extend: bool
    ) -> None:
        """Validate and commit inline cell or axis edit then step or extend cursor on arrow keys (F-5, F-7)."""
        state = self._as_axis_state(state)
        if state.values is None or state.job == "decode":
            self._status(
                f"Patch Editor: {name_echo(row.name)} is still decoding — "
                "try again when its values show."
            )
            return
        text = self._input.value if self._input is not None else ""
        if state.axis_cursor is not None:
            applied_ax = self._apply_axis_input(row, state, text)
            if applied_ax is None:
                return
            letter = state.axis_cursor[0]
            step_delta = dx if letter == "X" else dy
            self._end_inline_edit()
            self._set_input_value("")
            if self._body is not None:
                self._body.focus()
            self._step_axis(row, replace(applied_ax, focus=True), step_delta)
            return
        if state.values.texts is None and not self._valid_inline_numeric(text):
            self._status(f"Patch Editor: '{name_echo(text)}' is not a number.")
            return
        applied = self._apply_bench_input(row, state, text)
        if applied is None or applied.status:
            return
        self._end_inline_edit()
        if self._body is not None:
            self._body.focus()
        grid = bench_grid(row.definition)
        self._reveal(row.name, move_cursor(replace(applied, focus=True), grid, dx, dy, extend), grid)

    def on_key(self, event: events.Key) -> None:
        row = self._bench_row()
        if row is not None:
            state = self._state_for(row.name)
            if (
                state.focus
                and not self._input_has_focus()
                and not self._v2_pane_has_focus()
                and state.values is not None
                and state.job != "decode"
                and (state.values.texts is None or state.axis_cursor is not None)
            ):
                ch = event.character
                if (
                    event.is_printable
                    and ch
                    and len(ch) == 1
                    and ch in "0123456789-.+"
                    and not event.key.startswith(("ctrl+", "alt+"))
                ):
                    event.stop()
                    event.prevent_default()
                    self._start_inline_edit(row, state, ch)
                    return
            if self._inline_editing and self._input_has_focus():
                step = _INLINE_STEP_KEYS.get(event.key)
                if step is not None:
                    event.stop()
                    event.prevent_default()
                    self._commit_inline_step(row, state, *step)
                    return
        super().on_key(event)

    def action_move(self, delta: int) -> None:
        """In bench focus move the axis or value cursor vertically; else select the row below."""
        row = self._bench_row()
        if row is not None:
            state = self._state_for(row.name)
            if state.focus and not self._input_has_focus():
                if state.axis_cursor is not None:
                    if state.axis_cursor[0] == "Y":
                        self._step_axis(row, state, int(delta))
                    return
                grid = bench_grid(row.definition)
                self._reveal(row.name, move_cursor(state, grid, 0, int(delta), False), grid)
                return
        super().action_move(delta)

    def action_choose(self, delta: int) -> None:
        """In bench focus move the axis or value cursor horizontally; else choose an entry."""
        row = self._bench_row()
        if row is not None:
            state = self._state_for(row.name)
            if state.focus and not self._input_has_focus():
                if state.axis_cursor is not None:
                    if state.axis_cursor[0] == "X":
                        self._step_axis(row, state, int(delta))
                    return
                grid = bench_grid(row.definition)
                self._reveal(row.name, move_cursor(state, grid, int(delta), 0, False), grid)
                return
        super().action_choose(delta)

    def action_cursor(self, dx: int, dy: int) -> None:
        """Shift+arrows in bench focus: extend the selection (no-op during axis focus, F-5)."""
        row = self._bench_row()
        if row is None:
            return
        state = self._state_for(row.name)
        if state.focus and not self._input_has_focus():
            if state.axis_cursor is not None:
                return
            grid = bench_grid(row.definition)
            self._reveal(row.name, move_cursor(state, grid, int(dx), int(dy), True), grid)

    def action_page(self, direction) -> None:
        """PgUp/PgDn in bench focus: page the cursor by the window's rows (no-op during axis focus, F-5)."""
        row = self._bench_row()
        if row is None:
            return
        state = self._state_for(row.name)
        if not state.focus or self._input_has_focus():
            return
        if state.axis_cursor is not None:
            return
        grid = bench_grid(row.definition)
        rows_shown, _ = self._bench_geometry(state, grid)
        new = page_cursor(state, grid, rows_shown, int(direction))
        self._reveal(row.name, new, grid)

    def action_leave_bench(self) -> None:
        """Escape in bench focus: exit axis mode first keeping bench focus, then leave bench (R-PE-V2.43, F-5)."""
        self._end_inline_edit()
        row = self._bench_row()
        if row is None:
            return
        state = self._state_for(row.name)
        if not state.focus:
            return
        if state.axis_cursor is not None:
            self._v2_base_error = None
            self._pending_bench_operands.pop(row.name, None)
            self._bench_input_dirty.discard(row.name)
            self._set_input_value("")
            self.states[row.name] = replace(state, axis_cursor=None, status=None)
            self._paint()
            return
        self.states[row.name] = replace(state, focus=False)
        self._paint()

    def _live_bench_draft(self, row) -> str | None:
        """Return unsaved physical draft text for an active bench row before Enter (None during axis focus, F-5)."""
        if row is None or row.kind not in BENCH_KINDS or row.name not in self._bench_input_dirty:
            return None
        if getattr(self.states.get(row.name), "axis_cursor", None) is not None:
            return None
        pending_multi = self._pending_bench_operands.get(row.name)
        if pending_multi is not None and pending_multi[1]:
            return pending_multi[1][0]
        if self._input is not None and self._input.is_mounted:
            return self._input.value
        return None

    def _focus_base(self, base: str) -> None:
        """Guard Alt+D/X/U secondary base jumps while axis focus is active (R-PE-V2.43, F-5)."""
        row = self._bench_row()
        if (
            row is not None
            and base != "phys"
            and getattr(self.states.get(row.name), "axis_cursor", None) is not None
        ):
            self._status("Patch Editor: exit axis mode ('a' or Esc) to jump to Dec, Hex, or UTF-8.")
            return
        super()._focus_base(base)

    def _on_secondary_base_input(self, row, value: str, base: str) -> None:
        """Decode multi-byte/multi-element secondary-base input on bench rows (refused during axis focus, F-5)."""
        if row.kind not in BENCH_KINDS:
            super()._on_secondary_base_input(row, value, base)
            return
        state = self._state_for(row.name)
        if state.axis_cursor is not None:
            self._status("Patch Editor: exit axis mode ('a' or Esc) to edit cell bases directly.")
            return
        grid = bench_grid(row.definition)
        elem_idx, _elem_sz = _bench_cell_index(row.definition, state)
        operands, err = decode_bench_base_input(
            row, value, base, elem_idx, grid.count, a2l_data=self.a2l_data
        )
        if err is not None:
            self._v2_base_error = err
            self._pending_bench_operands.pop(row.name, None)
            self._paint()
            return
        self._v2_base_error = None
        if len(operands) > 1:
            self._pending_bench_operands[row.name] = (elem_idx, operands)
            self._bench_input_dirty.add(row.name)
            self._on_secondary_base_changed(row, ", ".join(operands))
        else:
            self._pending_bench_operands.pop(row.name, None)
            self._bench_input_dirty.add(row.name)
            self._on_secondary_base_changed(row, operands[0])

    def action_snap_precision(self) -> None:
        """Alt+N / Snap button on bench rows: snap active cursor cell (refused during axis focus, F-5)."""
        row = self._bench_row()
        if row is None:
            super().action_snap_precision()
            return
        state = self._state_for(row.name)
        if state.axis_cursor is not None:
            self._status("Patch Editor: exit axis mode ('a' or Esc) to snap a value cell.")
            return
        if state.values is None:
            return
        live_draft = self._live_bench_draft(row)
        pair = four_base_for_row(
            row,
            None,
            state,
            live_draft=live_draft,
            a2l_data=self.a2l_data,
        )
        cand = pair.snap_candidate
        if not cand:
            return
        self._v2_base_error = None
        self._pending_bench_operands.pop(row.name, None)
        self._end_inline_edit()
        if live_draft is not None:
            if state.tool != "s":
                self.states[row.name] = replace(state, tool="s", status=None)
            self._bench_input_dirty.add(row.name)
            self._v2_force_sync = True
            self._set_input_value(cand)
            if self._input is not None:
                self._input.disabled = False
                self._input.focus()
            self._paint()
            return
        grid = bench_grid(row.definition)
        elem_idx, _elem_sz = _bench_cell_index(row.definition, state)
        new = apply_multi_set(row.definition, state, grid, state.values, elem_idx, [cand])
        if new.status:
            self._status(new.status)
        self._bench_input_dirty.discard(row.name)
        self._v2_force_sync = True
        self._edit_changed(row.name, state, new)

    def on_input_changed(self, event) -> None:
        iid = event.input.id or ""
        if iid == "patch_sheet_input" and not self._v2_syncing:
            is_prog = bool(self._programmatic and self._programmatic[0] == event.value)
            if not is_prog:
                row = self._bench_row()
                if row is not None:
                    self._pending_bench_operands.pop(row.name, None)
                    self._bench_input_dirty.add(row.name)
        super().on_input_changed(event)

    def _on_secondary_base_changed(self, row, phys_text: str) -> None:
        """Bench rows decode secondary-base edits as an explicit Set ('s') operand."""
        if row.kind in BENCH_KINDS:
            state = self._state_for(row.name)
            if state.tool != "s":
                self.states[row.name] = replace(state, tool="s", status=None)
        super()._on_secondary_base_changed(row, phys_text)

    def _on_formula_escape(self) -> None:
        """Escape in a bench row's op input: back to the body with bench (and axis) focus preserved."""
        was_inline = self._inline_editing
        self._end_inline_edit()
        self._v2_base_error = None
        row = self._bench_row()
        if row is None:
            super()._on_formula_escape()
            return
        self._pending_bench_operands.pop(row.name, None)
        self._bench_input_dirty.discard(row.name)
        state = self._state_for(row.name)
        if was_inline or state.axis_cursor is not None:
            self._set_input_value("")
        if self._body is not None:
            self._body.focus()
        self.states[row.name] = replace(state, focus=True)
        self._paint()

    def _revert_button_pressed(self) -> None:
        """Revert button on a bench row: clear bench + axis edits, preview, runs, and pending operands (R-BE.7a, F-4)."""
        self._end_inline_edit()
        self._v2_base_error = None
        row = self._bench_row()
        if row is None:
            super()._revert_button_pressed()
            return
        self._pending_bench_operands.pop(row.name, None)
        self._bench_input_dirty.discard(row.name)
        self.pending.pop(row.name, None)
        self._slot = [item for item in self._slot if item != ("preview", row.name)]
        state = self._state_for(row.name)
        self.states[row.name] = replace(
            state,
            edit={},
            axis_edit={},
            axis_undo=(),
            axis_cursor=None,
            preview=None,
            runs=(),
            status=None,
            job=None if state.job == "preview" else state.job,
        )
        self._v2_force_sync = True
        self._fill_input()
        if self._body is not None:
            self._body.focus()
        self._paint()

    def _apply_bench_input(self, row, state: BenchState, text: str) -> BenchState | None:
        """Apply pending multi-element operands or single/multi-token operand into ``state.edit``."""
        grid = bench_grid(row.definition)
        pending_multi = self._pending_bench_operands.pop(row.name, None)
        self._bench_input_dirty.discard(row.name)
        if pending_multi is not None:
            start_idx, operands = pending_multi
            new = apply_multi_set(row.definition, state, grid, state.values, start_idx, operands)
        elif (
            state.tool == "s"
            and state.values.texts is None
            and len([t for t in text.strip().replace(",", " ").split() if t]) > 1
        ):
            elem_idx, _ = _bench_cell_index(row.definition, state)
            operands, err = decode_bench_base_input(
                row, text, "phys", elem_idx, grid.count, a2l_data=self.a2l_data
            )
            if err is not None:
                self._v2_base_error = err
                self._status(f"Patch Editor: {err}")
                self._paint()
                return None
            new = apply_multi_set(row.definition, state, grid, state.values, elem_idx, operands)
        else:
            new = apply_tool(row.definition, state, grid, state.values, text)
        if new.status:
            self._status(new.status)
        self._edit_changed(row.name, state, new)
        return self.states.get(row.name, new)

    def _stage_button_pressed(self) -> None:
        """Stage button on a bench row: apply dirty/pending axis or cell input then stage record (R-BE.6b, F-4)."""
        if self._v2_base_error is not None:
            return
        row = self._bench_row()
        if row is None:
            super()._stage_button_pressed()
            return
        state = self._state_for(row.name)
        has_dirty = (row.name in self._bench_input_dirty) or (row.name in self._pending_bench_operands)
        if state.values is None or (has_dirty and state.job == "decode"):
            self._status(
                f"Patch Editor: {name_echo(row.name)} is still decoding — "
                "try again when its values show."
            )
            return
        if has_dirty and self._input is not None:
            if state.axis_cursor is not None:
                applied_ax = self._apply_axis_input(row, state, self._input.value)
                if applied_ax is None:
                    return
                state = applied_ax
                self._end_inline_edit()
                self._set_input_value("")
            else:
                applied = self._apply_bench_input(row, state, self._input.value)
                if applied is None or applied.status:
                    return
                state = self._as_axis_state(applied)
                self._end_inline_edit()
        if self._combined_edit(state):
            self.action_stage_record()
        else:
            self._status(f"Patch Editor: {name_echo(row.name)} has no bench edit to stage.")

    def action_tool(self, key) -> None:
        """s/d/p: select tool; i/m: immediate 1-key Interpolate/Smooth; u: undo (axis-guarded, F-5)."""
        if self._input_has_focus():
            return
        row = self._bench_row()
        if row is None:
            return
        state = self._state_for(row.name)
        if not state.focus:
            return
        self._end_inline_edit()
        self._v2_base_error = None
        self._pending_bench_operands.pop(row.name, None)
        self._bench_input_dirty.discard(row.name)
        if state.axis_cursor is not None:
            if key == "u":
                new = self._undo_axis(state)
                if new.status is not None:
                    self._status(new.status)
                self._edit_changed(row.name, state, new)
            else:
                self._status(
                    f"Patch Editor: axis mode edits single breakpoints — press 'a' or Esc for '{key}'."
                )
            return
        if key == "u":
            new = undo(state)
        elif key in ("i", "m"):
            picked = replace(state, tool=key, status=None)
            if state.values is None or state.job == "decode":
                msg = (
                    f"Patch Editor: {name_echo(row.name)} is still decoding — "
                    "try again when its values show."
                )
                new = replace(picked, status=msg)
            else:
                grid = bench_grid(row.definition)
                new = apply_tool(row.definition, picked, grid, state.values, "")
        else:
            new = replace(state, tool=key, status=None)
        if new.status is not None:
            self._status(new.status)
        self._edit_changed(row.name, state, new)

    def _edit_changed(self, name, old, new) -> None:
        """After a state change: queue or clear the preview for merged value+axis edits, then repaint (F-1)."""
        old_comb = self._combined_edit(old)
        new_comb = self._combined_edit(new)
        if new_comb != old_comb:
            if new_comb:
                new = replace(new, job="preview", preview="encoding")
                self.states[name] = new
                self._enqueue("preview", name)
            else:
                self.states[name] = replace(
                    new, preview=None, runs=(), job=None if new.job == "preview" else new.job
                )
        else:
            self.states[name] = new
        self._paint()

    def on_array_bench_sheet_bench_apply_requested(self, event) -> None:
        """Enter in the op input: apply axis breakpoint or bench tool, or say the row is still decoding (F-4)."""
        event.stop()
        was_inline = self._inline_editing
        row = next((r for r in self.rows if r.name == event.name), None)
        if row is None or row.kind not in BENCH_KINDS:
            return
        state = self._state_for(event.name)
        if state.values is None or state.job == "decode":
            self._status(
                f"Patch Editor: {name_echo(event.name)} is still decoding — "
                "try again when its values show."
            )
            return
        if state.axis_cursor is not None:
            applied_ax = self._apply_axis_input(row, state, event.text)
            if applied_ax is not None:
                self._end_inline_edit()
                self._set_input_value("")
                if self._body is not None:
                    self._body.focus()
                self.states[row.name] = replace(applied_ax, focus=True)
                self._paint()
            return
        if was_inline and state.values.texts is None and not self._valid_inline_numeric(event.text):
            self._status(f"Patch Editor: '{name_echo(event.text)}' is not a number.")
            return
        applied = self._apply_bench_input(row, state, event.text)
        if was_inline and applied is not None and not applied.status:
            self._end_inline_edit()
            if self._body is not None:
                self._body.focus()
            self.states[row.name] = replace(applied, focus=True)
            self._paint()

    def _open_paste_modal(self, initial_text: str, initial_base: str = "phys") -> None:
        """Push BenchPasteModal once for the active decoded bench row with TOCTOU snapshot (F-5, F-9)."""
        if not self.is_attached or self.app.screen is not self.screen:
            return
        row = self._bench_row()
        if row is None:
            return
        state = self._state_for(row.name)
        if state.axis_cursor is not None:
            self._status("Patch Editor: exit axis mode ('a' or Esc) before 2D bulk paste.")
            return
        if state.refusal is not None:
            self._status(f"Patch Editor: {name_echo(row.name)} cannot accept 2D paste — {state.refusal.message}")
            return
        if state.values is None or state.job == "decode":
            self._status(
                f"Patch Editor: {name_echo(row.name)} is still decoding — "
                "try again when its values show."
            )
            return
        self._end_inline_edit()
        grid = bench_grid(row.definition)
        open_gen = self.generation
        open_pages = self._pages
        open_def = row.definition
        open_values = state.values
        modal = BenchPasteModal(
            row.name,
            row.definition,
            grid,
            state.values,
            state,
            initial_text=initial_text,
            a2l_data=self.a2l_data,
            initial_base=initial_base,
        )
        self.app.push_screen(
            modal,
            lambda plan, _n=row.name, _g=open_gen, _p=open_pages, _d=open_def, _v=open_values: (
                self._on_bulk_paste_dismissed(_n, _g, _p, _d, _v, plan)
            ),
        )

    def action_open_bulk_paste(self) -> None:
        """Panel-local Alt+B: open 2D Bulk Paste preview modal for the active bench row."""
        self._open_paste_modal("", "phys")

    async def action_paste_clipboard(self) -> None:
        """Panel-local Ctrl+V on bench body: open 2D Bulk Paste modal for multi-line/tabbed clipboard (F-2, F-16)."""
        row = self._bench_row()
        if self._input_has_focus() or row is None:
            return
        row_name = row.name
        text = await asyncio.get_running_loop().run_in_executor(None, read_os_clipboard)
        if not self.is_attached or not self.has_focus_within or self._input_has_focus():
            return
        cur = self._bench_row()
        if cur is None or cur.name != row_name:
            return
        if not text:
            text = self.app.clipboard or ""
        if text and any(ch in text for ch in ("\n", "\r", "\t")):
            self._open_paste_modal(text, "phys")

    def on_paste(self, event: events.Paste) -> None:
        """Bracketed multi-line or tabbed paste on bench body opens BenchPasteModal (F-2)."""
        if self._bench_row() is None:
            return
        if event.text and any(ch in event.text for ch in ("\n", "\r", "\t")):
            event.stop()
            event.prevent_default()
            self._open_paste_modal(event.text, "phys")

    def _on_bulk_paste_dismissed(
        self,
        row_name: str,
        open_gen: int,
        open_pages: int,
        open_def: Definition,
        open_values: BenchValues,
        plan: BenchPastePlan | None,
    ) -> None:
        """Apply confirmed BenchPastePlan only if sheet context did not drift while modal was open (F-9)."""
        if plan is None or not plan.ok or not self.is_attached or not self.is_mounted:
            return
        row = next((r for r in self.rows if r.name == row_name), None)
        state = self.states.get(row_name)
        if (
            row is None
            or state is None
            or self.generation != open_gen
            or self._pages != open_pages
            or row.definition != open_def
            or state.values is not open_values
            or state.job == "decode"
        ):
            self._status(
                f"Patch Editor: {name_echo(row_name)} changed while 2D paste modal was open — paste again."
            )
            return
        grid = bench_grid(row.definition)
        new = apply_2d_paste(row.definition, replace(state, focus=True), grid, state.values, plan)
        if new.status is not None:
            self._status(new.status)
        self._pending_bench_operands.pop(row_name, None)
        self._bench_input_dirty.discard(row_name)
        self._v2_force_sync = True
        self._edit_changed(row_name, state, new)
        if self._body is not None:
            self._body.focus()

    def action_stage_record(self) -> None:
        """alt+s on a bench row: flush dirty inline input then stage merged value+axis record (F-4)."""
        row = self._bench_row()
        if row is None:
            return
        state = self._state_for(row.name)
        has_dirty = (row.name in self._bench_input_dirty) or (row.name in self._pending_bench_operands)
        if state.values is None or (has_dirty and state.job == "decode"):
            self._status(
                f"Patch Editor: {name_echo(row.name)} is still decoding — "
                "try again when its values show."
            )
            return
        if has_dirty and self._input is not None:
            if state.axis_cursor is not None:
                applied_ax = self._apply_axis_input(row, state, self._input.value)
                if applied_ax is None:
                    return
                state = applied_ax
                self._end_inline_edit()
                self._set_input_value("")
            else:
                applied = self._apply_bench_input(row, state, self._input.value)
                if applied is None or applied.status:
                    return
                state = self._as_axis_state(applied)
                self._end_inline_edit()
        combined = self._combined_edit(state)
        if not combined:
            self._status(f"Patch Editor: {name_echo(row.name)} has no bench edit to stage.")
            return
        self._enqueue("record", row.name, tuple(combined.items()))

    def record_staged(self, name, edit) -> None:
        """The record of ``name`` is staged: drop its merged value+axis edit when it still matches (F-3, F-4)."""
        self._end_inline_edit()
        self._pending_bench_operands.pop(name, None)
        self._bench_input_dirty.discard(name)
        raw_state = self.states.get(name)
        if raw_state is None:
            return
        state = self._as_axis_state(raw_state)
        if tuple(self._combined_edit(state).items()) == tuple(edit):
            self.states[name] = replace(
                state,
                edit={},
                undo=(),
                axis_edit={},
                axis_undo=(),
                preview=None,
                runs=(),
                status=None,
            )
        self._paint()

    def record_done(self, name) -> None:
        """The record of ``name`` finished: release the hold and resume the queue."""
        self._held = False
        self._stage_name = None
        self._start_next()
        self._busy_tick()

    def _busy_window(self):
        for ancestor in self.ancestors:
            if getattr(ancestor, "id", None) == "patch_sheet_win":
                return ancestor
        return None

    def _busy_stage_name(self):
        if self._stage_name is not None:
            return self._stage_name
        if self._active_job is not None and self._active_job[0] == "record":
            return self._active_job[1]
        return next(iter(self._records), None)

    def _busy_tick(self) -> None:
        """The cue tick: show the busy border and title of the window while a busy job has waited past the grace."""
        win = self._busy_window()
        if win is None:
            return
        name = self.selected_name
        job = busy_job(name, self.states.get(name), self._busy_stage_name())
        self._busy_asked = {k: v for k, v in self._busy_asked.items() if k == job}
        if job is not None:
            pending = time.monotonic() - self._busy_asked.setdefault(job, time.monotonic())
        if job is None or pending < BUSY_GRACE_S:
            self._busy_idle_look(win)
            if not self._busy_asked and self._busy_timer is not None:
                self._busy_timer.pause()
            return
        if self._busy_idle_title is None:
            self._busy_idle_title = win.border_title or ""
        win.styles.border = ("round", BUSY_COLOR)
        win.border_title = busy_title(
            str(self._busy_idle_title), job[0], job[1], pending, self._busy_frame, win.size.width - 4
        )
        self._busy_frame += 1

    def _busy_idle_look(self, win) -> None:
        if self._busy_idle_title is None:
            return
        for edge in ("border_top", "border_right", "border_bottom", "border_left"):
            win.styles.clear_rule(edge)
        win.border_title = self._busy_idle_title
        self._busy_idle_title = None
        win.refresh()

    def on_staging_sheet_selection_changed(self, event) -> None:
        """A bench row selected: keep its state and decode; a large row dropped: forget its values and everything derived from them."""
        name = event.name
        row = self._row()
        if row is None or row.name != name:
            return
        is_bench = row.kind in BENCH_KINDS
        for ancestor in self.ancestors:
            if getattr(ancestor, "id", None) == "patch_editor_panel":
                ancestor.set_class(is_bench, "-bench")
                break
        if name == self._last_selected and (not is_bench or name in self.states):
            return
        before = self._last_selected
        self._last_selected = name
        self._view += 1
        self._slot = []
        if before in self.states:
            before_row = next((r for r in self.rows if r.name == before), None)
            if before_row is not None and before_row.definition.element_count > BENCH_LARGE:
                self.states[before] = replace(
                    self._as_axis_state(self.states[before]),
                    values=None,
                    staged=None,
                    axes=(),
                    staged_axes=(),
                    axis_cursor=None,
                    lo=0.0,
                    hi=0.0,
                    strip=None,
                    labels=None,
                    staged_delta=None,
                )
        if is_bench:
            state = self._state_for(name)
            self.states[name] = replace(state, job="decode")
            self._enqueue("decode", name)
            if self._combined_edit(state):
                self._enqueue("preview", name)
        self._paint()

    def _select(self, index: int) -> None:
        self._end_inline_edit()
        self._pending_bench_operands.clear()
        self._bench_input_dirty.clear()
        super()._select(index)

    def show_page(self, names, definitions, a2l_data, image) -> None:
        """Rebuild the page rows, reset axis cursors on reload, and queue summary decodes (F-6)."""
        self._end_inline_edit()
        self._pending_bench_operands.clear()
        self._bench_input_dirty.clear()
        super().show_page(names, definitions, a2l_data, image)
        self._view += 1
        self._pages += 1
        shown = {row.name for row in self.rows}
        for name in list(self.states):
            if name not in shown:
                del self.states[name]
            else:
                st = self._as_axis_state(self.states[name])
                if st.axis_cursor is not None:
                    self.states[name] = replace(st, axis_cursor=None)
        self._page = []
        for row in self.rows:
            if row.kind in BENCH_KINDS and row.definition.element_count <= BENCH_LARGE:
                self.states[row.name] = replace(self._state_for(row.name), job="summary")
                self._page.append(("summary", row.name))
        self._start_next()

    @staticmethod
    def _same_image(prev, curr) -> bool:
        """Return True when two memory-map references describe the same image snapshot."""
        if prev is curr:
            return True
        if prev is None or curr is None:
            return False
        if getattr(prev, "_live", prev) is not getattr(curr, "_live", curr):
            return False
        return getattr(prev, "_journal", None) == getattr(curr, "_journal", None)

    def set_document(self, entries, image) -> None:
        """Rebuild the rows over the new document and requeue the changed bench work (F-1, F-2)."""
        self._end_inline_edit()
        self._pending_bench_operands.clear()
        self._bench_input_dirty.clear()
        image_changed = not self._same_image(self._image, image)
        super().set_document(entries, image)
        self.generation += 1
        selected_name = self.selected_name
        if image_changed:
            # Image unload or reload invalidates every row's image-derived
            # decoded values, axes, strips, and queued jobs, while preserving
            # operator edit/cursor state (R-PE-BENCH.78.2).
            self._view += 1
            self._pages += 1
            for name, raw_state in list(self.states.items()):
                st = self._as_axis_state(raw_state)
                self.states[name] = replace(
                    st,
                    values=None,
                    staged=None,
                    axes=(),
                    staged_axes=(),
                    lo=0.0,
                    hi=0.0,
                    strip=None,
                    labels=None,
                    refusal=None,
                    staged_delta=None,
                    preview=None,
                    runs=(),
                    job=None,
                )
            self._strip_widths.clear()
            self._records.clear()
            self._slot = []
            self._page = []
            for r in self.rows:
                if (
                    r.kind in BENCH_KINDS
                    and r.name != selected_name
                    and r.definition.element_count <= BENCH_LARGE
                ):
                    self.states[r.name] = replace(
                        self._state_for(r.name), job="summary"
                    )
                    self._page.append(("summary", r.name))
        else:
            self._page = [p for p in self._page if p[0] == "summary"] + [
                ("staged", r.name)
                for r in self.rows
                if r.kind in BENCH_KINDS
                and r.name != selected_name
                and r.definition.element_count <= BENCH_LARGE
                and (
                    self._holds_entry(r.definition)
                    or self._staged_differs(r.name)
                )
            ]
        row = self._bench_row()
        if row is not None:
            state = self._state_for(row.name)
            if image_changed or state.job == "decode":
                self.states[row.name] = replace(state, job="decode")
                self._enqueue("decode", row.name)
            elif self._holds_entry(row.definition) or self._staged_differs(row.name):
                self._enqueue("staged", row.name)
            if self._combined_edit(state):
                self._enqueue("preview", row.name)
        if image_changed:
            self._paint()
        self._start_next()

    def _staged_differs(self, name) -> bool:
        state = self.states.get(name)
        if state is None:
            return False
        if state.staged is not None and state.staged != state.values:
            return True
        staged_axes = getattr(state, "staged_axes", ()) or ()
        if not staged_axes:
            return False
        base_by_letter = {a.letter: a for a in state.axes}
        for s_ax in staged_axes:
            b_ax = base_by_letter.get(s_ax.letter)
            s_pts = s_ax.points or ()
            b_pts = (b_ax.points or ()) if b_ax is not None else ()
            if len(s_pts) != len(b_pts):
                return True
            for sp, bp in zip(s_pts, b_pts):
                if isinstance(sp, Decoded) and isinstance(bp, Decoded):
                    if sp.text != bp.text:
                        return True
                elif sp != bp:
                    return True
        return False

    def _holds_entry(self, definition) -> bool:
        """True when a document entry's bytes fall inside the definition's span."""
        if definition.address is None:
            return False
        end = definition.address + (definition.byte_length or 0)
        return any(
            address < end and address + len(data) > definition.address
            for address, data in self._entries
        )


def bench_submit(name: str, text: str) -> ArrayBenchSheet.BenchApplyRequested:
    """The apply request of a bench row's op input."""
    return ArrayBenchSheet.BenchApplyRequested(name, text)


def _editable(definition: Definition) -> bool:
    return True


def register_bench_kinds() -> None:
    """Register the bench kinds' KindOps (assignment only, idempotent)."""
    for kind in BENCH_KINDS:
        _KIND_OPS[kind] = KindOps(
            label="op =",
            editable=_editable,
            decode=_FALLBACK_OPS.decode,
            value_text=_FALLBACK_OPS.value_text,
            staged=_FALLBACK_OPS.staged,
            preview=bench_preview,
            detail=bench_detail,
            submit=bench_submit,
            cells=axis_bench_cells,
            bar=op_line,
            mark=axis_bench_mark,
        )


register_bench_kinds()
