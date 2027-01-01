"""The model of the Patch Editor's array, curve and map benches (Inc 9, group B1).

Pure module: the standard library, ``rich.text.Text`` and the I-2 types of
``a2l_definition`` only, no ``textual`` import. It builds the grid of a bench
definition, keeps the decoded values compact, holds each bench row's edit state
and moves its cursor and window. The lines that paint a bench live in
``definition_bench_view.py``; the sheet that keeps these states per row is
``patch_editor/bench_sheet.py``.

Unit U1 holds: ``Grid``, ``bench_grid``, ``BenchValues``, ``BenchState``,
``move_cursor``, ``page_cursor``, ``window_for``.
"""

from __future__ import annotations

import math
import re
from array import array
from dataclasses import dataclass, field, replace
from decimal import Decimal, ROUND_HALF_UP
from typing import Mapping, Sequence

from rich.text import Text

from .a2l_definition import (
    Decoded,
    DecodedAxis,
    DecodedValues,
    Definition,
    Encoded,
    Refusal,
    decode_definition,
    display_text,
    element_name,
)
from .definition_sheet import (
    Preview,
    SheetRow,
    SheetWidths,
    StagedOverlay,
    kind_word,
    name_echo,
    plain,
    range_cell,
    short_number,
)
from .insight_style import DGRAY

#: A bench cell position: ``(c, r)`` for a 2-D grid, ``(16 * r + c,)`` for a
#: flat grid, ``(k,)`` for a chart (CTX-PE-BENCH *Position*).
Position = tuple[int, ...]


@dataclass(frozen=True)
class Grid:
    """The grid of a bench definition.

    ``mode`` is "chart" (one row of ``nx`` points) or "grid"; ``nx`` / ``ny``
    are the columns and rows; ``count`` is the element count; ``layout`` is
    "2d" (a map or 2-D array) or "flat" (a 1-D or >= 3-D array, 16 columns).
    """

    mode: str
    nx: int
    ny: int
    count: int
    layout: str


@dataclass(frozen=True)
class BenchValues:
    """The decoded values of a bench row, kept compact in element order.

    ``numbers`` holds every element's number as a double (``nan`` for a missing
    or text element); ``texts`` is the element texts, parallel to ``numbers``
    with ``""`` for a number element, only when some element is a text, else
    ``None``; ``missing`` is the indexes of the missing (refused) and text
    elements.
    """

    numbers: array
    texts: tuple[str, ...] | None
    missing: frozenset[int]

    @staticmethod
    def from_decoded(decoded: DecodedValues) -> BenchValues:
        """Copy I-2's ``DecodedValues`` into a ``BenchValues``, dropping the I-2
        objects: element-order numbers in an ``array("d")``; a refused element
        or a text element stores ``nan`` and its index joins ``missing``."""
        numbers = array("d")
        missing: set[int] = set()
        texts: list[str] = []
        has_text = False
        for index, element in enumerate(decoded.values):
            if isinstance(element, Decoded) and _is_number(element.value):
                numbers.append(float(element.value))
                texts.append("")
            else:
                numbers.append(float("nan"))
                missing.add(index)
                if isinstance(element, Decoded):
                    has_text = True
                    texts.append(element.text)
                else:
                    texts.append("")
        return BenchValues(numbers, tuple(texts) if has_text else None, frozenset(missing))


def _is_number(value: object) -> bool:
    """True when ``value`` is an ``int`` or ``float`` (not a ``bool``)."""
    return isinstance(value, (int, float)) and not isinstance(value, bool)


@dataclass(frozen=True)
class BenchState:
    """A bench row's edit state, kept by row name for its lifetime.

    ``cursor`` / ``anchor`` are (col, row) cells (a chart's cursor is
    (point, 0)); ``origin`` is (row, col); ``edit`` is position -> text.
    ``status`` carries a refusal's text (``apply_tool`` and ``undo`` set it on
    a copy and never return a bare string). ``refusal`` is the I-2 refusal of
    the row's values decode, set by the bench worker with ``values`` None
    (the Current cell shows ``--``, R-PE-BENCH.14). ``staged_delta``: see
    :func:`staged_delta` (FX9c O-D).
    """

    cursor: tuple[int, int] = (0, 0)
    anchor: tuple[int, int] = (0, 0)
    tool: str = "s"
    edit: Mapping[Position, str] = field(default_factory=dict)
    undo: tuple[Mapping[Position, str], ...] = ()
    origin: tuple[int, int] = (0, 0)
    focus: bool = False
    values: BenchValues | None = None
    staged: BenchValues | None = None
    axes: tuple[DecodedAxis, ...] = ()
    preview: Encoded | Refusal | None = None
    job: str | None = None
    runs: tuple[tuple[int, bytes, bytes], ...] = ()
    lo: float = 0.0
    hi: float = 0.0
    strip: Text | None = None
    labels: tuple[tuple[str, ...], tuple[str, ...]] | None = None
    status: str | None = None
    refusal: Refusal | None = None
    staged_delta: tuple[BenchValues, BenchValues, float | None, int] | tuple[BenchValues, BenchValues, float | None] | None = field(default=None, compare=False, repr=False)


def bench_grid(definition: Definition) -> Grid:
    """The grid of a bench definition: a curve -> a chart of ``shape[0]``
    points; a map or 2-D array -> ``nx`` x ``ny`` ("2d"); a 1-D or >= 3-D array
    -> 16 columns, ``ceil(count / 16)`` rows ("flat")."""
    shape = definition.shape
    count = definition.element_count
    if count is None:
        count = 1
        for size in shape:
            count *= size
    if definition.kind == "curve":
        return Grid("chart", shape[0], 1, shape[0], "2d")
    if len(shape) == 2:
        return Grid("grid", shape[0], shape[1], count, "2d")
    return Grid("grid", 16, math.ceil(count / 16), count, "flat")


def _row_width(grid: Grid, row: int) -> int:
    """The number of cells in ``row`` (a flat grid's last row may be short)."""
    if grid.layout == "flat":
        return min(grid.nx, max(0, grid.count - grid.nx * row))
    return grid.nx


def move_cursor(state: BenchState, grid: Grid, dx: int, dy: int, extend: bool) -> BenchState:
    """Move the cursor one cell within the grid (no wrap); ``extend`` keeps the
    anchor, else the anchor follows the cursor.  The origin is left unchanged
    (the sheet calls ``window_for`` with the real shown sizes)."""
    col, row = state.cursor
    new_row = min(max(row + dy, 0), grid.ny - 1)
    new_col = min(max(col + dx, 0), _row_width(grid, new_row) - 1)
    anchor = state.anchor if extend else (new_col, new_row)
    return replace(state, cursor=(new_col, new_row), anchor=anchor)


def page_cursor(state: BenchState, grid: Grid, rows: int, direction: int) -> BenchState:
    """Move the cursor ``rows`` rows (clamped), anchor follows, origin unchanged."""
    col, row = state.cursor
    new_row = min(max(row + rows * direction, 0), grid.ny - 1)
    new_col = min(col, _row_width(grid, new_row) - 1)
    return replace(state, cursor=(new_col, new_row), anchor=(new_col, new_row))


def window_for(state: BenchState, grid: Grid, rows_shown: int, cols_shown: int) -> tuple[int, int]:
    """The least move of the origin that keeps the cursor inside the shown rows
    and columns; fewer than 1 shown row or column counts as 1."""
    rows_shown = max(1, rows_shown)
    cols_shown = max(1, cols_shown)
    origin_row, origin_col = state.origin
    col, row = state.cursor
    if row < origin_row:
        origin_row = row
    elif row >= origin_row + rows_shown:
        origin_row = row - rows_shown + 1
    if col < origin_col:
        origin_col = col
    elif col >= origin_col + cols_shown:
        origin_col = col - cols_shown + 1
    return origin_row, origin_col


# --------------------------------------------------------------------------- U2


#: The tool labels of CTX-PE-BENCH, by key letter.
_TOOL_LABELS = {"s": "Set", "d": "+Δ", "p": "×%", "i": "Interpolate", "m": "Smooth"}

#: The float datatypes (a result rounds to an integer only for a non-float
#: datatype whose conversion is none or IDENTICAL).
_FLOAT_DATATYPES = frozenset({"FLOAT16_IEEE", "FLOAT32_IEEE", "FLOAT64_IEEE"})

#: The operand *number text* grammar (the surrounding spaces are ``strip``ped).
_OPERAND_RE = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?")

#: The undo stack holds at most this many edits.
_UNDO_MAX = 32


def _position_of(grid: Grid, r: int, c: int) -> tuple:
    """The I-2 position of grid cell (col ``c``, row ``r``)."""
    if grid.mode == "chart":
        return (c,)
    if grid.layout == "2d":
        return (c, r)
    return (grid.nx * r + c,)


def _element_index(grid: Grid, position: tuple) -> int:
    """The element-order index of an I-2 position."""
    if grid.mode == "grid" and grid.layout == "2d":
        c, r = position
        return c + grid.nx * r
    return position[0]


def _current_text(definition: Definition, values: BenchValues, index: int) -> str:
    """The shown value text of element ``index`` (the Set no-op comparison)."""
    if index in values.missing:
        text = values.texts[index] if values.texts is not None else ""
        return text if text else "--"
    return display_text(definition, values.numbers[index])


def _refuse(state: BenchState, message: str) -> BenchState:
    """The same state with ``status`` set (an apply/undo refusal)."""
    return replace(state, status=f"Patch Editor: {message}")


def _finish_apply(state: BenchState, new_edit: Mapping[Position, str]) -> BenchState:
    """The state with ``new_edit`` applied, the old edit pushed on undo (≤ 32)."""
    undo = (state.undo + (state.edit,))[-_UNDO_MAX:]
    return replace(state, edit=new_edit, undo=undo, status=None)


def _tool_results(
    tool: str,
    grid: Grid,
    values: BenchValues,
    operand_number: float | None,
    state: BenchState,
) -> dict:
    """The tool's number for each cell it changes, in element order (R-PE-V2.20)."""
    lo_c, hi_c = sorted((state.anchor[0], state.cursor[0]))
    lo_r, hi_r = sorted((state.anchor[1], state.cursor[1]))
    results: dict = {}
    if tool in ("d", "p"):
        factor = 1 + operand_number / 100 if tool == "p" else 1.0
        for r in range(lo_r, hi_r + 1):
            for c in range(lo_c, min(hi_c, _row_width(grid, r) - 1) + 1):
                v = values.numbers[c + grid.nx * r]
                number = v * factor if tool == "p" else v + operand_number
                results[_position_of(grid, r, c)] = number
    elif tool in ("i", "m"):
        working = array("d", values.numbers)
        expected_arity = 2 if (grid.mode == "grid" and grid.layout == "2d") else 1
        for pos, edit_txt in state.edit.items():
            if not (
                isinstance(pos, tuple)
                and len(pos) == expected_arity
                and all(type(x) is int and x >= 0 for x in pos)
            ):
                continue
            if expected_arity == 2:
                ec, er = pos
                if ec >= grid.nx or er >= grid.ny:
                    continue
                idx = ec + grid.nx * er
            else:
                idx = pos[0]
            if not (0 <= idx < len(working)):
                continue
            parsed = parse_operand(edit_txt)
            if parsed is not None:
                working[idx] = parsed
        if tool == "i":
            span = hi_c - lo_c
            for r in range(lo_r, hi_r + 1):
                if hi_c >= _row_width(grid, r):
                    continue
                v0 = working[lo_c + grid.nx * r]
                v1 = working[hi_c + grid.nx * r]
                for c in range(lo_c + 1, hi_c):
                    number = v0 + (v1 - v0) * (c - lo_c) / span
                    results[_position_of(grid, r, c)] = number
        else:
            for r in range(lo_r, hi_r + 1):
                if hi_c >= _row_width(grid, r):
                    continue
                for c in range(lo_c + 1, hi_c):
                    number = (
                        working[c - 1 + grid.nx * r]
                        + working[c + grid.nx * r]
                        + working[c + 1 + grid.nx * r]
                    ) / 3
                    results[_position_of(grid, r, c)] = number
    return results


def selection_cells(state: BenchState, grid: Grid) -> list[tuple]:
    """The I-2 positions of the rectangle cursor..anchor in element order; a flat
    grid's cells past the element count are left out (R-PE-BENCH.52 … .56)."""
    lo_c, hi_c = sorted((state.anchor[0], state.cursor[0]))
    lo_r, hi_r = sorted((state.anchor[1], state.cursor[1]))
    cells: list[tuple] = []
    for r in range(lo_r, hi_r + 1):
        for c in range(lo_c, hi_c + 1):
            if grid.layout == "flat" and grid.nx * r + c >= grid.count:
                continue
            cells.append(_position_of(grid, r, c))
    return cells


def where_text(state: BenchState, grid: Grid) -> str:
    """The where of CTX-PE-BENCH (R-PE-BENCH.42, .50)."""
    if grid.mode == "chart":
        a, b = sorted((state.anchor[0], state.cursor[0]))
        return f"[{a}..{b}]" if a != b else f"[{a}]"
    if grid.layout == "2d":
        c0, c1 = sorted((state.anchor[0], state.cursor[0]))
        r0, r1 = sorted((state.anchor[1], state.cursor[1]))
        x = f"x{c0}" if c0 == c1 else f"x{c0}..{c1}"
        y = f"y{r0}" if r0 == r1 else f"y{r0}..{r1}"
        return f"[{x},{y}]"
    cells = selection_cells(state, grid)
    a, b = cells[0][0], cells[-1][0]
    return f"[{a}..{b}]" if a != b else f"[{a}]"


def parse_operand(text: str) -> float | None:
    """The operand's number: spaces around the *number text* grammar; ``None``
    when the text does not match or its double is not finite (R-PE-BENCH.62)."""
    body = text.strip()
    if not _OPERAND_RE.fullmatch(body):
        return None
    value = float(body)
    return value if math.isfinite(value) else None


def result_text(definition: Definition, value: float) -> str:
    """15 significant digits, then half away from zero to d decimals: 0 for an
    integer datatype with no conversion or IDENTICAL, else the definition's
    decimals; no decimals → the 15-digit text (R-PE-BENCH.57)."""
    decimals = definition.decimals
    if decimals is None:
        return f"{value:.15g}"
    datatype = definition.datatype
    conversion = definition.conversion_type
    if (
        datatype is not None
        and datatype not in _FLOAT_DATATYPES
        and conversion in (None, "IDENTICAL")
    ):
        decimals = 0
    quantized = Decimal(f"{value:.15g}").quantize(
        Decimal(1).scaleb(-decimals), rounding=ROUND_HALF_UP
    )
    return str(int(quantized)) if decimals == 0 else format(quantized, f".{decimals}f")


def undo(state: BenchState) -> BenchState:
    """Restore the newest undo entry; an empty stack keeps the edit and sets the
    nothing-to-undo status (R-PE-BENCH.59, .61)."""
    if not state.undo:
        return replace(state, status="Patch Editor: nothing to undo on the bench.")
    return replace(state, edit=state.undo[-1], undo=state.undo[:-1], status=None)


def _set_edit(definition: Definition, state: BenchState, grid: Grid, values: BenchValues, operand: str) -> BenchState:
    """Set: merge the operand text for every selected cell into existing edits (R-BE.7a)."""
    new_edit: dict[Position, str] = dict(state.edit)
    for position in selection_cells(state, grid):
        index = _element_index(grid, position)
        if operand != _current_text(definition, values, index):
            new_edit[position] = operand
        else:
            new_edit.pop(position, None)
    return _finish_apply(state, new_edit)


def apply_multi_set(
    definition: Definition,
    state: BenchState,
    grid: Grid,
    values: BenchValues,
    start_index: int,
    operands: Sequence[str],
) -> BenchState:
    """Set contiguous elements ``start_index .. start_index + len(operands) - 1`` into ``state.edit`` (R-BE.6a, R-BE.7a)."""
    if not operands:
        return _refuse(state, "Set needs at least one value.")
    if grid.nx <= 0 or start_index < 0 or start_index + len(operands) > grid.count:
        return _refuse(
            state,
            f"Multi-value span ({len(operands)} from #{start_index}) exceeds {grid.count} elements.",
        )
    new_edit: dict[Position, str] = dict(state.edit)
    for offset, operand in enumerate(operands):
        index = start_index + offset
        if grid.mode == "chart":
            position = (index,)
        elif grid.layout == "2d":
            r, c = divmod(index, grid.nx)
            position = _position_of(grid, r, c)
        else:
            position = (index,)
        if operand != _current_text(definition, values, index):
            new_edit[position] = operand
        else:
            new_edit.pop(position, None)
    return _finish_apply(state, new_edit)


def _precheck(definition, state, grid, values, operand) -> tuple[float | None, str | None]:
    """The operand number and None, or None and the refusal message."""
    label = _TOOL_LABELS.get(state.tool, "Set")
    if values.texts is not None:
        return None, f"{label} needs numbers — {name_echo(definition.name)} holds texts."
    operand_number: float | None = None
    if state.tool in ("d", "p"):
        operand_number = parse_operand(operand)
        if operand_number is None:
            return None, f"'{name_echo(operand)}' is not a number."
    columns = abs(state.cursor[0] - state.anchor[0])
    if state.tool == "i" and columns == 0:
        return None, f"{label} needs at least 2 columns in the selection."
    if state.tool == "m" and columns < 2:
        return None, f"{label} needs at least 3 columns in the selection."
    for position in selection_cells(state, grid):
        index = _element_index(grid, position)
        if index in values.missing or not math.isfinite(values.numbers[index]):
            return None, f"{element_name(definition, position)} has no value to change."
        if state.tool in ("i", "m") and position in state.edit:
            if parse_operand(state.edit[position]) is None:
                return None, f"{element_name(definition, position)} has an invalid edited value."
    return operand_number, None


def apply_tool(
    definition: Definition,
    state: BenchState,
    grid: Grid,
    values: BenchValues,
    operand: str,
) -> BenchState:
    """The current tool's results over the selection, each number through
    ``result_text``; cells whose result equals the current value leave the edit
    and the old edit is pushed on undo (≤ 32).  A refusal returns the same state
    with ``status`` set (R-PE-BENCH.51 … .58, .62 … .67)."""
    if state.tool == "s":
        return _set_edit(definition, state, grid, values, operand)
    operand_number, message = _precheck(definition, state, grid, values, operand)
    if message is not None:
        return _refuse(state, message)
    new_edit: dict[Position, str] = dict(state.edit)
    for position, number in _tool_results(state.tool, grid, values, operand_number, state).items():
        if not math.isfinite(number):
            label = _TOOL_LABELS.get(state.tool, "Set")
            name = element_name(definition, position)
            return _refuse(state, f"{label} gives a value that is not finite for {name}.")
        if number != values.numbers[_element_index(grid, position)]:
            new_edit[position] = result_text(definition, number)
        else:
            new_edit.pop(position, None)
    return _finish_apply(state, new_edit)


# --------------------------------------------------------------------------- U3


#: The seven levels of a summary strip, level 1..7 -> index 0..6. Never the
#: full-height block: it joins the cell above and below in a terminal
#: (F-R14-1, R-PE-BENCH.107).
_BLOCKS = "▁▂▃▄▅▆▇"

#: The ramp background endpoints (step 0 -> step 11) of CTX-PE-BENCH.
_RAMP_LO = (0x1C, 0x24, 0x38)
_RAMP_HI = (0x91, 0xAB, 0xEC)


def finite_range(numbers, missing) -> tuple[float, float]:
    """The least and greatest finite value of ``numbers``, skipping the indexes
    in ``missing`` and non-finite values; (0.0, 0.0) with none."""
    lo = math.inf
    hi = -math.inf
    for index, value in enumerate(numbers):
        if index in missing or not math.isfinite(value):
            continue
        if value < lo:
            lo = value
        if value > hi:
            hi = value
    if lo == math.inf:
        return 0.0, 0.0
    return lo, hi


def ramp_step(v: float, lo: float, hi: float) -> int:
    """The 12-step ramp step of ``v`` over ``[lo, hi]``: round(t × 11) clamped
    to 0..11; t is 0 when lo == hi (no division)."""
    if lo == hi:
        return 0
    t = (v - lo) / (hi - lo)
    return min(11, max(0, round(t * 11)))


def ramp_style(step: int) -> str:
    """The rich style of a ramp step: the background interpolated linearly
    between #1c2438 (step 0) and #91abec (step 11), white foreground below
    step 6, dark above."""
    t = step / 11
    lo_r, lo_g, lo_b = _RAMP_LO
    hi_r, hi_g, hi_b = _RAMP_HI
    r = round(lo_r + (hi_r - lo_r) * t)
    g = round(lo_g + (hi_g - lo_g) * t)
    b = round(lo_b + (hi_b - lo_b) * t)
    fg = "#ffffff" if step < 6 else "#101828"
    return f"{fg} on #{r:02X}{g:02X}{b:02X}"


def bench_mark(row: SheetRow, state: BenchState | None) -> str:
    """The mark glyph: ◆ while the edit is not empty, ● while staged, else a
    space (never read from the formula text, R-PE-BENCH.18)."""
    if state is not None and state.edit:
        return "◆"
    if row.is_staged:
        return "●"
    return " "


def summary_strip(values: BenchValues, grid: Grid, width: int) -> Text:
    """A one-line summary of the values, at most ``width`` cells: one of seven
    blocks (never the full-height one) per k-th point (k = ceil(n/width)) of a
    chart, or per k-th column of a grid at the level of its finite mean; lo/hi
    over the finite values only (a non-finite point or an all-missing column is
    a space). Painted in DGRAY with no ground of its own (R-PE-BENCH.107/.108)."""
    if width <= 0:
        return Text()
    lo, hi = finite_range(values.numbers, values.missing)
    line = Text()
    if grid.mode == "chart":
        k = max(1, math.ceil(grid.nx / width))
        for point in range(0, grid.nx, k):
            value = values.numbers[point]
            if point in values.missing or not math.isfinite(value):
                line.append(" ")
                continue
            t = 0.0 if lo == hi else (value - lo) / (hi - lo)
            line.append(_BLOCKS[round(t * 6)], style=DGRAY)
        return line
    k = max(1, math.ceil(grid.nx / width))
    for column in range(0, grid.nx, k):
        total = 0.0
        count = 0
        for row in range(grid.ny):
            index = column + grid.nx * row
            if index >= grid.count:
                continue
            value = values.numbers[index]
            if index in values.missing or not math.isfinite(value):
                continue
            total += value
            count += 1
        if count == 0:
            line.append(" ")
            continue
        t = 0.0 if lo == hi else (total / count - lo) / (hi - lo)
        line.append(_BLOCKS[round(t * 6)], style=DGRAY)
    return line


def _max_delta(values: BenchValues, edit: Mapping[Position, str], grid: Grid) -> float | None:
    """The largest finite |shown - current| over edited finite cells; None on no pair or overflow."""
    best: float | None = None
    for position, text in edit.items():
        index = _element_index(grid, position)
        current = values.numbers[index]
        if not math.isfinite(current):
            continue
        try:
            shown = float(text)
        except (TypeError, ValueError):
            continue
        if not math.isfinite(shown):
            continue
        delta = abs(shown - current)
        if not math.isfinite(delta):
            return None
        if best is None or delta > best:
            best = delta
    return best


def _bench_numbers_differ(current: float, new: float) -> bool:
    """Return True when two decoded numbers differ (NaN equals NaN, zero sign counts)."""
    if math.isnan(current) and math.isnan(new):
        return False
    return current != new or math.copysign(1.0, current) != math.copysign(1.0, new)


def staged_change_summary(values: BenchValues, staged: BenchValues) -> tuple[int, float | None]:
    """Compute ``(changed_cells, max_finite_delta)`` between image and staged values (``n/a`` on overflow)."""
    if staged is values or (
        staged.numbers.tobytes() == values.numbers.tobytes() and staged.texts == values.texts
    ):
        return 0, None
    count, best, overflowed = 0, None, False
    has_texts = values.texts is not None or staged.texts is not None
    v_texts = values.texts
    s_texts = staged.texts
    for index, (current, new) in enumerate(zip(values.numbers, staged.numbers)):
        text_differs = has_texts and (
            (v_texts[index] if v_texts is not None and index < len(v_texts) else "")
            != (s_texts[index] if s_texts is not None and index < len(s_texts) else "")
        )
        if not _bench_numbers_differ(current, new) and not text_differs:
            continue
        count += 1
        if math.isfinite(current) and math.isfinite(new):
            gap = abs(new - current)
            if not math.isfinite(gap):
                overflowed = True
            elif best is None or gap > best:
                best = gap
    return count, None if overflowed else best


def _max_staged_delta(values: BenchValues, staged: BenchValues) -> float | None:
    """The largest finite |staged - current| over all finite pairs; None with none or overflow."""
    best: float | None = None
    for current, staged_value in zip(values.numbers, staged.numbers):
        if not (math.isfinite(current) and math.isfinite(staged_value)):
            continue
        delta = abs(staged_value - current)
        if not math.isfinite(delta):
            return None
        if best is None or delta > best:
            best = delta
    return best


def staged_delta(
    values: BenchValues, staged: BenchValues
) -> tuple[BenchValues, BenchValues, float | None, int]:
    """``BenchState.staged_delta``: worker-built ``(values, staged, max_finite_delta, changed_count)``."""
    count, best = staged_change_summary(values, staged)
    return values, staged, best, count


def _changed_cells(definition: Definition, state: BenchState, grid: Grid) -> dict[Position, str]:
    """The edit cells whose shown value text differs from the current one
    (the k of the New and Δ cells, CTX-PE-BENCH array row cells)."""
    if state.values is None:
        return dict(state.edit)
    return {
        position: text
        for position, text in state.edit.items()
        if text != _current_text(definition, state.values, _element_index(grid, position))
    }


def _delta_text(row: SheetRow, state: BenchState | None, grid: Grid) -> Text:
    """The Δ cell: ✗ refused, max |Δ| over the edit, or max |Δ| staged."""
    if state is None:
        return Text("")
    if isinstance(state.preview, Refusal):
        return Text("✗ refused")
    if state.edit:
        if state.values is None:
            return Text("max |Δ| -")
        best = _max_delta(state.values, _changed_cells(row.definition, state, grid), grid)
        return Text("max |Δ| -" if best is None else f"max |Δ| {short_number(best)}")
    if row.is_staged and state.staged is not None and state.values is not None:
        cached = state.staged_delta
        if cached is not None and cached[0] is state.values and cached[1] is state.staged:
            best = cached[2]
        else:
            best = _max_staged_delta(state.values, state.staged)
        return Text("max |Δ| - staged" if best is None else f"max |Δ| {short_number(best)} staged")
    return Text("")


def count_text(n: int, word: str) -> str:
    """``n`` and ``word``, the word plural unless ``n`` is 1 (`1 cell`, `2 cells`)."""
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def bench_cells(
    row: SheetRow, state: BenchState | None, widths: SheetWidths
) -> tuple[Text, Text, Text, Text, Text]:
    """The array row cells (Kind, Current, New, Limits, Δ) of CTX-PE-BENCH; Limits
    is the range form of CTX-PE-DEF (``range_cell``)."""
    definition = row.definition
    grid = bench_grid(definition)
    count = grid.count

    kind = plain(kind_word(definition))
    if definition.kind == "map":
        kind = f"{kind} {grid.nx}x{grid.ny}"

    if state is not None and state.values is not None:
        strip = state.strip if state.strip is not None else Text()
        current = strip.copy()
        current.append(f" {count}")
    elif state is not None and state.job in ("summary", "decode"):
        current = Text(f"… {count}")
    elif state is not None and state.refusal is not None:
        current = Text("--")
    else:
        current = Text(f"{count} values")

    changed = len(_changed_cells(definition, state, grid)) if state is not None else 0
    new = Text(count_text(changed, "pt" if grid.mode == "chart" else "cell") if changed else "·")

    limits_text = range_cell(definition.limits.lower, definition.limits.upper)

    return Text(kind), current, new, limits_text, _delta_text(row, state, grid)


def bench_preview(
    definition: Definition, a2l_data: dict, text: str, overlay: StagedOverlay
) -> Preview:
    """The bench never previews on a keystroke: a Preview with no result (the
    preview job runs off the thread after an apply, R-PE-BENCH.66)."""
    return Preview(result=None, decoded=None)


# --------------------------------------------------------------------------- Track 3 inc-4: 2D Bulk Paste

BENCH_PASTE_MAX_CHARS = 65535
BENCH_PASTE_MAX_CELLS = 4096

_PASTE_ELEM_BYTES: Mapping[str, int] = {
    "UBYTE": 1,
    "SBYTE": 1,
    "BYTE": 1,
    "UWORD": 2,
    "SWORD": 2,
    "WORD": 2,
    "FLOAT16_IEEE": 2,
    "ULONG": 4,
    "SLONG": 4,
    "LONG": 4,
    "FLOAT32_IEEE": 4,
    "A_UINT64": 8,
    "A_INT64": 8,
    "FLOAT64_IEEE": 8,
}

_HEX_BYTE_2_RE = re.compile(r"^[0-9a-fA-F]{2}$")
_HEX_WORD_0X_RE = re.compile(r"^0[xX]([0-9a-fA-F]+)$")


@dataclass(frozen=True)
class BenchPastePlan:
    """Validated 2D bulk paste plan over a bench grid (R-PE-V2.36, R-PE-V2.37)."""

    ok: bool
    rows: int
    cols: int
    cell_count: int
    origin: tuple[int, int]
    target_matches_selection: bool
    max_delta: float | None
    updates: tuple[tuple[Position, str], ...]
    error: str | None


def _parse_paste_matrix(
    text: str, base: str, elem_size: int
) -> tuple[list[list[str]] | None, str | None]:
    """Split and validate rectangular TSV/CSV/whitespace/hex 2D paste text fail-closed."""
    if not isinstance(text, str) or not text:
        return None, "Paste buffer is empty."
    if len(text) > BENCH_PASTE_MAX_CHARS:
        return None, f"Paste exceeds {BENCH_PASTE_MAX_CHARS} character cap."
    for ch in text:
        code = ord(ch)
        if not (0x20 <= code <= 0x7E or ch in "\t\r\n"):
            return None, "Non-ASCII, control, bidi, or surrogate character refused in paste."
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = norm.split("\n")
    while raw_lines and raw_lines[-1].strip() == "":
        raw_lines.pop()
    if not raw_lines:
        return None, "Paste buffer is empty."
    if any(ln.strip() == "" for ln in raw_lines):
        return None, "Blank line inside pasted matrix refused."

    has_tab = any("\t" in ln for ln in raw_lines)
    has_comma = (not has_tab) and any("," in ln for ln in raw_lines)
    matrix: list[list[str]] = []
    expected_cols: int | None = None
    for row_idx, line in enumerate(raw_lines, start=1):
        if has_tab:
            cells = [cell.strip() for cell in line.split("\t")]
            if any(c == "" for c in cells):
                return None, f"Empty cell in row {row_idx} refused."
        elif has_comma:
            cells = [cell.strip() for cell in line.split(",")]
            if any(c == "" for c in cells):
                return None, f"Empty cell in row {row_idx} refused."
        else:
            tokens = line.split()
            if not tokens:
                return None, f"Empty row {row_idx} refused."
            if base == "hex":
                if elem_size <= 0:
                    return None, "Unsupported datatype width for hex paste."
                prefixed = [tok.startswith(("0x", "0X")) for tok in tokens]
                if all(prefixed):
                    cells = tokens
                elif any(prefixed):
                    return None, f"Mixed 0x words and bare hex bytes in row {row_idx} refused."
                else:
                    if len(tokens) % elem_size != 0:
                        return (
                            None,
                            f"Row {row_idx} has {len(tokens)} hex byte(s), not a multiple of {elem_size} B.",
                        )
                    cells = [
                        " ".join(tokens[i : i + elem_size])
                        for i in range(0, len(tokens), elem_size)
                    ]
            else:
                cells = tokens
        if expected_cols is None:
            expected_cols = len(cells)
        elif len(cells) != expected_cols:
            return (
                None,
                f"Ragged paste matrix: row {row_idx} has {len(cells)} column(s), expected {expected_cols}.",
            )
        matrix.append(cells)

    rows = len(matrix)
    cols = expected_cols or 0
    if rows <= 0 or cols <= 0:
        return None, "Paste buffer is empty."
    if rows * cols > BENCH_PASTE_MAX_CELLS:
        return None, f"Paste exceeds {BENCH_PASTE_MAX_CELLS} cell cap ({rows * cols} cells)."
    return matrix, None


def _scalar_paste_def(definition: Definition, elem_size: int) -> Definition:
    """Build a synthetic 1-element scalar Definition for canonical hex cell decoding (F-3)."""
    conv = definition.conversion_type
    kind = "enum" if conv == "TAB_VERB" else "number"
    method_name = definition.method_name
    if conv not in (None, "IDENTICAL") and method_name in (None, "NO_COMPU_METHOD"):
        method_name = "__SYNTH_METHOD__"
    return replace(
        definition,
        kind=kind,
        address=0,
        byte_length=elem_size,
        method_name=method_name,
        shape=(),
        element_count=1,
        values_offset=0,
        index_mode=None,
        record_layout=None,
        axes=(),
        shared_with=None,
        refusal=None,
    )


def _canonical_paste_number(value: int | float) -> str:
    """Format a finite numeric value losslessly without rounding to display decimals (F-3, F-15)."""
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    fv = float(value)
    if fv == 0.0:
        return "0"
    if fv.is_integer() and abs(fv) < 1e15:
        return str(int(fv))
    return repr(fv)


def _decode_hex_paste_cell(
    token: str,
    scalar_def: Definition,
    elem_size: int,
    a2l_data: dict | None,
) -> tuple[str | None, str | None]:
    """Decode one hex cell (0x word or spaced 2-hex bytes) canonically through a2l_definition (F-3)."""
    if elem_size <= 0:
        return None, "Unsupported datatype width for hex paste."
    body = token.strip()
    if not body:
        return None, "Empty hex cell."
    byte_order = "big" if scalar_def.byte_order == "big" else "little"
    m_word = _HEX_WORD_0X_RE.match(body)
    if m_word is not None:
        digits = m_word.group(1)
        if len(digits) > elem_size * 2:
            return None, f"Hex word '{name_echo(body)}' exceeds {elem_size} B width."
        raw_bytes = int(digits, 16).to_bytes(elem_size, byte_order, signed=False)
    else:
        parts = body.split()
        if len(parts) != elem_size:
            return (
                None,
                f"Hex cell '{name_echo(body)}' needs {elem_size} byte(s), got {len(parts)}.",
            )
        vals: list[int] = []
        for part in parts:
            if not _HEX_BYTE_2_RE.match(part):
                return None, f"Invalid hex byte '{name_echo(part)}'."
            vals.append(int(part, 16))
        raw_bytes = bytes(vals)

    mem = {idx: b for idx, b in enumerate(raw_bytes)}
    scrubbed_a2l = {"compu_tabs_by_name": (a2l_data or {}).get("compu_tabs_by_name") or {}}
    dec = decode_definition(scalar_def, scrubbed_a2l, mem)
    if isinstance(dec, Refusal):
        return None, plain(dec.message)
    if scalar_def.kind == "enum":
        if dec.value is None:
            return None, f"Unmatched enum code '{name_echo(body)}'."
        return str(dec.value), None
    if not _is_number(dec.value) or not math.isfinite(float(dec.value)):
        return None, f"Non-finite decoded value from '{name_echo(body)}'."
    return _canonical_paste_number(dec.value), None


def parse_2d_paste(
    text: str,
    base: str,
    definition: Definition,
    grid: Grid,
    values: BenchValues,
    state: BenchState,
    *,
    a2l_data: dict | None = None,
) -> BenchPastePlan:
    """Parse and validate a rectangular 2D bench paste without mutating state (R-PE-V2.36/.37)."""
    def _fail(msg: str, origin: tuple[int, int] = (0, 0), rows: int = 0, cols: int = 0) -> BenchPastePlan:
        return BenchPastePlan(False, rows, cols, 0, origin, False, None, (), msg)

    if base not in ("phys", "hex"):
        return _fail(f"Unsupported paste base '{name_echo(str(base))}'.")
    if definition.refusal is not None:
        return _fail(plain(definition.refusal.message))
    if grid.nx <= 0 or grid.ny <= 0 or grid.count <= 0:
        return _fail("Bench grid has no editable cells.")

    elem_size = _PASTE_ELEM_BYTES.get((definition.datatype or "").upper(), 0)
    if base == "hex" and (
        (values.texts is not None and definition.conversion_type != "TAB_VERB")
        or elem_size <= 0
    ):
        return _fail("Hex 2D paste requires a numeric or TAB_VERB datatype with fixed byte width.")

    matrix, err = _parse_paste_matrix(text, base, elem_size)
    if err is not None or matrix is None:
        return _fail(err or "Invalid paste.")

    rows = len(matrix)
    cols = len(matrix[0])
    lo_c, hi_c = sorted((state.anchor[0], state.cursor[0]))
    lo_r, hi_r = sorted((state.anchor[1], state.cursor[1]))
    sel_cols = hi_c - lo_c + 1
    sel_rows = hi_r - lo_r + 1

    if sel_cols > 1 or sel_rows > 1:
        origin = (lo_c, lo_r)
        if cols != sel_cols or rows != sel_rows:
            return _fail(
                f"Paste shape {cols}x{rows} does not match selection {sel_cols}x{sel_rows}.",
                origin=origin,
                rows=rows,
                cols=cols,
            )
        target_matches_selection = True
    else:
        origin = state.cursor
        target_matches_selection = False

    c0, r0 = origin
    if c0 < 0 or r0 < 0 or c0 + cols > grid.nx or r0 + rows > grid.ny:
        return _fail(
            f"Paste shape {cols}x{rows} at ({c0},{r0}) exceeds grid {grid.nx}x{grid.ny}.",
            origin=origin,
            rows=rows,
            cols=cols,
        )

    scalar_def = _scalar_paste_def(definition, elem_size) if base == "hex" else None
    updates: list[tuple[Position, str]] = []
    max_delta: float | None = None
    for r in range(rows):
        for c in range(cols):
            gc, gr = c0 + c, r0 + r
            pos = _position_of(grid, gr, gc)
            idx = _element_index(grid, pos)
            if idx < 0 or idx >= grid.count:
                return _fail(
                    f"Paste cell ({gc},{gr}) exceeds {grid.count} elements.",
                    origin=origin,
                    rows=rows,
                    cols=cols,
                )
            tok = matrix[r][c]
            if base == "hex":
                assert scalar_def is not None
                val_text, cell_err = _decode_hex_paste_cell(tok, scalar_def, elem_size, a2l_data)
                if cell_err is not None or val_text is None:
                    return _fail(cell_err or "Invalid hex cell.", origin=origin, rows=rows, cols=cols)
                num_val = parse_operand(val_text)
            elif values.texts is not None:
                val_text = tok
                num_val = None
            else:
                num_val = parse_operand(tok)
                if num_val is None:
                    return _fail(
                        f"'{name_echo(tok)}' at row {r + 1}, col {c + 1} is not a finite number.",
                        origin=origin,
                        rows=rows,
                        cols=cols,
                    )
                val_text = tok.strip()
            if (
                num_val is not None
                and idx not in values.missing
                and idx < len(values.numbers)
                and math.isfinite(values.numbers[idx])
            ):
                delta = abs(num_val - values.numbers[idx])
                if math.isfinite(delta):
                    max_delta = delta if max_delta is None else max(max_delta, delta)
            updates.append((pos, val_text))

    return BenchPastePlan(
        ok=True,
        rows=rows,
        cols=cols,
        cell_count=len(updates),
        origin=origin,
        target_matches_selection=target_matches_selection,
        max_delta=max_delta,
        updates=tuple(updates),
        error=None,
    )


def apply_2d_paste(
    definition: Definition,
    state: BenchState,
    grid: Grid,
    values: BenchValues,
    plan: BenchPastePlan,
) -> BenchState:
    """Apply a validated 2D paste plan atomically onto ``state.edit`` with single-step undo."""
    if not plan.ok or not plan.updates:
        return _refuse(state, plan.error or "Invalid 2D paste.")
    new_edit: dict[Position, str] = dict(state.edit)
    for position, value_text in plan.updates:
        idx = _element_index(grid, position)
        if value_text != _current_text(definition, values, idx):
            new_edit[position] = value_text
        else:
            new_edit.pop(position, None)
    return _finish_apply(state, new_edit)
