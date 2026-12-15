"""Pure 4-base transcoder and adaptive V2 sheet geometry for Patch Editor (R-PE-V2.1..R-PE-V2.8).

Presentation-pure module (C-7): standard library, ``rich.text.Text``, and pure A2L /
sheet model helpers only — zero ``textual`` imports, zero file I/O, and zero raw
``#RRGGBB`` hex literals (all color tokens come from ``insight_style`` and
``definition_sheet``).
"""
from __future__ import annotations

import math
import struct
from dataclasses import dataclass
from typing import Optional, Sequence

from rich.text import Text

from .a2l_definition import Decoded, Definition, Encoded, Refusal, _parse_number_text
from .definition_bench import (
    BenchState,
    BenchValues,
    Grid,
    _element_index,
    bench_grid,
    count_text,
    where_text,
)
from .definition_sheet import (
    Preview,
    SheetRow,
    SheetWidths,
    _ODD_GROUND,
    _PENDING_STYLE,
    _REFUSED_STYLE,
    _SELECTED_GROUND,
    _STAGED_STYLE,
    _after_bytes,
    _as_float,
    _bench_cells,
    _bounds,
    _changed_positions,
    _fit,
    _has_position,
    _is_pending,
    _mark,
    _new_value,
    _numeric,
    _read,
    _resolve,
    _ruler_value,
    _signed,
    _stock_cells,
    _stored_text,
    _text_cell,
    _tone,
    _trim,
    clip,
    ops_for,
    plain,
    short_number,
)
from .insight_style import (
    CYAN,
    DEPTH_BORDER,
    DGRAY,
    GREEN,
    HILITE,
    PURPLE,
    RED,
    VALUE,
    YELLOW,
)

BASES: tuple[str, ...] = ("phys", "dec", "hex", "utf")
BASE_LABELS: dict[str, str] = {"phys": "Phys", "dec": "Dec", "hex": "Hex", "utf": "UTF-8"}

_INT_FMT: dict[str, tuple[str, int, int, int]] = {
    "UBYTE": ("B", 1, 0, 255),
    "BYTE": ("B", 1, 0, 255),
    "SBYTE": ("b", 1, -128, 127),
    "UWORD": ("H", 2, 0, 65535),
    "WORD": ("H", 2, 0, 65535),
    "SWORD": ("h", 2, -32768, 32767),
    "ULONG": ("I", 4, 0, 4294967295),
    "LONG": ("I", 4, 0, 4294967295),
    "SLONG": ("i", 4, -2147483648, 2147483647),
    "A_UINT64": ("Q", 8, 0, (1 << 64) - 1),
    "A_INT64": ("q", 8, -(1 << 63), (1 << 63) - 1),
}

_SHORT_TYPE_MAP: dict[str, str] = {
    "UBYTE": "u8",
    "BYTE": "u8",
    "SBYTE": "s8",
    "UWORD": "u16",
    "WORD": "u16",
    "SWORD": "s16",
    "ULONG": "u32",
    "LONG": "u32",
    "SLONG": "s32",
    "A_UINT64": "u64",
    "A_INT64": "s64",
    "FLOAT16_IEEE": "f16",
    "FLOAT32_IEEE": "f32",
    "FLOAT64_IEEE": "f64",
}

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _elem_size_for_datatype(dt: Optional[str]) -> int:
    """Byte width of one element for an A2L datatype (R-BE.6a, R-BE.7b)."""
    if dt == "FLOAT16_IEEE":
        return 2
    if dt == "FLOAT32_IEEE":
        return 4
    if dt == "FLOAT64_IEEE":
        return 8
    return _INT_FMT.get(dt or "", ("H", 2, 0, 65535))[1]


@dataclass(frozen=True)
class FourBasePair:
    """Immutable Before -> After snapshot across Physical, Raw Dec, Raw Hex, and UTF-8 (R-PE-V2.1)."""

    target_label: str
    address: Optional[int]
    byte_length: int
    type_tag: str
    formula: str
    unit: str
    phys_before: str
    phys_after: str
    dec_before: str
    dec_after: str
    hex_before: str
    hex_after: str
    utf_before: str
    utf_after: str
    before_bytes: tuple[Optional[int], ...]
    after_bytes: tuple[Optional[int], ...]
    lead_bytes: tuple[Optional[int], ...]
    trail_bytes: tuple[Optional[int], ...]
    delta_note: str
    verdict_text: str
    verdict_style: str
    changed: bool
    is_refused: bool = False
    bench_tool: str = ""
    dec_input: str = ""
    hex_input: str = ""
    utf_input: str = ""


def format_hex(data: Sequence[Optional[int]], limit: int = 8) -> str:
    """Format a byte sequence as spaced uppercase hex with ``--`` for missing bytes (R-PE-V2.1, R-PE-V2.2)."""
    head = " ".join("--" if b is None else f"{b & 0xFF:02X}" for b in data[:limit])
    return head + (f" … ({len(data)} B)" if len(data) > limit else "")


def format_dec_bytes(data: Sequence[Optional[int]], limit: int = 6) -> str:
    """Format a byte sequence as unsigned decimal integers (R-PE-V2.2)."""
    if not data or all(b is None for b in data):
        return "--"
    parts = ["--" if b is None else str(b & 0xFF) for b in data[:limit]]
    tail = f" … ({len(data)} B)" if len(data) > limit else ""
    return " ".join(parts) + tail


def format_utf(data: Sequence[Optional[int]], *, is_text: bool = False, limit: int = 18) -> str:
    """Format a C-17-scrubbed UTF-8/ASCII preview with NUL padding or escape hints (R-PE-V2.2, R-PE-V2.5)."""
    if not data or all(b is None for b in data):
        return "--"
    raw = bytes(0 if b is None else (b & 0xFF) for b in data)
    if is_text:
        trimmed = raw.rstrip(b"\x00")
        txt = plain(trimmed.decode("utf-8", errors="replace"))
        shown = clip(txt, limit)
        nul_cnt = len(raw) - len(trimmed)
        return f'"{shown}" (+{nul_cnt} NUL)' if nul_cnt > 0 else f'"{shown}"'
    chars = "".join(chr(b) if 32 <= b <= 126 else "·" for b in raw[:limit])
    escapes = "".join(f"\\x{b:02x}" for b in raw[:4])
    if len(raw) > 4:
        escapes += "…"
    return f'"{chars}" ({escapes})'


def _short_type(d: Definition) -> str:
    if d.kind == "text":
        return f"ascii[{d.byte_length or 0}]"
    base = _SHORT_TYPE_MAP.get(d.datatype or "", d.datatype or "?")
    end = "be" if d.byte_order == "big" else "le"
    return f"{base} {end}"


def _formula_str(d: Definition) -> str:
    if d.kind == "text":
        return f"UTF-8 / ASCII ({d.byte_length or 0} B)"
    ct = d.conversion_type or "IDENTICAL"
    if ct == "LINEAR" and d.coeffs_linear:
        a, b = d.coeffs_linear
        if a is not None and b is not None:
            scale = f"{a:g}*raw" if a != 1 else "raw"
            if b != 0:
                scale += f" + {b:g}"
            return f"LINEAR: phys = {scale}"
    return ct


def _pack_scalar(val: float, definition: Definition) -> tuple[Optional[int], ...]:
    dt = definition.datatype or "UWORD"
    order = ">" if definition.byte_order == "big" else "<"
    raw_num = val
    if definition.conversion_type == "LINEAR" and definition.coeffs_linear:
        a, b = definition.coeffs_linear
        if a:
            raw_num = (val - (b or 0.0)) / a
    if not math.isfinite(raw_num):
        return (None,) * _elem_size_for_datatype(dt)
    if dt == "FLOAT16_IEEE":
        try:
            return tuple(struct.pack(order + "e", float(raw_num)))
        except (OverflowError, struct.error):
            return (None, None)
    if dt == "FLOAT32_IEEE":
        try:
            return tuple(struct.pack(order + "f", float(raw_num)))
        except (OverflowError, struct.error):
            return (None, None, None, None)
    if dt == "FLOAT64_IEEE":
        try:
            return tuple(struct.pack(order + "d", float(raw_num)))
        except (OverflowError, struct.error):
            return (None,) * 8
    fmt, _sz, lo_i, hi_i = _INT_FMT.get(dt, ("H", 2, 0, 65535))
    ival = max(lo_i, min(hi_i, int(round(raw_num))))
    return tuple(struct.pack(order + fmt, ival))


def _decode_raw_int(data: Sequence[Optional[int]], definition: Definition) -> Optional[str]:
    if not data or any(b is None for b in data):
        return None
    raw = bytes(b & 0xFF for b in data)
    dt = definition.datatype or ""
    order = ">" if definition.byte_order == "big" else "<"
    if dt in _INT_FMT:
        fmt, sz, _lo, _hi = _INT_FMT[dt]
        if len(raw) >= sz:
            return str(struct.unpack(order + fmt, raw[:sz])[0])
    if dt == "FLOAT16_IEEE" and len(raw) >= 2:
        return f"{struct.unpack(order + 'H', raw[:2])[0]} (u16)"
    if dt == "FLOAT32_IEEE" and len(raw) >= 4:
        return f"{struct.unpack(order + 'I', raw[:4])[0]} (u32)"
    if dt == "FLOAT64_IEEE" and len(raw) >= 8:
        return f"{struct.unpack(order + 'Q', raw[:8])[0]} (u64)"
    return None


def _utf_input_value(data: Sequence[Optional[int]], *, is_text: bool) -> str:
    """Full untruncated UTF-8 input string; non-empty printable/dot string for numeric rows (R-BE.7b, R-E3-7)."""
    if not data or all(b is None for b in data):
        return "" if is_text else "--"
    raw = bytes(0 if b is None else (b & 0xFF) for b in data)
    if is_text:
        return plain(raw.rstrip(b"\x00").decode("utf-8", errors="replace"))
    return "".join(chr(b) if 32 <= b <= 126 else "·" for b in raw)


def _bench_cell_index(d: Definition, state: BenchState) -> tuple[int, int]:
    grid = bench_grid(d)
    c, r = state.cursor
    if grid.mode == "chart":
        elem_idx = max(0, min(grid.count - 1, c))
    elif grid.layout == "2d":
        elem_idx = max(0, min(grid.count - 1, r * grid.nx + c))
    else:
        elem_idx = max(0, min(grid.count - 1, grid.nx * r + c))
    elem_size = _elem_size_for_datatype(d.datatype)
    return elem_idx, elem_size


def four_base_for_row(
    row: SheetRow,
    preview: Optional[Preview],
    state: Optional[BenchState] = None,
) -> FourBasePair:
    """Compute live synchronized 4-base Before -> After snapshot for any SheetRow (R-PE-V2.1..R-PE-V2.3)."""
    d = row.definition
    stype = _short_type(d)
    formula = _formula_str(d)
    unit = plain(d.unit) if d.unit else ""
    unit_sfx = f" {unit}" if unit else ""

    if row.kind in ("curve", "map", "array") and isinstance(state, BenchState):
        grid = bench_grid(d)
        where = where_text(state, grid)
        elem_idx, elem_sz = _bench_cell_index(d, state)
        span = max(0, d.byte_length or 0)

        orig_val: Optional[float] = None
        if state.values is not None and elem_idx < len(state.values.numbers):
            v = state.values.numbers[elem_idx]
            if math.isfinite(v):
                orig_val = v
        pos = (elem_idx,) if (grid.mode == "chart" or grid.layout == "flat") else state.cursor
        cand_txt = state.edit.get(pos)
        cand_val: Optional[float] = orig_val
        if cand_txt is not None:
            try:
                cand_val = float(cand_txt)
            except ValueError:
                pass

        b_slice = _pack_scalar(orig_val, d) if orig_val is not None else (None,) * elem_sz
        a_slice = _pack_scalar(cand_val, d) if cand_val is not None else b_slice

        base_off = max(0, d.values_offset or 0)
        if grid.layout == "2d" and d.index_mode == "COLUMN_DIR":
            c, r = state.cursor
            linear_storage = c * grid.ny + r
        else:
            linear_storage = elem_idx
        rel_off = base_off + linear_storage * elem_sz
        if state.runs and b_slice != a_slice and None not in a_slice and None not in b_slice:
            needle_old = bytes(b_slice)
            needle_new = bytes(a_slice)
            for run_off, run_old, run_new in state.runs:
                for sub in range(0, len(run_old) - elem_sz + 1, elem_sz):
                    if run_old[sub : sub + elem_sz] == needle_old and run_new[sub : sub + elem_sz] == needle_new:
                        rel_off = run_off + sub
                        break
        cell_addr = (d.address + rel_off) if d.address is not None else None
        bench_readable = state.values is not None and span > 0 and elem_sz > 0
        lead = (
            _read(row.image, (cell_addr - 2) if cell_addr is not None and cell_addr >= 2 else None, 2)
            if bench_readable
            else ()
        )
        trail = (
            _read(row.image, (cell_addr + elem_sz) if cell_addr is not None else None, 2)
            if bench_readable
            else ()
        )

        phys_b = f"{orig_val:g}{unit_sfx}" if orig_val is not None else "--"
        phys_a = f"{plain(cand_txt)}{unit_sfx}" if cand_txt is not None else phys_b
        dec_b = _decode_raw_int(b_slice, d) or format_dec_bytes(b_slice)
        dec_a = _decode_raw_int(a_slice, d) or format_dec_bytes(a_slice)

        changed = b_slice != a_slice or phys_b != phys_a
        n_diff = sum(len(old) for _, old, _ in (state.runs or ()))
        delta_note = f"{n_diff} of {span} B differ" if n_diff else "cursor cell (unchanged)"
        if isinstance(state.preview, Refusal):
            verdict, vstyle, refused = "✗ " + plain(state.preview.message), RED, True
        elif changed or state.edit:
            verdict, vstyle, refused = f"◆ {len(state.edit)} edited · Stage / alt+s", PURPLE, False
        elif row.is_staged:
            verdict, vstyle, refused = "● staged in patch script", GREEN, False
        else:
            verdict, vstyle, refused = "✓ matches image", GREEN, False

        return FourBasePair(
            target_label=f"{plain(row.name)}{where}",
            address=cell_addr,
            byte_length=elem_sz,
            type_tag=stype,
            formula=formula,
            unit=unit,
            phys_before=phys_b,
            phys_after=phys_a,
            dec_before=f"{dec_b} ({stype})",
            dec_after=f"{dec_a} ({stype})",
            hex_before=format_hex(b_slice),
            hex_after=format_hex(a_slice),
            utf_before=format_utf(b_slice),
            utf_after=format_utf(a_slice),
            before_bytes=b_slice,
            after_bytes=a_slice,
            lead_bytes=lead,
            trail_bytes=trail,
            delta_note=delta_note,
            verdict_text=verdict,
            verdict_style=vstyle,
            changed=changed,
            is_refused=refused,
            bench_tool=state.tool,
            dec_input=dec_a.split(" (")[0],
            hex_input=format_hex(a_slice, limit=max(1, len(a_slice))),
            utf_input=_utf_input_value(a_slice, is_text=False),
        )

    span = max(0, d.byte_length or 0)
    read_cap = min(span, 256)
    before_b = _read(row.image, d.address, read_cap) if span > 0 else ()
    after_b = _after_bytes(row, preview, read_cap) if span > 0 else ()
    lead = (
        _read(row.image, (d.address - 2) if d.address is not None and d.address >= 2 else None, 2)
        if span > 0
        else ()
    )
    trail = (
        _read(row.image, (d.address + span) if d.address is not None else None, 2)
        if span > 0
        else ()
    )

    cur_dec = row.current if isinstance(row.current, Decoded) else None
    refused = preview is not None and isinstance(preview.result, Refusal)
    if preview is not None and isinstance(preview.decoded, Decoded):
        aft_dec = preview.decoded
    elif isinstance(row.staged, Decoded):
        aft_dec = row.staged
    else:
        aft_dec = cur_dec

    is_text = row.kind == "text"
    if is_text:
        pb = f'"{plain(cur_dec.text)}"' if cur_dec else "--"
        pa = f'"{plain(aft_dec.text)}"' if aft_dec else pb
        db = format_dec_bytes(before_b, limit=6)
        da = format_dec_bytes(after_b, limit=6)
    else:
        pb = f"{plain(cur_dec.text)}{unit_sfx}" if cur_dec else "--"
        pa = f"{plain(aft_dec.text)}{unit_sfx}" if aft_dec else pb
        raw_b = _stored_text(cur_dec) if cur_dec else (_decode_raw_int(before_b, d) or "--")
        raw_a = _stored_text(aft_dec) if aft_dec else (_decode_raw_int(after_b, d) or "--")
        db = f"{raw_b} ({stype})"
        da = f"{raw_a} ({stype})"

    hb = format_hex(before_b, limit=8)
    ha = format_hex(after_b, limit=8)
    ub = format_utf(before_b, is_text=is_text, limit=18)
    ua = format_utf(after_b, is_text=is_text, limit=18)

    changed = before_b != after_b
    diff_cnt = sum(1 for a, b in zip(before_b, after_b) if a != b)
    if refused and preview is not None:
        verdict, vstyle = "✗ " + plain(preview.result.message), RED
        delta_note = "refused"
    elif preview is not None and isinstance(preview.result, Encoded):
        if preview.result.notices:
            verdict, vstyle = "▲ " + plain(preview.result.notices[0]), YELLOW
        else:
            verdict, vstyle = "✓ in limits · enter stage ↓", GREEN
        delta_note = f"{diff_cnt} of {span} B differ"
    elif row.is_staged:
        verdict, vstyle = "● staged in patch script", GREEN
        delta_note = f"{diff_cnt} of {span} B staged"
    else:
        verdict, vstyle = "✓ matches image (live view)", DGRAY
        delta_note = f"0 of {span} B differ"

    full_hex_in = format_hex(after_b, limit=max(1, len(after_b))) if after_b else ""
    if is_text:
        full_dec_in = format_dec_bytes(after_b, limit=max(1, len(after_b))) if after_b else ""
        full_utf_in = plain(aft_dec.text) if aft_dec else _utf_input_value(after_b, is_text=True)
    else:
        full_dec_in = da.split(" (")[0]
        full_utf_in = _utf_input_value(after_b, is_text=False)

    return FourBasePair(
        target_label=plain(row.name),
        address=d.address,
        byte_length=span,
        type_tag=stype,
        formula=formula,
        unit=unit,
        phys_before=pb,
        phys_after=pa,
        dec_before=db,
        dec_after=da,
        hex_before=hb,
        hex_after=ha,
        utf_before=ub,
        utf_after=ua,
        before_bytes=before_b,
        after_bytes=after_b,
        lead_bytes=lead,
        trail_bytes=trail,
        delta_note=delta_note,
        verdict_text=verdict,
        verdict_style=vstyle,
        changed=changed,
        is_refused=refused,
        dec_input=full_dec_in,
        hex_input=full_hex_in,
        utf_input=full_utf_in,
    )


# ---------------------------------------------------------------------------
# Right-pane Delta lines (R-PE-DEF.26 .. .123, R-PE-BENCH.16.1 .. .16.10)
# ---------------------------------------------------------------------------

_SCALAR_KINDS = ("number", "bit mask", "enum", "text")
_BENCH_KINDS = ("curve", "map", "array")
_DELTA = "Δ"
_REFUSED_LINE = "✗ refused"


def _signed_delta(delta: float) -> str:
    """The signed delta: at most 6 significant digits, a zero of either sign is ``+0``."""
    if delta == 0:
        return "+0"
    return _signed(f"{delta:.6g}")


def _cell_number(x: float) -> str:
    """The cell number: ``0`` for a zero, 3 significant digits below magnitude 1, else the short number."""
    if x == 0:
        return "0"
    if abs(x) < 1:
        return f"{x:.3g}"
    return short_number(x)


def _percent_part(row: SheetRow, delta: float) -> str:
    """`` (<signed percent>% of range)`` with two finite limits, a positive finite span and a finite percent; else ``""``."""
    limits = row.definition.limits
    if limits.lower is None or limits.upper is None:
        return ""
    lower, upper = _as_float(limits.lower), _as_float(limits.upper)
    span = upper - lower
    if not (math.isfinite(lower) and math.isfinite(upper) and math.isfinite(span) and span > 0):
        return ""
    percent = delta / span * 100
    if not math.isfinite(percent):
        return ""
    return f" ({_signed_delta(round(percent, 1))}% of range)"


def _scalar_delta_text(row: SheetRow, current: Decoded, new: Decoded) -> str:
    """The scalar precedence from *no current value* on, for a staged or pending row with a decoded new value."""
    if row.kind == "number":
        a, b = _numeric(current.value), _numeric(new.value)
        if a is None:
            return f"{_DELTA} n/a — no current value"
        if math.isnan(a):
            return f"{_DELTA} n/a — current is NaN"
        delta = b - a if b is not None and math.isfinite(b) else math.inf
        if math.isinf(a) or not math.isfinite(delta):
            return f"{_DELTA} n/a — not finite"
        return f"{_DELTA} {_signed_delta(delta)}{_percent_part(row, delta)}"
    if row.kind == "bit mask":
        a, b = _numeric(current.stored), _numeric(new.stored)
        if a is None:
            return f"{_DELTA} n/a — no current value"
        if b is None:
            return f"{_DELTA} — nothing new on this row"
        return f"{_DELTA} {_signed(str(int(b) - int(a)))}"
    if row.kind == "enum":
        return f"{_DELTA} {_stored_text(current)} → {_stored_text(new)}"
    n = _changed_positions(current.text, new.text, row.definition.byte_length or 0)
    return f"{_DELTA} {count_text(n, 'char')}"


def _scalar_delta_lines(row: SheetRow, pending: Optional[str], preview: Optional[Preview]) -> list[Text]:
    """The one Delta line of a number, bit-mask, enum or text row, by the Delta-line precedence."""
    is_pending = _is_pending(row, pending)
    if is_pending and preview is not None and isinstance(preview.result, Refusal):
        return [Text(_REFUSED_LINE, style=_REFUSED_STYLE)]
    if not is_pending and not row.is_staged:
        return [Text(f"{_DELTA} — nothing new on this row", style=DGRAY)]
    tone = _tone(row, is_pending, preview) or DGRAY
    if not isinstance(row.current, Decoded):
        return [Text(f"{_DELTA} n/a — no current value", style=tone)]
    new = (preview.decoded if preview is not None else None) if is_pending else row.staged
    if not isinstance(new, Decoded):
        return [Text(f"{_DELTA} — nothing new on this row", style=tone)]
    return [Text(_scalar_delta_text(row, row.current, new), style=tone)]


def _parse_cell(text: object) -> Optional[float]:
    """The number a bench-edit text parses to under the encoder's number-text
    grammar (R-A2L-DEF.40: ASCII digits, an optional point and exponent; the
    text trimmed of spaces as the encoder trims it), or None for any other text
    — ``nan``, ``inf``, ``1_000`` and other digit scripts included, so the
    cursor line refuses exactly what the encoder refuses (E5 F-17)."""
    if not isinstance(text, str):
        return None
    return _parse_number_text(text.strip(" "))


def _cell_differs(current: float, new: float) -> bool:
    """A new value differs from the current one as a decoded number: NaN equals NaN, a zero's sign counts."""
    if math.isnan(current) and math.isnan(new):
        return False
    return current != new or math.copysign(1.0, current) != math.copysign(1.0, new)


def _text_of(values: BenchValues, index: int) -> str:
    return values.texts[index] if values.texts is not None and index < len(values.texts) else ""


def _number_of(values: BenchValues, index: int) -> float:
    return values.numbers[index] if 0 <= index < len(values.numbers) else math.nan


def _staged_cell_differs(values: BenchValues, staged: BenchValues, index: int) -> bool:
    return _cell_differs(_number_of(values, index), _number_of(staged, index)) or (
        _text_of(values, index) != _text_of(staged, index)
    )


def _cursor_cell(grid: Grid, state: BenchState) -> tuple[int, tuple[int, ...], str]:
    """(element index, edit position, where) of the cursor cell alone (CTX-PE-BENCH *where*)."""
    c, r = state.cursor
    if grid.mode == "chart":
        return c, (c,), f"[{c}]"
    if grid.layout == "2d":
        return c + grid.nx * r, (c, r), f"[x{c},y{r}]"
    index = grid.nx * r + c
    return index, (index,), f"[{index}]"


def _cursor_line(row: SheetRow, state: BenchState, grid: Grid, tone: str) -> Text:
    """The cursor-cell line of a bench row whose values are decoded, by the cursor-cell precedence."""
    values = state.values
    index, position, where = _cursor_cell(grid, state)
    head = f"{_DELTA} cell {where}"
    text = state.edit.get(position)
    if text is not None:
        new = _parse_cell(text)
        if new is None:
            return Text(f"{head} {_REFUSED_LINE}", style=_REFUSED_STYLE)
        current = _number_of(values, index)
        changed = _cell_differs(current, new)
    elif row.is_staged and state.staged is not None:
        current, new = _number_of(values, index), _number_of(state.staged, index)
        changed = _staged_cell_differs(values, state.staged, index)
    else:
        changed = False
    if not changed:
        return Text(f"{head} unchanged", style=tone)
    if index in values.missing or not 0 <= index < len(values.numbers):
        return Text(f"{head} n/a — no current value", style=tone)
    if math.isnan(current):
        return Text(f"{head} n/a — current is NaN", style=tone)
    delta = new - current if math.isfinite(new) else math.inf
    if math.isinf(current) or not math.isfinite(delta):
        return Text(f"{head} n/a — not finite", style=tone)
    return Text(
        f"{head} {_cell_number(current)} → {_cell_number(new)}  {_signed_delta(delta)}", style=tone
    )


def _edit_changes(values: BenchValues, state: BenchState, grid: Grid) -> tuple[int, Optional[float]]:
    """(changed cells, greatest |new - current| over their finite pairs) of the bench edit."""
    count, best = 0, None
    for position, text in state.edit.items():
        new = _parse_cell(text)
        if new is None:
            continue
        current = _number_of(values, _element_index(grid, position))
        if not _cell_differs(current, new):
            continue
        count += 1
        if math.isfinite(current) and math.isfinite(new):
            gap = abs(new - current)
            best = gap if best is None or gap > best else best
    return count, best


def _staged_changes(values: BenchValues, staged: BenchValues) -> tuple[int, Optional[float]]:
    """(changed cells, greatest |staged - current| over their finite pairs) of the staged values."""
    if staged is values or (
        staged.numbers.tobytes() == values.numbers.tobytes() and staged.texts == values.texts
    ):
        return 0, None
    count, best = 0, None
    has_texts = values.texts is not None or staged.texts is not None
    for index, (current, new) in enumerate(zip(values.numbers, staged.numbers)):
        if not _cell_differs(current, new) and not (
            has_texts and _text_of(values, index) != _text_of(staged, index)
        ):
            continue
        count += 1
        if math.isfinite(current) and math.isfinite(new):
            gap = abs(new - current)
            best = gap if best is None or gap > best else best
    return count, best


def _summary_line(row: SheetRow, state: BenchState, grid: Grid) -> Optional[Text]:
    """The summary line of a pending or staged bench row; None for a clean one."""
    if state.edit:
        if isinstance(state.preview, Refusal):
            return Text(_REFUSED_LINE, style=_REFUSED_STYLE)
        count, best = _edit_changes(state.values, state, grid)
        word, style = "pending", _PENDING_STYLE
    elif row.is_staged and state.staged is not None:
        count, best = _staged_changes(state.values, state.staged)
        word, style = "staged", _STAGED_STYLE
    else:
        return None
    value = "n/a" if best is None else _cell_number(best)
    return Text(f"max |{_DELTA}| {value} · {count} {word}", style=style)


def _bench_delta_lines(row: SheetRow, state: Optional[BenchState]) -> list[Text]:
    """The cursor-cell line then the summary line of a bench row whose values are decoded; else none."""
    if not isinstance(state, BenchState) or state.values is None:
        return []
    if row.is_staged and not state.edit and state.staged is None:
        return []
    grid = bench_grid(row.definition)
    tone = _PENDING_STYLE if state.edit else _STAGED_STYLE if row.is_staged else DGRAY
    lines = [_cursor_line(row, state, grid, tone)]
    summary = _summary_line(row, state, grid)
    if summary is not None:
        lines.append(summary)
    return lines


def delta_lines(
    row: SheetRow,
    pending: Optional[str],
    preview: Optional[Preview],
    state: Optional[BenchState] = None,
) -> list[Text]:
    """
    Summary:
        The selected row's Delta lines for the right pane, each styled (operator verdict R1-C):
        a number, bit-mask, enum or text row gives one line by the Delta-line precedence
        (refused, nothing new, no current value, current is NaN, not finite, the delta); a bench
        row whose values are decoded gives its cursor-cell line, then its summary line while it
        is pending or staged; a fallback row or a bench row not yet decoded gives none.

    Args:
        row (SheetRow): The selected sheet row.
        pending (Optional[str]): The row's pending formula text, None when it has none.
        preview (Optional[Preview]): The preview of the pending text (scalar rows), or None.
        state (Optional[BenchState]): The bench state of a curve, map or array row, else None.

    Returns:
        list[Text]: The Delta lines in pane order; ``[]`` when the pane has no Delta line.

    Raises:
        None.

    Data Flow:
        - Scalar rows: pending (``_is_pending``) and preview decide refused / pending / staged;
          the new value is the preview's decode while pending, else the staged decode; the
          signed delta is new minus current physical value (bit mask: stored field; enum:
          stored values; text: changed decoded characters, ``_changed_positions``).
        - Bench rows: the cursor cell's new value is its parsed edit text, else its decoded
          staged value; the summary counts the changed cells of the edit, else of the staged
          values (NaN equals NaN, a zero's sign counts, a text element's text counts).
        - Styles: refused bold RED (wins over pending), pending bold PURPLE, staged bold GREEN,
          clean DGRAY.

    Dependencies:
        Uses:
            - definition_sheet (``_is_pending``, ``_tone``, ``_changed_positions``, ``short_number``)
            - definition_bench (``bench_grid``, ``_element_index``, ``count_text``)
        Used by:
            - patch_editor/sheet.py ``StagingSheet._paint_v2_pane`` (the ``#v2_delta`` Static)

    Example:
        >>> [t.plain for t in delta_lines(number_row_10_to_25_5, "25.5", preview_25_5)]
        ['Δ +15.5 (+8.2% of range)']
        >>> [t.plain for t in delta_lines(staged_curve_row, None, None, state_point_0_to_1200)]
        ['Δ cell [0] 24.7k → 1.20k  -23491', 'max |Δ| 23.5k · 1 staged']
    """
    if row.kind in _SCALAR_KINDS:
        return _scalar_delta_lines(row, pending, preview)
    if row.kind in _BENCH_KINDS:
        return _bench_delta_lines(row, state)
    return []


def decode_base_input(
    row: SheetRow,
    user_text: str,
    base: str,
) -> tuple[str, Optional[str]]:
    """Transcode user text entered in ``phys``/``dec``/``hex``/``utf`` fail-closed (R-PE-V2.4, R-PE-V2.5).

    Returns ``(canonical_text, error_message)`` where ``error_message`` is ``None`` on success.
    """
    if base not in BASES:
        return "", f"Unknown input base: {plain(str(base))}"
    if base == "phys":
        return user_text, None

    d = row.definition
    span = d.byte_length or 0
    raw = user_text.strip()

    if row.kind == "text":
        if base == "utf":
            enc = user_text.encode("utf-8")
            if span > 0 and len(enc) > span:
                return "", f"UTF-8 length {len(enc)} B exceeds {span} B span"
            return user_text, None
        if base == "hex":
            cleaned = raw.lower().replace("0x", "").replace(" ", "").replace("_", "")
            if not cleaned:
                return "", None
            if any(c not in _HEX_DIGITS for c in cleaned):
                return "", "Hex expects 0-9 A-F bytes"
            if len(cleaned) % 2 == 1:
                cleaned = "0" + cleaned
            bs = bytes.fromhex(cleaned)
            if span > 0 and len(bs) > span:
                return "", f"Hex span {len(bs)} B exceeds {span} B"
            return bs.rstrip(b"\x00").decode("utf-8", errors="replace"), None
        if base == "dec":
            if not raw:
                return "", None
            tokens = [t for t in raw.replace(",", " ").split() if t]
            vals: list[int] = []
            for tok in tokens:
                try:
                    v = int(tok, 10)
                except ValueError:
                    return "", f"Invalid decimal byte: {plain(tok)}"
                if v < 0 or v > 255:
                    return "", f"Byte {v} out of range 0..255"
                vals.append(v)
            if span > 0 and len(vals) > span:
                return "", f"Decimal byte count {len(vals)} exceeds {span} B"
            return bytes(vals).rstrip(b"\x00").decode("utf-8", errors="replace"), None

    if not raw and base != "utf":
        return "", "Empty input"

    dt = d.datatype or "UWORD"
    order = ">" if d.byte_order == "big" else "<"
    elem_sz = _elem_size_for_datatype(dt)
    raw_num: Optional[float] = None

    if base == "dec":
        if dt == "FLOAT16_IEEE":
            try:
                u16 = int(raw, 10)
            except ValueError:
                return "", "IEEE754 raw decimal expects u16 integer"
            if not (0 <= u16 <= 0xFFFF):
                return "", "u16 bits out of range 0..65535"
            fval = float(struct.unpack(order + "e", struct.pack(order + "H", u16))[0])
            if not math.isfinite(fval):
                return "", "Non-finite IEEE754 value"
            return f"{fval:.10g}", None
        if dt == "FLOAT32_IEEE":
            try:
                u32 = int(raw, 10)
            except ValueError:
                return "", "IEEE754 raw decimal expects u32 integer"
            if not (0 <= u32 <= 0xFFFFFFFF):
                return "", "u32 bits out of range 0..4294967295"
            fval = float(struct.unpack(order + "f", struct.pack(order + "I", u32))[0])
            if not math.isfinite(fval):
                return "", "Non-finite IEEE754 value"
            return f"{fval:.10g}", None
        if dt == "FLOAT64_IEEE":
            try:
                u64 = int(raw, 10)
            except ValueError:
                return "", "IEEE754 raw decimal expects u64 integer"
            if not (0 <= u64 <= 0xFFFFFFFFFFFFFFFF):
                return "", "u64 bits out of range"
            fval = float(struct.unpack(order + "d", struct.pack(order + "Q", u64))[0])
            if not math.isfinite(fval):
                return "", "Non-finite IEEE754 value"
            return f"{fval:.10g}", None
        _fmt, _sz, lo_i, hi_i = _INT_FMT.get(dt, ("H", 2, 0, 65535))
        try:
            ival = int(raw, 10)
        except ValueError:
            return "", f"Raw Dec expects integer for {dt}"
        if not (lo_i <= ival <= hi_i):
            return "", f"{dt} range is {lo_i}..{hi_i}"
        raw_num = float(ival)

    elif base == "hex":
        cleaned = raw.lower().replace("0x", "").replace(" ", "").replace("_", "")
        if not cleaned or any(c not in _HEX_DIGITS for c in cleaned):
            return "", "Hex expects 0-9 A-F bytes"
        if len(cleaned) % 2 == 1:
            cleaned = "0" + cleaned
        bs = bytes.fromhex(cleaned)
        if len(bs) > elem_sz:
            return "", f"Hex span {len(bs)} B exceeds {elem_sz} B"
        if len(bs) < elem_sz:
            bs = bs.rjust(elem_sz, b"\x00") if d.byte_order == "big" else bs.ljust(elem_sz, b"\x00")
        if dt == "FLOAT16_IEEE":
            fval = float(struct.unpack(order + "e", bs)[0])
            if not math.isfinite(fval):
                return "", "Non-finite IEEE754 hex"
            return f"{fval:.10g}", None
        if dt == "FLOAT32_IEEE":
            fval = float(struct.unpack(order + "f", bs)[0])
            if not math.isfinite(fval):
                return "", "Non-finite IEEE754 hex"
            return f"{fval:.10g}", None
        if dt == "FLOAT64_IEEE":
            fval = float(struct.unpack(order + "d", bs)[0])
            if not math.isfinite(fval):
                return "", "Non-finite IEEE754 hex"
            return f"{fval:.10g}", None
        fmt, _sz, _lo, _hi = _INT_FMT.get(dt, ("H", 2, 0, 65535))
        raw_num = float(struct.unpack(order + fmt, bs)[0])

    elif base == "utf":
        enc = user_text.encode("utf-8")
        if len(enc) > elem_sz:
            return "", f"UTF-8 length {len(enc)} B exceeds {elem_sz} B"
        bs = enc.ljust(elem_sz, b"\x00")
        if dt == "FLOAT16_IEEE":
            fval = float(struct.unpack(order + "e", bs)[0])
            if not math.isfinite(fval):
                return "", "Non-finite IEEE754 bytes"
            return f"{fval:.10g}", None
        if dt == "FLOAT32_IEEE":
            fval = float(struct.unpack(order + "f", bs)[0])
            if not math.isfinite(fval):
                return "", "Non-finite IEEE754 bytes"
            return f"{fval:.10g}", None
        if dt == "FLOAT64_IEEE":
            fval = float(struct.unpack(order + "d", bs)[0])
            if not math.isfinite(fval):
                return "", "Non-finite IEEE754 bytes"
            return f"{fval:.10g}", None
        fmt, _sz, _lo, _hi = _INT_FMT.get(dt, ("H", 2, 0, 65535))
        raw_num = float(struct.unpack(order + fmt, bs)[0])

    assert raw_num is not None
    return _raw_num_to_canonical(row, raw_num), None


def _raw_num_to_canonical(row: SheetRow, raw_num: float) -> str:
    d = row.definition
    if (row.kind == "enum" or d.conversion_type == "TAB_VERB") and d.enum_entries:
        for entry in d.enum_entries:
            if entry.raw == raw_num or (entry.raw_max is not None and entry.raw <= raw_num <= entry.raw_max):
                return entry.text
    if d.conversion_type == "LINEAR" and d.coeffs_linear:
        a, b = d.coeffs_linear
        if a is not None and b is not None:
            phys = a * raw_num + b
            return str(int(phys)) if float(phys).is_integer() else f"{phys:.10g}"
    return str(int(raw_num)) if float(raw_num).is_integer() else f"{raw_num:.10g}"


def _decode_chunk_bytes(row: SheetRow, chunk: bytes) -> tuple[str, Optional[str]]:
    """Decode one exact-width element chunk ``chunk`` to its canonical text."""
    d = row.definition
    dt = d.datatype or "UWORD"
    order = ">" if d.byte_order == "big" else "<"
    if dt == "FLOAT16_IEEE":
        fval = float(struct.unpack(order + "e", chunk)[0])
        if not math.isfinite(fval):
            return "", "Non-finite IEEE754 bytes"
        return f"{fval:.10g}", None
    if dt == "FLOAT32_IEEE":
        fval = float(struct.unpack(order + "f", chunk)[0])
        if not math.isfinite(fval):
            return "", "Non-finite IEEE754 bytes"
        return f"{fval:.10g}", None
    if dt == "FLOAT64_IEEE":
        fval = float(struct.unpack(order + "d", chunk)[0])
        if not math.isfinite(fval):
            return "", "Non-finite IEEE754 bytes"
        return f"{fval:.10g}", None
    fmt, _sz, _lo, _hi = _INT_FMT.get(dt, ("H", 2, 0, 65535))
    return _raw_num_to_canonical(row, float(struct.unpack(order + fmt, chunk)[0])), None


def decode_bench_base_input(
    row: SheetRow,
    user_text: str,
    base: str,
    start_index: int,
    max_elements: int,
) -> tuple[list[str], Optional[str]]:
    """Decode 1..N contiguous bench elements in ``phys``/``dec``/``hex``/``utf`` fail-closed (R-BE.6a)."""
    if base not in BASES:
        return [], f"Unknown input base: {plain(str(base))}"
    remaining = max_elements - start_index
    if start_index < 0 or remaining <= 0:
        return [], "Cursor is outside parameter element range"
    d = row.definition
    dt = d.datatype or "UWORD"
    elem_sz = _elem_size_for_datatype(dt)
    max_bytes = remaining * elem_sz
    raw = user_text.strip()

    if base == "phys":
        if not raw:
            return [], "Empty input"
        tokens = [t for t in raw.replace(",", " ").split() if t]
        if len(tokens) > remaining:
            return [], f"Value count {len(tokens)} exceeds {remaining} remaining elements"
        for tok in tokens:
            try:
                fv = float(tok)
            except ValueError:
                continue
            if not math.isfinite(fv):
                return [], f"Non-finite value: {plain(tok)}"
        return tokens, None

    if base == "dec":
        if not raw:
            return [], "Empty input"
        tokens = [t for t in raw.replace(",", " ").split() if t]
        if len(tokens) > remaining:
            return [], f"Decimal count {len(tokens)} exceeds {remaining} remaining elements"
        out: list[str] = []
        for tok in tokens:
            val, err = decode_base_input(row, tok, "dec")
            if err is not None:
                return [], err
            out.append(val)
        return out, None

    if base == "hex":
        if not raw:
            return [], "Empty input"
        cleaned = raw.lower().replace("0x", "").replace(" ", "").replace("_", "")
        if not cleaned or any(c not in _HEX_DIGITS for c in cleaned):
            return [], "Hex expects 0-9 A-F bytes"
        if len(cleaned) > 2 and len(cleaned) % 2 != 0:
            return [], "Multi-byte Hex requires even hex digits (pairs of bytes)"
        if len(cleaned) % 2 == 1:
            cleaned = "0" + cleaned
        bs = bytes.fromhex(cleaned)
        if len(bs) > max_bytes:
            return [], f"Hex span {len(bs)} B exceeds {max_bytes} B remaining"
        if len(bs) <= elem_sz:
            padded = bs.rjust(elem_sz, b"\x00") if d.byte_order == "big" else bs.ljust(elem_sz, b"\x00")
            val, err = _decode_chunk_bytes(row, padded)
            return ([val], None) if err is None else ([], err)
        if len(bs) % elem_sz != 0:
            return [], f"Hex span {len(bs)} B is not a multiple of {elem_sz} B element size"
        out = []
        for off in range(0, len(bs), elem_sz):
            val, err = _decode_chunk_bytes(row, bs[off : off + elem_sz])
            if err is not None:
                return [], err
            out.append(val)
        return out, None

    # base == "utf"
    enc = user_text.encode("utf-8")
    if not enc:
        return [], "Empty input"
    if len(enc) > max_bytes:
        return [], f"UTF-8 length {len(enc)} B exceeds {max_bytes} B remaining"
    if len(enc) <= elem_sz:
        val, err = _decode_chunk_bytes(row, enc.ljust(elem_sz, b"\x00"))
        return ([val], None) if err is None else ([], err)
    if len(enc) % elem_sz != 0:
        return [], f"UTF-8 length {len(enc)} B is not a multiple of {elem_sz} B element size"
    out = []
    for off in range(0, len(enc), elem_sz):
        val, err = _decode_chunk_bytes(row, enc[off : off + elem_sz])
        if err is not None:
            return [], err
        out.append(val)
    return out, None


def render_memory_context(pair: FourBasePair, width: int) -> list[Text]:
    """Render 3-line S19 surrounding memory window WAS vs NOW (R-PE-V2.6)."""
    addr_s = f"0x{pair.address:08X}" if pair.address is not None else "--------"
    lead_h = " ".join("--" if b is None else f"{b & 0xFF:02X}" for b in pair.lead_bytes)
    trail_h = " ".join("--" if b is None else f"{b & 0xFF:02X}" for b in pair.trail_bytes)
    max_b = 5 if width < 40 else 8

    line_hdr = Text(f"S19 MEMORY @ {addr_s} ({pair.byte_length} B)", style=f"bold {DGRAY}")

    line_was = Text("WAS ", style=DGRAY)
    line_was.append(f"{lead_h} │ ", style=DGRAY)
    for i, b in enumerate(pair.before_bytes[:max_b]):
        if i:
            line_was.append(" ")
        line_was.append("--" if b is None else f"{b & 0xFF:02X}", style=VALUE)
    if len(pair.before_bytes) > max_b:
        line_was.append("…", style=DGRAY)
    line_was.append(f" │ {trail_h}", style=DGRAY)

    line_now = Text("NOW ", style=HILITE)
    line_now.append(f"{lead_h} │ ", style=DGRAY)
    for i, b in enumerate(pair.after_bytes[:max_b]):
        if i:
            line_now.append(" ")
        prev = pair.before_bytes[i] if i < len(pair.before_bytes) else None
        changed = b != prev
        line_now.append(
            "--" if b is None else f"{b & 0xFF:02X}",
            style=f"bold {PURPLE} underline" if changed else CYAN,
        )
    if len(pair.after_bytes) > max_b:
        line_now.append("…", style=DGRAY)
    line_now.append(f" │ {trail_h}", style=DGRAY)

    return [line_hdr, line_was, line_now]


# ---------------------------------------------------------------------------
# Adaptive V2 Left-Pane Sheet Geometry (Zero Horizontal Scroll — R-PE-V2.7)
# ---------------------------------------------------------------------------


def fit_v2_widths(view_width: int) -> SheetWidths:
    """Compute zero-overflow V2 left-pane column widths fitting ``view_width`` (R-PE-V2.7)."""
    # Total cells = mark(2) + 6 columns + 6 gutters = 8 + sum(6 cols)
    avail = max(40, view_width - 8)
    w_kind = 5 if avail < 52 else 6
    w_unit = 5 if avail < 52 else 6
    rem = max(30, avail - w_kind - w_unit)
    w_name = max(10, int(rem * 0.28))
    w_cur = max(7, int(rem * 0.22))
    w_new = max(7, int(rem * 0.22))
    w_lim = max(6, rem - w_name - w_cur - w_new)
    return SheetWidths(2, w_name, w_kind, w_cur, w_new, w_unit, w_lim, 0)


def compact_range_cell(lower: Optional[float], upper: Optional[float]) -> Text:
    """Compact range label ``0 … 65.5k`` for bench rows inside adaptive Limits columns (R-PE-V2.7)."""
    if lower is not None and upper is not None and math.isfinite(lower) and math.isfinite(upper):
        return Text(f"{short_number(lower)} … {short_number(upper)}", style=DGRAY)
    return Text("-", style=DGRAY)


def adaptive_limits_cell(row: SheetRow, value: object, width: int, tone: str = "") -> Text:
    """Render precision ``├●─◆┤`` track when ``width >= 15`` else compact ``lo…hi`` (R-PE-V2.7).

    A current or new value that is not finite, or a value in range whose position is not finite,
    gives the no-position track: ``?`` on cell ``(track - 1) // 2`` and no mark (R-PE-DEF.114).
    """
    if width <= 0:
        return Text("")
    bounds = _bounds(row)
    if bounds is None:
        pad_l = max(0, (width - 1) // 2)
        return Text(" " * pad_l + "-" + " " * max(0, width - pad_l - 1), style=DGRAY)
    lower, upper = bounds
    if not (math.isfinite(lower) and math.isfinite(upper) and upper > lower):
        txt = f"{short_number(lower)}…{short_number(upper)}"
        return Text(clip(txt, width).ljust(width), style=DGRAY)

    if width < 15:
        txt = f"{short_number(lower)}…{short_number(upper)}"
        return Text(clip(txt, width).ljust(width), style=DGRAY)

    slot = 4 if width < 20 else (5 if width < 26 else 6)
    track_w = width - 2 * slot - 2
    if track_w < 5:
        txt = f"{short_number(lower)}…{short_number(upper)}"
        return Text(clip(txt, width).ljust(width), style=DGRAY)

    def _sfmt(x: float) -> str:
        s = short_number(x)
        if len(s) > slot:
            s = f"{x:.0e}".replace("+0", "").replace("+", "")
        return s[:slot].rjust(slot)

    marks = []
    for dec, glyph, st in ((row.current, "●", f"bold {VALUE}"), (_resolve(value), "◆", tone)):
        num = _ruler_value(row, dec)
        if num is not None:
            marks.append((num, glyph, st))

    cells = ["├"] + ["─"] * (track_w - 2) + ["┤"]
    if not all(_has_position(num, lower, upper) for num, _glyph, _st in marks):
        cells[(track_w - 1) // 2] = "?"
        return Text(_sfmt(lower) + " " + "".join(cells) + " " + _sfmt(upper), style=DGRAY)
    styles: dict[int, str] = {}
    taken = None
    span = upper - lower
    for num, glyph, st in marks:
        if num < lower:
            idx, beyond = 0, True
        elif num > upper:
            idx, beyond = track_w - 1, True
        else:
            frac = (num - lower) / span if math.isfinite(span) else (num / 2 - lower / 2) / (upper / 2 - lower / 2)
            idx = min(track_w - 2, max(1, 1 + int(round(frac * (track_w - 3)))))
            beyond = False
        if idx == taken and not beyond:
            idx = idx + 1 if idx + 1 <= track_w - 2 else idx - 1
        cells[idx] = "◀" if beyond and idx == 0 else "▶" if beyond else glyph
        styles[idx] = st
        taken = idx

    out = Text(_sfmt(lower) + " ", style=DGRAY)
    for i, ch in enumerate(cells):
        out.append(ch, style=styles.get(i) or DGRAY)
    out.append(" " + _sfmt(upper), style=DGRAY)
    if out.cell_len > width:
        out.truncate(width, overflow="crop")
    elif out.cell_len < width:
        out.pad_right(width - out.cell_len)
    return out


def _v2_columns(widths: SheetWidths) -> tuple[tuple[str, int], ...]:
    return (
        ("Parameter", widths.name),
        ("Kind", widths.kind),
        ("Current", widths.current),
        ("New", widths.new),
        ("Unit", widths.unit),
        ("Limits", widths.limits),
    )


def v2_header_line(widths: SheetWidths) -> Text:
    """Header row for V2's zero-scroll 6-column left pane (R-PE-V2.7)."""
    line = Text(" " * widths.mark)
    for label, width in _v2_columns(widths):
        line.append_text(_fit(Text(clip(label, width), style=f"bold {DGRAY}"), width))
        line.append("│", style=HILITE)
    return line


def v2_header_rule(widths: SheetWidths) -> Text:
    """Header rule matching ``v2_header_line`` column gutters (R-PE-V2.7)."""
    line = Text("━" * widths.mark, style=HILITE)
    for _label, width in _v2_columns(widths):
        line.append("━" * width + "┿", style=HILITE)
    return line


def v2_row_line(
    row: SheetRow,
    widths: SheetWidths,
    selected: bool,
    pending: Optional[str],
    preview: Optional[Preview],
    state: object = None,
    odd: bool = False,
) -> Text:
    """Single V2 left-pane parameter row fitted strictly inside ``widths`` (R-PE-V2.7)."""
    ops = ops_for(row.kind)
    is_pending = _is_pending(row, pending)
    new = _new_value(row, is_pending, preview)
    glyph = ops.mark(row, state) if ops.mark is not None else None
    tone = _tone(row, is_pending, preview, glyph)
    if ops.cells is not None:
        kind_c, current_c, new_c, _bench_lim, _delta_c = _bench_cells(row, state, widths)
        lims = row.definition.limits
        lim_raw = compact_range_cell(
            None if lims.lower is None else _as_float(lims.lower),
            None if lims.upper is None else _as_float(lims.upper),
        )
        limits_c = _fit(lim_raw, widths.limits)
    else:
        kind_c, current_c, new_c, _stock_lim, _delta_c = _stock_cells(
            row, widths, is_pending, pending, preview, new, tone
        )
        shown = new if isinstance(new, Decoded) else None
        limits_c = _fit(adaptive_limits_cell(row, shown, widths.limits, tone), widths.limits)

    new_c.stylize(tone or DGRAY)
    name_c = _text_cell(row.name, widths.name, f"bold {VALUE}" if selected else VALUE)
    unit_c = _text_cell(row.definition.unit or "", widths.unit, DGRAY)
    line = _mark(selected, row.is_staged, is_pending, glyph)
    for cell in (name_c, kind_c, current_c, new_c, unit_c, limits_c):
        line.append_text(cell)
        line.append("│", style=HILITE)
    ground = _SELECTED_GROUND if selected else _ODD_GROUND if odd else None
    if ground is not None:
        line.stylize_before(f"on {ground}")
    return line


def v2_detail_lines(
    row: SheetRow,
    preview: Optional[Preview],
    width: int,
    state: object = None,
    room: Optional[int] = None,
) -> list[Text]:
    """Selected row's expanded detail lines fitted strictly to ``width`` (R-PE-V2.7)."""
    cap = max(24, width)
    lines = ops_for(row.kind).detail(row, preview, cap - 4, state, room if room is not None else 10**9)
    shown: list[Text] = []
    for content in lines:
        line = Text("  ┊ ", style=HILITE)
        line.append_text(_trim(content, cap - 4))
        line.pad_right(max(0, cap - line.cell_len))
        line.stylize_before(f"on {DEPTH_BORDER}")
        shown.append(line)
    return shown
