"""CI-green batch, increment 2, group G1 (tester): the Delta lines of the right pane, the Limits cell, the bench
strip, the bench verdict and the sheet row cells.

Cases: ``.dev-flow/2026-12-12-ci-green/inc-2/02-test-cases-g1.md``. Two layers:

- the pure contract the pane paint calls (``delta_lines``, ``adaptive_limits_cell``, ``v2_row_line``), fed with rows
  the product builds itself (``build_row`` over an image and a ``StagedOverlay``; previews from ``preview``; bench
  values from I-2's ``decode_values`` and ``BenchValues.from_decoded``), never with hand-made decodes;
- the shipped app under Pilot (``S19TuiApp``, the Patch Editor as the operator opens it), read off the compositor.

Expected values come from the Definitions of ``inc-2/01-requirements.md``, computed here by the small spec oracle
below (``signed``, ``percent``, ``cell_number``), and from I-2 decodes of the same bytes; positions and widths are
found in the painted text, never counted by hand. ``delta_lines`` is new in this increment, so it is imported inside
each test: on the base tree those tests error on the import, which is no RED evidence (card rule 5); the app-level
tests run there and fail on their assertions.
"""
from __future__ import annotations

import dataclasses
import math
import struct
import sys

if "." not in sys.path:
    sys.path.insert(0, ".")
import s19_app

print(f"s19_app.__file__ = {s19_app.__file__}", flush=True)

import pytest
from rich.console import Console
from rich.text import Text

from s19_app.tui import definition_bench as db
from s19_app.tui import definition_sheet as ds
from s19_app.tui.a2l_definition import Limits, Refusal, decode_definition, decode_values, describe_definitions
from s19_app.tui.a2l_definition import encode_definition, encode_values
from s19_app.tui.insight_style import GREEN, PURPLE, RED
from s19_app.tui.screens_directionb.patch_editor import bench_sheet  # noqa: F401  (registers the bench kinds, as the app does)
from tests.b97_probes import painted_rows, painted_style
from tests.support import b103_a2l_arrays as A
from tests.support.b103_inc9_w import (  # noqa: F401  (defc_dir is a fixture used by name)
    CURVE, DISPLAY, VB, Gate, apply_tool, defc_dir, entries_of, hand_case, need, open_bench, pick, run,
    service_of, sheet_of, st, wait_for,
)

DELTA = "Δ"
DOT = "·"
REFUSED = "✗ refused"
NOTHING = f"{DELTA} — nothing new on this row"
NO_CURRENT = f"{DELTA} n/a — no current value"
IS_NAN = f"{DELTA} n/a — current is NaN"
NOT_FINITE = f"{DELTA} n/a — not finite"
STAGED_VERDICT = "● staged in patch script"
MATCHES_VERDICT = "✓ matches image"


# ------------------------------------------------------------------ the spec oracle (Definitions of 01-requirements)


def signed(x: float) -> str:
    """Signed delta: general format, at most 6 significant digits, `+` before a text not starting with `-`; a zero
    of either sign is `+0`."""
    if x == 0:
        return "+0"
    text = f"{x:.6g}"
    return text if text.startswith("-") else f"+{text}"


def percent(delta: float, lower: float, upper: float) -> str:
    """Signed percent: 100 x delta / (upper - lower), rounded to one decimal, then written as the signed delta."""
    return signed(round(100 * delta / (upper - lower), 1))


def cell_number(x: float) -> str:
    """Cell number: `0` for 0 or -0.0; 3 significant digits while 0 < |x| < 1; else the short number of CTX-PE-DEF."""
    if x == 0:
        return "0"
    if abs(x) < 1:
        return f"{x:.3g}"
    return ds.short_number(x)


def number_line(current: float, new: float, lower=None, upper=None) -> str:
    delta = new - current
    if lower is not None and upper is not None and math.isfinite(lower) and math.isfinite(upper):
        span = upper - lower
        if span > 0 and math.isfinite(span):
            pct = 100 * delta / span
            if math.isfinite(pct):
                return f"{DELTA} {signed(delta)} ({percent(delta, lower, upper)}% of range)"
    return f"{DELTA} {signed(delta)}"


def cursor_line(where: str, current: float, new: float) -> str:
    return f"{DELTA} cell {where} {cell_number(current)} → {cell_number(new)}  {signed(new - current)}"


def summary_line(best, n: int, word: str) -> str:
    value = "n/a" if best is None else cell_number(best)
    return f"max |{DELTA}| {value} {DOT} {n} {word}"


def plains(lines) -> list:
    return [line.plain for line in lines]


_CONSOLE = Console(width=400, color_system="truecolor", force_terminal=True)


def tones(line: Text) -> set:
    """(bold, colour hex) of every non-blank rendered segment of a styled line."""
    out = set()
    for i, ch in enumerate(line.plain):
        if ch.strip():
            style = line.get_style_at_offset(_CONSOLE, i)
            colour = style.color
            hexed = colour.get_truecolor().hex if colour is not None else None
            out.add((bool(style.bold), hexed))
    return out


def is_tone(line: Text, colour: str) -> bool:
    return tones(line) == {(True, colour.lower())}


# ------------------------------------------------------------------ fixtures: a synthetic A2L (no client data)

AX5 = A.axis("STD_AXIS", "NO_COMPU_METHOD", "5", "0", "4")
AX3 = A.axis("STD_AXIS", "NO_COMPU_METHOD", "3", "0", "2")
BLOCKS = (
    A.cm("CM_D1", "LINEAR", "1", "0", fmt='"%.1"'),
    A.cm("CM_D2", "LINEAR", "1", "0", fmt='"%.2"'),
    A.vtab("VT_E", "4", '0 "A"', '1 "B"', '2 "C"', '3 "D"'),
    A.cm("CM_E", "TAB_VERB", ref="VT_E"),
    A.characteristic("NUM", "VALUE", "0x1000", "RL_F32", "CM_D1", "-40", "150"),
    A.characteristic("F64W", "VALUE", "0x1100", "RL_F64", "NO_COMPU_METHOD", "-1.7e308", "1.7e308"),
    A.characteristic("F64Z", "VALUE", "0x1200", "RL_F64", "NO_COMPU_METHOD", "0", "10"),
    A.characteristic("MASK", "VALUE", "0x1300", "RL_U16", "NO_COMPU_METHOD", "0", "255", "BIT_MASK 0xFF"),
    A.characteristic("ENUM", "VALUE", "0x1400", "RL_U8", "CM_E", "0", "3"),
    A.characteristic("TXT", "ASCII", "0x1500", "RL_U8", "NO_COMPU_METHOD", "0", "255", "NUMBER 8"),
    A.characteristic("BAD", "VALUE", "0x1600", "RL_NOPE", "CM_IDENT", "0", "1"),
    A.curve("CU16", "0x2000", "RL_U16", AX5, "NO_COMPU_METHOD", "0", "65535"),
    A.curve("CNL", "0x2600", "RL_U16", AX5, "NO_COMPU_METHOD", "-1" + "0" * 400, "1" + "0" * 400),
    A.curve("CF32", "0x2100", "RL_F32", AX5, "CM_IDENT", "-100", "100"),
    A.curve("CF64", "0x2200", "RL_F64", AX5, "CM_D2", "-1.7e308", "1.7e308"),
    A.mapchar("MF32", "0x2300", "RL_F32", AX3, AX3, conv="CM_IDENT", lo="-100", hi="100"),
    A.valblk("VTX", "0x2400", "RL_U8", "CM_E", "0", "3", "MATRIX_DIM 5"),
    A.rl("RL_CAX", "NO_AXIS_PTS_X 1 UWORD", "AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT", "FNC_VALUES 3 UWORD COLUMN_DIR DIRECT"),
    A.curve("CAX", "0x2500", "RL_CAX", A.axis("STD_AXIS", "NO_COMPU_METHOD", "3", "0", "10"), "NO_COMPU_METHOD", "0", "65535"),
)
NAMES = ("NUM", "F64W", "F64Z", "MASK", "ENUM", "TXT", "BAD", "CU16", "CF32", "CF64", "MF32", "VTX", "CAX", "CNL")


class Case:
    def __init__(self, a2l, defs):
        self.a2l, self.defs = a2l, defs


@pytest.fixture(scope="module")
def case(tmp_path_factory) -> Case:
    a2l = A.inline(tmp_path_factory.mktemp("g1_inline"), *BLOCKS)
    return Case(a2l, describe_definitions(list(NAMES), a2l))


def f32(x: float) -> bytes:
    return struct.pack(">f", x)


def f64(x: float) -> bytes:
    return struct.pack(">d", x)


def u16(x: int) -> bytes:
    return struct.pack(">H", x)


ERASED = b"\xff\xff\xff\xff"


def at(definition, data: bytes) -> dict:
    return {definition.address + i: b for i, b in enumerate(data)}


def scalar(case, name, current=None, staged=None, pending=None, definition=None):
    """(row, pending, preview) the product builds: ``current`` bytes in the image (None: the image does not hold
    the span), ``staged`` bytes as a raw entry over the span, ``pending`` a formula text previewed by I-2."""
    d = definition or case.defs[name]
    image = at(d, current) if current is not None else {}
    entries = [(d.address, tuple(staged))] if staged is not None else []
    overlay = ds.StagedOverlay(image, entries)
    row = ds.build_row(d, case.a2l, image, overlay)
    preview = ds.preview(d, case.a2l, pending, overlay) if pending is not None else None
    return row, pending, preview


def lines_of(row, pending=None, preview=None, state=None) -> list:
    from s19_app.tui.patch_four_base import delta_lines

    return delta_lines(row, pending, preview, state)


def bench(case, name, image, *, entries=(), edit=None, cursor=(0, 0), decoded=True, staged_decoded=True, preview="encode"):
    """(row, state) of a bench row as the bench builds it: the row over the image and overlay, the values and the
    staged values decoded by I-2, the preview of a bench edit encoded by I-2 (``preview`` may name a stand-in)."""
    d = case.defs[name]
    overlay = ds.StagedOverlay(image, list(entries))
    row = ds.build_row(d, case.a2l, image, overlay)
    values = db.BenchValues.from_decoded(decode_values(d, case.a2l, image)) if decoded else None
    staged = None
    if row.is_staged and staged_decoded:
        staged = db.BenchValues.from_decoded(decode_values(d, case.a2l, overlay))
    edit = dict(edit or {})
    if preview == "encode":
        preview = encode_values(d, case.a2l, edit, image) if edit else None
    state = db.BenchState(cursor=cursor, anchor=cursor, edit=edit, values=values, staged=staged, preview=preview)
    return row, state


def curve_image(case, name, values, pack) -> dict:
    return at(case.defs[name], b"".join(pack(v) for v in values))


# ================================================================== delta_lines: scalar rows


def test_r_pe_def_26_number_row_pending_and_staged_give_the_delta_line_with_percent(case):
    """R-PE-DEF.26/1, R-PE-DEF.98/1 (Delta line), R-PE-DEF.99/1 (Delta line): number 10 to 25.5 with limits -40 and
    150. Pending: the line in bold PURPLE; staged and not pending: the same line in bold GREEN. Control: the row
    with no new value shows the nothing-new line, not the delta."""
    d = case.defs["NUM"]
    want = [number_line(10.0, 25.5, d.limits.lower, d.limits.upper)]
    row, pending, preview = scalar(case, "NUM", current=f32(10.0), pending="25.5")
    got = lines_of(row, pending, preview)
    assert plains(got) == want and is_tone(got[0], PURPLE), (plains(got), tones(got[0]))
    row, _, _ = scalar(case, "NUM", current=f32(10.0), staged=f32(25.5))
    got = lines_of(row)
    assert plains(got) == want and is_tone(got[0], GREEN), (plains(got), tones(got[0]))
    row, _, _ = scalar(case, "NUM", current=f32(10.0))
    assert plains(lines_of(row)) == [NOTHING]


def test_r_pe_def_26_bit_mask_enum_and_text_rows(case):
    """R-PE-DEF.26/2 bit mask 12 to 200 gives the signed field delta; /3 enum 1 to 3 gives `current → new` stored;
    /4 text `ABC` to `ABD` gives the changed-character count written by the count helper."""
    row, _, _ = scalar(case, "MASK", current=bytes([0, 12]), staged=bytes([0, 200]))
    assert row.is_staged
    assert plains(lines_of(row)) == [f"{DELTA} {signed(row.staged.stored - row.current.stored)}"]

    row, pending, preview = scalar(case, "ENUM", current=bytes([1]), pending="D")
    assert plains(lines_of(row, pending, preview)) == [f"{DELTA} {row.current.stored} → {preview.decoded.stored}"]

    span = case.defs["TXT"].byte_length
    row, pending, preview = scalar(case, "TXT", current=b"ABC".ljust(span, b"\0"), pending="ABD")
    old, new = row.current.text.ljust(span, "\0"), preview.decoded.text.ljust(span, "\0")
    n = sum(1 for a, b in zip(old, new) if a != b)
    assert plains(lines_of(row, pending, preview)) == [f"{DELTA} {db.count_text(n, 'char')}"]


def test_r_pe_def_26_float64_bounded_and_signed_zero(case):
    """R-PE-DEF.26/5 FLOAT64 0 to 1e300 (no decimals, span not finite: no percent) gives `+1e+300`, never the 302
    digits of an integer write; /6 0.0 staged as -0.0 with limits 0 and 10 gives `+0 (+0% of range)`."""
    row, pending, preview = scalar(case, "F64W", current=f64(0.0), pending="1e300")
    assert plains(lines_of(row, pending, preview)) == [f"{DELTA} {signed(1e300)}"]
    d = case.defs["F64Z"]
    row, _, _ = scalar(case, "F64Z", current=f64(0.0), staged=f64(-0.0))
    assert row.is_staged
    assert plains(lines_of(row)) == [number_line(0.0, -0.0, d.limits.lower, d.limits.upper)]


@pytest.mark.parametrize("current", ["ten", "nan", "absent"])
def test_r_pe_def_27_a_refused_preview_shows_the_refused_line_in_bold_red(case, current):
    """R-PE-DEF.27/1..3, R-PE-DEF.100/1 (Delta line): formula `abc` over current 10, current NaN, no current value:
    `✗ refused` in bold RED (first in the precedence: it wins over the NaN and no-current forms)."""
    data = {"ten": f32(10.0), "nan": ERASED, "absent": None}[current]
    row, pending, preview = scalar(case, "NUM", current=data, pending="abc")
    assert isinstance(preview.result, Refusal)
    got = lines_of(row, pending, preview)
    assert plains(got) == [REFUSED] and is_tone(got[0], RED), (plains(got), tones(got[0]))
    assert not any(c == PURPLE.lower() for _, c in tones(got[0])), "R-PE-DEF.99: a refused line is never PURPLE"


@pytest.mark.parametrize("current", ["ten", "nan", "absent"])
def test_r_pe_def_28_2_a_clean_row_shows_the_nothing_new_line(case, current):
    """R-PE-DEF.28.2/1..3: clean number rows (current 10; current NaN; span the image does not hold) show the
    nothing-new line (second in the precedence: before the NaN and no-current forms)."""
    data = {"ten": f32(10.0), "nan": ERASED, "absent": None}[current]
    row, _, _ = scalar(case, "NUM", current=data)
    assert not row.is_staged
    assert plains(lines_of(row)) == [NOTHING]


@pytest.mark.parametrize("limits", ["none", "equal", "minus_inf", "huge", "denormal"])
def test_r_pe_def_77_the_delta_line_drops_the_percent_without_a_usable_span(case, limits):
    """R-PE-DEF.77/1..5: current 10, new 12 (a raw entry: the encoder's limit check is not on this path); no limits;
    5 and 5; -inf and 150; -1.7e308 and 1.7e308 (span overflows); 0 and 5e-324 (percent overflows): `Δ +2`."""
    lo_hi = {"none": (None, None), "equal": (5.0, 5.0), "minus_inf": (float("-inf"), 150.0),
             "huge": (-1.7e308, 1.7e308), "denormal": (0.0, 5e-324)}[limits]
    d = dataclasses.replace(case.defs["NUM"], limits=Limits(lo_hi[0], lo_hi[1], str(lo_hi[0]), str(lo_hi[1])))
    row, _, _ = scalar(case, "NUM", current=f32(10.0), staged=f32(12.0), definition=d)
    assert plains(lines_of(row)) == [f"{DELTA} {signed(12.0 - 10.0)}"]


def test_r_pe_def_26_the_percent_survives_a_delta_whose_hundredfold_overflows(case):
    """R-PE-DEF.26/8 (E5 F-19): FLOAT64 limits 0 and 1e308, current 0, staged 1e307: the span and the percent are
    finite, so the line keeps its percent `(+10% of range)` even though 100 times the delta overflows."""
    d = dataclasses.replace(case.defs["F64W"], limits=Limits(0.0, 1e308, "0", "1e308"))
    row, _, _ = scalar(case, "F64W", current=f64(0.0), staged=f64(1e307), definition=d)
    percent = signed(round(1e307 / 1e308 * 100, 1))
    assert plains(lines_of(row)) == [f"{DELTA} {signed(1e307)} ({percent}% of range)"], plains(lines_of(row))


def test_r_pe_def_118_a_nan_current_staged(case):
    """R-PE-DEF.118/1: erased FLOAT32 (current NaN) staged at 25.5 shows the current-is-NaN line, in the staged
    style (R-PE-DEF.98)."""
    row, _, _ = scalar(case, "NUM", current=ERASED, staged=f32(25.5))
    assert row.is_staged and math.isnan(row.current.value)
    got = lines_of(row)
    assert plains(got) == [IS_NAN] and is_tone(got[0], GREEN), (plains(got), tones(got[0]))


def test_r_pe_def_118_a_nan_current_pending_with_an_infinite_new_value(case):
    """R-PE-DEF.118/2 (partial: I-2 never decodes a preview to infinity, so the preview is a stand-in built from a
    real encode): NaN current, new value infinite: the current-is-NaN line wins over not-finite (precedence 4 < 5)."""
    row, _, _ = scalar(case, "NUM", current=ERASED)
    real = encode_definition(case.defs["NUM"], case.a2l, "1", row.image)
    assert not isinstance(real, Refusal), real
    stand_in = ds.Preview(real, dataclasses.replace(row.current, stored=float("inf"), value=float("inf"), text="inf"))
    got = lines_of(row, "inf", stand_in)
    assert plains(got) == [IS_NAN] and is_tone(got[0], PURPLE), (plains(got), tones(got[0]))


@pytest.mark.parametrize("pair", ["inf_to_1", "1_to_inf", "overflow"])
def test_r_pe_def_119_not_finite(case, pair):
    """R-PE-DEF.119/1 current infinite, new 1 (pending); /2 current 1, new infinite (a raw entry, staged);
    /3 FLOAT64 current -1.7e308, new 1.7e308 (pending: the delta overflows): the not-finite line."""
    if pair == "inf_to_1":
        row, pending, preview = scalar(case, "NUM", current=f32(float("inf")), pending="1")
    elif pair == "1_to_inf":
        row, pending, preview = scalar(case, "NUM", current=f32(1.0), staged=f32(float("inf")))
    else:
        row, pending, preview = scalar(case, "F64W", current=f64(-1.7e308), pending="1.7e308")
    got = lines_of(row, pending, preview)
    assert plains(got) == [NOT_FINITE], plains(got)


@pytest.mark.parametrize("how", ["staged", "pending"])
def test_r_pe_def_121_no_current_value(case, how):
    """R-PE-DEF.121/1 staged at 5, /2 pending with the formula text 5, over a span the image does not hold: the
    no-current-value line (not the nothing-new line). I-2 refuses an encode over bytes that neither the image nor
    the document holds, so the pending row of /2 is one whose earlier raw entry holds the span (its preview then
    decodes over the overlay)."""
    if how == "staged":
        row, pending, preview = scalar(case, "NUM", current=None, staged=f32(5.0))
        assert row.is_staged
    else:
        row, pending, preview = scalar(case, "NUM", current=None, staged=f32(1.0), pending="5")
        assert not isinstance(preview.result, Refusal), preview.result
    assert plains(lines_of(row, pending, preview)) == [NO_CURRENT]


def test_r_pe_def_122_a_fallback_row_shows_no_delta_line(case):
    """R-PE-DEF.122/1: a row with the fallback operations (a refused definition, kind `none`) gives no line."""
    row, _, _ = scalar(case, "BAD", current=None)
    assert row.kind == "none" and ds.ops_for(row.kind) is ds.ops_for("no such kind")
    got = plains(lines_of(row))
    assert not any(line.startswith(DELTA) for line in got) and got == [], got


# ================================================================== delta_lines: bench rows

POINT2 = 24691.0


def test_r_pe_bench_16_1_cursor_lines_of_an_edit_and_of_the_staged_value(case):
    """R-PE-BENCH.16.1/1 point 2 of 24691 edited to 1200, /2 then staged at 1200: the same cursor-cell line; with
    R-PE-BENCH.16.5/1 and .16.4 (the summary) and R-PE-DEF.99/.98 styles (PURPLE pending, GREEN staged)."""
    image = curve_image(case, "CU16", [10, 20, POINT2, 40, 50], lambda v: u16(int(v)))
    want = cursor_line("[2]", POINT2, 1200.0)
    row, state = bench(case, "CU16", image, edit={(2,): "1200"}, cursor=(2, 0))
    got = lines_of(row, None, None, state)
    assert plains(got) == [want, summary_line(abs(1200 - POINT2), 1, "pending")], plains(got)
    assert all(is_tone(line, PURPLE) for line in got), [tones(line) for line in got]
    d = case.defs["CU16"]
    row, state = bench(case, "CU16", image, entries=[(d.address + 4, tuple(u16(1200)))], cursor=(2, 0))
    got = lines_of(row, None, None, state)
    assert plains(got) == [want, summary_line(abs(1200 - POINT2), 1, "staged")], plains(got)
    assert all(is_tone(line, GREEN) for line in got), [tones(line) for line in got]


def test_r_pe_bench_16_1_unchanged_cursor_cells(case):
    """R-PE-BENCH.16.1/3 point 2 with no new value; /4 point 0 of NaN with no edit: `Δ cell [i] unchanged` (the
    nothing-new form wins over current-is-NaN). Clean rows show the cursor line alone."""
    image = curve_image(case, "CU16", [10, 20, POINT2, 40, 50], lambda v: u16(int(v)))
    row, state = bench(case, "CU16", image, cursor=(2, 0))
    assert plains(lines_of(row, None, None, state)) == [f"{DELTA} cell [2] unchanged"]
    image = curve_image(case, "CF32", [float("nan"), 1.0, 2.0, 3.0, 4.0], f32)
    row, state = bench(case, "CF32", image, cursor=(0, 0))
    assert plains(lines_of(row, None, None, state)) == [f"{DELTA} cell [0] unchanged"]


@pytest.mark.parametrize("which", ["small", "zero", "decimals"])
def test_r_pe_bench_16_1_cell_numbers_below_one(case, which):
    """R-PE-BENCH.16.1/5 point 3 of 0.05 edited to 0.072; /6 point 3 of 0 edited to 0.00001; /7 point 0 of 24.6913
    at 2 decimals edited to `24.69` (a change by value, though the shown texts are equal); with
    R-PE-BENCH.16.5/2 and /3 (the pending summary of the same edits)."""
    if which == "decimals":
        image = curve_image(case, "CF64", [24.6913, 1.0, 2.0, 3.0, 4.0], f64)
        name, index, text = "CF64", 0, "24.69"
    else:
        start = 0.05 if which == "small" else 0.0
        image = curve_image(case, "CF32", [1.0, 2.0, 3.0, start, 4.0], f32)
        name, index, text = "CF32", 3, "0.072" if which == "small" else "0.00001"
    values = db.BenchValues.from_decoded(decode_values(case.defs[name], case.a2l, image))
    current, new = values.numbers[index], float(text)
    row, state = bench(case, name, image, edit={(index,): text}, cursor=(index, 0))
    got = plains(lines_of(row, None, None, state))
    assert got == [cursor_line(f"[{index}]", current, new), summary_line(abs(new - current), 1, "pending")], got


def test_r_pe_bench_16_2_nan_current_with_an_edit(case):
    """R-PE-BENCH.16.2/1 curve point 0 of NaN edited to 5: the current-is-NaN cursor line; R-PE-BENCH.16.6/1 the
    summary value is `n/a` with n 1 (the changed cell has no finite pair)."""
    image = curve_image(case, "CF32", [float("nan"), 1.0, 2.0, 3.0, 4.0], f32)
    row, state = bench(case, "CF32", image, edit={(0,): "5"}, cursor=(0, 0))
    got = plains(lines_of(row, None, None, state))
    assert got == [f"{DELTA} cell [0] n/a — current is NaN", summary_line(None, 1, "pending")], got


@pytest.mark.parametrize("which", ["map_inf", "curve_overflow"])
def test_r_pe_bench_16_3_not_finite_cursor_cells(case, which):
    """R-PE-BENCH.16.3/1 map cell x1 y2 of an infinite current edited to 5; /2 FLOAT64 curve point 1 of -1.7e308
    edited to 1.7e308 (the delta overflows): the not-finite cursor line."""
    if which == "map_inf":
        cells = [1.0] * 9
        cells[1 + 3 * 2] = float("inf")
        image = at(case.defs["MF32"], b"".join(f32(v) for v in cells))
        row, state = bench(case, "MF32", image, edit={(1, 2): "5"}, cursor=(1, 2))
        where = "[x1,y2]"
    else:
        image = curve_image(case, "CF64", [0.0, -1.7e308, 2.0, 3.0, 4.0], f64)
        row, state = bench(case, "CF64", image, edit={(1,): "1.7e308"}, cursor=(1, 0))
        where = "[1]"
    got = plains(lines_of(row, None, None, state))
    assert got[0] == f"{DELTA} cell {where} n/a — not finite", got


def test_r_pe_bench_16_4_staged_summaries(case):
    """R-PE-BENCH.16.4/1 staged FLOAT32 curve, point 0 from 24691 to 1200: `max |Δ| 23.5k · 1 staged`; /2 point 0
    from 0.0 to -0.0 (a change by bytes): `max |Δ| 0 · 1 staged` and the cursor line `+0`."""
    d = case.defs["CF32"]
    image = curve_image(case, "CF32", [POINT2, 1.0, 2.0, 3.0, 4.0], f32)
    row, state = bench(case, "CF32", image, entries=[(d.address, tuple(f32(1200.0)))], cursor=(1, 0))
    got = plains(lines_of(row, None, None, state))
    assert got == [f"{DELTA} cell [1] unchanged", summary_line(abs(1200.0 - POINT2), 1, "staged")], got
    image = curve_image(case, "CF32", [0.0, 1.0, 2.0, 3.0, 4.0], f32)
    row, state = bench(case, "CF32", image, entries=[(d.address, tuple(f32(-0.0)))], cursor=(0, 0))
    assert row.is_staged
    got = plains(lines_of(row, None, None, state))
    assert got == [cursor_line("[0]", 0.0, -0.0), summary_line(0.0, 1, "staged")], got


def test_r_pe_bench_16_6_staged_bytes_outside_every_element(case):
    """R-PE-BENCH.16.6/2: a staged curve whose changed bytes are its record's axis bytes (inside the span, outside
    every value element): n 0 and the value `n/a`."""
    d = case.defs["CAX"]
    record = b"".join(u16(v) for v in (3, 0, 5, 10, 1, 2, 3))
    image = at(d, record)
    row, state = bench(case, "CAX", image, entries=[(d.address + 2, tuple(u16(7)))], cursor=(0, 0))
    assert row.is_staged and state.staged is not None
    got = plains(lines_of(row, None, None, state))
    assert got[-1] == summary_line(None, 0, "staged"), got


def test_r_pe_bench_16_7_and_16_9_a_refused_edit(case):
    """R-PE-BENCH.16.9/1 curve point 2 edited to `abc`: `Δ cell [2] ✗ refused`; R-PE-BENCH.16.7/1 then the summary
    line `✗ refused` (I-2 refuses the bench preview), both in bold RED (R-PE-DEF.100)."""
    image = curve_image(case, "CU16", [10, 20, POINT2, 40, 50], lambda v: u16(int(v)))
    row, state = bench(case, "CU16", image, edit={(2,): "abc"}, cursor=(2, 0))
    assert isinstance(state.preview, Refusal)
    got = lines_of(row, None, None, state)
    assert plains(got) == [f"{DELTA} cell [2] {REFUSED}", REFUSED], plains(got)
    assert all(is_tone(line, RED) for line in got), [tones(line) for line in got]


@pytest.mark.parametrize("text", ["nan", "inf", "1_000", "\u0661\u0662"], ids=["nan", "inf", "underscore", "arabic_digits"])
def test_r_pe_bench_16_9_an_edit_the_encoder_refuses_is_refused_on_the_cursor_line(case, text):
    """R-PE-BENCH.16.9/2-5 (E5 F-17): curve point 2 edited to a text Python's float() reads but the number-text
    grammar of R-A2L-DEF.40 refuses (`nan`, `inf`, `1_000`, Arabic-Indic digits): the encoder refuses the preview, and
    the cursor line says `Δ cell [2] ✗ refused`, never a numeric delta or the not-finite form."""
    image = curve_image(case, "CU16", [10, 20, POINT2, 40, 50], lambda v: u16(int(v)))
    row, state = bench(case, "CU16", image, edit={(2,): text}, cursor=(2, 0))
    assert isinstance(state.preview, Refusal), state.preview
    got = plains(lines_of(row, None, None, state))
    assert got == [f"{DELTA} cell [2] {REFUSED}", REFUSED], got


def test_r_pe_bench_16_8_no_line_before_the_values_are_decoded(case):
    """R-PE-BENCH.16.8/1 a bench row held in its decode (values None); /2 a staged row with no edit whose staged
    decode has not landed: no Delta line."""
    image = curve_image(case, "CU16", [10, 20, POINT2, 40, 50], lambda v: u16(int(v)))
    row, state = bench(case, "CU16", image, decoded=False, cursor=(2, 0))
    assert plains(lines_of(row, None, None, state)) == []
    d = case.defs["CU16"]
    row, state = bench(case, "CU16", image, entries=[(d.address, tuple(u16(1)))], staged_decoded=False)
    assert row.is_staged and state.staged is None
    assert plains(lines_of(row, None, None, state)) == []


@pytest.mark.parametrize("which", ["outside_image", "text_element"])
def test_r_pe_bench_16_10_no_current_value_cursor_cells(case, which):
    """R-PE-BENCH.16.10/1 (partial: I-2 refuses a whole record with a byte outside the image, so the element is a
    stand-in missing element, NaN with no text, the form BenchValues gives it) edited to 5; /2 a text element edited
    to 5: the no-current-value cursor line (not the current-is-NaN line, though both store NaN)."""
    if which == "outside_image":
        image = curve_image(case, "CU16", [10, 20, 30, 40, 50], lambda v: u16(int(v)))
        row, state = bench(case, "CU16", image, edit={(4,): "5"}, cursor=(4, 0))
        numbers = state.values.numbers
        numbers[4] = float("nan")
        state = dataclasses.replace(state, values=db.BenchValues(numbers, None, frozenset({4})))
    else:
        image = at(case.defs["VTX"], bytes([0, 1, 2, 3, 0]))
        row, state = bench(case, "VTX", image, edit={(4,): "5"}, cursor=(4, 0), preview=None)
    got = plains(lines_of(row, None, None, state))
    assert got[0] == f"{DELTA} cell [4] n/a — no current value", got


# ================================================================== adaptive_limits_cell


def _limits_row(case, current, staged=None):
    row, _, _ = scalar(case, "NUM", current=current, staged=staged)
    return row


def track_parts(cell: str) -> tuple:
    """(left slot, track, right slot) of a track-form cell, cut where `├` and `┤` are found."""
    assert cell.count("├") == 1 and cell.count("┤") == 1, f"not a track-form cell: {cell!r}"
    a, b = cell.index("├"), cell.index("┤")
    return cell[: a - 1], cell[a: b + 1], cell[b + 2:]


@pytest.mark.parametrize("width", [15, 18, 36])
def test_r_pe_def_104_slots_and_track_follow_the_limits_width(case, width):
    """R-PE-DEF.104/1..3: Limits widths 15, 18 and 36 give slots of 4, 4 and 6 cells and tracks of 5, 8 and 22
    (s = 4 below 20, 5 below 26, else 6; t = w - 2s - 2), a space between each slot and the track."""
    from s19_app.tui.patch_four_base import adaptive_limits_cell

    slot = 4 if width < 20 else 5 if width < 26 else 6
    track = width - 2 * slot - 2
    cell = adaptive_limits_cell(_limits_row(case, f32(10.0)), None, width).plain
    left, bar, right = track_parts(cell)
    assert (len(cell), len(left), len(bar), len(right)) == (width, slot, track, slot), cell
    lower, upper = case.defs["NUM"].limits.lower, case.defs["NUM"].limits.upper
    assert left.strip() == ds.short_number(lower) and right.strip() == ds.short_number(upper), cell


def test_r_pe_def_105_a_wide_limit_takes_its_exponent_form(case):
    """R-PE-DEF.105/1: upper limit 65535 in an 18-cell Limits cell shows `7e4` in its 4-cell slot (the exponent
    form of CTX-PE-DEF), never the short number cut at the slot width."""
    from s19_app.tui.patch_four_base import adaptive_limits_cell

    d = dataclasses.replace(case.defs["NUM"], limits=Limits(0.0, 65535.0, "0", "65535"))
    row, _, _ = scalar(case, "NUM", current=f32(100.0), definition=d)
    cell = adaptive_limits_cell(row, None, 18).plain
    _, _, right = track_parts(cell)
    assert len(ds.short_number(65535.0)) > len(right), "control: the short number does not fit the slot"
    assert right.strip() == "7e4", cell


@pytest.mark.parametrize("which", ["nan", "nan_new", "new_inf"])
def test_r_pe_def_114_a_value_that_is_not_finite_draws_the_no_position_track(case, which):
    """R-PE-DEF.114/1 current NaN; /2 current NaN and new 25.5; /3 current 10 and new infinite, in an 18-cell cell
    with limits -40 and 150: `?` on track cell floor((t-1)/2) and no current or new mark."""
    from s19_app.tui.patch_four_base import adaptive_limits_cell

    current = {"nan": ERASED, "nan_new": ERASED, "new_inf": f32(10.0)}[which]
    row = _limits_row(case, current)
    value = {"nan": None, "nan_new": 25.5, "new_inf": float("inf")}[which]
    if value is not None:
        value = dataclasses.replace(row.staged, stored=value, value=value, text=str(value))
    cell = adaptive_limits_cell(row, value, 18).plain
    _, bar, _ = track_parts(cell)
    t = len(bar)
    assert bar.count("?") == 1 and bar.index("?") == (t - 1) // 2, cell
    assert not any(g in cell for g in "●◆◀▶"), cell


# ================================================================== v2_row_line


def _cut(header: str, line: str, word: str, words) -> str:
    starts = sorted((header.index(w), w) for w in words if w in header)
    for i, (pos, w) in enumerate(starts):
        if w == word:
            end = starts[i + 1][0] if i + 1 < len(starts) else len(line)
            return line[pos:end]
    raise AssertionError(word)


V2_WORDS = ("Parameter", "Kind", "Current", "New", "Unit", "Limits")


@pytest.mark.parametrize("which", ["range", "no_limits", "minus_inf"])
def test_r_pe_bench_17_bench_limits_forms(case, which):
    """R-PE-BENCH.17/1 limits 0 and 65535 (the A2L's own): `0 … 65.5k`; /2 no limits (A2L limits beyond the float
    range parse to none) and /3 limits -inf and 150 (partial: -inf is set on the definition, an A2L limit cannot
    parse to it): `-` at offset 0; each cut to w and padded."""
    from s19_app.tui.patch_four_base import fit_v2_widths, v2_header_line, v2_row_line

    d = case.defs["CU16"]
    if which == "no_limits":
        d = case.defs["CNL"]
    elif which == "minus_inf":
        d = dataclasses.replace(d, limits=Limits(float("-inf"), 150.0, "-inf", "150"))
    lo_hi = (d.limits.lower, d.limits.upper)
    if which == "range":
        assert lo_hi == (0.0, 65535.0), lo_hi
    elif which == "no_limits":
        assert lo_hi == (None, None), d.limits
    image = curve_image(case, "CU16", [1, 2, 3, 4, 5], lambda v: u16(int(v)))
    image = at(d, b"".join(u16(v) for v in (1, 2, 3, 4, 5)))
    row = ds.build_row(d, case.a2l, image, ds.StagedOverlay(image, []))
    widths = fit_v2_widths(77)
    header = v2_header_line(widths).plain
    line = v2_row_line(row, widths, False, None, None, db.BenchState()).plain
    cell = _cut(header, line, "Limits", V2_WORDS).rstrip("│ ")
    w = widths.limits
    if which == "range":
        want = f"{ds.short_number(lo_hi[0])} … {ds.short_number(lo_hi[1])}"[:w]
        assert cell == want, (cell, want)
    else:
        assert cell == "-", (line, cell)
    assert len(_cut(header, line, "Limits", V2_WORDS).rstrip("│")) >= w


# ================================================================== the shipped app: pane, sheet, bench

PANE, HDR, PHYS = "#v2_right_pane", "#v2_hdr", "#v2_lbl_phys"


def pane_regions(app, sheet) -> tuple:
    """(identity rows, rows between the identity and the diff matrix or Phys row) painted in the right pane."""
    pane, hdr, phys = need(sheet, PANE), need(sheet, HDR), need(sheet, PHYS)
    mats = list(sheet.query("#v2_diff_matrix"))
    stop_y = min(phys.region.y, mats[0].region.y) if (mats and mats[0].display) else phys.region.y
    rows = painted_rows(app, pane)
    top = pane.region.y
    return rows[hdr.region.y - top: hdr.region.bottom - top], rows[hdr.region.bottom - top: stop_y - top]


def clean(row: str) -> str:
    """A painted pane row without the pane's left border and padding."""
    return row.strip().lstrip("│").strip()


def pane_delta_rows(app, sheet) -> list:
    """The stripped, non-blank rows painted between the target identity and the Phys row."""
    return [clean(r) for r in pane_regions(app, sheet)[1] if clean(r)]


def joined(rows) -> str:
    return " ".join(" ".join(rows).split())


def delta_region(sheet):
    """The pane child composed right after the target identity (the Delta line region, R-PE-DEF.123)."""
    pane = need(sheet, PANE)
    kids = list(pane.children)
    hdr = need(sheet, HDR)
    return kids[kids.index(hdr) + 1]


async def type_formula(pilot, sheet, text: str) -> None:
    inp = need(sheet, "#patch_sheet_input")
    inp.focus()
    await pilot.pause()
    inp.value = ""
    await pilot.pause()
    inp.insert_text_at_cursor(text)
    await pilot.pause()
    await pilot.pause()


def defc_current(app, name: str):
    a2l = app.current_a2l_data
    d = describe_definitions([name], a2l)[name]
    return d, decode_definition(d, a2l, dict(app.current_file.mem_map))


AT_120 = (120, 34)
AT_80 = (80, 24)


def test_r_pe_def_120_a_pending_number_row_shows_its_delta_line_under_the_identity(tmp_path, defc_dir):
    """R-PE-DEF.120/1 at 120x34: DISPLAY_0001 with the formula `25.5`: the pane shows the identity lines, then its
    Delta line (R-PE-DEF.26 form, computed from the I-2 decode of the image), then the Phys row. Control: before the
    text, the nothing-new line holds that place."""

    async def body(app, pilot, panel):
        sheet = sheet_of(panel)
        await pick(pilot, sheet, DISPLAY)
        await pilot.pause(0.2)
        before = pane_delta_rows(app, sheet)
        await type_formula(pilot, sheet, "25.5")
        await wait_for(pilot, lambda: pane_delta_rows(app, sheet) != before, "the pane Delta line", 10)
        ident, _ = pane_regions(app, sheet)
        d, current = defc_current(app, DISPLAY)
        return before, ident, pane_delta_rows(app, sheet), d, current

    before, ident, rows, d, current = run(tmp_path, defc_dir, body, size=AT_120)
    assert ident and clean(ident[0]).startswith(DISPLAY), ident
    assert joined(before) == joined([NOTHING]), before
    assert joined(rows) == joined([number_line(current.value, 25.5, d.limits.lower, d.limits.upper)]), rows


def _nan_case(tmp_path):
    block = A.characteristic("NAN_F32", "VALUE", "0x9000", "RL_F32", "CM_IDENT", "-40", "150")
    other = A.characteristic("OTHER_U8", "VALUE", "0x9010", "RL_U8", "NO_COMPU_METHOD", "0", "255")
    return hand_case(tmp_path, [block, other], [(0x9000, ERASED), (0x9010, bytes([7]))])


def test_r_pe_def_120_the_nan_row_shows_its_delta_line_under_the_identity(tmp_path):
    """R-PE-DEF.120/2 at 120x34: an erased FLOAT32 row (current NaN) with the formula 25.5: the identity, then
    `Δ n/a — current is NaN` (R-PE-DEF.118), then the Phys row."""
    a2l, s19 = _nan_case(tmp_path)

    async def body(app, pilot, panel):
        sheet = panel.query_one("#patch_sheet")
        await pick(pilot, sheet, "NAN_F32")
        await type_formula(pilot, sheet, "25.5")
        await wait_for(pilot, lambda: bool(pane_delta_rows(app, sheet)), "the pane Delta line", 10)
        await pilot.pause(0.2)
        return pane_regions(app, sheet)[0], pane_delta_rows(app, sheet)

    ident, rows = run(tmp_path, None, body, size=AT_120, a2l=a2l, image=s19)
    assert ident and clean(ident[0]).startswith("NAN_F32"), ident
    assert joined(rows) == joined([IS_NAN]), rows


def test_r_pe_def_120_a_curve_with_a_pending_edit_shows_cursor_then_summary(tmp_path, defc_dir):
    """R-PE-DEF.120/3 at 120x34: CURVE_DEF_0002, point 2 set to 1200 on the bench: after the identity, the
    cursor-cell line then the summary line (R-PE-BENCH.16.1, .16.5), then the Phys row."""
    name = "CURVE_DEF_0002"

    async def body(app, pilot, panel):
        sheet = sheet_of(panel)
        await open_bench(pilot, sheet, name)
        for _ in range(2):
            await pilot.press("right")
            await pilot.pause()
        await wait_for(pilot, lambda: st(sheet, name).cursor[0] == 2, "the cursor on point 2", 10)
        await apply_tool(pilot, sheet, "s", "1200")
        await wait_for(pilot, lambda: dict(st(sheet, name).edit) == {(2,): "1200"}, "the Set edit", 10)
        await wait_for(pilot, lambda: len(pane_delta_rows(app, sheet)) >= 2, "the pane Delta lines", 10)
        a2l = app.current_a2l_data
        values = decode_values(describe_definitions([name], a2l)[name], a2l, dict(app.current_file.mem_map))
        return pane_regions(app, sheet)[0], pane_delta_rows(app, sheet), db.BenchValues.from_decoded(values)

    ident, rows, values = run(tmp_path, defc_dir, body, size=AT_120)
    current = values.numbers[2]
    want = [cursor_line("[2]", current, 1200.0), summary_line(abs(1200.0 - current), 1, "pending")]
    assert ident and clean(ident[0]).startswith(name[:12]), ident
    assert joined(rows) == joined(want), (rows, want)


def _fallback_case(tmp_path):
    good = A.characteristic("GOOD_U8", "VALUE", "0x9010", "RL_U8", "NO_COMPU_METHOD", "0", "255")
    bad = A.characteristic("BAD_LAYOUT", "VALUE", "0x9020", "RL_NOPE", "NO_COMPU_METHOD", "0", "255")
    return hand_case(tmp_path, [good, bad], [(0x9010, bytes([7])), (0x9020, bytes([1, 2]))])


def _hidden_region_state(app, sheet) -> tuple:
    """(region is a hidden Static, rows between identity and Phys)."""
    from textual.widgets import Static

    region = delta_region(sheet)
    return isinstance(region, Static) and not region.display, [clean(r) for r in pane_regions(app, sheet)[1]]


def test_r_pe_def_123_no_row_selected_hides_the_delta_region(tmp_path, defc_dir):
    """R-PE-DEF.123/1 at 80x24: a filter that matches nothing (no row selected): the Delta region is composed and
    hidden, so the Phys row sits right under the identity. Control: with DISPLAY_0001 selected the region shows
    its line between them."""

    async def body(app, pilot, panel):
        sheet = sheet_of(panel)
        await pick(pilot, sheet, DISPLAY)
        await wait_for(pilot, lambda: bool(pane_delta_rows(app, sheet)), "the selected row's Delta line", 10)
        shown = pane_delta_rows(app, sheet)
        need(panel, "#patch_param_filter").value = "ZZZ_NO_SUCH_PARAMETER"
        await wait_for(pilot, lambda: sheet.selected_name is None, "the empty page", 10)
        await pilot.pause(0.2)
        return shown, _hidden_region_state(app, sheet)

    shown, (hidden, between) = run(tmp_path, defc_dir, body, size=AT_80)
    assert joined(shown) == joined([NOTHING]), shown
    assert hidden and between == [], between


def test_r_pe_def_123_a_fallback_row_hides_the_delta_region(tmp_path):
    """R-PE-DEF.123/2 at 80x24, R-PE-DEF.122 on the screen: a row whose definition is refused (fallback operations)
    selected: the region is hidden and no row lies between the identity and the Phys row."""
    a2l, s19 = _fallback_case(tmp_path)

    async def body(app, pilot, panel):
        sheet = panel.query_one("#patch_sheet")
        await pick(pilot, sheet, "GOOD_U8")
        await wait_for(pilot, lambda: bool(pane_delta_rows(app, sheet)), "control: a number row's Delta line", 10)
        await pick(pilot, sheet, "BAD_LAYOUT")
        await pilot.pause(0.3)
        return sheet.selected_name, _hidden_region_state(app, sheet)

    selected, (hidden, between) = run(tmp_path, None, body, size=AT_80, a2l=a2l, image=s19)
    assert selected == "BAD_LAYOUT"
    assert hidden and between == [], between


def test_r_pe_def_123_a_bench_row_still_decoding_hides_the_delta_region(tmp_path, defc_dir, monkeypatch):
    """R-PE-DEF.123/3 at 80x24, R-PE-BENCH.16.8 on the screen: CURVE_DEF_0001 selected while its decode is held:
    the region is hidden, no row between the identity and the Phys row; after the release its cursor line shows."""
    gate = Gate(monkeypatch, "decode_values", hold=(CURVE,))

    async def body(app, pilot, panel):
        sheet = sheet_of(panel)
        try:
            await pick(pilot, sheet, CURVE)
            await wait_for(pilot, gate.entered.is_set, "the held decode", 20)
            await pilot.pause(0.3)
            assert st(sheet, CURVE) is None or st(sheet, CURVE).values is None
            held = _hidden_region_state(app, sheet)
        finally:
            gate.release()
        await wait_for(pilot, lambda: bool(pane_delta_rows(app, sheet)), "the cursor line after the decode", 30)
        return held, pane_delta_rows(app, sheet)

    (hidden, between), after = run(tmp_path, defc_dir, body, size=AT_80)
    assert hidden and between == [], between
    assert joined(after).startswith(f"{DELTA} cell [0]"), after


def _verdict(app, sheet) -> str:
    return "\n".join(clean(r) for r in painted_rows(app, need(sheet, "#v2_verdict")) if clean(r))


def test_r_pe_bench_114_a_staged_record_shows_the_staged_verdict(tmp_path, defc_dir):
    """R-PE-BENCH.114/1: VAL_BLK_DEF_0001 Set 10 on (0,0), staged with alt+s (the bench edit empties): the pane
    verdict reads `● staged in patch script`, never `✓ matches image`. Control: before the edit it matches."""

    async def body(app, pilot, panel):
        sheet = sheet_of(panel)
        await open_bench(pilot, sheet, VB)
        await pilot.pause(0.3)
        before = _verdict(app, sheet)
        await apply_tool(pilot, sheet, "s", "10")
        await wait_for(pilot, lambda: dict(st(sheet, VB).edit) == {(0, 0): "10"}, "the Set edit")
        await pilot.press("alt+s")
        await wait_for(pilot, lambda: len(entries_of(app)) == 1, "the stage", 60)
        await wait_for(pilot, lambda: not st(sheet, VB).edit, "the bench edit emptied", 30)
        await wait_for(pilot, lambda: STAGED_VERDICT in _verdict(app, sheet), "the staged verdict", 10)
        return before, _verdict(app, sheet)

    before, after = run(tmp_path, defc_dir, body)
    assert before.startswith(MATCHES_VERDICT), before
    assert after.startswith(STAGED_VERDICT) and MATCHES_VERDICT not in after, after


def test_r_pe_bench_114_a_raw_entry_over_the_row_shows_the_staged_verdict(tmp_path, defc_dir):
    """R-PE-BENCH.114/2: a raw bytes entry at 0x800090 (inside VAL_BLK_DEF_0001), then the row selected with no
    bench edit: the verdict reads `● staged in patch script`."""

    async def body(app, pilot, panel):
        sheet = sheet_of(panel)
        await pick(pilot, sheet, DISPLAY)
        service_of(app).add_entry("0x800090", "", "AA 55")
        app._refresh_patch_history_view()
        await pilot.pause(0.5)
        await pick(pilot, sheet, VB)
        await wait_for(pilot, lambda: st(sheet, VB) is not None and st(sheet, VB).values is not None, "VB values", 30)
        await wait_for(pilot, lambda: bool(_verdict(app, sheet)), "the verdict", 10)
        await pilot.pause(0.3)
        return dict(st(sheet, VB).edit), _verdict(app, sheet)

    edit, verdict = run(tmp_path, defc_dir, body)
    assert edit == {}
    assert verdict.startswith(STAGED_VERDICT) and MATCHES_VERDICT not in verdict, verdict


def _array_case(tmp_path, count=100):
    block = A.valblk("ARR_100", "0x9100", "RL_U8", "NO_COMPU_METHOD", "0", "255", f"MATRIX_DIM {count}")
    return hand_case(tmp_path, [block], [(0x9100, bytes(i % 256 for i in range(count)))])


def _current_cell(app, sheet, name: str) -> tuple:
    """(Current cell text with its gutter removed, Current width) cut where the painted header words start."""
    rows = painted_rows(app, need(sheet, "#patch_sheet_body"))
    header = rows[0]
    line = next(r for r in rows[1:] if name[:7] in r)
    c, n = header.index("Current"), header.index("New")
    cell = line[c:n]
    return cell.rstrip().rstrip("│").strip(), n - c - 1


def test_r_pe_bench_11_the_strip_is_rebuilt_for_each_painted_current_width(tmp_path):
    """R-PE-BENCH.11/1..3: a 100-element 1-D array (16 grid columns), summarised (never selected) on a sheet opened
    at 118x54, whose summary decode starts at the opening; then resized to 80x24 (V 50), 220x60 (V 145) and
    118x54 (V 77): after each resize the painted Current cell is the whole strip built for the painted Current width
    (that width minus the count's digits and its two spaces), then ` 100`. The opening paint is checked too (the
    stale-width defect of the triage)."""
    a2l, s19 = _array_case(tmp_path)
    name = "ARR_100"
    sizes = ((80, 24), (220, 60), (118, 54))

    async def body(app, pilot, panel):
        sheet = sheet_of(panel)
        await wait_for(pilot, lambda: st(sheet, name) is not None and st(sheet, name).strip is not None,
                       "the summary of ARR_100", 30)
        await pilot.pause(0.3)
        out = [("open", _current_cell(app, sheet, name))]
        for w, h in sizes:
            await pilot.resize_terminal(w, h)
            await pilot.pause(0.5)
            await pilot.pause()
            out.append(((w, h), _current_cell(app, sheet, name)))
        definition = describe_definitions([name], app.current_a2l_data)[name]
        values = decode_values(definition, app.current_a2l_data, dict(app.current_file.mem_map))
        return out, db.BenchValues.from_decoded(values), db.bench_grid(definition)

    cells, values, grid = run(tmp_path, None, body, size=(118, 54), a2l=a2l, image=s19)
    count = f" {grid.count}"
    widths = []
    for label, (cell, width) in cells:
        widths.append(width)
        strip = db.summary_strip(values, grid, width - 1 - len(str(grid.count)) - 1).plain
        assert cell == (strip + count).strip(), (label, width, cell, strip)
    assert len(set(widths)) == 3, f"three distinct Current widths expected: {widths}"


# ------------------------------------------------------------------ sheet cells and their painted styles

AT_118 = (118, 54)


def _body_rows(app, sheet):
    body = need(sheet, "#patch_sheet_body")
    return body, painted_rows(app, body)


def _row_cells(app, sheet, name):
    """(body, row y, row text, header text) of the painted row ``name``."""
    body, rows = _body_rows(app, sheet)
    header = rows[0]
    col = header.index("Parameter")
    hits = [i for i, r in enumerate(rows) if i and r[col:col + 12].rstrip() == name[:12]]
    assert len(hits) == 1, rows
    return body, hits[0], rows[hits[0]], header


def _style_hex(app, x, y):
    style = painted_style(app, x, y)
    colour = style.color.get_truecolor().hex if style is not None and style.color is not None else None
    return bool(style and style.bold), colour


def _painted(app, sheet, name) -> dict:
    """The painted (bold, colour) of the New cell, the mark glyph, the track's new-value mark and the pane Delta
    line of row ``name``."""
    body, y, line, header = _row_cells(app, sheet, name)
    out = {"line": line}
    new_at = header.index("New")
    new_text = _cut(header, line, "New", V2_WORDS)
    first = new_at + len(new_text) - len(new_text.lstrip())
    out["new"] = _style_hex(app, body.region.x + first, body.region.y + y)
    out["new_text"] = new_text.strip().rstrip("│").strip()
    mark = next(i for i, ch in enumerate(line[:4]) if ch in "●◆")
    out["mark"] = _style_hex(app, body.region.x + mark, body.region.y + y)
    lim_at = header.index("Limits")
    track = line.index("◆", lim_at) if "◆" in line[lim_at:] else None
    out["track"] = None if track is None else _style_hex(app, body.region.x + track, body.region.y + y)
    region = delta_region(sheet)
    rows = painted_rows(app, region)
    first_row = next(i for i, r in enumerate(rows) if r.strip())
    x = len(rows[first_row]) - len(rows[first_row].lstrip())
    out["delta"] = _style_hex(app, region.region.x + x, region.region.y + first_row)
    out["delta_text"] = rows[first_row].strip()
    return out


def test_r_pe_def_98_a_staged_row_paints_its_elements_in_bold_green(tmp_path, defc_dir):
    """R-PE-DEF.98/1..4 at 118x54: DISPLAY_0001 staged at 25.5 through the formula input (Enter): its New cell, its
    mark `●`, its track's new-value mark and its pane Delta line are painted bold GREEN (read off the compositor)."""

    async def body(app, pilot, panel):
        sheet = sheet_of(panel)
        await pick(pilot, sheet, DISPLAY)
        await type_formula(pilot, sheet, "25.5")
        await pilot.press("enter")
        await wait_for(pilot, lambda: len(entries_of(app)) == 1, "the stage", 30)
        # Enter stages and moves the selection to the next row (formula input focused): back to the body, up once.
        need(sheet, "#patch_sheet_body").focus()
        await pilot.pause()
        for _ in range(len(sheet.rows)):
            if sheet.selected_name == DISPLAY:
                break
            await pilot.press("up")
            await pilot.pause()
        assert sheet.selected_name == DISPLAY, sheet.selected_name
        await wait_for(pilot, lambda: "●" in _row_cells(app, sheet, DISPLAY)[2][:4], "the staged mark", 10)
        await pilot.pause(0.3)
        return _painted(app, sheet, DISPLAY)

    got_118 = run(tmp_path, defc_dir, body, size=AT_118)
    green = (True, GREEN.lower())
    assert got_118["delta_text"].startswith(DELTA), got_118
    assert (got_118["new"], got_118["mark"], got_118["delta"]) == (green,) * 3, got_118
    # Variant F (R-PF1-006): 46% right pane caps at 68, so Limits >= 15 track bar renders at 180 cols.
    got = run(tmp_path, defc_dir, body, size=(180, 54))
    assert got["delta_text"].startswith(DELTA), got
    assert (got["new"], got["mark"], got["track"], got["delta"]) == (green,) * 4, got


def test_r_pe_def_99_a_pending_row_paints_its_elements_in_bold_purple(tmp_path, defc_dir):
    """R-PE-DEF.99/1..4 at 118x54: DISPLAY_0001 with the pending formula 25.5 (its preview decodes): New cell, the
    pending mark, the track's new-value mark and the pane Delta line bold PURPLE."""

    async def body(app, pilot, panel):
        sheet = sheet_of(panel)
        await pick(pilot, sheet, DISPLAY)
        await type_formula(pilot, sheet, "25.5")
        await wait_for(pilot, lambda: "◆" in _row_cells(app, sheet, DISPLAY)[2][:4], "the pending mark", 10)
        await pilot.pause(0.3)
        return _painted(app, sheet, DISPLAY)

    got_118 = run(tmp_path, defc_dir, body, size=AT_118)
    purple = (True, PURPLE.lower())
    assert got_118["delta_text"].startswith(DELTA), got_118
    assert (got_118["new"], got_118["mark"], got_118["delta"]) == (purple,) * 3, got_118
    # Variant F (R-PF1-006): 46% right pane caps at 68, so Limits >= 15 track bar renders at 180 cols.
    got = run(tmp_path, defc_dir, body, size=(180, 54))
    assert got["delta_text"].startswith(DELTA), got
    assert (got["new"], got["mark"], got["track"], got["delta"]) == (purple,) * 4, got


def test_r_pe_def_100_a_refused_pending_row_paints_new_and_delta_in_bold_red(tmp_path, defc_dir):
    """R-PE-DEF.100/1..2 and R-PE-DEF.99/5..6 at 118x54: DISPLAY_0001 with the formula `abc`: its New cell and its
    pane Delta line `✗ refused` bold RED, and neither is PURPLE."""

    async def body(app, pilot, panel):
        sheet = sheet_of(panel)
        await pick(pilot, sheet, DISPLAY)
        await type_formula(pilot, sheet, "abc")
        await wait_for(pilot, lambda: "◆" in _row_cells(app, sheet, DISPLAY)[2][:4], "the pending mark", 10)
        await wait_for(pilot, lambda: REFUSED in joined(pane_delta_rows(app, sheet)), "the refused line", 10)
        await pilot.pause(0.3)
        return _painted(app, sheet, DISPLAY)

    got = run(tmp_path, defc_dir, body, size=AT_118)
    red = (True, RED.lower())
    assert got["delta_text"] == REFUSED, got
    assert (got["new"], got["delta"]) == (red, red), got
    assert PURPLE.lower() not in (got["new"][1], got["delta"][1]), got


def test_r_pe_def_28_1_a_clean_row_shows_the_dot_in_its_new_cell(tmp_path, defc_dir):
    """R-PE-DEF.28.1/1 at 118x54: DISPLAY_0001 with no document entry and no pending text: its New cell is the dot
    alone (not its current value text)."""

    async def body(app, pilot, panel):
        sheet = sheet_of(panel)
        await pick(pilot, sheet, DISPLAY)
        await pilot.pause(0.3)
        _, _, line, header = _row_cells(app, sheet, DISPLAY)
        return _cut(header, line, "New", V2_WORDS).strip().rstrip("│").strip(), entries_of(app)

    new, entries = run(tmp_path, defc_dir, body, size=AT_118)
    assert entries == []
    assert new == DOT, new


def test_r_pe_bench_finite_overflow_and_cached_staged_delta(case, monkeypatch):
    """Inc-2 F-15 & F-18: finite-pair subtraction overflow paints `max |Δ| n/a`
    (never `inf`) for both pending edits and staged values, and `_summary_line`
    reads worker-built `BenchState.staged_delta` without rescanning."""
    from s19_app.tui import patch_four_base as p4b

    # F-15 pending edit overflow: -1.7e308 -> 1.7e308
    image = curve_image(case, "CF64", [0.0, -1.7e308, 2.0, 3.0, 4.0], f64)
    row, state = bench(case, "CF64", image, edit={(1,): "1.7e308"}, cursor=(1, 0))
    got = plains(lines_of(row, None, None, state))
    assert got == [f"{DELTA} cell [1] n/a — not finite", summary_line(None, 1, "pending")], got

    # F-15 staged overflow (uncached BenchState fallback)
    d = case.defs["CF64"]
    row_s, state_s = bench(case, "CF64", image, entries=[(d.address + 8, tuple(f64(1.7e308)))], cursor=(1, 0))
    got_s = plains(lines_of(row_s, None, None, state_s))
    assert got_s == [f"{DELTA} cell [1] n/a — not finite", summary_line(None, 1, "staged")], got_s

    # F-18: worker-built staged_delta 4-tuple cache hit avoids _staged_changes rescan
    cached = db.staged_delta(state_s.values, state_s.staged)
    assert len(cached) == 4 and cached[2] is None and cached[3] == 1
    state_cached = dataclasses.replace(state_s, staged_delta=cached)

    def _boom(*_a, **_kw):
        raise AssertionError("_summary_line rescanned staged values despite valid BenchState.staged_delta cache")

    monkeypatch.setattr(p4b, "_staged_changes", _boom)
    assert plains(lines_of(row_s, None, None, state_cached)) == got_s
