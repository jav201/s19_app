"""Blind contract tests for s19_app validation hardening increment 2.

Covers R-VH-010, R-FPLG-033, R-VH-011, R-VH-012, and R-VH-013 strictly from
the inc-2 requirements, shared interfaces, call graph, and E3 rulings.
"""

from __future__ import annotations

import asyncio
import os
import re
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any, Callable, Sequence

import pytest
from rich.style import Style
from rich.text import Text
from textual.app import App
from textual.css.query import NoMatches
from textual.widgets import Static

DARK_CUSTOM_PALETTE: dict[str, str] = {
    "ground": "#101112",
    "panel": "#18191A",
    "elevated": "#202224",
    "ink": "#EAECEF",
    "dim": "#8E949E",
    "accent": "#E87A24",
    "source": "#42A5D6",
    "ready": "#43B581",
    "warn": "#F0A500",
    "alert": "#E5484D",
    "track": "#32363B",
    "selected": "#2C2017",
}

_BIDI_CHARS: frozenset[str] = frozenset(
    {
        "\u061c",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)


# ---------------------------------------------------------------------------
# Lazy module accessors (keep pytest collection safe on base)
# ---------------------------------------------------------------------------


def _engine_mod() -> Any:
    import s19_app.folio_plugin.engine as engine_mod

    return engine_mod


def _dossier_mod() -> Any:
    import s19_app.folio_plugin.dossier as dossier_mod

    return dossier_mod


def _screen_mod() -> Any:
    import s19_app.folio_plugin.screen as screen_mod

    return screen_mod


def _hexview_mod() -> Any:
    import s19_app.render.hexview as hexview_mod

    return hexview_mod


def _core_mod() -> Any:
    import s19_app.core as core_mod

    return core_mod


def _hexfile_mod() -> Any:
    import s19_app.hexfile as hexfile_mod

    return hexfile_mod


# ---------------------------------------------------------------------------
# Computed firmware and A2L fixture builders
# ---------------------------------------------------------------------------


def _srec(
    rtype: str,
    addr: int,
    data: bytes = b"",
    *,
    bad_checksum: bool = False,
) -> str:
    addr_len = {
        "S0": 2,
        "S1": 2,
        "S2": 3,
        "S3": 4,
        "S5": 2,
        "S6": 3,
        "S7": 4,
        "S8": 3,
        "S9": 2,
    }[rtype]
    addr_bytes = addr.to_bytes(addr_len, "big")
    byte_count = addr_len + len(data) + 1
    checksum = (~(byte_count + sum(addr_bytes) + sum(data))) & 0xFF
    if bad_checksum:
        checksum ^= 0xFF
    return (
        f"{rtype}{byte_count:02X}{addr_bytes.hex().upper()}"
        f"{data.hex().upper()}{checksum:02X}"
    )


def _ihex(
    rectype: int,
    addr: int,
    data: bytes = b"",
    *,
    bad_checksum: bool = False,
) -> str:
    raw = bytes([len(data), (addr >> 8) & 0xFF, addr & 0xFF, rectype]) + data
    checksum = (-sum(raw)) & 0xFF
    if bad_checksum:
        checksum = (checksum + 1) & 0xFF
    return ":" + (raw + bytes([checksum])).hex().upper()


def _write_lines(path: Path, lines: Sequence[str]) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _build_overlap_a2l_text() -> str:
    return """ASAP2_VERSION 1 71
/begin PROJECT VhInc2Proj "Validation hardening inc-2 A2L"
  /begin MODULE VhInc2Mod "Validation hardening inc-2 module"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON

    /begin RECORD_LAYOUT RL_U8
      FNC_VALUES 1 UBYTE ROW_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT

    /begin CHARACTERISTIC
      Eng_SpeedMax
      "Clean single-byte tag at 0x8000"
      VALUE
      0x8000
      RL_U8
      0
      NO_COMPU_METHOD
      0 255
    /end CHARACTERISTIC

    /begin CHARACTERISTIC
      Cal_OverlapWord
      "Multi-byte tag spanning 0x8003..0x8004"
      VALUE
      0x8003
      RL_U16
      0
      NO_COMPU_METHOD
      0 65535
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""


def _write_a2l_backing_s19(
    path: Path,
    *,
    overwrite_byte: int | None = None,
    extra_bad_line: str | None = None,
) -> Path:
    payload = bytes([0x64, 0x20, 0x30, 0x04, 0x04, 0x55, 0x01, 0x2A])
    lines = [_srec("S0", 0x0000, b"A2LVH"), _srec("S1", 0x8000, payload)]
    if overwrite_byte is not None:
        lines.append(_srec("S1", 0x8004, bytes([overwrite_byte])))
    if extra_bad_line is not None:
        lines.append(extra_bad_line)
    lines.append(_srec("S9", 0x0000))
    return _write_lines(path, lines)


def _isolate_a2l_cache(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    cache_root = tmp_path / "xdg_cache"
    cache_root.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(cache_root, 0o700)
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_root))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_root))
    monkeypatch.delenv("S19_A2L_CACHE", raising=False)
    return cache_root


def _make_snapshot(path: Path, **overrides: Any) -> Any:
    eng = _engine_mod()
    seg = eng.SegmentInfo(
        start=0x1000,
        end=0x1004,
        byte_count=4,
        has_overlap=False,
        overlap_count=0,
        occupancy_ratio=1.0,
    )
    mem = MappingProxyType({0x1000: 0xAA, 0x1001: 0xBB, 0x1002: 0xCC, 0x1003: 0xDD})
    kwargs: dict[str, Any] = {
        "path": path,
        "file_size": 128,
        "format_name": "S19",
        "record_count": 3,
        "valid_record_count": 3,
        "checksum_error_count": 0,
        "integrity_notice_count": 0,
        "error_count": 0,
        "error_samples": (),
        "out_of_order_count": 0,
        "byte_count": 4,
        "min_addr": 0x1000,
        "max_addr": 0x1003,
        "ranges": ((0x1000, 0x1004),),
        "segments": (seg,),
        "overlap_addresses": frozenset(),
        "mem_map": mem,
        "contiguous_runs": (eng.ContiguousRun(start=0x1000, data=b"\xAA\xBB\xCC\xDD"),),
        "head_sample": ((0x1000, 0xAA), (0x1001, 0xBB)),
    }
    kwargs.update(overrides)
    return eng.ImageSnapshot(**kwargs)


# ---------------------------------------------------------------------------
# Rich & Textual inspection helpers
# ---------------------------------------------------------------------------


def _to_style(raw: Any) -> Style:
    if isinstance(raw, Style):
        return raw
    if isinstance(raw, str):
        return Style.parse(raw)
    return Style.null()


def _hex_of_color(color: Any) -> str | None:
    if color is None or color.triplet is None:
        return None
    return color.triplet.hex.upper()


def _colors_covering_span(doc: Text, start: int, end: int) -> set[str]:
    base_hex = _hex_of_color(_to_style(doc.style).color)
    found: set[str] = set()
    plain = doc.plain
    for pos in range(start, end):
        if plain[pos].isspace():
            continue
        active = base_hex
        for span in doc.spans:
            if span.start <= pos < span.end:
                span_hex = _hex_of_color(_to_style(span.style).color)
                if span_hex is not None:
                    active = span_hex
        if active is not None:
            found.add(active)
    return found


def _colors_for_substring(doc: Text, needle: str) -> set[str]:
    idx = doc.plain.find(needle)
    assert idx >= 0, f"Substring {needle!r} not found in {doc.plain!r}"
    return _colors_covering_span(doc, idx, idx + len(needle))


def _colors_on_line_for_substring(
    doc: Text,
    line_matcher: str,
    needle: str,
) -> set[str]:
    plain = doc.plain
    offset = 0
    for line in plain.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        if line_matcher.lower() in body.lower() and needle in body:
            idx = offset + body.find(needle)
            return _colors_covering_span(doc, idx, idx + len(needle))
        offset += len(line)
    raise AssertionError(
        f"No line matching {line_matcher!r} containing {needle!r} in:\n{plain}"
    )


def _assert_sanitized(text: str, *, allow_newlines: bool = False) -> None:
    assert "\x1b" not in text, f"ESC leaked in {text!r}"
    for ch in text:
        code = ord(ch)
        if allow_newlines and ch == "\n":
            continue
        assert not (code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F), (
            f"Control char U+{code:04X} leaked in {text!r}"
        )
        assert ch not in _BIDI_CHARS, f"Bidi char U+{code:04X} leaked in {text!r}"


def _assert_no_link_or_meta(doc: Text) -> None:
    for st in [_to_style(doc.style)] + [_to_style(sp.style) for sp in doc.spans]:
        assert st.link is None, f"Forbidden Style.link detected: {st.link!r}"
        assert not st.meta, f"Forbidden Style.meta detected: {st.meta!r}"


def _rendered_text(widget: Static) -> Text:
    content = getattr(widget, "content", None)
    if isinstance(content, Text):
        return content
    vis = widget.render()
    assert isinstance(vis, Text), f"Expected Rich Text from {widget!r}, got {type(vis)!r}"
    return vis


async def _wait_until(
    pilot: Any,
    predicate: Callable[[], Any],
    *,
    max_steps: int = 80,
    step_delay: float = 0.05,
    msg: str = "predicate did not become true",
) -> None:
    try:
        if predicate():
            return
    except NoMatches:
        pass
    for _ in range(max_steps):
        await pilot.pause(step_delay)
        try:
            if predicate():
                return
        except NoMatches:
            pass
    raise AssertionError(msg)


def _workers_idle(app: App[Any]) -> bool:
    return not any(w.is_running for w in app.workers)


class _HostApp(App[None]):
    """Minimal Textual host app for driving S19InspectorScreen."""


# ---------------------------------------------------------------------------
# R-VH-010 — Single-source S19 and Intel HEX snapshot validation metrics
# ---------------------------------------------------------------------------


def test_r_vh_010_hex_uses_core_overlap_and_validated_memory(tmp_path: Path) -> None:
    """R-VH-010/1 (T-5): HEX snapshot derives validated memory and conflict overlaps from core."""
    eng = _engine_mod()
    hex_path = _write_lines(
        tmp_path / "t5_overlap.hex",
        [
            _ihex(4, 0x0000, (0x0800).to_bytes(2, "big")),
            _ihex(0, 0x0010, b"\xAA\x11"),
            _ihex(4, 0x0000, (0x9999).to_bytes(2, "big"), bad_checksum=True),
            _ihex(0, 0x0010, b"\xBB"),
            _ihex(0, 0x0020, b"\xCC", bad_checksum=True),
            _ihex(1, 0x0000),
        ],
    )
    res = eng.load_image_snapshot(hex_path)
    assert res.error is None
    snap = res.snapshot
    assert snap is not None
    assert snap.format_name == "HEX"
    assert dict(snap.mem_map) == {0x08000010: 0xBB, 0x08000011: 0x11}
    assert 0x08000020 not in snap.mem_map
    assert snap.conflict_overlap_addresses == frozenset({0x08000010})
    assert snap.identical_overlap_addresses == frozenset()
    assert snap.overlap_addresses == frozenset({0x08000010})
    assert snap.checksum_error_count == 2
    assert snap.error_count == 2
    assert len(snap.segments) == 1
    assert snap.segments[0].has_overlap is True
    assert snap.segments[0].has_conflict_overlap is True
    assert snap.segments[0].has_identical_overlap is False


def test_r_vh_010_s19_uses_core_overlap_and_validated_memory(tmp_path: Path) -> None:
    """R-VH-010/2: S19 snapshot uses valid-only memory, conflict overlaps, and out-of-order info."""
    eng = _engine_mod()
    s19_path = _write_lines(
        tmp_path / "s19_core.s19",
        [
            _srec("S0", 0x0000, b"CORE"),
            _srec("S1", 0x1000, b"\xAA\x11"),
            _srec("S1", 0x1000, b"\xFF", bad_checksum=True),
            _srec("S1", 0x2000, b"\xEE", bad_checksum=True),
            _srec("S1", 0x1000, b"\xBB"),
            _srec("S1", 0x0800, b"\x42"),
            _srec("S9", 0x0000),
        ],
    )
    res = eng.load_image_snapshot(s19_path)
    assert res.error is None
    snap = res.snapshot
    assert snap is not None
    assert snap.format_name == "S19"
    assert dict(snap.mem_map) == {0x0800: 0x42, 0x1000: 0xBB, 0x1001: 0x11}
    assert 0x2000 not in snap.mem_map
    assert snap.conflict_overlap_addresses == frozenset({0x1000})
    assert snap.identical_overlap_addresses == frozenset()
    assert snap.overlap_addresses == frozenset({0x1000})
    assert snap.checksum_error_count == 2
    assert snap.out_of_order_count == 1
    assert snap.info_count >= 1


def test_r_vh_010_conflict_vs_identical_separated_on_snapshot_and_segments(
    tmp_path: Path,
) -> None:
    """R-VH-010/3 (T-3, T-4, T-7): conflict and identical overlaps stay separated on snapshot and segments."""
    eng = _engine_mod()

    # T-3: _build_segments marks conflict-only segment.
    segs_t3 = eng._build_segments(
        [(0x1000, 0x1010)],
        16,
        [0x1004],
        sorted_conflicts=[0x1004],
        sorted_identical=[],
    )
    assert len(segs_t3) == 1
    assert segs_t3[0].has_overlap is True
    assert segs_t3[0].overlap_count == 1
    assert segs_t3[0].has_conflict_overlap is True
    assert segs_t3[0].has_identical_overlap is False

    # T-4: _build_segments computes has_overlap union when sorted_overlaps is empty.
    segs_t4 = eng._build_segments(
        [(0x1000, 0x1010)],
        16,
        [],
        sorted_conflicts=[],
        sorted_identical=[0x1004],
    )
    assert len(segs_t4) == 1
    assert segs_t4[0].has_overlap is True
    assert segs_t4[0].has_conflict_overlap is False
    assert segs_t4[0].has_identical_overlap is True

    # Legacy 3-argument positional call remains backward compatible.
    segs_legacy = eng._build_segments([(0x1000, 0x1010)], 16, [0x1004])
    assert segs_legacy[0].has_overlap is True
    assert segs_legacy[0].has_conflict_overlap is False
    assert segs_legacy[0].has_identical_overlap is False

    # End-to-end S19 with one conflict segment and one identical-only segment.
    s19_mixed = _write_lines(
        tmp_path / "mixed.s19",
        [
            _srec("S0", 0x0000, b"MIX"),
            _srec("S1", 0x1000, b"\xAA\x11"),
            _srec("S1", 0x1000, b"\xBB"),
            _srec("S1", 0x2000, b"\x55\x66"),
            _srec("S1", 0x2000, b"\x55"),
            _srec("S9", 0x0000),
        ],
    )
    snap_s19 = eng.load_image_snapshot(s19_mixed).snapshot
    assert snap_s19 is not None
    assert snap_s19.conflict_overlap_addresses == frozenset({0x1000})
    assert snap_s19.identical_overlap_addresses == frozenset({0x2000})
    assert snap_s19.overlap_addresses == frozenset({0x1000, 0x2000})
    by_start_s19 = {seg.start: seg for seg in snap_s19.segments}
    assert by_start_s19[0x1000].has_overlap is True
    assert by_start_s19[0x1000].has_conflict_overlap is True
    assert by_start_s19[0x1000].has_identical_overlap is False
    assert by_start_s19[0x2000].has_overlap is True
    assert by_start_s19[0x2000].has_conflict_overlap is False
    assert by_start_s19[0x2000].has_identical_overlap is True

    # T-7: pure identical-byte overwrite S19 populates identical set & warning_count=1.
    s19_ident = _write_lines(
        tmp_path / "ident.s19",
        [
            _srec("S0", 0x0000, b"ID"),
            _srec("S1", 0x1000, b"\xAA"),
            _srec("S1", 0x1000, b"\xAA"),
            _srec("S9", 0x0000),
        ],
    )
    snap_ident = eng.load_image_snapshot(s19_ident).snapshot
    assert snap_ident is not None
    assert snap_ident.conflict_overlap_addresses == frozenset()
    assert snap_ident.identical_overlap_addresses == frozenset({0x1000})
    assert snap_ident.warning_count == 1
    assert snap_ident.error_count == 0
    assert snap_ident.segments[0].has_overlap is True
    assert snap_ident.segments[0].has_conflict_overlap is False
    assert snap_ident.segments[0].has_identical_overlap is True

    # End-to-end Intel HEX with conflict segment and identical segment.
    hex_mixed = _write_lines(
        tmp_path / "mixed.hex",
        [
            _ihex(0, 0x1000, b"\xAA\x11"),
            _ihex(0, 0x1000, b"\xBB"),
            _ihex(0, 0x2000, b"\x55\x66"),
            _ihex(0, 0x2000, b"\x55"),
            _ihex(1, 0x0000),
        ],
    )
    snap_hex = eng.load_image_snapshot(hex_mixed).snapshot
    assert snap_hex is not None
    assert snap_hex.conflict_overlap_addresses == frozenset({0x1000})
    assert snap_hex.identical_overlap_addresses == frozenset({0x2000})
    by_start_hex = {seg.start: seg for seg in snap_hex.segments}
    assert by_start_hex[0x1000].has_conflict_overlap is True
    assert by_start_hex[0x1000].has_identical_overlap is False
    assert by_start_hex[0x2000].has_conflict_overlap is False
    assert by_start_hex[0x2000].has_identical_overlap is True


def test_r_vh_010_error_and_warning_samples_and_counts_populated(
    tmp_path: Path,
) -> None:
    """R-VH-010/4 (T-1, T-2, T-7): warning formatter sanitizes, avoids redundant prefix, and snapshot populates samples/counts."""
    eng = _engine_mod()
    fmt_warn = eng._format_warning_samples

    # T-1: message citing "(lines 1 (S1), 2 (S1))" must NOT get a redundant "L2: " prefix.
    t1_msg = (
        "Identical byte overwrite at 0x00001000: value 0xAA written 2 times "
        "(lines 1 (S1), 2 (S1))."
    )
    res_t1 = fmt_warn([{"line_number": 2, "message": t1_msg}])
    assert len(res_t1) == 1
    assert "0x00001000" in res_t1[0]
    assert not res_t1[0].startswith("L2:")

    # Message citing "at line 3" also avoids redundant "L3: " prefix.
    res_at_line = fmt_warn(
        [{"line_number": 3, "message": "Multiple S5 count records detected at line 3."}]
    )
    assert len(res_at_line) == 1
    assert not res_at_line[0].startswith("L3:")

    # Message with line_number and NO "line(s) <n>" token receives "L7: " prefix.
    res_prefixed = fmt_warn(
        [{"line_number": 7, "message": "Trailing padding bytes after terminator."}]
    )
    assert len(res_prefixed) == 1
    assert res_prefixed[0].startswith("L7: ")
    assert "Trailing padding" in res_prefixed[0]

    # T-2: ANSI CSI, OSC, and bidi controls are stripped clean.
    res_t2 = fmt_warn(
        [{"line_number": None, "message": "Warn \x1b[31mRED\x1b[0m\x1b]0;pwn\x07\u202e text"}]
    )
    assert len(res_t2) == 1
    _assert_sanitized(res_t2[0])
    assert "RED" in res_t2[0]
    assert "pwn" not in res_t2[0]

    # Capped at 5 samples.
    many = [{"line_number": i, "message": f"Sample warning number {i}"} for i in range(1, 9)]
    assert len(fmt_warn(many)) == 5

    # Snapshot error_samples surfaces conflict overlap message even when error_count == 0.
    s19_conflict = _write_lines(
        tmp_path / "conflict_only.s19",
        [
            _srec("S1", 0x1000, b"\xAA"),
            _srec("S1", 0x1000, b"\xBB"),
            _srec("S9", 0x0000),
        ],
    )
    snap_conf = eng.load_image_snapshot(s19_conflict).snapshot
    assert snap_conf is not None
    assert snap_conf.error_count == 0
    assert snap_conf.conflict_overlap_addresses == frozenset({0x1000})
    assert len(snap_conf.error_samples) == 1
    assert "0x00001000" in snap_conf.error_samples[0]
    _assert_sanitized(snap_conf.error_samples[0])

    # Snapshot warning_count and warning_samples combine base warnings + identical overlaps.
    s19_warns = _write_lines(
        tmp_path / "dup_s5_and_ident.s19",
        [
            _srec("S1", 0x1000, b"\xAA"),
            _srec("S1", 0x1000, b"\xAA"),
            _srec("S5", 2),
            _srec("S5", 2),
            _srec("S9", 0x0000),
        ],
    )
    snap_warn = eng.load_image_snapshot(s19_warns).snapshot
    assert snap_warn is not None
    assert snap_warn.error_count == 0
    assert snap_warn.warning_count == 2
    assert len(snap_warn.warning_samples) == 2
    for sample in snap_warn.warning_samples:
        _assert_sanitized(sample)
    assert any("0x00001000" in s for s in snap_warn.warning_samples)


def test_r_vh_010_binary_non_utf8_zero_record_returns_structured_error(
    tmp_path: Path,
) -> None:
    """R-VH-010/5 (T-6): binary non-UTF-8 files with zero parsed records fail with structured error."""
    eng = _engine_mod()
    raw_bin = b"\x80\xff\xfe\x00\xab\xcd\xef\x90"

    bin_s19 = tmp_path / "binary_garbage.s19"
    bin_s19.write_bytes(raw_bin)
    res_s19 = eng.load_image_snapshot(bin_s19)
    assert res_s19.snapshot is None
    assert res_s19.error is not None
    assert "Invalid UTF-8" in res_s19.error
    _assert_sanitized(res_s19.error)

    bin_hex = tmp_path / "binary_garbage.hex"
    bin_hex.write_bytes(raw_bin)
    res_hex = eng.load_image_snapshot(bin_hex)
    assert res_hex.snapshot is None
    assert res_hex.error is not None
    assert "Invalid UTF-8" in res_hex.error
    _assert_sanitized(res_hex.error)

    # Non-UTF-8 line followed by valid S1+S9 records has >0 parsed records -> loads snapshot with error.
    partial_s19 = tmp_path / "partial_utf8.s19"
    partial_s19.write_bytes(
        b"\x80\xffBAD\n"
        + _srec("S1", 0x1000, b"\x12\x34").encode("ascii")
        + b"\n"
        + _srec("S9", 0x0000).encode("ascii")
        + b"\n"
    )
    res_partial = eng.load_image_snapshot(partial_s19)
    assert res_partial.error is None
    assert res_partial.snapshot is not None
    assert res_partial.snapshot.record_count >= 1

    # F-7: valid UTF-8 ASCII .s19 literally containing "Invalid UTF-8" is NOT binary non-UTF-8;
    # it must load as a zero-record snapshot with parse/integrity errors just like .hex.
    ascii_tricky = _write_lines(tmp_path / "ascii_utf8_words.s19", ["Invalid UTF-8"])
    res_ascii = eng.load_image_snapshot(ascii_tricky)
    assert res_ascii.error is None
    assert res_ascii.snapshot is not None
    assert res_ascii.snapshot.record_count == 0
    assert res_ascii.snapshot.error_count >= 1
    assert res_partial.snapshot.error_count >= 1


def test_r_vh_010_zero_duplicate_replay_and_bounded_overlap_extraction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-010/6: duplicated HEX replay is deleted and large overlap files stay O(cap) without eager materialization."""
    eng = _engine_mod()
    core = _core_mod()
    hexfile = _hexfile_mod()

    assert not hasattr(eng, "_replay_hex_records"), (
        "_replay_hex_records must be deleted from engine.py"
    )
    assert not hasattr(eng, "HexRecord"), (
        "unused HexRecord import must be removed from engine.py"
    )

    def _forbid_eager(self: Any) -> Any:
        raise AssertionError(
            "O(N) get_overlap_details/get_warnings must not be called during load_image_snapshot"
        )

    monkeypatch.setattr(core.S19File, "get_overlap_details", _forbid_eager)
    monkeypatch.setattr(core.S19File, "get_warnings", _forbid_eager)
    monkeypatch.setattr(hexfile.IntelHexFile, "get_overlap_details", _forbid_eager)
    monkeypatch.setattr(hexfile.IntelHexFile, "get_warnings", _forbid_eager)

    # 20 conflicting bytes (0x1000..0x1013) + 20 identical bytes (0x2000..0x2013).
    s19_lines = [
        _srec("S1", 0x1000, bytes([0x11] * 20)),
        _srec("S1", 0x1000, bytes([0x22] * 20)),
        _srec("S1", 0x2000, bytes([0x33] * 20)),
        _srec("S1", 0x2000, bytes([0x33] * 20)),
        _srec("S9", 0x0000),
    ]
    s19_path = _write_lines(tmp_path / "many_overlaps.s19", s19_lines)
    res_s19 = eng.load_image_snapshot(s19_path)
    assert res_s19.error is None
    snap_s19 = res_s19.snapshot
    assert snap_s19 is not None
    assert len(snap_s19.conflict_overlap_addresses) == 20
    assert len(snap_s19.identical_overlap_addresses) == 20
    assert snap_s19.warning_count == 20
    assert len(snap_s19.error_samples) == 5
    assert len(snap_s19.warning_samples) == 5

    hex_lines = [
        _ihex(0, 0x1000, bytes([0x11] * 20)),
        _ihex(0, 0x1000, bytes([0x22] * 20)),
        _ihex(0, 0x2000, bytes([0x33] * 20)),
        _ihex(0, 0x2000, bytes([0x33] * 20)),
        _ihex(1, 0x0000),
    ]
    hex_path = _write_lines(tmp_path / "many_overlaps.hex", hex_lines)
    res_hex = eng.load_image_snapshot(hex_path)
    assert res_hex.error is None
    snap_hex = res_hex.snapshot
    assert snap_hex is not None
    assert len(snap_hex.conflict_overlap_addresses) == 20
    assert len(snap_hex.identical_overlap_addresses) == 20
    assert snap_hex.warning_count == 20
    assert len(snap_hex.error_samples) == 5
    assert len(snap_hex.warning_samples) == 5


def test_r_vh_010_a2l_tag_overlap_conflict_ignores_identical_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-010/7 (T-8, T-9): A2L tag overlap_conflict is False for identical-only overwrite and True for conflicting overwrite."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    eng = _engine_mod()
    a2l_path = tmp_path / "ecu.a2l"
    a2l_path.write_text(_build_overlap_a2l_text(), encoding="utf-8")

    # T-8: identical overwrite at 0x8004 (same byte 0x04) -> overlap_conflict False.
    s19_ident = _write_a2l_backing_s19(tmp_path / "ident_a2l.s19", overwrite_byte=0x04)
    snap_ident = eng.load_image_snapshot(s19_ident).snapshot
    assert snap_ident is not None

    res_ident = eng.load_a2l_index(a2l_path, snap_ident)
    assert res_ident.error is None and res_ident.index is not None
    tags_ident = {t.name: t for t in res_ident.index.tags}
    assert tags_ident["Cal_OverlapWord"].overlap_conflict is False
    assert tags_ident["Eng_SpeedMax"].overlap_conflict is False
    assert 0x8004 in snap_ident.identical_overlap_addresses
    assert 0x8004 not in snap_ident.conflict_overlap_addresses

    # T-9: conflicting overwrite at 0x8004 (byte 0x05 != 0x04) -> overlap_conflict True.
    s19_conf = _write_a2l_backing_s19(tmp_path / "conflict_a2l.s19", overwrite_byte=0x05)
    snap_conf = eng.load_image_snapshot(s19_conf).snapshot
    assert snap_conf is not None
    assert 0x8004 in snap_conf.conflict_overlap_addresses

    res_conf = eng.load_a2l_index(a2l_path, snap_conf)
    assert res_conf.error is None and res_conf.index is not None
    tags_conf = {t.name: t for t in res_conf.index.tags}
    assert tags_conf["Cal_OverlapWord"].overlap_conflict is True
    assert tags_conf["Eng_SpeedMax"].overlap_conflict is False

    # Legacy synthetic snapshot fallback: overlap_addresses set while both split sets empty.
    legacy_mem = MappingProxyType(
        {0x8000 + i: b for i, b in enumerate(bytes([0x64, 0x20, 0x30, 0x04, 0x04, 0x55]))}
    )
    legacy_snap = _make_snapshot(
        tmp_path / "legacy.s19",
        byte_count=len(legacy_mem),
        min_addr=0x8000,
        max_addr=0x8005,
        ranges=((0x8000, 0x8006),),
        overlap_addresses=frozenset({0x8004}),
        mem_map=legacy_mem,
        contiguous_runs=(eng.ContiguousRun(start=0x8000, data=b"\x64\x20\x30\x04\x04\x55"),),
    )
    res_legacy = eng.load_a2l_index(a2l_path, legacy_snap)
    assert res_legacy.error is None and res_legacy.index is not None
    tags_legacy = {t.name: t for t in res_legacy.index.tags}
    assert tags_legacy["Cal_OverlapWord"].overlap_conflict is True


# ---------------------------------------------------------------------------
# R-FPLG-033 — Truthful compact Dossier CRC badge and 4-tier severity cues
# ---------------------------------------------------------------------------


def test_r_fplg_033_clean_and_identical_only_show_crc_ok_ready(tmp_path: Path) -> None:
    """R-FPLG-033/1 (T-10, T-13): clean S19, clean HEX, and identical-only snapshot display CRC OK in ready."""
    eng = _engine_mod()
    dos = _dossier_mod()

    clean_s19 = _write_lines(
        tmp_path / "clean.s19",
        [_srec("S0", 0, b"OK"), _srec("S1", 0x1000, b"HELLO_ECU_01"), _srec("S9", 0)],
    )
    snap_s19 = eng.load_image_snapshot(clean_s19).snapshot
    assert snap_s19 is not None
    assert dos.compute_snapshot_status_badge(snap_s19) == ("CRC OK", "ready", 0, 0, 0)

    doc_s19 = dos.render_compact_dossier(snap_s19, width=60, pal=DARK_CUSTOM_PALETTE)
    assert "S19" in doc_s19.plain
    assert "CRC OK" in doc_s19.plain
    assert "IMG ERR" not in doc_s19.plain
    assert f"{snap_s19.record_count}" in doc_s19.plain
    assert f"{snap_s19.byte_count}" in doc_s19.plain
    assert "0x1000..0x100B" in doc_s19.plain
    assert DARK_CUSTOM_PALETTE["ready"] in _colors_for_substring(doc_s19, "CRC OK")

    clean_hex = _write_lines(
        tmp_path / "clean.hex",
        [_ihex(0, 0x1000, b"HEX_OK_12345"), _ihex(1, 0)],
    )
    snap_hex = eng.load_image_snapshot(clean_hex).snapshot
    assert snap_hex is not None
    assert dos.compute_snapshot_status_badge(snap_hex) == ("CRC OK", "ready", 0, 0, 0)
    doc_hex = dos.render_compact_dossier(snap_hex, width=60, pal=DARK_CUSTOM_PALETTE)
    assert "HEX" in doc_hex.plain
    assert "CRC OK" in doc_hex.plain
    assert f"{snap_hex.record_count}" in doc_hex.plain
    assert f"{snap_hex.byte_count}" in doc_hex.plain
    assert "0x1000..0x100B" in doc_hex.plain
    assert DARK_CUSTOM_PALETTE["ready"] in _colors_for_substring(doc_hex, "CRC OK")

    # T-13: identical-only overlap with 0 load errors stays CRC OK in ready.
    ident_s19 = _write_lines(
        tmp_path / "ident_only.s19",
        [_srec("S1", 0x1000, b"\xAA"), _srec("S1", 0x1000, b"\xAA"), _srec("S9", 0)],
    )
    snap_ident = eng.load_image_snapshot(ident_s19).snapshot
    assert snap_ident is not None
    assert dos.compute_snapshot_status_badge(snap_ident) == ("CRC OK", "ready", 0, 0, 0)
    doc_ident = dos.render_compact_dossier(snap_ident, width=60, pal=DARK_CUSTOM_PALETTE)
    assert "CRC OK" in doc_ident.plain
    assert DARK_CUSTOM_PALETTE["ready"] in _colors_for_substring(doc_ident, "CRC OK")


def test_r_fplg_033_crc_error_shows_crc_err_alert(tmp_path: Path) -> None:
    """R-FPLG-033/2: checksum errors display CRC <n> ERR in alert and never CRC OK."""
    eng = _engine_mod()
    dos = _dossier_mod()

    bad_crc_s19 = _write_lines(
        tmp_path / "bad_crc.s19",
        [
            _srec("S0", 0, b"CRC"),
            _srec("S1", 0x1000, b"\x11\x22", bad_checksum=True),
            _srec("S1", 0x1010, b"\x33\x44", bad_checksum=True),
            _srec("S1", 0x1020, b"\x55\x66"),
            _srec("S9", 0),
        ],
    )
    snap = eng.load_image_snapshot(bad_crc_s19).snapshot
    assert snap is not None
    badge = dos.compute_snapshot_status_badge(snap)
    assert badge[:2] == ("CRC 2 ERR", "alert")

    doc = dos.render_compact_dossier(snap, width=64, pal=DARK_CUSTOM_PALETTE)
    assert "CRC 2 ERR" in doc.plain
    assert "CRC OK" not in doc.plain
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(doc, "CRC 2 ERR")
    err_lines = [ln for ln in doc.plain.splitlines() if ln.startswith("! ")]
    assert 1 <= len(err_lines) <= dos.MAX_DOSSIER_ERROR_SAMPLES


def test_r_fplg_033_zero_record_shows_crc_na(tmp_path: Path) -> None:
    """R-FPLG-033/3: zero-record snapshots show CRC N/A in alert on errors or dim when clean, never CRC OK."""
    eng = _engine_mod()
    dos = _dossier_mod()

    zero_err_s19 = _write_lines(tmp_path / "garbage.s19", ["NOT_AN_SREC", "BAD_LINE"])
    snap_err = eng.load_image_snapshot(zero_err_s19).snapshot
    assert snap_err is not None
    assert snap_err.record_count == 0
    badge_err = dos.compute_snapshot_status_badge(snap_err)
    assert badge_err[:2] == ("CRC N/A", "alert")

    doc_err = dos.render_compact_dossier(snap_err, width=60, pal=DARK_CUSTOM_PALETTE)
    assert "CRC N/A" in doc_err.plain
    assert "CRC OK" not in doc_err.plain
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(doc_err, "CRC N/A")

    snap_empty_clean = _make_snapshot(
        tmp_path / "empty_clean.s19",
        record_count=0,
        valid_record_count=0,
        byte_count=0,
        min_addr=None,
        max_addr=None,
        ranges=(),
        segments=(),
        mem_map=MappingProxyType({}),
        contiguous_runs=(),
        head_sample=(),
    )
    assert dos.compute_snapshot_status_badge(snap_empty_clean) == ("CRC N/A", "dim", 0, 0, 0)
    doc_clean = dos.render_compact_dossier(snap_empty_clean, width=60, pal=DARK_CUSTOM_PALETTE)
    assert "CRC N/A" in doc_clean.plain
    assert "CRC OK" not in doc_clean.plain
    assert DARK_CUSTOM_PALETTE["dim"] in _colors_for_substring(doc_clean, "CRC N/A")


def test_r_fplg_033_non_crc_parse_integrity_or_conflict_shows_img_err(
    tmp_path: Path,
) -> None:
    """R-FPLG-033/4 (T-11, T-12, T-16): parse errors, integrity errors, or conflict overlaps show IMG ERR in alert, never CRC OK."""
    eng = _engine_mod()
    dos = _dossier_mod()

    # T-11 & T-16: valid records + 1 non-CRC parse error -> IMG ERR in alert.
    parse_err_s19 = _write_lines(
        tmp_path / "parse_err.s19",
        [_srec("S0", 0, b"P"), _srec("S1", 0x1000, b"\xAA\xBB"), "CORRUPT_LINE", _srec("S9", 0)],
    )
    snap_parse = eng.load_image_snapshot(parse_err_s19).snapshot
    assert snap_parse is not None
    doc_parse = dos.render_compact_dossier(snap_parse, width=64, pal=DARK_CUSTOM_PALETTE)
    assert "IMG ERR" in doc_parse.plain
    assert "CRC OK" not in doc_parse.plain
    assert "1 parse err" in doc_parse.plain
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(doc_parse, "IMG ERR")
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(doc_parse, "1 parse err")
    assert dos.compute_snapshot_status_badge(snap_parse) == ("IMG ERR", "alert", 1, 0, 0)

    # Integrity error only (missing S9 terminator) -> IMG ERR in alert.
    no_term_s19 = _write_lines(
        tmp_path / "no_term.s19",
        [_srec("S0", 0, b"NT"), _srec("S1", 0x1000, b"\xAA\xBB")],
    )
    snap_int = eng.load_image_snapshot(no_term_s19).snapshot
    assert snap_int is not None
    assert dos.compute_snapshot_status_badge(snap_int) == ("IMG ERR", "alert", 0, 1, 0)
    doc_int = dos.render_compact_dossier(snap_int, width=64, pal=DARK_CUSTOM_PALETTE)
    assert "IMG ERR" in doc_int.plain
    assert "CRC OK" not in doc_int.plain
    assert "1 integrity" in doc_int.plain
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(doc_int, "IMG ERR")
    assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(doc_int, "1 integrity")

    # Synthetic integrity_notice_count=1 with error_count=0 still yields IMG ERR.
    snap_int_synth = _make_snapshot(
        tmp_path / "synth_int.s19",
        error_count=0,
        integrity_notice_count=1,
    )
    assert dos.compute_snapshot_status_badge(snap_int_synth) == ("IMG ERR", "alert", 0, 1, 0)

    # T-12: conflicting overlap with 0 load errors -> IMG ERR in alert + 1 ovl conflict in alert.
    conflict_s19 = _write_lines(
        tmp_path / "conflict.s19",
        [_srec("S1", 0x1000, b"\xAA"), _srec("S1", 0x1000, b"\xBB"), _srec("S9", 0)],
    )
    snap_conf = eng.load_image_snapshot(conflict_s19).snapshot
    assert snap_conf is not None
    assert dos.compute_snapshot_status_badge(snap_conf) == ("IMG ERR", "alert", 0, 0, 1)
    doc_conf = dos.render_compact_dossier(snap_conf, width=64, pal=DARK_CUSTOM_PALETTE)
    assert "IMG ERR" in doc_conf.plain
    assert "CRC OK" not in doc_conf.plain
    assert "1 ovl conflict" in doc_conf.plain
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(doc_conf, "IMG ERR")
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(doc_conf, "1 ovl conflict")


def test_r_fplg_033_conflict_alert_vs_identical_warn_and_segment_cues(
    tmp_path: Path,
) -> None:
    """R-FPLG-033/5 (T-14, T-15): conflict !OVL is alert while identical-only !OVL is warn at widths 28 and 60."""
    eng = _engine_mod()
    dos = _dossier_mod()
    styles = dos._build_styles(dos.resolve_palette(DARK_CUSTOM_PALETTE))

    seg_ident = eng.SegmentInfo(
        start=0x2000,
        end=0x2010,
        byte_count=16,
        has_overlap=True,
        overlap_count=1,
        occupancy_ratio=1.0,
        has_conflict_overlap=False,
        has_identical_overlap=True,
    )
    seg_conf = eng.SegmentInfo(
        start=0x1000,
        end=0x1010,
        byte_count=16,
        has_overlap=True,
        overlap_count=1,
        occupancy_ratio=1.0,
        has_conflict_overlap=True,
        has_identical_overlap=False,
    )
    seg_legacy = eng.SegmentInfo(
        start=0x3000,
        end=0x3010,
        byte_count=16,
        has_overlap=True,
        overlap_count=1,
        occupancy_ratio=1.0,
    )

    # T-14: _append_segment_narrow at width 28 colors identical-only !OVL in warn, conflict in alert.
    narrow_ident_lines: list[Text] = []
    dos._append_segment_narrow(
        narrow_ident_lines, seg_ident, "0x00002000..0x0000200F", "16 B", 28, styles
    )
    assert len(narrow_ident_lines) == 2
    assert "!OVL" in narrow_ident_lines[1].plain
    ident_narrow_colors = _colors_for_substring(narrow_ident_lines[1], "!OVL")
    assert DARK_CUSTOM_PALETTE["warn"] in ident_narrow_colors
    assert DARK_CUSTOM_PALETTE["alert"] not in ident_narrow_colors

    narrow_conf_lines: list[Text] = []
    dos._append_segment_narrow(
        narrow_conf_lines, seg_conf, "0x00001000..0x0000100F", "16 B", 28, styles
    )
    assert "!OVL" in narrow_conf_lines[1].plain
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(
        narrow_conf_lines[1], "!OVL"
    )

    # T-15: _append_segment_rows at width 60 separates conflict (alert), identical (warn), and legacy (alert).
    wide_lines: list[Text] = []
    dos._append_segment_rows(wide_lines, [seg_conf, seg_ident, seg_legacy], 6, 60, styles)
    wide_doc = Text("\n").join(wide_lines)
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_on_line_for_substring(
        wide_doc, "1000", "!OVL"
    )
    ident_wide_colors = _colors_on_line_for_substring(wide_doc, "2000", "!OVL")
    assert DARK_CUSTOM_PALETTE["warn"] in ident_wide_colors
    assert DARK_CUSTOM_PALETTE["alert"] not in ident_wide_colors
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_on_line_for_substring(
        wide_doc, "3000", "!OVL"
    )

    # End-to-end render_compact_dossier at both width 60 and width 28 on mixed S19.
    mixed_s19 = _write_lines(
        tmp_path / "dossier_mixed.s19",
        [
            _srec("S1", 0x1000, b"\xAA\x11"),
            _srec("S1", 0x1000, b"\xBB"),
            _srec("S1", 0x2000, b"\x55\x66"),
            _srec("S1", 0x2000, b"\x55"),
            _srec("S9", 0),
        ],
    )
    snap = eng.load_image_snapshot(mixed_s19).snapshot
    assert snap is not None

    doc_wide = dos.render_compact_dossier(snap, width=60, pal=DARK_CUSTOM_PALETTE)
    assert "1 ovl conflict" in doc_wide.plain
    assert "1 dup ovl" in doc_wide.plain
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(
        doc_wide, "1 ovl conflict"
    )
    assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(doc_wide, "1 dup ovl")
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_on_line_for_substring(
        doc_wide, "1000", "!OVL"
    )
    seg2_colors = _colors_on_line_for_substring(doc_wide, "2000", "!OVL")
    assert DARK_CUSTOM_PALETTE["warn"] in seg2_colors
    assert DARK_CUSTOM_PALETTE["alert"] not in seg2_colors

    doc_narrow = dos.render_compact_dossier(snap, width=28, pal=DARK_CUSTOM_PALETTE)
    ovl_color_sets: list[set[str]] = []
    for m in re.finditer(r"!OVL", doc_narrow.plain):
        ovl_color_sets.append(_colors_covering_span(doc_narrow, m.start(), m.end()))
    assert len(ovl_color_sets) == 2
    assert DARK_CUSTOM_PALETTE["alert"] in ovl_color_sets[0]
    assert DARK_CUSTOM_PALETTE["warn"] in ovl_color_sets[1]
    assert DARK_CUSTOM_PALETTE["alert"] not in ovl_color_sets[1]


def test_r_fplg_033_out_of_order_rendered_dim_never_warn(tmp_path: Path) -> None:
    """R-FPLG-033/6 (T-17): out-of-order badge renders in dim INFO style, never warn or alert."""
    eng = _engine_mod()
    dos = _dossier_mod()

    ooo_s19 = _write_lines(
        tmp_path / "ooo.s19",
        [
            _srec("S0", 0, b"OOO"),
            _srec("S1", 0x4000, b"\x04"),
            _srec("S1", 0x3000, b"\x03"),
            _srec("S1", 0x2000, b"\x02"),
            _srec("S1", 0x1000, b"\x01"),
            _srec("S9", 0),
        ],
    )
    snap = eng.load_image_snapshot(ooo_s19).snapshot
    assert snap is not None
    assert snap.out_of_order_count == 3

    doc = dos.render_compact_dossier(snap, width=64, pal=DARK_CUSTOM_PALETTE)
    assert "CRC OK" in doc.plain
    assert DARK_CUSTOM_PALETTE["ready"] in _colors_for_substring(doc, "CRC OK")
    assert "3 out-of-order" in doc.plain
    ooo_colors = _colors_for_substring(doc, "3 out-of-order")
    assert DARK_CUSTOM_PALETTE["dim"] in ooo_colors
    assert DARK_CUSTOM_PALETTE["warn"] not in ooo_colors
    assert DARK_CUSTOM_PALETTE["alert"] not in ooo_colors


def test_r_fplg_033_warning_sample_shown_when_zero_errors_and_filtered(
    tmp_path: Path,
) -> None:
    """R-FPLG-033/7 (T-18): zero-error warning sample renders in warn, empty sanitized entries dropped, gated on zero errors."""
    eng = _engine_mod()
    dos = _dossier_mod()

    # T-18: identical overwrite with 0 errors renders dup ovl and leading ~ warning sample in warn.
    ident_s19 = _write_lines(
        tmp_path / "ident_sample.s19",
        [_srec("S1", 0x1000, b"\xAA"), _srec("S1", 0x1000, b"\xAA"), _srec("S9", 0)],
    )
    snap_ident = eng.load_image_snapshot(ident_s19).snapshot
    assert snap_ident is not None
    doc_ident = dos.render_compact_dossier(snap_ident, width=80, pal=DARK_CUSTOM_PALETTE)
    assert "1 dup ovl" in doc_ident.plain
    assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(doc_ident, "1 dup ovl")
    warn_lines = [ln for ln in doc_ident.plain.splitlines() if ln.startswith("~ ")]
    assert len(warn_lines) == 1
    assert "0x00001000" in warn_lines[0]
    assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(doc_ident, warn_lines[0])

    # Non-overlap warning (duplicate S5) renders "1 warn" and leading ~ sample in warn.
    dup_s5_s19 = _write_lines(
        tmp_path / "dup_s5.s19",
        [_srec("S1", 0x1000, b"\xAA"), _srec("S5", 1), _srec("S5", 1), _srec("S9", 0)],
    )
    snap_s5 = eng.load_image_snapshot(dup_s5_s19).snapshot
    assert snap_s5 is not None
    doc_s5 = dos.render_compact_dossier(snap_s5, width=80, pal=DARK_CUSTOM_PALETTE)
    assert "1 warn" in doc_s5.plain
    assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(doc_s5, "1 warn")
    s5_warn_lines = [ln for ln in doc_s5.plain.splitlines() if ln.startswith("~ ")]
    assert len(s5_warn_lines) == 1
    assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(doc_s5, s5_warn_lines[0])

    # Empty-after-sanitization error and warning entries are skipped cleanly.
    snap_filtered_err = _make_snapshot(
        tmp_path / "filtered_err.s19",
        error_count=1,
        error_samples=("\x1b[31m\x00", "REAL_ERROR_SAMPLE"),
        warning_count=1,
        warning_samples=("SHOULD_NOT_APPEAR",),
    )
    doc_ferr = dos.render_compact_dossier(
        snap_filtered_err, width=72, pal=DARK_CUSTOM_PALETTE
    )
    assert "! REAL_ERROR_SAMPLE" in doc_ferr.plain
    assert "~ SHOULD_NOT_APPEAR" not in doc_ferr.plain

    snap_filtered_warn = _make_snapshot(
        tmp_path / "filtered_warn.s19",
        warning_count=1,
        warning_samples=("\x1b[31m\x00", "REAL_WARN_SAMPLE"),
    )
    doc_fwarn = dos.render_compact_dossier(
        snap_filtered_warn, width=72, pal=DARK_CUSTOM_PALETTE
    )
    assert "~ REAL_WARN_SAMPLE" in doc_fwarn.plain
    assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(
        doc_fwarn, "~ REAL_WARN_SAMPLE"
    )

    # Conflict-bearing snapshot with empty error_samples must NOT show ~ warning sample.
    snap_conf_gate = _make_snapshot(
        tmp_path / "conf_gate.s19",
        overlap_addresses=frozenset({0x1000}),
        conflict_overlap_addresses=frozenset({0x1000}),
        error_samples=(),
        warning_count=1,
        warning_samples=("SUPPRESSED_WARN",),
    )
    doc_gate = dos.render_compact_dossier(snap_conf_gate, width=72, pal=DARK_CUSTOM_PALETTE)
    assert "~ SUPPRESSED_WARN" not in doc_gate.plain


# ---------------------------------------------------------------------------
# R-VH-011 — Truthful header badges in the interactive inspector screen
# ---------------------------------------------------------------------------


def test_r_vh_011_clean_header_crc_ok_ready(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-011/1: clean S19 inspector header renders CRC OK in ready with dossier badge parity."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    scr_mod = _screen_mod()
    dos = _dossier_mod()
    clean_s19 = _write_lines(
        tmp_path / "clean_hdr.s19",
        [_srec("S0", 0, b"HDR"), _srec("S1", 0x1000, b"CLEAN_FIRMWARE"), _srec("S9", 0)],
    )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(160, 44)) as pilot:
            screen = scr_mod.S19InspectorScreen(clean_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="clean S19 did not finish loading",
            )
            assert screen.snapshot is not None
            assert scr_mod._compute_crc_badge(screen.snapshot) == dos.compute_snapshot_status_badge(
                screen.snapshot
            )[:4]
            assert scr_mod._compute_crc_badge(screen.snapshot) == ("CRC OK", "ready", 0, 0)

            header = _rendered_text(screen.query_one("#s19-header", Static))
            _assert_no_link_or_meta(header)
            _assert_sanitized(header.plain)
            assert "CRC OK" in header.plain
            assert "IMG ERR" not in header.plain
            assert "ovl conflict" not in header.plain
            assert "dup ovl" not in header.plain
            assert "out-of-order" not in header.plain
            assert DARK_CUSTOM_PALETTE["ready"] in _colors_for_substring(header, "CRC OK")

    asyncio.run(_drive())


def test_r_vh_011_parse_or_integrity_error_header_img_err(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-011/2 (T-19, T-20): parse and integrity errors display IMG ERR in alert and never CRC OK."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    scr_mod = _screen_mod()
    eng = _engine_mod()

    parse_s19 = _write_lines(
        tmp_path / "hdr_parse.s19",
        [_srec("S0", 0, b"P"), _srec("S1", 0x1000, b"\xAA\xBB"), "BAD_LINE", _srec("S9", 0)],
    )
    no_term_s19 = _write_lines(
        tmp_path / "hdr_noterm.s19",
        [_srec("S0", 0, b"NT"), _srec("S1", 0x1000, b"\xAA\xBB")],
    )

    # T-19: direct _compute_crc_badge unit checks.
    snap_parse = eng.load_image_snapshot(parse_s19).snapshot
    assert snap_parse is not None
    assert scr_mod._compute_crc_badge(snap_parse) == ("IMG ERR", "alert", 1, 0)

    snap_noterm = eng.load_image_snapshot(no_term_s19).snapshot
    assert snap_noterm is not None
    assert scr_mod._compute_crc_badge(snap_noterm) == ("IMG ERR", "alert", 0, 1)

    # T-20: live mounted inspector header checks.
    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(160, 44)) as pilot:
            s_parse = scr_mod.S19InspectorScreen(parse_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(s_parse)
            await _wait_until(
                pilot,
                lambda: s_parse.snapshot is not None and _workers_idle(app),
                msg="parse-error S19 did not finish loading",
            )
            h_parse = _rendered_text(s_parse.query_one("#s19-header", Static))
            assert "IMG ERR" in h_parse.plain
            assert "CRC OK" not in h_parse.plain
            assert "1 parse err" in h_parse.plain
            assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(h_parse, "IMG ERR")
            assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(
                h_parse, "1 parse err"
            )
            await pilot.press("escape")
            await _wait_until(pilot, lambda: len(app.screen_stack) == 1)

            s_int = scr_mod.S19InspectorScreen(no_term_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(s_int)
            await _wait_until(
                pilot,
                lambda: s_int.snapshot is not None and _workers_idle(app),
                msg="no-terminator S19 did not finish loading",
            )
            h_int = _rendered_text(s_int.query_one("#s19-header", Static))
            assert "IMG ERR" in h_int.plain
            assert "CRC OK" not in h_int.plain
            assert "1 integrity" in h_int.plain
            assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(h_int, "IMG ERR")
            assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(
                h_int, "1 integrity"
            )

    asyncio.run(_drive())


def test_r_vh_011_conflict_overlap_header_alert_badge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-011/3 (T-21): conflicting overlap shows IMG ERR and ovl conflict in alert, never CRC OK."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    scr_mod = _screen_mod()
    conflict_s19 = _write_lines(
        tmp_path / "hdr_conflict.s19",
        [_srec("S1", 0x1000, b"\xAA"), _srec("S1", 0x1000, b"\xBB"), _srec("S9", 0)],
    )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(160, 44)) as pilot:
            screen = scr_mod.S19InspectorScreen(conflict_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="conflict S19 did not finish loading",
            )
            assert screen.snapshot is not None
            assert scr_mod._compute_crc_badge(screen.snapshot) == ("IMG ERR", "alert", 0, 0)

            header = _rendered_text(screen.query_one("#s19-header", Static))
            assert "IMG ERR" in header.plain
            assert "CRC OK" not in header.plain
            assert "1 ovl conflict" in header.plain
            assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(header, "IMG ERR")
            assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(
                header, "1 ovl conflict"
            )

    asyncio.run(_drive())


def test_r_vh_011_identical_overlap_and_warning_header_warn_badge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-011/4: identical overlap and loader warnings show dup ovl and warn in warn alongside CRC OK ready."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    scr_mod = _screen_mod()
    warn_s19 = _write_lines(
        tmp_path / "hdr_warn.s19",
        [
            _srec("S1", 0x1000, b"\xAA"),
            _srec("S1", 0x1000, b"\xAA"),
            _srec("S5", 2),
            _srec("S5", 2),
            _srec("S9", 0),
        ],
    )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(160, 44)) as pilot:
            screen = scr_mod.S19InspectorScreen(warn_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="warning S19 did not finish loading",
            )
            header = _rendered_text(screen.query_one("#s19-header", Static))
            assert "CRC OK" in header.plain
            assert "IMG ERR" not in header.plain
            assert "ovl conflict" not in header.plain
            assert "1 dup ovl" in header.plain
            assert "1 warn" in header.plain
            assert DARK_CUSTOM_PALETTE["ready"] in _colors_for_substring(header, "CRC OK")
            assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(
                header, "1 dup ovl"
            )
            assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(header, "1 warn")

    asyncio.run(_drive())


def test_r_vh_011_out_of_order_header_dim_info_badge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-011/5 (T-21): out-of-order badge renders in dim style both alone and alongside conflict overlap."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    scr_mod = _screen_mod()

    ooo_only = _write_lines(
        tmp_path / "hdr_ooo.s19",
        [
            _srec("S1", 0x3000, b"\x03"),
            _srec("S1", 0x2000, b"\x02"),
            _srec("S1", 0x1000, b"\x01"),
            _srec("S9", 0),
        ],
    )
    conf_and_ooo = _write_lines(
        tmp_path / "hdr_conf_ooo.s19",
        [
            _srec("S1", 0x2000, b"\xAA"),
            _srec("S1", 0x2000, b"\xBB"),
            _srec("S1", 0x1000, b"\x01"),
            _srec("S9", 0),
        ],
    )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(160, 44)) as pilot:
            s_ooo = scr_mod.S19InspectorScreen(ooo_only, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(s_ooo)
            await _wait_until(
                pilot,
                lambda: s_ooo.snapshot is not None and _workers_idle(app),
                msg="out-of-order S19 did not finish loading",
            )
            h_ooo = _rendered_text(s_ooo.query_one("#s19-header", Static))
            assert "CRC OK" in h_ooo.plain
            assert DARK_CUSTOM_PALETTE["ready"] in _colors_for_substring(h_ooo, "CRC OK")
            assert "2 out-of-order" in h_ooo.plain
            ooo_colors = _colors_for_substring(h_ooo, "2 out-of-order")
            assert DARK_CUSTOM_PALETTE["dim"] in ooo_colors
            assert DARK_CUSTOM_PALETTE["warn"] not in ooo_colors
            assert DARK_CUSTOM_PALETTE["alert"] not in ooo_colors
            await pilot.press("escape")
            await _wait_until(pilot, lambda: len(app.screen_stack) == 1)

            # T-21 combined conflict + out-of-order.
            s_both = scr_mod.S19InspectorScreen(conf_and_ooo, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(s_both)
            await _wait_until(
                pilot,
                lambda: s_both.snapshot is not None and _workers_idle(app),
                msg="conflict+out-of-order S19 did not finish loading",
            )
            h_both = _rendered_text(s_both.query_one("#s19-header", Static))
            assert "1 ovl conflict" in h_both.plain
            assert "1 out-of-order" in h_both.plain
            assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(
                h_both, "1 ovl conflict"
            )
            both_ooo_colors = _colors_for_substring(h_both, "1 out-of-order")
            assert DARK_CUSTOM_PALETTE["dim"] in both_ooo_colors
            assert DARK_CUSTOM_PALETTE["warn"] not in both_ooo_colors

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-VH-012 — Offending error and warning sample surfacing in inspector screen
# ---------------------------------------------------------------------------


def test_r_vh_012_error_sample_surfaced_in_alert_status_strip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-012/1 (T-24, T-25): clean returns None while single-error S19 surfaces leading ! sample in alert."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    scr_mod = _screen_mod()
    eng = _engine_mod()

    clean_s19 = _write_lines(
        tmp_path / "diag_clean.s19",
        [_srec("S1", 0x1000, b"OKAY"), _srec("S9", 0)],
    )
    clean_snap = eng.load_image_snapshot(clean_s19).snapshot
    assert clean_snap is not None
    unit_screen = scr_mod.S19InspectorScreen(clean_s19, pal=DARK_CUSTOM_PALETTE)
    # T-24: clean snapshot produces None.
    assert unit_screen._build_load_diagnostic_status(clean_snap) is None

    # T-25: single-error S19 surfaces leading error sample in alert inside #s19-status-strip.
    err_s19 = _write_lines(
        tmp_path / "diag_one_err.s19",
        [_srec("S1", 0x1000, b"DATA"), "BROKEN_SREC_TOKEN", _srec("S9", 0)],
    )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(160, 44)) as pilot:
            screen = scr_mod.S19InspectorScreen(err_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="error-bearing S19 did not finish loading",
            )
            assert screen.snapshot is not None
            assert len(screen.snapshot.error_samples) == 1
            expected_sample = screen.snapshot.error_samples[0]

            status = _rendered_text(screen.query_one("#s19-status-strip", Static))
            _assert_no_link_or_meta(status)
            _assert_sanitized(status.plain)
            assert status.plain.startswith("! ")
            assert expected_sample in status.plain
            assert "(+" not in status.plain
            assert "Ready" not in status.plain
            assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(status, "! ")
            await pilot.press("escape")
            await _wait_until(pilot, lambda: len(app.screen_stack) == 1)

            # When initial_query is supplied, query execution overrides load diagnostic strip.
            screen_q = scr_mod.S19InspectorScreen(
                err_s19, pal=DARK_CUSTOM_PALETTE, initial_query="0x1000"
            )
            app.push_screen(screen_q)
            await _wait_until(
                pilot,
                lambda: screen_q.snapshot is not None
                and screen_q.last_result is not None
                and _workers_idle(app),
                msg="initial query did not complete on error-bearing S19",
            )
            status_q = _rendered_text(screen_q.query_one("#s19-status-strip", Static))
            assert not status_q.plain.startswith("! ")

    asyncio.run(_drive())


def test_r_vh_012_multiple_error_samples_show_remaining_count(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-012/2 (T-22): multiple error samples display leading sample plus (+N more) in alert."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    scr_mod = _screen_mod()

    # T-22: unit check with 2 error_samples -> '! <sample1> (+1 more)' in alert.
    snap_two = _make_snapshot(
        tmp_path / "two_errs.s19",
        error_count=2,
        error_samples=("L2: First error", "L3: Second error"),
    )
    unit_screen = scr_mod.S19InspectorScreen(
        tmp_path / "two_errs.s19", pal=DARK_CUSTOM_PALETTE
    )
    diag = unit_screen._build_load_diagnostic_status(snap_two)
    assert isinstance(diag, Text)
    assert diag.no_wrap is True
    assert diag.plain == "! L2: First error (+1 more)"
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(diag, diag.plain)

    # Live screen with 3 unparsable lines -> (+2 more) in alert inside #s19-status-strip.
    three_err_s19 = _write_lines(
        tmp_path / "three_errs.s19",
        [
            _srec("S1", 0x1000, b"\xAA\xBB"),
            "BAD_REC_ONE",
            "BAD_REC_TWO",
            "BAD_REC_THREE",
            _srec("S9", 0),
        ],
    )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(160, 44)) as pilot:
            screen = scr_mod.S19InspectorScreen(three_err_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="3-error S19 did not finish loading",
            )
            assert screen.snapshot is not None
            assert len(screen.snapshot.error_samples) == 3
            first_sample = screen.snapshot.error_samples[0]

            status = _rendered_text(screen.query_one("#s19-status-strip", Static))
            assert status.plain == f"! {first_sample} (+2 more)"
            assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(status, "(+2 more)")

    asyncio.run(_drive())


def test_r_vh_012_warning_sample_surfaced_in_warn_when_zero_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-012/3: zero-error images surface leading ~ warning sample (and remaining count) in warn."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    scr_mod = _screen_mod()

    one_warn_s19 = _write_lines(
        tmp_path / "one_warn.s19",
        [_srec("S1", 0x1000, b"\xAA"), _srec("S1", 0x1000, b"\xAA"), _srec("S9", 0)],
    )
    two_warn_s19 = _write_lines(
        tmp_path / "two_warn.s19",
        [
            _srec("S1", 0x1000, b"\xAA\xBB"),
            _srec("S1", 0x1000, b"\xAA\xBB"),
            _srec("S9", 0),
        ],
    )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(160, 44)) as pilot:
            s1 = scr_mod.S19InspectorScreen(one_warn_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(s1)
            await _wait_until(
                pilot,
                lambda: s1.snapshot is not None and _workers_idle(app),
                msg="1-warning S19 did not finish loading",
            )
            assert s1.snapshot is not None
            assert s1.snapshot.error_count == 0
            assert len(s1.snapshot.warning_samples) == 1
            st1 = _rendered_text(s1.query_one("#s19-status-strip", Static))
            assert st1.plain == f"~ {s1.snapshot.warning_samples[0]}"
            assert "0x00001000" in st1.plain
            assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(st1, "~ ")
            await pilot.press("escape")
            await _wait_until(pilot, lambda: len(app.screen_stack) == 1)

            s2 = scr_mod.S19InspectorScreen(two_warn_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(s2)
            await _wait_until(
                pilot,
                lambda: s2.snapshot is not None and _workers_idle(app),
                msg="2-warning S19 did not finish loading",
            )
            assert s2.snapshot is not None
            assert len(s2.snapshot.warning_samples) == 2
            st2 = _rendered_text(s2.query_one("#s19-status-strip", Static))
            assert st2.plain == f"~ {s2.snapshot.warning_samples[0]} (+1 more)"
            assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(st2, "(+1 more)")

    asyncio.run(_drive())


def test_r_vh_012_single_sibling_a2l_autoload_preserves_diagnostic(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-012/4 (T-32): single-sibling .a2l auto-load preserves image error/warning sample in #s19-status-strip."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    scr_mod = _screen_mod()

    # Subfolder 1: error-bearing S19 (conflicting overwrite) + 1 sibling .a2l.
    err_dir = tmp_path / "ecu_err"
    err_dir.mkdir()
    err_s19 = _write_a2l_backing_s19(err_dir / "ecu.s19", overwrite_byte=0x05)
    err_a2l = err_dir / "ecu_cal.a2l"
    err_a2l.write_text(_build_overlap_a2l_text(), encoding="utf-8")

    # Subfolder 2: warning-only S19 (identical overwrite) + 1 sibling .a2l.
    warn_dir = tmp_path / "ecu_warn"
    warn_dir.mkdir()
    warn_s19 = _write_a2l_backing_s19(warn_dir / "ecu_w.s19", overwrite_byte=0x04)
    warn_a2l = warn_dir / "ecu_warn.a2l"
    warn_a2l.write_text(_build_overlap_a2l_text(), encoding="utf-8")

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(160, 44)) as pilot:
            s_err = scr_mod.S19InspectorScreen(err_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(s_err)
            await _wait_until(
                pilot,
                lambda: s_err.snapshot is not None
                and s_err.a2l_index is not None
                and _workers_idle(app),
                msg="error S19 + single sibling A2L did not finish auto-loading",
            )
            assert s_err.snapshot is not None
            assert s_err.a2l_index is not None and s_err.a2l_index.path == err_a2l
            hdr_err = _rendered_text(s_err.query_one("#s19-header", Static))
            assert "ecu_cal.a2l" in hdr_err.plain

            st_err = _rendered_text(s_err.query_one("#s19-status-strip", Static))
            assert st_err.plain.startswith("! ")
            assert s_err.snapshot.error_samples[0] in st_err.plain
            assert "A2L attached" not in st_err.plain
            assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(st_err, "! ")
            await pilot.press("escape")
            await _wait_until(pilot, lambda: len(app.screen_stack) == 1)

            s_warn = scr_mod.S19InspectorScreen(warn_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(s_warn)
            await _wait_until(
                pilot,
                lambda: s_warn.snapshot is not None
                and s_warn.a2l_index is not None
                and _workers_idle(app),
                msg="warning S19 + single sibling A2L did not finish auto-loading",
            )
            assert s_warn.snapshot is not None
            assert s_warn.a2l_index is not None and s_warn.a2l_index.path == warn_a2l
            hdr_warn = _rendered_text(s_warn.query_one("#s19-header", Static))
            assert "ecu_warn.a2l" in hdr_warn.plain

            st_warn = _rendered_text(s_warn.query_one("#s19-status-strip", Static))
            assert st_warn.plain.startswith("~ ")
            assert s_warn.snapshot.warning_samples[0] in st_warn.plain
            assert "A2L attached" not in st_warn.plain
            assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(st_warn, "~ ")

    asyncio.run(_drive())


def test_r_vh_012_hostile_sample_sanitized_and_empty_filtered(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-012/5 (T-23): hostile markup/ANSI samples render safely without MarkupError and empty sanitized items are filtered."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    scr_mod = _screen_mod()
    unit_screen = scr_mod.S19InspectorScreen(
        tmp_path / "hostile_unit.s19", pal=DARK_CUSTOM_PALETTE
    )

    # T-23: hostile bracket + CSI + OSC sample renders literal text cleanly.
    snap_hostile = _make_snapshot(
        tmp_path / "hostile_unit.s19",
        error_count=1,
        error_samples=("[bold red]\x1b[31m\x1b]0;pwn\x07BAD[/]",),
    )
    # F-8: error-/conflict-/CRC-bearing synthetic snapshot with empty error_samples
    # must NOT leak warning_samples as a warn strip in screen or dossier.
    snap_conflict_no_err_sample = _make_snapshot(
        tmp_path / "conflict_no_sample.s19",
        conflict_overlap_addresses=frozenset({0x1000}),
        error_samples=(),
        warning_count=1,
        warning_samples=("SUPPRESSED_WARN",),
    )
    assert unit_screen._build_load_diagnostic_status(snap_conflict_no_err_sample) is None
    snap_crc_no_err_sample = _make_snapshot(
        tmp_path / "crc_no_sample.s19",
        checksum_error_count=1,
        error_count=0,
        error_samples=(),
        warning_count=1,
        warning_samples=("CRC_SUPPRESSED_WARN",),
    )
    assert unit_screen._build_load_diagnostic_status(snap_crc_no_err_sample) is None
    doc_crc_supp = _dossier_mod().render_compact_dossier(
        snap_crc_no_err_sample, width=60, pal=DARK_CUSTOM_PALETTE
    )
    assert "CRC_SUPPRESSED_WARN" not in doc_crc_supp.plain
    diag_hostile = unit_screen._build_load_diagnostic_status(snap_hostile)
    assert isinstance(diag_hostile, Text)
    _assert_sanitized(diag_hostile.plain)
    _assert_no_link_or_meta(diag_hostile)
    assert "[bold red]" in diag_hostile.plain
    assert "BAD[/]" in diag_hostile.plain
    assert "pwn" not in diag_hostile.plain
    assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(diag_hostile, "BAD[/]")

    # Empty-after-sanitization error items are dropped before picking leading & (+N more).
    snap_empty_lead = _make_snapshot(
        tmp_path / "empty_lead.s19",
        error_count=3,
        error_samples=("\x1b[31m\x00", "  \x1b]0;hide\x07  ", "ACTUAL_ERR", "\x00"),
    )
    diag_lead = unit_screen._build_load_diagnostic_status(snap_empty_lead)
    assert isinstance(diag_lead, Text)
    assert diag_lead.plain == "! ACTUAL_ERR"

    # All-empty error samples fall through to non-empty warning sample; all-empty both -> None.
    snap_fallthrough = _make_snapshot(
        tmp_path / "fallthrough.s19",
        error_samples=("\x1b[31m",),
        warning_samples=("\x00", "REAL_WARN"),
    )
    diag_ft = unit_screen._build_load_diagnostic_status(snap_fallthrough)
    assert isinstance(diag_ft, Text)
    assert diag_ft.plain == "~ REAL_WARN"
    assert DARK_CUSTOM_PALETTE["warn"] in _colors_for_substring(diag_ft, "REAL_WARN")

    snap_all_empty = _make_snapshot(
        tmp_path / "all_empty.s19",
        error_samples=("\x1b[31m",),
        warning_samples=("\x00",),
    )
    assert unit_screen._build_load_diagnostic_status(snap_all_empty) is None

    # Live mounted S19InspectorScreen on a file containing hostile markup + ANSI line.
    hostile_s19 = _write_lines(
        tmp_path / "hostile_live.s19",
        [
            _srec("S1", 0x1000, b"\xAA"),
            "[bold red]\x1b[31m\x1b]0;pwn\x07HOSTILE_LINE[/]",
            _srec("S9", 0),
        ],
    )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(160, 44)) as pilot:
            screen = scr_mod.S19InspectorScreen(hostile_s19, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="hostile S19 did not finish loading",
            )
            status = _rendered_text(screen.query_one("#s19-status-strip", Static))
            _assert_sanitized(status.plain)
            _assert_no_link_or_meta(status)
            assert status.plain.startswith("! ")
            assert "pwn" not in status.plain
            assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(status, "! ")

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-VH-013 — Per-range Intel HEX validity & valid-dominating S19 HexView map
# ---------------------------------------------------------------------------


def test_r_vh_013_s19_mem_map_valid_dominates_corrupt(tmp_path: Path) -> None:
    """R-VH-013/1 (T-26): valid bytes dominate corrupt-checksum bytes while corrupt-only addresses stay by default."""
    hv = _hexview_mod()
    core = _core_mod()

    # T-26: valid 0x1000=0xAA followed by corrupt 0x1000=0xFF, plus corrupt-only 0x2000=0xEE.
    f_valid_first = _write_lines(
        tmp_path / "valid_first.s19",
        [
            _srec("S1", 0x1000, b"\xAA"),
            _srec("S1", 0x1000, b"\xFF", bad_checksum=True),
            _srec("S1", 0x2000, b"\xEE", bad_checksum=True),
            _srec("S9", 0),
        ],
    )
    s19_vf = core.S19File(str(f_valid_first))
    assert hv.build_mem_map_s19(s19_vf) == {0x1000: 0xAA, 0x2000: 0xEE}

    # Reverse order: corrupt 0x1000=0xFF first, valid 0x1000=0xAA second -> valid still wins.
    f_corrupt_first = _write_lines(
        tmp_path / "corrupt_first.s19",
        [
            _srec("S1", 0x1000, b"\xFF", bad_checksum=True),
            _srec("S1", 0x1000, b"\xAA"),
            _srec("S9", 0),
        ],
    )
    s19_cf = core.S19File(str(f_corrupt_first))
    assert hv.build_mem_map_s19(s19_cf) == {0x1000: 0xAA}


def test_r_vh_013_s19_mem_map_valid_only_and_legacy_stub(tmp_path: Path) -> None:
    """R-VH-013/2 (T-27): include_invalid=False omits invalid-only bytes and legacy stub preserves dominance and invalid LWW."""
    hv = _hexview_mod()
    core = _core_mod()

    f_s19 = _write_lines(
        tmp_path / "valid_only.s19",
        [
            _srec("S1", 0x1000, b"\xAA"),
            _srec("S1", 0x1000, b"\xFF", bad_checksum=True),
            _srec("S1", 0x2000, b"\xEE", bad_checksum=True),
            _srec("S9", 0),
        ],
    )
    s19 = core.S19File(str(f_s19))
    assert hv.build_mem_map_s19(s19, include_invalid=False) == {0x1000: 0xAA}

    # T-27: legacy SimpleNamespace(records=...) stub lacking get_memory_map.
    stub = SimpleNamespace(
        records=[
            SimpleNamespace(type="S0", address=0x0000, data=b"HDR", valid=True),
            SimpleNamespace(type="S1", address=0x1000, data=b"\xAA", valid=True),
            SimpleNamespace(type="S1", address=0x1000, data=b"\xFF", valid=False),
            SimpleNamespace(type="S1", address=0x2000, data=b"\x11", valid=False),
            SimpleNamespace(type="S1", address=0x2000, data=b"\x22", valid=False),
        ]
    )
    assert hv.build_mem_map_s19(stub) == {0x1000: 0xAA, 0x2000: 0x22}
    assert hv.build_mem_map_s19(stub, include_invalid=False) == {0x1000: 0xAA}


def test_r_vh_013_s19_range_validity_per_range_bisect(tmp_path: Path) -> None:
    """R-VH-013/3 (T-28): build_range_validity_s19 uses per-range bisect, handles empty/reversed ranges, and supports legacy stubs."""
    hv = _hexview_mod()
    core = _core_mod()

    # T-28: valid [0x1000, 0x1002) and corrupt [0x1002, 0x1003) -> [True, False].
    f_s19 = _write_lines(
        tmp_path / "range_s19.s19",
        [
            _srec("S1", 0x1000, b"\x11\x22"),
            _srec("S1", 0x1002, b"\x33", bad_checksum=True),
            _srec("S9", 0),
        ],
    )
    s19 = core.S19File(str(f_s19))
    assert hv.build_range_validity_s19(s19, [(0x1000, 0x1002), (0x1002, 0x1003)]) == [
        True,
        False,
    ]
    # Reversed and empty ranges evaluate True.
    assert hv.build_range_validity_s19(s19, [(0x1002, 0x1002), (0x1005, 0x1002)]) == [
        True,
        True,
    ]

    # Direct invalid_addresses bisect stub without records attribute (proves bisect path).
    inv_stub = SimpleNamespace(invalid_addresses={0x08000000})
    assert hv.build_range_validity_s19(
        inv_stub,
        [(0x00000000, 0x07FFFFFF), (0x00000000, 0x08000001), (0x08000001, 0x09000000)],
    ) == [True, False, True]

    # Legacy SimpleNamespace(records=...) stub lacking invalid_addresses.
    rec_stub = SimpleNamespace(
        records=[
            SimpleNamespace(type="S1", address=0x1000, data=b"\xAA\xBB", valid=True),
            SimpleNamespace(type="S1", address=0x1002, data=b"\xCC", valid=False),
        ]
    )
    assert hv.build_range_validity_s19(rec_stub, [(0x1000, 0x1002), (0x1002, 0x1003)]) == [
        True,
        False,
    ]


def test_r_vh_013_hex_range_validity_marks_only_corrupt_range_false(
    tmp_path: Path,
) -> None:
    """R-VH-013/4 (T-29): build_range_validity_hex invalidates only ranges intersecting corrupt addresses."""
    hv = _hexview_mod()
    hexfile = _hexfile_mod()

    # T-29: valid 0x1000, corrupt 0x2000, valid 0x3000 -> [True, False, True].
    f_hex = _write_lines(
        tmp_path / "per_range.hex",
        [
            _ihex(0, 0x1000, b"\xAA\xBB"),
            _ihex(0, 0x2000, b"\xCC", bad_checksum=True),
            _ihex(0, 0x3000, b"\xDD"),
            _ihex(1, 0x0000),
        ],
    )
    hf = hexfile.IntelHexFile(str(f_hex))
    assert hv.build_range_validity_hex(
        hf,
        [(0x1000, 0x1002), (0x2000, 0x2001), (0x3000, 0x3001)],
    ) == [True, False, True]
    assert hv.build_range_validity_hex(hf, [(0x2000, 0x2000), (0x2005, 0x2000)]) == [
        True,
        True,
    ]

    # Extended linear address (type 04) per-range validity.
    f_ext = _write_lines(
        tmp_path / "per_range_ext.hex",
        [
            _ihex(4, 0x0000, (0x0800).to_bytes(2, "big")),
            _ihex(0, 0x1000, b"\xAA\xBB"),
            _ihex(0, 0x2000, b"\xCC", bad_checksum=True),
            _ihex(1, 0x0000),
        ],
    )
    hf_ext = hexfile.IntelHexFile(str(f_ext))
    assert hv.build_range_validity_hex(
        hf_ext,
        [(0x08001000, 0x08001002), (0x08002000, 0x08002001)],
    ) == [True, False]


def test_r_vh_013_hex_non_data_error_keeps_valid_ranges_true(tmp_path: Path) -> None:
    """R-VH-013/5 (T-30): non-data HEX errors (HEX-NO-EOF, HEX-AFTER-EOF) do not blanket valid ranges False."""
    hv = _hexview_mod()
    hexfile = _hexfile_mod()

    # T-30: valid data at 0x1000 with missing EOF record (HEX-NO-EOF).
    f_no_eof = _write_lines(
        tmp_path / "no_eof.hex",
        [_ihex(0, 0x1000, b"\xAA\xBB")],
    )
    hf_no_eof = hexfile.IntelHexFile(str(f_no_eof))
    assert len(hf_no_eof.get_errors()) >= 1
    assert hv.build_range_validity_hex(hf_no_eof, [(0x1000, 0x1002)]) == [True]

    # Valid data + EOF + trailing record after EOF (HEX-AFTER-EOF).
    f_after_eof = _write_lines(
        tmp_path / "after_eof.hex",
        [_ihex(0, 0x1000, b"\xAA\xBB"), _ihex(1, 0x0000), _ihex(0, 0x2000, b"\xCC")],
    )
    hf_after = hexfile.IntelHexFile(str(f_after_eof))
    assert len(hf_after.get_errors()) >= 1
    assert hv.build_range_validity_hex(hf_after, [(0x1000, 0x1002)]) == [True]


def test_r_vh_013_hex_legacy_stub_fallback() -> None:
    """R-VH-013/6 (T-31): build_range_validity_hex supports pre-inc-1 records stubs and minimal get_errors stubs."""
    hv = _hexview_mod()

    # Pre-inc-1 SimpleNamespace(records=...) without resolved_base.
    rec_stub_no_base = SimpleNamespace(
        records=[
            SimpleNamespace(record_type=0x00, address=0x1000, data=b"\xAA\xBB", valid=True),
            SimpleNamespace(record_type=0x00, address=0x2000, data=b"\xCC", valid=False),
            SimpleNamespace(record_type=0x04, address=0x0000, data=b"\x08\x00", valid=False),
        ]
    )
    assert hv.build_range_validity_hex(
        rec_stub_no_base,
        [(0x1000, 0x1002), (0x2000, 0x2001), (0x0000, 0x0002)],
    ) == [True, False, True]

    # Records stub carrying resolved_base uses resolved_base over raw 16-bit address.
    rec_stub_resolved = SimpleNamespace(
        records=[
            SimpleNamespace(
                record_type=0x00,
                address=0x2000,
                resolved_base=0x08002000,
                data=b"\xCC",
                valid=False,
            ),
        ]
    )
    assert hv.build_range_validity_hex(
        rec_stub_resolved,
        [(0x00002000, 0x00002001), (0x08002000, 0x08002001)],
    ) == [True, False]

    # T-31: minimal SimpleNamespace(get_errors=...) fallback.
    err_stub = SimpleNamespace(get_errors=lambda: [{"error": "x"}])
    assert hv.build_range_validity_hex(err_stub, [(0x1000, 0x1002), (0x2000, 0x2002)]) == [
        False,
        False,
    ]
    clean_stub = SimpleNamespace(get_errors=lambda: [])
    assert hv.build_range_validity_hex(clean_stub, [(0x1000, 0x1002), (0x2000, 0x2002)]) == [
        True,
        True,
    ]
