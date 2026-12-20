"""Blind unit and integration tests for ``s19_app.folio_plugin.engine``.

Covers R-FPLG-014 (engine sanitization arm) and R-FPLG-016 through R-FPLG-031
strictly against the pinned requirements, interfaces, and call graph.
"""

from __future__ import annotations

import copy
import dataclasses
import importlib
import os
import re
from pathlib import Path
from types import MappingProxyType
from typing import Any, Sequence

import pytest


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


def _engine() -> Any:
    """Import engine lazily inside tests so collection never crashes."""
    from s19_app.folio_plugin import engine

    return engine


def _query() -> Any:
    """Import query lazily inside tests so collection never crashes."""
    from s19_app.folio_plugin import query

    return query


def _assert_sanitized(text: str) -> None:
    """Assert text contains no ESC, C0/C1 controls, DEL, or Unicode bidi overrides."""
    assert "\x1b" not in text, f"ESC leaked in {text!r}"
    for ch in text:
        code = ord(ch)
        assert not (code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F), (
            f"control char U+{code:04X} leaked in {text!r}"
        )
        assert ch not in _BIDI_CHARS, f"bidi char U+{code:04X} leaked in {text!r}"


def _isolate_a2l_cache(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Redirect A2L cache env vars into tmp_path so real user state is untouched."""
    cache_root = tmp_path / "xdg_cache"
    cache_root.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(cache_root, 0o700)
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_root))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_root))
    monkeypatch.delenv("S19_A2L_CACHE", raising=False)
    return cache_root


def _srec(rec_type: str, addr: int, data: bytes = b"", *, bad_checksum: bool = False) -> str:
    """Build a Motorola S-record line with valid (or intentionally corrupted) checksum."""
    addr_sizes = {
        "S0": 2,
        "S1": 2,
        "S2": 3,
        "S3": 4,
        "S5": 2,
        "S6": 3,
        "S7": 4,
        "S8": 3,
        "S9": 2,
    }
    addr_len = addr_sizes[rec_type]
    addr_bytes = addr.to_bytes(addr_len, "big")
    count = addr_len + len(data) + 1
    payload = bytes([count]) + addr_bytes + data
    checksum = (~sum(payload)) & 0xFF
    if bad_checksum:
        checksum = (checksum + 1) & 0xFF
    return f"{rec_type}{(payload + bytes([checksum])).hex().upper()}"


def _ihex(rec_type: int, addr: int, data: bytes = b"", *, bad_checksum: bool = False) -> str:
    """Build an Intel HEX record line with valid (or intentionally corrupted) checksum."""
    raw = bytes([len(data), (addr >> 8) & 0xFF, addr & 0xFF, rec_type]) + data
    checksum = (-sum(raw)) & 0xFF
    if bad_checksum:
        checksum = (checksum + 1) & 0xFF
    return f":{(raw + bytes([checksum])).hex().upper()}"


def _write_lines(path: Path, lines: Sequence[str]) -> Path:
    """Write UTF-8 newline-terminated records to path."""
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _make_s19_records_for_bytes(base_addr: int, data: bytes, chunk_size: int = 16) -> list[str]:
    """Chunk bytes into S1 or S3 records depending on address range."""
    end_addr = base_addr + len(data)
    rec_type = "S3" if end_addr > 0x10000 else "S1"
    lines: list[str] = []
    for offset in range(0, len(data), chunk_size):
        lines.append(_srec(rec_type, base_addr + offset, data[offset : offset + chunk_size]))
    return lines


def _load_valid_snapshot(path: Path) -> Any:
    """Load an image snapshot and assert no load error."""
    res = _engine().load_image_snapshot(path)
    assert res.error is None, f"unexpected load error: {res.error!r}"
    assert res.snapshot is not None
    return res.snapshot


def _build_synthetic_a2l_text(
    *,
    include_hostile_unit: bool = False,
    extra_tags: Sequence[tuple[str, int]] = (),
) -> str:
    """Build a self-contained standard ASAP2 A2L file for enrichment tests."""
    hostile_block = ""
    if include_hostile_unit:
        hostile_unit = "kPa\x1b[31m\x1b]52;c;YQ==\x07\u202e"
        hostile_block = f"""
    /begin COMPU_METHOD CM_HOSTILE
      "Hostile unit"
      RAT_FUNC "%6.2" "{hostile_unit}"
      COEFFS 0 1 0 0 0 1
    /end COMPU_METHOD

    /begin CHARACTERISTIC
      Cal_HostileUnit
      "Tag with hostile unit"
      VALUE
      0x8007
      RL_U8
      0
      CM_HOSTILE
      0 255
    /end CHARACTERISTIC
"""

    extra_blocks = "\n".join(
        f"""    /begin CHARACTERISTIC
      {name}
      "Generated calibration {name}"
      VALUE
      0x{addr:08X}
      RL_U8
      0
      NO_COMPU_METHOD
      0 255
    /end CHARACTERISTIC"""
        for name, addr in extra_tags
    )

    return f"""ASAP2_VERSION 1 71
/begin PROJECT FolioTestProj "Synthetic test project"
  /begin MODULE FolioTestMod "Synthetic test module"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON

    /begin RECORD_LAYOUT RL_U8
      FNC_VALUES 1 UBYTE ROW_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT

    /begin COMPU_VTAB VT_MODE
      "Mode enum"
      TAB_VERB
      2
      0 "OFF"
      1 "ACTIVE"
    /end COMPU_VTAB

    /begin COMPU_METHOD CM_RPM
      "Engine speed scaling"
      RAT_FUNC "%6.2" "rpm"
      COEFFS 0 2 0 0 0 1
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_DEG
      "Temperature scaling"
      LINEAR "%5.1" "degC"
      COEFFS_LINEAR 0.5 -40.0
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_MODE
      "Operating mode"
      TAB_VERB "%s" ""
      COMPU_TAB_REF VT_MODE
    /end COMPU_METHOD

    /begin CHARACTERISTIC
      Eng_SpeedMax
      "Max engine speed"
      VALUE
      0x8000
      RL_U8
      0
      CM_RPM
      0 500
    /end CHARACTERISTIC

    /begin CHARACTERISTIC
      Eng_OverLimit
      "Byte exceeding upper limit"
      VALUE
      0x8001
      RL_U8
      0
      NO_COMPU_METHOD
      0 50
    /end CHARACTERISTIC

    /begin CHARACTERISTIC
      Eng_TempWarn
      "Temperature threshold"
      VALUE
      0x8002
      RL_U8
      0
      CM_DEG
      -40 120
      PHYS_UNIT "C"
    /end CHARACTERISTIC

    /begin CHARACTERISTIC
      Cal_OverlapWord
      "Multi-byte tag overlapping 0x8004"
      VALUE
      0x8003
      RL_U16
      0
      NO_COMPU_METHOD
      0 65535
    /end CHARACTERISTIC

    /begin CHARACTERISTIC
      Eng_Mode
      "Operating mode"
      VALUE
      0x8006
      RL_U8
      0
      CM_MODE
      0 1
    /end CHARACTERISTIC

    /begin CHARACTERISTIC
      Cal_UnknownSize
      "Characteristic referencing missing layout"
      VALUE
      0x8008
      RL_NONEXISTENT
      0
      NO_COMPU_METHOD
      0 255
    /end CHARACTERISTIC
{hostile_block}
{extra_blocks}
  /end MODULE
/end PROJECT
"""


def _make_a2l_backing_s19(tmp_path: Path, *, with_overlap: bool = True) -> Path:
    """Create an S19 image matching the synthetic A2L addresses starting at 0x8000."""
    # 0x8000: 100 (0x64) -> CM_RPM RAT_FUNC COEFFS 0 2 0 0 0 1 => physical 50.0 rpm
    # 0x8001: 200 (0xC8) -> limits [0, 50] => value_outside_limits=True
    # 0x8002: 100 (0x64) -> CM_DEG LINEAR 0.5*100 - 40 = 10.0
    # 0x8003..0x8004: 0x04, 0x04 (symmetric UWORD = 0x0404), 0x8004 overlapped when with_overlap
    # 0x8005: 0x55
    # 0x8006: 0x01 -> VT_MODE "ACTIVE"
    # 0x8007: 0x2A -> Cal_HostileUnit
    # 0x8008..0x800F: padding bytes
    payload = bytes([0x64, 0xC8, 0x64, 0x04, 0x04, 0x55, 0x01, 0x2A]) + bytes(range(0x10, 0x18))
    lines = [_srec("S0", 0x0000, b"A2LTEST"), _srec("S1", 0x8000, payload)]
    if with_overlap:
        # Conflicting byte overwrite (0x04 -> 0x05) at 0x8004 per R-FPLG-027 / R-VH-010.
        lines.append(_srec("S1", 0x8004, b"\x05"))
    lines.append(_srec("S9", 0x0000))
    return _write_lines(tmp_path / "a2l_backing.s19", lines)


def _extract_first_float(text: str) -> float:
    """Extract the first numeric value from a formatted raw/physical value string."""
    match = re.search(r"-?\d+(?:\.\d+)?", text)
    assert match is not None, f"no numeric value in {text!r}"
    return float(match.group(0))


def _patch_identity_mismatch(monkeypatch: pytest.MonkeyPatch, target: Path) -> None:
    """Simulate a post-parse inode change on target after open succeeds."""
    target_str = os.fspath(target)
    target_resolved = str(target.resolve())
    real_lstat = os.lstat
    calls = {"count": 0}

    def _mutate_stat(result: os.stat_result) -> os.stat_result:
        return os.stat_result(
            (
                result.st_mode,
                result.st_ino + 1,
                result.st_dev,
                result.st_nlink,
                result.st_uid,
                result.st_gid,
                result.st_size,
                result.st_atime,
                result.st_mtime,
                result.st_ctime,
            )
        )

    def _matches(path_arg: Any) -> bool:
        if isinstance(path_arg, int):
            return False
        raw = os.fsdecode(path_arg)
        return raw == target_str or raw == target_resolved

    def _fake_lstat(path_arg: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        res = real_lstat(path_arg, *args, **kwargs)
        if _matches(path_arg):
            calls["count"] += 1
            if calls["count"] >= 2:
                return _mutate_stat(res)
        return res

    monkeypatch.setattr(os, "lstat", _fake_lstat)


# ---------------------------------------------------------------------------
# R-FPLG-014 (engine sanitization arm)
# ---------------------------------------------------------------------------


def test_r_fplg_014_image_errors_sanitized(tmp_path: Path) -> None:
    """R-FPLG-014/1: image load errors and error_samples strip ANSI, C0 controls, and bidi."""
    engine = _engine()

    # Missing path with hostile escape/bidi characters works portably across POSIX and Windows.
    hostile_missing = tmp_path / "missing\x1b[31m\x1b]52;c;YQ==\x07\u202e.s19"
    res_missing = engine.load_image_snapshot(hostile_missing)
    assert res_missing.snapshot is None
    assert res_missing.error
    _assert_sanitized(res_missing.error)

    corrupt_s19 = _write_lines(
        tmp_path / "corrupt_ansi.s19",
        [
            _srec("S0", 0x0000, b"HDR"),
            _srec("S1", 0x1000, b"ABCD"),
            "BAD\x1b[31m\x1b]0;pwn\x07\u202e\x01LINE",
            _srec("S9", 0x0000),
        ],
    )
    res_corrupt = engine.load_image_snapshot(corrupt_s19)
    if res_corrupt.error is not None:
        _assert_sanitized(res_corrupt.error)
    if res_corrupt.snapshot is not None:
        assert len(res_corrupt.snapshot.error_samples) >= 1
        for sample in res_corrupt.snapshot.error_samples:
            _assert_sanitized(sample)


def test_r_fplg_014_a2l_text_sanitized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R-FPLG-014/2: A2L tag unit and parse_errors strip ANSI, OSC, C0 controls, and bidi."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))
    a2l_path = tmp_path / "hostile_unit.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(include_hostile_unit=True), encoding="utf-8")

    res = engine.load_a2l_index(a2l_path, snap)
    assert res.error is None and res.index is not None
    by_name = {tag.name: tag for tag in res.index.tags}
    assert "Cal_HostileUnit" in by_name
    hostile_tag = by_name["Cal_HostileUnit"]
    assert "kPa" in hostile_tag.unit
    for text_field in (
        hostile_tag.name,
        hostile_tag.section,
        hostile_tag.decode_type,
        hostile_tag.raw_value,
        hostile_tag.physical_value,
        hostile_tag.unit,
        hostile_tag.conversion_status,
    ):
        _assert_sanitized(text_field)
    for err in res.index.parse_errors:
        _assert_sanitized(err)


def test_r_fplg_014_top_ascii_sanitized_and_capped(tmp_path: Path) -> None:
    """R-FPLG-014/3: extract_top_ascii returns sanitized printable ASCII capped at 64 chars."""
    engine = _engine()
    long_run = b"FIRMWARE_VERSION_" + b"X" * 90
    raw = b"\x1b[31m\x07\x00" + long_run + b"\x00\x1b]0;bad\x07"
    s19 = _write_lines(
        tmp_path / "top_ascii_ansi.s19",
        [_srec("S0", 0x0000, b"T"), *_make_s19_records_for_bytes(0x1000, raw), _srec("S9", 0x0000)],
    )
    snap = _load_valid_snapshot(s19)
    top = engine.extract_top_ascii(snap, min_len=4, limit=8)
    assert len(top) >= 1
    for item in top:
        _assert_sanitized(item.text)
        assert len(item.text) <= engine.MAX_TOP_ASCII_LEN
        assert item.length == len(item.text)
    assert any(item.text == long_run[: engine.MAX_TOP_ASCII_LEN].decode("ascii") for item in top)


def test_r_fplg_014_hit_previews_sanitized(tmp_path: Path) -> None:
    """R-FPLG-014/4: SearchHit matched_text and context_ascii strip ESC/CSI/OSC and controls."""
    engine = _engine()
    query = _query()
    payload = b"PRE\x1b[31m\x07\x00MID\x1b]0;pwn\x07POST"
    s19 = _write_lines(
        tmp_path / "hit_ansi.s19",
        [_srec("S0", 0x0000, b"T"), *_make_s19_records_for_bytes(0x1000, payload), _srec("S9", 0x0000)],
    )
    snap = _load_valid_snapshot(s19)
    spec = query.parse_query_lines("h:1B 5B 33 31 6D\nMID")
    res = engine.run_query_list(snap, spec)
    assert len(res.hits) == 2
    for hit in res.hits:
        _assert_sanitized(hit.matched_text)
        _assert_sanitized(hit.context_ascii)
        _assert_sanitized(hit.label)


def test_r_fplg_014_nearby_label_sanitized_and_capped(tmp_path: Path) -> None:
    """R-FPLG-014/5: run_query_list sanitizes hostile ANSI/bidi labels on nearby cards and summaries."""
    engine = _engine()
    query = _query()
    s19 = _write_lines(
        tmp_path / "nearby_label.s19",
        [_srec("S0", 0x0000, b"T"), _srec("S1", 0x1000, b"ABCD1234"), _srec("S9", 0x0000)],
    )
    snap = _load_valid_snapshot(s19)
    hostile_label = "SW\x1b]52;c;YQ==\x07\x1b[31m\u202e " + ("Z" * 120)
    spec = query.parse_query_lines(f"0x1000 # {hostile_label}")
    res = engine.run_query_list(snap, spec)

    assert len(res.nearby_regions) == 1
    region = res.nearby_regions[0]
    _assert_sanitized(region.label)
    assert len(region.label) <= query.MAX_LABEL_LEN
    assert "SW" in region.label
    _assert_sanitized(res.rule_summaries[0].label)
    _assert_sanitized(res.rule_summaries[0].raw_line)


# ---------------------------------------------------------------------------
# R-FPLG-016: Motorola S19 family loading
# ---------------------------------------------------------------------------


def test_r_fplg_016_s19_valid_snapshot_and_readonly(tmp_path: Path) -> None:
    """R-FPLG-016/1: valid S19 produces read-only snapshot with ranges, ratios, runs, and head_sample."""
    engine = _engine()
    seg1 = bytes(range(0x41, 0x41 + 20))
    seg2 = bytes(range(0x61, 0x61 + 10))
    lines = [
        _srec("S0", 0x0000, b"HDR"),
        _srec("S1", 0x1000, seg1[:10]),
        _srec("S1", 0x100A, seg1[10:]),
        _srec("S1", 0x2000, seg2),
        _srec("S9", 0x1000),
    ]
    path = _write_lines(tmp_path / "valid.s19", lines)
    raw_before = path.read_bytes()

    snap = _load_valid_snapshot(path)

    assert path.read_bytes() == raw_before
    assert snap.path == path
    assert snap.file_size == len(raw_before)
    assert snap.format_name == "S19"
    assert snap.record_count == len(lines)
    assert snap.valid_record_count == len(lines)
    assert snap.checksum_error_count == 0
    assert snap.integrity_notice_count == 0
    assert snap.error_count == 0
    assert snap.error_samples == ()
    assert snap.out_of_order_count == 0

    total_bytes = len(seg1) + len(seg2)
    assert snap.byte_count == total_bytes
    assert snap.min_addr == 0x1000
    assert snap.max_addr == 0x2000 + len(seg2) - 1
    assert snap.ranges == ((0x1000, 0x1000 + len(seg1)), (0x2000, 0x2000 + len(seg2)))
    assert snap.overlap_addresses == frozenset()

    assert len(snap.segments) == 2
    assert snap.segments[0].start == 0x1000
    assert snap.segments[0].end == 0x1000 + len(seg1)
    assert snap.segments[0].byte_count == len(seg1)
    assert snap.segments[0].has_overlap is False
    assert snap.segments[0].overlap_count == 0
    assert snap.segments[0].occupancy_ratio == pytest.approx(len(seg1) / total_bytes)
    assert snap.segments[1].start == 0x2000
    assert snap.segments[1].end == 0x2000 + len(seg2)
    assert snap.segments[1].byte_count == len(seg2)
    assert snap.segments[1].occupancy_ratio == pytest.approx(len(seg2) / total_bytes)
    assert sum(seg.occupancy_ratio for seg in snap.segments) == pytest.approx(1.0)

    assert len(snap.contiguous_runs) == 2
    assert snap.contiguous_runs[0].start == 0x1000
    assert snap.contiguous_runs[0].data == seg1
    assert snap.contiguous_runs[1].start == 0x2000
    assert snap.contiguous_runs[1].data == seg2

    expected_head = tuple((0x1000 + i, seg1[i]) for i in range(16))
    assert snap.head_sample == expected_head

    assert isinstance(snap.mem_map, MappingProxyType)
    assert snap.mem_map[0x1000] == seg1[0]
    assert snap.mem_map[0x2000] == seg2[0]
    with pytest.raises(TypeError):
        snap.mem_map[0x1000] = 0  # type: ignore[index]


@pytest.mark.parametrize("ext", [".s19", ".s28", ".s37", ".mot", ".srec", ".S19"])
def test_r_fplg_016_all_s19_family_extensions(tmp_path: Path, ext: str) -> None:
    """R-FPLG-016/2: all Motorola S19 family extensions load case-insensitively as S19."""
    rec_map = {".s28": ("S2", "S8"), ".s37": ("S3", "S7")}
    data_rec, term_rec = rec_map.get(ext.lower(), ("S1", "S9"))
    data = b"\xDE\xAD\xBE\xEF"
    path = _write_lines(
        tmp_path / f"fw{ext}",
        [_srec("S0", 0x0000, b"FW"), _srec(data_rec, 0x1000, data), _srec(term_rec, 0x1000)],
    )
    snap = _load_valid_snapshot(path)
    assert snap.format_name == "S19"
    assert snap.byte_count == len(data)
    assert snap.contiguous_runs[0].data == data


def test_r_fplg_016_s19_overlap_detection(tmp_path: Path) -> None:
    """R-FPLG-016/3: overlapping S19 records populate exact overlap_addresses and segment overlap."""
    path = _write_lines(
        tmp_path / "overlap.s19",
        [
            _srec("S0", 0x0000, b"OVL"),
            _srec("S1", 0x1000, b"\x11\x22\x33\x44"),
            _srec("S1", 0x1002, b"\xAA\xBB\xCC\xDD"),
            _srec("S1", 0x2000, b"\x01\x02"),
            _srec("S9", 0x0000),
        ],
    )
    snap = _load_valid_snapshot(path)
    expected_overlaps = frozenset({0x1002, 0x1003})
    assert snap.overlap_addresses == expected_overlaps
    assert len(snap.segments) == 2
    assert snap.segments[0].has_overlap is True
    assert snap.segments[0].overlap_count == len(expected_overlaps)
    assert snap.segments[1].has_overlap is False
    assert snap.segments[1].overlap_count == 0


def test_r_fplg_016_s19_bad_checksum(tmp_path: Path) -> None:
    """R-FPLG-016/4: bad S19 checksum increments checksum_error_count and reduces valid_record_count."""
    lines = [
        _srec("S0", 0x0000, b"CS"),
        _srec("S1", 0x1000, b"\x01\x02\x03\x04"),
        _srec("S1", 0x1004, b"\x05\x06\x07\x08", bad_checksum=True),
        _srec("S9", 0x0000),
    ]
    path = _write_lines(tmp_path / "bad_cs.s19", lines)
    snap = _load_valid_snapshot(path)
    assert snap.checksum_error_count >= 1
    assert snap.valid_record_count < snap.record_count


def test_r_fplg_016_s19_out_of_order_count(tmp_path: Path) -> None:
    """R-FPLG-016/5: decreasing data record addresses increment out_of_order_count."""
    path = _write_lines(
        tmp_path / "ooo.s19",
        [
            _srec("S0", 0x0000, b"OOO"),
            _srec("S1", 0x2000, b"\x11\x22"),
            _srec("S1", 0x1000, b"\x33\x44"),
            _srec("S9", 0x0000),
        ],
    )
    snap = _load_valid_snapshot(path)
    assert snap.out_of_order_count >= 1
    assert snap.ranges == ((0x1000, 0x1002), (0x2000, 0x2002))


def test_r_fplg_016_s19_integrity_notices_and_error_samples(tmp_path: Path) -> None:
    """R-FPLG-016/6: missing terminator, S5 mismatch, and malformed lines populate notices and capped samples."""
    malformed = [f"INVALID_SREC_LINE_{i}" for i in range(7)]
    lines = [
        _srec("S0", 0x0000, b"INT"),
        _srec("S1", 0x1000, b"\x11\x22\x33\x44"),
        _srec("S1", 0x1002, b"\x55\x66\x77\x88"),
        _srec("S5", 99),
        *malformed,
    ]
    path = _write_lines(tmp_path / "notices.s19", lines)
    snap = _load_valid_snapshot(path)
    assert snap.integrity_notice_count >= 1
    assert snap.error_count >= len(malformed)
    assert 1 <= len(snap.error_samples) <= 5


# ---------------------------------------------------------------------------
# R-FPLG-017: Intel HEX loading
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ext", [".hex", ".ihex", ".HEX"])
def test_r_fplg_017_hex_valid_snapshot_and_readonly(tmp_path: Path, ext: str) -> None:
    """R-FPLG-017/1: valid Intel HEX loads read-only with exact counts, ranges, runs, and no notices."""
    seg1 = b"\x01\x02\x03\x04\x05\x06\x07\x08"
    seg2 = b"\xA0\xA1\xA2\xA3"
    lines = [
        _ihex(0x00, 0x1000, seg1[:4]),
        _ihex(0x00, 0x1004, seg1[4:]),
        _ihex(0x00, 0x2000, seg2),
        _ihex(0x01, 0x0000),
    ]
    path = _write_lines(tmp_path / f"valid{ext}", lines)
    snap = _load_valid_snapshot(path)

    assert snap.format_name == "HEX"
    assert snap.record_count == len(lines)
    assert snap.valid_record_count == len(lines)
    assert snap.checksum_error_count == 0
    assert snap.integrity_notice_count == 0
    assert snap.error_count == 0
    assert snap.byte_count == len(seg1) + len(seg2)
    assert snap.ranges == ((0x1000, 0x1000 + len(seg1)), (0x2000, 0x2000 + len(seg2)))
    assert snap.overlap_addresses == frozenset()
    assert len(snap.contiguous_runs) == 2
    assert snap.contiguous_runs[0].data == seg1
    assert snap.contiguous_runs[1].data == seg2
    assert isinstance(snap.mem_map, MappingProxyType)
    with pytest.raises(TypeError):
        snap.mem_map[0x1000] = 0  # type: ignore[index]


def test_r_fplg_017_hex_extended_segment_overlap(tmp_path: Path) -> None:
    """R-FPLG-017/2: Intel HEX 0x02 extended segment records replay addresses and detect overlaps."""
    # Segment 0x1000 -> base 0x10000; offset 0x0010 -> physical 0x10010..0x10014
    # Segment 0x1001 -> base 0x10010; offset 0x0000 -> physical 0x10010..0x10012 (overlaps 0x10010, 0x10011)
    lines = [
        _ihex(0x02, 0x0000, b"\x10\x00"),
        _ihex(0x00, 0x0010, b"\x11\x22\x33\x44"),
        _ihex(0x02, 0x0000, b"\x10\x01"),
        _ihex(0x00, 0x0000, b"\xAA\xBB"),
        _ihex(0x01, 0x0000),
    ]
    path = _write_lines(tmp_path / "ext_seg.hex", lines)
    snap = _load_valid_snapshot(path)

    assert snap.format_name == "HEX"
    assert snap.ranges == ((0x10010, 0x10014),)
    assert snap.overlap_addresses == frozenset({0x10010, 0x10011})
    assert snap.segments[0].has_overlap is True
    assert snap.segments[0].overlap_count == 2


def test_r_fplg_017_hex_extended_linear_overlap(tmp_path: Path) -> None:
    """R-FPLG-017/3: Intel HEX 0x04 extended linear records shift addresses by << 16 and detect overlaps."""
    # Upper 0x0800 -> base 0x0800_0000
    lines = [
        _ihex(0x04, 0x0000, b"\x08\x00"),
        _ihex(0x00, 0x0020, b"\x10\x20\x30\x40"),
        _ihex(0x00, 0x0022, b"\x99\x88\x77\x66"),
        _ihex(0x01, 0x0000),
    ]
    path = _write_lines(tmp_path / "ext_lin.hex", lines)
    snap = _load_valid_snapshot(path)

    assert snap.format_name == "HEX"
    assert snap.ranges == ((0x08000020, 0x08000026),)
    assert snap.overlap_addresses == frozenset({0x08000022, 0x08000023})


def test_r_fplg_017_hex_bad_checksum_overlap_replay(tmp_path: Path) -> None:
    """R-FPLG-017/4: Intel HEX bad-checksum records replay identically to the HEX reader."""
    lines = [
        _ihex(0x04, 0x0000, b"\x08\x00"),
        _ihex(0x00, 0x1000, b"\xAA\xBB"),
        _ihex(0x00, 0x1000, b"\xCC\xDD", bad_checksum=True),
        _ihex(0x00, 0x4000, b"\xEE\xFF", bad_checksum=True),
        _ihex(0x00, 0x2000, b"\x11\x22"),
        _ihex(0x00, 0x2001, b"\x33\x44"),
        _ihex(0x04, 0x0000, b"\x09\x00", bad_checksum=True),
        _ihex(0x00, 0x0010, b"\x55"),
        _ihex(0x00, 0x0010, b"\x66"),
        _ihex(0x01, 0x0000),
    ]
    path = _write_lines(tmp_path / "bad_cs_replay.hex", lines)
    snap = _load_valid_snapshot(path)

    assert snap.checksum_error_count == 3
    assert snap.valid_record_count == len(lines) - 3
    # Every overlap address must exist in decoded mem_map.
    assert snap.overlap_addresses.issubset(snap.mem_map.keys())
    # True valid overlap at 0x0800_2001 is always detected.
    assert 0x08002001 in snap.overlap_addresses
    # Bad-checksum duplicate at 0x0800_1000..1001 must match whether the HEX reader decoded bad-cs data.
    bad_cs_data_decoded = 0x08004000 in snap.mem_map
    assert (0x08001000 in snap.overlap_addresses) is bad_cs_data_decoded
    assert (0x08001001 in snap.overlap_addresses) is bad_cs_data_decoded
    # Bad-checksum 0x04 base change must match whichever address the HEX reader decoded 0x0010 to.
    expected_ext_addr = 0x09000010 if 0x09000010 in snap.mem_map else 0x08000010
    assert expected_ext_addr in snap.mem_map
    assert expected_ext_addr in snap.overlap_addresses


def test_r_fplg_017_hex_missing_eof_integrity_notice(tmp_path: Path) -> None:
    """R-FPLG-017/5: Intel HEX without 0x01 EOF record (HEX-NO-EOF) records integrity_notice_count >= 1."""
    lines = [_ihex(0x00, 0x1000, b"\xDE\xAD\xBE\xEF")]
    path = _write_lines(tmp_path / "no_eof.hex", lines)
    snap = _load_valid_snapshot(path)

    assert snap.format_name == "HEX"
    assert snap.byte_count == 4
    assert snap.integrity_notice_count >= 1


# ---------------------------------------------------------------------------
# R-FPLG-018: Hostile image paths
# ---------------------------------------------------------------------------


def test_r_fplg_018_missing_image_path(tmp_path: Path) -> None:
    """R-FPLG-018/1: missing image path returns structured error without raising."""
    res = _engine().load_image_snapshot(tmp_path / "does_not_exist.s19")
    assert res.snapshot is None
    assert res.error


def test_r_fplg_018_symlink_image_rejected(tmp_path: Path) -> None:
    """R-FPLG-018/2: symlink to valid S19 is rejected via O_NOFOLLOW."""
    real = _write_lines(
        tmp_path / "real.s19",
        [_srec("S0", 0x0000, b"R"), _srec("S1", 0x1000, b"DATA"), _srec("S9", 0x0000)],
    )
    link = tmp_path / "link.s19"
    os.symlink(real, link)
    res = _engine().load_image_snapshot(link)
    assert res.snapshot is None
    assert res.error


def test_r_fplg_018_non_regular_image_rejected(tmp_path: Path) -> None:
    """R-FPLG-018/3: directory and POSIX FIFO are rejected cleanly without blocking."""
    engine = _engine()
    dir_path = tmp_path / "folder.s19"
    dir_path.mkdir()
    res_dir = engine.load_image_snapshot(dir_path)
    assert res_dir.snapshot is None
    assert res_dir.error

    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "named_pipe.s19"
        os.mkfifo(fifo_path)
        res_fifo = engine.load_image_snapshot(fifo_path)
        assert res_fifo.snapshot is None
        assert res_fifo.error


def test_r_fplg_018_oversized_image_rejected(tmp_path: Path) -> None:
    """R-FPLG-018/4: image exceeding max_bytes is rejected and default cap is 32 MiB."""
    engine = _engine()
    assert engine.MAX_IMAGE_FILE_BYTES == 33554432
    path = _write_lines(
        tmp_path / "too_big.s19",
        [_srec("S0", 0x0000, b"BIG"), *_make_s19_records_for_bytes(0x1000, b"A" * 64), _srec("S9", 0x0000)],
    )
    assert path.stat().st_size > 64
    res = engine.load_image_snapshot(path, max_bytes=64)
    assert res.snapshot is None
    assert res.error


@pytest.mark.parametrize("filename", ["firmware.bin", "notes.txt", "dump.elf"])
def test_r_fplg_018_unsupported_extension_rejected(tmp_path: Path, filename: str) -> None:
    """R-FPLG-018/5: unsupported file extensions return structured error."""
    path = tmp_path / filename
    path.write_text("not an image\n", encoding="utf-8")
    res = _engine().load_image_snapshot(path)
    assert res.snapshot is None
    assert res.error


def test_r_fplg_018_binary_non_utf8_s19_rejected(tmp_path: Path) -> None:
    """R-FPLG-018/6: binary non-UTF-8 .s19 returns structured load error without raising."""
    path = tmp_path / "binary_corrupt.s19"
    path.write_bytes(b"\xff\xfe\x80\x81\x00\xc3\x28\xfe\xff")
    res = _engine().load_image_snapshot(path)
    assert res.snapshot is None
    assert res.error


def test_r_fplg_018_identity_change_during_load_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-018/7: post-parse inode identity change returns structured error."""
    path = _write_lines(
        tmp_path / "toctou.s19",
        [_srec("S0", 0x0000, b"T"), _srec("S1", 0x1000, b"ABCD"), _srec("S9", 0x0000)],
    )
    _patch_identity_mismatch(monkeypatch, path)
    res = _engine().load_image_snapshot(path)
    assert res.snapshot is None
    assert res.error and "during load" in res.error.lower()


def test_r_fplg_018_embedded_nul_path_rejected() -> None:
    """R-FPLG-018/8: embedded NUL byte in image path returns structured error without raising."""
    res = _engine().load_image_snapshot(Path("bad\x00name.s19"))
    assert res.snapshot is None
    assert res.error
    _assert_sanitized(res.error)


# ---------------------------------------------------------------------------
# R-FPLG-019: ASCII literal, glob, and regex search across contiguous runs
# ---------------------------------------------------------------------------


def test_r_fplg_019_cross_record_ascii_and_no_gap_bridge(tmp_path: Path) -> None:
    """R-FPLG-019/1: txt matches case-insensitively across record boundaries and never bridges gaps."""
    engine = _engine()
    query = _query()
    path = _write_lines(
        tmp_path / "ascii_cross.s19",
        [
            _srec("S0", 0x0000, b"ASC"),
            _srec("S1", 0x1000, b"FW_REV_"),
            _srec("S1", 0x1007, b"2026_OK"),
            _srec("S1", 0x2000, b"GAP_"),
            _srec("S1", 0x2010, b"BRIDGE"),
            _srec("S1", 0x3000, b"OVL_HIT"),
            _srec("S1", 0x3003, b"_"),
            _srec("S9", 0x0000),
        ],
    )
    snap = _load_valid_snapshot(path)
    spec = query.parse_query_lines("fw_rev_2026\nGAP_BRIDGE\novl_hit")
    res = engine.run_query_list(snap, spec)

    hits_by_line = {h.rule_line: h for h in res.hits}
    assert set(hits_by_line.keys()) == {1, 3}
    h1 = hits_by_line[1]
    assert h1.address == 0x1000
    assert h1.length == len(b"FW_REV_2026")
    assert h1.matched_bytes == b"FW_REV_2026"
    assert h1.has_overlap is False

    h3 = hits_by_line[3]
    assert h3.address == 0x3000
    assert h3.has_overlap is True

    summary_gap = next(s for s in res.rule_summaries if s.line_number == 2)
    assert summary_gap.hit_count == 0
    assert summary_gap.status_code == "NO_MATCH"


def test_r_fplg_019_glob_linear_and_adversarial(tmp_path: Path) -> None:
    """R-FPLG-019/2: glob matches cross-record runs linearly, rejects non-printable/gap bridges, survives adversarial pattern."""
    engine = _engine()
    query = _query()
    lines = [
        _srec("S0", 0x0000, b"GLB"),
        *_make_s19_records_for_bytes(0x1000, b"a" * 120),
        _srec("S1", 0x2000, b"FW_REV_"),
        _srec("S1", 0x2007, b"2026_OK"),
        _srec("S1", 0x3000, b"ver[1].0A"),
        _srec("S1", 0x3020, b"ver1x0A"),
        _srec("S1", 0x4000, b"AA\x00BB"),
        _srec("S1", 0x5000, b"GAP1"),
        _srec("S1", 0x5010, b"GAP2"),
        _srec("S9", 0x0000),
    ]
    snap = _load_valid_snapshot(_write_lines(tmp_path / "glob.s19", lines))
    spec = query.parse_query_lines(
        "g:a*a*a*a*a*b\n"
        "g:fw_*_ok\n"
        "g:ver[1].0?\n"
        "g:AA*BB\n"
        "g:GAP1*GAP2"
    )
    assert all(line.error is None for line in spec.lines)
    res = engine.run_query_list(snap, spec)

    by_line: dict[int, list[Any]] = {}
    for hit in res.hits:
        by_line.setdefault(hit.rule_line, []).append(hit)
    summaries = {s.line_number: s for s in res.rule_summaries}

    assert by_line.get(1, []) == [] and summaries[1].status_code == "NO_MATCH"
    assert len(by_line[2]) == 1
    assert by_line[2][0].address == 0x2000
    assert by_line[2][0].matched_bytes == b"FW_REV_2026_OK"

    assert len(by_line[3]) == 1
    assert by_line[3][0].address == 0x3000
    assert by_line[3][0].matched_bytes == b"ver[1].0A"

    assert by_line.get(4, []) == [] and summaries[4].status_code == "NO_MATCH"
    assert by_line.get(5, []) == [] and summaries[5].status_code == "NO_MATCH"


def test_r_fplg_019_regex_case_and_boundaries(tmp_path: Path) -> None:
    """R-FPLG-019/3: re: is case-insensitive, re!: is case-sensitive, neither bridges gaps or null bytes."""
    engine = _engine()
    query = _query()
    lines = [
        _srec("S0", 0x0000, b"REX"),
        _srec("S1", 0x1000, b"PN_"),
        _srec("S1", 0x1003, b"6125"),
        _srec("S1", 0x2000, b"ALPHA\x00OMEGA"),
        _srec("S1", 0x3000, b"SEG_A"),
        _srec("S1", 0x3010, b"SEG_B"),
        _srec("S9", 0x0000),
    ]
    snap = _load_valid_snapshot(_write_lines(tmp_path / "regex.s19", lines))
    spec = query.parse_query_lines(
        "r:pn_[0-9]{4}\n"
        "r!:PN_[0-9]{4}\n"
        "r!:pn_[0-9]{4}\n"
        "r:ALPHA.*OMEGA\n"
        "r:SEG_A.*SEG_B"
    )
    assert all(line.error is None for line in spec.lines)
    res = engine.run_query_list(snap, spec)

    by_line: dict[int, list[Any]] = {}
    for hit in res.hits:
        by_line.setdefault(hit.rule_line, []).append(hit)
    summaries = {s.line_number: s for s in res.rule_summaries}

    assert len(by_line[1]) == 1 and by_line[1][0].address == 0x1000
    assert len(by_line[2]) == 1 and by_line[2][0].address == 0x1000
    assert by_line.get(3, []) == [] and summaries[3].status_code == "NO_MATCH"
    assert by_line.get(4, []) == [] and summaries[4].status_code == "NO_MATCH"
    assert by_line.get(5, []) == [] and summaries[5].status_code == "NO_MATCH"


def test_r_fplg_019_regex_skips_zero_length_matches(tmp_path: Path) -> None:
    """R-FPLG-019/4: regex r:a* skips zero-length matches and returns only non-empty hits."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "zero_len.s19",
            [_srec("S0", 0x0000, b"ZL"), _srec("S1", 0x1000, b"XYZaaW"), _srec("S9", 0x0000)],
        )
    )
    spec = query.parse_query_lines("r:a*")
    assert spec.lines[0].error is None
    res = engine.run_query_list(snap, spec)

    assert len(res.hits) == 1
    hit = res.hits[0]
    assert hit.length == 2
    assert hit.address == 0x1003
    assert hit.matched_bytes == b"aa"
    assert all(h.length >= 1 and len(h.matched_bytes) >= 1 for h in res.hits)


def test_r_fplg_019_match_bytes_capped_at_128(tmp_path: Path) -> None:
    """R-FPLG-019/5: long matches cap matched_bytes at MAX_MATCH_BYTES (128) while keeping true length."""
    engine = _engine()
    query = _query()
    assert engine.MAX_MATCH_BYTES == 128
    regex_payload = b"X" + (b"a" * 198) + b"W"
    txt_payload = b"B" * 150
    lines = [
        _srec("S0", 0x0000, b"CAP"),
        *_make_s19_records_for_bytes(0x1000, regex_payload),
        *_make_s19_records_for_bytes(0x2000, txt_payload),
        _srec("S9", 0x0000),
    ]
    snap = _load_valid_snapshot(_write_lines(tmp_path / "cap128.s19", lines))
    spec = query.parse_query_lines(f"r:X.*W\n{'B' * 150}")
    assert all(line.error is None for line in spec.lines)
    res = engine.run_query_list(snap, spec)

    by_line = {h.rule_line: h for h in res.hits}
    assert set(by_line.keys()) == {1, 2}

    assert by_line[1].length == len(regex_payload)
    assert len(by_line[1].matched_bytes) == engine.MAX_MATCH_BYTES
    assert by_line[1].matched_bytes == regex_payload[: engine.MAX_MATCH_BYTES]

    assert by_line[2].length == len(txt_payload)
    assert len(by_line[2].matched_bytes) == engine.MAX_MATCH_BYTES
    assert by_line[2].matched_bytes == txt_payload[: engine.MAX_MATCH_BYTES]


# ---------------------------------------------------------------------------
# R-FPLG-020: hex: search with ?? wildcards
# ---------------------------------------------------------------------------


def test_r_fplg_020_hex_cross_record_exact(tmp_path: Path) -> None:
    """R-FPLG-020/1: exact hex: pattern matches across adjacent record boundaries."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "hex_cross.s19",
            [
                _srec("S0", 0x0000, b"HEX"),
                _srec("S1", 0x1000, b"\x00\xDE\xAD"),
                _srec("S1", 0x1003, b"\xBE\xEF\x99"),
                _srec("S9", 0x0000),
            ],
        )
    )
    spec = query.parse_query_lines("h:DE AD BE EF")
    res = engine.run_query_list(snap, spec)

    assert len(res.hits) == 1
    assert res.hits[0].address == 0x1001
    assert res.hits[0].length == 4
    assert res.hits[0].matched_bytes == b"\xDE\xAD\xBE\xEF"


def test_r_fplg_020_hex_wildcards(tmp_path: Path) -> None:
    """R-FPLG-020/2: hex: with ?? wildcards matches varying bytes across record boundaries."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "hex_wild.s19",
            [
                _srec("S0", 0x0000, b"HW"),
                _srec("S1", 0x1000, b"\xDE\x11"),
                _srec("S1", 0x1002, b"\xBE\x22"),
                _srec("S1", 0x1010, b"\xDE\x99\xBE\x00"),
                _srec("S1", 0x1020, b"\xDE\x99\xBA\x00"),
                _srec("S9", 0x0000),
            ],
        )
    )
    spec = query.parse_query_lines("h:DE ?? BE ??")
    res = engine.run_query_list(snap, spec)

    addrs = [h.address for h in res.hits]
    assert addrs == [0x1000, 0x1010]
    assert res.hits[0].matched_bytes == b"\xDE\x11\xBE\x22"
    assert res.hits[1].matched_bytes == b"\xDE\x99\xBE\x00"


def test_r_fplg_020_hex_never_bridges_gap(tmp_path: Path) -> None:
    """R-FPLG-020/3: hex: patterns never match across a memory gap, even with ?? wildcards."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "hex_gap.s19",
            [
                _srec("S0", 0x0000, b"HG"),
                _srec("S1", 0x2000, b"\xAA\xBB"),
                _srec("S1", 0x2004, b"\xCC\xDD"),
                _srec("S9", 0x0000),
            ],
        )
    )
    spec = query.parse_query_lines("h:AA BB CC DD\nh:AA BB ?? ?? CC DD")
    assert all(line.error is None for line in spec.lines)
    res = engine.run_query_list(snap, spec)
    assert res.hits == ()
    assert res.total_hits == 0
    assert all(s.status_code == "NO_MATCH" for s in res.rule_summaries)


# ---------------------------------------------------------------------------
# R-FPLG-021: Hit caps and addr:/a2l: continuation after hit saturation
# ---------------------------------------------------------------------------


def test_r_fplg_021_exact_per_rule_cap_not_truncated(tmp_path: Path) -> None:
    """R-FPLG-021/1: exact-cap hit count (5 and default 200) does not set truncated."""
    engine = _engine()
    query = _query()
    assert engine.MAX_HITS_PER_RULE == 200
    payload = b"Q" * 200 + b"\x00" + (b"MK." * 5)
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "exact_cap.s19",
            [_srec("S0", 0x0000, b"EC"), *_make_s19_records_for_bytes(0x1000, payload), _srec("S9", 0x0000)],
        )
    )

    res_small = engine.run_query_list(snap, query.parse_query_lines("MK"), max_hits_per_rule=5)
    assert res_small.total_hits == 5
    assert res_small.truncated is False
    assert res_small.rule_summaries[0].hit_count == 5
    assert res_small.rule_summaries[0].truncated is False
    assert res_small.rule_summaries[0].status_code == "OK"

    res_default = engine.run_query_list(snap, query.parse_query_lines("Q"))
    assert res_default.total_hits == 200
    assert res_default.truncated is False
    assert res_default.rule_summaries[0].hit_count == 200
    assert res_default.rule_summaries[0].truncated is False
    assert res_default.rule_summaries[0].status_code == "OK"


def test_r_fplg_021_per_rule_cap_plus_one_truncated(tmp_path: Path) -> None:
    """R-FPLG-021/2: cap + 1 matches (6 and default 201) stop at cap and mark truncation."""
    engine = _engine()
    query = _query()
    payload = b"Q" * 201 + b"\x00" + (b"MK." * 6)
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "over_cap.s19",
            [_srec("S0", 0x0000, b"OC"), *_make_s19_records_for_bytes(0x1000, payload), _srec("S9", 0x0000)],
        )
    )

    res_small = engine.run_query_list(snap, query.parse_query_lines("MK"), max_hits_per_rule=5)
    assert res_small.total_hits == 5
    assert len(res_small.hits) == 5
    assert res_small.truncated is True
    assert res_small.rule_summaries[0].truncated is True
    assert res_small.rule_summaries[0].status_code == "TRUNCATED"

    res_default = engine.run_query_list(snap, query.parse_query_lines("Q"))
    assert res_default.total_hits == 200
    assert len(res_default.hits) == 200
    assert res_default.truncated is True
    assert res_default.rule_summaries[0].truncated is True
    assert res_default.rule_summaries[0].status_code == "TRUNCATED"


def test_r_fplg_021_total_cap_saturation_keeps_addr_and_a2l(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-021/3: exact total cap vs cap+1 saturation still executes trailing addr: and a2l: rules."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    query = _query()
    assert engine.MAX_TOTAL_HITS == 1000

    # Combine A2L backing bytes at 0x8000 with search tokens at 0x1000
    a2l_s19 = _make_a2l_backing_s19(tmp_path)
    base_lines = [ln for ln in a2l_s19.read_text(encoding="utf-8").splitlines() if not ln.startswith("S9")]
    search_blob = (b"AA." * 4) + (b"BB." * 4) + (b"CC." * 3)
    combined_path = _write_lines(
        tmp_path / "sat_combined.s19",
        [*base_lines, *_make_s19_records_for_bytes(0x1000, search_blob), _srec("S9", 0x0000)],
    )
    snap = _load_valid_snapshot(combined_path)

    a2l_path = tmp_path / "sat.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(), encoding="utf-8")
    a2l_res = engine.load_a2l_index(a2l_path, snap)
    assert a2l_res.error is None and a2l_res.index is not None

    # Exact total cap (4 + 4 == 8) -> NOT truncated
    exact_res = engine.run_query_list(
        snap, query.parse_query_lines("AA\nBB"), max_hits_per_rule=10, max_total_hits=8
    )
    assert exact_res.total_hits == 8
    assert exact_res.truncated is False

    # Cap + 1 saturation (4 + 4 + 3 > 8) with trailing addr: and a2l:
    sat_spec = query.parse_query_lines("AA\nBB\nCC\n0x8000 # cal_pin\na:Eng_SpeedMax")
    sat_res = engine.run_query_list(
        snap,
        sat_spec,
        a2l_index=a2l_res.index,
        max_hits_per_rule=10,
        max_total_hits=8,
    )
    assert sat_res.total_hits == 8
    assert len(sat_res.hits) == 8
    assert sat_res.truncated is True

    summaries = {s.line_number: s for s in sat_res.rule_summaries}
    assert summaries[3].hit_count == 0
    assert summaries[3].truncated is True
    assert summaries[3].status_code == "TRUNCATED"

    # Trailing addr: and a2l: rules MUST still execute after search-hit saturation
    assert summaries[4].region_count == 1
    assert summaries[4].status_code == "OK"
    assert summaries[5].region_count == 1
    assert summaries[5].status_code == "OK"
    assert 0x8000 in sat_res.pinned_addresses
    assert any(r.source_kind == "addr" and r.target_addr == 0x8000 for r in sat_res.nearby_regions)
    assert any(
        r.source_kind == "a2l" and r.a2l_symbol is not None and r.a2l_symbol.name == "Eng_SpeedMax"
        for r in sat_res.nearby_regions
    )


# ---------------------------------------------------------------------------
# R-FPLG-022: Flash Heatmap bins (non-empty)
# ---------------------------------------------------------------------------


def test_r_fplg_022_heatmap_multi_segment_metrics(tmp_path: Path) -> None:
    """R-FPLG-022/1: multi-segment heatmap records exact byte counts, density, hits, pins, and overlaps."""
    engine = _engine()
    query = _query()
    seg1 = b"MARK" + (b"\x01" * 0x3C)  # 0x1000..0x1040 (64 bytes)
    seg2 = b"TAIL" + (b"\x02" * 0x3C)  # 0x10C0..0x1100 (64 bytes), gap 0x1040..0x10C0
    lines = [
        _srec("S0", 0x0000, b"HM"),
        *_make_s19_records_for_bytes(0x1000, seg1),
        _srec("S1", 0x1010, b"\xFF"),  # overlap inside seg1
        *_make_s19_records_for_bytes(0x10C0, seg2),
        _srec("S9", 0x0000),
    ]
    snap = _load_valid_snapshot(_write_lines(tmp_path / "hm.s19", lines))
    run = engine.run_query_list(snap, query.parse_query_lines("MARK\nTAIL"), heatmap_width=16)

    pins = (0x1000, 0x10C4)
    bins = engine.build_heatmap_bins(snap, hits=run.hits, pinned_addresses=pins, width=16)

    assert len(bins) == 16
    assert [b.index for b in bins] == list(range(16))
    assert bins[0].start_addr == snap.min_addr
    assert bins[-1].end_addr == snap.max_addr + 1
    assert sum(b.byte_count for b in bins) == snap.byte_count
    assert sum(b.hit_count for b in bins) == len(run.hits)
    assert sum(b.pin_count for b in bins) == len(pins)

    # Gap bins in middle have 0 bytes, 0.0 density, no overlap
    gap_bins = [b for b in bins if b.start_addr >= 0x1040 and b.end_addr <= 0x10C0]
    assert len(gap_bins) >= 1
    for b in gap_bins:
        assert b.byte_count == 0
        assert b.density == 0.0
        assert b.has_overlap is False

    # Populated bins have 0.0 < density <= 1.0
    for b in bins:
        assert 0.0 <= b.density <= 1.0
        if b.byte_count > 0:
            assert b.density > 0.0

    # Overlap bin containing 0x1010 has has_overlap=True; others False
    overlap_bins = [b for b in bins if b.start_addr <= 0x1010 < b.end_addr]
    assert len(overlap_bins) == 1
    assert overlap_bins[0].has_overlap is True
    for b in bins:
        if b is not overlap_bins[0]:
            assert b.has_overlap is False

    # Each hit and pin lands in its exact containing bin
    for hit in run.hits:
        containing = [b for b in bins if b.start_addr <= hit.address < b.end_addr]
        assert len(containing) == 1 and containing[0].hit_count >= 1
    for pin in pins:
        containing = [b for b in bins if b.start_addr <= pin < b.end_addr]
        assert len(containing) == 1 and containing[0].pin_count >= 1


def test_r_fplg_022_heatmap_width_clamping(tmp_path: Path) -> None:
    """R-FPLG-022/2: heatmap width clamps to MIN_HEATMAP_BINS (8) and MAX_HEATMAP_BINS (256)."""
    engine = _engine()
    assert engine.MIN_HEATMAP_BINS == 8
    assert engine.MAX_HEATMAP_BINS == 256
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "hm_clamp.s19",
            [_srec("S0", 0x0000, b"C"), *_make_s19_records_for_bytes(0x1000, b"\x55" * 300), _srec("S9", 0x0000)],
        )
    )
    assert len(engine.build_heatmap_bins(snap, width=0)) == 8
    assert len(engine.build_heatmap_bins(snap, width=-5)) == 8
    assert len(engine.build_heatmap_bins(snap, width=3)) == 8
    assert len(engine.build_heatmap_bins(snap, width=512)) == 256


def test_r_fplg_022_heatmap_single_byte_alignment(tmp_path: Path) -> None:
    """R-FPLG-022/3: single-byte image maps byte, hit, and pin into the exact same bin."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "single_byte.s19",
            [_srec("S0", 0x0000, b"1B"), _srec("S1", 0x8000, b"Z"), _srec("S9", 0x0000)],
        )
    )
    assert snap.min_addr == 0x8000 and snap.max_addr == 0x8000

    run = engine.run_query_list(snap, query.parse_query_lines("Z\n0x8000"), heatmap_width=16)
    assert len(run.hits) == 1
    assert 0x8000 in run.pinned_addresses
    bins = run.heatmap_bins
    assert len(bins) == 16

    byte_bins = [b for b in bins if b.byte_count > 0]
    hit_bins = [b for b in bins if b.hit_count > 0]
    pin_bins = [b for b in bins if b.pin_count > 0]
    assert len(byte_bins) == 1
    assert hit_bins == byte_bins
    assert pin_bins == byte_bins
    assert byte_bins[0].byte_count == 1
    assert byte_bins[0].hit_count == 1
    assert byte_bins[0].pin_count == 1
    assert byte_bins[0].density == pytest.approx(1.0)


def test_r_fplg_022_heatmap_out_of_range_pins_safe(tmp_path: Path) -> None:
    """R-FPLG-022/4: out-of-range pins are skipped safely without crashing or distorting counts."""
    engine = _engine()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "hm_oor.s19",
            [_srec("S0", 0x0000, b"OOR"), _srec("S1", 0x1000, b"ABCDEFGH"), _srec("S9", 0x0000)],
        )
    )
    pins = (-1, 0x0000, 0x0FFF, 0x1000, 0x1008, 0x9999, 0xFFFFFFFF)
    bins = engine.build_heatmap_bins(snap, pinned_addresses=pins, width=8)
    assert len(bins) == 8
    assert sum(b.pin_count for b in bins) == 1


# ---------------------------------------------------------------------------
# R-FPLG-023: Empty image snapshot (0 decoded bytes)
# ---------------------------------------------------------------------------


def test_r_fplg_023_empty_image_heatmap_empty(tmp_path: Path) -> None:
    """R-FPLG-023/1: zero-byte S19 and HEX snapshots return empty heatmap tuple with no ZeroDivisionError."""
    engine = _engine()
    empty_s19 = _write_lines(tmp_path / "empty.s19", [_srec("S0", 0x0000, b"EMPTY"), _srec("S9", 0x0000)])
    empty_hex = _write_lines(tmp_path / "empty.hex", [_ihex(0x01, 0x0000)])

    for path in (empty_s19, empty_hex):
        snap = _load_valid_snapshot(path)
        assert snap.byte_count == 0
        assert snap.min_addr is None
        assert snap.max_addr is None
        assert snap.ranges == ()
        assert snap.segments == ()
        assert snap.contiguous_runs == ()
        assert snap.head_sample == ()
        assert engine.build_heatmap_bins(snap, width=64) == ()


def test_r_fplg_023_empty_image_query_and_ascii(tmp_path: Path) -> None:
    """R-FPLG-023/2: run_query_list and extract_top_ascii handle zero-byte snapshots cleanly."""
    engine = _engine()
    query = _query()
    empty_s19 = _write_lines(tmp_path / "empty_q.s19", [_srec("S0", 0x0000, b"E"), _srec("S9", 0x0000)])
    snap = _load_valid_snapshot(empty_s19)

    assert engine.extract_top_ascii(snap) == ()

    spec = query.parse_query_lines("boot\ng:a*\nr:abc\nh:AA BB\n0x1000")
    res = engine.run_query_list(snap, spec)
    assert res.hits == ()
    assert res.total_hits == 0
    assert res.heatmap_bins == ()
    assert len(res.nearby_regions) == 1
    assert res.nearby_regions[0].status == "GAP"


# ---------------------------------------------------------------------------
# R-FPLG-024: extract_top_ascii
# ---------------------------------------------------------------------------


def test_r_fplg_024_min_len_clamp_and_filter(tmp_path: Path) -> None:
    """R-FPLG-024/1: min_len filters short runs and clamps <= 0 to 1."""
    engine = _engine()
    raw = b"\x00Z\x00ABCD\x00ABCDE\x00"
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "ascii_min.s19",
            [_srec("S0", 0x0000, b"M"), _srec("S1", 0x1000, raw), _srec("S9", 0x0000)],
        )
    )

    filtered = engine.extract_top_ascii(snap, min_len=5, limit=10)
    assert [s.text for s in filtered] == ["ABCDE"]

    clamped_zero = engine.extract_top_ascii(snap, min_len=0, limit=10)
    clamped_neg = engine.extract_top_ascii(snap, min_len=-4, limit=10)
    assert {s.text for s in clamped_zero} == {"Z", "ABCD", "ABCDE"}
    assert clamped_neg == clamped_zero


def test_r_fplg_024_limit_clamp(tmp_path: Path) -> None:
    """R-FPLG-024/2: limit <= 0 clamps to 0 returning () and positive limit caps count."""
    engine = _engine()
    raw = b"ALPHA_01\x00BETA_02\x00GAMMA_03\x00DELTA_04"
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "ascii_lim.s19",
            [_srec("S0", 0x0000, b"L"), *_make_s19_records_for_bytes(0x1000, raw), _srec("S9", 0x0000)],
        )
    )
    assert engine.extract_top_ascii(snap, min_len=4, limit=0) == ()
    assert engine.extract_top_ascii(snap, min_len=4, limit=-3) == ()
    assert len(engine.extract_top_ascii(snap, min_len=4, limit=2)) == 2


def test_r_fplg_024_max_len_cap_and_length_invariant(tmp_path: Path) -> None:
    """R-FPLG-024/3: runs longer than 64 chars are capped at MAX_TOP_ASCII_LEN with length == len(text)."""
    engine = _engine()
    assert engine.MAX_TOP_ASCII_LEN == 64
    long_bytes = b"K" * 100
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "ascii_cap.s19",
            [_srec("S0", 0x0000, b"C"), *_make_s19_records_for_bytes(0x1000, long_bytes), _srec("S9", 0x0000)],
        )
    )
    res = engine.extract_top_ascii(snap, min_len=4, limit=4)
    assert len(res) == 1
    assert res[0].address == 0x1000
    assert len(res[0].text) == 64
    assert res[0].length == len(res[0].text) == 64
    assert res[0].text == "K" * 64


def test_r_fplg_024_deterministic_order_and_gap_boundary(tmp_path: Path) -> None:
    """R-FPLG-024/4: ordering is deterministic (alnum preference + lower-address tie-break) and respects gaps."""
    engine = _engine()
    lines = [
        _srec("S0", 0x0000, b"ORD"),
        _srec("S1", 0x1000, b"--------"),
        _srec("S1", 0x1020, b"TOKEN_AA"),
        _srec("S1", 0x1040, b"TOKEN_BB"),
        _srec("S1", 0x2000, b"LEFT"),
        _srec("S1", 0x2010, b"RGHT"),
        _srec("S9", 0x0000),
    ]
    snap = _load_valid_snapshot(_write_lines(tmp_path / "ascii_ord.s19", lines))

    first = engine.extract_top_ascii(snap, min_len=4, limit=10)
    second = engine.extract_top_ascii(snap, min_len=4, limit=10)
    assert first == second

    texts = [s.text for s in first]
    assert "LEFTRGHT" not in texts
    # Equal-quality tokens tie-break by lower address first
    assert texts.index("TOKEN_AA") < texts.index("TOKEN_BB")
    # Alphanumeric runs rank ahead of punctuation-only run of same length
    assert texts.index("TOKEN_AA") < texts.index("--------")


# ---------------------------------------------------------------------------
# R-FPLG-025: extract_nearby_region
# ---------------------------------------------------------------------------


def test_r_fplg_025_status_alignment_and_radius_clamp(tmp_path: Path) -> None:
    """R-FPLG-025/1: OK/GAP/OVERLAP (precedence over GAP), 16-byte alignment, and radius 0..256 clamp."""
    engine = _engine()
    assert engine.MAX_NEARBY_RADIUS == 256
    lines = [
        _srec("S0", 0x0000, b"NR"),
        *_make_s19_records_for_bytes(0x8000, bytes(range(0x20))),
        _srec("S1", 0x8010, b"\xAA"),  # overlap at 0x8010; gap starts at 0x8020
        _srec("S9", 0x0000),
    ]
    snap = _load_valid_snapshot(_write_lines(tmp_path / "nearby.s19", lines))

    ok_reg = engine.extract_nearby_region(snap, 0x8008, target_len=4, radius=32)
    assert ok_reg.status == "OK"
    assert ok_reg.radius == 32
    assert ok_reg.window_start == 0x7FE0
    assert ok_reg.window_start % 16 == 0
    assert ok_reg.window_end % 16 == 0
    assert len(ok_reg.cells) == ok_reg.window_end - ok_reg.window_start

    gap_reg = engine.extract_nearby_region(snap, 0x801E, target_len=4, radius=16)
    assert gap_reg.status == "GAP"

    ovl_reg = engine.extract_nearby_region(snap, 0x8010, target_len=2, radius=16)
    assert ovl_reg.status == "OVERLAP"

    # OVERLAP takes precedence over GAP when full span has both
    ovl_and_gap = engine.extract_nearby_region(snap, 0x8010, target_len=0x14, radius=16)
    assert ovl_and_gap.status == "OVERLAP"

    # Radius clamping and target_len >= 1 clamp
    low_rad = engine.extract_nearby_region(snap, 0x8008, target_len=0, radius=-20)
    assert low_rad.radius == 0
    assert low_rad.target_len == 1

    high_rad = engine.extract_nearby_region(snap, 0x8008, target_len=1, radius=999)
    assert high_rad.radius == engine.MAX_NEARBY_RADIUS


def test_r_fplg_025_32bit_boundary_and_out_of_range(tmp_path: Path) -> None:
    """R-FPLG-025/2: 0xFFFFFFFF has window_end == 0x100000000; out-of-32-bit target returns GAP with empty cells."""
    engine = _engine()
    assert engine.ADDR_EXCLUSIVE_LIMIT == 0x100000000
    lines = [
        _srec("S0", 0x0000, b"HI"),
        _srec("S3", 0xFFFFFFF0, bytes(range(0x10))),
        _srec("S7", 0x00000000),
    ]
    snap = _load_valid_snapshot(_write_lines(tmp_path / "top32.s19", lines))

    reg_last = engine.extract_nearby_region(snap, 0xFFFFFFFF, target_len=1, radius=16)
    assert reg_last.status == "OK"
    assert reg_last.window_end == 0x100000000
    assert reg_last.cells[-1].address == 0xFFFFFFFF
    assert reg_last.cells[-1].value == 0x0F
    assert reg_last.cells[-1].is_target is True

    reg_past = engine.extract_nearby_region(snap, 0xFFFFFFFF, target_len=2, radius=16)
    assert reg_past.window_end == 0x100000000
    assert reg_past.status == "GAP"

    for bad_addr in (-1, 0x100000000, 0x1_0000_0010):
        oor = engine.extract_nearby_region(snap, bad_addr, target_len=1, radius=16)
        assert oor.status == "GAP"
        assert oor.cells == ()


def test_r_fplg_025_large_span_display_cap_and_full_status(tmp_path: Path) -> None:
    """R-FPLG-025/3: 1 MiB target_len caps cells while classifying full-span OVERLAP, GAP, and OK."""
    engine = _engine()
    assert engine.MAX_NEARBY_TARGET_DISPLAY_BYTES == 64
    lines = [
        _srec("S0", 0x0000, b"BIG"),
        *_make_s19_records_for_bytes(0x00100000, b"\x55" * 128),
        _srec("S3", 0x00180000, b"\xAA"),
        _srec("S3", 0x00180000, b"\xBB"),  # overlap 512 KiB into the 1 MiB span
        _srec("S7", 0x00000000),
    ]
    snap = _load_valid_snapshot(_write_lines(tmp_path / "big_span.s19", lines))

    radius = 16
    max_expected_cells = engine.MAX_NEARBY_TARGET_DISPLAY_BYTES + 2 * radius + 32

    reg_ovl = engine.extract_nearby_region(snap, 0x00100000, target_len=1024 * 1024, radius=radius)
    assert reg_ovl.target_len == 1024 * 1024
    assert len(reg_ovl.cells) <= max_expected_cells
    assert reg_ovl.status == "OVERLAP"

    reg_gap = engine.extract_nearby_region(snap, 0x00100000, target_len=256, radius=radius)
    assert reg_gap.target_len == 256
    assert len(reg_gap.cells) <= max_expected_cells
    assert reg_gap.status == "GAP"

    reg_ok = engine.extract_nearby_region(snap, 0x00100000, target_len=100, radius=radius)
    assert reg_ok.target_len == 100
    assert len(reg_ok.cells) <= max_expected_cells
    assert reg_ok.status == "OK"


def test_r_fplg_025_byte_classes_and_safe_gap_style(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-025/4: NearbyByte sets theme-neutral byte_class and empty byte_style on None without calling hex style."""
    engine = _engine()
    sample = bytes([0x00, 0xFF, 0x41, 0x07, 0x7F, 0xAB])
    lines = [
        _srec("S0", 0x0000, b"BC"),
        _srec("S1", 0x1000, sample),
        _srec("S1", 0x1002, b"\x41"),  # overlap on 0x1002
        _srec("S9", 0x0000),
    ]
    snap = _load_valid_snapshot(_write_lines(tmp_path / "byte_cls.s19", lines))

    real_style = engine._hex_byte_style
    called_values: list[Any] = []

    def _guarded_style(value: Any) -> str:
        assert value is not None, "_hex_byte_style must never be called with None"
        called_values.append(value)
        return real_style(value)

    monkeypatch.setattr(engine, "_hex_byte_style", _guarded_style)

    region = engine.extract_nearby_region(snap, 0x1000, target_len=len(sample), radius=0)
    by_addr = {cell.address: cell for cell in region.cells}

    assert by_addr[0x1000].byte_class == "zero" and by_addr[0x1000].value == 0x00
    assert by_addr[0x1001].byte_class == "ff" and by_addr[0x1001].value == 0xFF
    assert by_addr[0x1002].byte_class == "ascii" and by_addr[0x1002].is_overlap is True
    assert by_addr[0x1003].byte_class == "ctrl" and by_addr[0x1003].value == 0x07
    assert by_addr[0x1004].byte_class == "ctrl" and by_addr[0x1004].value == 0x7F
    assert by_addr[0x1005].byte_class == "high" and by_addr[0x1005].value == 0xAB

    for addr in range(0x1000, 0x1006):
        assert by_addr[addr].is_target is True
        assert isinstance(by_addr[addr].byte_style, str)

    gap_cell = by_addr[0x1006]
    assert gap_cell.value is None
    assert gap_cell.byte_class == "gap"
    assert gap_cell.byte_style == ""
    assert gap_cell.is_target is False
    assert gap_cell.is_overlap is False
    assert len(called_values) == len(sample)
    assert None not in called_values


def test_r_fplg_025_source_kind_hit(tmp_path: Path) -> None:
    """R-FPLG-025/5: extract_nearby_region supports source_kind='hit' with rule_line and label."""
    engine = _engine()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "hit_kind.s19",
            [_srec("S0", 0x0000, b"HK"), _srec("S1", 0x1000, b"BOOT_OK"), _srec("S9", 0x0000)],
        )
    )
    region = engine.extract_nearby_region(
        snap, 0x1000, target_len=7, radius=16, rule_line=3, source_kind="hit", label="boot_hit"
    )
    assert region.source_kind == "hit"
    assert region.rule_line == 3
    assert region.label == "boot_hit"
    assert region.status == "OK"


# ---------------------------------------------------------------------------
# R-FPLG-026: addr: / 0x rule evaluation
# ---------------------------------------------------------------------------


def test_r_fplg_026_addr_labeled_pin_and_region(tmp_path: Path) -> None:
    """R-FPLG-026/1: labeled 0x rule pins address on heatmap and emits labeled NearbyRegion."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "addr_lbl.s19",
            [_srec("S0", 0x0000, b"AD"), _srec("S1", 0x1000, bytes(range(16))), _srec("S9", 0x0000)],
        )
    )
    res = engine.run_query_list(snap, query.parse_query_lines("0x1008 # CalEntry"))

    assert 0x1008 in res.pinned_addresses
    assert sum(b.pin_count for b in res.heatmap_bins) == 1
    assert len(res.nearby_regions) == 1
    reg = res.nearby_regions[0]
    assert reg.source_kind == "addr"
    assert reg.target_addr == 0x1008
    assert reg.label == "CalEntry"
    assert reg.status == "OK"
    assert res.rule_summaries[0].region_count == 1
    assert res.rule_summaries[0].status_code == "OK"


def test_r_fplg_026_addr_unlabeled_hex_label(tmp_path: Path) -> None:
    """R-FPLG-026/2: unlabeled addr: rule pins address and formats hex address as card label."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "addr_unlbl.s19",
            [_srec("S0", 0x0000, b"AU"), _srec("S1", 0x1000, bytes(range(32))), _srec("S9", 0x0000)],
        )
    )
    res = engine.run_query_list(snap, query.parse_query_lines("addr:0x1010"))

    assert 0x1010 in res.pinned_addresses
    assert len(res.nearby_regions) == 1
    reg = res.nearby_regions[0]
    assert reg.source_kind == "addr"
    assert reg.target_addr == 0x1010
    assert reg.label.lower().startswith("0x")
    assert int(reg.label, 16) == 0x1010


# ---------------------------------------------------------------------------
# R-FPLG-027: load_a2l_index (parse, read-only cache, cache hit, OSError fallback, overlap)
# ---------------------------------------------------------------------------


def test_r_fplg_027_a2l_parse_enrichment_and_readonly_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-027/1: real A2L parse enriches tags, normalizes unit & byte_size, and never writes cache."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    from s19_app.tui import a2l_cache

    def _forbid_store(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("load_a2l_index must be read-only and never call a2l_cache.store_entry")

    if hasattr(a2l_cache, "store_entry"):
        monkeypatch.setattr(a2l_cache, "store_entry", _forbid_store)

    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))
    a2l_path = tmp_path / "sample.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(), encoding="utf-8")

    res = engine.load_a2l_index(a2l_path, snap)
    assert res.error is None and res.index is not None
    idx = res.index
    assert idx.from_cache is False
    assert idx.path == a2l_path
    assert idx.file_size == a2l_path.stat().st_size
    assert idx.tag_count == len(idx.tags) >= 6

    # Deterministic sorting by (name.lower(), address if address is not None else -1)
    sort_keys = [(t.name.lower(), t.address if t.address is not None else -1) for t in idx.tags]
    assert sort_keys == sorted(sort_keys)

    by_name = {t.name: t for t in idx.tags}

    speed = by_name["Eng_SpeedMax"]
    assert speed.raw_available is True
    assert speed.raw_value != ""
    assert _extract_first_float(speed.physical_value) == pytest.approx(50.0)
    assert speed.unit == "rpm"  # falls back to compu_method_unit
    assert speed.value_outside_limits is False
    assert speed.overlap_conflict is False

    over_lim = by_name["Eng_OverLimit"]
    assert over_lim.raw_available is True
    assert over_lim.value_outside_limits is True

    mode = by_name["Eng_Mode"]
    assert mode.raw_available is True
    assert "ACTIVE" in mode.physical_value

    unknown = by_name["Cal_UnknownSize"]
    assert isinstance(unknown.byte_size, int)
    assert unknown.byte_size == 0


def test_r_fplg_027_a2l_cache_hit_rebuilds_conversion_maps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-027/2: cache hit (from_cache=True) rebuilds conversion maps without calling parse or store."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    from s19_app.tui import a2l_cache, a2l_parse

    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))
    a2l_path = tmp_path / "cached.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(), encoding="utf-8")

    # Baseline uncached result
    baseline = engine.load_a2l_index(a2l_path, snap)
    assert baseline.error is None and baseline.index is not None
    assert baseline.index.from_cache is False

    parsed = a2l_parse.parse_a2l_file(a2l_path)

    # Seed a real disk cache entry (which natively omits the 3 derived name maps).
    state = a2l_cache.cache_state()
    assert isinstance(state, a2l_cache.CacheOn), f"expected CacheOn in isolated tmp_path, got {state!r}"
    digest, _size, _mtime_ns = a2l_cache.content_digest(a2l_path)
    name = a2l_cache.entry_name(digest, state.fingerprint)
    stored_only = {
        "sections": parsed["sections"],
        "errors": parsed["errors"],
        "tags": parsed["tags"],
        "declared_spans": parsed.get("declared_spans", []),
    }
    store_res = a2l_cache.store_entry(state, name, digest, stored_only)
    assert store_res.outcome == "stored", f"failed to seed real a2l_cache entry: {store_res!r}"
    probe = a2l_cache.read_entry(state, name, digest)
    assert probe.outcome == "hit" and isinstance(probe.stored_parse, dict)
    assert "compu_methods_by_name" not in probe.stored_parse
    assert "record_layouts_by_name" not in probe.stored_parse
    assert "compu_tabs_by_name" not in probe.stored_parse

    if hasattr(a2l_cache, "store_entry"):
        monkeypatch.setattr(
            a2l_cache,
            "store_entry",
            lambda *_a, **_kw: (_ for _ in ()).throw(
                AssertionError("cache hit must never call a2l_cache.store_entry")
            ),
        )
    monkeypatch.setattr(
        a2l_parse,
        "parse_a2l_file",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("cache hit must not re-parse A2L file")
        ),
    )

    cached = engine.load_a2l_index(a2l_path, snap)
    assert cached.error is None and cached.index is not None
    assert cached.index.from_cache is True
    assert cached.index.tags == baseline.index.tags

    by_name = {t.name: t for t in cached.index.tags}
    assert _extract_first_float(by_name["Eng_SpeedMax"].physical_value) == pytest.approx(50.0)
    assert by_name["Eng_SpeedMax"].unit == "rpm"
    assert "ACTIVE" in by_name["Eng_Mode"].physical_value


def test_r_fplg_027_a2l_cache_oserror_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-027/3: cache OSError degrades transparently to parsing without writing cache."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    from s19_app.tui import a2l_cache

    def _raise_oserror(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("simulated cache read failure")

    monkeypatch.setattr(a2l_cache, "read_entry", _raise_oserror)
    if hasattr(a2l_cache, "store_entry"):
        monkeypatch.setattr(
            a2l_cache,
            "store_entry",
            lambda *_a, **_kw: (_ for _ in ()).throw(
                AssertionError("load_a2l_index must not write cache on OSError fallback")
            ),
        )

    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))
    a2l_path = tmp_path / "fallback.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(), encoding="utf-8")

    res = engine.load_a2l_index(a2l_path, snap)
    assert res.error is None and res.index is not None
    assert res.index.from_cache is False
    by_name = {t.name: t for t in res.index.tags}
    assert _extract_first_float(by_name["Eng_SpeedMax"].physical_value) == pytest.approx(50.0)
    assert by_name["Eng_SpeedMax"].unit == "rpm"


def test_r_fplg_027_a2l_true_overlap_conflict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-027/4: A2L tags intersecting snapshot.overlap_addresses report overlap_conflict=True."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path, with_overlap=True))
    assert 0x8004 in snap.overlap_addresses

    a2l_path = tmp_path / "overlap_tags.a2l"
    a2l_path.write_text(
        _build_synthetic_a2l_text(extra_tags=(("Cal_ExactOverlap", 0x8004),)),
        encoding="utf-8",
    )

    res = engine.load_a2l_index(a2l_path, snap)
    assert res.error is None and res.index is not None
    by_name = {t.name: t for t in res.index.tags}
    # Multi-byte tag at 0x8003..0x8005 hits overlap at 0x8004
    assert by_name["Cal_OverlapWord"].overlap_conflict is True
    # Single-byte tag directly at 0x8004 hits overlap
    assert by_name["Cal_ExactOverlap"].overlap_conflict is True
    # Clean tag at 0x8000 has no overlap conflict
    assert by_name["Eng_SpeedMax"].overlap_conflict is False


# ---------------------------------------------------------------------------
# R-FPLG-028: Hostile A2L paths
# ---------------------------------------------------------------------------


def test_r_fplg_028_missing_a2l_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R-FPLG-028/1: missing .a2l path returns structured error without raising."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))
    res = _engine().load_a2l_index(tmp_path / "missing.a2l", snap)
    assert res.index is None
    assert res.error


def test_r_fplg_028_symlink_a2l_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R-FPLG-028/2: symlink .a2l path is rejected without following link."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))
    real = tmp_path / "real.a2l"
    real.write_text(_build_synthetic_a2l_text(), encoding="utf-8")
    link = tmp_path / "link.a2l"
    os.symlink(real, link)

    res = _engine().load_a2l_index(link, snap)
    assert res.index is None
    assert res.error


def test_r_fplg_028_non_regular_a2l_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-028/3: directory and POSIX FIFO .a2l paths are rejected without hanging."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))

    dir_a2l = tmp_path / "dir.a2l"
    dir_a2l.mkdir()
    res_dir = engine.load_a2l_index(dir_a2l, snap)
    assert res_dir.index is None
    assert res_dir.error

    if hasattr(os, "mkfifo"):
        fifo_a2l = tmp_path / "pipe.a2l"
        os.mkfifo(fifo_a2l)
        res_fifo = engine.load_a2l_index(fifo_a2l, snap)
        assert res_fifo.index is None
        assert res_fifo.error


def test_r_fplg_028_oversized_a2l_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-028/4: .a2l exceeding max_bytes is rejected and default cap is 64 MiB."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    assert engine.MAX_A2L_FILE_BYTES == 67108864
    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))
    a2l_path = tmp_path / "big.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(), encoding="utf-8")
    assert a2l_path.stat().st_size > 128

    res = engine.load_a2l_index(a2l_path, snap, max_bytes=128)
    assert res.index is None
    assert res.error


def test_r_fplg_028_a2l_identity_change_and_read_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-028/5: .a2l identity change or OSError during parse returns structured error."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    from s19_app.tui import a2l_parse

    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))
    a2l_path = tmp_path / "io_fail.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(), encoding="utf-8")

    # 1) Read OSError inside parser
    with monkeypatch.context() as mp:
        mp.setattr(
            a2l_parse,
            "parse_a2l_file",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError("simulated read error")),
        )
        res_io = engine.load_a2l_index(a2l_path, snap)
    assert res_io.index is None
    assert res_io.error

    # 2) Inode identity change during load
    _patch_identity_mismatch(monkeypatch, a2l_path)
    res_toctou = engine.load_a2l_index(a2l_path, snap)
    assert res_toctou.index is None
    assert res_toctou.error


# ---------------------------------------------------------------------------
# R-FPLG-029: a2l: rule evaluation with attached A2L index
# ---------------------------------------------------------------------------


def test_r_fplg_029_a2l_glob_pin_and_symbol_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-029/1: a2l: glob matches case-insensitively, pins valid 32-bit addresses, populates a2l_symbol."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path, with_overlap=True))
    a2l_path = tmp_path / "query.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(), encoding="utf-8")
    idx_res = engine.load_a2l_index(a2l_path, snap)
    assert idx_res.error is None and idx_res.index is not None

    spec = query.parse_query_lines("a:eng_*\na:cal_overlap????")
    res = engine.run_query_list(snap, spec, a2l_index=idx_res.index)

    regions_by_name = {
        r.a2l_symbol.name: r for r in res.nearby_regions if r.source_kind == "a2l" and r.a2l_symbol
    }
    assert {"Eng_SpeedMax", "Eng_OverLimit", "Eng_TempWarn", "Eng_Mode", "Cal_OverlapWord"}.issubset(
        regions_by_name.keys()
    )

    speed_reg = regions_by_name["Eng_SpeedMax"]
    assert speed_reg.a2l_symbol is not None
    assert speed_reg.a2l_symbol.raw_value != ""
    assert _extract_first_float(speed_reg.a2l_symbol.physical_value) == pytest.approx(50.0)
    assert speed_reg.a2l_symbol.unit == "rpm"
    assert speed_reg.a2l_symbol.decode_type != ""
    assert speed_reg.a2l_symbol.value_outside_limits is False
    assert speed_reg.a2l_symbol.overlap_conflict is False
    assert 0x8000 in res.pinned_addresses

    over_reg = regions_by_name["Eng_OverLimit"]
    assert over_reg.a2l_symbol is not None and over_reg.a2l_symbol.value_outside_limits is True
    assert 0x8001 in res.pinned_addresses

    ovl_reg = regions_by_name["Cal_OverlapWord"]
    assert ovl_reg.a2l_symbol is not None and ovl_reg.a2l_symbol.overlap_conflict is True
    assert ovl_reg.status == "OVERLAP"
    assert 0x8003 in res.pinned_addresses
    assert sum(b.pin_count for b in res.heatmap_bins) >= 5


def test_r_fplg_029_a2l_no_match_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R-FPLG-029/2: unmatched a2l: glob with attached A2L index yields NO_MATCH."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))
    a2l_path = tmp_path / "nomatch.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(), encoding="utf-8")
    idx_res = engine.load_a2l_index(a2l_path, snap)
    assert idx_res.error is None and idx_res.index is not None

    res = engine.run_query_list(snap, query.parse_query_lines("a:NoSuchSymbol_*"), a2l_index=idx_res.index)
    assert res.nearby_regions == ()
    assert res.rule_summaries[0].region_count == 0
    assert res.rule_summaries[0].status_code == "NO_MATCH"


def test_r_fplg_029_a2l_per_rule_50_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R-FPLG-029/3: a2l: exact 50 matches do not truncate, while 60 matches cap at 50 with regions_truncated=True."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    query = _query()
    assert engine.MAX_A2L_MATCHES_PER_RULE == 50

    s19_path = _write_lines(
        tmp_path / "cap50.s19",
        [_srec("S0", 0x0000, b"C50"), *_make_s19_records_for_bytes(0x8000, bytes(range(128))), _srec("S9", 0x0000)],
    )
    snap = _load_valid_snapshot(s19_path)

    exact50_tags = [(f"Exact_{i:02d}", 0x8000 + i) for i in range(50)]
    over60_tags = [(f"Over_{i:02d}", 0x8000 + i) for i in range(60)]
    a2l_path = tmp_path / "cap50.a2l"
    a2l_path.write_text(
        _build_synthetic_a2l_text(extra_tags=(*exact50_tags, *over60_tags)),
        encoding="utf-8",
    )
    idx_res = engine.load_a2l_index(a2l_path, snap)
    assert idx_res.error is None and idx_res.index is not None

    res_exact = engine.run_query_list(snap, query.parse_query_lines("a:Exact_*"), a2l_index=idx_res.index)
    assert len(res_exact.nearby_regions) == 50
    assert res_exact.regions_truncated is False
    assert res_exact.rule_summaries[0].region_count == 50
    assert res_exact.rule_summaries[0].truncated is False
    assert res_exact.rule_summaries[0].status_code == "OK"

    res_over = engine.run_query_list(snap, query.parse_query_lines("a:Over_*"), a2l_index=idx_res.index)
    assert len(res_over.nearby_regions) == 50
    assert res_over.regions_truncated is True
    assert res_over.rule_summaries[0].region_count == 50
    assert res_over.rule_summaries[0].truncated is True
    assert res_over.rule_summaries[0].status_code == "TRUNCATED"


def test_r_fplg_029_global_nearby_region_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-029/4: global max_total_regions caps total nearby regions (tested at 5 and default 200)."""
    _isolate_a2l_cache(monkeypatch, tmp_path)
    engine = _engine()
    query = _query()
    assert engine.MAX_TOTAL_NEARBY_REGIONS == 200

    s19_path = _write_lines(
        tmp_path / "cap200.s19",
        [_srec("S0", 0x0000, b"200"), *_make_s19_records_for_bytes(0x8000, b"\x11" * 256), _srec("S9", 0x0000)],
    )
    snap = _load_valid_snapshot(s19_path)

    # 5 groups x 45 tags = 225 tags (< 50 per rule, > 200 globally)
    extra = [(f"Grp{g}_Tag{i:02d}", 0x8000 + ((g * 45 + i) % 256)) for g in range(5) for i in range(45)]
    a2l_path = tmp_path / "cap200.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(extra_tags=extra), encoding="utf-8")
    idx_res = engine.load_a2l_index(a2l_path, snap)
    assert idx_res.error is None and idx_res.index is not None

    # Default global cap = 200
    spec_200 = query.parse_query_lines("\n".join(f"a:Grp{g}_*" for g in range(5)))
    res_200 = engine.run_query_list(snap, spec_200, a2l_index=idx_res.index)
    assert len(res_200.nearby_regions) == 200
    assert res_200.regions_truncated is True

    # Small custom global cap: exact 5 (not truncated) vs > 5 (truncated)
    spec_exact_small = query.parse_query_lines("0x8000\n0x8001\n0x8002\n0x8003\n0x8004")
    res_exact_small = engine.run_query_list(snap, spec_exact_small, max_total_regions=5)
    assert len(res_exact_small.nearby_regions) == 5
    assert res_exact_small.regions_truncated is False

    spec_small = query.parse_query_lines("0x8000\n0x8001\n0x8002\na:Grp0_*")
    res_small = engine.run_query_list(snap, spec_small, a2l_index=idx_res.index, max_total_regions=5)
    assert len(res_small.nearby_regions) == 5
    assert res_small.regions_truncated is True


# ---------------------------------------------------------------------------
# R-FPLG-030: a2l: rule with no attached A2L index
# ---------------------------------------------------------------------------


def test_r_fplg_030_no_a2l_diagnostic(tmp_path: Path) -> None:
    """R-FPLG-030/1: a2l: rule with a2l_index=None emits NO_A2L diagnostic cleanly."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "no_a2l.s19",
            [_srec("S0", 0x0000, b"NA"), _srec("S1", 0x1000, b"HELLO"), _srec("S9", 0x0000)],
        )
    )
    res = engine.run_query_list(snap, query.parse_query_lines("a:Eng_*"), a2l_index=None)
    assert len(res.rule_summaries) == 1
    summary = res.rule_summaries[0]
    assert summary.status_code == "NO_A2L"
    assert summary.diagnostic
    _assert_sanitized(summary.diagnostic)
    assert summary.region_count == 0
    assert res.nearby_regions == ()


def test_r_fplg_030_no_a2l_does_not_abort_other_rules(tmp_path: Path) -> None:
    """R-FPLG-030/2: NO_A2L does not abort subsequent txt, hex:, and addr: rules."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "no_a2l_cont.s19",
            [_srec("S0", 0x0000, b"NC"), _srec("S1", 0x1000, b"BOOT\xDE\xAD"), _srec("S9", 0x0000)],
        )
    )
    spec = query.parse_query_lines("a:Eng_*\nBOOT\nh:DE AD\n0x1000 # start")
    res = engine.run_query_list(snap, spec, a2l_index=None)

    summaries = {s.line_number: s for s in res.rule_summaries}
    assert summaries[1].status_code == "NO_A2L"
    assert summaries[2].status_code == "OK" and summaries[2].hit_count == 1
    assert summaries[3].status_code == "OK" and summaries[3].hit_count == 1
    assert summaries[4].status_code == "OK" and summaries[4].region_count == 1
    assert res.total_hits == 2
    assert 0x1000 in res.pinned_addresses
    assert len(res.nearby_regions) == 1


# ---------------------------------------------------------------------------
# R-FPLG-031: Mixed valid + syntax-error query run into immutable QueryRunResult
# ---------------------------------------------------------------------------


def test_r_fplg_031_mixed_valid_and_syntax_error_run(tmp_path: Path) -> None:
    """R-FPLG-031/1: mixed valid and syntax-error rules execute every valid rule in source order."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "mixed.s19",
            [
                _srec("S0", 0x0000, b"MX"),
                _srec("S1", 0x1000, b"BOOT_2026\xDE\x42\xBE"),
                _srec("S9", 0x0000),
            ],
        )
    )
    query_text = (
        "# comment line 1\n"
        "r:(a+)+\n"
        "boot_2026 # fw\n"
        "h:ABC\n"
        "h:DE ?? BE # sig\n"
        "0x1000 # base\n"
        "addr:0x1_0000_0000\n"
        "a:Cal_*\n"
        "NOT_PRESENT"
    )
    spec = query.parse_query_lines(query_text)
    res = engine.run_query_list(snap, spec, a2l_index=None)

    assert [s.line_number for s in res.rule_summaries] == [2, 3, 4, 5, 6, 7, 8, 9]
    by_line = {s.line_number: s for s in res.rule_summaries}

    assert by_line[2].status_code == "SYNTAX_ERROR" and by_line[2].diagnostic
    assert by_line[3].status_code == "OK" and by_line[3].hit_count == 1
    assert by_line[4].status_code == "SYNTAX_ERROR" and by_line[4].diagnostic
    assert by_line[5].status_code == "OK" and by_line[5].hit_count == 1
    assert by_line[6].status_code == "OK" and by_line[6].region_count == 1
    assert by_line[7].status_code == "SYNTAX_ERROR" and by_line[7].diagnostic
    assert by_line[8].status_code == "NO_A2L" and by_line[8].diagnostic
    assert by_line[9].status_code == "NO_MATCH" and by_line[9].hit_count == 0

    assert res.total_hits == 2
    assert len(res.hits) == 2
    assert len(res.nearby_regions) == 1
    assert len(res.heatmap_bins) >= engine.MIN_HEATMAP_BINS


def test_r_fplg_031_deterministic_result(tmp_path: Path) -> None:
    """R-FPLG-031/2: repeated runs over identical inputs return equal QueryRunResult objects."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "det.s19",
            [_srec("S0", 0x0000, b"DT"), _srec("S1", 0x1000, b"BOOT_OK\xAA\xBB"), _srec("S9", 0x0000)],
        )
    )
    spec = query.parse_query_lines("r:(a+)+\nBOOT\nh:AA BB\n0x1000\na:Cal_*")
    res1 = engine.run_query_list(snap, spec)
    res2 = engine.run_query_list(snap, spec)
    assert res1 == res2


def test_r_fplg_031_result_immutability(tmp_path: Path) -> None:
    """R-FPLG-031/3: QueryRunResult and nested records are frozen immutable dataclasses with tuples."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "immut.s19",
            [_srec("S0", 0x0000, b"IM"), _srec("S1", 0x1000, b"BOOT_OK"), _srec("S9", 0x0000)],
        )
    )
    spec = query.parse_query_lines("BOOT\n0x1000")
    res = engine.run_query_list(snap, spec)

    assert isinstance(res.hits, tuple)
    assert isinstance(res.nearby_regions, tuple)
    assert isinstance(res.heatmap_bins, tuple)
    assert isinstance(res.pinned_addresses, tuple)
    assert isinstance(res.rule_summaries, tuple)
    assert isinstance(res.nearby_regions[0].cells, tuple)

    with pytest.raises((dataclasses.FrozenInstanceError, AttributeError)):
        res.total_hits = 999  # type: ignore[misc]
    with pytest.raises((dataclasses.FrozenInstanceError, AttributeError)):
        res.hits[0].address = 0  # type: ignore[misc]
    with pytest.raises((dataclasses.FrozenInstanceError, AttributeError)):
        res.rule_summaries[0].hit_count = 999  # type: ignore[misc]
    with pytest.raises((dataclasses.FrozenInstanceError, AttributeError)):
        res.heatmap_bins[0].hit_count = 999  # type: ignore[misc]
    with pytest.raises((dataclasses.FrozenInstanceError, AttributeError)):
        res.nearby_regions[0].status = "GAP"  # type: ignore[misc]
    with pytest.raises((dataclasses.FrozenInstanceError, AttributeError)):
        res.nearby_regions[0].cells[0].value = 0  # type: ignore[misc]


def test_r_fplg_019_glob_span_boundary_leading_star_and_adversarial_linear(tmp_path: Path) -> None:
    """R-FPLG-019/6: glob enforces 64 vs 65 wildcard span, preserves leading '*' after misses, and runs linearly."""
    engine = _engine()
    query = _query()

    # Exact 64 vs 65 wildcard span boundary
    buf_64 = b"A" + b"x" * 64 + b"B"
    buf_65 = b"A" + b"x" * 65 + b"B"
    snap_64 = _load_valid_snapshot(
        _write_lines(tmp_path / "g64.s19", [_srec("S0", 0, b"G"), *_make_s19_records_for_bytes(0x1000, buf_64), _srec("S9", 0)])
    )
    snap_65 = _load_valid_snapshot(
        _write_lines(tmp_path / "g65.s19", [_srec("S0", 0, b"G"), *_make_s19_records_for_bytes(0x1000, buf_65), _srec("S9", 0)])
    )
    spec_ab = query.parse_query_lines("g:a*b")
    res_64 = engine.run_query_list(snap_64, spec_ab)
    res_65 = engine.run_query_list(snap_65, spec_ab)
    assert len(res_64.hits) == 1 and res_64.hits[0].length == 66
    assert len(res_65.hits) == 0

    # Leading '*' must not truncate after failed earlier occurrences of 'a'
    lead_buf = b"PREFIX" + b"a" * 5 + b"x" * 64 + b"b"
    snap_lead = _load_valid_snapshot(
        _write_lines(tmp_path / "glead.s19", [_srec("S0", 0, b"G"), *_make_s19_records_for_bytes(0x2000, lead_buf), _srec("S9", 0)])
    )
    res_lead = engine.run_query_list(snap_lead, query.parse_query_lines("g:*a*b"))
    assert len(res_lead.hits) == 1
    assert res_lead.hits[0].address == 0x2000
    assert res_lead.hits[0].length == len(lead_buf)
    assert res_lead.hits[0].matched_bytes.startswith(b"PREFIXaaaaa")

    # Adversarial multi-segment glob with repeating tail segment 'b' and late 'x'
    adv_buf = (b"a" * 200 + b"b") * 20 + b"x"
    snap_adv = _load_valid_snapshot(
        _write_lines(tmp_path / "gadv.s19", [_srec("S0", 0, b"G"), *_make_s19_records_for_bytes(0x3000, adv_buf), _srec("S9", 0)])
    )
    res_adv = engine.run_query_list(snap_adv, query.parse_query_lines("g:a*a*a*a*a*a*a*x*b"))
    assert len(res_adv.hits) == 0


def test_r_fplg_019_regex_long_run_crossing_window_and_anchors(tmp_path: Path) -> None:
    """R-FPLG-019/7: regex over >1024-byte run matches cross-boundary patterns without false internal ^/$ hits."""
    engine = _engine()
    query = _query()

    # Build a 2200-byte printable ASCII run with:
    # - 'BOOT' placed at offset 896 (old chunk boundary) preceded by 'Z'
    # - 130-byte pattern A*64 + B*64 + CC spanning byte 1024 (offsets 950..1080)
    # - 'X' + 'y'*10 + 'END' ending at offset 1024 inside the run, and real 'END' at very end
    buf = bytearray(b"z" * 2200)
    buf[896:900] = b"BOOT"
    buf[950:1080] = b"A" * 64 + b"B" * 64 + b"CC"
    buf[2197:2200] = b"END"
    snap = _load_valid_snapshot(
        _write_lines(
            tmp_path / "long_re.s19",
            [_srec("S0", 0, b"LR"), *_make_s19_records_for_bytes(0x4000, bytes(buf)), _srec("S9", 0)],
        )
    )

    spec = query.parse_query_lines("r:A{64}B{64}CC\nr:^BOOT\nr:z{3}END$")
    res = engine.run_query_list(snap, spec)

    cross_hits = [h for h in res.hits if h.rule_line == 1]
    assert len(cross_hits) == 1
    assert cross_hits[0].address == 0x4000 + 950
    assert cross_hits[0].length == 130
    assert len(cross_hits[0].matched_bytes) == engine.MAX_MATCH_BYTES

    anchor_start_hits = [h for h in res.hits if h.rule_line == 2]
    assert anchor_start_hits == [], f"unexpected false mid-run ^BOOT hit: {anchor_start_hits!r}"

    anchor_end_hits = [h for h in res.hits if h.rule_line == 3]
    assert len(anchor_end_hits) == 1
    assert anchor_end_hits[0].address == 0x4000 + 2194


def test_r_fplg_028_embedded_nul_a2l_path_rejected(tmp_path: Path) -> None:
    """R-FPLG-028/6: embedded NUL byte in A2L path returns structured error without raising."""
    engine = _engine()
    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))
    res = engine.load_a2l_index(Path("bad\x00file.a2l"), snap)
    assert res.index is None
    assert res.error
    _assert_sanitized(res.error)


def test_r_fplg_029_excludes_none_and_64bit_addresses_from_pins(tmp_path: Path) -> None:
    """R-FPLG-029/5: A2L tags with address=None or >32-bit address are excluded from pinned_addresses."""
    engine = _engine()
    query = _query()
    snap = _load_valid_snapshot(_make_a2l_backing_s19(tmp_path))
    a2l_idx = engine.A2LIndex(
        path=tmp_path / "synthetic.a2l",
        file_size=128,
        tag_count=3,
        parse_errors=(),
        from_cache=False,
        tags=(
            engine.A2LEnrichedTag(
                name="Pin_Valid32",
                section="CHARACTERISTIC",
                address=0x8000,
                byte_size=1,
                decode_type="UBYTE",
                raw_available=True,
                raw_value="100",
                physical_value="100",
                unit="",
                conversion_status="ok",
                value_outside_limits=False,
                overlap_conflict=False,
            ),
            engine.A2LEnrichedTag(
                name="Pin_NoneAddr",
                section="CHARACTERISTIC",
                address=None,
                byte_size=1,
                decode_type="UBYTE",
                raw_available=False,
                raw_value="",
                physical_value="",
                unit="",
                conversion_status="missing",
                value_outside_limits=False,
                overlap_conflict=False,
            ),
            engine.A2LEnrichedTag(
                name="Pin_High64",
                section="CHARACTERISTIC",
                address=0x1_0000_0000,
                byte_size=1,
                decode_type="UBYTE",
                raw_available=False,
                raw_value="",
                physical_value="",
                unit="",
                conversion_status="missing",
                value_outside_limits=False,
                overlap_conflict=False,
            ),
        ),
    )
    res = engine.run_query_list(snap, query.parse_query_lines("a:Pin_*"), a2l_index=a2l_idx)
    assert res.pinned_addresses == (0x8000,)
    assert len(res.nearby_regions) == 3
    by_name = {r.a2l_symbol.name: r for r in res.nearby_regions if r.a2l_symbol is not None}
    assert by_name["Pin_Valid32"].status == "OK"
    assert by_name["Pin_NoneAddr"].status == "GAP" and by_name["Pin_NoneAddr"].cells == ()
    assert by_name["Pin_High64"].status == "GAP" and by_name["Pin_High64"].cells == ()
