"""Blind contract tests for the S19 folio plugin Dossier and entry point.

Covers R-FPLG-032 through R-FPLG-045 strictly from the inc-2 requirements,
shared interfaces, and graph specifications.
"""

from __future__ import annotations

import builtins
import configparser
import dataclasses
import math
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath, PureWindowsPath
from types import MappingProxyType
from typing import Any

import pytest
from rich.cells import cell_len
from rich.console import Console
from rich.style import Style
from rich.text import Text

REPO_ROOT = Path(__file__).resolve().parents[1]

EXPECTED_PALETTE_KEYS: tuple[str, ...] = (
    "ground",
    "panel",
    "elevated",
    "ink",
    "dim",
    "accent",
    "source",
    "ready",
    "warn",
    "alert",
    "track",
    "selected",
)

EXPECTED_DEFAULT_PALETTE: dict[str, str] = {
    "ground": "#0D0D0D",
    "panel": "#1A1A1A",
    "elevated": "#242424",
    "ink": "#F2F2F2",
    "dim": "#A0A0A0",
    "accent": "#FF8A3D",
    "source": "#5CB8E4",
    "ready": "#7BC96F",
    "warn": "#FFB000",
    "alert": "#FF5C5C",
    "track": "#3A3A3A",
    "selected": "#2D2118",
}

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

LIGHT_LEDGER_PALETTE: dict[str, str] = {
    "ground": "#F7F4EC",
    "panel": "#EFECE2",
    "elevated": "#E5E0D3",
    "ink": "#1C1B18",
    "dim": "#6B675E",
    "accent": "#B84A14",
    "source": "#1D5F8A",
    "ready": "#2E7D32",
    "warn": "#B26A00",
    "alert": "#C62828",
    "track": "#CFC8B8",
    "selected": "#E0D5C1",
}

EXPECTED_EXTENSIONS: tuple[str, ...] = (
    ".hex",
    ".ihex",
    ".mot",
    ".s19",
    ".s28",
    ".s37",
    ".srec",
)


# ---------------------------------------------------------------------------
# Lazy module loaders (keep pytest collection safe on base)
# ---------------------------------------------------------------------------


def _dossier_mod() -> Any:
    import s19_app.folio_plugin.dossier as dossier_mod

    return dossier_mod


def _plugin_mod() -> Any:
    import s19_app.folio_plugin as plugin_mod

    return plugin_mod


def _engine_mod() -> Any:
    import s19_app.folio_plugin.engine as engine_mod

    return engine_mod


# ---------------------------------------------------------------------------
# Computed firmware fixture builders (no hand-counted checksums)
# ---------------------------------------------------------------------------


def _srec(rtype: str, addr: int, data: bytes, *, bad_checksum: bool = False) -> str:
    addr_len = {"S0": 2, "S1": 2, "S2": 3, "S3": 4, "S7": 4, "S8": 3, "S9": 2}[rtype]
    addr_bytes = addr.to_bytes(addr_len, "big")
    byte_count = addr_len + len(data) + 1
    checksum = (~(byte_count + sum(addr_bytes) + sum(data))) & 0xFF
    if bad_checksum:
        checksum ^= 0xFF
    return f"{rtype}{byte_count:02X}{addr_bytes.hex().upper()}{data.hex().upper()}{checksum:02X}"


def _ihex(rectype: int, addr: int, data: bytes) -> str:
    raw = [len(data), (addr >> 8) & 0xFF, addr & 0xFF, rectype, *data]
    checksum = (-sum(raw)) & 0xFF
    return ":" + bytes(raw + [checksum]).hex().upper()


def _write_clean_s19(path: Path, base_addr: int = 0x10000000) -> Path:
    payload = b"XYZ\x00JKL\x01MNP\x02QRT\x03\x00\x00BOOTLOADER_V1\x00\x00"
    lines = [
        _srec("S0", 0, b"HDR"),
        _srec("S3", base_addr, payload[:16]),
        _srec("S3", base_addr + 16, payload[16:]),
        _srec("S7", base_addr, b""),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _write_clean_hex(path: Path) -> Path:
    lines = [
        _ihex(4, 0, (0x1000).to_bytes(2, "big")),
        _ihex(0, 0x0000, b"HELLO_INTEL_HEX!"),
        _ihex(0, 0x0010, b"CALIBRATION_0001"),
        _ihex(1, 0, b""),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _write_rich_ascii_s19(path: Path, base_addr: int = 0x10000000) -> Path:
    # First 16 bytes have only 3-char printable runs so Top ASCII (min_len=4)
    # never overlaps with the Head Sample preview glyphs.
    head = b"XYZ\x00JKL\x01MNP\x02QRT\x03"
    strings = (
        b"BOOTLOADER_ALPHA",
        b"CALIBRATION_BETA",
        b"ECU_PART_GAMMA",
        b"DIAGNOSTIC_DELTA",
        b"KERNEL_EPSILON",
        b"CHECKSUM_ZETA",
    )
    records = [
        _srec("S0", 0, b"ASC"),
        _srec("S3", base_addr, head),
    ]
    addr = base_addr + 0x20
    for item in strings:
        records.append(_srec("S3", addr, item + b"\x00\x00"))
        addr += 0x20
    records.append(_srec("S7", base_addr, b""))
    path.write_text("\n".join(records) + "\n", encoding="utf-8")
    return path


def _load_snapshot(path: Path) -> Any:
    res = _engine_mod().load_image_snapshot(path)
    assert res.error is None, f"Unexpected load error for {path}: {res.error}"
    assert res.snapshot is not None
    return res.snapshot


# ---------------------------------------------------------------------------
# Rich inspection helpers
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


def _colors_for_regex(doc: Text, pattern: str) -> list[tuple[str, set[str]]]:
    matches: list[tuple[str, set[str]]] = []
    for m in re.finditer(pattern, doc.plain):
        matches.append((m.group(0), _colors_covering_span(doc, m.start(), m.end())))
    return matches


def _collect_all_emitted_hex_colors(doc: Text) -> set[str]:
    colors: set[str] = set()
    styles: list[Style] = [_to_style(doc.style)] + [_to_style(sp.style) for sp in doc.spans]
    for st in styles:
        if st.color is not None:
            assert st.color.triplet is not None, f"Non-truecolor foreground detected: {st.color!r}"
            colors.add(st.color.triplet.hex.upper())
        if st.bgcolor is not None:
            assert st.bgcolor.triplet is not None, f"Non-truecolor background detected: {st.bgcolor!r}"
            colors.add(st.bgcolor.triplet.hex.upper())
    return colors


def _assert_dossier_invariants(
    doc: Text,
    *,
    effective_width: int,
    max_lines: int = 40,
    max_segments_per_line: int = 256,
) -> list[str]:
    assert isinstance(doc, Text)
    assert doc.no_wrap is True
    lines = doc.plain.splitlines()
    assert 1 <= len(lines) <= max_lines, f"Expected 1..{max_lines} lines, got {len(lines)}"
    for idx, line in enumerate(lines):
        w = cell_len(line)
        assert w <= effective_width, (
            f"Line {idx} exceeds display width {effective_width} (cell_len={w}): {line!r}"
        )
    for st in [_to_style(doc.style)] + [_to_style(sp.style) for sp in doc.spans]:
        assert st.link is None, f"Forbidden Style.link detected: {st.link!r}"
        assert not st.meta, f"Forbidden Style.meta detected: {st.meta!r}"
    console = Console(
        width=effective_width,
        color_system="truecolor",
        legacy_windows=False,
        force_terminal=True,
    )
    rendered = console.render_lines(
        doc,
        options=console.options.update_width(effective_width),
        pad=False,
    )
    for idx, segs in enumerate(rendered):
        assert len(segs) <= max_segments_per_line, (
            f"Line {idx} has {len(segs)} Rich segments (cap {max_segments_per_line})"
        )
    return lines


def _assert_no_terminal_hazards(plain: str) -> None:
    forbidden_codepoints = {0x1B, 0x07, 0x08, 0x0D, 0x9B, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
    for ch in plain:
        cp = ord(ch)
        assert cp not in forbidden_codepoints, f"Hazard char U+{cp:04X} leaked into {plain!r}"
        if cp < 0x20:
            assert ch == "\n", f"C0 control U+{cp:04X} leaked into {plain!r}"
        assert not (0x7F <= cp <= 0x9F), f"C1/DEL control U+{cp:04X} leaked into {plain!r}"


# ===========================================================================
# R-FPLG-032: resolve_palette
# ===========================================================================


def test_r_fplg_032_resolve_palette_dict_normalizes_drops_unknown_and_preserves_caller() -> None:
    """R-FPLG-032/1: dict override normalizes hex, drops unknown keys, leaves caller unmutated."""
    dossier = _dossier_mod()
    assert dossier.PALETTE_KEYS == EXPECTED_PALETTE_KEYS

    caller = {
        "accent": "#aabbcc",
        "ready": "#12ab34",
        "unknown_token": "#FFFFFF",
        "__extra__": "#000000",
    }
    caller_before = dict(caller)

    resolved = dossier.resolve_palette(caller)

    assert caller == caller_before
    assert tuple(resolved.keys()) == EXPECTED_PALETTE_KEYS
    assert "unknown_token" not in resolved
    assert "__extra__" not in resolved
    assert resolved["accent"] == "#AABBCC"
    assert resolved["ready"] == "#12AB34"
    for key in EXPECTED_PALETTE_KEYS:
        if key not in ("accent", "ready"):
            assert resolved[key] == EXPECTED_DEFAULT_PALETTE[key]


def test_r_fplg_032_resolve_palette_accepts_readonly_mapping_proxy() -> None:
    """R-FPLG-032/2: accepts read-only MappingProxyType host palette without mutation."""
    dossier = _dossier_mod()
    lower_ledger = {k: v.lower() for k, v in LIGHT_LEDGER_PALETTE.items()}
    ro_pal = MappingProxyType(lower_ledger)

    resolved = dossier.resolve_palette(ro_pal)

    assert tuple(resolved.keys()) == EXPECTED_PALETTE_KEYS
    for key, expected in LIGHT_LEDGER_PALETTE.items():
        assert resolved[key] == expected


@pytest.mark.parametrize("bad_input", [None, 42, "red", ["#FFFFFF"], 3.14, True])
def test_r_fplg_032_resolve_palette_non_mapping_falls_back_to_defaults(bad_input: Any) -> None:
    """R-FPLG-032/3: non-mapping inputs fall back to built-in DEFAULT_PALETTE without raising."""
    dossier = _dossier_mod()
    resolved = dossier.resolve_palette(bad_input)

    assert tuple(resolved.keys()) == EXPECTED_PALETTE_KEYS
    for key, expected in EXPECTED_DEFAULT_PALETTE.items():
        assert resolved[key] == expected


def test_r_fplg_032_resolve_palette_rejects_malformed_colors_and_trailing_newline() -> None:
    """R-FPLG-032/4: malformed colors including trailing newline fall back to defaults."""
    dossier = _dossier_mod()
    hostile: dict[str, Any] = {
        "ground": "#FFF",
        "panel": "#112233\n",
        "elevated": "#GGGGGG",
        "ink": "red",
        "dim": 123,
        "accent": "#112233 ",
        "source": "#11223344",
        "ready": "",
        "warn": None,
        "alert": "112233",
        "track": "#1122aa",
        "selected": "#aAbBcC",
    }
    snapshot_before = dict(hostile)

    resolved = dossier.resolve_palette(hostile)

    assert hostile == snapshot_before
    for rejected in ("ground", "panel", "elevated", "ink", "dim", "accent", "source", "ready", "warn", "alert"):
        assert resolved[rejected] == EXPECTED_DEFAULT_PALETTE[rejected], (
            f"Malformed value for {rejected!r} was not rejected: got {resolved[rejected]!r}"
        )
    assert resolved["track"] == "#1122AA"
    assert resolved["selected"] == "#AABBCC"


def test_r_fplg_032_resolve_palette_returns_readonly_mapping() -> None:
    """R-FPLG-032/5: returned mapping and DEFAULT_PALETTE reject writes with TypeError."""
    dossier = _dossier_mod()
    resolved = dossier.resolve_palette({"accent": "#112233"})

    assert isinstance(resolved, MappingProxyType)
    with pytest.raises(TypeError):
        resolved["accent"] = "#000000"  # type: ignore[index]

    assert isinstance(dossier.DEFAULT_PALETTE, MappingProxyType)
    with pytest.raises(TypeError):
        dossier.DEFAULT_PALETTE["accent"] = "#000000"  # type: ignore[index]


# ===========================================================================
# R-FPLG-033: Header, CRC, parse/integrity/out-of-order counts, error samples
# ===========================================================================


def test_r_fplg_033_clean_s19_header_crc_ok_bytes_and_span(tmp_path: Path) -> None:
    """R-FPLG-033/1: clean S19 displays S19, record count, CRC OK in ready, bytes, span."""
    dossier = _dossier_mod()
    snap = _load_snapshot(_write_clean_s19(tmp_path / "ecu_clean.s19"))

    doc = dossier.render_compact_dossier(snap, width=72, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=72)
    plain = doc.plain

    assert "S19" in plain
    assert re.search(rf"(?<!\d){snap.record_count}(?!\d)", plain)
    assert re.search(rf"(?<!\d){snap.byte_count}(?!\d)", plain)
    assert f"{snap.min_addr:08X}" in plain.upper()
    assert f"{snap.max_addr:08X}" in plain.upper()

    crc_matches = _colors_for_regex(doc, r"CRC OK")
    assert crc_matches, f"Expected 'CRC OK' in clean S19 dossier:\n{plain}"
    assert any(DARK_CUSTOM_PALETTE["ready"] in colors for _, colors in crc_matches), (
        f"Expected 'CRC OK' styled with ready={DARK_CUSTOM_PALETTE['ready']}, got {crc_matches}"
    )


def test_r_fplg_033_clean_hex_header_crc_ok_bytes_and_span(tmp_path: Path) -> None:
    """R-FPLG-033/2: clean HEX displays HEX, record count, CRC OK in ready, bytes, span."""
    dossier = _dossier_mod()
    snap = _load_snapshot(_write_clean_hex(tmp_path / "ecu_clean.hex"))

    doc = dossier.render_compact_dossier(snap, width=72, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=72)
    plain = doc.plain

    assert "HEX" in plain
    assert re.search(rf"(?<!\d){snap.record_count}(?!\d)", plain)
    assert re.search(rf"(?<!\d){snap.byte_count}(?!\d)", plain)
    assert f"{snap.min_addr:08X}" in plain.upper()
    assert f"{snap.max_addr:08X}" in plain.upper()

    crc_matches = _colors_for_regex(doc, r"CRC OK")
    assert crc_matches, f"Expected 'CRC OK' in clean HEX dossier:\n{plain}"
    assert any(DARK_CUSTOM_PALETTE["ready"] in colors for _, colors in crc_matches)


def test_r_fplg_033_bad_checksum_shows_crc_err_in_alert(tmp_path: Path) -> None:
    """R-FPLG-033/3: bad checksum records display CRC <n> ERR in alert and never CRC OK."""
    dossier = _dossier_mod()
    bad_path = tmp_path / "bad_crc.s19"
    bad_path.write_text(
        "\n".join(
            [
                _srec("S3", 0x10000000, b"\x11" * 8, bad_checksum=True),
                _srec("S3", 0x10000008, b"\x22" * 8, bad_checksum=True),
                _srec("S3", 0x10000010, b"\x33" * 8, bad_checksum=False),
                _srec("S7", 0x10000000, b""),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    snap = _load_snapshot(bad_path)
    assert snap.checksum_error_count == 2

    doc = dossier.render_compact_dossier(snap, width=72, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=72)
    plain = doc.plain

    assert "CRC OK" not in plain
    err_matches = _colors_for_regex(doc, r"CRC 2 ERR")
    assert err_matches, f"Expected 'CRC 2 ERR' in bad-checksum dossier:\n{plain}"
    assert any(DARK_CUSTOM_PALETTE["alert"] in colors for _, colors in err_matches), (
        f"Expected 'CRC 2 ERR' styled with alert={DARK_CUSTOM_PALETTE['alert']}, got {err_matches}"
    )


def test_r_fplg_033_zero_record_garbage_shows_crc_na_never_crc_ok(tmp_path: Path) -> None:
    """R-FPLG-033/4: zero-record garbage file shows CRC N/A, never CRC OK, plus error count."""
    dossier = _dossier_mod()
    garbage = tmp_path / "garbage.s19"
    garbage.write_text(
        "GARBAGE_ALPHA_LINE\nGARBAGE_BETA_LINE\nGARBAGE_GAMMA_LINE\n",
        encoding="utf-8",
    )
    snap = _load_snapshot(garbage)
    assert snap.record_count == 0
    assert snap.error_count > 0
    other_errors = max(0, snap.error_count - snap.checksum_error_count - snap.integrity_notice_count)
    assert other_errors > 0

    doc = dossier.render_compact_dossier(snap, width=72, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=72)
    plain = doc.plain

    assert "CRC OK" not in plain, f"Zero-record garbage must NEVER report CRC OK:\n{plain}"
    assert "CRC N/A" in plain, f"Expected 'CRC N/A' on zero-record error file:\n{plain}"
    alert_matches = _colors_for_regex(doc, rf"(?<!\d){other_errors}(?!\d)")
    assert any(DARK_CUSTOM_PALETTE["alert"] in colors for _, colors in alert_matches), (
        f"Expected non-CRC error count {other_errors} styled in alert:\n{plain}"
    )


def test_r_fplg_033_surfaces_parse_integrity_and_out_of_order_counts(tmp_path: Path) -> None:
    """R-FPLG-033/5: surfaces non-CRC parse errors, integrity notices, and out-of-order count."""
    dossier = _dossier_mod()
    base = _load_snapshot(_write_clean_s19(tmp_path / "mixed_errors.s19"))
    # Distinct counts that do not collide with byte_count (32) or record_count (17).
    snap = dataclasses.replace(
        base,
        record_count=17,
        checksum_error_count=0,
        integrity_notice_count=5,
        error_count=12,  # other_errors = 12 - 0 - 5 = 7
        out_of_order_count=11,
        error_samples=("L4: malformed syntax token",),
    )

    doc = dossier.render_compact_dossier(snap, width=76, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=76)
    plain = doc.plain

    other_matches = _colors_for_regex(doc, r"(?<!\d)7(?!\d)")
    assert any(DARK_CUSTOM_PALETTE["alert"] in colors for _, colors in other_matches), (
        f"Expected non-CRC parse error count 7 in alert:\n{plain}"
    )
    integrity_matches = _colors_for_regex(doc, r"(?<!\d)5(?!\d)")
    assert any(DARK_CUSTOM_PALETTE["warn"] in colors for _, colors in integrity_matches), (
        f"Expected integrity notice count 5 in warn:\n{plain}"
    )
    ooo_matches = _colors_for_regex(doc, r"(?<!\d)11(?!\d)")
    assert any(DARK_CUSTOM_PALETTE["dim"] in colors for _, colors in ooo_matches), (
        f"Expected out-of-order count 11 in dim (INFO):\n{plain}"
    )
    # When error_count > 0, CRC OK must never appear; IMG ERR is shown in alert (R-FPLG-033).
    assert "CRC OK" not in plain, f"CRC OK must not appear when non-CRC errors exist:\n{plain}"
    img_err_matches = _colors_for_regex(doc, r"IMG ERR")
    assert any(DARK_CUSTOM_PALETTE["alert"] in colors for _, colors in img_err_matches), (
        f"Expected IMG ERR in alert when non-CRC errors exist:\n{plain}"
    )


def test_r_fplg_033_renders_up_to_two_error_samples(tmp_path: Path) -> None:
    """R-FPLG-033/6: renders at most MAX_DOSSIER_ERROR_SAMPLES (2) error samples."""
    dossier = _dossier_mod()
    assert dossier.MAX_DOSSIER_ERROR_SAMPLES == 2
    base = _load_snapshot(_write_clean_s19(tmp_path / "samples.s19"))
    snap = dataclasses.replace(
        base,
        error_count=4,
        error_samples=(
            "ERR_SAMPLE_ONE_ALPHA",
            "ERR_SAMPLE_TWO_BETA",
            "ERR_SAMPLE_THREE_GAMMA",
            "ERR_SAMPLE_FOUR_DELTA",
        ),
    )

    doc = dossier.render_compact_dossier(snap, width=80, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=80)
    plain = doc.plain

    assert "ERR_SAMPLE_ONE_ALPHA" in plain
    assert "ERR_SAMPLE_TWO_BETA" in plain
    assert "ERR_SAMPLE_THREE_GAMMA" not in plain
    assert "ERR_SAMPLE_FOUR_DELTA" not in plain


# ===========================================================================
# R-FPLG-034: Segments, occupancy bars, !OVL at narrow widths, non-finite guard
# ===========================================================================


def _make_multi_segment_snapshot(tmp_path: Path, count: int) -> Any:
    eng = _engine_mod()
    base = _load_snapshot(_write_clean_s19(tmp_path / "multi_seg.s19"))
    segments = tuple(
        eng.SegmentInfo(
            start=0x10000000 + idx * 0x10000000,
            end=0x10000000 + idx * 0x10000000 + 64,
            byte_count=64,
            has_overlap=(idx == 1),
            overlap_count=4 if idx == 1 else 0,
            occupancy_ratio=min(1.0, (idx + 1) / max(1, count)),
        )
        for idx in range(count)
    )
    return dataclasses.replace(
        base,
        segments=segments,
        min_addr=segments[0].start,
        max_addr=segments[-1].end - 1,
        byte_count=64 * count,
    )


def test_r_fplg_034_segments_limit_and_overflow_indicator(tmp_path: Path) -> None:
    """R-FPLG-034/1: displays up to clamped segment limit and +<k> more overflow cue."""
    dossier = _dossier_mod()
    snap = _make_multi_segment_snapshot(tmp_path, count=9)

    doc_default = dossier.render_compact_dossier(snap, width=72, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc_default, effective_width=72)
    plain_default = doc_default.plain.upper()
    for idx in range(6):
        assert f"{snap.segments[idx].start:08X}" in plain_default
        assert f"{snap.segments[idx].end - 1:08X}" in plain_default
    assert "64 B" in doc_default.plain
    assert f"{snap.segments[6].start:08X}" not in plain_default
    assert re.search(r"\+3\s+more", doc_default.plain, re.IGNORECASE), (
        f"Expected '+3 more' overflow cue:\n{doc_default.plain}"
    )

    doc_custom = dossier.render_compact_dossier(snap, width=72, max_segments=2, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc_custom, effective_width=72)
    assert f"{snap.segments[0].start:08X}" in doc_custom.plain.upper()
    assert f"{snap.segments[1].start:08X}" in doc_custom.plain.upper()
    assert f"{snap.segments[2].start:08X}" not in doc_custom.plain.upper()
    assert re.search(r"\+7\s+more", doc_custom.plain, re.IGNORECASE), (
        f"Expected '+7 more' overflow cue:\n{doc_custom.plain}"
    )


def test_r_fplg_034_proportional_occupancy_bars(tmp_path: Path) -> None:
    """R-FPLG-034/2: 0.0 vs 1.0 occupancy segments render visually distinct proportional bars."""
    dossier = _dossier_mod()
    eng = _engine_mod()
    base = _load_snapshot(_write_clean_s19(tmp_path / "occ_bars.s19"))
    seg_empty = eng.SegmentInfo(
        start=0x20000000,
        end=0x20000040,
        byte_count=64,
        has_overlap=False,
        overlap_count=0,
        occupancy_ratio=0.0,
    )
    seg_full = eng.SegmentInfo(
        start=0x30000000,
        end=0x30000040,
        byte_count=64,
        has_overlap=False,
        overlap_count=0,
        occupancy_ratio=1.0,
    )
    snap = dataclasses.replace(
        base,
        segments=(seg_empty, seg_full),
        min_addr=0x20000000,
        max_addr=0x3000003F,
        byte_count=128,
    )

    doc = dossier.render_compact_dossier(snap, width=72, pal=DARK_CUSTOM_PALETTE)
    lines = _assert_dossier_invariants(doc, effective_width=72)

    low_lines = [ln for ln in lines if "20000000" in ln.upper()]
    high_lines = [ln for ln in lines if "30000000" in ln.upper()]
    assert low_lines and high_lines, f"Expected both segment lines:\n{doc.plain}"
    # Strip hex address tokens; remaining size + proportional bar must differ.
    low_norm = re.sub(r"(?:0x)?[0-9A-Fa-f]{8}", "<ADDR>", low_lines[-1])
    high_norm = re.sub(r"(?:0x)?[0-9A-Fa-f]{8}", "<ADDR>", high_lines[-1])
    assert low_norm != high_norm, (
        f"Expected proportional occupancy bars to differ between 0.0 and 1.0: "
        f"{low_lines[-1]!r} vs {high_lines[-1]!r}"
    )


@pytest.mark.parametrize("width", [20, 24, 32, 40, 60])
def test_r_fplg_034_overlap_marker_preserved_at_narrow_widths(tmp_path: Path, width: int) -> None:
    """R-FPLG-034/3: !OVL marker stays unclipped at narrow widths 20..40 and 60."""
    dossier = _dossier_mod()
    ovl_path = tmp_path / "overlap.s19"
    ovl_path.write_text(
        "\n".join(
            [
                _srec("S3", 0x10000000, b"\xAA" * 16),
                _srec("S3", 0x10000008, b"\xBB" * 16),
                _srec("S7", 0x10000000, b""),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    snap = _load_snapshot(ovl_path)
    assert any(seg.has_overlap for seg in snap.segments)

    doc = dossier.render_compact_dossier(snap, width=width, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=width)
    assert "!OVL" in doc.plain, f"!OVL marker was clipped at width={width}:\n{doc.plain}"


def test_r_fplg_034_non_finite_occupancy_ratio_guarded(tmp_path: Path) -> None:
    """R-FPLG-034/4: NaN, +inf, -inf, and out-of-range occupancy ratios never crash."""
    dossier = _dossier_mod()
    eng = _engine_mod()
    base = _load_snapshot(_write_clean_s19(tmp_path / "nonfinite.s19"))
    ratios = (math.nan, math.inf, -math.inf, -0.5, 2.5)
    segments = tuple(
        eng.SegmentInfo(
            start=0x10000000 + i * 0x10000000,
            end=0x10000000 + i * 0x10000000 + 32,
            byte_count=32,
            has_overlap=(i == 0),
            overlap_count=2 if i == 0 else 0,
            occupancy_ratio=ratio,
        )
        for i, ratio in enumerate(ratios)
    )
    snap = dataclasses.replace(base, segments=segments)

    for width in (20, 48):
        doc = dossier.render_compact_dossier(snap, width=width, pal=DARK_CUSTOM_PALETTE)
        _assert_dossier_invariants(doc, effective_width=width)
        assert "!OVL" in doc.plain


def test_r_fplg_034_max_segments_zero_omits_section(tmp_path: Path) -> None:
    """R-FPLG-034/5: max_segments=0 omits the segment section completely."""
    dossier = _dossier_mod()
    snap = _make_multi_segment_snapshot(tmp_path, count=4)

    doc = dossier.render_compact_dossier(snap, width=72, max_segments=0, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=72)
    plain_upper = doc.plain.upper()
    # Segment index 1 is strictly interior (neither min_addr nor max_addr) and has overlap.
    assert f"{snap.segments[1].start:08X}" not in plain_upper
    assert "!OVL" not in doc.plain
    assert "more" not in doc.plain.lower()


# ===========================================================================
# R-FPLG-035: Top ASCII strings and width-responsive Head Sample
# ===========================================================================


def test_r_fplg_035_top_ascii_strings_respect_max_ascii(tmp_path: Path) -> None:
    """R-FPLG-035/1: displays up to max_ascii strings matching extract_top_ascii."""
    dossier = _dossier_mod()
    eng = _engine_mod()
    snap = _load_snapshot(_write_rich_ascii_s19(tmp_path / "ascii_rich.s19"))
    top_all = eng.extract_top_ascii(snap, limit=6)
    assert len(top_all) >= 5

    doc_two = dossier.render_compact_dossier(snap, width=76, max_ascii=2, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc_two, effective_width=76)
    for item in top_all[:2]:
        assert item.text in doc_two.plain
    for item in top_all[2:]:
        assert item.text not in doc_two.plain

    doc_default = dossier.render_compact_dossier(snap, width=76, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc_default, effective_width=76)
    for item in top_all[: dossier.DEFAULT_DOSSIER_MAX_ASCII]:
        assert item.text in doc_default.plain
    for item in top_all[dossier.DEFAULT_DOSSIER_MAX_ASCII :]:
        assert item.text not in doc_default.plain


def test_r_fplg_035_head_sample_hex_and_ascii_responsive_across_widths(tmp_path: Path) -> None:
    """R-FPLG-035/2: Head Sample shows BOTH hex bytes and printable ASCII at widths 20..80."""
    dossier = _dossier_mod()
    snap = _load_snapshot(_write_rich_ascii_s19(tmp_path / "head_resp.s19"))

    row_counts: dict[int, int] = {}
    for width in (20, 40, 60, 80):
        doc = dossier.render_compact_dossier(snap, width=width, pal=DARK_CUSTOM_PALETTE)
        lines = _assert_dossier_invariants(doc, effective_width=width)

        # First 4 head bytes are b"XYZ\x00" -> hex 58 59 5A 00 + ASCII XYZ.
        # Because XYZ is 3 chars (< min_len=4), it can ONLY come from Head Sample.
        head_lines_with_xyz = [
            ln
            for ln in lines
            if "XYZ" in ln and re.search(r"58\s*59\s*5A\s*00", ln, re.IGNORECASE)
        ]
        assert head_lines_with_xyz, (
            f"At width={width}, expected a Head Sample line containing both hex "
            f"'58 59 5A 00' and ASCII 'XYZ':\n{doc.plain}"
        )

        # All 4 4-byte head chunks (XYZ, JKL, MNP, QRT) must remain visible.
        for chunk_ascii, chunk_hex in (
            ("XYZ", r"58\s*59\s*5A\s*00"),
            ("JKL", r"4A\s*4B\s*4C\s*01"),
            ("MNP", r"4D\s*4E\s*50\s*02"),
            ("QRT", r"51\s*52\s*54\s*03"),
        ):
            assert any(
                chunk_ascii in ln and re.search(chunk_hex, ln, re.IGNORECASE) for ln in lines
            ), f"Missing head chunk {chunk_ascii}/{chunk_hex} at width={width}:\n{doc.plain}"

        chunk_lines = {
            idx
            for idx, ln in enumerate(lines)
            if any(tag in ln for tag in ("XYZ", "JKL", "MNP", "QRT"))
        }
        row_counts[width] = len(chunk_lines)

    # Width-responsive packing: narrow width=20 packs 4 bytes/row (4 rows),
    # medium width=40/60 packs 8 bytes/row (2 rows), wide width=80 packs 8..16 bytes/row.
    assert row_counts[20] == 4, f"Expected 4 Head Sample rows at width=20, got {row_counts}"
    assert row_counts[40] == 2, f"Expected 2 Head Sample rows at width=40, got {row_counts}"
    assert row_counts[60] == 2, f"Expected 2 Head Sample rows at width=60, got {row_counts}"
    assert 1 <= row_counts[80] <= 2, f"Expected 1..2 Head Sample rows at width=80, got {row_counts}"


def test_r_fplg_035_max_ascii_zero_omits_ascii_section(tmp_path: Path) -> None:
    """R-FPLG-035/3: max_ascii=0 omits Top ASCII section while retaining Head Sample."""
    dossier = _dossier_mod()
    snap = _load_snapshot(_write_rich_ascii_s19(tmp_path / "no_ascii.s19"))

    doc = dossier.render_compact_dossier(snap, width=72, max_ascii=0, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=72)
    assert "BOOTLOADER_ALPHA" not in doc.plain
    assert "CALIBRATION_BETA" not in doc.plain
    assert "XYZ" in doc.plain


def test_r_fplg_035_max_head_bytes_zero_omits_head_section(tmp_path: Path) -> None:
    """R-FPLG-035/4: max_head_bytes=0 omits Head Sample while retaining Top ASCII."""
    dossier = _dossier_mod()
    snap = _load_snapshot(_write_rich_ascii_s19(tmp_path / "no_head.s19"))

    doc = dossier.render_compact_dossier(snap, width=72, max_head_bytes=0, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=72)
    assert "XYZ" not in doc.plain
    assert not re.search(r"58\s*59\s*5A\s*00", doc.plain, re.IGNORECASE)
    assert "BOOTLOADER_ALPHA" in doc.plain


# ===========================================================================
# R-FPLG-036: Exact-int knobs, CJK cell width, no_wrap, caps, style hygiene
# ===========================================================================


def test_r_fplg_036_exact_int_knob_validation_rejects_bool_negative_str_none(tmp_path: Path) -> None:
    """R-FPLG-036/1: rejects bool, negative, str, None cleanly on all five numeric knobs."""
    dossier = _dossier_mod()
    snap_ascii = _load_snapshot(_write_rich_ascii_s19(tmp_path / "knobs_ascii.s19"))
    snap_segs = _make_multi_segment_snapshot(tmp_path, count=9)

    # width: bool, negative, str, None all clamp/fall back to MIN_DOSSIER_WIDTH (20).
    for bad_width in (True, False, -10, 0, 12, "80", None):
        doc = dossier.render_compact_dossier(snap_ascii, width=bad_width, pal=DARK_CUSTOM_PALETTE)
        _assert_dossier_invariants(doc, effective_width=dossier.MIN_DOSSIER_WIDTH)

    # max_lines: bool (True==1, False==0), str, None MUST be rejected -> fallback 40 (> 2 lines).
    for bad_lines in (True, False, "2", None):
        doc = dossier.render_compact_dossier(snap_ascii, width=60, max_lines=bad_lines, pal=DARK_CUSTOM_PALETTE)
        lines = _assert_dossier_invariants(doc, effective_width=60, max_lines=dossier.MAX_DOSSIER_LINES)
        assert len(lines) > 2, f"Expected bool/str/None max_lines={bad_lines!r} to fall back to 40, got {len(lines)}"
    # Negative max_lines must clamp to 1 line and never negative-slice.
    doc_neg_lines = dossier.render_compact_dossier(snap_ascii, width=60, max_lines=-5, pal=DARK_CUSTOM_PALETTE)
    neg_lines = _assert_dossier_invariants(doc_neg_lines, effective_width=60, max_lines=1)
    assert len(neg_lines) == 1, f"Expected max_lines=-5 to clamp to 1 line, got {len(neg_lines)}"

    # max_segments: bool (True==1, False==0), str, None rejected -> fallback 6 segments (indices 0..5).
    for bad_segs in (True, False, "0", None):
        doc = dossier.render_compact_dossier(snap_segs, width=72, max_segments=bad_segs, pal=DARK_CUSTOM_PALETTE)
        _assert_dossier_invariants(doc, effective_width=72)
        plain_u = doc.plain.upper()
        assert f"{snap_segs.segments[2].start:08X}" in plain_u, (
            f"max_segments={bad_segs!r} was not rejected to default=6:\n{doc.plain}"
        )
    # Negative max_segments must clamp to 0 (omit segments section, never negative-slice).
    doc_neg_segs = dossier.render_compact_dossier(snap_segs, width=72, max_segments=-5, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc_neg_segs, effective_width=72)
    assert "Segments" not in doc_neg_segs.plain
    shown_inner = sum(1 for seg in snap_segs.segments[1:] if f"{seg.start:08X}" in doc_neg_segs.plain.upper())
    assert shown_inner == 0, f"Negative max_segments=-5 must clamp to 0 segments:\n{doc_neg_segs.plain}"

    # max_ascii: bool (True==1, False==0), str, None rejected -> fallback 4 strings.
    top_ascii = _engine_mod().extract_top_ascii(snap_ascii, limit=6)
    for bad_ascii in (True, False, "0", None):
        doc = dossier.render_compact_dossier(snap_ascii, width=76, max_ascii=bad_ascii, pal=DARK_CUSTOM_PALETTE)
        _assert_dossier_invariants(doc, effective_width=76)
        assert top_ascii[2].text in doc.plain, (
            f"max_ascii={bad_ascii!r} was not rejected to default=4:\n{doc.plain}"
        )
    # Negative max_ascii=-1 must clamp to 0 (omit Top ASCII section).
    doc_neg_ascii = dossier.render_compact_dossier(snap_ascii, width=76, max_ascii=-1, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc_neg_ascii, effective_width=76)
    assert "Top ASCII" not in doc_neg_ascii.plain
    assert all(item.text not in doc_neg_ascii.plain for item in top_ascii)

    # max_head_bytes: bool (True==1, False==0), str, None rejected -> fallback 16 bytes (all 4 chunks).
    for bad_head in (True, False, "0", None):
        doc = dossier.render_compact_dossier(snap_ascii, width=76, max_head_bytes=bad_head, pal=DARK_CUSTOM_PALETTE)
        _assert_dossier_invariants(doc, effective_width=76)
        assert "QRT" in doc.plain, f"max_head_bytes={bad_head!r} was not rejected to default=16:\n{doc.plain}"
    doc_neg_head = dossier.render_compact_dossier(snap_ascii, width=76, max_head_bytes=-2, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc_neg_head, effective_width=76)
    assert "Head Sample" not in doc_neg_head.plain


def test_r_fplg_036_display_cell_width_bounds_wide_cjk_chars(tmp_path: Path) -> None:
    """R-FPLG-036/2: wide CJK characters (固件) in error samples and filenames stay within display-cell width."""
    dossier = _dossier_mod()
    base = _load_snapshot(_write_clean_s19(tmp_path / "cjk.s19"))
    cjk_name = "固件" * 16 + ".s19"
    snap = dataclasses.replace(
        base,
        path=tmp_path / cjk_name,
        error_count=2,
        error_samples=("固件错误" * 10, "校验失败" * 10),
    )

    for requested, expected in ((10, 20), (20, 20), (24, 24)):
        doc = dossier.render_compact_dossier(snap, width=requested, pal=DARK_CUSTOM_PALETTE)
        lines = _assert_dossier_invariants(doc, effective_width=expected)
        assert any("固件" in ln for ln in lines), f"Expected CJK text to appear (truncated, not dropped):\n{doc.plain}"
        # Also verify wide CJK filename through render_dossier_for_path (error/oversize notice).
        doc_path = dossier.render_dossier_for_path(tmp_path / cjk_name, width=requested, pal=DARK_CUSTOM_PALETTE)
        assert doc_path is not None
        path_lines = _assert_dossier_invariants(doc_path, effective_width=expected)
        assert any("固件" in ln for ln in path_lines), f"Expected CJK filename in notice:\n{doc_path.plain}"


def test_r_fplg_036_no_wrap_true_and_no_right_padding(tmp_path: Path) -> None:
    """R-FPLG-036/3: Text sets no_wrap=True and never right-pads lines to effective_width."""
    dossier = _dossier_mod()
    snap = _load_snapshot(_write_clean_s19(tmp_path / "nowrap.s19"))

    doc = dossier.render_compact_dossier(snap, width=120, pal=DARK_CUSTOM_PALETTE)
    lines = _assert_dossier_invariants(doc, effective_width=120)
    assert doc.no_wrap is True
    assert all(cell_len(ln) < 120 for ln in lines), "Lines must not be right-padded to width=120"
    assert all(not ln.endswith("   ") for ln in lines), "Lines must not have trailing padding spaces"


def test_r_fplg_036_line_cap_default_40_and_custom_10(tmp_path: Path) -> None:
    """R-FPLG-036/4: caps output at MAX_DOSSIER_LINES (40) and respects custom max_lines=10."""
    dossier = _dossier_mod()
    snap = _make_multi_segment_snapshot(tmp_path, count=40)
    snap = dataclasses.replace(
        snap,
        error_count=2,
        error_samples=("err1", "err2"),
    )

    doc_40 = dossier.render_compact_dossier(
        snap,
        width=20,
        max_segments=40,
        max_ascii=40,
        max_head_bytes=64,
        max_lines=999,
        pal=DARK_CUSTOM_PALETTE,
    )
    _assert_dossier_invariants(doc_40, effective_width=20, max_lines=40)

    doc_10 = dossier.render_compact_dossier(
        snap,
        width=20,
        max_segments=40,
        max_ascii=40,
        max_head_bytes=64,
        max_lines=10,
        pal=DARK_CUSTOM_PALETTE,
    )
    lines_10 = _assert_dossier_invariants(doc_10, effective_width=20, max_lines=10)
    assert len(lines_10) <= 10


def test_r_fplg_036_segment_cap_and_zero_style_link_or_meta(tmp_path: Path) -> None:
    """R-FPLG-036/5: <= 256 Rich segments per line, zero Style.link/Style.meta, no markup parsing."""
    dossier = _dossier_mod()
    base = _load_snapshot(_write_clean_s19(tmp_path / "markup_hostile.s19"))
    snap = dataclasses.replace(
        base,
        path=tmp_path / "[bold red link=https://evil.test]fw[/].s19",
        error_count=1,
        error_samples=("[link=https://evil.test]SAMPLE_TAG[/]",),
    )

    doc = dossier.render_compact_dossier(snap, width=80, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=80, max_segments_per_line=256)
    # Brackets must remain literal rather than being parsed/stripped as Rich markup.
    assert "[link=https://evil.test]SAMPLE_TAG[/]" in doc.plain


def test_r_fplg_036_host_palette_colors_applied_dark_and_light_ledger(tmp_path: Path) -> None:
    """R-FPLG-036/6: all emitted colors come solely from active dark or light ledger palette."""
    dossier = _dossier_mod()
    snap = _load_snapshot(_write_clean_s19(tmp_path / "themed.s19"))

    doc_dark = dossier.render_compact_dossier(snap, width=72, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc_dark, effective_width=72)
    dark_used = _collect_all_emitted_hex_colors(doc_dark)
    assert len(dark_used) >= 2, f"Expected styled output on dark palette, got {dark_used}"
    assert dark_used <= set(DARK_CUSTOM_PALETTE.values()), (
        f"Hardcoded/out-of-palette colors on dark theme: {dark_used - set(DARK_CUSTOM_PALETTE.values())}"
    )
    assert DARK_CUSTOM_PALETTE["ready"] in dark_used

    doc_ledger = dossier.render_compact_dossier(snap, width=72, pal=MappingProxyType(LIGHT_LEDGER_PALETTE))
    _assert_dossier_invariants(doc_ledger, effective_width=72)
    ledger_used = _collect_all_emitted_hex_colors(doc_ledger)
    assert len(ledger_used) >= 2, f"Expected styled output on ledger palette, got {ledger_used}"
    assert ledger_used <= set(LIGHT_LEDGER_PALETTE.values()), (
        f"Hardcoded/out-of-palette colors on light ledger theme: {ledger_used - set(LIGHT_LEDGER_PALETTE.values())}"
    )
    assert LIGHT_LEDGER_PALETTE["ready"] in ledger_used
    assert dark_used.isdisjoint(ledger_used)


# ===========================================================================
# R-FPLG-037: Empty zero-byte S19 and HEX snapshots
# ===========================================================================


def test_r_fplg_037_empty_clean_s19_renders_without_zero_division(tmp_path: Path) -> None:
    """R-FPLG-037/1: clean zero-byte S19 (S0+S9) renders concisely without ZeroDivisionError."""
    dossier = _dossier_mod()
    p = tmp_path / "empty_clean.s19"
    p.write_text(_srec("S0", 0, b"HDR") + "\n" + _srec("S9", 0, b"") + "\n", encoding="utf-8")
    snap = _load_snapshot(p)
    assert snap.byte_count == 0
    assert snap.error_count == 0

    doc = dossier.render_compact_dossier(snap, width=60, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=60)
    assert "S19" in doc.plain
    assert "empty" in doc.plain.lower() or re.search(r"(?<!\d)0\s*B\b", doc.plain)


def test_r_fplg_037_empty_clean_hex_renders_without_zero_division(tmp_path: Path) -> None:
    """R-FPLG-037/2: clean zero-byte Intel HEX (EOF only) renders without ZeroDivisionError."""
    dossier = _dossier_mod()
    p = tmp_path / "empty_clean.hex"
    p.write_text(_ihex(1, 0, b"") + "\n", encoding="utf-8")
    snap = _load_snapshot(p)
    assert snap.byte_count == 0
    assert snap.error_count == 0

    doc = dossier.render_compact_dossier(snap, width=60, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=60)
    assert "HEX" in doc.plain
    assert "empty" in doc.plain.lower() or re.search(r"(?<!\d)0\s*B\b", doc.plain)


def test_r_fplg_037_empty_error_snapshot_no_false_crc_ok(tmp_path: Path) -> None:
    """R-FPLG-037/3: zero-byte garbage snapshot shows explicit errors and never CRC OK."""
    dossier = _dossier_mod()
    p = tmp_path / "empty_garbage.s19"
    p.write_text("CORRUPT_HEADER_1\nCORRUPT_HEADER_2\n", encoding="utf-8")
    snap = _load_snapshot(p)
    assert snap.byte_count == 0
    assert snap.record_count == 0
    assert snap.error_count > 0

    doc = dossier.render_compact_dossier(snap, width=64, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=64)
    assert "CRC OK" not in doc.plain
    assert "CRC N/A" in doc.plain
    assert "empty" in doc.plain.lower() or re.search(r"(?<!\d)0\s*B\b", doc.plain)
    assert "CORRUPT_HEADER_1" in doc.plain


# ===========================================================================
# R-FPLG-038: Load failure, spoofed symlink, FIFO, custom cap, zero pre-stat
# ===========================================================================


def test_r_fplg_038_missing_file_returns_compact_error_notice(tmp_path: Path) -> None:
    """R-FPLG-038/1: missing supported .s19 returns compact sanitized Text without raising."""
    dossier = _dossier_mod()
    missing = tmp_path / "does_not_exist.s19"

    doc = dossier.render_dossier_for_path(missing, width=56, pal=DARK_CUSTOM_PALETTE)
    assert doc is not None
    _assert_dossier_invariants(doc, effective_width=56)
    _assert_no_terminal_hazards(doc.plain)
    assert "press I" not in doc.plain


def test_r_fplg_038_symlink_spoofed_name_not_misclassified_as_oversize(tmp_path: Path) -> None:
    """R-FPLG-038/2: symlink named 'File exceeds size limit (9 > 1 bytes).s19' is NOT oversize."""
    dossier = _dossier_mod()
    target = _write_clean_s19(tmp_path / "real_target.s19")
    spoof_link = tmp_path / "File exceeds size limit (9 > 1 bytes).s19"
    os.symlink(target, spoof_link)

    doc = dossier.render_dossier_for_path(spoof_link, width=68, pal=DARK_CUSTOM_PALETTE)
    assert doc is not None
    _assert_dossier_invariants(doc, effective_width=68)
    _assert_no_terminal_hazards(doc.plain)
    assert "8 MiB" not in doc.plain
    assert "to inspect" not in doc.plain.lower()
    assert "BOOTLOADER_V1" not in doc.plain


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX mkfifo unavailable")
def test_r_fplg_038_fifo_returns_compact_error_notice(tmp_path: Path) -> None:
    """R-FPLG-038/3: POSIX FIFO returns compact sanitized notice without blocking or raising."""
    dossier = _dossier_mod()
    fifo_path = tmp_path / "stream.s19"
    os.mkfifo(fifo_path)

    doc = dossier.render_dossier_for_path(fifo_path, width=60, pal=DARK_CUSTOM_PALETTE)
    assert doc is not None
    _assert_dossier_invariants(doc, effective_width=60)
    _assert_no_terminal_hazards(doc.plain)
    assert "to inspect" not in doc.plain.lower()


def test_r_fplg_038_oversized_file_shows_active_cap_and_key_i(tmp_path: Path) -> None:
    """R-FPLG-038/4: oversized file skips parsing and shows active cap + key I."""
    dossier = _dossier_mod()
    big_s19 = tmp_path / "big_image.s19"
    records = [
        _srec("S0", 0, b"BIG"),
        _srec("S3", 0x10000000, b"SHOULD_NOT_BE_PARSED"),
    ]
    # Pad past 2 KiB with valid S3 records.
    for i in range(60):
        records.append(_srec("S3", 0x10000100 + i * 16, b"\x5A" * 16))
    records.append(_srec("S7", 0x10000000, b""))
    big_s19.write_text("\n".join(records) + "\n", encoding="utf-8")
    assert big_s19.stat().st_size > 2048

    doc = dossier.render_dossier_for_path(
        big_s19,
        width=68,
        pal=DARK_CUSTOM_PALETTE,
        max_file_bytes=2048,
    )
    assert doc is not None
    _assert_dossier_invariants(doc, effective_width=68)
    _assert_no_terminal_hazards(doc.plain)
    assert "SHOULD_NOT_BE_PARSED" not in doc.plain
    assert "8 MiB" not in doc.plain
    assert re.search(r"\b2(?:\.0)?\s*Ki?B\b|\b2048\b", doc.plain, re.IGNORECASE), (
        f"Expected active cap (2 KiB / 2048) in oversize notice:\n{doc.plain}"
    )
    assert re.search(r"\bI\b", doc.plain), f"Expected key 'I' hint in oversize notice:\n{doc.plain}"


def test_r_fplg_038_single_loader_zero_direct_stat_or_lstat(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-038/5: delegates strictly to one load_image_snapshot call with zero direct stat/lstat."""
    dossier = _dossier_mod()
    eng = _engine_mod()
    sample_path = _write_clean_s19(tmp_path / "spy_target.s19")
    preloaded = eng.load_image_snapshot(sample_path)
    assert preloaded.snapshot is not None

    calls: list[tuple[Path, int]] = []

    def spy_loader(path: Path, max_bytes: int = 33554432) -> Any:
        calls.append((path, max_bytes))
        return preloaded

    def forbid_io(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Direct filesystem stat/lstat/open outside load_image_snapshot is forbidden")

    with monkeypatch.context() as mp:
        mp.setattr(eng, "load_image_snapshot", spy_loader)
        if hasattr(dossier, "load_image_snapshot"):
            mp.setattr(dossier, "load_image_snapshot", spy_loader)
        mp.setattr(os, "stat", forbid_io)
        mp.setattr(os, "lstat", forbid_io)
        mp.setattr(Path, "stat", forbid_io)
        mp.setattr(Path, "lstat", forbid_io)
        mp.setattr(builtins, "open", forbid_io)

        doc = dossier.render_dossier_for_path(sample_path, width=64, pal=DARK_CUSTOM_PALETTE)
        dossier.render_dossier_for_path(sample_path, width=64, max_file_bytes=4096)
        dossier.render_dossier_for_path(sample_path, width=64, max_file_bytes=True)
        dossier.render_dossier_for_path(sample_path, width=64, max_file_bytes=-1)

    assert doc is not None
    _assert_dossier_invariants(doc, effective_width=64)
    assert calls == [
        (sample_path, dossier.MAX_DOSSIER_FILE_BYTES),
        (sample_path, 4096),
        (sample_path, dossier.MAX_DOSSIER_FILE_BYTES),
        (sample_path, dossier.MAX_DOSSIER_FILE_BYTES),
    ]


# ===========================================================================
# R-FPLG-039: Hostile input sanitization (filename, error samples, ASCII)
# ===========================================================================


def test_r_fplg_039_hostile_filename_sanitized(tmp_path: Path) -> None:
    """R-FPLG-039/1: hostile filename with CSI/OSC-52/C0/C1/bidi is stripped clean on load-error and oversize notices."""
    dossier = _dossier_mod()
    hostile_name = "\x1b[31mRED\x1b[0m\x1b]52;c;ZGF0YQ==\x07\x07\x08\x9b2J\u202eSPOOF.s19"

    # Load-error path sanitizes hostile missing filename and preserves visible stem.
    doc_err = dossier.render_dossier_for_path(tmp_path / hostile_name, width=80, pal=DARK_CUSTOM_PALETTE)
    assert doc_err is not None
    _assert_dossier_invariants(doc_err, effective_width=80)
    _assert_no_terminal_hazards(doc_err.plain)
    assert "REDSPOOF.s19" in doc_err.plain

    # Oversize notice path also sanitizes hostile filename on real oversized file (POSIX) or via small cap.
    if os.name != "nt":
        real_hostile = _write_clean_s19(tmp_path / hostile_name)
        doc_over = dossier.render_dossier_for_path(
            real_hostile, width=80, pal=DARK_CUSTOM_PALETTE, max_file_bytes=16
        )
        assert doc_over is not None
        _assert_dossier_invariants(doc_over, effective_width=80)
        _assert_no_terminal_hazards(doc_over.plain)
        assert "REDSPOOF.s19" in doc_over.plain


def test_r_fplg_039_hostile_error_samples_sanitized(tmp_path: Path) -> None:
    """R-FPLG-039/2: hostile error_samples with CSI/OSC-52/C0/C1/bidi are stripped clean."""
    dossier = _dossier_mod()
    base = _load_snapshot(_write_clean_s19(tmp_path / "err_san.s19"))
    snap = dataclasses.replace(
        base,
        error_count=2,
        error_samples=(
            "\x1b[31mERR_CSI\x1b[0m \x1b]52;c;YWJj\x07 \x07\x08\u202eSAFE_ONE",
            "\x9b31mC1_ALERT\x1b]52;c;YWJj\x1b\\\u2066SAFE_TWO",
        ),
    )

    doc = dossier.render_compact_dossier(snap, width=80, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc, effective_width=80)
    _assert_no_terminal_hazards(doc.plain)
    assert "ERR_CSI" in doc.plain
    assert "C1_ALERT" in doc.plain


def test_r_fplg_039_hostile_decoded_ascii_sanitized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-039/3: hostile decoded ASCII strings with CSI/OSC-52/C0/C1/bidi are stripped."""
    dossier = _dossier_mod()
    eng = _engine_mod()

    # 1. Real S19 image containing raw ESC, BEL, C1, and UTF-8 RLO bytes.
    raw_path = tmp_path / "raw_esc.s19"
    raw_payload = b"\x1b[31mRAW_ESC\x07\x9b\xe2\x80\xaeCLEAN_ASCII_TAG\x00"
    raw_path.write_text(
        "\n".join([_srec("S3", 0x10000000, raw_payload), _srec("S7", 0x10000000, b"")]) + "\n",
        encoding="utf-8",
    )
    snap = _load_snapshot(raw_path)
    doc_raw = dossier.render_compact_dossier(snap, width=80, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc_raw, effective_width=80)
    _assert_no_terminal_hazards(doc_raw.plain)

    # 2. Defensive sanitization when TopAsciiString.text carries terminal escapes & bidi.
    hostile_top = (
        eng.TopAsciiString(
            address=0x10000000,
            text="\x1b[31mASCII_CSI\x1b[0m\x1b]52;c;YWJj\x07\x07\x08\x9b2J\u202eASCII_TAIL",
            length=42,
        ),
    )

    def fake_extract_top_ascii(snapshot: Any, min_len: int = 4, limit: int = 8) -> Any:
        return hostile_top[:limit]

    monkeypatch.setattr(eng, "extract_top_ascii", fake_extract_top_ascii)
    if hasattr(dossier, "extract_top_ascii"):
        monkeypatch.setattr(dossier, "extract_top_ascii", fake_extract_top_ascii)

    doc_injected = dossier.render_compact_dossier(snap, width=80, pal=DARK_CUSTOM_PALETTE)
    _assert_dossier_invariants(doc_injected, effective_width=80)
    _assert_no_terminal_hazards(doc_injected.plain)
    assert "ASCII_CSI" in doc_injected.plain


# ===========================================================================
# R-FPLG-040: S19FolioPlugin class/instance contract
# ===========================================================================


def test_r_fplg_040_plugin_metadata_attributes() -> None:
    """R-FPLG-040/1: class and instance expose exact api_version==1 (int), id, and label."""
    mod = _plugin_mod()
    cls = mod.S19FolioPlugin
    inst = cls()

    for target in (cls, inst):
        assert type(target.api_version) is int
        assert target.api_version == 1
        assert target.id == "s19"
        assert target.label == "S19 Inspector"

    assert type(mod.PLUGIN_API_VERSION) is int and mod.PLUGIN_API_VERSION == 1
    assert mod.PLUGIN_ID == "s19"
    assert mod.PLUGIN_LABEL == "S19 Inspector"


def test_r_fplg_040_plugin_extensions_tuple() -> None:
    """R-FPLG-040/2: class and instance expose exact 7-extension tuple."""
    mod = _plugin_mod()
    cls = mod.S19FolioPlugin
    inst = cls()

    assert cls.extensions == EXPECTED_EXTENSIONS
    assert inst.extensions == EXPECTED_EXTENSIONS
    assert isinstance(inst.extensions, tuple)
    assert mod.PLUGIN_EXTENSIONS == EXPECTED_EXTENSIONS


def test_r_fplg_040_plugin_required_methods_callable() -> None:
    """R-FPLG-040/3: matches, render_dossier, and open_screen are callable."""
    mod = _plugin_mod()
    inst = mod.S19FolioPlugin()

    assert callable(inst.matches)
    assert callable(inst.render_dossier)
    assert callable(inst.open_screen)


# ===========================================================================
# R-FPLG-041: Pure lexical matches on all 7 extensions with zero I/O
# ===========================================================================


@pytest.mark.parametrize("ext", EXPECTED_EXTENSIONS)
def test_r_fplg_041_matches_all_seven_extensions_lowercase(ext: str) -> None:
    """R-FPLG-041/1: all 7 lowercase extensions return strict bool True."""
    dossier = _dossier_mod()
    plugin = _plugin_mod().S19FolioPlugin()
    candidate = Path(f"nonexistent_dir/firmware{ext}")

    r_plugin = plugin.matches(candidate)
    r_helper = dossier.is_supported_image_path(candidate)

    assert type(r_plugin) is bool and r_plugin is True
    assert type(r_helper) is bool and r_helper is True


@pytest.mark.parametrize(
    "name",
    [
        "FW.HEX",
        "FW.IHEX",
        "FW.MOT",
        "FW.S19",
        "FW.S28",
        "FW.S37",
        "FW.SREC",
        "Mixed.HeX",
        "Mixed.IhEx",
        "Mixed.MoT",
        "Mixed.S19",
        "Mixed.s28",
        "Mixed.S37",
        "Mixed.SrEc",
    ],
)
def test_r_fplg_041_matches_all_seven_extensions_upper_and_mixed_case(name: str) -> None:
    """R-FPLG-041/2: uppercase and mixed-case extensions return strict bool True."""
    dossier = _dossier_mod()
    plugin = _plugin_mod().S19FolioPlugin()
    candidate = Path(name)

    r_plugin = plugin.matches(candidate)
    r_helper = dossier.is_supported_image_path(candidate)

    assert type(r_plugin) is bool and r_plugin is True
    assert type(r_helper) is bool and r_helper is True


def test_r_fplg_041_matches_zero_filesystem_io(monkeypatch: pytest.MonkeyPatch) -> None:
    """R-FPLG-041/3: matches() and is_supported_image_path() perform zero filesystem I/O."""
    dossier = _dossier_mod()
    plugin = _plugin_mod().S19FolioPlugin()

    def forbid_io(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Filesystem I/O is forbidden during lexical matches()")

    results: list[tuple[bool, bool]] = []
    with monkeypatch.context() as mp:
        mp.setattr(os, "stat", forbid_io)
        mp.setattr(os, "lstat", forbid_io)
        mp.setattr(Path, "stat", forbid_io)
        mp.setattr(Path, "lstat", forbid_io)
        mp.setattr(builtins, "open", forbid_io)

        for ext in EXPECTED_EXTENSIONS:
            for variant in (ext.lower(), ext.upper()):
                p = Path(f"ghost/ecu{variant}")
                results.append((plugin.matches(p), dossier.is_supported_image_path(p)))

    for r1, r2 in results:
        assert type(r1) is bool and r1 is True
        assert type(r2) is bool and r2 is True


# ===========================================================================
# R-FPLG-042: Hostile / non-matching paths return strict bool False
# ===========================================================================


@pytest.mark.parametrize(
    "bad_input",
    [
        "fw.s19",
        b"fw.s19",
        None,
        123,
        PurePosixPath("fw.s19"),
        PureWindowsPath("fw.s19"),
    ],
)
def test_r_fplg_042_non_path_inputs_return_strict_false(bad_input: Any) -> None:
    """R-FPLG-042/1: non-Path inputs (str, None, int, PurePath) return strict bool False."""
    dossier = _dossier_mod()
    plugin = _plugin_mod().S19FolioPlugin()

    r1 = plugin.matches(bad_input)
    r2 = dossier.is_supported_image_path(bad_input)

    assert type(r1) is bool and r1 is False
    assert type(r2) is bool and r2 is False


@pytest.mark.parametrize(
    "unsupported",
    [
        Path("fw.bin"),
        Path("fw.elf"),
        Path("fw.a2l"),
        Path("fw.s19.bak"),
        Path("fw.hex.gz"),
    ],
)
def test_r_fplg_042_unsupported_extensions_return_strict_false(unsupported: Path) -> None:
    """R-FPLG-042/2: unsupported extensions return strict bool False."""
    dossier = _dossier_mod()
    plugin = _plugin_mod().S19FolioPlugin()

    r1 = plugin.matches(unsupported)
    r2 = dossier.is_supported_image_path(unsupported)

    assert type(r1) is bool and r1 is False
    assert type(r2) is bool and r2 is False


@pytest.mark.parametrize("dot_or_empty", [Path(".s19"), Path(".hex"), Path("firmware"), Path("")])
def test_r_fplg_042_empty_suffix_paths_return_strict_false(dot_or_empty: Path) -> None:
    """R-FPLG-042/3: empty suffix / dotfile paths return strict bool False."""
    dossier = _dossier_mod()
    plugin = _plugin_mod().S19FolioPlugin()

    r1 = plugin.matches(dot_or_empty)
    r2 = dossier.is_supported_image_path(dot_or_empty)

    assert type(r1) is bool and r1 is False
    assert type(r2) is bool and r2 is False


@pytest.mark.parametrize("nul_path", [Path("a\x00.s19"), Path("dir\x00sub/fw.hex")])
def test_r_fplg_042_embedded_nul_paths_return_strict_false(nul_path: Path) -> None:
    """R-FPLG-042/4: embedded NUL byte paths return strict bool False without raising."""
    dossier = _dossier_mod()
    plugin = _plugin_mod().S19FolioPlugin()

    r1 = plugin.matches(nul_path)
    r2 = dossier.is_supported_image_path(nul_path)

    assert type(r1) is bool and r1 is False
    assert type(r2) is bool and r2 is False


def test_r_fplg_042_hostile_path_subclass_raising_returns_strict_false() -> None:
    """R-FPLG-042/5: hostile Path subclass raising in .suffix or __fspath__ returns strict False."""
    dossier = _dossier_mod()
    plugin = _plugin_mod().S19FolioPlugin()

    concrete_path_cls = type(Path())

    class _HostileSuffixPath(concrete_path_cls):  # type: ignore[misc, valid-type]
        @property
        def suffix(self) -> str:
            raise RuntimeError("hostile suffix error")

    class _HostileFspathPath(concrete_path_cls):  # type: ignore[misc, valid-type]
        def __fspath__(self) -> str:
            raise OSError("hostile fspath error")

    for hostile in (_HostileSuffixPath("fw.s19"), _HostileFspathPath("fw.s19")):
        r1 = plugin.matches(hostile)
        r2 = dossier.is_supported_image_path(hostile)
        assert type(r1) is bool and r1 is False
        assert type(r2) is bool and r2 is False


# ===========================================================================
# R-FPLG-043: render_dossier / render_dossier_for_path returns None without I/O
# ===========================================================================


@pytest.mark.parametrize(
    "bad_input",
    ["fw.s19", None, 123, PurePosixPath("fw.s19")],
)
def test_r_fplg_043_non_path_returns_none_without_io(
    bad_input: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-043/1: non-Path inputs return None without raising or disk I/O."""
    dossier = _dossier_mod()
    plugin = _plugin_mod().S19FolioPlugin()

    def forbid_io(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Disk I/O must not occur for non-Path input")

    with monkeypatch.context() as mp:
        mp.setattr(os, "stat", forbid_io)
        mp.setattr(os, "lstat", forbid_io)
        mp.setattr(builtins, "open", forbid_io)
        r1 = plugin.render_dossier(bad_input, 60, {})
        r2 = dossier.render_dossier_for_path(bad_input, 60, {})

    assert r1 is None
    assert r2 is None


def test_r_fplg_043_embedded_nul_returns_none_without_io(monkeypatch: pytest.MonkeyPatch) -> None:
    """R-FPLG-043/2: embedded NUL path returns None without raising or disk I/O."""
    dossier = _dossier_mod()
    plugin = _plugin_mod().S19FolioPlugin()
    nul_path = Path("a\x00.s19")

    def forbid_io(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Disk I/O must not occur for embedded-NUL path")

    with monkeypatch.context() as mp:
        mp.setattr(os, "stat", forbid_io)
        mp.setattr(os, "lstat", forbid_io)
        mp.setattr(builtins, "open", forbid_io)
        r1 = plugin.render_dossier(nul_path, 60, {})
        r2 = dossier.render_dossier_for_path(nul_path, 60, {})

    assert r1 is None
    assert r2 is None


def test_r_fplg_043_empty_suffix_returns_none_without_io(monkeypatch: pytest.MonkeyPatch) -> None:
    """R-FPLG-043/3: empty-suffix dotfile Path('.s19') returns None without disk I/O."""
    dossier = _dossier_mod()
    plugin = _plugin_mod().S19FolioPlugin()
    dot_path = Path(".s19")

    def forbid_io(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Disk I/O must not occur for empty-suffix path")

    with monkeypatch.context() as mp:
        mp.setattr(os, "stat", forbid_io)
        mp.setattr(os, "lstat", forbid_io)
        mp.setattr(builtins, "open", forbid_io)
        r1 = plugin.render_dossier(dot_path, 60, {})
        r2 = dossier.render_dossier_for_path(dot_path, 60, {})

    assert r1 is None
    assert r2 is None


def test_r_fplg_043_unsupported_bin_returns_none_without_io_or_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-043/4: existing .bin returns None without calling loader, disk I/O, or mutating pal."""
    dossier = _dossier_mod()
    eng = _engine_mod()
    plugin = _plugin_mod().S19FolioPlugin()

    bin_file = tmp_path / "firmware.bin"
    bin_file.write_bytes(b"\x00\x01\x02\x03")

    def forbid(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Loader/disk I/O must not be invoked for unsupported .bin")

    caller_pal = {"accent": "#aabbcc"}
    caller_before = dict(caller_pal)

    with monkeypatch.context() as mp:
        mp.setattr(eng, "load_image_snapshot", forbid)
        if hasattr(dossier, "load_image_snapshot"):
            mp.setattr(dossier, "load_image_snapshot", forbid)
        mp.setattr(os, "stat", forbid)
        mp.setattr(os, "lstat", forbid)
        mp.setattr(builtins, "open", forbid)
        r1 = plugin.render_dossier(bin_file, 60, caller_pal)
        r2 = dossier.render_dossier_for_path(bin_file, 60, caller_pal)

    assert r1 is None
    assert r2 is None
    assert caller_pal == caller_before


# ===========================================================================
# R-FPLG-044: create_plugin(), open_screen(), pyproject.toml + wheel metadata
# ===========================================================================


def test_r_fplg_044_create_plugin_returns_fresh_instances() -> None:
    """R-FPLG-044/1: create_plugin() returns fresh S19FolioPlugin instances."""
    mod = _plugin_mod()
    p1 = mod.create_plugin()
    p2 = mod.create_plugin()

    assert isinstance(p1, mod.S19FolioPlugin)
    assert isinstance(p2, mod.S19FolioPlugin)
    assert p1 is not p2
    assert type(p1.api_version) is int and p1.api_version == 1
    assert p1.id == "s19"
    assert p1.label == "S19 Inspector"


def test_r_fplg_044_open_screen_returns_none_without_raising(tmp_path: Path) -> None:
    """R-FPLG-044/2 (wired in inc-3): open_screen returns None on bad/unsupported inputs and S19InspectorScreen on supported paths."""
    from s19_app.folio_plugin.screen import S19InspectorScreen

    plugin = _plugin_mod().create_plugin()
    valid_s19 = _write_clean_s19(tmp_path / "open_test.s19")
    missing_s19 = tmp_path / "missing.s19"

    invalid_cases: list[tuple[Any, Any]] = [
        (tmp_path / "unsupported.bin", {}),
        (Path("a\x00.s19"), {}),
        (None, None),
        ("not_a_path.s19", 42),
    ]
    for path_arg, pal_arg in invalid_cases:
        assert plugin.open_screen(path_arg, pal_arg) is None

    dark_copy = dict(DARK_CUSTOM_PALETTE)
    supported_cases: list[tuple[Path, Mapping[str, str]]] = [
        (valid_s19, dark_copy),
        (valid_s19, MappingProxyType(LIGHT_LEDGER_PALETTE)),
        (missing_s19, {}),
    ]
    for path_arg, pal_arg in supported_cases:
        scr = plugin.open_screen(path_arg, pal_arg)
        assert isinstance(scr, S19InspectorScreen)
    assert dark_copy == DARK_CUSTOM_PALETTE


def test_r_fplg_044_pyproject_and_wheel_metadata_declare_folio_entry_point(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-FPLG-044/3: pyproject.toml and built wheel entry_points.txt declare folio.plugins s19."""
    import setuptools.build_meta

    pyproject_path = REPO_ROOT / "pyproject.toml"
    parsed = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    entry_points = parsed.get("project", {}).get("entry-points", {})
    assert "folio.plugins" in entry_points, "Missing [project.entry-points.\"folio.plugins\"] in pyproject.toml"
    assert entry_points["folio.plugins"].get("s19") == "s19_app.folio_plugin:create_plugin"

    monkeypatch.chdir(REPO_ROOT)
    monkeypatch.setattr(sys, "argv", list(sys.argv))
    dist_info_dir = setuptools.build_meta.prepare_metadata_for_build_wheel(str(tmp_path))
    ep_file = tmp_path / dist_info_dir / "entry_points.txt"
    assert ep_file.is_file(), f"entry_points.txt not generated at {ep_file}"

    cfg = configparser.ConfigParser()
    cfg.read(ep_file, encoding="utf-8")
    assert cfg.has_section("folio.plugins"), (
        f"[folio.plugins] section missing from entry_points.txt:\n{ep_file.read_text(encoding='utf-8')}"
    )
    assert cfg.get("folio.plugins", "s19") == "s19_app.folio_plugin:create_plugin"


# ===========================================================================
# R-FPLG-045: Zero imports of folio, textual, or s19_app.tui in clean subprocess
# ===========================================================================


def _run_isolated_python(code: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{existing_pp}" if existing_pp else str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_r_fplg_045_import_plugin_package_no_forbidden_modules() -> None:
    """R-FPLG-045/1: importing s19_app.folio_plugin and dossier imports none of folio/textual/tui."""
    script = """
import sys
import s19_app.folio_plugin
import s19_app.folio_plugin.dossier

forbidden_roots = ("folio", "textual", "s19_app.tui")
leaked = sorted(
    m for m in sys.modules
    if any(m == root or m.startswith(root + ".") for root in forbidden_roots)
)
assert not leaked, f"Forbidden modules imported: {leaked}"
print("CLEAN_IMPORT_OK")
"""
    proc = _run_isolated_python(script)
    assert proc.returncode == 0, f"Subprocess failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "CLEAN_IMPORT_OK" in proc.stdout


def test_r_fplg_045_execute_plugin_operations_no_forbidden_modules(tmp_path: Path) -> None:
    """R-FPLG-045/2 (wired in inc-3): matches/render_dossier/unsupported open_screen import zero forbidden modules, supported open_screen never imports folio."""
    sample_s19 = _write_clean_s19(tmp_path / "isolated_exec.s19")
    unsupported_bin = tmp_path / "unsupported.bin"
    script = f"""
import sys
from pathlib import Path
from s19_app.folio_plugin import create_plugin

p = Path({str(sample_s19)!r})
u = Path({str(unsupported_bin)!r})
plugin = create_plugin()
assert plugin.matches(p) is True
doc = plugin.render_dossier(p, 60, {{}})
assert doc is not None and "S19" in doc.plain
assert plugin.open_screen(u, {{}}) is None

forbidden_roots = ("folio", "textual", "s19_app.tui")
leaked = sorted(
    m for m in sys.modules
    if any(m == root or m.startswith(root + ".") for root in forbidden_roots)
)
assert not leaked, f"Forbidden modules imported during headless operations: {{leaked}}"

scr = plugin.open_screen(p, {{}})
assert scr is not None
folio_leaked = sorted(
    m for m in sys.modules
    if m == "folio" or m.startswith("folio.")
)
assert not folio_leaked, f"folio module imported during open_screen: {{folio_leaked}}"
print("CLEAN_EXEC_OK")
"""
    proc = _run_isolated_python(script)
    assert proc.returncode == 0, f"Subprocess failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "CLEAN_EXEC_OK" in proc.stdout
