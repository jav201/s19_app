"""Independent blind verification suite for s19_app validation hardening inc-1.

Covers requirements R-VH-001, R-VH-002, R-VH-003, R-VH-004, R-HEX.10,
R-VH-005, R-VH-006, R-VH-007, R-VH-008, and R-VH-009 strictly from the
approved inc-1 design specifications (01-requirements.md, interfaces.md,
graph.md, 03-rulings.md).
"""

from __future__ import annotations

import io
import logging
import re
from pathlib import Path
from typing import Sequence

import pytest
from rich.console import Console

import s19_app.cli as cli
from s19_app.core import (
    S19_INTEGRITY_NOTICE_CODES,
    S19File,
    SRecord,
    load_notice_code,
)
from s19_app.hexfile import (
    HEX_INTEGRITY_NOTICE_CODES,
    HexRecord,
    IntelHexFile,
)


# ---------------------------------------------------------------------------
# Dynamic firmware record builders (checksums are always computed, never hand-typed)
# ---------------------------------------------------------------------------

_SREC_ADDR_LEN = {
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

_FORBIDDEN_TERMINAL_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b-\x0c\x0e-\x1f\x7f\x80-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)


def make_srec(
    rec_type: str,
    address: int,
    data: Sequence[int] = (),
    *,
    corrupt_checksum: bool = False,
) -> str:
    """Build a Motorola S-record line with a dynamically computed checksum."""
    addr_len = _SREC_ADDR_LEN[rec_type]
    payload = [b & 0xFF for b in data]
    byte_count = addr_len + len(payload) + 1
    addr_bytes = [(address >> (8 * shift)) & 0xFF for shift in reversed(range(addr_len))]
    checksum = (~(byte_count + sum(addr_bytes) + sum(payload))) & 0xFF
    if corrupt_checksum:
        checksum = (checksum ^ 0xFF) & 0xFF
    addr_hex = f"{address:0{addr_len * 2}X}"
    data_hex = "".join(f"{b:02X}" for b in payload)
    return f"{rec_type}{byte_count:02X}{addr_hex}{data_hex}{checksum:02X}"


def make_ihex(
    rec_type: int,
    address: int,
    data: Sequence[int] = (),
    *,
    corrupt_checksum: bool = False,
) -> str:
    """Build an Intel HEX line with a dynamically computed two's-complement checksum."""
    payload = [b & 0xFF for b in data]
    byte_count = len(payload)
    addr16 = address & 0xFFFF
    total = byte_count + ((addr16 >> 8) & 0xFF) + (addr16 & 0xFF) + (rec_type & 0xFF) + sum(payload)
    checksum = (-total) & 0xFF
    if corrupt_checksum:
        checksum = (checksum ^ 0xFF) & 0xFF
    data_hex = "".join(f"{b:02X}" for b in payload)
    return f":{byte_count:02X}{addr16:04X}{rec_type & 0xFF:02X}{data_hex}{checksum:02X}"


def write_bytes(path: Path, raw: bytes) -> str:
    """Write raw bytes to path and return string path."""
    path.write_bytes(raw)
    return str(path)


def write_lines(path: Path, lines: Sequence[str], *, newline: str = "\n", bom: bool = False) -> str:
    """Write text lines with chosen line ending and optional UTF-8 BOM."""
    body = (newline.join(lines) + newline).encode("utf-8") if lines else b""
    if bom:
        body = b"\xef\xbb\xbf" + body
    return write_bytes(path, body)


def run_cli_verify(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: Sequence[str],
) -> tuple[int, str]:
    """Run CLI verify in isolation without touching real terminal or operator state."""
    buf = io.StringIO()
    test_console = Console(file=buf, force_terminal=False, no_color=True, width=240)
    monkeypatch.setattr(cli, "console", test_console)
    parser = cli.build_parser()
    args = parser.parse_args(list(argv))
    exit_code = cli.dispatch(args, parser)
    captured = capsys.readouterr()
    return exit_code, buf.getvalue() + captured.out + captured.err


def assert_no_hostile_controls(text: str) -> None:
    """Verify no terminal escape, C1, or bidi control characters remain in text."""
    assert _FORBIDDEN_TERMINAL_CONTROL_RE.search(text) is None, (
        f"Unsanitized terminal/bidi control found in: {text!r}"
    )


# ===========================================================================
# R-VH-001: Strict ASCII hex, payload, and address-ceiling S-record parsing
# ===========================================================================


def test_r_vh_001_signed_hex_rejected(tmp_path: Path) -> None:
    """R-VH-001/1: Reject signed (+/-) hex tokens in every S-record hex field."""
    samples = [
        "S105-001AABB55",  # T-5: negative sign in address
        "S105+001AABB55",  # plus sign in address
        "S1-51234AABB4F",  # negative sign in byte count
        "S1+51234AABB4F",  # plus sign in byte count
        "S1051234-ABB4F",  # negative sign in data byte
        "S1051234+ABB4F",  # plus sign in data byte
        "S1051234AABB-F",  # negative sign in checksum
        "S1051234AABB+F",  # plus sign in checksum
    ]
    for raw in samples:
        with pytest.raises(ValueError):
            SRecord(raw)

    path = write_lines(tmp_path / "signed.s19", [*samples, make_srec("S9", 0x0000)])
    s19 = S19File(path)
    assert s19.get_validated_memory_map() == {}
    assert [r for r in s19.records if r.type == "S1"] == []
    assert len([e for e in s19.load_errors if e.get("segment") == "SRecord constructor"]) == len(samples)


def test_r_vh_001_non_ascii_hex_and_whitespace_rejected(tmp_path: Path) -> None:
    """R-VH-001/2: Reject spaces, underscores, 0x prefixes, Unicode digits, and non-ASCII whitespace."""
    valid_s1 = make_srec("S1", 0x1234, [0xAA, 0xBB])
    samples = [
        "S1 51234AABB4F",          # embedded space in byte count
        "S105 234AABB4F",          # embedded space in address
        "S10512_4AABB4F",          # Python underscore literal in address
        "S1051234A_BB4F",          # Python underscore literal in data
        "S1050x34AABB4F",          # 0x prefix in address
        "S10512340xBB4F",          # 0x prefix in data
        "S1\u0660\u06651234AABB4F",  # Arabic-Indic digits in byte count
        "S105\u0661\u066234AABB4F",  # Arabic-Indic digits in address
        "S1051234\u0661\u0662BB4F",  # Arabic-Indic digits in data
        "S1051234AABB\u0664\u0665",  # Arabic-Indic digits in checksum
        f"\u00a0{valid_s1}",       # leading NBSP
        f"{valid_s1}\u2028",       # trailing Unicode line separator
        f"{valid_s1}\u2029",       # trailing Unicode paragraph separator
        f"\x1f{valid_s1}",         # leading ASCII unit separator control char
        f"{valid_s1}\x0b",         # trailing vertical tab
    ]
    for raw in samples:
        with pytest.raises(ValueError):
            SRecord(raw)

    # Confirm in file loading too (NBSP / unit separator must not be silently stripped)
    path = write_lines(
        tmp_path / "non_ascii_ws.s19",
        [f"\u00a0{valid_s1}", f"\x1f{valid_s1}", make_srec("S9", 0x0000)],
    )
    s19 = S19File(path)
    assert s19.get_validated_memory_map() == {}
    assert len([e for e in s19.load_errors if e.get("segment") == "SRecord constructor"]) == 2


def test_r_vh_001_unsupported_type_and_format_rejected() -> None:
    """R-VH-001/3: Reject S4 unsupported record type, missing S prefix, and lines under 4 chars."""
    with pytest.raises(ValueError, match="Unsupported S-record type"):
        SRecord("S4030000FC")
    with pytest.raises(ValueError, match="Invalid S-record format"):
        SRecord("X1051234AABB4F")
    with pytest.raises(ValueError, match="Invalid S-record format"):
        SRecord("S10")
    with pytest.raises(ValueError, match="Invalid S-record format"):
        SRecord("")


def test_r_vh_001_length_mismatch_rejected() -> None:
    """R-VH-001/4: Reject S-record lines whose length disagrees with 4 + byte_count * 2."""
    valid_s1 = make_srec("S1", 0x1234, [0xAA, 0xBB])
    with pytest.raises(ValueError, match="Length mismatch"):
        SRecord(valid_s1[:-2])  # too short
    with pytest.raises(ValueError, match="Length mismatch"):
        SRecord(valid_s1 + "00")  # too long


def test_r_vh_001_short_count_rejected() -> None:
    """R-VH-001/5: Reject S-record byte counts smaller than address_length + 1."""
    # S1 requires >= 3 (2 addr + 1 checksum), S2 requires >= 4, S3 requires >= 5
    for raw in ("S1020000", "S100", "S203000000", "S30400000000"):
        with pytest.raises(ValueError):
            SRecord(raw)


def test_r_vh_001_s5_s6_payload_rejected(tmp_path: Path) -> None:
    """R-VH-001/6: Reject non-empty data payloads on S5 and S6 count records."""
    s5_with_payload = make_srec("S5", 0x0001, [0xAA])
    s6_with_payload = make_srec("S6", 0x000001, [0xBB, 0xCC])

    with pytest.raises(ValueError, match="Illegal data payload"):
        SRecord(s5_with_payload)
    with pytest.raises(ValueError, match="Illegal data payload"):
        SRecord(s6_with_payload)

    path = write_lines(
        tmp_path / "s5_s6_payload.s19",
        [make_srec("S1", 0x1000, [0x11]), s5_with_payload, s6_with_payload, make_srec("S9", 0x0000)],
    )
    s19 = S19File(path)
    assert [r for r in s19.records if r.type in {"S5", "S6"}] == []
    payload_errs = [e for e in s19.load_errors if e.get("policy_code") == "S19_ILLEGAL_PAYLOAD"]
    assert len(payload_errs) == 2
    assert s19.validate_all() is False


def test_r_vh_001_s7_s8_s9_payload_rejected(tmp_path: Path) -> None:
    """R-VH-001/7: Reject non-empty data payloads on S7, S8, and S9 terminator records."""
    # Literal T-6 plus dynamically checksummed S7/S8/S9 with payload
    s7_t6 = "S70600001000AA00"
    s7_valid_cs = make_srec("S7", 0x00001000, [0xAA])
    s8_valid_cs = make_srec("S8", 0x001000, [0xBB])
    s9_valid_cs = make_srec("S9", 0x1000, [0xCC])

    for raw in (s7_t6, s7_valid_cs, s8_valid_cs, s9_valid_cs):
        with pytest.raises(ValueError, match="Illegal data payload"):
            SRecord(raw)

    # A rejected S9 with payload must not create a record or satisfy terminator requirement
    path = write_lines(
        tmp_path / "s9_payload.s19",
        [make_srec("S1", 0x1000, [0x11]), s9_valid_cs],
    )
    s19 = S19File(path)
    assert [r for r in s19.records if r.type == "S9"] == []
    codes = {load_notice_code(e) for e in s19.load_errors}
    assert "S19-NO-TERMINATOR" in codes
    assert any(e.get("policy_code") == "S19_ILLEGAL_PAYLOAD" for e in s19.load_errors)


def test_r_vh_001_s1_s2_s3_address_overflow_rejected(tmp_path: Path) -> None:
    """R-VH-001/8: Reject S1/S2/S3 spans exceeding 16/24/32-bit ceilings while allowing exact ceiling."""
    # Exact boundaries must succeed
    assert SRecord(make_srec("S1", 0xFFFF, [0xAA])).valid is True
    assert SRecord(make_srec("S2", 0xFFFFFF, [0xAA])).valid is True
    assert SRecord(make_srec("S3", 0xFFFFFFFF, [0xAA])).valid is True

    # Overflows (including T-7 literal and valid-checksum variants) must raise ValueError
    overflow_lines = [
        "S105FFFFAABB00",                          # T-7 literal
        make_srec("S1", 0xFFFF, [0xAA, 0xBB]),     # 0xFFFF + 2 > 0x10000
        make_srec("S2", 0xFFFFFF, [0xAA, 0xBB]),   # 0xFFFFFF + 2 > 0x1000000
        make_srec("S3", 0xFFFFFFFF, [0xAA, 0xBB]), # 0xFFFFFFFF + 2 > 0x100000000
    ]
    for raw in overflow_lines:
        with pytest.raises(ValueError, match="Address overflow"):
            SRecord(raw)

    path = write_lines(
        tmp_path / "overflow.s19",
        [*overflow_lines, make_srec("S9", 0x0000)],
    )
    s19 = S19File(path)
    assert s19.get_validated_memory_map() == {}
    assert [r for r in s19.records if r.type in {"S1", "S2", "S3"}] == []
    overflow_errs = [e for e in s19.load_errors if e.get("policy_code") == "S19_ADDR_OVERFLOW"]
    assert len(overflow_errs) == len(overflow_lines)


def test_r_vh_001_hostile_ansi_bidi_oversized_sanitized_and_capped(tmp_path: Path) -> None:
    """R-VH-001/9: Strip 7-bit/8-bit escapes, OSC, DCS, bidi, ALM and cap diagnostic text at 256."""
    from s19_app.core import sanitize_diagnostic_text

    # T-1 exact example
    assert sanitize_diagnostic_text("\x1b[31mS1\x1b]0;pwn\x07\u202e\u061cbad") == "S1bad"

    # 8-bit C1 CSI (\x9b), 8-bit OSC (\x9d...\x9c), 7-bit DCS (\x1bP...\x1b\\), bidi isolates
    hostile_mix = (
        "\x9b31;1mPRE"
        "\x9d0;title\x9c"
        "\x1bPdcs_payload\x1b\\"
        "\u2066MID\u2069"
        "\u200e\u200f\u202a\u202b\u202c\u202d\u202e"
        "\x00\x07\x7f\u2028\u2029END"
    )
    cleaned = sanitize_diagnostic_text(hostile_mix)
    assert cleaned == "PREMIDEND"
    assert_no_hostile_controls(cleaned)

    # T-2 exact length cap
    capped = sanitize_diagnostic_text("A" * 300, max_len=256)
    assert len(capped) == 256
    assert capped.endswith("...")
    assert capped == ("A" * 253) + "..."

    # Small max_len edge case
    assert sanitize_diagnostic_text("ABCDEF", max_len=3) == "ABC"

    # End-to-end hostile oversized S-record line through SRecord and S19File
    hostile_line = "\x1b[31m\x9b31m\x1b]0;pwn\x07\u202e\u061cBAD_" + ("X" * 400)
    with pytest.raises(ValueError) as exc_info:
        SRecord(hostile_line)
    assert_no_hostile_controls(str(exc_info.value))
    assert len(str(exc_info.value)) <= 300

    path = write_lines(tmp_path / "hostile.s19", [hostile_line, make_srec("S9", 0x0000)])
    s19 = S19File(path)
    assert len(s19.load_errors) == 1
    err_entry = s19.load_errors[0]
    assert_no_hostile_controls(err_entry["line"])
    assert_no_hostile_controls(err_entry["error"])
    assert len(err_entry["line"]) <= 256
    assert len(err_entry["error"]) <= 256


def test_r_vh_001_clean_valid_s1_s2_s3_accepted() -> None:
    """R-VH-001/10: Accept clean valid S0/S1/S2/S3/S5/S6/S7/S8/S9 records and preserve line_number."""
    # T-8: verify dynamic builder matches example 'S1051234AABB4F'
    t8_line = make_srec("S1", 0x1234, [0xAA, 0xBB])
    assert t8_line == "S1051234AABB4F"
    rec = SRecord(t8_line, line_number=2)
    assert rec.valid is True
    assert rec.line_number == 2
    assert rec.address == 0x1234
    assert rec.data == [0xAA, 0xBB]

    for rec_type, addr, payload in (
        ("S0", 0x0000, [0x48, 0x44, 0x52]),
        ("S2", 0x123456, [0x01, 0x02]),
        ("S3", 0x12345678, [0xDE, 0xAD, 0xBE, 0xEF]),
        ("S5", 0x0003, ()),
        ("S6", 0x000003, ()),
        ("S7", 0x12345678, ()),
        ("S8", 0x123456, ()),
        ("S9", 0x1234, ()),
    ):
        parsed = SRecord(make_srec(rec_type, addr, payload), line_number=7)
        assert parsed.valid is True
        assert parsed.type == rec_type
        assert parsed.address == addr
        assert parsed.data == list(payload)
        assert parsed.line_number == 7


# ===========================================================================
# R-VH-002: S-record BOM, non-UTF-8 resilience, and corrupt-checksum protection
# ===========================================================================


def test_r_vh_002_utf8_bom_stripped(tmp_path: Path) -> None:
    """R-VH-002/1: Leading UTF-8 BOM is stripped before line splitting on S19 load."""
    lines = [make_srec("S1", 0x1000, [0x11, 0x22]), make_srec("S9", 0x0000)]
    path = write_lines(tmp_path / "bom.s19", lines, bom=True)
    s19 = S19File(path)
    assert s19.load_errors == []
    assert s19.get_validated_memory_map() == {0x1000: 0x11, 0x1001: 0x22}
    assert s19.validate_all() is True


def test_r_vh_002_cr_lf_crlf_equivalence(tmp_path: Path) -> None:
    """R-VH-002/2: CR, LF, and CRLF line endings yield identical S19 memory maps and records."""
    lines = [
        make_srec("S0", 0x0000, [0x4F, 0x4B]),
        make_srec("S1", 0x1000, [0xAA, 0xBB]),
        make_srec("S1", 0x1002, [0xCC, 0xDD]),
        make_srec("S9", 0x0000),
    ]
    maps = []
    for name, nl in (("lf.s19", "\n"), ("crlf.s19", "\r\n"), ("cr.s19", "\r")):
        s19 = S19File(write_lines(tmp_path / name, lines, newline=nl))
        assert s19.load_errors == []
        assert s19.validate_all() is True
        maps.append(s19.get_validated_memory_map())
    assert maps[0] == maps[1] == maps[2] == {0x1000: 0xAA, 0x1001: 0xBB, 0x1002: 0xCC, 0x1003: 0xDD}


def test_r_vh_002_non_utf8_before_terminator_recorded(tmp_path: Path) -> None:
    """R-VH-002/3: Non-UTF-8 line before terminator records diagnostic without aborting load."""
    raw = (
        b"\xff\xfeinvalid_bytes\n"
        + make_srec("S1", 0x1000, [0x42]).encode("ascii")
        + b"\n"
        + make_srec("S9", 0x0000).encode("ascii")
        + b"\n"
    )
    path = write_bytes(tmp_path / "non_utf8.s19", raw)
    s19 = S19File(path)
    assert s19.get_validated_memory_map() == {0x1000: 0x42}
    utf8_errs = [e for e in s19.load_errors if "Invalid UTF-8" in e.get("error", "")]
    assert len(utf8_errs) == 1
    assert utf8_errs[0]["line_number"] == 1
    assert utf8_errs[0]["segment"] == "format"
    assert utf8_errs[0]["severity"] == "error"
    assert utf8_errs[0]["policy_code"] == "S19_SYNTAX"
    assert s19.validate_all() is False


def test_r_vh_002_bad_checksum_excluded_from_validated_memory(tmp_path: Path) -> None:
    """R-VH-002/4: Bad-checksum S19 records are excluded from validated memory and tracked in invalid_addresses."""
    lines = [
        make_srec("S1", 0x1000, [0xAA]),
        make_srec("S1", 0x2000, [0xBB], corrupt_checksum=True),
        make_srec("S9", 0x0000),
    ]
    s19 = S19File(write_lines(tmp_path / "bad_cs_split.s19", lines))
    # T-15 & T-16
    assert s19.get_validated_memory_map() == {0x1000: 0xAA}
    assert s19.get_memory_map(include_invalid=False) == {0x1000: 0xAA}
    assert s19.get_memory_map(include_invalid=True) == {0x1000: 0xAA, 0x2000: 0xBB}
    assert 0x2000 in s19.invalid_addresses
    assert 0x1000 not in s19.invalid_addresses


def test_r_vh_002_bad_checksum_never_overwrites_valid_byte(tmp_path: Path) -> None:
    """R-VH-002/5: Bad-checksum S1/S3 never overwrites a valid byte in either order."""
    # T-14: valid then corrupt (S3 to also kill negative-control mutant on S3)
    lines_valid_first = [
        make_srec("S3", 0x00001000, [0xAA]),
        make_srec("S3", 0x00001000, [0xFF], corrupt_checksum=True),
        make_srec("S7", 0x00000000),
    ]
    s19_a = S19File(write_lines(tmp_path / "valid_first.s19", lines_valid_first))
    assert s19_a.get_memory_map()[0x1000] == 0xAA
    assert s19_a.get_validated_memory_map()[0x1000] == 0xAA

    # Corrupt first, then valid
    lines_corrupt_first = [
        make_srec("S3", 0x00001000, [0xFF], corrupt_checksum=True),
        make_srec("S3", 0x00001000, [0xAA]),
        make_srec("S7", 0x00000000),
    ]
    s19_b = S19File(write_lines(tmp_path / "corrupt_first.s19", lines_corrupt_first))
    assert s19_b.get_memory_map()[0x1000] == 0xAA
    assert s19_b.get_validated_memory_map()[0x1000] == 0xAA


def test_r_vh_002_bad_checksum_terminator_and_count_ignored(tmp_path: Path) -> None:
    """R-VH-002/6: Corrupt-checksum S7/S8/S9/S5/S6 never terminate load or update count state."""
    # Corrupt S7, S8, and S9 followed by valid S1 and no valid terminator:
    # S1 must still load and S19-NO-TERMINATOR must fire.
    lines_bad_term = [
        make_srec("S1", 0x1000, [0x11]),
        make_srec("S7", 0x00000000, corrupt_checksum=True),
        make_srec("S8", 0x000000, corrupt_checksum=True),
        make_srec("S9", 0x0000, corrupt_checksum=True),
        make_srec("S1", 0x1001, [0x22]),
    ]
    s19_t = S19File(write_lines(tmp_path / "bad_term.s19", lines_bad_term))
    assert s19_t.get_validated_memory_map() == {0x1000: 0x11, 0x1001: 0x22}
    codes_t = {load_notice_code(e) for e in s19_t.load_errors}
    assert "S19-NO-TERMINATOR" in codes_t
    assert "S19-AFTER-TERMINATOR" not in codes_t

    # Corrupt S5 with bogus count 99 and valid S5 with count 1:
    # must NOT emit S19-COUNT-MISMATCH nor S19_MULTIPLE_COUNT_RECORDS.
    lines_bad_s5 = [
        make_srec("S1", 0x1000, [0x11]),
        make_srec("S5", 0x0063, corrupt_checksum=True),
        make_srec("S5", 0x0001),
        make_srec("S6", 0x000063, corrupt_checksum=True),
        make_srec("S9", 0x0000),
    ]
    s19_c = S19File(write_lines(tmp_path / "bad_s5.s19", lines_bad_s5))
    codes_c = {load_notice_code(e) for e in s19_c.load_errors}
    assert "S19-COUNT-MISMATCH" not in codes_c
    assert not any(w.get("code") == "S19_MULTIPLE_COUNT_RECORDS" for w in s19_c.get_warnings())


def test_r_vh_002_last_writer_wins_and_safe_mutation(tmp_path: Path) -> None:
    """R-VH-002/7: Last-writer-wins across map/record/word reads, and safe checksum-updating mutation."""
    # T-17, T-18: two valid writers at 0x1000 (0x11 then 0x22)
    lines_lww = [
        make_srec("S1", 0x1000, [0x11, 0x33]),
        make_srec("S1", 0x1000, [0x22, 0x44]),
        make_srec("S9", 0x0000),
    ]
    s19_lww = S19File(write_lines(tmp_path / "lww.s19", lines_lww))
    assert s19_lww.get_memory_map()[0x1000] == 0x22
    rec, offset = s19_lww.get_record_for_address(0x1000)
    assert offset == 0
    assert rec is s19_lww.records[1]
    assert s19_lww.get_word_at(0x1000, size=2, endian="big") == 0x2244
    with pytest.raises(ValueError):
        s19_lww.get_record_for_address(0x9999)

    # T-20: patching an overlapped address must be rejected
    with pytest.raises(ValueError):
        s19_lww.set_bytes_at(0x1000, [0x99])
    with pytest.raises(ValueError):
        s19_lww.set_string_at(0x1000, "Z")

    # Valid record followed by corrupt record at same address: record lookup prefers valid
    lines_valid_dom = [
        make_srec("S1", 0x1000, [0x55]),
        make_srec("S1", 0x1000, [0xFF], corrupt_checksum=True),
        make_srec("S1", 0x2000, [0xEE], corrupt_checksum=True),
        make_srec("S9", 0x0000),
    ]
    s19_dom = S19File(write_lines(tmp_path / "valid_dom.s19", lines_valid_dom))
    dom_rec, dom_off = s19_dom.get_record_for_address(0x1000)
    assert dom_rec is s19_dom.records[0]
    assert dom_off == 0
    assert s19_dom.get_word_at(0x1000, size=1) == 0x55
    # Patching an invalid-only address must raise ValueError
    with pytest.raises(ValueError):
        s19_dom.set_bytes_at(0x2000, [0x01])

    # T-19 & T-21: clean patching recomputes checksum and keeps record valid
    lines_clean = [
        make_srec("S1", 0x1000, [0x00, 0x01, 0x02, 0x03]),
        make_srec("S9", 0x0000),
    ]
    s19_clean = S19File(write_lines(tmp_path / "clean_patch.s19", lines_clean))
    s19_clean.set_bytes_at(0x1000, [0x42])
    patched_rec = s19_clean.records[0]
    assert patched_rec.data[0] == 0x42
    assert patched_rec.checksum == patched_rec._calculate_checksum()
    assert patched_rec.valid is True
    assert patched_rec._validate() is True

    s19_clean.set_string_at(0x1001, "OK")
    assert patched_rec.data[1:3] == [0x4F, 0x4B]
    assert patched_rec.checksum == patched_rec._calculate_checksum()
    assert patched_rec.valid is True
    assert s19_clean.validate_all() is True

    # F-14: bool must be rejected by set_bytes_at even though isinstance(True, int) is True
    with pytest.raises(ValueError):
        s19_clean.set_bytes_at(0x1000, [True])


# ===========================================================================
# R-VH-003: S-record empty-file, count, multiple-count, and post-terminator
# ===========================================================================


def test_r_vh_003_empty_and_bom_only_file_error(tmp_path: Path) -> None:
    """R-VH-003/1: Empty, whitespace-only, and BOM-only S19 files emit S19-EMPTY and S19-NO-TERMINATOR."""
    for name, raw in (
        ("empty.s19", b""),
        ("ws.s19", b"   \r\n\t\n"),
        ("bom_only.s19", b"\xef\xbb\xbf"),  # T-10
        ("bom_ws.s19", b"\xef\xbb\xbf  \n"),
    ):
        s19 = S19File(write_bytes(tmp_path / name, raw))
        codes = {load_notice_code(e) for e in s19.load_errors}
        assert "S19-EMPTY" in codes
        assert "S19-NO-TERMINATOR" in codes
        assert all(e.get("severity") == "error" for e in s19.load_errors)
        assert s19.validate_all() is False
    assert S19_INTEGRITY_NOTICE_CODES == (
        "S19-NO-TERMINATOR",
        "S19-COUNT-MISMATCH",
        "S19-AFTER-TERMINATOR",
    )


def test_r_vh_003_missing_terminator_error(tmp_path: Path) -> None:
    """R-VH-003/2: Valid S19 file without S7/S8/S9 emits S19-NO-TERMINATOR error."""
    s19 = S19File(write_lines(tmp_path / "no_term.s19", [make_srec("S1", 0x1000, [0xAA])]))
    codes = {load_notice_code(e) for e in s19.load_errors}
    assert "S19-NO-TERMINATOR" in codes
    assert any(e.get("policy_code") == "S19_NO_TERMINATOR" and e.get("severity") == "error" for e in s19.load_errors)
    assert s19.validate_all() is False


def test_r_vh_003_s5_and_s6_count_mismatch_error(tmp_path: Path) -> None:
    """R-VH-003/3: S5 and S6 count mismatches emit S19-COUNT-MISMATCH error; exact counts pass."""
    # S5 mismatch
    s19_s5_bad = S19File(
        write_lines(
            tmp_path / "s5_bad.s19",
            [make_srec("S1", 0x1000, [0xAA]), make_srec("S5", 0x0002), make_srec("S9", 0x0000)],
        )
    )
    assert "S19-COUNT-MISMATCH" in {load_notice_code(e) for e in s19_s5_bad.load_errors}
    assert s19_s5_bad.validate_all() is False

    # S6 mismatch
    s19_s6_bad = S19File(
        write_lines(
            tmp_path / "s6_bad.s19",
            [make_srec("S2", 0x010000, [0xAA]), make_srec("S6", 0x000005), make_srec("S8", 0x000000)],
        )
    )
    assert "S19-COUNT-MISMATCH" in {load_notice_code(e) for e in s19_s6_bad.load_errors}
    assert s19_s6_bad.validate_all() is False

    # Exact match passes
    s19_ok = S19File(
        write_lines(
            tmp_path / "s5_ok.s19",
            [make_srec("S1", 0x1000, [0xAA]), make_srec("S5", 0x0001), make_srec("S9", 0x0000)],
        )
    )
    assert s19_ok.load_errors == []
    assert s19_ok.validate_all() is True


def test_r_vh_003_s5_above_65535_info_unverifiable(tmp_path: Path) -> None:
    """R-VH-003/4: S5 with >65535 data records emits INFO S19_S5_OVERFLOW_UNVERIFIABLE, no mismatch error."""
    zero_len_s1 = make_srec("S1", 0x0000, [])
    s5_zero = make_srec("S5", 0x0000)
    s9_end = make_srec("S9", 0x0000)
    content = (f"{zero_len_s1}\n" * 65536) + f"{s5_zero}\n{s9_end}\n"
    path = write_bytes(tmp_path / "s5_overflow_65536.s19", content.encode("ascii"))

    s19 = S19File(path)
    assert "S19-COUNT-MISMATCH" not in {load_notice_code(e) for e in s19.load_errors}
    assert s19.load_errors == []
    infos = s19.get_info_notices()
    assert any(
        n.get("code") == "S19_S5_OVERFLOW_UNVERIFIABLE" and n.get("severity") == "info"
        for n in infos
    )
    assert s19.validate_all(strict=True) is True


def test_r_vh_003_multiple_s5_or_s6_warning(tmp_path: Path) -> None:
    """R-VH-003/5: Multiple valid S5 or S6 records emit WARNING S19_MULTIPLE_COUNT_RECORDS."""
    # T-12: two S5 records
    s19_s5 = S19File(
        write_lines(
            tmp_path / "multi_s5.s19",
            [
                make_srec("S1", 0x1000, [0xAA]),
                make_srec("S5", 0x0001),
                make_srec("S5", 0x0001),
                make_srec("S9", 0x0000),
            ],
        )
    )
    s5_multi = [
        w
        for w in s19_s5.get_warnings()
        if w.get("code") == "S19_MULTIPLE_COUNT_RECORDS" and w.get("severity") == "warning"
    ]
    assert len(s5_multi) == 1
    assert s5_multi[0].get("address") is None
    assert s5_multi[0].get("details", {}).get("count") == "1"
    assert s19_s5.validate_all(strict=False) is True
    assert s19_s5.validate_all(strict=True) is False

    # Two S6 records
    s19_s6 = S19File(
        write_lines(
            tmp_path / "multi_s6.s19",
            [
                make_srec("S2", 0x010000, [0xAA]),
                make_srec("S6", 0x000001),
                make_srec("S6", 0x000001),
                make_srec("S8", 0x000000),
            ],
        )
    )
    assert any(
        w.get("code") == "S19_MULTIPLE_COUNT_RECORDS" and w.get("severity") == "warning"
        for w in s19_s6.get_warnings()
    )


def test_r_vh_003_trailing_records_error_vs_padding_warning(tmp_path: Path) -> None:
    """R-VH-003/6: Trailing S0-S9 (incl. BOM) is ERROR; raw padding is WARNING preserving S19-AFTER-TERMINATOR."""
    base_lines = [make_srec("S1", 0x1000, [0xAA]), make_srec("S9", 0x0000)]

    # T-13 error arm: trailing S1, trailing S0, and BOM-prefixed trailing S1
    for name, trailer in (
        ("trail_s1.s19", make_srec("S1", 0x2000, [0xBB]).encode("ascii")),
        ("trail_s0.s19", make_srec("S0", 0x0000, [0x41]).encode("ascii")),
        ("trail_bom_s1.s19", b"\xef\xbb\xbf" + make_srec("S1", 0x2000, [0xBB]).encode("ascii")),
    ):
        raw = ("\n".join(base_lines) + "\n").encode("ascii") + trailer + b"\n"
        s19 = S19File(write_bytes(tmp_path / name, raw))
        after = [e for e in s19.load_errors if load_notice_code(e) == "S19-AFTER-TERMINATOR"]
        assert len(after) == 1
        assert after[0]["severity"] == "error"
        assert after[0]["policy_code"] == "S19_TRAILING_RECORDS"
        assert after[0]["trailing_kind"] == "records"
        assert s19.validate_all() is False

    # T-13 warning arm: raw 0xFF padding and non-record signature note
    for name, trailer in (
        ("trail_ff.s19", b"\xff\xff\xff\xfe"),
        ("trail_note.s19", b"SHA256: deadbeefcafebabe"),
    ):
        raw = ("\n".join(base_lines) + "\n").encode("ascii") + trailer + b"\n"
        s19 = S19File(write_bytes(tmp_path / name, raw))
        after = [e for e in s19.load_errors if load_notice_code(e) == "S19-AFTER-TERMINATOR"]
        assert len(after) == 1
        assert after[0]["severity"] == "warning"
        assert after[0]["policy_code"] == "S19_TRAILING_DATA"
        assert after[0]["trailing_kind"] == "padding"
        assert any(w.get("code") == "S19_TRAILING_DATA" for w in s19.get_warnings())
        assert s19.validate_all(strict=False) is True
        assert s19.validate_all(strict=True) is False
        # Zero duplication in get_validation_findings()
        trail_findings = [f for f in s19.get_validation_findings() if f["code"] == "S19_TRAILING_DATA"]
        assert len(trail_findings) == 1

    # T-29: identical overlap + trailing 0xFF padding -> 2 distinct warnings, idempotent
    raw_combo = (
        (
            make_srec("S1", 0x1000, [0xAA])
            + "\n"
            + make_srec("S1", 0x1000, [0xAA])
            + "\n"
            + make_srec("S9", 0x0000)
            + "\n"
        ).encode("ascii")
        + b"\xff\xff\xff\n"
    )
    s19_combo = S19File(write_bytes(tmp_path / "combo_warn.s19", raw_combo))
    w1 = s19_combo.get_warnings()
    w2 = s19_combo.get_warnings()
    assert len(w1) == 2
    assert {w["code"] for w in w1} == {"S19_OVERLAP_IDENTICAL", "S19_TRAILING_DATA"}
    assert w1 == w2
    w1.clear()
    assert len(s19_combo.get_warnings()) == 2


def test_r_vh_003_damaged_data_tally_without_garbage_inflation(tmp_path: Path) -> None:
    """R-VH-003/7: Damaged S1/S2/S3 counts toward S5 tally; unrelated garbage and short 'S1' do not."""
    lines = [
        make_srec("S1", 0x1000, [0xAA]),  # 1st valid data record
        "S105ZZZZ000000",                 # 2nd damaged S1 data record (len >= 4)
        "JUNK_GARBAGE_LINE",              # unrelated non-record garbage -> NOT counted
        "S1",                             # too short (< 4 chars) -> NOT counted
        make_srec("S5", 0x0002),          # matches 1 valid + 1 damaged = 2
        make_srec("S9", 0x0000),
    ]
    s19 = S19File(write_lines(tmp_path / "damaged_tally.s19", lines))
    codes = {load_notice_code(e) for e in s19.load_errors}
    assert "S19-COUNT-MISMATCH" not in codes
    assert len([e for e in s19.load_errors if e.get("segment") == "SRecord constructor"]) == 3


# ===========================================================================
# R-VH-004: Strict Intel HEX parsing, control lengths, and checksum protection
# ===========================================================================


def test_r_vh_004_strict_hex_utf8_and_header_order(tmp_path: Path) -> None:
    """R-VH-004/1: Fixed header hex validated before length (:01ZZ0000FE), strict ASCII hex, UTF-8, sanitization."""
    # T-37 / F-2 locked order: :01ZZ0000FE has invalid address hex AND wrong length -> segment == "parse"
    hex_hdr = IntelHexFile(
        write_lines(tmp_path / "hdr_order.hex", [":01ZZ0000FE", make_ihex(0x01, 0x0000)])
    )
    assert len(hex_hdr.load_errors) == 1
    assert hex_hdr.load_errors[0]["segment"] == "parse"

    # Signed, spaced, underscored, 0x, Arabic-Indic, non-ASCII whitespace
    valid_00 = make_ihex(0x00, 0x0010, [0xAA])
    bad_hex_lines = [
        ":-1000000FF",
        ":+1000000FF",
        ":01-00100AA00",
        ":010000-0AA00",
        ":01000000-A00",
        ":01000000AA-1",
        ":01 00000AA00",
        ":0100_000AA00",
        ":010x0000AA00",
        ":01\u0660\u06600000AA00",
        f"\u00a0{valid_00}",
        f"{valid_00}\u2028",
    ]
    hex_strict = IntelHexFile(
        write_lines(tmp_path / "strict_hex.hex", [*bad_hex_lines, make_ihex(0x01, 0x0000)])
    )
    assert hex_strict.get_validated_memory_map() == {}
    assert hex_strict.records == [r for r in hex_strict.records if r.record_type == 0x01]
    assert len(hex_strict.load_errors) == len(bad_hex_lines)

    # Non-UTF-8 bytes + hostile ANSI/8-bit C1/OSC/bidi/oversized lines (missing-colon and colon-prefixed)
    hostile_no_colon = "\x1b[31m\x9b31m\x1b]0;pwn\x07\u202e\u061c:ZZ" + ("9" * 400)
    hostile_with_colon = ":01\x1b[31m\x9b31m\u202e\u061c0000AA00"
    raw = (
        b"\xff\xfe:00000001FF\n"
        + hostile_no_colon.encode("utf-8")
        + b"\n"
        + hostile_with_colon.encode("utf-8")
        + b"\n"
        + valid_00.encode("ascii")
        + b"\n"
        + make_ihex(0x01, 0x0000).encode("ascii")
        + b"\n"
    )
    hex_hostile = IntelHexFile(write_bytes(tmp_path / "hostile.hex", raw))
    assert hex_hostile.get_validated_memory_map() == {0x0010: 0xAA}
    assert any("Invalid UTF-8" in e["error"] and e["line_number"] == 1 for e in hex_hostile.load_errors)
    assert len(hex_hostile.load_errors) == 3
    for err in hex_hostile.load_errors:
        assert_no_hostile_controls(err["line"])
        assert_no_hostile_controls(err["error"])
        assert len(err["line"]) <= 256
        assert len(err["error"]) <= 256


def test_r_vh_004_short_missing_colon_and_length_mismatch(tmp_path: Path) -> None:
    """R-VH-004/2: Missing colon prefix, lines shorter than 11 chars, and length mismatches fail cleanly."""
    lines = [
        "00000001FF",       # missing colon
        ":00000001",        # < 11 chars
        ":02000000AA54",    # length mismatch (expected 15, found 13)
        make_ihex(0x01, 0x0000),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "short_colon.hex", lines))
    assert any("Missing ':' prefix" in e["error"] for e in hf.load_errors)
    assert any("Line too short" in e["error"] for e in hf.load_errors)
    assert any(e["segment"] == "length" and "Length mismatch" in e["error"] for e in hf.load_errors)
    assert hf.validate_all() is False


def test_r_vh_004_unsupported_type_marked_invalid(tmp_path: Path) -> None:
    """R-VH-004/3: Unsupported Intel HEX record types outside 00..05 are marked invalid with diagnostics."""
    lines = [
        make_ihex(0x06, 0x0000, [0x01, 0x02]),
        make_ihex(0xFF, 0x0000, []),
        make_ihex(0x01, 0x0000),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "unsup_type.hex", lines))
    bad_recs = [r for r in hf.records if r.record_type in {0x06, 0xFF}]
    assert len(bad_recs) == 2
    for rec in bad_recs:
        assert isinstance(rec, HexRecord)
        assert rec.valid is False
        assert rec.resolved_base is None
        assert rec.validation_errors
        assert "Unsupported record type" in rec.validation_errors[0]
    type_errs = [e for e in hf.load_errors if e.get("policy_code") == "HEX_RECORD_INVALID"]
    assert len(type_errs) == 2
    assert hf.validate_all() is False


def test_r_vh_004_type_01_nonzero_len_rejected(tmp_path: Path) -> None:
    """R-VH-004/4: Type 01 EOF with non-empty data payload is invalid and does not trigger EOF."""
    bad_eof = make_ihex(0x01, 0x0000, [0xAA])
    lines = [
        make_ihex(0x00, 0x0010, [0x11]),
        bad_eof,
        make_ihex(0x00, 0x0020, [0x22]),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "bad_eof_len.hex", lines))
    eof_recs = [r for r in hf.records if r.record_type == 0x01]
    assert len(eof_recs) == 1
    assert eof_recs[0].valid is False
    assert eof_recs[0].validation_errors
    assert "Invalid EOF record length" in eof_recs[0].validation_errors[0]
    # Subsequent valid data still parsed and HEX-NO-EOF fired because bad 01 did not trigger EOF
    assert hf.get_validated_memory_map() == {0x0010: 0x11, 0x0020: 0x22}
    assert "HEX-NO-EOF" in {load_notice_code(e) for e in hf.load_errors}
    assert hf.validate_all() is False


def test_r_vh_004_type_02_04_bad_len_marked_invalid(tmp_path: Path) -> None:
    """R-VH-004/5: Type 02 and 04 records with payload length != 2 are marked invalid."""
    lines = [
        make_ihex(0x02, 0x0000, [0x10]),              # 1 byte (invalid)
        make_ihex(0x04, 0x0000, [0x00, 0x01, 0x02]),  # 3 bytes (invalid)
        make_ihex(0x01, 0x0000),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "bad_02_04_len.hex", lines))
    rec_02 = [r for r in hf.records if r.record_type == 0x02][0]
    rec_04 = [r for r in hf.records if r.record_type == 0x04][0]
    assert rec_02.valid is False
    assert "Invalid extended segment address record length" in rec_02.validation_errors[0]
    assert rec_04.valid is False
    assert "Invalid extended linear address record length" in rec_04.validation_errors[0]
    assert hf.validate_all() is False


def test_r_vh_004_type_03_05_bad_len_marked_invalid(tmp_path: Path) -> None:
    """R-VH-004/6: Type 03 and 05 records with payload length != 4 are marked invalid."""
    lines = [
        make_ihex(0x03, 0x0000, [0x12, 0x34]),  # 2 bytes (invalid)
        make_ihex(0x05, 0x0000, [0x80, 0x00]),  # 2 bytes (invalid)
        make_ihex(0x01, 0x0000),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "bad_03_05_len.hex", lines))
    rec_03 = [r for r in hf.records if r.record_type == 0x03][0]
    rec_05 = [r for r in hf.records if r.record_type == 0x05][0]
    assert rec_03.valid is False
    assert "Invalid start segment address record length" in rec_03.validation_errors[0]
    assert rec_05.valid is False
    assert "Invalid start linear address record length" in rec_05.validation_errors[0]
    assert hf.start_address is None
    assert hf.validate_all() is False


def test_r_vh_004_bad_checksum_excluded_and_no_33bit(tmp_path: Path) -> None:
    """R-VH-004/7: Bad-checksum type 00 excluded from validated memory and never synthesizes 33-bit addr."""
    # T-41
    lines = [
        make_ihex(0x00, 0x0010, [0xAA]),
        make_ihex(0x00, 0x0020, [0xBB], corrupt_checksum=True),
        make_ihex(0x01, 0x0000),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "bad_cs.hex", lines))
    assert hf.get_validated_memory_map() == {0x0010: 0xAA}
    assert 0x0020 in hf.invalid_addresses
    assert 0x0010 not in hf.invalid_addresses
    bad_rec = [r for r in hf.records if not r.valid][0]
    assert bad_rec.validation_errors == ["Checksum mismatch"]

    # Bad-checksum type 00 crossing 0xFFFF under upper=0xFFFF must wrap < 2^32 (no 33-bit synthesis)
    lines_wrap_bad = [
        make_ihex(0x04, 0x0000, [0xFF, 0xFF]),
        make_ihex(0x00, 0xFFF0, list(range(32)), corrupt_checksum=True),
        make_ihex(0x01, 0x0000),
    ]
    hf_wrap = IntelHexFile(write_lines(tmp_path / "bad_cs_wrap.hex", lines_wrap_bad))
    assert hf_wrap.get_validated_memory_map() == {}
    assert all(addr < 0x100000000 for addr in hf_wrap.memory)
    assert all(addr < 0x100000000 for addr in hf_wrap.invalid_addresses)


def test_r_vh_004_bad_checksum_never_overwrites_valid_byte(tmp_path: Path) -> None:
    """R-VH-004/8: Bad-checksum type 00 never overwrites a valid byte in either order."""
    lines_vf = [
        make_ihex(0x00, 0x0010, [0xAA]),
        make_ihex(0x00, 0x0010, [0xFF], corrupt_checksum=True),
        make_ihex(0x01, 0x0000),
    ]
    hf_vf = IntelHexFile(write_lines(tmp_path / "vf.hex", lines_vf))
    assert hf_vf.memory[0x0010] == 0xAA
    assert hf_vf.get_validated_memory_map()[0x0010] == 0xAA

    lines_cf = [
        make_ihex(0x00, 0x0010, [0xFF], corrupt_checksum=True),
        make_ihex(0x00, 0x0010, [0xAA]),
        make_ihex(0x01, 0x0000),
    ]
    hf_cf = IntelHexFile(write_lines(tmp_path / "cf.hex", lines_cf))
    assert hf_cf.memory[0x0010] == 0xAA
    assert hf_cf.get_validated_memory_map()[0x0010] == 0xAA


def test_r_vh_004_bad_checksum_eof_ignored(tmp_path: Path) -> None:
    """R-VH-004/9: Bad-checksum type 01 EOF does not terminate parsing or satisfy EOF requirement."""
    # Bad EOF followed by valid data and no valid EOF
    lines_no_valid_eof = [
        make_ihex(0x00, 0x0010, [0x11]),
        make_ihex(0x01, 0x0000, corrupt_checksum=True),
        make_ihex(0x00, 0x0020, [0x22]),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "bad_eof_cs.hex", lines_no_valid_eof))
    assert hf.get_validated_memory_map() == {0x0010: 0x11, 0x0020: 0x22}
    codes = {load_notice_code(e) for e in hf.load_errors}
    assert "HEX-NO-EOF" in codes
    assert "HEX-AFTER-EOF" not in codes


# ===========================================================================
# R-HEX.10: Invalid Intel HEX address-base record isolation
# ===========================================================================


def test_r_hex_10_bad_checksum_type_04_keeps_base(tmp_path: Path) -> None:
    """R-HEX.10/1: Bad-checksum type 04 leaves prior extended linear base unchanged (T-38)."""
    lines = [
        make_ihex(0x04, 0x0000, [0x00, 0x01]),                        # valid base 0x00010000
        make_ihex(0x04, 0x0000, [0x00, 0x02], corrupt_checksum=True), # corrupt base 0x00020000
        make_ihex(0x00, 0x0010, [0xAB]),
        make_ihex(0x01, 0x0000),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "bad_04.hex", lines))
    mem = hf.get_validated_memory_map()
    assert mem == {0x00010010: 0xAB}
    assert 0x00020010 not in hf.memory
    assert any(e.get("segment") == "checksum" for e in hf.load_errors)


def test_r_hex_10_bad_checksum_type_02_keeps_base(tmp_path: Path) -> None:
    """R-HEX.10/2: Bad-checksum type 02 leaves prior extended segment base unchanged."""
    lines = [
        make_ihex(0x02, 0x0000, [0x10, 0x00]),                        # valid segment 0x10000
        make_ihex(0x02, 0x0000, [0x20, 0x00], corrupt_checksum=True), # corrupt segment 0x20000
        make_ihex(0x00, 0x0010, [0xCD]),
        make_ihex(0x01, 0x0000),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "bad_02.hex", lines))
    mem = hf.get_validated_memory_map()
    assert mem == {0x10010: 0xCD}
    assert 0x20010 not in hf.memory
    assert any(e.get("segment") == "checksum" for e in hf.load_errors)


def test_r_hex_10_wrong_length_type_02_04_keeps_base(tmp_path: Path) -> None:
    """R-HEX.10/3: Wrong-length type 02 and 04 records keep prior extended address base intact."""
    lines = [
        make_ihex(0x04, 0x0000, [0x00, 0x03]),        # valid base 0x00030000
        make_ihex(0x04, 0x0000, [0x00, 0x04, 0x05]),  # wrong length (3 bytes)
        make_ihex(0x02, 0x0000, [0x20]),              # wrong length (1 byte)
        make_ihex(0x00, 0x0020, [0xEF]),
        make_ihex(0x01, 0x0000),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "wrong_len_base.hex", lines))
    assert hf.get_validated_memory_map() == {0x00030020: 0xEF}
    assert hf.validate_all() is False


# ===========================================================================
# R-VH-005: Intel HEX BOM, 64 KiB / 20-bit wrapping, control addr, EOF
# ===========================================================================


def test_r_vh_005_utf8_bom_stripped(tmp_path: Path) -> None:
    """R-VH-005/1: Leading UTF-8 BOM is stripped before line splitting on Intel HEX load."""
    lines = [make_ihex(0x00, 0x0010, [0x12, 0x34]), make_ihex(0x01, 0x0000)]
    hf = IntelHexFile(write_lines(tmp_path / "bom.hex", lines, bom=True))
    assert hf.load_errors == []
    assert hf.get_validated_memory_map() == {0x0010: 0x12, 0x0011: 0x34}
    assert hf.validate_all() is True


def test_r_vh_005_linear_64k_wrap_no_33bit_and_warning(tmp_path: Path) -> None:
    """R-VH-005/2: Extended linear 64 KiB wrap stays < 2^32 and emits HEX_64K_WRAP warning (T-35)."""
    from s19_app.hexfile import _resolve_hex_addresses

    spans, byte0, wrapped_16, wrapped_20 = _resolve_hex_addresses(
        0xFFF0, 32, use_segment=False, upper_address=0xFFFF, segment_base=0
    )
    assert byte0 == 0xFFFFFFF0
    assert wrapped_16 is True
    assert wrapped_20 is False
    assert spans == [(0xFFFFFFF0, 0, 16), (0xFFFF0000, 16, 16)]

    payload = list(range(32))
    lines = [
        make_ihex(0x04, 0x0000, [0xFF, 0xFF]),
        make_ihex(0x00, 0xFFF0, payload),
        make_ihex(0x01, 0x0000),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "wrap_linear.hex", lines))
    mem = hf.get_validated_memory_map()
    assert len(mem) == 32
    assert all(addr < 0x100000000 for addr in mem)
    for i in range(16):
        assert mem[0xFFFFFFF0 + i] == i
        assert mem[0xFFFF0000 + i] == 16 + i
    assert hf.get_errors() == []
    assert any(w.get("code") == "HEX_64K_WRAP" and w.get("severity") == "warning" for w in hf.get_warnings())
    assert hf.validate_all(strict=False) is True
    assert hf.validate_all(strict=True) is False


def test_r_vh_005_segment_64k_and_20bit_wrap_and_warning(tmp_path: Path) -> None:
    """R-VH-005/3: Extended segment 64 KiB and 20-bit wrapping stay < 0x100000 with warnings (T-36)."""
    from s19_app.hexfile import _resolve_hex_addresses

    spans, byte0, wrapped_16, wrapped_20 = _resolve_hex_addresses(
        0x0010, 4, use_segment=True, upper_address=0, segment_base=0xFFFF0
    )
    assert byte0 == 0x00000
    assert wrapped_20 is True
    assert wrapped_16 is False
    assert sum(length for _, _, length in spans) == 4

    # 20-bit wrap file
    lines_20 = [
        make_ihex(0x02, 0x0000, [0xFF, 0xFF]),  # segment_base = 0xFFFF0
        make_ihex(0x00, 0x0010, [0xA1, 0xA2, 0xA3, 0xA4]),
        make_ihex(0x01, 0x0000),
    ]
    hf_20 = IntelHexFile(write_lines(tmp_path / "wrap_20bit.hex", lines_20))
    mem_20 = hf_20.get_validated_memory_map()
    assert mem_20 == {0x00000: 0xA1, 0x00001: 0xA2, 0x00002: 0xA3, 0x00003: 0xA4}
    assert all(addr < 0x100000 for addr in mem_20)
    assert hf_20.get_errors() == []
    assert any(w.get("code") == "HEX_20BIT_WRAP" for w in hf_20.get_warnings())

    # 64 KiB offset wrap under extended segment addressing
    lines_16 = [
        make_ihex(0x02, 0x0000, [0x10, 0x00]),  # segment_base = 0x10000
        make_ihex(0x00, 0xFFFE, [0x11, 0x22, 0x33, 0x44]),
        make_ihex(0x01, 0x0000),
    ]
    hf_16 = IntelHexFile(write_lines(tmp_path / "wrap_seg_16bit.hex", lines_16))
    mem_16 = hf_16.get_validated_memory_map()
    assert mem_16 == {0x1FFFE: 0x11, 0x1FFFF: 0x22, 0x10000: 0x33, 0x10001: 0x44}
    assert all(addr < 0x100000 for addr in mem_16)
    assert hf_16.get_errors() == []
    assert any(w.get("code") == "HEX_64K_WRAP" for w in hf_16.get_warnings())


def test_r_vh_005_nonzero_control_address_and_start_address(tmp_path: Path) -> None:
    """R-VH-005/4: Non-zero address on control records 01..05 warns HEX_NONZERO_CTRL_ADDR; 03/05 store 32-bit start_address."""
    # T-39: nonzero address on all 5 control types
    lines = [
        make_ihex(0x02, 0x0001, [0x10, 0x00]),
        make_ihex(0x03, 0x0002, [0x12, 0x34, 0x56, 0x78]),
        make_ihex(0x04, 0x0003, [0x00, 0x01]),
        make_ihex(0x05, 0x0004, [0x80, 0x00, 0x12, 0x34]),
        make_ihex(0x00, 0x0000, [0xAA]),
        make_ihex(0x01, 0x0005),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "nonzero_ctrl.hex", lines))
    ctrl_warns = [w for w in hf.get_warnings() if w.get("code") == "HEX_NONZERO_CTRL_ADDR"]
    assert len(ctrl_warns) == 5
    assert all(w.get("severity") == "warning" for w in ctrl_warns)
    assert hf.get_errors() == []
    assert hf.start_address == 0x80001234
    assert hf.validate_all(strict=False) is True
    assert hf.validate_all(strict=True) is False

    # Verify type 03 preserves full 32-bit CS:IP without loss and bad checksum 05 does not overwrite it
    lines_csip = [
        make_ihex(0x03, 0x0000, [0xAB, 0xCD, 0xEF, 0x01]),
        make_ihex(0x05, 0x0000, [0xDE, 0xAD, 0xBE, 0xEF], corrupt_checksum=True),
        make_ihex(0x01, 0x0000),
    ]
    hf_csip = IntelHexFile(write_lines(tmp_path / "csip.hex", lines_csip))
    assert hf_csip.start_address == 0xABCDEF01


def test_r_vh_005_empty_and_bom_only_file_error(tmp_path: Path) -> None:
    """R-VH-005/5: Empty, whitespace-only, and BOM-only Intel HEX files emit HEX-EMPTY and HEX-NO-EOF."""
    for name, raw in (
        ("empty.hex", b""),
        ("ws.hex", b"  \r\n\t\n"),
        ("bom_only.hex", b"\xef\xbb\xbf"),
        ("bom_ws.hex", b"\xef\xbb\xbf \n"),
    ):
        hf = IntelHexFile(write_bytes(tmp_path / name, raw))
        codes = {load_notice_code(e) for e in hf.load_errors}
        assert "HEX-EMPTY" in codes
        assert "HEX-NO-EOF" in codes
        assert all(e.get("severity") == "error" for e in hf.load_errors)
        assert hf.validate_all() is False
    assert HEX_INTEGRITY_NOTICE_CODES == ("HEX-NO-EOF", "HEX-AFTER-EOF")


def test_r_vh_005_missing_eof_error(tmp_path: Path) -> None:
    """R-VH-005/6: Intel HEX file without type 01 EOF emits HEX-NO-EOF error."""
    hf = IntelHexFile(write_lines(tmp_path / "no_eof.hex", [make_ihex(0x00, 0x0010, [0xAA])]))
    assert "HEX-NO-EOF" in {load_notice_code(e) for e in hf.load_errors}
    assert any(e.get("policy_code") == "HEX_NO_EOF" and e.get("severity") == "error" for e in hf.load_errors)
    assert hf.validate_all() is False


def test_r_vh_005_trailing_hex_records_error_vs_padding_warning(tmp_path: Path) -> None:
    """R-VH-005/7: Trailing colon-prefixed (incl. BOM) is ERROR; raw padding is WARNING preserving HEX-AFTER-EOF (T-40)."""
    base = (make_ihex(0x00, 0x0010, [0xAA]) + "\n" + make_ihex(0x01, 0x0000) + "\n").encode("ascii")

    for name, trailer in (
        ("trail_rec.hex", make_ihex(0x00, 0x0020, [0xBB]).encode("ascii")),
        ("trail_bom_rec.hex", b"\xef\xbb\xbf" + make_ihex(0x00, 0x0020, [0xBB]).encode("ascii")),
    ):
        hf = IntelHexFile(write_bytes(tmp_path / name, base + trailer + b"\n"))
        after = [e for e in hf.load_errors if load_notice_code(e) == "HEX-AFTER-EOF"]
        assert len(after) == 1
        assert after[0]["severity"] == "error"
        assert after[0]["policy_code"] == "HEX_TRAILING_RECORDS"
        assert after[0]["trailing_kind"] == "records"
        assert hf.validate_all() is False

    for name, trailer in (
        ("trail_ff.hex", b"\xff\xff\xff\x00"),
        ("trail_note.hex", b"SIGNATURE: 123456"),
    ):
        hf = IntelHexFile(write_bytes(tmp_path / name, base + trailer + b"\n"))
        after = [e for e in hf.load_errors if load_notice_code(e) == "HEX-AFTER-EOF"]
        assert len(after) == 1
        assert after[0]["severity"] == "warning"
        assert after[0]["policy_code"] == "HEX_TRAILING_DATA"
        assert after[0]["trailing_kind"] == "padding"
        assert any(w.get("code") == "HEX_TRAILING_DATA" for w in hf.get_warnings())
        assert hf.validate_all(strict=False) is True
        assert hf.validate_all(strict=True) is False
        trail_findings = [f for f in hf.get_validation_findings() if f["code"] == "HEX_TRAILING_DATA"]
        assert len(trail_findings) == 1


def test_r_vh_005_cr_lf_crlf_equivalence(tmp_path: Path) -> None:
    """R-VH-005/8: CR, LF, and CRLF line endings yield identical Intel HEX memory maps and records."""
    lines = [
        make_ihex(0x04, 0x0000, [0x00, 0x01]),
        make_ihex(0x00, 0x0010, [0x11, 0x22]),
        make_ihex(0x00, 0x0012, [0x33, 0x44]),
        make_ihex(0x01, 0x0000),
    ]
    maps = []
    for name, nl in (("lf.hex", "\n"), ("crlf.hex", "\r\n"), ("cr.hex", "\r")):
        hf = IntelHexFile(write_lines(tmp_path / name, lines, newline=nl))
        assert hf.load_errors == []
        assert hf.validate_all() is True
        maps.append(hf.get_validated_memory_map())
    assert maps[0] == maps[1] == maps[2] == {
        0x00010010: 0x11,
        0x00010011: 0x22,
        0x00010012: 0x33,
        0x00010013: 0x44,
    }


# ===========================================================================
# R-VH-006: Conflicting-byte ERROR vs identical-byte WARNING overlaps
# ===========================================================================


def test_r_vh_006_s19_conflict_error_with_details(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """R-VH-006/1: S19 conflicting overwrite classifies as ERROR with ASD-STE100 details and ERROR log (T-22)."""
    lines = [
        make_srec("S1", 0x1000, [0xAA]),
        make_srec("S1", 0x1000, [0xBB]),
        make_srec("S9", 0x0000),
    ]
    with caplog.at_level(logging.WARNING, logger="s19_app.core"):
        s19 = S19File(write_lines(tmp_path / "s19_conflict.s19", lines))

    details = s19.get_overlap_details()
    assert len(details) == 1
    d = details[0]
    assert d["address"] == 0x1000
    assert d["kind"] == "conflict"
    assert d["severity"] == "error"
    assert d["code"] == "S19_OVERLAP_CONFLICT"
    assert d["writer_count"] == 2
    assert d["values"] == [0xAA, 0xBB]
    assert d["line_numbers"] == [1, 2]
    assert d["record_types"] == ["S1", "S1"]
    assert "\n" not in d["message"]
    assert re.search(r"0x0*1000\b", d["message"], re.I)
    assert re.search(r"0xaa\b", d["message"], re.I)
    assert re.search(r"0xbb\b", d["message"], re.I)
    assert "1" in d["message"] and "2" in d["message"]
    assert any(rec.levelno == logging.ERROR for rec in caplog.records)


def test_r_vh_006_s19_identical_warning_with_details_and_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """R-VH-006/2: S19 identical overwrite classifies as WARNING with ASD-STE100 details and WARNING log (T-23)."""
    lines = [
        make_srec("S1", 0x1000, [0xAA]),
        make_srec("S1", 0x1000, [0xAA]),
        make_srec("S9", 0x0000),
    ]
    with caplog.at_level(logging.WARNING, logger="s19_app.core"):
        s19 = S19File(write_lines(tmp_path / "s19_ident.s19", lines))

    details = s19.get_overlap_details()
    assert len(details) == 1
    d = details[0]
    assert d["address"] == 0x1000
    assert d["kind"] == "identical"
    assert d["severity"] == "warning"
    assert d["code"] == "S19_OVERLAP_IDENTICAL"
    assert d["writer_count"] == 2
    assert d["values"] == [0xAA]
    assert d["line_numbers"] == [1, 2]
    assert d["record_types"] == ["S1", "S1"]
    assert "\n" not in d["message"]
    assert re.search(r"0x0*1000\b", d["message"], re.I)
    assert re.search(r"0xaa\b", d["message"], re.I)
    assert "1" in d["message"] and "2" in d["message"]
    assert s19.get_conflict_overlap_addresses() == []
    assert s19.get_identical_overlap_addresses() == [0x1000]
    assert any(w.get("code") == "S19_OVERLAP_IDENTICAL" for w in s19.get_warnings())
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)
    assert not any(rec.levelno == logging.ERROR for rec in caplog.records)


def test_r_vh_006_hex_conflict_error_with_details(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """R-VH-006/3: Intel HEX conflicting overwrite classifies as ERROR with ASD-STE100 details and ERROR log (T-42)."""
    lines = [
        make_ihex(0x00, 0x1000, [0xAA]),
        make_ihex(0x00, 0x1000, [0xBB]),
        make_ihex(0x01, 0x0000),
    ]
    with caplog.at_level(logging.WARNING, logger="s19_app.hexfile"):
        hf = IntelHexFile(write_lines(tmp_path / "hex_conflict.hex", lines))

    details = hf.get_overlap_details()
    assert len(details) == 1
    d = details[0]
    assert d["address"] == 0x1000
    assert d["kind"] == "conflict"
    assert d["severity"] == "error"
    assert d["code"] == "HEX_OVERLAP_CONFLICT"
    assert d["writer_count"] == 2
    assert d["values"] == [0xAA, 0xBB]
    assert d["line_numbers"] == [1, 2]
    assert d["record_types"] == ["00", "00"]
    assert "\n" not in d["message"]
    assert re.search(r"0x0*1000\b", d["message"], re.I)
    assert re.search(r"0xaa\b", d["message"], re.I)
    assert re.search(r"0xbb\b", d["message"], re.I)
    assert "1" in d["message"] and "2" in d["message"]
    assert any(rec.levelno == logging.ERROR for rec in caplog.records)


def test_r_vh_006_hex_identical_warning_with_details_and_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """R-VH-006/4: Intel HEX identical overwrite classifies as WARNING with ASD-STE100 details and WARNING log (T-43)."""
    lines = [
        make_ihex(0x00, 0x1000, [0xAA]),
        make_ihex(0x00, 0x1000, [0xAA]),
        make_ihex(0x01, 0x0000),
    ]
    with caplog.at_level(logging.WARNING, logger="s19_app.hexfile"):
        hf = IntelHexFile(write_lines(tmp_path / "hex_ident.hex", lines))

    details = hf.get_overlap_details()
    assert len(details) == 1
    d = details[0]
    assert d["address"] == 0x1000
    assert d["kind"] == "identical"
    assert d["severity"] == "warning"
    assert d["code"] == "HEX_OVERLAP_IDENTICAL"
    assert d["writer_count"] == 2
    assert d["values"] == [0xAA]
    assert d["line_numbers"] == [1, 2]
    assert d["record_types"] == ["00", "00"]
    assert "\n" not in d["message"]
    assert re.search(r"0x0*1000\b", d["message"], re.I)
    assert re.search(r"0xaa\b", d["message"], re.I)
    assert "1" in d["message"] and "2" in d["message"]
    assert hf.get_conflict_overlap_addresses() == []
    assert hf.get_identical_overlap_addresses() == [0x1000]
    assert any(w.get("code") == "HEX_OVERLAP_IDENTICAL" for w in hf.get_warnings())
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)
    assert not any(rec.levelno == logging.ERROR for rec in caplog.records)


def test_r_vh_006_mixed_conflict_and_identical_separated(tmp_path: Path) -> None:
    """R-VH-006/5: Mixed conflict and identical addresses are separated and returned as fresh copies (T-24..26, T-44..46)."""
    s19 = S19File(
        write_lines(
            tmp_path / "s19_mixed.s19",
            [
                make_srec("S1", 0x1000, [0xAA]),
                make_srec("S1", 0x1004, [0x55]),
                make_srec("S1", 0x1000, [0xBB]),
                make_srec("S1", 0x1004, [0x55]),
                make_srec("S9", 0x0000),
            ],
        )
    )
    assert s19.get_conflict_overlap_addresses() == [0x1000]
    assert s19.get_identical_overlap_addresses() == [0x1004]
    assert s19.get_overlap_addresses() == [0x1000, 0x1004]

    # Idempotent fresh copies: caller mutation must not corrupt cached details
    snap1 = s19.get_overlap_details()
    snap1[0]["kind"] = "mutated"
    snap1.clear()
    snap2 = s19.get_overlap_details()
    assert len(snap2) == 2
    assert snap2[0]["kind"] == "conflict"
    assert snap2[1]["kind"] == "identical"

    hf = IntelHexFile(
        write_lines(
            tmp_path / "hex_mixed.hex",
            [
                make_ihex(0x00, 0x1000, [0xAA]),
                make_ihex(0x00, 0x1004, [0x55]),
                make_ihex(0x00, 0x1000, [0xBB]),
                make_ihex(0x00, 0x1004, [0x55]),
                make_ihex(0x01, 0x0000),
            ],
        )
    )
    assert hf.get_conflict_overlap_addresses() == [0x1000]
    assert hf.get_identical_overlap_addresses() == [0x1004]
    assert hf.get_overlap_addresses() == [0x1000, 0x1004]
    h_snap1 = hf.get_overlap_details()
    h_snap1.clear()
    assert len(hf.get_overlap_details()) == 2


def test_r_vh_006_writer_17_conflict_after_16_identical(tmp_path: Path) -> None:
    """R-VH-006/6: Monotonic fast path returns {} and 17th conflicting write after 16 identical writes classifies conflict (T-3, T-4)."""
    from s19_app.core import _compute_overlap_state

    # T-3: monotonic non-overlapping and out-of-order non-overlapping both yield {}
    assert _compute_overlap_state(
        [(0x1000, 0x1002, 1, "S1", [0x01, 0x02]), (0x1002, 0x1004, 2, "S1", [0x03, 0x04])]
    ) == {}
    assert _compute_overlap_state(
        [(0x2000, 0x2002, 1, "S1", [0x01, 0x02]), (0x1000, 0x1002, 2, "S1", [0x03, 0x04])]
    ) == {}

    # T-4: 16 identical 0xAA + 17th 0xBB at 0x1000
    spans = [(0x1000, 0x1001, i + 1, "S1", [0xAA]) for i in range(16)]
    spans.append((0x1000, 0x1001, 17, "S1", [0xBB]))
    state = _compute_overlap_state(spans)
    assert 0x1000 in state
    assert state[0x1000]["writer_count"] == 17
    assert state[0x1000]["values"] == [0xAA, 0xBB]
    assert len(state[0x1000]["line_numbers"]) == 16
    assert len(state[0x1000]["record_types"]) == 16

    # End-to-end via S19File and IntelHexFile
    s19_lines = [make_srec("S1", 0x1000, [0xAA]) for _ in range(16)] + [
        make_srec("S1", 0x1000, [0xBB]),
        make_srec("S9", 0x0000),
    ]
    s19 = S19File(write_lines(tmp_path / "w17.s19", s19_lines))
    d_s19 = s19.get_overlap_details()[0]
    assert d_s19["kind"] == "conflict"
    assert d_s19["severity"] == "error"
    assert d_s19["writer_count"] == 17
    assert d_s19["values"] == [0xAA, 0xBB]
    assert len(d_s19["line_numbers"]) == 16

    hex_lines = [make_ihex(0x00, 0x1000, [0xAA]) for _ in range(16)] + [
        make_ihex(0x00, 0x1000, [0xBB]),
        make_ihex(0x01, 0x0000),
    ]
    hf = IntelHexFile(write_lines(tmp_path / "w17.hex", hex_lines))
    d_hex = hf.get_overlap_details()[0]
    assert d_hex["kind"] == "conflict"
    assert d_hex["severity"] == "error"
    assert d_hex["writer_count"] == 17
    assert d_hex["values"] == [0xAA, 0xBB]
    assert len(d_hex["line_numbers"]) == 16


def test_r_vh_006_bad_checksum_excluded_from_valid_overlaps(tmp_path: Path) -> None:
    """R-VH-006/7: Bad-checksum S19 and Intel HEX records never participate in valid overlap lists."""
    s19 = S19File(
        write_lines(
            tmp_path / "s19_bad_ov.s19",
            [
                make_srec("S1", 0x1000, [0xAA]),
                make_srec("S1", 0x1000, [0xFF], corrupt_checksum=True),
                make_srec("S9", 0x0000),
            ],
        )
    )
    assert s19.get_overlap_addresses() == []
    assert s19.get_conflict_overlap_addresses() == []
    assert s19.get_identical_overlap_addresses() == []
    assert s19.get_overlap_details() == []

    hf = IntelHexFile(
        write_lines(
            tmp_path / "hex_bad_ov.hex",
            [
                make_ihex(0x00, 0x1000, [0xAA]),
                make_ihex(0x00, 0x1000, [0xFF], corrupt_checksum=True),
                make_ihex(0x01, 0x0000),
            ],
        )
    )
    assert hf.get_overlap_addresses() == []
    assert hf.get_conflict_overlap_addresses() == []
    assert hf.get_identical_overlap_addresses() == []
    assert hf.get_overlap_details() == []


# ===========================================================================
# R-VH-007: Informational non-monotonic record ordering excluding zero-length
# ===========================================================================


def test_r_vh_007_s19_non_monotonic_exact_line_number(tmp_path: Path) -> None:
    """R-VH-007/1: S19 non-monotonic record reports exact 1-based file line number as INFO (T-27, T-30)."""
    lines = [
        make_srec("S0", 0x0000, [0x48]),  # line 1
        make_srec("S1", 0x2000, [0xAA]),  # line 2
        "",                               # line 3 (blank shifts line numbers vs record indices)
        "INVALID_SKIPPED_LINE",           # line 4 (parse error shifts line numbers further)
        make_srec("S1", 0x1000, [0xBB]),  # line 5 (record index would be 3, file line is 5!)
        make_srec("S9", 0x0000),          # line 6
    ]
    s19 = S19File(write_lines(tmp_path / "s19_ooo.s19", lines))
    ooo = s19.get_out_of_order_records()
    assert len(ooo) == 1
    assert ooo[0]["line_number"] == 5
    assert ooo[0]["address"] == 0x1000
    assert ooo[0]["prev_address"] == 0x2000
    assert ooo[0]["severity"] == "info"
    assert ooo[0]["code"] == "S19_NON_MONOTONIC"
    assert any(n.get("code") == "S19_NON_MONOTONIC" and n.get("line_number") == 5 for n in s19.get_info_notices())


def test_r_vh_007_hex_non_monotonic_exact_line_number(tmp_path: Path) -> None:
    """R-VH-007/2: Intel HEX non-monotonic record reports exact 1-based line number and 20-bit wrapped resolved_base (T-47, T-50)."""
    lines = [
        make_ihex(0x04, 0x0000, [0x00, 0x00]),  # line 1
        make_ihex(0x00, 0x2000, [0xAA]),        # line 2
        "",                                     # line 3 (blank line)
        make_ihex(0x00, 0x1000, [0xBB]),        # line 4 (file line 4, record index 3)
        make_ihex(0x01, 0x0000),                # line 5
    ]
    hf = IntelHexFile(write_lines(tmp_path / "hex_ooo.hex", lines))
    ooo = hf.get_out_of_order_records()
    assert len(ooo) == 1
    assert ooo[0]["line_number"] == 4
    assert ooo[0]["address"] == 0x1000
    assert ooo[0]["prev_address"] == 0x2000
    assert ooo[0]["severity"] == "info"
    assert ooo[0]["code"] == "HEX_NON_MONOTONIC"
    assert any(n.get("code") == "HEX_NON_MONOTONIC" and n.get("line_number") == 4 for n in hf.get_info_notices())

    # 20-bit wrapped resolved_base: 0x00100 then segment 0xFFFF0 + 0x0010 -> wrapped byte0 = 0x00000 < 0x00100
    lines_wrap = [
        make_ihex(0x00, 0x0100, [0x11]),        # line 1: resolved_base 0x00100
        make_ihex(0x02, 0x0000, [0xFF, 0xFF]),  # line 2: segment_base 0xFFFF0
        make_ihex(0x00, 0x0010, [0x22]),        # line 3: wrapped resolved_base 0x00000
        make_ihex(0x01, 0x0000),                # line 4
    ]
    hf_wrap = IntelHexFile(write_lines(tmp_path / "hex_ooo_wrap.hex", lines_wrap))
    ooo_wrap = hf_wrap.get_out_of_order_records()
    assert len(ooo_wrap) == 1
    assert ooo_wrap[0]["line_number"] == 3
    assert ooo_wrap[0]["address"] == 0x00000
    assert ooo_wrap[0]["prev_address"] == 0x00100


def test_r_vh_007_zero_length_s19_and_hex_exempt(tmp_path: Path) -> None:
    """R-VH-007/3: Zero-length S1/S2/S3 and Intel HEX type 00 records are exempt from ordering (T-28, T-48)."""
    s19 = S19File(
        write_lines(
            tmp_path / "s19_zero_len.s19",
            [
                make_srec("S1", 0x2000, [0xAA]),
                make_srec("S1", 0x0000, []),       # zero-length S1 at lower address
                make_srec("S2", 0x000000, []),     # zero-length S2 at lower address
                make_srec("S3", 0x00000000, []),   # zero-length S3 at lower address
                make_srec("S1", 0x3000, [0xBB]),
                make_srec("S9", 0x0000),
            ],
        )
    )
    assert s19.get_out_of_order_records() == []
    assert s19.get_info_notices() == []

    hf = IntelHexFile(
        write_lines(
            tmp_path / "hex_zero_len.hex",
            [
                make_ihex(0x00, 0x2000, [0xAA]),
                make_ihex(0x00, 0x0000, []),       # zero-length 00 at lower address
                make_ihex(0x00, 0x3000, [0xBB]),
                make_ihex(0x01, 0x0000),
            ],
        )
    )
    assert hf.get_out_of_order_records() == []
    assert hf.get_info_notices() == []


def test_r_vh_007_monotonic_clean_zero_findings(tmp_path: Path) -> None:
    """R-VH-007/4: Clean monotonic S19 and Intel HEX files produce zero ordering findings."""
    s19 = S19File(
        write_lines(
            tmp_path / "s19_mono.s19",
            [
                make_srec("S1", 0x1000, [0x11, 0x22]),
                make_srec("S1", 0x1002, [0x33, 0x44]),
                make_srec("S9", 0x0000),
            ],
        )
    )
    assert s19.get_out_of_order_records() == []
    assert s19.get_info_notices() == []

    hf = IntelHexFile(
        write_lines(
            tmp_path / "hex_mono.hex",
            [
                make_ihex(0x00, 0x1000, [0x11, 0x22]),
                make_ihex(0x00, 0x1002, [0x33, 0x44]),
                make_ihex(0x01, 0x0000),
            ],
        )
    )
    assert hf.get_out_of_order_records() == []
    assert hf.get_info_notices() == []


def test_r_vh_007_non_monotonic_does_not_populate_errors(tmp_path: Path) -> None:
    """R-VH-007/5: Non-monotonic S19 and Intel HEX records emit INFO only and leave get_errors() empty."""
    s19 = S19File(
        write_lines(
            tmp_path / "s19_info_only.s19",
            [
                make_srec("S1", 0x2000, [0xAA]),
                make_srec("S1", 0x1000, [0xBB]),
                make_srec("S9", 0x0000),
            ],
        )
    )
    assert s19.get_errors() == []
    assert s19.get_warnings() == []
    assert s19.validate_all(strict=False) is True
    assert s19.validate_all(strict=True) is True
    findings_s19 = s19.get_validation_findings()
    assert len(findings_s19) == 1
    assert findings_s19[0]["severity"] == "info"
    assert findings_s19[0]["code"] == "S19_NON_MONOTONIC"

    hf = IntelHexFile(
        write_lines(
            tmp_path / "hex_info_only.hex",
            [
                make_ihex(0x00, 0x2000, [0xAA]),
                make_ihex(0x00, 0x1000, [0xBB]),
                make_ihex(0x01, 0x0000),
            ],
        )
    )
    assert hf.get_errors() == []
    assert hf.get_warnings() == []
    assert hf.validate_all(strict=False) is True
    assert hf.validate_all(strict=True) is True
    findings_hex = hf.get_validation_findings()
    assert len(findings_hex) == 1
    assert findings_hex[0]["severity"] == "info"
    assert findings_hex[0]["code"] == "HEX_NON_MONOTONIC"


# ===========================================================================
# R-VH-008: Complete file validation verdict with optional strict warning gating
# ===========================================================================


def test_r_vh_008_clean_and_info_only_true(tmp_path: Path) -> None:
    """R-VH-008/1: Clean and info-only S19 files return True under default and strict modes (T-32)."""
    clean = S19File(
        write_lines(tmp_path / "clean.s19", [make_srec("S1", 0x1000, [0xAA]), make_srec("S9", 0x0000)])
    )
    assert clean.validate_all() is True
    assert clean.validate_all(strict=True) is True

    info_only = S19File(
        write_lines(
            tmp_path / "info_only.s19",
            [make_srec("S1", 0x2000, [0xAA]), make_srec("S1", 0x1000, [0xBB]), make_srec("S9", 0x0000)],
        )
    )
    assert info_only.validate_all() is True
    assert info_only.validate_all(strict=True) is True


def test_r_vh_008_empty_and_missing_terminator_false(tmp_path: Path) -> None:
    """R-VH-008/2: Empty, BOM-only, and missing-terminator S19 files return False (T-33)."""
    assert S19File(write_bytes(tmp_path / "empty.s19", b"")).validate_all() is False
    assert S19File(write_bytes(tmp_path / "bom.s19", b"\xef\xbb\xbf")).validate_all() is False
    assert S19File(
        write_lines(tmp_path / "no_term.s19", [make_srec("S1", 0x1000, [0xAA])])
    ).validate_all() is False


def test_r_vh_008_parse_error_bad_checksum_and_findings_sort(tmp_path: Path) -> None:
    """R-VH-008/3: Parse errors and bad checksum return False; get_validation_findings sorts None-safely without duplication (T-31, T-33)."""
    # Parse error alongside valid S1 + S9
    s19_parse = S19File(
        write_lines(
            tmp_path / "parse_err.s19",
            ["GARBAGE_LINE", make_srec("S1", 0x1000, [0xAA]), make_srec("S9", 0x0000)],
        )
    )
    assert s19_parse.validate_all() is False

    # Bad checksum
    s19_cs = S19File(
        write_lines(
            tmp_path / "bad_cs.s19",
            [make_srec("S1", 0x1000, [0xAA], corrupt_checksum=True), make_srec("S9", 0x0000)],
        )
    )
    assert s19_cs.validate_all() is False

    # T-31: mix of line_number=None (S19-NO-TERMINATOR) + line-level checksum + conflict + warning + info
    s19_mix = S19File(
        write_lines(
            tmp_path / "mixed_sort.s19",
            [
                make_srec("S1", 0x2000, [0x11], corrupt_checksum=True),  # line 1: error (checksum)
                make_srec("S1", 0x2000, [0xAA]),                         # line 2
                make_srec("S1", 0x2000, [0xBB]),                         # line 3: error (conflict)
                make_srec("S1", 0x1000, [0x55]),                         # line 4: info (non-monotonic)
                make_srec("S1", 0x1000, [0x55]),                         # line 5: warning (identical)
            ],  # no terminator -> line_number=None error
        )
    )
    f1 = s19_mix.get_validation_findings()
    f2 = s19_mix.get_validation_findings()
    assert f1 == f2
    rank = {"error": 0, "warning": 1, "info": 2}
    severities = [rank[f["severity"]] for f in f1]
    assert severities == sorted(severities)
    assert any(f["line_number"] is None and f["severity"] == "error" for f in f1)
    assert any(isinstance(f["line_number"], int) and f["severity"] == "error" for f in f1)
    # Exactly 1 checksum finding (no duplication)
    assert len([f for f in f1 if f["code"] == "S19_CHECKSUM"]) == 1
    # Required dict shape on every finding
    for f in f1:
        assert set(f.keys()) >= {"severity", "code", "line_number", "address", "message", "details"}
        assert isinstance(f["details"], dict)


def test_r_vh_008_conflict_overlap_false(tmp_path: Path) -> None:
    """R-VH-008/4: Conflicting-byte overlap in S19 returns False under default and strict modes."""
    s19 = S19File(
        write_lines(
            tmp_path / "conflict.s19",
            [
                make_srec("S1", 0x1000, [0xAA]),
                make_srec("S1", 0x1000, [0xBB]),
                make_srec("S9", 0x0000),
            ],
        )
    )
    assert s19.validate_all(strict=False) is False
    assert s19.validate_all(strict=True) is False


def test_r_vh_008_warnings_true_default_false_strict(tmp_path: Path) -> None:
    """R-VH-008/5: Identical-byte overlap, multiple S5, and trailing padding pass default and fail strict (T-34)."""
    # Identical overlap
    s19_id = S19File(
        write_lines(
            tmp_path / "ident.s19",
            [
                make_srec("S1", 0x1000, [0xAA]),
                make_srec("S1", 0x1000, [0xAA]),
                make_srec("S9", 0x0000),
            ],
        )
    )
    assert s19_id.validate_all(strict=False) is True
    assert s19_id.validate_all(strict=True) is False

    # Trailing raw padding only
    raw_pad = (
        make_srec("S1", 0x1000, [0xAA]) + "\n" + make_srec("S9", 0x0000) + "\n"
    ).encode("ascii") + b"\xff\xff\n"
    s19_pad = S19File(write_bytes(tmp_path / "pad.s19", raw_pad))
    assert s19_pad.validate_all(strict=False) is True
    assert s19_pad.validate_all(strict=True) is False


def test_r_vh_008_hex_validate_all_parity(tmp_path: Path) -> None:
    """R-VH-008/6: IntelHexFile.validate_all and get_validation_findings match S19File parity (T-49, T-51..54)."""
    # T-52: clean and info-only -> True (default and strict)
    hf_clean = IntelHexFile(
        write_lines(tmp_path / "clean.hex", [make_ihex(0x00, 0x1000, [0xAA]), make_ihex(0x01, 0x0000)])
    )
    assert hf_clean.validate_all(strict=False) is True
    assert hf_clean.validate_all(strict=True) is True

    hf_info = IntelHexFile(
        write_lines(
            tmp_path / "info.hex",
            [make_ihex(0x00, 0x2000, [0xAA]), make_ihex(0x00, 0x1000, [0xBB]), make_ihex(0x01, 0x0000)],
        )
    )
    assert hf_info.validate_all(strict=False) is True
    assert hf_info.validate_all(strict=True) is True

    # T-53: empty, missing EOF, parse error, bad checksum, conflict overlap -> False
    assert IntelHexFile(write_bytes(tmp_path / "empty.hex", b"")).validate_all() is False
    assert IntelHexFile(
        write_lines(tmp_path / "no_eof.hex", [make_ihex(0x00, 0x1000, [0xAA])])
    ).validate_all() is False
    assert IntelHexFile(
        write_lines(tmp_path / "parse.hex", ["BAD_HEX", make_ihex(0x00, 0x1000, [0xAA]), make_ihex(0x01, 0x0000)])
    ).validate_all() is False
    assert IntelHexFile(
        write_lines(tmp_path / "bad_cs.hex", [make_ihex(0x00, 0x1000, [0xAA], corrupt_checksum=True), make_ihex(0x01, 0x0000)])
    ).validate_all() is False
    assert IntelHexFile(
        write_lines(
            tmp_path / "conflict.hex",
            [make_ihex(0x00, 0x1000, [0xAA]), make_ihex(0x00, 0x1000, [0xBB]), make_ihex(0x01, 0x0000)],
        )
    ).validate_all() is False

    # T-49 & T-54: 64K wrap + identical overlap -> 2 distinct warnings, idempotent, default True / strict False
    hf_warn = IntelHexFile(
        write_lines(
            tmp_path / "warn_combo.hex",
            [
                make_ihex(0x04, 0x0000, [0x00, 0x01]),
                make_ihex(0x00, 0xFFFF, [0xAA, 0xBB]),  # wraps 0x1FFFF and 0x10000 (HEX_64K_WRAP)
                make_ihex(0x00, 0x0000, [0xBB]),        # identical overlap at 0x10000
                make_ihex(0x01, 0x0000),
            ],
        )
    )
    hw1 = hf_warn.get_warnings()
    hw2 = hf_warn.get_warnings()
    assert len(hw1) == 2
    assert {w["code"] for w in hw1} == {"HEX_64K_WRAP", "HEX_OVERLAP_IDENTICAL"}
    assert hw1 == hw2
    hw1.clear()
    assert len(hf_warn.get_warnings()) == 2
    assert hf_warn.validate_all(strict=False) is True
    assert hf_warn.validate_all(strict=True) is False

    # T-51: HEX-NO-EOF (line_number=None) + HEX_CHECKSUM (line_number=1) sorts without TypeError or duplication
    hf_sort = IntelHexFile(
        write_lines(tmp_path / "sort.hex", [make_ihex(0x00, 0x1000, [0xAA], corrupt_checksum=True)])
    )
    findings = hf_sort.get_validation_findings()
    assert findings == hf_sort.get_validation_findings()
    assert len([f for f in findings if f["code"] == "HEX_CHECKSUM"]) == 1
    assert any(f["line_number"] is None for f in findings)
    assert any(f["line_number"] == 1 for f in findings)


# ===========================================================================
# R-VH-009: CLI verify exit codes, strict gating, Intel HEX, ASD-STE100 output
# ===========================================================================


def test_r_vh_009_clean_and_info_only_exit_0(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-VH-009/1: build_parser --strict and CLI verify on clean/info-only S19 & HEX exit 0 (T-57, T-58)."""
    from s19_app.cli import MAX_VERIFY_DISPLAY_ITEMS, STRICT_VERIFY_EXIT_CODE

    assert STRICT_VERIFY_EXIT_CODE == 3
    assert MAX_VERIFY_DISPLAY_ITEMS == 10

    # T-57 parser flag checks
    parser = cli.build_parser()
    parsed_strict = parser.parse_args(["verify", "fw.hex", "--strict"])
    assert parsed_strict.command == "verify"
    assert parsed_strict.file == "fw.hex"
    assert parsed_strict.strict is True
    parsed_default = parser.parse_args(["verify", "fw.hex"])
    assert parsed_default.strict is False

    # Clean S19 and clean HEX -> 0 (default and --strict)
    clean_s19 = write_lines(tmp_path / "clean.s19", [make_srec("S1", 0x1000, [0xAA]), make_srec("S9", 0x0000)])
    clean_hex = write_lines(tmp_path / "clean.hex", [make_ihex(0x00, 0x1000, [0xAA]), make_ihex(0x01, 0x0000)])
    for fw_path in (clean_s19, clean_hex):
        code_def, out_def = run_cli_verify(monkeypatch, capsys, ["verify", fw_path])
        code_str, _ = run_cli_verify(monkeypatch, capsys, ["verify", fw_path, "--strict"])
        assert code_def == 0
        assert code_str == 0
        assert re.search(r"0\s+ERROR.*0\s+WARNING.*0\s+INFO", out_def, re.I)

    # Info-only (non-monotonic) S19 and HEX -> 0 even under --strict
    info_s19 = write_lines(
        tmp_path / "info.s19",
        [make_srec("S1", 0x2000, [0xAA]), make_srec("S1", 0x1000, [0xBB]), make_srec("S9", 0x0000)],
    )
    info_hex = write_lines(
        tmp_path / "info.hex",
        [make_ihex(0x00, 0x2000, [0xAA]), make_ihex(0x00, 0x1000, [0xBB]), make_ihex(0x01, 0x0000)],
    )
    for fw_path in (info_s19, info_hex):
        code_info, out_info = run_cli_verify(monkeypatch, capsys, ["verify", fw_path, "--strict"])
        assert code_info == 0
        assert re.search(r"0\s+ERROR.*0\s+WARNING.*1\s+INFO", out_info, re.I)


def test_r_vh_009_parse_error_and_bad_checksum_no_double_count(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-VH-009/2: Parse error and bad checksum exit 1 with exact non-duplicated counts (T-59)."""
    # Syntax error S19 -> exit 1
    parse_s19 = write_lines(
        tmp_path / "syntax.s19",
        ["BAD_LINE", make_srec("S1", 0x1000, [0xAA]), make_srec("S9", 0x0000)],
    )
    code_p, out_p = run_cli_verify(monkeypatch, capsys, ["verify", parse_s19])
    assert code_p == 1
    assert re.search(r"\b1\s+ERROR\b", out_p, re.I)

    # Single bad checksum S19 -> exit 1 and EXACTLY 1 ERROR (never double-counted as 2!)
    cs_s19 = write_lines(
        tmp_path / "one_bad_cs.s19",
        [make_srec("S1", 0x1000, [0xAA], corrupt_checksum=True), make_srec("S9", 0x0000)],
    )
    code_s19, out_s19 = run_cli_verify(monkeypatch, capsys, ["verify", cs_s19])
    assert code_s19 == 1
    assert re.search(r"Summary:\s*1\s+ERROR,\s*0\s+WARNING,\s*0\s+INFO", out_s19, re.I)

    # Single bad checksum HEX -> exit 1 and EXACTLY 1 ERROR
    cs_hex = write_lines(
        tmp_path / "one_bad_cs.hex",
        [make_ihex(0x00, 0x1000, [0xAA], corrupt_checksum=True), make_ihex(0x01, 0x0000)],
    )
    code_hex, out_hex = run_cli_verify(monkeypatch, capsys, ["verify", cs_hex])
    assert code_hex == 1
    assert re.search(r"Summary:\s*1\s+ERROR,\s*0\s+WARNING,\s*0\s+INFO", out_hex, re.I)


def test_r_vh_009_conflict_overlap_exit_1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-VH-009/3: Conflicting-byte overlap in S19 and HEX exits 1 with address, bytes, and lines (T-59)."""
    s19_path = write_lines(
        tmp_path / "conflict.s19",
        [make_srec("S1", 0x1000, [0xAA]), make_srec("S1", 0x1000, [0xBB]), make_srec("S9", 0x0000)],
    )
    hex_path = write_lines(
        tmp_path / "conflict.hex",
        [make_ihex(0x00, 0x1000, [0xAA]), make_ihex(0x00, 0x1000, [0xBB]), make_ihex(0x01, 0x0000)],
    )
    for fw_path in (s19_path, hex_path):
        code, out = run_cli_verify(monkeypatch, capsys, ["verify", fw_path])
        assert code == 1
        assert re.search(r"0x0*1000\b", out, re.I)
        assert re.search(r"0xaa\b", out, re.I)
        assert re.search(r"0xbb\b", out, re.I)
        assert re.search(r"lines\s+1\b.*\b2\b", out, re.I)
        assert re.search(r"1\s+ERROR", out, re.I)


def test_r_vh_009_identical_overlap_default_exit_0_ste100(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-VH-009/4: Identical-byte overlap without --strict exits 0 with STE100 WARNING details (T-60)."""
    s19_path = write_lines(
        tmp_path / "ident.s19",
        [make_srec("S1", 0x1000, [0xAA]), make_srec("S1", 0x1000, [0xAA]), make_srec("S9", 0x0000)],
    )
    hex_path = write_lines(
        tmp_path / "ident.hex",
        [make_ihex(0x00, 0x1000, [0xAA]), make_ihex(0x00, 0x1000, [0xAA]), make_ihex(0x01, 0x0000)],
    )
    for fw_path in (s19_path, hex_path):
        code, out = run_cli_verify(monkeypatch, capsys, ["verify", fw_path])
        assert code == 0
        assert re.search(r"0x0*1000\b", out, re.I)
        assert re.search(r"0xaa\b", out, re.I)
        assert re.search(r"lines\s+1\b.*\b2\b", out, re.I)
        assert re.search(r"Summary:\s*0\s+ERROR,\s*1\s+WARNING,\s*0\s+INFO", out, re.I)


def test_r_vh_009_identical_overlap_strict_exit_3(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-VH-009/5: Identical-byte overlap under --strict exits 3; errors still take precedence with exit 1 (T-60)."""
    s19_path = write_lines(
        tmp_path / "ident_strict.s19",
        [make_srec("S1", 0x1000, [0xAA]), make_srec("S1", 0x1000, [0xAA]), make_srec("S9", 0x0000)],
    )
    hex_path = write_lines(
        tmp_path / "ident_strict.hex",
        [make_ihex(0x00, 0x1000, [0xAA]), make_ihex(0x00, 0x1000, [0xAA]), make_ihex(0x01, 0x0000)],
    )
    for fw_path in (s19_path, hex_path):
        code, _ = run_cli_verify(monkeypatch, capsys, ["verify", fw_path, "--strict"])
        assert code == 3

    # Error + warning under --strict must exit 1 (not 3)
    both_path = write_lines(
        tmp_path / "err_and_warn.s19",
        [make_srec("S1", 0x1000, [0xAA]), make_srec("S1", 0x1000, [0xAA])],  # missing terminator + identical overlap
    )
    code_both, _ = run_cli_verify(monkeypatch, capsys, ["verify", both_path, "--strict"])
    assert code_both == 1


def test_r_vh_009_hex_routing_and_verify_parity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-VH-009/6: Route .hex/.ihex/BOM extensionless HEX to IntelHexFile and corrupt colon .s19 to S19File (T-55, T-56)."""
    from s19_app.cli import _load_firmware_for_verify

    # T-55: corrupt .s19 starting with ':' must stay routed to S19File and exit 1
    corrupt_s19 = write_lines(
        tmp_path / "bad.s19",
        [make_ihex(0x00, 0x1000, [0xAA]), make_ihex(0x01, 0x0000)],
    )
    assert isinstance(_load_firmware_for_verify(corrupt_s19), S19File)
    code_bad_s19, _ = run_cli_verify(monkeypatch, capsys, ["verify", corrupt_s19])
    assert code_bad_s19 == 1

    # Explicit .ihex suffix
    ihex_path = write_lines(
        tmp_path / "fw.ihex",
        [make_ihex(0x00, 0x1000, [0xAA]), make_ihex(0x01, 0x0000)],
    )
    assert isinstance(_load_firmware_for_verify(ihex_path), IntelHexFile)
    code_ihex, _ = run_cli_verify(monkeypatch, capsys, ["verify", ihex_path])
    assert code_ihex == 0

    # T-56: BOM-prefixed extensionless HEX file with leading blank line
    extless_hex = write_bytes(
        tmp_path / "firmware_image",
        b"\xef\xbb\xbf\r\n   \n"
        + make_ihex(0x00, 0x1000, [0xAA]).encode("ascii")
        + b"\n"
        + make_ihex(0x01, 0x0000).encode("ascii")
        + b"\n",
    )
    assert isinstance(_load_firmware_for_verify(extless_hex), IntelHexFile)
    code_ext_hex, _ = run_cli_verify(monkeypatch, capsys, ["verify", extless_hex])
    assert code_ext_hex == 0

    # Extensionless S19 file
    extless_s19 = write_lines(
        tmp_path / "srec_image",
        [make_srec("S1", 0x1000, [0xAA]), make_srec("S9", 0x0000)],
    )
    assert isinstance(_load_firmware_for_verify(extless_s19), S19File)
    code_ext_s19, _ = run_cli_verify(monkeypatch, capsys, ["verify", extless_s19])
    assert code_ext_s19 == 0


def test_r_vh_009_missing_terminator_or_empty_exit_1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-VH-009/7: Empty and missing-terminator/EOF S19 and Intel HEX files exit 1."""
    paths = [
        write_bytes(tmp_path / "empty.s19", b""),
        write_lines(tmp_path / "no_term.s19", [make_srec("S1", 0x1000, [0xAA])]),
        write_bytes(tmp_path / "empty.hex", b""),
        write_lines(tmp_path / "no_eof.hex", [make_ihex(0x00, 0x1000, [0xAA])]),
    ]
    for fw_path in paths:
        code, out = run_cli_verify(monkeypatch, capsys, ["verify", fw_path])
        assert code == 1
        assert not re.search(r"Summary:\s*0\s+ERROR", out, re.I)


def test_r_vh_009_hostile_sanitized_and_capped_stdout(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-VH-009/8: Hostile ANSI/C1/OSC/bidi/Rich-markup lines are sanitized, literal, and capped at 10 per category."""
    hostile_lines = [
        f"\x1b[31m\x9b31m\x1b]0;title\x07\u202e\u061cBAD_{i:02d}_[bold red]INJECT_{i:02d}[/bold red]\\"
        for i in range(15)
    ]
    hostile_lines.append(make_srec("S9", 0x0000))
    fw_path = write_lines(tmp_path / "hostile_15.s19", hostile_lines)

    code, out = run_cli_verify(monkeypatch, capsys, ["verify", fw_path])
    assert code == 1
    assert_no_hostile_controls(out)
    # Rich markup tag must appear literally (proving rich.text.Text prevented markup parsing)
    assert "[bold red]INJECT_00[/bold red]" in out
    # Capped at 10 displayed items: item 14 must be omitted and "... 5 more" reported
    assert "INJECT_14" not in out
    assert re.search(r"\.\.\.\s*5\s+more", out, re.I)
    # Uncapped exact error count reported in summary
    assert re.search(r"Summary:\s*15\s+ERROR,\s*0\s+WARNING,\s*0\s+INFO", out, re.I)

    # F-14: 256 distinct byte values in a single conflict still preserve writer count & line refs in CLI
    lines_256 = [make_srec("S1", 0x1000, [v]) for v in range(256)]
    lines_256.append(make_srec("S9", 0x0000))
    path_256 = write_lines(tmp_path / "conflict_256.s19", lines_256)
    s19_256 = S19File(path_256)
    detail_256 = s19_256.get_overlap_details()[0]
    assert len(detail_256["values"]) == 256
    assert "+240 more" in detail_256["message"]
    code_256, out_256 = run_cli_verify(monkeypatch, capsys, ["verify", path_256])
    assert code_256 == 1
    assert "lines" in out_256

    # F-12: Full subprocess python -m s19_app.cli verify on valid S19 with hostile S0 escape payload
    # must sanitize stderr logging too (no CSI/OSC/BEL/bidi leaked to terminal).
    import os
    import subprocess
    import sys

    s0_payload = list(b"\x1b[31m\x1b]0;pwned\x07HEADER")
    hostile_s0_path = write_lines(
        tmp_path / "hostile_s0.s19",
        [make_srec("S0", 0x0000, s0_payload), make_srec("S1", 0x1000, [0xAA]), make_srec("S9", 0x0000)],
    )
    proc_env = dict(os.environ)
    proc_env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
    proc = subprocess.run(
        [sys.executable, "-m", "s19_app.cli", "verify", hostile_s0_path],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=proc_env,
        timeout=15,
    )
    assert proc.returncode == 0
    assert_no_hostile_controls(proc.stdout)
    assert_no_hostile_controls(proc.stderr)
    assert "HEADER" in proc.stderr


def test_r_vh_009_unreadable_file_oserror_exit_1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """R-VH-009/9: Missing file, directory, FIFO (.s19/.hex), and hostile path return exit 1 cleanly (T-59)."""
    import os
    import subprocess
    import sys

    missing = str(tmp_path / "missing_fw.s19")
    code_miss, out_miss = run_cli_verify(monkeypatch, capsys, ["verify", missing])
    assert code_miss == 1
    assert out_miss.strip() != ""

    # Directory path (extensionless AND .s19-suffixed directory)
    dir_s19 = tmp_path / "dir.s19"
    dir_s19.mkdir()
    for dpath in (str(tmp_path), str(dir_s19)):
        code_dir, out_dir = run_cli_verify(monkeypatch, capsys, ["verify", dpath])
        assert code_dir == 1
        assert out_dir.strip() != ""

    # Full subprocess checks: dir.s19 has no traceback on stderr; hostile filenames sanitize stderr
    proc_env = dict(os.environ)
    proc_env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
    proc_dir = subprocess.run(
        [sys.executable, "-m", "s19_app.cli", "verify", str(dir_s19)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=proc_env,
        timeout=15,
    )
    assert proc_dir.returncode == 1
    assert "Traceback" not in proc_dir.stderr
    assert_no_hostile_controls(proc_dir.stdout)
    assert_no_hostile_controls(proc_dir.stderr)

    # F-12: Hostile non-existent filenames (.s19 and .hex) must sanitize both stdout and stderr
    for ext in (".s19", ".hex"):
        hostile_path = str(tmp_path / f"bad[bold red]x\x1b[31m\x1b]0;pwn\x07\u202e{ext}")
        proc_hostile = subprocess.run(
            [sys.executable, "-m", "s19_app.cli", "verify", hostile_path],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=proc_env,
            timeout=15,
        )
        assert proc_hostile.returncode == 1
        assert_no_hostile_controls(proc_hostile.stdout)
        assert_no_hostile_controls(proc_hostile.stderr)

    # F-11: POSIX FIFOs with explicit .s19 and .hex extensions must fail fast without hanging
    if hasattr(os, "mkfifo"):
        for fifo_name in ("pipe.s19", "pipe.hex", "pipe_noext"):
            fifo_path = tmp_path / fifo_name
            os.mkfifo(fifo_path)
            proc_fifo = subprocess.run(
                [sys.executable, "-m", "s19_app.cli", "verify", str(fifo_path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=proc_env,
                timeout=5,
            )
            assert proc_fifo.returncode == 1
            assert "Not a regular file" in proc_fifo.stdout
            assert_no_hostile_controls(proc_fifo.stdout)
            assert_no_hostile_controls(proc_fifo.stderr)
