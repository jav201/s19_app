"""Independent blind verification suite for s19_app validation hardening inc-4.

Covers all 7 requirements strictly from the approved inc-4 design documents
(01-requirements.md, 03-rulings.md, interfaces.md, graph.md):

- R-VH-020: Extended ANSI, OSC, DCS, C1, bidi, and separator scrubbing on
  ValidationIssue messages.
- R-VH-021: Four-tier A2L overlap classification with byte-order-aware disjoint
  BIT_MASK exemption across all four ASAP2 1.7 byte orders.
- R-VH-022: A2L memory segment, unknown-size, unresolved-include, inverted-limit,
  and duplicate-definition validation per module.
- R-VAL.31: Case-sensitive per-module A2L duplicate symbol detection covering
  MEASUREMENT, CHARACTERISTIC, and AXIS_PTS.
- R-VAL.33: Inline and child-block GROUP and FUNCTION reference validation
  covering MEASUREMENT, CHARACTERISTIC, AXIS_PTS, BLOB, and INSTANCE.
- R-VH-023: Flash-vs-RAM cross-artifact range filtering and full-span S19 and
  HEX overlap detection with calibration-offset and identical-overlap support.
- R-VH-024: Per-line S19 and Intel HEX validation finding forwarding into
  ValidationReport and the TUI Issues pipeline via S19File and deps.IntelHexFile.

All newly introduced private helpers are resolved via ``getattr`` inside test
bodies so the suite collects cleanly against the untouched base tree and reports
per-behavior RED failures.
"""

from __future__ import annotations

import builtins
import dataclasses
import re
from pathlib import Path
from typing import Any, Sequence

import pytest

import s19_app.tui.app.deps as app_deps
import s19_app.tui.app.mac_view as mac_view_mod
import s19_app.validation.engine as val_engine
import s19_app.validation.model as val_model
import s19_app.validation.rules as val_rules
from s19_app.core import S19File
from s19_app.hexfile import IntelHexFile
from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.app import S19TuiApp
from s19_app.tui.models import LoadedFile
from s19_app.validation.engine import validate_artifact_consistency
from s19_app.validation.model import (
    CoverageMetrics,
    ValidationIssue,
    ValidationSeverity,
    _scrub_issue_message,
)
from s19_app.validation.rules import validate_a2l_structure


# ---------------------------------------------------------------------------
# Independent test builders (no product logic copied)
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

_OVERLAP_CODES = frozenset(
    {
        "A2L_BITFIELD_VIEW",
        "A2L_OVERLAP_BITFIELD_RW",
        "A2L_OVERLAP_ALIAS",
        "A2L_SUBVIEW",
        "A2L_OVERLAP_CAL_EXACT",
        "A2L_OVERLAP_PARTIAL_MEAS",
        "A2L_OVERLAP_CONFLICT",
    }
)

_STANDARD_A2L_DEFS = (
    '/begin COMPU_METHOD CM_ID "" IDENTICAL "%d" "" /end COMPU_METHOD',
    "/begin RECORD_LAYOUT RL_U8 FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT /end RECORD_LAYOUT",
    "/begin RECORD_LAYOUT RL_U16 FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT",
    "/begin RECORD_LAYOUT RL_U32 FNC_VALUES 1 ULONG COLUMN_DIR DIRECT /end RECORD_LAYOUT",
    "/begin RECORD_LAYOUT RL_AX AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT /end RECORD_LAYOUT",
)


def _wrap_project(*module_blocks: str) -> str:
    lines = ["ASAP2_VERSION 1 71", '/begin PROJECT Demo ""']
    lines.extend(module_blocks)
    lines.append("/end PROJECT")
    return "\n".join(lines) + "\n"


def _module(name: str, *body: str) -> str:
    return "\n".join([f'/begin MODULE {name} ""', *body, "/end MODULE"])


def _parse_a2l_text(tmp_path: Path, text: str, filename: str = "case.a2l") -> dict[str, Any]:
    path = tmp_path / filename
    path.write_text(text, encoding="utf-8")
    return parse_a2l_file(path)


def _make_segment(
    name: str,
    base: int,
    size: int,
    *,
    kind: str = "FLASH",
    usage: str = "DATA",
    offset: int | None = -1,
    module: str = "M0",
    module_index: int = 0,
    address_extension: int = 0,
    start_line: int = 5,
    source_section: str = "MEMORY_SEGMENT",
) -> dict[str, Any]:
    return {
        "block_name": name,
        "raw_first_line": "",
        "usage": usage,
        "kind": kind,
        "base": base,
        "size": size,
        "offset": offset,
        "module": module,
        "module_index": module_index,
        "address_extension": address_extension,
        "start_line": start_line,
        "source_section": source_section,
    }


def _make_tag(
    name: str,
    address: Any,
    length: int = 2,
    *,
    section: str = "CHARACTERISTIC",
    module_index: int = 0,
    module: str = "M0",
    address_extension: int = 0,
    access: str | None = None,
    symbol_link: str | None = None,
    axis_pts_refs: list[str] | None = None,
    bit_mask: Any = None,
    bit_org: Any = None,
    asam_byte_order: str = "",
    effective_byte_order: str | None = None,
    endian: str | None = None,
    virtual: bool = False,
    size_unknown: bool = False,
    size_reason: str = "",
    lower_limit: Any = None,
    upper_limit: Any = None,
    memory_region: str = "flash",
    effective_address: Any = None,
    asam_length: int | None = None,
    start_line: int | None = 10,
) -> dict[str, Any]:
    tag: dict[str, Any] = {
        "name": name,
        "section": section,
        "address": address,
        "length": length,
        "asam_length": length if asam_length is None and not size_unknown and not virtual else asam_length,
        "module": module,
        "module_index": module_index,
        "address_extension": address_extension,
        "access": access,
        "symbol_link": symbol_link,
        "axis_pts_refs": list(axis_pts_refs) if axis_pts_refs is not None else [],
        "bit_org": bit_org,
        "asam_byte_order": asam_byte_order,
        "effective_byte_order": effective_byte_order,
        "endian": endian,
        "virtual": virtual,
        "size_unknown": size_unknown,
        "size_reason": size_reason,
        "lower_limit": lower_limit,
        "upper_limit": upper_limit,
        "memory_region": memory_region,
        "effective_address": address if effective_address is None and isinstance(address, int) and not isinstance(address, bool) else effective_address,
        "start_line": start_line,
    }
    if bit_mask is not None:
        tag["bit_mask"] = bit_mask
    return tag


def _make_a2l_data(
    tags: list[dict[str, Any]] | None = None,
    *,
    sections: list[dict[str, Any]] | None = None,
    memory_segments: list[dict[str, Any]] | None = None,
    axis_pts: list[dict[str, Any]] | None = None,
    unresolved_includes: list[dict[str, Any]] | None = None,
    errors: list[Any] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "errors": list(errors or []),
        "sections": list(sections or []),
        "tags": list(tags or []),
        "axis_pts": list(axis_pts or []),
        "unresolved_includes": list(unresolved_includes or []),
    }
    if memory_segments is not None:
        data["memory_segments"] = list(memory_segments)
    return data


def _issues_by_code(issues: Sequence[ValidationIssue], code: str) -> list[ValidationIssue]:
    return [i for i in issues if i.code == code]


def _overlap_issues(issues: Sequence[ValidationIssue]) -> list[ValidationIssue]:
    return [i for i in issues if i.code in _OVERLAP_CODES]


def _assert_hex_present(text: str, addr: int) -> None:
    pattern = rf"0x0*{addr:x}\b"
    assert re.search(pattern, text, re.IGNORECASE), f"expected hex 0x{addr:X} in {text!r}"


def _assert_overlap_message_context(
    msg: str,
    sym_a: str,
    sym_b: str,
    addrs: Sequence[int],
    overlap_bytes: int,
    seg_name: str | None = None,
) -> None:
    assert sym_a in msg and sym_b in msg, f"missing symbols ({sym_a}, {sym_b}) in {msg!r}"
    for addr in addrs:
        _assert_hex_present(msg, addr)
    byte_pat = rf"\b{overlap_bytes}\s+bytes?\b"
    assert re.search(byte_pat, msg, re.IGNORECASE), (
        f"expected overlap count '{overlap_bytes} byte(s)' in {msg!r}"
    )
    if seg_name:
        assert seg_name in msg, f"expected segment {seg_name!r} in {msg!r}"


def _make_srec(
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


def _make_ihex(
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
    total = (
        byte_count
        + ((addr16 >> 8) & 0xFF)
        + (addr16 & 0xFF)
        + (rec_type & 0xFF)
        + sum(payload)
    )
    checksum = (-total) & 0xFF
    if corrupt_checksum:
        checksum = (checksum ^ 0xFF) & 0xFF
    data_hex = "".join(f"{b:02X}" for b in payload)
    return f":{byte_count:02X}{addr16:04X}{rec_type & 0xFF:02X}{data_hex}{checksum:02X}"


def _loaded_from_s19(path: Path, a2l_data: dict[str, Any] | None = None) -> LoadedFile:
    s19 = S19File(str(path))
    ranges = s19.get_memory_ranges()
    mem_map = s19.get_memory_map()
    return LoadedFile(
        path=path,
        file_type="s19",
        mem_map=mem_map,
        row_bases=sorted({a & ~0xF for a in mem_map}),
        ranges=ranges,
        range_validity=[True] * len(ranges),
        errors=list(s19.get_errors()),
        a2l_path=None,
        a2l_data=a2l_data,
        mac_records=[],
    )


def _loaded_from_hex(path: Path, a2l_data: dict[str, Any] | None = None) -> LoadedFile:
    hf = IntelHexFile(str(path))
    ranges = hf.get_ranges()
    mem_map = hf.get_validated_memory_map()
    return LoadedFile(
        path=path,
        file_type="hex",
        mem_map=mem_map,
        row_bases=sorted({a & ~0xF for a in mem_map}),
        ranges=ranges,
        range_validity=[True] * len(ranges),
        errors=list(hf.get_errors()),
        a2l_path=None,
        a2l_data=a2l_data,
        mac_records=[],
    )


# ===========================================================================
# R-VH-020: Extended ANSI, OSC, DCS, C1, bidi, and separator scrubbing
# ===========================================================================


def test_r_vh_020_1_strips_7bit_and_8bit_csi_osc_dcs_apc_pm_sos_and_esc() -> None:
    """R-VH-020/1: strip 7-bit/8-bit CSI, OSC, DCS, SOS, PM, APC, and ESC without payload leaks."""
    # Graph T-1 composite payload
    t1_raw = "\x1b]0;title\x07\x9b31m\u202eSYM\u2028OK"
    assert _scrub_issue_message(t1_raw) == "SYMOK"

    # E3 F-9 lookahead: 7-bit OSC immediately followed by ESC (must not leak title!)
    assert _scrub_issue_message("\x1b]0;evil_title\x1b[31mOK") == "OK"
    # 7-bit OSC terminated by BEL, 7-bit ST, and EOF
    assert _scrub_issue_message("A\x1b]2;window\x07B\x1b]8;;https://ex\x1b\\C\x1b]0;unterminated") == "ABC"

    # E3 F-9: 8-bit OSC terminated by 7-bit ST (\x1b\\) must NOT swallow trailing "OK"
    assert _scrub_issue_message("\x9d0;title\x1b\\OK") == "OK"
    # 8-bit OSC terminated by BEL, 8-bit ST (\x9c), and following ESC
    assert _scrub_issue_message("\x9d0;t1\x07A\x9d0;t2\x9cB\x9d0;t3\x1b[32mC") == "ABC"

    # 7-bit DCS (\x1bP), SOS (\x1bX), PM (\x1b^), APC (\x1b_) with ST and following ESC
    assert _scrub_issue_message("\x1bPdcs_payload\x1b\\A\x1bPdcs_esc\x1b[1mB") == "AB"
    assert _scrub_issue_message("\x1bXsos\x1b\\C\x1b^pm\x1b\\D\x1b_apc\x1b\\E") == "CDE"

    # 8-bit DCS (\x90), SOS (\x98), PM (\x9e), APC (\x9f) with 8-bit ST, 7-bit ST, and ESC
    assert _scrub_issue_message("\x90dcs8\x9cA\x98sos8\x1b\\B\x9epm8\x1b[0mC\x9fapc8\x9cD") == "ABCD"

    # 7-bit CSI, 8-bit CSI, 2-byte ESC sequences, and bare ESC
    assert _scrub_issue_message("\x1b[38;5;196mRED\x9b0m\x1bM\x1bcDONE\x1b") == "REDDONE"

    # Wired automatically through ValidationIssue.__post_init__
    issue = ValidationIssue(
        code="TEST_SCRUB",
        severity=ValidationSeverity.WARNING,
        message="\x1b]0;evil_title\x1b[31m\x9d0;t\x1b\\CLEAN\x90dcs\x9c",
        artifact="a2l",
    )
    assert issue.message == "CLEAN"


def test_r_vh_020_2_strips_c0_del_and_c1_controls() -> None:
    """R-VH-020/2: strip all ASCII C0, DEL, and C1 control characters."""
    c0_all = "".join(chr(c) for c in range(0x00, 0x20))
    # Safe non-introducer C1 chars (0x80..0x8F, 0x91..0x97, 0x99..0x9A, 0x9C)
    c1_plain = "".join(
        chr(c)
        for c in range(0x80, 0xA0)
        if c not in (0x90, 0x98, 0x9B, 0x9D, 0x9E, 0x9F)
    )
    raw = f"HEAD{c0_all}MID\x7f{c1_plain}TAIL"
    assert _scrub_issue_message(raw) == "HEADMIDTAIL"

    issue = ValidationIssue(
        code="TEST_CTRL",
        severity=ValidationSeverity.INFO,
        message="line1\n\r\t\x00\x07\x7f\x80\x85\x9cline2",
        artifact="s19",
    )
    assert issue.message == "line1line2"


def test_r_vh_020_3_strips_unicode_ls_ps_and_bidi_controls() -> None:
    """R-VH-020/3: strip Unicode LS/PS and all bidi override/isolate controls."""
    bidi_and_seps = (
        "A\u061cB\u200eC\u200fD"
        "\u202aE\u202bF\u202cG\u202dH\u202eI"
        "\u2066J\u2067K\u2068L\u2069M"
        "\u2028N\u2029O"
    )
    assert _scrub_issue_message(bidi_and_seps) == "ABCDEFGHIJKLMNO"

    # Negative control: bidi Trojan-Source override + OSC must not survive ValidationIssue
    issue = ValidationIssue(
        code="TEST_BIDI",
        severity=ValidationSeverity.ERROR,
        message="sym \x1b]0;spoof\x07'\u202eMPR\u202c' bad\u2028fake",
        artifact="a2l",
    )
    assert issue.message == "sym 'MPR' badfake"
    for forbidden in ("\x1b", "\u202e", "\u202c", "\u2028", "\u2029", "\u061c", "\u2066"):
        assert forbidden not in issue.message


def test_r_vh_020_4_preserves_500_char_cap_and_truncation_marker() -> None:
    """R-VH-020/4: preserve exact 500-char cap with …[truncated] and raise TypeError on non-str."""
    exact = "x" * 500
    assert _scrub_issue_message(exact) == exact
    assert len(_scrub_issue_message(exact)) == 500

    # Graph T-2: 501 chars truncated to 500 ending with …[truncated]
    marker = "…[truncated]"
    over = _scrub_issue_message("x" * 501)
    assert len(over) == 500
    assert over.endswith(marker)
    assert over == ("x" * (500 - len(marker))) + marker

    # Stripping happens before length check: 500 benign chars + stripped OSC stays untruncated
    padded = ("\x1b]0;hidden\x07\u202e" * 30) + ("Z" * 500)
    assert _scrub_issue_message(padded) == "Z" * 500

    # Custom small max_length and non-string TypeError
    tiny = _scrub_issue_message("abcdefghijk", max_length=5)
    assert len(tiny) == 5
    with pytest.raises(TypeError):
        _scrub_issue_message(12345)  # type: ignore[arg-type]


def test_r_vh_020_5_scrubbing_is_idempotent() -> None:
    """R-VH-020/5: repeated scrubbing produces identical strings with no doubled marker."""
    samples = [
        "\x1b]0;title\x07\x9b31m\u202eSYM\u2028OK",
        "k" * 650,
        ("m" * 600) + "…[truncated]",
        "\x9d0;title\x1b\\keep\u2066text\u2069",
    ]
    for raw in samples:
        once = _scrub_issue_message(raw)
        twice = _scrub_issue_message(once)
        assert twice == once
        assert twice.count("…[truncated]") <= 1
        issue = ValidationIssue(
            code="IDEM",
            severity=ValidationSeverity.INFO,
            message=once,
            artifact="a2l",
        )
        assert issue.message == once


def test_r_vh_020_6_benign_ascii_unchanged() -> None:
    """R-VH-020/6: benign printable ASCII messages pass through bit-for-bit unchanged."""
    benign = (
        "A2L symbol 'MAP_Fuel[0]' (0x00001000..0x00001004) overlaps "
        "'RPM_Cal' (0x00001002..0x00001006) by 2 bytes in segment SEG_FLASH."
    )
    assert _scrub_issue_message(benign) == benign
    issue = ValidationIssue(
        code="BENIGN",
        severity=ValidationSeverity.INFO,
        message=benign,
        artifact="a2l",
    )
    assert issue.message == benign


# ===========================================================================
# R-VH-021: Four-tier A2L overlap classification & disjoint BIT_MASK exemption
# ===========================================================================


def test_r_vh_021_1_disjoint_bitmask_clean_across_all_four_byte_orders() -> None:
    """R-VH-021/1: _bitmask_byte_bits and disjoint BIT_MASK pairs clean across all 4 ASAP2 1.7 orders."""
    bitmask_fn = getattr(val_rules, "_bitmask_byte_bits", None)
    assert callable(bitmask_fn), "expected _bitmask_byte_bits helper in s19_app.validation.rules"

    # Direct byte-mapping checks across all 4 ASAP2 1.7 byte orders (and aliases)
    for le in ("", "LITTLE", "MSB_LAST", "LITTLE_ENDIAN"):
        assert bitmask_fn(0x1000, 4, le, 0x000000FF) == {0x1000: 0xFF}
        assert bitmask_fn(0x1000, 4, le, 0xFF000000) == {0x1003: 0xFF}
    for be in ("BIG", "MSB_FIRST", "BIG_ENDIAN"):
        assert bitmask_fn(0x1000, 4, be, 0x000000FF) == {0x1003: 0xFF}
        assert bitmask_fn(0x1000, 4, be, 0xFF000000) == {0x1000: 0xFF}

    # Graph T-3: MSB_FIRST_MSW_LAST (big-endian bytes within 16-bit words, LSW first)
    assert bitmask_fn(0x1000, 4, "MSB_FIRST_MSW_LAST", 0x000000FF) == {0x1001: 0xFF}
    assert bitmask_fn(0x1000, 4, "MSB_FIRST_MSW_LAST", 0x0000FF00) == {0x1000: 0xFF}
    assert bitmask_fn(0x1000, 4, "MSB_FIRST_MSW_LAST", 0x00FF0000) == {0x1003: 0xFF}
    assert bitmask_fn(0x1000, 4, "MSB_FIRST_MSW_LAST", 0xFF000000) == {0x1002: 0xFF}
    assert bitmask_fn(0x1000, 1, "MSB_FIRST_MSW_LAST", 0x0F) == {0x1000: 0x0F}

    # MSB_LAST_MSW_FIRST (little-endian bytes within 16-bit words, MSW first)
    assert bitmask_fn(0x1000, 4, "MSB_LAST_MSW_FIRST", 0x000000FF) == {0x1002: 0xFF}
    assert bitmask_fn(0x1000, 4, "MSB_LAST_MSW_FIRST", 0x0000FF00) == {0x1003: 0xFF}
    assert bitmask_fn(0x1000, 4, "MSB_LAST_MSW_FIRST", 0x00FF0000) == {0x1000: 0xFF}
    assert bitmask_fn(0x1000, 4, "MSB_LAST_MSW_FIRST", 0xFF000000) == {0x1001: 0xFF}
    assert bitmask_fn(0x1000, 1, "MSB_LAST_MSW_FIRST", 0xF0) == {0x1000: 0xF0}

    # End-to-end disjoint bitmasks via validate_a2l_structure:
    # - Graph T-5 same-address UWORD masks 0x000F and 0x00F0
    # - Leading-zero decimal bit_org ("008" = 8, "004" = 4 — must not fail as octal!)
    # - Cross-byte disjointness across all 4 byte orders: masked 4-byte symbol touching
    #   a different physical byte than an unmasked 1-byte symbol inside the same 4-byte span!
    seg = _make_segment("SEG_CAL", 0x1000, 0x2000)
    tags = [
        # T-5: bit_mask int vs bit_org hex string
        _make_tag("BF_LO", 0x1000, 2, bit_mask=0x000F, asam_byte_order="MSB_LAST"),
        _make_tag("BF_HI", 0x1000, 2, bit_org="0x00F0", asam_byte_order="MSB_LAST"),
        # Leading-zero decimal bit_org (F-7: base-10, not Python octal!)
        _make_tag("BF_DEC8", 0x1010, 1, bit_org="008", endian="LITTLE"),
        _make_tag("BF_DEC4", 0x1010, 1, bit_org="004", effective_byte_order="LITTLE"),
        # MSB_FIRST: 0x000000FF lands on 0x1023, unmasked 1-byte at 0x1020 -> disjoint!
        _make_tag("BE_MASKED", 0x1020, 4, bit_mask=0x000000FF, asam_byte_order="MSB_FIRST"),
        _make_tag("BE_PEER_B0", 0x1020, 1, asam_byte_order="MSB_FIRST"),
        # MSB_FIRST_MSW_LAST: 0x000000FF lands on 0x1031, unmasked 1-byte at 0x1030 -> disjoint!
        _make_tag("WS1_MASKED", 0x1030, 4, bit_mask=0x000000FF, asam_byte_order="MSB_FIRST_MSW_LAST"),
        _make_tag("WS1_PEER_B0", 0x1030, 1, asam_byte_order="MSB_FIRST_MSW_LAST"),
        # MSB_LAST_MSW_FIRST: 0x000000FF lands on 0x1042, unmasked 1-byte at 0x1040 -> disjoint!
        _make_tag("WS2_MASKED", 0x1040, 4, bit_mask=0x000000FF, asam_byte_order="MSB_LAST_MSW_FIRST"),
        _make_tag("WS2_PEER_B0", 0x1040, 1, asam_byte_order="MSB_LAST_MSW_FIRST"),
    ]
    issues = validate_a2l_structure(_make_a2l_data(tags, memory_segments=[seg]))
    assert _overlap_issues(issues) == [], f"expected zero overlaps for disjoint masks, got {issues}"


def test_r_vh_021_2_malformed_bitmask_and_odd_word_swapped_fail_closed() -> None:
    """R-VH-021/2: invalid masks, bools, overflows, and odd multi-byte word-swapped sizes fail closed."""
    bitmask_fn = getattr(val_rules, "_bitmask_byte_bits", None)
    assert callable(bitmask_fn), "expected _bitmask_byte_bits helper in s19_app.validation.rules"

    # Graph T-4 and every fail-closed boundary
    assert bitmask_fn(0x1000, 1, "MSB_LAST", 0x100) is None
    assert bitmask_fn(0x1000, 1, "MSB_LAST", 0) is None
    assert bitmask_fn(0x1000, 1, "MSB_LAST", -1) is None
    assert bitmask_fn(0x1000, 0, "MSB_LAST", 0x01) is None
    assert bitmask_fn(0x1000, 9, "MSB_LAST", 0x01) is None
    assert bitmask_fn(0x1000, 3, "MSB_FIRST_MSW_LAST", 0x01) is None
    assert bitmask_fn(0x1000, 3, "MSB_LAST_MSW_FIRST", 0x01) is None
    assert bitmask_fn(0x1000, 2, "UNKNOWN_ORDER", 0x01) is None
    assert bitmask_fn(True, 2, "MSB_LAST", 0x01) is None  # type: ignore[arg-type]
    assert bitmask_fn(0x1000, True, "MSB_LAST", 0x01) is None  # type: ignore[arg-type]
    assert bitmask_fn(0x1000, 2, "MSB_LAST", True) is None  # type: ignore[arg-type]

    # End-to-end fail-closed: malformed/zero/overflowing/odd-word-swapped masks MUST NOT exempt!
    seg = _make_segment("SEG_CAL", 0x1000, 0x2000)
    cases = [
        # Malformed hex bit_org
        (
            _make_tag("BAD_STR_A", 0x1000, 2, bit_org="0xZZZZ", asam_byte_order="MSB_LAST"),
            _make_tag("BAD_STR_B", 0x1000, 2, bit_mask=0x00F0, asam_byte_order="MSB_LAST"),
        ),
        # Zero mask fails closed
        (
            _make_tag("ZERO_M_A", 0x1010, 2, bit_mask=0, asam_byte_order="MSB_LAST"),
            _make_tag("ZERO_M_B", 0x1010, 2, bit_mask=0x00F0, asam_byte_order="MSB_LAST"),
        ),
        # Overflowing mask on 1-byte symbol fails closed
        (
            _make_tag("OVF_M_A", 0x1020, 1, bit_mask=0x1FF, asam_byte_order="MSB_LAST"),
            _make_tag("OVF_M_B", 0x1020, 1, bit_mask=0x01, asam_byte_order="MSB_LAST"),
        ),
        # Odd 3-byte word-swapped fails closed even when masks look disjoint
        (
            _make_tag("ODD_WS_A", 0x1030, 3, bit_mask=0x00000F, asam_byte_order="MSB_FIRST_MSW_LAST"),
            _make_tag("ODD_WS_B", 0x1030, 3, bit_mask=0x0000F0, asam_byte_order="MSB_FIRST_MSW_LAST"),
        ),
    ]
    for sym_a, sym_b in cases:
        issues = validate_a2l_structure(_make_a2l_data([sym_a, sym_b], memory_segments=[seg]))
        ov = _overlap_issues(issues)
        assert len(ov) == 1, f"expected fail-closed overlap for {sym_a['name']}, got {ov}"
        assert ov[0].severity in (ValidationSeverity.WARNING, ValidationSeverity.ERROR)


def test_r_vh_021_3_shared_bitmask_rw_warning_vs_ro_info() -> None:
    """R-VH-021/3: shared bitmask bits emit WARNING A2L_OVERLAP_BITFIELD_RW vs INFO A2L_BITFIELD_VIEW."""
    seg = _make_segment("SEG_CAL", 0x1000, 0x2000)

    # 1) Both masked, both writable, share bit 0x0002 -> WARNING A2L_OVERLAP_BITFIELD_RW
    rw_both = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("CAL_BF1", 0x1000, 2, section="CHARACTERISTIC", bit_mask=0x0003, asam_byte_order="MSB_LAST"),
                _make_tag("CAL_BF2", 0x1000, 2, section="CHARACTERISTIC", bit_mask=0x0006, asam_byte_order="MSB_LAST"),
            ],
            memory_segments=[seg],
        )
    )
    ov = _overlap_issues(rw_both)
    assert len(ov) == 1
    assert ov[0].code == "A2L_OVERLAP_BITFIELD_RW"
    assert ov[0].severity == ValidationSeverity.WARNING
    _assert_overlap_message_context(ov[0].message, "CAL_BF1", "CAL_BF2", [0x1000], 2, "SEG_CAL")

    # 2) Both masked, read-only pair -> INFO A2L_BITFIELD_VIEW
    ro_both = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("MEAS_BF1", 0x1010, 2, section="MEASUREMENT", bit_mask=0x000F, asam_byte_order="MSB_LAST"),
                _make_tag("MEAS_BF2", 0x1010, 2, section="MEASUREMENT", bit_mask=0x0001, asam_byte_order="MSB_LAST"),
            ],
            memory_segments=[seg],
        )
    )
    ov = _overlap_issues(ro_both)
    assert len(ov) == 1
    assert ov[0].code == "A2L_BITFIELD_VIEW"
    assert ov[0].severity == ValidationSeverity.INFO

    # 3) One writable masked + one read-only masked -> INFO A2L_BITFIELD_VIEW (not both writable)
    mixed_masked = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("CAL_W", 0x1020, 2, section="CHARACTERISTIC", bit_mask=0x00FF, asam_byte_order="MSB_LAST"),
                _make_tag("MEAS_R", 0x1020, 2, section="MEASUREMENT", bit_mask=0x000F, asam_byte_order="MSB_LAST"),
            ],
            memory_segments=[seg],
        )
    )
    ov = _overlap_issues(mixed_masked)
    assert len(ov) == 1
    assert ov[0].code == "A2L_BITFIELD_VIEW"
    assert ov[0].severity == ValidationSeverity.INFO

    # 4) One masked enclosed inside unmasked: writable+writable -> WARNING A2L_OVERLAP_BITFIELD_RW;
    #    writable+read-only -> INFO A2L_BITFIELD_VIEW
    enc_rw = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("CAL_WHOLE", 0x1030, 2, section="CHARACTERISTIC", asam_byte_order="MSB_LAST"),
                _make_tag("CAL_PART_MASK", 0x1030, 1, section="CHARACTERISTIC", bit_mask=0x0F, asam_byte_order="MSB_LAST"),
            ],
            memory_segments=[seg],
        )
    )
    ov = _overlap_issues(enc_rw)
    assert len(ov) == 1
    assert ov[0].code == "A2L_OVERLAP_BITFIELD_RW"
    assert ov[0].severity == ValidationSeverity.WARNING

    enc_ro = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("CAL_WHOLE2", 0x1040, 2, section="CHARACTERISTIC", asam_byte_order="MSB_LAST"),
                _make_tag("MEAS_PART_MASK", 0x1040, 1, section="MEASUREMENT", bit_mask=0x0F, asam_byte_order="MSB_LAST"),
            ],
            memory_segments=[seg],
        )
    )
    ov = _overlap_issues(enc_ro)
    assert len(ov) == 1
    assert ov[0].code == "A2L_BITFIELD_VIEW"
    assert ov[0].severity == ValidationSeverity.INFO


def test_r_vh_021_4_exact_alias_symbol_link_ro_and_cal_meas_mirror_info() -> None:
    """R-VH-021/4: exact-span same symbol_link, two read-only, and cal+meas mirror emit INFO A2L_OVERLAP_ALIAS."""
    seg = _make_segment("SEG_CAL", 0x1000, 0x2000)
    pairs = [
        # Same non-empty symbol_link on two writable CHARACTERISTICs
        (
            _make_tag("CAL_LINK_A", 0x1000, 4, section="CHARACTERISTIC", symbol_link="g_FuelGain"),
            _make_tag("CAL_LINK_B", 0x1000, 4, section="CHARACTERISTIC", symbol_link="g_FuelGain"),
        ),
        # Two read-only MEASUREMENTs with no symbol_link
        (
            _make_tag("MEAS_ALIAS_A", 0x1010, 4, section="MEASUREMENT"),
            _make_tag("MEAS_ALIAS_B", 0x1010, 4, section="MEASUREMENT"),
        ),
        # Writable CHARACTERISTIC + read-only MEASUREMENT mirror
        (
            _make_tag("CAL_MIRROR", 0x1020, 4, section="CHARACTERISTIC"),
            _make_tag("MEAS_MIRROR", 0x1020, 4, section="MEASUREMENT"),
        ),
        # Read-only CHARACTERISTIC (READ_ONLY) + read-only CHARACTERISTIC (NO_CALIBRATION)
        (
            _make_tag("CAL_RO_A", 0x1030, 4, section="CHARACTERISTIC", access="READ_ONLY"),
            _make_tag("CAL_RO_B", 0x1030, 4, section="CHARACTERISTIC", access="NO_CALIBRATION"),
        ),
    ]
    for a, b in pairs:
        issues = validate_a2l_structure(_make_a2l_data([a, b], memory_segments=[seg]))
        ov = _overlap_issues(issues)
        assert len(ov) == 1, f"expected 1 alias issue for ({a['name']}, {b['name']}), got {ov}"
        assert ov[0].code == "A2L_OVERLAP_ALIAS"
        assert ov[0].severity == ValidationSeverity.INFO
        _assert_overlap_message_context(ov[0].message, a["name"], b["name"], [a["address"]], 4, "SEG_CAL")


def test_r_vh_021_5_exact_two_writable_emits_cal_exact_warning(tmp_path: Path) -> None:
    """R-VH-021/5: exact-span two writable symbols (incl. real A2L READ_WRITE MEASUREMENT) emit WARNING A2L_OVERLAP_CAL_EXACT."""
    seg = _make_segment("SEG_CAL", 0x2000, 0x1000)
    issues = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("CAL_W1", 0x2000, 4, section="CHARACTERISTIC", symbol_link="g_A"),
                _make_tag("CAL_W2", 0x2000, 4, section="CHARACTERISTIC", symbol_link="g_B"),
            ],
            memory_segments=[seg],
        )
    )
    ov = _overlap_issues(issues)
    assert len(ov) == 1
    assert ov[0].code == "A2L_OVERLAP_CAL_EXACT"
    assert ov[0].severity == ValidationSeverity.WARNING
    _assert_overlap_message_context(ov[0].message, "CAL_W1", "CAL_W2", [0x2000], 4, "SEG_CAL")

    # E3 F-4 real A2L parse: CHARACTERISTIC + READ_WRITE MEASUREMENT at exact same span
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_CAL "" DATA FLASH INTERN 0x2000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            '/begin CHARACTERISTIC C_EXACT "" VALUE 0x2010 RL_U16 0 CM_ID 0 100 /end CHARACTERISTIC',
            "/begin MEASUREMENT M_RW_EXACT \"\" UWORD CM_ID 0 0 0 100\n"
            "  ECU_ADDRESS 0x2010\n"
            "  READ_WRITE\n"
            "/end MEASUREMENT",
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "rw_exact.a2l")
    parsed_ov = _overlap_issues(validate_a2l_structure(parsed))
    assert len(parsed_ov) == 1, f"expected A2L_OVERLAP_CAL_EXACT for READ_WRITE MEASUREMENT, got {parsed_ov}"
    assert parsed_ov[0].code == "A2L_OVERLAP_CAL_EXACT"
    assert parsed_ov[0].severity == ValidationSeverity.WARNING


def test_r_vh_021_6_subview_via_axis_pts_ref_and_symbol_link_exact_and_struct_prefix(tmp_path: Path) -> None:
    """R-VH-021/6: axis_pts_refs, enclosed equal symbol_link, and struct . / [ prefixes emit INFO A2L_SUBVIEW."""
    seg = _make_segment("SEG_CAL", 0x1000, 0x2000)

    subview_pairs = [
        # Exact span with axis_pts_refs parent -> child
        (
            _make_tag("CURVE_EXACT", 0x1000, 4, section="CHARACTERISTIC", axis_pts_refs=["AX_EXACT"]),
            _make_tag("AX_EXACT", 0x1000, 4, section="AXIS_PTS"),
        ),
        # Non-exact enclosed with axis_pts_refs
        (
            _make_tag("MAP_PARENT", 0x1010, 16, section="CHARACTERISTIC", axis_pts_refs=["AX_CHILD"]),
            _make_tag("AX_CHILD", 0x1014, 4, section="AXIS_PTS"),
        ),
        # Non-exact enclosed with exact equal non-empty symbol_link (E3 F-10)
        (
            _make_tag("STRUCT_WHOLE", 0x1030, 8, section="CHARACTERISTIC", symbol_link="g_CalBlock"),
            _make_tag("STRUCT_SLICE", 0x1032, 2, section="CHARACTERISTIC", symbol_link="g_CalBlock"),
        ),
        # Non-exact enclosed with struct dot prefix
        (
            _make_tag("CALIB_PARENT", 0x1040, 8, section="CHARACTERISTIC", symbol_link="g_Engine"),
            _make_tag("CALIB_FIELD", 0x1044, 2, section="CHARACTERISTIC", symbol_link="g_Engine.gain"),
        ),
        # Non-exact enclosed with array bracket prefix
        (
            _make_tag("ARR_PARENT", 0x1050, 8, section="CHARACTERISTIC", symbol_link="g_Lut"),
            _make_tag("ARR_ELEM", 0x1052, 2, section="CHARACTERISTIC", symbol_link="g_Lut[1]"),
        ),
    ]
    for a, b in subview_pairs:
        issues = validate_a2l_structure(_make_a2l_data([a, b], memory_segments=[seg]))
        ov = _overlap_issues(issues)
        assert len(ov) == 1, f"expected 1 A2L_SUBVIEW for ({a['name']}, {b['name']}), got {ov}"
        assert ov[0].code == "A2L_SUBVIEW"
        assert ov[0].severity == ValidationSeverity.INFO

    # E3 F-4 real A2L parse: AXIS_PTS SYMBOL_LINK backfilled from sections as struct subview
    a2l_text_enclosed = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_CAL "" DATA FLASH INTERN 0x1000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            "/begin CHARACTERISTIC C_CONTAINER \"\" VALUE 0x1000 RL_U32 0 CM_ID 0 100\n"
            "  SYMBOL_LINK \"g_Pkg\" 0\n"
            "/end CHARACTERISTIC",
            "/begin AXIS_PTS AX_SUB \"\" 0x1000 NO_INPUT_QUANTITY RL_AX 0 CM_ID 1 0 100\n"
            "  SYMBOL_LINK \"g_Pkg.axis\" 0\n"
            "/end AXIS_PTS",
        )
    )
    parsed_enc = _parse_a2l_text(tmp_path, a2l_text_enclosed, "axis_subview_enc.a2l")
    assert parsed_enc["errors"] == []
    parsed_ov = _overlap_issues(validate_a2l_structure(parsed_enc))
    assert len(parsed_ov) == 1, f"expected A2L_SUBVIEW via AXIS_PTS SYMBOL_LINK, got {parsed_ov}"
    assert parsed_ov[0].code == "A2L_SUBVIEW"
    assert parsed_ov[0].severity == ValidationSeverity.INFO

    # Negative check: straddling (NOT enclosed) with struct prefix MUST be ERROR A2L_OVERLAP_CONFLICT
    straddle = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("STRAD_A", 0x1060, 4, section="CHARACTERISTIC", symbol_link="g_S"),
                _make_tag("STRAD_B", 0x1062, 4, section="CHARACTERISTIC", symbol_link="g_S.tail"),
            ],
            memory_segments=[seg],
        )
    )
    ov = _overlap_issues(straddle)
    assert len(ov) == 1
    assert ov[0].code == "A2L_OVERLAP_CONFLICT"
    assert ov[0].severity == ValidationSeverity.ERROR


def test_r_vh_021_7_partial_ro_meas_warning_vs_writable_partial_conflict_error(tmp_path: Path) -> None:
    """R-VH-021/7: partial read-only overlap emits WARNING A2L_OVERLAP_PARTIAL_MEAS vs writable ERROR A2L_OVERLAP_CONFLICT."""
    seg = _make_segment("SEG_CAL", 0x1000, 0x2000)

    # 1) Partial read-only MEASUREMENT + MEASUREMENT -> WARNING A2L_OVERLAP_PARTIAL_MEAS
    ro_meas = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("M_A", 0x1000, 4, section="MEASUREMENT"),
                _make_tag("M_B", 0x1002, 4, section="MEASUREMENT"),
            ],
            memory_segments=[seg],
        )
    )
    ov = _overlap_issues(ro_meas)
    assert len(ov) == 1
    assert ov[0].code == "A2L_OVERLAP_PARTIAL_MEAS"
    assert ov[0].severity == ValidationSeverity.WARNING
    _assert_overlap_message_context(ov[0].message, "M_A", "M_B", [0x1000, 0x1002], 2, "SEG_CAL")

    # 2) E3 F-10: partial read-only CHARACTERISTIC + MEASUREMENT -> WARNING A2L_OVERLAP_PARTIAL_MEAS
    ro_char_meas = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("C_RO", 0x1010, 4, section="CHARACTERISTIC", access="READ_ONLY"),
                _make_tag("M_RO", 0x1012, 4, section="MEASUREMENT"),
            ],
            memory_segments=[seg],
        )
    )
    ov = _overlap_issues(ro_char_meas)
    assert len(ov) == 1
    assert ov[0].code == "A2L_OVERLAP_PARTIAL_MEAS"
    assert ov[0].severity == ValidationSeverity.WARNING

    # 3) Graph T-6 & T-8: writable UWORD at 0x1000 overlapping writable UBYTE at 0x1001 -> ERROR A2L_OVERLAP_CONFLICT
    rw_conflict = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("CAL_U16", 0x1000, 2, section="CHARACTERISTIC"),
                _make_tag("CAL_U8", 0x1001, 1, section="CHARACTERISTIC"),
            ],
            memory_segments=[seg],
        )
    )
    ov = _overlap_issues(rw_conflict)
    assert len(ov) == 1
    assert ov[0].code == "A2L_OVERLAP_CONFLICT"
    assert ov[0].severity == ValidationSeverity.ERROR
    _assert_overlap_message_context(ov[0].message, "CAL_U16", "CAL_U8", [0x1000, 0x1001], 1, "SEG_CAL")

    # 4) E3 F-4 real A2L parse: READ_WRITE MEASUREMENT partially overlapping read-only MEASUREMENT -> ERROR A2L_OVERLAP_CONFLICT
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_CAL "" DATA FLASH INTERN 0x1000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            "/begin MEASUREMENT M_RW_PARTIAL \"\" ULONG CM_ID 0 0 0 100\n"
            "  ECU_ADDRESS 0x1000\n"
            "  READ_WRITE\n"
            "/end MEASUREMENT",
            '/begin MEASUREMENT M_RO_PARTIAL "" UWORD CM_ID 0 0 0 100 ECU_ADDRESS 0x1002 /end MEASUREMENT',
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "rw_partial.a2l")
    parsed_ov = _overlap_issues(validate_a2l_structure(parsed))
    assert len(parsed_ov) == 1, f"expected ERROR A2L_OVERLAP_CONFLICT for READ_WRITE MEASUREMENT, got {parsed_ov}"
    assert parsed_ov[0].code == "A2L_OVERLAP_CONFLICT"
    assert parsed_ov[0].severity == ValidationSeverity.ERROR
    _assert_overlap_message_context(
        parsed_ov[0].message, "M_RW_PARTIAL", "M_RO_PARTIAL", [0x1000, 0x1002], 2, "SEG_CAL"
    )


def test_r_vh_021_8_virtual_zero_addr_invalid_addr_and_unknown_size_exempt_from_overlaps() -> None:
    """R-VH-021/8: virtual, 0x0 (emitting INFO A2L_ZERO_ADDRESS), invalid addr, and size_unknown exempt from overlaps."""
    seg = _make_segment("SEG_CAL", 0x1000, 0x2000)
    tags = [
        # Two non-virtual symbols at 0x0 -> ZERO overlap issues + 2 INFO A2L_ZERO_ADDRESS (T-14 + negative control)
        _make_tag("ZERO_A", 0x0, 2, section="CHARACTERISTIC"),
        _make_tag("ZERO_B", 0x0, 2, section="CHARACTERISTIC"),
        # Virtual symbols at 0x1000 and 0x0 -> exempt from overlaps AND A2L_ZERO_ADDRESS
        _make_tag("VIRT_AT_1000", 0x1000, 2, section="CHARACTERISTIC", virtual=True),
        _make_tag("VIRT_AT_ZERO", 0x0, 2, section="MEASUREMENT", virtual=True),
        _make_tag("REAL_AT_1000", 0x1000, 2, section="CHARACTERISTIC"),
        # Unknown-size symbol at 0x1000 -> exempt from overlaps
        _make_tag("UNK_SZ", 0x1000, 2, section="CHARACTERISTIC", size_unknown=True, size_reason="missing layout"),
        # Invalid addresses -> ERROR A2L_INVALID_ADDRESS (exempt from overlaps)
        _make_tag("BAD_STR_ADDR", "0x1000", 2, section="CHARACTERISTIC"),
        _make_tag("BAD_BOOL_ADDR", True, 2, section="CHARACTERISTIC"),
        _make_tag("BAD_NEG_ADDR", -4, 2, section="CHARACTERISTIC"),
        _make_tag("BAD_64_ADDR", 1 << 64, 2, section="CHARACTERISTIC"),
        # E3 F-10: address=None MUST NOT emit A2L_INVALID_ADDRESS
        _make_tag("NONE_ADDR", None, 2, section="CHARACTERISTIC"),
    ]
    issues = validate_a2l_structure(_make_a2l_data(tags, memory_segments=[seg]))

    assert _overlap_issues(issues) == [], f"expected zero overlap issues, got {_overlap_issues(issues)}"

    zero_issues = _issues_by_code(issues, "A2L_ZERO_ADDRESS")
    assert {i.symbol for i in zero_issues} == {"ZERO_A", "ZERO_B"}
    assert all(i.severity == ValidationSeverity.INFO for i in zero_issues)

    inv_issues = _issues_by_code(issues, "A2L_INVALID_ADDRESS")
    assert {i.symbol for i in inv_issues} == {
        "BAD_STR_ADDR",
        "BAD_BOOL_ADDR",
        "BAD_NEG_ADDR",
        "BAD_64_ADDR",
    }
    assert all(i.severity == ValidationSeverity.ERROR for i in inv_issues)


def test_r_vh_021_9_distinct_module_and_address_extension_isolated() -> None:
    """R-VH-021/9: same address in distinct modules or address extensions emits zero overlaps."""
    segs = [
        _make_segment("SEG_M0_E0", 0x1000, 0x1000, module="M0", module_index=0, address_extension=0),
        _make_segment("SEG_M1_E0", 0x1000, 0x1000, module="M1", module_index=1, address_extension=0),
        _make_segment("SEG_M0_E1", 0x1000, 0x1000, module="M0", module_index=0, address_extension=1),
    ]
    # Graph T-7: distinct module_index and distinct address_extension are completely isolated
    isolated = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("SYM_M0_E0", 0x1000, 4, module="M0", module_index=0, address_extension=0),
                _make_tag("SYM_M1_E0", 0x1000, 4, module="M1", module_index=1, address_extension=0),
                _make_tag("SYM_M0_E1", 0x1000, 4, module="M0", module_index=0, address_extension=1),
            ],
            memory_segments=segs,
        )
    )
    assert _overlap_issues(isolated) == []

    # Same (module_index=0, address_extension=1) pair DOES report overlap
    same_ext = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("EXT1_A", 0x1000, 4, module="M0", module_index=0, address_extension=1),
                _make_tag("EXT1_B", 0x1002, 4, module="M0", module_index=0, address_extension=1),
            ],
            memory_segments=segs,
        )
    )
    ov = _overlap_issues(same_ext)
    assert len(ov) == 1
    assert ov[0].code == "A2L_OVERLAP_CONFLICT"
    assert ov[0].severity == ValidationSeverity.ERROR


def test_r_vh_021_10_overlap_findings_capped_deterministically_and_shared_end_stable() -> None:
    """R-VH-021/10: shared-end heapq sweep is crash-free and large overlap clusters cap deterministically."""
    seg = _make_segment("SEG_BIG", 0x1000, 0x10000)

    # E3 F-8: shared-end cluster would crash heapq if dict were second tuple element
    shared_end_tags = [
        _make_tag("END_C", 0x1004, 4, section="CHARACTERISTIC"),
        _make_tag("END_A", 0x1000, 8, section="CHARACTERISTIC"),
        _make_tag("END_B", 0x1002, 6, section="CHARACTERISTIC"),
    ]
    run1 = _overlap_issues(validate_a2l_structure(_make_a2l_data(shared_end_tags, memory_segments=[seg])))
    run2 = _overlap_issues(
        validate_a2l_structure(_make_a2l_data(list(reversed(shared_end_tags)), memory_segments=[seg]))
    )
    assert len(run1) == 3
    assert run1 == run2

    # Cap check: 40 staggered overlapping writable symbols -> 780 pairs > MAX_AUDIT_ISSUES_PER_KIND (500)
    cap = getattr(val_rules, "MAX_AUDIT_ISSUES_PER_KIND", 500)
    many_tags = [
        _make_tag(f"CAL_{idx:03d}", 0x2000 + idx, 100, section="CHARACTERISTIC")
        for idx in range(40)
    ]
    capped_a = _overlap_issues(validate_a2l_structure(_make_a2l_data(many_tags, memory_segments=[seg])))
    capped_b = _overlap_issues(
        validate_a2l_structure(_make_a2l_data(list(reversed(many_tags)), memory_segments=[seg]))
    )
    assert len(capped_a) == cap
    assert capped_a == capped_b


# ===========================================================================
# R-VH-022: Memory segments, unknown size, includes, limits, duplicate defs
# ===========================================================================


def test_r_vh_022_1_zero_segments_single_info_no_unmapped_spam(tmp_path: Path) -> None:
    """R-VH-022/1: module with 0 segments emits single INFO A2L_NO_MEMORY_SEGMENTS and 0 A2L_UNMAPPED_ADDR."""
    # Graph T-9 + negative control: 3 addressed tags in M0 with 0 segments; M1 has a segment; M2 has only virtual
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin CHARACTERISTIC C1 "" VALUE 0x1000 RL_U16 0 CM_ID 0 100 /end CHARACTERISTIC',
            '/begin CHARACTERISTIC C2 "" VALUE 0x1010 RL_U16 0 CM_ID 0 100 /end CHARACTERISTIC',
            '/begin MEASUREMENT M1 "" UWORD CM_ID 0 0 0 100 ECU_ADDRESS 0x1020 /end MEASUREMENT',
        ),
        _module(
            "M1",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_M1 "" DATA FLASH INTERN 0x2000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            '/begin CHARACTERISTIC C_M1 "" VALUE 0x2000 RL_U16 0 CM_ID 0 100 /end CHARACTERISTIC',
        ),
        _module(
            "M2_VIRT_ONLY",
            *_STANDARD_A2L_DEFS,
            "/begin MEASUREMENT V_ONLY \"\" UWORD CM_ID 0 0 0 100\n"
            "  /begin VIRTUAL /end VIRTUAL\n"
            "/end MEASUREMENT",
        ),
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "no_segs.a2l")
    issues = validate_a2l_structure(parsed)

    no_seg = _issues_by_code(issues, "A2L_NO_MEMORY_SEGMENTS")
    assert len(no_seg) == 1, f"expected exactly 1 A2L_NO_MEMORY_SEGMENTS (for M0 only), got {no_seg}"
    assert no_seg[0].severity == ValidationSeverity.INFO
    assert _issues_by_code(issues, "A2L_UNMAPPED_ADDR") == []


def test_r_vh_022_2_unmapped_addr_warning_with_declared_segments() -> None:
    """R-VH-022/2: declared segments emit WARNING A2L_UNMAPPED_ADDR outside same-scope segments only."""
    seg = _make_segment("SEG_FLASH", 0x1000, 0x1000, module_index=0, address_extension=0)
    tags = [
        _make_tag("IN_SEG", 0x1000, 4, module_index=0, address_extension=0),
        _make_tag("OUT_SEG", 0x3000, 4, module_index=0, address_extension=0),
        _make_tag("WRONG_EXT", 0x1000, 4, module_index=0, address_extension=1),
        _make_tag("VIRT_OUT", 0x9000, 4, module_index=0, address_extension=0, virtual=True),
        _make_tag("ZERO_OUT", 0x0, 4, module_index=0, address_extension=0),
    ]
    issues = validate_a2l_structure(_make_a2l_data(tags, memory_segments=[seg]))

    assert _issues_by_code(issues, "A2L_NO_MEMORY_SEGMENTS") == []
    unmapped = _issues_by_code(issues, "A2L_UNMAPPED_ADDR")
    assert {i.symbol for i in unmapped} == {"OUT_SEG", "WRONG_EXT"}
    assert all(i.severity == ValidationSeverity.WARNING for i in unmapped)
    out_issue = next(i for i in unmapped if i.symbol == "OUT_SEG")
    assert out_issue.address == 0x3000
    _assert_hex_present(out_issue.message, 0x3000)


def test_r_vh_022_3_segment_overflow_error_on_straddle_and_nested_segment_safe() -> None:
    """R-VH-022/3: straddling symbol emits ERROR A2L_SEGMENT_OVERFLOW; nested covering segment has no false overflow."""
    # Graph T-10: 4-byte tag at 0x1FFE straddling [0x1000, 0x2000)
    seg_outer = _make_segment("SEG_OUTER", 0x1000, 0x1000, offset=-1)
    # E3 F-8: inner segment [0x1200, 0x1400) has smaller end than outer [0x1000, 0x2000).
    # Symbol [0x1300, 0x1500) starts inside inner and extends past inner's end, BUT is
    # completely inside SEG_OUTER -> MUST NOT emit false A2L_SEGMENT_OVERFLOW!
    seg_inner = _make_segment("SEG_INNER", 0x1200, 0x0200, offset=0x10000)

    tags = [
        _make_tag("STRADDLE_END", 0x1FFE, 4),
        _make_tag("COVERED_BY_OUTER", 0x1300, 0x200),
    ]
    issues = validate_a2l_structure(_make_a2l_data(tags, memory_segments=[seg_outer, seg_inner]))

    ovf = _issues_by_code(issues, "A2L_SEGMENT_OVERFLOW")
    assert len(ovf) == 1, f"expected only STRADDLE_END overflow, got {ovf}"
    assert ovf[0].symbol == "STRADDLE_END"
    assert ovf[0].severity == ValidationSeverity.ERROR
    assert ovf[0].address == 0x1FFE
    _assert_hex_present(ovf[0].message, 0x1FFE)
    assert _issues_by_code(issues, "A2L_UNMAPPED_ADDR") == []


def test_r_vh_022_4_segment_overlap_warning_and_mirror_offset_sentinel() -> None:
    """R-VH-022/4: overlapping segments warn on None/-1/equal offsets; distinct mirror offsets and scopes exempt."""
    # 1) Both offset=None -> WARNING A2L_SEGMENT_OVERLAP
    res_none = validate_a2l_structure(
        _make_a2l_data(
            [],
            memory_segments=[
                _make_segment("S_A", 0x1000, 0x1000, offset=None),
                _make_segment("S_B", 0x1800, 0x1000, offset=None),
            ],
        )
    )
    assert len(_issues_by_code(res_none, "A2L_SEGMENT_OVERLAP")) == 1
    assert _issues_by_code(res_none, "A2L_SEGMENT_OVERLAP")[0].severity == ValidationSeverity.WARNING

    # 2) E3 F-10: -1 sentinel vs None and -1 vs 0 -> treated as unmirrored -> WARNING A2L_SEGMENT_OVERLAP
    res_sentinel = validate_a2l_structure(
        _make_a2l_data(
            [],
            memory_segments=[
                _make_segment("S_M1", 0x1000, 0x1000, offset=-1),
                _make_segment("S_ZERO", 0x1400, 0x0800, offset=0),
            ],
        )
    )
    assert len(_issues_by_code(res_sentinel, "A2L_SEGMENT_OVERLAP")) == 1

    # 3) Equal positive offsets -> WARNING A2L_SEGMENT_OVERLAP
    res_eq = validate_a2l_structure(
        _make_a2l_data(
            [],
            memory_segments=[
                _make_segment("S_EQ1", 0x1000, 0x1000, offset=0x10000),
                _make_segment("S_EQ2", 0x1400, 0x0800, offset=0x10000),
            ],
        )
    )
    assert len(_issues_by_code(res_eq, "A2L_SEGMENT_OVERLAP")) == 1

    # 4) Exempt cases: distinct non-negative mirror offsets (0 vs 0x10000, -1 vs 0x20000, 0x10000 vs 0x20000),
    #    distinct module_index, and distinct address_extension
    exempt = validate_a2l_structure(
        _make_a2l_data(
            [],
            memory_segments=[
                _make_segment("M0_BASE", 0x1000, 0x1000, offset=0, module_index=0, address_extension=0),
                _make_segment("M0_MIR1", 0x1000, 0x1000, offset=0x10000, module_index=0, address_extension=0),
                _make_segment("M0_MIR2", 0x1000, 0x1000, offset=0x20000, module_index=0, address_extension=0),
                _make_segment("M1_SAME", 0x1000, 0x1000, offset=-1, module="M1", module_index=1, address_extension=0),
                _make_segment("M0_EXT1", 0x1000, 0x1000, offset=-1, module_index=0, address_extension=1),
                _make_segment("M2_UNMIR", 0x5000, 0x1000, offset=-1, module="M2", module_index=2, address_extension=0),
                _make_segment("M2_MIR", 0x5000, 0x1000, offset=0x8000, module="M2", module_index=2, address_extension=0),
            ],
        )
    )
    assert _issues_by_code(exempt, "A2L_SEGMENT_OVERLAP") == []


def test_r_vh_022_5_unknown_size_warning_carries_size_reason(tmp_path: Path) -> None:
    """R-VH-022/5: non-virtual size_unknown=True emits WARNING A2L_UNKNOWN_SIZE with size_reason; virtual exempt."""
    # Real A2L parse with undefined RECORD_LAYOUT
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_CAL "" DATA FLASH INTERN 0x1000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            '/begin CHARACTERISTIC C_UNKNOWN_RL "" VALUE 0x1000 RL_DOES_NOT_EXIST 0 CM_ID 0 100 /end CHARACTERISTIC',
            "/begin CHARACTERISTIC C_VIRT \"\" VALUE 0x1010 RL_DOES_NOT_EXIST 0 CM_ID 0 100\n"
            "  /begin VIRTUAL_CHARACTERISTIC \"x\" /end VIRTUAL_CHARACTERISTIC\n"
            "/end CHARACTERISTIC",
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "unknown_size.a2l")
    issues = validate_a2l_structure(parsed)
    unk = _issues_by_code(issues, "A2L_UNKNOWN_SIZE")
    assert len(unk) == 1, f"expected 1 A2L_UNKNOWN_SIZE (non-virtual only), got {unk}"
    assert unk[0].severity == ValidationSeverity.WARNING
    assert unk[0].symbol == "C_UNKNOWN_RL"
    assert "RL_DOES_NOT_EXIST" in unk[0].message or "RL_DOES_NOT_EXIST" in str(unk[0].details)

    # Synthetic check verifying explicit size_reason propagation
    syn = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("S_UNK", 0x1000, 1, size_unknown=True, size_reason="custom reason xyz"),
                _make_tag("S_VIRT", 0x1010, 1, virtual=True, size_unknown=True, size_reason="ignored"),
            ],
            memory_segments=[_make_segment("SEG_CAL", 0x1000, 0x1000)],
        )
    )
    syn_unk = _issues_by_code(syn, "A2L_UNKNOWN_SIZE")
    assert len(syn_unk) == 1
    assert syn_unk[0].symbol == "S_UNK"
    assert "custom reason xyz" in syn_unk[0].message or syn_unk[0].details.get("size_reason") == "custom reason xyz"


def test_r_vh_022_6_unresolved_include_warning_with_line_and_target(tmp_path: Path) -> None:
    """R-VH-022/6: unresolved /include directives emit WARNING A2L_UNRESOLVED_INCLUDE with line and target."""
    # Real parse_a2l_file produces {"line": <int>, "target": ..., "module": ...} (E3 F-7)
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/include "missing_cal_table.a2l"',
            '/begin MEASUREMENT M_OK "" UWORD CM_ID 0 0 0 100 ECU_ADDRESS 0x1000 /end MEASUREMENT',
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "with_include.a2l")
    assert len(parsed["unresolved_includes"]) == 1
    expected_line = parsed["unresolved_includes"][0]["line"]

    issues = validate_a2l_structure(parsed)
    inc_issues = _issues_by_code(issues, "A2L_UNRESOLVED_INCLUDE")
    assert len(inc_issues) == 1
    assert inc_issues[0].severity == ValidationSeverity.WARNING
    assert inc_issues[0].line_number == expected_line
    assert "missing_cal_table.a2l" in inc_issues[0].message

    # Synthetic fallback: line_number key and non-bool validation
    syn = validate_a2l_structure(
        _make_a2l_data(
            [],
            unresolved_includes=[
                {"line_number": 42, "target": "fallback_inc.a2l"},
                {"line": True, "target": "bool_line.a2l"},
            ],
        )
    )
    syn_inc = _issues_by_code(syn, "A2L_UNRESOLVED_INCLUDE")
    assert len(syn_inc) == 2
    by_target = {
        ("fallback_inc.a2l" if "fallback_inc.a2l" in i.message else "bool_line.a2l"): i
        for i in syn_inc
    }
    assert by_target["fallback_inc.a2l"].line_number == 42
    assert by_target["bool_line.a2l"].line_number is None


def test_r_vh_022_7_inverted_limits_warning(tmp_path: Path) -> None:
    """R-VH-022/7: finite numeric lower_limit > upper_limit emits WARNING A2L_INVERTED_LIMITS."""
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_CAL "" DATA FLASH INTERN 0x1000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            '/begin MEASUREMENT M_INV "" UWORD CM_ID 0 0 100 10 ECU_ADDRESS 0x1000 /end MEASUREMENT',
            '/begin CHARACTERISTIC C_INV "" VALUE 0x1010 RL_U16 0 CM_ID 50.5 -2.5 /end CHARACTERISTIC',
            '/begin AXIS_PTS AX_INV "" 0x1020 NO_INPUT_QUANTITY RL_AX 0 CM_ID 2 200 100 /end AXIS_PTS',
            '/begin MEASUREMENT M_EQ "" UWORD CM_ID 0 0 5 5 ECU_ADDRESS 0x1030 /end MEASUREMENT',
            '/begin CHARACTERISTIC C_OK "" VALUE 0x1040 RL_U16 0 CM_ID -10 100 /end CHARACTERISTIC',
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "limits.a2l")
    issues = validate_a2l_structure(parsed)
    inv = _issues_by_code(issues, "A2L_INVERTED_LIMITS")
    assert {i.symbol for i in inv} == {"M_INV", "C_INV", "AX_INV"}
    assert all(i.severity == ValidationSeverity.WARNING for i in inv)

    # Non-finite (NaN / inf) and None limits must not emit false warnings
    syn = validate_a2l_structure(
        _make_a2l_data(
            [
                _make_tag("T_NAN", 0x1000, 2, lower_limit=float("nan"), upper_limit=0.0),
                _make_tag("T_INF", 0x1010, 2, lower_limit=float("inf"), upper_limit=10.0),
                _make_tag("T_NONE", 0x1020, 2, lower_limit=None, upper_limit=None),
                _make_tag("T_NUM_INV", 0x1030, 2, lower_limit=20, upper_limit=10),
            ],
            memory_segments=[_make_segment("SEG_CAL", 0x1000, 0x1000)],
        )
    )
    syn_inv = _issues_by_code(syn, "A2L_INVERTED_LIMITS")
    assert [i.symbol for i in syn_inv] == ["T_NUM_INV"]


def test_r_vh_022_8_duplicate_definition_per_module_and_unified_compu_tables(tmp_path: Path) -> None:
    """R-VH-022/8: duplicate definitions per module warn across RL, CM, unified COMPU_*TAB*, and MEMORY_SEGMENT."""
    a2l_text = _wrap_project(
        _module(
            "M0",
            '/begin COMPU_METHOD CM_DUP "" IDENTICAL "%d" "" /end COMPU_METHOD',
            '/begin COMPU_METHOD CM_DUP "" IDENTICAL "%d" "" /end COMPU_METHOD',
            "/begin RECORD_LAYOUT RL_DUP FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT",
            "/begin RECORD_LAYOUT RL_DUP FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT",
            # E3 F-10: unified conversion-table namespace (COMPU_TAB + COMPU_VTAB + COMPU_VTAB_RANGE)
            '/begin COMPU_TAB TAB_UNIFIED "" TAB_NOINTP 1 0 1 /end COMPU_TAB',
            '/begin COMPU_VTAB TAB_UNIFIED "" TAB_VERB 1 0 "OFF" /end COMPU_VTAB',
            '/begin COMPU_VTAB_RANGE TAB_RANGE_DUP "" 1 0 1 "A" /end COMPU_VTAB_RANGE',
            '/begin COMPU_TAB TAB_RANGE_DUP "" TAB_NOINTP 1 0 1 /end COMPU_TAB',
            # Duplicate MEMORY_SEGMENT name in same module
            '/begin MEMORY_SEGMENT SEG_DUP "" DATA FLASH INTERN 0x1000 0x100 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            '/begin MEMORY_SEGMENT SEG_DUP "" DATA FLASH INTERN 0x2000 0x100 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            # E3 F-10: MEMORY_LAYOUT blocks MUST NOT trigger A2L_DUPLICATE_DEFINITION
            "/begin MEMORY_LAYOUT PRG_CODE 0x3000 0x100 -1 -1 -1 -1 -1 /end MEMORY_LAYOUT",
            "/begin MEMORY_LAYOUT PRG_CODE 0x4000 0x100 -1 -1 -1 -1 -1 /end MEMORY_LAYOUT",
            # Duplicate names inside IF_DATA MUST NOT trigger A2L_DUPLICATE_DEFINITION
            "/begin IF_DATA XCP\n"
            '  /begin MEMORY_SEGMENT IF_SEG "" DATA FLASH INTERN 0x5000 0x10 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT\n'
            '  /begin MEMORY_SEGMENT IF_SEG "" DATA FLASH INTERN 0x6000 0x10 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT\n'
            "/end IF_DATA",
            # Unique names that also appear in M1 (cross-module reuse is valid)
            '/begin COMPU_METHOD CM_SHARED "" IDENTICAL "%d" "" /end COMPU_METHOD',
            "/begin RECORD_LAYOUT RL_SHARED FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT",
            '/begin COMPU_TAB TAB_SHARED "" TAB_NOINTP 1 0 1 /end COMPU_TAB',
            '/begin MEMORY_SEGMENT SEG_SHARED "" DATA FLASH INTERN 0x7000 0x100 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
        ),
        _module(
            "M1",
            '/begin COMPU_METHOD CM_SHARED "" IDENTICAL "%d" "" /end COMPU_METHOD',
            "/begin RECORD_LAYOUT RL_SHARED FNC_VALUES 1 UWORD COLUMN_DIR DIRECT /end RECORD_LAYOUT",
            '/begin COMPU_VTAB TAB_SHARED "" TAB_VERB 1 0 "ON" /end COMPU_VTAB',
            '/begin MEMORY_SEGMENT SEG_SHARED "" DATA FLASH INTERN 0x7000 0x100 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
        ),
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "dup_defs.a2l")
    issues = validate_a2l_structure(parsed)
    dups = _issues_by_code(issues, "A2L_DUPLICATE_DEFINITION")

    assert all(i.severity == ValidationSeverity.WARNING for i in dups)
    dup_names = {i.symbol for i in dups}
    assert dup_names == {"CM_DUP", "RL_DUP", "TAB_UNIFIED", "TAB_RANGE_DUP", "SEG_DUP"}, (
        f"unexpected duplicate definition symbols: {dup_names} ({dups})"
    )


# ===========================================================================
# R-VAL.31: Case-sensitive per-module A2L duplicate symbol detection
# ===========================================================================


def test_r_val_31_1_same_module_exact_duplicate_emits_error(tmp_path: Path) -> None:
    """R-VAL.31/1: two same-module symbols with exact same name emit one ERROR A2L_DUPLICATE_SYMBOL."""
    # Graph T-13
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_CAL "" DATA FLASH INTERN 0x1000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            '/begin MEASUREMENT RPM "" UWORD CM_ID 0 0 0 8000 ECU_ADDRESS 0x1000 /end MEASUREMENT',
            '/begin MEASUREMENT RPM "" UWORD CM_ID 0 0 0 8000 ECU_ADDRESS 0x1010 /end MEASUREMENT',
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "dup_exact.a2l")
    dups = _issues_by_code(validate_a2l_structure(parsed), "A2L_DUPLICATE_SYMBOL")
    assert len(dups) == 1
    assert dups[0].severity == ValidationSeverity.ERROR
    assert dups[0].symbol == "RPM"
    assert "RPM" in dups[0].message


def test_r_val_31_2_same_module_different_case_no_duplicate_error(tmp_path: Path) -> None:
    """R-VAL.31/2: same-module identifiers differing by case (RPM vs rpm) emit zero duplicate errors."""
    # Graph T-12 + negative control against case-folding
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_CAL "" DATA FLASH INTERN 0x1000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            '/begin MEASUREMENT RPM "" UWORD CM_ID 0 0 0 8000 ECU_ADDRESS 0x1000 /end MEASUREMENT',
            '/begin MEASUREMENT rpm "" UWORD CM_ID 0 0 0 8000 ECU_ADDRESS 0x1010 /end MEASUREMENT',
            '/begin CHARACTERISTIC Rpm "" VALUE 0x1020 RL_U16 0 CM_ID 0 8000 /end CHARACTERISTIC',
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "diff_case.a2l")
    dups = _issues_by_code(validate_a2l_structure(parsed), "A2L_DUPLICATE_SYMBOL")
    assert dups == [], f"distinct-case identifiers must not emit A2L_DUPLICATE_SYMBOL: {dups}"


def test_r_val_31_3_cross_module_same_name_no_duplicate_error(tmp_path: Path) -> None:
    """R-VAL.31/3: identical symbol names in separate MODULE blocks emit zero duplicate errors."""
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_0 "" DATA FLASH INTERN 0x1000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            '/begin MEASUREMENT RPM "" UWORD CM_ID 0 0 0 8000 ECU_ADDRESS 0x1000 /end MEASUREMENT',
        ),
        _module(
            "M1",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_1 "" DATA FLASH INTERN 0x2000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            '/begin MEASUREMENT RPM "" UWORD CM_ID 0 0 0 8000 ECU_ADDRESS 0x2000 /end MEASUREMENT',
        ),
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "cross_mod_dup.a2l")
    dups = _issues_by_code(validate_a2l_structure(parsed), "A2L_DUPLICATE_SYMBOL")
    assert dups == [], f"cross-module same names must not emit A2L_DUPLICATE_SYMBOL: {dups}"


def test_r_val_31_4_axis_pts_same_name_duplicate_emits_error(tmp_path: Path) -> None:
    """R-VAL.31/4: duplicate AXIS_PTS names (and AXIS_PTS vs CHARACTERISTIC) in same module emit ERROR."""
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_0 "" DATA FLASH INTERN 0x1000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            '/begin AXIS_PTS AX_DUP "" 0x1000 NO_INPUT_QUANTITY RL_AX 0 CM_ID 2 0 100 /end AXIS_PTS',
            '/begin AXIS_PTS AX_DUP "" 0x1010 NO_INPUT_QUANTITY RL_AX 0 CM_ID 2 0 100 /end AXIS_PTS',
            '/begin AXIS_PTS SHARED_NAME "" 0x1020 NO_INPUT_QUANTITY RL_AX 0 CM_ID 2 0 100 /end AXIS_PTS',
            '/begin CHARACTERISTIC SHARED_NAME "" VALUE 0x1030 RL_U16 0 CM_ID 0 100 /end CHARACTERISTIC',
        ),
        _module(
            "M1",
            *_STANDARD_A2L_DEFS,
            '/begin MEMORY_SEGMENT SEG_1 "" DATA FLASH INTERN 0x2000 0x1000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            '/begin AXIS_PTS AX_DUP "" 0x2000 NO_INPUT_QUANTITY RL_AX 0 CM_ID 2 0 100 /end AXIS_PTS',
        ),
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "axis_dup.a2l")
    dups = _issues_by_code(validate_a2l_structure(parsed), "A2L_DUPLICATE_SYMBOL")
    assert {i.symbol for i in dups} == {"AX_DUP", "SHARED_NAME"}
    assert len(dups) == 2
    assert all(i.severity == ValidationSeverity.ERROR for i in dups)


# ===========================================================================
# R-VAL.33: Inline & child-block GROUP / FUNCTION reference validation
# ===========================================================================


def test_r_val_33_1_inline_broken_ref_and_hostile_bracket_preserved(tmp_path: Path) -> None:
    """R-VAL.33/1: inline GROUP/FUNCTION refs emit WARNING A2L_BROKEN_REFERENCE preserving hostile brackets verbatim."""
    hostile_ref = "MAP_Model[bold]"
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEASUREMENT RPM "" UWORD CM_ID 0 0 0 8000 ECU_ADDRESS 0x1000 /end MEASUREMENT',
            "/begin GROUP GRP_INLINE \"\"\n"
            f"  REF_MEASUREMENT RPM {hostile_ref}\n"
            "/end GROUP",
            "/begin FUNCTION FN_INLINE \"\"\n"
            "  LOC_MEASUREMENT RPM MISSING_LOC\n"
            "  IN_MEASUREMENT MISSING_IN\n"
            "  OUT_MEASUREMENT MISSING_OUT\n"
            "/end FUNCTION",
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "inline_refs.a2l")
    broken = _issues_by_code(validate_a2l_structure(parsed), "A2L_BROKEN_REFERENCE")

    by_sym = {i.symbol: i for i in broken}
    assert set(by_sym) == {hostile_ref, "MISSING_LOC", "MISSING_IN", "MISSING_OUT"}
    assert all(i.severity == ValidationSeverity.WARNING for i in broken)
    assert by_sym[hostile_ref].message == f"GROUP references unknown symbol '{hostile_ref}'."
    assert by_sym["MISSING_LOC"].message == "FUNCTION references unknown symbol 'MISSING_LOC'."


def test_r_val_33_2_child_block_broken_ref_detected_including_meta(tmp_path: Path) -> None:
    """R-VAL.33/2: nested child REF/DEF/IN/OUT/LOC blocks scan both meta and body lines."""
    # Graph T-11 + negative control against inline-only scanning
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin AXIS_PTS AX_1 "" 0x1000 NO_INPUT_QUANTITY RL_AX 0 CM_ID 2 0 100 /end AXIS_PTS',
            '/begin MEASUREMENT M_OK "" UWORD CM_ID 0 0 0 100 ECU_ADDRESS 0x1010 /end MEASUREMENT',
            "/begin GROUP GRP_CHILD \"\"\n"
            "  /begin REF_CHARACTERISTIC AX_1 MISSING_META /end REF_CHARACTERISTIC\n"
            "  /begin REF_MEASUREMENT\n"
            "    M_OK\n"
            "    MISSING_BODY\n"
            "  /end REF_MEASUREMENT\n"
            "/end GROUP",
            "/begin FUNCTION FN_CHILD \"\"\n"
            "  /begin DEF_CHARACTERISTIC MISSING_DEF /end DEF_CHARACTERISTIC\n"
            "  /begin LOC_MEASUREMENT\n"
            "    M_OK MISSING_LOC_CHILD\n"
            "  /end LOC_MEASUREMENT\n"
            "/end FUNCTION",
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "child_refs.a2l")
    broken = _issues_by_code(validate_a2l_structure(parsed), "A2L_BROKEN_REFERENCE")
    assert {i.symbol for i in broken} == {
        "MISSING_META",
        "MISSING_BODY",
        "MISSING_DEF",
        "MISSING_LOC_CHILD",
    }
    assert all(i.severity == ValidationSeverity.WARNING for i in broken)

    # Also verify _collect_group_function_refs helper exists and works directly
    collect_fn = getattr(val_rules, "_collect_group_function_refs", None)
    assert callable(collect_fn), "expected _collect_group_function_refs in s19_app.validation.rules"
    direct = collect_fn(parsed["sections"], {0: {"AX_1", "M_OK"}}, {"AX_1", "M_OK"})
    assert {i.symbol for i in direct} == {
        "MISSING_META",
        "MISSING_BODY",
        "MISSING_DEF",
        "MISSING_LOC_CHILD",
    }


def test_r_val_33_3_axis_pts_blob_instance_refs_accepted_no_false_positive(tmp_path: Path) -> None:
    """R-VAL.33/3: valid AXIS_PTS, BLOB, and INSTANCE references produce zero false-positive broken refs."""
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEASUREMENT M_OK "" UWORD CM_ID 0 0 0 100 ECU_ADDRESS 0x1000 /end MEASUREMENT',
            '/begin CHARACTERISTIC C_OK "" VALUE 0x1010 RL_U16 0 CM_ID 0 100 /end CHARACTERISTIC',
            '/begin AXIS_PTS AX_OK "" 0x1020 NO_INPUT_QUANTITY RL_AX 0 CM_ID 2 0 100 /end AXIS_PTS',
            '/begin BLOB BLOB_OK "" 0x1040 8 /end BLOB',
            '/begin INSTANCE INST_OK "" TY_STRUCT 0x1050 /end INSTANCE',
            "/begin GROUP GRP_ALL \"\"\n"
            "  /begin REF_MEASUREMENT M_OK BLOB_OK INST_OK /end REF_MEASUREMENT\n"
            "  /begin REF_CHARACTERISTIC C_OK AX_OK BLOB_OK INST_OK /end REF_CHARACTERISTIC\n"
            "/end GROUP",
            "/begin FUNCTION FN_ALL \"\"\n"
            "  /begin DEF_CHARACTERISTIC C_OK AX_OK /end DEF_CHARACTERISTIC\n"
            "  /begin IN_MEASUREMENT M_OK INST_OK /end IN_MEASUREMENT\n"
            "  /begin OUT_MEASUREMENT BLOB_OK /end OUT_MEASUREMENT\n"
            "  /begin LOC_MEASUREMENT M_OK GHOST_SYM /end LOC_MEASUREMENT\n"
            "/end FUNCTION",
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "axis_blob_inst_refs.a2l")
    broken = _issues_by_code(validate_a2l_structure(parsed), "A2L_BROKEN_REFERENCE")
    assert [i.symbol for i in broken] == ["GHOST_SYM"], (
        f"only GHOST_SYM should be flagged; AXIS_PTS/BLOB/INSTANCE must resolve: {broken}"
    )


def test_r_val_33_4_case_sensitive_and_module_scoped_resolution(tmp_path: Path) -> None:
    """R-VAL.33/4: reference resolution is case-sensitive and scoped per MODULE (including BLOB/INSTANCE)."""
    # E3 F-5: BLOB and INSTANCE must also be scoped per module_index!
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEASUREMENT RPM "" UWORD CM_ID 0 0 0 8000 ECU_ADDRESS 0x1000 /end MEASUREMENT',
            '/begin BLOB BLOB_M0 "" 0x1010 4 /end BLOB',
            "/begin GROUP GRP_M0 \"\"\n"
            "  /begin REF_MEASUREMENT RPM rpm SPEED_M1 INST_M1 BLOB_M0 /end REF_MEASUREMENT\n"
            "/end GROUP",
        ),
        _module(
            "M1",
            *_STANDARD_A2L_DEFS,
            '/begin MEASUREMENT SPEED_M1 "" UWORD CM_ID 0 0 0 300 ECU_ADDRESS 0x2000 /end MEASUREMENT',
            '/begin INSTANCE INST_M1 "" TY_S 0x2010 /end INSTANCE',
            "/begin GROUP GRP_M1 \"\"\n"
            "  /begin REF_MEASUREMENT SPEED_M1 INST_M1 BLOB_M0 /end REF_MEASUREMENT\n"
            "/end GROUP",
        ),
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "mod_scoped_refs.a2l")
    broken = _issues_by_code(validate_a2l_structure(parsed), "A2L_BROKEN_REFERENCE")
    # In M0: rpm (wrong case), SPEED_M1 (M1 only), INST_M1 (M1 only) are broken.
    # In M1: BLOB_M0 (M0 only) is broken; SPEED_M1 and INST_M1 resolve!
    assert sorted(i.symbol or "" for i in broken) == ["BLOB_M0", "INST_M1", "SPEED_M1", "rpm"]


def test_r_val_33_5_no_input_quantity_and_no_compu_method_sentinels_ignored(tmp_path: Path) -> None:
    """R-VAL.33/5: NO_INPUT_QUANTITY and NO_COMPU_METHOD sentinels are ignored inline and in child blocks."""
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEASUREMENT M_OK "" UWORD CM_ID 0 0 0 100 ECU_ADDRESS 0x1000 /end MEASUREMENT',
            "/begin GROUP GRP_SENTINELS \"\"\n"
            "  REF_MEASUREMENT NO_INPUT_QUANTITY NO_COMPU_METHOD M_OK\n"
            "  /begin REF_CHARACTERISTIC NO_INPUT_QUANTITY NO_COMPU_METHOD /end REF_CHARACTERISTIC\n"
            "/end GROUP",
            "/begin FUNCTION FN_SENTINELS \"\"\n"
            "  /begin IN_MEASUREMENT NO_INPUT_QUANTITY /end IN_MEASUREMENT\n"
            "  /begin OUT_MEASUREMENT NO_COMPU_METHOD /end OUT_MEASUREMENT\n"
            "/end FUNCTION",
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "sentinels.a2l")
    broken = _issues_by_code(validate_a2l_structure(parsed), "A2L_BROKEN_REFERENCE")
    assert broken == []


def test_r_val_33_6_empty_tags_arg_unions_a2l_data_tags_no_false_positives(tmp_path: Path) -> None:
    """R-VAL.33/6: E3 F-6 passing tags=[] unions a2l_data['tags'], axis_pts, and BLOB/INSTANCE without false positives."""
    a2l_text = _wrap_project(
        _module(
            "M0",
            *_STANDARD_A2L_DEFS,
            '/begin MEASUREMENT M_KNOWN "" UWORD CM_ID 0 0 0 100 ECU_ADDRESS 0x1000 /end MEASUREMENT',
            '/begin CHARACTERISTIC C_KNOWN "" VALUE 0x1010 RL_U16 0 CM_ID 0 100 /end CHARACTERISTIC',
            '/begin AXIS_PTS AX_KNOWN "" 0x1020 NO_INPUT_QUANTITY RL_AX 0 CM_ID 2 0 100 /end AXIS_PTS',
            '/begin BLOB BLOB_KNOWN "" 0x1040 4 /end BLOB',
            "/begin GROUP GRP_EMPTY_TAGS \"\"\n"
            "  /begin REF_MEASUREMENT M_KNOWN BLOB_KNOWN /end REF_MEASUREMENT\n"
            "  /begin REF_CHARACTERISTIC C_KNOWN AX_KNOWN TRULY_MISSING /end REF_CHARACTERISTIC\n"
            "/end GROUP",
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "empty_tags_arg.a2l")
    # Simulates validation_service calling validate_a2l_structure(a2l_data, tags=[])
    broken = _issues_by_code(validate_a2l_structure(parsed, tags=[]), "A2L_BROKEN_REFERENCE")
    assert [i.symbol for i in broken] == ["TRULY_MISSING"]


# ===========================================================================
# R-VH-023: Flash-vs-RAM cross-artifact range filtering & full-span overlaps
# ===========================================================================


def test_r_vh_023_1_ram_virtual_and_zero_addr_skip_out_of_range_preserving_zero_coverage() -> None:
    """R-VH-023/1: RAM, virtual, and 0x0 tags skip OUT_OF_RANGE; 0x0 inside S19 still counts in a2l_in_s19."""
    # Graph T-18 + negative control: RAM / RAM uppercase / virtual / 0x0 outside S19 [0x8000, 0x9000)
    tags = [
        _make_tag("M_RAM_LO", 0x20000000, 4, section="MEASUREMENT", memory_region="ram"),
        _make_tag("M_RAM_UP", 0x20000010, 4, section="MEASUREMENT", memory_region="RAM"),
        _make_tag("M_VIRT", 0x8004, 4, section="MEASUREMENT", memory_region="flash", virtual=True),
        _make_tag("M_ZERO_OUT", 0x0, 4, section="MEASUREMENT", memory_region="flash"),
    ]
    report = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=tags,
        a2l_data=None,
        s19_ranges=[(0x8000, 0x9000)],
        overlapped_addresses={0x0, 0x8004},
    )
    assert _issues_by_code(report.issues, "CROSS_A2L_S19_OUT_OF_RANGE") == []
    assert _issues_by_code(report.issues, "CROSS_A2L_S19_OVERLAP_AMBIGUOUS") == []

    # E3 F-10: 0x0 tag INSIDE S19 range [(0x0, 0x100)] MUST still increment metrics.a2l_in_s19!
    boot_tag = _make_tag("BOOT_VEC", 0x0, 4, section="CHARACTERISTIC", memory_region="flash")
    boot_report = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=[boot_tag],
        a2l_data=None,
        s19_ranges=[(0x0, 0x100)],
        overlapped_addresses={0x0},
    )
    assert boot_report.coverage.a2l_total == 1
    assert boot_report.coverage.a2l_in_s19 == 1
    assert boot_report.coverage.a2l_in_s19_pct() == 100.0
    assert _issues_by_code(boot_report.issues, "CROSS_A2L_S19_OUT_OF_RANGE") == []
    assert _issues_by_code(boot_report.issues, "CROSS_A2L_S19_OVERLAP_AMBIGUOUS") == []


def test_r_vh_023_2_flash_and_unknown_out_of_range_warning_preserved() -> None:
    """R-VH-023/2: flash, unknown, omitted-region, and straddling tags emit WARNING CROSS_A2L_S19_OUT_OF_RANGE."""
    tags = [
        _make_tag("FLASH_OUT", 0x9000, 4, memory_region="flash"),
        _make_tag("UNK_OUT", 0x9100, 2, memory_region="unknown"),
        {"name": "OMITTED_REG", "address": 0x9200, "length": 2},
        _make_tag("FLASH_STRADDLE", 0x100E, 4, memory_region="flash"),
        _make_tag("FLASH_OK", 0x1000, 4, memory_region="flash"),
    ]
    report = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=tags,
        a2l_data=None,
        s19_ranges=[(0x1000, 0x1010)],
        overlapped_addresses=set(),
    )
    oor = _issues_by_code(report.issues, "CROSS_A2L_S19_OUT_OF_RANGE")
    assert {i.symbol for i in oor} == {"FLASH_OUT", "UNK_OUT", "OMITTED_REG", "FLASH_STRADDLE"}
    assert all(i.severity == ValidationSeverity.WARNING for i in oor)
    assert report.coverage.a2l_total == 5
    assert report.coverage.a2l_in_s19 == 1


def test_r_vh_023_3_full_span_mid_byte_overlap_detected_with_exact_hit_addr() -> None:
    """R-VH-023/3: _span_first_overlap and full-span check catch mid-span overlap byte with exact address."""
    span_fn = getattr(val_engine, "_span_first_overlap", None)
    assert callable(span_fn), "expected _span_first_overlap helper in s19_app.validation.engine"

    # Graph T-15 & T-16 + edge boundaries
    assert span_fn(0x1000, 8, [0x0FFF, 0x1004, 0x2000]) == 0x1004
    assert span_fn(0x1000, 4, [0x1004]) is None
    assert span_fn(0x1000, 4, [0x1000, 0x1003]) == 0x1000
    assert span_fn(0x1000, 4, [0x1003]) == 0x1003
    assert span_fn(0x1000, 4, []) is None
    assert span_fn(0x1000, 0, [0x1000]) == 0x1000
    assert span_fn(0x1000, 0, [0x1001]) is None

    # Graph T-19 + E3 F-10 (accepts list as well as set!)
    tag_asam = _make_tag("CAL_4B", 0x1000, 2, asam_length=4, memory_region="flash")
    tag_len = {"name": "CAL_LEN4", "address": 0x1010, "length": 4, "memory_region": "flash"}

    for overlaps in ({0x1002, 0x1013}, [0x1013, 0x1002]):
        report = validate_artifact_consistency(
            mac_records=[],
            a2l_tags=[tag_asam, tag_len],
            a2l_data=None,
            s19_ranges=[(0x1000, 0x1020)],
            overlapped_addresses=overlaps,  # type: ignore[arg-type]
        )
        ov = _issues_by_code(report.issues, "CROSS_A2L_S19_OVERLAP_AMBIGUOUS")
        assert len(ov) == 2, f"expected mid-span overlap issues for both tags, got {ov}"
        by_sym = {i.symbol: i for i in ov}
        assert by_sym["CAL_4B"].address == 0x1002
        assert by_sym["CAL_4B"].severity == ValidationSeverity.WARNING
        assert by_sym["CAL_4B"].message == (
            "A2L symbol 'CAL_4B' points to overlapped S19 address 0x00001002."
        )
        assert by_sym["CAL_LEN4"].address == 0x1013
        assert by_sym["CAL_LEN4"].message == (
            "A2L symbol 'CAL_LEN4' points to overlapped S19 address 0x00001013."
        )


def test_r_vh_023_4_calibration_offset_effective_address_checked() -> None:
    """R-VH-023/4: calibration-offset effective_address governs both S19 range and full-span overlap checks."""
    shifted = _make_tag(
        "CAL_SHIFTED",
        address=0x1000,
        length=4,
        asam_length=4,
        effective_address=0x2000,
        memory_region="flash",
    )

    # S19 covers effective [0x2000, 0x2010), NOT raw 0x1000; overlap at raw 0x1001 ignored, effective 0x2003 caught
    rep_in = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=[shifted],
        a2l_data=None,
        s19_ranges=[(0x2000, 0x2010)],
        overlapped_addresses={0x1001, 0x2003},
    )
    assert rep_in.coverage.a2l_in_s19 == 1
    assert _issues_by_code(rep_in.issues, "CROSS_A2L_S19_OUT_OF_RANGE") == []
    ov = _issues_by_code(rep_in.issues, "CROSS_A2L_S19_OVERLAP_AMBIGUOUS")
    assert len(ov) == 1
    assert ov[0].address == 0x2003
    assert ov[0].message == "A2L symbol 'CAL_SHIFTED' points to overlapped S19 address 0x00002003."

    # S19 covers ONLY raw [0x1000, 0x1010) -> shifted effective [0x2000, 0x2004) is OUT_OF_RANGE, overlap at 0x1002 ignored
    rep_out = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=[shifted],
        a2l_data=None,
        s19_ranges=[(0x1000, 0x1010)],
        overlapped_addresses={0x1002},
    )
    assert rep_out.coverage.a2l_in_s19 == 0
    assert len(_issues_by_code(rep_out.issues, "CROSS_A2L_S19_OUT_OF_RANGE")) == 1
    assert _issues_by_code(rep_out.issues, "CROSS_A2L_S19_OVERLAP_AMBIGUOUS") == []


def test_r_vh_023_5_identical_overlaps_do_not_trigger_conflict_overlap_issue() -> None:
    """R-VH-023/5: identical_overlapped_addresses alone emits zero CROSS_A2L_S19_OVERLAP_AMBIGUOUS."""
    tag = _make_tag("CAL_IDENT", 0x1000, 4, asam_length=4, memory_region="flash")

    # Identical overlaps only -> zero conflict overlap issues
    rep_ident = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=[tag],
        a2l_data=None,
        s19_ranges=[(0x1000, 0x1010)],
        overlapped_addresses=set(),
        identical_overlapped_addresses={0x1000, 0x1001, 0x1002},
    )
    assert _issues_by_code(rep_ident.issues, "CROSS_A2L_S19_OVERLAP_AMBIGUOUS") == []

    # Both identical and conflict overlaps -> reports ONLY the conflict byte 0x1003
    rep_both = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=[tag],
        a2l_data=None,
        s19_ranges=[(0x1000, 0x1010)],
        overlapped_addresses={0x1003},
        identical_overlapped_addresses={0x1000, 0x1001},
    )
    ov = _issues_by_code(rep_both.issues, "CROSS_A2L_S19_OVERLAP_AMBIGUOUS")
    assert len(ov) == 1
    assert ov[0].address == 0x1003


def test_r_vh_023_6_empty_coverage_metrics_determinism_and_sort_slice_preserved(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-023/6: empty metrics contract, exact CoverageMetrics fields, determinism, and SORT_SLICE respected."""
    empty = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=[],
        a2l_data=None,
        s19_ranges=[],
        overlapped_addresses=set(),
        identical_overlapped_addresses=set(),
        firmware_findings=[],
    )
    expected_fields = {
        "mac_total",
        "mac_in_s19",
        "a2l_total",
        "a2l_in_s19",
        "a2l_mac_intersection",
        "a2l_mac_address_matches",
    }
    declared = {f.name for f in dataclasses.fields(CoverageMetrics)}
    assert declared == expected_fields
    assert set(getattr(empty.coverage, "__slots__", declared)) == expected_fields
    for f_name in expected_fields:
        assert getattr(empty.coverage, f_name) == 0
    assert empty.issues == []

    # SORT_SLICE law: passing > SORT_SLICE overlap addresses must NEVER call bare sorted() over > SORT_SLICE items
    big_overlaps = {0x10000 + i for i in range(val_engine.SORT_SLICE + 250)}
    tags = [_make_tag("CAL_SLICE", 0x10004, 4, asam_length=4, memory_region="flash")]
    recorded_lengths: list[int] = []
    real_sorted = builtins.sorted

    def _spy_sorted(iterable: Any, *args: Any, **kwargs: Any) -> list[Any]:
        items = list(iterable)
        recorded_lengths.append(len(items))
        return real_sorted(items, *args, **kwargs)

    monkeypatch.setattr(val_engine, "sorted", _spy_sorted, raising=False)
    rep1 = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=tags,
        a2l_data=None,
        s19_ranges=[(0x10000, 0x20000)],
        overlapped_addresses=big_overlaps,
    )
    rep2 = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=tags,
        a2l_data=None,
        s19_ranges=[(0x10000, 0x20000)],
        overlapped_addresses=list(reversed(list(big_overlaps))),  # type: ignore[arg-type]
    )
    assert recorded_lengths, "expected sliced sorting spy to observe sorted() calls"
    assert max(recorded_lengths) <= val_engine.SORT_SLICE, (
        f"sorted() called with {max(recorded_lengths)} items > SORT_SLICE ({val_engine.SORT_SLICE})"
    )
    assert rep1.issues == rep2.issues
    assert rep1.coverage == rep2.coverage
    ov = _issues_by_code(rep1.issues, "CROSS_A2L_S19_OVERLAP_AMBIGUOUS")
    assert len(ov) == 1
    assert ov[0].address == 0x10004


# ===========================================================================
# R-VH-024: S19 & Intel HEX finding forwarding + TUI Issues pipeline
# ===========================================================================


def test_r_vh_024_1_firmware_findings_to_issues_maps_tiers_sanitizes_and_caps(tmp_path: Path) -> None:
    """R-VH-024/1: firmware_findings_to_issues maps real S19/HEX lowercase tiers, validates fields, and caps per tier."""
    conv = getattr(val_engine, "firmware_findings_to_issues", None)
    assert callable(conv), "expected firmware_findings_to_issues in s19_app.validation.engine"

    # Real S19File.get_validation_findings() -> lowercase "error", "warning", "info" (E3 F-2)
    s19_path = tmp_path / "tiers.s19"
    s19_lines = [
        _make_srec("S1", 0x1000, [0xAA], corrupt_checksum=True),  # error: S19_CHECKSUM
        _make_srec("S1", 0x1020, [0x11, 0x22]),
        _make_srec("S1", 0x1020, [0x11, 0x22]),  # warning: S19_OVERLAP_IDENTICAL
        _make_srec("S1", 0x1010, [0x33]),  # info: S19_NON_MONOTONIC
        _make_srec("S9", 0x0000),
    ]
    s19_path.write_text("\n".join(s19_lines) + "\n", encoding="ascii")
    s19_findings = S19File(str(s19_path)).get_validation_findings()
    s19_issues = conv(s19_findings, artifact="s19")
    s19_by_code = {i.code: i for i in s19_issues}
    assert s19_by_code["S19_CHECKSUM"].severity == ValidationSeverity.ERROR
    assert s19_by_code["S19_CHECKSUM"].line_number == 1
    ident_issues = [i for i in s19_issues if i.code == "S19_OVERLAP_IDENTICAL"]
    assert len(ident_issues) == 2
    assert all(i.severity == ValidationSeverity.WARNING for i in ident_issues)
    assert {i.address for i in ident_issues} == {0x1020, 0x1021}
    assert s19_by_code["S19_NON_MONOTONIC"].severity == ValidationSeverity.INFO
    assert all(i.artifact == "s19" for i in s19_issues)

    # Real IntelHexFile.get_validation_findings() -> lowercase "error", "warning", "info"
    hex_path = tmp_path / "tiers.hex"
    hex_lines = [
        _make_ihex(0x00, 0x1000, [0xAA], corrupt_checksum=True),  # error: HEX_CHECKSUM
        _make_ihex(0x00, 0x1020, [0x55]),
        _make_ihex(0x00, 0x1020, [0x55]),  # warning: HEX_OVERLAP_IDENTICAL
        _make_ihex(0x00, 0x1010, [0x77]),  # info: HEX_NON_MONOTONIC
        _make_ihex(0x01, 0x0000),
    ]
    hex_path.write_text("\n".join(hex_lines) + "\n", encoding="ascii")
    hex_findings = IntelHexFile(str(hex_path)).get_validation_findings()
    hex_issues = conv(hex_findings, artifact="hex")
    hex_by_code = {i.code: i for i in hex_issues}
    assert hex_by_code["HEX_CHECKSUM"].severity == ValidationSeverity.ERROR
    assert hex_by_code["HEX_OVERLAP_IDENTICAL"].severity == ValidationSeverity.WARNING
    assert hex_by_code["HEX_NON_MONOTONIC"].severity == ValidationSeverity.INFO
    assert all(i.artifact == "hex" for i in hex_issues)

    # Graph T-17 + E3 F-2: mixed-case/unrecognized severity, bool rejection, details stringification, scrubbing
    syn_findings = [
        {
            "severity": "  Error ",
            "code": "FW_E1",
            "line_number": 7,
            "address": 0x1000,
            "message": "\x1b]0;evil\x07\u202eBad CRC",
            "details": {"count": 2, "tag": "X"},
        },
        {
            "severity": "custom_unknown",
            "code": "FW_W_DEF",
            "line_number": True,  # bool must become None
            "address": False,  # bool must become None
            "message": "Defaults to warning",
            "details": {"k": 99},
        },
        {
            "severity": "INFO",
            "code": "FW_I1",
            "line_number": 12,
            "address": 0x2000,
            "message": "Non monotonic",
            "details": {},
        },
    ]
    syn_issues = conv(syn_findings, artifact="hex")
    assert len(syn_issues) == 3
    assert syn_issues[0].severity == ValidationSeverity.ERROR
    assert syn_issues[0].message == "Bad CRC"
    assert syn_issues[0].line_number == 7
    assert syn_issues[0].address == 0x1000
    assert syn_issues[0].details == {"count": "2", "tag": "X"}
    assert syn_issues[1].severity == ValidationSeverity.WARNING
    assert syn_issues[1].line_number is None
    assert syn_issues[1].address is None
    assert syn_issues[1].details == {"k": "99"}
    assert syn_issues[2].severity == ValidationSeverity.INFO

    # Independent per-tier cap: 8 errors + 8 warnings + 8 infos with cap_per_severity=3 -> 3/3/3 = 9
    many = [
        {"severity": sev, "code": f"C_{sev}_{idx}", "line_number": idx + 1, "address": idx, "message": f"m{idx}"}
        for sev in ("error", "warning", "info")
        for idx in range(8)
    ]
    capped = conv(many, artifact="s19", cap_per_severity=3)
    assert len(capped) == 9
    assert sum(1 for i in capped if i.severity == ValidationSeverity.ERROR) == 3
    assert sum(1 for i in capped if i.severity == ValidationSeverity.WARNING) == 3
    assert sum(1 for i in capped if i.severity == ValidationSeverity.INFO) == 3


def test_r_vh_024_2_validate_artifact_consistency_forwards_firmware_findings(tmp_path: Path) -> None:
    """R-VH-024/2: validate_artifact_consistency prepends converted firmware_findings with firmware_artifact."""
    hex_path = tmp_path / "fwd.hex"
    hex_path.write_text(
        "\n".join(
            [
                _make_ihex(0x00, 0x1000, [0xAA], corrupt_checksum=True),
                _make_ihex(0x00, 0x1020, [0x11, 0x22]),
                _make_ihex(0x00, 0x1010, [0x33]),
                _make_ihex(0x01, 0x0000),
            ]
        )
        + "\n",
        encoding="ascii",
    )
    hf = IntelHexFile(str(hex_path))
    findings = hf.get_validation_findings()
    assert findings, "precondition: real IntelHexFile must emit findings"

    tag_out = _make_tag("CAL_OUT", 0x9000, 2, memory_region="flash")
    report = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=[tag_out],
        a2l_data=None,
        s19_ranges=hf.get_ranges(),
        overlapped_addresses=set(hf.get_conflict_overlap_addresses()),
        firmware_findings=findings,
        firmware_artifact="hex",
    )
    codes = [i.code for i in report.issues]
    assert "HEX_CHECKSUM" in codes
    assert "HEX_NON_MONOTONIC" in codes
    assert "CROSS_A2L_S19_OUT_OF_RANGE" in codes
    # Firmware findings are prepended ahead of cross-artifact issues
    assert codes.index("HEX_CHECKSUM") < codes.index("CROSS_A2L_S19_OUT_OF_RANGE")
    crc_issue = next(i for i in report.issues if i.code == "HEX_CHECKSUM")
    assert crc_issue.artifact == "hex"
    assert crc_issue.severity == ValidationSeverity.ERROR
    assert crc_issue.line_number == 1


def test_r_vh_024_3_mac_view_s19_forwards_findings_normalizes_hlr154_and_suppresses_trailing_dup(
    tmp_path: Path,
) -> None:
    """R-VH-024/3: mac_view S19 forwards all tiers, normalizes HLR-154 codes without duplicates, and handles trailing data."""
    app = S19TuiApp(base_dir=tmp_path)

    # Case A: checksum ERROR + conflict overlap ERROR (0x1000) + identical overlap WARNING (0x1010)
    #         + non-monotonic INFO (0x1018 after 0x1020) + missing terminator (S19-NO-TERMINATOR)
    s19_a = tmp_path / "case_a.s19"
    s19_a.write_text(
        "\n".join(
            [
                _make_srec("S1", 0x1030, [0xFF], corrupt_checksum=True),  # line 1: S19_CHECKSUM
                _make_srec("S1", 0x1000, [0xAA, 0x01]),  # line 2
                _make_srec("S1", 0x1000, [0xBB, 0x01]),  # line 3: conflict at 0x1000, identical at 0x1001
                _make_srec("S1", 0x1010, [0x55]),  # line 4
                _make_srec("S1", 0x1010, [0x55]),  # line 5: identical-only at 0x1010
                _make_srec("S1", 0x1020, [0x11]),  # line 6
                _make_srec("S1", 0x1018, [0x22]),  # line 7: S19_NON_MONOTONIC
                # Missing S9 -> S19_NO_TERMINATOR normalized to S19-NO-TERMINATOR
            ]
        )
        + "\n",
        encoding="ascii",
    )
    a2l_data = _make_a2l_data(
        [
            _make_tag("TAG_CONFLICT", 0x1000, 1, memory_region="flash"),
            _make_tag("TAG_IDENT", 0x1010, 1, memory_region="flash"),
        ],
        memory_segments=[_make_segment("SEG_CAL", 0x1000, 0x1000)],
    )
    loaded_a = _loaded_from_s19(s19_a, a2l_data=a2l_data)
    payload_a = app._compute_mac_view_payload(loaded_a, a2l_data)
    issues_a = payload_a["issues"]
    assert payload_a["report"] is not None
    assert payload_a["report"].issues == issues_a

    codes_a = [i.code for i in issues_a]
    assert "S19_CHECKSUM" in codes_a
    assert "S19_OVERLAP_CONFLICT" in codes_a
    assert "S19_OVERLAP_IDENTICAL" in codes_a
    assert "S19_NON_MONOTONIC" in codes_a
    # E3 F-1: HLR-154 normalized S19-NO-TERMINATOR once, zero raw S19_NO_TERMINATOR
    assert codes_a.count("S19-NO-TERMINATOR") == 1
    assert "S19_NO_TERMINATOR" not in codes_a
    # Only conflict address 0x1000 triggers CROSS_A2L_S19_OVERLAP_AMBIGUOUS, NOT identical 0x1010!
    cross_ov = _issues_by_code(issues_a, "CROSS_A2L_S19_OVERLAP_AMBIGUOUS")
    assert [(i.symbol, i.address) for i in cross_ov] == [("TAG_CONFLICT", 0x1000)]

    # Case B: S5 count mismatch normalized to S19-COUNT-MISMATCH once
    s19_b = tmp_path / "case_b.s19"
    s19_b.write_text(
        "\n".join(
            [
                _make_srec("S1", 0x1000, [0x11, 0x22]),
                _make_srec("S5", 5),  # mismatches 1 data record
                _make_srec("S9", 0x0000),
            ]
        )
        + "\n",
        encoding="ascii",
    )
    payload_b = app._compute_mac_view_payload(_loaded_from_s19(s19_b), None)
    codes_b = [i.code for i in payload_b["issues"]]
    assert codes_b.count("S19-COUNT-MISMATCH") == 1
    assert "S19_COUNT_MISMATCH" not in codes_b

    # Case C: E3 F-1 trailing non-S-record padding -> WARNING S19_TRAILING_DATA, NOT escalated to ERROR S19-AFTER-TERMINATOR!
    s19_c = tmp_path / "case_c.s19"
    s19_c.write_text(
        "\n".join(
            [
                _make_srec("S1", 0x1000, [0x11, 0x22]),
                _make_srec("S9", 0x0000),
                "TRAILING_PADDING_NOTE",
            ]
        )
        + "\n",
        encoding="ascii",
    )
    payload_c = app._compute_mac_view_payload(_loaded_from_s19(s19_c), None)
    trailing_c = _issues_by_code(payload_c["issues"], "S19_TRAILING_DATA")
    assert len(trailing_c) == 1
    assert trailing_c[0].severity == ValidationSeverity.WARNING
    assert _issues_by_code(payload_c["issues"], "S19-AFTER-TERMINATOR") == []

    # Case D: trailing S-record -> S19_TRAILING_RECORDS without duplicate S19-AFTER-TERMINATOR
    s19_d = tmp_path / "case_d.s19"
    s19_d.write_text(
        "\n".join(
            [
                _make_srec("S1", 0x1000, [0x11, 0x22]),
                _make_srec("S9", 0x0000),
                _make_srec("S1", 0x1010, [0x33]),
            ]
        )
        + "\n",
        encoding="ascii",
    )
    payload_d = app._compute_mac_view_payload(_loaded_from_s19(s19_d), None)
    assert len(_issues_by_code(payload_d["issues"], "S19_TRAILING_RECORDS")) == 1
    assert _issues_by_code(payload_d["issues"], "S19-AFTER-TERMINATOR") == []


def test_r_vh_024_4_mac_view_hex_wires_conflict_overlaps_and_findings_via_deps(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-024/4: mac_view Intel HEX loads via deps.IntelHexFile, wires conflict overlaps, and normalizes HEX-NO-EOF."""
    # Graph T-20 + E3 F-1 + E3 F-11 (deps.IntelHexFile seam spy)
    app = S19TuiApp(base_dir=tmp_path)
    hex_path = tmp_path / "primary.hex"
    hex_path.write_text(
        "\n".join(
            [
                _make_ihex(0x00, 0x1030, [0xAA], corrupt_checksum=True),  # line 1: HEX_CHECKSUM
                _make_ihex(0x00, 0x1000, [0x01, 0x02, 0xAA, 0x04]),  # line 2
                _make_ihex(0x00, 0x1002, [0xBB]),  # line 3: conflict at mid-span 0x1002
                _make_ihex(0x00, 0x1020, [0x10]),  # line 4
                _make_ihex(0x00, 0x1010, [0x20]),  # line 5: HEX_NON_MONOTONIC
                # Missing EOF -> HEX_NO_EOF normalized to HEX-NO-EOF
            ]
        )
        + "\n",
        encoding="ascii",
    )
    a2l_data = _make_a2l_data(
        [_make_tag("CAL_4B", 0x1000, 4, asam_length=4, memory_region="flash")],
        memory_segments=[_make_segment("SEG_CAL", 0x1000, 0x1000)],
    )
    loaded = _loaded_from_hex(hex_path, a2l_data=a2l_data)

    deps_calls: list[str] = []
    real_hex_cls = app_deps.IntelHexFile

    def _spy_hex(path_str: str, *args: Any, **kwargs: Any) -> IntelHexFile:
        deps_calls.append(path_str)
        return real_hex_cls(path_str, *args, **kwargs)

    monkeypatch.setattr(app_deps, "IntelHexFile", _spy_hex)
    payload = app._compute_mac_view_payload(loaded, a2l_data)
    issues = payload["issues"]

    assert len(deps_calls) == 1 and Path(deps_calls[0]) == hex_path, (
        "mac_view must instantiate IntelHexFile strictly via deps.IntelHexFile"
    )
    assert payload["report"] is not None
    assert payload["report"].issues == issues

    codes = [i.code for i in issues]
    assert "HEX_CHECKSUM" in codes
    assert "HEX_OVERLAP_CONFLICT" in codes
    assert "HEX_NON_MONOTONIC" in codes
    assert codes.count("HEX-NO-EOF") == 1
    assert "HEX_NO_EOF" not in codes

    crc_issue = next(i for i in issues if i.code == "HEX_CHECKSUM")
    assert crc_issue.severity == ValidationSeverity.ERROR
    assert crc_issue.artifact == "hex"
    assert crc_issue.line_number == 1

    ov_conflict = next(i for i in issues if i.code == "HEX_OVERLAP_CONFLICT")
    assert ov_conflict.severity == ValidationSeverity.ERROR
    assert ov_conflict.address == 0x1002

    cross_ov = _issues_by_code(issues, "CROSS_A2L_S19_OVERLAP_AMBIGUOUS")
    assert len(cross_ov) == 1
    assert cross_ov[0].symbol == "CAL_4B"
    assert cross_ov[0].address == 0x1002

    # Trailing padding after EOF -> WARNING HEX_TRAILING_DATA, zero duplicate HEX-AFTER-EOF ERROR
    hex_trail = tmp_path / "trailing.hex"
    hex_trail.write_text(
        "\n".join(
            [
                _make_ihex(0x00, 0x1000, [0x11, 0x22]),
                _make_ihex(0x01, 0x0000),
                "TRAILING_COMMENT",
            ]
        )
        + "\n",
        encoding="ascii",
    )
    loaded_trail = _loaded_from_hex(hex_trail)
    payload_trail = app._compute_mac_view_payload(loaded_trail, None)
    trail_issues = _issues_by_code(payload_trail["issues"], "HEX_TRAILING_DATA")
    assert len(trail_issues) == 1
    assert trail_issues[0].severity == ValidationSeverity.WARNING
    assert _issues_by_code(payload_trail["issues"], "HEX-AFTER-EOF") == []


def test_r_vh_024_5_identical_only_hex_overlap_not_passed_as_conflict_overlap(tmp_path: Path) -> None:
    """R-VH-024/5: identical-only HEX byte rewrite emits HEX_OVERLAP_IDENTICAL WARNING and zero cross overlap."""
    app = S19TuiApp(base_dir=tmp_path)
    hex_path = tmp_path / "ident_only.hex"
    hex_path.write_text(
        "\n".join(
            [
                _make_ihex(0x00, 0x1000, [0x42, 0x43]),
                _make_ihex(0x00, 0x1000, [0x42]),  # identical overwrite at 0x1000 only
                _make_ihex(0x01, 0x0000),
            ]
        )
        + "\n",
        encoding="ascii",
    )
    a2l_data = _make_a2l_data(
        [_make_tag("CAL_IDENT_HEX", 0x1000, 2, asam_length=2, memory_region="flash")],
        memory_segments=[_make_segment("SEG_CAL", 0x1000, 0x1000)],
    )
    loaded = _loaded_from_hex(hex_path, a2l_data=a2l_data)
    payload = app._compute_mac_view_payload(loaded, a2l_data)
    issues = payload["issues"]

    ident = _issues_by_code(issues, "HEX_OVERLAP_IDENTICAL")
    assert len(ident) == 1
    assert ident[0].severity == ValidationSeverity.WARNING
    assert ident[0].address == 0x1000
    assert _issues_by_code(issues, "HEX_OVERLAP_CONFLICT") == []
    assert _issues_by_code(issues, "CROSS_A2L_S19_OVERLAP_AMBIGUOUS") == []


def test_r_vh_024_6_loader_exception_preserves_integrity_notice_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-VH-024/6: loader exception on S19 or Intel HEX catches cleanly and preserves _INTEGRITY_NOTICE_CODES fallback."""
    app = S19TuiApp(base_dir=tmp_path)

    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise OSError("simulated unreadable image")

    # 1) S19 loader raises -> S19-NO-TERMINATOR retained from loaded.errors
    monkeypatch.setattr(mac_view_mod, "S19File", _boom)
    s19_loaded = LoadedFile(
        path=tmp_path / "broken.s19",
        file_type="s19",
        mem_map={0x1000: 0xAA},
        row_bases=[0x1000],
        ranges=[(0x1000, 0x1001)],
        range_validity=[True],
        errors=[{"error": "S19-NO-TERMINATOR: missing S7/S8/S9", "line_number": 4}],
        a2l_path=None,
        a2l_data=None,
        mac_records=[],
    )
    s19_payload = app._compute_mac_view_payload(s19_loaded, None)
    assert s19_payload["report"] is not None
    assert s19_payload["report"].issues == s19_payload["issues"]
    s19_notices = _issues_by_code(s19_payload["issues"], "S19-NO-TERMINATOR")
    assert len(s19_notices) == 1
    assert s19_notices[0].severity == ValidationSeverity.ERROR
    assert s19_notices[0].artifact == "s19"
    assert s19_notices[0].line_number == 4

    # 2) HEX loader (deps.IntelHexFile) raises -> HEX-NO-EOF retained from loaded.errors
    monkeypatch.setattr(app_deps, "IntelHexFile", _boom)
    hex_loaded = LoadedFile(
        path=tmp_path / "broken.hex",
        file_type="hex",
        mem_map={0x1000: 0xBB},
        row_bases=[0x1000],
        ranges=[(0x1000, 0x1001)],
        range_validity=[True],
        errors=[{"error": "HEX-NO-EOF: missing EOF record", "line_number": 3}],
        a2l_path=None,
        a2l_data=None,
        mac_records=[],
    )
    hex_payload = app._compute_mac_view_payload(hex_loaded, None)
    assert hex_payload["report"] is not None
    assert hex_payload["report"].issues == hex_payload["issues"]
    hex_notices = _issues_by_code(hex_payload["issues"], "HEX-NO-EOF")
    assert len(hex_notices) == 1
    assert hex_notices[0].severity == ValidationSeverity.ERROR
    assert hex_notices[0].artifact == "hex"
    assert hex_notices[0].line_number == 3


# ===========================================================================
# E5 Regression Tests (F-12 .. F-19)
# ===========================================================================


def test_r_vh_021_11_mixed_invalid_raw_or_effective_address_exempt_from_overlaps_and_segments() -> None:
    """R-VH-021/11 (F-12): symbols with one invalid address field (raw or effective) never leak into overlap or segment checks."""
    seg = _make_segment("SEG_CAL", 0x1000, 0x1000)
    sym_bad_eff = {
        "name": "BAD_EFF",
        "section": "CHARACTERISTIC",
        "address": 0x1000,
        "effective_address": "corrupt",
        "length": 4,
        "module_index": 0,
    }
    sym_bad_raw = {
        "name": "BAD_RAW",
        "section": "CHARACTERISTIC",
        "address": -4,
        "effective_address": 0x1000,
        "length": 4,
        "module_index": 0,
    }
    sym_good = _make_tag("GOOD_CAL", 0x1002, 4, section="CHARACTERISTIC")

    for bad_sym in (sym_bad_eff, sym_bad_raw):
        issues = validate_a2l_structure(
            _make_a2l_data([bad_sym, sym_good], memory_segments=[seg])
        )
        invalid = _issues_by_code(issues, "A2L_INVALID_ADDRESS")
        assert len(invalid) == 1
        assert invalid[0].symbol == bad_sym["name"]
        assert _overlap_issues(issues) == [], (
            f"invalid-address symbol {bad_sym['name']} leaked into overlap check: {issues}"
        )
        assert _issues_by_code(issues, "A2L_UNMAPPED_ADDR") == []
        assert _issues_by_code(issues, "A2L_SEGMENT_OVERFLOW") == []


def test_r_vh_021_12_backfill_does_not_leak_across_duplicate_same_module_symbols(
    tmp_path: Path,
) -> None:
    """R-VH-021/12 (F-13): backfill from a first duplicate block never leaks READ_WRITE or SYMBOL_LINK onto a second block."""
    a2l_text = _wrap_project(
        _module(
            "M0",
            '/begin MEMORY_SEGMENT SEG_RAM "" VARIABLES RAM INTERN 0x1000 0x2000 -1 -1 -1 -1 -1 /end MEMORY_SEGMENT',
            "/begin MEASUREMENT M1\n"
            '  "" UWORD NO_COMPU_METHOD 0 0 0 65535\n'
            "  ECU_ADDRESS 0x1000\n"
            "  READ_WRITE\n"
            "/end MEASUREMENT",
            "/begin MEASUREMENT M1\n"
            '  "" ULONG NO_COMPU_METHOD 0 0 0 4294967295\n'
            "  ECU_ADDRESS 0x2000\n"
            "/end MEASUREMENT",
            "/begin MEASUREMENT M2\n"
            '  "" ULONG NO_COMPU_METHOD 0 0 0 4294967295\n'
            "  ECU_ADDRESS 0x2001\n"
            "/end MEASUREMENT",
        )
    )
    parsed = _parse_a2l_text(tmp_path, a2l_text, "dup_backfill.a2l")
    issues = validate_a2l_structure(parsed)
    ov = _overlap_issues(issues)
    assert len(ov) == 1, f"expected single partial read-only overlap on M1@0x2000 vs M2@0x2001, got {ov}"
    assert ov[0].code == "A2L_OVERLAP_PARTIAL_MEAS", (
        f"READ_WRITE leaked from line-1 M1 onto read-only line-2 M1: {ov[0]}"
    )
    assert ov[0].severity == ValidationSeverity.WARNING


def test_r_vh_023_7_negative_and_overflow_addresses_guarded_in_cross_validation() -> None:
    """R-VH-023/7 (F-14): negative or >= 2**64 addresses and overlaps never emit malformed hex or spurious cross issues."""
    t_neg_eff = {
        "name": "NEG_EFF",
        "address": 0x1000,
        "effective_address": -4,
        "length": 8,
        "asam_length": 8,
        "memory_region": "flash",
    }
    t_ovf_eff = {
        "name": "OVF_EFF",
        "address": 0x1000,
        "effective_address": 1 << 64,
        "length": 4,
        "asam_length": 4,
        "memory_region": "flash",
    }
    t_neg_raw = {
        "name": "NEG_RAW",
        "address": -8,
        "length": 4,
        "asam_length": 4,
        "memory_region": "flash",
    }
    t_good = {
        "name": "GOOD_TAG",
        "address": 0x1000,
        "effective_address": 0x1000,
        "length": 4,
        "asam_length": 4,
        "memory_region": "flash",
    }
    report = validate_artifact_consistency(
        [],
        [t_neg_eff, t_ovf_eff, t_neg_raw, t_good],
        None,
        [(0x1000, 0x2000)],
        overlapped_addresses={0x0, -2, 1 << 64},
    )
    s19_cross_issues = [
        i
        for i in report.issues
        if i.code in {"CROSS_A2L_S19_OUT_OF_RANGE", "CROSS_A2L_S19_OVERLAP_AMBIGUOUS"}
    ]
    assert s19_cross_issues == [], (
        f"unexpected S19 cross issues for invalid/negative/overflow addresses: {s19_cross_issues}"
    )
    assert all("0x-" not in i.message for i in report.issues)
    assert report.coverage.a2l_in_s19 == 1


def test_r_vh_022_9_64bit_top_boundary_segment_overflow_not_masked() -> None:
    """R-VH-022/9 (F-15): a symbol straddling 2**64 at the top of a 64-bit segment emits ERROR A2L_SEGMENT_OVERFLOW."""
    seg64 = _make_segment("TOP64", (1 << 64) - 0x1000, 0x1000)
    sym64 = _make_tag("OVERFLOW64", (1 << 64) - 2, 8, section="CHARACTERISTIC")
    issues = validate_a2l_structure(_make_a2l_data([sym64], memory_segments=[seg64]))
    ovf = _issues_by_code(issues, "A2L_SEGMENT_OVERFLOW")
    assert len(ovf) == 1, f"expected 64-bit A2L_SEGMENT_OVERFLOW, got {issues}"
    assert ovf[0].severity == ValidationSeverity.ERROR
    assert ovf[0].symbol == "OVERFLOW64"


def test_r_val_31_5_unhashable_axis_pts_address_emits_invalid_address_not_typeerror() -> None:
    """R-VAL.31/5 (F-16): unhashable address/start_line on AXIS_PTS emits ERROR A2L_INVALID_ADDRESS without TypeError."""
    a2l_data = {
        "errors": [],
        "sections": [],
        "tags": [
            {"name": "AX_BAD", "section": "AXIS_PTS", "address": [1, 2], "start_line": {"k": 1}},
        ],
        "axis_pts": [],
    }
    issues = validate_a2l_structure(a2l_data)
    invalid = _issues_by_code(issues, "A2L_INVALID_ADDRESS")
    assert len(invalid) == 1
    assert invalid[0].severity == ValidationSeverity.ERROR
    assert invalid[0].symbol == "AX_BAD"


def test_r_vh_022_10_duplicate_memory_segment_in_memory_segments_with_sections_detected() -> None:
    """R-VH-022/10 (F-17): duplicate MEMORY_SEGMENT entries in memory_segments are detected even when sections is non-empty."""
    a2l_data = {
        "errors": [],
        "sections": [{"name": "MODULE", "meta": "M0", "start_line": 1, "lines": [], "children": []}],
        "tags": [],
        "memory_segments": [
            {
                "block_name": "DUP_SEG",
                "base": 0x1000,
                "size": 0x100,
                "offset": -1,
                "module_index": 0,
                "source_section": "MEMORY_SEGMENT",
                "start_line": 2,
            },
            {
                "block_name": "DUP_SEG",
                "base": 0x2000,
                "size": 0x100,
                "offset": -1,
                "module_index": 0,
                "source_section": "MEMORY_SEGMENT",
                "start_line": 3,
            },
        ],
    }
    issues = validate_a2l_structure(a2l_data)
    dups = _issues_by_code(issues, "A2L_DUPLICATE_DEFINITION")
    assert len(dups) == 1
    assert dups[0].severity == ValidationSeverity.WARNING
    assert dups[0].symbol == "DUP_SEG"


def test_r_val_33_7_unlexed_comments_in_group_refs_and_multiline_section_header_stripped() -> None:
    """R-VAL.33/7 (F-18): unlexed comments in synthetic GROUP refs and multi-line section headers are stripped cleanly."""
    a2l_data = {
        "errors": [],
        "sections": [
            {
                "name": "MODULE",
                "meta": "M0",
                "start_line": 1,
                "lines": [],
                "children": [
                    {
                        "name": "RECORD_LAYOUT",
                        "meta": "",
                        "start_line": 2,
                        "lines": ["/* multi-line", "   header comment */", "RL_DUP"],
                        "children": [],
                    },
                    {
                        "name": "RECORD_LAYOUT",
                        "meta": "RL_DUP",
                        "start_line": 6,
                        "lines": [],
                        "children": [],
                    },
                    {
                        "name": "GROUP",
                        "meta": "G0",
                        "start_line": 10,
                        "lines": [
                            "REF_MEASUREMENT RPM /* inline comment */ // line comment",
                        ],
                        "children": [
                            {
                                "name": "REF_CHARACTERISTIC",
                                "meta": "/* meta comment */ CAL_OK",
                                "start_line": 12,
                                "lines": ["CAL_OK // trailing note", "MAP_Model[bold] /* bad ref */"],
                                "children": [],
                            }
                        ],
                    },
                ],
            }
        ],
        "tags": [
            _make_tag("RPM", 0x1000, 2, section="MEASUREMENT"),
            _make_tag("CAL_OK", 0x1004, 2, section="CHARACTERISTIC"),
        ],
        "memory_segments": [_make_segment("SEG_CAL", 0x1000, 0x1000)],
    }
    issues = validate_a2l_structure(a2l_data)
    broken = _issues_by_code(issues, "A2L_BROKEN_REFERENCE")
    assert [i.symbol for i in broken] == ["MAP_Model[bold]"], f"comment tokens leaked into refs: {broken}"
    dups = _issues_by_code(issues, "A2L_DUPLICATE_DEFINITION")
    assert [i.symbol for i in dups] == ["RL_DUP"], f"multiline comment broke _first_section_token: {dups}"


def test_r_vh_020_7_nonpositive_max_length_and_7bit_osc_st9c_handled() -> None:
    """R-VH-020/7 (F-19): max_length <= 0 returns empty string and 7-bit OSC/DCS stops on 8-bit ST (0x9c)."""
    assert _scrub_issue_message("abcdef", max_length=0) == ""
    assert _scrub_issue_message("abcdef", max_length=-5) == ""
    assert _scrub_issue_message("\x1b]0;title\x9cKEEP") == "KEEP"
    assert _scrub_issue_message("\x1bPdcs\x9cKEEP") == "KEEP"


def test_r_vh_024_7_firmware_findings_to_issues_preserves_enum_severity() -> None:
    """R-VH-024/7 (F-19): firmware_findings_to_issues handles ValidationSeverity enum instances directly."""
    conv = val_engine.firmware_findings_to_issues
    issues = conv(
        [
            {"code": "S19_CHECKSUM", "severity": ValidationSeverity.ERROR, "message": "Bad checksum."},
            {"code": "S19_NON_MONOTONIC", "severity": ValidationSeverity.INFO, "message": "Out of order."},
            {"code": "S19_OVERLAP_IDENTICAL", "severity": ValidationSeverity.WARNING, "message": "Identical byte."},
        ],
        artifact="s19",
    )
    assert [(i.code, i.severity) for i in issues] == [
        ("S19_CHECKSUM", ValidationSeverity.ERROR),
        ("S19_NON_MONOTONIC", ValidationSeverity.INFO),
        ("S19_OVERLAP_IDENTICAL", ValidationSeverity.WARNING),
    ]
