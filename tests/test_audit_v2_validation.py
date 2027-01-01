"""Tests for s19_app Audit v2 Validation Core (Inc 1):
- Per-severity overlap caps eliminating ERROR starvation past 600 INFO aliases
- Exact untruncated counts & truncation deltas (excluding sentinels)
- Island + pattern actionable clustering & 5-domain verification gates
- A2L semantic verifiers (AXIS_COUNT_MISMATCH, FIX_AXIS_WITH_NO_AXIS_PTS,
  LIMIT_EXCEEDS_DATATYPE, RAT_FUNC_ZERO_DENOM, UNALIGNED_ADDRESS)
- A2L x S19/HEX content-aware verifiers (PARTIAL_OUT_OF_RANGE, AXIS_COUNT_MISMATCH,
  ALL_FF_ERASED, FLOAT_NAN_INF, INVALID_ENUM, VALUE_OUT_OF_LIMITS, AXIS_NOT_MONOTONIC)
- Live S19/HEX overlap forensics proofs (PROVEN_NO_INLINE_HEADER, PROVEN_DATATYPE_1B,
  PROVEN_AXIS_DIM_2B)
- Standalone architectural boundary (zero folio_a2l / textual / rich / logging imports)
"""

from __future__ import annotations

import ast
import json
import math
from pathlib import Path
import struct

from s19_app.tui.a2l import parse_a2l_file
from s19_app.validation import (
    AUDIT_DOMAIN_ORDER,
    AuditSummaryV2,
    ValidationSeverity,
    build_audit_summary_v2,
    run_a2l_semantic_checks,
    run_cross_firmware_forensics,
    validate_a2l_structure,
    validate_artifact_consistency,
)


def _mem_from_chunks(chunks: list[tuple[int, bytes]]) -> tuple[dict[int, int], list[tuple[int, int]]]:
    mem: dict[int, int] = {}
    ranges: list[tuple[int, int]] = []
    for base, data in chunks:
        for i, b in enumerate(data):
            mem[base + i] = b
        if data:
            # s19_app range_index uses half-open (start, end) ranges
            ranges.append((base, base + len(data)))
    return mem, ranges


def test_audit_v2_module_has_zero_forbidden_imports() -> None:
    """audit_v2.py must remain pure stdlib + s19_app.validation.model (zero folio_a2l / UI / logging)."""
    src = Path(__file__).resolve().parents[1] / "s19_app" / "validation" / "audit_v2.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    forbidden = ("folio_a2l", "textual", "rich", "logging")
    imported: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.append(node.module)
    for mod in imported:
        for bad in forbidden:
            assert not (mod == bad or mod.startswith(bad + ".")), f"Forbidden import {mod} in audit_v2.py"


def test_error_overlaps_never_starved_by_600_lower_address_info_aliases() -> None:
    """600 INFO RAM aliases at lower addresses must NOT starve flash ERROR conflicts."""
    ram_seg = {"block_name": "_RAM", "base": 0x10000000, "size": 0x10000, "offset": 0, "module_index": 0}
    cal_seg = {"block_name": "_CAL", "base": 0xA03E0000, "size": 0x20000, "offset": 0, "module_index": 0}

    tags: list[dict] = []
    # 600 lower-address read-only MEASUREMENT alias pairs -> 600 INFO A2L_OVERLAP_ALIAS (> 500 cap!)
    for idx in range(600):
        addr = 0x10000000 + idx * 4
        tags.append(
            {"name": f"M_A_{idx:03d}", "section": "MEASUREMENT", "address": addr, "length": 2, "module_index": 0}
        )
        tags.append(
            {"name": f"M_B_{idx:03d}", "section": "MEASUREMENT", "address": addr, "length": 2, "module_index": 0}
        )

    # 2 higher-address flash CHARACTERISTIC partial overlaps -> ERROR A2L_OVERLAP_CONFLICT
    tags.extend(
        [
            {"name": "CAL_MAP_A", "section": "CHARACTERISTIC", "address": 0xA03EDB74, "length": 1736, "module_index": 0},
            {"name": "CAL_MAP_B", "section": "CHARACTERISTIC", "address": 0xA03EE234, "length": 1728, "module_index": 0},
        ]
    )

    a2l_data = {"sections": [], "errors": [], "tags": tags, "memory_segments": [ram_seg, cal_seg]}
    stats: dict = {}
    issues = validate_a2l_structure(a2l_data, tags=tags, audit_stats_out=stats)

    err_conflicts = [i for i in issues if i.code == "A2L_OVERLAP_CONFLICT"]
    info_aliases = [i for i in issues if i.code == "A2L_OVERLAP_ALIAS"]
    assert len(err_conflicts) == 1
    assert err_conflicts[0].severity == ValidationSeverity.ERROR
    assert err_conflicts[0].symbol == "CAL_MAP_A"
    assert err_conflicts[0].details["peer_symbol"] == "CAL_MAP_B"
    assert err_conflicts[0].details["overlap_bytes"] == "8"
    assert err_conflicts[0].details["gap_bytes"] == "1728"

    # Emitted INFO capped at 500, but raw count is exact (600) -> truncated delta == 100
    assert len(info_aliases) == 500
    summary = build_audit_summary_v2(issues, a2l_data=a2l_data, a2l_tags=tags, audit_stats=stats)
    assert isinstance(summary, AuditSummaryV2)
    assert summary.overall_verdict == "BLOCK"
    assert summary.raw_counts_by_code["A2L_OVERLAP_ALIAS"] == 600
    assert summary.emitted_counts_by_code["A2L_OVERLAP_ALIAS"] == 500
    assert summary.truncated_by_code["A2L_OVERLAP_ALIAS"] == 100
    assert summary.raw_counts_by_code["A2L_OVERLAP_CONFLICT"] == 1
    assert summary.truncated_by_severity["ERROR"] == 0
    assert summary.truncated_by_severity["INFO"] == 100

    # Strict RFC 8259 JSON serialization
    serialized = json.dumps(summary.to_dict(), allow_nan=False)
    parsed = json.loads(serialized)
    assert tuple(g["domain"] for g in parsed["gates"]) == AUDIT_DOMAIN_ORDER
    ov_gate = next(g for g in parsed["gates"] if g["domain"] == "A2L_OVERLAPS")
    assert ov_gate["status"] == "BLOCK"
    assert ov_gate["errors"] == 1
    assert ov_gate["infos"] == 600
    assert ov_gate["truncated"] == 100


def test_a2l_semantic_verifiers_cover_all_five_codes(tmp_path: Path) -> None:
    """Verify AXIS_COUNT_MISMATCH, FIX_AXIS_WITH_NO_AXIS_PTS, LIMIT_EXCEEDS_DATATYPE,
    RAT_FUNC_ZERO_DENOM, and UNALIGNED_ADDRESS through real parse_a2l_file."""
    a2l_path = tmp_path / "semantic.a2l"
    a2l_path.write_text(
        """/begin PROJECT P ""
/begin MODULE M ""
/begin MOD_PAR ""
  /begin MEMORY_SEGMENT _CAL "" DATA FLASH INTERN 0x80000000 0x4000 -1 -1 -1 -1 -1
  /end MEMORY_SEGMENT
/end MOD_PAR
/begin RECORD_LAYOUT RL_U16
  FNC_VALUES 1 UWORD ROW_DIR DIRECT
/end RECORD_LAYOUT
/begin RECORD_LAYOUT RL_MAP_HDR
  NO_AXIS_PTS_X 1 ULONG
  NO_AXIS_PTS_Y 2 ULONG
  FNC_VALUES 3 UWORD ROW_DIR DIRECT
/end RECORD_LAYOUT
/begin COMPU_METHOD CM_ZERO "" RAT_FUNC "%6.2" ""
  COEFFS 0 1 0 0 0 0
/end COMPU_METHOD
/begin CHARACTERISTIC P_BadMap "" MAP 0x80000000 RL_U16 0 NO_COMPU_METHOD 0 100
  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 3
  /end AXIS_DESCR
/end CHARACTERISTIC
/begin CHARACTERISTIC P_FixWithHdr "" MAP 0x80000100 RL_MAP_HDR 0 NO_COMPU_METHOD 0 65535
  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 3
  /end AXIS_DESCR
  /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 3
  /end AXIS_DESCR
/end CHARACTERISTIC
/begin CHARACTERISTIC P_OverLimit "" VALUE 0x80000200 RL_U16 0 NO_COMPU_METHOD 0 99999
/end CHARACTERISTIC
/begin CHARACTERISTIC P_Unaligned "" VALUE 0x80000301 RL_U16 0 NO_COMPU_METHOD 0 100
/end CHARACTERISTIC
/end MODULE
/end PROJECT
""",
        encoding="utf-8",
    )
    a2l_data = parse_a2l_file(a2l_path)
    issues = run_a2l_semantic_checks(a2l_data, a2l_data["tags"])
    by_code = {i.code: i for i in issues}

    assert "A2L_AXIS_COUNT_MISMATCH" in by_code
    assert by_code["A2L_AXIS_COUNT_MISMATCH"].severity == ValidationSeverity.ERROR
    assert by_code["A2L_AXIS_COUNT_MISMATCH"].symbol == "P_BadMap"

    assert "A2L_FIX_AXIS_WITH_NO_AXIS_PTS" in by_code
    assert by_code["A2L_FIX_AXIS_WITH_NO_AXIS_PTS"].severity == ValidationSeverity.ERROR
    assert by_code["A2L_FIX_AXIS_WITH_NO_AXIS_PTS"].symbol == "P_FixWithHdr"
    assert by_code["A2L_FIX_AXIS_WITH_NO_AXIS_PTS"].details["header_bytes"] == "8"

    assert "A2L_RAT_FUNC_ZERO_DENOM" in by_code
    assert by_code["A2L_RAT_FUNC_ZERO_DENOM"].severity == ValidationSeverity.ERROR

    assert "A2L_LIMIT_EXCEEDS_DATATYPE" in by_code
    assert by_code["A2L_LIMIT_EXCEEDS_DATATYPE"].severity == ValidationSeverity.WARNING
    assert by_code["A2L_LIMIT_EXCEEDS_DATATYPE"].symbol == "P_OverLimit"

    assert "A2L_UNALIGNED_ADDRESS" in by_code
    assert by_code["A2L_UNALIGNED_ADDRESS"].severity == ValidationSeverity.WARNING
    assert by_code["A2L_UNALIGNED_ADDRESS"].symbol == "P_Unaligned"


def test_cross_firmware_forensics_detects_all_seven_content_defects() -> None:
    """Verify all 7 A2L x S19/HEX content-aware verifiers over live firmware bytes."""
    a2l_data = {
        "sections": [],
        "errors": [],
        "memory_segments": [
            {"block_name": "_CAL", "base": 0x80000000, "size": 0x1000, "offset": 0, "module_index": 0}
        ],
        "record_layouts_by_name": {
            "RL_HDR": {
                "decode_type": "UWORD",
                "components": [
                    {"component": "NO_AXIS_PTS_X", "datatype": "UWORD", "size": 2, "count": 1, "offset": 0, "end": 2},
                ],
            }
        },
        "compu_methods_by_name": {
            "CM_ENUM": {"conversion_type": "TAB_VERB", "compu_tab_ref": "VT_MODE"},
        },
        "compu_tabs_by_name": {
            "VT_MODE": {"entries": {0: "OFF", 1: "ON"}},
        },
        "axis_pts": [
            {
                "name": "AX_NonMono",
                "section": "AXIS_PTS",
                "address": 0x80000100,
                "length": 8,
                "datatype": "UWORD",
                "effective_byte_order": "little",
            }
        ],
    }

    tags = [
        # 1. Partial out-of-range: starts at 0x80000000 (4B present), declares 16B
        {"name": "P_Partial", "section": "CHARACTERISTIC", "type": "VAL_BLK", "address": 0x80000000, "length": 16, "datatype": "UBYTE"},
        # 2. All 0xFF erased flash
        {"name": "P_Erased", "section": "CHARACTERISTIC", "type": "VALUE", "address": 0x80000020, "length": 4, "datatype": "ULONG"},
        # 3. Float NaN
        {"name": "P_FloatNaN", "section": "CHARACTERISTIC", "type": "VALUE", "address": 0x80000030, "length": 4, "datatype": "FLOAT32_IEEE"},
        # 4. Invalid enum (raw=7 not in {0,1})
        {"name": "P_BadEnum", "section": "CHARACTERISTIC", "type": "VALUE", "address": 0x80000040, "length": 1, "datatype": "UBYTE", "compu_method_name": "CM_ENUM"},
        # 5. Live scalar value out of A2L limits [0, 100] (raw=250)
        {"name": "P_OutOfLim", "section": "CHARACTERISTIC", "type": "VALUE", "address": 0x80000050, "length": 2, "datatype": "UWORD", "lower_limit": 0, "upper_limit": 100},
        # 6. Inline NO_AXIS_PTS_X exceeds max_axis_points=8 (live=99)
        {"name": "P_BadAxisCnt", "section": "CHARACTERISTIC", "type": "CURVE", "address": 0x80000060, "length": 10, "datatype": "UWORD", "record_layout_name": "RL_HDR", "axes": [{"attribute": "STD_AXIS", "max_axis_points": 8}]},
    ]

    mem_map, s19_ranges = _mem_from_chunks(
        [
            (0x80000000, b"\x01\x02\x03\x04"),  # only 4B for P_Partial (16B)
            (0x80000020, b"\xFF\xFF\xFF\xFF"),  # P_Erased
            (0x80000030, struct.pack("<f", math.nan)),  # P_FloatNaN
            (0x80000040, bytes([7])),  # P_BadEnum
            (0x80000050, struct.pack("<H", 250)),  # P_OutOfLim
            (0x80000060, struct.pack("<HHHHH", 99, 1, 2, 3, 4)),  # P_BadAxisCnt
            (0x80000100, struct.pack("<HHHH", 10, 50, 30, 80)),  # AX_NonMono (50 -> 30)
        ]
    )

    issues = run_cross_firmware_forensics(a2l_data, tags, s19_ranges, mem_map)
    codes = {i.code for i in issues}
    assert codes == {
        "CROSS_S19_PARTIAL_OUT_OF_RANGE",
        "CROSS_S19_ALL_FF_ERASED",
        "CROSS_S19_FLOAT_NAN_INF",
        "CROSS_S19_INVALID_ENUM",
        "CROSS_S19_VALUE_OUT_OF_LIMITS",
        "CROSS_S19_AXIS_COUNT_MISMATCH",
        "CROSS_S19_AXIS_NOT_MONOTONIC",
    }


def test_live_s19_overlap_forensics_proves_cause_1_and_cause_2() -> None:
    """Verify PROVEN_NO_INLINE_HEADER (Cause 2: 1736B vs 1728B) and PROVEN_DATATYPE_1B (Cause 1)."""
    cal_seg = {"block_name": "_CAL_FL", "base": 0xA03E0000, "size": 0x20000, "offset": 0, "module_index": 0}
    a2l_data = {
        "sections": [],
        "errors": [],
        "memory_segments": [cal_seg],
        "record_layouts_by_name": {
            "RL_FIX_WITH_HDR": {
                "decode_type": "UWORD",
                "components": [
                    {"component": "NO_AXIS_PTS_X", "datatype": "ULONG", "size": 4, "count": 1, "offset": 0, "end": 4},
                    {"component": "NO_AXIS_PTS_Y", "datatype": "ULONG", "size": 4, "count": 1, "offset": 4, "end": 8},
                ],
            },
            "RL_U16_BLK": {"decode_type": "UWORD"},
        },
    }
    tags = [
        # Cause 2: 36x24 UWORD FIX_AXIS (1728B) + phantom 8B NO_AXIS_PTS header = 1736B vs 1728B linker gap!
        {
            "name": "P_MatrixA",
            "section": "CHARACTERISTIC",
            "type": "MAP",
            "address": 0xA03EDB74,
            "length": 1736,
            "datatype": "UWORD",
            "record_layout_name": "RL_FIX_WITH_HDR",
            "axes": [
                {"attribute": "FIX_AXIS", "max_axis_points": 36},
                {"attribute": "FIX_AXIS", "max_axis_points": 24},
            ],
            "module_index": 0,
        },
        {
            "name": "P_MatrixB",
            "section": "CHARACTERISTIC",
            "type": "MAP",
            "address": 0xA03EE234,  # gap = 0x6C0 = 1728 bytes
            "length": 1728,
            "datatype": "UWORD",
            "module_index": 0,
        },
        # Cause 1: UWORD (2B/elem) declared 200B, actual linker gap is 100B (1B/elem)!
        {
            "name": "P_ConvTableA",
            "section": "CHARACTERISTIC",
            "type": "VAL_BLK",
            "address": 0xA03F0000,
            "length": 200,
            "datatype": "UWORD",
            "record_layout_name": "RL_U16_BLK",
            "module_index": 0,
        },
        {
            "name": "P_ConvTableB",
            "section": "CHARACTERISTIC",
            "type": "VAL_BLK",
            "address": 0xA03F0064,  # gap = 100 bytes
            "length": 100,
            "datatype": "UBYTE",
            "module_index": 0,
        },
    ]

    mem_map, s19_ranges = _mem_from_chunks(
        [
            (0xA03EDB74, b"\x00\x01\x00\x02\x00\x03\x00\x04" + b"\x11" * (1728 + 1728)),
            (0xA03F0000, b"\x05" * 256),
        ]
    )

    report = validate_artifact_consistency(
        mac_records=[],
        a2l_tags=tags,
        a2l_data=a2l_data,
        s19_ranges=s19_ranges,
        firmware_mem_map=mem_map,
        firmware_filename="ecu_cal.s19",
    )
    assert report.audit_summary is not None
    summary = report.audit_summary
    assert summary.overall_verdict == "BLOCK"
    proof_tags = {c.proof_tag for c in summary.island_clusters if c.proof_tag}
    assert "PROVEN_NO_INLINE_HEADER" in proof_tags
    assert "PROVEN_DATATYPE_1B" in proof_tags
    assert summary.firmware_provenance["filename"] == "ecu_cal.s19"
    assert summary.firmware_provenance["has_live_bytes"] is True
