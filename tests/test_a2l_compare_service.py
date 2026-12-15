"""Independent acceptance tests for Inc 3: Headless A2L Compare Service & MD/HTML Reports.

Covers requirements R-A2L-CMP.1 through R-A2L-CMP.11 per:
- .dev-flow/2026-12-07-compare-cdfx-reports/interfaces.md (§2, §4)
- .dev-flow/2026-12-07-compare-cdfx-reports/inc-3/01-requirements.md
- .dev-flow/2026-12-07-compare-cdfx-reports/inc-3/02-test-cases.md
- .dev-flow/2026-12-07-compare-cdfx-reports/inc-3/E3-rulings.md
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import html
import importlib
import os
from pathlib import Path
import re
from typing import Any, Dict, List

import pytest

from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.services.markdown_safety import TRUNCATION_MARKER, _normalise, md_safe

REPO_ROOT = Path(__file__).resolve().parents[1]
V161_A2L = REPO_ROOT / "examples" / "case_00_public" / "ASAP2_Demo_V161.a2l"
V171_A2L = REPO_ROOT / "examples" / "case_00_public" / "ASAP2_Demo_V171.a2l"

EXPECTED_RISK_ORDER = (
    "breaking",
    "removed",
    "address",
    "limits",
    "meta",
    "added",
    "unchanged",
)

CANONICAL_19_ATTRS = frozenset(
    {
        # 11 breaking structural attributes (R-A2L-CMP.2)
        "section",
        "char_type",
        "datatype",
        "deposit",
        "record_layout_name",
        "length",
        "conversion",
        "effective_byte_order",
        "bit_org",
        "matrix_dim",
        "axis_meta",
        # 1 address attribute (R-A2L-CMP.3)
        "address",
        # 2 limits attributes (R-A2L-CMP.4)
        "lower_limit",
        "upper_limit",
        # 5 non-breaking metadata attributes (R-A2L-CMP.4)
        "unit",
        "description",
        "display_identifier",
        "function_group",
        "access",
    }
)

_UNESCAPED_PIPE_RE = re.compile(r"(?<!\\)(?:\\\\)*\|")


def _load_a2l_compare():
    return importlib.import_module("s19_app.tui.services.a2l_compare_service")


def _load_report_service():
    return importlib.import_module("s19_app.tui.services.artifact_diff_report_service")


def _fixed_clock() -> datetime:
    return datetime(2026, 12, 7, 15, 45, 0, tzinfo=timezone.utc)


def _wrap_a2l(module_body: str) -> str:
    return (
        "ASAP2_VERSION 1 71\n"
        '/begin PROJECT TEST_PROJ "Test Project"\n'
        '  /begin MODULE TEST_MOD "Test Module"\n'
        f"{module_body}\n"
        "  /end MODULE\n"
        "/end PROJECT\n"
    )


def _write_a2l(path: Path, module_body: str) -> Path:
    path.write_text(_wrap_a2l(module_body), encoding="utf-8")
    return path


def _assert_row_contract(row: Any, risk_order: tuple[str, ...]) -> None:
    """Assert 1:1 changed_fields / attrs_a / attrs_b contract and absent-side empty dict."""
    assert row.kind in {"CHARACTERISTIC", "MEASUREMENT", "AXIS_PTS"}
    assert row.risk_tier in risk_order
    assert isinstance(row.attrs_a, dict)
    assert isinstance(row.attrs_b, dict)
    assert set(row.attrs_a.keys()) <= CANONICAL_19_ATTRS
    assert set(row.attrs_b.keys()) <= CANONICAL_19_ATTRS

    if row.risk_tier == "added":
        assert row.attrs_a == {}
        assert row.addr_a is None
        assert row.addr_offset is None
    elif row.risk_tier == "removed":
        assert row.attrs_b == {}
        assert row.addr_b is None
        assert row.addr_offset is None
    else:
        assert set(row.attrs_a.keys()) == set(row.attrs_b.keys())
        cf_keys = [k for k, _before, _after in row.changed_fields]
        assert len(cf_keys) == len(set(cf_keys))
        assert set(cf_keys) <= CANONICAL_19_ATTRS
        diff_keys = {k for k in row.attrs_a if row.attrs_a[k] != row.attrs_b[k]}
        assert set(cf_keys) == diff_keys
        for k, before, after in row.changed_fields:
            assert row.attrs_a[k] == before
            assert row.attrs_b[k] == after
            assert before != after
        if row.risk_tier == "unchanged":
            assert row.changed_fields == ()
        else:
            assert len(row.changed_fields) >= 1


def _changed_keys(row: Any) -> set[str]:
    return {k for k, _before, _after in row.changed_fields}


# ---------------------------------------------------------------------------
# 1. R-A2L-CMP.1, R-A2L-CMP.2, R-A2L-CMP.3, R-A2L-CMP.4
# ---------------------------------------------------------------------------


def test_r_a2l_cmp_1_2_3_4_classifies_all_tiers_and_precedence(tmp_path: Path) -> None:
    """R-A2L-CMP.1, R-A2L-CMP.2, R-A2L-CMP.3, R-A2L-CMP.4: All 3 symbol kinds, all 7 tiers,
    19 normalized attributes with 1:1 attrs/changed_fields identity, strict precedence
    (breaking > address > limits > meta), all 11 breaking fields, signed offsets, 0x0 addr_min,
    no-address None bounds, and COMPU_METHOD unit fallback.
    """
    svc = _load_a2l_compare()
    assert tuple(svc.A2L_RISK_ORDER) == EXPECTED_RISK_ORDER

    shared_defs_a = """
    /begin RECORD_LAYOUT RL_U8
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_U16_A
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_U16_B
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_CURVE_U8
      NO_AXIS_PTS_X 1 UBYTE
      AXIS_PTS_X 2 UBYTE INDEX_INCR DIRECT
      FNC_VALUES 3 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_ID "id"
      IDENTICAL "%6.3" "rpm"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_ALT "alt"
      LINEAR "%6.3" "rpm"
      COEFFS_LINEAR 2 0
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_UNIT_FB "unit fallback"
      IDENTICAL "%6.3" "rpm"
    /end COMPU_METHOD
    """

    shared_defs_b = shared_defs_a.replace(
        '/begin COMPU_METHOD CM_UNIT_FB "unit fallback"\n      IDENTICAL "%6.3" "rpm"',
        '/begin COMPU_METHOD CM_UNIT_FB "unit fallback"\n      IDENTICAL "%6.3" "rad/s"',
    )

    body_a = (
        shared_defs_a
        + """
    /* Breaking fields */
    /begin MEASUREMENT B01_SECTION "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810000
    /end MEASUREMENT
    /begin CHARACTERISTIC B02_CHARTYPE "d" VALUE 0x810010 RL_U8 0 CM_ID 0 255
    /end CHARACTERISTIC
    /begin MEASUREMENT B03_DATATYPE "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810020
    /end MEASUREMENT
    /begin CHARACTERISTIC B04_DEPOSIT_LAYOUT "d" VALUE 0x810030 RL_U16_A 0 CM_ID 0 255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC B05_LENGTH "d" VAL_BLK 0x810040 RL_U8 0 CM_ID 0 255
      NUMBER 4
    /end CHARACTERISTIC
    /begin MEASUREMENT B06_CONVERSION "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810050
    /end MEASUREMENT
    /begin MEASUREMENT B07_BYTEORDER "d" UWORD CM_ID 1 0 0 255
      ECU_ADDRESS 0x810060
      BYTE_ORDER MSB_FIRST
    /end MEASUREMENT
    /begin MEASUREMENT B08_BITORG "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810070
      BIT_MASK 0x0F
    /end MEASUREMENT
    /begin MEASUREMENT B09_MATRIXDIM "d" CUSTOM_DT CM_ID 1 0 0 255
      ECU_ADDRESS 0x810080
      MATRIX_DIM 2 2 1
    /end MEASUREMENT
    /begin CHARACTERISTIC B10_AXISMETA "d" CURVE 0x810090 RL_CURVE_U8 0 CM_ID 0 255
      /begin AXIS_DESCR
        STD_AXIS INP_A CM_ID 4 0 100
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC B11_AXIS_PLUS_ADDR "d" CURVE 0x810100 RL_CURVE_U8 0 CM_ID 0 255
      /begin AXIS_DESCR
        STD_AXIS INP_A CM_ID 4 0 100
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /* Removed (declared out of alphabetical order to verify tie-break sorting) */
    /begin MEASUREMENT Z_REMOVED "rem z" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810200
    /end MEASUREMENT
    /begin MEASUREMENT A_REMOVED "rem a" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810210
    /end MEASUREMENT

    /* Address tier: +0xA00, -0x300, address+limits precedence */
    /begin MEASUREMENT ADDR_POS "pos" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810340
    /end MEASUREMENT
    /begin MEASUREMENT ADDR_NEG "neg" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810500
    /end MEASUREMENT
    /begin MEASUREMENT ADDR_PLUS_LIMITS "addr+lim" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810600
    /end MEASUREMENT

    /* Limits tier: limits-only and limits+meta precedence */
    /begin MEASUREMENT LIM_ONLY "lim" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810700
    /end MEASUREMENT
    /begin MEASUREMENT LIM_PLUS_META "lim desc a" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810710
    /end MEASUREMENT

    /* Meta tier: all 5 metadata fields + COMPU_METHOD unit fallback */
    /begin MEASUREMENT M01_META_UNIT "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810800
      UNIT "Nm"
    /end MEASUREMENT
    /begin MEASUREMENT M02_META_CM_UNIT "d" UBYTE CM_UNIT_FB 1 0 0 255
      ECU_ADDRESS 0x810810
    /end MEASUREMENT
    /begin MEASUREMENT M03_META_DESC "desc A" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810820
    /end MEASUREMENT
    /begin MEASUREMENT M04_META_DISPID "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810830
      DISPLAY_IDENTIFIER DI_A
    /end MEASUREMENT
    /begin MEASUREMENT M05_META_FUNCGRP "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810840
      FUNCTION GRP_A
    /end MEASUREMENT
    /begin MEASUREMENT M06_META_ACCESS "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810850
      READ_ONLY
    /end MEASUREMENT

    /* Unchanged (including AXIS_PTS at address 0x0 and out-of-order tie-break) */
    /begin MEASUREMENT Z_UNCHANGED "same z" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810900
    /end MEASUREMENT
    /begin MEASUREMENT A_UNCHANGED "same a" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810910
    /end MEASUREMENT
    /begin AXIS_PTS AX_ZERO "axis at zero" 0x0 INP_A RL_U8 0 CM_ID 4 0 100
      DISPLAY_IDENTIFIER DI_AX_ZERO
    /end AXIS_PTS
    """
    )

    body_b = (
        shared_defs_b
        + """
    /* Breaking fields */
    /begin CHARACTERISTIC B01_SECTION "d" VALUE 0x810000 RL_U8 0 CM_ID 0 255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC B02_CHARTYPE "d" VAL_BLK 0x810010 RL_U8 0 CM_ID 0 255
      NUMBER 1
    /end CHARACTERISTIC
    /begin MEASUREMENT B03_DATATYPE "d" SBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810020
    /end MEASUREMENT
    /begin CHARACTERISTIC B04_DEPOSIT_LAYOUT "d" VALUE 0x810030 RL_U16_B 0 CM_ID 0 255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC B05_LENGTH "d" VAL_BLK 0x810040 RL_U8 0 CM_ID 0 255
      NUMBER 8
    /end CHARACTERISTIC
    /begin MEASUREMENT B06_CONVERSION "d" UBYTE CM_ALT 1 0 0 255
      ECU_ADDRESS 0x810050
    /end MEASUREMENT
    /begin MEASUREMENT B07_BYTEORDER "d" UWORD CM_ID 1 0 0 255
      ECU_ADDRESS 0x810060
      BYTE_ORDER MSB_LAST
    /end MEASUREMENT
    /begin MEASUREMENT B08_BITORG "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810070
      BIT_MASK 0xF0
    /end MEASUREMENT
    /begin MEASUREMENT B09_MATRIXDIM "d" CUSTOM_DT CM_ID 1 0 0 255
      ECU_ADDRESS 0x810080
      MATRIX_DIM 2 4 1
    /end MEASUREMENT
    /begin CHARACTERISTIC B10_AXISMETA "d" CURVE 0x810090 RL_CURVE_U8 0 CM_ID 0 255
      /begin AXIS_DESCR
        STD_AXIS INP_B CM_ID 4 0 100
      /end AXIS_DESCR
    /end CHARACTERISTIC
    /begin CHARACTERISTIC B11_AXIS_PLUS_ADDR "d" CURVE 0x810200 RL_CURVE_U8 0 CM_ID 0 255
      /begin AXIS_DESCR
        STD_AXIS INP_B CM_ID 4 0 100
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /* Address tier */
    /begin MEASUREMENT ADDR_POS "pos" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810D40
    /end MEASUREMENT
    /begin MEASUREMENT ADDR_NEG "neg" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810200
    /end MEASUREMENT
    /begin MEASUREMENT ADDR_PLUS_LIMITS "addr+lim" UBYTE CM_ID 1 0 10 200
      ECU_ADDRESS 0x810640
    /end MEASUREMENT

    /* Limits tier */
    /begin MEASUREMENT LIM_ONLY "lim" UBYTE CM_ID 1 0 -10 100
      ECU_ADDRESS 0x810700
    /end MEASUREMENT
    /begin MEASUREMENT LIM_PLUS_META "lim desc b" UBYTE CM_ID 1 0 0 128
      ECU_ADDRESS 0x810710
    /end MEASUREMENT

    /* Meta tier */
    /begin MEASUREMENT M01_META_UNIT "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810800
      UNIT "kNm"
    /end MEASUREMENT
    /begin MEASUREMENT M02_META_CM_UNIT "d" UBYTE CM_UNIT_FB 1 0 0 255
      ECU_ADDRESS 0x810810
    /end MEASUREMENT
    /begin MEASUREMENT M03_META_DESC "desc B" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810820
    /end MEASUREMENT
    /begin MEASUREMENT M04_META_DISPID "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810830
      DISPLAY_IDENTIFIER DI_B
    /end MEASUREMENT
    /begin MEASUREMENT M05_META_FUNCGRP "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810840
      FUNCTION GRP_B
    /end MEASUREMENT
    /begin MEASUREMENT M06_META_ACCESS "d" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810850
      CALIBRATABLE
    /end MEASUREMENT

    /* Added (declared out of alphabetical order to verify tie-break sorting) */
    /begin MEASUREMENT Z_ADDED "add z" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810920
    /end MEASUREMENT
    /begin CHARACTERISTIC A_ADDED "add a" VALUE 0x810930 RL_U8 0 CM_ID 0 255
    /end CHARACTERISTIC

    /* Unchanged */
    /begin MEASUREMENT Z_UNCHANGED "same z" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810900
    /end MEASUREMENT
    /begin MEASUREMENT A_UNCHANGED "same a" UBYTE CM_ID 1 0 0 255
      ECU_ADDRESS 0x810910
    /end MEASUREMENT
    /begin AXIS_PTS AX_ZERO "axis at zero" 0x0 INP_A RL_U8 0 CM_ID 4 0 100
      DISPLAY_IDENTIFIER DI_AX_ZERO
    /end AXIS_PTS
    """
    )

    a2l_a = _write_a2l(tmp_path / "tiers_a.a2l", body_a)
    a2l_b = _write_a2l(tmp_path / "tiers_b.a2l", body_b)

    res = svc.compare_a2l_files(a2l_a, a2l_b, base_dir=tmp_path)
    assert res.refused is False
    assert res.a2l_a.label == "tiers_a.a2l"
    assert res.a2l_b.label == "tiers_b.a2l"
    assert res.a2l_a.total_symbols == 27
    assert res.a2l_b.total_symbols == 27
    assert res.errors_a == ()
    assert res.errors_b == ()

    # All 3 symbol kinds and all 7 risk tiers are present
    kinds_seen = {r.kind for r in res.rows}
    assert kinds_seen == {"CHARACTERISTIC", "MEASUREMENT", "AXIS_PTS"}
    assert set(res.counts.keys()) == set(EXPECTED_RISK_ORDER)
    assert res.counts == {
        "breaking": 11,
        "removed": 2,
        "address": 3,
        "limits": 2,
        "meta": 6,
        "added": 2,
        "unchanged": 3,
    }

    # Deterministic ordering: non-decreasing risk tier, tie-broken alphabetically by name
    ranks = [EXPECTED_RISK_ORDER.index(r.risk_tier) for r in res.rows]
    assert ranks == sorted(ranks)
    for tier in EXPECTED_RISK_ORDER:
        tier_names = [r.name for r in res.rows if r.risk_tier == tier]
        assert tier_names == sorted(tier_names)

    # Every row satisfies 1:1 attrs/changed_fields identity and {} on absent side
    for row in res.rows:
        _assert_row_contract(row, EXPECTED_RISK_ORDER)

    by_name = {r.name: r for r in res.rows}

    # R-A2L-CMP.2: breaking structural fields and precedence over address
    b01 = by_name["B01_SECTION"]
    assert b01.risk_tier == "breaking"
    assert b01.kind == "CHARACTERISTIC"  # sym_b["section"] when section changed
    assert ("section", "MEASUREMENT", "CHARACTERISTIC") in b01.changed_fields

    assert by_name["B02_CHARTYPE"].risk_tier == "breaking"
    assert _changed_keys(by_name["B02_CHARTYPE"]) == {"char_type"}

    assert by_name["B03_DATATYPE"].risk_tier == "breaking"
    assert _changed_keys(by_name["B03_DATATYPE"]) == {"datatype"}

    assert by_name["B04_DEPOSIT_LAYOUT"].risk_tier == "breaking"
    assert {"deposit", "record_layout_name"} <= _changed_keys(by_name["B04_DEPOSIT_LAYOUT"])

    assert by_name["B05_LENGTH"].risk_tier == "breaking"
    assert _changed_keys(by_name["B05_LENGTH"]) == {"length"}

    assert by_name["B06_CONVERSION"].risk_tier == "breaking"
    assert _changed_keys(by_name["B06_CONVERSION"]) == {"conversion"}

    assert by_name["B07_BYTEORDER"].risk_tier == "breaking"
    assert _changed_keys(by_name["B07_BYTEORDER"]) == {"effective_byte_order"}

    assert by_name["B08_BITORG"].risk_tier == "breaking"
    assert _changed_keys(by_name["B08_BITORG"]) == {"bit_org"}

    assert by_name["B09_MATRIXDIM"].risk_tier == "breaking"
    assert _changed_keys(by_name["B09_MATRIXDIM"]) == {"matrix_dim"}

    assert by_name["B10_AXISMETA"].risk_tier == "breaking"
    assert _changed_keys(by_name["B10_AXISMETA"]) == {"axis_meta"}

    b11 = by_name["B11_AXIS_PLUS_ADDR"]
    assert b11.risk_tier == "breaking"  # breaking beats address
    assert {"axis_meta", "address"} <= _changed_keys(b11)
    assert b11.addr_offset == 0x100

    # Isolate deposit-only and record_layout_name-only via injectable parser wrapping real parse_a2l_file
    iso_a = _write_a2l(
        tmp_path / "iso_a.a2l",
        """
    /begin RECORD_LAYOUT RL_ISO
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_ISO "id"
      IDENTICAL "%6.3" ""
    /end COMPU_METHOD
    /begin CHARACTERISTIC ISO_DEPOSIT "d" VALUE 0x2000 RL_ISO 0 CM_ISO 0 255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC ISO_RL "d" VALUE 0x2010 RL_ISO 0 CM_ISO 0 255
    /end CHARACTERISTIC
    """,
    )
    iso_b = _write_a2l(
        tmp_path / "iso_b.a2l",
        """
    /begin RECORD_LAYOUT RL_ISO
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_ISO "id"
      IDENTICAL "%6.3" ""
    /end COMPU_METHOD
    /begin CHARACTERISTIC ISO_DEPOSIT "d" VALUE 0x2000 RL_ISO 0 CM_ISO 0 255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC ISO_RL "d" VALUE 0x2010 RL_ISO 0 CM_ISO 0 255
    /end CHARACTERISTIC
    """,
    )

    def _isolated_parser(path: Path) -> Dict[str, Any]:
        parsed = copy.deepcopy(parse_a2l_file(path))
        if path.name == "iso_b.a2l":
            for tag in parsed["tags"]:
                if tag["name"] == "ISO_DEPOSIT":
                    tag["deposit"] = "RL_ISO_DEP_ALT"
                elif tag["name"] == "ISO_RL":
                    tag["record_layout_name"] = "RL_ISO_NAME_ALT"
        return parsed

    res_iso = svc.compare_a2l_files(iso_a, iso_b, base_dir=tmp_path, parser=_isolated_parser)
    assert res_iso.refused is False
    iso_by_name = {r.name: r for r in res_iso.rows}
    assert iso_by_name["ISO_DEPOSIT"].risk_tier == "breaking"
    assert _changed_keys(iso_by_name["ISO_DEPOSIT"]) == {"deposit"}
    assert iso_by_name["ISO_RL"].risk_tier == "breaking"
    assert _changed_keys(iso_by_name["ISO_RL"]) == {"record_layout_name"}

    # R-A2L-CMP.3: signed offsets (+0xA00, -0x300), address+limits precedence, addr=0x0 in addr_min
    addr_pos = by_name["ADDR_POS"]
    assert addr_pos.risk_tier == "address"
    assert addr_pos.addr_a == 0x810340 and addr_pos.addr_b == 0x810D40
    assert addr_pos.addr_offset == 0xA00

    addr_neg = by_name["ADDR_NEG"]
    assert addr_neg.risk_tier == "address"
    assert addr_neg.addr_a == 0x810500 and addr_neg.addr_b == 0x810200
    assert addr_neg.addr_offset == -0x300

    addr_lim = by_name["ADDR_PLUS_LIMITS"]
    assert addr_lim.risk_tier == "address"  # address beats limits
    assert addr_lim.addr_offset == 0x40
    assert {"address", "lower_limit", "upper_limit"} <= _changed_keys(addr_lim)

    assert by_name["AX_ZERO"].kind == "AXIS_PTS"
    assert by_name["AX_ZERO"].addr_a == 0 and by_name["AX_ZERO"].addr_b == 0
    assert res.addr_min == 0
    assert res.addr_max == 0x810D40

    # No-address pair yields addr_min=None and addr_max=None
    noaddr_a = _write_a2l(
        tmp_path / "noaddr_a.a2l",
        """
    /begin COMPU_METHOD CM_N "id"
      IDENTICAL "%6.3" ""
    /end COMPU_METHOD
    /begin MEASUREMENT NO_ADDR_SYM "old" UBYTE CM_N 1 0 0 100
    /end MEASUREMENT
    """,
    )
    noaddr_b = _write_a2l(
        tmp_path / "noaddr_b.a2l",
        """
    /begin COMPU_METHOD CM_N "id"
      IDENTICAL "%6.3" ""
    /end COMPU_METHOD
    /begin MEASUREMENT NO_ADDR_SYM "new" UBYTE CM_N 1 0 0 100
    /end MEASUREMENT
    """,
    )
    res_noaddr = svc.compare_a2l_files(noaddr_a, noaddr_b, base_dir=tmp_path)
    assert res_noaddr.refused is False
    assert res_noaddr.addr_min is None
    assert res_noaddr.addr_max is None
    assert res_noaddr.rows[0].addr_a is None
    assert res_noaddr.rows[0].addr_b is None
    assert res_noaddr.rows[0].addr_offset is None

    # R-A2L-CMP.4: limits-only, limits+meta precedence, all 5 meta fields + COMPU_METHOD unit fallback
    lim_only = by_name["LIM_ONLY"]
    assert lim_only.risk_tier == "limits"
    assert _changed_keys(lim_only) == {"lower_limit", "upper_limit"}
    assert ("lower_limit", "0", "-10") in lim_only.changed_fields
    assert ("upper_limit", "255", "100") in lim_only.changed_fields

    lim_meta = by_name["LIM_PLUS_META"]
    assert lim_meta.risk_tier == "limits"  # limits beats meta
    assert _changed_keys(lim_meta) == {"upper_limit", "description"}

    assert by_name["M01_META_UNIT"].risk_tier == "meta"
    assert by_name["M01_META_UNIT"].changed_fields == (("unit", "Nm", "kNm"),)

    assert by_name["M02_META_CM_UNIT"].risk_tier == "meta"
    assert by_name["M02_META_CM_UNIT"].changed_fields == (("unit", "rpm", "rad/s"),)

    assert by_name["M03_META_DESC"].risk_tier == "meta"
    assert by_name["M03_META_DESC"].changed_fields == (("description", "desc A", "desc B"),)

    assert by_name["M04_META_DISPID"].risk_tier == "meta"
    assert by_name["M04_META_DISPID"].changed_fields == (("display_identifier", "DI_A", "DI_B"),)

    assert by_name["M05_META_FUNCGRP"].risk_tier == "meta"
    assert by_name["M05_META_FUNCGRP"].changed_fields == (("function_group", "GRP_A", "GRP_B"),)

    assert by_name["M06_META_ACCESS"].risk_tier == "meta"
    assert by_name["M06_META_ACCESS"].changed_fields == (("access", "read_only", "calibratable"),)


# ---------------------------------------------------------------------------
# 2. R-A2L-CMP.5 — Real ASAM V161 vs V171 fixture
# ---------------------------------------------------------------------------


def test_r_a2l_cmp_5_real_asam_v161_vs_v171() -> None:
    """R-A2L-CMP.5: Real ASAP2_Demo_V161.a2l vs ASAP2_Demo_V171.a2l detects all 4 removed,
    47 added, breaking axis changes, AXIS_PTS deltas (UBYTE_8 and RESCALE +0x20),
    ASAM.C.CURVE.STD_AXIS limits delta, and addr_min == 0.
    """
    svc = _load_a2l_compare()
    assert V161_A2L.is_file() and V171_A2L.is_file()

    res = svc.compare_a2l_files(V161_A2L, V171_A2L)
    assert res.refused is False
    assert res.a2l_a.label == "ASAP2_Demo_V161.a2l"
    assert res.a2l_b.label == "ASAP2_Demo_V171.a2l"
    assert res.path_a == res.a2l_a.path
    assert res.path_b == res.a2l_b.path
    assert res.parse_errors_a == res.errors_a
    assert res.parse_errors_b == res.errors_b
    assert not res.refusal_reason

    assert res.counts["removed"] == 4
    assert res.counts["added"] == 47
    assert res.counts["breaking"] >= 3
    assert res.addr_min == 0
    assert res.addr_max == 0x7FFF0030

    ranks = [EXPECTED_RISK_ORDER.index(r.risk_tier) for r in res.rows]
    assert ranks == sorted(ranks)

    by_name = {r.name: r for r in res.rows}

    removed_names = {r.name for r in res.rows if r.risk_tier == "removed"}
    assert removed_names == {
        "ASAM.C.VIRTUAL.ASCII",
        "ASAM.M.ARRAY_SIZE_16.UBYTE.IDENTICAL",
        "ASAM.M.MATRIX_DIM_16_1_1.UBYTE.IDENTICAL",
        "ASAM.M.MATRIX_DIM_8_2_1.UBYTE.IDENTICAL",
    }

    for breaking_name in (
        "ASAM.C.CUBOID.COM_AXIS.FIX_AXIS.STD_AXIS",
        "ASAM.C.CURVE.COM_AXIS",
        "ASAM.C.MAP.COM_AXIS.FIX_AXIS",
    ):
        assert by_name[breaking_name].risk_tier == "breaking"

    curve_std = by_name["ASAM.C.CURVE.STD_AXIS"]
    assert curve_std.kind == "CHARACTERISTIC"
    assert curve_std.risk_tier == "limits"
    assert ("lower_limit", "-32268", "-255") in curve_std.changed_fields
    assert ("upper_limit", "32267", "255") in curve_std.changed_fields

    axis_ubyte8 = by_name["ASAM.C.AXIS_PTS.UBYTE_8"]
    assert axis_ubyte8.kind == "AXIS_PTS"
    assert axis_ubyte8.risk_tier in {"breaking", "limits"}
    assert {"lower_limit", "upper_limit"} <= _changed_keys(axis_ubyte8)
    assert any(
        "ASAM.M.SCALAR.SBYTE.IDENTICAL" in before
        and "ASAM.M.SCALAR.UBYTE.IDENTICAL" in after
        for _field, before, after in axis_ubyte8.changed_fields
    )

    axis_rescale = by_name["ASAM.C.AXIS_PTS.RESCALE"]
    assert axis_rescale.kind == "AXIS_PTS"
    assert axis_rescale.risk_tier == "address"
    assert axis_rescale.addr_a == 0x8103B0
    assert axis_rescale.addr_b == 0x8103D0
    assert axis_rescale.addr_offset == 0x20


# ---------------------------------------------------------------------------
# 3. R-A2L-CMP.6 — Supporting block diffs (COMPU_METHOD, RECORD_LAYOUT, COMPU_TAB, MEMORY_SEGMENT)
# ---------------------------------------------------------------------------


def test_r_a2l_cmp_6_block_diffs_added_removed_changed(tmp_path: Path) -> None:
    """R-A2L-CMP.6: Diffs COMPU_METHOD, RECORD_LAYOUT, COMPU_TAB, and MEMORY_SEGMENT blocks
    into added, removed, and changed rows on real V161/V171 and synthetic pairs without crashing
    on unnamed blocks.
    """
    svc = _load_a2l_compare()

    # Part A: Real V161 vs V171
    res_real = svc.compare_a2l_files(V161_A2L, V171_A2L)
    assert res_real.refused is False
    real_triples = {(b.block_type, b.name, b.status) for b in res_real.block_diffs}
    assert ("COMPU_METHOD", "CM.RAT_FUNC.HYPERBOLIC", "added") in real_triples
    assert ("RECORD_LAYOUT", "RL.CUBOID.ROW_DIR", "added") in real_triples
    assert ("COMPU_TAB", "CM.TAB_VERB.STATUS_STRING.REF", "added") in real_triples
    assert ("MEMORY_SEGMENT", "ECU_Data_Instances", "added") in real_triples
    assert ("MEMORY_SEGMENT", "TRANSFORMER_CALIBRATION", "added") in real_triples

    # Part B: Synthetic pair exercising added, removed, changed, unchanged, and unnamed block
    blk_a = _write_a2l(
        tmp_path / "blk_a.a2l",
        """
    /begin MOD_PAR "mp"
      /begin MEMORY_SEGMENT MS_SAME "same" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT MS_REMOVED "rem" DATA FLASH INTERN 0x80001000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT MS_CHANGED "chg" DATA FLASH INTERN 0x80002000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin COMPU_METHOD CM_SAME "same"
      IDENTICAL "%6.3" "rpm"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_REMOVED "rem"
      IDENTICAL "%6.3" "V"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_CHANGED "chg"
      LINEAR "%6.3" "m"
      COEFFS_LINEAR 1 0
    /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_SAME
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_REMOVED
      FNC_VALUES 1 SBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_CHANGED
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_TAB CT_SAME "same"
      TAB_NOINTP 2
      0 10
      1 20
    /end COMPU_TAB
    /begin COMPU_TAB CT_REMOVED "rem"
      TAB_NOINTP 1
      0 5
    /end COMPU_TAB
    /begin COMPU_TAB CT_CHANGED "chg"
      TAB_NOINTP 2
      0 10
      1 20
    /end COMPU_TAB
    /begin MEASUREMENT DUMMY "d" UBYTE CM_SAME 1 0 0 255
      ECU_ADDRESS 0x80000010
    /end MEASUREMENT
    """,
    )
    blk_b = _write_a2l(
        tmp_path / "blk_b.a2l",
        """
    /begin MOD_PAR "mp"
      /begin MEMORY_SEGMENT MS_SAME "same" DATA FLASH INTERN 0x80000000 0x1000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT MS_ADDED "add" DATA RAM INTERN 0x80003000 0x2000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT MS_CHANGED "chg" DATA FLASH INTERN 0x80002000 0x2000 -1 -1 -1 -1 -1
      /end MEMORY_SEGMENT
      /begin MEMORY_SEGMENT
      /end MEMORY_SEGMENT
    /end MOD_PAR
    /begin COMPU_METHOD CM_SAME "same"
      IDENTICAL "%6.3" "rpm"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_ADDED "add"
      IDENTICAL "%6.3" "A"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_CHANGED "chg"
      LINEAR "%6.3" "km"
      COEFFS_LINEAR 2 5
    /end COMPU_METHOD
    /begin RECORD_LAYOUT RL_SAME
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_ADDED
      FNC_VALUES 1 ULONG COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_CHANGED
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_TAB CT_SAME "same"
      TAB_NOINTP 2
      0 10
      1 20
    /end COMPU_TAB
    /begin COMPU_TAB CT_ADDED "add"
      TAB_NOINTP 1
      0 42
    /end COMPU_TAB
    /begin COMPU_TAB CT_CHANGED "chg"
      TAB_NOINTP 2
      0 10
      1 99
    /end COMPU_TAB
    /begin MEASUREMENT DUMMY "d" UBYTE CM_SAME 1 0 0 255
      ECU_ADDRESS 0x80000010
    /end MEASUREMENT
    """,
    )

    res_syn = svc.compare_a2l_files(blk_a, blk_b, base_dir=tmp_path)
    assert res_syn.refused is False

    expected_triples = {
        ("COMPU_METHOD", "CM_ADDED", "added"),
        ("COMPU_METHOD", "CM_REMOVED", "removed"),
        ("COMPU_METHOD", "CM_CHANGED", "changed"),
        ("RECORD_LAYOUT", "RL_ADDED", "added"),
        ("RECORD_LAYOUT", "RL_REMOVED", "removed"),
        ("RECORD_LAYOUT", "RL_CHANGED", "changed"),
        ("COMPU_TAB", "CT_ADDED", "added"),
        ("COMPU_TAB", "CT_REMOVED", "removed"),
        ("COMPU_TAB", "CT_CHANGED", "changed"),
        ("MEMORY_SEGMENT", "MS_ADDED", "added"),
        ("MEMORY_SEGMENT", "MS_REMOVED", "removed"),
        ("MEMORY_SEGMENT", "MS_CHANGED", "changed"),
    }
    actual_triples = {(b.block_type, b.name, b.status) for b in res_syn.block_diffs}
    assert actual_triples == expected_triples

    for b in res_syn.block_diffs:
        assert b.name is not None and b.name != ""
        if b.status == "added":
            assert b.summary_b and b.summary_a in {"", "-"}
        elif b.status == "removed":
            assert b.summary_a and b.summary_b in {"", "-"}
        elif b.status == "changed":
            assert b.summary_a and b.summary_b and b.summary_a != b.summary_b


# ---------------------------------------------------------------------------
# 4. R-A2L-CMP.7 — Duplicate symbol names on both sides
# ---------------------------------------------------------------------------


def test_r_a2l_cmp_7_duplicate_symbol_names_both_sides(tmp_path: Path) -> None:
    """R-A2L-CMP.7: Duplicate symbol names on side A and side B are recorded in
    a2l_a.duplicate_names / a2l_b.duplicate_names and surfaced in diagnostics.
    """
    svc = _load_a2l_compare()

    dup_a = _write_a2l(
        tmp_path / "dup_a.a2l",
        """
    /begin COMPU_METHOD CM_D "id"
      IDENTICAL "%6.3" ""
    /end COMPU_METHOD
    /begin MEASUREMENT DUP_ONLY_A "first" UBYTE CM_D 1 0 0 255
      ECU_ADDRESS 0x1000
    /end MEASUREMENT
    /begin MEASUREMENT DUP_ONLY_A "second" UBYTE CM_D 1 0 0 255
      ECU_ADDRESS 0x1010
    /end MEASUREMENT
    /begin MEASUREMENT COMMON_SYM "ok" UBYTE CM_D 1 0 0 255
      ECU_ADDRESS 0x1020
    /end MEASUREMENT
    """,
    )
    dup_b = _write_a2l(
        tmp_path / "dup_b.a2l",
        """
    /begin RECORD_LAYOUT RL_D
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_D "id"
      IDENTICAL "%6.3" ""
    /end COMPU_METHOD
    /begin CHARACTERISTIC DUP_ONLY_B "first" VALUE 0x2000 RL_D 0 CM_D 0 255
    /end CHARACTERISTIC
    /begin CHARACTERISTIC DUP_ONLY_B "second" VALUE 0x2010 RL_D 0 CM_D 0 255
    /end CHARACTERISTIC
    /begin MEASUREMENT COMMON_SYM "ok" UBYTE CM_D 1 0 0 255
      ECU_ADDRESS 0x1020
    /end MEASUREMENT
    """,
    )

    res = svc.compare_a2l_files(dup_a, dup_b, base_dir=tmp_path)
    assert res.refused is False
    assert res.a2l_a.duplicate_names == ("DUP_ONLY_A",)
    assert res.a2l_b.duplicate_names == ("DUP_ONLY_B",)
    assert any("DUP_ONLY_A" in msg for msg in res.diagnostics)
    assert any("DUP_ONLY_B" in msg for msg in res.diagnostics)


# ---------------------------------------------------------------------------
# 5. R-A2L-CMP.8 — Invalid inputs, pre-read size cap, symlinks, parser isolation
# ---------------------------------------------------------------------------


def test_r_a2l_cmp_8_refuses_invalid_inputs_and_enforces_preread_cap(tmp_path: Path) -> None:
    """R-A2L-CMP.8: Missing path, directory, non-regular file (/dev/zero), oversized file
    (without invoking parser), exact max_bytes boundary allowed, max_bytes <= 0 refused,
    symlink guards, same-file refusal, raising parser, and silent UTF-16/NUL fatal parse.
    """
    svc = _load_a2l_compare()
    assert svc.DEFAULT_A2L_MAX_BYTES == 256 * 1024 * 1024

    valid_a = _write_a2l(
        tmp_path / "valid_a.a2l",
        """
    /begin COMPU_METHOD CM_V "id"
      IDENTICAL "%6.3" ""
    /end COMPU_METHOD
    /begin MEASUREMENT SIG_A "a" UBYTE CM_V 1 0 0 255
      ECU_ADDRESS 0x1000
    /end MEASUREMENT
    """,
    )
    valid_b = _write_a2l(
        tmp_path / "valid_b.a2l",
        """
    /begin COMPU_METHOD CM_V "id"
      IDENTICAL "%6.3" ""
    /end COMPU_METHOD
    /begin MEASUREMENT SIG_A "b" UBYTE CM_V 1 0 0 255
      ECU_ADDRESS 0x1010
    /end MEASUREMENT
    """,
    )

    calls: List[Path] = []

    def spy_parser(path: Path) -> Dict[str, Any]:
        calls.append(path)
        return parse_a2l_file(path)

    # 1. Missing file (side B and side A) — pre-read refusal, parser never called
    r_miss_b = svc.compare_a2l_files(valid_a, tmp_path / "missing.a2l", base_dir=tmp_path, parser=spy_parser)
    assert r_miss_b.refused is True and r_miss_b.diagnostics and r_miss_b.refusal_reason
    r_miss_a = svc.compare_a2l_files(tmp_path / "missing.a2l", valid_b, base_dir=tmp_path, parser=spy_parser)
    assert r_miss_a.refused is True and r_miss_a.diagnostics
    assert calls == []

    # 2. Directory path — pre-read refusal
    r_dir = svc.compare_a2l_files(tmp_path, valid_b, base_dir=tmp_path, parser=spy_parser)
    assert r_dir.refused is True and r_dir.diagnostics
    assert calls == []

    # 3. Non-regular file (/dev/zero on POSIX, or FIFO fallback) — pre-read S_ISREG refusal
    dev_zero = Path("/dev/zero")
    if dev_zero.exists():
        non_regular = dev_zero
    else:
        non_regular = tmp_path / "pipe.a2l"
        os.mkfifo(non_regular)
    r_nonreg = svc.compare_a2l_files(non_regular, valid_b, base_dir=tmp_path, parser=spy_parser)
    assert r_nonreg.refused is True and r_nonreg.diagnostics
    assert calls == []

    # 4. Embedded NUL byte in path — clean refusal without ValueError
    r_nul = svc.compare_a2l_files("bad\x00.a2l", valid_b, base_dir=tmp_path, parser=spy_parser)
    assert r_nul.refused is True and r_nul.diagnostics
    assert calls == []

    # 5. st_size > max_bytes — refused BEFORE calling parser
    size_b = valid_b.stat().st_size
    r_big = svc.compare_a2l_files(
        valid_a,
        valid_b,
        base_dir=tmp_path,
        max_bytes=size_b - 1,
        parser=spy_parser,
    )
    assert r_big.refused is True and r_big.diagnostics
    assert calls == []

    # 6. max_bytes <= 0 — invalid cap refused BEFORE calling parser
    for bad_cap in (0, -1):
        r_bad_cap = svc.compare_a2l_files(
            valid_a,
            valid_b,
            base_dir=tmp_path,
            max_bytes=bad_cap,
            parser=spy_parser,
        )
        assert r_bad_cap.refused is True and r_bad_cap.diagnostics
    assert calls == []

    # 7. Same canonical file — refused BEFORE calling parser
    r_same = svc.compare_a2l_files(valid_a, valid_a, base_dir=tmp_path, parser=spy_parser)
    assert r_same.refused is True
    assert any("same" in d.lower() for d in r_same.diagnostics)
    assert calls == []

    # 8. Symlinks: broken symlink & same-file symlink refused; distinct regular symlink allowed
    broken_link = tmp_path / "broken_link.a2l"
    broken_link.symlink_to(tmp_path / "no_target.a2l")
    r_broken_link = svc.compare_a2l_files(valid_a, broken_link, base_dir=tmp_path, parser=spy_parser)
    assert r_broken_link.refused is True and calls == []

    same_link = tmp_path / "same_link.a2l"
    same_link.symlink_to(valid_a)
    r_same_link = svc.compare_a2l_files(valid_a, same_link, base_dir=tmp_path, parser=spy_parser)
    assert r_same_link.refused is True and calls == []

    distinct_link = tmp_path / "distinct_b_link.a2l"
    distinct_link.symlink_to(valid_b)
    r_ok_link = svc.compare_a2l_files(valid_a, distinct_link, base_dir=tmp_path)
    assert r_ok_link.refused is False

    # 9. st_size == max_bytes exact boundary ALLOWED
    exact_cap = max(valid_a.stat().st_size, valid_b.stat().st_size)
    r_exact = svc.compare_a2l_files(valid_a, valid_b, base_dir=tmp_path, max_bytes=exact_cap)
    assert r_exact.refused is False

    # 10. allow_same_file=True permits identical paths
    r_allow_same = svc.compare_a2l_files(valid_a, valid_a, base_dir=tmp_path, allow_same_file=True)
    assert r_allow_same.refused is False

    # 11. Raising parser isolated into refused result
    def boom_parser(_path: Path) -> Dict[str, Any]:
        raise RuntimeError("corrupt a2l stream")

    r_boom = svc.compare_a2l_files(valid_a, valid_b, base_dir=tmp_path, parser=boom_parser)
    assert r_boom.refused is True
    assert any("corrupt a2l stream" in d for d in r_boom.diagnostics)

    # 12. Silent UTF-16 / NUL fatal parse refused even though parse_a2l_file does not raise
    utf16_b = tmp_path / "utf16.a2l"
    utf16_b.write_bytes(
        'ASAP2_VERSION 1 71\n/begin PROJECT P "p"\n/end PROJECT\n'.encode("utf-16")
    )
    r_utf16 = svc.compare_a2l_files(valid_a, utf16_b, base_dir=tmp_path)
    assert r_utf16.refused is True
    assert r_utf16.diagnostics
    assert r_utf16.errors_b


# ---------------------------------------------------------------------------
# 6. R-A2L-CMP.9 — Complete MD & HTML reports, atomic writes, -01 counters, listing
# ---------------------------------------------------------------------------


def test_r_a2l_cmp_9_reports_complete_no_overwrite_and_listing(tmp_path: Path) -> None:
    """R-A2L-CMP.9: 120-symbol A2L diff + block diffs written completely without truncation
    to MD & HTML, atomic writes (0 .part files), -01 non-overwrite counters (checking symlinks),
    explicit dest_input, newest-first listing, and zero <script>/external URLs in HTML.
    """
    svc = _load_a2l_compare()
    rep = _load_report_service()

    syms_a: List[str] = [
        '/begin COMPU_METHOD CM_BASE "base"\n  IDENTICAL "%6.3" "rpm"\n/end COMPU_METHOD'
    ]
    syms_b: List[str] = [
        '/begin COMPU_METHOD CM_BASE "base"\n  IDENTICAL "%6.3" "rpm"\n/end COMPU_METHOD',
        '/begin COMPU_METHOD CM_ADDED_REP "added"\n  LINEAR "%6.3" "Nm"\n  COEFFS_LINEAR 2 0\n/end COMPU_METHOD',
        '/begin MOD_PAR "mp"\n  /begin MEMORY_SEGMENT SEG_ADDED_REP "seg" DATA FLASH INTERN 0x80010000 0x1000 -1 -1 -1 -1 -1\n  /end MEMORY_SEGMENT\n/end MOD_PAR',
    ]
    for i in range(120):
        addr_a = 0x80000000 + i * 4
        addr_b = addr_a + (0x10 if i < 20 else 0)
        upper_b = 200 if 20 <= i < 30 else 100
        syms_a.append(
            f'/begin MEASUREMENT SYM_{i:04d} "d"\n'
            f"  UWORD CM_BASE 1 0 0 100\n"
            f"  ECU_ADDRESS 0x{addr_a:08X}\n"
            f"/end MEASUREMENT"
        )
        syms_b.append(
            f'/begin MEASUREMENT SYM_{i:04d} "d"\n'
            f"  UWORD CM_BASE 1 0 0 {upper_b}\n"
            f"  ECU_ADDRESS 0x{addr_b:08X}\n"
            f"/end MEASUREMENT"
        )

    a2l_a = _write_a2l(tmp_path / "rep_a.a2l", "\n".join(syms_a))
    a2l_b = _write_a2l(tmp_path / "rep_b.a2l", "\n".join(syms_b))
    res = svc.compare_a2l_files(a2l_a, a2l_b, base_dir=tmp_path)
    assert res.refused is False
    assert len(res.rows) == 120
    assert len(res.block_diffs) >= 2

    proj_dir = tmp_path / "proj"
    proj_dir.mkdir()
    reports_dir = proj_dir / "reports"

    out_md_1 = rep.generate_a2l_diff_report(res, project_dir=proj_dir, clock=_fixed_clock)
    out_md_2 = rep.generate_a2l_diff_report(res, project_dir=proj_dir, clock=_fixed_clock)
    out_html_1 = rep.generate_a2l_diff_report_html(res, project_dir=proj_dir, clock=_fixed_clock)
    out_html_2 = rep.generate_a2l_diff_report_html(res, project_dir=proj_dir, clock=_fixed_clock)

    for out in (out_md_1, out_md_2, out_html_1, out_html_2):
        assert out.refused is False
        assert out.path is not None and out.path.is_file()

    assert rep.A2L_DIFF_REPORT_MD_REGEX.match(out_md_1.path.name)
    assert out_md_2.path.name.endswith("-01-a2l-diff-report.md")
    assert rep.A2L_DIFF_REPORT_HTML_REGEX.match(out_html_1.path.name)
    assert out_html_2.path.name.endswith("-01-a2l-diff-report.html")
    assert out_md_1.path != out_md_2.path
    assert out_html_1.path != out_html_2.path

    # Symlink guard in -NN non-overwrite counter & report listing
    slot_02 = reports_dir / out_md_1.path.name.replace(
        "-a2l-diff-report.md", "-02-a2l-diff-report.md"
    )
    slot_02.symlink_to(tmp_path / "dangling_target.md")
    out_md_3 = rep.generate_a2l_diff_report(res, project_dir=proj_dir, clock=_fixed_clock)
    assert out_md_3.refused is False and out_md_3.path is not None
    assert out_md_3.path.name.endswith("-03-a2l-diff-report.md")
    assert slot_02.is_symlink()

    # Zero leftover .part files
    assert [p for p in reports_dir.iterdir() if ".part" in p.name] == []

    # Newest-first listing with numeric -NN tie-break and symlink exclusion
    listed = rep.list_a2l_diff_reports(reports_dir)
    assert listed == [out_md_3.path, out_md_2.path, out_md_1.path]

    # Explicit dest_input works when project_dir is None
    explicit_dir = tmp_path / "explicit_exports"
    explicit_dir.mkdir()
    out_exp_md = rep.generate_a2l_diff_report(
        res, project_dir=None, dest_input=str(explicit_dir), clock=_fixed_clock
    )
    out_exp_html = rep.generate_a2l_diff_report_html(
        res, project_dir=None, dest_input=str(explicit_dir), clock=_fixed_clock
    )
    assert out_exp_md.refused is False and out_exp_md.path is not None
    assert out_exp_md.path.parent == explicit_dir
    assert out_exp_html.refused is False and out_exp_html.path is not None
    assert out_exp_html.path.parent == explicit_dir
    assert [p for p in explicit_dir.iterdir() if ".part" in p.name] == []

    # Completeness: all 120 symbols + changed_fields + block diffs rendered without truncation
    md_text = out_md_1.path.read_text(encoding="utf-8")
    html_text = out_html_1.path.read_text(encoding="utf-8")
    for i in range(120):
        assert md_safe(f"SYM_{i:04d}", limit=240) in md_text
        assert f"SYM_{i:04d}" in html_text
    assert "TRUNCATED" not in md_text
    assert TRUNCATION_MARKER not in md_text

    # changed_fields and signed offset rendered in both formats
    assert "+0x10" in md_text and "+0x10" in html_text
    assert "upper\\_limit" in md_text and "200" in md_text
    assert "upper_limit" in html_text and "200" in html_text

    # Block diffs rendered in both formats
    assert "CM\\_ADDED\\_REP" in md_text and "SEG\\_ADDED\\_REP" in md_text
    assert "CM_ADDED_REP" in html_text and "SEG_ADDED_REP" in html_text

    # Self-contained HTML: zero <script> and zero external URLs
    assert "<!doctype html>" in html_text.lower()
    assert "<script" not in html_text.lower()
    assert "http://" not in html_text.lower()
    assert "https://" not in html_text.lower()


# ---------------------------------------------------------------------------
# 7. R-A2L-CMP.10 — Refuse invalid destinations and refused comparison
# ---------------------------------------------------------------------------


def test_r_a2l_cmp_10_reports_refuse_invalid_dest_and_refused_compare(tmp_path: Path) -> None:
    """R-A2L-CMP.10: Empty dest, missing dest, regular-file dest, NUL-byte dest, and refused
    comparison are all refused across both MD and HTML report writers with zero files written.
    """
    svc = _load_a2l_compare()
    rep = _load_report_service()

    a2l_a = _write_a2l(
        tmp_path / "a.a2l",
        '/begin COMPU_METHOD CM "id"\n  IDENTICAL "%6.3" ""\n/end COMPU_METHOD\n'
        '/begin MEASUREMENT X "a" UBYTE CM 1 0 0 10\n  ECU_ADDRESS 0x100\n/end MEASUREMENT',
    )
    a2l_b = _write_a2l(
        tmp_path / "b.a2l",
        '/begin COMPU_METHOD CM "id"\n  IDENTICAL "%6.3" ""\n/end COMPU_METHOD\n'
        '/begin MEASUREMENT X "b" UBYTE CM 1 0 0 20\n  ECU_ADDRESS 0x110\n/end MEASUREMENT',
    )
    valid_res = svc.compare_a2l_files(a2l_a, a2l_b, base_dir=tmp_path)
    assert valid_res.refused is False

    refused_res = svc.compare_a2l_files(a2l_a, a2l_a, base_dir=tmp_path)
    assert refused_res.refused is True

    missing_dir = tmp_path / "no_such_dest"
    original_file_bytes = a2l_a.read_bytes()

    for writer in (rep.generate_a2l_diff_report, rep.generate_a2l_diff_report_html):
        # 1. Empty dest without project
        out_empty = writer(valid_res, project_dir=None, dest_input="", clock=_fixed_clock)
        assert out_empty.refused is True and out_empty.path is None

        # 2. Non-existent dest without project
        out_missing = writer(
            valid_res, project_dir=None, dest_input=str(missing_dir), clock=_fixed_clock
        )
        assert out_missing.refused is True and out_missing.path is None
        assert not missing_dir.exists()

        # 3. Regular-file dest without project
        out_file = writer(valid_res, project_dir=None, dest_input=str(a2l_a), clock=_fixed_clock)
        assert out_file.refused is True and out_file.path is None
        assert a2l_a.read_bytes() == original_file_bytes

        # 4. NUL-byte dest without project (must not raise ValueError/OSError)
        out_nul = writer(valid_res, project_dir=None, dest_input="bad\x00dir", clock=_fixed_clock)
        assert out_nul.refused is True and out_nul.path is None

        # 5. Refused comparison even with a valid project_dir writes nothing
        proj_dir = tmp_path / f"proj_{writer.__name__}"
        proj_dir.mkdir()
        out_refused = writer(refused_res, project_dir=proj_dir, clock=_fixed_clock)
        assert out_refused.refused is True and out_refused.path is None
        reports_subdir = proj_dir / "reports"
        assert not reports_subdir.exists() or list(reports_subdir.iterdir()) == []


# ---------------------------------------------------------------------------
# 8. R-A2L-CMP.11 — Escape & normalise hostile payloads across all 4 surfaces
# ---------------------------------------------------------------------------


def test_r_a2l_cmp_11_reports_escape_and_normalise_hostile_payloads(tmp_path: Path) -> None:
    """R-A2L-CMP.11: Hostile payload '<script>alert(1)</script>|[x](http://e)```\\u202e\\u200b'
    in quoted symbol name, description, unit, AND block line is escaped and normalised across
    Markdown (Mode A md_safe in table cells) and HTML reports with intact Markdown table rows.
    """
    svc = _load_a2l_compare()
    rep = _load_report_service()

    hostile = "<script>alert(1)</script>|[x](http://e)```\u202e\u200b"

    a2l_a = _write_a2l(
        tmp_path / "hostile_a.a2l",
        f"""
    /begin COMPU_METHOD CM_OK "ok"
      IDENTICAL "%6.3" "rpm"
    /end COMPU_METHOD
    /begin MEASUREMENT "{hostile}" "sym desc"
      UWORD CM_OK 1 0 0 100
      ECU_ADDRESS 0x1000
    /end MEASUREMENT
    /begin MEASUREMENT DESC_HOSTILE "safe desc"
      UWORD CM_OK 1 0 0 100
      ECU_ADDRESS 0x1020
    /end MEASUREMENT
    /begin MEASUREMENT UNIT_HOSTILE "unit desc"
      UWORD CM_OK 1 0 0 100
      ECU_ADDRESS 0x1030
      UNIT "rpm"
    /end MEASUREMENT
    """,
    )
    a2l_b = _write_a2l(
        tmp_path / "hostile_b.a2l",
        f"""
    /begin COMPU_METHOD CM_OK "ok"
      IDENTICAL "%6.3" "rpm"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_HOSTILE_BLK "{hostile}"
      RAT_FUNC "%6.3" "{hostile}"
      COEFFS 0 1 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_VTAB CT_HOSTILE_BLK "vtab"
      TAB_VERB 1
      0 "{hostile}"
    /end COMPU_VTAB
    /begin MEASUREMENT "{hostile}" "sym desc"
      UWORD CM_OK 1 0 0 100
      ECU_ADDRESS 0x1010
    /end MEASUREMENT
    /begin MEASUREMENT DESC_HOSTILE "{hostile}"
      UWORD CM_OK 1 0 0 100
      ECU_ADDRESS 0x1020
    /end MEASUREMENT
    /begin MEASUREMENT UNIT_HOSTILE "unit desc"
      UWORD CM_OK 1 0 0 100
      ECU_ADDRESS 0x1030
      UNIT "{hostile}"
    /end MEASUREMENT
    """,
    )

    res = svc.compare_a2l_files(a2l_a, a2l_b, base_dir=tmp_path)
    assert res.refused is False

    # Preconditions: hostile payload actually reached all 4 surfaces of A2lCompareResult
    by_name = {r.name: r for r in res.rows}
    assert hostile in by_name
    assert any(after == hostile for _f, _b, after in by_name["DESC_HOSTILE"].changed_fields)
    assert any(after == hostile for _f, _b, after in by_name["UNIT_HOSTILE"].changed_fields)
    assert any(hostile in (b.summary_a + b.summary_b + b.name) for b in res.block_diffs)

    proj_dir = tmp_path / "hostile_proj"
    proj_dir.mkdir()
    out_md = rep.generate_a2l_diff_report(res, project_dir=proj_dir, clock=_fixed_clock)
    out_html = rep.generate_a2l_diff_report_html(res, project_dir=proj_dir, clock=_fixed_clock)
    assert out_md.refused is False and out_md.path is not None
    assert out_html.refused is False and out_html.path is not None

    md_text = out_md.path.read_text(encoding="utf-8")
    html_text = out_html.path.read_text(encoding="utf-8")

    # HTML safety: zero raw <script>, zero BiDi/ZWSP, escaped entities across all 4 surfaces
    assert "<script" not in html_text.lower()
    assert "\u202e" not in html_text
    assert "\u200b" not in html_text
    expected_html_payload = html.escape(_normalise(hostile), quote=True)
    assert expected_html_payload in html_text
    assert html_text.count("&lt;script&gt;alert(1)&lt;/script&gt;") >= 4

    # Markdown safety: zero unescaped <script>, BiDi/ZWSP, raw link/URL; escaped Mode-A across all 4 surfaces
    assert re.search(r"(?<!\\)<script", md_text, re.I) is None
    assert "\u202e" not in md_text
    assert "\u200b" not in md_text
    assert "[x](http://e)" not in md_text
    assert "http://e" not in md_text
    expected_md_payload = md_safe(hostile, limit=240)
    assert expected_md_payload in md_text
    assert md_text.count(r"\<script\>alert(1)\<\/script\>") >= 4

    # Markdown table row pipe safety: every row in every table preserves its header's exact column count
    tables: List[List[str]] = []
    current_table: List[str] = []
    for line in md_text.splitlines():
        if line.startswith("|"):
            current_table.append(line)
        elif current_table:
            tables.append(current_table)
            current_table = []
    if current_table:
        tables.append(current_table)

    assert len(tables) >= 2  # at least symbol table + block diffs table
    for table in tables:
        header_pipes = len(_UNESCAPED_PIPE_RE.findall(table[0]))
        assert header_pipes >= 3
        for row_line in table[1:]:
            assert len(_UNESCAPED_PIPE_RE.findall(row_line)) == header_pipes


def test_r_rpt_theme_21_a2l_html_calm_dark_risk_filter_and_safety(tmp_path: Path) -> None:
    """R-RPT-THEME.21: A2L HTML renders Calm Dark + print CSS, KPIs, SVG risk bar, CSS filter, fail-closed breaking."""
    from dataclasses import replace as dc_replace
    from s19_app.tui.services import a2l_compare_service as svc
    from s19_app.tui.services import artifact_diff_report_service as rep
    from s19_app.tui.services.a2l_compare_service import A2lCompareResult, A2lCompareRow, A2lFileRef
    from s19_app.version import __version__

    a2l_a = _write_a2l(
        tmp_path / "a21_a.a2l",
        """
        /begin MEASUREMENT M_BRK "d"
          UBYTE CM_OK 1 0 0 100
          ECU_ADDRESS 0x1000
        /end MEASUREMENT
        /begin MEASUREMENT M_ADDR "d"
          UWORD CM_OK 1 0 0 100
          ECU_ADDRESS 0x1010
        /end MEASUREMENT
        /begin MEASUREMENT M_SAME "d"
          UWORD CM_OK 1 0 0 100
          ECU_ADDRESS 0x1020
        /end MEASUREMENT
        """,
    )
    a2l_b = _write_a2l(
        tmp_path / "a21_b.a2l",
        """
        /begin MEASUREMENT M_BRK "d"
          UWORD CM_OK 1 0 0 100
          ECU_ADDRESS 0x1000
        /end MEASUREMENT
        /begin MEASUREMENT M_ADDR "d"
          UWORD CM_OK 1 0 0 100
          ECU_ADDRESS 0x1018
        /end MEASUREMENT
        /begin MEASUREMENT M_SAME "d"
          UWORD CM_OK 1 0 0 100
          ECU_ADDRESS 0x1020
        /end MEASUREMENT
        """,
    )
    res = svc.compare_a2l_files(a2l_a, a2l_b, base_dir=tmp_path)
    proj = tmp_path / "proj21"
    proj.mkdir()
    out = rep.generate_a2l_diff_report_html(res, project_dir=proj, clock=_fixed_clock)
    assert not out.refused and out.path is not None
    html_text = out.path.read_text(encoding="utf-8")

    assert "#0a0e1b" in html_text
    assert "@media print" in html_text
    assert "#ffffff" in html_text and "#0f172a" in html_text
    assert "#98a9c8" not in html_text.lower()
    assert '<header class="report-header">' in html_text
    assert '<nav class="toc"' in html_text
    assert 'class="prov-grid"' in html_text
    assert html_text.count('class="kpi-card ') == 4
    assert '<svg role="img"' in html_text
    assert "svg-err" in html_text and "svg-shift" in html_text
    assert 'class="pill pill-shift"' in html_text
    assert 'class="filter-group"' in html_text
    for lbl in ("All", "Action Needed", "Breaking", "Removed", "Address", "Limits", "Meta", "Added", "Unchanged"):
        assert lbl in html_text
    assert 'id="flt-a2l-rows-all" checked>' in html_text
    assert '<tr data-status="breaking">' in html_text
    assert '<tr data-status="address">' in html_text
    assert '<tr data-status="unchanged">' in html_text
    assert "No supporting block differences." in html_text
    assert f"Tool version: {__version__}" in html_text
    assert "<script" not in html_text.lower()
    assert "http://" not in html_text.lower() and "https://" not in html_text.lower()

    # Unknown/hostile risk tier fails closed to breaking + normalized counts + supporting block pills & escaping
    from s19_app.tui.services.a2l_compare_service import A2lBlockDiffRow

    hostile_row = A2lCompareRow(
        name="SYM_<x>",
        kind="MEASUREMENT",
        risk_tier='unknown" onclick="alert(1)',
        addr_a=0x1000,
        addr_b=0x1000,
        addr_offset=0,
        changed_fields=(("datatype", "<b>UBYTE</b>", "<script>UWORD</script>"),),
        note="note",
    )
    blk_diffs = (
        A2lBlockDiffRow("COMPU_METHOD", "CM_ADD_<1>", "added", "", "LINEAR <b>x</b>"),
        A2lBlockDiffRow("RECORD_LAYOUT", "RL_CHG", "changed", "UBYTE", "UWORD"),
        A2lBlockDiffRow("MEMORY_SEGMENT", "SEG_REM", "removed", "0x8000", ""),
    )
    hostile_cmp = dc_replace(
        res,
        rows=(hostile_row,),
        block_diffs=blk_diffs,
        counts={"unchanged": 99},
        diagnostics=("<img src=x onerror=1>",),
    )
    hostile_html = rep._render_a2l_html(hostile_cmp, _fixed_clock())
    assert "onclick" not in hostile_html.lower()
    assert "<script" not in hostile_html.lower()
    assert "<img src=x" not in hostile_html.lower()
    assert '<tr data-status="breaking">' in hostile_html
    assert "All (1)" in hostile_html and "Action Needed (1)" in hostile_html and "Breaking (1)" in hostile_html and "Unchanged (0)" in hostile_html
    # Supporting block rows render semantic pills and escaped names/summaries
    blk_sec = hostile_html.split('id="blocks"', 1)[1].split("</section>", 1)[0]
    assert "CM_ADD_&lt;1&gt;" in blk_sec and "LINEAR &lt;b&gt;x&lt;/b&gt;" in blk_sec
    assert 'class="pill pill-ok">added<' in blk_sec
    assert 'class="pill pill-warn">changed<' in blk_sec
    assert 'class="pill pill-err">removed<' in blk_sec
    assert 'class="callout callout-warn"' in hostile_html

    # Empty A2L rows omit filter bar
    empty_meta = A2lFileRef(label="empty.a2l", path=None, total_symbols=0, parse_errors=0)
    empty_cmp = A2lCompareResult(
        a2l_a=empty_meta,
        a2l_b=empty_meta,
        rows=(),
        block_diffs=(),
        counts={},
        diagnostics=(),
        errors_a=(),
        errors_b=(),
        addr_min=None,
        addr_max=None,
        refused=False,
    )
    empty_html = rep._render_a2l_html(empty_cmp, _fixed_clock())
    assert 'class="filter-group"' not in empty_html

