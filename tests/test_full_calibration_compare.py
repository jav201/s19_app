"""Inc 1 tests — Headless Full Calibration Set Compare Engine & Validated Delta Export
(R-FULL-CMP.1..R-FULL-CMP.8)."""
from __future__ import annotations

import ast
import json
import struct
from pathlib import Path

import pytest

from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.changes.io import parse_change_document
from s19_app.tui.services.flow_model import substitute_funnel

REPO_ROOT = Path(__file__).resolve().parents[1]


def _s3(addr: int, data: bytes) -> str:
    body = bytes([len(data) + 5]) + struct.pack(">I", addr) + data
    return "S3" + body.hex().upper() + f"{(~sum(body)) & 0xFF:02X}"


def _ihex_records(blocks: list[tuple[int, bytes]]) -> str:
    lines: list[str] = []
    current_upper = None
    for addr, data in blocks:
        upper = (addr >> 16) & 0xFFFF
        if upper != current_upper:
            rec = bytes([2, 0, 0, 4, (upper >> 8) & 0xFF, upper & 0xFF])
            lines.append(":" + rec.hex().upper() + f"{((-sum(rec)) & 0xFF):02X}")
            current_upper = upper
        off = addr & 0xFFFF
        rec = bytes([len(data), (off >> 8) & 0xFF, off & 0xFF, 0]) + data
        lines.append(":" + rec.hex().upper() + f"{((-sum(rec)) & 0xFF):02X}")
    lines.append(":00000001FF")
    return "\n".join(lines) + "\n"


def _build_two_release_sets(
    tmp_path: Path,
    *,
    shift: int = 0x100,
    breaking_datatype: bool = False,
    trq_b_upper: float = 500.0,
    trq_b_raw: int = 770,  # 385.0 Nm
) -> dict[str, Path]:
    """Build two realistic ECU calibration sets (Set A: eu6_v1, Set B: eu6_v2)
    with S19, Intel HEX, A2L, and MAC artifacts."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    a_base = 0x00800000
    b_base = a_base + shift

    def _make_a2l(
        base: int,
        *,
        fuel_upper: float,
        trq_upper: float,
        include_added: bool,
        include_removed: bool,
        boost_layout: str = "RL_U16",
    ) -> str:
        added_blk = (
            f"""
    /begin CHARACTERISTIC COLD_START_GAIN "Cold Start Gain"
      VALUE 0x{base + 0x0180:08X} RL_F32 0 CM_IDENT 0.0 10.0
    /end CHARACTERISTIC
"""
            if include_added
            else ""
        )
        removed_blk = (
            f"""
    /begin CHARACTERISTIC LEGACY_EGR_VAL "Legacy EGR"
      VALUE 0x{base + 0x0090:08X} RL_U16 0 CM_IDENT 0.0 500.0
    /end CHARACTERISTIC
"""
            if include_removed
            else ""
        )
        return f"""ASAP2_VERSION 1 71
/begin PROJECT ECU_CAL_CMP "Full Calibration Compare Test"
  /begin MODULE ECU_CAL "Cal"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_FIRST
      ALIGNMENT_BYTE 1
      ALIGNMENT_WORD 2
      ALIGNMENT_LONG 4
    /end MOD_COMMON
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_U32
      FNC_VALUES 1 ULONG ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_UBYTE
      FNC_VALUES 1 UBYTE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_F32
      FNC_VALUES 1 FLOAT32_IEEE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_TORQUE "Torque Nm"
      LINEAR "%6.1" "Nm"
      COEFFS_LINEAR 0.5 0.0
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_RPM "RPM"
      LINEAR "%6.0" "rpm"
      COEFFS_LINEAR 10.0 0.0
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_IDENT "Identical"
      IDENTICAL "%6.0" "cnt"
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_MODE "Mode"
      TAB_VERB "%3.0" ""
      COMPU_TAB_REF VT_MODE
    /end COMPU_METHOD
    /begin COMPU_VTAB VT_MODE "Modes" TAB_VERB 2
      0 "OFF"
      1 "ON"
    /end COMPU_VTAB

    /begin CHARACTERISTIC TRQ_MAX_LIM "Torque Limit"
      VALUE 0x{base + 0x0000:08X} RL_U16 0 CM_TORQUE 0.0 {trq_upper:.1f}
    /end CHARACTERISTIC

    /begin CHARACTERISTIC BOOST_GAIN "Boost Gain"
      VALUE 0x{base + 0x0010:08X} {boost_layout} 0 CM_IDENT 0.0 1000.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC IDLE_RPM_TGT "Idle RPM"
      VALUE 0x{base + 0x0020:08X} RL_U16 0 CM_RPM 600.0 1500.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC FUEL_CUT_RPM "Fuel Cut RPM"
      VALUE 0x{base + 0x0030:08X} RL_U16 0 CM_RPM 4000.0 {fuel_upper:.1f}
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_VARIANT_ID "Variant ASCII"
      ASCII 0x{base + 0x0060:08X} RL_UBYTE 0 NO_COMPU_METHOD 0 255
      NUMBER 16
    /end CHARACTERISTIC

    /begin CHARACTERISTIC OP_MODE "Op Mode"
      VALUE 0x{base + 0x0080:08X} RL_UBYTE 0 CM_MODE 0.0 1.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC IGN_BASE_TBL "Ignition Block"
      VAL_BLK 0x{base + 0x00A0:08X} RL_U16 0 CM_IDENT 0.0 1000.0
      NUMBER 4
    /end CHARACTERISTIC

    /begin CHARACTERISTIC IGN_ADV_CURVE "Ignition Advance Curve"
      CURVE 0x{base + 0x0240:08X} RL_U16 0 CM_IDENT 0.0 60.0
      /begin AXIS_DESCR
        FIX_AXIS NO_INPUT_QUANTITY CM_RPM 6 1000.0 6000.0
        FIX_AXIS_PAR_DIST 100 100 6
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC BOOST_MAP_2D "Boost Target Map"
      MAP 0x{base + 0x0200:08X} RL_U16 0 CM_IDENT 0.0 400.0
      /begin AXIS_DESCR
        FIX_AXIS NO_INPUT_QUANTITY CM_IDENT 4 20.0 80.0
        FIX_AXIS_PAR_DIST 20 20 4
      /end AXIS_DESCR
      /begin AXIS_DESCR
        FIX_AXIS NO_INPUT_QUANTITY CM_RPM 4 1000.0 5500.0
        FIX_AXIS_PAR_DIST 100 150 4
      /end AXIS_DESCR
    /end CHARACTERISTIC
{added_blk}{removed_blk}  /end MODULE
/end PROJECT
"""

    a2l_a = tmp_path / "eu6_v1.a2l"
    a2l_b = tmp_path / "eu6_v2.a2l"
    a2l_a.write_text(
        _make_a2l(a_base, fuel_upper=7000.0, trq_upper=500.0, include_added=False, include_removed=True),
        encoding="utf-8",
    )
    a2l_b.write_text(
        _make_a2l(
            b_base,
            fuel_upper=6800.0,
            trq_upper=trq_b_upper,
            include_added=True,
            include_removed=False,
            boost_layout="RL_U32" if breaking_datatype else "RL_U16",
        ),
        encoding="utf-8",
    )

    map_a = [
        120, 140, 160, 180,
        150, 180, 200, 230,
        180, 200, 220, 250,
        195, 215, 230, 260,
    ]
    map_b = [
        120, 140, 170, 195,  # +10, +15
        150, 185, 210, 245,  # +5, +10, +15  (5 cells changed, max abs delta = 15)
        180, 200, 220, 250,
        195, 215, 230, 260,
    ]
    curve_a = [10, 14, 18, 22, 25, 27]
    curve_b = [10, 15, 21, 26, 29, 30]  # 5 pts changed (indices 1..5), max delta = 4

    blocks_a = [
        (a_base + 0x0000, struct.pack(">H", 640)),  # 320.0 Nm
        (a_base + 0x0010, struct.pack(">H", 500)),
        (a_base + 0x0020, struct.pack(">H", 85)),   # 850 rpm
        (a_base + 0x0030, struct.pack(">H", 620)),  # 6200 rpm
        (a_base + 0x0060, b"EU6_V1\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
        (a_base + 0x0080, b"\x00"),  # OFF
        (a_base + 0x0090, struct.pack(">H", 42)),   # LEGACY_EGR_VAL
        (a_base + 0x00A0, struct.pack(">4H", 100, 120, 140, 160)),
        (a_base + 0x0200, struct.pack(">16H", *map_a)),
        (a_base + 0x0240, struct.pack(">6H", *curve_a)),
        (0x00808F00, bytes([0xA1, 0xB2, 0xC3, 0xD4])),  # unattributed span 1 (4 B)
        (0x00808F10, bytes([0x01, 0x02])),              # unattributed span 2 (2 B)
    ]
    boost_b_bytes = struct.pack(">I", 845) if breaking_datatype else struct.pack(">H", 845)
    blocks_b = [
        (b_base + 0x0000, struct.pack(">H", trq_b_raw)),
        (b_base + 0x0010, boost_b_bytes),
        (b_base + 0x0020, struct.pack(">H", 85)),   # 850 rpm (relocated_only!)
        (b_base + 0x0030, struct.pack(">H", 660)),  # 6600 rpm (def_changed + value Δ)
        (b_base + 0x0060, b"EU6_V2\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),
        (b_base + 0x0080, b"\x01"),  # ON
        (b_base + 0x00A0, struct.pack(">4H", 100, 130, 140, 175)),  # 2 of 4 changed
        (b_base + 0x0180, struct.pack(">f", 1.25)),  # COLD_START_GAIN added
        (b_base + 0x0200, struct.pack(">16H", *map_b)),
        (b_base + 0x0240, struct.pack(">6H", *curve_b)),
        (0x00808F00, bytes([0x7E, 0x90, 0x11, 0x4F])),  # unattributed span 1 changed
        (0x00808F10, bytes([0x01, 0x03])),              # unattributed span 2 changed (1 B at 0x808F11)
    ]

    s19_a = tmp_path / "eu6_v1.s19"
    s19_b = tmp_path / "eu6_v2.s19"
    s19_a.write_text(
        "\n".join(["S00600004844521B", *(_s3(a, d) for a, d in blocks_a), "S705008000007A"]) + "\n",
        encoding="utf-8",
    )
    s19_b.write_text(
        "\n".join(["S00600004844521B", *(_s3(a, d) for a, d in blocks_b), "S705008000007A"]) + "\n",
        encoding="utf-8",
    )

    hex_a = tmp_path / "eu6_v1.hex"
    hex_b = tmp_path / "eu6_v2.hex"
    hex_a.write_text(_ihex_records(blocks_a), encoding="utf-8")
    hex_b.write_text(_ihex_records(blocks_b), encoding="utf-8")

    mac_a = tmp_path / "eu6_v1.mac"
    mac_b = tmp_path / "eu6_v2.mac"
    # Note: TRQ_MAX_LIM synced (+shift), BOOST_GAIN drifted (+shift+4!), MAC_ONLY_FLAG moved
    mac_a.write_text(
        f"TRQ_MAX_LIM=0x{a_base + 0x0000:08X}\n"
        f"BOOST_GAIN=0x{a_base + 0x0010:08X}\n"
        f"IDLE_RPM_TGT=0x{a_base + 0x0020:08X}\n"
        f"MAC_ONLY_FLAG=0x00807000\n",
        encoding="utf-8",
    )
    mac_b.write_text(
        f"TRQ_MAX_LIM=0x{b_base + 0x0000:08X}\n"
        f"BOOST_GAIN=0x{b_base + 0x0014:08X}\n"
        f"IDLE_RPM_TGT=0x{b_base + 0x0020:08X}\n"
        f"MAC_ONLY_FLAG=0x00807020\n",
        encoding="utf-8",
    )
    return {
        "s19_a": s19_a,
        "s19_b": s19_b,
        "hex_a": hex_a,
        "hex_b": hex_b,
        "a2l_a": a2l_a,
        "a2l_b": a2l_b,
        "mac_a": mac_a,
        "mac_b": mac_b,
    }


def test_r_full_cmp_1_paired_set_assembly_s19_hex_and_refusals(tmp_path: Path) -> None:
    """R-FULL-CMP.1: Supports S19+A2L+MAC, Intel HEX+A2L, same-A2L different-S19,
    SHA-256 provenance, and fail-closed refusals on missing/invalid artifacts."""
    from s19_app.tui.services import full_calibration_compare_service as svc

    fx = _build_two_release_sets(tmp_path)

    # (a) S19 + A2L + MAC succeeds with SHA-256 provenance digests
    res = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(fx["s19_a"], fx["a2l_a"], fx["mac_a"], label="eu6_v1"),
        svc.CalibrationSetSpec(fx["s19_b"], fx["a2l_b"], fx["mac_b"], label="eu6_v2"),
        base_dir=tmp_path,
    )
    assert not res.refused, res.diagnostics
    assert len(res.set_a.image_sha256) == 64
    assert len(res.set_b.image_sha256) == 64
    assert res.set_a.image_sha256 != res.set_b.image_sha256
    assert len(res.set_a.a2l_sha256) == 64
    assert res.set_a.mac_label == "eu6_v1.mac"

    # (b) Intel HEX + A2L (no MAC) succeeds cleanly
    res_hex = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(fx["hex_a"], fx["a2l_a"]),
        svc.CalibrationSetSpec(fx["hex_b"], fx["a2l_b"]),
        base_dir=tmp_path,
    )
    assert not res_hex.refused, res_hex.diagnostics
    by_sym = {r.symbol: r for r in res_hex.rows}
    assert by_sym["TRQ_MAX_LIM"].status == svc.FULL_CMP_VAL_CHANGED

    # (c) Same A2L shared across two distinct S19 dumps works cleanly (shift=0)
    fx_same = _build_two_release_sets(tmp_path / "same_a2l", shift=0)
    res_same = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(fx_same["s19_a"], fx_same["a2l_a"]),
        svc.CalibrationSetSpec(fx_same["s19_b"], fx_same["a2l_a"]),
        base_dir=tmp_path / "same_a2l",
    )
    assert not res_same.refused, res_same.diagnostics

    # (d) Missing image or unreadable A2L refuses fail-closed
    bad_img = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(tmp_path / "ghost.s19", fx["a2l_a"]),
        svc.CalibrationSetSpec(fx["s19_b"], fx["a2l_b"]),
        base_dir=tmp_path,
    )
    assert bad_img.refused is True and bad_img.diagnostics

    bad_a2l = tmp_path / "broken.a2l"
    bad_a2l.write_text("NOT_AN_A2L_FILE\n", encoding="utf-8")
    res_bad_a2l = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(fx["s19_a"], bad_a2l),
        svc.CalibrationSetSpec(fx["s19_b"], fx["a2l_b"]),
        base_dir=tmp_path,
    )
    assert res_bad_a2l.refused is True and res_bad_a2l.diagnostics


def test_r_full_cmp_2_relocation_aware_scalar_enum_ascii_value_diff(tmp_path: Path) -> None:
    """R-FULL-CMP.2: Relocated symbols decode via their own A2L; identical relocated
    values classify as relocated_only; changed values populate 4-base & addr_offset."""
    from s19_app.tui.services import full_calibration_compare_service as svc

    fx = _build_two_release_sets(tmp_path)
    res = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(fx["s19_a"], fx["a2l_a"]),
        svc.CalibrationSetSpec(fx["s19_b"], fx["a2l_b"]),
        base_dir=tmp_path,
    )
    assert not res.refused
    by_sym = {r.symbol: r for r in res.rows}

    trq = by_sym["TRQ_MAX_LIM"]
    assert trq.status == svc.FULL_CMP_VAL_CHANGED
    assert trq.addr_a == 0x00800000 and trq.addr_b == 0x00800100
    assert trq.addr_offset == 0x100
    assert "320" in trq.phys_a and "385" in trq.phys_b
    assert trq.dec_a == "640" and trq.dec_b == "770"
    assert trq.hex_a == "02 80" and trq.hex_b == "03 02"
    assert trq.delta_value == pytest.approx(65.0)
    assert trq.in_limits_b is True

    idle = by_sym["IDLE_RPM_TGT"]
    assert idle.status == svc.FULL_CMP_RELOCATED_ONLY
    assert idle.addr_offset == 0x100
    assert idle.hex_a == idle.hex_b == "00 55"

    asc = by_sym["CAL_VARIANT_ID"]
    assert asc.status == svc.FULL_CMP_VAL_CHANGED
    assert "EU6_V1" in asc.utf_a and "EU6_V2" in asc.utf_b

    enum_row = by_sym["OP_MODE"]
    assert enum_row.status == svc.FULL_CMP_VAL_CHANGED
    assert "OFF" in enum_row.phys_a and "ON" in enum_row.phys_b

    assert by_sym["COLD_START_GAIN"].status == svc.FULL_CMP_ADDED
    assert by_sym["LEGACY_EGR_VAL"].status == svc.FULL_CMP_REMOVED


def test_r_full_cmp_3_multi_element_val_blk_curve_and_map_deltas(tmp_path: Path) -> None:
    """R-FULL-CMP.3: VAL_BLK, 1D CURVE, and 2D MAP compute exact changed_cells,
    total_cells, max_abs_delta, and structured MultiElementDelta payloads."""
    from s19_app.tui.services import full_calibration_compare_service as svc

    fx = _build_two_release_sets(tmp_path)
    res = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(fx["s19_a"], fx["a2l_a"]),
        svc.CalibrationSetSpec(fx["s19_b"], fx["a2l_b"]),
        base_dir=tmp_path,
    )
    by_sym = {r.symbol: r for r in res.rows}

    vblk = by_sym["IGN_BASE_TBL"]
    assert vblk.status == svc.FULL_CMP_VAL_CHANGED
    assert vblk.multi is not None
    assert vblk.multi.changed_cells == 2 and vblk.multi.total_cells == 4
    assert vblk.multi.max_abs_delta == pytest.approx(15.0)

    crv = by_sym["IGN_ADV_CURVE"]
    assert crv.status == svc.FULL_CMP_VAL_CHANGED
    assert crv.multi is not None
    assert crv.multi.changed_cells == 5 and crv.multi.total_cells == 6
    assert crv.multi.max_abs_delta == pytest.approx(4.0)
    assert len(crv.multi.x_axis_b) == 6 and len(crv.multi.values_a) == 6 and len(crv.multi.values_b) == 6

    mp = by_sym["BOOST_MAP_2D"]
    assert mp.status == svc.FULL_CMP_VAL_CHANGED
    assert mp.multi is not None
    assert mp.multi.shape == (4, 4)
    assert mp.multi.changed_cells == 5 and mp.multi.total_cells == 16
    assert mp.multi.max_abs_delta == pytest.approx(15.0)
    assert len(mp.multi.x_axis_b) == 4 and len(mp.multi.y_axis_b) == 4


def test_r_full_cmp_4_a2l_definition_and_breaking_schema_diff(tmp_path: Path) -> None:
    """R-FULL-CMP.4: A2L limit changes and breaking datatype/layout changes classify
    as def_changed with a2l_risk populated."""
    from s19_app.tui.services import full_calibration_compare_service as svc

    fx = _build_two_release_sets(tmp_path, breaking_datatype=True)
    res = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(fx["s19_a"], fx["a2l_a"]),
        svc.CalibrationSetSpec(fx["s19_b"], fx["a2l_b"]),
        base_dir=tmp_path,
    )
    by_sym = {r.symbol: r for r in res.rows}

    fuel = by_sym["FUEL_CUT_RPM"]
    assert fuel.status == svc.FULL_CMP_DEF_CHANGED
    assert fuel.a2l_risk == "limits"
    assert "6200" in fuel.phys_a and "6600" in fuel.phys_b

    boost = by_sym["BOOST_GAIN"]
    assert boost.status == svc.FULL_CMP_DEF_CHANGED
    assert boost.a2l_risk == "breaking"


def test_r_full_cmp_5_mac_a2l_reconciliation_and_drift_detection(tmp_path: Path) -> None:
    """R-FULL-CMP.5: Reconciles MAC offsets vs A2L offsets, detecting synced tags,
    MAC<->A2L drift (+4 B), and MAC-only moved tags."""
    from s19_app.tui.services import full_calibration_compare_service as svc

    fx = _build_two_release_sets(tmp_path)
    res = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(fx["s19_a"], fx["a2l_a"], fx["mac_a"]),
        svc.CalibrationSetSpec(fx["s19_b"], fx["a2l_b"], fx["mac_b"]),
        base_dir=tmp_path,
    )
    by_sym = {r.symbol: r for r in res.rows}

    assert by_sym["TRQ_MAX_LIM"].mac_status == "synced"
    assert by_sym["TRQ_MAX_LIM"].mac_drift_bytes == 0

    boost = by_sym["BOOST_GAIN"]
    assert boost.mac_status == "drift"
    assert boost.mac_drift_bytes == 4
    assert any(d.symbol == "BOOST_GAIN" and d.drift_bytes == 4 for d in res.mac_drifts)

    assert any(m.name == "MAC_ONLY_FLAG" and m.status == "moved" for m in res.mac_only_rows)


def test_r_full_cmp_6_unattributed_raw_byte_census_and_coverage(tmp_path: Path) -> None:
    """R-FULL-CMP.6: Changed bytes outside A2L & MAC coalesce into UnattributedSpans
    and BinaryCoverageSummary accounts for 100% of changed bytes."""
    from s19_app.tui.services import full_calibration_compare_service as svc

    fx = _build_two_release_sets(tmp_path)
    res = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(fx["s19_a"], fx["a2l_a"], fx["mac_a"]),
        svc.CalibrationSetSpec(fx["s19_b"], fx["a2l_b"], fx["mac_b"]),
        base_dir=tmp_path,
    )
    assert len(res.unattributed_spans) == 2
    sp0, sp1 = res.unattributed_spans
    assert sp0.start == 0x00808F00 and sp0.length == 4
    assert sp0.bytes_a == (0xA1, 0xB2, 0xC3, 0xD4)
    assert sp0.bytes_b == (0x7E, 0x90, 0x11, 0x4F)
    assert sp1.start == 0x00808F11 and sp1.length == 1
    assert sp1.bytes_a == (0x02,) and sp1.bytes_b == (0x03,)

    cov = res.coverage
    assert cov.unattributed_changed_bytes == 5
    assert cov.a2l_changed_bytes > 0
    assert cov.a2l_changed_bytes + cov.mac_only_changed_bytes + cov.unattributed_changed_bytes == cov.total_changed_bytes
    assert (cov.a2l_pct + cov.mac_pct + cov.unattributed_pct) == pytest.approx(100.0, abs=0.2)


def test_r_full_cmp_7_deterministic_order_and_validated_bidirectional_patch_export(
    tmp_path: Path,
) -> None:
    """R-FULL-CMP.7: Deterministic triage ordering + bidirectional A->B / B->A export
    re-encoded & validated against target A2L (with Funnel support & out-of-limits refusal)."""
    from s19_app.tui.services import full_calibration_compare_service as svc

    fx = _build_two_release_sets(tmp_path)
    res = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(fx["s19_a"], fx["a2l_a"], fx["mac_a"]),
        svc.CalibrationSetSpec(fx["s19_b"], fx["a2l_b"], fx["mac_b"]),
        base_dir=tmp_path,
    )
    # Deterministic triage priority order
    ranks = [svc.FULL_CMP_ORDER.index(r.status) for r in res.rows]
    assert ranks == sorted(ranks)

    # (a) Export Set B calibrated values onto Set A target (b_to_a) with Funnel var -> targets Set A's A2L address!
    out_dir = tmp_path / ".s19tool" / "workarea" / "patches"
    exp_b2a = svc.export_compare_deltas_to_patch_json(
        res,
        direction="b_to_a",
        selected_symbols=("TRQ_MAX_LIM", "BOOST_GAIN"),
        addressing="symbol",
        funnel_bindings={"TRQ_MAX_LIM": "TRQ_PORT_BYTES"},
        file_name="port_b_to_a.json",
        base_dir=tmp_path,
        dest_dir=out_dir,
    )
    assert exp_b2a.ok and exp_b2a.written_path is not None
    raw = exp_b2a.written_path.read_text(encoding="utf-8")
    assert '"address": "0x00800000"' in raw  # Set A's target address!
    assert "${TRQ_PORT_BYTES}" in raw
    sub, missing = substitute_funnel(raw, exp_b2a.funnel_defaults)
    assert missing == []
    doc = parse_change_document(sub, a2l_context=parse_a2l_file(fx["a2l_a"]))
    assert not doc.has_errors and len(doc.entries) == 2

    # (b) Export Set A values onto Set B target (a_to_b) -> targets Set B's relocated address 0x00800100!
    exp_a2b = svc.export_compare_deltas_to_patch_json(
        res,
        direction="a_to_b",
        selected_symbols=("TRQ_MAX_LIM",),
        addressing="symbol",
        file_name="port_a_to_b.json",
        base_dir=tmp_path,
        dest_dir=out_dir,
    )
    assert exp_a2b.ok and exp_a2b.written_path is not None
    parsed_a2b = json.loads(exp_a2b.written_path.read_text(encoding="utf-8"))
    assert parsed_a2b["entries"][0]["address"] == "0x00800100"
    assert parsed_a2b["entries"][0]["bytes"] == "02 80"  # Set A's 320.0 Nm bytes ported onto Set B!

    # (c) Target A2L limit violation refuses fail-closed and writes 0 files!
    # Set B has 750.0 Nm (raw 1500) under wide limit 800.0, porting b_to_a onto Set A (upper 500.0 Nm) MUST refuse!
    fx_ool = _build_two_release_sets(
        tmp_path / "ool", trq_b_upper=800.0, trq_b_raw=1500
    )
    res_ool = svc.compare_full_calibration_sets(
        svc.CalibrationSetSpec(fx_ool["s19_a"], fx_ool["a2l_a"]),
        svc.CalibrationSetSpec(fx_ool["s19_b"], fx_ool["a2l_b"]),
        base_dir=tmp_path / "ool",
    )
    ool_dir = tmp_path / "ool" / ".s19tool" / "workarea" / "patches"
    exp_bad = svc.export_compare_deltas_to_patch_json(
        res_ool,
        direction="b_to_a",
        selected_symbols=("TRQ_MAX_LIM",),
        file_name="should_not_exist.json",
        base_dir=tmp_path / "ool",
        dest_dir=ool_dir,
    )
    assert exp_bad.ok is False
    assert exp_bad.written_path is None
    assert any("CHG-A2L-RULE" in d for d in exp_bad.diagnostics)
    assert not (ool_dir / "should_not_exist.json").exists()


def test_r_full_cmp_8_c7_purity_zero_ui_imports() -> None:
    """R-FULL-CMP.8: full_calibration_compare_service.py stays C-7 pure (no UI imports)."""
    svc_path = (
        REPO_ROOT / "s19_app" / "tui" / "services" / "full_calibration_compare_service.py"
    )
    tree = ast.parse(svc_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                for bad in ("textual", "rich", "insight_style"):
                    assert bad not in alias.name, f"Forbidden import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for bad in ("textual", "rich", "insight_style"):
                assert bad not in mod, f"Forbidden from-import: {mod}"
