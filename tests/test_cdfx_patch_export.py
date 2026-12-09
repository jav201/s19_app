"""Inc 1 tests — Headless A2L-consistent CDFX -> Patch JSON export & A2L/overlap validator
(R-CDFX-EXP.1..R-CDFX-EXP.8)."""
from __future__ import annotations

import ast
import json
import struct
from pathlib import Path

import pytest

from s19_app.core import S19File
from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.changes.io import parse_change_document
from s19_app.tui.changes.model import ChangeDocument, ChangeEntry
from s19_app.tui.services import cdfx_import_service as svc
from s19_app.tui.services.cdfx_reader import parse_cdfx_file
from s19_app.tui.services.flow_model import substitute_funnel
from s19_app.validation.model import ValidationSeverity


def _build_fixture(tmp_path: Path):
    """Build a compact self-contained A2L + S19 + vCDM CDFX fixture."""
    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT VCDM_TEST "Test"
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
      VALUE 0x00800000 RL_U16 0 CM_TORQUE 0.0 500.0
      EXTENDED_LIMITS 0.0 600.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC NEIGHBOR_PARAM "Adjacent Neighbor"
      VALUE 0x00800002 RL_U16 0 CM_IDENT 0.0 1000.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC BOOST_GAIN "Boost"
      VALUE 0x00800010 RL_U16 0 CM_IDENT 0.0 1000.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC IDLE_RPM_TGT "Idle"
      VALUE 0x00800020 RL_U16 0 CM_RPM 600.0 1500.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC FUEL_CUT_RPM "Fuel Cut"
      VALUE 0x00800030 RL_U16 0 CM_RPM 4000.0 7000.0
      EXTENDED_LIMITS 3500.0 7500.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_VARIANT_ID "Variant"
      ASCII 0x00800060 RL_UBYTE 0 NO_COMPU_METHOD 0 255
      NUMBER 16
    /end CHARACTERISTIC

    /begin CHARACTERISTIC IGN_BASE_TBL "Ignition Block"
      VAL_BLK 0x008000A0 RL_U16 0 CM_IDENT 0.0 1000.0
      NUMBER 4
    /end CHARACTERISTIC

    /begin CHARACTERISTIC OP_MODE "Op Mode"
      VALUE 0x008000C0 RL_UBYTE 0 CM_MODE 0.0 1.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC FLOAT_GAIN "Float Gain"
      VALUE 0x008000D0 RL_F32 0 CM_IDENT 0.0 10.0
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    a2l_path = tmp_path / "ecu.a2l"
    a2l_path.write_text(a2l_text, encoding="utf-8")

    def s3(addr: int, data: bytes) -> str:
        body = bytes([len(data) + 5]) + struct.pack(">I", addr) + data
        return "S3" + body.hex().upper() + f"{(~sum(body)) & 0xFF:02X}"

    s19_lines = [
        "S00600004844521B",
        s3(0x00800000, struct.pack(">HH", 640, 100)),
        s3(0x00800010, struct.pack(">H", 500)),
        s3(0x00800020, struct.pack(">H", 85)),
        s3(0x00800030, struct.pack(">H", 620)),
        s3(0x00800060, b"EU6_BASE_01\x00\x00\x00\x00\x00"),
        s3(0x008000A0, struct.pack(">4H", 100, 120, 140, 160)),
        s3(0x008000C0, b"\x00"),
        s3(0x008000D0, struct.pack(">f", 1.5)),
        "S705008000007A",
    ]
    s19_path = tmp_path / "ecu.s19"
    s19_path.write_text("\n".join(s19_lines) + "\n", encoding="utf-8")

    cdfx_text = """<?xml version="1.0" encoding="UTF-8"?>
<MSRSW>
  <SHORT-NAME>vCDM_Delta</SHORT-NAME>
  <CATEGORY>CDF21</CATEGORY>
  <SW-SYSTEMS><SW-SYSTEM><SHORT-NAME>ECU_CAL</SHORT-NAME><SW-INSTANCE-SPEC><SW-INSTANCE-TREE>
    <SHORT-NAME>Delta1</SHORT-NAME><CATEGORY>VCD</CATEGORY>
    <SW-INSTANCE-TREE-ORIGIN>
      <SYMBOLIC-FILE>ecu.a2l</SYMBOLIC-FILE>
      <DATA-FILE>ecu.s19</DATA-FILE>
    </SW-INSTANCE-TREE-ORIGIN>
    <SW-INSTANCE><SHORT-NAME>TRQ_MAX_LIM</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><UNIT-DISPLAY-NAME>Nm</UNIT-DISPLAY-NAME><SW-VALUES-PHYS><V>385.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>BOOST_GAIN</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><UNIT-DISPLAY-NAME>cnt</UNIT-DISPLAY-NAME><SW-VALUES-PHYS><V>650</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>CAL_VARIANT_ID</SHORT-NAME><CATEGORY>ASCII</CATEGORY>
      <SW-VALUE-CONT><UNIT-DISPLAY-NAME>-</UNIT-DISPLAY-NAME><SW-VALUES-PHYS><VT>EU6_SPORT_42</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>IGN_BASE_TBL</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
      <SW-VALUE-CONT><UNIT-DISPLAY-NAME>cnt</UNIT-DISPLAY-NAME><SW-VALUES-PHYS><V>110</V><V>130</V><V>155</V><V>175</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>FUEL_CUT_RPM</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME><SW-VALUES-PHYS><V>7200</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      <SW-CS-FLAGS><SW-CS-FLAG>LOCKED</SW-CS-FLAG></SW-CS-FLAGS>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>IDLE_RPM_TGT</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME><SW-VALUES-PHYS><V>850</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
    <SW-INSTANCE><SHORT-NAME>OBSOLETE_CAL_X9</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
      <SW-VALUE-CONT><UNIT-DISPLAY-NAME>Nm</UNIT-DISPLAY-NAME><SW-VALUES-PHYS><V>99.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
    </SW-INSTANCE>
  </SW-INSTANCE-TREE></SW-INSTANCE-SPEC></SW-SYSTEM></SW-SYSTEMS>
</MSRSW>
"""
    cdfx_path = tmp_path / "vcdm_delta.cdfx"
    cdfx_path.write_text(cdfx_text, encoding="utf-8")

    a2l = parse_a2l_file(a2l_path)
    mem = S19File(s19_path).get_memory_map()
    doc = parse_cdfx_file(cdfx_path)
    plan = svc.reconcile_cdfx_with_a2l(doc, a2l, mem_map=mem)
    assert not plan.refused
    return plan, a2l, mem


def test_r_cdfx_exp_1_delta_and_strict_a2l_gate_filtering(tmp_path: Path) -> None:
    """R-CDFX-EXP.1/1: Default changed_only+strict_a2l exports 4 ready, holds 1 warn, skips 1 unchanged, blocks 1."""
    plan, a2l, _ = _build_fixture(tmp_path)

    res_strict = svc.plan_cdfx_patch_export(plan, a2l, svc.CdfxPatchExportConfig())
    assert res_strict.ok is True
    assert res_strict.exported_count == 4
    assert res_strict.held_warning_count == 1
    assert res_strict.skipped_unchanged_count == 1
    assert res_strict.blocked_count == 1
    assert [e["symbol"] for e in json.loads(res_strict.json_text)["entries"]] == [
        "TRQ_MAX_LIM",
        "BOOST_GAIN",
        "CAL_VARIANT_ID",
        "IGN_BASE_TBL",
    ]

    # Allowing warnings includes FUEL_CUT_RPM (5 exported), still blocks OBSOLETE_CAL_X9
    res_warn = svc.plan_cdfx_patch_export(plan, a2l, svc.CdfxPatchExportConfig(strict_a2l=False))
    assert res_warn.ok is True
    assert res_warn.exported_count == 5
    assert res_warn.held_warning_count == 0
    assert res_warn.blocked_count == 1

    # Disabling changed_only includes IDLE_RPM_TGT (5 ready+unchanged under strict_a2l)
    res_all = svc.plan_cdfx_patch_export(plan, a2l, svc.CdfxPatchExportConfig(changed_only=False))
    assert res_all.ok is True
    assert res_all.exported_count == 5
    assert res_all.skipped_unchanged_count == 0


def test_r_cdfx_exp_2_symbol_vs_address_mode_json_emission(tmp_path: Path) -> None:
    """R-CDFX-EXP.2/1: addressing='symbol' stamps symbol+address; 'address' omits symbol."""
    plan, a2l, _ = _build_fixture(tmp_path)

    sym_res = svc.plan_cdfx_patch_export(plan, a2l, svc.CdfxPatchExportConfig(addressing="symbol"))
    assert sym_res.ok is True
    sym_entries = json.loads(sym_res.json_text)["entries"]
    assert all("symbol" in e and "address" in e and "bytes" in e for e in sym_entries)

    addr_res = svc.plan_cdfx_patch_export(plan, a2l, svc.CdfxPatchExportConfig(addressing="address"))
    assert addr_res.ok is True
    addr_entries = json.loads(addr_res.json_text)["entries"]
    assert all("symbol" not in e and "address" in e and "bytes" in e for e in addr_entries)


def test_r_cdfx_exp_3_funnel_parameterization_validation_and_companion_snippet(tmp_path: Path) -> None:
    """R-CDFX-EXP.3/1: Valid Funnel bindings emit ${VAR} + companion snippet; invalid/duplicate names refuse."""
    plan, a2l, _ = _build_fixture(tmp_path)

    cfg = svc.CdfxPatchExportConfig(
        funnel_bindings={"TRQ_MAX_LIM": "TRQ_MAX_BYTES", "CAL_VARIANT_ID": "CAL_TAG_BYTES"}
    )
    res = svc.plan_cdfx_patch_export(plan, a2l, cfg)
    assert res.ok is True
    entries = {e["symbol"]: e for e in json.loads(res.json_text)["entries"]}
    assert entries["TRQ_MAX_LIM"]["bytes"] == "${TRQ_MAX_BYTES}"
    assert entries["CAL_VARIANT_ID"]["bytes"] == "${CAL_TAG_BYTES}"
    assert entries["BOOST_GAIN"]["bytes"] == "02 8A"
    assert res.funnel_defaults[0] == ("TRQ_MAX_BYTES", "03 02")
    assert "TRQ_MAX_BYTES=03 02" in res.funnel_snippet

    # Invalid Funnel name must refuse fail-closed
    bad_name = svc.plan_cdfx_patch_export(
        plan, a2l, svc.CdfxPatchExportConfig(funnel_bindings={"TRQ_MAX_LIM": "bad-var!"})
    )
    assert bad_name.ok is False and bad_name.diagnostics

    # Duplicate Funnel var name across two symbols must refuse fail-closed
    dup_name = svc.plan_cdfx_patch_export(
        plan,
        a2l,
        svc.CdfxPatchExportConfig(
            funnel_bindings={"TRQ_MAX_LIM": "SAME_VAR", "BOOST_GAIN": "SAME_VAR"}
        ),
    )
    assert dup_name.ok is False and dup_name.diagnostics


def test_r_cdfx_exp_4_round_trip_substitution_and_parse_verification(tmp_path: Path) -> None:
    """R-CDFX-EXP.4/1: Exported parameterized JSON round-trips through substitute_funnel + parse_change_document."""
    plan, a2l, _ = _build_fixture(tmp_path)
    cfg = svc.CdfxPatchExportConfig(funnel_bindings={"TRQ_MAX_LIM": "TRQ_MAX_BYTES"})
    res = svc.plan_cdfx_patch_export(plan, a2l, cfg)
    assert res.ok is True

    substituted, missing = substitute_funnel(res.json_text, res.funnel_defaults)
    assert missing == []
    parsed = parse_change_document(substituted, a2l_context=a2l)
    errs = [i for i in parsed.issues if i.severity is ValidationSeverity.ERROR]
    assert errs == []
    assert len(parsed.entries) == 4
    trq = next(e for e in parsed.entries if e.symbol == "TRQ_MAX_LIM")
    assert trq.encoded_bytes == (0x03, 0x02)


def test_r_cdfx_exp_5_validate_a2l_calibration_rules_catches_funnel_violations(tmp_path: Path) -> None:
    """R-CDFX-EXP.5/1: validate_patch_document_against_a2l catches limit, enum, NaN, and array violations."""
    _, a2l, _ = _build_fixture(tmp_path)

    def _doc(entries):
        return ChangeDocument(
            format="s19app-changeset",
            version="2.0",
            kind="change",
            encoding="utf-8",
            value_mode="text",
            entries=entries,
            issues=[],
        )

    # 1. Valid TRQ_MAX_LIM = 385.0 Nm (0x0302) -> 0 issues
    ok_issues = svc.validate_patch_document_against_a2l(
        _doc([ChangeEntry("bytes", 0x00800000, (0x03, 0x02), symbol="TRQ_MAX_LIM")]),
        a2l,
        strict_limits=True,
    )
    assert ok_issues == []

    # 2. Hard-limit violation: TRQ_MAX_LIM = 750.0 Nm (raw 1500 = 0x05DC > extended 600.0) -> CHG-A2L-RULE
    hard_issues = svc.validate_patch_document_against_a2l(
        _doc([ChangeEntry("bytes", 0x00800000, (0x05, 0xDC), symbol="TRQ_MAX_LIM")]),
        a2l,
        strict_limits=False,
    )
    assert any(i.code == svc.CHG_A2L_RULE for i in hard_issues)

    # 3. Soft-limit violation: TRQ_MAX_LIM = 550.0 Nm (raw 1100 = 0x044C, between 500 and 600)
    soft_strict = svc.validate_patch_document_against_a2l(
        _doc([ChangeEntry("bytes", 0x00800000, (0x04, 0x4C), symbol="TRQ_MAX_LIM")]),
        a2l,
        strict_limits=True,
    )
    assert any(i.code == svc.CHG_A2L_RULE for i in soft_strict)
    soft_ext = svc.validate_patch_document_against_a2l(
        _doc([ChangeEntry("bytes", 0x00800000, (0x04, 0x4C), symbol="TRQ_MAX_LIM")]),
        a2l,
        strict_limits=False,
    )
    assert soft_ext == []

    # 4. Invalid enum value (99 not in {0:"OFF", 1:"ON"}) -> CHG-A2L-RULE
    enum_issues = svc.validate_patch_document_against_a2l(
        _doc([ChangeEntry("bytes", 0x008000C0, (99,), symbol="OP_MODE")]),
        a2l,
    )
    assert any(i.code == svc.CHG_A2L_RULE for i in enum_issues)

    # 5. Non-finite FLOAT32_IEEE NaN (7F C0 00 00) -> CHG-A2L-RULE
    nan_issues = svc.validate_patch_document_against_a2l(
        _doc([ChangeEntry("bytes", 0x008000D0, (0x7F, 0xC0, 0x00, 0x00), symbol="FLOAT_GAIN")]),
        a2l,
    )
    assert any(i.code == svc.CHG_A2L_RULE for i in nan_issues)

    # 6. VAL_BLK element out of A2L upper limit (1500 > 1000) -> CHG-A2L-RULE
    blk_raw = tuple(struct.pack(">4H", 100, 1500, 140, 160))
    blk_issues = svc.validate_patch_document_against_a2l(
        _doc([ChangeEntry("bytes", 0x008000A0, blk_raw, symbol="IGN_BASE_TBL")]),
        a2l,
    )
    assert any(i.code == svc.CHG_A2L_RULE for i in blk_issues)


def test_r_cdfx_exp_6_cross_symbol_a2l_overlap_detection(tmp_path: Path) -> None:
    """R-CDFX-EXP.6/1: Overlapping neighboring A2L symbol (NEIGHBOR_PARAM at 0x800002) emits CHG-A2L-OVERLAP."""
    _, a2l, _ = _build_fixture(tmp_path)

    # Address-only 4-byte write at 0x00800000 overlaps BOTH TRQ_MAX_LIM (0..1) and NEIGHBOR_PARAM (2..3)
    overlap_doc = ChangeDocument(
        format="s19app-changeset",
        version="2.0",
        kind="change",
        encoding="utf-8",
        value_mode="text",
        entries=[ChangeEntry("bytes", 0x00800000, (0x03, 0x02, 0x00, 0x99), symbol=None)],
        issues=[],
    )
    issues = svc.validate_patch_document_against_a2l(overlap_doc, a2l)
    assert any(i.code == svc.CHG_A2L_OVERLAP for i in issues)

    # Symbol-addressed TRQ_MAX_LIM with wrong 3-byte length spilling into NEIGHBOR_PARAM -> CHG-A2L-OVERLAP
    spill_doc = ChangeDocument(
        format="s19app-changeset",
        version="2.0",
        kind="change",
        encoding="utf-8",
        value_mode="text",
        entries=[ChangeEntry("bytes", 0x00800000, (0x03, 0x02, 0xFF), symbol="TRQ_MAX_LIM")],
        issues=[],
    )
    spill_issues = svc.validate_patch_document_against_a2l(spill_doc, a2l)
    assert any(i.code == svc.CHG_A2L_OVERLAP for i in spill_issues)
    assert any(i.code == svc.CHG_A2L_RULE for i in spill_issues)


def test_r_cdfx_exp_7_atomic_contained_export_to_patches_and_refusal_writes_nothing(tmp_path: Path) -> None:
    """R-CDFX-EXP.7/1: Atomic contained export writes into patches/, deduplicates, and refuses cleanly."""
    plan, a2l, _ = _build_fixture(tmp_path)
    base_dir = tmp_path / "app_base"
    base_dir.mkdir()

    # 1. Standard export with traversal filename -> neutralized inside workarea/patches/
    res1 = svc.export_cdfx_to_patch_json(
        plan,
        a2l,
        base_dir,
        svc.CdfxPatchExportConfig(file_name="../../evil_delta"),
    )
    assert res1.ok is True and res1.written_path is not None
    assert res1.written_path.exists()
    assert res1.written_path.name == "evil_delta.json"
    assert res1.written_path.parent == base_dir / ".s19tool" / "workarea" / "patches"

    # 2. Second export with same name deduplicates rather than clobbering
    res2 = svc.export_cdfx_to_patch_json(
        plan,
        a2l,
        base_dir,
        svc.CdfxPatchExportConfig(
            file_name="evil_delta.json",
            funnel_bindings={"TRQ_MAX_LIM": "TRQ_MAX_BYTES"},
        ),
    )
    assert res2.ok is True and res2.written_path is not None
    assert res2.written_path != res1.written_path
    assert "${TRQ_MAX_BYTES}" in res2.written_path.read_text(encoding="utf-8")

    # 3. Refused export writes ZERO new files
    before_files = set((base_dir / ".s19tool" / "workarea" / "patches").iterdir())
    bad = svc.export_cdfx_to_patch_json(
        plan,
        a2l,
        base_dir,
        svc.CdfxPatchExportConfig(funnel_bindings={"TRQ_MAX_LIM": "bad!"}),
    )
    assert bad.ok is False and bad.written_path is None
    after_files = set((base_dir / ".s19tool" / "workarea" / "patches").iterdir())
    assert after_files == before_files


def test_r_cdfx_exp_8_cdfx_import_service_stays_c7_pure() -> None:
    """R-CDFX-EXP.8/1: cdfx_import_service.py has zero textual, rich, or insight_style imports."""
    src = Path("s19_app/tui/services/cdfx_import_service.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    forbidden = ("textual", "rich", "insight_style")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not any(alias.name.startswith(f) or f in alias.name for f in forbidden)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not any(f in mod for f in forbidden)
