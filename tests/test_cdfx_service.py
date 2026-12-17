"""Independent E4 acceptance tests for Inc 5 CDFX services & reports.

Covers requirements ``R-CDFX.1`` through ``R-CDFX.16`` across:
- ``s19_app.tui.services.cdfx_reader``
- ``s19_app.tui.services.cdfx_import_service``
- ``s19_app.tui.services.artifact_diff_report_service``

All Inc 5 target modules are imported lazily via ``importlib.import_module``
inside test functions so collection succeeds cleanly regardless of build order.
"""

from __future__ import annotations

import ast
import dataclasses
import importlib
import logging
import os
import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence
from xml.sax.saxutils import escape as xml_escape

import pytest


REPO_ROOT = Path(__file__).resolve().parent.parent
V171_A2L_PATH = REPO_ROOT / "examples" / "case_00_public" / "ASAP2_Demo_V171.a2l"

CDFX_NS = "http://asam.net/cdf/2.1"


# ---------------------------------------------------------------------------
# Lazy module loaders & generic inspection helpers
# ---------------------------------------------------------------------------


def _load_reader():
    return importlib.import_module("s19_app.tui.services.cdfx_reader")


def _load_importer():
    return importlib.import_module("s19_app.tui.services.cdfx_import_service")


def _load_reports():
    return importlib.import_module("s19_app.tui.services.artifact_diff_report_service")


def _load_a2l():
    return importlib.import_module("s19_app.tui.a2l")


def _load_changes_io():
    return importlib.import_module("s19_app.tui.changes.io")


def _load_changes_check():
    return importlib.import_module("s19_app.tui.changes.check")


def _load_changes_validate():
    return importlib.import_module("s19_app.tui.changes.validate")


def _flatten_strs(value: Any) -> list[str]:
    """Recursively flatten nested sequences of parsed CDFX values to strings."""
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        return [value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value]
    if isinstance(value, (int, float)):
        return [str(value)]
    if isinstance(value, Iterable):
        out: list[str] = []
        for item in value:
            out.extend(_flatten_strs(item))
        return out
    return [str(value)]


def _axis_points(axis: Any) -> list[str]:
    """Extract ordered point values from a ``CdfxAxisData`` instance."""
    for attr in ("values", "points", "axis_values", "coords"):
        if hasattr(axis, attr):
            val = getattr(axis, attr)
            if val is not None:
                return _flatten_strs(val)
    return []


def _dataclass_text_dump(obj: Any) -> str:
    """Render all string-bearing fields of a dataclass or object for assertion checks."""
    if obj is None:
        return ""
    if dataclasses.is_dataclass(obj):
        parts: list[str] = []
        for field in dataclasses.fields(obj):
            parts.extend(_flatten_strs(getattr(obj, field.name)))
        return " ".join(parts)
    return " ".join(_flatten_strs(obj))


def _item_messages(item: Any) -> str:
    """Collect warning/block/diagnostic messages attached to a ``CdfxImportItem``."""
    parts: list[str] = []
    for attr in (
        "warnings",
        "reasons",
        "block_reason",
        "block_reasons",
        "diagnostics",
        "reason",
        "note",
        "message",
    ):
        if hasattr(item, attr):
            val = getattr(item, attr)
            if val:
                parts.extend(_flatten_strs(val))
    return " | ".join(parts)


def _wrap_cdfx(
    instances_xml: str,
    *,
    symbolic_file: str = r"C:\cal\ASAP2_Demo_V171.a2l",
    data_file: str = "/opt/cal/fw.s19",
    xmlns: str = "",
) -> str:
    """Wrap ``<SW-INSTANCE>`` fragments in a valid ASAM CDF 2.0/2.1 envelope."""
    ns_attr = f' xmlns="{xmlns}"' if xmlns else ""
    origin_xml = ""
    if symbolic_file or data_file:
        sym_tag = (
            f"            <SYMBOLIC-FILE>{xml_escape(symbolic_file)}</SYMBOLIC-FILE>\n"
            if symbolic_file
            else ""
        )
        data_tag = (
            f"            <DATA-FILE>{xml_escape(data_file)}</DATA-FILE>\n"
            if data_file
            else ""
        )
        origin_xml = (
            "          <SW-INSTANCE-TREE-ORIGIN>\n"
            f"{sym_tag}"
            f"{data_tag}"
            "          </SW-INSTANCE-TREE-ORIGIN>\n"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f"<MSRSW{ns_attr}>\n"
        "  <SHORT-NAME>TestDataset</SHORT-NAME>\n"
        "  <CATEGORY>CDF20</CATEGORY>\n"
        "  <SW-SYSTEMS>\n"
        "    <SW-SYSTEM>\n"
        "      <SHORT-NAME>ECU</SHORT-NAME>\n"
        "      <SW-INSTANCE-SPEC>\n"
        "        <SW-INSTANCE-TREE>\n"
        "          <SHORT-NAME>MainTree</SHORT-NAME>\n"
        "          <CATEGORY>VCD</CATEGORY>\n"
        f"{origin_xml}"
        f"{instances_xml}\n"
        "        </SW-INSTANCE-TREE>\n"
        "      </SW-INSTANCE-SPEC>\n"
        "    </SW-SYSTEM>\n"
        "  </SW-SYSTEMS>\n"
        "</MSRSW>\n"
    )


def _build_synthetic_a2l_text(*, extra_scalars: int = 0) -> str:
    """Build a clean, alignment-valid ASAP2 1.71 A2L fixture covering all CDFX categories."""
    extra_blocks: list[str] = []
    for idx in range(extra_scalars):
        addr = 0x801000 + idx * 4
        extra_blocks.append(
            f'    /begin CHARACTERISTIC CAL_ITEM_{idx:03d} "Batch item {idx:03d}"\n'
            f"      VALUE 0x{addr:06X} RL_UWORD 0 CM_IDENT_RPM 0 5000\n"
            "    /end CHARACTERISTIC\n"
        )
    extra_text = "\n".join(extra_blocks)
    return f"""ASAP2_VERSION 1 71
/begin PROJECT SYNTH_CDFX_PROJ "Synthetic CDFX test project"
  /begin MODULE ECU_MOD "Synthetic ECU module"
    /begin MOD_COMMON "Common defaults"
      BYTE_ORDER MSB_LAST
      ALIGNMENT_BYTE 1
      ALIGNMENT_WORD 2
      ALIGNMENT_LONG 4
      ALIGNMENT_FLOAT32_IEEE 4
    /end MOD_COMMON

    /begin COMPU_METHOD CM_IDENT_RPM "Engine speed"
      IDENTICAL "%6.0" "rpm"
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_IDENT_NM "Torque"
      IDENTICAL "%6.0" "Nm"
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_IDENT_DEGC "Temperature"
      IDENTICAL "%6.2" "degC"
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_IDENT_NOUNIT "Unitless"
      IDENTICAL "%6.0" ""
    /end COMPU_METHOD

    /begin COMPU_VTAB VTAB_MODE "Drive mode enum"
      TAB_VERB 3
      0 "OFF"
      1 "ECO"
      2 "SPORT"
    /end COMPU_VTAB

    /begin COMPU_METHOD CM_MODE_ENUM "Drive mode conversion"
      TAB_VERB "%s" ""
      COMPU_TAB_REF VTAB_MODE
    /end COMPU_METHOD

    /begin RECORD_LAYOUT RL_UBYTE
      FNC_VALUES 1 UBYTE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_UWORD
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_SWORD
      FNC_VALUES 1 SWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_FLOAT32
      FNC_VALUES 1 FLOAT32_IEEE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_CURVE_U16_STD
      NO_AXIS_PTS_X 1 UWORD
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
      FNC_VALUES 3 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_MAP_U16_STD
      NO_AXIS_PTS_X 1 UWORD
      NO_AXIS_PTS_Y 2 UWORD
      AXIS_PTS_X 3 UWORD INDEX_INCR DIRECT
      AXIS_PTS_Y 4 UWORD INDEX_INCR DIRECT
      FNC_VALUES 5 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_AXIS_U16
      NO_AXIS_PTS_X 1 UWORD
      AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT

    /begin CHARACTERISTIC CAL_SCALAR_U16 "Target idle RPM"
      VALUE 0x800100 RL_UWORD 0 CM_IDENT_RPM 0 5000
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_SCALAR_F32 "Coolant temp threshold"
      VALUE 0x800110 RL_FLOAT32 0 CM_IDENT_DEGC -40.0 150.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_SCALAR_S16 "Torque trim"
      VALUE 0x800120 RL_SWORD 0 CM_IDENT_NM -100 100
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_BOOL_FLAG "Enable feature"
      VALUE 0x800130 RL_UBYTE 0 CM_IDENT_NOUNIT 0 1
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_BOOL_FALSE "Disable feature"
      VALUE 0x800134 RL_UBYTE 0 CM_IDENT_NOUNIT 0 1
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_MODE_ENUM "Operating mode"
      VALUE 0x800140 RL_UBYTE 0 CM_MODE_ENUM 0 2
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_SW_LABEL "Calibration label"
      ASCII 0x800150 RL_UBYTE 0 CM_IDENT_NOUNIT 0 255
      NUMBER 8
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_HOSTILE_ASCII "Long ASCII calibration label"
      ASCII 0x800200 RL_UBYTE 0 CM_IDENT_NOUNIT 0 255
      NUMBER 80
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_GAIN_ARRAY "Gain vector"
      VAL_BLK 0x800160 RL_UWORD 0 CM_IDENT_NOUNIT 0 1000
      MATRIX_DIM 4
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_TORQUE_CURVE "Torque curve"
      CURVE 0x800180 RL_CURVE_U16_STD 0 CM_IDENT_NM 0 1000
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_IDENT_RPM 4 0 8000
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_IGN_MAP "Ignition map 2x2"
      MAP 0x8001C0 RL_MAP_U16_STD 0 CM_IDENT_DEGC 0 500
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_IDENT_RPM 2 0 6000
      /end AXIS_DESCR
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_IDENT_NM 2 0 400
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_BIG_MAP "Large map 8x8"
      MAP 0x800400 RL_MAP_U16_STD 0 CM_IDENT_NOUNIT 0 1000
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_IDENT_RPM 8 0 8000
      /end AXIS_DESCR
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_IDENT_NM 8 0 800
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC CAL_BITMASK_U16 "Bitmasked flag word"
      VALUE 0x800300 RL_UWORD 0 CM_IDENT_NOUNIT 0 15
      BIT_MASK 0x00F0
    /end CHARACTERISTIC

    /begin AXIS_PTS AXIS_COMMON_RPM "Shared RPM axis"
      0x800320 NO_INPUT_QUANTITY RL_AXIS_U16 0 CM_IDENT_RPM 4 0 8000
    /end AXIS_PTS

    /begin CHARACTERISTIC CAL_CURVE_COM "Curve with COM_AXIS"
      CURVE 0x800340 RL_UWORD 0 CM_IDENT_NM 0 1000
      /begin AXIS_DESCR
        COM_AXIS NO_INPUT_QUANTITY CM_IDENT_RPM 4 0 8000
        AXIS_PTS_REF AXIS_COMMON_RPM
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin MEASUREMENT MEAS_ENGINE_RPM "Live engine speed"
      UWORD CM_IDENT_RPM 1 0 0 8000
      ECU_ADDRESS 0x400010
    /end MEASUREMENT

{extra_text}
  /end MODULE
/end PROJECT
"""


def _parse_synth_a2l(tmp_path: Path, *, name: str = "synth.a2l", extra_scalars: int = 0) -> dict:
    a2l_mod = _load_a2l()
    a2l_path = tmp_path / name
    a2l_path.write_text(_build_synthetic_a2l_text(extra_scalars=extra_scalars), encoding="utf-8")
    parsed = a2l_mod.parse_a2l_file(a2l_path)
    assert parsed["errors"] == [], f"synthetic A2L failed to parse cleanly: {parsed['errors']}"
    return parsed


# ---------------------------------------------------------------------------
# Test 1 — R-CDFX.1: XXE, Billion-Laughs, External DTD / Param Entity, UTF-16 DOCTYPE
# ---------------------------------------------------------------------------


def test_r_cdfx_1_rejects_doctype_xxe_param_and_utf16(tmp_path: Path) -> None:
    """Verify R-CDFX.1: reject DOCTYPE, XXE, entity expansion, param entities, and UTF-16 DOCTYPE."""
    reader = _load_reader()

    canary = "XXE_SECRET_CANARY_DO_NOT_READ_88421"
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text(canary, encoding="utf-8")
    secret_uri = secret_file.as_uri()

    security_keywords = (
        "doctype",
        "entity",
        "dtd",
        "xxe",
        "security",
        "forbidden",
        "disallowed",
        "rejected",
        "refused",
    )

    # 1. Classic XXE referencing both /etc/passwd and a local canary file
    xxe_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">'
        f'<!ENTITY leak SYSTEM "{secret_uri}">]>\n'
        "<MSRSW><SW-SYSTEMS><SW-SYSTEM><SW-INSTANCE-SPEC><SW-INSTANCE-TREE>"
        "<SW-INSTANCE><SHORT-NAME>&leak;</SHORT-NAME><CATEGORY>VALUE</CATEGORY>"
        "<SW-VALUE-CONT><SW-VALUES-PHYS><VT>&xxe;</VT></SW-VALUES-PHYS></SW-VALUE-CONT>"
        "</SW-INSTANCE></SW-INSTANCE-TREE></SW-INSTANCE-SPEC></SW-SYSTEM></SW-SYSTEMS></MSRSW>\n"
    )
    xxe_path = tmp_path / "xxe.cdfx"
    xxe_path.write_text(xxe_xml, encoding="utf-8")

    # 2. Billion-laughs nested entity expansion
    laughs_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<!DOCTYPE lolz [\n"
        '  <!ENTITY lol "lol">\n'
        '  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">\n'
        '  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">\n'
        "]>\n"
        "<MSRSW><SW-SYSTEMS><SW-SYSTEM><SW-INSTANCE-SPEC><SW-INSTANCE-TREE>"
        "<SW-INSTANCE><SHORT-NAME>&lol3;</SHORT-NAME><CATEGORY>VALUE</CATEGORY>"
        "<SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V></SW-VALUES-PHYS></SW-VALUE-CONT>"
        "</SW-INSTANCE></SW-INSTANCE-TREE></SW-INSTANCE-SPEC></SW-SYSTEM></SW-SYSTEMS></MSRSW>\n"
    )
    laughs_path = tmp_path / "billion_laughs.cdfx"
    laughs_path.write_text(laughs_xml, encoding="utf-8")

    # 3. External DTD + parameter entity %p;
    param_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<!DOCTYPE MSRSW SYSTEM "http://127.0.0.1:9/evil.dtd" ['
        f'<!ENTITY % p SYSTEM "{secret_uri}">%p;]>\n'
        "<MSRSW><SW-SYSTEMS><SW-SYSTEM><SW-INSTANCE-SPEC><SW-INSTANCE-TREE>"
        "<SW-INSTANCE><SHORT-NAME>P1</SHORT-NAME><CATEGORY>VALUE</CATEGORY>"
        "<SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V></SW-VALUES-PHYS></SW-VALUE-CONT>"
        "</SW-INSTANCE></SW-INSTANCE-TREE></SW-INSTANCE-SPEC></SW-SYSTEM></SW-SYSTEMS></MSRSW>\n"
    )
    param_path = tmp_path / "param_entity.cdfx"
    param_path.write_text(param_xml, encoding="utf-8")

    # 4. UTF-16 encoded XML with <!DOCTYPE> (defeats naive UTF-8 byte-prefix scans)
    utf16_xml = (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        "<!DOCTYPE MSRSW>\n"
        "<MSRSW><SW-SYSTEMS><SW-SYSTEM><SW-INSTANCE-SPEC><SW-INSTANCE-TREE>"
        "<SW-INSTANCE><SHORT-NAME>U16</SHORT-NAME><CATEGORY>VALUE</CATEGORY>"
        "<SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V></SW-VALUES-PHYS></SW-VALUE-CONT>"
        "</SW-INSTANCE></SW-INSTANCE-TREE></SW-INSTANCE-SPEC></SW-SYSTEM></SW-SYSTEMS></MSRSW>\n"
    )
    utf16_path = tmp_path / "utf16_doctype.cdfx"
    utf16_path.write_bytes(utf16_xml.encode("utf-16"))

    for label, path in (
        ("xxe", xxe_path),
        ("billion_laughs", laughs_path),
        ("param_entity", param_path),
        ("utf16_doctype", utf16_path),
    ):
        doc = reader.parse_cdfx_file(path)
        assert doc.refused is True, f"{label}: expected refused=True"
        assert len(doc.instances) == 0, f"{label}: expected 0 instances"
        assert len(doc.diagnostics) >= 1, f"{label}: expected explicit security diagnostic"
        diag_text = " ".join(doc.diagnostics).lower()
        assert any(kw in diag_text for kw in security_keywords), (
            f"{label}: expected security/DOCTYPE/entity diagnostic, got {doc.diagnostics!r}"
        )
        assert canary not in repr(doc), f"{label}: external entity secret leaked into CdfxDocument"


# ---------------------------------------------------------------------------
# Test 2 — R-CDFX.2: File-system, Size, Depth, Malformed XML & Root Guards
# ---------------------------------------------------------------------------


def test_r_cdfx_2_refuses_missing_symlink_dir_size_depth_malformed_root(
    tmp_path: Path,
) -> None:
    """Verify R-CDFX.2: refuse missing, symlink, directory, oversized, deep, malformed, and non-MSRSW root."""
    reader = _load_reader()

    assert reader.DEFAULT_CDFX_MAX_BYTES == 32 * 1024 * 1024
    assert reader.DEFAULT_CDFX_MAX_DEPTH == 64

    valid_xml = _wrap_cdfx(
        "          <SW-INSTANCE>\n"
        "            <SHORT-NAME>VALID_ONE</SHORT-NAME>\n"
        "            <CATEGORY>VALUE</CATEGORY>\n"
        "            <SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V></SW-VALUES-PHYS></SW-VALUE-CONT>\n"
        "          </SW-INSTANCE>"
    )
    real_file = tmp_path / "real.cdfx"
    real_file.write_text(valid_xml, encoding="utf-8")

    # 1. Missing path
    missing_doc = reader.parse_cdfx_file(tmp_path / "missing.cdfx")
    assert missing_doc.refused is True
    assert len(missing_doc.instances) == 0
    assert len(missing_doc.diagnostics) >= 1

    # 2. Symlink
    link_file = tmp_path / "link.cdfx"
    os.symlink(real_file, link_file)
    symlink_doc = reader.parse_cdfx_file(link_file)
    assert symlink_doc.refused is True
    assert len(symlink_doc.instances) == 0
    assert len(symlink_doc.diagnostics) >= 1

    # 3. Directory (non-regular file)
    dir_doc = reader.parse_cdfx_file(tmp_path)
    assert dir_doc.refused is True
    assert len(dir_doc.instances) == 0
    assert len(dir_doc.diagnostics) >= 1

    # 4. Oversized file (max_bytes=64)
    assert real_file.stat().st_size > 64
    size_doc = reader.parse_cdfx_file(real_file, max_bytes=64)
    assert size_doc.refused is True
    assert len(size_doc.instances) == 0
    assert len(size_doc.diagnostics) >= 1

    # 5. Deep nesting exceeding max_depth=4
    deep_file = tmp_path / "deep.cdfx"
    deep_file.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<MSRSW><A><B><C><D><E><F>too_deep</F></E></D></C></B></A></MSRSW>\n",
        encoding="utf-8",
    )
    depth_doc = reader.parse_cdfx_file(deep_file, max_depth=4)
    assert depth_doc.refused is True
    assert len(depth_doc.instances) == 0
    assert len(depth_doc.diagnostics) >= 1

    # 6. Malformed XML
    malformed_file = tmp_path / "malformed.cdfx"
    malformed_file.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<MSRSW><SW-INSTANCE><SHORT-NAME>BROKEN</MSRSW>\n",
        encoding="utf-8",
    )
    malformed_doc = reader.parse_cdfx_file(malformed_file)
    assert malformed_doc.refused is True
    assert len(malformed_doc.instances) == 0
    assert len(malformed_doc.diagnostics) >= 1

    # 7. Non-<MSRSW> root element
    wrong_root_file = tmp_path / "wrong_root.cdfx"
    wrong_root_file.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<NOT_MSRSW><SW-INSTANCE><SHORT-NAME>X</SHORT-NAME></SW-INSTANCE></NOT_MSRSW>\n",
        encoding="utf-8",
    )
    root_doc = reader.parse_cdfx_file(wrong_root_file)
    assert root_doc.refused is True
    assert len(root_doc.instances) == 0
    assert len(root_doc.diagnostics) >= 1

    # 8. Invalid max_depth (0, 257, True) and embedded NUL path refused cleanly
    good_small = tmp_path / "good_small.cdfx"
    good_small.write_text(_wrap_cdfx("<SW-INSTANCE><SHORT-NAME>A</SHORT-NAME><CATEGORY>VALUE</CATEGORY><SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V></SW-VALUES-PHYS></SW-VALUE-CONT></SW-INSTANCE>"), encoding="utf-8")
    for bad_depth in (0, 257, True):
        bd_doc = reader.parse_cdfx_file(good_small, max_depth=bad_depth)
        assert bd_doc.refused is True and len(bd_doc.instances) == 0
    nul_doc = reader.parse_cdfx_file(str(good_small) + "\x00evil")
    assert nul_doc.refused is True and len(nul_doc.instances) == 0


# ---------------------------------------------------------------------------
# Test 3 — R-CDFX.3, R-CDFX.4, R-CDFX.5: Categories, Namespaces, Origin, Collect-Don't-Abort
# ---------------------------------------------------------------------------


def test_r_cdfx_3_4_5_parses_all_categories_namespaces_origin_and_diagnostics(
    tmp_path: Path,
) -> None:
    """Verify R-CDFX.3, R-CDFX.4, and R-CDFX.5: all 7 categories, namespaces, origins, and diagnostics."""
    reader = _load_reader()

    # --- R-CDFX.3: Comprehensive 7-category fixture + <VF> + flags + variant + history ---
    seven_cat_instances = """          <SW-INSTANCE>
            <SHORT-NAME>INST_VALUE_INT</SHORT-NAME>
            <LONG-NAME>Idle target speed</LONG-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-FEATURE-REF>Feat_IdleControl</SW-FEATURE-REF>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <V>1250</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-CS-FLAGS>
              <FLAG>LOCKED</FLAG>
              <FLAG>REVIEWED</FLAG>
            </SW-CS-FLAGS>
            <SW-CS-HISTORY>
              <CS-ENTRY>
                <STATE>RELEASED</STATE>
                <DATE>2026-12-01T08:00:00Z</DATE>
                <CSUS>alice</CSUS>
                <CSPR>CR-101</CSPR>
                <REMARK><P>Initial bench tune</P></REMARK>
              </CS-ENTRY>
            </SW-CS-HISTORY>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>INST_VALUE_VF</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>degC</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <VF>87.5</VF>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>INST_BOOLEAN</SHORT-NAME>
            <CATEGORY>BOOLEAN</CATEGORY>
            <SW-VALUE-CONT>
              <SW-VALUES-PHYS>
                <VT>true</VT>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>INST_ASCII</SHORT-NAME>
            <CATEGORY>ASCII</CATEGORY>
            <SW-VALUE-CONT>
              <SW-VALUES-PHYS>
                <VT>SW_REL_2026</VT>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>INST_VAL_BLK</SHORT-NAME>
            <CATEGORY>VAL_BLK</CATEGORY>
            <SW-VALUE-CONT>
              <SW-VALUES-PHYS>
                <V>10</V>
                <V>20</V>
                <V>30</V>
                <V>40</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>INST_CURVE</SHORT-NAME>
            <CATEGORY>CURVE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>Nm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <V>100</V>
                <V>200</V>
                <V>300</V>
                <V>400</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>STD_AXIS</CATEGORY>
                <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
                <SW-VALUES-PHYS>
                  <V>1000</V>
                  <V>2000</V>
                  <V>3000</V>
                  <V>4000</V>
                </SW-VALUES-PHYS>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>INST_MAP</SHORT-NAME>
            <CATEGORY>MAP</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>degC</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <VG><V>11</V><V>12</V></VG>
                <VG><V>21</V><V>22</V></VG>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>STD_AXIS</CATEGORY>
                <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
                <SW-VALUES-PHYS><V>1000</V><V>2000</V></SW-VALUES-PHYS>
              </SW-AXIS-CONT>
              <SW-AXIS-CONT>
                <CATEGORY>STD_AXIS</CATEGORY>
                <UNIT-DISPLAY-NAME>Nm</UNIT-DISPLAY-NAME>
                <SW-VALUES-PHYS><V>50</V><V>150</V></SW-VALUES-PHYS>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>INST_COM_AXIS</SHORT-NAME>
            <CATEGORY>COM_AXIS</CATEGORY>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>COM_AXIS</CATEGORY>
                <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
                <SW-VALUES-PHYS>
                  <V>500</V>
                  <V>1500</V>
                  <V>2500</V>
                  <V>3500</V>
                </SW-VALUES-PHYS>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>INST_VARIANT</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-INSTANCE-PROPS-VARIANTS>
              <SW-INSTANCE-PROPS-VARIANT>
                <SHORT-NAME>VAR_EU6</SHORT-NAME>
                <SW-VCD-CRITERION-VALUES>
                  <SW-VCD-CRITERION-VALUE>
                    <SW-VCD-CRITERION-REF>Market</SW-VCD-CRITERION-REF>
                    <VT>EU6</VT>
                  </SW-VCD-CRITERION-VALUE>
                </SW-VCD-CRITERION-VALUES>
                <SW-VALUE-CONT>
                  <SW-VALUES-PHYS><V>7</V></SW-VALUES-PHYS>
                </SW-VALUE-CONT>
              </SW-INSTANCE-PROPS-VARIANT>
            </SW-INSTANCE-PROPS-VARIANTS>
          </SW-INSTANCE>"""

    plain_xml = _wrap_cdfx(seven_cat_instances, xmlns="")
    ns_xml = _wrap_cdfx(seven_cat_instances, xmlns=CDFX_NS)

    plain_path = tmp_path / "all_cats_plain.cdfx"
    ns_path = tmp_path / "all_cats_ns.cdfx"
    plain_path.write_text(plain_xml, encoding="utf-8")
    ns_path.write_text(ns_xml, encoding="utf-8")

    expected_categories = {
        "INST_VALUE_INT": "VALUE",
        "INST_VALUE_VF": "VALUE",
        "INST_BOOLEAN": "BOOLEAN",
        "INST_ASCII": "ASCII",
        "INST_VAL_BLK": "VAL_BLK",
        "INST_CURVE": "CURVE",
        "INST_MAP": "MAP",
        "INST_COM_AXIS": "COM_AXIS",
        "INST_VARIANT": "VALUE",
    }

    for label, xml_text, path in (
        ("plain", plain_xml, plain_path),
        ("namespaced", ns_xml, ns_path),
    ):
        doc = reader.parse_cdfx_file(path)
        assert doc.refused is False, f"{label}: unexpected refusal {doc.diagnostics}"
        by_name = {inst.short_name: inst for inst in doc.instances}
        assert set(expected_categories).issubset(set(by_name)), (
            f"{label}: missing categories/instances: {set(expected_categories) - set(by_name)}"
        )
        for name, cat in expected_categories.items():
            assert by_name[name].category == cat, f"{label}:{name} expected {cat}"

        # Exact line numbers computed from XML text (never hand-counted)
        lines = xml_text.splitlines()
        line_of = {}
        for idx, line in enumerate(lines, start=1):
            for name in expected_categories:
                if f"<SHORT-NAME>{name}</SHORT-NAME>" in line:
                    line_of[name] = idx
        prev_line = 0
        for name in (
            "INST_VALUE_INT",
            "INST_VALUE_VF",
            "INST_BOOLEAN",
            "INST_ASCII",
            "INST_VAL_BLK",
            "INST_CURVE",
            "INST_MAP",
            "INST_COM_AXIS",
            "INST_VARIANT",
        ):
            ln = by_name[name].line_no
            assert isinstance(ln, int) and ln > 0, f"{label}:{name} line_no={ln}"
            assert line_of[name] - 2 <= ln <= line_of[name] + 1, (
                f"{label}:{name} line_no={ln} far from XML line {line_of[name]}"
            )
            assert ln > prev_line, f"{label}:{name} line numbers must advance monotonically"
            prev_line = ln

        # VALUE + metadata (long_name, feature_ref, unit, flags, history)
        v_int = by_name["INST_VALUE_INT"]
        assert _flatten_strs(v_int.values) == ["1250"]
        assert v_int.long_name == "Idle target speed"
        assert v_int.feature_ref == "Feat_IdleControl"
        assert v_int.unit == "rpm"
        assert "LOCKED" in v_int.flags and "REVIEWED" in v_int.flags
        assert len(v_int.history) >= 1
        assert isinstance(v_int.history[0], reader.CdfxHistoryEntry)
        hist_dump = _dataclass_text_dump(v_int.history[0])
        assert "alice" in hist_dump and "RELEASED" in hist_dump and "Initial bench tune" in hist_dump

        # <VF> float tag
        v_vf = by_name["INST_VALUE_VF"]
        assert _flatten_strs(v_vf.values) == ["87.5"]
        assert v_vf.unit == "degC"

        # BOOLEAN, ASCII, VAL_BLK
        assert _flatten_strs(by_name["INST_BOOLEAN"].values) == ["true"]
        assert _flatten_strs(by_name["INST_ASCII"].values) == ["SW_REL_2026"]
        assert _flatten_strs(by_name["INST_VAL_BLK"].values) == ["10", "20", "30", "40"]

        # CURVE + X axis
        curve = by_name["INST_CURVE"]
        assert _flatten_strs(curve.values) == ["100", "200", "300", "400"]
        assert curve.axis_x is not None and isinstance(curve.axis_x, reader.CdfxAxisData)
        assert _axis_points(curve.axis_x) == ["1000", "2000", "3000", "4000"]

        # MAP + X/Y axes
        mp = by_name["INST_MAP"]
        assert _flatten_strs(mp.values) == ["11", "12", "21", "22"]
        assert mp.axis_x is not None and isinstance(mp.axis_x, reader.CdfxAxisData)
        assert mp.axis_y is not None and isinstance(mp.axis_y, reader.CdfxAxisData)
        assert _axis_points(mp.axis_x) == ["1000", "2000"]
        assert _axis_points(mp.axis_y) == ["50", "150"]

        # COM_AXIS points extracted (either on axis_x or values)
        com = by_name["INST_COM_AXIS"]
        com_pts = _axis_points(com.axis_x) if com.axis_x is not None else _flatten_strs(com.values)
        assert com_pts == ["500", "1500", "2500", "3500"]

        # Variant extracted
        var_inst = by_name["INST_VARIANT"]
        assert _flatten_strs(var_inst.values) == ["7"]
        assert var_inst.variant_id and any(
            tok in str(var_inst.variant_id) for tok in ("VAR_EU6", "EU6", "Market")
        )

    # --- R-CDFX.4: Pure string origin normalization (Windows, POSIX, UNC, trailing slash, traversal) ---
    minimal_inst = (
        "          <SW-INSTANCE>\n"
        "            <SHORT-NAME>ORIGIN_PROBE</SHORT-NAME>\n"
        "            <CATEGORY>VALUE</CATEGORY>\n"
        "            <SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V></SW-VALUES-PHYS></SW-VALUE-CONT>\n"
        "          </SW-INSTANCE>"
    )

    def _origin_fields(doc_obj: Any) -> tuple[Any, dict[str, str]]:
        origin = getattr(doc_obj, "origin", None)
        assert origin is not None and isinstance(origin, reader.CdfxOrigin)
        norm_fields: dict[str, str] = {}
        for f in dataclasses.fields(origin):
            low = f.name.lower()
            if any(skip in low for skip in ("raw", "warn", "diag", "msg", "note")):
                continue
            if not any(keep in low for keep in ("sym", "data", "file", "path", "base")):
                continue
            val = getattr(origin, f.name)
            if isinstance(val, str):
                norm_fields[f.name] = val
        assert norm_fields, f"expected normalized string fields on CdfxOrigin: {origin!r}"
        return origin, norm_fields

    # 4a. Windows drive + POSIX path
    p_win = tmp_path / "origin_win_posix.cdfx"
    p_win.write_text(
        _wrap_cdfx(
            minimal_inst,
            symbolic_file=r"C:\cal\ASAP2_Demo_V171.a2l",
            data_file="/opt/cal/fw.s19",
        ),
        encoding="utf-8",
    )
    d_win = reader.parse_cdfx_file(p_win)
    assert d_win.refused is False
    _, nf_win = _origin_fields(d_win)
    assert all("\\" not in v for v in nf_win.values()), f"raw backslash leaked: {nf_win}"
    sym_vals = [v for k, v in nf_win.items() if "sym" in k.lower()]
    data_vals = [v for k, v in nf_win.items() if "data" in k.lower()]
    assert any(v == "ASAP2_Demo_V171.a2l" or v.endswith("/ASAP2_Demo_V171.a2l") for v in sym_vals), (
        f"Windows symbolic origin not normalized cleanly: {nf_win}"
    )
    assert any(v == "fw.s19" or v == "/opt/cal/fw.s19" for v in data_vals), (
        f"POSIX data origin not normalized cleanly: {nf_win}"
    )

    # 4b. UNC path
    p_unc = tmp_path / "origin_unc.cdfx"
    p_unc.write_text(
        _wrap_cdfx(minimal_inst, symbolic_file=r"\\srv\share\a.a2l", data_file=""),
        encoding="utf-8",
    )
    d_unc = reader.parse_cdfx_file(p_unc)
    assert d_unc.refused is False
    _, nf_unc = _origin_fields(d_unc)
    assert all("\\" not in v for v in nf_unc.values()), f"UNC backslash leaked: {nf_unc}"
    assert any(v == "a.a2l" or v.endswith("/a.a2l") for v in nf_unc.values()), (
        f"UNC basename missing: {nf_unc}"
    )

    # 4c. Trailing slash
    p_trail = tmp_path / "origin_trailing.cdfx"
    p_trail.write_text(
        _wrap_cdfx(minimal_inst, symbolic_file="C:\\cal\\", data_file=""),
        encoding="utf-8",
    )
    d_trail = reader.parse_cdfx_file(p_trail)
    assert d_trail.refused is False
    _, nf_trail = _origin_fields(d_trail)
    assert all("\\" not in v for v in nf_trail.values()), f"trailing backslash leaked: {nf_trail}"
    assert all(not v.endswith("/") for v in nf_trail.values() if v), (
        f"trailing slash not normalized: {nf_trail}"
    )

    # 4d. Traversal ..\..\etc\passwd
    p_trav = tmp_path / "origin_traversal.cdfx"
    p_trav.write_text(
        _wrap_cdfx(minimal_inst, symbolic_file=r"..\..\etc\passwd", data_file=""),
        encoding="utf-8",
    )
    d_trav = reader.parse_cdfx_file(p_trav)
    assert d_trav.refused is False
    origin_trav, nf_trav = _origin_fields(d_trav)
    assert all("\\" not in v for v in nf_trav.values()), f"traversal backslash leaked: {nf_trav}"
    assert all(".." not in v.split("/") for v in nf_trav.values()), (
        f"traversal segments not neutralized: {nf_trav}"
    )
    origin_dump = _dataclass_text_dump(origin_trav).lower()
    diag_dump = " ".join(d_trav.diagnostics).lower()
    trav_flagged = (
        any(tok in diag_dump for tok in ("..", "travers", "origin", "parent", "neutraliz"))
        or any(tok in origin_dump for tok in ("travers", "true"))
        or any(
            bool(getattr(origin_trav, f.name))
            for f in dataclasses.fields(origin_trav)
            if any(k in f.name.lower() for k in ("travers", "warn", "diag", "flag", "suspect"))
        )
    )
    assert trav_flagged, (
        f"traversal was not flagged in diagnostics or origin metadata: "
        f"origin={origin_trav!r}, diagnostics={d_trav.diagnostics!r}"
    )

    # 4e. Trailing "/." returns empty basename (F-E5-04) & control characters stripped
    dot_posix, dot_base, _ = reader.normalize_origin_path("a/b/.")
    assert dot_posix == "a/b" and dot_base == "", f"trailing dot leaked basename: {(dot_posix, dot_base)}"
    ctrl_posix, ctrl_base, _ = reader.normalize_origin_path("dir/\x07file\u202e.a2l")
    assert "\x07" not in ctrl_posix and "\u202e" not in ctrl_posix
    assert "\x07" not in ctrl_base and "\u202e" not in ctrl_base

    # --- R-CDFX.5: Collect-don't-abort on STRUCTURE, BLOB, and missing value content ---
    mixed_bad_xml = _wrap_cdfx(
        """          <SW-INSTANCE>
            <SHORT-NAME>BAD_STRUCTURE</SHORT-NAME>
            <CATEGORY>STRUCTURE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>BAD_BLOB</SHORT-NAME>
            <CATEGORY>BLOB</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><VT>CAFEBABE</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>BAD_MISSING_VAL</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>GOOD_SURVIVOR</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>42</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>"""
    )
    bad_path = tmp_path / "collect_dont_abort.cdfx"
    bad_path.write_text(mixed_bad_xml, encoding="utf-8")
    bad_doc = reader.parse_cdfx_file(bad_path)

    assert bad_doc.refused is False
    bad_by_name = {inst.short_name: inst for inst in bad_doc.instances}
    assert "GOOD_SURVIVOR" in bad_by_name
    assert bad_by_name["GOOD_SURVIVOR"].category == "VALUE"
    assert _flatten_strs(bad_by_name["GOOD_SURVIVOR"].values) == ["42"]
    assert bad_by_name["GOOD_SURVIVOR"].parse_diagnostic == ""

    for bad_name in ("BAD_STRUCTURE", "BAD_BLOB", "BAD_MISSING_VAL"):
        inst = bad_by_name.get(bad_name)
        inst_diag = inst.parse_diagnostic if inst is not None else ""
        doc_diags = [d for d in bad_doc.diagnostics if bad_name in d]
        assert inst_diag or doc_diags, (
            f"expected per-instance diagnostic for {bad_name}; "
            f"inst={inst!r}, doc.diagnostics={bad_doc.diagnostics!r}"
        )
        if bad_name in ("BAD_STRUCTURE", "BAD_BLOB") and inst is not None:
            assert inst.category == "UNSUPPORTED"


# ---------------------------------------------------------------------------
# Test 4 — R-CDFX.6, R-CDFX.7, R-CDFX.8, R-CDFX.12: Reconciler, Warnings, Blocks, mem_map
# ---------------------------------------------------------------------------


def test_r_cdfx_6_7_8_12_reconciles_encodes_warnings_blocks_and_unchanged(
    tmp_path: Path,
) -> None:
    """Verify R-CDFX.6, R-CDFX.7, R-CDFX.8, and R-CDFX.12 reconciliation and classification rules."""
    reader = _load_reader()
    importer = _load_importer()
    a2l_mod = _load_a2l()

    assert set(importer.CDFX_STATUS_ORDER) == {"ready", "warning", "blocked", "unchanged"}

    synth_a2l = _parse_synth_a2l(tmp_path)
    v171_a2l = a2l_mod.parse_a2l_file(V171_A2L_PATH)
    assert v171_a2l["errors"] == []

    # --- R-CDFX.6 refusal guards ---
    refused_doc = reader.parse_cdfx_file(tmp_path / "nonexistent.cdfx")
    assert refused_doc.refused is True
    plan_from_refused_doc = importer.reconcile_cdfx_with_a2l(refused_doc, synth_a2l)
    assert plan_from_refused_doc.refused is True

    valid_min_path = tmp_path / "valid_min.cdfx"
    valid_min_path.write_text(
        _wrap_cdfx(
            "          <SW-INSTANCE><SHORT-NAME>CAL_SCALAR_U16</SHORT-NAME>"
            "<CATEGORY>VALUE</CATEGORY><SW-VALUE-CONT><UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>"
            "<SW-VALUES-PHYS><V>100</V></SW-VALUES-PHYS></SW-VALUE-CONT></SW-INSTANCE>"
        ),
        encoding="utf-8",
    )
    valid_min_doc = reader.parse_cdfx_file(valid_min_path)
    assert valid_min_doc.refused is False

    assert importer.reconcile_cdfx_with_a2l(valid_min_doc, None).refused is True
    errored_a2l = dict(synth_a2l, errors=["fatal A2L parse error"])
    assert importer.reconcile_cdfx_with_a2l(valid_min_doc, errored_a2l).refused is True

    # --- R-CDFX.6 exact raw byte encoding on clean synthetic A2L (mem_map=None) ---
    clean_synth_cdfx = tmp_path / "clean_synth.cdfx"
    clean_synth_cdfx.write_text(
        _wrap_cdfx(
            """          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_U16</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>1234</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_F32</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>degC</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><VF>25.5</VF></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_S16</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>-</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>-42</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_BOOL_FLAG</SHORT-NAME>
            <CATEGORY>BOOLEAN</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><VT>true</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_BOOL_FALSE</SHORT-NAME>
            <CATEGORY>BOOLEAN</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><VT>false</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_MODE_ENUM</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><VT>SPORT</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SW_LABEL</SHORT-NAME>
            <CATEGORY>ASCII</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><VT>ECU_V2</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_GAIN_ARRAY</SHORT-NAME>
            <CATEGORY>VAL_BLK</CATEGORY>
            <SW-VALUE-CONT>
              <SW-VALUES-PHYS><V>10</V><V>20</V><V>30</V><V>40</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_TORQUE_CURVE</SHORT-NAME>
            <CATEGORY>CURVE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>Nm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>100</V><V>200</V><V>300</V><V>400</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>STD_AXIS</CATEGORY>
                <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
                <SW-VALUES-PHYS><V>1000</V><V>2000</V><V>3000</V><V>4000</V></SW-VALUES-PHYS>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_IGN_MAP</SHORT-NAME>
            <CATEGORY>MAP</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>degC</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <VG><V>100</V><V>110</V></VG>
                <VG><V>110</V><V>120</V></VG>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>STD_AXIS</CATEGORY>
                <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
                <SW-VALUES-PHYS><V>1000</V><V>2000</V></SW-VALUES-PHYS>
              </SW-AXIS-CONT>
              <SW-AXIS-CONT>
                <CATEGORY>STD_AXIS</CATEGORY>
                <UNIT-DISPLAY-NAME>Nm</UNIT-DISPLAY-NAME>
                <SW-VALUES-PHYS><V>50</V><V>150</V></SW-VALUES-PHYS>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
          </SW-INSTANCE>"""
        ),
        encoding="utf-8",
    )
    clean_doc = reader.parse_cdfx_file(clean_synth_cdfx)
    assert clean_doc.refused is False
    clean_plan = importer.reconcile_cdfx_with_a2l(clean_doc, synth_a2l, mem_map=None)
    assert clean_plan.refused is False

    clean_items = {it.short_name: it for it in clean_plan.items}
    expected_synth_bytes = {
        "CAL_SCALAR_U16": tuple(struct.pack("<H", 1234)),
        "CAL_SCALAR_F32": tuple(struct.pack("<f", 25.5)),
        "CAL_SCALAR_S16": tuple(struct.pack("<h", -42)),
        "CAL_BOOL_FLAG": (0x01,),
        "CAL_BOOL_FALSE": (0x00,),
        "CAL_MODE_ENUM": (0x02,),
        "CAL_SW_LABEL": tuple(b"ECU_V2\x00\x00"),
        "CAL_GAIN_ARRAY": tuple(struct.pack("<4H", 10, 20, 30, 40)),
        "CAL_TORQUE_CURVE": tuple(
            struct.pack("<H4H4H", 4, 1000, 2000, 3000, 4000, 100, 200, 300, 400)
        ),
        "CAL_IGN_MAP": tuple(
            struct.pack("<HH2H2H4H", 2, 2, 1000, 2000, 50, 150, 100, 110, 110, 120)
        ),
    }
    for name, exp_bytes in expected_synth_bytes.items():
        it = clean_items[name]
        assert it.status == "ready", f"{name}: expected ready, got {it.status} ({_item_messages(it)})"
        assert tuple(it.encoded_bytes) == exp_bytes, f"{name}: wrong encoded bytes"

    # --- R-CDFX.6 + R-CDFX.8 on real ASAP2_Demo_V171.a2l ---
    v171_cdfx = tmp_path / "v171_mix.cdfx"
    v171_cdfx.write_text(
        _wrap_cdfx(
            """          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.SCALAR.SLONG.IDENTICAL</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>123456</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.ASCII.UBYTE.NUMBER_42</SHORT-NAME>
            <CATEGORY>ASCII</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><VT>HELLO_V171</VT></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.ARRAY.SWORD.MATRIX_DIM_6.ROW_DIR</SHORT-NAME>
            <CATEGORY>VAL_BLK</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>-10</V><V>0</V><V>10</V><V>20</V><V>30</V><V>40</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.CURVE.COM_AXIS</SHORT-NAME>
            <CATEGORY>CURVE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <V>1</V><V>2</V><V>3</V><V>4</V><V>5</V><V>6</V><V>7</V><V>8</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>COM_AXIS</CATEGORY>
                <SW-INSTANCE-REF>ASAM.C.AXIS_PTS.UBYTE_8</SW-INSTANCE-REF>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.CURVE.STD_AXIS</SHORT-NAME>
            <CATEGORY>CURVE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <V>1</V><V>2</V><V>3</V><V>4</V><V>5</V><V>6</V><V>7</V><V>8</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>STD_AXIS</CATEGORY>
                <SW-VALUES-PHYS>
                  <V>1</V><V>2</V><V>3</V><V>4</V><V>5</V><V>6</V><V>7</V><V>8</V>
                </SW-VALUES-PHYS>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.SCALAR.SWORD.IDENTICAL</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>100</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.M.SCALAR.UBYTE.IDENTICAL</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>5</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>"""
        ),
        encoding="utf-8",
    )
    v171_doc = reader.parse_cdfx_file(v171_cdfx)
    assert v171_doc.refused is False
    v171_plan = importer.reconcile_cdfx_with_a2l(v171_doc, v171_a2l, mem_map=None)
    assert v171_plan.refused is False
    v171_items = {it.short_name: it for it in v171_plan.items}

    assert v171_items["ASAM.C.SCALAR.SLONG.IDENTICAL"].status == "ready"
    assert tuple(v171_items["ASAM.C.SCALAR.SLONG.IDENTICAL"].encoded_bytes) == tuple(
        struct.pack("<i", 123456)
    )
    assert v171_items["ASAM.C.ASCII.UBYTE.NUMBER_42"].status == "ready"
    assert tuple(v171_items["ASAM.C.ASCII.UBYTE.NUMBER_42"].encoded_bytes) == tuple(
        b"HELLO_V171" + b"\x00" * 32
    )
    assert v171_items["ASAM.C.ARRAY.SWORD.MATRIX_DIM_6.ROW_DIR"].status == "ready"
    assert tuple(v171_items["ASAM.C.ARRAY.SWORD.MATRIX_DIM_6.ROW_DIR"].encoded_bytes) == tuple(
        struct.pack("<6h", -10, 0, 10, 20, 30, 40)
    )
    assert v171_items["ASAM.C.CURVE.COM_AXIS"].status == "ready"
    assert tuple(v171_items["ASAM.C.CURVE.COM_AXIS"].encoded_bytes) == tuple(
        struct.pack("<8h", 1, 2, 3, 4, 5, 6, 7, 8)
    )

    # V171 R-CDFX.8 blocks: A2L-DEF-ALIGNMENT, shared_with overlap, MEASUREMENT
    for blocked_v171 in (
        "ASAM.C.CURVE.STD_AXIS",
        "ASAM.C.SCALAR.SWORD.IDENTICAL",
        "ASAM.M.SCALAR.UBYTE.IDENTICAL",
    ):
        it = v171_items[blocked_v171]
        assert it.status == "blocked", f"{blocked_v171}: expected blocked, got {it.status}"
        assert tuple(it.encoded_bytes) == ()
        assert _item_messages(it), f"{blocked_v171}: missing block diagnostic"

    # --- R-CDFX.7: Warnings with non-empty encoded_bytes ---
    warn_cdfx = tmp_path / "warnings.cdfx"
    warn_cdfx.write_text(
        _wrap_cdfx(
            """          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_U16</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>6000</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_S16</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>Nm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>-250</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_F32</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>kelvin</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><VF>25.0</VF></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_BOOL_FLAG</SHORT-NAME>
            <CATEGORY>BOOLEAN</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><VT>true</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
            <SW-CS-FLAGS><FLAG>LOCKED</FLAG></SW-CS-FLAGS>
          </SW-INSTANCE>"""
        ),
        encoding="utf-8",
    )
    warn_plan = importer.reconcile_cdfx_with_a2l(
        reader.parse_cdfx_file(warn_cdfx), synth_a2l, mem_map=None
    )
    assert warn_plan.refused is False
    warn_items = {it.short_name: it for it in warn_plan.items}

    # Upper limit violation (6000 > 5000, still fits UWORD)
    assert warn_items["CAL_SCALAR_U16"].status == "warning"
    assert tuple(warn_items["CAL_SCALAR_U16"].encoded_bytes) == tuple(struct.pack("<H", 6000))
    assert _item_messages(warn_items["CAL_SCALAR_U16"])

    # Lower limit violation (-250 < -100, still fits SWORD)
    assert warn_items["CAL_SCALAR_S16"].status == "warning"
    assert tuple(warn_items["CAL_SCALAR_S16"].encoded_bytes) == tuple(struct.pack("<h", -250))
    assert _item_messages(warn_items["CAL_SCALAR_S16"])

    # Non-placeholder unit mismatch (kelvin vs degC)
    assert warn_items["CAL_SCALAR_F32"].status == "warning"
    assert tuple(warn_items["CAL_SCALAR_F32"].encoded_bytes) == tuple(struct.pack("<f", 25.0))
    assert "unit" in _item_messages(warn_items["CAL_SCALAR_F32"]).lower()

    # LOCKED flag
    assert warn_items["CAL_BOOL_FLAG"].status == "warning"
    assert tuple(warn_items["CAL_BOOL_FLAG"].encoded_bytes) == (0x01,)
    assert "locked" in _item_messages(warn_items["CAL_BOOL_FLAG"]).lower()

    # --- R-CDFX.8: Remaining block reasons on synthetic A2L (all encoded_bytes == ()) ---
    blocks_cdfx = tmp_path / "blocks.cdfx"
    blocks_cdfx.write_text(
        _wrap_cdfx(
            """          <SW-INSTANCE>
            <SHORT-NAME>LEGACY_OBSOLETE_CALIB_PARAM</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>MEAS_ENGINE_RPM</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>1500</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_BITMASK_U16</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>5</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>AXIS_COMMON_RPM</SHORT-NAME>
            <CATEGORY>COM_AXIS</CATEGORY>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>COM_AXIS</CATEGORY>
                <SW-VALUES-PHYS><V>1000</V><V>2000</V><V>3000</V><V>4000</V></SW-VALUES-PHYS>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_U16</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>500</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_U16</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>600</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_GAIN_ARRAY</SHORT-NAME>
            <CATEGORY>VAL_BLK</CATEGORY>
            <SW-VALUE-CONT>
              <SW-VALUES-PHYS><V>10</V><V>20</V><V>30</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_S16</SHORT-NAME>
            <CATEGORY>CURVE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V><V>2</V></SW-VALUES-PHYS></SW-VALUE-CONT>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>STD_AXIS</CATEGORY>
                <SW-VALUES-PHYS><V>10</V><V>20</V></SW-VALUES-PHYS>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_MODE_ENUM</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><VT>HYPERDRIVE</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_F32</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><VT>NOT_A_NUMBER</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_BOOL_FALSE</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>99999</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>UNSUP_STRUCT</SHORT-NAME>
            <CATEGORY>STRUCTURE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_RPM_CURVE_STD</SHORT-NAME>
            <CATEGORY>CURVE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>Nm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>10</V><V>20</V><V>30</V><V>40</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>"""
        ),
        encoding="utf-8",
    )
    blocks_plan = importer.reconcile_cdfx_with_a2l(
        reader.parse_cdfx_file(blocks_cdfx), synth_a2l, mem_map=None
    )
    assert blocks_plan.refused is False

    # First CAL_SCALAR_U16 succeeds; duplicate second CAL_SCALAR_U16 is blocked
    u16_items = [it for it in blocks_plan.items if it.short_name == "CAL_SCALAR_U16"]
    assert len(u16_items) == 2
    assert u16_items[0].status == "ready"
    assert u16_items[1].status == "blocked"
    assert tuple(u16_items[1].encoded_bytes) == ()

    blocks_by_name = {
        it.short_name: it for it in blocks_plan.items if it.short_name != "CAL_SCALAR_U16"
    }
    for blocked_name in (
        "LEGACY_OBSOLETE_CALIB_PARAM",
        "MEAS_ENGINE_RPM",
        "CAL_BITMASK_U16",
        "AXIS_COMMON_RPM",
        "CAL_GAIN_ARRAY",
        "CAL_SCALAR_S16",
        "CAL_MODE_ENUM",
        "CAL_SCALAR_F32",
        "CAL_BOOL_FALSE",
        "UNSUP_STRUCT",
        "CAL_RPM_CURVE_STD",
    ):
        it = blocks_by_name[blocked_name]
        assert it.status == "blocked", f"{blocked_name}: expected blocked, got {it.status}"
        assert tuple(it.encoded_bytes) == (), f"{blocked_name}: blocked item must emit 0 bytes"
        assert _item_messages(it), f"{blocked_name}: expected explicit block reason"

    # Asymmetric 2x3 MAP check (F-E5-05: ensures row/col order is not silently transposed)
    asym_a2l_path = tmp_path / "asym_map.a2l"
    asym_a2l_path.write_text(
        """ASAP2_VERSION 1 61
/begin PROJECT P "p"
  /begin MODULE M "m"
    /begin MOD_COMMON "" BYTE_ORDER MSB_LAST /end MOD_COMMON
    /begin RECORD_LAYOUT RL_MAP_2X3
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_ID "id" IDENTICAL "%6.2" "" /end COMPU_METHOD
    /begin CHARACTERISTIC ASYM_MAP "Asymmetric 2x3 map"
      MAP 0x80045000 RL_MAP_2X3 0 CM_ID 0 1000
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 3 0 100
        FIX_AXIS_PAR 0 1 3
      /end AXIS_DESCR
      /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_ID 2 0 100
        FIX_AXIS_PAR 0 1 2
      /end AXIS_DESCR
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
""",
        encoding="utf-8",
    )
    asym_cdfx = tmp_path / "asym_map.cdfx"
    asym_cdfx.write_text(
        _wrap_cdfx(
            """          <SW-INSTANCE>
            <SHORT-NAME>ASYM_MAP</SHORT-NAME>
            <CATEGORY>MAP</CATEGORY>
            <SW-VALUE-CONT>
              <SW-VALUES-PHYS>
                <VG><V>10</V><V>20</V><V>30</V></VG>
                <VG><V>40</V><V>50</V><V>60</V></VG>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>"""
        ),
        encoding="utf-8",
    )
    asym_plan = importer.reconcile_cdfx_with_a2l(
        reader.parse_cdfx_file(asym_cdfx), a2l_mod.parse_a2l_file(asym_a2l_path), mem_map=None
    )
    assert asym_plan.refused is False and len(asym_plan.items) == 1
    assert asym_plan.items[0].status == "ready"
    assert bytes(asym_plan.items[0].encoded_bytes) == struct.pack("<6H", 10, 20, 30, 40, 50, 60)

    # --- R-CDFX.12: mem_map comparison & warning precedence ---
    mem_cdfx = tmp_path / "mem_compare.cdfx"
    mem_cdfx.write_text(
        _wrap_cdfx(
            """          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_U16</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>1234</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_SCALAR_S16</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>Nm</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>50</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_BOOL_FLAG</SHORT-NAME>
            <CATEGORY>BOOLEAN</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><VT>true</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
            <SW-CS-FLAGS><FLAG>LOCKED</FLAG></SW-CS-FLAGS>
          </SW-INSTANCE>"""
        ),
        encoding="utf-8",
    )
    u16_bytes = struct.pack("<H", 1234)
    mem_map = {
        0x800100: u16_bytes[0],
        0x800101: u16_bytes[1],
        0x800120: 0x00,  # differs from struct.pack("<h", 50) == (0x32, 0x00)
        0x800121: 0x00,
        0x800130: 0x01,  # matches CAL_BOOL_FLAG, but LOCKED warning takes precedence
    }
    mem_plan = importer.reconcile_cdfx_with_a2l(
        reader.parse_cdfx_file(mem_cdfx), synth_a2l, mem_map=mem_map
    )
    assert mem_plan.refused is False
    mem_items = {it.short_name: it for it in mem_plan.items}
    assert mem_items["CAL_SCALAR_U16"].status == "unchanged"
    assert mem_items["CAL_SCALAR_S16"].status == "ready"
    assert mem_items["CAL_BOOL_FLAG"].status == "warning"


# ---------------------------------------------------------------------------
# Test 5 — R-CDFX.9, R-CDFX.10, R-CDFX.11: Patch, Check & Watchlist Target Adapters
# ---------------------------------------------------------------------------


def test_r_cdfx_9_10_11_target_adapters_patch_check_watchlist(tmp_path: Path) -> None:
    """Verify R-CDFX.9, R-CDFX.10, and R-CDFX.11 target adapters and end-to-end round-trips."""
    reader = _load_reader()
    importer = _load_importer()
    a2l_mod = _load_a2l()
    changes_io = _load_changes_io()
    changes_check = _load_changes_check()
    changes_validate = _load_changes_validate()

    v171_a2l = a2l_mod.parse_a2l_file(V171_A2L_PATH)
    assert v171_a2l["errors"] == []

    tags_by_name = {t["name"]: t for t in v171_a2l["tags"]}
    assert tags_by_name["ASAM.C.CURVE.COM_AXIS"]["length"] is None
    assert tags_by_name["ASAM.C.SCALAR.SLONG.IDENTICAL"]["length"] == 4

    cdfx_path = tmp_path / "targets_v171.cdfx"
    cdfx_path.write_text(
        _wrap_cdfx(
            """          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.SCALAR.SLONG.IDENTICAL</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>123456</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.ARRAY.SWORD.MATRIX_DIM_6.ROW_DIR</SHORT-NAME>
            <CATEGORY>VAL_BLK</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>1</V><V>2</V><V>3</V><V>4</V><V>5</V><V>6</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.CURVE.COM_AXIS</SHORT-NAME>
            <CATEGORY>CURVE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <V>10</V><V>20</V><V>30</V><V>40</V><V>50</V><V>60</V><V>70</V><V>80</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-AXIS-CONTS>
              <SW-AXIS-CONT>
                <CATEGORY>COM_AXIS</CATEGORY>
                <SW-INSTANCE-REF>ASAM.C.AXIS_PTS.UBYTE_8</SW-INSTANCE-REF>
              </SW-AXIS-CONT>
            </SW-AXIS-CONTS>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.ASCII.UBYTE.NUMBER_42</SHORT-NAME>
            <CATEGORY>ASCII</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><VT>LOCKED_STR</VT></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-CS-FLAGS><FLAG>LOCKED</FLAG></SW-CS-FLAGS>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.CURVE.STD_AXIS</SHORT-NAME>
            <CATEGORY>CURVE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS>
                <V>1</V><V>2</V><V>3</V><V>4</V><V>5</V><V>6</V><V>7</V><V>8</V>
              </SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>LEGACY_OBSOLETE_CALIB_PARAM</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT><SW-VALUES-PHYS><V>99</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>ASAM.C.SCALAR.SLONG.IDENTICAL</SHORT-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>hours</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><V>999</V></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
          </SW-INSTANCE>"""
        ),
        encoding="utf-8",
    )
    doc = reader.parse_cdfx_file(cdfx_path)
    assert doc.refused is False
    plan = importer.reconcile_cdfx_with_a2l(doc, v171_a2l, mem_map=None)
    assert plan.refused is False

    # --- R-CDFX.9: build_patch_change_document ---
    patch_doc = importer.build_patch_change_document(plan)
    assert patch_doc.format == changes_io.FORMAT_ID
    assert patch_doc.version == changes_io.FORMAT_VERSION
    assert patch_doc.kind == "change"
    assert patch_doc.encoding == "utf-8"
    assert patch_doc.value_mode == "text"
    assert len(patch_doc.entries) == 4
    assert all(e.entry_type == "bytes" for e in patch_doc.entries)
    assert changes_validate.collision_issues(patch_doc.entries) == []

    # Blocked items excluded
    blocked_addr = tags_by_name["ASAM.C.CURVE.STD_AXIS"]["address"]
    patch_by_addr = {e.address: e for e in patch_doc.entries}
    assert blocked_addr not in patch_by_addr
    assert all(e.symbol != "LEGACY_OBSOLETE_CALIB_PARAM" for e in patch_doc.entries)

    # Scalar with tag["length"] == 4 gets symbol stamped; COM_AXIS with tag["length"] is None omits symbol
    slong_addr = tags_by_name["ASAM.C.SCALAR.SLONG.IDENTICAL"]["address"]
    com_addr = tags_by_name["ASAM.C.CURVE.COM_AXIS"]["address"]
    assert patch_by_addr[slong_addr].symbol == "ASAM.C.SCALAR.SLONG.IDENTICAL"
    assert patch_by_addr[slong_addr].encoded_bytes == tuple(struct.pack("<i", 123456))
    assert patch_by_addr[com_addr].symbol is None
    assert patch_by_addr[com_addr].encoded_bytes == tuple(
        struct.pack("<8h", 10, 20, 30, 40, 50, 60, 70, 80)
    )

    # Full wire round-trip with a2l_context=v171_a2l must have zero errors
    patch_wire = changes_io.serialize_change_document(patch_doc)
    patch_rt = changes_io.parse_change_document(
        patch_wire.decode("utf-8"), a2l_context=v171_a2l
    )
    assert patch_rt.has_errors is False, f"patch round-trip errors: {patch_rt.issues}"
    assert patch_rt.issues == []
    assert len(patch_rt.entries) == len(patch_doc.entries)
    for orig, rt in zip(patch_doc.entries, patch_rt.entries):
        assert rt.address == orig.address
        assert rt.encoded_bytes == orig.encoded_bytes
        assert rt.symbol == orig.symbol

    # Explicit selected_names filtering (includes ready + warning, excludes blocked)
    ascii_addr = tags_by_name["ASAM.C.ASCII.UBYTE.NUMBER_42"]["address"]
    subset_patch = importer.build_patch_change_document(
        plan,
        selected_names=[
            "ASAM.C.CURVE.COM_AXIS",
            "ASAM.C.ASCII.UBYTE.NUMBER_42",
            "ASAM.C.CURVE.STD_AXIS",
            "LEGACY_OBSOLETE_CALIB_PARAM",
        ],
    )
    assert {e.address for e in subset_patch.entries} == {com_addr, ascii_addr}
    subset_by_addr = {e.address: e for e in subset_patch.entries}
    assert subset_by_addr[com_addr].symbol is None
    assert subset_by_addr[ascii_addr].symbol == "ASAM.C.ASCII.UBYTE.NUMBER_42"

    # --- R-CDFX.10: build_check_change_document + run_check_document ---
    check_doc = importer.build_check_change_document(plan)
    assert check_doc.format == changes_io.FORMAT_ID
    assert check_doc.version == changes_io.FORMAT_VERSION
    assert check_doc.kind == "check"
    assert check_doc.encoding == "utf-8"
    assert check_doc.value_mode == "text"
    assert len(check_doc.entries) == 4
    assert all(e.entry_type == "bytes" for e in check_doc.entries)

    check_wire = changes_io.serialize_change_document(check_doc)
    check_rt = changes_io.parse_change_document(
        check_wire.decode("utf-8"), a2l_context=v171_a2l
    )
    assert check_rt.has_errors is False, f"check round-trip errors: {check_rt.issues}"
    assert check_rt.issues == []

    # Build matching image map & ranges covering all check entries
    matching_map: dict[int, int] = {}
    ranges: list[tuple[int, int]] = []
    for entry in check_rt.entries:
        start, end = entry.addressed_range
        ranges.append((start, end))
        for offset, byte_val in enumerate(entry.encoded_bytes):
            matching_map[start + offset] = byte_val
    ranges.sort()

    pass_result = changes_check.run_check_document(
        check_rt, matching_map, ranges, None, v171_a2l["tags"]
    )
    assert pass_result.run_blocked_reason_code is None
    assert pass_result.aggregates == {
        "passed": len(check_rt.entries),
        "failed": 0,
        "uncheckable": 0,
    }
    assert all(e.result == "pass" for e in pass_result.entries)

    # Mutate one byte and re-run: exactly 1 entry must fail
    mutated_map = dict(matching_map)
    first_addr = check_rt.entries[0].address
    mutated_map[first_addr] ^= 0xFF
    fail_result = changes_check.run_check_document(
        check_rt, mutated_map, ranges, None, v171_a2l["tags"]
    )
    assert fail_result.run_blocked_reason_code is None
    assert fail_result.aggregates["failed"] == 1
    assert fail_result.aggregates["passed"] == len(check_rt.entries) - 1
    assert fail_result.entries[0].result == "fail"

    # --- R-CDFX.11: build_watchlist_symbols ---
    watchlist = importer.build_watchlist_symbols(plan)
    assert isinstance(watchlist, tuple)
    assert "LEGACY_OBSOLETE_CALIB_PARAM" not in watchlist
    assert len(watchlist) == len(set(watchlist)), f"duplicates leaked into watchlist: {watchlist}"
    expected_present = (
        "ASAM.C.SCALAR.SLONG.IDENTICAL",
        "ASAM.C.ARRAY.SWORD.MATRIX_DIM_6.ROW_DIR",
        "ASAM.C.CURVE.COM_AXIS",
        "ASAM.C.ASCII.UBYTE.NUMBER_42",
    )
    for sym in expected_present:
        assert sym in watchlist
    indices = [watchlist.index(sym) for sym in expected_present]
    assert indices == sorted(indices), f"watchlist order not preserved: {watchlist}"

    subset_wl = importer.build_watchlist_symbols(
        plan,
        selected_names=[
            "ASAM.C.SCALAR.SLONG.IDENTICAL",
            "LEGACY_OBSOLETE_CALIB_PARAM",
            "ASAM.C.CURVE.COM_AXIS",
            "ASAM.C.SCALAR.SLONG.IDENTICAL",
        ],
    )
    assert subset_wl == ("ASAM.C.SCALAR.SLONG.IDENTICAL", "ASAM.C.CURVE.COM_AXIS")


# ---------------------------------------------------------------------------
# Test 6 — R-CDFX.13, R-CDFX.14, R-CDFX.15, R-CDFX.16: Reports, Safety, Purity & Log Silence
# ---------------------------------------------------------------------------


def test_r_cdfx_13_14_15_16_reports_safety_and_purity(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Verify R-CDFX.13, R-CDFX.14, R-CDFX.15, and R-CDFX.16 reporting, escaping, purity, and zero log leaks."""
    reader = _load_reader()
    importer = _load_importer()
    reports = _load_reports()

    big_a2l = _parse_synth_a2l(tmp_path, name="big.a2l", extra_scalars=55)
    fixed_clock = lambda: datetime(2026, 12, 7, 19, 0, 0, tzinfo=timezone.utc)

    # --- R-CDFX.13: >50 items + full 8x8 MAP hex (>240 chars) + long history + collision + sorting ---
    long_history_remark = "HIST_START_" + ("h" * 260) + "_HIST_END"
    scalar_xml_parts: list[str] = []
    for idx in range(55):
        extra_meta = ""
        if idx == 0:
            extra_meta = (
                "            <SW-CS-FLAGS><FLAG>LOCKED</FLAG></SW-CS-FLAGS>\n"
                "            <SW-CS-HISTORY><CS-ENTRY>"
                "<STATE>RELEASED</STATE><DATE>2026-12-01T09:00:00Z</DATE>"
                f"<CSUS>engineer</CSUS><REMARK><P>{long_history_remark}</P></REMARK>"
                "</CS-ENTRY></SW-CS-HISTORY>\n"
            )
        scalar_xml_parts.append(
            "          <SW-INSTANCE>\n"
            f"            <SHORT-NAME>CAL_ITEM_{idx:03d}</SHORT-NAME>\n"
            "            <CATEGORY>VALUE</CATEGORY>\n"
            "            <SW-VALUE-CONT>\n"
            "              <UNIT-DISPLAY-NAME>rpm</UNIT-DISPLAY-NAME>\n"
            f"              <SW-VALUES-PHYS><V>{100 + idx}</V></SW-VALUES-PHYS>\n"
            "            </SW-VALUE-CONT>\n"
            f"{extra_meta}"
            "          </SW-INSTANCE>"
        )

    # Symmetric 8x8 MAP -> 164 bytes -> 491 chars space-separated hex (>240 char cap)
    big_map_rows = []
    for r in range(8):
        cells = "".join(f"<V>{10 + min(r, c) * 10 + max(r, c)}</V>" for c in range(8))
        big_map_rows.append(f"<VG>{cells}</VG>")
    big_map_xml = (
        "          <SW-INSTANCE>\n"
        "            <SHORT-NAME>CAL_BIG_MAP</SHORT-NAME>\n"
        "            <CATEGORY>MAP</CATEGORY>\n"
        "            <SW-VALUE-CONT>\n"
        f"              <SW-VALUES-PHYS>{''.join(big_map_rows)}</SW-VALUES-PHYS>\n"
        "            </SW-VALUE-CONT>\n"
        "            <SW-AXIS-CONTS>\n"
        "              <SW-AXIS-CONT>\n"
        "                <CATEGORY>STD_AXIS</CATEGORY>\n"
        "                <SW-VALUES-PHYS>"
        + "".join(f"<V>{(i + 1) * 500}</V>" for i in range(8))
        + "</SW-VALUES-PHYS>\n"
        "              </SW-AXIS-CONT>\n"
        "              <SW-AXIS-CONT>\n"
        "                <CATEGORY>STD_AXIS</CATEGORY>\n"
        "                <SW-VALUES-PHYS>"
        + "".join(f"<V>{(i + 1) * 50}</V>" for i in range(8))
        + "</SW-VALUES-PHYS>\n"
        "              </SW-AXIS-CONT>\n"
        "            </SW-AXIS-CONTS>\n"
        "          </SW-INSTANCE>"
    )

    big_cdfx_path = tmp_path / "big_dataset.cdfx"
    big_cdfx_path.write_text(
        _wrap_cdfx(
            "\n".join(scalar_xml_parts + [big_map_xml]),
            symbolic_file=r"C:\cal\big_proj.a2l",
            data_file="/opt/fw/big_fw.s19",
        ),
        encoding="utf-8",
    )
    big_plan = importer.reconcile_cdfx_with_a2l(
        reader.parse_cdfx_file(big_cdfx_path), big_a2l, mem_map=None
    )
    assert big_plan.refused is False
    assert len(big_plan.items) == 56

    map_item = next(it for it in big_plan.items if it.short_name == "CAL_BIG_MAP")
    assert map_item.status == "ready"
    assert len(map_item.encoded_bytes) == 164
    full_map_hex_spaced = " ".join(f"{b:02x}" for b in map_item.encoded_bytes)
    full_map_hex_compact = "".join(f"{b:02x}" for b in map_item.encoded_bytes)
    assert len(full_map_hex_spaced) > 240

    proj_dir = tmp_path / "project_root"
    proj_dir.mkdir()

    # Write MD twice -> base + -01 collision suffix
    md1 = reports.generate_cdfx_import_report(big_plan, project_dir=proj_dir, clock=fixed_clock)
    md2 = reports.generate_cdfx_import_report(big_plan, project_dir=proj_dir, clock=fixed_clock)
    assert md1.refused is False and md1.path is not None and md1.path.is_file()
    assert md2.refused is False and md2.path is not None and md2.path.is_file()
    assert md1.path.parent == proj_dir / "reports"
    assert md1.path.name == "20261207T190000Z-cdfx-import-report.md"
    assert md2.path.name == "20261207T190000Z-01-cdfx-import-report.md"
    assert reports.CDFX_IMPORT_REPORT_MD_REGEX.match(md1.path.name)
    assert reports.CDFX_IMPORT_REPORT_MD_REGEX.match(md2.path.name)

    # Write HTML twice -> base + -01 collision suffix
    html1 = reports.generate_cdfx_import_report_html(
        big_plan, project_dir=proj_dir, clock=fixed_clock
    )
    html2 = reports.generate_cdfx_import_report_html(
        big_plan, project_dir=proj_dir, clock=fixed_clock
    )
    assert html1.refused is False and html1.path is not None and html1.path.is_file()
    assert html2.refused is False and html2.path is not None and html2.path.is_file()
    assert html1.path.name == "20261207T190000Z-cdfx-import-report.html"
    assert html2.path.name == "20261207T190000Z-01-cdfx-import-report.html"
    assert reports.CDFX_IMPORT_REPORT_HTML_REGEX.match(html1.path.name)
    assert reports.CDFX_IMPORT_REPORT_HTML_REGEX.match(html2.path.name)

    # Explicit dest_input without project_dir
    explicit_dir = tmp_path / "explicit_dest"
    explicit_dir.mkdir()
    exp_md = reports.generate_cdfx_import_report(
        big_plan, project_dir=None, dest_input=str(explicit_dir), clock=fixed_clock
    )
    exp_html = reports.generate_cdfx_import_report_html(
        big_plan, project_dir=None, dest_input=str(explicit_dir), clock=fixed_clock
    )
    assert exp_md.refused is False and exp_md.path is not None and exp_md.path.parent == explicit_dir
    assert (
        exp_html.refused is False
        and exp_html.path is not None
        and exp_html.path.parent == explicit_dir
    )

    md_text = md1.path.read_text(encoding="utf-8")
    html_text = html1.path.read_text(encoding="utf-8")

    from s19_app.tui.services.markdown_safety import md_safe as _md_safe

    for label, text in (("md", md_text), ("html", html_text)):
        fmt_tok = (lambda s: _md_safe(s, limit=240)) if label == "md" else (lambda s: s)
        for idx in range(55):
            tok = fmt_tok(f"CAL_ITEM_{idx:03d}")
            assert tok in text, f"{label}: missing CAL_ITEM_{idx:03d}"
        assert fmt_tok("CAL_BIG_MAP") in text, f"{label}: missing CAL_BIG_MAP"
        assert fmt_tok("big_proj.a2l") in text and fmt_tok("big_fw.s19") in text, f"{label}: missing origin"
        assert "LOCKED" in text, f"{label}: missing flags"
        assert fmt_tok("HIST_START_") in text and fmt_tok("_HIST_END") in text, f"{label}: history truncated"
        low = text.lower()
        assert full_map_hex_spaced in low or full_map_hex_compact in low, (
            f"{label}: full 164-byte MAP hex missing or truncated"
        )

    assert "<script" not in html_text.lower()
    assert "http://" not in html_text.lower()
    assert "https://" not in html_text.lower()

    # Numeric suffix ordering (-10 ahead of -02 ahead of base) and symlink exclusion
    sort_dir = tmp_path / "sort_check"
    sort_dir.mkdir()
    f_base = sort_dir / "20261207T190000Z-cdfx-import-report.md"
    f_02 = sort_dir / "20261207T190000Z-02-cdfx-import-report.md"
    f_10 = sort_dir / "20261207T190000Z-10-cdfx-import-report.md"
    f_old = sort_dir / "20261207T180000Z-cdfx-import-report.md"
    f_html = sort_dir / "20261207T190000Z-cdfx-import-report.html"
    for fp in (f_base, f_02, f_10, f_old, f_html):
        fp.write_text("x", encoding="utf-8")
    os.symlink(f_base, sort_dir / "20261207T200000Z-cdfx-import-report.md")

    listed = reports.list_cdfx_import_reports(sort_dir)
    assert [p.name for p in listed] == [
        "20261207T190000Z-10-cdfx-import-report.md",
        "20261207T190000Z-02-cdfx-import-report.md",
        "20261207T190000Z-cdfx-import-report.md",
        "20261207T180000Z-cdfx-import-report.md",
    ]

    # --- R-CDFX.14: Refusal guards across BOTH MD & HTML with 0 files written ---
    no_write_dir = tmp_path / "must_stay_empty"
    no_write_dir.mkdir()
    not_a_dir = tmp_path / "not_a_dir.txt"
    not_a_dir.write_text("file", encoding="utf-8")
    refused_plan = importer.reconcile_cdfx_with_a2l(
        reader.parse_cdfx_file(tmp_path / "absent.cdfx"), big_a2l
    )
    assert refused_plan.refused is True

    refusal_calls = [
        ("empty_dest", big_plan, None, ""),
        ("none_dest", big_plan, None, None),
        ("missing_dest", big_plan, None, str(tmp_path / "does_not_exist")),
        ("file_dest", big_plan, None, str(not_a_dir)),
        ("nul_dest", big_plan, None, f"{no_write_dir}\x00evil"),
        ("refused_plan", refused_plan, no_write_dir, None),
    ]
    for label, plan_arg, proj_arg, dest_arg in refusal_calls:
        for fmt_name, fn in (
            ("md", reports.generate_cdfx_import_report),
            ("html", reports.generate_cdfx_import_report_html),
        ):
            out = fn(plan_arg, project_dir=proj_arg, dest_input=dest_arg, clock=fixed_clock)
            assert out.refused is True, f"{label}/{fmt_name}: expected refused=True"
            assert out.path is None, f"{label}/{fmt_name}: expected path=None"
            assert len(out.diagnostics) >= 1, f"{label}/{fmt_name}: expected diagnostics"
    assert list(no_write_dir.iterdir()) == [], "refused report calls wrote unexpected files"

    # --- R-CDFX.15: Hostile payloads across all 8 surfaces escaped & normalized ---
    hostile_ascii = "<script>alert(1)</script>|[x](http://e)```"
    hostile = hostile_ascii + "\u202e\u200b"
    hostile_cdfx = tmp_path / "hostile.cdfx"
    hostile_cdfx.write_text(
        _wrap_cdfx(
            f"""          <SW-INSTANCE>
            <SHORT-NAME>{xml_escape('SN_' + hostile)}</SHORT-NAME>
            <LONG-NAME>{xml_escape('LN_' + hostile)}</LONG-NAME>
            <CATEGORY>VALUE</CATEGORY>
            <SW-FEATURE-REF>{xml_escape('FR_' + hostile)}</SW-FEATURE-REF>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>{xml_escape('UN_' + hostile)}</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><VT>{xml_escape('VT_' + hostile)}</VT></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-CS-FLAGS><FLAG>{xml_escape('FL_' + hostile)}</FLAG></SW-CS-FLAGS>
            <SW-CS-HISTORY>
              <CS-ENTRY>
                <STATE>{xml_escape('ST_' + hostile)}</STATE>
                <DATE>2026-12-01T12:00:00Z</DATE>
                <CSUS>{xml_escape('US_' + hostile)}</CSUS>
                <REMARK><P>{xml_escape('HI_' + hostile)}</P></REMARK>
              </CS-ENTRY>
            </SW-CS-HISTORY>
          </SW-INSTANCE>
          <SW-INSTANCE>
            <SHORT-NAME>CAL_HOSTILE_ASCII</SHORT-NAME>
            <LONG-NAME>{xml_escape('LN2_' + hostile)}</LONG-NAME>
            <CATEGORY>ASCII</CATEGORY>
            <SW-FEATURE-REF>{xml_escape('FR2_' + hostile)}</SW-FEATURE-REF>
            <SW-VALUE-CONT>
              <UNIT-DISPLAY-NAME>{xml_escape('UN2_' + hostile)}</UNIT-DISPLAY-NAME>
              <SW-VALUES-PHYS><VT>{xml_escape('VT2_' + hostile_ascii)}</VT></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-CS-FLAGS><FLAG>{xml_escape('FL2_' + hostile)}</FLAG></SW-CS-FLAGS>
          </SW-INSTANCE>""",
            symbolic_file=f"C:\\cal\\OR_{hostile}.a2l",
            data_file=f"/opt/cal/ORD_{hostile}.s19",
        ),
        encoding="utf-8",
    )
    hostile_plan = importer.reconcile_cdfx_with_a2l(
        reader.parse_cdfx_file(hostile_cdfx), big_a2l, mem_map=None
    )
    assert hostile_plan.refused is False

    hostile_dir = tmp_path / "hostile_reports"
    hostile_dir.mkdir()
    h_md = reports.generate_cdfx_import_report(
        hostile_plan, project_dir=None, dest_input=str(hostile_dir), clock=fixed_clock
    )
    h_html = reports.generate_cdfx_import_report_html(
        hostile_plan, project_dir=None, dest_input=str(hostile_dir), clock=fixed_clock
    )
    assert h_md.refused is False and h_md.path is not None
    assert h_html.refused is False and h_html.path is not None

    h_md_text = h_md.path.read_text(encoding="utf-8")
    h_html_text = h_html.path.read_text(encoding="utf-8")

    # HTML safety: zero raw <script>, BiDi RLO, or ZWSP; escaped hostile surfaces rendered
    assert "<script>" not in h_html_text.lower()
    assert "\u202e" not in h_html_text
    assert "\u200b" not in h_html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in h_html_text
    assert "SN_" in h_html_text and "OR_" in h_html_text

    # Markdown safety: zero BiDi/ZWSP, zero unescaped <script>, neutralized links & fences, uniform pipes
    assert "\u202e" not in h_md_text
    assert "\u200b" not in h_md_text
    assert re.search(r"(?<!\\)<script", h_md_text, re.IGNORECASE) is None
    assert "[x](http://e)" not in h_md_text
    assert _md_safe("SN_", limit=240) in h_md_text and _md_safe("OR_", limit=240) in h_md_text

    table_block: list[str] = []

    def _assert_table_uniform(rows: Sequence[str]) -> None:
        if not rows:
            return
        expected_pipes = len(re.findall(r"(?<!\\)\|", rows[0]))
        assert expected_pipes >= 3
        for row in rows:
            assert "```" not in row, f"raw triple backticks leaked into MD table cell: {row!r}"
            actual_pipes = len(re.findall(r"(?<!\\)\|", row))
            assert actual_pipes == expected_pipes, (
                f"GFM table pipe count drift ({actual_pipes} != {expected_pipes}): {row!r}"
            )

    found_tables = 0
    for line in h_md_text.splitlines():
        if line.startswith("|") and line.endswith("|"):
            table_block.append(line)
        else:
            if table_block:
                _assert_table_uniform(table_block)
                found_tables += 1
                table_block = []
    if table_block:
        _assert_table_uniform(table_block)
        found_tables += 1
    assert found_tables >= 1, "expected at least one Markdown table in CDFX report"

    # --- R-CDFX.16: AST purity scan across all 3 modules + DEBUG caplog silence ---
    services_dir = REPO_ROOT / "s19_app" / "tui" / "services"
    for module_file in (
        services_dir / "cdfx_reader.py",
        services_dir / "cdfx_import_service.py",
        services_dir / "artifact_diff_report_service.py",
    ):
        assert module_file.is_file(), f"missing service module: {module_file}"
        tree = ast.parse(module_file.read_text(encoding="utf-8"), filename=str(module_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.name
                    assert name != "textual" and not name.startswith("textual."), (
                        f"{module_file.name}: forbidden textual import {name!r}"
                    )
                    assert "insight_style" not in name, (
                        f"{module_file.name}: forbidden insight_style import {name!r}"
                    )
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert mod != "textual" and not mod.startswith("textual."), (
                    f"{module_file.name}: forbidden textual from-import {mod!r}"
                )
                assert "insight_style" not in mod, (
                    f"{module_file.name}: forbidden insight_style from-import {mod!r}"
                )
                for alias in node.names:
                    assert "insight_style" not in alias.name, (
                        f"{module_file.name}: forbidden insight_style symbol import {alias.name!r}"
                    )

    # caplog DEBUG silence across parse, reconcile, report, and refusal paths
    secret_payload = "CDFX_SECRET_PAYLOAD_CANARY_77419"
    canary_valid = tmp_path / "canary_valid.cdfx"
    canary_valid.write_text(
        _wrap_cdfx(
            f"""          <SW-INSTANCE>
            <SHORT-NAME>CAL_HOSTILE_ASCII</SHORT-NAME>
            <LONG-NAME>{secret_payload}</LONG-NAME>
            <CATEGORY>ASCII</CATEGORY>
            <SW-VALUE-CONT>
              <SW-VALUES-PHYS><VT>{secret_payload}</VT></SW-VALUES-PHYS>
            </SW-VALUE-CONT>
            <SW-CS-HISTORY>
              <CS-ENTRY>
                <STATE>MODIFIED</STATE>
                <CSUS>{secret_payload}</CSUS>
                <REMARK><P>{secret_payload}</P></REMARK>
              </CS-ENTRY>
            </SW-CS-HISTORY>
          </SW-INSTANCE>""",
            symbolic_file=f"C:\\cal\\{secret_payload}.a2l",
            data_file=f"/opt/{secret_payload}.s19",
        ),
        encoding="utf-8",
    )
    canary_xxe = tmp_path / "canary_xxe.cdfx"
    canary_xxe.write_text(
        f'<?xml version="1.0"?><!DOCTYPE foo><MSRSW>{secret_payload}</MSRSW>\n',
        encoding="utf-8",
    )
    canary_out = tmp_path / "canary_reports"
    canary_out.mkdir()

    caplog.set_level(logging.DEBUG)
    caplog.clear()

    c_doc = reader.parse_cdfx_file(canary_valid)
    c_refused_doc = reader.parse_cdfx_file(canary_xxe)
    c_plan = importer.reconcile_cdfx_with_a2l(c_doc, big_a2l, mem_map=None)
    c_refused_plan = importer.reconcile_cdfx_with_a2l(c_refused_doc, big_a2l, mem_map=None)
    reports.generate_cdfx_import_report(
        c_plan, project_dir=None, dest_input=str(canary_out), clock=fixed_clock
    )
    reports.generate_cdfx_import_report_html(
        c_plan, project_dir=None, dest_input=str(canary_out), clock=fixed_clock
    )
    reports.generate_cdfx_import_report(
        c_refused_plan, project_dir=None, dest_input=str(canary_out), clock=fixed_clock
    )
    reports.generate_cdfx_import_report_html(
        c_refused_plan, project_dir=None, dest_input=str(canary_out), clock=fixed_clock
    )

    logged_text = "\n".join(rec.getMessage() for rec in caplog.records)
    assert secret_payload not in logged_text, (
        f"secret payload leaked to DEBUG logs: {logged_text!r}"
    )


# ---------------------------------------------------------------------------
# R-CDFX.25 .. R-CDFX.28 — Round-to-nearest CDFX encoding, hard EXTENDED_LIMITS,
# float64/converted ULP parity, partial-axis refusal, and ignored-axis warnings
# ---------------------------------------------------------------------------


def _build_round_limits_a2l(tmp_path: Path) -> dict:
    """Parse a focused A2L covering rounding, extended limits (including
    AXIS_DESCR EXTENDED_LIMITS), float64/converted ULP boundaries, and axes."""
    a2l_mod = _load_a2l()
    a2l_path = tmp_path / "cdfx_round_limits.a2l"
    a2l_path.write_text(
        """ASAP2_VERSION 1 71
/begin PROJECT P_RND "CDFX round-to-nearest and limits"
  /begin MODULE M_RND "ECU"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
      ALIGNMENT_BYTE 1
      ALIGNMENT_WORD 2
      ALIGNMENT_LONG 4
      ALIGNMENT_INT64 8
      ALIGNMENT_FLOAT64_IEEE 8
    /end MOD_COMMON

    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_S16
      FNC_VALUES 1 SWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_U64
      FNC_VALUES 1 A_UINT64 COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_F64
      FNC_VALUES 1 FLOAT64_IEEE COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_CURVE_STD_X3
      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT
      FNC_VALUES 2 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_MAP_STD_2X3
      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT
      AXIS_PTS_Y 2 UWORD INDEX_INCR DIRECT
      FNC_VALUES 3 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_AXIS_ONLY
      AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT
    /end RECORD_LAYOUT

    /begin COMPU_METHOD CM_X3 "x3"
      LINEAR "%.0" ""
      COEFFS_LINEAR 3.0 0.0
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_1E8 "1e8"
      LINEAR "%10.0" ""
      COEFFS_LINEAR 100000000.0 0.0
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_F64 "f64"
      LINEAR "%.4" ""
      COEFFS_LINEAR 6.483416969014915 0.0
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_P1 "p1"
      LINEAR "%.3" ""
      COEFFS_LINEAR 0.1 0.0
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_Z_OFF "zoff"
      LINEAR "%.3" ""
      COEFFS_LINEAR -0.1 0.3
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_NEGZ "negz"
      LINEAR "%.2" ""
      COEFFS_LINEAR 0.003 0.002
    /end COMPU_METHOD

    /begin COMPU_VTAB VT_SMALL "Small verb table"
      TAB_VERB 3
      0 "ZERO"
      1 "ONE"
      2 "ERR"
    /end COMPU_VTAB

    /begin COMPU_METHOD CM_VERB_SMALL "Small enum"
      TAB_VERB "%s" ""
      COMPU_TAB_REF VT_SMALL
    /end COMPU_METHOD

    /begin COMPU_TAB TB_INTP ""
      TAB_INTP 3
      10 1.0
      20 3.0
      30 6.0
    /end COMPU_TAB

    /begin COMPU_METHOD CM_TABI "tabi"
      TAB_INTP "%.2" ""
      COMPU_TAB_REF TB_INTP
    /end COMPU_METHOD

    /begin COMPU_TAB TB_BOUND ""
      TAB_INTP 2
      0 0.0
      1 1.0000000005
    /end COMPU_TAB

    /begin COMPU_METHOD CM_TAB_BOUND "tab bound"
      TAB_INTP "%.2" ""
      COMPU_TAB_REF TB_BOUND
    /end COMPU_METHOD

    /begin CHARACTERISTIC C_X3_OPEN "Scalar LINEAR 3.0 open limits"
      VALUE 0x810000 RL_U16 0 CM_X3 0 6000
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_X3_LIM5000 "Scalar LINEAR 3.0 post-encode declared overrun"
      VALUE 0x810010 RL_U16 0 CM_X3 0 5000
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_X3_EXT5000 "Scalar LINEAR 3.0 post-encode EXTENDED block"
      VALUE 0x810020 RL_U16 0 CM_X3 0 5000
      EXTENDED_LIMITS 0 5000
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_X3_EXT5010 "Scalar LINEAR 3.0 declared 0..5000 ext 0..5010"
      VALUE 0x810030 RL_U16 0 CM_X3 0 5000
      EXTENDED_LIMITS 0 5010
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_EXT_BELOW "Scalar below EXTENDED_LIMITS"
      VALUE 0x810034 RL_S16 0 NO_COMPU_METHOD 0 5000
      EXTENDED_LIMITS -30 5010
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_LOWER_POST "Scalar post-encode lower limit overrun"
      VALUE 0x810038 RL_U16 0 CM_X3 1 6000
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_NEGZ "Scalar signed-zero -0.00 post-encode lower limit"
      VALUE 0x81003C RL_S16 0 CM_NEGZ 0.0 10.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_1E8 "Scalar empty-notices rounding overrun"
      VALUE 0x810040 RL_U16 0 CM_1E8 0 99999999.9
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_TABI "Scalar TAB_INTP"
      VALUE 0x810050 RL_U16 0 CM_TABI 0.0 10.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_TAB_BOUND "Scalar TAB_INTP near-table overrun"
      VALUE 0x810060 RL_U16 0 CM_TAB_BOUND 0.0 1.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_U64 "Scalar A_UINT64 IDENTICAL"
      VALUE 0x810080 RL_U64 0 NO_COMPU_METHOD 0 10000000000000
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_F64 "Scalar FLOAT64 ULP boundary"
      VALUE 0x810090 RL_F64 0 CM_F64 -1000.0 1000.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_P1 "Scalar LINEAR 0.1 at 0.3"
      VALUE 0x8100A0 RL_U16 0 CM_P1 0.0 0.3
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_Z_OFF "Scalar zero-bound offset"
      VALUE 0x8100B0 RL_U16 0 CM_Z_OFF 0.0 0.3
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_DBLMAX "Scalar 0..DBL_MAX"
      VALUE 0x8100C0 RL_F64 0 NO_COMPU_METHOD 0.0 1.7976931348623157e+308
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_BLK_25 "VAL_BLK 25 non-integral"
      VAL_BLK 0x810100 RL_U16 0 CM_X3 0 6000
      MATRIX_DIM 25
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_BLK_POST "VAL_BLK post-encode overrun"
      VAL_BLK 0x810180 RL_U16 0 CM_X3 0 5000
      MATRIX_DIM 2
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_BLK_MIXED "VAL_BLK mixed-side lower pre-warn upper post-encode"
      VAL_BLK 0x810190 RL_S16 0 CM_X3 0 5000
      MATRIX_DIM 2
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_BLK_EXT "VAL_BLK with EXTENDED_LIMITS"
      VAL_BLK 0x8101A0 RL_U16 0 CM_X3 0 5000
      MATRIX_DIM 2
      EXTENDED_LIMITS 0 5010
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_BLK_F64 "VAL_BLK FLOAT64 ULP"
      VAL_BLK 0x8101C0 RL_F64 0 CM_F64 -1000.0 1000.0
      MATRIX_DIM 2
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_BLK_ZOFF "VAL_BLK zero-bound offset ULP"
      VAL_BLK 0x8101D8 RL_U16 0 CM_Z_OFF 0.0 0.3
      MATRIX_DIM 2
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_BLK_LOWER "VAL_BLK post-encode lower limit overrun"
      VAL_BLK 0x8101E0 RL_U16 0 CM_X3 1 6000
      MATRIX_DIM 2
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_BLK_VERB "VAL_BLK TAB_VERB strict limits"
      VAL_BLK 0x8101E8 RL_U16 0 CM_VERB_SMALL 0 1
      MATRIX_DIM 2
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_CRV_STD "CURVE STD_AXIS with AXIS_DESCR EXTENDED_LIMITS"
      CURVE 0x810200 RL_CURVE_STD_X3 0 CM_X3 0 5000
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_X3 4 0 5000
        MONOTONY STRICT_INCREASE
        EXTENDED_LIMITS 0 8000
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_CRV_STD_POST "CURVE STD_AXIS post-encode axis overrun (no ext)"
      CURVE 0x810240 RL_CURVE_STD_X3 0 CM_X3 0 6000
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_X3 3 0 5000
        MONOTONY STRICT_INCREASE
        EXTENDED_LIMITS a b
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_MAP_2X3 "MAP 2x3 with STD_AXIS X and Y"
      MAP 0x810280 RL_MAP_STD_2X3 0 CM_X3 0 6000
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_X3 2 0 6000
        MONOTONY STRICT_INCREASE
      /end AXIS_DESCR
      /begin AXIS_DESCR
        STD_AXIS NO_INPUT_QUANTITY CM_X3 3 0 6000
        MONOTONY STRICT_INCREASE
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin AXIS_PTS AX_SHARED_RPM "Shared COM_AXIS"
      0x810300 NO_INPUT_QUANTITY RL_AXIS_ONLY 0 NO_COMPU_METHOD 4 0 8000
    /end AXIS_PTS

    /begin CHARACTERISTIC C_CRV_COM "CURVE COM_AXIS"
      CURVE 0x810320 RL_U16 0 NO_COMPU_METHOD 0 6000
      /begin AXIS_DESCR
        COM_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 8000
        AXIS_PTS_REF AX_SHARED_RPM
      /end AXIS_DESCR
    /end CHARACTERISTIC

    /begin CHARACTERISTIC C_CRV_FIX "CURVE FIX_AXIS"
      CURVE 0x810340 RL_U16 0 NO_COMPU_METHOD 0 6000
      /begin AXIS_DESCR
        FIX_AXIS NO_INPUT_QUANTITY NO_COMPU_METHOD 4 0 8000
        FIX_AXIS_PAR 0 1 4
      /end AXIS_DESCR
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
""",
        encoding="utf-8",
    )
    parsed = a2l_mod.parse_a2l_file(a2l_path)
    assert parsed["errors"] == [], parsed["errors"]
    return parsed


def _reconcile_xml(tmp_path: Path, name: str, body_xml: str, a2l_data: dict, *, mem_map=None) -> dict:
    reader = _load_reader()
    importer = _load_importer()
    cdfx_path = tmp_path / name
    cdfx_path.write_text(_wrap_cdfx(body_xml), encoding="utf-8")
    doc = reader.parse_cdfx_file(cdfx_path)
    assert doc.refused is False, doc.refusal_reason
    plan = importer.reconcile_cdfx_with_a2l(doc, a2l_data, mem_map=mem_map)
    assert plan.refused is False, plan.refusal_reason
    return {it.short_name: it for it in plan.items}


def test_r_cdfx_25_1_round_to_nearest_scalar_and_post_encode_overruns(tmp_path: Path) -> None:
    """R-CDFX.25/1: scalar round-to-nearest, post-encode declared overruns
    (including empty-notices LINEAR 1e8 and TAB_INTP FORMAT %.2), TAB_INTP
    off-grid, mem_map warning precedence, and range/A_UINT64 > 2^53 blocks."""
    a2l_data = _build_round_limits_a2l(tmp_path)
    xml = """
      <SW-INSTANCE>
        <SHORT-NAME>C_X3_OPEN</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>5000</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_X3_LIM5000</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>5000</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_1E8</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>99999999.9</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_TABI</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>2.1</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_TAB_BOUND</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>1.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_U64</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>9007199254740993</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_LOWER_POST</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_NEGZ</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>0.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
    """
    items = _reconcile_xml(tmp_path, "r25_1.cdfx", xml, a2l_data)

    # 1. Scalar LINEAR 3.0 5000 (limits 0..6000) -> raw 1667, warning naming 5001
    it_open = items["C_X3_OPEN"]
    assert it_open.status == "warning", it_open
    assert bytes(it_open.encoded_bytes) == struct.pack("<H", 1667)
    assert any("5001" in w and "rounded" in w for w in it_open.warnings), it_open.warnings

    # 2. Scalar LINEAR 3.0 5000 (limits 0..5000, no ext) -> raw 1667, BOTH rounding and post-encode limit warning
    it_lim = items["C_X3_LIM5000"]
    assert it_lim.status == "warning", it_lim
    assert bytes(it_lim.encoded_bytes) == struct.pack("<H", 1667)
    assert any("rounded" in w and "5001" in w for w in it_lim.warnings), it_lim.warnings
    assert any("upper limit 5000" in w and "5001" in w for w in it_lim.warnings), it_lim.warnings

    # 3. Empty-notices rounding overrun: UWORD LINEAR 1e8 99999999.9 -> 100000000 > 99999999.9 (E3 F-3)
    it_1e8 = items["C_1E8"]
    assert it_1e8.status == "warning", it_1e8
    assert bytes(it_1e8.encoded_bytes) == struct.pack("<H", 1)
    assert any("upper limit" in w and "100000000" in w for w in it_1e8.warnings), it_1e8.warnings

    # 4. TAB_INTP off-grid 2.1 -> raw 16 (2.2) with notice
    it_ti = items["C_TABI"]
    assert it_ti.status == "warning", it_ti
    assert bytes(it_ti.encoded_bytes) == struct.pack("<H", 16)
    assert any("2.2" in w for w in it_ti.warnings), it_ti.warnings

    # 5. TAB_INTP near-table overrun with coarse FORMAT %.2 -> warning names 1.0000000005, not '1.00' (E3 F-3, F-6)
    it_tb = items["C_TAB_BOUND"]
    assert it_tb.status == "warning", it_tb
    assert bytes(it_tb.encoded_bytes) == struct.pack("<H", 1)
    assert any("1.0000000005" in w and "upper limit" in w for w in it_tb.warnings), it_tb.warnings

    # 6. Exact A_UINT64 > 2^53 stays blocked with 0 bytes
    it_u64 = items["C_U64"]
    assert it_u64.status == "blocked" and it_u64.encoded_bytes == (), it_u64

    # 6b. Scalar post-encode LOWER limit overrun + signed-zero -0.00 fallback (E5 F-10, F-13)
    it_lo = items["C_LOWER_POST"]
    assert it_lo.status == "warning" and bytes(it_lo.encoded_bytes) == struct.pack("<H", 0)
    assert any("below A2L lower limit 1" in w and "0" in w for w in it_lo.warnings), it_lo.warnings
    it_nz = items["C_NEGZ"]
    assert it_nz.status == "warning" and bytes(it_nz.encoded_bytes) == struct.pack("<h", -1)
    assert any("-0.001" in w and "below A2L lower limit 0.0" in w for w in it_nz.warnings), it_nz.warnings

    # 7. Rounded bytes matching mem_map stay 'warning' (never 'unchanged'), and out-of-datatype-range blocks
    mem_match = {0x810000: 0x83, 0x810001: 0x06}  # raw 1667 LE
    items_mm = _reconcile_xml(
        tmp_path,
        "r25_1_mm.cdfx",
        """
        <SW-INSTANCE>
          <SHORT-NAME>C_X3_OPEN</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
          <SW-VALUE-CONT><SW-VALUES-PHYS><V>5000</V></SW-VALUES-PHYS></SW-VALUE-CONT>
        </SW-INSTANCE>
        <SW-INSTANCE>
          <SHORT-NAME>C_X3_LIM5000</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
          <SW-VALUE-CONT><SW-VALUES-PHYS><V>300000</V></SW-VALUES-PHYS></SW-VALUE-CONT>
        </SW-INSTANCE>
        """,
        a2l_data,
        mem_map=mem_match,
    )
    assert items_mm["C_X3_OPEN"].status == "warning"
    assert items_mm["C_X3_LIM5000"].status == "blocked" and items_mm["C_X3_LIM5000"].encoded_bytes == ()


def test_r_cdfx_25_2_round_to_nearest_multi_element_axis_and_mixed_side(tmp_path: Path) -> None:
    """R-CDFX.25/2: VAL_BLK 25-element notice cap, VAL_BLK post-encode overrun
    and mixed-side lower+upper warnings, CURVE STD_AXIS rounding, post-encode
    axis overrun, and post-rounding monotony block."""
    a2l_data = _build_round_limits_a2l(tmp_path)
    vals_25 = "".join("<V>5000</V>" for _ in range(25))
    xml = f"""
      <SW-INSTANCE>
        <SHORT-NAME>C_BLK_25</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS>{vals_25}</SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_BLK_POST</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>5000</V><V>5000</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_BLK_MIXED</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>-3</V><V>5000</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_BLK_LOWER</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V><V>30</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_CRV_STD_POST</SHORT-NAME><CATEGORY>CURVE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>10</V><V>20</V><V>31</V></SW-VALUES-PHYS></SW-VALUE-CONT>
        <SW-AXIS-CONTS><SW-AXIS-CONT><CATEGORY>STD_AXIS</CATEGORY>
          <SW-VALUES-PHYS><V>31</V><V>62</V><V>5000</V></SW-VALUES-PHYS>
        </SW-AXIS-CONT></SW-AXIS-CONTS>
      </SW-INSTANCE>
    """
    items = _reconcile_xml(tmp_path, "r25_2.cdfx", xml, a2l_data)

    # 1. VAL_BLK 25 rounded -> 25x raw 1667, 11 bounded rounding notices (10 + 1 summary)
    it_25 = items["C_BLK_25"]
    assert it_25.status == "warning"
    assert bytes(it_25.encoded_bytes) == struct.pack("<25H", *([1667] * 25))
    assert len(it_25.warnings) == 11, it_25.warnings
    assert "25 value(s) rounded" in it_25.warnings[-1]

    # 2. VAL_BLK post-encode overrun (5000 -> 5001 > 5000) -> rounding + upper limit warning
    it_bp = items["C_BLK_POST"]
    assert it_bp.status == "warning"
    assert bytes(it_bp.encoded_bytes) == struct.pack("<2H", 1667, 1667)
    assert any("upper limit 5000" in w and "5001" in w for w in it_bp.warnings), it_bp.warnings

    # 3. Mixed-side VAL_BLK (lower pre-warned on -3, upper post-encode overrun on 5000 -> 5001) (E3 F-3)
    it_mix = items["C_BLK_MIXED"]
    assert it_mix.status == "warning"
    assert bytes(it_mix.encoded_bytes) == struct.pack("<2h", -1, 1667)
    assert any("lower limit 0" in w for w in it_mix.warnings), it_mix.warnings
    assert any("upper limit 5000" in w and "5001" in w for w in it_mix.warnings), it_mix.warnings

    # 3b. Multi-element post-encode LOWER limit overrun (E5 F-13)
    it_blo = items["C_BLK_LOWER"]
    assert it_blo.status == "warning" and bytes(it_blo.encoded_bytes) == struct.pack("<2H", 0, 10)
    assert any("rounded element value(s) below A2L lower limit 1" in w for w in it_blo.warnings), it_blo.warnings

    # 4. CURVE STD_AXIS rounds both axis & values AND emits post-encode axis upper limit warning
    it_crv = items["C_CRV_STD_POST"]
    assert it_crv.status == "warning"
    assert bytes(it_crv.encoded_bytes) == struct.pack("<6H", 10, 21, 1667, 3, 7, 10)
    assert any("axis X" in w and "upper limit 5000" in w and "5001" in w for w in it_crv.warnings), it_crv.warnings

    # 5. Post-rounding monotony collision on CURVE STD_AXIS blocks with A2L-DEF-MONOTONY
    items_mono = _reconcile_xml(
        tmp_path,
        "r25_2_mono.cdfx",
        """
        <SW-INSTANCE>
          <SHORT-NAME>C_CRV_STD_POST</SHORT-NAME><CATEGORY>CURVE</CATEGORY>
          <SW-VALUE-CONT><SW-VALUES-PHYS><V>10</V><V>20</V><V>30</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          <SW-AXIS-CONTS><SW-AXIS-CONT><CATEGORY>STD_AXIS</CATEGORY>
            <SW-VALUES-PHYS><V>29</V><V>31</V><V>60</V></SW-VALUES-PHYS>
          </SW-AXIS-CONT></SW-AXIS-CONTS>
        </SW-INSTANCE>
        """,
        a2l_data,
    )
    it_m = items_mono["C_CRV_STD_POST"]
    assert it_m.status == "blocked" and it_m.encoded_bytes == ()
    assert "A2L-DEF-MONOTONY" in it_m.block_reason


def test_r_cdfx_26_1_extended_limits_hard_block_and_ulp_tolerance(tmp_path: Path) -> None:
    """R-CDFX.26/1: hard EXTENDED_LIMITS blocks (scalar, post-rounding, VAL_BLK,
    and end-to-end parsed AXIS_DESCR STD_AXIS), soft declared warnings inside
    extended limits, float64/converted ULP ready parity, 0..DBL_MAX, A_UINT64,
    bounded 500 KB numeric warning, and 1e400 fail-closed."""
    importer = _load_importer()
    a2l_data = _build_round_limits_a2l(tmp_path)

    # Confirm malformed AXIS_DESCR EXTENDED_LIMITS a b is ignored (None) while valid parses;
    # also confirm header[6:] slice & single-arg keyword skip (E5 F-11, F-13)
    a2l_def_mod = importlib.import_module("s19_app.tui.a2l_definition")
    assert a2l_def_mod._axis_extended_limits(("STD_AXIS", "EXTENDED_LIMITS", "0", "8000", "0", "5000")) is None
    assert a2l_def_mod._axis_extended_limits(
        ("STD_AXIS", "NO_INPUT_QUANTITY", "CM_X3", "4", "0", "5000", "FORMAT", "EXTENDED_LIMITS", "0", "8000")
    ) is None
    defs = _load_importer().describe_definitions(("C_CRV_STD", "C_CRV_STD_POST"), a2l_data)
    assert defs["C_CRV_STD"].axes[0].points.extended_limits is not None
    assert (defs["C_CRV_STD"].axes[0].points.extended_limits.lower, defs["C_CRV_STD"].axes[0].points.extended_limits.upper) == (0.0, 8000.0)
    assert defs["C_CRV_STD_POST"].axes[0].points.extended_limits is None

    huge_val = "0" * 500_000 + "5001"
    xml = f"""
      <SW-INSTANCE>
        <SHORT-NAME>C_X3_EXT5000</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>5000</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_X3_EXT5010</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>5020</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_EXT_BELOW</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>-31</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_BLK_EXT</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>100</V><V>5020</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_BLK_VERB</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><VT>ZERO</VT><VT>ERR</VT></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_CRV_STD</SHORT-NAME><CATEGORY>CURVE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>30</V><V>60</V><V>90</V><V>120</V></SW-VALUES-PHYS></SW-VALUE-CONT>
        <SW-AXIS-CONTS><SW-AXIS-CONT><CATEGORY>STD_AXIS</CATEGORY>
          <SW-VALUES-PHYS><V>30</V><V>60</V><V>90</V><V>8001</V></SW-VALUES-PHYS>
        </SW-AXIS-CONT></SW-AXIS-CONTS>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_F64</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>1000.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_P1</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>0.3</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_Z_OFF</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>0.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_BLK_F64</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>-1000.0</V><V>1000.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_BLK_ZOFF</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>0.0</V><V>0.3</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_DBLMAX</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>-1000000</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_U64</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>10000000000001</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_X3_LIM5000</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>{huge_val}</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_X3_OPEN</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>1e400</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
    """
    items = _reconcile_xml(tmp_path, "r26_1.cdfx", xml, a2l_data)

    # Hard EXTENDED_LIMITS blocks (above/below scalar, post-rounding scalar, VAL_BLK, and end-to-end AXIS_DESCR STD_AXIS)
    for name in ("C_X3_EXT5000", "C_X3_EXT5010", "C_EXT_BELOW", "C_BLK_EXT", "C_CRV_STD"):
        it = items[name]
        assert it.status == "blocked" and it.encoded_bytes == (), (name, it)
        assert "A2L-DEF-EXTENDED" in it.block_reason, (name, it.block_reason)

    # Multi-element TAB_VERB keeps strict limits unrelaxed (E3 F-4, E5 F-9)
    assert items["C_BLK_VERB"].status == "blocked" and items["C_BLK_VERB"].encoded_bytes == ()
    assert "A2L-DEF-LIMITS" in items["C_BLK_VERB"].block_reason

    # Float64 and converted ULP boundaries (scalar AND array zero-bound offset) -> ready with ZERO warnings
    for name in ("C_F64", "C_P1", "C_Z_OFF", "C_BLK_F64", "C_BLK_ZOFF"):
        it = items[name]
        assert it.status == "ready" and it.warnings == (), (name, it.status, it.warnings)

    # 0..DBL_MAX (-1000000) and IDENTICAL A_UINT64 (10^13+1) still warn
    assert items["C_DBLMAX"].status == "warning" and items["C_DBLMAX"].warnings
    assert items["C_U64"].status == "warning" and items["C_U64"].warnings

    # 500 KB zero-padded value -> warning bounded <= 1024 chars (E3 F-5)
    it_huge = items["C_X3_LIM5000"]
    assert it_huge.status == "warning" and it_huge.warnings
    assert all(len(w) <= 1024 for w in it_huge.warnings), [len(w) for w in it_huge.warnings]

    # Overflowing 1e400 -> blocked cleanly, and direct _check_scalar_limits emits zero contradictory warnings (E3 F-7)
    assert items["C_X3_OPEN"].status == "blocked" and items["C_X3_OPEN"].encoded_bytes == ()
    direct_warns: list[str] = []
    d_open = importer.describe_definitions(("C_X3_OPEN",), a2l_data)["C_X3_OPEN"]
    assert importer._check_scalar_limits(d_open, "1e400", direct_warns) == (False, False)
    assert direct_warns == []

    # Soft declared-limit warning INSIDE EXTENDED_LIMITS (scalar, VAL_BLK, and AXIS_DESCR STD_AXIS)
    items_soft = _reconcile_xml(
        tmp_path,
        "r26_1_soft.cdfx",
        """
        <SW-INSTANCE>
          <SHORT-NAME>C_X3_EXT5010</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
          <SW-VALUE-CONT><SW-VALUES-PHYS><V>5004</V></SW-VALUES-PHYS></SW-VALUE-CONT>
        </SW-INSTANCE>
        <SW-INSTANCE>
          <SHORT-NAME>C_BLK_EXT</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
          <SW-VALUE-CONT><SW-VALUES-PHYS><V>300</V><V>5004</V></SW-VALUES-PHYS></SW-VALUE-CONT>
        </SW-INSTANCE>
        <SW-INSTANCE>
          <SHORT-NAME>C_CRV_STD</SHORT-NAME><CATEGORY>CURVE</CATEGORY>
          <SW-VALUE-CONT><SW-VALUES-PHYS><V>30</V><V>60</V><V>90</V><V>120</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          <SW-AXIS-CONTS><SW-AXIS-CONT><CATEGORY>STD_AXIS</CATEGORY>
            <SW-VALUES-PHYS><V>30</V><V>60</V><V>90</V><V>6000</V></SW-VALUES-PHYS>
          </SW-AXIS-CONT></SW-AXIS-CONTS>
        </SW-INSTANCE>
        """,
        a2l_data,
    )
    assert items_soft["C_X3_EXT5010"].status == "warning" and bytes(items_soft["C_X3_EXT5010"].encoded_bytes) == struct.pack("<H", 1668)
    assert items_soft["C_BLK_EXT"].status == "warning" and bytes(items_soft["C_BLK_EXT"].encoded_bytes) == struct.pack("<2H", 100, 1668)
    assert items_soft["C_CRV_STD"].status == "warning" and bytes(items_soft["C_CRV_STD"].encoded_bytes) == struct.pack("<8H", 10, 20, 30, 2000, 10, 20, 30, 40)


def test_r_cdfx_27_1_partial_axis_mismatch_blocked_with_counts(tmp_path: Path) -> None:
    """R-CDFX.27/1: partial or oversized CDFX axes (CURVE STD_AXIS 2-of-4 with
    and without mem_map, 5-of-4, MAP Y-axis 1-of-3, CURVE COM_AXIS 2-of-4) block
    with zero bytes and report both CDFX and A2L point counts."""
    a2l_data = _build_round_limits_a2l(tmp_path)
    xml = """
      <SW-INSTANCE>
        <SHORT-NAME>C_CRV_STD</SHORT-NAME><CATEGORY>CURVE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>30</V><V>60</V><V>90</V><V>120</V></SW-VALUES-PHYS></SW-VALUE-CONT>
        <SW-AXIS-CONTS><SW-AXIS-CONT><CATEGORY>STD_AXIS</CATEGORY>
          <SW-VALUES-PHYS><V>30</V><V>60</V></SW-VALUES-PHYS>
        </SW-AXIS-CONT></SW-AXIS-CONTS>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_MAP_2X3</SHORT-NAME><CATEGORY>MAP</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS>
          <VG><V>3</V><V>6</V></VG><VG><V>9</V><V>12</V></VG><VG><V>15</V><V>18</V></VG>
        </SW-VALUES-PHYS></SW-VALUE-CONT>
        <SW-AXIS-CONTS>
          <SW-AXIS-CONT><CATEGORY>STD_AXIS</CATEGORY><SW-VALUES-PHYS><V>30</V><V>60</V></SW-VALUES-PHYS></SW-AXIS-CONT>
          <SW-AXIS-CONT><CATEGORY>STD_AXIS</CATEGORY><SW-VALUES-PHYS><V>30</V></SW-VALUES-PHYS></SW-AXIS-CONT>
        </SW-AXIS-CONTS>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_CRV_COM</SHORT-NAME><CATEGORY>CURVE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>1</V><V>2</V><V>3</V><V>4</V></SW-VALUES-PHYS></SW-VALUE-CONT>
        <SW-AXIS-CONTS><SW-AXIS-CONT><CATEGORY>COM_AXIS</CATEGORY>
          <SW-VALUES-PHYS><V>100</V><V>200</V></SW-VALUES-PHYS>
        </SW-AXIS-CONT></SW-AXIS-CONTS>
      </SW-INSTANCE>
    """
    # Without mem_map
    items = _reconcile_xml(tmp_path, "r27_no_mm.cdfx", xml, a2l_data, mem_map=None)
    for name, got_n, exp_n in (("C_CRV_STD", "2", "4"), ("C_MAP_2X3", "1", "3"), ("C_CRV_COM", "2", "4")):
        it = items[name]
        assert it.status == "blocked" and it.encoded_bytes == (), (name, it)
        assert got_n in it.block_reason and exp_n in it.block_reason, (name, it.block_reason)

    # With full mem_map covering C_CRV_STD + oversized 5-of-4
    full_mm = {0x810200 + i: 0 for i in range(16)}
    items_mm = _reconcile_xml(tmp_path, "r27_mm.cdfx", xml, a2l_data, mem_map=full_mm)
    assert items_mm["C_CRV_STD"].status == "blocked" and items_mm["C_CRV_STD"].encoded_bytes == ()
    assert "2" in items_mm["C_CRV_STD"].block_reason and "4" in items_mm["C_CRV_STD"].block_reason

    items_5 = _reconcile_xml(
        tmp_path,
        "r27_5of4.cdfx",
        """
        <SW-INSTANCE>
          <SHORT-NAME>C_CRV_STD</SHORT-NAME><CATEGORY>CURVE</CATEGORY>
          <SW-VALUE-CONT><SW-VALUES-PHYS><V>30</V><V>60</V><V>90</V><V>120</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          <SW-AXIS-CONTS><SW-AXIS-CONT><CATEGORY>STD_AXIS</CATEGORY>
            <SW-VALUES-PHYS><V>30</V><V>60</V><V>90</V><V>120</V><V>150</V></SW-VALUES-PHYS>
          </SW-AXIS-CONT></SW-AXIS-CONTS>
        </SW-INSTANCE>
        """,
        a2l_data,
        mem_map=full_mm,
    )
    assert items_5["C_CRV_STD"].status == "blocked" and items_5["C_CRV_STD"].encoded_bytes == ()
    assert "5" in items_5["C_CRV_STD"].block_reason and "4" in items_5["C_CRV_STD"].block_reason


def test_r_cdfx_28_1_notice_preservation_and_ignored_com_fix_axis_warnings(tmp_path: Path) -> None:
    """R-CDFX.28/1: rounding notices preserved and deduplicated alongside
    declared-limit warnings (scalar & VAL_BLK), COM_AXIS & FIX_AXIS inline
    points emit bounded sanitized warnings, and reference-only COM_AXIS stays
    ready with zero warnings."""
    importer = _load_importer()
    a2l_data = _build_round_limits_a2l(tmp_path)
    xml = """
      <SW-INSTANCE>
        <SHORT-NAME>C_X3_EXT5010</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>5005</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_BLK_EXT</SHORT-NAME><CATEGORY>VAL_BLK</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>5005</V><V>5008</V></SW-VALUES-PHYS></SW-VALUE-CONT>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_CRV_COM</SHORT-NAME><CATEGORY>CURVE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>10</V><V>20</V><V>30</V><V>40</V></SW-VALUES-PHYS></SW-VALUE-CONT>
        <SW-AXIS-CONTS><SW-AXIS-CONT><CATEGORY>COM_AXIS</CATEGORY>
          <SW-INSTANCE-REF>AX_SHARED_RPM</SW-INSTANCE-REF>
          <SW-VALUES-PHYS><V>100</V><V>200</V><V>300</V><V>400</V></SW-VALUES-PHYS>
        </SW-AXIS-CONT></SW-AXIS-CONTS>
      </SW-INSTANCE>
      <SW-INSTANCE>
        <SHORT-NAME>C_CRV_FIX</SHORT-NAME><CATEGORY>CURVE</CATEGORY>
        <SW-VALUE-CONT><SW-VALUES-PHYS><V>10</V><V>20</V><V>30</V><V>40</V></SW-VALUES-PHYS></SW-VALUE-CONT>
        <SW-AXIS-CONTS><SW-AXIS-CONT><CATEGORY>FIX_AXIS</CATEGORY>
          <SW-VALUES-PHYS><V>0</V><V>2</V><V>4</V><V>6</V></SW-VALUES-PHYS>
        </SW-AXIS-CONT></SW-AXIS-CONTS>
      </SW-INSTANCE>
    """
    items = _reconcile_xml(tmp_path, "r28_1.cdfx", xml, a2l_data)

    # 1. Scalar outside declared (0..5000) inside extended (0..5010) + non-integral 5005 -> BOTH limit & rounding
    it_s = items["C_X3_EXT5010"]
    assert it_s.status == "warning" and bytes(it_s.encoded_bytes) == struct.pack("<H", 1668)
    assert any("upper limit 5000" in w for w in it_s.warnings), it_s.warnings
    assert any("rounded" in w and "5004" in w for w in it_s.warnings), it_s.warnings

    # 2. VAL_BLK outside declared + non-integral -> BOTH limit & rounding notices preserved
    it_b = items["C_BLK_EXT"]
    assert it_b.status == "warning" and bytes(it_b.encoded_bytes) == struct.pack("<2H", 1668, 1669)
    assert any("upper limit 5000" in w for w in it_b.warnings), it_b.warnings
    assert any("rounded" in w and "5004" in w for w in it_b.warnings), it_b.warnings

    # 3. CURVE COM_AXIS with inline points -> warning naming COM_AXIS and AX_SHARED_RPM, values encoded
    it_com = items["C_CRV_COM"]
    assert it_com.status == "warning" and bytes(it_com.encoded_bytes) == struct.pack("<4H", 10, 20, 30, 40)
    assert any("COM_AXIS" in w and "AX_SHARED_RPM" in w and "ignored" in w for w in it_com.warnings), it_com.warnings

    # 4. CURVE FIX_AXIS with inline points -> warning naming FIX_AXIS, values encoded
    it_fix = items["C_CRV_FIX"]
    assert it_fix.status == "warning" and bytes(it_fix.encoded_bytes) == struct.pack("<4H", 10, 20, 30, 40)
    assert any("FIX_AXIS" in w and "ignored" in w for w in it_fix.warnings), it_fix.warnings

    # 5. Reference-only CURVE COM_AXIS (no inline points) -> ready with ZERO warnings
    items_ref = _reconcile_xml(
        tmp_path,
        "r28_1_ref.cdfx",
        """
        <SW-INSTANCE>
          <SHORT-NAME>C_CRV_COM</SHORT-NAME><CATEGORY>CURVE</CATEGORY>
          <SW-VALUE-CONT><SW-VALUES-PHYS><V>10</V><V>20</V><V>30</V><V>40</V></SW-VALUES-PHYS></SW-VALUE-CONT>
          <SW-AXIS-CONTS><SW-AXIS-CONT><CATEGORY>COM_AXIS</CATEGORY>
            <SW-INSTANCE-REF>AX_SHARED_RPM</SW-INSTANCE-REF>
          </SW-AXIS-CONT></SW-AXIS-CONTS>
        </SW-INSTANCE>
        """,
        a2l_data,
    )
    assert items_ref["C_CRV_COM"].status == "ready" and items_ref["C_CRV_COM"].warnings == ()

    # 6. Hostile control-char + long axis_object name sanitized and bounded <= 1024 chars (E3 F-5)
    d_com = importer.describe_definitions(("C_CRV_COM",), a2l_data)["C_CRV_COM"]
    bad_axis = dataclasses.replace(d_com.axes[0], axis_object="AX_\x1b[31m_" + "A" * 500)
    d_bad = dataclasses.replace(d_com, axes=(bad_axis,))
    inst_com = _load_reader().parse_cdfx_file(tmp_path / "r28_1.cdfx").instances[2]
    hostile_warns: list[str] = []
    importer._build_multi_element_edit(inst_com, d_bad, hostile_warns)
    assert len(hostile_warns) == 1
    assert "\x1b" not in hostile_warns[0] and len(hostile_warns[0]) <= 1024


def test_r_rpt_theme_22_cdfx_html_calm_dark_7col_table_and_filter(tmp_path: Path) -> None:
    """R-RPT-THEME.22: CDFX HTML uses Calm Dark + print CSS, 7-col table, KPIs, SVG bar, CSS filter, fail-closed blocked."""
    from dataclasses import replace as dc_replace
    from s19_app.tui.services import artifact_diff_report_service as reports
    from s19_app.tui.services.cdfx_import_service import (
        CDFX_STATUS_BLOCKED,
        CDFX_STATUS_READY,
        CDFX_STATUS_UNCHANGED,
        CDFX_STATUS_WARNING,
        CdfxImportItem,
        CdfxImportPlan,
        CdfxOrigin,
    )
    from s19_app.version import __version__

    fixed_clock = lambda: datetime(2026, 12, 7, 19, 0, 0, tzinfo=timezone.utc)
    origin = CdfxOrigin(
        symbolic_file_raw="../cal/demo.a2l",
        symbolic_file_name="demo.a2l",
        symbolic_file_posix="cal/demo.a2l",
        data_file_raw="../img/demo.s19",
        data_file_name="demo.s19",
        data_file_posix="img/demo.s19",
        traversal_flagged=True,
    )
    items = (
        CdfxImportItem(
            short_name="P_READY", long_name="Ready scalar", category="VALUE",
            feature_ref="F1", variant_id="V1", status=CDFX_STATUS_READY,
            address=0x8000, byte_length=2, encoded_bytes=(0x0A, 0x00),
            a2l_unit="rpm", cdfx_unit="rpm", values_preview="10", values_raw=("10",),
            axis_x=None, axis_y=None, flags=(), history=(), warnings=(),
            block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=10,
        ),
        CdfxImportItem(
            short_name="P_WARN", long_name="Warn scalar", category="VALUE",
            feature_ref="F1", variant_id="V1", status=CDFX_STATUS_WARNING,
            address=0x8004, byte_length=2, encoded_bytes=(0x96, 0x00),
            a2l_unit="rpm", cdfx_unit="rpm", values_preview="150", values_raw=("150",),
            axis_x=None, axis_y=None, flags=("LOCKED",), history=(),
            warnings=("Value 150 exceeds A2L upper limit 100",),
            block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=20,
        ),
        CdfxImportItem(
            short_name="P_BLK", long_name="Blocked item", category="VALUE",
            feature_ref="F2", variant_id="V1", status=CDFX_STATUS_BLOCKED,
            address=None, byte_length=None, encoded_bytes=(),
            a2l_unit="", cdfx_unit="Nm", values_preview="99", values_raw=("99",),
            axis_x=None, axis_y=None, flags=(), history=(), warnings=(),
            block_reason="Missing A2L symbol <script>x</script>", a2l_present=False, can_stamp_symbol=False, line_no=30,
        ),
        CdfxImportItem(
            short_name="P_UNCH", long_name="Unchanged scalar", category="VALUE",
            feature_ref="F1", variant_id="V1", status=CDFX_STATUS_UNCHANGED,
            address=0x8008, byte_length=1, encoded_bytes=(0x01,),
            a2l_unit="-", cdfx_unit="-", values_preview="1", values_raw=("1",),
            axis_x=None, axis_y=None, flags=(), history=(), warnings=(),
            block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=40,
        ),
    )
    plan = CdfxImportPlan(
        source_label="demo.cdfx",
        source_path="/tmp/demo.cdfx",
        origin=origin,
        items=items,
        counts={CDFX_STATUS_READY: 1, CDFX_STATUS_WARNING: 1, CDFX_STATUS_BLOCKED: 1, CDFX_STATUS_UNCHANGED: 1},
        diagnostics=("<img src=x onerror=1>diag",),
        refused=False,
        a2l_tag_index={},
    )
    out = reports.generate_cdfx_import_report_html(plan, project_dir=tmp_path, clock=fixed_clock)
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
    for kpi_lbl in ("Ready", "Warning", "Blocked", "Unchanged"):
        assert f'<div class="kpi-label">{kpi_lbl}</div>' in html_text
    assert '<svg role="img"' in html_text
    for seg in ("svg-ok", "svg-warn", "svg-err", "svg-muted-bar"):
        assert seg in html_text
    # Compact 7-column summary table
    items_sec = html_text.split('id="items"', 1)[1].split("</thead>", 1)[0]
    assert items_sec.count("<th>") == 7
    for col in ("Status", "Symbol", "Category", "Address / Len", "Values / Gauge", "Units", "Notes &amp; Flags"):
        assert f"<th>{col}</th>" in items_sec
    # CSS-only status filter
    assert 'class="filter-group"' in html_text
    for lbl in ("All", "Action Needed", "Blocked", "Warning", "Ready", "Unchanged"):
        assert lbl in html_text
    assert 'id="flt-cdfx-items-all" checked>' in html_text
    assert f"Tool version: {__version__}" in html_text
    assert '<div class="callout-title">Origin path safety</div>' in html_text
    assert 'class="callout callout-warn"' in html_text
    assert "<script" not in html_text.lower()
    assert "<img src=x" not in html_text.lower()
    assert "http://" not in html_text.lower() and "https://" not in html_text.lower()

    # Unknown/hostile status fails closed to blocked with normalized filter counts recomputed from rows
    hostile_item = dc_replace(items[0], status='ready" onclick="alert(1)')
    hostile_plan = dc_replace(plan, items=(hostile_item,), counts={CDFX_STATUS_READY: 99})
    hostile_html = reports._render_cdfx_html(hostile_plan, fixed_clock())
    assert "onclick" not in hostile_html.lower()
    assert '<tr data-status="blocked">' in hostile_html
    assert '<details class="item-card card-err" open data-status="blocked">' in hostile_html
    assert "All (1)" in hostile_html and "Action Needed (1)" in hostile_html and "Blocked (1)" in hostile_html and "Ready (0)" in hostile_html

    # Empty plan omits filter bar
    empty_plan = dc_replace(plan, items=(), counts={})
    empty_html = reports._render_cdfx_html(empty_plan, fixed_clock())
    assert 'class="filter-group"' not in empty_html


def test_r_rpt_theme_23_cdfx_html_gauges_map_heatmap_and_details(tmp_path: Path) -> None:
    """R-RPT-THEME.23: CDFX HTML renders gated SVG limit gauges, one-sided bound pill, 2D hm-tbl heatmap, <details> state."""
    from s19_app.tui.a2l import parse_a2l_file
    from s19_app.tui.services import artifact_diff_report_service as reports
    from s19_app.tui.services.cdfx_import_service import (
        CDFX_STATUS_BLOCKED,
        CDFX_STATUS_READY,
        CDFX_STATUS_UNCHANGED,
        CDFX_STATUS_WARNING,
        CdfxAxisData,
        CdfxHistoryEntry,
        CdfxImportItem,
        CdfxImportPlan,
        CdfxOrigin,
    )

    fixed_clock = lambda: datetime(2026, 12, 7, 19, 0, 0, tzinfo=timezone.utc)
    a2l_path = tmp_path / "g.a2l"
    a2l_path.write_text(
        """ASAP2_VERSION 1 71
/begin PROJECT P ""
  /begin MODULE M ""
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON
    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin RECORD_LAYOUT RL_U8
      FNC_VALUES 1 UBYTE ROW_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_ID "" IDENTICAL "%6.2" "rpm" /end COMPU_METHOD
    /begin COMPU_VTAB VT_MODE "" TAB_VERB 2 0 "OFF" 1 "ON" /end COMPU_VTAB
    /begin COMPU_METHOD CM_MODE "" TAB_VERB "%1.0" "" COMPU_TAB_REF VT_MODE /end COMPU_METHOD
    /begin CHARACTERISTIC P_OVER "over" VALUE 0x8000 RL_U16 0 CM_ID 0.0 100.0 /end CHARACTERISTIC
    /begin CHARACTERISTIC P_OK "ok" VALUE 0x8002 RL_U16 0 CM_ID 0.0 100.0 /end CHARACTERISTIC
    /begin CHARACTERISTIC P_TEXT "ascii" ASCII 0x8010 RL_U8 0 NO_COMPU_METHOD 0 255 NUMBER 4 /end CHARACTERISTIC
    /begin CHARACTERISTIC P_ENUM "enum" VALUE 0x8014 RL_U8 0 CM_MODE 0.0 1.0 /end CHARACTERISTIC
    /begin CHARACTERISTIC P_BOOL "flag" VALUE 0x8015 RL_U8 0 CM_ID 0.0 1.0 /end CHARACTERISTIC
  /end MODULE
/end PROJECT
""",
        encoding="utf-8",
    )
    a2l_data = parse_a2l_file(a2l_path)
    long_hex_bytes = tuple(i & 0xFF for i in range(40))
    long_remark = "REMARK_" + ("X" * 300)
    origin = CdfxOrigin("a.a2l", "a.a2l", "a.a2l", "b.s19", "b.s19", "b.s19", False)
    items = (
        CdfxImportItem(
            short_name="P_OVER", long_name="Over-limit scalar", category="VALUE",
            feature_ref="FEAT_A", variant_id="VAR_1", status=CDFX_STATUS_WARNING,
            address=0x8000, byte_length=2, encoded_bytes=(0x96, 0x00),
            a2l_unit="rpm", cdfx_unit="rpm", values_preview="150", values_raw=("150",),
            axis_x=None, axis_y=None, flags=(), history=(),
            warnings=("Value 150 exceeds A2L upper limit 100",),
            block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=1,
        ),
        CdfxImportItem(
            short_name="P_OK", long_name="In-limit scalar", category="VALUE",
            feature_ref="FEAT_A", variant_id="VAR_1", status=CDFX_STATUS_READY,
            address=0x8002, byte_length=2, encoded_bytes=(0x32, 0x00),
            a2l_unit="rpm", cdfx_unit="rpm", values_preview="50", values_raw=("50",),
            axis_x=None, axis_y=None, flags=(), history=(), warnings=(),
            block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=2,
        ),
        CdfxImportItem(
            short_name="P_TEXT", long_name="ASCII version", category="ASCII",
            feature_ref="FEAT_B", variant_id="VAR_1", status=CDFX_STATUS_READY,
            address=0x8010, byte_length=4, encoded_bytes=(0x32, 0x30, 0x32, 0x36),
            a2l_unit="", cdfx_unit="", values_preview="2026", values_raw=("2026",),
            axis_x=None, axis_y=None, flags=(), history=(), warnings=(),
            block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=3,
        ),
        CdfxImportItem(
            short_name="P_MAP2D", long_name="2D torque map", category="MAP",
            feature_ref="FEAT_C", variant_id="VAR_2", status=CDFX_STATUS_READY,
            address=0x8020, byte_length=40, encoded_bytes=long_hex_bytes,
            a2l_unit="Nm", cdfx_unit="Nm", values_preview="10, 20, 30, 40",
            values_raw=("10", "20", "30", "40"),
            axis_x=CdfxAxisData(category="STD_AXIS", unit="rpm", points=("1000", "2000"), instance_ref=""),
            axis_y=CdfxAxisData(category="STD_AXIS", unit="%", points=("20", "80"), instance_ref=""),
            flags=("LOCKED",),
            history=(CdfxHistoryEntry("2026-12-01", "eng", "REL", long_remark),),
            warnings=(), block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=4,
        ),
        CdfxImportItem(
            short_name="P_BLK", long_name="Blocked", category="VALUE",
            feature_ref="FEAT_D", variant_id="VAR_2", status=CDFX_STATUS_BLOCKED,
            address=None, byte_length=None, encoded_bytes=(),
            a2l_unit="", cdfx_unit="", values_preview="1", values_raw=("1",),
            axis_x=None, axis_y=None, flags=(), history=(), warnings=(),
            block_reason="Missing symbol", a2l_present=False, can_stamp_symbol=False, line_no=5,
        ),
        CdfxImportItem(
            short_name="P_UNCH", long_name="Unchanged", category="VALUE",
            feature_ref="FEAT_D", variant_id="VAR_2", status=CDFX_STATUS_UNCHANGED,
            address=0x8050, byte_length=1, encoded_bytes=(0x05,),
            a2l_unit="", cdfx_unit="", values_preview="5", values_raw=("5",),
            axis_x=None, axis_y=None, flags=(), history=(), warnings=(),
            block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=6,
        ),
        CdfxImportItem(
            short_name="P_ENUM", long_name="TAB_VERB enum", category="VALUE",
            feature_ref="FEAT_E", variant_id="VAR_1", status=CDFX_STATUS_READY,
            address=0x8014, byte_length=1, encoded_bytes=(0x05,),
            a2l_unit="", cdfx_unit="", values_preview="5", values_raw=("5",),
            axis_x=None, axis_y=None, flags=(), history=(), warnings=(),
            block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=7,
        ),
        CdfxImportItem(
            short_name="P_BOOL", long_name="Boolean scalar", category="BOOLEAN",
            feature_ref="FEAT_E", variant_id="VAR_1", status=CDFX_STATUS_READY,
            address=0x8015, byte_length=1, encoded_bytes=(0x01,),
            a2l_unit="", cdfx_unit="", values_preview="1", values_raw=("1",),
            axis_x=None, axis_y=None, flags=(), history=(), warnings=(),
            block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=8,
        ),
        CdfxImportItem(
            short_name="P_LOW", long_name="Below min scalar", category="VALUE",
            feature_ref="FEAT_E", variant_id="VAR_1", status=CDFX_STATUS_WARNING,
            address=0x8016, byte_length=2, encoded_bytes=(0xFB, 0xFF),
            a2l_unit="deg", cdfx_unit="deg", values_preview="-5", values_raw=("-5",),
            axis_x=None, axis_y=None, flags=(), history=(),
            warnings=("Value -5 is below A2L lower limit 0",),
            block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=9,
        ),
    )
    plan = CdfxImportPlan(
        source_label="gauge.cdfx", source_path="", origin=origin, items=items,
        counts={CDFX_STATUS_WARNING: 1, CDFX_STATUS_READY: 3, CDFX_STATUS_BLOCKED: 1, CDFX_STATUS_UNCHANGED: 1},
        diagnostics=(), refused=False, a2l_tag_index={},
    )
    # 1. With a2l_data supplied: numeric scalars get inline SVG gauges (P_OVER has svg-dot-err; P_TEXT gets NO svg!)
    out_with_a2l = reports.generate_cdfx_import_report_html(
        plan, project_dir=tmp_path, clock=fixed_clock, a2l_data=a2l_data
    )
    assert not out_with_a2l.refused and out_with_a2l.path is not None
    html_a2l = out_with_a2l.path.read_text(encoding="utf-8")
    row_over = [ln for ln in html_a2l.splitlines() if "P_OVER" in ln and "<tr " in ln][0]
    row_ok = [ln for ln in html_a2l.splitlines() if "P_OK" in ln and "<tr " in ln][0]
    row_text = [ln for ln in html_a2l.splitlines() if "P_TEXT" in ln and "<tr " in ln][0]
    row_enum = [ln for ln in html_a2l.splitlines() if "P_ENUM" in ln and "<tr " in ln][0]
    row_bool = [ln for ln in html_a2l.splitlines() if "P_BOOL" in ln and "<tr " in ln][0]
    assert "<code>150</code>" in row_over and 'class="svg-dot-err"' in row_over
    assert "<code>50</code>" in row_ok and 'class="svg-dot-ok"' in row_ok
    assert "<code>2026</code>" in row_text and "<svg" not in row_text
    # TAB_VERB enum (defn.kind != "number") MUST NOT draw an SVG gauge or false red overflow
    assert "<code>5</code>" in row_enum and "<svg" not in row_enum and "svg-dot-err" not in row_enum
    # BOOLEAN numeric scalar draws an inline SVG gauge
    assert "<code>1</code>" in row_bool and 'class="svg-dot-ok"' in row_bool
    # Direct category gate + NaN/inverted bounds guards
    ascii_cell = reports._render_cdfx_limit_gauge(items[2], a2l_limits=(0.0, 255.0))
    assert "<svg" not in ascii_cell and "<code>2026</code>" in ascii_cell
    inv_cell = reports._render_cdfx_limit_gauge(items[5], a2l_limits=(10.0, 0.0))
    assert "<svg" not in inv_cell and "pill" not in inv_cell
    nan_item = CdfxImportItem(
        short_name="P_NAN", long_name="", category="VALUE", feature_ref="", variant_id="",
        status=CDFX_STATUS_READY, address=0x10, byte_length=4, encoded_bytes=(),
        a2l_unit="", cdfx_unit="", values_preview="nan", values_raw=("nan",),
        axis_x=None, axis_y=None, flags=(), history=(), warnings=(),
        block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=11,
    )
    nan_cell = reports._render_cdfx_limit_gauge(nan_item, a2l_limits=(0.0, 100.0))
    assert "<svg" not in nan_cell and "pill" not in nan_cell

    # 2. Without a2l_data: one-sided soft-limit warnings render escaped value + Above max / Below min pills
    html_no_a2l = reports._render_cdfx_html(plan, fixed_clock(), a2l_data=None)
    row_over_no_a2l = [ln for ln in html_no_a2l.splitlines() if "P_OVER" in ln and "<tr " in ln][0]
    row_low_no_a2l = [ln for ln in html_no_a2l.splitlines() if "P_LOW" in ln and "<tr " in ln][0]
    assert "<code>150</code>" in row_over_no_a2l and "Above max 100" in row_over_no_a2l
    assert "<code>-5</code>" in row_low_no_a2l and "Below min 0" in row_low_no_a2l

    # 3. 2D MAP renders diverging <table class="hm-tbl"> with explicit mean subtitle and untruncated hex/history
    assert '<table class="hm-tbl">' in html_a2l
    assert "hm-neg2" in html_a2l and "hm-pos2" in html_a2l
    assert "Δ vs mean 25" in html_a2l
    assert long_remark in html_a2l
    assert "24 25 26 27" in html_a2l  # final 4 bytes of 40-byte encoded hex untruncated
    # Extreme float64 MAP mean does not overflow to inf/nan
    ext_map = CdfxImportItem(
        short_name="EXT_MAP", long_name="", category="MAP", feature_ref="", variant_id="",
        status=CDFX_STATUS_READY, address=0x2000, byte_length=16, encoded_bytes=(),
        a2l_unit="", cdfx_unit="", values_preview="", values_raw=("1.5e308", "1.5e308"),
        axis_x=CdfxAxisData(category="STD_AXIS", unit="", points=("0", "1"), instance_ref=""),
        axis_y=CdfxAxisData(category="STD_AXIS", unit="", points=("0",), instance_ref=""),
        flags=(), history=(), warnings=(), block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=12,
    )
    ext_hm = reports._render_cdfx_map_heatmap(ext_map)
    assert '<table class="hm-tbl">' in ext_hm and "inf" not in ext_hm.lower() and "nan" not in ext_hm.lower()

    # 4. Progressive disclosure open policy: blocked & warning open; ready & unchanged collapsed
    assert '<details class="item-card card-err" open data-status="blocked">' in html_a2l
    assert '<details class="item-card card-warn" open data-status="warning">' in html_a2l
    assert '<details class="item-card card-ok" data-status="ready">' in html_a2l
    assert '<details class="item-card card-neutral" data-status="unchanged">' in html_a2l
    # Guard >64 axis map does not render heatmap
    huge_axis = CdfxAxisData(category="STD_AXIS", unit="", points=tuple(str(i) for i in range(65)), instance_ref="")
    huge_map = CdfxImportItem(
        short_name="HUGE", long_name="", category="MAP", feature_ref="", variant_id="",
        status=CDFX_STATUS_READY, address=0x1000, byte_length=65, encoded_bytes=(),
        a2l_unit="", cdfx_unit="", values_preview="", values_raw=tuple("1" for _ in range(65)),
        axis_x=huge_axis, axis_y=CdfxAxisData(category="STD_AXIS", unit="", points=("0",), instance_ref=""),
        flags=(), history=(), warnings=(), block_reason="", a2l_present=True, can_stamp_symbol=True, line_no=9,
    )
    assert reports._render_cdfx_map_heatmap(huge_map) == ""


def test_r_rpt_theme_25_artifact_canonical_utc_and_ste100_copy(tmp_path: Path) -> None:
    """R-RPT-THEME.25: MAC, A2L, CDFX, and Full Cal MD & HTML bodies emit YYYY-MM-DD HH:MM:SS UTC and zero T..Z."""
    from s19_app.tui.services import artifact_diff_report_service as reports
    from s19_app.tui.services.a2l_compare_service import A2lCompareResult, A2lFileRef
    from s19_app.tui.services.cdfx_import_service import CdfxImportPlan, CdfxOrigin
    from s19_app.tui.services.mac_compare_service import MacCompareResult, MacFileRef
    from tests.test_full_cal_compare_report import _sample_compare_result

    ts = datetime(2026, 12, 7, 19, 0, 0, tzinfo=timezone.utc)
    expected_utc = "2026-12-07 19:00:00 UTC"
    forbidden_stamps = ("2026-12-07T19:00:00Z", "20261207T190000Z")

    m_meta = MacFileRef("a.mac", None, 0, 0, 0)
    mac_cmp = MacCompareResult(m_meta, m_meta, (), {}, (), (), (), False, False, False)
    a_meta = A2lFileRef("a.a2l", None, 0, 0)
    a2l_cmp = A2lCompareResult(
        a2l_a=a_meta, a2l_b=a_meta, rows=(), block_diffs=(), counts={},
        errors_a=(), errors_b=(), addr_min=None, addr_max=None, diagnostics=(), refused=False,
    )
    cdfx_plan = CdfxImportPlan(
        "c.cdfx", "", CdfxOrigin("a.a2l", "a.a2l", "a.a2l", "b.s19", "b.s19", "b.s19", True),
        (), {}, (), False, {},
    )
    h2_res = _sample_compare_result(tmp_path / "h2_utc")

    docs = [
        ("mac_md", reports._render_mac_markdown(mac_cmp, ts)),
        ("mac_html", reports._render_mac_html(mac_cmp, ts)),
        ("a2l_md", reports._render_a2l_markdown(a2l_cmp, ts)),
        ("a2l_html", reports._render_a2l_html(a2l_cmp, ts)),
        ("cdfx_md", reports._render_cdfx_markdown(cdfx_plan, ts)),
        ("cdfx_html", reports._render_cdfx_html(cdfx_plan, ts)),
        ("h2_md", reports._render_full_cal_markdown(h2_res, ts)),
        ("h2_html", reports._render_full_cal_html(h2_res, ts)),
    ]
    for name, body in docs:
        assert expected_utc in body, f"{name} missing canonical UTC timestamp"
        for bad in forbidden_stamps:
            assert bad not in body, f"{name} still emits legacy {bad}"

    # Filenames retain compact YYYYMMDDTHHMMSSZ scheme
    out_cdfx = reports.generate_cdfx_import_report_html(cdfx_plan, project_dir=tmp_path, clock=lambda: ts)
    assert out_cdfx.path is not None and out_cdfx.path.name == "20261207T190000Z-cdfx-import-report.html"
    # Active-voice ASD-STE100 copy check (<= 20 words per sentence) across artifact reports
    ste_lines = [
        "No MAC rows compared.",
        "No A2L symbols compared.",
        "No supporting block differences.",
        "No calibration items found.",
        "Tool neutralized parent-directory traversal segments in origin path.",
    ]
    for line in ste_lines:
        assert len(line.split()) <= 20, f"exceeds STE100 20-word cap: {line}"
    assert "No MAC rows compared." in docs[1][1]
    assert "No A2L symbols compared." in docs[3][1]
    assert "No supporting block differences." in docs[2][1]
    assert "No supporting block differences." in docs[3][1]
    assert "No calibration items found." in docs[5][1]
    assert "Tool neutralized parent-directory traversal segments in origin path." in docs[4][1]
    assert "Tool neutralized parent-directory traversal segments in origin path." in docs[5][1]


def test_r_rpt_theme_26_retired_98a9c8_and_import_purity() -> None:
    """R-RPT-THEME.26: Legacy _HTML_CSS, dead local helpers, and #98a9c8 are removed with hue & import purity."""
    from s19_app.tui.services import artifact_diff_report_service as reports
    from tests import test_import_census as tic
    from tests import test_tui_patch_json as tpj

    src = Path(reports.__file__).read_text(encoding="utf-8")
    assert "_HTML_CSS" not in src
    assert "def _esc(" not in src
    assert "import html" not in src
    assert "_normalise" not in src
    assert "#98a9c8" not in src.lower()
    assert "#98a9c8" not in tpj._EXCLUDED_LITERALS
    tpj.test_tc079_5c_hue_census_is_complete()
    tic.test_tc653_safe_text_import_census()
    tic.test_tc654_format_census_and_shim_identity()

