"""Validation-hardening increment 3: A2L reader and definition geometry tests.

Covers every requirement in ``inc-3/01-requirements.md`` and rulings in
``inc-3/03-rulings.md`` / ``inc-3/interfaces.md``:

- R-VH-014: Child meta preservation in AXIS_DESCR, RECORD_LAYOUT, and COMPU_TAB
  / COMPU_VTAB / COMPU_VTAB_RANGE blocks plus AXIS_PTS extraction without
  mutating the section tree.
- R-VH-015: Nested VIRTUAL / VIRTUAL_CHARACTERISTIC, DEPENDENT_CHARACTERISTIC,
  and BIT_OPERATION blocks with definition refusals (A2L-DEF-VIRTUAL,
  A2L-DEF-BITOP) and (module_index, address_extension)-scoped occupancy checks.
- R-VH-016: Position-ordered ASAM record-layout byte sizing with MOD_COMMON
  alignments, COM_AXIS AXIS_PTS_REF lookup, indirect pointer AddrType, 3-token
  and 4-token RESERVED, FIX_NO_AXIS_PTS_*, AXIS_RESCALE_*, and explicit
  size_unknown reporting without 1-byte fallback.
- R-VH-017: Per-module scoping, ECU_ADDRESS_EXTENSION, signed
  ECU_CALIBRATION_OFFSET, unresolved /include recording, VARIABLES/EEPROM/PRG_*
  region classification, and marshal-safe cache-codec payload invariants.
- R-A2L-036.13: 64-bit MEMORY_SEGMENT bounds (16 hex / 20 decimal digits,
  base + size <= 2**64) and MEMORY_LAYOUT extraction.
- R-A2L-READ.68: ASAP2 1.7 word-swapped byte orders (MSB_FIRST_MSW_LAST,
  MSB_LAST_MSW_FIRST), canonical asam_byte_order inheritance, four-order
  _selected_bits mapping with fail-closed guards, and direct read/write refusal
  (A2L-DEF-BYTEORDER).

All newly introduced private seams are reached via ``getattr`` inside test
bodies so the module collects cleanly on the untouched base tree and fails RED
per behavior.
"""

from __future__ import annotations

import copy
import inspect
import math
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

import s19_app.tui.a2l as a2l
import s19_app.tui.a2l_cache_codec as cache_codec
import s19_app.tui.a2l_definition as a2ldef


# ---------------------------------------------------------------------------
# Independent test helpers (no product logic copied)
# ---------------------------------------------------------------------------


def _wrap_project(*module_blocks: str, prefix: str = "", suffix: str = "") -> str:
    parts = ["ASAP2_VERSION 1 71"]
    if prefix:
        parts.append(prefix)
    parts.append('/begin PROJECT DemoProject ""')
    parts.extend(module_blocks)
    parts.append("/end PROJECT")
    if suffix:
        parts.append(suffix)
    return "\n".join(parts) + "\n"


def _module(name: str, *body: str, multiline_header: bool = False) -> str:
    if multiline_header:
        header = ["/begin MODULE", f'  {name} ""']
    else:
        header = [f'/begin MODULE {name} ""']
    return "\n".join([*header, *body, "/end MODULE"])


def _write_and_parse(tmp_path: Path, text: str, filename: str = "case.a2l") -> dict:
    path = tmp_path / filename
    path.write_text(text, encoding="utf-8")
    return a2l.parse_a2l_file(path)


def _tag_by_name(data: dict, name: str, section: str | None = None) -> dict:
    matches = [
        t
        for t in data["tags"]
        if t.get("name") == name and (section is None or t.get("section") == section)
    ]
    assert len(matches) == 1, f"expected 1 tag named {name!r}, found {len(matches)}"
    return matches[0]


def _find_section(nodes: list[dict], name: str, meta_prefix: str = "") -> dict:
    target = name.upper()
    stack = list(reversed(nodes))
    while stack:
        node = stack.pop()
        if str(node.get("name") or "").upper() == target:
            meta = str(node.get("meta") or "")
            if not meta_prefix or meta.startswith(meta_prefix):
                return node
        for child in reversed(node.get("children") or []):
            stack.append(child)
    raise AssertionError(f"section {name!r} ({meta_prefix!r}) not found")


def _deep_same(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, float):
        return (math.isnan(a) and math.isnan(b)) or (
            a == b and math.copysign(1.0, a) == math.copysign(1.0, b)
        )
    if isinstance(a, dict):
        return list(a) == list(b) and all(_deep_same(a[k], b[k]) for k in a)
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(_deep_same(x, y) for x, y in zip(a, b))
    return a == b


def _assert_marshal_safe_tree(root: Any) -> None:
    """Assert marshal-safe primitives and zero shared container object ids."""
    seen_ids: dict[int, str] = {}
    stack: list[tuple[str, Any]] = [("root", root)]
    while stack:
        path, node = stack.pop()
        t = type(node)
        if t is dict:
            cid = id(node)
            assert cid not in seen_ids, f"shared dict container at {path} and {seen_ids[cid]}"
            seen_ids[cid] = path
            for k, v in node.items():
                assert type(k) is str, f"non-str dict key {k!r} at {path}"
                stack.append((f"{path}.{k}", v))
        elif t is list:
            cid = id(node)
            assert cid not in seen_ids, f"shared list container at {path} and {seen_ids[cid]}"
            seen_ids[cid] = path
            for idx, item in enumerate(node):
                stack.append((f"{path}[{idx}]", item))
        elif t is tuple:
            for idx, item in enumerate(node):
                stack.append((f"{path}({idx})", item))
        else:
            assert t in (str, bytes, int, float, bool, type(None)), (
                f"non-marshal-safe type {t.__name__} at {path}"
            )


def _rl_block(name: str, *lines: str) -> str:
    return "\n".join([f"/begin RECORD_LAYOUT {name}", *[f"  {ln}" for ln in lines], "/end RECORD_LAYOUT"])


def _cm_ident(name: str = "CM_IDENT", unit: str = '""', fmt: str = '"%.3"') -> str:
    return "\n".join(
        [
            f'/begin COMPU_METHOD {name} ""',
            f"  IDENTICAL {fmt} {unit}",
            "/end COMPU_METHOD",
        ]
    )


def _has_control_escapes(text: str) -> bool:
    return "\x1b" in text or "\x07" in text or "\x9b" in text


# ===========================================================================
# R-VH-014 — Child meta preservation & AXIS_PTS extraction (6/6)
# ===========================================================================


def test_r_vh_014_1_single_line_axis_descr_meta_preserved(tmp_path: Path) -> None:
    """R-VH-014/1: inline /begin AXIS_DESCR meta tokens are preserved on CURVE and 2-axis MAP."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block(
                "RL_CURVE",
                "NO_AXIS_PTS_X 1 UBYTE",
                "AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT",
                "FNC_VALUES 3 UWORD ROW_DIR DIRECT",
            ),
            _rl_block(
                "RL_MAP",
                "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT",
                "AXIS_PTS_Y 2 UWORD INDEX_INCR DIRECT",
                "FNC_VALUES 3 UWORD ROW_DIR DIRECT",
            ),
            '\n'.join(
                [
                    '/begin CHARACTERISTIC C_INLINE_AXIS "curve" CURVE 0x8000 RL_CURVE 0 CM_IDENT 0 100',
                    "  /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_IDENT 6 0 100",
                    "  /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
            '\n'.join(
                [
                    '/begin CHARACTERISTIC M_INLINE_AXIS "map" MAP 0x8100 RL_MAP 0 CM_IDENT 0 100',
                    "  /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_IDENT 33 0 100",
                    "  /end AXIS_DESCR",
                    "  /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_IDENT 61 0 100",
                    "  /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
        )
    )
    data = _write_and_parse(tmp_path, text, "axis_descr_meta.a2l")

    curve = _tag_by_name(data, "C_INLINE_AXIS", "CHARACTERISTIC")
    assert len(curve["axis_meta"]) == 1
    assert curve["axis_meta"][0]["header_tokens"][0] == "STD_AXIS"
    assert curve["axis_meta"][0]["max_axis_points"] == "6"
    # 1 (NO_AXIS_PTS_X UBYTE) + 6*2 (AXIS_PTS_X UWORD) + 6*2 (FNC_VALUES UWORD) = 25
    assert curve["length"] == 25
    assert curve["asam_length"] == 25
    assert curve["size_unknown"] is False

    mp = _tag_by_name(data, "M_INLINE_AXIS", "CHARACTERISTIC")
    assert [ax["max_axis_points"] for ax in mp["axis_meta"]] == ["33", "61"]
    # (33 + 61 + 33*61) * 2 = 2107 * 2 = 4214
    assert mp["length"] == 4214
    assert mp["asam_length"] == 4214
    assert mp["size_unknown"] is False

    # Original AXIS_DESCR section lines must stay untouched (empty).
    axis_sec = _find_section(data["sections"], "AXIS_DESCR")
    assert axis_sec["lines"] == []


def test_r_vh_014_2_single_line_record_layout_meta_preserved(tmp_path: Path) -> None:
    """R-VH-014/2: trailing /begin RECORD_LAYOUT meta tokens parse without mutating section lines."""
    text = _wrap_project(
        _module(
            "M0",
            "/begin RECORD_LAYOUT RL_ONE FNC_VALUES 1 UWORD ROW_DIR DIRECT BYTE_ORDER MSB_FIRST /end RECORD_LAYOUT",
            "/begin RECORD_LAYOUT RL_MULTI NO_AXIS_PTS_X 1 UBYTE AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT FNC_VALUES 3 ULONG ROW_DIR DIRECT /end RECORD_LAYOUT",
            '/begin CHARACTERISTIC C_ONE "" VALUE 0x1000 RL_ONE 0 NO_COMPU_METHOD 0 65535 /end CHARACTERISTIC',
        )
    )
    data = _write_and_parse(tmp_path, text, "rl_meta.a2l")
    rls = data["record_layouts_by_name"]

    rl_one = rls["RL_ONE"]
    assert rl_one["name"] == "RL_ONE"
    assert rl_one["byte_order"] == "big"
    assert len(rl_one["layout_items"]) == 1
    assert rl_one["layout_items"][0]["position"] == 1
    assert rl_one["layout_items"][0]["keyword"] == "FNC_VALUES"
    assert rl_one["layout_items"][0]["datatype"] == "UWORD"
    assert rl_one["layout_items"][0]["addr_type"] == "DIRECT"
    assert "FNC_VALUES" in rl_one["tokens"]
    assert "UWORD" in rl_one["tokens"]

    rl_multi = rls["RL_MULTI"]
    assert [(it["position"], it["keyword"], it["datatype"]) for it in rl_multi["layout_items"]] == [
        (1, "NO_AXIS_PTS_X", "UBYTE"),
        (2, "AXIS_PTS_X", "UWORD"),
        (3, "FNC_VALUES", "ULONG"),
    ]

    # Section lines remain empty and identical object reference in derived map.
    sec_one = _find_section(data["sections"], "RECORD_LAYOUT", "RL_ONE")
    assert sec_one["lines"] == []
    assert rl_one["lines"] is sec_one["lines"]

    tag = _tag_by_name(data, "C_ONE")
    assert tag["asam_length"] == 2
    assert tag["size_unknown"] is False
    assert tag["asam_byte_order"] == "MSB_FIRST"


def test_r_vh_014_3_single_line_compu_tab_and_vtab_meta_preserved(tmp_path: Path) -> None:
    """R-VH-014/3: COMPU_VTAB/COMPU_TAB inline meta, unquoted 2nd token, DEFAULT_VALUE skip, and huge declared count."""
    text = _wrap_project(
        _module(
            "M0",
            '/begin COMPU_VTAB VT_INLINE "" TAB_VERB 2 0 "OFF" 1 "ON" DEFAULT_VALUE "UNK" /end COMPU_VTAB',
            "/begin COMPU_TAB TAB_UNQUOTED TAB_NOINTP 2 0 10 1 20 DEFAULT_VALUE_NUMERIC 99.0 /end COMPU_TAB",
            '/begin COMPU_TAB TAB_HUGE_COUNT "hostile count" TAB_INTP 999999999 0 5 10 50 /end COMPU_TAB',
        )
    )
    data = _write_and_parse(tmp_path, text, "compu_meta.a2l")
    tabs = data["compu_tabs_by_name"]

    vt = tabs["VT_INLINE"]
    assert vt["kind"] == "TAB_VERB"
    assert vt["entries"] == [(0.0, "OFF"), (1.0, "ON")]
    assert vt["lines"] is _find_section(data["sections"], "COMPU_VTAB", "VT_INLINE")["lines"]
    assert vt["lines"] == []

    # F-6: 2nd token is unquoted (TAB_NOINTP), so it MUST NOT be stripped as long_identifier.
    tu = tabs["TAB_UNQUOTED"]
    assert tu["kind"] == "TAB_NOINTP"
    assert tu["entries"] == [(0.0, 10.0), (1.0, 20.0)]

    # F-6: declared_count=999999999 must not allocate/loop range(declared_count).
    th = tabs["TAB_HUGE_COUNT"]
    assert th["kind"] == "TAB_INTP"
    assert th["entries"] == [(0.0, 5.0), (10.0, 50.0)]


def test_r_vh_014_4_compu_vtab_range_extracted_with_2tuple_entries(tmp_path: Path) -> None:
    """R-VH-014/4: COMPU_VTAB_RANGE extracted with TAB_VERB, 3-tuple range_entries, and 2-tuple entries."""
    text = _wrap_project(
        _module(
            "M0",
            '/begin COMPU_VTAB_RANGE VR_INLINE "modes" 2 11 20 "HIGH" 0 10 "LOW" DEFAULT_VALUE "OTHER" /end COMPU_VTAB_RANGE',
            "\n".join(
                [
                    '/begin COMPU_VTAB_RANGE VR_MULTI "multi"',
                    "  2",
                    '  100 200 "WARM"',
                    '  0 99 "COLD"',
                    '  DEFAULT_VALUE "NONE"',
                    "/end COMPU_VTAB_RANGE",
                ]
            ),
        )
    )
    data = _write_and_parse(tmp_path, text, "vtab_range.a2l")
    tabs = a2l.extract_compu_tables(data["sections"])

    assert "VR_INLINE" in tabs and "VR_INLINE" in data["compu_tabs_by_name"]
    vr_in = tabs["VR_INLINE"]
    assert vr_in["section"] == "COMPU_VTAB_RANGE"
    assert vr_in["kind"] == "TAB_VERB"
    assert vr_in["range_entries"] == [(0.0, 10.0, "LOW"), (11.0, 20.0, "HIGH")]
    # F-6: entries MUST stay strictly 2-tuples so existing 2-tuple unpackers never raise ValueError.
    assert vr_in["entries"] == [(0.0, "LOW"), (11.0, "HIGH")]
    assert all(len(pair) == 2 for pair in vr_in["entries"])
    assert vr_in["lines"] is _find_section(data["sections"], "COMPU_VTAB_RANGE", "VR_INLINE")["lines"]

    vr_mu = tabs["VR_MULTI"]
    assert vr_mu["kind"] == "TAB_VERB"
    assert vr_mu["range_entries"] == [(0.0, 99.0, "COLD"), (100.0, 200.0, "WARM")]
    assert vr_mu["entries"] == [(0.0, "COLD"), (100.0, "WARM")]
    assert vr_mu["lines"] is _find_section(data["sections"], "COMPU_VTAB_RANGE", "VR_MULTI")["lines"]


def test_r_vh_014_5_axis_pts_extracted_into_payload_and_excluded_from_tags(tmp_path: Path) -> None:
    """R-VH-014/5: AXIS_PTS extracted into axis_pts/axis_pts_by_name while extract_a2l_tags excludes AXIS_PTS."""
    standalone_text = _wrap_project(
        _module(
            "M0",
            _cm_ident("CM_RPM"),
            _rl_block("RL_AX", "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT"),
            '/begin AXIS_PTS AX_RPM "rpm" 0x801000 RPM RL_AX 0 CM_RPM 6 0 6000 /end AXIS_PTS',
        )
    )
    standalone = _write_and_parse(tmp_path, standalone_text, "standalone_axis.a2l")

    # Regression guard: extract_a2l_tags returns [] on standalone AXIS_PTS.
    assert standalone["tags"] == []
    assert (
        a2l.extract_a2l_tags(
            standalone["sections"],
            standalone["record_layouts_by_name"],
            standalone["compu_methods_by_name"],
        )
        == []
    )
    assert len(standalone["axis_pts"]) == 1
    assert "AX_RPM" in standalone["axis_pts_by_name"]
    ax = standalone["axis_pts"][0]
    assert ax["name"] == "AX_RPM"
    assert ax["address"] == 0x801000
    assert ax["max_axis_points"] == 6
    assert ax["asam_length"] == 12
    assert ax["size_unknown"] is False
    assert ax["size_reason"] == ""
    assert ax["module"] == "M0"
    assert ax["module_index"] == 0
    assert isinstance(ax["start_line"], int) and ax["start_line"] >= 1

    # Mixed file: MEASUREMENT + CHARACTERISTIC stay in tags; AXIS_PTS stays out of tags.
    mixed_text = _wrap_project(
        _module(
            "M0",
            _cm_ident("CM_RPM"),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            _rl_block("RL_AX", "NO_AXIS_PTS_X 1 UBYTE", "AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT"),
            '/begin MEASUREMENT M_SPD "" UWORD CM_RPM 0 0 0 100 ECU_ADDRESS 0x2000 /end MEASUREMENT',
            '/begin CHARACTERISTIC C_LIM "" VALUE 0x8000 RL_U16 0 CM_RPM 0 100 /end CHARACTERISTIC',
            "\n".join(
                [
                    '/begin AXIS_PTS AX_MULTI "multi"',
                    "  0x802000",
                    "  M_SPD",
                    "  RL_AX",
                    "  0",
                    "  CM_RPM",
                    "  4",
                    "  0 4000",
                    "/end AXIS_PTS",
                ]
            ),
        )
    )
    mixed = _write_and_parse(tmp_path, mixed_text, "mixed_axis.a2l")
    assert {t["name"] for t in mixed["tags"]} == {"M_SPD", "C_LIM"}
    assert all(t["section"] in ("MEASUREMENT", "CHARACTERISTIC") for t in mixed["tags"])
    assert [a["name"] for a in mixed["axis_pts"]] == ["AX_MULTI"]
    # 1 (NO_AXIS_PTS_X UBYTE) + 4*2 (AXIS_PTS_X UWORD) = 9
    assert mixed["axis_pts_by_name"]["AX_MULTI"]["asam_length"] == 9
    assert mixed["axis_pts_by_name"]["AX_MULTI"]["size_unknown"] is False


def test_r_vh_014_6_section_tree_not_mutated_and_derived_lines_identity(tmp_path: Path) -> None:
    """R-VH-014/6: extractors never mutate the section tree and keep derived-map lines identity."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            "/begin RECORD_LAYOUT RL_IN FNC_VALUES 1 UWORD ROW_DIR DIRECT /end RECORD_LAYOUT",
            _rl_block("RL_BODY", "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT", "FNC_VALUES 2 UWORD ROW_DIR DIRECT"),
            '/begin COMPU_VTAB VT_IN "" TAB_VERB 1 0 "ZERO" /end COMPU_VTAB',
            '/begin COMPU_VTAB_RANGE VR_IN "" 1 0 5 "LOW" /end COMPU_VTAB_RANGE',
            '/begin AXIS_PTS AX_IN "" 0x8100 NO_INPUT_QUANTITY RL_BODY 0 CM_IDENT 4 0 100 /end AXIS_PTS',
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_IN "" CURVE 0x8200 RL_BODY 0 CM_IDENT 0 100',
                    "  /begin AXIS_DESCR STD_AXIS NO_INPUT_QUANTITY CM_IDENT 4 0 100",
                    "  /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
        )
    )
    path = tmp_path / "immutable_tree.a2l"
    path.write_text(text, encoding="utf-8")
    sections, _ = a2l.build_section_tree(path)
    snapshot = copy.deepcopy(sections)

    rls = a2l.extract_record_layouts(sections)
    cms = a2l.extract_compu_methods(sections)
    tabs = a2l.extract_compu_tables(sections)
    extract_axis_pts = getattr(a2l, "extract_axis_pts", None)
    assert extract_axis_pts is not None, "extract_axis_pts missing on a2l module"
    ax = extract_axis_pts(sections, record_layouts_by_name=rls, compu_methods_by_name=cms)
    tags = a2l.extract_a2l_tags(sections, rls, cms, axis_pts_list=ax)

    assert sections == snapshot
    assert len(tags) == 1 and tags[0]["length"] == 16
    assert rls["RL_IN"]["lines"] is _find_section(sections, "RECORD_LAYOUT", "RL_IN")["lines"]
    assert rls["RL_BODY"]["lines"] is _find_section(sections, "RECORD_LAYOUT", "RL_BODY")["lines"]
    assert tabs["VT_IN"]["lines"] is _find_section(sections, "COMPU_VTAB", "VT_IN")["lines"]
    assert tabs["VR_IN"]["lines"] is _find_section(sections, "COMPU_VTAB_RANGE", "VR_IN")["lines"]


# ===========================================================================
# R-VH-015 — Virtual, dependent, BIT_OPERATION, & scoped occupancy (8/8)
# ===========================================================================


def test_r_vh_015_1_nested_virtual_measurement_and_characteristic_flagged(tmp_path: Path) -> None:
    """R-VH-015/1: inline VIRTUAL, nested VIRTUAL, and nested VIRTUAL_CHARACTERISTIC flag virtual=True."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            "\n".join(
                [
                    '/begin MEASUREMENT M_INLINE_VIRT "" UWORD CM_IDENT 0 0 0 100',
                    "  ECU_ADDRESS 0x1000",
                    "  VIRTUAL",
                    "/end MEASUREMENT",
                ]
            ),
            "\n".join(
                [
                    '/begin MEASUREMENT M_BLOCK_VIRT "" UWORD CM_IDENT 0 0 0 100',
                    "  ECU_ADDRESS 0x1002",
                    "  /begin VIRTUAL",
                    "    SRC_A",
                    "  /end VIRTUAL",
                    "/end MEASUREMENT",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_BLOCK_VIRT "" VALUE 0x1004 RL_U16 0 CM_IDENT 0 100',
                    '  /begin VIRTUAL_CHARACTERISTIC "X1 * 2"',
                    "    X1",
                    "  /end VIRTUAL_CHARACTERISTIC",
                    "/end CHARACTERISTIC",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_BLK_VIRT "" VAL_BLK 0x1008 RL_U16 0 CM_IDENT 0 100',
                    "  NUMBER 4",
                    '  /begin VIRTUAL_CHARACTERISTIC "X1 + 1"',
                    "    X1",
                    "  /end VIRTUAL_CHARACTERISTIC",
                    "/end CHARACTERISTIC",
                ]
            ),
        )
    )
    data = _write_and_parse(tmp_path, text, "virtual_flags.a2l")
    for name in ("M_INLINE_VIRT", "M_BLOCK_VIRT", "C_BLOCK_VIRT", "C_BLK_VIRT"):
        tag = _tag_by_name(data, name)
        assert tag["virtual"] is True, name
        assert tag["dependent"] is False, name
        assert tag["asam_length"] is None, name
        assert tag["size_unknown"] is False, name
        assert tag["size_reason"] == "", name


def test_r_vh_015_2_dependent_characteristic_keeps_ecu_occupancy_and_sets_dependent(tmp_path: Path) -> None:
    """R-VH-015/2: DEPENDENT_CHARACTERISTIC sets dependent=True, keeps virtual=False, and stays in occupancy."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_DEP "" VALUE 0x1000 RL_U16 0 CM_IDENT 0 100',
                    '  /begin DEPENDENT_CHARACTERISTIC "X1 + X2"',
                    "    X1",
                    "    X2",
                    "  /end DEPENDENT_CHARACTERISTIC",
                    "/end CHARACTERISTIC",
                ]
            ),
            '/begin CHARACTERISTIC C_PEER "" VALUE 0x1000 RL_U16 0 CM_IDENT 0 100 /end CHARACTERISTIC',
        )
    )
    data = _write_and_parse(tmp_path, text, "dependent.a2l")
    dep = _tag_by_name(data, "C_DEP")
    assert dep["virtual"] is False
    assert dep["dependent"] is True
    assert dep["asam_length"] == 2
    assert dep["size_unknown"] is False

    defs = a2ldef.describe_definitions(["C_DEP", "C_PEER"], data)
    assert defs["C_DEP"].refusal is None
    assert defs["C_DEP"].shared_with == "C_PEER"
    assert defs["C_PEER"].shared_with == "C_DEP"


def test_r_vh_015_3_bit_operation_inline_nested_and_adversarial_sanitized(tmp_path: Path) -> None:
    """R-VH-015/3: BIT_OPERATION inline/nested blocks parsed, ANSI sanitized, and bounded to 32 ops / 256 chars."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            "\n".join(
                [
                    '/begin MEASUREMENT M_BITOP_NESTED "" UWORD CM_IDENT 0 0 0 100',
                    "  ECU_ADDRESS 0x1000",
                    "  /begin BIT_OPERATION",
                    "    /begin RIGHT_SHIFT 2 /end RIGHT_SHIFT",
                    "    /begin SIGN_EXTEND /end SIGN_EXTEND",
                    "  /end BIT_OPERATION",
                    "/end MEASUREMENT",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_BITOP_INLINE "" VALUE 0x1010 RL_U16 0 CM_IDENT 0 100',
                    "  /begin BIT_OPERATION LEFT_SHIFT 3 /end BIT_OPERATION",
                    "/end CHARACTERISTIC",
                ]
            ),
            '/begin MEASUREMENT M_PLAIN "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x1020 /end MEASUREMENT',
        )
    )
    data = _write_and_parse(tmp_path, text, "bitop.a2l")
    assert _tag_by_name(data, "M_BITOP_NESTED")["bit_operation"] == "RIGHT_SHIFT 2 SIGN_EXTEND"
    assert _tag_by_name(data, "C_BITOP_INLINE")["bit_operation"] == "LEFT_SHIFT 3"
    assert _tag_by_name(data, "M_PLAIN")["bit_operation"] == ""

    parse_bitop = getattr(a2l, "_parse_bit_operation_block", None)
    assert parse_bitop is not None, "_parse_bit_operation_block missing"

    # Empty BIT_OPERATION -> ""
    assert parse_bitop({"name": "BIT_OPERATION", "meta": "", "lines": [], "children": []}) == ""

    # Adversarial ANSI escape + >32 ops + >256 chars
    hostile_children = [
        {"name": "RIGHT_SHIFT", "meta": f"\x1b[31m{i}\x1b[0m", "lines": [], "children": []}
        for i in range(50)
    ]
    hostile_node = {
        "name": "BIT_OPERATION",
        "meta": "LEFT_SHIFT \x1b]0;pwn\x079",
        "lines": ["RIGHT_SHIFT " + ("A" * 120)],
        "children": hostile_children,
    }
    summary = parse_bitop(hostile_node)
    assert isinstance(summary, str) and len(summary) > 0
    assert not _has_control_escapes(summary)
    assert len(summary) <= 256
    assert summary.count("RIGHT_SHIFT") <= 32


def test_r_vh_015_4_virtual_tag_refused_preserving_format_fields_and_excluded_from_occupancy(
    tmp_path: Path,
) -> None:
    """R-VH-015/4: virtual scalar and array refused with A2L-DEF-VIRTUAL, format fields kept, excluded from occupancy."""
    text = _wrap_project(
        _module(
            "M0",
            "\n".join(
                [
                    '/begin COMPU_METHOD CM_VOLT ""',
                    '  LINEAR "%.2" "V"',
                    "  COEFFS_LINEAR 0.5 0.0",
                    "/end COMPU_METHOD",
                ]
            ),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            "\n".join(
                [
                    '/begin MEASUREMENT V_MEAS "" UWORD CM_VOLT 0 0 0 50',
                    "  ECU_ADDRESS 0x2000",
                    "  /begin VIRTUAL",
                    "    SRC_A",
                    "  /end VIRTUAL",
                    "/end MEASUREMENT",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC V_CHAR "" VALUE 0x2000 RL_U16 0 CM_VOLT 0 50',
                    "  BIT_MASK 0x0",
                    "  /begin BIT_OPERATION RIGHT_SHIFT 1 /end BIT_OPERATION",
                    '  /begin VIRTUAL_CHARACTERISTIC "SRC_A"',
                    "    SRC_A",
                    "  /end VIRTUAL_CHARACTERISTIC",
                    "/end CHARACTERISTIC",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC V_BLK "" VAL_BLK 0x2000 RL_U16 0 CM_VOLT 0 50',
                    "  NUMBER 4",
                    '  /begin VIRTUAL_CHARACTERISTIC "SRC_A"',
                    "    SRC_A",
                    "  /end VIRTUAL_CHARACTERISTIC",
                    "/end CHARACTERISTIC",
                ]
            ),
            '/begin MEASUREMENT REAL_PEER "" UWORD CM_VOLT 0 0 0 50 ECU_ADDRESS 0x2000 /end MEASUREMENT',
        )
    )
    data = _write_and_parse(tmp_path, text, "virtual_refusal.a2l")
    names = ["V_MEAS", "V_CHAR", "V_BLK", "REAL_PEER"]

    direct = a2ldef.describe_definitions(names, data)
    ctx = a2ldef.build_describe_context(data, names)
    contextual = a2ldef.describe_in_context(names, ctx)

    for label, defs in (("direct", direct), ("context", contextual)):
        for vname in ("V_MEAS", "V_CHAR", "V_BLK"):
            d = defs[vname]
            assert d.refusal is not None, (label, vname)
            assert d.refusal.code == "A2L-DEF-VIRTUAL", (label, vname, d.refusal)
            assert "virtual" in d.refusal.message.lower()
            assert d.shared_with is None, (label, vname)
            # F-10: FormatFields parity preserved (not blanked to _empty_definition).
            assert d.datatype == "UWORD", (label, vname)
            assert d.unit == "V", (label, vname)
            expected_kind = "array" if vname == "V_BLK" else "number"
            assert d.kind == expected_kind, (label, vname)
        # Real peer at same 0x2000 must NOT see any virtual tag as shared_with.
        assert defs["REAL_PEER"].refusal is None, label
        assert defs["REAL_PEER"].shared_with is None, label


def test_r_vh_015_5_bit_operation_tag_refused_with_a2l_def_bitop_before_mask(tmp_path: Path) -> None:
    """R-VH-015/5: scalar and array BIT_OPERATION tags refused with A2L-DEF-BITOP ahead of A2L-DEF-MASK."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            "\n".join(
                [
                    '/begin MEASUREMENT M_BITOP_MASK "" UWORD CM_IDENT 0 0 0 100',
                    "  ECU_ADDRESS 0x3000",
                    "  BIT_MASK 0x0",
                    "  /begin BIT_OPERATION",
                    "    /begin RIGHT_SHIFT 2 /end RIGHT_SHIFT",
                    "  /end BIT_OPERATION",
                    "/end MEASUREMENT",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_BITOP "" VALUE 0x3010 RL_U16 0 CM_IDENT 0 100',
                    "  /begin BIT_OPERATION LEFT_SHIFT 1 /end BIT_OPERATION",
                    "/end CHARACTERISTIC",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC A_BITOP "" VAL_BLK 0x3020 RL_U16 0 CM_IDENT 0 100',
                    "  NUMBER 3",
                    "  /begin BIT_OPERATION RIGHT_SHIFT 2 /end BIT_OPERATION",
                    "/end CHARACTERISTIC",
                ]
            ),
        )
    )
    data = _write_and_parse(tmp_path, text, "bitop_refusal.a2l")
    names = ["M_BITOP_MASK", "C_BITOP", "A_BITOP"]

    direct = a2ldef.describe_definitions(names, data)
    ctx = a2ldef.build_describe_context(data, names)
    contextual = a2ldef.describe_in_context(names, ctx)

    for label, defs in (("direct", direct), ("context", contextual)):
        for name in names:
            d = defs[name]
            assert d.refusal is not None, (label, name)
            assert d.refusal.code == "A2L-DEF-BITOP", (label, name, d.refusal)
            assert "BIT_OPERATION" in d.refusal.message


def test_r_vh_015_6_distinct_modules_same_address_not_shared(tmp_path: Path) -> None:
    """R-VH-015/6: distinct MODULEs sharing 0x1000 never report shared_with; same-module peers do; context entry_scopes frozen."""
    text = _wrap_project(
        _module(
            "MOD_A",
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            '/begin MEASUREMENT SYM_M0 "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x1000 /end MEASUREMENT',
            '/begin MEASUREMENT SYM_M0_B "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x2000 /end MEASUREMENT',
        ),
        _module(
            "MOD_B",
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            _rl_block("RL_AX", "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT"),
            '/begin MEASUREMENT SYM_M1_A "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x1000 /end MEASUREMENT',
            '/begin CHARACTERISTIC SYM_M1_B "" VALUE 0x1000 RL_U16 0 CM_IDENT 0 100 /end CHARACTERISTIC',
            '/begin BLOB BLOB_M1 "" 0x2000 4 /end BLOB',
            '/begin AXIS_PTS AX_M1 "" 0x2000 NO_INPUT_QUANTITY RL_AX 0 CM_IDENT 2 0 100 /end AXIS_PTS',
        ),
    )
    data = _write_and_parse(tmp_path, text, "multi_mod_occ.a2l")
    names = ["SYM_M0", "SYM_M0_B", "SYM_M1_A", "SYM_M1_B"]

    direct = a2ldef.describe_definitions(names, data)
    ctx = a2ldef.build_describe_context(data, names)
    contextual = a2ldef.describe_in_context(names, ctx)

    # F-5: context._maps["entry_scopes"] must be frozen MappingProxyType and populated (not cleared).
    assert "entry_scopes" in ctx._maps
    assert isinstance(ctx._maps["entry_scopes"], MappingProxyType)
    assert len(ctx._maps["entry_scopes"]) >= 4
    with pytest.raises(TypeError):
        ctx._maps["entry_scopes"][999] = (9, 9)  # type: ignore[index]

    for label, defs in (("direct", direct), ("context", contextual)):
        # Module 0 SYM_M0 at 0x1000 is isolated from Module 1 SYM_M1_A / SYM_M1_B at 0x1000.
        assert defs["SYM_M0"].shared_with is None, label
        # Module 0 SYM_M0_B at 0x2000 is isolated from Module 1 BLOB_M1 / AX_M1 at 0x2000.
        assert defs["SYM_M0_B"].shared_with is None, label
        # Same-module Module 1 peers at 0x1000 DO share.
        assert defs["SYM_M1_A"].shared_with == "SYM_M1_B", label
        assert defs["SYM_M1_B"].shared_with == "SYM_M1_A", label


def test_r_vh_015_7_distinct_address_extensions_same_address_not_shared(tmp_path: Path) -> None:
    """R-VH-015/7: distinct ECU_ADDRESS_EXTENSION values at same address do not share; same extension shares."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            _rl_block("RL_AX", "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT"),
            '/begin MEASUREMENT EXT0 "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x1000 /end MEASUREMENT',
            "\n".join(
                [
                    '/begin MEASUREMENT EXT1 "" UWORD CM_IDENT 0 0 0 100',
                    "  ECU_ADDRESS 0x1000",
                    "  ECU_ADDRESS_EXTENSION 1",
                    "/end MEASUREMENT",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC EXT2_A "" VALUE 0x1000 RL_U16 0 CM_IDENT 0 100',
                    "  ECU_ADDRESS_EXTENSION 2",
                    "/end CHARACTERISTIC",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC EXT2_B "" VALUE 0x1000 RL_U16 0 CM_IDENT 0 100',
                    "  ECU_ADDRESS_EXTENSION 2",
                    "/end CHARACTERISTIC",
                ]
            ),
            "\n".join(
                [
                    '/begin BLOB BLOB_EXT3 "" 0x1000 4',
                    "  ECU_ADDRESS_EXTENSION 3",
                    "/end BLOB",
                ]
            ),
            "\n".join(
                [
                    '/begin AXIS_PTS AX_EXT4 "" 0x1000 NO_INPUT_QUANTITY RL_AX 0 CM_IDENT 2 0 100',
                    "  ECU_ADDRESS_EXTENSION 4",
                    "/end AXIS_PTS",
                ]
            ),
        )
    )
    data = _write_and_parse(tmp_path, text, "addr_ext_occ.a2l")
    names = ["EXT0", "EXT1", "EXT2_A", "EXT2_B"]

    direct = a2ldef.describe_definitions(names, data)
    ctx = a2ldef.build_describe_context(data, names)
    contextual = a2ldef.describe_in_context(names, ctx)

    for label, defs in (("direct", direct), ("context", contextual)):
        assert defs["EXT0"].shared_with is None, label
        assert defs["EXT1"].shared_with is None, label
        assert defs["EXT2_A"].shared_with == "EXT2_B", label
        assert defs["EXT2_B"].shared_with == "EXT2_A", label


def test_r_vh_015_8_same_scope_0x0_write_interlock_and_shared_with_signature_guard(
    tmp_path: Path,
) -> None:
    """R-VH-015/8: same-scope 0x0 write interlock preserved; _shared_with keeps 5 positional args and pre-materialize scope check."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            '/begin MEASUREMENT ZERO_A "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x0 /end MEASUREMENT',
            '/begin CHARACTERISTIC ZERO_B "" VALUE 0x0 RL_U16 0 CM_IDENT 0 100 /end CHARACTERISTIC',
            "\n".join(
                [
                    '/begin CHARACTERISTIC ZERO_VIRT "" VALUE 0x0 RL_U16 0 CM_IDENT 0 100',
                    '  /begin VIRTUAL_CHARACTERISTIC "ZERO_A" ZERO_A /end VIRTUAL_CHARACTERISTIC',
                    "/end CHARACTERISTIC",
                ]
            ),
        ),
        _module(
            "M1",
            _cm_ident(),
            '/begin MEASUREMENT ZERO_M1 "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x0 /end MEASUREMENT',
        ),
    )
    data = _write_and_parse(tmp_path, text, "zero_interlock.a2l")
    defs = a2ldef.describe_definitions(["ZERO_A", "ZERO_B", "ZERO_VIRT", "ZERO_M1"], data)
    # Same-scope 0x0 interlock (R-A2L-DEF.138) stays active.
    assert defs["ZERO_A"].shared_with == "ZERO_B"
    assert defs["ZERO_B"].shared_with == "ZERO_A"
    # Virtual at 0x0 is refused and never shared.
    assert defs["ZERO_VIRT"].refusal is not None and defs["ZERO_VIRT"].refusal.code == "A2L-DEF-VIRTUAL"
    assert defs["ZERO_VIRT"].shared_with is None
    # Distinct module at 0x0 does not share with M0.
    assert defs["ZERO_M1"].shared_with is None

    # F-5: inspect _shared_with signature — 5 positional args + keyword-only entry_scopes/own_scope.
    sig = inspect.signature(a2ldef._shared_with)
    params = list(sig.parameters.values())
    positional = [
        p
        for p in params
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    kwonly = {p.name: p for p in params if p.kind == inspect.Parameter.KEYWORD_ONLY}
    assert len(positional) == 5, f"expected 5 positional params, got {[p.name for p in positional]}"
    assert {"entry_scopes", "own_scope"} <= set(kwonly), f"missing kw-only scope args: {kwonly}"

    # Direct 5-positional call + scope filtering BEFORE materialize.
    entries = [
        (0, "ZERO_A", "MEASUREMENT", 0x0, 2, "little"),
        (1, "ZERO_B", "CHARACTERISTIC", 0x0, 2, "little"),
    ]
    index = a2ldef._build_occupancy_index(entries, lambda _e: False, {}, {})
    mat_calls = 0

    def _materialize(entry: tuple) -> tuple:
        nonlocal mat_calls
        mat_calls += 1
        return entry

    # Legacy 5-arg call still works and finds peer.
    assert a2ldef._shared_with(defs["ZERO_A"], index, 0, lambda _n: None, _materialize) == "ZERO_B"
    assert mat_calls == 1

    # Different scope filtered BEFORE materialize is ever called!
    mat_calls = 0
    assert (
        a2ldef._shared_with(
            defs["ZERO_A"],
            index,
            0,
            lambda _n: None,
            _materialize,
            entry_scopes={1: (1, 0)},
            own_scope=(0, 0),
        )
        is None
    )
    assert mat_calls == 0

    # Passing a 6th positional argument must raise TypeError (keyword-only enforcement).
    with pytest.raises(TypeError):
        a2ldef._shared_with(defs["ZERO_A"], index, 0, lambda _n: None, _materialize, {})  # type: ignore[misc]


# ===========================================================================
# R-VH-016 — Position-ordered ASAM record-layout byte sizing (9/9)
# ===========================================================================


def test_r_vh_016_1_out_of_order_position_indices_sorted_for_padding(tmp_path: Path) -> None:
    """R-VH-016/1: out-of-order Position indices sorted stably for padding in compute_asam_layout_span and parse_a2l_file."""
    compute_span = getattr(a2l, "compute_asam_layout_span", None)
    parse_items = getattr(a2l, "_parse_record_layout_items", None)
    assert compute_span is not None and parse_items is not None

    # Direct check with unsorted layout_items passed in reverse Position order:
    # Pos 1: NO_AXIS_PTS_X UBYTE (0..1); Pos 2: FNC_VALUES ULONG aligned 4 -> 4..8 => 8 bytes.
    # (Body order would give 0..4 + 4..5 = 5 bytes.)
    parsed = parse_items(["FNC_VALUES 2 ULONG ROW_DIR DIRECT", "NO_AXIS_PTS_X 1 UBYTE"])
    assert [it["position"] for it in parsed["layout_items"]] == [1, 2]
    assert compute_span(
        "CHARACTERISTIC",
        "VALUE",
        parsed,
        mod_common_alignments={"ALIGNMENT_LONG": 4},
    ) == (8, False, "")

    # Even if caller hands compute_asam_layout_span an unsorted layout_items list, it must sort by Position.
    unsorted_info = {
        "layout_items": list(reversed(parsed["layout_items"])),
        "alignments": {},
        "fix_no_axis_pts": {},
        "invalid_alignment": False,
        "has_unmodeled": False,
    }
    assert compute_span(
        "CHARACTERISTIC",
        "VALUE",
        unsorted_info,
        mod_common_alignments={"ALIGNMENT_LONG": 4},
    ) == (8, False, "")

    # End-to-end 3-component out-of-order CURVE (2 points):
    # Pos 1: NO_AXIS_PTS_X UBYTE (0..1)
    # Pos 2: AXIS_PTS_X UWORD align 2 -> 2..6 (2*2=4)
    # Pos 3: FNC_VALUES ULONG align 4 -> 8..16 (2*4=8) => total 16 bytes.
    text = _wrap_project(
        _module(
            "M0",
            "\n".join(
                [
                    '/begin MOD_COMMON ""',
                    "  ALIGNMENT_WORD 2",
                    "  ALIGNMENT_LONG 4",
                    "/end MOD_COMMON",
                ]
            ),
            _cm_ident(),
            _rl_block(
                "RL_OOO",
                "FNC_VALUES 3 ULONG ROW_DIR DIRECT",
                "AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT",
                "NO_AXIS_PTS_X 1 UBYTE",
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_OOO "" CURVE 0x8000 RL_OOO 0 CM_IDENT 0 100',
                    "  /begin AXIS_DESCR",
                    "    STD_AXIS NO_INPUT_QUANTITY CM_IDENT 2 0 100",
                    "  /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
        )
    )
    data = _write_and_parse(tmp_path, text, "ooo_pos.a2l")
    tag = _tag_by_name(data, "C_OOO")
    assert tag["asam_length"] == 16
    assert tag["size_unknown"] is False
    assert tag["size_reason"] == ""


def test_r_vh_016_2_mod_common_alignment_applied_and_overridden_by_layout(tmp_path: Path) -> None:
    """R-VH-016/2: MOD_COMMON alignments apply per module, RECORD_LAYOUT overrides them, and datatype key-set parity holds."""
    # F-9: DATATYPE_SIZES and _DATATYPE_ALIGNMENT_DIRECTIVE must maintain exact key-set parity.
    assert set(a2l.DATATYPE_SIZES) == set(a2l._DATATYPE_ALIGNMENT_DIRECTIVE)

    text = _wrap_project(
        _module(
            "M0",
            "\n".join(
                [
                    '/begin MOD_COMMON ""',
                    "  ALIGNMENT_WORD 2",
                    "  ALIGNMENT_LONG 4",
                    "/end MOD_COMMON",
                ]
            ),
            _cm_ident(),
            _rl_block(
                "RL_INHERIT",
                "NO_AXIS_PTS_X 1 UBYTE",
                "FNC_VALUES 2 ULONG ROW_DIR DIRECT",
            ),
            _rl_block(
                "RL_OVERRIDE",
                "ALIGNMENT_LONG 1",
                "NO_AXIS_PTS_X 1 UBYTE",
                "FNC_VALUES 2 ULONG ROW_DIR DIRECT",
            ),
            # Per-module same layout name test (F-9): RL_SHARED uses UWORD in M0, ULONG in M1.
            _rl_block("RL_SHARED", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            '/begin CHARACTERISTIC C_INH "" VALUE 0x1000 RL_INHERIT 0 CM_IDENT 0 100 /end CHARACTERISTIC',
            '/begin CHARACTERISTIC C_OVR "" VALUE 0x1020 RL_OVERRIDE 0 CM_IDENT 0 100 /end CHARACTERISTIC',
            '/begin CHARACTERISTIC C_SH_M0 "" VALUE 0x1040 RL_SHARED 0 CM_IDENT 0 100 /end CHARACTERISTIC',
        ),
        _module(
            "M1",
            "\n".join(
                [
                    '/begin MOD_COMMON ""',
                    "  ALIGNMENT_LONG 1",
                    "/end MOD_COMMON",
                ]
            ),
            _cm_ident(),
            _rl_block(
                "RL_M1_PACKED",
                "NO_AXIS_PTS_X 1 UBYTE",
                "FNC_VALUES 2 ULONG ROW_DIR DIRECT",
            ),
            _rl_block("RL_SHARED", "FNC_VALUES 1 ULONG ROW_DIR DIRECT"),
            '/begin CHARACTERISTIC C_M1 "" VALUE 0x2000 RL_M1_PACKED 0 CM_IDENT 0 100 /end CHARACTERISTIC',
            '/begin CHARACTERISTIC C_SH_M1 "" VALUE 0x2020 RL_SHARED 0 CM_IDENT 0 100 /end CHARACTERISTIC',
        ),
    )
    data = _write_and_parse(tmp_path, text, "mod_common_align.a2l")
    # Inherited ALIGNMENT_LONG 4: UBYTE (0..1) + pad to 4 + ULONG (4..8) = 8
    assert _tag_by_name(data, "C_INH")["asam_length"] == 8
    # Overridden ALIGNMENT_LONG 1: UBYTE (0..1) + ULONG (1..5) = 5
    assert _tag_by_name(data, "C_OVR")["asam_length"] == 5
    # Module 1 MOD_COMMON ALIGNMENT_LONG 1: UBYTE (0..1) + ULONG (1..5) = 5
    assert _tag_by_name(data, "C_M1")["asam_length"] == 5
    # Per-module scoped RECORD_LAYOUT resolution: M0 gets UWORD (2), M1 gets ULONG (4).
    assert _tag_by_name(data, "C_SH_M0")["asam_length"] == 2
    assert _tag_by_name(data, "C_SH_M1")["asam_length"] == 4


def test_r_vh_016_3_three_token_and_four_token_reserved_sized(tmp_path: Path) -> None:
    """R-VH-016/3: 3-token ASAM RESERVED (BYTE/WORD/LONG/LONGLONG), 4-token RESERVED, and inline multi-directive RESERVED."""
    compute_span = getattr(a2l, "compute_asam_layout_span", None)
    parse_items = getattr(a2l, "_parse_record_layout_items", None)
    assert compute_span is not None and parse_items is not None

    for datasize, expected_bytes in (("BYTE", 1), ("WORD", 2), ("LONG", 4), ("LONGLONG", 8)):
        info = parse_items([f"RESERVED 1 {datasize}"])
        assert info["has_unmodeled"] is False, datasize
        assert compute_span("CHARACTERISTIC", "VALUE", info) == (expected_bytes, False, "")

    # 3-token RESERVED BYTE (0..1) + ALIGNMENT_WORD 2 + FNC_VALUES UWORD (2..4) = 4
    info_aligned = parse_items(["ALIGNMENT_WORD 2", "RESERVED 1 BYTE", "FNC_VALUES 2 UWORD ROW_DIR DIRECT"])
    assert compute_span("CHARACTERISTIC", "VALUE", info_aligned) == (4, False, "")

    # 4-token RESERVED UBYTE count=3 (0..3) + FNC_VALUES UBYTE (3..4) = 4
    info_4tok = parse_items(["RESERVED 1 UBYTE 3", "FNC_VALUES 2 UBYTE ROW_DIR DIRECT"])
    assert info_4tok["has_unmodeled"] is False
    assert compute_span("CHARACTERISTIC", "VALUE", info_4tok) == (4, False, "")

    # Single-line multi-directive: 4th token after RESERVED 1 BYTE is FNC_VALUES (a layout keyword, not count!).
    info_inline = parse_items(["RESERVED 1 BYTE FNC_VALUES 2 UWORD ROW_DIR DIRECT"])
    assert info_inline["has_unmodeled"] is False
    assert compute_span("CHARACTERISTIC", "VALUE", info_inline) == (3, False, "")

    # End-to-end via parse_a2l_file
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_RES3", "ALIGNMENT_LONG 4", "RESERVED 1 BYTE", "FNC_VALUES 2 ULONG ROW_DIR DIRECT"),
            '/begin CHARACTERISTIC C_RES3 "" VALUE 0x1000 RL_RES3 0 CM_IDENT 0 100 /end CHARACTERISTIC',
        )
    )
    data = _write_and_parse(tmp_path, text, "reserved3.a2l")
    tag = _tag_by_name(data, "C_RES3")
    assert tag["asam_length"] == 8
    assert tag["size_unknown"] is False


def test_r_vh_016_4_indirect_pointer_pword_and_plong_sized(tmp_path: Path) -> None:
    """R-VH-016/4: component-level and symbol-level indirect pointer types PBYTE/PWORD/PLONG/PLONGLONG sized."""
    compute_span = getattr(a2l, "compute_asam_layout_span", None)
    parse_items = getattr(a2l, "_parse_record_layout_items", None)
    assert compute_span is not None and parse_items is not None

    for ptr_type, ptr_bytes in (("PBYTE", 1), ("PWORD", 2), ("PLONG", 4), ("PLONGLONG", 8)):
        info = parse_items([f"FNC_VALUES 1 UBYTE ROW_DIR {ptr_type}"])
        assert info["has_unmodeled"] is False, ptr_type
        assert compute_span("CHARACTERISTIC", "VALUE", info) == (ptr_bytes, False, "")
        # Symbol-level ADDRESS_TYPE shortcut
        assert compute_span("MEASUREMENT", None, None, datatype="UBYTE", address_type=ptr_type) == (
            ptr_bytes,
            False,
            "",
        )

    # Alignment of pointer field uses _PTR_ADDR_TYPE_ALIGNMENT (PLONG -> ALIGNMENT_LONG):
    # Pos 1: NO_AXIS_PTS_X UBYTE (0..1); Pos 2: FNC_VALUES UBYTE PLONG align 4 -> 4..8 => 8 bytes.
    info_ptr_align = parse_items(
        ["NO_AXIS_PTS_X 1 UBYTE", "FNC_VALUES 2 UBYTE ROW_DIR PLONG"]
    )
    assert compute_span(
        "CHARACTERISTIC",
        "VALUE",
        info_ptr_align,
        mod_common_alignments={"ALIGNMENT_LONG": 4},
    ) == (8, False, "")

    # End-to-end with ADDRESS_TYPE PLONG on CHARACTERISTIC and PWORD inside RECORD_LAYOUT.
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_PWORD", "FNC_VALUES 1 ULONG ROW_DIR PWORD"),
            _rl_block("RL_U8", "FNC_VALUES 1 UBYTE ROW_DIR DIRECT"),
            '/begin CHARACTERISTIC C_COMP_PTR "" VALUE 0x1000 RL_PWORD 0 CM_IDENT 0 100 /end CHARACTERISTIC',
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_SYM_PTR "" VALUE 0x1010 RL_U8 0 CM_IDENT 0 100',
                    "  ADDRESS_TYPE PLONG",
                    "/end CHARACTERISTIC",
                ]
            ),
        )
    )
    data = _write_and_parse(tmp_path, text, "ptr_addr.a2l")
    assert _tag_by_name(data, "C_COMP_PTR")["asam_length"] == 2
    sym_ptr = _tag_by_name(data, "C_SYM_PTR")
    assert sym_ptr["address_type"] == "PLONG"
    assert sym_ptr["asam_length"] == 4
    assert sym_ptr["size_unknown"] is False


def test_r_vh_016_5_com_axis_ref_resolved_from_axis_pts_block(tmp_path: Path) -> None:
    """R-VH-016/5: COM_AXIS AXIS_PTS_REF resolved per module for CURVE and MAP; no cross-module leak; fresh refs list."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_VALS", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            _rl_block("RL_AX", "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT"),
            '/begin AXIS_PTS AX_X "" 0x8000 NO_INPUT_QUANTITY RL_AX 0 CM_IDENT 6 0 100 /end AXIS_PTS',
            '/begin AXIS_PTS AX_Y "" 0x8020 NO_INPUT_QUANTITY RL_AX 0 CM_IDENT 4 0 100 /end AXIS_PTS',
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_COM "" CURVE 0x8100 RL_VALS 0 CM_IDENT 0 100',
                    "  /begin AXIS_DESCR",
                    "    COM_AXIS NO_INPUT_QUANTITY CM_IDENT 99 0 100",
                    "    AXIS_PTS_REF AX_X",
                    "  /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC M_COM "" MAP 0x8200 RL_VALS 0 CM_IDENT 0 100',
                    "  /begin AXIS_DESCR",
                    "    COM_AXIS NO_INPUT_QUANTITY CM_IDENT 99 0 100",
                    "    AXIS_PTS_REF AX_X",
                    "  /end AXIS_DESCR",
                    "  /begin AXIS_DESCR",
                    "    COM_AXIS NO_INPUT_QUANTITY CM_IDENT 99 0 100",
                    "    AXIS_PTS_REF AX_Y",
                    "  /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
            '/begin MEASUREMENT M_PLAIN1 "" UBYTE CM_IDENT 0 0 0 10 ECU_ADDRESS 0x100 /end MEASUREMENT',
            '/begin MEASUREMENT M_PLAIN2 "" UBYTE CM_IDENT 0 0 0 10 ECU_ADDRESS 0x102 /end MEASUREMENT',
        ),
        _module(
            "M1",
            _cm_ident(),
            _rl_block("RL_VALS", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            # References AX_X which ONLY exists in M0 -> must NOT cross-resolve!
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_CROSS_MOD "" CURVE 0x9100 RL_VALS 0 CM_IDENT 0 100',
                    "  /begin AXIS_DESCR",
                    "    COM_AXIS NO_INPUT_QUANTITY CM_IDENT 0 0 100",
                    "    AXIS_PTS_REF AX_X",
                    "  /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
        ),
    )
    data = _write_and_parse(tmp_path, text, "com_axis.a2l")
    c_com = _tag_by_name(data, "C_COM")
    assert c_com["axis_pts_refs"] == ["AX_X"]
    # 6 points from AX_X * 2 bytes (UWORD) = 12 (not 99*2!)
    assert c_com["asam_length"] == 12
    assert c_com["size_unknown"] is False

    m_com = _tag_by_name(data, "M_COM")
    assert m_com["axis_pts_refs"] == ["AX_X", "AX_Y"]
    # 6 * 4 * 2 bytes = 48
    assert m_com["asam_length"] == 48
    assert m_com["size_unknown"] is False

    # Cross-module COM_AXIS must not resolve AX_X from M0.
    c_cross = _tag_by_name(data, "C_CROSS_MOD")
    assert c_cross["asam_length"] is None
    assert c_cross["size_unknown"] is True

    # F-1: fresh [] per tag for axis_pts_refs (no shared empty list container).
    p1 = _tag_by_name(data, "M_PLAIN1")
    p2 = _tag_by_name(data, "M_PLAIN2")
    assert p1["axis_pts_refs"] == [] and p2["axis_pts_refs"] == []
    assert p1["axis_pts_refs"] is not p2["axis_pts_refs"]


def test_r_vh_016_6_fix_no_axis_pts_and_axis_rescale_sized(tmp_path: Path) -> None:
    """R-VH-016/6: FIX_NO_AXIS_PTS_*, AXIS_RESCALE_*, FIX_AXIS, and scalar layout headers sized accurately."""
    compute_span = getattr(a2l, "compute_asam_layout_span", None)
    parse_items = getattr(a2l, "_parse_record_layout_items", None)
    assert compute_span is not None and parse_items is not None

    # FIX_NO_AXIS_PTS_X 5 occupies 0 bytes and supplies count 5:
    # STD_AXIS CURVE: 5*2 (AXIS_PTS_X) + 5*2 (FNC_VALUES) = 20 bytes
    rl_fix_std = parse_items(
        [
            "STATIC_RECORD_LAYOUT",
            "FIX_NO_AXIS_PTS_X 5",
            "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT",
            "FNC_VALUES 2 UWORD ROW_DIR DIRECT",
        ]
    )
    assert rl_fix_std["fix_no_axis_pts"] == {"X": 5}
    assert compute_span(
        "CHARACTERISTIC",
        "CURVE",
        rl_fix_std,
        axis_entries=[("STD_AXIS", None, "")],
    ) == (20, False, "")

    # FIX_AXIS is NOT inline -> AXIS_PTS_X skipped, FNC_VALUES takes 5*2 = 10 bytes.
    assert compute_span(
        "CHARACTERISTIC",
        "CURVE",
        rl_fix_std,
        axis_entries=[("FIX_AXIS", None, "")],
    ) == (10, False, "")

    # AXIS_RESCALE_X: 2 * max_pairs * elem_size:
    # Pos 1: NO_RESCALE_X UBYTE (1); Pos 2: AXIS_RESCALE_X UWORD 4 pairs -> 2*4*2 = 16 => 17 packed, 18 aligned-2.
    rl_rescale = parse_items(
        [
            "NO_RESCALE_X 1 UBYTE",
            "AXIS_RESCALE_X 2 UWORD 4 INDEX_INCR DIRECT",
        ]
    )
    assert rl_rescale["has_unmodeled"] is False
    assert compute_span("AXIS_PTS", None, rl_rescale, max_pts=4) == (17, False, "")
    assert compute_span(
        "AXIS_PTS",
        None,
        rl_rescale,
        max_pts=4,
        mod_common_alignments={"ALIGNMENT_WORD": 2},
    ) == (18, False, "")

    # Scalar headers (OFFSET_X, SHIFT_OP_X, DIST_OP_X, SRC_ADDR_X, RIP_ADDR_W, IDENTIFICATION) -> count=1 each.
    rl_headers = parse_items(
        [
            "IDENTIFICATION 1 UBYTE",
            "SRC_ADDR_X 2 UWORD",
            "OFFSET_X 3 UWORD",
            "SHIFT_OP_X 4 UBYTE",
            "DIST_OP_X 5 UWORD",
            "RIP_ADDR_W 6 ULONG",
            "FNC_VALUES 7 UWORD ROW_DIR DIRECT",
        ]
    )
    # 1 + 2 + 2 + 1 + 2 + 4 + 2 = 14 bytes packed.
    assert compute_span("CHARACTERISTIC", "VALUE", rl_headers) == (14, False, "")


def test_r_vh_016_7_virtual_returns_none_size_unknown_false() -> None:
    """R-VH-016/7: compute_asam_layout_span returns (None, False, '') for virtual objects."""
    compute_span = getattr(a2l, "compute_asam_layout_span", None)
    assert compute_span is not None
    assert compute_span("CHARACTERISTIC", "VALUE", None, virtual=True, record_layout_name="MISSING") == (
        None,
        False,
        "",
    )
    assert compute_span("MEASUREMENT", None, None, datatype="UNKNOWN_DT", virtual=True) == (
        None,
        False,
        "",
    )


def test_r_vh_016_8_unknown_layout_or_datatype_and_hostile_inputs_set_size_unknown_true(
    tmp_path: Path,
) -> None:
    """R-VH-016/8: unknown layout/datatype, hostile directives, overflow, and ANSI names set size_unknown=True, never 1 byte."""
    compute_span = getattr(a2l, "compute_asam_layout_span", None)
    parse_items = getattr(a2l, "_parse_record_layout_items", None)
    assert compute_span is not None and parse_items is not None

    # Undefined RECORD_LAYOUT -> (None, True, reason naming RL_MISSING) — NEVER 1 byte.
    span, unknown, reason = compute_span(
        "CHARACTERISTIC", "VALUE", None, record_layout_name="RL_MISSING"
    )
    assert span is None and unknown is True and "RL_MISSING" in reason

    # ANSI escape injection in record_layout_name must be sanitized in size_reason (F-8).
    span_ansi, unk_ansi, reason_ansi = compute_span(
        "CHARACTERISTIC", "VALUE", None, record_layout_name="RL\x1b[31mPWN\x07"
    )
    assert span_ansi is None and unk_ansi is True and reason_ansi != ""
    assert not _has_control_escapes(reason_ansi)

    # Unknown MEASUREMENT datatype -> (None, True, reason) — NEVER 1 byte.
    span_m, unk_m, reason_m = compute_span("MEASUREMENT", None, None, datatype="CUSTOM_WEIRD")
    assert span_m is None and unk_m is True and reason_m != ""

    # ASCII CHARACTERISTIC with missing/zero length -> (None, True, reason).
    assert compute_span("CHARACTERISTIC", "ASCII", None, number_val=0)[0:2] == (None, True)
    assert compute_span("CHARACTERISTIC", "ASCII", None, number_val=None)[0:2] == (None, True)
    # Overflow > 2**64 on ASCII and MEASUREMENT -> (None, True, reason).
    assert compute_span("CHARACTERISTIC", "ASCII", None, number_val=(1 << 64) + 1)[0:2] == (None, True)
    assert compute_span("MEASUREMENT", None, None, datatype="ULONG", matrix_dims=[1 << 63])[0:2] == (
        None,
        True,
    )

    # Conflicting VAL_BLK NUMBER vs MATRIX_DIM -> (None, True, reason).
    rl_u16 = parse_items(["FNC_VALUES 1 UWORD ROW_DIR DIRECT"])
    assert compute_span(
        "CHARACTERISTIC", "VAL_BLK", rl_u16, number_val=4, matrix_dims=[2, 3]
    )[0:2] == (None, True)

    # Hostile alignments: 0, -4, 9999999, 5000-digit string -> invalid_alignment=True -> size_unknown=True.
    for bad_align in ("0", "-4", "9999999", "9" * 5000):
        bad_rl = parse_items([f"ALIGNMENT_WORD {bad_align}", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"])
        assert bad_rl["invalid_alignment"] is True, bad_align[:16]
        assert compute_span("CHARACTERISTIC", "VALUE", bad_rl)[0:2] == (None, True)

    # Hostile Position 0, Position -1, duplicate Position -> has_unmodeled=True -> size_unknown=True.
    for hostile_lines in (
        ["FNC_VALUES 0 UWORD ROW_DIR DIRECT"],
        ["FNC_VALUES -1 UWORD ROW_DIR DIRECT"],
        ["NO_AXIS_PTS_X 1 UBYTE", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"],
        ["RESERVED 1 BYTE 0"],
        ["RESERVED 1 BYTE 99999999999999999999"],
        ["RESERVED 1 BOGUS_SIZE"],
        ["AXIS_RESCALE_X 1 UWORD 0 INDEX_INCR DIRECT"],
    ):
        bad_rl = parse_items(hostile_lines)
        assert bad_rl["has_unmodeled"] is True, hostile_lines
        assert compute_span("CHARACTERISTIC", "VALUE", bad_rl)[0:2] == (None, True)

    # End-to-end: CHARACTERISTIC referencing undefined RL_NO_SUCH must set size_unknown=True, asam_length=None.
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            '/begin CHARACTERISTIC C_MISSING_RL "" VALUE 0x1000 RL_NO_SUCH 0 CM_IDENT 0 100 /end CHARACTERISTIC',
        )
    )
    data = _write_and_parse(tmp_path, text, "missing_rl.a2l")
    tag = _tag_by_name(data, "C_MISSING_RL")
    assert tag["asam_length"] is None
    assert tag["size_unknown"] is True
    assert "RL_NO_SUCH" in tag["size_reason"]


def test_r_vh_016_9_legacy_tag_length_and_walker_unchanged(tmp_path: Path) -> None:
    """R-VH-016/9: legacy tag['length'] and _walk_record_layout_components stay unchanged beside additive asam_length."""
    text = _wrap_project(
        _module(
            "M0",
            "\n".join(
                [
                    '/begin MOD_COMMON ""',
                    "  ALIGNMENT_LONG 4",
                    "/end MOD_COMMON",
                ]
            ),
            _cm_ident(),
            # Out-of-order CURVE with MOD_COMMON ALIGNMENT_LONG 4 (no layout-body ALIGNMENT_*):
            # Legacy walker walks body order packed (no MOD_COMMON): 2*4 + 2*2 + 1 = 13.
            # ASAM sizing sorts Position 1,2,3 and applies MOD_COMMON ALIGNMENT_LONG 4:
            # 0..1 (UBYTE), 1..5 (2*UWORD, align 1), pad to 8, 8..16 (2*ULONG, align 4) = 16.
            _rl_block(
                "RL_LEGACY_VS_ASAM",
                "FNC_VALUES 3 ULONG ROW_DIR DIRECT",
                "AXIS_PTS_X 2 UWORD INDEX_INCR DIRECT",
                "NO_AXIS_PTS_X 1 UBYTE",
            ),
            # Layout with RESERVED: legacy definition refuses RESERVED layouts; ASAM computes 3 bytes.
            _rl_block("RL_WITH_RES", "RESERVED 1 BYTE", "FNC_VALUES 2 UWORD ROW_DIR DIRECT"),
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_DIFF "" CURVE 0x8000 RL_LEGACY_VS_ASAM 0 CM_IDENT 0 100',
                    "  /begin AXIS_DESCR",
                    "    STD_AXIS NO_INPUT_QUANTITY CM_IDENT 2 0 100",
                    "  /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
            '/begin CHARACTERISTIC C_RES "" VALUE 0x8100 RL_WITH_RES 0 CM_IDENT 0 100 /end CHARACTERISTIC',
        )
    )
    data = _write_and_parse(tmp_path, text, "legacy_compat.a2l")
    c_diff = _tag_by_name(data, "C_DIFF")
    assert c_diff["length"] == 13
    assert c_diff["asam_length"] == 16
    assert c_diff["size_unknown"] is False

    c_res = _tag_by_name(data, "C_RES")
    assert c_res["asam_length"] == 3
    assert c_res["size_unknown"] is False
    # Legacy body-order walker still walks RL_LEGACY_VS_ASAM in body order (3 components, end=13).
    comps = a2l._walk_record_layout_components(data["record_layouts_by_name"]["RL_LEGACY_VS_ASAM"], [2])
    assert comps is not None
    assert [c["component"] for c in comps] == ["FNC_VALUES", "AXIS_PTS_X", "NO_AXIS_PTS_X"]
    assert comps[-1]["end"] == 13


# ===========================================================================
# R-VH-017 — Modules, extensions, calibration offset, includes, regions, cache (7/7)
# ===========================================================================


def test_r_vh_017_1_multi_module_tags_segments_spans_and_modules_metadata_scoped(
    tmp_path: Path,
) -> None:
    """R-VH-017/1: multi-module metadata, alignments, region scoping, and 4-key vs 8-key extract_declared_spans."""
    text = _wrap_project(
        _module(
            "ECU_A",
            "\n".join(
                [
                    '/begin MOD_COMMON ""',
                    "  ALIGNMENT_WORD 2",
                    "  ALIGNMENT_LONG 0",
                    "  ALIGNMENT_INT64 -4",
                    "  ALIGNMENT_BYTE 9999999",
                    f"  ALIGNMENT_FLOAT32_IEEE {'9' * 5000}",
                    "/end MOD_COMMON",
                ]
            ),
            '/begin MEMORY_SEGMENT SEG_A "" DATA FLASH INTERN 0x8000 0x1000 -1 /end MEMORY_SEGMENT',
            _cm_ident(),
            '/begin MEASUREMENT TAG_A "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x8010 /end MEASUREMENT',
            '/begin BLOB BLOB_A "" 0x8020 8 /end BLOB',
        ),
        _module(
            "ECU_B",
            "\n".join(
                [
                    '/begin MOD_COMMON ""',
                    "  ALIGNMENT_LONG 4",
                    "/end MOD_COMMON",
                ]
            ),
            '/begin MEMORY_SEGMENT SEG_B "" VARIABLES RAM INTERN 0x8000 0x1000 -1 /end MEMORY_SEGMENT',
            _cm_ident(),
            '/begin MEASUREMENT TAG_B "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x8010 /end MEASUREMENT',
            "\n".join(
                [
                    '/begin BLOB BLOB_B "" 0x8020 8',
                    "  ECU_ADDRESS_EXTENSION 2",
                    "/end BLOB",
                ]
            ),
            multiline_header=True,
        ),
    )
    data = _write_and_parse(tmp_path, text, "multi_mod_meta.a2l")

    assert [
        (m["module_index"], m["module_name"], m["ecu_calibration_offset"]) for m in data["modules"]
    ] == [(0, "ECU_A", 0), (1, "ECU_B", 0)]
    assert all(isinstance(m["start_line"], int) and m["start_line"] >= 1 for m in data["modules"])

    # Hostile MOD_COMMON alignments (0, -4, 9999999, 5000-digit) must be rejected; valid ones kept with str keys.
    assert data["mod_common_alignments"] == {
        "0": {"ALIGNMENT_WORD": 2},
        "1": {"ALIGNMENT_LONG": 4},
    }

    tag_a = _tag_by_name(data, "TAG_A")
    tag_b = _tag_by_name(data, "TAG_B")
    assert (tag_a["module"], tag_a["module_index"], tag_a["memory_region"]) == ("ECU_A", 0, "flash")
    assert (tag_b["module"], tag_b["module_index"], tag_b["memory_region"]) == ("ECU_B", 1, "ram")
    assert isinstance(tag_a["start_line"], int) and isinstance(tag_b["start_line"], int)

    segs = data["memory_segments"]
    assert a2l.classify_address(0x8010, segs, module_index=0) == "flash"
    assert a2l.classify_address(0x8010, segs, module_index=1) == "ram"
    assert a2l.classify_address(0x8010, segs, module_index=2) == "unknown"

    # F-2 regression guard: extract_declared_spans default returns EXACT 4-key dicts; include_metadata=True returns 8 keys.
    spans_default = a2l.extract_declared_spans(data["sections"], data["record_layouts_by_name"])
    assert len(spans_default) == 2
    for sp in spans_default:
        assert set(sp) == {"name", "kind", "address", "length"}
    assert data["declared_spans"] == spans_default

    spans_meta = a2l.extract_declared_spans(
        data["sections"], data["record_layouts_by_name"], include_metadata=True
    )
    assert len(spans_meta) == 2
    by_name = {sp["name"]: sp for sp in spans_meta}
    assert set(by_name["BLOB_A"]) == {
        "name",
        "kind",
        "address",
        "length",
        "module",
        "module_index",
        "address_extension",
        "start_line",
    }
    assert (by_name["BLOB_A"]["module"], by_name["BLOB_A"]["module_index"], by_name["BLOB_A"]["address_extension"]) == (
        "ECU_A",
        0,
        0,
    )
    assert (by_name["BLOB_B"]["module"], by_name["BLOB_B"]["module_index"], by_name["BLOB_B"]["address_extension"]) == (
        "ECU_B",
        1,
        2,
    )


def test_r_vh_017_2_ecu_address_extension_parsed_and_isolated(tmp_path: Path) -> None:
    """R-VH-017/2: ECU_ADDRESS_EXTENSION parsed on objects/segments and isolated in classify_address."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            _rl_block("RL_AX", "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT"),
            "\n".join(
                [
                    '/begin MEMORY_SEGMENT SEG_EXT2 "" DATA FLASH INTERN 0x4000 0x1000',
                    "  ECU_ADDRESS_EXTENSION 2",
                    "/end MEMORY_SEGMENT",
                ]
            ),
            "\n".join(
                [
                    '/begin MEASUREMENT M_EXT2 "" UWORD CM_IDENT 0 0 0 100',
                    "  ECU_ADDRESS 0x4010",
                    "  ECU_ADDRESS_EXTENSION 2",
                    "/end MEASUREMENT",
                ]
            ),
            '/begin MEASUREMENT M_EXT0 "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x4010 /end MEASUREMENT',
            "\n".join(
                [
                    '/begin AXIS_PTS AX_EXT2 "" 0x4020 NO_INPUT_QUANTITY RL_AX 0 CM_IDENT 4 0 100',
                    "  ECU_ADDRESS_EXTENSION 2",
                    "/end AXIS_PTS",
                ]
            ),
        )
    )
    data = _write_and_parse(tmp_path, text, "addr_ext.a2l")
    m_ext2 = _tag_by_name(data, "M_EXT2")
    m_ext0 = _tag_by_name(data, "M_EXT0")
    ax_ext2 = data["axis_pts_by_name"]["AX_EXT2"]

    assert m_ext2["address_extension"] == 2
    assert m_ext2["memory_region"] == "flash"
    assert m_ext0["address_extension"] == 0
    assert m_ext0["memory_region"] == "unknown"
    assert ax_ext2["address_extension"] == 2
    assert ax_ext2["memory_region"] == "flash"

    segs = data["memory_segments"]
    assert a2l.classify_address(0x4010, segs, module_index=0, address_extension=2) == "flash"
    assert a2l.classify_address(0x4010, segs, module_index=0, address_extension=0) == "unknown"

    # Legacy unscoped segment dict without module_index/address_extension remains eligible.
    legacy_segs = [{"base": 0x4000, "size": 0x1000, "kind": "FLASH", "usage": "DATA"}]
    assert a2l.classify_address(0x4010, legacy_segs, module_index=0, address_extension=0) == "flash"
    assert a2l.classify_address(0x4010, legacy_segs, module_index=0, address_extension=2) == "unknown"


def test_r_vh_017_3_ecu_calibration_offset_shifts_characteristic_and_axis_pts_not_measurement(
    tmp_path: Path,
) -> None:
    """R-VH-017/3: signed ECU_CALIBRATION_OFFSET shifts CHARACTERISTIC and AXIS_PTS, never MEASUREMENT, bounded to 64 bits."""
    text = _wrap_project(
        _module(
            "ECU_POS",
            "\n".join(
                [
                    '/begin MOD_PAR ""',
                    "  ECU_CALIBRATION_OFFSET 0x1000",
                    "/end MOD_PAR",
                ]
            ),
            '/begin MEMORY_SEGMENT FLASH_SHIFTED "" DATA FLASH INTERN 0x9000 0x1000 -1 /end MEMORY_SEGMENT',
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            _rl_block("RL_AX", "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT"),
            '/begin MEASUREMENT M_UNSHIFTED "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x8010 /end MEASUREMENT',
            '/begin CHARACTERISTIC C_SHIFTED "" VALUE 0x8010 RL_U16 0 CM_IDENT 0 100 /end CHARACTERISTIC',
            '/begin AXIS_PTS AX_SHIFTED "" 0x8020 NO_INPUT_QUANTITY RL_AX 0 CM_IDENT 3 0 100 /end AXIS_PTS',
            '/begin CHARACTERISTIC C_OVERFLOW "" VALUE 0xFFFFFFFFFFFFFFF0 RL_U16 0 CM_IDENT 0 100 /end CHARACTERISTIC',
        ),
        _module(
            "ECU_NEG",
            "\n".join(
                [
                    '/begin MOD_PAR ""',
                    "  ECU_CALIBRATION_OFFSET -0x100",
                    "/end MOD_PAR",
                ]
            ),
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            '/begin CHARACTERISTIC C_NEG_OK "" VALUE 0x500 RL_U16 0 CM_IDENT 0 100 /end CHARACTERISTIC',
            '/begin CHARACTERISTIC C_NEG_UNDERFLOW "" VALUE 0x50 RL_U16 0 CM_IDENT 0 100 /end CHARACTERISTIC',
        ),
    )
    data = _write_and_parse(tmp_path, text, "cal_offset.a2l")
    assert [(m["module_name"], m["ecu_calibration_offset"]) for m in data["modules"]] == [
        ("ECU_POS", 0x1000),
        ("ECU_NEG", -0x100),
    ]

    # MEASUREMENT MUST NOT be shifted by ECU_CALIBRATION_OFFSET.
    m = _tag_by_name(data, "M_UNSHIFTED")
    assert m["address"] == 0x8010
    assert m["calibration_offset"] == 0
    assert m["effective_address"] == 0x8010
    assert m["memory_region"] == "unknown"

    # CHARACTERISTIC shifted to 0x9010 -> lands inside FLASH_SHIFTED -> "flash".
    c = _tag_by_name(data, "C_SHIFTED")
    assert c["address"] == 0x8010
    assert c["calibration_offset"] == 0x1000
    assert c["effective_address"] == 0x9010
    assert c["memory_region"] == "flash"

    # AXIS_PTS shifted to 0x9020 -> lands inside FLASH_SHIFTED -> "flash".
    ax = data["axis_pts_by_name"]["AX_SHIFTED"]
    assert ax["address"] == 0x8020
    assert ax["calibration_offset"] == 0x1000
    assert ax["effective_address"] == 0x9020
    assert ax["memory_region"] == "flash"

    # Positive 64-bit overflow -> effective_address is None.
    c_over = _tag_by_name(data, "C_OVERFLOW")
    assert c_over["effective_address"] is None

    # Signed negative offset: valid shift and negative underflow -> None.
    assert _tag_by_name(data, "C_NEG_OK")["effective_address"] == 0x400
    assert _tag_by_name(data, "C_NEG_UNDERFLOW")["effective_address"] is None


def test_r_vh_017_4_unresolved_includes_captured_sanitized_multiline_module_and_cleared_on_refusal(
    tmp_path: Path,
) -> None:
    """R-VH-017/4: /include entries carry line, sanitized target, multiline module; cleared on NUL/nesting refusal."""
    text = _wrap_project(
        _module("ECU_A", '/include "cal_sub.a2l"'),
        _module(
            "ECU_MULTI",
            '/include "bad\x1b[31m_target.a2l"',
            multiline_header=True,
        ),
        prefix='/include "top_level.a2l"',
    )
    data = _write_and_parse(tmp_path, text, "includes.a2l")
    includes = data["unresolved_includes"]
    assert len(includes) == 3
    assert [entry["module"] for entry in includes] == ["", "ECU_A", "ECU_MULTI"]
    assert includes[0]["target"] == "top_level.a2l"
    assert includes[1]["target"] == "cal_sub.a2l"
    assert includes[0]["line"] == 2
    assert includes[1]["line"] == 5
    # ANSI escape sanitized in target.
    assert not _has_control_escapes(includes[2]["target"])
    assert "target.a2l" in includes[2]["target"]
    # Existing "not read" diagnostic error still emitted.
    assert any("not read" in err for err in data["errors"])

    # 3-arg backward compatibility on _build_section_tree_into.
    path = tmp_path / "includes.a2l"
    errs3 = a2l._CappedErrors()
    secs3 = a2l._build_section_tree_into(path, None, errs3)
    assert len(secs3) == 1

    # F-8: early refusal on NUL byte clears unresolved_includes sink.
    nul_path = tmp_path / "nul_refusal.a2l"
    nul_path.write_bytes(b'/begin PROJECT P ""\n/include "before_nul.a2l"\n\x00/end PROJECT\n')
    nul_data = a2l.parse_a2l_file(nul_path)
    assert nul_data["unresolved_includes"] == []

    # F-8: early refusal on nesting > 32 clears unresolved_includes sink.
    deep_lines = ['/include "before_deep.a2l"'] + [f"/begin B{i}" for i in range(34)]
    deep_path = tmp_path / "deep_refusal.a2l"
    deep_path.write_text("\n".join(deep_lines) + "\n", encoding="utf-8")
    deep_data = a2l.parse_a2l_file(deep_path)
    assert deep_data["unresolved_includes"] == []


def test_r_vh_017_5_variables_seram_and_prg_reserved_classified_as_ram(tmp_path: Path) -> None:
    """R-VH-017/5: VARIABLES, VARIABLE, SERAM, PRG_RESERVED, and RAM segments classify as 'ram'."""
    for usage in ("VARIABLES", "VARIABLE", "SERAM", "PRG_RESERVED"):
        segs = [{"base": 0x2000, "size": 0x100, "usage": usage, "kind": None}]
        assert a2l.classify_address(0x2010, segs) == "ram", usage

    assert (
        a2l.classify_address(
            0x2010, [{"base": 0x2000, "size": 0x100, "usage": "DATA", "kind": "RAM"}]
        )
        == "ram"
    )

    # End-to-end A2L with VARIABLES usage and MEMORY_LAYOUT PRG_RESERVED.
    text = _wrap_project(
        _module(
            "M0",
            '/begin MEMORY_SEGMENT RAM_VARS "" VARIABLES NOT_IN_ECU INTERN 0x2000 0x200 -1 /end MEMORY_SEGMENT',
            "/begin MEMORY_LAYOUT PRG_RESERVED 0x3000 0x200 0 0 0 0 0 /end MEMORY_LAYOUT",
            _cm_ident(),
            '/begin MEASUREMENT M_VAR "" UBYTE CM_IDENT 0 0 0 10 ECU_ADDRESS 0x2010 /end MEASUREMENT',
            '/begin MEASUREMENT M_PRG "" UBYTE CM_IDENT 0 0 0 10 ECU_ADDRESS 0x3010 /end MEASUREMENT',
        )
    )
    data = _write_and_parse(tmp_path, text, "ram_vars.a2l")
    assert _tag_by_name(data, "M_VAR")["memory_region"] == "ram"
    assert _tag_by_name(data, "M_PRG")["memory_region"] == "ram"


def test_r_vh_017_6_eeprom_eprom_rom_code_cal_vars_and_prg_data_classified_as_flash() -> None:
    """R-VH-017/6: FLASH/ROM/EEPROM/EPROM kinds and CODE/CALIBRATION_VARIABLES/PRG_CODE/PRG_DATA usages classify as 'flash'."""
    for kind in ("FLASH", "ROM", "EEPROM", "EPROM"):
        segs = [{"base": 0x8000, "size": 0x100, "usage": None, "kind": kind}]
        assert a2l.classify_address(0x8010, segs) == "flash", kind

    for usage in ("CODE", "CALIBRATION_VARIABLES", "PRG_CODE", "PRG_DATA"):
        segs = [{"base": 0x8000, "size": 0x100, "usage": usage, "kind": None}]
        assert a2l.classify_address(0x8010, segs) == "flash", usage

    # Uncovered and None addresses classify as "unknown".
    segs = [{"base": 0x8000, "size": 0x100, "usage": "PRG_DATA", "kind": "FLASH"}]
    assert a2l.classify_address(0x9000, segs) == "unknown"
    assert a2l.classify_address(None, segs) == "unknown"


def test_r_vh_017_7_parse_payload_key_order_strict_tree_and_cache_codec_roundtrip(
    tmp_path: Path,
) -> None:
    """R-VH-017/7: exact payload key order (3 derived maps last), zero-shared-container tree invariant, and cache-codec round-trip."""
    text = _wrap_project(
        _module(
            "MOD0",
            '/include "extra.a2l"',
            "\n".join(
                [
                    '/begin MOD_COMMON ""',
                    "  BYTE_ORDER MSB_FIRST",
                    "  ALIGNMENT_WORD 2",
                    "/end MOD_COMMON",
                ]
            ),
            "\n".join(
                [
                    '/begin MOD_PAR ""',
                    "  ECU_CALIBRATION_OFFSET 0x100",
                    "/end MOD_PAR",
                ]
            ),
            '/begin MEMORY_SEGMENT CAL "" DATA FLASH INTERN 0x8000 0x1000 -1 /end MEMORY_SEGMENT',
            "/begin MEMORY_LAYOUT PRG_DATA 0xA000 0x400 0 0 0 0 0 /end MEMORY_LAYOUT",
            _cm_ident(),
            '/begin COMPU_VTAB_RANGE VR1 "" 1 0 5 "LOW" /end COMPU_VTAB_RANGE',
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            _rl_block("RL_AX", "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT"),
            '/begin AXIS_PTS AX1 "" 0x8100 NO_INPUT_QUANTITY RL_AX 0 CM_IDENT 4 0 100 /end AXIS_PTS',
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_CURVE "" CURVE 0x8200 RL_U16 0 CM_IDENT 0 100',
                    "  /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY CM_IDENT 4 0 100",
                    "    AXIS_PTS_REF AX1",
                    "  /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
            "\n".join(
                [
                    '/begin MEASUREMENT M_BITOP "" UWORD CM_IDENT 0 0 0 100',
                    "  ECU_ADDRESS 0x8300",
                    "  /begin BIT_OPERATION RIGHT_SHIFT 1 /end BIT_OPERATION",
                    "/end MEASUREMENT",
                ]
            ),
            '/begin BLOB B1 "" 0x8400 4 /end BLOB',
        )
    )
    payload = _write_and_parse(tmp_path, text, "cache_roundtrip.a2l")

    expected_keys = [
        "path",
        "sections",
        "errors",
        "tags",
        "declared_spans",
        "axis_pts",
        "axis_pts_by_name",
        "memory_segments",
        "modules",
        "mod_common_alignments",
        "unresolved_includes",
        "record_layouts_by_name",
        "compu_methods_by_name",
        "compu_tabs_by_name",
    ]
    assert list(payload) == expected_keys
    assert list(payload)[-3:] == [
        "record_layouts_by_name",
        "compu_methods_by_name",
        "compu_tabs_by_name",
    ]

    derived = {"path", "record_layouts_by_name", "compu_methods_by_name", "compu_tabs_by_name"}
    stored = {k: v for k, v in payload.items() if k not in derived}

    # F-1: strict tree invariant (zero shared container ids across ALL stored keys, including axis_pts vs axis_pts_by_name).
    _assert_marshal_safe_tree(stored)
    assert payload["axis_pts"][0] == payload["axis_pts_by_name"]["AX1"]
    assert payload["axis_pts"][0] is not payload["axis_pts_by_name"]["AX1"]

    # Round-trip through a2l_cache_codec.
    chunks = list(cache_codec.encode_records(stored))
    assert len(chunks) >= 1
    decoded = cache_codec.decode_records(chunks)
    assert _deep_same(decoded, stored)


# ===========================================================================
# R-A2L-036.13 — 64-bit MEMORY_SEGMENT & MEMORY_LAYOUT extraction (7/7)
# ===========================================================================


def test_r_a2l_036_13_1_64bit_segment_at_2_to_64_accepted(tmp_path: Path) -> None:
    """R-A2L-036.13/1: 64-bit MEMORY_SEGMENT up to base + size == 2**64 and 20-digit decimal accepted."""
    text = _wrap_project(
        _module(
            "M0",
            '/begin MEMORY_SEGMENT S64_TOP "" DATA FLASH INTERN 0xFFFFFFFFFFFFF000 0x1000 /end MEMORY_SEGMENT',
            '/begin MEMORY_SEGMENT S64_MID "" CODE FLASH INTERN 0x0000000100000000 0x2000 /end MEMORY_SEGMENT',
            '/begin MEMORY_SEGMENT S64_DEC "" DATA FLASH INTERN 18446744073709551615 1 /end MEMORY_SEGMENT',
        )
    )
    data = _write_and_parse(tmp_path, text, "seg64_ok.a2l")
    by_name = {s["block_name"]: s for s in data["memory_segments"]}

    assert (by_name["S64_TOP"]["base"], by_name["S64_TOP"]["size"]) == (0xFFFFFFFFFFFFF000, 0x1000)
    assert by_name["S64_TOP"]["base"] + by_name["S64_TOP"]["size"] == 1 << 64
    assert by_name["S64_TOP"]["source_section"] == "MEMORY_SEGMENT"

    assert (by_name["S64_MID"]["base"], by_name["S64_MID"]["size"]) == (0x100000000, 0x2000)
    assert (by_name["S64_DEC"]["base"], by_name["S64_DEC"]["size"]) == ((1 << 64) - 1, 1)


def test_r_a2l_036_13_2_64bit_segment_above_2_to_64_rejected(tmp_path: Path) -> None:
    """R-A2L-036.13/2: MEMORY_SEGMENT and MEMORY_LAYOUT ending above 2**64, zero size, or negative base clear base/size to None."""
    text = _wrap_project(
        _module(
            "M0",
            '/begin MEMORY_SEGMENT S_OVER1 "" DATA FLASH INTERN 0xFFFFFFFFFFFFF000 0x1001 /end MEMORY_SEGMENT',
            '/begin MEMORY_SEGMENT S_OVER2 "" DATA FLASH INTERN 0xFFFFFFFFFFFFFFFF 0x2 /end MEMORY_SEGMENT',
            "/begin MEMORY_LAYOUT PRG_DATA 0xFFFFFFFFFFFFF000 0x1001 0 0 0 0 0 /end MEMORY_LAYOUT",
            '/begin MEMORY_SEGMENT S_ZERO "" DATA FLASH INTERN 0x1000 0x0 /end MEMORY_SEGMENT',
            '/begin MEMORY_SEGMENT S_NEG "" DATA FLASH INTERN -1 0x100 /end MEMORY_SEGMENT',
        )
    )
    data = _write_and_parse(tmp_path, text, "seg64_over.a2l")
    assert len(data["memory_segments"]) == 5
    for seg in data["memory_segments"]:
        assert seg["base"] is None, seg
        assert seg["size"] is None, seg


def test_r_a2l_036_13_3_17_hex_and_21_dec_digit_numbers_rejected(tmp_path: Path) -> None:
    """R-A2L-036.13/3: _a2l_number accepts up to 16 hex / 20 dec digits and rejects 17 hex, 21 dec, 5000-digit, underscores, non-ASCII."""
    # Valid 16-hex, 20-dec, signed forms
    assert a2l._a2l_number("0xFFFFFFFFFFFFF000") == 0xFFFFFFFFFFFFF000
    assert a2l._a2l_number("0X0000000000001000") == 0x1000
    assert a2l._a2l_number("18446744073709551615") == (1 << 64) - 1
    assert a2l._a2l_number("+0x10") == 0x10
    assert a2l._a2l_number("-0x10") == -0x10
    assert a2l._a2l_number("-42") == -42

    # Rejected forms
    for bad in (
        "0x1234567890ABCDEF0",  # 17 hex digits
        "0x00000000000001000",  # 17 hex digits small value
        "000000000000000000010",  # 21 decimal digits
        "9" * 5000,  # huge digit string
        "0x1_000",  # underscore
        "0b1010",  # binary
        "0o77",  # octal
        "\u0663",  # Arabic-Indic digit
    ):
        assert a2l._a2l_number(bad) is None, bad[:24]

    # Segment with 17-hex-digit small value clears base and size to None.
    text = _wrap_project(
        _module(
            "M0",
            '/begin MEMORY_SEGMENT S17 "" DATA FLASH INTERN 0x00000000000001000 0x10 /end MEMORY_SEGMENT',
        )
    )
    segs = _write_and_parse(tmp_path, text, "seg17.a2l")["memory_segments"]
    assert len(segs) == 1
    assert segs[0]["base"] is None and segs[0]["size"] is None


def test_r_a2l_036_13_4_memory_layout_prg_code_data_reserved_and_empty_extracted(
    tmp_path: Path,
) -> None:
    """R-A2L-036.13/4: MEMORY_LAYOUT PRG_CODE/PRG_DATA -> FLASH, PRG_RESERVED -> RAM, unknown -> None, empty safe."""
    text = _wrap_project(
        _module(
            "M0",
            "/begin MEMORY_LAYOUT PRG_CODE 0x800000 0x10000 0 0 0 0 0 /end MEMORY_LAYOUT",
            "/begin MEMORY_LAYOUT PRG_DATA 0x900000 0x2000 -1 -1 -1 -1 -1 /end MEMORY_LAYOUT",
            "/begin MEMORY_LAYOUT PRG_RESERVED 0x20000000 0x4000 0 0 0 0 0 /end MEMORY_LAYOUT",
            "/begin MEMORY_LAYOUT PRG_CUSTOM 0x30000000 0x100 0 0 0 0 0 /end MEMORY_LAYOUT",
            "/begin MEMORY_LAYOUT /end MEMORY_LAYOUT",
        )
    )
    segs = _write_and_parse(tmp_path, text, "mem_layout.a2l")["memory_segments"]
    assert len(segs) == 5

    s_code, s_data, s_res, s_cust, s_empty = segs
    assert (s_code["block_name"], s_code["usage"], s_code["kind"], s_code["base"], s_code["size"], s_code["offset"], s_code["source_section"]) == (
        "PRG_CODE_0x800000",
        "PRG_CODE",
        "FLASH",
        0x800000,
        0x10000,
        0,
        "MEMORY_LAYOUT",
    )
    assert (s_data["block_name"], s_data["usage"], s_data["kind"], s_data["base"], s_data["size"], s_data["offset"], s_data["source_section"]) == (
        "PRG_DATA_0x900000",
        "PRG_DATA",
        "FLASH",
        0x900000,
        0x2000,
        -1,
        "MEMORY_LAYOUT",
    )
    assert (s_res["block_name"], s_res["usage"], s_res["kind"], s_res["base"], s_res["size"], s_res["source_section"]) == (
        "PRG_RESERVED_0x20000000",
        "PRG_RESERVED",
        "RAM",
        0x20000000,
        0x4000,
        "MEMORY_LAYOUT",
    )
    assert (s_cust["usage"], s_cust["kind"], s_cust["base"], s_cust["size"], s_cust["source_section"]) == (
        "PRG_CUSTOM",
        None,
        0x30000000,
        0x100,
        "MEMORY_LAYOUT",
    )
    # F-10: empty MEMORY_LAYOUT emits None-filled record without raising.
    assert s_empty["block_name"] is None
    assert s_empty["raw_first_line"] == ""
    assert s_empty["usage"] is None
    assert s_empty["kind"] is None
    assert s_empty["base"] is None
    assert s_empty["size"] is None
    assert s_empty["offset"] is None
    assert s_empty["address_extension"] == 0
    assert s_empty["source_section"] == "MEMORY_LAYOUT"


def test_r_a2l_036_13_5_address_extension_not_leaked_into_offset(tmp_path: Path) -> None:
    """R-A2L-036.13/5: ECU_ADDRESS_EXTENSION / ADDRESS_EXTENSION parsed without leaking into offset."""
    text = _wrap_project(
        _module(
            "M0",
            "\n".join(
                [
                    '/begin MEMORY_SEGMENT S_NO_OFF "" DATA FLASH INTERN 0x1000 0x200',
                    "  ECU_ADDRESS_EXTENSION 3",
                    "/end MEMORY_SEGMENT",
                ]
            ),
            "\n".join(
                [
                    '/begin MEMORY_SEGMENT S_WITH_OFF "" DATA FLASH INTERN 0x2000 0x200 -1 -1 -1 -1 -1',
                    "  ADDRESS_EXTENSION 5",
                    "/end MEMORY_SEGMENT",
                ]
            ),
            "\n".join(
                [
                    "/begin MEMORY_LAYOUT PRG_DATA 0x3000 0x100",
                    "  ECU_ADDRESS_EXTENSION 4",
                    "/end MEMORY_LAYOUT",
                ]
            ),
        )
    )
    segs = _write_and_parse(tmp_path, text, "ext_no_leak.a2l")["memory_segments"]
    s0, s1, s2 = segs
    assert (s0["offset"], s0["address_extension"]) == (None, 3)
    assert (s1["offset"], s1["address_extension"]) == (-1, 5)
    assert (s2["offset"], s2["address_extension"]) == (None, 4)


def test_r_a2l_036_13_6_per_module_segment_metadata_populated(tmp_path: Path) -> None:
    """R-A2L-036.13/6: segments inside distinct MODULEs and outside any MODULE populate module/module_index/start_line."""
    text = "\n".join(
        [
            "ASAP2_VERSION 1 71",
            '/begin PROJECT P ""',
            '/begin MEMORY_SEGMENT TOP_SEG "" DATA FLASH INTERN 0x1000 0x100 -1 /end MEMORY_SEGMENT',
            _module(
                "MOD_ZERO",
                '/begin MEMORY_SEGMENT M0_SEG "" DATA FLASH INTERN 0x2000 0x100 -1 /end MEMORY_SEGMENT',
            ),
            _module(
                "MOD_ONE",
                "/begin MEMORY_LAYOUT PRG_DATA 0x3000 0x100 0 0 0 0 0 /end MEMORY_LAYOUT",
            ),
            "/end PROJECT",
        ]
    ) + "\n"
    segs = _write_and_parse(tmp_path, text, "seg_mod_meta.a2l")["memory_segments"]
    assert len(segs) == 3

    s_top, s_m0, s_m1 = segs
    assert (s_top["module"], s_top["module_index"], s_top["source_section"]) == ("", -1, "MEMORY_SEGMENT")
    assert (s_m0["module"], s_m0["module_index"], s_m0["source_section"]) == ("MOD_ZERO", 0, "MEMORY_SEGMENT")
    assert (s_m1["module"], s_m1["module_index"], s_m1["source_section"]) == ("MOD_ONE", 1, "MEMORY_LAYOUT")
    assert all(isinstance(s["start_line"], int) and s["start_line"] >= 1 for s in segs)
    assert s_top["start_line"] < s_m0["start_line"] < s_m1["start_line"]


def test_r_a2l_036_13_7_legacy_32bit_segments_preserved(tmp_path: Path) -> None:
    """R-A2L-036.13/7: legacy 32-bit MEMORY_SEGMENT records preserve exact fields and offset=-1."""
    text = _wrap_project(
        _module(
            "M0",
            "\n".join(
                [
                    '/begin MEMORY_SEGMENT CalFlash ""',
                    "  DATA FLASH INTERN 0xA001C000 0x1000 -1 -1 -1 -1 -1",
                    "/end MEMORY_SEGMENT",
                ]
            ),
            '/begin MEMORY_SEGMENT Top32 "" CODE FLASH INTERN 0xFFFF0000 0x10000 0 0 0 0 0 /end MEMORY_SEGMENT',
        )
    )
    segs = _write_and_parse(tmp_path, text, "legacy32.a2l")["memory_segments"]
    assert len(segs) == 2
    s0, s1 = segs
    assert (s0["block_name"], s0["usage"], s0["kind"], s0["base"], s0["size"], s0["offset"], s0["address_extension"], s0["source_section"]) == (
        "CalFlash",
        "DATA",
        "FLASH",
        0xA001C000,
        0x1000,
        -1,
        0,
        "MEMORY_SEGMENT",
    )
    assert (s1["block_name"], s1["usage"], s1["kind"], s1["base"], s1["size"], s1["offset"], s1["address_extension"], s1["source_section"]) == (
        "Top32",
        "CODE",
        "FLASH",
        0xFFFF0000,
        0x10000,
        0,
        0,
        "MEMORY_SEGMENT",
    )


# ===========================================================================
# R-A2L-READ.68 — ASAP2 1.7 byte orders, _selected_bits, direct-edit guard (6/6)
# ===========================================================================


def test_r_a2l_read_68_1_word_swapped_tokens_accepted_without_parse_error(tmp_path: Path) -> None:
    """R-A2L-READ.68/1: MSB_FIRST_MSW_LAST and MSB_LAST_MSW_FIRST accepted case-insensitively without error."""
    tokens_const = getattr(a2l, "BYTE_ORDER_TOKENS", None)
    assert tokens_const == frozenset(
        {
            "MSB_FIRST",
            "MSB_LAST",
            "BIG_ENDIAN",
            "LITTLE_ENDIAN",
            "MSB_FIRST_MSW_LAST",
            "MSB_LAST_MSW_FIRST",
        }
    )

    assert a2l._normalize_byte_order("MSB_FIRST") == "big"
    assert a2l._normalize_byte_order("big_endian") == "big"
    assert a2l._normalize_byte_order("MSB_LAST") == "little"
    assert a2l._normalize_byte_order("little_endian") == "little"
    assert a2l._normalize_byte_order("MSB_FIRST_MSW_LAST") == "msb_first_msw_last"
    assert a2l._normalize_byte_order("msb_first_msw_last") == "msb_first_msw_last"
    assert a2l._normalize_byte_order("MSB_LAST_MSW_FIRST") == "msb_last_msw_first"
    assert a2l._normalize_byte_order("msb_last_msw_first") == "msb_last_msw_first"

    for token, expected_eff, expected_asam in (
        ("MSB_FIRST_MSW_LAST", "msb_first_msw_last", "MSB_FIRST_MSW_LAST"),
        ("msb_first_msw_last", "msb_first_msw_last", "MSB_FIRST_MSW_LAST"),
        ("MSB_LAST_MSW_FIRST", "msb_last_msw_first", "MSB_LAST_MSW_FIRST"),
        ("msb_last_msw_first", "msb_last_msw_first", "MSB_LAST_MSW_FIRST"),
    ):
        text = _wrap_project(
            _module(
                "M0",
                _cm_ident(),
                _rl_block("RL_U32", "FNC_VALUES 1 ULONG ROW_DIR DIRECT"),
                "\n".join(
                    [
                        '/begin MEASUREMENT M_WS "" ULONG CM_IDENT 0 0 0 100',
                        "  ECU_ADDRESS 0x1000",
                        f"  BYTE_ORDER {token}",
                        "/end MEASUREMENT",
                    ]
                ),
                "\n".join(
                    [
                        '/begin CHARACTERISTIC C_WS "" VALUE 0x1010 RL_U32 0 CM_IDENT 0 100',
                        f"  BYTE_ORDER {token}",
                        "/end CHARACTERISTIC",
                    ]
                ),
            )
        )
        data = _write_and_parse(tmp_path, text, f"ws_{token}.a2l")
        assert not [e for e in data["errors"] if "not a byte order" in e], (token, data["errors"])
        m = _tag_by_name(data, "M_WS")
        c = _tag_by_name(data, "C_WS")
        assert m["address"] == 0x1000
        assert c["address"] == 0x1010
        assert m["effective_byte_order"] == expected_eff
        assert c["effective_byte_order"] == expected_eff
        assert m["asam_byte_order"] == expected_asam
        assert c["asam_byte_order"] == expected_asam


def test_r_a2l_read_68_2_invalid_byte_order_rejected_with_error_and_none_address(
    tmp_path: Path,
) -> None:
    """R-A2L-READ.68/2: unrecognized BYTE_ORDER tokens emit Line <n>: BYTE_ORDER <word> is not a byte order and clear address."""
    assert a2l._normalize_byte_order("MIDDLE_ENDIAN") is None
    assert a2l._normalize_byte_order("MSB_FRIST") is None
    assert a2l._normalize_byte_order(None) is None

    for bad_word in ("MIDDLE_ENDIAN", "MSB_FRIST", '"MSB_FIRST"', "1"):
        text = _wrap_project(
            _module(
                "M0",
                _cm_ident(),
                "\n".join(
                    [
                        '/begin MEASUREMENT M_BAD "" ULONG CM_IDENT 0 0 0 100',
                        "  ECU_ADDRESS 0x1000",
                        f"  BYTE_ORDER {bad_word}",
                        "/end MEASUREMENT",
                    ]
                ),
            )
        )
        data = _write_and_parse(tmp_path, text, f"bad_bo_{abs(hash(bad_word))}.a2l")
        assert any(
            e.startswith("Line ") and f": BYTE_ORDER {bad_word} is not a byte order" in e
            for e in data["errors"]
        ), (bad_word, data["errors"])
        assert _tag_by_name(data, "M_BAD")["address"] is None


def test_r_a2l_read_68_3_asam_byte_order_inherited_own_layout_module(tmp_path: Path) -> None:
    """R-A2L-READ.68/3: canonical asam_byte_order inherits own > RECORD_LAYOUT > MOD_COMMON, empty when undeclared."""
    text = _wrap_project(
        _module(
            "MOD_BIG",
            "\n".join(
                [
                    '/begin MOD_COMMON ""',
                    "  BYTE_ORDER BIG_ENDIAN",
                    "/end MOD_COMMON",
                ]
            ),
            _cm_ident(),
            _rl_block("RL_PLAIN", "FNC_VALUES 1 ULONG ROW_DIR DIRECT"),
            _rl_block(
                "RL_WS_LAST",
                "BYTE_ORDER MSB_LAST_MSW_FIRST",
                "FNC_VALUES 1 ULONG ROW_DIR DIRECT",
            ),
            # Own overrides RL and MOD_COMMON -> MSB_FIRST_MSW_LAST
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_OWN "" VALUE 0x1000 RL_WS_LAST 0 CM_IDENT 0 100',
                    "  BYTE_ORDER MSB_FIRST_MSW_LAST",
                    "/end CHARACTERISTIC",
                ]
            ),
            # Layout overrides MOD_COMMON -> MSB_LAST_MSW_FIRST
            '/begin CHARACTERISTIC C_FROM_RL "" VALUE 0x1010 RL_WS_LAST 0 CM_IDENT 0 100 /end CHARACTERISTIC',
            # Module MOD_COMMON BIG_ENDIAN -> canonical MSB_FIRST
            '/begin CHARACTERISTIC C_FROM_MOD "" VALUE 0x1020 RL_PLAIN 0 CM_IDENT 0 100 /end CHARACTERISTIC',
        ),
        _module(
            "MOD_LITTLE",
            "\n".join(
                [
                    '/begin MOD_COMMON ""',
                    "  BYTE_ORDER LITTLE_ENDIAN",
                    "/end MOD_COMMON",
                ]
            ),
            _cm_ident(),
            '/begin MEASUREMENT M_FROM_LE "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x2000 /end MEASUREMENT',
        ),
        _module(
            "MOD_UNDECL",
            _cm_ident(),
            '/begin MEASUREMENT M_UNDECL "" UWORD CM_IDENT 0 0 0 100 ECU_ADDRESS 0x3000 /end MEASUREMENT',
        ),
    )
    data = _write_and_parse(tmp_path, text, "bo_inherit.a2l")
    assert _tag_by_name(data, "C_OWN")["asam_byte_order"] == "MSB_FIRST_MSW_LAST"
    assert _tag_by_name(data, "C_FROM_RL")["asam_byte_order"] == "MSB_LAST_MSW_FIRST"
    assert _tag_by_name(data, "C_FROM_MOD")["asam_byte_order"] == "MSB_FIRST"
    assert _tag_by_name(data, "M_FROM_LE")["asam_byte_order"] == "MSB_LAST"
    assert _tag_by_name(data, "M_UNDECL")["asam_byte_order"] == ""


def test_r_a2l_read_68_4_selected_bits_accurate_for_all_four_byte_orders_and_fail_closed() -> None:
    """R-A2L-READ.68/4: _selected_bits maps UBYTE/UWORD/ULONG masks across all 4 ASAP2 1.7 byte orders and fails closed."""
    sb = a2ldef._selected_bits

    # ULONG (4 bytes at 0x10): standard little and big
    assert sb(0x10, 4, "little", 0x000000FF) == {0x10: 0xFF}
    assert sb(0x10, 4, "little", 0xFF000000) == {0x13: 0xFF}
    assert sb(0x10, 4, "big", 0x000000FF) == {0x13: 0xFF}
    assert sb(0x10, 4, "big", 0xFF000000) == {0x10: 0xFF}

    # ULONG msb_first_msw_last: address + (v ^ 1)
    assert sb(0x10, 4, "msb_first_msw_last", 0x000000FF) == {0x11: 0xFF}
    assert sb(0x10, 4, "msb_first_msw_last", 0x0000FF00) == {0x10: 0xFF}
    assert sb(0x10, 4, "msb_first_msw_last", 0x00FF0000) == {0x13: 0xFF}
    assert sb(0x10, 4, "msb_first_msw_last", 0xFF000000) == {0x12: 0xFF}
    assert sb(0x10, 4, "msb_first_msw_last", 0x000F0F00) == {0x10: 0x0F, 0x13: 0x0F}

    # ULONG msb_last_msw_first: address + ((3 - v) ^ 1)
    assert sb(0x10, 4, "msb_last_msw_first", 0x000000FF) == {0x12: 0xFF}
    assert sb(0x10, 4, "msb_last_msw_first", 0x0000FF00) == {0x13: 0xFF}
    assert sb(0x10, 4, "msb_last_msw_first", 0x00FF0000) == {0x10: 0xFF}
    assert sb(0x10, 4, "msb_last_msw_first", 0xFF000000) == {0x11: 0xFF}

    # UWORD (2 bytes at 0x20)
    assert sb(0x20, 2, "msb_first_msw_last", 0x00FF) == {0x21: 0xFF}
    assert sb(0x20, 2, "msb_first_msw_last", 0xFF00) == {0x20: 0xFF}
    assert sb(0x20, 2, "msb_last_msw_first", 0x00FF) == {0x20: 0xFF}
    assert sb(0x20, 2, "msb_last_msw_first", 0xFF00) == {0x21: 0xFF}

    # UBYTE (1 byte at 0x30)
    assert sb(0x30, 1, "msb_first_msw_last", 0x0F) == {0x30: 0x0F}
    assert sb(0x30, 1, "msb_last_msw_first", 0x0F) == {0x30: 0x0F}

    # F-7 fail-closed guards:
    assert sb(0x10, 0, "little", 0xFF) == {}
    assert sb(0x10, -2, "little", 0xFF) == {}
    full4 = {0x10: 0xFF, 0x11: 0xFF, 0x12: 0xFF, 0x13: 0xFF}
    assert sb(0x10, 4, "little", None) == full4
    assert sb(0x10, 4, "little", 0) == full4
    assert sb(0x10, 4, "little", -1) == full4
    assert sb(0x10, 4, "little", True) == full4
    assert sb(0x10, 2, "little", 0x10000) == {0x10: 0xFF, 0x11: 0xFF}
    assert sb(0x10, 9, "little", 0xFF) == {0x10 + i: 0xFF for i in range(9)}
    assert sb(0x10, 3, "msb_first_msw_last", 0xFF) == {0x10: 0xFF, 0x11: 0xFF, 0x12: 0xFF}
    assert sb(0x10, 3, "msb_last_msw_first", 0xFF) == {0x10: 0xFF, 0x11: 0xFF, 0x12: 0xFF}
    assert sb(0x10, 4, "unknown_order", 0xFF) == full4
    # Capped at MAX_A2L_DECODE_BYTES on huge length
    capped = sb(0x10, a2l.MAX_A2L_DECODE_BYTES + 128, "little", None)
    assert len(capped) == a2l.MAX_A2L_DECODE_BYTES


def test_r_a2l_read_68_5_direct_decode_encode_and_definition_refuse_word_swapped(
    tmp_path: Path,
) -> None:
    """R-A2L-READ.68/5: decode/encode helpers and scalar/array/axis definitions refuse word-swapped byte orders."""
    for ws in ("msb_first_msw_last", "msb_last_msw_first"):
        assert a2l._decode_scalar(b"\x01\x02\x03\x04", "ULONG", ws) is None

        val, err = a2l._decode_raw_value(
            b"\x01\x02\x03\x04", decode_type="ULONG", element_count=1, decode_endian=ws
        )
        assert val is None and err and "Unsupported byte order" in err

        val_arr, err_arr = a2l._decode_raw_value(
            b"\x01\x02\x03\x04\x05\x06\x07\x08", decode_type="ULONG", element_count=2, decode_endian=ws
        )
        assert val_arr is None and err_arr and "Unsupported byte order" in err_arr

    # encode_physical_to_raw_bytes & _encode_curve_record_bytes return 3-tuple (None, msg, []) (F-3).
    scalar_tag = {
        "name": "C_WS",
        "section": "CHARACTERISTIC",
        "char_type": "VALUE",
        "datatype": "ULONG",
        "length": 4,
        "effective_byte_order": "msb_first_msw_last",
    }
    enc = a2l.encode_physical_to_raw_bytes(scalar_tag, 42, {}, {}, {})
    assert isinstance(enc, tuple) and len(enc) == 3
    assert enc[0] is None and enc[2] == []
    assert enc[1] is not None and "Unsupported byte order" in enc[1]

    curve_tag = {
        "name": "CRV_WS",
        "section": "CHARACTERISTIC",
        "char_type": "CURVE",
        "record_layout_name": "RL_CRV",
        "length": 8,
        "effective_byte_order": "msb_last_msw_first",
        "axis_meta": [{"header_tokens": ["STD_AXIS"], "max_axis_points": "2", "external": False}],
    }
    rls = {
        "RL_CRV": {
            "name": "RL_CRV",
            "lines": [
                "AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT",
                "FNC_VALUES 2 UWORD ROW_DIR DIRECT",
            ],
            "tokens": ["AXIS_PTS_X", "1", "UWORD", "INDEX_INCR", "DIRECT"],
            "byte_order": "msb_last_msw_first",
        }
    }
    enc_curve = a2l._encode_curve_record_bytes(curve_tag, [1, 2, 10, 20], {}, {}, rls)
    assert isinstance(enc_curve, tuple) and len(enc_curve) == 3
    assert enc_curve[0] is None and enc_curve[2] == []
    assert enc_curve[1] is not None and "Unsupported byte order" in enc_curve[1]

    # Definition refusals: scalar (ahead of A2L-DEF-MASK), VAL_BLK, and CURVE with word-swapped COM_AXIS (F-3, F-10).
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U32", "FNC_VALUES 1 ULONG ROW_DIR DIRECT"),
            _rl_block("RL_AX_WS", "AXIS_PTS_X 1 ULONG INDEX_INCR DIRECT"),
            "\n".join(
                [
                    '/begin MEASUREMENT M_WS_MASK "" ULONG CM_IDENT 0 0 0 100',
                    "  ECU_ADDRESS 0x1000",
                    "  BYTE_ORDER MSB_FIRST_MSW_LAST",
                    "  BIT_MASK 0x0",
                    "/end MEASUREMENT",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC A_WS "" VAL_BLK 0x1010 RL_U32 0 CM_IDENT 0 100',
                    "  NUMBER 2",
                    "  BYTE_ORDER MSB_LAST_MSW_FIRST",
                    "/end CHARACTERISTIC",
                ]
            ),
            "\n".join(
                [
                    '/begin AXIS_PTS AX_WS "" 0x1040 NO_INPUT_QUANTITY RL_AX_WS 0 CM_IDENT 2 0 100',
                    "  BYTE_ORDER MSB_FIRST_MSW_LAST",
                    "/end AXIS_PTS",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC CRV_AXIS_WS "" CURVE 0x1060 RL_U32 0 CM_IDENT 0 100',
                    "  BYTE_ORDER MSB_LAST",
                    "  /begin AXIS_DESCR",
                    "    COM_AXIS NO_INPUT_QUANTITY CM_IDENT 2 0 100",
                    "    AXIS_PTS_REF AX_WS",
                    "  /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
        )
    )
    data = _write_and_parse(tmp_path, text, "ws_refusal.a2l")
    defs = a2ldef.describe_definitions(["M_WS_MASK", "A_WS", "CRV_AXIS_WS"], data)
    for name in ("M_WS_MASK", "A_WS", "CRV_AXIS_WS"):
        d = defs[name]
        assert d.refusal is not None, name
        assert d.refusal.code == "A2L-DEF-BYTEORDER", (name, d.refusal)

    # F-3 defense-in-depth: _read_stored_value (plain & bit_mask) and _decode_binary16 refuse without ValueError.
    base_limits = a2ldef.Limits(None, None, "", "")
    for mask in (None, 0x00FF):
        ws_def = a2ldef.Definition(
            name="WS_SYNTH",
            section="MEASUREMENT",
            char_type=None,
            kind="number",
            address=0x10,
            byte_length=4,
            datatype="ULONG",
            byte_order="msb_first_msw_last",
            bit_mask=mask,
            bit_mask_text="0x00FF" if mask else None,
            conversion_type="IDENTICAL",
            method_name="CM_IDENT",
            display_format=None,
            decimals=None,
            unit="",
            limits=base_limits,
            extended_limits=None,
            enum_table=None,
            enum_entries=(),
            default_text=None,
            coeffs_linear=None,
            coeffs=None,
            compu_tab_ref=None,
            shared_with=None,
            refusal=None,
        )
        res = a2ldef._read_stored_value(ws_def, {0x10: 1, 0x11: 2, 0x12: 3, 0x13: 4}, "WS_SYNTH")
        assert isinstance(res, a2ldef.Refusal) and res.code == "A2L-DEF-BYTEORDER", (mask, res)

    # b"\x00\x3c" is 1.0 in little-endian float16; word-swapped must reject without ValueError or returning 1.0.
    f16_res = a2ldef._decode_binary16(b"\x00\x3c", "msb_first_msw_last")
    assert f16_res is None or isinstance(f16_res, a2ldef.Refusal)


def test_r_a2l_read_68_6_standard_big_and_little_decode_and_encode_unchanged(
    tmp_path: Path,
) -> None:
    """R-A2L-READ.68/6: standard MSB_FIRST/BIG_ENDIAN and MSB_LAST/LITTLE_ENDIAN decode and encode remain accurate."""
    raw = b"\x01\x02\x03\x04"
    assert a2l._decode_scalar(raw, "ULONG", "big") == 0x01020304
    assert a2l._decode_scalar(raw, "ULONG", "little") == 0x04030201
    assert a2l._decode_raw_value(raw, decode_type="ULONG", element_count=1, decode_endian="big") == (
        0x01020304,
        "",
    )
    assert a2l._decode_raw_value(raw, decode_type="ULONG", element_count=1, decode_endian="little") == (
        0x04030201,
        "",
    )

    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U32", "FNC_VALUES 1 ULONG ROW_DIR DIRECT"),
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_BIG "" VALUE 0x1000 RL_U32 0 CM_IDENT 0 4294967295',
                    "  BYTE_ORDER BIG_ENDIAN",
                    "/end CHARACTERISTIC",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC C_LIT "" VALUE 0x1010 RL_U32 0 CM_IDENT 0 4294967295',
                    "  BYTE_ORDER LITTLE_ENDIAN",
                    "/end CHARACTERISTIC",
                ]
            ),
        )
    )
    data = _write_and_parse(tmp_path, text, "std_bo.a2l")
    t_big = _tag_by_name(data, "C_BIG")
    t_lit = _tag_by_name(data, "C_LIT")
    assert a2l.encode_physical_to_raw_bytes(
        t_big, 0x01020304, data["compu_methods_by_name"], data["compu_tabs_by_name"], data["record_layouts_by_name"]
    ) == ((0x01, 0x02, 0x03, 0x04), None, [])
    assert a2l.encode_physical_to_raw_bytes(
        t_lit, 0x01020304, data["compu_methods_by_name"], data["compu_tabs_by_name"], data["record_layouts_by_name"]
    ) == ((0x04, 0x03, 0x02, 0x01), None, [])

    defs = a2ldef.describe_definitions(["C_BIG", "C_LIT"], data)
    assert defs["C_BIG"].refusal is None and defs["C_LIT"].refusal is None
    image = {
        0x1000: 0x01,
        0x1001: 0x02,
        0x1002: 0x03,
        0x1003: 0x04,
        0x1010: 0x04,
        0x1011: 0x03,
        0x1012: 0x02,
        0x1013: 0x01,
    }
    dec_big = a2ldef.decode_definition(defs["C_BIG"], data, image)
    dec_lit = a2ldef.decode_definition(defs["C_LIT"], data, image)
    assert isinstance(dec_big, a2ldef.Decoded) and dec_big.stored == 0x01020304
    assert isinstance(dec_lit, a2ldef.Decoded) and dec_lit.stored == 0x01020304


def test_r_vh_014_7_compu_vtab_hex_pair_count(tmp_path: Path) -> None:
    """R-VH-014/7 (E5 F-16): hexadecimal NumberValuePairs count in COMPU_VTAB does not drop entries."""
    text = _wrap_project(
        _module(
            "M0",
            '/begin COMPU_VTAB VT_HEX "" TAB_VERB 0x2 0 "OFF" 1 "ON" /end COMPU_VTAB',
        )
    )
    data = _write_and_parse(tmp_path, text, "vtab_hex_count.a2l")
    vt = data["compu_tabs_by_name"]["VT_HEX"]
    assert vt["kind"] == "TAB_VERB"
    assert vt["entries"] == [(0.0, "OFF"), (1.0, "ON")]


def test_r_vh_015_9_quoted_address_extension_cannot_bypass_overlap_interlock(
    tmp_path: Path,
) -> None:
    """R-VH-015/9 (E5 F-11): quoted LongIdentifier or operand never spoofs ECU_ADDRESS_EXTENSION."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U16", "FNC_VALUES 1 UWORD ROW_DIR DIRECT"),
            '/begin BLOB B_DESC "ECU_ADDRESS_EXTENSION" 0x3000 4 /end BLOB',
            '/begin MEASUREMENT M_AT_B "" UWORD CM_IDENT 0 0 0 65535 ECU_ADDRESS 0x3000 /end MEASUREMENT',
            '/begin MEASUREMENT M_QEXT "" UWORD CM_IDENT 0 0 0 65535 ECU_ADDRESS 0x4000 ECU_ADDRESS_EXTENSION "2" /end MEASUREMENT',
            '/begin AXIS_PTS AX_QEXT "ECU_ADDRESS_EXTENSION" 0x5000 NO_INPUT_QUANTITY RL_U16 0 CM_IDENT 2 0 100 /end AXIS_PTS',
            '/begin MEASUREMENT M_AT_AX "" UWORD CM_IDENT 0 0 0 65535 ECU_ADDRESS 0x5000 /end MEASUREMENT',
        )
    )
    data = _write_and_parse(tmp_path, text, "quoted_ext_interlock.a2l")
    m_qext = _tag_by_name(data, "M_QEXT")
    assert m_qext["address_extension"] == 0
    defs = a2ldef.describe_definitions(["M_AT_B", "M_AT_AX"], data)
    assert defs["M_AT_B"].shared_with == "B_DESC"
    assert defs["M_AT_AX"].shared_with == "AX_QEXT"


def test_r_vh_016_10_unknown_directive_and_quoted_tokens_fail_closed_in_record_layout() -> None:
    """R-VH-016/10 (E5 F-13): unknown directive after 2-arg FNC_VALUES or quoted layout tokens set has_unmodeled."""
    for lines in (
        ["FNC_VALUES 1 UWORD", "UNKNOWN_DIRECTIVE"],
        ["FNC_VALUES 1 UWORD", "UNKNOWN_DIRECTIVE DIRECT"],
        ["AXIS_RESCALE_X 1 UWORD 4", "UNKNOWN_DIRECTIVE"],
        ['FNC_VALUES "1" UWORD ROW_DIR DIRECT'],
        ['ALIGNMENT_WORD "2"', "FNC_VALUES 1 UWORD ROW_DIR DIRECT"],
    ):
        parsed = a2l._parse_record_layout_items(lines)
        assert parsed["has_unmodeled"] or parsed["invalid_alignment"], lines
        span, unknown, reason = a2l.compute_asam_layout_span(
            "CHARACTERISTIC", "VALUE", parsed, record_layout_name="RL_BAD"
        )
        assert span is None and unknown is True and reason, lines


def test_r_vh_016_11_unknown_address_type_and_malformed_or_conflicting_size_keywords_fail_closed(
    tmp_path: Path,
) -> None:
    """R-VH-016/11 (E5 F-14): unknown symbol ADDRESS_TYPE, 0-arg ARRAY_SIZE/NUMBER, and conflicting duplicate NUMBER fail closed."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U32", "FNC_VALUES 1 ULONG ROW_DIR DIRECT"),
            '/begin MEASUREMENT M_BOGUS_PTR "" UWORD CM_IDENT 0 0 0 65535 ECU_ADDRESS 0x1000 ADDRESS_TYPE BOGUS_PTR /end MEASUREMENT',
            '/begin MEASUREMENT M_ZERO_ARR "" UWORD CM_IDENT 0 0 0 65535 ECU_ADDRESS 0x1010 ARRAY_SIZE /end MEASUREMENT',
            '/begin CHARACTERISTIC C_ZERO_NUM "" VAL_BLK 0x1020 RL_U32 0 CM_IDENT 0 100 NUMBER MATRIX_DIM 4 /end CHARACTERISTIC',
            '/begin CHARACTERISTIC C_DUP_NUM "" VAL_BLK 0x1040 RL_U32 0 CM_IDENT 0 100 NUMBER 2 NUMBER 8 /end CHARACTERISTIC',
        )
    )
    data = _write_and_parse(tmp_path, text, "fail_closed_size_kw.a2l")
    for name in ("M_BOGUS_PTR", "M_ZERO_ARR", "C_ZERO_NUM", "C_DUP_NUM"):
        t = _tag_by_name(data, name)
        assert t["asam_length"] is None, (name, t)
        assert t["size_unknown"] is True, (name, t)
        assert t["size_reason"], (name, t)


def test_r_a2l_read_68_7_word_swapped_com_axis_body_and_single_line_mod_common_refused(
    tmp_path: Path,
) -> None:
    """R-A2L-READ.68/7 (E5 F-12): COM_AXIS referencing word-swapped AXIS_PTS via body keyword or single-line MOD_COMMON refuses."""
    text_body = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            _rl_block("RL_U32", "FNC_VALUES 1 ULONG ROW_DIR DIRECT"),
            _rl_block("RL_AX", "AXIS_PTS_X 1 ULONG INDEX_INCR DIRECT"),
            "\n".join(
                [
                    '/begin AXIS_PTS AX_BODY2 "" 0x1040 NO_INPUT_QUANTITY RL_AX 0 CM_IDENT 2 0 100',
                    "  DISPLAY_IDENTIFIER D2 BYTE_ORDER MSB_FIRST_MSW_LAST",
                    "/end AXIS_PTS",
                ]
            ),
            "\n".join(
                [
                    '/begin CHARACTERISTIC CRV_BODY2 "" CURVE 0x1060 RL_U32 0 CM_IDENT 0 100',
                    "  BYTE_ORDER MSB_LAST",
                    "  /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY CM_IDENT 2 0 100 AXIS_PTS_REF AX_BODY2 /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
        )
    )
    d_body = a2ldef.describe_definition("CRV_BODY2", _write_and_parse(tmp_path, text_body, "ax_body2.a2l"))
    assert d_body.refusal is not None and d_body.refusal.code == "A2L-DEF-BYTEORDER", d_body.refusal

    text_mc = _wrap_project(
        _module(
            "M0",
            '/begin MOD_COMMON "" BYTE_ORDER MSB_FIRST_MSW_LAST /end MOD_COMMON',
            _cm_ident(),
            _rl_block("RL_U32", "FNC_VALUES 1 ULONG ROW_DIR DIRECT"),
            _rl_block("RL_AX", "AXIS_PTS_X 1 ULONG INDEX_INCR DIRECT"),
            '/begin AXIS_PTS AX_MC_WS "" 0x1040 NO_INPUT_QUANTITY RL_AX 0 CM_IDENT 2 0 100 /end AXIS_PTS',
            "\n".join(
                [
                    '/begin CHARACTERISTIC CRV_MC_WS "" CURVE 0x1060 RL_U32 0 CM_IDENT 0 100',
                    "  BYTE_ORDER MSB_LAST",
                    "  /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY CM_IDENT 2 0 100 AXIS_PTS_REF AX_MC_WS /end AXIS_DESCR",
                    "/end CHARACTERISTIC",
                ]
            ),
        )
    )
    d_mc = a2ldef.describe_definition("CRV_MC_WS", _write_and_parse(tmp_path, text_mc, "ax_mc_ws.a2l"))
    assert d_mc.refusal is not None and d_mc.refusal.code == "A2L-DEF-BYTEORDER", d_mc.refusal


def test_r_a2l_read_68_8_quoted_byte_order_rejected_in_layout_and_axis_pts(
    tmp_path: Path,
) -> None:
    """R-A2L-READ.68/8 (E5 F-15): quoted BYTE_ORDER operands in RECORD_LAYOUT and AXIS_PTS are ignored as invalid."""
    text = _wrap_project(
        _module(
            "M0",
            _cm_ident(),
            '/begin RECORD_LAYOUT RL_QBO FNC_VALUES 1 UWORD ROW_DIR DIRECT BYTE_ORDER "MSB_FIRST" /end RECORD_LAYOUT',
            '/begin AXIS_PTS AX_QBO "" 0x1000 NO_INPUT_QUANTITY RL_QBO 0 CM_IDENT 2 0 100 BYTE_ORDER "MSB_FIRST" ADDRESS_TYPE "PWORD" /end AXIS_PTS',
        )
    )
    data = _write_and_parse(tmp_path, text, "quoted_bo.a2l")
    assert data["record_layouts_by_name"]["RL_QBO"]["byte_order"] is None
    ax = data["axis_pts_by_name"]["AX_QBO"]
    assert ax["asam_byte_order"] == ""
    assert ax["address_type"] == "DIRECT"
