"""Inc 2 tests — Flow Execution Runtime Funnel A2L & Cross-Symbol Overlap Guard
(R-CDFX-EXP.9..R-CDFX-EXP.12)."""
from __future__ import annotations

import ast
import json
import struct
from pathlib import Path

from s19_app.core import S19File
from s19_app.tui.a2l import parse_a2l_file
from s19_app.tui.changes.model import DISPOSITION_APPLIED, DISPOSITION_BLOCKED
from s19_app.tui.services import cdfx_import_service as cdfx_svc
from s19_app.tui.services.cdfx_reader import parse_cdfx_file
from s19_app.tui.services.flow_execution_service import (
    ChainSpec,
    run_chain_set,
    run_flow,
)
from s19_app.tui.services.flow_model import (
    BLOCK_STATUS_ERROR,
    BLOCK_STATUS_NOTICES,
    BLOCK_STATUS_OK,
    BLOCK_STATUS_SKIPPED,
    FLOW_STATUS_ERROR,
    FLOW_STATUS_ISSUES,
    FLOW_STATUS_OK,
    Flow,
    FlowContext,
    PatchBlock,
    SourceBlock,
    WriteOutBlock,
)
from tests.support.independent_reader import read_s19


def _s3(addr: int, data: bytes) -> str:
    body = bytes([len(data) + 5]) + struct.pack(">I", addr) + data
    return "S3" + body.hex().upper() + f"{(~sum(body)) & 0xFF:02X}"


def _a2l_text(*, trq_upper: float = 500.0, include_shared_pair: bool = False) -> str:
    shared_section = ""
    if include_shared_pair:
        shared_section = """
    /begin CHARACTERISTIC SHARED_A "Shared A"
      VALUE 0x008000E0 RL_U16 0 CM_IDENT 0.0 1000.0
    /end CHARACTERISTIC
    /begin CHARACTERISTIC SHARED_B "Shared B"
      VALUE 0x008000E0 RL_U16 0 CM_IDENT 0.0 1000.0
    /end CHARACTERISTIC
"""
    return f"""ASAP2_VERSION 1 71
/begin PROJECT VCDM_FLOW_TEST "Test"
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
      VALUE 0x00800000 RL_U16 0 CM_TORQUE 0.0 {trq_upper:.1f}
      EXTENDED_LIMITS 0.0 600.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC NEIGHBOR_PARAM "Adjacent Neighbor"
      VALUE 0x00800002 RL_U16 0 CM_IDENT 0.0 1000.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC OP_MODE "Op Mode"
      VALUE 0x008000C0 RL_UBYTE 0 CM_MODE 0.0 1.0
    /end CHARACTERISTIC

    /begin CHARACTERISTIC FLOAT_GAIN "Float Gain"
      VALUE 0x008000D0 RL_F32 0 CM_IDENT 0.0 10.0
    /end CHARACTERISTIC
{shared_section}  /end MODULE
/end PROJECT
"""


def _s19_text() -> str:
    return "\n".join(
        [
            "S00600004844521B",
            _s3(0x00800000, struct.pack(">HH", 640, 100)),
            _s3(0x008000C0, b"\x00"),
            _s3(0x008000D0, struct.pack(">f", 1.5)),
            _s3(0x008000E0, struct.pack(">H", 50)),
            "S705008000007A",
        ]
    ) + "\n"


def _make_project(tmp_path: Path, files: dict[str, str], name: str = "ecu_proj") -> Path:
    project = tmp_path / ".s19tool" / "workarea" / name
    project.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        target = project / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return project


def _patch_doc(entries: list[dict]) -> str:
    return json.dumps(
        {
            "format": "s19app-changeset",
            "version": "2.0",
            "kind": "change",
            "encoding": "utf-8",
            "value_mode": "text",
            "entries": entries,
        },
        indent=2,
    ) + "\n"


def test_r_cdfx_exp_9_funnel_a2l_calibration_rule_blocks_execution(tmp_path: Path) -> None:
    """R-CDFX-EXP.9: Funnel-substituted values violating A2L calibration rules
    (symbol out-of-limits, invalid enum, IEEE-754 NaN, AND exact-span address-only
    out-of-limits) are refused fail-closed with CHG-A2L-RULE and write 0 files."""
    cases = [
        (
            "symbol_over_regular_limit_strict",
            [{"type": "bytes", "symbol": "TRQ_MAX_LIM", "address": "0x00800000", "bytes": "${TRQ_VAL}"}],
            (("TRQ_VAL", "04 4C"),),  # raw 1100 * 0.5 = 550 Nm > 500 Nm regular (inside 600 Nm ext)
            "TRQ_MAX_LIM",
        ),
        (
            "symbol_over_limit",
            [{"type": "bytes", "symbol": "TRQ_MAX_LIM", "address": "0x00800000", "bytes": "${TRQ_VAL}"}],
            (("TRQ_VAL", "05 DC"),),  # raw 1500 * 0.5 = 750 Nm > 500 Nm upper limit
            "TRQ_MAX_LIM",
        ),
        (
            "symbol_invalid_enum",
            [{"type": "bytes", "symbol": "OP_MODE", "address": "0x008000C0", "bytes": "${MODE_VAL}"}],
            (("MODE_VAL", "09"),),  # 9 is not in VT_MODE {0, 1}
            "OP_MODE",
        ),
        (
            "symbol_float_nan",
            [{"type": "bytes", "symbol": "FLOAT_GAIN", "address": "0x008000D0", "bytes": "${GAIN_VAL}"}],
            (("GAIN_VAL", "7F C0 00 00"),),  # IEEE-754 quiet NaN
            "FLOAT_GAIN",
        ),
        (
            "address_only_exact_span_over_limit",
            [{"type": "bytes", "address": "0x00800000", "bytes": "${TRQ_VAL}"}],
            (("TRQ_VAL", "05 DC"),),  # exact span of TRQ_MAX_LIM, 750 Nm > 500 Nm
            "TRQ_MAX_LIM",
        ),
    ]

    for case_name, entries, funnel, expected_symbol in cases:
        project = _make_project(
            tmp_path / case_name,
            {
                "base.s19": _s19_text(),
                "ecu.a2l": _a2l_text(),
                "patches/cal.json": _patch_doc(entries),
            },
        )
        flow = Flow(
            name=case_name,
            blocks=[
                SourceBlock("base.s19", a2l_ref="ecu.a2l"),
                PatchBlock("patches/cal.json"),
                WriteOutBlock("out.s19"),
            ],
            funnel=funnel,
        )
        res = run_flow(flow, FlowContext(project_dir=project))

        assert res.status == FLOW_STATUS_ERROR, (case_name, res.status, res.block_results)
        patch_br = res.block_results[1]
        assert patch_br.status == BLOCK_STATUS_ERROR, (case_name, patch_br)
        assert res.block_results[2].status == BLOCK_STATUS_SKIPPED, case_name
        assert res.written_paths == [], (case_name, res.written_paths)
        assert not (project / "out.s19").exists(), f"{case_name}: WriteOutBlock must not write"

        rule_refusals = [r for r in res.refusals if r.code == cdfx_svc.CHG_A2L_RULE]
        assert rule_refusals, f"{case_name}: expected CHG-A2L-RULE refusal, got {res.refusals}"
        assert rule_refusals[0].symbol == expected_symbol, (case_name, rule_refusals[0])
        assert cdfx_svc.CHG_A2L_RULE in patch_br.diagnostics[-1], (case_name, patch_br.diagnostics)
        assert res.change_records and all(
            c.disposition == DISPOSITION_BLOCKED for c in res.change_records
        ), (case_name, res.change_records)


def test_r_cdfx_exp_10_funnel_cross_symbol_overlap_blocks_and_deduplicates_collisions(
    tmp_path: Path,
) -> None:
    """R-CDFX-EXP.10: Funnel-substituted cross-symbol overlaps (multi-symbol span,
    misaligned partial overlap, and A2L shared_with overlap) fail closed with
    CHG-A2L-OVERLAP and 0 written files; intra-doc CHG-COLLISION is not duplicated."""
    overlap_cases = [
        (
            "wide_multi_symbol_payload",
            [{"type": "bytes", "address": "0x00800000", "bytes": "${WIDE}"}],
            (("WIDE", "01 90 00 64"),),  # 4B spans TRQ_MAX_LIM + NEIGHBOR_PARAM
            False,
        ),
        (
            "shifted_misaligned_address",
            [{"type": "bytes", "address": "${ADDR}", "bytes": "01 90"}],
            (("ADDR", "0x00800001"),),  # straddles TRQ_MAX_LIM[1] and NEIGHBOR_PARAM[0]
            False,
        ),
        (
            "shared_with_symbol",
            [{"type": "bytes", "symbol": "SHARED_A", "address": "0x008000E0", "bytes": "${VAL}"}],
            (("VAL", "00 64"),),  # SHARED_A shares 0x008000E0 with SHARED_B
            True,
        ),
    ]

    for case_name, entries, funnel, with_shared in overlap_cases:
        project = _make_project(
            tmp_path / case_name,
            {
                "base.s19": _s19_text(),
                "ecu.a2l": _a2l_text(include_shared_pair=with_shared),
                "patches/ovl.json": _patch_doc(entries),
            },
        )
        flow = Flow(
            name=case_name,
            blocks=[
                SourceBlock("base.s19", a2l_ref="ecu.a2l"),
                PatchBlock("patches/ovl.json"),
                WriteOutBlock("out.s19"),
            ],
            funnel=funnel,
        )
        res = run_flow(flow, FlowContext(project_dir=project))

        assert res.status == FLOW_STATUS_ERROR, (case_name, res.status)
        assert res.block_results[1].status == BLOCK_STATUS_ERROR, case_name
        assert res.block_results[2].status == BLOCK_STATUS_SKIPPED, case_name
        assert res.written_paths == [], case_name
        assert not (project / "out.s19").exists(), case_name
        ovl_refusals = [r for r in res.refusals if r.code == cdfx_svc.CHG_A2L_OVERLAP]
        assert ovl_refusals, f"{case_name}: expected CHG-A2L-OVERLAP, got {res.refusals}"
        assert cdfx_svc.CHG_A2L_OVERLAP in res.block_results[1].diagnostics[-1]

    # Deduplication check: two entries hitting the same valid A2L address emit
    # exactly the 2 intra-doc CHG-COLLISION refusals (never doubled to 4).
    dup_project = _make_project(
        tmp_path / "collision_dedup",
        {
            "base.s19": _s19_text(),
            "ecu.a2l": _a2l_text(),
            "patches/dup.json": _patch_doc(
                [
                    {"type": "bytes", "symbol": "TRQ_MAX_LIM", "address": "0x00800000", "bytes": "${V1}"},
                    {"type": "bytes", "symbol": "TRQ_MAX_LIM", "address": "0x00800000", "bytes": "${V2}"},
                ]
            ),
        },
    )
    dup_flow = Flow(
        name="dup",
        blocks=[
            SourceBlock("base.s19", a2l_ref="ecu.a2l"),
            PatchBlock("patches/dup.json"),
            WriteOutBlock("out.s19"),
        ],
        funnel=(("V1", "01 90"), ("V2", "01 F4")),
    )
    dup_res = run_flow(dup_flow, FlowContext(project_dir=dup_project))
    assert dup_res.status == FLOW_STATUS_ERROR
    col_refusals = [r for r in dup_res.refusals if r.code == "CHG-COLLISION"]
    assert len(col_refusals) == 2, f"Expected 2 deduplicated CHG-COLLISION refusals, got {len(col_refusals)}"


def test_r_cdfx_exp_11_multi_variant_funnel_and_patch_a2l_override_parity(
    tmp_path: Path,
) -> None:
    """R-CDFX-EXP.11: An exported CDFX Funnel Patch JSON passes on an in-limits
    variant (independent S19 readback matches exact substituted bytes), fails closed
    on an out-of-limits variant in run_chain_set, AND obeys PatchBlock.a2l_ref override."""
    project = _make_project(
        tmp_path / "variants",
        {
            "base.s19": _s19_text(),
            "ecu.a2l": _a2l_text(trq_upper=500.0),
            "ecu_tight.a2l": _a2l_text(trq_upper=350.0),
        },
    )
    cdfx_path = project / "delta.cdfx"
    cdfx_path.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<MSRSW><SHORT-NAME>vCDM</SHORT-NAME><CATEGORY>CDF21</CATEGORY>
<SW-SYSTEMS><SW-SYSTEM><SHORT-NAME>ECU_CAL</SHORT-NAME><SW-INSTANCE-SPEC><SW-INSTANCE-TREE>
  <SW-INSTANCE><SHORT-NAME>TRQ_MAX_LIM</SHORT-NAME><CATEGORY>VALUE</CATEGORY>
    <SW-VALUE-CONT><SW-VALUES-PHYS><V>400.0</V></SW-VALUES-PHYS></SW-VALUE-CONT>
  </SW-INSTANCE>
</SW-INSTANCE-TREE></SW-INSTANCE-SPEC></SW-SYSTEM></SW-SYSTEMS></MSRSW>
""",
        encoding="utf-8",
    )

    # Export real Funnel-parameterized Patch JSON using Inc 1's exporter
    a2l_data = parse_a2l_file(project / "ecu.a2l")
    base_mem = S19File(str(project / "base.s19")).get_memory_map()
    plan = cdfx_svc.reconcile_cdfx_with_a2l(parse_cdfx_file(cdfx_path), a2l_data, base_mem)
    exp = cdfx_svc.export_cdfx_to_patch_json(
        plan,
        a2l_data,
        project,
        cdfx_svc.CdfxPatchExportConfig(
            file_name="vcdm_funnel.json",
            funnel_bindings={"TRQ_MAX_LIM": "TRQ_MAX_BYTES"},
        ),
        dest_dir=project / "patches",
    )
    assert exp.ok and exp.written_path is not None

    # 2-variant chain set: Variant A (420 Nm = 0x0348, legal) vs Variant B (650 Nm = 0x0514, illegal)
    base_blocks = [
        SourceBlock("base.s19", a2l_ref="ecu.a2l"),
        PatchBlock("patches/vcdm_funnel.json"),
        WriteOutBlock("var_a.s19"),
    ]
    chain_a = ChainSpec(
        name="variant_eu6_ok",
        template="flows/var_a.json",
        flow=Flow(name="var_a", blocks=base_blocks, funnel=(("TRQ_MAX_BYTES", "03 48"),)),
        bindings={},
    )
    chain_b = ChainSpec(
        name="variant_over_limit",
        template="flows/var_b.json",
        flow=Flow(
            name="var_b",
            blocks=[
                SourceBlock("base.s19", a2l_ref="ecu.a2l"),
                PatchBlock("patches/vcdm_funnel.json"),
                WriteOutBlock("var_b.s19"),
            ],
            funnel=(("TRQ_MAX_BYTES", "05 14"),),  # 1300 * 0.5 = 650 Nm > 500 Nm
        ),
        bindings={},
    )

    chain_rec = run_chain_set([chain_a, chain_b], FlowContext(project_dir=project))
    assert len(chain_rec.outcomes) == 2
    res_a = chain_rec.outcomes[0]
    res_b = chain_rec.outcomes[1]

    assert res_a.status == FLOW_STATUS_OK
    assert res_a.block_results[1].status == BLOCK_STATUS_OK
    assert res_a.change_records[0].disposition == DISPOSITION_APPLIED
    out_a = project / "var_a.s19"
    assert out_a.exists()
    img_a = read_s19(out_a)
    assert img_a.data[0x00800000] == 0x03 and img_a.data[0x00800001] == 0x48
    assert img_a.data[0x00800002] == 0x00 and img_a.data[0x00800003] == 0x64  # neighbor untouched

    assert res_b.status == FLOW_STATUS_ERROR
    assert res_b.block_results[1].status == BLOCK_STATUS_ERROR
    assert any(r.code == cdfx_svc.CHG_A2L_RULE for r in res_b.refusals)
    assert not (project / "var_b.s19").exists()

    # PatchBlock.a2l_ref override with tighter limit (350 Nm) blocks 420 Nm (0x0348)
    override_flow = Flow(
        name="tight_override",
        blocks=[
            SourceBlock("base.s19", a2l_ref="ecu.a2l"),
            PatchBlock("patches/vcdm_funnel.json", a2l_ref="ecu_tight.a2l"),
            WriteOutBlock("var_tight.s19"),
        ],
        funnel=(("TRQ_MAX_BYTES", "03 48"),),  # 420 Nm <= 500 Nm, but > 350 Nm override!
    )
    res_tight = run_flow(override_flow, FlowContext(project_dir=project))
    assert res_tight.status == FLOW_STATUS_ERROR
    assert res_tight.block_results[1].status == BLOCK_STATUS_ERROR
    assert any(r.code == cdfx_svc.CHG_A2L_RULE for r in res_tight.refusals)
    assert not (project / "var_tight.s19").exists()


def test_r_cdfx_exp_12_non_funnel_no_a2l_regression_and_c7_purity(tmp_path: Path) -> None:
    """R-CDFX-EXP.12: Non-funnel flows and funnel flows without declared A2L retain
    existing behavior untouched, and flow_execution_service.py stays C-7 pure."""
    # (a) Non-funnel flow with declared A2L still runs unchanged
    proj_nf = _make_project(
        tmp_path / "non_funnel",
        {
            "base.s19": _s19_text(),
            "ecu.a2l": _a2l_text(),
            "patches/nf.json": _patch_doc(
                [{"type": "bytes", "symbol": "TRQ_MAX_LIM", "address": "0x00800000", "bytes": "05 DC"}]
            ),
        },
    )
    nf_flow = Flow(
        name="non_funnel",
        blocks=[
            SourceBlock("base.s19", a2l_ref="ecu.a2l"),
            PatchBlock("patches/nf.json"),
            WriteOutBlock("nf_out.s19"),
        ],
        funnel=(),
    )
    nf_res = run_flow(nf_flow, FlowContext(project_dir=proj_nf))
    assert nf_res.status == FLOW_STATUS_OK
    assert (proj_nf / "nf_out.s19").exists()

    # (b) Funnel flow with NO A2L declared preserves TC-1817 substitution + missing notice
    proj_no_a2l = _make_project(
        tmp_path / "no_a2l",
        {
            "base.s19": _s19_text(),
            "patches/str.json": _patch_doc(
                [
                    {"type": "bytes", "address": "0x00800000", "bytes": "${RAW}"},
                    {"type": "string", "address": "0x008000D0", "value": "${MISSING}"},
                ]
            ),
        },
    )
    no_a2l_flow = Flow(
        name="no_a2l_funnel",
        blocks=[
            SourceBlock("base.s19"),
            PatchBlock("patches/str.json"),
            WriteOutBlock("no_a2l_out.s19"),
        ],
        funnel=(("RAW", "05 DC"),),
    )
    no_a2l_res = run_flow(no_a2l_flow, FlowContext(project_dir=proj_no_a2l))
    assert no_a2l_res.status == FLOW_STATUS_ISSUES
    assert no_a2l_res.block_results[1].status == BLOCK_STATUS_NOTICES
    assert any("MISSING" in f.message for f in no_a2l_res.block_results[1].findings)
    assert (proj_no_a2l / "no_a2l_out.s19").exists()

    # (c) C-7 purity: zero textual imports in flow_execution_service.py
    svc_path = (
        Path(__file__).resolve().parent.parent
        / "s19_app"
        / "tui"
        / "services"
        / "flow_execution_service.py"
    )
    tree = ast.parse(svc_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("textual"), f"Forbidden import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert not mod.startswith("textual"), f"Forbidden from-import: {mod}"
