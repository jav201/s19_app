"""Batch 2026-12-08-flow-report-block Inc 1 — ReportBlock F2 model, persistence & execution capture.

Covers strict EARS requirements R-FLOW-RPTB.1..R-FLOW-RPTB.8 under US-FLOW-RPT-1:
  - R-FLOW-RPTB.1: Configurable frozen ReportBlock with backward-compatible defaults.
  - R-FLOW-RPTB.2: Auto-wired default F2 facet matrix & preset resolution.
  - R-FLOW-RPTB.3: Bare {"kind": "report"} serialization & custom config round-trip.
  - R-FLOW-RPTB.4: Fail-closed strict-key & field validation (FLOW-BAD-FIELD).
  - R-FLOW-RPTB.5: Per-entry CheckBlock verdict capture in Check-Only & mixed flows.
  - R-FLOW-RPTB.6: Structured capture for SOURCE/CRC/A2B/EXT-STEP/WRITE-OUT + ChainRunOutcome.
  - R-FLOW-RPTB.7: Opt-in FlowContext(auto_report=True) preserving AT-006 & AMD-11.
  - R-FLOW-RPTB.8: Explicit ReportBlock report_paths tracking & fused auto_report parity.
"""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from s19_app.tui.models import VariantDescriptor
from s19_app.tui.services.flow_execution_service import (
    ChainSpec,
    run_chain_set,
    run_flow,
    run_flow_over_variants,
)
from s19_app.tui.services.flow_model import (
    A2B_INPUT_FILE,
    A2B_INPUT_FLOW,
    A2BBlock,
    A2BInputBinding,
    BLOCK_A2B,
    BLOCK_CHECK,
    BLOCK_CRC,
    BLOCK_EXTERNAL_STEP,
    BLOCK_PATCH,
    BLOCK_REPORT,
    BLOCK_SOURCE,
    BLOCK_WRITE_OUT,
    EXTERNAL_MODE_TERMINAL,
    FLOW_STATUS_ISSUES,
    FLOW_STATUS_OK,
    FLOW_STATUS_PAUSED,
    REPORT_FACETS,
    REPORT_FMT_BOTH,
    REPORT_FMT_HTML,
    REPORT_FMT_MD,
    REPORT_FORMATS,
    REPORT_TITLE_MAX_LEN,
    WRITE_FMT_S19,
    CheckBlock,
    CrcBlock,
    ExternalStepBlock,
    ExternalStepConfirmation,
    Flow,
    FlowContext,
    PatchBlock,
    ReportBlock,
    SourceBlock,
    WriteOutBlock,
    apply_report_preset,
    build_default_report_facets,
    resolve_report_sources,
)
from s19_app.tui.services.flow_persistence_service import (
    FLOW_BAD_FIELD,
    dict_to_flow,
    flow_to_dict,
)
from s19_app.tui.services.report_service import list_project_reports

# One clean S19 record at 0x1000 = 01 02 03 04 -> ranges [(0x1000, 0x1004)].
_S19_CLEAN = "S107100001020304DE\nS9030000FC\n"


def _changeset_json(entries: list[dict], kind: str = "change") -> str:
    return json.dumps(
        {
            "format": "s19app-changeset",
            "version": "2.0",
            "kind": kind,
            "encoding": "utf-8",
            "value_mode": "text",
            "entries": entries,
        }
    )


def _crc_json() -> str:
    return json.dumps(
        {
            "polynomial": "0x04C11DB7",
            "init": "0xFFFFFFFF",
            "reverse": True,
            "final_xor": "0xFFFFFFFF",
            "regions": [
                {"start": "0x1000", "end": "0x1004", "output_address": "0x2000"}
            ],
        }
    )


def _make_project(tmp_path: Path, files: dict[str, str]) -> Path:
    project = tmp_path / ".s19tool" / "workarea" / "rpt_proj"
    project.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = project / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return project


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.1 — Configurable ReportBlock model with backward-compatible defaults
# --------------------------------------------------------------------------- #

def test_r_flow_rpt_1_report_block_defaults_and_custom_fields() -> None:
    """R-FLOW-RPTB.1/1: bare ReportBlock() keeps legacy defaults; custom fields stay frozen."""
    bare = ReportBlock()
    assert bare.kind == BLOCK_REPORT
    assert bare.report_format == REPORT_FMT_MD
    assert bare.excluded_blocks == ()
    assert bare.facet_overrides == ()
    assert bare.title == ""
    assert bare.has_custom_config is False

    assert REPORT_FORMATS == (REPORT_FMT_MD, REPORT_FMT_HTML, REPORT_FMT_BOTH)
    assert REPORT_FACETS == ("ledger", "details", "verdicts", "bytes", "findings")

    custom = ReportBlock(
        report_format=REPORT_FMT_BOTH,
        excluded_blocks=(1, 3),
        facet_overrides=((0, "bytes", True), (2, "details", False)),
        title="Release Verification Audit",
    )
    assert custom.kind == BLOCK_REPORT
    assert custom.report_format == REPORT_FMT_BOTH
    assert custom.excluded_blocks == (1, 3)
    assert custom.facet_overrides == ((0, "bytes", True), (2, "details", False))
    assert custom.title == "Release Verification Audit"
    assert custom.has_custom_config is True
    assert isinstance(hash(custom), int)

    with pytest.raises(FrozenInstanceError):
        custom.title = "mutated"  # type: ignore[misc]


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.2 — Auto-wired default facet matrix and preset resolution
# --------------------------------------------------------------------------- #

def test_r_flow_rpt_2_default_facet_resolution_and_presets() -> None:
    """R-FLOW-RPTB.2/1: every upstream non-report block auto-wires with F2 facets and presets."""
    upstream = [
        SourceBlock("prg.s19", a2l_ref="cal.a2l"),
        CheckBlock("gate.chk.json"),
        PatchBlock("calib.json"),
        CrcBlock("crc.json"),
        ReportBlock(),  # nested report block must NOT appear as an upstream data source
        A2BBlock(
            image_a=A2BInputBinding(A2B_INPUT_FLOW, "0"),
            image_b=A2BInputBinding(A2B_INPUT_FLOW, "3"),
        ),
        ExternalStepBlock(
            mode=EXTERNAL_MODE_TERMINAL,
            instruction="sign.sh",
            log_ref="sign.log",
            output_path="/tmp/signed.s19",
        ),
        WriteOutBlock("release.s19"),
    ]

    expected_defaults = {
        BLOCK_SOURCE: {"ledger": True, "details": True, "verdicts": False, "bytes": False, "findings": True},
        BLOCK_CHECK: {"ledger": True, "details": True, "verdicts": True, "bytes": True, "findings": True},
        BLOCK_PATCH: {"ledger": True, "details": True, "verdicts": False, "bytes": True, "findings": True},
        BLOCK_CRC: {"ledger": True, "details": True, "verdicts": True, "bytes": True, "findings": True},
        BLOCK_A2B: {"ledger": True, "details": True, "verdicts": False, "bytes": True, "findings": True},
        BLOCK_EXTERNAL_STEP: {"ledger": True, "details": True, "verdicts": True, "bytes": False, "findings": True},
        BLOCK_WRITE_OUT: {"ledger": True, "details": True, "verdicts": False, "bytes": False, "findings": True},
    }
    for kind, expected in expected_defaults.items():
        assert build_default_report_facets(kind) == expected

    specs = resolve_report_sources(ReportBlock(), upstream)
    assert [s.block_index for s in specs] == [0, 1, 2, 3, 5, 6, 7]
    assert [s.block_num for s in specs] == [1, 2, 3, 4, 6, 7, 8]
    assert all(s.included for s in specs)
    for spec in specs:
        assert spec.facet_map() == expected_defaults[spec.kind]

    edited = ReportBlock(
        report_format=REPORT_FMT_HTML,
        excluded_blocks=(2, 7),
        facet_overrides=((1, "bytes", False), (0, "bytes", True)),
        title="Custom",
    )
    edited_specs = {s.block_index: s for s in resolve_report_sources(edited, upstream)}
    assert edited_specs[2].included is False
    assert edited_specs[7].included is False
    assert edited_specs[1].included is True
    assert edited_specs[1].facet_map()["bytes"] is False
    assert edited_specs[0].facet_map()["bytes"] is True

    # Presets preserve report_format & title from base.
    all_auto = apply_report_preset("all_auto", upstream, base=edited)
    assert all_auto.excluded_blocks == ()
    assert all_auto.facet_overrides == ()
    assert all_auto.report_format == REPORT_FMT_HTML
    assert all_auto.title == "Custom"

    checks_only = apply_report_preset("checks_only", upstream, base=edited)
    checks_map = {s.block_index: s.included for s in resolve_report_sources(checks_only, upstream)}
    assert checks_map == {0: True, 1: True, 2: False, 3: False, 5: False, 6: False, 7: False}

    exec_summary = apply_report_preset("exec_summary", upstream, base=edited)
    exec_specs = resolve_report_sources(exec_summary, upstream)
    assert all(s.included for s in exec_specs)
    assert all(s.facet_map()["details"] is False for s in exec_specs)
    assert all(s.facet_map()["bytes"] is False for s in exec_specs)
    assert all(s.facet_map()["ledger"] is True for s in exec_specs)

    with pytest.raises(ValueError):
        apply_report_preset("unknown_preset", upstream)


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.3 — Backward-compatible serialization and round-trip persistence
# --------------------------------------------------------------------------- #

def test_r_flow_rpt_3_persistence_bare_and_custom_roundtrip(tmp_path: Path) -> None:
    """R-FLOW-RPTB.3/1: bare ReportBlock() emits exact {'kind':'report'}; custom round-trips."""
    project = _make_project(tmp_path, {"prg.s19": _S19_CLEAN})

    bare_flow = Flow(name="bare", blocks=[SourceBlock("prg.s19"), ReportBlock()])
    bare_dict = flow_to_dict(bare_flow)
    assert bare_dict["blocks"][1] == {"kind": "report"}

    partial_report = ReportBlock(report_format=REPORT_FMT_HTML)
    partial_dict = flow_to_dict(Flow(name="part", blocks=[SourceBlock("prg.s19"), partial_report]))
    assert partial_dict["blocks"][1] == {"kind": "report", "report_format": "html"}

    custom_report = ReportBlock(
        report_format=REPORT_FMT_BOTH,
        excluded_blocks=(1,),
        facet_overrides=((0, "details", False), (2, "bytes", False)),
        title="ECU Release Gate",
    )
    custom_flow = Flow(
        name="custom-rpt",
        blocks=[
            SourceBlock("prg.s19"),
            PatchBlock("p.json"),
            CheckBlock("c.json"),
            custom_report,
        ],
    )
    wire = json.loads(json.dumps(flow_to_dict(custom_flow)))
    assert wire["blocks"][3] == {
        "kind": "report",
        "report_format": "both",
        "excluded_blocks": [1],
        "facet_overrides": [[0, "details", False], [2, "bytes", False]],
        "title": "ECU Release Gate",
    }
    reloaded, findings = dict_to_flow(wire, project)
    assert findings == []
    assert reloaded is not None
    assert reloaded.blocks[3] == custom_report


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.4 — Fail-closed ReportBlock schema validation
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "bad_report",
    [
        {"kind": "report", "smuggled": 1},
        {"kind": "report", "report_format": "pdf"},
        {"kind": "report", "report_format": 123},
        {"kind": "report", "excluded_blocks": "0"},
        {"kind": "report", "excluded_blocks": [-1]},
        {"kind": "report", "excluded_blocks": [1]},       # self / not upstream
        {"kind": "report", "excluded_blocks": [False]},   # bool-is-int trap (0 < upstream_count)
        {"kind": "report", "excluded_blocks": [True]},    # bool is an int subclass
        {"kind": "report", "excluded_blocks": [0, 0]},    # duplicate index
        {"kind": "report", "facet_overrides": {"0": True}},
        {"kind": "report", "facet_overrides": [[0, "bytes"]]},
        {"kind": "report", "facet_overrides": [[1, "bytes", False]]},
        {"kind": "report", "facet_overrides": [[-1, "bytes", False]]},
        {"kind": "report", "facet_overrides": [[False, "bytes", False]]},
        {"kind": "report", "facet_overrides": [[True, "bytes", False]]},
        {"kind": "report", "facet_overrides": [[0, "bogus", False]]},
        {"kind": "report", "facet_overrides": [[0, "bytes", "no"]]},
        {"kind": "report", "facet_overrides": [[0, "bytes", True], [0, "bytes", False]]},
        {"kind": "report", "title": 99},
        {"kind": "report", "title": "t" * (REPORT_TITLE_MAX_LEN + 1)},
        {"kind": "report", "title": "bad\x00title"},
        {"kind": "report", "title": "line1\nline2"},
        {"kind": "report", "title": "line1\rline2"},
    ],
)
def test_r_flow_rpt_4_fail_closed_validation_rejects_hostile_report_fields(
    tmp_path: Path, bad_report: dict
) -> None:
    """R-FLOW-RPTB.4/1: every malformed or hostile ReportBlock field rejects with FLOW-BAD-FIELD."""
    project = _make_project(tmp_path, {"prg.s19": _S19_CLEAN})
    payload = {
        "schema_version": 1,
        "name": "hostile-report",
        "blocks": [
            {"kind": "source", "image_ref": "prg.s19", "file_type": "s19"},
            bad_report,
        ],
    }
    flow, findings = dict_to_flow(payload, project)
    assert flow is None
    assert FLOW_BAD_FIELD in {f.code for f in findings}


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.5 — Per-entry CheckBlock verdict capture during run_flow
# --------------------------------------------------------------------------- #

def test_r_flow_rpt_5_check_only_flow_captures_per_entry_verdicts(tmp_path: Path) -> None:
    """R-FLOW-RPTB.5/1: Check-Only flow captures every pass/fail/uncheckable CheckRunEntry."""
    project = _make_project(
        tmp_path,
        {
            "prg.s19": _S19_CLEAN,
            "checks.json": _changeset_json(
                [
                    {"type": "bytes", "address": "0x1000", "bytes": "01"},
                    {"type": "bytes", "address": "0x1001", "bytes": "FF"},
                    {"type": "bytes", "address": "0x5000", "bytes": "AA"},
                ],
                kind="check",
            ),
        },
    )
    flow = Flow(
        name="check-only",
        blocks=[
            SourceBlock("prg.s19", file_type=WRITE_FMT_S19),
            CheckBlock("checks.json"),
        ],
    )
    result = run_flow(flow, FlowContext(project_dir=project))

    assert result.status == FLOW_STATUS_ISSUES
    assert result.change_records == []
    assert len(result.source_records) == 1
    src = result.source_records[0]
    assert src.block_index == 0
    assert src.image_ref == "prg.s19"
    assert src.range_count == 1
    assert src.total_bytes == 4

    assert len(result.check_records) == 1
    chk = result.check_records[0]
    assert chk.block_index == 1
    assert chk.check_doc_ref == "checks.json"
    assert (chk.passed, chk.failed, chk.uncheckable) == (1, 1, 1)
    assert len(chk.entries) == 3

    e0, e1, e2 = chk.entries
    assert (e0.address_start, e0.address_end, e0.expected_bytes, e0.actual_bytes, e0.result) == (
        0x1000, 0x1001, (0x01,), (0x01,), "pass"
    )
    assert e0.reason_code is None
    assert (e1.address_start, e1.address_end, e1.expected_bytes, e1.actual_bytes, e1.result) == (
        0x1001, 0x1002, (0xFF,), (0x02,), "fail"
    )
    assert e1.reason_code is None
    assert (e2.address_start, e2.address_end, e2.expected_bytes, e2.actual_bytes, e2.result) == (
        0x5000, 0x5001, (0xAA,), None, "uncheckable"
    )
    assert e2.reason_code == "outside"


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.6 — Structured capture across all operations & ChainRunOutcome
# --------------------------------------------------------------------------- #

def test_r_flow_rpt_6_full_pipeline_captures_all_operation_records_and_chain_set(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.6/1: SOURCE/PATCH/CHECK/CRC/A2B/EXT-STEP/WRITE-OUT all emit records."""
    ext_log = tmp_path / "ext.log"
    ext_log.write_text("signed ok\n", encoding="utf-8")
    ext_out = tmp_path / "signed_sidecar.txt"
    ext_out.write_text("payload\n", encoding="utf-8")

    project = _make_project(
        tmp_path,
        {
            "prg.s19": _S19_CLEAN,
            "patch.json": _changeset_json(
                [{"type": "bytes", "address": "0x1000", "bytes": "${VAL}"}],
                kind="change",
            ),
            "check.json": _changeset_json(
                [{"type": "bytes", "address": "0x1000", "bytes": "AA"}],
                kind="check",
            ),
            "crc.json": _crc_json(),
        },
    )
    flow = Flow(
        name="full-pipeline",
        funnel=(("VAL", "AA"),),
        blocks=[
            SourceBlock("prg.s19", file_type=WRITE_FMT_S19),
            PatchBlock("patch.json"),
            CheckBlock("check.json"),
            CrcBlock("crc.json"),
            A2BBlock(
                image_a=A2BInputBinding(A2B_INPUT_FLOW, "0"),
                image_b=A2BInputBinding(A2B_INPUT_FLOW, "3"),
            ),
            ExternalStepBlock(
                mode=EXTERNAL_MODE_TERMINAL,
                instruction="sign.sh",
                log_ref=str(ext_log),
                output_path=str(ext_out),
            ),
            WriteOutBlock("out.s19", fmt=WRITE_FMT_S19),
        ],
    )
    ctx = FlowContext(
        project_dir=project,
        external_confirmations={
            5: ExternalStepConfirmation(
                block_index=5,
                log_ref=str(ext_log),
                source_path=str(ext_out),
            )
        },
    )
    result = run_flow(flow, ctx)
    assert result.status == FLOW_STATUS_OK

    assert len(result.source_records) == 1
    assert result.source_records[0].funnel_vars == (("VAL", "AA"),)
    assert result.source_records[0].total_bytes == 4

    assert len(result.change_records) == 1
    assert result.change_records[0].after_bytes == (0xAA,)

    assert len(result.check_records) == 1
    assert result.check_records[0].passed == 1
    assert result.check_records[0].entries[0].actual_bytes == (0xAA,)

    assert len(result.crc_records) == 1
    crc_rec = result.crc_records[0]
    assert crc_rec.block_index == 3
    assert crc_rec.config_ref == "crc.json"
    assert len(crc_rec.regions) == 1
    assert crc_rec.regions[0].output_address == 0x2000
    assert crc_rec.regions[0].written is True
    assert crc_rec.regions[0].absent_bytes == 0
    assert crc_rec.regions[0].spans == ((0x1000, 0x1004),)

    assert len(result.a2b_records) == 1
    a2b_rec = result.a2b_records[0]
    assert a2b_rec.block_index == 4
    assert a2b_rec.changed_bytes == 1
    assert a2b_rec.only_b_bytes == 4
    assert a2b_rec.report_name is not None and a2b_rec.report_name.endswith(".md")

    assert len(result.external_records) == 1
    ext_rec = result.external_records[0]
    assert ext_rec.block_index == 5
    assert ext_rec.confirmed is True
    assert ext_rec.mode == EXTERNAL_MODE_TERMINAL
    assert ext_rec.log_name == "ext.log"
    assert ext_rec.copied_output_name is not None

    assert len(result.write_records) == 1
    w_rec = result.write_records[0]
    assert w_rec.block_index == 6
    assert w_rec.output_name == "out.s19"
    assert w_rec.saved_name == "out.s19"
    assert w_rec.fmt == WRITE_FMT_S19
    assert w_rec.verified is True
    assert w_rec.total_bytes == 8

    # Unconfirmed external step records confirmed=False when paused.
    paused_res = run_flow(flow, FlowContext(project_dir=project))
    assert paused_res.status == FLOW_STATUS_PAUSED
    assert len(paused_res.external_records) == 1
    assert paused_res.external_records[0].confirmed is False
    assert paused_res.external_records[0].copied_output_name is None

    # ChainRunOutcome carries all structured records from run_chain_set.
    chain_rec = run_chain_set(
        [ChainSpec(name="lane1", template="flows/full.json", flow=flow)],
        ctx,
    )
    assert len(chain_rec.outcomes) == 1
    outcome = chain_rec.outcomes[0]
    assert len(outcome.source_records) == 1
    assert len(outcome.check_records) == 1
    assert len(outcome.crc_records) == 1
    assert len(outcome.a2b_records) == 1
    assert len(outcome.external_records) == 1
    assert len(outcome.write_records) == 1


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.7 — Opt-in trailing auto-report preserving AT-006 & AMD-11
# --------------------------------------------------------------------------- #

def test_r_flow_rpt_7_auto_report_writes_when_opted_in_and_preserves_at006(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.7/1: auto_report=True emits a report without explicit ReportBlock; default stays silent."""
    project = _make_project(
        tmp_path,
        {
            "prg.s19": _S19_CLEAN,
            "check.json": _changeset_json(
                [{"type": "bytes", "address": "0x1000", "bytes": "01"}],
                kind="check",
            ),
        },
    )
    check_only = Flow(
        name="check-only-auto",
        blocks=[SourceBlock("prg.s19"), CheckBlock("check.json")],
    )

    # Default auto_report=False preserves AT-006 (0 reports written).
    res_off = run_flow(check_only, FlowContext(project_dir=project))
    assert res_off.report_paths == []
    assert list_project_reports(project) == []

    # defer_report=True suppresses trailing auto-report too.
    res_deferred = run_flow(
        check_only,
        FlowContext(project_dir=project, auto_report=True, defer_report=True),
    )
    assert res_deferred.report_paths == []
    assert list_project_reports(project) == []

    # Opted-in auto_report=True writes one report, keeps block_results length & written_paths pure.
    res_on = run_flow(check_only, FlowContext(project_dir=project, auto_report=True))
    assert len(res_on.block_results) == len(check_only.blocks) == 2
    assert res_on.written_paths == []
    assert len(res_on.report_paths) == 1
    report_path = res_on.report_paths[0]
    assert report_path.is_file()
    assert report_path in list_project_reports(project)


# --------------------------------------------------------------------------- #
# R-FLOW-RPTB.8 — Explicit ReportBlock report_paths & fused auto-report parity
# --------------------------------------------------------------------------- #

def test_r_flow_rpt_8_explicit_report_paths_and_fused_auto_report(
    tmp_path: Path,
) -> None:
    """R-FLOW-RPTB.8/1: explicit ReportBlock records report_paths without duplicate auto-report; fused honors auto_report."""
    project = _make_project(
        tmp_path,
        {
            "v1.s19": _S19_CLEAN,
            "v2.s19": _S19_CLEAN,
            "check.json": _changeset_json(
                [{"type": "bytes", "address": "0x1000", "bytes": "01"}],
                kind="check",
            ),
        },
    )
    explicit_flow = Flow(
        name="explicit-rpt",
        blocks=[SourceBlock("v1.s19"), CheckBlock("check.json"), ReportBlock()],
    )
    res = run_flow(explicit_flow, FlowContext(project_dir=project, auto_report=True))
    assert len(res.report_paths) == 1
    assert res.report_paths[0].is_file()
    assert res.report_paths[0] not in res.written_paths
    assert len(list_project_reports(project)) == 1  # NOT duplicated by auto_report

    # Fused run over variants with NO explicit ReportBlock.
    variants = [
        VariantDescriptor(variant_id="v1", path=project / "v1.s19", file_type=WRITE_FMT_S19),
        VariantDescriptor(variant_id="v2", path=project / "v2.s19", file_type=WRITE_FMT_S19),
    ]
    no_rpt_flow = Flow(
        name="fused-check-only",
        blocks=[SourceBlock("v1.s19"), CheckBlock("check.json")],
    )

    fused_off = run_flow_over_variants(
        no_rpt_flow, FlowContext(project_dir=project, auto_report=False), plan=variants
    )
    assert fused_off.report_path is None

    fused_on = run_flow_over_variants(
        no_rpt_flow, FlowContext(project_dir=project, auto_report=True), plan=variants
    )
    assert fused_on.report_path is not None
    assert fused_on.report_path.is_file()
    assert fused_on.report_path in list_project_reports(project)
