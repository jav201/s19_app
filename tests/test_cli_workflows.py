"""End-to-end tests for headless CLI v1.1.0 workflows and entrypoint purity."""

from __future__ import annotations

import ast
import json
from pathlib import Path
import shutil

from s19_app.cli import main
from s19_app.core import S19File
from s19_app.tui.services.flow_model import Flow, SourceBlock, WriteOutBlock
from s19_app.tui.services.flow_persistence_service import flow_to_dict


REPO_ROOT = Path(__file__).resolve().parents[1]
CASE01_DIR = REPO_ROOT / "examples" / "case_01_basic_valid"


def _write_mutated_case01_s19(dest: Path, *, byte_val: int = 0x55) -> Path:
    """Create a mutated copy of case_01 firmware changing CAL_BLOCK_A (0x80000010)."""
    s19 = S19File(str(CASE01_DIR / "firmware.s19"))
    s19.set_bytes_at(0x80000010, [byte_val])
    with dest.open("w", encoding="utf-8", newline="\n") as fh:
        for rec in s19.records:
            fh.write(str(rec) + "\n")
    return dest


def test_cli_version_is_1_1_0_and_zero_textual_imports(capsys) -> None:
    """``s19 version`` prints 1.1.0 and both CLI modules import zero textual packages."""
    rc = main(["version"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "1.1.0" in captured.out

    for rel in ("s19_app/cli.py", "s19_app/cli_workflows.py"):
        tree = ast.parse((REPO_ROOT / rel).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert not alias.name.startswith("textual"), f"{rel}: {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert not mod.startswith("textual"), f"{rel}: {mod}"


def test_cli_diff_identical_vs_mutated_and_reports(tmp_path: Path) -> None:
    """``diff`` returns 0/2 under --fail-on-diff, generates MD+HTML reports, and 1 on missing file."""
    fw_a = CASE01_DIR / "firmware.s19"
    a2l = CASE01_DIR / "firmware.a2l"
    mac = CASE01_DIR / "firmware.mac"
    fw_b = _write_mutated_case01_s19(tmp_path / "mutated.s19", byte_val=0x5A)

    assert main(["diff", str(fw_a), str(fw_a), "--fail-on-diff"]) == 0

    report_stem = tmp_path / "ab_report"
    rc = main(
        [
            "diff",
            str(fw_a),
            str(fw_b),
            "--a2l",
            str(a2l),
            "--mac",
            str(mac),
            "--out",
            str(report_stem),
            "--format",
            "both",
            "--fail-on-diff",
        ]
    )
    assert rc == 2
    md_path = tmp_path / "ab_report.md"
    html_path = tmp_path / "ab_report.html"
    assert md_path.is_file() and html_path.is_file()
    md_text = md_path.read_text(encoding="utf-8")
    html_text = html_path.read_text(encoding="utf-8")
    assert "Diff report" in md_text and "CAL\\_BLOCK\\_A" in md_text
    assert "<html" in html_text.lower() and "CAL_BLOCK_A" in html_text

    assert main(["diff", str(fw_a), str(tmp_path / "does_not_exist.s19")]) == 1


def test_cli_cdfx_export_reconciles_and_writes_v2_patch_json(tmp_path: Path) -> None:
    """``cdfx-export`` parses CDFX, reconciles against A2L/S19, and outputs v2.0 Patch JSON."""
    cdfx_path = tmp_path / "sample.cdfx"
    cdfx_path.write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<MSRSW>\n"
        "  <CATEGORY>CAL</CATEGORY>\n"
        "  <SW-SYSTEMS>\n"
        "    <SW-SYSTEM>\n"
        "      <SW-INSTANCE-SPEC>\n"
        "        <SW-INSTANCE-TREE>\n"
        "          <SW-INSTANCE>\n"
        "            <SHORT-NAME>CAL_BLOCK_A</SHORT-NAME>\n"
        "            <CATEGORY>VALUE</CATEGORY>\n"
        "            <SW-VALUE-CONT>\n"
        "              <SW-VALUES-PHYS><V>42</V></SW-VALUES-PHYS>\n"
        "            </SW-VALUE-CONT>\n"
        "          </SW-INSTANCE>\n"
        "        </SW-INSTANCE-TREE>\n"
        "      </SW-INSTANCE-SPEC>\n"
        "    </SW-SYSTEM>\n"
        "  </SW-SYSTEMS>\n"
        "</MSRSW>\n",
        encoding="utf-8",
    )
    out_json = tmp_path / "out" / "cdfx_patch.json"
    rc = main(
        [
            "cdfx-export",
            str(cdfx_path),
            "--a2l",
            str(CASE01_DIR / "firmware.a2l"),
            "--image",
            str(CASE01_DIR / "firmware.s19"),
            "--out",
            str(out_json),
        ]
    )
    assert rc == 0
    assert out_json.is_file()
    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["format"] == "s19app-changeset"
    assert payload["version"] == "2.0"
    assert any(entry.get("symbol") == "CAL_BLOCK_A" for entry in payload["entries"])

    assert (
        main(
            [
                "cdfx-export",
                str(tmp_path / "missing.cdfx"),
                "--a2l",
                str(CASE01_DIR / "firmware.a2l"),
                "--image",
                str(CASE01_DIR / "firmware.s19"),
                "--out",
                str(tmp_path / "bad.json"),
            ]
        )
        == 1
    )


def test_cli_flow_run_executes_flow_and_writes_reports(tmp_path: Path) -> None:
    """``flow-run`` executes a valid Flow JSON inside a project dir and writes outputs/reports."""
    proj_dir = tmp_path / ".s19tool" / "workarea" / "proj"
    proj_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(CASE01_DIR / "firmware.s19", proj_dir / "base.s19")
    shutil.copy2(CASE01_DIR / "firmware.a2l", proj_dir / "base.a2l")
    shutil.copy2(CASE01_DIR / "firmware.mac", proj_dir / "base.mac")

    flow = Flow(
        name="cli_smoke",
        blocks=[
            SourceBlock(image_ref="base.s19", file_type="s19", a2l_ref="base.a2l"),
            WriteOutBlock(output_name="out_fw.s19", fmt="s19"),
        ],
    )
    flows_dir = proj_dir / "flows"
    flows_dir.mkdir()
    flow_file = flows_dir / "cli_smoke.json"
    flow_file.write_text(json.dumps(flow_to_dict(flow), indent=2), encoding="utf-8")

    report_stem = tmp_path / "flow_report"
    rc = main(
        [
            "flow-run",
            str(flow_file),
            "--project-dir",
            str(proj_dir),
            "--a2l",
            str(proj_dir / "base.a2l"),
            "--mac",
            str(proj_dir / "base.mac"),
            "--report",
            str(report_stem),
            "--format",
            "both",
        ]
    )
    assert rc == 0
    assert (proj_dir / "out_fw.s19").is_file()
    assert (tmp_path / "flow_report.md").is_file()
    assert (tmp_path / "flow_report.html").is_file()

    bad_flow = proj_dir / "bad.json"
    bad_flow.write_text("{not-json", encoding="utf-8")
    assert main(["flow-run", str(bad_flow), "--project-dir", str(proj_dir)]) == 1


def test_cli_compare_cal_reports_and_exports_patch_json(tmp_path: Path) -> None:
    """``compare-cal`` handles identical sets, detects symbol value deltas, and writes reports/Patch JSON."""
    fw_a = CASE01_DIR / "firmware.s19"
    a2l = CASE01_DIR / "firmware.a2l"
    mac = CASE01_DIR / "firmware.mac"
    fw_b = _write_mutated_case01_s19(tmp_path / "cal_b.s19", byte_val=0x77)

    assert (
        main(
            [
                "compare-cal",
                "--a-image",
                str(fw_a),
                "--a-a2l",
                str(a2l),
                "--a-mac",
                str(mac),
                "--b-image",
                str(fw_a),
                "--b-a2l",
                str(a2l),
                "--b-mac",
                str(mac),
                "--fail-on-diff",
            ]
        )
        == 0
    )

    rep_stem = tmp_path / "cal_compare"
    patch_out = tmp_path / "delta_patch.json"
    rc = main(
        [
            "compare-cal",
            "--a-image",
            str(fw_a),
            "--a-a2l",
            str(a2l),
            "--a-mac",
            str(mac),
            "--b-image",
            str(fw_b),
            "--b-a2l",
            str(a2l),
            "--b-mac",
            str(mac),
            "--out",
            str(rep_stem),
            "--format",
            "both",
            "--export-patch",
            str(patch_out),
            "--fail-on-diff",
        ]
    )
    assert rc == 2
    assert (tmp_path / "cal_compare.md").is_file()
    assert (tmp_path / "cal_compare.html").is_file()
    assert patch_out.is_file()
    payload = json.loads(patch_out.read_text(encoding="utf-8"))
    assert payload["format"] == "s19app-changeset"
    assert any(entry.get("symbol") == "CAL_BLOCK_A" for entry in payload["entries"])

    assert (
        main(
            [
                "compare-cal",
                "--a-image",
                str(tmp_path / "missing.s19"),
                "--a-a2l",
                str(a2l),
                "--b-image",
                str(fw_b),
                "--b-a2l",
                str(a2l),
            ]
        )
        == 1
    )
