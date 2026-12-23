"""Mutation runner for TUI Design 0.8.0 Batch 3, increment 1 (R-TB3.1..3)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]

MUTANTS: list[tuple[str, str, str, str]] = [
    (
        "R-TB3.1",
        "s19_app/tui/screens_directionb/cdfx_import.py",
        "    BINDINGS = [",
        '    DEFAULT_CSS = "CdfxImportPanel { background: #0f1525; }"\n\n    BINDINGS = [',
    ),
    (
        "R-TB3.1/2",
        "s19_app/tui/styles.tcss",
        "CdfxImportPanel .cdfx-imp-pane {\n    height: 1fr;\n    background: $bg-panel;\n    color: $fg-base;\n    border: round $rule;\n    border-title-color: $accent-calm;",
        "CdfxImportPanel .cdfx-imp-pane {\n    height: 1fr;\n    background: $bg-panel;\n    color: $fg-base;\n    border: round $rule;\n    border-title-color: #91abec;",
    ),
    (
        "R-TB3.1/3",
        "s19_app/tui/styles.tcss",
        "/* Inc 1 (R-TB3.1, R-TB3.2): CdfxImportPanel tokenized rules */",
        "$leak-color: #223050;\n/* Inc 1 (R-TB3.1, R-TB3.2): CdfxImportPanel tokenized rules */",
    ),
    (
        "R-TB3.2",
        "s19_app/tui/styles.tcss",
        "CdfxImportPanel #cdfx_imp_status.sev-error {\n    color: $err;\n}",
        "CdfxImportPanel #cdfx_imp_status.sev-error {\n    color: $bg-panel;\n}",
    ),
    (
        "R-TB3.2/2",
        "s19_app/tui/styles.tcss",
        "ReportHubPanel .rpt-hub-pane {\n    height: 1fr;\n    background: $bg-panel;\n    color: $fg-base;\n    border: round $rule;",
        "ReportHubPanel .rpt-hub-pane {\n    height: 1fr;\n    background: $bg-base;\n    color: $fg-base;\n    border: round $accent-calm;",
    ),
    (
        "R-TB3.2/3",
        "s19_app/tui/styles.tcss",
        "#mac_compare_panel.mac-cmp-narrow .mac-cmp-filter-chip {\n    min-width: 3;\n    padding: 0;\n    margin-right: 1;\n}",
        "#mac_compare_panel.mac-cmp-narrow .mac-cmp-filter-chip {\n    min-width: 8;\n    padding: 0 2;\n    margin-right: 1;\n}",
    ),
    (
        "R-TB3.2/4",
        "s19_app/tui/styles.tcss",
        "CdfxImportPanel .cdfx-imp-btn:focus,\nCdfxImportPanel .cdfx-imp-action-btn:focus {\n    background: $accent-calm;\n    color: $bg-base;\n    text-style: bold;\n}",
        "/* mutated: button focus dropped */",
    ),
    (
        "R-TB3.2/5",
        "s19_app/tui/styles.tcss",
        "ReportHubPanel .rpt-hub-btn:focus,\nReportHubPanel .rpt-hub-action-btn:focus {\n    background: $accent-calm;\n    color: $bg-base;\n    text-style: bold;\n}",
        "/* mutated: report hub button focus dropped */",
    ),
    (
        "R-TB3.3",
        "s19_app/tui/screens_directionb/mac_compare.py",
        "            chip.set_class(mode_key == mode, \"chip-selected\")\n\n    def on_button_pressed(self, event: Button.Pressed) -> None:",
        "            chip.set_class(mode_key == mode, \"chip-selected\")\n\n    def on_input_changed(self, event: OsClipboardInput.Changed) -> None:\n        return\n\n    def on_button_pressed(self, event: Button.Pressed) -> None:",
    ),
]


def _run_one(work: Path, rel_path: str, old: str, new: str) -> tuple[str, str]:
    target = work / rel_path
    src = target.read_text(encoding="utf-8")
    if old not in src:
        return "ANCHOR-MISSING", f"anchor not found in {rel_path}"
    target.write_text(src.replace(old, new, 1), encoding="utf-8")
    try:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(work)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["DISPLAY"] = ""
        env["WAYLAND_DISPLAY"] = ""
        for k in ("NO_COLOR", "CI"):
            env.pop(k, None)
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                str(work / "tests" / "test_tui_b3_compare_reports.py"),
            ],
            cwd=str(work),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        tail = [ln for ln in (proc.stdout + "\n" + proc.stderr).splitlines() if ln.strip()]
        summary = tail[-1] if tail else ""
        if proc.returncode != 0:
            return "KILLED", summary
        return "SURVIVED", summary
    except subprocess.TimeoutExpired:
        return "TIMEOUT", "timed out after 120s"
    finally:
        target.write_text(src, encoding="utf-8")


def main() -> int:
    out_path = Path(sys.argv[1])
    lines = [f"mutant-run: {len(MUTANTS)} mutant(s)"]
    failed = False
    with tempfile.TemporaryDirectory(prefix="b3_inc1_mut_") as tmp_str:
        work = Path(tmp_str) / "repo"
        shutil.copytree(
            REPO,
            work,
            ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", ".dev-flow"),
        )
        for name, rel_path, old, new in MUTANTS:
            verdict, detail = _run_one(work, rel_path, old, new)
            lines.append(f"{name}: {verdict}")
            if detail:
                lines.append(f"    {detail}")
            lines.append("")
            if verdict != "KILLED":
                failed = True
    out_path.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
