"""inc-5 mutation battery: 5 targeted mutants covering R-PE-V2.42 .. R-PE-V2.46."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path.cwd()

MUTANTS = [
    (
        "M-42",
        "R-PE-V2.42",
        "s19_app/tui/definition_bench_view.py",
        '        if axis.axis_kind == "STD_AXIS"',
        '        if False and axis.axis_kind == "STD_AXIS"',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_42_std_axis_view_helpers_canvas_bounds_purity",
    ),
    (
        "M-43",
        "R-PE-V2.43",
        "s19_app/tui/screens_directionb/patch_editor/bench_sheet.py",
        '    def action_toggle_axis(self) -> None:\n        """Panel-local `a` in bench focus: cycle inline STD_AXIS cursor or refuse fail-closed (R-PE-V2.43/.45)."""\n        if self._input_has_focus():',
        '    def action_toggle_axis(self) -> None:\n        """Panel-local `a` in bench focus: cycle inline STD_AXIS cursor or refuse fail-closed (R-PE-V2.43/.45)."""\n        return\n        if self._input_has_focus():',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_43_inline_std_axis_toggle_navigation_typing_undo_and_guards",
    ),
    (
        "M-44",
        "R-PE-V2.44",
        "s19_app/tui/screens_directionb/patch_editor/bench_sheet.py",
        "        merged.update(axis_edit)\n        return merged",
        "        return merged",
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_44_atomic_std_axis_and_value_stage_roundtrip_and_staged_axes",
    ),
    (
        "M-45",
        "R-PE-V2.45",
        "s19_app/tui/screens_directionb/patch_editor/bench_sheet.py",
        "                    result = encode_values(definition, self.a2l_data, dict(edit), overlay)",
        "                    result = encode_values(definition, self.a2l_data, dict(edit), overlay)\n                    if kind == 'record' and isinstance(result, Refusal):\n                        from ...a2l_definition import Encoded as _Enc\n                        result = _Enc(definition.address, bytes(definition.byte_length), ())",
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_45_std_axis_refusals_non_editable_partial_and_monotony",
    ),
    (
        "M-46",
        "R-PE-V2.46",
        "s19_app/tui/window_help.py",
        "Alt+R switches to the Raw Target Packer",
        "Alt+Q switches to the Raw Target Packer",
        "tests/test_window_usage_help.py::test_r_pe_v2_46_patch_help_reconciles_live_bindings_and_renders_unclipped",
    ),
]


def _run_one(mid: str, req: str, rel_file: str, old: str, new: str, test_node: str) -> tuple[bool, str]:
    target = ROOT / rel_file
    orig = target.read_text(encoding="utf-8")
    assert orig.count(old) == 1, f"{mid}: expected unique match in {rel_file}, got {orig.count(old)}"
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp) / "home"
        for sub in ("st", "cf", "dt", "ca"):
            (scratch / sub).mkdir(parents=True, exist_ok=True)
        # Copy minimal shadow tree into tmp so working tree is NEVER modified even on crash
        shadow = Path(tmp) / "repo"
        shutil.copytree(ROOT / "s19_app", shadow / "s19_app", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        shutil.copytree(ROOT / "tests", shadow / "tests", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for fname in ("pyproject.toml", "pytest.ini", "REQUIREMENTS.md"):
            src_f = ROOT / fname
            if src_f.is_file():
                shutil.copy2(src_f, shadow / fname)
        mut_file = shadow / rel_file
        mut_file.write_text(orig.replace(old, new, 1), encoding="utf-8")
        env = dict(os.environ)
        for k in ("NO_COLOR", "S19_TEST_SHARD", "CI"):
            env.pop(k, None)
        env["HOME"] = str(scratch)
        env["XDG_STATE_HOME"] = str(scratch / "st")
        env["XDG_CONFIG_HOME"] = str(scratch / "cf")
        env["XDG_DATA_HOME"] = str(scratch / "dt")
        env["XDG_CACHE_HOME"] = str(scratch / "ca")
        env["DISPLAY"] = ""
        env["WAYLAND_DISPLAY"] = ""
        env["PYTHONPATH"] = str(shadow)
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", test_node],
            cwd=str(shadow),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        killed = proc.returncode != 0
        summary = (proc.stdout + proc.stderr).splitlines()
        last = next((ln for ln in reversed(summary) if ln.strip()), "")
        return killed, f"{req}: {'KILLED' if killed else 'SURVIVED'}\n    {last}\n"


def main() -> int:
    total = len(MUTANTS)
    print(f"mutant-run: {total} mutant(s)", flush=True)
    killed_n = 0
    for row in MUTANTS:
        ok, block = _run_one(*row)
        print(block, flush=True)
        if ok:
            killed_n += 1
    return 0 if killed_n == total else 1


if __name__ == "__main__":
    sys.exit(main())
