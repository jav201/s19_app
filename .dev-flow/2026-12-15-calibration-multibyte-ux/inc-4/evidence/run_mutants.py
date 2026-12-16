"""inc-4 mutation battery: 6 real mutations matching exact negative controls of R-PE-V2.36..R-PE-V2.41."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]

MUTANTS = [
    (
        "M-36",
        "R-PE-V2.36",
        "s19_app/tui/definition_bench.py",
        "            pos = _position_of(grid, gr, gc)",
        "            pos = _position_of(grid, gc, gr)",
        "tests/test_patch_four_base.py::test_r_pe_v2_36_parse_and_apply_2d_paste_tsv_csv_hex_and_purity",
    ),
    (
        "M-37",
        "R-PE-V2.37",
        "s19_app/tui/definition_bench.py",
        '    if c0 < 0 or r0 < 0 or c0 + cols > grid.nx or r0 + rows > grid.ny:\n        return _fail(\n            f"Paste shape {cols}x{rows} at ({c0},{r0}) exceeds grid {grid.nx}x{grid.ny}.",\n            origin=origin,\n            rows=rows,\n            cols=cols,\n        )',
        '    if c0 < 0 or r0 < 0 or c0 + cols > grid.nx or r0 + rows > grid.ny:\n        cols = max(0, min(cols, grid.nx - c0))\n        rows = max(0, min(rows, grid.ny - r0))',
        "tests/test_patch_four_base.py::test_r_pe_v2_37_parse_2d_paste_fail_closed_hostile_and_overflow",
    ),
    (
        "M-38",
        "R-PE-V2.38",
        "s19_app/tui/screens_directionb/patch_editor/bench_sheet.py",
        "                    self._start_inline_edit(row, state, ch)",
        "                    return",
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_38_direct_spreadsheet_typing_arrow_commit_and_inline_lifecycle",
    ),
    (
        "M-39",
        "R-PE-V2.39",
        "s19_app/tui/screens_directionb/patch_editor/bench_sheet.py",
        '        elif key in ("i", "m"):',
        "        elif False:",
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_39_one_key_interpolate_and_smooth_over_edited_cells",
    ),
    (
        "M-40",
        "R-PE-V2.40",
        "s19_app/tui/screens_directionb/patch_editor/bench_sheet.py",
        "                    self._commit_inline_step(row, state, *step)",
        "                    return",
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_40_j_bench_real_key_budget_stage_and_apply",
    ),
    (
        "M-41",
        "R-PE-V2.41",
        "s19_app/tui/screens_directionb/patch_editor/bench_paste_modal.py",
        "    def action_cancel_paste(self) -> None:\n        self.dismiss(None)",
        "    def action_cancel_paste(self) -> None:\n        self.dismiss(self._plan)",
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_41_bulk_paste_modal_alt_b_ctrl_v_cancel_undo_and_fit",
    ),
]


def _run_one(mid: str, req: str, rel: str, old: str, new: str, target_test: str) -> bool:
    with tempfile.TemporaryDirectory(prefix=f"mut_{mid}_") as tmp:
        root = Path(tmp) / "repo"
        shutil.copytree(REPO / "s19_app", root / "s19_app")
        shutil.copytree(REPO / "tests", root / "tests")
        if (REPO / "pyproject.toml").exists():
            shutil.copy2(REPO / "pyproject.toml", root / "pyproject.toml")
        f = root / rel
        txt = f.read_text(encoding="utf-8")
        assert old in txt, f"{mid}: anchor not found in {rel}"
        f.write_text(txt.replace(old, new, 1), encoding="utf-8")
        env = dict(os.environ)
        for k in ("NO_COLOR", "S19_TEST_SHARD", "CI"):
            env.pop(k, None)
        scratch = Path(tmp) / "home"
        scratch.mkdir()
        env["HOME"] = str(scratch)
        env["DISPLAY"] = ""
        env["WAYLAND_DISPLAY"] = ""
        env["PYTHONPATH"] = str(root)
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", target_test],
            cwd=str(root),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        killed = proc.returncode != 0
        status = "KILLED" if killed else "SURVIVED"
        summary = next(
            (ln.strip() for ln in reversed(proc.stdout.splitlines()) if ln.strip()),
            f"rc={proc.returncode}",
        )
        print(f"{req}: {status}\n    {summary}\n", flush=True)
        return killed


def main() -> int:
    print(f"mutant-run: {len(MUTANTS)} mutant(s)", flush=True)
    killed = 0
    for row in MUTANTS:
        if _run_one(*row):
            killed += 1
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main())
