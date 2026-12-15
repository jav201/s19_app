"""inc-3 mutation battery: 6 real mutations (1 per active requirement R-PE-V2.30..R-PE-V2.35) run in isolated scratch copies."""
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
        "M-30",
        "R-PE-V2.30",
        "s19_app/tui/patch_raw_packer.py",
        '    return tuple(val.to_bytes(width, byte_order, signed=False)), None',
        '    return tuple(val.to_bytes(width, "big", signed=False)), None',
        "tests/test_patch_four_base.py::test_r_pe_v2_30_pure_raw_packer_kinds_endian_slices_and_purity",
    ),
    (
        "M-31",
        "R-PE-V2.31",
        "s19_app/tui/patch_raw_packer.py",
        '    if address + len(packed) > _ADDR_SPACE_END:',
        '    if False:',
        "tests/test_patch_four_base.py::test_r_pe_v2_31_raw_packer_fail_closed_hostile_and_out_of_range",
    ),
    (
        "M-32",
        "R-PE-V2.32",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        '        return getattr(self, "_mem_map", None) is not None and not self._has_a2l_loaded()',
        '        return False',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_32_adaptive_top_target_activation_and_alt_t_e_r",
    ),
    (
        "M-33",
        "R-PE-V2.33",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        '    def _raw_addr_focus_target(self) -> Optional[Widget]:\n        """Return #patch_raw_addr_input when raw target mode is active, armed, and focusable."""\n        if not (self._raw_target_active() and self._raw_focus_armed):',
        '    def _raw_addr_focus_target(self) -> Optional[Widget]:\n        """Return #patch_raw_addr_input when raw target mode is active, armed, and focusable."""\n        return None\n        if not (self._raw_target_active() and self._raw_focus_armed):',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_33_j_raw_real_key_budget_118x34_and_80x24",
    ),
    (
        "M-34",
        "R-PE-V2.34",
        "s19_app/tui/screens_directionb/patch_editor/entries.py",
        '        self.request_action("edit_entry" if matching == 1 else "add_entry")',
        '        self.request_action("add_entry")',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_34_raw_enter_submit_and_ledger_row_reload_edit",
    ),
    (
        "M-35",
        "R-PE-V2.35",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        '        if not (self._raw_target_active() and self._raw_focus_armed):',
        '        if not self._raw_target_active():',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_35_raw_pane_fit_80x24_and_background_load_focus",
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
