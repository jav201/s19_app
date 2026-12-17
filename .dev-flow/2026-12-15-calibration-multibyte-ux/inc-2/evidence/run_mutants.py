"""inc-2 mutation battery: 7 real mutations (1 per active requirement R-PE-V2.23..R-PE-V2.29) run in isolated scratch copies."""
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
        "M-23",
        "R-PE-V2.23",
        "s19_app/tui/app/navigation.py",
        '        primary_fn = getattr(target, "primary_focus_target", None)',
        '        return target\n        primary_fn = getattr(target, "primary_focus_target", None)',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_23_direct_focus_landing_and_post_load_rehome",
    ),
    (
        "M-24",
        "R-PE-V2.24",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        '        self.request_action("apply_doc")',
        '        return',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_24_panel_local_pipeline_shortcuts_and_hints",
    ),
    (
        "M-25",
        "R-PE-V2.25",
        "s19_app/tui/screens_directionb/patch_editor/actions.py",
        '        self._saveback_submitted = True',
        '        self._saveback_submitted = False',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_25_apply_autofocus_write_and_fail_closed_alt_w",
    ),
    (
        "M-26",
        "R-PE-V2.26",
        "s19_app/tui/screens_directionb/patch_editor/actions.py",
        '        if self._is_panel_active():\n            self.query_one("#patch_saveback_confirm_button", Button).focus()',
        '        if False:\n            self.query_one("#patch_saveback_confirm_button", Button).focus()',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_26_j_scalar_real_key_budget_phys_and_hex",
    ),
    (
        "M-27",
        "R-PE-V2.27",
        "s19_app/tui/screens_directionb/patch_editor/actions.py",
        '        iid = event.input.id or ""',
        '        return\n        iid = event.input.id or ""',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_27_inspector_and_saveback_enter_submit",
    ),
    (
        "M-28",
        "R-PE-V2.28",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        '        if not new_entries or new_entries != prev_entries:',
        '        if True:',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_28_lifecycle_stepper_state_machine_and_zero_hex",
    ),
    (
        "M-29",
        "R-PE-V2.29",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        '        self.set_class(0 < h <= 22, "-compact-height")',
        '        self.set_class(False, "-compact-height")',
        "tests/test_patch_v2_workbench.py::test_r_pe_v2_29_responsive_dock_80x24_and_ribbon_reflow",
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
