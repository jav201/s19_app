"""8-mutant battery for Variant F inc-3 (R-PF3-001..R-PF3-008) executed in an isolated temp clone."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
OUT = Path(__file__).resolve().parent / "mutants.txt"

MUTANTS = (
    (
        "R-PF3-001",
        "s19_app/tui/app/compose_screens.py",
        "cdfx_bar.display = False",
        "cdfx_bar.display = True",
        "tests/test_patch_f_inc3.py::test_pf3_001_cdfx_bar_hidden_live_button_in_file_row_and_doc_controls",
    ),
    (
        "R-PF3-002",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        'self.set_class(0 < vp_h < 34, "-compact-chrome")',
        'self.set_class(False, "-compact-chrome")',
        "tests/test_patch_f_inc3.py -k test_pf3_002",
    ),
    (
        "R-PF3-003",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        'hints.set_class(dirty, "-f-dirty")',
        'hints.set_class(False, "-f-dirty")',
        "tests/test_patch_f_inc3.py -k test_pf3_003",
    ),
    (
        "R-PF3-004",
        "s19_app/tui/styles.tcss",
        "#patch_editor_panel #patch_entry_address_input,\n#patch_editor_panel #patch_raw_addr_input {\n    max-width: 18;\n}",
        "#patch_editor_panel #patch_entry_address_input,\n#patch_editor_panel #patch_raw_addr_input {\n    max-width: 180;\n}",
        "tests/test_patch_f_inc3.py -k test_pf3_004",
    ),
    (
        "R-PF3-005",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        'label = "${VAR}" if compact else "Funnel"',
        'label = "Fun" if compact else "Funnel"',
        "tests/test_patch_f_inc3.py -k test_pf3_005",
    ),
    (
        "R-PF3-006",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        "narrow_stack = 0 < w < 96",
        "narrow_stack = False",
        "tests/test_patch_f_inc3.py::test_pf3_006_funnel_narrow_stack_zero_overflow_back_pill_and_resize",
    ),
    (
        "R-PF3-007",
        "s19_app/tui/styles.tcss",
        "#patch_editor_panel.-compact-chrome #patch_legend {\n    display: none;\n}",
        "#patch_editor_panel.-compact-chrome #patch_legend {\n    height: 6;\n}",
        "tests/test_patch_f_inc3.py -k test_pf3_007",
    ),
    (
        "R-PF3-008",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        'head = f"\\u25c6 {n} unsaved" if n > 0 else "\\u25c6 unsaved"',
        'head = f"\\u25c6 {n} unsaved {getattr(self, \'_identity\', (\'\',))[0]}"',
        "tests/test_patch_f_inc3.py -k test_pf3_008",
    ),
)


def main() -> int:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["DISPLAY"] = ""
    env["WAYLAND_DISPLAY"] = ""
    env.pop("NO_COLOR", None)
    lines = [f"mutant-run: {len(MUTANTS)} mutant(s)"]
    killed = 0
    with tempfile.TemporaryDirectory(prefix="mut-inc3-") as tmp:
        root = Path(tmp) / "repo"
        state_dir = Path(tmp) / "xdg_state"
        state_dir.mkdir(parents=True, exist_ok=True)
        env["XDG_STATE_HOME"] = str(state_dir)
        shutil.copytree(REPO / "s19_app", root / "s19_app")
        shutil.copytree(REPO / "tests", root / "tests")
        for fname in ("pyproject.toml", "pytest.ini", "setup.cfg"):
            src = REPO / fname
            if src.exists():
                shutil.copy2(src, root / fname)
        env["PYTHONPATH"] = str(root)
        for req_id, rel_path, old, new, target in MUTANTS:
            fpath = root / rel_path
            orig = fpath.read_text(encoding="utf-8")
            assert old in orig, f"{req_id}: target snippet missing in {rel_path}"
            fpath.write_text(orig.replace(old, new, 1), encoding="utf-8")
            try:
                proc = subprocess.run(
                    [sys.executable, "-m", "pytest", *target.split(), "-q", "-x", "--tb=no", "--no-header"],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=90,
                )
            finally:
                fpath.write_text(orig, encoding="utf-8")
            status = "KILLED" if proc.returncode != 0 else "SURVIVED"
            if status == "KILLED":
                killed += 1
            summary = next(
                (ln.strip() for ln in reversed(proc.stdout.splitlines()) if ln.strip()),
                f"rc={proc.returncode}",
            )
            lines.append(f"{req_id}: {status}")
            lines.append(f"    {summary}")
            lines.append("")
            print(f"{req_id}: {status} ({summary})", flush=True)
    OUT.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    print(f"TOTAL: {killed}/{len(MUTANTS)} KILLED")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
