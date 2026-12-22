"""Extra negative-control mutants for Variant F inc-3 (R-PF3-001 bubbling, R-PF3-006 compact dock & back pill)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
OUT = Path(__file__).resolve().parent / "extra_mutants.txt"

MUTANTS = (
    (
        "R-PF3-001-bubbling",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        '        if button_id == "patch_import_cdfx_button":\n            return\n',
        '        if button_id == "patch_import_cdfx_button":\n            event.stop()\n            return\n',
        "tests/test_patch_f_inc3.py::test_pf3_001_cdfx_bar_hidden_live_button_in_file_row_and_doc_controls",
    ),
    (
        "R-PF3-006-compact-dock",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        '        self.set_class(funnel_compact_dock, "-funnel-compact-dock")',
        '        self.set_class(False, "-funnel-compact-dock")',
        "tests/test_patch_f_inc3.py::test_pf3_006_funnel_narrow_stack_zero_overflow_back_pill_and_resize",
    ),
    (
        "R-PF3-006-back-pill",
        "s19_app/tui/screens_directionb/patch_editor/panel.py",
        '"patch_funnel_pill_back": "\\u2190 Sheet" if narrow_stack else "\\u2190 Back to Sheet (Esc)",',
        '"patch_funnel_pill_back": "Back",',
        "tests/test_patch_f_inc3.py::test_pf3_006_funnel_narrow_stack_zero_overflow_back_pill_and_resize",
    ),
)


def main() -> int:
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"
    env["DISPLAY"] = ""
    env["WAYLAND_DISPLAY"] = ""
    env.pop("NO_COLOR", None)
    lines = [f"extra-mutant-run: {len(MUTANTS)} mutant(s)"]
    killed = 0
    with tempfile.TemporaryDirectory(prefix="mut-inc3-extra-") as tmp:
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
        for name, rel_path, old, new, target in MUTANTS:
            fpath = root / rel_path
            orig = fpath.read_text(encoding="utf-8")
            assert old in orig, f"{name}: target snippet missing in {rel_path}"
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
            lines.append(f"{name}: {status}")
            lines.append(f"    {summary}")
            lines.append("")
            print(f"{name}: {status} ({summary})", flush=True)
    OUT.write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")
    print(f"TOTAL: {killed}/{len(MUTANTS)} KILLED")
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
