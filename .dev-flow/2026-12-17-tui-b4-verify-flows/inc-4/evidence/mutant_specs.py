"""Auditable behavioral mutant catalog and runner for Batch 4, Increment 4 (R-TB4.13..16)."""
from __future__ import annotations

import concurrent.futures
import os
import pathlib
import shutil
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[4]
OUT = REPO / ".dev-flow/2026-12-17-tui-b4-verify-flows/inc-4/evidence/mutants.txt"

# (mutant_id, rel_path, original_snippet, substituted_snippet, pytest_k_expr)
MUTANTS: list[tuple[str, str, str, str, str]] = [
    ("R-TB4.13/1", "s19_app/tui/crc_designer_view.py",
     '                    allow_blank=False,\n                    compact=True,\n                    id="crc_preset_select",',
     '                    allow_blank=False,\n                    compact=False,\n                    id="crc_preset_select",',
     "test_r_tb4_13"),
    ("R-TB4.13/2", "s19_app/tui/crc_designer_view.py",
     '                allow_blank=False,\n                compact=True,\n                id=field_id,',
     '                allow_blank=False,\n                compact=False,\n                id=field_id,',
     "test_r_tb4_13"),
    ("R-TB4.13/3", "s19_app/tui/styles.tcss",
     ".crc-in-xs {\n    max-width: 10;\n}",
     ".crc-in-xs {\n    max-width: 99;\n}",
     "test_r_tb4_13"),
    ("R-TB4.13/4", "s19_app/tui/styles.tcss",
     ".crc-field-row .crc-verdict {\n    width: 1fr;\n}",
     ".crc-field-row .crc-verdict {\n    width: 100%;\n}",
     "test_r_tb4_13"),
    ("R-TB4.13/5", "s19_app/tui/styles.tcss",
     "#workspace_body.width-narrow #crc_coverage_window {\n    min-height: 5;\n    max-height: 6;",
     "#workspace_body.width-narrow #crc_coverage_window {\n    min-height: 9;\n    max-height: 10;",
     "test_r_tb4_13"),
    ("R-TB4.14/1", "s19_app/tui/crc_designer_view.py",
     '        in_badge.update("[on]" if in_val else "[off]")',
     '        in_badge.update("")',
     "test_r_tb4_14"),
    ("R-TB4.14/2", "s19_app/tui/crc_designer_view.py",
     '        out_badge.update("[on]" if out_val else "[off]")',
     '        out_badge.update("")',
     "test_r_tb4_14"),
    ("R-TB4.14/3", "s19_app/tui/crc_designer_view.py",
     '            form_status.update(f"Modified (differs from {safe_base})")',
     '            form_status.update("")',
     "test_r_tb4_14"),
    ("R-TB4.14/4", "s19_app/tui/crc_designer_view.py",
     '            form_status.update(f"ERR Invalid parameters: {err_detail}")',
     '            form_status.update("")',
     "test_r_tb4_14"),
    ("R-TB4.14/5", "s19_app/tui/crc_designer_view.py",
     '        self._baseline_algo = template.algorithm\n        self._baseline_label = template.algorithm.name or target.stem',
     "        pass",
     "test_r_tb4_14"),
    ("R-TB4.14/6", "s19_app/tui/styles.tcss",
     ".crc-field-switch.-on > .switch--slider {",
     ".crc-field-switch.-on {",
     "test_r_tb4_14"),
    ("R-TB4.14/7", "s19_app/tui/crc_designer_view.py",
     '            safe_base = _scrub_status_text(dirty_base, 60)',
     "            safe_base = dirty_base",
     "test_r_tb4_14"),
    ("R-TB4.15/1", "s19_app/tui/window_help.py",
     '        KeyEntry("alt+s", owner="#crc_designer_panel"),',
     '        KeyEntry("alt+s"),',
     "test_r_tb4_15"),
    ("R-TB4.15/2", "s19_app/tui/crc_designer_view.py",
     '        if action in ("save_template", "load_template", "prev_preset", "next_preset"):\n            return self._is_visible_active()',
     '        if action in ("save_template", "load_template", "prev_preset", "next_preset"):\n            return True',
     "test_r_tb4_15"),
    ("R-TB4.15/3", "s19_app/tui/crc_designer_view.py",
     "        if isinstance(focused, (Input, OptionList)):\n            return",
     "        if False:\n            return",
     "test_r_tb4_15"),
    ("R-TB4.15/4", "s19_app/tui/crc_designer_view.py",
     '            if getattr(sel, "expanded", False):\n                return',
     "            if False:\n                return",
     "test_r_tb4_15"),
    ("R-TB4.15/5", "s19_app/tui/crc_designer_view.py",
     "        with preset_select.prevent(Select.Changed):\n            preset_select.value = target.name",
     "        preset_select.value = target.name",
     "test_r_tb4_15"),
    ("R-TB4.15/6", "s19_app/tui/crc_designer_view.py",
     "        with self.prevent(Input.Changed, Switch.Changed):\n            self._apply_algorithm(target)",
     "        self._apply_algorithm(target)",
     "test_r_tb4_15"),
    ("R-TB4.15/7", "s19_app/tui/crc_designer_view.py",
     "            if self.app.screen is not self.screen:\n                return False",
     "            if False:\n                return False",
     "test_r_tb4_15"),
    ("R-TB4.16/1", "s19_app/tui/crc_designer_view.py",
     '                if actual == store_bytes:\n                    text.append("  ✓ match", style=GREEN)',
     '                if False:\n                    text.append("  ✓ match", style=GREEN)',
     "test_r_tb4_16"),
    ("R-TB4.16/2", "s19_app/tui/crc_designer_view.py",
     "            elif any(b is None for b in span):",
     "            elif False:",
     "test_r_tb4_16"),
    ("R-TB4.16/3", "s19_app/tui/crc_designer_view.py",
     "            if all(b is None for b in span):",
     "            if False:",
     "test_r_tb4_16"),
    ("R-TB4.16/4", "s19_app/tui/crc_designer_view.py",
     "            and 1 <= target.store_width <= 8",
     "            and False",
     "test_r_tb4_16"),
    ("R-TB4.16/5", "s19_app/tui/crc_designer_view.py",
     '        if run.evaluation.refused:\n            text.append("store — refused (on_gap_conflict=abort)", style=YELLOW)\n            return text',
     '        if run.evaluation.refused:\n            text.append("store — refused (on_gap_conflict=abort)  ○ unmapped", style=YELLOW)\n            return text',
     "test_r_tb4_16"),
    ("R-TB4.16/6", "s19_app/tui/crc_designer_view.py",
     "            stored_span = tuple(\n                mem_map.get(target.output_address + offset)\n                for offset in range(target.store_width)\n            )",
     "            mem_map[target.output_address] = 0\n            stored_span = tuple(\n                mem_map.get(target.output_address + offset)\n                for offset in range(target.store_width)\n            )",
     "test_r_tb4_16"),
]


def main() -> int:
    scratch_root = pathlib.Path(os.environ.get("S19_MUTANT_TMP", os.environ.get("TMPDIR", "/tmp"))) / "mut-inc4"
    scratch_root.mkdir(parents=True, exist_ok=True)

    def run_one(spec: tuple[str, str, str, str, str]) -> tuple[str, str, str]:
        mid, rel, old, new, kexpr = spec
        work = scratch_root / mid.replace("/", "_").replace(".", "_")
        if work.exists():
            shutil.rmtree(work)
        shutil.copytree(REPO / "s19_app", work / "s19_app", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for name in ("tests", "pyproject.toml"):
            os.symlink(REPO / name, work / name)
        target = work / rel
        src = target.read_text(encoding="utf-8")
        if old not in src:
            return (mid, "ANCHOR-MISSING", f"snippet not found in {rel}")
        target.write_text(src.replace(old, new, 1), encoding="utf-8")
        env = dict(os.environ)
        env["PYTHONPATH"] = str(work)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["DISPLAY"] = ""
        env["WAYLAND_DISPLAY"] = ""
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider",
             "tests/test_tui_b4_verify_flows.py", "-k", kexpr],
            cwd=str(work), env=env, capture_output=True, text=True, check=False,
        )
        shutil.rmtree(work, ignore_errors=True)
        tail = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()][-1] if proc.stdout.strip() else f"rc={proc.returncode}"
        status = "KILLED" if proc.returncode != 0 else "SURVIVED"
        return (mid, status, tail)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        results = list(ex.map(run_one, MUTANTS))

    lines = [f"mutant-run: {len(results)} mutant(s)"]
    for mid, st, detail in results:
        lines.append(f"{mid}: {st}")
        lines.append(f"    {detail}")
        lines.append("")
    OUT.write_text("\n".join(lines), encoding="utf-8")
    killed = sum(1 for _, st, _ in results if st == "KILLED")
    print(f"MUTANTS: {killed}/{len(results)} KILLED")
    for mid, st, detail in results:
        if st != "KILLED":
            print(f"  NON-KILL {mid}: {st} ({detail})")
    return 0 if killed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
