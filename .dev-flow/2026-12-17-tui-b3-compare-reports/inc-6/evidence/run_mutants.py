"""Mutation runner for TUI Design 0.8.0 Batch 3, increment 6 (R-TB3.20..23)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]

MUTANTS: list[tuple[str, str, str, str, str]] = [
    (
        "R-TB3.20/1",
        "s19_app/tui/screens_directionb/shared.py",
        "        too_small = (w > 0 and w < self.min_width) or (h > 0 and h < self.min_height)",
        "        too_small = False",
        "test_r_tb3_20_min_size_guard_subminimum_activation_and_deltas",
    ),
    (
        "R-TB3.20/2",
        "s19_app/tui/styles.tcss",
        "#min_size_guard {\n    layer: guard;\n    dock: top;",
        "#min_size_guard {\n    layer: guard;",
        "test_r_tb3_20_min_size_guard_subminimum_activation_and_deltas",
    ),
    (
        "R-TB3.20/3",
        "s19_app/tui/styles.tcss",
        "#min_size_guard .min-size-guard-card {\n    width: 100%;\n    max-width: 72;",
        "#min_size_guard .min-size-guard-card {\n    width: auto;\n    max-width: 72;",
        "test_r_tb3_20_min_size_guard_subminimum_activation_and_deltas",
    ),
    (
        "R-TB3.20/4",
        "s19_app/tui/screens_directionb/shared.py",
        '                parts.append(f"+{dw} {\'col\' if dw == 1 else \'cols\'}")',
        '                parts.append("+0 cols")',
        "test_r_tb3_20_min_size_guard_subminimum_activation_and_deltas",
    ),
    (
        "R-TB3.21/1",
        "s19_app/tui/screens_directionb/shared.py",
        "        too_small = (w > 0 and w < self.min_width) or (h > 0 and h < self.min_height)",
        "        too_small = (w > 0 and w <= self.min_width) or (h > 0 and h < self.min_height)",
        "test_r_tb3_21_min_size_guard_deactivation_expansion_and_state_preservation",
    ),
    (
        "R-TB3.21/2",
        "s19_app/tui/screens_directionb/shared.py",
        "        too_small = (w > 0 and w < self.min_width) or (h > 0 and h < self.min_height)",
        "        too_small = (w > 0 and w < self.min_width) or (h > 0 and h < self.min_height) or w > 240",
        "test_r_tb3_21_min_size_guard_deactivation_expansion_and_state_preservation",
    ),
    (
        "R-TB3.21/3",
        "s19_app/tui/app/navigation.py",
        "        self._sync_min_size_guard(event.size.width, event.size.height)",
        "        pass",
        "test_r_tb3_21_min_size_guard_deactivation_expansion_and_state_preservation",
    ),
    (
        "R-TB3.22/1",
        "s19_app/tui/app/navigation.py",
        '        for rh in self.query("#screen_reports_hub"):\n            if not rh.has_class("hidden"):\n                return "reports_hub"',
        '        for rh in self.query("#screen_reports_hub"):\n            if not rh.has_class("hidden"):\n                return "reports"',
        "test_r_tb3_22_reports_hub_help_wiring_and_full_cal_landing_focus",
    ),
    (
        "R-TB3.22/2",
        "s19_app/tui/app/core.py",
        '                WindowSection(\n                    "reports_hub",\n                    ReportHubPanel(),',
        '                WindowSection(\n                    "reports",\n                    ReportHubPanel(),',
        "test_r_tb3_22_reports_hub_help_wiring_and_full_cal_landing_focus",
    ),
    (
        "R-TB3.22/3",
        "s19_app/tui/app/core.py",
        '        if getattr(event, "mode", None) == "full_cal":\n            self.call_after_refresh(self._land_full_cal_focus)',
        "        pass",
        "test_r_tb3_22_reports_hub_help_wiring_and_full_cal_landing_focus",
    ),
    (
        "R-TB3.22/4",
        "s19_app/tui/app/navigation.py",
        '        if panel_selector == "#full_cal_compare_panel":',
        "        if False:",
        "test_r_tb3_22_reports_hub_help_wiring_and_full_cal_landing_focus",
    ),
    (
        "R-TB3.23/1",
        "s19_app/tui/styles.tcss",
        "EmptyStatePanel {\n    width: 100%;\n    height: auto;\n    border: round $rule;\n    background: $bg-panel;\n    color: $fg-base;\n    padding: 1 2;\n    margin: 1 2;\n}",
        "/* mutated: framed EmptyStatePanel base dropped */",
        "test_r_tb3_23_contextual_empty_state_card_and_zero_hex",
    ),
    (
        "R-TB3.23/2",
        "s19_app/tui/screens_directionb/shared.py",
        "                        Text(label),",
        "                        label,",
        "test_r_tb3_23_contextual_empty_state_card_and_zero_hex",
    ),
    (
        "R-TB3.23/3",
        "s19_app/tui/screens_directionb/shared.py",
        '        elif event.button.has_class("empty-cta-custom"):\n            event.stop()\n            self.post_message(self.ActionSelected(str(event.button.name or "")))',
        '        elif event.button.has_class("empty-cta-custom"):\n            event.stop()',
        "test_r_tb3_23_contextual_empty_state_card_and_zero_hex",
    ),
    (
        "R-TB3.23/4",
        "s19_app/tui/styles.tcss",
        "#min_size_guard #min_size_guard_title {\n    color: $warn;",
        "#min_size_guard #min_size_guard_title {\n    color: #f6b26b;",
        "test_r_tb3_23_contextual_empty_state_card_and_zero_hex",
    ),
    (
        "R-TB3.23/5",
        "s19_app/tui/screens_directionb/shared.py",
        '    return "".join(\n        ch for ch in cleaned if not (ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F)\n    )',
        "    return cleaned",
        "test_r_tb3_23_contextual_empty_state_card_and_zero_hex",
    ),
    (
        "R-TB3.23/6",
        "s19_app/tui/screens_directionb/shared.py",
        '_ANSI_OSC_RE = re.compile(r"(?:\\x1b\\]|\\x9d)[^\\x07\\x1b\\x9c]*(?:\\x07|\\x1b\\\\|\\x9c)")',
        '_ANSI_OSC_RE = re.compile(r"\\x1b\\][^\\x07\\x1b]*(?:\\x07|\\x1b\\\\)")',
        "test_r_tb3_23_contextual_empty_state_card_and_zero_hex",
    ),
    (
        "R-TB3.23/7",
        "s19_app/tui/screens_directionb/shared.py",
        '        elif event.button.has_class("empty-cta-custom"):\n            event.stop()\n            self.post_message(self.ActionSelected(str(event.button.name or "")))',
        '        elif event.button.has_class("empty-cta-custom"):\n            self.post_message(self.ActionSelected(str(event.button.name or "")))',
        "test_r_tb3_23_contextual_empty_state_card_and_zero_hex",
    ),
]


def _run_one(work: Path, rel_path: str, old: str, new: str, node: str) -> tuple[str, str]:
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
                f"{work / 'tests' / 'test_tui_b3_compare_reports.py'}::{node}",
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
        combined = proc.stdout + "\n" + proc.stderr
        if (
            "E   ModuleNotFoundError:" in combined
            or "E   ImportError:" in combined
            or "INTERNALERROR>" in combined
        ):
            return "ERROR", summary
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
    mut_tmp = os.environ.get("S19_MUTANT_TMP") or None
    if mut_tmp:
        Path(mut_tmp).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="b3_inc6_mut_", dir=mut_tmp) as tmp_str:
        work = Path(tmp_str) / "repo"
        work.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            REPO / "s19_app",
            work / "s19_app",
            ignore=shutil.ignore_patterns("__pycache__"),
        )
        (work / "tests").mkdir(parents=True, exist_ok=True)
        if (REPO / "tests" / "support").is_dir():
            shutil.copytree(
                REPO / "tests" / "support",
                work / "tests" / "support",
                ignore=shutil.ignore_patterns("__pycache__"),
            )
        for rel in (
            "pyproject.toml",
            "tests/__init__.py",
            "tests/conftest.py",
            "tests/test_tui_b3_compare_reports.py",
        ):
            src_f = REPO / rel
            if src_f.is_file():
                shutil.copy2(src_f, work / rel)
        for name, rel_path, old, new, node in MUTANTS:
            verdict, detail = _run_one(work, rel_path, old, new, node)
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
