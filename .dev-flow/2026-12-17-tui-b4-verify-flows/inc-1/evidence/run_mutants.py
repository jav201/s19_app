"""Mutation runner for TUI Design 0.8.0 Batch 4, increment 1 (R-TB4.1..4)."""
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
        "R-TB4.1/1",
        "s19_app/tui/insight_style.py",
        'SJE_FILL = "#8b94a8"',
        'SJE_FILL = "#6b7280"',
        "test_r_tb4_1_python_hex_centralization_and_aa_contrast",
    ),
    (
        "R-TB4.1/2",
        "s19_app/tui/insight_style.py",
        'SJE_CTX = "#6b7fa8"',
        'SJE_CTX = "#46557a"',
        "test_r_tb4_1_python_hex_centralization_and_aa_contrast",
    ),
    (
        "R-TB4.1/3",
        "s19_app/tui/styles.tcss",
        "SelectCurrent .arrow {\n    color: $text-muted;\n}",
        "/* mutated: SelectCurrent .arrow override dropped */",
        "test_r_tb4_1_python_hex_centralization_and_aa_contrast",
    ),
    (
        "R-TB4.1/4",
        "s19_app/tui/flow_screens.py",
        'BLOCK_PATCH: ("▣", "PATCH", PATCH_TEAL, "applies a change doc"),',
        'BLOCK_PATCH: ("▣", "PATCH", "#56e0d6", "applies a change doc"),',
        "test_r_tb4_1_python_hex_centralization_and_aa_contrast",
    ),
    (
        "R-TB4.2/1",
        "s19_app/tui/segment_split_view.py",
        "    last_end = (mpos + len(mid)) if drew_mid else len(left)\n    if rpos > last_end + 1:",
        "    if rpos > max(len(left), mpos + len(mid)) + 1:",
        "test_r_tb4_2_sje_ruler_and_shared_scale_gantt",
    ),
    (
        "R-TB4.2/2",
        "s19_app/tui/segment_split_view.py",
        "            if lead > 0:\n                projected.append(Block(\"ctx\", lead))",
        "            if False:\n                projected.append(Block(\"ctx\", lead))",
        "test_r_tb4_2_sje_ruler_and_shared_scale_gantt",
    ),
    (
        "R-TB4.2/3",
        "s19_app/tui/segment_split_view.py",
        "            if trail > 0:\n                projected.append(Block(\"ctx\", trail))",
        "            if False:\n                projected.append(Block(\"ctx\", trail))",
        "test_r_tb4_2_sje_ruler_and_shared_scale_gantt",
    ),
    (
        "R-TB4.2/4",
        "s19_app/tui/segment_split_view.py",
        "            if rem >= len(_GANTT_EMPTY_FULL):",
        "            if width >= 48:",
        "test_r_tb4_2_sje_ruler_and_shared_scale_gantt",
    ),
    (
        "R-TB4.3/1",
        "s19_app/tui/segment_split_view.py",
        "class _ChipRow(Static):\n    \"\"\"Interactive keyboard-focusable and clickable SJE setting chip strip (R-TB4.3).\n\n    Subclasses ``Static`` so standing ``query_one(..., Static)`` selectors and\n    exact chassis DOM order stay intact while making every setting row directly\n    discoverable and operable via Tab + Enter/Space or mouse click. Obeys the\n    ``SR2-1`` / ``R-SEG-OPEN.7`` hidden-window guard strictly.\n    \"\"\"\n\n    can_focus = True",
        "class _ChipRow(Static):\n    can_focus = False",
        "test_r_tb4_3_sje_focusable_interactive_chips",
    ),
    (
        "R-TB4.3/2",
        "s19_app/tui/segment_split_view.py",
        "    def on_key(self, event: events.Key) -> None:\n        win = self._host_window()\n        if win is None or win.has_class(\"hidden\"):\n            return",
        "    def on_key(self, event: events.Key) -> None:\n        win = self._host_window()\n        if win is None:\n            return",
        "test_r_tb4_3_sje_focusable_interactive_chips",
    ),
    (
        "R-TB4.3/3",
        "s19_app/tui/segment_split_view.py",
        '                    tail_zone=("[p]", "action_cycle_pad"),',
        "                    tail_zone=None,",
        "test_r_tb4_3_sje_focusable_interactive_chips",
    ),
    (
        "R-TB4.3/4",
        "s19_app/tui/segment_split_view.py",
        '    def on_click(self, event: events.Click) -> None:\n        win = self._host_window()\n        if win is None or win.has_class("hidden"):\n            return',
        '    def on_click(self, event: events.Click) -> None:\n        win = self._host_window()\n        if win is None:\n            return',
        "test_r_tb4_3_sje_focusable_interactive_chips",
    ),
    (
        "R-TB4.3/5",
        "s19_app/tui/segment_split_view.py",
        '            if pos >= 0 and x >= pos:\n                self._invoke(zone_action)\n                return\n        self._invoke(self._action_name)',
        '            if pos >= 0 and x >= pos:\n                self._invoke(zone_action)\n                return',
        "test_r_tb4_3_sje_focusable_interactive_chips",
    ),
    (
        "R-TB4.4/1",
        "s19_app/tui/styles.tcss",
        "#sje_stats {\n    padding: 1 1 0 1;\n}",
        "#sje_stats {\n    padding-top: 1;\n}",
        "test_r_tb4_4_sje_padding_narrow_summary_and_xwide",
    ),
    (
        "R-TB4.4/2",
        "s19_app/tui/styles.tcss",
        "#screen_split_join.narrow #sje_summary {\n    display: block;\n    margin-top: 0;\n    max-height: 1;\n}",
        "#screen_split_join.narrow #sje_summary {\n    display: none;\n}",
        "test_r_tb4_4_sje_padding_narrow_summary_and_xwide",
    ),
    (
        "R-TB4.4/3",
        "s19_app/tui/segment_split_view.py",
        '        self.set_class(width >= XWIDE_WIDTH_MIN, "-xwide")',
        '        self.set_class(False, "-xwide")',
        "test_r_tb4_4_sje_padding_narrow_summary_and_xwide",
    ),
    (
        "R-TB4.4/4",
        "s19_app/tui/segment_split_view.py",
        "XWIDE_WIDTH_MIN = 170",
        "XWIDE_WIDTH_MIN = 150",
        "test_r_tb4_4_sje_padding_narrow_summary_and_xwide",
    ),
    (
        "R-TB4.4/5",
        "s19_app/tui/segment_split_view.py",
        "        if now != was:\n            self.call_after_refresh(self._sync)",
        "        pass",
        "test_r_tb4_4_sje_padding_narrow_summary_and_xwide",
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
                f"{work / 'tests' / 'test_tui_b4_verify_flows.py'}::{node}",
            ],
            cwd=str(work),
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        combined = proc.stdout + "\n" + proc.stderr
        tail = [ln for ln in combined.splitlines() if ln.strip()]
        summary = tail[-1] if tail else ""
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
    with tempfile.TemporaryDirectory(prefix="b4_inc1_mut_", dir=mut_tmp) as tmp_str:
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
            "tests/test_tui_b4_verify_flows.py",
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
    raise SystemExit(main())
