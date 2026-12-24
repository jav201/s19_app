"""Auditable behavioral mutant catalog and runner for Batch 4, Increment 5 (R-TB4.17..20)."""
from __future__ import annotations

import concurrent.futures
import os
import pathlib
import shutil
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[4]
OUT = REPO / ".dev-flow/2026-12-17-tui-b4-verify-flows/inc-5/evidence/mutants.txt"

# (mutant_id, rel_path, original_snippet, substituted_snippet, pytest_k_expr)
MUTANTS: list[tuple[str, str, str, str, str]] = [
    ("R-TB4.17/1", "s19_app/tui/flow_screens.py",
     "        return 0 < h < 36",
     "        return False",
     "test_r_tb4_17"),
    ("R-TB4.17/2", "s19_app/tui/flow_screens.py",
     "        return 0 < h < 36",
     "        return True",
     "test_r_tb4_17"),
    ("R-TB4.17/3", "s19_app/tui/flow_screens.py",
     "        narrow_w = 0 < app_w < 100",
     "        narrow_w = False",
     "test_r_tb4_17"),
    ("R-TB4.17/4", "s19_app/tui/flow_screens.py",
     "        if self._narrow:\n            return max(1, cell_len(self.label.plain))",
     "        if False:\n            return max(1, cell_len(self.label.plain))",
     "test_r_tb4_17"),
    ("R-TB4.17/5", "s19_app/tui/flow_screens.py",
     "        compact_h = 0 < app_h < 28",
     "        compact_h = False",
     "test_r_tb4_17"),
    ("R-TB4.17/6", "s19_app/tui/styles.tcss",
     "#flow_panel #flow_ref {\n    max-width: 64;\n}",
     "#flow_panel #flow_ref {\n    max-width: 200;\n}",
     "test_r_tb4_17"),
    ("R-TB4.18/1", "s19_app/tui/flow_screens.py",
     'class FlowPipelineCanvas(Static):\n    """Focusable & clickable Static canvas for ``#flow_pipeline`` block cards (R-BE.4a, R-TB4.18)."""\n\n    can_focus = True',
     'class FlowPipelineCanvas(Static):\n    """Focusable & clickable Static canvas for ``#flow_pipeline`` block cards (R-BE.4a, R-TB4.18)."""\n\n    can_focus = False',
     "test_r_tb4_18"),
    ("R-TB4.18/2", "s19_app/tui/flow_screens.py",
     '        if action == "next":\n            target = 0 if cur is None else min(count - 1, cur + 1)',
     '        if action == "next":\n            target = 0',
     "test_r_tb4_18"),
    ("R-TB4.18/3", "s19_app/tui/flow_screens.py",
     '        elif action == "prev":\n            target = count - 1 if cur is None else max(0, cur - 1)',
     '        elif action == "prev":\n            target = count - 1',
     "test_r_tb4_18"),
    ("R-TB4.18/4", "s19_app/tui/flow_screens.py",
     '        elif action == "last":\n            self._select_block_index(count - 1, scroll_into_view=True)',
     '        elif action == "last":\n            self._select_block_index(0, scroll_into_view=True)',
     "test_r_tb4_18"),
    ("R-TB4.18/5", "s19_app/tui/flow_screens.py",
     '        elif action == "edit":\n            if cur is not None and 0 <= cur < count:\n                self._edit_block()',
     '        elif action == "edit":\n            pass',
     "test_r_tb4_18"),
    ("R-TB4.18/6", "s19_app/tui/flow_screens.py",
     '        elif action == "remove":\n            if cur is not None and 0 <= cur < count:\n                self._remove_block()',
     '        elif action == "remove":\n            self._remove_block()',
     "test_r_tb4_18"),
    ("R-TB4.18/7", "s19_app/tui/flow_screens.py",
     "            if self.app.screen is not self.screen:\n                return False\n        except Exception:\n            return False\n        return all(getattr(anc, \"display\", True) for anc in self.ancestors)",
     "            if False:\n                return False\n        except Exception:\n            return False\n        return all(getattr(anc, \"display\", True) for anc in self.ancestors)",
     "test_r_tb4_18"),
    ("R-TB4.18/8", "s19_app/tui/flow_screens.py",
     "                    elif span[1] > sx + view_w:\n                        scroller.scroll_to(x=max(0, span[1] - view_w), animate=False)",
     "                    elif span[1] > sx + view_w:\n                        pass",
     "test_r_tb4_18"),
    ("R-TB4.18/9", "s19_app/tui/flow_screens.py",
     '        elif action == "first":\n            self._select_block_index(0, scroll_into_view=True)',
     '        elif action == "first":\n            pass',
     "test_r_tb4_18"),
    ("R-TB4.18/10", "s19_app/tui/flow_screens.py",
     '        elif action == "remove":\n            if cur is not None and 0 <= cur < count:\n                self._remove_block()',
     '        elif action == "remove":\n            pass',
     "test_r_tb4_18"),
    ("R-TB4.18/11", "s19_app/tui/flow_screens.py",
     "        if action is None or not self.has_focus or not self._is_interactive():",
     "        if action is None or not self.has_focus:",
     "test_r_tb4_18"),
    ("R-TB4.18/12", "s19_app/tui/flow_screens.py",
     '        if self.region.area <= 0:\n            return False\n        try:\n            if self.app.screen is not self.screen:\n                return False\n        except Exception:\n            return False\n        return all(getattr(anc, "display", True) for anc in self.ancestors)',
     "        return True",
     "test_r_tb4_18"),
    ("R-TB4.19/1", "s19_app/tui/flow_screens.py",
     '    BLOCK_CHECK: ("✓", "CHECK", CYAN, "verifies addresses"),',
     '    BLOCK_CHECK: ("✓", "CHECK", GREEN, "verifies addresses"),',
     "test_r_tb4_19"),
    ("R-TB4.19/2", "s19_app/tui/flow_screens.py",
     '    BLOCK_WRITE_OUT: ("▼", "WRITE-OUT", LBLUE, "writes the image"),',
     '    BLOCK_WRITE_OUT: ("▼", "WRITE-OUT", GREEN, "writes the image"),',
     "test_r_tb4_19"),
    ("R-TB4.19/3", "s19_app/tui/flow_screens.py",
     '_S_MISSING = "bold " + RED',
     '_S_MISSING = "bold " + DGRAY',
     "test_r_tb4_19"),
    ("R-TB4.19/4", "s19_app/tui/flow_screens.py",
     "    return binding is not None and binding.source == A2B_INPUT_FLOW",
     "    return True",
     "test_r_tb4_19"),
    ("R-TB4.19/5", "s19_app/tui/flow_screens.py",
     "    return binding is not None and binding.source == A2B_INPUT_FLOW",
     "    return False",
     "test_r_tb4_19"),
    ("R-TB4.19/6", "s19_app/tui/flow_screens.py",
     '        if t.cell_len > inner:\n            t.truncate(inner, overflow="ellipsis")',
     "        if False:\n            pass",
     "test_r_tb4_19"),
    ("R-TB4.19/7", "s19_app/tui/flow_screens.py",
     '            if multi and slot_w < 11:\n                line.append("miss", style=_S_MISSING)',
     "            if False:\n                pass",
     "test_r_tb4_19"),
    ("R-TB4.20/1", "s19_app/tui/screens.py",
     '        Binding("alt+s", "save", "Save", show=False, priority=True),',
     '        Binding("alt+s", "cancel", "Save", show=False, priority=True),',
     "test_r_tb4_20"),
    ("R-TB4.20/2", "s19_app/tui/screens.py",
     '                    "e.g. fw_app_patched.s19", browse=False,',
     '                    "e.g. fw_app_patched.s19", browse=True,',
     "test_r_tb4_20"),
    ("R-TB4.20/3", "s19_app/tui/screens.py",
     "        narrow = 0 < w < 112",
     "        narrow = False",
     "test_r_tb4_20"),
    ("R-TB4.20/4", "s19_app/tui/screens.py",
     '            f"{glyph} {safe_text(self._block.kind).plain.upper()}",\n            style=role_color,',
     '            f"{glyph} {safe_text(self._block.kind).plain.upper()}",\n            style="",',
     "test_r_tb4_20"),
    ("R-TB4.20/5", "s19_app/tui/screens.py",
     "        try:\n            if self.app.screen is not self:\n                return\n        except Exception:\n            return\n        self._save()",
     "        self._save()",
     "test_r_tb4_20"),
    ("R-TB4.20/6", "s19_app/tui/screens.py",
     '        Binding("alt+s", "save", "Save", show=False, priority=True),',
     '        Binding("alt+s", "save", "Save", show=False, priority=False),',
     "test_r_tb4_20"),
    ("R-TB4.20/7", "s19_app/tui/screens.py",
     "    def on_resize(self) -> None:\n        self._sync_narrow_regime()",
     "    def on_resize(self) -> None:\n        pass",
     "test_r_tb4_20"),
]


def main() -> int:
    scratch_root = pathlib.Path(os.environ.get("S19_MUTANT_TMP", os.environ.get("TMPDIR", "/tmp"))) / "mut-inc5"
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
