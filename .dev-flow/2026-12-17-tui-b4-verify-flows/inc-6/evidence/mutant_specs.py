"""Auditable behavioral mutant catalog and runner for Batch 4, Increment 6 (R-TB4.21..24)."""
from __future__ import annotations

import concurrent.futures
import os
import pathlib
import shutil
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[4]
OUT = REPO / ".dev-flow/2026-12-17-tui-b4-verify-flows/inc-6/evidence/mutants.txt"

# (mutant_id, rel_path, original_snippet, substituted_snippet, pytest_k_expr)
MUTANTS: list[tuple[str, str, str, str, str]] = [
    ("R-TB4.21/1", "s19_app/tui/flow_screens.py",
     "    BLANK = True\n\n    def compose(self) -> ComposeResult:\n        yield Static(\"\", id=\"fx_required_text\"",
     "    BLANK = False\n\n    def compose(self) -> ComposeResult:\n        yield Static(\"\", id=\"fx_required_text\"",
     "test_r_tb4_21"),
    ("R-TB4.21/2", "s19_app/tui/flow_screens.py",
     '        yield FlowChip("Confirm: #1 (c)", id="fx_dock_confirm", classes="fx-dock-confirm")',
     '        yield FlowChip("Confirm: #1 (c)", id="fx_dock_confirm", variant="primary", classes="fx-dock-confirm")',
     "test_r_tb4_21"),
    ("R-TB4.21/3", "s19_app/tui/flow_screens.py",
     '        dock_btn.label = f"Confirm: #{lane_index + 1} (c)"',
     '        dock_btn.label = "Confirm"',
     "test_r_tb4_21"),
    ("R-TB4.21/4", "s19_app/tui/flow_screens.py",
     '        elif button_id == "fx_dock_confirm":\n            if self._attention is not None:\n                self._post_confirm(self._attention)',
     '        elif button_id == "fx_dock_confirm":\n            pass',
     "test_r_tb4_21"),
    ("R-TB4.21/5", "s19_app/tui/flow_screens.py",
     '        for dock in self.query("#fx_dock_confirm"):\n            controls.append(dock)',
     "        pass",
     "test_r_tb4_21"),
    ("R-TB4.21/6", "s19_app/tui/flow_screens.py",
     '        for dock in self.query("#fx_dock_confirm"):\n            dock.disabled = False',
     "        pass",
     "test_r_tb4_21"),
    ("R-TB4.22/1", "s19_app/tui/flow_screens.py",
     '        if tracker.cell_len:\n            text.append(" · ", style=_S_DIM)\n            text.append_text(tracker)',
     "        if False:\n            pass",
     "test_r_tb4_22"),
    ("R-TB4.22/2", "s19_app/tui/flow_screens.py",
     '        if st == BLOCK_STATUS_WAITING:\n            return (mark, "bold " + _S_WAIT)',
     '        if False:\n            return (mark, "bold " + _S_WAIT)',
     "test_r_tb4_22"),
    ("R-TB4.22/3", "s19_app/tui/flow_screens.py",
     "    if n > 16:",
     "    if False:",
     "test_r_tb4_22"),
    ("R-TB4.22/4", "s19_app/tui/flow_screens.py",
     "        dashed = (not compact) and n <= 8",
     "        dashed = True",
     "test_r_tb4_22"),
    ("R-TB4.22/5", "s19_app/tui/flow_screens.py",
     "            if fixed_len + cell_len(chain_name) > avail:",
     "            if False:",
     "test_r_tb4_22"),
    ("R-TB4.22/6", "s19_app/tui/flow_screens.py",
     "        if avail <= 8 or text.cell_len < avail - 2:",
     "        if True:",
     "test_r_tb4_22"),
    ("R-TB4.23/1", "s19_app/tui/styles.tcss",
     "#fx_panel #fx_set_name {\n    max-width: 36;\n}",
     "#fx_panel #fx_set_name {\n    max-width: 180;\n}",
     "test_r_tb4_23"),
    ("R-TB4.23/2", "s19_app/tui/styles.tcss",
     "#fx_panel #fx_set_select {\n    height: 1;\n    max-height: 1;\n}\n\n#fx_panel #fx_set_select > SelectCurrent {\n    height: 1;\n    border: none;\n    padding: 0 1;\n}",
     "#fx_panel #fx_set_select {\n    height: 3;\n    max-height: 3;\n}\n\n#fx_panel #fx_set_select > SelectCurrent {\n    height: 3;\n    border: tall $rule;\n    padding: 0 1;\n}",
     "test_r_tb4_23"),
    ("R-TB4.23/3", "s19_app/tui/styles.tcss",
     "#fx_panel #fx_set_select > SelectCurrent > Static#label {\n    height: 1;\n    text-wrap: nowrap;\n    text-overflow: ellipsis;\n}",
     "#fx_panel #fx_set_select > SelectCurrent > Static#label {\n    height: auto;\n}",
     "test_r_tb4_23"),
    ("R-TB4.23/4", "s19_app/tui/flow_screens.py",
     '        options = [(safe_text(f"flowsets/{stem}.json"), stem) for stem in stems]',
     '        options = [(f"flowsets/{stem}.json", stem) for stem in stems]',
     "test_r_tb4_23"),
    ("R-TB4.23/5", "s19_app/tui/styles.tcss",
     "#fx_panel #fx_required {\n    height: 1;\n    padding: 0 1;\n}",
     "#fx_required {\n    height: 1;\n    padding: 0 1;\n}",
     "test_r_tb4_23"),
    ("R-TB4.24/1", "s19_app/tui/app/flow.py",
     "                    result = await asyncio.to_thread(\n                        run_flow,\n                        flow_obj,\n                        FlowContext(project_dir=project_dir, auto_report=True),\n                    )",
     "                    result = run_flow(flow_obj, FlowContext(project_dir=project_dir, auto_report=True))",
     "test_r_tb4_24_off_thread_workers_responsiveness_and_busy"),
    ("R-TB4.24/2", "s19_app/tui/app/flow.py",
     "                    record = await asyncio.to_thread(\n                        run_chain_set,\n                        chains,\n                        FlowContext(project_dir=project_dir, auto_report=True),\n                        mode=run_mode,\n                        set_name=set_name,\n                        **extra_kwargs,\n                    )",
     "                    record = run_chain_set(chains, FlowContext(project_dir=project_dir, auto_report=True), mode=run_mode, set_name=set_name, **extra_kwargs)",
     "test_r_tb4_24_off_thread_workers_responsiveness_and_busy"),
    ("R-TB4.24/3", "s19_app/tui/app/core.py",
     "                    record = await asyncio.to_thread(\n                        run_chain_set,\n                        chains,\n                        ctx,\n                        mode=CHAIN_RUN_CONFIRM_RERUN,\n                        set_name=set_name,\n                    )",
     "                    record = run_chain_set(chains, ctx, mode=CHAIN_RUN_CONFIRM_RERUN, set_name=set_name)",
     "test_r_tb4_24_worker_exclusion_stale_discard_and_recovery"),
    ("R-TB4.24/4", "s19_app/tui/app/flow.py",
     '            if self.query_one("#fx_panel", FlowExecutionPanel).is_busy:\n                self.set_status("Another flow run is in progress - wait for it to finish.")\n                return',
     "            if False:\n                return",
     "test_r_tb4_24_worker_exclusion_stale_discard_and_recovery"),
    ("R-TB4.24/5", "s19_app/tui/app/flow.py",
     "        if panel.is_busy:\n            return",
     "        if False:\n            return",
     "test_r_tb4_24_worker_exclusion_stale_discard_and_recovery"),
    ("R-TB4.24/6", "s19_app/tui/app/flow.py",
     "                if (\n                    not panel.is_mounted\n                    or panel.run_seq != seq\n                    or self._active_project_dir() != project_dir\n                ):\n                    if panel.is_mounted and panel.run_seq == seq:\n                        panel.end_run_busy()\n                    return",
     "                if False:\n                    return",
     "test_r_tb4_24_worker_exclusion_stale_discard_and_recovery"),
    ("R-TB4.24/7", "s19_app/tui/app/core.py",
     "                if (\n                    not panel.is_mounted\n                    or panel.run_seq != seq\n                    or panel.lanes_version != lanes_ver\n                    or self._active_project_dir() != project_dir\n                ):",
     "                if False:",
     "test_r_tb4_24_worker_exclusion_stale_discard_and_recovery"),
    ("R-TB4.24/8", "s19_app/tui/flow_screens.py",
     "    def _tick_run_busy(self) -> None:\n        if not self.is_mounted or not self._busy_active or self._busy_started is None:\n            self._end_run_busy()\n            return\n        self._paint_busy_log()",
     "    def _tick_run_busy(self) -> None:\n        self.query_one(\"#fx_log\", Static).update(Text(\"STALE TICK\", style=_S_DIM))",
     "test_r_tb4_24_worker_exclusion_stale_discard_and_recovery"),
    ("R-TB4.24/9", "s19_app/tui/flow_screens.py",
     '        busy_line = Text(f"{self._busy_label} · {elapsed}", style=_S_DIM)\n        lines = list(self._log) + [busy_line]',
     '        busy_line = Text(f"{self._busy_label} · {elapsed}", style=_S_DIM)\n        self._log.append(busy_line)\n        lines = list(self._log)',
     "test_r_tb4_24_off_thread_workers_responsiveness_and_busy"),
    ("R-TB4.24/10", "s19_app/tui/flow_screens.py",
     '                classes="flow-busy-line",',
     '                classes="flow-banner",',
     "test_r_tb4_24_off_thread_workers_responsiveness_and_busy"),
    ("R-TB4.24/11", "s19_app/tui/flow_screens.py",
     "        self._busy_label = clip_head(safe_text(label).plain, 48)",
     "        self._busy_label = label",
     "test_r_tb4_24_off_thread_workers_responsiveness_and_busy"),
    ("R-TB4.24/12", "s19_app/tui/app/flow.py",
     "                        panel.render_result(\n                            FlowRunResult(\n                                status=FLOW_STATUS_ERROR,\n                                diagnostics=[fx_run_error_line(exc)],\n                            )\n                        )",
     "                        self._last_flow_run = FlowRunResult(\n                            status=FLOW_STATUS_ERROR,\n                            diagnostics=[fx_run_error_line(exc)],\n                        )\n                        panel.render_result(self._last_flow_run)",
     "test_r_tb4_24_worker_exclusion_stale_discard_and_recovery"),
    ("R-TB4.24/13", "s19_app/tui/app/core.py",
     '            if self.query_one("#flow_panel", FlowBuilderPanel).is_running:\n                panel.render_confirm_error(\n                    lane_index,\n                    "another flow run is in progress - wait for it to finish",\n                )\n                return',
     "            if False:\n                return",
     "test_r_tb4_24_worker_exclusion_stale_discard_and_recovery"),
    ("R-TB4.24/14", "s19_app/tui/app/core.py",
     '                panel.render_confirm_error(\n                    lane_index,\n                    "another flow run is in progress - wait for it to finish",\n                )',
     "                panel.cancel_stale_run()",
     "test_r_tb4_24_worker_exclusion_stale_discard_and_recovery"),
    ("R-TB4.24/15", "s19_app/tui/flow_screens.py",
     "        if self._worker_live:\n            return",
     "        if False:\n            return",
     "test_r_tb4_24_worker_exclusion_stale_discard_and_recovery"),
    ("R-TB4.24/16", "s19_app/tui/flow_screens.py",
     "        if busy is not None and busy.is_mounted:\n            busy.remove()",
     "        pass",
     "test_r_tb4_24_worker_exclusion_stale_discard_and_recovery"),
]


def main() -> int:
    scratch_root = pathlib.Path(os.environ.get("S19_MUTANT_TMP", os.environ.get("TMPDIR", "/tmp"))) / "mut-inc6"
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
