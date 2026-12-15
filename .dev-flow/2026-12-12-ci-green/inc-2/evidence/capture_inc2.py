"""Real captures of the inc-2 interface change (CI-green batch, E5): the Δ lines of the Patch Editor's right pane.

Drives the shipped app headless on DEFC (the shipped release generator's `definitions` case) at 120x34 and
saves SVG frames of:
  1. DISPLAY_0001 with the formula 25.5 pending  (R-PE-DEF.26 / .120: the scalar Δ line under the identity)
  2. CURVE_DEF_0002, point 2 set to 1200          (R-PE-BENCH.16.1 / .16.5: cursor-cell line, then the summary)
  3. CURVE_DEF_0002, point 2 set to `nan`         (R-PE-BENCH.16.9, E5 F-17: `Δ cell [2] ✗ refused`)

Run from the repository root with HOME/XDG_* in scratch and DISPLAY empty:
    python .dev-flow/2026-12-12-ci-green/inc-2/evidence/capture_inc2.py <out_dir> <work_dir>
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))

from tests.support.b103_inc9_w import (  # noqa: E402
    CURVE, DISPLAY, apply_tool, open_bench, pick, run, sheet_of, st, wait_for,
)
from tests.support.b103_inc9_w import build_defc  # noqa: E402
from tests.test_ci_green_inc2_g1 import pane_delta_rows, type_formula  # noqa: E402

SIZE = (120, 34)
CURVE_NAME = "CURVE_DEF_0002"


def main(out: Path, work: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    defc = build_defc(work / "defc")

    async def scalar(app, pilot, panel):
        sheet = sheet_of(panel)
        await pick(pilot, sheet, DISPLAY)
        await pilot.pause(0.2)
        await type_formula(pilot, sheet, "25.5")
        await wait_for(pilot, lambda: bool(pane_delta_rows(app, sheet)), "the pane Delta line", 10)
        await pilot.pause(0.3)
        app.save_screenshot("inc2-1-scalar-pending-delta.svg", str(out))

    def bench(operand: str, filename: str):
        async def body(app, pilot, panel):
            sheet = sheet_of(panel)
            await open_bench(pilot, sheet, CURVE_NAME)
            for _ in range(2):
                await pilot.press("right")
                await pilot.pause()
            await wait_for(pilot, lambda: st(sheet, CURVE_NAME).cursor[0] == 2, "the cursor on point 2", 10)
            await apply_tool(pilot, sheet, "s", operand)
            await wait_for(pilot, lambda: len(pane_delta_rows(app, sheet)) >= 2, "the pane Delta lines", 10)
            await pilot.pause(0.3)
            app.save_screenshot(filename, str(out))
        return body

    run(work / "w1", defc, scalar, size=SIZE)
    run(work / "w2", defc, bench("1200", "inc2-2-curve-cursor-and-summary.svg"), size=SIZE)
    run(work / "w3", defc, bench("nan", "inc2-3-curve-refused-nan.svg"), size=SIZE)
    assert CURVE  # the shared curve name the suite uses exists; the frames use CURVE_DEF_0002 as R-PE-DEF.120/3 does


if __name__ == "__main__":
    out_dir, work_dir = Path(sys.argv[1]), Path(sys.argv[2])
    work_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("w1", "w2", "w3"):
        (work_dir / sub).mkdir(exist_ok=True)
    main(out_dir, work_dir)
