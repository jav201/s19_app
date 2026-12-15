"""Real captures of the inc-3 interface change (CI-green batch, E5).

Drives the shipped app headless and saves SVG frames of:
  1. Flow Builder with its panel focused   (R-U1.24/.25: reserved column, accent)
  2. Flow Builder with focus elsewhere     (R-U1.26: same column, rule colour)
  3. Flow Execution, no project, hovering the dimmed folder entry (R-CHIP-001.4 tooltip)
  4. Flow Execution, no project, after a click on the entry (R-CHIP-001.16 toast)
  5. Patch, no project, after a click: the common patches/ home opens (R-CHIP-001.17/.18)

Run from the repository root with HOME/XDG_* in scratch and DISPLAY empty:
    python .dev-flow/2026-12-12-ci-green/inc-3/evidence/capture_inc3.py <out_dir> <work_dir>
subprocess.Popen is replaced by a recorder so no file manager can start.
"""
from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path.cwd()))

from s19_app.tui.app import S19TuiApp  # noqa: E402
from tests.ci_green_inc3_probes import settle, show_window  # noqa: E402
from tests.support.timing import wait_until  # noqa: E402

SIZE = (120, 34)


class _NoPopen:
    def __init__(self, *args, **kwargs) -> None:
        print("Popen refused in capture:", args[:1], file=sys.stderr)


async def _frames(out: Path, work: Path) -> None:
    app = S19TuiApp(base_dir=work)
    async with app.run_test(size=SIZE, tooltips=True, notifications=True) as pilot:
        await settle(pilot)
        await show_window(app, pilot, "flow")
        panel = app.query_one("#flow_panel")
        app.set_focus(panel)
        await settle(pilot, 4)
        app.save_screenshot("inc3-1-flow-focused.svg", str(out))
        app.set_focus(None)
        await settle(pilot, 4)
        app.save_screenshot("inc3-2-flow-unfocused.svg", str(out))

        await show_window(app, pilot, "flow_execution")
        await pilot.hover("#n1_folder")
        await wait_until(pilot, lambda: _tooltip_shown(app), "no tooltip on #n1_folder", timeout=5.0)
        await settle(pilot, 2)
        app.save_screenshot("inc3-3-folder-no-project-tooltip.svg", str(out))
        await pilot.click("#n1_folder")
        await wait_until(pilot, lambda: _toast_count(app) > 0, "no toast after the click", timeout=5.0)
        await settle(pilot, 6)
        app.save_screenshot("inc3-4-folder-no-project-toast.svg", str(out))

        await show_window(app, pilot, "patch")
        await pilot.click("#n1_folder")
        await settle(pilot, 6)
        app.save_screenshot("inc3-5-folder-patch-common-home.svg", str(out))


def _toast_count(app) -> int:
    from textual.widgets._toast import Toast

    return sum(1 for t in app.screen.query(Toast) if t.region.width > 0)


def _tooltip_shown(app) -> bool:
    from textual.widgets._tooltip import Tooltip

    try:
        tip = app.screen.get_child_by_type(Tooltip)
    except Exception:
        return False
    return bool(tip.display) and tip.region.width > 0


def main() -> None:
    out, work = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    subprocess.Popen = _NoPopen  # type: ignore[assignment]
    asyncio.run(_frames(out, work))
    for f in sorted(out.glob("inc3-*.svg")):
        print(f.name, f.stat().st_size)


if __name__ == "__main__":
    main()
