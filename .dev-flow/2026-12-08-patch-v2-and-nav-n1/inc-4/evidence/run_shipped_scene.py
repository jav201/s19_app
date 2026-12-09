"""Run the REAL shipped S19TuiApp (zero monkeypatches) on case08 for real GNOME VTE capture."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

from textual.widgets import Input

REPO_ROOT = Path(__file__).resolve().parents[4]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from s19_app.tui.app import S19TuiApp  # noqa: E402
from s19_app.tui.definition_bench import apply_tool, bench_grid  # noqa: E402
from s19_app.tui.screens_directionb.patch_editor.bench_sheet import ArrayBenchSheet  # noqa: E402

CASE_DIR = REPO_ROOT / "prototypes" / "b103_ux" / "case08"
S19_PATH = CASE_DIR / "firmware.s19"
A2L_PATH = REPO_ROOT / "prototypes" / "patch_editor_revamp_proto" / "case08_clean.a2l"

SCENE = os.environ.get("SHIPPED_SCENE", "value")
READY_FILE = Path(os.environ["SHIPPED_READY"])


class _ShippedCaptureApp(S19TuiApp):
    """Thin launcher that loads case08 into the REAL unmodified S19TuiApp and signals READY."""

    CSS_PATH = str(REPO_ROOT / "s19_app" / "tui" / "styles.tcss")

    def on_mount(self) -> None:
        super().on_mount()
        self.set_timer(0.6, self._load_case08)

    def _load_case08(self) -> None:
        self._load_path_from_user_input(str(A2L_PATH))
        self.set_timer(1.2, self._load_s19)

    def _load_s19(self) -> None:
        self._load_path_from_user_input(str(S19_PATH))
        self.set_timer(0.5, self._wait_for_s19)

    def _wait_for_s19(self) -> None:
        cur = getattr(self, "current_file", None)
        if cur is None or not getattr(cur, "mem_map", None):
            self.set_timer(0.4, self._wait_for_s19)
            return
        self._sync_top_menu()
        if SCENE == "workspace":
            self.set_timer(0.5, self._signal_ready)
            return
        self._enter_scene()

    def _enter_scene(self) -> None:
        self.action_show_screen("patch")
        self.set_timer(0.6, self._configure_scene)

    def _configure_scene(self) -> None:
        sheet = self.query_one("#patch_sheet", ArrayBenchSheet)
        if SCENE == "value":
            self._select_name(sheet, "VALUE_0002", self._edit_value)
        elif SCENE == "ascii":
            self._select_name(sheet, "ASCII_0001", self._edit_ascii)
        elif SCENE == "map":
            self._select_name(sheet, "MAP_0001", self._wait_map_decode)
        elif SCENE == "dropdown":
            self._select_name(sheet, "VALUE_0002", self._open_dropdown)

    def _select_name(self, sheet: ArrayBenchSheet, name: str, nxt) -> None:
        filt = self.query_one("#patch_param_filter", Input)
        filt.value = name
        self.set_timer(0.45, lambda: self._pick_first(sheet, name, nxt))

    def _pick_first(self, sheet: ArrayBenchSheet, name: str, nxt) -> None:
        for i, r in enumerate(sheet.rows):
            if r.name == name:
                sheet._select(i)
                break
        self.set_timer(0.45, nxt)

    def _wait_map_decode(self) -> None:
        sheet = self.query_one("#patch_sheet", ArrayBenchSheet)
        row = sheet._row()
        st = sheet.states.get(row.name) if row is not None else None
        if st is None or st.values is None:
            self.set_timer(0.3, self._wait_map_decode)
            return
        self._edit_map()

    def _edit_value(self) -> None:
        sheet = self.query_one("#patch_sheet", ArrayBenchSheet)
        hex_inp = sheet.query_one("#v2_inp_hex", Input)
        hex_inp.focus()
        hex_inp.value = "B8 88"
        self.set_timer(0.5, self._signal_ready)

    def _edit_ascii(self) -> None:
        sheet = self.query_one("#patch_sheet", ArrayBenchSheet)
        utf_inp = sheet.query_one("#v2_inp_utf", Input)
        utf_inp.focus()
        utf_inp.value = "SERIAL=V2N1"
        self.set_timer(0.5, self._signal_ready)

    def _edit_map(self) -> None:
        sheet = self.query_one("#patch_sheet", ArrayBenchSheet)
        row = sheet._row()
        if row is not None:
            st = sheet._state_for(row.name)
            if st.values is not None:
                from dataclasses import replace
                st2 = replace(st, focus=True, cursor=(5, 3), anchor=(3, 2), tool="d")
                st3 = apply_tool(row.definition, st2, bench_grid(row.definition), st2.values, "600")
                sheet._edit_changed(row.name, st2, st3)
        self.set_timer(0.8, self._signal_ready)

    def _open_dropdown(self) -> None:
        self._toggle_top_menu_group("calibrate")
        self.set_timer(0.5, self._signal_ready)

    def _signal_ready(self) -> None:
        READY_FILE.write_text("ready\n", encoding="utf-8")


if __name__ == "__main__":
    tmp = Path(tempfile.mkdtemp(prefix="s19_shipped_vte_"))
    _ShippedCaptureApp(base_dir=tmp).run()
