"""Capture real GNOME VTE truecolor PNGs of the live S19 Inspector plugin inside FolioApp.

Renders real ``FolioApp`` wired with the real ``s19_app.folio_plugin.create_plugin()``
entry point across 6 live states at wide (150x44) and laptop (120x34) terminal sizes
on both dark (``corgi``) and light (``ledger``) host themes:
  1. folio_dossier (150x44): FolioApp Workbench Dossier preview + [I] Inspect chip
  2. inspector_dark (150x44): S19InspectorScreen with Heatmap, Query List + Cheat Strip,
     Master Hit Table, Live Hit Lens, and Stacked Nearby Cards with decoded A2L values
  3. inspector_dark (120x34): S19InspectorScreen at laptop width
  4. inspector_light (150x44): S19InspectorScreen themed via host ``ledger`` light palette
  5. notation_guide (150x44): NotationGuideModal floating over S19InspectorScreen
  6. a2l_picker (150x44): A2LPickerModal floating over S19InspectorScreen
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[4]
OUT_DIR = Path(__file__).resolve().parent / "captures"
PY_BIN = os.environ.get("S19_CAPTURE_PY", sys.executable)


def _srec_line(rec_type: str, addr_hex: str, payload: bytes) -> str:
    body = bytes.fromhex(addr_hex) + payload
    count = len(body) + 1
    checksum = (~(count + sum(body))) & 0xFF
    return f"{rec_type}{count:02X}{body.hex().upper()}{checksum:02X}"


def _build_demo_workspace(base: Path) -> Path:
    proj = base / "EV_ECU_RELEASE_V42"
    (proj / "docs").mkdir(parents=True, exist_ok=True)

    # Checksum-valid S19 with 3 regions + 1 deliberate overlap at 0x08080000
    s19_lines = [
        _srec_line("S0", "0000", b"EV_ECU_V42.s19"),
        _srec_line("S3", "08000000", b"PN612599_V42\x00\x00\x00\x00"),
        _srec_line("S3", "08000010", b"INV_TORQUE_MAP\x00\x00"),
        _srec_line("S3", "08000020", b"BOOT_REV_2026\x00\x00\x00"),
        # Calibration block at 0x08040000:
        # 0x08040000..03: 1A 07 20 00 (magic header)
        # 0x08040004..05: 0x0320 LE -> 0x20, 0x03 = 800 raw -> 400.0 rpm (in limits)
        # 0x08040006..07: 0x0258 LE -> 0x58, 0x02 = 600 raw -> 600.0 Nm (out of 0..500 limits)
        _srec_line(
            "S3",
            "08040000",
            bytes.fromhex("1A07200020035802420001007F00AA55"),
        ),
        # Overlapping diagnostic block at 0x08080000
        _srec_line("S3", "08080000", b"DIAG_OVL_BLK_01\x00"),
        _srec_line("S3", "08080004", b"OVLP"),
        _srec_line("S7", "08000000", b""),
    ]
    (proj / "ecu_main_v42.s19").write_text("\n".join(s19_lines) + "\n", encoding="utf-8")

    # Accompanying regular sibling A2L matching ecu_main_v42.s19
    a2l_text = """ASAP2_VERSION 1 71
/begin PROJECT EV_ECU_V42 "EV Inverter Release"
  /begin MODULE ECU "Main Calibration"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON
    /begin RECORD_LAYOUT __UWORD_S
      FNC_VALUES 1 UWORD COLUMN_DIR DIRECT
    /end RECORD_LAYOUT
    /begin COMPU_METHOD CM_RPM
      "Engine RPM"
      RAT_FUNC "%6.1" "rpm"
      COEFFS 0 2 0 0 0 1
    /end COMPU_METHOD
    /begin COMPU_METHOD CM_NM
      "Torque Limit"
      RAT_FUNC "%6.1" "Nm"
      COEFFS 0 1 0 0 0 1
    /end COMPU_METHOD
    /begin CHARACTERISTIC Eng_Rpm "Target Idle RPM"
      VALUE 0x08040004 __UWORD_S 0 CM_RPM 0 8000
      BYTE_ORDER MSB_LAST
    /end CHARACTERISTIC
    /begin CHARACTERISTIC Torque_Lim "Peak Inverter Torque"
      VALUE 0x08040006 __UWORD_S 0 CM_NM 0 500
      BYTE_ORDER MSB_LAST
    /end CHARACTERISTIC
  /end MODULE
/end PROJECT
"""
    (proj / "ecu_main_v42.a2l").write_text(a2l_text, encoding="utf-8")
    (proj / "bootloader_v42.hex").write_text(":020000040800F2\n:00000001FF\n", encoding="utf-8")
    (proj / "docs" / "release_notes.md").write_text("# EV ECU Release v4.2\n", encoding="utf-8")
    (proj / "README.md").write_text("EV ECU Firmware Package\n", encoding="utf-8")
    return proj


DEMO_QUERY = (
    "g:PN6??5* # PartNo\n"
    "h:1A 07 20 # MagicHdr\n"
    "a:Eng_Rpm\n"
    "a:Torque_Lim\n"
    "0x08080000 # OvlPin"
)


def _run_child_app(scene: str, ready_file: str) -> None:
    if str(REPO) not in sys.path:
        sys.path.insert(0, str(REPO))

    from textual.widgets import DataTable, Static

    from folio.app import FolioApp
    from folio.plugins import PluginRegistry, validate_plugin_object
    from folio.widgets import FolioTree
    from s19_app.folio_plugin import create_plugin
    from s19_app.folio_plugin.screen import S19InspectorScreen
    from s19_app.folio_plugin.widgets import (
        A2LPickerModal,
        NotationGuideModal,
        QueryEditor,
    )

    loaded, diag = validate_plugin_object(create_plugin(), "s19")
    assert loaded is not None and diag is None, f"Plugin validation failed: {diag}"
    registry = PluginRegistry(plugins=(loaded,), diagnostics=(), disabled=False)

    tmp_root = Path(tempfile.mkdtemp(prefix="s19_vte_live_"))
    os.environ["XDG_CACHE_HOME"] = str(tmp_root / "cache")
    (tmp_root / "cache").mkdir(mode=0o700, exist_ok=True)
    proj = _build_demo_workspace(tmp_root)

    is_light = scene == "inspector_light"

    class _LiveCaptureApp(FolioApp):
        def on_mount(self) -> None:
            super().on_mount()
            self._cap_step = 0
            self.set_interval(0.12, self._cap_poll)

        def _cap_poll(self) -> None:
            if self.scan_running or self.root is None:
                return

            if self._cap_step == 0:
                tree = self.query_one("#tree", FolioTree)
                idx = next(
                    (i for i, (e, _, _) in enumerate(tree.rows) if e.name == "ecu_main_v42.s19"),
                    -1,
                )
                if idx >= 0:
                    self._cap_step = 1
                    tree._move(idx)
                    self.refresh_surfaces()
                return

            if self._cap_step == 1:
                body_txt = self.query_one("#inspector-body", Static).render().plain
                if "S19" in body_txt and "PN612599_V42" in body_txt:
                    if scene == "folio_dossier":
                        self._cap_step = 99
                        Path(ready_file).write_text("ready\n", encoding="utf-8")
                    else:
                        self._cap_step = 2
                        self.action_plugin_inspect()
                return

            if self._cap_step == 2:
                if isinstance(self.screen, S19InspectorScreen):
                    scr = self.screen
                    if scr.snapshot is not None and scr.a2l_index is not None:
                        editor = scr.query_one("#s19-query-editor", QueryEditor)
                        editor.load_text(DEMO_QUERY)
                        scr.action_run_query()
                        self._cap_step = 3
                return

            if self._cap_step == 3:
                if isinstance(self.screen, S19InspectorScreen):
                    scr = self.screen
                    table = scr.query_one("#s19-hit-table", DataTable)
                    cards = list(scr.query(".s19-nearby-card"))
                    if scr.last_result is not None and table.row_count >= 2 and len(cards) >= 3:
                        if scene in ("inspector_dark", "inspector_light"):
                            self._cap_step = 99
                            Path(ready_file).write_text("ready\n", encoding="utf-8")
                        elif scene == "notation_guide":
                            self._cap_step = 4
                            scr.action_show_guide()
                        elif scene == "a2l_picker":
                            self._cap_step = 4
                            scr.action_open_a2l_picker()
                return

            if self._cap_step == 4:
                if scene == "notation_guide" and isinstance(self.screen, NotationGuideModal):
                    self._cap_step = 99
                    Path(ready_file).write_text("ready\n", encoding="utf-8")
                elif scene == "a2l_picker" and isinstance(self.screen, A2LPickerModal):
                    self._cap_step = 99
                    Path(ready_file).write_text("ready\n", encoding="utf-8")

    app = _LiveCaptureApp(
        initial_path=str(proj),
        bookmarks_path=tmp_root / "bookmarks.json",
        tools_path=tmp_root / "tools.json",
        palette_name="ledger" if is_light else "corgi",
        fs_watch_enabled=False,
        plugin_registry=registry,
    )
    try:
        app.run()
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


def _capture_vte_all() -> None:
    os.environ["GDK_BACKEND"] = "x11"
    import gi

    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    gi.require_version("Vte", "2.91")
    gi.require_version("Pango", "1.0")
    from gi.repository import Gdk, GLib, Gtk, Pango, Vte

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    jobs = (
        ("folio_dossier", 150, 44),
        ("inspector_dark", 150, 44),
        ("inspector_dark", 120, 34),
        ("inspector_light", 150, 44),
        ("notation_guide", 150, 44),
        ("a2l_picker", 150, 44),
    )

    for scene, cols, rows in jobs:
        out_png = OUT_DIR / f"live_{scene}_{cols}x{rows}.png"
        tmp_dir = Path(tempfile.mkdtemp(prefix="vte_live_s19_"))
        ready = tmp_dir / "ready"

        win = Gtk.Window(title=f"s19 folio plugin {scene} {cols}x{rows}")
        win.set_type_hint(Gdk.WindowTypeHint.DIALOG)
        win.set_resizable(False)
        win.set_decorated(False)

        term = Vte.Terminal()
        term.set_font(Pango.FontDescription("DejaVu Sans Mono 10"))
        term.set_size(cols, rows)
        win.add(term)

        env = [f"{k}={v}" for k, v in os.environ.items() if k != "NO_COLOR"]
        env.extend(
            [
                "TERM=xterm-256color",
                "COLORTERM=truecolor",
                "PYTHONUTF8=1",
                f"PYTHONPATH={REPO}",
            ]
        )
        argv = [
            PY_BIN,
            str(Path(__file__).resolve()),
            "--child",
            scene,
            "--ready-file",
            str(ready),
        ]
        term.spawn_sync(
            Vte.PtyFlags.DEFAULT,
            str(REPO),
            argv,
            env,
            GLib.SpawnFlags.DEFAULT,
            None,
            None,
        )
        win.show_all()

        state: dict[str, object] = {"done": False, "ready": False, "fb": 0}

        def _snap(_s=state, _t=term, _w=win, _p=out_png) -> bool:
            if _s["done"]:
                return False
            _s["done"] = True
            fb = int(_s["fb"] or 0)
            if fb:
                GLib.source_remove(fb)
                _s["fb"] = 0
            gdk_win = _t.get_window()
            if gdk_win is not None:
                alloc = _t.get_allocation()
                pb = Gdk.pixbuf_get_from_window(gdk_win, 0, 0, alloc.width, alloc.height)
                if pb is not None:
                    pb.savev(str(_p), "png", [], [])
                    print(
                        f"CAPTURED {_p.name} ({alloc.width}x{alloc.height}) ready={_s['ready']}",
                        flush=True,
                    )
            _w.destroy()
            Gtk.main_quit()
            return False

        def _poll(_s=state, _r=ready, _sn=_snap) -> bool:
            if _s["done"]:
                return False
            if _r.exists():
                _s["ready"] = True
                GLib.timeout_add(400, _sn)
                return False
            return True

        GLib.timeout_add(100, _poll)
        state["fb"] = GLib.timeout_add(12000, _snap)
        Gtk.main()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--child", default="")
    ap.add_argument("--ready-file", default="")
    args = ap.parse_args()
    if args.child:
        _run_child_app(args.child, args.ready_file)
    else:
        _capture_vte_all()


if __name__ == "__main__":
    main()
