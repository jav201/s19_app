"""Capture one 136x48 real GNOME VTE screenshot of the shipped S19TuiApp."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ["GDK_BACKEND"] = "x11"

import gi  # noqa: E402

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("Vte", "2.91")
gi.require_version("Pango", "1.0")
from gi.repository import Gdk, GLib, Gtk, Pango, Vte  # noqa: E402


def main() -> int:
    scene = sys.argv[1]
    out_png = Path(sys.argv[2])
    out_png.parent.mkdir(parents=True, exist_ok=True)
    ready_file = Path(tempfile.mkdtemp(prefix="vte_rdy_")) / "ready"

    runner = Path(__file__).resolve().parent / "run_shipped_scene.py"
    py_bin = "/home/javiergranados/miniforge3/envs/deskenv/bin/python"

    win = Gtk.Window(title=f"s19_app shipped {scene}")
    win.set_type_hint(Gdk.WindowTypeHint.DIALOG)
    win.set_resizable(False)
    win.set_decorated(False)

    term = Vte.Terminal()
    term.set_font(Pango.FontDescription("DejaVu Sans Mono 13"))
    term.set_size(136, 48)
    rgba_bg = Gdk.RGBA()
    rgba_bg.parse("#0a0e1b")
    rgba_fg = Gdk.RGBA()
    rgba_fg.parse("#e9e9e9")
    term.set_colors(rgba_fg, rgba_bg, [])
    win.add(term)
    win.show_all()

    env = [
        f"PATH={os.environ.get('PATH', '/usr/bin:/bin')}",
        f"HOME={os.environ.get('HOME', '/tmp')}",
        "TERM=xterm-256color",
        "COLORTERM=truecolor",
        "PYTHONDONTWRITEBYTECODE=1",
        f"SHIPPED_SCENE={scene}",
        f"SHIPPED_READY={ready_file}",
    ]
    term.spawn_sync(
        Vte.PtyFlags.DEFAULT,
        str(Path(__file__).resolve().parents[4]),
        [py_bin, str(runner)],
        env,
        GLib.SpawnFlags.DEFAULT,
        None,
        None,
    )

    ticks = {"n": 0, "done": False}

    def _poll() -> bool:
        ticks["n"] += 1
        if ready_file.exists() or ticks["n"] > 140:
            if not ticks["done"]:
                ticks["done"] = True
                GLib.timeout_add(450, _snap)
            return False
        return True

    def _snap() -> bool:
        alloc = term.get_allocation()
        gwin = term.get_window()
        if gwin is not None:
            pb = Gdk.pixbuf_get_from_window(gwin, 0, 0, alloc.width, alloc.height)
            if pb is not None:
                pb.savev(str(out_png), "png", [], [])
                print(f"CAPTURED {scene}: {out_png.name} ({pb.get_width()}x{pb.get_height()})")
        Gtk.main_quit()
        return False

    GLib.timeout_add(150, _poll)
    Gtk.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
