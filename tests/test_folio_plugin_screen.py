"""Blind contract tests for the S19 folio plugin interactive inspector screen.

Covers R-FPLG-046 through R-FPLG-061 strictly from the inc-3 requirements,
shared interfaces, call graph, and E3 rulings without reading inc-3 source files.
"""

from __future__ import annotations

import asyncio
import inspect
import os
import re
import subprocess
import sys
import threading
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Callable, Sequence

import pytest
from rich.cells import cell_len
from rich.style import Style
from rich.text import Text
from textual.app import App, ComposeResult
from textual.css.query import NoMatches
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, OptionList, Static

REPO_ROOT = Path(__file__).resolve().parents[1]

DARK_CUSTOM_PALETTE: dict[str, str] = {
    "ground": "#101112",
    "panel": "#18191A",
    "elevated": "#202224",
    "ink": "#EAECEF",
    "dim": "#8E949E",
    "accent": "#E87A24",
    "source": "#42A5D6",
    "ready": "#43B581",
    "warn": "#F0A500",
    "alert": "#E5484D",
    "track": "#32363B",
    "selected": "#2C2017",
}

LIGHT_LEDGER_PALETTE: dict[str, str] = {
    "ground": "#F7F4EC",
    "panel": "#EFECE2",
    "elevated": "#E5E0D3",
    "ink": "#1C1B18",
    "dim": "#6B675E",
    "accent": "#B84A14",
    "source": "#1D5F8A",
    "ready": "#2E7D32",
    "warn": "#B26A00",
    "alert": "#C62828",
    "track": "#CFC8B8",
    "selected": "#E0D5C1",
}

_BIDI_CHARS: frozenset[str] = frozenset(
    {
        "\u061c",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

_BYTE_ROW_RE = re.compile(
    r"^0x[0-9A-Fa-f]{8}\s+((?:[0-9A-Fa-f]{2}|\.\.)(?:\s+(?:[0-9A-Fa-f]{2}|\.\.))*)\s{2}(.+)$"
)


# ---------------------------------------------------------------------------
# Lazy module accessors (keep pytest collection safe on base)
# ---------------------------------------------------------------------------


def _plugin_mod() -> Any:
    import s19_app.folio_plugin as plugin_mod

    return plugin_mod


def _query_mod() -> Any:
    import s19_app.folio_plugin.query as query_mod

    return query_mod


def _engine_mod() -> Any:
    import s19_app.folio_plugin.engine as engine_mod

    return engine_mod


def _dossier_mod() -> Any:
    import s19_app.folio_plugin.dossier as dossier_mod

    return dossier_mod


def _widgets_mod() -> Any:
    import s19_app.folio_plugin.widgets as widgets_mod

    return widgets_mod


def _screen_mod() -> Any:
    import s19_app.folio_plugin.screen as screen_mod

    return screen_mod


# ---------------------------------------------------------------------------
# Computed firmware and A2L fixture builders
# ---------------------------------------------------------------------------


def _srec(rtype: str, addr: int, data: bytes = b"", *, bad_checksum: bool = False) -> str:
    addr_len = {"S0": 2, "S1": 2, "S2": 3, "S3": 4, "S7": 4, "S8": 3, "S9": 2}[rtype]
    addr_bytes = addr.to_bytes(addr_len, "big")
    byte_count = addr_len + len(data) + 1
    checksum = (~(byte_count + sum(addr_bytes) + sum(data))) & 0xFF
    if bad_checksum:
        checksum ^= 0xFF
    return f"{rtype}{byte_count:02X}{addr_bytes.hex().upper()}{data.hex().upper()}{checksum:02X}"


def _ihex(rectype: int, addr: int, data: bytes = b"") -> str:
    raw = [len(data), (addr >> 8) & 0xFF, addr & 0xFF, rectype, *data]
    checksum = (-sum(raw)) & 0xFF
    return ":" + bytes(raw + [checksum]).hex().upper()


def _write_clean_s19(path: Path, base_addr: int = 0x10000000) -> Path:
    payload = b"XYZ\x00JKL\x01MNP\x02QRT\x03\x00\x00BOOTLOADER_V1\x00\x00"
    lines = [
        _srec("S0", 0, b"HDR"),
        _srec("S3", base_addr, payload[:16]),
        _srec("S3", base_addr + 16, payload[16:]),
        _srec("S7", base_addr, b""),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _write_clean_hex(path: Path) -> Path:
    lines = [
        _ihex(4, 0, (0x1000).to_bytes(2, "big")),
        _ihex(0, 0x0000, b"HELLO_INTEL_HEX!"),
        _ihex(0, 0x0010, b"CALIBRATION_0001"),
        _ihex(1, 0, b""),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _write_s19_from_chunks(
    path: Path,
    chunks: Sequence[tuple[int, bytes]],
    *,
    header: bytes = b"TEST",
) -> Path:
    lines = [_srec("S0", 0, header)]
    for addr, data in chunks:
        rec_type = "S3" if (addr + len(data)) > 0x10000 else "S1"
        for off in range(0, len(data), 16):
            lines.append(_srec(rec_type, addr + off, data[off : off + 16]))
    end_addr = chunks[0][0] if chunks else 0
    lines.append(_srec("S7", end_addr, b"") if end_addr > 0xFFFF else _srec("S9", 0, b""))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _build_synthetic_a2l_text(
    *,
    extra_tags: Sequence[tuple[str, int]] = (),
    include_defaults: bool = True,
) -> str:
    default_blocks = ""
    if include_defaults:
        default_blocks = """
    /begin CHARACTERISTIC
      Eng_SpeedMax
      "Max engine speed"
      VALUE
      0x8000
      RL_U8
      0
      CM_RPM
      0 500
    /end CHARACTERISTIC

    /begin CHARACTERISTIC
      Eng_OverLimit
      "Byte exceeding upper limit"
      VALUE
      0x8001
      RL_U8
      0
      NO_COMPU_METHOD
      0 50
    /end CHARACTERISTIC

    /begin CHARACTERISTIC
      Eng_TempWarn
      "Temperature threshold"
      VALUE
      0x8002
      RL_U8
      0
      CM_DEG
      -40 120
      PHYS_UNIT "C"
    /end CHARACTERISTIC

    /begin CHARACTERISTIC
      Cal_OverlapWord
      "Multi-byte tag overlapping 0x8004"
      VALUE
      0x8003
      RL_U16
      0
      NO_COMPU_METHOD
      0 65535
    /end CHARACTERISTIC
"""
    extra_blocks = "\n".join(
        f"""    /begin CHARACTERISTIC
      {name}
      "Generated calibration {name}"
      VALUE
      0x{addr:08X}
      RL_U8
      0
      NO_COMPU_METHOD
      0 255
    /end CHARACTERISTIC"""
        for name, addr in extra_tags
    )
    return f"""ASAP2_VERSION 1 71
/begin PROJECT FolioScreenProj "Synthetic screen test project"
  /begin MODULE FolioScreenMod "Synthetic screen test module"
    /begin MOD_COMMON ""
      BYTE_ORDER MSB_LAST
    /end MOD_COMMON

    /begin RECORD_LAYOUT RL_U8
      FNC_VALUES 1 UBYTE ROW_DIR DIRECT
    /end RECORD_LAYOUT

    /begin RECORD_LAYOUT RL_U16
      FNC_VALUES 1 UWORD ROW_DIR DIRECT
    /end RECORD_LAYOUT

    /begin COMPU_METHOD CM_RPM
      "Engine speed scaling"
      RAT_FUNC "%6.2" "rpm"
      COEFFS 0 2 0 0 0 1
    /end COMPU_METHOD

    /begin COMPU_METHOD CM_DEG
      "Temperature scaling"
      LINEAR "%5.1" "degC"
      COEFFS_LINEAR 0.5 -40.0
    /end COMPU_METHOD
{default_blocks}
{extra_blocks}
  /end MODULE
/end PROJECT
"""


def _write_a2l_backing_s19(path: Path, *, with_overlap: bool = True) -> Path:
    # 0x8000: 100 (0x64) -> CM_RPM => 50.0 rpm (OK)
    # 0x8001: 200 (0xC8) -> limits [0, 50] => OUT-OF-LIMITS
    # 0x8002: 100 (0x64) -> CM_DEG => 10.0 C
    # 0x8003..0x8004: 0x04, 0x04 -> Cal_OverlapWord (0x8004 overlapped)
    payload = bytes([0x64, 0xC8, 0x64, 0x04, 0x04, 0x55, 0x01, 0x2A]) + bytes(
        range(0x10, 0x18)
    )
    lines = [_srec("S0", 0x0000, b"A2LTEST"), _srec("S1", 0x8000, payload)]
    if with_overlap:
        # Conflicting byte overwrite (0x04 -> 0x05) at 0x8004 per R-FPLG-027 / R-VH-010.
        lines.append(_srec("S1", 0x8004, b"\x05"))
    lines.append(_srec("S9", 0x0000))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _isolate_a2l_cache(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    cache_root = tmp_path / "xdg_cache"
    cache_root.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(cache_root, 0o700)
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache_root))
    monkeypatch.setenv("LOCALAPPDATA", str(cache_root))
    monkeypatch.delenv("S19_A2L_CACHE", raising=False)
    return cache_root


def _patch_engine_and_screen(
    monkeypatch: pytest.MonkeyPatch,
    attr: str,
    replacement: Any,
) -> None:
    eng = _engine_mod()
    scr = _screen_mod()
    monkeypatch.setattr(eng, attr, replacement)
    if hasattr(scr, attr):
        monkeypatch.setattr(scr, attr, replacement)


# ---------------------------------------------------------------------------
# Rich & Textual inspection helpers
# ---------------------------------------------------------------------------


def _to_style(raw: Any) -> Style:
    if isinstance(raw, Style):
        return raw
    if isinstance(raw, str):
        return Style.parse(raw)
    return Style.null()


def _hex_of_color(color: Any) -> str | None:
    if color is None or color.triplet is None:
        return None
    return color.triplet.hex.upper()


def _assert_no_link_or_meta(doc: Text) -> None:
    for st in [_to_style(doc.style)] + [_to_style(sp.style) for sp in doc.spans]:
        assert st.link is None, f"Forbidden Style.link detected: {st.link!r}"
        assert not st.meta, f"Forbidden Style.meta detected: {st.meta!r}"


def _collect_all_emitted_hex_colors(doc: Text) -> set[str]:
    colors: set[str] = set()
    for st in [_to_style(doc.style)] + [_to_style(sp.style) for sp in doc.spans]:
        if st.color is not None:
            assert st.color.triplet is not None, f"Non-truecolor fg: {st.color!r}"
            colors.add(st.color.triplet.hex.upper())
        if st.bgcolor is not None:
            assert st.bgcolor.triplet is not None, f"Non-truecolor bg: {st.bgcolor!r}"
            colors.add(st.bgcolor.triplet.hex.upper())
    return colors


def _colors_covering_span(doc: Text, start: int, end: int) -> set[str]:
    base_hex = _hex_of_color(_to_style(doc.style).color)
    found: set[str] = set()
    plain = doc.plain
    for pos in range(start, end):
        if plain[pos].isspace():
            continue
        active = base_hex
        for span in doc.spans:
            if span.start <= pos < span.end:
                span_hex = _hex_of_color(_to_style(span.style).color)
                if span_hex is not None:
                    active = span_hex
        if active is not None:
            found.add(active)
    return found


def _colors_for_substring(doc: Text, needle: str) -> set[str]:
    idx = doc.plain.find(needle)
    assert idx >= 0, f"Substring {needle!r} not found in {doc.plain!r}"
    return _colors_covering_span(doc, idx, idx + len(needle))


def _assert_sanitized(text: str, *, allow_newlines: bool = False) -> None:
    assert "\x1b" not in text, f"ESC leaked in {text!r}"
    for ch in text:
        code = ord(ch)
        if allow_newlines and ch == "\n":
            continue
        assert not (code < 0x20 or code == 0x7F or 0x80 <= code <= 0x9F), (
            f"Control char U+{code:04X} leaked in {text!r}"
        )
        assert ch not in _BIDI_CHARS, f"Bidi char U+{code:04X} leaked in {text!r}"


def _plain(widget: Static) -> str:
    vis = widget.render()
    return vis.plain if hasattr(vis, "plain") else str(vis)


def _rendered_text(widget: Static) -> Text:
    content = getattr(widget, "content", None)
    if isinstance(content, Text):
        return content
    vis = widget.render()
    assert isinstance(vis, Text), f"Expected Rich Text from {widget!r}, got {type(vis)!r}"
    return vis


def _button_label_plain(btn: Button) -> str:
    lbl = btn.label
    return lbl.plain if hasattr(lbl, "plain") else str(lbl)


def _table_column_labels(table: DataTable) -> list[str]:
    return [
        col.label.plain if hasattr(col.label, "plain") else str(col.label)
        for col in table.columns.values()
    ]


def _collect_widget_text(root: Any) -> str:
    parts: list[str] = []
    nodes = [root, *list(root.query("*"))]
    for node in nodes:
        if isinstance(node, DataTable):
            parts.append(" ".join(_table_column_labels(node)))
            for r in range(node.row_count):
                row_vals = node.get_row_at(r)
                parts.append(
                    " ".join(
                        cell.plain if hasattr(cell, "plain") else str(cell)
                        for cell in row_vals
                    )
                )
        elif isinstance(node, Button):
            parts.append(_button_label_plain(node))
        elif isinstance(node, Static):
            parts.append(_plain(node))
    return "\n".join(p for p in parts if p)


async def _wait_until(
    pilot: Any,
    predicate: Callable[[], Any],
    *,
    max_steps: int = 80,
    step_delay: float = 0.05,
    msg: str = "predicate did not become true",
) -> None:
    try:
        if predicate():
            return
    except NoMatches:
        pass
    for _ in range(max_steps):
        await pilot.pause(step_delay)
        try:
            if predicate():
                return
        except NoMatches:
            pass
    raise AssertionError(msg)


def _workers_idle(app: App[Any]) -> bool:
    return not any(w.is_running for w in app.workers)


class _HostApp(App[None]):
    """Standalone Textual host app with zero folio-only CSS variables."""

    def __init__(self) -> None:
        super().__init__()
        self.modal_results: list[tuple[str, Any]] = []

    def push_screen(
        self,
        screen: Any,
        callback: Any = None,
        wait_for_dismiss: bool = False,
    ) -> Any:
        screen_name = type(screen).__name__
        if wait_for_dismiss:
            fut = super().push_screen(
                screen, callback=callback, wait_for_dismiss=True
            )

            def _record_done(done_fut: Any) -> None:
                if not done_fut.cancelled() and done_fut.exception() is None:
                    self.modal_results.append((screen_name, done_fut.result()))

            if hasattr(fut, "add_done_callback"):
                fut.add_done_callback(_record_done)
            return fut

        if callback is not None and inspect.iscoroutinefunction(callback):

            async def _wrapped_async(result: Any) -> Any:
                self.modal_results.append((screen_name, result))
                return await callback(result)

            return super().push_screen(screen, callback=_wrapped_async)

        def _wrapped_sync(result: Any) -> Any:
            self.modal_results.append((screen_name, result))
            if callback is not None:
                return callback(result)
            return None

        return super().push_screen(screen, callback=_wrapped_sync)


# ---------------------------------------------------------------------------
# R-FPLG-046 — open_screen returns S19InspectorScreen on supported firmware Path
# ---------------------------------------------------------------------------


def test_r_fplg_046_open_screen_returns_inspector_for_s19_hex_and_missing_path(
    tmp_path: Path,
) -> None:
    plugin = _plugin_mod().create_plugin()
    s19_path = _write_clean_s19(tmp_path / "ecu.s19")
    hex_path = _write_clean_hex(tmp_path / "cal.hex")
    missing_s19 = tmp_path / "absent.s19"

    dark_copy = dict(DARK_CUSTOM_PALETTE)
    dark_before = dict(dark_copy)
    light_ro = MappingProxyType(LIGHT_LEDGER_PALETTE)

    scr_s19 = plugin.open_screen(s19_path, dark_copy)
    scr_hex = plugin.open_screen(hex_path, light_ro)
    scr_missing = plugin.open_screen(missing_s19, MappingProxyType(DARK_CUSTOM_PALETTE))

    inspector_cls = _screen_mod().S19InspectorScreen
    assert isinstance(scr_s19, inspector_cls)
    assert isinstance(scr_s19, ModalScreen)
    assert isinstance(scr_hex, inspector_cls)
    assert isinstance(scr_missing, inspector_cls)
    assert dark_copy == dark_before, "open_screen must not mutate caller palette"


def test_r_fplg_046_open_screen_supported_path_never_imports_folio() -> None:
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "from types import MappingProxyType\n"
        "from s19_app.folio_plugin import create_plugin\n"
        "scr = create_plugin().open_screen(Path('fw.s19'), MappingProxyType({'accent': '#FF8A3D'}))\n"
        "assert type(scr).__name__ == 'S19InspectorScreen', repr(scr)\n"
        "bad = [m for m in sys.modules if m == 'folio' or m.startswith('folio.')]\n"
        "assert not bad, f'Forbidden folio modules imported: {bad}'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


# ---------------------------------------------------------------------------
# R-FPLG-047 — open_screen returns None on invalid/unsupported with zero lazy imports
# ---------------------------------------------------------------------------


def test_r_fplg_047_open_screen_invalid_and_unsupported_inputs_return_none(
    tmp_path: Path,
) -> None:
    plugin = _plugin_mod().create_plugin()
    bin_file = tmp_path / "image.bin"
    bin_file.write_bytes(b"\x00\x01\x02\x03")
    pal = dict(DARK_CUSTOM_PALETTE)
    pal_before = dict(pal)

    bad_inputs: list[Any] = [
        "fw.s19",
        None,
        123,
        PurePosixPath("fw.s19"),
        Path("bad\x00.s19"),
        Path("dir\x00/fw.hex"),
        Path(".s19"),
        Path("firmware"),
        bin_file,
        Path("fw.elf"),
        Path("fw.s19.bak"),
    ]
    for candidate in bad_inputs:
        assert plugin.open_screen(candidate, pal) is None, f"Expected None for {candidate!r}"
    assert pal == pal_before


def test_r_fplg_047_open_screen_unsupported_imports_zero_textual_tui_or_folio(
    tmp_path: Path,
) -> None:
    bin_file = tmp_path / "payload.bin"
    bin_file.write_bytes(b"RAW_BIN")
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "from s19_app.folio_plugin import create_plugin\n"
        "p = create_plugin()\n"
        f"bin_p = Path({str(bin_file)!r})\n"
        "for bad in ('fw.s19', None, 123, Path('a\\x00.s19'), Path('.s19'), Path('noext'), bin_p):\n"
        "    assert p.open_screen(bad, {}) is None, repr(bad)\n"
        "forbidden = ('folio', 'textual', 's19_app.tui')\n"
        "leaked = [\n"
        "    m for m in sys.modules\n"
        "    if any(m == f or m.startswith(f + '.') for f in forbidden)\n"
        "]\n"
        "assert not leaked, f'Forbidden modules imported: {leaked}'\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"


# ---------------------------------------------------------------------------
# R-FPLG-048 — Mount loads snapshot off UI thread, populates header & heatmap
# ---------------------------------------------------------------------------


def test_r_fplg_048_mount_valid_s19_populates_header_crc_ok_and_heatmap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "engine_ctrl.s19")
    inspector_cls = _screen_mod().S19InspectorScreen
    heatmap_cls = _widgets_mod().FlashHeatmapBar

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="S19 snapshot failed to load on mount",
            )
            await pilot.pause(0.05)

            assert screen.snapshot is not None
            assert screen.snapshot.format_name == "S19"

            header_doc = _rendered_text(screen.query_one("#s19-header", Static))
            assert header_doc.no_wrap is True
            _assert_no_link_or_meta(header_doc)
            _assert_sanitized(header_doc.plain)
            assert "engine_ctrl.s19" in header_doc.plain
            assert "S19" in header_doc.plain
            assert "rec" in header_doc.plain
            assert "CRC OK" in header_doc.plain
            assert "B" in header_doc.plain
            assert "A2L" in header_doc.plain
            crc_colors = _colors_for_substring(header_doc, "CRC OK")
            assert DARK_CUSTOM_PALETTE["ready"] in crc_colors

            heatmap = screen.query_one("#s19-heatmap", heatmap_cls)
            hm_doc = _rendered_text(heatmap)
            _assert_no_link_or_meta(hm_doc)
            hm_lines = hm_doc.plain.splitlines()
            assert len(hm_lines) == 2
            assert any(ch in hm_lines[0] for ch in "·░▒▓█")
            assert "0x" in hm_lines[1].lower()

    asyncio.run(_drive())


def test_r_fplg_048_mount_valid_hex_with_light_ledger_palette_clean(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    hex_path = _write_clean_hex(tmp_path / "cal_block.hex")
    inspector_cls = _screen_mod().S19InspectorScreen
    heatmap_cls = _widgets_mod().FlashHeatmapBar
    light_ro = MappingProxyType(LIGHT_LEDGER_PALETTE)

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(hex_path, pal=light_ro)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="HEX snapshot failed to load under light ledger palette",
            )
            await pilot.pause(0.05)

            assert screen.snapshot is not None
            assert screen.snapshot.format_name == "HEX"

            header_doc = _rendered_text(screen.query_one("#s19-header", Static))
            assert "cal_block.hex" in header_doc.plain
            assert "HEX" in header_doc.plain
            assert "CRC OK" in header_doc.plain
            assert LIGHT_LEDGER_PALETTE["ready"] in _colors_for_substring(
                header_doc, "CRC OK"
            )

            hm_doc = _rendered_text(screen.query_one("#s19-heatmap", heatmap_cls))
            allowed = set(LIGHT_LEDGER_PALETTE.values())
            emitted = _collect_all_emitted_hex_colors(hm_doc)
            assert emitted and emitted <= allowed

    asyncio.run(_drive())


def test_r_fplg_048_header_truthful_crc_na_crc_err_and_parse_warn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    inspector_cls = _screen_mod().S19InspectorScreen

    zero_rec = tmp_path / "garbage.s19"
    zero_rec.write_text("NOT_AN_SREC\nGARBAGE_LINE\n", encoding="utf-8")

    bad_crc = tmp_path / "bad_crc.s19"
    bad_crc.write_text(
        "\n".join(
            [
                _srec("S0", 0, b"HDR"),
                _srec("S3", 0x10000000, b"ABCD1234", bad_checksum=True),
                _srec("S7", 0x10000000, b""),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    non_crc_err = tmp_path / "parse_warn.s19"
    non_crc_err.write_text(
        "\n".join(
            [
                _srec("S0", 0, b"HDR"),
                _srec("S3", 0x10000000, b"ABCD1234"),
                "CORRUPT_UNPARSABLE_LINE",
                _srec("S7", 0x10000000, b""),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            # 1) Zero-record garbage file -> CRC N/A, NEVER CRC OK
            s_zero = inspector_cls(zero_rec, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(s_zero)
            await _wait_until(
                pilot,
                lambda: s_zero.snapshot is not None and _workers_idle(app),
                msg="zero-record S19 did not finish loading",
            )
            await pilot.pause(0.05)
            h_zero = _rendered_text(s_zero.query_one("#s19-header", Static))
            assert "CRC N/A" in h_zero.plain, f"Expected CRC N/A in {h_zero.plain!r}"
            assert "CRC OK" not in h_zero.plain, f"False CRC OK in {h_zero.plain!r}"
            await pilot.press("escape")
            await pilot.pause(0.05)

            # 2) Corrupt-CRC file -> CRC 1 ERR in alert, NEVER CRC OK
            s_crc = inspector_cls(bad_crc, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(s_crc)
            await _wait_until(
                pilot,
                lambda: s_crc.snapshot is not None and _workers_idle(app),
                msg="bad-CRC S19 did not finish loading",
            )
            await pilot.pause(0.05)
            h_crc = _rendered_text(s_crc.query_one("#s19-header", Static))
            assert "CRC 1 ERR" in h_crc.plain, f"Expected CRC 1 ERR in {h_crc.plain!r}"
            assert "CRC OK" not in h_crc.plain, f"False CRC OK in {h_crc.plain!r}"
            assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(h_crc, "CRC 1 ERR")
            await pilot.press("escape")
            await pilot.pause(0.05)

            # 3) Non-CRC parse error alongside valid records -> CRC OK styled in warn, NOT ready
            s_warn = inspector_cls(non_crc_err, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(s_warn)
            await _wait_until(
                pilot,
                lambda: s_warn.snapshot is not None and _workers_idle(app),
                msg="parse-error S19 did not finish loading",
            )
            await pilot.pause(0.05)
            assert s_warn.snapshot is not None
            assert s_warn.snapshot.record_count > 0
            assert s_warn.snapshot.checksum_error_count == 0
            assert s_warn.snapshot.error_count > 0
            h_warn = _rendered_text(s_warn.query_one("#s19-header", Static))
            assert "CRC OK" not in h_warn.plain
            assert "IMG ERR" in h_warn.plain
            err_colors = _colors_for_substring(h_warn, "IMG ERR")
            assert DARK_CUSTOM_PALETTE["alert"] in err_colors
            assert DARK_CUSTOM_PALETTE["ready"] not in err_colors

    asyncio.run(_drive())


def test_r_fplg_048_snapshot_load_runs_off_ui_thread(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "threaded.s19")
    real_loader = _engine_mod().load_image_snapshot
    load_tids: list[int] = []

    def _spy_loader(*args: Any, **kwargs: Any) -> Any:
        load_tids.append(threading.get_ident())
        return real_loader(*args, **kwargs)

    _patch_engine_and_screen(monkeypatch, "load_image_snapshot", _spy_loader)
    inspector_cls = _screen_mod().S19InspectorScreen

    async def _drive() -> None:
        ui_tid = threading.get_ident()
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and bool(load_tids),
                msg="spy loader did not run",
            )
            assert load_tids[0] != ui_tid, "load_image_snapshot must run off the UI thread"

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-049 — Load failures display sanitized Rich-Text error and dismiss cleanly
# ---------------------------------------------------------------------------


def test_r_fplg_049_missing_file_shows_sanitized_error_and_dismisses_false(
    tmp_path: Path,
) -> None:
    missing = tmp_path / "missing_ecu.s19"
    inspector_cls = _screen_mod().S19InspectorScreen

    async def _drive() -> None:
        dismissed: list[Any] = []
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(missing, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen, callback=dismissed.append)
            await _wait_until(
                pilot,
                lambda: _workers_idle(app)
                and (
                    "not found" in _plain(screen.query_one("#s19-status-strip", Static)).lower()
                    or "not found" in _plain(screen.query_one("#s19-header", Static)).lower()
                    or "error" in _plain(screen.query_one("#s19-status-strip", Static)).lower()
                ),
                msg="missing-file error notice never surfaced",
            )
            assert screen.snapshot is None
            status_doc = _rendered_text(screen.query_one("#s19-status-strip", Static))
            header_doc = _rendered_text(screen.query_one("#s19-header", Static))
            _assert_no_link_or_meta(status_doc)
            _assert_no_link_or_meta(header_doc)
            _assert_sanitized(status_doc.plain)
            _assert_sanitized(header_doc.plain)

            await pilot.press("escape")
            await _wait_until(pilot, lambda: len(dismissed) == 1, msg="Esc failed to dismiss")
            assert dismissed[0] is False and type(dismissed[0]) is bool

    asyncio.run(_drive())


def test_r_fplg_049_symlink_dir_and_fifo_show_error_without_crash(
    tmp_path: Path,
) -> None:
    real_s19 = _write_clean_s19(tmp_path / "real.s19")
    sym_s19 = tmp_path / "link.s19"
    os.symlink(real_s19, sym_s19)

    dir_s19 = tmp_path / "folder.s19"
    dir_s19.mkdir()

    targets: list[Path] = [sym_s19, dir_s19]
    if hasattr(os, "mkfifo"):
        fifo_s19 = tmp_path / "pipe.s19"
        os.mkfifo(fifo_s19)
        targets.append(fifo_s19)

    inspector_cls = _screen_mod().S19InspectorScreen

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            for target in targets:
                dismissed: list[Any] = []
                screen = inspector_cls(target, pal=DARK_CUSTOM_PALETTE)
                app.push_screen(screen, callback=dismissed.append)
                await _wait_until(
                    pilot,
                    lambda s=screen: _workers_idle(app)
                    and any(
                        tok
                        in (
                            _plain(s.query_one("#s19-status-strip", Static))
                            + " "
                            + _plain(s.query_one("#s19-header", Static))
                        ).lower()
                        for tok in ("symlink", "regular", "error", "refused", "failed", "cannot")
                    ),
                    msg=f"load error notice did not appear for {target.name}",
                )
                assert screen.snapshot is None
                _assert_sanitized(_plain(screen.query_one("#s19-status-strip", Static)))
                _assert_sanitized(_plain(screen.query_one("#s19-header", Static)))
                await pilot.press("escape")
                await _wait_until(
                    pilot, lambda d=dismissed: len(d) == 1, msg=f"Esc did not dismiss {target.name}"
                )
                assert dismissed[0] is False and type(dismissed[0]) is bool

    asyncio.run(_drive())


def test_r_fplg_049_hostile_bracketed_ansi_filename_no_markup_error_or_esc(
    tmp_path: Path,
) -> None:
    hostile = tmp_path / "[link=evil.test][red]\x1b[31m\x1b]52;c;YQ==\x07\u202e.s19"
    inspector_cls = _screen_mod().S19InspectorScreen

    async def _drive() -> None:
        dismissed: list[Any] = []
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(hostile, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen, callback=dismissed.append)
            await _wait_until(
                pilot,
                lambda: _workers_idle(app)
                and (
                    "not found" in _plain(screen.query_one("#s19-status-strip", Static)).lower()
                    or "error" in _plain(screen.query_one("#s19-status-strip", Static)).lower()
                    or "[link=evil.test][red]" in _plain(screen.query_one("#s19-header", Static))
                ),
                msg="hostile filename load error did not settle",
            )
            await pilot.pause(0.05)

            header_doc = _rendered_text(screen.query_one("#s19-header", Static))
            status_doc = _rendered_text(screen.query_one("#s19-status-strip", Static))
            _assert_no_link_or_meta(header_doc)
            _assert_no_link_or_meta(status_doc)
            _assert_sanitized(header_doc.plain)
            _assert_sanitized(status_doc.plain)
            combined = header_doc.plain + "\n" + status_doc.plain
            assert "[link=evil.test][red]" in combined, (
                f"Bracketed markup was stripped instead of rendered literally: {combined!r}"
            )

            await pilot.press("escape")
            await _wait_until(pilot, lambda: len(dismissed) == 1, msg="Esc failed to dismiss")
            assert dismissed[0] is False and type(dismissed[0]) is bool

    asyncio.run(_drive())


def test_r_fplg_049_closing_tag_load_error_renders_literally_without_markup_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    eng = _engine_mod()
    target = tmp_path / "broken.s19"

    def _fail_with_closing_tag(*args: Any, **kwargs: Any) -> Any:
        return eng.ImageLoadResult(
            snapshot=None,
            error="Load failed: [/invalid][red]\x1b[31m\u202e",
        )

    _patch_engine_and_screen(monkeypatch, "load_image_snapshot", _fail_with_closing_tag)
    inspector_cls = _screen_mod().S19InspectorScreen

    async def _drive() -> None:
        dismissed: list[Any] = []
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(target, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen, callback=dismissed.append)
            await _wait_until(
                pilot,
                lambda: _workers_idle(app)
                and "[/invalid][red]" in _plain(screen.query_one("#s19-status-strip", Static)),
                msg="closing-tag load error did not render literally",
            )
            status_doc = _rendered_text(screen.query_one("#s19-status-strip", Static))
            _assert_no_link_or_meta(status_doc)
            _assert_sanitized(status_doc.plain)
            assert "[/invalid][red]" in status_doc.plain
            assert screen.snapshot is None

            await pilot.press("escape")
            await _wait_until(pilot, lambda: len(dismissed) == 1, msg="Esc failed to dismiss")
            assert dismissed[0] is False and type(dismissed[0]) is bool

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-050 — Top Flash Heatmap pure renderer and FlashHeatmapBar widget
# ---------------------------------------------------------------------------


def test_r_fplg_050_render_heatmap_text_cues_resampling_and_trailing_preservation(
    tmp_path: Path,
) -> None:
    eng = _engine_mod()
    wmod = _widgets_mod()
    s19_path = _write_clean_s19(tmp_path / "hm.s19", base_addr=0x10000000)
    snap = eng.load_image_snapshot(s19_path).snapshot
    assert snap is not None

    # 64 bins:
    # - bin 0: full density
    # - bin 10: search hits only
    # - bin 58: pin (survives downsampling to width=20 in distinct bucket from bin 63)
    # - bin 61: pin (past index 60; survives downsampling to width=60 in distinct bucket from bin 63)
    # - bin 63: overlap (last bin; survives both width=60 and width=20)
    bins_64: list[Any] = []
    for i in range(64):
        start = 0x10000000 + i * 0x10
        bins_64.append(
            eng.HeatmapBin(
                index=i,
                start_addr=start,
                end_addr=start + 0x10,
                byte_count=16 if i in (0, 10, 58, 61, 63) else 4,
                density=1.0 if i == 0 else (0.5 if i in (10, 58, 61, 63) else 0.2),
                hit_count=3 if i == 10 else 0,
                pin_count=1 if i in (58, 61) else 0,
                has_overlap=(i == 63),
            )
        )

    for target_w in (60, 20):
        doc = wmod.render_heatmap_text(
            snap,
            bins_64,
            target_w,
            DARK_CUSTOM_PALETTE,
            hit_count=3,
            pin_count=2,
        )
        assert isinstance(doc, Text)
        assert doc.no_wrap is True
        _assert_no_link_or_meta(doc)
        lines = doc.plain.splitlines()
        assert len(lines) == 2, f"Expected 2 lines at width={target_w}, got {len(lines)}"
        for line in lines:
            assert cell_len(line) <= target_w, (
                f"Heatmap line exceeded width={target_w}: cell_len={cell_len(line)} {line!r}"
            )
        # Trailing cues MUST survive proportional resampling (kills slice/clip mutant)
        assert "!" in lines[0], f"Trailing overlap '!' lost at width={target_w}: {lines[0]!r}"
        assert "◆" in lines[0], f"Trailing pin '◆' lost at width={target_w}: {lines[0]!r}"
        assert any(ch in lines[0] for ch in "·░▒▓█")
        assert DARK_CUSTOM_PALETTE["alert"] in _colors_for_substring(doc, "!")
        assert DARK_CUSTOM_PALETTE["accent"] in _colors_for_substring(doc, "◆")
        # Hit cue styled with host ready or source token
        emitted = _collect_all_emitted_hex_colors(doc)
        assert emitted <= set(DARK_CUSTOM_PALETTE.values())
        assert (
            DARK_CUSTOM_PALETTE["ready"] in emitted
            or DARK_CUSTOM_PALETTE["source"] in emitted
        )
        if target_w == 60:
            assert "0x" in lines[1].lower()
            assert "3" in lines[1]

    # Cue priority: overlap '!' beats pin '◆' and hit when merged into one bucket
    merged_bins = [
        eng.HeatmapBin(
            index=i,
            start_addr=0x10000000 + i * 0x10,
            end_addr=0x10000010 + i * 0x10,
            byte_count=16,
            density=1.0,
            hit_count=5,
            pin_count=2,
            has_overlap=True,
        )
        for i in range(16)
    ]
    prio_doc = wmod.render_heatmap_text(
        snap, merged_bins, 16, DARK_CUSTOM_PALETTE, hit_count=80, pin_count=32
    )
    prio_bar = prio_doc.plain.splitlines()[0]
    assert "!" in prio_bar and "◆" not in prio_bar


def test_r_fplg_050_render_heatmap_text_upsampling_and_guard_inputs(
    tmp_path: Path,
) -> None:
    eng = _engine_mod()
    wmod = _widgets_mod()
    s19_path = _write_clean_s19(tmp_path / "hm_up.s19", base_addr=0x10000000)
    snap = eng.load_image_snapshot(s19_path).snapshot
    assert snap is not None

    bins_8 = [
        eng.HeatmapBin(
            index=i,
            start_addr=0x10000000 + i * 0x10,
            end_addr=0x10000010 + i * 0x10,
            byte_count=16,
            density=0.25 if i % 2 == 0 else 0.9,
            hit_count=1 if i == 2 else 0,
            pin_count=1 if i == 5 else 0,
            has_overlap=(i == 7),
        )
        for i in range(8)
    ]

    # Upsampling 8 bins across width=80 with light ledger palette
    up_doc = wmod.render_heatmap_text(
        snap, bins_8, 80, MappingProxyType(LIGHT_LEDGER_PALETTE), hit_count=1, pin_count=1
    )
    up_lines = up_doc.plain.splitlines()
    assert len(up_lines) == 2
    assert 40 <= cell_len(up_lines[0]) <= 80
    assert cell_len(up_lines[1]) <= 80
    assert "!" in up_lines[0] and "◆" in up_lines[0]
    assert _collect_all_emitted_hex_colors(up_doc) <= set(LIGHT_LEDGER_PALETTE.values())

    # Non-finite / out-of-range densities guarded
    wild_bins = [
        eng.HeatmapBin(0, 0, 16, 0, float("nan"), 0, 0, False),
        eng.HeatmapBin(1, 16, 32, 0, float("inf"), 0, 0, False),
        eng.HeatmapBin(2, 32, 48, 0, float("-inf"), 0, 0, False),
        eng.HeatmapBin(3, 48, 64, 0, -5.0, 0, 0, False),
        eng.HeatmapBin(4, 64, 80, 16, 99.0, 0, 0, False),
    ]
    wild_doc = wmod.render_heatmap_text(snap, wild_bins, 40, DARK_CUSTOM_PALETTE)
    assert len(wild_doc.plain.splitlines()) == 2
    for ln in wild_doc.plain.splitlines():
        assert cell_len(ln) <= 40

    # Invalid / pre-layout / oversized widths clamped cleanly
    for bad_w, expected_cap in (
        (0, wmod.MIN_HEATMAP_RENDER_WIDTH),
        (-12, wmod.MIN_HEATMAP_RENDER_WIDTH),
        (True, wmod.MIN_HEATMAP_RENDER_WIDTH),
        ("wide", wmod.MIN_HEATMAP_RENDER_WIDTH),
        (1000, wmod.MAX_HEATMAP_RENDER_WIDTH),
    ):
        d = wmod.render_heatmap_text(snap, bins_8, bad_w, DARK_CUSTOM_PALETTE)  # type: ignore[arg-type]
        assert isinstance(d, Text) and d.no_wrap is True
        _assert_no_link_or_meta(d)
        assert len(d.plain.splitlines()) == 2
        for ln in d.plain.splitlines():
            assert cell_len(ln) <= expected_cap

    # Empty / None snapshot degrades cleanly
    none_doc = wmod.render_heatmap_text(None, (), 48, DARK_CUSTOM_PALETTE)
    assert len(none_doc.plain.splitlines()) == 2
    for ln in none_doc.plain.splitlines():
        assert cell_len(ln) <= 48


def test_r_fplg_050_flash_heatmap_bar_live_updates_on_query_and_resize(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_a2l_backing_s19(tmp_path / "ovl_hm.s19", with_overlap=True)
    # Add ASCII marker at 0x8020
    extra = s19_path.read_text(encoding="utf-8").splitlines()
    extra.insert(-1, _srec("S1", 0x8020, b"HEATMAP_HIT_TAG!"))
    s19_path.write_text("\n".join(extra) + "\n", encoding="utf-8")

    inspector_cls = _screen_mod().S19InspectorScreen
    heatmap_cls = _widgets_mod().FlashHeatmapBar
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )
            await pilot.pause(0.05)

            bar = screen.query_one("#s19-heatmap", heatmap_cls)
            initial_plain = _plain(bar)
            assert "!" in initial_plain, f"Initial overlap '!' missing: {initial_plain!r}"

            editor = screen.query_one("#s19-query-editor", editor_cls)
            editor.load_text("HEATMAP_HIT_TAG\n0x8020 # pin_tag")
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None and "◆" in _plain(bar),
                msg="FlashHeatmapBar did not update with '◆' pin marker after query",
            )

            # Viewport resize triggers clean re-render within narrower width
            await pilot.resize_terminal(80, 36)
            await pilot.pause(0.1)
            resized_doc = _rendered_text(bar)
            assert len(resized_doc.plain.splitlines()) == 2
            assert "◆" in resized_doc.plain and "!" in resized_doc.plain

            # Direct update_heatmap call updates renderable cleanly
            assert screen.snapshot is not None
            bins = _engine_mod().build_heatmap_bins(
                screen.snapshot, pinned_addresses=[0x8020], width=32
            )
            bar.update_heatmap(screen.snapshot, bins, hit_count=2, pin_count=1)
            await pilot.pause(0.05)
            updated_doc = _rendered_text(bar)
            assert len(updated_doc.plain.splitlines()) == 2
            assert "◆" in updated_doc.plain

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-051 — Query triggers, QueryEditor standalone, monotonic gen, pre-load
# ---------------------------------------------------------------------------


def test_r_fplg_051_query_triggers_work_from_editor_and_table_focus(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_s19_from_chunks(
        tmp_path / "triggers.s19",
        [
            (0x10000000, b"ALPHA_TOKEN_01\x00\x00"),
            (0x10000020, b"BETA_TOKEN_02\x00\x00\x00"),
        ],
    )
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot did not load",
            )
            editor = screen.query_one("#s19-query-editor", editor_cls)
            table = screen.query_one("#s19-hit-table", DataTable)
            assert editor.tab_behavior == "focus"

            triggers: list[tuple[str, str, str]] = [
                ("editor", "f5", "ALPHA_TOKEN_01"),
                ("editor", "ctrl+r", "BETA_TOKEN_02"),
                ("editor", "ctrl+enter", "ALPHA_TOKEN_01"),
                ("editor", "ctrl+j", "BETA_TOKEN_02"),
                ("table", "f5", "ALPHA_TOKEN_01"),
                ("table", "ctrl+r", "BETA_TOKEN_02"),
                ("table", "ctrl+enter", "ALPHA_TOKEN_01"),
                ("table", "ctrl+j", "BETA_TOKEN_02"),
                ("button", "#s19-btn-run", "BETA_TOKEN_02"),
            ]

            for focus_mode, trigger, token in triggers:
                editor.load_text(token)
                if focus_mode == "editor":
                    editor.focus()
                elif focus_mode == "table":
                    table.focus()
                await pilot.pause(0.02)

                if focus_mode == "button":
                    await pilot.click(trigger)
                else:
                    await pilot.press(trigger)

                await _wait_until(
                    pilot,
                    lambda tok=token: screen.last_result is not None
                    and len(screen.last_result.hits) == 1
                    and screen.last_result.hits[0].matched_text == tok,
                    msg=f"Query trigger {trigger!r} from {focus_mode!r} did not run {token!r}",
                )

    asyncio.run(_drive())


def test_r_fplg_051_query_editor_standalone_typing_no_double_and_posts_run_requested() -> None:
    editor_cls = _widgets_mod().QueryEditor

    class _EditorHost(App[None]):
        def __init__(self) -> None:
            super().__init__()
            self.run_requests: int = 0

        def compose(self) -> ComposeResult:
            yield editor_cls(id="qe")

        def on_query_editor_run_requested(self, _event: Any) -> None:
            self.run_requests += 1

    async def _drive() -> None:
        app = _EditorHost()
        async with app.run_test(size=(100, 24)) as pilot:
            ed = app.query_one("#qe", editor_cls)
            assert ed.tab_behavior == "focus"
            ed.focus()
            await pilot.pause()

            await pilot.press("a", "b", "?", "r")
            await pilot.pause()
            assert ed.text == "ab?r", f"Unexpected text (double-typing?): {ed.text!r}"

            for shortcut in ("ctrl+enter", "ctrl+j", "f5", "ctrl+r"):
                before = app.run_requests
                await pilot.press(shortcut)
                await _wait_until(
                    pilot,
                    lambda b=before: app.run_requests == b + 1,
                    msg=f"QueryEditor did not post RunRequested on {shortcut!r}",
                )
            assert ed.text == "ab?r", f"Run shortcut mutated QueryEditor text: {ed.text!r}"

    asyncio.run(_drive())


def test_r_fplg_051_monotonic_query_gen_discards_stale_out_of_order_result(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_s19_from_chunks(
        tmp_path / "gen_race.s19",
        [
            (0x10000000, b"SLOW_FIRST_TOK\x00\x00"),
            (0x10000020, b"FAST_SECOND_TOK\x00"),
        ],
    )
    real_runner = _engine_mod().run_query_list
    slow_started = threading.Event()
    release_slow = threading.Event()
    slow_finished = threading.Event()

    def _gated_runner(snapshot: Any, spec: Any, *args: Any, **kwargs: Any) -> Any:
        raw_joined = "\n".join(line.raw_line for line in spec.lines)
        if "SLOW_FIRST_TOK" in raw_joined:
            slow_started.set()
            release_slow.wait(timeout=5.0)
            res = real_runner(snapshot, spec, *args, **kwargs)
            slow_finished.set()
            return res
        return real_runner(snapshot, spec, *args, **kwargs)

    _patch_engine_and_screen(monkeypatch, "run_query_list", _gated_runner)
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )
            editor = screen.query_one("#s19-query-editor", editor_cls)
            table = screen.query_one("#s19-hit-table", DataTable)

            # Launch generation 1 (blocked on barrier)
            editor.load_text("SLOW_FIRST_TOK")
            screen.action_run_query()
            await _wait_until(
                pilot,
                slow_started.is_set,
                msg="slow generation-1 query did not start",
            )

            # Launch generation 2 (completes immediately)
            editor.load_text("FAST_SECOND_TOK")
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None
                and len(screen.last_result.hits) == 1
                and screen.last_result.hits[0].matched_text == "FAST_SECOND_TOK",
                msg="fast generation-2 query did not finish",
            )

            # Release stale generation 1 so it returns AFTER generation 2
            release_slow.set()
            await _wait_until(
                pilot,
                lambda: slow_finished.is_set() and _workers_idle(app),
                msg="slow generation-1 worker did not complete",
            )
            await pilot.pause(0.1)

            assert screen.last_result is not None
            assert len(screen.last_result.hits) == 1
            assert screen.last_result.hits[0].matched_text == "FAST_SECOND_TOK"
            assert table.row_count == 1
            row_text = " ".join(c.plain for c in table.get_row_at(0))
            assert "FAST_SECOND_TOK" in row_text
            assert "SLOW_FIRST_TOK" not in row_text

    asyncio.run(_drive())


def test_r_fplg_051_initial_query_autoruns_and_failed_load_skips_runner(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "seed_q.s19")
    missing_path = tmp_path / "no_file.s19"
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive_seed() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(
                s19_path,
                pal=DARK_CUSTOM_PALETTE,
                initial_query="BOOTLOADER_V1 # boot",
            )
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None and _workers_idle(app),
                msg="initial_query did not auto-run after snapshot loaded",
            )
            ed = screen.query_one("#s19-query-editor", editor_cls)
            assert "BOOTLOADER_V1" in ed.text
            assert screen.last_result is not None
            assert len(screen.last_result.hits) == 1
            assert screen.query_one("#s19-hit-table", DataTable).row_count == 1

    asyncio.run(_drive_seed())

    # Failed load must not invoke run_query_list on action_run_query
    runner_calls: list[int] = []
    real_runner = _engine_mod().run_query_list

    def _spy_runner(*args: Any, **kwargs: Any) -> Any:
        runner_calls.append(1)
        return real_runner(*args, **kwargs)

    _patch_engine_and_screen(monkeypatch, "run_query_list", _spy_runner)

    async def _drive_failed() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(missing_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: _workers_idle(app)
                and bool(_plain(screen.query_one("#s19-status-strip", Static)).strip()),
                msg="failed load did not settle",
            )
            err_before = _plain(screen.query_one("#s19-status-strip", Static))
            screen.query_one("#s19-query-editor", editor_cls).load_text("BOOTLOADER_V1")
            screen.action_run_query()
            await pilot.pause(0.1)
            assert runner_calls == [], "run_query_list must not run when snapshot load failed"
            assert screen.snapshot is None
            assert _plain(screen.query_one("#s19-status-strip", Static)) == err_before

    asyncio.run(_drive_failed())


def test_r_fplg_051_preload_action_run_query_queues_until_snapshot_loads(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "preload_q.s19")
    real_loader = _engine_mod().load_image_snapshot
    load_started = threading.Event()
    release_load = threading.Event()

    def _gated_loader(*args: Any, **kwargs: Any) -> Any:
        load_started.set()
        release_load.wait(timeout=5.0)
        return real_loader(*args, **kwargs)

    _patch_engine_and_screen(monkeypatch, "load_image_snapshot", _gated_loader)
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(pilot, load_started.is_set, msg="load worker did not start")

            assert screen.snapshot is None
            screen.query_one("#s19-query-editor", editor_cls).load_text("BOOTLOADER_V1")
            screen.action_run_query()
            await pilot.pause(0.05)

            status_during = _plain(screen.query_one("#s19-status-strip", Static)).lower()
            assert "loading" in status_during, (
                f"Expected Loading status while load in flight, got {status_during!r}"
            )

            release_load.set()
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None
                and screen.last_result is not None
                and _workers_idle(app),
                msg="queued pre-load query did not auto-run after snapshot finished loading",
            )
            assert screen.last_result is not None
            assert len(screen.last_result.hits) == 1
            assert screen.last_result.hits[0].matched_text == "BOOTLOADER_V1"

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-052 — Master Hit Table Rich Text cells, status strip, hostile markup
# ---------------------------------------------------------------------------


def test_r_fplg_052_multiline_query_populates_hit_table_and_status_diagnostics(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_s19_from_chunks(
        tmp_path / "multi_q.s19",
        [
            (0x10000000, b"MOTOR_CTRL\x00\x00\x00\x00\x00\x00"),
            (0x10000010, b"PN6125XYZ\x00\x00\x00\x00\x00\x00\x00"),
            (0x10000020, b"SW_1234\x00\x1A\xBB\x20\x00\x00\x00\x00\x00"),
        ],
    )
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    query_text = "\n".join(
        [
            "MOTOR_CTRL # motor",
            "g:PN6??5* # part_glob",
            "r:SW_[0-9]{4} # sw_re",
            "h:1A ?? 20 # hdr_hex",
            "r:[unclosed # bad_syntax",
            "a:Eng_* # missing_a2l",
        ]
    )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )

            editor = screen.query_one("#s19-query-editor", editor_cls)
            table = screen.query_one("#s19-hit-table", DataTable)

            editor.load_text(query_text)
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None
                and table.row_count == 4
                and _workers_idle(app),
                msg="multi-line query did not populate 4 hit rows",
            )

            assert _table_column_labels(table) == [
                "Ln",
                "Kind",
                "Address",
                "Label",
                "Match",
                "Context",
            ]
            rows_plain: list[list[str]] = []
            for r in range(table.row_count):
                row_cells = table.get_row_at(r)
                assert len(row_cells) == 6
                for cell in row_cells:
                    assert isinstance(cell, Text), (
                        f"DataTable cell must be Rich Text, got {type(cell)!r}: {cell!r}"
                    )
                    assert cell.no_wrap is True
                    _assert_no_link_or_meta(cell)
                    _assert_sanitized(cell.plain)
                rows_plain.append([c.plain for c in row_cells])

            joined_rows = "\n".join(" | ".join(r) for r in rows_plain)
            for expected in ("motor", "part_glob", "sw_re", "hdr_hex", "10000000", "10000020"):
                assert expected.lower() in joined_rows.lower(), (
                    f"Missing {expected!r} in hit table rows:\n{joined_rows}"
                )
            assert {r[0].strip() for r in rows_plain} >= {"1", "2", "3", "4"}
            assert {r[1].strip().lower() for r in rows_plain} >= {"txt", "glob", "re", "hex"}

            # Status strip surfaces hit/card counts and first diagnostic (syntax error)
            status_doc = _rendered_text(screen.query_one("#s19-status-strip", Static))
            assert status_doc.no_wrap is True
            _assert_no_link_or_meta(status_doc)
            assert "4" in status_doc.plain
            assert any(
                tok in status_doc.plain.lower()
                for tok in ("syntax", "unterminated", "regex", "err", "l5", "line 5")
            ), f"Syntax error diagnostic missing from status strip: {status_doc.plain!r}"

            # Now run NO_A2L query alone so NO_A2L is the first diagnostic
            editor.load_text("a:Eng_* # missing_a2l")
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None
                and table.row_count == 0
                and "a2l" in _plain(screen.query_one("#s19-status-strip", Static)).lower()
                and _workers_idle(app),
                msg="NO_A2L diagnostic not surfaced in status strip",
            )

    asyncio.run(_drive())


def test_r_fplg_052_hostile_bracketed_hits_and_labels_zero_markup_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_s19_from_chunks(
        tmp_path / "hostile_hits.s19",
        [(0x10000000, b"[/invalid][red]PAYLOAD[bold]\x00\x00\x00\x00")],
    )
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )
            editor = screen.query_one("#s19-query-editor", editor_cls)
            table = screen.query_one("#s19-hit-table", DataTable)

            editor.load_text(
                "t:[/invalid][red]\n"
                "h:5B 2F 69 6E 76 61 6C 69 64 5D # [/bad_label][blue]"
            )
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None
                and table.row_count == 2
                and _workers_idle(app),
                msg="hostile bracketed hit failed to populate DataTable",
            )

            all_plain: list[str] = []
            for r_idx in range(table.row_count):
                cells = table.get_row_at(r_idx)
                for cell in cells:
                    assert isinstance(cell, Text)
                    assert cell.no_wrap is True
                    _assert_no_link_or_meta(cell)
                    all_plain.append(cell.plain)
            row_joined = " ".join(all_plain)
            assert "[/invalid][red]" in row_joined
            assert "[/bad_label][blue]" in row_joined

            lens_doc = _rendered_text(screen.query_one("#s19-hit-lens", Static))
            _assert_no_link_or_meta(lens_doc)

    asyncio.run(_drive())


def test_r_fplg_052_truncation_diagnostic_surfaced_in_status_strip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    # 260 distinct occurrences of "AA" exceeds MAX_HITS_PER_RULE (200)
    payload = b"AA\x00" * 260
    s19_path = _write_s19_from_chunks(tmp_path / "many_hits.s19", [(0x10000000, payload)])
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )
            screen.query_one("#s19-query-editor", editor_cls).load_text("t:AA")
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None and _workers_idle(app),
                msg="truncated query did not finish",
            )
            assert screen.last_result is not None
            assert screen.last_result.truncated is True
            status_plain = _plain(screen.query_one("#s19-status-strip", Static))
            assert "trunc" in status_plain.lower() or "cap" in status_plain.lower(), (
                f"Truncation diagnostic missing from status strip: {status_plain!r}"
            )

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-053 — Live Hit Lens updates on selection & render_nearby_card_text widths
# ---------------------------------------------------------------------------


def test_r_fplg_053_hit_table_selection_updates_live_hit_lens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    lines = [
        _srec("S0", 0, b"LENS"),
        _srec("S3", 0x10000020, b"FIRST_SIG\x00\x00\x00\x00\x00\x00\x00"),
        _srec("S3", 0x10000240, b"SECOND_SIG\x00\x00\x00\x00\x00\x00"),
        # Overlap byte at 0x10000240 so hit 2 carries OVERLAP
        _srec("S3", 0x10000240, b"S"),
        _srec("S7", 0x10000020, b""),
    ]
    s19_path = tmp_path / "lens.s19"
    s19_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )
            editor = screen.query_one("#s19-query-editor", editor_cls)
            table = screen.query_one("#s19-hit-table", DataTable)
            lens = screen.query_one("#s19-hit-lens", Static)

            editor.load_text("FIRST_SIG # first_lbl\nSECOND_SIG # second_lbl")
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: table.row_count == 2 and _workers_idle(app),
                msg="expected 2 hits in Master Hit Table",
            )

            table.focus()
            table.move_cursor(row=1)
            await pilot.press("enter")
            await _wait_until(
                pilot,
                lambda: "10000240" in _plain(lens).upper() and "OVERLAP" in _plain(lens),
                msg="Live Hit Lens did not update on row 1 highlight/selection",
            )
            lens1 = _plain(lens)
            assert "[HIT]" in lens1
            assert "OVERLAP" in lens1
            assert "SECOND_SIG" in lens1 or "second_lbl" in lens1

            table.move_cursor(row=0)
            await pilot.press("enter")
            await _wait_until(
                pilot,
                lambda: "10000020" in _plain(lens).upper() and "[HIT]" in _plain(lens),
                msg="Live Hit Lens did not update back to row 0 hit",
            )
            lens0 = _plain(lens)
            assert "[HIT]" in lens0
            assert "OK" in lens0
            assert "FIRST_SIG" in lens0 or "first_lbl" in lens0

    asyncio.run(_drive())


def test_r_fplg_053_render_nearby_card_text_width_responsive_4_8_16_bytes_per_row(
    tmp_path: Path,
) -> None:
    eng = _engine_mod()
    wmod = _widgets_mod()
    # Include zero, ctrl, ascii, high, ff, gap, target, and overlap bytes
    lines = [
        _srec("S0", 0, b"CARD"),
        _srec("S3", 0x10000000, bytes([0x00, 0x01, 0x41, 0x42, 0x80, 0xAB, 0xFE, 0xFF])),
        # Leave 0x10000008..0x1000000F as a GAP (None values)
        _srec("S3", 0x10000010, b"TARGET_BYTES_123"),
        _srec("S3", 0x10000010, b"T"),  # overlap
        _srec("S7", 0x10000000, b""),
    ]
    s19_path = tmp_path / "card_widths.s19"
    s19_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    snap = eng.load_image_snapshot(s19_path).snapshot
    assert snap is not None

    region = eng.extract_nearby_region(
        snap,
        target_addr=0x10000010,
        target_len=6,
        radius=32,
        source_kind="hit",
        label="hit_demo",
        rule_line=1,
    )
    assert len(region.cells) > 0 and len(region.cells) % 16 == 0

    expected_bpr = {
        28: 4,
        40: 4,
        44: 8,
        72: 8,
        76: 16,
        96: 16,
    }
    for req_w, bpr in expected_bpr.items():
        doc = wmod.render_nearby_card_text(region, DARK_CUSTOM_PALETTE, width=req_w)
        assert isinstance(doc, Text)
        assert doc.no_wrap is True
        _assert_no_link_or_meta(doc)
        text_lines = doc.plain.splitlines()
        for idx, line in enumerate(text_lines):
            assert cell_len(line) <= req_w, (
                f"width={req_w} line {idx} overflowed: cell_len={cell_len(line)} {line!r}"
            )
        byte_rows = [m for ln in text_lines if (m := _BYTE_ROW_RE.match(ln)) is not None]
        assert len(byte_rows) == len(region.cells) // bpr, (
            f"width={req_w}: expected {len(region.cells) // bpr} rows of {bpr} bytes, "
            f"got {len(byte_rows)}"
        )
        for m in byte_rows:
            tokens = m.group(1).split()
            assert len(tokens) == bpr, f"width={req_w}: expected {bpr} bytes/row, got {tokens!r}"
        assert ".." in doc.plain, "Expected '..' gap placeholder for unmapped cells"

    # Non-int / bool / tiny widths guarded safely
    for bad_w, max_allowed in ((True, 72), ("wide", 72), (None, 72), (10, 28)):
        doc = wmod.render_nearby_card_text(region, DARK_CUSTOM_PALETTE, width=bad_w)  # type: ignore[arg-type]
        assert isinstance(doc, Text) and doc.no_wrap is True
        for line in doc.plain.splitlines():
            assert cell_len(line) <= max_allowed


def test_r_fplg_053_render_nearby_card_text_dark_and_light_host_palettes(
    tmp_path: Path,
) -> None:
    eng = _engine_mod()
    wmod = _widgets_mod()
    lines = [
        _srec("S0", 0, b"PAL"),
        _srec("S3", 0x10000000, bytes([0x00, 0x01, 0x41, 0x42, 0x80, 0xFE, 0xFF, 0x43])),
        _srec("S3", 0x10000002, b"A"),  # overlap at 0x10000002
        _srec("S7", 0x10000000, b""),
    ]
    s19_path = tmp_path / "pal_card.s19"
    s19_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    snap = eng.load_image_snapshot(s19_path).snapshot
    assert snap is not None

    region = eng.extract_nearby_region(
        snap, target_addr=0x10000002, target_len=3, radius=16, source_kind="hit", label="pal_hit"
    )
    dark_doc = wmod.render_nearby_card_text(region, DARK_CUSTOM_PALETTE, width=76)
    light_doc = wmod.render_nearby_card_text(
        region, MappingProxyType(LIGHT_LEDGER_PALETTE), width=76
    )

    _assert_no_link_or_meta(dark_doc)
    _assert_no_link_or_meta(light_doc)

    dark_colors = _collect_all_emitted_hex_colors(dark_doc)
    light_colors = _collect_all_emitted_hex_colors(light_doc)

    assert dark_colors and dark_colors <= set(DARK_CUSTOM_PALETTE.values())
    assert light_colors and light_colors <= set(LIGHT_LEDGER_PALETTE.values())
    assert dark_colors != light_colors
    assert DARK_CUSTOM_PALETTE["alert"] in dark_colors
    assert LIGHT_LEDGER_PALETTE["alert"] in light_colors
    assert (
        DARK_CUSTOM_PALETTE["accent"] in dark_colors
        or DARK_CUSTOM_PALETTE["selected"] in dark_colors
    )
    assert (
        LIGHT_LEDGER_PALETTE["accent"] in light_colors
        or LIGHT_LEDGER_PALETTE["selected"] in light_colors
    )


# ---------------------------------------------------------------------------
# R-FPLG-054 — Stacked Nearby Region Cards, A2L details, target_addr=-1 guard
# ---------------------------------------------------------------------------


def test_r_fplg_054_stacked_cards_mount_all_addr_and_a2l_regions_simultaneously(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    folder = tmp_path / "stacked"
    folder.mkdir()
    s19_path = _write_a2l_backing_s19(folder / "ecu.s19", with_overlap=True)
    (folder / "ecu.a2l").write_text(_build_synthetic_a2l_text(), encoding="utf-8")

    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    query_text = "\n".join(
        [
            "0x8000 # pin_ok",
            "0x9000 # pin_gap",
            "a:Eng_SpeedMax # spd",
            "a:Eng_OverLimit # over",
            "a:Cal_OverlapWord # ovl_tag",
        ]
    )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None
                and screen.a2l_index is not None
                and _workers_idle(app),
                msg="snapshot + single-sibling A2L failed to auto-load",
            )

            screen.query_one("#s19-query-editor", editor_cls).load_text(query_text)
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: len(screen.query(".s19-nearby-card")) == 5 and _workers_idle(app),
                msg="expected 5 stacked .s19-nearby-card widgets mounted simultaneously",
            )

            cards = list(screen.query(".s19-nearby-card"))
            assert len(cards) == 5
            assert screen.query_one("#s19-nearby-empty").display is False

            card_texts = [_plain(card) for card in cards]
            for card in cards:
                doc = _rendered_text(card)
                assert doc.no_wrap is True
                _assert_no_link_or_meta(doc)

            combined = "\n---\n".join(card_texts)
            assert "[ADDR]" in combined
            assert "[A2L]" in combined
            assert "pin_ok" in combined and "0x00008000" in combined
            assert "pin_gap" in combined and "0x00009000" in combined
            assert "OK" in combined and "GAP" in combined and "OVERLAP" in combined
            assert "Eng_SpeedMax" in combined and "rpm" in combined and "50" in combined
            assert "raw=" in combined and "phys=" in combined
            assert "[OUT-OF-LIMITS]" in combined
            assert "[OVERLAP]" in combined

    asyncio.run(_drive())


def test_r_fplg_054_unresolved_target_addr_renders_no_addr_and_empty_window() -> None:
    eng = _engine_mod()
    wmod = _widgets_mod()
    unresolved_tag = eng.A2LEnrichedTag(
        name="Unresolved_Sym",
        section="CHARACTERISTIC",
        address=None,
        byte_size=0,
        decode_type="UBYTE",
        raw_available=False,
        raw_value="",
        physical_value="",
        unit="kPa\x1b[31m\u202e",
        conversion_status="NO_ADDR",
        value_outside_limits=False,
        overlap_conflict=False,
    )
    region = eng.NearbyRegion(
        rule_line=1,
        source_kind="a2l",
        label="[/invalid]\x1b[31mUnresolved_Sym\u202e",
        target_addr=-1,
        target_len=1,
        window_start=0,
        window_end=0,
        radius=32,
        status="GAP",
        cells=(),
        a2l_symbol=unresolved_tag,
    )

    doc = wmod.render_nearby_card_text(region, DARK_CUSTOM_PALETTE, width=72)
    assert isinstance(doc, Text) and doc.no_wrap is True
    _assert_no_link_or_meta(doc)
    _assert_sanitized(doc.plain, allow_newlines=True)
    for line in doc.plain.splitlines():
        assert cell_len(line) <= 72

    assert "no addr" in doc.plain
    assert "(no bytes in window)" in doc.plain
    assert "GAP" in doc.plain
    assert "0x-" not in doc.plain
    assert "0x-0000001" not in doc.plain


def test_r_fplg_054_clearing_regions_restores_nearby_empty_without_duplicate_ids(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "cards_cycle.s19", base_addr=0x10000000)
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )
            editor = screen.query_one("#s19-query-editor", editor_cls)
            empty_banner = screen.query_one("#s19-nearby-empty")

            # Run 1: mount 1 card -> hide empty placeholder
            editor.load_text("0x10000000 # first_pin")
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: len(screen.query(".s19-nearby-card")) == 1
                and empty_banner.display is False
                and _workers_idle(app),
                msg="first pin card did not mount",
            )

            # Run 2: 0 regions -> restore empty placeholder without DuplicateIds
            editor.load_text("t:NOT_PRESENT_AT_ALL")
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: len(screen.query(".s19-nearby-card")) == 0
                and empty_banner.display is True
                and _workers_idle(app),
                msg="empty banner not restored after clearing regions",
            )

            # Run 3: mount 2 cards -> hide empty placeholder again
            editor.load_text("0x10000000 # p1\n0x10000010 # p2")
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: len(screen.query(".s19-nearby-card")) == 2
                and empty_banner.display is False
                and _workers_idle(app),
                msg="re-populating 2 cards failed",
            )

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-055 — Radius cycling 16 / 32 / 64 / 128 and real region re-extraction
# ---------------------------------------------------------------------------


def test_r_fplg_055_radius_cycle_updates_labels_before_query(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "rad_labels.s19")
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )
            assert screen.last_result is None
            btn_radius = screen.query_one("#s19-btn-radius", Button)
            footer = screen.query_one("#s19-footer", Static)
            editor = screen.query_one("#s19-query-editor", editor_cls)
            table = screen.query_one("#s19-hit-table", DataTable)

            assert screen.active_radius == 32
            assert "32" in _button_label_plain(btn_radius)
            assert "32" in _plain(footer)

            # Ctrl+B inside editor -> 64
            editor.focus()
            await pilot.pause(0.02)
            await pilot.press("ctrl+b")
            await pilot.pause(0.05)
            assert screen.active_radius == 64
            assert "64" in _button_label_plain(btn_radius)
            assert "64" in _plain(footer)

            # Click #s19-btn-radius -> 128
            await pilot.click("#s19-btn-radius")
            await pilot.pause(0.05)
            assert screen.active_radius == 128
            assert "128" in _button_label_plain(btn_radius)
            assert "128" in _plain(footer)

            # 'r' outside editor -> 16
            table.focus()
            await pilot.pause(0.02)
            await pilot.press("r")
            await pilot.pause(0.05)
            assert screen.active_radius == 16
            assert "16" in _button_label_plain(btn_radius)
            assert "16" in _plain(footer)

            # 'r' again wraps to 32
            await pilot.press("r")
            await pilot.pause(0.05)
            assert screen.active_radius == 32
            assert "32" in _button_label_plain(btn_radius)
            assert "32" in _plain(footer)

    asyncio.run(_drive())


def test_r_fplg_055_radius_cycle_reextracts_hit_lens_and_stacked_cards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    # 512 contiguous bytes centered at 0x10000100 so +-16/32/64/128 stay in-range
    buf = bytearray(bytes(range(256)) * 2)
    marker = b"MID_RADIUS_TAG"
    buf[0x100 : 0x100 + len(marker)] = marker
    s19_path = _write_s19_from_chunks(
        tmp_path / "rad_reextract.s19", [(0x10000000, bytes(buf))]
    )

    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )
            editor = screen.query_one("#s19-query-editor", editor_cls)
            table = screen.query_one("#s19-hit-table", DataTable)
            lens = screen.query_one("#s19-hit-lens", Static)

            editor.load_text("MID_RADIUS_TAG # hit_mid\n0x10000100 # pin_mid")
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None
                and table.row_count == 1
                and len(screen.query(".s19-nearby-card")) == 1
                and _workers_idle(app),
                msg="initial radius-32 query did not finish",
            )
            table.focus()
            table.move_cursor(row=0)
            await pilot.press("enter")
            await _wait_until(
                pilot,
                lambda: "+-32B" in _plain(lens),
                msg="initial radius-32 Live Hit Lens did not render",
            )
            assert screen.last_result is not None
            cells_32 = len(screen.last_result.nearby_regions[0].cells)
            assert "+-32B" in _plain(screen.query(".s19-nearby-card").first())

            # Edit editor text WITHOUT running query to prove cycle_radius re-extracts
            # existing regions rather than executing un-submitted editor text
            editor.load_text("0x10000000 # unsent_edit")

            # Cycle 32 -> 64 via Ctrl+B
            await pilot.press("ctrl+b")
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None
                and screen.last_result.nearby_regions[0].radius == 64
                and "+-64B" in _plain(lens)
                and "+-64B" in _plain(screen.query(".s19-nearby-card").first())
                and _workers_idle(app),
                msg="radius 64 re-extraction did not update lens and stacked card",
            )
            cells_64 = len(screen.last_result.nearby_regions[0].cells)
            assert cells_64 > cells_32
            assert screen.last_result.nearby_regions[0].label == "pin_mid"

            # Cycle 64 -> 128 via button
            await pilot.click("#s19-btn-radius")
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None
                and screen.last_result.nearby_regions[0].radius == 128
                and "+-128B" in _plain(lens)
                and "+-128B" in _plain(screen.query(".s19-nearby-card").first())
                and _workers_idle(app),
                msg="radius 128 re-extraction did not update lens and stacked card",
            )
            cells_128 = len(screen.last_result.nearby_regions[0].cells)
            assert cells_128 > cells_64

            # Cycle 128 -> 16 via 'r' on table focus
            table.focus()
            await pilot.pause(0.02)
            await pilot.press("r")
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None
                and screen.last_result.nearby_regions[0].radius == 16
                and "+-16B" in _plain(lens)
                and "+-16B" in _plain(screen.query(".s19-nearby-card").first())
                and _workers_idle(app),
                msg="radius 16 re-extraction did not update lens and stacked card",
            )
            cells_16 = len(screen.last_result.nearby_regions[0].cells)
            assert cells_16 < cells_32

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-056 — Inline NotationCheatStrip & non-interception inside editor
# ---------------------------------------------------------------------------


def test_r_fplg_056_cheat_strip_mounted_with_all_inline_notation_tokens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "cheat.s19")
    inspector_cls = _screen_mod().S19InspectorScreen
    strip_cls = _widgets_mod().NotationCheatStrip
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )
            editor = screen.query_one("#s19-query-editor", editor_cls)
            strip = screen.query_one("#s19-cheat-strip", strip_cls)

            strip_doc = _rendered_text(strip)
            _assert_no_link_or_meta(strip_doc)
            assert len(strip_doc.plain.splitlines()) == 1
            for token in ("t:", "g:", "r:", "r!:", "h:", "0x", "a:", "#", "?"):
                assert token in strip_doc.plain, (
                    f"Cheat strip missing token {token!r}: {strip_doc.plain!r}"
                )
            assert strip.region.y >= editor.region.y

            if hasattr(strip, "compose_strip"):
                direct = strip.compose_strip()
                assert isinstance(direct, Text)
                assert len(direct.plain.splitlines()) == 1
                for token in ("t:", "g:", "r:", "r!:", "h:", "0x", "a:", "#", "?"):
                    assert token in direct.plain

    asyncio.run(_drive())


def test_r_fplg_056_editor_never_intercepts_question_r_or_a(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "no_steal.s19")
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )
            editor = screen.query_one("#s19-query-editor", editor_cls)
            editor.load_text("")
            editor.focus()
            await pilot.pause(0.02)

            await pilot.press("?", "r", "a")
            await pilot.pause(0.05)

            assert editor.text == "?ra", f"Expected literal '?ra' in editor, got {editor.text!r}"
            assert app.screen is screen, "Typing ?, r, a inside editor must not push a modal"
            assert screen.active_radius == 32, "Typing 'r' inside editor must not cycle radius"

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-057 — NotationGuideModal triggers, complete guide content, and dismiss
# ---------------------------------------------------------------------------


def test_r_fplg_057_guide_opens_from_f1_question_and_button_with_all_rows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "guide_open.s19")
    inspector_cls = _screen_mod().S19InspectorScreen
    guide_cls = _widgets_mod().NotationGuideModal
    editor_cls = _widgets_mod().QueryEditor
    guide_hints = _query_mod().build_notation_guide()

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )

            # 1) F1 opens guide even while focus is inside QueryEditor
            screen.query_one("#s19-query-editor", editor_cls).focus()
            await pilot.pause(0.02)
            await pilot.press("f1")
            await _wait_until(
                pilot,
                lambda: isinstance(app.screen, guide_cls),
                msg="F1 inside editor did not open NotationGuideModal",
            )

            guide_box = app.screen.query_one("#s19-guide-box")
            app.screen.query_one("#s19-guide-body")
            guide_text = _collect_widget_text(guide_box)
            for hint in guide_hints:
                assert hint.syntax in guide_text or hint.example in guide_text, (
                    f"NotationGuideModal missing hint row {hint.kind!r} ({hint.syntax!r})"
                )
            for required_token in ("a2l:", "hex:", "F5", "Ctrl+R", "Ctrl+L", "Ctrl+B", "Esc"):
                assert required_token.lower() in guide_text.lower(), (
                    f"NotationGuideModal missing {required_token!r}"
                )

            await pilot.press("escape")
            await _wait_until(pilot, lambda: app.screen is screen, msg="Esc did not close guide")

            # 2) '?' outside editor opens guide
            screen.query_one("#s19-hit-table", DataTable).focus()
            await pilot.pause(0.02)
            await pilot.press("question_mark")
            await _wait_until(
                pilot,
                lambda: isinstance(app.screen, guide_cls),
                msg="'?' outside editor did not open NotationGuideModal",
            )
            await pilot.press("escape")
            await _wait_until(pilot, lambda: app.screen is screen, msg="Esc did not close guide")

            # 3) #s19-btn-guide button opens guide
            await pilot.click("#s19-btn-guide")
            await _wait_until(
                pilot,
                lambda: isinstance(app.screen, guide_cls),
                msg="#s19-btn-guide did not open NotationGuideModal",
            )

    asyncio.run(_drive())


def test_r_fplg_057_guide_dismisses_on_esc_question_q_and_button_preserving_inspector(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "guide_dismiss.s19")
    inspector_cls = _screen_mod().S19InspectorScreen
    guide_cls = _widgets_mod().NotationGuideModal

    async def _drive() -> None:
        inspector_dismissed: list[Any] = []
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen, callback=inspector_dismissed.append)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )

            for closer in ("escape", "question_mark", "q", "#s19-guide-close"):
                await pilot.press("f1")
                await _wait_until(
                    pilot,
                    lambda: isinstance(app.screen, guide_cls),
                    msg="F1 did not open NotationGuideModal",
                )
                if closer.startswith("#"):
                    await pilot.click(closer)
                else:
                    await pilot.press(closer)
                await _wait_until(
                    pilot,
                    lambda: app.screen is screen,
                    msg=f"NotationGuideModal did not dismiss via {closer!r}",
                )
                assert inspector_dismissed == [], (
                    f"Dismissing guide via {closer!r} must NOT dismiss S19InspectorScreen"
                )
                assert screen.is_mounted

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-058 — discover_sibling_a2l_files & auto-load rules (0 / 1 / symlink / 2+)
# ---------------------------------------------------------------------------


def test_r_fplg_058_discover_sibling_a2l_files_filters_sorts_caps_and_guards(
    tmp_path: Path,
) -> None:
    wmod = _widgets_mod()
    discover = wmod.discover_sibling_a2l_files

    # Folder with 1 regular mixed-case .A2L + symlink + dir + FIFO + .txt
    mixed = tmp_path / "mixed"
    mixed.mkdir()
    reg_a2l = mixed / "Ecu_Main.A2L"
    reg_a2l.write_text("ASAP2_VERSION 1 71\n", encoding="utf-8")
    os.symlink(reg_a2l, mixed / "link.a2l")
    (mixed / "subdir.a2l").mkdir()
    (mixed / ".a2l").write_text("ASAP2_VERSION 1 71\n", encoding="utf-8")
    (mixed / "notes.txt").write_text("ignore", encoding="utf-8")
    if hasattr(os, "mkfifo"):
        os.mkfifo(mixed / "pipe.a2l")

    assert discover(mixed / "fw.s19") == (reg_a2l,)

    # 55 siblings with mixed case: must sort case-insensitively BEFORE capping at 50
    many = tmp_path / "many"
    many.mkdir()
    names = [f"{'Z' if i % 2 == 0 else 'a'}_{i:02d}.a2l" for i in range(55)]
    for name in names:
        (many / name).write_text("ASAP2_VERSION 1 71\n", encoding="utf-8")

    expected_sorted_50 = tuple(
        many / n for n in sorted(names, key=lambda s: s.lower())[:50]
    )
    found = discover(many / "fw.s19")
    assert len(found) == wmod.MAX_SIBLING_A2L_CANDIDATES == 50
    assert found == expected_sorted_50
    assert discover(many / "fw.s19", limit=3) == expected_sorted_50[:3]
    assert discover(many / "fw.s19", limit=0) == ()
    assert discover(many / "fw.s19", limit=-5) == ()

    # Invalid inputs degrade cleanly to () without raising
    assert discover("fw.s19") == ()  # type: ignore[arg-type]
    assert discover(None) == ()  # type: ignore[arg-type]
    assert discover(Path("bad\x00dir/fw.s19")) == ()
    assert discover(mixed / "fw.s19", limit=True) == ()  # type: ignore[arg-type]
    assert discover(mixed / "fw.s19", limit=False) == ()  # type: ignore[arg-type]
    assert discover(tmp_path / "no_such_dir" / "fw.s19") == ()


def test_r_fplg_058_auto_load_single_sibling_and_ignore_zero_or_symlink(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    inspector_cls = _screen_mod().S19InspectorScreen

    # Case 0 siblings
    d0 = tmp_path / "sib0"
    d0.mkdir()
    s19_0 = _write_a2l_backing_s19(d0 / "fw0.s19")

    # Case 1 regular sibling
    d1 = tmp_path / "sib1"
    d1.mkdir()
    s19_1 = _write_a2l_backing_s19(d1 / "fw1.s19")
    a2l_1 = d1 / "single_ecu.a2l"
    a2l_1.write_text(_build_synthetic_a2l_text(), encoding="utf-8")

    # Case 1 symlink sibling (must NOT auto-load)
    dsym = tmp_path / "sib_sym"
    dsym.mkdir()
    s19_sym = _write_a2l_backing_s19(dsym / "fwsym.s19")
    os.symlink(a2l_1, dsym / "linked.a2l")

    real_a2l_loader = _engine_mod().load_a2l_index
    a2l_tids: list[int] = []

    def _spy_a2l_loader(*args: Any, **kwargs: Any) -> Any:
        a2l_tids.append(threading.get_ident())
        return real_a2l_loader(*args, **kwargs)

    _patch_engine_and_screen(monkeypatch, "load_a2l_index", _spy_a2l_loader)

    async def _drive() -> None:
        ui_tid = threading.get_ident()
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            # 0 siblings
            scr0 = inspector_cls(s19_0, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(scr0)
            await _wait_until(
                pilot, lambda: scr0.snapshot is not None and _workers_idle(app)
            )
            await pilot.pause(0.05)
            assert scr0.a2l_index is None
            await pilot.press("escape")
            await pilot.pause(0.05)

            # 1 regular sibling -> auto-loaded off UI thread
            scr1 = inspector_cls(s19_1, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(scr1)
            await _wait_until(
                pilot,
                lambda: scr1.snapshot is not None
                and scr1.a2l_index is not None
                and _workers_idle(app),
                msg="single regular sibling .a2l was not auto-loaded",
            )
            assert scr1.a2l_index is not None
            assert scr1.a2l_index.path == a2l_1
            assert a2l_tids and a2l_tids[0] != ui_tid
            assert "single_ecu.a2l" in _plain(scr1.query_one("#s19-header", Static))
            await pilot.press("escape")
            await pilot.pause(0.05)

            # 1 symlink sibling -> ignored, NOT auto-loaded
            scr_s = inspector_cls(s19_sym, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(scr_s)
            await _wait_until(
                pilot, lambda: scr_s.snapshot is not None and _workers_idle(app)
            )
            await pilot.pause(0.1)
            assert scr_s.a2l_index is None, "Symlink sibling .a2l must NOT be auto-loaded"

    asyncio.run(_drive())


def test_r_fplg_058_multiple_siblings_report_count_without_auto_attaching(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    folder = tmp_path / "sib_multi"
    folder.mkdir()
    s19_path = _write_a2l_backing_s19(folder / "fw_multi.s19")
    for name in ("alpha.a2l", "beta.a2l", "gamma.a2l"):
        (folder / name).write_text(_build_synthetic_a2l_text(), encoding="utf-8")

    inspector_cls = _screen_mod().S19InspectorScreen

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None and _workers_idle(app),
                msg="snapshot failed to load",
            )
            await pilot.pause(0.1)

            assert screen.a2l_index is None, "Must NOT auto-attach when multiple siblings exist"
            header_plain = _plain(screen.query_one("#s19-header", Static))
            status_plain = _plain(screen.query_one("#s19-status-strip", Static))
            assert "3" in header_plain or "3" in status_plain, (
                f"Expected sibling count '3' reported; header={header_plain!r}, "
                f"status={status_plain!r}"
            )
            assert "A2L" in header_plain

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-059 — A2LPickerModal triggers, Rich Text options, attach/detach, no .resolve()
# ---------------------------------------------------------------------------


def test_r_fplg_059_a2l_picker_triggers_cancel_and_empty_attach_noop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    folder = tmp_path / "picker_empty"
    folder.mkdir()
    s19_path = _write_clean_s19(folder / "fw.s19")

    inspector_cls = _screen_mod().S19InspectorScreen
    picker_cls = _widgets_mod().A2LPickerModal
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        inspector_dismissed: list[Any] = []
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen, callback=inspector_dismissed.append)
            await _wait_until(
                pilot, lambda: screen.snapshot is not None and _workers_idle(app)
            )

            # 1) Ctrl+L from editor focus opens picker
            screen.query_one("#s19-query-editor", editor_cls).focus()
            await pilot.pause(0.02)
            await pilot.press("ctrl+l")
            await _wait_until(
                pilot,
                lambda: isinstance(app.screen, picker_cls),
                msg="Ctrl+L did not open A2LPickerModal",
            )

            # Clicking [Attach] with empty input & 0 candidates is a safe no-op
            await pilot.click("#s19-a2l-btn-attach")
            await pilot.pause(0.05)
            assert isinstance(app.screen, picker_cls), (
                "Empty Attach must stay open as a safe no-op"
            )
            assert not any(
                name == "A2LPickerModal" and res == ("attach", None)
                for name, res in app.modal_results
            ), f"Forbidden ('attach', None) emitted: {app.modal_results!r}"

            # Esc cancels picker without closing inspector
            await pilot.press("escape")
            await _wait_until(pilot, lambda: app.screen is screen)
            assert ("A2LPickerModal", ("cancel", None)) in app.modal_results
            assert inspector_dismissed == []

            # 2) 'a' outside editor opens picker; [Cancel] button cancels
            screen.query_one("#s19-hit-table", DataTable).focus()
            await pilot.pause(0.02)
            await pilot.press("a")
            await _wait_until(
                pilot,
                lambda: isinstance(app.screen, picker_cls),
                msg="'a' outside editor did not open A2LPickerModal",
            )
            await pilot.click("#s19-a2l-btn-cancel")
            await _wait_until(pilot, lambda: app.screen is screen)
            assert inspector_dismissed == []

            # 3) #s19-btn-a2l opens picker
            await pilot.click("#s19-btn-a2l")
            await _wait_until(
                pilot,
                lambda: isinstance(app.screen, picker_cls),
                msg="#s19-btn-a2l did not open A2LPickerModal",
            )
            await pilot.press("escape")
            await _wait_until(pilot, lambda: app.screen is screen)

    asyncio.run(_drive())


def test_r_fplg_059_a2l_picker_bracketed_candidate_attach_reruns_a2l_query_and_detach(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    folder = tmp_path / "picker_bracket"
    folder.mkdir()
    s19_path = _write_a2l_backing_s19(folder / "fw.s19", with_overlap=True)
    bracket_a2l = folder / "[link=evil.test][red]cal.a2l"
    bracket_a2l.write_text(_build_synthetic_a2l_text(), encoding="utf-8")
    other_a2l = folder / "other.a2l"
    other_a2l.write_text(
        _build_synthetic_a2l_text(include_defaults=False, extra_tags=[("Other_Only", 0x8005)]),
        encoding="utf-8",
    )

    inspector_cls = _screen_mod().S19InspectorScreen
    picker_cls = _widgets_mod().A2LPickerModal
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot, lambda: screen.snapshot is not None and _workers_idle(app)
            )
            assert screen.a2l_index is None

            # Run an a: query before attaching -> 0 cards, NO_A2L
            screen.query_one("#s19-query-editor", editor_cls).load_text("a:Eng_SpeedMax # spd")
            screen.action_run_query()
            await _wait_until(
                pilot, lambda: screen.last_result is not None and _workers_idle(app)
            )
            assert len(screen.query(".s19-nearby-card")) == 0

            # Open A2LPickerModal and inspect Rich Text option prompts
            await pilot.press("ctrl+l")
            await _wait_until(pilot, lambda: isinstance(app.screen, picker_cls))
            opt_list = app.screen.query_one("#s19-a2l-list", OptionList)
            assert opt_list.option_count == 2

            bracket_idx: int | None = None
            for i in range(opt_list.option_count):
                prompt = opt_list.get_option_at_index(i).prompt
                assert isinstance(prompt, Text), (
                    f"OptionList prompt must be Rich Text, got {type(prompt)!r}"
                )
                _assert_no_link_or_meta(prompt)
                if "[link=evil.test][red]cal.a2l" in prompt.plain:
                    bracket_idx = i
            assert bracket_idx is not None, "Bracketed .a2l filename not rendered literally"

            # Highlight bracketed candidate and click Attach
            opt_list.highlighted = bracket_idx
            await pilot.pause(0.02)
            await pilot.click("#s19-a2l-btn-attach")

            # Modal returns original Path -> loads A2L off thread -> auto-reruns a: query!
            await _wait_until(
                pilot,
                lambda: app.screen is screen
                and screen.a2l_index is not None
                and len(screen.query(".s19-nearby-card")) == 1
                and _workers_idle(app),
                msg="attaching bracketed .a2l did not load and auto-rerun a: query",
            )
            assert screen.a2l_index is not None
            assert screen.a2l_index.path == bracket_a2l
            assert ("A2LPickerModal", ("attach", bracket_a2l)) in app.modal_results
            card_text = _plain(screen.query(".s19-nearby-card").first())
            assert "[A2L]" in card_text and "Eng_SpeedMax" in card_text and "rpm" in card_text

            # Detach clears a2l_index and automatically re-runs query clearing the card
            await pilot.press("ctrl+l")
            await _wait_until(pilot, lambda: isinstance(app.screen, picker_cls))
            await pilot.click("#s19-a2l-btn-detach")
            await _wait_until(
                pilot,
                lambda: app.screen is screen
                and screen.a2l_index is None
                and len(screen.query(".s19-nearby-card")) == 0
                and _workers_idle(app),
                msg="Detach did not clear a2l_index and re-run active query",
            )
            assert ("A2LPickerModal", ("detach", None)) in app.modal_results

    asyncio.run(_drive())


def test_r_fplg_059_a2l_picker_manual_input_precedence_and_no_symlink_resolve(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    outside = tmp_path / "outside_target.a2l"
    outside.write_text(_build_synthetic_a2l_text(), encoding="utf-8")

    work = tmp_path / "work"
    work.mkdir()
    s19_path = _write_a2l_backing_s19(work / "fw.s19")
    alpha = work / "alpha.a2l"
    alpha.write_text(
        _build_synthetic_a2l_text(include_defaults=False, extra_tags=[("Alpha_Sym", 0x8000)]),
        encoding="utf-8",
    )
    beta = work / "beta.a2l"
    beta.write_text(
        _build_synthetic_a2l_text(include_defaults=False, extra_tags=[("Beta_Sym", 0x8001)]),
        encoding="utf-8",
    )
    rel_link = work / "rel_link.a2l"
    os.symlink("../outside_target.a2l", rel_link)

    inspector_cls = _screen_mod().S19InspectorScreen
    picker_cls = _widgets_mod().A2LPickerModal

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot, lambda: screen.snapshot is not None and _workers_idle(app)
            )

            # 1) Manual input wins over highlighted OptionList item
            await pilot.press("ctrl+l")
            await _wait_until(pilot, lambda: isinstance(app.screen, picker_cls))
            opt_list = app.screen.query_one("#s19-a2l-list", OptionList)
            opt_list.highlighted = 0  # alpha.a2l
            inp = app.screen.query_one("#s19-a2l-input", Input)
            inp.value = "beta.a2l"
            await pilot.pause(0.02)
            await pilot.click("#s19-a2l-btn-attach")
            await _wait_until(
                pilot,
                lambda: app.screen is screen
                and screen.a2l_index is not None
                and screen.a2l_index.path == beta
                and _workers_idle(app),
                msg="manual input did not override highlighted list candidate",
            )
            assert ("A2LPickerModal", ("attach", beta)) in app.modal_results

            # Detach before testing relative symlink refusal
            await pilot.press("ctrl+l")
            await _wait_until(pilot, lambda: isinstance(app.screen, picker_cls))
            await pilot.click("#s19-a2l-btn-detach")
            await _wait_until(
                pilot,
                lambda: app.screen is screen and screen.a2l_index is None and _workers_idle(app),
            )

            # 2) Relative symlink path joined WITHOUT .resolve() -> rejected by load_a2l_index
            await pilot.press("ctrl+l")
            await _wait_until(pilot, lambda: isinstance(app.screen, picker_cls))
            inp2 = app.screen.query_one("#s19-a2l-input", Input)
            inp2.value = "rel_link.a2l"
            inp2.focus()
            await pilot.pause(0.02)
            await pilot.press("enter")  # exercises Input.Submitted too
            await _wait_until(
                pilot,
                lambda: app.screen is screen
                and _workers_idle(app)
                and any(
                    tok in _plain(screen.query_one("#s19-status-strip", Static)).lower()
                    for tok in ("symlink", "refused", "error", "failed")
                ),
                msg="relative symlink manual path was not rejected by load_a2l_index",
            )
            attach_events = [
                res for name, res in app.modal_results if name == "A2LPickerModal" and res[0] == "attach"
            ]
            last_attached = attach_events[-1][1]
            assert last_attached == rel_link and os.path.islink(last_attached), (
                f"A2LPickerModal must NOT dereference relative symlinks: got {last_attached!r}"
            )
            assert screen.a2l_index is None, "Relative symlink .a2l must NOT be loaded"

            # 3) Embedded NUL in manual input stays open without emitting attach
            before_count = len(app.modal_results)
            await pilot.press("ctrl+l")
            await _wait_until(pilot, lambda: isinstance(app.screen, picker_cls))
            app.screen.query_one("#s19-a2l-input", Input).value = "bad\x00.a2l"
            await pilot.click("#s19-a2l-btn-attach")
            await pilot.pause(0.05)
            assert isinstance(app.screen, picker_cls), (
                "Embedded-NUL manual input must not dismiss modal with attach"
            )
            assert len(app.modal_results) == before_count

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-060 — Failed A2L attach shows sanitized error and retains snapshot
# ---------------------------------------------------------------------------


def test_r_fplg_060_missing_and_bracketed_a2l_error_retains_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    folder = tmp_path / "a2l_err_missing"
    folder.mkdir()
    s19_path = _write_clean_s19(folder / "fw.s19")
    inspector_cls = _screen_mod().S19InspectorScreen
    picker_cls = _widgets_mod().A2LPickerModal

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot, lambda: screen.snapshot is not None and _workers_idle(app)
            )
            original_snap = screen.snapshot
            assert original_snap is not None

            for hostile_name in (
                "[/invalid][red]\x1b[31m.a2l",
                "[link=evil.test][red]\x1b[31m\u202e.a2l",
            ):
                await pilot.press("ctrl+l")
                await _wait_until(pilot, lambda: isinstance(app.screen, picker_cls))
                app.screen.query_one("#s19-a2l-input", Input).value = hostile_name
                await pilot.click("#s19-a2l-btn-attach")
                await _wait_until(
                    pilot,
                    lambda: app.screen is screen
                    and _workers_idle(app)
                    and any(
                        tok in _plain(screen.query_one("#s19-status-strip", Static)).lower()
                        for tok in ("not found", "error", "failed", "a2l", "cannot")
                    ),
                    msg=f"A2L error not surfaced for {hostile_name!r}",
                )
                status_doc = _rendered_text(screen.query_one("#s19-status-strip", Static))
                _assert_no_link_or_meta(status_doc)
                _assert_sanitized(status_doc.plain)
                assert screen.snapshot is original_snap, "Snapshot must be retained on A2L error"
                assert screen.a2l_index is None

    asyncio.run(_drive())


def test_r_fplg_060_symlink_and_unreadable_a2l_error_retains_snapshot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    outside = tmp_path / "ext.a2l"
    outside.write_text(_build_synthetic_a2l_text(), encoding="utf-8")

    folder = tmp_path / "a2l_err_bad"
    folder.mkdir()
    s19_path = _write_clean_s19(folder / "fw.s19")
    os.symlink(outside, folder / "sym_bad.a2l")
    (folder / "dir_bad.a2l").mkdir()

    inspector_cls = _screen_mod().S19InspectorScreen
    picker_cls = _widgets_mod().A2LPickerModal

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot, lambda: screen.snapshot is not None and _workers_idle(app)
            )
            original_snap = screen.snapshot
            assert original_snap is not None

            for bad_name in ("sym_bad.a2l", "dir_bad.a2l"):
                await pilot.press("ctrl+l")
                await _wait_until(pilot, lambda: isinstance(app.screen, picker_cls))
                app.screen.query_one("#s19-a2l-input", Input).value = bad_name
                await pilot.click("#s19-a2l-btn-attach")
                await _wait_until(
                    pilot,
                    lambda: app.screen is screen
                    and _workers_idle(app)
                    and any(
                        tok in _plain(screen.query_one("#s19-status-strip", Static)).lower()
                        for tok in ("symlink", "regular", "refused", "error", "failed")
                    ),
                    msg=f"A2L error not surfaced for {bad_name!r}",
                )
                status_doc = _rendered_text(screen.query_one("#s19-status-strip", Static))
                _assert_no_link_or_meta(status_doc)
                _assert_sanitized(status_doc.plain)
                assert screen.snapshot is original_snap
                assert screen.a2l_index is None

    asyncio.run(_drive())


# ---------------------------------------------------------------------------
# R-FPLG-061 — Strict bool False dismiss, read-only, no export, worker teardown
# ---------------------------------------------------------------------------


def test_r_fplg_061_esc_and_close_button_dismiss_strict_false_readonly_no_export(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    work = tmp_path / "readonly_dir"
    work.mkdir()
    s19_path = _write_clean_s19(work / "readonly.s19")
    bytes_before = s19_path.read_bytes()
    mtime_before = s19_path.stat().st_mtime_ns
    entries_before = sorted(p.name for p in work.iterdir())

    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    # Static check: zero export/save actions or bindings on S19InspectorScreen
    for attr_name in dir(inspector_cls):
        if attr_name.startswith("action_"):
            lower = attr_name.lower()
            assert "export" not in lower and "save" not in lower and "write" not in lower, (
                f"Forbidden mutating/export action found: {attr_name}"
            )
    for binding in getattr(inspector_cls, "BINDINGS", ()):
        b_text = f"{getattr(binding, 'action', binding)} {getattr(binding, 'description', '')}".lower()
        assert "export" not in b_text and "save" not in b_text, (
            f"Forbidden export/save binding found: {binding!r}"
        )

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            # 1) Esc dismisses with strict bool False
            res_esc: list[Any] = []
            scr1 = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(scr1, callback=res_esc.append)
            await _wait_until(
                pilot, lambda: scr1.snapshot is not None and _workers_idle(app)
            )
            scr1.query_one("#s19-query-editor", editor_cls).load_text("BOOTLOADER_V1\n0x10000000")
            scr1.action_run_query()
            await _wait_until(
                pilot, lambda: scr1.last_result is not None and _workers_idle(app)
            )

            for btn in scr1.query(Button):
                b_ident = f"{btn.id or ''} {_button_label_plain(btn)}".lower()
                assert "export" not in b_ident and "save" not in b_ident, (
                    f"Forbidden export/save button found: {b_ident!r}"
                )

            await pilot.press("escape")
            await _wait_until(pilot, lambda: len(res_esc) == 1, msg="Esc did not dismiss")
            assert type(res_esc[0]) is bool and res_esc[0] is False

            # 2) #s19-btn-close dismisses with strict bool False
            res_btn: list[Any] = []
            scr2 = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(scr2, callback=res_btn.append)
            await _wait_until(
                pilot, lambda: scr2.snapshot is not None and _workers_idle(app)
            )
            await pilot.click("#s19-btn-close")
            await _wait_until(pilot, lambda: len(res_btn) == 1, msg="Close button did not dismiss")
            assert type(res_btn[0]) is bool and res_btn[0] is False

    asyncio.run(_drive())

    assert s19_path.read_bytes() == bytes_before
    assert s19_path.stat().st_mtime_ns == mtime_before
    assert sorted(p.name for p in work.iterdir()) == entries_before


def test_r_fplg_061_mid_load_dismiss_with_inflight_worker_zero_no_active_app_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "inflight.s19")
    real_loader = _engine_mod().load_image_snapshot
    inspector_cls = _screen_mod().S19InspectorScreen
    real_worker_fn = inspector_cls._load_initial_worker

    # Scenario A: dismiss modal mid-load while host app stays alive
    started_a = threading.Event()
    release_a = threading.Event()
    worker_done_a = threading.Event()
    worker_errors: list[BaseException] = []

    def _loader_a(*args: Any, **kwargs: Any) -> Any:
        started_a.set()
        release_a.wait(timeout=5.0)
        return real_loader(*args, **kwargs)

    def _spy_worker_a(self_scr: Any, load_gen: int) -> None:
        try:
            real_worker_fn(self_scr, load_gen)
        except BaseException as exc:  # noqa: BLE001 - capture worker thread failure
            worker_errors.append(exc)
            raise
        finally:
            worker_done_a.set()

    _patch_engine_and_screen(monkeypatch, "load_image_snapshot", _loader_a)
    monkeypatch.setattr(inspector_cls, "_load_initial_worker", _spy_worker_a)

    async def _drive_dismiss_alive() -> None:
        dismissed: list[Any] = []
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen, callback=dismissed.append)
            await _wait_until(pilot, started_a.is_set, msg="worker A did not start")

            await pilot.press("escape")
            await _wait_until(
                pilot, lambda: len(dismissed) == 1, msg="mid-load Esc did not dismiss"
            )
            assert type(dismissed[0]) is bool and dismissed[0] is False

            release_a.set()
            await _wait_until(
                pilot,
                lambda: worker_done_a.is_set() and _workers_idle(app),
                msg="worker A did not exit cleanly after dismiss",
            )
            await pilot.pause(0.05)

    asyncio.run(_drive_dismiss_alive())
    assert worker_done_a.is_set(), "worker A never exited"
    assert worker_errors == [], f"Unexpected worker error after mid-load dismiss: {worker_errors!r}"

    # Scenario B: exit host app mid-load while worker is blocked, then release
    started_b = threading.Event()
    release_b = threading.Event()
    worker_done_b = threading.Event()

    def _loader_b(*args: Any, **kwargs: Any) -> Any:
        started_b.set()
        release_b.wait(timeout=5.0)
        return real_loader(*args, **kwargs)

    def _spy_worker_b(self_scr: Any, load_gen: int) -> None:
        try:
            real_worker_fn(self_scr, load_gen)
        except BaseException as exc:  # noqa: BLE001 - capture worker thread failure
            worker_errors.append(exc)
            raise
        finally:
            worker_done_b.set()

    _patch_engine_and_screen(monkeypatch, "load_image_snapshot", _loader_b)
    monkeypatch.setattr(inspector_cls, "_load_initial_worker", _spy_worker_b)

    async def _drive_exit_mid_load() -> None:
        app = _HostApp()
        release_timer = threading.Timer(0.1, release_b.set)
        try:
            async with app.run_test(size=(140, 44)) as pilot:
                screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
                app.push_screen(screen)
                await _wait_until(pilot, started_b.is_set, msg="worker B did not start")
                # Schedule release during app teardown so worker completes mid-shutdown
                release_timer.start()
        finally:
            release_timer.cancel()
            release_b.set()
        assert worker_done_b.wait(timeout=5.0), "worker B did not finish cleanly after app exit"

    asyncio.run(_drive_exit_mid_load())
    assert worker_errors == [], f"Unexpected worker error during app teardown: {worker_errors!r}"


def test_r_fplg_055_radius_cycle_mid_query_refreshes_status_and_preserves_cursor_lens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_s19_from_chunks(
        tmp_path / "rad_race.s19",
        [
            (0x08000000, b"ALPHA_ROW_ZERO\x00\x00"),
            (0x08001000, b"ALPHA_ROW_ONE\x00\x00\x00"),
        ],
    )
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor
    real_extract = _engine_mod().extract_nearby_region

    gate_hit0 = threading.Event()
    release_hit0 = threading.Event()

    def _slow_extract(*args: Any, **kwargs: Any) -> Any:
        if (
            kwargs.get("source_kind") == "hit"
            and kwargs.get("target_addr") == 0x08000000
            and kwargs.get("radius") == 64
        ):
            gate_hit0.set()
            release_hit0.wait(timeout=5.0)
        return real_extract(*args, **kwargs)

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot, lambda: screen.snapshot is not None and _workers_idle(app)
            )
            editor = screen.query_one("#s19-query-editor", editor_cls)
            table = screen.query_one("#s19-hit-table", DataTable)

            editor.load_text("t:ALPHA_ROW_\n0x08000000 # PinZero")
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None
                and table.row_count == 2
                and _workers_idle(app),
            )

            _patch_engine_and_screen(monkeypatch, "extract_nearby_region", _slow_extract)
            screen.query_one("#s19-status-strip", Static).update(
                Text("Running query...", no_wrap=True)
            )
            screen.action_cycle_radius()
            await _wait_until(pilot, gate_hit0.is_set, msg="radius worker did not reach row 0")

            table.move_cursor(row=1)
            await pilot.pause(0.05)
            lens_before = _rendered_text(screen.query_one("#s19-hit-lens", Static)).plain
            assert "0x08001000" in lens_before

            release_hit0.set()
            await _wait_until(
                pilot,
                lambda: _workers_idle(app)
                and screen.last_result is not None
                and screen.last_result.nearby_regions[0].radius == 64,
                msg="radius refresh did not complete",
            )
            await pilot.pause(0.05)

            lens_after = _rendered_text(screen.query_one("#s19-hit-lens", Static)).plain
            assert "0x08001000" in lens_after
            assert "0x08000000" not in lens_after

            status_after = _rendered_text(screen.query_one("#s19-status-strip", Static)).plain
            assert "running query" not in status_after.lower()
            assert "2 hits" in status_after

    asyncio.run(_drive())


def test_r_fplg_060_failed_reattach_keeps_header_consistent_and_clears_on_next_query(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_a2l_backing_s19(tmp_path / "reattach.s19")
    a2l_path = tmp_path / "valid_cal.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(), encoding="utf-8")
    missing_a2l = tmp_path / "missing_new.a2l"
    inspector_cls = _screen_mod().S19InspectorScreen
    editor_cls = _widgets_mod().QueryEditor

    async def _drive() -> None:
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen)
            await _wait_until(
                pilot,
                lambda: screen.snapshot is not None
                and screen.a2l_index is not None
                and _workers_idle(app),
            )
            assert screen.a2l_index is not None and screen.a2l_index.path == a2l_path

            screen._on_a2l_picker_result(("attach", missing_a2l))
            await _wait_until(
                pilot,
                lambda: _workers_idle(app)
                and "a2l error" in _plain(screen.query_one("#s19-status-strip", Static)).lower(),
                msg="failed re-attach did not report A2L error",
            )

            hdr = _rendered_text(screen.query_one("#s19-header", Static)).plain
            assert "valid_cal.a2l" in hdr
            assert "attach err" in hdr.lower()

            editor = screen.query_one("#s19-query-editor", editor_cls)
            editor.load_text("a:Eng_SpeedMax")
            screen.action_run_query()
            await _wait_until(
                pilot,
                lambda: screen.last_result is not None
                and len(screen.last_result.nearby_regions) == 1
                and _workers_idle(app),
            )
            status_after = _rendered_text(screen.query_one("#s19-status-strip", Static)).plain
            assert "a2l error" not in status_after.lower()
            assert "1 card" in status_after

    asyncio.run(_drive())


def test_r_fplg_061_post_unmount_a2l_picker_callback_does_not_launch_worker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _isolate_a2l_cache(monkeypatch, tmp_path)
    s19_path = _write_clean_s19(tmp_path / "post_unmount.s19")
    a2l_dir = tmp_path / "ext"
    a2l_dir.mkdir()
    a2l_path = a2l_dir / "late.a2l"
    a2l_path.write_text(_build_synthetic_a2l_text(), encoding="utf-8")
    inspector_cls = _screen_mod().S19InspectorScreen
    real_a2l_loader = _engine_mod().load_a2l_index

    a2l_calls: list[Path] = []

    def _spy_a2l(path: Path, *args: Any, **kwargs: Any) -> Any:
        a2l_calls.append(path)
        return real_a2l_loader(path, *args, **kwargs)

    _patch_engine_and_screen(monkeypatch, "load_a2l_index", _spy_a2l)

    async def _drive() -> None:
        dismissed: list[Any] = []
        app = _HostApp()
        async with app.run_test(size=(140, 44)) as pilot:
            screen = inspector_cls(s19_path, pal=DARK_CUSTOM_PALETTE)
            app.push_screen(screen, callback=dismissed.append)
            await _wait_until(
                pilot, lambda: screen.snapshot is not None and _workers_idle(app)
            )
            await pilot.press("escape")
            await _wait_until(pilot, lambda: len(dismissed) == 1)
            assert dismissed[0] is False

            screen._on_a2l_picker_result(("attach", a2l_path))
            await pilot.pause(0.1)
            assert a2l_calls == []
            assert getattr(screen, "_a2l_loading", False) is False

    asyncio.run(_drive())
