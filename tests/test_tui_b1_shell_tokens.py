"""TUI Design 0.8.0 Batch 1, Increment 1 — Canonical Calm Dark Theme, AA Tokens & Zero Raw Hex.

Covers requirements R-TB1.1 through R-TB1.7:
- R-TB1.1: `calm-dark` Theme registered & activated in `S19TuiApp.__init__` before CSS parse,
  with all 18 Calm Dark tokens driven live by the active theme (no shadowing top-level `$var:`
  declarations in `styles.tcss`).
- R-TB1.2: 83/83 selector raw hex literals in `styles.tcss` tokenized (0 remaining outside
  comments), literal `Theme(...)` construction, and 0 `"light"` tokens in stylesheet code.
- R-TB1.3: `CRC_FAMILY = "#e66332"` achieves WCAG AA >= 4.5:1 across all 3 depth surfaces and
  >= 20.0 deg (`23.0 deg`) hue separation from `WAITING_HUMAN = "#e8ad3d"`.
- R-TB1.4: `$text-muted` (`#969aad`) achieves WCAG AA >= 4.5:1 across all 3 depth surfaces and
  replaces all 3 former `#6b7280` stylesheet rules (`.band-constant`, `.issue-related`, `.check-linkage`).
- R-TB1.5: Native Textual 8.2.8 theme variables (`block-cursor-*`, `text-disabled`, `border-blurred`)
  paint DataTable cursor, ListView highlight, Input placeholder, and unfocused Input border in Calm Dark,
  with 13/13 non-surface foreground cues clearing >= 4.5:1 on `#1b233a`.
- R-TB1.6: Semantic rendered-color parity against pre-tokenization baseline `4d9bef86e:s19_app/tui/styles.tcss`
  with only the two approved WCAG AA lifts (`#c9562b -> #e66332`, `#6b7280 -> #969aad`), replacing legacy
  byte-prefix locks (Operator Option A ruling).
- R-TB1.7: Self-contained in-repo static raw-hex detector fails loud on raw hexes outside comments, and
  `_init_app_theme` rejects invalid/empty/whitespace/non-str/unknown theme names with bounded escaped
  `ValueError` without silent fallback.
"""

from __future__ import annotations

import ast
import asyncio
import colorsys
import hashlib
import json
import re
import subprocess
from pathlib import Path

import pytest
from textual.color import Color
from textual.css.stylesheet import Stylesheet
from textual.theme import Theme
from textual.widgets import DataTable, Input, ListItem, ListView, Static

from s19_app.tui import insight_style
from s19_app.tui.app import core as core_mod
from s19_app.tui.app.core import S19TuiApp

REPO_ROOT = Path(__file__).resolve().parents[1]
STYLES_PATH = REPO_ROOT / "s19_app" / "tui" / "styles.tcss"
CORE_PATH = REPO_ROOT / "s19_app" / "tui" / "app" / "core.py"
BASELINE_COMMIT = "4d9bef86e"

EXPECTED_18_TOKENS: dict[str, str] = {
    "accent-calm": "#91abec",
    "bg-base": "#0a0e1b",
    "bg-panel": "#0f1525",
    "fg-base": "#e9e9e9",
    "rule": "#1b233a",
    "odd-row": "#131a2c",
    "crc-family": "#e66332",
    "waiting-human": "#e8ad3d",
    "text-muted": "#969aad",
    "ok": "#54efae",
    "info": "#7dd3fc",
    "warn": "#f6ff8f",
    "err": "#fd8383",
    "purple": "#b565f3",
    "mac-warn": "#d9a35b",
    "band-low": "#5fb98a",
    "band-high": "#e06c75",
    "btn-surface": "#1a2340",
}

DEPTH_SURFACES: tuple[tuple[str, str], ...] = (
    ("bg-base", "#0a0e1b"),
    ("bg-panel", "#0f1525"),
    ("odd-row", "#131a2c"),
)

THIRTEEN_FOREGROUND_CUES: tuple[str, ...] = (
    "accent-calm",
    "fg-base",
    "text-muted",
    "ok",
    "info",
    "warn",
    "err",
    "purple",
    "mac-warn",
    "band-low",
    "band-high",
    "crc-family",
    "waiting-human",
)

EXPECTED_NATIVE_THEME_VARS: dict[str, str] = {
    "block-cursor-background": "#1b233a",
    "block-cursor-foreground": "#e9e9e9",
    "block-cursor-text-style": "bold",
    "block-cursor-blurred-background": "#1b233a",
    "block-cursor-blurred-foreground": "#e9e9e9",
    "block-cursor-blurred-text-style": "none",
    "text-disabled": "#969aad",
    "border-blurred": "#1b233a",
    "footer-key-foreground": "#7dd3fc",
}

COLOR_STYLE_ATTRS: tuple[str, ...] = (
    "color",
    "background",
    "tint",
    "background_tint",
    "border_title_color",
    "border_title_background",
    "border_subtitle_color",
    "border_subtitle_background",
    "scrollbar_color",
    "scrollbar_color_hover",
    "scrollbar_color_active",
    "scrollbar_background",
    "scrollbar_background_hover",
    "scrollbar_background_active",
    "scrollbar_corner_color",
    "border_top",
    "border_right",
    "border_bottom",
    "border_left",
    "outline_top",
    "outline_right",
    "outline_bottom",
    "outline_left",
)

#: Canonical SHA-256 over all 794 rules / 935 explicit color declarations in
#: ``styles.tcss`` resolved under ``CALM_DARK_THEME`` (matching ``4d9bef86e``
#: plus the two approved WCAG AA lifts ``#c9562b -> #e66332`` and
#: ``#6b7280 -> #969aad``). Runs unconditionally, including in ``.git``-free sandboxes.
CANONICAL_COLOR_TABLE_SHA256 = "a50ec192e2d9d67d24cc792fdf8650a3d4bb662237292a187ad7543acc838106"


def _strip_css_comments_preserve_lines(text: str) -> str:
    """Strip ``/* ... */`` blocks while preserving line breaks for exact line reporting."""
    return re.sub(
        r"/\*.*?\*/",
        lambda m: "\n" * m.group(0).count("\n"),
        text,
        flags=re.DOTALL,
    )


_HEX_COLOR_RE = re.compile(r"#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3})\b")


def find_raw_hex_literals_in_css(css_text: str) -> list[tuple[int, str, str]]:
    """In-repo static stylesheet check (R-TB1.2 / R-TB1.7): return every raw
    hex color literal outside comments across multi-line ``{ ... }`` rule bodies
    and top-level ``$var: ...;`` declarations, ignoring CSS ID selectors such as
    ``Screen:focus #abcdef { ... }``.
    """
    stripped = _strip_css_comments_preserve_lines(css_text)
    raw_lines = css_text.splitlines()
    hits: list[tuple[int, str, str]] = []

    def _scan_value(val_text: str, base_offset: int) -> None:
        for hm in _HEX_COLOR_RE.finditer(val_text):
            abs_pos = base_offset + hm.start()
            lineno = stripped.count("\n", 0, abs_pos) + 1
            hits.append((lineno, hm.group(0).lower(), raw_lines[lineno - 1].strip()))

    # 1) Top-level `$var: value;` declarations outside braces
    outside = re.sub(
        r"\{[^{}]*\}",
        lambda m: "\n" * m.group(0).count("\n"),
        stripped,
        flags=re.DOTALL,
    )
    for vm in re.finditer(r"\$[a-zA-Z0-9_-]+\s*:\s*([^;{}]+);", outside, flags=re.DOTALL):
        _scan_value(vm.group(1), vm.start(1))

    # 2) Property declarations inside `{ ... }` rule bodies (handles multi-line values)
    for bm in re.finditer(r"\{([^{}]*)\}", stripped, flags=re.DOTALL):
        body = bm.group(1)
        body_offset = bm.start(1)
        for dm in re.finditer(r"[a-zA-Z_-][a-zA-Z0-9_-]*\s*:\s*([^;]+)", body, flags=re.DOTALL):
            _scan_value(dm.group(1), body_offset + dm.start(1))

    hits.sort(key=lambda item: (item[0], item[1]))
    return hits


def _wcag_contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """Compute exact WCAG 2.1 luminance contrast ratio between two ``#rrggbb`` hexes."""

    def _rel_lum(hx: str) -> float:
        hx = hx.lstrip("#")
        channels = [int(hx[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
        lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]

    l1, l2 = _rel_lum(fg_hex), _rel_lum(bg_hex)
    hi, lo = (l1, l2) if l1 >= l2 else (l2, l1)
    return (hi + 0.05) / (lo + 0.05)


def _hue_distance_deg(hex_a: str, hex_b: str) -> float:
    def _hue(hx: str) -> float:
        hx = hx.lstrip("#")
        r, g, b = (int(hx[i : i + 2], 16) / 255.0 for i in (0, 2, 4))
        return colorsys.rgb_to_hsv(r, g, b)[0] * 360.0

    diff = abs(_hue(hex_a) - _hue(hex_b)) % 360.0
    return min(diff, 360.0 - diff)


def _normalize_style_value(val: object) -> object:
    """Normalize a Textual style property value (Color or (edge_style, Color)) for parity."""
    if isinstance(val, Color):
        return [val.hex.lower(), round(val.a, 4)]
    if isinstance(val, tuple) and len(val) == 2 and isinstance(val[1], Color):
        return [val[0], val[1].hex.lower(), round(val[1].a, 4)]
    return repr(val)


def _apply_approved_aa_lifts(val: object) -> object:
    """Apply the two operator-approved WCAG AA lifts to a baseline resolved color."""
    lifts = {"#c9562b": "#e66332", "#6b7280": "#969aad"}
    if isinstance(val, list) and len(val) == 2 and isinstance(val[0], str) and val[0].startswith("#"):
        return [lifts.get(val[0], val[0]), val[1]]
    if isinstance(val, list) and len(val) == 3 and isinstance(val[1], str) and val[1].startswith("#"):
        return [val[0], lifts.get(val[1], val[1]), val[2]]
    return val


def _extract_color_table(sheet: Stylesheet, *, apply_lifts: bool = False) -> list[list[object]]:
    """Build deterministic table of every explicit color declaration across all rules."""
    rows: list[list[object]] = []
    for idx, rule in enumerate(sheet.rules):
        sel = rule.selectors.strip()
        for attr in COLOR_STYLE_ATTRS:
            if rule.styles.has_rule(attr):
                val = _normalize_style_value(getattr(rule.styles, attr))
                if apply_lifts:
                    val = _apply_approved_aa_lifts(val)
                rows.append([idx, sel, attr, val])
    return rows


# ---------------------------------------------------------------------------
# R-TB1.1 — Canonical Calm Dark Theme registration, activation & live switch
# ---------------------------------------------------------------------------


def test_r_tb1_1_calm_dark_theme_registered_active_and_live_switchable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-TB1.1: `calm-dark` is registered and active on `S19TuiApp.__init__` even when
    `TEXTUAL_THEME=textual-light`, all 18 `calm_dark_tokens()` match `CALM_DARK_THEME.variables`
    and live `app.current_theme.variables`, `styles.tcss` holds 0 shadowing top-level `$var:`
    declarations, and switching `app.theme` live-updates `$bg-base`."""
    assert hasattr(insight_style, "CALM_DARK_THEME_NAME"), "CALM_DARK_THEME_NAME missing"
    assert insight_style.CALM_DARK_THEME_NAME == "calm-dark"
    assert hasattr(insight_style, "calm_dark_tokens"), "calm_dark_tokens missing"

    tokens = insight_style.calm_dark_tokens()
    assert len(tokens) == 18, f"Expected 18 tokens, got {len(tokens)}"
    assert tokens == EXPECTED_18_TOKENS
    # Copy-mutation safety: mutating returned dict must not pollute subsequent calls.
    tokens["bg-base"] = "#ffffff"
    assert insight_style.calm_dark_tokens()["bg-base"] == "#0a0e1b"

    # Zero Textual imports in insight_style.py (C-7 purity).
    ist_src = (REPO_ROOT / "s19_app" / "tui" / "insight_style.py").read_text(encoding="utf-8")
    ist_tree = ast.parse(ist_src)
    for node in ast.walk(ist_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("textual"), f"textual import in insight_style: {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("textual"), f"textual import in insight_style: {node.module}"

    # Zero shadowing top-level `$var:` declarations in styles.tcss (F-1).
    stripped_css = _strip_css_comments_preserve_lines(STYLES_PATH.read_text(encoding="utf-8"))
    shadow_decls = re.findall(r"(?m)^\s*\$([a-zA-Z0-9_-]+)\s*:", stripped_css)
    assert shadow_decls == [], f"Shadowing top-level $var declarations remain in styles.tcss: {shadow_decls}"

    # Override hostile env var TEXTUAL_THEME before constructing app.
    monkeypatch.setenv("TEXTUAL_THEME", "textual-light")
    assert hasattr(core_mod, "CALM_DARK_THEME"), "CALM_DARK_THEME missing from core.py"
    assert hasattr(core_mod, "build_calm_dark_theme"), "build_calm_dark_theme missing from core.py"

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        pre_mount_theme = app.theme
        pre_mount_avail = "calm-dark" in app.available_themes
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            mounted_theme = app.theme
            active_vars = dict(app.current_theme.variables)
            bg_calm = app.screen.styles.background.hex.lower()
            # Live theme switch probe: register a distinct probe theme and verify Screen bg updates.
            probe = Theme(
                name="probe-dark",
                dark=True,
                primary="#91abec",
                secondary="#7dd3fc",
                accent="#91abec",
                foreground="#e9e9e9",
                background="#112233",
                surface="#0f1525",
                panel="#131a2c",
                warning="#e8ad3d",
                error="#fd8383",
                success="#54efae",
                variables={**EXPECTED_18_TOKENS, **EXPECTED_NATIVE_THEME_VARS, "bg-base": "#112233"},
            )
            app.register_theme(probe)
            app.theme = "probe-dark"
            await pilot.pause()
            bg_probe = app.screen.styles.background.hex.lower()
            return {
                "pre_mount_theme": pre_mount_theme,
                "pre_mount_avail": pre_mount_avail,
                "mounted_theme": mounted_theme,
                "active_vars": active_vars,
                "bg_calm": bg_calm,
                "bg_probe": bg_probe,
            }

    res = asyncio.run(_drive())
    assert res["pre_mount_avail"] is True
    assert res["pre_mount_theme"] == "calm-dark"
    assert res["mounted_theme"] == "calm-dark"
    active_vars = res["active_vars"]
    assert isinstance(active_vars, dict)
    for key, expected_hex in EXPECTED_18_TOKENS.items():
        assert active_vars.get(key, "").lower() == expected_hex, (key, active_vars.get(key))
    assert res["bg_calm"] == "#0a0e1b"
    assert res["bg_probe"] == "#112233", "Theme switch did not live-update Screen background ($bg-base)"


# ---------------------------------------------------------------------------
# R-TB1.2 — Zero raw hex literals in styles.tcss + literal Theme(...) AST
# ---------------------------------------------------------------------------


def test_r_tb1_2_styles_tcss_zero_raw_hex_literals() -> None:
    """R-TB1.2: 83/83 selector raw hex literals in `styles.tcss` are tokenized (0 remaining
    outside comments), 0 `'light'` substrings exist in stylesheet code, and
    `build_calm_dark_theme()` builds `Theme(...)` with literal hex strings and a literal
    `variables={...}` dict matching `calm_dark_tokens()`."""
    css_text = STYLES_PATH.read_text(encoding="utf-8")
    hits = find_raw_hex_literals_in_css(css_text)
    assert hits == [], f"Raw hex literals remain in styles.tcss outside comments ({len(hits)}): {hits[:10]}"

    stripped_lower = _strip_css_comments_preserve_lines(css_text).lower()
    assert "light" not in stripped_lower, "Forbidden 'light' substring found in styles.tcss code"

    # Verify build_calm_dark_theme() constructs Theme(...) with literal hex args and literal variables dict (F-3).
    theme = core_mod.build_calm_dark_theme()
    assert isinstance(theme, Theme)
    assert theme.name == "calm-dark"
    assert theme.dark is True
    tokens = insight_style.calm_dark_tokens()
    for k, v in tokens.items():
        assert theme.variables.get(k) == v, f"CALM_DARK_THEME.variables[{k!r}] != calm_dark_tokens()[{k!r}]"

    core_tree = ast.parse(CORE_PATH.read_text(encoding="utf-8"))
    theme_calls = [
        node
        for node in ast.walk(core_tree)
        if isinstance(node, ast.Call)
        and ((isinstance(node.func, ast.Name) and node.func.id == "Theme")
             or (isinstance(node.func, ast.Attribute) and node.func.attr == "Theme"))
    ]
    assert len(theme_calls) >= 1, "No literal Theme(...) call found in s19_app/tui/app/core.py"
    call = theme_calls[0]
    kw_map = {kw.arg: kw.value for kw in call.keywords if kw.arg}
    for color_arg in ("primary", "secondary", "accent", "foreground", "background", "surface", "panel", "warning", "error", "success"):
        val_node = kw_map.get(color_arg)
        assert isinstance(val_node, ast.Constant) and isinstance(val_node.value, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", val_node.value), (
            f"Theme({color_arg}=...) must be a literal #rrggbb string for tui_lint TUI-COL-05"
        )
    vars_node = kw_map.get("variables")
    assert isinstance(vars_node, ast.Dict), "Theme(variables=...) must be a literal dict for tui_lint TUI-COL-05"
    assert all(isinstance(k, ast.Constant) and isinstance(v, ast.Constant) for k, v in zip(vars_node.keys, vars_node.values)), (
        "All keys and values in Theme(variables={...}) must be string literals"
    )


# ---------------------------------------------------------------------------
# R-TB1.3 — CRC_FAMILY #e66332 WCAG AA contrast & hue separation
# ---------------------------------------------------------------------------


def test_r_tb1_3_crc_family_aa_contrast_and_waiting_hue_separation(tmp_path: Path) -> None:
    """R-TB1.3: `CRC_FAMILY` is `#e66332`, achieves >= 4.5:1 on all 3 depth surfaces,
    maintains >= 20.0 deg (`23.0 deg`) hue separation from `WAITING_HUMAN`, and resolves
    live as `$crc-family == #e66332`."""
    assert insight_style.CRC_FAMILY == "#e66332"
    assert insight_style.calm_dark_tokens()["crc-family"] == "#e66332"
    for name, surface_hex in DEPTH_SURFACES:
        cr = _wcag_contrast_ratio(insight_style.CRC_FAMILY, surface_hex)
        assert cr >= 4.5, f"CRC_FAMILY {insight_style.CRC_FAMILY} on {name} ({surface_hex}) CR={cr:.2f} < 4.5"

    sep = _hue_distance_deg(insight_style.WAITING_HUMAN, insight_style.CRC_FAMILY)
    assert sep >= 20.0, f"Hue separation {sep:.2f} < 20.0 deg"
    assert round(sep, 1) == 23.0, f"Expected 23.0 deg separation, got {sep:.2f}"

    # Verify live stylesheet resolution on mounted S19TuiApp.
    async def _check() -> str:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            return app.current_theme.variables["crc-family"].lower()

    assert asyncio.run(_check()) == "#e66332"


# ---------------------------------------------------------------------------
# R-TB1.4 — $text-muted (#969aad) AA contrast across former #6b7280 rules
# ---------------------------------------------------------------------------


def test_r_tb1_4_muted_text_aa_contrast_across_former_6b7280_rules(tmp_path: Path) -> None:
    """R-TB1.4: `$text-muted` (`#969aad`) clears >= 4.5:1 on all 3 depth surfaces and
    `.band-constant`, `.issue-related`, `.check-linkage` resolve live to `#969aad`."""
    muted = insight_style.calm_dark_tokens()["text-muted"]
    assert muted == "#969aad"
    for name, surface_hex in DEPTH_SURFACES:
        cr = _wcag_contrast_ratio(muted, surface_hex)
        assert cr >= 4.5, f"text-muted {muted} on {name} ({surface_hex}) CR={cr:.2f} < 4.5"

    async def _check_rules() -> dict[str, str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            results: dict[str, str] = {}
            for cls_name in ("band-constant", "issue-related", "check-linkage"):
                probe = Static("probe", classes=cls_name)
                await app.mount(probe)
                await pilot.pause()
                results[cls_name] = probe.styles.color.hex.lower()
                await probe.remove()
            return results

    resolved = asyncio.run(_check_rules())
    assert resolved == {
        "band-constant": "#969aad",
        "issue-related": "#969aad",
        "check-linkage": "#969aad",
    }, resolved


# ---------------------------------------------------------------------------
# R-TB1.5 — Native cursor, highlight, placeholder, unfocused border & 13/13 cues
# ---------------------------------------------------------------------------


def test_r_tb1_5_cursor_placeholder_border_blurred_theme_variables_and_contrast(tmp_path: Path) -> None:
    """R-TB1.5: `CALM_DARK_THEME` defines `block-cursor-*`, `text-disabled`, and
    `border-blurred`, all 13 non-surface Calm Dark foreground cues clear >= 4.5:1 on
    `#1b233a`, and live mounted `DataTable`, `ListView`, and `Input` paint Calm Dark
    cursor/highlight/placeholder/unfocused-border styles."""
    theme = core_mod.build_calm_dark_theme()
    for key, expected in EXPECTED_NATIVE_THEME_VARS.items():
        assert theme.variables.get(key) == expected, f"Theme variable {key!r}: got {theme.variables.get(key)!r}, expected {expected!r}"

    # 13/13 non-surface foreground cues >= 4.5:1 on #1b233a
    tokens = insight_style.calm_dark_tokens()
    passing = 0
    for cue in THIRTEEN_FOREGROUND_CUES:
        cr = _wcag_contrast_ratio(tokens[cue], "#1b233a")
        assert cr >= 4.5, f"Cue {cue} ({tokens[cue]}) on #1b233a CR={cr:.2f} < 4.5"
        passing += 1
    assert passing == 13

    async def _probe_widgets() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(100, 30)) as pilot:
            await pilot.pause()
            lv = ListView(ListItem(Static("row0")), ListItem(Static("row1")), id="tb1_probe_lv")
            dt = DataTable(id="tb1_probe_dt")
            inp = Input(placeholder="Search tag...", id="tb1_probe_inp")
            await app.mount(lv, dt, inp)
            dt.add_columns("Addr", "Val")
            dt.add_row("0x0000", "0xAA")
            await pilot.pause()

            # Focus ListView to inspect focused ListItem.-highlight
            lv.focus()
            await pilot.pause()
            highlighted = lv.children[0]
            lv_bg = highlighted.styles.background.hex.lower()
            lv_fg = highlighted.styles.color.hex.lower()
            lv_bold = bool(highlighted.styles.text_style.bold)

            # Inspect unfocused Input border & placeholder component style
            inp_border_color = inp.styles.border_top[1].hex.lower()
            inp_placeholder_style = inp.get_component_rich_style("input--placeholder")
            inp_placeholder_fg = inp_placeholder_style.color.triplet.hex.lower() if inp_placeholder_style.color and inp_placeholder_style.color.triplet else ""

            # Focus DataTable to inspect datatable--cursor component style
            dt.focus()
            await pilot.pause()
            dt_cursor_style = dt.get_component_rich_style("datatable--cursor")
            dt_cursor_bg = dt_cursor_style.bgcolor.triplet.hex.lower() if dt_cursor_style.bgcolor and dt_cursor_style.bgcolor.triplet else ""
            dt_cursor_fg = dt_cursor_style.color.triplet.hex.lower() if dt_cursor_style.color and dt_cursor_style.color.triplet else ""

            return {
                "lv_bg": lv_bg,
                "lv_fg": lv_fg,
                "lv_bold": lv_bold,
                "inp_border_color": inp_border_color,
                "inp_placeholder_fg": inp_placeholder_fg,
                "dt_cursor_bg": dt_cursor_bg,
                "dt_cursor_fg": dt_cursor_fg,
            }

    res = asyncio.run(_probe_widgets())
    assert res["lv_bg"] == "#1b233a", res
    assert res["lv_fg"] == "#e9e9e9", res
    assert res["lv_bold"] is True, res
    assert res["inp_border_color"] == "#1b233a", res
    assert res["inp_placeholder_fg"] == "#969aad", res
    assert res["dt_cursor_bg"] == "#1b233a", res
    assert res["dt_cursor_fg"] == "#e9e9e9", res


# ---------------------------------------------------------------------------
# R-TB1.6 — Semantic baseline parity replacing legacy byte-prefix locks
# ---------------------------------------------------------------------------


def test_r_tb1_6_semantic_baseline_color_parity_without_byte_locks() -> None:
    """R-TB1.6: Every pre-existing selector's resolved color under `CALM_DARK_THEME` matches
    the pre-tokenization `4d9bef86e` Calm Dark baseline verbatim except the two approved
    WCAG AA lifts (`#c9562b -> #e66332` and `#6b7280 -> #969aad`)."""
    theme = core_mod.build_calm_dark_theme()
    theme_vars = {**theme.to_color_system().generate(), **theme.variables}

    cur_css = STYLES_PATH.read_text(encoding="utf-8")
    cur_sheet = Stylesheet(variables=theme_vars)
    cur_sheet.add_source(cur_css)
    cur_sheet.parse()

    # 1) Self-contained semantic anchor check (always executes, including inside .git-free mutant copies).
    by_selector: dict[str, list[object]] = {}
    for rule in cur_sheet.rules:
        key = rule.selectors.strip()
        by_selector.setdefault(key, []).append(rule)

    def _resolved_prop(selector_key: str, prop: str) -> object:
        rules = by_selector.get(selector_key, [])
        assert rules, f"Missing CSS rule for {selector_key!r}"
        for rule in reversed(rules):
            if rule.styles.has_rule(prop):
                return _normalize_style_value(getattr(rule.styles, prop))
        raise AssertionError(f"Rule {selector_key!r} missing property {prop!r}")

    expected_anchors = {
        ("Screen", "background"): ["#0a0e1b", 1.0],
        ("Screen", "color"): ["#e9e9e9", 1.0],
        (".sev-ok", "color"): ["#54efae", 1.0],
        (".sev-error", "color"): ["#fd8383", 1.0],
        (".sev-warning", "color"): ["#f6ff8f", 1.0],
        (".sev-info", "color"): ["#7dd3fc", 1.0],
        (".sev-neutral", "color"): ["#969aad", 1.0],
        (".mac_out_of_range", "color"): ["#d9a35b", 1.0],
        (".band-constant", "color"): ["#969aad", 1.0],
        (".band-low", "color"): ["#5fb98a", 1.0],
        (".band-medium", "color"): ["#d9a35b", 1.0],
        (".band-high", "color"): ["#e06c75", 1.0],
        (".issue-related", "color"): ["#969aad", 1.0],
        (".check-linkage", "color"): ["#969aad", 1.0],
        ("#sje_export", "background"): ["#1a2340", 1.0],
        (".db-screen-title", "color"): ["#0a0e1b", 1.0],
        (".db-screen-title", "background"): ["#91abec", 1.0],
    }
    for (sel_key, prop), expected_val in expected_anchors.items():
        actual_val = _resolved_prop(sel_key, prop)
        assert actual_val == expected_val, f"{sel_key} {prop}: got {actual_val!r}, expected {expected_val!r}"

    # 1b) Full 794-rule / 935-declaration canonical digest (runs unconditionally, even without .git).
    cur_table = _extract_color_table(cur_sheet, apply_lifts=False)
    cur_digest = hashlib.sha256(
        json.dumps(cur_table, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert cur_digest == CANONICAL_COLOR_TABLE_SHA256, (
        f"Full styles.tcss color table drifted ({len(cur_table)} decls across {len(cur_sheet.rules)} rules): "
        f"got {cur_digest}, expected {CANONICAL_COLOR_TABLE_SHA256}"
    )

    # 2) Full symmetric 794-rule / 935-declaration semantic parity against git 4d9bef86e when .git is present.
    if (REPO_ROOT / ".git").exists():
        proc = subprocess.run(
            ["git", "show", f"{BASELINE_COMMIT}:s19_app/tui/styles.tcss"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        base_sheet = Stylesheet(variables=theme_vars)
        base_sheet.add_source(proc.stdout)
        base_sheet.parse()

        assert len(cur_sheet.rules) == len(base_sheet.rules), (
            f"Rule count changed in Inc 1: {len(cur_sheet.rules)} vs baseline {len(base_sheet.rules)}"
        )
        mismatches: list[str] = []
        lifted_muted = 0
        for idx, (base_rule, cur_rule) in enumerate(zip(base_sheet.rules, cur_sheet.rules)):
            assert base_rule.selectors.strip() == cur_rule.selectors.strip(), (
                f"Rule #{idx} selector mismatch: {cur_rule.selectors!r} vs {base_rule.selectors!r}"
            )
            for attr in COLOR_STYLE_ATTRS:
                base_has = base_rule.styles.has_rule(attr)
                cur_has = cur_rule.styles.has_rule(attr)
                if base_has != cur_has:
                    mismatches.append(
                        f"Rule #{idx} {base_rule.selectors.strip()} {attr}: presence changed base={base_has} cur={cur_has}"
                    )
                elif base_has:
                    b_val = _normalize_style_value(getattr(base_rule.styles, attr))
                    c_val = _normalize_style_value(getattr(cur_rule.styles, attr))
                    expected_c = _apply_approved_aa_lifts(b_val)
                    if c_val != expected_c:
                        mismatches.append(
                            f"Rule #{idx} {base_rule.selectors.strip()} {attr}: cur={c_val!r} != expected={expected_c!r} (base={b_val!r})"
                        )
                    elif b_val != c_val and "#969aad" in repr(c_val):
                        lifted_muted += 1
        assert mismatches == [], "Unapproved selector color drift vs 4d9bef86e:\n" + "\n".join(mismatches[:20])
        base_table = _extract_color_table(base_sheet, apply_lifts=True)
        assert cur_table == base_table
        assert "$crc-family: #c9562b;" in proc.stdout
        assert theme.variables["crc-family"] == "#e66332"
        assert lifted_muted == 3, f"Expected exactly 3 #6b7280 -> #969aad lifts, got {lifted_muted}"


# ---------------------------------------------------------------------------
# R-TB1.7 — In-repo static raw-hex detector & strict _init_app_theme validation
# ---------------------------------------------------------------------------


def test_r_tb1_7_in_repo_static_raw_hex_detector_and_invalid_theme_rejection(tmp_path: Path) -> None:
    """R-TB1.7: In-repo static CSS check detects raw hexes outside comments (including
    border-title-color) while ignoring comments/IDs, and `_init_app_theme` rejects
    unknown, empty, whitespace, non-string, and control-char theme names with bounded
    escaped `ValueError`."""
    # Probe 1: in-repo static raw-hex detector (including pseudo-class ID selector & multi-line value controls, E5 F-4)
    clean_sample = """
    /* historical comment: #123456 #abcdef */
    Screen:focus #abcdef {
        background: $bg-base;
        color: $fg-base;
    }
    """
    assert find_raw_hex_literals_in_css(clean_sample) == []

    dirty_sample = """
    /* comment #000000 ignored */
    #screen_workspace {
        color: #abcdef;
        border-title-color: #123456;
        border:
            round #fedcba;
    }
    """
    hits = find_raw_hex_literals_in_css(dirty_sample)
    assert len(hits) == 3, hits
    assert hits[0][0] == 4 and hits[0][1] == "#abcdef"
    assert hits[1][0] == 5 and hits[1][1] == "#123456"
    assert hits[2][0] == 7 and hits[2][1] == "#fedcba"

    # Probe 2: _init_app_theme failure probes (invalid/empty/whitespace/non-str/control chars)
    app = S19TuiApp(base_dir=tmp_path)
    assert hasattr(app, "_init_app_theme"), "_init_app_theme missing on S19TuiApp"

    bad_inputs: list[object] = [
        "nonexistent-theme",
        "",
        "   ",
        " calm-dark ",
        None,
        123,
        "evil\x1b[31m\n" + "x" * 120,
    ]
    for bad in bad_inputs:
        with pytest.raises(ValueError) as exc_info:
            app._init_app_theme(bad)  # type: ignore[arg-type]
        msg = str(exc_info.value)
        assert "\x1b" not in msg and "\n" not in msg, f"Unescaped control chars in error: {msg!r}"
        assert len(msg) <= 160, f"Unbounded ValueError message ({len(msg)} chars): {msg!r}"
        # Theme must remain calm-dark (no silent fallback or corruption)
        assert app.theme == "calm-dark"
