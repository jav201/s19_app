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


def _extract_color_table(
    sheet: Stylesheet, *, apply_lifts: bool = False, max_rules: int | None = None
) -> list[list[object]]:
    """Build deterministic table of every explicit color declaration across baseline rules."""
    rows: list[list[object]] = []
    rules = sheet.rules[:max_rules] if max_rules is not None else sheet.rules
    for idx, rule in enumerate(rules):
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

    # 1b) Full 794-rule / 935-declaration canonical baseline digest (runs unconditionally, even without .git).
    baseline_rule_count = 794
    assert len(cur_sheet.rules) >= baseline_rule_count, (
        f"Baseline styles.tcss rules shrank: {len(cur_sheet.rules)} < {baseline_rule_count}"
    )
    cur_table = _extract_color_table(cur_sheet, apply_lifts=False, max_rules=baseline_rule_count)
    cur_digest = hashlib.sha256(
        json.dumps(cur_table, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert cur_digest == CANONICAL_COLOR_TABLE_SHA256, (
        f"Baseline styles.tcss color table drifted ({len(cur_table)} decls across {baseline_rule_count} rules): "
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

        assert len(cur_sheet.rules) >= len(base_sheet.rules), (
            f"Rule count shrank below baseline: {len(cur_sheet.rules)} vs baseline {len(base_sheet.rules)}"
        )
        mismatches: list[str] = []
        lifted_muted = 0
        for idx, (base_rule, cur_rule) in enumerate(zip(base_sheet.rules, cur_sheet.rules[: len(base_sheet.rules)])):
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


# ===========================================================================
# Batch 1, Increment 2 — Floating Command Palette Overlay & TopDropdown Polish
# ===========================================================================


def _painted_widget_line(app: S19TuiApp, widget) -> str:
    """Read the rendered compositor text line for a 1-row widget (C-13/C-32)."""
    from tests.b97_probes import painted_rows

    rows = painted_rows(app, widget)
    return rows[0] if rows else ""


def _painted_cell_colors(app: S19TuiApp, x: int, y: int) -> tuple[str, str]:
    """Return ``(fg_hex, bg_hex)`` for the painted cell at screen ``(x, y)``."""
    from tests.b97_probes import painted_style

    st = painted_style(app, x, y)
    if st is None:
        return "", ""
    fg = st.color.triplet.hex.lower() if st.color and st.color.triplet else ""
    bg = st.bgcolor.triplet.hex.lower() if st.bgcolor and st.bgcolor.triplet else ""
    return fg, bg


# ---------------------------------------------------------------------------
# R-TB1.8 — Floating Command Palette overlay (zero reflow, bounds, pass-through)
# ---------------------------------------------------------------------------


def test_r_tb1_8_command_palette_overlay_zero_reflow_and_bounds(tmp_path: Path) -> None:
    """R-TB1.8: Opening `#command_palette` renders on `layer: overlay` below `#n1_menubar`
    with 0 vertical reflow of menubar or workspace body, fits completely above `#key_bar`
    at both 80x24 and 120x34, keeps `#palette_input` clickable, and lets clicks outside the
    64-col overlay pass through to workspace widgets."""

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            menu_before = app.query_one("#n1_menubar").region
            body_before = app.query_one("#workspace_body").region
            slot = app.query_one("#command_bar_slot")
            slot_closed_h = slot.region.height

            await pilot.press("ctrl+k")
            await pilot.pause(0.1)
            menu_open = app.query_one("#n1_menubar").region
            body_open = app.query_one("#workspace_body").region
            pal = app.query_one("#command_palette")
            pal_reg = pal.region
            slot_open_reg = slot.region
            keybar_reg = app.query_one("#key_bar").region
            clicked_inp = await pilot.click("#palette_input")
            out_x = 70 if size[0] == 80 else 90
            w, _ = app.screen.get_widget_at(out_x, 5)
            outside_widget = w.id or type(w).__name__
            outside_ancestors = {a.id for a in w.ancestors_with_self if a.id}
            return {
                "layer": slot.styles.layer,
                "slot_closed_h": slot_closed_h,
                "slot_open_reg": slot_open_reg,
                "menu_before": menu_before,
                "menu_open": menu_open,
                "body_before": body_before,
                "body_open": body_open,
                "pal_reg": pal_reg,
                "keybar_y": keybar_reg.y,
                "clicked_inp": clicked_inp,
                "outside_widget": outside_widget,
                "outside_ancestors": outside_ancestors,
            }

    for sz in ((80, 24), (120, 34)):
        res = asyncio.run(_probe(sz))
        assert res["layer"] == "overlay", f"{sz}: #command_bar_slot layer={res['layer']!r}"
        assert res["slot_closed_h"] == 0, f"{sz}: closed slot height={res['slot_closed_h']}"
        assert res["slot_open_reg"].width == 64, f"{sz}: #command_bar_slot width={res['slot_open_reg'].width} != 64"
        assert res["menu_open"] == res["menu_before"], f"{sz}: menubar reflowed {res['menu_before']} -> {res['menu_open']}"
        assert res["body_open"] == res["body_before"], f"{sz}: body reflowed {res['body_before']} -> {res['body_open']}"
        pal_reg = res["pal_reg"]
        assert pal_reg.y == 1, f"{sz}: palette should sit at y=1 below menubar, got {pal_reg}"
        assert pal_reg.bottom <= res["keybar_y"], f"{sz}: palette {pal_reg} overlaps keybar y={res['keybar_y']}"
        assert res["clicked_inp"] is True, f"{sz}: click #palette_input missed"
        outside_anc = res["outside_ancestors"]
        assert "command_bar_slot" not in outside_anc, (
            f"{sz}: invisible overlay wing swallowed outside click: {res['outside_widget']!r} ({outside_anc!r})"
        )
        assert "workspace_body" in outside_anc, (
            f"{sz}: outside click did not reach #workspace_body: {res['outside_widget']!r} ({outside_anc!r})"
        )


# ---------------------------------------------------------------------------
# R-TB1.9 — Compact 1-row input, shortcut/group rows, self-exclusion, set_entries
# ---------------------------------------------------------------------------


def test_r_tb1_9_palette_compact_input_hints_self_exclusion_and_set_entries(tmp_path: Path) -> None:
    """R-TB1.9: `#palette_input` is 1 row tall (`compact=True`), `_build_palette_entries()`
    excludes self-referential `focus_palette` and populates shortcut/group, `format_palette_row`
    renders label + group + right-aligned `[key]` (omitting `[]` when empty), plain
    `visible_palette_labels()` stays intact, and `CommandBar.set_entries` works both
    unmounted and mounted (preserving active filter)."""
    from rich.cells import cell_len
    from s19_app.tui import command_bar as cb_mod
    from s19_app.tui.command_bar import CommandBar, PaletteEntry

    assert hasattr(cb_mod, "format_palette_row"), "format_palette_row missing"
    assert hasattr(CommandBar, "set_entries"), "CommandBar.set_entries missing"

    # 1) format_palette_row formatting & empty-shortcut omission
    row_key = cb_mod.format_palette_row(
        PaletteEntry("Memory Map", "show_screen('map')", shortcut="4", group="Inspect"),
        inner_width=58,
    )
    assert row_key.plain.startswith("Memory Map"), repr(row_key.plain)
    assert "Inspect" in row_key.plain, repr(row_key.plain)
    assert row_key.plain.endswith("[4]"), repr(row_key.plain)
    assert cell_len(row_key.plain) == 58, cell_len(row_key.plain)

    row_nokey = cb_mod.format_palette_row(
        PaletteEntry("Reports Hub", "open_reports_hub", shortcut="", group="Flows"),
        inner_width=58,
    )
    assert "[]" not in row_nokey.plain, repr(row_nokey.plain)
    assert row_nokey.plain.startswith("Reports Hub") and row_nokey.plain.endswith("Flows")
    assert cell_len(row_nokey.plain) == 58

    # 2) Unmounted CommandBar.set_entries (F-7: zero NoMatches, updates _visible_entries)
    unmounted = CommandBar((PaletteEntry("Quit", "quit"),))
    unmounted.set_entries((PaletteEntry("Load", "load_file", "Ctrl+L", "File"),))
    assert unmounted.visible_palette_labels() == ["Load"]
    assert unmounted.visible_palette_actions() == ["load_file"]

    # 3) Live mounted S19TuiApp checks
    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        entries = app._build_palette_entries()
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            await pilot.press("ctrl+k")
            await pilot.pause(0.1)
            bar = app.query_one(CommandBar)
            inp = bar.query_one("#palette_input", Input)
            inp_h = inp.region.height
            plain_labels = bar.visible_palette_labels()
            actions = bar.visible_palette_actions()
            lv = bar.query_one("#palette_list", ListView)
            first_painted = _painted_widget_line(app, lv.children[0]) if lv.children else ""

            # Mounted set_entries preserves active filter
            inp.value = "custom"
            await pilot.pause(0.05)
            bar.set_entries((
                PaletteEntry("Custom Action", "custom_act", "Ctrl+T", "View"),
                PaletteEntry("Other Item", "other_act", "", "Work"),
            ))
            await pilot.pause(0.05)
            filtered_after_set = bar.visible_palette_labels()
            return {
                "entries": entries,
                "inp_h": inp_h,
                "plain_labels": plain_labels,
                "actions": actions,
                "first_painted": first_painted,
                "filtered_after_set": filtered_after_set,
            }

    res = asyncio.run(_drive())
    entries = res["entries"]
    assert isinstance(entries, tuple)
    by_action = {e.action: e for e in entries}
    assert "focus_palette" not in by_action, "self-referential focus_palette must be excluded"
    assert by_action["show_screen('map')"] == PaletteEntry("Memory Map", "show_screen('map')", "4", "Inspect")
    assert by_action["show_screen('flow_execution')"] == PaletteEntry("Flow Execution", "show_screen('flow_execution')", "]", "Flows")
    assert by_action["open_reports_hub"].shortcut == "" and by_action["open_reports_hub"].group == "Flows"
    assert res["inp_h"] == 1, f"#palette_input must be 1 row tall (compact=True), got {res['inp_h']}"
    assert "focus_palette" not in res["actions"]
    assert "Memory Map" in res["plain_labels"]
    assert "[" in str(res["first_painted"]) and "]" in str(res["first_painted"]), res["first_painted"]
    assert res["filtered_after_set"] == ["Custom Action"], res["filtered_after_set"]


# ---------------------------------------------------------------------------
# R-TB1.10 — TopDropdown flush-left / right-key alignment & AA focus contrast
# ---------------------------------------------------------------------------


def test_r_tb1_10_top_dropdown_left_aligned_with_right_keys_and_focus_contrast(tmp_path: Path) -> None:
    """R-TB1.10: Every screen and action row across all 4 `TopDropdown` groups renders
    flush-left with intact right-aligned `[key]`/hint in painted compositor lines (no
    36-cell clipping) and achieves WCAG AA >= 4.5:1 contrast when focused."""
    from rich.cells import cell_len
    from textual.widgets import Button
    from s19_app.tui import top_menu as tm

    assert hasattr(tm, "format_dropdown_screen_row"), "format_dropdown_screen_row missing"
    assert hasattr(tm, "format_dropdown_action_row"), "format_dropdown_action_row missing"

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            dd = app.query_one("#n1_dropdown", tm.TopDropdown)
            results: dict[str, list[dict[str, object]]] = {}
            focus_contrasts: list[tuple[str, float]] = []
            for grp in tm.NAV_GROUPS:
                app._toggle_top_menu_group(grp.id)
                await pilot.pause(0.1)
                rows_info: list[dict[str, object]] = []
                for btn in dd._visible_items():
                    btn.focus()
                    await pilot.pause(0.03)
                    painted = _painted_widget_line(app, btn)
                    # Sample focused text cell near the right side (key/hint area)
                    reg = btn.region
                    right_x = reg.x + reg.width - 3
                    fg, bg = _painted_cell_colors(app, right_x, reg.y)
                    cr = _wcag_contrast_ratio(fg, bg) if fg.startswith("#") and bg.startswith("#") else 0.0
                    focus_contrasts.append((btn.id or "", cr))
                    rows_info.append({
                        "id": btn.id,
                        "text_align": btn.styles.text_align,
                        "painted": painted,
                        "label_plain": btn.label.plain,
                    })
                results[grp.id] = rows_info
            return {"groups": results, "focus_contrasts": focus_contrasts}

    res = asyncio.run(_drive())
    groups = res["groups"]
    assert isinstance(groups, dict) and len(groups) == 4
    for gid, rows in groups.items():
        assert rows, f"empty dropdown group {gid}"
        for row in rows:
            assert row["text_align"] == "left", f"{gid}/{row['id']} text_align={row['text_align']!r}"
            painted = str(row["painted"])
            label_plain = str(row["label_plain"])
            assert cell_len(label_plain) == 38, f"{gid}/{row['id']} label width={cell_len(label_plain)} != 38: {label_plain!r}"
            # Verify right-edge token is not clipped in painted compositor line
            right_tok = label_plain.rstrip().split()[-1]
            assert painted.rstrip().endswith(right_tok), (
                f"{gid}/{row['id']} clipped right token {right_tok!r} in painted line {painted!r}"
            )
    for bid, cr in res["focus_contrasts"]:
        assert cr >= 4.5, f"Focused TopDropdown item {bid} right-column contrast {cr:.2f} < 4.5:1"


# ---------------------------------------------------------------------------
# R-TB1.11 — Flows dropdown `]` shortcut & live canonical `9 reports` count
# ---------------------------------------------------------------------------


def test_r_tb1_11_flows_dropdown_shortcut_and_live_report_count(tmp_path: Path, monkeypatch) -> None:
    """R-TB1.11: Flows dropdown paints Flow Execution shortcut `[]]` and the live canonical
    Reports Hub count derived from `REPORT_HUB_IDS` (`9 reports` by default, and dynamically
    tracks changes to `REPORT_HUB_IDS`), while `top_menu.py` retains C-7 purity (zero
    `services` or `app` imports, zero raw hex)."""
    from s19_app.tui import top_menu as tm
    from s19_app.tui.services.report_hub_service import REPORT_HUB_IDS

    expected_count_str = f"{len(REPORT_HUB_IDS)} reports"
    assert len(REPORT_HUB_IDS) == 10
    assert tm.SCREEN_BY_KEY["flow_execution"].shortcut == "]"

    # C-7 purity on top_menu.py
    tm_src = (REPO_ROOT / "s19_app" / "tui" / "top_menu.py").read_text(encoding="utf-8")
    assert not re.search(r"#[0-9a-fA-F]{6}\b", tm_src), "raw hex in top_menu.py"
    for node in ast.walk(ast.parse(tm_src)):
        if isinstance(node, ast.ImportFrom) and (node.level > 0 or (node.module or "").startswith("s19_app")):
            mod = node.module or ""
            assert "services" not in mod and "app" not in mod.split("."), mod

    async def _drive() -> tuple[str, str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app._toggle_top_menu_group("flows")
            await pilot.pause(0.1)
            dd = app.query_one("#n1_dropdown", tm.TopDropdown)
            fx_painted = _painted_widget_line(app, dd.query_one("#n1_go_flow_execution"))
            rh_painted = _painted_widget_line(app, dd.query_one("#n1_act_reports_hub"))
            return fx_painted, rh_painted

    fx_painted, rh_painted = asyncio.run(_drive())
    assert fx_painted.rstrip().endswith("[]]"), f"Flow Execution shortcut missing/clipped: {fx_painted!r}"
    assert rh_painted.rstrip().endswith(expected_count_str), (
        f"Reports Hub count mismatch (expected {expected_count_str!r}): {rh_painted!r}"
    )
    assert "7 reports" not in rh_painted, rh_painted

    # Non-default dynamic probe: verify action_hints flows live from navigation.REPORT_HUB_IDS
    monkeypatch.setattr(
        "s19_app.tui.app.navigation.REPORT_HUB_IDS",
        tuple(f"rep_{i}" for i in range(11)),
    )
    _, rh_dynamic = asyncio.run(_drive())
    assert rh_dynamic.rstrip().endswith("11 reports"), (
        f"Reports Hub count did not update dynamically from REPORT_HUB_IDS: {rh_dynamic!r}"
    )
    assert "9 reports" not in rh_dynamic, rh_dynamic


# ---------------------------------------------------------------------------
# R-TB1.12 — Competing overlay mutual exclusion & C-17 / cell_len safety
# ---------------------------------------------------------------------------


def test_r_tb1_12_overlay_mutual_exclusion_and_c17_cell_safety(tmp_path: Path) -> None:
    """R-TB1.12: Opening a competing overlay (`#command_palette`, `#n1_dropdown`,
    `#settings_menu`, `#n1_help`) closes the prior overlay cleanly, and hostile ANSI/OSC/C1/
    Rich-markup/wide-CJK inputs render literally and never overflow cell width."""
    from rich.cells import cell_len
    from s19_app.tui import command_bar as cb_mod
    from s19_app.tui import top_menu as tm
    from s19_app.tui.command_bar import CommandBar, PaletteEntry

    # 1) C-17 markup/ANSI/CJK cell-width safety across all three row formatters
    hostile = "[bold red]PWN[/]\x1b[31m\x1b]0;title\x07\x9b2J界界界界界界界界界界"
    pal_row = cb_mod.format_palette_row(
        PaletteEntry(hostile, "act", shortcut="k\x1b[0m", group="[green]G[/]"),
        inner_width=40,
    )
    for bad_seq in ("\x1b", "\x07", "\x9b", "[31m", "[0m", "0;title", "2J"):
        assert bad_seq not in pal_row.plain, f"ANSI/OSC leak {bad_seq!r} in palette row: {pal_row.plain!r}"
    assert "[bold red]" in pal_row.plain
    assert cell_len(pal_row.plain) <= 40, cell_len(pal_row.plain)
    assert all("red" not in str(sp.style) for sp in pal_row.spans), pal_row.spans

    # Compact escape-first dropdown payload so escapes sit inside the 15-cell badge budget
    dd_hostile = "\x1b[31m\x1b]0;t\x07\x9b2J[red]X[/]界界界界界界界界"
    sc_row = tm.format_dropdown_screen_row(
        tm.SCREEN_BY_KEY["a2l"], is_current=True, badge=dd_hostile, inner_width=38
    )
    sc_row_lbl = tm.format_dropdown_screen_row(
        tm.NavScreen("x", "•", dd_hostile, "X", "k", "work"),
        is_current=False,
        badge="",
        inner_width=38,
    )
    act_row = tm.format_dropdown_action_row(
        tm.NAV_GROUP_ACTIONS[-1], hint_override=dd_hostile, inner_width=38
    )
    act_row_lbl = tm.format_dropdown_action_row(
        tm.NavAction(action_id="x", group="flows", glyph="•", label=dd_hostile, hint="h"),
        hint_override="",
        inner_width=38,
    )
    for tag, row in (
        ("screen badge", sc_row),
        ("screen label", sc_row_lbl),
        ("action hint", act_row),
        ("action label", act_row_lbl),
    ):
        for bad_seq in ("\x1b", "\x07", "\x9b", "[31m", "0;t", "2J"):
            assert bad_seq not in row.plain, f"ANSI/OSC leak {bad_seq!r} in {tag}: {row.plain!r}"
        assert "[red]X[/]" in row.plain, f"Rich markup not preserved literally in {tag}: {row.plain!r}"
        assert all("red" not in str(sp.style) for sp in row.spans), f"Markup parsed as style in {tag}: {row.spans!r}"
        assert cell_len(row.plain) == 38, f"{tag} cell_len={cell_len(row.plain)} != 38"

    # Tiny-width clamp safety (no crash, never exceeds inner_width)
    tiny = cb_mod.format_palette_row(PaletteEntry("Memory Map", "a", "4", "Inspect"), inner_width=8)
    assert cell_len(tiny.plain) <= 8

    # 2) Live competing overlay mutual exclusion
    async def _drive() -> dict[str, tuple[bool, bool, bool]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            from s19_app.tui.screens import ViewerSettingsScreen
            from textual.widgets import Button as _Btn

            bar = app.query_one(CommandBar)
            dd = app.query_one("#n1_dropdown", tm.TopDropdown)

            def _state() -> tuple[bool, bool, bool]:
                return (
                    bar.palette_is_open,
                    dd.has_class("-open"),
                    any(isinstance(s, ViewerSettingsScreen) for s in app.screen_stack),
                )

            # Open dropdown -> then Ctrl+K opens palette & closes dropdown
            app._toggle_top_menu_group("flows")
            await pilot.pause(0.05)
            await pilot.press("ctrl+k")
            await pilot.pause(0.05)
            s_pal_after_dd = _state()

            # Open settings_menu while palette open -> closes palette
            app.action_open_settings_menu()
            await pilot.pause(0.05)
            s_sm_after_pal = _state()

            # Open palette while settings_menu open -> closes settings_menu
            app.action_focus_palette()
            await pilot.pause(0.05)
            s_pal_after_sm = _state()

            # Open dropdown while palette open -> closes palette
            app._toggle_top_menu_group("work")
            await pilot.pause(0.05)
            s_dd_after_pal = _state()

            # Open settings_menu then dropdown -> closes settings_menu
            app.action_open_settings_menu()
            await pilot.pause(0.05)
            app._toggle_top_menu_group("inspect")
            await pilot.pause(0.05)
            s_dd_after_sm = _state()

            # Open palette then click Help utility button -> closes palette
            await pilot.press("ctrl+k")
            await pilot.pause(0.05)
            await pilot.click("#n1_help")
            await pilot.pause(0.05)
            s_after_help_pal = _state()
            await pilot.press("escape")
            await pilot.pause(0.05)

            # Open ViewerSettingsScreen then trigger Help utility button -> closes ViewerSettingsScreen
            app.action_open_settings_menu()
            await pilot.pause(0.05)
            app.query_one("#n1_help", _Btn).press()
            await pilot.pause(0.05)
            s_after_help_sm = _state()
            await pilot.press("escape")
            await pilot.pause(0.05)

            # Switch to Flow Builder (where #n1_folder is displayed), open palette, click #n1_folder -> closes palette
            app.action_show_screen("flow")
            await pilot.pause(0.1)
            await pilot.press("ctrl+k")
            await pilot.pause(0.05)
            await pilot.click("#n1_folder")
            await pilot.pause(0.05)
            s_after_folder_pal = _state()

            return {
                "pal_after_dd": s_pal_after_dd,
                "sm_after_pal": s_sm_after_pal,
                "pal_after_sm": s_pal_after_sm,
                "dd_after_pal": s_dd_after_pal,
                "dd_after_sm": s_dd_after_sm,
                "after_help_pal": s_after_help_pal,
                "after_help_sm": s_after_help_sm,
                "after_folder_pal": s_after_folder_pal,
            }

    states = asyncio.run(_drive())
    assert states["pal_after_dd"] == (True, False, False), states
    assert states["sm_after_pal"] == (False, False, True), states
    assert states["pal_after_sm"] == (True, False, False), states
    assert states["dd_after_pal"] == (False, True, False), states
    assert states["dd_after_sm"] == (False, True, False), states
    assert states["after_help_pal"] == (False, False, False), states
    assert states["after_help_sm"] == (False, False, False), states
    assert states["after_folder_pal"] == (False, False, False), states


# ---------------------------------------------------------------------------
# R-TB1.13 — Synchronous LoadedArtifactsPanel compose & startup zero-area guard
# ---------------------------------------------------------------------------


def _startup_zero_area_widgets(app: S19TuiApp) -> list[str]:
    """Self-contained in-repo startup geometry guard mirroring TUI-RUN-GEO-01 (U1)."""
    from textual.widget import Widget
    from textual.widgets import Button, Checkbox, DataTable, Input, Label, ListView, OptionList, RadioSet, Select, Static, Switch, TextArea, Tree

    skip_types = {"ScrollBar", "ScrollBarCorner", "Tooltip", "Toast", "ToastRack", "FooterKey", "FooterLabel"}
    interactive = (Button, Input, TextArea, Select, Switch, Checkbox, RadioSet, DataTable, ListView, OptionList, Tree)
    leaf_data = (DataTable, ListView, OptionList, Tree, Static, Label)

    def _displayed_chain(w: Widget) -> bool:
        cur: object = w
        while isinstance(cur, Widget):
            if not cur.display or cur.has_class("hidden"):
                return False
            cur = cur.parent
        return True

    bad: list[str] = []
    scr = app.screen
    for w in scr.walk_children():
        if not isinstance(w, Widget) or w is scr:
            continue
        if not _displayed_chain(w):
            continue
        cname = type(w).__name__
        if cname in skip_types:
            continue
        is_interactive = isinstance(w, interactive) or bool(w.can_focus)
        must_have_area = is_interactive or isinstance(w, leaf_data)
        if not must_have_area:
            continue
        reg = w.region
        if reg.width <= 0 or reg.height <= 0:
            bad.append(f"{cname}#{w.id or '-'}.{','.join(sorted(w.classes))} ({reg.width}x{reg.height})")
    return bad


def test_r_tb1_13_loaded_panel_synchronous_compose_and_zero_area_startup_guard(tmp_path: Path) -> None:
    """R-TB1.13: `LoadedArtifactsPanel` composes its 5 initial absent rows synchronously inside
    `#loaded_slots` and keeps `render_slots` idempotent on unchanged state so every displayed
    startup widget has positive area immediately and at `settle=0.05s` across 80x24 and 120x34
    (self-contained U1 runtime zero-area guard, 0 `TUI-RUN-GEO-01` defects)."""
    from s19_app.tui.screens_directionb.loaded_artifacts import LoadedArtifactsPanel

    # 1) Direct synchronous compose check: `#loaded_slots` already holds 5 initial Horizontal rows before on_mount
    composed = list(LoadedArtifactsPanel().compose())
    slots_widget = next((w for w in composed if getattr(w, "id", None) == "loaded_slots"), None)
    assert slots_widget is not None, "LoadedArtifactsPanel.compose() did not yield #loaded_slots"
    composed_children = list(getattr(slots_widget, "_pending_children", ()))
    assert len(composed_children) == 5, (
        f"LoadedArtifactsPanel.compose() must populate 5 rows synchronously; got {len(composed_children)}"
    )

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            # Check both immediate post-mount frame and tui_audit default settle=0.05s
            await pilot.pause(0.05)
            zero_area = _startup_zero_area_widgets(app)
            rows = list(app.query("#loaded_slots > Horizontal"))
            row_regions = [r.region for r in rows]
            statics_zero = [
                (s.classes, s.region)
                for s in app.query("#loaded_slots Static")
                if s.region.width <= 0 or s.region.height <= 0
            ]
            return {
                "zero_area": zero_area,
                "row_count": len(rows),
                "row_regions": row_regions,
                "statics_zero": statics_zero,
            }

    for sz in ((80, 24), (120, 34)):
        res = asyncio.run(_probe(sz))
        assert res["zero_area"] == [], f"{sz}: zero-area startup widgets (TUI-RUN-GEO-01): {res['zero_area']}"
        assert res["row_count"] == 5, f"{sz}: expected 5 direct #loaded_slots rows at startup, got {res['row_count']}"
        assert res["statics_zero"] == [], f"{sz}: #loaded_slots Statics collapsed to 0x0: {res['statics_zero']}"

    # 2) Pre-mount A2L-only session (F-8 / AT-B100-10): on_mount refreshes A2L slot when pre-attached
    async def _probe_pre_a2l() -> list[str]:
        app = S19TuiApp(base_dir=tmp_path)
        app.current_a2l_path = tmp_path / "pre_attached.a2l"
        app.current_a2l_data = {"tags": [{"name": "T1"}]}
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            panel = app.query_one("#loaded_panel", LoadedArtifactsPanel)
            return [str(d.render()).strip() for d in panel.query(".loaded-detail")]

    pre_details = asyncio.run(_probe_pre_a2l())
    assert len(pre_details) == 3 and "pre_attached.a2l" in pre_details[2], pre_details


# ---------------------------------------------------------------------------
# R-TB1.14 — Real HEX vs S19 primary kind label & slot structure invariants
# ---------------------------------------------------------------------------


def test_r_tb1_14_loaded_panel_real_hex_vs_s19_kind_label_and_structure(tmp_path: Path) -> None:
    """R-TB1.14: Loading an Intel HEX image sets the primary slot kind label to `HEX` (not `S19`),
    loading an S19 image or unloading restores `S19`, and `.loaded-detail` keeps exactly 3
    positional artifact cells with 5 direct `#loaded_slots > Horizontal` rows."""
    from s19_app.tui.screens_directionb.loaded_artifacts import LoadedArtifactsPanel

    hex_path = tmp_path / "calib.hex"
    hex_path.write_text(":0400000001020304F2\n:00000001FF\n", encoding="utf-8")
    s19_path = tmp_path / "calib.s19"
    s19_path.write_text("S107000001020304EE\nS9030000FC\n", encoding="utf-8")

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            panel = app.query_one("#loaded_panel", LoadedArtifactsPanel)

            def _snapshot() -> dict[str, object]:
                rows = list(app.query("#loaded_slots > Horizontal"))
                kinds = [str(k.render()).strip() for k in panel.query(".loaded-kind")]
                details = [str(d.render()).strip() for d in panel.query(".loaded-detail")]
                return {"row_count": len(rows), "kinds": kinds, "details": details}

            empty_snap = _snapshot()

            app.load_selected_file(hex_path)
            await pilot.pause(0.15)
            hex_snap = _snapshot()

            app.load_selected_file(s19_path)
            await pilot.pause(0.15)
            s19_snap = _snapshot()

            # Same-basename s19 -> hex flip verifies _snapshot_key tracks _slot_kind (F-8)
            from types import SimpleNamespace
            cur = app.current_file
            same_name_hex = SimpleNamespace(
                path=cur.path,
                file_type="hex",
                ranges=cur.ranges,
                mem_map=cur.mem_map,
                mac_path=None,
                mac_records=[],
                a2l_path=None,
                a2l_data=None,
            )
            panel.render_slots(same_name_hex)
            await pilot.pause(0.05)
            same_name_flip_snap = _snapshot()

            app._apply_unload("all")
            await pilot.pause(0.1)
            unloaded_snap = _snapshot()

            return {
                "empty": empty_snap,
                "hex": hex_snap,
                "s19": s19_snap,
                "same_name_flip": same_name_flip_snap,
                "unloaded": unloaded_snap,
            }

    res = asyncio.run(_drive())
    assert res["empty"]["kinds"] == ["PROJ", "S19", "MAC", "A2L"], res["empty"]
    assert res["hex"]["kinds"] == ["PROJ", "HEX", "MAC", "A2L"], res["hex"]
    assert res["hex"]["row_count"] == 5 and len(res["hex"]["details"]) == 3, res["hex"]
    assert "calib.hex" in res["hex"]["details"][0], res["hex"]
    assert res["s19"]["kinds"] == ["PROJ", "S19", "MAC", "A2L"], res["s19"]
    assert res["s19"]["row_count"] == 5 and len(res["s19"]["details"]) == 3, res["s19"]
    assert "calib.s19" in res["s19"]["details"][0], res["s19"]
    assert res["same_name_flip"]["kinds"] == ["PROJ", "HEX", "MAC", "A2L"], res["same_name_flip"]
    assert res["unloaded"]["kinds"] == ["PROJ", "S19", "MAC", "A2L"], res["unloaded"]
    assert res["unloaded"]["details"][0] == "(none)", res["unloaded"]


# ---------------------------------------------------------------------------
# R-TB1.15 — Narrow 80x24 2x2 grid keeps all 4 slots visible without clipping
# ---------------------------------------------------------------------------


def test_r_tb1_15_loaded_panel_narrow_2x2_grid_keeps_all_four_slots_visible(tmp_path: Path) -> None:
    """R-TB1.15: At 80x24 (`#workspace_body.width-narrow`), `#loaded_slots` lays out as a 2-column
    grid inside the 2-row height budget so all 4 slots (`PROJ`, `S19`/`HEX`, `MAC`, `A2L`) paint
    simultaneously with positive pane height below, while 120x34 stays vertical."""
    from tests.b97_probes import painted_rows

    hex_path = tmp_path / "narrow.hex"
    hex_path.write_text(":0400000001020304F2\n:00000001FF\n", encoding="utf-8")

    async def _probe(size: tuple[int, int], load_hex: bool = False) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            if load_hex:
                app.load_selected_file(hex_path)
                await pilot.pause(0.15)
            slots = app.query_one("#loaded_slots")
            body_child = (
                app.query_one("#workspace_panes")
                if load_hex
                else app.query_one("#empty_state_panel")
            )
            rows = list(app.query("#loaded_slots > Horizontal"))
            painted = "\n".join(painted_rows(app, slots))
            return {
                "narrow": app.query_one("#workspace_body").has_class("width-narrow"),
                "layout": slots.styles.layout.name if slots.styles.layout else "",
                "slots_reg": slots.region,
                "child_reg": body_child.region,
                "row_regs": [r.region for r in rows],
                "painted": painted,
            }

    narrow = asyncio.run(_probe((80, 24), load_hex=False))
    assert narrow["narrow"] is True
    assert narrow["layout"] == "grid", f"80x24 #loaded_slots layout={narrow['layout']!r} != 'grid'"
    slots_reg = narrow["slots_reg"]
    assert slots_reg.height == 2, f"80x24 #loaded_slots height={slots_reg.height} != 2"
    r0, r1, r2, r3 = narrow["row_regs"][:4]
    assert r0.y == r1.y == slots_reg.y, (r0, r1, slots_reg)
    assert r2.y == r3.y == slots_reg.y + 1, (r2, r3, slots_reg)
    assert r0.x < r1.x and r2.x < r3.x, (r0, r1, r2, r3)
    for tok in ("PROJ", "S19", "MAC", "A2L"):
        assert tok in str(narrow["painted"]), f"80x24 narrow #loaded_slots missing {tok!r}: {narrow['painted']!r}"
    assert narrow["child_reg"].height >= 5, f"80x24 #empty_state_panel clipped: {narrow['child_reg']}"

    narrow_loaded = asyncio.run(_probe((80, 24), load_hex=True))
    assert narrow_loaded["slots_reg"].height == 2
    assert narrow_loaded["child_reg"].height >= 8, f"80x24 #workspace_panes clipped: {narrow_loaded['child_reg']}"
    for tok in ("PROJ", "HEX", "MAC", "A2L"):
        assert tok in str(narrow_loaded["painted"]), f"80x24 loaded #loaded_slots missing {tok!r}: {narrow_loaded['painted']!r}"

    wide = asyncio.run(_probe((120, 34), load_hex=False))
    assert wide["narrow"] is False
    assert wide["layout"] == "vertical", f"120x34 #loaded_slots layout={wide['layout']!r} != 'vertical'"


# ---------------------------------------------------------------------------
# R-TB1.16 — WindowHelpScreen styled key badges, zero raw backticks, C-17 safety
# ---------------------------------------------------------------------------


def test_r_tb1_16_window_help_styled_key_badges_and_c17_safety(tmp_path: Path) -> None:
    """R-TB1.16: All 15 authored sections render inline backtick tokens as theme-aware styled Rich
    badges with zero raw inline backticks, `markup=False`, verbatim `section_body_text()`, C-7
    purity (zero raw hex/app/services imports), and C-17 safety against 7-bit/8-bit ANSI/OSC/ST/
    CRLF/Rich-markup payloads."""
    from textual.widgets import Static
    from s19_app.tui import window_help as wh

    assert hasattr(wh, "format_help_markdown_text"), "format_help_markdown_text missing"
    assert hasattr(wh, "format_window_help_body"), "format_window_help_body missing"
    assert hasattr(wh, "format_window_keys_text"), "format_window_keys_text missing"

    # 1) C-7 purity on window_help.py and loaded_artifacts.py
    for rel in ("s19_app/tui/window_help.py", "s19_app/tui/screens_directionb/loaded_artifacts.py"):
        src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert not re.search(r"#[0-9a-fA-F]{6}\b", src), f"raw hex literal in {rel}"
        for node in ast.walk(ast.parse(src)):
            if isinstance(node, ast.ImportFrom) and (node.level > 0 or (node.module or "").startswith("s19_app")):
                mod = node.module or ""
                assert "services" not in mod and "app" not in mod.split("."), (rel, mod)

    # 2) All 16 sections (B3-Inc 5 R-TB3.19 added reports_hub): zero raw backticks in formatted plain text
    assert len(wh.WINDOW_HELP_SECTIONS) == 16
    assert "`^L`" in wh.section_body_text("patch")
    assert "```json\n" in wh.section_body_text("changes_file_notation")
    for key in wh.WINDOW_HELP_SECTIONS:
        raw = wh.section_body_text(key)
        fmt = wh.format_window_help_body(key)
        assert "`" not in fmt.plain, f"{key}: raw backtick leaked into formatted help body"
        if "`" in raw:
            assert len(fmt.spans) > 0, f"{key}: inline backtick tokens were not styled"
    notation_plain = wh.format_window_help_body("changes_file_notation").plain
    assert '"format": "s19app-changeset"' in notation_plain and "DE AD BE EF" in notation_plain
    assert "```" not in notation_plain

    # 3) C-17 hostile payload scrubbing (7-bit/8-bit CSI & OSC, ECMA-48 param bytes, 8-bit ST, CRLF, CR, Rich markup)
    hostile = (
        "Load (`^L`) [bold red]PWN[/]\x1b[31m\x1b[38:2:255:0:0m\x1b[>0c"
        "\x9b2J\x1b]0;title\x07\x9d0;c1title\x07\x1b]8;;http://x\x9c\r\nend\r!"
    )
    clean = wh.format_help_markdown_text(hostile)
    for bad in (
        "\x1b", "\x9b", "\x9d", "\x9c", "\x07", "\r",
        "[31m", "[38:2:255:0:0m", "[>0c", "2J", "0;title", "0;c1title", "8;;http://x",
    ):
        assert bad not in clean.plain, f"C-17 leak {bad!r} in {clean.plain!r}"
    assert "[bold red]PWN[/]" in clean.plain
    assert "^L" in clean.plain and "`" not in clean.plain
    assert "\nend!" in clean.plain
    assert len(clean.spans) >= 1 and all("red" not in str(sp.style) for sp in clean.spans)

    # Fenced block preserves inner backticks verbatim; unclosed inline backtick stays literal
    fenced_with_bt = "Intro:\n```text\nkeep `inside` fence\n```\nand `unclosed"
    fenced_out = wh.format_help_markdown_text(fenced_with_bt)
    assert "keep `inside` fence" in fenced_out.plain and "and `unclosed" in fenced_out.plain

    # format_window_keys_text preserves clean lines verbatim and scrubs hostile controls
    keys_clean = wh.format_window_keys_text("k — Legend\n/ — Find")
    assert keys_clean.plain == "k — Legend\n/ — Find" and len(keys_clean.spans) == 2
    keys_hostile = wh.format_window_keys_text("k\x1b[31m\x9d0;t\x07 — [red]X[/]\x9b2J\r\n")
    for bad in ("\x1b", "\x9b", "\x9d", "\x07", "\r", "[31m", "0;t", "2J"):
        assert bad not in keys_hostile.plain
    assert "[red]X[/]" in keys_hostile.plain and all("red" not in str(sp.style) for sp in keys_hostile.spans)

    # 4) Live mounted WindowHelpScreen check (theme-aware badge/code colors + markup=False on both body & keys, F-7)
    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            tv = dict(app.theme_variables)
            assert wh.open_window_help(app, "patch")
            await pilot.pause(0.1)
            scr = app.screen
            body = scr.query_one("#window_help_body", Static)
            keys = scr.query_one("#window_help_keys", Static)
            patch_info = {
                "tv": tv,
                "markup_off": body._render_markup is False,
                "keys_markup_off": keys._render_markup is False,
                "body_plain": str(body.render()),
                "body_spans": list(body.content.spans) if hasattr(body.content, "spans") else [],
                "keys_plain": str(keys.render()),
                "keys_expected": wh.window_keys_text(app, "patch"),
                "keys_spans": list(keys.content.spans) if hasattr(keys.content, "spans") else [],
            }
            await pilot.press("escape")
            await pilot.pause(0.05)

            assert wh.open_window_help(app, "changes_file_notation")
            await pilot.pause(0.1)
            not_body = app.screen.query_one("#window_help_body", Static)
            patch_info["notation_plain"] = str(not_body.render())
            patch_info["notation_spans"] = list(not_body.content.spans) if hasattr(not_body.content, "spans") else []
            return patch_info

    live = asyncio.run(_drive())
    tv = live["tv"]
    want_key_fg = str(tv["footer-key-foreground"]).lower()
    want_key_bg = str(tv["bg-base"]).lower()
    want_code_fg = str(tv["accent-calm"]).lower()
    assert live["markup_off"] is True
    assert live["keys_markup_off"] is True, "#window_help_keys must keep markup=False"
    assert "`" not in str(live["body_plain"]), "live painted #window_help_body leaked raw backtick"
    assert any(
        sp.style.color and sp.style.color.name.lower() == want_key_fg
        and sp.style.bgcolor and sp.style.bgcolor.name.lower() == want_key_bg
        for sp in live["body_spans"]
    ), f"live #window_help_body badges missing Calm Dark theme colors ({want_key_fg} on {want_key_bg})"
    assert live["keys_plain"] == live["keys_expected"]
    assert any(
        sp.style.color and sp.style.color.name.lower() == want_key_fg
        and sp.style.bgcolor and sp.style.bgcolor.name.lower() == want_key_bg
        for sp in live["keys_spans"]
    ), f"live #window_help_keys badges missing Calm Dark theme colors ({want_key_fg} on {want_key_bg})"
    assert "```" not in str(live["notation_plain"]) and '"format": "s19app-changeset"' in str(live["notation_plain"])
    assert any(
        sp.style.color and sp.style.color.name.lower() == want_code_fg
        for sp in live["notation_spans"]
    ), f"live changes_file_notation fenced code block missing Calm Dark accent ({want_code_fg})"

    # 5) Bare App (no Calm Dark theme) safety check (F-5 / F-7)
    async def _drive_bare_app() -> str:
        from textual.app import App

        bare = App()
        async with bare.run_test(size=(80, 24)) as pilot:
            bare.push_screen(wh.WindowHelpScreen("changes_file_notation"))
            await pilot.pause(0.1)
            return str(bare.screen.query_one("#window_help_body", Static).render())

    bare_plain = asyncio.run(_drive_bare_app())
    assert "`" not in bare_plain and '"format": "s19app-changeset"' in bare_plain


# ---------------------------------------------------------------------------
# R-TB1.17 — Compact 1-row help action bar & 1-key F1 full keymap toggle
# ---------------------------------------------------------------------------


def test_r_tb1_17_window_help_compact_action_bar_and_f1_all_keys_toggle(tmp_path: Path) -> None:
    """R-TB1.17: `WindowHelpScreen` renders compact 1-row `All keys  F1` and `Close  esc` buttons
    (preserving `Close  esc` initial focus, 1-`tab` wrap to `#window_help_scroll`, and 0 OOB at
    80x24 and 120x34), `F1` / button click dismisses into `HelpPanel`, `?` on a rail screen closes
    `HelpPanel` cleanly (no keyboard dead-end), and `ReportViewerScreen` toggles cleanly too."""
    from textual.widgets import Button
    from tests.b97_probes import painted_rows
    from s19_app.tui import window_help as wh

    assert len(S19TuiApp.BINDINGS) == 42

    async def _probe(size: tuple[int, int]) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause(0.1)
            assert wh.open_window_help(app, "workspace")
            await pilot.pause(0.1)
            scr = app.screen
            dlg = scr.query_one("#window_help_dialog")
            btn_all = scr.query_one("#window_help_all_keys", Button)
            btn_close = scr.query_one("#window_help_close", Button)
            scroll = scr.query_one("#window_help_scroll")
            init_focused = app.focused is btn_close
            close_tokens = [t for t in " ".join(painted_rows(app, btn_close)).split() if t.isalnum()]
            all_painted = " ".join(painted_rows(app, btn_all))
            all_h = btn_all.region.height
            close_h = btn_close.region.height
            oob = []
            for qid in ("#window_help_scroll", "#window_help_all_keys", "#window_help_close"):
                w = dlg.query_one(qid)
                wr = w.region
                if (
                    not w.display
                    or wr.width <= 0
                    or wr.height <= 0
                    or wr.x < dlg.region.x
                    or wr.y < dlg.region.y
                    or wr.right > dlg.region.right
                    or wr.bottom > dlg.region.bottom
                ):
                    oob.append((qid, wr, dlg.region))
            for w in dlg.query("*"):
                if w.display and w.region.width > 0 and (
                    w.region.x < dlg.region.x or w.region.right > dlg.region.right
                ):
                    oob.append((w.id or type(w).__name__, w.region, dlg.region))

            # 1-tab from Close wraps directly to scroll (F-5 button order invariant)
            await pilot.press("tab")
            await pilot.pause(0.05)
            tab_to_scroll = app.focused is scroll

            # F1 dismisses WindowHelpScreen and mounts HelpPanel on main screen
            await pilot.press("f1")
            await pilot.pause(0.15)
            help_after_f1 = len(app.screen.query("HelpPanel"))
            modal_after_f1 = isinstance(app.screen, wh.WindowHelpScreen)

            # Focus inside WindowSection -> `?` dismisses HelpPanel cleanly (F-2 no dead-end)
            app.set_focus(app.query_one("#screen_workspace").query("Button").first())
            await pilot.pause(0.05)
            await pilot.press("question_mark")
            await pilot.pause(0.1)
            help_after_q = len(app.screen.query("HelpPanel"))
            modal_after_q = isinstance(app.screen, wh.WindowHelpScreen)

            # Button click path: `?` opens WindowHelpScreen again, clicking #window_help_all_keys mounts HelpPanel
            await pilot.press("question_mark")
            await pilot.pause(0.1)
            await pilot.click("#window_help_all_keys")
            await pilot.pause(0.15)
            help_after_click = len(app.screen.query("HelpPanel"))
            app.action_hide_help_panel()
            await pilot.pause(0.05)

            return {
                "init_focused": init_focused,
                "close_tokens": close_tokens,
                "all_painted": all_painted,
                "all_h": all_h,
                "close_h": close_h,
                "oob": oob,
                "tab_to_scroll": tab_to_scroll,
                "help_after_f1": help_after_f1,
                "modal_after_f1": modal_after_f1,
                "help_after_q": help_after_q,
                "modal_after_q": modal_after_q,
                "help_after_click": help_after_click,
            }

    for sz in ((80, 24), (120, 34)):
        res = asyncio.run(_probe(sz))
        assert res["init_focused"] is True, (sz, res)
        assert res["close_tokens"] == ["Close", "esc"], (sz, res)
        assert "All keys" in str(res["all_painted"]) and "F1" in str(res["all_painted"]), (sz, res)
        assert res["all_h"] == 1 and res["close_h"] == 1, (sz, res)
        assert res["oob"] == [], (sz, res["oob"])
        assert res["tab_to_scroll"] is True, (sz, res)
        assert res["modal_after_f1"] is False and res["help_after_f1"] == 1, (sz, res)
        assert res["modal_after_q"] is False and res["help_after_q"] == 0, (sz, res)
        assert res["help_after_click"] == 1, (sz, res)

    # ModalScreen (ReportViewerScreen) toggle test (F-2)
    async def _probe_reports_modal() -> tuple[int, int]:
        from tests.test_tui_report_seam import _flush, _make_report_project

        app = S19TuiApp(base_dir=tmp_path / "rep_proj")
        _make_report_project(app, "proj")
        async with app.run_test(size=(120, 34)) as pilot:
            await pilot.pause(0.1)
            app._handle_load_project("proj")
            await _flush(pilot)
            await app.workers.wait_for_complete()
            await _flush(pilot)
            await pilot.press("t")
            await _flush(pilot)
            assert wh.open_window_help(app, "reports")
            await pilot.pause(0.1)
            await pilot.press("f1")
            await pilot.pause(0.15)
            on_count = len(app.screen.query("HelpPanel"))
            assert wh.open_window_help(app, "reports")
            await pilot.pause(0.1)
            await pilot.press("f1")
            await pilot.pause(0.15)
            off_count = len(app.screen.query("HelpPanel"))
            return on_count, off_count

    on_count, off_count = asyncio.run(_probe_reports_modal())
    assert (on_count, off_count) == (1, 0), (on_count, off_count)

