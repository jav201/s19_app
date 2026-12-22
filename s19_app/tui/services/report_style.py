"""Shared HTML report design system for s19_app (Calm Dark + Paper Light print).

Pure Python standard-library leaf module: imports zero ``s19_app`` modules,
zero ``textual``/``rich`` modules, and zero ``logging`` (confidentiality F-S-07).
All generated HTML documents and components contain zero ``<script>`` tags,
zero event handlers, zero external URLs, and zero inline ``xmlns`` URLs.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import html
import math
import re
from typing import Optional, Sequence, Tuple
import unicodedata

REPORT_BODY_UTC_FORMAT: str = "%Y-%m-%d %H:%M:%S UTC"

VALID_TONES: frozenset[str] = frozenset(
    {"ok", "warn", "err", "info", "shift", "neutral", "accent"}
)
VALID_PILL_TONES: frozenset[str] = VALID_TONES | frozenset({"kind"})
VALID_CALLOUT_TONES: frozenset[str] = frozenset({"ok", "warn", "err", "info", "neutral"})
VALID_SVG_BAR_CLASSES: frozenset[str] = frozenset(
    {
        "svg-a2l",
        "svg-mac",
        "svg-raw",
        "svg-ok",
        "svg-warn",
        "svg-err",
        "svg-info",
        "svg-shift",
        "svg-muted-bar",
    }
)

_DROP_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_LOSS_MARKER: str = "\ufffd"
_VALID_ANCHOR_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]*$")
_NON_ANCHOR_RE = re.compile(r"[^A-Za-z0-9_-]+")
_NON_ID_SLUG_RE = re.compile(r"[^a-z0-9-]+")
_NON_STATUS_RE = re.compile(r"[^a-z0-9_-]+")
_CSS_ASCII_HEX_ESCAPE_RE = re.compile(r"\\([0-9a-fA-F]{1,6})[ \t\n\f]?")
_CSS_ASCII_CHAR_ESCAPE_RE = re.compile(r"\\([^\n\r\f0-9a-fA-F])")
_EXTRA_CSS_FORBIDDEN_RE = re.compile(
    r"@import\b|url\s*\(|expression\s*\(|https?://|file://|data:|(?<!\*)//(?!\*)",
    re.IGNORECASE,
)

# Shared Paper Light token declarations (reused in @media print and Print-First screen mode).
_PAPER_LIGHT_CORE: str = (
    "color-scheme: light;"
    "--bg: #ffffff;--surface:#ffffff;--surface-alt:#f8fafc;--zebra:#f8fafc;"
    "--border:#cbd5e1;--border-strong:#94a3b8;"
    "--text: #0f172a;--text-strong:#020617;--muted:#475569;"
    "--accent:#1d4ed8;--accent-bg:#dbeafe;--accent-border:#93c5fd;"
    "--ok:#0f766e;--ok-bg:#ccfbf1;--ok-border:#5eead4;"
    "--warn:#b45309;--amber:#b45309;--warn-bg:#fef3c7;--warn-border:#fcd34d;"
    "--err:#b91c1c;--err-bg:#fee2e2;--err-border:#fca5a5;"
    "--info:#0369a1;--info-bg:#e0f2fe;--info-border:#7dd3fc;"
    "--shift:#6d28d9;--shift-bg:#ede9fe;--shift-border:#c4b5fd;"
    "--neutral-bg:#f1f5f9;--neutral-border:#cbd5e1;"
)

_PAPER_LIGHT_EXT: str = (
    "--byte-del-bg:#fee2e2;--byte-del-fg:#991b1b;--byte-del-line:#dc2626;"
    "--byte-add-bg:#ccfbf1;--byte-add-fg:#115e59;--byte-add-line:#0f766e;"
    "--pane-del-border:#fca5a5;--pane-add-border:#5eead4;"
    "--hm-neg2-bg:#bae6fd;--hm-neg2-fg:#0c4a6e;--hm-neg1-bg:#e0f2fe;--hm-neg1-fg:#0369a1;"
    "--hm-zero-bg:#ffffff;--hm-zero-fg:#64748b;"
    "--hm-pos1-bg:#fef3c7;--hm-pos1-fg:#92400e;--hm-pos2-bg:#fed7aa;--hm-pos2-fg:#9a3412;"
    "--svg-track:#e2e8f0;--svg-rail:#94a3b8;--svg-a2l:#0284c7;--svg-mac:#7c3aed;--svg-raw:#d97706;"
    "--shadow:none;"
)

REPORT_LIGHT_ROOT_CSS: str = ":root{" + _PAPER_LIGHT_CORE + _PAPER_LIGHT_EXT + "}\n"

_PRINT_CORE_IMPORTANT: str = re.sub(r";", " !important;", _PAPER_LIGHT_CORE)
_PRINT_FULL_IMPORTANT: str = re.sub(r";", " !important;", _PAPER_LIGHT_CORE + _PAPER_LIGHT_EXT)

_CALM_DARK_CORE_VARS: str = (
    "color-scheme: dark;"
    "--bg: #0a0e1b;--surface:#0f1525;--surface-alt:#131a2c;--zebra:#131a2c;"
    "--border:#1b233a;--border-strong:#2a3759;--text:#e9e9e9;--text-strong:#f8fafc;--muted:#969aad;"
    "--accent:#91abec;--accent-bg:rgba(145,171,236,.14);--accent-border:rgba(145,171,236,.35);"
    "--ok:#54efae;--ok-bg:rgba(84,239,174,.13);--ok-border:rgba(84,239,174,.36);"
    "--warn:#f6ff8f;--amber:#f5c26b;--warn-bg:rgba(245,194,107,.14);--warn-border:rgba(245,194,107,.4);"
    "--err:#fd8383;--err-bg:rgba(253,131,131,.15);--err-border:rgba(253,131,131,.42);"
    "--info:#7dd3fc;--info-bg:rgba(125,211,252,.13);--info-border:rgba(125,211,252,.36);"
    "--shift:#b565f3;--shift-bg:rgba(181,101,243,.15);--shift-border:rgba(181,101,243,.4);"
    "--neutral-bg:rgba(150,154,173,.12);--neutral-border:rgba(150,154,173,.3);"
    "--font-sans:system-ui,-apple-system,\"Segoe UI\",Roboto,Arial,sans-serif;"
    "--font-mono:ui-monospace,SFMono-Regular,\"DejaVu Sans Mono\",Menlo,Consolas,monospace;"
)

_CALM_DARK_EXT_VARS: str = (
    "--byte-del-bg:rgba(253,131,131,.25);--byte-del-fg:#ffd6d6;--byte-del-line:#fd8383;"
    "--byte-add-bg:rgba(84,239,174,.22);--byte-add-fg:#d6ffef;--byte-add-line:#54efae;"
    "--pane-del-border:rgba(253,131,131,.45);--pane-add-border:rgba(84,239,174,.45);"
    "--hm-neg2-bg:#16325b;--hm-neg2-fg:#93c5fd;--hm-neg1-bg:#122442;--hm-neg1-fg:#7dd3fc;"
    "--hm-zero-bg:#0f1525;--hm-zero-fg:#6b7280;"
    "--hm-pos1-bg:#362914;--hm-pos1-fg:#f5c26b;--hm-pos2-bg:#4d2c14;--hm-pos2-fg:#fdba74;"
    "--svg-track:#1b233a;--svg-rail:#3a4a70;--svg-a2l:#7dd3fc;--svg-mac:#b565f3;--svg-raw:#f5c26b;"
    "--shadow:0 8px 28px rgba(0,0,0,.32);"
)

_CORE_LAYOUT_CSS: str = (
    "*{box-sizing:border-box}"
    "body{margin:0;padding:16px;background:var(--bg);color:var(--text);font:14px/1.5 var(--font-sans)}"
    ".sr-ctrl{position:absolute;opacity:0;pointer-events:none;width:0;height:0}"
    ".report-sheet{max-width:1320px;margin:0 auto;background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:20px 24px}"
    ".report-header{display:flex;justify-content:space-between;align-items:flex-start;gap:14px;flex-wrap:wrap;padding-bottom:12px;border-bottom:2px solid var(--border-strong);margin-bottom:14px}"
    ".eyebrow{font:700 11px var(--font-mono);text-transform:uppercase;color:var(--accent);margin-bottom:3px}"
    ".report-header h1{margin:0;font-size:1.38rem;color:var(--text-strong)}"
    ".header-meta{margin-top:6px;display:flex;flex-wrap:wrap;gap:6px 14px;font:12px var(--font-mono);color:var(--muted)}"
    ".header-meta strong{color:var(--text)}"
    ".status-stamp{font:800 12px var(--font-mono);text-transform:uppercase;padding:6px 11px;border-radius:6px;border:1.5px solid var(--border-strong);white-space:nowrap}"
    "nav.toc{display:flex;flex-wrap:wrap;align-items:center;gap:6px;padding:7px 10px;margin:0 0 14px;background:var(--surface-alt);border:1px solid var(--border);border-radius:5px;font-size:12px}"
    "nav.toc .toc-label{font:700 11px var(--font-mono);text-transform:uppercase;color:var(--muted)}"
    "nav.toc a{color:var(--accent);text-decoration:none;padding:2px 7px;border-radius:4px;background:var(--surface);border:1px solid var(--border)}"
    "h2{margin:20px 0 8px;font-size:.94rem;text-transform:uppercase;color:var(--accent);padding-bottom:4px;border-bottom:1px solid var(--border)}"
    "h3{margin:12px 0 6px;font-size:.9rem;color:var(--text-strong)}"
    ".kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:0 0 12px}"
    ".kpi-card{background:var(--surface-alt);border:1px solid var(--border);border-top:3px solid var(--border-strong);border-radius:5px;padding:9px 11px}"
    ".kpi-ok{border-top-color:var(--ok)}.kpi-warn{border-top-color:var(--amber)}.kpi-err{border-top-color:var(--err)}.kpi-info{border-top-color:var(--info)}.kpi-shift{border-top-color:var(--shift)}.kpi-accent{border-top-color:var(--accent)}"
    ".kpi-label{font:700 11px var(--font-sans);text-transform:uppercase;color:var(--muted)}"
    ".kpi-val{font:800 1.25rem/1.2 var(--font-mono);color:var(--text-strong);margin:2px 0}"
    ".kpi-ok .kpi-val{color:var(--ok)}.kpi-warn .kpi-val{color:var(--amber)}.kpi-err .kpi-val{color:var(--err)}.kpi-info .kpi-val{color:var(--info)}"
    ".kpi-sub{font:11px var(--font-mono);color:var(--muted)}"
    ".pill{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:999px;font:700 11px var(--font-mono);border:1px solid transparent;white-space:nowrap}"
    ".pill-ok,.stamp-ok{background:var(--ok-bg);color:var(--ok);border-color:var(--ok-border)}"
    ".pill-warn,.stamp-warn{background:var(--warn-bg);color:var(--amber);border-color:var(--warn-border)}"
    ".pill-err,.stamp-err{background:var(--err-bg);color:var(--err);border-color:var(--err-border)}"
    ".pill-info,.stamp-info{background:var(--info-bg);color:var(--info);border-color:var(--info-border)}"
    ".pill-shift,.stamp-shift{background:var(--shift-bg);color:var(--shift);border-color:var(--shift-border)}"
    ".pill-neutral,.stamp-neutral{background:var(--neutral-bg);color:var(--muted);border-color:var(--neutral-border)}"
    ".pill-accent,.pill-kind,.stamp-accent{background:var(--accent-bg);color:var(--accent);border-color:var(--accent-border);border-radius:4px}"
    ".callout,.trunc-banner{border-radius:5px;padding:9px 12px;margin:0 0 12px;border:1px solid var(--border);border-left-width:4px;font-size:12.5px}"
    ".callout-ok{background:var(--ok-bg);border-color:var(--ok-border);border-left-color:var(--ok)}"
    ".callout-warn,.trunc-banner{background:var(--warn-bg);border-color:var(--warn-border);border-left-color:var(--amber)}"
    ".callout-err{background:var(--err-bg);border-color:var(--err-border);border-left-color:var(--err)}"
    ".callout-info{background:var(--info-bg);border-color:var(--info-border);border-left-color:var(--info)}"
    ".callout-neutral{background:var(--neutral-bg);border-color:var(--neutral-border);border-left-color:var(--muted)}"
    ".callout-title{font:800 11px var(--font-mono);text-transform:uppercase;margin-bottom:3px}"
    ".table-wrap{overflow-x:auto;border:1px solid var(--border);border-radius:5px;margin-bottom:12px}"
    "table.data{width:100%;border-collapse:separate;border-spacing:0;font-size:12.5px}"
    "table.data th{background:var(--surface-alt);color:var(--accent);font:700 11px var(--font-mono);text-transform:uppercase;text-align:left;padding:7px 9px;border-bottom:1px solid var(--border-strong)}"
    "table.data td{padding:6px 9px;border-bottom:1px solid var(--border);vertical-align:top}"
    "table.data tbody tr:nth-child(even) td{background:var(--zebra)}"
    "table.data .num{text-align:right}"
    "code,.mono{font:12px var(--font-mono)}code{background:var(--surface-alt);border:1px solid var(--border);border-radius:3px;padding:1px 4px;color:var(--text-strong)}.muted{color:var(--muted)}"
    ".report-footer{margin-top:18px;padding-top:9px;border-top:1px solid var(--border);display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px;font:11.5px var(--font-mono);color:var(--muted)}\n"
)

_EXT_COMPONENTS_CSS: str = (
    ".report-sheet{box-shadow:var(--shadow)}"
    "table.data thead th{position:sticky;top:0;z-index:5;white-space:nowrap}"
    ".addr{font:12px var(--font-mono);color:var(--info);white-space:nowrap}.sym{font:700 12px var(--font-mono);color:var(--text-strong)}"
    ".delta-pos{color:var(--ok);font:700 12px var(--font-mono)}.delta-neg{color:var(--err);font:700 12px var(--font-mono)}.delta-mod{color:var(--amber);font:700 12px var(--font-mono)}"
    ".prov-grid,.two-col{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px;margin-bottom:14px}"
    ".prov-card,.sub-card{background:var(--surface-alt);border:1px solid var(--border);border-radius:5px;padding:11px 13px;font-size:12.5px}"
    ".prov-card-title{font:700 11px var(--font-mono);text-transform:uppercase;color:var(--muted);margin-bottom:6px;display:flex;justify-content:space-between}"
    ".prov-row{display:grid;grid-template-columns:108px minmax(0,1fr);gap:10px;padding:3px 0;border-bottom:1px dashed var(--border);align-items:baseline}.prov-row:last-child{border-bottom:none}"
    ".prov-k{color:var(--muted);white-space:nowrap}.prov-v{font:12px var(--font-mono);color:var(--text);text-align:left;overflow-wrap:anywhere}"
    ".viz-panel,.hm-card{background:var(--surface-alt);border:1px solid var(--border);border-radius:5px;padding:11px 13px;margin-bottom:14px}"
    ".viz-title,.hm-head{font-size:12px;font-weight:700;color:var(--muted);margin-bottom:6px;display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px}"
    ".viz-legend{display:flex;flex-wrap:wrap;gap:7px 14px;margin-top:6px;font:11.5px var(--font-mono);color:var(--muted)}"
    ".viz-dot{display:inline-block;width:10px;height:10px;vertical-align:middle;margin-right:4px}"
    ".svg-track{fill:var(--svg-track)}.svg-a2l{fill:var(--svg-a2l)}.svg-mac{fill:var(--svg-mac)}.svg-raw{fill:var(--svg-raw)}"
    ".svg-ok{fill:var(--ok)}.svg-warn{fill:var(--amber)}.svg-err{fill:var(--err)}.svg-info{fill:var(--info)}.svg-shift{fill:var(--shift)}.svg-muted-bar{fill:var(--muted)}"
    ".svg-rail{stroke:var(--svg-rail)}.svg-rail-ext{stroke:var(--warn-border)}.svg-span{stroke:var(--info)}"
    ".svg-dot-a{fill:var(--muted)}.svg-dot-ok{fill:var(--ok)}.svg-dot-warn{fill:var(--amber)}.svg-dot-err{fill:var(--err)}"
    ".diff-panes{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-bottom:13px}@media (max-width:1160px){.diff-panes{grid-template-columns:1fr}}"
    ".hex-pane{background:var(--bg);border:1px solid var(--border-strong);border-radius:5px;overflow:hidden;min-width:0}"
    ".hex-pane.pane-del{border-top:3px solid var(--err);border-color:var(--pane-del-border)}.hex-pane.pane-add{border-top:3px solid var(--ok);border-color:var(--pane-add-border)}"
    ".hex-pane-bar{display:flex;justify-content:space-between;padding:5px 10px;background:var(--surface-alt);border-bottom:1px solid var(--border);font:700 11.5px var(--font-mono)}"
    ".pane-del .hex-pane-bar{color:var(--err)}.pane-add .hex-pane-bar{color:var(--ok)}"
    ".hex-pane pre{margin:0;padding:8px 10px;font:11px/1.55 var(--font-mono);white-space:pre;overflow-x:auto;color:var(--text);font-variant-ligatures:none}"
    ".byte-del,.byte-add{font-weight:400}"
    ".byte-del{background:var(--byte-del-bg);color:var(--byte-del-fg);box-shadow:inset 0 -2px 0 var(--byte-del-line)}"
    ".byte-add{background:var(--byte-add-bg);color:var(--byte-add-fg);box-shadow:inset 0 -2px 0 var(--byte-add-line)}"
    "details.item-card{background:var(--surface-alt);border:1px solid var(--border);border-left:3px solid var(--border-strong);border-radius:5px;margin-bottom:8px;overflow:hidden}"
    "details.card-err{border-left-color:var(--err)}details.card-warn{border-left-color:var(--amber)}details.card-ok{border-left-color:var(--ok)}details.card-info{border-left-color:var(--info)}details.card-shift{border-left-color:var(--shift)}details.card-accent{border-left-color:var(--accent)}details.card-neutral{border-left-color:var(--muted)}"
    "details.item-card>summary{cursor:pointer;list-style:none;padding:8px 12px;display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;font-size:12.5px}"
    "details.item-card>summary::-webkit-details-marker{display:none}details.item-card>summary:hover{background:var(--accent-bg)}"
    ".chev::before{content:\"\\25B8\";display:inline-block;color:var(--accent);margin-right:6px}details[open] .chev::before{transform:rotate(90deg)}"
    ".item-body{padding:10px 13px;border-top:1px solid var(--border);background:var(--surface);font-size:12.5px}"
    ".filter-bar{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin-bottom:11px;padding:7px 10px;background:var(--surface-alt);border:1px solid var(--border);border-radius:5px}"
    ".filter-label{font:700 11px var(--font-mono);text-transform:uppercase;color:var(--muted)}"
    ".flt-btn{cursor:pointer;font:600 11.5px var(--font-mono);padding:3px 9px;border-radius:999px;border:1px solid var(--border-strong);background:var(--surface);color:var(--muted)}"
    "table.hm-tbl{width:100%;border-collapse:collapse;font:12px var(--font-mono)}"
    "table.hm-tbl th{background:var(--surface);color:var(--accent);border:1px solid var(--border);padding:5px 7px;text-align:center;font-size:11px}"
    "table.hm-tbl td{border:1px solid var(--border);padding:5px 7px;text-align:center}"
    ".hm-neg2{background:var(--hm-neg2-bg);color:var(--hm-neg2-fg)}.hm-neg1{background:var(--hm-neg1-bg);color:var(--hm-neg1-fg)}"
    ".hm-zero{background:var(--hm-zero-bg);color:var(--hm-zero-fg)}"
    ".hm-pos1{background:var(--hm-pos1-bg);color:var(--hm-pos1-fg)}.hm-pos2{background:var(--hm-pos2-bg);color:var(--hm-pos2-fg)}"
    ".hm-val{font-weight:700;display:block}.hm-delta{font-size:10.5px;opacity:.9}\n"
)

_PRINT_SHARED_RULES: str = (
    "body{background:#ffffff !important;color:#0f172a !important;padding:0 !important;-webkit-print-color-adjust:exact;print-color-adjust: exact}"
    "nav.toc,.filter-bar,.sr-ctrl{display:none !important}"
    ".report-sheet{margin:0 !important;padding:0 !important;border:none !important;box-shadow:none !important;max-width:none !important}"
    ".table-wrap{max-height:none !important;overflow:visible !important}table.data thead th{position:static !important}"
    ".kpi-card,.prov-card,.callout,.hm-card,details.item-card,.hex-pane{break-inside:avoid}h2{break-after:avoid}\n"
)

_REPORT_MINIMAL_LIGHT_ROOT_CSS: str = (
    ":root{color-scheme: light;--bg: #ffffff;--sf:#ffffff;--al:#f8fafc;--bd:#cbd5e1;--bs:#94a3b8;"
    "--text: #0f172a;--tx:#0f172a;--hi:#020617;--mu:#475569;--ac:#1d4ed8;--ok:#0f766e;--am:#b45309;--er:#b91c1c;--in:#0369a1;--sh:#6d28d9}\n"
)

# Compact minimal CSS for byte-budgeted Flow/Fused/Project reports (<= 4096 B,
# including _REPORT_MINIMAL_LIGHT_ROOT_CSS when light_default=True).
REPORT_MINIMAL_CSS: str = (
    ":root{color-scheme: dark;--bg: #0a0e1b;--sf:#0f1525;--al:#131a2c;--bd:#1b233a;--bs:#2a3759;"
    "--tx:#e9e9e9;--hi:#f8fafc;--mu:#969aad;--ac:#91abec;--ok:#54efae;--am:#f5c26b;--er:#fd8383;--in:#7dd3fc;--sh:#b565f3;"
    "--sn:system-ui,sans-serif;--mn:ui-monospace,Menlo,monospace}\n"
    "*{box-sizing:border-box}body{margin:0;padding:12px;background:var(--bg);color:var(--tx);font:13.5px/1.5 var(--sn)}"
    ".report-sheet{max-width:1180px;margin:0 auto;background:var(--sf);border:1px solid var(--bd);border-radius:6px;padding:18px 22px}"
    ".report-header,.report-footer{display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}"
    ".report-header{padding-bottom:9px;border-bottom:2px solid var(--bs);margin-bottom:12px}"
    ".eyebrow{font:700 11px var(--mn);text-transform:uppercase;color:var(--ac)}"
    ".report-header h1{margin:2px 0 0;font-size:1.3rem;color:var(--hi)}"
    ".header-meta{margin-top:5px;display:flex;flex-wrap:wrap;gap:6px 12px;font:12px var(--mn);color:var(--mu)}"
    ".status-stamp,.pill{display:inline-flex;padding:2px 8px;border-radius:999px;font:700 11px var(--mn);border:1px solid;white-space:nowrap}"
    ".pill-ok,.stamp-ok{color:var(--ok)}.pill-warn,.stamp-warn{color:var(--am)}.pill-err,.stamp-err{color:var(--er)}"
    ".pill-info,.stamp-info{color:var(--in)}.pill-shift,.stamp-shift{color:var(--sh)}.pill-neutral,.stamp-neutral{color:var(--mu)}.pill-accent,.pill-kind,.stamp-accent{color:var(--ac)}"
    "nav.toc{display:flex;flex-wrap:wrap;gap:6px;padding:6px 9px;margin:0 0 12px;background:var(--al);border:1px solid var(--bd);border-radius:4px;font-size:12px}"
    "nav.toc a{color:var(--ac);text-decoration:none}h2{margin:16px 0 7px;font-size:.93rem;text-transform:uppercase;color:var(--ac);padding-bottom:4px;border-bottom:1px solid var(--bd)}"
    "h3{margin:10px 0 5px;font-size:.9rem;color:var(--hi)}"
    ".kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:9px;margin:0 0 12px}"
    ".kpi-card{background:var(--al);border:1px solid var(--bd);border-top:3px solid var(--ac);border-radius:4px;padding:8px 10px}"
    ".kpi-ok{border-top-color:var(--ok)}.kpi-warn{border-top-color:var(--am)}.kpi-err{border-top-color:var(--er)}"
    ".kpi-label{font:700 11px var(--sn);text-transform:uppercase;color:var(--mu)}.kpi-val{font:800 1.2rem var(--mn);color:var(--hi)}.kpi-sub{font:11px var(--mn);color:var(--mu)}"
    ".callout,.trunc-banner{border-radius:4px;padding:8px 10px;margin:0 0 10px;background:var(--al);border:1px solid var(--bd);border-left:4px solid var(--in);font-size:12.5px}"
    ".callout-ok{border-left-color:var(--ok)}.callout-warn,.trunc-banner{border-left-color:var(--am)}.callout-err{border-left-color:var(--er)}.callout-neutral{border-left-color:var(--mu)}.callout-title{font:800 11px var(--mn);text-transform:uppercase;margin-bottom:3px}"
    ".table-wrap{overflow-x:auto;border:1px solid var(--bd);border-radius:4px;margin-bottom:10px}"
    "table.data{width:100%;border-collapse:collapse;font-size:12.5px}"
    "table.data th{background:var(--al);color:var(--ac);font:700 11px var(--mn);text-align:left;padding:6px 8px;border-bottom:1px solid var(--bs)}"
    "table.data td{padding:5px 8px;border-bottom:1px solid var(--bd)}table.data tbody tr:nth-child(even) td{background:var(--al)}"
    "code,.mono{font:12px var(--mn)}.muted{color:var(--mu)}"
    ".report-footer{margin-top:14px;padding-top:8px;border-top:1px solid var(--bd);font:11.5px var(--mn);color:var(--mu)}\n"
    "@media print {\n"
    ":root{color-scheme: light;--bg:#ffffff;--sf:#ffffff;--al:#f8fafc;--bd:#cbd5e1;--bs:#94a3b8;--tx:#0f172a;--hi:#020617;--mu:#475569;--ac:#1d4ed8;--ok:#0f766e;--am:#b45309;--er:#b91c1c;--in:#0369a1;--sh:#6d28d9}\n"
    "body{background:#ffffff;color:#0f172a;padding:0;-webkit-print-color-adjust:exact;print-color-adjust: exact}"
    "nav.toc{display:none}.report-sheet{margin:0;padding:0;border:none;max-width:none}.table-wrap{overflow:visible}.kpi-card,.callout{break-inside:avoid}h2{break-after:avoid}\n"
    "}\n"
)

REPORT_BASE_CSS: str = (
    ":root{" + _CALM_DARK_CORE_VARS + _CALM_DARK_EXT_VARS + "}\n"
    + _CORE_LAYOUT_CSS
    + _EXT_COMPONENTS_CSS
    + "@media print {\n"
    + ":root{" + _PRINT_FULL_IMPORTANT + "}\n"
    + _PRINT_SHARED_RULES
    + "}\n"
)


@dataclass(frozen=True)
class KpiCard:
    label: str
    value: str
    sub: str = ""
    tone: str = "neutral"


@dataclass(frozen=True)
class BarSegment:
    label: str
    count: int
    css_class: str = "svg-muted-bar"


@dataclass(frozen=True)
class FilterOption:
    key: str
    label: str
    count: Optional[int] = None
    default: bool = False
    match_statuses: Tuple[str, ...] = ()


def _norm_tone(tone: str, allowed: frozenset[str], default: str) -> str:
    cleaned = str(tone or "").strip().lower()
    return cleaned if cleaned in allowed else default


def _safe_anchor(anchor: str) -> str:
    raw = str(anchor or "").strip()
    if _VALID_ANCHOR_RE.fullmatch(raw):
        return raw
    slug = _NON_ANCHOR_RE.sub("-", raw).strip("-")
    return f"sec-{slug}" if slug else "sec-item"


def _safe_id_slug(value: str, fallback: str = "item") -> str:
    slug = _NON_ID_SLUG_RE.sub("-", str(value or "").strip().lower()).strip("-")
    return slug or fallback


def _safe_status_token(value: str) -> str:
    return _NON_STATUS_RE.sub("", str(value or "").strip().lower())


def format_report_utc(ts: Optional[datetime] = None) -> str:
    """Format a datetime into canonical ``YYYY-MM-DD HH:MM:SS UTC``."""
    if ts is None:
        dt = datetime.now(timezone.utc)
    elif ts.tzinfo is not None and ts.utcoffset() is not None:
        dt = ts.astimezone(timezone.utc)
    else:
        dt = ts.replace(tzinfo=timezone.utc)
    return dt.strftime(REPORT_BODY_UTC_FORMAT)


def escape_html(
    value: object,
    *,
    limit: Optional[int] = None,
    preserve_newlines: bool = False,
) -> str:
    """Scrub dropped Unicode categories, apply optional truncation, and HTML-escape."""
    if value is None:
        return ""
    if limit is not None and limit <= 0:
        return ""
    text = str(value)
    if limit is not None:
        scan_cap = max(limit * 8, limit + 64)
        if len(text) > scan_cap:
            text = text[:scan_cap]
    if preserve_newlines:
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        cleaned = "".join(
            ch
            if ch in ("\n", "\t") or unicodedata.category(ch) not in _DROP_CATEGORIES
            else _LOSS_MARKER
            for ch in text
        )
    else:
        text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
        cleaned = "".join(
            _LOSS_MARKER if unicodedata.category(ch) in _DROP_CATEGORIES else ch
            for ch in text
        )
    if limit is not None and len(cleaned) > limit:
        cleaned = cleaned[:limit] + "..."
    return html.escape(cleaned, quote=True)


def _decode_css_ascii_escapes(text: str) -> str:
    """Decode ASCII CSS backslash escapes so obfuscated directives cannot bypass scanning."""
    def _hex_sub(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        if 0x20 <= code <= 0x7E:
            return chr(code)
        if code <= 0x1F or code == 0x7F:
            return _LOSS_MARKER
        return match.group(0)

    def _char_sub(match: re.Match[str]) -> str:
        ch = match.group(1)
        return ch if ord(ch) <= 0x7E else match.group(0)

    text = _CSS_ASCII_HEX_ESCAPE_RE.sub(_hex_sub, text)
    return _CSS_ASCII_CHAR_ESCAPE_RE.sub(_char_sub, text)


def sanitize_extra_css(extra_css: str) -> str:
    """Neutralize style-tag breakouts, CSS escapes, dropped Unicode, and external directives."""
    if not extra_css:
        return ""
    text = str(extra_css).replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(
        ch
        if ch in ("\n", "\t") or unicodedata.category(ch) not in _DROP_CATEGORIES
        else _LOSS_MARKER
        for ch in text
    )
    text = _decode_css_ascii_escapes(text)
    # '<' is never valid in CSS; escaping it blocks '</style>', '</st</styleyle>',
    # and '<script' while preserving '>' child combinators.
    text = text.replace("<", "\\3c ")
    # Repeated space replacement guarantees no pattern reassembles and preserves /* a *//* b */.
    prev = None
    while prev != text:
        prev = text
        text = _EXTRA_CSS_FORBIDDEN_RE.sub(" ", text)
    return text


def render_html_document(
    *,
    title: str,
    body_html: str,
    extra_css: str = "",
    light_default: bool = False,
    compact_css: bool = False,
) -> str:
    """Render a self-contained HTML5 report document (zero scripts, zero URLs, LF-only)."""
    base_css = REPORT_MINIMAL_CSS if compact_css else REPORT_BASE_CSS
    light_css = _REPORT_MINIMAL_LIGHT_ROOT_CSS if compact_css else REPORT_LIGHT_ROOT_CSS
    css_parts = [base_css]
    if light_default:
        # Insert screen Paper Light overrides right before @media print so they
        # cascade after Calm Dark :root tokens and stay outside @media print.
        marker = "@media print {"
        if marker in base_css:
            before, after = base_css.split(marker, 1)
            css_parts = [before + light_css + marker + after]
        else:
            css_parts.append(light_css)
    safe_extra = sanitize_extra_css(extra_css)
    if safe_extra:
        css_parts.append("\n" + safe_extra.strip() + "\n")
    full_css = "".join(css_parts).replace("\r\n", "\n").replace("\r", "\n")
    safe_body = str(body_html).replace("\r\n", "\n").replace("\r", "\n")
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>{escape_html(title)}</title>\n"
        "<style>\n"
        f"{full_css}"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "<main class=\"report-sheet\">\n"
        f"{safe_body}\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


def render_report_header(
    *,
    eyebrow: str,
    title: str,
    meta_items: Sequence[Tuple[str, str]] = (),
    stamp_text: str = "",
    stamp_tone: str = "neutral",
) -> str:
    """Render the executive report header block."""
    meta_html = ""
    if meta_items:
        spans = "".join(
            f"<span><strong>{escape_html(k)}:</strong> {escape_html(v)}</span>"
            for k, v in meta_items
        )
        meta_html = f'<div class="header-meta">{spans}</div>'
    stamp_html = ""
    if stamp_text:
        tone = _norm_tone(stamp_tone, VALID_TONES, "neutral")
        stamp_html = f'<div class="status-stamp stamp-{tone}">{escape_html(stamp_text)}</div>'
    return (
        '<header class="report-header">'
        "<div>"
        f'<div class="eyebrow">{escape_html(eyebrow)}</div>'
        f"<h1>{escape_html(title)}</h1>"
        f"{meta_html}"
        "</div>"
        f"{stamp_html}"
        "</header>"
    )


def render_toc(items: Sequence[Tuple[str, str]], *, label: str = "Sections") -> str:
    """Render an inline section anchor navigation bar."""
    if not items:
        return ""
    links = "".join(
        f'<a href="#{_safe_anchor(anchor)}">{escape_html(text)}</a>'
        for anchor, text in items
    )
    return (
        '<nav class="toc" aria-label="Report sections">'
        f'<span class="toc-label">{escape_html(label)}</span>'
        f"{links}"
        "</nav>"
    )


def render_kpi_strip(cards: Sequence[KpiCard]) -> str:
    """Render a responsive KPI summary card grid."""
    if not cards:
        return ""
    parts = []
    for card in cards:
        tone = _norm_tone(card.tone, VALID_TONES, "neutral")
        sub_html = f'<div class="kpi-sub">{escape_html(card.sub)}</div>' if card.sub else ""
        parts.append(
            f'<div class="kpi-card kpi-{tone}">'
            f'<div class="kpi-label">{escape_html(card.label)}</div>'
            f'<div class="kpi-val">{escape_html(card.value)}</div>'
            f"{sub_html}"
            "</div>"
        )
    return '<div class="kpi-grid">' + "".join(parts) + "</div>"


def render_pill(label: str, tone: str = "neutral", *, glyph: str = "") -> str:
    """Render a filled semantic status pill."""
    safe_tone = _norm_tone(tone, VALID_PILL_TONES, "neutral")
    prefix = f"{escape_html(glyph)} " if glyph else ""
    return f'<span class="pill pill-{safe_tone}">{prefix}{escape_html(label)}</span>'


def render_callout(title: str, body_html: str, tone: str = "info") -> str:
    """Render a left-bordered semantic callout (``body_html`` must be pre-escaped)."""
    safe_tone = _norm_tone(tone, VALID_CALLOUT_TONES, "info")
    return (
        f'<div class="callout callout-{safe_tone}">'
        f'<div class="callout-title">{escape_html(title)}</div>'
        f"<div>{body_html}</div>"
        "</div>"
    )


def render_footer(items: Sequence[str]) -> str:
    """Render a muted monospace report footer."""
    spans = [f"<span>{escape_html(item)}</span>" for item in items if item]
    if not spans:
        return ""
    return '<footer class="report-footer">' + "".join(spans) + "</footer>"


def _safe_nonneg_count(raw: object) -> int:
    if isinstance(raw, bool):
        return 0
    if isinstance(raw, int):
        return raw if raw > 0 else 0
    try:
        val = float(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError, OverflowError):
        return 0
    if not math.isfinite(val) or val <= 0:
        return 0
    return int(val)


def render_stacked_bar_svg(
    segments: Sequence[BarSegment],
    *,
    total_label: str = "",
    aria_label: str = "Breakdown",
) -> str:
    """Render a proportional inline SVG stacked bar using semantic CSS classes."""
    cleaned: list[Tuple[str, int, str]] = []
    for seg in segments:
        cnt = _safe_nonneg_count(seg.count)
        cls = seg.css_class if seg.css_class in VALID_SVG_BAR_CLASSES else "svg-muted-bar"
        cleaned.append((seg.label, cnt, cls))

    total = sum(cnt for _, cnt, _ in cleaned)
    width = 600.0
    rects: list[str] = [
        '<rect class="svg-track" x="0" y="0" width="600" height="22" rx="4"/>'
    ]
    if total > 0:
        x = 0.0
        for _lbl, cnt, cls in cleaned:
            if cnt <= 0:
                continue
            seg_w = min(width - x, (cnt / total) * width)
            if seg_w <= 0:
                continue
            rects.append(
                f'<rect class="{cls}" x="{x:.2f}" y="0" width="{seg_w:.2f}" height="22"/>'
            )
            x = min(width, x + seg_w)

    legend_items = []
    for lbl, cnt, cls in cleaned:
        pct = ((cnt / total) * 100.0) if total > 0 else 0.0
        legend_items.append(
            f'<span><svg class="viz-dot" viewBox="0 0 10 10" aria-hidden="true">'
            f'<rect class="{cls}" width="10" height="10" rx="2"/></svg>'
            f"{escape_html(lbl)}: {cnt} ({pct:.1f}%)</span>"
        )

    title_right = f'<span class="mono">{escape_html(total_label)}</span>' if total_label else ""
    return (
        '<div class="viz-panel">'
        f'<div class="viz-title"><span>{escape_html(aria_label)}</span>{title_right}</div>'
        f'<svg role="img" aria-label="{escape_html(aria_label)}" viewBox="0 0 600 22" '
        'width="100%" height="22" preserveAspectRatio="none">'
        + "".join(rects)
        + "</svg>"
        + ('<div class="viz-legend">' + "".join(legend_items) + "</div>" if legend_items else "")
        + "</div>"
    )


def _is_finite_num(val: Optional[float]) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val))


def _norm_ratio(val: float, lo: float, hi: float) -> float:
    span = hi - lo
    if math.isfinite(span) and span > 0:
        r = (val - lo) / span
        if math.isfinite(r):
            return r
    # Half-scaled fallback avoids overflow on huge float64 spans like [-1e308, 1e308].
    lo_h = lo * 0.5
    hi_h = hi * 0.5
    val_h = val * 0.5
    span_h = hi_h - lo_h
    if math.isfinite(span_h) and span_h > 0:
        r = (val_h - lo_h) / span_h
        if math.isfinite(r):
            return r
    if val > hi:
        return 2.0
    if val < lo:
        return -1.0
    return 0.5


def render_limit_gauge_svg(
    *,
    lo: Optional[float],
    hi: Optional[float],
    val_a: Optional[float],
    val_b: Optional[float],
    ext_lo: Optional[float] = None,
    ext_hi: Optional[float] = None,
    unit: str = "",
    symbol: str = "",
) -> str:
    """Render an inline SVG limit-ruler gauge with explicit overflow indicators."""
    if not (_is_finite_num(lo) and _is_finite_num(hi)):
        return '<span class="muted">—</span>'
    f_lo = float(lo)  # type: ignore[arg-type]
    f_hi = float(hi)  # type: ignore[arg-type]
    if f_hi <= f_lo:
        return '<span class="muted">—</span>'

    has_a = _is_finite_num(val_a)
    has_b = _is_finite_num(val_b)
    if not (has_a or has_b):
        return '<span class="muted">—</span>'

    f_a = float(val_a) if has_a else None  # type: ignore[arg-type]
    f_b = float(val_b) if has_b else None  # type: ignore[arg-type]

    # Rail span inside viewBox 0..180: main rail [22, 158] (width 136)
    rail_x0 = 22.0
    rail_x1 = 158.0
    rail_w = rail_x1 - rail_x0
    y = 14.0

    def _to_x(v: float) -> float:
        r = _norm_ratio(v, f_lo, f_hi)
        clamped = max(-0.08, min(1.08, r))
        return rail_x0 + clamped * rail_w

    elems: list[str] = []
    # Optional extended limit rail
    if _is_finite_num(ext_lo) and _is_finite_num(ext_hi) and float(ext_hi) > float(ext_lo):  # type: ignore[arg-type]
        ex0 = max(6.0, min(rail_x0, _to_x(float(ext_lo))))  # type: ignore[arg-type]
        ex1 = min(174.0, max(rail_x1, _to_x(float(ext_hi))))  # type: ignore[arg-type]
        elems.append(
            f'<line class="svg-rail-ext" x1="{ex0:.1f}" y1="{y:.1f}" '
            f'x2="{ex1:.1f}" y2="{y:.1f}" stroke-width="2" stroke-dasharray="3,2"/>'
        )

    # Legal [lo, hi] rail + end ticks
    elems.append(
        f'<line class="svg-rail" x1="{rail_x0:.1f}" y1="{y:.1f}" '
        f'x2="{rail_x1:.1f}" y2="{y:.1f}" stroke-width="3" stroke-linecap="round"/>'
    )
    elems.append(f'<line class="svg-rail" x1="{rail_x0:.1f}" y1="9" x2="{rail_x0:.1f}" y2="19" stroke-width="1.5"/>')
    elems.append(f'<line class="svg-rail" x1="{rail_x1:.1f}" y1="9" x2="{rail_x1:.1f}" y2="19" stroke-width="1.5"/>')

    xa = _to_x(f_a) if f_a is not None else None
    xb = _to_x(f_b) if f_b is not None else None

    if xa is not None and xb is not None:
        elems.append(
            f'<line class="svg-span" x1="{xa:.1f}" y1="{y:.1f}" '
            f'x2="{xb:.1f}" y2="{y:.1f}" stroke-width="2.5"/>'
        )
    if xa is not None:
        elems.append(f'<circle class="svg-dot-a" cx="{xa:.1f}" cy="{y:.1f}" r="3.5"/>')

    if xb is not None and f_b is not None:
        under = f_b < f_lo
        over = f_b > f_hi
        dot_cls = "svg-dot-err" if (under or over) else "svg-dot-ok"
        elems.append(f'<circle class="{dot_cls}" cx="{xb:.1f}" cy="{y:.1f}" r="4.5"/>')
        if under:
            elems.append('<text class="svg-dot-err" x="3" y="18" font-size="11" font-weight="700">&lt;</text>')
        elif over:
            elems.append('<text class="svg-dot-err" x="169" y="18" font-size="11" font-weight="700">&gt;</text>')

    sym_lbl = escape_html(symbol or "parameter")
    aria = f"Limit gauge for {sym_lbl}"
    title_el = f"<title>{sym_lbl} ({escape_html(unit)})</title>" if unit else ""
    return (
        f'<svg role="img" aria-label="{aria}" viewBox="0 0 180 28" '
        'width="180" height="28">'
        + title_el
        + "".join(elems)
        + "</svg>"
    )


def _fmt_num(val: float) -> str:
    return f"{val:.4g}"


def _fmt_signed(val: float) -> str:
    if abs(val) <= 1e-12:
        return "0"
    sign = "+" if val > 0 else "-"
    return f"{sign}{abs(val):.4g}"


def render_diverging_heatmap(
    *,
    title: str,
    subtitle: str = "",
    x_headers: Sequence[str] = (),
    y_headers: Sequence[str] = (),
    values: Sequence[Sequence[Optional[float]]] = (),
    deltas: Sequence[Sequence[Optional[float]]] = (),
    unit: str = "",
) -> str:
    """Render a diverging 2D calibration heatmap inside ``.hm-card`` and ``table.hm-tbl``."""
    n_rows = max(len(values), len(deltas))
    if n_rows == 0:
        return ""
    n_cols = max(
        max((len(r) for r in values), default=0),
        max((len(r) for r in deltas), default=0),
    )
    if n_cols == 0:
        return ""

    max_abs = 0.0
    for row in deltas:
        for cell in row:
            if _is_finite_num(cell):
                d_abs = abs(float(cell))  # type: ignore[arg-type]
                if d_abs > max_abs:
                    max_abs = d_abs

    x_labels = [
        escape_html(x_headers[c]) if c < len(x_headers) else f"X{c}"
        for c in range(n_cols)
    ]
    y_labels = [
        escape_html(y_headers[r]) if r < len(y_headers) else f"Y{r}"
        for r in range(n_rows)
    ]

    unit_hdr = escape_html(unit) if unit else "Y / X"
    thead = (
        "<thead><tr>"
        f"<th>{unit_hdr}</th>"
        + "".join(f"<th>{xl}</th>" for xl in x_labels)
        + "</tr></thead>"
    )

    body_rows: list[str] = []
    for r in range(n_rows):
        v_row = values[r] if r < len(values) else ()
        d_row = deltas[r] if r < len(deltas) else ()
        tds = [f"<th>{y_labels[r]}</th>"]
        for c in range(n_cols):
            raw_v = v_row[c] if c < len(v_row) else None
            raw_d = d_row[c] if c < len(d_row) else None
            val_txt = _fmt_num(float(raw_v)) if _is_finite_num(raw_v) else "—"
            if _is_finite_num(raw_d):
                fd = float(raw_d)  # type: ignore[arg-type]
                delta_txt = _fmt_signed(fd)
                if abs(fd) <= 1e-12 or max_abs <= 1e-12:
                    cls = "hm-zero"
                else:
                    ratio = abs(fd) / max_abs
                    if fd > 0:
                        cls = "hm-pos2" if ratio >= 0.5 else "hm-pos1"
                    else:
                        cls = "hm-neg2" if ratio >= 0.5 else "hm-neg1"
            else:
                cls = "hm-zero"
                delta_txt = "—"
            tds.append(
                f'<td class="{cls}">'
                f'<span class="hm-val">{val_txt}</span>'
                f'<span class="hm-delta">{delta_txt}</span>'
                "</td>"
            )
        body_rows.append("<tr>" + "".join(tds) + "</tr>")

    sub_html = f'<span class="muted mono">{escape_html(subtitle)}</span>' if subtitle else ""
    return (
        '<div class="hm-card">'
        f'<div class="hm-head"><strong>{escape_html(title)}</strong>{sub_html}</div>'
        '<div class="table-wrap">'
        '<table class="hm-tbl">'
        f"{thead}"
        "<tbody>"
        + "".join(body_rows)
        + "</tbody></table></div></div>"
    )


def render_details_card(
    *,
    summary_html: str,
    body_html: str,
    tone: str = "neutral",
    open_by_default: bool = False,
    status_attr: str = "",
) -> str:
    """Render a native ``<details>`` progressive disclosure card."""
    safe_tone = _norm_tone(tone, VALID_TONES, "neutral")
    open_part = " open" if open_by_default else ""
    safe_status = _safe_status_token(status_attr)
    status_part = f' data-status="{safe_status}"' if safe_status else ""
    return (
        f'<details class="item-card card-{safe_tone}"{open_part}{status_part}>'
        f'<summary><span class="chev"></span>{summary_html}</summary>'
        f'<div class="item-body">{body_html}</div>'
        "</details>"
    )


def render_status_filter(
    *,
    group_id: str,
    options: Sequence[FilterOption],
    items_html: str,
    label: str = "Filter",
) -> Tuple[str, str]:
    """Build zero-JS CSS-only radio status filter pills scoped to ``.filter-group``."""
    if not options:
        return "", items_html

    safe_group = _safe_id_slug(group_id, "group")
    radio_name = f"flt-{safe_group}"

    # Ensure unique option IDs across first- and second-order slug collisions.
    used_slugs: set[str] = set()
    resolved: list[Tuple[str, FilterOption]] = []
    for opt in options:
        base = _safe_id_slug(opt.key, "opt")
        slug = base
        suffix = 2
        while slug in used_slugs:
            slug = f"{base}-{suffix}"
            suffix += 1
        used_slugs.add(slug)
        resolved.append((f"flt-{safe_group}-{slug}", opt))

    # Guarantee exactly one checked radio (first default=True, else option 0).
    default_idx = next((i for i, (_, opt) in enumerate(resolved) if opt.default), 0)

    inputs: list[str] = []
    labels: list[str] = []
    active_selectors: list[str] = []
    hide_rules: list[str] = []

    for idx, (opt_id, opt) in enumerate(resolved):
        chk = " checked" if idx == default_idx else ""
        inputs.append(
            f'<input class="sr-ctrl" type="radio" name="{radio_name}" id="{opt_id}"{chk}>'
        )
        cnt_txt = f" ({int(opt.count)})" if opt.count is not None else ""
        labels.append(
            f'<label class="flt-btn" for="{opt_id}">{escape_html(opt.label)}{cnt_txt}</label>'
        )
        active_selectors.append(f'#{opt_id}:checked ~ .filter-bar label[for="{opt_id}"]')

        statuses = [_safe_status_token(s) for s in opt.match_statuses]
        statuses = [s for s in statuses if s]
        if statuses:
            nots = "".join(f':not([data-status="{s}"])' for s in statuses)
            hide_rules.append(
                f"#{opt_id}:checked ~ .filter-items [data-status]{nots} {{ display: none; }}"
            )

    css_lines = [
        ",\n".join(active_selectors)
        + " { background: var(--accent-bg); color: var(--accent); border-color: var(--accent); }",
    ]
    css_lines.extend(hide_rules)
    css_lines.append(
        "@media print {\n"
        "  .filter-bar, .sr-ctrl { display: none !important; }\n"
        "  .filter-items tr[data-status] { display: table-row !important; }\n"
        "  .filter-items details[data-status] { display: block !important; }\n"
        "}"
    )
    filter_css = "\n".join(css_lines) + "\n"

    filter_html = (
        '<div class="filter-group">'
        + "".join(inputs)
        + f'<div class="filter-bar" role="radiogroup" aria-label="{escape_html(label)}">'
        + f'<span class="filter-label">{escape_html(label)}</span>'
        + "".join(labels)
        + "</div>"
        + f'<div class="filter-items">{items_html}</div>'
        + "</div>"
    )
    return filter_css, filter_html
