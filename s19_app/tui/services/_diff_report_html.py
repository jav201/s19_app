"""Pure self-contained HTML formatting & section builders for diff reports."""

from __future__ import annotations

import html
import math
from datetime import datetime
from typing import TYPE_CHECKING, Dict, List, Optional, Sequence, Tuple

from ...compare import (
    DIFF_KIND_DOMAIN,
    KIND_CHANGED,
    KIND_ONLY_A,
    KIND_ONLY_B,
    ComparisonResult,
    DiffRun,
)
from ..changes.model import DISPOSITION_APPLIED, ChangeDocument
from .check_report_service import MultiBaseDecoded
from .markdown_safety import _normalise
from .report_service import compute_hexdump_windows
from .report_style import (
    BarSegment,
    KpiCard,
    escape_html,
    format_report_utc,
    render_callout,
    render_kpi_strip,
    render_pill,
    render_report_header,
    render_stacked_bar_svg,
)

if TYPE_CHECKING:  # pragma: no cover - typing-only, prevents circular import
    from ..changes.model import ChangeSummaryEntry
    from .diff_report_service import (
        BeforeAfterProvenance,
        FlowChangeAttribution,
        _ElementDiff,
        _RunBreakdownRow,
    )


def _d():
    """Lazily resolve shared constants/helpers from ``diff_report_service`` without import cycles."""
    from . import diff_report_service as _drs

    return _drs

#: Semantic pill tones distinguishing the three run kinds in the HTML export.
_HTML_KIND_TONE = {
    KIND_CHANGED: "warn",
    KIND_ONLY_A: "err",
    KIND_ONLY_B: "info",
    "only in A": "err",
    "only in B": "info",
}

#: Report-local extra CSS for the A2L symbol diff breakdown (pure CSS custom properties; zero hex literals).
_DIFF_BREAKDOWN_EXTRA_CSS: str = (
    "#runs table.data th,#runs table.data td{padding:4px 8px;font-size:12px}"
    "#a2l-breakdown table.data{table-layout:fixed;width:100%}"
    "#a2l-breakdown table.data th,#a2l-breakdown table.data td{padding:5px 8px;vertical-align:top}"
    "#a2l-breakdown table.data>thead>tr>th:nth-child(1){width:34px}"
    "#a2l-breakdown table.data>thead>tr>th:nth-child(2){width:26%}"
    "#a2l-breakdown table.data>thead>tr>th:nth-child(3){width:29%}"
    "#a2l-breakdown table.data>thead>tr>th:nth-child(4){width:29%}"
    "#a2l-breakdown table.data>thead>tr>th:nth-child(5){width:13%}"
    ".sym-meta{font-size:11px;color:var(--muted);margin-top:2px;line-height:1.35;overflow-wrap:anywhere}"
    ".sym-sub{font:11px var(--font-mono);color:var(--muted);margin-top:2px}"
    ".ab-grid{display:grid;grid-template-columns:38px minmax(0,1fr);gap:2px 6px;font:11.5px/1.4 var(--font-mono);align-items:baseline;font-variant-ligatures:none}"
    ".ab-k{color:var(--muted);font-size:10px;text-transform:uppercase;white-space:nowrap}"
    ".ab-v{color:var(--text);overflow-wrap:anywhere}"
    ".ab-pri-a{font-weight:700;color:var(--err)}.ab-pri-b{font-weight:700;color:var(--ok)}"
    ".ab-sum{font:11.5px/1.4 var(--font-mono);color:var(--text)}"
    ".ab-sum-meta{color:var(--muted);font-size:10.5px;margin-top:1px}"
    ".ab-raw{margin-top:3px}"
    ".ab-raw summary{cursor:pointer;font:11px var(--font-sans);color:var(--accent);list-style:none}"
    ".ab-raw summary::-webkit-details-marker{display:none}"
    ".ab-raw summary::before{content:\"▸ \";font-size:10px}"
    ".ab-raw[open] summary::before{content:\"▾ \"}"
    ".ab-raw-body{margin-top:4px;padding:4px 6px;background:var(--surface-alt);border:1px solid var(--border);border-radius:4px}"
    ".elem-diff-tr td{background:var(--surface-alt) !important;padding:6px 10px 8px !important;border-bottom:1px solid var(--border-strong)}"
    ".elem-diffs-top{display:flex;flex-wrap:wrap;align-items:baseline;gap:6px 10px;margin-bottom:5px}"
    ".elem-diffs-hdr{color:var(--muted);font-weight:700;font-size:10.5px;text-transform:uppercase;letter-spacing:.03em}"
    "#a2l-breakdown table.elem-tbl{width:100%;max-width:680px;table-layout:auto;border-collapse:collapse;font:11.5px/1.35 var(--font-mono);font-variant-numeric:tabular-nums;background:var(--surface);border:1px solid var(--border);border-radius:4px}"
    "#a2l-breakdown table.elem-tbl th{background:var(--surface-alt);color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.03em;padding:3px 10px;border-bottom:1px solid var(--border);text-align:right;font-weight:700}"
    "#a2l-breakdown table.elem-tbl th:first-child,#a2l-breakdown table.elem-tbl td:first-child{text-align:left;width:88px}"
    "#a2l-breakdown table.elem-tbl td{padding:3px 10px;border-bottom:1px solid var(--border);text-align:right;white-space:nowrap}"
    "#a2l-breakdown table.elem-tbl tr:last-child td{border-bottom:none}"
    ".elem-idx{color:var(--accent);font-weight:700}.elem-a{color:var(--err)}.elem-b{color:var(--ok)}.elem-d{font-weight:600}"
    ".elem-more{margin-top:5px}"
    ".elem-more summary{cursor:pointer;font:11.5px var(--font-sans);color:var(--accent);padding:2px 0}"
    ".elem-more[open] summary{margin-bottom:5px}"
    ".elem-foot{font:11px var(--font-sans);color:var(--muted);margin-top:4px}"
)

#: Report-local extra CSS for multi-run merged hex window headers (pure CSS custom properties; zero hex literals).
_HEX_WINDOW_CHIPS_EXTRA_CSS: str = (
    ".win-syms{font:11.5px/1.45 var(--font-mono);color:var(--muted);margin:-4px 0 6px}"
    ".win-syms strong{color:var(--text);font-weight:600}"
    ".run-chips{display:flex;flex-wrap:wrap;gap:5px 6px;margin:0 0 8px}"
    ".run-chip{display:inline-flex;align-items:baseline;gap:5px;padding:2px 7px;border-radius:4px;"
    "border:1px solid var(--border);background:var(--surface-alt);font:11px/1.4 var(--font-mono);color:var(--text);white-space:nowrap}"
    ".run-chip-warn{border-left:3px solid var(--warn)}"
    ".run-chip-err{border-left:3px solid var(--err)}"
    ".run-chip-info{border-left:3px solid var(--info)}"
    ".run-chip-meta{color:var(--muted);font-size:10.5px}"
    ".run-chips-more{margin:0 0 8px}"
    ".run-chips-more summary{cursor:pointer;font:11.5px var(--font-sans);color:var(--accent);padding:2px 0}"
    ".run-chips-more[open] summary{margin-bottom:6px}"
)

_MAX_INLINE_WINDOW_RUN_CHIPS = 12
_INLINE_WINDOW_RUN_CHIPS_HEAD = 8

def _format_scalar_delta_html(
    before_text: str,
    after_text: str,
    *,
    a2l_summary: str = "",
) -> str:
    """Compute same-base signed numeric delta and percent change for HTML A2L rows."""
    delta_str, css_cls = _d()._format_scalar_delta_plain(
        before_text, after_text, a2l_summary=a2l_summary
    )
    if not delta_str:
        return "—"
    return f'<span class="{css_cls}">{escape_html(delta_str)}</span>'


def _html_inline_hex_diff(
    own: Optional[Tuple[int, ...]],
    other: Optional[Tuple[int, ...]],
    diff_cls: str,
    *,
    limit: int = 32,
) -> str:
    """Highlight differing byte tokens in rose/teal with zero raw HTML injection."""
    if not own:
        return "—"
    safe_cls = diff_cls if diff_cls in _VALID_DIFF_BYTE_CLASSES else "byte-del"
    parts: List[str] = []
    for i, b in enumerate(own[:limit]):
        tok = f"{int(b) & 0xFF:02X}"
        differs = other is None or i >= len(other) or (int(other[i]) & 0xFF) != (int(b) & 0xFF)
        parts.append(f'<span class="{safe_cls}">{tok}</span>' if differs else tok)
    out = " ".join(parts)
    if len(own) > limit:
        out += f' <span class="muted">… ({len(own)} B)</span>'
    return out


def _html_inline_text_diff(
    own_text: str, other_text: Optional[str], diff_cls: str
) -> str:
    """Highlight contiguous changed character spans in quoted text values."""
    safe_cls = diff_cls if diff_cls in _VALID_DIFF_BYTE_CLASSES else "byte-del"
    sa = _normalise(_d()._strip_outer_quotes(own_text))
    if other_text is None:
        return f'&quot;<span class="{safe_cls}">{_esc(sa)}</span>&quot;'
    sb = _normalise(_d()._strip_outer_quotes(other_text))
    chunks: List[str] = []
    run_chars: List[str] = []
    run_diff: Optional[bool] = None

    def _flush() -> None:
        if not run_chars:
            return
        escaped = _esc("".join(run_chars))
        chunks.append(f'<span class="{safe_cls}">{escaped}</span>' if run_diff else escaped)
        run_chars.clear()

    for idx, ch in enumerate(sa):
        is_diff = idx >= len(sb) or sb[idx] != ch
        if run_diff is not None and is_diff != run_diff:
            _flush()
        run_diff = is_diff
        run_chars.append(ch)
    _flush()
    return "&quot;" + "".join(chunks) + "&quot;"


def _split_bracket_items(text: str) -> Optional[Tuple[List[str], str]]:
    """Split ``"[a, b, c] unit"`` into ``(["a", "b", "c"], " unit")`` when balanced."""
    s = str(text or "").strip()
    if not s.startswith("["):
        return None
    close = s.rfind("]")
    if close <= 0:
        return None
    inner = s[1:close]
    suffix = s[close + 1 :]
    items = [part.strip() for part in inner.split(",")]
    return (items, suffix)


def _html_inline_array_diff(
    own_text: str, other_text: Optional[str], diff_cls: str
) -> str:
    """Highlight differing array elements inside ``[a, b, c]`` representations."""
    safe_cls = diff_cls if diff_cls in _VALID_DIFF_BYTE_CLASSES else "byte-del"
    parsed_own = _split_bracket_items(_normalise(own_text))
    if parsed_own is None:
        return _esc(_normalise(own_text))
    items_own, suffix_own = parsed_own
    parsed_other = _split_bracket_items(_normalise(other_text)) if other_text is not None else None
    items_other = parsed_other[0] if parsed_other is not None else None
    rendered: List[str] = []
    for idx, item in enumerate(items_own):
        esc_item = _esc(item)
        if item.startswith("…"):
            rendered.append(f'<span class="muted">{esc_item}</span>')
            continue
        differs = items_other is None or idx >= len(items_other) or items_other[idx] != item
        rendered.append(f'<span class="{safe_cls}">{esc_item}</span>' if differs else esc_item)
    return "[" + ", ".join(rendered) + "]" + _esc(suffix_own)


def _is_readable_ascii(data: Optional[Tuple[int, ...]]) -> bool:
    """Return True only when raw bytes resemble readable ASCII (>=3 bytes, >=75% printable)."""
    if not data:
        return False
    sample = [int(b) & 0xFF for b in data[:48]]
    while sample and sample[-1] == 0x00:
        sample.pop()
    if len(sample) < 3:
        return False
    printable = sum(1 for b in sample if 0x20 <= b <= 0x7E)
    return (printable / len(sample)) >= 0.75


def _parse_total_elems_from_summary(summary: str) -> Optional[int]:
    """Extract total element count from summaries like ``'18/64 elems'``."""
    parts = str(summary or "").strip().split()
    if len(parts) >= 2 and parts[1].startswith("elem") and "/" in parts[0]:
        try:
            total = int(parts[0].split("/", 1)[1])
            return total if total > 0 else None
        except ValueError:
            return None
    return None


def _html_array_value_cell(
    row: _RunBreakdownRow,
    dec_own: MultiBaseDecoded,
    dec_other: Optional[MultiBaseDecoded],
    bytes_own: Optional[Tuple[int, ...]],
    bytes_other: Optional[Tuple[int, ...]],
    diff_cls: str,
    note_own: str,
) -> str:
    """Render a compact Before (A) or After (B) cell for array / curve / map symbols."""
    has_phys = bool(dec_own.phys_str and dec_own.phys_str != "-")
    has_dec = bool(dec_own.dec_str and dec_own.dec_str != "-" and dec_own.dec_str != dec_own.phys_str)
    primary_label = "Phys" if has_phys else "Dec"
    primary_own = dec_own.phys_str if has_phys else dec_own.dec_str
    primary_other = (
        (dec_other.phys_str if has_phys else dec_other.dec_str)
        if dec_other is not None
        else None
    )
    norm_primary = _normalise(primary_own) if primary_own and primary_own != "-" else ""
    parsed = _split_bracket_items(norm_primary) if norm_primary else None
    n_bytes = len(bytes_own) if bytes_own else 0

    is_short = (
        parsed is not None
        and len(parsed[0]) <= _d()._INLINE_ARRAY_COMPACT_MAX_ELEMS
        and not any(it.startswith("…") for it in parsed[0])
        and len(norm_primary) <= _d()._INLINE_ARRAY_COMPACT_MAX_CHARS
    )

    if is_short:
        items: List[Tuple[str, str]] = [
            (primary_label, _html_inline_array_diff(primary_own, primary_other, diff_cls))
        ]
        if n_bytes and n_bytes <= 8:
            items.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=8)))
        if note_own:
            items.append(("Note", f'<span class="muted">{_esc(_normalise(note_own))}</span>'))
        cells = "".join(
            f'<span class="ab-k">{_esc(k)}:</span><span class="ab-v">{v_html}</span>'
            for k, v_html in items
        )
        raw_html = ""
        if n_bytes > 8 or has_dec:
            raw_items: List[Tuple[str, str]] = []
            if has_dec:
                d_other = dec_other.dec_str if dec_other is not None else None
                raw_items.append(("Dec", _html_inline_array_diff(dec_own.dec_str, d_other, diff_cls)))
            if n_bytes > 8:
                raw_items.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=_d()._INLINE_HEX_LIMIT)))
            if raw_items:
                raw_cells = "".join(
                    f'<span class="ab-k">{_esc(k)}:</span><span class="ab-v">{v_html}</span>'
                    for k, v_html in raw_items
                )
                raw_html = (
                    f'<details class="ab-raw"><summary>Raw &amp; hex ({n_bytes} B)</summary>'
                    f'<div class="ab-raw-body"><div class="ab-grid">{raw_cells}</div></div></details>'
                )
        return f'<div class="ab-grid">{cells}</div>{raw_html}'

    # Long array / curve / map: concise 1-line summary + collapsible raw/hex details.
    total_elems = _parse_total_elems_from_summary(row.change_summary)
    headline = ""
    if parsed is not None:
        items_own, suffix_own = parsed
        clean_items = [it for it in items_own if not it.startswith("…")]
        truncated = len(clean_items) < len(items_own)
        if not truncated and total_elems is None:
            total_elems = len(clean_items)
        parsed_nums: List[float] = []
        if not truncated and clean_items:
            all_num = True
            for it in clean_items:
                try:
                    val = float(it)
                except ValueError:
                    all_num = False
                    break
                if not math.isfinite(val):
                    all_num = False
                    break
                parsed_nums.append(val)
            if all_num and parsed_nums:
                lo, hi = min(parsed_nums), max(parsed_nums)
                headline = f"range {lo:g}..{hi:g}{suffix_own}"
        if not headline:
            head_preview = ", ".join(clean_items[:3]) if clean_items else norm_primary[:36]
            ellipsis = ", …" if (truncated or len(clean_items) > 3) else ""
            headline = f"[{head_preview}{ellipsis}]{suffix_own}"
    elif norm_primary:
        headline = norm_primary[:40] + ("…" if len(norm_primary) > 40 else "")
    else:
        headline = f"{n_bytes} B"

    meta_bits: List[str] = []
    if total_elems is not None:
        meta_bits.append(f"{total_elems} elems")
    if n_bytes:
        meta_bits.append(f"{n_bytes} B")
    if note_own:
        meta_bits.append(_normalise(note_own))
    meta_html = (
        f'<div class="ab-sum-meta">{_esc(" · ".join(meta_bits))}</div>'
        if meta_bits
        else ""
    )

    raw_items_long: List[Tuple[str, str]] = []
    if has_phys:
        p_other = dec_other.phys_str if dec_other is not None else None
        raw_items_long.append(("Phys", _html_inline_array_diff(dec_own.phys_str, p_other, diff_cls)))
    if has_dec:
        d_other = dec_other.dec_str if dec_other is not None else None
        raw_items_long.append(("Dec", _html_inline_array_diff(dec_own.dec_str, d_other, diff_cls)))
    if bytes_own:
        raw_items_long.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=_d()._INLINE_HEX_LIMIT)))
    raw_details = ""
    if raw_items_long:
        raw_cells = "".join(
            f'<span class="ab-k">{_esc(k)}:</span><span class="ab-v">{v_html}</span>'
            for k, v_html in raw_items_long
        )
        raw_details = (
            f'<details class="ab-raw"><summary>Values &amp; hex ({n_bytes} B)</summary>'
            f'<div class="ab-raw-body"><div class="ab-grid">{raw_cells}</div></div></details>'
        )
    return (
        f'<div class="ab-sum"><div>{_esc(headline)}</div>{meta_html}</div>'
        f"{raw_details}"
    )


def _html_ab_value_cell(row: _RunBreakdownRow, *, side: str) -> str:
    """Render an aligned multi-base Before (A) or After (B) cell."""
    is_a = side == "a"
    diff_cls = "byte-del" if is_a else "byte-add"
    pri_cls = "ab-pri-a" if is_a else "ab-pri-b"
    dec_own = row.dec_a if is_a else row.dec_b
    dec_other = row.dec_b if is_a else row.dec_a
    bytes_own = row.bytes_a if is_a else row.bytes_b
    bytes_other = row.bytes_b if is_a else row.bytes_a
    note_own = row.note_a if is_a else row.note_b
    raw_text = row.before_text if is_a else row.after_text

    if dec_own is None and dec_other is None:
        # Legacy 10-arg _RunBreakdownRow fallback (preserves exact text & tests).
        clean = _normalise(raw_text)
        if not clean or clean == "-":
            return '<span class="muted">—</span>'
        grid_parts: List[str] = []
        for seg in clean.split("; "):
            if ": " in seg:
                k, v = seg.split(": ", 1)
                grid_parts.append(
                    f'<span class="ab-k">{_esc(k)}:</span>'
                    f'<span class="ab-v">{_esc(v)}</span>'
                )
            else:
                grid_parts.append(
                    f'<span class="ab-k"></span><span class="ab-v">{_esc(seg)}</span>'
                )
        return '<div class="ab-grid">' + "".join(grid_parts) + "</div>"

    if dec_own is None:
        return '<span class="muted">(absent)</span>'

    vk = row.value_kind
    if vk in ("array", "curve", "map"):
        return _html_array_value_cell(
            row, dec_own, dec_other, bytes_own, bytes_other, diff_cls, note_own
        )

    items: List[Tuple[str, str]] = []
    raw_dec_details = ""
    if vk == "text":
        t_own = dec_own.phys_str if dec_own.phys_str != "-" else dec_own.utf8_str
        t_oth = (
            (dec_other.phys_str if dec_other.phys_str != "-" else dec_other.utf8_str)
            if dec_other is not None
            else None
        )
        items.append(("Text", _html_inline_text_diff(t_own, t_oth, diff_cls)))
        items.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=_d()._INLINE_HEX_LIMIT)))
    elif vk in ("number", "enum"):
        if dec_own.phys_str and dec_own.phys_str != "-":
            p_other = dec_other.phys_str if dec_other is not None else None
            changed_p = p_other is None or p_other != dec_own.phys_str
            p_html = (
                f'<span class="{pri_cls}">{_esc(_normalise(dec_own.phys_str))}</span>'
                if changed_p
                else _esc(_normalise(dec_own.phys_str))
            )
            items.append(("Phys", p_html))
        if dec_own.dec_str and dec_own.dec_str != "-" and dec_own.dec_str != dec_own.phys_str:
            items.append(("Dec", _esc(_normalise(dec_own.dec_str))))
        items.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=_d()._INLINE_HEX_LIMIT)))
    else:
        items.append(("Hex", _html_inline_hex_diff(bytes_own, bytes_other, diff_cls, limit=_d()._INLINE_HEX_LIMIT)))
        if dec_own.dec_str and dec_own.dec_str != "-":
            if bytes_own is None or len(bytes_own) <= 8:
                items.append(("Dec", _esc(_normalise(dec_own.dec_str))))
            else:
                raw_dec_details = (
                    '<details class="ab-raw"><summary>Raw decimal</summary>'
                    '<div class="ab-raw-body"><div class="ab-grid">'
                    f'<span class="ab-k">Dec:</span><span class="ab-v">{_esc(_normalise(dec_own.dec_str))}</span>'
                    "</div></div></details>"
                )
        if dec_own.phys_str and dec_own.phys_str != "-":
            items.append(("Phys", _esc(_normalise(dec_own.phys_str))))
        if dec_own.utf8_str and dec_own.utf8_str != "-" and _is_readable_ascii(bytes_own):
            items.append(("Text", _esc(_normalise(dec_own.utf8_str))))

    if note_own:
        items.append(("Note", f'<span class="muted">{_esc(_normalise(note_own))}</span>'))

    cells = "".join(
        f'<span class="ab-k">{_esc(k)}:</span><span class="ab-v">{v_html}</span>'
        for k, v_html in items
    )
    return f'<div class="ab-grid">{cells}</div>{raw_dec_details}'


def _html_elem_diff_rows(diffs: Sequence[_ElementDiff]) -> str:
    """Render aligned ``<tr>`` rows for an ordered element-diff sub-table."""
    out: List[str] = []
    for ed in diffs:
        if ed.delta:
            d_cls = {"pos": "delta-pos", "neg": "delta-neg", "mod": "delta-mod"}.get(ed.tone, "delta-mod")
            delta_cell = f'<span class="{d_cls}">{_esc(ed.delta)}</span>'
        else:
            delta_cell = '<span class="muted">—</span>'
        out.append(
            "<tr>"
            f'<td class="elem-idx">{_esc(ed.label)}</td>'
            f'<td class="elem-a">{_esc(ed.before)}</td>'
            f'<td class="elem-b">{_esc(ed.after)}</td>'
            f'<td class="elem-d">{delta_cell}</td>'
            "</tr>"
        )
    return "".join(out)


def _html_elem_diff_subrow(row: _RunBreakdownRow) -> str:
    """Render an ordered, column-aligned changed-element table beneath a curve/map/array row."""
    hdr_bits = ['<span class="elem-diffs-hdr">Changed elements (A → B)</span>']
    if row.change_summary:
        hdr_bits.append(f'<span class="muted">{_esc(_normalise(row.change_summary))}</span>')
    if row.axis_note:
        hdr_bits.append(f'<span class="muted">({_esc(row.axis_note)})</span>')
    parts: List[str] = [f'<div class="elem-diffs-top">{"".join(hdr_bits)}</div>']

    if row.elem_diffs:
        head = row.elem_diffs[:_d()._INLINE_ELEM_DIFF_ROWS]
        tail = row.elem_diffs[_d()._INLINE_ELEM_DIFF_ROWS:]
        parts.append(
            '<table class="elem-tbl">'
            "<thead><tr><th>Index</th><th>Before (A)</th><th>After (B)</th><th>Delta</th></tr></thead>"
            f"<tbody>{_html_elem_diff_rows(head)}</tbody>"
            "</table>"
        )
        if tail:
            parts.append(
                '<details class="elem-more">'
                f"<summary>+{len(tail)} more changed elements ({len(row.elem_diffs)} listed)</summary>"
                f'<table class="elem-tbl"><tbody>{_html_elem_diff_rows(tail)}</tbody></table>'
                "</details>"
            )
    if row.elem_diffs_omitted > 0:
        parts.append(
            f'<div class="elem-foot">… +{row.elem_diffs_omitted} additional changed elements '
            f"(showing first {len(row.elem_diffs)}).</div>"
        )
    return '<tr class="elem-diff-tr"><td></td><td colspan="4">' + "".join(parts) + "</td></tr>"


def _html_a2l_run_breakdown(rows: Sequence[_RunBreakdownRow]) -> List[str]:
    """Render HTML ``A2L & multi-base run breakdown`` table with aligned A → B diffs."""
    if not rows:
        return []
    out = [
        '<section id="a2l-breakdown">',
        "<h2>A2L &amp; multi-base run breakdown</h2>",
        '<div class="table-wrap">',
        '<table class="data">',
        "<thead><tr><th>#</th><th>Symbol &amp; Range</th>"
        "<th>Before (A)</th><th>After (B)</th><th>Delta</th></tr></thead>",
        "<tbody>",
    ]
    for row in rows:
        tone = _HTML_KIND_TONE.get(row.kind, "neutral")
        delta_html = _format_scalar_delta_html(
            row.before_text, row.after_text, a2l_summary=row.a2l_summary
        )
        if delta_html == "—" and row.change_summary:
            delta_html = f'<span class="delta-mod">{_esc(_normalise(row.change_summary))}</span>'
        len_label = (
            f"{row.length} B · {row.run_count} runs"
            if row.run_count > 1
            else f"{row.length} B"
        )
        meta_html = (
            f'<div class="sym-meta">{_esc(_normalise(row.a2l_summary))}</div>'
            if row.a2l_summary and row.a2l_summary != "-"
            else ""
        )
        sym_cell = (
            f'<div class="sym">{_esc(_normalise(row.symbol))}</div>'
            f'<div class="sym-sub">{render_pill(_d()._kind_label(row.kind), tone)} '
            f'<span class="addr">0x{row.start:08X}-0x{row.end:08X}</span> ({len_label})</div>'
            f"{meta_html}"
        )
        out.append(
            f"<tr><td>{row.index}</td>"
            f"<td>{sym_cell}</td>"
            f"<td>{_html_ab_value_cell(row, side='a')}</td>"
            f"<td>{_html_ab_value_cell(row, side='b')}</td>"
            f"<td>{delta_html}</td></tr>"
        )
        if row.elem_diffs or row.axis_note:
            out.append(_html_elem_diff_subrow(row))
    out.extend(["</tbody>", "</table>", "</div>", "</section>"])
    return out


# ---------------------------------------------------------------------------
# HTML export (LLR-004.7, G-9) — self-contained, html.escape-d, no script /
# external resource; COMPLETE (no cap / truncation).
# ---------------------------------------------------------------------------


def _esc(value: object) -> str:
    """Escape ``value`` for safe HTML embedding via stdlib ``html.escape``."""
    return html.escape(str(value), quote=True)


def _html_header(
    comparison: ComparisonResult, generated_at: datetime, title: str
) -> List[str]:
    """Build executive HTML header (index 0) and Image A/B provenance cards (index 1)."""
    ts_str = format_report_utc(generated_at)
    stats = comparison.stats
    total_runs = sum(stats.run_counts.get(k, 0) for k in DIFF_KIND_DOMAIN)
    total_bytes = sum(stats.byte_counts.get(k, 0) for k in DIFF_KIND_DOMAIN)
    stamp_text = (
        "IDENTICAL · 0 B DELTA"
        if total_runs == 0
        else f"{total_runs} RUNS · {total_bytes} B DELTA"
    )
    stamp_tone = "ok" if total_runs == 0 else "warn"
    eyebrow = "Before / After Save-Back Report" if "Before/after" in title else "A2B Image Diff Report"

    header_html = render_report_header(
        eyebrow=eyebrow,
        title=title,
        meta_items=[
            ("Generated (UTC)", ts_str),
            ("Runs", str(total_runs)),
            ("Delta bytes", f"{total_bytes} B"),
        ],
        stamp_text=stamp_text,
        stamp_tone=stamp_tone,
    )

    def _usage_text(usage) -> str:
        if usage is None:
            return "none"

        def _note(note) -> str:
            if note.status == "absent":
                return "absent"
            return f"{note.status} ({note.covered}/{note.total})"

        return f"summary={usage.summary}; a2l={_note(usage.a2l)}; mac={_note(usage.mac)}"

    def _image_card(label: str, image, usage) -> str:
        variant = f" variant={_d()._strip_ctl(image.variant_id)}" if image.variant_id else ""
        shown = _d()._strip_ctl(image.label) if image.label else "(unnamed)"
        ident = f"Image {label}: {shown} [{image.source_kind}{variant}]"
        art_line = f"Image {label} artifacts: {_usage_text(usage)}"
        return (
            '<div class="prov-card">'
            f'<div class="prov-card-title"><span>{_esc(ident)}</span></div>'
            '<div class="prov-row"><span class="prov-k">Path</span>'
            f'<span class="prov-v"><code>{_esc(_d()._strip_ctl(image.path))}</code></span></div>'
            '<div class="prov-row"><span class="prov-k">Parse errors</span>'
            f'<span class="prov-v">parse-errors={_esc(image.parse_error_count)}</span></div>'
            '<div class="prov-row"><span class="prov-k">Artifacts</span>'
            f'<span class="prov-v">{_esc(art_line)}</span></div>'
            "</div>"
        )

    prov_grid = (
        '<div class="prov-grid">'
        + _image_card("A", comparison.image_a, comparison.notes.get("image_a"))
        + _image_card("B", comparison.image_b, comparison.notes.get("image_b"))
        + "</div>"
    )
    return [header_html, prov_grid]


def _html_audit_header(
    filter_name: str,
    linkage_counts: Optional[Tuple[int, int]],
    run_counts: Tuple[int, int],
) -> List[str]:
    """Build the S-F6 HTML audit callout rendered immediately after ``<header>``."""
    items = [f"<li>Filter file: {_esc(_d()._strip_ctl(filter_name))}</li>"]
    if linkage_counts is not None:
        shown, total = linkage_counts
        items.append(
            f"<li>Linkage entries: shown {shown} of {total} (hidden {total - shown})</li>"
        )
    shown, total = run_counts
    items.append(f"<li>Runs: shown {shown} of {total} (hidden {total - shown})</li>")
    items.append("<li>Context note: matched windows may include adjacent context addresses.</li>")
    return [render_callout("Report filter applied", "<ul>" + "".join(items) + "</ul>", tone="info")]


def _html_provenance(provenance: BeforeAfterProvenance) -> List[str]:
    """Build the HTML before/after provenance section with verbatim caller ``applied_at_utc``."""
    doc = (
        f"<code>{_esc(_d()._strip_ctl(provenance.change_doc_path))}</code>"
        if provenance.change_doc_path is not None
        else "(in-memory document)"
    )
    return [
        '<section id="provenance">',
        "<h2>Before/after provenance</h2>",
        '<div class="prov-card">',
        '<div class="prov-row"><span class="prov-k">Original image (before)</span>'
        f'<span class="prov-v"><code>{_esc(_d()._strip_ctl(provenance.original_path))}</code></span></div>',
        '<div class="prov-row"><span class="prov-k">Saved patched image (after)</span>'
        f'<span class="prov-v"><code>{_esc(_d()._strip_ctl(provenance.saved_path))}</code></span></div>',
        '<div class="prov-row"><span class="prov-k">Applied (UTC)</span>'
        f'<span class="prov-v">{_esc(_d()._strip_ctl(provenance.applied_at_utc))}</span></div>',
        f'<div class="prov-row"><span class="prov-k">Change document</span><span class="prov-v">{doc}</span></div>',
        "</div>",
        "</section>",
    ]


def _disposition_pill(disposition: str) -> str:
    clean = _d()._strip_ctl(disposition)
    low = clean.lower()
    tone = "ok" if low == "applied" else ("err" if low in ("refused", "failed", "error") else "warn")
    return render_pill(clean, tone)


def _html_linkage(entries: Sequence["ChangeSummaryEntry"]) -> List[str]:
    """Build the HTML per-entry change-linkage table with semantic disposition pills."""
    lines = ['<section id="linkage">', "<h2>Change-entry linkage</h2>"]
    if not entries:
        lines.extend(["<p>No entries.</p>", "</section>"])
        return lines
    lines.extend(
        [
            '<div class="table-wrap">',
            '<table class="data">',
            "<thead><tr><th>#</th><th>Type</th><th>Start</th><th>End</th>"
            "<th>Disposition</th><th>Linkage</th><th>Symbol</th>"
            "<th>Before</th><th>After</th></tr></thead>",
            "<tbody>",
        ]
    )
    for index, entry in enumerate(entries, start=1):
        entry_symbol = entry.symbol or entry.linkage_symbol
        symbol = (
            _esc(_d()._strip_ctl(entry_symbol))
            if entry_symbol is not None
            else "-"
        )
        lines.append(
            f"<tr><td>{index}</td><td>{_esc(_d()._strip_ctl(entry.entry_type))}</td>"
            f"<td>0x{entry.address_start:08X}</td>"
            f"<td>0x{entry.address_end:08X}</td>"
            f"<td>{_disposition_pill(entry.disposition)}</td>"
            f"<td>{_esc(_d()._strip_ctl(entry.linkage))}</td>"
            f"<td>{symbol}</td>"
            f"<td>{_esc(_d()._bytes_cell(entry.before_bytes))}</td>"
            f"<td>{_esc(_d()._bytes_cell(entry.after_bytes))}</td></tr>"
        )
    lines.extend(["</tbody>", "</table>", "</div>", "</section>"])
    return lines


def _html_stats(comparison: ComparisonResult) -> List[str]:
    """Build HTML statistics KPI strip, SVG diff-classification bar, and table."""
    stats = comparison.stats
    ch_b = stats.byte_counts.get(KIND_CHANGED, 0)
    oa_b = stats.byte_counts.get(KIND_ONLY_A, 0)
    ob_b = stats.byte_counts.get(KIND_ONLY_B, 0)
    ch_r = stats.run_counts.get(KIND_CHANGED, 0)
    oa_r = stats.run_counts.get(KIND_ONLY_A, 0)
    ob_r = stats.run_counts.get(KIND_ONLY_B, 0)
    total_r = ch_r + oa_r + ob_r
    total_b = ch_b + oa_b + ob_b

    lines = [
        '<section id="statistics">',
        "<h2>Statistics</h2>",
        render_kpi_strip(
            [
                KpiCard("Changed bytes", f"{ch_b} B", f"{ch_r} runs", "warn" if ch_b else "neutral"),
                KpiCard("Only in A", f"{oa_b} B", f"{oa_r} runs", "err" if oa_b else "neutral"),
                KpiCard("Only in B", f"{ob_b} B", f"{ob_r} runs", "info" if ob_b else "neutral"),
                KpiCard("Total runs", str(total_r), f"{total_b} B total", "ok" if total_r == 0 else "accent"),
            ]
        ),
        render_stacked_bar_svg(
            [
                BarSegment("Changed", ch_b, "svg-warn"),
                BarSegment("Only in A", oa_b, "svg-err"),
                BarSegment("Only in B", ob_b, "svg-info"),
            ],
            total_label=f"{total_b} B across {total_r} runs",
            aria_label="Diff byte breakdown",
        ),
        '<div class="table-wrap">',
        '<table class="data">',
        "<thead><tr><th>Classification</th><th>Runs</th><th>Bytes</th></tr></thead>",
        "<tbody>",
    ]
    for kind in DIFF_KIND_DOMAIN:
        tone = _HTML_KIND_TONE.get(kind, "neutral")
        lines.append(
            f"<tr><td>{render_pill(_d()._kind_label(kind), tone)}</td>"
            f"<td>{_esc(stats.run_counts.get(kind, 0))}</td>"
            f"<td>{_esc(stats.byte_counts.get(kind, 0))}</td></tr>"
        )
    lines.extend(["</tbody>", "</table>", "</div>", "</section>"])
    return lines


def _html_run_rows(
    comparison: ComparisonResult,
    symbol_addresses: Sequence[Tuple[int, ...]],
    runs: Optional[Sequence[DiffRun]] = None,
) -> List[str]:
    """Build the HTML run table with semantic pills and plain ``<td>`` address/symbol cells."""
    runs = comparison.runs if runs is None else runs
    lines = ['<section id="runs">', "<h2>Runs</h2>"]
    if not runs:
        lines.extend(["<p>No differing runs. Images are identical.</p>", "</section>"])
        return lines
    lines.extend(
        [
            '<div class="table-wrap">',
            '<table class="data">',
            "<thead><tr><th>Start</th><th>End</th><th>Length</th>"
            "<th>Classification</th><th>Symbols</th></tr></thead>",
            "<tbody>",
        ]
    )
    for run in runs:
        tone = _HTML_KIND_TONE.get(run.kind, "neutral")
        lines.append(
            f"<tr><td>0x{run.start:08X}</td><td>0x{run.end:08X}</td>"
            f"<td>{_esc(run.length)}</td>"
            f"<td>{render_pill(_d()._kind_label(run.kind), tone)}</td>"
            f"<td>{_esc(_d()._strip_ctl(_d()._annotate_run(run, symbol_addresses)))}</td></tr>"
        )
    lines.extend(["</tbody>", "</table>", "</div>", "</section>"])
    return lines


def _verdict_pill_html(verdict: str) -> str:
    low = str(verdict or "").strip().lower()
    if low == "pass":
        return render_pill("PASS", "ok", glyph="✓")
    if low == "fail":
        return render_pill("FAIL", "err", glyph="✗")
    return render_pill("UNCHECKABLE", "warn", glyph="▲")


def _html_check_addendum(
    check_spec: ChangeDocument,
    check_spec_name: str,
    symbol_addresses: Sequence[Tuple[int, ...]],
    *,
    mem_map_a: Optional[Dict[int, int]] = None,
    mem_map_b: Optional[Dict[int, int]] = None,
    a2l_data: Optional[dict] = None,
) -> List[str]:
    """Build strictly well-formed HTML ``Checks`` addendum from structured rows."""
    prepared = _d()._prepare_check_addendum(
        check_spec,
        check_spec_name,
        symbol_addresses,
        mem_map_a=mem_map_a,
        mem_map_b=mem_map_b,
        a2l_data=a2l_data,
    )
    out: List[str] = [
        '<section id="checks">',
        "<h2>Checks</h2>",
        "<ul>",
        f"<li>Check spec: <code>{_esc(_normalise(prepared.spec_display))}</code></li>",
        f"<li>Declared fields: {prepared.entry_count} (0 byte changes. Image unchanged.)</li>",
        "</ul>",
    ]
    if not prepared.declared_rows:
        out.extend(["<p>No declared fields.</p>", "</section>"])
        return out
    out.extend(
        [
            '<div class="table-wrap">',
            '<table class="data">',
            "<thead><tr><th>#</th><th>Field</th><th>Address</th><th>Expected</th></tr></thead>",
            "<tbody>",
        ]
    )
    for row in prepared.declared_rows:
        out.append(
            f"<tr><td>{row.index}</td>"
            f"<td>{_esc(_normalise(row.field_name))}</td>"
            f"<td>0x{row.address:08X}</td>"
            f"<td>{_esc(row.expected_hex)}</td></tr>"
        )
    out.extend(["</tbody>", "</table>", "</div>"])
    if prepared.live_rows:
        pa, fa, ua = prepared.summary_a
        pb, fb, ub = prepared.summary_b
        out.extend(
            [
                "<h3>Live A / B evaluation</h3>",
                f"<p>Image A: {pa} PASS / {fa} FAIL / {ua} UNCHECKABLE; "
                f"Image B: {pb} PASS / {fb} FAIL / {ub} UNCHECKABLE</p>",
                '<div class="table-wrap">',
                '<table class="data">',
                "<thead><tr><th>#</th><th>Field</th><th>Address</th>"
                "<th>Expected (4-base)</th><th>Image A</th><th>Verdict A</th>"
                "<th>Image B</th><th>Verdict B</th><th>A2L</th></tr></thead>",
                "<tbody>",
            ]
        )
        for row in prepared.live_rows:
            out.append(
                f"<tr><td>{row.index}</td>"
                f"<td>{_esc(_normalise(row.field_name))}</td>"
                f"<td>0x{row.address:08X}</td>"
                f"<td>{_esc(_normalise(row.expected_text))}</td>"
                f"<td>{_esc(_normalise(row.image_a_text))}</td>"
                f"<td>{_verdict_pill_html(row.verdict_a)}</td>"
                f"<td>{_esc(_normalise(row.image_b_text))}</td>"
                f"<td>{_verdict_pill_html(row.verdict_b)}</td>"
                f"<td>{_esc(_normalise(row.a2l_summary))}</td></tr>"
            )
        out.extend(["</tbody>", "</table>", "</div>"])
    out.append("</section>")
    return out


def _html_flow_change_attribution(
    attribution: FlowChangeAttribution,
    runs: Sequence[DiffRun],
) -> List[str]:
    """Build the HTML flow-change attribution section with styled table and refusal callouts."""
    lines = ['<section id="flow-attribution">', "<h2>Flow change attribution</h2>"]
    if not attribution.records and not attribution.refusals:
        lines.extend(["<p>No flow changes recorded.</p>", "</section>"])
        return lines
    if attribution.records:
        lines.extend(
            [
                '<div class="table-wrap">',
                '<table class="data">',
                "<thead><tr><th>Change document</th><th>Symbol</th><th>Address</th>"
                "<th>Length</th><th>Disposition</th><th>Diff runs</th></tr></thead>",
                "<tbody>",
            ]
        )
        for record in attribution.records:
            symbol = (
                _esc(_d()._strip_ctl(record.symbol)) if record.symbol else "-"
            )
            produced = _d()._record_produced_runs(record, runs)
            if produced:
                runs_cell = ", ".join(
                    f"0x{run.start:08X}–0x{run.end:08X}" for run in produced
                )
            elif record.disposition == DISPOSITION_APPLIED:
                runs_cell = "(no diff)"
            else:
                runs_cell = "—"
            lines.append(
                f"<tr><td>{_esc(_d()._strip_ctl(record.change_doc_ref))}</td>"
                f"<td>{symbol}</td>"
                f"<td>0x{record.address_start:08X}</td>"
                f"<td>{record.address_end - record.address_start}</td>"
                f"<td>{_disposition_pill(record.disposition)}</td>"
                f"<td>{_esc(runs_cell)}</td></tr>"
            )
        lines.extend(["</tbody>", "</table>", "</div>"])
    unattributed = [
        run
        for run in runs
        if not _d()._record_produced_runs_any(run, attribution.records)
    ]
    for run in unattributed:
        lines.append(
            f"<p>0x{run.start:08X}–0x{run.end:08X} "
            f"{_esc(_d()._kind_label(run.kind))}: no flow change</p>"
        )
    if attribution.refusals:
        ref_items = []
        for refusal in attribution.refusals:
            symbol_part = (
                f" symbol '{_esc(_d()._strip_ctl(refusal.symbol))}'"
                if refusal.symbol
                else ""
            )
            address_part = (
                f" @ 0x{refusal.address:08X}" if refusal.address is not None else ""
            )
            ref_items.append(
                f"<li>refused: {_esc(_d()._strip_ctl(refusal.change_doc_ref))}"
                f"{symbol_part}{address_part} "
                f"[{_esc(_d()._strip_ctl(refusal.code))}] "
                f"{_esc(_d()._strip_ctl(refusal.message))}</li>"
            )
        lines.append(render_callout("Flow refusals", "<ul>" + "".join(ref_items) + "</ul>", tone="err"))
    lines.append("</section>")
    return lines


def _html_hex_windows(
    comparison: ComparisonResult,
    mem_map_a: Dict[int, int],
    mem_map_b: Dict[int, int],
    context_bytes: int,
    runs: Optional[Sequence[DiffRun]] = None,
    symbol_addresses: Sequence[Tuple[int, ...]] = (),
) -> List[str]:
    """Build HTML per-run hex windows with rose Before and teal After highlight panes."""
    lines = ['<section id="hex-windows">', "<h2>Hex windows</h2>"]
    runs = comparison.runs if runs is None else runs
    if not runs:
        lines.extend(["<p>No differing runs.</p>", "</section>"])
        return lines
    if not mem_map_a and not mem_map_b:
        lines.extend(["<p>Memory maps unavailable. Hex windows omitted.</p>", "</section>"])
        return lines

    top_a = max(mem_map_a) + 1 if mem_map_a else 0
    top_b = max(mem_map_b) + 1 if mem_map_b else 0

    merged_windows = compute_hexdump_windows(
        [(run.start, run.end) for run in runs],
        context_bytes,
        max(top_a, top_b),
        merge_gap_bytes=_d().MERGE_GAP_ROWS * _d().HEX_WIDTH,
    )
    for low, high in merged_windows:
        members = [run for run in runs if run.start < high and low < run.end]
        if len(members) == 1:
            only = members[0]
            tone = _HTML_KIND_TONE.get(only.kind, "neutral")
            lines.append(
                f"<h3>{render_pill(_d()._kind_label(only.kind), tone)} "
                f"Run 0x{only.start:08X}-0x{only.end:08X} ({_esc(_d()._kind_label(only.kind))})</h3>"
            )
        else:
            distinct_kinds = [
                k for k in DIFF_KIND_DOMAIN if any(r.kind == k for r in members)
            ] or [members[0].kind]
            pills = " ".join(
                render_pill(_d()._kind_label(k), _HTML_KIND_TONE.get(k, "neutral"))
                for k in distinct_kinds
            )
            span_start = min(r.start for r in members)
            span_end = max(r.end for r in members)
            total_bytes = sum(r.length for r in members)
            lines.append(
                f"<h3>{pills} Merged window · {len(members)} runs · {total_bytes} B "
                f"(0x{span_start:08X}–0x{span_end:08X})</h3>"
            )
            if symbol_addresses:
                win_syms: List[str] = []
                seen_syms: set[str] = set()
                for run in members:
                    for nm in _d()._run_symbol_names(run, symbol_addresses):
                        if nm not in seen_syms:
                            seen_syms.add(nm)
                            win_syms.append(nm)
                if win_syms:
                    shown_syms = ", ".join(_esc(_d()._strip_ctl(s)) for s in win_syms[:8])
                    if len(win_syms) > 8:
                        shown_syms += f" (+{len(win_syms) - 8} more)"
                    lines.append(
                        f'<div class="win-syms"><strong>Symbols:</strong> {shown_syms}</div>'
                    )
            mixed_kinds = len(distinct_kinds) > 1

            def _run_chip_html(r: DiffRun, _mixed: bool = mixed_kinds) -> str:
                r_tone = _HTML_KIND_TONE.get(r.kind, "neutral")
                kind_part = f" · {_esc(_d()._kind_label(r.kind))}" if _mixed else ""
                return (
                    f'<span class="run-chip run-chip-{r_tone}">'
                    f"0x{r.start:08X}–0x{r.end:08X}"
                    f'<span class="run-chip-meta">{r.length} B{kind_part}</span>'
                    "</span>"
                )

            if len(members) <= _MAX_INLINE_WINDOW_RUN_CHIPS:
                lines.append(
                    '<div class="run-chips">'
                    + "".join(_run_chip_html(r) for r in members)
                    + "</div>"
                )
            else:
                head = members[:_INLINE_WINDOW_RUN_CHIPS_HEAD]
                tail = members[_INLINE_WINDOW_RUN_CHIPS_HEAD:]
                lines.append(
                    '<div class="run-chips">'
                    + "".join(_run_chip_html(r) for r in head)
                    + "</div>"
                )
                lines.append(
                    '<details class="run-chips-more">'
                    f"<summary>+{len(tail)} more runs in this window ({len(members)} total)</summary>"
                    '<div class="run-chips">'
                    + "".join(_run_chip_html(r) for r in tail)
                    + "</div></details>"
                )
        if any(run.kind == KIND_CHANGED for run in members):
            lines.extend(
                _html_side_by_side_pane(
                    mem_map_a, mem_map_b, low, high, top_a, top_b
                )
            )
            continue
        for who, mem_map, top, pane_cls in (
            ("A", mem_map_a, top_a, "pane-del"),
            ("B", mem_map_b, top_b, "pane-add"),
        ):
            low_x, high_x = _d()._clamp_window(low, high, top)
            if high_x <= low_x:
                continue
            body = "\n".join(_d()._window_rows(mem_map, low_x, high_x))
            escaped_body = escape_html(body, preserve_newlines=True)
            lines.append(
                f'<div class="hex-pane {pane_cls}">'
                f'<div class="hex-pane-bar"><span>Image {who} window 0x{low_x:08X}-0x{high_x:08X}</span></div>'
                f"<pre>{escaped_body}</pre>"
                "</div>"
            )
    lines.append("</section>")
    return lines


_VALID_DIFF_BYTE_CLASSES = frozenset({"byte-del", "byte-add"})


def _html_hex_row(
    mem_map: Dict[int, int],
    other_map: Dict[int, int],
    base: int,
    diff_class: str = "byte-del",
) -> str:
    """Build one 16-byte highlighted HTML hex row escaping each token before span wrapping."""
    safe_cls = diff_class if diff_class in _VALID_DIFF_BYTE_CLASSES else "byte-del"
    hex_parts: List[str] = []
    ascii_parts: List[str] = []
    for offset in range(_d().HEX_WIDTH):
        addr = base + offset
        present = addr in mem_map
        changed = mem_map.get(addr) != other_map.get(addr)
        token = f"{mem_map[addr]:02X}" if present else "  "
        char = "  "
        if present:
            value = mem_map[addr]
            char = chr(value) if 0x20 <= value <= 0x7E else "."
        token_html = _esc(token)
        char_html = _esc(char)
        if changed and present:
            token_html = f'<span class="{safe_cls}">{token_html}</span>'
            char_html = f'<span class="{safe_cls}">{char_html}</span>'
        hex_parts.append(token_html)
        ascii_parts.append(char_html if present else _esc(" "))
    return (
        f"0x{base:08X}  " + " ".join(hex_parts) + "  |" + "".join(ascii_parts) + "|"
    )


def _html_side_by_side_pane(
    mem_map_a: Dict[int, int],
    mem_map_b: Dict[int, int],
    low: int,
    high: int,
    top_a: int,
    top_b: int,
) -> List[str]:
    """Build side-by-side rose Before (A) and teal After (B) diff panes."""

    def _pane(mem_map: Dict[int, int], other: Dict[int, int], top: int, diff_cls: str) -> str:
        low_x, high_x = _d()._clamp_window(low, high, top)
        if high_x <= low_x:
            return '<pre><em>(window beyond this image)</em></pre>'
        rows = [
            _html_hex_row(mem_map, other, base, diff_class=diff_cls)
            for base in range(low_x, high_x, _d().HEX_WIDTH)
        ]
        return "<pre>" + "\n".join(rows) + "</pre>"

    return [
        f"<p class=\"muted mono\">Window 0x{low:08X}-0x{high:08X} (differing bytes highlighted)</p>",
        '<div class="diff-panes">',
        '<div class="hex-pane pane-del">'
        '<div class="hex-pane-bar"><span>Before (A)</span><span>Removed / Prior</span></div>'
        + _pane(mem_map_a, mem_map_b, top_a, "byte-del")
        + "</div>",
        '<div class="hex-pane pane-add">'
        '<div class="hex-pane-bar"><span>After (B)</span><span>Added / New</span></div>'
        + _pane(mem_map_b, mem_map_a, top_b, "byte-add")
        + "</div>",
        "</div>",
    ]
