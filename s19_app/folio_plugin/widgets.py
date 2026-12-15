"""Host-themed Rich renderers, widgets, and child modals for the S19 folio inspector.

This module owns Group A (``widgets``) of ``s19_app.folio_plugin`` increment 3.
It provides pure Rich ``Text`` renderers for the Top Flash Heatmap and Nearby
Region Cards, safe non-symlink sibling ``.a2l`` discovery, the ``QueryEditor``
wrapper around :class:`s19_app.tui.capped_text_area.CappedTextArea`, the
``FlashHeatmapBar`` and ``NotationCheatStrip`` widgets, and the
``NotationGuideModal`` and ``A2LPickerModal`` child modals without importing
``folio`` or referencing ``folio``-only CSS variables.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import math
import os
from pathlib import Path
from typing import Literal

from rich.cells import cell_len
from rich.style import Style
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.screen import ModalScreen
from textual.widgets import Button, Input, OptionList, Static
from textual.widgets.option_list import Option

from ..tui.capped_text_area import CappedTextArea
from ..tui.os_clipboard_input import OsClipboardInput
from .dossier import PALETTE_KEYS, resolve_palette
from .engine import (
    A2LEnrichedTag,
    HeatmapBin,
    ImageSnapshot,
    NearbyByte,
    NearbyRegion,
)
from .query import (
    NotationHint,
    build_notation_guide,
    inline_notation_strip,
    sanitize_query_label,
)

NEARBY_RADIUS_PRESETS: tuple[int, ...] = (16, 32, 64, 128)
MAX_SIBLING_A2L_CANDIDATES: int = 50
MAX_NEARBY_CARDS_RENDERED: int = 200
MAX_HEATMAP_RENDER_WIDTH: int = 256
MIN_HEATMAP_RENDER_WIDTH: int = 16
MIN_NEARBY_CARD_WIDTH: int = 28

A2LPickerResult = tuple[Literal["attach", "detach", "cancel"], Path | None]

__all__ = [
    "NEARBY_RADIUS_PRESETS",
    "MAX_SIBLING_A2L_CANDIDATES",
    "MAX_NEARBY_CARDS_RENDERED",
    "MAX_HEATMAP_RENDER_WIDTH",
    "MIN_HEATMAP_RENDER_WIDTH",
    "MIN_NEARBY_CARD_WIDTH",
    "discover_sibling_a2l_files",
    "render_heatmap_text",
    "render_nearby_card_text",
    "QueryEditor",
    "FlashHeatmapBar",
    "NotationCheatStrip",
    "NotationGuideModal",
    "A2LPickerModal",
]

_DEFAULT_CARD_WIDTH: int = 72
_DEFAULT_HEATMAP_FALLBACK_WIDTH: int = 64
_A2L_STATUS_MAX_LEN: int = 160
_CANDIDATE_NAME_MAX_LEN: int = 128
_LABEL_MAX_LEN: int = 64
_ACCENT_STRIP_PREFIXES: frozenset[str] = frozenset(
    {"0x", "addr:", "a:", "a2l:", "?"}
)
_INSPECTOR_SHORTCUTS: tuple[tuple[str, str], ...] = (
    ("F5 / Ctrl+R / Ctrl+Enter / Ctrl+J", "Run active query list (any focus)"),
    ("F1 / ?", "Open or close Notation Guide ('?' outside text focus)"),
    ("Ctrl+L / a", "Open A2L Picker ('a' outside text focus)"),
    ("Ctrl+B / r", "Cycle nearby radius 16 / 32 / 64 / 128 B ('r' outside text focus)"),
    ("Tab", "Move focus between Query Editor, Hit Table, and controls"),
    ("Esc", "Close active modal or exit S19 Inspector (read-only)"),
)


# ---------------------------------------------------------------------------
# Private style, sanitization, and layout helpers
# ---------------------------------------------------------------------------


def _build_palette_styles(
    resolved: Mapping[str, str],
) -> tuple[dict[str, Style], dict[str, Style]]:
    """Build normal and bold foreground-only Rich ``Style`` maps from ``resolved``."""
    normal = {key: Style(color=resolved[key]) for key in PALETTE_KEYS}
    bold = {key: Style(color=resolved[key], bold=True) for key in PALETTE_KEYS}
    return normal, bold


def _append_piece(line: Text, piece: str, style: Style) -> None:
    """Append non-empty text with ``style`` to ``line``."""
    if piece:
        line.append(piece, style=style)


def _clip_line(line: Text, width: int) -> Text:
    """Clip a single-line Rich ``Text`` object strictly to ``cell_len <= width``."""
    if cell_len(line.plain) > width:
        line.truncate(width, overflow="ellipsis", pad=False)
    if cell_len(line.plain) > width:
        line.truncate(width, overflow="crop", pad=False)
    while cell_len(line.plain) > width and len(line.plain) > 0:
        line = line[:-1]
    return line


def _safe_nonneg_int(value: object, fallback: int = 0) -> int:
    """Accept strict ``int`` (rejecting ``bool``) clamped to ``>= 0``."""
    if type(value) is not int:
        return fallback
    return max(0, value)


def _safe_density(value: object) -> float:
    """Normalize a bin density to a finite float in ``[0.0, 1.0]``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    ratio = float(value)
    if not math.isfinite(ratio) or ratio <= 0.0:
        return 0.0
    if ratio >= 1.0:
        return 1.0
    return ratio


def _resample_heatmap_bins(
    bins: Sequence[HeatmapBin],
    target_cols: int,
) -> list[tuple[float, int, int, bool]]:
    """
    Summary:
        Proportionally resample ``bins`` into exactly ``target_cols`` tuples of
        ``(density, hit_count, pin_count, has_overlap)``.

    Args:
        bins (Sequence[HeatmapBin]): Ordered input Flash Heatmap bins.
        target_cols (int): Target column count in
            ``MIN_HEATMAP_RENDER_WIDTH..MAX_HEATMAP_RENDER_WIDTH``.

    Returns:
        list[tuple[float, int, int, bool]]: Exactly ``target_cols`` aggregated
            column buckets covering ``[0, len(bins))``.

    Raises:
        None: Empty sequences and non-finite densities degrade cleanly.

    Data Flow:
        - Return empty zero buckets when ``bins`` is empty.
        - Downsample (``n >= target_cols``) by partitioning ``[lo, hi)`` spans,
          OR-ing ``has_overlap``, summing ``pin_count`` and ``hit_count``, and
          taking max finite ``density``.
        - Upsample (``0 < n < target_cols``) by mapping each column via
          ``(col * n) // target_cols`` so every bin's cues survive proportionally.

    Dependencies:
        Uses: ``_safe_density``, ``_safe_nonneg_int``.
        Used by: ``render_heatmap_text``.
    """
    n = len(bins)
    if n == 0:
        return [(0.0, 0, 0, False)] * target_cols

    buckets: list[tuple[float, int, int, bool]] = []
    if n >= target_cols:
        for col in range(target_cols):
            lo = (col * n) // target_cols
            hi = max(lo + 1, ((col + 1) * n) // target_cols)
            max_dens = 0.0
            sum_hits = 0
            sum_pins = 0
            any_ovl = False
            for idx in range(lo, hi):
                item = bins[idx]
                dens = _safe_density(item.density)
                if dens > max_dens:
                    max_dens = dens
                sum_hits += _safe_nonneg_int(item.hit_count)
                sum_pins += _safe_nonneg_int(item.pin_count)
                if bool(item.has_overlap):
                    any_ovl = True
            buckets.append((max_dens, sum_hits, sum_pins, any_ovl))
    else:
        for col in range(target_cols):
            item = bins[(col * n) // target_cols]
            buckets.append(
                (
                    _safe_density(item.density),
                    _safe_nonneg_int(item.hit_count),
                    _safe_nonneg_int(item.pin_count),
                    bool(item.has_overlap),
                )
            )
    return buckets


def _heatmap_col_glyph(
    density: float,
    hit_count: int,
    pin_count: int,
    has_overlap: bool,
    normal: Mapping[str, Style],
    bold: Mapping[str, Style],
) -> tuple[str, Style]:
    """Select one Flash Heatmap column glyph and palette style by cue priority."""
    if has_overlap:
        return "!", bold["alert"]
    if pin_count > 0:
        return "◆", bold["accent"]
    if hit_count > 0:
        glyph = "█" if density >= 0.75 else "▓"
        return glyph, bold["ready"]
    if density <= 0.0:
        return "·", normal["track"]
    if density < 0.25:
        return "░", normal["dim"]
    if density < 0.50:
        return "▒", normal["source"]
    if density < 0.75:
        return "▓", normal["source"]
    return "█", normal["source"]


def _build_heatmap_footer_line(
    snapshot: ImageSnapshot | None,
    target_cols: int,
    eff_hits: int,
    eff_pins: int,
    has_any_overlap: bool,
    normal: Mapping[str, Style],
    bold: Mapping[str, Style],
) -> Text:
    """Build Line 2 of the Flash Heatmap clipped strictly to ``target_cols``."""
    line2 = Text(no_wrap=True)
    if snapshot is None:
        _append_piece(line2, "Loading image...", normal["dim"])
        return _clip_line(line2, target_cols)

    if (
        snapshot.byte_count <= 0
        or snapshot.min_addr is None
        or snapshot.max_addr is None
    ):
        _append_piece(line2, "Empty image", normal["dim"])
        return _clip_line(line2, target_cols)

    min_addr = max(0, snapshot.min_addr)
    max_addr = max(0, snapshot.max_addr)
    span_str = f"0x{min_addr:08X}..0x{max_addr:08X}"

    hit_str = f"{eff_hits} hits"
    hit_style = bold["ready"] if eff_hits > 0 else normal["dim"]
    pin_str = f"◆ {eff_pins} pins" if eff_pins > 0 else "0 pins"
    pin_style = bold["accent"] if eff_pins > 0 else normal["dim"]

    parts: list[tuple[str, Style]] = [
        (span_str, normal["ink"]),
        (hit_str, hit_style),
        (pin_str, pin_style),
    ]
    if has_any_overlap:
        parts.append(("!OVL", bold["alert"]))

    sep = " · "
    full_len = sum(cell_len(p[0]) for p in parts) + cell_len(sep) * (len(parts) - 1)
    if full_len > target_cols:
        sep = " "
        compact_span = f"0x{min_addr:08X}..{max_addr:08X}"
        parts[0] = (compact_span, normal["ink"])

    for idx, (text_piece, style) in enumerate(parts):
        if idx > 0:
            _append_piece(line2, sep, normal["dim"])
        _append_piece(line2, text_piece, style)
    return _clip_line(line2, target_cols)


def _nearby_byte_style(
    cell: NearbyByte,
    resolved: Mapping[str, str],
    normal: Mapping[str, Style],
    bold: Mapping[str, Style],
) -> Style:
    """Map one :class:`NearbyByte` cell to a theme-neutral host-palette ``Style``."""
    if cell.is_overlap:
        if cell.is_target:
            return Style(
                color=resolved["alert"],
                bgcolor=resolved["selected"],
                bold=True,
            )
        return bold["alert"]
    if cell.is_target:
        return Style(
            color=resolved["accent"],
            bgcolor=resolved["selected"],
            bold=True,
        )
    cls = cell.byte_class
    if cls == "gap":
        return normal["track"]
    if cls == "zero":
        return normal["dim"]
    if cls == "ff":
        return normal["warn"]
    if cls == "ascii":
        return normal["ready"]
    if cls == "ctrl":
        return normal["source"]
    return normal["ink"]


def _pack_styled_tokens(
    lines: list[Text],
    tokens: Sequence[tuple[str, Style]],
    eff_width: int,
    sep: str,
    sep_style: Style,
) -> None:
    """Pack styled tokens across one or more lines within ``eff_width`` cells."""
    sep_w = cell_len(sep)
    current: Text | None = None
    current_w = 0

    for piece, style in tokens:
        if not piece:
            continue
        piece_w = cell_len(piece)
        if current is None:
            current = Text(no_wrap=True)
            _append_piece(current, piece, style)
            current_w = piece_w
            continue
        if current_w + sep_w + piece_w <= eff_width:
            _append_piece(current, sep, sep_style)
            _append_piece(current, piece, style)
            current_w += sep_w + piece_w
        else:
            lines.append(_clip_line(current, eff_width))
            current = Text(no_wrap=True)
            _append_piece(current, piece, style)
            current_w = piece_w

    if current is not None:
        lines.append(_clip_line(current, eff_width))


def _append_nearby_header(
    lines: list[Text],
    region: NearbyRegion,
    eff_width: int,
    normal: Mapping[str, Style],
    bold: Mapping[str, Style],
) -> None:
    """Append 1 or 2 responsive header lines keeping tag, label, addr, status, and radius visible."""
    if region.source_kind == "hit":
        tag_text, tag_style = "[HIT]", bold["source"]
    elif region.source_kind == "addr":
        tag_text, tag_style = "[ADDR]", bold["accent"]
    elif region.source_kind == "a2l":
        tag_text, tag_style = "[A2L]", bold["accent"]
    else:
        safe_kind = sanitize_query_label(str(region.source_kind), max_len=8).upper()
        tag_text, tag_style = f"[{safe_kind or 'REG'}]", bold["source"]

    clean_label = sanitize_query_label(region.label, max_len=_LABEL_MAX_LEN)
    if type(region.target_addr) is int and region.target_addr >= 0:
        addr_text = f"0x{region.target_addr:08X}"
    else:
        addr_text = "no addr"

    if region.status == "OK":
        status_text, status_style = "OK", bold["ready"]
    elif region.status == "GAP":
        status_text, status_style = "GAP", bold["warn"]
    elif region.status == "OVERLAP":
        status_text, status_style = "OVERLAP", bold["alert"]
    else:
        status_text = sanitize_query_label(str(region.status), max_len=12) or "GAP"
        status_style = normal["dim"]

    safe_radius = _safe_nonneg_int(region.radius)
    radius_text = f"+-{safe_radius}B"

    # Build the single-line candidate first; fold cleanly to 2 lines when narrower.
    meta_tokens: list[tuple[str, Style]] = [
        (addr_text, normal["ink"]),
        (status_text, status_style),
        (radius_text, normal["dim"]),
    ]
    lead_text = f"{tag_text} {clean_label}" if clean_label else tag_text
    single_sep = " · "
    single_len = (
        cell_len(lead_text)
        + cell_len(single_sep) * len(meta_tokens)
        + sum(cell_len(t[0]) for t in meta_tokens)
    )
    if single_len <= eff_width:
        row = Text(no_wrap=True)
        _append_piece(row, tag_text, tag_style)
        if clean_label:
            _append_piece(row, " ", normal["dim"])
            _append_piece(row, clean_label, bold["ink"])
        for piece, style in meta_tokens:
            _append_piece(row, single_sep, normal["dim"])
            _append_piece(row, piece, style)
        lines.append(_clip_line(row, eff_width))
        return

    line_a = Text(no_wrap=True)
    _append_piece(line_a, tag_text, tag_style)
    if clean_label:
        _append_piece(line_a, " ", normal["dim"])
        _append_piece(line_a, clean_label, bold["ink"])
    lines.append(_clip_line(line_a, eff_width))

    meta_sep = " · "
    meta_full_len = sum(cell_len(t[0]) for t in meta_tokens) + cell_len(meta_sep) * (
        len(meta_tokens) - 1
    )
    if meta_full_len > eff_width:
        meta_sep = " "
    line_b = Text(no_wrap=True)
    for idx, (piece, style) in enumerate(meta_tokens):
        if idx > 0:
            _append_piece(line_b, meta_sep, normal["dim"])
        _append_piece(line_b, piece, style)
    lines.append(_clip_line(line_b, eff_width))


def _append_a2l_decoded_lines(
    lines: list[Text],
    sym: A2LEnrichedTag,
    eff_width: int,
    normal: Mapping[str, Style],
    bold: Mapping[str, Style],
) -> None:
    """Append sanitized A2L decode metadata lines within ``eff_width`` cells."""
    decode_type = sanitize_query_label(sym.decode_type, max_len=32)
    raw_val = sanitize_query_label(sym.raw_value, max_len=48)
    phys_val = sanitize_query_label(sym.physical_value, max_len=48)
    unit = sanitize_query_label(sym.unit, max_len=24)
    conv_status = sanitize_query_label(sym.conversion_status, max_len=32)

    tokens: list[tuple[str, Style]] = []
    if decode_type:
        tokens.append((decode_type, normal["source"]))
    tokens.append((f"raw={raw_val or 'N/A'}", normal["ink"] if raw_val else normal["dim"]))
    if phys_val:
        phys_str = f"phys={phys_val} {unit}" if unit else f"phys={phys_val}"
        phys_style = normal["ready"] if sym.raw_available else normal["dim"]
    else:
        phys_str = "phys=N/A"
        phys_style = normal["dim"]
    tokens.append((phys_str, phys_style))
    if conv_status:
        conv_style = normal["dim"] if conv_status.upper() == "OK" else normal["warn"]
        tokens.append((conv_status, conv_style))
    if bool(sym.value_outside_limits):
        tokens.append(("[OUT-OF-LIMITS]", bold["warn"]))
    if bool(sym.overlap_conflict):
        tokens.append(("[OVERLAP]", bold["alert"]))

    _pack_styled_tokens(lines, tokens, eff_width, " · ", normal["dim"])


def _append_nearby_byte_rows(
    lines: list[Text],
    cells: Sequence[NearbyByte],
    eff_width: int,
    resolved: Mapping[str, str],
    normal: Mapping[str, Style],
    bold: Mapping[str, Style],
) -> None:
    """Append width-responsive aligned hex and ASCII rows (16 / 8 / 4 bytes/row)."""
    if not cells:
        empty = Text(no_wrap=True)
        _append_piece(empty, "(no bytes in window)", normal["dim"])
        lines.append(_clip_line(empty, eff_width))
        return

    if eff_width >= 76:
        bytes_per_row = 16
    elif eff_width >= 44:
        bytes_per_row = 8
    else:
        bytes_per_row = 4

    hex_col_width = 3 * bytes_per_row - 1

    for start in range(0, len(cells), bytes_per_row):
        chunk = cells[start : start + bytes_per_row]
        row_addr = max(0, chunk[0].address) if type(chunk[0].address) is int else 0
        row = Text(no_wrap=True)
        _append_piece(row, f"0x{row_addr:08X} ", normal["dim"])

        cell_styles: list[Style] = []
        for idx, cell in enumerate(chunk):
            if idx > 0:
                _append_piece(row, " ", normal["dim"])
            st = _nearby_byte_style(cell, resolved, normal, bold)
            cell_styles.append(st)
            if cell.value is None:
                _append_piece(row, "..", st)
            else:
                _append_piece(row, f"{cell.value & 0xFF:02X}", st)

        written_hex = 3 * len(chunk) - 1
        if written_hex < hex_col_width:
            _append_piece(row, " " * (hex_col_width - written_hex), normal["dim"])

        _append_piece(row, "  ", normal["dim"])

        for cell, st in zip(chunk, cell_styles):
            if cell.value is None:
                ch = "."
            else:
                byte_val = cell.value & 0xFF
                ch = chr(byte_val) if 0x20 <= byte_val <= 0x7E else "."
            _append_piece(row, ch, st)

        lines.append(_clip_line(row, eff_width))


def _build_guide_text(resolved: Mapping[str, str]) -> Text:
    """Build the styled Rich ``Text`` body for :class:`NotationGuideModal`."""
    normal, bold = _build_palette_styles(resolved)
    body = Text()
    body.append("DESIGN 1 QUERY NOTATION\n", style=bold["accent"])

    hints: tuple[NotationHint, ...] = build_notation_guide()
    for hint in hints:
        aliases_str = ", ".join(hint.aliases)
        body.append(f"[{hint.kind:<7}] ", style=bold["source"])
        body.append(hint.syntax, style=bold["accent"])
        if aliases_str:
            body.append(f"  ({aliases_str})", style=normal["dim"])
        body.append("\n")
        body.append("          Example: ", style=normal["dim"])
        body.append(hint.example, style=normal["ready"])
        body.append("\n")
        body.append("          ", style=normal["dim"])
        body.append(hint.summary, style=normal["ink"])
        body.append("\n")

    body.append("\nINSPECTOR SHORTCUTS\n", style=bold["accent"])
    for key_label, desc in _INSPECTOR_SHORTCUTS:
        body.append(f"  {key_label:<34}", style=bold["source"])
        body.append(desc, style=normal["ink"])
        body.append("\n")
    return body


# ---------------------------------------------------------------------------
# Public pure helpers and renderers
# ---------------------------------------------------------------------------


def discover_sibling_a2l_files(
    image_path: Path,
    *,
    limit: int = MAX_SIBLING_A2L_CANDIDATES,
) -> tuple[Path, ...]:
    """
    Summary:
        Discover regular non-symlink ``.a2l`` files in ``image_path.parent``,
        sorted deterministically by lowercase filename before capping.

    Args:
        image_path (Path): Path to the target firmware image whose parent
            directory will be scanned.
        limit (int): Maximum number of candidate paths to return (strict exact
            ``int``, defaulting to ``MAX_SIBLING_A2L_CANDIDATES`` = 50).

    Returns:
        tuple[Path, ...]: Sorted tuple of up to ``limit`` regular non-symlink
            ``.a2l`` :class:`Path` objects, or ``()`` on invalid input or scan
            failure.

    Raises:
        None: Non-``Path`` inputs, NUL bytes, non-int/``bool`` limits, and
            ``OSError``/``ValueError`` scan errors return ``()`` cleanly.

    Data Flow:
        - Validate ``issubclass(type(image_path), Path)``, reject embedded NUL
          bytes in ``os.fspath(image_path)``, and require strict ``type(limit) is int``.
        - Scan ``image_path.parent`` via ``os.scandir`` filtering for
          case-insensitive ``.a2l`` names without NUL bytes where
          ``entry.is_file(follow_symlinks=False)`` is ``True``.
        - Sort all matching safe entries by ``(name.lower(), name)`` before
          slicing ``[:limit]``.

    Dependencies:
        Uses:
            - ``os.fspath``, ``os.scandir``, ``pathlib.Path``
            - ``MAX_SIBLING_A2L_CANDIDATES``
        Used by:
            - ``S19InspectorScreen.on_mount``
            - ``S19InspectorScreen.action_open_a2l_picker``

    Example:
        >>> discover_sibling_a2l_files(Path("/nonexistent/fw.s19"))
        ()
    """
    if not issubclass(type(image_path), Path):
        return ()
    if type(limit) is not int or limit <= 0:
        return ()

    try:
        raw_path = os.fspath(image_path)
        if not issubclass(type(raw_path), str) or "\x00" in str.__str__(raw_path):
            return ()
        parent = image_path.parent
    except (TypeError, ValueError, OSError):
        return ()

    discovered: list[tuple[str, str, Path]] = []
    try:
        with os.scandir(parent) as entries:
            for entry in entries:
                try:
                    name = entry.name
                    if not isinstance(name, str) or "\x00" in name:
                        continue
                    if Path(name).suffix.lower() != ".a2l":
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    discovered.append((name.lower(), name, Path(entry.path)))
                except (OSError, ValueError):
                    continue
    except (OSError, ValueError):
        return ()

    discovered.sort(key=lambda item: (item[0], item[1]))
    return tuple(item[2] for item in discovered[:limit])


def render_heatmap_text(
    snapshot: ImageSnapshot | None,
    bins: Sequence[HeatmapBin],
    width: int,
    pal: Mapping[str, str],
    *,
    hit_count: int = 0,
    pin_count: int = 0,
) -> Text:
    """
    Summary:
        Render a 2-line host-themed, width-bounded Rich ``Text`` Top Flash
        Heatmap proportionally resampled across the target terminal width.

    Args:
        snapshot (ImageSnapshot | None): Loaded firmware image snapshot, or
            ``None`` while initial image loading is in flight.
        bins (Sequence[HeatmapBin]): Proportional heatmap bins from
            ``build_heatmap_bins`` or ``run_query_list``.
        width (int): Desired display width in terminal cells (strict exact
            ``int``; non-int/``bool`` falls back to ``MIN_HEATMAP_RENDER_WIDTH``;
            clamped to ``MIN_HEATMAP_RENDER_WIDTH..MAX_HEATMAP_RENDER_WIDTH``).
        pal (Mapping[str, str]): Host theme palette mapping (read-only).
        hit_count (int): Optional total hit count to display on the footer line.
        pin_count (int): Optional total pinned-address count to display on the
            footer line.

    Returns:
        Text: Rich ``Text(no_wrap=True)`` containing exactly two lines joined
            by ``\\n``, every line bounded to ``cell_len <= target_cols``, with
            zero ``Style.link`` or ``Style.meta`` attributes.

    Raises:
        None: Non-finite densities, empty bins, pre-layout widths, and
            malformed palettes degrade safely without raising.

    Data Flow:
        - Validate ``width``, resolve ``pal`` via ``resolve_palette``, and
          build normal/bold foreground-only styles.
        - Resample ``bins`` proportionally to ``target_cols`` buckets preserving
          all overlap (``!``), pin (``◆``), hit, and density cues.
        - Render Line 1 using cue priority ``overlap > pin > hit > density``
          and Line 2 with address span + cue counts (or loading/empty label).

    Dependencies:
        Uses:
            - ``resolve_palette``, ``_build_palette_styles``
            - ``_resample_heatmap_bins``, ``_heatmap_col_glyph``
            - ``_build_heatmap_footer_line``, ``_clip_line``
        Used by:
            - ``FlashHeatmapBar``
            - ``S19InspectorScreen``

    Example:
        >>> t = render_heatmap_text(None, (), 32, {})
        >>> len(t.plain.split("\\n"))
        2
    """
    raw_width = width if type(width) is int else MIN_HEATMAP_RENDER_WIDTH
    target_cols = max(
        MIN_HEATMAP_RENDER_WIDTH,
        min(MAX_HEATMAP_RENDER_WIDTH, raw_width),
    )

    resolved = resolve_palette(pal)
    normal, bold = _build_palette_styles(resolved)

    line1 = Text(no_wrap=True)
    if not bins:
        _append_piece(line1, "·" * target_cols, normal["track"])
    else:
        buckets = _resample_heatmap_bins(bins, target_cols)
        for density, col_hits, col_pins, col_ovl in buckets:
            glyph, style = _heatmap_col_glyph(
                density,
                col_hits,
                col_pins,
                col_ovl,
                normal,
                bold,
            )
            _append_piece(line1, glyph, style)
    line1 = _clip_line(line1, target_cols)

    bin_hits = sum(_safe_nonneg_int(b.hit_count) for b in bins)
    bin_pins = sum(_safe_nonneg_int(b.pin_count) for b in bins)
    arg_hits = _safe_nonneg_int(hit_count)
    arg_pins = _safe_nonneg_int(pin_count)
    eff_hits = arg_hits if arg_hits > 0 else bin_hits
    eff_pins = arg_pins if arg_pins > 0 else bin_pins
    has_any_overlap = any(bool(b.has_overlap) for b in bins) or (
        snapshot is not None and bool(snapshot.overlap_addresses)
    )

    line2 = _build_heatmap_footer_line(
        snapshot,
        target_cols,
        eff_hits,
        eff_pins,
        has_any_overlap,
        normal,
        bold,
    )
    return Text("\n", no_wrap=True).join([line1, line2])


def render_nearby_card_text(
    region: NearbyRegion,
    pal: Mapping[str, str],
    *,
    width: int = _DEFAULT_CARD_WIDTH,
) -> Text:
    """
    Summary:
        Render a host-themed, width-responsive Rich ``Text`` memory card for a
        Live Hit Lens or Stacked Nearby Region Card.

    Args:
        region (NearbyRegion): Extracted nearby region covering an address,
            A2L symbol, or search hit window.
        pal (Mapping[str, str]): Host theme palette mapping (read-only).
        width (int): Display cell width ceiling (strict exact ``int``;
            non-int/``bool`` falls back to ``72``; clamped to
            ``>= MIN_NEARBY_CARD_WIDTH`` = 28).

    Returns:
        Text: Rich ``Text(no_wrap=True)`` containing card header, optional A2L
            decoded metadata, and aligned 16/8/4-byte hex + ASCII rows with
            every line strictly ``cell_len <= eff_width`` and zero
            ``Style.link``/``Style.meta``.

    Raises:
        None: Unresolved negative addresses, empty cell windows, hostile labels,
            and narrow widths degrade safely without raising.

    Data Flow:
        - Validate ``width`` and resolve host palette tokens without mutating
          ``pal``.
        - Emit responsive header (source badge, sanitized label, hex address or
          ``no addr`` when ``target_addr < 0``, ``OK``/``GAP``/``OVERLAP``,
          radius cue).
        - Emit optional sanitized A2L decode line(s) when ``a2l_symbol`` is
          present.
        - Emit aligned hex + ASCII byte rows (16/8/4 bytes per row by exact cell
          math) styled with theme-neutral ``byte_class`` colors, or
          ``(no bytes in window)`` when empty.

    Dependencies:
        Uses:
            - ``resolve_palette``, ``sanitize_query_label``
            - ``_append_nearby_header``, ``_append_a2l_decoded_lines``
            - ``_append_nearby_byte_rows``
        Used by:
            - ``S19InspectorScreen`` (Live Hit Lens and Stacked Nearby Cards)

    Example:
        >>> reg = NearbyRegion(1, "addr", "cal", -1, 1, 0, 0, 32, "GAP", ())
        >>> "no addr" in render_nearby_card_text(reg, {}).plain
        True
    """
    raw_width = width if type(width) is int else _DEFAULT_CARD_WIDTH
    eff_width = max(MIN_NEARBY_CARD_WIDTH, raw_width)

    resolved = resolve_palette(pal)
    normal, bold = _build_palette_styles(resolved)

    lines: list[Text] = []
    _append_nearby_header(lines, region, eff_width, normal, bold)
    if region.a2l_symbol is not None:
        _append_a2l_decoded_lines(lines, region.a2l_symbol, eff_width, normal, bold)
    _append_nearby_byte_rows(lines, region.cells, eff_width, resolved, normal, bold)
    return Text("\n", no_wrap=True).join(lines)


# ---------------------------------------------------------------------------
# Textual widgets and child modals
# ---------------------------------------------------------------------------


class QueryEditor(CappedTextArea):
    """
    Summary:
        Multi-line Design 1 query editor extending :class:`CappedTextArea` with
        ``tab_behavior="focus"`` and standalone run-key message emission.

    Args:
        text (str): Optional initial query list text.
        id (str | None): Optional Textual widget identifier.
        classes (str | None): Optional whitespace-separated CSS classes.

    Returns:
        QueryEditor: Configured multi-line query editor widget.

    Raises:
        None: Inherits standard Textual ``TextArea`` construction behavior.

    Data Flow:
        - Initialize ``CappedTextArea`` with ``tab_behavior="focus"`` so
          keyboard users can ``Tab`` out to the Hit Table and single-key actions.
        - Intercept ``ctrl+enter``, ``ctrl+j``, ``f5``, and ``ctrl+r`` in
          ``_on_key`` (without calling ``super()._on_key``) to emit
          ``QueryEditor.RunRequested`` while letting ``?``, ``r``, ``a``, and
          all query text pass straight through to ``TextArea._on_key``.

    Dependencies:
        Uses:
            - ``CappedTextArea``, ``textual.events.Key``, ``textual.message.Message``
        Used by:
            - ``S19InspectorScreen``

    Example:
        >>> editor = QueryEditor("part_number", id="s19-query-editor")
        >>> editor.tab_behavior
        'focus'
    """

    _RUN_KEYS: frozenset[str] = frozenset({"ctrl+enter", "ctrl+j", "f5", "ctrl+r"})

    class RunRequested(Message):
        """
        Summary:
            Message emitted when a run-query shortcut is pressed inside
            :class:`QueryEditor`.

        Args:
            None.

        Returns:
            RunRequested: Message instance bubbling to ancestor handlers.

        Raises:
            None.

        Data Flow:
            Posted by ``QueryEditor._on_key`` when ``ctrl+enter``, ``ctrl+j``,
            ``f5``, or ``ctrl+r`` is pressed.

        Dependencies:
            Uses: ``textual.message.Message``.
            Used by: ``QueryEditor``, standalone callers.

        Example:
            >>> isinstance(QueryEditor.RunRequested(), Message)
            True
        """

    def __init__(
        self,
        text: str = "",
        *,
        id: str | None = None,
        classes: str | None = None,
    ) -> None:
        """
        Summary:
            Initialize the multi-line query editor with focus-tabbing enabled.

        Args:
            text (str): Initial Design 1 multi-line query text.
            id (str | None): Optional Textual widget ID.
            classes (str | None): Optional CSS class string.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Delegates to ``CappedTextArea.__init__`` with ``tab_behavior="focus"``.

        Dependencies:
            Uses: ``CappedTextArea.__init__``.
            Used by: ``S19InspectorScreen.compose``.

        Example:
            >>> QueryEditor("", id="s19-query-editor").tab_behavior
            'focus'
        """
        super().__init__(text, id=id, classes=classes, tab_behavior="focus")

    def _on_key(self, event: events.Key) -> None:
        """Intercept run shortcuts without calling ``super()._on_key`` (Textual MRO rule)."""
        if event.key in self._RUN_KEYS:
            event.prevent_default()
            event.stop()
            self.post_message(self.RunRequested())


class FlashHeatmapBar(Static):
    """
    Summary:
        Two-row Top Flash Heatmap widget rendering :func:`render_heatmap_text`
        dynamically against resolved host palette tokens and current width.

    Args:
        pal (Mapping[str, str] | None): Optional host theme palette mapping.
        id (str | None): Optional Textual widget ID.
        classes (str | None): Optional CSS class string.

    Returns:
        FlashHeatmapBar: Responsive 2-row heatmap widget.

    Raises:
        None.

    Data Flow:
        - Store latest ``(snapshot, bins, hit_count, pin_count)`` state.
        - Re-render via ``render_heatmap_text`` on ``update_heatmap``,
          ``on_mount``, and ``on_resize``, clamping pre-layout ``width=0``
          safely.

    Dependencies:
        Uses:
            - ``resolve_palette``, ``render_heatmap_text``
            - ``textual.widgets.Static``
        Used by:
            - ``S19InspectorScreen``

    Example:
        >>> bar = FlashHeatmapBar({}, id="s19-heatmap")
        >>> bar.update_heatmap(None, ())
    """

    DEFAULT_CSS = """
    FlashHeatmapBar {
        width: 1fr;
        height: 2;
        overflow: hidden;
    }
    """

    def __init__(
        self,
        pal: Mapping[str, str] | None = None,
        *,
        id: str | None = None,
        classes: str | None = None,
    ) -> None:
        """
        Summary:
            Initialize the Flash Heatmap bar with resolved host palette tokens.

        Args:
            pal (Mapping[str, str] | None): Optional host palette mapping.
            id (str | None): Optional Textual widget ID.
            classes (str | None): Optional CSS class string.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Resolve ``pal`` via ``resolve_palette``, initialize empty heatmap
            state, and seed the widget with an initial Rich ``Text`` renderable.

        Dependencies:
            Uses: ``resolve_palette``, ``render_heatmap_text``.
            Used by: ``S19InspectorScreen.compose``.

        Example:
            >>> bar = FlashHeatmapBar(None, id="s19-heatmap")
            >>> bar.id
            's19-heatmap'
        """
        self._pal: Mapping[str, str] = resolve_palette(pal)
        self._snapshot: ImageSnapshot | None = None
        self._bins: tuple[HeatmapBin, ...] = ()
        self._hit_count: int = 0
        self._pin_count: int = 0
        initial = render_heatmap_text(
            None,
            (),
            _DEFAULT_HEATMAP_FALLBACK_WIDTH,
            self._pal,
        )
        super().__init__(initial, id=id, classes=classes)

    def _effective_width(self) -> int:
        """Return clamped widget display width with safe pre-layout fallback."""
        measured = self.content_size.width or self.size.width
        raw = measured if measured > 0 else _DEFAULT_HEATMAP_FALLBACK_WIDTH
        return max(MIN_HEATMAP_RENDER_WIDTH, min(MAX_HEATMAP_RENDER_WIDTH, raw))

    def _refresh_render(self) -> None:
        """Re-render and update the ``Static`` content with a Rich ``Text`` object."""
        rendered = render_heatmap_text(
            self._snapshot,
            self._bins,
            self._effective_width(),
            self._pal,
            hit_count=self._hit_count,
            pin_count=self._pin_count,
        )
        self.update(rendered)

    def update_heatmap(
        self,
        snapshot: ImageSnapshot | None,
        bins: Sequence[HeatmapBin],
        *,
        hit_count: int = 0,
        pin_count: int = 0,
    ) -> None:
        """
        Summary:
            Store updated Flash Heatmap state and immediately refresh the
            widget renderable.

        Args:
            snapshot (ImageSnapshot | None): Active firmware image snapshot.
            bins (Sequence[HeatmapBin]): Latest heatmap bins.
            hit_count (int): Total search hits to display in the footer.
            pin_count (int): Total pinned addresses to display in the footer.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Store immutable ``tuple(bins)`` and counts -> compute clamped width
            -> call ``render_heatmap_text`` -> ``self.update(rendered)``.

        Dependencies:
            Uses: ``_refresh_render``, ``render_heatmap_text``.
            Used by: ``S19InspectorScreen.on_mount``,
                ``S19InspectorScreen.action_run_query``.

        Example:
            >>> bar = FlashHeatmapBar({})
            >>> bar.update_heatmap(None, (), hit_count=0, pin_count=0)
        """
        self._snapshot = snapshot
        self._bins = tuple(bins)
        self._hit_count = _safe_nonneg_int(hit_count)
        self._pin_count = _safe_nonneg_int(pin_count)
        self._refresh_render()

    def on_mount(self) -> None:
        """
        Summary:
            Apply resolved host palette surface styling and render the heatmap
            once mounted.

        Args:
            None.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Apply ``panel`` background and ``ink`` foreground via ``.styles`` ->
            ``_refresh_render()``.

        Dependencies:
            Uses: ``_refresh_render``.
            Used by: Textual lifecycle on widget mount.

        Example:
            Invoked automatically by Textual when mounted.
        """
        self.styles.background = self._pal["panel"]
        self.styles.color = self._pal["ink"]
        self._refresh_render()

    def on_resize(self, event: events.Resize) -> None:
        """
        Summary:
            Re-resample and re-render the Flash Heatmap whenever the widget
            width changes.

        Args:
            event (events.Resize): Textual resize event.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Ignore event payload directly and delegate to ``_refresh_render()``
            using updated ``content_size.width``.

        Dependencies:
            Uses: ``_refresh_render``.
            Used by: Textual lifecycle on terminal or layout resize.

        Example:
            Invoked automatically by Textual when resized.
        """
        _ = event
        self._refresh_render()


class NotationCheatStrip(Static):
    """
    Summary:
        Always-visible 1-row inline Design 1 notation cheat strip styled with
        resolved host palette tokens.

    Args:
        pal (Mapping[str, str] | None): Optional host theme palette mapping.
        id (str | None): Optional Textual widget ID.
        classes (str | None): Optional CSS class string.

    Returns:
        NotationCheatStrip: Single-row cheat strip widget.

    Raises:
        None.

    Data Flow:
        - Resolve ``pal`` into immutable 12-key host colors.
        - Build a single-line Rich ``Text(no_wrap=True)`` from
          ``inline_notation_strip()`` highlighting query prefixes and ``? Guide``.

    Dependencies:
        Uses:
            - ``resolve_palette``, ``inline_notation_strip``
            - ``textual.widgets.Static``
        Used by:
            - ``S19InspectorScreen``

    Example:
        >>> strip = NotationCheatStrip({})
        >>> "? Guide" in strip.compose_strip().plain
        True
    """

    DEFAULT_CSS = """
    NotationCheatStrip {
        width: 1fr;
        height: 1;
        overflow: hidden;
    }
    """

    def __init__(
        self,
        pal: Mapping[str, str] | None = None,
        *,
        id: str | None = None,
        classes: str | None = None,
    ) -> None:
        """
        Summary:
            Initialize the inline notation cheat strip with host palette tokens.

        Args:
            pal (Mapping[str, str] | None): Optional host palette mapping.
            id (str | None): Optional Textual widget ID.
            classes (str | None): Optional CSS class string.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Resolve ``pal`` and initialize ``Static`` with ``compose_strip()``.

        Dependencies:
            Uses: ``resolve_palette``, ``compose_strip``.
            Used by: ``S19InspectorScreen.compose``.

        Example:
            >>> strip = NotationCheatStrip(None, id="s19-cheat-strip")
            >>> strip.id
            's19-cheat-strip'
        """
        self._pal: Mapping[str, str] = resolve_palette(pal)
        super().__init__(self.compose_strip(), id=id, classes=classes)

    def compose_strip(self) -> Text:
        """
        Summary:
            Build the single-line host-themed Rich ``Text`` representation of
            :func:`inline_notation_strip`.

        Args:
            None.

        Returns:
            Text: Single-line Rich ``Text(no_wrap=True)`` whose plain text
                matches ``inline_notation_strip()`` with zero ``Style.link`` or
                ``Style.meta``.

        Raises:
            None.

        Data Flow:
            - Fetch ``inline_notation_strip()`` and split on ``" | "``.
            - Style prefix tokens (``t:``, ``g:``, ``r:``, ``r!:``, ``h:``,
              ``0x``, ``a:``, ``#``, ``?``) with host ``accent``/``source`` bold
              styles, separators with ``dim``, and descriptions with ``ink``.

        Dependencies:
            Uses: ``inline_notation_strip``, ``_build_palette_styles``.
            Used by: ``NotationCheatStrip.__init__``, ``NotationCheatStrip.on_mount``,
                ``S19InspectorScreen``.

        Example:
            >>> NotationCheatStrip({}).compose_strip().plain == inline_notation_strip()
            True
        """
        normal, bold = _build_palette_styles(self._pal)
        raw = inline_notation_strip()
        out = Text(no_wrap=True)

        segments = raw.split(" | ")
        for seg_idx, segment in enumerate(segments):
            if seg_idx > 0:
                _append_piece(out, " | ", normal["dim"])
            if " " not in segment:
                _append_piece(out, segment, normal["ink"])
                continue
            prefix_part, desc = segment.rsplit(" ", 1)
            sub_tokens = prefix_part.split(" / ")
            for tok_idx, tok in enumerate(sub_tokens):
                if tok_idx > 0:
                    _append_piece(out, " / ", normal["dim"])
                tok_style = (
                    bold["accent"]
                    if tok in _ACCENT_STRIP_PREFIXES
                    else bold["source"]
                )
                _append_piece(out, tok, tok_style)
            _append_piece(out, " ", normal["dim"])
            desc_style = bold["accent"] if prefix_part == "?" else normal["ink"]
            _append_piece(out, desc, desc_style)

        return out

    def on_mount(self) -> None:
        """
        Summary:
            Apply resolved host palette inline styles and update strip text on
            mount.

        Args:
            None.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Set ``elevated`` background and ``ink`` foreground via ``.styles`` ->
            ``self.update(self.compose_strip())``.

        Dependencies:
            Uses: ``compose_strip``.
            Used by: Textual lifecycle on mount.

        Example:
            Invoked automatically by Textual when mounted.
        """
        self.styles.background = self._pal["elevated"]
        self.styles.color = self._pal["ink"]
        self.update(self.compose_strip())


class NotationGuideModal(ModalScreen[None]):
    """
    Summary:
        Centered modal overlay displaying every Design 1 query notation hint
        from :func:`build_notation_guide` plus active inspector shortcuts.

    Args:
        pal (Mapping[str, str] | None): Optional host theme palette mapping.

    Returns:
        NotationGuideModal: Dismissible ``ModalScreen[None]`` instance.

    Raises:
        None.

    Data Flow:
        - Compose centered ``#s19-guide-box`` with scrollable ``#s19-guide-body``
          and ``#s19-guide-close`` button.
        - Apply host palette colors dynamically in ``on_mount`` (zero
          ``folio``-only CSS variables).
        - Dismiss with ``None`` on ``Esc``, ``?``, ``q``, or Close button.

    Dependencies:
        Uses:
            - ``resolve_palette``, ``build_notation_guide``, ``_build_guide_text``
            - ``textual.screen.ModalScreen``
        Used by:
            - ``S19InspectorScreen.action_show_guide``

    Example:
        >>> modal = NotationGuideModal({})
        >>> isinstance(modal, ModalScreen)
        True
    """

    BINDINGS = [
        Binding("escape", "close_guide", "Close", priority=True),
        Binding("question_mark", "close_guide", "Close", priority=True),
        Binding("q", "close_guide", "Close", priority=True),
    ]

    DEFAULT_CSS = """
    NotationGuideModal {
        align: center middle;
    }

    #s19-guide-box {
        width: 90%;
        max-width: 96;
        height: auto;
        max-height: 90%;
        padding: 1 2;
    }

    #s19-guide-title {
        width: 1fr;
        height: auto;
        margin-bottom: 1;
    }

    #s19-guide-scroll {
        width: 1fr;
        height: auto;
        max-height: 26;
    }

    #s19-guide-body {
        width: 1fr;
        height: auto;
    }

    #s19-guide-actions {
        width: 1fr;
        height: auto;
        align-horizontal: right;
        margin-top: 1;
    }
    """

    def __init__(self, pal: Mapping[str, str] | None = None) -> None:
        """
        Summary:
            Initialize the Notation Guide modal with resolved host palette
            tokens.

        Args:
            pal (Mapping[str, str] | None): Optional host palette mapping.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Store ``resolve_palette(pal)`` on ``self._pal``.

        Dependencies:
            Uses: ``resolve_palette``.
            Used by: ``S19InspectorScreen.action_show_guide``.

        Example:
            >>> isinstance(NotationGuideModal(None), NotationGuideModal)
            True
        """
        super().__init__()
        self._pal: Mapping[str, str] = resolve_palette(pal)

    def compose(self) -> ComposeResult:
        """
        Summary:
            Compose the centered guide container, Rich ``Text`` notation body,
            and Close button.

        Args:
            None.

        Returns:
            ComposeResult: Textual widget tree rooted at ``#s19-guide-box``.

        Raises:
            None.

        Data Flow:
            Build title ``Text`` and ``_build_guide_text(self._pal)`` -> yield
            ``#s19-guide-box`` holding ``#s19-guide-body`` and
            ``#s19-guide-close``.

        Dependencies:
            Uses: ``_build_guide_text``, ``Vertical``, ``VerticalScroll``,
                ``Horizontal``, ``Static``, ``Button``.
            Used by: Textual modal mounting lifecycle.

        Example:
            Invoked automatically by Textual when pushed onto a screen stack.
        """
        title = Text(no_wrap=True)
        title.append(
            "S19 Inspector — Query Notation & Shortcuts",
            style=Style(color=self._pal["accent"], bold=True),
        )
        body = _build_guide_text(self._pal)
        with Vertical(id="s19-guide-box"):
            yield Static(title, id="s19-guide-title")
            with VerticalScroll(id="s19-guide-scroll"):
                yield Static(body, id="s19-guide-body")
            with Horizontal(id="s19-guide-actions"):
                yield Button(
                    Text("Close (Esc / ? / q)", no_wrap=True),
                    id="s19-guide-close",
                )

    def on_mount(self) -> None:
        """
        Summary:
            Apply resolved host palette colors via ``.styles`` on mount.

        Args:
            None.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Style ``#s19-guide-box``, scroll area, and close button strictly
            from ``self._pal`` without touching any ``folio`` CSS variables.

        Dependencies:
            Uses: ``self._pal``, ``self.query_one``.
            Used by: Textual screen mount lifecycle.

        Example:
            Invoked automatically by Textual on mount.
        """
        box = self.query_one("#s19-guide-box", Vertical)
        box.styles.background = self._pal["panel"]
        box.styles.color = self._pal["ink"]
        box.styles.border = ("round", self._pal["accent"])

        scroll = self.query_one("#s19-guide-scroll", VerticalScroll)
        scroll.styles.background = self._pal["panel"]
        scroll.styles.color = self._pal["ink"]

        close_btn = self.query_one("#s19-guide-close", Button)
        close_btn.styles.background = self._pal["elevated"]
        close_btn.styles.color = self._pal["ink"]

    def action_close_guide(self) -> None:
        """
        Summary:
            Dismiss the Notation Guide modal returning ``None``.

        Args:
            None.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Call ``self.dismiss(None)``.

        Dependencies:
            Uses: ``ModalScreen.dismiss``.
            Used by: ``escape``, ``question_mark``, and ``q`` bindings.

        Example:
            Triggered by pressing ``Esc``, ``?``, or ``q``.
        """
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """
        Summary:
            Dismiss the Notation Guide when ``#s19-guide-close`` is pressed.

        Args:
            event (Button.Pressed): Button activation event.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Match ``event.button.id == "s19-guide-close"`` -> stop event ->
            ``self.dismiss(None)``.

        Dependencies:
            Uses: ``ModalScreen.dismiss``.
            Used by: Textual button event dispatcher.

        Example:
            Triggered by clicking ``#s19-guide-close``.
        """
        if event.button.id == "s19-guide-close":
            event.stop()
            self.dismiss(None)


class A2LPickerModal(ModalScreen[A2LPickerResult]):
    """
    Summary:
        Centered modal for choosing a safe sibling ``.a2l`` file, entering a
        manual ``.a2l`` path without symlink dereferencing, or detaching A2L.

    Args:
        image_path (Path): Active firmware image path used as the base folder
            when joining relative manual ``.a2l`` paths.
        candidates (Sequence[Path]): Safe sibling non-symlink ``.a2l`` paths
            capped at ``MAX_SIBLING_A2L_CANDIDATES`` (50).
        current_a2l (Path | None): Currently attached ``.a2l`` path, if any.
        pal (Mapping[str, str] | None): Optional host theme palette mapping.

    Returns:
        A2LPickerModal: ``ModalScreen`` dismissing with
            ``("attach", Path)``, ``("detach", None)``, or ``("cancel", None)``.

    Raises:
        None: Invalid manual paths (NUL bytes, OS/ValueError) display a
            sanitized inline Rich ``Text`` error without dismissing.

    Data Flow:
        - Render up to 50 candidate prompts as sanitized Rich ``Text`` options
          keyed by index back to original unsanitized ``Path`` objects.
        - Resolve ``Attach`` with strict manual-input-over-list precedence,
          joining relative manual paths strictly via ``image_path.parent / Path(raw)``
          without ever calling ``Path.resolve()``.
        - Treat empty input + empty selection as a safe no-op (never dismiss
          with ``("attach", None)``).

    Dependencies:
        Uses:
            - ``resolve_palette``, ``sanitize_query_label``
            - ``MAX_SIBLING_A2L_CANDIDATES``
            - ``OptionList``, ``Option``, ``Input``, ``Button``, ``Static``
        Used by:
            - ``S19InspectorScreen.action_open_a2l_picker``

    Example:
        >>> modal = A2LPickerModal(Path("fw.s19"), ())
        >>> isinstance(modal, ModalScreen)
        True
    """

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", priority=True),
    ]

    DEFAULT_CSS = """
    A2LPickerModal {
        align: center middle;
    }

    #s19-a2l-box {
        width: 86%;
        max-width: 90;
        height: auto;
        max-height: 90%;
        padding: 1 2;
    }

    #s19-a2l-header {
        width: 1fr;
        height: auto;
        margin-bottom: 1;
    }

    #s19-a2l-list {
        width: 1fr;
        height: auto;
        max-height: 12;
        margin-bottom: 1;
    }

    #s19-a2l-input {
        width: 1fr;
        margin-bottom: 1;
    }

    #s19-a2l-status {
        width: 1fr;
        height: auto;
        margin-bottom: 1;
    }

    #s19-a2l-actions {
        width: 1fr;
        height: auto;
        align-horizontal: right;
    }

    #s19-a2l-actions Button {
        margin-left: 1;
    }
    """

    def __init__(
        self,
        image_path: Path,
        candidates: Sequence[Path],
        current_a2l: Path | None = None,
        pal: Mapping[str, str] | None = None,
    ) -> None:
        """
        Summary:
            Initialize the A2L Picker modal with firmware base path, capped
            sibling candidates, optional active A2L, and resolved host palette.

        Args:
            image_path (Path): Target firmware image path.
            candidates (Sequence[Path]): Safe discovered sibling ``.a2l`` paths.
            current_a2l (Path | None): Currently attached ``.a2l`` path, if any.
            pal (Mapping[str, str] | None): Optional host theme palette mapping.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Store ``image_path``, cap ``candidates`` at
            ``MAX_SIBLING_A2L_CANDIDATES``, store ``current_a2l``, and resolve
            ``pal`` via ``resolve_palette``.

        Dependencies:
            Uses: ``resolve_palette``, ``MAX_SIBLING_A2L_CANDIDATES``.
            Used by: ``S19InspectorScreen.action_open_a2l_picker``.

        Example:
            >>> m = A2LPickerModal(Path("fw.s19"), [Path("ecu.a2l")])
            >>> len(m._candidates)
            1
        """
        super().__init__()
        self._image_path: Path = image_path
        self._candidates: tuple[Path, ...] = tuple(candidates)[
            :MAX_SIBLING_A2L_CANDIDATES
        ]
        self._current_a2l: Path | None = current_a2l
        self._pal: Mapping[str, str] = resolve_palette(pal)

    def _build_header_text(self) -> Text:
        """Build sanitized Rich ``Text`` header including active A2L name."""
        normal, bold = _build_palette_styles(self._pal)
        header = Text(no_wrap=True)
        _append_piece(header, "Attach A2L Symbol File", bold["accent"])
        _append_piece(header, " · Active: ", normal["dim"])
        if self._current_a2l is not None:
            clean_name = sanitize_query_label(
                self._current_a2l.name,
                max_len=_LABEL_MAX_LEN,
            )
            _append_piece(header, clean_name or "(attached)", normal["ready"])
        else:
            _append_piece(header, "none", normal["dim"])
        return header

    def _build_initial_status(self) -> Text:
        """Build initial Rich ``Text`` status describing discovered sibling count."""
        count = len(self._candidates)
        if count > 0:
            msg = f"{count} sibling .a2l candidate(s) in image folder."
        else:
            msg = "No sibling .a2l files found. Enter a path below."
        return Text(msg, style=Style(color=self._pal["dim"]), no_wrap=True)

    def _set_status(self, message: str, *, is_error: bool) -> None:
        """Update ``#s19-a2l-status`` with sanitized Rich ``Text``."""
        clean = sanitize_query_label(message, max_len=_A2L_STATUS_MAX_LEN)
        color = self._pal["alert"] if is_error else self._pal["dim"]
        self.query_one("#s19-a2l-status", Static).update(
            Text(clean, style=Style(color=color), no_wrap=True)
        )

    def _resolve_attach_target(self) -> tuple[Path | None, str | None]:
        """Resolve the attach path honoring manual-input-over-list precedence without ``.resolve()``."""
        raw_input = self.query_one("#s19-a2l-input", Input).value
        if "\x00" in raw_input:
            return None, "Invalid path: embedded NUL byte is not allowed."

        stripped = raw_input.strip()
        if stripped:
            try:
                candidate = Path(stripped)
                if not candidate.is_absolute():
                    candidate = self._image_path.parent / candidate
            except (ValueError, OSError) as exc:
                return None, f"Invalid path: {exc}"
            return candidate, None

        option_list = self.query_one("#s19-a2l-list", OptionList)
        highlighted = option_list.highlighted
        if type(highlighted) is int and 0 <= highlighted < len(self._candidates):
            return self._candidates[highlighted], None

        return None, "Select a sibling .a2l file or enter a path."

    def _try_attach(self) -> None:
        """Attempt to resolve and dismiss with ``('attach', target)`` or show an inline hint."""
        target, err = self._resolve_attach_target()
        if err is not None or target is None:
            self._set_status(
                err or "Select a sibling .a2l file or enter a path.",
                is_error=True,
            )
            return
        self.dismiss(("attach", target))

    def compose(self) -> ComposeResult:
        """
        Summary:
            Compose the centered A2L picker box, Rich-``Text`` candidate
            ``OptionList``, manual path ``Input``, status bar, and action
            buttons.

        Args:
            None.

        Returns:
            ComposeResult: Textual widget tree rooted at ``#s19-a2l-box``.

        Raises:
            None.

        Data Flow:
            - Build safe Rich ``Text`` ``Option`` prompts keyed ``cand-{idx}``
              against ``self._candidates``.
            - Yield ``#s19-a2l-header``, ``#s19-a2l-list``, ``#s19-a2l-input``,
              ``#s19-a2l-status``, and ``Attach`` / ``Detach`` / ``Cancel``
              buttons.

        Dependencies:
            Uses: ``sanitize_query_label``, ``Option``, ``OptionList``,
                ``Input``, ``Button``, ``Static``.
            Used by: Textual modal mounting lifecycle.

        Example:
            Invoked automatically by Textual when pushed onto a screen stack.
        """
        options: list[Option] = []
        for idx, cand in enumerate(self._candidates):
            clean_name = (
                sanitize_query_label(cand.name, max_len=_CANDIDATE_NAME_MAX_LEN)
                or "(unnamed .a2l)"
            )
            options.append(
                Option(
                    Text(clean_name, no_wrap=True),
                    id=f"cand-{idx}",
                )
            )

        with Vertical(id="s19-a2l-box"):
            yield Static(self._build_header_text(), id="s19-a2l-header")
            yield OptionList(*options, id="s19-a2l-list")
            yield OsClipboardInput(
                placeholder="Manual .a2l path (relative to image folder or absolute)",
                id="s19-a2l-input",
            )
            yield Static(self._build_initial_status(), id="s19-a2l-status")
            with Horizontal(id="s19-a2l-actions"):
                yield Button(Text("Attach", no_wrap=True), id="s19-a2l-btn-attach")
                yield Button(Text("Detach", no_wrap=True), id="s19-a2l-btn-detach")
                yield Button(Text("Cancel", no_wrap=True), id="s19-a2l-btn-cancel")

    def on_mount(self) -> None:
        """
        Summary:
            Apply resolved host palette styling and set initial focus to the
            candidate list (when populated) or manual path input.

        Args:
            None.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Apply host palette colors via ``.styles`` on container, list,
            input, and buttons -> focus ``#s19-a2l-list`` if candidates exist,
            else focus ``#s19-a2l-input``.

        Dependencies:
            Uses: ``self._pal``, ``self._candidates``, ``self.query_one``.
            Used by: Textual screen mount lifecycle.

        Example:
            Invoked automatically by Textual on mount.
        """
        box = self.query_one("#s19-a2l-box", Vertical)
        box.styles.background = self._pal["panel"]
        box.styles.color = self._pal["ink"]
        box.styles.border = ("round", self._pal["accent"])

        opt_list = self.query_one("#s19-a2l-list", OptionList)
        opt_list.styles.background = self._pal["ground"]
        opt_list.styles.color = self._pal["ink"]

        path_input = self.query_one("#s19-a2l-input", Input)
        path_input.styles.background = self._pal["ground"]
        path_input.styles.color = self._pal["ink"]

        for btn_id in (
            "#s19-a2l-btn-attach",
            "#s19-a2l-btn-detach",
            "#s19-a2l-btn-cancel",
        ):
            btn = self.query_one(btn_id, Button)
            btn.styles.background = self._pal["elevated"]
            btn.styles.color = self._pal["ink"]

        if self._candidates:
            opt_list.focus()
        else:
            path_input.focus()

    def action_cancel(self) -> None:
        """
        Summary:
            Dismiss the A2L Picker with ``("cancel", None)``.

        Args:
            None.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Call ``self.dismiss(("cancel", None))``.

        Dependencies:
            Uses: ``ModalScreen.dismiss``.
            Used by: ``escape`` binding.

        Example:
            Triggered by pressing ``Esc``.
        """
        self.dismiss(("cancel", None))

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """
        Summary:
            Trigger attachment resolution when Enter is pressed inside
            ``#s19-a2l-input``.

        Args:
            event (Input.Submitted): Textual input submission event.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Match ``#s19-a2l-input`` -> stop event -> delegate to ``_try_attach``.

        Dependencies:
            Uses: ``_try_attach``.
            Used by: Textual event dispatcher.

        Example:
            Triggered by pressing Enter in ``#s19-a2l-input``.
        """
        if event.input.id == "s19-a2l-input":
            event.stop()
            self._try_attach()

    def on_option_list_option_selected(
        self,
        event: OptionList.OptionSelected,
    ) -> None:
        """
        Summary:
            Immediately dismiss with the selected sibling candidate ``Path``
            when activated from ``#s19-a2l-list``.

        Args:
            event (OptionList.OptionSelected): Textual option-selection event.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Validate ``event.option_index`` against ``self._candidates`` ->
            dismiss with ``("attach", self._candidates[idx])``.

        Dependencies:
            Uses: ``self._candidates``, ``ModalScreen.dismiss``.
            Used by: Textual event dispatcher.

        Example:
            Triggered by selecting a candidate row in ``#s19-a2l-list``.
        """
        if event.option_list.id == "s19-a2l-list":
            event.stop()
            idx = event.option_index
            if type(idx) is int and 0 <= idx < len(self._candidates):
                self.dismiss(("attach", self._candidates[idx]))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """
        Summary:
            Handle ``Attach``, ``Detach``, and ``Cancel`` button clicks inside
            the A2L Picker modal.

        Args:
            event (Button.Pressed): Textual button activation event.

        Returns:
            None.

        Raises:
            None.

        Data Flow:
            Dispatch by button ID: ``attach`` -> ``_try_attach()``; ``detach``
            -> ``dismiss(("detach", None))``; ``cancel`` ->
            ``dismiss(("cancel", None))``.

        Dependencies:
            Uses: ``_try_attach``, ``ModalScreen.dismiss``.
            Used by: Textual button event dispatcher.

        Example:
            Triggered by clicking any action button in ``#s19-a2l-actions``.
        """
        btn_id = event.button.id
        if btn_id == "s19-a2l-btn-attach":
            event.stop()
            self._try_attach()
        elif btn_id == "s19-a2l-btn-detach":
            event.stop()
            self.dismiss(("detach", None))
        elif btn_id == "s19-a2l-btn-cancel":
            event.stop()
            self.dismiss(("cancel", None))
