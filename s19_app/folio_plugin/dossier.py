"""Compact, host-themed Dossier renderer and lexical matcher for folio previews.

This module owns the Dossier rendering pipeline for ``s19_app.folio_plugin``.
It renders width-bounded, host-palette-styled Rich ``Text`` summaries of S19
and Intel HEX firmware images without importing ``folio``, ``textual``, or
``s19_app.tui``, and without issuing pre-stat filesystem calls before the
regular-file image loader.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import math
import os
from pathlib import Path
import re
from types import MappingProxyType

from rich.cells import cell_len
from rich.style import Style
from rich.text import Text

from .engine import (
    ImageSnapshot,
    SUPPORTED_HEX_EXTENSIONS,
    SUPPORTED_IMAGE_EXTENSIONS,
    SegmentInfo,
    extract_top_ascii,
    load_image_snapshot,
)
from .query import sanitize_query_label

MIN_DOSSIER_WIDTH: int = 20
MAX_DOSSIER_LINES: int = 40
MAX_DOSSIER_SEGMENTS_PER_LINE: int = 256
MAX_DOSSIER_FILE_BYTES: int = 8388608  # 8 MiB fast-triage cap
DEFAULT_DOSSIER_MAX_SEGMENTS: int = 6
DEFAULT_DOSSIER_MAX_ASCII: int = 4
DEFAULT_DOSSIER_HEAD_BYTES: int = 16
MAX_DOSSIER_ERROR_SAMPLES: int = 2

PALETTE_KEYS: tuple[str, ...] = (
    "ground",
    "panel",
    "elevated",
    "ink",
    "dim",
    "accent",
    "source",
    "ready",
    "warn",
    "alert",
    "track",
    "selected",
)

DEFAULT_PALETTE: Mapping[str, str] = MappingProxyType(
    {
        "ground": "#0D0D0D",
        "panel": "#1A1A1A",
        "elevated": "#242424",
        "ink": "#F2F2F2",
        "dim": "#A0A0A0",
        "accent": "#FF8A3D",
        "source": "#5CB8E4",
        "ready": "#7BC96F",
        "warn": "#FFB000",
        "alert": "#FF5C5C",
        "track": "#3A3A3A",
        "selected": "#2D2118",
    }
)

__all__ = [
    "MIN_DOSSIER_WIDTH",
    "MAX_DOSSIER_LINES",
    "MAX_DOSSIER_SEGMENTS_PER_LINE",
    "MAX_DOSSIER_FILE_BYTES",
    "DEFAULT_DOSSIER_MAX_SEGMENTS",
    "DEFAULT_DOSSIER_MAX_ASCII",
    "DEFAULT_DOSSIER_HEAD_BYTES",
    "MAX_DOSSIER_ERROR_SAMPLES",
    "PALETTE_KEYS",
    "DEFAULT_PALETTE",
    "is_supported_image_path",
    "resolve_palette",
    "compute_snapshot_status_badge",
    "render_compact_dossier",
    "render_dossier_for_path",
]

_SUPPORTED_EXTENSIONS_SET: frozenset[str] = frozenset(SUPPORTED_IMAGE_EXTENSIONS)
_HEX_COLOR_RE: re.Pattern[str] = re.compile(r"\A#[0-9A-Fa-f]{6}\Z")
_OVERSIZE_ERROR_PREFIX: str = "File exceeds size limit ("
_NARROW_SEGMENT_BREAKPOINT: int = 44
_MAX_BAR_CELLS: int = 16
_MAX_HEAD_BYTES_CAP: int = 64
_OVL_BADGE: str = " !OVL"


# ---------------------------------------------------------------------------
# Private formatting, sanitization, and layout helpers
# ---------------------------------------------------------------------------


def _build_styles(resolved: Mapping[str, str]) -> dict[str, Style]:
    """Build foreground-only Rich ``Style(color=...)`` objects for all palette keys."""
    return {key: Style(color=resolved[key]) for key in PALETTE_KEYS}


def _append_styled(line: Text, text: str, style: Style) -> None:
    """Append non-empty text to ``line`` with ``style``, skipping empty pieces."""
    if text:
        line.append(text, style=style)


def _clip_line(line: Text, width: int, fallback_style: Style) -> Text:
    """
    Summary:
        Clip one single-line Rich ``Text`` object to display cell width
        ``<= width`` without right-padding and cap Rich span count.

    Args:
        line (Text): Single-line ``Text(no_wrap=True)`` instance without newlines.
        width (int): Inclusive display cell ceiling (``>= MIN_DOSSIER_WIDTH``).
        fallback_style (Style): Palette foreground style used if span collapsing
            is ever required to enforce ``MAX_DOSSIER_SEGMENTS_PER_LINE``.

    Returns:
        Text: Clipped ``Text(no_wrap=True)`` satisfying ``cell_len <= width``
            and ``len(spans) <= MAX_DOSSIER_SEGMENTS_PER_LINE``.

    Raises:
        None: Pure in-memory Rich ``Text`` truncation.

    Data Flow:
        - Check ``rich.cells.cell_len(line.plain)`` against ``width``.
        - Apply ``Text.truncate(width, overflow="ellipsis", pad=False)`` when
          needed, with a crop guard if wide-grapheme boundary rounding exceeds
          ``width``.
        - Collapse spans into a single ``fallback_style`` span only if the span
          count ever exceeds ``MAX_DOSSIER_SEGMENTS_PER_LINE``.

    Dependencies:
        Uses:
            - ``rich.cells.cell_len``
            - ``rich.text.Text``
            - ``MAX_DOSSIER_SEGMENTS_PER_LINE``
        Used by:
            - ``_finalize_lines``

    Example:
        >>> t = Text("abcdef", no_wrap=True)
        >>> _clip_line(t, 20, Style(color="#F2F2F2")).plain
        'abcdef'
    """
    if cell_len(line.plain) > width:
        line.truncate(width, overflow="ellipsis", pad=False)
    if cell_len(line.plain) > width:
        line.truncate(width, overflow="crop", pad=False)
    if len(line.spans) > MAX_DOSSIER_SEGMENTS_PER_LINE:
        collapsed = Text(no_wrap=True)
        collapsed.append(line.plain, style=fallback_style)
        return collapsed
    return line


def _finalize_lines(
    lines: Sequence[Text],
    width: int,
    max_lines: int,
    fallback_style: Style,
) -> Text:
    """Clip and join up to ``max_lines`` single-line ``Text`` objects cleanly."""
    capped = lines[:max_lines]
    if not capped:
        return Text(no_wrap=True)
    clipped = [_clip_line(line, width, fallback_style) for line in capped]
    return Text("\n", no_wrap=True).join(clipped)


def _format_byte_size(num_bytes: int) -> str:
    """Format a non-negative byte count compactly using binary KiB/MiB/GiB units."""
    size = max(0, num_bytes)
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        if size % 1024 == 0:
            return f"{size // 1024} KiB"
        return f"{size / 1024:.1f} KiB"
    if size < 1024 * 1024 * 1024:
        if size % (1024 * 1024) == 0:
            return f"{size // (1024 * 1024)} MiB"
        return f"{size / (1024 * 1024):.1f} MiB"
    if size % (1024 * 1024 * 1024) == 0:
        return f"{size // (1024 * 1024 * 1024)} GiB"
    return f"{size / (1024 * 1024 * 1024):.1f} GiB"


def _addr_hex_width(max_addr: int) -> int:
    """Return 4, 6, or 8 hex digits sufficient to format ``max_addr`` cleanly."""
    val = max(0, max_addr)
    if val <= 0xFFFF:
        return 4
    if val <= 0xFFFFFF:
        return 6
    return 8


def _format_addr_range(start: int, end_inclusive: int, digits: int, width: int) -> str:
    """Format an inclusive address span while staying within ``width`` cells."""
    s_val = max(0, start)
    e_val = max(0, end_inclusive)
    full = f"0x{s_val:0{digits}X}..0x{e_val:0{digits}X}"
    if cell_len(full) <= width:
        return full
    compact = f"0x{s_val:0{digits}X}..{e_val:0{digits}X}"
    if cell_len(compact) <= width:
        return compact
    return f"{s_val:0{digits}X}..{e_val:0{digits}X}"


def _safe_ratio(value: object) -> float:
    """Normalize an occupancy ratio to a finite float clamped to ``[0.0, 1.0]``."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    ratio = float(value)
    if not math.isfinite(ratio):
        return 0.0
    if ratio <= 0.0:
        return 0.0
    if ratio >= 1.0:
        return 1.0
    return ratio


def _build_bar_parts(ratio: float, bar_width: int) -> tuple[str, str]:
    """Return ``(filled_blocks, empty_blocks)`` summing to ``bar_width`` cells."""
    clamped_width = max(0, min(_MAX_BAR_CELLS, bar_width))
    if clamped_width == 0:
        return "", ""
    safe = _safe_ratio(ratio)
    filled = round(safe * clamped_width)
    if safe > 0.0 and filled == 0:
        filled = 1
    filled = max(0, min(clamped_width, filled))
    return "█" * filled, "░" * (clamped_width - filled)


def _append_badge_lines(
    lines: list[Text],
    badges: Sequence[tuple[str, str]],
    width: int,
    styles: Mapping[str, Style],
    sep: str = " · ",
) -> None:
    """
    Summary:
        Pack ``(label, style_key)`` badges onto one or more lines without
        exceeding ``width`` display cells, wrapping before any badge clips.

    Args:
        lines (list[Text]): Output list receiving constructed ``Text`` lines.
        badges (Sequence[tuple[str, str]]): Ordered ``(text, palette_key)`` pairs.
        width (int): Maximum display cell width per line.
        styles (Mapping[str, Style]): Pre-built palette foreground styles.
        sep (str): Separator placed between badges on the same line.

    Returns:
        None: Appends newly built lines in place to ``lines``.

    Raises:
        None: Pure in-memory line packing.

    Data Flow:
        - Skip empty badge labels.
        - Track active line display width via ``rich.cells.cell_len``.
        - Start a new line whenever appending ``sep + label`` would exceed
          ``width``, keeping every individual badge intact whenever possible.

    Dependencies:
        Uses:
            - ``rich.cells.cell_len``, ``rich.text.Text``, ``_append_styled``
        Used by:
            - ``render_compact_dossier``

    Example:
        >>> out = []
        >>> _append_badge_lines(out, [("S19", "accent"), ("4 rec", "ink")], 20, _build_styles(DEFAULT_PALETTE))
        >>> out[0].plain
        'S19 · 4 rec'
    """
    sep_cells = cell_len(sep)
    current: Text | None = None
    current_cells = 0

    for label, style_key in badges:
        if not label:
            continue
        piece_cells = cell_len(label)
        if current is None:
            current = Text(no_wrap=True)
            _append_styled(current, label, styles[style_key])
            current_cells = piece_cells
            continue
        if current_cells + sep_cells + piece_cells <= width:
            _append_styled(current, sep, styles["dim"])
            _append_styled(current, label, styles[style_key])
            current_cells += sep_cells + piece_cells
        else:
            lines.append(current)
            current = Text(no_wrap=True)
            _append_styled(current, label, styles[style_key])
            current_cells = piece_cells

    if current is not None:
        lines.append(current)


def _wrap_sanitized_text(text: str, width: int, max_chunks: int) -> list[str]:
    """Wrap sanitized single-line text into up to ``max_chunks`` cell-bounded lines."""
    if not text or max_chunks <= 0 or width <= 0:
        return []
    words = text.split(" ")
    chunks: list[str] = []
    current = ""

    for word in words:
        if not word:
            continue
        candidate = f"{current} {word}" if current else word
        if cell_len(candidate) <= width:
            current = candidate
            continue
        if current:
            chunks.append(current)
            if len(chunks) >= max_chunks:
                return chunks
            current = ""
        if cell_len(word) <= width:
            current = word
            continue
        # Hard-split an unbreakable token by display cell width.
        part = ""
        for ch in word:
            next_part = part + ch
            if cell_len(next_part) > width and part:
                chunks.append(part)
                if len(chunks) >= max_chunks:
                    return chunks
                part = ch
            else:
                part = next_part
        current = part

    if current and len(chunks) < max_chunks:
        chunks.append(current)
    return chunks


def _collect_head_bytes(
    snapshot: ImageSnapshot,
    limit: int,
) -> tuple[tuple[int, int], ...]:
    """Collect up to ``limit`` leading ``(address, byte_value)`` pairs from ``snapshot``."""
    if limit <= 0:
        return ()
    if snapshot.head_sample:
        if len(snapshot.head_sample) >= limit or not snapshot.contiguous_runs:
            return snapshot.head_sample[:limit]
    if not snapshot.contiguous_runs:
        return ()
    collected: list[tuple[int, int]] = []
    for run in snapshot.contiguous_runs:
        for offset, byte_val in enumerate(run.data):
            collected.append((run.start + offset, byte_val))
            if len(collected) >= limit:
                return tuple(collected)
    return tuple(collected)


def _append_segment_narrow(
    lines: list[Text],
    seg: SegmentInfo,
    range_str: str,
    size_str: str,
    width: int,
    styles: Mapping[str, Style],
) -> None:
    """
    Summary:
        Render a 2-line narrow segment row preserving the occupancy bar and an
        unclipped ``!OVL`` marker styled in ``alert`` for conflicting overlaps
        or ``warn`` for identical-only overlaps.

    Args:
        lines (list[Text]): Output list receiving the two rendered lines.
        seg (SegmentInfo): Contiguous segment summary to display.
        range_str (str): Pre-formatted address range text for line 1.
        size_str (str): Pre-formatted byte size label for line 2.
        width (int): Effective display cell width (``>= MIN_DOSSIER_WIDTH``).
        styles (Mapping[str, Style]): Pre-built foreground-only palette styles.

    Returns:
        None: Appends two ``Text(no_wrap=True)`` lines to ``lines``.

    Raises:
        None: Pure in-memory Rich ``Text`` formatting.

    Data Flow:
        - Emit the formatted address span on line 1.
        - Reserve exact space for ``_OVL_BADGE`` when ``seg.has_overlap`` is
          ``True`` so the marker never clips at widths ``20..40``.
        - Style ``_OVL_BADGE`` in ``warn`` when ``seg.has_identical_overlap``
          and not ``seg.has_conflict_overlap``; otherwise style in ``alert``.

    Dependencies:
        Uses:
            - ``_OVL_BADGE``, ``_MAX_BAR_CELLS``, ``_build_bar_parts``
            - ``_append_styled``, ``rich.cells.cell_len``
        Used by:
            - ``_append_segment_rows``

    Example:
        >>> # Internal helper invoked by _append_segment_rows at narrow widths.
        >>> True
        True
    """
    line_a = Text(no_wrap=True)
    _append_styled(line_a, range_str, styles["ink"])
    lines.append(line_a)

    ovl_len = len(_OVL_BADGE) if seg.has_overlap else 0
    avail = max(0, width - ovl_len)
    display_size = size_str
    prefix = "  "
    if cell_len(prefix) + cell_len(display_size) > avail:
        budget = max(1, avail - cell_len(prefix))
        display_size = display_size[:budget]
        bar_width = 0
    else:
        rem = avail - (cell_len(prefix) + cell_len(display_size))
        bar_width = min(_MAX_BAR_CELLS, rem - 1) if rem >= 2 else 0

    filled, empty = _build_bar_parts(seg.occupancy_ratio, bar_width)
    is_identical_only = seg.has_identical_overlap and not seg.has_conflict_overlap
    bar_style = styles["warn"] if seg.has_overlap else styles["source"]
    ovl_style = styles["warn"] if is_identical_only else styles["alert"]

    line_b = Text(no_wrap=True)
    _append_styled(line_b, prefix, styles["dim"])
    _append_styled(line_b, display_size, styles["dim"])
    if bar_width > 0:
        _append_styled(line_b, " ", styles["dim"])
        _append_styled(line_b, filled, bar_style)
        _append_styled(line_b, empty, styles["track"])
    if seg.has_overlap:
        _append_styled(line_b, _OVL_BADGE, ovl_style)
    lines.append(line_b)


def _append_segment_rows(
    lines: list[Text],
    segments: Sequence[SegmentInfo],
    max_segments: int,
    width: int,
    styles: Mapping[str, Style],
) -> None:
    """
    Summary:
        Render the contiguous Segments section with finite-guarded proportional
        bars, narrow-width 2-line folding so ``!OVL`` is never clipped,
        conflict-vs-identical ``!OVL`` styling, and an overflow indicator when
        additional segments exist.

    Args:
        lines (list[Text]): Output list receiving rendered segment lines.
        segments (Sequence[SegmentInfo]): Ordered segments from ``ImageSnapshot``.
        max_segments (int): Clamped maximum number of segments to display.
        width (int): Effective display cell width (``>= MIN_DOSSIER_WIDTH``).
        styles (Mapping[str, Style]): Pre-built palette foreground styles.

    Returns:
        None: Appends lines in place to ``lines``.

    Raises:
        None: Guards non-finite occupancy ratios and adversarial byte counts.

    Data Flow:
        - Skip completely when ``max_segments <= 0`` or ``segments`` is empty.
        - Emit a ``Segments (<count>)`` heading line.
        - Compute uniform hex address width across displayed segments.
        - For widths ``20..43`` (or when wide single-line packing cannot fit an
          unclipped bar and ``!OVL``), fold onto 2 compact lines via
          ``_append_segment_narrow``; otherwise emit 1 aligned line per segment
          with ``!OVL`` styled in ``warn`` for identical-only overlaps and
          ``alert`` for conflicts.
        - Emit ``+<k> more segments`` when ``len(segments) > max_segments``.

    Dependencies:
        Uses:
            - ``_addr_hex_width``, ``_format_addr_range``, ``_format_byte_size``
            - ``_build_bar_parts``, ``_append_segment_narrow``, ``_append_styled``
        Used by:
            - ``render_compact_dossier``

    Example:
        >>> # Internal helper invoked by render_compact_dossier.
        >>> True
        True
    """
    if max_segments <= 0 or not segments:
        return

    heading = Text(no_wrap=True)
    _append_styled(heading, f"Segments ({len(segments)})", styles["dim"])
    lines.append(heading)

    visible = segments[:max_segments]
    max_end = max(
        (seg.end - 1 if seg.end > seg.start else seg.start) for seg in visible
    )
    digits = _addr_hex_width(max_end)

    for seg in visible:
        seg_last = seg.end - 1 if seg.end > seg.start else seg.start
        range_str = _format_addr_range(seg.start, seg_last, digits, width)
        size_str = _format_byte_size(max(0, seg.byte_count))
        ovl_len = len(_OVL_BADGE) if seg.has_overlap else 0

        if width < _NARROW_SEGMENT_BREAKPOINT:
            _append_segment_narrow(lines, seg, range_str, size_str, width, styles)
            continue

        size_col = f"{size_str:>8}" if len(size_str) <= 8 else size_str
        fixed_cells = cell_len(range_str) + 1 + cell_len(size_col) + ovl_len
        rem = width - fixed_cells
        if rem < 2:
            _append_segment_narrow(lines, seg, range_str, size_str, width, styles)
            continue

        bar_width = min(_MAX_BAR_CELLS, rem - 1)
        filled, empty = _build_bar_parts(seg.occupancy_ratio, bar_width)
        is_identical_only = seg.has_identical_overlap and not seg.has_conflict_overlap
        bar_style = styles["warn"] if seg.has_overlap else styles["source"]
        ovl_style = styles["warn"] if is_identical_only else styles["alert"]

        row = Text(no_wrap=True)
        _append_styled(row, range_str, styles["ink"])
        _append_styled(row, " ", styles["dim"])
        _append_styled(row, size_col, styles["dim"])
        _append_styled(row, " ", styles["dim"])
        _append_styled(row, filled, bar_style)
        _append_styled(row, empty, styles["track"])
        if seg.has_overlap:
            _append_styled(row, _OVL_BADGE, ovl_style)
        lines.append(row)

    extra = len(segments) - len(visible)
    if extra > 0:
        more = Text(no_wrap=True)
        _append_styled(more, f"+{extra} more segments", styles["dim"])
        lines.append(more)


def _append_head_sample_rows(
    lines: list[Text],
    head_bytes: Sequence[tuple[int, int]],
    width: int,
    styles: Mapping[str, Style],
) -> None:
    """
    Summary:
        Render the width-responsive Head Sample section keeping both hex bytes
        and printable ASCII preview visible at every display width ``>= 20``.

    Args:
        lines (list[Text]): Output list receiving rendered head-sample lines.
        head_bytes (Sequence[tuple[int, int]]): Leading ``(address, byte)`` pairs.
        width (int): Effective display cell width (``>= MIN_DOSSIER_WIDTH``).
        styles (Mapping[str, Style]): Pre-built palette foreground styles.

    Returns:
        None: Appends lines in place to ``lines``.

    Raises:
        None: Pure in-memory formatting; non-printable bytes render as ``.``.

    Data Flow:
        - Select ``bytes_per_row`` dynamically: ``4`` for ``20..33`` cells,
          ``8`` for ``34..63`` cells, and ``16`` for ``>= 64`` cells.
        - Emit a heading showing the first sampled address.
        - For each row slice, pick the richest address/offset prefix that keeps
          the entire hex column plus separator plus ASCII preview within
          ``width`` display cells.

    Dependencies:
        Uses:
            - ``_addr_hex_width``, ``_append_styled``, ``rich.cells.cell_len``
        Used by:
            - ``render_compact_dossier``

    Example:
        >>> # Internal helper invoked by render_compact_dossier.
        >>> True
        True
    """
    if not head_bytes:
        return

    if width >= 64:
        bytes_per_row = 16
    elif width >= 34:
        bytes_per_row = 8
    else:
        bytes_per_row = 4

    max_addr = max(addr for addr, _val in head_bytes)
    digits = _addr_hex_width(max_addr)
    first_addr = max(0, head_bytes[0][0])

    long_heading = f"Head Sample @ 0x{first_addr:0{digits}X}"
    short_heading = f"Head @ 0x{first_addr:0{digits}X}"
    heading_text = long_heading if cell_len(long_heading) <= width else short_heading
    heading = Text(no_wrap=True)
    _append_styled(heading, heading_text, styles["dim"])
    lines.append(heading)

    hex_col_width = 3 * bytes_per_row - 1
    ascii_col_width = bytes_per_row

    # Choose the richest per-row prefix mode that fits hex + separator + ASCII in width.
    full_prefix_len = digits + 3  # "0x" + digits + " "
    bare_prefix_len = digits + 1  # digits + " "
    if full_prefix_len + hex_col_width + 2 + ascii_col_width <= width:
        prefix_mode = "full"
        sep = "  "
    elif bare_prefix_len + hex_col_width + 2 + ascii_col_width <= width:
        prefix_mode = "bare"
        sep = "  "
    elif 4 + hex_col_width + 1 + ascii_col_width <= width:
        prefix_mode = "offset"
        sep = " "
    else:
        prefix_mode = "none"
        sep = "  " if hex_col_width + 2 + ascii_col_width <= width else " "

    for row_offset in range(0, len(head_bytes), bytes_per_row):
        chunk = head_bytes[row_offset : row_offset + bytes_per_row]
        row_addr = max(0, chunk[0][0])
        if prefix_mode == "full":
            prefix = f"0x{row_addr:0{digits}X} "
        elif prefix_mode == "bare":
            prefix = f"{row_addr:0{digits}X} "
        elif prefix_mode == "offset":
            prefix = f"{row_offset:02X}: "
        else:
            prefix = ""

        masked = [val & 0xFF for _addr, val in chunk]
        hex_part = " ".join(f"{b:02X}" for b in masked)
        if len(chunk) < bytes_per_row:
            hex_part = hex_part.ljust(hex_col_width)
        ascii_part = "".join(
            chr(b) if 0x20 <= b <= 0x7E else "." for b in masked
        )

        row = Text(no_wrap=True)
        _append_styled(row, prefix, styles["dim"])
        _append_styled(row, hex_part, styles["ink"])
        _append_styled(row, sep, styles["dim"])
        _append_styled(row, ascii_part, styles["source"])
        lines.append(row)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def is_supported_image_path(path: object) -> bool:
    """
    Summary:
        Check purely lexically whether ``path`` is a ``Path`` pointing to a
        supported S19 or Intel HEX filename extension with zero filesystem I/O.

    Args:
        path (object): Candidate path object supplied by the host or caller.

    Returns:
        bool: Strict ``bool`` ``True`` when ``path`` is a :class:`Path`,
            contains no embedded NUL byte in ``os.fspath(path)``, and has a
            case-insensitive suffix in ``SUPPORTED_IMAGE_EXTENSIONS``; ``False``
            otherwise.

    Raises:
        None: Any exception raised by a hostile ``Path`` subclass is caught and
            converted into ``False``.

    Data Flow:
        - Reject non-``Path`` inputs immediately (including ``PurePath`` and ``str``).
        - Inspect ``os.fspath(path)`` for embedded NUL bytes (``\\x00``).
        - Extract ``path.suffix``, verify it is non-empty, lowercase it, and
          check membership in ``_SUPPORTED_EXTENSIONS_SET``.

    Dependencies:
        Uses:
            - ``os.fspath``, ``pathlib.Path``, ``SUPPORTED_IMAGE_EXTENSIONS``
        Used by:
            - ``render_dossier_for_path``
            - ``S19FolioPlugin.matches``

    Example:
        >>> is_supported_image_path(Path("ecu.S19"))
        True
        >>> is_supported_image_path(Path("bad\\x00.s19"))
        False
        >>> is_supported_image_path("ecu.s19")
        False
    """
    if not issubclass(type(path), Path):
        return False
    try:
        raw = os.fspath(path)
        if not issubclass(type(raw), str) or "\x00" in str.__str__(raw):
            return False
        suffix = path.suffix
        if not issubclass(type(suffix), str):
            return False
        suffix_str = str.__str__(suffix)
        if not suffix_str:
            return False
        return suffix_str.lower() in _SUPPORTED_EXTENSIONS_SET
    except Exception:
        return False


def resolve_palette(pal: Mapping[str, str] | None = None) -> Mapping[str, str]:
    """
    Summary:
        Resolve an optional host palette mapping into an immutable 12-key
        palette with strict uppercase ``#RRGGBB`` validation and built-in
        fallback defaults.

    Args:
        pal (Mapping[str, str] | None): Optional host theme palette mapping
            (or any non-mapping value, which falls back cleanly to defaults).

    Returns:
        Mapping[str, str]: Read-only ``MappingProxyType`` containing exactly the
            twelve canonical ``PALETTE_KEYS`` mapped to validated uppercase
            ``#RRGGBB`` strings.

    Raises:
        None: Non-mappings, unknown keys, malformed color values, and failing
            mapping lookups degrade safely without mutating the caller input.

    Data Flow:
        - Copy ``DEFAULT_PALETTE`` into a fresh mutable dictionary.
        - If ``pal`` is a ``Mapping``, iterate strictly over the 12 canonical
          ``PALETTE_KEYS`` using non-mutating ``pal.get(key)``.
        - Validate ``isinstance(v, str)`` via ``str.__str__(v)`` against
          ``\\A#[0-9A-Fa-f]{6}\\Z`` and normalize to uppercase.
        - Wrap the final dictionary in ``MappingProxyType``.

    Dependencies:
        Uses:
            - ``PALETTE_KEYS``, ``DEFAULT_PALETTE``, ``_HEX_COLOR_RE``
            - ``types.MappingProxyType``
        Used by:
            - ``render_compact_dossier``
            - ``render_dossier_for_path``

    Example:
        >>> resolved = resolve_palette({"accent": "#1122aa", "warn": "#112233\\n"})
        >>> (resolved["accent"], resolved["warn"] == DEFAULT_PALETTE["warn"], len(resolved))
        ('#1122AA', True, 12)
    """
    resolved: dict[str, str] = dict(DEFAULT_PALETTE)
    if issubclass(type(pal), Mapping):
        for key in PALETTE_KEYS:
            try:
                raw_val = pal.get(key)
            except Exception:
                continue
            if issubclass(type(raw_val), str):
                plain = str.__str__(raw_val)
                if _HEX_COLOR_RE.fullmatch(plain) is not None:
                    resolved[key] = plain.upper()
    return MappingProxyType(resolved)


def compute_snapshot_status_badge(
    snapshot: ImageSnapshot,
) -> tuple[str, str, int, int, int]:
    """
    Summary:
        Compute the truthful primary status badge and derived diagnostic counts
        for a loaded :class:`ImageSnapshot`, shared by both the compact Dossier
        and the interactive inspector screen header.

    Args:
        snapshot (ImageSnapshot): Loaded S19 or Intel HEX firmware snapshot.

    Returns:
        tuple[str, str, int, int, int]: Five-tuple
            ``(status_label, status_role, other_errs, integrity_errs, conflict_count)``
            where ``status_label`` is one of ``"CRC <n> ERR"``, ``"CRC N/A"``,
            ``"IMG ERR"``, or ``"CRC OK"``, and ``status_role`` is one of
            ``"alert"``, ``"dim"``, or ``"ready"``.

    Raises:
        None: Pure arithmetic over non-negative clamped snapshot counts.

    Data Flow:
        - Clamp ``record_count``, ``error_count``, ``checksum_error_count``,
          and ``integrity_notice_count`` to ``>= 0`` and compute
          ``other_errs`` and ``conflict_count``.
        - Evaluate ``has_errors = error_count > 0 or integrity_errs > 0 or conflict_count > 0``.
        - Emit ``CRC <n> ERR`` (``alert``) on checksum errors, ``CRC N/A``
          (``alert`` if ``has_errors`` else ``dim``) on zero-record images,
          ``IMG ERR`` (``alert``) on non-checksum errors or conflicting
          overlaps, and ``CRC OK`` (``ready``) only when zero errors and zero
          conflicting overlaps exist.

    Dependencies:
        Uses:
            - ``ImageSnapshot``
        Used by:
            - ``render_compact_dossier``
            - ``s19_app.folio_plugin.screen._compute_crc_badge``

    Example:
        >>> # Clean snapshot -> ('CRC OK', 'ready', 0, 0, 0)
        >>> callable(compute_snapshot_status_badge)
        True
    """
    record_count = max(0, snapshot.record_count)
    error_count = max(0, snapshot.error_count)
    crc_errs = max(0, snapshot.checksum_error_count)
    integrity_errs = max(0, snapshot.integrity_notice_count)
    other_errs = max(0, error_count - crc_errs - integrity_errs)
    conflict_count = len(snapshot.conflict_overlap_addresses)
    has_errors = error_count > 0 or integrity_errs > 0 or conflict_count > 0

    if crc_errs > 0:
        return (
            f"CRC {crc_errs} ERR",
            "alert",
            other_errs,
            integrity_errs,
            conflict_count,
        )
    if record_count == 0:
        return (
            "CRC N/A",
            "alert" if has_errors else "dim",
            other_errs,
            integrity_errs,
            conflict_count,
        )
    if has_errors:
        return (
            "IMG ERR",
            "alert",
            other_errs,
            integrity_errs,
            conflict_count,
        )
    return ("CRC OK", "ready", other_errs, integrity_errs, conflict_count)


def render_compact_dossier(
    snapshot: ImageSnapshot,
    width: int = 60,
    pal: Mapping[str, str] | None = None,
    *,
    max_segments: int = DEFAULT_DOSSIER_MAX_SEGMENTS,
    max_ascii: int = DEFAULT_DOSSIER_MAX_ASCII,
    max_head_bytes: int = DEFAULT_DOSSIER_HEAD_BYTES,
    max_lines: int = MAX_DOSSIER_LINES,
) -> Text:
    """
    Summary:
        Render an Option A compact, host-themed, width-bounded Rich ``Text``
        Dossier summary for a loaded :class:`ImageSnapshot`.

    Args:
        snapshot (ImageSnapshot): Loaded S19 or Intel HEX firmware snapshot.
        width (int): Target display cell width (strict exact ``int``; clamped
            to ``>= MIN_DOSSIER_WIDTH`` = 20; non-int/bool falls back to 20).
        pal (Mapping[str, str] | None): Optional host palette overrides.
        max_segments (int): Maximum contiguous segments to list (strict exact
            ``int`` clamped to ``0..MAX_DOSSIER_LINES``).
        max_ascii (int): Maximum top printable ASCII strings to list (strict
            exact ``int`` clamped to ``0..MAX_DOSSIER_LINES``).
        max_head_bytes (int): Maximum leading bytes for the Head Sample block
            (strict exact ``int`` clamped to ``0..64``).
        max_lines (int): Maximum emitted lines (strict exact ``int`` clamped to
            ``1..MAX_DOSSIER_LINES`` = 40).

    Returns:
        Text: Rich ``Text(no_wrap=True)`` styled exclusively with foreground
            ``Style(color=...)`` tokens (no ``Style.link``, no ``Style.meta``,
            no markup parsing), at most ``effective_max_lines`` lines, at most
            ``MAX_DOSSIER_SEGMENTS_PER_LINE`` spans per line, and every line
            clipped to ``cell_len <= effective_width`` without right-padding.

    Raises:
        None: Non-finite occupancy ratios, empty images, zero-record error
            images, narrow widths, and hostile text fields are handled safely.

    Data Flow:
        - Validate all exact-integer knobs rejecting ``bool`` and non-ints.
        - Resolve the host palette into foreground-only ``Style(color=...)`` map.
        - Build header badges via ``compute_snapshot_status_badge``: format,
          record count, truthful status (``CRC OK`` in ``ready`` ONLY when zero
          errors and zero conflicting overlaps exist with ``record_count > 0``,
          ``CRC N/A`` on zero-record images, ``CRC <n> ERR`` on checksum
          errors, and ``IMG ERR`` in ``alert`` on non-CRC errors or conflicting
          overlaps).
        - Emit 4-tier diagnostic badges: ``parse err`` and ``ovl conflict`` in
          ``alert``, ``integrity``, ``dup ovl``, and ``warn`` in ``warn``, and
          ``out-of-order`` in ``dim`` (INFO tier).
        - Emit decoded byte count + address span (or ``empty image``), up to
          ``MAX_DOSSIER_ERROR_SAMPLES`` non-empty sanitized error samples (or
          one leading non-empty sanitized warning sample in ``warn`` when zero
          errors and zero conflicting overlaps exist).
        - Append contiguous segments (folding at narrow widths ``20..43`` so
          ``!OVL`` is never clipped, with conflict vs identical-only coloring),
          sanitized top ASCII strings, and the width-responsive Head Sample
          block (4 / 8 / 16 bytes per row).
        - Clip every line to ``effective_width`` display cells and cap total
          lines at ``effective_max_lines``.

    Dependencies:
        Uses:
            - ``resolve_palette``, ``compute_snapshot_status_badge``
            - ``extract_top_ascii``, ``sanitize_query_label``
            - ``_build_styles``, ``_append_badge_lines``, ``_append_segment_rows``
            - ``_collect_head_bytes``, ``_append_head_sample_rows``, ``_finalize_lines``
        Used by:
            - ``render_dossier_for_path``

    Example:
        >>> # Render a compact Dossier bounded to 24 display cells.
        >>> callable(render_compact_dossier)
        True
    """
    effective_width = (
        max(MIN_DOSSIER_WIDTH, width) if type(width) is int else MIN_DOSSIER_WIDTH
    )
    effective_max_lines = (
        max(1, min(MAX_DOSSIER_LINES, max_lines))
        if type(max_lines) is int
        else MAX_DOSSIER_LINES
    )
    effective_max_segments = (
        max(0, min(MAX_DOSSIER_LINES, max_segments))
        if type(max_segments) is int
        else DEFAULT_DOSSIER_MAX_SEGMENTS
    )
    effective_max_ascii = (
        max(0, min(MAX_DOSSIER_LINES, max_ascii))
        if type(max_ascii) is int
        else DEFAULT_DOSSIER_MAX_ASCII
    )
    effective_max_head = (
        max(0, min(_MAX_HEAD_BYTES_CAP, max_head_bytes))
        if type(max_head_bytes) is int
        else DEFAULT_DOSSIER_HEAD_BYTES
    )

    resolved = resolve_palette(pal)
    styles = _build_styles(resolved)
    lines: list[Text] = []

    fmt = sanitize_query_label(str(snapshot.format_name), max_len=8) or "IMG"
    record_count = max(0, snapshot.record_count)
    error_count = max(0, snapshot.error_count)
    ooo_count = max(0, snapshot.out_of_order_count)
    (
        crc_label,
        crc_style,
        other_errs,
        integrity_errs,
        conflict_count,
    ) = compute_snapshot_status_badge(snapshot)
    identical_count = len(snapshot.identical_overlap_addresses)
    other_warnings = max(0, max(0, snapshot.warning_count) - identical_count)

    header_badges: list[tuple[str, str]] = [
        (fmt, "accent"),
        (f"{record_count} rec", "ink"),
        (crc_label, crc_style),
    ]
    _append_badge_lines(lines, header_badges, effective_width, styles)

    diag_badges: list[tuple[str, str]] = []
    if other_errs > 0:
        diag_badges.append((f"{other_errs} parse err", "alert"))
    if conflict_count > 0:
        diag_badges.append((f"{conflict_count} ovl conflict", "alert"))
    if integrity_errs > 0:
        diag_badges.append((f"{integrity_errs} integrity", "warn"))
    if identical_count > 0:
        diag_badges.append((f"{identical_count} dup ovl", "warn"))
    if other_warnings > 0:
        diag_badges.append((f"{other_warnings} warn", "warn"))
    if ooo_count > 0:
        diag_badges.append((f"{ooo_count} out-of-order", "dim"))
    if diag_badges:
        _append_badge_lines(lines, diag_badges, effective_width, styles)

    byte_count = max(0, snapshot.byte_count)
    if (
        byte_count <= 0
        or snapshot.min_addr is None
        or snapshot.max_addr is None
    ):
        empty_style = (
            "warn"
            if (error_count > 0 or integrity_errs > 0 or conflict_count > 0)
            else "dim"
        )
        _append_badge_lines(
            lines,
            [("empty image", empty_style), ("0 B", "dim")],
            effective_width,
            styles,
        )
    else:
        size_label = (
            f"{_format_byte_size(byte_count)} ({byte_count} B)"
            if byte_count >= 1024
            else f"{byte_count} B"
        )
        span_digits = _addr_hex_width(max(snapshot.min_addr, snapshot.max_addr))
        span_label = _format_addr_range(
            snapshot.min_addr,
            snapshot.max_addr,
            span_digits,
            effective_width,
        )
        _append_badge_lines(
            lines,
            [(size_label, "ink"), (span_label, "source")],
            effective_width,
            styles,
        )

    clean_error_samples: list[str] = []
    for raw_sample in snapshot.error_samples:
        cleaned_sample = sanitize_query_label(
            str(raw_sample), max_len=effective_width * 2
        )
        if cleaned_sample:
            clean_error_samples.append(cleaned_sample)
            if len(clean_error_samples) >= MAX_DOSSIER_ERROR_SAMPLES:
                break

    for cleaned_sample in clean_error_samples:
        err_line = Text(no_wrap=True)
        _append_styled(err_line, "! ", styles["alert"])
        _append_styled(err_line, cleaned_sample, styles["alert"])
        lines.append(err_line)

    if (
        not clean_error_samples
        and error_count == 0
        and snapshot.checksum_error_count <= 0
        and integrity_errs == 0
        and conflict_count == 0
    ):
        for raw_warning in snapshot.warning_samples:
            cleaned_warning = sanitize_query_label(
                str(raw_warning), max_len=effective_width * 2
            )
            if cleaned_warning:
                warn_line = Text(no_wrap=True)
                _append_styled(warn_line, "~ ", styles["warn"])
                _append_styled(warn_line, cleaned_warning, styles["warn"])
                lines.append(warn_line)
                break

    if byte_count > 0:
        _append_segment_rows(
            lines,
            snapshot.segments,
            effective_max_segments,
            effective_width,
            styles,
        )

        if effective_max_ascii > 0:
            top_ascii = extract_top_ascii(snapshot, limit=effective_max_ascii)
            if top_ascii:
                ascii_heading = Text(no_wrap=True)
                _append_styled(ascii_heading, "Top ASCII", styles["dim"])
                lines.append(ascii_heading)
                ascii_digits = _addr_hex_width(max(item.address for item in top_ascii))
                for item in top_ascii:
                    clean_text = sanitize_query_label(
                        item.text, max_len=max(effective_width * 2, 64)
                    )
                    if not clean_text:
                        continue
                    row = Text(no_wrap=True)
                    _append_styled(
                        row, f"0x{max(0, item.address):0{ascii_digits}X} ", styles["source"]
                    )
                    _append_styled(row, clean_text, styles["ink"])
                    lines.append(row)

        if effective_max_head > 0:
            head_bytes = _collect_head_bytes(snapshot, effective_max_head)
            _append_head_sample_rows(lines, head_bytes, effective_width, styles)

    return _finalize_lines(lines, effective_width, effective_max_lines, styles["ink"])


def render_dossier_for_path(
    path: Path,
    width: int = 60,
    pal: Mapping[str, str] | None = None,
    *,
    max_file_bytes: int = MAX_DOSSIER_FILE_BYTES,
) -> Text | None:
    """
    Summary:
        Load a supported local S19 or Intel HEX file through the single
        regular-file loader and render a compact Dossier ``Text`` preview, or
        return ``None`` for unsupported paths.

    Args:
        path (Path): Candidate local firmware path.
        width (int): Target display cell width (strict exact ``int`` clamped to
            ``>= MIN_DOSSIER_WIDTH`` = 20).
        pal (Mapping[str, str] | None): Optional host theme palette mapping
            (never mutated).
        max_file_bytes (int): Inclusive fast-triage file size limit in bytes
            (strict exact ``int >= 0``; defaults to ``MAX_DOSSIER_FILE_BYTES``
            = 8 MiB).

    Returns:
        Text | None: ``None`` when ``path`` is not a supported firmware image
            path; otherwise a width-bounded Rich ``Text(no_wrap=True)``
            containing either the Option A compact Dossier, an active-cap
            oversize notice pointing to ``I``, or a sanitized load-error notice.

    Raises:
        None: All path validation, I/O, symlink, FIFO, size-cap, and decode
            errors are returned as sanitized ``Text`` notices without raising.

    Data Flow:
        - Gate purely lexically via ``is_supported_image_path(path)`` returning
          ``None`` with zero filesystem I/O for non-matching or hostile paths.
        - Validate exact-integer ``width`` and ``max_file_bytes`` knobs.
        - Call ``load_image_snapshot(path, max_bytes=effective_max_bytes)`` once
          with zero pre-stat calls in this module.
        - Delegate loaded snapshots directly to ``render_compact_dossier``.
        - On load error, detect oversize strictly via the
          ``"File exceeds size limit ("`` prefix and render an active-cap notice
          mentioning ``press I to inspect``; otherwise render a compact
          sanitized error notice.

    Dependencies:
        Uses:
            - ``is_supported_image_path``, ``load_image_snapshot``
            - ``render_compact_dossier``, ``resolve_palette``
            - ``sanitize_query_label``, ``_format_byte_size``, ``_finalize_lines``
        Used by:
            - ``S19FolioPlugin.render_dossier``

    Example:
        >>> render_dossier_for_path(Path("firmware.bin")) is None
        True
    """
    if not is_supported_image_path(path):
        return None

    effective_width = (
        max(MIN_DOSSIER_WIDTH, width) if type(width) is int else MIN_DOSSIER_WIDTH
    )
    effective_max_bytes = (
        max_file_bytes
        if type(max_file_bytes) is int and max_file_bytes >= 0
        else MAX_DOSSIER_FILE_BYTES
    )

    try:
        res = load_image_snapshot(path, max_bytes=effective_max_bytes)
    except Exception as exc:
        res_snapshot = None
        res_error: str | None = sanitize_query_label(
            f"Failed to load image: {exc}", max_len=effective_width * 4
        )
    else:
        res_snapshot = res.snapshot
        res_error = res.error

    if res_snapshot is not None and res_error is None:
        return render_compact_dossier(res_snapshot, width=effective_width, pal=pal)

    resolved = resolve_palette(pal)
    styles = _build_styles(resolved)
    lines: list[Text] = []

    try:
        suffix = path.suffix.lower()
    except Exception:
        suffix = ""
    fmt = "HEX" if suffix in SUPPORTED_HEX_EXTENSIONS else "S19"

    try:
        raw_name = path.name
        name_text = str.__str__(raw_name) if issubclass(type(raw_name), str) else str(raw_name)
    except Exception:
        name_text = ""
    safe_name = sanitize_query_label(name_text, max_len=effective_width * 2)

    error_text = res_error or "Cannot load image"
    if error_text.startswith(_OVERSIZE_ERROR_PREFIX):
        cap_label = _format_byte_size(effective_max_bytes)
        title = Text(no_wrap=True)
        _append_styled(title, fmt, styles["accent"])
        if safe_name:
            _append_styled(title, " · ", styles["dim"])
            _append_styled(title, safe_name, styles["ink"])
        lines.append(title)

        cap_long = f"Exceeds {cap_label} cap"
        cap_msg = cap_long if cell_len(cap_long) <= effective_width else f">{cap_label}"
        cap_line = Text(no_wrap=True)
        _append_styled(cap_line, cap_msg, styles["warn"])
        lines.append(cap_line)

        skip_line = Text(no_wrap=True)
        _append_styled(skip_line, "Fast preview skipped", styles["dim"])
        lines.append(skip_line)

        hint_line = Text(no_wrap=True)
        _append_styled(hint_line, "press I to inspect", styles["accent"])
        lines.append(hint_line)

        return _finalize_lines(lines, effective_width, MAX_DOSSIER_LINES, styles["ink"])

    head_line = Text(no_wrap=True)
    _append_styled(head_line, fmt, styles["accent"])
    _append_styled(head_line, " · ", styles["dim"])
    _append_styled(head_line, "Load error", styles["alert"])
    lines.append(head_line)

    if safe_name:
        name_line = Text(no_wrap=True)
        _append_styled(name_line, safe_name, styles["dim"])
        lines.append(name_line)

    safe_err = sanitize_query_label(str(error_text), max_len=effective_width * 4)
    if not safe_err:
        safe_err = "Cannot load image"
    for chunk in _wrap_sanitized_text(safe_err, effective_width, max_chunks=4):
        err_line = Text(no_wrap=True)
        _append_styled(err_line, chunk, styles["alert"])
        lines.append(err_line)

    return _finalize_lines(lines, effective_width, MAX_DOSSIER_LINES, styles["ink"])
