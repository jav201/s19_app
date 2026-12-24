from __future__ import annotations

import bisect
from typing import Dict, List, Optional, Tuple

from rich.text import Text

from ..core import S19File, _is_data_record
from ..hexfile import IntelHexFile
from ..range_index import (
    RangeIndex,
    address_in_sorted_ranges as _address_in_sorted_ranges,
    build_sorted_range_index as _build_sorted_range_index,
    range_in_sorted_ranges as _range_in_sorted_ranges,
)
from .format import CYAN, DGRAY, VALUE, FOCUS_HIGHLIGHT_STYLE, MAC_ADDRESS_OVERLAY_STYLE


MAX_HEX_BYTES = 65536
HEX_WIDTH = 16
HEX_WIDTH_COMPACT = 8
HEX_WIDTH_NARROW = 4
HEX_8_MIN_INTERIOR_COLS = 50
HEX_16_MIN_INTERIOR_COLS = 82
FOCUS_CONTEXT_ROWS = 64
MAX_HEX_ROWS = 512
SEARCH_ENCODING = "ascii"


def adaptive_hex_bytes_per_row(interior_width: int) -> int:
    """Select wrap-free hex row stride (`8` below 82 interior cols, `16` at >= 82 or <= 0)."""
    if interior_width <= 0 or interior_width >= HEX_16_MIN_INTERIOR_COLS:
        return HEX_WIDTH
    return HEX_WIDTH_COMPACT


def adaptive_peek_bytes_per_row(interior_width: Optional[int]) -> int:
    """Select wrap-free peek hex row stride (`4`, `8`, or `16`) for narrow/wide peek panes."""
    if type(interior_width) is not int or interior_width <= 0:
        return HEX_WIDTH_COMPACT
    if interior_width < HEX_8_MIN_INTERIOR_COLS:
        return HEX_WIDTH_NARROW
    if interior_width < HEX_16_MIN_INTERIOR_COLS:
        return HEX_WIDTH_COMPACT
    return HEX_WIDTH


def _hex_byte_style(value: int) -> str:
    """
    Summary:
        Classify a hex byte by kind and return the matching palette colour for its
        rendered two-hex-digit cell: ``00``/``FF`` (constant/padding) read as dim
        grey, printable ASCII (``0x20``-``0x7E``) as cyan, and every other byte as
        the bright value colour. This gives the analyst a glanceable read of a hex
        window's byte make-up without changing any character rendered.

    Args:
        value (int): A byte value in ``0..255``.

    Returns:
        str: One of :data:`insight_style.DGRAY` / :data:`insight_style.CYAN` /
        :data:`insight_style.VALUE` — a Rich style string applied to the byte cell.

    Data Flow:
        - Pure comparison over ``value``; no I/O, no markup parsing.
        - Called by ``render_hex_view_text`` for each present byte cell that carries
          no higher-priority search/MAC highlight style.

    Dependencies:
        Uses:
            - insight_style.DGRAY / insight_style.CYAN / insight_style.VALUE
        Used by:
            - render_hex_view_text
    """
    if value in (0x00, 0xFF):
        return DGRAY
    if 0x20 <= value <= 0x7E:
        return CYAN
    return VALUE


def build_mem_map_s19(
    s19: S19File,
    *,
    include_invalid: bool = True,
) -> Dict[int, int]:
    """
    Summary:
        Build a last-writer-wins address-to-byte map from an S19 file where
        checksum-valid bytes always dominate corrupt-checksum bytes.

    Args:
        s19 (S19File): Parsed S19 file (or legacy ``SimpleNamespace(records=...)``
            test double).
        include_invalid (bool): When ``True`` (default), addresses written only
            by invalid-checksum data records are preserved for diagnostic
            display; when ``False``, only checksum-valid bytes are included.

    Returns:
        Dict[int, int]: Mapping from absolute byte address to byte value
            (``0..255``).

    Raises:
        None: Delegates to ``S19File.get_memory_map`` or falls back cleanly on
            minimal record-list stubs.

    Data Flow:
        - Delegate directly to ``s19.get_memory_map(include_invalid=include_invalid)``
          when ``s19`` exposes a callable ``get_memory_map`` method.
        - On legacy stubs lacking ``get_memory_map``, apply checksum-valid data
          records last-writer-wins, snapshot ``valid_addrs``, and when
          ``include_invalid=True`` apply invalid data records last-writer-wins
          only at addresses absent from ``valid_addrs``.

    Dependencies:
        Uses:
            - ``S19File.get_memory_map``
            - ``_is_data_record``
        Used by:
            - ``s19_app.folio_plugin.engine.load_image_snapshot``
            - ``s19_app.tui.app`` and hex-view renderers

    Example:
        >>> from types import SimpleNamespace
        >>> stub = SimpleNamespace(records=[SimpleNamespace(type="S1", address=0x1000, data=[0xAA])])
        >>> build_mem_map_s19(stub)
        {4096: 170}
    """
    get_memory_map = getattr(s19, "get_memory_map", None)
    if callable(get_memory_map):
        return get_memory_map(include_invalid=include_invalid)

    mem_map: Dict[int, int] = {}
    invalid_records = []
    for record in getattr(s19, "records", ()):
        if not _is_data_record(record):
            continue
        if not getattr(record, "valid", True):
            if include_invalid:
                invalid_records.append(record)
            continue
        base = record.address
        for offset, value in enumerate(record.data):
            mem_map[base + offset] = value

    if include_invalid and invalid_records:
        valid_addrs = set(mem_map.keys())
        for record in invalid_records:
            base = record.address
            for offset, value in enumerate(record.data):
                addr = base + offset
                if addr not in valid_addrs:
                    mem_map[addr] = value

    return mem_map


def build_range_validity_s19(
    s19: S19File,
    ranges: List[Tuple[int, int]],
) -> List[bool]:
    """
    Summary:
        Mark each half-open S19 address range as ``False`` if and only if it
        intersects an invalid-checksum byte address using O(log I) binary search.

    Args:
        s19 (S19File): Parsed S19 file (or legacy ``SimpleNamespace(records=...)``
            stub).
        ranges (List[Tuple[int, int]]): Half-open ``(start, end)`` address
            ranges in byte units.

    Returns:
        List[bool]: Per-range validity flags aligned 1:1 with ``ranges``.

    Raises:
        None: Empty or inverted ranges (``end <= start``) evaluate to ``True``.

    Data Flow:
        - Read ``s19.invalid_addresses`` when present; otherwise collect
          addresses from invalid ``S1``/``S2``/``S3`` records.
        - Sort invalid addresses once and test each ``[start, end)`` interval
          via ``bisect.bisect_left``.

    Dependencies:
        Uses:
            - ``bisect.bisect_left``
            - ``_is_data_record``
        Used by:
            - ``s19_app.tui.app`` memory-map and report services

    Example:
        >>> from types import SimpleNamespace
        >>> stub = SimpleNamespace(invalid_addresses={0x1002})
        >>> build_range_validity_s19(stub, [(0x1000, 0x1002), (0x1002, 0x1003)])
        [True, False]
    """
    if hasattr(s19, "invalid_addresses"):
        invalid_addrs = s19.invalid_addresses
    else:
        invalid_addrs = set()
        for record in getattr(s19, "records", ()):
            if _is_data_record(record) and not getattr(record, "valid", True):
                base = record.address
                invalid_addrs.update(range(base, base + len(record.data)))

    invalid_sorted = sorted(invalid_addrs)
    if not invalid_sorted:
        return [True for _ in ranges]

    validity: List[bool] = []
    for start, end in ranges:
        if end <= start:
            validity.append(True)
            continue
        idx = bisect.bisect_left(invalid_sorted, start)
        validity.append(not (idx < len(invalid_sorted) and invalid_sorted[idx] < end))
    return validity


def build_range_validity_hex(
    hex_file: IntelHexFile,
    ranges: List[Tuple[int, int]],
) -> List[bool]:
    """
    Summary:
        Mark only Intel HEX address ranges intersecting invalid-checksum byte
        addresses as ``False`` without blanketing unrelated valid ranges.

    Args:
        hex_file (IntelHexFile): Parsed Intel HEX file (or legacy test double
            exposing ``records`` or ``get_errors``).
        ranges (List[Tuple[int, int]]): Half-open ``(start, end)`` address
            ranges in byte units.

    Returns:
        List[bool]: Per-range validity flags aligned 1:1 with ``ranges``.

    Raises:
        None: Empty or inverted ranges (``end <= start``) evaluate to ``True``.

    Data Flow:
        - Prefer ``hex_file.invalid_addresses`` when present.
        - Otherwise, if ``hex_file.records`` is present, collect addresses from
          invalid type ``0x00`` records using ``resolved_base`` (falling back
          to ``address``).
        - Otherwise fall back to ``[not bool(hex_file.get_errors()) for _ in ranges]``
          for minimal legacy test doubles.
        - Sort invalid addresses once and test each ``[start, end)`` range via
          ``bisect.bisect_left``.

    Dependencies:
        Uses:
            - ``bisect.bisect_left``
        Used by:
            - ``s19_app.tui.app`` memory-map and report services

    Example:
        >>> from types import SimpleNamespace
        >>> stub = SimpleNamespace(get_errors=lambda: [{"error": "bad"}])
        >>> build_range_validity_hex(stub, [(0x1000, 0x1002), (0x2000, 0x2002)])
        [False, False]
    """
    if hasattr(hex_file, "invalid_addresses"):
        invalid_addrs = hex_file.invalid_addresses
    elif hasattr(hex_file, "records"):
        invalid_addrs = set()
        for rec in hex_file.records:
            if (
                getattr(rec, "record_type", None) == 0x00
                and not getattr(rec, "valid", True)
            ):
                base = getattr(rec, "resolved_base", None)
                if base is None:
                    base = rec.address
                invalid_addrs.update(range(base, base + len(rec.data)))
    else:
        has_errors = bool(hex_file.get_errors())
        return [not has_errors for _ in ranges]

    invalid_sorted = sorted(invalid_addrs)
    if not invalid_sorted:
        return [True for _ in ranges]

    validity: List[bool] = []
    for start, end in ranges:
        if end <= start:
            validity.append(True)
            continue
        idx = bisect.bisect_left(invalid_sorted, start)
        validity.append(not (idx < len(invalid_sorted) and invalid_sorted[idx] < end))
    return validity


def build_row_bases(mem_map: Dict[int, int]) -> List[int]:
    """Precompute row base addresses for faster hex rendering."""
    if not mem_map:
        return []
    addresses = sorted(mem_map.keys())
    return sorted({addr - (addr % HEX_WIDTH) for addr in addresses})


def find_string_in_mem(
    mem_map: Dict[int, int],
    query: str,
    start_address: Optional[int] = None,
) -> Optional[int]:
    """Return the first address where the query string appears from a start."""
    if not query:
        return None
    try:
        needle = query.encode(SEARCH_ENCODING)
    except UnicodeEncodeError:
        return None
    needle = needle.lower()
    addresses = sorted(mem_map.keys())
    if not addresses:
        return None

    start = 0
    if start_address is not None:
        for i, addr in enumerate(addresses):
            if addr >= start_address:
                start = i
                break
        else:
            return None

    idx_base = start
    while idx_base < len(addresses):
        run_start = idx_base
        run_end = run_start + 1
        while run_end < len(addresses) and addresses[run_end] == addresses[run_end - 1] + 1:
            run_end += 1
        run_addrs = addresses[run_start:run_end]
        run_bytes = bytes(mem_map[addr] for addr in run_addrs)
        idx = run_bytes.lower().find(needle)
        if idx != -1:
            return run_addrs[0] + idx
        idx_base = run_end
    return None


def hex_row_bases(
    row_bases: List[int],
    row_bases_set: Optional[set[int]] = None,
    extra_addresses: Optional[set[int]] = None,
) -> List[int]:
    """
    Summary:
        Resolve the row anchors a hex view paints: the image's own 16-byte-aligned
        row bases plus any extra row bases (e.g. MAC highlight addresses) spliced in,
        ascending. The input list is returned unchanged — the same object, no copy —
        when nothing is added, keeping the multi-million-row hot path allocation-free.

    Args:
        row_bases (List[int]): Sorted 16-byte-aligned row anchors for the image.
        row_bases_set (Optional[set[int]]): Precomputed ``set(row_bases)`` reused as the
            fast-path membership check so a multi-million-entry set is never rebuilt per
            render.
        extra_addresses (Optional[set[int]]): Additional addresses (e.g. MAC highlights)
            whose row anchors must also be present, even when they fall outside
            ``row_bases``.

    Returns:
        List[int]: ``row_bases`` itself when there is no extra address or every extra row
        is already present; otherwise the sorted union of the existing and extra row
        anchors.

    Data Flow:
        - Empty ``extra_addresses`` short-circuits to ``row_bases`` (no copy).
        - Extra addresses are floored to their row base (``HEX_WIDTH``) and, when any is
          missing from ``existing``, merged and sorted into a new list.

    Dependencies:
        Uses:
            - HEX_WIDTH
        Used by:
            - _collect_hex_rows
            - S19TuiApp._hex_view_rows

    Example:
        >>> hex_row_bases([0x8000, 0x8010, 0x8020], extra_addresses={0x1000})
        [4096, 32768, 32784, 32800]
    """
    extra = extra_addresses or set()
    if not extra:
        # Hot path: no extra bases to splice in, so reuse the pre-sorted row_bases as-is.
        # This avoids rebuilding a set of millions of addresses on every hex-view refresh.
        return row_bases
    extra_bases = {addr - (addr % HEX_WIDTH) for addr in extra}
    # Prefer the caller-provided membership set so multi-million-row images skip the
    # O(n) set(row_bases) rebuild on every hex render.
    existing: set[int] = row_bases_set if row_bases_set is not None else set(row_bases)
    if extra_bases.issubset(existing):
        return row_bases
    return sorted(existing | extra_bases)


def _collect_hex_rows(
    mem_map: Dict[int, int],
    focus_address: Optional[int] = None,
    row_bases: Optional[List[int]] = None,
    extra_addresses: Optional[set[int]] = None,
    max_rows: Optional[int] = None,
    start_row_index: Optional[int] = None,
    row_bases_set: Optional[set[int]] = None,
) -> tuple[List[str], List[Tuple[int, List[Optional[int]]]]]:
    """
    Summary:
        Materialize the hex-view row list for a window around ``focus_address`` while
        reusing precomputed row-base containers so very large images stay responsive.

    Args:
        mem_map (Dict[int, int]): Address-to-byte map backing the render.
        focus_address (Optional[int]): Preferred center address when no explicit start row.
        row_bases (Optional[List[int]]): Sorted 16-byte-aligned row anchors.
        extra_addresses (Optional[set[int]]): Additional addresses (e.g. MAC highlights)
            that must be visible, even when they fall outside ``row_bases``.
        max_rows (Optional[int]): Upper bound on rendered rows (defaults to ``MAX_HEX_ROWS``).
        start_row_index (Optional[int]): Explicit start index into the resolved bases list.
        row_bases_set (Optional[set[int]]): Precomputed ``set(row_bases)`` reused as the
            fast-path membership check so we never rebuild a multi-million-entry set per
            render.

    Returns:
        tuple[List[str], List[Tuple[int, List[Optional[int]]]]]: Header lines plus the
        rendered row data (base address + 16 byte slots).

    Data Flow:
        - Choose the active bases list (skip ``set(...)`` rebuild when ``row_bases_set``
          is supplied and the extra addresses form a subset).
        - Clamp a window around ``focus_address`` / ``start_row_index``.
        - Stream row tuples from ``mem_map`` up to the byte budget.

    Dependencies:
        Used by:
            - ``render_hex_view``
            - ``render_hex_view_text``
    """
    base_row_bases = row_bases if row_bases is not None else build_row_bases(mem_map)
    extra = extra_addresses or set()
    bases: List[int] = hex_row_bases(base_row_bases, row_bases_set, extra)
    if not bases:
        return ["No data available."], []

    lines: List[str] = []
    rows: List[Tuple[int, List[Optional[int]]]] = []

    row_limit = max(1, max_rows) if isinstance(max_rows, int) else MAX_HEX_ROWS
    start_index = 0
    if isinstance(start_row_index, int):
        start_index = max(0, min(start_row_index, max(0, len(bases) - 1)))
    elif focus_address is not None:
        focus_base = focus_address - (focus_address % HEX_WIDTH)
        focus_index = bisect.bisect_left(bases, focus_base)
        if focus_index < len(bases) and bases[focus_index] == focus_base:
            start_index = max(0, focus_index - FOCUS_CONTEXT_ROWS)
        else:
            lines.append(f"... address 0x{focus_address:08X} not present ...")

    if start_index > 0:
        lines.append(f"... showing from 0x{bases[start_index]:08X} (context preserved) ...")

    end_index = min(len(bases), start_index + row_limit)
    if end_index < len(bases):
        lines.append(f"... window limited to {row_limit} rows ...")

    bytes_rendered = 0
    for row_addr in bases[start_index:end_index]:
        row_bytes: List[Optional[int]] = []
        for offset in range(HEX_WIDTH):
            addr = row_addr + offset
            value = mem_map.get(addr)
            if value is not None:
                bytes_rendered += 1
            row_bytes.append(value)
        rows.append((row_addr, row_bytes))
        if bytes_rendered >= MAX_HEX_BYTES:
            lines.append(f"... output truncated at {MAX_HEX_BYTES} bytes ...")
            break

    return lines, rows


def render_hex_view(
    mem_map: Dict[int, int],
    focus_address: Optional[int] = None,
    row_bases: Optional[List[int]] = None,
    extra_addresses: Optional[set[int]] = None,
    max_rows: Optional[int] = None,
    start_row_index: Optional[int] = None,
    row_bases_set: Optional[set[int]] = None,
) -> str:
    """Render a windowed hex+ASCII view for responsive UI."""
    header_lines, rows = _collect_hex_rows(
        mem_map,
        focus_address,
        row_bases,
        extra_addresses,
        max_rows=max_rows,
        start_row_index=start_row_index,
        row_bases_set=row_bases_set,
    )
    if rows == [] and header_lines:
        return "\n".join(header_lines)

    lines = header_lines[:]
    for row_addr, row_bytes in rows:
        hex_part = " ".join(f"{b:02X}" if b is not None else "  " for b in row_bytes)
        ascii_part = "".join(chr(b) if b is not None and 32 <= b <= 126 else "." for b in row_bytes)
        lines.append(f"0x{row_addr:08X}  {hex_part}  |{ascii_part}|")
    return "\n".join(lines)


def render_hex_view_text(
    mem_map: Dict[int, int],
    focus_address: Optional[int],
    row_bases: Optional[List[int]],
    highlight: Optional[Tuple[int, int]],
    mac_highlight_addresses: Optional[set[int]] = None,
    max_rows: Optional[int] = None,
    start_row_index: Optional[int] = None,
    row_bases_set: Optional[set[int]] = None,
    *,
    focus_row_marker_address: Optional[int] = None,
    bytes_per_row: int = HEX_WIDTH,
) -> Text:
    """
    Summary:
        Render a windowed hex+ASCII view as Rich ``Text``, optionally painting the
        search/MAC byte highlights and prepending a plain-text goto focus marker to
        the row that contains ``focus_row_marker_address``.

    Args:
        mem_map (Dict[int, int]): Address-to-byte map backing the render.
        focus_address (Optional[int]): Preferred center address when no explicit start row.
        row_bases (Optional[List[int]]): Sorted 16-byte-aligned row anchors.
        highlight (Optional[Tuple[int, int]]): ``(start, length)`` span painted with
            ``FOCUS_HIGHLIGHT_STYLE`` (yellow search highlight).
        mac_highlight_addresses (Optional[set[int]]): Addresses painted with
            ``MAC_ADDRESS_OVERLAY_STYLE`` (orange MAC overlay).
        max_rows (Optional[int]): Upper bound on rendered rows.
        start_row_index (Optional[int]): Explicit start index into the resolved bases list.
        row_bases_set (Optional[set[int]]): Precomputed ``set(row_bases)`` membership set.
        focus_row_marker_address (Optional[int]): When set, the rendered row whose
            half-open ``[half_addr, half_addr + row_span)`` window contains this address
            is prefixed with ``"> "``; every other row is prefixed with ``"  "`` so the
            address column stays aligned. ``None`` prepends ``"  "`` to every row.
        bytes_per_row (int): Row stride in bytes (``HEX_WIDTH`` = 16 by default, or
            ``HEX_WIDTH_COMPACT`` = 8 for 49-cell compact rows without rebuilding
            ``row_bases``).

    Returns:
        Text: Rich ``Text`` with header lines plus one line per rendered hex row.

    Data Flow:
        - Materialize rows via ``_collect_hex_rows``.
        - For each row, append the 2-cell marker prefix (no ``style=``), then the address,
          the hex byte cells, and the ASCII gutter with their existing highlight styles.
        - Each present hex byte cell that carries no search/MAC highlight is classed by
          kind via ``_hex_byte_style`` (``00``/``FF`` dim, printable-ASCII cyan, else
          bright); the ASCII gutter is left unclassed. Classing only adds ``Text`` spans —
          the ``.plain`` string is unchanged, and the highlight styles keep priority.

    Dependencies:
        Uses:
            - ``_collect_hex_rows``
            - ``_hex_byte_style``
            - ``FOCUS_HIGHLIGHT_STYLE`` / ``MAC_ADDRESS_OVERLAY_STYLE``
        Used by:
            - ``S19TuiApp.update_hex_view`` / ``update_alt_hex_view`` / ``update_mac_hex_view``

    Example:
        >>> text = render_hex_view_text({0x1000: 0x41}, None, [0x1000], None,
        ...                             focus_row_marker_address=0x1000)
        >>> text.plain.splitlines()[0].startswith("> ")
        True
    """
    header_lines, rows = _collect_hex_rows(
        mem_map,
        focus_address,
        row_bases,
        mac_highlight_addresses,
        max_rows=max_rows,
        start_row_index=start_row_index,
        row_bases_set=row_bases_set,
    )
    text = Text()
    for line in header_lines:
        text.append(line + "\n")
    if not rows:
        return text

    highlight_start = highlight[0] if highlight else None
    highlight_end = highlight_start + highlight[1] if highlight else None
    highlight_style = FOCUS_HIGHLIGHT_STYLE
    mac_highlight_style = MAC_ADDRESS_OVERLAY_STYLE
    mac_addresses = mac_highlight_addresses or set()

    chunk_width = (
        bytes_per_row if bytes_per_row in (HEX_WIDTH_NARROW, HEX_WIDTH_COMPACT) else 0
    )
    for row_addr, row_bytes in rows:
        if chunk_width and len(row_bytes) > chunk_width:
            halves: List[Tuple[int, List[Optional[int]]]] = []
            for half_off in range(0, len(row_bytes), chunk_width):
                half_addr = row_addr + half_off
                half_slice = row_bytes[half_off : half_off + chunk_width]
                has_data = any(b is not None for b in half_slice)
                has_marker = (
                    focus_row_marker_address is not None
                    and half_addr <= focus_row_marker_address < half_addr + len(half_slice)
                )
                has_mac = any((half_addr + i) in mac_addresses for i in range(len(half_slice)))
                if has_data or has_marker or has_mac:
                    halves.append((half_addr, half_slice))
            if not halves:
                halves.append((row_addr, row_bytes[:chunk_width]))
        else:
            halves = [(row_addr, row_bytes)]

        for half_addr, half_bytes in halves:
            row_span = len(half_bytes)
            if (
                focus_row_marker_address is not None
                and half_addr <= focus_row_marker_address < half_addr + row_span
            ):
                text.append("> ")
            else:
                text.append("  ")
            text.append(f"0x{half_addr:08X}  ")
            for offset, value in enumerate(half_bytes):
                addr = half_addr + offset
                style = (
                    highlight_style
                    if highlight_start is not None and highlight_start <= addr < highlight_end
                    else mac_highlight_style if addr in mac_addresses else None
                )
                if value is None:
                    text.append("   ")
                else:
                    byte_style = style if style is not None else _hex_byte_style(value)
                    text.append(f"{value:02X} ", style=byte_style)
            text.append(" |")
            for offset, value in enumerate(half_bytes):
                addr = half_addr + offset
                style = (
                    highlight_style
                    if highlight_start is not None and highlight_start <= addr < highlight_end
                    else mac_highlight_style if addr in mac_addresses else None
                )
                if value is None:
                    text.append(" ")
                else:
                    char = chr(value) if 32 <= value <= 126 else "."
                    text.append(char, style=style)
            text.append("|\n")
    return text
