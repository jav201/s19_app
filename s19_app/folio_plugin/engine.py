"""Read-only S19 / Intel HEX inspection engine, A2L indexer, heatmap, and query runner.

This module owns Group B (``engine``) of ``s19_app.folio_plugin``. It wraps
existing ``s19_app`` parsers in read-only, size-bounded, symlink-refusing
loaders without eagerly importing Textual or ``S19TuiApp``.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import deque
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
import errno
from fnmatch import fnmatchcase
import heapq
import os
from pathlib import Path
import re
import stat
from types import MappingProxyType
from typing import Literal

from ..core import S19File, _format_single_overlap_detail
from ..hexfile import IntelHexFile
from ..range_index import RangeIndex, build_sorted_range_index, range_in_sorted_ranges
from ..render.hexview import _hex_byte_style, build_mem_map_s19
from .query import (
    MAX_ADDR_VALUE,
    MAX_GLOB_WILDCARD_SPAN,
    MAX_LABEL_LEN,
    ParsedQueryLine,
    QueryKind,
    QuerySpec,
    sanitize_query_label,
)

ImageFormat = Literal["S19", "HEX"]
RegionStatus = Literal["OK", "GAP", "OVERLAP"]
NearbySourceKind = Literal["addr", "a2l", "hit"]
ByteClass = Literal["gap", "zero", "ff", "ascii", "ctrl", "high"]
RuleStatusCode = Literal["OK", "SYNTAX_ERROR", "NO_A2L", "NO_MATCH", "TRUNCATED"]

SUPPORTED_S19_EXTENSIONS: frozenset[str] = frozenset(
    {".s19", ".s28", ".s37", ".mot", ".srec"}
)
SUPPORTED_HEX_EXTENSIONS: frozenset[str] = frozenset({".hex", ".ihex"})
SUPPORTED_IMAGE_EXTENSIONS: tuple[str, ...] = (
    ".hex",
    ".ihex",
    ".mot",
    ".s19",
    ".s28",
    ".s37",
    ".srec",
)

MAX_IMAGE_FILE_BYTES: int = 33554432  # 32 MiB
MAX_A2L_FILE_BYTES: int = 67108864  # 64 MiB
MAX_HITS_PER_RULE: int = 200
MAX_TOTAL_HITS: int = 1000
MAX_MATCH_BYTES: int = 128
MAX_ASCII_RUN_WINDOW: int = 1024
MAX_A2L_MATCHES_PER_RULE: int = 50
MAX_TOTAL_NEARBY_REGIONS: int = 200
MAX_NEARBY_RADIUS: int = 256
MAX_NEARBY_TARGET_DISPLAY_BYTES: int = 64
DEFAULT_NEARBY_RADIUS: int = 32
MIN_HEATMAP_BINS: int = 8
MAX_HEATMAP_BINS: int = 256
MAX_TOP_ASCII_LEN: int = 64
ADDR_EXCLUSIVE_LIMIT: int = 0x100000000

__all__ = [
    "ImageFormat",
    "RegionStatus",
    "NearbySourceKind",
    "ByteClass",
    "RuleStatusCode",
    "SUPPORTED_S19_EXTENSIONS",
    "SUPPORTED_HEX_EXTENSIONS",
    "SUPPORTED_IMAGE_EXTENSIONS",
    "MAX_IMAGE_FILE_BYTES",
    "MAX_A2L_FILE_BYTES",
    "MAX_HITS_PER_RULE",
    "MAX_TOTAL_HITS",
    "MAX_MATCH_BYTES",
    "MAX_ASCII_RUN_WINDOW",
    "MAX_A2L_MATCHES_PER_RULE",
    "MAX_TOTAL_NEARBY_REGIONS",
    "MAX_NEARBY_RADIUS",
    "MAX_NEARBY_TARGET_DISPLAY_BYTES",
    "DEFAULT_NEARBY_RADIUS",
    "MIN_HEATMAP_BINS",
    "MAX_HEATMAP_BINS",
    "MAX_TOP_ASCII_LEN",
    "ADDR_EXCLUSIVE_LIMIT",
    "ContiguousRun",
    "SegmentInfo",
    "ImageSnapshot",
    "ImageLoadResult",
    "A2LEnrichedTag",
    "A2LIndex",
    "A2LLoadResult",
    "TopAsciiString",
    "SearchHit",
    "HeatmapBin",
    "NearbyByte",
    "NearbyRegion",
    "RuleExecutionSummary",
    "QueryRunResult",
    "load_image_snapshot",
    "load_a2l_index",
    "extract_top_ascii",
    "extract_nearby_region",
    "build_heatmap_bins",
    "run_query_list",
]

_ERROR_SAMPLE_CAP: int = 5
_ERROR_TEXT_MAX_LEN: int = 160
_HEAD_SAMPLE_CAP: int = 16
_HIT_PREVIEW_MAX_LEN: int = 128
_CONTEXT_SNIPPET_RADIUS: int = 12
_A2L_TEXT_MAX_LEN: int = 128
_PRINTABLE_RUN_RE: re.Pattern[bytes] = re.compile(rb"[\x20-\x7e]+")
_LINE_REF_RE: re.Pattern[str] = re.compile(r"\blines?\s+\d+", re.IGNORECASE)
_QUESTION_MARK_BYTE: int = ord("?")
_SPACE_BYTE: int = 0x20


@dataclass(frozen=True, slots=True)
class ContiguousRun:
    """Contiguous slice of decoded flash bytes starting at ``start``."""

    start: int
    data: bytes


@dataclass(frozen=True, slots=True)
class SegmentInfo:
    """Summary metrics for one contiguous half-open memory segment."""

    start: int
    end: int
    byte_count: int
    has_overlap: bool
    overlap_count: int
    occupancy_ratio: float
    has_conflict_overlap: bool = False
    has_identical_overlap: bool = False


@dataclass(frozen=True, slots=True)
class ImageSnapshot:
    """Immutable read-only snapshot of a parsed S19 or Intel HEX image."""

    path: Path
    file_size: int
    format_name: ImageFormat
    record_count: int
    valid_record_count: int
    checksum_error_count: int
    integrity_notice_count: int
    error_count: int
    error_samples: tuple[str, ...]
    out_of_order_count: int
    byte_count: int
    min_addr: int | None
    max_addr: int | None
    ranges: tuple[tuple[int, int], ...]
    segments: tuple[SegmentInfo, ...]
    overlap_addresses: frozenset[int]
    mem_map: Mapping[int, int]
    contiguous_runs: tuple[ContiguousRun, ...]
    head_sample: tuple[tuple[int, int], ...]
    conflict_overlap_addresses: frozenset[int] = frozenset()
    identical_overlap_addresses: frozenset[int] = frozenset()
    warning_count: int = 0
    warning_samples: tuple[str, ...] = ()
    info_count: int = 0


@dataclass(frozen=True, slots=True)
class ImageLoadResult:
    """Structured outcome of :func:`load_image_snapshot`."""

    snapshot: ImageSnapshot | None
    error: str | None


@dataclass(frozen=True, slots=True)
class A2LEnrichedTag:
    """Immutable enriched A2L tag decoded against an :class:`ImageSnapshot`."""

    name: str
    section: str
    address: int | None
    byte_size: int
    decode_type: str
    raw_available: bool
    raw_value: str
    physical_value: str
    unit: str
    conversion_status: str
    value_outside_limits: bool
    overlap_conflict: bool


@dataclass(frozen=True, slots=True)
class A2LIndex:
    """Immutable parsed and enriched index of A2L symbols for an image."""

    path: Path
    file_size: int
    tag_count: int
    parse_errors: tuple[str, ...]
    from_cache: bool
    tags: tuple[A2LEnrichedTag, ...]


@dataclass(frozen=True, slots=True)
class A2LLoadResult:
    """Structured outcome of :func:`load_a2l_index`."""

    index: A2LIndex | None
    error: str | None


@dataclass(frozen=True, slots=True)
class TopAsciiString:
    """One ranked printable ASCII run extracted from an image snapshot."""

    address: int
    text: str
    length: int


@dataclass(frozen=True, slots=True)
class SearchHit:
    """Single bounded search match emitted by :func:`run_query_list`."""

    rule_line: int
    kind: QueryKind
    label: str
    address: int
    length: int
    matched_bytes: bytes
    matched_text: str
    context_ascii: str
    has_overlap: bool


@dataclass(frozen=True, slots=True)
class HeatmapBin:
    """One proportional address bin in the Flash Heatmap."""

    index: int
    start_addr: int
    end_addr: int
    byte_count: int
    density: float
    hit_count: int
    pin_count: int
    has_overlap: bool


@dataclass(frozen=True, slots=True)
class NearbyByte:
    """Single byte cell inside a :class:`NearbyRegion` window."""

    address: int
    value: int | None
    is_target: bool
    is_overlap: bool
    byte_style: str
    byte_class: ByteClass


@dataclass(frozen=True, slots=True)
class NearbyRegion:
    """Aligned hex/ASCII context card around a target address or A2L symbol."""

    rule_line: int
    source_kind: NearbySourceKind
    label: str
    target_addr: int
    target_len: int
    window_start: int
    window_end: int
    radius: int
    status: RegionStatus
    cells: tuple[NearbyByte, ...]
    a2l_symbol: A2LEnrichedTag | None = None


@dataclass(frozen=True, slots=True)
class RuleExecutionSummary:
    """Per-line execution summary and diagnostic emitted by :func:`run_query_list`."""

    line_number: int
    kind: QueryKind | None
    raw_line: str
    label: str
    hit_count: int
    region_count: int
    truncated: bool
    status_code: RuleStatusCode
    diagnostic: str | None


@dataclass(frozen=True, slots=True)
class QueryRunResult:
    """Immutable aggregate outcome of running a :class:`QuerySpec` on an image."""

    query_spec: QuerySpec
    hits: tuple[SearchHit, ...]
    nearby_regions: tuple[NearbyRegion, ...]
    heatmap_bins: tuple[HeatmapBin, ...]
    pinned_addresses: tuple[int, ...]
    rule_summaries: tuple[RuleExecutionSummary, ...]
    total_hits: int
    truncated: bool
    regions_truncated: bool


@dataclass(frozen=True, slots=True)
class _PrintableRun:
    """Internal slice locating one printable ASCII run inside a contiguous run."""

    run: ContiguousRun
    offset: int
    raw: bytes
    lower: bytes


# ---------------------------------------------------------------------------
# Private safe-file and identity helpers
# ---------------------------------------------------------------------------


def _file_identity(st: os.stat_result) -> tuple[int, int, int, int]:
    """Return the ``(dev, ino, size, mtime_ns)`` identity tuple for a stat result."""
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _open_regular_file_checked(
    path: Path,
    max_bytes: int,
) -> tuple[Path | None, int | None, os.stat_result | None, Path | None, str | None]:
    """
    Summary:
        Open ``path`` safely as a size-bounded regular file without following
        symlinks or blocking on FIFOs.

    Args:
        path (Path): Target file path to inspect and open read-only.
        max_bytes (int): Inclusive maximum allowed file size in bytes.

    Returns:
        tuple[Path | None, int | None, os.stat_result | None, Path | None, str | None]:
            ``(coerced_path, fd, fstat_result, read_path, error)``. On failure,
            ``fd`` is ``None`` and ``error`` holds a sanitized message.

    Raises:
        None: All path and OS errors are returned in the error slot.

    Data Flow:
        - Coerce ``path`` to :class:`Path` and validate ``max_bytes``.
        - ``os.lstat`` the path to reject missing targets, symlinks, non-regular
          files (FIFOs/directories/devices), and oversized files before opening.
        - Open with ``O_RDONLY | O_NONBLOCK | O_NOFOLLOW`` and confirm regular
          file type, inode identity, and size via ``os.fstat``.
        - Select ``/proc/self/fd/{fd}`` when available on Linux, otherwise the
          original path while holding ``fd`` open for post-parse identity checks.

    Dependencies:
        Uses:
            - ``os.lstat``, ``os.open``, ``os.fstat``, ``sanitize_query_label``
        Used by:
            - ``load_image_snapshot``
            - ``load_a2l_index``
    """
    try:
        target = path if isinstance(path, Path) else Path(path)
    except (TypeError, ValueError) as exc:
        return (
            None,
            None,
            None,
            None,
            sanitize_query_label(f"Invalid path: {exc}", max_len=_ERROR_TEXT_MAX_LEN),
        )

    if max_bytes < 0:
        return None, None, None, None, "Invalid max_bytes limit"

    try:
        lst = os.lstat(target)
    except FileNotFoundError:
        return (
            None,
            None,
            None,
            None,
            sanitize_query_label(f"File not found: {target.name}", max_len=_ERROR_TEXT_MAX_LEN),
        )
    except PermissionError:
        return (
            None,
            None,
            None,
            None,
            sanitize_query_label(f"Permission denied: {target.name}", max_len=_ERROR_TEXT_MAX_LEN),
        )
    except (OSError, ValueError) as exc:
        return (
            None,
            None,
            None,
            None,
            sanitize_query_label(f"Cannot inspect file: {exc}", max_len=_ERROR_TEXT_MAX_LEN),
        )

    if stat.S_ISLNK(lst.st_mode):
        return (
            None,
            None,
            None,
            None,
            sanitize_query_label(f"Refused symlink: {target.name}", max_len=_ERROR_TEXT_MAX_LEN),
        )
    if not stat.S_ISREG(lst.st_mode):
        return (
            None,
            None,
            None,
            None,
            sanitize_query_label(f"Not a regular file: {target.name}", max_len=_ERROR_TEXT_MAX_LEN),
        )
    if lst.st_size > max_bytes:
        return (
            None,
            None,
            None,
            None,
            sanitize_query_label(
                f"File exceeds size limit ({lst.st_size} > {max_bytes} bytes)",
                max_len=_ERROR_TEXT_MAX_LEN,
            ),
        )

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        fd = os.open(target, flags)
    except (OSError, ValueError) as exc:
        if isinstance(exc, OSError) and exc.errno in {errno.ELOOP, getattr(errno, "EMLINK", -1)}:
            return (
                None,
                None,
                None,
                None,
                sanitize_query_label(f"Refused symlink: {target.name}", max_len=_ERROR_TEXT_MAX_LEN),
            )
        return (
            None,
            None,
            None,
            None,
            sanitize_query_label(f"Cannot open file: {exc}", max_len=_ERROR_TEXT_MAX_LEN),
        )

    try:
        fst = os.fstat(fd)
    except OSError as exc:
        os.close(fd)
        return (
            None,
            None,
            None,
            None,
            sanitize_query_label(f"Cannot stat open file: {exc}", max_len=_ERROR_TEXT_MAX_LEN),
        )

    if not stat.S_ISREG(fst.st_mode):
        os.close(fd)
        return (
            None,
            None,
            None,
            None,
            sanitize_query_label(f"Not a regular file: {target.name}", max_len=_ERROR_TEXT_MAX_LEN),
        )
    if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
        os.close(fd)
        return None, None, None, None, "File changed during open"
    if fst.st_size < 0 or fst.st_size > max_bytes:
        os.close(fd)
        return (
            None,
            None,
            None,
            None,
            sanitize_query_label(
                f"File exceeds size limit ({fst.st_size} > {max_bytes} bytes)",
                max_len=_ERROR_TEXT_MAX_LEN,
            ),
        )

    proc_fd_path = Path(f"/proc/self/fd/{fd}")
    read_path = proc_fd_path if proc_fd_path.exists() else target
    return target, fd, fst, read_path, None


def _verify_regular_file_identity(
    path: Path,
    fd: int,
    initial_stat: os.stat_result,
) -> str | None:
    """Confirm that neither the open descriptor nor the path identity changed during load."""
    expected = _file_identity(initial_stat)
    try:
        post_fst = os.fstat(fd)
    except OSError as exc:
        return sanitize_query_label(
            f"File identity check failed: {exc}", max_len=_ERROR_TEXT_MAX_LEN
        )
    if not stat.S_ISREG(post_fst.st_mode) or _file_identity(post_fst) != expected:
        return "File changed during load"

    try:
        post_lst = os.lstat(path)
    except OSError:
        return "File changed during load"
    if stat.S_ISLNK(post_lst.st_mode) or not stat.S_ISREG(post_lst.st_mode):
        return "File changed during load"
    if _file_identity(post_lst) != expected:
        return "File changed during load"
    return None


# ---------------------------------------------------------------------------
# Private image snapshot helpers
# ---------------------------------------------------------------------------


def _is_checksum_error(err: Mapping[str, object]) -> bool:
    """Return True for both HEX (``segment='checksum'``) and S19 (``segment='validation'``) checksum errors."""
    segment = str(err.get("segment") or "").lower()
    if segment == "checksum":
        return True
    if segment == "validation":
        return "checksum" in str(err.get("error") or "").lower()
    return False


def _format_error_samples(errors: Sequence[Mapping[str, object]]) -> tuple[str, ...]:
    """Build up to five sanitized single-line error summaries from loader error dicts."""
    samples: list[str] = []
    for err in errors[:_ERROR_SAMPLE_CAP]:
        line_no = err.get("line_number")
        message = str(err.get("error") or "")
        if line_no is not None:
            raw = f"L{line_no}: {message}"
        else:
            raw = message
        cleaned = sanitize_query_label(raw, max_len=_ERROR_TEXT_MAX_LEN)
        if cleaned:
            samples.append(cleaned)
    return tuple(samples)


def _format_warning_samples(
    warnings: Sequence[Mapping[str, object]],
) -> tuple[str, ...]:
    """
    Summary:
        Build up to ``_ERROR_SAMPLE_CAP`` (5) sanitized single-line ASD-STE100
        warning summaries from core loader warning dictionaries.

    Args:
        warnings (Sequence[Mapping[str, object]]): Ordered warning entries
            carrying ``message`` (or ``error``) and optional ``line_number``.

    Returns:
        tuple[str, ...]: Up to five non-empty sanitized warning summaries,
            each bounded to ``_ERROR_TEXT_MAX_LEN`` characters.

    Raises:
        None: Non-string fields and hostile escape sequences are sanitized
            without raising.

    Data Flow:
        - Sanitize each warning message via ``sanitize_query_label`` and drop
          entries that become empty after sanitization.
        - Prefix ``L<line_number>: `` only when ``line_number`` is present and
          the message does not already cite a line number (matching
          ``r"\\blines?\\s+\\d+"`` case-insensitively).
        - Stop once ``_ERROR_SAMPLE_CAP`` non-empty summaries are collected.

    Dependencies:
        Uses:
            - ``sanitize_query_label``, ``_LINE_REF_RE``
            - ``_ERROR_SAMPLE_CAP``, ``_ERROR_TEXT_MAX_LEN``
        Used by:
            - ``load_image_snapshot``

    Example:
        >>> _format_warning_samples([{"line_number": 2, "message": "Wrap at line 2."}])
        ('Wrap at line 2.',)
    """
    samples: list[str] = []
    for warn in warnings:
        message = str(warn.get("message") or warn.get("error") or "")
        clean_msg = sanitize_query_label(message, max_len=_ERROR_TEXT_MAX_LEN)
        if not clean_msg:
            continue
        line_no = warn.get("line_number")
        if line_no is not None and _LINE_REF_RE.search(clean_msg) is None:
            cleaned = sanitize_query_label(
                f"L{line_no}: {clean_msg}",
                max_len=_ERROR_TEXT_MAX_LEN,
            )
        else:
            cleaned = clean_msg
        if cleaned:
            samples.append(cleaned)
            if len(samples) >= _ERROR_SAMPLE_CAP:
                break
    return tuple(samples)


def _format_bounded_overlap_samples(
    loader: S19File | IntelHexFile,
    sorted_addrs: Sequence[int],
    *,
    kind: Literal["conflict", "identical"],
    limit: int,
    conflict_code: str,
    identical_code: str,
) -> list[str]:
    """
    Summary:
        Format at most ``limit`` sanitized overlap detail summaries in O(limit)
        time without materializing full overlap detail lists on large images.

    Args:
        loader (S19File | IntelHexFile): Parsed core image loader.
        sorted_addrs (Sequence[int]): Sorted target overlap addresses for
            ``kind``.
        kind (Literal["conflict", "identical"]): Overlap severity tier to format.
        limit (int): Maximum number of non-empty samples to return.
        conflict_code (str): Canonical conflict overlap code.
        identical_code (str): Canonical identical overlap code.

    Returns:
        list[str]: Up to ``limit`` sanitized single-line overlap messages.

    Raises:
        None: Missing state entries are skipped cleanly.

    Data Flow:
        - Prefer ``loader._overlap_state`` and format only the first ``limit``
          addresses directly via ``_format_single_overlap_detail``.
        - Fall back to ``loader.get_overlap_details()`` only if
          ``_overlap_state`` is absent on a synthetic loader.

    Dependencies:
        Uses:
            - ``_format_single_overlap_detail``, ``sanitize_query_label``
            - ``_ERROR_TEXT_MAX_LEN``
        Used by:
            - ``load_image_snapshot``
    """
    if limit <= 0 or not sorted_addrs:
        return []
    samples: list[str] = []
    overlap_state = getattr(loader, "_overlap_state", None)
    if isinstance(overlap_state, Mapping):
        for addr in sorted_addrs:
            entry = overlap_state.get(addr)
            if entry is None:
                continue
            detail = _format_single_overlap_detail(
                addr,
                entry,
                conflict_code=conflict_code,
                identical_code=identical_code,
            )
            cleaned = sanitize_query_label(
                str(detail.get("message") or ""),
                max_len=_ERROR_TEXT_MAX_LEN,
            )
            if cleaned:
                samples.append(cleaned)
                if len(samples) >= limit:
                    break
        return samples

    for detail in loader.get_overlap_details():
        if detail.get("kind") != kind:
            continue
        cleaned = sanitize_query_label(
            str(detail.get("message") or ""),
            max_len=_ERROR_TEXT_MAX_LEN,
        )
        if cleaned:
            samples.append(cleaned)
            if len(samples) >= limit:
                break
    return samples


def _build_runs_and_ranges(
    raw_mem_map: Mapping[int, int],
) -> tuple[
    int | None,
    int | None,
    tuple[tuple[int, int], ...],
    tuple[ContiguousRun, ...],
    tuple[tuple[int, int], ...],
]:
    """Derive sorted ranges, contiguous byte buffers, bounds, and head sample in one pass."""
    if not raw_mem_map:
        return None, None, (), (), ()

    sorted_addrs = sorted(raw_mem_map.keys())
    min_addr = sorted_addrs[0]
    max_addr = sorted_addrs[-1]
    head_sample = tuple(
        (addr, raw_mem_map[addr]) for addr in sorted_addrs[:_HEAD_SAMPLE_CAP]
    )

    ranges_list: list[tuple[int, int]] = []
    runs_list: list[ContiguousRun] = []
    run_start = sorted_addrs[0]
    prev = sorted_addrs[0]
    buf = bytearray((raw_mem_map[run_start],))

    for addr in sorted_addrs[1:]:
        if addr == prev + 1:
            buf.append(raw_mem_map[addr])
            prev = addr
        else:
            ranges_list.append((run_start, prev + 1))
            runs_list.append(ContiguousRun(start=run_start, data=bytes(buf)))
            run_start = addr
            prev = addr
            buf = bytearray((raw_mem_map[addr],))

    ranges_list.append((run_start, prev + 1))
    runs_list.append(ContiguousRun(start=run_start, data=bytes(buf)))
    return min_addr, max_addr, tuple(ranges_list), tuple(runs_list), head_sample


def _build_segments(
    ranges: Sequence[tuple[int, int]],
    total_bytes: int,
    sorted_overlaps: Sequence[int],
    sorted_conflicts: Sequence[int] = (),
    sorted_identical: Sequence[int] = (),
) -> tuple[SegmentInfo, ...]:
    """
    Summary:
        Summarize contiguous half-open memory ranges with overlap counts,
        occupancy ratios, conflict-overlap flags, identical-only flags, and the
        union ``has_overlap`` indicator.

    Args:
        ranges (Sequence[tuple[int, int]]): Sorted contiguous half-open
            ``(start, end)`` byte intervals.
        total_bytes (int): Total decoded byte count across all segments.
        sorted_overlaps (Sequence[int]): Sorted union of overlapped byte
            addresses.
        sorted_conflicts (Sequence[int]): Optional sorted addresses with
            conflicting valid byte overwrites.
        sorted_identical (Sequence[int]): Optional sorted addresses with
            identical-only valid byte overwrites.

    Returns:
        tuple[SegmentInfo, ...]: Immutable per-segment summaries aligned 1:1
            with ``ranges``.

    Raises:
        None: Pure binary-search aggregation over sorted integer sequences.

    Data Flow:
        - Count addresses in ``sorted_overlaps`` within ``[start, end)`` via
          ``bisect_left``.
        - Detect conflict and identical overlaps in ``[start, end)`` via
          ``_has_overlap_in_span`` (``bisect_left``).
        - Set ``has_overlap`` to the union
          ``overlap_count > 0 or has_conflict_overlap or has_identical_overlap``.

    Dependencies:
        Uses:
            - ``bisect.bisect_left``, ``_has_overlap_in_span``, ``SegmentInfo``
        Used by:
            - ``load_image_snapshot``

    Example:
        >>> segs = _build_segments([(0x1000, 0x1010)], 16, [0x1004], [0x1004])
        >>> (segs[0].has_overlap, segs[0].has_conflict_overlap, segs[0].has_identical_overlap)
        (True, True, False)
    """
    segments: list[SegmentInfo] = []
    for start, end in ranges:
        seg_bytes = end - start
        lo = bisect_left(sorted_overlaps, start)
        hi = bisect_left(sorted_overlaps, end)
        overlap_count = max(0, hi - lo)
        has_conflict_overlap = _has_overlap_in_span(sorted_conflicts, start, end)
        has_identical_overlap = _has_overlap_in_span(sorted_identical, start, end)
        has_overlap = (
            overlap_count > 0 or has_conflict_overlap or has_identical_overlap
        )
        occupancy_ratio = (seg_bytes / total_bytes) if total_bytes > 0 else 0.0
        segments.append(
            SegmentInfo(
                start=start,
                end=end,
                byte_count=seg_bytes,
                has_overlap=has_overlap,
                overlap_count=overlap_count,
                occupancy_ratio=occupancy_ratio,
                has_conflict_overlap=has_conflict_overlap,
                has_identical_overlap=has_identical_overlap,
            )
        )
    return tuple(segments)


def _has_overlap_in_span(
    sorted_overlaps: Sequence[int],
    start: int,
    end: int,
) -> bool:
    """Return True if any address in ``sorted_overlaps`` lies in half-open ``[start, end)``."""
    if not sorted_overlaps or end <= start:
        return False
    idx = bisect_left(sorted_overlaps, start)
    return idx < len(sorted_overlaps) and sorted_overlaps[idx] < end


def _classify_byte_class(value: int | None) -> ByteClass:
    """Map an optional byte value to its theme-neutral :data:`ByteClass`."""
    if value is None:
        return "gap"
    if value == 0x00:
        return "zero"
    if value == 0xFF:
        return "ff"
    if 0x20 <= value <= 0x7E:
        return "ascii"
    if value < 0x20 or value == 0x7F:
        return "ctrl"
    return "high"


# ---------------------------------------------------------------------------
# Public API — Loaders
# ---------------------------------------------------------------------------


def load_image_snapshot(
    path: Path,
    max_bytes: int = MAX_IMAGE_FILE_BYTES,
) -> ImageLoadResult:
    """
    Summary:
        Load a Motorola S19 or Intel HEX firmware image read-only into an
        immutable :class:`ImageSnapshot` with safety and integrity metrics.

    Args:
        path (Path): Path to an S19-family or Intel HEX firmware file.
        max_bytes (int): Maximum allowed file size in bytes (defaults to
            ``MAX_IMAGE_FILE_BYTES`` = 32 MiB).

    Returns:
        ImageLoadResult: Populated ``snapshot`` with ``error=None`` on success,
            or ``snapshot=None`` with a sanitized structured ``error`` string.

    Raises:
        None: All I/O, symlink, size-cap, extension, identity, and decode
            errors are returned inside :class:`ImageLoadResult`.

    Data Flow:
        - Open ``path`` with ``O_RDONLY | O_NONBLOCK | O_NOFOLLOW``, rejecting
          missing files, symlinks, FIFOs/non-regular files, and oversized files.
        - Validate the file extension against ``SUPPORTED_S19_EXTENSIONS`` or
          ``SUPPORTED_HEX_EXTENSIONS`` (case-insensitive).
        - Parse via ``S19File`` or ``IntelHexFile`` (using ``/proc/self/fd``
          when available) and verify post-parse file identity.
        - Reject binary non-UTF-8 files having zero parsed records with a
          structured load error.
        - Consume core validated memory, conflict vs identical overlap sets,
          out-of-order counts, warning/info counts, and O(cap) bounded error
          and warning samples without duplicated record replay.
        - Build a read-only ``MappingProxyType`` memory map, contiguous byte
          runs, conflict/identical segment flags, and head sample in one pass.

    Dependencies:
        Uses:
            - ``_open_regular_file_checked``, ``_verify_regular_file_identity``
            - ``S19File``, ``IntelHexFile``, ``build_mem_map_s19``
            - ``_format_error_samples``, ``_format_warning_samples``
            - ``_format_bounded_overlap_samples``
            - ``_build_runs_and_ranges``, ``_build_segments``
            - ``sanitize_query_label``
        Used by:
            - ``s19_app.folio_plugin.dossier``
            - ``s19_app.folio_plugin.screen``

    Example:
        >>> res = load_image_snapshot(Path("firmware.s19"))
        >>> res.error is None and res.snapshot.format_name == "S19"
        True
    """
    target, fd, fst, read_path, open_err = _open_regular_file_checked(path, max_bytes)
    if open_err is not None or target is None or fd is None or fst is None or read_path is None:
        return ImageLoadResult(snapshot=None, error=open_err or "Cannot open image file")

    try:
        suffix = target.suffix.lower()
        if suffix in SUPPORTED_S19_EXTENSIONS:
            format_name: ImageFormat = "S19"
        elif suffix in SUPPORTED_HEX_EXTENSIONS:
            format_name = "HEX"
        else:
            return ImageLoadResult(
                snapshot=None,
                error=sanitize_query_label(
                    f"Unsupported image extension: {suffix or '(none)'}",
                    max_len=_ERROR_TEXT_MAX_LEN,
                ),
            )

        try:
            loader: S19File | IntelHexFile
            if format_name == "S19":
                loader = S19File(str(read_path))
                identity_err = _verify_regular_file_identity(target, fd, fst)
                if identity_err is not None:
                    return ImageLoadResult(snapshot=None, error=identity_err)
                conflict_code = "S19_OVERLAP_CONFLICT"
                identical_code = "S19_OVERLAP_IDENTICAL"
            else:
                loader = IntelHexFile(str(read_path))
                identity_err = _verify_regular_file_identity(target, fd, fst)
                if identity_err is not None:
                    return ImageLoadResult(snapshot=None, error=identity_err)
                conflict_code = "HEX_OVERLAP_CONFLICT"
                identical_code = "HEX_OVERLAP_IDENTICAL"
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            return ImageLoadResult(
                snapshot=None,
                error=sanitize_query_label(
                    f"Failed to load {format_name} image: {exc}",
                    max_len=_ERROR_TEXT_MAX_LEN,
                ),
            )
    finally:
        os.close(fd)

    all_errors = loader.get_errors()
    if len(loader.records) == 0 and any(
        str(err.get("segment") or "").lower() == "format"
        and str(err.get("error") or "").startswith("Invalid UTF-8")
        for err in all_errors
    ):
        return ImageLoadResult(
            snapshot=None,
            error=sanitize_query_label(
                f"Failed to load {format_name} image: Invalid UTF-8",
                max_len=_ERROR_TEXT_MAX_LEN,
            ),
        )

    error_tier = [
        err for err in all_errors if err.get("severity", "error") == "error"
    ]
    record_count = len(loader.records)
    valid_record_count = sum(1 for r in loader.records if r.valid)
    conflict_addrs_sorted = sorted(loader.get_conflict_overlap_addresses())
    identical_addrs_sorted = sorted(loader.get_identical_overlap_addresses())
    conflict_overlap_addresses = frozenset(conflict_addrs_sorted)
    identical_overlap_addresses = frozenset(identical_addrs_sorted)
    overlap_addresses = conflict_overlap_addresses | identical_overlap_addresses
    out_of_order_count = len(loader.get_out_of_order_records())

    if isinstance(loader, S19File):
        raw_mem_map = build_mem_map_s19(loader, include_invalid=False)
    else:
        raw_mem_map = loader.get_validated_memory_map()

    base_warnings = list(getattr(loader, "warnings", ()))
    warning_count = len(base_warnings) + len(identical_overlap_addresses)
    info_count = len(getattr(loader, "info_notices", ())) + out_of_order_count

    checksum_error_count = sum(1 for err in error_tier if _is_checksum_error(err))
    integrity_notice_count = sum(
        1 for err in error_tier if str(err.get("segment") or "") == "integrity"
    )

    error_samples_list = list(_format_error_samples(error_tier))
    if len(error_samples_list) < _ERROR_SAMPLE_CAP and conflict_addrs_sorted:
        error_samples_list.extend(
            _format_bounded_overlap_samples(
                loader,
                conflict_addrs_sorted,
                kind="conflict",
                limit=_ERROR_SAMPLE_CAP - len(error_samples_list),
                conflict_code=conflict_code,
                identical_code=identical_code,
            )
        )
    error_samples = tuple(error_samples_list)

    warning_samples_list = list(_format_warning_samples(base_warnings))
    if len(warning_samples_list) < _ERROR_SAMPLE_CAP and identical_addrs_sorted:
        warning_samples_list.extend(
            _format_bounded_overlap_samples(
                loader,
                identical_addrs_sorted,
                kind="identical",
                limit=_ERROR_SAMPLE_CAP - len(warning_samples_list),
                conflict_code=conflict_code,
                identical_code=identical_code,
            )
        )
    warning_samples = tuple(warning_samples_list)

    min_addr, max_addr, ranges, contiguous_runs, head_sample = _build_runs_and_ranges(
        raw_mem_map
    )
    byte_count = len(raw_mem_map)
    sorted_overlaps = sorted(overlap_addresses)
    segments = _build_segments(
        ranges,
        byte_count,
        sorted_overlaps,
        conflict_addrs_sorted,
        identical_addrs_sorted,
    )

    snapshot = ImageSnapshot(
        path=target,
        file_size=fst.st_size,
        format_name=format_name,
        record_count=record_count,
        valid_record_count=valid_record_count,
        checksum_error_count=checksum_error_count,
        integrity_notice_count=integrity_notice_count,
        error_count=len(error_tier),
        error_samples=error_samples,
        out_of_order_count=out_of_order_count,
        byte_count=byte_count,
        min_addr=min_addr,
        max_addr=max_addr,
        ranges=ranges,
        segments=segments,
        overlap_addresses=overlap_addresses,
        mem_map=MappingProxyType(raw_mem_map),
        contiguous_runs=contiguous_runs,
        head_sample=head_sample,
        conflict_overlap_addresses=conflict_overlap_addresses,
        identical_overlap_addresses=identical_overlap_addresses,
        warning_count=warning_count,
        warning_samples=warning_samples,
        info_count=info_count,
    )
    return ImageLoadResult(snapshot=snapshot, error=None)


def load_a2l_index(
    a2l_path: Path,
    snapshot: ImageSnapshot,
    max_bytes: int = MAX_A2L_FILE_BYTES,
) -> A2LLoadResult:
    """
    Summary:
        Load an ASAP2 ``.a2l`` file read-only, check the disk A2L cache without
        writing, enrich symbols against ``snapshot.mem_map``, and compute true
        overlap conflicts against ``snapshot.conflict_overlap_addresses``.

    Args:
        a2l_path (Path): Path to the ``.a2l`` description file.
        snapshot (ImageSnapshot): Firmware image snapshot used for raw/physical
            decoding and overlap conflict detection.
        max_bytes (int): Maximum allowed A2L file size in bytes (defaults to
            ``MAX_A2L_FILE_BYTES`` = 64 MiB).

    Returns:
        A2LLoadResult: Populated ``index`` with ``error=None`` on success, or
            ``index=None`` with a sanitized structured ``error`` string.

    Raises:
        None: All I/O, symlink, size-cap, cache, identity, and parse errors are
            handled cleanly without raising.

    Data Flow:
        - Open ``a2l_path`` safely with ``O_RDONLY | O_NONBLOCK | O_NOFOLLOW``
          and enforce ``max_bytes`` via ``fstat``.
        - Lazily import ``s19_app.tui.a2l*`` helpers inside the call so module
          import never pulls in Textual or ``S19TuiApp``.
        - Attempt a read-only ``a2l_cache.read_entry`` lookup, rebuilding
          ``record_layouts_by_name``, ``compu_methods_by_name``, and
          ``compu_tabs_by_name`` from cached sections; degrade any cache error
          or miss transparently to ``parse_a2l_file``.
        - Verify post-parse file identity, enrich tags via
          ``enrich_a2l_tags_with_values``, compute true ``overlap_conflict``
          via binary search, normalize ``unit`` and ``byte_size``, sanitize all
          text fields, and sort deterministically.

    Dependencies:
        Uses:
            - ``_open_regular_file_checked``, ``_verify_regular_file_identity``
            - ``s19_app.tui.a2l`` (lazy)
            - ``s19_app.tui.a2l_cache`` (lazy, read-only)
            - ``s19_app.tui.a2l_parse.parse_a2l_file`` (lazy)
            - ``s19_app.tui.a2l_extract.enrich_a2l_tags_with_values`` (lazy)
            - ``_has_overlap_in_span``, ``sanitize_query_label``
        Used by:
            - ``s19_app.folio_plugin.dossier``
            - ``s19_app.folio_plugin.screen``

    Example:
        >>> res = load_a2l_index(Path("ecu.a2l"), snapshot)
        >>> res.error is None and isinstance(res.index.tags, tuple)
        True
    """
    target, fd, fst, read_path, open_err = _open_regular_file_checked(
        a2l_path, max_bytes
    )
    if open_err is not None or target is None or fd is None or fst is None or read_path is None:
        return A2LLoadResult(index=None, error=open_err or "Cannot open A2L file")

    a2l_data: dict | None = None
    from_cache = False

    try:
        # Lazy imports inside try so fd is always closed even if import fails.
        from ..tui import a2l, a2l_cache
        from ..tui.a2l_extract import enrich_a2l_tags_with_values
        from ..tui.a2l_parse import parse_a2l_file

        try:
            cache_st = a2l_cache.cache_state()
            if isinstance(cache_st, a2l_cache.CacheOn):
                digest, _size, _mtime_ns = a2l_cache.content_digest(read_path)
                entry_key = a2l_cache.entry_name(digest, cache_st.fingerprint)
                cached = a2l_cache.read_entry(cache_st, entry_key, digest)
                if cached.outcome == "hit" and isinstance(cached.stored_parse, dict):
                    stored = cached.stored_parse
                    sections = stored["sections"]
                    a2l_data = {
                        "path": str(target),
                        **stored,
                        "record_layouts_by_name": a2l.extract_record_layouts(sections),
                        "compu_methods_by_name": a2l.extract_compu_methods(sections),
                        "compu_tabs_by_name": a2l.extract_compu_tables(sections),
                    }
                    from_cache = True
        except Exception:
            a2l_data = None
            from_cache = False

        if a2l_data is None:
            try:
                a2l_data = parse_a2l_file(read_path)
            except (OSError, UnicodeDecodeError, ValueError) as exc:
                return A2LLoadResult(
                    index=None,
                    error=sanitize_query_label(
                        f"Failed to parse A2L file: {exc}",
                        max_len=_ERROR_TEXT_MAX_LEN,
                    ),
                )

        identity_err = _verify_regular_file_identity(target, fd, fst)
        if identity_err is not None:
            return A2LLoadResult(index=None, error=identity_err)
    finally:
        os.close(fd)

    enriched_raw = enrich_a2l_tags_with_values(a2l_data, snapshot.mem_map)
    if snapshot.conflict_overlap_addresses or snapshot.identical_overlap_addresses:
        conflict_source = snapshot.conflict_overlap_addresses
    else:
        conflict_source = snapshot.overlap_addresses
    sorted_conflicts = sorted(conflict_source)

    tags_list: list[A2LEnrichedTag] = []
    for raw_tag in enriched_raw:
        raw_addr = raw_tag.get("address")
        address: int | None = (
            raw_addr
            if isinstance(raw_addr, int) and not isinstance(raw_addr, bool)
            else None
        )
        raw_size = raw_tag.get("byte_size")
        byte_size = (
            int(raw_size)
            if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size > 0
            else 0
        )

        raw_val = raw_tag.get("raw_value")
        raw_value_str = (
            sanitize_query_label(str(raw_val), max_len=_A2L_TEXT_MAX_LEN)
            if raw_val is not None
            else ""
        )
        phys_val = raw_tag.get("physical_value")
        physical_value_str = (
            sanitize_query_label(str(phys_val), max_len=_A2L_TEXT_MAX_LEN)
            if phys_val is not None
            else ""
        )

        raw_unit = raw_tag.get("unit") or raw_tag.get("compu_method_unit") or ""
        overlap_conflict = (
            _has_overlap_in_span(sorted_conflicts, address, address + max(1, byte_size))
            if address is not None
            else False
        )

        tags_list.append(
            A2LEnrichedTag(
                name=sanitize_query_label(
                    str(raw_tag.get("name") or ""), max_len=_A2L_TEXT_MAX_LEN
                ),
                section=sanitize_query_label(
                    str(raw_tag.get("section") or ""), max_len=MAX_LABEL_LEN
                ),
                address=address,
                byte_size=byte_size,
                decode_type=sanitize_query_label(
                    str(raw_tag.get("decode_type") or ""), max_len=MAX_LABEL_LEN
                ),
                raw_available=bool(raw_tag.get("raw_available", False)),
                raw_value=raw_value_str,
                physical_value=physical_value_str,
                unit=sanitize_query_label(str(raw_unit), max_len=MAX_LABEL_LEN),
                conversion_status=sanitize_query_label(
                    str(raw_tag.get("conversion_status") or ""), max_len=MAX_LABEL_LEN
                ),
                value_outside_limits=bool(raw_tag.get("value_outside_limits", False)),
                overlap_conflict=overlap_conflict,
            )
        )

    tags_list.sort(key=lambda tag: (tag.name.lower(), tag.address if tag.address is not None else -1))
    parse_errors = tuple(
        sanitize_query_label(str(err), max_len=_ERROR_TEXT_MAX_LEN)
        for err in (a2l_data.get("errors") or ())
    )

    index = A2LIndex(
        path=target,
        file_size=fst.st_size,
        tag_count=len(tags_list),
        parse_errors=parse_errors,
        from_cache=from_cache,
        tags=tuple(tags_list),
    )
    return A2LLoadResult(index=index, error=None)


# ---------------------------------------------------------------------------
# Public API — Top ASCII, Nearby Region, and Heatmap
# ---------------------------------------------------------------------------


def extract_top_ascii(
    snapshot: ImageSnapshot,
    min_len: int = 4,
    limit: int = 8,
) -> tuple[TopAsciiString, ...]:
    """
    Summary:
        Extract up to ``limit`` top-ranked printable ASCII strings from the
        decoded contiguous byte runs of ``snapshot``.

    Args:
        snapshot (ImageSnapshot): Loaded firmware image snapshot.
        min_len (int): Minimum printable string length in characters (clamped
            to ``>= 1``).
        limit (int): Maximum number of strings to return (clamped to ``>= 0``).

    Returns:
        tuple[TopAsciiString, ...]: Up to ``limit`` sanitized ASCII runs capped
            at ``MAX_TOP_ASCII_LEN`` characters each with ``length == len(text)``,
            ordered deterministically by ``(alphanumeric_score, length, -address)``.

    Raises:
        None: Pure in-memory scan over ``snapshot.contiguous_runs``.

    Data Flow:
        - Clamp ``min_len >= 1`` and ``limit >= 0``; short-circuit on ``limit == 0``.
        - Scan each contiguous run with a compiled printable-ASCII regex so
          matches cross record boundaries without bridging memory gaps.
        - Trim leading spaces while advancing address, cap at
          ``MAX_TOP_ASCII_LEN``, sanitize via ``sanitize_query_label``, and
          verify ``len(text) >= min_len``.
        - Select the top ``limit`` items using ``heapq.nlargest`` keyed by
          ``(alphanumeric_score, length, -address)``.

    Dependencies:
        Uses:
            - ``_PRINTABLE_RUN_RE``, ``sanitize_query_label``, ``heapq.nlargest``
        Used by:
            - ``s19_app.folio_plugin.dossier``
            - ``s19_app.folio_plugin.screen``

    Example:
        >>> extract_top_ascii(snapshot, min_len=4, limit=4)
        (TopAsciiString(address=4096, text='BOOT_VER_2026', length=13),)
    """
    clamped_min = max(1, int(min_len))
    clamped_limit = max(0, int(limit))
    if clamped_limit == 0 or not snapshot.contiguous_runs:
        return ()

    def _candidates() -> Iterator[tuple[int, int, int, TopAsciiString]]:
        for run in snapshot.contiguous_runs:
            for match in _PRINTABLE_RUN_RE.finditer(run.data):
                start = match.start()
                end = match.end()
                if end - start < clamped_min:
                    continue
                while start < end and run.data[start] == _SPACE_BYTE:
                    start += 1
                if end - start < clamped_min:
                    continue
                raw_slice = run.data[start : min(end, start + MAX_TOP_ASCII_LEN)].decode(
                    "ascii"
                )
                text = sanitize_query_label(raw_slice, max_len=MAX_TOP_ASCII_LEN)
                text_len = len(text)
                if text_len < clamped_min:
                    continue
                addr = run.start + start
                alnum_score = sum(1 for ch in text if ch.isalnum())
                yield (
                    alnum_score,
                    text_len,
                    -addr,
                    TopAsciiString(address=addr, text=text, length=text_len),
                )

    top = heapq.nlargest(
        clamped_limit,
        _candidates(),
        key=lambda item: (item[0], item[1], item[2]),
    )
    return tuple(item[3] for item in top)


def _extract_nearby_region_indexed(
    snapshot: ImageSnapshot,
    target_addr: int,
    target_len: int,
    radius: int,
    *,
    rule_line: int,
    source_kind: NearbySourceKind,
    label: str,
    a2l_symbol: A2LEnrichedTag | None,
    sorted_overlaps: Sequence[int],
    range_index: RangeIndex,
) -> NearbyRegion:
    """Internal worker for :func:`extract_nearby_region` reusing prebuilt indices."""
    clamped_radius = max(0, min(MAX_NEARBY_RADIUS, int(radius)))
    logical_len = max(1, int(target_len))
    clean_label = sanitize_query_label(label, max_len=MAX_LABEL_LEN) if label else ""

    if target_addr < 0 or target_addr >= ADDR_EXCLUSIVE_LIMIT:
        return NearbyRegion(
            rule_line=rule_line,
            source_kind=source_kind,
            label=clean_label,
            target_addr=target_addr,
            target_len=logical_len,
            window_start=0,
            window_end=0,
            radius=clamped_radius,
            status="GAP",
            cells=(),
            a2l_symbol=a2l_symbol,
        )

    full_target_end = target_addr + logical_len
    if _has_overlap_in_span(sorted_overlaps, target_addr, full_target_end):
        status: RegionStatus = "OVERLAP"
    elif (
        full_target_end <= ADDR_EXCLUSIVE_LIMIT
        and range_in_sorted_ranges(target_addr, logical_len, range_index)
    ):
        status = "OK"
    else:
        status = "GAP"

    display_len = min(logical_len, MAX_NEARBY_TARGET_DISPLAY_BYTES)
    raw_start = max(0, target_addr - clamped_radius)
    raw_end = min(ADDR_EXCLUSIVE_LIMIT, target_addr + display_len + clamped_radius)
    window_start = raw_start & ~0xF
    window_end = min(ADDR_EXCLUSIVE_LIMIT, (raw_end + 15) & ~0xF)

    mem_map = snapshot.mem_map
    overlap_set = snapshot.overlap_addresses
    cells: list[NearbyByte] = []
    for addr in range(window_start, window_end):
        val = mem_map.get(addr)
        cells.append(
            NearbyByte(
                address=addr,
                value=val,
                is_target=target_addr <= addr < full_target_end,
                is_overlap=addr in overlap_set,
                byte_style=_hex_byte_style(val) if val is not None else "",
                byte_class=_classify_byte_class(val),
            )
        )

    return NearbyRegion(
        rule_line=rule_line,
        source_kind=source_kind,
        label=clean_label,
        target_addr=target_addr,
        target_len=logical_len,
        window_start=window_start,
        window_end=window_end,
        radius=clamped_radius,
        status=status,
        cells=tuple(cells),
        a2l_symbol=a2l_symbol,
    )


def extract_nearby_region(
    snapshot: ImageSnapshot,
    target_addr: int,
    target_len: int = 1,
    radius: int = DEFAULT_NEARBY_RADIUS,
    *,
    rule_line: int = 0,
    source_kind: NearbySourceKind = "addr",
    label: str = "",
    a2l_symbol: A2LEnrichedTag | None = None,
) -> NearbyRegion:
    """
    Summary:
        Extract a 16-byte-aligned hex context region around ``target_addr`` with
        full-span status classification and bounded display materialization.

    Args:
        snapshot (ImageSnapshot): Loaded firmware image snapshot.
        target_addr (int): Start byte address of the target object.
        target_len (int): Logical byte length of the target object (clamped to
            ``>= 1``).
        radius (int): Context bytes before and after the capped display span
            (clamped to ``0..MAX_NEARBY_RADIUS``).
        rule_line (int): 1-based source query line number, or ``0`` if ad-hoc.
        source_kind (NearbySourceKind): Origin kind (``"addr"``, ``"a2l"``, or
            ``"hit"``).
        label (str): Optional display label (sanitized to ``MAX_LABEL_LEN``).
        a2l_symbol (A2LEnrichedTag | None): Optional attached A2L symbol record.

    Returns:
        NearbyRegion: Immutable region card with 16-byte-aligned window bounds,
            full-span ``status`` (``OVERLAP`` / ``GAP`` / ``OK``), and styled
            :class:`NearbyByte` cells.

    Raises:
        None: Out-of-range addresses degrade cleanly to ``status="GAP"`` and
            empty ``cells``.

    Data Flow:
        - Clamp ``radius`` to ``0..MAX_NEARBY_RADIUS`` and ``target_len >= 1``.
        - Classify status over the full ``[target_addr, target_addr + target_len)``
          span via sorted-overlap binary search and ``range_in_sorted_ranges``.
        - Cap displayed target span at ``MAX_NEARBY_TARGET_DISPLAY_BYTES``,
          align outward to 16-byte row boundaries within ``0..0x100000000``.
        - Populate each cell's ``byte_style`` via ``_hex_byte_style`` (never
          called on ``None``) and theme-neutral ``byte_class``.

    Dependencies:
        Uses:
            - ``build_sorted_range_index``, ``range_in_sorted_ranges``
            - ``_extract_nearby_region_indexed``, ``_hex_byte_style``
            - ``_classify_byte_class``, ``sanitize_query_label``
        Used by:
            - ``run_query_list``
            - ``s19_app.folio_plugin.dossier``
            - ``s19_app.folio_plugin.screen``

    Example:
        >>> region = extract_nearby_region(snapshot, 0x8008, target_len=1, radius=32)
        >>> (region.status, hex(region.window_start))
        ('OK', '0x7fe0')
    """
    sorted_overlaps = sorted(snapshot.overlap_addresses)
    range_index = build_sorted_range_index(list(snapshot.ranges))
    return _extract_nearby_region_indexed(
        snapshot=snapshot,
        target_addr=target_addr,
        target_len=target_len,
        radius=radius,
        rule_line=rule_line,
        source_kind=source_kind,
        label=label,
        a2l_symbol=a2l_symbol,
        sorted_overlaps=sorted_overlaps,
        range_index=range_index,
    )


def build_heatmap_bins(
    snapshot: ImageSnapshot,
    hits: Sequence[SearchHit] = (),
    pinned_addresses: Sequence[int] = (),
    width: int = 64,
) -> tuple[HeatmapBin, ...]:
    """
    Summary:
        Partition the address span of ``snapshot`` into proportional Flash
        Heatmap bins recording byte density, hit counts, in-range pin counts,
        and overlap flags.

    Args:
        snapshot (ImageSnapshot): Loaded firmware image snapshot.
        hits (Sequence[SearchHit]): Search hits to tally into their containing
            bins.
        pinned_addresses (Sequence[int]): Pinned addresses (from ``addr:`` or
            ``a2l:`` rules) to tally when within ``[min_addr, max_addr]``.
        width (int): Requested bin count, clamped to
            ``MIN_HEATMAP_BINS..MAX_HEATMAP_BINS`` (``8..256``).

    Returns:
        tuple[HeatmapBin, ...]: Ordered tuple of ``width`` bins, or ``()`` when
            ``snapshot`` contains zero decoded bytes.

    Raises:
        None: Empty snapshots and out-of-range pins are handled without raising.

    Data Flow:
        - Return ``()`` immediately when ``snapshot.byte_count == 0``.
        - Clamp ``width`` to ``8..256`` and compute half-open bin boundaries
          ``[min_addr + (i * span) // n, min_addr + ((i + 1) * span) // n)``.
        - Intersect sorted ``snapshot.ranges`` with bin intervals in a single
          two-pointer pass to obtain exact per-bin byte counts and densities.
        - Map hits, in-range pins, and overlaps via ``bisect_right(bin_ends, addr)``
          so single-byte images align every metric into the exact same bin.

    Dependencies:
        Uses:
            - ``bisect.bisect_right``
        Used by:
            - ``run_query_list``
            - ``s19_app.folio_plugin.dossier``
            - ``s19_app.folio_plugin.widgets``

    Example:
        >>> bins = build_heatmap_bins(snapshot, width=16)
        >>> len(bins)
        16
    """
    if (
        snapshot.byte_count == 0
        or snapshot.min_addr is None
        or snapshot.max_addr is None
    ):
        return ()

    n = max(MIN_HEATMAP_BINS, min(MAX_HEATMAP_BINS, int(width)))
    min_addr = snapshot.min_addr
    max_addr = snapshot.max_addr
    span = max_addr - min_addr + 1

    bin_starts = [min_addr + (i * span) // n for i in range(n)]
    bin_ends = [min_addr + ((i + 1) * span) // n for i in range(n)]

    bin_bytes = [0] * n
    ranges = snapshot.ranges
    num_ranges = len(ranges)
    r_idx = 0
    for i in range(n):
        b_start = bin_starts[i]
        b_end = bin_ends[i]
        if b_end <= b_start:
            continue
        while r_idx < num_ranges and ranges[r_idx][1] <= b_start:
            r_idx += 1
        j = r_idx
        total_in_bin = 0
        while j < num_ranges and ranges[j][0] < b_end:
            ov_start = max(b_start, ranges[j][0])
            ov_end = min(b_end, ranges[j][1])
            if ov_end > ov_start:
                total_in_bin += ov_end - ov_start
            if ranges[j][1] <= b_end:
                j += 1
                r_idx = j
            else:
                break
        bin_bytes[i] = total_in_bin

    hit_counts = [0] * n
    for hit in hits:
        if min_addr <= hit.address <= max_addr:
            hit_counts[bisect_right(bin_ends, hit.address)] += 1

    pin_counts = [0] * n
    for addr in pinned_addresses:
        if min_addr <= addr <= max_addr:
            pin_counts[bisect_right(bin_ends, addr)] += 1

    has_overlap = [False] * n
    for addr in snapshot.overlap_addresses:
        if min_addr <= addr <= max_addr:
            has_overlap[bisect_right(bin_ends, addr)] = True

    bins: list[HeatmapBin] = []
    for i in range(n):
        b_start = bin_starts[i]
        b_end = bin_ends[i]
        b_span = b_end - b_start
        density = (bin_bytes[i] / b_span) if b_span > 0 else 0.0
        bins.append(
            HeatmapBin(
                index=i,
                start_addr=b_start,
                end_addr=b_end,
                byte_count=bin_bytes[i],
                density=density,
                hit_count=hit_counts[i],
                pin_count=pin_counts[i],
                has_overlap=has_overlap[i],
            )
        )
    return tuple(bins)


# ---------------------------------------------------------------------------
# Private search matchers for run_query_list
# ---------------------------------------------------------------------------


def _extract_printable_runs(snapshot: ImageSnapshot) -> tuple[_PrintableRun, ...]:
    """Slice all contiguous runs into maximal printable ASCII runs (0x20..0x7E)."""
    runs: list[_PrintableRun] = []
    for run in snapshot.contiguous_runs:
        for match in _PRINTABLE_RUN_RE.finditer(run.data):
            raw = match.group(0)
            runs.append(
                _PrintableRun(
                    run=run,
                    offset=match.start(),
                    raw=raw,
                    lower=raw.lower(),
                )
            )
    return tuple(runs)


def _match_glob_segment_at(haystack: bytes, pos: int, seg: bytes) -> bool:
    """Return True if literal/``?`` glob segment ``seg`` matches ``haystack`` at ``pos``."""
    seg_len = len(seg)
    if pos < 0 or pos + seg_len > len(haystack):
        return False
    for i in range(seg_len):
        expected = seg[i]
        if expected != _QUESTION_MARK_BYTE and haystack[pos + i] != expected:
            return False
    return True


def _find_glob_segment(
    haystack: bytes,
    seg: bytes,
    start: int,
    end_limit: int,
) -> int:
    """Find the earliest start index in ``[start, end_limit]`` matching glob segment ``seg``."""
    seg_len = len(seg)
    max_start = min(end_limit, len(haystack) - seg_len)
    if start > max_start:
        return -1
    if seg_len == 0:
        return start
    if _QUESTION_MARK_BYTE not in seg:
        return haystack.find(seg, start, max_start + seg_len)

    anchor_off = -1
    for i, b in enumerate(seg):
        if b != _QUESTION_MARK_BYTE:
            anchor_off = i
            break
    if anchor_off == -1:
        # All-`?` segment matches at the very first allowed offset.
        return start

    anchor_byte = seg[anchor_off : anchor_off + 1]
    pos = start
    while pos <= max_start:
        hit = haystack.find(anchor_byte, pos + anchor_off, max_start + anchor_off + 1)
        if hit == -1:
            return -1
        cand = hit - anchor_off
        if _match_glob_segment_at(haystack, cand, seg):
            return cand
        pos = cand + 1
    return -1


def _iter_txt_matches(
    snapshot: ImageSnapshot,
    rule: ParsedQueryLine,
) -> Iterator[tuple[ContiguousRun, int, int]]:
    """Yield non-overlapping literal ASCII matches across contiguous runs."""
    if not rule.pattern:
        return
    try:
        raw_needle = rule.pattern.encode("ascii")
    except UnicodeEncodeError:
        return
    needle = raw_needle if rule.case_sensitive else raw_needle.lower()
    needle_len = len(needle)
    if needle_len == 0:
        return

    for run in snapshot.contiguous_runs:
        haystack = run.data if rule.case_sensitive else run.data.lower()
        pos = 0
        while True:
            idx = haystack.find(needle, pos)
            if idx == -1:
                break
            yield (run, idx, needle_len)
            pos = idx + needle_len


def _segment_matches_at(text: bytes, seg: bytes, pos: int) -> bool:
    """Return True when lowercase glob segment ``seg`` (with ``?`` wildcards) matches at ``pos``."""
    seg_len = len(seg)
    if pos < 0 or pos + seg_len > len(text):
        return False
    if 0x3F not in seg:
        return text.startswith(seg, pos)
    for offset, expected in enumerate(seg):
        if expected != 0x3F and text[pos + offset] != expected:
            return False
    return True


def _iter_glob_matches(
    printable_runs: Sequence[_PrintableRun],
    rule: ParsedQueryLine,
) -> Iterator[tuple[ContiguousRun, int, int]]:
    """
    Summary:
        Yield non-overlapping linear non-backtracking glob matches over
        printable ASCII runs with bounded wildcard gaps.

    Args:
        printable_runs (Sequence[_PrintableRun]): Pre-extracted printable runs.
        rule (ParsedQueryLine): Parsed ``glob`` rule carrying ``glob_segments``.

    Returns:
        Iterator[tuple[ContiguousRun, int, int]]: ``(run, offset_in_run, length)``
            triples for each match in ascending address order.

    Raises:
        None: Pure in-memory bounded scan.

    Data Flow:
        - Convert ``glob_segments`` into lowercase ASCII byte segments and detect
          leading/trailing ``*`` flags.
        - Pre-check required segment existence per printable run.
        - Match single-segment globs directly via ``_find_glob_segment``; match
          multi-segment globs via a bounded forward reachability pass capped at
          ``MAX_GLOB_WILDCARD_SPAN`` between consecutive segments (zero
          backtracking).

    Dependencies:
        Uses:
            - ``_find_glob_segment``, ``MAX_GLOB_WILDCARD_SPAN``
        Used by:
            - ``_iter_rule_matches``
    """
    if not rule.glob_segments:
        return
    try:
        raw_segments = [seg.encode("ascii").lower() for seg in rule.glob_segments]
    except UnicodeEncodeError:
        return

    has_leading_star = len(raw_segments) > 1 and raw_segments[0] == b""
    has_trailing_star = len(raw_segments) > 1 and raw_segments[-1] == b""
    core = [seg for seg in raw_segments if seg]
    if not core:
        return

    core_count = len(core)
    first_seg = core[0]
    first_len = len(first_seg)
    last_seg = core[-1]
    last_len = len(last_seg)
    min_prefix_len = sum(len(s) for s in core[:-1])
    max_prefix_span = min_prefix_len + (core_count - 1) * MAX_GLOB_WILDCARD_SPAN

    for prun in printable_runs:
        text = prun.lower
        text_len = len(text)
        if text_len < min_prefix_len + last_len:
            continue

        # Fast rejection when any required segment cannot appear anywhere in the run.
        possible = True
        for seg in core:
            if _find_glob_segment(text, seg, 0, text_len - len(seg)) == -1:
                possible = False
                break
        if not possible:
            continue

        if core_count == 1:
            min_match_start = 0
            cursor = 0
            while cursor <= text_len - first_len:
                p0 = _find_glob_segment(text, first_seg, cursor, text_len - first_len)
                if p0 == -1:
                    break
                match_end_core = p0 + first_len
                match_start = (
                    max(min_match_start, p0 - MAX_GLOB_WILDCARD_SPAN)
                    if has_leading_star
                    else p0
                )
                match_end = (
                    min(text_len, match_end_core + MAX_GLOB_WILDCARD_SPAN)
                    if has_trailing_star
                    else match_end_core
                )
                if match_end > match_start:
                    yield (prun.run, prun.offset + match_start, match_end - match_start)
                min_match_start = match_end
                cursor = max(match_end, p0 + 1)
            continue

        # Linear O(K * N) sliding-window active-deque matcher across the printable run.
        stage_count = core_count - 1
        pending: list[deque[tuple[int, int]]] = [deque() for _ in range(stage_count)]
        active: list[deque[tuple[int, int]]] = [deque() for _ in range(stage_count)]
        seg_lens = [len(seg) for seg in core]
        min_total_len = min_prefix_len + last_len
        min_match_start = 0
        pos = 0

        while pos <= text_len - last_len:
            # Fast jump to next first_seg whenever no partial match is in flight.
            if not any(active) and not any(pending):
                if pos > text_len - min_total_len:
                    break
                jumped = _find_glob_segment(
                    text, first_seg, pos, text_len - min_total_len
                )
                if jumped == -1:
                    break
                pos = jumped

            for j in range(stage_count):
                p_q = pending[j]
                a_q = active[j]
                while p_q and p_q[0][0] <= pos:
                    end_j, p0_j = p_q.popleft()
                    # Newer end_j with <= p0_j strictly dominates older entries.
                    while a_q and a_q[-1][1] >= p0_j:
                        a_q.pop()
                    a_q.append((end_j, p0_j))
                expire_before = pos - MAX_GLOB_WILDCARD_SPAN
                while a_q and a_q[0][0] < expire_before:
                    a_q.popleft()

            if active[stage_count - 1] and _segment_matches_at(text, last_seg, pos):
                p0 = active[stage_count - 1][0][1]
                match_end_core = pos + last_len
                match_start = (
                    max(min_match_start, p0 - MAX_GLOB_WILDCARD_SPAN)
                    if has_leading_star
                    else p0
                )
                match_end = (
                    min(text_len, match_end_core + MAX_GLOB_WILDCARD_SPAN)
                    if has_trailing_star
                    else match_end_core
                )
                if match_end > match_start:
                    yield (prun.run, prun.offset + match_start, match_end - match_start)
                min_match_start = match_end
                for j in range(stage_count):
                    pending[j].clear()
                    active[j].clear()
                pos = max(match_end, p0 + 1)
                continue

            for j in range(stage_count - 1, 0, -1):
                if active[j - 1] and pos <= text_len - seg_lens[j]:
                    if _segment_matches_at(text, core[j], pos):
                        pending[j].append((pos + seg_lens[j], active[j - 1][0][1]))

            if pos <= text_len - min_total_len and _segment_matches_at(
                text, first_seg, pos
            ):
                pending[0].append((pos + first_len, pos))

            pos += 1


def _iter_regex_matches(
    printable_runs: Sequence[_PrintableRun],
    rule: ParsedQueryLine,
) -> Iterator[tuple[ContiguousRun, int, int]]:
    """Yield non-empty bounded-window regex matches over printable ASCII runs.

    Uses ``compiled.finditer(data, pos, endpos)`` with half-window overlap so
    internal window boundaries never synthesize fake ``^``/``\\b`` anchors,
    guards internal-end ``$`` matches against ``endpos + 1``, and captures
    multi-hundred-byte matches crossing window boundaries.
    """
    compiled = rule.compiled_regex
    if compiled is None:
        return

    window = MAX_ASCII_RUN_WINDOW
    step = MAX_ASCII_RUN_WINDOW // 2

    for prun in printable_runs:
        data = prun.raw
        data_len = len(data)
        seen_starts: set[int] = set()
        max_emitted_end = -1
        win_offset = 0

        while win_offset < data_len:
            win_end = min(data_len, win_offset + window)
            has_more = win_end < data_len

            for match in compiled.finditer(data, win_offset, win_end):
                abs_start = match.start()
                abs_end = match.end()
                if abs_start == abs_end:
                    continue
                if has_more and abs_end == win_end:
                    # Guard against fake internal '$' hits and truncated greedy runs.
                    if abs_start >= win_offset + step:
                        continue
                    probe = compiled.match(data, abs_start, min(data_len, win_end + 1))
                    if probe is None:
                        continue
                    abs_end = probe.end()
                if abs_start in seen_starts or abs_start < max_emitted_end:
                    continue
                seen_starts.add(abs_start)
                max_emitted_end = abs_end
                yield (prun.run, prun.offset + abs_start, abs_end - abs_start)

            if not has_more:
                break
            win_offset += step


def _iter_hex_matches(
    snapshot: ImageSnapshot,
    rule: ParsedQueryLine,
) -> Iterator[tuple[ContiguousRun, int, int]]:
    """Yield non-overlapping hex byte pattern matches (with ``None`` wildcards) over contiguous runs."""
    pattern = rule.hex_bytes
    pat_len = len(pattern)
    if pat_len == 0:
        return

    # Locate the longest contiguous concrete run inside the pattern for C-speed anchoring.
    best_start = -1
    best_len = 0
    cur_start = -1
    for i, val in enumerate(pattern):
        if val is not None:
            if cur_start == -1:
                cur_start = i
            cur_len = i - cur_start + 1
            if cur_len > best_len:
                best_start = cur_start
                best_len = cur_len
        else:
            cur_start = -1

    if best_len == 0:
        return

    anchor_off = best_start
    anchor_bytes = bytes(pattern[anchor_off : anchor_off + best_len])  # type: ignore[arg-type]
    check_pairs = tuple(
        (i, val)
        for i, val in enumerate(pattern)
        if val is not None and not (anchor_off <= i < anchor_off + best_len)
    )

    for run in snapshot.contiguous_runs:
        data = run.data
        data_len = len(data)
        if data_len < pat_len:
            continue
        if not check_pairs and best_len == pat_len:
            pos = 0
            while True:
                idx = data.find(anchor_bytes, pos)
                if idx == -1:
                    break
                yield (run, idx, pat_len)
                pos = idx + pat_len
            continue

        pos = 0
        max_cand = data_len - pat_len
        while pos <= max_cand:
            anchor_pos = data.find(
                anchor_bytes, pos + anchor_off, max_cand + anchor_off + best_len
            )
            if anchor_pos == -1:
                break
            cand = anchor_pos - anchor_off
            if all(data[cand + idx] == expected for idx, expected in check_pairs):
                yield (run, cand, pat_len)
                pos = cand + pat_len
            else:
                pos = cand + 1


def _iter_rule_matches(
    snapshot: ImageSnapshot,
    rule: ParsedQueryLine,
    printable_runs: Sequence[_PrintableRun],
) -> Iterator[tuple[ContiguousRun, int, int]]:
    """Dispatch one search rule to its corresponding lazy match generator."""
    if rule.kind == "txt":
        return _iter_txt_matches(snapshot, rule)
    if rule.kind == "glob":
        return _iter_glob_matches(printable_runs, rule)
    if rule.kind in ("re", "re!"):
        return _iter_regex_matches(printable_runs, rule)
    if rule.kind == "hex":
        return _iter_hex_matches(snapshot, rule)
    return iter(())


def _bytes_to_ascii_preview(data: bytes) -> str:
    """Render arbitrary bytes into a printable ASCII preview replacing non-printables with ``.``."""
    return "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in data)


def _build_search_hit(
    rule: ParsedQueryLine,
    run: ContiguousRun,
    offset_in_run: int,
    actual_len: int,
    sorted_overlaps: Sequence[int],
) -> SearchHit:
    """Construct a sanitized immutable :class:`SearchHit` for one match."""
    capped_len = min(actual_len, MAX_MATCH_BYTES)
    matched_bytes = run.data[offset_in_run : offset_in_run + capped_len]
    if rule.kind == "hex":
        raw_preview = " ".join(f"{b:02X}" for b in matched_bytes)
    else:
        raw_preview = _bytes_to_ascii_preview(matched_bytes)

    ctx_start = max(0, offset_in_run - _CONTEXT_SNIPPET_RADIUS)
    ctx_end = min(len(run.data), offset_in_run + capped_len + _CONTEXT_SNIPPET_RADIUS)
    context_ascii = sanitize_query_label(
        _bytes_to_ascii_preview(run.data[ctx_start:ctx_end]),
        max_len=_HIT_PREVIEW_MAX_LEN,
    )
    address = run.start + offset_in_run
    assert rule.kind is not None

    return SearchHit(
        rule_line=rule.line_number,
        kind=rule.kind,
        label=sanitize_query_label(rule.label, max_len=MAX_LABEL_LEN),
        address=address,
        length=actual_len,
        matched_bytes=matched_bytes,
        matched_text=sanitize_query_label(raw_preview, max_len=_HIT_PREVIEW_MAX_LEN),
        context_ascii=context_ascii,
        has_overlap=_has_overlap_in_span(
            sorted_overlaps, address, address + actual_len
        ),
    )


# ---------------------------------------------------------------------------
# Public API — Query Runner
# ---------------------------------------------------------------------------


def _eval_search_rule(
    snapshot: ImageSnapshot,
    rule: ParsedQueryLine,
    clean_raw: str,
    clean_label: str,
    printable_runs: Sequence[_PrintableRun],
    sorted_overlaps: Sequence[int],
    all_hits: list[SearchHit],
    rule_hit_cap: int,
    total_hit_cap: int,
) -> tuple[RuleExecutionSummary, bool]:
    """Evaluate one search rule (txt/glob/re/re!/hex) under per-rule and total caps."""
    rule_hits: list[SearchHit] = []
    rule_truncated = False
    remaining_total = max(0, total_hit_cap - len(all_hits))
    effective_limit = min(rule_hit_cap, remaining_total)

    for run, offset_in_run, actual_len in _iter_rule_matches(
        snapshot, rule, printable_runs
    ):
        if len(rule_hits) < effective_limit:
            rule_hits.append(
                _build_search_hit(
                    rule, run, offset_in_run, actual_len, sorted_overlaps
                )
            )
        else:
            rule_truncated = True
            break

    all_hits.extend(rule_hits)
    if rule_truncated:
        status_code: RuleStatusCode = "TRUNCATED"
        diagnostic: str | None = (
            f"Truncated at {len(rule_hits)} hits (cap reached)"
            if rule_hits
            else "Skipped: total hit cap reached"
        )
    elif not rule_hits:
        status_code = "NO_MATCH"
        diagnostic = None
    else:
        status_code = "OK"
        diagnostic = None

    return (
        RuleExecutionSummary(
            line_number=rule.line_number,
            kind=rule.kind,
            raw_line=clean_raw,
            label=clean_label,
            hit_count=len(rule_hits),
            region_count=0,
            truncated=rule_truncated,
            status_code=status_code,
            diagnostic=diagnostic,
        ),
        rule_truncated,
    )


def _eval_addr_rule(
    snapshot: ImageSnapshot,
    rule: ParsedQueryLine,
    clean_raw: str,
    clean_label: str,
    radius: int,
    sorted_overlaps: Sequence[int],
    range_index: RangeIndex,
    pinned_addresses: list[int],
    nearby_regions: list[NearbyRegion],
    total_region_cap: int,
) -> tuple[RuleExecutionSummary, bool]:
    """Evaluate one ``addr:``/``0x`` rule, recording heatmap pin and nearby card."""
    if rule.address is None:
        return (
            RuleExecutionSummary(
                line_number=rule.line_number,
                kind="addr",
                raw_line=clean_raw,
                label=clean_label,
                hit_count=0,
                region_count=0,
                truncated=False,
                status_code="SYNTAX_ERROR",
                diagnostic="Missing address value",
            ),
            False,
        )

    addr = rule.address
    if 0 <= addr <= MAX_ADDR_VALUE:
        pinned_addresses.append(addr)

    if len(nearby_regions) < total_region_cap:
        card_label = clean_label if clean_label else f"0x{addr:08X}"
        region = _extract_nearby_region_indexed(
            snapshot=snapshot,
            target_addr=addr,
            target_len=1,
            radius=radius,
            rule_line=rule.line_number,
            source_kind="addr",
            label=card_label,
            a2l_symbol=None,
            sorted_overlaps=sorted_overlaps,
            range_index=range_index,
        )
        nearby_regions.append(region)
        return (
            RuleExecutionSummary(
                line_number=rule.line_number,
                kind="addr",
                raw_line=clean_raw,
                label=clean_label,
                hit_count=0,
                region_count=1,
                truncated=False,
                status_code="OK",
                diagnostic=None,
            ),
            False,
        )

    return (
        RuleExecutionSummary(
            line_number=rule.line_number,
            kind="addr",
            raw_line=clean_raw,
            label=clean_label,
            hit_count=0,
            region_count=0,
            truncated=True,
            status_code="TRUNCATED",
            diagnostic="Nearby region cap reached",
        ),
        True,
    )


def _eval_a2l_rule(
    snapshot: ImageSnapshot,
    rule: ParsedQueryLine,
    clean_raw: str,
    clean_label: str,
    a2l_index: A2LIndex | None,
    radius: int,
    sorted_overlaps: Sequence[int],
    range_index: RangeIndex,
    pinned_addresses: list[int],
    nearby_regions: list[NearbyRegion],
    total_region_cap: int,
) -> tuple[RuleExecutionSummary, bool]:
    """Evaluate one ``a2l:``/``a:`` glob rule under per-rule and global region caps."""
    if a2l_index is None:
        return (
            RuleExecutionSummary(
                line_number=rule.line_number,
                kind="a2l",
                raw_line=clean_raw,
                label=clean_label,
                hit_count=0,
                region_count=0,
                truncated=False,
                status_code="NO_A2L",
                diagnostic="No A2L file attached",
            ),
            False,
        )

    pat_lower = rule.pattern.lower()
    rule_regions = 0
    rule_truncated = False
    for tag in a2l_index.tags:
        if not fnmatchcase(tag.name.lower(), pat_lower):
            continue
        if rule_regions >= MAX_A2L_MATCHES_PER_RULE or len(nearby_regions) >= total_region_cap:
            rule_truncated = True
            break
        target_addr = tag.address if tag.address is not None else -1
        if tag.address is not None and 0 <= tag.address <= MAX_ADDR_VALUE:
            pinned_addresses.append(tag.address)
        card_label = (
            sanitize_query_label(f"{clean_label}: {tag.name}", max_len=MAX_LABEL_LEN)
            if clean_label
            else sanitize_query_label(tag.name, max_len=MAX_LABEL_LEN)
        )
        region = _extract_nearby_region_indexed(
            snapshot=snapshot,
            target_addr=target_addr,
            target_len=max(1, tag.byte_size),
            radius=radius,
            rule_line=rule.line_number,
            source_kind="a2l",
            label=card_label,
            a2l_symbol=tag,
            sorted_overlaps=sorted_overlaps,
            range_index=range_index,
        )
        nearby_regions.append(region)
        rule_regions += 1

    if rule_truncated:
        a2l_status: RuleStatusCode = "TRUNCATED"
        a2l_diag: str | None = f"Truncated at {rule_regions} A2L regions (cap reached)"
    elif rule_regions == 0:
        a2l_status = "NO_MATCH"
        a2l_diag = None
    else:
        a2l_status = "OK"
        a2l_diag = None

    return (
        RuleExecutionSummary(
            line_number=rule.line_number,
            kind="a2l",
            raw_line=clean_raw,
            label=clean_label,
            hit_count=0,
            region_count=rule_regions,
            truncated=rule_truncated,
            status_code=a2l_status,
            diagnostic=a2l_diag,
        ),
        rule_truncated,
    )


def run_query_list(
    snapshot: ImageSnapshot,
    query_spec: QuerySpec,
    *,
    a2l_index: A2LIndex | None = None,
    radius: int = DEFAULT_NEARBY_RADIUS,
    heatmap_width: int = 64,
    max_hits_per_rule: int = MAX_HITS_PER_RULE,
    max_total_hits: int = MAX_TOTAL_HITS,
    max_total_regions: int = MAX_TOTAL_NEARBY_REGIONS,
) -> QueryRunResult:
    """
    Summary:
        Evaluate every line in ``query_spec`` against ``snapshot`` (and optional
        ``a2l_index``) in deterministic order, returning hits, nearby region
        cards, Flash Heatmap bins, and per-line execution summaries.

    Args:
        snapshot (ImageSnapshot): Loaded firmware image snapshot.
        query_spec (QuerySpec): Parsed multi-line Design 1 query specification.
        a2l_index (A2LIndex | None): Optional attached enriched A2L index.
        radius (int): Context radius in bytes for emitted nearby regions.
        heatmap_width (int): Requested Flash Heatmap bin count (clamped to
            ``8..256``).
        max_hits_per_rule (int): Maximum collected hits per search rule
            (defaults to ``MAX_HITS_PER_RULE`` = 200).
        max_total_hits (int): Maximum collected search hits across the entire
            run (defaults to ``MAX_TOTAL_HITS`` = 1000).
        max_total_regions (int): Maximum emitted nearby regions across the
            entire run (defaults to ``MAX_TOTAL_NEARBY_REGIONS`` = 200).

    Returns:
        QueryRunResult: Immutable aggregate object carrying hits, nearby
            regions, heatmap bins, pinned addresses, per-line diagnostics, and
            exact truncation flags.

    Raises:
        None: Syntax errors, missing A2L attachments, empty images, and cap
            saturation are reported in structured diagnostics without raising.

    Data Flow:
        - Precompute sorted overlaps, range index, and (lazily) printable ASCII
          runs when any ``glob``/``re``/``re!`` rule is present.
        - Dispatch each line in source order to ``_eval_search_rule``,
          ``_eval_addr_rule``, or ``_eval_a2l_rule`` without aborting on errors.
        - Build Flash Heatmap bins from collected hits and pinned addresses.

    Dependencies:
        Uses:
            - ``_extract_printable_runs``, ``_eval_search_rule``,
              ``_eval_addr_rule``, ``_eval_a2l_rule``, ``build_heatmap_bins``
            - ``build_sorted_range_index``, ``sanitize_query_label``
        Used by:
            - ``s19_app.folio_plugin.dossier``
            - ``s19_app.folio_plugin.screen``

    Example:
        >>> result = run_query_list(snapshot, query_spec)
        >>> isinstance(result, QueryRunResult)
        True
    """
    rule_hit_cap = max(0, int(max_hits_per_rule))
    total_hit_cap = max(0, int(max_total_hits))
    total_region_cap = max(0, int(max_total_regions))

    sorted_overlaps = sorted(snapshot.overlap_addresses)
    range_index = build_sorted_range_index(list(snapshot.ranges))

    needs_printable = any(
        line.error is None and line.kind in ("glob", "re", "re!")
        for line in query_spec.lines
    )
    printable_runs = _extract_printable_runs(snapshot) if needs_printable else ()

    all_hits: list[SearchHit] = []
    nearby_regions: list[NearbyRegion] = []
    pinned_addresses: list[int] = []
    rule_summaries: list[RuleExecutionSummary] = []
    run_truncated = False
    regions_truncated = False

    for rule in query_spec.lines:
        clean_raw = sanitize_query_label(rule.raw_line, max_len=_ERROR_TEXT_MAX_LEN)
        clean_label = sanitize_query_label(rule.label, max_len=MAX_LABEL_LEN)

        if rule.error is not None or rule.kind is None:
            rule_summaries.append(
                RuleExecutionSummary(
                    line_number=rule.line_number,
                    kind=rule.kind,
                    raw_line=clean_raw,
                    label=clean_label,
                    hit_count=0,
                    region_count=0,
                    truncated=False,
                    status_code="SYNTAX_ERROR",
                    diagnostic=sanitize_query_label(
                        rule.error or "Syntax error", max_len=_ERROR_TEXT_MAX_LEN
                    ),
                )
            )
            continue

        if rule.kind in ("txt", "glob", "re", "re!", "hex"):
            summary, was_trunc = _eval_search_rule(
                snapshot,
                rule,
                clean_raw,
                clean_label,
                printable_runs,
                sorted_overlaps,
                all_hits,
                rule_hit_cap,
                total_hit_cap,
            )
            run_truncated = run_truncated or was_trunc
            rule_summaries.append(summary)
        elif rule.kind == "addr":
            summary, reg_trunc = _eval_addr_rule(
                snapshot,
                rule,
                clean_raw,
                clean_label,
                radius,
                sorted_overlaps,
                range_index,
                pinned_addresses,
                nearby_regions,
                total_region_cap,
            )
            regions_truncated = regions_truncated or reg_trunc
            rule_summaries.append(summary)
        else:
            summary, reg_trunc = _eval_a2l_rule(
                snapshot,
                rule,
                clean_raw,
                clean_label,
                a2l_index,
                radius,
                sorted_overlaps,
                range_index,
                pinned_addresses,
                nearby_regions,
                total_region_cap,
            )
            regions_truncated = regions_truncated or reg_trunc
            rule_summaries.append(summary)

    heatmap_bins = build_heatmap_bins(
        snapshot,
        hits=all_hits,
        pinned_addresses=pinned_addresses,
        width=heatmap_width,
    )

    return QueryRunResult(
        query_spec=query_spec,
        hits=tuple(all_hits),
        nearby_regions=tuple(nearby_regions),
        heatmap_bins=heatmap_bins,
        pinned_addresses=tuple(pinned_addresses),
        rule_summaries=tuple(rule_summaries),
        total_hits=len(all_hits),
        truncated=run_truncated,
        regions_truncated=regions_truncated,
    )
