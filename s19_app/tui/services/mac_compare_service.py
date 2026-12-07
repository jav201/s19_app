"""Headless MAC comparison service — Wave 1, Increment 1.1.

Compares two ``.mac`` address-map files parsed fresh through the frozen
:func:`s19_app.tui.mac.parse_mac_file` reader without modifying any parser
module or importing Textual. Produces a deterministic :class:`MacCompareResult`
classifying every tag as moved, alias-changed, removed, added, parse-error, or
unchanged, with exact signed address offsets and optional cross-checks against
loaded A2L tags and firmware memory ranges (via binary-search
:mod:`s19_app.range_index`).
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from ...range_index import address_in_sorted_ranges, build_sorted_range_index
from ..mac import parse_mac_file

#: Status discriminators for :class:`MacDiffRow` (public contract).
MAC_STATUS_PARSE_ERROR = "parse_error"
MAC_STATUS_MOVED = "moved"
MAC_STATUS_ALIAS_CHANGED = "alias_changed"
MAC_STATUS_REMOVED = "removed"
MAC_STATUS_ADDED = "added"
MAC_STATUS_UNCHANGED = "unchanged"

#: Ordered status tuple (highest triage severity first).
MAC_STATUS_ORDER: Tuple[str, ...] = (
    MAC_STATUS_PARSE_ERROR,
    MAC_STATUS_MOVED,
    MAC_STATUS_ALIAS_CHANGED,
    MAC_STATUS_REMOVED,
    MAC_STATUS_ADDED,
    MAC_STATUS_UNCHANGED,
)

_STATUS_RANK: Dict[str, int] = {
    status: index for index, status in enumerate(MAC_STATUS_ORDER)
}

#: Injectable parser & resolver callables for unit testing.
MacParser = Callable[[Path], Dict[str, Any]]
PathResolver = Callable[[Path, Path], Optional[Path]]


@dataclass(frozen=True)
class MacFileRef:
    """
    Summary:
        Identity metadata for one side (A or B) of a MAC comparison.

    Args:
        label (str): Operator-facing display name (usually filename).
        path (Optional[str]): Resolved filesystem path, or ``None`` on refusal.
        total_records (int): Total non-comment data lines parsed.
        valid_records (int): Count of lines with ``parse_ok == True``.
        diagnostic_count (int): Count of line-level parse diagnostics.
        duplicate_names (Tuple[str, ...]): Tag names appearing more than once
            in this MAC file (sorted unique).

    Returns:
        None: Dataclass container.

    Raises:
        None.

    Data Flow:
        - Assembled by :func:`compare_mac_files` and attached to
          :class:`MacCompareResult`.

    Dependencies:
        Used by:
            - :class:`MacCompareResult`
            - :mod:`s19_app.tui.services.artifact_diff_report_service`

    Example:
        >>> MacFileRef("a.mac", "/tmp/a.mac", 10, 10, 0).label
        'a.mac'
    """

    label: str
    path: Optional[str]
    total_records: int = 0
    valid_records: int = 0
    diagnostic_count: int = 0
    duplicate_names: Tuple[str, ...] = ()


@dataclass(frozen=True)
class MacDiffRow:
    """
    Summary:
        One compared symbol or parse-error entry in a MAC comparison.

    Args:
        name (str): MAC tag name, or synthetic ``<A:line N>`` / ``<B:line N>``
            marker for a line whose name could not be parsed.
        status (str): One of :data:`MAC_STATUS_ORDER`.
        addr_a (Optional[int]): Integer address in MAC A, or ``None``.
        addr_b (Optional[int]): Integer address in MAC B, or ``None``.
        line_a (Optional[int]): 1-based line number in MAC A, or ``None``.
        line_b (Optional[int]): 1-based line number in MAC B, or ``None``.
        raw_a (str): Verbatim source line in MAC A (empty when absent).
        raw_b (str): Verbatim source line in MAC B (empty when absent).
        aliases_a (Tuple[str, ...]): Co-located tag names sharing ``addr_a``
            in MAC A (excluding ``name``), sorted.
        aliases_b (Tuple[str, ...]): Co-located tag names sharing ``addr_b``
            in MAC B (excluding ``name``), sorted.
        in_a2l (Optional[bool]): Whether ``name`` exists in the supplied A2L
            tags (``None`` when no A2L context was supplied).
        a2l_addr (Optional[int]): Expected A2L address when present.
        in_mem_a (Optional[bool]): Whether ``addr_a`` lies inside supplied
            firmware image ranges (``None`` when no image or ``addr_a``).
        in_mem_b (Optional[bool]): Whether ``addr_b`` lies inside supplied
            firmware image ranges (``None`` when no image or ``addr_b``).
        note (str): Short human-readable classification summary.

    Returns:
        None: Dataclass container.

    Raises:
        None.

    Data Flow:
        - Built by :func:`compare_mac_files`; consumed by the M3 TUI panel
          and Markdown/HTML report generators.

    Dependencies:
        Used by:
            - :class:`MacCompareResult`

    Example:
        >>> MacDiffRow("FOO", MAC_STATUS_MOVED, 0x100, 0x140, 1, 1, "FOO=0x100", "FOO=0x140").offset
        64
    """

    name: str
    status: str
    addr_a: Optional[int]
    addr_b: Optional[int]
    line_a: Optional[int]
    line_b: Optional[int]
    raw_a: str
    raw_b: str
    aliases_a: Tuple[str, ...] = ()
    aliases_b: Tuple[str, ...] = ()
    in_a2l: Optional[bool] = None
    a2l_addr: Optional[int] = None
    in_mem_a: Optional[bool] = None
    in_mem_b: Optional[bool] = None
    note: str = ""

    @property
    def offset(self) -> Optional[int]:
        """Signed address delta ``addr_b - addr_a``, or ``None`` if either side is absent."""
        if isinstance(self.addr_a, int) and isinstance(self.addr_b, int):
            return self.addr_b - self.addr_a
        return None


@dataclass(frozen=True)
class MacCompareResult:
    """
    Summary:
        Complete result of comparing two ``.mac`` files, or a refused result
        carrying explicit diagnostics when either file could not be resolved,
        read, or differed (e.g., identical file paths).

    Args:
        mac_a (MacFileRef): Identity metadata for MAC A.
        mac_b (MacFileRef): Identity metadata for MAC B.
        rows (Tuple[MacDiffRow, ...]): Deterministic triage-ordered diff rows.
        counts (Dict[str, int]): Counts keyed by every token in
            :data:`MAC_STATUS_ORDER`.
        diags_a (Tuple[str, ...]): Parse diagnostics from MAC A.
        diags_b (Tuple[str, ...]): Parse diagnostics from MAC B.
        aliases_a (Dict[int, Tuple[str, ...]]): Address -> sorted alias group
            for addresses shared by >=2 tags in MAC A.
        aliases_b (Dict[int, Tuple[str, ...]]): Address -> sorted alias group
            for addresses shared by >=2 tags in MAC B.
        a2l_checked (bool): True when A2L tag context was supplied.
        mem_checked (bool): True when firmware memory ranges were supplied.
        diagnostics (Tuple[str, ...]): Refusal or file-level diagnostics
            (e.g., unresolved path, same-file compare, duplicate tag names).
        refused (bool): True when comparison could not be performed.

    Returns:
        None: Dataclass container.

    Raises:
        None.

    Data Flow:
        - Returned by :func:`compare_mac_files`; read by TUI M3 panel and
          :mod:`s19_app.tui.services.artifact_diff_report_service`.

    Dependencies:
        Uses:
            - :class:`MacFileRef` / :class:`MacDiffRow`
        Used by:
            - :func:`compare_mac_files`
            - :func:`generate_mac_diff_report` / :func:`generate_mac_diff_report_html`

    Example:
        >>> res = _refused_mac_compare(["missing file"])
        >>> res.refused
        True
    """

    mac_a: MacFileRef
    mac_b: MacFileRef
    rows: Tuple[MacDiffRow, ...]
    counts: Dict[str, int]
    diags_a: Tuple[str, ...] = ()
    diags_b: Tuple[str, ...] = ()
    aliases_a: Dict[int, Tuple[str, ...]] = field(default_factory=dict)
    aliases_b: Dict[int, Tuple[str, ...]] = field(default_factory=dict)
    a2l_checked: bool = False
    mem_checked: bool = False
    diagnostics: Tuple[str, ...] = ()
    refused: bool = False


def format_signed_hex_offset(offset: Optional[int]) -> str:
    """
    Summary:
        Format an integer address delta as a signed uppercase hex string
        (``"+0x40"``, ``"-0x10"``, ``"0"``) or ``"-"`` when ``None``.

    Args:
        offset (Optional[int]): Signed byte offset ``addr_b - addr_a``.

    Returns:
        str: Formatted offset string.

    Raises:
        None.

    Data Flow:
        - Pure arithmetic formatting; no I/O.

    Dependencies:
        Used by:
            - :func:`compare_mac_files`
            - :mod:`s19_app.tui.services.artifact_diff_report_service`

    Example:
        >>> format_signed_hex_offset(0x40)
        '+0x40'
        >>> format_signed_hex_offset(-16)
        '-0x10'
    """
    if offset is None:
        return "-"
    if offset == 0:
        return "0"
    sign = "+" if offset > 0 else "-"
    return f"{sign}0x{abs(offset):X}"


def _empty_counts() -> Dict[str, int]:
    return {status: 0 for status in MAC_STATUS_ORDER}


def _refused_mac_compare(diagnostics: Sequence[str]) -> MacCompareResult:
    empty_ref = MacFileRef(label="", path=None)
    return MacCompareResult(
        mac_a=empty_ref,
        mac_b=empty_ref,
        rows=(),
        counts=_empty_counts(),
        diagnostics=tuple(diagnostics),
        refused=True,
    )


def _index_mac_records(
    records: Sequence[Dict[str, Any]],
    side: str,
) -> Tuple[
    Dict[str, Dict[str, Any]],
    List[MacDiffRow],
    Tuple[str, ...],
    Dict[int, Tuple[str, ...]],
]:
    """Split parsed MAC records into valid name->record map, error rows, duplicates, and aliases."""
    valid_by_name: Dict[str, Dict[str, Any]] = {}
    dup_names: List[str] = []
    err_rows: List[MacDiffRow] = []
    by_addr: Dict[int, List[str]] = {}

    for rec in records:
        if rec.get("parse_ok") and rec.get("name") and isinstance(rec.get("address"), int):
            name = str(rec["name"])
            if name in valid_by_name and name not in dup_names:
                dup_names.append(name)
            valid_by_name[name] = rec
        else:
            line_no = rec.get("line_number")
            raw = str(rec.get("raw", ""))
            err_msg = str(rec.get("parse_error", "") or "parse error")
            name = str(rec.get("name") or f"<{side}:line {line_no}>")
            err_rows.append(
                MacDiffRow(
                    name=name,
                    status=MAC_STATUS_PARSE_ERROR,
                    addr_a=None,
                    addr_b=None,
                    line_a=line_no if side == "A" else None,
                    line_b=line_no if side == "B" else None,
                    raw_a=raw if side == "A" else "",
                    raw_b=raw if side == "B" else "",
                    note=f"MAC {side} parse error: {err_msg}",
                )
            )

    for name, rec in valid_by_name.items():
        by_addr.setdefault(rec["address"], []).append(name)

    aliases = {
        addr: tuple(sorted(names))
        for addr, names in by_addr.items()
        if len(names) > 1
    }
    return valid_by_name, err_rows, tuple(sorted(dup_names)), aliases


def _peers_at(aliases: Dict[int, Tuple[str, ...]], addr: Optional[int], name: str) -> Tuple[str, ...]:
    if not isinstance(addr, int) or addr not in aliases:
        return ()
    return tuple(peer for peer in aliases[addr] if peer != name)


def _a2l_address_lookup(a2l_tags: Optional[Sequence[Dict[str, Any]]]) -> Optional[Dict[str, Optional[int]]]:
    if a2l_tags is None:
        return None
    out: Dict[str, Optional[int]] = {}
    for tag in a2l_tags:
        name = tag.get("name")
        if name:
            addr = tag.get("address")
            out[str(name)] = addr if isinstance(addr, int) else None
    return out


def _build_pair_row(
    name: str,
    ra: Optional[Dict[str, Any]],
    rb: Optional[Dict[str, Any]],
    *,
    aliases_a: Dict[int, Tuple[str, ...]],
    aliases_b: Dict[int, Tuple[str, ...]],
    a2l_map: Optional[Dict[str, Optional[int]]],
    range_index: Optional[Tuple[List[int], List[int]]],
) -> MacDiffRow:
    """Classify one symbol present in MAC A, MAC B, or both."""
    addr_a = ra["address"] if ra is not None else None
    addr_b = rb["address"] if rb is not None else None
    peers_a = _peers_at(aliases_a, addr_a, name)
    peers_b = _peers_at(aliases_b, addr_b, name)

    in_a2l = (name in a2l_map) if a2l_map is not None else None
    a2l_addr = a2l_map.get(name) if a2l_map is not None else None
    in_mem_a = (
        address_in_sorted_ranges(addr_a, range_index)
        if range_index is not None and isinstance(addr_a, int)
        else None
    )
    in_mem_b = (
        address_in_sorted_ranges(addr_b, range_index)
        if range_index is not None and isinstance(addr_b, int)
        else None
    )

    if ra is not None and rb is None:
        status = MAC_STATUS_REMOVED
        note = "removed from B"
    elif ra is None and rb is not None:
        status = MAC_STATUS_ADDED
        note = "added in B"
        if peers_b:
            note += f" (aliases {', '.join(peers_b)})"
    else:
        assert ra is not None and rb is not None
        assert isinstance(addr_a, int) and isinstance(addr_b, int)
        if addr_a != addr_b:
            status = MAC_STATUS_MOVED
            note = f"shifted {format_signed_hex_offset(addr_b - addr_a)}"
        elif peers_a != peers_b:
            status = MAC_STATUS_ALIAS_CHANGED
            before_txt = ", ".join(peers_a) or "none"
            after_txt = ", ".join(peers_b) or "none"
            note = f"aliases changed ({before_txt} -> {after_txt})"
        else:
            status = MAC_STATUS_UNCHANGED
            note = "identical"

    active_addr = addr_b if isinstance(addr_b, int) else addr_a
    if a2l_addr is not None and isinstance(active_addr, int) and active_addr != a2l_addr:
        note += f" (A2L expects 0x{a2l_addr:08X})"

    return MacDiffRow(
        name=name,
        status=status,
        addr_a=addr_a,
        addr_b=addr_b,
        line_a=ra["line_number"] if ra is not None else None,
        line_b=rb["line_number"] if rb is not None else None,
        raw_a=str(ra.get("raw", "")) if ra is not None else "",
        raw_b=str(rb.get("raw", "")) if rb is not None else "",
        aliases_a=peers_a,
        aliases_b=peers_b,
        in_a2l=in_a2l,
        a2l_addr=a2l_addr,
        in_mem_a=in_mem_a,
        in_mem_b=in_mem_b,
        note=note,
    )


def compare_mac_files(
    raw_path_a: str | Path,
    raw_path_b: str | Path,
    *,
    base_dir: Optional[Path] = None,
    a2l_tags: Optional[Sequence[Dict[str, Any]]] = None,
    image_ranges: Optional[Sequence[Tuple[int, int]]] = None,
    resolver: Optional[PathResolver] = None,
    parser: MacParser = parse_mac_file,
    allow_same_file: bool = False,
) -> MacCompareResult:
    """
    Summary:
        Resolve and parse two ``.mac`` files fresh, classify every record and
        parse diagnostic into a deterministic :class:`MacCompareResult`, and
        optionally annotate rows against loaded A2L tags and firmware ranges.
        Never raises on missing paths, same-file inputs, or unreadable files —
        every refusal returns ``refused=True`` with clear diagnostics.

    Args:
        raw_path_a (str | Path): Baseline MAC A path.
        raw_path_b (str | Path): Candidate MAC B path.
        base_dir (Optional[Path]): Base directory passed to ``resolver``;
            defaults to ``Path.cwd()``.
        a2l_tags (Optional[Sequence[Dict[str, Any]]]): Optional parsed or
            enriched A2L tags for name/address cross-check.
        image_ranges (Optional[Sequence[Tuple[int, int]]]): Optional firmware
            mapped ``(start, end)`` ranges for binary-search in-memory checks.
        resolver (Optional[PathResolver]): Path resolver; defaults to
            :func:`s19_app.tui.workspace.resolve_input_path`.
        parser (MacParser): MAC parser callable; defaults to frozen
            :func:`s19_app.tui.mac.parse_mac_file`.
        allow_same_file (bool): When False (default), refuses comparing a file
            against itself so stale clipboard paste is caught loudly.

    Returns:
        MacCompareResult: Complete comparison payload or refused result.

    Raises:
        None: Resolution, same-file, and parser errors become refused results.

    Data Flow:
        - Resolve ``raw_path_a`` and ``raw_path_b`` via ``resolver``; refuse
          naming any unresolved path or identical resolved paths.
        - Parse both files via ``parser`` (catching exceptions into refusals).
        - Index valid records, duplicate tag names, parse errors, and aliases.
        - Classify union of tag names with optional A2L/range cross-checks.
        - Sort rows deterministically by triage tier then name/line.

    Dependencies:
        Uses:
            - :func:`s19_app.tui.mac.parse_mac_file` (default parser)
            - :func:`s19_app.tui.workspace.resolve_input_path` (default resolver)
            - :func:`s19_app.range_index.build_sorted_range_index`
            - :func:`s19_app.range_index.address_in_sorted_ranges`
        Used by:
            - ``s19_app.tui.app`` (Wave 1 Inc 1.2 MAC Compare M3 panel)
            - :mod:`s19_app.tui.services.artifact_diff_report_service`

    Example:
        >>> # see tests/test_mac_compare_service.py for executable usage
    """
    if resolver is None:
        from ..workspace import resolve_input_path

        resolver = resolve_input_path
    root = base_dir if base_dir is not None else Path.cwd()

    text_a = str(raw_path_a).strip()
    text_b = str(raw_path_b).strip()
    res_diags: List[str] = []

    def _safe_resolve(raw_text: str, side_label: str) -> Optional[Path]:
        if not raw_text:
            res_diags.append(f"Could not resolve {side_label} path: {raw_text!r}")
            return None
        if "\x00" in raw_text:
            res_diags.append(f"{side_label} path contains an embedded NUL byte — refused.")
            return None
        try:
            resolved = resolver(Path(raw_text), root)
        except (ValueError, OSError, RuntimeError) as exc:
            res_diags.append(f"Invalid {side_label} path ({type(exc).__name__}: {exc})")
            return None
        if resolved is None:
            res_diags.append(f"Could not resolve {side_label} path: {raw_text!r}")
            return None
        try:
            st = os.stat(resolved)
        except (OSError, ValueError, RuntimeError) as exc:
            res_diags.append(f"Cannot stat {side_label} path ({type(exc).__name__}: {exc})")
            return None
        if not stat.S_ISREG(st.st_mode):
            res_diags.append(f"{side_label} path is not a regular file: {raw_text!r}")
            return None
        return resolved

    path_a = _safe_resolve(text_a, "MAC A")
    path_b = _safe_resolve(text_b, "MAC B")
    if res_diags or path_a is None or path_b is None:
        return _refused_mac_compare(res_diags)

    try:
        same_file = not allow_same_file and path_a.resolve() == path_b.resolve()
    except (OSError, ValueError, RuntimeError) as exc:
        return _refused_mac_compare([f"Cannot canonicalize MAC paths ({type(exc).__name__}: {exc})"])
    if same_file:
        return _refused_mac_compare(
            [
                f"MAC A and MAC B resolve to the same file ({path_a.name}) — "
                "pick two distinct .mac files (check for stale clipboard paste)."
            ]
        )

    try:
        parsed_a = parser(path_a)
        parsed_b = parser(path_b)
    except Exception as exc:  # noqa: BLE001 — isolation boundary
        return _refused_mac_compare([f"{type(exc).__name__}: {exc}"])

    recs_a = list(parsed_a.get("records", []))
    recs_b = list(parsed_b.get("records", []))
    diags_a = tuple(str(d) for d in parsed_a.get("diagnostics", []))
    diags_b = tuple(str(d) for d in parsed_b.get("diagnostics", []))

    # Surface read failure (0 records + "Failed to read file:" diagnostic) as refusal
    if not recs_a and any(d.startswith("Failed to read file:") for d in diags_a):
        return _refused_mac_compare([f"MAC A: {diags_a[0]}"])
    if not recs_b and any(d.startswith("Failed to read file:") for d in diags_b):
        return _refused_mac_compare([f"MAC B: {diags_b[0]}"])

    ok_a, errs_a, dups_a, aliases_a = _index_mac_records(recs_a, "A")
    ok_b, errs_b, dups_b, aliases_b = _index_mac_records(recs_b, "B")

    a2l_map = _a2l_address_lookup(a2l_tags)
    range_index = (
        build_sorted_range_index(list(image_ranges))
        if image_ranges is not None
        else None
    )

    rows: List[MacDiffRow] = list(errs_a) + list(errs_b)
    for name in sorted(set(ok_a) | set(ok_b)):
        rows.append(
            _build_pair_row(
                name,
                ok_a.get(name),
                ok_b.get(name),
                aliases_a=aliases_a,
                aliases_b=aliases_b,
                a2l_map=a2l_map,
                range_index=range_index,
            )
        )

    rows.sort(
        key=lambda r: (
            _STATUS_RANK.get(r.status, 99),
            r.name,
            r.line_a or 0,
            r.line_b or 0,
        )
    )

    counts = _empty_counts()
    for row in rows:
        counts[row.status] = counts.get(row.status, 0) + 1

    notes: List[str] = []
    if dups_a:
        notes.append(f"MAC A contains duplicate tag names (last wins): {', '.join(dups_a)}")
    if dups_b:
        notes.append(f"MAC B contains duplicate tag names (last wins): {', '.join(dups_b)}")

    ref_a = MacFileRef(
        label=path_a.name,
        path=str(path_a),
        total_records=len(recs_a),
        valid_records=sum(1 for r in recs_a if r.get("parse_ok")),
        diagnostic_count=len(diags_a),
        duplicate_names=dups_a,
    )
    ref_b = MacFileRef(
        label=path_b.name,
        path=str(path_b),
        total_records=len(recs_b),
        valid_records=sum(1 for r in recs_b if r.get("parse_ok")),
        diagnostic_count=len(diags_b),
        duplicate_names=dups_b,
    )

    return MacCompareResult(
        mac_a=ref_a,
        mac_b=ref_b,
        rows=tuple(rows),
        counts=counts,
        diags_a=diags_a,
        diags_b=diags_b,
        aliases_a=aliases_a,
        aliases_b=aliases_b,
        a2l_checked=a2l_map is not None,
        mem_checked=range_index is not None,
        diagnostics=tuple(notes),
        refused=False,
    )
