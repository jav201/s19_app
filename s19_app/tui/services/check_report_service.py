"""Pure headless A2L & multi-base Check Report service (Batch E Inc 4, R-BE.10).

Provides:
- Fast A2L symbol/span lookup (:func:`build_a2l_lookup_index`,
  :func:`preload_definitions`, :func:`resolve_a2l_meta`) resolving exact symbol
  names, exact start addresses, and full half-open ``[start, end)`` spans
  (including mid-symbol checks and diffs).
- 4-base byte transcoding (:func:`decode_bytes_multi_base`) emitting **Hex**,
  **Raw Dec**, **Physical** (via :mod:`s19_app.tui.a2l_definition` for scalars,
  enums, ASCII text, and ``VAL_BLK``/``CURVE``/``MAP`` value elements with
  ``values_offset`` and IEEE float bit-unpack safety), and C-17-scrubbed
  **UTF-8 / ASCII**.
- On-screen Check Editor detail formatting (:func:`format_check_detail_lines`).
- Paired Markdown + self-contained HTML Check Report generation
  (:func:`generate_check_report_md`, :func:`generate_check_report_html`,
  :func:`write_check_report`) with symlink/reparse-point safety, paired
  collision-safe ``-01..-99`` slots, atomic ``O_CREAT|O_EXCL`` ``.part`` writes,
  ``md_safe`` Mode A Markdown escaping, and ``html.escape(_normalise(...))``
  HTML safety (zero ``<script>``, zero external resources).

Pure headless boundary (C-7): standard library plus ``a2l``, ``a2l_definition``,
``changes.model``, ``markdown_safety``, ``report_service``, ``workspace``, and
``version`` only — zero ``textual``, ``rich``, ``logging``, ``patch_four_base``,
or ``s19_app.utils.safe_text`` imports.
"""

from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import html
import os
from pathlib import Path
import re
import secrets
import struct
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from ...version import __version__
from ..a2l import DATATYPE_SIZES, MAX_A2L_DECODE_BYTES
from ..a2l_definition import (
    Decoded,
    Definition,
    Refusal,
    decode_definition,
    describe_definition,
    describe_definitions,
)
from ..changes.model import ChangeDocument, CheckRunEntry, CheckRunResult
from ..workspace import _is_reparse_point
from .markdown_safety import _normalise, md_safe
from .report_service import REPORT_TIMESTAMP_FORMAT
from .report_style import (
    BarSegment,
    FilterOption,
    KpiCard,
    escape_html,
    format_report_utc,
    render_callout,
    render_details_card,
    render_footer,
    render_html_document,
    render_kpi_strip,
    render_pill,
    render_report_header,
    render_stacked_bar_svg,
    render_status_filter,
    render_toc,
)

#: Filename regexes for standalone Check Reports (R-BE.10).
CHECK_REPORT_MD_REGEX = re.compile(r"^\d{8}T\d{6}Z(-\d{2})?-check-report\.md$")
CHECK_REPORT_HTML_REGEX = re.compile(r"^\d{8}T\d{6}Z(-\d{2})?-check-report\.html$")

#: Maximum byte span decoded by :func:`decode_bytes_multi_base` to prevent DoS
#: on pathological layouts.
_MAX_DECODE_SPAN = min(4096, MAX_A2L_DECODE_BYTES)
_MAX_ARRAY_ELEMENTS = 16
_MAX_DETAIL_ENTRIES = 64

_INT_STRUCT: Dict[str, Tuple[str, int]] = {
    "UBYTE": ("B", 1),
    "BYTE": ("B", 1),
    "SBYTE": ("b", 1),
    "UWORD": ("H", 2),
    "WORD": ("H", 2),
    "SWORD": ("h", 2),
    "ULONG": ("I", 4),
    "LONG": ("I", 4),
    "SLONG": ("i", 4),
    "A_UINT64": ("Q", 8),
    "A_INT64": ("q", 8),
}

_FLOAT_RAW_STRUCT: Dict[str, Tuple[str, int, str]] = {
    "FLOAT16_IEEE": ("H", 2, "u16"),
    "FLOAT32_IEEE": ("I", 4, "u32"),
    "FLOAT64_IEEE": ("Q", 8, "u64"),
}

NowFn = Callable[[], datetime]


def _default_now() -> datetime:
    return datetime.now(timezone.utc)


def _html_esc(value: object) -> str:
    """Normalize control/bidi/surrogate chars then HTML-escape (M-4)."""
    return html.escape(_normalise(str(value)), quote=True)


def _md_val(value: object, *, limit: int = 160) -> str:
    """Escape file-derived text for Markdown Mode A with explicit limit."""
    return md_safe(str(value), limit=limit)


def _elem_size(datatype: Optional[str]) -> int:
    if not datatype:
        return 1
    if datatype in _INT_STRUCT:
        return _INT_STRUCT[datatype][1]
    if datatype in _FLOAT_RAW_STRUCT:
        return _FLOAT_RAW_STRUCT[datatype][1]
    return int(DATATYPE_SIZES.get(datatype, 1))


@dataclass(frozen=True)
class A2lMeta:
    """Human-readable A2L explanation metadata for a resolved symbol."""

    symbol: str
    description: str
    compu_description: str
    section: str
    kind: str
    datatype: str
    byte_order: str
    byte_length: Optional[int]
    formula: str
    unit: str
    limits: str
    bit_mask: str


@dataclass(frozen=True)
class MultiBaseDecoded:
    """Byte sequence decoded across Hex, Raw Dec, Physical, and UTF-8/ASCII."""

    hex_str: str
    dec_str: str
    phys_str: str
    utf8_str: str


@dataclass(slots=True)
class A2lLookupIndex:
    """Pre-indexed A2L lookup structure for O(log N) span & O(1) name resolution."""

    a2l_data: Optional[dict]
    tags_by_name: Dict[str, dict] = field(default_factory=dict)
    compu_methods: Dict[str, dict] = field(default_factory=dict)
    #: Sorted by (start, end, name): (start, end, name).
    spans: List[Tuple[int, int, str]] = field(default_factory=list)
    starts: List[int] = field(default_factory=list)
    prefix_max_end: List[int] = field(default_factory=list)
    definitions: Dict[str, Definition] = field(default_factory=dict)


@dataclass(frozen=True)
class CheckReportResult:
    """Outcome of writing a paired Markdown + HTML Check Report."""

    md_path: Optional[Path] = None
    html_path: Optional[Path] = None
    written: bool = False
    diagnostics: Tuple[str, ...] = ()


def build_a2l_lookup_index(a2l_data: Optional[dict]) -> A2lLookupIndex:
    """Build a fast symbol-name and half-open-span index from ``a2l_data``."""
    index = A2lLookupIndex(a2l_data=a2l_data)
    if not isinstance(a2l_data, dict):
        return index
    compu_raw = (
        a2l_data.get("compu_methods_by_name")
        or a2l_data.get("compu_methods")
        or {}
    )
    if isinstance(compu_raw, dict):
        index.compu_methods = compu_raw
    tags = a2l_data.get("tags") or []
    spans: List[Tuple[int, int, str]] = []
    for tag in tags:
        if not isinstance(tag, dict):
            continue
        name = tag.get("name")
        if not isinstance(name, str) or not name:
            continue
        if name not in index.tags_by_name:
            index.tags_by_name[name] = tag
        addr = tag.get("address")
        if isinstance(addr, int) and not isinstance(addr, bool) and addr >= 0:
            raw_len = tag.get("length")
            length = (
                raw_len
                if isinstance(raw_len, int)
                and not isinstance(raw_len, bool)
                and raw_len > 0
                else 1
            )
            spans.append((addr, addr + length, name))
    spans.sort(key=lambda item: (item[0], item[1], item[2]))
    index.spans = spans
    index.starts = [s[0] for s in spans]
    running_max = -1
    prefix_max: List[int] = []
    for _start, end, _name in spans:
        if end > running_max:
            running_max = end
        prefix_max.append(running_max)
    index.prefix_max_end = prefix_max
    return index


def _match_symbol_name(
    index: A2lLookupIndex,
    *,
    symbol: Optional[str] = None,
    address: Optional[int] = None,
    length: Optional[int] = None,
) -> Optional[str]:
    """Match an A2L tag name by exact symbol, exact span, start, containing, or overlap."""
    if isinstance(symbol, str) and symbol and symbol in index.tags_by_name:
        return symbol
    if (
        not isinstance(address, int)
        or isinstance(address, bool)
        or address < 0
        or not index.spans
    ):
        return None
    span_len = (
        length
        if isinstance(length, int) and not isinstance(length, bool) and length > 0
        else 1
    )
    e_start = address
    e_end = address + span_len
    hi = bisect_left(index.starts, e_end)
    candidates: List[Tuple[int, int, str]] = []
    for pos in range(hi - 1, -1, -1):
        if index.prefix_max_end[pos] <= e_start:
            break
        t_start, t_end, t_name = index.spans[pos]
        if t_start < e_end and t_end > e_start:
            candidates.append((t_start, t_end, t_name))
    if not candidates:
        return None
    # Rank: exact (start, end) > exact start > full containment > overlap
    def _rank(item: Tuple[int, int, str]) -> Tuple[int, int, int, str]:
        t_start, t_end, t_name = item
        if t_start == e_start and t_end == e_end:
            tier = 0
        elif t_start == e_start:
            tier = 1
        elif t_start <= e_start and t_end >= e_end:
            tier = 2
        else:
            tier = 3
        return (tier, t_end - t_start, t_start, t_name)

    candidates.sort(key=_rank)
    return candidates[0][2]


def preload_definitions(
    index: A2lLookupIndex,
    names: Iterable[str],
) -> None:
    """Batch-describe all uncached symbol names in a single A2L pass (M-3)."""
    if not isinstance(index.a2l_data, dict):
        return
    missing = sorted(
        {
            name
            for name in names
            if isinstance(name, str)
            and name
            and name in index.tags_by_name
            and name not in index.definitions
        }
    )
    if not missing:
        return
    described = describe_definitions(missing, index.a2l_data)
    index.definitions.update(described)


def _format_formula(definition: Definition) -> str:
    if definition.kind == "text":
        return f"ASCII / UTF-8 ({definition.byte_length or 0} B)"
    ct = definition.conversion_type or "IDENTICAL"
    if ct == "LINEAR" and definition.coeffs_linear:
        a, b = definition.coeffs_linear
        if a is not None and b is not None:
            scale = f"{a:g}*raw" if a != 1 else "raw"
            if b != 0:
                scale += f" + {b:g}"
            return f"LINEAR: phys = {scale}"
    if ct == "RAT_FUNC" and definition.coeffs:
        parts = ", ".join(f"{c:g}" if c is not None else "?" for c in definition.coeffs)
        return f"RAT_FUNC({parts})"
    if ct == "TAB_VERB":
        n_entries = len(definition.enum_entries)
        tbl = definition.enum_table or definition.method_name or "enum"
        return f"TAB_VERB {tbl} ({n_entries} entries)"
    if ct in ("TAB_INTP", "TAB_NOINTP"):
        tbl = definition.compu_tab_ref or definition.method_name or "table"
        return f"{ct} ({tbl})"
    return ct


def _format_limits(definition: Definition) -> str:
    lim = definition.limits
    if lim is None:
        return "-"
    lo = lim.lower_text or (f"{lim.lower:g}" if lim.lower is not None else "")
    hi = lim.upper_text or (f"{lim.upper:g}" if lim.upper is not None else "")
    if lo or hi:
        return f"{lo or '-inf'}..{hi or '+inf'}"
    return "-"


def resolve_a2l_meta(
    index: Optional[A2lLookupIndex],
    *,
    symbol: Optional[str] = None,
    address: Optional[int] = None,
    length: Optional[int] = None,
) -> Tuple[Optional[A2lMeta], Optional[Definition]]:
    """Resolve full :class:`A2lMeta` + :class:`Definition` for an entry."""
    if index is None or not isinstance(index.a2l_data, dict):
        return (None, None)
    name = _match_symbol_name(
        index, symbol=symbol, address=address, length=length
    )
    if name is None:
        return (None, None)
    definition = index.definitions.get(name)
    if definition is None:
        definition = describe_definition(name, index.a2l_data)
        index.definitions[name] = definition
    tag = index.tags_by_name.get(name) or {}
    raw_desc = tag.get("description")
    desc = str(raw_desc).strip() if isinstance(raw_desc, str) else ""
    method_name = definition.method_name or tag.get("conversion") or ""
    compu_entry = (
        index.compu_methods.get(method_name)
        if isinstance(method_name, str) and method_name
        else None
    )
    raw_compu_desc = (
        compu_entry.get("long_identifier")
        if isinstance(compu_entry, dict)
        else None
    )
    compu_desc = (
        str(raw_compu_desc).strip() if isinstance(raw_compu_desc, str) else ""
    )
    kind_label = definition.char_type or definition.kind or "-"
    datatype_label = definition.datatype or str(tag.get("datatype") or "-")
    if definition.kind == "text":
        datatype_label = f"ASCII[{definition.byte_length or tag.get('length') or 0}]"
    bit_mask_label = (
        definition.bit_mask_text
        or (f"0x{definition.bit_mask:X}" if definition.bit_mask is not None else "")
    )
    meta = A2lMeta(
        symbol=name,
        description=desc,
        compu_description=compu_desc,
        section=definition.section or str(tag.get("section") or ""),
        kind=kind_label,
        datatype=datatype_label,
        byte_order=definition.byte_order or "little",
        byte_length=definition.byte_length,
        formula=_format_formula(definition),
        unit=definition.unit or "",
        limits=_format_limits(definition),
        bit_mask=bit_mask_label,
    )
    return (meta, definition)


def _format_hex(data: Sequence[int], limit: int = 32) -> str:
    head = " ".join(f"{int(b) & 0xFF:02X}" for b in data[:limit])
    if len(data) > limit:
        return f"{head} … ({len(data)} B)"
    return head


def _format_utf8_ascii(
    data: Sequence[int], *, is_text: bool = False, limit: int = 48
) -> str:
    """C-17 / Unicode-scrubbed UTF-8/ASCII view using ``markdown_safety._normalise``."""
    window = max(limit * 4, 256)
    raw = bytes(int(b) & 0xFF for b in data[:window])
    if is_text:
        trimmed = raw.rstrip(b"\x00")
        decoded = _normalise(trimmed.decode("utf-8", errors="replace"))
        if len(decoded) > limit:
            decoded = decoded[:limit] + "…"
        if len(data) > window:
            return f'"{decoded}" ({len(data)} B)'
        nul_cnt = len(raw) - len(trimmed)
        if nul_cnt > 0:
            return f'"{decoded}" (+{nul_cnt} NUL)'
        return f'"{decoded}"'
    chars = "".join(chr(b) if 0x20 <= b <= 0x7E else "·" for b in raw[:limit])
    if len(data) > limit:
        chars += "…"
    utf_try = ""
    try:
        u = raw[:limit].decode("utf-8")
        cleaned = _normalise(u)
        if any(ord(ch) > 0x7E and ch != "\uFFFD" for ch in cleaned):
            utf_try = f' utf8="{cleaned[:limit]}"'
    except UnicodeDecodeError:
        pass
    return f'"{chars}"{utf_try}'


def _decode_raw_element(chunk: bytes, datatype: str, byte_order: str) -> Optional[str]:
    order = ">" if byte_order == "big" else "<"
    if datatype in _INT_STRUCT:
        fmt, sz = _INT_STRUCT[datatype]
        if len(chunk) >= sz:
            return str(struct.unpack(order + fmt, chunk[:sz])[0])
    if datatype in _FLOAT_RAW_STRUCT:
        fmt, sz, tag = _FLOAT_RAW_STRUCT[datatype]
        if len(chunk) >= sz:
            bits = struct.unpack(order + fmt, chunk[:sz])[0]
            return f"{bits} ({tag})"
    return None


def _format_raw_dec_no_a2l(data: Sequence[int], limit: int = 16) -> str:
    raw = bytes(int(b) & 0xFF for b in data)
    n = len(raw)
    if n == 1:
        return str(raw[0])
    if n == 2:
        be = struct.unpack(">H", raw)[0]
        le = struct.unpack("<H", raw)[0]
        if be == le:
            return f"{be} ({raw[0]} {raw[1]})"
        return f"be={be} / le={le} ({raw[0]} {raw[1]})"
    if n == 4:
        be = struct.unpack(">I", raw)[0]
        le = struct.unpack("<I", raw)[0]
        if be == le:
            return f"{be}"
        return f"be={be} / le={le}"
    if n == 8:
        be = struct.unpack(">Q", raw)[0]
        le = struct.unpack("<Q", raw)[0]
        if be == le:
            return f"{be}"
        return f"be={be} / le={le}"
    head = " ".join(str(b) for b in raw[:limit])
    return f"{head} … ({n} B)" if n > limit else head


def decode_bytes_multi_base(
    data: Optional[Sequence[int]],
    definition: Optional[Definition] = None,
    *,
    a2l_data: Optional[dict] = None,
    entry_address: Optional[int] = None,
    hex_limit: int = 32,
    dec_limit: int = 16,
    utf_limit: int = 48,
) -> MultiBaseDecoded:
    """Decode raw bytes across Hex, Raw Dec, Physical (A2L), and UTF-8/ASCII (R-BE.10)."""
    if not data:
        return MultiBaseDecoded("-", "-", "-", "-")
    byte_seq = tuple(int(b) & 0xFF for b in data)
    hex_str = _format_hex(byte_seq, limit=hex_limit)
    is_text = definition is not None and definition.kind == "text"
    utf8_str = _format_utf8_ascii(byte_seq, is_text=is_text, limit=utf_limit)

    if definition is None:
        return MultiBaseDecoded(
            hex_str=hex_str,
            dec_str=_format_raw_dec_no_a2l(byte_seq, limit=dec_limit),
            phys_str="-",
            utf8_str=utf8_str,
        )

    # Text / ASCII characteristic
    if is_text:
        dec_bytes = " ".join(str(b) for b in byte_seq[:dec_limit])
        if len(byte_seq) > dec_limit:
            dec_bytes += f" … ({len(byte_seq)} B)"
        phys_str = utf8_str
        if (
            definition.refusal is None
            and definition.address is not None
            and isinstance(definition.byte_length, int)
            and 0 < definition.byte_length <= _MAX_DECODE_SPAN
            and len(byte_seq) == definition.byte_length
            and (entry_address is None or entry_address == definition.address)
        ):
            img_map = {
                definition.address + off: val for off, val in enumerate(byte_seq)
            }
            decoded = decode_definition(definition, a2l_data or {}, img_map)
            if isinstance(decoded, Decoded):
                cleaned = _normalise(decoded.text)
                if len(cleaned) > utf_limit:
                    cleaned = cleaned[:utf_limit] + "…"
                phys_str = f'"{cleaned}"'
        return MultiBaseDecoded(
            hex_str=hex_str,
            dec_str=dec_bytes,
            phys_str=phys_str,
            utf8_str=utf8_str,
        )

    dt = definition.datatype or ""
    elem_sz = _elem_size(dt)
    byte_order = definition.byte_order or "little"
    unit = (definition.unit or "").strip()

    # Default raw decimal from datatype chunks
    raw_bytes = bytes(byte_seq)
    if dt in _INT_STRUCT or dt in _FLOAT_RAW_STRUCT:
        if len(raw_bytes) >= elem_sz and len(raw_bytes) % elem_sz == 0:
            elem_cnt = len(raw_bytes) // elem_sz
            shown_cnt = min(elem_cnt, dec_limit)
            raw_parts = [
                _decode_raw_element(
                    raw_bytes[i * elem_sz : (i + 1) * elem_sz], dt, byte_order
                )
                or "?"
                for i in range(shown_cnt)
            ]
            dec_str = ", ".join(raw_parts)
            if elem_cnt > shown_cnt:
                dec_str += f", … (+{elem_cnt - shown_cnt})"
        else:
            dec_str = _format_raw_dec_no_a2l(byte_seq, limit=dec_limit)
    else:
        dec_str = _format_raw_dec_no_a2l(byte_seq, limit=dec_limit)

    # Physical decode gated on clean Definition + bounded span
    phys_str = "-"
    if (
        definition.refusal is not None
        or definition.address is None
        or not isinstance(definition.byte_length, int)
        or definition.byte_length <= 0
        or definition.byte_length > _MAX_DECODE_SPAN
    ):
        return MultiBaseDecoded(
            hex_str=hex_str, dec_str=dec_str, phys_str=phys_str, utf8_str=utf8_str
        )

    if definition.kind in ("number", "enum"):
        if len(byte_seq) == definition.byte_length and (
            entry_address is None or entry_address == definition.address
        ):
            img_map = {
                definition.address + off: val for off, val in enumerate(byte_seq)
            }
            decoded = decode_definition(definition, a2l_data or {}, img_map)
            if isinstance(decoded, Decoded):
                phys_text = _normalise(decoded.text)
                if definition.kind == "number" and unit and unit not in phys_text:
                    phys_text = f"{phys_text} {unit}"
                phys_str = phys_text
                if definition.bit_mask is not None and decoded.stored is not None:
                    dec_str = f"{dec_str} (masked={decoded.stored})"
    elif definition.kind in ("array", "curve", "map"):
        val_offset = max(0, int(definition.values_offset or 0))
        val_base = definition.address + val_offset
        val_count = definition.element_count
        val_bytes = (
            val_count * elem_sz
            if isinstance(val_count, int) and val_count > 0 and elem_sz > 0
            else None
        )
        slice_bytes: Optional[bytes] = None
        if entry_address is None or entry_address == definition.address:
            if len(raw_bytes) > val_offset:
                tail = raw_bytes[val_offset:]
                slice_bytes = tail[:val_bytes] if val_bytes is not None else tail
        elif (
            entry_address >= val_base
            and (entry_address - val_base) % elem_sz == 0
            and (
                val_bytes is None
                or entry_address + len(raw_bytes) <= val_base + val_bytes
            )
        ):
            slice_bytes = raw_bytes
        if (
            slice_bytes is not None
            and elem_sz > 0
            and len(slice_bytes) >= elem_sz
            and len(slice_bytes) % elem_sz == 0
        ):
            elem_kind = "enum" if definition.conversion_type == "TAB_VERB" else "number"
            elem_def = replace(
                definition,
                kind=elem_kind,
                address=0,
                byte_length=elem_sz,
                refusal=None,
                shape=(),
                element_count=1,
                values_offset=0,
                axes=(),
            )
            total_elems = len(slice_bytes) // elem_sz
            shown_elems = min(total_elems, _MAX_ARRAY_ELEMENTS)
            phys_parts: List[str] = []
            dec_parts: List[str] = []
            for idx in range(shown_elems):
                chunk = slice_bytes[idx * elem_sz : (idx + 1) * elem_sz]
                raw_piece = _decode_raw_element(chunk, dt, byte_order)
                if raw_piece is not None:
                    dec_parts.append(raw_piece)
                mini_map = {off: b for off, b in enumerate(chunk)}
                d_elem = decode_definition(elem_def, a2l_data or {}, mini_map)
                if isinstance(d_elem, Decoded):
                    phys_parts.append(_normalise(d_elem.text))
                else:
                    phys_parts.append("?")
            if dec_parts:
                dec_str = "[" + ", ".join(dec_parts)
                if total_elems > shown_elems:
                    dec_str += f", … (+{total_elems - shown_elems})"
                dec_str += "]"
            if phys_parts:
                body = "[" + ", ".join(phys_parts)
                if total_elems > shown_elems:
                    body += f", … (+{total_elems - shown_elems})"
                body += "]"
                if elem_kind == "number" and unit:
                    body = f"{body} {unit}"
                phys_str = body

    return MultiBaseDecoded(
        hex_str=hex_str, dec_str=dec_str, phys_str=phys_str, utf8_str=utf8_str
    )


def _entry_symbol_hint(
    entry: CheckRunEntry,
    doc_entry_symbol: Optional[str],
) -> Optional[str]:
    if isinstance(doc_entry_symbol, str) and doc_entry_symbol.strip():
        return doc_entry_symbol.strip()
    if isinstance(entry.linkage_symbol, str) and entry.linkage_symbol.strip():
        return entry.linkage_symbol.strip()
    return None


def _preload_for_check_result(
    result: CheckRunResult,
    document: Optional[ChangeDocument],
    index: A2lLookupIndex,
) -> None:
    if index.a2l_data is None:
        return
    doc_entries = document.entries if document is not None else []
    names: List[str] = []
    for idx, rec in enumerate(result.entries):
        doc_sym = doc_entries[idx].symbol if idx < len(doc_entries) else None
        hint = _entry_symbol_hint(rec, doc_sym)
        matched = _match_symbol_name(
            index,
            symbol=hint,
            address=rec.address_start,
            length=max(1, rec.address_end - rec.address_start),
        )
        if matched:
            names.append(matched)
    preload_definitions(index, names)


def format_check_detail_lines(
    result: CheckRunResult,
    *,
    document: Optional[ChangeDocument] = None,
    a2l_index: Optional[A2lLookupIndex] = None,
    max_entries: int = _MAX_DETAIL_ENTRIES,
) -> List[str]:
    """Format concise multi-base & A2L explanation lines for Check Editor ``#check_results_detail``."""
    if not result.entries:
        return []
    if a2l_index is not None:
        _preload_for_check_result(result, document, a2l_index)
    doc_entries = document.entries if document is not None else []
    a2l_data = a2l_index.a2l_data if a2l_index is not None else None
    lines: List[str] = ["A2L & multi-base details:"]
    shown = result.entries[:max_entries]
    for idx, rec in enumerate(shown):
        doc_sym = doc_entries[idx].symbol if idx < len(doc_entries) else None
        hint = _entry_symbol_hint(rec, doc_sym)
        length = max(1, rec.address_end - rec.address_start)
        meta, defn = resolve_a2l_meta(
            a2l_index,
            symbol=hint,
            address=rec.address_start,
            length=length,
        )
        exp = decode_bytes_multi_base(
            rec.expected_bytes,
            defn,
            a2l_data=a2l_data,
            entry_address=rec.address_start,
            hex_limit=12,
            dec_limit=6,
            utf_limit=24,
        )
        act = decode_bytes_multi_base(
            rec.actual_bytes,
            defn,
            a2l_data=a2l_data,
            entry_address=rec.address_start,
            hex_limit=12,
            dec_limit=6,
            utf_limit=24,
        )
        if meta is not None:
            meta_tag = f"{meta.symbol} ({meta.datatype} {meta.byte_order}"
            if meta.unit:
                meta_tag += f", {meta.unit}"
            meta_tag += ")"
            if meta.description:
                short_desc = _normalise(meta.description)[:60]
                meta_tag += f" — {short_desc}"
        elif hint:
            meta_tag = f"{hint} (0x{rec.address_start:08X})"
        else:
            meta_tag = f"0x{rec.address_start:08X} ({length}B)"
        lines.append(
            f"  #{idx + 1} [{rec.result.upper()}] {meta_tag} | "
            f"Exp: Hex={exp.hex_str} Dec={exp.dec_str} Phys={exp.phys_str} UTF={exp.utf8_str} | "
            f"Act: Hex={act.hex_str} Dec={act.dec_str} Phys={act.phys_str} UTF={act.utf8_str}"
        )
    omitted = len(result.entries) - len(shown)
    if omitted > 0:
        lines.append(f"  … (+{omitted} more entries; click Report for full MD/HTML export)")
    return lines


@dataclass(frozen=True)
class _RenderedCheckRow:
    index: int
    verdict: str
    symbol: str
    address_span: str
    length: int
    exp: MultiBaseDecoded
    act: MultiBaseDecoded
    meta: Optional[A2lMeta]
    reason: str


def _prepare_rows(
    result: CheckRunResult,
    document: Optional[ChangeDocument],
    a2l_data: Optional[dict],
) -> List[_RenderedCheckRow]:
    index = build_a2l_lookup_index(a2l_data)
    _preload_for_check_result(result, document, index)
    doc_entries = document.entries if document is not None else []
    rows: List[_RenderedCheckRow] = []
    for idx, rec in enumerate(result.entries, start=1):
        doc_sym = doc_entries[idx - 1].symbol if idx - 1 < len(doc_entries) else None
        hint = _entry_symbol_hint(rec, doc_sym)
        length = max(1, rec.address_end - rec.address_start)
        meta, defn = resolve_a2l_meta(
            index,
            symbol=hint,
            address=rec.address_start,
            length=length,
        )
        exp = decode_bytes_multi_base(
            rec.expected_bytes,
            defn,
            a2l_data=a2l_data,
            entry_address=rec.address_start,
        )
        act = decode_bytes_multi_base(
            rec.actual_bytes,
            defn,
            a2l_data=a2l_data,
            entry_address=rec.address_start,
        )
        sym_display = meta.symbol if meta is not None else (hint or "-")
        reason = rec.reason or rec.reason_code or ""
        rows.append(
            _RenderedCheckRow(
                index=idx,
                verdict=rec.result,
                symbol=sym_display,
                address_span=f"0x{rec.address_start:08X}–0x{rec.address_end - 1:08X}",
                length=length,
                exp=exp,
                act=act,
                meta=meta,
                reason=reason,
            )
        )
    return rows


def _a2l_explanation_summary(meta: Optional[A2lMeta]) -> str:
    if meta is None:
        return "-"
    parts: List[str] = []
    if meta.description:
        parts.append(meta.description)
    type_bits = f"{meta.kind} · {meta.datatype} ({meta.byte_order})"
    parts.append(type_bits)
    if meta.formula and meta.formula != "IDENTICAL":
        parts.append(meta.formula)
    if meta.unit:
        parts.append(f"unit={meta.unit}")
    if meta.limits and meta.limits != "-":
        parts.append(f"limits={meta.limits}")
    if meta.bit_mask:
        parts.append(f"mask={meta.bit_mask}")
    return "; ".join(parts)


def generate_check_report_md(
    result: CheckRunResult,
    *,
    document: Optional[ChangeDocument] = None,
    a2l_data: Optional[dict] = None,
    spec_name: str = "",
    image_name: str = "",
    a2l_name: str = "",
    generated_at: Optional[datetime] = None,
    _prepared_rows: Optional[List[_RenderedCheckRow]] = None,
) -> str:
    """Render a complete Markdown Check Report with A2L metadata and 4-base decoding."""
    ts = generated_at if generated_at is not None else _default_now()
    rows = (
        _prepared_rows
        if _prepared_rows is not None
        else _prepare_rows(result, document, a2l_data)
    )
    passed = int(result.aggregates.get("passed", 0))
    failed = int(result.aggregates.get("failed", 0))
    uncheckable = int(result.aggregates.get("uncheckable", 0))
    total = len(result.entries)

    lines: List[str] = [
        "# Check report",
        "",
        f"- Generated UTC: {format_report_utc(ts)}",
        f"- Tool version: {_md_val(__version__, limit=64)}",
        f"- Check spec: {_md_val(spec_name or '(inline check spec)', limit=160)}",
        f"- Image: {_md_val(image_name or '(no image loaded)', limit=160)}",
        f"- A2L: {_md_val(a2l_name or '(none)', limit=160)}",
        "- Safety doctrine: 0 byte changes. Image unchanged.",
        "",
    ]

    if result.run_blocked_reason:
        lines.extend(
            [
                "## Run blocked",
                "",
                f"> {_md_val(result.run_blocked_reason, limit=240)}",
                "",
            ]
        )

    lines.extend(
        [
            "## Summary",
            "",
            "| Passed | Failed | Uncheckable | Total |",
            "|---|---|---|---|",
            f"| {passed} | {failed} | {uncheckable} | {total} |",
            "",
        ]
    )

    if result.issues:
        lines.extend(["## Declaration issues", ""])
        for issue in result.issues:
            lines.append(
                f"- [{_md_val(issue.code, limit=48)}] "
                f"{_md_val(issue.severity.value, limit=24)}: "
                f"{_md_val(issue.message, limit=240)}"
            )
        lines.append("")

    lines.extend(["## Check results", ""])
    if not rows:
        lines.extend(["No check entries declared.", ""])
    else:
        lines.extend(
            [
                "| # | Verdict | Symbol | Address | Len "
                "| Expected Hex | Expected Dec | Expected Physical | Expected UTF-8 "
                "| Actual Hex | Actual Dec | Actual Physical | Actual UTF-8 "
                "| A2L Explanation |",
                "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
            ]
        )
        for row in rows:
            expl = _a2l_explanation_summary(row.meta)
            if row.reason:
                expl = f"{expl} | Note: {row.reason}" if expl != "-" else f"Note: {row.reason}"
            lines.append(
                f"| {row.index} "
                f"| {_md_val(row.verdict.upper(), limit=24)} "
                f"| {_md_val(row.symbol, limit=120)} "
                f"| {row.address_span} "
                f"| {row.length} "
                f"| {_md_val(row.exp.hex_str, limit=120)} "
                f"| {_md_val(row.exp.dec_str, limit=120)} "
                f"| {_md_val(row.exp.phys_str, limit=120)} "
                f"| {_md_val(row.exp.utf8_str, limit=120)} "
                f"| {_md_val(row.act.hex_str, limit=120)} "
                f"| {_md_val(row.act.dec_str, limit=120)} "
                f"| {_md_val(row.act.phys_str, limit=120)} "
                f"| {_md_val(row.act.utf8_str, limit=120)} "
                f"| {_md_val(expl, limit=240)} |"
            )
        lines.append("")

    # Detailed A2L parameter cards
    a2l_rows = [row for row in rows if row.meta is not None]
    if a2l_rows:
        lines.extend(["## A2L parameter details", ""])
        for row in a2l_rows:
            meta = row.meta
            assert meta is not None
            lines.append(
                f"### #{row.index} {_md_val(meta.symbol, limit=120)} "
                f"({row.address_span}, {row.length} B) — {_md_val(row.verdict.upper(), limit=24)}"
            )
            lines.append("")
            if meta.description:
                lines.append(f"- Description: {_md_val(meta.description, limit=240)}")
            if meta.compu_description and meta.compu_description != meta.description:
                lines.append(
                    f"- Conversion note: {_md_val(meta.compu_description, limit=240)}"
                )
            lines.append(
                f"- Type: {_md_val(meta.section, limit=40)} / "
                f"{_md_val(meta.kind, limit=40)} · "
                f"{_md_val(meta.datatype, limit=40)} ({_md_val(meta.byte_order, limit=16)})"
            )
            lines.append(f"- Formula: {_md_val(meta.formula, limit=160)}")
            unit_md = _md_val(meta.unit, limit=48) if meta.unit else "-"
            limits_md = _md_val(meta.limits, limit=64) if meta.limits != "-" else "-"
            lines.append(
                f"- Unit: {unit_md} · "
                f"Limits: {limits_md}"
                + (f" · Bit mask: {_md_val(meta.bit_mask, limit=32)}" if meta.bit_mask else "")
            )
            lines.append(
                f"- Expected: Hex {_md_val(row.exp.hex_str, limit=120)} | "
                f"Dec {_md_val(row.exp.dec_str, limit=120)} | "
                f"Physical {_md_val(row.exp.phys_str, limit=120)} | "
                f"UTF-8 {_md_val(row.exp.utf8_str, limit=120)}"
            )
            lines.append(
                f"- Actual: Hex {_md_val(row.act.hex_str, limit=120)} | "
                f"Dec {_md_val(row.act.dec_str, limit=120)} | "
                f"Physical {_md_val(row.act.phys_str, limit=120)} | "
                f"UTF-8 {_md_val(row.act.utf8_str, limit=120)}"
            )
            lines.append("")

    return "\n".join(lines)


def _norm_check_verdict(raw: object) -> str:
    """Normalize a check row verdict against the closed allowlist; fail closed to ``uncheckable``."""
    v = str(raw or "").strip().lower()
    return v if v in ("pass", "fail", "uncheckable") else "uncheckable"


def _verdict_pill(verdict: str) -> str:
    norm = _norm_check_verdict(verdict)
    if norm == "pass":
        return render_pill("PASS", "ok", glyph="✓")
    if norm == "fail":
        return render_pill("FAIL", "err", glyph="✗")
    return render_pill("UNCHECKABLE", "warn", glyph="▲")


def _verdict_tone(verdict: str) -> str:
    norm = _norm_check_verdict(verdict)
    return "ok" if norm == "pass" else ("err" if norm == "fail" else "warn")


def generate_check_report_html(
    result: CheckRunResult,
    *,
    document: Optional[ChangeDocument] = None,
    a2l_data: Optional[dict] = None,
    spec_name: str = "",
    image_name: str = "",
    a2l_name: str = "",
    generated_at: Optional[datetime] = None,
    _prepared_rows: Optional[List[_RenderedCheckRow]] = None,
) -> str:
    """Render a self-contained HTML Check Report (Calm Dark + Paper Light print, zero JS)."""
    ts = generated_at if generated_at is not None else _default_now()
    ts_str = format_report_utc(ts)
    rows = (
        _prepared_rows
        if _prepared_rows is not None
        else _prepare_rows(result, document, a2l_data)
    )
    passed = int(result.aggregates.get("passed", 0))
    failed = int(result.aggregates.get("failed", 0))
    uncheckable = int(result.aggregates.get("uncheckable", 0))
    total = len(result.entries)

    if result.run_blocked_reason:
        stamp_text, stamp_tone = "BLOCKED", "warn"
    elif failed > 0:
        stamp_text, stamp_tone = f"{failed} FAIL / {total} TOTAL", "err"
    elif uncheckable > 0:
        stamp_text, stamp_tone = f"{uncheckable} UNCHECKABLE / {total} TOTAL", "warn"
    else:
        stamp_text, stamp_tone = f"{passed}/{total} PASS", "ok"

    a2l_rows = [row for row in rows if row.meta is not None]
    toc_items: List[Tuple[str, str]] = [("summary", "Summary")]
    if result.issues:
        toc_items.append(("issues", f"Declaration issues ({len(result.issues)})"))
    toc_items.append(("results", f"Check results ({len(rows)})"))
    if a2l_rows:
        toc_items.append(("a2l-details", f"A2L parameter details ({len(a2l_rows)})"))

    body_parts: List[str] = [
        render_report_header(
            eyebrow="Check Report",
            title=f"Check report — {spec_name or 'check spec'}",
            meta_items=[
                ("Generated UTC", ts_str),
                ("Tool version", __version__),
                ("Check spec", spec_name or "(inline check spec)"),
                ("Image", image_name or "(no image loaded)"),
                ("A2L", a2l_name or "(none)"),
                ("Safety", "0 byte changes. Image unchanged."),
            ],
            stamp_text=stamp_text,
            stamp_tone=stamp_tone,
        ),
        render_toc(toc_items),
    ]

    if result.run_blocked_reason:
        body_parts.append(
            render_callout(
                "Run blocked",
                f"<p>{escape_html(result.run_blocked_reason)}</p>",
                tone="warn",
            )
        )

    body_parts.append('<section id="summary">')
    body_parts.append("<h2>Summary</h2>")
    body_parts.append(
        render_kpi_strip(
            [
                KpiCard("Passed", str(passed), f"{total} total", "ok"),
                KpiCard("Failed", str(failed), "Requires action" if failed else "None", "err" if failed else "neutral"),
                KpiCard("Uncheckable", str(uncheckable), "Review scope" if uncheckable else "None", "warn" if uncheckable else "neutral"),
                KpiCard("Total", str(total), "Read-only check", "neutral"),
            ]
        )
    )
    body_parts.append(
        render_stacked_bar_svg(
            [
                BarSegment("Passed", passed, "svg-ok"),
                BarSegment("Failed", failed, "svg-err"),
                BarSegment("Uncheckable", uncheckable, "svg-warn"),
            ],
            total_label=f"{total} checks",
            aria_label="Check verdict breakdown",
        )
    )
    body_parts.append("</section>")

    if result.issues:
        issue_items = "".join(
            f"<li><code>[{escape_html(issue.code)}]</code> "
            f"<strong>{escape_html(issue.severity.value)}:</strong> "
            f"{escape_html(issue.message)}</li>"
            for issue in result.issues
        )
        body_parts.append(
            '<section id="issues">'
            "<h2>Declaration issues</h2>"
            + render_callout("Issues", f"<ul>{issue_items}</ul>", tone="warn")
            + "</section>"
        )

    extra_css = ""
    body_parts.append('<section id="results">')
    body_parts.append("<h2>Check results</h2>")
    if not rows:
        body_parts.append("<p>No check entries declared.</p>")
    else:
        norm_verdicts = [_norm_check_verdict(row.verdict) for row in rows]
        n_pass = sum(1 for v in norm_verdicts if v == "pass")
        n_fail = sum(1 for v in norm_verdicts if v == "fail")
        n_unchk = sum(1 for v in norm_verdicts if v == "uncheckable")
        row_html_parts: List[str] = [
            '<div class="table-wrap"><table class="data"><thead><tr>'
            "<th>#</th><th>Verdict</th><th>Symbol</th><th>Address</th><th>Len</th>"
            "<th>Expected (Hex / Dec / Physical / UTF-8)</th>"
            "<th>Actual (Hex / Dec / Physical / UTF-8)</th>"
            "<th>A2L Explanation</th>"
            "</tr></thead><tbody>"
        ]
        for row, verdict in zip(rows, norm_verdicts):
            expl = _a2l_explanation_summary(row.meta)
            if row.reason:
                expl = f"{expl} — Note: {row.reason}" if expl != "-" else f"Note: {row.reason}"
            exp_cell = (
                f"<div><strong>Hex:</strong> <code>{escape_html(row.exp.hex_str)}</code></div>"
                f"<div><strong>Dec:</strong> <code>{escape_html(row.exp.dec_str)}</code></div>"
                f"<div><strong>Phys:</strong> <code>{escape_html(row.exp.phys_str)}</code></div>"
                f"<div><strong>UTF-8:</strong> <code>{escape_html(row.exp.utf8_str)}</code></div>"
            )
            act_cell = (
                f"<div><strong>Hex:</strong> <code>{escape_html(row.act.hex_str)}</code></div>"
                f"<div><strong>Dec:</strong> <code>{escape_html(row.act.dec_str)}</code></div>"
                f"<div><strong>Phys:</strong> <code>{escape_html(row.act.phys_str)}</code></div>"
                f"<div><strong>UTF-8:</strong> <code>{escape_html(row.act.utf8_str)}</code></div>"
            )
            row_html_parts.append(
                f'<tr data-status="{verdict}">'
                f"<td>{row.index}</td>"
                f"<td>{_verdict_pill(verdict)}</td>"
                f"<td><code>{escape_html(row.symbol)}</code></td>"
                f"<td><code>{escape_html(row.address_span)}</code></td>"
                f"<td>{row.length}</td>"
                f"<td>{exp_cell}</td>"
                f"<td>{act_cell}</td>"
                f"<td>{escape_html(expl)}</td>"
                "</tr>"
            )
        row_html_parts.append("</tbody></table></div>")
        filter_css, filter_html = render_status_filter(
            group_id="check-rows",
            options=[
                FilterOption("all", "All", len(rows), True, ()),
                FilterOption("action", "Action Needed", n_fail + n_unchk, False, ("fail", "uncheckable")),
                FilterOption("fail", "Failed", n_fail, False, ("fail",)),
                FilterOption("uncheckable", "Uncheckable", n_unchk, False, ("uncheckable",)),
                FilterOption("pass", "Passed", n_pass, False, ("pass",)),
            ],
            items_html="\n".join(row_html_parts),
            label="Filter",
        )
        extra_css = filter_css
        body_parts.append(filter_html)
    body_parts.append("</section>")

    if a2l_rows:
        body_parts.append('<section id="a2l-details">')
        body_parts.append("<h2>A2L parameter details</h2>")
        for row in a2l_rows:
            meta = row.meta
            assert meta is not None
            verdict = _norm_check_verdict(row.verdict)
            summary_html = (
                f'<span>#{row.index} <code>{escape_html(meta.symbol)}</code> '
                f'<span class="muted">({escape_html(row.address_span)}, {row.length} B)</span></span>'
                f"{_verdict_pill(verdict)}"
            )
            detail_items: List[str] = []
            if meta.description:
                detail_items.append(
                    f"<li><strong>Description:</strong> {escape_html(meta.description)}</li>"
                )
            if meta.compu_description and meta.compu_description != meta.description:
                detail_items.append(
                    f"<li><strong>Conversion note:</strong> {escape_html(meta.compu_description)}</li>"
                )
            detail_items.append(
                f"<li><strong>Type:</strong> <code>{escape_html(meta.section)}</code> / "
                f"<code>{escape_html(meta.kind)}</code> · "
                f"<code>{escape_html(meta.datatype)}</code> ({escape_html(meta.byte_order)})</li>"
            )
            detail_items.append(
                f"<li><strong>Formula:</strong> <code>{escape_html(meta.formula)}</code></li>"
            )
            mask_part = (
                f" · <strong>Bit mask:</strong> <code>{escape_html(meta.bit_mask)}</code>"
                if meta.bit_mask
                else ""
            )
            detail_items.append(
                f"<li><strong>Unit:</strong> <code>{escape_html(meta.unit or '-')}</code> · "
                f"<strong>Limits:</strong> <code>{escape_html(meta.limits)}</code>{mask_part}</li>"
            )
            detail_items.append(
                f"<li><strong>Expected:</strong> Hex <code>{escape_html(row.exp.hex_str)}</code> | "
                f"Dec <code>{escape_html(row.exp.dec_str)}</code> | "
                f"Physical <code>{escape_html(row.exp.phys_str)}</code> | "
                f"UTF-8 <code>{escape_html(row.exp.utf8_str)}</code></li>"
            )
            detail_items.append(
                f"<li><strong>Actual:</strong> Hex <code>{escape_html(row.act.hex_str)}</code> | "
                f"Dec <code>{escape_html(row.act.dec_str)}</code> | "
                f"Physical <code>{escape_html(row.act.phys_str)}</code> | "
                f"UTF-8 <code>{escape_html(row.act.utf8_str)}</code></li>"
            )
            body_parts.append(
                render_details_card(
                    summary_html=summary_html,
                    body_html="<ul>" + "".join(detail_items) + "</ul>",
                    tone=_verdict_tone(verdict),
                    open_by_default=(verdict != "pass"),
                    status_attr=verdict,
                )
            )
        body_parts.append("</section>")

    body_parts.append(
        render_footer([f"Tool version: {__version__}", ts_str, "0 byte changes. Image unchanged."])
    )
    return render_html_document(
        title=f"Check report — {spec_name or 'check spec'}",
        body_html="\n".join(body_parts),
        extra_css=extra_css,
    )


def _validate_dest_dir(
    dest_dir: Path, trust_root: Optional[Path]
) -> Tuple[Optional[Path], Tuple[str, ...]]:
    """Validate ``dest_dir`` against symlinks, reparse points, NUL bytes, ``..``, and escape (B-1/B-3)."""
    if "\x00" in str(dest_dir):
        return (None, ("Report destination path contains an invalid NUL character.",))
    if trust_root is not None and "\x00" in str(trust_root):
        return (None, ("Trust root path contains an invalid NUL character.",))
    if ".." in dest_dir.parts:
        return (
            None,
            (f"Refusing to write report to path with parent traversal: {dest_dir}",),
        )
    if trust_root is not None and ".." in trust_root.parts:
        return (
            None,
            (f"Refusing trust root with parent traversal: {trust_root}",),
        )

    abs_dest = Path(os.path.abspath(str(dest_dir)))
    abs_root: Optional[Path] = (
        Path(os.path.abspath(str(trust_root))) if trust_root is not None else None
    )

    if abs_root is not None:
        # Must sit lexically inside trust_root BEFORE any mkdir side effect (B-1).
        try:
            rel_parts = abs_dest.relative_to(abs_root).parts
        except ValueError:
            return (
                None,
                (f"Report destination escapes trust root: {dest_dir}",),
            )
        cur = abs_root
        for part in rel_parts:
            cur = cur / part
            if _is_reparse_point(cur):
                return (
                    None,
                    (f"Refusing to write report through symlink/reparse point: {cur}",),
                )
            if cur.exists() and not cur.is_dir():
                return (
                    None,
                    (f"Report destination component is not a directory: {cur}",),
                )
    elif _is_reparse_point(abs_dest):
        return (
            None,
            (f"Refusing to write report through symlink/reparse point: {dest_dir}",),
        )

    if abs_dest.exists() and not abs_dest.is_dir():
        return (None, (f"Report destination is not a directory: {dest_dir}",))

    try:
        abs_dest.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return (None, (f"Could not create report directory: {type(exc).__name__}",))

    if _is_reparse_point(abs_dest) or not abs_dest.is_dir():
        return (
            None,
            (f"Refusing to write report through symlink/reparse point: {dest_dir}",),
        )

    if abs_root is not None:
        try:
            if not abs_dest.resolve().is_relative_to(abs_root.resolve()):
                return (
                    None,
                    (f"Report destination escapes trust root: {dest_dir}",),
                )
        except (OSError, ValueError):
            return (None, ("Could not verify report destination containment.",))

    return (dest_dir, ())


def _slot_is_free(path: Path) -> bool:
    return not path.exists() and not path.is_symlink() and not _is_reparse_point(path)


def _allocate_paired_slots(dest_dir: Path, timestamp: datetime) -> Tuple[Path, Path]:
    """Reserve a shared collision-free ``<ts>(-NN)?-check-report.{md,html}`` pair."""
    base = timestamp.strftime(REPORT_TIMESTAMP_FORMAT)
    md_cand = dest_dir / f"{base}-check-report.md"
    html_cand = dest_dir / f"{base}-check-report.html"
    if _slot_is_free(md_cand) and _slot_is_free(html_cand):
        return (md_cand, html_cand)
    for counter in range(1, 100):
        md_cand = dest_dir / f"{base}-{counter:02d}-check-report.md"
        html_cand = dest_dir / f"{base}-{counter:02d}-check-report.html"
        if _slot_is_free(md_cand) and _slot_is_free(html_cand):
            return (md_cand, html_cand)
    raise FileExistsError(
        f"100 check reports already exist for second {base} — refusing to overwrite."
    )


def _write_report_atomic(target: Path, content: str) -> None:
    """Write ``target`` atomically via an exclusive unpredictable ``.part`` file (B-2/M-4)."""
    data = content.replace("\r\n", "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY  # pragma: no cover - Windows only
    part = target.with_name(f"{target.name}.{secrets.token_hex(8)}.part")
    fd = os.open(str(part), flags, 0o600)
    try:
        try:
            handle = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        with handle:
            handle.write(data)
        os.replace(part, target)
    except BaseException:
        try:
            part.unlink()
        except OSError:
            pass
        raise


def _remove_orphan_report(path: Path) -> None:
    """Remove an orphan Markdown report when its paired HTML write fails (B-2)."""
    try:
        path.unlink()
    except OSError:
        pass


def write_check_report(
    result: CheckRunResult,
    *,
    dest_dir: Path,
    trust_root: Optional[Path] = None,
    document: Optional[ChangeDocument] = None,
    a2l_data: Optional[dict] = None,
    spec_name: str = "",
    image_name: str = "",
    a2l_name: str = "",
    now_fn: Optional[NowFn] = None,
) -> CheckReportResult:
    """Write paired Markdown + self-contained HTML Check Reports symlink-safely (R-BE.10)."""
    safe_dir, diags = _validate_dest_dir(Path(dest_dir), Path(trust_root) if trust_root is not None else None)
    if safe_dir is None:
        return CheckReportResult(written=False, diagnostics=diags)

    clock = now_fn if now_fn is not None else _default_now
    generated_at = clock()
    prepared_rows = _prepare_rows(result, document, a2l_data)
    md_text = generate_check_report_md(
        result,
        document=document,
        a2l_data=a2l_data,
        spec_name=spec_name,
        image_name=image_name,
        a2l_name=a2l_name,
        generated_at=generated_at,
        _prepared_rows=prepared_rows,
    )
    html_text = generate_check_report_html(
        result,
        document=document,
        a2l_data=a2l_data,
        spec_name=spec_name,
        image_name=image_name,
        a2l_name=a2l_name,
        generated_at=generated_at,
        _prepared_rows=prepared_rows,
    )

    md_path, html_path = _allocate_paired_slots(safe_dir, generated_at)
    _write_report_atomic(md_path, md_text)
    try:
        _write_report_atomic(html_path, html_text)
    except BaseException:
        _remove_orphan_report(md_path)
        raise

    return CheckReportResult(
        md_path=md_path,
        html_path=html_path,
        written=True,
        diagnostics=(),
    )
