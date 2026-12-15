"""Pure C-7 multi-byte raw target packer and 16-byte S19 context slice builder (Track 3 inc-3).

Zero Textual imports, zero service/engine imports, zero raw hex colour literals.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import re
import struct
from typing import Mapping, Optional, Sequence, Tuple

from rich.text import Text

from .insight_style import CYAN, DGRAY, GREEN, VALUE, YELLOW
from ..utils import safe_text

RAW_KINDS: Tuple[str, ...] = ("raw", "u8", "u16", "u32", "f32", "utf8")
RAW_ENDIANS: Tuple[str, ...] = ("little", "big")
DEFAULT_RAW_MAX_BYTES: int = 256
_MAX_ADDR_LEN: int = 32
_MAX_ADDR_VAL: int = 0xFFFFFFFF
_ADDR_SPACE_END: int = 0x1_0000_0000

_HEX_ADDR_RE = re.compile(r"^0[xX]([0-9A-Fa-f](?:_?[0-9A-Fa-f])*)$")
_DEC_UINT_RE = re.compile(r"^[0-9]{1,12}$")
_HEX_TOKEN_RE = re.compile(r"^(?:0[xX])?([0-9A-Fa-f]{1,2})$")
_HEX_CONTIG_RE = re.compile(r"^(?:0[xX])?([0-9A-Fa-f]+)$")
_HEX_WORD_RE = re.compile(r"^0[xX]([0-9A-Fa-f](?:_?[0-9A-Fa-f])*)$")
_INT_DEC_RE = re.compile(r"^[+]?[0-9]{1,20}$")
_FLOAT_ASCII_RE = re.compile(r"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")

_INT_WIDTHS = {"u8": 1, "u16": 2, "u32": 4}
_KIND_PLACEHOLDERS = {
    "raw": "DE AD BE EF",
    "u8": "0..255 or 0xFF",
    "u16": "0..65535 or 0x01F4",
    "u32": "0..4294967295 or 0x12345678",
    "f32": "1.5 or 0x3FC00000",
    "utf8": "ASCII / UTF-8 text",
}


@dataclass(frozen=True)
class RawPackResult:
    """Result of packing one raw target address and typed payload."""

    ok: bool
    address: Optional[int]
    address_text: str
    kind: str
    byte_order: str
    packed: Tuple[int, ...]
    bytes_hex: str
    word_hex: str
    in_image_count: int
    out_of_range: bool
    error: Optional[str]
    was_slice: Text
    now_slice: Text


def _scrub(text: str, limit: int = 96) -> str:
    clean = safe_text(text).plain.replace("\n", " ").replace("\r", " ")
    if len(clean) > limit:
        return clean[: limit - 1] + "…"
    return clean


def placeholder_for_kind(kind: str) -> str:
    """Return input placeholder text for a raw packer kind."""
    return _KIND_PLACEHOLDERS.get(kind, "DE AD BE EF")


def parse_raw_address(addr_text: str) -> Tuple[Optional[int], Optional[str]]:
    """Parse a target address strictly as ASCII 0x hex or non-negative decimal within 32 bits."""
    raw = (addr_text or "").strip()
    if not raw:
        return None, "Enter target address (e.g. 0x1000)"
    if len(raw) > _MAX_ADDR_LEN or not raw.isascii():
        return None, f"Invalid address: {_scrub(raw, 24)}"
    m_hex = _HEX_ADDR_RE.match(raw)
    if m_hex is not None:
        val = int(m_hex.group(1).replace("_", ""), 16)
    elif _DEC_UINT_RE.match(raw):
        val = int(raw, 10)
    else:
        return None, f"Invalid address: {_scrub(raw, 24)}"
    if val < 0 or val > _MAX_ADDR_VAL:
        return None, f"Address out of 32-bit range: {_scrub(raw, 24)}"
    return val, None


def _build_mem_slices(
    address: int,
    packed: Tuple[int, ...],
    mem_map: Optional[Mapping[int, int]],
) -> Tuple[Text, Text, int, bool]:
    """Build compact 16-byte aligned WAS and NOW memory context slices (<= 2 rows, <= 64 cols)."""
    base = address & ~0xF
    span_len = len(packed)
    span_end = address + max(1, span_len)
    last_row_base = min((span_end - 1) & ~0xF, base + 0x10)
    row_bases = [base] if last_row_base == base else [base, base + 0x10]

    target_map = {address + i: b for i, b in enumerate(packed)}
    in_image = 0
    if mem_map is not None:
        for i in range(span_len):
            if (address + i) in mem_map:
                in_image += 1
    out_of_range = mem_map is not None and span_len > 0 and in_image < span_len

    was_text = Text()
    now_text = Text()
    for r_idx, row_base in enumerate(row_bases):
        if r_idx > 0:
            was_text.append("\n")
            now_text.append("\n")
        addr_lbl = f"0x{row_base:04X}" if row_base <= 0xFFFF else f"0x{row_base:08X}"
        was_text.append(f"{addr_lbl} WAS ", style=CYAN)
        now_text.append(f"{addr_lbl} NOW ", style=CYAN)
        for off in range(16):
            cur = row_base + off
            if off > 0:
                sep = "  " if off == 8 else " "
                was_text.append(sep, style=DGRAY)
                now_text.append(sep, style=DGRAY)
            old_b = mem_map.get(cur) if mem_map is not None else None
            old_s = "--" if old_b is None else f"{old_b:02X}"
            if cur in target_map:
                new_b = target_map[cur]
                was_text.append(old_s, style=VALUE if old_b is not None else YELLOW)
                if mem_map is not None and old_b is None:
                    now_style = f"bold {YELLOW}"
                elif old_b is None or old_b != new_b:
                    now_style = f"bold {GREEN}"
                else:
                    now_style = VALUE
                now_text.append(f"{new_b:02X}", style=now_style)
            else:
                was_text.append(old_s, style=DGRAY)
                now_text.append(old_s, style=DGRAY)
    return was_text, now_text, in_image, out_of_range


def _pack_raw_bytes(value_text: str, max_bytes: int) -> Tuple[Optional[Tuple[int, ...]], Optional[str]]:
    s = (value_text or "").strip()
    if not s:
        return None, "Enter hex bytes (e.g. DE AD BE EF)"
    if not s.isascii():
        return None, "Hex bytes must be ASCII"
    if "," in s:
        return None, "Use spaces between hex bytes (no commas)"
    parts = s.split()
    out: list[int] = []
    if len(parts) == 1:
        tok = parts[0]
        m_single = _HEX_TOKEN_RE.match(tok)
        if m_single is not None:
            out.append(int(m_single.group(1), 16))
        else:
            m_cont = _HEX_CONTIG_RE.match(tok)
            if m_cont is None:
                return None, f"Invalid hex bytes: {_scrub(tok, 24)}"
            digits = m_cont.group(1)
            if len(digits) % 2 != 0:
                return None, "Odd hex nibble count; pad to full bytes"
            if len(digits) // 2 > max_bytes:
                return None, f"Payload exceeds {max_bytes} B cap"
            for i in range(0, len(digits), 2):
                out.append(int(digits[i : i + 2], 16))
    else:
        if len(parts) > max_bytes:
            return None, f"Payload exceeds {max_bytes} B cap"
        for tok in parts:
            m_tok = _HEX_TOKEN_RE.match(tok)
            if m_tok is None:
                return None, f"Invalid hex byte token: {_scrub(tok, 16)}"
            out.append(int(m_tok.group(1), 16))
    return tuple(out), None


def _pack_uint(
    value_text: str, width: int, byte_order: str
) -> Tuple[Optional[Tuple[int, ...]], Optional[str]]:
    s = (value_text or "").strip()
    if not s:
        return None, f"Enter unsigned {width * 8}-bit value"
    if not s.isascii():
        return None, "Integer input must be ASCII"
    max_val = (1 << (width * 8)) - 1
    m_hex = _HEX_WORD_RE.match(s)
    if m_hex is not None:
        digits = m_hex.group(1).replace("_", "")
        if len(digits) > width * 2:
            return None, f"Value exceeds {width} B unsigned range"
        val = int(digits, 16)
    elif _INT_DEC_RE.match(s):
        val = int(s, 10)
    else:
        return None, f"Invalid integer: {_scrub(s, 24)}"
    if val < 0 or val > max_val:
        return None, f"Integer out of 0..{max_val} range"
    return tuple(val.to_bytes(width, byte_order, signed=False)), None


def _pack_f32(value_text: str, byte_order: str) -> Tuple[Optional[Tuple[int, ...]], Optional[str]]:
    s = (value_text or "").strip()
    if not s:
        return None, "Enter finite float32 value"
    if len(s) > 32 or not s.isascii():
        return None, f"Invalid float32: {_scrub(s, 24)}"
    fmt = "<f" if byte_order == "little" else ">f"
    m_hex = _HEX_WORD_RE.match(s)
    if m_hex is not None:
        digits = m_hex.group(1).replace("_", "")
        if len(digits) != 8:
            return None, "Float32 hex pattern must be exactly 8 hex digits"
        raw_be = int(digits, 16).to_bytes(4, "big", signed=False)
        fval = struct.unpack(">f", raw_be)[0]
        if not math.isfinite(fval):
            return None, "Non-finite float32 bit pattern refused"
        raw_out = raw_be[::-1] if byte_order == "little" else raw_be
        return tuple(raw_out), None
    if not _FLOAT_ASCII_RE.match(s):
        return None, f"Invalid float32: {_scrub(s, 24)}"
    try:
        fval = float(s)
    except ValueError:
        return None, f"Invalid float32: {_scrub(s, 24)}"
    if not math.isfinite(fval):
        return None, "Non-finite float32 refused"
    try:
        packed = struct.pack(fmt, fval)
    except OverflowError:
        return None, "Float32 magnitude overflows binary32"
    if not math.isfinite(struct.unpack(fmt, packed)[0]):
        return None, "Float32 magnitude overflows binary32"
    return tuple(packed), None


def _pack_utf8(value_text: str, max_bytes: int) -> Tuple[Optional[Tuple[int, ...]], Optional[str]]:
    if not value_text:
        return None, "Enter UTF-8 text"
    for ch in value_text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
            return None, "Control or surrogate character refused in UTF-8"
    try:
        encoded = value_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return None, "Invalid Unicode text"
    if len(encoded) > max_bytes:
        return None, f"UTF-8 payload exceeds {max_bytes} B cap"
    return tuple(encoded), None


def pack_raw_target(
    addr_text: str,
    value_text: str,
    kind: str = "raw",
    byte_order: str = "little",
    mem_map: Optional[Mapping[int, int]] = None,
    *,
    max_bytes: int = DEFAULT_RAW_MAX_BYTES,
) -> RawPackResult:
    """Pack a raw target address and typed payload into wire bytes and 16-byte WAS/NOW slices."""
    empty_slice = Text("", style=DGRAY)
    if kind not in RAW_KINDS:
        return RawPackResult(
            False, None, "", str(kind), str(byte_order), (), "", "", 0, False,
            f"Unsupported kind: {_scrub(str(kind), 16)}", empty_slice, empty_slice,
        )
    if byte_order not in RAW_ENDIANS:
        return RawPackResult(
            False, None, "", kind, str(byte_order), (), "", "", 0, False,
            f"Unsupported byte order: {_scrub(str(byte_order), 16)}", empty_slice, empty_slice,
        )

    address, addr_err = parse_raw_address(addr_text)
    if addr_err is not None or address is None:
        return RawPackResult(
            False, None, "", kind, byte_order, (), "", "", 0, False,
            addr_err, empty_slice, empty_slice,
        )

    addr_canon = f"0x{address:X}"
    if kind == "raw":
        packed, val_err = _pack_raw_bytes(value_text, max_bytes)
    elif kind in _INT_WIDTHS:
        packed, val_err = _pack_uint(value_text, _INT_WIDTHS[kind], byte_order)
    elif kind == "f32":
        packed, val_err = _pack_f32(value_text, byte_order)
    else:
        packed, val_err = _pack_utf8(value_text, max_bytes)

    if val_err is not None or packed is None:
        was_s, now_s, _, _ = _build_mem_slices(address, (), mem_map)
        return RawPackResult(
            False, address, addr_canon, kind, byte_order, (), "", "", 0, False,
            val_err, was_s, now_s,
        )

    if address + len(packed) > _ADDR_SPACE_END:
        was_s, now_s, _, _ = _build_mem_slices(address, (), mem_map)
        return RawPackResult(
            False, address, addr_canon, kind, byte_order, (), "", "", 0, False,
            "Target byte span overflows 32-bit address space", was_s, now_s,
        )

    bytes_hex = " ".join(f"{b:02X}" for b in packed)
    word_hex = ""
    if kind in ("u16", "u32", "f32"):
        word_val = int.from_bytes(bytes(packed), byte_order, signed=False)
        word_hex = f"0x{word_val:0{len(packed) * 2}X}"

    was_s, now_s, in_image, out_of_range = _build_mem_slices(address, packed, mem_map)
    return RawPackResult(
        True,
        address,
        addr_canon,
        kind,
        byte_order,
        packed,
        bytes_hex,
        word_hex,
        in_image,
        out_of_range,
        None,
        was_s,
        now_s,
    )


def format_raw_entry_reload(address: int, encoded_bytes: Sequence[int]) -> Tuple[str, str]:
    """Format a ledger entry's address and bytes for reloading into raw/Inspector inputs."""
    addr_text = f"0x{int(address):X}"
    bytes_hex = " ".join(f"{int(b) & 0xFF:02X}" for b in encoded_bytes)
    return addr_text, bytes_hex
