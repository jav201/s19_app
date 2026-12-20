"""Pure C-7 multi-byte raw target packer, Whole-Bytes Type-Over encoder, and 16-byte S19 context builder.

Zero Textual imports, zero service/engine imports, zero raw hex colour literals.
"""
from __future__ import annotations

from dataclasses import dataclass
import math
import re
import struct
import unicodedata
from typing import Mapping, Optional, Sequence, Tuple

from rich.text import Text

from .insight_style import CYAN, DGRAY, GREEN, VALUE, YELLOW
from ..utils import safe_text

RAW_KINDS: Tuple[str, ...] = ("raw", "u8", "u16", "u32", "f32", "utf8")
TYPEOVER_KINDS: Tuple[str, ...] = ("hex", "int", "bool", "ascii", "utf")
RAW_ENDIANS: Tuple[str, ...] = ("little", "big")
DEFAULT_RAW_MAX_BYTES: int = 256
_MAX_ADDR_LEN: int = 32
_MAX_OFFSET_LEN: int = 12
_MAX_SANITIZE_INPUT: int = 4096
_MAX_ADDR_VAL: int = 0xFFFFFFFF
_ADDR_SPACE_END: int = 0x1_0000_0000

_HEX_ADDR_RE = re.compile(r"^0[xX]([0-9A-Fa-f](?:_?[0-9A-Fa-f])*)$")
_DEC_UINT_RE = re.compile(r"^[0-9]{1,12}$")
_OFFSET_HEX_RE = re.compile(r"^0[xX]([0-9A-Fa-f]{1,8})$")
_OFFSET_DEC_RE = re.compile(r"^[+]?([0-9]{1,10})$")
_HEX_TOKEN_RE = re.compile(r"^(?:0[xX])?([0-9A-Fa-f]{1,2})$")
_HEX_CONTIG_RE = re.compile(r"^(?:0[xX])?([0-9A-Fa-f]+)$")
_HEX_WORD_RE = re.compile(r"^0[xX]([0-9A-Fa-f](?:_?[0-9A-Fa-f])*)$")
_INT_DEC_RE = re.compile(r"^[+]?[0-9]{1,20}$")
_SIGNED_DEC_RE = re.compile(r"^([+-]?)([0-9]{1,20})$")
_FLOAT_ASCII_RE = re.compile(r"^[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")

# Disjoint, non-backtracking linear ECMA-48 escape sequence strippers (R-PUX3-012).
_ECMA_STRING_RE = re.compile(
    r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])(?:[^\x1b\x9c]|\x1b(?!\\))*(?:\x1b\\|\x9c|\Z)"
)
_ECMA_OSC_RE = re.compile(
    r"(?:\x1b\]|\x9d)(?:[^\x07\x1b\x9c]|\x1b(?!\\))*(?:\x07|\x1b\\|\x9c|\Z)"
)
_ECMA_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ECMA_ESC_RE = re.compile(r"\x1b[ -/]*[0-~]")
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_LINE_SEP_RE = re.compile(r"[\r\n\x0b\x0c\x1c-\x1e\x85\u2028\u2029]")

_INT_WIDTHS = {"u8": 1, "u16": 2, "u32": 4}
_TYPEOVER_INT_META = {
    "UBYTE": (1, False),
    "SBYTE": (1, True),
    "UWORD": (2, False),
    "SWORD": (2, True),
    "ULONG": (4, False),
    "SLONG": (4, True),
    "A_UINT64": (8, False),
    "A_INT64": (8, True),
}
_BOOL_TRUE_TOKENS = frozenset({"true", "1", "on", "yes"})
_BOOL_FALSE_TOKENS = frozenset({"false", "0", "off", "no"})
_KIND_PLACEHOLDERS = {
    "raw": "DE AD BE EF",
    "u8": "0..255 or 0xFF",
    "u16": "0..65535 or 0x01F4",
    "u32": "0..4294967295 or 0x12345678",
    "f32": "1.5 or 0x3FC00000",
    "utf8": "ASCII / UTF-8 text",
}
_TYPEOVER_PLACEHOLDERS = {
    "hex": "DE AD BE EF (no forced pad)",
    "int": "500 or -5 or 0x01F4",
    "bool": "true/false or 0b10100101",
    "ascii": "7-bit ASCII (spaces kept)",
    "utf": "UTF-8 text (no forced pad)",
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


@dataclass(frozen=True)
class FiveBaseReadout:
    """Live 5-representation readout for Whole-Bytes Type-Over (R-PUX3-007, R-PUX3-012)."""

    hex_text: str
    int_text: str
    bool_bin_text: str
    ascii_text: str
    utf8_text: str


@dataclass(frozen=True)
class TypeOverResult:
    """Result of evaluating one Whole-Bytes Type-Over edit on an A2L symbol span."""

    ok: bool
    symbol: str
    display_symbol: str
    address: int
    address_text: str
    span_length: int
    offset: int
    overwrite_kind: str
    byte_order: str
    written_bytes: Tuple[int, ...]
    merged_bytes: Tuple[Optional[int], ...]
    changed_offsets: Tuple[int, ...]
    stage_address: int
    stage_bytes: Tuple[int, ...]
    partial_stage: bool
    symbol_for_stage: Optional[str]
    bytes_hex: str
    error: Optional[str]
    byte_map: Text
    five_base: FiveBaseReadout


def _sanitize_raw_token(raw: object, limit: int = 96) -> str:
    """Strip ECMA-48 escapes, bidi/zero-width/BOM/tag/Cc/Cf/Cs/Zl/Zp controls in linear time and clip <= limit."""
    if limit <= 0:
        return ""
    text = "" if raw is None else str(raw)
    if len(text) > _MAX_SANITIZE_INPUT:
        text = text[:_MAX_SANITIZE_INPUT]
    text = _ECMA_STRING_RE.sub("", text)
    text = _ECMA_OSC_RE.sub("", text)
    text = _ECMA_CSI_RE.sub("", text)
    text = _ECMA_ESC_RE.sub("", text)
    text = _LINE_SEP_RE.sub(" ", text)
    text = _INVISIBLE_UNICODE_RE.sub("", text)
    text = "".join(
        ch
        for ch in text
        if unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Zl", "Zp")
    )
    clean = safe_text(text).plain
    if len(clean) > limit:
        return "…" if limit == 1 else clean[: limit - 1] + "…"
    return clean


def _scrub(text: str, limit: int = 96) -> str:
    return _sanitize_raw_token(text, limit)


def _is_forbidden_utf_char(ch: str) -> bool:
    """True when ``ch`` is a control, format, surrogate, line/paragraph separator, bidi, zero-width/BOM, or tag char."""
    code = ord(ch)
    if code < 0x20 or 0x7F <= code <= 0x9F or 0xD800 <= code <= 0xDFFF:
        return True
    if code in (0x061C, 0x180E, 0x200E, 0x200F, 0x2028, 0x2029, 0x2060, 0xFEFF):
        return True
    if 0x200B <= code <= 0x200D or 0x202A <= code <= 0x202E or 0x2066 <= code <= 0x2069:
        return True
    if 0xE0000 <= code <= 0xE007F:
        return True
    return unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp")


def placeholder_for_kind(kind: str) -> str:
    """Return input placeholder text for a detached or type-over kind."""
    if kind in _KIND_PLACEHOLDERS:
        return _KIND_PLACEHOLDERS[kind]
    return _TYPEOVER_PLACEHOLDERS.get(kind, "DE AD BE EF")


def placeholder_for_typeover_kind(kind: str) -> str:
    """Return input placeholder text for a Whole-Bytes Type-Over kind."""
    return _TYPEOVER_PLACEHOLDERS.get(kind, _TYPEOVER_PLACEHOLDERS["hex"])


def resolve_typeover_layout(
    datatype: Optional[str],
    char_type: Optional[str],
    kind: Optional[str],
    span_length: int,
) -> Tuple[str, int, bool]:
    """Map A2L definition metadata to (default_kind, elem_width, signed) (R-PUX3-002/.003/.005)."""
    norm_kind = (kind or "").strip().lower()
    norm_ct = (char_type or "").strip().upper()
    norm_dt = (datatype or "").strip().upper()
    if norm_kind == "text" or norm_ct == "ASCII" or norm_dt == "ASCII":
        return "ascii", 1, False
    if norm_dt in _TYPEOVER_INT_META:
        elem_width, is_signed = _TYPEOVER_INT_META[norm_dt]
        is_scalar = (
            not isinstance(span_length, bool)
            and isinstance(span_length, int)
            and span_length == elem_width
        )
        return ("int" if is_scalar else "hex"), elem_width, is_signed
    return "hex", 1, False


def parse_raw_offset(offset_text: str, span_length: int) -> Tuple[Optional[int], Optional[str]]:
    """Parse an ASCII byte offset strictly within ``0 .. span_length - 1`` before any ``int()``."""
    if isinstance(span_length, bool) or not isinstance(span_length, int) or span_length <= 0:
        return None, "Invalid symbol byte span"
    raw = (offset_text or "").strip()
    if not raw:
        return 0, None
    if len(raw) > _MAX_OFFSET_LEN or not raw.isascii():
        return None, f"Invalid offset: {_sanitize_raw_token(raw, 24)}"
    if raw.startswith("-"):
        return None, f"Offset cannot be negative: {_sanitize_raw_token(raw, 24)}"
    m_hex = _OFFSET_HEX_RE.match(raw)
    if m_hex is not None:
        val = int(m_hex.group(1), 16)
    else:
        m_dec = _OFFSET_DEC_RE.match(raw)
        if m_dec is None:
            return None, f"Invalid offset: {_sanitize_raw_token(raw, 24)}"
        val = int(m_dec.group(1), 10)
    if val < 0 or val >= span_length:
        return None, f"Offset +{val} out of range 0..{span_length - 1}"
    return val, None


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
    if len(value_text) > max_bytes:
        return None, f"UTF-8 payload exceeds {max_bytes} B cap"
    for ch in value_text:
        if _is_forbidden_utf_char(ch):
            return None, "Control, bidi, or surrogate character refused in UTF-8"
    try:
        encoded = value_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return None, "Invalid Unicode text"
    if len(encoded) > max_bytes:
        return None, f"UTF-8 payload exceeds {max_bytes} B cap"
    return tuple(encoded), None


def _pack_typeover_int(
    value_text: str,
    remaining: int,
    offset: int,
    byte_order: str,
    elem_width: int,
    signed: bool,
    span_length: int,
) -> Tuple[Optional[Tuple[int, ...]], Optional[str]]:
    s = (value_text or "").strip()
    if not s:
        return None, "Enter integer value (e.g. 500 or 0x01F4)"
    if not s.isascii():
        return None, "Integer input must be ASCII"
    is_hex = False
    m_hex = _HEX_WORD_RE.match(s)
    if m_hex is not None:
        digits = m_hex.group(1).replace("_", "")
        if len(digits) > 16:
            return None, "Integer hex exceeds 64-bit cap"
        val = int(digits, 16)
        is_hex = True
    else:
        m_dec = _SIGNED_DEC_RE.match(s)
        if m_dec is None:
            return None, f"Invalid integer: {_sanitize_raw_token(s, 24)}"
        val = int(m_dec.group(2), 10)
        if m_dec.group(1) == "-":
            val = -val

    if not is_hex and val < 0 and not signed:
        return None, "Negative integer refused on unsigned field"

    is_scalar = (
        not isinstance(elem_width, bool)
        and isinstance(elem_width, int)
        and elem_width in (1, 2, 4, 8)
        and span_length == elem_width
    )
    if is_scalar:
        width = elem_width
        if width > remaining:
            return None, f"Integer width {width} B exceeds remaining {remaining} B from offset +{offset}"
        if is_hex:
            max_u = (1 << (width * 8)) - 1
            if val < 0 or val > max_u:
                return None, f"Hex integer exceeds {width} B field width"
            return tuple(val.to_bytes(width, byte_order, signed=False)), None
        if signed:
            lo = -(1 << (width * 8 - 1))
            hi = (1 << (width * 8 - 1)) - 1
            if val < lo or val > hi:
                return None, f"Integer out of {lo}..{hi} range for {width} B signed field"
            return tuple(val.to_bytes(width, byte_order, signed=True)), None
        hi = (1 << (width * 8)) - 1
        if val < 0 or val > hi:
            return None, f"Integer out of 0..{hi} range for {width} B unsigned field"
        return tuple(val.to_bytes(width, byte_order, signed=False)), None

    for width in (1, 2, 4, 8):
        if width > remaining:
            break
        if is_hex:
            if 0 <= val <= (1 << (width * 8)) - 1:
                return tuple(val.to_bytes(width, byte_order, signed=False)), None
        elif signed:
            lo = -(1 << (width * 8 - 1))
            hi = (1 << (width * 8 - 1)) - 1
            if lo <= val <= hi:
                return tuple(val.to_bytes(width, byte_order, signed=True)), None
        else:
            if 0 <= val <= (1 << (width * 8)) - 1:
                return tuple(val.to_bytes(width, byte_order, signed=False)), None
    return None, f"Integer exceeds remaining {remaining} B from offset +{offset}"


def _pack_typeover_bool(
    value_text: str, remaining: int, offset: int
) -> Tuple[Optional[Tuple[int, ...]], Optional[str]]:
    s = (value_text or "").strip()
    if not s:
        return None, "Enter true/false or 0b bitstring"
    if not s.isascii():
        return None, "Bool/binary input must be ASCII"
    low = s.lower()
    if low in _BOOL_TRUE_TOKENS:
        if remaining < 1:
            return None, f"Payload exceeds remaining {remaining} B from offset +{offset}"
        return (1,), None
    if low in _BOOL_FALSE_TOKENS:
        if remaining < 1:
            return None, f"Payload exceeds remaining {remaining} B from offset +{offset}"
        return (0,), None
    if len(s) > remaining * 16 + 32:
        return None, f"Bitstring exceeds remaining {remaining} B from offset +{offset}"
    toks = s.split()
    single_0b = len(toks) == 1 and toks[0][:2].lower() == "0b"
    chunks: list[str] = []
    for tok in toks:
        body = tok[2:] if tok[:2].lower() == "0b" else tok
        if not body or any(ch not in "01_" for ch in body):
            return None, f"Invalid bool/binary value: {_sanitize_raw_token(s, 24)}"
        cleaned = body.replace("_", "")
        if not cleaned:
            return None, f"Invalid bool/binary value: {_sanitize_raw_token(s, 24)}"
        if len(toks) > 1 and len(cleaned) % 8 != 0:
            return None, "Each multi-token binary group must be a multiple of 8 bits"
        chunks.append(cleaned)
    bits = "".join(chunks)
    if not bits:
        return None, f"Invalid bool/binary value: {_sanitize_raw_token(s, 24)}"
    if len(bits) > remaining * 8:
        return None, f"Bitstring exceeds remaining {remaining} B from offset +{offset}"
    if len(bits) % 8 != 0:
        if single_0b and 1 <= len(bits) <= 8:
            return (int(bits, 2),), None
        return None, "Bitstring must be a multiple of 8 bits (e.g. 0b10100101)"
    return tuple(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8)), None


def _pack_typeover_ascii(
    value_text: str, remaining: int, offset: int
) -> Tuple[Optional[Tuple[int, ...]], Optional[str]]:
    if not value_text:
        return None, "Enter 7-bit ASCII text"
    if len(value_text) > _MAX_SANITIZE_INPUT:
        return None, f"ASCII payload exceeds remaining {remaining} B from offset +{offset}"
    for ch in value_text:
        code = ord(ch)
        if code > 0x7F:
            return None, "Non-ASCII character refused in ASCII mode — switch to UTF-8"
        if code < 0x20 or code == 0x7F:
            return None, "Control character refused in ASCII mode"
    if len(value_text) > remaining:
        return (
            None,
            f"ASCII payload ({len(value_text)} B) exceeds remaining {remaining} B from offset +{offset}",
        )
    return tuple(value_text.encode("ascii")), None


def _pack_typeover_utf(
    value_text: str, remaining: int, offset: int
) -> Tuple[Optional[Tuple[int, ...]], Optional[str]]:
    if not value_text:
        return None, "Enter UTF-8 text"
    if len(value_text) > remaining:
        return None, f"UTF-8 payload exceeds remaining {remaining} B from offset +{offset}"
    for ch in value_text:
        if _is_forbidden_utf_char(ch):
            return None, "Control, bidi, or invisible character refused in UTF-8"
    try:
        encoded = value_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return None, "Invalid Unicode text"
    if len(encoded) > remaining:
        return (
            None,
            f"UTF-8 payload ({len(encoded)} B) exceeds remaining {remaining} B from offset +{offset}",
        )
    return tuple(encoded), None


def format_five_bases(
    data: Sequence[Optional[int]], byte_order: str = "little"
) -> FiveBaseReadout:
    """Format all 5 live representations bounded cleanly for 2-row 80x24 display."""
    items = list(data)
    n = len(items)
    if n == 0:
        return FiveBaseReadout("--", "--", "--", "--", "--")

    endian = byte_order if byte_order in RAW_ENDIANS else "little"
    normalized: list[Optional[int]] = []
    for item in items:
        if item is None:
            normalized.append(None)
        elif not isinstance(item, bool) and isinstance(item, int) and 0 <= item <= 255:
            normalized.append(int(item))
        else:
            normalized.append(None)

    has_missing = any(b is None for b in normalized)
    all_known = not has_missing

    hex_tokens = ["--" if b is None else f"{b:02X}" for b in normalized[:8]]
    hex_text = " ".join(hex_tokens)
    if n > 8:
        hex_text += f" … ({n}B)"

    if has_missing:
        int_text = "<partial image>"
    elif n in (1, 2, 4, 8):
        raw_bytes = bytes(int(b) for b in normalized if b is not None)
        uval = int.from_bytes(raw_bytes, endian, signed=False)
        sval = int.from_bytes(raw_bytes, endian, signed=True)
        int_text = f"{uval} (s:{sval})" if sval < 0 else str(uval)
    else:
        int_text = f"<{n} B span>"

    if all_known:
        truth = "True" if any(int(b) != 0 for b in normalized if b is not None) else "False"
    elif any(b is not None and b != 0 for b in normalized):
        truth = "True"
    else:
        truth = "?"
    bin_groups = [
        "--------" if b is None else f"{b:08b}" for b in normalized[:4]
    ]
    bin_body = " ".join(bin_groups) + (" …" if n > 4 else "")
    bool_bin_text = f"{truth} {bin_body}"

    ascii_chars = [
        chr(b) if (b is not None and 0x20 <= b <= 0x7E) else "·"
        for b in normalized[:24]
    ]
    ascii_text = "".join(ascii_chars) + ("…" if n > 24 else "")

    if has_missing:
        utf8_text = "<partial image>"
    else:
        raw_bytes = bytes(int(b) for b in normalized if b is not None)
        try:
            decoded = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            utf8_text = "<invalid UTF-8>"
        else:
            utf8_text = _sanitize_raw_token(decoded, limit=32)

    return FiveBaseReadout(
        hex_text=hex_text,
        int_text=int_text,
        bool_bin_text=bool_bin_text,
        ascii_text=ascii_text,
        utf8_text=utf8_text,
    )


def build_byte_map(
    offset: int,
    base_bytes: Sequence[Optional[int]],
    merged_bytes: Sequence[Optional[int]],
    image_bytes: Optional[Sequence[Optional[int]]] = None,
    changed_offsets: Sequence[int] = (),
    window_cols: int = 16,
) -> Text:
    """Build a 4-row column-aligned literal Rich Text map (OFF / IMG / NOW / CHR, <= 53 cells)."""
    span = len(base_bytes)
    if span <= 0:
        return Text("OFF\nIMG\nNOW\nCHR", style=DGRAY)
    cols = max(1, min(16, int(window_cols)))
    img_src = image_bytes if image_bytes is not None else base_bytes
    changed_set = set(changed_offsets)
    clamped_off = max(0, min(int(offset), span - 1))
    if span <= cols:
        win_start = 0
        win_end = span
    else:
        win_start = max(0, min((clamped_off // cols) * cols, span - cols))
        win_end = min(span, win_start + cols)
    truncated_left = win_start > 0
    truncated_right = win_end < span

    off_row = Text()
    img_row = Text()
    now_row = Text()
    chr_row = Text()
    off_row.append("OFF ", style=CYAN)
    img_row.append("IMG ", style=CYAN)
    now_row.append("NOW ", style=CYAN)
    chr_row.append("CHR ", style=CYAN)
    if truncated_left:
        off_row.append("… ", style=DGRAY)
        img_row.append("… ", style=DGRAY)
        now_row.append("… ", style=DGRAY)
        chr_row.append("… ", style=DGRAY)

    for idx in range(win_start, win_end):
        if idx > win_start:
            off_row.append(" ", style=DGRAY)
            img_row.append(" ", style=DGRAY)
            now_row.append(" ", style=DGRAY)
            chr_row.append(" ", style=DGRAY)
        off_style = f"bold {CYAN}" if idx == clamped_off else DGRAY
        off_row.append(f"{idx & 0xFF:02X}", style=off_style)

        img_b = img_src[idx] if idx < len(img_src) else None
        now_b = merged_bytes[idx] if idx < len(merged_bytes) else None
        is_changed = idx in changed_set

        img_tok = "--" if img_b is None else f"{int(img_b) & 0xFF:02X}"
        if img_b is None:
            img_style = YELLOW
        elif is_changed:
            img_style = VALUE
        else:
            img_style = DGRAY
        img_row.append(img_tok, style=img_style)

        now_tok = "--" if now_b is None else f"{int(now_b) & 0xFF:02X}"
        if is_changed:
            now_style = f"bold {YELLOW}" if img_b is None else f"bold {GREEN}"
        elif now_b is None:
            now_style = YELLOW
        elif img_b is None or now_b != img_b:
            now_style = VALUE
        else:
            now_style = DGRAY
        now_row.append(now_tok, style=now_style)

        if now_b is not None and 0x20 <= int(now_b) <= 0x7E:
            chr_tok = f" {chr(int(now_b))}"
        else:
            chr_tok = " ·"
        chr_row.append(chr_tok, style=now_style)

    if truncated_right:
        for row in (off_row, img_row, now_row, chr_row):
            row.append(" …", style=DGRAY)

    out = Text()
    out.append_text(off_row)
    out.append("\n")
    out.append_text(img_row)
    out.append("\n")
    out.append_text(now_row)
    out.append("\n")
    out.append_text(chr_row)
    return out


def pack_typeover(
    symbol: str,
    address: int,
    span_length: int,
    base_bytes: Sequence[Optional[int]],
    value_text: str,
    kind: str = "hex",
    offset_text: str = "0",
    byte_order: str = "little",
    elem_width: int = 1,
    signed: bool = False,
    image_bytes: Optional[Sequence[Optional[int]]] = None,
    existing_ranges: Optional[Sequence[Tuple[int, int]]] = None,
) -> TypeOverResult:
    """Evaluate a Whole-Bytes Type-Over edit on an A2L symbol span with zero forced padding."""
    raw_symbol = symbol if isinstance(symbol, str) else str(symbol)
    display_symbol = _sanitize_raw_token(raw_symbol, limit=64)
    bo_str = byte_order if isinstance(byte_order, str) else str(byte_order)
    kind_str = kind if isinstance(kind, str) else str(kind)
    empty_map = Text("", style=DGRAY)
    empty_five = FiveBaseReadout("--", "--", "--", "--", "--")

    def _invalid_meta(err: str) -> TypeOverResult:
        safe_addr = (
            address
            if (not isinstance(address, bool) and isinstance(address, int) and address >= 0)
            else 0
        )
        safe_span = (
            span_length
            if (not isinstance(span_length, bool) and isinstance(span_length, int) and span_length >= 0)
            else 0
        )
        return TypeOverResult(
            ok=False,
            symbol=raw_symbol,
            display_symbol=display_symbol,
            address=safe_addr,
            address_text=f"0x{safe_addr:X}",
            span_length=safe_span,
            offset=0,
            overwrite_kind=kind_str,
            byte_order=bo_str,
            written_bytes=(),
            merged_bytes=(),
            changed_offsets=(),
            stage_address=safe_addr,
            stage_bytes=(),
            partial_stage=False,
            symbol_for_stage=None,
            bytes_hex="",
            error=_sanitize_raw_token(err, 96),
            byte_map=empty_map,
            five_base=empty_five,
        )

    if isinstance(address, bool) or not isinstance(address, int) or address < 0 or address > _MAX_ADDR_VAL:
        return _invalid_meta("Invalid symbol start address")
    if (
        isinstance(span_length, bool)
        or not isinstance(span_length, int)
        or not (1 <= span_length <= DEFAULT_RAW_MAX_BYTES)
    ):
        return _invalid_meta(f"Symbol span exceeds 1..{DEFAULT_RAW_MAX_BYTES} B cap")
    if address + span_length > _ADDR_SPACE_END:
        return _invalid_meta("Symbol span overflows 32-bit address space")
    if len(base_bytes) != span_length:
        return _invalid_meta("Base byte buffer length mismatch")

    base_list: list[Optional[int]] = []
    for item in base_bytes:
        if item is None:
            base_list.append(None)
        elif not isinstance(item, bool) and isinstance(item, int) and 0 <= item <= 255:
            base_list.append(int(item))
        else:
            return _invalid_meta("Invalid byte entry in base buffer")
    base_tuple = tuple(base_list)

    if image_bytes is None:
        img_tuple = base_tuple
    else:
        if len(image_bytes) != span_length:
            return _invalid_meta("Image byte buffer length mismatch")
        img_list: list[Optional[int]] = []
        for item in image_bytes:
            if item is None:
                img_list.append(None)
            elif not isinstance(item, bool) and isinstance(item, int) and 0 <= item <= 255:
                img_list.append(int(item))
            else:
                return _invalid_meta("Invalid byte entry in image buffer")
        img_tuple = tuple(img_list)

    addr_canon = f"0x{address:X}"
    eff_bo = bo_str if bo_str in RAW_ENDIANS else "little"

    def _fail(err: str, off: int = 0) -> TypeOverResult:
        return TypeOverResult(
            ok=False,
            symbol=raw_symbol,
            display_symbol=display_symbol,
            address=address,
            address_text=addr_canon,
            span_length=span_length,
            offset=off,
            overwrite_kind=kind_str,
            byte_order=bo_str,
            written_bytes=(),
            merged_bytes=base_tuple,
            changed_offsets=(),
            stage_address=address,
            stage_bytes=(),
            partial_stage=any(b is None for b in base_tuple),
            symbol_for_stage=None,
            bytes_hex="",
            error=_sanitize_raw_token(err, 96),
            byte_map=build_byte_map(off, base_tuple, base_tuple, img_tuple, ()),
            five_base=format_five_bases(base_tuple, eff_bo),
        )

    if kind_str not in TYPEOVER_KINDS:
        return _fail(f"Unsupported overwrite kind: {_sanitize_raw_token(kind_str, 16)}")
    if bo_str not in RAW_ENDIANS:
        return _fail(f"Unsupported byte order: {_sanitize_raw_token(bo_str, 16)}")

    offset, off_err = parse_raw_offset(offset_text, span_length)
    if off_err is not None or offset is None:
        return _fail(off_err or "Invalid offset", 0)

    remaining = span_length - offset
    if kind_str == "hex":
        written, val_err = _pack_raw_bytes(value_text, max_bytes=remaining)
        if val_err is not None and val_err.startswith("Payload exceeds "):
            val_err = f"Hex payload exceeds remaining {remaining} B from offset +{offset}"
    elif kind_str == "int":
        written, val_err = _pack_typeover_int(
            value_text, remaining, offset, bo_str, elem_width, signed, span_length
        )
    elif kind_str == "bool":
        written, val_err = _pack_typeover_bool(value_text, remaining, offset)
    elif kind_str == "ascii":
        written, val_err = _pack_typeover_ascii(value_text, remaining, offset)
    else:
        written, val_err = _pack_typeover_utf(value_text, remaining, offset)

    if val_err is not None or written is None or len(written) == 0:
        return _fail(val_err or "Invalid overwrite payload", offset)
    if len(written) > remaining or address + offset + len(written) > _ADDR_SPACE_END:
        return _fail(
            f"Payload ({len(written)} B) exceeds remaining {remaining} B from offset +{offset}",
            offset,
        )

    if all(
        base_tuple[offset + i] is not None and base_tuple[offset + i] == b
        for i, b in enumerate(written)
    ):
        return _fail(f"No byte change at offset +{offset}", offset)

    merged_list = list(base_tuple)
    changed_list: list[int] = []
    for i, b in enumerate(written):
        pos = offset + i
        if merged_list[pos] != b:
            changed_list.append(pos)
        merged_list[pos] = b
    merged_tuple = tuple(merged_list)
    changed_tuple = tuple(changed_list)

    has_missing_image = any(b is None for b in img_tuple)
    has_partial_existing = bool(
        existing_ranges
        and any(
            low >= address
            and high <= address + span_length
            and (low, high) != (address, address + span_length)
            for low, high in existing_ranges
        )
    )
    if all(b is not None for b in merged_tuple) and not (
        has_missing_image and has_partial_existing
    ):
        partial_stage = False
        stage_address = address
        stage_bytes = tuple(int(b) for b in merged_tuple if b is not None)
        symbol_for_stage: Optional[str] = raw_symbol
    else:
        partial_stage = True
        stage_address = address + offset
        stage_bytes = written
        symbol_for_stage = None

    bmap = build_byte_map(offset, base_tuple, merged_tuple, img_tuple, changed_tuple)
    five = format_five_bases(merged_tuple, bo_str)
    bytes_hex = " ".join(f"{b:02X}" for b in written)

    if existing_ranges:
        stage_start = stage_address
        stage_end = stage_address + len(stage_bytes)
        for low, high in existing_ranges:
            if high <= stage_start or low >= stage_end:
                continue
            if (low, high) != (stage_start, stage_end):
                return TypeOverResult(
                    ok=False,
                    symbol=raw_symbol,
                    display_symbol=display_symbol,
                    address=address,
                    address_text=addr_canon,
                    span_length=span_length,
                    offset=offset,
                    overwrite_kind=kind_str,
                    byte_order=bo_str,
                    written_bytes=written,
                    merged_bytes=merged_tuple,
                    changed_offsets=changed_tuple,
                    stage_address=stage_address,
                    stage_bytes=stage_bytes,
                    partial_stage=partial_stage,
                    symbol_for_stage=symbol_for_stage,
                    bytes_hex=bytes_hex,
                    error=(
                        f"Overlaps staged entry 0x{low:X}..0x{high - 1:X} — "
                        "unstage it first"
                    ),
                    byte_map=bmap,
                    five_base=five,
                )

    return TypeOverResult(
        ok=True,
        symbol=raw_symbol,
        display_symbol=display_symbol,
        address=address,
        address_text=addr_canon,
        span_length=span_length,
        offset=offset,
        overwrite_kind=kind_str,
        byte_order=bo_str,
        written_bytes=written,
        merged_bytes=merged_tuple,
        changed_offsets=changed_tuple,
        stage_address=stage_address,
        stage_bytes=stage_bytes,
        partial_stage=partial_stage,
        symbol_for_stage=symbol_for_stage,
        bytes_hex=bytes_hex,
        error=None,
        byte_map=bmap,
        five_base=five,
    )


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
