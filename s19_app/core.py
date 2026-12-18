from collections.abc import Sequence
from typing import Dict, List, Optional
import logging
import re

"""
S19 RECORD STRUCTURE REFERENCE
==============================

Structure:
    S[type][byte_count][address][data][checksum]

type: one of '0' through '9'

Record Type Overview:
----------------------------------------------------------
| Record | Address Size | Use Case Description            |
|--------|--------------|---------------------------------|
| S0     | 2 bytes      | Header / file description       |
| S1     | 2 bytes      | Data record (16-bit address)    |
| S2     | 3 bytes      | Data record (24-bit address)    |
| S3     | 4 bytes      | Data record (32-bit address)    |
| S5     | 2 bytes      | Count of S1/S2/S3 records       |
| S7     | 4 bytes      | Start address (for S3 data)     |
| S8     | 3 bytes      | Start address (for S2 data)     |
| S9     | 2 bytes      | Start address (for S1 data)     |

Summary Table of S-Record Types:
---------------------------------------------------------------------
| Type | Purpose           | Address Length | Data Allowed | Notes               |
|------|-------------------|----------------|--------------|---------------------|
| S0   | Header            | 2 bytes        | ✅           | Often contains text |
| S1   | Data (16-bit)     | 2 bytes        | ✅           | For 64KB targets    |
| S2   | Data (24-bit)     | 3 bytes        | ✅           | For 16MB targets    |
| S3   | Data (32-bit)     | 4 bytes        | ✅           | For 4GB targets     |
| S5   | Record count      | 2 bytes        | ✅ (count)   | For S1/S2/S3 lines  |
| S7   | Execution address | 4 bytes        | ❌           | Entry point for S3  |
| S8   | Execution address | 3 bytes        | ❌           | Entry point for S2  |
| S9   | Execution address | 2 bytes        | ❌           | Entry point for S1  |

byte_count:
    byte_count = len(address in bytes) + len(data in bytes) + 1 (for checksum byte)

# Example S0 line (Header): S015000044656275675C73746D38733030332E736D38CF
# |-- S0 (type) --|-- 15 (byte count) --|-- 0000 (address) --|-- 44656275675C73746D38733030332E736D38 (data) --|-- CF (checksum) --|

# Example S1 line (16-bit data): S1238083AE03FF9490CE8080AE8082F62725A5602717BF00EE03BF03BE00EE0190F6F75C0A
# |-- S1 (type) --|-- 23 (byte count) --|-- 8083 (address) --|-- AE03FF9490CE8080AE8082F62725A5602717BF00EE03BF03BE00EE0190F6F75C (data) --|-- 0A (checksum) --|

# Example S2 line (24-bit data): S12380A3905C90B30326F5BE00909390EE031C000520D8AE00002002F75CA3000626F9AE58
# |-- S2 (type) --|-- 23 (byte count) --|-- 80A390 (address) --|-- 5C90B30326F5BE00909390EE031C000520D8AE00002002F75CA3000626F9AE (data) --|-- 58 (checksum) --|

# Example S3 line (32-bit data): S12380C301002002F75CA3010026F9CD80D320FE725F50C7725F50CA20FE80808080808031
# |-- S3 (type) --|-- 23 (byte count) --|-- 80C30100 (address) --|-- 2002F75CA3010026F9CD80D320FE725F50C7725F50CA20FE808080808080 (data) --|-- 31 (checksum) --|

# Example S5 line (record count): S11280E38080808080808080808080808080800A
# |-- S5 (type) --|-- 12 (byte count) --|-- 80E3 (address) --|-- 8080808080808080808080808080 (data) --|-- 0A (checksum) --|

# Example S7 line (start address, S3): S123800082008083820080DE820080DF820080E0820080E1820080E2820080E3820080E4A2
# |-- S7 (type) --|-- 23 (byte count) --|-- 80008200 (address) --|-- 83820080DE820080DF820080E0820080E1820080E2820080E3820080E4 (data) --|-- A2 (checksum) --|

# Example S8 line (start address, S2): S1238020820080E5820080E6820080DD820080DD820080E7820080E8820080E9820080EA05
# |-- S8 (type) --|-- 23 (byte count) --|-- 802082 (address) --|-- 0080E5820080E6820080DD820080DD820080E7820080E8820080E9820080EA (data) --|-- 05 (checksum) --|

# Example S9 line (start address, S1): S1238040820080EB820080DD820080DD820080EC820080ED820080EE820080DD820080DDE6
# |-- S9 (type) --|-- 23 (byte count) --|-- 8040 (address) --|-- 820080EB820080DD820080DD820080EC820080ED820080EE820080DD820080DD (data) --|-- E6 (checksum) --|
"""
logger = logging.getLogger(__name__)

#: Per-type exclusive address ceilings for Motorola S19 data records (R-VH-001).
S19_ADDRESS_CEILING: dict[str, int] = {
    "S1": 1 << 16,
    "S2": 1 << 24,
    "S3": 1 << 32,
}

#: S-record types whose data payload must be empty (0 bytes) (R-VH-001).
S19_NO_PAYLOAD_TYPES: frozenset[str] = frozenset({"S5", "S6", "S7", "S8", "S9"})

#: Maximum per-address writer samples retained in overlap detail entries (R-VH-006).
MAX_OVERLAP_WRITER_SAMPLES: int = 16

#: Maximum overlap sample lines emitted per severity tier during load logging.
MAX_OVERLAP_LOG_SAMPLES: int = 10

#: Maximum length of sanitized diagnostic text strings (R-VH-001, R-VH-004, R-VH-009).
MAX_DIAGNOSTIC_TEXT_LEN: int = 256

#: Strict ASCII hexadecimal token matcher — rejects signs, spaces, underscores, and non-ASCII digits.
_STRICT_HEX_RE: re.Pattern[str] = re.compile(r"\A[0-9A-Fa-f]+\Z")

#: ASCII-only whitespace strip masks (never strips Unicode separators or VT/FF controls).
_ASCII_WS_STR: str = " \t\r\n"
_ASCII_WS_BYTES: bytes = b" \t\r\n"
_UTF8_BOM_BYTES: bytes = b"\xef\xbb\xbf"

#: Canonical sort rank for 4-tier validation severities.
_SEVERITY_RANK: dict[str, int] = {"error": 0, "warning": 1, "info": 2}

#: Linear-time (possessive) 7-bit and 8-bit terminal escape sequence strippers (sequence-first order).
_TERM_OSC_RE: re.Pattern[str] = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*+(?:\x07|\x1b\\|\x9c|$)"
)
_TERM_DCS_RE: re.Pattern[str] = re.compile(
    r"(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*+(?:\x1b\\|\x9c|$)"
)
_TERM_CSI_RE: re.Pattern[str] = re.compile(
    r"(?:\x1b\[|\x9b)[0-?]*+[ -/]*+[@-~]"
)
_TERM_ESC2_RE: re.Pattern[str] = re.compile(r"\x1b[@-Z\\-_]")

#: Single-codepoint control, separator, and bidi translation table for diagnostics.
_DIAGNOSTIC_CHAR_STRIP: dict[int, None] = dict.fromkeys(
    (
        *range(0x00, 0x20),
        0x7F,
        *range(0x80, 0xA0),
        0x061C,
        0x200E,
        0x200F,
        0x2028,
        0x2029,
        *range(0x202A, 0x202F),
        *range(0x2066, 0x206A),
    )
)


def sanitize_diagnostic_text(
    text: str,
    max_len: int = MAX_DIAGNOSTIC_TEXT_LEN,
) -> str:
    """
    Summary:
        Strip terminal escape sequences, control characters, and directional bidi
        marks from untrusted diagnostic text and cap its length.

    Args:
        text (str): Raw untrusted diagnostic text or source line snippet.
        max_len (int): Maximum allowed length of the returned string (default 256).

    Returns:
        str: Single-line sanitized text free of 7-bit/8-bit terminal escape sequences,
            C0/C1/DEL controls, Unicode line separators, and bidi controls, bounded to
            at most ``max_len`` characters.

    Data Flow:
        - Remove 7-bit and 8-bit OSC, DCS/SOS/PM/APC, CSI, and 2-byte ESC sequences
          in sequence-first linear-time passes so escape payloads are dropped cleanly.
        - Translate away residual C0, DEL, C1, Unicode line/paragraph separators,
          Arabic Letter Mark (U+061C), and bidi overrides/isolates.
        - Truncate to ``max_len`` appending ``"..."`` when ``max_len > 3``.

    Dependencies:
        Uses:
            - ``_TERM_OSC_RE``, ``_TERM_DCS_RE``, ``_TERM_CSI_RE``, ``_TERM_ESC2_RE``
            - ``_DIAGNOSTIC_CHAR_STRIP``
        Used by:
            - ``SRecord.__init__``
            - ``S19File._load``
            - ``s19_app.hexfile.IntelHexFile``
            - ``s19_app.cli.dispatch``

    Example:
        >>> sanitize_diagnostic_text("\\x1b[31mS1\\x1b]0;pwn\\x07\\u202e\\u061cbad")
        'S1bad'
    """
    cleaned = str(text)
    cleaned = _TERM_OSC_RE.sub("", cleaned)
    cleaned = _TERM_DCS_RE.sub("", cleaned)
    cleaned = _TERM_CSI_RE.sub("", cleaned)
    cleaned = _TERM_ESC2_RE.sub("", cleaned)
    cleaned = cleaned.translate(_DIAGNOSTIC_CHAR_STRIP)
    if max_len <= 0:
        return ""
    if len(cleaned) > max_len:
        if max_len <= 3:
            return cleaned[:max_len]
        return cleaned[: max_len - 3] + "..."
    return cleaned


def _compute_overlap_state(
    spans: list[tuple[int, int, int, str, Sequence[int]]],
) -> dict[int, dict]:
    """
    Summary:
        Detect overlapping valid byte addresses across data spans and classify
        per-address distinct byte values and bounded writer samples.

    Args:
        spans (list[tuple[int, int, int, str, Sequence[int]]]): Non-empty valid data
            spans as ``(start, end, line_number, record_type, payload_bytes)`` in
            original source order.

    Returns:
        dict[int, dict]: Mapping from each overlapped byte address to a compact state
            dict containing ``writer_count`` (exact int >= 2), ``values`` (distinct
            byte values in first-seen source order up to 256), ``values_set`` (set of
            distinct byte values), ``line_numbers`` (up to 16 1-based line numbers),
            and ``record_types`` (matching record types up to 16). Empty when no
            address is written more than once.

    Data Flow:
        - Execute an O(R) monotonic fast path returning ``{}`` with zero per-byte work
          when every span satisfies ``start >= max_end``.
        - Otherwise run an O(R log R) interval sweep over sorted ``(start, end, idx)``
          tuples to mark only spans that intersect at least one other span.
        - Replay only marked spans in original source order to accumulate exact
          ``writer_count``, all distinct byte values (even beyond 16 writers), and up
          to ``MAX_OVERLAP_WRITER_SAMPLES`` writer line/type references.

    Dependencies:
        Uses:
            - ``MAX_OVERLAP_WRITER_SAMPLES``
        Used by:
            - ``S19File._load`` and ``S19File._ensure_overlap_state``
            - ``s19_app.hexfile.IntelHexFile._load``

    Example:
        >>> _compute_overlap_state([(0x1000, 0x1001, 1, "S1", [0xAA]), (0x1000, 0x1001, 2, "S1", [0xBB])])
        {4096: {'writer_count': 2, 'values': [170, 187], 'values_set': {170, 187}, 'line_numbers': [1, 2], 'record_types': ['S1', 'S1']}}
    """
    if len(spans) < 2:
        return {}

    max_end = -1
    monotonic_disjoint = True
    for start, end, _line_no, _rec_type, _payload in spans:
        if end <= start:
            continue
        if start < max_end:
            monotonic_disjoint = False
            break
        max_end = end
    if monotonic_disjoint:
        return {}

    intervals = [
        (start, end, idx)
        for idx, (start, end, _line_no, _rec_type, _payload) in enumerate(spans)
        if end > start
    ]
    if len(intervals) < 2:
        return {}

    intervals.sort(key=lambda item: (item[0], item[2]))
    marked: set[int] = set()
    running_max_end = -1
    active_max_idx = -1
    for start, end, idx in intervals:
        if start < running_max_end:
            marked.add(idx)
            marked.add(active_max_idx)
        if end > running_max_end:
            running_max_end = end
            active_max_idx = idx

    if not marked:
        return {}

    first_writer: dict[int, tuple[int, int, str]] = {}
    overlap_state: dict[int, dict] = {}
    for idx in sorted(marked):
        start, _end, line_no, rec_type, payload = spans[idx]
        for offset, val in enumerate(payload):
            addr = start + offset
            prev = first_writer.get(addr)
            if prev is None:
                first_writer[addr] = (val, line_no, rec_type)
                continue
            entry = overlap_state.get(addr)
            if entry is None:
                first_val, first_line, first_type = prev
                values = [first_val]
                values_set = {first_val}
                if val not in values_set:
                    values.append(val)
                    values_set.add(val)
                overlap_state[addr] = {
                    "writer_count": 2,
                    "values": values,
                    "values_set": values_set,
                    "line_numbers": [first_line, line_no],
                    "record_types": [first_type, rec_type],
                }
            else:
                entry["writer_count"] += 1
                if val not in entry["values_set"]:
                    entry["values"].append(val)
                    entry["values_set"].add(val)
                if len(entry["line_numbers"]) < MAX_OVERLAP_WRITER_SAMPLES:
                    entry["line_numbers"].append(line_no)
                    entry["record_types"].append(rec_type)
    return overlap_state


def _format_single_overlap_detail(
    addr: int,
    entry: dict,
    *,
    conflict_code: str,
    identical_code: str,
) -> dict:
    """
    Summary:
        Format one compact overlap state entry into an ASD-STE100 detail dictionary.

    Args:
        addr (int): Overlapped byte address.
        entry (dict): Compact overlap entry produced by ``_compute_overlap_state``.
        conflict_code (str): Canonical error code for conflicting byte overwrites.
        identical_code (str): Canonical warning code for identical byte overwrites.

    Returns:
        dict: Overlap detail entry with ``address``, ``kind``, ``severity``, ``code``,
            ``writer_count``, ``values``, ``line_numbers``, ``record_types``, and
            single-line ASD-STE100 ``message``.

    Data Flow:
        - Classify entry as ``"conflict"`` when ``len(entry["values"]) > 1``, else
          ``"identical"``.
        - Build concise writer reference list citing exact 1-based line numbers and
          record types plus overflow count when ``writer_count > len(line_numbers)``.
        - Assemble deterministic ASD-STE100 single-line message and structured dict.

    Dependencies:
        Used by:
            - ``_format_overlap_details``
            - ``_log_overlap_summaries``
    """
    values: list[int] = list(entry["values"])
    line_numbers: list[int] = list(entry["line_numbers"])
    record_types: list[str] = list(entry["record_types"])
    writer_count: int = entry["writer_count"]
    is_conflict = len(values) > 1
    extra = writer_count - len(line_numbers)
    writer_refs = ", ".join(
        f"{ln} ({rt})" for ln, rt in zip(line_numbers, record_types)
    )
    if extra > 0:
        writer_refs = f"{writer_refs}, +{extra} more"

    if is_conflict:
        val_samples = values[:MAX_OVERLAP_WRITER_SAMPLES]
        bytes_str = ", ".join(f"0x{v:02X}" for v in val_samples)
        extra_vals = len(values) - len(val_samples)
        if extra_vals > 0:
            bytes_str = f"{bytes_str}, +{extra_vals} more"
        message = (
            f"Conflicting byte overwrite at 0x{addr:08X}: values {bytes_str} "
            f"from {writer_count} writers (lines {writer_refs})."
        )
        return {
            "address": addr,
            "kind": "conflict",
            "severity": "error",
            "code": conflict_code,
            "writer_count": writer_count,
            "values": values,
            "line_numbers": line_numbers,
            "record_types": record_types,
            "message": message,
        }

    message = (
        f"Identical byte overwrite at 0x{addr:08X}: value 0x{values[0]:02X} "
        f"written {writer_count} times (lines {writer_refs})."
    )
    return {
        "address": addr,
        "kind": "identical",
        "severity": "warning",
        "code": identical_code,
        "writer_count": writer_count,
        "values": values,
        "line_numbers": line_numbers,
        "record_types": record_types,
        "message": message,
    }


def _format_overlap_details(
    overlap_state: dict[int, dict],
    *,
    conflict_code: str,
    identical_code: str,
) -> List[dict]:
    """
    Summary:
        Format all entries in a compact overlap state map in sorted address order.

    Args:
        overlap_state (dict[int, dict]): Output of ``_compute_overlap_state``.
        conflict_code (str): Canonical error code for conflicting overwrites.
        identical_code (str): Canonical warning code for identical overwrites.

    Returns:
        List[dict]: Sorted list of ASD-STE100 overlap detail dictionaries.

    Data Flow:
        - Sort overlapped addresses ascending.
        - Convert each entry via ``_format_single_overlap_detail``.

    Dependencies:
        Uses:
            - ``_format_single_overlap_detail``
        Used by:
            - ``S19File.get_overlap_details``
            - ``s19_app.hexfile.IntelHexFile.get_overlap_details``
    """
    if not overlap_state:
        return []
    return [
        _format_single_overlap_detail(
            addr,
            overlap_state[addr],
            conflict_code=conflict_code,
            identical_code=identical_code,
        )
        for addr in sorted(overlap_state)
    ]


def _log_overlap_summaries(
    overlap_state: dict[int, dict],
    path: str,
    *,
    label_prefix: str,
    conflict_code: str,
    identical_code: str,
    log: logging.Logger,
) -> None:
    """
    Summary:
        Emit bounded structured error and warning log entries for overlapped addresses.

    Args:
        overlap_state (dict[int, dict]): Output of ``_compute_overlap_state``.
        path (str): Source firmware file path for log context.
        label_prefix (str): Format prefix such as ``"S19"`` or ``"HEX"``.
        conflict_code (str): Canonical conflict overlap code.
        identical_code (str): Canonical identical overlap code.
        log (logging.Logger): Logger instance receiving error/warning records.

    Returns:
        None: Logs at most ``MAX_OVERLAP_LOG_SAMPLES`` sample lines per tier.

    Data Flow:
        - Partition overlapped addresses into sorted conflict and identical lists.
        - Format and emit only the first ``MAX_OVERLAP_LOG_SAMPLES`` details per tier
          plus an omission count when additional addresses exist.

    Dependencies:
        Uses:
            - ``_format_single_overlap_detail``
            - ``MAX_OVERLAP_LOG_SAMPLES``
            - ``sanitize_diagnostic_text``
        Used by:
            - ``S19File._load``
            - ``s19_app.hexfile.IntelHexFile._load``
    """
    if not overlap_state:
        return
    safe_path = sanitize_diagnostic_text(str(path))
    conflict_addrs = sorted(
        addr for addr, entry in overlap_state.items() if len(entry["values"]) > 1
    )
    identical_addrs = sorted(
        addr for addr, entry in overlap_state.items() if len(entry["values"]) == 1
    )

    if conflict_addrs:
        log.error(
            "%s conflicting byte overlaps: path=%s count=%d",
            label_prefix,
            safe_path,
            len(conflict_addrs),
        )
        for addr in conflict_addrs[:MAX_OVERLAP_LOG_SAMPLES]:
            detail = _format_single_overlap_detail(
                addr,
                overlap_state[addr],
                conflict_code=conflict_code,
                identical_code=identical_code,
            )
            log.error("%s [%s] %s", label_prefix, conflict_code, detail["message"])
        omitted = len(conflict_addrs) - MAX_OVERLAP_LOG_SAMPLES
        if omitted > 0:
            log.error(
                "%s [%s] ... %d more conflicting overlap address(es) omitted",
                label_prefix,
                conflict_code,
                omitted,
            )

    if identical_addrs:
        log.warning(
            "%s identical byte overlaps: path=%s count=%d",
            label_prefix,
            safe_path,
            len(identical_addrs),
        )
        for addr in identical_addrs[:MAX_OVERLAP_LOG_SAMPLES]:
            detail = _format_single_overlap_detail(
                addr,
                overlap_state[addr],
                conflict_code=conflict_code,
                identical_code=identical_code,
            )
            log.warning("%s [%s] %s", label_prefix, identical_code, detail["message"])
        omitted = len(identical_addrs) - MAX_OVERLAP_LOG_SAMPLES
        if omitted > 0:
            log.warning(
                "%s [%s] ... %d more identical overlap address(es) omitted",
                label_prefix,
                identical_code,
                omitted,
            )


def _sort_validation_findings(findings: List[dict]) -> List[dict]:
    """
    Summary:
        Sort validation findings deterministically using a None-safe key.

    Args:
        findings (List[dict]): Unified validation finding dictionaries with keys
            ``severity``, ``code``, ``line_number``, ``address``, ``message``,
            and ``details``.

    Returns:
        List[dict]: The sorted findings list (sorted in place and returned).

    Data Flow:
        - Order by severity rank (``error`` < ``warning`` < ``info``), canonical code,
          presence and value of ``line_number``, presence and value of ``address``,
          and message text.

    Dependencies:
        Uses:
            - ``_SEVERITY_RANK``
        Used by:
            - ``S19File.get_validation_findings``
            - ``s19_app.hexfile.IntelHexFile.get_validation_findings``
    """
    findings.sort(
        key=lambda f: (
            _SEVERITY_RANK.get(f["severity"], 99),
            f["code"],
            f["line_number"] is None,
            f["line_number"] or 0,
            f["address"] is None,
            f["address"] or 0,
            f["message"],
        )
    )
    return findings


class SRecord:
    """
    Represents a single S-record line in an S19 file, with parsing and validation methods.
    """

    # Mapping from S-record type to address byte size
    ADDRESS_LENGTH_MAP = {
        'S0': 2,
        'S1': 2,
        'S2': 3,
        'S3': 4,
        'S5': 2,
        'S6': 3,
        'S7': 4,
        'S8': 3,
        'S9': 2,
    }

    def __init__(self, raw_line: str, line_number: Optional[int] = None) -> None:
        """
        Summary:
            Parse and validate one Motorola S-record line with strict ASCII hex,
            payload, and address-ceiling enforcement.

        Args:
            raw_line (str): Single raw S-record line from an S19 file.
            line_number (Optional[int]): Optional 1-based source file line number.

        Returns:
            None: Populates parsed record attributes and computes ``self.valid``.

        Raises:
            ValueError: When the line violates prefix, length, record type, strict
                ASCII hex, S5-S9 zero-payload, or S1-S3 address-ceiling rules. All
                echoed untrusted fragments are sanitized via ``sanitize_diagnostic_text``.

        Data Flow:
            - Strip only ASCII spaces, tabs, CR, and LF so non-ASCII whitespace or
              control characters are rejected rather than swallowed.
            - Validate prefix, record type, strict ASCII hex byte count, total line
              length, address field width, strict ASCII hex address, S5-S9 empty
              payload invariant, strict ASCII hex data bytes, strict ASCII hex
              checksum, and S1/S2/S3 address-space ceiling.
            - Store ``line_number`` and compute ``self.valid`` via ``self._validate()``.

        Dependencies:
            Uses:
                - ``_STRICT_HEX_RE``
                - ``S19_ADDRESS_CEILING``
                - ``S19_NO_PAYLOAD_TYPES``
                - ``sanitize_diagnostic_text``
                - ``self._validate``
            Used by:
                - ``S19File._load``

        Example:
            >>> rec = SRecord("S1051234AABB4F", line_number=2)
            >>> (rec.valid, rec.line_number, rec.address)
            (True, 2, 4660)
        """
        self.raw_line = raw_line.strip(_ASCII_WS_STR)
        self.line_number: Optional[int] = line_number
        self.valid = False
        self.validation_errors: List[str] = []

        # S-1: prefix and minimum length
        if not self.raw_line.startswith("S") or len(self.raw_line) < 4:
            raise ValueError(
                f"Invalid S-record format: {sanitize_diagnostic_text(raw_line)}"
            )

        self.type = self.raw_line[:2]  # e.g., 'S1'
        # S-2: supported S-record type
        if self.type not in self.ADDRESS_LENGTH_MAP:
            raise ValueError(
                f"Unsupported S-record type: {sanitize_diagnostic_text(self.type)}"
            )

        # S-3: byte count field (strict 2 ASCII hex digits)
        count_hex = self.raw_line[2:4]
        if not _STRICT_HEX_RE.fullmatch(count_hex):
            raise ValueError(
                f"Invalid byte count hex: {sanitize_diagnostic_text(count_hex)}"
            )
        self.byte_count = int(count_hex, 16)

        # S-4: overall line length against byte count
        expected_total_len = 4 + (self.byte_count * 2)
        if len(self.raw_line) != expected_total_len:
            raise ValueError(
                f"Length mismatch: expected {expected_total_len} chars, found {len(self.raw_line)}"
            )

        # S-5: address length in bytes
        self.address_length = self.ADDRESS_LENGTH_MAP[self.type]
        address_field_end = 4 + self.address_length * 2

        if address_field_end > len(self.raw_line) - 2:
            raise ValueError("Line too short for address field")

        # S-6: address field (strict ASCII hex)
        addr_hex = self.raw_line[4:address_field_end]
        if not _STRICT_HEX_RE.fullmatch(addr_hex):
            raise ValueError(
                f"Invalid address hex: {sanitize_diagnostic_text(addr_hex)}"
            )
        self.address = int(addr_hex, 16)

        # Validate data length based on byte count
        data_len_bytes = self.byte_count - self.address_length - 1
        if data_len_bytes < 0:
            raise ValueError(
                f"Invalid byte count: {self.byte_count} too small for address length"
            )
        if self.type in S19_NO_PAYLOAD_TYPES and data_len_bytes > 0:
            raise ValueError(
                f"Illegal data payload on {self.type} record: "
                f"expected 0 bytes, found {data_len_bytes}"
            )
        expected_data_field_end = address_field_end + (data_len_bytes * 2)

        # S-7: data bytes (strict ASCII hex, excluding checksum)
        data_field_end = len(self.raw_line) - 2
        if expected_data_field_end != data_field_end:
            raise ValueError(
                "Data length mismatch with byte count and address length"
            )
        self.data: List[int] = []
        for i in range(address_field_end, data_field_end, 2):
            byte_str = self.raw_line[i:i + 2]
            if not _STRICT_HEX_RE.fullmatch(byte_str):
                raise ValueError(
                    f"Invalid data byte hex: {sanitize_diagnostic_text(byte_str)}"
                )
            self.data.append(int(byte_str, 16))

        # S-8: checksum (strict 2 ASCII hex digits)
        checksum_hex = self.raw_line[-2:]
        if not _STRICT_HEX_RE.fullmatch(checksum_hex):
            raise ValueError(
                f"Invalid checksum hex: {sanitize_diagnostic_text(checksum_hex)}"
            )
        self.checksum = int(checksum_hex, 16)

        # S-9: address-space ceiling check for S1/S2/S3 data records
        ceiling = S19_ADDRESS_CEILING.get(self.type)
        if ceiling is not None and (self.address + len(self.data)) > ceiling:
            bits = self.address_length * 8
            raise ValueError(
                f"Address overflow in {self.type} record: "
                f"0x{self.address:X} + {len(self.data)} byte(s) exceeds {bits}-bit ceiling"
            )

        # Validate structure and checksum
        self.valid = self._validate()

    def _calculate_checksum(self) -> int:
        """
        Calculates the checksum based on byte count, address, and data.
        :return: The calculated checksum byte.
        """
        address_bytes = [(self.address >> (8 * i)) & 0xFF for i in reversed(range(self.address_length))]
        total = self.byte_count + sum(address_bytes) + sum(self.data)
        return (~total) & 0xFF  # One’s complement of LSB

    def _validate(self) -> bool:
        """
        Validates the record’s byte count and checksum.
        Populates `validation_errors` with specific messages if invalid.
        :return: True if valid, False otherwise.
        """
        self.validation_errors = []
        expected_byte_count = self.address_length + len(self.data) + 1

        if self.byte_count != expected_byte_count:
            self.validation_errors.append(
                f"Byte count mismatch: expected {expected_byte_count}, found {self.byte_count}"
            )

        expected_checksum = self._calculate_checksum()
        if self.checksum != expected_checksum:
            self.validation_errors.append(
                f"Checksum mismatch: expected {expected_checksum:02X}, found {self.checksum:02X}"
            )

        return len(self.validation_errors) == 0

    def as_dict(self) -> dict:
        """
        Returns the S-record as a dictionary for easy inspection or export.
        """
        return {
            'type': self.type,
            'byte_count': self.byte_count,
            'address': self.address,
            'data': self.data,
            'checksum': self.checksum,
            'valid': self.valid
        }
    # Representation
    def __str__(self):
        """
        Reconstructs the S-record line from the internal fields.
        """
        address_format = f"{{:0{self.address_length * 2}X}}"
        address_str = address_format.format(self.address)
        data_str = ''.join(f"{b:02X}" for b in self.data)
        byte_count = self.address_length + len(self.data) + 1
        checksum = self._calculate_checksum()
        return f"{self.type}{byte_count:02X}{address_str}{data_str}{checksum:02X}"


def _is_data_record(record: "SRecord") -> bool:
    """
    Summary:
        Return True only for records that carry memory-region data
        (``S1``/``S2``/``S3``) — the single data-record predicate every
        image walk filters through (ARCHITECTURE R18, HLR-153). The ``S0``
        header text, ``S5``/``S6`` counts and ``S7``/``S8``/``S9``
        terminators never enter the image.

    Args:
        record (SRecord): The record to classify.

    Returns:
        bool: True for ``S1``/``S2``/``S3`` records only.
    """
    return record.type in {"S1", "S2", "S3"}


#: S19 load-integrity notice codes (HLR-154 / LLR-154.1, map row B99-I10).
#: Each notice is one ``load_errors`` dict whose ``error`` text starts with
#: the code; consumers match through :func:`load_notice_code`.
S19_INTEGRITY_NOTICE_CODES = (
    "S19-NO-TERMINATOR",
    "S19-COUNT-MISMATCH",
    "S19-AFTER-TERMINATOR",
)


def load_notice_code(err: dict) -> Optional[str]:
    """
    Summary:
        Return the leading integrity-notice code of a loader error dict
        (``S19-NO-TERMINATOR``, ``S19-COUNT-MISMATCH``,
        ``S19-AFTER-TERMINATOR``, ``HEX-NO-EOF``, ``HEX-AFTER-EOF``) when the
        ``error`` text carries one, else ``None``.

    Args:
        err (dict): A ``S19File``/``IntelHexFile`` error record.

    Returns:
        Optional[str]: The code token, or ``None`` for plain parser errors.
    """
    match = re.match(r"^((?:S19|HEX)-[A-Z0-9-]+)", str(err.get("error", "")))
    return match.group(1) if match else None


class S19File:
    """
    Represents an entire S19 file, including logging, loading, validation,
    and access to all records.
    """

    def __init__(self, path: str, endian: Optional[str] = None) -> None:
        self.path = path
        self.records: List["SRecord"] = []
        self.load_errors: List[dict] = []
        self.warnings: List[dict] = []
        self.info_notices: List[dict] = []
        self.invalid_addresses: set[int] = set()
        self._overlap_state: Optional[dict[int, dict]] = {}
        self._overlap_details_cache: Optional[List[dict]] = None
        self.endian = endian
        self._load()

        if self.endian is None:
            self.endian = self._autodetect_endian()
            logger.info(f"Endian auto-detected as: {self.endian}")

        safe_path = sanitize_diagnostic_text(str(self.path))
        logger.info(f"File loaded: {safe_path}")
        logger.info(f"{len(self.records)} records parsed.")
        valid_count = sum(1 for r in self.records if r.valid)
        logger.info(f"{valid_count} valid out of {len(self.records)} total records.")
        self.print_header()

    def _load(self) -> None:
        """
        Summary:
            Read and parse an S19 file in a single pass with BOM handling,
            corrupt-checksum isolation, interval overlap detection, and
            4-tier integrity classification.

        Args:
            None

        Returns:
            None: Populates ``records``, ``load_errors``, ``warnings``,
                ``info_notices``, ``invalid_addresses``, and ``_overlap_state``.

        Raises:
            FileNotFoundError: When ``self.path`` does not exist.
            OSError: When opening or reading ``self.path`` fails.

        Data Flow:
            - Perform a single binary read (supporting text-stream test doubles),
              strip any leading UTF-8 BOM before ``splitlines()``, and scan lines
              stripping ASCII whitespace only.
            - Before the first valid S7/S8/S9 terminator, decode strictly as UTF-8,
              construct ``SRecord(..., line_number=line_number)``, isolate invalid
              checksums from control/count/terminator state and valid overlap spans,
              and track S5/S6 counts and multiple-count warnings.
            - After the first valid terminator, count non-empty raw lines without
              UTF-8 decoding and classify S0..S9-prefixed trailing lines as ERROR
              records vs non-record bytes as WARNING padding.
            - Compute interval overlaps via ``_compute_overlap_state``, attach
              empty/terminator/count/trailing integrity notices, and log bounded
              overlap and load summaries.

        Dependencies:
            Uses:
                - ``SRecord``
                - ``_is_data_record``
                - ``_compute_overlap_state``
                - ``_log_overlap_summaries``
                - ``sanitize_diagnostic_text``
            Used by:
                - ``S19File.__init__``
        """
        self.records = []
        self.load_errors = []
        self.warnings = []
        self.info_notices = []
        self.invalid_addresses = set()
        self._overlap_state = {}
        self._overlap_details_cache = None

        terminator_seen = False
        trailing_records = 0
        trailing_has_srec_prefix = False
        data_record_count = 0
        non_empty_lines = 0
        valid_s5_count: Optional[int] = None
        valid_s6_count: Optional[int] = None
        s5_seen_count = 0
        s6_seen_count = 0
        valid_spans: List[tuple[int, int, int, str, List[int]]] = []

        safe_path = sanitize_diagnostic_text(str(self.path))
        try:
            with open(self.path, "rb") as f:
                # Single read avoids yielding the GIL per buffer refill while UI waits
                # (R-A2L-REFRESH.050, FA-TICK2); also supports text-mode test doubles.
                raw_data = f.read()
        except FileNotFoundError:
            logger.error("File not found: %s", safe_path)
            raise
        except OSError as e:
            logger.error(
                "Could not read S19 file %s: %s",
                safe_path,
                sanitize_diagnostic_text(str(e)),
            )
            raise
        except Exception as e:
            logger.error(
                "Unexpected error while loading file %s: %s",
                safe_path,
                sanitize_diagnostic_text(str(e)),
            )
            raise

        raw_bytes = raw_data.encode("utf-8") if isinstance(raw_data, str) else raw_data
        if raw_bytes.startswith(_UTF8_BOM_BYTES):
            raw_bytes = raw_bytes[len(_UTF8_BOM_BYTES):]

        for line_number, raw_line in enumerate(raw_bytes.splitlines(), 1):
            if terminator_seen:
                tail = raw_line
                if tail.startswith(_UTF8_BOM_BYTES):
                    tail = tail[len(_UTF8_BOM_BYTES):]
                stripped_tail = tail.strip(_ASCII_WS_BYTES)
                if not stripped_tail:
                    continue
                trailing_records += 1
                if (
                    len(stripped_tail) >= 2
                    and stripped_tail[0] == 0x53
                    and 0x30 <= stripped_tail[1] <= 0x39
                ):
                    trailing_has_srec_prefix = True
                continue

            stripped = raw_line.strip(_ASCII_WS_BYTES)
            if not stripped:
                continue
            non_empty_lines += 1

            try:
                line = stripped.decode("utf-8")
            except UnicodeDecodeError:
                safe_line = sanitize_diagnostic_text(
                    stripped.decode("utf-8", errors="replace")
                )
                self.load_errors.append(
                    {
                        "line_number": line_number,
                        "line": safe_line,
                        "segment": "format",
                        "error": "Invalid UTF-8: not valid UTF-8 text",
                        "severity": "error",
                        "policy_code": "S19_SYNTAX",
                    }
                )
                logger.debug(
                    "S19 parse failure: path=%s line=%d segment=%s error=%s",
                    safe_path,
                    line_number,
                    "format",
                    "Invalid UTF-8: not valid UTF-8 text",
                )
                continue

            try:
                record = SRecord(line, line_number=line_number)
            except ValueError as e:
                if line[:2] in {"S1", "S2", "S3"} and len(line) >= 4:
                    # LLR-154.1: a damaged S1/S2/S3 line counts toward S5/S6 tally
                    # without inflating on unrelated non-record garbage.
                    data_record_count += 1
                err_text = sanitize_diagnostic_text(str(e))
                if err_text.startswith("Illegal data payload"):
                    policy_code = "S19_ILLEGAL_PAYLOAD"
                elif err_text.startswith("Address overflow"):
                    policy_code = "S19_ADDR_OVERFLOW"
                else:
                    policy_code = "S19_SYNTAX"
                self.load_errors.append(
                    {
                        "line_number": line_number,
                        "line": sanitize_diagnostic_text(line),
                        "segment": "SRecord constructor",
                        "error": err_text,
                        "severity": "error",
                        "policy_code": policy_code,
                    }
                )
                logger.debug(
                    "S19 parse failure: path=%s line=%d segment=%s error=%s",
                    safe_path,
                    line_number,
                    "SRecord constructor",
                    err_text,
                )
                continue

            self.records.append(record)
            if not record.valid:
                if _is_data_record(record):
                    data_record_count += 1
                    if record.data:
                        self.invalid_addresses.update(
                            range(record.address, record.address + len(record.data))
                        )
                for err in record.validation_errors:
                    self.load_errors.append(
                        {
                            "line_number": line_number,
                            "line": sanitize_diagnostic_text(line),
                            "segment": "validation",
                            "error": sanitize_diagnostic_text(err),
                            "severity": "error",
                            "policy_code": "S19_CHECKSUM",
                        }
                    )
                continue

            if _is_data_record(record):
                data_record_count += 1
                if record.data:
                    valid_spans.append(
                        (
                            record.address,
                            record.address + len(record.data),
                            line_number,
                            record.type,
                            record.data,
                        )
                    )
            elif record.type == "S5":
                s5_seen_count += 1
                valid_s5_count = record.address
                if s5_seen_count == 2:
                    self.warnings.append(
                        {
                            "severity": "warning",
                            "code": "S19_MULTIPLE_COUNT_RECORDS",
                            "line_number": line_number,
                            "address": None,
                            "message": (
                                f"Multiple S5 count records detected at line {line_number}; "
                                "using latest valid count."
                            ),
                            "details": {
                                "record_type": "S5",
                                "count": str(record.address),
                            },
                        }
                    )
            elif record.type == "S6":
                s6_seen_count += 1
                valid_s6_count = record.address
                if s6_seen_count == 2:
                    self.warnings.append(
                        {
                            "severity": "warning",
                            "code": "S19_MULTIPLE_COUNT_RECORDS",
                            "line_number": line_number,
                            "address": None,
                            "message": (
                                f"Multiple S6 count records detected at line {line_number}; "
                                "using latest valid count."
                            ),
                            "details": {
                                "record_type": "S6",
                                "count": str(record.address),
                            },
                        }
                    )
            elif record.type in {"S7", "S8", "S9"}:
                terminator_seen = True

        self._overlap_state = _compute_overlap_state(valid_spans)

        if non_empty_lines == 0:
            self.load_errors.append(
                {
                    "line_number": None,
                    "line": "",
                    "segment": "integrity",
                    "error": "S19-EMPTY: file contains no S-records",
                    "severity": "error",
                    "policy_code": "S19_EMPTY",
                }
            )
        if not terminator_seen:
            self.load_errors.append(
                {
                    "line_number": None,
                    "line": "",
                    "segment": "integrity",
                    "error": (
                        "S19-NO-TERMINATOR: no S7/S8/S9 terminator record; "
                        "the image may be truncated"
                    ),
                    "severity": "error",
                    "policy_code": "S19_NO_TERMINATOR",
                }
            )
        if valid_s5_count is not None:
            if data_record_count <= 0xFFFF and valid_s5_count != data_record_count:
                self.load_errors.append(
                    {
                        "line_number": None,
                        "line": "",
                        "segment": "integrity",
                        "error": (
                            f"S19-COUNT-MISMATCH: S5 count {valid_s5_count} does not "
                            f"match {data_record_count} data records"
                        ),
                        "severity": "error",
                        "policy_code": "S19_COUNT_MISMATCH",
                    }
                )
            elif data_record_count > 0xFFFF:
                self.info_notices.append(
                    {
                        "severity": "info",
                        "code": "S19_S5_OVERFLOW_UNVERIFIABLE",
                        "line_number": None,
                        "address": None,
                        "message": (
                            f"S5 count {valid_s5_count} cannot be verified for "
                            f"{data_record_count} data records (exceeds 65535)."
                        ),
                        "details": {
                            "s5_count": str(valid_s5_count),
                            "data_record_count": str(data_record_count),
                        },
                    }
                )
        if (
            valid_s6_count is not None
            and data_record_count <= 0xFFFFFF
            and valid_s6_count != data_record_count
        ):
            self.load_errors.append(
                {
                    "line_number": None,
                    "line": "",
                    "segment": "integrity",
                    "error": (
                        f"S19-COUNT-MISMATCH: S6 count {valid_s6_count} does not "
                        f"match {data_record_count} data records"
                    ),
                    "severity": "error",
                    "policy_code": "S19_COUNT_MISMATCH",
                }
            )
        if trailing_records:
            trailing_severity = "error" if trailing_has_srec_prefix else "warning"
            trailing_code = (
                "S19_TRAILING_RECORDS"
                if trailing_has_srec_prefix
                else "S19_TRAILING_DATA"
            )
            trailing_kind = "records" if trailing_has_srec_prefix else "padding"
            trailing_msg = (
                f"S19-AFTER-TERMINATOR: {trailing_records} "
                "record(s) after the terminator were ignored"
            )
            self.load_errors.append(
                {
                    "line_number": None,
                    "line": "",
                    "segment": "integrity",
                    "error": trailing_msg,
                    "severity": trailing_severity,
                    "policy_code": trailing_code,
                    "trailing_kind": trailing_kind,
                }
            )
            if not trailing_has_srec_prefix:
                self.warnings.append(
                    {
                        "severity": "warning",
                        "code": "S19_TRAILING_DATA",
                        "line_number": None,
                        "address": None,
                        "message": trailing_msg,
                        "details": {
                            "trailing_records": str(trailing_records),
                            "trailing_kind": "padding",
                        },
                    }
                )

        _log_overlap_summaries(
            self._overlap_state,
            self.path,
            label_prefix="S19",
            conflict_code="S19_OVERLAP_CONFLICT",
            identical_code="S19_OVERLAP_IDENTICAL",
            log=logger,
        )

        validation_errors = sum(
            1 for item in self.load_errors if item.get("segment") == "validation"
        )
        constructor_errors = sum(
            1
            for item in self.load_errors
            if item.get("segment") == "SRecord constructor"
        )
        logger.info(
            "S19 load summary: path=%s records=%d errors=%d validation_errors=%d parse_errors=%d",
            safe_path,
            len(self.records),
            len(self.load_errors),
            validation_errors,
            constructor_errors,
        )

    def _autodetect_endian(self) -> str:
        """
        Tries to autodetect file endianess based on readable strings and value plausibility.
        Returns 'little' or 'big'.
        """
        sample_size = min(10, len(self.records))
        big_score = 0
        little_score = 0

        for record in self.records[:sample_size]:
            data = record.data
            if len(data) < 2:
                continue

            for i in range(0, len(data) - 1, 2):
                # Read 2-byte words both ways
                big_val = (data[i] << 8) | data[i + 1]
                little_val = (data[i + 1] << 8) | data[i]

                # ASCII test: check if characters fall in printable ASCII range
                if 32 <= data[i] <= 126 and 32 <= data[i + 1] <= 126:
                    big_score += 1
                if 32 <= data[i + 1] <= 126 and 32 <= data[i] <= 126:
                    little_score += 1

                # "Natural-looking" values (low byte not always 0 or FF)
                if 0 < big_val < 0xFFFF:
                    big_score += 1
                if 0 < little_val < 0xFFFF:
                    little_score += 1
        logger.debug(f"[Autodetect] big score: {big_score}, little score: {little_score}")
        return 'little' if little_score > big_score else 'big'

    def _ensure_overlap_state(self) -> dict[int, dict]:
        """
        Summary:
            Return cached compact overlap state, recomputing lazily after mutation.

        Args:
            None

        Returns:
            dict[int, dict]: Mapping from overlapped byte address to compact overlap
                metadata produced by ``_compute_overlap_state``.

        Data Flow:
            - Return cached ``self._overlap_state`` when populated.
            - Otherwise gather valid non-empty data spans from ``self.records`` and
              recompute via ``_compute_overlap_state``.

        Dependencies:
            Uses:
                - ``_is_data_record``
                - ``_compute_overlap_state``
            Used by:
                - ``get_overlap_details``
                - ``get_conflict_overlap_addresses``
                - ``get_identical_overlap_addresses``
                - ``get_overlap_addresses``
                - ``set_bytes_at``
        """
        if self._overlap_state is None:
            valid_spans = [
                (
                    record.address,
                    record.address + len(record.data),
                    record.line_number if record.line_number is not None else idx,
                    record.type,
                    record.data,
                )
                for idx, record in enumerate(self.records, start=1)
                if _is_data_record(record) and record.valid and record.data
            ]
            self._overlap_state = _compute_overlap_state(valid_spans)
        return self._overlap_state

    def validate_all(self, strict: bool = False) -> bool:
        """
        Summary:
            Evaluate overall 4-tier validation verdict for the loaded S19 file.

        Args:
            strict (bool): When ``True``, any warning-tier finding causes validation
                to return ``False``. Defaults to ``False``.

        Returns:
            bool: ``True`` for clean, informational-only, or non-strict warning
                files; ``False`` on zero records, any invalid record, any error-tier
                load error, any conflicting byte overlap, or any warning under
                ``strict=True``.

        Data Flow:
            - Reject empty record lists, invalid records, error-severity load errors,
              and conflicting valid byte overlaps.
            - Under ``strict=True``, also reject any warning from ``get_warnings()``
              or warning-severity ``load_errors``.

        Dependencies:
            Uses:
                - ``get_conflict_overlap_addresses``
                - ``get_warnings``
            Used by:
                - CLI and library validation callers
        """
        if not self.records:
            return False
        if any(not r.valid for r in self.records):
            return False
        if any(err.get("severity", "error") == "error" for err in self.load_errors):
            return False
        if self.get_conflict_overlap_addresses():
            return False
        if strict:
            if self.get_warnings():
                return False
            if any(
                err.get("severity", "error") == "warning" for err in self.load_errors
            ):
                return False
        return True

    def get_invalid_records(self) -> dict:
        """
        Deprecated: use get_errors() instead.
        Returns detailed information about invalid records.
        Format:
        {
            'raw_line_string': {
                'record': SRecord,
                'errors': [list of error strings]
            },
            ...
        }
        """
        invalid = {}
        for record in self.records:
            if not record.valid:
                invalid[record.raw_line] = {
                    'record': record,
                    'errors': record.validation_errors
                }
        return invalid

    def print_header(self):
        """
        Looks for the S0 header record and prints its ASCII text payload.
        """
        for record in self.records:
            if record.type == 'S0':
                try:
                    text = sanitize_diagnostic_text(
                        bytes(record.data).decode('ascii', errors='replace')
                    )
                    logger.info(f"Header text: {text}")
                except Exception as e:
                    logger.warning(
                        "Could not decode S0 data: %s",
                        sanitize_diagnostic_text(str(e)),
                    )
                return
        logger.info("No S0 header record found.")

    def __iter__(self):
        return iter(self.records)
    
    def get_errors(self) -> List[dict]:
        """
        Returns all recorded errors in a unified format.
        Each error is a dict with keys: line, segment, error
        """
        return self.load_errors

    def set_string_at(
        self, address: int, text: str, encoding: str = "ascii"
    ) -> None:
        """
        Summary:
            Encode a string and patch its bytes at the specified memory address.

        Args:
            address (int): Starting absolute memory address.
            text (str): Text string to encode and write.
            encoding (str): Codec name used to encode ``text`` (default ``"ascii"``).

        Returns:
            None: Mutates covering valid data records and updates checksums.

        Raises:
            ValueError: If any target address is overlapped, uncovered, or covered
                only by an invalid record.

        Data Flow:
            - Encode ``text`` into a list of byte values.
            - Delegate validation, patching, checksum recomputation, and overlap
              cache invalidation to ``set_bytes_at``.

        Dependencies:
            Uses:
                - ``set_bytes_at``
            Used by:
                - CLI ``patch-str`` command
        """
        byte_data = list(text.encode(encoding))
        self.set_bytes_at(address, byte_data)

    def set_bytes_at(self, address: int, byte_list: list[int]) -> None:
        """
        Summary:
            Patch raw byte values into covering valid S-record data payloads with
            overlap rejection, checksum recomputation, and cache invalidation.

        Args:
            address (int): Starting absolute memory address.
            byte_list (list[int]): Contiguous byte values (0..255) to write.

        Returns:
            None: Mutates covering valid records in place and recomputes checksums.

        Raises:
            ValueError: If any byte is out of 0..255, or if any target address is
                overlapped by multiple valid records, uncovered, or covered only by
                an invalid-checksum record.

        Data Flow:
            - Validate byte values and check cached ``_ensure_overlap_state()`` in
              O(len(byte_list)) time without rebuilding a full-file overlap map.
            - Pre-resolve every covering record before writing so invalid or
              uncovered spans fail atomically without partial mutation.
            - Apply writes, recompute each touched record's checksum and validity,
              and invalidate cached overlap structures.

        Dependencies:
            Uses:
                - ``_ensure_overlap_state``
                - ``get_record_for_address``
                - ``SRecord._calculate_checksum``
                - ``SRecord._validate``
            Used by:
                - ``set_string_at``
                - ``set_word_at``
                - CLI ``patch-hex`` command
        """
        for byte_val in byte_list:
            if (
                isinstance(byte_val, bool)
                or not isinstance(byte_val, int)
                or not (0 <= byte_val <= 255)
            ):
                raise ValueError(f"Invalid byte value: {byte_val!r}")

        overlap_state = self._ensure_overlap_state()
        for i in range(len(byte_list)):
            addr = address + i
            if addr in overlap_state:
                raise ValueError(
                    f"Cannot patch address 0x{addr:08X}: written by multiple records."
                )

        plan: List[tuple[SRecord, int, int, int]] = []
        size = len(byte_list)
        remaining = size
        offset = 0
        while remaining > 0:
            target_addr = address + offset
            record, rec_offset = self.get_record_for_address(target_addr)
            if not record.valid:
                raise ValueError(
                    f"Cannot patch address 0x{target_addr:08X}: "
                    "covered only by an invalid record."
                )
            available = len(record.data) - rec_offset
            to_write = min(available, remaining)
            plan.append((record, rec_offset, offset, to_write))
            offset += to_write
            remaining -= to_write

        touched: List[SRecord] = []
        touched_ids: set[int] = set()
        for record, rec_offset, src_offset, to_write in plan:
            record.data[rec_offset:rec_offset + to_write] = byte_list[
                src_offset:src_offset + to_write
            ]
            rec_id = id(record)
            if rec_id not in touched_ids:
                touched_ids.add(rec_id)
                touched.append(record)

        for record in touched:
            record.checksum = record._calculate_checksum()
            record.valid = record._validate()

        if touched:
            self._overlap_state = None
            self._overlap_details_cache = None

    def get_record_for_address(self, address: int) -> tuple["SRecord", int]:
        """
        Summary:
            Locate the last-writer-wins data record covering an absolute memory
            address, preferring checksum-valid records over invalid ones.

        Args:
            address (int): Absolute memory address to locate.

        Returns:
            tuple[SRecord, int]: Covering ``(record, offset)`` matching
                ``get_memory_map()`` last-writer-wins precedence.

        Raises:
            ValueError: If no S1/S2/S3 data record covers ``address``.

        Data Flow:
            - Walk ``self.records`` in reverse source order.
            - Return immediately on the first (latest) valid data record covering
              ``address``; remember the latest invalid data record as a fallback.
            - Return the fallback if no valid record covers ``address``, else raise
              ``ValueError``.

        Dependencies:
            Uses:
                - ``_is_data_record``
            Used by:
                - ``get_word_at``
                - ``set_bytes_at``
        """
        fallback: Optional[tuple[SRecord, int]] = None
        for record in reversed(self.records):
            if not _is_data_record(record):
                continue
            start = record.address
            end = start + len(record.data)
            if start <= address < end:
                offset = address - start
                if record.valid:
                    return record, offset
                if fallback is None:
                    fallback = (record, offset)
        if fallback is not None:
            return fallback
        raise ValueError(f"No record found for address 0x{address:08X}")

    def _build_overlap_map(self) -> dict[int, list["SRecord"]]:
        """
        Builds a mapping of memory addresses to the list of records that write to them.
        If any address maps to more than one record, it’s an overlap.
        """
        addr_map = {}
        for record in self.records:
            if not _is_data_record(record):
                continue
            for i, byte in enumerate(record.data):
                addr = record.address + i
                addr_map.setdefault(addr, []).append(record)
        return addr_map

    def get_word_at(self, address: int, size: int = 2, endian: str = "big") -> int:
        """
        Read an integer word from absolute memory.
        """
        if size <= 0:
            raise ValueError("size must be > 0")
        data = bytearray()
        for offset in range(size):
            record, rec_offset = self.get_record_for_address(address + offset)
            data.append(record.data[rec_offset])
        return int.from_bytes(data, byteorder=endian, signed=False)

    def set_word_at(self, address: int, value: int, size: int = 2, endian: str = "big") -> None:
        """
        Write an integer word at absolute memory.
        """
        if size <= 0:
            raise ValueError("size must be > 0")
        encoded = value.to_bytes(size, byteorder=endian, signed=False)
        self.set_bytes_at(address, list(encoded))

    def get_memory_map(self, include_invalid: bool = True) -> Dict[int, int]:
        """
        Summary:
            Build a last-writer-wins address-to-byte map where valid data records
            always dominate invalid-checksum records.

        Args:
            include_invalid (bool): When ``True`` (default), addresses written only
                by invalid-checksum data records are included for diagnostic/repair
                display. When ``False``, only checksum-valid bytes are returned.

        Returns:
            Dict[int, int]: Mapping from absolute byte address to byte value (0..255).

        Data Flow:
            - Apply all checksum-valid S1/S2/S3 data records in source order
              (last-writer-wins).
            - When ``include_invalid`` is ``True`` and invalid data records exist,
              fill only addresses not covered by any valid data record.

        Dependencies:
            Uses:
                - ``_is_data_record``
            Used by:
                - ``get_validated_memory_map``
                - ``get_memory_ranges``
                - TUI / hex-view builders
        """
        mem_map: Dict[int, int] = {}
        invalid_records: List[SRecord] = []
        for record in self.records:
            if not _is_data_record(record):
                continue
            if not record.valid:
                if include_invalid:
                    invalid_records.append(record)
                continue
            addr = record.address
            for offset, byte in enumerate(record.data):
                mem_map[addr + offset] = byte
        if include_invalid and invalid_records:
            valid_addrs = set(mem_map.keys())
            for record in invalid_records:
                addr = record.address
                for offset, byte in enumerate(record.data):
                    target = addr + offset
                    if target not in valid_addrs:
                        mem_map[target] = byte
        return mem_map

    def get_validated_memory_map(self) -> Dict[int, int]:
        """
        Summary:
            Build a strictly checksum-valid last-writer-wins address-to-byte map.

        Args:
            None

        Returns:
            Dict[int, int]: Address-to-byte mapping containing bytes from
                checksum-valid S1/S2/S3 data records only.

        Data Flow:
            - Delegate to ``get_memory_map(include_invalid=False)``.

        Dependencies:
            Uses:
                - ``get_memory_map``
            Used by:
                - Downstream validation and plugin snapshot loaders
        """
        return self.get_memory_map(include_invalid=False)

    def get_memory_ranges(self) -> List[tuple[int, int]]:
        """
        Collect contiguous memory ranges written by records.
        """
        addresses = sorted(self.get_memory_map().keys())
        if not addresses:
            return []
        ranges = []
        start = addresses[0]
        prev = addresses[0]
        for addr in addresses[1:]:
            if addr == prev + 1:
                prev = addr
            else:
                ranges.append((start, prev + 1))
                start = addr
                prev = addr
        ranges.append((start, prev + 1))
        return ranges

    def get_overlap_details(self) -> List[dict]:
        """
        Summary:
            Return sorted ASD-STE100 overlap details over valid S-record data
            separating conflicting-byte errors from identical-byte warnings.

        Args:
            None

        Returns:
            List[dict]: Fresh list of detail dictionaries with keys ``address``,
                ``kind``, ``severity``, ``code``, ``writer_count``, ``values``,
                ``line_numbers``, ``record_types``, and ``message``.

        Data Flow:
            - Lazily format cached ``_ensure_overlap_state()`` via
              ``_format_overlap_details`` and store in ``_overlap_details_cache``.
            - Return a fresh shallow-cloned list (including cloned inner lists) for
              strict idempotency and cache isolation.

        Dependencies:
            Uses:
                - ``_ensure_overlap_state``
                - ``_format_overlap_details``
            Used by:
                - ``get_warnings``
                - ``get_validation_findings``
                - Downstream validation and plugin adapters
        """
        if self._overlap_details_cache is None:
            self._overlap_details_cache = _format_overlap_details(
                self._ensure_overlap_state(),
                conflict_code="S19_OVERLAP_CONFLICT",
                identical_code="S19_OVERLAP_IDENTICAL",
            )
        return [
            {
                **item,
                "values": list(item["values"]),
                "line_numbers": list(item["line_numbers"]),
                "record_types": list(item["record_types"]),
            }
            for item in self._overlap_details_cache
        ]

    def get_conflict_overlap_addresses(self) -> List[int]:
        """
        Summary:
            Return sorted addresses where valid S-record writers disagree on byte value.

        Args:
            None

        Returns:
            List[int]: Sorted absolute byte addresses with conflicting valid values.

        Data Flow:
            - Filter cached ``_ensure_overlap_state()`` for entries with more than
              one distinct byte value and sort ascending.

        Dependencies:
            Uses:
                - ``_ensure_overlap_state``
            Used by:
                - ``validate_all``
                - Downstream validation callers
        """
        state = self._ensure_overlap_state()
        return sorted(
            addr for addr, entry in state.items() if len(entry["values"]) > 1
        )

    def get_identical_overlap_addresses(self) -> List[int]:
        """
        Summary:
            Return sorted addresses where valid S-record writers repeat identical bytes.

        Args:
            None

        Returns:
            List[int]: Sorted absolute byte addresses with identical valid values only.

        Data Flow:
            - Filter cached ``_ensure_overlap_state()`` for entries with exactly one
              distinct byte value and sort ascending.

        Dependencies:
            Uses:
                - ``_ensure_overlap_state``
            Used by:
                - Downstream validation callers
        """
        state = self._ensure_overlap_state()
        return sorted(
            addr for addr, entry in state.items() if len(entry["values"]) == 1
        )

    def get_overlap_addresses(self) -> List[int]:
        """
        Summary:
            Return sorted union of all valid addresses written by more than one S-record.

        Args:
            None

        Returns:
            List[int]: Sorted absolute addresses with two or more valid writers
                (both conflicting and identical overwrites).

        Data Flow:
            - Read cached ``_ensure_overlap_state()`` keys and sort ascending.

        Dependencies:
            Uses:
                - ``_ensure_overlap_state``
            Used by:
                - Cross-artifact validation integration
                - Plugin snapshot builders
        """
        return sorted(self._ensure_overlap_state().keys())

    def get_out_of_order_records(self) -> List[dict]:
        """
        Summary:
            Detect non-monotonic start addresses across non-empty valid S1/S2/S3
            records, reporting exact 1-based file line numbers as INFO findings.

        Args:
            None

        Returns:
            List[dict]: Fresh list of entries with keys ``line_number``, ``address``,
                ``prev_address``, ``severity`` (``"info"``), ``code``
                (``"S19_NON_MONOTONIC"``), and ``message``.

        Data Flow:
            - Iterate ``self.records`` in source order, skipping non-data, invalid,
              and zero-length records.
            - Emit an INFO finding with exact 1-based file line number whenever the
              current start address is strictly lower than the previous one.

        Dependencies:
            Uses:
                - ``_is_data_record``
            Used by:
                - ``get_info_notices``
                - ``get_validation_findings``
        """
        findings: List[dict] = []
        previous_address: Optional[int] = None
        for idx, record in enumerate(self.records, start=1):
            if not _is_data_record(record) or not record.valid or not record.data:
                continue
            if previous_address is not None and record.address < previous_address:
                line_no = record.line_number if record.line_number is not None else idx
                findings.append(
                    {
                        "line_number": line_no,
                        "address": record.address,
                        "prev_address": previous_address,
                        "severity": "info",
                        "code": "S19_NON_MONOTONIC",
                        "message": (
                            f"Non-monotonic data record at line {line_no}: "
                            f"0x{record.address:08X} follows 0x{previous_address:08X}."
                        ),
                    }
                )
            previous_address = record.address
        return findings

    def get_warnings(self) -> List[dict]:
        """
        Summary:
            Return a fresh idempotent list of all warning-tier findings for this S19 file.

        Args:
            None

        Returns:
            List[dict]: Fresh list of canonical warning finding dicts covering
                multiple count records, raw trailing padding, and identical-byte
                valid overlaps.

        Data Flow:
            - Copy load-time warning notices from ``self.warnings``.
            - Append canonical warning dicts for each ``"identical"`` entry from
              ``get_overlap_details()``.

        Dependencies:
            Uses:
                - ``get_overlap_details``
            Used by:
                - ``get_validation_findings``
                - ``validate_all``
        """
        warnings_out: List[dict] = [
            {
                "severity": str(item.get("severity", "warning")),
                "code": str(item.get("code", "S19_WARNING")),
                "line_number": item.get("line_number"),
                "address": item.get("address"),
                "message": sanitize_diagnostic_text(str(item.get("message", ""))),
                "details": {
                    str(k): sanitize_diagnostic_text(str(v))
                    for k, v in dict(item.get("details", {})).items()
                },
            }
            for item in self.warnings
        ]
        for detail in self.get_overlap_details():
            if detail["kind"] == "identical":
                warnings_out.append(
                    {
                        "severity": "warning",
                        "code": detail["code"],
                        "line_number": detail["line_numbers"][0],
                        "address": detail["address"],
                        "message": detail["message"],
                        "details": {
                            "writer_count": str(detail["writer_count"]),
                            "values": ", ".join(
                                f"0x{v:02X}" for v in detail["values"]
                            ),
                            "line_numbers": ", ".join(
                                str(ln) for ln in detail["line_numbers"]
                            ),
                            "record_types": ", ".join(detail["record_types"]),
                        },
                    }
                )
        return warnings_out

    def get_info_notices(self) -> List[dict]:
        """
        Summary:
            Return a fresh idempotent list of all informational notices for this S19 file.

        Args:
            None

        Returns:
            List[dict]: Fresh list of canonical INFO finding dicts covering
                ``S19_S5_OVERFLOW_UNVERIFIABLE`` and ``S19_NON_MONOTONIC`` records.

        Data Flow:
            - Copy load-time info notices from ``self.info_notices``.
            - Append canonical info dicts for each record reported by
              ``get_out_of_order_records()``.

        Dependencies:
            Uses:
                - ``get_out_of_order_records``
            Used by:
                - ``get_validation_findings``
        """
        notices: List[dict] = [
            {
                "severity": str(item.get("severity", "info")),
                "code": str(item.get("code", "S19_INFO")),
                "line_number": item.get("line_number"),
                "address": item.get("address"),
                "message": sanitize_diagnostic_text(str(item.get("message", ""))),
                "details": {
                    str(k): sanitize_diagnostic_text(str(v))
                    for k, v in dict(item.get("details", {})).items()
                },
            }
            for item in self.info_notices
        ]
        for item in self.get_out_of_order_records():
            notices.append(
                {
                    "severity": "info",
                    "code": item["code"],
                    "line_number": item["line_number"],
                    "address": item["address"],
                    "message": item["message"],
                    "details": {
                        "address": f"0x{item['address']:08X}",
                        "prev_address": f"0x{item['prev_address']:08X}",
                    },
                }
            )
        return notices

    def get_validation_findings(self) -> List[dict]:
        """
        Summary:
            Return a unified, non-duplicated, deterministically sorted 4-tier list
            of all validation findings for this S19 file.

        Args:
            None

        Returns:
            List[dict]: Fresh sorted list of findings, each containing ``severity``,
                ``code``, ``line_number``, ``address``, ``message``, and ``details``.

        Data Flow:
            - Convert error-tier ``self.load_errors`` (and any non-trailing synthetic
              warning-tier ``load_errors``) without re-scanning checksum failures.
            - Append conflict-overlap ERROR findings from ``get_overlap_details()``.
            - Append all WARNING findings from ``get_warnings()`` and INFO findings
              from ``get_info_notices()``.
            - Sort via ``_sort_validation_findings`` using a None-safe key.

        Dependencies:
            Uses:
                - ``load_notice_code``
                - ``sanitize_diagnostic_text``
                - ``get_overlap_details``
                - ``get_warnings``
                - ``get_info_notices``
                - ``_sort_validation_findings``
            Used by:
                - CLI ``verify`` command
                - Downstream validation orchestrators
        """
        findings: List[dict] = []
        for err in self.load_errors:
            severity = str(err.get("severity", "error"))
            policy_code = err.get("policy_code")
            if severity == "warning" and policy_code == "S19_TRAILING_DATA":
                continue
            if not policy_code:
                notice = load_notice_code(err)
                if notice:
                    policy_code = notice.replace("-", "_")
                elif err.get("segment") == "validation":
                    policy_code = "S19_CHECKSUM"
                else:
                    policy_code = "S19_SYNTAX"
            details: dict[str, str] = {}
            if err.get("segment"):
                details["segment"] = sanitize_diagnostic_text(str(err["segment"]))
            if err.get("line"):
                details["line"] = sanitize_diagnostic_text(str(err["line"]))
            if err.get("trailing_kind"):
                details["trailing_kind"] = sanitize_diagnostic_text(
                    str(err["trailing_kind"])
                )
            findings.append(
                {
                    "severity": severity,
                    "code": str(policy_code),
                    "line_number": err.get("line_number"),
                    "address": err.get("address"),
                    "message": sanitize_diagnostic_text(str(err.get("error", ""))),
                    "details": details,
                }
            )

        for detail in self.get_overlap_details():
            if detail["kind"] == "conflict":
                findings.append(
                    {
                        "severity": "error",
                        "code": detail["code"],
                        "line_number": detail["line_numbers"][0],
                        "address": detail["address"],
                        "message": detail["message"],
                        "details": {
                            "writer_count": str(detail["writer_count"]),
                            "values": ", ".join(
                                f"0x{v:02X}" for v in detail["values"]
                            ),
                            "line_numbers": ", ".join(
                                str(ln) for ln in detail["line_numbers"]
                            ),
                            "record_types": ", ".join(detail["record_types"]),
                        },
                    }
                )

        findings.extend(self.get_warnings())
        findings.extend(self.get_info_notices())
        return _sort_validation_findings(findings)

    
    # Visualization
    def visualize_memory(self, start: int, length: int = 64, encoding: str = 'ascii', width: int = 16, output_stream=None):
        from rich.console import Console
        from rich.text import Text

        console = Console(file=output_stream, highlight=False)
        mem_map = self.get_memory_map()

        console.print("[bold underline]Memory View[/bold underline]")
        for row_addr in range(start, start + length, width):
            line = Text()
            line.append(f"0x{row_addr:08X}  ", style="bold cyan")

            hex_part = Text()
            ascii_part = Text()

            for i in range(width):
                addr = row_addr + i
                byte = mem_map.get(addr)
                if byte is None:
                    hex_part.append("   ")
                    ascii_part.append(" ", style="dim")
                else:
                    hex_part.append(f"{byte:02X} ", style="white")
                    try:
                        char = bytes([byte]).decode(encoding)
                        ascii_part.append(char if 32 <= ord(char) <= 126 else ".", style="green" if 32 <= ord(char) <= 126 else "dim")
                    except Exception:
                        ascii_part.append("�", style="red")

            line.append(hex_part)
            line.append(" | ")
            line.append(ascii_part)
            console.print(line)


    def visualize_all(self, encoding: str = 'ascii', width: int = 16):
        """
        Displays the entire memory map using rich colorized hex+ASCII format.
        """
        from rich.console import Console
        console = Console(highlight=False)
        mem_map = self.get_memory_map()

        all_addresses = sorted(mem_map.keys())
        if not all_addresses:
            console.print("[yellow]No memory content found.[/yellow]")
            return

        start_addr = all_addresses[0] - (all_addresses[0] % width)
        end_addr = all_addresses[-1] + (width - all_addresses[-1] % width)

        self.visualize_memory(start=start_addr, length=(end_addr - start_addr), encoding=encoding, width=width)

    def visualize_by_ranges(self, encoding: str = 'ascii', width: int = 16, output_stream=None):
        """
        Dumps memory contents per used memory range using rich hex visualization.
        If output_stream is provided, writes to that stream (e.g., file).
        """
        from rich.console import Console

        console = Console(file=output_stream, highlight=False)
        console.print("[bold underline]Memory Dump by Used Ranges[/bold underline]\n")
        ranges = self.get_memory_ranges()

        if not ranges:
            console.print("[yellow]No memory data found.[/yellow]")
            return

        for i, (start, end) in enumerate(ranges):
            console.print(f"\n[bold cyan]Range {i + 1}: 0x{start:08X} - 0x{end - 1:08X} ({end - start} bytes)[/bold cyan]\n")
            self.visualize_memory(start=start, length=end - start, encoding=encoding, width=width, output_stream=output_stream)

    # Read memory layout
    def _get_memory_ranges(self) -> List[tuple[int, int]]:
        """
        Collects all bytes written by records and returns a list of contiguous memory ranges.
        :return: List of (start_addr, end_addr) pairs where end_addr is exclusive.
        """
        return self.get_memory_ranges()

    def show_memory_ranges(self):
        """
        Displays contiguous memory ranges covered by S-records.
        """
        ranges = self.get_memory_ranges()
        print("[INFO] Memory Ranges Used:")
        for start, end in ranges:
            print(f"  0x{start:08X} - 0x{end - 1:08X} ({end - start} bytes)")

    def show_memory_gaps(self):
        """
        Displays memory address gaps between used ranges.
        """
        ranges = self.get_memory_ranges()
        print("[INFO] Memory Gaps Between Ranges:")
        for i in range(len(ranges) - 1):
            gap_start = ranges[i][1]
            gap_end = ranges[i + 1][0]
            print(f"  0x{gap_start:08X} - 0x{gap_end - 1:08X} ({gap_end - gap_start} bytes)")

    def show_memory_layout(self):
        """
        Displays both used memory ranges and the gaps between them in order.
        """
        ranges = self.get_memory_ranges()
        print("[INFO] Memory Layout (Ranges and Gaps):")
        for i in range(len(ranges)):
            start, end = ranges[i]
            print(f"  [USED] 0x{start:08X} - 0x{end - 1:08X} ({end - start} bytes)")
            if i < len(ranges) - 1:
                next_start = ranges[i + 1][0]
                print(f"  [GAP]  0x{end:08X} - 0x{next_start - 1:08X} ({next_start - end} bytes)")

