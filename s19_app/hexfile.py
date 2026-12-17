from __future__ import annotations

from dataclasses import dataclass, field
import logging
from typing import Dict, List, Optional

from .core import (
    _ASCII_WS_BYTES,
    _STRICT_HEX_RE,
    _UTF8_BOM_BYTES,
    _compute_overlap_state,
    _format_overlap_details,
    _log_overlap_summaries,
    _sort_validation_findings,
    load_notice_code,
    sanitize_diagnostic_text,
)

logger = logging.getLogger(__name__)

#: HEX load-integrity notice codes (HLR-154 / LLR-154.2, map row B99-I10).
#: Each notice is one ``load_errors`` dict whose ``error`` text starts with
#: the code; consumers match through ``s19_app.core.load_notice_code``.
HEX_INTEGRITY_NOTICE_CODES = (
    "HEX-NO-EOF",
    "HEX-AFTER-EOF",
)

#: Exact required data byte counts for Intel HEX control record types (R-VH-004).
HEX_CONTROL_LENGTHS: dict[int, int] = {
    0x01: 0,
    0x02: 2,
    0x03: 4,
    0x04: 2,
    0x05: 4,
}

#: Supported Intel HEX record types (R-VH-004).
HEX_SUPPORTED_TYPES: frozenset[int] = frozenset({0x00, 0x01, 0x02, 0x03, 0x04, 0x05})


def _resolve_hex_addresses(
    address: int,
    data_len: int,
    use_segment: bool = False,
    upper_address: int = 0,
    segment_base: int = 0,
) -> tuple[list[tuple[int, int, int]], Optional[int], bool, bool]:
    """
    Summary:
        Resolve Intel HEX type 00 payload spans using modulo 64 KiB and 20-bit
        extended-segment wrapping without ever synthesizing 33-bit addresses.

    Args:
        address (int): 16-bit record offset field from the type 00 record.
        data_len (int): Payload length in bytes.
        use_segment (bool): ``True`` when extended segment addressing (type 02)
            is active; ``False`` for extended linear addressing (type 04/default).
        upper_address (int): Active 16-bit upper linear address (bits 31..16).
        segment_base (int): Active 20-bit segment base (``USBA << 4``).

    Returns:
        tuple[list[tuple[int, int, int]], Optional[int], bool, bool]: Four-tuple
            ``(spans, byte0_addr, wrapped_16, wrapped_20)`` where ``spans`` is a
            list of contiguous ``(start_addr, src_offset, length)`` slices covering
            ``0..data_len``, ``byte0_addr`` is the wrapped absolute address of byte 0,
            ``wrapped_16`` signals a 64 KiB offset boundary crossing, and
            ``wrapped_20`` signals a 20-bit segment address boundary crossing.

    Data Flow:
        - Normalize the 16-bit offset and active base address.
        - Split the payload at the 64 KiB offset wrap boundary whenever
          ``addr16 + data_len > 0x10000``.
        - Under extended segment mode, further split any 16-bit chunk crossing
          ``0x100000`` modulo 20 bits so all output addresses stay in ``0..0xFFFFF``.
        - Under linear mode, add ``(upper_address & 0xFFFF) << 16`` to each
          wrapped 16-bit chunk so all output addresses stay in ``0..0xFFFFFFFF``.

    Dependencies:
        Used by:
            - ``IntelHexFile._load`` (both valid and invalid-checksum type 00 records)

    Example:
        >>> _resolve_hex_addresses(0xFFF0, 32, use_segment=False, upper_address=0xFFFF, segment_base=0)
        ([(4294967280, 0, 16), (4294901760, 16, 16)], 4294967280, True, False)
    """
    addr16 = address & 0xFFFF
    if not use_segment:
        base = (upper_address & 0xFFFF) << 16
        byte0_addr = base + addr16
        if data_len <= 0:
            return ([], byte0_addr, False, False)
        wrapped_16 = (addr16 + data_len) > 0x10000
        spans: list[tuple[int, int, int]] = []
        src_off = 0
        remaining = data_len
        cur_off16 = addr16
        while remaining > 0:
            chunk = min(remaining, 0x10000 - cur_off16)
            spans.append((base + cur_off16, src_off, chunk))
            src_off += chunk
            remaining -= chunk
            cur_off16 = (cur_off16 + chunk) & 0xFFFF
        return (spans, byte0_addr, wrapped_16, False)

    seg_base = segment_base & 0xFFFFF
    byte0_addr = (seg_base + addr16) & 0xFFFFF
    if data_len <= 0:
        return ([], byte0_addr, False, False)

    wrapped_16 = (addr16 + data_len) > 0x10000
    wrapped_20 = False
    spans = []
    src_off = 0
    remaining = data_len
    cur_off16 = addr16
    while remaining > 0:
        chunk16 = min(remaining, 0x10000 - cur_off16)
        raw_start = seg_base + cur_off16
        raw_end = raw_start + chunk16
        if raw_end <= 0x100000:
            spans.append((raw_start, src_off, chunk16))
        elif raw_start >= 0x100000:
            wrapped_20 = True
            spans.append((raw_start & 0xFFFFF, src_off, chunk16))
        else:
            wrapped_20 = True
            pre = 0x100000 - raw_start
            spans.append((raw_start, src_off, pre))
            spans.append((0, src_off + pre, chunk16 - pre))
        src_off += chunk16
        remaining -= chunk16
        cur_off16 = (cur_off16 + chunk16) & 0xFFFF
    return (spans, byte0_addr, wrapped_16, wrapped_20)


@dataclass
class HexRecord:
    record_type: int
    address: int
    data: List[int]
    checksum: int
    valid: bool
    raw_line: str
    line_number: Optional[int] = None
    resolved_base: Optional[int] = None
    validation_errors: List[str] = field(default_factory=list)


class IntelHexFile:
    def __init__(self, path: str) -> None:
        self.path = path
        self.records: List[HexRecord] = []
        self.load_errors: List[dict] = []
        self.memory: Dict[int, int] = {}
        self.invalid_addresses: set[int] = set()
        self._invalid_only_addresses: set[int] = set()
        self.warnings: List[dict] = []
        self.info_notices: List[dict] = []
        self.start_address: Optional[int] = None
        self._overlap_state: dict[int, dict] = {}
        self._overlap_details_cache: Optional[List[dict]] = None
        self._load()

    def _load(self) -> None:
        """
        Summary:
            Read and parse a binary Intel HEX file with BOM stripping, strict ASCII
            hex validation, address-base isolation, wrap handling, interval overlap
            detection, and post-EOF classification.

        Args:
            None

        Returns:
            None: Populates ``records``, ``memory``, ``invalid_addresses``,
                ``load_errors``, ``warnings``, ``info_notices``, ``start_address``,
                and ``_overlap_state``.

        Raises:
            FileNotFoundError: When ``self.path`` does not exist.
            OSError: When opening or reading ``self.path`` fails.

        Data Flow:
            - Read raw bytes, strip optional leading UTF-8 BOM before ``splitlines()``,
              and strip only ASCII spaces/tabs/CR/LF per line.
            - Before the first valid type 01 EOF, decode strictly as UTF-8, validate
              prefix, minimum length, fixed header hex fields (before length mismatch),
              payload/checksum hex, supported record type, control record lengths, and
              two's-complement checksum.
            - Isolate invalid-checksum and invalid-length records from extended base
              state, EOF termination, valid memory overwrites, and valid overlap spans
              while preserving invalid-only addresses in ``self.memory`` for display.
            - Resolve type 00 addresses via ``_resolve_hex_addresses`` recording
              ``HEX_64K_WRAP`` / ``HEX_20BIT_WRAP`` and ``HEX_NONZERO_CTRL_ADDR``
              warnings as appropriate.
            - Classify post-EOF raw non-empty lines as ERROR trailing records
              (colon-prefixed) vs WARNING trailing padding without UTF-8 decoding,
              compute overlaps via ``_compute_overlap_state``, and log summaries.

        Dependencies:
            Uses:
                - ``_STRICT_HEX_RE``
                - ``HEX_CONTROL_LENGTHS``
                - ``HEX_SUPPORTED_TYPES``
                - ``_resolve_hex_addresses``
                - ``_compute_overlap_state``
                - ``_log_overlap_summaries``
                - ``sanitize_diagnostic_text``
            Used by:
                - ``IntelHexFile.__init__``
        """
        self.records = []
        self.load_errors = []
        self.memory = {}
        self.invalid_addresses = set()
        self._invalid_only_addresses = set()
        self.warnings = []
        self.info_notices = []
        self.start_address = None
        self._overlap_state = {}
        self._overlap_details_cache = None

        upper_address = 0
        segment_base = 0
        use_segment = False
        eof_seen = False
        trailing_records = 0
        trailing_has_colon_prefix = False
        non_empty_lines = 0
        valid_spans: List[tuple[int, int, int, str, List[int]]] = []

        safe_path = sanitize_diagnostic_text(str(self.path))
        try:
            with open(self.path, "rb") as handle:
                raw_bytes = handle.read()
        except FileNotFoundError:
            logger.error("HEX file not found: path=%s", safe_path)
            raise
        except OSError as exc:
            logger.error(
                "Could not read HEX file: path=%s error=%s",
                safe_path,
                sanitize_diagnostic_text(str(exc)),
            )
            raise

        if raw_bytes.startswith(_UTF8_BOM_BYTES):
            raw_bytes = raw_bytes[len(_UTF8_BOM_BYTES):]

        for line_number, raw_line in enumerate(raw_bytes.splitlines(), 1):
            if eof_seen:
                # LLR-154.2: after the first valid EOF record every non-empty
                # line is counted from raw bytes without UTF-8 decoding.
                tail = raw_line
                if tail.startswith(_UTF8_BOM_BYTES):
                    tail = tail[len(_UTF8_BOM_BYTES):]
                stripped_tail = tail.strip(_ASCII_WS_BYTES)
                if not stripped_tail:
                    continue
                trailing_records += 1
                if stripped_tail.startswith(b":"):
                    trailing_has_colon_prefix = True
                continue

            stripped = raw_line.strip(_ASCII_WS_BYTES)
            if not stripped:
                continue
            non_empty_lines += 1

            # L-1: strict UTF-8 decode before EOF
            try:
                line = stripped.decode("utf-8")
            except UnicodeDecodeError:
                self._add_error(
                    line_number,
                    stripped.decode("utf-8", errors="replace"),
                    "format",
                    "Invalid UTF-8: not valid UTF-8 text",
                    policy_code="HEX_SYNTAX",
                )
                continue

            # H-1: colon prefix
            if not line.startswith(":"):
                self._add_error(
                    line_number,
                    line,
                    "format",
                    "Missing ':' prefix",
                    policy_code="HEX_SYNTAX",
                )
                continue

            # H-2: minimum record length (11 chars: ':' + 2 count + 4 addr + 2 type + 2 csum)
            if len(line) < 11:
                self._add_error(
                    line_number,
                    line,
                    "format",
                    f"Line too short: {len(line)} chars",
                    policy_code="HEX_SYNTAX",
                )
                continue

            # H-3, H-5, H-6: fixed header hex validated BEFORE length check (F-2)
            count_hex = line[1:3]
            if not _STRICT_HEX_RE.fullmatch(count_hex):
                self._add_error(
                    line_number,
                    line,
                    "parse",
                    f"Invalid byte count hex: {sanitize_diagnostic_text(count_hex)}",
                    policy_code="HEX_SYNTAX",
                )
                continue
            byte_count = int(count_hex, 16)

            addr_hex = line[3:7]
            if not _STRICT_HEX_RE.fullmatch(addr_hex):
                self._add_error(
                    line_number,
                    line,
                    "parse",
                    f"Invalid address hex: {sanitize_diagnostic_text(addr_hex)}",
                    policy_code="HEX_SYNTAX",
                )
                continue
            address = int(addr_hex, 16)

            type_hex = line[7:9]
            if not _STRICT_HEX_RE.fullmatch(type_hex):
                self._add_error(
                    line_number,
                    line,
                    "parse",
                    f"Invalid record type hex: {sanitize_diagnostic_text(type_hex)}",
                    policy_code="HEX_SYNTAX",
                )
                continue
            record_type = int(type_hex, 16)

            # H-4: total line length vs declared byte count
            expected_len = 11 + (byte_count * 2)
            if len(line) != expected_len:
                self._add_error(
                    line_number,
                    line,
                    "length",
                    f"Length mismatch: expected {expected_len}, found {len(line)}",
                    policy_code="HEX_SYNTAX",
                )
                continue

            # H-8: data byte strict ASCII hex
            data_end = 9 + (byte_count * 2)
            data_bytes: List[int] = []
            bad_data_hex = False
            for i in range(9, data_end, 2):
                byte_hex = line[i:i + 2]
                if not _STRICT_HEX_RE.fullmatch(byte_hex):
                    self._add_error(
                        line_number,
                        line,
                        "parse",
                        f"Invalid data byte hex: {sanitize_diagnostic_text(byte_hex)}",
                        policy_code="HEX_SYNTAX",
                    )
                    bad_data_hex = True
                    break
                data_bytes.append(int(byte_hex, 16))
            if bad_data_hex:
                continue

            # H-9: checksum strict ASCII hex
            checksum_hex = line[data_end:data_end + 2]
            if not _STRICT_HEX_RE.fullmatch(checksum_hex):
                self._add_error(
                    line_number,
                    line,
                    "parse",
                    f"Invalid checksum hex: {sanitize_diagnostic_text(checksum_hex)}",
                    policy_code="HEX_SYNTAX",
                )
                continue
            checksum = int(checksum_hex, 16)

            # Unsupported record type -> mark invalid without state mutation
            if record_type not in HEX_SUPPORTED_TYPES:
                err_msg = f"Unsupported record type: {record_type:02X}"
                self._add_error(
                    line_number,
                    line,
                    "type",
                    err_msg,
                    policy_code="HEX_RECORD_INVALID",
                )
                self.records.append(
                    HexRecord(
                        record_type=record_type,
                        address=address,
                        data=data_bytes,
                        checksum=checksum,
                        valid=False,
                        raw_line=line,
                        line_number=line_number,
                        resolved_base=None,
                        validation_errors=[err_msg],
                    )
                )
                continue

            # Control record exact payload length check -> mark invalid without mutation (R-HEX.10)
            if (
                record_type in HEX_CONTROL_LENGTHS
                and len(data_bytes) != HEX_CONTROL_LENGTHS[record_type]
            ):
                if record_type == 0x02:
                    err_msg = "Invalid extended segment address record length"
                elif record_type == 0x04:
                    err_msg = "Invalid extended linear address record length"
                elif record_type == 0x01:
                    err_msg = (
                        f"Invalid EOF record length: expected 0 bytes, "
                        f"found {len(data_bytes)}"
                    )
                elif record_type == 0x03:
                    err_msg = (
                        f"Invalid start segment address record length: "
                        f"expected 4 bytes, found {len(data_bytes)}"
                    )
                else:
                    err_msg = (
                        f"Invalid start linear address record length: "
                        f"expected 4 bytes, found {len(data_bytes)}"
                    )
                self._add_error(
                    line_number,
                    line,
                    "type",
                    err_msg,
                    policy_code="HEX_RECORD_INVALID",
                )
                self.records.append(
                    HexRecord(
                        record_type=record_type,
                        address=address,
                        data=data_bytes,
                        checksum=checksum,
                        valid=False,
                        raw_line=line,
                        line_number=line_number,
                        resolved_base=None,
                        validation_errors=[err_msg],
                    )
                )
                continue

            calc = (
                byte_count
                + (address >> 8)
                + (address & 0xFF)
                + record_type
                + sum(data_bytes)
                + checksum
            ) & 0xFF
            valid = calc == 0

            if not valid:
                self._add_error(
                    line_number,
                    line,
                    "checksum",
                    "Checksum mismatch",
                    policy_code="HEX_CHECKSUM",
                )
                resolved_base: Optional[int] = None
                if record_type == 0x00:
                    spans, byte0_addr, _w16, _w20 = _resolve_hex_addresses(
                        address,
                        len(data_bytes),
                        use_segment=use_segment,
                        upper_address=upper_address,
                        segment_base=segment_base,
                    )
                    resolved_base = byte0_addr
                    for start_addr, src_off, seg_len in spans:
                        for offset in range(seg_len):
                            target_addr = start_addr + offset
                            self.invalid_addresses.add(target_addr)
                            if (
                                target_addr not in self.memory
                                or target_addr in self._invalid_only_addresses
                            ):
                                self.memory[target_addr] = data_bytes[src_off + offset]
                                self._invalid_only_addresses.add(target_addr)
                self.records.append(
                    HexRecord(
                        record_type=record_type,
                        address=address,
                        data=data_bytes,
                        checksum=checksum,
                        valid=False,
                        raw_line=line,
                        line_number=line_number,
                        resolved_base=resolved_base,
                        validation_errors=["Checksum mismatch"],
                    )
                )
                continue

            # Valid record: check non-zero address on control records 01..05
            if record_type != 0x00 and address != 0:
                self.warnings.append(
                    {
                        "severity": "warning",
                        "code": "HEX_NONZERO_CTRL_ADDR",
                        "line_number": line_number,
                        "address": address,
                        "message": (
                            f"Non-zero address 0x{address:04X} on Intel HEX "
                            f"type {record_type:02X} control record at line {line_number}."
                        ),
                        "details": {
                            "record_type": f"{record_type:02X}",
                            "address": f"0x{address:04X}",
                        },
                    }
                )

            if record_type == 0x00:
                spans, byte0_addr, wrapped_16, wrapped_20 = _resolve_hex_addresses(
                    address,
                    len(data_bytes),
                    use_segment=use_segment,
                    upper_address=upper_address,
                    segment_base=segment_base,
                )
                if wrapped_16:
                    self.warnings.append(
                        {
                            "severity": "warning",
                            "code": "HEX_64K_WRAP",
                            "line_number": line_number,
                            "address": byte0_addr,
                            "message": (
                                f"Intel HEX data record at line {line_number} wraps "
                                f"across the 64 KiB boundary from offset 0x{address:04X} "
                                f"({len(data_bytes)} bytes)."
                            ),
                            "details": {
                                "offset": f"0x{address:04X}",
                                "length": str(len(data_bytes)),
                            },
                        }
                    )
                if wrapped_20:
                    self.warnings.append(
                        {
                            "severity": "warning",
                            "code": "HEX_20BIT_WRAP",
                            "line_number": line_number,
                            "address": byte0_addr,
                            "message": (
                                f"Intel HEX data record at line {line_number} wraps "
                                f"across the 20-bit extended segment boundary from "
                                f"0x{byte0_addr:05X} ({len(data_bytes)} bytes)."
                            ),
                            "details": {
                                "segment_base": f"0x{segment_base:05X}",
                                "offset": f"0x{address:04X}",
                                "length": str(len(data_bytes)),
                            },
                        }
                    )
                for start_addr, src_off, seg_len in spans:
                    seg_bytes = data_bytes[src_off:src_off + seg_len]
                    for offset, value in enumerate(seg_bytes):
                        target_addr = start_addr + offset
                        self.memory[target_addr] = value
                        self._invalid_only_addresses.discard(target_addr)
                    valid_spans.append(
                        (
                            start_addr,
                            start_addr + seg_len,
                            line_number,
                            "00",
                            seg_bytes,
                        )
                    )
                self.records.append(
                    HexRecord(
                        record_type=record_type,
                        address=address,
                        data=data_bytes,
                        checksum=checksum,
                        valid=True,
                        raw_line=line,
                        line_number=line_number,
                        resolved_base=byte0_addr,
                    )
                )
            elif record_type == 0x01:
                eof_seen = True
                self.records.append(
                    HexRecord(
                        record_type=record_type,
                        address=address,
                        data=data_bytes,
                        checksum=checksum,
                        valid=True,
                        raw_line=line,
                        line_number=line_number,
                        resolved_base=None,
                    )
                )
            elif record_type == 0x02:
                segment_base = ((data_bytes[0] << 8) | data_bytes[1]) << 4
                use_segment = True
                logger.debug(
                    "HEX segment base update: path=%s line=%d segment_base=0x%08X",
                    safe_path,
                    line_number,
                    segment_base,
                )
                self.records.append(
                    HexRecord(
                        record_type=record_type,
                        address=address,
                        data=data_bytes,
                        checksum=checksum,
                        valid=True,
                        raw_line=line,
                        line_number=line_number,
                        resolved_base=None,
                    )
                )
            elif record_type == 0x04:
                upper_address = (data_bytes[0] << 8) | data_bytes[1]
                use_segment = False
                logger.debug(
                    "HEX upper linear update: path=%s line=%d upper_address=0x%04X",
                    safe_path,
                    line_number,
                    upper_address,
                )
                self.records.append(
                    HexRecord(
                        record_type=record_type,
                        address=address,
                        data=data_bytes,
                        checksum=checksum,
                        valid=True,
                        raw_line=line,
                        line_number=line_number,
                        resolved_base=None,
                    )
                )
            elif record_type in {0x03, 0x05}:
                self.start_address = (
                    (data_bytes[0] << 24)
                    | (data_bytes[1] << 16)
                    | (data_bytes[2] << 8)
                    | data_bytes[3]
                )
                self.records.append(
                    HexRecord(
                        record_type=record_type,
                        address=address,
                        data=data_bytes,
                        checksum=checksum,
                        valid=True,
                        raw_line=line,
                        line_number=line_number,
                        resolved_base=None,
                    )
                )

        self._overlap_state = _compute_overlap_state(valid_spans)

        if non_empty_lines == 0:
            self.load_errors.append(
                {
                    "line_number": None,
                    "line": "",
                    "segment": "integrity",
                    "error": "HEX-EMPTY: file contains no Intel HEX records",
                    "severity": "error",
                    "policy_code": "HEX_EMPTY",
                }
            )
        if not eof_seen:
            self.load_errors.append(
                {
                    "line_number": None,
                    "line": "",
                    "segment": "integrity",
                    "error": (
                        "HEX-NO-EOF: no type 01 EOF record; "
                        "the image may be truncated"
                    ),
                    "severity": "error",
                    "policy_code": "HEX_NO_EOF",
                }
            )
        if trailing_records:
            trailing_severity = "error" if trailing_has_colon_prefix else "warning"
            trailing_code = (
                "HEX_TRAILING_RECORDS"
                if trailing_has_colon_prefix
                else "HEX_TRAILING_DATA"
            )
            trailing_kind = "records" if trailing_has_colon_prefix else "padding"
            trailing_msg = (
                f"HEX-AFTER-EOF: {trailing_records} record(s) "
                "after the EOF record were ignored"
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
            if not trailing_has_colon_prefix:
                self.warnings.append(
                    {
                        "severity": "warning",
                        "code": "HEX_TRAILING_DATA",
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
            label_prefix="HEX",
            conflict_code="HEX_OVERLAP_CONFLICT",
            identical_code="HEX_OVERLAP_IDENTICAL",
            log=logger,
        )

        logger.info(
            "HEX load summary: path=%s records=%d addresses=%d errors=%d",
            safe_path,
            len(self.records),
            len(self.memory),
            len(self.load_errors),
        )

    def _add_error(
        self,
        line_number: int,
        line: str,
        segment: str,
        error: str,
        *,
        severity: str = "error",
        policy_code: str = "HEX_SYNTAX",
    ) -> None:
        """
        Summary:
            Append one sanitized per-line error entry to ``self.load_errors``.

        Args:
            line_number (int): 1-based source file line number.
            line (str): Raw source line text (sanitized before storage).
            segment (str): Error category segment (``format``, ``parse``,
                ``length``, ``type``, ``checksum``).
            error (str): Diagnostic error text (sanitized before storage).
            severity (str): Severity tier (default ``"error"``).
            policy_code (str): Canonical policy code (default ``"HEX_SYNTAX"``).

        Returns:
            None: Appends structured dict to ``self.load_errors`` and logs debug.

        Data Flow:
            - Sanitize ``line`` and ``error`` via ``sanitize_diagnostic_text``.
            - Log debug entry and append structured error dict.

        Dependencies:
            Uses:
                - ``sanitize_diagnostic_text``
            Used by:
                - ``IntelHexFile._load``
        """
        safe_line = sanitize_diagnostic_text(line)
        safe_error = sanitize_diagnostic_text(error)
        logger.debug(
            "HEX parse issue: path=%s line=%d segment=%s error=%s",
            sanitize_diagnostic_text(str(self.path)),
            line_number,
            segment,
            safe_error,
        )
        self.load_errors.append(
            {
                "line_number": line_number,
                "line": safe_line,
                "segment": segment,
                "error": safe_error,
                "severity": severity,
                "policy_code": policy_code,
            }
        )

    def get_errors(self) -> List[dict]:
        return self.load_errors

    def get_validated_memory_map(self) -> Dict[int, int]:
        """
        Summary:
            Return a strictly checksum-valid address-to-byte map excluding bytes
            written only by corrupt-checksum type 00 records.

        Args:
            None

        Returns:
            Dict[int, int]: Fresh address-to-byte dictionary containing only
                checksum-valid bytes in last-writer-wins order.

        Data Flow:
            - Copy ``self.memory`` directly when ``self._invalid_only_addresses`` is empty.
            - Otherwise filter out addresses present in ``self._invalid_only_addresses``.

        Dependencies:
            Used by:
                - Downstream validation and plugin snapshot loaders
        """
        if not self._invalid_only_addresses:
            return dict(self.memory)
        return {
            addr: byte
            for addr, byte in self.memory.items()
            if addr not in self._invalid_only_addresses
        }

    def get_overlap_details(self) -> List[dict]:
        """
        Summary:
            Return sorted ASD-STE100 overlap details over valid Intel HEX type 00
            records separating conflicting-byte errors from identical-byte warnings.

        Args:
            None

        Returns:
            List[dict]: Fresh list of detail dictionaries with keys ``address``,
                ``kind``, ``severity``, ``code``, ``writer_count``, ``values``,
                ``line_numbers``, ``record_types``, and ``message``.

        Data Flow:
            - Lazily format ``self._overlap_state`` via ``_format_overlap_details``
              and cache the result.
            - Return cloned dicts and inner lists for strict idempotency.

        Dependencies:
            Uses:
                - ``_format_overlap_details``
            Used by:
                - ``get_warnings``
                - ``get_validation_findings``
                - Downstream validation and plugin adapters
        """
        if self._overlap_details_cache is None:
            self._overlap_details_cache = _format_overlap_details(
                self._overlap_state,
                conflict_code="HEX_OVERLAP_CONFLICT",
                identical_code="HEX_OVERLAP_IDENTICAL",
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
            Return sorted addresses where valid Intel HEX type 00 writers disagree.

        Args:
            None

        Returns:
            List[int]: Sorted absolute byte addresses with conflicting valid values.

        Data Flow:
            - Filter ``self._overlap_state`` for entries with >1 distinct byte value
              and return sorted addresses.

        Dependencies:
            Used by:
                - ``validate_all``
        """
        return sorted(
            addr
            for addr, entry in self._overlap_state.items()
            if len(entry["values"]) > 1
        )

    def get_identical_overlap_addresses(self) -> List[int]:
        """
        Summary:
            Return sorted addresses where valid Intel HEX type 00 writers repeat identical bytes.

        Args:
            None

        Returns:
            List[int]: Sorted absolute byte addresses with identical valid values only.

        Data Flow:
            - Filter ``self._overlap_state`` for entries with exactly 1 distinct byte
              value and return sorted addresses.

        Dependencies:
            Used by:
                - Downstream validation callers
        """
        return sorted(
            addr
            for addr, entry in self._overlap_state.items()
            if len(entry["values"]) == 1
        )

    def get_overlap_addresses(self) -> List[int]:
        """
        Summary:
            Return sorted union of all valid Intel HEX addresses written more than once.

        Args:
            None

        Returns:
            List[int]: Sorted absolute addresses with two or more valid type 00 writers.

        Data Flow:
            - Return sorted keys of ``self._overlap_state``.

        Dependencies:
            Used by:
                - Downstream validation and plugin snapshot loaders
        """
        return sorted(self._overlap_state.keys())

    def get_out_of_order_records(self) -> List[dict]:
        """
        Summary:
            Detect non-monotonic resolved byte-0 addresses across non-empty valid
            Intel HEX type 00 records, reporting exact 1-based file line numbers.

        Args:
            None

        Returns:
            List[dict]: Fresh list of INFO findings with keys ``line_number``,
                ``address``, ``prev_address``, ``severity`` (``"info"``),
                ``code`` (``"HEX_NON_MONOTONIC"``), and ``message``.

        Data Flow:
            - Walk ``self.records`` in source order, skipping non-00, invalid,
              zero-length, and unresolved records.
            - Emit an INFO finding whenever ``record.resolved_base < previous_address``.

        Dependencies:
            Used by:
                - ``get_info_notices``
                - ``get_validation_findings``
        """
        findings: List[dict] = []
        previous_address: Optional[int] = None
        for idx, record in enumerate(self.records, start=1):
            if (
                record.record_type != 0x00
                or not record.valid
                or not record.data
                or record.resolved_base is None
            ):
                continue
            if previous_address is not None and record.resolved_base < previous_address:
                line_no = record.line_number if record.line_number is not None else idx
                findings.append(
                    {
                        "line_number": line_no,
                        "address": record.resolved_base,
                        "prev_address": previous_address,
                        "severity": "info",
                        "code": "HEX_NON_MONOTONIC",
                        "message": (
                            f"Non-monotonic data record at line {line_no}: "
                            f"0x{record.resolved_base:08X} follows 0x{previous_address:08X}."
                        ),
                    }
                )
            previous_address = record.resolved_base
        return findings

    def get_warnings(self) -> List[dict]:
        """
        Summary:
            Return a fresh idempotent list of all warning-tier findings for this Intel HEX file.

        Args:
            None

        Returns:
            List[dict]: Fresh list of canonical warning dicts covering 64 KiB /
                20-bit wrap warnings, non-zero control addresses, raw trailing
                padding, and identical-byte valid overlaps.

        Data Flow:
            - Clone load-time warnings from ``self.warnings``.
            - Append canonical warning dicts for each ``"identical"`` entry from
              ``get_overlap_details()``.

        Dependencies:
            Uses:
                - ``get_overlap_details``
                - ``sanitize_diagnostic_text``
            Used by:
                - ``get_validation_findings``
                - ``validate_all``
        """
        warnings_out: List[dict] = [
            {
                "severity": str(item.get("severity", "warning")),
                "code": str(item.get("code", "HEX_WARNING")),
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
            Return a fresh idempotent list of all informational notices for this Intel HEX file.

        Args:
            None

        Returns:
            List[dict]: Fresh list of canonical INFO finding dicts covering
                ``HEX_NON_MONOTONIC`` records and any load-time info notices.

        Data Flow:
            - Clone load-time notices from ``self.info_notices``.
            - Append canonical INFO dicts for each entry in ``get_out_of_order_records()``.

        Dependencies:
            Uses:
                - ``get_out_of_order_records``
                - ``sanitize_diagnostic_text``
            Used by:
                - ``get_validation_findings``
        """
        notices: List[dict] = [
            {
                "severity": str(item.get("severity", "info")),
                "code": str(item.get("code", "HEX_INFO")),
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
            of all validation findings for this Intel HEX file.

        Args:
            None

        Returns:
            List[dict]: Fresh sorted list of findings, each containing ``severity``,
                ``code``, ``line_number``, ``address``, ``message``, and ``details``.

        Data Flow:
            - Convert error-tier ``self.load_errors`` (skipping ``HEX_TRAILING_DATA``
              which enters once via ``get_warnings()``).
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
            if severity == "warning" and policy_code == "HEX_TRAILING_DATA":
                continue
            if not policy_code:
                notice = load_notice_code(err)
                if notice:
                    policy_code = notice.replace("-", "_")
                elif err.get("segment") == "checksum":
                    policy_code = "HEX_CHECKSUM"
                elif err.get("segment") == "type":
                    policy_code = "HEX_RECORD_INVALID"
                else:
                    policy_code = "HEX_SYNTAX"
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

    def validate_all(self, strict: bool = False) -> bool:
        """
        Summary:
            Evaluate overall 4-tier validation verdict for the loaded Intel HEX file.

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

    def get_ranges(self) -> List[tuple[int, int]]:
        addresses = sorted(self.memory.keys())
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
