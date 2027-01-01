from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
import heapq
import math
import re
from typing import Any, Optional

from .model import ValidationIssue, ValidationSeverity

RECOGNIZED_A2L_BLOCKS = {
    "A2ML",
    "ANNOTATION",
    "ANNOTATION_TEXT",
    "AR_COMPONENT",
    "AXIS_DESCR",
    "AXIS_PTS",
    "BIT_OPERATION",
    "BLOB",
    "CALIBRATION_HANDLE",
    "CALIBRATION_METHOD",
    "CHARACTERISTIC",
    "COMPU_METHOD",
    "COMPU_TAB",
    "COMPU_VTAB",
    "COMPU_VTAB_RANGE",
    "DEF_CHARACTERISTIC",
    "DEPENDENT_CHARACTERISTIC",
    "FIX_AXIS_PAR_LIST",
    "FORMULA",
    "FRAME",
    "FUNCTION",
    "FUNCTION_LIST",
    "GROUP",
    "HEADER",
    "IF_DATA",
    "IN_MEASUREMENT",
    "INSTANCE",
    "LOC_MEASUREMENT",
    "MAP_LIST",
    "MEASUREMENT",
    "MEMORY_LAYOUT",
    "MEMORY_SEGMENT",
    "MOD_COMMON",
    "MOD_PAR",
    "MODULE",
    "OUT_MEASUREMENT",
    "OVERWRITE",
    "PROJECT",
    "RECORD_LAYOUT",
    "REF_CHARACTERISTIC",
    "REF_GROUP",
    "REF_MEASUREMENT",
    "STRUCTURE_COMPONENT",
    "SUB_FUNCTION",
    "SUB_GROUP",
    "TRANSFORMER",
    "TRANSFORMER_IN_OBJECTS",
    "TRANSFORMER_OUT_OBJECTS",
    "TYPEDEF_AXIS",
    "TYPEDEF_BLOB",
    "TYPEDEF_CHARACTERISTIC",
    "TYPEDEF_MEASUREMENT",
    "TYPEDEF_STRUCTURE",
    "UNIT",
    "USER_RIGHTS",
    "VAR_ADDRESS",
    "VAR_CHARACTERISTIC",
    "VAR_CRITERION",
    "VAR_FORBIDDEN_COMB",
    "VARIANT_CODING",
    "VIRTUAL",
    "VIRTUAL_CHARACTERISTIC",
}

INTERFACE_DATA_BLOCK = "IF_DATA"


REFERENCE_KEYWORDS = {
    "REF_CHARACTERISTIC",
    "REF_MEASUREMENT",
    "DEF_CHARACTERISTIC",
    "IN_MEASUREMENT",
    "OUT_MEASUREMENT",
    "LOC_MEASUREMENT",
}

_REFERENCE_SENTINELS = frozenset({"NO_INPUT_QUANTITY", "NO_COMPU_METHOD"})

MAX_AUDIT_ISSUES_PER_KIND = 500
MAX_OVERLAP_PAIR_CHECKS = 200_000
_MAX_A2L_ADDRESS_SPACE = 1 << 64

_MEAS_WRITABLE_ACCESS = frozenset(
    {"READ_WRITE", "RW", "CALIBRATABLE", "CALIBRATION", "WRITE"}
)
_CHAR_READONLY_ACCESS = frozenset(
    {
        "READ_ONLY",
        "RO",
        "NO_CALIBRATION",
        "NOT_IN_MCD_SYSTEM",
        "OFFLINE_CALIBRATION",
    }
)
_DUPLICATE_DEF_SECTIONS = frozenset(
    {
        "RECORD_LAYOUT",
        "COMPU_METHOD",
        "COMPU_TAB",
        "COMPU_VTAB",
        "COMPU_VTAB_RANGE",
    }
)
_COMPU_TABLE_SECTIONS = frozenset({"COMPU_TAB", "COMPU_VTAB", "COMPU_VTAB_RANGE"})

_STRICT_HEX_RE = re.compile(r"0[xX][0-9A-Fa-f]{1,16}")
_STRICT_DEC_RE = re.compile(r"[0-9]{1,20}")
_SIGNED_INT_RE = re.compile(r"[+-]?(?:0[xX][0-9A-Fa-f]{1,16}|[0-9]{1,20})")
_WORD_SPLIT_RE = re.compile(r'"[^"\\]*(?:\\[\s\S][^"\\]*)*"|[^ \t\x0b\x0c\r\n]+')


MAC_DUPLICATE_ALIAS_CANDIDATE = "alias candidate"
MAC_DUPLICATE_BITFIELD_SHARING = "bitfield sharing"
MAC_DUPLICATE_SEGMENT_AMBIGUITY = "segment ambiguity"
MAC_DUPLICATE_HARD_CONFLICT = "hard conflict"
MAC_DUPLICATE_VALID_UNRESOLVED = "valid unresolved"


@dataclass(slots=True)
class MacDuplicateGroup:
    """
    Summary:
        Hold one duplicate-address MAC record group for downstream classification.

    Args:
        address (int): Shared ECU address for all records in the group.
        records (list[dict[str, Any]]): Parse-valid records participating in the group.
        names (list[str]): Non-empty symbol names collected from group records.
        unique_names (list[str]): Sorted unique symbol names for stable output.
        line_numbers (list[int]): Source line numbers for diagnostics when available.

    Returns:
        None: Dataclass container for duplicate grouping.

    Data Flow:
        - Grouping pass builds one instance per shared address.
        - Classification pass reads stable name/address/line fields.
        - Validation issue emission serializes fields into details metadata.

    Dependencies:
        Used by:
        - ``collect_mac_duplicate_address_groups``
        - ``classify_mac_duplicate_group``
        - ``validate_mac_records``
    """

    address: int
    records: list[dict[str, Any]]
    names: list[str]
    unique_names: list[str]
    line_numbers: list[int]


def collect_mac_duplicate_address_groups(records: list[dict[str, Any]]) -> list[MacDuplicateGroup]:
    """
    Summary:
        Collect parse-valid MAC records into groups that share the same integer address.

    Args:
        records (list[dict[str, Any]]): Parsed MAC records from ``parse_mac_file``.

    Returns:
        list[MacDuplicateGroup]: Duplicate-address groups with stable metadata fields.

    Data Flow:
        - Filter to parse-valid rows with integer ``address``.
        - Bucket records by address.
        - Keep only addresses with more than one record and derive names/line metadata.

    Dependencies:
        Used by:
        - ``validate_mac_records``
    """
    by_address: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        if not record.get("parse_ok"):
            continue
        address = record.get("address")
        if not isinstance(address, int):
            continue
        by_address[address].append(record)

    groups: list[MacDuplicateGroup] = []
    for address, address_records in by_address.items():
        if len(address_records) <= 1:
            continue
        names = [str(item.get("name") or "").strip() for item in address_records if str(item.get("name") or "").strip()]
        line_numbers = [
            line_number
            for line_number in (item.get("line_number") for item in address_records)
            if isinstance(line_number, int)
        ]
        groups.append(
            MacDuplicateGroup(
                address=address,
                records=address_records,
                names=names,
                unique_names=sorted(set(names), key=str.lower),
                line_numbers=sorted(set(line_numbers)),
            )
        )
    return groups


def _build_a2l_name_address_index(a2l_tags: Optional[list[dict[str, Any]]]) -> dict[str, set[int]]:
    """
    Summary:
        Build a lowercased A2L symbol-to-address set index for contradiction checks.

    Args:
        a2l_tags (Optional[list[dict[str, Any]]]): A2L tags supplied by cross validation flow.

    Returns:
        dict[str, set[int]]: Mapping of lowercased symbol name to integer address set.

    Data Flow:
        - Skip empty names and non-integer addresses.
        - Normalize names to lowercase.
        - Accumulate all addresses observed per name.

    Dependencies:
        Used by:
        - ``classify_mac_duplicate_group``
    """
    index: dict[str, set[int]] = defaultdict(set)
    for tag in a2l_tags or []:
        name = str(tag.get("name") or "").strip()
        address = tag.get("address")
        if not name or not isinstance(address, int):
            continue
        index[name.lower()].add(address)
    return index


def _looks_like_bitfield_sharing(names: list[str]) -> bool:
    """
    Summary:
        Infer likely bitfield alias intent from symbol naming patterns.

    Args:
        names (list[str]): Unique symbol names from a duplicate-address group.

    Returns:
        bool: True when names strongly suggest packed-bit or flag aliases.

    Data Flow:
        - Normalize names to lowercase.
        - Match simple bit/flag suffix and token patterns.
        - Return True when any name passes a bitfield hint rule.

    Dependencies:
        Used by:
        - ``classify_mac_duplicate_group``
    """
    for name in names:
        lowered = name.lower()
        if any(token in lowered for token in ("bit", "flag", "_b", ".b", "_mask", "mask")):
            return True
    return False


def classify_mac_duplicate_group(
    group: MacDuplicateGroup,
    *,
    a2l_tags: Optional[list[dict[str, Any]]] = None,
    overlapped_addresses: Optional[set[int]] = None,
    duplicate_name_conflicts: Optional[set[str]] = None,
) -> str:
    """
    Summary:
        Classify one duplicate-address MAC group into alias/ambiguity/conflict categories.

    Args:
        group (MacDuplicateGroup): Duplicate-address group to classify.
        a2l_tags (Optional[list[dict[str, Any]]]): A2L tags used for contradiction checks.
        overlapped_addresses (Optional[set[int]]): S19 overlap set used as ambiguity signal.
        duplicate_name_conflicts (Optional[set[str]]): Lowercased names that already conflict.

    Returns:
        str: One of ``alias candidate``, ``bitfield sharing``, ``segment ambiguity``,
        ``hard conflict``, or ``valid unresolved``.

    Data Flow:
        - Escalate to hard conflict when same-name contradictions are already present.
        - Escalate to hard conflict when A2L resolves group names away from group address.
        - Classify overlap-backed duplicates as segment ambiguity.
        - Classify name-hinted packed aliases as bitfield sharing.
        - Default to alias candidate for ambiguous duplicate addresses.

    Dependencies:
        Uses:
        - ``_build_a2l_name_address_index``
        - ``_looks_like_bitfield_sharing``
        Used by:
        - ``validate_mac_records``
    """
    lowered_names = {name.lower() for name in group.unique_names if name}
    if duplicate_name_conflicts and lowered_names.intersection(duplicate_name_conflicts):
        return MAC_DUPLICATE_HARD_CONFLICT

    a2l_index = _build_a2l_name_address_index(a2l_tags)
    if a2l_index:
        contradicting_names = []
        for lowered_name in lowered_names:
            known_addresses = a2l_index.get(lowered_name) or set()
            if known_addresses and group.address not in known_addresses:
                contradicting_names.append(lowered_name)
        if contradicting_names:
            return MAC_DUPLICATE_HARD_CONFLICT

    if overlapped_addresses and group.address in overlapped_addresses:
        return MAC_DUPLICATE_SEGMENT_AMBIGUITY
    if _looks_like_bitfield_sharing(group.unique_names):
        return MAC_DUPLICATE_BITFIELD_SHARING
    if not group.unique_names:
        return MAC_DUPLICATE_VALID_UNRESOLVED
    return MAC_DUPLICATE_ALIAS_CANDIDATE


def classification_to_severity(classification: str, alias_policy: str = "warn") -> ValidationSeverity:
    """
    Summary:
        Map MAC duplicate-address classification labels to report severities.

    Args:
        classification (str): Duplicate classification output from ``classify_mac_duplicate_group``.
        alias_policy (str): Legacy compatibility policy for unresolved alias handling.

    Returns:
        ValidationSeverity: Severity bucket for issue rendering/filtering.

    Data Flow:
        - Promote hard conflicts to errors.
        - Keep ambiguity classes as warnings by default.
        - Allow legacy ``allow`` policy to downgrade non-conflicts to info.
        - Fall back to info for unresolved-valid categories.

    Dependencies:
        Used by:
        - ``validate_mac_records``
    """
    if classification == MAC_DUPLICATE_HARD_CONFLICT:
        return ValidationSeverity.ERROR
    if classification in {
        MAC_DUPLICATE_ALIAS_CANDIDATE,
        MAC_DUPLICATE_BITFIELD_SHARING,
        MAC_DUPLICATE_SEGMENT_AMBIGUITY,
    }:
        if alias_policy == "allow":
            return ValidationSeverity.INFO
        return ValidationSeverity.WARNING
    return ValidationSeverity.INFO


def validate_mac_records(
    records: list[dict],
    alias_policy: str = "warn",
    a2l_tags: Optional[list[dict[str, Any]]] = None,
    overlapped_addresses: Optional[set[int]] = None,
) -> list[ValidationIssue]:
    """
    Summary:
        Validate parsed MAC records for format integrity and duplicate/alias semantic constraints.

    Args:
        records (list[dict]): Parsed MAC records from ``parse_mac_file``.
        alias_policy (str): Legacy alias behavior flag (``allow``, ``warn``, ``error``).
        a2l_tags (Optional[list[dict[str, Any]]]): Optional A2L tags for contradiction checks.
        overlapped_addresses (Optional[set[int]]): Optional overlapped S19 addresses for ambiguity.

    Returns:
        list[ValidationIssue]: MAC-domain validation findings.

    Data Flow:
        - Validate required ``name`` and integer ``address`` for parse-valid records.
        - Detect duplicate symbol-name contradictions.
        - Group duplicate addresses, classify each group, and map classification to severity.

    Dependencies:
        Used by:
        - Cross-artifact validation engine
        - MAC-focused tests
    """

    issues: list[ValidationIssue] = []
    by_name: dict[str, list[dict]] = defaultdict(list)
    duplicate_name_conflicts: set[str] = set()

    for record in records:
        line_number = record.get("line_number")
        if not record.get("parse_ok"):
            issues.append(
                ValidationIssue(
                    code="MAC_PARSE_ERROR",
                    severity=ValidationSeverity.ERROR,
                    message=str(record.get("parse_error") or "parse error"),
                    artifact="mac",
                    line_number=line_number if isinstance(line_number, int) else None,
                )
            )
            continue
        name = str(record.get("name") or "").strip()
        address = record.get("address")
        if not name:
            issues.append(
                ValidationIssue(
                    code="MAC_EMPTY_NAME",
                    severity=ValidationSeverity.ERROR,
                    message="MAC entry has empty tag name.",
                    artifact="mac",
                    line_number=line_number if isinstance(line_number, int) else None,
                )
            )
        if not isinstance(address, int):
            issues.append(
                ValidationIssue(
                    code="MAC_INVALID_ADDRESS",
                    severity=ValidationSeverity.ERROR,
                    message="MAC entry has invalid or missing hexadecimal address.",
                    artifact="mac",
                    symbol=name or None,
                    line_number=line_number if isinstance(line_number, int) else None,
                )
            )
            continue
        by_name[name.lower()].append(record)

    for lowered_name, name_records in by_name.items():
        if len(name_records) <= 1:
            continue
        duplicate_name_conflicts.add(lowered_name)
        issues.append(
            ValidationIssue(
                code="MAC_DUPLICATE_NAME",
                severity=ValidationSeverity.ERROR,
                message=f"MAC symbol '{lowered_name}' is defined multiple times.",
                artifact="mac",
                symbol=name_records[0].get("name"),
            )
        )

    for group in collect_mac_duplicate_address_groups(records):
        classification = classify_mac_duplicate_group(
            group,
            a2l_tags=a2l_tags,
            overlapped_addresses=overlapped_addresses,
            duplicate_name_conflicts=duplicate_name_conflicts,
        )
        duplicate_severity = classification_to_severity(classification, alias_policy=alias_policy)
        names_display = ", ".join(group.unique_names) if group.unique_names else "(unknown symbols)"
        issues.append(
            ValidationIssue(
                code="MAC_DUPLICATE_ADDRESS",
                severity=duplicate_severity,
                message=(
                    f"Address 0x{group.address:08X} has duplicate MAC symbols "
                    f"({classification}): {names_display}."
                ),
                artifact="mac",
                address=group.address,
                details={
                    "classification": classification,
                    "group_size": str(len(group.records)),
                    "group_names": ",".join(group.unique_names),
                    "group_lines": ",".join(str(value) for value in group.line_numbers),
                    "resolution_state": (
                        "resolved" if duplicate_severity != ValidationSeverity.INFO else "unresolved"
                    ),
                    "alias_policy": alias_policy,
                },
            )
        )
    return issues


def _is_valid_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _fmt_addr(addr: int) -> str:
    if 0 <= addr <= 0xFFFFFFFF:
        return f"0x{addr:08X}"
    return f"0x{addr:X}"


def _fmt_span(start: int, end: int) -> str:
    return f"[{_fmt_addr(start)}..{_fmt_addr(end)})"


def _fmt_mask(mask: int) -> str:
    if 0 <= mask <= 0xFFFF:
        return f"0x{mask:04X}"
    return f"0x{mask:X}"


def _get_mod_idx(obj: dict[str, Any]) -> int:
    val = obj.get("module_index", -1)
    return int(val) if _is_valid_int(val) else -1


def _get_addr_ext(obj: dict[str, Any]) -> int:
    val = obj.get("address_extension", 0)
    return int(val) if _is_valid_int(val) else 0


def _strip_outer_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == '"' and token[-1] == '"':
        return token[1:-1]
    return token


def _parse_signed_int(word: str) -> Optional[int]:
    if not _SIGNED_INT_RE.fullmatch(word):
        return None
    if word.startswith(("0x", "0X", "+0x", "+0X", "-0x", "-0X")):
        return int(word, 16)
    return int(word, 10)


def _strip_a2l_comments_local(text: str) -> str:
    if "/*" not in text and "//" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        c = text[i]
        if in_string:
            out.append(c)
            if c == '"':
                k = i - 1
                bs = 0
                while k >= 0 and text[k] == "\\":
                    bs += 1
                    k -= 1
                if bs % 2 == 0:
                    in_string = False
            i += 1
            continue
        if c == '"':
            in_string = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            out.append(" ")
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i = i + 2 if i + 1 < n else n
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            out.append(" ")
            i += 2
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _tokenize_a2l_texts(texts: list[str]) -> list[tuple[str, bool]]:
    joined = "\n".join(t for t in texts if t)
    if not joined:
        return []
    cleaned = _strip_a2l_comments_local(joined)
    tokens: list[tuple[str, bool]] = []
    if '"' not in cleaned:
        for word in cleaned.split():
            tokens.append((word, False))
        return tokens
    for match in _WORD_SPLIT_RE.finditer(cleaned):
        word = match.group(0)
        if word.startswith('"'):
            tokens.append((_strip_outer_quotes(word), True))
        else:
            tokens.append((word, False))
    return tokens


def _first_section_token(section: dict[str, Any]) -> str:
    meta = str(section.get("meta") or "").strip()
    if meta and "/*" not in meta and "//" not in meta:
        toks = _tokenize_a2l_texts([meta])
        if toks:
            return toks[0][0].strip()
    texts: list[str] = []
    if meta:
        texts.append(meta)
    for raw in section.get("lines") or ():
        s = str(raw or "")
        if s.strip():
            texts.append(s)
    if texts:
        toks = _tokenize_a2l_texts(texts)
        if toks:
            return toks[0][0].strip()
    return ""


def _parse_limit_float(raw: Any) -> Optional[float]:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        try:
            val = float(raw)
        except OverflowError:
            return None
        return val if math.isfinite(val) else None
    s = str(raw).strip()
    if not s or len(s) > 64:
        return None
    try:
        if s.startswith(("0x", "0X", "-0x", "-0X", "+0x", "+0X")):
            val = float(int(s, 16))
        else:
            val = float(s)
    except (ValueError, OverflowError):
        return None
    return val if math.isfinite(val) else None


def _is_writable(sym: dict[str, Any]) -> bool:
    sec = str(sym.get("section") or "").strip().upper()
    acc = str(sym.get("access") or "").strip().upper()
    if sec == "MEASUREMENT":
        return acc in _MEAS_WRITABLE_ACCESS
    return acc not in _CHAR_READONLY_ACCESS


def _parse_bit_mask(sym: dict[str, Any]) -> tuple[bool, Optional[int]]:
    """Parse BIT_MASK from ``bit_mask`` or ``bit_org`` without octal/bool pitfalls.

    Returns ``(declared, positive_int_or_None)``. When ``declared`` is True and
    the value is ``None``, the mask was malformed/non-positive and callers must
    fail closed to the full unmasked span.
    """
    raw = sym.get("bit_mask")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        raw = sym.get("bit_org")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return (False, None)
    if isinstance(raw, bool):
        return (True, None)
    if isinstance(raw, int):
        return (True, int(raw) if raw > 0 else None)
    if isinstance(raw, str):
        s = raw.strip()
        if _STRICT_HEX_RE.fullmatch(s):
            val = int(s[2:], 16)
            return (True, val if val > 0 else None)
        if _STRICT_DEC_RE.fullmatch(s):
            val = int(s, 10)
            return (True, val if val > 0 else None)
        return (True, None)
    return (True, None)


def _resolve_endian(sym: dict[str, Any]) -> str:
    return str(
        sym.get("asam_byte_order")
        or sym.get("effective_byte_order")
        or sym.get("endian")
        or ""
    ).strip()


# code-wire: _bitmask_byte_bits
def _bitmask_byte_bits(
    address: int,
    byte_length: int,
    endian: str,
    bit_mask: int,
) -> Optional[dict[int, int]]:
    """Map positive scalar BIT_MASK bits onto ECU byte addresses across all 4 ASAP2 1.7 byte orders.

    Returns ``None`` (fail-safe full unmasked span) on bool arguments,
    non-positive or >8 byte containers, non-positive or overflowing masks,
    odd word-swapped sizes > 1, or unknown byte orders.
    """
    if (
        not _is_valid_int(address)
        or not _is_valid_int(byte_length)
        or not _is_valid_int(bit_mask)
        or byte_length <= 0
        or byte_length > 8
        or bit_mask <= 0
        or bit_mask.bit_length() > 8 * byte_length
    ):
        return None

    norm_endian = endian.strip().upper() if isinstance(endian, str) and endian else ""
    if norm_endian in ("", "LITTLE", "MSB_LAST", "LITTLE_ENDIAN"):
        mode = 0
    elif norm_endian in ("BIG", "MSB_FIRST", "BIG_ENDIAN"):
        mode = 1
    elif norm_endian == "MSB_FIRST_MSW_LAST":
        if byte_length > 1 and byte_length % 2 != 0:
            return None
        mode = 2
    elif norm_endian == "MSB_LAST_MSW_FIRST":
        if byte_length > 1 and byte_length % 2 != 0:
            return None
        mode = 3
    else:
        return None

    byte_bits: dict[int, int] = {}
    for v in range(byte_length):
        byte_val = (bit_mask >> (8 * v)) & 0xFF
        if byte_val == 0:
            continue
        if mode == 0:
            mem_off = v
        elif mode == 1:
            mem_off = byte_length - 1 - v
        elif mode == 2:
            mem_off = 0 if byte_length == 1 else (v ^ 1)
        else:
            mem_off = 0 if byte_length == 1 else ((byte_length - 1 - v) ^ 1)
        byte_bits[address + mem_off] = byte_val

    return byte_bits if byte_bits else None


def _symbol_span_length(sym: dict[str, Any]) -> Optional[int]:
    if sym.get("size_unknown") is True:
        return None
    asam_len = sym.get("asam_length")
    if _is_valid_int(asam_len) and asam_len > 0:
        return int(asam_len)
    raw_len = sym.get("length")
    if _is_valid_int(raw_len) and raw_len > 0:
        return int(raw_len)
    if "asam_length" in sym and asam_len is None:
        return None
    if "length" in sym and (raw_len is None or (_is_valid_int(raw_len) and raw_len <= 0)):
        return None
    return 1


def _has_invalid_address(sym: dict[str, Any]) -> bool:
    raw_addr = sym.get("address")
    eff_addr = sym.get("effective_address")
    raw_addr_bad = raw_addr is not None and (
        not _is_valid_int(raw_addr)
        or raw_addr < 0
        or raw_addr >= _MAX_A2L_ADDRESS_SPACE
    )
    eff_addr_bad = eff_addr is not None and (
        not _is_valid_int(eff_addr)
        or eff_addr < 0
        or eff_addr >= _MAX_A2L_ADDRESS_SPACE
    )
    return raw_addr_bad or eff_addr_bad


def _span_bounds(sym: dict[str, Any]) -> Optional[tuple[int, int]]:
    if _has_invalid_address(sym):
        return None
    start_raw = sym.get("start")
    if _is_valid_int(start_raw):
        start = int(start_raw)
    else:
        eff_raw = sym.get("effective_address")
        if _is_valid_int(eff_raw):
            start = int(eff_raw)
        else:
            addr_raw = sym.get("address")
            if _is_valid_int(addr_raw):
                start = int(addr_raw)
            else:
                return None

    if start < 0 or start >= _MAX_A2L_ADDRESS_SPACE:
        return None

    end_raw = sym.get("end")
    if _is_valid_int(end_raw):
        end = int(end_raw)
    else:
        length = _symbol_span_length(sym)
        if length is None:
            return None
        end = min(_MAX_A2L_ADDRESS_SPACE, start + length)

    if end <= start:
        return None
    return start, end


def _declared_length(sym: dict[str, Any], start: int, end: int) -> Optional[int]:
    if sym.get("size_unknown") is True:
        return None
    asam_len = sym.get("asam_length")
    if _is_valid_int(asam_len) and asam_len > 0:
        return int(asam_len)
    if "length" in sym:
        raw_len = sym["length"]
        if _is_valid_int(raw_len) and raw_len > 0:
            return int(raw_len)
        return None
    return end - start


def _is_struct_subview_link(parent_link: str, child_link: str) -> bool:
    if not parent_link or not child_link:
        return False
    if parent_link == child_link:
        return True
    return child_link.startswith((parent_link + ".", parent_link + "["))


def _extract_axis_refs(sym: dict[str, Any]) -> frozenset[str]:
    refs: list[str] = []
    for key in ("axis_pts_refs", "axis_refs"):
        raw = sym.get(key)
        if raw:
            for item in raw:
                text = str(item or "").strip()
                if text:
                    refs.append(text)
    return frozenset(refs) if refs else frozenset()


def _parse_link_offset(raw: Any) -> int:
    if _is_valid_int(raw):
        return int(raw)
    if isinstance(raw, str):
        parsed = _parse_signed_int(raw.strip())
        if parsed is not None:
            return parsed
    return 0


# code-wire: _classify_overlap_pair
def _classify_overlap_pair(
    a: dict[str, Any],
    b: dict[str, Any],
    seg_name: str,
) -> Optional[tuple[ValidationSeverity, str, str]]:
    """Classify two same-scope overlapping symbols under the 8-case 4-tier A2L policy.

    Returns ``None`` for same-name duplicates, non-overlapping spans, or
    disjoint ``BIT_MASK`` footprints; otherwise ``(severity, code, message)``.
    """
    a_name = str(a.get("name") or "").strip()
    b_name = str(b.get("name") or "").strip()
    a_mod = _get_mod_idx(a)
    b_mod = _get_mod_idx(b)

    if a_name and a_name == b_name and a_mod == b_mod:
        return None

    a_bounds = _span_bounds(a)
    b_bounds = _span_bounds(b)
    if a_bounds is None or b_bounds is None:
        return None
    a_start, a_end = a_bounds
    b_start, b_end = b_bounds
    if a_end <= b_start or b_end <= a_start:
        return None

    overlap_bytes = min(a_end, b_end) - max(a_start, b_start)
    overlap_label = f"{overlap_bytes} byte" if overlap_bytes == 1 else f"{overlap_bytes} bytes"
    seg_label = (
        str(seg_name or a.get("seg_name") or "").strip() or "(unmapped)"
    )
    a_rw = _is_writable(a)
    b_rw = _is_writable(b)

    # Evaluate BIT_MASK footprints (fail closed to full unmasked span on None).
    _a_decl, a_bm = _parse_bit_mask(a)
    _b_decl, b_bm = _parse_bit_mask(b)
    a_bits: Optional[dict[int, int]] = None
    b_bits: Optional[dict[int, int]] = None

    if a_bm is not None:
        a_decl_len = _declared_length(a, a_start, a_end)
        if a_decl_len is not None:
            a_bits = _bitmask_byte_bits(a_start, a_decl_len, _resolve_endian(a), a_bm)
    if b_bm is not None:
        b_decl_len = _declared_length(b, b_start, b_end)
        if b_decl_len is not None:
            b_bits = _bitmask_byte_bits(b_start, b_decl_len, _resolve_endian(b), b_bm)

    # Case 1: Both masked.
    if a_bits is not None and b_bits is not None:
        shared = any(
            (a_bits[addr] & b_bits[addr]) != 0 for addr in a_bits if addr in b_bits
        )
        if not shared:
            return None
        assert a_bm is not None and b_bm is not None
        if a_rw and b_rw:
            return (
                ValidationSeverity.WARNING,
                "A2L_OVERLAP_BITFIELD_RW",
                (
                    f"Writable '{a_name}' {_fmt_span(a_start, a_end)} "
                    f"(BIT_MASK {_fmt_mask(a_bm)}) shares bits with writable "
                    f"'{b_name}' {_fmt_span(b_start, b_end)} "
                    f"(BIT_MASK {_fmt_mask(b_bm)}) ({overlap_label}) in {seg_label}."
                ),
            )
        return (
            ValidationSeverity.INFO,
            "A2L_BITFIELD_VIEW",
            (
                f"Bitfield '{a_name}' {_fmt_span(a_start, a_end)} "
                f"(BIT_MASK {_fmt_mask(a_bm)}) shares read-safe bits with "
                f"'{b_name}' {_fmt_span(b_start, b_end)} "
                f"(BIT_MASK {_fmt_mask(b_bm)}) ({overlap_label}) in {seg_label}."
            ),
        )

    # Case 2: One masked, one unmasked.
    if (a_bits is not None) ^ (b_bits is not None):
        if a_bits is not None:
            m_name, m_start, m_end, m_bits, m_bm = a_name, a_start, a_end, a_bits, a_bm
            u_name, u_start, u_end = b_name, b_start, b_end
        else:
            assert b_bits is not None
            m_name, m_start, m_end, m_bits, m_bm = b_name, b_start, b_end, b_bits, b_bm
            u_name, u_start, u_end = a_name, a_start, a_end

        if not any(u_start <= addr < u_end for addr in m_bits):
            return None

        if u_start <= m_start and m_end <= u_end:
            assert m_bm is not None
            if a_rw and b_rw:
                return (
                    ValidationSeverity.WARNING,
                    "A2L_OVERLAP_BITFIELD_RW",
                    (
                        f"Writable '{m_name}' {_fmt_span(m_start, m_end)} "
                        f"(BIT_MASK {_fmt_mask(m_bm)}) shares bits with writable "
                        f"'{u_name}' {_fmt_span(u_start, u_end)} "
                        f"({overlap_label}) in {seg_label}."
                    ),
                )
            return (
                ValidationSeverity.INFO,
                "A2L_BITFIELD_VIEW",
                (
                    f"Bitfield '{m_name}' {_fmt_span(m_start, m_end)} "
                    f"(BIT_MASK {_fmt_mask(m_bm)}) views bits inside "
                    f"'{u_name}' {_fmt_span(u_start, u_end)} "
                    f"({overlap_label}) in {seg_label}."
                ),
            )
        # Non-enclosed masked + unmasked sharing bits falls through to Case 4.

    a_sec = str(a.get("section") or "").strip().upper()
    b_sec = str(b.get("section") or "").strip().upper()
    a_link = str(a.get("symbol_link") or "").strip()
    b_link = str(b.get("symbol_link") or "").strip()
    a_off = _parse_link_offset(a.get("symbol_link_offset"))
    b_off = _parse_link_offset(b.get("symbol_link_offset"))
    a_axis_refs = _extract_axis_refs(a)
    b_axis_refs = _extract_axis_refs(b)

    # Case 3: Exact span.
    if a_start == b_start and a_end == b_end:
        if a_link and a_link == b_link and a_off == b_off:
            return (
                ValidationSeverity.INFO,
                "A2L_OVERLAP_ALIAS",
                (
                    f"Symbol '{a_name}' {_fmt_span(a_start, a_end)} aliases "
                    f"'{b_name}' {_fmt_span(b_start, b_end)} via SYMBOL_LINK "
                    f"'{a_link}' ({overlap_label}) in {seg_label}."
                ),
            )
        if (b_name and b_name in a_axis_refs) or (a_name and a_name in b_axis_refs):
            p_name, c_name = (
                (a_name, b_name)
                if (b_name and b_name in a_axis_refs)
                else (b_name, a_name)
            )
            return (
                ValidationSeverity.INFO,
                "A2L_SUBVIEW",
                (
                    f"Subview '{c_name}' {_fmt_span(a_start, a_end)} matches "
                    f"referenced parent '{p_name}' {_fmt_span(b_start, b_end)} "
                    f"({overlap_label}) in {seg_label}."
                ),
            )
        if not a_rw and not b_rw:
            return (
                ValidationSeverity.INFO,
                "A2L_OVERLAP_ALIAS",
                (
                    f"Read-only '{a_name}' {_fmt_span(a_start, a_end)} aliases "
                    f"'{b_name}' {_fmt_span(b_start, b_end)} ({overlap_label}) in {seg_label}."
                ),
            )
        is_cal_meas_mirror = (
            (
                a_sec in ("CHARACTERISTIC", "AXIS_PTS")
                and b_sec == "MEASUREMENT"
                and not b_rw
            )
            or (
                b_sec in ("CHARACTERISTIC", "AXIS_PTS")
                and a_sec == "MEASUREMENT"
                and not a_rw
            )
        )
        if is_cal_meas_mirror:
            return (
                ValidationSeverity.INFO,
                "A2L_OVERLAP_ALIAS",
                (
                    f"Symbol '{a_name}' {_fmt_span(a_start, a_end)} mirrors "
                    f"'{b_name}' {_fmt_span(b_start, b_end)} ({overlap_label}) in {seg_label}."
                ),
            )
        return (
            ValidationSeverity.WARNING,
            "A2L_OVERLAP_CAL_EXACT",
            (
                f"Symbol '{a_name}' {_fmt_span(a_start, a_end)} collides exactly "
                f"with '{b_name}' {_fmt_span(b_start, b_end)} ({overlap_label}) in {seg_label}."
            ),
        )

    # Case 4: Non-exact span (or non-enclosed masked + unmasked fallback).
    if a_start <= b_start and b_end <= a_end:
        if (b_name and b_name in a_axis_refs) or (a_name and a_name in b_axis_refs):
            return (
                ValidationSeverity.INFO,
                "A2L_SUBVIEW",
                (
                    f"Subview '{b_name}' {_fmt_span(b_start, b_end)} lies inside "
                    f"referenced parent '{a_name}' {_fmt_span(a_start, a_end)} "
                    f"({overlap_label}) in {seg_label}."
                ),
            )
        if _is_struct_subview_link(a_link, b_link):
            return (
                ValidationSeverity.INFO,
                "A2L_SUBVIEW",
                (
                    f"Subview '{b_name}' {_fmt_span(b_start, b_end)} lies inside "
                    f"'{a_name}' {_fmt_span(a_start, a_end)} via SYMBOL_LINK "
                    f"'{a_link}' ({overlap_label}) in {seg_label}."
                ),
            )
    elif b_start <= a_start and a_end <= b_end:
        if (a_name and a_name in b_axis_refs) or (b_name and b_name in a_axis_refs):
            return (
                ValidationSeverity.INFO,
                "A2L_SUBVIEW",
                (
                    f"Subview '{a_name}' {_fmt_span(a_start, a_end)} lies inside "
                    f"referenced parent '{b_name}' {_fmt_span(b_start, b_end)} "
                    f"({overlap_label}) in {seg_label}."
                ),
            )
        if _is_struct_subview_link(b_link, a_link):
            return (
                ValidationSeverity.INFO,
                "A2L_SUBVIEW",
                (
                    f"Subview '{a_name}' {_fmt_span(a_start, a_end)} lies inside "
                    f"'{b_name}' {_fmt_span(b_start, b_end)} via SYMBOL_LINK "
                    f"'{b_link}' ({overlap_label}) in {seg_label}."
                ),
            )

    if not a_rw and not b_rw:
        return (
            ValidationSeverity.WARNING,
            "A2L_OVERLAP_PARTIAL_MEAS",
            (
                f"Read-only '{a_name}' {_fmt_span(a_start, a_end)} "
                f"partially overlaps '{b_name}' {_fmt_span(b_start, b_end)} "
                f"by {overlap_label} in {seg_label}."
            ),
        )

    return (
        ValidationSeverity.ERROR,
        "A2L_OVERLAP_CONFLICT",
        (
            f"Symbol '{a_name}' {_fmt_span(a_start, a_end)} partially overlaps "
            f"'{b_name}' {_fmt_span(b_start, b_end)} by {overlap_label} in {seg_label}."
        ),
    )


def _record_raw_stat(
    stats_out: Optional[dict[str, Any]],
    severity: ValidationSeverity,
    code: str,
) -> None:
    """Increment exact untruncated raw counters when caller requests audit stats."""
    if stats_out is None:
        return
    raw_by_sev = stats_out.setdefault("raw_counts_by_severity", {})
    sev_key = severity.value.upper()
    raw_by_sev[sev_key] = int(raw_by_sev.get(sev_key, 0)) + 1
    raw_by_code = stats_out.setdefault("raw_counts_by_code", {})
    raw_by_code[code] = int(raw_by_code.get(code, 0)) + 1


# code-wire: _check_a2l_overlaps
def _check_a2l_overlaps(
    symbols: list[dict[str, Any]],
    seg_name_by_sym: dict[int, str],
    *,
    stats_out: Optional[dict[str, Any]] = None,
) -> list[ValidationIssue]:
    """Run deterministic O(N log N) sweep-line overlap detection partitioned by
    ``(module_index, address_extension)`` with independent per-severity caps
    so lower-address INFO/WARNING overlaps never starve ERROR conflicts."""
    partitions: dict[tuple[int, int], list[tuple[int, int, str, str, int, dict[str, Any]]]] = defaultdict(list)
    seen_per_partition: dict[tuple[int, int], set[tuple[str, int, int, tuple[bool, Optional[int]]]]] = defaultdict(set)

    for sym_idx, sym in enumerate(symbols):
        if sym.get("virtual") is True or sym.get("size_unknown") is True:
            continue
        if _has_invalid_address(sym):
            continue
        bounds = _span_bounds(sym)
        if bounds is None:
            continue
        start, end = bounds
        if start == 0:
            continue
        mod_idx = _get_mod_idx(sym)
        addr_ext = _get_addr_ext(sym)
        part_key = (mod_idx, addr_ext)
        name = str(sym.get("name") or "").strip()
        sec = str(sym.get("section") or "").strip().upper()
        mask_key = _parse_bit_mask(sym)
        dedup_key = (name, start, end, mask_key)
        if dedup_key in seen_per_partition[part_key]:
            continue
        seen_per_partition[part_key].add(dedup_key)
        partitions[part_key].append((start, end, name, sec, sym_idx, sym))

    err_issues: list[ValidationIssue] = []
    warn_issues: list[ValidationIssue] = []
    info_issues: list[ValidationIssue] = []
    pair_checks = 0
    pair_cap_hit = False

    for part_key in sorted(partitions):
        if pair_checks >= MAX_OVERLAP_PAIR_CHECKS:
            pair_cap_hit = True
            break
        mod_idx, addr_ext = part_key
        items = partitions[part_key]
        if len(items) < 2:
            continue
        items.sort(key=lambda item: (item[0], item[1], item[2], item[3], item[4]))

        # Heap entries: (end, sort_idx, sym, sym_idx, start) — sort_idx breaks all ties so dicts are never compared.
        active: list[tuple[int, int, dict[str, Any], int, int]] = []
        for sort_idx, (cur_start, cur_end, cur_name, _cur_sec, cur_sym_idx, cur_sym) in enumerate(items):
            while active and active[0][0] <= cur_start:
                heapq.heappop(active)

            for peer_end, _peer_sort_idx, peer_sym, peer_sym_idx, peer_start in active:
                if pair_checks >= MAX_OVERLAP_PAIR_CHECKS:
                    pair_cap_hit = True
                    break
                pair_checks += 1
                seg_name = (
                    seg_name_by_sym.get(peer_sym_idx)
                    or seg_name_by_sym.get(cur_sym_idx)
                    or "(unmapped)"
                )
                classified = _classify_overlap_pair(peer_sym, cur_sym, seg_name)
                if classified is None:
                    continue
                severity, code, message = classified
                _record_raw_stat(stats_out, severity, code)

                if severity == ValidationSeverity.ERROR:
                    bucket = err_issues
                elif severity == ValidationSeverity.WARNING:
                    bucket = warn_issues
                else:
                    bucket = info_issues

                if len(bucket) >= MAX_AUDIT_ISSUES_PER_KIND:
                    continue

                peer_name = str(peer_sym.get("name") or "").strip() or None
                peer_line = peer_sym.get("start_line")
                ov_bytes = max(0, min(peer_end, cur_end) - max(peer_start, cur_start))
                gap_bytes = max(0, cur_start - peer_start)
                bucket.append(
                    ValidationIssue(
                        code=code,
                        severity=severity,
                        message=message,
                        artifact="a2l",
                        symbol=peer_name,
                        address=cur_start,
                        line_number=peer_line if _is_valid_int(peer_line) else None,
                        details={
                            "peer_symbol": cur_name,
                            "segment": seg_name,
                            "module_index": str(mod_idx),
                            "address_extension": str(addr_ext),
                            "a_start": _fmt_addr(peer_start),
                            "a_end": _fmt_addr(peer_end),
                            "b_start": _fmt_addr(cur_start),
                            "b_end": _fmt_addr(cur_end),
                            "overlap_bytes": str(ov_bytes),
                            "gap_bytes": str(gap_bytes),
                        },
                    )
                )

            if pair_cap_hit:
                break
            heapq.heappush(active, (cur_end, sort_idx, cur_sym, cur_sym_idx, cur_start))

    if stats_out is not None:
        stats_out["pair_checks"] = pair_checks
        if pair_cap_hit:
            stats_out["pair_cap_hit"] = True
    return [*err_issues, *warn_issues, *info_issues]


def _extract_segments_from_sections(sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Self-contained MEMORY_SEGMENT / MEMORY_LAYOUT fallback parser (zero tui import)."""
    out: list[dict[str, Any]] = []
    module_counter = 0

    def _scan_offset_and_ext(
        words: list[tuple[str, bool]], start_idx: int
    ) -> tuple[Optional[int], int]:
        offset: Optional[int] = None
        idx = start_idx
        off_count = 0
        n = len(words)
        while idx < n and off_count < 5:
            tok, quoted = words[idx]
            if quoted:
                break
            val = _parse_signed_int(tok)
            if val is None:
                break
            if offset is None:
                offset = val
            idx += 1
            off_count += 1
        addr_ext = 0
        while idx < n:
            tok, quoted = words[idx]
            if (
                not quoted
                and tok in ("ECU_ADDRESS_EXTENSION", "ADDRESS_EXTENSION")
                and idx + 1 < n
                and not words[idx + 1][1]
            ):
                ext_val = _parse_signed_int(words[idx + 1][0])
                if ext_val is not None:
                    addr_ext = ext_val
                idx += 2
                continue
            idx += 1
        return offset, addr_ext

    def walk(nodes: list[dict[str, Any]], mod_idx: int, inside_if_data: bool) -> None:
        nonlocal module_counter
        for sec in nodes:
            sname = str(sec.get("name") or "").strip().upper()
            if inside_if_data or sname == INTERFACE_DATA_BLOCK:
                continue
            cur_mod_idx = mod_idx
            if sname == "MODULE":
                cur_mod_idx = module_counter
                module_counter += 1
                walk(sec.get("children") or [], cur_mod_idx, False)
                continue
            if sname == "MEMORY_SEGMENT":
                words = _tokenize_a2l_texts(
                    [str(sec.get("meta") or ""), *(str(l or "") for l in (sec.get("lines") or ()))]
                )
                entry: dict[str, Any] = {
                    "block_name": words[0][0] if (words and words[0][0]) else None,
                    "base": None,
                    "size": None,
                    "offset": None,
                    "module_index": cur_mod_idx,
                    "address_extension": 0,
                    "start_line": sec.get("start_line"),
                    "source_section": "MEMORY_SEGMENT",
                }
                if words:
                    k = None
                    for idx in range(1, len(words)):
                        text, quoted = words[idx]
                        if not quoted and text and text[0] in "0123456789+-":
                            k = idx
                            break
                    if k is not None:
                        base = _parse_signed_int(words[k][0])
                        size = (
                            _parse_signed_int(words[k + 1][0])
                            if k + 1 < len(words) and not words[k + 1][1]
                            else None
                        )
                        if (
                            base is not None
                            and size is not None
                            and base >= 0
                            and size > 0
                            and base + size <= _MAX_A2L_ADDRESS_SPACE
                        ):
                            entry["base"] = base
                            entry["size"] = size
                            off_val, ext_val = _scan_offset_and_ext(words, k + 2)
                            entry["offset"] = off_val
                            entry["address_extension"] = ext_val
                out.append(entry)
            elif sname == "MEMORY_LAYOUT":
                words = _tokenize_a2l_texts(
                    [str(sec.get("meta") or ""), *(str(l or "") for l in (sec.get("lines") or ()))]
                )
                entry = {
                    "block_name": words[0][0] if (words and words[0][0]) else None,
                    "base": None,
                    "size": None,
                    "offset": None,
                    "module_index": cur_mod_idx,
                    "address_extension": 0,
                    "start_line": sec.get("start_line"),
                    "source_section": "MEMORY_LAYOUT",
                }
                if len(words) >= 3 and not words[1][1] and not words[2][1]:
                    base = _parse_signed_int(words[1][0])
                    size = _parse_signed_int(words[2][0])
                    if (
                        base is not None
                        and size is not None
                        and base >= 0
                        and size > 0
                        and base + size <= _MAX_A2L_ADDRESS_SPACE
                    ):
                        prg_type = words[0][0]
                        entry["base"] = base
                        entry["size"] = size
                        entry["block_name"] = (
                            f"{prg_type}_0x{base:X}" if prg_type else f"0x{base:X}"
                        )
                        off_val, ext_val = _scan_offset_and_ext(words, 3)
                        entry["offset"] = off_val
                        entry["address_extension"] = ext_val
                out.append(entry)
            walk(sec.get("children") or [], cur_mod_idx, False)

    walk(sections, -1, False)
    return out


# code-wire: _check_a2l_segments_and_metadata
def _check_a2l_segments_and_metadata(
    a2l_data: dict,
    symbols: list[dict[str, Any]],
    sections: list[dict],
    *,
    stats_out: Optional[dict[str, Any]] = None,
) -> tuple[list[ValidationIssue], dict[int, str]]:
    """Validate per-module memory segments, unknown sizes, unresolved includes,
    inverted limits, and per-module duplicate definitions."""
    issues: list[ValidationIssue] = []
    seg_name_by_sym: dict[int, str] = {}

    if_data_seg_lines: set[int] = set()
    if sections:
        def _collect_if_data_seg_lines(nodes: list[dict[str, Any]], in_if_data: bool) -> None:
            for node in nodes:
                sname = str(node.get("name") or "").strip().upper()
                now_if_data = in_if_data or sname == INTERFACE_DATA_BLOCK
                if in_if_data and sname in ("MEMORY_SEGMENT", "MEMORY_LAYOUT"):
                    ln = node.get("start_line")
                    if _is_valid_int(ln):
                        if_data_seg_lines.add(int(ln))
                _collect_if_data_seg_lines(node.get("children") or [], now_if_data)

        _collect_if_data_seg_lines(sections, False)

    if (
        isinstance(a2l_data, dict)
        and "memory_segments" in a2l_data
        and a2l_data["memory_segments"] is not None
    ):
        raw_segments = [
            seg
            for seg in a2l_data["memory_segments"]
            if not (
                isinstance(seg, dict)
                and _is_valid_int(seg.get("start_line"))
                and int(seg["start_line"]) in if_data_seg_lines
            )
        ]
    else:
        raw_segments = _extract_segments_from_sections(sections)

    valid_segs_by_scope: dict[tuple[int, int], list[dict[str, Any]]] = defaultdict(list)
    modules_with_segments: set[int] = set()

    for seg in raw_segments:
        if not isinstance(seg, dict):
            continue
        base = seg.get("base")
        size = seg.get("size")
        if (
            not _is_valid_int(base)
            or not _is_valid_int(size)
            or base < 0
            or size <= 0
            or base + size > _MAX_A2L_ADDRESS_SPACE
        ):
            continue
        mod_idx = _get_mod_idx(seg)
        addr_ext = _get_addr_ext(seg)
        raw_off = seg.get("offset")
        offset = int(raw_off) if _is_valid_int(raw_off) else None
        raw_line = seg.get("start_line")
        seg_name = str(seg.get("block_name") or "").strip() or f"0x{base:X}"
        valid_segs_by_scope[(mod_idx, addr_ext)].append(
            {
                "name": seg_name,
                "base": int(base),
                "end": int(base) + int(size),
                "offset": offset,
                "module_index": mod_idx,
                "address_extension": addr_ext,
                "start_line": int(raw_line) if _is_valid_int(raw_line) else None,
            }
        )
        modules_with_segments.add(mod_idx)

    # 1. Segment overlap checks and prefix_max_end lookup index per (module_index, address_extension).
    seg_index: dict[tuple[int, int], tuple[list[dict[str, Any]], list[int], list[int]]] = {}
    seg_overlap_count = 0
    for scope_key in sorted(valid_segs_by_scope):
        mod_idx, addr_ext = scope_key
        segs = valid_segs_by_scope[scope_key]
        segs.sort(key=lambda s: (s["base"], s["end"], s["name"]))

        bases: list[int] = []
        prefix_max: list[int] = []
        running_max = -1
        for s in segs:
            bases.append(s["base"])
            if s["end"] > running_max:
                running_max = s["end"]
            prefix_max.append(running_max)
        seg_index[scope_key] = (segs, bases, prefix_max)

        active_segs: list[tuple[int, int, dict[str, Any]]] = []
        for idx, cur in enumerate(segs):
            while active_segs and active_segs[0][0] <= cur["base"]:
                heapq.heappop(active_segs)
            for _peer_end, _peer_idx, peer in active_segs:
                off_a = peer["offset"]
                off_b = cur["offset"]
                eff_a = 0 if (off_a is None or off_a < 0) else off_a
                eff_b = 0 if (off_b is None or off_b < 0) else off_b
                if eff_a != eff_b:
                    continue
                _record_raw_stat(stats_out, ValidationSeverity.WARNING, "A2L_SEGMENT_OVERLAP")
                if seg_overlap_count >= MAX_AUDIT_ISSUES_PER_KIND:
                    continue
                ov_bytes = min(peer["end"], cur["end"]) - max(peer["base"], cur["base"])
                seg_overlap_count += 1
                issues.append(
                    ValidationIssue(
                        code="A2L_SEGMENT_OVERLAP",
                        severity=ValidationSeverity.WARNING,
                        message=(
                            f"Memory segment '{peer['name']}' {_fmt_span(peer['base'], peer['end'])} "
                            f"overlaps segment '{cur['name']}' {_fmt_span(cur['base'], cur['end'])} "
                            f"by {ov_bytes} B."
                        ),
                        artifact="a2l",
                        symbol=peer["name"],
                        address=max(peer["base"], cur["base"]),
                        line_number=cur["start_line"] or peer["start_line"],
                        details={
                            "peer_segment": cur["name"],
                            "module_index": str(mod_idx),
                            "address_extension": str(addr_ext),
                        },
                    )
                )
            heapq.heappush(active_segs, (cur["end"], idx, cur))

    # 2. Symbol-to-segment coverage (NO_MEMORY_SEGMENTS, UNMAPPED_ADDR, SEGMENT_OVERFLOW).
    mod_names: dict[int, str] = {}
    if isinstance(a2l_data, dict):
        for m in a2l_data.get("modules") or ():
            if isinstance(m, dict) and _is_valid_int(m.get("module_index")):
                mod_names[int(m["module_index"])] = str(m.get("name") or "").strip()

    addressed_counts_no_seg: Counter[int] = Counter()
    unmapped_count = 0
    overflow_count = 0

    for sym_idx, sym in enumerate(symbols):
        if sym.get("virtual") is True or _has_invalid_address(sym):
            continue
        mod_idx = _get_mod_idx(sym)
        if mod_idx not in mod_names and sym.get("module"):
            mod_names[mod_idx] = str(sym.get("module") or "").strip()
        eff_raw = sym.get("effective_address")
        addr_raw = sym.get("address")
        sym_start = (
            int(eff_raw)
            if _is_valid_int(eff_raw)
            else (int(addr_raw) if _is_valid_int(addr_raw) else None)
        )
        if sym_start is None or sym_start <= 0 or sym_start >= _MAX_A2L_ADDRESS_SPACE:
            continue

        if mod_idx not in modules_with_segments:
            addressed_counts_no_seg[mod_idx] += 1
            continue

        if sym.get("size_unknown") is True:
            sym_end = sym_start + 1
        else:
            span_len = _symbol_span_length(sym)
            sym_end = sym_start + (span_len if span_len is not None else 1)

        addr_ext = _get_addr_ext(sym)
        scope_entry = seg_index.get((mod_idx, addr_ext))
        sym_name = str(sym.get("name") or "").strip()
        sym_line = sym.get("start_line") if _is_valid_int(sym.get("start_line")) else None

        if scope_entry is None:
            _record_raw_stat(stats_out, ValidationSeverity.WARNING, "A2L_UNMAPPED_ADDR")
            if unmapped_count < MAX_AUDIT_ISSUES_PER_KIND:
                unmapped_count += 1
                issues.append(
                    ValidationIssue(
                        code="A2L_UNMAPPED_ADDR",
                        severity=ValidationSeverity.WARNING,
                        message=(
                            f"Symbol '{sym_name or '?'}' {_fmt_span(sym_start, sym_end)} "
                            f"lies outside declared memory segments."
                        ),
                        artifact="a2l",
                        symbol=sym_name or None,
                        address=sym_start,
                        line_number=sym_line,
                        details={
                            "module_index": str(mod_idx),
                            "address_extension": str(addr_ext),
                        },
                    )
                )
            continue

        seg_list, seg_bases, prefix_max_end = scope_entry
        pos = bisect_right(seg_bases, sym_start) - 1
        covering_seg: Optional[str] = None
        overflow_seg: Optional[dict[str, Any]] = None
        while pos >= 0 and prefix_max_end[pos] > sym_start:
            cand = seg_list[pos]
            if cand["base"] <= sym_start < cand["end"]:
                if sym_end <= cand["end"]:
                    covering_seg = cand["name"]
                    break
                if overflow_seg is None:
                    overflow_seg = cand
            pos -= 1

        if covering_seg is not None:
            seg_name_by_sym[sym_idx] = covering_seg
        elif overflow_seg is not None:
            seg_name_by_sym[sym_idx] = overflow_seg["name"]
            _record_raw_stat(stats_out, ValidationSeverity.ERROR, "A2L_SEGMENT_OVERFLOW")
            if overflow_count < MAX_AUDIT_ISSUES_PER_KIND:
                overflow_count += 1
                issues.append(
                    ValidationIssue(
                        code="A2L_SEGMENT_OVERFLOW",
                        severity=ValidationSeverity.ERROR,
                        message=(
                            f"Symbol '{sym_name or '?'}' {_fmt_span(sym_start, sym_end)} "
                            f"exceeds memory segment '{overflow_seg['name']}' "
                            f"{_fmt_span(overflow_seg['base'], overflow_seg['end'])}."
                        ),
                        artifact="a2l",
                        symbol=sym_name or None,
                        address=sym_start,
                        line_number=sym_line,
                        details={
                            "segment": overflow_seg["name"],
                            "segment_end": _fmt_addr(overflow_seg["end"]),
                            "symbol_end": _fmt_addr(sym_end),
                        },
                    )
                )
        else:
            _record_raw_stat(stats_out, ValidationSeverity.WARNING, "A2L_UNMAPPED_ADDR")
            if unmapped_count < MAX_AUDIT_ISSUES_PER_KIND:
                unmapped_count += 1
                issues.append(
                    ValidationIssue(
                        code="A2L_UNMAPPED_ADDR",
                        severity=ValidationSeverity.WARNING,
                        message=(
                            f"Symbol '{sym_name or '?'}' {_fmt_span(sym_start, sym_end)} "
                            f"lies outside declared memory segments."
                        ),
                        artifact="a2l",
                        symbol=sym_name or None,
                        address=sym_start,
                        line_number=sym_line,
                        details={
                            "module_index": str(mod_idx),
                            "address_extension": str(addr_ext),
                        },
                    )
                )

    for mod_idx in sorted(addressed_counts_no_seg):
        mod_label = mod_names.get(mod_idx, "")
        issues.append(
            ValidationIssue(
                code="A2L_NO_MEMORY_SEGMENTS",
                severity=ValidationSeverity.INFO,
                message=(
                    f"Module '{mod_label}' declares no valid MEMORY_SEGMENT blocks; "
                    f"symbol address mapping was skipped."
                    if mod_label
                    else "A2L declares no valid MEMORY_SEGMENT blocks; "
                    "symbol address mapping was skipped."
                ),
                artifact="a2l",
                details={
                    "module_index": str(mod_idx),
                    "symbol_count": str(addressed_counts_no_seg[mod_idx]),
                },
            )
        )

    # 3. Unknown size (A2L_UNKNOWN_SIZE) and inverted limits (A2L_INVERTED_LIMITS).
    unknown_size_count = 0
    inverted_limits_count = 0
    for sym in symbols:
        sym_name = str(sym.get("name") or "").strip()
        eff_raw = sym.get("effective_address")
        addr_raw = sym.get("address")
        sym_addr = (
            int(eff_raw)
            if _is_valid_int(eff_raw)
            else (int(addr_raw) if _is_valid_int(addr_raw) else None)
        )
        sym_line = sym.get("start_line") if _is_valid_int(sym.get("start_line")) else None

        if sym.get("virtual") is not True and sym.get("size_unknown") is True:
            _record_raw_stat(stats_out, ValidationSeverity.WARNING, "A2L_UNKNOWN_SIZE")
            if unknown_size_count < MAX_AUDIT_ISSUES_PER_KIND:
                unknown_size_count += 1
                reason = str(sym.get("size_reason") or "").strip() or "unknown layout span"
                issues.append(
                    ValidationIssue(
                        code="A2L_UNKNOWN_SIZE",
                        severity=ValidationSeverity.WARNING,
                        message=f"Symbol '{sym_name or '?'}' has unknown byte size ({reason}).",
                        artifact="a2l",
                        symbol=sym_name or None,
                        address=sym_addr,
                        line_number=sym_line,
                        details={"size_reason": reason},
                    )
                )

        low = _parse_limit_float(sym.get("lower_limit"))
        high = _parse_limit_float(sym.get("upper_limit"))
        if low is not None and high is not None and low > high:
            _record_raw_stat(stats_out, ValidationSeverity.WARNING, "A2L_INVERTED_LIMITS")
            if inverted_limits_count < MAX_AUDIT_ISSUES_PER_KIND:
                inverted_limits_count += 1
                issues.append(
                    ValidationIssue(
                        code="A2L_INVERTED_LIMITS",
                        severity=ValidationSeverity.WARNING,
                        message=(
                            f"Symbol '{sym_name or '?'}' has inverted limits "
                            f"(lower {sym.get('lower_limit')} > upper {sym.get('upper_limit')})."
                        ),
                        artifact="a2l",
                        symbol=sym_name or None,
                        address=sym_addr,
                        line_number=sym_line,
                        details={
                            "lower_limit": str(sym.get("lower_limit")),
                            "upper_limit": str(sym.get("upper_limit")),
                        },
                    )
                )

    # 4. Unresolved includes (A2L_UNRESOLVED_INCLUDE).
    unresolved = (
        a2l_data.get("unresolved_includes") or ()
        if isinstance(a2l_data, dict)
        else ()
    )
    unresolved_count = 0
    for entry in unresolved:
        _record_raw_stat(stats_out, ValidationSeverity.WARNING, "A2L_UNRESOLVED_INCLUDE")
        if unresolved_count >= MAX_AUDIT_ISSUES_PER_KIND:
            continue
        if isinstance(entry, dict):
            raw_line = entry.get("line")
            if not _is_valid_int(raw_line):
                raw_line = entry.get("line_number")
            line_no = int(raw_line) if _is_valid_int(raw_line) else None
            target = str(entry.get("target") or "").strip() or "(unknown)"
            mod_name = str(entry.get("module") or "").strip()
        else:
            line_no = None
            target = str(entry or "").strip() or "(unknown)"
            mod_name = ""
        unresolved_count += 1
        details = {"target": target}
        if mod_name:
            details["module"] = mod_name
        issues.append(
            ValidationIssue(
                code="A2L_UNRESOLVED_INCLUDE",
                severity=ValidationSeverity.WARNING,
                message=(
                    f"Unresolved /include '{target}' at line {line_no}."
                    if line_no is not None
                    else f"Unresolved /include '{target}'."
                ),
                artifact="a2l",
                line_number=line_no,
                details=details,
            )
        )

    # 5. Per-module duplicate definitions (A2L_DUPLICATE_DEFINITION).
    defs_by_key: dict[tuple[int, str, str], list[Optional[int]]] = defaultdict(list)
    def_mod_counter = 0

    def _walk_defs(nodes: list[dict[str, Any]], mod_idx: int, inside_if_data: bool) -> None:
        nonlocal def_mod_counter
        for node in nodes:
            sname = str(node.get("name") or "").strip().upper()
            if inside_if_data or sname == INTERFACE_DATA_BLOCK:
                continue
            cur_mod_idx = mod_idx
            if sname == "MODULE":
                cur_mod_idx = def_mod_counter
                def_mod_counter += 1
            elif sname in _DUPLICATE_DEF_SECTIONS:
                def_name = _first_section_token(node)
                if def_name:
                    kind = "COMPU_TABLE" if sname in _COMPU_TABLE_SECTIONS else sname
                    ln = node.get("start_line")
                    defs_by_key[(cur_mod_idx, kind, def_name)].append(
                        int(ln) if _is_valid_int(ln) else None
                    )
            _walk_defs(node.get("children") or [], cur_mod_idx, False)

    _walk_defs(sections, -1, False)

    for seg in raw_segments:
        if not isinstance(seg, dict):
            continue
        if seg.get("source_section", "MEMORY_SEGMENT") != "MEMORY_SEGMENT":
            continue
        seg_name = str(seg.get("block_name") or "").strip()
        if not seg_name:
            continue
        mod_idx = _get_mod_idx(seg)
        ln = seg.get("start_line")
        defs_by_key[(mod_idx, "MEMORY_SEGMENT", seg_name)].append(
            int(ln) if _is_valid_int(ln) else None
        )

    dup_def_count = 0
    for (mod_idx, def_kind, def_name), occs in defs_by_key.items():
        if len(occs) <= 1:
            continue
        _record_raw_stat(stats_out, ValidationSeverity.WARNING, "A2L_DUPLICATE_DEFINITION")
        if dup_def_count >= MAX_AUDIT_ISSUES_PER_KIND:
            continue
        dup_def_count += 1
        display_kind = "conversion table" if def_kind == "COMPU_TABLE" else def_kind
        dup_line = occs[1] if occs[1] is not None else occs[0]
        issues.append(
            ValidationIssue(
                code="A2L_DUPLICATE_DEFINITION",
                severity=ValidationSeverity.WARNING,
                message=(
                    f"Duplicate {display_kind} definition '{def_name}' "
                    f"({len(occs)} declarations in module)."
                ),
                artifact="a2l",
                symbol=def_name,
                line_number=dup_line,
                details={
                    "definition_kind": def_kind,
                    "count": str(len(occs)),
                    "module_index": str(mod_idx),
                },
            )
        )

    return issues, seg_name_by_sym


# code-wire: _collect_group_function_refs
def _collect_group_function_refs(
    sections: list[dict],
    known_by_module: dict[int, set[str]],
    global_known: set[str],
    unscoped_known: Optional[set[str]] = None,
) -> list[ValidationIssue]:
    """Scan inline lines and nested child REF/DEF/IN/OUT/LOC blocks inside
    ``GROUP`` and ``FUNCTION`` sections, resolving case-sensitively per module."""
    issues: list[ValidationIssue] = []
    module_counter = 0
    extra_unscoped = unscoped_known or set()

    def _check_symbol(
        section_name: str,
        raw_token: str,
        allowed: set[str],
        line_no: Optional[int],
    ) -> None:
        symbol = _strip_outer_quotes(raw_token)
        if not symbol or symbol in _REFERENCE_SENTINELS:
            return
        if symbol not in allowed:
            issues.append(
                ValidationIssue(
                    code="A2L_BROKEN_REFERENCE",
                    severity=ValidationSeverity.WARNING,
                    message=f"{section_name} references unknown symbol '{symbol}'.",
                    artifact="a2l",
                    symbol=symbol,
                    line_number=line_no,
                )
            )

    def walk(nodes: list[dict[str, Any]], mod_idx: int, inside_if_data: bool) -> None:
        nonlocal module_counter
        for node in nodes:
            section_name = str(node.get("name") or "").strip().upper()
            if inside_if_data or section_name == INTERFACE_DATA_BLOCK:
                continue
            cur_mod_idx = mod_idx
            if section_name == "MODULE":
                cur_mod_idx = module_counter
                module_counter += 1
            elif section_name in {"GROUP", "FUNCTION"}:
                if cur_mod_idx >= 0:
                    mod_set = known_by_module.get(cur_mod_idx, set())
                    allowed = mod_set | extra_unscoped if extra_unscoped else mod_set
                else:
                    allowed = global_known

                sec_lines = node.get("lines") or []
                sec_line_nos = node.get("line_numbers")
                sec_start = node.get("start_line")
                default_ln = int(sec_start) if _is_valid_int(sec_start) else None

                for idx, raw in enumerate(sec_lines):
                    raw_text = str(raw or "")
                    if "/*" in raw_text or "//" in raw_text:
                        raw_text = _strip_a2l_comments_local(raw_text)
                    tokens = raw_text.strip().split()
                    if not tokens:
                        continue
                    keyword = tokens[0].upper()
                    if keyword not in REFERENCE_KEYWORDS:
                        continue
                    raw_ln = (
                        sec_line_nos[idx]
                        if isinstance(sec_line_nos, list) and idx < len(sec_line_nos)
                        else default_ln
                    )
                    line_no = int(raw_ln) if _is_valid_int(raw_ln) else default_ln
                    for tok in tokens[1:]:
                        _check_symbol(section_name, tok, allowed, line_no)

                for child in node.get("children") or []:
                    child_name = str(child.get("name") or "").strip().upper()
                    if child_name not in REFERENCE_KEYWORDS:
                        continue
                    child_start = child.get("start_line")
                    child_default_ln = (
                        int(child_start) if _is_valid_int(child_start) else default_ln
                    )
                    child_meta = str(child.get("meta") or "")
                    if "/*" in child_meta or "//" in child_meta:
                        child_meta = _strip_a2l_comments_local(child_meta)
                    child_meta = child_meta.strip()
                    if child_meta:
                        meta_ln_raw = child.get("meta_line")
                        meta_ln = (
                            int(meta_ln_raw)
                            if _is_valid_int(meta_ln_raw)
                            else child_default_ln
                        )
                        for tok in child_meta.split():
                            _check_symbol(section_name, tok, allowed, meta_ln)
                    child_lines = child.get("lines") or []
                    child_line_nos = child.get("line_numbers")
                    for idx, raw in enumerate(child_lines):
                        raw_text = str(raw or "")
                        if "/*" in raw_text or "//" in raw_text:
                            raw_text = _strip_a2l_comments_local(raw_text)
                        tokens = raw_text.strip().split()
                        if not tokens:
                            continue
                        raw_ln = (
                            child_line_nos[idx]
                            if isinstance(child_line_nos, list)
                            and idx < len(child_line_nos)
                            else child_default_ln
                        )
                        line_no = (
                            int(raw_ln) if _is_valid_int(raw_ln) else child_default_ln
                        )
                        for tok in tokens:
                            _check_symbol(section_name, tok, allowed, line_no)

            walk(node.get("children") or [], cur_mod_idx, False)

    walk(sections, -1, False)
    return issues


def _extract_symbol_backfill(section: dict[str, Any]) -> dict[str, Any]:
    """Extract READ_WRITE / READ_ONLY / CALIBRATION_ACCESS / SYMBOL_LINK from a
    ``MEASUREMENT``, ``CHARACTERISTIC``, or ``AXIS_PTS`` section without mutating it."""
    texts = [
        str(section.get("meta") or ""),
        *(str(line or "") for line in (section.get("lines") or ())),
    ]
    toks = _tokenize_a2l_texts(texts)
    if not toks:
        return {}
    # Skip leading symbol name and optional quoted long identifier.
    i = 1
    if i < len(toks) and toks[i][1]:
        i += 1

    backfill: dict[str, Any] = {}
    n = len(toks)
    while i < n:
        tok, quoted = toks[i]
        if quoted:
            i += 1
            continue
        if tok == "READ_WRITE":
            backfill["access"] = "read_write"
            i += 1
            continue
        if tok == "READ_ONLY":
            backfill["access"] = "read_only"
            i += 1
            continue
        if tok == "CALIBRATABLE":
            backfill["access"] = "calibratable"
            i += 1
            continue
        if tok == "CALIBRATION_ACCESS" and i + 1 < n and not toks[i + 1][1]:
            backfill["access"] = toks[i + 1][0]
            i += 2
            continue
        if tok == "SYMBOL_LINK" and i + 1 < n:
            backfill["symbol_link"] = toks[i + 1][0]
            if i + 2 < n and not toks[i + 2][1]:
                off_val = _parse_signed_int(toks[i + 2][0])
                if off_val is not None:
                    backfill["symbol_link_offset"] = off_val
                    i += 3
                    continue
            i += 2
            continue
        i += 1
    return backfill


# code-wire: validate_a2l_structure
def validate_a2l_structure(
    a2l_data: dict,
    tags: Optional[list[dict]] = None,
    *,
    audit_stats_out: Optional[dict[str, Any]] = None,
) -> list[ValidationIssue]:
    """
    Summary:
        Validate A2L structure, per-module case-sensitive symbol uniqueness,
        address validity/zero-address policy, GROUP/FUNCTION references,
        memory segments, metadata diagnostics, and 4-tier byte-order-aware
        symbol occupancy overlaps.

    Args:
        a2l_data (dict): Parsed A2L payload from ``parse_a2l_file``.
        tags (Optional[list[dict]]): Optional precomputed/enriched tag list.

    Returns:
        list[ValidationIssue]: A2L-domain structural, metadata, reference,
        segment, and overlap findings.

    Data Flow:
        - Convert parser structural errors into typed issues.
        - Walk ``sections`` once to emit unrecognized-block warnings (skipping
          ``IF_DATA``), collect per-module ``BLOB``/``INSTANCE`` names, and
          extract ``READ_WRITE``/``READ_ONLY``/``CALIBRATION_ACCESS``/``SYMBOL_LINK``
          backfills without mutating caller tag dicts.
        - Combine tags and ``AXIS_PTS``, build per-module/global symbol registries,
          check invalid/zero addresses and case-sensitive per-module duplicates.
        - Run GROUP/FUNCTION reference checks, segment/metadata checks, and
          O(N log N) sweep-line overlap classification.

    Dependencies:
        Used by:
        - Cross-artifact validation engine
        - A2L-focused tests
    """

    issues: list[ValidationIssue] = []
    sections = a2l_data.get("sections", []) if isinstance(a2l_data, dict) else []
    parse_errors = a2l_data.get("errors", []) if isinstance(a2l_data, dict) else []
    raw_a2l_tags = (a2l_data.get("tags") or []) if isinstance(a2l_data, dict) else []
    raw_axis_pts = (a2l_data.get("axis_pts") or []) if isinstance(a2l_data, dict) else []
    effective_tags = tags if tags is not None else raw_a2l_tags

    for err in parse_errors:
        issues.append(
            ValidationIssue(
                code="A2L_STRUCTURE_ERROR",
                severity=ValidationSeverity.ERROR,
                message=str(err),
                artifact="a2l",
            )
        )

    known_by_module: dict[int, set[str]] = defaultdict(set)
    unscoped_known: set[str] = set()
    global_known: set[str] = set()
    scoped_span_names: set[str] = set()
    backfill_by_line: dict[tuple[int, str, str, int], dict[str, Any]] = {}
    backfill_by_name: dict[tuple[int, str, str], dict[str, Any]] = {}
    section_mod_counter = 0

    def _walk_sections(nodes: list[dict[str, Any]], mod_idx: int, inside_if_data: bool) -> None:
        nonlocal section_mod_counter
        for node in nodes:
            section_name = str(node.get("name") or "").strip().upper()
            if section_name and not inside_if_data and section_name not in RECOGNIZED_A2L_BLOCKS:
                start_line = node.get("start_line")
                issues.append(
                    ValidationIssue(
                        code="A2L_UNRECOGNIZED_BLOCK",
                        severity=ValidationSeverity.WARNING,
                        message=f"Unrecognized A2L block '{section_name}'.",
                        artifact="a2l",
                        line_number=int(start_line) if _is_valid_int(start_line) else None,
                    )
                )
            next_inside = inside_if_data or section_name == INTERFACE_DATA_BLOCK
            cur_mod_idx = mod_idx
            if not inside_if_data:
                if section_name == "MODULE":
                    cur_mod_idx = section_mod_counter
                    section_mod_counter += 1
                elif section_name in {"BLOB", "INSTANCE"}:
                    span_name = _first_section_token(node)
                    if span_name:
                        global_known.add(span_name)
                        if cur_mod_idx >= 0:
                            known_by_module[cur_mod_idx].add(span_name)
                            scoped_span_names.add(span_name)
                        else:
                            unscoped_known.add(span_name)
                elif section_name in {"MEASUREMENT", "CHARACTERISTIC", "AXIS_PTS"}:
                    if not ("end_line" in node and node.get("end_line") is None):
                        sym_name = _first_section_token(node)
                        if sym_name:
                            bf = _extract_symbol_backfill(node)
                            start_line = node.get("start_line")
                            if _is_valid_int(start_line):
                                backfill_by_line[
                                    (cur_mod_idx, section_name, sym_name, int(start_line))
                                ] = bf
                            if bf:
                                backfill_by_name.setdefault(
                                    (cur_mod_idx, section_name, sym_name), bf
                                )
            _walk_sections(node.get("children") or [], cur_mod_idx, next_inside)

    _walk_sections(sections, -1, False)

    def _apply_backfill(raw_sym: dict[str, Any], default_section: str = "") -> dict[str, Any]:
        sec = str(raw_sym.get("section") or default_section).strip().upper()
        name = str(raw_sym.get("name") or "").strip()
        mod_idx = _get_mod_idx(raw_sym)
        start_line = raw_sym.get("start_line")
        bf: Optional[dict[str, Any]] = None
        if name and sec:
            if _is_valid_int(start_line):
                line_key = (mod_idx, sec, name, int(start_line))
                if line_key in backfill_by_line:
                    bf = backfill_by_line[line_key]
                else:
                    bf = backfill_by_name.get((mod_idx, sec, name))
            else:
                bf = backfill_by_name.get((mod_idx, sec, name))

        needs_copy = False
        if default_section and not raw_sym.get("section"):
            needs_copy = True
        if bf:
            for key, val in bf.items():
                existing = raw_sym.get(key)
                if existing is None or existing == "":
                    needs_copy = True
                    break
        if not needs_copy:
            return raw_sym

        copied = dict(raw_sym)
        if default_section and not copied.get("section"):
            copied["section"] = default_section
        if bf:
            for key, val in bf.items():
                existing = copied.get(key)
                if existing is None or existing == "":
                    copied[key] = val
        return copied

    symbols: list[dict[str, Any]] = []
    axis_keys_in_tags: Counter[tuple[int, str, Optional[int], Optional[int]]] = Counter()
    for tag in effective_tags or []:
        if not isinstance(tag, dict):
            continue
        sym = _apply_backfill(tag)
        symbols.append(sym)
        if str(sym.get("section") or "").strip().upper() == "AXIS_PTS":
            sl = sym.get("start_line")
            ad = sym.get("address")
            axis_keys_in_tags[
                (
                    _get_mod_idx(sym),
                    str(sym.get("name") or "").strip(),
                    int(sl) if _is_valid_int(sl) else None,
                    int(ad) if _is_valid_int(ad) else None,
                )
            ] += 1

    for ap in raw_axis_pts:
        if not isinstance(ap, dict):
            continue
        ap_sl = ap.get("start_line")
        ap_ad = ap.get("address")
        ap_key = (
            _get_mod_idx(ap),
            str(ap.get("name") or "").strip(),
            int(ap_sl) if _is_valid_int(ap_sl) else None,
            int(ap_ad) if _is_valid_int(ap_ad) else None,
        )
        if axis_keys_in_tags[ap_key] > 0:
            axis_keys_in_tags[ap_key] -= 1
            continue
        symbols.append(_apply_backfill(ap, default_section="AXIS_PTS"))

    # Register known symbols from union of effective_tags, a2l_data["tags"], axis_pts, and declared_spans.
    for item in (*symbols, *raw_a2l_tags, *raw_axis_pts):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        global_known.add(name)
        mod_idx = _get_mod_idx(item)
        if mod_idx >= 0:
            known_by_module[mod_idx].add(name)
        else:
            unscoped_known.add(name)

    if isinstance(a2l_data, dict):
        for span in a2l_data.get("declared_spans") or ():
            if not isinstance(span, dict):
                continue
            name = str(span.get("name") or "").strip()
            if not name:
                continue
            global_known.add(name)
            mod_idx = _get_mod_idx(span)
            if mod_idx >= 0:
                known_by_module[mod_idx].add(name)
            elif name not in scoped_span_names:
                unscoped_known.add(name)

    # Per-symbol address validity, zero-address policy, and case-sensitive per-module duplicates.
    by_mod_name: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
    zero_addr_count = 0
    for sym in symbols:
        name = str(sym.get("name") or "").strip()
        mod_idx = _get_mod_idx(sym)
        start_line = sym.get("start_line")
        line_no = int(start_line) if _is_valid_int(start_line) else None
        if name:
            by_mod_name[(mod_idx, name)].append(sym)

        raw_addr = sym.get("address")
        eff_addr = sym.get("effective_address")
        if _has_invalid_address(sym):
            issues.append(
                ValidationIssue(
                    code="A2L_INVALID_ADDRESS",
                    severity=ValidationSeverity.ERROR,
                    message=f"A2L symbol '{name or '?'}' has invalid address field.",
                    artifact="a2l",
                    symbol=name or None,
                    line_number=line_no,
                )
            )
            continue

        if sym.get("virtual") is not True:
            resolved_addr = (
                int(eff_addr)
                if _is_valid_int(eff_addr)
                else (int(raw_addr) if _is_valid_int(raw_addr) else None)
            )
            if resolved_addr == 0:
                _record_raw_stat(audit_stats_out, ValidationSeverity.INFO, "A2L_ZERO_ADDRESS")
                if zero_addr_count < MAX_AUDIT_ISSUES_PER_KIND:
                    zero_addr_count += 1
                    issues.append(
                        ValidationIssue(
                            code="A2L_ZERO_ADDRESS",
                            severity=ValidationSeverity.INFO,
                            message=(
                                f"Symbol '{name or '?'}' has ECU address 0x00000000 "
                                f"(unlinked placeholder)."
                            ),
                            artifact="a2l",
                            symbol=name or None,
                            address=0,
                            line_number=line_no,
                        )
                    )

    for (mod_idx, exact_name), entries in by_mod_name.items():
        if len(entries) > 1:
            issues.append(
                ValidationIssue(
                    code="A2L_DUPLICATE_SYMBOL",
                    severity=ValidationSeverity.ERROR,
                    message=f"A2L symbol '{exact_name}' is defined multiple times.",
                    artifact="a2l",
                    symbol=exact_name,
                    details={
                        "count": str(len(entries)),
                        "module_index": str(mod_idx),
                    },
                )
            )

    issues.extend(
        _collect_group_function_refs(
            sections, known_by_module, global_known, unscoped_known
        )
    )
    seg_meta_issues, seg_name_by_sym = _check_a2l_segments_and_metadata(
        a2l_data, symbols, sections, stats_out=audit_stats_out
    )
    issues.extend(seg_meta_issues)
    issues.extend(_check_a2l_overlaps(symbols, seg_name_by_sym, stats_out=audit_stats_out))
    return issues
