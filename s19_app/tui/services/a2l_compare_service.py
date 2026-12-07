"""Headless A2L comparison service — Wave 2, Increment 3.

Compares two ``.a2l`` ASAP2 description files parsed fresh through the frozen
:func:`s19_app.tui.a2l.parse_a2l_file` and
:func:`s19_app.tui.a2l.extract_memory_segments` readers without modifying any
parser module or importing Textual, Rich, or logging. Produces a deterministic
:class:`A2lCompareResult` classifying every ``CHARACTERISTIC``,
``MEASUREMENT``, and ``AXIS_PTS`` symbol across 19 normalized attributes into
triage-ordered risk tiers (``breaking``, ``removed``, ``address``, ``limits``,
``meta``, ``added``, ``unchanged``) alongside supporting block diffs
(``COMPU_METHOD``, ``RECORD_LAYOUT``, ``COMPU_TAB``, ``MEMORY_SEGMENT``).
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ..a2l import extract_memory_segments, parse_a2l_file
from .mac_compare_service import format_signed_hex_offset

#: Risk-tier discriminators for :class:`A2lCompareRow` (public contract).
A2L_RISK_BREAKING = "breaking"
A2L_RISK_REMOVED = "removed"
A2L_RISK_ADDRESS = "address"
A2L_RISK_LIMITS = "limits"
A2L_RISK_META = "meta"
A2L_RISK_ADDED = "added"
A2L_RISK_UNCHANGED = "unchanged"

#: Ordered risk-tier tuple (highest triage severity first).
A2L_RISK_ORDER: Tuple[str, ...] = (
    A2L_RISK_BREAKING,
    A2L_RISK_REMOVED,
    A2L_RISK_ADDRESS,
    A2L_RISK_LIMITS,
    A2L_RISK_META,
    A2L_RISK_ADDED,
    A2L_RISK_UNCHANGED,
)

_RISK_RANK: Dict[str, int] = {
    tier: index for index, tier in enumerate(A2L_RISK_ORDER)
}

#: Pre-read file-size ceiling enforced before invoking the A2L parser (256 MiB).
DEFAULT_A2L_MAX_BYTES: int = 256 * 1024 * 1024

#: Injectable parser & path resolver callables for unit testing.
A2lParser = Callable[[Path], Dict[str, Any]]
PathResolver = Callable[[Path, Path], Optional[Path]]

#: Attribute groups in strict classification precedence (19 normalized fields).
_BREAKING_FIELDS: Tuple[str, ...] = (
    "section",
    "char_type",
    "datatype",
    "deposit",
    "record_layout_name",
    "length",
    "conversion",
    "effective_byte_order",
    "bit_org",
    "matrix_dim",
    "axis_meta",
)
_ADDRESS_FIELDS: Tuple[str, ...] = ("address",)
_LIMITS_FIELDS: Tuple[str, ...] = ("lower_limit", "upper_limit")
_META_FIELDS: Tuple[str, ...] = (
    "unit",
    "description",
    "display_identifier",
    "function_group",
    "access",
)
_ALL_ATTR_FIELDS: Tuple[str, ...] = (
    _BREAKING_FIELDS + _ADDRESS_FIELDS + _LIMITS_FIELDS + _META_FIELDS
)

_BLOCK_TYPE_ORDER: Tuple[str, ...] = (
    "COMPU_METHOD",
    "RECORD_LAYOUT",
    "COMPU_TAB",
    "MEMORY_SEGMENT",
)
_BLOCK_TYPE_RANK: Dict[str, int] = {
    kind: index for index, kind in enumerate(_BLOCK_TYPE_ORDER)
}

#: Keywords that may appear in an AXIS_PTS body, with expected argument counts.
_AXIS_BODY_KEYWORD_ARITY: Dict[str, int] = {
    "ANNOTATION": 0,
    "BIT_MASK": 1,
    "BYTE_ORDER": 1,
    "CALIBRATABLE": 0,
    "CALIBRATION_ACCESS": 1,
    "DEPOSIT": 1,
    "DISPLAY_IDENTIFIER": 1,
    "ECU_ADDRESS": 1,
    "ECU_ADDRESS_EXTENSION": 1,
    "EXTENDED_LIMITS": 2,
    "FORMAT": 1,
    "FUNCTION": 1,
    "GUARD_RAILS": 0,
    "IF_DATA": 0,
    "LOWER_LIMIT": 1,
    "MAX_REFRESH": 2,
    "MODEL_LINK": 1,
    "MONOTONY": 1,
    "PHYS_UNIT": 1,
    "READ_ONLY": 0,
    "READ_WRITE": 0,
    "REF_MEMORY_SEGMENT": 1,
    "STEP_SIZE": 1,
    "SYMBOL_LINK": 2,
    "UNIT": 1,
    "UPPER_LIMIT": 1,
}

_COMPU_STRUCTURED_KEYWORDS = frozenset(
    {
        "IDENTICAL",
        "LINEAR",
        "RAT_FUNC",
        "TAB_INTP",
        "TAB_NOINTP",
        "TAB_VERB",
        "FORM",
        "COEFFS",
        "COEFFS_LINEAR",
        "COMPU_TAB_REF",
    }
)


def _is_int(value: Any) -> bool:
    """Return True iff ``value`` is a true ``int`` (excluding ``bool``)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _empty_counts() -> Dict[str, int]:
    """Return zero-initialized count mapping for every tier in :data:`A2L_RISK_ORDER`."""
    return {tier: 0 for tier in A2L_RISK_ORDER}


@dataclass(frozen=True)
class A2lFileRef:
    """
    Summary:
        Identity and summary metadata for one side (A or B) of an A2L comparison.

    Args:
        label (str): Operator-facing display name (typically the file basename).
        path (str): Resolved filesystem path string, or ``""`` on refusal.
        total_symbols (int): Total symbol declarations extracted on this side
            (``CHARACTERISTIC`` + ``MEASUREMENT`` + ``AXIS_PTS``).
        parse_errors (int): Count of parser diagnostics reported on this side.
        duplicate_names (Tuple[str, ...]): Sorted unique symbol names declared
            more than once in this file.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Assembled by :func:`compare_a2l_files` and attached to
          :class:`A2lCompareResult`.

    Dependencies:
        Used by:
            - :class:`A2lCompareResult`
            - :mod:`s19_app.tui.services.artifact_diff_report_service`

    Example:
        >>> A2lFileRef("v161.a2l", "/tmp/v161.a2l", 77, 0).label
        'v161.a2l'
    """

    label: str
    path: str = ""
    total_symbols: int = 0
    parse_errors: int = 0
    duplicate_names: Tuple[str, ...] = ()


@dataclass(frozen=True)
class A2lCompareRow:
    """
    Summary:
        Comparison record for one ``CHARACTERISTIC``, ``MEASUREMENT``, or
        ``AXIS_PTS`` symbol across A2L A and A2L B.

    Args:
        name (str): Symbol identifier.
        kind (str): Symbol section kind (``CHARACTERISTIC``, ``MEASUREMENT``,
            or ``AXIS_PTS``); set to side B's section when ``section`` changes.
        risk_tier (str): Classification token from :data:`A2L_RISK_ORDER`.
        addr_a (Optional[int]): Integer ECU address in A2L A, or ``None``.
        addr_b (Optional[int]): Integer ECU address in A2L B, or ``None``.
        addr_offset (Optional[int]): Signed byte delta ``addr_b - addr_a`` when
            both addresses are integers, else ``None``.
        changed_fields (Tuple[Tuple[str, str, str], ...]): Ordered
            ``(field, value_a, value_b)`` tuples for every attribute that
            differed; each field name matches ``attrs_a`` / ``attrs_b`` 1:1.
        attrs_a (Dict[str, str]): Normalized 19-attribute map on side A, or
            ``{}`` when the symbol is absent on side A.
        attrs_b (Dict[str, str]): Normalized 19-attribute map on side B, or
            ``{}`` when the symbol is absent on side B.
        note (str): Short human-readable triage summary.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Constructed by :func:`_classify_a2l_symbol_diff` and collected into
          :class:`A2lCompareResult`.

    Dependencies:
        Used by:
            - :class:`A2lCompareResult`
            - :mod:`s19_app.tui.services.artifact_diff_report_service`

    Example:
        >>> A2lCompareRow("SYM", "CHARACTERISTIC", A2L_RISK_ADDRESS, 0x100, 0x120, 0x20).addr_offset
        32
    """

    name: str
    kind: str
    risk_tier: str
    addr_a: Optional[int]
    addr_b: Optional[int]
    addr_offset: Optional[int]
    changed_fields: Tuple[Tuple[str, str, str], ...] = ()
    attrs_a: Dict[str, str] = field(default_factory=dict)
    attrs_b: Dict[str, str] = field(default_factory=dict)
    note: str = ""


@dataclass(frozen=True)
class A2lBlockDiffRow:
    """
    Summary:
        Difference entry for one supporting A2L block (``COMPU_METHOD``,
        ``RECORD_LAYOUT``, ``COMPU_TAB``, or ``MEMORY_SEGMENT``).

    Args:
        block_type (str): Block kind token (one of ``COMPU_METHOD``,
            ``RECORD_LAYOUT``, ``COMPU_TAB``, ``MEMORY_SEGMENT``).
        name (str): Block identifier.
        status (str): ``"added"``, ``"removed"``, or ``"changed"``.
        summary_a (str): Concise canonical summary on side A (``""`` if added).
        summary_b (str): Concise canonical summary on side B (``""`` if removed).

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Produced by :func:`_diff_a2l_blocks` and embedded in
          :class:`A2lCompareResult`.

    Dependencies:
        Used by:
            - :class:`A2lCompareResult`
            - :mod:`s19_app.tui.services.artifact_diff_report_service`

    Example:
        >>> A2lBlockDiffRow("COMPU_METHOD", "CM_X", "added", "", "IDENTICAL").status
        'added'
    """

    block_type: str
    name: str
    status: str
    summary_a: str
    summary_b: str


@dataclass(frozen=True)
class A2lCompareResult:
    """
    Summary:
        Complete outcome of comparing two ``.a2l`` files, or a refused result
        carrying explicit diagnostics when inputs fail pre-read or parse gates.

    Args:
        a2l_a (A2lFileRef): Identity metadata for A2L A.
        a2l_b (A2lFileRef): Identity metadata for A2L B.
        rows (Tuple[A2lCompareRow, ...]): Deterministic triage-ordered symbol
            diff rows.
        block_diffs (Tuple[A2lBlockDiffRow, ...]): Sorted supporting block
            differences across ``COMPU_METHOD``, ``RECORD_LAYOUT``,
            ``COMPU_TAB``, and ``MEMORY_SEGMENT``.
        counts (Dict[str, int]): Symbol counts keyed by every tier in
            :data:`A2L_RISK_ORDER`.
        errors_a (Tuple[str, ...]): Parse diagnostics from A2L A.
        errors_b (Tuple[str, ...]): Parse diagnostics from A2L B.
        addr_min (Optional[int]): Minimum integer address across all rows
            (preserving ``0x0``), or ``None`` when no integer address exists.
        addr_max (Optional[int]): Maximum integer address across all rows, or
            ``None`` when no integer address exists.
        diagnostics (Tuple[str, ...]): File-level comparison notes or refusal
            reasons (e.g., missing path, size cap, same-file, duplicate names).
        refused (bool): True when comparison could not be completed.

    Returns:
        None: Frozen dataclass container with compatibility properties
        ``path_a``, ``path_b``, ``refusal_reason``, ``parse_errors_a``, and
        ``parse_errors_b``.

    Raises:
        None.

    Data Flow:
        - Returned by :func:`compare_a2l_files`; consumed by the A3 TUI panel
          and :mod:`s19_app.tui.services.artifact_diff_report_service`.

    Dependencies:
        Uses:
            - :class:`A2lFileRef`
            - :class:`A2lCompareRow`
            - :class:`A2lBlockDiffRow`
        Used by:
            - :func:`compare_a2l_files`
            - :func:`s19_app.tui.services.artifact_diff_report_service.generate_a2l_diff_report`
            - :func:`s19_app.tui.services.artifact_diff_report_service.generate_a2l_diff_report_html`

    Example:
        >>> res = _refused_a2l_compare(["missing file"])
        >>> res.refused and bool(res.refusal_reason)
        True
    """

    a2l_a: A2lFileRef
    a2l_b: A2lFileRef
    rows: Tuple[A2lCompareRow, ...]
    block_diffs: Tuple[A2lBlockDiffRow, ...] = ()
    counts: Dict[str, int] = field(default_factory=_empty_counts)
    errors_a: Tuple[str, ...] = ()
    errors_b: Tuple[str, ...] = ()
    addr_min: Optional[int] = None
    addr_max: Optional[int] = None
    diagnostics: Tuple[str, ...] = ()
    refused: bool = False

    @property
    def path_a(self) -> str:
        """Resolved path string for baseline A2L A (compatibility property)."""
        return self.a2l_a.path

    @property
    def path_b(self) -> str:
        """Resolved path string for candidate A2L B (compatibility property)."""
        return self.a2l_b.path

    @property
    def refusal_reason(self) -> str:
        """Joined refusal diagnostic string when refused, else ``""``."""
        return "; ".join(self.diagnostics) if self.refused else ""

    @property
    def parse_errors_a(self) -> Tuple[str, ...]:
        """Parser errors from A2L A (compatibility alias for ``errors_a``)."""
        return self.errors_a

    @property
    def parse_errors_b(self) -> Tuple[str, ...]:
        """Parser errors from A2L B (compatibility alias for ``errors_b``)."""
        return self.errors_b


def _refused_a2l_compare(
    diagnostics: Sequence[str],
    *,
    errors_a: Tuple[str, ...] = (),
    errors_b: Tuple[str, ...] = (),
) -> A2lCompareResult:
    """Build a standardized refused :class:`A2lCompareResult`."""
    empty_ref = A2lFileRef(label="", path="")
    return A2lCompareResult(
        a2l_a=empty_ref,
        a2l_b=empty_ref,
        rows=(),
        block_diffs=(),
        counts=_empty_counts(),
        errors_a=errors_a,
        errors_b=errors_b,
        addr_min=None,
        addr_max=None,
        diagnostics=tuple(diagnostics),
        refused=True,
    )


def _normalize_byte_order(token: Optional[str]) -> Optional[str]:
    """Normalize ASAP2 byte-order keyword to ``'big'`` or ``'little'``."""
    raw = (token or "").strip().upper()
    if raw in {"MSB_FIRST", "BIG_ENDIAN", "BIG"}:
        return "big"
    if raw in {"MSB_LAST", "LITTLE_ENDIAN", "LITTLE"}:
        return "little"
    return None


def _parse_int_address(token: str) -> Optional[int]:
    """Parse an unsigned hex (``0x...``) or decimal integer address token."""
    text = (token or "").strip()
    if not text:
        return None
    try:
        if text[:2] in ("0x", "0X"):
            val = int(text, 16)
        elif text.isdigit():
            val = int(text, 10)
        else:
            return None
    except ValueError:
        return None
    return val if val >= 0 else None


def _tokenize_a2l_text(text: str) -> List[Tuple[str, bool]]:
    """
    Summary:
        Quote-aware tokenizer for A2L ``meta`` and body lines returning
        ``(value, is_quoted)`` tuples while skipping comments outside quotes.

    Args:
        text (str): Single canonical or raw A2L text line.

    Returns:
        List[Tuple[str, bool]]: Ordered ``(token_value, is_quoted)`` pairs
        with outer double quotes stripped from quoted strings and empty quoted
        strings preserved as ``("", True)``.

    Raises:
        None.

    Data Flow:
        - Skip ASCII whitespace and ``//`` or ``/* ... */`` comments outside
          quotes.
        - Capture quoted spans honoring backslash escape pairs.
        - Capture bare unquoted words up to whitespace, quote, or comment.

    Dependencies:
        Used by:
            - :func:`_extract_axis_pts_symbols`
            - :func:`_enrich_tag_body_keywords`

    Example:
        >>> _tokenize_a2l_text('AX "desc \\"1\\"" 0x100')
        [('AX', False), ('desc \\\\"1\\\\"', True), ('0x100', False)]
    """
    tokens: List[Tuple[str, bool]] = []
    if not text:
        return tokens
    i = 0
    n = len(text)
    blanks = " \t\x0b\x0c\r\n"
    while i < n:
        while i < n and text[i] in blanks:
            i += 1
        if i >= n:
            break
        if text[i] == "/" and i + 1 < n and text[i + 1] == "/":
            break
        if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end < 0:
                break
            i = end + 2
            continue
        if text[i] == '"':
            j = i + 1
            while j < n:
                if text[j] == '"':
                    k = j - 1
                    backslashes = 0
                    while k >= i + 1 and text[k] == "\\":
                        backslashes += 1
                        k -= 1
                    if backslashes % 2 == 0:
                        break
                j += 1
            if j >= n:
                tokens.append((text[i + 1 :], True))
                break
            tokens.append((text[i + 1 : j], True))
            i = j + 1
            continue
        j = i
        while j < n and text[j] not in blanks and text[j] != '"':
            if text[j] == "/" and j + 1 < n and text[j + 1] in ("/", "*"):
                break
            j += 1
        tokens.append((text[i:j], False))
        i = j
    return tokens


def _module_mod_common_byte_order(section: Mapping[str, Any]) -> Optional[str]:
    """Extract normalized ``BYTE_ORDER`` from a ``MODULE``'s ``MOD_COMMON`` child."""
    for child in section.get("children") or []:
        if child.get("name") != "MOD_COMMON":
            continue
        for raw in [child.get("meta") or "", *(child.get("lines") or [])]:
            toks = _tokenize_a2l_text(str(raw))
            for idx, (val, quoted) in enumerate(toks):
                if not quoted and val == "BYTE_ORDER" and idx + 1 < len(toks):
                    return _normalize_byte_order(toks[idx + 1][0])
    return None


def _parse_axis_pts_section(
    section: Mapping[str, Any],
    compu_methods_by_name: Mapping[str, Dict[str, Any]],
    record_layouts_by_name: Mapping[str, Dict[str, Any]],
    module_byte_order: Optional[str],
) -> Optional[Dict[str, Any]]:
    """Parse one ``AXIS_PTS`` section tree node into a normalized symbol dict."""
    tokens: List[Tuple[str, bool]] = []
    meta = section.get("meta") or ""
    if meta:
        tokens.extend(_tokenize_a2l_text(str(meta)))
    for raw_line in section.get("lines") or []:
        if raw_line:
            tokens.extend(_tokenize_a2l_text(str(raw_line)))
    if not tokens:
        return None

    name = tokens[0][0]
    if not name:
        return None

    # Positional ASAM AXIS_PTS header (10 fields):
    # 0: Name, 1: LongIdentifier, 2: Address, 3: InputQuantity, 4: Deposit,
    # 5: MaxDiff, 6: Conversion, 7: MaxAxisPoints, 8: LowerLimit, 9: UpperLimit
    header: List[Tuple[str, bool]] = [tokens[0]]
    idx = 1
    while idx < len(tokens) and len(header) < 10:
        tok_val, tok_quoted = tokens[idx]
        if not tok_quoted and tok_val in _AXIS_BODY_KEYWORD_ARITY:
            break
        header.append((tok_val, tok_quoted))
        idx += 1

    # Tolerate minimal synthetic blocks that omit LongIdentifier before a hex address.
    if (
        len(header) >= 2
        and not header[1][1]
        and header[1][0][:2] in ("0x", "0X")
        and _parse_int_address(header[1][0]) is not None
    ):
        header.insert(1, ("", True))
        if len(header) > 10:
            header = header[:10]
            idx -= 1

    def _hdr(pos: int) -> Optional[str]:
        if pos < len(header):
            return header[pos][0]
        return None

    long_id = _hdr(1)
    description: Optional[str] = long_id if long_id else None
    address = _parse_int_address(_hdr(2) or "")
    input_quantity = _hdr(3) or ""
    record_layout_name = _hdr(4) or None
    deposit = record_layout_name
    max_diff = _hdr(5) or ""
    conversion = _hdr(6) or None
    max_axis_points = _hdr(7) or ""
    lower_limit = _hdr(8)
    upper_limit = _hdr(9)

    own_byte_order: Optional[str] = None
    display_identifier: Optional[str] = None
    unit: Optional[str] = None
    access: Optional[str] = None
    function_group: Optional[str] = None
    bit_org: Optional[str] = None

    n_tok = len(tokens)
    while idx < n_tok:
        kw, is_quoted = tokens[idx]
        if is_quoted or kw not in _AXIS_BODY_KEYWORD_ARITY:
            idx += 1
            continue
        arity = _AXIS_BODY_KEYWORD_ARITY[kw]
        args = [tokens[idx + 1 + offset][0] for offset in range(arity) if idx + 1 + offset < n_tok]
        if kw == "BYTE_ORDER" and len(args) >= 1:
            own_byte_order = _normalize_byte_order(args[0]) or args[0]
        elif kw == "DISPLAY_IDENTIFIER" and len(args) >= 1:
            display_identifier = args[0]
        elif kw in ("PHYS_UNIT", "UNIT") and len(args) >= 1:
            if args[0]:
                unit = args[0]
        elif kw == "READ_ONLY":
            access = "read_only"
        elif kw == "READ_WRITE":
            access = "read_write"
        elif kw == "CALIBRATABLE":
            access = "calibratable"
        elif kw == "CALIBRATION_ACCESS" and len(args) >= 1:
            access = args[0].lower()
        elif kw == "FUNCTION" and len(args) >= 1:
            function_group = args[0]
        elif kw == "ECU_ADDRESS" and len(args) >= 1:
            parsed_addr = _parse_int_address(args[0])
            if parsed_addr is not None:
                address = parsed_addr
        elif kw == "BIT_MASK" and len(args) >= 1:
            bit_org = args[0]
        elif kw == "DEPOSIT" and len(args) >= 1:
            deposit = args[0]
        elif kw == "LOWER_LIMIT" and len(args) >= 1:
            lower_limit = args[0]
        elif kw == "UPPER_LIMIT" and len(args) >= 1:
            upper_limit = args[0]
        idx += 1 + arity

    if not unit and conversion and conversion in compu_methods_by_name:
        cm = compu_methods_by_name[conversion]
        if isinstance(cm, Mapping) and cm.get("unit"):
            unit = str(cm["unit"])

    layout_byte_order: Optional[str] = None
    if record_layout_name and record_layout_name in record_layouts_by_name:
        rl = record_layouts_by_name[record_layout_name]
        if isinstance(rl, Mapping) and rl.get("byte_order"):
            layout_byte_order = str(rl["byte_order"])

    effective_byte_order = own_byte_order or layout_byte_order or module_byte_order or "little"

    axis_entry: Dict[str, str] = {}
    if input_quantity:
        axis_entry["input_quantity"] = input_quantity
    if max_axis_points:
        axis_entry["max_axis_points"] = max_axis_points
    if max_diff:
        axis_entry["max_diff"] = max_diff

    return {
        "section": "AXIS_PTS",
        "name": name,
        "char_type": None,
        "datatype": None,
        "deposit": deposit,
        "record_layout_name": record_layout_name,
        "length": None,
        "conversion": conversion,
        "compu_method_name": conversion,
        "effective_byte_order": effective_byte_order,
        "bit_org": bit_org,
        "matrix_dim": None,
        "axis_meta": [axis_entry] if axis_entry else [],
        "address": address,
        "lower_limit": lower_limit,
        "upper_limit": upper_limit,
        "unit": unit,
        "description": description,
        "display_identifier": display_identifier,
        "function_group": function_group,
        "access": access,
    }


def _extract_axis_pts_symbols(
    sections: Sequence[Dict[str, Any]],
    compu_methods_by_name: Optional[Mapping[str, Dict[str, Any]]] = None,
    record_layouts_by_name: Optional[Mapping[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """
    Summary:
        Recursively walk a parsed A2L section tree and extract every
        ``AXIS_PTS`` block into a symbol dictionary matching the tag schema.

    Args:
        sections (Sequence[Dict[str, Any]]): Root section tree produced by
            :func:`s19_app.tui.a2l.parse_a2l_file`.
        compu_methods_by_name (Optional[Mapping[str, Dict[str, Any]]]):
            Parsed ``COMPU_METHOD`` map used for physical unit fallback.
        record_layouts_by_name (Optional[Mapping[str, Dict[str, Any]]]):
            Parsed ``RECORD_LAYOUT`` map used for byte-order inheritance.

    Returns:
        List[Dict[str, Any]]: Extracted ``AXIS_PTS`` symbol dicts with
        ``section="AXIS_PTS"`` and normalized header + body attributes.

    Raises:
        None.

    Data Flow:
        - Walk sections tracking the enclosing ``MODULE``'s ``MOD_COMMON`` byte
          order.
        - Tokenize each ``AXIS_PTS`` node's ``meta`` and ``lines`` with
          quote-aware parsing per the ASAM ASAP2 10-field header grammar.
        - Parse optional body keywords (``BYTE_ORDER``, ``DISPLAY_IDENTIFIER``,
          ``PHYS_UNIT``/``UNIT``, ``READ_ONLY``/``CALIBRATION_ACCESS``, etc.).

    Dependencies:
        Uses:
            - :func:`_tokenize_a2l_text`
            - :func:`_parse_axis_pts_section`
        Used by:
            - :func:`compare_a2l_files`

    Example:
        >>> _extract_axis_pts_symbols([], {})
        []
    """
    cm_map: Mapping[str, Dict[str, Any]] = compu_methods_by_name or {}
    rl_map: Mapping[str, Dict[str, Any]] = record_layouts_by_name or {}
    out: List[Dict[str, Any]] = []

    def _walk(nodes: Sequence[Dict[str, Any]], module_bo: Optional[str]) -> None:
        for node in nodes:
            sec_name = node.get("name")
            next_bo = module_bo
            if sec_name == "MODULE":
                mod_bo = _module_mod_common_byte_order(node)
                if mod_bo is not None:
                    next_bo = mod_bo
            elif sec_name == "AXIS_PTS":
                sym = _parse_axis_pts_section(node, cm_map, rl_map, next_bo)
                if sym is not None:
                    out.append(sym)
            children = node.get("children") or []
            if children:
                _walk(children, next_bo)

    _walk(sections, None)
    return out


def _enrich_tag_body_keywords(
    tags: Sequence[Dict[str, Any]],
    sections: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Fill ``PHYS_UNIT``, ``CALIBRATION_ACCESS``, and ``READ_WRITE`` on tag copies.

    Frozen ``extract_a2l_tags`` reads ``UNIT`` / ``READ_ONLY`` / ``CALIBRATABLE``
    but omits ``PHYS_UNIT``, ``CALIBRATION_ACCESS``, and ``READ_WRITE``. This
    pass inspects matching ``CHARACTERISTIC``/``MEASUREMENT`` sections without
    mutating the parser output so all five metadata attributes compare cleanly.
    """
    extras_by_key: Dict[Tuple[str, str], Dict[str, str]] = {}

    def _walk(nodes: Sequence[Dict[str, Any]]) -> None:
        for node in nodes:
            sec_name = node.get("name")
            if sec_name in ("CHARACTERISTIC", "MEASUREMENT"):
                meta_tokens = _tokenize_a2l_text(str(node.get("meta") or ""))
                if not meta_tokens:
                    for raw_line in node.get("lines") or []:
                        if raw_line:
                            meta_tokens = _tokenize_a2l_text(str(raw_line))
                            break
                sym_name = meta_tokens[0][0] if meta_tokens else ""
                if sym_name:
                    extra: Dict[str, str] = {}
                    for raw_line in node.get("lines") or []:
                        if not raw_line:
                            continue
                        toks = _tokenize_a2l_text(str(raw_line))
                        idx = 0
                        while idx < len(toks):
                            kw, quoted = toks[idx]
                            if not quoted and kw == "PHYS_UNIT" and idx + 1 < len(toks):
                                if toks[idx + 1][0]:
                                    extra["unit"] = toks[idx + 1][0]
                                idx += 2
                                continue
                            if not quoted and kw == "CALIBRATION_ACCESS" and idx + 1 < len(toks):
                                if toks[idx + 1][0]:
                                    extra["access"] = toks[idx + 1][0].lower()
                                idx += 2
                                continue
                            if not quoted and kw == "READ_WRITE":
                                extra["access"] = "read_write"
                                idx += 1
                                continue
                            idx += 1
                    extras_by_key[(sec_name, sym_name)] = extra
            children = node.get("children") or []
            if children:
                _walk(children)

    if sections:
        _walk(sections)

    result: List[Dict[str, Any]] = []
    for tag in tags:
        sec_name = str(tag.get("section") or "")
        sym_name = str(tag.get("name") or "")
        extra = extras_by_key.get((sec_name, sym_name))
        if not extra:
            result.append(tag)
            continue
        copied = dict(tag)
        if not copied.get("unit") and "unit" in extra:
            copied["unit"] = extra["unit"]
        if not copied.get("access") and "access" in extra:
            copied["access"] = extra["access"]
        result.append(copied)
    return result


def _format_axis_meta(axis_meta: Any) -> str:
    """Format ``axis_meta`` deterministically into a canonical comparable string."""
    if not axis_meta:
        return ""
    if isinstance(axis_meta, str):
        return axis_meta.strip()
    items = [axis_meta] if isinstance(axis_meta, Mapping) else list(axis_meta)
    rendered: List[str] = []
    for item in items:
        if isinstance(item, Mapping):
            header_tokens = item.get("header_tokens")
            if isinstance(header_tokens, (list, tuple)) and header_tokens:
                tok_text = " ".join(str(tok) for tok in header_tokens)
                ax_name = item.get("name")
                if ax_name and str(ax_name) != "UNKNOWN":
                    rendered.append(f"{ax_name}: {tok_text}")
                else:
                    rendered.append(tok_text)
            else:
                pairs = [
                    f"{k}={item[k]}"
                    for k in sorted(item.keys())
                    if item[k] is not None and str(item[k]) != ""
                ]
                if pairs:
                    rendered.append(", ".join(pairs))
        else:
            text = str(item).strip()
            if text:
                rendered.append(text)
    return "; ".join(rendered)


def _format_matrix_dim(value: Any) -> str:
    """Format ``matrix_dim`` canonically (integer, tuple/list, or string)."""
    if value is None:
        return ""
    if _is_int(value):
        return str(value)
    if isinstance(value, (list, tuple)):
        return "x".join(str(dim) for dim in value)
    return str(value).strip()


def _format_address(addr: Any) -> str:
    """Format an integer ECU address as uppercase 8-digit hex, preserving ``0x0``."""
    if _is_int(addr):
        return f"0x{addr:08X}"
    return ""


def _normalize_symbol_attrs(
    sym: Mapping[str, Any],
    compu_methods: Optional[Mapping[str, Dict[str, Any]]] = None,
) -> Dict[str, str]:
    """Normalize one symbol dict into the exact 19-key attribute dictionary."""
    conversion_raw = sym.get("conversion") or sym.get("compu_method_name")
    conversion = str(conversion_raw).strip() if conversion_raw is not None else ""

    bo_raw = sym.get("effective_byte_order")
    if bo_raw is None or str(bo_raw).strip() == "":
        endian_raw = sym.get("endian")
        if endian_raw is not None and str(endian_raw).strip() != "":
            bo = _normalize_byte_order(str(endian_raw)) or str(endian_raw).strip()
        else:
            bo = ""
    else:
        bo = _normalize_byte_order(str(bo_raw)) or str(bo_raw).strip()

    raw_unit = sym.get("unit")
    unit = str(raw_unit) if raw_unit is not None and str(raw_unit) != "" else ""
    if not unit and conversion and compu_methods:
        cm = compu_methods.get(conversion)
        if isinstance(cm, Mapping) and cm.get("unit"):
            unit = str(cm["unit"])

    length_val = sym.get("length")
    length_str = str(length_val) if _is_int(length_val) else (
        str(length_val).strip() if length_val is not None else ""
    )

    def _str_or_empty(key: str) -> str:
        val = sym.get(key)
        if val is None:
            return ""
        return str(val)

    def _stripped_or_empty(key: str) -> str:
        val = sym.get(key)
        if val is None:
            return ""
        return str(val).strip()

    return {
        "section": _stripped_or_empty("section"),
        "char_type": _stripped_or_empty("char_type"),
        "datatype": _stripped_or_empty("datatype"),
        "deposit": _stripped_or_empty("deposit"),
        "record_layout_name": _stripped_or_empty("record_layout_name"),
        "length": length_str,
        "conversion": conversion,
        "effective_byte_order": bo,
        "bit_org": _stripped_or_empty("bit_org"),
        "matrix_dim": _format_matrix_dim(sym.get("matrix_dim")),
        "axis_meta": _format_axis_meta(sym.get("axis_meta")),
        "address": _format_address(sym.get("address")),
        "lower_limit": _stripped_or_empty("lower_limit"),
        "upper_limit": _stripped_or_empty("upper_limit"),
        "unit": unit,
        "description": _str_or_empty("description"),
        "display_identifier": _str_or_empty("display_identifier"),
        "function_group": _stripped_or_empty("function_group"),
        "access": _stripped_or_empty("access"),
    }


def _classify_a2l_symbol_diff(
    name: str,
    sym_a: Optional[Dict[str, Any]],
    sym_b: Optional[Dict[str, Any]],
    *,
    compu_methods_a: Optional[Mapping[str, Dict[str, Any]]] = None,
    compu_methods_b: Optional[Mapping[str, Dict[str, Any]]] = None,
) -> A2lCompareRow:
    """
    Summary:
        Normalize a symbol's 19 attributes on sides A and B and classify the
        difference under strict ``breaking > address > limits > meta``
        precedence.

    Args:
        name (str): Symbol name.
        sym_a (Optional[Dict[str, Any]]): Symbol dict from A2L A, or ``None``.
        sym_b (Optional[Dict[str, Any]]): Symbol dict from A2L B, or ``None``.
        compu_methods_a (Optional[Mapping[str, Dict[str, Any]]]): Side A
            ``COMPU_METHOD`` table for unit fallback.
        compu_methods_b (Optional[Mapping[str, Dict[str, Any]]]): Side B
            ``COMPU_METHOD`` table for unit fallback.

    Returns:
        A2lCompareRow: Classified row with exact 1:1 keys between
        ``changed_fields`` and ``attrs_a``/``attrs_b`` (``{}`` on an absent
        side), signed ``addr_offset``, and ``kind = sym_b["section"]`` when
        both sides exist.

    Raises:
        None.

    Data Flow:
        - Normalize present side(s) into 19-key string attribute maps (with
          ``COMPU_METHOD`` unit fallback and canonical ``axis_meta``).
        - Compute ``addr_a``, ``addr_b``, and signed ``addr_offset``.
        - Handle single-side ``removed`` / ``added`` rows with empty absent
          attribute dict.
        - Collect every differing ``(field, val_a, val_b)`` in tier order and
          pick the highest-precedence risk tier.

    Dependencies:
        Uses:
            - :func:`_normalize_symbol_attrs`
            - :func:`format_signed_hex_offset`
        Used by:
            - :func:`compare_a2l_files`

    Example:
        >>> row = _classify_a2l_symbol_diff(
        ...     "X",
        ...     {"section": "CHARACTERISTIC", "address": 0x100},
        ...     {"section": "CHARACTERISTIC", "address": 0x120},
        ... )
        >>> (row.risk_tier, row.addr_offset)
        ('address', 32)
    """
    addr_a = (
        sym_a.get("address")
        if sym_a is not None and _is_int(sym_a.get("address"))
        else None
    )
    addr_b = (
        sym_b.get("address")
        if sym_b is not None and _is_int(sym_b.get("address"))
        else None
    )
    addr_offset = (
        addr_b - addr_a
        if addr_a is not None and addr_b is not None
        else None
    )

    if sym_a is not None and sym_b is None:
        attrs_a = _normalize_symbol_attrs(sym_a, compu_methods_a)
        kind = attrs_a["section"] or "UNKNOWN"
        return A2lCompareRow(
            name=name,
            kind=kind,
            risk_tier=A2L_RISK_REMOVED,
            addr_a=addr_a,
            addr_b=None,
            addr_offset=None,
            changed_fields=(),
            attrs_a=attrs_a,
            attrs_b={},
            note="removed from B",
        )

    if sym_a is None and sym_b is not None:
        attrs_b = _normalize_symbol_attrs(sym_b, compu_methods_b)
        kind = attrs_b["section"] or "UNKNOWN"
        return A2lCompareRow(
            name=name,
            kind=kind,
            risk_tier=A2L_RISK_ADDED,
            addr_a=None,
            addr_b=addr_b,
            addr_offset=None,
            changed_fields=(),
            attrs_a={},
            attrs_b=attrs_b,
            note="added in B",
        )

    assert sym_a is not None and sym_b is not None
    attrs_a = _normalize_symbol_attrs(sym_a, compu_methods_a)
    attrs_b = _normalize_symbol_attrs(sym_b, compu_methods_b)
    kind = attrs_b["section"] or attrs_a["section"] or "UNKNOWN"

    changed: List[Tuple[str, str, str]] = []
    changed_names: set[str] = set()
    for field_name in _ALL_ATTR_FIELDS:
        val_a = attrs_a[field_name]
        val_b = attrs_b[field_name]
        if val_a != val_b:
            changed.append((field_name, val_a, val_b))
            changed_names.add(field_name)

    if not changed:
        risk_tier = A2L_RISK_UNCHANGED
        note = "identical"
    elif any(f in changed_names for f in _BREAKING_FIELDS):
        risk_tier = A2L_RISK_BREAKING
        breaking_hit = [f for f in _BREAKING_FIELDS if f in changed_names]
        note = f"breaking: {', '.join(breaking_hit)}"
        if "address" in changed_names and addr_offset is not None:
            note += f" (addr {format_signed_hex_offset(addr_offset)})"
    elif "address" in changed_names:
        risk_tier = A2L_RISK_ADDRESS
        if addr_offset is not None:
            note = f"shifted {format_signed_hex_offset(addr_offset)}"
        else:
            note = f"address changed ({attrs_a['address'] or 'none'} -> {attrs_b['address'] or 'none'})"
    elif any(f in changed_names for f in _LIMITS_FIELDS):
        risk_tier = A2L_RISK_LIMITS
        lim_hit = [f for f in _LIMITS_FIELDS if f in changed_names]
        note = f"limits: {', '.join(lim_hit)}"
    else:
        risk_tier = A2L_RISK_META
        meta_hit = [f for f in _META_FIELDS if f in changed_names]
        note = f"meta: {', '.join(meta_hit)}"

    return A2lCompareRow(
        name=name,
        kind=kind,
        risk_tier=risk_tier,
        addr_a=addr_a,
        addr_b=addr_b,
        addr_offset=addr_offset,
        changed_fields=tuple(changed),
        attrs_a=attrs_a,
        attrs_b=attrs_b,
        note=note,
    )


def _clean_lines(lines: Optional[Sequence[Any]]) -> Tuple[str, ...]:
    """Normalize block body lines into stripped non-empty strings."""
    if not lines:
        return ()
    return tuple(str(line).strip() for line in lines if str(line).strip())


def _compu_method_key_and_summary(block: Mapping[str, Any]) -> Tuple[Tuple[Any, ...], str]:
    """Build canonical equality key and human summary for a ``COMPU_METHOD`` block."""
    conv = block.get("conversion_type")
    fmt = block.get("format")
    unit = block.get("unit")
    coeffs_linear = block.get("coeffs_linear")
    coeffs = block.get("coeffs")
    tab_ref = block.get("compu_tab_ref")
    formula = block.get("formula")
    long_id = block.get("long_identifier")
    lines = _clean_lines(block.get("lines"))
    meta_rest = str(block.get("_meta_rest") or "").strip()

    key = (
        conv,
        fmt,
        unit,
        tuple(coeffs_linear) if isinstance(coeffs_linear, (list, tuple)) else coeffs_linear,
        tuple(coeffs) if isinstance(coeffs, (list, tuple)) else coeffs,
        tab_ref,
        formula,
        long_id,
        lines,
        meta_rest if not lines else "",
    )

    if not lines and meta_rest:
        return key, meta_rest

    parts: List[str] = []
    if conv:
        parts.append(str(conv))
    if fmt:
        parts.append(f"fmt={fmt}")
    if unit:
        parts.append(f"unit={unit}")
    if coeffs_linear is not None:
        parts.append(f"coeffs_linear={list(coeffs_linear)}")
    if coeffs is not None:
        parts.append(f"coeffs={list(coeffs)}")
    if tab_ref:
        parts.append(f"tab_ref={tab_ref}")
    if formula:
        parts.append(f"formula={formula}")
    if long_id:
        parts.append(f"desc={long_id}")

    extra_lines: List[str] = []
    for line in lines:
        if line == '""':
            continue
        head = line.split(None, 1)[0]
        if head in _COMPU_STRUCTURED_KEYWORDS:
            continue
        extra_lines.append(line)

    summary = ", ".join(parts)
    if extra_lines:
        extra_text = "; ".join(extra_lines)
        summary = f"{summary}; {extra_text}" if summary else extra_text
    if not summary:
        summary = "; ".join(lines) or "(empty)"
    return key, summary


def _record_layout_key_and_summary(block: Mapping[str, Any]) -> Tuple[Tuple[Any, ...], str]:
    """Build canonical equality key and human summary for a ``RECORD_LAYOUT`` block."""
    lines = _clean_lines(block.get("lines"))
    byte_order = block.get("byte_order")
    tokens = tuple(str(t) for t in (block.get("tokens") or []))
    meta_rest = str(block.get("_meta_rest") or "").strip()
    key = (lines, byte_order, tokens if not lines else (), meta_rest if not lines else "")
    if lines:
        summary = "; ".join(lines)
    elif meta_rest:
        summary = meta_rest
    else:
        summary = " ".join(tokens) or "(empty)"
    if byte_order and "BYTE_ORDER" not in summary:
        summary = f"{summary} [byte_order={byte_order}]"
    return key, summary


def _compu_tab_key_and_summary(block: Mapping[str, Any]) -> Tuple[Tuple[Any, ...], str]:
    """Build canonical equality key and human summary for a ``COMPU_TAB``/``COMPU_VTAB`` block."""
    section = str(block.get("section") or "COMPU_TAB")
    kind = block.get("kind")
    entries = tuple(
        (item[0], item[1])
        for item in (block.get("entries") or [])
        if isinstance(item, (list, tuple)) and len(item) >= 2
    )
    lines = _clean_lines(block.get("lines"))
    meta_rest = str(block.get("_meta_rest") or "").strip()
    key = (section, kind, entries, lines, meta_rest if not lines else "")
    if lines:
        prefix = f"{section} ({len(entries)} entries): " if entries else f"{section}: "
        summary = prefix + "; ".join(lines)
    elif entries:
        summary = f"{section} ({len(entries)} entries): " + ", ".join(
            f"{x}->{y}" for x, y in entries
        )
    elif meta_rest:
        summary = f"{section}: {meta_rest}"
    else:
        summary = section
    return key, summary


def _memory_segment_key_and_summary(seg: Mapping[str, Any]) -> Tuple[Tuple[Any, ...], str]:
    """Build canonical equality key and human summary for a ``MEMORY_SEGMENT`` dict."""
    usage = seg.get("usage")
    kind = seg.get("kind")
    base = seg.get("base")
    size = seg.get("size")
    offset = seg.get("offset")
    raw_line = " ".join(str(seg.get("raw_first_line") or "").split())

    key = (usage, kind, base, size, offset, raw_line)
    parts: List[str] = []
    if usage:
        parts.append(str(usage))
    if kind:
        parts.append(str(kind))
    if _is_int(base):
        parts.append(f"base=0x{base:08X}")
    if _is_int(size):
        parts.append(f"size=0x{size:X}")
    if _is_int(offset):
        parts.append(f"offset={offset}")
    summary = " ".join(parts)
    if not summary:
        summary = raw_line or "(invalid segment)"
    return key, summary


def _diff_named_block_map(
    block_type: str,
    map_a: Mapping[str, Mapping[str, Any]],
    map_b: Mapping[str, Mapping[str, Any]],
    summarizer: Callable[[Mapping[str, Any]], Tuple[Tuple[Any, ...], str]],
) -> List[A2lBlockDiffRow]:
    """Diff two name-keyed block mappings, skipping ``None`` or blank names."""
    clean_a: Dict[str, Mapping[str, Any]] = {
        str(k): v for k, v in map_a.items() if k is not None and str(k).strip()
    }
    clean_b: Dict[str, Mapping[str, Any]] = {
        str(k): v for k, v in map_b.items() if k is not None and str(k).strip()
    }
    diffs: List[A2lBlockDiffRow] = []
    for name in sorted(set(clean_a) | set(clean_b)):
        ba = clean_a.get(name)
        bb = clean_b.get(name)
        if ba is not None and bb is None:
            _, sum_a = summarizer(ba)
            diffs.append(A2lBlockDiffRow(block_type, name, "removed", sum_a, ""))
        elif ba is None and bb is not None:
            _, sum_b = summarizer(bb)
            diffs.append(A2lBlockDiffRow(block_type, name, "added", "", sum_b))
        else:
            assert ba is not None and bb is not None
            key_a, sum_a = summarizer(ba)
            key_b, sum_b = summarizer(bb)
            if key_a != key_b:
                if sum_a == sum_b:
                    # Fallback when raw_first_line differs despite identical numeric fields.
                    raw_a = str(ba.get("raw_first_line") or "").strip()
                    raw_b = str(bb.get("raw_first_line") or "").strip()
                    if raw_a or raw_b:
                        sum_a = f"{sum_a} ({raw_a})" if raw_a else sum_a
                        sum_b = f"{sum_b} ({raw_b})" if raw_b else sum_b
                diffs.append(A2lBlockDiffRow(block_type, name, "changed", sum_a, sum_b))
    return diffs


def _index_memory_segments(sections: Sequence[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Extract named ``MEMORY_SEGMENT`` blocks via frozen ``extract_memory_segments``."""
    out: Dict[str, Dict[str, Any]] = {}
    for seg in extract_memory_segments(list(sections)):
        raw_name = seg.get("block_name")
        if raw_name is None or not str(raw_name).strip():
            continue
        out[str(raw_name)] = seg
    return out


def _attach_section_meta_rest(
    block_map: Mapping[str, Mapping[str, Any]],
    sections: Sequence[Dict[str, Any]],
    section_names: Tuple[str, ...],
) -> Dict[str, Dict[str, Any]]:
    """Attach trailing ``meta`` text after block name for single-line A2L blocks."""
    meta_by_name: Dict[str, str] = {}

    def _walk(nodes: Sequence[Dict[str, Any]]) -> None:
        for node in nodes:
            if node.get("name") in section_names:
                raw_meta = str(node.get("meta") or "").strip()
                if raw_meta:
                    toks = _tokenize_a2l_text(raw_meta)
                    if toks and toks[0][0]:
                        blk_name = toks[0][0]
                        if len(toks) > 1:
                            # Strip leading block name token from raw_meta.
                            if raw_meta.startswith('"'):
                                rest_idx = 1
                                while rest_idx < len(raw_meta):
                                    if raw_meta[rest_idx] == '"':
                                        k = rest_idx - 1
                                        bs = 0
                                        while k >= 1 and raw_meta[k] == "\\":
                                            bs += 1
                                            k -= 1
                                        if bs % 2 == 0:
                                            break
                                    rest_idx += 1
                                rest = (
                                    raw_meta[rest_idx + 1 :].strip()
                                    if rest_idx < len(raw_meta)
                                    else ""
                                )
                            else:
                                rest = raw_meta[len(blk_name) :].strip()
                            meta_by_name[blk_name] = rest
                        else:
                            meta_by_name[blk_name] = ""
            children = node.get("children") or []
            if children:
                _walk(children)

    if sections:
        _walk(sections)

    out: Dict[str, Dict[str, Any]] = {}
    for key, val in block_map.items():
        if key is None or not str(key).strip():
            continue
        k_str = str(key)
        entry = dict(val) if isinstance(val, Mapping) else {}
        if k_str in meta_by_name and meta_by_name[k_str]:
            entry["_meta_rest"] = meta_by_name[k_str]
        out[k_str] = entry
    return out


def _diff_a2l_blocks(
    parsed_a: Mapping[str, Any],
    parsed_b: Mapping[str, Any],
) -> Tuple[A2lBlockDiffRow, ...]:
    """
    Summary:
        Diff supporting A2L blocks (``COMPU_METHOD``, ``RECORD_LAYOUT``,
        ``COMPU_TAB``, and ``MEMORY_SEGMENT``) between two parsed A2L payloads.

    Args:
        parsed_a (Mapping[str, Any]): Parser payload for A2L A.
        parsed_b (Mapping[str, Any]): Parser payload for A2L B.

    Returns:
        Tuple[A2lBlockDiffRow, ...]: Deterministic sorted tuple of ``added``,
        ``removed``, and ``changed`` block rows.

    Raises:
        None.

    Data Flow:
        - Diff ``compu_methods_by_name``, ``record_layouts_by_name``, and
          ``compu_tabs_by_name`` dictionaries (preserving single-line ``meta``
          bodies when ``lines`` is empty).
        - Extract ``MEMORY_SEGMENT`` definitions via frozen
          :func:`s19_app.tui.a2l.extract_memory_segments`, skipping unnamed
          blocks safely.
        - Sort all block diffs by canonical block type rank then block name.

    Dependencies:
        Uses:
            - :func:`s19_app.tui.a2l.extract_memory_segments`
            - :func:`_diff_named_block_map`
        Used by:
            - :func:`compare_a2l_files`

    Example:
        >>> _diff_a2l_blocks({}, {})
        ()
    """
    sections_a = parsed_a.get("sections") or []
    sections_b = parsed_b.get("sections") or []
    diffs: List[A2lBlockDiffRow] = []
    diffs.extend(
        _diff_named_block_map(
            "COMPU_METHOD",
            _attach_section_meta_rest(
                parsed_a.get("compu_methods_by_name") or {},
                sections_a,
                ("COMPU_METHOD",),
            ),
            _attach_section_meta_rest(
                parsed_b.get("compu_methods_by_name") or {},
                sections_b,
                ("COMPU_METHOD",),
            ),
            _compu_method_key_and_summary,
        )
    )
    diffs.extend(
        _diff_named_block_map(
            "RECORD_LAYOUT",
            _attach_section_meta_rest(
                parsed_a.get("record_layouts_by_name") or {},
                sections_a,
                ("RECORD_LAYOUT",),
            ),
            _attach_section_meta_rest(
                parsed_b.get("record_layouts_by_name") or {},
                sections_b,
                ("RECORD_LAYOUT",),
            ),
            _record_layout_key_and_summary,
        )
    )
    diffs.extend(
        _diff_named_block_map(
            "COMPU_TAB",
            _attach_section_meta_rest(
                parsed_a.get("compu_tabs_by_name") or {},
                sections_a,
                ("COMPU_TAB", "COMPU_VTAB"),
            ),
            _attach_section_meta_rest(
                parsed_b.get("compu_tabs_by_name") or {},
                sections_b,
                ("COMPU_TAB", "COMPU_VTAB"),
            ),
            _compu_tab_key_and_summary,
        )
    )
    diffs.extend(
        _diff_named_block_map(
            "MEMORY_SEGMENT",
            _index_memory_segments(sections_a),
            _index_memory_segments(sections_b),
            _memory_segment_key_and_summary,
        )
    )
    diffs.sort(key=lambda row: (_BLOCK_TYPE_RANK.get(row.block_type, 99), row.name))
    return tuple(diffs)


def _index_symbols(
    symbols: Sequence[Dict[str, Any]],
) -> Tuple[Dict[str, Dict[str, Any]], Tuple[str, ...]]:
    """Index symbols by name (last wins) and collect sorted duplicate names."""
    by_name: Dict[str, Dict[str, Any]] = {}
    dup_names: List[str] = []
    for sym in symbols:
        raw_name = sym.get("name")
        if raw_name is None or str(raw_name) == "":
            continue
        name = str(raw_name)
        if name in by_name and name not in dup_names:
            dup_names.append(name)
        by_name[name] = sym
    return by_name, tuple(sorted(dup_names))


def _resolve_and_validate_a2l_path(
    raw_text: str,
    side_label: str,
    root: Path,
    max_bytes: int,
    resolver: PathResolver,
    diags: List[str],
) -> Optional[Path]:
    """Resolve and validate one A2L input path (NUL, existence, ``S_ISREG``, size cap)."""
    if not raw_text:
        diags.append(f"Could not resolve {side_label} path: {raw_text!r}")
        return None
    if "\x00" in raw_text:
        diags.append(f"{side_label} path contains an embedded NUL byte — refused.")
        return None
    try:
        resolved = resolver(Path(raw_text), root)
    except (ValueError, OSError, RuntimeError) as exc:
        diags.append(f"Invalid {side_label} path ({type(exc).__name__}: {exc})")
        return None
    if resolved is None:
        diags.append(f"Could not resolve {side_label} path: {raw_text!r}")
        return None
    try:
        st = os.stat(resolved)
    except (OSError, ValueError, RuntimeError) as exc:
        diags.append(f"Cannot stat {side_label} path ({type(exc).__name__}: {exc})")
        return None
    if not stat.S_ISREG(st.st_mode):
        diags.append(f"{side_label} path is not a regular file: {raw_text!r}")
        return None
    if st.st_size > max_bytes:
        diags.append(
            f"{side_label} file exceeds size limit ({st.st_size} bytes > "
            f"{max_bytes} bytes): {raw_text!r}"
        )
        return None
    return resolved


def compare_a2l_files(
    raw_path_a: str | Path,
    raw_path_b: str | Path,
    *,
    base_dir: Optional[Path] = None,
    max_bytes: int = DEFAULT_A2L_MAX_BYTES,
    allow_same_file: bool = False,
    resolver: Optional[PathResolver] = None,
    parser: A2lParser = parse_a2l_file,
) -> A2lCompareResult:
    """
    Summary:
        Validate, parse, and compare two ``.a2l`` files across all
        ``CHARACTERISTIC``, ``MEASUREMENT``, and ``AXIS_PTS`` symbols (19
        normalized attributes) and supporting blocks (``COMPU_METHOD``,
        ``RECORD_LAYOUT``, ``COMPU_TAB``, ``MEMORY_SEGMENT``). Never raises on
        missing paths, non-regular files, oversized files, identical files, or
        parse failures — every refusal returns ``refused=True`` with clear
        diagnostics.

    Args:
        raw_path_a (str | Path): Baseline A2L A path.
        raw_path_b (str | Path): Candidate A2L B path.
        base_dir (Optional[Path]): Base directory passed to ``resolver``;
            defaults to ``Path.cwd()``.
        max_bytes (int): Maximum allowed file size in bytes (must be positive;
            defaults to :data:`DEFAULT_A2L_MAX_BYTES`, 256 MiB). Files with
            ``st_size == max_bytes`` are allowed; ``st_size > max_bytes`` are
            refused before invoking ``parser``.
        allow_same_file (bool): When False (default), refuses comparing a file
            against itself (including via symlinks or hard links).
        resolver (Optional[PathResolver]): Path resolver; defaults to
            :func:`s19_app.tui.workspace.resolve_input_path`.
        parser (A2lParser): A2L parser callable; defaults to frozen
            :func:`s19_app.tui.a2l.parse_a2l_file`.

    Returns:
        A2lCompareResult: Deterministic triage-ordered comparison payload or
        refused result.

    Raises:
        None: Validation, same-file, size-cap, and parser errors produce a
        refused :class:`A2lCompareResult`.

    Data Flow:
        - Validate ``max_bytes``, paths (NUL guard, ``os.stat`` +
          ``stat.S_ISREG``, ``st_size <= max_bytes``), and canonical same-file
          guard strictly BEFORE calling ``parser``.
        - Parse both files via ``parser``, isolating raised exceptions and
          silent fatal parse failures (zero tags, zero sections, non-empty
          errors) as refusals.
        - Extract ``CHARACTERISTIC``/``MEASUREMENT`` tags plus ``AXIS_PTS``
          symbols via :func:`_extract_axis_pts_symbols` and track duplicates.
        - Classify the union of symbol names via
          :func:`_classify_a2l_symbol_diff`, sort by risk tier then name, and
          compute ``addr_min`` / ``addr_max`` preserving ``0x0``.
        - Diff supporting blocks via :func:`_diff_a2l_blocks`.

    Dependencies:
        Uses:
            - :func:`s19_app.tui.a2l.parse_a2l_file`
            - :func:`s19_app.tui.a2l.extract_memory_segments`
            - :func:`s19_app.tui.workspace.resolve_input_path`
            - :func:`_extract_axis_pts_symbols`
            - :func:`_classify_a2l_symbol_diff`
            - :func:`_diff_a2l_blocks`
        Used by:
            - Wave 2 Inc 4 A2L Compare A3 TUI panel
            - :mod:`s19_app.tui.services.artifact_diff_report_service`

    Example:
        >>> # see examples/case_00_public/ASAP2_Demo_V161.a2l vs V171.a2l
    """
    if not _is_int(max_bytes) or max_bytes <= 0:
        return _refused_a2l_compare(
            [f"Invalid max_bytes limit ({max_bytes!r}) — must be a positive integer."]
        )

    if resolver is None:
        from ..workspace import resolve_input_path

        resolver = resolve_input_path
    root = base_dir if base_dir is not None else Path.cwd()

    text_a = str(raw_path_a).strip()
    text_b = str(raw_path_b).strip()
    res_diags: List[str] = []

    path_a = _resolve_and_validate_a2l_path(text_a, "A2L A", root, max_bytes, resolver, res_diags)
    path_b = _resolve_and_validate_a2l_path(text_b, "A2L B", root, max_bytes, resolver, res_diags)
    if res_diags or path_a is None or path_b is None:
        return _refused_a2l_compare(res_diags)

    if not allow_same_file:
        try:
            same_file = path_a.resolve() == path_b.resolve() or os.path.samefile(path_a, path_b)
        except (OSError, ValueError, RuntimeError) as exc:
            return _refused_a2l_compare(
                [f"Cannot canonicalize A2L paths ({type(exc).__name__}: {exc})"]
            )
        if same_file:
            return _refused_a2l_compare(
                [
                    f"A2L A and A2L B resolve to the same file ({path_a.name}) — "
                    "pick two distinct .a2l files."
                ]
            )

    try:
        parsed_a = parser(path_a)
    except Exception as exc:  # noqa: BLE001 — isolation boundary
        return _refused_a2l_compare([f"A2L A parse failed ({type(exc).__name__}: {exc})"])
    try:
        parsed_b = parser(path_b)
    except Exception as exc:  # noqa: BLE001 — isolation boundary
        return _refused_a2l_compare([f"A2L B parse failed ({type(exc).__name__}: {exc})"])

    if not isinstance(parsed_a, Mapping):
        return _refused_a2l_compare(["A2L A parser returned an invalid payload."])
    if not isinstance(parsed_b, Mapping):
        return _refused_a2l_compare(["A2L B parser returned an invalid payload."])

    tags_a = list(parsed_a.get("tags") or [])
    sections_a = list(parsed_a.get("sections") or [])
    errors_a = tuple(str(err) for err in (parsed_a.get("errors") or []))
    if not tags_a and not sections_a and errors_a:
        return _refused_a2l_compare(
            [f"A2L A fatal parse error: {errors_a[0]}"], errors_a=errors_a
        )

    tags_b = list(parsed_b.get("tags") or [])
    sections_b = list(parsed_b.get("sections") or [])
    errors_b = tuple(str(err) for err in (parsed_b.get("errors") or []))
    if not tags_b and not sections_b and errors_b:
        return _refused_a2l_compare(
            [f"A2L B fatal parse error: {errors_b[0]}"],
            errors_a=errors_a,
            errors_b=errors_b,
        )

    cm_a: Mapping[str, Dict[str, Any]] = parsed_a.get("compu_methods_by_name") or {}
    cm_b: Mapping[str, Dict[str, Any]] = parsed_b.get("compu_methods_by_name") or {}
    rl_a: Mapping[str, Dict[str, Any]] = parsed_a.get("record_layouts_by_name") or {}
    rl_b: Mapping[str, Dict[str, Any]] = parsed_b.get("record_layouts_by_name") or {}

    enriched_a = _enrich_tag_body_keywords(tags_a, sections_a)
    enriched_b = _enrich_tag_body_keywords(tags_b, sections_b)
    axis_a = _extract_axis_pts_symbols(sections_a, cm_a, rl_a)
    axis_b = _extract_axis_pts_symbols(sections_b, cm_b, rl_b)

    all_syms_a = enriched_a + axis_a
    all_syms_b = enriched_b + axis_b
    by_name_a, dups_a = _index_symbols(all_syms_a)
    by_name_b, dups_b = _index_symbols(all_syms_b)

    rows: List[A2lCompareRow] = [
        _classify_a2l_symbol_diff(
            name,
            by_name_a.get(name),
            by_name_b.get(name),
            compu_methods_a=cm_a,
            compu_methods_b=cm_b,
        )
        for name in sorted(set(by_name_a) | set(by_name_b))
    ]
    rows.sort(key=lambda row: (_RISK_RANK.get(row.risk_tier, 99), row.name, row.kind))

    counts = _empty_counts()
    addrs: List[int] = []
    for row in rows:
        counts[row.risk_tier] = counts.get(row.risk_tier, 0) + 1
        if _is_int(row.addr_a):
            assert row.addr_a is not None
            addrs.append(row.addr_a)
        if _is_int(row.addr_b):
            assert row.addr_b is not None
            addrs.append(row.addr_b)

    addr_min: Optional[int] = min(addrs) if addrs else None
    addr_max: Optional[int] = max(addrs) if addrs else None

    block_diffs = _diff_a2l_blocks(parsed_a, parsed_b)

    notes: List[str] = []
    if dups_a:
        notes.append(f"A2L A contains duplicate symbol names (last wins): {', '.join(dups_a)}")
    if dups_b:
        notes.append(f"A2L B contains duplicate symbol names (last wins): {', '.join(dups_b)}")

    ref_a = A2lFileRef(
        label=path_a.name,
        path=str(path_a),
        total_symbols=len(all_syms_a),
        parse_errors=len(errors_a),
        duplicate_names=dups_a,
    )
    ref_b = A2lFileRef(
        label=path_b.name,
        path=str(path_b),
        total_symbols=len(all_syms_b),
        parse_errors=len(errors_b),
        duplicate_names=dups_b,
    )

    return A2lCompareResult(
        a2l_a=ref_a,
        a2l_b=ref_b,
        rows=tuple(rows),
        block_diffs=block_diffs,
        counts=counts,
        errors_a=errors_a,
        errors_b=errors_b,
        addr_min=addr_min,
        addr_max=addr_max,
        diagnostics=tuple(notes),
        refused=False,
    )
