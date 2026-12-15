"""Headless ASAM CDFX-to-A2L reconciliation service and target adapters.

Pure headless service (zero ``textual``, ``rich``, ``insight_style``, or
``logging`` imports) that reconciles a parsed :class:`CdfxDocument` against a
loaded A2L payload and optional firmware ``mem_map`` via
:mod:`s19_app.tui.a2l_definition`, producing an immutable
:class:`CdfxImportPlan` plus three canonical target adapters:

1. :func:`build_patch_change_document` — canonical v2.0 ``s19app-changeset``
   (``kind="change"``) for Patch Staging Sheet / apply.
2. :func:`build_check_change_document` — canonical v2.0 ``s19app-changeset``
   (``kind="check"``) for Check Spec ``.chk.json`` / ``run_check_document``.
3. :func:`build_watchlist_symbols` — ordered deduplicated tuple of A2L-present
   symbol names for A2L Explorer watchlists.
"""

from __future__ import annotations

import json
import math
import shutil
import struct
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ...validation.model import ValidationIssue, ValidationSeverity
from ..a2l_definition import (
    AxisDefinition,
    Definition,
    Encoded,
    Limits,
    Refusal,
    _bounded_message,
    _echo,
    _element_indexes,
    _limit_greater,
    _limit_less,
    _limit_zero_abs_tol,
    _operator_echo,
    _parse_number_text,
    decode_definition,
    decode_values,
    describe_definitions,
    display_text,
    encode_definition,
    encode_values,
)
from ..changes.io import (
    DEFAULT_CHANGE_FILE_NAME,
    FORMAT_ID,
    FORMAT_VERSION,
    MF_WRITE_CONTAINMENT,
    parse_change_document,
)
from ..changes.model import CHANGES_ARTIFACT, ChangeDocument, ChangeEntry
from ..changes.validate import collision_issues
from ..workspace import (
    WORKAREA_PATCHES,
    WorkareaContainmentError,
    _private_stage_dir,
    copy_into_workarea,
    ensure_workarea,
)
from .cdfx_reader import (
    CDFX_UNSUPPORTED_CATEGORY,
    CdfxAxisData,
    CdfxDocument,
    CdfxHistoryEntry,
    CdfxInstance,
    CdfxOrigin,
)
from .flow_model import FUNNEL_NAME_RE, substitute_funnel

#: Reconciliation status tokens for :class:`CdfxImportItem` (public contract).
CDFX_STATUS_READY = "ready"
CDFX_STATUS_WARNING = "warning"
CDFX_STATUS_BLOCKED = "blocked"
CDFX_STATUS_UNCHANGED = "unchanged"

#: Ordered reconciliation status tuple (highest triage priority first).
CDFX_STATUS_ORDER: Tuple[str, ...] = (
    CDFX_STATUS_BLOCKED,
    CDFX_STATUS_WARNING,
    CDFX_STATUS_READY,
    CDFX_STATUS_UNCHANGED,
)

#: Unit strings treated as unspecified placeholders when comparing CDFX vs A2L.
_PLACEHOLDER_UNITS: frozenset[str] = frozenset({"", "-"})

#: Integer struct formats used to seed ``NO_AXIS_PTS_*`` count bytes.
_COUNT_STRUCT_FMT: Dict[str, str] = {
    "UBYTE": "B",
    "SBYTE": "b",
    "UWORD": "H",
    "SWORD": "h",
    "ULONG": "I",
    "SLONG": "i",
    "A_UINT64": "Q",
    "A_INT64": "q",
}

#: Allowed ``(cdfx_category -> allowed A2L Definition.kind set)`` pairings.
_CATEGORY_TO_A2L_KINDS: Dict[str, frozenset[str]] = {
    "VALUE": frozenset({"number", "enum"}),
    "BOOLEAN": frozenset({"number", "enum"}),
    "ASCII": frozenset({"text"}),
    "VAL_BLK": frozenset({"array"}),
    "CURVE": frozenset({"curve"}),
    "MAP": frozenset({"map"}),
}


@dataclass(frozen=True)
class CdfxImportItem:
    """
    Summary:
        One CDFX calibration instance reconciled against the loaded A2L and
        optional firmware memory map.

    Args:
        short_name (str): CDFX ``<SHORT-NAME>`` / A2L symbol name.
        long_name (str): CDFX ``<LONG-NAME>`` description.
        category (str): Normalized CDFX category token.
        feature_ref (str): CDFX ``<SW-FEATURE-REF>`` feature group.
        variant_id (str): CDFX ``<SW-VARIANT>`` variant tag.
        status (str): One of :data:`CDFX_STATUS_ORDER`.
        address (Optional[int]): Target ECU memory address when resolved.
        byte_length (Optional[int]): Total encoded record length in bytes.
        encoded_bytes (Tuple[int, ...]): Raw ECU target bytes (empty when
            ``status == "blocked"``).
        a2l_unit (str): Physical unit declared in the A2L definition.
        cdfx_unit (str): Physical unit declared in the CDFX instance.
        values_preview (str): Compact human-readable preview of CDFX values.
        values_raw (Tuple[str, ...]): Flattened raw CDFX value strings.
        axis_x (Optional[CdfxAxisData]): Parsed CDFX X-axis container.
        axis_y (Optional[CdfxAxisData]): Parsed CDFX Y-axis container.
        flags (Tuple[str, ...]): Calibration workflow flags (e.g. ``LOCKED``).
        history (Tuple[CdfxHistoryEntry, ...]): Calibration change history.
        warnings (Tuple[str, ...]): Non-blocking warnings (soft limits, unit
            mismatch, ``LOCKED`` flag).
        block_reason (str): Blocking explanation when ``status == "blocked"``,
            otherwise ``""``.
        a2l_present (bool): ``True`` when the symbol exists in the loaded A2L.
        can_stamp_symbol (bool): ``True`` when ``changes.io`` symbol resolution
            matches ``address`` and ``len(encoded_bytes)`` cleanly.
        line_no (int): 1-based XML line number of the source ``<SW-INSTANCE>``.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Created by :func:`_reconcile_one_instance` inside
          :func:`reconcile_cdfx_with_a2l`.
        - Consumed by target builders and MD/HTML report writers.

    Dependencies:
        Uses:
            - CdfxAxisData
            - CdfxHistoryEntry
        Used by:
            - CdfxImportPlan
            - artifact_diff_report_service
    """

    short_name: str
    long_name: str
    category: str
    feature_ref: str
    variant_id: str
    status: str
    address: Optional[int]
    byte_length: Optional[int]
    encoded_bytes: Tuple[int, ...]
    a2l_unit: str
    cdfx_unit: str
    values_preview: str
    values_raw: Tuple[str, ...]
    axis_x: Optional[CdfxAxisData]
    axis_y: Optional[CdfxAxisData]
    flags: Tuple[str, ...]
    history: Tuple[CdfxHistoryEntry, ...]
    warnings: Tuple[str, ...]
    block_reason: str
    a2l_present: bool
    can_stamp_symbol: bool
    line_no: int


@dataclass(frozen=True)
class CdfxImportPlan:
    """
    Summary:
        Complete reconciled CDFX import plan ready for Patch, Check, Watchlist,
        and MD/HTML report generation.

    Args:
        source_label (str): Display label of the parsed ``.cdfx`` file.
        source_path (str): Path string recorded by :func:`parse_cdfx_file`.
        origin (CdfxOrigin): Normalized provenance from
            ``<SW-INSTANCE-TREE-ORIGIN>``.
        items (Tuple[CdfxImportItem, ...]): Reconciled items in CDFX document
            order.
        counts (Dict[str, int]): Item counts keyed by every token in
            :data:`CDFX_STATUS_ORDER`.
        diagnostics (Tuple[str, ...]): Plan-level refusal or parse diagnostics.
        refused (bool): ``True`` when reconciliation was refused (e.g. refused
            CDFX document, missing A2L, or A2L with parse errors).
        a2l_tag_index (Dict[str, Tuple[int, Optional[int]]]): Raw A2L tag
            ``(address, length)`` lookup recorded during reconciliation.

    Returns:
        None: Frozen dataclass container.

    Raises:
        None.

    Data Flow:
        - Returned by :func:`reconcile_cdfx_with_a2l`.
        - Consumed by :func:`build_patch_change_document`,
          :func:`build_check_change_document`, :func:`build_watchlist_symbols`,
          and :mod:`s19_app.tui.services.artifact_diff_report_service`.

    Dependencies:
        Uses:
            - CdfxOrigin
            - CdfxImportItem
        Used by:
            - build_patch_change_document
            - build_check_change_document
            - build_watchlist_symbols
            - artifact_diff_report_service
    """

    source_label: str
    source_path: str
    origin: CdfxOrigin
    items: Tuple[CdfxImportItem, ...]
    counts: Dict[str, int]
    diagnostics: Tuple[str, ...]
    refused: bool = False
    a2l_tag_index: Dict[str, Tuple[int, Optional[int]]] = field(default_factory=dict)


def _empty_counts() -> Dict[str, int]:
    """Return a zeroed status count dict with every canonical status key."""
    return {status: 0 for status in CDFX_STATUS_ORDER}


def _refused_plan(
    doc: Optional[CdfxDocument],
    diagnostics: Sequence[str],
) -> CdfxImportPlan:
    """Construct a fail-closed refused :class:`CdfxImportPlan`."""
    return CdfxImportPlan(
        source_label=doc.label if doc is not None else "",
        source_path=doc.path if doc is not None else "",
        origin=doc.origin if doc is not None else CdfxOrigin(),
        items=(),
        counts=_empty_counts(),
        diagnostics=tuple(diagnostics),
        refused=True,
        a2l_tag_index={},
    )


def _has_full_span(
    mem_map: Optional[Mapping[int, int]],
    address: int,
    length: int,
) -> bool:
    """Return ``True`` when ``mem_map`` contains every byte in ``[address, address + length)``."""
    if mem_map is None or length <= 0:
        return False
    return all((address + offset) in mem_map for offset in range(length))


def _encode_count_bytes(
    count: int,
    datatype: str,
    byte_order: str,
) -> Optional[bytes]:
    """Pack an integer axis point count using the A2L ``NO_AXIS_PTS_*`` datatype."""
    fmt = _COUNT_STRUCT_FMT.get(datatype)
    if fmt is None:
        return None
    prefix = ">" if byte_order == "big" else "<"
    try:
        return struct.pack(f"{prefix}{fmt}", count)
    except struct.error:
        return None


def _decode_count_bytes(
    raw: bytes,
    datatype: str,
    byte_order: str,
) -> Optional[int]:
    """Unpack an integer axis point count from ``raw``."""
    fmt = _COUNT_STRUCT_FMT.get(datatype)
    if fmt is None:
        return None
    prefix = ">" if byte_order == "big" else "<"
    try:
        return int(struct.unpack(f"{prefix}{fmt}", raw)[0])
    except struct.error:
        return None


def _seed_axis_count_if_needed(
    buf: Dict[int, int],
    base_address: int,
    axis: AxisDefinition,
    *,
    force_seed: bool,
) -> None:
    """Seed ``NO_AXIS_PTS_*`` bytes in ``buf`` to ``axis.point_count`` when needed."""
    if (
        axis.count_offset is None
        or not axis.count_datatype
        or axis.point_count is None
    ):
        return
    packed = _encode_count_bytes(
        axis.point_count, axis.count_datatype, axis.points.byte_order
    )
    if packed is None:
        return
    start = base_address + axis.count_offset
    if not force_seed:
        current_raw = bytes(buf.get(start + i, 0) & 0xFF for i in range(len(packed)))
        current_val = _decode_count_bytes(
            current_raw, axis.count_datatype, axis.points.byte_order
        )
        if current_val == axis.point_count:
            return
    for offset, byte_val in enumerate(packed):
        buf[start + offset] = byte_val


def _build_working_image(
    definition: Definition,
    mem_map: Optional[Mapping[int, int]],
) -> Dict[int, int]:
    """
    Summary:
        Build a read-only working byte image spanning ``definition`` and any
        referenced ``COM_AXIS`` objects so :mod:`a2l_definition` encoders run
        cleanly even when ``mem_map`` is ``None`` or sparse.

    Args:
        definition (Definition): Validated A2L definition with non-null address
            and positive byte length.
        mem_map (Optional[Mapping[int, int]]): Optional loaded firmware memory
            map.

    Returns:
        Dict[int, int]: Working address-to-byte map containing ``definition``'s
        span and every ``COM_AXIS`` ``axis_object_record`` span, with
        ``NO_AXIS_PTS_*`` count fields pre-seeded to ``axis.point_count``.

    Raises:
        None.

    Data Flow:
        - Copy existing bytes from ``mem_map`` for ``[address, address + byte_length)``,
          filling absent addresses with ``0``.
        - For each ``COM_AXIS`` with an ``axis_object_record``, copy/zero its
          span and seed ``NO_AXIS_PTS_*`` when missing or mismatched.
        - For each ``STD_AXIS`` with ``count_offset``, seed ``NO_AXIS_PTS_*``
          when ``mem_map`` lacks the span or does not hold ``point_count``.

    Dependencies:
        Uses:
            - _has_full_span
            - _seed_axis_count_if_needed
        Used by:
            - _reconcile_one_instance
    """
    assert definition.address is not None and definition.byte_length is not None
    buf: Dict[int, int] = {}
    has_def_span = _has_full_span(mem_map, definition.address, definition.byte_length)
    for offset in range(definition.byte_length):
        addr = definition.address + offset
        buf[addr] = (
            (mem_map[addr] & 0xFF) if (mem_map is not None and addr in mem_map) else 0
        )

    for axis in definition.axes:
        if axis.axis_kind == "COM_AXIS" and axis.axis_object_record is not None:
            rec = axis.axis_object_record
            if rec.address is not None and rec.byte_length is not None and rec.byte_length > 0:
                has_rec = _has_full_span(mem_map, rec.address, rec.byte_length)
                for offset in range(rec.byte_length):
                    addr = rec.address + offset
                    buf[addr] = (
                        (mem_map[addr] & 0xFF)
                        if (mem_map is not None and addr in mem_map)
                        else 0
                    )
                _seed_axis_count_if_needed(
                    buf, rec.address, axis, force_seed=(not has_rec)
                )
        elif axis.axis_kind == "STD_AXIS":
            _seed_axis_count_if_needed(
                buf, definition.address, axis, force_seed=(not has_def_span)
            )
    return buf


def _format_values_preview(inst: CdfxInstance) -> str:
    """Build a compact single-line human preview of an instance's CDFX values."""
    if not inst.values:
        return "-"
    if inst.category in ("VALUE", "BOOLEAN", "ASCII") and len(inst.values) == 1:
        return inst.values[0]
    if inst.value_rows and len(inst.value_rows) > 1:
        n_rows = len(inst.value_rows)
        n_cols = len(inst.value_rows[0])
        sample = ", ".join(inst.values[:6])
        tail = ", ..." if len(inst.values) > 6 else ""
        return f"{n_rows}x{n_cols} [{sample}{tail}]"
    sample = ", ".join(inst.values[:6])
    tail = ", ..." if len(inst.values) > 6 else ""
    return f"[{sample}{tail}]"


def _build_raw_tag_index(
    a2l_data: Mapping[str, Any],
) -> Tuple[Dict[str, dict], Dict[str, Tuple[int, Optional[int]]]]:
    """
    Summary:
        Build case-insensitive and exact tag indexes mirroring
        ``changes.io._symbol_name_index`` (first match wins).

    Args:
        a2l_data (Mapping[str, Any]): Loaded A2L parse payload.

    Returns:
        Tuple[Dict[str, dict], Dict[str, Tuple[int, Optional[int]]]]:
        ``(tags_by_lower, a2l_tag_index)`` where ``tags_by_lower`` maps
        lowercased tag name to raw tag dict and ``a2l_tag_index`` maps
        canonical tag name to ``(address, length)``.

    Raises:
        None.

    Data Flow:
        - Walk ``a2l_data.get("tags") or []`` keeping the first entry per
          lowercased name so ``can_stamp_symbol`` matches ``changes.io``.

    Dependencies:
        Used by:
            - reconcile_cdfx_with_a2l
    """
    by_lower: Dict[str, dict] = {}
    tag_index: Dict[str, Tuple[int, Optional[int]]] = {}
    for tag in a2l_data.get("tags") or []:
        if not isinstance(tag, dict):
            continue
        name = str(tag.get("name") or "").strip()
        if not name:
            continue
        by_lower.setdefault(name.lower(), tag)
        addr = tag.get("address")
        length = tag.get("length")
        if isinstance(addr, int) and not isinstance(addr, bool):
            clean_len = (
                length
                if isinstance(length, int) and not isinstance(length, bool)
                else None
            )
            tag_index.setdefault(name, (addr, clean_len))
    return by_lower, tag_index


def _can_stamp_symbol(
    short_name: str,
    address: int,
    byte_length: int,
    raw_tags_by_lower: Mapping[str, dict],
) -> bool:
    """Return ``True`` only when ``changes.io`` resolves ``short_name`` to ``(address, byte_length)``."""
    tag = raw_tags_by_lower.get(short_name.strip().lower())
    if tag is None:
        return False
    tag_addr = tag.get("address")
    tag_len = tag.get("length")
    if not isinstance(tag_addr, int) or isinstance(tag_addr, bool):
        return False
    if not isinstance(tag_len, int) or isinstance(tag_len, bool):
        return False
    return tag_addr == address and tag_len == byte_length


def _limit_tolerance_for(definition: Definition) -> Tuple[bool, float]:
    """Return ``(float_tol, abs_tol)`` matching :func:`a2l_definition._check_limits`."""
    float_tol = (
        definition.kind != "enum"
        and definition.conversion_type != "TAB_VERB"
        and definition.datatype != "FLOAT32_IEEE"
        and (
            definition.datatype == "FLOAT64_IEEE"
            or (
                definition.conversion_type is not None
                and definition.conversion_type != "IDENTICAL"
            )
        )
    )
    abs_tol = _limit_zero_abs_tol(definition) if float_tol else 0.0
    return float_tol, abs_tol


def _relax_definition_limits(definition: Definition) -> Definition:
    """Return a copy of ``definition`` (and its axes) clearing ONLY regular
    declared ``limits`` on numeric definitions/axes while preserving
    ``extended_limits`` unconditionally so ``A2L-DEF-EXTENDED`` stays hard."""
    no_limits = Limits(None, None, "", "")
    relaxed_axes = tuple(
        replace(
            axis,
            points=(
                replace(axis.points, limits=no_limits)
                if axis.points.kind == "number"
                and axis.points.conversion_type != "TAB_VERB"
                else axis.points
            ),
        )
        for axis in definition.axes
    )
    relax_self = (
        definition.kind in ("number", "array", "curve", "map")
        and definition.conversion_type != "TAB_VERB"
    )
    return replace(
        definition,
        limits=no_limits if relax_self else definition.limits,
        axes=relaxed_axes,
    )


def _check_scalar_limits(
    definition: Definition,
    value_text: str,
    warnings: List[str],
) -> Tuple[bool, bool]:
    """Check one finite numeric scalar against ``definition.limits``; return
    ``(below_warned, above_warned)``."""
    if definition.kind != "number":
        return False, False
    parsed = _parse_number_text(value_text)
    if parsed is None or not math.isfinite(parsed):
        return False, False
    float_tol, abs_tol = _limit_tolerance_for(definition)
    below_warned = False
    above_warned = False
    limits = definition.limits
    echo_val = _operator_echo(value_text)
    if limits.lower is not None and _limit_less(
        parsed,
        limits.lower,
        definition.datatype,
        float_tol=float_tol,
        abs_tol=abs_tol,
    ):
        warnings.append(
            _bounded_message(
                f"Value {echo_val} is below A2L lower limit {_operator_echo(limits.lower_text)}"
            )
        )
        below_warned = True
    if limits.upper is not None and _limit_greater(
        parsed,
        limits.upper,
        definition.datatype,
        float_tol=float_tol,
        abs_tol=abs_tol,
    ):
        warnings.append(
            _bounded_message(
                f"Value {echo_val} exceeds A2L upper limit {_operator_echo(limits.upper_text)}"
            )
        )
        above_warned = True
    return below_warned, above_warned


def _check_series_limits(
    target_def: Definition,
    values: Sequence[str],
    label: str,
    warnings: List[str],
) -> Tuple[bool, bool]:
    """Check a sequence of finite numeric value strings against ``target_def.limits``;
    return ``(below_warned, above_warned)``."""
    limits = target_def.limits
    float_tol, abs_tol = _limit_tolerance_for(target_def)
    below_vals: List[Tuple[float, str]] = []
    above_vals: List[Tuple[float, str]] = []
    for raw in values:
        parsed = _parse_number_text(raw)
        if parsed is None or not math.isfinite(parsed):
            continue
        if limits.lower is not None and _limit_less(
            parsed,
            limits.lower,
            target_def.datatype,
            float_tol=float_tol,
            abs_tol=abs_tol,
        ):
            below_vals.append((parsed, raw))
        if limits.upper is not None and _limit_greater(
            parsed,
            limits.upper,
            target_def.datatype,
            float_tol=float_tol,
            abs_tol=abs_tol,
        ):
            above_vals.append((parsed, raw))
    if below_vals:
        min_text = _operator_echo(min(below_vals, key=lambda pair: pair[0])[1])
        warnings.append(
            _bounded_message(
                f"{len(below_vals)} {label} value(s) below A2L lower limit "
                f"{_operator_echo(limits.lower_text)} (min {min_text})"
            )
        )
    if above_vals:
        max_text = _operator_echo(max(above_vals, key=lambda pair: pair[0])[1])
        warnings.append(
            _bounded_message(
                f"{len(above_vals)} {label} value(s) exceed A2L upper limit "
                f"{_operator_echo(limits.upper_text)} (max {max_text})"
            )
        )
    return bool(below_vals), bool(above_vals)


def _post_encode_value_text(
    target_def: Definition,
    rendered_text: str,
    phys: float,
    bound: float,
    bound_text: str,
) -> str:
    """Format a post-encode physical value, falling back to ``:.15g`` when a
    coarse A2L ``FORMAT`` renders the overrun identically (or numerically equal,
    such as ``-0.00`` vs ``0.0``) to the bound."""
    parsed_rendered = _parse_number_text(rendered_text)
    if (
        rendered_text == bound_text
        or display_text(target_def, bound) == rendered_text
        or (parsed_rendered is not None and parsed_rendered == bound)
    ):
        return _operator_echo(f"{phys:.15g}")
    return _operator_echo(rendered_text)


def _check_post_encode_scalar_limits(
    definition: Definition,
    a2l_data: dict,
    working_image: Mapping[int, int],
    encoded: Encoded,
    warned_sides: Tuple[bool, bool],
    warnings: List[str],
) -> None:
    """Check the decoded physical scalar against any unwarned declared limit."""
    if definition.kind != "number":
        return
    limits = definition.limits
    check_lo = not warned_sides[0] and limits.lower is not None
    check_hi = not warned_sides[1] and limits.upper is not None
    if not check_lo and not check_hi:
        return
    written_image = dict(working_image)
    for offset, byte in enumerate(encoded.data):
        written_image[encoded.address + offset] = byte
    decoded = decode_definition(definition, a2l_data, written_image)
    if isinstance(decoded, Refusal):
        return
    phys = decoded.value
    if isinstance(phys, bool) or not isinstance(phys, (int, float)) or not math.isfinite(phys):
        return
    float_tol, abs_tol = _limit_tolerance_for(definition)
    if check_lo and _limit_less(
        phys,
        limits.lower,
        definition.datatype,
        float_tol=float_tol,
        abs_tol=abs_tol,
    ):
        val_txt = _post_encode_value_text(
            definition, decoded.text, phys, limits.lower, limits.lower_text
        )
        warnings.append(
            _bounded_message(
                f"Rounded stored value {val_txt} is below A2L lower limit "
                f"{_operator_echo(limits.lower_text)}"
            )
        )
    if check_hi and _limit_greater(
        phys,
        limits.upper,
        definition.datatype,
        float_tol=float_tol,
        abs_tol=abs_tol,
    ):
        val_txt = _post_encode_value_text(
            definition, decoded.text, phys, limits.upper, limits.upper_text
        )
        warnings.append(
            _bounded_message(
                f"Rounded stored value {val_txt} exceeds A2L upper limit "
                f"{_operator_echo(limits.upper_text)}"
            )
        )


def _check_post_encode_multi_limits(
    definition: Definition,
    a2l_data: dict,
    working_image: Mapping[int, int],
    encoded: Encoded,
    elem_warned: Tuple[bool, bool],
    axis_checks: Sequence[Tuple[AxisDefinition, bool, bool]],
    warnings: List[str],
) -> None:
    """Check decoded physical multi-element values and CDFX-supplied ``STD_AXIS``
    points against any unwarned declared limits."""
    elem_limits = definition.limits
    elem_lo = (
        definition.conversion_type != "TAB_VERB"
        and not elem_warned[0]
        and elem_limits.lower is not None
    )
    elem_hi = (
        definition.conversion_type != "TAB_VERB"
        and not elem_warned[1]
        and elem_limits.upper is not None
    )
    active_axes: List[Tuple[AxisDefinition, bool, bool]] = []
    for axis, ax_lo_warned, ax_hi_warned in axis_checks:
        if axis.points.conversion_type == "TAB_VERB":
            continue
        ax_lim = axis.points.limits
        need_lo = not ax_lo_warned and ax_lim.lower is not None
        need_hi = not ax_hi_warned and ax_lim.upper is not None
        if need_lo or need_hi:
            active_axes.append((axis, need_lo, need_hi))
    if not (elem_lo or elem_hi) and not active_axes:
        return

    written_image = dict(working_image)
    for offset, byte in enumerate(encoded.data):
        written_image[encoded.address + offset] = byte
    decoded = decode_values(definition, a2l_data, written_image)
    if isinstance(decoded, Refusal):
        return

    def _scan_cells(
        target_def: Definition,
        cells: Sequence[Any],
        need_lo: bool,
        need_hi: bool,
        label: str,
    ) -> None:
        limits = target_def.limits
        float_tol, abs_tol = _limit_tolerance_for(target_def)
        below_vals: List[Tuple[float, str]] = []
        above_vals: List[Tuple[float, str]] = []
        for cell in cells:
            if isinstance(cell, Refusal):
                continue
            phys = cell.value
            if isinstance(phys, bool) or not isinstance(phys, (int, float)) or not math.isfinite(phys):
                continue
            if need_lo and limits.lower is not None and _limit_less(
                phys,
                limits.lower,
                target_def.datatype,
                float_tol=float_tol,
                abs_tol=abs_tol,
            ):
                below_vals.append((phys, cell.text))
            if need_hi and limits.upper is not None and _limit_greater(
                phys,
                limits.upper,
                target_def.datatype,
                float_tol=float_tol,
                abs_tol=abs_tol,
            ):
                above_vals.append((phys, cell.text))
        if below_vals and limits.lower is not None:
            min_phys, min_raw_txt = min(below_vals, key=lambda pair: pair[0])
            min_disp = _post_encode_value_text(
                target_def, min_raw_txt, min_phys, limits.lower, limits.lower_text
            )
            warnings.append(
                _bounded_message(
                    f"{len(below_vals)} rounded {label} value(s) below A2L lower limit "
                    f"{_operator_echo(limits.lower_text)} (min {min_disp})"
                )
            )
        if above_vals and limits.upper is not None:
            max_phys, max_raw_txt = max(above_vals, key=lambda pair: pair[0])
            max_disp = _post_encode_value_text(
                target_def, max_raw_txt, max_phys, limits.upper, limits.upper_text
            )
            warnings.append(
                _bounded_message(
                    f"{len(above_vals)} rounded {label} value(s) exceed A2L upper limit "
                    f"{_operator_echo(limits.upper_text)} (max {max_disp})"
                )
            )

    if elem_lo or elem_hi:
        _scan_cells(definition, decoded.values, elem_lo, elem_hi, "element")
    if active_axes:
        decoded_axes_by_letter = {da.letter: da for da in decoded.axes}
        for axis, need_lo, need_hi in active_axes:
            da = decoded_axes_by_letter.get(axis.letter)
            if da is not None and da.points is not None:
                _scan_cells(
                    axis.points, da.points, need_lo, need_hi, f"axis {axis.letter}"
                )


def _normalize_boolean_value(
    raw_val: str,
    definition: Definition,
) -> Tuple[Optional[str], Optional[str]]:
    """Normalize a CDFX ``BOOLEAN`` value for enum or numeric A2L definitions."""
    trimmed = raw_val.strip()
    if definition.kind == "enum":
        return trimmed, None
    lowered = trimmed.lower()
    if lowered in ("true", "1"):
        return "1", None
    if lowered in ("false", "0"):
        return "0", None
    return None, f"Invalid BOOLEAN value '{trimmed}' for numeric A2L symbol"


def _build_multi_element_edit(
    inst: CdfxInstance,
    definition: Definition,
    warnings: List[str],
) -> Tuple[Optional[Dict[tuple, str]], List[str], List[Tuple[AxisDefinition, List[str]]], Optional[str]]:
    """
    Summary:
        Validate element count, 2D ``<VG>`` shape, and axis counts for
        ``VAL_BLK``, ``CURVE``, and ``MAP`` instances and assemble the
        :func:`encode_values` edit dictionary.

    Args:
        inst (CdfxInstance): Parsed multi-element CDFX instance.
        definition (Definition): Matching A2L array/curve/map definition.

    Returns:
        Tuple[Optional[Dict[tuple, str]], List[str], List[Tuple[AxisDefinition, List[str]]], Optional[str]]:
        ``(edit_dict, element_value_texts, std_axis_checks, block_reason)``.
        On mismatch, ``edit_dict`` is ``None`` and ``block_reason`` explains why.

    Raises:
        None.

    Data Flow:
        - Verify ``len(inst.values) == definition.element_count``.
        - Map 1D, 2D (supporting Y-outer ``(ny x nx)``, X-outer ``(nx x ny)``,
          or flat ``<V>``), or 3D+ values onto ``definition.shape`` indices.
        - Validate ``axis_x`` / ``axis_y`` counts against ``definition.axes``
          and include axis edits only for ``STD_AXIS`` with ``has_points``.

    Dependencies:
        Uses:
            - a2l_definition._element_indexes
        Used by:
            - _encode_multi_element_instance
    """
    if not definition.shape or not definition.element_count or definition.element_count <= 0:
        return None, [], [], "A2L multi-element definition lacks a valid shape"

    if len(inst.values) != definition.element_count:
        return (
            None,
            [],
            [],
            f"Element count mismatch: CDFX has {len(inst.values)} value(s), "
            f"A2L expects {definition.element_count} (shape {definition.shape})",
        )

    edit: Dict[tuple, str] = {}
    elem_texts: List[str] = []

    if len(definition.shape) == 1:
        if inst.value_rows and len(inst.value_rows) > 1:
            return (
                None,
                [],
                [],
                f"Shape mismatch: CDFX provides {len(inst.value_rows)} 2D <VG> row(s) "
                f"for 1D A2L shape {definition.shape}",
            )
        for idx, raw in enumerate(inst.values):
            val = raw.strip()
            edit[(idx,)] = val
            elem_texts.append(val)
    elif len(definition.shape) == 2:
        nx, ny = definition.shape
        if inst.value_rows:
            row_lengths = {len(row) for row in inst.value_rows}
            if len(row_lengths) != 1:
                return (
                    None,
                    [],
                    [],
                    "Shape mismatch: ragged 2D <VG> value groups in CDFX",
                )
            n_rows = len(inst.value_rows)
            n_cols = len(inst.value_rows[0])
            if (n_cols, n_rows) == (nx, ny):
                for y in range(ny):
                    for x in range(nx):
                        val = inst.value_rows[y][x].strip()
                        edit[(x, y)] = val
                        elem_texts.append(val)
            elif (n_rows, n_cols) == (nx, ny):
                for x in range(nx):
                    for y in range(ny):
                        val = inst.value_rows[x][y].strip()
                        edit[(x, y)] = val
                        elem_texts.append(val)
            else:
                return (
                    None,
                    [],
                    [],
                    f"2D shape mismatch: CDFX has {n_rows}x{n_cols}, "
                    f"A2L expects {nx}x{ny}",
                )
        else:
            for pos, raw in zip(_element_indexes(definition.shape), inst.values):
                val = raw.strip()
                edit[pos] = val
                elem_texts.append(val)
    else:
        for pos, raw in zip(_element_indexes(definition.shape), inst.values):
            val = raw.strip()
            edit[pos] = val
            elem_texts.append(val)

    a2l_axes_by_letter = {axis.letter: axis for axis in definition.axes}
    std_axis_checks: List[Tuple[AxisDefinition, List[str]]] = []

    for letter, cdfx_axis in (("X", inst.axis_x), ("Y", inst.axis_y)):
        if cdfx_axis is None:
            continue
        a2l_axis = a2l_axes_by_letter.get(letter)
        if a2l_axis is None:
            return (
                None,
                [],
                [],
                f"CDFX supplies axis {letter}, but A2L '{definition.name}' has no {letter} axis",
            )
        if cdfx_axis.points:
            if (
                a2l_axis.point_count is not None
                and len(cdfx_axis.points) != a2l_axis.point_count
            ):
                return (
                    None,
                    [],
                    [],
                    f"Axis {letter} point count mismatch: CDFX has {len(cdfx_axis.points)}, "
                    f"A2L expects {a2l_axis.point_count}",
                )
            if a2l_axis.axis_kind == "STD_AXIS" and a2l_axis.has_points:
                pts_clean: List[str] = []
                for k, pt in enumerate(cdfx_axis.points):
                    pt_val = pt.strip()
                    edit[(letter, k)] = pt_val
                    pts_clean.append(pt_val)
                std_axis_checks.append((a2l_axis, pts_clean))
            elif a2l_axis.axis_kind == "COM_AXIS":
                ref_suffix = (
                    f" ({_echo(a2l_axis.axis_object)})"
                    if a2l_axis.axis_object
                    else ""
                )
                warnings.append(
                    _bounded_message(
                        f"Axis {letter} inline CDFX points ({len(cdfx_axis.points)}) ignored "
                        f"because A2L axis is COM_AXIS{ref_suffix}; edit the shared AXIS_PTS separately"
                    )
                )
            else:
                warnings.append(
                    _bounded_message(
                        f"Axis {letter} inline CDFX points ({len(cdfx_axis.points)}) ignored "
                        f"because A2L axis is {_echo(a2l_axis.axis_kind)} (not stored in this record)"
                    )
                )

    return edit, elem_texts, std_axis_checks, None


def _encode_scalar_instance(
    inst: CdfxInstance,
    definition: Definition,
    a2l_data: dict,
    working_image: Mapping[int, int],
    warnings: List[str],
) -> Tuple[Optional[Encoded], Optional[str]]:
    """Encode a ``VALUE``, ``BOOLEAN``, or ``ASCII`` CDFX instance into raw ECU bytes."""
    if len(inst.values) != 1:
        return (
            None,
            f"Scalar {inst.category} expects exactly 1 value, got {len(inst.values)}",
        )
    if inst.axis_x is not None or inst.axis_y is not None:
        return (
            None,
            f"Scalar {inst.category} must not declare axis containers",
        )

    if inst.category == "ASCII":
        encoded = encode_definition(definition, a2l_data, inst.values[0], working_image)
        if isinstance(encoded, Refusal):
            return None, f"[{encoded.code}] {encoded.message}"
        return encoded, None

    if inst.category == "BOOLEAN":
        norm_val, err = _normalize_boolean_value(inst.values[0], definition)
        if err is not None or norm_val is None:
            return None, err or "Invalid BOOLEAN value"
        val_text = norm_val
    else:
        val_text = inst.values[0].strip()

    warned_sides = _check_scalar_limits(definition, val_text, warnings)
    encode_def = _relax_definition_limits(definition)
    encoded = encode_definition(
        encode_def,
        a2l_data,
        val_text,
        working_image,
        round_to_nearest=True,
    )
    if isinstance(encoded, Refusal):
        return None, f"[{encoded.code}] {encoded.message}"
    if encoded.notices:
        seen = set(warnings)
        for notice in encoded.notices:
            if notice not in seen:
                warnings.append(notice)
                seen.add(notice)
    _check_post_encode_scalar_limits(
        definition, a2l_data, working_image, encoded, warned_sides, warnings
    )
    return encoded, None


def _encode_multi_element_instance(
    inst: CdfxInstance,
    definition: Definition,
    a2l_data: dict,
    working_image: Mapping[int, int],
    warnings: List[str],
) -> Tuple[Optional[Encoded], Optional[str]]:
    """Encode a ``VAL_BLK``, ``CURVE``, or ``MAP`` CDFX instance into raw ECU bytes."""
    edit, elem_texts, std_axis_checks, shape_err = _build_multi_element_edit(
        inst, definition, warnings
    )
    if shape_err is not None or edit is None:
        return None, shape_err or "Invalid multi-element shape"

    elem_warned = (False, False)
    if definition.conversion_type != "TAB_VERB":
        elem_warned = _check_series_limits(definition, elem_texts, "element", warnings)
    axis_checks: List[Tuple[AxisDefinition, bool, bool]] = []
    for axis, pts_clean in std_axis_checks:
        if axis.points.conversion_type != "TAB_VERB":
            ax_lo, ax_hi = _check_series_limits(
                axis.points,
                pts_clean,
                f"axis {axis.letter}",
                warnings,
            )
            axis_checks.append((axis, ax_lo, ax_hi))

    encode_def = _relax_definition_limits(definition)
    encoded = encode_values(
        encode_def,
        a2l_data,
        edit,
        working_image,
        round_to_nearest=True,
    )
    if isinstance(encoded, Refusal):
        return None, f"[{encoded.code}] {encoded.message}"
    if encoded.notices:
        seen = set(warnings)
        for notice in encoded.notices:
            if notice not in seen:
                warnings.append(notice)
                seen.add(notice)
    _check_post_encode_multi_limits(
        definition,
        a2l_data,
        working_image,
        encoded,
        elem_warned,
        axis_checks,
        warnings,
    )
    return encoded, None


def _make_blocked_item(
    inst: CdfxInstance,
    *,
    reason: str,
    definition: Optional[Definition],
    a2l_present: bool,
) -> CdfxImportItem:
    """Create a ``blocked`` :class:`CdfxImportItem` with zero encoded bytes."""
    return CdfxImportItem(
        short_name=inst.short_name,
        long_name=inst.long_name,
        category=inst.category,
        feature_ref=inst.feature_ref,
        variant_id=inst.variant_id,
        status=CDFX_STATUS_BLOCKED,
        address=definition.address if definition is not None else None,
        byte_length=definition.byte_length if definition is not None else None,
        encoded_bytes=(),
        a2l_unit=definition.unit if definition is not None else "",
        cdfx_unit=inst.unit,
        values_preview=_format_values_preview(inst),
        values_raw=inst.values,
        axis_x=inst.axis_x,
        axis_y=inst.axis_y,
        flags=inst.flags,
        history=inst.history,
        warnings=(),
        block_reason=reason,
        a2l_present=a2l_present,
        can_stamp_symbol=False,
        line_no=inst.line_no,
    )


def _reconcile_one_instance(
    inst: CdfxInstance,
    *,
    definition: Optional[Definition],
    a2l_data: dict,
    mem_map: Optional[Mapping[int, int]],
    raw_tags_by_lower: Mapping[str, dict],
    is_duplicate: bool,
) -> CdfxImportItem:
    """
    Summary:
        Reconcile a single parsed :class:`CdfxInstance` against its A2L
        :class:`Definition` and optional ``mem_map``, returning one classified
        :class:`CdfxImportItem`.

    Args:
        inst (CdfxInstance): Parsed CDFX instance.
        definition (Optional[Definition]): A2L definition from
            ``describe_definitions``, or ``None``.
        a2l_data (dict): Loaded A2L parse payload.
        mem_map (Optional[Mapping[int, int]]): Optional firmware byte map.
        raw_tags_by_lower (Mapping[str, dict]): Lowercased raw A2L tag map.
        is_duplicate (bool): ``True`` when an earlier instance already used the
            same ``short_name``.

    Returns:
        CdfxImportItem: Reconciled item with status in :data:`CDFX_STATUS_ORDER`.

    Raises:
        None.

    Data Flow:
        - Apply fail-closed block gates (missing name, duplicate, unsupported
          category, parse diagnostic, standalone ``COM_AXIS``, absent in A2L,
          ``MEASUREMENT``, ``Definition.refusal``, ``shared_with``, ``bit_mask``
          without ``mem_map``, category mismatch).
        - Construct working image buffer and encode physical values to raw ECU
          bytes (relaxing soft limits when warnings apply while keeping datatype,
          enum, precision, ASCII, and monotony failures blocked).
        - Collect unit mismatch (ignoring ``""``/``"-"`` placeholders) and
          ``LOCKED`` flag warnings.
        - Classify ``warning`` > ``unchanged`` (matching ``mem_map``) > ``ready``.

    Dependencies:
        Uses:
            - _make_blocked_item
            - _build_working_image
            - _encode_scalar_instance
            - _encode_multi_element_instance
            - _can_stamp_symbol
            - _has_full_span
        Used by:
            - reconcile_cdfx_with_a2l
    """
    a2l_present = bool(definition is not None and definition.section)

    if not inst.short_name:
        return _make_blocked_item(
            inst,
            reason=inst.parse_diagnostic or "Missing <SHORT-NAME> in CDFX instance",
            definition=None,
            a2l_present=False,
        )

    if is_duplicate:
        return _make_blocked_item(
            inst,
            reason=f"Duplicate SHORT-NAME '{inst.short_name}' in CDFX document",
            definition=definition,
            a2l_present=a2l_present,
        )

    if inst.category == CDFX_UNSUPPORTED_CATEGORY:
        return _make_blocked_item(
            inst,
            reason=inst.parse_diagnostic or "Unsupported CDFX category",
            definition=definition,
            a2l_present=a2l_present,
        )

    if inst.parse_diagnostic:
        return _make_blocked_item(
            inst,
            reason=inst.parse_diagnostic,
            definition=definition,
            a2l_present=a2l_present,
        )

    if inst.category == "COM_AXIS":
        return _make_blocked_item(
            inst,
            reason="Standalone COM_AXIS instance cannot be directly flash-patched (Phase 1)",
            definition=definition,
            a2l_present=a2l_present,
        )

    if definition is None or not a2l_present:
        return _make_blocked_item(
            inst,
            reason=f"Symbol '{inst.short_name}' is not present in the loaded A2L",
            definition=definition,
            a2l_present=False,
        )

    if definition.section == "MEASUREMENT":
        return _make_blocked_item(
            inst,
            reason=(
                f"Symbol '{inst.short_name}' is an A2L MEASUREMENT (RAM) "
                "and cannot be flash-patched"
            ),
            definition=definition,
            a2l_present=True,
        )

    if definition.refusal is not None:
        return _make_blocked_item(
            inst,
            reason=f"[{definition.refusal.code}] {definition.refusal.message}",
            definition=definition,
            a2l_present=True,
        )

    if definition.shared_with is not None:
        addr_txt = (
            f"0x{definition.address:X}"
            if definition.address is not None
            else "(none)"
        )
        return _make_blocked_item(
            inst,
            reason=(
                f"Address {addr_txt} overlaps shared A2L symbol "
                f"'{definition.shared_with}' (A2L-DEF-OVERLAP)"
            ),
            definition=definition,
            a2l_present=True,
        )

    if (
        definition.address is None
        or definition.byte_length is None
        or definition.byte_length <= 0
    ):
        return _make_blocked_item(
            inst,
            reason="A2L definition lacks a valid address or byte length",
            definition=definition,
            a2l_present=True,
        )

    if definition.bit_mask is not None and not _has_full_span(
        mem_map, definition.address, definition.byte_length
    ):
        mask_txt = definition.bit_mask_text or hex(definition.bit_mask)
        return _make_blocked_item(
            inst,
            reason=(
                f"Bit-masked symbol ({mask_txt}) requires loaded firmware bytes "
                "(mem_map) to preserve unmasked bits"
            ),
            definition=definition,
            a2l_present=True,
        )

    if inst.category in ("CURVE", "MAP") and not _has_full_span(
        mem_map, definition.address, definition.byte_length
    ):
        cdfx_axes_by_letter = {"X": inst.axis_x, "Y": inst.axis_y}
        for a2l_axis in definition.axes:
            if a2l_axis.axis_kind == "STD_AXIS" and a2l_axis.has_points:
                cdfx_ax = cdfx_axes_by_letter.get(a2l_axis.letter)
                if cdfx_ax is None or not cdfx_ax.points:
                    return _make_blocked_item(
                        inst,
                        reason=(
                            f"Embedded STD_AXIS {a2l_axis.letter} breakpoints omitted in CDFX "
                            "and no loaded firmware bytes (mem_map) cover this record"
                        ),
                        definition=definition,
                        a2l_present=True,
                    )

    allowed_kinds = _CATEGORY_TO_A2L_KINDS.get(inst.category)
    if allowed_kinds is None or definition.kind not in allowed_kinds:
        a2l_kind_label = definition.char_type or definition.kind or "(unknown)"
        return _make_blocked_item(
            inst,
            reason=(
                f"Category mismatch: CDFX '{inst.category}' is incompatible with "
                f"A2L '{a2l_kind_label}'"
            ),
            definition=definition,
            a2l_present=True,
        )

    working_image = _build_working_image(definition, mem_map)
    warnings: List[str] = []

    if inst.category in ("VALUE", "BOOLEAN", "ASCII"):
        encoded, encode_err = _encode_scalar_instance(
            inst, definition, a2l_data, working_image, warnings
        )
    else:
        encoded, encode_err = _encode_multi_element_instance(
            inst, definition, a2l_data, working_image, warnings
        )

    if encode_err is not None or encoded is None:
        return _make_blocked_item(
            inst,
            reason=encode_err or "Failed to encode CDFX values",
            definition=definition,
            a2l_present=True,
        )

    encoded_bytes = tuple(encoded.data)

    a2l_unit = (definition.unit or "").strip()
    cdfx_unit = (inst.unit or "").strip()
    if (
        cdfx_unit not in _PLACEHOLDER_UNITS
        and a2l_unit not in _PLACEHOLDER_UNITS
        and cdfx_unit != a2l_unit
    ):
        warnings.append(f"Unit mismatch: CDFX '{cdfx_unit}' vs A2L '{a2l_unit}'")

    if any(flag.strip().upper() == "LOCKED" for flag in inst.flags):
        warnings.append("CDFX instance carries LOCKED calibration flag")

    if warnings:
        status = CDFX_STATUS_WARNING
    elif _has_full_span(mem_map, encoded.address, len(encoded_bytes)):
        assert mem_map is not None
        current_bytes = tuple(
            mem_map[encoded.address + i] & 0xFF for i in range(len(encoded_bytes))
        )
        status = (
            CDFX_STATUS_UNCHANGED
            if encoded_bytes == current_bytes
            else CDFX_STATUS_READY
        )
    else:
        status = CDFX_STATUS_READY

    stampable = _can_stamp_symbol(
        inst.short_name,
        encoded.address,
        len(encoded_bytes),
        raw_tags_by_lower,
    )

    return CdfxImportItem(
        short_name=inst.short_name,
        long_name=inst.long_name,
        category=inst.category,
        feature_ref=inst.feature_ref,
        variant_id=inst.variant_id,
        status=status,
        address=encoded.address,
        byte_length=len(encoded_bytes),
        encoded_bytes=encoded_bytes,
        a2l_unit=definition.unit,
        cdfx_unit=inst.unit,
        values_preview=_format_values_preview(inst),
        values_raw=inst.values,
        axis_x=inst.axis_x,
        axis_y=inst.axis_y,
        flags=inst.flags,
        history=inst.history,
        warnings=tuple(warnings),
        block_reason="",
        a2l_present=True,
        can_stamp_symbol=stampable,
        line_no=inst.line_no,
    )


def reconcile_cdfx_with_a2l(
    doc: CdfxDocument,
    a2l_data: Optional[dict],
    mem_map: Optional[Mapping[int, int]] = None,
) -> CdfxImportPlan:
    """
    Summary:
        Reconcile every calibration instance in ``doc`` against ``a2l_data``
        and an optional firmware ``mem_map``, encoding physical values to raw
        ECU bytes and classifying each item into ``ready``, ``warning``,
        ``blocked``, or ``unchanged``.

    Args:
        doc (CdfxDocument): Parsed CDFX document from :func:`parse_cdfx_file`.
        a2l_data (Optional[dict]): Loaded A2L parse payload from
            ``parse_a2l_file``.
        mem_map (Optional[Mapping[int, int]]): Optional loaded firmware
            address-to-byte map used for bit-mask preservation and
            ``unchanged`` detection.

    Returns:
        CdfxImportPlan: Immutable reconciliation plan containing per-item
        statuses, raw encoded bytes, counts across :data:`CDFX_STATUS_ORDER`,
        provenance, and diagnostics. Returns a refused plan when ``doc`` is
        refused or ``a2l_data`` is missing or carries parse errors.

    Raises:
        None.

    Data Flow:
        - Gate refused documents and missing/error A2L payloads fail-closed.
        - Build raw tag index and call ``describe_definitions`` once for all
          unique non-empty ``SHORT-NAME`` values.
        - Reconcile each instance in document order via
          :func:`_reconcile_one_instance`, blocking duplicate ``SHORT-NAME``
          occurrences.
        - Aggregate canonical status counts and package :class:`CdfxImportPlan`.

    Dependencies:
        Uses:
            - a2l_definition.describe_definitions
            - _build_raw_tag_index
            - _reconcile_one_instance
        Used by:
            - build_patch_change_document
            - build_check_change_document
            - build_watchlist_symbols
            - artifact_diff_report_service.generate_cdfx_import_report
            - Wave 3 CDFX Import TUI (Inc 6)

    Example:
        >>> plan = reconcile_cdfx_with_a2l(CdfxDocument(refused=True), None)
        >>> plan.refused
        True
    """
    if doc is None or doc.refused:
        diags = (
            doc.diagnostics
            if doc is not None and doc.diagnostics
            else ("CDFX document was refused — cannot reconcile.",)
        )
        return _refused_plan(doc, diags)

    if not isinstance(a2l_data, dict) or not a2l_data:
        return _refused_plan(
            doc,
            ("No loaded A2L data available — load an A2L file before reconciling CDFX.",),
        )

    a2l_errors = a2l_data.get("errors") or []
    if a2l_errors:
        return _refused_plan(
            doc,
            (
                f"Loaded A2L carries {len(a2l_errors)} parse error(s) — "
                "refusing CDFX reconciliation.",
            ),
        )

    raw_tags_by_lower, a2l_tag_index = _build_raw_tag_index(a2l_data)

    unique_names: List[str] = []
    seen_for_describe: set[str] = set()
    for inst in doc.instances:
        if inst.short_name and inst.short_name not in seen_for_describe:
            seen_for_describe.add(inst.short_name)
            unique_names.append(inst.short_name)

    definitions: Dict[str, Definition] = (
        describe_definitions(unique_names, a2l_data) if unique_names else {}
    )

    items: List[CdfxImportItem] = []
    counts = _empty_counts()
    seen_names: set[str] = set()
    for inst in doc.instances:
        is_dup = bool(inst.short_name and inst.short_name in seen_names)
        if inst.short_name:
            seen_names.add(inst.short_name)
        item = _reconcile_one_instance(
            inst,
            definition=definitions.get(inst.short_name) if inst.short_name else None,
            a2l_data=a2l_data,
            mem_map=mem_map,
            raw_tags_by_lower=raw_tags_by_lower,
            is_duplicate=is_dup,
        )
        items.append(item)
        counts[item.status] = counts.get(item.status, 0) + 1

    return CdfxImportPlan(
        source_label=doc.label,
        source_path=doc.path,
        origin=doc.origin,
        items=tuple(items),
        counts=counts,
        diagnostics=doc.diagnostics,
        refused=False,
        a2l_tag_index=a2l_tag_index,
    )


def _select_plan_items(
    plan: CdfxImportPlan,
    selected_names: Optional[Sequence[str]],
) -> List[CdfxImportItem]:
    """Return items from ``plan`` filtered by ``selected_names`` in document order."""
    if plan.refused:
        return []
    if selected_names is None:
        return list(plan.items)
    wanted = set(selected_names)
    return [item for item in plan.items if item.short_name in wanted]


def _entry_collides(candidate: ChangeEntry, accepted: Sequence[ChangeEntry]) -> bool:
    """Return ``True`` if ``candidate`` shares an address or overlaps any accepted entry."""
    a_start, a_end = candidate.addressed_range
    for existing in accepted:
        b_start, b_end = existing.addressed_range
        if candidate.address == existing.address or (a_start < b_end and b_start < a_end):
            return True
    return False


def _build_change_document(
    plan: CdfxImportPlan,
    *,
    kind: str,
    selected_names: Optional[Sequence[str]] = None,
) -> ChangeDocument:
    """
    Summary:
        Assemble a canonical v2.0 ``s19app-changeset`` :class:`ChangeDocument`
        (``kind="change"`` or ``kind="check"``) from selected non-blocked CDFX
        items with zero intra-document collisions.

    Args:
        plan (CdfxImportPlan): Reconciled CDFX import plan.
        kind (str): Document discriminator (``"change"`` or ``"check"``).
        selected_names (Optional[Sequence[str]]): Optional subset of symbol
            names to include; ``None`` selects all eligible items in ``plan``.

    Returns:
        ChangeDocument: Canonical v2.0 document with ``entry_type="bytes"``,
        ``encoding="utf-8"``, ``value_mode="text"``, ``symbol`` stamped only
        when ``item.can_stamp_symbol`` is ``True``, and zero collisions.

    Raises:
        None.

    Data Flow:
        - Filter ``plan.items`` via :func:`_select_plan_items`.
        - Exclude ``blocked`` items and any item lacking address or bytes.
        - Construct ``ChangeEntry("bytes", ...)`` and skip any overlapping
          collision partner, verifying final output via ``collision_issues``.

    Dependencies:
        Uses:
            - _select_plan_items
            - _entry_collides
            - changes.model.ChangeDocument / ChangeEntry
            - changes.io.FORMAT_ID / FORMAT_VERSION
            - changes.validate.collision_issues
        Used by:
            - build_patch_change_document
            - build_check_change_document
    """
    accepted: List[ChangeEntry] = []
    for item in _select_plan_items(plan, selected_names):
        if (
            item.status == CDFX_STATUS_BLOCKED
            or item.address is None
            or not item.encoded_bytes
        ):
            continue
        candidate = ChangeEntry(
            entry_type="bytes",
            address=item.address,
            encoded_bytes=item.encoded_bytes,
            value=None,
            symbol=item.short_name if item.can_stamp_symbol else None,
        )
        if _entry_collides(candidate, accepted):
            continue
        accepted.append(candidate)

    issues = collision_issues(accepted)
    return ChangeDocument(
        format=FORMAT_ID,
        version=FORMAT_VERSION,
        kind=kind,
        encoding="utf-8",
        value_mode="text",
        entries=accepted,
        issues=issues,
        source_path=None,
    )


def build_patch_change_document(
    plan: CdfxImportPlan,
    selected_names: Optional[Sequence[str]] = None,
) -> ChangeDocument:
    """
    Summary:
        Build a canonical v2.0 Patch Staging Sheet ``ChangeDocument``
        (``kind="change"``) from selected non-blocked items in ``plan``.

    Args:
        plan (CdfxImportPlan): Reconciled CDFX import plan.
        selected_names (Optional[Sequence[str]]): Optional symbol filter;
            ``None`` includes every non-blocked item in ``plan``.

    Returns:
        ChangeDocument: Canonical v2.0 ``kind="change"`` document ready for
        ``serialize_change_document`` / Patch Editor staging with zero errors.

    Raises:
        None.

    Data Flow:
        - Delegates to :func:`_build_change_document` with ``kind="change"``.

    Dependencies:
        Uses:
            - _build_change_document
        Used by:
            - Wave 3 CDFX Import TUI (Inc 6)

    Example:
        >>> doc = build_patch_change_document(reconcile_cdfx_with_a2l(CdfxDocument(refused=True), None))
        >>> (doc.kind, doc.entries)
        ('change', [])
    """
    return _build_change_document(plan, kind="change", selected_names=selected_names)


def build_check_change_document(
    plan: CdfxImportPlan,
    selected_names: Optional[Sequence[str]] = None,
) -> ChangeDocument:
    """
    Summary:
        Build a canonical v2.0 Check Spec ``ChangeDocument`` (``kind="check"``)
        compatible with ``.chk.json`` and ``changes.check.run_check_document``
        from selected non-blocked items in ``plan``.

    Args:
        plan (CdfxImportPlan): Reconciled CDFX import plan.
        selected_names (Optional[Sequence[str]]): Optional symbol filter;
            ``None`` includes every non-blocked item in ``plan``.

    Returns:
        ChangeDocument: Canonical v2.0 ``kind="check"`` document ready for
        ``serialize_change_document`` and ``run_check_document``.

    Raises:
        None.

    Data Flow:
        - Delegates to :func:`_build_change_document` with ``kind="check"``.

    Dependencies:
        Uses:
            - _build_change_document
        Used by:
            - Wave 3 CDFX Import TUI (Inc 6)

    Example:
        >>> doc = build_check_change_document(reconcile_cdfx_with_a2l(CdfxDocument(refused=True), None))
        >>> (doc.kind, doc.entries)
        ('check', [])
    """
    return _build_change_document(plan, kind="check", selected_names=selected_names)


def build_watchlist_symbols(
    plan: CdfxImportPlan,
    selected_names: Optional[Sequence[str]] = None,
) -> Tuple[str, ...]:
    """
    Summary:
        Extract the ordered, deduplicated tuple of A2L-present symbol names
        from selected items in ``plan`` for an A2L Explorer watchlist.

    Args:
        plan (CdfxImportPlan): Reconciled CDFX import plan.
        selected_names (Optional[Sequence[str]]): Optional symbol filter;
            ``None`` considers every item in ``plan``.

    Returns:
        Tuple[str, ...]: Ordered deduplicated symbol names present in the
        loaded A2L (excluding symbols absent from the A2L).

    Raises:
        None.

    Data Flow:
        - Filter ``plan.items`` via :func:`_select_plan_items`.
        - Keep items with ``a2l_present=True`` and non-empty ``short_name``,
          deduplicating while preserving first-seen document order.

    Dependencies:
        Uses:
            - _select_plan_items
        Used by:
            - Wave 3 CDFX Import TUI (Inc 6)

    Example:
        >>> build_watchlist_symbols(reconcile_cdfx_with_a2l(CdfxDocument(refused=True), None))
        ()
    """
    seen: set[str] = set()
    symbols: List[str] = []
    for item in _select_plan_items(plan, selected_names):
        if not item.a2l_present or not item.short_name:
            continue
        if item.short_name not in seen:
            seen.add(item.short_name)
            symbols.append(item.short_name)
    return tuple(symbols)


# ---------------------------------------------------------------------------
# Validated Patch JSON Export & A2L / Cross-Symbol Overlap Guard (batch 2026-12-09)
# ---------------------------------------------------------------------------

#: Issue code emitted when candidate bytes violate A2L calibration rules (R-CDFX-EXP.5).
CHG_A2L_RULE = "CHG-A2L-RULE"

#: Issue code emitted when a patch byte span overlaps another A2L symbol (R-CDFX-EXP.6).
CHG_A2L_OVERLAP = "CHG-A2L-OVERLAP"


@dataclass(frozen=True)
class CdfxPatchExportConfig:
    """Configuration controlling CDFX-to-Patch JSON export and Funnel parameterization."""

    selected_names: Optional[Tuple[str, ...]] = None
    changed_only: bool = True
    strict_a2l: bool = True
    addressing: str = "symbol"
    funnel_bindings: Mapping[str, str] = field(default_factory=dict)
    file_name: str = ""


@dataclass(frozen=True)
class CdfxPatchExportResult:
    """Outcome of planning or writing a validated CDFX Patch JSON export."""

    ok: bool
    json_text: str
    funnel_defaults: Tuple[Tuple[str, str], ...]
    funnel_snippet: str
    exported_count: int
    held_warning_count: int
    skipped_unchanged_count: int
    blocked_count: int
    diagnostics: Tuple[str, ...] = ()
    written_path: Optional[Path] = None


def _active_limits_for(definition: Definition, *, strict_limits: bool) -> Limits:
    """Return A2L limits enforced under ``strict_limits`` (regular vs extended)."""
    if strict_limits or definition.extended_limits is None:
        return definition.limits
    return definition.extended_limits


def _value_violates_limits(
    value: float, limits: Limits, datatype: Optional[str] = None
) -> Optional[str]:
    """Return a concise violation message if ``value`` is non-finite or outside ``limits``."""
    if not math.isfinite(value):
        return "decoded physical value is non-finite (NaN/Inf)"
    if limits.lower is not None and _limit_less(value, limits.lower, datatype):
        return f"value {value:g} is below A2L lower limit {limits.lower_text or limits.lower}"
    if limits.upper is not None and _limit_greater(value, limits.upper, datatype):
        return f"value {value:g} exceeds A2L upper limit {limits.upper_text or limits.upper}"
    return None


def validate_patch_document_against_a2l(
    document: ChangeDocument,
    a2l_data: Optional[Mapping[str, Any]],
    *,
    strict_limits: bool = True,
) -> List[ValidationIssue]:
    """Validate every entry of ``document`` against A2L calibration rules and cross-symbol overlaps.

    Used both at CDFX Patch JSON export time (R-CDFX-EXP.4..6) and at Flow Execution
    runtime after Funnel ``${VAR}`` substitution so substituted values can never violate
    A2L limits, enum tables, float finiteness, or overwrite neighboring A2L memory spans.
    """
    issues: List[ValidationIssue] = []
    if document is None or not document.entries:
        return issues

    issues.extend(collision_issues(document.entries))
    if not isinstance(a2l_data, Mapping) or not a2l_data:
        return issues

    _raw_lower, tag_index = _build_raw_tag_index(dict(a2l_data))
    tag_spans: List[Tuple[str, int, int]] = [
        (name, addr, addr + length)
        for name, (addr, length) in tag_index.items()
        if isinstance(addr, int) and isinstance(length, int) and length > 0
    ]

    exact_addr_symbols: Dict[int, str] = {}
    for idx, entry in enumerate(document.entries):
        if not entry.symbol:
            e_start = entry.address
            e_end = e_start + len(entry.encoded_bytes)
            hits = [
                (t_name, t_start, t_end)
                for t_name, t_start, t_end in tag_spans
                if t_start < e_end and e_start < t_end
            ]
            if len(hits) == 1 and hits[0][1] == e_start and hits[0][2] == e_end:
                exact_addr_symbols[idx] = hits[0][0]

    sym_names = [
        *(e.symbol for e in document.entries if e.symbol),
        *exact_addr_symbols.values(),
    ]
    definitions: Dict[str, Definition] = (
        describe_definitions(sym_names, dict(a2l_data)) if sym_names else {}
    )

    for idx, entry in enumerate(document.entries):
        e_start = entry.address
        e_len = len(entry.encoded_bytes)
        e_end = e_start + e_len

        # 1. Cross-symbol A2L overlap check (R-CDFX-EXP.6)
        overlapping_spans = [
            (t_name, t_start, t_end)
            for t_name, t_start, t_end in tag_spans
            if t_start < e_end and e_start < t_end
        ]
        if entry.symbol:
            bad_overlaps = [t_name for t_name, _, _ in overlapping_spans if t_name != entry.symbol]
        else:
            # An address-only entry matching one A2L symbol's exact span is clean
            # for overlap (and validated against that symbol's A2L calibration rules
            # below); spanning 2+ symbols or partially overwriting a symbol is an overlap.
            if (
                len(overlapping_spans) == 1
                and overlapping_spans[0][1] == e_start
                and overlapping_spans[0][2] == e_end
            ):
                bad_overlaps = []
            else:
                bad_overlaps = [t_name for t_name, _, _ in overlapping_spans]
        if bad_overlaps:
            shown = ", ".join(sorted(bad_overlaps)[:3])
            issues.append(
                ValidationIssue(
                    severity=ValidationSeverity.ERROR,
                    code=CHG_A2L_OVERLAP,
                    artifact=CHANGES_ARTIFACT,
                    message=(
                        f"Range 0x{e_start:08X}..0x{e_end:08X} ({e_len} B) overlaps "
                        f"A2L symbol(s): {shown}"
                    ),
                    address=e_start,
                    symbol=entry.symbol,
                )
            )

        effective_symbol = entry.symbol or exact_addr_symbols.get(idx)
        if not effective_symbol:
            continue

        # 2. A2L definition & calibration value rule check (R-CDFX-EXP.5 / R-CDFX-EXP.9)
        definition = definitions.get(effective_symbol)
        if definition is None:
            issues.append(
                ValidationIssue(
                    severity=ValidationSeverity.ERROR,
                    code=CHG_A2L_RULE,
                    artifact=CHANGES_ARTIFACT,
                    message=f"Symbol '{effective_symbol}' is not defined in the loaded A2L",
                    address=e_start,
                    symbol=effective_symbol,
                )
            )
            continue

        if definition.shared_with:
            issues.append(
                ValidationIssue(
                    severity=ValidationSeverity.ERROR,
                    code=CHG_A2L_OVERLAP,
                    artifact=CHANGES_ARTIFACT,
                    message=(
                        f"Symbol '{effective_symbol}' shares memory at 0x{e_start:08X} "
                        f"with '{definition.shared_with}'"
                    ),
                    address=e_start,
                    symbol=effective_symbol,
                )
            )

        if definition.refusal is not None:
            issues.append(
                ValidationIssue(
                    severity=ValidationSeverity.ERROR,
                    code=CHG_A2L_RULE,
                    artifact=CHANGES_ARTIFACT,
                    message=f"A2L rule refusal for '{effective_symbol}': {definition.refusal.message}",
                    address=e_start,
                    symbol=effective_symbol,
                )
            )
            continue

        if definition.address != e_start or definition.byte_length != e_len:
            issues.append(
                ValidationIssue(
                    severity=ValidationSeverity.ERROR,
                    code=CHG_A2L_RULE,
                    artifact=CHANGES_ARTIFACT,
                    message=(
                        f"Symbol '{effective_symbol}' span mismatch: patch writes {e_len} B at "
                        f"0x{e_start:08X}, A2L expects {definition.byte_length} B at "
                        f"{hex(definition.address) if definition.address is not None else 'none'}"
                    ),
                    address=e_start,
                    symbol=effective_symbol,
                )
            )
            continue

        cand_mem = {e_start + offset: (b & 0xFF) for offset, b in enumerate(entry.encoded_bytes)}
        active_limits = _active_limits_for(definition, strict_limits=strict_limits)

        if definition.kind in ("number", "enum", "text"):
            decoded = decode_definition(definition, dict(a2l_data), cand_mem)
            if isinstance(decoded, Refusal):
                issues.append(
                    ValidationIssue(
                        severity=ValidationSeverity.ERROR,
                        code=CHG_A2L_RULE,
                        artifact=CHANGES_ARTIFACT,
                        message=f"A2L decode refused for '{effective_symbol}': {decoded.message}",
                        address=e_start,
                        symbol=effective_symbol,
                    )
                )
                continue
            if definition.kind == "number":
                val = decoded.value
                if not isinstance(val, (int, float)) or isinstance(val, bool):
                    issues.append(
                        ValidationIssue(
                            severity=ValidationSeverity.ERROR,
                            code=CHG_A2L_RULE,
                            artifact=CHANGES_ARTIFACT,
                            message=f"Symbol '{effective_symbol}' decoded to non-numeric value",
                            address=e_start,
                            symbol=effective_symbol,
                        )
                    )
                else:
                    lim_err = _value_violates_limits(float(val), active_limits, definition.datatype)
                    if lim_err:
                        issues.append(
                            ValidationIssue(
                                severity=ValidationSeverity.ERROR,
                                code=CHG_A2L_RULE,
                                artifact=CHANGES_ARTIFACT,
                                message=f"Symbol '{effective_symbol}' violates A2L rule: {lim_err}",
                                address=e_start,
                                symbol=effective_symbol,
                            )
                        )
            elif definition.kind == "enum":
                valid_texts = {ee.text for ee in definition.enum_entries}
                if valid_texts and decoded.value not in valid_texts:
                    issues.append(
                        ValidationIssue(
                            severity=ValidationSeverity.ERROR,
                            code=CHG_A2L_RULE,
                            artifact=CHANGES_ARTIFACT,
                            message=(
                                f"Symbol '{effective_symbol}' raw value {decoded.stored} "
                                "is not a valid A2L enum table entry"
                            ),
                            address=e_start,
                            symbol=effective_symbol,
                        )
                    )
            elif definition.kind == "text":
                try:
                    bytes(b & 0xFF for b in entry.encoded_bytes).rstrip(b"\x00").decode("utf-8")
                except UnicodeDecodeError:
                    issues.append(
                        ValidationIssue(
                            severity=ValidationSeverity.ERROR,
                            code=CHG_A2L_RULE,
                            artifact=CHANGES_ARTIFACT,
                            message=f"Symbol '{effective_symbol}' bytes are not valid UTF-8 text",
                            address=e_start,
                            symbol=effective_symbol,
                        )
                    )
        elif definition.kind in ("array", "curve", "map"):
            decoded_vals = decode_values(definition, dict(a2l_data), cand_mem)
            if isinstance(decoded_vals, Refusal):
                issues.append(
                    ValidationIssue(
                        severity=ValidationSeverity.ERROR,
                        code=CHG_A2L_RULE,
                        artifact=CHANGES_ARTIFACT,
                        message=f"A2L array/curve/map decode refused for '{effective_symbol}': {decoded_vals.message}",
                        address=e_start,
                        symbol=effective_symbol,
                    )
                )
                continue
            for elem_idx, elem in enumerate(decoded_vals.values):
                val = getattr(elem, "value", elem)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    lim_err = _value_violates_limits(float(val), active_limits, definition.datatype)
                    if lim_err:
                        issues.append(
                            ValidationIssue(
                                severity=ValidationSeverity.ERROR,
                                code=CHG_A2L_RULE,
                                artifact=CHANGES_ARTIFACT,
                                message=f"Symbol '{effective_symbol}'[{elem_idx}] violates A2L rule: {lim_err}",
                                address=e_start,
                                symbol=effective_symbol,
                            )
                        )
                        break

    return issues


def _sanitize_export_filename(raw_name: str, fallback_stem: str) -> str:
    """Normalize an operator-supplied patch export filename to a safe basename ending in .json."""
    cleaned_raw = str(raw_name or "").replace("\\", "/")
    base = Path(cleaned_raw).name if cleaned_raw.strip() else ""
    stem = Path(base).stem if base else fallback_stem
    safe_stem = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in stem).strip("._")
    if not safe_stem:
        safe_stem = "cdfx_patch"
    return f"{safe_stem}.json"


def plan_cdfx_patch_export(
    plan: CdfxImportPlan,
    a2l_data: Optional[Mapping[str, Any]],
    config: Optional[CdfxPatchExportConfig] = None,
) -> CdfxPatchExportResult:
    """Build and round-trip-verify a Patch Editor v2.0 JSON export from a reconciled CDFX plan."""
    cfg = config or CdfxPatchExportConfig()

    def _fail(diags: Sequence[str], *, exported: int = 0, held: int = 0, unch: int = 0, blk: int = 0) -> CdfxPatchExportResult:
        return CdfxPatchExportResult(
            ok=False,
            json_text="",
            funnel_defaults=(),
            funnel_snippet="",
            exported_count=exported,
            held_warning_count=held,
            skipped_unchanged_count=unch,
            blocked_count=blk,
            diagnostics=tuple(diags),
        )

    if plan is None or plan.refused:
        return _fail(("CDFX plan is refused or missing — cannot export Patch JSON.",))
    if not isinstance(a2l_data, Mapping) or not a2l_data:
        return _fail(("No loaded A2L context — cannot verify A2L calibration rules for export.",))
    if cfg.addressing not in ("symbol", "address"):
        return _fail((f"Unsupported addressing mode: {cfg.addressing!r}",))

    # Validate Funnel variable bindings (R-CDFX-EXP.3)
    bindings: Dict[str, str] = {}
    used_vars: Dict[str, str] = {}
    for sym, raw_var in (cfg.funnel_bindings or {}).items():
        var_name = str(raw_var or "").strip()
        if not FUNNEL_NAME_RE.match(var_name):
            return _fail(
                (
                    f"Invalid Funnel variable name {var_name!r} for '{sym}' — "
                    "expected 1..32 uppercase letters, digits, or underscores.",
                )
            )
        if var_name in used_vars and used_vars[var_name] != sym:
            return _fail(
                (
                    f"Duplicate Funnel variable '{var_name}' bound to both "
                    f"'{used_vars[var_name]}' and '{sym}'.",
                )
            )
        used_vars[var_name] = sym
        bindings[sym] = var_name

    selected_items = _select_plan_items(plan, cfg.selected_names)
    held_warn = 0
    skipped_unch = 0
    blocked_n = 0
    accepted_items: List[CdfxImportItem] = []
    accepted_entries: List[ChangeEntry] = []

    for item in selected_items:
        if item.status == CDFX_STATUS_BLOCKED or item.address is None or not item.encoded_bytes:
            blocked_n += 1
            continue
        if cfg.changed_only and item.status == CDFX_STATUS_UNCHANGED:
            skipped_unch += 1
            continue
        if cfg.strict_a2l and item.status == CDFX_STATUS_WARNING:
            held_warn += 1
            continue
        candidate = ChangeEntry(
            entry_type="bytes",
            address=item.address,
            encoded_bytes=item.encoded_bytes,
            value=None,
            symbol=(
                item.short_name
                if (cfg.addressing == "symbol" and item.can_stamp_symbol)
                else None
            ),
        )
        if _entry_collides(candidate, accepted_entries):
            blocked_n += 1
            continue
        accepted_entries.append(candidate)
        accepted_items.append(item)

    if not accepted_entries:
        return _fail(
            (
                f"0 eligible items to export (held warnings={held_warn}, "
                f"skipped unchanged={skipped_unch}, blocked={blocked_n}).",
            ),
            held=held_warn,
            unch=skipped_unch,
            blk=blocked_n,
        )

    json_entries: List[Dict[str, Any]] = []
    funnel_defaults: List[Tuple[str, str]] = []
    for item, entry in zip(accepted_items, accepted_entries):
        hex_str = " ".join(f"{b & 0xFF:02X}" for b in entry.encoded_bytes)
        obj: Dict[str, Any] = {
            "type": "bytes",
            "address": f"0x{entry.address:08X}",
        }
        if cfg.addressing == "symbol" and entry.symbol:
            obj["symbol"] = entry.symbol
        var_name = bindings.get(item.short_name)
        if var_name is not None:
            obj["bytes"] = f"${{{var_name}}}"
            funnel_defaults.append((var_name, hex_str))
        else:
            obj["bytes"] = hex_str
        json_entries.append(obj)

    payload = {
        "format": FORMAT_ID,
        "version": FORMAT_VERSION,
        "kind": "change",
        "encoding": "utf-8",
        "value_mode": "text",
        "entries": json_entries,
    }
    json_text = json.dumps(payload, indent=2) + "\n"
    funnel_snippet = "\n".join(f"{k}={v}" for k, v in funnel_defaults)

    # Round-trip verification (R-CDFX-EXP.4..6)
    substituted, missing = substitute_funnel(json_text, funnel_defaults)
    if missing:
        return _fail(
            (f"Round-trip Funnel verification failed: unresolved placeholder(s): {', '.join(missing)}",),
            held=held_warn,
            unch=skipped_unch,
            blk=blocked_n,
        )
    a2l_ctx = dict(a2l_data) if cfg.addressing == "symbol" else None
    parsed = parse_change_document(substituted, a2l_context=a2l_ctx)
    parse_errors = [
        f"[{i.code}] {i.message}"
        for i in parsed.issues
        if i.severity is ValidationSeverity.ERROR
    ]
    if parse_errors:
        return _fail(
            parse_errors,
            held=held_warn,
            unch=skipped_unch,
            blk=blocked_n,
        )

    a2l_issues = validate_patch_document_against_a2l(
        parsed,
        a2l_data,
        strict_limits=cfg.strict_a2l,
    )
    a2l_errors = [
        f"[{i.code}] {i.message}"
        for i in a2l_issues
        if i.severity is ValidationSeverity.ERROR
    ]
    if a2l_errors:
        return _fail(
            a2l_errors,
            held=held_warn,
            unch=skipped_unch,
            blk=blocked_n,
        )

    return CdfxPatchExportResult(
        ok=True,
        json_text=json_text,
        funnel_defaults=tuple(funnel_defaults),
        funnel_snippet=funnel_snippet,
        exported_count=len(accepted_entries),
        held_warning_count=held_warn,
        skipped_unchanged_count=skipped_unch,
        blocked_count=blocked_n,
        diagnostics=(),
    )


def export_cdfx_to_patch_json(
    plan: CdfxImportPlan,
    a2l_data: Optional[Mapping[str, Any]],
    base_dir: Path,
    config: Optional[CdfxPatchExportConfig] = None,
    *,
    dest_dir: Optional[Path] = None,
) -> CdfxPatchExportResult:
    """Validate and atomically write a CDFX Patch JSON export into the workarea ``patches/`` home."""
    cfg = config or CdfxPatchExportConfig()
    planned = plan_cdfx_patch_export(plan, a2l_data, cfg)
    if not planned.ok:
        return planned

    fallback_stem = Path(str(getattr(plan, "source_label", "") or "cdfx_patch")).stem
    safe_name = _sanitize_export_filename(cfg.file_name, fallback_stem)
    payload_bytes = planned.json_text.encode("utf-8")

    stage_dir: Optional[Path] = None
    try:
        workarea = ensure_workarea(base_dir)
        target_dir = dest_dir if dest_dir is not None else workarea / WORKAREA_PATCHES
        stage_dir = _private_stage_dir(workarea)
        staged = stage_dir / safe_name
        staged.write_bytes(payload_bytes)
        written = copy_into_workarea(staged, target_dir)
    except (WorkareaContainmentError, OSError) as exc:
        return replace(
            planned,
            ok=False,
            diagnostics=planned.diagnostics + (f"[{MF_WRITE_CONTAINMENT}] {exc}",),
            written_path=None,
        )
    finally:
        if stage_dir is not None:
            shutil.rmtree(stage_dir, ignore_errors=True)

    return replace(planned, written_path=written)
