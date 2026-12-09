"""Headless Full Calibration Set Compare & Validated Delta Export Service.

Compares two complete ECU calibration artifact sets — Set A
(``S19/HEX + A2L [+ MAC]``) vs Set B (``S19/HEX + A2L [+ MAC]``) —
relocation-aware across scalars, enums, ASCII strings, ``VAL_BLK`` arrays,
1D ``CURVE``s, and 2D ``MAP``s in four synchronized representations
(``Physical / Raw Dec / Raw Hex / UTF-8``). Reconciles ``MAC <-> A2L``
address-shift drift, performs an unattributed raw firmware byte coverage
census, and exports selected bidirectional (``a_to_b`` / ``b_to_a``) deltas
into target-A2L-validated ``s19app-changeset`` v2.0 Patch JSON with optional
Funnel ``${VAR}`` parameterization.

C-7 pure headless service: zero ``textual``, ``rich``, ``insight_style``, or
``logging`` imports, and zero modifications to frozen engine modules.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import shutil
import stat
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ...core import S19File
from ...hexfile import IntelHexFile
from ...range_index import address_in_sorted_ranges, build_sorted_range_index
from ...validation.model import ValidationSeverity
from ..a2l import parse_a2l_file
from ..a2l_definition import (
    Definition,
    Encoded,
    Limits,
    Refusal,
    _element_indexes,
    decode_definition,
    decode_values,
    describe_definitions,
    encode_definition,
    encode_values,
)
from ..changes.io import (
    FORMAT_ID,
    FORMAT_VERSION,
    MF_WRITE_CONTAINMENT,
    parse_change_document,
)
from ..workspace import (
    WORKAREA_PATCHES,
    WorkareaContainmentError,
    _private_stage_dir,
    copy_into_workarea,
    ensure_workarea,
    resolve_input_path,
)
from .a2l_compare_service import (
    A2L_RISK_BREAKING,
    A2L_RISK_LIMITS,
    A2L_RISK_META,
    A2lCompareResult,
    A2lCompareRow,
    _BREAKING_FIELDS,
    _LIMITS_FIELDS,
    _META_FIELDS,
    compare_a2l_files,
)
from .cdfx_import_service import (
    CHG_A2L_OVERLAP,
    CHG_A2L_RULE,
    _sanitize_export_filename,
    validate_patch_document_against_a2l,
)
from .flow_model import FUNNEL_NAME_RE, substitute_funnel
from .mac_compare_service import (
    MAC_STATUS_PARSE_ERROR,
    MacCompareResult,
    MacDiffRow,
    compare_mac_files,
    format_signed_hex_offset,
)

#: Status discriminators for :class:`FullCalCompareRow` (public contract).
FULL_CMP_VAL_CHANGED = "val_changed"
FULL_CMP_DEF_CHANGED = "def_changed"
FULL_CMP_MAC_DRIFT = "mac_drift"
FULL_CMP_ADDED = "added"
FULL_CMP_REMOVED = "removed"
FULL_CMP_RELOCATED_ONLY = "relocated_only"
FULL_CMP_UNCHANGED = "unchanged"

#: Deterministic triage ordering (highest priority first).
FULL_CMP_ORDER: Tuple[str, ...] = (
    FULL_CMP_VAL_CHANGED,
    FULL_CMP_DEF_CHANGED,
    FULL_CMP_MAC_DRIFT,
    FULL_CMP_ADDED,
    FULL_CMP_REMOVED,
    FULL_CMP_RELOCATED_ONLY,
    FULL_CMP_UNCHANGED,
)

_STATUS_RANK: Dict[str, int] = {
    status: idx for idx, status in enumerate(FULL_CMP_ORDER)
}

_IHEX_EXTENSIONS = frozenset({".hex", ".ihex", ".ihx"})
_BREAKING_FIELD_SET = frozenset(_BREAKING_FIELDS)
_LIMITS_FIELD_SET = frozenset(_LIMITS_FIELDS)
_META_FIELD_SET = frozenset(_META_FIELDS)
_FLOAT_EPS = 1e-12


@dataclass(frozen=True)
class CalibrationSetSpec:
    """Input paths and operator label for one calibration artifact set (A or B)."""

    image_path: str | Path
    a2l_path: str | Path
    mac_path: Optional[str | Path] = None
    label: str = ""


@dataclass(frozen=True)
class CalibrationSetSummary:
    """Loaded artifact metadata and SHA-256 provenance digests for one set."""

    label: str
    image_label: str = ""
    image_path: str = ""
    image_sha256: str = ""
    image_format: str = ""
    a2l_label: str = ""
    a2l_path: str = ""
    a2l_sha256: str = ""
    a2l_symbol_count: int = 0
    mac_label: str = ""
    mac_path: str = ""
    mac_sha256: str = ""
    mac_record_count: int = 0


@dataclass(frozen=True)
class MultiElementDelta:
    """Structured cell and axis comparison payload for ``VAL_BLK`` / ``CURVE`` / ``MAP``."""

    shape: Tuple[int, ...]
    total_cells: int
    changed_cells: int
    max_abs_delta: float
    x_axis_a: Tuple[float, ...] = ()
    x_axis_b: Tuple[float, ...] = ()
    y_axis_a: Tuple[float, ...] = ()
    y_axis_b: Tuple[float, ...] = ()
    values_a: Tuple[Optional[float], ...] = ()
    values_b: Tuple[Optional[float], ...] = ()
    deltas: Tuple[Optional[float], ...] = ()


@dataclass(frozen=True)
class MacDriftRecord:
    """Discrepancy between a symbol's MAC address shift and its A2L address shift."""

    symbol: str
    a2l_addr_a: Optional[int]
    a2l_addr_b: Optional[int]
    mac_addr_a: Optional[int]
    mac_addr_b: Optional[int]
    a2l_offset: Optional[int]
    mac_offset: Optional[int]
    drift_bytes: int
    note: str = ""


@dataclass(frozen=True)
class UnattributedSpan:
    """Contiguous range of changed firmware bytes outside all A2L and MAC spans."""

    start: int
    end: int
    length: int
    bytes_a: Tuple[int, ...]
    bytes_b: Tuple[int, ...]


@dataclass(frozen=True)
class BinaryCoverageSummary:
    """Proportional byte attribution covering 100% of changed firmware bytes."""

    a2l_changed_bytes: int = 0
    mac_only_changed_bytes: int = 0
    unattributed_changed_bytes: int = 0
    total_changed_bytes: int = 0
    a2l_pct: float = 0.0
    mac_pct: float = 0.0
    unattributed_pct: float = 0.0


@dataclass(frozen=True)
class FullCalCompareRow:
    """One compared A2L calibration symbol across Set A and Set B."""

    symbol: str
    kind: str
    status: str
    addr_a: Optional[int]
    addr_b: Optional[int]
    addr_offset: Optional[int]
    byte_len_a: Optional[int] = None
    byte_len_b: Optional[int] = None
    datatype_a: str = ""
    datatype_b: str = ""
    unit_a: str = ""
    unit_b: str = ""
    lower_limit_a: Optional[float] = None
    upper_limit_a: Optional[float] = None
    lower_limit_b: Optional[float] = None
    upper_limit_b: Optional[float] = None
    phys_a: str = ""
    phys_b: str = ""
    dec_a: str = ""
    dec_b: str = ""
    hex_a: str = ""
    hex_b: str = ""
    utf_a: str = ""
    utf_b: str = ""
    raw_bytes_a: Tuple[int, ...] = ()
    raw_bytes_b: Tuple[int, ...] = ()
    numeric_a: Optional[float] = None
    numeric_b: Optional[float] = None
    delta_value: Optional[float] = None
    in_limits_a: Optional[bool] = None
    in_limits_b: Optional[bool] = None
    a2l_risk: str = ""
    a2l_changed_fields: Tuple[Tuple[str, str, str], ...] = ()
    mac_status: str = "none"
    mac_addr_a: Optional[int] = None
    mac_addr_b: Optional[int] = None
    mac_drift_bytes: Optional[int] = None
    multi: Optional[MultiElementDelta] = None
    note: str = ""


@dataclass(frozen=True)
class FullCalCompareResult:
    """Complete result of a full calibration set comparison."""

    set_a: CalibrationSetSummary
    set_b: CalibrationSetSummary
    rows: Tuple[FullCalCompareRow, ...]
    counts: Dict[str, int]
    a2l_result: Optional[A2lCompareResult] = None
    mac_result: Optional[MacCompareResult] = None
    mac_drifts: Tuple[MacDriftRecord, ...] = ()
    mac_only_rows: Tuple[MacDiffRow, ...] = ()
    unattributed_spans: Tuple[UnattributedSpan, ...] = ()
    coverage: BinaryCoverageSummary = field(default_factory=BinaryCoverageSummary)
    diagnostics: Tuple[str, ...] = ()
    refused: bool = False
    _a2l_data_a: Optional[Mapping[str, Any]] = field(
        default=None, repr=False, compare=False
    )
    _a2l_data_b: Optional[Mapping[str, Any]] = field(
        default=None, repr=False, compare=False
    )
    _mem_map_a: Optional[Mapping[int, int]] = field(
        default=None, repr=False, compare=False
    )
    _mem_map_b: Optional[Mapping[int, int]] = field(
        default=None, repr=False, compare=False
    )
    _defs_a: Optional[Mapping[str, Definition]] = field(
        default=None, repr=False, compare=False
    )
    _defs_b: Optional[Mapping[str, Definition]] = field(
        default=None, repr=False, compare=False
    )


@dataclass(frozen=True)
class CompareDeltaExportResult:
    """Outcome of exporting selected calibration deltas to validated Patch JSON."""

    ok: bool
    json_text: str
    funnel_defaults: Tuple[Tuple[str, str], ...]
    funnel_snippet: str
    exported_count: int
    diagnostics: Tuple[str, ...]
    written_path: Optional[Path] = None


def _empty_counts() -> Dict[str, int]:
    return {status: 0 for status in FULL_CMP_ORDER}


def _refused_result(
    set_a: CalibrationSetSummary,
    set_b: CalibrationSetSummary,
    diagnostics: Sequence[str],
) -> FullCalCompareResult:
    return FullCalCompareResult(
        set_a=set_a,
        set_b=set_b,
        rows=(),
        counts=_empty_counts(),
        diagnostics=tuple(diagnostics),
        refused=True,
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _resolve_regular_file(
    raw_path: str | Path,
    *,
    base_dir: Path,
    role: str,
) -> Tuple[Optional[Path], Optional[str]]:
    raw_str = str(raw_path or "").strip()
    if not raw_str:
        return None, f"Missing {role} path."
    if "\x00" in raw_str:
        return None, f"Invalid {role} path containing NUL byte."
    resolved = resolve_input_path(Path(raw_str), base_dir)
    if resolved is None:
        return None, f"{role} file not found: {raw_str}"
    try:
        st = os.stat(resolved)
    except OSError as exc:
        return None, f"Cannot read {role} '{raw_str}': {exc}"
    if not stat.S_ISREG(st.st_mode):
        return None, f"{role} is not a regular file: {raw_str}"
    return resolved, None


def _load_firmware_image(
    resolved: Path,
    *,
    role: str,
) -> Tuple[Optional[Dict[int, int]], List[Tuple[int, int]], str, Optional[str]]:
    suffix = resolved.suffix.lower()
    if suffix in _IHEX_EXTENSIONS:
        try:
            ih = IntelHexFile(str(resolved))
        except Exception as exc:  # pragma: no cover - defensive
            return None, [], "IHEX", f"Failed to load {role} Intel HEX '{resolved.name}': {exc}"
        if ih.load_errors and not ih.memory:
            return None, [], "IHEX", f"{role} Intel HEX '{resolved.name}' failed to parse ({len(ih.load_errors)} error(s))."
        mem = dict(ih.memory)
        if not mem:
            return None, [], "IHEX", f"{role} Intel HEX '{resolved.name}' contains no data bytes."
        ranges = list(ih.get_ranges())
        return mem, ranges, "IHEX", None
    try:
        sf = S19File(str(resolved))
        mem = dict(sf.get_memory_map())
        ranges = list(sf.get_memory_ranges())
    except Exception as exc:
        return None, [], "S19", f"Failed to load {role} S19 '{resolved.name}': {exc}"
    if not mem:
        return None, [], "S19", f"{role} S19 '{resolved.name}' contains no data bytes."
    return mem, ranges, "S19", None


def _read_span_bytes(
    mem_map: Mapping[int, int],
    addr: Optional[int],
    byte_length: Optional[int],
) -> Tuple[int, ...]:
    if addr is None or byte_length is None or byte_length <= 0:
        return ()
    out: List[int] = []
    for offset in range(byte_length):
        b = mem_map.get(addr + offset)
        if b is None:
            return ()
        out.append(b & 0xFF)
    return tuple(out)


def _format_hex_bytes(raw: Tuple[int, ...]) -> str:
    if not raw:
        return ""
    if len(raw) <= 16:
        return " ".join(f"{b & 0xFF:02X}" for b in raw)
    head = " ".join(f"{b & 0xFF:02X}" for b in raw[:12])
    return f"{head} ... ({len(raw)} B)"


def _format_utf_bytes(raw: Tuple[int, ...], *, is_text: bool, decoded_text: str = "") -> str:
    if is_text:
        return decoded_text
    if not raw:
        return ""
    sample = raw[:16]
    return "".join(chr(b) if 0x20 <= (b & 0xFF) <= 0x7E else "." for b in sample)


def _format_dec_scalar(stored: Optional[int | float]) -> str:
    if stored is None:
        return ""
    if isinstance(stored, int) and not isinstance(stored, bool):
        return str(stored)
    if isinstance(stored, float):
        if math.isfinite(stored):
            return f"{stored:g}"
        return str(stored)
    return str(stored)


def _check_value_in_limits(value: Optional[float], limits: Optional[Limits]) -> Optional[bool]:
    if value is None or not math.isfinite(value):
        return None
    if limits is None:
        return True
    if limits.lower is not None and math.isfinite(limits.lower) and value < limits.lower:
        return False
    if limits.upper is not None and math.isfinite(limits.upper) and value > limits.upper:
        return False
    return True


def _extract_axis_floats(axis_points: Optional[Sequence[Any]]) -> Tuple[float, ...]:
    if not axis_points:
        return ()
    out: List[float] = []
    for pt in axis_points:
        if isinstance(pt, Refusal):
            continue
        val = getattr(pt, "value", None)
        if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)):
            out.append(float(val))
    return tuple(out)


def _decode_side(
    defn: Optional[Definition],
    a2l_data: Mapping[str, Any],
    mem_map: Mapping[int, int],
) -> Dict[str, Any]:
    """Decode one side (A or B) of a calibration symbol into normalized 4-base fields."""
    empty: Dict[str, Any] = {
        "raw_bytes": (),
        "phys": "",
        "dec": "",
        "hex": "",
        "utf": "",
        "numeric": None,
        "in_limits": None,
        "values": (),
        "x_axis": (),
        "y_axis": (),
        "decoded_obj": None,
        "refusal": "",
    }
    if defn is None or defn.address is None or defn.byte_length is None:
        return empty
    raw_bytes = _read_span_bytes(mem_map, defn.address, defn.byte_length)
    hex_str = _format_hex_bytes(raw_bytes)
    if defn.refusal is not None:
        return {
            **empty,
            "raw_bytes": raw_bytes,
            "hex": hex_str,
            "utf": _format_utf_bytes(raw_bytes, is_text=False),
            "refusal": defn.refusal.message,
        }
    if not raw_bytes:
        return {**empty, "refusal": "Address span missing from firmware image"}

    if defn.kind in ("number", "enum", "text"):
        dec = decode_definition(defn, dict(a2l_data), mem_map)
        if isinstance(dec, Refusal):
            return {
                **empty,
                "raw_bytes": raw_bytes,
                "hex": hex_str,
                "utf": _format_utf_bytes(raw_bytes, is_text=False),
                "refusal": dec.message,
            }
        if defn.kind == "number":
            num_val = (
                float(dec.value)
                if isinstance(dec.value, (int, float)) and not isinstance(dec.value, bool)
                else None
            )
            unit_suffix = f" {defn.unit}" if defn.unit and defn.unit not in dec.text else ""
            return {
                **empty,
                "raw_bytes": raw_bytes,
                "phys": f"{dec.text}{unit_suffix}".strip(),
                "dec": _format_dec_scalar(dec.stored),
                "hex": hex_str,
                "utf": _format_utf_bytes(raw_bytes, is_text=False),
                "numeric": num_val,
                "in_limits": _check_value_in_limits(num_val, defn.limits),
                "decoded_obj": dec,
            }
        if defn.kind == "enum":
            valid_texts = {ee.text for ee in defn.enum_entries}
            in_lim = (dec.value in valid_texts) if valid_texts else True
            return {
                **empty,
                "raw_bytes": raw_bytes,
                "phys": dec.text,
                "dec": _format_dec_scalar(dec.stored),
                "hex": hex_str,
                "utf": _format_utf_bytes(raw_bytes, is_text=False),
                "numeric": float(dec.stored) if isinstance(dec.stored, (int, float)) else None,
                "in_limits": in_lim,
                "decoded_obj": dec,
            }
        # ASCII text
        txt = str(dec.value if dec.value is not None else dec.text)
        return {
            **empty,
            "raw_bytes": raw_bytes,
            "phys": txt,
            "dec": f"{len(raw_bytes)} B",
            "hex": hex_str,
            "utf": _format_utf_bytes(raw_bytes, is_text=True, decoded_text=txt),
            "in_limits": True,
            "decoded_obj": dec,
        }

    if defn.kind in ("array", "curve", "map"):
        dv = decode_values(defn, dict(a2l_data), mem_map)
        if isinstance(dv, Refusal):
            return {
                **empty,
                "raw_bytes": raw_bytes,
                "hex": hex_str,
                "utf": _format_utf_bytes(raw_bytes, is_text=False),
                "refusal": dv.message,
            }
        vals: List[Optional[float]] = []
        finite_vals: List[float] = []
        all_in_limits = True
        for elem in dv.values:
            if isinstance(elem, Refusal):
                vals.append(None)
                continue
            v = getattr(elem, "value", None)
            if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(float(v)):
                fv = float(v)
                vals.append(fv)
                finite_vals.append(fv)
                if _check_value_in_limits(fv, defn.limits) is False:
                    all_in_limits = False
            else:
                vals.append(None)
        x_axis: Tuple[float, ...] = ()
        y_axis: Tuple[float, ...] = ()
        for ax_idx, ax in enumerate(dv.axes):
            pts = _extract_axis_floats(ax.points)
            letter = (ax.letter or "").upper()
            if letter == "X" or (ax_idx == 0 and not x_axis):
                x_axis = pts
            elif letter == "Y" or (ax_idx == 1 and not y_axis):
                y_axis = pts
        shape_tag = "x".join(str(d) for d in defn.shape) if defn.shape else str(len(vals))
        if finite_vals:
            phys_summary = f"{shape_tag} [{min(finite_vals):g}..{max(finite_vals):g}]"
            if defn.unit:
                phys_summary = f"{phys_summary} {defn.unit}"
        else:
            phys_summary = f"{shape_tag} cells"
        return {
            **empty,
            "raw_bytes": raw_bytes,
            "phys": phys_summary,
            "dec": f"{len(vals)} cells",
            "hex": hex_str,
            "utf": _format_utf_bytes(raw_bytes, is_text=False),
            "in_limits": all_in_limits if finite_vals else None,
            "values": tuple(vals),
            "x_axis": x_axis,
            "y_axis": y_axis,
            "decoded_obj": dv,
        }

    return {
        **empty,
        "raw_bytes": raw_bytes,
        "hex": hex_str,
        "utf": _format_utf_bytes(raw_bytes, is_text=False),
    }


def _symbol_kind_label(defn: Optional[Definition]) -> str:
    if defn is None:
        return "VALUE"
    if defn.kind == "enum":
        return "ENUM"
    if defn.char_type:
        return defn.char_type.upper()
    kind_map = {
        "number": "VALUE",
        "text": "ASCII",
        "array": "VAL_BLK",
        "curve": "CURVE",
        "map": "MAP",
    }
    return kind_map.get(defn.kind, defn.kind.upper())


def _schema_a2l_risk(a2l_row: Optional[A2lCompareRow]) -> str:
    """Determine schema/definition risk for a shared symbol, ignoring pure address relocation."""
    if a2l_row is None:
        return ""
    changed_names = {fld for fld, _, _ in a2l_row.changed_fields}
    if a2l_row.risk_tier == A2L_RISK_BREAKING or (changed_names & _BREAKING_FIELD_SET):
        return A2L_RISK_BREAKING
    if a2l_row.risk_tier == A2L_RISK_LIMITS or (changed_names & _LIMITS_FIELD_SET):
        return A2L_RISK_LIMITS
    if a2l_row.risk_tier == A2L_RISK_META or (changed_names & _META_FIELD_SET):
        return A2L_RISK_META
    return ""


def _build_multi_delta(
    defn_a: Optional[Definition],
    defn_b: Optional[Definition],
    side_a: Mapping[str, Any],
    side_b: Mapping[str, Any],
) -> Optional[MultiElementDelta]:
    ref_def = defn_b or defn_a
    if ref_def is None or ref_def.kind not in ("array", "curve", "map"):
        return None
    vals_a: Tuple[Optional[float], ...] = side_a["values"]
    vals_b: Tuple[Optional[float], ...] = side_b["values"]
    shape = ref_def.shape or (max(len(vals_a), len(vals_b)),)
    total = max(len(vals_a), len(vals_b), ref_def.element_count or 0)
    deltas: List[Optional[float]] = []
    changed = 0
    max_abs = 0.0
    if vals_a and vals_b and len(vals_a) == len(vals_b):
        for va, vb in zip(vals_a, vals_b):
            if va is not None and vb is not None:
                d = vb - va
                deltas.append(d)
                if abs(d) > _FLOAT_EPS:
                    changed += 1
                    if abs(d) > max_abs:
                        max_abs = abs(d)
            elif va != vb:
                deltas.append(None)
                changed += 1
            else:
                deltas.append(0.0)
    else:
        for _ in range(total):
            deltas.append(None)
        if vals_a != vals_b:
            changed = total
    return MultiElementDelta(
        shape=shape,
        total_cells=total,
        changed_cells=changed,
        max_abs_delta=max_abs,
        x_axis_a=side_a["x_axis"],
        x_axis_b=side_b["x_axis"],
        y_axis_a=side_a["y_axis"],
        y_axis_b=side_b["y_axis"],
        values_a=vals_a,
        values_b=vals_b,
        deltas=tuple(deltas),
    )


def _collect_a2l_ranges(
    a2l_data: Mapping[str, Any],
    defs: Mapping[str, Definition],
) -> List[Tuple[int, int]]:
    ranges: List[Tuple[int, int]] = []
    for defn in defs.values():
        if defn.address is not None and defn.byte_length is not None and defn.byte_length > 0:
            ranges.append((defn.address, defn.address + defn.byte_length))
    for span in a2l_data.get("declared_spans") or ():
        if isinstance(span, (tuple, list)) and len(span) >= 3:
            start, length = span[1], span[2]
            if isinstance(start, int) and isinstance(length, int) and length > 0:
                ranges.append((start, start + length))
    for tag in a2l_data.get("tags") or ():
        addr = tag.get("address")
        length = tag.get("length")
        if isinstance(addr, int) and isinstance(length, int) and length > 0:
            ranges.append((addr, addr + length))
    return ranges


def _merge_half_open_ranges(ranges: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    valid = sorted((s, e) for s, e in ranges if e > s)
    if not valid:
        return []
    merged: List[Tuple[int, int]] = [valid[0]]
    for s, e in valid[1:]:
        prev_s, prev_e = merged[-1]
        if s <= prev_e:
            if e > prev_e:
                merged[-1] = (prev_s, e)
        else:
            merged.append((s, e))
    return merged


def _compute_unattributed_and_coverage(
    mem_map_a: Mapping[int, int],
    mem_map_b: Mapping[int, int],
    a2l_ranges: Sequence[Tuple[int, int]],
    mac_only_ranges: Sequence[Tuple[int, int]],
) -> Tuple[Tuple[UnattributedSpan, ...], BinaryCoverageSummary]:
    merged_a2l = _merge_half_open_ranges(a2l_ranges)
    merged_mac = _merge_half_open_ranges(mac_only_ranges)
    a2l_idx = build_sorted_range_index(merged_a2l) if merged_a2l else None
    mac_idx = build_sorted_range_index(merged_mac) if merged_mac else None

    all_addrs = set(mem_map_a.keys()) | set(mem_map_b.keys())
    changed_addrs = sorted(a for a in all_addrs if mem_map_a.get(a) != mem_map_b.get(a))

    a2l_changed = 0
    mac_changed = 0
    unattr_addrs: List[int] = []

    for addr in changed_addrs:
        if a2l_idx is not None and address_in_sorted_ranges(addr, a2l_idx):
            a2l_changed += 1
        elif mac_idx is not None and address_in_sorted_ranges(addr, mac_idx):
            mac_changed += 1
        else:
            unattr_addrs.append(addr)

    spans: List[UnattributedSpan] = []
    if unattr_addrs:
        run_start = unattr_addrs[0]
        run_prev = unattr_addrs[0]
        for addr in unattr_addrs[1:]:
            if addr == run_prev + 1:
                run_prev = addr
            else:
                spans.append(
                    UnattributedSpan(
                        start=run_start,
                        end=run_prev,
                        length=run_prev - run_start + 1,
                        bytes_a=tuple(mem_map_a.get(a, -1) for a in range(run_start, run_prev + 1)),
                        bytes_b=tuple(mem_map_b.get(a, -1) for a in range(run_start, run_prev + 1)),
                    )
                )
                run_start = addr
                run_prev = addr
        spans.append(
            UnattributedSpan(
                start=run_start,
                end=run_prev,
                length=run_prev - run_start + 1,
                bytes_a=tuple(mem_map_a.get(a, -1) for a in range(run_start, run_prev + 1)),
                bytes_b=tuple(mem_map_b.get(a, -1) for a in range(run_start, run_prev + 1)),
            )
        )

    unattr_changed = len(unattr_addrs)
    total = len(changed_addrs)
    if total > 0:
        a2l_pct = round(100.0 * a2l_changed / total, 2)
        mac_pct = round(100.0 * mac_changed / total, 2)
        unattr_pct = round(100.0 * unattr_changed / total, 2)
    else:
        a2l_pct = 0.0
        mac_pct = 0.0
        unattr_pct = 0.0

    coverage = BinaryCoverageSummary(
        a2l_changed_bytes=a2l_changed,
        mac_only_changed_bytes=mac_changed,
        unattributed_changed_bytes=unattr_changed,
        total_changed_bytes=total,
        a2l_pct=a2l_pct,
        mac_pct=mac_pct,
        unattributed_pct=unattr_pct,
    )
    return tuple(spans), coverage


def compare_full_calibration_sets(
    set_a: CalibrationSetSpec,
    set_b: CalibrationSetSpec,
    *,
    base_dir: Optional[Path] = None,
) -> FullCalCompareResult:
    """Compare two complete calibration artifact sets (``S19/HEX + A2L [+ MAC]``).

    Never raises on missing files, unreadable firmware images, invalid A2L
    files, or MAC failures — every error returns a refused
    :class:`FullCalCompareResult` with explicit diagnostics.
    """
    root = base_dir if base_dir is not None else Path.cwd()
    label_a = set_a.label or Path(str(set_a.image_path or "Set A")).stem
    label_b = set_b.label or Path(str(set_b.image_path or "Set B")).stem
    stub_a = CalibrationSetSummary(label=label_a)
    stub_b = CalibrationSetSummary(label=label_b)

    # 1. Resolve & validate required artifacts (Image + A2L for both sets)
    img_a_path, err = _resolve_regular_file(set_a.image_path, base_dir=root, role="Set A image")
    if err or img_a_path is None:
        return _refused_result(stub_a, stub_b, (err or "Set A image unresolved.",))
    img_b_path, err = _resolve_regular_file(set_b.image_path, base_dir=root, role="Set B image")
    if err or img_b_path is None:
        return _refused_result(stub_a, stub_b, (err or "Set B image unresolved.",))
    a2l_a_path, err = _resolve_regular_file(set_a.a2l_path, base_dir=root, role="Set A A2L")
    if err or a2l_a_path is None:
        return _refused_result(stub_a, stub_b, (err or "Set A A2L unresolved.",))
    a2l_b_path, err = _resolve_regular_file(set_b.a2l_path, base_dir=root, role="Set B A2L")
    if err or a2l_b_path is None:
        return _refused_result(stub_a, stub_b, (err or "Set B A2L unresolved.",))

    # 2. Load firmware images (S19 or Intel HEX)
    mem_a, ranges_a, fmt_a, err = _load_firmware_image(img_a_path, role="Set A")
    if err or mem_a is None:
        return _refused_result(stub_a, stub_b, (err or "Set A image load failed.",))
    mem_b, ranges_b, fmt_b, err = _load_firmware_image(img_b_path, role="Set B")
    if err or mem_b is None:
        return _refused_result(stub_a, stub_b, (err or "Set B image load failed.",))

    # 3. Parse A2L files & fail closed if invalid / empty
    try:
        a2l_data_a = parse_a2l_file(a2l_a_path)
    except Exception as exc:
        return _refused_result(stub_a, stub_b, (f"Failed to parse Set A A2L '{a2l_a_path.name}': {exc}",))
    if not a2l_data_a.get("tags") and not a2l_data_a.get("sections"):
        return _refused_result(
            stub_a,
            stub_b,
            (f"Set A A2L '{a2l_a_path.name}' contains no valid ASAP2 sections or symbols.",),
        )
    try:
        a2l_data_b = parse_a2l_file(a2l_b_path)
    except Exception as exc:
        return _refused_result(stub_a, stub_b, (f"Failed to parse Set B A2L '{a2l_b_path.name}': {exc}",))
    if not a2l_data_b.get("tags") and not a2l_data_b.get("sections"):
        return _refused_result(
            stub_a,
            stub_b,
            (f"Set B A2L '{a2l_b_path.name}' contains no valid ASAP2 sections or symbols.",),
        )

    # 4. Run headless A2L comparison (allow_same_file=True for same-A2L S19 dumps)
    a2l_res = compare_a2l_files(
        a2l_a_path,
        a2l_b_path,
        base_dir=root,
        allow_same_file=True,
    )
    if a2l_res.refused:
        return _refused_result(stub_a, stub_b, a2l_res.diagnostics or ("A2L comparison refused.",))
    a2l_rows_by_name: Dict[str, A2lCompareRow] = {r.name: r for r in a2l_res.rows}

    # 5. Optional MAC layer comparison
    mac_res: Optional[MacCompareResult] = None
    mac_a_path: Optional[Path] = None
    mac_b_path: Optional[Path] = None
    mac_a_sha = ""
    mac_b_sha = ""
    diagnostics: List[str] = []

    has_mac_a = bool(set_a.mac_path and str(set_a.mac_path).strip())
    has_mac_b = bool(set_b.mac_path and str(set_b.mac_path).strip())
    if has_mac_a and has_mac_b:
        mac_a_path, err = _resolve_regular_file(set_a.mac_path or "", base_dir=root, role="Set A MAC")
        if err or mac_a_path is None:
            return _refused_result(stub_a, stub_b, (err or "Set A MAC unresolved.",))
        mac_b_path, err = _resolve_regular_file(set_b.mac_path or "", base_dir=root, role="Set B MAC")
        if err or mac_b_path is None:
            return _refused_result(stub_a, stub_b, (err or "Set B MAC unresolved.",))
        mac_a_sha = _sha256_file(mac_a_path)
        mac_b_sha = _sha256_file(mac_b_path)
        mac_res = compare_mac_files(
            mac_a_path,
            mac_b_path,
            base_dir=root,
            a2l_tags=a2l_data_b.get("tags") or (),
            image_ranges=ranges_b,
            allow_same_file=True,
        )
        if mac_res.refused:
            return _refused_result(stub_a, stub_b, mac_res.diagnostics or ("MAC comparison refused.",))
    elif has_mac_a or has_mac_b:
        diagnostics.append(
            "MAC file supplied for only one set — MAC <-> A2L drift reconciliation skipped."
        )

    # 6. Collect CHARACTERISTIC symbols from both A2Ls & build Definitions
    char_names_a = sorted(
        {
            str(t.get("name", ""))
            for t in (a2l_data_a.get("tags") or ())
            if t.get("name") and str(t.get("section", "")).upper() == "CHARACTERISTIC"
        }
    )
    char_names_b = sorted(
        {
            str(t.get("name", ""))
            for t in (a2l_data_b.get("tags") or ())
            if t.get("name") and str(t.get("section", "")).upper() == "CHARACTERISTIC"
        }
    )
    all_a2l_symbol_names = {
        str(t.get("name", ""))
        for t in list(a2l_data_a.get("tags") or ()) + list(a2l_data_b.get("tags") or ())
        if t.get("name")
    }

    defs_a = describe_definitions(char_names_a, dict(a2l_data_a)) if char_names_a else {}
    defs_b = describe_definitions(char_names_b, dict(a2l_data_b)) if char_names_b else {}

    mac_rows_by_name: Dict[str, MacDiffRow] = {}
    if mac_res is not None:
        for mr in mac_res.rows:
            if mr.status != MAC_STATUS_PARSE_ERROR and mr.name not in mac_rows_by_name:
                mac_rows_by_name[mr.name] = mr

    # 7. Compare every CHARACTERISTIC across Set A and Set B
    union_names = sorted(set(char_names_a) | set(char_names_b))
    rows: List[FullCalCompareRow] = []
    mac_drifts: List[MacDriftRecord] = []

    for sym in union_names:
        da = defs_a.get(sym)
        db = defs_b.get(sym)
        in_a = da is not None
        in_b = db is not None
        side_a = _decode_side(da, a2l_data_a, mem_a) if in_a else _decode_side(None, a2l_data_a, mem_a)
        side_b = _decode_side(db, a2l_data_b, mem_b) if in_b else _decode_side(None, a2l_data_b, mem_b)

        addr_a = da.address if da is not None else None
        addr_b = db.address if db is not None else None
        addr_offset = (
            addr_b - addr_a
            if isinstance(addr_a, int) and isinstance(addr_b, int)
            else None
        )
        kind_label = _symbol_kind_label(db or da)
        a2l_row = a2l_rows_by_name.get(sym)
        a2l_risk = _schema_a2l_risk(a2l_row) if (in_a and in_b) else ("added" if in_b else "removed")
        changed_fields = a2l_row.changed_fields if a2l_row is not None else ()

        multi = _build_multi_delta(da, db, side_a, side_b)

        # Numeric delta
        delta_val: Optional[float] = None
        if multi is not None:
            delta_val = multi.max_abs_delta
        elif side_a["numeric"] is not None and side_b["numeric"] is not None:
            delta_val = side_b["numeric"] - side_a["numeric"]

        # Did calibration value change?
        val_changed = False
        if in_a and in_b:
            if multi is not None:
                val_changed = (
                    multi.changed_cells > 0
                    or multi.x_axis_a != multi.x_axis_b
                    or multi.y_axis_a != multi.y_axis_b
                )
            elif (db or da) is not None and (db or da).kind == "text":  # type: ignore[union-attr]
                val_changed = side_a["utf"] != side_b["utf"]
            elif (db or da) is not None and (db or da).kind == "enum":  # type: ignore[union-attr]
                val_changed = (side_a["phys"] != side_b["phys"]) or (side_a["dec"] != side_b["dec"])
            elif side_a["numeric"] is not None and side_b["numeric"] is not None:
                val_changed = abs(side_b["numeric"] - side_a["numeric"]) > _FLOAT_EPS
            else:
                val_changed = (side_a["phys"] != side_b["phys"]) or (
                    side_a["raw_bytes"] != side_b["raw_bytes"]
                )

        # MAC <-> A2L reconciliation
        mac_status = "none"
        mac_addr_a: Optional[int] = None
        mac_addr_b: Optional[int] = None
        mac_drift_bytes: Optional[int] = None
        if mac_res is not None:
            mr = mac_rows_by_name.get(sym)
            if mr is None:
                mac_status = "missing"
            else:
                mac_addr_a = mr.addr_a
                mac_addr_b = mr.addr_b
                if (
                    isinstance(mr.addr_a, int)
                    and isinstance(mr.addr_b, int)
                    and isinstance(addr_a, int)
                    and isinstance(addr_b, int)
                ):
                    mac_off = mr.addr_b - mr.addr_a
                    a2l_off = addr_b - addr_a
                    drift_off = mac_off - a2l_off
                    drift_b = mr.addr_b - addr_b
                    drift = drift_off if drift_off != 0 else drift_b
                    mac_drift_bytes = drift
                    if drift != 0:
                        mac_status = "drift"
                        mac_drifts.append(
                            MacDriftRecord(
                                symbol=sym,
                                a2l_addr_a=addr_a,
                                a2l_addr_b=addr_b,
                                mac_addr_a=mr.addr_a,
                                mac_addr_b=mr.addr_b,
                                a2l_offset=a2l_off,
                                mac_offset=mac_off,
                                drift_bytes=drift,
                                note=(
                                    f"MAC moved {format_signed_hex_offset(mac_off)} "
                                    f"vs A2L {format_signed_hex_offset(a2l_off)} "
                                    f"(drift {format_signed_hex_offset(drift)})"
                                ),
                            )
                        )
                    else:
                        mac_status = "synced"
                elif mr.addr_a is not None and mr.addr_b is None:
                    mac_status = "a_only"
                elif mr.addr_b is not None and mr.addr_a is None:
                    mac_status = "b_only"

        # Primary triage status classification
        note_parts: List[str] = []
        if not in_a and in_b:
            status = FULL_CMP_ADDED
            note_parts.append("Added in Set B")
        elif in_a and not in_b:
            status = FULL_CMP_REMOVED
            note_parts.append("Removed in Set B")
        elif a2l_risk in (A2L_RISK_BREAKING, A2L_RISK_LIMITS):
            status = FULL_CMP_DEF_CHANGED
            note_parts.append(f"A2L {a2l_risk} change")
            if val_changed:
                note_parts.append("value changed")
        elif val_changed:
            status = FULL_CMP_VAL_CHANGED
            if multi is not None:
                note_parts.append(f"{multi.changed_cells}/{multi.total_cells} cells changed")
            elif delta_val is not None:
                note_parts.append(f"delta {delta_val:+g}")
        elif mac_status == "drift":
            status = FULL_CMP_MAC_DRIFT
            note_parts.append(f"MAC drift {format_signed_hex_offset(mac_drift_bytes)}")
        elif addr_offset is not None and addr_offset != 0:
            status = FULL_CMP_RELOCATED_ONLY
            note_parts.append(f"Relocated {format_signed_hex_offset(addr_offset)}, value identical")
        else:
            status = FULL_CMP_UNCHANGED
            note_parts.append("Identical")

        if mac_status == "drift" and status != FULL_CMP_MAC_DRIFT:
            note_parts.append(f"MAC drift {format_signed_hex_offset(mac_drift_bytes)}")

        rows.append(
            FullCalCompareRow(
                symbol=sym,
                kind=kind_label,
                status=status,
                addr_a=addr_a,
                addr_b=addr_b,
                addr_offset=addr_offset,
                byte_len_a=da.byte_length if da is not None else None,
                byte_len_b=db.byte_length if db is not None else None,
                datatype_a=(da.datatype or "") if da is not None else "",
                datatype_b=(db.datatype or "") if db is not None else "",
                unit_a=da.unit if da is not None else "",
                unit_b=db.unit if db is not None else "",
                lower_limit_a=da.limits.lower if da is not None else None,
                upper_limit_a=da.limits.upper if da is not None else None,
                lower_limit_b=db.limits.lower if db is not None else None,
                upper_limit_b=db.limits.upper if db is not None else None,
                phys_a=side_a["phys"],
                phys_b=side_b["phys"],
                dec_a=side_a["dec"],
                dec_b=side_b["dec"],
                hex_a=side_a["hex"],
                hex_b=side_b["hex"],
                utf_a=side_a["utf"],
                utf_b=side_b["utf"],
                raw_bytes_a=side_a["raw_bytes"],
                raw_bytes_b=side_b["raw_bytes"],
                numeric_a=side_a["numeric"],
                numeric_b=side_b["numeric"],
                delta_value=delta_val,
                in_limits_a=side_a["in_limits"],
                in_limits_b=side_b["in_limits"],
                a2l_risk=a2l_risk,
                a2l_changed_fields=changed_fields,
                mac_status=mac_status,
                mac_addr_a=mac_addr_a,
                mac_addr_b=mac_addr_b,
                mac_drift_bytes=mac_drift_bytes,
                multi=multi,
                note="; ".join(note_parts),
            )
        )

    rows.sort(key=lambda r: (_STATUS_RANK.get(r.status, 99), r.symbol))
    counts = _empty_counts()
    for r in rows:
        counts[r.status] = counts.get(r.status, 0) + 1

    # 8. MAC-only rows (MAC tags not in A2L)
    mac_only_rows: List[MacDiffRow] = []
    mac_only_ranges: List[Tuple[int, int]] = []
    if mac_res is not None:
        for mr in mac_res.rows:
            if mr.status == MAC_STATUS_PARSE_ERROR:
                continue
            if mr.name not in all_a2l_symbol_names:
                mac_only_rows.append(mr)
                if isinstance(mr.addr_a, int):
                    mac_only_ranges.append((mr.addr_a, mr.addr_a + 1))
                if isinstance(mr.addr_b, int):
                    mac_only_ranges.append((mr.addr_b, mr.addr_b + 1))

    # 9. Unattributed raw firmware byte census & 100% coverage attribution
    a2l_ranges = _collect_a2l_ranges(a2l_data_a, defs_a) + _collect_a2l_ranges(a2l_data_b, defs_b)
    unattributed_spans, coverage = _compute_unattributed_and_coverage(
        mem_a, mem_b, a2l_ranges, mac_only_ranges
    )

    summary_a = CalibrationSetSummary(
        label=label_a,
        image_label=img_a_path.name,
        image_path=str(img_a_path),
        image_sha256=_sha256_file(img_a_path),
        image_format=fmt_a,
        a2l_label=a2l_a_path.name,
        a2l_path=str(a2l_a_path),
        a2l_sha256=_sha256_file(a2l_a_path),
        a2l_symbol_count=len(char_names_a),
        mac_label=mac_a_path.name if mac_a_path is not None else "",
        mac_path=str(mac_a_path) if mac_a_path is not None else "",
        mac_sha256=mac_a_sha,
        mac_record_count=mac_res.mac_a.valid_records if mac_res is not None else 0,
    )
    summary_b = CalibrationSetSummary(
        label=label_b,
        image_label=img_b_path.name,
        image_path=str(img_b_path),
        image_sha256=_sha256_file(img_b_path),
        image_format=fmt_b,
        a2l_label=a2l_b_path.name,
        a2l_path=str(a2l_b_path),
        a2l_sha256=_sha256_file(a2l_b_path),
        a2l_symbol_count=len(char_names_b),
        mac_label=mac_b_path.name if mac_b_path is not None else "",
        mac_path=str(mac_b_path) if mac_b_path is not None else "",
        mac_sha256=mac_b_sha,
        mac_record_count=mac_res.mac_b.valid_records if mac_res is not None else 0,
    )

    return FullCalCompareResult(
        set_a=summary_a,
        set_b=summary_b,
        rows=tuple(rows),
        counts=counts,
        a2l_result=a2l_res,
        mac_result=mac_res,
        mac_drifts=tuple(mac_drifts),
        mac_only_rows=tuple(mac_only_rows),
        unattributed_spans=unattributed_spans,
        coverage=coverage,
        diagnostics=tuple(diagnostics),
        refused=False,
        _a2l_data_a=a2l_data_a,
        _a2l_data_b=a2l_data_b,
        _mem_map_a=mem_a,
        _mem_map_b=mem_b,
        _defs_a=defs_a,
        _defs_b=defs_b,
    )


def _relax_limits(defn: Definition) -> Definition:
    """Relax A2L scalar/element limits during encoding so final validation runs via
    :func:`validate_patch_document_against_a2l` (single authoritative rule gate)."""
    open_lim = Limits(lower=None, upper=None, lower_text="", upper_text="")
    relaxed_axes = tuple(
        replace(ax, points=replace(ax.points, limits=open_lim, extended_limits=None))
        for ax in defn.axes
    )
    return replace(defn, limits=open_lim, extended_limits=None, axes=relaxed_axes)


def _reencode_symbol_for_target(
    symbol: str,
    *,
    source_def: Optional[Definition],
    target_def: Optional[Definition],
    source_a2l: Mapping[str, Any],
    target_a2l: Mapping[str, Any],
    source_mem: Mapping[int, int],
    target_mem: Mapping[int, int],
) -> Tuple[Optional[Encoded], Optional[str]]:
    if source_def is None:
        return None, f"[{CHG_A2L_RULE}] Symbol '{symbol}' is absent from source A2L."
    if target_def is None or target_def.address is None or target_def.byte_length is None:
        return None, f"[{CHG_A2L_RULE}] Symbol '{symbol}' is absent from target A2L."
    if target_def.refusal is not None:
        return None, f"[{CHG_A2L_RULE}] Target A2L refusal for '{symbol}': {target_def.refusal.message}"
    if target_def.shared_with:
        return (
            None,
            f"[{CHG_A2L_OVERLAP}] Target symbol '{symbol}' shares memory with '{target_def.shared_with}'.",
        )

    working: Dict[int, int] = {
        target_def.address + off: (target_mem.get(target_def.address + off, 0) & 0xFF)
        for off in range(target_def.byte_length)
    }
    relaxed_target = _relax_limits(target_def)

    if target_def.kind in ("number", "enum", "text"):
        src_dec = decode_definition(source_def, dict(source_a2l), source_mem)
        if isinstance(src_dec, Refusal):
            return None, f"[{CHG_A2L_RULE}] Cannot decode source '{symbol}': {src_dec.message}"
        if target_def.kind == "number":
            if not isinstance(src_dec.value, (int, float)) or isinstance(src_dec.value, bool):
                return None, f"[{CHG_A2L_RULE}] Source '{symbol}' is non-numeric for numeric target."
            val_text = f"{float(src_dec.value):.15g}"
        elif target_def.kind == "enum":
            val_text = str(src_dec.value if src_dec.value is not None else src_dec.text)
        else:
            val_text = str(src_dec.value if src_dec.value is not None else src_dec.text)
        enc = encode_definition(relaxed_target, dict(target_a2l), val_text, working)
        if isinstance(enc, Refusal):
            return None, f"[{CHG_A2L_RULE}] Target encode refused for '{symbol}': {enc.message}"
        return enc, None

    if target_def.kind in ("array", "curve", "map"):
        src_dv = decode_values(source_def, dict(source_a2l), source_mem)
        if isinstance(src_dv, Refusal):
            return None, f"[{CHG_A2L_RULE}] Cannot decode source multi-element '{symbol}': {src_dv.message}"
        if not target_def.shape or len(src_dv.values) != (target_def.element_count or 0):
            return (
                None,
                f"[{CHG_A2L_RULE}] Shape/element count mismatch for '{symbol}': "
                f"source has {len(src_dv.values)}, target expects {target_def.element_count}.",
            )
        edit: Dict[tuple, str] = {}
        for idx_tuple, elem in zip(_element_indexes(target_def.shape), src_dv.values):
            if isinstance(elem, Refusal):
                return None, f"[{CHG_A2L_RULE}] Source element refusal for '{symbol}': {elem.message}"
            if isinstance(elem.value, (int, float)) and not isinstance(elem.value, bool):
                edit[idx_tuple] = f"{float(elem.value):.15g}"
            else:
                edit[idx_tuple] = str(elem.value if elem.value is not None else elem.text)
        for src_ax, tgt_ax in zip(src_dv.axes, target_def.axes):
            if tgt_ax.axis_kind == "STD_AXIS" and tgt_ax.has_points and src_ax.points:
                if len(src_ax.points) == (tgt_ax.point_count or len(src_ax.points)):
                    for pt_i, pt in enumerate(src_ax.points):
                        if not isinstance(pt, Refusal) and isinstance(pt.value, (int, float)):
                            edit[(tgt_ax.letter, pt_i)] = f"{float(pt.value):.15g}"
        enc = encode_values(relaxed_target, dict(target_a2l), edit, working)
        if isinstance(enc, Refusal):
            return None, f"[{CHG_A2L_RULE}] Target multi-element encode refused for '{symbol}': {enc.message}"
        return enc, None

    return None, f"[{CHG_A2L_RULE}] Unsupported target kind '{target_def.kind}' for '{symbol}'."


def export_compare_deltas_to_patch_json(
    result: FullCalCompareResult,
    *,
    direction: str = "a_to_b",
    selected_symbols: Optional[Sequence[str]] = None,
    addressing: str = "symbol",
    funnel_bindings: Optional[Mapping[str, str]] = None,
    file_name: str = "",
    base_dir: Optional[Path] = None,
    dest_dir: Optional[Path] = None,
) -> CompareDeltaExportResult:
    """Re-encode, validate against target A2L, and optionally write selected deltas as Patch JSON."""

    def _fail(diags: Sequence[str]) -> CompareDeltaExportResult:
        return CompareDeltaExportResult(
            ok=False,
            json_text="",
            funnel_defaults=(),
            funnel_snippet="",
            exported_count=0,
            diagnostics=tuple(diags),
            written_path=None,
        )

    if result is None or result.refused:
        return _fail(("Comparison result is refused or missing — cannot export Patch JSON.",))
    if direction not in ("a_to_b", "b_to_a"):
        return _fail((f"Unsupported export direction: {direction!r} (expected 'a_to_b' or 'b_to_a').",))
    if addressing not in ("symbol", "address"):
        return _fail((f"Unsupported addressing mode: {addressing!r}.",))
    if (
        result._a2l_data_a is None
        or result._a2l_data_b is None
        or result._mem_map_a is None
        or result._mem_map_b is None
        or result._defs_a is None
        or result._defs_b is None
    ):
        return _fail(("Comparison result lacks loaded A2L/memory context for target re-encoding.",))

    # Validate Funnel variable bindings
    bindings: Dict[str, str] = {}
    used_vars: Dict[str, str] = {}
    for sym, raw_var in (funnel_bindings or {}).items():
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

    if direction == "a_to_b":
        src_defs, tgt_defs = result._defs_a, result._defs_b
        src_a2l, tgt_a2l = result._a2l_data_a, result._a2l_data_b
        src_mem, tgt_mem = result._mem_map_a, result._mem_map_b
    else:
        src_defs, tgt_defs = result._defs_b, result._defs_a
        src_a2l, tgt_a2l = result._a2l_data_b, result._a2l_data_a
        src_mem, tgt_mem = result._mem_map_b, result._mem_map_a

    if selected_symbols is None:
        chosen = [
            r.symbol
            for r in result.rows
            if r.status in (FULL_CMP_VAL_CHANGED, FULL_CMP_DEF_CHANGED)
            and r.symbol in src_defs
            and r.symbol in tgt_defs
        ]
    else:
        chosen = list(dict.fromkeys(selected_symbols))

    if not chosen:
        return _fail(("No eligible calibration symbols selected for Patch JSON export.",))

    json_entries: List[Dict[str, Any]] = []
    funnel_defaults: List[Tuple[str, str]] = []
    errors: List[str] = []

    for sym in chosen:
        enc, err = _reencode_symbol_for_target(
            sym,
            source_def=src_defs.get(sym),
            target_def=tgt_defs.get(sym),
            source_a2l=src_a2l,
            target_a2l=tgt_a2l,
            source_mem=src_mem,
            target_mem=tgt_mem,
        )
        if err or enc is None:
            errors.append(err or f"[{CHG_A2L_RULE}] Encoding failed for '{sym}'.")
            continue
        hex_str = " ".join(f"{b & 0xFF:02X}" for b in enc.data)
        entry_obj: Dict[str, Any] = {
            "type": "bytes",
            "address": f"0x{enc.address:08X}",
        }
        if addressing == "symbol":
            entry_obj["symbol"] = sym
        var_name = bindings.get(sym)
        if var_name is not None:
            entry_obj["bytes"] = f"${{{var_name}}}"
            funnel_defaults.append((var_name, hex_str))
        else:
            entry_obj["bytes"] = hex_str
        json_entries.append(entry_obj)

    if errors:
        return _fail(errors)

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

    # Round-trip verification against target A2L (authoritative rule + overlap gate)
    substituted, missing = substitute_funnel(json_text, funnel_defaults)
    if missing:
        return _fail(
            (f"Round-trip Funnel verification failed: unresolved placeholder(s): {', '.join(missing)}",)
        )
    a2l_ctx = dict(tgt_a2l) if addressing == "symbol" else None
    parsed = parse_change_document(substituted, a2l_context=a2l_ctx)
    parse_errors = [
        f"[{i.code}] {i.message}"
        for i in parsed.issues
        if i.severity is ValidationSeverity.ERROR
    ]
    if parse_errors:
        return _fail(parse_errors)

    a2l_issues = validate_patch_document_against_a2l(
        parsed,
        tgt_a2l,
        strict_limits=True,
    )
    a2l_errors = [
        f"[{i.code}] {i.message}"
        for i in a2l_issues
        if i.severity is ValidationSeverity.ERROR
    ]
    if a2l_errors:
        return _fail(a2l_errors)

    written_path: Optional[Path] = None
    if base_dir is not None or dest_dir is not None:
        root = base_dir if base_dir is not None else Path.cwd()
        fallback_stem = f"cal_delta_{direction}"
        safe_name = _sanitize_export_filename(file_name, fallback_stem)
        stage_dir: Optional[Path] = None
        try:
            workarea = ensure_workarea(root)
            target_dir = dest_dir if dest_dir is not None else workarea / WORKAREA_PATCHES
            stage_dir = _private_stage_dir(workarea)
            staged = stage_dir / safe_name
            staged.write_bytes(json_text.encode("utf-8"))
            written_path = copy_into_workarea(staged, target_dir)
        except (WorkareaContainmentError, OSError) as exc:
            return _fail((f"[{MF_WRITE_CONTAINMENT}] {exc}",))
        finally:
            if stage_dir is not None:
                shutil.rmtree(stage_dir, ignore_errors=True)

    return CompareDeltaExportResult(
        ok=True,
        json_text=json_text,
        funnel_defaults=tuple(funnel_defaults),
        funnel_snippet=funnel_snippet,
        exported_count=len(json_entries),
        diagnostics=(),
        written_path=written_path,
    )
